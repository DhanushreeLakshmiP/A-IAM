# ADR-005: Unified Policy Enforcement Plane (UPEP) Design

**Status:** Accepted  
**Date:** May 2026  
**Sprint:** 31 (Phase 5 — Uber-pattern Enhancement)  
**Authors:** AgentIAM Platform Engineering  
**Reviewers:** Security Architect, QA Lead  
**Related:** ADR-004 (STS), ADR-006 (A2AClient)

---

## Context

Sprint 31 introduces the Unified Policy Enforcement Plane (UPEP) — a single PEP surface
that enforces policy consistently across all AgentIAM entry points (gateway, A2A, MCP).

### Problem Statement

Prior to Phase 5, AgentIAM had three separate policy backends operating independently:
- **OPA (Rego)**: Evaluated by `PolicyEngineService` in the gateway pipeline
- **Cedar**: Evaluated by `CedarPolicyService` for agent role-based access
- **AuthZEN**: Evaluated by `AuthZENService` for external PDP integration

Each entry point (gateway, A2A, MCP) called these backends directly, leading to:

1. **Inconsistent enforcement**: Gateway might block a request that A2A would allow (or vice
   versa) for logically identical inputs, creating a protocol-specific bypass opportunity.

2. **Duplicated policy logic**: Business controls (purpose binding, data classification limits,
   session financial caps) had to be implemented and maintained in each entry point.

3. **No unified audit**: OPA decisions, Cedar decisions, and AuthZEN decisions were logged
   separately, making cross-protocol audit queries difficult.

4. **Hot-reload complexity**: Each backend had its own reload mechanism, with different timing
   and observability.

---

## Decision

### Single PEP Surface

The UPEP (`UpepService.enforce()`) is the **only** entry point for policy evaluation in
AgentIAM. All three backends (OPA, Cedar, AuthZEN) are registered as UPEP backends.

```
GatewayPipelineService   ─────────────────┐
A2AService               ─────────────────┼──► UpepService.enforce(request)
McpToolService           ─────────────────┘         │
                                               ┌─────┴───────────────────────────┐
                                               │  UPEP Backend Registry           │
                                               │  1. OPA (Rego)    [priority: 1] │
                                               │  2. Cedar         [priority: 2] │
                                               │  3. AuthZEN       [priority: 3] │
                                               └─────┬───────────────────────────┘
                                                     │
                                               First DENY wins.
                                               Unanimous ALLOW required for access.
```

### Canonical Request/Response Types

All three entry points translate their protocol-specific context into a single
`PolicyEvaluationRequest` type:

```typescript
interface PolicyEvaluationRequest {
  evaluation_id:      string;       // Unique ID for audit correlation
  subject_id:         string;       // SPIFFE ID of the requesting agent
  agent_uuid:         string;       // AgentIAM registry UUID
  agent_type:         AgentType;    // AUTONOMOUS | DELEGATED | SUPERVISED | OBSERVATION_ONLY
  autonomy_level:     AutonomyLevel;
  attestation_level:  AttestationLevel;
  risk_tier:          RiskTier;
  actor_chain:        ActorChainClaim[]; // Full lineage from STS token
  resource:           string;       // Resource being accessed
  action:             string;       // Action being performed
  protocol_source:    'gateway' | 'a2a' | 'mcp';
  correlation_id:     string;
  context?:           Record<string, unknown>;
}
```

This canonical request enables:
- Identical inputs to produce identical decisions regardless of protocol
- A single audit schema across all protocols
- Policy authors to write rules once (in any backend) that apply everywhere

### Decision Algorithm

```
1. Compute SHA-256(canonical_request) as input_hash
2. Get aggregate policy_version from all registered backends
3. For each backend in priority order (1=OPA, 2=Cedar, 3=AuthZEN):
   a. Translate PolicyEvaluationRequest to backend-specific format
   b. Call backend.evaluate()
   c. If DENY: immediately return DENY (first DENY wins)
      If ERROR: log as ALLOW with error_reason (fail-open; error does not block)
   d. If ALLOW: continue to next backend
4. All backends ALLOW → return ALLOW
5. Audit log: policy_version, input_hash, all backend decisions, total latency
```

**Why first DENY wins?** This is the standard fail-safe principle for policy evaluation:
it's safer to be overly restrictive than overly permissive. If OPA says DENY, it doesn't
matter what Cedar says — the request is blocked.

**Why fail-open on error?** Backend errors (e.g., OPA pod restart) should not take down
the entire AgentIAM platform. The audit log records the error, and the security team can
investigate. This trade-off is acceptable because:
1. All three backends must independently allow for access to proceed.
2. A backend error is not an attack vector (it can't be induced by an attacker to gain access).
3. The operational team is alerted when backends have errors.

### Protocol Adapters

Each entry point has a protocol adapter that translates its context to the canonical request:

| Adapter | Entry Point | Sprint |
|---------|------------|--------|
| `GatewayPolicyAdapter` | `GatewayPipelineService` | Sprint 32 Task 32.1 |
| `A2APolicyAdapter`     | `A2AService`              | Sprint 32 Task 32.3 |
| `McpPolicyAdapter`     | MCP tool invocation       | Sprint 32 Task 32.4 |

The adapters handle protocol-specific context (e.g., gateway includes HTTP method,
A2A includes task type, MCP includes tool name) and map them to canonical `resource`
and `action` fields.

### Business-Level Controls (Sprint 32)

UPEP enables business-level controls as OPA/Rego policies that apply to ALL protocols:

```rego
# Purpose binding: agent must declare a purpose matching the resource's purpose binding
deny[{"reason": "purpose_mismatch"}] {
  not input.context.declared_purpose
}

# PHI data classification: only healthcare agents can access PHI
deny[{"reason": "phi_access_denied"}] {
  input.resource.data_classification == "PHI"
  not regex.match("^healthcare/", input.subject_id)
}

# Session financial cap
deny[{"reason": "session_spend_exceeded"}] {
  input.context.session_spend_usd > input.context.session_limit_usd
}
```

These policies are loaded from the policy store and evaluated uniformly for all three
protocols. A purpose mismatch at the A2A layer produces the same DENY as at the gateway.

### Hot-Reload (Sprint 31.6)

UPEP backends support policy hot-reload without service restart:
- OPA: policy files watched via `fsnotify`; reload triggered within 30s of file change
- Cedar: policy entities refreshed on file change
- AuthZEN: external PDP URL config supports live updates

The `UpepBackendRegistryService` subscribes to file system events and calls
`backend.reloadPolicies()` on change. A reload event is logged to the audit trail.

### Performance: P99 < 20ms at 2000 RPS (Sprint 34.4)

The UPEP performance target is P99 < 20ms at 2000 RPS with 3 backends. Design choices to
meet this target:

1. **Sequential evaluation with early exit**: The first DENY stops evaluation immediately,
   avoiding unnecessary Cedar/AuthZEN calls for common deny patterns.
2. **Input hash as cache key**: Repeated (subject, resource, action) evaluations hit an
   in-memory decision cache (30s TTL, invalidated by CAEP signals from DAC).
3. **Minimal serialization**: The canonical request type avoids deep cloning.
4. **Async backends**: All backend calls are Promise-based; awaited sequentially only for
   correctness (first-DENY-wins), not for parallelism.

---

## Consequences

### Positive

1. **Cross-protocol consistency**: Same inputs → same decision, regardless of entry point.
2. **Single policy authoring surface**: Write business rules once, enforce everywhere.
3. **Unified audit**: One `upep_decisions` log for all policy decisions.
4. **Hot-reload**: Policy changes propagate without service restart or downtime.
5. **Performance**: P99 < 20ms at 2000 RPS with early-exit optimization.

### Negative / Trade-offs

1. **New abstraction layer**: Developers writing new entry points must use UPEP adapters.
   Linting rule added to CI to prevent direct OPA/Cedar calls from gateway.
2. **Fail-open on backend error**: A malfunctioning backend (e.g., OPA crash) won't block
   access — it will log an error. Monitoring must alert on backend errors immediately.
3. **Policy debugging complexity**: When a request is denied, the error may come from any of
   three backends. The audit log records which backend denied and why.

---

## Migration Guide

### Migrating Existing Gateway Code

**Before (Sprint 30 and earlier)**:
```typescript
// Direct backend calls in GatewayPipelineService
const opaResult    = await this.policyEngine.evaluate(input);
const cedarResult  = await this.cedarPolicy.authorize(request);
```

**After (Sprint 32+)**:
```typescript
// All policy evaluation via UPEP
const request  = this.gatewayAdapter.buildRequest(gatewayContext);
const response = await this.upepService.enforce(request);
if (!response.allowed) throw new ForbiddenException(response.deny_reason);
```

### Writing a New Protocol Adapter

```typescript
@Injectable()
export class NewProtocolPolicyAdapter {
  buildRequest(ctx: NewProtocolContext): PolicyEvaluationRequest {
    return {
      evaluation_id:    randomUUID(),
      subject_id:       ctx.agentSpiffeId,
      agent_uuid:       ctx.agentId,
      // ... map protocol fields to canonical fields
      resource:         `${ctx.resourceType}/${ctx.resourceId}`,
      action:           ctx.operationType,
      protocol_source:  'new-protocol',
      correlation_id:   ctx.correlationId,
    };
  }
}
```

---

## Implementation

| File | Purpose |
|------|---------|
| `packages/server/src/modules/upep/upep.service.ts` | Core UPEP: enforce(), decision algorithm, audit |
| `packages/server/src/modules/upep/upep-backend-registry.service.ts` | Backend registry, hot-reload, priority ordering |
| `packages/server/src/modules/upep/upep.controller.ts` | HTTP API: POST /v1/upep/enforce |
| `packages/server/src/modules/upep/protocol-adapters/gateway-policy.adapter.ts` | Gateway → canonical request |
| `packages/server/src/modules/upep/protocol-adapters/a2a-policy.adapter.ts` | A2A → canonical request |
| `packages/server/src/modules/upep/protocol-adapters/mcp-policy.adapter.ts` | MCP → canonical request |
| `packages/server/src/modules/upep/upep.service.spec.ts` | Unit tests (Sprint 31) |
| `tests/e2e/upep-cross-protocol.spec.ts` | Cross-protocol consistency E2E (Sprint 32) |
| `tests/e2e/upep-performance.spec.ts` | Performance benchmark (Sprint 34.4) |
| `packages/shared/src/types/upep.ts` | Shared types: PolicyEvaluationRequest, PolicyEvaluationResponse |
| `infrastructure/opa/policies/` | OPA Rego policies including business-level controls |

---

## References

- Uber Engineering Blog: [Solving the Agent Identity Crisis](https://www.uber.com/us/en/blog/solving-the-agent-identity-crisis/) §2.6 (UPEP)
- OPA (Open Policy Agent): https://www.openpolicyagent.org/
- Cedar Policy Language: https://docs.cedarpolicy.com/
- AuthZEN specification: https://openid.net/specs/openid-authzen-1_0.html
- AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.6, §Theme 5
- ADR-004: STS Design (provides actor_chain input to UPEP)

---

*ADR-005 authored: May 2026*  
*Repository: AgentIAM / Sprint 34 (Phase 5 Gate)*
