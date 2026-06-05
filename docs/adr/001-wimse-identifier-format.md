# ADR-001: WIMSE Identifier Format

## Status
Accepted

## Context
Per IETF draft-klrc-aiagent-auth-00, every AI agent MUST be assigned exactly one WIMSE identifier. The draft states this MAY be a SPIFFE ID. We need to decide the identifier format for AgentIAM.

## Decision
We adopt SPIFFE IDs as the WIMSE identifier format with a hierarchical naming convention:

```
spiffe://<trust-domain>/<organization>/<team>/<agent-type>/<instance-id>
```

Example: `spiffe://agentiam.local/acme-corp/platform-eng/autonomous/cr-001`

**Rationale:**
1. SPIFFE IDs are the recommended workload identity format per the IETF draft
2. Hierarchical naming enables organizational scoping and policy inheritance
3. SPIRE provides production-grade runtime for SPIFFE identity issuance and attestation
4. SPIFFE ID components map directly to AIMS Layer 1 metadata requirements
5. Trust domain supports multi-tenant and cross-organizational federation (Phase 4)

**Trust Domain:** Defaults to `agentiam.local` for development; production deployments configure per-organization domains.

**Instance ID:** 8-character UUID prefix, ensuring uniqueness within the naming hierarchy.

## Consequences
- All agents receive a globally unique, cryptographically verifiable identity
- Policy engines can match on SPIFFE ID path segments for hierarchical ABAC
- SPIRE integration is required for credential issuance (Sprint 3)
- Trust domain changes require re-issuance of all agent identities within that domain
