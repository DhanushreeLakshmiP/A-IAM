# AgentIAM — Uber Architecture Enhancement Plan & Sprint Roadmap

> **Based on:** Uber Engineering Blog — "Solving the Agent Identity Crisis"  
> **Version:** 1.0 | May 2026  
> **Branch:** `claude/agent-identity-enhancement-7XMIf`  
> **Status:** Draft — Pending Engineering Review

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Uber Architecture Deep-Dive](#2-uber-architecture-deep-dive)
3. [Gap Analysis: Uber vs. Current AgentIAM](#3-gap-analysis-uber-vs-current-agentiam)
4. [Enhancement Themes](#4-enhancement-themes)
5. [Phase 5 Sprint Plan (10 Sprints, 20 Weeks)](#5-phase-5-sprint-plan-10-sprints-20-weeks)
6. [Architecture Diagrams](#6-architecture-diagrams)
7. [Verification Strategy](#7-verification-strategy)
8. [Effort & Team Summary](#8-effort--team-summary)
9. [References](#9-references)

---

## 1. Executive Summary

Uber's internal AgentIAM system — described in their engineering blog "Solving the Agent Identity Crisis" — reveals five architectural patterns that are either absent or only partially realized in the current AgentIAM platform. This document closes those gaps.

The existing AgentIAM platform is built on the IETF AIMS 9-layer stack (draft-klrc-aiagent-auth-00) and covers agent identity, SPIFFE/WIMSE credentials, multi-attestation, Transaction Tokens, delegation chains, MCP gateway, SSF/CAEP, behavioral anomaly detection, and compliance automation across 24 sprints. The Uber blog reveals that production systems require **five specific enhancements** beyond IETF-standards compliance:

| Enhancement | Current Status | Uber Pattern |
|---|---|---|
| **Centralized STS** | Transaction Token service (access token replacement) | SVID-validated, per-hop JWT minting; sole mint authority |
| **Actor Chain in Tokens** | Delegation tracker (DB records) | Full lineage embedded as JWT claim at every hop |
| **Standardized A2A SDK** | A2A service (manual chain handling) | Auto-propagating client; zero developer configuration |
| **Dynamic Access Control** | Separate: anomaly, CAEP, JIT modules | Single coordinator combining live signals in real-time |
| **Unified Policy Enforcement Plane** | OPA + Cedar + AuthZEN (siloed) | One PEP surface; consistent cross-protocol enforcement |

**Proposed Phase 5:** 10 sprints (20 weeks) delivering all five enhancements plus an Agent Mesh management capability inspired by Uber's "AI Agent Mesh" concept.

---

## 2. Uber Architecture Deep-Dive

### 2.1 Three-Layer Architecture

Uber organizes their agent identity system in three explicit layers that build on each other:

```
┌─────────────────────────────────────────────────────────────┐
│              Layer 3: Unified Policy Enforcement Plane       │
│  Observability · Business-level controls · Cross-protocol   │
├─────────────────────────────────────────────────────────────┤
│               Layer 2: Dynamic Access Control               │
│     Real-time decisions · Live signals · Context-aware      │
├─────────────────────────────────────────────────────────────┤
│           Layer 1: Identity & Trust Foundation              │
│   Cryptographic identity · Delegation chain · STS           │
└─────────────────────────────────────────────────────────────┘
```

### 2.2 Security Token Service (STS)

Uber's STS is the **central trust broker** for the entire system. Key behaviors:

1. **SVID Receipt**: Agent presents its SPIRE-issued workload SVID (SPIFFE Verifiable ID)
2. **Registry Validation**: STS cross-checks the `agent_id` against the Agent Registry to confirm the agent is authorized to run on that specific workload — preventing workload impersonation
3. **Per-Hop JWT Issuance**: Each token is minted for a **single hop** with:
   - `aud` = specific destination (agent or service)
   - `ttl` = minutes (not hours or days)
   - `actor_chain` = full attested lineage embedded
4. **Sole Mint Authority**: Only the STS is permitted to mint agent tokens. This centralization ensures the actor chain carries a cryptographic record of every entity involved.

```
Agent Workload ──[SVID]──► STS ──[validate SVID]──► SPIRE
                                ──[validate agent_id]──► Agent Registry
                                ◄──[authorized]────────
                            STS ──[mint per-hop JWT]──► Agent
```

### 2.3 Actor Chain in JWT Tokens

Rather than tracking delegation in database records alone, **every JWT embeds the full actor chain**:

```json
{
  "sub": "spiffe://uber.internal/eng/oncall-agent/prod-01",
  "aud": "spiffe://uber.internal/eng/investigation-agent/prod-07",
  "exp": 1748000300,
  "actor_chain": [
    {"sub": "alice@uber.com", "role": "engineer", "timestamp": 1748000000},
    {"sub": "spiffe://uber.internal/eng/oncall-agent/prod-01", "role": "orchestrator", "timestamp": 1748000120}
  ]
}
```

This gives **every downstream service** full visibility into who initiated the request chain — not just the immediate caller. It enables:
- Comprehensive audit logs without join queries
- Authorization decisions that consider the full lineage (e.g., "block if engineer is not on-call rotation")
- Forensic reconstruction without relying on database correlation

### 2.4 Standardized A2A Client

Uber built a **Standardized A2A Client** library that:
- Reads the actor chain from the inbound request context
- Calls the STS to exchange for a fresh per-hop JWT
- Appends its own identity to the chain
- Attaches the new token to the outbound call

This creates a **secure-by-default developer experience** — engineers writing agent code simply use the A2A Client, and chain propagation happens automatically.

### 2.5 Dynamic Access Control

Uber's DAC layer sits between the identity foundation and the policy plane. It makes **real-time, context-sensitive** access decisions by combining:
- Current delegation scope (from JWT)
- Live behavioral anomaly score
- CAEP (Continuous Access Evaluation Protocol) signals
- JIT access grant state
- Agent risk tier

### 2.6 Unified Policy Enforcement Plane (UPEP)

A single PEP surface that:
- Expresses business-level controls (data classification, purpose binding, session limits)
- Enforces them **consistently** across tools, sessions, and protocols (gateway, A2A, MCP)
- Provides unified observability: one policy decision log across all entry points

---

## 3. Gap Analysis: Uber vs. Current AgentIAM

### 3.1 Component-Level Mapping

| Uber Component | AgentIAM Component | Status |
|---|---|---|
| STS — SVID receipt | `spire.service.ts` (SVID verification) | ✅ Exists |
| STS — Agent Registry cross-check | `agent-registry` module | ✅ Exists |
| **STS — unified minting service** | `transaction-token.service.ts` | ⚠️ Different purpose |
| **Per-hop JWT (aud + short TTL)** | WPT + TxTokens | ⚠️ Different semantics |
| **actor_chain JWT claim** | `A2ADelegationTrackerService` (DB) | ❌ Not in JWT |
| **Standardized A2A Client** | `a2a.service.ts` (server-side only) | ❌ No auto-propagating SDK client |
| **DAC coordinator** | Fragmented: anomaly, CAEP, JIT | ❌ No unified coordinator |
| **UPEP** | Separate: OPA, Cedar, AuthZEN, gateway | ❌ No unified PEP surface |
| Agent Mesh topology | N/A | ❌ Not present |

### 3.2 Semantic Differences

**Transaction Tokens vs. STS Per-Hop JWTs**

The existing `TransactionTokenService` implements draft-ietf-oauth-transaction-tokens-07: it *replaces forwarded access tokens* within tool chains. This is correct and necessary. However, Uber's STS does something different — it handles *agent-to-agent authentication* at each hop, where each agent must prove its identity to the next one.

These are **complementary**, not competing:
- Transaction Tokens → Replace forwarded *access* tokens (authorization)
- STS Per-Hop JWTs → Authenticate the *calling agent* to the receiving agent (authentication)

**Delegation Chain vs. Actor Chain**

The existing `DelegationManager` and `A2ADelegationTrackerService` track delegation relationships in the database. Uber's actor chain is **embedded in the token** — available to any service that receives the JWT without a database lookup. This enables offline validation and drastically reduces latency at authorization decision points.

---

## 4. Enhancement Themes

### Theme 1 — Centralized Security Token Service (STS)
**Priority:** Critical  
**New Module:** `packages/server/src/modules/sts/`

**What to build:**
- `StsService.mintToken(svid, inboundActorChain, destination)` — the single entry point for all agent token minting
- SVID verification against SPIRE trust bundle (reuse `SpireService`)
- Agent Registry cross-check: confirm `agent_id` is authorized for the presenting workload
- Per-hop JWT: `aud = destination`, `ttl = 300s`, `actor_chain` embedded
- Enforcement: all existing token issuance paths routed through STS
- Audit: every mint logged (workload, agent_id, destination, chain depth)

**Files to create:**
```
packages/server/src/modules/sts/
├── sts.module.ts
├── sts.service.ts           # Core STS logic
├── sts.controller.ts        # POST /v1/sts/token
└── sts.service.spec.ts      # Unit tests
```

**Files to modify:**
- `packages/server/src/modules/gateway/gateway-pipeline.service.ts` — route through STS
- `packages/server/src/modules/transaction-token/transaction-token.service.ts` — delegate authentication to STS
- `packages/shared/src/types/transaction-token.ts` — add `actor_chain` claim type

---

### Theme 2 — Actor Chain JWT Claims
**Priority:** Critical  
**New Module:** `packages/server/src/modules/actor-chain/`

**What to build:**
- `ActorChainService`: serialize/deserialize chains; depth limit (max 10 hops); circular chain detection
- `ActorChainClaim` type: `{sub, spiffe_id, role, timestamp, attestation_level}[]`
- STS embeds actor chain in every issued token
- `AuditService.emit()` extracts actor chain from request JWT and logs full lineage
- Admin console actor chain visualizer: timeline view of hops for any audit event

**Files to create:**
```
packages/server/src/modules/actor-chain/
├── actor-chain.module.ts
├── actor-chain.service.ts        # Chain serialization, validation, depth enforcement
└── actor-chain.service.spec.ts
```

**Files to modify:**
- `packages/shared/src/types/a2a.ts` — add `ActorChainClaim` type
- `packages/shared/src/types/transaction-token.ts` — add `actor_chain` to `TransactionTokenClaims`
- `packages/server/src/modules/a2a/a2a-delegation-tracker.service.ts` — emit chain to STS
- `packages/server/src/modules/audit/audit.service.ts` — extract and log actor chain

---

### Theme 3 — Standardized A2A Client SDK
**Priority:** High  
**New SDK Files:** TypeScript, Python, Go

**What to build:**

*TypeScript:*
- `A2AClient` class with `call(destination, method, params)` — auto-handles STS exchange
- `AsyncLocalStorage`-based context propagation (chain survives async/await boundaries)
- Per-`(agent_id, destination)` token cache with TTL-based refresh (60s before expiry)
- Drop-in interceptors: `A2AAxiosInterceptor`, `A2AFetchMiddleware`

*Python:*
- `A2AClient` using `contextvars.ContextVar` for propagation
- `httpx` and `aiohttp` middleware

*Go:*
- `A2AClient` using `context.Context` for propagation
- `net/http` middleware

**Files to create:**
```
packages/sdk-typescript/src/
└── a2a-client.ts           # Auto-propagating A2A client

packages/sdk-python/agentiam/
└── a2a_client.py           # Python equivalent

packages/sdk-go/agentiam/
└── a2a_client.go           # Go equivalent
```

**Files to modify:**
- `packages/sdk-typescript/src/client.ts` — add actor chain interceptor hook
- `packages/sdk-typescript/src/index.ts` — export `A2AClient`
- `docs/developer/quickstart-typescript.md` — A2AClient usage example
- `docs/developer/quickstart-python.md` — A2AClient usage example

---

### Theme 4 — Dynamic Access Control (DAC) Coordinator
**Priority:** High  
**New Module:** `packages/server/src/modules/dac/`

**What to build:**
- `DacService.evaluate(agentId, resource, action, context)` — aggregates signals, returns decision
- `DacDecision` type: `{decision: ALLOW|DENY|ESCALATE, ttl_seconds, constraints, reason, signals_used}`
- Signal adapters: behavioral anomaly score → DAC risk input; CAEP state → DAC access state; JIT grants → DAC entitlement
- Decision cache: `(agentId, resource, action)` keyed, 30s TTL, invalidated on CAEP signal
- Consolidate: anomaly-suspend → DAC DENY; CIBA trigger → DAC ESCALATE
- DAC signals dashboard in admin console

**Files to create:**
```
packages/server/src/modules/dac/
├── dac.module.ts
├── dac.service.ts                      # Core DAC coordinator
├── dac-signal-aggregator.service.ts    # Signal normalization
├── dac.service.spec.ts                 # Unit tests
└── dto/dac.dto.ts                      # Request/response DTOs
```

**Files to modify:**
- `packages/server/src/modules/behavioral-anomaly/` — emit scores to DAC
- `packages/server/src/modules/ssf/` — emit CAEP signals to DAC
- `packages/server/src/modules/jit-access/` — register active grants with DAC
- `packages/server/src/modules/gateway/gateway-pipeline.service.ts` — DAC evaluation at gateway
- `packages/shared/src/types/` — add `dac.ts` type definitions

---

### Theme 5 — Unified Policy Enforcement Plane (UPEP)
**Priority:** High  
**New Module:** `packages/server/src/modules/upep/`

**What to build:**
- `UpepService.enforce(request: PolicyEvaluationRequest)` — dispatches to backends with priority ordering
- Canonical `PolicyEvaluationRequest` / `PolicyEvaluationResponse` types covering all protocols
- Protocol adapters: `GatewayPolicyAdapter`, `A2APolicyAdapter`, `McpPolicyAdapter`
- Backend registry: OPA, Cedar, AuthZEN as pluggable backends; first DENY wins
- Hot-reload: policy file change → UPEP reloads within 30s (no service restart)
- Business-level control policies: purpose binding, data classification, session limits
- UPEP audit: every decision logged with policy version, inputs hash, outputs, latency
- Unified policy decision dashboard

**Files to create:**
```
packages/server/src/modules/upep/
├── upep.module.ts
├── upep.service.ts                          # Core PEP
├── upep-backend-registry.service.ts         # Plugin registry
├── upep.service.spec.ts                     # Unit tests
└── protocol-adapters/
    ├── gateway-policy.adapter.ts
    ├── a2a-policy.adapter.ts
    └── mcp-policy.adapter.ts
```

**Files to modify:**
- `packages/server/src/modules/policy-engine/` — become UPEP backend
- `packages/server/src/modules/cedar-policy/` — become UPEP backend
- `packages/server/src/modules/authzen/` — UPEP exposed as AuthZEN endpoint
- `packages/server/src/modules/gateway/gateway-pipeline.service.ts` — enforce via UPEP
- `packages/server/src/modules/a2a/a2a.service.ts` — authorize via UPEP

---

### Theme 6 (Bonus) — Agent Mesh Management
**Priority:** Medium  
**New Module:** `packages/server/src/modules/agent-mesh/`

**What to build:**
- Edge event collector: instrument A2A calls and gateway hops
- `AgentMeshService`: directed adjacency graph (5-min sliding window)
- Per-edge metrics: call rate, P50/P95/P99 latency, error rate, token refresh rate
- Circular delegation detection with alerting
- Interactive force-directed graph visualization in admin console (D3.js)
- Prometheus metrics export: `agentiam_mesh_edge_calls_total`, `agentiam_mesh_edge_latency_seconds`

---

## 5. Phase 5 Sprint Plan (10 Sprints, 20 Weeks)

### Overview

| Sprint | Weeks | Theme | Primary Deliverable |
|--------|-------|-------|---------------------|
| **S25** | 49–50 | STS Foundation | SVID-validated per-hop JWT issuance |
| **S26** | 51–52 | Actor Chain Claims | Full lineage embedded in tokens + audit |
| **S27** | 53–54 | A2A SDK (TypeScript) | Auto-propagating TS client |
| **S28** | 55–56 | A2A SDK (Python + Go) | Cross-language SDK + E2E |
| **S29** | 57–58 | DAC Foundation | Live signal aggregation + decision coordinator |
| **S30** | 59–60 | DAC Integration | Gateway, A2A, MCP wired to DAC |
| **S31** | 61–62 | UPEP Foundation | Unified policy abstraction + protocol adapters |
| **S32** | 63–64 | UPEP Integration | Business controls active; cross-protocol consistency |
| **S33** | 65–66 | Agent Mesh | Topology graph + visualization + alerts |
| **S34** | 67–68 | Integration + Gate | E2E validation + performance + security review |

**Team:** 6 engineers, 1 security architect, 1 PM, 1 QA lead  
**Velocity:** ~40 SP/sprint (Fibonacci scale)  
**Methodology:** Agile Scrum; phase gate review at Sprint 34

---

### Sprint 25 (Weeks 49–50) — STS Foundation

**Theme:** Stand up the dedicated Security Token Service; SVID→AgentID binding before any token is minted

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 25.1 | Create `sts` module: `StsModule`, `StsService`, `StsController`; `POST /v1/sts/token` endpoint | L2/L5 | 5 | Module loads; endpoint returns 501; registered in `AppModule` |
| 25.2 | SVID validation: agent presents workload SVID; STS verifies signature against SPIRE trust bundle | L3/L5 | 8 | Valid SVID accepted; expired/tampered SVID → 401; SPIRE bundle fetched at startup |
| 25.3 | Agent Registry cross-check: STS validates `agent_id` is authorized on the presenting workload | L1/L5 | 8 | Unauthorized `agent_id` → 403; authorized → proceeds; registry lookup < 5ms (Redis-cached) |
| 25.4 | Per-hop JWT issuance: `aud` = destination SPIFFE ID; `ttl` = 300s; signed with STS key | L5 | 8 | JWT issued with correct claims; audience-scoped; 5-min TTL; verifiable with STS JWKS endpoint |
| 25.5 | STS JWKS endpoint: `GET /v1/sts/.well-known/jwks.json` for token consumers | L5 | 3 | JWKS returns current signing key; rotatable via config |
| 25.6 | Gateway integration: `GatewayPipelineService` calls STS instead of issuing tokens directly | L5 | 5 | All gateway-proxied requests use STS-issued per-hop JWTs; old direct path disabled |
| 25.7 | STS audit logging: every mint logged (`workload`, `agent_id`, `destination`, `chain_depth`) | L7 | 3 | Audit entries in standard format; queryable by `agent_id` and `destination` |
| 25.8 | Unit + integration tests for STS (≥ 90% coverage) | — | 5 | All validation paths tested; SPIRE mock; registry mock; CI green |

**Sprint Velocity Target: 45 SP**

**Definition of Done — Sprint 25:**
- [ ] STS accepts SVID, validates against Agent Registry, issues per-hop JWTs
- [ ] Gateway routes all token minting through STS
- [ ] SVID→AgentID binding enforced; unauthorized workloads cannot impersonate agents
- [ ] JWKS endpoint serving for token verification
- [ ] Full audit trail per token issuance

---

### Sprint 26 (Weeks 51–52) — Actor Chain JWT Claims

**Theme:** Embed full actor chain in every STS-issued token; propagate through audit system

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 26.1 | Define `ActorChainClaim` type in `@agentiam/shared`: `{sub, spiffe_id, role, timestamp, attestation_level}[]` | L6 | 3 | Type exported; validated by class-validator decorators; Zod schema generated |
| 26.2 | `ActorChainService`: serialize/deserialize; max depth enforcement (10 hops); circular detection | L6 | 5 | Circular chains rejected; depth > 10 → `ChainDepthExceededError`; round-trip serialization correct |
| 26.3 | STS: accept inbound token, extract prior actor chain, append current agent, embed in issued JWT | L5 | 8 | STS reads `actor_chain` from inbound JWT; appends; issued token contains full chain |
| 26.4 | STS cold-start: when no inbound token (human-initiated), start chain with human identity (Keycloak sub claim) | L5 | 3 | Human-originated requests start chain with human `sub`; no `actor_chain` in first-hop token treated as chain start |
| 26.5 | `AuditService.emit()`: extract `actor_chain` from request JWT via `Request` interceptor; log full lineage | L7 | 5 | All existing `emit()` calls automatically log actor chain; no call-site changes needed |
| 26.6 | `A2ADelegationTrackerService`: feed actor chain to STS on task submission; read result chain | L6/L7 | 5 | A2A tasks carry chain through STS exchange; delegation tracker records both submitted and returned chains |
| 26.7 | Admin console: actor chain visualizer — expand any audit event → timeline of hops with agent details | L7 | 5 | UI renders chain for any event; expandable hop cards; links to agent registry entry |
| 26.8 | E2E test: 3-hop chain (human → orchestrator-agent → sub-agent) — verify chain in all tokens and audit | — | 5 | Chain assembled correctly hop-by-hop; all audit entries show full lineage; no data loss across async calls |

**Sprint Velocity Target: 39 SP**

**Definition of Done — Sprint 26:**
- [ ] Every STS-issued token embeds full `actor_chain` claim
- [ ] Circular chains and depth > 10 rejected by `ActorChainService`
- [ ] Audit trail logs full lineage without additional database joins
- [ ] Admin console visualizes hop-by-hop chain for any audit event

---

### Sprint 27 (Weeks 53–54) — Standardized A2A Client SDK (TypeScript)

**Theme:** Zero-effort actor chain propagation for TypeScript agent developers

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 27.1 | Design and document `A2AClient` API: `client.call(destination, method, params)` | — | 3 | API design documented in ADR-006; reviewed by team |
| 27.2 | Implement `A2AClient` TypeScript class; `AsyncLocalStorage` context propagation | L5 | 8 | Chain propagates across `await` boundaries; isolated per request (no cross-request leakage) |
| 27.3 | STS token caching: cache per `(agent_id, destination)` keyed; refresh 60s before TTL expiry | L5 | 5 | No redundant STS calls for same destination within window; cache miss triggers STS call; eviction logged |
| 27.4 | `A2AAxiosInterceptor`: attach STS token + actor chain header to all axios requests automatically | L5 | 3 | Existing axios code only needs `A2AAxiosInterceptor.use(axiosInstance)` to gain auto-propagation |
| 27.5 | `A2AFetchMiddleware`: same for native `fetch` API | L5 | 3 | Works with Node.js 20 native fetch; no polyfill required |
| 27.6 | Error handling: STS failure → retry 3× exponential backoff → `StsExchangeError` (never silent omission) | L5 | 3 | Retry behavior verified; permanent STS failure propagates as 403; `fetch`/axios calls never sent without valid token |
| 27.7 | Update `docs/developer/quickstart-typescript.md`: A2AClient example replacing manual chain handling | — | 3 | Before/after comparison shown; working code example; links to SDK reference |
| 27.8 | Unit tests + CI integration for A2AClient (≥ 90% coverage) | — | 5 | All paths tested; STS mock; async isolation verified; CI green |

**Sprint Velocity Target: 33 SP**

**Definition of Done — Sprint 27:**
- [ ] TypeScript `A2AClient` handles STS exchange transparently
- [ ] Actor chain propagates across `AsyncLocalStorage` contexts
- [ ] Drop-in `A2AAxiosInterceptor` and `A2AFetchMiddleware` require no call-site changes
- [ ] Quickstart updated with A2AClient example

---

### Sprint 28 (Weeks 55–56) — Standardized A2A Client SDK (Python & Go)

**Theme:** Extend auto-propagating SDK to Python and Go agent runtimes; cross-language E2E

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 28.1 | Python `A2AClient` using `contextvars.ContextVar` for propagation | L5 | 8 | Chain propagates across `asyncio` task boundaries; test with `asyncio.gather` concurrency |
| 28.2 | Python `httpx` middleware: `A2AHttpxTransport` | L5 | 3 | Drop-in for `httpx.AsyncClient(transport=A2AHttpxTransport())` |
| 28.3 | Python `aiohttp` middleware: `A2AAiohttpMiddleware` | L5 | 3 | Drop-in for `aiohttp.ClientSession` |
| 28.4 | Update `docs/developer/quickstart-python.md` with A2AClient examples | — | 2 | Before/after shown; example runs; SDK reference linked |
| 28.5 | Go `A2AClient` using `context.Context` propagation | L5 | 8 | Chain propagates via standard Go context; goroutine-safe |
| 28.6 | Go `net/http` middleware: `A2ARoundTripper` | L5 | 3 | Drop-in `http.Client{Transport: a2a.NewRoundTripper(baseRT)}` |
| 28.7 | Cross-language E2E test: TS orchestrator → Python sub-agent → Go tool | — | 5 | Actor chain spans all three runtimes; each hop validated at STS; audit shows full 3-language chain |
| 28.8 | SDK versioning: bump packages to v2.0.0; CHANGELOG documents breaking actor-chain changes | — | 2 | npm, PyPI, go.mod at v2.0.0; CHANGELOG.md authored |

**Sprint Velocity Target: 34 SP**

**Definition of Done — Sprint 28:**
- [ ] Python and Go A2AClients auto-propagate actor chains
- [ ] Cross-language 3-hop E2E test passes in CI
- [ ] All SDK packages at v2.0.0 with migration notes in CHANGELOG

---

### Sprint 29 (Weeks 57–58) — Dynamic Access Control Foundation

**Theme:** Build the DAC coordinator; aggregate live signals into real-time ALLOW/DENY/ESCALATE decisions

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 29.1 | Define `DacDecision` in `@agentiam/shared`: `{decision, ttl_seconds, constraints, reason, signals_used}` | L6 | 3 | Type exported; `decision` is `'ALLOW' | 'DENY' | 'ESCALATE'`; Zod schema validates |
| 29.2 | `DacService.evaluate(agentId, resource, action, context)` — deterministic decision from signals | L6 | 8 | Returns in < 10ms P99 (with cold signals); decision logged to audit; deterministic for same inputs |
| 29.3 | Anomaly signal adapter: `BehavioralAnomalyService` publishes score to `DacSignalAggregator` | L6/L7 | 5 | Score normalized to [0.0–1.0]; threshold for DENY configurable per risk tier; score cached in Redis |
| 29.4 | CAEP signal adapter: CAEP events (token_revoked, session_revoked, credential_change) push state to DAC | L6/L7 | 5 | CAEP events arrive via SSF; DAC state updated within 1s; DENY returned for revoked sessions |
| 29.5 | JIT signal adapter: active JIT grants register entitlements with DAC; expiry auto-removes | L6 | 5 | DAC ALLOW includes JIT-granted permissions when grant is active; expired grant → DAC re-evaluates without |
| 29.6 | DAC decision cache: `(agentId, resource, action)` keyed, 30s TTL; CAEP invalidation within 1s | L6 | 5 | Cache hit rate > 80% under normal load; CAEP signal clears entry immediately |
| 29.7 | Replace `BehavioralAnomalyService` auto-suspend with DAC DENY constraint | L7 | 3 | Same observable behavior (agent suspended on anomaly); suspension now a DAC constraint; anomaly service no longer calls suspend directly |
| 29.8 | Unit tests + performance test: DAC at 1000 RPS (target P99 < 10ms) | — | 5 | All decision paths unit-tested; load test confirms P99 target; CI green |

**Sprint Velocity Target: 39 SP**

**Definition of Done — Sprint 29:**
- [ ] DAC evaluates ALLOW/DENY/ESCALATE from live signal aggregation
- [ ] Anomaly, CAEP, JIT signals feed into DAC signal aggregator
- [ ] DAC cache maintains P99 < 10ms at 1000 RPS
- [ ] Anomaly auto-suspend consolidated into DAC; no more direct wiring

---

### Sprint 30 (Weeks 59–60) — DAC Integration & Dashboard

**Theme:** Wire DAC into all enforcement points; build operational visibility

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 30.1 | Gateway integration: `GatewayPipelineService` calls `DacService.evaluate()` before forwarding | L5/L6 | 8 | All gateway requests DAC-evaluated; DENY → 403; ESCALATE → CIBA initiated; ALLOW → forward |
| 30.2 | A2A integration: task submission calls `DacService.evaluate()` before task token issuance | L6 | 5 | A2A tasks pre-authorized by DAC; DENY rejects task with 403; audit entry includes DAC decision |
| 30.3 | MCP integration: tool invocation path calls `DacService.evaluate()` | L6 | 5 | MCP tool calls DAC-checked; ESCALATE → CIBA before tool execution |
| 30.4 | Replace CIBA trigger in gateway with DAC ESCALATE path | L6 | 3 | Gateway no longer triggers CIBA directly; CIBA initiated only on DAC ESCALATE; single escalation path |
| 30.5 | DAC signals dashboard: per-agent current decision, contributing signals, 30-day decision history | L7 | 8 | Dashboard renders real-time DAC state per agent; signals panel shows contributing factors; history filterable by time/decision |
| 30.6 | Admin DAC override API: `POST /v1/dac/overrides` — force ALLOW/DENY with reason + TTL | L8 | 5 | Override persisted with admin identity; expires after TTL; audit entry logged; dashboard shows active overrides |
| 30.7 | E2E test: anomaly → DAC DENY → admin override ALLOW → DAC ALLOW → anomaly clears → DAC ALLOW normal | — | 3 | Full flow verified; all audit entries present; dashboard shows correct state at each transition |

**Sprint Velocity Target: 37 SP**

**Definition of Done — Sprint 30:**
- [ ] DAC integrated at gateway, A2A, and MCP enforcement points
- [ ] Single CIBA escalation path (all via DAC ESCALATE)
- [ ] DAC dashboard shows real-time state + 30-day history
- [ ] Admin override API functional with TTL and full audit trail

---

### Sprint 31 (Weeks 61–62) — Unified Policy Enforcement Plane Foundation

**Theme:** Build the UPEP abstraction layer; register OPA, Cedar, AuthZEN as backends

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 31.1 | Define canonical `PolicyEvaluationRequest` / `PolicyEvaluationResponse` in `@agentiam/shared` | L8 | 3 | Types cover all protocol inputs (actor chain, resource, action, context); validated by Zod |
| 31.2 | `UpepService.enforce(request)`: dispatch to backends with priority ordering; first DENY wins | L8 | 8 | Correct ordering: 1=OPA, 2=Cedar, 3=AuthZEN; ALLOW requires all backends to allow; < 20ms P99 |
| 31.3 | OPA backend adapter: translate `PolicyEvaluationRequest` → OPA input; translate OPA output → `PolicyEvaluationResponse` | L8 | 5 | Existing OPA policies work without modification; pass-through verified |
| 31.4 | Cedar backend adapter: translate to Cedar authorization request | L8 | 5 | Existing Cedar policies work; adapter tested independently |
| 31.5 | AuthZEN backend adapter: translate to AuthZEN `access-evaluation` request | L8 | 5 | AuthZEN API compliant; external PDP interoperation verified |
| 31.6 | Backend registry: `UpepBackendRegistryService`; hot-reload on policy file change (< 30s) | L8 | 5 | Policy file updated → OPA/Cedar/AuthZEN reload without service restart; reload event logged |
| 31.7 | UPEP audit: every decision logged (policy version, input hash, output, latency, backend decisions) | L7/L9 | 3 | Audit records consistent with existing format; policy version and input hash enables compliance evidence |
| 31.8 | UPEP performance test: 3 backends at 500 RPS (target P99 < 20ms) | — | 3 | Benchmark report generated; target met or optimization backlog item created |

**Sprint Velocity Target: 37 SP**

**Definition of Done — Sprint 31:**
- [ ] UPEP dispatches to OPA, Cedar, AuthZEN as pluggable backends
- [ ] First DENY wins; unanimous ALLOW required for access
- [ ] Hot-reload on policy update (< 30s)
- [ ] Every UPEP decision logged with policy version and input hash

---

### Sprint 32 (Weeks 63–64) — UPEP Integration & Business-Level Controls

**Theme:** Wire UPEP into all protocols; express Uber-style business-level controls as UPEP policies

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 32.1 | Protocol adapters: `GatewayPolicyAdapter`, `A2APolicyAdapter`, `McpPolicyAdapter` | L8 | 8 | Each adapter maps protocol-specific context to canonical `PolicyEvaluationRequest`; unit tested |
| 32.2 | Migrate gateway policy calls to UPEP (remove all direct OPA/Cedar calls from gateway) | L8 | 8 | `GatewayPipelineService` has zero direct backend calls; gateway linting rule added to CI |
| 32.3 | Migrate A2A policy evaluation to UPEP | L8 | 5 | A2A task authorization flows through UPEP; cross-protocol consistency verifiable |
| 32.4 | Migrate MCP tool authorization to UPEP | L8 | 5 | MCP tool scope validation via UPEP `McpPolicyAdapter` |
| 32.5 | Business-level OPA/Rego policies: purpose-binding enforcement; data-classification limits; session financial caps | L8 | 8 | Purpose mismatch → DENY; PHI access by non-healthcare agent → DENY; session spend > threshold → DENY |
| 32.6 | Cross-protocol consistency test suite: same agent + action evaluated via gateway, A2A, MCP paths | — | 5 | Identical inputs → identical `PolicyEvaluationResponse`; test parameterized across all three adapters |
| 32.7 | Unified UPEP decision dashboard: cross-protocol decision timeline; filter by agent, protocol, policy version | L7 | 3 | Dashboard renders; drill-down shows policy version, inputs (hashed), backend decisions; exportable |

**Sprint Velocity Target: 42 SP**

**Definition of Done — Sprint 32:**
- [ ] Gateway, A2A, MCP enforce via UPEP (zero direct backend calls)
- [ ] Business-level control policies active (purpose, classification, session limits)
- [ ] Cross-protocol consistency verified: same inputs → same decision across all protocols
- [ ] Unified policy decision dashboard operational

---

### Sprint 33 (Weeks 65–66) — Agent Mesh Management

**Theme:** Topology visibility and health management for the AI Agent Mesh

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 33.1 | Edge event instrumentation: A2A calls and gateway hops emit `MeshEdgeEvent {from, to, latency, status}` | L7 | 5 | Events emitted per call; stored in `agent_mesh_edges` time-series table; < 1ms overhead |
| 33.2 | `AgentMeshService`: maintain directed adjacency graph from 5-min sliding window of edge events | L7 | 8 | Graph refreshed every 30s; stale edges expire; `GET /v1/mesh/topology` returns adjacency list |
| 33.3 | Per-edge metrics: `GET /v1/mesh/metrics` — call rate, P50/P95/P99 latency, error rate, token refresh rate | L7 | 5 | Metrics accurate to within 1 refresh cycle; Prometheus scrape endpoint `GET /v1/mesh/prometheus` |
| 33.4 | Circular delegation detection: DFS cycle detection on each graph refresh; alert on cycle found | L7 | 5 | Cycle detected within 1 refresh (≤ 30s); `MeshCircularDelegationAlert` emitted to SSF; admin notified |
| 33.5 | Admin console mesh visualization: D3.js force-directed graph; node click → agent detail; edge hover → metrics | L7 | 8 | Visualization renders with real graph data; updates within 30s of topology change; < 3s initial render |
| 33.6 | Mesh anomaly detection: edges with 3× baseline call rate or P99 > 500ms trigger behavioral alert | L7 | 3 | Edge-level anomalies surfaced in dashboard; linked to `BehavioralAnomalyService` alert feed |
| 33.7 | Orphaned mesh node detection: agent with no inbound edges and no recent activity → orphan alert | L4 | 3 | Orphaned agents flagged in mesh view; linked to existing `OrphanDetectionEvent` workflow |

**Sprint Velocity Target: 37 SP**

**Definition of Done — Sprint 33:**
- [ ] Mesh topology graph built from live agent interactions
- [ ] Circular delegation detected and SSF alert emitted within 30s
- [ ] Per-edge latency and error metrics in Prometheus format
- [ ] Interactive D3.js mesh visualization in admin console
- [ ] Edge-level anomalies and orphaned node detection active

---

### Sprint 34 (Weeks 67–68) — Integration, Performance Hardening & Phase 5 Gate

**Theme:** End-to-end validation of all Uber-pattern enhancements; production performance at scale; gate review

| # | Task | AIMS Layer | SP | Acceptance Criteria |
|---|------|-----------|-----|---------------------|
| 34.1 | **5-hop actor chain E2E**: human → orchestrator → analyzer → summarizer → tool; STS, actor chain, DAC, UPEP, mesh all active | All | 13 | Full chain executes end-to-end; every JWT contains correct `actor_chain`; DAC evaluates each hop; UPEP consistent; mesh graph shows all 4 edges |
| 34.2 | STS performance hardening: SPIRE connection pooling; Agent Registry lookup cache (5-min TTL per SVID); 3-replica horizontal scale | L5 | 5 | STS P99 < 10ms at 5000 RPS on 3 replicas; cache hit rate > 95%; replica addition/removal transparent |
| 34.3 | A2A SDK concurrency test: 1000 concurrent agents calling STS exchange simultaneously | L5 | 5 | No actor chain corruption under concurrency; `AsyncLocalStorage` isolation verified per-request; P99 < 50ms |
| 34.4 | UPEP performance: 3 backends at 2000 RPS (target P99 < 20ms) | L8 | 3 | Benchmark report; target met; bottleneck profile if missed |
| 34.5 | Security review: adversarial actor chain injection; SVID spoofing attempt; DAC signal poisoning; replay attack on per-hop JWT | L5 | 8 | All attack vectors blocked; security report generated; no critical/high findings unresolved |
| 34.6 | Documentation update: `docs/developer/architecture-guide.md` updated with Uber-pattern section; ADR-004 (STS), ADR-005 (UPEP), ADR-006 (A2AClient) authored | — | 3 | Architecture guide updated; 3 ADRs merged to main; changes link to this document |
| 34.7 | **Phase 5 Gate Review**: demo all 5 enhancement themes; NFR verification; stakeholder sign-off | — | 2 | All Phase 5 Definition of Done criteria met; production readiness confirmed by security architect |

**Sprint Velocity Target: 39 SP**

**Definition of Done — Phase 5:**
- [ ] **STS**: per-hop JWTs with SVID→AgentID binding; sole mint authority; P99 < 10ms at 5000 RPS
- [ ] **Actor Chain**: embedded in all tokens; full lineage in audit without DB joins; circular detection
- [ ] **A2A SDK**: auto-propagating clients in TypeScript, Python, Go; v2.0.0 released
- [ ] **DAC**: unified coordinator combining anomaly, CAEP, JIT; ALLOW/DENY/ESCALATE; P99 < 10ms
- [ ] **UPEP**: consistent cross-protocol enforcement; business controls active; P99 < 20ms at 2000 RPS
- [ ] **Mesh**: topology graph; circular delegation alerts; interactive admin visualization
- [ ] **Security**: all adversarial tests passed; no unresolved high/critical findings

---

## 6. Architecture Diagrams

### 6.1 Enhanced 3-Layer Architecture (Post Phase 5)

```
╔════════════════════════════════════════════════════════════════╗
║           UNIFIED POLICY ENFORCEMENT PLANE (UPEP)             ║
║  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐  ║
║  │  OPA Backend │ │ Cedar Backend│ │  AuthZEN Backend     │  ║
║  └──────────────┘ └──────────────┘ └──────────────────────┘  ║
║     Business rules · Purpose binding · Data classification    ║
╠════════════════════════════════════════════════════════════════╣
║              DYNAMIC ACCESS CONTROL (DAC)                     ║
║  ┌─────────────┐ ┌─────────────┐ ┌────────────────────────┐  ║
║  │  Anomaly    │ │    CAEP     │ │   JIT Grant State      │  ║
║  │  Score      │ │   Signals   │ │   & Risk Tier          │  ║
║  └─────────────┘ └─────────────┘ └────────────────────────┘  ║
║            ALLOW / DENY / ESCALATE decisions                  ║
╠════════════════════════════════════════════════════════════════╣
║          IDENTITY & TRUST FOUNDATION                          ║
║  ┌─────────────────────────────────────────────────────────┐  ║
║  │    Security Token Service (STS)                         │  ║
║  │    SVID → Agent Registry → Per-Hop JWT + Actor Chain   │  ║
║  └─────────────────────────────────────────────────────────┘  ║
║  ┌──────────────┐ ┌───────────────┐ ┌──────────────────────┐  ║
║  │ Agent Mesh   │ │  A2A Client   │ │  SPIRE/SPIFFE        │  ║
║  │ (Topology)   │ │  SDK (Auto)   │ │  Workload Identity   │  ║
║  └──────────────┘ └───────────────┘ └──────────────────────┘  ║
╚════════════════════════════════════════════════════════════════╝
```

### 6.2 STS Token Exchange Flow

```
Agent Workload
    │
    │ 1. Present SVID
    ▼
 ┌─────┐
 │ STS │──2. Verify SVID──► SPIRE Trust Bundle
 │     │
 │     │──3. Check agent_id──► Agent Registry (Redis cache)
 │     │
 │     │ 4. Mint per-hop JWT:
 │     │    - aud = destination
 │     │    - ttl = 300s
 │     │    - actor_chain = [prev_chain + this_agent]
 └─────┘
    │
    │ 5. Return JWT
    ▼
Agent Workload ──[per-hop JWT]──► Destination Agent/Service
```

### 6.3 Actor Chain Propagation

```
Request Flow:                         actor_chain in JWT:

human (alice@uber.com)                []  (no token yet)
    │
    ▼
[STS mint]
    │
    ▼
Orchestrator Agent ──────────────────► [{alice, engineer}]
    │
    ▼
[STS mint - appends orchestrator]
    │
    ▼
Analyzer Agent ──────────────────────► [{alice, engineer},
    │                                    {orchestrator, agent}]
    ▼
[STS mint - appends analyzer]
    │
    ▼
Tool (Investigation DB) ─────────────► [{alice, engineer},
                                         {orchestrator, agent},
                                         {analyzer, agent}]
```

---

## 7. Verification Strategy

### 7.1 Per-Sprint Gates

Each sprint must pass before the next begins:
- Unit test coverage ≥ 90% on new code
- Integration tests against Docker Compose stack
- Performance benchmark meets stated P99 target
- No new high/critical security findings from Semgrep/Trivy in CI

### 7.2 Phase 5 Gate Tests

**Test 1 — 5-Hop Actor Chain E2E**

```bash
npm run test:e2e -- --spec=actor-chain-5-hop
```

Asserts:
- Every JWT in the chain contains `actor_chain` with all actors up to that hop
- `audit_events` for all hops link via shared `correlation_id`
- Final tool can reconstruct full lineage from its JWT alone (no DB query)

**Test 2 — STS Load Test**

```bash
npm run load-test:sts -- --rps=5000 --duration=60s --replicas=3
```

Asserts:
- P99 latency < 10ms with SVID mocking
- No token minting for unauthorized SVID→agent_id combinations
- Cache hit rate > 95% logged in test output

**Test 3 — Cross-Protocol UPEP Consistency**

```bash
npm run test:e2e -- --spec=upep-cross-protocol
```

Asserts:
- Same `{agentId, resource, action}` triple produces identical `PolicyEvaluationResponse` via gateway, A2A, and MCP entry points
- Test parameterized across 10 representative policy scenarios

**Test 4 — DAC Signal Integration**

```bash
npm run test:e2e -- --spec=dac-signal-integration
```

Asserts:
- Anomaly score 0.8+ → DAC returns `DENY` within 30s of score update
- CAEP `token_revoked` signal → DAC cache cleared, `DENY` returned within 1s
- JIT grant active → DAC ALLOW includes granted permissions
- JIT grant expired → DAC re-evaluates without granted permissions

**Test 5 — Mesh Circular Delegation Alert**

```bash
npm run test:e2e -- --spec=mesh-circular-detection
```

Asserts:
- Configure A→B→C→A delegation pattern
- `MeshCircularDelegationAlert` SSF event emitted within 60s
- Admin console shows cycle visualization

### 7.3 Regression Coverage

All existing Phase 1–4 E2E tests must continue to pass after Phase 5 changes. The gateway pipeline, transaction tokens, CIBA, delegation chains, and audit trail behavior must be semantically identical (STS and UPEP are additive, not replacements).

---

## 8. Effort & Team Summary

### Story Points by Theme

| Theme | Sprints | Total SP | Complexity |
|-------|---------|----------|------------|
| STS Foundation (S25) | 1 | 45 | High — SPIRE integration, security-critical |
| Actor Chain Claims (S26) | 1 | 39 | High — Token format change; backward compat |
| A2A SDK TypeScript (S27) | 1 | 33 | Medium — New library; async propagation |
| A2A SDK Python + Go (S28) | 1 | 34 | Medium — Porting + cross-language E2E |
| DAC Foundation (S29) | 1 | 39 | High — Signal aggregation; real-time decisions |
| DAC Integration (S30) | 1 | 37 | Medium — Integration work; dashboard |
| UPEP Foundation (S31) | 1 | 37 | High — Backend registry; hot-reload |
| UPEP Integration (S32) | 1 | 42 | Medium — Adapters; policy authoring |
| Agent Mesh (S33) | 1 | 37 | Medium — Graph algorithms; D3.js |
| Integration + Gate (S34) | 1 | 39 | High — Security review; E2E; load test |
| **TOTAL** | **10** | **382** | — |

### New Modules & Files Created

| Category | Files |
|----------|-------|
| New NestJS modules | `sts/`, `actor-chain/`, `dac/`, `upep/`, `agent-mesh/` |
| SDK additions | `a2a-client.ts`, `a2a_client.py`, `a2a_client.go` |
| Shared types | `dac.ts`, extended `a2a.ts`, `transaction-token.ts` |
| Architecture Decision Records | ADR-004 (STS), ADR-005 (UPEP), ADR-006 (A2AClient) |
| Documentation | Architecture guide section; 3 quickstart updates |
| Tests | ≥ 5 new E2E specs; unit tests per module |

### Team Allocation

| Role | Sprints | Focus |
|------|---------|-------|
| Senior Engineer (2×) | S25–S28 | STS, Actor Chain, A2A SDK |
| Senior Engineer (2×) | S29–S32 | DAC, UPEP |
| Frontend Engineer | S26, S30, S33 | Admin console: chain visualizer, DAC dashboard, mesh graph |
| DevOps / Platform Engineer | S25, S34 | SPIRE integration, load testing, k8s scaling |
| Security Architect | S25, S34 | STS design review, security adversarial testing |
| QA Lead | S26–S34 | E2E test authoring, cross-protocol consistency, gate validation |

---

## 9. References

| Source | URL |
|--------|-----|
| Uber Blog: Solving the Agent Identity Crisis | https://www.uber.com/us/en/blog/solving-the-agent-identity-crisis/ |
| IETF draft-klrc-aiagent-auth-00 | https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth-00/ |
| IETF draft-ietf-oauth-transaction-tokens-07 | https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/ |
| IETF draft-ietf-oauth-identity-chaining-08 | https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-chaining/ |
| IETF draft-ietf-wimse-arch-07 | https://datatracker.ietf.org/doc/draft-ietf-wimse-arch/ |
| Agentic JWT: Delegation Protocol (arXiv:2509.13597) | https://arxiv.org/html/2509.13597v1 |
| SPIFFE / SPIRE | https://spiffe.io |
| OpenID Foundation Agentic AI Whitepaper | https://arxiv.org/abs/2510.25819 |
| Existing AgentIAM Sprint Plan (48 Weeks) | `AgentIAM-Sprint-Implementation-Plan-48-Weeks.md` |
| Existing AgentIAM PRD v2.0 | `PRD-IAM-for-AI-Agents-v2.0-IETF-Aligned.md` |

---

*Document generated: May 2026*  
*Repository: AgentIAM / branch `claude/agent-identity-enhancement-7XMIf`*  
*Session: https://claude.ai/code/session_012BroCfYU7EK4mY6JpSnjis*
