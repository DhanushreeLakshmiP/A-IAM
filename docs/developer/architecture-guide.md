# AgentIAM Architecture Guide

*Sprint 24 Task 24.3 — Developer Documentation*  
*Updated: Sprint 34 Task 34.6 — Phase 5 Uber-Pattern Enhancements*

This guide describes the AgentIAM system architecture, AIMS layer implementation,
and key design decisions. For standards references, see the PRD Section 2
(Normative Standards Foundation).

Phase 5 (Sprints 25–34) extends the platform with five Uber-pattern enhancements
inspired by the Uber Engineering Blog ("Solving the Agent Identity Crisis"). See
[Section 10 — Phase 5 Uber-Pattern Architecture](#10-phase-5-uber-pattern-architecture)
for the complete Phase 5 description.

---

## 1. AIMS Stack Implementation

AgentIAM implements the full nine-layer Agent Identity Management System (AIMS)
conceptual model from IETF draft-klrc-aiagent-auth-00.

| Layer | Component | Module | Endpoints |
|-------|-----------|--------|-----------|
| L1 — Identifier | Agent Registry | `agent-registry` | `POST /v1/agents`, `GET /v1/agents` |
| L2 — Credentials | Credential Manager | `credential-manager` | `GET /v1/agents/{id}/credentials` |
| L3 — Attestation | Attestation Engine | `attestation` | `POST /v1/attestation/verify` |
| L4 — Provisioning | SPIRE Integration | `spire`, `provisioning` | `POST /v1/provisioning/provision` |
| L5 — Authentication | mTLS + WPT + Gateway | `mtls-auth`, `wpt`, `gateway` | `POST /v1/wpt/verify`, `POST /v1/gateway/proxy` |
| L6 — Authorization | OAuth + TxTokens + CIBA | `oauth-authorization`, `transaction-token`, `ciba`, `delegation-manager` | `POST /v1/txn-tokens`, `POST /v1/ciba/auth` |
| L7 — Observability | SSF + Anomaly + Audit | `ssf`, `behavioral-anomaly`, `audit`, `forensic` | `POST /v1/ssf/signals`, `GET /v1/audit/trail` |
| L8 — Policy | OPA + Cedar + AuthZEN | `policy-engine`, `cedar-policy`, `authzen` | `POST /v1/policy/evaluate` |
| L9 — Compliance | Compliance + Phase Gate | `compliance`, `phase4-gate` | `GET /v1/compliance/reports` |

---

## 2. Core Architectural Principles

### 2.1 Agents Are Workloads (IETF draft Section 3)

AI agents receive WIMSE/SPIFFE workload identities, not human-user identities
or generic service accounts. Every agent gets exactly one WIMSE identifier:

```
spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>
```

Example: `spiffe://agentiam.example.com/finance/ops/invoice-processor/prod-01`

### 2.2 Zero Trust by Default

Every agent interaction requires fresh authentication and authorization. No
implicit trust based on:
- Network location (VPC, namespace, cluster)
- Prior session or cached credentials
- Parent agent identity
- Agent registration status alone

### 2.3 Transaction-Scoped Authorization

Access tokens are exchanged for Transaction Tokens (draft-ietf-oauth-transaction-tokens)
at trust domain boundaries. Transaction Tokens are:
- **Downscoped** — narrower permissions than the original access token
- **Transaction-bound** — non-reusable as access tokens
- **Short-lived** — typically 5-minute TTL
- **Enriched** — carry caller context, transaction ID, attestation state

```
Agent → Gateway → [Token Exchange] → Transaction Token → Downstream Service
```

### 2.4 Human Accountability Chain

Every autonomous action is traceable to a human sponsor through a verifiable
delegation chain. The audit trail includes:

- Authenticated agent SPIFFE identifier
- Human sponsor ID and organization
- Delegated subject (user/system) when present
- Resource and action requested
- Authorization decision and policy version
- Attestation state at time of decision
- Transaction/correlation ID across the full chain

---

## 3. Authentication Flow

```
┌─────────────────────────────────────────────────────────────────┐
│                      Authentication Layers                       │
│                                                                  │
│  Transport Layer (AIMS L5):                                      │
│    mTLS with X.509-SVID (issued by SPIRE, auto-rotated ≤1h TTL) │
│                                                                  │
│  Application Layer (AIMS L5):                                    │
│    WIMSE Proof Token (WPT) — signed JWT bound to the HTTP        │
│    request, carrying: aud, exp, jti, wth (WIT hash)             │
│    → Proof-of-possession, not bearer semantics                   │
│                                                                  │
│  HTTP Message Signatures (AIMS L5 — Phase 4):                   │
│    End-to-end authentication integrity through intermediaries    │
└─────────────────────────────────────────────────────────────────┘
```

---

## 4. Authorization Flow

### 4.1 Three Authorization Scenarios (FR-6)

**User-Delegated (Authorization Code Grant)**
```
User → Browser → Keycloak → Authorization Code
→ Agent exchanges code for access token (delegated on behalf of user)
```

**Agent-Autonomous (Client Credentials / JWT Grant)**
```
Agent → Keycloak (via SPIFFE SVID) → Access Token
(No user interaction; agent authenticates with cryptographic credential)
```

**Agent as Protected Resource**
```
Calling System → Gateway → [Validates agent identity claim]
→ Agent serves requests with its own identity as the protected resource
```

### 4.2 Transaction Token Flow (FR-7)

```
1. Agent receives access token (OAuth client credentials or delegated)
2. Agent calls Tool/Service via Agent Identity Gateway
3. Gateway exchanges access token for Transaction Token:
   POST /v1/txn-tokens
   {
     "subject_token": "<access_token>",
     "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
     "transaction_details": {
       "purpose": "invoice-processing",
       "caller_ip": "10.0.1.42",
       "unique_txn_id": "txn-abc123"
     }
   }
4. Tool receives Transaction Token (downscoped, non-reusable)
5. Tool MUST NOT forward the Token further — issues new TxToken if needed
```

### 4.3 CIBA Flow (FR-9)

```
1. Agent attempts high-risk action (e.g., >$100K transaction)
2. Risk policy triggers CIBA escalation
3. Gateway sends backchannel auth request to Keycloak:
   POST /backchannel/auth?login_hint=sponsor@example.com&scope=approve:payment
4. Keycloak sends push notification to human sponsor's mobile device
5. Sponsor approves (or denies) on device
6. Gateway polls Keycloak for authorization; receives approval token
7. Agent action proceeds with CIBA-bound authorization token
```

---

## 5. Cross-Domain Authorization (FR-8)

For agents accessing resources protected by external authorization servers:

```
1. Agent holds access token from home domain (agentiam.example.com)
2. Agent needs access to partner domain (partner.example.com)
3. Identity Chaining flow (draft-ietf-oauth-identity-chaining-08):
   POST partner.example.com/token
   {
     "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
     "assertion": "<JWT auth grant signed by home domain>",
     "scope": "read:reports"
   }
4. Partner AS validates JWT grant → issues scoped access token
5. Agent uses partner token for resource access
```

---

## 6. Observability Architecture

### 6.1 OpenID SSF (FR-11)

All system participants subscribe to the SSF Hub:
- **CAEP signals**: session_revoked, token_claims_change, session_present
- **RISC signals**: account_disabled, identifier_changed, account_purged

On revocation signal:
1. SSF Hub receives event from Keycloak/SPIRE
2. Hub broadcasts to all subscribers (< 30s global propagation)
3. Subscribers immediately: terminate sessions, discard cached tokens, re-run policy

### 6.2 Behavioral Anomaly Detection (FR-13)

ML-based baseline learning:
- 7-day rolling window per agent
- Detects: access time anomalies, unusual resource patterns, privilege escalation attempts
- Triggers: SSF RISC signal → Guardian Agent API → emergency revocation

---

## 7. Multi-Tenancy

Each tenant gets:
- Isolated PostgreSQL schema (row-level security)
- Separate SPIRE trust domain
- Dedicated Keycloak realm
- Isolated Redis namespace
- Tenant-scoped audit logs

Cross-tenant access requires explicit federation configuration.

---

## 8. Component Dependencies

```
AgentIAM API Server
  ├── PostgreSQL (agent registry, audit, policy store)
  ├── Redis (token cache, session store)
  ├── SPIRE Server (workload identity attestation)
  ├── Keycloak (OAuth 2.0 / OIDC authorization server)
  └── OPA Server (policy evaluation — optional, embedded mode available)

SPIRE Server
  ├── SPIRE Agent DaemonSet (per Kubernetes node)
  └── AWS CloudHSM / Vault (root CA key storage)

Agent Identity Gateway
  ├── AgentIAM API Server (policy decisions, token exchange)
  ├── Transaction Token Issuer
  └── CIBA Orchestrator → Keycloak
```

---

## 9. API Versioning

All endpoints are versioned under `/v1/`. Breaking changes increment to `/v2/`.
Non-breaking additions (new optional fields, new endpoints) are added to the
current version. The OpenAPI spec is at `GET /v1/openapi.yaml`.

---

## Further Reading

- [IETF draft-klrc-aiagent-auth-00](https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/)
- [WIMSE Architecture (draft-ietf-wimse-arch-07)](https://datatracker.ietf.org/doc/draft-ietf-wimse-arch/)
- [Transaction Tokens (draft-ietf-oauth-transaction-tokens-07)](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/)
- [Deployment Guide](deployment-guide.md)
- [Migration Guide](migration-guide.md)

---

## 10. Phase 5 Uber-Pattern Architecture

*Added: Sprint 34 Task 34.6*  
*Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md (docs/)*

Phase 5 implements five architectural enhancements inspired by the Uber Engineering
Blog ["Solving the Agent Identity Crisis"](https://www.uber.com/us/en/blog/solving-the-agent-identity-crisis/).
These enhancements address gaps in production AI agent identity management that
IETF-standards compliance alone does not cover.

### 10.1 Three-Layer Phase 5 Architecture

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

### 10.2 Theme 1 — Security Token Service (STS)

*Sprint 25 · Module: `sts/` · ADR-004*

The STS is the **sole mint authority** for all agent-to-agent authentication tokens.

**Token exchange flow:**
1. Agent presents its SPIRE-issued JWT-SVID
2. STS verifies SVID signature against SPIRE trust bundle
3. STS cross-checks `agent_id` in Agent Registry (Redis-cached, < 5ms)
4. STS mints per-hop JWT: `aud` = destination, TTL = 300s, `actor_chain` embedded
5. Every mint audit-logged

**Key design choices:**
- Per-hop tokens (not session tokens): each token scoped to one destination
- RS256-signed with configurable key pair (shared across replicas in production)
- JWKS endpoint: `GET /v1/sts/.well-known/jwks.json`
- Replay prevention via Redis JTI store
- 3-replica production deployment: P99 < 10ms at 5000 RPS

See [ADR-004](../adr/004-sts-design.md) for full design rationale.

### 10.3 Theme 2 — Actor Chain JWT Claims

*Sprint 26 · Module: `actor-chain/`*

Every STS-issued JWT embeds the full actor chain as the `actor_chain` claim:

```json
{
  "sub":  "spiffe://agentiam.local/eng/analyzer/prod-07",
  "aud":  "spiffe://agentiam.local/eng/summarizer/prod-03",
  "exp":  1748000300,
  "actor_chain": [
    {"sub": "alice@agentiam.local",                           "role": "human",        "timestamp": 1748000000},
    {"sub": "spiffe://agentiam.local/eng/orchestrator/prod-01", "role": "orchestrator", "timestamp": 1748000120},
    {"sub": "spiffe://agentiam.local/eng/analyzer/prod-07",   "role": "agent",        "timestamp": 1748000240}
  ]
}
```

**Properties enforced by `ActorChainService`:**
- Circular delegation rejected (`CircularActorChainError`)
- Maximum depth: 10 hops (`ChainDepthExceededError`)
- Human-initiated cold-start: first token seeds chain with human identity
- Round-trip serialization preserves all fields

**Benefits over database-only tracking:**
- Offline authorization (no database required for downstream services)
- Forensic reconstruction from token dump alone
- Audit trail without join queries

### 10.4 Theme 3 — Standardized A2A Client SDK

*Sprints 27–28 · Packages: `sdk-typescript`, `sdk-python`, `sdk-go` · ADR-006*

The A2A Client SDK provides **zero-effort actor chain propagation** for agent developers:

**TypeScript (`@agentiam/sdk`):**
```typescript
import { A2AClient } from '@agentiam/sdk';

const client = new A2AClient({ stsEndpoint: 'https://sts.agentiam.local' });
// Actor chain propagates automatically via AsyncLocalStorage
const result = await client.call(destinationSpiffeId, 'analyze', { data: '...' });
```

**Python (`agentiam-sdk`):**
```python
from agentiam import A2AClient

client = A2AClient(sts_endpoint='https://sts.agentiam.local')
# Chain propagates via contextvars.ContextVar
result = await client.call(destination, 'summarize', data=payload)
```

**Go (`github.com/agentiam/sdk-go`):**
```go
client := agentiam.NewA2AClient(agentiam.Config{StsEndpoint: "https://sts.agentiam.local"})
// Chain propagates via context.Context
result, err := client.Call(ctx, destination, "analyze", params)
```

**Key features (all SDKs):**
- STS token exchange transparent to the developer
- Per-`(agentId, destination)` token cache with 60s pre-refresh
- Retry 3× on STS failure → `StsExchangeError` (never silent omission)
- Drop-in interceptors: `A2AAxiosInterceptor`, `A2AFetchMiddleware` (TypeScript)

### 10.5 Theme 4 — Dynamic Access Control (DAC)

*Sprints 29–30 · Module: `dac/`*

The DAC coordinator makes real-time `ALLOW` / `DENY` / `ESCALATE` decisions by aggregating
live signals:

```
BehavioralAnomalyService  ──[anomaly score 0–1]──►
SsfHubService             ──[CAEP events]──────────►  DacService.evaluate()
JitAccessService          ──[active grants]────────►       │
                                                      ALLOW / DENY / ESCALATE
```

**Decision precedence:**
1. Active admin override → forced ALLOW/DENY
2. CAEP session_revoked / token_revoked → DENY (no cache)
3. Anomaly score ≥ per-tier deny threshold → DENY
4. Anomaly score ≥ escalate threshold → ESCALATE (triggers CIBA)
5. All clear → ALLOW (with JIT-granted constraints)

**Performance:** P99 < 10ms at 1000 RPS (Redis decision cache, 30s TTL)  
**CAEP invalidation:** DAC cache cleared within 1s of CAEP signal  
**Admin override:** `POST /v1/dac/overrides` with TTL + full audit trail

### 10.6 Theme 5 — Unified Policy Enforcement Plane (UPEP)

*Sprints 31–32 · Module: `upep/` · ADR-005*

The UPEP is the single PEP surface for ALL policy evaluation across ALL protocols:

**Decision algorithm:** First DENY wins; unanimous ALLOW required for access.
```
GatewayPipelineService ──► UpepService.enforce(request)
A2AService             ──►       │
McpToolService         ──►  [OPA → Cedar → AuthZEN]
                                 │
                           PolicyEvaluationResponse {allowed, policy_version, input_hash}
```

**Business-level controls (active in production):**
- Purpose binding: agent must declare a matching purpose
- Data classification: PHI access only for healthcare agents
- Session financial caps: spend threshold enforcement

**Performance:** P99 < 20ms at 2000 RPS across 3 backends  
**Hot-reload:** Policy file change → reload within 30s (no restart)  
**Cross-protocol consistency:** same inputs → same decision via gateway, A2A, MCP

See [ADR-005](../adr/005-upep-design.md) for full design rationale.

### 10.7 Theme 6 — Agent Mesh Management

*Sprint 33 · Module: `agent-mesh/`*

The Agent Mesh provides topology visibility for the AI agent network:

- **Edge instrumentation**: Every A2A call and gateway hop emits a `MeshEdgeEvent`
- **Directed adjacency graph**: 5-min sliding window, refreshed every 30s
- **Per-edge metrics**: call rate, P50/P95/P99 latency, error rate, token refresh rate
- **Circular delegation detection**: DFS cycle detection; SSF `MeshCircularDelegationAlert` within 30s
- **D3.js visualization**: Interactive force-directed graph in admin console
- **Prometheus export**: `agentiam_mesh_edge_calls_total`, `agentiam_mesh_edge_latency_seconds`

**API endpoints:**
```
POST /v1/mesh/events          — Ingest edge event
GET  /v1/mesh/topology        — Current adjacency graph
GET  /v1/mesh/metrics         — Per-edge latency + error stats
GET  /v1/mesh/prometheus      — Prometheus scrape endpoint
GET  /v1/mesh/cycle-alerts    — Active circular delegation alerts
```

### 10.8 Phase 5 NFR Summary

| Component | Metric | Target | Measurement |
|-----------|--------|--------|-------------|
| STS | P99 latency | < 10ms | At 5000 RPS, 3 replicas |
| STS | SVID cache hit rate | ≥ 95% | Redis cache hit/total |
| DAC | P99 latency | < 10ms | At 1000 RPS |
| DAC | CAEP invalidation | < 1s | SSF signal → cache clear |
| UPEP | P99 latency | < 20ms | At 2000 RPS, 3 backends |
| UPEP | Hot-reload | < 30s | Policy file change → active |
| Mesh | Topology refresh | 30s | Edge event → graph |
| Mesh | Cycle detection | ≤ 30s | Circular chain → SSF alert |

### 10.9 Phase 5 Security Posture

All Phase 5 components have been adversarially tested (Sprint 34.5):

| Attack Vector | Mitigation |
|---------------|------------|
| SVID spoofing | alg:none, expired, foreign trust domain, future iat — all rejected |
| Workload impersonation | Agent Registry cross-check: SVID SPIFFE ID must match registered agent |
| Actor chain injection | Circular detection + depth enforcement in `ActorChainService` |
| Replay attack | JTI Redis store with atomic SET NX; audience enforcement |
| DAC signal poisoning | Anomaly thresholds per risk tier; CAEP events validated from SSF |
| Token forgery | Missing claims, wrong token_type — rejected by `validateToken()` |

**Security test suite:** `tests/e2e/security-adversarial.spec.ts`  
**Phase 5 gate:** `GET /v1/phase5-gate/status` — all attack vectors blocked, zero unresolved findings

### 10.10 Phase 5 Architecture Decision Records

| ADR | Title | Sprint |
|-----|-------|--------|
| [ADR-004](../adr/004-sts-design.md) | Centralized STS Design | S25 |
| [ADR-005](../adr/005-upep-design.md) | Unified Policy Enforcement Plane (UPEP) | S31 |
| [ADR-006](../adr/006-a2a-client-design.md) | Standardized A2A Client SDK (TypeScript) | S27 |

---

*Architecture guide last updated: Sprint 34, May 2026*
