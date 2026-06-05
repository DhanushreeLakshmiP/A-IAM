# ADR-004: Centralized Security Token Service (STS) Design

**Status:** Accepted  
**Date:** May 2026  
**Sprint:** 25 (Phase 5 — Uber-pattern Enhancement)  
**Authors:** AgentIAM Platform Engineering  
**Reviewers:** Security Architect, QA Lead  
**Related:** ADR-005 (UPEP), ADR-006 (A2AClient)

---

## Context

Sprint 25 introduces the Security Token Service (STS) — the central trust broker for all
agent-to-agent authentication in AgentIAM. This decision records the architectural choices
made in designing the STS, including the token exchange model, key management approach,
and relationship with existing services.

### Problem Statement

Prior to Phase 5, AgentIAM agents authenticated to each other using a combination of:
1. WPT (WIMSE Proof Tokens) for HTTP request binding
2. Transaction Tokens for authorization scoping
3. Manual delegation chain tracking in the database (`A2ADelegationTrackerService`)

This approach had three critical gaps identified in the Uber Engineering Blog ("Solving the
Agent Identity Crisis"):

1. **No centralized mint authority**: Any service could issue agent tokens, creating
   authorization bypass opportunities if one service was compromised.

2. **Actor chain not in JWT**: Delegation relationships were tracked in the database,
   requiring a join query for every downstream service that needed to check lineage.
   Offline/cached authorization decisions couldn't access the full chain.

3. **Workload-to-AgentID binding not enforced**: A compromised agent workload could
   claim to be a different registered agent, enabling identity spoofing.

---

## Decision

### STS as Sole Mint Authority

The STS is the **only** component permitted to issue agent-to-agent authentication tokens.
Every other module that previously issued such tokens now delegates to `StsService.mintToken()`.

This centralization provides:
- A single point of policy enforcement (SVID validation + registry cross-check)
- A single audit log entry per token issuance
- Consistent token format and TTL across all protocols

### Token Exchange Flow

```
Agent Workload
    │
    │ 1. Present JWT-SVID (SPIRE-issued)
    ▼
 ┌─────────────────────────────────────────────────────────────┐
 │  Security Token Service (STS)                               │
 │                                                             │
 │  2. Verify SVID signature against SPIRE trust bundle        │
 │     - alg:none rejected                                     │
 │     - Expired tokens rejected                               │
 │     - Clock skew > 30s rejected                             │
 │     - Non-SPIFFE sub rejected                               │
 │     - Foreign trust domain rejected                         │
 │                                                             │
 │  3. Agent Registry cross-check (Redis-cached, < 5ms):       │
 │     agent_id must be ACTIVE and linked to the SVID's sub    │
 │     → Prevents workload impersonation                       │
 │                                                             │
 │  4. Build actor chain:                                      │
 │     - Extract inbound chain from request                    │
 │     - Validate (circular check, depth ≤ 10)                 │
 │     - Append current agent                                  │
 │                                                             │
 │  5. Mint per-hop JWT:                                       │
 │     - sub  = workload SPIFFE ID                             │
 │     - aud  = destination SPIFFE ID                          │
 │     - ttl  = 300s                                           │
 │     - jti  = UUID (replay prevention)                       │
 │     - actor_chain = full chain embedded                     │
 │                                                             │
 │  6. Audit log: workload, agent_id, destination, chain_depth │
 └─────────────────────────────────────────────────────────────┘
    │
    │ 7. Return {access_token, actor_chain, jti, expires_in}
    ▼
Agent Workload ──[per-hop JWT]──► Destination Agent/Service
```

### Why Per-Hop Tokens (Not Session Tokens)

Each token is issued for a **single hop** (`aud` = specific destination). This design:

1. **Limits blast radius**: A stolen token can only be used to call one specific destination.
2. **Prevents forwarding**: Agents cannot use a received token to call a third party.
3. **Enables audience enforcement**: Receiving agents MUST verify `aud` matches their SPIFFE ID.
4. **Short TTL (300s)**: Reduces the window for replay attacks to 5 minutes.

### Actor Chain Embedding vs. Database Tracking

**Decision**: Embed the full actor chain as a JWT claim (`actor_chain`), in addition to
the existing database delegation tracking.

**Rationale**:
- **Offline authorization**: Services in air-gapped environments or with high latency to the
  database can still evaluate the full lineage from the token alone.
- **Audit without join queries**: Every `audit_events` entry can log the full chain from the
  JWT, without joining the delegation_chains table.
- **Forensic reconstruction**: Post-incident analysis can reconstruct a request's lineage
  from a token dump without needing live database access.

**Complementary, not replacement**:  
Database delegation tracking (`A2ADelegationTrackerService`) is preserved for:
- Long-running task chains (beyond JWT TTL)
- Cross-session lineage reconstruction
- Delegation revocation management

### RSA Key Management

**Per-Replica Key Pair**: By default, each STS instance generates an ephemeral RSA-2048
key pair at startup. This is suitable for single-instance dev/test environments.

**Cross-Replica Shared Key (Production)**: For 3-replica production deployments:
```
STS_RSA_PRIVATE_KEY = <base64-encoded PKCS8 private key>
STS_RSA_PUBLIC_KEY  = <base64-encoded SPKI public key>
```
Both replicas sign with the same key → any replica can verify tokens from any other replica.
The JWKS endpoint (`GET /v1/sts/.well-known/jwks.json`) serves a stable `kid` (key ID)
derived from the public key fingerprint.

**Key rotation**: Keys can be rotated by updating the Kubernetes Secret and rolling the
deployment. During rotation, both old and new keys are served in the JWKS for the TTL window.

### Replay Prevention

All STS-issued JTIs are stored in Redis (`sts:replay:<jti>`) with TTL = `token_ttl + 60s`.
This prevents replay attacks within the token's lifetime plus a 60-second window to account
for clock skew at the receiving service.

**Limitation**: Replay prevention requires Redis. When Redis is unavailable, replay prevention
is disabled (fail-open). This is acceptable because:
1. The token TTL (300s) already limits the replay window.
2. The `aud` scope limits which service can accept the replayed token.
3. Redis unavailability triggers operational alerts independently.

### SPIRE Connection Pool (Sprint 34.2)

The trust bundle fetch from SPIRE at module init fetches all JWT signing keys. Subsequent
SVID verifications use the in-memory trust bundle keys without additional SPIRE network calls.

The `StsHardeningService` adds a connection pool of `STS_SPIRE_CONNECTION_POOL_SIZE` (5)
connections for scenarios where the trust bundle must be re-fetched (e.g., key rotation).

### SVID Validation Cache (Sprint 34.2)

Successfully validated SVIDs are cached in Redis (`sts:svid:<fingerprint>`) with TTL
= min(remaining_svid_ttl, 300s). This reduces repeated RSA signature verification for the
same SVID within its lifetime.

**Cache key**: SHA-256 of the SVID `header.payload` (not including the signature segment).
Changing any claim in the SVID produces a different cache key, preventing stale cache entries
from validating tampered tokens.

**Target**: Cache hit rate ≥ 95% under normal production load.

---

## Consequences

### Positive

1. **Single audit point**: All agent tokens are logged at the STS, not scattered across modules.
2. **Workload impersonation prevented**: SVID→AgentID binding enforced on every mint.
3. **Full lineage in tokens**: Every JWT carries the complete actor chain; offline authorization works.
4. **Consistent TTL and format**: All agent tokens are 300s, RS256-signed, aud-scoped.
5. **Performance**: Redis caching + SVID cache achieves P99 < 10ms at 5000 RPS.

### Negative / Trade-offs

1. **New dependency**: All agent authentication now depends on STS availability. Mitigated by
   3-replica deployment + Redis HA.
2. **SPIRE required for production**: Cryptographic SVID verification requires SPIRE.
   Dev/test mode degrades gracefully (synthetic SVID accepted with a warning).
3. **JWT size increase**: Actor chains add ~200–500 bytes per hop to the JWT payload.
   At 10 hops (maximum), the JWT may reach ~2–3 KB. This is acceptable for HTTP headers
   but should be monitored.

---

## Alternatives Considered

### Alternative 1: JWT SVID as Direct Bearer Token

**Description**: Use the SPIRE-issued JWT-SVID directly as the agent-to-agent authentication
token without STS exchange.

**Rejected because**:
- SVID TTL (typically 1 hour) is too long for per-hop use.
- Actor chain cannot be embedded (SPIRE doesn't know about AgentIAM registry).
- SVID is bound to the agent identity, not to a specific destination (`aud` is the STS).
- Workload impersonation still possible without registry cross-check.

### Alternative 2: Distributed Token Minting (Per-Module)

**Description**: Allow gateway, A2A service, and MCP service to each mint tokens independently.

**Rejected because**:
- Inconsistent policies across modules (e.g., different TTLs, missing actor chain).
- No central audit point.
- Compromise of one minting service breaks trust for that entry point.
- Matches the pattern Uber explicitly moved away from.

### Alternative 3: Mutual TLS Only (No STS JWT)

**Description**: Rely entirely on mTLS (X.509-SVID) for agent-to-agent authentication.

**Rejected because**:
- mTLS authenticates the workload but not the registered agent identity.
- Actor chain cannot be propagated via mTLS alone.
- Not compatible with A2A protocol (HTTP-based, agent card authentication).
- AIMS Layer 5 requires both transport (mTLS) and application (WPT/STS) authentication.

---

## Implementation

| File | Purpose |
|------|---------|
| `packages/server/src/modules/sts/sts.service.ts` | Core STS: SVID validation, registry cross-check, JWT minting |
| `packages/server/src/modules/sts/sts.controller.ts` | HTTP API: POST /v1/sts/token, GET /v1/sts/.well-known/jwks.json |
| `packages/server/src/modules/sts/sts-hardening.service.ts` | SVID cache, SPIRE connection pool (Sprint 34.2) |
| `packages/server/src/modules/sts/sts.module.ts` | NestJS module registration |
| `packages/server/src/modules/sts/sts.service.spec.ts` | Unit tests (Sprint 25) |
| `packages/server/src/modules/sts/sts-hardening.service.spec.ts` | Hardening unit tests (Sprint 34) |
| `packages/shared/src/types/sts.ts` | Shared types: StsTokenRequest, StsTokenClaims, etc. |
| `infrastructure/k8s/sts-deployment.yaml` | 3-replica k8s Deployment + HPA + PDB (Sprint 34.2) |

---

## References

- Uber Engineering Blog: [Solving the Agent Identity Crisis](https://www.uber.com/us/en/blog/solving-the-agent-identity-crisis/)
- IETF draft-ietf-wimse-arch-07 (WIMSE workload identity)
- SPIFFE/SPIRE documentation: https://spiffe.io
- AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.2 (STS design), §Theme 1
- ADR-006: A2A Client SDK (client-side usage of STS tokens)
- ADR-005: UPEP (policy enforcement using STS token claims)

---

*ADR-004 authored: May 2026*  
*Repository: AgentIAM / Sprint 34 (Phase 5 Gate)*
