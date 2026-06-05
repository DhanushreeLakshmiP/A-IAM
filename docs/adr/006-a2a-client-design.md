# ADR-006: Standardized A2A Client SDK (TypeScript)

**Status:** Accepted  
**Date:** May 2026  
**Sprint:** 27 (Phase 5 — Uber-pattern Enhancement)  
**Authors:** AgentIAM Platform Engineering  
**Reviewers:** Security Architect, QA Lead

---

## Context

Sprint 27 implements the auto-propagating A2A Client library described in §2.4 of the AgentIAM
Uber Pattern Enhancement Plan. The existing A2A server-side service (`a2a.service.ts`) handles
task submission and delegation tracking, but provides no client-side abstraction. Agent developers
writing TypeScript code must currently:

1. Manually extract the actor chain from inbound request headers
2. Construct an STS token request from scratch
3. Attach the returned token and chain to every outbound call
4. Re-implement retry logic and cache management independently

This creates a security risk: developer mistakes in steps 1–4 lead to **actor chain omission** or
**token forwarding anti-patterns** (forwarding the inbound access token rather than exchanging for
a fresh per-hop JWT).

The Uber engineering blog identifies a **Standardized A2A Client** as the mechanism that creates
a *secure-by-default developer experience* — engineers simply use the client, and chain
propagation happens automatically.

---

## Decision

Implement `A2AClient`, `A2AAxiosInterceptor`, and `A2AFetchMiddleware` in
`packages/sdk-typescript/src/a2a-client.ts`, exported from `@agentiam/sdk`.

### Design Principles

1. **Zero configuration at the call site.** Existing code that uses axios or fetch gains
   auto-propagation with a single setup call — no call-site changes.
2. **AsyncLocalStorage isolation.** The actor chain is propagated via `AsyncLocalStorage`
   to survive `async/await` boundaries without cross-request leakage.
3. **Fail-loud never fail-silent.** STS exchange failures throw `StsExchangeError` and
   propagate immediately (as HTTP 403) — the outbound call is **never made** without a
   valid STS token.
4. **Complementary to WPT/TxToken.** The A2A Client handles *agent authentication* (who is
   calling). WPTs and Transaction Tokens handle *request authorization* (what is being called).
   These are not competing mechanisms.

---

## A2AClient API

### Core Class

```typescript
import { A2AClient } from '@agentiam/sdk';

const client = new A2AClient({
  stsBaseUrl: 'https://agentiam.example.com',
  agentId: 'agent-uuid-from-registry',
  getSvid: () => spireWorkloadApi.fetchJwtSvid(),
  // Optional:
  maxRetries: 3,                             // STS retry count (default: 3)
  tokenRefreshBeforeExpirySeconds: 60,       // Cache refresh buffer (default: 60s)
});
```

### Context Propagation (AsyncLocalStorage)

Server-side request handlers wrap their business logic in `A2AClient.run()` after
extracting the actor chain from the inbound STS token:

```typescript
// In NestJS interceptor or Express middleware:
const inboundChain = extractActorChain(req.headers['authorization']);

const result = await A2AClient.run({ actorChain: inboundChain }, async () => {
  return handleRequest(req); // All A2A calls inside propagate chain automatically
});
```

### Direct Call

```typescript
// client.call(destinationSpiffeId, url, method, body, extraHeaders)
const response = await client.call(
  'spiffe://agentiam.local/eng/analyzer/prod-07',
  'https://analyzer.internal/api/v1/analyze',
  'POST',
  { input: payload },
);
```

### Axios Drop-In (Task 27.4)

```typescript
import axios from 'axios';
import { A2AAxiosInterceptor } from '@agentiam/sdk';

const axiosInstance = axios.create({ baseURL: 'https://analyzer.internal' });
A2AAxiosInterceptor.use(axiosInstance, client, 'spiffe://agentiam.local/eng/analyzer/prod-07');

// Existing code unchanged — token and actor chain auto-injected:
const result = await axiosInstance.post('/api/v1/analyze', { input: payload });
```

### Fetch Drop-In (Task 27.5)

```typescript
import { A2AFetchMiddleware } from '@agentiam/sdk';

const authenticatedFetch = A2AFetchMiddleware.create(client, {
  destinationSpiffeId: 'spiffe://agentiam.local/eng/analyzer/prod-07',
});

// Drop-in for standard fetch:
const response = await authenticatedFetch('https://analyzer.internal/api/v1/analyze', {
  method: 'POST',
  body: JSON.stringify({ input: payload }),
});
```

---

## Token Caching Strategy (Task 27.3)

| Property | Value |
|----------|-------|
| Cache key | `"${agentId}:${destination}"` |
| Cache TTL | Token `expires_in` seconds (300s) |
| Refresh trigger | `now + refreshBuffer > expiresAt` where `refreshBuffer = 60s` |
| Eviction | On STS 401/403; on manual `client.evictToken(destination)` |
| Max size | Bounded by number of distinct destinations (one entry each) |

Cache hit rate target: > 80% under normal load (one exchange per 240s per destination).

---

## Error Handling (Task 27.6)

```
Attempt 1 (immediate)
    → failure → wait 1s
Attempt 2 (1s delay)
    → failure → wait 2s
Attempt 3 (2s delay)
    → failure → throw StsExchangeError
```

`StsExchangeError` properties:
- `destination` — the SPIFFE ID the exchange failed for
- `retriesAttempted` — number of attempts made
- `statusCode` — HTTP status from the last STS response

**401/403 from STS are not retried** — these indicate auth/authz failures, not transient errors.

---

## HTTP Headers Protocol

| Header | Value | Direction |
|--------|-------|-----------|
| `Authorization` | `Bearer <sts-per-hop-jwt>` | Outbound |
| `X-Actor-Chain` | JSON-serialized `ActorChainClaim[]` | Outbound |

The `X-Actor-Chain` header allows the receiving service to read the full lineage without
decoding the JWT, enabling lightweight middleware that does not have the STS public key.

---

## Alternatives Considered

### Option A: Manual Chain Handling (rejected)
Leave developers responsible for STS exchange. **Rejected** — security-critical paths
must not depend on developer vigilance. Manual handling is the current state (pre-Sprint 27).

### Option B: Middleware-Only Pattern (rejected)
Auto-inject tokens via HTTP middleware (Express/NestJS) rather than an explicit client.
**Rejected** — middleware cannot know the destination SPIFFE ID per-call; a per-call
explicit destination is required for the STS `aud` claim.

### Option C: Global Singleton Client (partially adopted)
One singleton `A2AClient` per process, shared across all handlers.
**Partially adopted** — developers instantiate one `A2AClient` per agent process and pass
it to interceptors. The `AsyncLocalStorage` is a static property, enabling cross-boundary
propagation without the singleton being a global.

---

## Consequences

**Positive:**
- Actor chain propagation is zero-configuration for developers using axios or fetch
- Token forwarding anti-pattern is eliminated by design
- STS token cache reduces per-hop latency by > 90% after the first call to each destination
- `StsExchangeError` makes STS failures visible immediately (fail-loud)

**Negative:**
- Developers must call `A2AClient.run()` to initialize the `AsyncLocalStorage` context
  at the request boundary (typically in a NestJS interceptor or Express middleware)
- The SVID provider (`getSvid`) must be implemented by the developer; the SDK does not
  integrate with the SPIRE Workload API directly (that is the domain of the SPIRE SDK)

---

## References

- AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.4 — Standardized A2A Client
- Sprint 27 task definitions (Tasks 27.1–27.8)
- Node.js `AsyncLocalStorage` documentation: https://nodejs.org/api/async_context.html
- ADR-004: Security Token Service (STS) Foundation (Sprint 25)
- ADR-005: Unified Policy Enforcement Plane (Sprint 31)
