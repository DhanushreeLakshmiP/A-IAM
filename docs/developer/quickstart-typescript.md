# AgentIAM TypeScript SDK Quickstart

*Sprint 24 Task 24.3 — SDK Quickstarts*  
*Updated: Sprint 27 — A2AClient auto-propagating actor chain (§ 7 — new)*

This guide shows how to register an AI agent, obtain a short-lived credential,
and make an authenticated API call using the AgentIAM TypeScript SDK.

## Prerequisites

- Node.js 20+
- TypeScript 5.0+
- A running AgentIAM instance (see [Deployment Guide](deployment-guide.md))
- A Keycloak realm with a human sponsor user configured

## Installation

```bash
npm install @agentiam/sdk
# or
yarn add @agentiam/sdk
```

## 1. Initialize the Client

```typescript
import { AgentIAMClient } from '@agentiam/sdk';

const client = new AgentIAMClient({
  baseUrl: 'https://agentiam.example.com',
  // mTLS configuration — provide paths to SPIFFE SVID (X.509)
  // In production, SPIRE injects these automatically at runtime.
  tlsCert: process.env.SPIFFE_CERT_PATH,
  tlsKey: process.env.SPIFFE_KEY_PATH,
  tlsCa: process.env.SPIFFE_CA_PATH,
});
```

## 2. Register an Agent

```typescript
import { RegisterAgentRequest } from '@agentiam/sdk';

const request: RegisterAgentRequest = {
  name: 'invoice-processor-agent',
  purpose: 'Processes vendor invoices and routes for approval',
  humanSponsorId: 'user-123',          // Must exist in Keycloak
  team: 'finance',
  agentType: 'invoice-processor',
  capabilities: [
    { action: 'read', resource: 'invoices', scope: 'finance:invoices:read' },
    { action: 'write', resource: 'approvals', scope: 'finance:approvals:write' },
  ],
  deploymentEnvironment: 'production',
  expirationPolicy: { maxTtlHours: 720 },  // 30 days max lifetime
};

const agent = await client.agents.register(request);
console.log('Agent registered:', agent.spiffeId);
// Output: spiffe://agentiam.example.com/finance/invoice-processor/invoice-processor-agent
```

## 3. Obtain a Short-Lived Credential

Credentials are injected at runtime by the SPIRE agent sidecar. Your workload
does not store credentials — they are fetched from the SPIRE Workload API:

```typescript
// In Kubernetes: SPIRE injects credentials via the workload API automatically.
// For local development, use the credential exchange endpoint:
const credential = await client.credentials.exchange({
  agentId: agent.id,
  audience: 'https://api.example.com',
  ttlSeconds: 3600,
});

console.log('Token type:', credential.tokenType);  // 'jwt-svid'
console.log('Expires at:', credential.expiresAt);
```

## 4. Make an Authenticated API Call via the Gateway

```typescript
import { AgentGatewayClient } from '@agentiam/sdk';

const gateway = new AgentGatewayClient({
  gatewayUrl: 'https://gateway.agentiam.example.com',
  credential: credential,
});

// All calls go through the Agent Identity Gateway, which:
// - Validates the WPT (WIMSE Proof Token)
// - Issues a Transaction Token for the downstream call
// - Enforces OPA/Cedar policy
const response = await gateway.invoke({
  targetUrl: 'https://api.example.com/v1/invoices',
  method: 'GET',
  transactionContext: {
    purpose: 'invoice-processing-batch-2026-03',
    requestedScopes: ['finance:invoices:read'],
  },
});
```

## 5. Handle CIBA Human-in-the-Loop Authorization

For high-risk actions, the gateway triggers CIBA and waits for user approval:

```typescript
import { CibaRequiredError } from '@agentiam/sdk';

try {
  const response = await gateway.invoke({
    targetUrl: 'https://api.example.com/v1/approvals',
    method: 'POST',
    body: { invoiceId: 'INV-9999', amount: 250000 },
    transactionContext: { purpose: 'large-invoice-approval' },
  });
} catch (err) {
  if (err instanceof CibaRequiredError) {
    console.log('Human approval required. Auth request ID:', err.authReqId);
    // Poll for approval or display status to operator:
    const status = await client.ciba.pollStatus(err.authReqId);
    if (status.approved) {
      // Retry with the CIBA-issued token bound to the approval:
      const response = await gateway.invokeWithCibaToken(status.token, { ... });
    }
  }
}
```

## 6. Deprovision an Agent

```typescript
await client.agents.deprovision(agent.id, {
  mode: 'soft',  // Marks inactive; credentials revoked immediately
  reason: 'Project completed',
});
```

---

## 7. Agent-to-Agent Calls with Auto-Propagating Actor Chain (Sprint 27)

> **New in Sprint 27.** The `A2AClient` eliminates all manual STS exchange boilerplate.
> Actor chain propagation is **zero-configuration** after a one-time setup.

### Before (manual chain handling — deprecated pattern)

```typescript
// ❌ Manual pattern — error-prone, DO NOT USE
const inboundChain = JSON.parse(req.headers['x-actor-chain'] || '[]');
const stsResponse = await fetch('https://agentiam.example.com/v1/sts/token', {
  method: 'POST',
  body: JSON.stringify({
    svid: await getJwtSvid(),
    agent_id: MY_AGENT_ID,
    destination: 'spiffe://agentiam.local/eng/analyzer/prod-07',
    actor_chain: inboundChain,
  }),
});
const { access_token, actor_chain } = await stsResponse.json();
// ... manually attach token and chain to every call
```

### After — using `A2AClient` (Sprint 27)

```typescript
import { A2AClient, A2AFetchMiddleware } from '@agentiam/sdk';
import { actorChainService } from './services'; // your ActorChainService instance

// ── 1. Create the client once per agent process ──────────────────────────────
const a2aClient = new A2AClient({
  stsBaseUrl: 'https://agentiam.example.com',
  agentId: process.env.AGENT_ID!,
  // getSvid is called on every STS exchange — returns the current SPIRE JWT-SVID
  getSvid: () => spireWorkloadApi.fetchJwtSvid(),
});

// ── 2. Server-side: wrap each request in an A2A context ─────────────────────
// In NestJS (add as an interceptor) or Express (add as middleware):
app.use(async (req, res, next) => {
  // Extract the inbound actor chain from the STS per-hop JWT
  const bearerToken = req.headers['authorization']?.replace('Bearer ', '') ?? '';
  const inboundChain = actorChainService.extractFromRawToken(bearerToken);

  // Run the rest of the request inside the A2A context
  await A2AClient.run({ actorChain: inboundChain }, next);
});

// ── 3a. Direct call — actor chain auto-propagated ───────────────────────────
const response = await a2aClient.call(
  'spiffe://agentiam.local/eng/analyzer/prod-07', // destination SPIFFE ID (STS aud claim)
  'https://analyzer.internal/api/v1/analyze',     // destination HTTP endpoint
  'POST',
  { input: payload },
);

// ── 3b. Axios drop-in — attach once, auto-secured forever ───────────────────
import axios from 'axios';
import { A2AAxiosInterceptor } from '@agentiam/sdk';

const axiosInstance = axios.create({ baseURL: 'https://analyzer.internal' });
A2AAxiosInterceptor.use(
  axiosInstance,
  a2aClient,
  'spiffe://agentiam.local/eng/analyzer/prod-07',
);

// Existing call — no changes required:
const result = await axiosInstance.post('/api/v1/analyze', { input: payload });

// ── 3c. Native fetch drop-in ─────────────────────────────────────────────────
import { A2AFetchMiddleware } from '@agentiam/sdk';

const authenticatedFetch = A2AFetchMiddleware.create(a2aClient, {
  destinationSpiffeId: 'spiffe://agentiam.local/eng/analyzer/prod-07',
});

const response2 = await authenticatedFetch('https://analyzer.internal/api/v1/analyze', {
  method: 'POST',
  body: JSON.stringify({ input: payload }),
});
```

### Error Handling

STS failures throw `StsExchangeError` after 3 retries with exponential backoff.
The underlying HTTP call is **never made** without a valid STS token:

```typescript
import { StsExchangeError } from '@agentiam/sdk';

try {
  await a2aClient.call(destinationSpiffeId, url, 'POST', body);
} catch (err) {
  if (err instanceof StsExchangeError) {
    console.error(`STS exchange failed for ${err.destination} (HTTP ${err.statusCode})`);
    // Re-throw as 503 / propagate as appropriate for your error strategy
    throw new ServiceUnavailableError('Upstream agent authentication failed');
  }
}
```

### How Token Caching Works

| Scenario | Behaviour |
|----------|-----------|
| First call to destination | STS exchange → token cached (300s TTL) |
| Subsequent calls within 240s | Cache hit → no STS call |
| After 240s (60s before expiry) | Proactive refresh → new STS call |
| STS returns 401/403 | Cache evicted immediately; error propagated |

---

## Reference

- Full TypeScript API reference: `GET /v1/openapi.yaml` or `packages/sdk-typescript/README.md`
- [Architecture Guide](architecture-guide.md)
- [Deployment Guide](deployment-guide.md)
- [ADR-006: A2AClient Design](../adr/006-a2a-client-design.md)
- [ADR-004: STS Foundation](../adr/004-sts-foundation.md)

## NFR Note

The SDK enforces zero static credentials at rest. All credential exchange calls
use short-lived SVIDs. Static API keys are explicitly rejected (HTTP 400) per
IETF draft-klrc-aiagent-auth-00 Section 4 anti-pattern guidance.

The `A2AClient` additionally enforces the **no-token-forwarding** requirement: it always
exchanges for a fresh per-hop STS JWT rather than forwarding the inbound access token.
