# AgentIAM Python SDK Quickstart

*Sprint 24 Task 24.3 — SDK Quickstarts*  
*Updated: Sprint 28 — A2AClient auto-propagating actor chain (§ 6 — new)*

This guide shows how to register an AI agent, obtain a short-lived credential,
and make an authenticated API call using the AgentIAM Python SDK.

## Prerequisites

- Python 3.11+
- A running AgentIAM instance (see [Deployment Guide](deployment-guide.md))
- A Keycloak realm with a human sponsor user configured

## Installation

```bash
pip install agentiam-sdk
# or with uv:
uv add agentiam-sdk
```

## 1. Initialize the Client

```python
from agentiam import AgentIAMClient

# In production, SPIRE injects mTLS certs via the workload API sidecar.
# SPIFFE_CERT_PATH, SPIFFE_KEY_PATH, and SPIFFE_CA_PATH are set by the
# SPIRE agent injector automatically in Kubernetes.
client = AgentIAMClient(
    base_url="https://agentiam.example.com",
    tls_cert=os.environ["SPIFFE_CERT_PATH"],
    tls_key=os.environ["SPIFFE_KEY_PATH"],
    tls_ca=os.environ["SPIFFE_CA_PATH"],
)
```

## 2. Register an Agent

```python
from agentiam.models import RegisterAgentRequest, Capability

request = RegisterAgentRequest(
    name="data-pipeline-agent",
    purpose="Processes customer data for analytics pipeline",
    human_sponsor_id="user-456",           # Must exist in Keycloak
    team="data-engineering",
    agent_type="data-pipeline",
    capabilities=[
        Capability(action="read", resource="customer-data", scope="data:customers:read"),
        Capability(action="write", resource="analytics-store", scope="data:analytics:write"),
    ],
    deployment_environment="production",
    expiration_policy={"max_ttl_hours": 720},
)

agent = client.agents.register(request)
print(f"Agent registered: {agent.spiffe_id}")
# Output: spiffe://agentiam.example.com/data-engineering/data-pipeline/data-pipeline-agent
```

## 3. Obtain a Short-Lived Credential

```python
# SPIRE injects credentials automatically in Kubernetes.
# For local development, use the credential exchange endpoint:
credential = client.credentials.exchange(
    agent_id=agent.id,
    audience="https://api.example.com",
    ttl_seconds=3600,
)

print(f"Token type: {credential.token_type}")  # 'jwt-svid'
print(f"Expires at: {credential.expires_at}")
```

## 4. Make an Authenticated API Call

```python
from agentiam import AgentGatewayClient

gateway = AgentGatewayClient(
    gateway_url="https://gateway.agentiam.example.com",
    credential=credential,
)

# The gateway validates the WPT, issues a Transaction Token, and
# evaluates OPA/Cedar policy before forwarding to the target resource.
response = gateway.invoke(
    target_url="https://api.example.com/v1/customer-data",
    method="GET",
    transaction_context={
        "purpose": "analytics-pipeline-daily-run",
        "requested_scopes": ["data:customers:read"],
    },
)
```

## 5. Async Support

```python
import asyncio
from agentiam.asyncio import AsyncAgentIAMClient

async def main():
    async with AsyncAgentIAMClient(base_url="https://agentiam.example.com") as client:
        agents = await client.agents.list(team="data-engineering")
        for agent in agents.items:
            print(agent.spiffe_id)

asyncio.run(main())
```

## 6. Context Manager for Automatic Deprovisioning

```python
from agentiam import ephemeral_agent

# Creates a temporary agent and deprovisions it on context exit.
with ephemeral_agent(
    client=client,
    name="temp-export-agent",
    purpose="One-time data export",
    human_sponsor_id="user-456",
    capabilities=[Capability(action="read", resource="exports", scope="data:exports:read")],
) as agent:
    # Agent is active within this block only.
    result = do_export(agent.credential)
# Agent automatically deprovisioned here.
```

---

## 7. Agent-to-Agent Calls with Auto-Propagating Actor Chain (Sprint 28)

> **New in Sprint 28.** The Python `A2AClient` brings the same zero-configuration
> actor chain propagation as the TypeScript SDK, using `contextvars.ContextVar`
> for safe propagation across `asyncio` task boundaries.

### Before (manual chain handling — deprecated pattern)

```python
# ❌ Manual pattern — error-prone, DO NOT USE
import json
import aiohttp

inbound_chain = json.loads(request.headers.get("X-Actor-Chain", "[]"))

async with aiohttp.ClientSession() as session:
    sts_resp = await session.post(
        "https://agentiam.example.com/v1/sts/token",
        json={
            "svid": await get_jwt_svid(),
            "agent_id": MY_AGENT_ID,
            "destination": "spiffe://agentiam.local/eng/analyzer/prod-07",
            "actor_chain": inbound_chain,
        },
    )
    sts_data = await sts_resp.json()
    token = sts_data["access_token"]
    returned_chain = sts_data["actor_chain"]

# ... manually attach token and chain to every downstream call
```

### After — using `A2AClient` (Sprint 28)

```python
import asyncio
import os
from agentiam import A2AClient, A2AHttpxTransport, A2AAiohttpMiddleware

# ── 1. Create the client once per agent process ──────────────────────────────
a2a_client = A2AClient(
    sts_base_url="https://agentiam.example.com",
    agent_id=os.environ["AGENT_ID"],
    # get_svid is called on each STS exchange — return the current SPIRE JWT-SVID
    get_svid=lambda: spire_workload_api.fetch_jwt_svid(),
)


# ── 2. Server-side: wrap each request in an A2A context ─────────────────────
# In FastAPI middleware or aiohttp middleware:
async def a2a_middleware(request, call_next):
    bearer = request.headers.get("Authorization", "").removeprefix("Bearer ")
    inbound_chain = actor_chain_service.extract_from_raw_token(bearer)

    async with A2AClient.run({"actor_chain": inbound_chain}):
        return await call_next(request)


# ── 3a. Direct call — actor chain auto-propagated ───────────────────────────
async def process_request(payload: dict):
    async with A2AClient.run({"actor_chain": [], "human_initiator": "alice@example.com"}):
        response = await a2a_client.call(
            destination_spiffe_id="spiffe://agentiam.local/eng/analyzer/prod-07",
            url="https://analyzer.internal/api/v1/analyze",
            method="POST",
            body={"input": payload},
        )
        result = await response.json()
        return result


# ── 3b. httpx drop-in — zero call-site changes ───────────────────────────────
import httpx

async def with_httpx_transport(payload: dict):
    transport = A2AHttpxTransport(
        client=a2a_client,
        destination_spiffe_id="spiffe://agentiam.local/eng/analyzer/prod-07",
    )

    async with httpx.AsyncClient(transport=transport) as http_client:
        # All requests through this client automatically carry STS token + actor chain
        response = await http_client.post(
            "https://analyzer.internal/api/v1/analyze",
            json={"input": payload},
        )
        return response.json()


# ── 3c. aiohttp drop-in ───────────────────────────────────────────────────────
async def with_aiohttp_middleware(payload: dict):
    middleware = A2AAiohttpMiddleware(
        client=a2a_client,
        destination_spiffe_id="spiffe://agentiam.local/eng/analyzer/prod-07",
    )

    async with middleware.create_session() as session:
        # Standard aiohttp session usage — STS headers injected automatically
        async with session.post(
            "https://analyzer.internal/api/v1/analyze",
            json={"input": payload},
        ) as resp:
            return await resp.json()
```

### Context Propagation Across `asyncio.gather`

A key feature is that actor chains propagate correctly across concurrent `asyncio.gather`
tasks, with **no cross-task leakage**:

```python
async def handle_concurrent_requests():
    # Each task gets its own isolated A2A context — no cross-task bleed
    async def task_a():
        async with A2AClient.run({"actor_chain": [], "human_initiator": "alice@example.com"}):
            return await a2a_client.call(
                "spiffe://agentiam.local/eng/analyzer-a/prod-01",
                "https://analyzer-a.internal/analyze",
            )

    async def task_b():
        async with A2AClient.run({"actor_chain": [], "human_initiator": "bob@example.com"}):
            return await a2a_client.call(
                "spiffe://agentiam.local/eng/analyzer-b/prod-01",
                "https://analyzer-b.internal/analyze",
            )

    # Both tasks run concurrently; chains do NOT bleed between them
    result_a, result_b = await asyncio.gather(task_a(), task_b())
    return result_a, result_b
```

### Error Handling

`StsExchangeError` is raised after 3 retry attempts with exponential backoff.
The underlying HTTP call is **never made** without a valid STS token:

```python
from agentiam import StsExchangeError

try:
    await a2a_client.call(destination_spiffe_id, url, body=body)
except StsExchangeError as e:
    print(f"STS exchange failed for {e.destination} (HTTP {e.status_code})")
    # Retried 3× before raising — safe to propagate as 503
    raise ServiceUnavailableError("Upstream agent authentication failed") from e
```

### How Token Caching Works

| Scenario | Behaviour |
|----------|-----------|
| First call to destination | STS exchange → token cached (300s TTL) |
| Subsequent calls within 240s | Cache hit → no STS call |
| After 240s (60s before expiry) | Proactive refresh → new STS call |
| STS returns 401/403 | Cache evicted immediately; error propagated |

### Cross-Language Interoperability

The Python A2AClient is interoperable with the TypeScript and Go clients. Actor chains
propagate correctly across language boundaries:

```
TypeScript orchestrator   →   Python sub-agent   →   Go tool
   actor_chain: [{alice}]     actor_chain: [{alice},  actor_chain: [{alice},
                                {orchestrator}]          {orchestrator},
                                                         {analyzer}]
```

See the [cross-language E2E test](../../tests/e2e/actor-chain-cross-language.spec.ts) for
a full three-runtime scenario.

---

## Reference

- Full Python API reference: `packages/sdk-python/README.md`
- [Architecture Guide](architecture-guide.md)
- [Deployment Guide](deployment-guide.md)
- [TypeScript Quickstart](quickstart-typescript.md)
- [Go Quickstart](quickstart-go.md)
- [ADR-006: A2AClient Design](../adr/006-a2a-client-design.md)

## NFR Note

The SDK enforces zero static credentials at rest. All credential exchange calls
use short-lived SVIDs. Static API keys are explicitly rejected (HTTP 400) per
IETF draft-klrc-aiagent-auth-00 Section 4 anti-pattern guidance.

The `A2AClient` additionally enforces the **no-token-forwarding** requirement: it always
exchanges for a fresh per-hop STS JWT rather than forwarding the inbound access token.
