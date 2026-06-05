# AgentIAM Migration Guide

*Sprint 24 Task 24.3 — Developer Documentation*

This guide covers migrating to AgentIAM from the five most common legacy IAM
approaches used for AI agents: static API keys, shared service accounts,
username/password, OAuth with static client secrets, and AWS IAM roles without SPIFFE.

---

## Why Migrate?

The IETF draft-klrc-aiagent-auth-00 (March 2, 2026) formally declares static
API keys an **anti-pattern** for agent identity. According to a Cloud Security
Alliance survey (February 2026):
- 44% of organizations use static API keys for agent authentication
- 43% use username/password combinations
- 35% use shared service accounts

These approaches lack cryptographic binding, are difficult to rotate at scale,
and do not convey verifiable identity — making them unsuitable for the autonomous,
multi-hop nature of AI agent deployments.

---

## Migration 1: From Static API Keys

**Current state:** Agents authenticate using long-lived API keys stored in
environment variables or secret managers.

**Risk:** API keys are bearer tokens with no cryptographic binding, no expiration,
and no identity — compromised keys grant full access with no audit attribution.

### Step 1: Inventory Static Keys

```bash
# Scan your environment for static API keys
trufflehog filesystem /path/to/agent/configs --only-verified

# AgentIAM shadow agent discovery can find agents using legacy auth:
curl https://agentiam.example.com/v1/shadow-agent-discovery/scan \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

### Step 2: Register Each Agent in AgentIAM

```bash
curl -X POST https://agentiam.example.com/v1/agents \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "existing-agent-name",
    "purpose": "Describe what this agent does",
    "humanSponsorId": "sponsor-user-id",
    "team": "platform",
    "agentType": "legacy-agent",
    "capabilities": [
      {"action": "read", "resource": "target-api", "scope": "api:read"}
    ]
  }'
```

### Step 3: Replace API Key with SDK Credential Exchange

```python
# Before (static API key):
headers = {"Authorization": f"Bearer {os.environ['API_KEY']}"}
response = requests.get("https://api.example.com/data", headers=headers)

# After (AgentIAM short-lived credential):
from agentiam import AgentIAMClient, AgentGatewayClient

client = AgentIAMClient(base_url="https://agentiam.example.com")
cred = client.credentials.exchange(agent_id=AGENT_ID, audience="https://api.example.com")
gateway = AgentGatewayClient(gateway_url="https://gateway.agentiam.example.com", credential=cred)
response = gateway.invoke(target_url="https://api.example.com/data", method="GET")
```

### Step 4: Revoke Static Keys

After verifying the agent works with AgentIAM credentials, revoke the static API key.
Set a migration deadline — the AgentIAM anti-pattern detector rejects new static key
registrations automatically.

---

## Migration 2: From Shared Service Accounts

**Current state:** Multiple agents share a single service account (Kubernetes SA,
IAM role, or OAuth client).

**Risk:** Shared identity means you cannot attribute actions to individual agents,
cannot revoke access for one agent without affecting all, and cannot enforce
per-agent least-privilege.

### Step 1: Map Shared Account to Individual Agents

Identify which agents use the shared account:

```bash
# Check Kubernetes pods using a shared SA
kubectl get pods --all-namespaces -o json | \
  jq '.items[] | select(.spec.serviceAccountName=="shared-agent-sa") | .metadata.name'
```

### Step 2: Register Each Agent Individually

Each agent gets its own WIMSE/SPIFFE identity and credential scope:

```typescript
// Register each agent separately with scoped capabilities
const agents = ['order-agent', 'invoice-agent', 'email-agent'];

for (const name of agents) {
  const agent = await client.agents.register({
    name,
    humanSponsorId: 'sponsor-123',
    team: 'ops',
    agentType: name,
    capabilities: getAgentCapabilities(name), // Per-agent minimal scope
  });
  console.log(`Registered ${name}: ${agent.spiffeId}`);
}
```

### Step 3: Update Kubernetes RBAC

Replace the shared ServiceAccount with per-agent SPIRE workload entries:

```yaml
# Before: shared ServiceAccount
apiVersion: v1
kind: ServiceAccount
metadata:
  name: shared-agent-sa

# After: SPIRE handles identity — no Kubernetes SA needed for auth.
# SPIRE registers each agent pod automatically when the AgentIAM registry
# entry is created. The X.509-SVID is injected via sidecar.
```

---

## Migration 3: From OAuth with Static Client Secrets

**Current state:** Agents authenticate to OAuth 2.0 using a `client_id` + `client_secret`
stored in configuration.

**Risk:** Static client secrets are equivalent to passwords — they must be manually
rotated, are often shared across environments, and when leaked expose all clients
that share the secret.

### Step 1: Replace Static Secret with SPIFFE-Backed Dynamic Registration

AgentIAM uses OAuth 2.0 Dynamic Client Registration (RFC 7591) with SPIFFE credentials:

```bash
# AgentIAM automatically registers dynamic OAuth clients when agents are provisioned.
# No client_secret is generated — authentication uses the SPIFFE SVID instead.

# The credential exchange endpoint converts SPIFFE SVID → OAuth access token:
curl -X POST https://agentiam.example.com/v1/credentials/exchange \
  --cert /run/spire/certs/svid.pem \
  --key /run/spire/certs/key.pem \
  --cacert /run/spire/certs/bundle.pem \
  -d '{"agentId": "agent-abc", "audience": "https://api.example.com"}'
```

### Step 2: Update Agent Code

```python
# Before (static secret):
import requests
response = requests.post("https://keycloak.example.com/token", data={
    "grant_type": "client_credentials",
    "client_id": "my-agent",
    "client_secret": os.environ["CLIENT_SECRET"],
})

# After (SPIFFE credential, zero static secrets):
from agentiam import AgentIAMClient
client = AgentIAMClient(base_url="https://agentiam.example.com")
# Credentials come from SPIRE workload API — no secrets in code or env vars
token = client.credentials.get_current_token(audience="https://api.example.com")
```

---

## Migration 4: From AWS IAM Roles (Without SPIFFE)

**Current state:** Agents run as ECS tasks or Lambda functions using IAM roles for
authentication. Works for AWS APIs but doesn't provide verifiable identity for
non-AWS resources or cross-cloud scenarios.

### Approach: Add SPIFFE Layer on Top of IAM Roles

AgentIAM does not replace AWS IAM roles — it adds a WIMSE/SPIFFE identity layer:

```bash
# Deploy SPIRE server alongside your ECS/Lambda agents.
# Configure ECS task attestation (or Lambda layer attestation).
# SPIRE issues X.509-SVIDs which AgentIAM exchanges for cross-service tokens.

# ECS task definition: add SPIRE agent sidecar
{
  "name": "spire-agent",
  "image": "ghcr.io/spiffe/spire-agent:1.9",
  "environment": [
    {"name": "SPIRE_SERVER_ADDRESS", "value": "spire.agentiam.example.com"}
  ],
  "mountPoints": [
    {"sourceVolume": "spire-socket", "containerPath": "/run/spire/sockets"}
  ]
}
```

---

## Migration 5: From Username/Password Agent Authentication

**Current state:** Agents authenticate using hardcoded or vault-stored username/password
credentials against APIs that require basic auth or form-based login.

**Risk:** Passwords are human-credential formats misused for machine identity —
they have no cryptographic binding, expire on human timescales, and are impossible
to attribute when shared.

### Approach: Use the Agent Identity Gateway for Legacy Translation

AgentIAM's Agent Identity Gateway acts as a translation layer — agents authenticate
to the gateway using SPIFFE credentials, and the gateway translates to whatever
protocol the legacy service requires:

```yaml
# Gateway configuration for legacy basic-auth service
routes:
  - name: legacy-erp-system
    upstream: https://erp.legacy.example.com
    auth:
      type: basic
      credentialRef: vault://secret/erp-service-account  # Fetched at runtime from Vault
    agentRequirements:
      spiffeId: "spiffe://agentiam.example.com/finance/*/erp-agent"
      requiredScopes: ["erp:read"]
```

The agent presents its SPIFFE credential to the gateway; the gateway fetches
the legacy credential from Vault at runtime and injects it into the upstream request.
Agents never possess the legacy credential.

---

## Migration Timeline Recommendations

| Phase | Duration | Actions |
|-------|----------|---------|
| Discovery | 2 weeks | Inventory all agents; use shadow agent discovery |
| Registration | 2 weeks | Register all agents in AgentIAM; assign human sponsors |
| Parallel Run | 2 weeks | Run both old and new auth in parallel; validate |
| Cutover | 1 week | Switch agents to AgentIAM credentials; revoke legacy creds |
| Verification | 1 week | Confirm no legacy auth in use; close shadow agent findings |

---

## Anti-Pattern Detection

AgentIAM's anti-pattern detector automatically rejects:

- Static API keys (HTTP 400: `"Static API keys are an anti-pattern per IETF draft-klrc-aiagent-auth-00"`)
- Shared service account registrations (HTTP 400: `"Each agent must have a unique identity"`)
- Credentials with no expiration policy (HTTP 400: `"Credential TTL is required"`)

These enforcement points are logged as audit events and surfaced in the
compliance dashboard.

---

## Further Reading

- [Architecture Guide](architecture-guide.md)
- [Deployment Guide](deployment-guide.md)
- [TypeScript Quickstart](quickstart-typescript.md)
- [Python Quickstart](quickstart-python.md)
- [Go Quickstart](quickstart-go.md)
