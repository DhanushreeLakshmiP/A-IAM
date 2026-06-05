# AgentIAM

**Enterprise-grade Identity and Access Management for AI Agents**

AgentIAM is an identity control plane purpose-built for autonomous and semi-autonomous
AI agents. It gives every agent a verifiable, short-lived identity; enforces fine-grained,
purpose-bound authorization on every action; and produces a tamper-evident audit trail of
who (which human) asked which agent to do what, through which delegation chain.

It is aligned with the IETF `draft-klrc-aiagent-auth-00` (AIMS/WIMSE) drafts, the OpenID
Foundation *Identity Management for Agentic AI* whitepaper, and the NIST AI Agent Standards
Initiative.

---

## Why AgentIAM

Traditional IAM was designed for humans and long-lived service accounts. AI agents break
those assumptions: they are spawned dynamically, act on behalf of humans (and other agents),
call each other in deep chains, and need narrowly-scoped, time-bound authority for a single
task. AgentIAM addresses this with:

- **Cryptographic workload identity** — SPIFFE/SPIRE-issued, short-lived credentials with
  zero secrets at rest.
- **Actor-chain provenance** — every per-hop token carries the full lineage
  (`human → agent → agent → tool`), so any downstream service can reconstruct accountability
  from the JWT alone.
- **Purpose-bound, fine-grained authorization** — OpenFGA (Google Zanzibar-style ReBAC),
  OPA/Rego, Cedar, and AuthZEN evaluated per request, scoped to a declared *mission*.
- **Human-in-the-loop controls** — CIBA-based step-up approval, tiered autonomy, and
  emergency revocation via a Guardian agent.
- **Continuous assurance** — behavioral anomaly detection, shadow-agent discovery,
  Shared Signals Framework (SSF/CAEP) events, SIEM forwarding, and automated compliance
  reporting (SOX, HIPAA, GDPR, EU AI Act, NIST AI RMF, FedRAMP).

---

## Architecture

AgentIAM implements the IETF's nine-layer Agent Identity Management System (AIMS):

| Layer | Component       | Implementation |
|-------|-----------------|----------------|
| L1    | Identifier      | WIMSE/SPIFFE IDs (`spiffe://<trust-domain>/<org>/<team>/<type>/<instance>`) |
| L2    | Credentials     | Short-lived X.509-SVID, JWT-SVID, WIT via SPIRE |
| L3    | Attestation     | K8s workload + binary hash + TEE multi-attestation |
| L4    | Provisioning    | SPIRE runtime injection, zero credentials at rest |
| L5    | Authentication  | mTLS + WIMSE Proof Tokens (WPTs) |
| L6    | Authorization   | OAuth 2.0, Transaction Tokens, CIBA, STS per-hop JWTs, OPA/Rego, OpenFGA |
| L7    | Observability   | Tamper-evident audit trail, SSF/CAEP/RISC, SIEM forwarding |
| L8    | Policy          | Policy-as-code (OpenFGA, OPA/Rego, Cedar, AuthZEN) |
| L9    | Compliance      | Automated compliance reporting & evidence packaging |

The platform is a **TypeScript monorepo** (npm workspaces) with a NestJS control-plane
server at its core, surrounded by client SDKs (TypeScript, Python, Go), a CLI, a React
admin console, and infrastructure-as-code for Docker, Kubernetes/Helm, SPIRE, and
multi-cloud Terraform.

---

## Project Structure

```
agentiam/
├── packages/
│   ├── server/          # NestJS API server — the Identity Control Plane (~58 feature modules)
│   ├── shared/          # Shared TypeScript types, constants, SPIFFE validation
│   ├── sdk-typescript/  # TypeScript SDK (@agentiam/sdk) — A2A client, Guardian, WPT
│   ├── sdk-python/      # Python SDK (agentiam-sdk) — A2A client + Guardian client
│   ├── sdk-go/          # Go SDK (github.com/agentiam/sdk-go) — A2A client + RoundTripper
│   ├── cli/             # `agentiam` CLI (register / list / revoke / audit / inspect)
│   └── admin-console/   # React + Vite admin UI (mesh, compliance, actor-chain dashboards)
├── infrastructure/
│   ├── docker/          # Docker Compose dev stack + server Dockerfile + Keycloak realm
│   ├── helm/            # Helm charts: agentiam, spire-server, spire-agent
│   ├── terraform/       # Multi-cloud modules (aws / gcp / azure / shared)
│   ├── k8s/             # Raw manifests (namespaces, network policies, STS deployment)
│   └── opa/             # OPA/Rego policy bundles
├── deploy/
│   └── helm/            # Sidecar-injector mutating-webhook chart
├── docs/
│   ├── adr/             # Architecture Decision Records (001–006)
│   ├── developer/       # Quickstarts (TS/Py/Go), architecture, deployment, migration guides
│   ├── runbooks/        # Incident runbooks (credential compromise, SPIRE outage, etc.)
│   ├── security/        # FedRAMP SSP, security architecture
│   └── openapi.yaml     # Generated OpenAPI specification
├── scripts/             # Dev setup, SDK generation, k6 load tests
├── tests/               # Cross-cutting E2E suites (actor-chain, UPEP, mesh, adversarial)
└── .github/workflows/   # CI pipeline (lint, build, test, scan, helm-lint)
```

---

## Quick Start

### Prerequisites

- Node.js >= 20, npm >= 10
- Docker & Docker Compose
- (Optional) Kubernetes cluster with Helm for production deployment

### Local Development

```bash
# Install dependencies (all workspaces)
npm install

# Copy the env template and fill in the CHANGE_ME secrets
cp packages/server/.env.example packages/server/.env

# Start infrastructure: PostgreSQL, Redis, Keycloak, OpenFGA, OPA
npm run docker:up

# Generate the Prisma client, run migrations, and seed dev data
npm run db:generate
npm run db:migrate
npm run db:seed

# Start the server in watch mode
npm run dev
```

The server starts at `http://localhost:3000` (global prefix `/api/v1`) with interactive
Swagger UI at `http://localhost:3000/api/docs` and the raw OpenAPI JSON at
`http://localhost:3000/api/docs-json`.

### Local Service Ports

| Service   | Port  | Purpose |
|-----------|-------|---------|
| Server    | 3000  | AgentIAM control-plane API |
| OpenFGA   | 3001 (REST) / 3002 (gRPC) | Fine-grained authorization engine |
| PostgreSQL| 5432  | Agent registry & audit datastore |
| Redis     | 6379  | Token cache, JTI replay detection, mesh time-series |
| Keycloak  | 8080  | Reference IdP / authorization server |
| OPA       | 8181  | Rego policy engine sidecar |

---

## Capabilities

The control-plane server is composed of ~58 NestJS feature modules backed by 66 Prisma
data models. Grouped by AIMS layer:

**Identity & Credentials (L1–L4)**
- Agent registry with WIMSE/SPIFFE identifiers, lifecycle states, and autonomy levels
- SPIRE integration, short-lived credential management, rotation & cleanup schedulers
- Multi-signal attestation (K8s workload, binary hash, TEE), hardware-key storage
- Automated provisioning and sidecar-injector mutating webhook

**Authentication & Gateway (L5)**
- mTLS authentication, WIMSE Proof Tokens (WPT)
- Agent Identity Gateway with rate limiting, MCP security, dynamic client registration,
  and OAuth discovery (`.well-known`)

**Authorization (L6)**
- OAuth 2.0 (client-credentials + three-scenario authorization), Transaction Tokens
- Security Token Service (STS) issuing per-hop JWTs with embedded **actor chains**
- Delegation chains / on-behalf-of, JIT access, CIBA human-in-the-loop, cross-domain chaining
- OpenFGA ReBAC, Cedar, AuthZEN, OPA policy engine, purpose-bound auth, missions,
  tiered autonomy, Dynamic Access Control (DAC), Unified Policy Enforcement Plane (UPEP)

**Observability & Threat Detection (L7)**
- Tamper-evident, hash-chained audit trail with IETF-mandated fields
- Shared Signals Framework (SSF/CAEP/RISC), SIEM forwarding, forensic export
- Behavioral anomaly detection with CIBA escalation, shadow-agent discovery
- Guardian agent (monitoring + emergency revocation), agent-mesh topology & cycle detection

**Policy, Compliance & Enterprise (L8–L9)**
- Policy versioning, simulation, and GitOps deployment
- Compliance automation: SOX, HIPAA, GDPR, EU AI Act, NIST AI RMF, privacy controls, FedRAMP
- Access reviews & orphan detection, multi-tenant isolation, security hardening
- FAIR risk scoring, agent marketplace governance, economic identity, rate limiting & metering
- Federation across trust domains; phase-gate readiness checks

### Selected API Endpoints

The full, always-current contract is published via Swagger (`/api/docs`). A representative
subset of the agent-lifecycle and audit routes:

| Method | Path | Description |
|--------|------|-------------|
| POST   | `/api/v1/agents` | Register a new agent with a SPIFFE ID |
| GET    | `/api/v1/agents` | List agents (paginated, filterable) |
| GET    | `/api/v1/agents/:id` | Get agent details |
| PATCH  | `/api/v1/agents/:id` | Update agent metadata |
| DELETE | `/api/v1/agents/:id` | Deprovision agent (soft/hard delete) |
| POST   | `/api/v1/agents/:id/suspend` | Suspend an agent |
| POST   | `/api/v1/agents/:id/reactivate` | Reactivate a suspended agent |
| POST   | `/api/v1/sts/token` | Issue an SVID-validated per-hop JWT (actor-chain) |
| GET    | `/api/v1/sts/.well-known/jwks.json` | JWKS for token consumers |
| POST   | `/api/v1/authz/fga/check` | OpenFGA ad-hoc authorization check |
| GET    | `/api/v1/audit/agents/:id` | Get an agent's audit trail |
| GET    | `/api/v1/audit/agents/:id/verify` | Verify audit-chain integrity |
| GET    | `/api/v1/health` | Health check |

---

## Client SDKs

All SDKs implement the standardized **A2A (agent-to-agent) client** that performs the STS
token exchange and propagates the actor chain across hops, plus a token cache with
pre-expiry refresh and exponential-backoff retry.

| SDK | Package | Highlights |
|-----|---------|------------|
| TypeScript | `@agentiam/sdk` | `A2AClient`, Axios interceptor & fetch middleware; `AsyncLocalStorage` chain propagation; Guardian & WPT clients |
| Python | `agentiam-sdk` | `A2AClient` with `contextvars`; `httpx` transport & `aiohttp` middleware; `GuardianAgentClient` |
| Go | `github.com/agentiam/sdk-go` | `A2AClient` with `context.Context` propagation; drop-in `http.RoundTripper` |

```typescript
// TypeScript — call a downstream agent with automatic actor-chain propagation
import { A2AClient } from '@agentiam/sdk';

const client = new A2AClient({ stsBaseUrl, agentId, getSvid });
const response = await client.call(destinationSpiffeId, url, 'POST', body);
```

See `docs/developer/quickstart-{typescript,python,go}.md` for full examples.

---

## CLI & Admin Console

- **CLI** (`@agentiam/cli`, binary `agentiam`): manage agents from the command line —
  `register`, `list`, `revoke`, `audit`, `inspect`.
- **Admin Console** (`@agentiam/admin-console`, React + Vite): dashboards for the agent
  mesh, compliance, actor-chain visualization, federation, UPEP, FAIR risk, security
  hardening, access reviews, shadow-agent discovery, tenant administration, and the
  marketplace catalog. Run with `npm run dev --workspace=packages/admin-console`.

---

## Deployment

### Kubernetes (Helm)

```bash
# Deploy SPIRE (workload identity issuer)
helm install spire-server infrastructure/helm/spire-server -n spire --create-namespace
helm install spire-agent  infrastructure/helm/spire-agent  -n spire

# Deploy the AgentIAM control plane
helm install agentiam infrastructure/helm/agentiam -n agentiam --create-namespace

# (Optional) Deploy the sidecar-injector mutating webhook
helm install agentiam-sidecar-injector deploy/helm/agentiam-sidecar-injector -n agentiam
```

The Helm chart supports external-secrets integration. Multi-cloud infrastructure
provisioning (AWS / GCP / Azure) is available under `infrastructure/terraform/`, and raw
manifests (namespaces, network policies) under `infrastructure/k8s/`.

See `docs/developer/deployment-guide.md` for a complete production runbook.

---

## Development

```bash
npm run build          # Build all workspaces
npm run test           # Run unit tests across workspaces
npm run test:cov       # Run tests with coverage
npm run lint           # Lint all workspaces
npm run format         # Prettier format
npm run docker:down    # Tear down the local stack
```

End-to-end suites live in `tests/` (cross-language actor chains, 5-hop delegation,
UPEP performance & cross-protocol, agent-mesh circular detection, adversarial security).

### Continuous Integration

The `.github/workflows/ci.yml` pipeline runs on every push and PR:
lint + format check, multi-workspace build, tests against live PostgreSQL/Redis services,
Helm chart linting, and security scanning — Snyk + `npm audit` (dependency), Semgrep (SAST),
and Trivy (container image). Docker images are built on `main`.

---

## Key Design Decisions (ADRs)

- **ADR-001** — SPIFFE IDs as WIMSE identifiers with hierarchical naming
- **ADR-002** — Four credential types, all short-lived, zero at rest
- **ADR-003** — Tiered multi-attestation based on agent risk classification
- **ADR-004** — Security Token Service (STS) design for per-hop JWTs
- **ADR-005** — Unified Policy Enforcement Plane (UPEP) design
- **ADR-006** — A2A client design and actor-chain propagation

Full details in `docs/adr/`.

---

## Standards Compliance

- IETF `draft-klrc-aiagent-auth-00` — Agent Authentication and Authorization
- IETF `draft-ietf-wimse-arch-07` — WIMSE Architecture
- IETF `draft-ietf-wimse-identifier-01` — Workload Identifier
- IETF `draft-ietf-oauth-transaction-tokens-07` — Transaction Tokens
- OpenID Foundation — Identity Management for Agentic AI
- OpenID Shared Signals Framework (SSF) / CAEP / RISC
- NIST AI Agent Standards Initiative & NIST AI RMF

---

## Documentation

| Topic | Location |
|-------|----------|
| Architecture deep-dive | `docs/developer/architecture-guide.md` |
| Deployment guide | `docs/developer/deployment-guide.md` |
| SDK quickstarts | `docs/developer/quickstart-{typescript,python,go}.md` |
| Migration guide | `docs/developer/migration-guide.md` |
| Incident runbooks | `docs/runbooks/` |
| Security architecture & FedRAMP SSP | `docs/security/` |
| Product requirements (PRD) | `PRD-IAM-for-AI-Agents-v2.0-IETF-Aligned.md` |
| Implementation roadmap | `AgentIAM-Sprint-Implementation-Plan-48-Weeks.md` |
| Release history | `CHANGELOG.md` |
