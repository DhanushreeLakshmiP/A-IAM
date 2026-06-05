# AgentIAM Platform Datasheet

**Enterprise-Grade Identity and Access Management for AI Agents**

*Version 1.0 | March 2026*

---

## Executive Summary

AgentIAM is the industry's first enterprise IAM platform purpose-built for autonomous AI agents, implementing the complete IETF Agent Identity Management System (AIMS) nine-layer stack defined in draft-klrc-aiagent-auth-00. AgentIAM replaces static API keys, shared service accounts, and bolted-on workarounds with cryptographically verifiable agent identities, short-lived credentials, transaction-scoped authorization, and continuous behavioral monitoring — all while maintaining an unbreakable human accountability chain.

### The Challenge

| Statistic | Source |
|-----------|--------|
| **84%** of organizations doubt they could pass an agent-focused compliance audit | Industry Survey 2025 |
| **88%** reported confirmed or suspected AI agent security incidents in the past year | Industry Survey 2025 |
| **44%** rely on static API keys for agent authentication | Industry Survey 2025 |
| **43%** use username-password combinations for agents | Industry Survey 2025 |
| Only **21.9%** treat AI agents as independent identity-bearing entities | Industry Survey 2025 |
| Only **18%** express confidence their current IAM can manage agent identities | Industry Survey 2025 |

---

## 1. Platform Modules

AgentIAM is organized as a monorepo with six packages and 47 server modules spanning the full AIMS stack.

### Package Overview

| Package | Description |
|---------|-------------|
| **`server`** | NestJS-based Identity Control Plane — the core platform API |
| **`admin-console`** | React-based administration UI for governance and operations |
| **`sdk-typescript`** | TypeScript SDK for agent integration |
| **`sdk-python`** | Python SDK for agent integration |
| **`cli`** | Command-line tool for agent lifecycle management |
| **`shared`** | Shared types, constants, and validation logic |

### Server Modules by AIMS Layer

#### Layer 1-4: Identity, Credentials, Attestation & Provisioning

| Module | Function |
|--------|----------|
| **Agent Registry** | WIMSE-compliant agent registration with auto-generated SPIFFE IDs (`spiffe://<trust-domain>/<org>/<team>/<type>/<instance>`) |
| **Credential Manager** | Issuance and rotation of short-lived X.509-SVID, JWT-SVID, and WIT credentials (≤1hr TTL) |
| **SPIRE Integration** | Workload identity issuance via SPIRE with automatic sidecar injection |
| **Attestation Engine** | Multi-layer attestation: Kubernetes SAT + binary hash + hardware TEE |
| **Provisioning** | Runtime credential injection — zero credentials at rest |
| **Hardware Key Manager** | HSM-backed key storage via AWS CloudHSM or HashiCorp Vault |

#### Layer 5: Authentication

| Module | Function |
|--------|----------|
| **mTLS Auth** | X.509-SVID-based mutual TLS with auto-rotated certificates |
| **WIMSE Proof Token (WPT)** | Proof-of-possession tokens bound to specific HTTP requests (non-bearer semantics) |
| **Agent Identity Gateway** | Central policy enforcement point with multi-protocol translation and token exchange |

#### Layer 6: Authorization

| Module | Function |
|--------|----------|
| **OAuth 2.0 Server** | Full OAuth 2.0 authorization server with Client Credentials, Authorization Code, and JWT grants |
| **Transaction Tokens** | Downscoped, transaction-bound, short-lived tokens for multi-hop flows (5-min default TTL) |
| **Delegation Manager** | On-Behalf-Of (OBO) token exchange with delegation depth limits (max 5 hops) and mandatory scope attenuation |
| **Cross-Domain Chaining** | OAuth Identity and Authorization Chaining across trust domains (draft-ietf-oauth-identity-chaining-08) |
| **CIBA** | Human-in-the-loop authorization via Client Initiated Backchannel Authentication for high-risk actions |
| **Policy Engine (OPA/Rego)** | Attribute-based access control (ABAC) with OPA/Rego policies |
| **Cedar Policy** | Fine-grained authorization using AWS Cedar policy language |
| **AuthZEN** | OpenID AuthZEN-compliant interoperable authorization API |
| **Purpose-Bound Auth** | Task-scoped authorization — access limited to declared task intent and time windows |
| **Tiered Autonomy** | Autonomy level enforcement per agent risk classification |
| **ReBAC** | Relationship-based access control for complex organizational hierarchies |
| **JIT Access** | Just-In-Time credential issuance with dynamic provisioning via Vault/KMS |

#### Layer 7: Observability & Remediation

| Module | Function |
|--------|----------|
| **Audit Trail** | Tamper-evident audit logging with IETF-mandated fields (agent ID, human sponsor, resource, action, attestation state, correlation ID) |
| **SSF (CAEP/RISC)** | OpenID Shared Signals Framework for real-time revocation (<30s global propagation) |
| **Behavioral Anomaly Detection** | ML-based baseline learning (7-day rolling window) detecting access time anomalies, unusual resource patterns, and privilege escalation |
| **Shadow Agent Discovery** | Automated detection of unregistered agents via network traffic, API gateway logs, and cloud provider scanning (>90% detection in 24hrs) |
| **SIEM Integration** | Native connectors for Splunk, Microsoft Sentinel, and Google Chronicle |
| **Guardian Agent API** | API surface for supervisory AI agents to monitor and intervene in agent behavior |
| **Forensic Investigation** | Complete execution chain reconstruction with delegation authority tracking and timeline analysis |

#### Layers 8-9: Policy & Compliance

| Module | Function |
|--------|----------|
| **Compliance Automation** | Pre-built mappings for SOX, HIPAA, GDPR/DPDPA, and EU AI Act with auto-generated evidence chains |
| **FedRAMP** | FedRAMP Moderate authorization readiness and compliance automation |
| **Policy Versioning** | Full version history with diff tracking for all policy changes |
| **Policy-as-Code (Git)** | Git-based policy management with PR-driven review and approval workflows |
| **Policy Simulation** | Sandbox testing of policy changes against production data before deployment |
| **Access Review** | Periodic access recertification workflows with manager and sponsor approvals |

#### Enterprise & Advanced

| Module | Function |
|--------|----------|
| **Multi-Tenant** | Isolated PostgreSQL schemas (RLS), separate SPIRE trust domains, dedicated Keycloak realms per tenant |
| **Federation** | Cross-organizational trust federation with peer trust domains |
| **A2A Protocol** | Google A2A protocol v0.3 support with agent card validation and signed security cards |
| **Marketplace Governance** | Third-party agent onboarding, verification, and lifecycle management |
| **Economic Identity** | Agent economic identity for payments and billing attribution |
| **FAIR Risk Quantification** | Per-agent risk quantification using the FAIR framework |
| **Sidecar Injector** | Automatic SPIRE sidecar injection for agent pods in Kubernetes |

---

## 2. Key Features

### Identity & Credential Management
- **WIMSE/SPIFFE-Based Identities** — Every agent receives a cryptographically verifiable workload identity following the hierarchical SPIFFE ID format, not a username or service account
- **Zero Credentials at Rest** — All credentials are injected at runtime via SPIRE; nothing is stored on disk; all credentials have ≤1hr TTL with automatic rotation
- **Multi-Layer Workload Attestation** — Three-factor attestation combining Kubernetes Service Account Token + binary hash verification + hardware TEE attestation

### Authentication & Authorization
- **Transaction-Scoped Authorization** — Access tokens are exchanged for downscoped, non-reusable Transaction Tokens at every trust boundary, preventing lateral movement
- **Multi-Hop Delegation Chains** — On-Behalf-Of token exchange with mandatory scope attenuation at each hop (max 5 hops) and full provenance tracking
- **CIBA Human-in-the-Loop** — High-risk actions (financial thresholds, sensitive data access, critical infrastructure changes) trigger real-time human approval via push notification
- **Triple Policy Engine** — Concurrent support for OPA/Rego, Cedar, and AuthZEN policy evaluation for maximum organizational flexibility

### Observability & Security
- **Real-Time Behavioral Anomaly Detection** — ML-based baseline learning with 7-day rolling window detects deviations in access patterns, timing, and resource usage
- **<30-Second Emergency Revocation** — SSF/CAEP signals propagate globally for immediate session termination and token invalidation
- **Shadow Agent Discovery** — Automated detection of unregistered agents across network traffic, API gateways, and cloud environments with >90% detection rate within 24 hours
- **Guardian Agent API** — External supervisory AI can monitor, alert, and intervene in agent behavior through a dedicated API

### Governance & Compliance
- **Human Accountability Chain** — 100% of autonomous agent actions are traceable to a human sponsor through verifiable delegation chains
- **Automated Compliance Reporting** — Pre-built regulatory mappings for SOX, HIPAA, GDPR, EU AI Act, and FedRAMP with auto-generated evidence packages
- **Policy-as-Code** — Git-managed policies with version control, diff tracking, simulation testing, and PR-based approval workflows

### Developer Experience
- **Multi-Language SDKs** — TypeScript and Python SDKs with idiomatic APIs; Go SDK planned
- **CLI Tool** — Full agent lifecycle management from the command line
- **Admin Console** — React-based governance dashboard for operations teams
- **OpenAPI Documentation** — Complete Swagger UI at `/api/docs` for all REST endpoints

---

## 3. Differentiators

| Differentiator | AgentIAM | Traditional IAM / Competitors |
|----------------|----------|-------------------------------|
| **IETF AIMS Alignment** | First platform implementing the full 9-layer AIMS stack (draft-klrc-aiagent-auth-00) | No AIMS alignment; agents treated as users or service accounts |
| **Agents as Workloads** | WIMSE/SPIFFE workload identities with cryptographic attestation | Username/password, static API keys, or shared service accounts |
| **Full Stack Coverage** | Complete L1-L9 stack — no gaps requiring third-party bolt-ons | Partial coverage requiring integration of 5-10 point solutions |
| **Transaction Tokens** | Downscoped, non-reusable Transaction Tokens at every trust boundary | Forwarded access tokens or re-used credentials across service hops |
| **Human Accountability** | Every action traceable to a human sponsor via cryptographic delegation chains | No systematic agent-to-human attribution |
| **Protocol-Native** | Built on IETF/OpenID open standards (WIMSE, SPIFFE, OAuth 2.0, SSF, CIBA) | Proprietary frameworks with vendor lock-in |
| **Guardian Agent API** | Native API for supervisory AI integration (Gartner-recommended pattern) | No support for AI-supervised-AI governance |
| **Zero Trust by Default** | Every interaction requires fresh authentication and authorization; continuous attestation | Perimeter-based trust with long-lived sessions |
| **Shadow Agent Detection** | Active scanning across network, API gateways, and cloud providers | No visibility into unregistered agents |
| **Post-Quantum Ready** | Architecture designed for cryptographic agility with PQC migration path | No post-quantum considerations |

---

## 4. Functional Architecture

### AIMS Nine-Layer Stack

```
┌─────────────────────────────────────────────────────────────────┐
│  L9 — COMPLIANCE          Automated reporting (SOX, HIPAA,     │
│                            GDPR, EU AI Act, FedRAMP)           │
├─────────────────────────────────────────────────────────────────┤
│  L8 — POLICY              OPA/Rego + Cedar + AuthZEN           │
│                            Policy-as-Code with Git workflows   │
├─────────────────────────────────────────────────────────────────┤
│  L7 — OBSERVABILITY       Tamper-evident audit trail           │
│                            SSF (CAEP/RISC), anomaly detection  │
│                            Shadow agent discovery, SIEM, forensics │
├─────────────────────────────────────────────────────────────────┤
│  L6 — AUTHORIZATION       OAuth 2.0, Transaction Tokens        │
│                            CIBA, delegation chains, ReBAC      │
│                            Purpose-bound, tiered autonomy      │
├─────────────────────────────────────────────────────────────────┤
│  L5 — AUTHENTICATION      mTLS (X.509-SVID) + WIMSE Proof     │
│                            Tokens + Agent Identity Gateway     │
├─────────────────────────────────────────────────────────────────┤
│  L4 — PROVISIONING        SPIRE runtime injection              │
│                            Zero credentials at rest            │
├─────────────────────────────────────────────────────────────────┤
│  L3 — ATTESTATION         K8s SAT + binary hash + TEE         │
│                            Multi-layer workload verification   │
├─────────────────────────────────────────────────────────────────┤
│  L2 — CREDENTIALS         X.509-SVID, JWT-SVID, WIT           │
│                            ≤1hr TTL, auto-rotation             │
├─────────────────────────────────────────────────────────────────┤
│  L1 — IDENTIFIER          WIMSE/SPIFFE IDs                     │
│                            spiffe://<domain>/<org>/<team>/      │
│                            <type>/<instance>                    │
└─────────────────────────────────────────────────────────────────┘
```

### Core Data Flow

```
┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐
│  Agent   │───▶│ Register │───▶│ Attest   │───▶│ Provision│───▶│  Authn   │
│  Deploy  │    │ (L1)     │    │ (L3)     │    │ SVID(L4) │    │  mTLS+WPT│
└──────────┘    └──────────┘    └──────────┘    └──────────┘    └─────┬────┘
                                                                      │
┌──────────┐    ┌──────────┐    ┌──────────┐    ┌──────────┐         │
│  Comply  │◀───│  Audit   │◀───│  Execute │◀───│  Authz   │◀────────┘
│  Report  │    │  Log(L7) │    │  Action  │    │  TxToken │
│  (L9)    │    │          │    │          │    │  (L6)    │
└──────────┘    └──────────┘    └──────────┘    └──────────┘
```

### Key Integration Points

| Integration | Protocol | Purpose |
|-------------|----------|---------|
| Corporate IdP | OIDC/SAML | Human sponsor identity verification |
| SPIRE Server | Workload API | SVID issuance, attestation, rotation |
| Keycloak | OAuth 2.0 / OIDC | Authorization server, token issuance |
| OPA Server | REST / Bundle | Policy evaluation and management |
| SIEM (Splunk/Sentinel/Chronicle) | Syslog / REST | Security event forwarding |
| HashiCorp Vault / AWS CloudHSM | PKCS#11 / API | HSM-backed key storage |
| MCP Servers | MCP Protocol | Tool-use security integration |

---

## 5. Technical Architecture

### Technology Stack

| Layer | Technology | Version |
|-------|-----------|---------|
| **Runtime** | Node.js | 20+ |
| **API Framework** | NestJS | 10.3+ |
| **ORM** | Prisma | 5.11+ |
| **Database** | PostgreSQL | 16+ |
| **Cache / Sessions** | Redis | 7+ |
| **Frontend** | React + Vite | 18.3+ |
| **Identity Provider** | Keycloak | 24+ |
| **Workload Identity** | SPIRE | 1.9+ |
| **Policy Engine** | OPA (Open Policy Agent) | Latest |
| **Policy Language** | Rego, Cedar, AuthZEN | Latest |
| **Container Runtime** | Docker | 24+ |
| **Orchestration** | Kubernetes | 1.29+ |
| **Package Management** | Helm | 3.14+ |
| **CI/CD** | GitHub Actions | Latest |
| **Language** | TypeScript | 5.4+ |

### Standards Compliance

| Standard | Specification | Status |
|----------|---------------|--------|
| IETF AIMS | draft-klrc-aiagent-auth-00 | Full L1-L9 implementation |
| WIMSE Architecture | draft-ietf-wimse-arch-07 | Implemented |
| WIMSE Identifier | draft-ietf-wimse-identifier-01 | Implemented |
| SPIFFE | spiffe.io specification | Implemented |
| OAuth 2.0 | RFC 6749, RFC 7591 | Implemented |
| Transaction Tokens | draft-ietf-oauth-transaction-tokens-07 | Implemented |
| OAuth Identity Chaining | draft-ietf-oauth-identity-chaining-08 | Implemented |
| Token Exchange | RFC 8693 | Implemented |
| OpenID CIBA | OpenID CIBA Core | Implemented |
| Shared Signals Framework | OpenID SSF (CAEP + RISC) | Implemented |
| AuthZEN | OpenID AuthZEN | Implemented |
| OpenID Agentic AI | OpenID Foundation Whitepaper | Aligned |
| NIST AI Agent Standards | NIST Initiative | Aligned |

### Component Architecture

```
┌───────────────────────────────────────────────────────────────────────────┐
│                          External Clients                                │
│        (AI Agents, SDKs, CLI, Admin Console, Corporate IdP)              │
└─────────────────────────────────┬─────────────────────────────────────────┘
                                  │ HTTPS / mTLS
┌─────────────────────────────────▼─────────────────────────────────────────┐
│                     Ingress Controller (NGINX)                            │
│                     TLS termination + rate limiting                       │
└─────────────────────────────────┬─────────────────────────────────────────┘
                                  │
        ┌─────────────────────────┼──────────────────────────┐
        │                         │                          │
┌───────▼────────┐  ┌────────────▼──────────┐  ┌────────────▼──────────┐
│  AgentIAM API  │  │  Agent Identity       │  │  Admin Console        │
│  Server        │  │  Gateway              │  │  (React SPA)          │
│  (NestJS)      │  │  (Policy Enforcement) │  │                       │
│  3+ replicas   │  │  3+ replicas          │  │                       │
└───────┬────────┘  └────────────┬──────────┘  └───────────────────────┘
        │                        │
        ├────────────────────────┤
        │                        │
┌───────▼───┐  ┌────────▼────┐  ┌──────────┐  ┌──────────┐  ┌──────────┐
│PostgreSQL │  │   Redis     │  │  SPIRE   │  │ Keycloak │  │   OPA    │
│  (RLS)    │  │  (Cache)    │  │  Server  │  │  (OAuth) │  │ (Policy) │
│           │  │             │  │          │  │          │  │          │
└───────────┘  └─────────────┘  └─────┬────┘  └──────────┘  └──────────┘
                                      │
                                ┌─────▼────┐
                                │  SPIRE   │
                                │  Agent   │
                                │(DaemonSet)│
                                └──────────┘
```

### Security Controls

| Control | Implementation |
|---------|---------------|
| Transport encryption | mTLS between all components |
| Key storage | HSM-backed via AWS CloudHSM or HashiCorp Vault (FIPS 140-2 Level 3) |
| Credential lifecycle | ≤1hr TTL with automatic rotation; zero credentials at rest |
| Audit integrity | Tamper-evident audit trail with hash chaining |
| Tenant isolation | PostgreSQL Row-Level Security + per-tenant SPIRE trust domains + dedicated Keycloak realms |
| API security | Helmet headers, rate limiting, input validation (class-validator) |
| Cryptographic agility | Post-quantum cryptography migration path |
| Threat model | STRIDE-based with 18 identified threats and AIMS-mapped mitigations |

---

## 6. Client Value Proposition

### Quantified 12-Month Outcomes

| Metric | Target | Business Impact |
|--------|--------|-----------------|
| **Agent Identity Coverage** | 95% of deployed agents with WIMSE/SPIFFE identities | Complete visibility and control over AI agent fleet |
| **Static Credential Elimination** | 90% reduction in static API keys | Dramatic reduction in credential theft and misuse attack surface |
| **Mean Time to Revoke (MTTR)** | <30 seconds via SSF/CAEP | Immediate containment of compromised agents |
| **Compliance Audit Pass Rate** | 100% for agent-focused audits | Eliminates audit failures and associated fines/reputational damage |
| **Audit Chain Completeness** | 100% of actions traceable to human sponsor | Full accountability for regulatory and legal requirements |
| **Shadow Agent Detection** | >90% within 24 hours | Eliminates blind spots from unregistered agents |
| **Transaction Token Adoption** | >80% of multi-hop flows | Prevents lateral movement through forwarded-token attacks |
| **CIBA Escalation Coverage** | 100% of high-risk actions | Human oversight on all critical autonomous decisions |
| **Developer SDK Adoption** | >80% of AI/ML teams | Standardized, secure agent integration across the organization |

### Strategic Value

**Risk Reduction**
- Eliminate the #1 agent security anti-pattern (static API keys) with cryptographic workload identities
- Detect and quarantine shadow agents before they create compliance exposure
- Contain compromised agents in <30 seconds, not hours or days
- Enforce human accountability for every autonomous action

**Operational Efficiency**
- Automated credential provisioning and rotation — no manual key management
- Policy-as-Code with simulation testing — reduce policy change errors
- Self-service SDKs — developers integrate security without IAM team bottlenecks
- Unified governance dashboard — single pane of glass for agent fleet management

**Compliance Acceleration**
- Pre-built regulatory mappings eliminate months of manual control mapping
- Auto-generated evidence packages reduce audit preparation from weeks to hours
- Continuous compliance monitoring vs. point-in-time assessments
- EU AI Act readiness before enforcement deadline (August 2026)

**Future-Proofing**
- IETF standards-based — avoid vendor lock-in with protocol-native design
- Post-quantum cryptography migration path built into architecture
- Guardian Agent API ready for AI-supervised-AI governance patterns
- A2A protocol support for emerging multi-agent ecosystems

---

## 7. Deployment Architecture

### Production Deployment (Kubernetes)

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Kubernetes Cluster (1.29+)                      │
│                                                                     │
│  ┌─── Namespace: agentiam ──────────────────────────────────────┐  │
│  │                                                               │  │
│  │  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐  │  │
│  │  │ API Server  │  │  Gateway    │  │  Admin Console      │  │  │
│  │  │ (3 replicas)│  │ (3 replicas)│  │  (2 replicas)       │  │  │
│  │  └──────┬──────┘  └──────┬──────┘  └─────────────────────┘  │  │
│  │         │                │                                    │  │
│  │  ┌──────▼────────────────▼────────────────────────────────┐  │  │
│  │  │                Internal Services                        │  │  │
│  │  │  PostgreSQL 16+  │  Redis 7+  │  Keycloak 24+  │  OPA  │  │  │
│  │  └────────────────────────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌─── Namespace: spire ─────────────────────────────────────────┐  │
│  │  ┌───────────────┐  ┌────────────────────────────────────┐  │  │
│  │  │ SPIRE Server  │  │ SPIRE Agent (DaemonSet — per node) │  │  │
│  │  │ (1 replica)   │  │                                    │  │  │
│  │  └───────────────┘  └────────────────────────────────────┘  │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌─── Ingress ──────────────────────────────────────────────────┐  │
│  │  NGINX Ingress Controller + cert-manager (Let's Encrypt)     │  │
│  └──────────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
```

### Multi-Region Active-Active (High Availability)

For 99.99% SLA deployments, AgentIAM supports active-active across 3+ regions:
- Shared PostgreSQL via AWS Aurora Global, GCP AlloyDB, or Azure Cosmos DB for PostgreSQL
- Regional SPIRE trust domains with federated trust
- Redis cluster with cross-region replication
- DNS-based global load balancing

### Development Deployment (Docker Compose)

All services containerized for local development:
```bash
docker compose -f infrastructure/docker/docker-compose.yml up -d
```

Services included: PostgreSQL, Redis, Keycloak, OPA — with hot-reload on the API server.

---

## 8. Deployment Requirements

### Infrastructure Requirements

| Component | Minimum | Recommended (Production) |
|-----------|---------|--------------------------|
| **Kubernetes** | 1.29+ | 1.30+ with auto-scaling |
| **Worker Nodes** | 3 nodes | 5+ nodes across 3 availability zones |
| **CPU (API Server)** | 500m per replica | 2000m per replica |
| **Memory (API Server)** | 512Mi per replica | 2Gi per replica |
| **API Replicas** | 2 | 3+ with HPA |
| **Gateway Replicas** | 2 | 3+ with HPA |
| **Persistent Storage** | 50GB (SSD) | 200GB+ (SSD/NVMe, gp3 or equivalent) |

### Software Requirements

| Software | Version | Purpose |
|----------|---------|---------|
| **Node.js** | 20+ | API server runtime |
| **Docker** | 24+ | Container runtime |
| **Helm** | 3.14+ | Kubernetes package management |
| **kubectl** | 1.29+ | Cluster administration |
| **PostgreSQL** | 16+ | Agent registry, audit logs, policy store |
| **Redis** | 7+ | Token cache, session store, rate limiting |
| **SPIRE** | 1.9+ | Workload identity and attestation |
| **Keycloak** | 24+ | OAuth 2.0 authorization server and IdP |

### Optional Components

| Component | Purpose |
|-----------|---------|
| **AWS CloudHSM** | FIPS 140-2 Level 3 key storage for SPIRE Root CA |
| **HashiCorp Vault Enterprise** | Alternative HSM-backed key storage and secrets management |
| **OPA Server** | External policy evaluation (embedded mode also supported) |
| **Prometheus + Grafana** | Monitoring and observability dashboards |
| **cert-manager** | Automated TLS certificate management via Let's Encrypt |
| **External Secrets Operator** | Kubernetes-native secrets management |
| **SIEM Connectors** | Splunk, Microsoft Sentinel, or Google Chronicle integration |

### Network Requirements

| Requirement | Details |
|-------------|---------|
| **mTLS** | Required between all internal components |
| **Ingress** | NGINX Ingress Controller or equivalent with TLS termination |
| **DNS** | Internal DNS resolution for service discovery |
| **Egress** | Outbound HTTPS for SIEM, IdP federation, CIBA push notifications |
| **Ports** | 443 (HTTPS), 8081 (SPIRE Agent), 8443 (Keycloak), 5432 (PostgreSQL), 6379 (Redis) |

### Managed Service Recommendations (Cloud)

| Service | AWS | GCP | Azure |
|---------|-----|-----|-------|
| **Kubernetes** | EKS | GKE | AKS |
| **PostgreSQL** | RDS / Aurora | Cloud SQL / AlloyDB | Azure Database for PostgreSQL |
| **Redis** | ElastiCache | Memorystore | Azure Cache for Redis |
| **HSM** | CloudHSM | Cloud HSM | Managed HSM |
| **Secrets** | Secrets Manager | Secret Manager | Key Vault |

---

*For more information, see the full [Architecture Guide](developer/architecture-guide.md), [Deployment Guide](developer/deployment-guide.md), and [Security Architecture](security/security-architecture.md).*

*AgentIAM — Securing the Autonomous Enterprise.*
