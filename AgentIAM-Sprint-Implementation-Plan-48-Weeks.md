# AgentIAM — Sprint Implementation Plan

**Granular Task Breakdown for IAM for AI Agents Platform**

*Based on PRD v2.0 — Aligned with IETF draft-klrc-aiagent-auth-00 (AIMS/WIMSE)*

**Version 1.0 | March 2026 | 24 Sprints | 48 Weeks**

---

## Plan Overview

| Attribute | Detail |
|-----------|--------|
| **Total Duration** | 48 weeks (24 two-week sprints) |
| **Phases** | 4 phases mapped to AIMS layers |
| **Sprint Cadence** | 2-week sprints |
| **Estimated Team** | 6 engineers, 1 security architect, 1 product manager, 1 QA lead |
| **Methodology** | Agile Scrum with phase-gate reviews at Phase boundaries |
| **Story Point Scale** | Fibonacci (1, 2, 3, 5, 8, 13) — velocity target ~40 SP/sprint |

### Phase-to-AIMS Layer Mapping

| Phase | Weeks | Sprints | AIMS Layers | PRD FRs | Theme |
|-------|-------|---------|-------------|---------|-------|
| **Phase 1** | 1–12 | S1–S6 | L1–L5 (Identifier → Authentication) | FR-1 through FR-5 | AIMS Foundation |
| **Phase 2** | 13–24 | S7–S12 | L6 (Authorization) | FR-6 through FR-10 | Authorization & Delegation |
| **Phase 3** | 25–36 | S13–S18 | L7–L9 (Observability → Compliance) | FR-11 through FR-17 | Observability & Compliance |
| **Phase 4** | 37–48 | S19–S24 | Cross-cutting | Multi-agent, Federation, Hardening | Enterprise Scale |

---

## Phase 1: AIMS Foundation (Weeks 1–12, Sprints 1–6)

> **Goal:** Stand up the identity control plane — every agent gets a WIMSE/SPIFFE identity, short-lived credentials, workload attestation, and multi-layer authentication. Deliver the foundational audit trail.

---

### Sprint 1 (Weeks 1–2) — Project Bootstrap & Data Model

**Theme:** Infrastructure setup, monorepo scaffolding, core data model for agent identities

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 1.1 | Set up monorepo (NestJS/Go backend, React admin console, Prisma/TypeORM schema) | — | — | 5 | CI/CD pipeline green; lint, build, test gates pass |
| 1.2 | Provision Kubernetes dev cluster with namespaces for platform services | — | — | 3 | Cluster accessible; Helm charts for core services templated |
| 1.3 | Deploy SPIRE server and SPIRE agent DaemonSet on dev cluster | FR-3 | L3 | 5 | SPIRE server healthy; node attestation succeeds for dev nodes |
| 1.4 | Design agent identity data model: WIMSE identifier schema (`spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>`), metadata fields (name, purpose, human sponsor, capability manifest, deployment env, expiration policy) | FR-1 | L1 | 8 | Schema reviewed and approved; Prisma migration created |
| 1.5 | Implement Agent table, HumanSponsor table, CapabilityManifest table with FK relationships | FR-1 | L1 | 5 | Database migrations applied; seed data loads successfully |
| 1.6 | Deploy Keycloak as reference IdP/Authorization Server with dev realm configuration | FR-5 | L5 | 3 | Keycloak accessible; OAuth 2.0 endpoints functional; test client registered |
| 1.7 | Set up PostgreSQL (agent registry DB) and Redis (token cache) in dev cluster | — | — | 3 | Both services healthy; connection pooling configured |
| 1.8 | Create ADR (Architecture Decision Records) for: WIMSE identifier format, credential types, attestation strategy | — | — | 2 | ADRs reviewed and merged |

**Sprint Velocity Target:** 34 SP

**Definition of Done — Sprint 1:**
- [ ] Dev cluster running with SPIRE server, Keycloak, PostgreSQL, Redis
- [ ] Agent identity data model finalized and migrated
- [ ] CI/CD pipeline operational with automated tests

---

### Sprint 2 (Weeks 3–4) — Agent Registry CRUD & SPIFFE ID Assignment

**Theme:** Core registry service with full lifecycle operations and WIMSE-compliant identifier assignment

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 2.1 | Implement Agent Registration API endpoint (`POST /v1/agents`) with WIMSE identifier auto-generation | FR-1 | L1 | 8 | Agent registered with valid `spiffe://` URI; metadata persisted; 201 response with agent ID |
| 2.2 | Implement Agent Read/List/Search API (`GET /v1/agents`, `GET /v1/agents/{id}`, query filters by sponsor, team, status) | FR-1 | L1 | 5 | Pagination, filtering by sponsor/team/status; 200 responses with correct data |
| 2.3 | Implement Agent Update API (`PATCH /v1/agents/{id}`) for metadata changes (purpose, capabilities, sponsor reassignment) | FR-1 | L1 | 3 | Metadata updated; audit event emitted; version incremented |
| 2.4 | Implement Agent Deprovisioning API (`DELETE /v1/agents/{id}`) with soft-delete and hard-delete modes | FR-1 | L1 | 5 | Soft-delete marks inactive; hard-delete removes after retention period; credentials revoked |
| 2.5 | Human Sponsor validation: verify sponsor exists in corporate IdP (Keycloak lookup) before agent registration | FR-1 | L1 | 3 | Registration fails with 403 if sponsor not found in IdP; sponsor linkage verified |
| 2.6 | Implement hierarchical naming validator: enforce `spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>` format | FR-1 | L1 | 3 | Invalid naming patterns rejected with 400; collision detection for duplicate identifiers |
| 2.7 | Agent Registry unit tests (≥90% coverage) and integration tests against dev database | FR-1 | L1 | 5 | All tests pass; coverage report generated |
| 2.8 | OpenAPI 3.1 specification for Agent Registry API; auto-generated SDK stubs (TypeScript, Python, Go) | FR-1 | L1 | 5 | Spec validates; SDK stubs compile; Swagger UI accessible |

**Sprint Velocity Target:** 37 SP

**Definition of Done — Sprint 2:**
- [ ] Full CRUD for agent identities operational via REST API
- [ ] WIMSE identifiers auto-assigned in SPIFFE format
- [ ] Human sponsor validation against Keycloak
- [ ] OpenAPI spec published; SDK stubs generated

---

### Sprint 3 (Weeks 5–6) — Credential Management & SPIRE Integration

**Theme:** Short-lived credential issuance via SPIRE; zero credentials at rest; X.509-SVID and JWT-SVID support

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 3.1 | Implement SPIRE workload registration API: auto-register SPIFFE entries when agents are provisioned via Agent Registry | FR-3 | L3 | 8 | SPIRE registration entry created matching agent's SPIFFE ID; selectors configured for K8s pod attestation |
| 3.2 | Implement X.509-SVID issuance flow: agent workload fetches X.509 cert from SPIRE agent sidecar at runtime | FR-2 | L2 | 8 | Agent pod receives valid X.509-SVID; cert TTL ≤ 1 hour; auto-rotation before expiry verified |
| 3.3 | Implement JWT-SVID issuance flow: agent workload fetches JWT-SVID from SPIRE agent for application-layer auth | FR-2 | L2 | 5 | JWT-SVID issued with correct `sub` (SPIFFE ID), `aud`, `exp` claims; validated by receiving service |
| 3.4 | Build Credential Manager service: tracks active credentials per agent, enforces max TTL policies, exposes credential status API | FR-2 | L2 | 8 | `/v1/agents/{id}/credentials` returns active creds with TTL; expired creds auto-cleaned |
| 3.5 | Implement credential exchange endpoint: exchange SPIFFE SVID for OAuth 2.0 access token via Keycloak token endpoint | FR-2 | L2 | 5 | Agent presents X.509-SVID or JWT-SVID; receives OAuth access token with correct scopes |
| 3.6 | Implement anti-pattern detection: reject registration of agents with static API keys; log warnings for legacy credential types | FR-2 | L2 | 3 | Static API key submissions rejected with 400 and guidance message; warning events logged |
| 3.7 | Integration test: full lifecycle — register agent → SPIRE entry created → pod fetches SVID → credential rotates → agent deprovisioned → SPIRE entry removed | FR-1,2,3 | L1-3 | 5 | End-to-end test passes in CI; credential rotation verified within TTL window |

**Sprint Velocity Target:** 42 SP

**Definition of Done — Sprint 3:**
- [ ] Agents receive X.509-SVID and JWT-SVID at runtime from SPIRE
- [ ] Zero credentials stored at rest; runtime injection only
- [ ] Credential exchange (SVID → OAuth token) functional via Keycloak
- [ ] Anti-pattern detection blocks static API key registration

---

### Sprint 4 (Weeks 7–8) — Workload Attestation & Provisioning Automation

**Theme:** Multi-attestation support, CI/CD-driven agent provisioning, ephemeral key material

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 4.1 | Configure SPIRE K8s workload attestor: pod-level attestation using service account, namespace, pod label selectors | FR-3 | L3 | 5 | Agents attested by K8s metadata; unauthorized pods fail attestation |
| 4.2 | Implement binary hash attestor plugin: verify agent container image digest before credential issuance | FR-3 | L3 | 8 | Only agents with approved image digests receive SVIDs; tampered images rejected |
| 4.3 | Build multi-attestation engine: combine K8s attestor + binary hash + optional TEE evidence for risk-tiered credential issuance | FR-3 | L3 | 8 | High-risk agents require 2+ attestation signals; attestation level recorded in credential metadata |
| 4.4 | Implement CI/CD provisioning webhook: GitHub Actions / GitLab CI integration for automated agent registration on deployment | FR-4 | L4 | 5 | Agent auto-registered when deployment pipeline triggers webhook; deprovisioned on undeploy |
| 4.5 | Build Helm chart for agent sidecar injector: auto-inject SPIRE agent sidecar into agent pods via MutatingAdmissionWebhook | FR-4 | L4 | 8 | Annotated pods receive SPIRE sidecar; non-annotated pods unaffected; sidecar healthy |
| 4.6 | Implement credential rotation monitor: alert when rotation fails, auto-retry with exponential backoff | FR-4 | L4 | 3 | Failed rotations trigger alerts; retry succeeds within 3 attempts; dead-letter queue for persistent failures |
| 4.7 | Hardware-backed key storage integration: detect TPM/secure enclave availability and use for private key storage | FR-2 | L2 | 5 | Private keys stored in TPM when available; fallback to in-memory with warning log |

**Sprint Velocity Target:** 42 SP

**Definition of Done — Sprint 4:**
- [ ] Multi-attestation engine operational (K8s + binary hash + TEE)
- [ ] CI/CD auto-provisioning verified with GitHub Actions
- [ ] Sidecar injector deploys SPIRE agent automatically
- [ ] Hardware-backed key storage detected and used when available

---

### Sprint 5 (Weeks 9–10) — Authentication: mTLS & WIMSE Proof Tokens

**Theme:** Transport-layer mTLS and application-layer WPT authentication; Agent Identity Gateway foundation

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 5.1 | Implement mTLS authentication endpoint: agents present X.509-SVID; server validates against SPIRE trust bundle | FR-5 | L5 | 5 | mTLS handshake succeeds with valid SVID; rejected with invalid/expired cert; peer identity extracted |
| 5.2 | Implement WIMSE Proof Token (WPT) generation library: create signed JWT binding agent identity to specific HTTP request (aud, exp, jti, wth claims) | FR-5 | L5 | 8 | WPT generated with correct claims; bound to specific request URI and method; signature verifiable |
| 5.3 | Implement WPT validation middleware: verify WPT signature, check expiry, validate audience, verify WIT hash binding | FR-5 | L5 | 8 | Valid WPTs accepted; expired/invalid/replayed WPTs rejected with 401; jti replay detection via Redis |
| 5.4 | Implement `Workload-Proof-Token` HTTP header injection in agent SDK (TypeScript, Python, Go) | FR-5 | L5 | 5 | SDK auto-attaches WPT header to outgoing requests; configurable target audience |
| 5.5 | Build Agent Identity Gateway skeleton (Envoy-based): TLS termination, request routing, authentication plugin hooks | FR-5 | L5 | 8 | Gateway routes requests; mTLS and WPT auth plugins loaded; health check endpoint responsive |
| 5.6 | Implement gateway auth plugin: extract agent identity from mTLS or WPT, enrich request context with SPIFFE ID and attestation level | FR-5 | L5 | 5 | Downstream services receive enriched headers (`X-Agent-Identity`, `X-Attestation-Level`, `X-Human-Sponsor`) |
| 5.7 | Performance benchmark: WPT generation and validation latency under load (target: < 5ms generation, < 10ms validation at P99) | — | L5 | 3 | Benchmark report generated; targets met or optimization backlog created |

**Sprint Velocity Target:** 42 SP

**Definition of Done — Sprint 5:**
- [ ] mTLS authentication verified end-to-end via SPIFFE trust bundle
- [ ] WPT generation and validation operational with replay detection
- [ ] Agent SDK auto-attaches WPT headers
- [ ] Gateway skeleton routes and authenticates requests

---

### Sprint 6 (Weeks 11–12) — Audit Foundation, CLI, SDK & Phase 1 Gate

**Theme:** IETF-mandated audit trail, developer tooling, and Phase 1 gate review

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 6.1 | Implement tamper-evident audit log service with IETF-mandated fields: agent ID, delegated subject, resource accessed, action, authorization decision, timestamp + correlation ID, attestation/risk state, remediation events | FR-12 | L7 | 8 | All 7+ mandatory fields captured per event; log entries hashed and chained; immutable storage (append-only) |
| 6.2 | Implement audit event emitters in registry, credential manager, and authentication services | FR-12 | L7 | 5 | Every agent registration, credential issuance, auth decision, and deprovisioning generates audit event |
| 6.3 | Build `agentiam` CLI tool: `agentiam register`, `agentiam list`, `agentiam inspect`, `agentiam revoke`, `agentiam audit` | FR-1 | L1 | 8 | CLI commands execute successfully; output formatted as JSON/table; autocompletion for bash/zsh |
| 6.4 | Finalize agent SDK packages (TypeScript, Python, Go): identity registration, WPT generation, credential fetch, audit event submission | FR-1,5 | L1-5 | 8 | SDKs published to package registries (npm, PyPI, Go modules); quickstart examples pass |
| 6.5 | Build admin console UI: agent list view, agent detail view (identity, credentials, sponsor, attestation level, audit trail) | FR-14 | L1 | 8 | React UI renders agent data; search/filter operational; credential status displayed with TTL countdown |
| 6.6 | OAuth 2.0 Client Credentials flow: agent authenticates to Keycloak using SVID-backed client credentials (no static secrets) | FR-6 | L6 | 5 | Agent obtains OAuth access token without static client_secret; Keycloak validates SVID-backed assertion |
| 6.7 | Basic OPA/Rego policy engine: deploy OPA sidecar; create initial ABAC policies for agent access control | FR-10 | L6 | 5 | OPA evaluates agent identity + resource attributes; allow/deny decisions logged |
| 6.8 | **Phase 1 Gate Review:** Demo, security review, architecture review, NFR baseline measurements | — | — | 2 | All Phase 1 acceptance criteria met; P99 latency < 50ms for auth decisions; zero credentials at rest verified |

**Sprint Velocity Target:** 49 SP (gate sprint with extra capacity for polish)

**Definition of Done — Phase 1:**
- [ ] Every agent gets a WIMSE/SPIFFE identity (FR-1)
- [ ] Short-lived credentials issued via SPIRE; zero at rest (FR-2)
- [ ] Workload attestation with multi-signal support (FR-3)
- [ ] Automated provisioning and rotation (FR-4)
- [ ] mTLS + WPT authentication operational (FR-5)
- [ ] Tamper-evident audit trail with IETF-mandated fields (FR-12)
- [ ] CLI, SDK (3 languages), and admin console delivered
- [ ] NFR baseline: < 50ms auth latency, < 15ms token issuance at P99

---

## Phase 2: Authorization & Delegation (Weeks 13–24, Sprints 7–12)

> **Goal:** Full AIMS Layer 6 — Transaction Tokens, CIBA human-in-the-loop, cross-domain chaining, MCP integration, ReBAC, JIT access. Deploy the Agent Identity Gateway as the central policy enforcement point.

---

### Sprint 7 (Weeks 13–14) — OAuth 2.0 Three-Scenario Authorization

**Theme:** Implement the three authorization scenarios defined in the IETF draft

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 7.1 | User-Delegated Authorization: implement OAuth Authorization Code Grant flow where user delegates access to agent via Keycloak consent screen | FR-6 | L6 | 8 | User authenticates, consents; agent receives access token with `sub` = user, `client_id` = agent SPIFFE ID |
| 7.2 | Agent-Autonomous Authorization: implement JWT Authorization Grant (RFC 7523) where agent presents SVID-backed JWT assertion | FR-6 | L6 | 5 | Agent authenticates with JWT assertion signed by SPIFFE key; no static client_secret; access token issued |
| 7.3 | Agent-as-Protected-Resource: implement agent-side OAuth resource server that validates incoming access tokens from systems/other agents | FR-6 | L6 | 5 | Agent verifies access token via introspection or JWT validation; rejects invalid tokens with 401 |
| 7.4 | Configure Keycloak: create agent-specific client type, register SPIFFE trust bundle for JWT assertion validation, set up scopes for tool access | FR-6 | L6 | 3 | Keycloak agent clients created; SPIFFE-backed JWT assertion validation configured; scopes defined |
| 7.5 | Implement access token claims enrichment: inject agent identity (`client_id` = SPIFFE ID), delegation subject (`sub`), attestation level, human sponsor into JWT access tokens | FR-6 | L6 | 5 | Access tokens carry all IETF-mandated identity claims; resource servers can extract agent + user identity |
| 7.6 | OAuth 2.0 Token Introspection endpoint: enable resource servers to validate opaque tokens and retrieve authorization attributes | FR-6 | L6 | 3 | Introspection returns active status, agent identity, scopes, delegation subject |
| 7.7 | Integration tests: all three authorization scenarios end-to-end with audit trail verification | FR-6 | L6 | 5 | Tests pass for user-delegated, agent-autonomous, and agent-as-resource flows; audit entries match |

**Sprint Velocity Target:** 34 SP

---

### Sprint 8 (Weeks 15–16) — Transaction Tokens & Anti-Pattern Enforcement

**Theme:** Implement Transaction Tokens for multi-hop risk reduction; enforce IETF anti-patterns

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 8.1 | Build Transaction Token Issuer service (draft-ietf-oauth-transaction-tokens-07): accept access token, enrich with caller context (IP, agent ID), transaction context (parameters, amount), identity info, unique txn ID | FR-7 | L6 | 13 | Transaction Token issued with all required fields; downscoped from access token; non-reusable as access token |
| 8.2 | Implement Transaction Token validation middleware: verify binding to specific transaction, check txn ID uniqueness, validate short lifetime | FR-7 | L6 | 8 | Valid txn tokens accepted; replayed/modified/expired tokens rejected; txn ID tracked in Redis for replay prevention |
| 8.3 | Gateway Transaction Token exchange: Agent Identity Gateway automatically exchanges access tokens for Transaction Tokens at tool/service boundaries | FR-7 | L6 | 8 | Gateway intercepts tool calls; exchanges access token for transaction token; forwards txn token to tool |
| 8.4 | Anti-pattern enforcement: gateway blocks access token forwarding between microservices within tool implementations; requires Transaction Token exchange | FR-7 | L6 | 5 | Access tokens detected in inter-service calls trigger policy violation alert; configurable block/warn mode |
| 8.5 | Transaction Token SDK integration: update agent SDKs (TS, Python, Go) with transaction token exchange helper | FR-7 | L6 | 3 | SDK method `exchangeForTransactionToken()` works; automatic enrichment with caller context |
| 8.6 | Performance benchmark: Transaction Token issuance latency (target: < 15ms at P99) | — | L6 | 2 | Benchmark report generated; target met |

**Sprint Velocity Target:** 39 SP

---

### Sprint 9 (Weeks 17–18) — Delegation Chains & On-Behalf-Of

**Theme:** OBO token exchange, delegation depth governance, scope attenuation

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 9.1 | Implement OAuth 2.0 Token Exchange (RFC 8693) for On-Behalf-Of delegation: agent exchanges user's token for scoped agent token preserving delegation chain | FR-8 | L6 | 8 | OBO token issued with `act` claim chain; original user preserved in `sub`; agent in `act.sub` |
| 9.2 | Build Delegation Manager: enforce configurable delegation depth limits (e.g., max 3 hops), scope attenuation at each hop (permissions can only narrow, never widen) | FR-8 | L6 | 8 | Delegation beyond max depth rejected; scope requests exceeding parent scope rejected; chain recorded |
| 9.3 | Implement delegation chain serialization in access tokens: full chain of `{actor, delegator, scope, timestamp}` tuples visible in token claims | FR-8 | L6 | 5 | Token introspection returns complete delegation chain; audit service deserializes chain for logging |
| 9.4 | Build delegation visualization in admin console: tree view showing agent → sub-agent → tool delegation chains with scope narrowing at each hop | FR-8 | L6 | 5 | UI renders delegation tree; hover shows scopes at each level; alerts on deep or wide delegations |
| 9.5 | Implement JIT (Just-in-Time) access: integration with HashiCorp Vault for dynamic secret issuance bounded to delegation scope and TTL | FR-8 | L6 | 8 | Agent requests JIT credential via Vault; credential issued for specific resource with TTL matching task duration; auto-revoked on expiry |
| 9.6 | JIT access audit: every dynamic credential issuance logged with requestor identity, resource, TTL, and justification | FR-8 | L6 | 3 | Audit entries for all JIT issuances; compliance report query for JIT usage patterns |

**Sprint Velocity Target:** 37 SP

---

### Sprint 10 (Weeks 19–20) — CIBA Human-in-the-Loop & Cross-Domain Chaining

**Theme:** Out-of-band human approval for high-risk agent actions; cross-domain OAuth chaining

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 10.1 | Implement CIBA flow integration with Keycloak: agent triggers backchannel auth request; Keycloak sends push notification to human sponsor's authenticator app | FR-9 | L6 | 13 | CIBA request sent; human receives push; approve/deny propagated; agent receives or is denied access token |
| 10.2 | Build risk-based CIBA escalation policy engine: configurable rules for when CIBA is required based on action sensitivity, data classification, transaction value, agent risk score | FR-9 | L6 | 8 | Policies evaluate at gateway; low-risk actions proceed without CIBA; high-risk actions trigger CIBA; thresholds configurable |
| 10.3 | Implement CIBA timeout and fallback: configurable approval timeout (default 120s); fallback to deny on timeout; retry policy | FR-9 | L6 | 3 | Timeout triggers denial; retry available; timeout duration configurable per policy |
| 10.4 | Implement OAuth Identity and Authorization Chaining Across Domains (draft-ietf-oauth-identity-chaining-08): agent exchanges token for JWT authorization grant at foreign authorization server | FR-8 | L6 | 8 | Agent with token from AS-A obtains access token from AS-B; identity preserved across domain boundary |
| 10.5 | Implement Identity Assertion JWT Authorization Grant: optimized cross-domain flow using OIDC ID Token to skip re-authentication | FR-8 | L6 | 5 | Enterprise SSO assertion from trusted IdP used to obtain cross-domain access token without user re-auth |
| 10.6 | Cross-domain audit trail: ensure delegation chain audit entries span domain boundaries with correlation IDs | FR-12 | L7 | 3 | Audit entries from domain A and domain B linkable via shared correlation ID |

**Sprint Velocity Target:** 40 SP

---

### Sprint 11 (Weeks 21–22) — Agent Identity Gateway & MCP Integration

**Theme:** Full gateway deployment with token introspection, MCP server security, OAuth Discovery

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 11.1 | Agent Identity Gateway: integrate Transaction Token issuance, CIBA escalation, OBO exchange, and cross-domain chaining into gateway request pipeline | FR-5,6,7,8,9 | L5-6 | 13 | Gateway performs end-to-end: authenticate agent → evaluate policy → exchange tokens → route request → log audit |
| 11.2 | MCP Server security integration: gateway mediates agent-to-MCP-server communication; validates agent authorization for specific tools using Protected Resource Metadata (RFC 9728) | FR-14 | L6 | 8 | MCP server publishes resource metadata; gateway validates agent has tool-specific scope; unauthorized tool calls blocked |
| 11.3 | OAuth 2.0 Discovery: implement Authorization Server Metadata (RFC 8414) endpoint; integrate Protected Resource Metadata (RFC 9728) for tool advertisement; support Client ID Metadata Documents for agent capability advertisement | FR-14 | L6 | 5 | Agents discover auth server endpoints dynamically; tools advertise protection requirements; agents advertise capabilities |
| 11.4 | Dynamic Client Registration (RFC 7591): enable agents to self-register as OAuth clients at gateway with SPIFFE-attested identity | FR-1 | L1 | 5 | Agents with valid SVID auto-register as OAuth clients; registration scoped to attested trust domain |
| 11.5 | Gateway rate limiting and throttling: per-agent rate limits based on identity and risk tier | — | L6 | 3 | Rate limits enforced; high-risk agents throttled more aggressively; rate limit headers returned |
| 11.6 | Gateway observability: request/response logging, latency metrics, error rate dashboards (Prometheus + Grafana) | — | L7 | 3 | Dashboard shows request volume, latency P50/P95/P99, error rates per agent; alerts configured |

**Sprint Velocity Target:** 37 SP

---

### Sprint 12 (Weeks 23–24) — ReBAC, Policy Engine & Phase 2 Gate

**Theme:** Fine-grained authorization, policy-as-code, and Phase 2 gate review

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 12.1 | Implement ReBAC engine: relationship-based access control for data-classification-aware authorization (e.g., "agent X may read documents tagged project=Phoenix, sensitivity=internal but not financial=true") | FR-10 | L6 | 8 | ReBAC policies evaluate relationship tuples; agent access to classified data controlled by relationship rules |
| 12.2 | Implement purpose-bound authorization: agents declare task intent at request time; policy engine validates requested access aligns with declared purpose | FR-10 | L6 | 5 | Mismatch between declared purpose and requested resource triggers policy violation; logged and optionally blocked |
| 12.3 | Implement tiered autonomy levels: observation-only, human-supervised, semi-autonomous, fully-autonomous — each tier with different CIBA escalation and scope restrictions | FR-10 | L6 | 5 | Agents assigned autonomy tier; tier governs CIBA requirements, scope limits, and monitoring intensity |
| 12.4 | Cedar policy language support: add Cedar as alternative to OPA/Rego for policy definition | FR-10 | L6 | 5 | Cedar policies evaluate correctly; interchangeable with OPA/Rego; policy admin UI supports both |
| 12.5 | AuthZEN API integration: implement OpenID AuthZEN interoperable authorization API for PDP/PEP communication | FR-10 | L6 | 5 | External PDP systems can evaluate authorization via AuthZEN API; response format compliant |
| 12.6 | Policy versioning and rollback: all policies version-controlled in Git; rollback to previous version via CLI/UI | FR-10 | L8 | 3 | Policy versions tracked; rollback restores previous policy; audit trail for policy changes |
| 12.7 | **Phase 2 Gate Review:** Demo all authorization flows, Transaction Tokens, CIBA, cross-domain chaining, MCP integration | — | — | 2 | All Phase 2 acceptance criteria met; Transaction Token latency < 15ms P99; CIBA flow demonstrated |

**Sprint Velocity Target:** 33 SP

**Definition of Done — Phase 2:**
- [ ] Three-scenario OAuth authorization operational (FR-6)
- [ ] Transaction Tokens replace forwarded access tokens in tool chains (FR-7)
- [ ] Cross-domain authorization chaining functional (FR-8)
- [ ] CIBA human-in-the-loop with risk-based escalation (FR-9)
- [ ] ReBAC, purpose-bound auth, tiered autonomy, Cedar + OPA/Rego (FR-10)
- [ ] Agent Identity Gateway fully operational as central PEP
- [ ] MCP server security integration with Protected Resource Metadata

---

## Phase 3: Observability & Compliance (Weeks 25–36, Sprints 13–18)

> **Goal:** Full AIMS Layers 7–9 — SSF/CAEP/RISC continuous monitoring, behavioral anomaly detection, shadow agent discovery, compliance automation, Guardian Agent API, and privacy controls.

---

### Sprint 13 (Weeks 25–26) — OpenID SSF Implementation

**Theme:** Shared Signals Framework with CAEP and RISC profiles for real-time security event processing

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 13.1 | Deploy SSF Hub service: event receiver, event store, subscriber management, event distribution engine | FR-11 | L7 | 8 | SSF Hub accepts events via standard SSF API; subscribers registered; events distributed within < 5s |
| 13.2 | Implement CAEP (Continuous Access Evaluation Profile) signal processing: session-revoked, token-revoked, credential-change, risk-level-change signals | FR-11 | L7 | 8 | CAEP signals received and processed; subscribers notified; signal types correctly parsed |
| 13.3 | Implement RISC (Risk Incident Sharing and Coordination) signal processing: account-disabled, credential-compromise, suspicious-activity signals | FR-11 | L7 | 5 | RISC signals processed; high-severity signals trigger immediate remediation workflow |
| 13.4 | Build remediation engine: on signal receipt, automatically attenuate access — terminate sessions, discard cached tokens, reduce privileges, re-run policy evaluation | FR-11 | L7 | 8 | Remediation actions execute within < 30s of signal receipt; cached tokens invalidated; sessions terminated |
| 13.5 | Implement SSF subscriber registration for all platform components: gateway, policy engine, registry, credential manager | FR-11 | L7 | 3 | All components subscribe to relevant signal types; heartbeat monitoring for subscriber health |
| 13.6 | SSF integration tests: simulate credential compromise → RISC signal → automatic remediation → access revoked → audit entry created | FR-11 | L7 | 5 | End-to-end signal processing verified; remediation latency measured; audit trail complete |

**Sprint Velocity Target:** 37 SP

---

### Sprint 14 (Weeks 27–28) — Behavioral Anomaly Detection

**Theme:** ML-based behavioral analytics for agent activity monitoring

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 14.1 | Build behavioral baseline engine: ingest agent activity logs; learn normal patterns per agent (resources accessed, time windows, data volumes, API call patterns) | FR-13 | L7 | 13 | Baseline model trained per agent after 7-day learning period; stored and versioned |
| 14.2 | Implement drift detection: compare real-time agent activity against baseline; score anomalousness; configurable thresholds for alert/suspend/block | FR-13 | L7 | 8 | Anomaly scores computed in real-time; threshold breaches trigger configured response (alert → suspend → block) |
| 14.3 | Detect specific threat patterns: access outside capability manifest, operation outside normal time windows, unusual data access volumes, privilege escalation attempts, unexpected external endpoint communication | FR-13 | L7 | 8 | Each pattern type detected; specific alert type generated; false positive rate < 5% after tuning |
| 14.4 | Build anomaly dashboard in admin console: real-time anomaly scores per agent, trend charts, alert timeline, drill-down to specific events | FR-13 | L7 | 5 | Dashboard renders; drill-down functional; filters by agent, severity, time range |
| 14.5 | Anomaly-triggered CIBA escalation: high anomaly score automatically triggers CIBA human approval for agent's next action | FR-9,13 | L6-7 | 5 | Anomaly exceeding threshold pauses agent; CIBA sent to sponsor; agent resumes on approval or is suspended on denial |

**Sprint Velocity Target:** 39 SP

---

### Sprint 15 (Weeks 29–30) — Shadow Agent Discovery & Registry Enrichment

**Theme:** Find unregistered agents; quarantine before register; OAuth Discovery integration

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 15.1 | Network traffic analysis scanner: inspect API gateway logs for agent-like traffic patterns (LLM API calls, MCP tool invocations, A2A protocol messages) from unregistered sources | FR-15 | L7 | 8 | Scanner identifies unregistered agent traffic; reports source IP, service, traffic patterns, estimated agent type |
| 15.2 | Cloud provider API scanner: enumerate AWS IAM roles, Azure managed identities, GCP service accounts associated with AI agent workloads not in registry | FR-15 | L7 | 8 | Scanner queries cloud APIs; identifies agent-like workloads without WIMSE identities; generates discovery report |
| 15.3 | MCP server enumeration: discover MCP servers on network; identify agents connecting to them; cross-reference against registry | FR-15 | L7 | 5 | MCP servers discovered; connected agents listed; unregistered agents flagged |
| 15.4 | Quarantine workflow: discovered shadow agents automatically placed in quarantine state with restricted access; notification sent to security team and estimated sponsor | FR-15 | L7 | 5 | Shadow agents quarantined; notification workflow triggers; quarantine restricts to read-only until registered |
| 15.5 | Discovery dashboard: map of all discovered agents (registered + shadow) with status, risk score, sponsor, and recommended action | FR-15 | L7 | 5 | Dashboard shows full agent inventory; shadow agents highlighted; one-click register or block actions |
| 15.6 | Scheduled discovery scans: configurable scan frequency (hourly/daily); delta reporting; integration with CMDB for asset correlation | FR-15 | L7 | 3 | Scans run on schedule; delta reports show new/removed agents; CMDB sync via ServiceNow API |

**Sprint Velocity Target:** 34 SP

---

### Sprint 16 (Weeks 31–32) — SIEM Integration & Guardian Agent API

**Theme:** Enterprise security tooling integration; supervisory AI interface

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 16.1 | Splunk integration: forward audit events and anomaly alerts via HEC (HTTP Event Collector) in CIM-compliant format | FR-11 | L7 | 5 | Events appear in Splunk; CIM fields mapped correctly; Splunk dashboard template provided |
| 16.2 | Microsoft Sentinel integration: forward events via Azure Monitor Data Collector API; Log Analytics workspace configuration | FR-11 | L7 | 5 | Events searchable in Sentinel; KQL query templates provided; workbook template delivered |
| 16.3 | Google Chronicle integration: forward events via Chronicle Ingestion API in UDM format | FR-11 | L7 | 5 | Events ingested by Chronicle; UDM mapping verified; detection rules template provided |
| 16.4 | Build Guardian Agent API: REST + gRPC interface for supervisory AI systems to query authorization engine, receive anomaly feeds, invoke emergency revocation | FR-13 | L7 | 8 | Guardian agents authenticate via SPIFFE; real-time anomaly stream via SSE/WebSocket; revocation API responds < 5s |
| 16.5 | Guardian Agent SDK: TypeScript and Python libraries for building Guardian Agents that monitor and control working agents | FR-13 | L7 | 5 | SDK connects to Guardian API; receives anomaly events; can invoke revocation; quickstart example passes |
| 16.6 | Emergency revocation API: instant kill-switch for any agent identity — revokes all credentials, terminates sessions, propagates SSF signals globally | FR-4 | L4 | 5 | Revocation completes < 30s; all downstream systems receive SSF signal; agent access fully terminated |
| 16.7 | Forensic investigation tool: reconstruct complete execution chain for any agent task — delegation chain, intermediate calls, authorization decisions, actions taken | FR-12 | L7 | 5 | Given a correlation ID, tool returns full execution chain with timeline; exportable as JSON/CSV |

**Sprint Velocity Target:** 38 SP

---

### Sprint 17 (Weeks 33–34) — Compliance Automation & Privacy Controls

**Theme:** Regulatory compliance reporting; AIMS Layer 8–9; privacy-by-design

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 17.1 | SOX compliance module: segregation of duties enforcement for agent-initiated financial transactions; auto-generated evidence packages | FR-16 | L9 | 8 | SoD violations detected and blocked; quarterly evidence package generated with delegation chains |
| 17.2 | HIPAA compliance module: PHI disclosure tracking for healthcare agents; minimum necessary enforcement; audit trail for all PHI access | FR-16 | L9 | 8 | PHI access logged with agent identity and delegation chain; minimum necessary scope enforced; breach notification data package |
| 17.3 | GDPR/DPDPA compliance module: consent management for agent-processed personal data; data residency enforcement; DSAR response support | FR-16 | L9 | 8 | Consent records linked to agent actions; data residency rules enforced at gateway; DSAR query returns all agent access to subject's data |
| 17.4 | EU AI Act module: high-risk AI system classification and documentation; transparency requirements; human oversight verification | FR-16 | L9 | 5 | Agent risk classification assigned; documentation auto-generated; CIBA escalation verified for high-risk agents |
| 17.5 | Privacy controls implementation: claim minimization in tokens, opaque token preference, PII disclosure limits per IETF draft Section 10.8 | FR-17 | L8 | 5 | Tokens carry minimum necessary claims; opaque tokens used by default; PII stripped from cross-domain exchanges |
| 17.6 | Compliance dashboard: real-time compliance posture across all regulations; drill-down to non-compliant agents/actions; evidence export | FR-16 | L9 | 5 | Dashboard shows compliance status per regulation; non-compliant items highlighted; PDF/CSV export |

**Sprint Velocity Target:** 39 SP

---

### Sprint 18 (Weeks 35–36) — Access Reviews, Policy Engine & Phase 3 Gate

**Theme:** Agent access certification workflows; policy management; Phase 3 gate

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 18.1 | Agent access review workflow: automated periodic reviews presenting reviewers with agent purpose, actual usage patterns, permission utilization, risk score | FR-16 | L9 | 8 | Review campaigns auto-created (configurable: monthly/quarterly); reviewer sees usage analytics; approve/revoke/modify actions |
| 18.2 | Orphan agent detection: identify agents whose human sponsors have departed (HR system integration) or with no activity beyond configurable threshold | FR-4 | L4 | 5 | Orphaned agents flagged; auto-suspension after grace period; notification to security team |
| 18.3 | Policy simulation tool: test policy changes against historical data before deployment ("what-if" analysis) | FR-10 | L8 | 5 | Simulation runs against 30-day history; shows which decisions would change; diff report generated |
| 18.4 | Policy-as-Code Git integration: policies stored in Git repository; PR-based review; auto-deploy on merge to main; rollback via revert | FR-10 | L8 | 3 | Policy repo connected; PRs trigger validation pipeline; merge triggers deployment; rollback tested |
| 18.5 | NIST AI RMF alignment mapping: map platform controls to NIST AI Risk Management Framework categories | FR-16 | L9 | 3 | Mapping document generated; coverage gaps identified; roadmap items created for gaps |
| 18.6 | **Phase 3 Gate Review:** Demo SSF, anomaly detection, shadow discovery, compliance modules, Guardian Agent API, privacy controls | — | — | 2 | All Phase 3 acceptance criteria met; SSF remediation < 30s; shadow detection rate > 90% in red team test |

**Sprint Velocity Target:** 26 SP

**Definition of Done — Phase 3:**
- [ ] SSF/CAEP/RISC continuous monitoring with automatic remediation (FR-11)
- [ ] IETF-mandated audit trail with forensic chain reconstruction (FR-12)
- [ ] Behavioral anomaly detection with Guardian Agent API (FR-13)
- [ ] Shadow agent discovery and quarantine (FR-15)
- [ ] Compliance automation for SOX, HIPAA, GDPR, DPDPA, EU AI Act (FR-16)
- [ ] Privacy controls per IETF draft Section 10.8 (FR-17)
- [ ] SIEM integration (Splunk, Sentinel, Chronicle)

---

## Phase 4: Enterprise & Multi-Agent Scale (Weeks 37–48, Sprints 19–24)

> **Goal:** A2A protocol support, cross-organizational federation, multi-tenant SaaS, enterprise certifications, advanced analytics, and production hardening.

---

### Sprint 19 (Weeks 37–38) — A2A Protocol Support

**Theme:** Agent-to-agent communication security with Agent Card validation and task-scoped tokens

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 19.1 | Implement A2A Agent Card validation: verify agent capabilities, identity claims, and security requirements from JSON Agent Cards during discovery | — | L5 | 8 | Agent Cards parsed; identity claims validated against SPIFFE trust bundle; capability matching verified |
| 19.2 | Implement A2A signed security cards (v0.3): verify cryptographic signatures on Agent Cards | — | L5 | 5 | Signed cards validated; unsigned/tampered cards rejected; signing key rotation supported |
| 19.3 | Task-scoped tokens for A2A interactions: issue access tokens scoped to specific A2A task lifecycle (pending → in-progress → completed/failed) | — | L6 | 8 | Token scope limited to declared task; token auto-revoked on task completion/failure; audit trail per task |
| 19.4 | A2A cross-agent delegation tracking: when client agent delegates to remote agent, full delegation chain preserved across A2A boundary | — | L7 | 5 | Delegation chain spans A2A task boundary; forensic tool traces across agent-to-agent interactions |
| 19.5 | A2A gateway plugin: Agent Identity Gateway handles A2A protocol messages (JSON-RPC 2.0 over HTTP/gRPC) with same auth/authz/audit pipeline | — | L5-7 | 5 | A2A messages routed through gateway; authentication, authorization, and audit applied uniformly |
| 19.6 | A2A integration test: two agents discover each other, negotiate capabilities, execute collaborative task with Transaction Tokens and full audit trail | — | L5-7 | 5 | Multi-agent task completes; tokens properly scoped and exchanged; audit chain spans both agents |

**Sprint Velocity Target:** 36 SP

---

### Sprint 20 (Weeks 39–40) — Cross-Organizational Federation

**Theme:** Multi-SPIRE domain trust; federated agent identity across organizational boundaries

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 20.1 | SPIRE federation configuration: establish trust between two SPIRE trust domains (org-A and org-B) using federated trust bundles | — | L3 | 8 | Agents from org-A authenticated by org-B services; trust bundles exchanged via SPIFFE Federation API |
| 20.2 | Cross-domain OAuth Identity Chaining: production-ready implementation of draft-ietf-oauth-identity-chaining across federated domains | — | L6 | 8 | Agent from org-A obtains access token from org-B's authorization server; identity preserved; audit linked |
| 20.3 | Federated policy engine: policy evaluation that considers cross-domain trust level, federated agent attestation, and inter-org agreements | — | L8 | 5 | Policies differentiate between same-domain and cross-domain agents; trust level affects authorization scope |
| 20.4 | Cross-domain audit correlation: distributed tracing across organizational boundaries with shared correlation IDs and tamper-evident log chaining | — | L7 | 5 | Audit entries from both domains linkable; log chain integrity verified across boundary |
| 20.5 | HTTP Message Signatures (WIMSE): implement end-to-end application-layer authentication that survives proxy/gateway intermediaries across domain boundaries | — | L5 | 5 | HTTP Message Signatures verified end-to-end despite TLS termination at domain boundary; identity preserved |
| 20.6 | Federation admin console: manage trust relationships, view federated agents, monitor cross-domain traffic and policy decisions | — | L8 | 3 | UI shows trust relationships; federated agent visibility; cross-domain analytics |

**Sprint Velocity Target:** 34 SP

---

### Sprint 21 (Weeks 41–42) — Multi-Tenant SaaS & Data Isolation

**Theme:** Production-grade multi-tenancy for SaaS deployment model

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 21.1 | Multi-tenant data isolation: schema-per-tenant or row-level security for agent registry, audit logs, policies | — | — | 8 | Tenant A cannot access tenant B's data; isolation verified via penetration test |
| 21.2 | Tenant provisioning API: automated tenant onboarding with SPIRE trust domain, Keycloak realm, policy namespace | — | — | 5 | New tenant provisioned via API; all components configured; ready for agent registration within 5 minutes |
| 21.3 | Tenant-scoped SPIRE trust domains: each tenant gets isolated SPIFFE trust domain; cross-tenant federation optional and explicit | — | L3 | 5 | Tenant trust domains isolated by default; federation requires bilateral configuration |
| 21.4 | Tenant billing and usage metering: track agent count, credential issuances, token exchanges, API calls per tenant | — | — | 5 | Usage metrics accurate; billing report generated per tenant; rate limits enforced per tier |
| 21.5 | Tenant admin console: tenant-scoped views of all platform features; tenant admin role with appropriate permissions | — | — | 5 | Tenant admins see only their data; platform admins see cross-tenant views; RBAC enforced |
| 21.6 | SaaS deployment automation: Terraform/Pulumi infrastructure-as-code for multi-region deployment (AWS, Azure, GCP) | — | — | 8 | Platform deploys to 3 cloud providers; active-active multi-region; < 5s replication lag verified |

**Sprint Velocity Target:** 36 SP

---

### Sprint 22 (Weeks 43–44) — Security Hardening & Certification Prep

**Theme:** SOC 2 Type II, ISO 27001 evidence collection; security hardening

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 22.1 | SOC 2 Type II evidence automation: continuous control monitoring; auto-generate evidence for trust service criteria (security, availability, confidentiality) | — | L9 | 8 | Evidence packages generated monthly; control effectiveness metrics tracked; auditor-ready format |
| 22.2 | ISO 27001 Annex A control mapping: map all platform controls to ISO 27001:2022 Annex A; identify gaps; implement remediation | — | L9 | 5 | Full control mapping documented; gaps closed; Statement of Applicability generated |
| 22.3 | Penetration testing: engage third-party pen test firm; scope includes all AIMS layers, gateway, auth flows, multi-tenant isolation | — | — | 3 | Pen test completed; critical/high findings remediated; report archived |
| 22.4 | Vulnerability management: implement automated dependency scanning (Snyk/Trivy), container image scanning, SAST/DAST pipeline integration | — | — | 5 | Zero critical vulnerabilities in production; scanning runs on every PR; SLA: critical < 24h, high < 7d |
| 22.5 | Encryption audit: verify TLS 1.3 everywhere in transit; AES-256 at rest for all data stores; key management via KMS | — | — | 3 | Encryption audit report clean; no unencrypted data paths; key rotation schedule documented |
| 22.6 | Chaos engineering: resilience testing for credential rotation failure, SPIRE server failover, SSF signal loss, gateway overload | — | — | 5 | System recovers from all chaos scenarios; failover times documented; runbooks created |
| 22.7 | Post-quantum cryptography assessment: evaluate PQC readiness of all cryptographic operations; create migration roadmap | — | — | 3 | Assessment report delivered; hybrid key exchange candidates identified; migration roadmap for 2027 |

**Sprint Velocity Target:** 32 SP

---

### Sprint 23 (Weeks 45–46) — Advanced Analytics & Agent Marketplace Governance

**Theme:** FAIR risk quantification; marketplace controls; agent economic identity foundation

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 23.1 | FAIR risk quantification per agent: compute Loss Event Frequency (LEF) and Loss Magnitude (LM) using agent behavioral data, attestation level, delegation depth, and access scope | — | L9 | 8 | Risk quantification model produces dollar-value risk estimates per agent; Monte Carlo simulation for confidence intervals |
| 23.2 | Risk-based agent prioritization dashboard: rank agents by quantified risk; highlight top-10 riskiest agents; recommend remediation actions | — | L9 | 5 | Dashboard shows risk rankings; drill-down to risk factors; remediation recommendations actionable |
| 23.3 | Agent marketplace governance: controls for registering, vetting, and monitoring third-party agents accessing enterprise resources | — | L8 | 8 | Third-party agents require approval workflow; sandbox testing before production access; ongoing monitoring with anomaly detection |
| 23.4 | Agent marketplace catalog: UI for browsing approved third-party agents with security ratings, attestation levels, access requirements | — | L8 | 5 | Catalog displays approved agents; security ratings visible; one-click provisioning with pre-configured policies |
| 23.5 | Agent economic identity foundation: design for agent-held credentials for financial transactions (FAPI 2.0 alignment); transaction intent verification | — | L6 | 5 | Design document approved; FAPI 2.0 gap analysis completed; prototype token format for purchase intent |
| 23.6 | Platform API rate limiting and metering: production-grade rate limiting per agent, per tenant, per API; usage analytics | — | — | 3 | Rate limits enforced; usage dashboards accurate; overage alerts configured |

**Sprint Velocity Target:** 34 SP

---

### Sprint 24 (Weeks 47–48) — Production Hardening, Docs & Phase 4 Gate

**Theme:** Production readiness; documentation; FedRAMP initiation; final gate review

| # | Task | FR | AIMS Layer | SP | Acceptance Criteria |
|---|------|----|-----------|-----|---------------------|
| 24.1 | Production deployment checklist: verify all NFRs met — < 50ms auth latency, < 15ms txn token, 99.99% availability, < 30s revocation propagation | — | — | 5 | All NFR targets verified in production-like environment; benchmark report signed off |
| 24.2 | FedRAMP Moderate authorization: initiate SSP (System Security Plan); complete FIPS 140-2 cryptographic module assessment; engage 3PAO | — | L9 | 5 | SSP draft completed; FIPS assessment started; 3PAO engagement letter signed |
| 24.3 | Developer documentation: complete API reference, SDK quickstarts (TS, Python, Go), architecture guide, deployment guide, migration guide from legacy IAM | — | — | 8 | Docs hosted on docs site; all SDK quickstarts verified; architecture diagrams current; migration guide covers top-5 legacy IAM platforms |
| 24.4 | Operator runbooks: incident response for credential compromise, SSF failure, SPIRE outage, gateway overload, tenant isolation breach | — | — | 5 | Runbooks reviewed by SRE team; tabletop exercises completed; runbooks versioned in Git |
| 24.5 | Performance load test: sustained load at 2x projected production traffic; verify all latency and throughput targets hold | — | — | 3 | Load test report: all targets met at 2x load; degradation points identified; capacity plan created |
| 24.6 | Security architecture document: comprehensive threat model, control mappings, residual risk assessment for customer security reviews | — | — | 5 | Document approved by security team; covers all AIMS layers; residual risks quantified |
| 24.7 | **Phase 4 / Final Gate Review:** Full platform demo; security sign-off; compliance readiness; production launch decision | — | — | 2 | All Phase 4 criteria met; launch decision made; GA date set |

**Sprint Velocity Target:** 33 SP

**Definition of Done — Phase 4:**
- [ ] A2A protocol support with signed Agent Cards and task-scoped tokens
- [ ] Cross-organizational federation with multi-SPIRE trust and OAuth Identity Chaining
- [ ] Multi-tenant SaaS deployment with data isolation
- [ ] SOC 2 Type II and ISO 27001 certification evidence complete
- [ ] FedRAMP Moderate SSP initiated
- [ ] FAIR risk quantification per agent
- [ ] Agent marketplace governance operational
- [ ] All NFR targets verified at 2x production load
- [ ] Documentation and runbooks complete

---

## Appendix A: Sprint Velocity Summary

| Sprint | Weeks | SP Target | Phase | Key Deliverable |
|--------|-------|-----------|-------|----------------|
| S1 | 1–2 | 34 | P1 | Infrastructure + data model |
| S2 | 3–4 | 37 | P1 | Agent Registry CRUD + WIMSE IDs |
| S3 | 5–6 | 42 | P1 | SPIRE credentials + zero-at-rest |
| S4 | 7–8 | 42 | P1 | Attestation + CI/CD provisioning |
| S5 | 9–10 | 42 | P1 | mTLS + WPT authentication + gateway skeleton |
| S6 | 11–12 | 49 | P1 | Audit trail + CLI + SDK + Phase 1 gate |
| S7 | 13–14 | 34 | P2 | Three-scenario OAuth authorization |
| S8 | 15–16 | 39 | P2 | Transaction Tokens + anti-pattern enforcement |
| S9 | 17–18 | 37 | P2 | OBO delegation + JIT access |
| S10 | 19–20 | 40 | P2 | CIBA human-in-the-loop + cross-domain chaining |
| S11 | 21–22 | 37 | P2 | Gateway full deployment + MCP integration |
| S12 | 23–24 | 33 | P2 | ReBAC + policy engine + Phase 2 gate |
| S13 | 25–26 | 37 | P3 | SSF/CAEP/RISC implementation |
| S14 | 27–28 | 39 | P3 | Behavioral anomaly detection |
| S15 | 29–30 | 34 | P3 | Shadow agent discovery |
| S16 | 31–32 | 38 | P3 | SIEM integration + Guardian Agent API |
| S17 | 33–34 | 39 | P3 | Compliance automation + privacy controls |
| S18 | 35–36 | 26 | P3 | Access reviews + Phase 3 gate |
| S19 | 37–38 | 36 | P4 | A2A protocol support |
| S20 | 39–40 | 34 | P4 | Cross-organizational federation |
| S21 | 41–42 | 36 | P4 | Multi-tenant SaaS |
| S22 | 43–44 | 32 | P4 | Security hardening + certification |
| S23 | 45–46 | 34 | P4 | FAIR analytics + marketplace governance |
| S24 | 47–48 | 33 | P4 | Production hardening + Phase 4 gate |
| **Total** | **48 wks** | **874 SP** | | |

---

## Appendix B: FR-to-Sprint Traceability Matrix

| FR | Description | Sprints | AIMS Layer |
|----|-------------|---------|-----------|
| FR-1 | WIMSE-Compliant Agent Registration | S2, S6, S11 | L1 |
| FR-2 | Short-Lived Credential Management | S3, S4 | L2 |
| FR-3 | Workload Attestation | S1, S3, S4 | L3 |
| FR-4 | Credential Provisioning & Rotation | S4, S16, S18 | L4 |
| FR-5 | Multi-Layer Authentication (mTLS + WPT) | S5, S6, S11 | L5 |
| FR-6 | Three-Scenario OAuth Authorization | S7 | L6 |
| FR-7 | Transaction Tokens | S8 | L6 |
| FR-8 | Cross-Domain Authorization Chaining | S9, S10 | L6 |
| FR-9 | CIBA Human-in-the-Loop | S10, S14 | L6 |
| FR-10 | Fine-Grained Policy Engine | S6, S12, S18 | L6, L8 |
| FR-11 | SSF Continuous Monitoring & Remediation | S13, S16 | L7 |
| FR-12 | IETF-Mandated Audit Trail | S6, S10, S16 | L7 |
| FR-13 | Anomaly Detection & Guardian Agent API | S14, S16 | L7 |
| FR-14 | Centralized Agent Registry + Discovery | S11, S15 | L1, L7 |
| FR-15 | Shadow Agent Discovery | S15 | L7 |
| FR-16 | Regulatory Compliance Automation | S17, S18 | L9 |
| FR-17 | Privacy Controls | S17 | L8 |

---

## Appendix C: Key Dependencies & Risks

| Risk | Impact | Mitigation | Sprint Affected |
|------|--------|-----------|----------------|
| IETF draft-klrc-aiagent-auth progresses with breaking changes | Architecture rework required | Monitor IETF mailing lists; maintain abstraction layers; attend IETF 123 | All |
| SPIRE scalability limits with high agent churn | Credential provisioning bottleneck | Load test SPIRE at 10x projected scale in S4; plan for SPIRE federation | S3–S4 |
| Keycloak CIBA plugin maturity | CIBA flow reliability in production | Evaluate Keycloak CIBA plugin in S7; plan Auth0/Ping fallback | S10 |
| Transaction Token spec finalization (draft-07 → RFC) | Token format changes | Implement behind feature flag; design for format versioning | S8 |
| Multi-tenant data isolation breach | Tenant data exposure | Penetration test in S22; row-level security + schema isolation | S21–S22 |
| WIMSE per-instance identity gap (Solo.io finding) | Audit compliance limitation for agent replicas | Track SPIFFE/WIMSE evolution; implement instance-level metadata as workaround | S3 |
| EU AI Act August 2026 enforcement deadline | Compliance gap if module delayed | Prioritize EU AI Act module early in S17; no dependencies on later sprints | S17 |
| Standards fragmentation (12+ IETF drafts) | Interoperability risk | Abstract protocol integrations behind interfaces; support multiple flows | All |
