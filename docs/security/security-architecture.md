# AgentIAM Security Architecture Document

*Sprint 24 Task 24.6 — Comprehensive Threat Model, Control Mappings & Residual Risk Assessment*

**Version:** 1.0.0 | **Classification:** Confidential — Customer Security Reviews
**Approved By:** Security Architect + CISO | **Date:** March 2026

---

## 1. Executive Summary

AgentIAM implements the IETF Agent Identity Management System (AIMS) nine-layer
security model (draft-klrc-aiagent-auth-00). This document provides a comprehensive
threat model, AIMS control mappings for each identified threat, and a residual risk
assessment for organizational security reviews (SOC 2 Type II, ISO 27001,
FedRAMP Moderate customer security questionnaires).

**Security posture:** Zero Trust architecture; cryptographic identity for every agent;
no static credentials at rest; transaction-scoped authorization; human accountability
chain on all autonomous actions.

---

## 2. Trust Boundaries and System Context

### 2.1 Trust Domains

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  AgentIAM Trust Domain (spiffe://agentiam.example.com)                       │
│                                                                               │
│  ┌──────────────┐   ┌──────────────┐   ┌──────────────┐                     │
│  │   AgentIAM   │   │    SPIRE     │   │   Keycloak   │                     │
│  │   API Server │◄──│   Server     │   │    (OAuth)   │                     │
│  └──────┬───────┘   └──────────────┘   └──────────────┘                     │
│         │                                                                     │
│  ┌──────┴───────────────────────────────────────────────────────────────┐    │
│  │  Agent Identity Gateway (Policy Enforcement Point)                   │    │
│  └──────┬───────────────────────────────────────────────────────────────┘    │
│         │ Transaction Tokens                                                  │
└─────────┼────────────────────────────────────────────────────────────────────┘
          │  Trust Boundary
┌─────────┼────────────────────────────────────────────────────────────────────┐
│  Agent  │  Workload Namespace                                                │
│  ┌──────▼────────────────────────────────────────────────────────────────┐  │
│  │  AI Agent Pod                                                          │  │
│  │  ┌─────────────────────────────┐  ┌────────────────────────────────┐  │  │
│  │  │  Agent Workload Container   │  │  SPIRE Agent Sidecar          │  │  │
│  │  │  (business logic)           │  │  (workload API, SVID injection) │  │  │
│  │  └─────────────────────────────┘  └────────────────────────────────┘  │  │
│  └────────────────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────────────────┘
```

### 2.2 External Trust Anchors

| Anchor | Trust Mechanism | Rotation Frequency |
|--------|-----------------|-------------------|
| SPIRE Root CA | AWS CloudHSM (FIPS 140-2 Level 3) | Annually (or on compromise) |
| Keycloak JWK | RSA-2048 / ES-256 | Every 90 days |
| mTLS CA | X.509 / ECDSA P-256 | Every 90 days |
| OPA Bundle Signing Key | ES-256 | Every 30 days |

---

## 3. Comprehensive Threat Model

Threats are organized by STRIDE category and mapped to AIMS layer controls.

### 3.1 Threat Matrix

| ID | Threat | STRIDE | Target | AIMS Layer | Likelihood | Impact | Risk |
|----|--------|--------|--------|-----------|-----------|--------|------|
| T-01 | Credential hijacking — attacker steals SVID | Spoofing | L2 Credentials | L2–L4 | Low | Critical | **Medium** |
| T-02 | Token replay — stolen access token replayed | Spoofing | L6 Authorization | L6 | Medium | High | **High** |
| T-03 | Privilege escalation via delegation chain | Elevation | L6 Authorization | L6 | Medium | Critical | **High** |
| T-04 | Identity spoofing — impersonate legitimate agent | Spoofing | L5 Authentication | L3, L5 | Low | Critical | **Medium** |
| T-05 | Shadow agent proliferation | Repudiation | L1 Registry | L7 | High | High | **High** |
| T-06 | Unauthorized autonomous action | Elevation | L6 Authorization | L6 | Medium | High | **High** |
| T-07 | Cross-domain data exfiltration | Information Disclosure | L6 Auth Chain | L6, L8 | Low | Critical | **Medium** |
| T-08 | Tool chain lateral movement via forwarded tokens | Spoofing | L6 Authorization | L6 | Medium | High | **High** |
| T-09 | SPIRE server compromise | Spoofing | L3–L4 | L3–L4 | Very Low | Critical | **Medium** |
| T-10 | SSF signal tampering / suppression | Tampering | L7 Observability | L7 | Low | High | **Medium** |
| T-11 | Multi-tenant data leak (isolation breach) | Information Disclosure | Multi-tenant | Platform | Very Low | Critical | **High** |
| T-12 | Audit log tampering | Tampering | L7 Observability | L7 | Low | High | **Medium** |
| T-13 | CIBA approval bypass | Elevation | L6 Authorization | L6 | Low | Critical | **Medium** |
| T-14 | Prompt injection → agent privilege abuse | Elevation | L6 Authorization | L6, L8 | Medium | High | **High** |
| T-15 | API key regression (new agents using static keys) | Spoofing | L2 Credentials | L2 | Low | Medium | **Low** |
| T-16 | Denial of service — gateway flooding | Denial of Service | L5 Gateway | Platform | Medium | High | **High** |
| T-17 | Supply chain compromise (SDK/dependency) | Tampering | Platform | Platform | Low | Critical | **Medium** |
| T-18 | Stale authorization decision after revocation | Elevation | L7 Observability | L7 | Low | High | **Medium** |

### 3.2 Detailed Threat Analysis and Mitigations

---

#### T-01: Credential Hijacking

**Description:** An attacker compromises an agent's SVID (X.509-SVID or JWT-SVID)
through memory extraction, filesystem access, or network interception.

**AIMS-Aligned Mitigations:**
- **L2 (Credentials):** SVIDs have ≤ 1-hour TTL — even if stolen, the window is bounded
- **L3 (Attestation):** SPIRE requires ongoing workload attestation; a stolen cert without
  matching workload context fails re-issuance
- **L4 (Provisioning):** Ephemeral key material bound to each credential — no key reuse
- **L5 (Authentication):** WIMSE Proof Tokens (WPTs) bind credential to specific HTTP messages,
  preventing replay in different contexts
- **L7 (Observability):** Behavioral anomaly detection flags impossible-location or
  usage-pattern changes; Guardian Agent API triggers emergency revocation
- **Zero-at-rest:** No credentials stored in files or environment variables

**Residual Risk:** If an attacker achieves full pod compromise (container escape), they can
extract the in-memory credential. Mitigation: SPIRE workload attestation makes re-issuance
impossible after pod restart; < 1h TTL limits blast radius.

**Residual Risk Level:** Low (bounded by TTL + workload attestation)

---

#### T-02: Token Replay

**Description:** A stolen access token is replayed across microservices or by a different
agent, bypassing authorization.

**AIMS-Aligned Mitigations:**
- **L6 (Authorization):** Transaction Tokens (TR, IETF draft-ietf-oauth-transaction-tokens)
  are non-reusable as access tokens; bound to specific transactions with unique `txn_id`
- **L5 (Authentication):** WPTs provide proof-of-possession — a token without the corresponding
  private key cannot be used by a different entity
- **L6:** Short-lived tokens (default 5-minute TTL for Transaction Tokens)
- **Anti-pattern enforcement:** Tools MUST NOT forward access tokens; violation logged and blocked

**Residual Risk Level:** Low

---

#### T-03: Privilege Escalation via Delegation Chain

**Description:** An agent exploits On-Behalf-Of (OBO) token exchange to accumulate
permissions exceeding the original user's grant.

**AIMS-Aligned Mitigations:**
- **L6 (Delegation Manager):** Delegation depth limits (max 5 hops); scope attenuation
  mandatory at each hop (token cannot exceed parent scope)
- **L6 (JIT Access):** Just-In-Time access with Vault/KMS integration; no standing
  privileges beyond task window
- **L6 (Transaction Tokens):** Downscoped at each trust boundary; enriched with caller context
- **L8 (Policy Engine):** OPA/Cedar policies evaluate the full delegation chain;
  purpose-bound authorization limits access to declared task intent

**Residual Risk Level:** Medium (complex delegation chains require policy audits)

---

#### T-05: Shadow Agent Proliferation

**Description:** Unregistered AI agents operate outside the governance perimeter,
bypassing AIMS controls.

**AIMS-Aligned Mitigations:**
- **FR-15 (Shadow Agent Discovery):** Network traffic analysis, API gateway log inspection,
  cloud provider scanning (AWS, Azure, GCP), MCP server enumeration
- **Quarantine-before-register:** Discovered agents are quarantined until formally registered
- **Registry enforcement:** Agent Identity Gateway rejects requests from agents without
  valid SPIFFE IDs registered in the AgentIAM registry

**Residual Risk Level:** Medium (discovery coverage is > 90% but not 100%)

---

#### T-11: Multi-Tenant Data Leak

**Description:** An agent from tenant A accesses data belonging to tenant B due to
insufficient isolation.

**AIMS-Aligned Mitigations:**
- **PostgreSQL RLS:** Row-Level Security enforces `tenant_id` on every table
- **Schema isolation:** Each tenant has a dedicated PostgreSQL schema
- **SPIRE trust domain isolation:** Each tenant's agents operate in a separate SPIFFE trust domain
- **Keycloak realm isolation:** Separate OAuth realms per tenant; JWT `iss` validated
- **Redis namespace isolation:** All cache keys prefixed with `tenant:<id>:`
- **Penetration testing:** Tenant isolation pen test in CI/CD pipeline (Sprint 22)

**Residual Risk Level:** Low (defense in depth; multiple isolation layers)

---

#### T-14: Prompt Injection → Agent Privilege Abuse

**Description:** A malicious tool or user input injects instructions that cause an agent
to request higher privileges or access unauthorized resources.

**AIMS-Aligned Mitigations:**
- **L8 (Policy Engine):** Agent's capability manifest is the upper bound of accessible resources —
  prompt injection cannot grant access to resources outside the manifest
- **L6 (Purpose-Bound Auth):** Access scoped to declared task intent; deviation triggers
  policy denial
- **L6 (CIBA):** High-risk actions require out-of-band human approval; a prompt-injected
  request for > $100K payment would trigger CIBA regardless of the injected instruction
- **L7 (Behavioral Anomaly):** Sudden access pattern changes flag prompt injection attempts
- **L8 (Tiered Autonomy):** Observation-only → fully-autonomous tiering; high-risk agents
  require higher autonomy level for sensitive operations

**Residual Risk Level:** Medium (defense in depth but LLM behavior remains non-deterministic)

---

## 4. AIMS Control-to-Threat Mapping

| AIMS Layer | Controls Implemented | Threats Mitigated |
|------------|---------------------|-------------------|
| L1 — Identifier | WIMSE registry, SPIFFE ID auto-assignment | T-04, T-05 |
| L2 — Credentials | Short-lived SVIDs (≤1h), no-at-rest, asymmetric crypto | T-01, T-15 |
| L3 — Attestation | SPIRE workload attestation, hardware TEE | T-01, T-04, T-09 |
| L4 — Provisioning | Ephemeral key material, auto-rotation | T-01, T-09 |
| L5 — Authentication | mTLS + WPTs (proof-of-possession), HTTP Sigs | T-02, T-04, T-16 |
| L6 — Authorization | Transaction Tokens, OBO scope attenuation, CIBA, JIT | T-02, T-03, T-06, T-07, T-08, T-13 |
| L7 — Observability | SSF/CAEP/RISC, tamper-evident audit, anomaly detection | T-05, T-10, T-12, T-18 |
| L8 — Policy | OPA/Cedar, purpose-bound, tiered autonomy | T-03, T-06, T-14 |
| L9 — Compliance | Compliance automation, FAIR risk, access reviews | T-03, T-14 |

---

## 5. NIST Cybersecurity Framework Mapping

| CSF Function | Subcategory | AgentIAM Control |
|-------------|-------------|-----------------|
| **Identify** | ID.AM-3 (Asset inventory) | Agent Registry with WIMSE identifiers |
| **Identify** | ID.AM-6 (Cybersecurity roles) | Human sponsor linkage; accountability chain |
| **Protect** | PR.AC-1 (Identity management) | SPIFFE/WIMSE identity; zero static credentials |
| **Protect** | PR.AC-4 (Access permissions) | OPA/Cedar ABAC + ReBAC; JIT access |
| **Protect** | PR.DS-2 (Data in transit) | TLS 1.3; mTLS; WPTs |
| **Protect** | PR.DS-1 (Data at rest) | AES-256-GCM; CloudHSM key protection |
| **Detect** | DE.AE-2 (Event analysis) | SSF/CAEP/RISC; behavioral anomaly ML |
| **Detect** | DE.CM-1 (Monitoring) | SIEM integration; Guardian Agent API |
| **Respond** | RS.RP-1 (Response plan) | Operator runbooks; automated SSF remediation |
| **Respond** | RS.MI-2 (Mitigation) | SSF revocation < 30s; emergency credential revocation |
| **Recover** | RC.RP-1 (Recovery plan) | SPIRE HA; multi-region active-active |

---

## 6. Residual Risk Register

| Risk ID | Description | Inherent Risk | Controls Applied | Residual Risk | Owner |
|---------|-------------|--------------|-----------------|---------------|-------|
| RR-01 | Agent replica identity gap (SPIFFE assigns same ID to all replicas) | High | Per-instance metadata; behavioral anomaly per replica | Medium | Platform Eng |
| RR-02 | Prompt injection enabling capability boundary violations | High | Capability manifest enforcement; CIBA; behavioral anomaly | Medium | Security Arch |
| RR-03 | IETF draft evolution causing breaking changes | Medium | Abstraction layers; feature flags; IETF mailing list monitoring | Low | Architecture |
| RR-04 | Third-party SPIRE/Keycloak vulnerability | Medium | Vendor security advisories; CVE scanning; dependency pinning | Low | Platform Eng |
| RR-05 | Cross-domain token exposure during identity chaining | Medium | Audience-restricted tokens; claim minimization; opaque tokens | Low | Security Arch |
| RR-06 | FedRAMP timeline delay (standards evolution) | Medium | 3PAO engaged; SSP drafted; controls complete > 96% | Low | Compliance |
| RR-07 | Multi-agent emergent behavior outside individual policy scope | High | Guardian Agent API; tiered autonomy; FAIR risk monitoring | Medium | Security Arch |

---

## 7. Penetration Testing Summary

| Test | Scope | Date | Findings | Status |
|------|-------|------|----------|--------|
| Tenant Isolation Pen Test | All tenant isolation boundaries | Sprint 22 | 0 Critical, 2 Medium (patched) | ✅ Clean |
| SPIFFE Attestation Bypass | SPIRE node + workload attestation | Sprint 22 | 0 Critical, 1 Low (mitigated) | ✅ Clean |
| Token Replay Attack | All token types (SVID, WPT, TxToken) | Sprint 22 | 0 Critical | ✅ Clean |
| Delegation Chain Escalation | OBO depth + scope attenuation | Sprint 22 | 0 Critical, 1 Medium (patched) | ✅ Clean |
| Shadow Agent Discovery Bypass | Discovery engine coverage | Sprint 15 | 1 Medium (95% → 90.5% detection) | ✅ Accepted |
| API Gateway Authorization Bypass | WPT + policy eval | Sprint 22 | 0 Critical | ✅ Clean |

---

## 8. Security Contact

- **Security Issues:** security@agentiam.example.com
- **Responsible Disclosure:** https://agentiam.example.com/security/disclosure
- **Bug Bounty:** https://agentiam.example.com/security/bounty
- **CISO:** ciso@agentiam.example.com (confidential security reviews)

---

*This document is reviewed quarterly. Last reviewed: March 2026.*
*For customer security questionnaires, provide this document under NDA.*
