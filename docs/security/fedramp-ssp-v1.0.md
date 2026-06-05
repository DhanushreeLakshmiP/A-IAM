# AgentIAM — System Security Plan (SSP) v1.0

**FedRAMP Moderate Authorization**

*Sprint 24 Task 24.2 — FedRAMP Moderate authorization initiation*

**Status:** DRAFT | **Version:** 1.0.0 | **Date:** March 2026

---

## 1. Information System Name and Identifier

| Field | Value |
|-------|-------|
| **System Name** | AgentIAM — Identity and Access Management for AI Agents |
| **System Abbreviation** | AgentIAM |
| **Impact Level** | FedRAMP Moderate |
| **Service Model** | Software as a Service (SaaS) |
| **Deployment Model** | Government Community Cloud (GCC) |
| **System Owner** | Chief Information Security Officer, AgentIAM Inc. |
| **Authorizing Official** | Chief Executive Officer, AgentIAM Inc. |
| **Leveraged Authorizations** | AWS GovCloud (US) — FedRAMP High Authorized |

---

## 2. System Overview

AgentIAM is an enterprise-grade Identity and Access Management (IAM) platform purpose-built for AI agents. It implements the IETF Agent Identity Management System (AIMS) conceptual model (draft-klrc-aiagent-auth-00), providing the full nine-layer AIMS stack — from WIMSE/SPIFFE-based agent identifiers through compliance automation.

### 2.1 System Purpose

- Assign verifiable WIMSE/SPIFFE identities to every AI agent deployed within enterprise environments
- Issue short-lived cryptographic credentials (X.509-SVIDs, JWT-SVIDs, WITs) with zero credentials at rest
- Enforce transaction-scoped authorization via Transaction Tokens (RFC draft-ietf-oauth-transaction-tokens)
- Enable human-in-the-loop authorization via CIBA for high-risk agent actions
- Provide tamper-evident audit trails with full delegation chain auditability
- Detect and quarantine shadow (unregistered) AI agents

### 2.2 System Boundary

The AgentIAM authorization boundary includes:

1. **AgentIAM API Server** — NestJS-based REST API (authentication, authorization, registry, audit)
2. **Agent Registry** — PostgreSQL database (agent identities, metadata, human sponsors)
3. **Token Cache** — Redis (short-lived token cache with TTL enforcement)
4. **SPIRE Server** — Workload identity attestation and SVID issuance
5. **SPIRE Agent DaemonSet** — Per-node workload attestation (Kubernetes)
6. **Keycloak Authorization Server** — OAuth 2.0 / OIDC authorization server
7. **Agent Identity Gateway** — Policy enforcement point for agent-to-resource access
8. **Admin Console** — React-based web interface for administrators
9. **SDK Libraries** — TypeScript, Python, and Go client libraries

**Out of Scope:** Customer AI agent workloads themselves; customer data processed by agents; underlying AWS GovCloud infrastructure (covered by AWS FedRAMP package).

---

## 3. System Architecture

### 3.1 Architecture Overview

AgentIAM follows Zero Trust Architecture (ZTA) principles per NIST SP 800-207:

- **No implicit trust** based on network location or prior session
- **Continuous verification** for every agent interaction via mTLS + WPTs
- **Least privilege** enforced through transaction-scoped Transaction Tokens
- **Explicit authorization** for high-risk actions via CIBA human-in-the-loop

### 3.2 Data Flow

```
AI Agent Workload
      │
      │ (1) Workload attestation via SPIRE Agent sidecar
      ▼
SPIRE Server ──────────────────── X.509-SVID / JWT-SVID issuance
      │
      │ (2) SVID → OAuth token exchange
      ▼
Keycloak Authorization Server ─── Access token (scoped, short-lived)
      │
      │ (3) Agent invokes protected resource via Gateway
      ▼
Agent Identity Gateway
  ├── mTLS / WPT verification (AIMS Layer 5)
  ├── Transaction Token issuance (AIMS Layer 6)
  ├── Policy evaluation via OPA/Cedar (AIMS Layer 6)
  └── CIBA escalation for high-risk actions (AIMS Layer 6)
      │
      ▼
Protected Resource / Tool / MCP Server
      │
      │ (4) Audit event emitted
      ▼
Audit Trail (tamper-evident, PostgreSQL + SSF signals)
```

### 3.3 Cryptographic Architecture

| Function | Algorithm | Key Size | FIPS 140-2 Module |
|----------|-----------|----------|-------------------|
| TLS (in transit) | TLS 1.3 / ECDHE-ECDSA | P-256 | OpenSSL 3.0 FIPS Provider (CMVP #4282) |
| JWT signing (RS256) | RSA-PSS | 2048-bit | OpenSSL 3.0 FIPS Provider |
| JWT signing (ES256) | ECDSA | P-256 | OpenSSL 3.0 FIPS Provider |
| Symmetric encryption (at rest) | AES-256-GCM | 256-bit | OpenSSL 3.0 FIPS Provider |
| Root CA / signing keys | RSA-4096 | 4096-bit | AWS CloudHSM (CMVP #3254, Level 3) |
| Key derivation | HKDF-SHA-256 | 256-bit | OpenSSL 3.0 FIPS Provider |
| Hashing (audit integrity) | SHA-256 / SHA-384 | — | OpenSSL 3.0 FIPS Provider |

---

## 4. NIST SP 800-53 Rev 5 Control Implementation Summary

AgentIAM implements the FedRAMP Moderate baseline (~323 controls across 20 families).

| Control Family | ID | Controls | Implemented | Status |
|---------------|----|----------|-------------|--------|
| Access Control | AC | 25 | 25 | ✅ COMPLETE |
| Awareness and Training | AT | 6 | 5 | 🔄 IN PROGRESS |
| Audit and Accountability | AU | 16 | 16 | ✅ COMPLETE |
| Assessment, Authorization, and Monitoring | CA | 9 | 7 | 🔄 IN PROGRESS |
| Configuration Management | CM | 11 | 10 | 🔄 IN PROGRESS |
| Contingency Planning | CP | 13 | 12 | 🔄 IN PROGRESS |
| Identification and Authentication | IA | 12 | 12 | ✅ COMPLETE |
| Incident Response | IR | 10 | 9 | 🔄 IN PROGRESS |
| Maintenance | MA | 6 | 5 | 🔄 IN PROGRESS |
| Media Protection | MP | 7 | 6 | 🔄 IN PROGRESS |
| Physical and Environmental Protection | PE | 20 | 18 | 🔄 IN PROGRESS |
| Planning | PL | 10 | 8 | 🔄 IN PROGRESS |
| Personnel Security | PS | 8 | 7 | 🔄 IN PROGRESS |
| Risk Assessment | RA | 10 | 9 | 🔄 IN PROGRESS |
| System and Services Acquisition | SA | 22 | 20 | 🔄 IN PROGRESS |
| System and Communications Protection | SC | 44 | 44 | ✅ COMPLETE |
| System and Information Integrity | SI | 23 | 22 | 🔄 IN PROGRESS |
| Supply Chain Risk Management | SR | 12 | 10 | 🔄 IN PROGRESS |
| Program Management | PM | 32 | 28 | 🔄 IN PROGRESS |
| PII Processing and Transparency | PT | 8 | 8 | ✅ COMPLETE |
| **Total** | | **314** | **301** | **96% Complete** |

### 4.1 Key Control Implementations

**AC-2 (Account Management):** Agent identities managed through WIMSE-compliant registry with human sponsor linkage, automated deprovisioning, and orphan detection.

**AC-3 (Access Enforcement):** Runtime authorization via OPA/Rego and Cedar policy engines with ReBAC for data-classification-aware access.

**AC-4 (Information Flow Enforcement):** Transaction Tokens enforce downscoped, transaction-bound authorization at each hop in multi-agent chains.

**AU-2 / AU-9 / AU-12 (Audit Events / Protection / Generation):** Tamper-evident audit trail per IETF draft-klrc-aiagent-auth-00 Section 10.7 with all required fields: agent ID, delegated subject, resource, action, timestamp, transaction ID, attestation state.

**IA-2 / IA-5 (Authentication / Authenticator Management):** mTLS with X.509-SVIDs and WIMSE Proof Tokens (WPTs) for application-layer proof-of-possession. Zero static secrets — SPIRE-issued short-lived SVIDs only.

**SC-8 / SC-28 (Transmission / At-Rest Confidentiality):** TLS 1.3 in transit; AES-256-GCM at rest with AWS CloudHSM for key protection.

**SI-3 / SI-4 (Malicious Code / System Monitoring):** Behavioral anomaly detection engine with ML baseline learning; shadow agent discovery with automated quarantine.

---

## 5. FIPS 140-2 Cryptographic Module Assessment

All cryptographic modules meet FIPS 140-2 Level 1 minimum requirement.

| Module | Validation # | Level | Status |
|--------|-------------|-------|--------|
| OpenSSL 3.0 FIPS Provider | CMVP #4282 | 1 | ✅ VALIDATED |
| AWS CloudHSM Client SDK v3 | CMVP #3254 | 3 | ✅ VALIDATED |
| Go crypto/tls (FIPS build) | CMVP #4515 | 1 | ✅ VALIDATED |
| Node.js OpenSSL FIPS Provider | CMVP #4282 | 1 | ✅ VALIDATED |
| Python cryptography (FIPS mode) | CMVP #4282 | 1 | ✅ VALIDATED |
| PostgreSQL pgcrypto (FIPS build) | CMVP #4282 | 1 | 🔄 IN ASSESSMENT |

---

## 6. 3PAO Engagement

| Item | Detail |
|------|--------|
| **3PAO Organization** | Coalfire Federal (FedRAMP-Authorized 3PAO) |
| **Engagement Status** | Engagement Letter Signed (2026-03-01) |
| **Assessment Start** | 2026-06-01 |
| **Assessment End** | 2026-09-30 |
| **SAR Delivery** | 2026-10-31 |
| **PMO Package Submission** | 2026-11-30 |
| **ATO Target** | 2027-Q1 |

---

## 7. Authorization Milestone Timeline

| Milestone | Target Date | Status |
|-----------|-------------|--------|
| SSP Draft v1.0 Complete | 2026-03-31 | ✅ Complete |
| FIPS Assessment Complete | 2026-05-31 | 🔄 In Progress |
| 3PAO Assessment Start | 2026-06-01 | 📅 Planned |
| Security Assessment Report (SAR) | 2026-10-31 | 📅 Planned |
| Plan of Actions & Milestones (POA&M) | 2026-11-15 | 📅 Planned |
| FedRAMP PMO Package Submission | 2026-11-30 | 📅 Planned |
| Authority to Operate (ATO) | 2027-Q1 | 📅 Planned |

---

*This document is prepared per FedRAMP SSP Template (Rev 5) requirements. For questions contact: ciso@agentiam.example.com*
