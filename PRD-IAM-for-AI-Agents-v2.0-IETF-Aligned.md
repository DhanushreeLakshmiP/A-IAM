# Product Requirements Document: Identity and Access Management for AI Agents

**Enterprise-Grade Agent Identity Governance, Authentication, Authorization, and Lifecycle Management Platform**

*Aligned with IETF draft-klrc-aiagent-auth-00 (AIMS/WIMSE), OpenID Foundation Agentic AI Whitepaper, and NIST AI Agent Standards Initiative*

**Version 2.0 | March 2026 | Classification: Confidential | Status: Updated Draft**

---

## Table of Contents

1. [Executive Summary](#1-executive-summary)
2. [Normative Standards Foundation](#2-normative-standards-foundation)
3. [Protocol Ecosystem](#3-protocol-ecosystem)
4. [Vendor and Startup Landscape](#4-vendor-and-startup-landscape)
5. [Target Users and Personas](#5-target-users-and-personas)
6. [Functional Requirements](#6-functional-requirements)
7. [Non-Functional Requirements](#7-non-functional-requirements)
8. [Architecture Overview](#8-architecture-overview)
9. [Risk Framework and Threat Model](#9-risk-framework-and-threat-model)
10. [Development Roadmap](#10-development-roadmap)
11. [Success Metrics](#11-success-metrics)
12. [Open Questions and Future Considerations](#12-open-questions-and-future-considerations)
13. [References and Sources](#13-references-and-sources)

---

## 1. Executive Summary

### 1.1 Problem Statement

AI agents are rapidly becoming first-class economic actors within enterprise environments, yet the identity infrastructure governing them remains fundamentally inadequate. According to a Cloud Security Alliance survey of 285 IT and security professionals (February 2026), only 18% express high confidence their current IAM can manage agent identities. 84% doubt they could pass an agent-focused compliance audit. The disconnect is stark: 44% rely on static API keys, 43% use username-password combinations, and 35% depend on shared service accounts to authenticate autonomous systems operating 24/7 across multiple platforms.

On March 2, 2026, the IETF published **draft-klrc-aiagent-auth-00** — authored by Pieter Kasselman (Defakto Security), Jeff Lombardo (AWS), Yaroslav Rosomakho (Zscaler), and Brian Campbell (Ping Identity) — which formally declares static API keys an anti-pattern for agent identity and proposes a comprehensive framework based on existing standards. This draft, combined with NIST's AI Agent Standards Initiative (February 2026) and the OpenID Foundation's Agentic AI whitepaper (October 2025), establishes the normative foundation for how AI agents must be secured.

### 1.2 Product Vision

AgentIAM is an enterprise-grade Identity and Access Management platform purpose-built for AI agents, implementing the IETF's Agent Identity Management System (AIMS) conceptual model. It provides the full nine-layer AIMS stack — from agent identifiers through compliance — enabling organizations to deploy AI agents at scale with verifiable identities, scoped permissions, traceable actions, and human-accountable governance chains.

> **Vision:** Every AI agent has a WIMSE/SPIFFE-based verifiable identity, short-lived cryptographic credentials, transaction-scoped authorization, full delegation chain auditability, and human-in-the-loop controls for high-risk actions — without impeding autonomous productivity.

### 1.3 Key Market Signals

- Gartner predicts 40% of enterprise applications will feature task-specific AI agents by end of 2026, up from less than 5% in 2025.
- Nearly 70% of enterprises already run AI agents in production; another 23% plan deployments in 2026.
- Non-human identities outnumber human identities by ratios of 40:1 to 144:1 in large enterprises, growing 40%+ year-over-year.
- 88% of organizations reported confirmed or suspected AI agent security incidents in the past year.
- Only 21.9% of organizations treat AI agents as independent identity-bearing entities.
- CrowdStrike acquired SGNL (continuous authorization platform) in January 2026, calling every AI agent "a privileged identity that must be protected."
- The Agentic AI Foundation (AAIF) was formed December 2025 under Linux Foundation by Anthropic, Block, and OpenAI with AWS, Google, Microsoft as platinum members.

---

## 2. Normative Standards Foundation

### 2.1 IETF draft-klrc-aiagent-auth-00 (March 2, 2026)

This Internet-Draft is the most technically specific and immediately implementable framework for AI agent identity, anchored on one foundational assertion: **"AI agents are workloads."** Rather than inventing new protocols, it composes WIMSE, SPIFFE, OAuth 2.0, and OpenID Shared Signals Framework (SSF) into a coherent identity stack. The draft introduces the **Agent Identity Management System (AIMS)**, a nine-layer conceptual model describing the functions required to establish, maintain, and evaluate agent identity and permissions. AIMS layers stack with higher layers depending on guarantees from lower layers:

| Layer | Component | IETF Specification | Key Requirement |
|-------|-----------|-------------------|-----------------|
| 1 | Identifier | WIMSE Identifier (draft-ietf-wimse-identifier-01); MAY be SPIFFE ID | MUST be assigned exactly one WIMSE identifier per agent |
| 2 | Credentials | WIMSE Credentials (X.509, WIT, JWT-SVID, X.509-SVID, WIT-SVID) | MUST be short-lived; SHOULD use asymmetric crypto; static API keys are an anti-pattern |
| 3 | Attestation | SPIFFE workload attestation; hardware TEE evidence; platform attestation | Identity-proofing for agents; determines credential issuance |
| 4 | Provisioning | SPIFFE runtime provisioning; ephemeral key material | Dynamic, short-lived; eliminates manual expiration management |
| 5 | Authentication | Transport: mTLS; Application: WIMSE Proof Tokens (WPTs), HTTP Message Signatures | WPTs provide proof-of-possession bound to specific messages; protocol-agnostic |
| 6 | Authorization | OAuth 2.0 (AuthZ Code, Client Creds, JWT Grant); Transaction Tokens; CIBA; Identity Chaining | User-delegated, agent-autonomous, and agent-as-resource scenarios; Transaction Tokens for multi-hop |
| 7 | Observability | OpenID Shared Signals Framework (SSF); CAEP; RISC | MUST produce tamper-evident audit logs; MUST remediate on revocation signals |
| 8 | Policy | Deployment-specific; policy-as-code (JSON/YAML) | Versioned, reviewable, consistent evaluation across components |
| 9 | Compliance | Audit observed behavior against stated policy | Deployment-specific; strong observability and accountable governance |

#### Key Anti-Patterns Identified by the IETF Draft

1. **Static API keys:** Bearer artifacts that are not cryptographically bound, do not convey identity, are long-lived, and operationally difficult to rotate. Declared unsuitable for agent authentication.
2. **Forwarding access tokens through tool chains:** Increases credential theft and lateral attack risk. Transaction Tokens MUST replace forwarded access tokens within trust domains.
3. **Local UI confirmation as authorization:** Agent MUST NOT treat local UI confirmation alone as sufficient authorization; MUST bind to verifiable OAuth grant via CIBA.
4. **Passing access tokens between internal microservices:** Should be replaced by Transaction Tokens or OAuth Token Exchange.

### 2.2 OpenID Foundation Whitepaper (October 2025)

The OpenID Foundation's "Identity Management for Agentic AI" (arXiv:2510.25819), authored by Tobin South et al. with 20+ co-authors including Jeff Lombardo (IETF draft co-author), provides strategic landscape assessment identifying where current frameworks break: multi-agent recursive delegation, cross-organizational federation, asynchronous execution with durable delegated authority, agents acting on behalf of multiple users, and cyber-physical agent safety. While the IETF draft is normative (MUST/SHOULD/MAY), the OpenID whitepaper is strategic, exploring speculative token formats (Biscuits, Macaroons) for offline recursive delegation with scope attenuation and concepts like agent-native portable identity via DIDs.

### 2.3 NIST AI Agent Standards Initiative (February 2026)

NIST's CAISI launched the AI Agent Standards Initiative with three pillars: promoting industry-led standards, supporting open-source protocol development, and advancing AI agent security and identity research. The NCCoE concept paper "Accelerating the Adoption of Software and AI Agent Identity and Authorization" proposes demonstration projects using commercially available technologies, references NGAC (Next Generation Access Control) alongside OAuth/SPIFFE, and scopes initially to enterprise-internal agents. Public comments due April 2, 2026.

### 2.4 Related IETF Working Group Activity

The IETF ecosystem around agent identity is rapidly expanding beyond the primary draft. Key related specifications include:

- **draft-ietf-wimse-arch-07** — WIMSE Architecture, Section 3.3.10 now treats AI agents as delegated workloads
- **draft-ietf-oauth-transaction-tokens-07** — Transaction Tokens for downscoped multi-hop authorization
- **draft-ietf-oauth-identity-chaining-08** — Cross-domain OAuth identity and authorization chaining
- **draft-ni-wimse-ai-agent-identity-01** — Huawei's WIMSE applicability for AI agents
- **draft-yao-agent-auth-considerations-01** — China Mobile's OAuth extensions for agent auth
- **draft-campbell-agentic-http** — Agentic interactions over HTTP

---

## 3. Protocol Ecosystem

| Protocol/Standard | Purpose | Identity Role | Status |
|-------------------|---------|--------------|--------|
| **WIMSE** | Workload identity architecture for multi-system environments | Primary agent identifier (URI); WIT credentials; WPT proof tokens | IETF WG; draft-07 arch; adopted in agent auth draft as normative foundation |
| **SPIFFE/SPIRE** | Workload identity framework and runtime | X.509/JWT SVIDs; cryptographic attestation; federated trust domains; automatic rotation | Production-grade; Vault Enterprise 1.21 native support; IETF draft for SPIFFE-backed OAuth |
| **OAuth 2.0/2.1** | Delegated authorization framework | AuthZ Code (user-delegated), Client Creds (agent-autonomous), Token Exchange (RFC 8693), Identity Chaining | Mature; agent-specific extensions in active IETF drafts |
| **Transaction Tokens** | Downscoped multi-hop authorization within trust domains | Binds authorization to specific transaction; carries caller context, identity, unique txn ID | draft-ietf-oauth-transaction-tokens-07; prescribed by IETF agent auth draft |
| **CIBA** | Human-in-the-loop authorization for autonomous agents | Out-of-band user approval via push notifications during agent execution | OpenID standard; Auth0 GA implementation; prescribed by IETF agent auth draft |
| **MCP** | Agent-to-tool communication; external data/service access | OAuth 2.0 auth; Dynamic Client Registration (RFC 7591) | De facto standard; AAIF governance under Linux Foundation |
| **A2A** | Agent-to-agent task coordination and collaboration | Agent Cards (JSON); OAuth 2.0, API keys, mTLS; v0.3 adds signed security cards | v0.3 (July 2025); Linux Foundation; 150+ orgs; gRPC support |
| **OpenID SSF** | Security event signaling for session/token revocation | CAEP (Continuous Access Evaluation) and RISC (Risk Incident Sharing) profiles | OpenID standard; IETF draft mandates subscription for remediation |
| **DIDs/VCs** | Decentralized and portable agent identity | Sovereign agent identity; cross-domain verifiable credentials | W3C standard; CSA framework integration; OpenID whitepaper future direction |

---

## 4. Vendor and Startup Landscape

### 4.1 Established Vendors

- **Okta:** Extending identity security fabric to AI agents via ISPM (discovery), FGA (fine-grained authorization with ReBAC for RAG access patterns), and unified orchestration across the AI lifecycle.
- **Auth0:** Shipped CIBA for AI agent human-in-the-loop authorization to GA, with LangGraph code examples implementing the pattern prescribed in IETF draft Section 10.6.
- **Ping Identity:** Co-author Brian Campbell on the IETF draft. Launched "Identity for AI" featuring agent registration, MCP Gateway, and "secretless agentic identity" with ephemeral tokens.
- **Microsoft Entra:** Agent ID (Preview) creating purpose-built agent identity constructs; mutual TLS, Azure AI Content Safety, full audit logs; A2A protocol support coming to Azure AI Foundry and Copilot Studio.
- **CyberArk:** Launched Secure AI Agents Solution with privilege controls after acquiring Venafi for $1.54B. Hosted Workload Identity Day Zero presenting WIMSE/OAuth/SPIFFE blueprint for agentic AI.
- **HashiCorp Vault Enterprise 1.21:** Native SPIFFE authentication support, issuing X.509-SVIDs to AI agent workloads. Positioned as credential store for dynamic, short-lived agent credentials.
- **IBM AskIAM:** Agentic AI for IAM modernization using watsonx Assistant for identity provisioning and governance automation.
- **WSO2 Asgardeo:** Agent-first identity model with dedicated agent registration, credential management, and audit trails.

### 4.2 Emerging Startups

- **Aembit:** SPIFFE JWT-SVID support announced at KubeCon 2025. IAM for Agentic AI with "Blended Identity" (binding agent + user context), MCP Identity Gateway, runtime policy enforcement. SOC2 and ISO 27001 certified.
- **Astrix Security:** Named by Gartner in "Emerging Tech: Top-Funded Startups in AI TRiSM" (Jan 2026). Launched AI Agent Control Plane (ACP) provisioning short-lived credentials with JIT access. $85M raised from Menlo Ventures, CRV, and Anthropic.
- **Oasis Security:** Backed by Sequoia, Cyberstarts, Accel. Launched Agentic Access Management. Commissioned CSA survey revealing 79% of IT pros feel ill-equipped to prevent NHI attacks and 92% lack confidence in legacy IAM for AI risk.
- **Strata Identity:** AI Identity Gateway using Maverics platform for OBO token exchange, runtime authorization, continuous traceability. Commissioned CSA "Securing Autonomous AI Agents" survey.
- **SGNL:** Acquired by CrowdStrike (January 2026) for continuous authorization engine. CTO Atul Tulshibagwale contributed to both OpenID whitepaper and Transaction Tokens specification.
- **Kagenti:** Open-source (Apache-licensed), Kubernetes-native platform demonstrating the full SPIFFE/SPIRE + Keycloak OAuth token exchange pattern described in the IETF draft.

### 4.3 Analyst Predictions

- **Gartner:** 40% of enterprise apps with task-specific agents by 2026 end. 70% of AI apps using multi-agent systems by 2028. Guardian Agents capturing 10–15% of agentic AI market by 2030. Over 40% of agentic AI projects canceled by 2027 due to insufficient governance.
- **Forrester:** 30% of enterprise app vendors launching MCP servers in 2026. 60% of Fortune 100 appointing AI governance heads. Predicts AI's "reckoning" where hype meets financial accountability.
- **IDC:** Agentic AI handling 40% of G2000 jobs by end of 2026; 70% of CEOs pursuing revenue growth without headcount expansion.

---

## 5. Target Users and Personas

| Persona | Role | Key Needs |
|---------|------|-----------|
| **CISO / Security Leader** | Accountable for agent security posture, compliance, and risk management | Unified visibility across all agent identities; compliance audit readiness; risk quantification; AIMS compliance reporting |
| **IAM Architect** | Designs identity infrastructure for human, machine, and agent identities | AIMS stack implementation; WIMSE/SPIFFE integration; policy engine configuration; federation setup; Transaction Token flows |
| **Platform Engineer** | Builds and operates agent deployment infrastructure (Kubernetes, cloud-native) | Automated SPIRE agent provisioning; runtime credential injection; mTLS mesh configuration; observability |
| **AI/ML Engineer** | Develops and deploys AI agents; defines agent capabilities and tool access | Frictionless identity registration; SDK integration; least-privilege scoping; MCP/A2A auth debugging |
| **Compliance Officer** | Ensures agent operations meet regulatory requirements | Full delegation chain audit trails; AIMS Layer 9 compliance reporting; EU AI Act/DPDPA/HIPAA evidence collection |
| **SOC Analyst** | Monitors and responds to agent security incidents | Real-time SSF/CAEP/RISC signal processing; anomaly detection; automated remediation; forensic chain reconstruction |

---

## 6. Functional Requirements

### 6.1 AIMS Layer 1–2: Agent Identity and Credentials

#### FR-1: WIMSE-Compliant Agent Registration

The platform SHALL assign every agent exactly one WIMSE identifier, which MAY be a SPIFFE ID in the form `spiffe://<trust-domain>/<path>`. Registration SHALL capture agent metadata including name, purpose, human sponsor (owner), capability manifest, operational boundaries, deployment environment, and expiration policy. Registration SHALL support API-driven provisioning from CI/CD pipelines and Dynamic Client Registration (RFC 7591) for self-registration in controlled environments. Each agent SHALL be linked to a human sponsor for accountability per the IETF draft's audit requirements.

#### FR-2: Short-Lived Cryptographic Credential Management

The platform SHALL issue and manage agent credentials using asymmetric cryptography as the default, per the IETF draft's requirement that credentials MUST be short-lived with explicit expiration. Supported credential types: SPIFFE SVIDs (X.509-SVID and JWT-SVID), WIMSE Workload Identity Tokens (WITs), OAuth 2.0 client credentials with dynamic registration, and certificate-based mTLS credentials. No agent SHALL possess a credential at rest; credentials SHALL be injected at runtime via workload identity federation. The platform SHALL support hardware-backed key storage (TPMs, secure enclaves) where available. The platform SHALL implement credential exchange mechanisms (OAuth 2.0 Token Exchange, Transaction Tokens, Workload Identity Federation) for agents needing secondary credentials for legacy environments.

### 6.2 AIMS Layer 3–4: Attestation and Provisioning

#### FR-3: Workload Attestation

The platform SHALL integrate with SPIRE for hardware and software attestation, verifying agent binary hashes, node identity, and deployment metadata before issuing credentials. Multi-attestation SHALL be supported for high-risk scenarios combining hardware (TEE evidence), software integrity, and platform/orchestration-layer attestation. The platform SHALL support the full SPIFFE attestation flow: attesting component gathers workload and execution context signals, presents them for verification, and upon success, binds the workload to a SPIFFE identifier and issues SVIDs.

#### FR-4: Automated Credential Provisioning and Rotation

The platform SHALL provide both initial provisioning (credential issuance upon agent deployment based on verified attestation) and continuous rotation/renewal (automatic refresh before expiration). Short-lived credentials SHALL eliminate the need for explicit revocation mechanisms. The platform SHALL provision ephemeral cryptographic key material bound to each credential, per the IETF draft's recommendation.

### 6.3 AIMS Layer 5: Authentication

#### FR-5: Multi-Layer Agent Authentication

**Transport Layer:** The platform SHALL support mTLS with X.509-based credentials for environments requiring channel binding and peer authentication.

**Application Layer:** The platform SHALL support WIMSE Proof Tokens (WPTs) — signed JWTs binding agent authentication to specific message contexts (HTTP requests) providing proof-of-possession rather than bearer semantics. WPTs SHALL carry audience (`aud`), expiration (`exp`), unique token identifier (`jti`), and WIT hash (`wth`) claims. The platform SHALL also support HTTP Message Signatures per the WIMSE specification for end-to-end authentication integrity through intermediaries.

The platform SHALL act as an **Agent Identity Gateway**, federating agents through standard OAuth/OIDC while serving as a translation layer for legacy systems expecting API keys or basic auth.

### 6.4 AIMS Layer 6: Authorization

#### FR-6: Three-Scenario OAuth 2.0 Authorization

Per the IETF draft, the platform SHALL support three authorization scenarios:

1. **User-Delegated Authorization:** Authorization Code Grant where user authenticates and explicitly approves requested access; resulting token reflects delegation to agent.
2. **Agent-Autonomous Authorization:** Client Credentials Grant or JWT Authorization Grant where agent authenticates using WIMSE/SPIFFE credentials (MUST NOT use static client secrets).
3. **Agent-as-Protected-Resource:** Agents themselves acting as OAuth-protected resources invoked by systems or other agents.

#### FR-7: Transaction Tokens for Multi-Hop Risk Reduction

The platform SHALL implement Transaction Tokens (draft-ietf-oauth-transaction-tokens) to replace access tokens within agent tool chains and multi-agent invocations. When an agent invokes a Tool, LLM, or another Agent composed of multiple microservices, the received access token SHALL be exchanged for a Transaction Token. Transaction Tokens SHALL be enriched with caller context (IP address, etc.), transaction context (amounts, parameters), identity information, and a unique transaction identifier. Transaction Tokens SHALL be downscoped, bound to specific transactions, non-reusable as access tokens, and short-lived. **Tools SHALL NOT forward access tokens to downstream services** (identified as an anti-pattern by the IETF draft).

#### FR-8: Cross-Domain Authorization Chaining

When agents require access to resources protected by different OAuth 2.0 authorization servers, the platform SHALL implement OAuth Identity and Authorization Chaining Across Domains (draft-ietf-oauth-identity-chaining-08). Agents SHALL use access tokens or transaction tokens to obtain JWT authorization grants, which are then exchanged for access tokens from the target authorization server. For enterprise deployments with trusted identity providers, the Identity Assertion JWT Authorization Grant SHALL be supported as an optimized flow eliminating user re-authentication.

#### FR-9: CIBA Human-in-the-Loop Authorization

The platform SHALL implement OpenID Client Initiated Backchannel Authentication (CIBA) for scenarios where authorization servers determine that requested access requires explicit user confirmation. This SHALL trigger out-of-band interactions (e.g., push notifications) allowing users to approve or deny agent operations without exposing credentials to the agent. The platform SHALL ensure that interactive agent confirmations (e.g., MCP tool invocation approval) are bound to verifiable OAuth authorization grants via CIBA — **local UI confirmation alone MUST NOT constitute sufficient authorization**. Configurable risk-based policies SHALL determine when CIBA escalation is required based on action sensitivity, data classification, transaction value, and agent risk score.

#### FR-10: Fine-Grained Policy Engine

The platform SHALL enforce authorization decisions at runtime using ABAC (Attribute-Based Access Control), ReBAC (Relationship-Based Access Control), task-scoped permissions (access only for specific operations within time windows), purpose-bound authorization (access scoped to declared task intent), and tiered autonomy levels (observation-only through fully autonomous). The policy engine SHALL support OPA/Rego, Cedar, and custom policy languages, and integrate with the OpenID AuthZEN interoperable authorization API.

### 6.5 AIMS Layer 7: Observability and Remediation

#### FR-11: SSF-Based Continuous Monitoring and Remediation

The platform SHALL implement OpenID Shared Signals Framework (SSF) with both Continuous Access Evaluation Profile (CAEP) and Risk Incident Sharing and Coordination (RISC). All system participants (agents, tools, LLMs, resources) SHALL be able to subscribe to change notifications. Upon receipt of relevant signals (session revoked, risk level change, subject disabled, token replay suspected), recipients SHALL remediate by attenuating access: terminating sessions, discarding cached tokens, re-acquiring tokens, reducing privileges, or re-running policy evaluation. **Cached authorization decisions MUST NOT continue to be used after revocation notifications.**

#### FR-12: IETF-Mandated Audit Trail

Per the IETF draft's explicit requirements, audit logs SHALL be tamper-evident and SHALL record at minimum:

- Authenticated agent identifier
- Delegated subject (user/system) when present
- Resource/tool being accessed
- Action requested and authorization decision
- Timestamp and transaction/request correlation identifier
- Attestation or risk state influencing the decision
- Remediation or revocation events with their cause

The platform SHALL enable reconstruction of complete execution chains across service boundaries, including delegated authority, intermediate calls, and resulting actions.

#### FR-13: Behavioral Anomaly Detection and Guardian Agent Integration

The platform SHALL apply ML-based behavioral analytics to detect agents deviating from established patterns. The platform SHALL provide APIs for Guardian Agents (Gartner-recommended supervisory AI systems) to query authorization engines in real-time, receive behavioral anomaly feeds, and invoke emergency revocation procedures.

### 6.6 Agent Discovery and Registry

#### FR-14: Centralized Agent Registry

The platform SHALL maintain a real-time registry of all deployed agents, addressing the finding that only 21% of organizations maintain such a registry. The registry SHALL support OAuth 2.0 Discovery mechanisms: Authorization Server Metadata (RFC 8414), Protected Resource Metadata (RFC 9728) for tools to advertise their protection requirements, and Client ID Metadata Documents for agent capability advertisement.

#### FR-15: Shadow Agent Discovery

The platform SHALL provide automated discovery of unregistered AI agents through network traffic analysis, API gateway log inspection, cloud provider scanning (AWS, Azure, GCP), and MCP server enumeration. Discovered agents SHALL be quarantined until formally registered.

### 6.7 Compliance and Governance (AIMS Layer 8–9)

#### FR-16: Regulatory Compliance Automation

Pre-built compliance mapping for SOX (segregation of duties for agent-initiated financial transactions), HIPAA (PHI disclosure tracking by healthcare agents), GDPR/DPDPA (consent management, data residency), EU AI Act (high-risk AI classification, reaching full enforcement August 2026), and NIST AI RMF alignment. Compliance reports auto-generated with evidence chains linking agent actions to AIMS policy controls.

#### FR-17: Privacy Controls

Per the IETF draft's privacy considerations: authorization tokens SHALL minimize disclosure of PII; agents SHALL request only minimum scopes and authorization details; resource servers SHALL avoid logging full tokens (log identifiers or hashes instead); cross-domain authorization exchanges SHALL disclose only information required for the target decision; opaque tokens with introspection SHALL be preferred when claim minimization is required.

---

## 7. Non-Functional Requirements

| Category | Requirement | Target |
|----------|-------------|--------|
| **Performance** | Authentication decision latency (WPT validation + policy eval) | < 50ms at P99 for 10,000 concurrent agent sessions |
| | Transaction Token issuance latency | < 15ms at P99 per token exchange |
| | Token issuance throughput | > 50,000 tokens/second per cluster |
| **Scalability** | Agent identity capacity | 1M+ registered agent identities per tenant |
| | Multi-region deployment | Active-active across 3+ regions; < 5s replication lag |
| **Availability** | Platform uptime SLA | 99.99% (< 52 min downtime/year) |
| | SSF revocation signal propagation | < 30 seconds to all endpoints globally |
| **Security** | Zero credential at rest | No agent possesses stored secrets; runtime injection only |
| | Encryption | TLS 1.3 in transit; AES-256 at rest; post-quantum readiness roadmap |
| **Compliance** | Certifications | SOC 2 Type II, ISO 27001, FedRAMP Moderate (Phase 4) |
| **Extensibility** | Policy-as-Code | OPA/Rego, Cedar, AuthZEN API, and custom policy languages |

---

## 8. Architecture Overview

### 8.1 AIMS-Aligned Architecture Principles

1. **Agents Are Workloads:** Per the IETF draft's foundational assertion, agents receive workload identities (WIMSE/SPIFFE), not human-user identities or generic service accounts.
2. **Zero Trust by Default:** Every agent interaction requires authentication and authorization. No implicit trust based on network location, prior session, or parent agent.
3. **Protocol-Native:** Built on WIMSE, SPIFFE, OAuth 2.0, Transaction Tokens, SSF, CIBA, MCP, and A2A rather than proprietary frameworks.
4. **Transaction-Scoped Authorization:** Access tokens are exchanged for Transaction Tokens at trust domain boundaries, binding authorization to specific operations.
5. **Human Accountability Chain:** Every autonomous action is traceable to a human sponsor through a verifiable delegation chain with IETF-mandated audit fields.

### 8.2 System Components

#### Agent Identity Gateway (AIMS Layer 5–6 Enforcement)

Central policy enforcement point positioned in front of protected resources and MCP servers. Handles multi-protocol agent authentication (mTLS, WPTs, HTTP Message Signatures), performs token exchange (SPIFFE SVIDs to OAuth tokens for legacy systems), enforces runtime authorization with Transaction Token issuance for multi-hop chains, implements CIBA flows for human-in-the-loop escalation, and supports OAuth 2.0 Discovery (Protected Resource Metadata, Authorization Server Metadata).

#### Identity Control Plane (AIMS Layers 1–4)

Agent Registry (WIMSE identifiers, metadata, human sponsor linkage), Credential Vault (SPIRE integration, Vault/KMS for dynamic credential issuance), Attestation Engine (workload attestation, multi-attestation for high-risk), and Provisioning Manager (automated lifecycle with short-lived credentials and ephemeral key material).

#### Authorization Engine (AIMS Layer 6)

Policy Engine (OPA/Rego, Cedar, AuthZEN), Delegation Manager (OBO chains with depth limits and scope restrictions), Transaction Token Issuer (enrichment with caller/transaction context), Cross-Domain Chainer (OAuth Identity Chaining implementation), and CIBA Orchestrator (risk-based human-in-the-loop escalation).

#### Observability Plane (AIMS Layer 7)

SSF Hub (CAEP + RISC signal processing and distribution), Behavioral Analytics Engine (ML-based anomaly detection), SIEM Integration (Splunk, Sentinel, Chronicle via standard formats), Guardian Agent API, and Forensic Investigation Tools (complete execution chain reconstruction).

#### Integration Layer

Pre-built connectors for IdP Federation (Okta, Entra, Ping, Keycloak), agent frameworks (LangChain, LangGraph, Google ADK, Semantic Kernel, CrewAI), cloud platforms (AWS IAM, Azure RBAC, GCP IAM), orchestration (Kubernetes/SPIRE, Nomad, ECS), and ITSM (ServiceNow, Jira).

---

## 9. Risk Framework and Threat Model

| Threat | Description | AIMS-Aligned Mitigation |
|--------|-------------|------------------------|
| **Credential Hijacking** | Attacker compromises agent credentials for unauthorized access | AIMS L2–4: Ephemeral SPIFFE SVIDs; workload attestation; no secrets at rest; automatic rotation |
| **Token Replay/Theft** | Stolen access tokens replayed across microservices or agents | AIMS L6: Transaction Tokens bound to specific txns; WPTs with proof-of-possession; short lifetimes |
| **Privilege Escalation** | Agent accumulates permissions beyond scope through delegation chains | AIMS L6: Delegation depth limits; scope attenuation per hop; JIT access; Transaction Token downscoping |
| **Identity Spoofing** | Malicious actor impersonates a legitimate agent | AIMS L3/L5: Cryptographic attestation via SPIFFE; mTLS; WPTs binding identity to messages |
| **Shadow Agent Proliferation** | Unregistered agents outside governance perimeter | FR-15: Automated discovery; quarantine-before-register; network analysis |
| **Unauthorized Autonomous Action** | Agent performs high-risk actions without human approval | AIMS L6: CIBA human-in-the-loop; risk-based escalation policies; local UI confirmation insufficient |
| **Cross-Domain Exfiltration** | Agent transfers sensitive data across organizational boundaries | AIMS L6: Identity Chaining with audience-restricted tokens; ReBAC; privacy-minimized token claims |
| **Lateral Movement via Tools** | Compromised tool forwards stolen access tokens to downstream services | AIMS L6: Anti-pattern enforcement; Transaction Tokens replace forwarded access tokens; tool-to-service OAuth exchange |

---

## 10. Development Roadmap

### Phase 1: AIMS Foundation (Weeks 1–12)

**Layers 1–5: Identity, Credentials, Attestation, Provisioning, Authentication**

- WIMSE-compliant Agent Registry with SPIFFE ID assignment, hierarchical naming, and human sponsor linkage
- SPIRE integration for workload identity attestation in Kubernetes (L3–4)
- Short-lived credential provisioning with automatic rotation; no credentials at rest (L2)
- mTLS authentication and WIMSE Proof Token (WPT) implementation (L5)
- OAuth 2.0 Client Credentials and Dynamic Client Registration (L6 foundation)
- Basic OPA/Rego policy engine with ABAC (L6 foundation)
- Tamper-evident audit logging with IETF-mandated fields (L7 foundation)
- REST API, CLI, and SDK for agent provisioning/deprovisioning
- Keycloak integration as reference IdP/Authorization Server

### Phase 2: Authorization and Delegation (Weeks 13–24)

**Layer 6: Full authorization stack with Transaction Tokens and CIBA**

- Transaction Token implementation for multi-hop risk reduction within tool chains (draft-ietf-oauth-transaction-tokens)
- On-Behalf-Of token exchange (RFC 8693) with delegation chain governance
- OAuth Identity and Authorization Chaining Across Domains (draft-ietf-oauth-identity-chaining) for cross-domain agent access
- CIBA human-in-the-loop authorization with risk-based escalation policies
- Agent Identity Gateway MVP with token introspection, translation, and Transaction Token issuance
- MCP Server security integration (gateway-mediated tool authorization with Protected Resource Metadata)
- ReBAC engine for data-classification-aware authorization
- JIT access with Vault/KMS integration for dynamic credential issuance
- OAuth 2.0 Discovery implementation (Authorization Server Metadata, Protected Resource Metadata, Client ID Metadata)

### Phase 3: Observability and Compliance (Weeks 25–36)

**Layers 7–9: Monitoring, Remediation, Policy, Compliance**

- OpenID SSF implementation with CAEP and RISC signal processing and distribution
- Real-time remediation engine: automatic access attenuation on revocation/risk signals
- ML-based behavioral anomaly detection with baseline learning and drift alerting
- Shadow agent discovery engine (network, API gateway, cloud scanning)
- SIEM integration connectors (Splunk, Sentinel, Chronicle)
- AIMS Layer 9 compliance report auto-generation (SOX, HIPAA, GDPR, DPDPA, EU AI Act)
- Guardian Agent API for external supervisory AI integration
- Agent access review and recertification workflows
- Privacy controls: claim minimization, opaque token preference, PII disclosure limits

### Phase 4: Enterprise and Multi-Agent Scale (Weeks 37–48)

**Cross-domain federation, A2A support, and enterprise hardening**

- A2A protocol support (Agent Card validation, cross-agent task-scoped tokens, signed security cards)
- Cross-organizational federation with multi-SPIRE domain trust and OAuth Identity Chaining
- HTTP Message Signatures (WIMSE) for end-to-end authentication through intermediaries
- Multi-tenant SaaS deployment model with data isolation
- Agent marketplace governance (third-party agent access controls)
- SOC 2 Type II and ISO 27001 certification completion
- Advanced analytics: FAIR risk quantification per agent
- Post-quantum cryptography readiness assessment and migration plan
- FedRAMP Moderate authorization initiation

---

## 11. Success Metrics

| Metric | Target (12 months) | Measurement |
|--------|-------------------|-------------|
| **Agent Identity Coverage** | 95% of deployed agents with WIMSE/SPIFFE identities | Registry vs. discovery scan results |
| **Static Credential Elimination** | 90% reduction in static API keys for agents | Secret scanner baseline vs. periodic scan |
| **Transaction Token Adoption** | > 80% of multi-hop agent flows using Transaction Tokens | Gateway telemetry; token exchange volume |
| **CIBA Escalation Coverage** | 100% of high-risk agent actions gated by CIBA | Policy audit; CIBA flow completion rates |
| **Mean Time to Revoke (MTTR)** | < 30 seconds for emergency access revocation via SSF | Chaos testing and incident response drills |
| **Compliance Audit Pass Rate** | 100% for agent-focused compliance audits | Internal and external audit results |
| **Shadow Agent Detection** | > 90% of unregistered agents detected within 24h | Discovery engine vs. red team exercises |
| **Audit Chain Completeness** | 100% of agent actions traceable to human sponsor | Forensic reconstruction tests per IETF audit requirements |
| **Developer Adoption** | > 80% of AI/ML teams using platform SDKs | SDK analytics; developer satisfaction surveys |

---

## 12. Open Questions and Future Considerations

### 12.1 WIMSE Per-Instance Identity

Solo.io's Christian Posta identifies that current SPIFFE deployments assign identical identities to all replicas of a workload, but AI agents are non-deterministic — no two replicas behave the same from a compliance and auditing standpoint. SPIFFE needs to evolve toward per-instance identities. The platform must track this evolution and implement per-instance identity assignment when available.

### 12.2 CIBA Mid-Execution Gaps

The IETF draft notes that CIBA only accounts for client initiation, which doesn't map well to cases requiring user confirmation mid-execution of multi-step agent tasks. Additional specification work is needed. The platform should implement configurable checkpoint-based CIBA triggers within agent execution pipelines.

### 12.3 Agent Economic Identity

Gartner predicts 90% of B2B buying will be AI-agent intermediated by 2028, with 20% of monetary transactions programmable by 2030. The IETF draft references the Agentic Commerce Protocol and Agent Payments Protocol (AP2). The platform must eventually support agent-driven e-commerce identity, verifiable intent for purchases, and FAPI 2.0 compliance for high-security financial interactions.

### 12.4 Multi-Agent Governance and Emergent Behavior

As multi-agent systems scale, governance must address emergent behaviors from agent collaboration, collective harm without clear individual accountability, cascading failures across delegation chains, and the EU AI Act's current lack of multi-agent accountability mechanisms. Guardian Agent APIs (FR-13) provide the initial framework.

### 12.5 Standards Fragmentation Risk

With over a dozen competing IETF drafts, three major standards bodies (IETF, OpenID, NIST), and vendors building platform-specific solutions, the window for interoperable standards is narrowing as deployments accelerate. The platform must maintain architectural flexibility to adapt as the IETF draft progresses through the RFC process and NIST produces final guidelines.

---

## 13. References and Sources

### IETF Standards and Drafts

- Kasselman, Lombardo, Rosomakho, Campbell, "AI Agent Authentication and Authorization," draft-klrc-aiagent-auth-00, March 2, 2026.
- Salowey, Rosomakho, Tschofenig, "WIMSE Architecture," draft-ietf-wimse-arch-07, March 2026.
- Rosomakho, Salowey, "Workload Identifier," draft-ietf-wimse-identifier-01, December 2025.
- Campbell, Schwenkschuster, "WIMSE Workload Proof Token," draft-ietf-wimse-wpt-00, November 2025.
- Tulshibagwale, Fletcher, Kasselman, "Transaction Tokens," draft-ietf-oauth-transaction-tokens-07, January 2026.
- Schwenkschuster et al., "OAuth Identity and Authorization Chaining Across Domains," draft-ietf-oauth-identity-chaining-08, February 2026.
- Ni et al., "WIMSE Applicability for AI Agents," draft-ni-wimse-ai-agent-identity-01.

### Standards Bodies and Industry Organizations

- OpenID Foundation, "Identity Management for Agentic AI," arXiv:2510.25819, October 2025.
- NIST CAISI, "AI Agent Standards Initiative," February 2026.
- NIST NCCoE, "Accelerating the Adoption of Software and AI Agent Identity and Authorization," Concept Paper, February 2026.
- Cloud Security Alliance, "Agentic AI Identity and Access Management: A New Approach," 2025.
- CSA / Strata Identity, "Securing Autonomous AI Agents" Survey Report, February 2026.
- CSA / Oasis Security, "The State of Non-Human Identity and AI Security," January 2026.
- Agentic AI Foundation (AAIF), Linux Foundation, December 2025.
- Google, "Agent2Agent Protocol (A2A)," v0.3, Linux Foundation, 2025.

### Vendor and Technical Sources

- Auth0, "Introducing Auth0 for AI Agents" (CIBA implementation), 2026.
- Ping Identity, "Identity for AI" launch, November 2025.
- HashiCorp, "SPIFFE: Securing the Identity of Agentic AI," Vault Enterprise 1.21.
- Okta, "The Role of AI in IAM: Securing the Agentic Frontier," February 2026.
- CrowdStrike, "Acquisition of SGNL for Identity Security in AI Era," January 2026.
- CyberArk, "Secure AI Agents Solution with Privilege Controls," 2025.
- Aembit, "IAM for Agentic AI" and SPIFFE Credential Provider launches.
- Astrix Security, Gartner "Emerging Tech: Top-Funded Startups in AI TRiSM," January 2026.
- Strata Identity, "A New Identity Playbook for AI Agents in 2026."
- Kagenti, open-source SPIFFE/SPIRE + Keycloak OAuth token exchange for agentic AI.

### Industry Analysis

- Gartner, "40% of Enterprise Apps Will Feature Task-Specific AI Agents by 2026," August 2025.
- Gartner, "Guardian Agents Will Capture 10–15% of Agentic AI Market by 2030," June 2025.
- Forrester, "Predictions 2026: AI Agents Impact Enterprise Software," November 2025.
- ISACA, "The Looming Authorization Crisis: Why Traditional IAM Fails Agentic AI," 2025.
- IDSA, "Identity and Access Management in the AI Era: 2025 Guide," April 2025.
- The Hacker News, "AI Agents: The Next Wave Identity Dark Matter," March 2026.
