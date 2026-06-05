# ADR-002: Credential Types and Lifecycle

## Status
Accepted

## Context
The IETF draft explicitly declares static API keys an anti-pattern and requires credentials to be short-lived with asymmetric cryptography as default. We need to define which credential types AgentIAM supports and their lifecycle policies.

## Decision
AgentIAM supports four credential types, all short-lived with no credentials stored at rest:

| Credential Type | Use Case | Default TTL | Max TTL | Issuance Method |
|----------------|----------|-------------|---------|-----------------|
| **X.509-SVID** | Transport-layer mTLS authentication | 1 hour | 4 hours | SPIRE runtime injection |
| **JWT-SVID** | Application-layer bearer authentication | 15 min | 1 hour | SPIRE runtime injection |
| **WIT** | WIMSE Workload Identity Token | 15 min | 1 hour | Platform-issued |
| **OAuth Client Credential** | IdP integration (Keycloak) | 15 min | 1 hour | Token exchange from SVID |

**Anti-pattern enforcement:** Registration attempts specifying static API keys are rejected with HTTP 400 and guidance.

**Credential lifecycle:**
1. Agent workload starts → SPIRE agent sidecar provides SVID at runtime
2. SVIDs auto-rotate before expiry (SPIRE handles rotation)
3. On agent deprovisioning → all active credentials immediately revoked
4. No credential material is persisted; only fingerprints (SHA-256) are stored for audit

## Consequences
- Zero credentials at rest eliminates entire classes of credential theft attacks
- SPIRE dependency is critical-path for agent authentication
- Legacy systems requiring static credentials use the Agent Identity Gateway for translation
- Credential rotation monitoring required (Sprint 4) to detect and alert on failures
