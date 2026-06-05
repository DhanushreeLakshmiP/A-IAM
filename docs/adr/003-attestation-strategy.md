# ADR-003: Workload Attestation Strategy

## Status
Accepted

## Context
AIMS Layer 3 (Attestation) requires identity-proofing for agents before credentials are issued. The IETF draft specifies SPIFFE workload attestation with support for hardware TEE evidence and platform attestation. We need to define our multi-attestation strategy.

## Decision
AgentIAM implements a tiered attestation model based on agent risk classification:

| Risk Tier | Required Attestation Signals | Credential Strength |
|-----------|------------------------------|-------------------|
| **LOW** | Kubernetes workload attestor (pod identity) | Standard SVID TTL |
| **MEDIUM** | K8s attestor + container image hash verification | Standard SVID TTL |
| **HIGH** | K8s attestor + image hash + node attestation | Reduced SVID TTL (30 min) |
| **CRITICAL** | K8s + image hash + TEE evidence (when available) | Minimal SVID TTL (15 min) + CIBA escalation |

**Attestation flow:**
1. SPIRE agent gathers workload context (K8s pod metadata, image digest, node identity)
2. Platform's attestation engine evaluates signals against agent's risk tier requirements
3. On success: SPIRE issues SVID bound to agent's SPIFFE ID
4. On failure: Agent placed in QUARANTINED status; audit event emitted

**Primary attestor:** SPIRE K8s PSAT (Projected Service Account Token) for node attestation, K8s workload attestor for pod-level identity.

## Consequences
- Higher-risk agents face stricter attestation requirements and shorter credential lifetimes
- TEE attestation support is initially optional (available when hardware supports it)
- Attestation failures are visible in audit trail for compliance and incident response
- Binary hash attestation prevents execution of tampered agent containers
