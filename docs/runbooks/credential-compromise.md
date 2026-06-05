# Runbook: Credential Compromise Incident Response

*Sprint 24 Task 24.4 — Operator Runbooks*

**Severity:** P0 (Critical)
**Owner:** Security Operations Center (SOC)
**Review Cycle:** Quarterly | **Last Reviewed:** March 2026

---

## 1. Overview

This runbook covers the response to a compromised AI agent credential
(X.509-SVID, JWT-SVID, WIT, or OAuth access token). Because AgentIAM uses
short-lived credentials (≤ 1 hour TTL), the blast radius is naturally contained,
but immediate action is required to prevent lateral movement.

**Detection signals (any of the following triggers this runbook):**
- SSF CAEP/RISC revocation signal received from Keycloak or SPIRE
- Behavioral anomaly detector flags impossible-location or privilege escalation
- Guardian Agent API raises emergency revocation request
- SOC analyst identifies suspicious agent activity in SIEM dashboard
- Threat intelligence feed reports AgentIAM credential exposure

---

## 2. Immediate Actions (< 5 minutes)

### 2.1 Identify the Compromised Credential

```bash
# Find agent by credential identifier (JWT 'jti' claim or X.509 serial)
curl -X GET "https://agentiam.example.com/v1/credentials/lookup?jti=<JTI>" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Or look up by agent SPIFFE ID if known
curl -X GET "https://agentiam.example.com/v1/agents?spiffeId=spiffe://agentiam.example.com/..." \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

### 2.2 Emergency Revocation (< 30 seconds to propagate)

```bash
# Revoke all credentials for the affected agent immediately
curl -X POST "https://agentiam.example.com/v1/agents/{agentId}/revoke" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "reason": "CREDENTIAL_COMPROMISE",
    "revokeAllTokens": true,
    "notifyViaSSF": true,
    "incidentId": "INC-2026-XXXX"
  }'

# This triggers:
# 1. SPIRE entry deactivation (new SVIDs blocked immediately)
# 2. SSF CAEP session_revoked signal to all subscribers (< 30s propagation)
# 3. OAuth token introspection returns revoked status immediately
# 4. Redis token cache entry invalidated
# 5. Audit event logged with operator ID and timestamp
```

### 2.3 Block at Gateway Level

```bash
# Add the agent to the gateway deny-list immediately (belt-and-suspenders)
curl -X POST "https://agentiam.example.com/v1/gateway/deny-list" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"agentId": "{agentId}", "reason": "CREDENTIAL_COMPROMISE", "incidentId": "INC-2026-XXXX"}'
```

---

## 3. Investigation (< 30 minutes)

### 3.1 Pull Audit Trail

```bash
# Get complete audit trail for the agent (last 24 hours)
curl -X GET "https://agentiam.example.com/v1/audit/trail?agentId={agentId}&since=24h" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq '.events[] | {timestamp, action, resource, authzDecision, transactionId}'
```

### 3.2 Reconstruct the Execution Chain

```bash
# Use forensic chain reconstruction to trace all downstream calls
curl -X POST "https://agentiam.example.com/v1/forensic/reconstruct" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "agentId": "{agentId}",
    "startTime": "2026-03-06T00:00:00Z",
    "endTime": "2026-03-06T23:59:59Z",
    "includeTransactionTokens": true
  }'
```

### 3.3 Check Lateral Movement

```bash
# Check if the credential was used to issue Transaction Tokens for other services
curl -X GET "https://agentiam.example.com/v1/txn-tokens?issuedFor={agentId}&since=24h" \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Check for unusual cross-domain access (Identity Chaining)
curl -X GET "https://agentiam.example.com/v1/cross-domain-chaining/audit?agentId={agentId}" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

### 3.4 Identify Blast Radius

From the forensic chain, identify:
- Resources accessed with the compromised credential
- Downstream services that received Transaction Tokens from this agent
- Data classifications accessed (PHI, PII, financial)
- Whether cross-domain access occurred

---

## 4. Containment (< 60 minutes)

### 4.1 Notify Downstream Services

```bash
# Send SSF RISC signal to all services that interacted with the agent
curl -X POST "https://agentiam.example.com/v1/ssf/signals" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "type": "RISC",
    "event": "credential_compromise",
    "subject": {"type": "agent", "id": "{agentId}"},
    "scope": "ALL_SUBSCRIBERS",
    "incidentId": "INC-2026-XXXX"
  }'
```

### 4.2 Review Human Sponsor Accountability

```bash
# Identify and notify the human sponsor
curl -X GET "https://agentiam.example.com/v1/agents/{agentId}" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq '.humanSponsor'
```

Notify the human sponsor and their manager per the IR communication plan.

### 4.3 Rotate Trust Anchors (If Root CA Compromised)

If the root CA or SPIRE signing key is suspected compromised:

```bash
# Initiate emergency SPIRE CA rotation
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server bundle refresh

# Force re-attestation of all agents
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server agent delete --all && \
  spire-server agent list  # Verify all re-attest before re-issuing
```

---

## 5. Recovery

### 5.1 Re-register Agent (If Legitimate)

Once the root cause is identified and remediated:

```bash
# Re-register the agent with fresh SPIFFE ID (new instance identifier)
curl -X POST "https://agentiam.example.com/v1/agents" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "name": "{agentName}-recovered",
    "purpose": "...",
    "humanSponsorId": "...",
    "incidentRemediated": "INC-2026-XXXX"
  }'
```

### 5.2 Update Risk Score

```bash
# Update the agent's risk score in the FAIR risk model
curl -X PATCH "https://agentiam.example.com/v1/fair-risk/agents/{agentId}/risk-score" \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"eventType": "CREDENTIAL_COMPROMISE", "incidentId": "INC-2026-XXXX"}'
```

---

## 6. Post-Incident

- Complete incident report within 24 hours
- Update threat model if new attack vector identified
- Review and tighten the agent's capability manifest
- Consider adding CIBA requirement for this agent's future high-risk actions
- Submit to compliance team if PHI, PII, or financial data was accessed

**SLA:** SSF revocation propagation must complete within 30 seconds (NFR-AVAIL-02).
Run `GET /v1/ssf/propagation-status/{incidentId}` to verify.
