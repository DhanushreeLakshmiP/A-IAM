# Runbook: SPIRE Server Outage

*Sprint 24 Task 24.4 — Operator Runbooks*

**Severity:** P1 (High) — P0 if agents cannot obtain credentials
**Owner:** Platform Engineering / SRE
**Review Cycle:** Quarterly | **Last Reviewed:** March 2026

---

## 1. Overview

SPIRE (SPIFFE Runtime Environment) is the workload identity attestation and
SVID issuance system. An outage means:
- **New agent deployments** cannot obtain SVIDs (blocked)
- **Existing agents** continue with already-issued SVIDs until their TTL expires (≤ 1 hour)
- **After TTL expiry**, existing agents cannot rotate credentials and lose access

**Note:** Because SVIDs are short-lived (default 1-hour TTL), a SPIRE outage
lasting more than 1 hour causes a full platform authentication failure.

---

## 2. Detection

```bash
# Check SPIRE Server pod status
kubectl get pods -n agentiam -l app=spire-server

# Check SPIRE Agent DaemonSet health
kubectl get daemonset -n agentiam spire-agent

# Test SPIRE health endpoint
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server healthcheck

# Check SVID issuance rate (should be > 0)
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server agent list | wc -l
```

**Alert conditions:**
- SPIRE Server pod not `Running` → Page on-call
- SVID issuance rate drops to 0 for > 2 minutes → Investigate
- SPIRE Agent DaemonSet pods not running on any node → P0

---

## 3. Immediate Actions (First 15 Minutes)

### 3.1 Assess Time-to-Impact

```bash
# Find the SVID with the soonest expiry (determines time before agents lose access)
curl https://agentiam.example.com/v1/credentials?sortBy=expiresAt&order=asc&limit=10 \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq '.[0] | {agentId, expiresAt}'
```

If the soonest expiry is < 15 minutes away, immediately escalate to P0.

### 3.2 Restart SPIRE Server

```bash
kubectl rollout restart deployment/agentiam-spire-server -n agentiam
kubectl rollout status deployment/agentiam-spire-server -n agentiam --timeout=120s

# Verify SPIRE Server recovered
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server healthcheck
# Expected: Server is healthy.
```

### 3.3 Restart SPIRE Agents (If Needed)

```bash
# Restart all SPIRE agent pods
kubectl rollout restart daemonset/spire-agent -n agentiam
kubectl rollout status daemonset/spire-agent -n agentiam --timeout=120s
```

---

## 4. SPIRE Server Database Recovery

SPIRE Server stores its state in an embedded SQLite or external PostgreSQL database.
If the database is corrupted:

```bash
# Check SPIRE Server logs for database errors
kubectl logs -n agentiam deploy/agentiam-spire-server --tail=100

# If using external PostgreSQL, check connectivity
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  psql "$SPIRE_DB_URL" -c "SELECT COUNT(*) FROM registered_entries;"

# If database needs restore, use the latest backup
aws s3 cp s3://agentiam-backups/spire/latest.sql.gz /tmp/
gunzip /tmp/latest.sql.gz
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  psql "$SPIRE_DB_URL" < /tmp/latest.sql
```

---

## 5. Node Attestation Failures

If SPIRE Agents cannot attest to the SPIRE Server (node attestation failing):

```bash
# Check SPIRE Agent logs for attestation errors
kubectl logs -n agentiam daemonset/spire-agent --tail=50 | grep -i "attestation"

# Verify Kubernetes SA token projection is working
kubectl get configmap -n agentiam spire-agent -o yaml | grep -A5 "k8s_sat"

# Verify SPIRE Server trust bundle is current
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server bundle show -format spiffe
```

---

## 6. Workload Attestation Failures (Pods Cannot Get SVIDs)

If agent pods are running but cannot fetch SVIDs from the SPIRE Agent sidecar:

```bash
# Test SVID fetch from inside an agent pod
kubectl exec -n <agent-namespace> <agent-pod> -- \
  curl -s --unix-socket /run/spire/sockets/agent.sock \
  http://localhost/workload-api/v1/bundles

# Check sidecar injector is running
kubectl get pods -n agentiam -l app=agentiam-sidecar-injector

# Check SPIRE socket is mounted in agent pods
kubectl describe pod -n <agent-namespace> <agent-pod> | grep spire
```

---

## 7. Emergency: Extend SVID TTL (Temporary Mitigation)

If SPIRE recovery will take > 30 minutes and SVIDs are near expiry:

```bash
# Temporarily extend SVID TTL to 4 hours (buys time for recovery)
# NOTE: This increases the blast radius of a credential compromise.
# Requires security architect approval.
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server entry update \
  --ttl 14400 \
  --all-entries

# Document the change in the incident record and revert after recovery.
```

---

## 8. Recovery Verification

```bash
# Verify SPIRE Server is issuing SVIDs again
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server agent list

# Verify workload API is serving SVIDs to agent pods
kubectl exec -n <agent-namespace> <agent-pod> -c spire-agent -- \
  /opt/spire/bin/spire-agent api fetch x509

# Verify credential rotation is working (credentials should refresh before TTL)
curl https://agentiam.example.com/v1/credentials?status=rotating \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Confirm AgentIAM server can exchange SVIDs for OAuth tokens
curl -X POST https://agentiam.example.com/v1/credentials/exchange \
  --cert /run/spire/certs/svid.pem \
  --key /run/spire/certs/key.pem \
  -d '{"agentId": "test-agent", "audience": "https://api.example.com"}'
```

---

## 9. Prevention

- SPIRE Server should have at least 2 replicas in production (HA mode)
- Use external PostgreSQL for SPIRE state (not embedded SQLite)
- Monitor SVID issuance rate continuously (Prometheus alert: `spire_svid_issued_total`)
- Schedule monthly chaos tests: restart SPIRE Server, verify 0 agent impact during 1-hour TTL window
- Back up SPIRE database every 15 minutes to S3

---

## 10. Escalation Path

| Time | Action |
|------|--------|
| T+0 | Alert fires; on-call SRE investigates |
| T+5m | If not resolved, page Platform Engineering lead |
| T+15m | If SVID expiry < 15 minutes, escalate to P0 |
| T+30m | Evaluate emergency TTL extension (requires security approval) |
| T+60m | Declare platform incident; notify all tenant administrators |
