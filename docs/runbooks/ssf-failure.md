# Runbook: SSF (Shared Signals Framework) Failure

*Sprint 24 Task 24.4 — Operator Runbooks*

**Severity:** P1 (High)
**Owner:** Platform Engineering / SRE
**Review Cycle:** Quarterly | **Last Reviewed:** March 2026

---

## 1. Overview

The OpenID Shared Signals Framework (SSF) Hub is the real-time revocation and
risk signal distribution system. An SSF failure means revocation signals may not
propagate to all subscribers within the 30-second SLA (NFR-AVAIL-02), creating
a window where compromised sessions remain active.

**Failure modes:**
- SSF Hub service is down (pod crash, OOM)
- Subscriber notification backlog growing (queue full)
- Signal delivery latency > 30 seconds
- SSF webhook delivery failures to subscribers

---

## 2. Detection

```bash
# Check SSF Hub pod health
kubectl get pods -n agentiam -l app=agentiam-ssf

# Check SSF signal delivery metrics (Prometheus)
curl http://agentiam-metrics.example.com/metrics | grep ssf_signal_delivery

# Check the SSF health endpoint
curl https://agentiam.example.com/v1/ssf/health

# Check subscriber delivery status
curl https://agentiam.example.com/v1/ssf/subscribers \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq '.[] | {subscriberId, status, lastDeliveryMs, pendingSignals}'
```

**Alert conditions:**
- `ssf_delivery_latency_p99_seconds > 30` → Page on-call
- `ssf_pending_signals > 100` → Investigate
- SSF pod `CrashLoopBackOff` → Immediately escalate

---

## 3. Immediate Actions

### 3.1 Assess Impact

```bash
# How many undelivered signals are pending?
curl https://agentiam.example.com/v1/ssf/stats \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq '{pendingSignals, failedDeliveries, oldestPendingSignalAge}'

# Are any signals for active revocations undelivered?
curl https://agentiam.example.com/v1/ssf/signals?status=PENDING&type=session_revoked \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

If active revocation signals are pending, escalate to **P0** and follow
the credential compromise runbook's containment steps for affected agents.

### 3.2 Restart SSF Hub Pod

```bash
kubectl rollout restart deployment/agentiam-ssf -n agentiam
kubectl rollout status deployment/agentiam-ssf -n agentiam --timeout=120s
```

### 3.3 Drain and Replay the Signal Queue

```bash
# Force-replay all pending signals after SSF Hub recovers
curl -X POST https://agentiam.example.com/v1/ssf/replay \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "since": "2026-03-06T00:00:00Z",
    "signalTypes": ["session_revoked", "token_claims_change", "account_disabled"],
    "maxAgeMinutes": 60
  }'
```

---

## 4. Subscriber Webhook Failures

If specific subscribers are failing (e.g., a downstream service is unreachable):

```bash
# List subscribers with delivery failures
curl https://agentiam.example.com/v1/ssf/subscribers?status=FAILING \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Retry delivery to a specific subscriber
curl -X POST https://agentiam.example.com/v1/ssf/subscribers/{subscriberId}/retry \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Temporarily disable a failing subscriber (stops blocking the queue)
curl -X PATCH https://agentiam.example.com/v1/ssf/subscribers/{subscriberId} \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"status": "PAUSED", "reason": "Endpoint unreachable — INC-2026-XXXX"}'
```

---

## 5. Redis Queue Failure

The SSF Hub uses Redis for the signal queue. If Redis is unavailable:

```bash
# Check Redis connectivity
kubectl exec -n agentiam deploy/agentiam-server -- \
  redis-cli -u $REDIS_URL ping

# If Redis is down, check ElastiCache/managed Redis status
aws elasticache describe-cache-clusters --show-cache-node-info

# Failover to replica
aws elasticache test-failover --replication-group-id agentiam-redis
```

---

## 6. Degraded Mode Operation

If SSF recovery takes > 5 minutes, activate degraded mode:

```bash
# Enable degraded mode: all agent sessions require re-authentication every 5 minutes
# (instead of relying on SSF signals for revocation)
curl -X POST https://agentiam.example.com/v1/config/degraded-mode \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"enabled": true, "sessionMaxAgeMinutes": 5, "reason": "SSF_FAILURE_INC-2026-XXXX"}'
```

Notify all tenant administrators that short-term session interruptions may occur.

---

## 7. Recovery Verification

```bash
# Verify SSF Hub is healthy and signals are delivering
curl https://agentiam.example.com/v1/ssf/health
# Expected: {"status":"healthy","pendingSignals":0,"deliveryLatencyP99Ms":7}

# Send a test signal and verify delivery
curl -X POST https://agentiam.example.com/v1/ssf/test \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"subscriberId": "test-subscriber"}'

# Confirm delivery SLA is met (< 30 seconds)
curl https://agentiam.example.com/v1/ssf/stats | jq '.deliveryLatencyP99Ms'
# Must be < 30000 (30 seconds)
```

---

## 8. Escalation Path

| Time | Action |
|------|--------|
| T+0 | Alert fires; on-call SRE investigates |
| T+5m | If not resolved, page Platform Engineering lead |
| T+15m | If revocation signals undelivered for active incidents, invoke Credential Compromise runbook |
| T+30m | Engage SSF vendor support if platform issue suspected |
| T+60m | Declare incident; notify affected tenants |
