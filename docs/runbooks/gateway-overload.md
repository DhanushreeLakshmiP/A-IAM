# Runbook: Agent Identity Gateway Overload

*Sprint 24 Task 24.4 — Operator Runbooks*

**Severity:** P1 (High)
**Owner:** Platform Engineering / SRE
**Review Cycle:** Quarterly | **Last Reviewed:** March 2026

---

## 1. Overview

The Agent Identity Gateway is the central Policy Enforcement Point handling:
- mTLS / WPT verification for all agent-to-resource calls
- Transaction Token issuance (< 15ms P99 target, NFR-PERF-02)
- OPA/Cedar policy evaluation
- CIBA orchestration for high-risk actions

Overload symptoms:
- Transaction Token latency > 15ms at P99 (NFR-PERF-02 breach)
- Authentication latency > 50ms at P99 (NFR-PERF-01 breach)
- Gateway pod CPU > 80% sustained
- Request queue depth growing
- HTTP 429 or 503 responses from gateway

---

## 2. Detection

```bash
# Check gateway pod resource utilization
kubectl top pods -n agentiam -l app=agentiam-gateway

# Check gateway error rate (Prometheus)
curl "http://prometheus.agentiam.example.com/api/v1/query?query=rate(gateway_requests_total{status=~'5..'}[5m])"

# Check P99 latency
curl "http://prometheus.agentiam.example.com/api/v1/query?query=histogram_quantile(0.99,gateway_request_duration_seconds_bucket)"

# Check pending CIBA requests (CIBA can block gateway threads)
curl https://agentiam.example.com/v1/ciba/pending \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq 'length'
```

---

## 3. Immediate Scaling Actions

### 3.1 Horizontal Pod Autoscaler

```bash
# Check current HPA status
kubectl get hpa -n agentiam agentiam-gateway-hpa

# Manually scale if HPA is slow to respond
kubectl scale deployment agentiam-gateway --replicas=10 -n agentiam

# Verify new pods are ready
kubectl rollout status deployment/agentiam-gateway -n agentiam
```

### 3.2 Enable Rate Limiting

```bash
# Activate per-agent rate limiting (protect gateway from runaway agents)
curl -X POST https://agentiam.example.com/v1/rate-limiting/emergency \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "requestsPerSecond": 100,
    "burstSize": 200,
    "applyTo": "PER_AGENT",
    "reason": "GATEWAY_OVERLOAD_INC-2026-XXXX"
  }'
```

### 3.3 Identify Top Traffic Sources

```bash
# Find agents generating the most gateway requests
curl https://agentiam.example.com/v1/gateway/traffic-stats?window=5m&topN=10 \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  | jq '.[] | {agentId, requestsPerMin, avgLatencyMs}'

# Throttle or temporarily suspend the top offending agent
curl -X POST https://agentiam.example.com/v1/agents/{agentId}/throttle \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"requestsPerMin": 60, "reason": "GATEWAY_OVERLOAD_MITIGATION"}'
```

---

## 4. OPA Policy Engine Overload

If policy evaluation latency is the bottleneck:

```bash
# Check OPA pod health and CPU
kubectl top pods -n agentiam -l app=opa

# Switch to embedded policy mode (faster, no network hop)
curl -X PATCH https://agentiam.example.com/v1/config/policy-engine \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"mode": "EMBEDDED", "reason": "OPA_OVERLOAD_INC-2026-XXXX"}'

# Or scale OPA horizontally
kubectl scale deployment opa -n agentiam --replicas=5
```

---

## 5. CIBA Queue Overload

CIBA backchannel auth requests can block gateway threads if the queue is long:

```bash
# Check CIBA queue depth
curl https://agentiam.example.com/v1/ciba/stats \
  -H "Authorization: Bearer $ADMIN_TOKEN"

# Increase CIBA timeout (reduce thread blocking)
curl -X PATCH https://agentiam.example.com/v1/ciba/config \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"pollingIntervalSeconds": 5, "timeoutSeconds": 120}'

# Move CIBA processing to async worker pool (if available)
curl -X POST https://agentiam.example.com/v1/ciba/async-mode \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"enabled": true}'
```

---

## 6. Transaction Token Cache Optimization

Transaction Tokens are issued per-request. Ensure Redis caching is working:

```bash
# Check Transaction Token cache hit rate
curl https://agentiam.example.com/v1/txn-tokens/cache-stats \
  -H "Authorization: Bearer $ADMIN_TOKEN"
# Expected: cacheHitRate > 0.6 for repeated calls to same resource

# If cache is cold, warm it up for top resources
curl -X POST https://agentiam.example.com/v1/txn-tokens/cache-warm \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

---

## 7. Recovery Verification

```bash
# Verify gateway latency is back within SLA
curl "http://prometheus.agentiam.example.com/api/v1/query?query=histogram_quantile(0.99,gateway_request_duration_seconds_bucket)"
# Expected: < 0.050 (50ms auth), < 0.015 (15ms txn token)

# Verify error rate is nominal
curl "http://prometheus.agentiam.example.com/api/v1/query?query=rate(gateway_requests_total{status=~'5..'}[5m])"
# Expected: < 0.001 (< 0.1% error rate)

# Remove emergency rate limits once stable
curl -X DELETE https://agentiam.example.com/v1/rate-limiting/emergency \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

---

## 8. NFR Targets (Alerting Thresholds)

| Metric | SLA | Alert Threshold |
|--------|-----|-----------------|
| Auth latency P99 | < 50ms | > 40ms (warn), > 50ms (page) |
| TxToken latency P99 | < 15ms | > 12ms (warn), > 15ms (page) |
| Token throughput | > 50K TPS | < 45K TPS (warn), < 40K TPS (page) |
| Gateway error rate | < 0.1% | > 0.05% (warn), > 0.1% (page) |
