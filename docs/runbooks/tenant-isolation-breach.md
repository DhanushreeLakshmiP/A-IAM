# Runbook: Tenant Isolation Breach

*Sprint 24 Task 24.4 — Operator Runbooks*

**Severity:** P0 (Critical) — Immediate escalation to CISO
**Owner:** Security Operations Center (SOC) + Platform Engineering
**Review Cycle:** Quarterly | **Last Reviewed:** March 2026

---

## 1. Overview

AgentIAM is a multi-tenant SaaS platform. Each tenant has isolated:
- PostgreSQL schema (row-level security + schema isolation)
- SPIRE trust domain (`spiffe://<tenant>.agentiam.example.com/...`)
- Keycloak realm (`<tenantId>-realm`)
- Redis namespace (`tenant:<tenantId>:*`)
- Audit logs (tenant-scoped partition)

A tenant isolation breach means one tenant's agent, data, or credentials
may have been accessible to another tenant. This is a **critical security
incident** requiring CISO notification and likely breach disclosure assessment.

---

## 2. Detection

Isolation breaches may be detected via:
- Cross-tenant audit log entry (agentId from tenant A accessing tenant B resource)
- SSF RISC signal: `cross_tenant_access_detected`
- Behavioral anomaly: agent accessing resources outside its trust domain
- Guardian Agent API emergency revocation with `CROSS_TENANT_ACCESS` reason
- Customer security team report
- Penetration test finding

```bash
# Scan audit logs for cross-tenant access patterns
curl -X POST https://agentiam.example.com/v1/audit/search \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "query": "tenantId != resource.tenantId",
    "since": "24h",
    "limit": 100
  }'

# Check PostgreSQL RLS violations (should be 0)
kubectl exec -n agentiam deploy/agentiam-postgres -- \
  psql "$DATABASE_URL" -c "SELECT * FROM pg_stat_activity WHERE query LIKE '%rls%violation%'"

# Check for cross-tenant SPIFFE ID access attempts
curl https://agentiam.example.com/v1/gateway/access-log?crossTenant=true \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

---

## 3. Immediate Actions (< 5 Minutes)

### 3.1 Isolate Affected Tenants

```bash
# Place affected tenants in isolation mode (read-only, no agent actions)
curl -X POST https://agentiam.example.com/v1/multi-tenant/tenants/{tenantId}/isolate \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"mode": "FULL_ISOLATION", "reason": "ISOLATION_BREACH_INC-2026-XXXX"}'

# Revoke all active agent credentials for the affected tenants
curl -X POST https://agentiam.example.com/v1/multi-tenant/tenants/{tenantId}/revoke-all \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"reason": "ISOLATION_BREACH_INC-2026-XXXX"}'
```

### 3.2 Notify CISO

This step is non-negotiable. Page the CISO immediately with:
- Tenant IDs involved
- Time window of potential exposure
- Initial assessment of data types that may have been exposed

### 3.3 Preserve Evidence

```bash
# Export complete audit trail for affected tenants (tamper-evident export)
curl -X POST https://agentiam.example.com/v1/audit/export \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "tenantIds": ["{tenantIdA}", "{tenantIdB}"],
    "since": "2026-01-01T00:00:00Z",
    "format": "JSONL_SIGNED",
    "incidentId": "INC-2026-XXXX"
  }'

# Export to immutable S3 bucket with Object Lock
aws s3 cp audit-export.jsonl.gz \
  s3://agentiam-evidence/INC-2026-XXXX/ \
  --sse aws:kms
```

---

## 4. Investigation

### 4.1 Determine Scope of Exposure

```bash
# Identify all cross-tenant access events
curl -X POST https://agentiam.example.com/v1/forensic/reconstruct \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{
    "tenantId": "{tenantIdA}",
    "crossTenantOnly": true,
    "startTime": "2026-01-01T00:00:00Z",
    "endTime": "2026-03-06T23:59:59Z"
  }'
```

### 4.2 Root Cause Analysis

Common isolation breach vectors:
1. **RLS policy bypass** — PostgreSQL RLS rule missing for new table
2. **SPIFFE trust domain misconfiguration** — overlapping trust domain paths
3. **Redis namespace collision** — token cache key collision between tenants
4. **Keycloak realm misconfiguration** — JWT `iss` validation not tenant-scoped

```bash
# Test RLS isolation (should return 0 rows for wrong tenant)
kubectl exec -n agentiam deploy/agentiam-postgres -- \
  psql "$DATABASE_URL" -c "SET LOCAL app.tenant_id = '{tenantIdB}'; SELECT COUNT(*) FROM agents WHERE tenant_id = '{tenantIdA}';"

# Verify SPIRE trust domain boundaries
kubectl exec -n agentiam deploy/agentiam-spire-server -- \
  spire-server entry list | grep "spiffe://{tenantIdA}"

# Verify Redis namespace separation
kubectl exec -n agentiam deploy/agentiam-redis -- \
  redis-cli KEYS "tenant:{tenantIdA}:*" | head -5
```

---

## 5. Containment and Remediation

### 5.1 Fix the Root Cause

Apply the identified fix immediately:

```bash
# Example: Add missing RLS policy for new table
kubectl exec -n agentiam deploy/agentiam-postgres -- \
  psql "$DATABASE_URL" -c "
    ALTER TABLE <new_table> ENABLE ROW LEVEL SECURITY;
    CREATE POLICY tenant_isolation ON <new_table>
      USING (tenant_id = current_setting('app.tenant_id')::uuid);
  "

# Run the full isolation test suite to verify fix
kubectl exec -n agentiam deploy/agentiam-server -- \
  npm run test:isolation
```

### 5.2 Re-run Penetration Test

```bash
# Run tenant isolation penetration test (non-destructive)
kubectl exec -n agentiam deploy/agentiam-server -- \
  npm run test:pentest:isolation -- \
    --tenantA {tenantIdA} \
    --tenantB {tenantIdB} \
    --report /tmp/isolation-pentest-report.json
```

---

## 6. Breach Disclosure Assessment

The CISO and Legal must assess:
- Was customer data (PII, PHI, financial) exposed between tenants?
- Do affected customers have contractual breach notification requirements?
- Do applicable regulations (GDPR, HIPAA, CCPA) require notification?
- Notify affected tenants within required regulatory window (72 hours for GDPR)

---

## 7. Recovery

```bash
# Lift isolation once root cause is fixed and verified
curl -X DELETE https://agentiam.example.com/v1/multi-tenant/tenants/{tenantId}/isolate \
  -H "Authorization: Bearer $ADMIN_TOKEN" \
  -d '{"reason": "ROOT_CAUSE_REMEDIATED_INC-2026-XXXX"}'

# Re-register agents for affected tenants (fresh SPIFFE IDs)
# Agents must re-register because old SVID trust chains are revoked
```

---

## 8. Post-Incident

- Update tenant isolation test suite to cover the specific breach vector
- Add regression test to CI/CD pipeline
- Review all other tables/resources for similar RLS gaps
- Schedule follow-up penetration test within 30 days
- File internal incident report with timeline, root cause, and remediation
- Update security architecture document with new control mapping

**SLA for isolation breach remediation:** Root cause fixed and verified < 4 hours from detection.
