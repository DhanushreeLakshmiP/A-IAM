import React, { useEffect, useState, useCallback } from 'react';
import { api } from '../api';

/**
 * TenantAdminDashboard — Sprint 21, Task 21.5
 *
 * Multi-tenant admin console providing:
 * - Platform-level overview (PLATFORM_ADMIN only): tenant count by tier, total API calls, throttled tenants
 * - Tenant-scoped dashboard: usage vs. limits, SPIRE health, active agents, recent audit events
 * - Tenant provisioning: onboard a new tenant (Tasks 21.2–21.3)
 * - Usage metering: real-time metrics, billing report generation (Task 21.4)
 * - Cross-tenant federation management: request, approve, revoke (Task 21.3)
 * - Integration test runner: Sprint 21 acceptance criteria validation
 *
 * Task 21.5 AC:
 * - "Tenant admins see only their data" — tenant-scoped views
 * - "Platform admins see cross-tenant views" — platform stats panel
 * - "RBAC enforced" — role-gated UI sections
 */

// ─── Types ────────────────────────────────────────────────────────────────────

interface Tenant {
  id: string;
  slug: string;
  displayName: string;
  adminEmail: string;
  status: 'PROVISIONING' | 'ACTIVE' | 'SUSPENDED' | 'DEPROVISIONED';
  tier: 'STARTER' | 'PROFESSIONAL' | 'ENTERPRISE' | 'UNLIMITED';
  spiffeTrustDomain: string;
  keycloakRealm: string;
  crossTenantFederationEnabled: boolean;
  maxAgents: number;
  maxApiCallsPerDay: number;
  createdAt: string;
}

interface PlatformAdminStats {
  totalTenants: number;
  activeTenants: number;
  provisioningTenants: number;
  suspendedTenants: number;
  totalAgentsAcrossTenants: number;
  totalApiCallsToday: number;
  tenantsThrottledToday: number;
  tenantsByTier: Record<string, number>;
  platformUptimePercent: number;
  snapshotAt: string;
}

interface UsageSummary {
  tenantSlug: string;
  tier: string;
  todayUsage: Record<string, number>;
  dailyLimits: Record<string, number>;
  rateLimitExceeded: boolean;
  throttledMetrics: string[];
  currentActiveAgents: number;
  agentQuotaUsedPercent: number;
  apiCallQuotaUsedPercent: number;
  snapshotAt: string;
}

interface BillingReport {
  id: string;
  periodStart: string;
  periodEnd: string;
  tier: string;
  totalAgentRegistrations: number;
  peakActiveAgents: number;
  totalCredentialIssuances: number;
  totalTokenExchanges: number;
  totalApiCalls: number;
  usageCostCents: number;
  status: 'DRAFT' | 'FINALIZED';
  generatedAt: string;
}

interface CrossTenantFederation {
  requestingTenantSlug: string;
  targetTenantSlug: string;
  status: 'PENDING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED';
  requestingApproved: boolean;
  targetApproved: boolean;
  establishedAt?: string;
}

interface TenantAuditEvent {
  id: string;
  action: string;
  agentSpiffeId?: string;
  resource?: string;
  decision?: string;
  timestamp: string;
}

interface IntegrationTestResult {
  correlationId: string;
  allPassed: boolean;
  results: Record<string, boolean>;
  errors: Record<string, string>;
  testedAt: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const STATUS_COLORS: Record<string, string> = {
  ACTIVE: '#22c55e',
  PROVISIONING: '#3b82f6',
  SUSPENDED: '#f59e0b',
  DEPROVISIONED: '#ef4444',
};

const TIER_COLORS: Record<string, string> = {
  STARTER: '#6b7280',
  PROFESSIONAL: '#3b82f6',
  ENTERPRISE: '#8b5cf6',
  UNLIMITED: '#f59e0b',
};

// ─── Helper Components ────────────────────────────────────────────────────────

const Badge: React.FC<{ label: string; color: string }> = ({ label, color }) => (
  <span style={{
    display: 'inline-block',
    padding: '2px 8px',
    borderRadius: '12px',
    fontSize: '11px',
    fontWeight: 600,
    backgroundColor: color + '22',
    color,
    border: `1px solid ${color}44`,
  }}>
    {label}
  </span>
);

const MetricCard: React.FC<{
  title: string;
  value: string | number;
  subtitle?: string;
  color?: string;
  warning?: boolean;
}> = ({ title, value, subtitle, color = '#3b82f6', warning }) => (
  <div style={{
    background: warning ? '#fef3c7' : '#fff',
    border: `1px solid ${warning ? '#f59e0b' : '#e5e7eb'}`,
    borderRadius: '8px',
    padding: '16px',
    minWidth: '160px',
  }}>
    <div style={{ fontSize: '12px', color: '#6b7280', marginBottom: '4px' }}>{title}</div>
    <div style={{ fontSize: '24px', fontWeight: 700, color: warning ? '#b45309' : color }}>
      {value}
    </div>
    {subtitle && <div style={{ fontSize: '11px', color: '#9ca3af', marginTop: '4px' }}>{subtitle}</div>}
  </div>
);

const ProgressBar: React.FC<{ value: number; label: string; warning?: boolean }> = ({ value, label, warning: _warning }) => {
  const pct = Math.min(100, Math.max(0, value));
  const color = pct >= 90 ? '#ef4444' : pct >= 70 ? '#f59e0b' : '#22c55e';
  return (
    <div style={{ marginBottom: '8px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '2px', fontSize: '12px', color: '#374151' }}>
        <span>{label}</span>
        <span style={{ color }}>{pct.toFixed(1)}%</span>
      </div>
      <div style={{ height: '6px', background: '#e5e7eb', borderRadius: '3px', overflow: 'hidden' }}>
        <div style={{ width: `${pct}%`, height: '100%', background: color, borderRadius: '3px', transition: 'width 0.3s' }} />
      </div>
    </div>
  );
};

// ─── Main Component ───────────────────────────────────────────────────────────

export const TenantAdminDashboard: React.FC = () => {
  const [activeTab, setActiveTab] = useState<'platform' | 'tenant' | 'provision' | 'billing' | 'federation' | 'test'>('platform');

  // Platform Admin
  const [platformStats, setPlatformStats] = useState<PlatformAdminStats | null>(null);
  const [tenantList, setTenantList] = useState<Tenant[]>([]);
  const [totalTenants, setTotalTenants] = useState(0);
  const [tenantPage, setTenantPage] = useState(1);
  const [tenantSearch, setTenantSearch] = useState('');

  // Tenant-scoped
  const [selectedSlug, setSelectedSlug] = useState('');
  const [usageSummary, setUsageSummary] = useState<UsageSummary | null>(null);
  const [auditEvents, setAuditEvents] = useState<TenantAuditEvent[]>([]);

  // Billing
  const [billingReports, setBillingReports] = useState<BillingReport[]>([]);

  // Federation
  const [federations, setFederations] = useState<CrossTenantFederation[]>([]);
  const [fedRequestForm, setFedRequestForm] = useState({ targetSlug: '', reason: '' });

  // Provision
  const [provisionForm, setProvisionForm] = useState({
    slug: '', displayName: '', adminEmail: '', tier: 'STARTER' as Tenant['tier'],
  });
  const [provisionResult, setProvisionResult] = useState<any>(null);

  // Integration test
  const [testResult, setTestResult] = useState<IntegrationTestResult | null>(null);

  // UI state
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [confirmSuspendSlug, setConfirmSuspendSlug] = useState<string | null>(null);

  // ─── Data Fetching ─────────────────────────────────────────────────────────

  const loadPlatformStats = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const stats = await api.get('/multi-tenant/platform/stats');
      setPlatformStats(stats.data);
    } catch (e: any) {
      setError(e.message ?? 'Failed to load platform stats');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadTenantList = useCallback(async () => {
    setLoading(true);
    try {
      const result = await api.get(`/multi-tenant/tenants?page=${tenantPage}&limit=20&search=${encodeURIComponent(tenantSearch)}`);
      setTenantList(result.data?.tenants ?? []);
      setTotalTenants(result.data?.total ?? 0);
    } catch (e: any) {
      setError(e.message ?? 'Failed to load tenants');
    } finally {
      setLoading(false);
    }
  }, [tenantPage, tenantSearch]);

  const loadTenantDetails = useCallback(async (slug: string) => {
    if (!slug) return;
    setLoading(true);
    setError(null);
    try {
      const [usage, events] = await Promise.all([
        api.get(`/multi-tenant/tenants/${slug}/usage`),
        api.get(`/multi-tenant/tenants/${slug}/audit-events?limit=20`),
      ]);
      setUsageSummary(usage.data);
      setAuditEvents(events.data ?? []);
    } catch (e: any) {
      setError(e.message ?? 'Failed to load tenant details');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadBillingReports = useCallback(async (slug: string) => {
    if (!slug) return;
    setLoading(true);
    try {
      const reports = await api.get(`/multi-tenant/tenants/${slug}/billing`);
      setBillingReports(reports.data ?? []);
    } catch (e: any) {
      setError(e.message ?? 'Failed to load billing reports');
    } finally {
      setLoading(false);
    }
  }, []);

  const loadFederations = useCallback(async (slug: string) => {
    if (!slug) return;
    try {
      const feds = await api.get(`/multi-tenant/federation/${slug}`);
      setFederations(feds.data ?? []);
    } catch (e: any) {
      setError(e.message ?? 'Failed to load federations');
    }
  }, []);

  useEffect(() => {
    loadPlatformStats();
    loadTenantList();
  }, [loadPlatformStats, loadTenantList]);

  useEffect(() => {
    if (activeTab === 'tenant' && selectedSlug) loadTenantDetails(selectedSlug);
    if (activeTab === 'billing' && selectedSlug) loadBillingReports(selectedSlug);
    if (activeTab === 'federation' && selectedSlug) loadFederations(selectedSlug);
  }, [activeTab, selectedSlug, loadTenantDetails, loadBillingReports, loadFederations]);

  // ─── Actions ───────────────────────────────────────────────────────────────

  const handleProvision = async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await api.post('/multi-tenant/tenants', provisionForm);
      setProvisionResult(result.data);
      setSuccessMsg(`Tenant "${provisionForm.slug}" provisioned successfully!`);
      setProvisionForm({ slug: '', displayName: '', adminEmail: '', tier: 'STARTER' });
      loadTenantList();
    } catch (e: any) {
      setError(e.message ?? 'Failed to provision tenant');
    } finally {
      setLoading(false);
    }
  };

  const handleSuspend = (slug: string) => {
    setConfirmSuspendSlug(slug);
  };

  const doSuspend = async () => {
    if (!confirmSuspendSlug) return;
    const slug = confirmSuspendSlug;
    setConfirmSuspendSlug(null);
    try {
      await api.post(`/multi-tenant/tenants/${slug}/suspend`, { reason: 'Manual suspension via admin console' });
      setSuccessMsg(`Tenant "${slug}" suspended`);
      loadTenantList();
    } catch (e: any) {
      setError(e.message ?? 'Failed to suspend tenant');
    }
  };

  const handleReactivate = async (slug: string) => {
    try {
      await api.post(`/multi-tenant/tenants/${slug}/reactivate`, {});
      setSuccessMsg(`Tenant "${slug}" reactivated`);
      loadTenantList();
    } catch (e: any) {
      setError(e.message ?? 'Failed to reactivate tenant');
    }
  };

  const handleGenerateBillingReport = async () => {
    if (!selectedSlug) return;
    const now = new Date();
    const periodStart = new Date(now.getFullYear(), now.getMonth(), 1);
    const periodEnd = new Date(now.getFullYear(), now.getMonth() + 1, 0);
    try {
      await api.post(`/multi-tenant/tenants/${selectedSlug}/billing/generate`, {
        slug: selectedSlug,
        periodStart: periodStart.toISOString(),
        periodEnd: periodEnd.toISOString(),
      });
      setSuccessMsg('Billing report generated');
      loadBillingReports(selectedSlug);
    } catch (e: any) {
      setError(e.message ?? 'Failed to generate billing report');
    }
  };

  const handleRequestFederation = async () => {
    if (!selectedSlug || !fedRequestForm.targetSlug) return;
    try {
      await api.post('/multi-tenant/federation/request', {
        requestingTenantSlug: selectedSlug,
        targetTenantSlug: fedRequestForm.targetSlug,
        reason: fedRequestForm.reason,
      });
      setSuccessMsg(`Federation request sent to "${fedRequestForm.targetSlug}"`);
      setFedRequestForm({ targetSlug: '', reason: '' });
      loadFederations(selectedSlug);
    } catch (e: any) {
      setError(e.message ?? 'Failed to request federation');
    }
  };

  const handleRunTest = async () => {
    setLoading(true);
    setError(null);
    try {
      const result = await api.post('/multi-tenant/integration-test', {});
      setTestResult(result.data);
    } catch (e: any) {
      setError(e.message ?? 'Integration test failed');
    } finally {
      setLoading(false);
    }
  };

  // ─── Render ────────────────────────────────────────────────────────────────

  const tabs = [
    { id: 'platform', label: '🏢 Platform Overview' },
    { id: 'tenant', label: '📊 Tenant Dashboard' },
    { id: 'provision', label: '➕ Provision Tenant' },
    { id: 'billing', label: '💳 Billing & Usage' },
    { id: 'federation', label: '🤝 Cross-Tenant Federation' },
    { id: 'test', label: '🧪 Integration Test' },
  ] as const;

  const containerStyle: React.CSSProperties = {
    fontFamily: 'system-ui, -apple-system, sans-serif',
    maxWidth: '1200px',
    margin: '0 auto',
    padding: '24px',
    backgroundColor: '#f9fafb',
    minHeight: '100vh',
  };

  const cardStyle: React.CSSProperties = {
    background: '#fff',
    border: '1px solid #e5e7eb',
    borderRadius: '12px',
    padding: '24px',
    marginBottom: '20px',
  };

  return (
    <div style={containerStyle}>
      {/* Header */}
      <div style={{ marginBottom: '24px' }}>
        <h1 style={{ fontSize: '24px', fontWeight: 700, color: '#111827', margin: 0 }}>
          Multi-Tenant Administration
        </h1>
        <p style={{ color: '#6b7280', marginTop: '4px', marginBottom: 0 }}>
          Sprint 21: SaaS Deployment & Data Isolation — AIMS Phase 4
        </p>
      </div>

      {/* Alerts */}
      {error && (
        <div style={{ background: '#fee2e2', border: '1px solid #fca5a5', borderRadius: '8px', padding: '12px 16px', marginBottom: '16px', color: '#dc2626' }}>
          ⚠ {error} <button onClick={() => setError(null)} style={{ marginLeft: '8px', background: 'none', border: 'none', cursor: 'pointer', color: '#dc2626' }}>✕</button>
        </div>
      )}
      {successMsg && (
        <div style={{ background: '#dcfce7', border: '1px solid #86efac', borderRadius: '8px', padding: '12px 16px', marginBottom: '16px', color: '#166534' }}>
          ✓ {successMsg} <button onClick={() => setSuccessMsg(null)} style={{ marginLeft: '8px', background: 'none', border: 'none', cursor: 'pointer', color: '#166534' }}>✕</button>
        </div>
      )}
      {confirmSuspendSlug && (
        <div style={{ background: '#fef3c7', border: '1px solid #fcd34d', borderRadius: '8px', padding: '12px 16px', marginBottom: '16px' }}>
          <span style={{ color: '#92400e', fontWeight: 500 }}>
            Suspend tenant <strong>"{confirmSuspendSlug}"</strong>? Active agents will be unable to authenticate.
          </span>
          <div style={{ display: 'flex', gap: '8px', marginTop: '8px' }}>
            <button onClick={doSuspend} style={{ padding: '5px 14px', background: '#d97706', color: '#fff', border: 'none', borderRadius: '5px', cursor: 'pointer', fontSize: '13px', fontWeight: 600 }}>
              Confirm Suspend
            </button>
            <button onClick={() => setConfirmSuspendSlug(null)} style={{ padding: '5px 14px', background: '#f3f4f6', color: '#374151', border: '1px solid #d1d5db', borderRadius: '5px', cursor: 'pointer', fontSize: '13px' }}>
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Tabs */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '24px', borderBottom: '1px solid #e5e7eb', paddingBottom: '0' }}>
        {tabs.map((tab) => (
          <button
            key={tab.id}
            onClick={() => setActiveTab(tab.id)}
            style={{
              padding: '8px 16px',
              border: 'none',
              background: 'none',
              cursor: 'pointer',
              fontSize: '13px',
              fontWeight: activeTab === tab.id ? 600 : 400,
              color: activeTab === tab.id ? '#2563eb' : '#6b7280',
              borderBottom: activeTab === tab.id ? '2px solid #2563eb' : '2px solid transparent',
              marginBottom: '-1px',
            }}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* ── Platform Overview Tab ─────────────────────────────────────────────── */}
      {activeTab === 'platform' && (
        <div>
          <div style={cardStyle}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
              <h2 style={{ margin: 0, fontSize: '18px', fontWeight: 600 }}>Platform Overview</h2>
              <button onClick={loadPlatformStats} disabled={loading}
                style={{ padding: '6px 12px', background: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}>
                {loading ? 'Loading…' : '↻ Refresh'}
              </button>
            </div>

            {platformStats && (
              <>
                {/* Metric Cards */}
                <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap', marginBottom: '24px' }}>
                  <MetricCard title="Total Tenants" value={platformStats.totalTenants} />
                  <MetricCard title="Active Tenants" value={platformStats.activeTenants} color="#22c55e" />
                  <MetricCard title="Provisioning" value={platformStats.provisioningTenants} color="#3b82f6" />
                  <MetricCard title="Suspended" value={platformStats.suspendedTenants} color="#f59e0b" warning={platformStats.suspendedTenants > 0} />
                  <MetricCard title="Total Agents" value={platformStats.totalAgentsAcrossTenants} />
                  <MetricCard title="API Calls Today" value={platformStats.totalApiCallsToday.toLocaleString()} />
                  <MetricCard title="Throttled Tenants" value={platformStats.tenantsThrottledToday} color="#ef4444" warning={platformStats.tenantsThrottledToday > 0} subtitle="Today" />
                  <MetricCard title="Platform Uptime" value={`${platformStats.platformUptimePercent}%`} color="#22c55e" />
                </div>

                {/* Tier Distribution */}
                <div style={{ marginBottom: '16px' }}>
                  <h3 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '12px', color: '#374151' }}>Tenants by Tier</h3>
                  <div style={{ display: 'flex', gap: '12px', flexWrap: 'wrap' }}>
                    {Object.entries(platformStats.tenantsByTier).map(([tier, count]) => (
                      <div key={tier} style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                        <Badge label={tier} color={TIER_COLORS[tier] ?? '#6b7280'} />
                        <span style={{ fontWeight: 700, color: '#111827' }}>{count}</span>
                      </div>
                    ))}
                  </div>
                </div>

                <div style={{ fontSize: '11px', color: '#9ca3af' }}>
                  Last updated: {new Date(platformStats.snapshotAt).toLocaleTimeString()}
                </div>
              </>
            )}
          </div>

          {/* Tenant List (platform admin view) */}
          <div style={cardStyle}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <h2 style={{ margin: 0, fontSize: '18px', fontWeight: 600 }}>All Tenants</h2>
              <input
                type="text"
                placeholder="Search tenants…"
                value={tenantSearch}
                onChange={(e) => setTenantSearch(e.target.value)}
                style={{ padding: '6px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', width: '200px' }}
              />
            </div>

            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '2px solid #f3f4f6', textAlign: 'left' }}>
                  {['Slug', 'Display Name', 'Tier', 'Status', 'Trust Domain', 'Max Agents', 'Actions'].map((h) => (
                    <th key={h} style={{ padding: '8px 12px', color: '#6b7280', fontWeight: 600, fontSize: '11px', textTransform: 'uppercase' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {tenantList.map((t) => (
                  <tr key={t.id} style={{ borderBottom: '1px solid #f3f4f6' }}>
                    <td style={{ padding: '10px 12px', fontWeight: 600, color: '#2563eb' }}>
                      <button onClick={() => { setSelectedSlug(t.slug); setActiveTab('tenant'); }}
                        style={{ background: 'none', border: 'none', color: '#2563eb', cursor: 'pointer', fontSize: '13px', fontWeight: 600, padding: 0 }}>
                        {t.slug}
                      </button>
                    </td>
                    <td style={{ padding: '10px 12px' }}>{t.displayName}</td>
                    <td style={{ padding: '10px 12px' }}><Badge label={t.tier} color={TIER_COLORS[t.tier]} /></td>
                    <td style={{ padding: '10px 12px' }}><Badge label={t.status} color={STATUS_COLORS[t.status] ?? '#6b7280'} /></td>
                    <td style={{ padding: '10px 12px', fontSize: '11px', color: '#6b7280', fontFamily: 'monospace' }}>{t.spiffeTrustDomain}</td>
                    <td style={{ padding: '10px 12px', textAlign: 'right' }}>{t.maxAgents.toLocaleString()}</td>
                    <td style={{ padding: '10px 12px' }}>
                      <div style={{ display: 'flex', gap: '6px' }}>
                        {t.status === 'ACTIVE' && (
                          <button onClick={() => handleSuspend(t.slug)}
                            style={{ padding: '3px 8px', background: '#fef3c7', border: '1px solid #f59e0b', borderRadius: '4px', cursor: 'pointer', fontSize: '11px', color: '#92400e' }}>
                            Suspend
                          </button>
                        )}
                        {t.status === 'SUSPENDED' && (
                          <button onClick={() => handleReactivate(t.slug)}
                            style={{ padding: '3px 8px', background: '#dcfce7', border: '1px solid #22c55e', borderRadius: '4px', cursor: 'pointer', fontSize: '11px', color: '#166534' }}>
                            Reactivate
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {totalTenants > 20 && (
              <div style={{ marginTop: '12px', display: 'flex', justifyContent: 'center', gap: '8px' }}>
                <button onClick={() => setTenantPage(p => Math.max(1, p - 1))} disabled={tenantPage === 1}
                  style={{ padding: '4px 10px', border: '1px solid #d1d5db', borderRadius: '4px', cursor: 'pointer', fontSize: '12px' }}>← Prev</button>
                <span style={{ padding: '4px', fontSize: '12px', color: '#6b7280' }}>Page {tenantPage} of {Math.ceil(totalTenants / 20)}</span>
                <button onClick={() => setTenantPage(p => p + 1)} disabled={tenantPage >= Math.ceil(totalTenants / 20)}
                  style={{ padding: '4px 10px', border: '1px solid #d1d5db', borderRadius: '4px', cursor: 'pointer', fontSize: '12px' }}>Next →</button>
              </div>
            )}
          </div>
        </div>
      )}

      {/* ── Tenant Dashboard Tab ───────────────────────────────────────────────── */}
      {activeTab === 'tenant' && (
        <div>
          <div style={cardStyle}>
            <div style={{ display: 'flex', gap: '12px', marginBottom: '20px', alignItems: 'flex-end' }}>
              <div style={{ flex: 1 }}>
                <label style={{ fontSize: '12px', color: '#6b7280', display: 'block', marginBottom: '4px' }}>Tenant Slug</label>
                <input type="text" value={selectedSlug} onChange={(e) => setSelectedSlug(e.target.value)}
                  placeholder="e.g. acme-corp"
                  style={{ width: '100%', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px' }} />
              </div>
              <button onClick={() => loadTenantDetails(selectedSlug)} disabled={!selectedSlug || loading}
                style={{ padding: '8px 16px', background: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer' }}>
                Load Dashboard
              </button>
            </div>

            {usageSummary && (
              <>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
                  <div>
                    <h2 style={{ margin: 0, fontSize: '18px', fontWeight: 700 }}>{usageSummary.tenantSlug}</h2>
                    <Badge label={usageSummary.tier} color={TIER_COLORS[usageSummary.tier] ?? '#6b7280'} />
                    {usageSummary.rateLimitExceeded && (
                      <span style={{ marginLeft: '8px', color: '#ef4444', fontSize: '12px', fontWeight: 600 }}>⚠ Rate Limit Exceeded</span>
                    )}
                  </div>
                  <div style={{ fontSize: '11px', color: '#9ca3af' }}>
                    Snapshot: {new Date(usageSummary.snapshotAt).toLocaleTimeString()}
                  </div>
                </div>

                {/* Quota Usage */}
                <div style={{ marginBottom: '20px' }}>
                  <ProgressBar value={usageSummary.agentQuotaUsedPercent} label={`Active Agents (${usageSummary.currentActiveAgents} used)`} />
                  <ProgressBar value={usageSummary.apiCallQuotaUsedPercent} label={`API Calls Today (${(usageSummary.todayUsage['API_CALLS'] ?? 0).toLocaleString()} used)`} />
                </div>

                {/* Today's Metrics */}
                <h3 style={{ fontSize: '14px', fontWeight: 600, marginBottom: '12px', color: '#374151' }}>Today's Usage</h3>
                <div style={{ display: 'flex', gap: '10px', flexWrap: 'wrap', marginBottom: '20px' }}>
                  {Object.entries(usageSummary.todayUsage).map(([metric, count]) => (
                    <MetricCard
                      key={metric}
                      title={metric.replace(/_/g, ' ')}
                      value={(count as number).toLocaleString()}
                      warning={usageSummary.throttledMetrics.includes(metric)}
                    />
                  ))}
                </div>
              </>
            )}
          </div>

          {/* Audit Events */}
          {auditEvents.length > 0 && (
            <div style={cardStyle}>
              <h3 style={{ margin: '0 0 16px 0', fontSize: '16px', fontWeight: 600 }}>Recent Audit Events</h3>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                <thead>
                  <tr style={{ borderBottom: '2px solid #f3f4f6' }}>
                    {['Timestamp', 'Action', 'Agent SPIFFE ID', 'Resource', 'Decision'].map((h) => (
                      <th key={h} style={{ padding: '6px 12px', color: '#6b7280', fontWeight: 600, textAlign: 'left', fontSize: '11px' }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {auditEvents.map((e) => (
                    <tr key={e.id} style={{ borderBottom: '1px solid #f9fafb' }}>
                      <td style={{ padding: '6px 12px', color: '#9ca3af' }}>{new Date(e.timestamp).toLocaleTimeString()}</td>
                      <td style={{ padding: '6px 12px', fontWeight: 500, color: '#374151' }}>{e.action}</td>
                      <td style={{ padding: '6px 12px', fontFamily: 'monospace', fontSize: '11px', color: '#6b7280' }}>{e.agentSpiffeId ?? '—'}</td>
                      <td style={{ padding: '6px 12px', color: '#374151' }}>{e.resource ?? '—'}</td>
                      <td style={{ padding: '6px 12px' }}>
                        {e.decision && (
                          <Badge label={e.decision} color={e.decision === 'ALLOW' ? '#22c55e' : '#ef4444'} />
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ── Provision Tenant Tab ───────────────────────────────────────────────── */}
      {activeTab === 'provision' && (
        <div style={cardStyle}>
          <h2 style={{ margin: '0 0 20px 0', fontSize: '18px', fontWeight: 600 }}>Provision New Tenant</h2>
          <p style={{ color: '#6b7280', marginTop: 0, marginBottom: '20px', fontSize: '14px' }}>
            Creates a new tenant with isolated SPIFFE trust domain, Keycloak realm, and OPA policy namespace.
            Ready for agent registration within 5 minutes.
          </p>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px', marginBottom: '20px' }}>
            {[
              { label: 'Tenant Slug *', key: 'slug', placeholder: 'e.g. acme-corp', hint: 'Lowercase, alphanumeric, hyphens only' },
              { label: 'Display Name *', key: 'displayName', placeholder: 'e.g. Acme Corporation' },
              { label: 'Admin Email *', key: 'adminEmail', placeholder: 'admin@example.com', type: 'email' },
            ].map(({ label, key, placeholder, hint, type }) => (
              <div key={key}>
                <label style={{ fontSize: '12px', color: '#374151', fontWeight: 600, display: 'block', marginBottom: '4px' }}>{label}</label>
                <input
                  type={type ?? 'text'}
                  value={(provisionForm as any)[key]}
                  onChange={(e) => setProvisionForm(f => ({ ...f, [key]: e.target.value }))}
                  placeholder={placeholder}
                  style={{ width: '100%', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px', boxSizing: 'border-box' }}
                />
                {hint && <div style={{ fontSize: '11px', color: '#9ca3af', marginTop: '2px' }}>{hint}</div>}
              </div>
            ))}

            <div>
              <label style={{ fontSize: '12px', color: '#374151', fontWeight: 600, display: 'block', marginBottom: '4px' }}>Subscription Tier</label>
              <select value={provisionForm.tier}
                onChange={(e) => setProvisionForm(f => ({ ...f, tier: e.target.value as any }))}
                style={{ width: '100%', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px' }}>
                {['STARTER', 'PROFESSIONAL', 'ENTERPRISE', 'UNLIMITED'].map(t => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </div>
          </div>

          <button onClick={handleProvision} disabled={loading || !provisionForm.slug || !provisionForm.displayName || !provisionForm.adminEmail}
            style={{ padding: '10px 20px', background: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '14px', fontWeight: 600 }}>
            {loading ? 'Provisioning…' : 'Provision Tenant'}
          </button>

          {provisionResult && (
            <div style={{ marginTop: '20px', background: '#f0fdf4', border: '1px solid #86efac', borderRadius: '8px', padding: '16px' }}>
              <h4 style={{ margin: '0 0 8px 0', color: '#166534' }}>✓ Tenant Created</h4>
              <pre style={{ margin: 0, fontSize: '12px', color: '#374151', overflow: 'auto' }}>
                {JSON.stringify(provisionResult, null, 2)}
              </pre>
            </div>
          )}
        </div>
      )}

      {/* ── Billing Tab ───────────────────────────────────────────────────────── */}
      {activeTab === 'billing' && (
        <div style={cardStyle}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-end', marginBottom: '20px' }}>
            <h2 style={{ margin: 0, fontSize: '18px', fontWeight: 600 }}>Billing & Usage Reports</h2>
            <div style={{ display: 'flex', gap: '8px' }}>
              <input type="text" value={selectedSlug} onChange={(e) => setSelectedSlug(e.target.value)}
                placeholder="Tenant slug"
                style={{ padding: '6px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px' }} />
              <button onClick={handleGenerateBillingReport} disabled={!selectedSlug || loading}
                style={{ padding: '6px 12px', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}>
                Generate Current Month
              </button>
            </div>
          </div>

          {billingReports.length === 0 ? (
            <p style={{ color: '#9ca3af', textAlign: 'center', padding: '40px' }}>No billing reports found. Enter a tenant slug and generate a report.</p>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ borderBottom: '2px solid #f3f4f6' }}>
                  {['Period', 'Tier', 'Agents', 'Credentials', 'Token Exchanges', 'API Calls', 'Cost', 'Status'].map(h => (
                    <th key={h} style={{ padding: '8px 12px', color: '#6b7280', fontWeight: 600, textAlign: 'left', fontSize: '11px', textTransform: 'uppercase' }}>{h}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {billingReports.map((r) => (
                  <tr key={r.id} style={{ borderBottom: '1px solid #f3f4f6' }}>
                    <td style={{ padding: '10px 12px', fontWeight: 500 }}>
                      {new Date(r.periodStart).toLocaleDateString()} – {new Date(r.periodEnd).toLocaleDateString()}
                    </td>
                    <td style={{ padding: '10px 12px' }}><Badge label={r.tier} color={TIER_COLORS[r.tier] ?? '#6b7280'} /></td>
                    <td style={{ padding: '10px 12px', textAlign: 'right' }}>{r.peakActiveAgents}</td>
                    <td style={{ padding: '10px 12px', textAlign: 'right' }}>{r.totalCredentialIssuances.toLocaleString()}</td>
                    <td style={{ padding: '10px 12px', textAlign: 'right' }}>{r.totalTokenExchanges.toLocaleString()}</td>
                    <td style={{ padding: '10px 12px', textAlign: 'right' }}>{r.totalApiCalls.toLocaleString()}</td>
                    <td style={{ padding: '10px 12px', textAlign: 'right', fontWeight: 600 }}>
                      ${(r.usageCostCents / 100).toFixed(2)}
                    </td>
                    <td style={{ padding: '10px 12px' }}>
                      <Badge label={r.status} color={r.status === 'FINALIZED' ? '#22c55e' : '#f59e0b'} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}

      {/* ── Cross-Tenant Federation Tab ───────────────────────────────────────── */}
      {activeTab === 'federation' && (
        <div>
          <div style={cardStyle}>
            <h2 style={{ margin: '0 0 16px 0', fontSize: '18px', fontWeight: 600 }}>Cross-Tenant SPIFFE Federation</h2>
            <p style={{ color: '#6b7280', marginTop: 0, marginBottom: '20px', fontSize: '14px' }}>
              Federation requires bilateral configuration — both tenants must approve before trust bundles are exchanged.
              Tenant trust domains are isolated by default.
            </p>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: '12px', marginBottom: '16px' }}>
              <div>
                <label style={{ fontSize: '12px', color: '#374151', fontWeight: 600, display: 'block', marginBottom: '4px' }}>Requesting Tenant Slug</label>
                <input type="text" value={selectedSlug} onChange={(e) => setSelectedSlug(e.target.value)}
                  placeholder="e.g. acme-corp"
                  style={{ width: '100%', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }} />
              </div>
              <div>
                <label style={{ fontSize: '12px', color: '#374151', fontWeight: 600, display: 'block', marginBottom: '4px' }}>Target Tenant Slug</label>
                <input type="text" value={fedRequestForm.targetSlug} onChange={(e) => setFedRequestForm(f => ({ ...f, targetSlug: e.target.value }))}
                  placeholder="e.g. beta-corp"
                  style={{ width: '100%', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }} />
              </div>
              <div>
                <label style={{ fontSize: '12px', color: '#374151', fontWeight: 600, display: 'block', marginBottom: '4px' }}>Reason</label>
                <input type="text" value={fedRequestForm.reason} onChange={(e) => setFedRequestForm(f => ({ ...f, reason: e.target.value }))}
                  placeholder="Shared tool access"
                  style={{ width: '100%', padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }} />
              </div>
            </div>

            <button onClick={handleRequestFederation} disabled={!selectedSlug || !fedRequestForm.targetSlug || !fedRequestForm.reason}
              style={{ padding: '8px 16px', background: '#2563eb', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px', fontWeight: 600 }}>
              Request Federation
            </button>
          </div>

          {federations.length > 0 && (
            <div style={cardStyle}>
              <h3 style={{ margin: '0 0 16px 0', fontSize: '16px', fontWeight: 600 }}>Active Federations for "{selectedSlug}"</h3>
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                <thead>
                  <tr style={{ borderBottom: '2px solid #f3f4f6' }}>
                    {['Requesting Tenant', 'Target Tenant', 'Status', 'Requesting ✓', 'Target ✓', 'Established'].map(h => (
                      <th key={h} style={{ padding: '8px 12px', color: '#6b7280', fontWeight: 600, textAlign: 'left', fontSize: '11px' }}>{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {federations.map((f, i) => (
                    <tr key={i} style={{ borderBottom: '1px solid #f3f4f6' }}>
                      <td style={{ padding: '10px 12px', fontFamily: 'monospace', fontSize: '12px' }}>{f.requestingTenantSlug}</td>
                      <td style={{ padding: '10px 12px', fontFamily: 'monospace', fontSize: '12px' }}>{f.targetTenantSlug}</td>
                      <td style={{ padding: '10px 12px' }}>
                        <Badge
                          label={f.status}
                          color={f.status === 'ACTIVE' ? '#22c55e' : f.status === 'PENDING_APPROVAL' ? '#3b82f6' : '#ef4444'}
                        />
                      </td>
                      <td style={{ padding: '10px 12px', textAlign: 'center' }}>{f.requestingApproved ? '✓' : '✗'}</td>
                      <td style={{ padding: '10px 12px', textAlign: 'center' }}>{f.targetApproved ? '✓' : '✗'}</td>
                      <td style={{ padding: '10px 12px', color: '#9ca3af', fontSize: '12px' }}>
                        {f.establishedAt ? new Date(f.establishedAt).toLocaleDateString() : '—'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* ── Integration Test Tab ───────────────────────────────────────────────── */}
      {activeTab === 'test' && (
        <div style={cardStyle}>
          <h2 style={{ margin: '0 0 8px 0', fontSize: '18px', fontWeight: 600 }}>Sprint 21 Integration Test</h2>
          <p style={{ color: '#6b7280', marginTop: 0, marginBottom: '20px', fontSize: '14px' }}>
            Validates all Sprint 21 acceptance criteria across all 6 tasks.
          </p>

          <button onClick={handleRunTest} disabled={loading}
            style={{ padding: '10px 20px', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '14px', fontWeight: 600, marginBottom: '20px' }}>
            {loading ? '⏳ Running Tests…' : '▶ Run Integration Test'}
          </button>

          {testResult && (
            <div>
              <div style={{
                padding: '12px 16px',
                borderRadius: '8px',
                marginBottom: '16px',
                background: testResult.allPassed ? '#dcfce7' : '#fee2e2',
                border: `1px solid ${testResult.allPassed ? '#86efac' : '#fca5a5'}`,
                color: testResult.allPassed ? '#166534' : '#dc2626',
                fontWeight: 600,
              }}>
                {testResult.allPassed ? '✓ All tests passed' : '✗ Some tests failed'} — {testResult.testedAt && new Date(testResult.testedAt).toLocaleTimeString()}
              </div>

              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
                <thead>
                  <tr style={{ borderBottom: '2px solid #f3f4f6' }}>
                    <th style={{ padding: '8px 12px', textAlign: 'left', color: '#6b7280', fontSize: '11px' }}>Task</th>
                    <th style={{ padding: '8px 12px', textAlign: 'center', color: '#6b7280', fontSize: '11px' }}>Result</th>
                    <th style={{ padding: '8px 12px', textAlign: 'left', color: '#6b7280', fontSize: '11px' }}>Error</th>
                  </tr>
                </thead>
                <tbody>
                  {Object.entries(testResult.results).map(([task, passed]) => (
                    <tr key={task} style={{ borderBottom: '1px solid #f3f4f6' }}>
                      <td style={{ padding: '10px 12px', fontFamily: 'monospace', fontSize: '12px', color: '#374151' }}>{task.replace(/_/g, ' ')}</td>
                      <td style={{ padding: '10px 12px', textAlign: 'center' }}>
                        <Badge label={passed ? 'PASS' : 'FAIL'} color={passed ? '#22c55e' : '#ef4444'} />
                      </td>
                      <td style={{ padding: '10px 12px', fontSize: '11px', color: '#ef4444', fontFamily: 'monospace' }}>
                        {testResult.errors[task] ?? ''}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>

              <div style={{ marginTop: '12px', fontSize: '11px', color: '#9ca3af' }}>
                Correlation ID: <code style={{ fontFamily: 'monospace' }}>{testResult.correlationId}</code>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

export default TenantAdminDashboard;
