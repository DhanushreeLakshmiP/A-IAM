import React, { useEffect, useState, useCallback } from 'react';
import { api } from '../api';

/**
 * FederationDashboard — Sprint 20, Task 20.6
 *
 * Federation admin console providing:
 * - Overview metrics: total/active federations, cross-domain exchanges, HTTP signatures
 * - Trust relationship table with status, trust level, bundle freshness
 * - Federated agent visibility (cross-domain agents and their access patterns)
 * - Cross-domain analytics: policy decisions by trust level
 * - Actions: establish federation, refresh bundle, suspend/revoke
 * - Integration test runner for Sprint 20 acceptance criteria validation
 *
 * Per Task 20.6 acceptance criteria:
 * - "UI shows trust relationships"
 * - "Federated agent visibility"
 * - "Cross-domain analytics"
 */

// ─── Types ────────────────────────────────────────────────────────────────────

interface FederationStats {
  totalFederations: number;
  activeFederations: number;
  pendingFederations: number;
  crossDomainExchangesLast24h: number;
  uniqueFederatedAgentsLast24h: number;
  crossDomainPolicyDecisionsLast24h: number;
  crossDomainDenialsLast24h: number;
  httpSigVerificationsLast24h: number;
  httpSigVerificationFailuresLast24h: number;
  trustBundleRefreshesLast24h: number;
}

interface FederationTrustDomain {
  id: string;
  trustDomain: string;
  organizationName: string;
  bundleEndpointUrl: string;
  bundleEndpointProfile: string;
  trustLevel: 'FULL' | 'PARTIAL' | 'RESTRICTED' | 'UNTRUSTED';
  status: 'ACTIVE' | 'PENDING' | 'SUSPENDED' | 'REVOKED' | 'ERROR';
  interOrgAgreementRef?: string;
  allowedPaths: string[];
  maxCrossDomainDelegationDepth: number;
  bundleFingerprint?: string;
  bundleLastRefreshedAt?: string;
  bundleExpiresAt?: string;
  createdAt: string;
  updatedAt: string;
}

interface FederatedAgent {
  spiffeId: string;
  trustDomain: string;
  organizationName: string;
  trustLevel: string;
  lastSeenAt: string;
  crossDomainExchangeCount: number;
  currentScopes?: string[];
}

interface IntegrationTestResult {
  success: boolean;
  steps: Array<{
    step: string;
    success: boolean;
    durationMs: number;
    details?: Record<string, unknown>;
    error?: string;
  }>;
  totalDurationMs: number;
  correlationId: string;
  crossDomainChainId: string;
}

// ─── Main Component ───────────────────────────────────────────────────────────

export function FederationDashboard() {
  const [stats, setStats] = useState<FederationStats | null>(null);
  const [federations, setFederations] = useState<FederationTrustDomain[]>([]);
  const [federatedAgents, setFederatedAgents] = useState<FederatedAgent[]>([]);
  const [activeTab, setActiveTab] = useState<'overview' | 'trust-domains' | 'agents' | 'analytics'>('overview');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [testResult, setTestResult] = useState<IntegrationTestResult | null>(null);
  const [testRunning, setTestRunning] = useState(false);
  const [showEstablishForm, setShowEstablishForm] = useState(false);
  const [policyStats, setPolicyStats] = useState<{ total: number; allows: number; denials: number; byTrustLevel: Record<string, number> } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionSuccess, setActionSuccess] = useState<string | null>(null);
  const [pendingSuspend, setPendingSuspend] = useState<string | null>(null);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statsRes, federationsRes, agentsRes, policyRes] = await Promise.all([
        api.get('/federation/admin/stats'),
        api.get('/federation/trust-domains?limit=50'),
        api.get('/federation/admin/federated-agents?limit=50'),
        api.get('/federation/policy/stats'),
      ]);
      setStats(statsRes.data);
      setFederations(federationsRes.data.data || []);
      setFederatedAgents(agentsRes.data.data || []);
      setPolicyStats(policyRes.data);
    } catch (err: any) {
      setError(err?.response?.data?.message || 'Failed to load federation data');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleRunIntegrationTest = async () => {
    setTestRunning(true);
    setTestResult(null);
    try {
      const res = await api.post('/federation/integration-test', {});
      setTestResult(res.data);
    } catch (err: any) {
      setTestResult({
        success: false,
        steps: [],
        totalDurationMs: 0,
        correlationId: '',
        crossDomainChainId: '',
      });
    } finally {
      setTestRunning(false);
    }
  };

  const handleRefreshBundle = async (trustDomain: string) => {
    setActionError(null);
    setActionSuccess(null);
    try {
      await api.post(`/federation/trust-domains/${encodeURIComponent(trustDomain)}/refresh`, {});
      setActionSuccess(`Bundle refreshed for ${trustDomain}`);
      await loadData();
    } catch (err: any) {
      setActionError(`Failed to refresh bundle for ${trustDomain}: ${err.message}`);
    }
  };

  const handleSuspend = async (trustDomain: string) => {
    setPendingSuspend(trustDomain);
  };

  const confirmSuspend = async () => {
    if (!pendingSuspend) return;
    const trustDomain = pendingSuspend;
    setPendingSuspend(null);
    setActionError(null);
    setActionSuccess(null);
    try {
      await api.patch(`/federation/trust-domains/${encodeURIComponent(trustDomain)}/status`, { status: 'SUSPENDED' });
      setActionSuccess(`Federation with ${trustDomain} suspended`);
      await loadData();
    } catch (err: any) {
      setActionError(`Failed to suspend ${trustDomain}: ${err.message}`);
    }
  };

  if (loading) {
    return (
      <div style={{ padding: '40px', textAlign: 'center', color: '#666' }}>
        Loading federation data...
      </div>
    );
  }

  if (error) {
    return (
      <div style={{ padding: '24px' }}>
        <div style={{ background: '#fee2e2', border: '1px solid #fca5a5', borderRadius: '8px', padding: '16px', color: '#991b1b' }}>
          {error}
        </div>
        <button
          onClick={loadData}
          style={{ marginTop: '12px', padding: '8px 16px', background: '#3b82f6', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer' }}
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div style={{ padding: '0' }}>
      {/* Header */}
      <div style={{ marginBottom: '24px' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
          <div>
            <h2 style={{ fontSize: '20px', fontWeight: 700, color: '#111827', margin: '0 0 4px 0' }}>
              Cross-Organizational Federation
            </h2>
            <p style={{ fontSize: '14px', color: '#6b7280', margin: 0 }}>
              Multi-SPIRE trust domain management — AIMS Layers 3, 5, 6, 7, 8
            </p>
          </div>
          <div style={{ display: 'flex', gap: '8px' }}>
            <button
              onClick={loadData}
              style={{ padding: '8px 14px', background: '#f3f4f6', color: '#374151', border: '1px solid #d1d5db', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}
            >
              Refresh
            </button>
            <button
              onClick={() => setShowEstablishForm(true)}
              style={{ padding: '8px 14px', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px', fontWeight: 600 }}
            >
              + Establish Federation
            </button>
            <button
              onClick={handleRunIntegrationTest}
              disabled={testRunning}
              style={{ padding: '8px 14px', background: testRunning ? '#9ca3af' : '#059669', color: '#fff', border: 'none', borderRadius: '6px', cursor: testRunning ? 'not-allowed' : 'pointer', fontSize: '13px', fontWeight: 600 }}
            >
              {testRunning ? 'Running Test...' : 'Run Integration Test'}
            </button>
          </div>
        </div>
      </div>

      {/* Action Feedback */}
      {actionError && (
        <div style={{ marginBottom: '16px', background: '#fee2e2', border: '1px solid #fca5a5', borderRadius: '8px', padding: '12px 16px', color: '#991b1b', display: 'flex', justifyContent: 'space-between' }}>
          <span>{actionError}</span>
          <button onClick={() => setActionError(null)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#991b1b', fontSize: '14px' }}>✕</button>
        </div>
      )}
      {actionSuccess && (
        <div style={{ marginBottom: '16px', background: '#dcfce7', border: '1px solid #86efac', borderRadius: '8px', padding: '12px 16px', color: '#166534', display: 'flex', justifyContent: 'space-between' }}>
          <span>{actionSuccess}</span>
          <button onClick={() => setActionSuccess(null)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#166534', fontSize: '14px' }}>✕</button>
        </div>
      )}

      {/* Suspend Confirmation */}
      {pendingSuspend && (
        <div style={{ marginBottom: '16px', background: '#fef3c7', border: '1px solid #fcd34d', borderRadius: '8px', padding: '12px 16px' }}>
          <span style={{ color: '#92400e', fontWeight: 500 }}>
            Suspend federation with <strong>{pendingSuspend}</strong>? This will halt all cross-domain token exchanges.
          </span>
          <div style={{ display: 'flex', gap: '8px', marginTop: '10px' }}>
            <button
              onClick={confirmSuspend}
              style={{ padding: '5px 14px', background: '#d97706', color: '#fff', border: 'none', borderRadius: '5px', cursor: 'pointer', fontSize: '13px', fontWeight: 600 }}
            >
              Confirm Suspend
            </button>
            <button
              onClick={() => setPendingSuspend(null)}
              style={{ padding: '5px 14px', background: '#f3f4f6', color: '#374151', border: '1px solid #d1d5db', borderRadius: '5px', cursor: 'pointer', fontSize: '13px' }}
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* Integration Test Result */}
      {testResult && (
        <div style={{ marginBottom: '20px', background: testResult.success ? '#f0fdf4' : '#fef2f2', border: `1px solid ${testResult.success ? '#86efac' : '#fca5a5'}`, borderRadius: '8px', padding: '16px' }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '12px' }}>
            <span style={{ fontWeight: 700, fontSize: '15px', color: testResult.success ? '#15803d' : '#b91c1c' }}>
              {testResult.success ? '✓ Sprint 20 Integration Test PASSED' : '✗ Sprint 20 Integration Test FAILED'}
            </span>
            <span style={{ fontSize: '12px', color: '#6b7280' }}>
              {testResult.totalDurationMs}ms | {testResult.steps.filter(s => s.success).length}/{testResult.steps.length} steps
            </span>
          </div>
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px' }}>
            {testResult.steps.map((step) => (
              <div
                key={step.step}
                style={{
                  padding: '4px 10px',
                  borderRadius: '12px',
                  fontSize: '12px',
                  background: step.success ? '#dcfce7' : '#fee2e2',
                  color: step.success ? '#166534' : '#991b1b',
                  border: `1px solid ${step.success ? '#86efac' : '#fca5a5'}`,
                }}
              >
                {step.success ? '✓' : '✗'} {step.step.replace(/_/g, ' ')} ({step.durationMs}ms)
              </div>
            ))}
          </div>
          {testResult.correlationId && (
            <div style={{ marginTop: '8px', fontSize: '11px', color: '#6b7280' }}>
              correlationId: {testResult.correlationId} | chainId: {testResult.crossDomainChainId}
            </div>
          )}
        </div>
      )}

      {/* Stats Cards */}
      {stats && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '12px', marginBottom: '24px' }}>
          <StatCard label="Total Federations" value={stats.totalFederations} sub={`${stats.activeFederations} active`} color="#7c3aed" />
          <StatCard label="Cross-Domain Exchanges" value={stats.crossDomainExchangesLast24h} sub="last 24h" color="#0891b2" />
          <StatCard label="Federated Agents" value={stats.uniqueFederatedAgentsLast24h} sub="unique last 24h" color="#059669" />
          <StatCard label="Policy Decisions" value={stats.crossDomainPolicyDecisionsLast24h} sub={`${stats.crossDomainDenialsLast24h} denials`} color="#d97706" />
          <StatCard label="HTTP Sig Verifications" value={stats.httpSigVerificationsLast24h} sub={`${stats.httpSigVerificationFailuresLast24h} failed`} color="#dc2626" />
        </div>
      )}

      {/* Navigation Tabs */}
      <div style={{ borderBottom: '1px solid #e5e7eb', marginBottom: '20px', display: 'flex', gap: '0' }}>
        {(['overview', 'trust-domains', 'agents', 'analytics'] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            style={{
              padding: '10px 20px',
              background: 'none',
              border: 'none',
              borderBottom: activeTab === tab ? '2px solid #7c3aed' : '2px solid transparent',
              color: activeTab === tab ? '#7c3aed' : '#6b7280',
              cursor: 'pointer',
              fontWeight: activeTab === tab ? 600 : 400,
              fontSize: '14px',
            }}
          >
            {tab === 'trust-domains' ? 'Trust Domains' : tab === 'agents' ? 'Federated Agents' : tab.charAt(0).toUpperCase() + tab.slice(1)}
          </button>
        ))}
      </div>

      {/* Overview Tab */}
      {activeTab === 'overview' && (
        <div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
            {/* Trust Level Distribution */}
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '20px' }}>
              <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#374151', marginBottom: '16px' }}>
                Trust Level Distribution
              </h3>
              {federations.length === 0 ? (
                <p style={{ color: '#9ca3af', fontSize: '14px' }}>No federations configured</p>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
                  {(['FULL', 'PARTIAL', 'RESTRICTED', 'UNTRUSTED'] as const).map((level) => {
                    const count = federations.filter(f => f.trustLevel === level).length;
                    const pct = federations.length > 0 ? (count / federations.length) * 100 : 0;
                    return (
                      <div key={level}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                          <span style={{ fontSize: '13px', color: '#374151' }}>{level}</span>
                          <span style={{ fontSize: '13px', color: '#6b7280' }}>{count}</span>
                        </div>
                        <div style={{ height: '6px', background: '#f3f4f6', borderRadius: '3px' }}>
                          <div style={{ height: '100%', borderRadius: '3px', width: `${pct}%`, background: getTrustLevelColor(level) }} />
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>

            {/* Bundle Health */}
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '20px' }}>
              <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#374151', marginBottom: '16px' }}>
                Trust Bundle Health
              </h3>
              {federations.length === 0 ? (
                <p style={{ color: '#9ca3af', fontSize: '14px' }}>No federations configured</p>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: '12px' }}>
                  {federations.slice(0, 5).map((fed) => {
                    const bundleAge = fed.bundleLastRefreshedAt
                      ? Math.floor((Date.now() - new Date(fed.bundleLastRefreshedAt).getTime()) / 1000 / 60)
                      : null;
                    const bundleExpired = fed.bundleExpiresAt && new Date(fed.bundleExpiresAt) < new Date();
                    return (
                      <div key={fed.id} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <div>
                          <div style={{ fontSize: '13px', fontWeight: 600, color: '#374151' }}>{fed.organizationName}</div>
                          <div style={{ fontSize: '11px', color: '#6b7280' }}>{fed.trustDomain}</div>
                        </div>
                        <div style={{ textAlign: 'right' }}>
                          {bundleExpired ? (
                            <span style={{ fontSize: '12px', color: '#dc2626', fontWeight: 600 }}>EXPIRED</span>
                          ) : bundleAge !== null ? (
                            <span style={{ fontSize: '12px', color: bundleAge > 60 ? '#d97706' : '#059669' }}>
                              {bundleAge}m ago
                            </span>
                          ) : (
                            <span style={{ fontSize: '12px', color: '#9ca3af' }}>Never refreshed</span>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          </div>

          {/* AIMS Layers reference */}
          <div style={{ marginTop: '20px', background: '#f8fafc', border: '1px solid #e2e8f0', borderRadius: '8px', padding: '20px' }}>
            <h3 style={{ fontSize: '14px', fontWeight: 600, color: '#374151', marginBottom: '12px' }}>
              AIMS Alignment — Sprint 20 Coverage
            </h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '12px' }}>
              {[
                { layer: 'L3: Attestation', feature: 'SPIRE Trust Bundle Exchange', task: '20.1', status: 'active' },
                { layer: 'L5: Authentication', feature: 'HTTP Message Signatures (WIMSE)', task: '20.5', status: 'active' },
                { layer: 'L6: Authorization', feature: 'Cross-Domain OAuth Chaining', task: '20.2', status: 'active' },
                { layer: 'L7: Observability', feature: 'Cross-Domain Audit Chain', task: '20.4', status: 'active' },
                { layer: 'L8: Policy', feature: 'Federated Policy Engine', task: '20.3', status: 'active' },
              ].map((item) => (
                <div key={item.task} style={{ background: '#fff', border: '1px solid #e2e8f0', borderRadius: '6px', padding: '12px' }}>
                  <div style={{ fontSize: '11px', color: '#7c3aed', fontWeight: 600, marginBottom: '4px' }}>{item.layer}</div>
                  <div style={{ fontSize: '12px', color: '#374151', fontWeight: 500, marginBottom: '4px' }}>{item.feature}</div>
                  <div style={{ fontSize: '11px', color: '#6b7280' }}>Task {item.task}</div>
                  <div style={{ marginTop: '6px', display: 'inline-block', padding: '2px 8px', background: '#dcfce7', color: '#166534', borderRadius: '10px', fontSize: '10px', fontWeight: 600 }}>
                    IMPLEMENTED
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* Trust Domains Tab */}
      {activeTab === 'trust-domains' && (
        <div>
          {federations.length === 0 ? (
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '40px', textAlign: 'center', color: '#9ca3af' }}>
              <div style={{ fontSize: '48px', marginBottom: '12px' }}>🏛️</div>
              <div style={{ fontSize: '16px', fontWeight: 600, marginBottom: '8px', color: '#374151' }}>No federation trust domains configured</div>
              <div style={{ fontSize: '14px', marginBottom: '16px' }}>Establish a federation to enable cross-organizational agent access</div>
              <button
                onClick={() => setShowEstablishForm(true)}
                style={{ padding: '8px 16px', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontWeight: 600 }}
              >
                Establish First Federation
              </button>
            </div>
          ) : (
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', overflow: 'hidden' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                <thead style={{ background: '#f9fafb' }}>
                  <tr>
                    {['Organization', 'Trust Domain', 'Trust Level', 'Status', 'Bundle', 'Paths', 'Actions'].map((h) => (
                      <th key={h} style={{ padding: '10px 16px', textAlign: 'left', fontSize: '12px', fontWeight: 600, color: '#6b7280', borderBottom: '1px solid #e5e7eb' }}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {federations.map((fed, idx) => (
                    <tr key={fed.id} style={{ background: idx % 2 === 0 ? '#fff' : '#f9fafb' }}>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <div style={{ fontWeight: 600, fontSize: '13px', color: '#111827' }}>{fed.organizationName}</div>
                        {fed.interOrgAgreementRef && (
                          <div style={{ fontSize: '11px', color: '#6b7280' }}>Ref: {fed.interOrgAgreementRef}</div>
                        )}
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <code style={{ fontSize: '12px', background: '#f3f4f6', padding: '2px 6px', borderRadius: '4px' }}>
                          {fed.trustDomain}
                        </code>
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <TrustLevelBadge level={fed.trustLevel} />
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <StatusBadge status={fed.status} />
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        {fed.bundleFingerprint ? (
                          <div>
                            <div style={{ fontSize: '11px', color: '#374151', fontFamily: 'monospace' }}>
                              {fed.bundleFingerprint.slice(0, 12)}...
                            </div>
                            {fed.bundleLastRefreshedAt && (
                              <div style={{ fontSize: '10px', color: '#6b7280' }}>
                                {new Date(fed.bundleLastRefreshedAt).toLocaleDateString()}
                              </div>
                            )}
                          </div>
                        ) : (
                          <span style={{ fontSize: '12px', color: '#9ca3af' }}>Not fetched</span>
                        )}
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        {fed.allowedPaths.length === 0 ? (
                          <span style={{ fontSize: '11px', color: '#9ca3af' }}>All paths</span>
                        ) : (
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                            {fed.allowedPaths.map((p) => (
                              <code key={p} style={{ fontSize: '10px', background: '#ede9fe', color: '#7c3aed', padding: '1px 4px', borderRadius: '3px' }}>{p}</code>
                            ))}
                          </div>
                        )}
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <div style={{ display: 'flex', gap: '6px' }}>
                          <button
                            onClick={() => handleRefreshBundle(fed.trustDomain)}
                            style={{ padding: '4px 8px', fontSize: '11px', background: '#ede9fe', color: '#7c3aed', border: 'none', borderRadius: '4px', cursor: 'pointer' }}
                          >
                            Refresh
                          </button>
                          {fed.status === 'ACTIVE' && (
                            <button
                              onClick={() => handleSuspend(fed.trustDomain)}
                              style={{ padding: '4px 8px', fontSize: '11px', background: '#fef3c7', color: '#92400e', border: 'none', borderRadius: '4px', cursor: 'pointer' }}
                            >
                              Suspend
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

      {/* Federated Agents Tab */}
      {activeTab === 'agents' && (
        <div>
          {federatedAgents.length === 0 ? (
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '40px', textAlign: 'center', color: '#9ca3af' }}>
              <div style={{ fontSize: '48px', marginBottom: '12px' }}>🤖</div>
              <div style={{ fontSize: '16px', fontWeight: 600, marginBottom: '8px', color: '#374151' }}>No federated agents seen yet</div>
              <div style={{ fontSize: '14px' }}>Federated agents appear here after their first cross-domain token exchange</div>
            </div>
          ) : (
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', overflow: 'hidden' }}>
              <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                <thead style={{ background: '#f9fafb' }}>
                  <tr>
                    {['SPIFFE ID', 'Organization', 'Trust Level', 'Last Seen', 'Exchanges', 'Current Scopes'].map((h) => (
                      <th key={h} style={{ padding: '10px 16px', textAlign: 'left', fontSize: '12px', fontWeight: 600, color: '#6b7280', borderBottom: '1px solid #e5e7eb' }}>
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {federatedAgents.map((agent, idx) => (
                    <tr key={agent.spiffeId} style={{ background: idx % 2 === 0 ? '#fff' : '#f9fafb' }}>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <code style={{ fontSize: '11px', color: '#374151', wordBreak: 'break-all' }}>
                          {agent.spiffeId}
                        </code>
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <div style={{ fontWeight: 600, fontSize: '13px' }}>{agent.organizationName}</div>
                        <div style={{ fontSize: '11px', color: '#6b7280' }}>{agent.trustDomain}</div>
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        <TrustLevelBadge level={agent.trustLevel as any} />
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6', fontSize: '12px', color: '#374151' }}>
                        {new Date(agent.lastSeenAt).toLocaleString()}
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6', textAlign: 'center' }}>
                        <span style={{ fontWeight: 700, fontSize: '14px', color: '#374151' }}>{agent.crossDomainExchangeCount}</span>
                      </td>
                      <td style={{ padding: '12px 16px', borderBottom: '1px solid #f3f4f6' }}>
                        {agent.currentScopes && agent.currentScopes.length > 0 ? (
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px' }}>
                            {agent.currentScopes.slice(0, 3).map((s) => (
                              <code key={s} style={{ fontSize: '10px', background: '#f3f4f6', color: '#374151', padding: '1px 4px', borderRadius: '3px' }}>{s}</code>
                            ))}
                            {agent.currentScopes.length > 3 && (
                              <span style={{ fontSize: '10px', color: '#6b7280' }}>+{agent.currentScopes.length - 3}</span>
                            )}
                          </div>
                        ) : (
                          <span style={{ fontSize: '12px', color: '#9ca3af' }}>None</span>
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

      {/* Analytics Tab */}
      {activeTab === 'analytics' && policyStats && (
        <div>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '20px' }}>
            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '20px' }}>
              <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#374151', marginBottom: '16px' }}>Cross-Domain Policy Decisions (24h)</h3>
              <div style={{ display: 'flex', gap: '20px', marginBottom: '20px' }}>
                <div style={{ textAlign: 'center' }}>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#059669' }}>{policyStats.allows}</div>
                  <div style={{ fontSize: '12px', color: '#6b7280' }}>Allowed</div>
                </div>
                <div style={{ textAlign: 'center' }}>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#dc2626' }}>{policyStats.denials}</div>
                  <div style={{ fontSize: '12px', color: '#6b7280' }}>Denied</div>
                </div>
                <div style={{ textAlign: 'center' }}>
                  <div style={{ fontSize: '28px', fontWeight: 700, color: '#374151' }}>{policyStats.total}</div>
                  <div style={{ fontSize: '12px', color: '#6b7280' }}>Total</div>
                </div>
              </div>
              <div>
                <div style={{ fontSize: '13px', fontWeight: 600, color: '#374151', marginBottom: '8px' }}>By Trust Level</div>
                {Object.entries(policyStats.byTrustLevel).map(([level, count]) => (
                  <div key={level} style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid #f3f4f6' }}>
                    <TrustLevelBadge level={level as any} />
                    <span style={{ fontSize: '13px', fontWeight: 600, color: '#374151' }}>{count}</span>
                  </div>
                ))}
              </div>
            </div>

            <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '20px' }}>
              <h3 style={{ fontSize: '15px', fontWeight: 600, color: '#374151', marginBottom: '16px' }}>HTTP Message Signatures (24h)</h3>
              {stats && (
                <div>
                  <div style={{ display: 'flex', gap: '20px', marginBottom: '16px' }}>
                    <div style={{ textAlign: 'center' }}>
                      <div style={{ fontSize: '28px', fontWeight: 700, color: '#059669' }}>
                        {stats.httpSigVerificationsLast24h - stats.httpSigVerificationFailuresLast24h}
                      </div>
                      <div style={{ fontSize: '12px', color: '#6b7280' }}>Verified</div>
                    </div>
                    <div style={{ textAlign: 'center' }}>
                      <div style={{ fontSize: '28px', fontWeight: 700, color: '#dc2626' }}>{stats.httpSigVerificationFailuresLast24h}</div>
                      <div style={{ fontSize: '12px', color: '#6b7280' }}>Failed</div>
                    </div>
                    <div style={{ textAlign: 'center' }}>
                      <div style={{ fontSize: '28px', fontWeight: 700, color: '#374151' }}>{stats.httpSigVerificationsLast24h}</div>
                      <div style={{ fontSize: '12px', color: '#6b7280' }}>Total</div>
                    </div>
                  </div>
                  <div style={{ padding: '12px', background: '#f8fafc', borderRadius: '6px', fontSize: '12px', color: '#374151' }}>
                    <strong>RFC 9421 HTTP Message Signatures</strong> provide end-to-end
                    application-layer authentication that survives TLS termination at
                    domain boundaries. Per WIMSE specification (Task 20.5).
                  </div>
                  <div style={{ marginTop: '12px', padding: '12px', background: '#f0fdf4', borderRadius: '6px', fontSize: '12px', color: '#166534' }}>
                    Bundle Refreshes (24h): <strong>{stats.trustBundleRefreshesLast24h}</strong>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Establish Federation Modal */}
      {showEstablishForm && (
        <EstablishFederationModal
          onClose={() => setShowEstablishForm(false)}
          onSuccess={() => { setShowEstablishForm(false); loadData(); }}
        />
      )}
    </div>
  );
}

// ─── Sub-Components ────────────────────────────────────────────────────────────

function StatCard({ label, value, sub, color }: { label: string; value: number; sub: string; color: string }) {
  return (
    <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: '8px', padding: '16px' }}>
      <div style={{ fontSize: '11px', fontWeight: 600, color: '#6b7280', textTransform: 'uppercase', letterSpacing: '0.05em', marginBottom: '8px' }}>
        {label}
      </div>
      <div style={{ fontSize: '28px', fontWeight: 700, color, lineHeight: 1 }}>
        {value.toLocaleString()}
      </div>
      <div style={{ fontSize: '11px', color: '#9ca3af', marginTop: '4px' }}>{sub}</div>
    </div>
  );
}

function TrustLevelBadge({ level }: { level: 'FULL' | 'PARTIAL' | 'RESTRICTED' | 'UNTRUSTED' }) {
  const styles: Record<string, { bg: string; color: string }> = {
    FULL: { bg: '#dcfce7', color: '#166534' },
    PARTIAL: { bg: '#dbeafe', color: '#1e40af' },
    RESTRICTED: { bg: '#fef3c7', color: '#92400e' },
    UNTRUSTED: { bg: '#fee2e2', color: '#991b1b' },
  };
  const s = styles[level] || styles.RESTRICTED;
  return (
    <span style={{ padding: '2px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 600, background: s.bg, color: s.color }}>
      {level}
    </span>
  );
}

function StatusBadge({ status }: { status: string }) {
  const styles: Record<string, { bg: string; color: string }> = {
    ACTIVE: { bg: '#dcfce7', color: '#166534' },
    PENDING: { bg: '#fef3c7', color: '#92400e' },
    SUSPENDED: { bg: '#fee2e2', color: '#991b1b' },
    REVOKED: { bg: '#f3f4f6', color: '#374151' },
    ERROR: { bg: '#fee2e2', color: '#991b1b' },
  };
  const s = styles[status] || styles.PENDING;
  return (
    <span style={{ padding: '2px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 600, background: s.bg, color: s.color }}>
      {status}
    </span>
  );
}

function getTrustLevelColor(level: string): string {
  const colors: Record<string, string> = {
    FULL: '#059669',
    PARTIAL: '#3b82f6',
    RESTRICTED: '#f59e0b',
    UNTRUSTED: '#ef4444',
  };
  return colors[level] || '#9ca3af';
}

function EstablishFederationModal({ onClose, onSuccess }: { onClose: () => void; onSuccess: () => void }) {
  const [form, setForm] = useState({
    trustDomain: '',
    organizationName: '',
    bundleEndpointUrl: '',
    bundleEndpointProfile: 'https_web',
    trustLevel: 'PARTIAL',
    interOrgAgreementRef: '',
    maxCrossDomainDelegationDepth: 2,
  });
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await api.post('/federation/trust-domains', {
        ...form,
        allowedPaths: [],
      });
      onSuccess();
    } catch (err: any) {
      setError(err?.response?.data?.message || 'Failed to establish federation');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}>
      <div style={{ background: '#fff', borderRadius: '12px', padding: '28px', maxWidth: '520px', width: '100%', boxShadow: '0 20px 60px rgba(0,0,0,0.2)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '20px' }}>
          <h2 style={{ fontSize: '18px', fontWeight: 700, color: '#111827' }}>Establish Federation</h2>
          <button onClick={onClose} style={{ background: 'none', border: 'none', cursor: 'pointer', fontSize: '20px', color: '#9ca3af' }}>×</button>
        </div>

        {error && (
          <div style={{ background: '#fee2e2', border: '1px solid #fca5a5', borderRadius: '6px', padding: '12px', marginBottom: '16px', color: '#991b1b', fontSize: '13px' }}>
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit}>
          {[
            { label: 'Trust Domain', key: 'trustDomain', placeholder: 'org-b.example.com' },
            { label: 'Organization Name', key: 'organizationName', placeholder: 'Acme Corp' },
            { label: 'Bundle Endpoint URL', key: 'bundleEndpointUrl', placeholder: 'https://spire.org-b.example.com/bundle' },
            { label: 'Agreement Reference', key: 'interOrgAgreementRef', placeholder: 'AGR-2026-001 (optional)' },
          ].map(({ label, key, placeholder }) => (
            <div key={key} style={{ marginBottom: '14px' }}>
              <label style={{ display: 'block', fontSize: '13px', fontWeight: 600, color: '#374151', marginBottom: '4px' }}>{label}</label>
              <input
                type="text"
                value={(form as any)[key]}
                onChange={(e) => setForm({ ...form, [key]: e.target.value })}
                placeholder={placeholder}
                style={{ width: '100%', padding: '8px 10px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
          ))}

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px', marginBottom: '14px' }}>
            <div>
              <label style={{ display: 'block', fontSize: '13px', fontWeight: 600, color: '#374151', marginBottom: '4px' }}>Trust Level</label>
              <select
                value={form.trustLevel}
                onChange={(e) => setForm({ ...form, trustLevel: e.target.value })}
                style={{ width: '100%', padding: '8px 10px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px' }}
              >
                <option value="FULL">FULL</option>
                <option value="PARTIAL">PARTIAL</option>
                <option value="RESTRICTED">RESTRICTED</option>
              </select>
            </div>
            <div>
              <label style={{ display: 'block', fontSize: '13px', fontWeight: 600, color: '#374151', marginBottom: '4px' }}>Max Delegation Depth</label>
              <input
                type="number"
                min={1}
                max={5}
                value={form.maxCrossDomainDelegationDepth}
                onChange={(e) => setForm({ ...form, maxCrossDomainDelegationDepth: parseInt(e.target.value, 10) })}
                style={{ width: '100%', padding: '8px 10px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }}
              />
            </div>
          </div>

          <div style={{ display: 'flex', justifyContent: 'flex-end', gap: '10px', marginTop: '20px' }}>
            <button type="button" onClick={onClose} style={{ padding: '9px 16px', background: '#f3f4f6', color: '#374151', border: '1px solid #d1d5db', borderRadius: '6px', cursor: 'pointer' }}>
              Cancel
            </button>
            <button type="submit" disabled={submitting} style={{ padding: '9px 16px', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', cursor: submitting ? 'not-allowed' : 'pointer', fontWeight: 600 }}>
              {submitting ? 'Establishing...' : 'Establish Federation'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
