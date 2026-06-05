import { useState, useEffect } from 'react';
import { api } from '../api';

/**
 * Access Review Dashboard — Sprint 18 Task 18.1 & 18.2
 *
 * Displays:
 * - Active and recent access review campaigns with completion stats
 * - Orphaned agents awaiting review (sponsor-departed + no-activity)
 * - Quick actions: launch campaign, run orphan scan
 */

interface CampaignStats {
  totalAgents: number;
  pendingReviews: number;
  approvedReviews: number;
  revokedReviews: number;
  modifiedReviews: number;
  escalatedReviews: number;
  completionRate: number;
}

interface Campaign {
  id: string;
  name: string;
  reviewCycle: string;
  status: string;
  dueAt: string;
  createdAt: string;
  stats?: CampaignStats;
}

interface OrphanEvent {
  id: string;
  agentSpiffeId: string;
  agentName: string;
  reason: string;
  status: string;
  detectedAt: string;
  gracePeriodEndsAt: string;
  inactiveDays?: number;
  departedSponsorName?: string;
}

export function AccessReviewDashboard() {
  const [campaigns, setCampaigns] = useState<Campaign[]>([]);
  const [orphans, setOrphans] = useState<OrphanEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [scanLoading, setScanLoading] = useState(false);
  const [createLoading, setCreateLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    loadData();
  }, []);

  async function loadData() {
    setLoading(true);
    setError(null);
    try {
      const [campaignsRes, orphansRes] = await Promise.all([
        api.get('/access-reviews/campaigns?limit=10'),
        api.get('/access-reviews/orphans?status=NOTIFIED&limit=10'),
      ]);
      setCampaigns(campaignsRes.data.campaigns ?? []);
      setOrphans(orphansRes.data.events ?? []);
    } catch (err: any) {
      setError(err.message ?? 'Failed to load access review data');
    } finally {
      setLoading(false);
    }
  }

  async function runOrphanScan() {
    setScanLoading(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const res = await api.post('/access-reviews/orphans/scan', {
        inactivityThresholdDays: 90,
        gracePeriodDays: 7,
        autoSuspendEnabled: true,
      });
      setSuccessMsg(`Orphan scan complete: ${res.data.orphansDetected} orphans detected`);
      await loadData();
    } catch (err: any) {
      setError(err.message ?? 'Orphan scan failed');
    } finally {
      setScanLoading(false);
    }
  }

  async function createQuarterlyCampaign() {
    setCreateLoading(true);
    setError(null);
    setSuccessMsg(null);
    try {
      const dueDate = new Date();
      dueDate.setDate(dueDate.getDate() + 30);
      await api.post('/access-reviews/campaigns', {
        name: `Q${Math.ceil((new Date().getMonth() + 1) / 3)} ${new Date().getFullYear()} Agent Access Review`,
        reviewCycle: 'QUARTERLY',
        dueAt: dueDate.toISOString(),
        createdBy: 'admin',
      });
      setSuccessMsg('Quarterly access review campaign created successfully');
      await loadData();
    } catch (err: any) {
      setError(err.message ?? 'Campaign creation failed');
    } finally {
      setCreateLoading(false);
    }
  }

  const statusColor = (status: string) => {
    switch (status) {
      case 'ACTIVE': return '#2563eb';
      case 'COMPLETED': return '#16a34a';
      case 'CANCELLED': return '#6b7280';
      case 'DRAFT': return '#d97706';
      default: return '#374151';
    }
  };

  const orphanReasonColor = (reason: string) =>
    reason === 'SPONSOR_DEPARTED' ? '#dc2626' : '#d97706';

  if (loading) {
    return (
      <div style={{ padding: '2rem', textAlign: 'center', color: '#6b7280' }}>
        Loading access review data...
      </div>
    );
  }

  return (
    <div style={{ padding: '1.5rem', fontFamily: 'Inter, system-ui, sans-serif' }}>
      {error && (
        <div style={{ marginBottom: '1rem', background: '#fee2e2', border: '1px solid #fca5a5', borderRadius: '0.5rem', padding: '0.75rem 1rem', color: '#991b1b', display: 'flex', justifyContent: 'space-between' }}>
          <span>{error}</span>
          <button onClick={() => setError(null)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#991b1b' }}>✕</button>
        </div>
      )}
      {successMsg && (
        <div style={{ marginBottom: '1rem', background: '#dcfce7', border: '1px solid #86efac', borderRadius: '0.5rem', padding: '0.75rem 1rem', color: '#166534', display: 'flex', justifyContent: 'space-between' }}>
          <span>{successMsg}</span>
          <button onClick={() => setSuccessMsg(null)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#166534' }}>✕</button>
        </div>
      )}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '1.5rem' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '1.5rem', fontWeight: 700, color: '#111827' }}>
            Access Review & Orphan Detection
          </h2>
          <p style={{ margin: '0.25rem 0 0', color: '#6b7280', fontSize: '0.875rem' }}>
            Sprint 18 · FR-16 (AIMS Layer 9) · FR-4 (AIMS Layer 4)
          </p>
        </div>
        <div style={{ display: 'flex', gap: '0.75rem' }}>
          <button
            onClick={runOrphanScan}
            disabled={scanLoading}
            style={{
              padding: '0.5rem 1rem',
              background: scanLoading ? '#9ca3af' : '#dc2626',
              color: '#fff',
              border: 'none',
              borderRadius: '0.375rem',
              cursor: scanLoading ? 'not-allowed' : 'pointer',
              fontSize: '0.875rem',
              fontWeight: 500,
            }}
          >
            {scanLoading ? 'Scanning...' : 'Run Orphan Scan'}
          </button>
          <button
            onClick={createQuarterlyCampaign}
            disabled={createLoading}
            style={{
              padding: '0.5rem 1rem',
              background: createLoading ? '#9ca3af' : '#2563eb',
              color: '#fff',
              border: 'none',
              borderRadius: '0.375rem',
              cursor: createLoading ? 'not-allowed' : 'pointer',
              fontSize: '0.875rem',
              fontWeight: 500,
            }}
          >
            {createLoading ? 'Creating...' : 'New Quarterly Review'}
          </button>
        </div>
      </div>

      {/* Access Review Campaigns */}
      <section style={{ marginBottom: '2rem' }}>
        <h3 style={{ fontSize: '1.125rem', fontWeight: 600, color: '#111827', marginBottom: '1rem' }}>
          Access Review Campaigns ({campaigns.length})
        </h3>

        {campaigns.length === 0 ? (
          <div style={{ padding: '2rem', background: '#f9fafb', borderRadius: '0.5rem', textAlign: 'center', color: '#6b7280' }}>
            No campaigns yet. Create a quarterly review to get started.
          </div>
        ) : (
          <div style={{ display: 'grid', gap: '1rem' }}>
            {campaigns.map((c) => (
              <div
                key={c.id}
                style={{
                  background: '#fff',
                  border: '1px solid #e5e7eb',
                  borderRadius: '0.5rem',
                  padding: '1rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
                  <div>
                    <span style={{ fontWeight: 600, color: '#111827' }}>{c.name}</span>
                    <span style={{
                      marginLeft: '0.5rem',
                      fontSize: '0.75rem',
                      padding: '0.125rem 0.5rem',
                      background: '#f3f4f6',
                      color: '#374151',
                      borderRadius: '9999px',
                    }}>{c.reviewCycle}</span>
                  </div>
                  <span style={{
                    fontSize: '0.75rem',
                    padding: '0.25rem 0.625rem',
                    background: `${statusColor(c.status)}20`,
                    color: statusColor(c.status),
                    borderRadius: '9999px',
                    fontWeight: 600,
                  }}>{c.status}</span>
                </div>

                {c.stats && (
                  <div style={{ display: 'flex', gap: '1.5rem', marginTop: '0.75rem', fontSize: '0.8125rem', color: '#6b7280' }}>
                    <span><strong style={{ color: '#111827' }}>{c.stats.totalAgents}</strong> agents</span>
                    <span><strong style={{ color: '#f59e0b' }}>{c.stats.pendingReviews}</strong> pending</span>
                    <span><strong style={{ color: '#16a34a' }}>{c.stats.approvedReviews}</strong> approved</span>
                    <span><strong style={{ color: '#dc2626' }}>{c.stats.revokedReviews}</strong> revoked</span>
                    <span><strong style={{ color: '#2563eb' }}>{c.stats.modifiedReviews}</strong> modified</span>
                    <span><strong style={{ color: '#111827' }}>{c.stats.completionRate}%</strong> complete</span>
                  </div>
                )}

                <div style={{ marginTop: '0.5rem', fontSize: '0.75rem', color: '#9ca3af' }}>
                  Due: {new Date(c.dueAt).toLocaleDateString()}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* Orphaned Agents */}
      <section>
        <h3 style={{ fontSize: '1.125rem', fontWeight: 600, color: '#111827', marginBottom: '1rem' }}>
          Orphaned Agents — Pending Action ({orphans.length})
        </h3>

        {orphans.length === 0 ? (
          <div style={{ padding: '2rem', background: '#f0fdf4', borderRadius: '0.5rem', textAlign: 'center', color: '#16a34a' }}>
            No orphaned agents detected. Run a scan to check.
          </div>
        ) : (
          <div style={{ display: 'grid', gap: '0.75rem' }}>
            {orphans.map((o) => (
              <div
                key={o.id}
                style={{
                  background: '#fff',
                  border: `1px solid ${orphanReasonColor(o.reason)}40`,
                  borderLeft: `4px solid ${orphanReasonColor(o.reason)}`,
                  borderRadius: '0.5rem',
                  padding: '0.875rem 1rem',
                }}
              >
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <div>
                    <span style={{ fontWeight: 600, color: '#111827', fontSize: '0.9375rem' }}>
                      {o.agentName || o.agentSpiffeId}
                    </span>
                    <span style={{
                      marginLeft: '0.5rem',
                      fontSize: '0.75rem',
                      padding: '0.125rem 0.5rem',
                      background: `${orphanReasonColor(o.reason)}20`,
                      color: orphanReasonColor(o.reason),
                      borderRadius: '9999px',
                      fontWeight: 600,
                    }}>
                      {o.reason === 'SPONSOR_DEPARTED' ? 'Sponsor Departed' : 'No Activity'}
                    </span>
                  </div>
                  <span style={{ fontSize: '0.75rem', color: '#6b7280' }}>
                    Grace period ends: {new Date(o.gracePeriodEndsAt).toLocaleDateString()}
                  </span>
                </div>

                <div style={{ marginTop: '0.375rem', fontSize: '0.8125rem', color: '#6b7280' }}>
                  {o.agentSpiffeId}
                </div>

                {o.reason === 'NO_ACTIVITY' && o.inactiveDays !== undefined && (
                  <div style={{ marginTop: '0.25rem', fontSize: '0.8125rem', color: '#d97706' }}>
                    Inactive for <strong>{o.inactiveDays}</strong> days
                  </div>
                )}

                {o.reason === 'SPONSOR_DEPARTED' && o.departedSponsorName && (
                  <div style={{ marginTop: '0.25rem', fontSize: '0.8125rem', color: '#dc2626' }}>
                    Former sponsor: <strong>{o.departedSponsorName}</strong>
                  </div>
                )}
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
