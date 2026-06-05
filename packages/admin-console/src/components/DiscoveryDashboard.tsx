import React, { useEffect, useState } from 'react';
import { api } from '../api';

/**
 * Discovery Dashboard — Sprint 15, Task 15.5
 *
 * Provides a full-inventory map of all discovered agents (registered + shadow)
 * with status, risk score, sponsor, and recommended actions.
 *
 * Supports:
 * - Aggregate metrics overview (total, quarantined, high-risk, by-source)
 * - Shadow agent table with risk badges and one-click actions
 * - Manual scan trigger with source selection
 * - Scheduled scan management (hourly/daily/weekly)
 * - Discovery run history with delta reporting
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered AI agents.
 * Discovered agents SHALL be quarantined until formally registered."
 */

// ─── Types ───────────────────────────────────────────────────────────────────

interface DashboardOverview {
  totalDiscoveredAgents: number;
  shadowAgentsActive: number;
  quarantinedAgents: number;
  registeredFromDiscovery: number;
  blockedAgents: number;
  newAgentsLast24h: number;
  highRiskAgents: number;
  lastScanAt?: string;
  nextScheduledScanAt?: string;
  bySource: Record<string, number>;
  byStatus: Record<string, number>;
}

interface ShadowAgent {
  id: string;
  displayName: string;
  sources: string[];
  cloudProvider?: string;
  cloudResourceId?: string;
  observedEndpoint?: string;
  mcpServerUrl?: string;
  riskScore: number;
  riskLabel: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  estimatedAgentType?: string;
  estimatedSponsor?: string;
  status: string;
  recommendedAction: string;
  firstSeenAt: string;
  lastSeenAt: string;
}

interface DiscoveryRun {
  id: string;
  name: string;
  status: string;
  sources: string[];
  shadowAgentsFound: number;
  newAgentsFound: number;
  agentsRemoved: number;
  triggeredBy: string;
  startedAt: string;
  completedAt?: string;
  durationMs?: number;
}

// ─── Color Mappings ───────────────────────────────────────────────────────────

const RISK_COLORS: Record<string, string> = {
  LOW: '#22c55e',
  MEDIUM: '#f59e0b',
  HIGH: '#f97316',
  CRITICAL: '#ef4444',
};

const STATUS_COLORS: Record<string, string> = {
  DISCOVERED: '#3b82f6',
  QUARANTINED: '#dc2626',
  REGISTERED: '#22c55e',
  BLOCKED: '#1a1a2e',
  DISMISSED: '#6b7280',
};

const ACTION_COLORS: Record<string, string> = {
  REGISTER: '#22c55e',
  INVESTIGATE: '#f97316',
  BLOCK: '#dc2626',
  DISMISS: '#6b7280',
};

const RUN_STATUS_COLORS: Record<string, string> = {
  RUNNING: '#3b82f6',
  COMPLETED: '#22c55e',
  FAILED: '#ef4444',
  CANCELLED: '#6b7280',
};

// ─── Main Component ───────────────────────────────────────────────────────────

export function DiscoveryDashboard() {
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [shadowAgents, setShadowAgents] = useState<ShadowAgent[]>([]);
  const [runs, setRuns] = useState<DiscoveryRun[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState<'agents' | 'runs' | 'schedules'>('agents');
  const [statusFilter, setStatusFilter] = useState('');
  const [riskFilter, setRiskFilter] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [scanModal, setScanModal] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [actionTarget, setActionTarget] = useState<{ id: string; action: string } | null>(null);
  const [actionReason, setActionReason] = useState('');
  const [actionLoading, setActionLoading] = useState(false);

  const loadData = async () => {
    setLoading(true);
    setError('');
    try {
      const [overviewData, agentsData, runsData] = await Promise.all([
        api.getDiscoveryDashboard(),
        api.listShadowAgents({
          page: String(page),
          limit: '20',
          ...(statusFilter ? { status: statusFilter } : {}),
          ...(riskFilter ? { minRiskScore: riskFilter } : {}),
        }),
        api.listDiscoveryRuns(1, 10),
      ]);
      setOverview(overviewData);
      setShadowAgents(agentsData.data || []);
      setTotalPages(agentsData.meta?.totalPages || 1);
      setRuns(runsData.data || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load discovery data');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadData(); }, [page, statusFilter, riskFilter]);

  const handleTriggerScan = async (sources: string[]) => {
    setScanning(true);
    try {
      await api.triggerDiscoveryScan(sources, {
        trafficLookbackHours: 24,
        autoNotify: true,
        autoQuarantineThreshold: 0.7,
      });
      setScanModal(false);
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setScanning(false);
    }
  };

  const handleAgentAction = async () => {
    if (!actionTarget) return;
    setActionLoading(true);
    try {
      switch (actionTarget.action) {
        case 'quarantine':
          await api.quarantineShadowAgent(actionTarget.id, actionReason);
          break;
        case 'block':
          await api.blockShadowAgent(actionTarget.id, actionReason);
          break;
        case 'dismiss':
          await api.dismissShadowAgent(actionTarget.id, actionReason);
          break;
      }
      setActionTarget(null);
      setActionReason('');
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Action failed');
    } finally {
      setActionLoading(false);
    }
  };

  return (
    <div style={{ fontFamily: 'system-ui, sans-serif' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '20px', fontWeight: 700 }}>Shadow Agent Discovery</h2>
          <p style={{ margin: '4px 0 0', fontSize: '13px', color: '#6b7280' }}>
            FR-15 — Automated discovery of unregistered AI agents • AIMS Layer 7
          </p>
        </div>
        <button
          onClick={() => setScanModal(true)}
          style={{
            padding: '8px 16px', background: '#3b82f6', color: '#fff',
            border: 'none', borderRadius: '6px', cursor: 'pointer', fontWeight: 500, fontSize: '14px',
          }}
        >
          + Run Scan
        </button>
      </div>

      {error && (
        <div style={{ padding: '12px', background: '#fef2f2', color: '#dc2626', borderRadius: '8px', marginBottom: '16px' }}>
          {error}
          <button onClick={() => setError('')} style={{ float: 'right', background: 'none', border: 'none', cursor: 'pointer', color: '#dc2626' }}>✕</button>
        </div>
      )}

      {/* Overview Stats */}
      {overview && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px', marginBottom: '24px' }}>
          <StatCard label="Total Discovered" value={overview.totalDiscoveredAgents} color="#3b82f6" />
          <StatCard label="Shadow (Active)" value={overview.shadowAgentsActive} color="#f97316" />
          <StatCard label="Quarantined" value={overview.quarantinedAgents} color="#dc2626" />
          <StatCard label="High Risk" value={overview.highRiskAgents} color="#ef4444" />
          <StatCard label="New (24h)" value={overview.newAgentsLast24h} color="#8b5cf6" />
          <StatCard label="Registered" value={overview.registeredFromDiscovery} color="#22c55e" />
          <StatCard label="Blocked" value={overview.blockedAgents} color="#1a1a2e" />
          <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', borderLeft: '4px solid #6b7280' }}>
            <div style={{ fontSize: '12px', color: '#6b7280', marginBottom: '4px' }}>Last Scan</div>
            <div style={{ fontSize: '13px', fontWeight: 600, color: '#1a1a2e' }}>
              {overview.lastScanAt ? new Date(overview.lastScanAt).toLocaleString() : 'Never'}
            </div>
            {overview.nextScheduledScanAt && (
              <div style={{ fontSize: '11px', color: '#6b7280', marginTop: '4px' }}>
                Next: {new Date(overview.nextScheduledScanAt).toLocaleString()}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Source Breakdown */}
      {overview && (
        <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', marginBottom: '24px' }}>
          <div style={{ fontSize: '13px', fontWeight: 600, color: '#374151', marginBottom: '12px' }}>Agents by Discovery Source</div>
          <div style={{ display: 'flex', gap: '16px', flexWrap: 'wrap' }}>
            {Object.entries(overview.bySource).map(([source, count]) => (
              <div key={source} style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                <span style={{ fontSize: '13px', color: '#6b7280' }}>{source.replace('_', ' ')}:</span>
                <span style={{ fontWeight: 600, color: '#1a1a2e' }}>{count}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Tabs */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '16px', borderBottom: '1px solid #e5e7eb' }}>
        {(['agents', 'runs', 'schedules'] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            style={{
              padding: '8px 16px', border: 'none', cursor: 'pointer',
              fontSize: '14px', fontWeight: activeTab === tab ? 600 : 400,
              color: activeTab === tab ? '#3b82f6' : '#6b7280',
              background: 'none',
              borderBottom: activeTab === tab ? '2px solid #3b82f6' : '2px solid transparent',
              marginBottom: '-1px',
            }}
          >
            {tab === 'agents' ? `Shadow Agents (${overview?.shadowAgentsActive ?? 0})` : tab === 'runs' ? 'Discovery Runs' : 'Scheduled Scans'}
          </button>
        ))}
      </div>

      {/* Shadow Agents Tab */}
      {activeTab === 'agents' && (
        <>
          {/* Filters */}
          <div style={{ display: 'flex', gap: '12px', marginBottom: '16px' }}>
            <select
              value={statusFilter}
              onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
              style={{ padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px' }}
            >
              <option value="">All Statuses</option>
              <option value="DISCOVERED">Discovered</option>
              <option value="QUARANTINED">Quarantined</option>
              <option value="REGISTERED">Registered</option>
              <option value="BLOCKED">Blocked</option>
              <option value="DISMISSED">Dismissed</option>
            </select>
            <select
              value={riskFilter}
              onChange={(e) => { setRiskFilter(e.target.value); setPage(1); }}
              style={{ padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px' }}
            >
              <option value="">All Risk Levels</option>
              <option value="0.75">High + Critical (≥0.75)</option>
              <option value="0.5">Medium + (≥0.5)</option>
              <option value="0.25">Low + (≥0.25)</option>
            </select>
          </div>

          {/* Shadow Agents Table */}
          <div style={{ background: '#fff', borderRadius: '8px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', overflow: 'hidden' }}>
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
              <thead>
                <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                  <th style={thStyle}>Agent</th>
                  <th style={thStyle}>Sources</th>
                  <th style={thStyle}>Risk</th>
                  <th style={thStyle}>Status</th>
                  <th style={thStyle}>Sponsor</th>
                  <th style={thStyle}>First Seen</th>
                  <th style={thStyle}>Recommended</th>
                  <th style={thStyle}>Actions</th>
                </tr>
              </thead>
              <tbody>
                {loading ? (
                  <tr><td colSpan={8} style={{ padding: '24px', textAlign: 'center', color: '#666' }}>Loading shadow agents...</td></tr>
                ) : shadowAgents.length === 0 ? (
                  <tr><td colSpan={8} style={{ padding: '24px', textAlign: 'center', color: '#666' }}>No shadow agents found — run a discovery scan to detect unregistered agents.</td></tr>
                ) : (
                  shadowAgents.map((agent) => (
                    <ShadowAgentRow
                      key={agent.id}
                      agent={agent}
                      onAction={(id, action) => { setActionTarget({ id, action }); setActionReason(''); }}
                    />
                  ))
                )}
              </tbody>
            </table>
          </div>

          {/* Pagination */}
          {totalPages > 1 && (
            <div style={{ display: 'flex', justifyContent: 'center', gap: '8px', marginTop: '16px' }}>
              <button onClick={() => setPage(Math.max(1, page - 1))} disabled={page <= 1} style={paginationBtnStyle}>Previous</button>
              <span style={{ padding: '8px 12px', fontSize: '14px' }}>Page {page} of {totalPages}</span>
              <button onClick={() => setPage(Math.min(totalPages, page + 1))} disabled={page >= totalPages} style={paginationBtnStyle}>Next</button>
            </div>
          )}
        </>
      )}

      {/* Discovery Runs Tab */}
      {activeTab === 'runs' && (
        <div style={{ background: '#fff', borderRadius: '8px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', overflow: 'hidden' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
            <thead>
              <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                <th style={thStyle}>Run</th>
                <th style={thStyle}>Sources</th>
                <th style={thStyle}>Status</th>
                <th style={thStyle}>Found</th>
                <th style={thStyle}>New</th>
                <th style={thStyle}>Removed</th>
                <th style={thStyle}>Triggered By</th>
                <th style={thStyle}>Started</th>
                <th style={thStyle}>Duration</th>
              </tr>
            </thead>
            <tbody>
              {runs.map((run) => (
                <tr key={run.id} style={{ borderBottom: '1px solid #f3f4f6' }}>
                  <td style={tdStyle}><span style={{ fontFamily: 'monospace', fontSize: '11px', color: '#6b7280' }}>{run.id.slice(0, 8)}</span><br /><strong>{run.name}</strong></td>
                  <td style={tdStyle}>{run.sources.join(', ')}</td>
                  <td style={tdStyle}>
                    <Badge label={run.status} color={RUN_STATUS_COLORS[run.status] || '#6b7280'} />
                  </td>
                  <td style={tdStyle}>{run.shadowAgentsFound}</td>
                  <td style={{ ...tdStyle, color: run.newAgentsFound > 0 ? '#f97316' : '#6b7280', fontWeight: run.newAgentsFound > 0 ? 600 : 400 }}>{run.newAgentsFound}</td>
                  <td style={tdStyle}>{run.agentsRemoved}</td>
                  <td style={tdStyle}>{run.triggeredBy}</td>
                  <td style={tdStyle}>{new Date(run.startedAt).toLocaleString()}</td>
                  <td style={tdStyle}>{run.durationMs ? `${(run.durationMs / 1000).toFixed(1)}s` : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Scheduled Scans Tab */}
      {activeTab === 'schedules' && (
        <ScheduledScansPanel />
      )}

      {/* Scan Trigger Modal */}
      {scanModal && (
        <ScanModal
          onClose={() => setScanModal(false)}
          onTrigger={handleTriggerScan}
          scanning={scanning}
        />
      )}

      {/* Action Confirmation Modal */}
      {actionTarget && (
        <ActionModal
          action={actionTarget.action}
          reason={actionReason}
          onReasonChange={setActionReason}
          onConfirm={handleAgentAction}
          onCancel={() => { setActionTarget(null); setActionReason(''); }}
          loading={actionLoading}
        />
      )}
    </div>
  );
}

// ─── Shadow Agent Row ─────────────────────────────────────────────────────────

function ShadowAgentRow({ agent, onAction }: { agent: ShadowAgent; onAction: (id: string, action: string) => void }) {
  return (
    <tr style={{ borderBottom: '1px solid #f3f4f6' }}>
      <td style={tdStyle}>
        <strong style={{ fontSize: '13px' }}>{agent.displayName}</strong>
        {agent.estimatedAgentType && (
          <div style={{ fontSize: '11px', color: '#6b7280', marginTop: '2px' }}>{agent.estimatedAgentType}</div>
        )}
        {(agent.cloudResourceId || agent.observedEndpoint || agent.mcpServerUrl) && (
          <div style={{ fontSize: '11px', fontFamily: 'monospace', color: '#9ca3af', marginTop: '2px' }}>
            {agent.cloudResourceId || agent.observedEndpoint || agent.mcpServerUrl}
          </div>
        )}
      </td>
      <td style={tdStyle}>
        {agent.sources.map((s) => (
          <span key={s} style={{ display: 'inline-block', padding: '1px 6px', background: '#eff6ff', color: '#3b82f6', borderRadius: '10px', fontSize: '11px', marginRight: '4px', marginBottom: '2px' }}>
            {s.replace('CLOUD_', '')}
          </span>
        ))}
      </td>
      <td style={tdStyle}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          <div style={{ width: '48px', height: '6px', background: '#f3f4f6', borderRadius: '3px', overflow: 'hidden' }}>
            <div style={{ height: '100%', width: `${agent.riskScore * 100}%`, background: RISK_COLORS[agent.riskLabel] || '#6b7280', borderRadius: '3px' }} />
          </div>
          <Badge label={agent.riskLabel} color={RISK_COLORS[agent.riskLabel] || '#6b7280'} />
        </div>
      </td>
      <td style={tdStyle}>
        <Badge label={agent.status} color={STATUS_COLORS[agent.status] || '#6b7280'} />
      </td>
      <td style={tdStyle}>
        {agent.estimatedSponsor ? (
          <span style={{ fontSize: '12px' }}>{agent.estimatedSponsor}</span>
        ) : (
          <span style={{ fontSize: '12px', color: '#9ca3af' }}>Unknown</span>
        )}
      </td>
      <td style={{ ...tdStyle, fontSize: '12px', color: '#6b7280' }}>
        {new Date(agent.firstSeenAt).toLocaleDateString()}
      </td>
      <td style={tdStyle}>
        <Badge label={agent.recommendedAction} color={ACTION_COLORS[agent.recommendedAction] || '#6b7280'} />
      </td>
      <td style={tdStyle}>
        <div style={{ display: 'flex', gap: '4px' }}>
          {agent.status === 'DISCOVERED' && (
            <>
              <ActionButton label="Quarantine" color="#dc2626" onClick={() => onAction(agent.id, 'quarantine')} />
              <ActionButton label="Dismiss" color="#6b7280" onClick={() => onAction(agent.id, 'dismiss')} />
            </>
          )}
          {agent.status === 'QUARANTINED' && (
            <ActionButton label="Block" color="#1a1a2e" onClick={() => onAction(agent.id, 'block')} />
          )}
        </div>
      </td>
    </tr>
  );
}

// ─── Scheduled Scans Panel ────────────────────────────────────────────────────

function ScheduledScansPanel() {
  const [scans, setScans] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [showCreate, setShowCreate] = useState(false);
  const [form, setForm] = useState({ name: '', frequency: 'DAILY', sources: ['NETWORK_TRAFFIC'], cmdbEnabled: false, cmdbUrl: '' });

  useEffect(() => {
    api.listScheduledScans()
      .then((d) => setScans(d.data || []))
      .catch(() => {})
      .finally(() => setLoading(false));
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createScheduledScan({
        name: form.name,
        frequency: form.frequency,
        sources: form.sources,
        cmdbEnabled: form.cmdbEnabled,
        cmdbUrl: form.cmdbUrl || undefined,
      });
      setShowCreate(false);
      const d = await api.listScheduledScans();
      setScans(d.data || []);
    } catch {}
  };

  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'flex-end', marginBottom: '12px' }}>
        <button
          onClick={() => setShowCreate(!showCreate)}
          style={{ padding: '8px 14px', background: '#3b82f6', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}
        >
          + New Scheduled Scan
        </button>
      </div>

      {showCreate && (
        <form onSubmit={handleCreate} style={{ background: '#f9fafb', borderRadius: '8px', padding: '16px', marginBottom: '16px', border: '1px solid #e5e7eb' }}>
          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '12px' }}>
            <div>
              <label style={{ fontSize: '12px', fontWeight: 600, color: '#374151', display: 'block', marginBottom: '4px' }}>Name</label>
              <input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} required
                style={{ width: '100%', padding: '8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }} />
            </div>
            <div>
              <label style={{ fontSize: '12px', fontWeight: 600, color: '#374151', display: 'block', marginBottom: '4px' }}>Frequency</label>
              <select value={form.frequency} onChange={(e) => setForm({ ...form, frequency: e.target.value })}
                style={{ width: '100%', padding: '8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px' }}>
                <option value="HOURLY">Hourly</option>
                <option value="DAILY">Daily (2 AM)</option>
                <option value="WEEKLY">Weekly (Sunday 2 AM)</option>
              </select>
            </div>
          </div>
          <div style={{ marginTop: '12px', display: 'flex', gap: '12px', alignItems: 'center' }}>
            <label style={{ display: 'flex', alignItems: 'center', gap: '6px', fontSize: '13px', cursor: 'pointer' }}>
              <input type="checkbox" checked={form.cmdbEnabled} onChange={(e) => setForm({ ...form, cmdbEnabled: e.target.checked })} />
              Enable CMDB sync (ServiceNow)
            </label>
            {form.cmdbEnabled && (
              <input placeholder="ServiceNow URL" value={form.cmdbUrl} onChange={(e) => setForm({ ...form, cmdbUrl: e.target.value })}
                style={{ flex: 1, padding: '8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px' }} />
            )}
          </div>
          <div style={{ marginTop: '12px', display: 'flex', gap: '8px' }}>
            <button type="submit" style={{ padding: '8px 16px', background: '#22c55e', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}>
              Create
            </button>
            <button type="button" onClick={() => setShowCreate(false)} style={{ padding: '8px 16px', background: '#fff', border: '1px solid #d1d5db', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}>
              Cancel
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div style={{ textAlign: 'center', padding: '24px', color: '#666' }}>Loading schedules...</div>
      ) : scans.length === 0 ? (
        <div style={{ background: '#fff', borderRadius: '8px', padding: '24px', textAlign: 'center', color: '#6b7280', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
          No scheduled scans configured. Create one to enable automatic discovery.
        </div>
      ) : (
        <div style={{ background: '#fff', borderRadius: '8px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', overflow: 'hidden' }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '13px' }}>
            <thead>
              <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                <th style={thStyle}>Name</th>
                <th style={thStyle}>Frequency</th>
                <th style={thStyle}>Sources</th>
                <th style={thStyle}>Status</th>
                <th style={thStyle}>CMDB</th>
                <th style={thStyle}>Last Run</th>
                <th style={thStyle}>Next Run</th>
                <th style={thStyle}>Runs</th>
              </tr>
            </thead>
            <tbody>
              {scans.map((scan) => (
                <tr key={scan.id} style={{ borderBottom: '1px solid #f3f4f6' }}>
                  <td style={tdStyle}><strong>{scan.name}</strong></td>
                  <td style={tdStyle}>{scan.frequency}</td>
                  <td style={tdStyle}>{scan.sources.join(', ')}</td>
                  <td style={tdStyle}><Badge label={scan.enabled ? 'ENABLED' : 'DISABLED'} color={scan.enabled ? '#22c55e' : '#6b7280'} /></td>
                  <td style={tdStyle}>{scan.cmdbEnabled ? '✓' : '—'}</td>
                  <td style={{ ...tdStyle, fontSize: '12px', color: '#6b7280' }}>{scan.lastRunAt ? new Date(scan.lastRunAt).toLocaleString() : 'Never'}</td>
                  <td style={{ ...tdStyle, fontSize: '12px', color: '#6b7280' }}>{scan.nextRunAt ? new Date(scan.nextRunAt).toLocaleString() : '—'}</td>
                  <td style={tdStyle}>{scan.runCount}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// ─── Modals ───────────────────────────────────────────────────────────────────

function ScanModal({ onClose, onTrigger, scanning }: {
  onClose: () => void;
  onTrigger: (sources: string[]) => void;
  scanning: boolean;
}) {
  const [selected, setSelected] = useState<string[]>(['NETWORK_TRAFFIC']);
  const sources = ['NETWORK_TRAFFIC', 'CLOUD_AWS', 'CLOUD_AZURE', 'CLOUD_GCP', 'MCP_ENUMERATION'];

  const toggle = (s: string) => setSelected((prev) => prev.includes(s) ? prev.filter((x) => x !== s) : [...prev, s]);

  return (
    <Modal title="Run Discovery Scan" onClose={onClose}>
      <p style={{ margin: '0 0 16px', color: '#6b7280', fontSize: '13px' }}>
        Select discovery sources to scan for unregistered AI agents.
      </p>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '8px', marginBottom: '16px' }}>
        {sources.map((s) => (
          <label key={s} style={{ display: 'flex', alignItems: 'center', gap: '8px', cursor: 'pointer', fontSize: '14px' }}>
            <input type="checkbox" checked={selected.includes(s)} onChange={() => toggle(s)} />
            {s.replace('CLOUD_', 'Cloud: ')}
          </label>
        ))}
      </div>
      <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
        <button onClick={onClose} style={{ padding: '8px 16px', background: '#fff', border: '1px solid #d1d5db', borderRadius: '6px', cursor: 'pointer', fontSize: '14px' }}>Cancel</button>
        <button
          onClick={() => onTrigger(selected)}
          disabled={selected.length === 0 || scanning}
          style={{ padding: '8px 16px', background: '#3b82f6', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '14px', opacity: scanning ? 0.7 : 1 }}
        >
          {scanning ? 'Scanning...' : 'Start Scan'}
        </button>
      </div>
    </Modal>
  );
}

function ActionModal({ action, reason, onReasonChange, onConfirm, onCancel, loading }: {
  action: string; reason: string; onReasonChange: (r: string) => void;
  onConfirm: () => void; onCancel: () => void; loading: boolean;
}) {
  return (
    <Modal title={`${action.charAt(0).toUpperCase() + action.slice(1)} Shadow Agent`} onClose={onCancel}>
      <p style={{ color: '#6b7280', fontSize: '13px', marginBottom: '12px' }}>
        Please provide a reason for this action.
      </p>
      <textarea
        value={reason}
        onChange={(e) => onReasonChange(e.target.value)}
        placeholder={`Reason for ${action}...`}
        rows={3}
        style={{ width: '100%', padding: '8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', resize: 'vertical', boxSizing: 'border-box', marginBottom: '12px' }}
      />
      <div style={{ display: 'flex', gap: '8px', justifyContent: 'flex-end' }}>
        <button onClick={onCancel} style={{ padding: '8px 16px', background: '#fff', border: '1px solid #d1d5db', borderRadius: '6px', cursor: 'pointer', fontSize: '14px' }}>Cancel</button>
        <button
          onClick={onConfirm}
          disabled={!reason.trim() || loading}
          style={{ padding: '8px 16px', background: action === 'quarantine' ? '#dc2626' : action === 'block' ? '#1a1a2e' : '#6b7280', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '14px', opacity: loading ? 0.7 : 1 }}
        >
          {loading ? 'Processing...' : `Confirm ${action}`}
        </button>
      </div>
    </Modal>
  );
}

function Modal({ title, children, onClose }: { title: string; children: React.ReactNode; onClose: () => void }) {
  return (
    <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}>
      <div style={{ background: '#fff', borderRadius: '12px', padding: '24px', minWidth: '400px', maxWidth: '500px', boxShadow: '0 20px 40px rgba(0,0,0,0.2)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>{title}</h3>
          <button onClick={onClose} style={{ background: 'none', border: 'none', cursor: 'pointer', fontSize: '18px', color: '#6b7280' }}>✕</button>
        </div>
        {children}
      </div>
    </div>
  );
}

// ─── Shared Components ────────────────────────────────────────────────────────

function StatCard({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <div style={{
      background: '#fff', borderRadius: '8px', padding: '16px',
      boxShadow: '0 1px 3px rgba(0,0,0,0.1)',
      borderLeft: `4px solid ${color || '#3b82f6'}`,
    }}>
      <div style={{ fontSize: '12px', color: '#6b7280', marginBottom: '4px' }}>{label}</div>
      <div style={{ fontSize: '28px', fontWeight: 700, color: color || '#1a1a2e' }}>{value}</div>
    </div>
  );
}

function Badge({ label, color }: { label: string; color: string }) {
  return (
    <span style={{
      display: 'inline-block', padding: '2px 8px', borderRadius: '12px',
      fontSize: '11px', fontWeight: 600,
      background: color + '20',
      color,
    }}>
      {label}
    </span>
  );
}

function ActionButton({ label, color, onClick }: { label: string; color: string; onClick: () => void }) {
  return (
    <button
      onClick={onClick}
      style={{
        padding: '3px 8px', background: color + '15', color, border: `1px solid ${color}40`,
        borderRadius: '4px', cursor: 'pointer', fontSize: '11px', fontWeight: 600,
        whiteSpace: 'nowrap',
      }}
    >
      {label}
    </button>
  );
}

const thStyle: React.CSSProperties = {
  padding: '10px 12px', textAlign: 'left', fontWeight: 600, fontSize: '11px',
  textTransform: 'uppercase', color: '#6b7280', letterSpacing: '0.05em',
};

const tdStyle: React.CSSProperties = {
  padding: '10px 12px',
};

const paginationBtnStyle: React.CSSProperties = {
  padding: '8px 16px', background: '#fff', border: '1px solid #d1d5db',
  borderRadius: '6px', cursor: 'pointer', fontSize: '14px',
};
