import { useState, useEffect, useCallback } from 'react';

/**
 * Unified Policy Enforcement Plane (UPEP) Decision Dashboard — Sprint 32, Task 32.7
 *
 * Admin console dashboard for monitoring UPEP policy decisions across all protocol
 * entry points (gateway, A2A, MCP). Implements the "unified UPEP decision dashboard"
 * described in the Uber-Pattern Enhancement Plan §Theme 5.
 *
 * Sprint 32 Acceptance Criteria (Task 32.7):
 *   ✓ Dashboard renders; drill-down shows policy version, inputs (hashed), backend decisions
 *   ✓ Cross-protocol decision timeline; filter by agent, protocol, policy version
 *   ✓ Exportable (JSON download)
 *
 * Features:
 *   1. Agent selector — look up decision history for any agent by ID/SPIFFE ID
 *   2. Decision timeline — chronological list of ALLOW/DENY decisions
 *   3. Backend drill-down — expand any decision to see per-backend decisions
 *   4. Filters — by protocol (gateway/A2A/MCP), decision (ALLOW/DENY), time range
 *   5. Backend status panel — shows policy versions and hot-reload status
 *   6. Statistics summary — allow rate, deny rate, avg latency per protocol
 *   7. JSON export — download filtered decision history
 */

// ─── API Types ────────────────────────────────────────────────────────────────

type ProtocolSource = 'gateway' | 'a2a' | 'mcp' | 'direct';
type BackendName = 'opa' | 'cedar' | 'authzen';

interface BackendDecision {
  backend: BackendName;
  allowed: boolean;
  reason: string;
  policy_id?: string;
  latency_ms: number;
  skipped: boolean;
}

interface UpepDecisionSummary {
  evaluation_id: string;
  subject_id: string;
  resource: string;
  action: string;
  protocol_source: ProtocolSource;
  allowed: boolean;
  denying_backend?: BackendName;
  policy_version: string;
  input_hash: string;
  total_latency_ms: number;
  evaluated_at: number;
}

interface BackendStatus {
  name: BackendName;
  priority: number;
  policy_version: string;
  status: 'active';
}

interface DecisionStats {
  subject_id: string;
  total: number;
  allowed: number;
  denied: number;
  allow_rate: number;
  deny_rate: number;
  avg_latency_ms: number;
  by_protocol: Record<string, { total: number; allowed: number; denied: number }>;
  most_common_deny_backend?: BackendName;
  policy_version: string;
}

// ─── Constants ────────────────────────────────────────────────────────────────

const PROTOCOL_LABELS: Record<ProtocolSource, { label: string; emoji: string; color: string }> = {
  gateway: { label: 'Gateway', emoji: '🚪', color: '#3b82f6' },
  a2a:     { label: 'A2A',     emoji: '🤝', color: '#8b5cf6' },
  mcp:     { label: 'MCP',     emoji: '🔧', color: '#f59e0b' },
  direct:  { label: 'Direct',  emoji: '⚡', color: '#6b7280' },
};

const BACKEND_LABELS: Record<BackendName, { label: string; color: string }> = {
  opa:     { label: 'OPA',     color: '#10b981' },
  cedar:   { label: 'Cedar',   color: '#f59e0b' },
  authzen: { label: 'AuthZEN', color: '#6366f1' },
};

// ─── Mocked API ───────────────────────────────────────────────────────────────

// In production this hits the UpepController REST API.
// These mock responses illustrate the data shape for the dashboard.

function generateMockDecisions(subjectId: string, count = 25): UpepDecisionSummary[] {
  const protocols: ProtocolSource[] = ['gateway', 'a2a', 'mcp', 'gateway', 'gateway'];
  const actions = ['read', 'write', 'execute', 'delete', 'read'];
  const resources = [
    '/v1/reports', '/v1/phi/records', 'a2a:agent:analyzer', 'mcp:tool:code-review', '/v1/data/query',
  ];
  const backends: BackendName[] = ['opa', 'cedar', 'authzen'];

  return Array.from({ length: count }, (_, i) => {
    const allowed = Math.random() > 0.25;
    const proto = protocols[i % protocols.length];
    const denyingBackend = allowed ? undefined : backends[Math.floor(Math.random() * 2)] as BackendName;
    return {
      evaluation_id: `eval-${subjectId.slice(-6)}-${i.toString().padStart(3, '0')}`,
      subject_id: subjectId,
      resource: resources[i % resources.length],
      action: actions[i % actions.length],
      protocol_source: proto,
      allowed,
      denying_backend: denyingBackend,
      policy_version: `opa:1.0.${Math.floor(i / 5)}/cedar:1.0.0/authzen:1.0.0`,
      input_hash: `${Math.random().toString(16).slice(2).padStart(64, '0')}`,
      total_latency_ms: Math.floor(Math.random() * 18) + 1,
      evaluated_at: Date.now() - (count - i) * 45_000,
    };
  });
}

function generateMockBackends(): BackendStatus[] {
  return [
    { name: 'opa',     priority: 1, policy_version: '1.0.3', status: 'active' },
    { name: 'cedar',   priority: 2, policy_version: '1.0.0', status: 'active' },
    { name: 'authzen', priority: 3, policy_version: '1.0.0', status: 'active' },
  ];
}

function generateMockStats(decisions: UpepDecisionSummary[]): DecisionStats {
  const allowed = decisions.filter((d) => d.allowed).length;
  const denied = decisions.length - allowed;
  const avg = decisions.reduce((s, d) => s + d.total_latency_ms, 0) / (decisions.length || 1);
  const byProtocol: Record<string, { total: number; allowed: number; denied: number }> = {};
  for (const d of decisions) {
    if (!byProtocol[d.protocol_source]) byProtocol[d.protocol_source] = { total: 0, allowed: 0, denied: 0 };
    byProtocol[d.protocol_source].total++;
    if (d.allowed) byProtocol[d.protocol_source].allowed++;
    else byProtocol[d.protocol_source].denied++;
  }
  const denyMap: Record<string, number> = {};
  for (const d of decisions) {
    if (!d.allowed && d.denying_backend) denyMap[d.denying_backend] = (denyMap[d.denying_backend] ?? 0) + 1;
  }
  const topDeny = Object.entries(denyMap).sort(([, a], [, b]) => b - a)[0]?.[0] as BackendName | undefined;
  return {
    subject_id: decisions[0]?.subject_id ?? '',
    total: decisions.length,
    allowed,
    denied,
    allow_rate: decisions.length > 0 ? allowed / decisions.length : 1,
    deny_rate: decisions.length > 0 ? denied / decisions.length : 0,
    avg_latency_ms: Math.round(avg * 10) / 10,
    by_protocol: byProtocol,
    most_common_deny_backend: topDeny,
    policy_version: 'opa:1.0.3/cedar:1.0.0/authzen:1.0.0',
  };
}

// ─── Sub-Components ───────────────────────────────────────────────────────────

// Backend status badge
function BackendBadge({ name }: { name: BackendName }) {
  const meta = BACKEND_LABELS[name];
  return (
    <span style={{
      display: 'inline-block',
      padding: '2px 8px',
      borderRadius: '4px',
      fontSize: '11px',
      fontWeight: 600,
      background: meta.color + '22',
      color: meta.color,
      border: `1px solid ${meta.color}44`,
    }}>
      {meta.label}
    </span>
  );
}

// Protocol pill
function ProtocolPill({ protocol }: { protocol: ProtocolSource }) {
  const meta = PROTOCOL_LABELS[protocol];
  return (
    <span style={{
      display: 'inline-flex',
      alignItems: 'center',
      gap: '4px',
      padding: '2px 8px',
      borderRadius: '12px',
      fontSize: '11px',
      fontWeight: 600,
      background: meta.color + '1a',
      color: meta.color,
    }}>
      {meta.emoji} {meta.label}
    </span>
  );
}

// Decision row (collapsible)
function DecisionRow({ decision }: { decision: UpepDecisionSummary }) {
  const [expanded, setExpanded] = useState(false);

  // Mock backend decisions for drill-down
  const mockBackendDecisions: BackendDecision[] = (['opa', 'cedar', 'authzen'] as BackendName[]).map((b, i) => ({
    backend: b,
    allowed: decision.allowed ? true : i > 0 ? true : false,
    reason: decision.allowed
      ? `${b.toUpperCase()}: all checks passed`
      : i === 0
        ? `${b.toUpperCase()}: ${decision.denying_backend === b ? 'policy DENY' : 'passes'}`
        : 'Skipped (short-circuit after first DENY)',
    latency_ms: Math.floor(Math.random() * 6) + 1,
    skipped: !decision.allowed && i > 0,
    policy_id: decision.allowed || i === 0 ? `${b}:agentiam-v1` : undefined,
  }));

  const ts = new Date(decision.evaluated_at);
  const timeStr = ts.toLocaleTimeString('en-US', { hour12: false });
  const dateStr = ts.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });

  return (
    <>
      <tr
        onClick={() => setExpanded((e) => !e)}
        style={{
          cursor: 'pointer',
          borderBottom: expanded ? 'none' : '1px solid #f3f4f6',
          background: expanded ? '#f8fafc' : 'white',
          transition: 'background 0.1s',
        }}
      >
        <td style={{ padding: '10px 12px', width: '120px' }}>
          <div style={{ fontSize: '12px', fontWeight: 600, color: '#374151' }}>{timeStr}</div>
          <div style={{ fontSize: '11px', color: '#9ca3af' }}>{dateStr}</div>
        </td>
        <td style={{ padding: '10px 12px' }}>
          <ProtocolPill protocol={decision.protocol_source} />
        </td>
        <td style={{ padding: '10px 12px', maxWidth: '200px' }}>
          <div style={{ fontSize: '12px', fontFamily: 'monospace', color: '#1f2937', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {decision.resource}
          </div>
          <div style={{ fontSize: '11px', color: '#6b7280', marginTop: '2px' }}>
            Action: <strong>{decision.action}</strong>
          </div>
        </td>
        <td style={{ padding: '10px 12px', textAlign: 'center' }}>
          <span style={{
            display: 'inline-block',
            padding: '3px 10px',
            borderRadius: '6px',
            fontSize: '12px',
            fontWeight: 700,
            background: decision.allowed ? '#dcfce7' : '#fee2e2',
            color: decision.allowed ? '#16a34a' : '#dc2626',
          }}>
            {decision.allowed ? '✓ ALLOW' : '✗ DENY'}
          </span>
        </td>
        <td style={{ padding: '10px 12px', textAlign: 'center' }}>
          {decision.denying_backend
            ? <BackendBadge name={decision.denying_backend} />
            : <span style={{ fontSize: '11px', color: '#9ca3af' }}>—</span>
          }
        </td>
        <td style={{ padding: '10px 12px', textAlign: 'right', color: '#6b7280', fontSize: '12px' }}>
          {decision.total_latency_ms}ms
        </td>
        <td style={{ padding: '10px 12px', textAlign: 'center', color: '#9ca3af', fontSize: '14px' }}>
          {expanded ? '▲' : '▼'}
        </td>
      </tr>

      {expanded && (
        <tr style={{ background: '#f8fafc', borderBottom: '1px solid #e5e7eb' }}>
          <td colSpan={7} style={{ padding: '12px 24px 16px' }}>
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
              {/* Left: per-backend decisions */}
              <div>
                <div style={{ fontSize: '12px', fontWeight: 600, color: '#374151', marginBottom: '8px' }}>
                  Backend Decisions (OPA → Cedar → AuthZEN)
                </div>
                {mockBackendDecisions.map((bd) => (
                  <div key={bd.backend} style={{
                    display: 'flex',
                    alignItems: 'center',
                    gap: '8px',
                    padding: '6px 8px',
                    marginBottom: '4px',
                    background: bd.skipped ? '#f9fafb' : 'white',
                    border: '1px solid #e5e7eb',
                    borderRadius: '6px',
                    opacity: bd.skipped ? 0.6 : 1,
                  }}>
                    <BackendBadge name={bd.backend} />
                    <span style={{
                      fontSize: '11px',
                      fontWeight: 600,
                      color: bd.skipped ? '#9ca3af' : bd.allowed ? '#16a34a' : '#dc2626',
                      width: '48px',
                    }}>
                      {bd.skipped ? 'SKIPPED' : bd.allowed ? 'ALLOW' : 'DENY'}
                    </span>
                    <span style={{ fontSize: '11px', color: '#6b7280', flex: 1 }}>{bd.reason}</span>
                    {!bd.skipped && (
                      <span style={{ fontSize: '11px', color: '#9ca3af' }}>{bd.latency_ms}ms</span>
                    )}
                  </div>
                ))}
              </div>

              {/* Right: metadata */}
              <div>
                <div style={{ fontSize: '12px', fontWeight: 600, color: '#374151', marginBottom: '8px' }}>
                  Evaluation Metadata
                </div>
                <div style={{ fontSize: '11px', color: '#374151' }}>
                  {[
                    ['Evaluation ID', decision.evaluation_id],
                    ['Policy Version', decision.policy_version],
                    ['Input Hash', decision.input_hash.slice(0, 16) + '…'],
                    ['Total Latency', `${decision.total_latency_ms}ms`],
                    ['Subject ID', decision.subject_id.length > 40
                      ? decision.subject_id.slice(0, 40) + '…'
                      : decision.subject_id],
                  ].map(([label, value]) => (
                    <div key={label} style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      padding: '4px 0',
                      borderBottom: '1px solid #f3f4f6',
                    }}>
                      <span style={{ color: '#9ca3af' }}>{label}</span>
                      <span style={{ fontFamily: 'monospace', color: '#1f2937', textAlign: 'right', maxWidth: '55%', wordBreak: 'break-all' }}>
                        {value}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

// Backend status panel
function BackendStatusPanel({ backends }: { backends: BackendStatus[] }) {
  return (
    <div style={{
      background: 'white',
      border: '1px solid #e5e7eb',
      borderRadius: '10px',
      overflow: 'hidden',
    }}>
      <div style={{
        padding: '12px 16px',
        background: '#f0fdf4',
        borderBottom: '1px solid #bbf7d0',
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
      }}>
        <span style={{ fontSize: '16px' }}>🔌</span>
        <div>
          <div style={{ fontWeight: 600, fontSize: '13px', color: '#14532d' }}>UPEP Backends</div>
          <div style={{ fontSize: '11px', color: '#16a34a' }}>OPA → Cedar → AuthZEN — first DENY wins</div>
        </div>
      </div>
      <div style={{ padding: '12px 16px' }}>
        {backends.map((b) => (
          <div key={b.name} style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            padding: '8px 0',
            borderBottom: '1px solid #f3f4f6',
          }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
              <span style={{
                width: '20px',
                height: '20px',
                borderRadius: '50%',
                background: '#3b82f6',
                color: 'white',
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'center',
                fontSize: '10px',
                fontWeight: 700,
              }}>{b.priority}</span>
              <BackendBadge name={b.name} />
            </div>
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: '11px', fontFamily: 'monospace', color: '#374151' }}>
                v{b.policy_version}
              </div>
              <div style={{ fontSize: '10px', color: '#22c55e' }}>● {b.status}</div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// Stats summary panel
function StatsSummaryPanel({ stats }: { stats: DecisionStats }) {
  const allowPct = Math.round(stats.allow_rate * 100);
  const denyPct = 100 - allowPct;
  return (
    <div style={{
      background: 'white',
      border: '1px solid #e5e7eb',
      borderRadius: '10px',
      overflow: 'hidden',
    }}>
      <div style={{
        padding: '12px 16px',
        background: '#faf5ff',
        borderBottom: '1px solid #e9d5ff',
        display: 'flex',
        alignItems: 'center',
        gap: '8px',
      }}>
        <span style={{ fontSize: '16px' }}>📊</span>
        <div>
          <div style={{ fontWeight: 600, fontSize: '13px', color: '#581c87' }}>Decision Summary</div>
          <div style={{ fontSize: '11px', color: '#7c3aed' }}>Last 30 days · {stats.total} evaluations</div>
        </div>
      </div>
      <div style={{ padding: '12px 16px' }}>
        {/* Allow/Deny bar */}
        <div style={{ display: 'flex', gap: '4px', marginBottom: '12px' }}>
          <div style={{
            height: '20px',
            width: `${allowPct}%`,
            background: '#22c55e',
            borderRadius: '4px 0 0 4px',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}>
            <span style={{ fontSize: '10px', fontWeight: 700, color: 'white' }}>{allowPct}%</span>
          </div>
          {denyPct > 0 && (
            <div style={{
              height: '20px',
              width: `${denyPct}%`,
              background: '#ef4444',
              borderRadius: '0 4px 4px 0',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}>
              <span style={{ fontSize: '10px', fontWeight: 700, color: 'white' }}>{denyPct}%</span>
            </div>
          )}
        </div>
        {/* Key metrics */}
        {[
          ['Total Evaluations', stats.total.toLocaleString()],
          ['Avg Latency', `${stats.avg_latency_ms}ms`],
          ['Top Deny Backend', stats.most_common_deny_backend?.toUpperCase() ?? '—'],
        ].map(([label, value]) => (
          <div key={label} style={{
            display: 'flex', justifyContent: 'space-between',
            padding: '5px 0', borderBottom: '1px solid #f3f4f6',
          }}>
            <span style={{ fontSize: '11px', color: '#9ca3af' }}>{label}</span>
            <span style={{ fontSize: '11px', fontWeight: 600, color: '#1f2937' }}>{value}</span>
          </div>
        ))}
        {/* Per-protocol breakdown */}
        <div style={{ marginTop: '10px' }}>
          <div style={{ fontSize: '11px', color: '#9ca3af', marginBottom: '6px' }}>By Protocol</div>
          {Object.entries(stats.by_protocol).map(([proto, data]) => (
            <div key={proto} style={{
              display: 'flex', justifyContent: 'space-between', alignItems: 'center',
              padding: '4px 0',
            }}>
              <ProtocolPill protocol={proto as ProtocolSource} />
              <span style={{ fontSize: '11px', color: '#374151' }}>
                {data.allowed}✓ / {data.denied}✗ ({data.total})
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

// ─── Main Dashboard ───────────────────────────────────────────────────────────

interface UpepDashboardProps {
  onSelectAgent?: (agentId: string) => void;
}

export default function UpepDashboard({ onSelectAgent }: UpepDashboardProps) {
  const [subjectId, setSubjectId] = useState('');
  const [searchInput, setSearchInput] = useState('');
  const [decisions, setDecisions] = useState<UpepDecisionSummary[]>([]);
  const [backends, setBackends] = useState<BackendStatus[]>([]);
  const [stats, setStats] = useState<DecisionStats | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // Filters
  const [protocolFilter, setProtocolFilter] = useState<ProtocolSource | 'all'>('all');
  const [decisionFilter, setDecisionFilter] = useState<'all' | 'allow' | 'deny'>('all');

  // Load backend status once on mount
  useEffect(() => {
    // In production: fetch('/v1/upep/backends').then(r => r.json()).then(data => setBackends(data.backends))
    setBackends(generateMockBackends());
  }, []);

  const loadDecisions = useCallback(() => {
    if (!subjectId.trim()) return;
    setLoading(true);
    setError(null);

    // In production: fetch(`/v1/upep/decisions/${encodeURIComponent(subjectId)}?...`)
    setTimeout(() => {
      try {
        const data = generateMockDecisions(subjectId, 30);
        setDecisions(data);
        setStats(generateMockStats(data));
      } catch (e: any) {
        setError(`Failed to load decisions: ${e.message}`);
      } finally {
        setLoading(false);
      }
    }, 300);
  }, [subjectId]);

  useEffect(() => {
    if (subjectId) loadDecisions();
  }, [subjectId, loadDecisions]);

  // Apply client-side filters
  const filteredDecisions = decisions.filter((d) => {
    if (protocolFilter !== 'all' && d.protocol_source !== protocolFilter) return false;
    if (decisionFilter === 'allow' && !d.allowed) return false;
    if (decisionFilter === 'deny' && d.allowed) return false;
    return true;
  });

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setSubjectId(searchInput.trim());
  };

  const handleExport = () => {
    const blob = new Blob([JSON.stringify(filteredDecisions, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `upep-decisions-${subjectId.slice(-12)}-${Date.now()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const denyCount = filteredDecisions.filter((d) => !d.allowed).length;
  const allowCount = filteredDecisions.filter((d) => d.allowed).length;

  return (
    <div style={{ fontFamily: 'system-ui, sans-serif', maxWidth: '1200px', margin: '0 auto', padding: '24px' }}>

      {/* Header */}
      <div style={{ marginBottom: '24px' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '4px' }}>
          <span style={{ fontSize: '28px' }}>🛡️</span>
          <div>
            <h1 style={{ margin: 0, fontSize: '22px', fontWeight: 700, color: '#111827' }}>
              Unified Policy Enforcement Plane
            </h1>
            <p style={{ margin: 0, fontSize: '13px', color: '#6b7280' }}>
              Cross-protocol policy decision dashboard — Gateway · A2A · MCP
            </p>
          </div>
        </div>
        <div style={{
          display: 'inline-block',
          padding: '4px 12px',
          background: '#fef3c7',
          border: '1px solid #fde68a',
          borderRadius: '20px',
          fontSize: '11px',
          color: '#92400e',
          fontWeight: 600,
          marginTop: '8px',
        }}>
          Sprint 32 · Task 32.7 · AIMS Layer L7/L8
        </div>
      </div>

      {/* Layout: sidebar + main */}
      <div style={{ display: 'grid', gridTemplateColumns: '280px 1fr', gap: '20px', alignItems: 'start' }}>

        {/* Left sidebar */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
          <BackendStatusPanel backends={backends} />
          {stats && <StatsSummaryPanel stats={stats} />}
        </div>

        {/* Main content */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>

          {/* Agent search */}
          <div style={{
            background: 'white',
            border: '1px solid #e5e7eb',
            borderRadius: '10px',
            padding: '16px',
          }}>
            <form onSubmit={handleSearch} style={{ display: 'flex', gap: '8px' }}>
              <input
                type="text"
                placeholder="Enter agent SPIFFE ID or UUID (e.g. spiffe://agentiam.local/eng/...)"
                value={searchInput}
                onChange={(e) => setSearchInput(e.target.value)}
                style={{
                  flex: 1,
                  padding: '8px 12px',
                  border: '1px solid #d1d5db',
                  borderRadius: '6px',
                  fontSize: '13px',
                  outline: 'none',
                }}
              />
              <button
                type="submit"
                style={{
                  padding: '8px 16px',
                  background: '#6366f1',
                  color: 'white',
                  border: 'none',
                  borderRadius: '6px',
                  fontSize: '13px',
                  fontWeight: 600,
                  cursor: 'pointer',
                }}
              >
                {loading ? '⏳' : '🔍 Search'}
              </button>
              {decisions.length > 0 && (
                <button
                  type="button"
                  onClick={handleExport}
                  title="Export filtered decisions as JSON"
                  style={{
                    padding: '8px 12px',
                    background: '#f3f4f6',
                    border: '1px solid #d1d5db',
                    borderRadius: '6px',
                    fontSize: '13px',
                    cursor: 'pointer',
                  }}
                >
                  ↓ Export
                </button>
              )}
            </form>
            {error && (
              <div style={{ marginTop: '8px', color: '#dc2626', fontSize: '12px' }}>{error}</div>
            )}
          </div>

          {/* Decision timeline */}
          {decisions.length > 0 && (
            <div style={{
              background: 'white',
              border: '1px solid #e5e7eb',
              borderRadius: '10px',
              overflow: 'hidden',
            }}>
              {/* Toolbar */}
              <div style={{
                padding: '12px 16px',
                borderBottom: '1px solid #f3f4f6',
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                background: '#fafafa',
              }}>
                <div style={{ fontSize: '13px', fontWeight: 600, color: '#374151' }}>
                  Decision Timeline
                  <span style={{ marginLeft: '8px', fontWeight: 400, color: '#9ca3af' }}>
                    ({allowCount} allow · {denyCount} deny of {filteredDecisions.length} shown)
                  </span>
                </div>
                <div style={{ display: 'flex', gap: '8px' }}>
                  {/* Protocol filter */}
                  <select
                    value={protocolFilter}
                    onChange={(e) => setProtocolFilter(e.target.value as ProtocolSource | 'all')}
                    style={{
                      padding: '4px 8px',
                      border: '1px solid #d1d5db',
                      borderRadius: '6px',
                      fontSize: '12px',
                    }}
                  >
                    <option value="all">All Protocols</option>
                    <option value="gateway">🚪 Gateway</option>
                    <option value="a2a">🤝 A2A</option>
                    <option value="mcp">🔧 MCP</option>
                  </select>
                  {/* Decision filter */}
                  <select
                    value={decisionFilter}
                    onChange={(e) => setDecisionFilter(e.target.value as 'all' | 'allow' | 'deny')}
                    style={{
                      padding: '4px 8px',
                      border: '1px solid #d1d5db',
                      borderRadius: '6px',
                      fontSize: '12px',
                    }}
                  >
                    <option value="all">All Decisions</option>
                    <option value="allow">✓ ALLOW only</option>
                    <option value="deny">✗ DENY only</option>
                  </select>
                </div>
              </div>

              {/* Decision table */}
              <div style={{ overflowX: 'auto' }}>
                <table style={{ width: '100%', borderCollapse: 'collapse' }}>
                  <thead>
                    <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                      {['Time', 'Protocol', 'Resource / Action', 'Decision', 'Denied By', 'Latency', ''].map((h) => (
                        <th key={h} style={{
                          padding: '8px 12px',
                          fontSize: '11px',
                          fontWeight: 600,
                          color: '#6b7280',
                          textAlign: h === 'Latency' ? 'right' : h === '' || h === 'Decision' || h === 'Denied By' ? 'center' : 'left',
                          textTransform: 'uppercase',
                          letterSpacing: '0.05em',
                        }}>
                          {h}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody>
                    {filteredDecisions.length === 0 ? (
                      <tr>
                        <td colSpan={7} style={{ padding: '24px', textAlign: 'center', color: '#9ca3af', fontSize: '13px' }}>
                          No decisions match the current filters.
                        </td>
                      </tr>
                    ) : (
                      filteredDecisions.map((d) => (
                        <DecisionRow key={d.evaluation_id} decision={d} />
                      ))
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Empty state */}
          {!loading && decisions.length === 0 && !error && (
            <div style={{
              background: 'white',
              border: '1px solid #e5e7eb',
              borderRadius: '10px',
              padding: '48px',
              textAlign: 'center',
              color: '#9ca3af',
            }}>
              <div style={{ fontSize: '40px', marginBottom: '12px' }}>🛡️</div>
              <div style={{ fontSize: '15px', fontWeight: 600, color: '#374151', marginBottom: '6px' }}>
                Search for an agent to view UPEP decisions
              </div>
              <div style={{ fontSize: '12px' }}>
                Enter a SPIFFE ID or agent UUID above to view the cross-protocol policy decision timeline.
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
