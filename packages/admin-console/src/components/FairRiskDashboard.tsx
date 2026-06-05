import { useEffect, useState } from 'react';
import { api } from '../api';

/**
 * FAIR Risk Dashboard — Sprint 23, Task 23.2
 *
 * Risk-based agent prioritization dashboard:
 * - Top-10 riskiest agents with ALE (Annual Loss Expectancy)
 * - Platform-wide risk statistics
 * - Drill-down to FAIR model breakdown and remediation recommendations
 *
 * Per AIMS Layer 9 (Compliance): risk-based agent prioritization with
 * dollar-value risk estimates and actionable remediation.
 */

// ─── Types ───────────────────────────────────────────────────────────────────

interface RankedAgent {
  rank: number;
  agentSpiffeId: string;
  agentName: string;
  agentId: string;
  riskScore: number;
  riskTier: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'MINIMAL';
  annualLossExpectancy: number;
  topRiskDrivers: Array<{ factor: string; contribution: number }>;
  primaryRemediation: string;
  computedAt: string;
}

interface PlatformStats {
  totalAgents: number;
  criticalRiskAgents: number;
  highRiskAgents: number;
  mediumRiskAgents: number;
  lowRiskAgents: number;
  minimalRiskAgents: number;
  totalAnnualLossExpectancy: number;
  averageRiskScore: number;
  topThreat: string;
}

interface RiskDashboardData {
  topRiskyAgents: RankedAgent[];
  allRankedAgents: RankedAgent[];
  platformStats: PlatformStats;
  generatedAt: string;
}

interface AgentFairRisk {
  agentSpiffeId: string;
  agentName: string;
  riskScore: number;
  riskTier: string;
  annualLossExpectancy: number;
  lef: { min: number; mostLikely: number; max: number; mean: number; tef: number; vulnerability: number };
  lm: { min: number; mostLikely: number; max: number; mean: number; primaryLoss: number; secondaryLoss: number };
  monteCarlo: {
    iterations: number;
    annualLossExpectancy: number;
    valueAtRisk: number;
    percentile10: number;
    percentile50: number;
    percentile90: number;
    percentile99: number;
    standardDeviation: number;
  };
  topRiskDrivers: Array<{ factor: string; description: string; contribution: number }>;
  remediationRecommendations: Array<{
    action: string;
    description: string;
    estimatedRiskReduction: number;
    priority: string;
  }>;
  computedAt: string;
}

// ─── Utility Helpers ─────────────────────────────────────────────────────────

const formatUsd = (value: number) =>
  new Intl.NumberFormat('en-US', { style: 'currency', currency: 'USD', maximumFractionDigits: 0 }).format(value);

const TIER_COLORS: Record<string, string> = {
  CRITICAL: '#dc2626',
  HIGH: '#ea580c',
  MEDIUM: '#d97706',
  LOW: '#16a34a',
  MINIMAL: '#2563eb',
};

const TIER_BG: Record<string, string> = {
  CRITICAL: '#fef2f2',
  HIGH: '#fff7ed',
  MEDIUM: '#fffbeb',
  LOW: '#f0fdf4',
  MINIMAL: '#eff6ff',
};

// ─── Sub-components ───────────────────────────────────────────────────────────

function TierBadge({ tier }: { tier: string }) {
  return (
    <span style={{
      background: TIER_BG[tier] ?? '#f9fafb',
      color: TIER_COLORS[tier] ?? '#374151',
      border: `1px solid ${TIER_COLORS[tier] ?? '#d1d5db'}`,
      borderRadius: 4,
      padding: '2px 8px',
      fontSize: 11,
      fontWeight: 700,
      letterSpacing: '0.05em',
      textTransform: 'uppercase' as const,
    }}>
      {tier}
    </span>
  );
}

function RiskScoreBar({ score, tier }: { score: number; tier: string }) {
  return (
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <div style={{
        flex: 1,
        height: 8,
        background: '#e5e7eb',
        borderRadius: 4,
        overflow: 'hidden',
      }}>
        <div style={{
          width: `${score}%`,
          height: '100%',
          background: TIER_COLORS[tier] ?? '#6b7280',
          borderRadius: 4,
          transition: 'width 0.4s ease',
        }} />
      </div>
      <span style={{ fontSize: 13, fontWeight: 600, color: TIER_COLORS[tier], minWidth: 30 }}>
        {score}
      </span>
    </div>
  );
}

function PlatformStatsPanel({ stats }: { stats: PlatformStats }) {
  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 16, marginBottom: 24 }}>
      {[
        { label: 'Platform ALE', value: formatUsd(stats.totalAnnualLossExpectancy), sub: 'Annual Loss Exposure', color: '#dc2626' },
        { label: 'Critical Agents', value: stats.criticalRiskAgents, sub: 'Immediate action required', color: '#dc2626' },
        { label: 'High Risk Agents', value: stats.highRiskAgents, sub: 'Prioritize remediation', color: '#ea580c' },
        { label: 'Avg Risk Score', value: `${stats.averageRiskScore.toFixed(1)}/100`, sub: `Top threat: ${stats.topThreat}`, color: '#6b7280' },
      ].map(({ label, value, sub, color }) => (
        <div key={label} style={{
          background: '#fff',
          border: '1px solid #e5e7eb',
          borderRadius: 8,
          padding: '16px 20px',
        }}>
          <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 4 }}>{label}</div>
          <div style={{ fontSize: 24, fontWeight: 700, color }}>{value}</div>
          <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 2 }}>{sub}</div>
        </div>
      ))}
    </div>
  );
}

function AgentDetailModal({ agentSpiffeId, onClose }: { agentSpiffeId: string; onClose: () => void }) {
  const [risk, setRisk] = useState<AgentFairRisk | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [computing, setComputing] = useState(false);

  const loadRisk = () => {
    setLoading(true);
    api.post('/fair-risk/compute', { agentSpiffeId })
      .then(r => setRisk(r.data))
      .catch(() => setError('Failed to load risk data'))
      .finally(() => setLoading(false));
  };

  useEffect(() => { loadRisk(); }, [agentSpiffeId]);

  const handleRecompute = async () => {
    setComputing(true);
    try {
      const r = await api.post('/fair-risk/compute', {
        agentSpiffeId,
        monteCarloIterations: 10000,
      });
      setRisk(r.data);
    } finally {
      setComputing(false);
    }
  };

  return (
    <div style={{
      position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000,
    }} onClick={onClose}>
      <div style={{
        background: '#fff', borderRadius: 12, padding: 28, width: 720, maxWidth: '95vw',
        maxHeight: '85vh', overflow: 'auto',
      }} onClick={e => e.stopPropagation()}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <h2 style={{ margin: 0, fontSize: 18 }}>FAIR Risk Analysis</h2>
          <button onClick={onClose} style={{ border: 'none', background: 'none', cursor: 'pointer', fontSize: 18 }}>✕</button>
        </div>

        {loading && <div style={{ textAlign: 'center', padding: 40 }}>Computing FAIR risk model…</div>}
        {error && <div style={{ color: '#dc2626', padding: 20 }}>{error}</div>}

        {risk && (
          <>
            <div style={{ marginBottom: 16 }}>
              <div style={{ fontSize: 13, color: '#6b7280' }}>{risk.agentSpiffeId}</div>
              <div style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>{risk.agentName}</div>
              <div style={{ display: 'flex', gap: 12, marginTop: 8, alignItems: 'center' }}>
                <TierBadge tier={risk.riskTier} />
                <span style={{ fontSize: 14, color: '#374151' }}>
                  ALE: <strong>{formatUsd(risk.annualLossExpectancy)}</strong>/year
                </span>
                <span style={{ fontSize: 14, color: '#374151' }}>
                  VaR@90%: <strong>{formatUsd(risk.monteCarlo.valueAtRisk)}</strong>
                </span>
              </div>
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 16, marginBottom: 20 }}>
              <div style={{ background: '#f9fafb', borderRadius: 8, padding: 16 }}>
                <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 13 }}>Loss Event Frequency (LEF)</div>
                <table style={{ width: '100%', fontSize: 12 }}>
                  <tbody>
                    {[
                      ['Min', risk.lef.min.toFixed(2)],
                      ['Most Likely', risk.lef.mostLikely.toFixed(2)],
                      ['Max', risk.lef.max.toFixed(2)],
                      ['Mean', risk.lef.mean.toFixed(2)],
                      ['Vulnerability', `${(risk.lef.vulnerability * 100).toFixed(0)}%`],
                    ].map(([k, v]) => (
                      <tr key={k}>
                        <td style={{ color: '#6b7280', paddingBottom: 4 }}>{k}</td>
                        <td style={{ fontWeight: 600, textAlign: 'right' }}>{v} events/yr</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>

              <div style={{ background: '#f9fafb', borderRadius: 8, padding: 16 }}>
                <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 13 }}>Loss Magnitude (LM)</div>
                <table style={{ width: '100%', fontSize: 12 }}>
                  <tbody>
                    {[
                      ['Min', formatUsd(risk.lm.min)],
                      ['Most Likely', formatUsd(risk.lm.mostLikely)],
                      ['Max', formatUsd(risk.lm.max)],
                      ['Primary Loss', formatUsd(risk.lm.primaryLoss)],
                      ['Secondary Loss', formatUsd(risk.lm.secondaryLoss)],
                    ].map(([k, v]) => (
                      <tr key={k}>
                        <td style={{ color: '#6b7280', paddingBottom: 4 }}>{k}</td>
                        <td style={{ fontWeight: 600, textAlign: 'right' }}>{v}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <div style={{ marginBottom: 20 }}>
              <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 13 }}>
                Top Risk Drivers
              </div>
              {risk.topRiskDrivers.map(d => (
                <div key={d.factor} style={{
                  display: 'flex', alignItems: 'center', gap: 12, marginBottom: 8,
                }}>
                  <div style={{ flex: 1 }}>
                    <div style={{ fontSize: 13, fontWeight: 500 }}>{d.factor}</div>
                    <div style={{ fontSize: 11, color: '#6b7280' }}>{d.description}</div>
                  </div>
                  <div style={{ width: 80 }}>
                    <div style={{ background: '#e5e7eb', height: 6, borderRadius: 3 }}>
                      <div style={{
                        width: `${d.contribution}%`, height: '100%',
                        background: '#dc2626', borderRadius: 3,
                      }} />
                    </div>
                    <div style={{ fontSize: 11, textAlign: 'right', color: '#dc2626', fontWeight: 600 }}>
                      {d.contribution}%
                    </div>
                  </div>
                </div>
              ))}
            </div>

            <div style={{ marginBottom: 20 }}>
              <div style={{ fontWeight: 600, marginBottom: 10, fontSize: 13 }}>
                Remediation Recommendations
              </div>
              {risk.remediationRecommendations.map((r, i) => (
                <div key={i} style={{
                  background: '#f9fafb', border: '1px solid #e5e7eb', borderRadius: 6,
                  padding: '10px 14px', marginBottom: 8,
                }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                    <span style={{ fontWeight: 600, fontSize: 13 }}>{r.action}</span>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                      <TierBadge tier={r.priority} />
                      <span style={{ fontSize: 12, color: '#16a34a', fontWeight: 600 }}>
                        −{r.estimatedRiskReduction}% risk
                      </span>
                    </div>
                  </div>
                  <div style={{ fontSize: 12, color: '#6b7280', marginTop: 4 }}>{r.description}</div>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
              <span style={{ fontSize: 11, color: '#9ca3af' }}>
                Computed at {new Date(risk.computedAt).toLocaleString()} ({risk.monteCarlo.iterations.toLocaleString()} Monte Carlo iterations)
              </span>
              <button
                onClick={handleRecompute}
                disabled={computing}
                style={{
                  background: '#2563eb', color: '#fff', border: 'none',
                  borderRadius: 6, padding: '8px 16px', cursor: 'pointer', fontSize: 13,
                }}
              >
                {computing ? 'Recomputing…' : 'Recompute (10K iterations)'}
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

export default function FairRiskDashboard() {
  const [data, setData] = useState<RiskDashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  const [refreshing, setRefreshing] = useState(false);
  const [showAll, setShowAll] = useState(false);

  const loadDashboard = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.get('/fair-risk/dashboard');
      setData(res.data);
    } catch {
      setError('Failed to load risk dashboard');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadDashboard(); }, []);

  const handleRefreshAll = async () => {
    setRefreshing(true);
    try {
      await api.post('/fair-risk/refresh', { incrementalOnly: false });
      await loadDashboard();
    } finally {
      setRefreshing(false);
    }
  };

  const agents = data
    ? (showAll ? data.allRankedAgents : data.topRiskyAgents)
    : [];

  return (
    <div style={{ padding: 24, fontFamily: 'system-ui, sans-serif' }}>
      {selectedAgent && (
        <AgentDetailModal
          agentSpiffeId={selectedAgent}
          onClose={() => setSelectedAgent(null)}
        />
      )}

      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
        <div>
          <h1 style={{ margin: 0, fontSize: 22 }}>FAIR Risk Prioritization</h1>
          <p style={{ margin: '4px 0 0', color: '#6b7280', fontSize: 13 }}>
            Factor Analysis of Information Risk — AIMS Layer 9 Compliance
          </p>
        </div>
        <button
          onClick={handleRefreshAll}
          disabled={refreshing}
          style={{
            background: refreshing ? '#e5e7eb' : '#2563eb',
            color: refreshing ? '#9ca3af' : '#fff',
            border: 'none', borderRadius: 6, padding: '8px 16px',
            cursor: refreshing ? 'not-allowed' : 'pointer', fontSize: 13,
          }}
        >
          {refreshing ? 'Refreshing…' : 'Refresh All Risk Scores'}
        </button>
      </div>

      {loading && <div style={{ textAlign: 'center', padding: 60, color: '#6b7280' }}>Loading FAIR risk dashboard…</div>}
      {error && <div style={{ color: '#dc2626', padding: 20 }}>{error}</div>}

      {data && (
        <>
          <PlatformStatsPanel stats={data.platformStats} />

          <div style={{ background: '#fff', border: '1px solid #e5e7eb', borderRadius: 8 }}>
            <div style={{
              padding: '16px 20px', borderBottom: '1px solid #e5e7eb',
              display: 'flex', justifyContent: 'space-between', alignItems: 'center',
            }}>
              <h2 style={{ margin: 0, fontSize: 16 }}>
                {showAll ? 'All Agents by Risk' : 'Top 10 Riskiest Agents'}
              </h2>
              <button
                onClick={() => setShowAll(!showAll)}
                style={{ border: '1px solid #d1d5db', background: '#fff', borderRadius: 6, padding: '5px 12px', cursor: 'pointer', fontSize: 12 }}
              >
                {showAll ? 'Show Top 10' : `Show All (${data.allRankedAgents.length})`}
              </button>
            </div>

            <table style={{ width: '100%', borderCollapse: 'collapse' }}>
              <thead>
                <tr style={{ background: '#f9fafb' }}>
                  {['#', 'Agent', 'Risk Tier', 'Risk Score', 'ALE / Year', 'Top Threat', 'Remediation'].map(h => (
                    <th key={h} style={{ padding: '10px 16px', textAlign: 'left', fontSize: 12, color: '#6b7280', fontWeight: 600, borderBottom: '1px solid #e5e7eb' }}>
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {agents.map(agent => (
                  <tr
                    key={agent.agentId}
                    style={{ cursor: 'pointer', borderBottom: '1px solid #f3f4f6' }}
                    onClick={() => setSelectedAgent(agent.agentSpiffeId)}
                    onMouseEnter={e => (e.currentTarget.style.background = '#f9fafb')}
                    onMouseLeave={e => (e.currentTarget.style.background = '#fff')}
                  >
                    <td style={{ padding: '12px 16px', fontWeight: 700, color: '#9ca3af', fontSize: 13 }}>
                      #{agent.rank}
                    </td>
                    <td style={{ padding: '12px 16px' }}>
                      <div style={{ fontWeight: 600, fontSize: 13 }}>{agent.agentName}</div>
                      <div style={{ fontSize: 11, color: '#9ca3af', fontFamily: 'monospace' }}>
                        {agent.agentSpiffeId.length > 50
                          ? '…' + agent.agentSpiffeId.slice(-40)
                          : agent.agentSpiffeId}
                      </div>
                    </td>
                    <td style={{ padding: '12px 16px' }}><TierBadge tier={agent.riskTier} /></td>
                    <td style={{ padding: '12px 16px', minWidth: 120 }}>
                      <RiskScoreBar score={agent.riskScore} tier={agent.riskTier} />
                    </td>
                    <td style={{ padding: '12px 16px', fontWeight: 600, color: TIER_COLORS[agent.riskTier] }}>
                      {formatUsd(agent.annualLossExpectancy)}
                    </td>
                    <td style={{ padding: '12px 16px', fontSize: 12, color: '#374151' }}>
                      {agent.topRiskDrivers[0]?.factor ?? '—'}
                    </td>
                    <td style={{ padding: '12px 16px', fontSize: 12, color: '#2563eb', maxWidth: 180 }}>
                      {agent.primaryRemediation}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>

            {agents.length === 0 && (
              <div style={{ padding: 40, textAlign: 'center', color: '#9ca3af' }}>
                No risk scores computed yet. Click "Refresh All Risk Scores" to begin.
              </div>
            )}
          </div>

          <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 12, textAlign: 'right' }}>
            Dashboard generated: {new Date(data.generatedAt).toLocaleString()}
          </div>
        </>
      )}
    </div>
  );
}
