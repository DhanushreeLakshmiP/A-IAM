import React, { useEffect, useState } from 'react';
import { api } from '../api';

/**
 * Compliance Dashboard — Sprint 17, Task 17.6
 *
 * Real-time compliance posture across SOX, HIPAA, GDPR, EU AI Act,
 * and NIST AI RMF. Provides drill-down to non-compliant agents and
 * evidence export (PDF, CSV, JSON).
 *
 * Per FR-16 (AIMS Layer 9): "Compliance dashboard: real-time compliance
 * posture across all regulations; drill-down to non-compliant agents/actions;
 * evidence export."
 */

// ─── Types ───────────────────────────────────────────────────────────────────

interface FrameworkSummary {
  framework: string;
  status: string;
  score: number;
  compliantAgents: number;
  nonCompliantAgents: number;
  totalAgents: number;
  criticalFindings: number;
  highFindings: number;
  mediumFindings: number;
  lowFindings: number;
  lastAssessedAt: string;
  trend: string;
}

interface NonCompliantAgent {
  agentSpiffeId: string;
  agentName: string;
  frameworks: string[];
  findingCount: number;
  criticalFindings: number;
  riskScore: number;
  lastViolationAt: string;
}

interface ComplianceFinding {
  id: string;
  framework: string;
  controlId: string;
  controlName: string;
  severity: string;
  agentSpiffeId: string;
  agentName: string;
  description: string;
  remediation: string;
  status: string;
  detectedAt: string;
  correlationId?: string;
}

interface DashboardData {
  overallScore: number;
  overallStatus: string;
  frameworks: FrameworkSummary[];
  nonCompliantAgents: NonCompliantAgent[];
  recentFindings: ComplianceFinding[];
  stats: {
    totalAgents: number;
    compliantAgents: number;
    agentsWithFindings: number;
    openFindings: number;
    resolvedFindingsLast30Days: number;
    sodViolationsThisQuarter: number;
    hipaaBreachesOpen: number;
    dsarsPending: number;
    highRiskAiAgents: number;
  };
  generatedAt: string;
}

// ─── Color Maps ───────────────────────────────────────────────────────────────

const STATUS_COLORS: Record<string, string> = {
  COMPLIANT: '#22c55e',
  NON_COMPLIANT: '#ef4444',
  PARTIAL: '#f59e0b',
  PENDING_REVIEW: '#3b82f6',
  NOT_APPLICABLE: '#6b7280',
};

const SEVERITY_COLORS: Record<string, string> = {
  CRITICAL: '#dc2626',
  HIGH: '#f97316',
  MEDIUM: '#f59e0b',
  LOW: '#3b82f6',
  INFO: '#6b7280',
};

const FRAMEWORK_COLORS: Record<string, string> = {
  SOX: '#7c3aed',
  HIPAA: '#0891b2',
  GDPR: '#0d9488',
  DPDPA: '#0d9488',
  EU_AI_ACT: '#1d4ed8',
  NIST_AI_RMF: '#374151',
};

const FRAMEWORK_LABELS: Record<string, string> = {
  SOX: 'SOX',
  HIPAA: 'HIPAA',
  GDPR: 'GDPR',
  DPDPA: 'DPDPA',
  EU_AI_ACT: 'EU AI Act',
  NIST_AI_RMF: 'NIST AI RMF',
};

// ─── Main Component ───────────────────────────────────────────────────────────

export function ComplianceDashboard() {
  const [data, setData] = useState<DashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState<'overview' | 'sox' | 'hipaa' | 'gdpr' | 'eu-ai-act' | 'privacy'>('overview');
  const [drilldownFramework, setDrilldownFramework] = useState<string | null>(null);
  const [drilldownFindings, setDrilldownFindings] = useState<ComplianceFinding[]>([]);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState('');

  const loadDashboard = async () => {
    setLoading(true);
    setError('');
    try {
      const result = await api.getComplianceDashboard();
      setData(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load compliance dashboard');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadDashboard(); }, []);

  const handleDrilldown = async (framework: string) => {
    setDrilldownFramework(framework);
    try {
      const result = await api.getFrameworkFindings(framework, {});
      setDrilldownFindings(result.data || []);
    } catch {
      setDrilldownFindings([]);
    }
  };

  const handleExport = async (framework: string, format: 'PDF' | 'CSV' | 'JSON') => {
    setExporting(true);
    setExportError('');
    try {
      const result = await api.exportCompliance({ framework, format });
      // Create download
      const blob = new Blob([typeof result === 'string' ? result : JSON.stringify(result, null, 2)], {
        type: format === 'CSV' ? 'text/csv' : 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `compliance-${framework.toLowerCase()}-${Date.now()}.${format.toLowerCase()}`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExporting(false);
    }
  };

  if (loading) {
    return (
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'center', height: '400px', color: '#6b7280' }}>
        Loading compliance dashboard...
      </div>
    );
  }

  return (
    <div style={{ fontFamily: 'system-ui, sans-serif' }}>
      {/* Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '24px' }}>
        <div>
          <h2 style={{ margin: 0, fontSize: '20px', fontWeight: 700 }}>Compliance Dashboard</h2>
          <p style={{ margin: '4px 0 0', fontSize: '13px', color: '#6b7280' }}>
            FR-16/FR-17 — SOX · HIPAA · GDPR/DPDPA · EU AI Act · NIST AI RMF · AIMS Layer 8–9
          </p>
        </div>
        <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
          {data && (
            <span style={{ fontSize: '12px', color: '#9ca3af' }}>
              Updated {new Date(data.generatedAt).toLocaleString()}
            </span>
          )}
          <button
            onClick={loadDashboard}
            style={{ padding: '8px 14px', background: '#f3f4f6', border: '1px solid #d1d5db', borderRadius: '6px', cursor: 'pointer', fontSize: '13px' }}
          >
            Refresh
          </button>
        </div>
      </div>

      {error && (
        <div style={{ padding: '12px', background: '#fef2f2', color: '#dc2626', borderRadius: '8px', marginBottom: '16px' }}>
          {error}
          <button onClick={() => setError('')} style={{ float: 'right', background: 'none', border: 'none', cursor: 'pointer', color: '#dc2626' }}>✕</button>
        </div>
      )}

      {data && (
        <>
          {/* Overall Score */}
          <div style={{ background: '#fff', borderRadius: '12px', padding: '24px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', marginBottom: '24px', display: 'flex', alignItems: 'center', gap: '24px' }}>
            <div style={{ textAlign: 'center' }}>
              <div style={{
                width: '80px', height: '80px', borderRadius: '50%',
                background: `conic-gradient(${STATUS_COLORS[data.overallStatus] || '#3b82f6'} ${data.overallScore * 3.6}deg, #f3f4f6 0deg)`,
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                fontSize: '22px', fontWeight: 700,
              }}>
                <div style={{ width: '64px', height: '64px', borderRadius: '50%', background: '#fff', display: 'flex', alignItems: 'center', justifyContent: 'center', fontSize: '20px', fontWeight: 700, color: STATUS_COLORS[data.overallStatus] }}>
                  {data.overallScore}
                </div>
              </div>
              <div style={{ fontSize: '11px', color: '#6b7280', marginTop: '4px' }}>Overall Score</div>
            </div>
            <div style={{ flex: 1 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '8px' }}>
                <Badge label={data.overallStatus.replace('_', ' ')} color={STATUS_COLORS[data.overallStatus]} />
                <span style={{ fontSize: '15px', fontWeight: 600, color: '#1a1a2e' }}>Platform Compliance Posture</span>
              </div>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: '12px' }}>
                <StatMini label="SOD Violations" value={data.stats.sodViolationsThisQuarter} warn={data.stats.sodViolationsThisQuarter > 0} />
                <StatMini label="HIPAA Breaches" value={data.stats.hipaaBreachesOpen} warn={data.stats.hipaaBreachesOpen > 0} />
                <StatMini label="DSARs Pending" value={data.stats.dsarsPending} warn={data.stats.dsarsPending > 0} />
                <StatMini label="High-Risk AI" value={data.stats.highRiskAiAgents} warn={data.stats.highRiskAiAgents > 0} />
                <StatMini label="Open Findings" value={data.stats.openFindings} warn={data.stats.openFindings > 0} />
              </div>
            </div>
          </div>

          {/* Framework Status Grid */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '16px', marginBottom: '24px' }}>
            {data.frameworks.map((fw) => (
              <FrameworkCard
                key={fw.framework}
                fw={fw}
                onDrilldown={() => handleDrilldown(fw.framework)}
                onExport={(fmt) => handleExport(fw.framework, fmt)}
                exporting={exporting}
              />
            ))}
          </div>

          {/* Tabs */}
          <div style={{ display: 'flex', gap: '4px', marginBottom: '16px', borderBottom: '1px solid #e5e7eb' }}>
            {(['overview', 'sox', 'hipaa', 'gdpr', 'eu-ai-act', 'privacy'] as const).map((tab) => (
              <button
                key={tab}
                onClick={() => setActiveTab(tab)}
                style={{
                  padding: '8px 14px', border: 'none', cursor: 'pointer',
                  fontSize: '13px', fontWeight: activeTab === tab ? 600 : 400,
                  color: activeTab === tab ? '#3b82f6' : '#6b7280',
                  background: 'none',
                  borderBottom: activeTab === tab ? '2px solid #3b82f6' : '2px solid transparent',
                  marginBottom: '-1px',
                  textTransform: 'capitalize',
                }}
              >
                {tab === 'eu-ai-act' ? 'EU AI Act' : tab.toUpperCase()}
              </button>
            ))}
          </div>

          {/* Overview Tab */}
          {activeTab === 'overview' && (
            <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '16px' }}>
              {/* Non-compliant agents */}
              <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
                <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Non-Compliant Agents</h3>
                {data.nonCompliantAgents.length === 0 ? (
                  <div style={{ color: '#22c55e', fontSize: '13px', padding: '8px 0' }}>All agents compliant ✓</div>
                ) : (
                  <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
                    <thead>
                      <tr style={{ borderBottom: '1px solid #f3f4f6' }}>
                        <th style={thStyle}>Agent</th>
                        <th style={thStyle}>Frameworks</th>
                        <th style={thStyle}>Findings</th>
                        <th style={thStyle}>Risk</th>
                      </tr>
                    </thead>
                    <tbody>
                      {data.nonCompliantAgents.map((agent) => (
                        <tr key={agent.agentSpiffeId} style={{ borderBottom: '1px solid #f9fafb' }}>
                          <td style={tdStyle}>
                            <strong style={{ fontSize: '12px' }}>{agent.agentName}</strong>
                            <div style={{ fontSize: '10px', color: '#9ca3af', fontFamily: 'monospace' }}>
                              {agent.agentSpiffeId.split('/').slice(-2).join('/')}
                            </div>
                          </td>
                          <td style={tdStyle}>
                            {agent.frameworks.map((fw) => (
                              <span key={fw} style={{ display: 'inline-block', marginRight: '2px', marginBottom: '2px', padding: '1px 5px', background: (FRAMEWORK_COLORS[fw] || '#6b7280') + '20', color: FRAMEWORK_COLORS[fw] || '#6b7280', borderRadius: '8px', fontSize: '10px', fontWeight: 600 }}>
                                {FRAMEWORK_LABELS[fw] || fw}
                              </span>
                            ))}
                          </td>
                          <td style={{ ...tdStyle, fontWeight: 600, color: agent.criticalFindings > 0 ? '#dc2626' : '#f97316' }}>
                            {agent.findingCount}
                          </td>
                          <td style={tdStyle}>
                            <div style={{ width: '40px', height: '6px', background: '#f3f4f6', borderRadius: '3px', overflow: 'hidden' }}>
                              <div style={{ height: '100%', width: `${agent.riskScore * 100}%`, background: agent.riskScore > 0.7 ? '#ef4444' : agent.riskScore > 0.4 ? '#f59e0b' : '#22c55e', borderRadius: '3px' }} />
                            </div>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>

              {/* Recent Findings */}
              <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
                <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Recent Findings</h3>
                {data.recentFindings.length === 0 ? (
                  <div style={{ color: '#22c55e', fontSize: '13px', padding: '8px 0' }}>No recent findings ✓</div>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                    {data.recentFindings.map((f) => (
                      <FindingCard key={f.id} finding={f} />
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* SOX Tab */}
          {activeTab === 'sox' && <SoxPanel />}

          {/* HIPAA Tab */}
          {activeTab === 'hipaa' && <HipaaPanel />}

          {/* GDPR Tab */}
          {activeTab === 'gdpr' && <GdprPanel />}

          {/* EU AI Act Tab */}
          {activeTab === 'eu-ai-act' && <EuAiActPanel />}

          {/* Privacy Tab */}
          {activeTab === 'privacy' && <PrivacyPanel />}
        </>
      )}

      {/* Drilldown Modal */}
      {drilldownFramework && (
        <DrilldownModal
          framework={drilldownFramework}
          findings={drilldownFindings}
          onClose={() => { setDrilldownFramework(null); setDrilldownFindings([]); }}
          onExport={(fmt) => handleExport(drilldownFramework, fmt)}
          exporting={exporting}
        />
      )}

      {exportError && (
        <div style={{ position: 'fixed', bottom: '16px', right: '16px', padding: '12px 16px', background: '#fef2f2', color: '#dc2626', borderRadius: '8px', boxShadow: '0 4px 12px rgba(0,0,0,0.1)', zIndex: 2000 }}>
          Export failed: {exportError}
          <button onClick={() => setExportError('')} style={{ marginLeft: '8px', background: 'none', border: 'none', cursor: 'pointer', color: '#dc2626', fontWeight: 600 }}>✕</button>
        </div>
      )}
    </div>
  );
}

// ─── Framework Card ───────────────────────────────────────────────────────────

function FrameworkCard({ fw, onDrilldown, onExport, exporting }: {
  fw: FrameworkSummary;
  onDrilldown: () => void;
  onExport: (fmt: 'PDF' | 'CSV' | 'JSON') => void;
  exporting: boolean;
}) {
  const color = STATUS_COLORS[fw.status] || '#6b7280';
  const fwColor = FRAMEWORK_COLORS[fw.framework] || '#6b7280';

  return (
    <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', borderTop: `3px solid ${fwColor}` }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '12px' }}>
        <div>
          <div style={{ fontSize: '13px', fontWeight: 700, color: fwColor }}>{FRAMEWORK_LABELS[fw.framework] || fw.framework}</div>
          <Badge label={fw.status.replace('_', ' ')} color={color} />
        </div>
        <div style={{ textAlign: 'right' }}>
          <div style={{ fontSize: '24px', fontWeight: 700, color }}>
            {fw.score}
          </div>
          <div style={{ fontSize: '10px', color: '#9ca3af' }}>/ 100</div>
        </div>
      </div>

      {/* Score bar */}
      <div style={{ height: '6px', background: '#f3f4f6', borderRadius: '3px', marginBottom: '12px', overflow: 'hidden' }}>
        <div style={{ height: '100%', width: `${fw.score}%`, background: color, borderRadius: '3px', transition: 'width 0.3s ease' }} />
      </div>

      {/* Finding counts */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '12px', fontSize: '11px' }}>
        {fw.criticalFindings > 0 && <FindingBadge count={fw.criticalFindings} severity="CRITICAL" />}
        {fw.highFindings > 0 && <FindingBadge count={fw.highFindings} severity="HIGH" />}
        {fw.mediumFindings > 0 && <FindingBadge count={fw.mediumFindings} severity="MEDIUM" />}
        {fw.lowFindings > 0 && <FindingBadge count={fw.lowFindings} severity="LOW" />}
        {fw.criticalFindings === 0 && fw.highFindings === 0 && fw.mediumFindings === 0 && fw.lowFindings === 0 && (
          <span style={{ fontSize: '11px', color: '#22c55e' }}>No findings ✓</span>
        )}
      </div>

      {/* Agent compliance */}
      <div style={{ fontSize: '11px', color: '#6b7280', marginBottom: '8px' }}>
        {fw.compliantAgents}/{fw.totalAgents} agents compliant
        {fw.trend !== 'STABLE' && (
          <span style={{ marginLeft: '6px', color: fw.trend === 'IMPROVING' ? '#22c55e' : '#ef4444', fontWeight: 600 }}>
            {fw.trend === 'IMPROVING' ? '↑' : '↓'}
          </span>
        )}
      </div>

      {/* Actions */}
      <div style={{ display: 'flex', gap: '6px' }}>
        <button
          onClick={onDrilldown}
          style={{ flex: 1, padding: '6px 10px', background: '#f9fafb', border: '1px solid #e5e7eb', borderRadius: '5px', cursor: 'pointer', fontSize: '11px', fontWeight: 600, color: '#374151' }}
        >
          View Findings
        </button>
        <div style={{ position: 'relative' }}>
          <select
            onChange={(e) => { if (e.target.value) { onExport(e.target.value as 'PDF' | 'CSV' | 'JSON'); e.target.value = ''; } }}
            disabled={exporting}
            style={{ padding: '6px 8px', background: '#f9fafb', border: '1px solid #e5e7eb', borderRadius: '5px', cursor: 'pointer', fontSize: '11px', color: '#374151' }}
          >
            <option value="">Export</option>
            <option value="JSON">JSON</option>
            <option value="CSV">CSV</option>
            <option value="PDF">PDF</option>
          </select>
        </div>
      </div>
    </div>
  );
}

// ─── SOX Panel ────────────────────────────────────────────────────────────────

function SoxPanel() {
  const [violations, setViolations] = useState<any[]>([]);
  const [rules, setRules] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [generateQuarter, setGenerateQuarter] = useState('');
  const [generating, setGenerating] = useState(false);
  const [pkg, setPkg] = useState<any>(null);

  useEffect(() => {
    Promise.all([
      api.listSodViolations({}),
      api.getSodRules(),
    ]).then(([v, r]) => {
      setViolations(v.data || []);
      setRules(r.rules || []);
    }).finally(() => setLoading(false));
  }, []);

  const handleGenerateEvidence = async () => {
    if (!generateQuarter) return;
    setGenerating(true);
    try {
      const result = await api.generateSoxEvidence({ quarter: generateQuarter, includeDelegationChains: true });
      setPkg(result);
    } finally {
      setGenerating(false);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '16px' }}>
      <div>
        <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', marginBottom: '16px' }}>
          <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>SoD Rules ({rules.length})</h3>
          {rules.map((rule) => (
            <div key={rule.ruleId} style={{ padding: '8px', borderBottom: '1px solid #f3f4f6' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span style={{ fontSize: '13px', fontWeight: 600 }}>{rule.ruleName}</span>
                <Badge label={rule.enforcement} color={rule.enforcement === 'BLOCK' ? '#dc2626' : '#f59e0b'} />
              </div>
              <div style={{ fontSize: '11px', color: '#6b7280', marginTop: '4px' }}>{rule.description}</div>
              <div style={{ fontSize: '11px', color: '#9ca3af', marginTop: '4px' }}>
                Conflicts: {rule.conflictingActions.join(', ')}
              </div>
            </div>
          ))}
        </div>

        <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
          <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Recent SoD Violations ({violations.length})</h3>
          {loading ? <div style={{ color: '#6b7280', fontSize: '13px' }}>Loading...</div> :
            violations.length === 0 ? <div style={{ color: '#22c55e', fontSize: '13px' }}>No violations found ✓</div> :
            violations.map((v) => (
              <div key={v.id} style={{ padding: '8px', borderBottom: '1px solid #f3f4f6', fontSize: '12px' }}>
                <div style={{ display: 'flex', justifyContent: 'space-between' }}>
                  <span style={{ fontWeight: 600 }}>{v.ruleName}</span>
                  <Badge label={v.blocked ? 'BLOCKED' : 'LOGGED'} color={v.blocked ? '#dc2626' : '#f59e0b'} />
                </div>
                <div style={{ color: '#6b7280', marginTop: '2px' }}>
                  Agent: {v.agentSpiffeId.split('/').pop()} | Action: {v.action} | {new Date(v.detectedAt).toLocaleString()}
                </div>
              </div>
            ))
          }
        </div>
      </div>

      <div>
        <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
          <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Evidence Package</h3>
          <div style={{ marginBottom: '12px' }}>
            <label style={{ fontSize: '12px', fontWeight: 600, color: '#374151', display: 'block', marginBottom: '4px' }}>Quarter (e.g. 2026-Q1)</label>
            <input
              value={generateQuarter}
              onChange={(e) => setGenerateQuarter(e.target.value)}
              placeholder="2026-Q1"
              style={{ width: '100%', padding: '8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '13px', boxSizing: 'border-box' }}
            />
          </div>
          <button
            onClick={handleGenerateEvidence}
            disabled={!generateQuarter || generating}
            style={{ width: '100%', padding: '8px', background: '#7c3aed', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '13px', fontWeight: 600, opacity: generating ? 0.7 : 1 }}
          >
            {generating ? 'Generating...' : 'Generate Evidence Package'}
          </button>

          {pkg && (
            <div style={{ marginTop: '12px', padding: '10px', background: '#f0fdf4', borderRadius: '6px', border: '1px solid #bbf7d0' }}>
              <div style={{ fontSize: '12px', fontWeight: 600, color: '#15803d', marginBottom: '8px' }}>Package Ready</div>
              <div style={{ fontSize: '11px', color: '#374151' }}>Quarter: {pkg.quarter}</div>
              <div style={{ fontSize: '11px', color: '#374151' }}>Violations: {pkg.violationCount}</div>
              <div style={{ fontSize: '11px', color: '#374151' }}>Transactions: {pkg.transactionCount}</div>
              <Badge label={pkg.status} color="#22c55e" />
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── HIPAA Panel ──────────────────────────────────────────────────────────────

function HipaaPanel() {
  const [phiAccess, setPhiAccess] = useState<any[]>([]);
  const [categories, setCategories] = useState<Record<string, string[]>>({});
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.listPhiAccess({}),
      api.getPhiCategories(),
    ]).then(([p, c]) => {
      setPhiAccess(p.data || []);
      setCategories(c.categories || {});
    }).finally(() => setLoading(false));
  }, []);

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '16px' }}>
      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>PHI Access Records</h3>
        {loading ? <div style={{ color: '#6b7280', fontSize: '13px' }}>Loading...</div> :
          phiAccess.length === 0 ? <div style={{ color: '#6b7280', fontSize: '13px' }}>No PHI access records found.</div> :
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                <th style={thStyle}>Agent</th>
                <th style={thStyle}>Category</th>
                <th style={thStyle}>Min. Necessary</th>
                <th style={thStyle}>Accessed</th>
              </tr>
            </thead>
            <tbody>
              {phiAccess.map((r) => (
                <tr key={r.id} style={{ borderBottom: '1px solid #f9fafb' }}>
                  <td style={tdStyle}><span style={{ fontFamily: 'monospace', fontSize: '11px' }}>{r.agentSpiffeId.split('/').pop()}</span></td>
                  <td style={tdStyle}><Badge label={r.phiCategory} color="#0891b2" /></td>
                  <td style={tdStyle}>
                    {r.minimumNecessaryApplied
                      ? <Badge label="Applied" color="#22c55e" />
                      : <Badge label="Not Applied" color="#6b7280" />}
                  </td>
                  <td style={{ ...tdStyle, fontSize: '11px', color: '#6b7280' }}>
                    {new Date(r.accessedAt).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        }
      </div>

      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>PHI Categories</h3>
        {Object.entries(categories).map(([cat, scopes]) => (
          <div key={cat} style={{ padding: '6px 0', borderBottom: '1px solid #f3f4f6' }}>
            <div style={{ fontSize: '12px', fontWeight: 600, color: '#0891b2' }}>{cat}</div>
            <div style={{ fontSize: '11px', color: '#9ca3af', marginTop: '2px' }}>
              Min. scopes: {scopes.length}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── GDPR Panel ───────────────────────────────────────────────────────────────

function GdprPanel() {
  const [consents, setConsents] = useState<any[]>([]);
  const [dsarForm, setDsarForm] = useState({ subjectId: '', requestType: 'ACCESS', notes: '' });
  const [dsarResult, setDsarResult] = useState<any>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.listConsents({}).then((d) => setConsents(d.data || [])).finally(() => setLoading(false));
  }, []);

  const handleSubmitDsar = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      const result = await api.submitDsar(dsarForm);
      setDsarResult(result);
    } catch {}
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '16px' }}>
      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Active Consents ({consents.length})</h3>
        {loading ? <div style={{ color: '#6b7280', fontSize: '13px' }}>Loading...</div> :
          consents.length === 0 ? <div style={{ color: '#6b7280', fontSize: '13px' }}>No consent records found.</div> :
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
            <thead>
              <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                <th style={thStyle}>Subject ID</th>
                <th style={thStyle}>Agent</th>
                <th style={thStyle}>Legal Basis</th>
                <th style={thStyle}>Residency</th>
                <th style={thStyle}>Status</th>
              </tr>
            </thead>
            <tbody>
              {consents.map((c) => (
                <tr key={c.id} style={{ borderBottom: '1px solid #f9fafb' }}>
                  <td style={tdStyle}><span style={{ fontFamily: 'monospace', fontSize: '11px' }}>{c.subjectId.slice(0, 12)}…</span></td>
                  <td style={tdStyle}><span style={{ fontFamily: 'monospace', fontSize: '11px' }}>{c.agentSpiffeId.split('/').pop()}</span></td>
                  <td style={tdStyle}><Badge label={c.legalBasis} color="#0d9488" /></td>
                  <td style={tdStyle}>{c.dataResidency || '—'}</td>
                  <td style={tdStyle}><Badge label={c.active ? 'ACTIVE' : 'REVOKED'} color={c.active ? '#22c55e' : '#dc2626'} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        }
      </div>

      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Submit DSAR</h3>
        <form onSubmit={handleSubmitDsar}>
          <div style={{ marginBottom: '8px' }}>
            <label style={{ fontSize: '12px', fontWeight: 600, color: '#374151', display: 'block', marginBottom: '4px' }}>Subject ID</label>
            <input value={dsarForm.subjectId} onChange={(e) => setDsarForm({ ...dsarForm, subjectId: e.target.value })} required
              style={{ width: '100%', padding: '6px 8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '12px', boxSizing: 'border-box' }} />
          </div>
          <div style={{ marginBottom: '8px' }}>
            <label style={{ fontSize: '12px', fontWeight: 600, color: '#374151', display: 'block', marginBottom: '4px' }}>Request Type</label>
            <select value={dsarForm.requestType} onChange={(e) => setDsarForm({ ...dsarForm, requestType: e.target.value })}
              style={{ width: '100%', padding: '6px 8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '12px' }}>
              <option value="ACCESS">Right of Access</option>
              <option value="ERASURE">Right to Erasure</option>
              <option value="PORTABILITY">Data Portability</option>
              <option value="RECTIFICATION">Rectification</option>
              <option value="OBJECTION">Objection</option>
            </select>
          </div>
          <button type="submit" style={{ width: '100%', padding: '8px', background: '#0d9488', color: '#fff', border: 'none', borderRadius: '6px', cursor: 'pointer', fontSize: '12px', fontWeight: 600 }}>
            Submit DSAR
          </button>
          {dsarResult && (
            <div style={{ marginTop: '8px', padding: '8px', background: '#f0fdf4', borderRadius: '6px', fontSize: '11px' }}>
              DSAR submitted. Due by: {new Date(dsarResult.dueAt).toLocaleDateString()}
            </div>
          )}
        </form>
      </div>
    </div>
  );
}

// ─── EU AI Act Panel ──────────────────────────────────────────────────────────

function EuAiActPanel() {
  const [stats, setStats] = useState<any>(null);
  const [classifications, setClassifications] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.getEuAiActStats(),
      api.listEuAiActClassifications({}),
    ]).then(([s, c]) => {
      setStats(s);
      setClassifications(c.data || []);
    }).finally(() => setLoading(false));
  }, []);

  const TIER_COLORS: Record<string, string> = {
    UNACCEPTABLE: '#dc2626',
    HIGH: '#f97316',
    LIMITED: '#f59e0b',
    MINIMAL: '#22c55e',
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: '2fr 1fr', gap: '16px' }}>
      <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Agent Risk Classifications</h3>
        {loading ? <div style={{ color: '#6b7280', fontSize: '13px' }}>Loading...</div> :
          classifications.length === 0 ? (
            <div style={{ color: '#6b7280', fontSize: '13px' }}>No classifications recorded. Classify agents using POST /v1/compliance/eu-ai-act/classify.</div>
          ) : (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
              <thead>
                <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
                  <th style={thStyle}>Agent</th>
                  <th style={thStyle}>Risk Tier</th>
                  <th style={thStyle}>CIBA Required</th>
                  <th style={thStyle}>Use Case</th>
                  <th style={thStyle}>Classified</th>
                </tr>
              </thead>
              <tbody>
                {classifications.map((c) => (
                  <tr key={c.id} style={{ borderBottom: '1px solid #f9fafb' }}>
                    <td style={tdStyle}>
                      <strong style={{ fontSize: '12px' }}>{c.agent?.name || c.agentSpiffeId.split('/').pop()}</strong>
                    </td>
                    <td style={tdStyle}><Badge label={c.riskTier} color={TIER_COLORS[c.riskTier] || '#6b7280'} /></td>
                    <td style={tdStyle}><Badge label={c.requiresCibaEscalation ? 'YES' : 'NO'} color={c.requiresCibaEscalation ? '#dc2626' : '#22c55e'} /></td>
                    <td style={tdStyle}>{c.useCaseCategory || '—'}</td>
                    <td style={{ ...tdStyle, fontSize: '11px', color: '#9ca3af' }}>{new Date(c.classifiedAt).toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )
        }
      </div>

      {stats && (
        <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
          <h3 style={{ margin: '0 0 12px', fontSize: '14px', fontWeight: 600 }}>Classification Summary</h3>
          {Object.entries(stats.byTier || {}).map(([tier, count]) => (
            <div key={tier} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '6px 0', borderBottom: '1px solid #f3f4f6' }}>
              <Badge label={tier} color={TIER_COLORS[tier] || '#6b7280'} />
              <span style={{ fontWeight: 600, fontSize: '14px', color: TIER_COLORS[tier] || '#6b7280' }}>{count as number}</span>
            </div>
          ))}
          <div style={{ marginTop: '12px', padding: '10px', background: '#fef3c7', borderRadius: '6px', fontSize: '12px' }}>
            <strong>{stats.requiresCibaEscalation}</strong> agents require CIBA escalation per EU AI Act Article 14
          </div>
          <div style={{ marginTop: '8px', fontSize: '11px', color: '#6b7280' }}>
            Full enforcement: August 2026
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Privacy Panel ────────────────────────────────────────────────────────────

function PrivacyPanel() {
  const [audits, setAudits] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    api.getPrivacyAudit({}).then((d) => setAudits(d || [])).finally(() => setLoading(false));
  }, []);

  return (
    <div style={{ background: '#fff', borderRadius: '8px', padding: '16px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)' }}>
      <h3 style={{ margin: '0 0 8px', fontSize: '14px', fontWeight: 600 }}>Privacy Controls Audit</h3>
      <p style={{ margin: '0 0 12px', fontSize: '12px', color: '#6b7280' }}>
        Per IETF draft §10.8 — Claim minimization, opaque token preference, PII stripping in cross-domain exchanges (FR-17)
      </p>
      {loading ? <div style={{ color: '#6b7280', fontSize: '13px' }}>Loading...</div> :
        audits.length === 0 ? <div style={{ color: '#6b7280', fontSize: '13px' }}>No privacy audit data yet. Token operations will appear here as agents issue tokens.</div> :
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '12px' }}>
          <thead>
            <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
              <th style={thStyle}>Agent</th>
              <th style={thStyle}>Total Tokens</th>
              <th style={thStyle}>Opaque Rate</th>
              <th style={thStyle}>Claim Reduction</th>
              <th style={thStyle}>PII Stripped</th>
              <th style={thStyle}>Privacy Score</th>
            </tr>
          </thead>
          <tbody>
            {audits.map((a) => (
              <tr key={a.agentSpiffeId} style={{ borderBottom: '1px solid #f9fafb' }}>
                <td style={tdStyle}><span style={{ fontFamily: 'monospace', fontSize: '11px' }}>{a.agentSpiffeId.split('/').pop()}</span></td>
                <td style={tdStyle}>{a.totalTokensIssued}</td>
                <td style={tdStyle}>{(a.opaqueTokenRate * 100).toFixed(0)}%</td>
                <td style={tdStyle}>{(a.claimReductionRate * 100).toFixed(0)}%</td>
                <td style={tdStyle}>{a.piiStrippingEvents}</td>
                <td style={tdStyle}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    <div style={{ width: '40px', height: '6px', background: '#f3f4f6', borderRadius: '3px', overflow: 'hidden' }}>
                      <div style={{ height: '100%', width: `${a.complianceScore}%`, background: a.complianceScore >= 80 ? '#22c55e' : a.complianceScore >= 60 ? '#f59e0b' : '#ef4444', borderRadius: '3px' }} />
                    </div>
                    <span style={{ fontSize: '11px', fontWeight: 600 }}>{a.complianceScore}</span>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      }
    </div>
  );
}

// ─── Drilldown Modal ──────────────────────────────────────────────────────────

function DrilldownModal({ framework, findings, onClose, onExport, exporting }: {
  framework: string;
  findings: ComplianceFinding[];
  onClose: () => void;
  onExport: (fmt: 'PDF' | 'CSV' | 'JSON') => void;
  exporting: boolean;
}) {
  return (
    <div style={{ position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)', display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000 }}>
      <div style={{ background: '#fff', borderRadius: '12px', padding: '24px', width: '700px', maxWidth: '90vw', maxHeight: '80vh', overflow: 'auto', boxShadow: '0 20px 40px rgba(0,0,0,0.2)' }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
          <h3 style={{ margin: 0, fontSize: '16px', fontWeight: 700 }}>{FRAMEWORK_LABELS[framework] || framework} Findings</h3>
          <div style={{ display: 'flex', gap: '8px', alignItems: 'center' }}>
            <select
              onChange={(e) => { if (e.target.value) { onExport(e.target.value as 'PDF' | 'CSV' | 'JSON'); e.target.value = ''; } }}
              disabled={exporting}
              style={{ padding: '6px 8px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '12px', cursor: 'pointer' }}
            >
              <option value="">Export</option>
              <option value="JSON">JSON</option>
              <option value="CSV">CSV</option>
              <option value="PDF">PDF</option>
            </select>
            <button onClick={onClose} style={{ background: 'none', border: 'none', cursor: 'pointer', fontSize: '18px', color: '#6b7280' }}>✕</button>
          </div>
        </div>

        {findings.length === 0 ? (
          <div style={{ color: '#22c55e', textAlign: 'center', padding: '24px', fontSize: '14px' }}>No findings — {framework} is compliant ✓</div>
        ) : (
          findings.map((f) => <FindingCard key={f.id} finding={f} expanded />)
        )}
      </div>
    </div>
  );
}

// ─── Shared Components ────────────────────────────────────────────────────────

function FindingCard({ finding, expanded = false }: { finding: ComplianceFinding; expanded?: boolean }) {
  const color = SEVERITY_COLORS[finding.severity] || '#6b7280';
  const fwColor = FRAMEWORK_COLORS[finding.framework] || '#6b7280';

  return (
    <div style={{ padding: '10px 12px', border: `1px solid ${color}30`, borderLeft: `4px solid ${color}`, borderRadius: '6px', background: `${color}08`, marginBottom: '8px' }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '4px' }}>
        <div style={{ display: 'flex', gap: '6px', alignItems: 'center' }}>
          <Badge label={FRAMEWORK_LABELS[finding.framework] || finding.framework} color={fwColor} />
          <Badge label={finding.severity} color={color} />
          <span style={{ fontSize: '12px', fontWeight: 600, color: '#1a1a2e' }}>{finding.controlName}</span>
        </div>
        <span style={{ fontSize: '11px', color: '#9ca3af' }}>{new Date(finding.detectedAt).toLocaleString?.() ?? finding.detectedAt}</span>
      </div>
      <div style={{ fontSize: '12px', color: '#374151', marginBottom: '4px' }}>
        <strong>{finding.agentName}</strong> — {finding.description}
      </div>
      {expanded && (
        <div style={{ fontSize: '11px', color: '#6b7280', marginTop: '6px', padding: '6px', background: '#f9fafb', borderRadius: '4px' }}>
          <strong>Remediation:</strong> {finding.remediation}
        </div>
      )}
    </div>
  );
}

function FindingBadge({ count, severity }: { count: number; severity: string }) {
  const color = SEVERITY_COLORS[severity] || '#6b7280';
  return (
    <span style={{ padding: '2px 6px', background: color + '20', color, borderRadius: '10px', fontSize: '11px', fontWeight: 600 }}>
      {count} {severity.toLowerCase()}
    </span>
  );
}

function Badge({ label, color }: { label: string; color: string }) {
  return (
    <span style={{ display: 'inline-block', padding: '2px 8px', borderRadius: '12px', fontSize: '11px', fontWeight: 600, background: color + '20', color }}>
      {label}
    </span>
  );
}

function StatMini({ label, value, warn }: { label: string; value: number; warn?: boolean }) {
  return (
    <div>
      <div style={{ fontSize: '18px', fontWeight: 700, color: warn && value > 0 ? '#ef4444' : '#1a1a2e' }}>{value}</div>
      <div style={{ fontSize: '11px', color: '#6b7280' }}>{label}</div>
    </div>
  );
}

const thStyle: React.CSSProperties = {
  padding: '8px 10px', textAlign: 'left', fontWeight: 600, fontSize: '10px',
  textTransform: 'uppercase', color: '#6b7280', letterSpacing: '0.05em',
};

const tdStyle: React.CSSProperties = {
  padding: '8px 10px',
};
