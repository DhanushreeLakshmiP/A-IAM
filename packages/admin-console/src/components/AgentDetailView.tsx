import React, { useEffect, useState } from 'react';
import { api } from '../api';

interface Props {
  agentId: string;
  onBack: () => void;
}

/**
 * Agent Detail View — Sprint 6 Task 6.5
 *
 * Displays full agent identity details:
 * - Identity (SPIFFE ID, type, status, autonomy, environment)
 * - Human sponsor info
 * - Capability manifest
 * - Active credentials with TTL countdown
 * - Audit trail
 */
export function AgentDetailView({ agentId, onBack }: Props) {
  const [agent, setAgent] = useState<any>(null);
  const [audit, setAudit] = useState<any>(null);
  const [chainIntegrity, setChainIntegrity] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [activeTab, setActiveTab] = useState<'identity' | 'credentials' | 'audit'>('identity');

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      try {
        const [agentData, auditData] = await Promise.all([
          api.getAgent(agentId),
          api.getAgentAudit(agentId, 1, 20),
        ]);
        setAgent(agentData);
        setAudit(auditData);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load agent');
      } finally {
        setLoading(false);
      }
    };
    load();
  }, [agentId]);

  const handleVerifyChain = async () => {
    try {
      const result = await api.verifyAuditChain(agentId);
      setChainIntegrity(result);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Verification failed');
    }
  };

  if (loading) return <div style={{ padding: '24px', color: '#666' }}>Loading agent details...</div>;
  if (error) return <div style={{ padding: '24px', color: '#dc2626' }}>Error: {error}</div>;
  if (!agent) return <div style={{ padding: '24px', color: '#666' }}>Agent not found</div>;

  const now = Date.now();

  return (
    <div>
      {/* Back button and header */}
      <div style={{ display: 'flex', alignItems: 'center', gap: '16px', marginBottom: '24px' }}>
        <button onClick={onBack} style={{
          padding: '8px 16px', background: '#fff', border: '1px solid #d1d5db',
          borderRadius: '6px', cursor: 'pointer', fontSize: '14px',
        }}>
          Back
        </button>
        <div>
          <h2 style={{ fontSize: '24px', fontWeight: 700 }}>{agent.name}</h2>
          <code style={{ fontSize: '12px', color: '#6b7280' }}>{agent.spiffeId}</code>
        </div>
        <StatusBadge status={agent.status} />
      </div>

      {/* Tabs */}
      <div style={{
        display: 'flex', gap: '0', borderBottom: '1px solid #e5e7eb', marginBottom: '24px',
      }}>
        {(['identity', 'credentials', 'audit'] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            style={{
              padding: '12px 20px', background: 'none', border: 'none',
              borderBottom: activeTab === tab ? '2px solid #3b82f6' : '2px solid transparent',
              color: activeTab === tab ? '#3b82f6' : '#6b7280',
              cursor: 'pointer', fontWeight: 500, textTransform: 'capitalize',
            }}
          >
            {tab}
          </button>
        ))}
      </div>

      {/* Identity Tab */}
      {activeTab === 'identity' && (
        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '24px' }}>
          {/* Agent Identity */}
          <Card title="Agent Identity">
            <Field label="ID" value={agent.id} mono />
            <Field label="SPIFFE ID" value={agent.spiffeId} mono />
            <Field label="Type" value={agent.agentType} />
            <Field label="Autonomy Level" value={agent.autonomyLevel} />
            <Field label="Environment" value={agent.deploymentEnvironment} />
            <Field label="Attestation Level" value={agent.attestationLevel || 'BASIC'} />
            <Field label="Version" value={String(agent.version)} />
            <Field label="Created" value={new Date(agent.createdAt).toLocaleString()} />
            {agent.expiresAt && <Field label="Expires" value={new Date(agent.expiresAt).toLocaleString()} />}
          </Card>

          {/* Human Sponsor */}
          <Card title="Human Sponsor">
            {agent.humanSponsor ? (
              <>
                <Field label="Name" value={agent.humanSponsor.displayName} />
                <Field label="Email" value={agent.humanSponsor.email} />
                <Field label="Department" value={agent.humanSponsor.department || '—'} />
                <Field label="IdP Source" value={agent.humanSponsor.idpSource} />
                <Field label="Active" value={agent.humanSponsor.isActive ? 'Yes' : 'No'} />
              </>
            ) : (
              <div style={{ color: '#6b7280' }}>No sponsor information available</div>
            )}
          </Card>

          {/* Capability Manifest */}
          {agent.capabilityManifest && (
            <Card title="Capability Manifest">
              <Field label="Risk Tier" value={agent.capabilityManifest.riskTier} />
              <Field label="Max Delegation Depth" value={String(agent.capabilityManifest.maxDelegationDepth)} />
              <Field label="Capabilities" value={agent.capabilityManifest.capabilities?.join(', ') || '(none)'} />
              <Field label="Allowed Tools" value={agent.capabilityManifest.allowedTools?.join(', ') || '(none)'} />
              <Field label="Allowed Resources" value={agent.capabilityManifest.allowedResources?.join(', ') || '(none)'} />
            </Card>
          )}
        </div>
      )}

      {/* Credentials Tab */}
      {activeTab === 'credentials' && (
        <Card title="Active Credentials">
          {agent.credentials && agent.credentials.length > 0 ? (
            <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '14px' }}>
              <thead>
                <tr style={{ borderBottom: '1px solid #e5e7eb' }}>
                  <th style={thStyle}>Type</th>
                  <th style={thStyle}>Fingerprint</th>
                  <th style={thStyle}>Status</th>
                  <th style={thStyle}>TTL</th>
                  <th style={thStyle}>Issued</th>
                  <th style={thStyle}>Expires</th>
                </tr>
              </thead>
              <tbody>
                {agent.credentials.map((cred: any) => {
                  const ttl = Math.floor((new Date(cred.expiresAt).getTime() - now) / 1000);
                  return (
                    <tr key={cred.id} style={{ borderBottom: '1px solid #f3f4f6' }}>
                      <td style={tdStyle}>{cred.credentialType}</td>
                      <td style={{ ...tdStyle, fontFamily: 'monospace', fontSize: '12px' }}>
                        {cred.fingerprint.slice(0, 16)}...
                      </td>
                      <td style={tdStyle}><StatusBadge status={cred.status} /></td>
                      <td style={tdStyle}>
                        <TtlCountdown ttlSeconds={ttl} />
                      </td>
                      <td style={tdStyle}>{new Date(cred.issuedAt).toLocaleString()}</td>
                      <td style={tdStyle}>{new Date(cred.expiresAt).toLocaleString()}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          ) : (
            <div style={{ padding: '16px', color: '#6b7280' }}>No active credentials</div>
          )}
        </Card>
      )}

      {/* Audit Tab */}
      {activeTab === 'audit' && (
        <div>
          {/* Chain Integrity Verification */}
          <div style={{ marginBottom: '16px', display: 'flex', gap: '12px', alignItems: 'center' }}>
            <button onClick={handleVerifyChain} style={{
              padding: '8px 16px', background: '#3b82f6', color: '#fff',
              border: 'none', borderRadius: '6px', cursor: 'pointer', fontWeight: 500,
            }}>
              Verify Chain Integrity
            </button>
            {chainIntegrity && (
              <span style={{
                padding: '4px 12px', borderRadius: '12px', fontSize: '13px', fontWeight: 600,
                background: chainIntegrity.valid ? '#dcfce7' : '#fef2f2',
                color: chainIntegrity.valid ? '#16a34a' : '#dc2626',
              }}>
                {chainIntegrity.valid ? `VALID (${chainIntegrity.eventsChecked} events)` : `BROKEN at ${chainIntegrity.brokenAt}`}
              </span>
            )}
          </div>

          <Card title="Audit Trail">
            {audit?.data && audit.data.length > 0 ? (
              <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '14px' }}>
                <thead>
                  <tr style={{ borderBottom: '1px solid #e5e7eb' }}>
                    <th style={thStyle}>Timestamp</th>
                    <th style={thStyle}>Action</th>
                    <th style={thStyle}>Resource</th>
                    <th style={thStyle}>Decision</th>
                    <th style={thStyle}>Correlation ID</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.data.map((event: any) => (
                    <tr key={event.id} style={{ borderBottom: '1px solid #f3f4f6' }}>
                      <td style={tdStyle}>{new Date(event.timestamp).toLocaleString()}</td>
                      <td style={tdStyle}><code>{event.action}</code></td>
                      <td style={tdStyle}>{event.resource}</td>
                      <td style={tdStyle}>
                        {event.authorizationDecision && (
                          <StatusBadge status={event.authorizationDecision} />
                        )}
                      </td>
                      <td style={{ ...tdStyle, fontFamily: 'monospace', fontSize: '11px', color: '#6b7280' }}>
                        {event.correlationId?.slice(0, 8)}...
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div style={{ padding: '16px', color: '#6b7280' }}>No audit events</div>
            )}
            {audit?.meta && (
              <div style={{ padding: '12px 16px', fontSize: '12px', color: '#6b7280', borderTop: '1px solid #f3f4f6' }}>
                Showing {audit.data.length} of {audit.meta.total} events
              </div>
            )}
          </Card>
        </div>
      )}
    </div>
  );
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div style={{
      background: '#fff', borderRadius: '8px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)',
      overflow: 'hidden',
    }}>
      <div style={{
        padding: '12px 16px', borderBottom: '1px solid #e5e7eb',
        fontWeight: 600, fontSize: '14px',
      }}>
        {title}
      </div>
      <div style={{ padding: '16px' }}>{children}</div>
    </div>
  );
}

function Field({ label, value, mono }: { label: string; value: string; mono?: boolean }) {
  return (
    <div style={{ display: 'flex', marginBottom: '8px', fontSize: '14px' }}>
      <span style={{ width: '180px', color: '#6b7280', flexShrink: 0 }}>{label}</span>
      <span style={{
        fontWeight: 500,
        ...(mono ? { fontFamily: 'monospace', fontSize: '12px' } : {}),
        wordBreak: 'break-all',
      }}>
        {value}
      </span>
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  const colors: Record<string, { bg: string; text: string }> = {
    ACTIVE: { bg: '#dcfce7', text: '#16a34a' },
    ALLOW: { bg: '#dcfce7', text: '#16a34a' },
    PENDING_ATTESTATION: { bg: '#fef3c7', text: '#d97706' },
    SUSPENDED: { bg: '#fef2f2', text: '#dc2626' },
    DENY: { bg: '#fef2f2', text: '#dc2626' },
    DEPROVISIONED: { bg: '#f3f4f6', text: '#6b7280' },
    ESCALATE: { bg: '#fef3c7', text: '#d97706' },
  };
  const c = colors[status] || { bg: '#f3f4f6', text: '#6b7280' };
  return (
    <span style={{
      display: 'inline-block', padding: '2px 8px', borderRadius: '12px',
      fontSize: '11px', fontWeight: 600, background: c.bg, color: c.text,
    }}>
      {status}
    </span>
  );
}

function TtlCountdown({ ttlSeconds }: { ttlSeconds: number }) {
  if (ttlSeconds <= 0) {
    return <span style={{ color: '#dc2626', fontWeight: 600 }}>EXPIRED</span>;
  }

  const hours = Math.floor(ttlSeconds / 3600);
  const minutes = Math.floor((ttlSeconds % 3600) / 60);
  const seconds = ttlSeconds % 60;

  const color = ttlSeconds < 300 ? '#dc2626' : ttlSeconds < 900 ? '#d97706' : '#16a34a';

  return (
    <span style={{ color, fontWeight: 600, fontFamily: 'monospace' }}>
      {hours > 0 ? `${hours}h ` : ''}{minutes}m {seconds}s
    </span>
  );
}

const thStyle: React.CSSProperties = {
  padding: '10px 16px', textAlign: 'left', fontWeight: 600, fontSize: '12px',
  textTransform: 'uppercase', color: '#6b7280', letterSpacing: '0.05em',
};

const tdStyle: React.CSSProperties = { padding: '10px 16px' };
