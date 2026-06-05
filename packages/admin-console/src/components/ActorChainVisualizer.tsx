import { useState, useEffect } from 'react';

/**
 * Actor Chain Visualizer — Sprint 26 Task 26.7
 *
 * Renders a timeline of actor chain hops extracted from audit events.
 * Each hop shows the actor's role, identity, attestation level, and timestamp.
 *
 * Sprint 26 acceptance criteria (Task 26.7):
 * - "UI renders chain for any event"
 * - "expandable hop cards"
 * - "links to agent registry entry"
 *
 * The visualizer can be used in two modes:
 * 1. Inline: pass an `actorChain` array directly (e.g., from a decoded JWT)
 * 2. Audit-event mode: pass an `auditEventId` to fetch the chain from the audit API
 */

export interface ActorChainHop {
  sub: string;
  spiffe_id?: string;
  role: 'human' | 'orchestrator' | 'agent' | 'tool';
  timestamp: number;
  attestation_level?: string;
}

interface ActorChainVisualizerProps {
  /** Pre-loaded actor chain (from JWT decode or parent component) */
  actorChain?: ActorChainHop[];
  /** Audit event ID — fetch actor chain from audit API if actorChain not provided */
  auditEventId?: string;
  /** Correlation ID to display in the header */
  correlationId?: string;
  /** Called when user clicks an agent hop to navigate to registry entry */
  onSelectAgent?: (spiffeId: string) => void;
  /** Whether to start collapsed (default: expanded) */
  defaultCollapsed?: boolean;
}

// ─── Role styling ─────────────────────────────────────────────────────────────

const ROLE_COLORS: Record<string, { bg: string; border: string; text: string; icon: string }> = {
  human:        { bg: '#eff6ff', border: '#3b82f6', text: '#1e40af', icon: '👤' },
  orchestrator: { bg: '#f0fdf4', border: '#16a34a', text: '#14532d', icon: '🎯' },
  agent:        { bg: '#faf5ff', border: '#7c3aed', text: '#4c1d95', icon: '🤖' },
  tool:         { bg: '#fff7ed', border: '#ea580c', text: '#7c2d12', icon: '🔧' },
};

function getRoleStyle(role: string) {
  return ROLE_COLORS[role] ?? { bg: '#f9fafb', border: '#6b7280', text: '#374151', icon: '❓' };
}

function formatTimestamp(unix: number): string {
  try {
    return new Date(unix * 1000).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return `${unix}`;
  }
}

function truncateSub(sub: string, maxLen = 48): string {
  if (sub.length <= maxLen) return sub;
  // For SPIFFE IDs: show prefix + ellipsis + last path segment
  if (sub.startsWith('spiffe://')) {
    const lastSlash = sub.lastIndexOf('/');
    const tail = sub.slice(lastSlash);
    const head = sub.slice(0, maxLen - tail.length - 3);
    return `${head}...${tail}`;
  }
  return `${sub.slice(0, maxLen - 3)}...`;
}

// ─── HopCard Component ────────────────────────────────────────────────────────

interface HopCardProps {
  hop: ActorChainHop;
  index: number;
  isFirst: boolean;
  isLast: boolean;
  onSelectAgent?: (spiffeId: string) => void;
}

function HopCard({ hop, index, isFirst, isLast, onSelectAgent }: HopCardProps) {
  const [expanded, setExpanded] = useState(false);
  const style = getRoleStyle(hop.role);
  const isAgent = hop.role === 'agent' || hop.role === 'orchestrator' || hop.role === 'tool';

  return (
    <div style={{ display: 'flex', alignItems: 'flex-start', gap: '12px' }}>
      {/* Timeline track */}
      <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', width: '24px', flexShrink: 0 }}>
        {/* Connector line above (not for first item) */}
        <div style={{
          width: '2px',
          height: isFirst ? '8px' : '16px',
          background: isFirst ? 'transparent' : '#d1d5db',
        }} />
        {/* Dot */}
        <div style={{
          width: '20px',
          height: '20px',
          borderRadius: '50%',
          background: style.border,
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'center',
          fontSize: '10px',
          color: '#fff',
          fontWeight: 700,
          flexShrink: 0,
          boxShadow: '0 1px 3px rgba(0,0,0,0.2)',
        }}>
          {index + 1}
        </div>
        {/* Connector line below (not for last item) */}
        <div style={{
          width: '2px',
          flexGrow: 1,
          minHeight: '16px',
          background: isLast ? 'transparent' : '#d1d5db',
        }} />
      </div>

      {/* Hop card */}
      <div style={{
        flex: 1,
        marginBottom: isLast ? '0' : '8px',
        border: `1px solid ${style.border}`,
        borderRadius: '8px',
        background: style.bg,
        overflow: 'hidden',
        transition: 'box-shadow 0.15s',
      }}>
        {/* Card header */}
        <button
          onClick={() => setExpanded(!expanded)}
          style={{
            width: '100%',
            display: 'flex',
            alignItems: 'center',
            gap: '10px',
            padding: '10px 14px',
            background: 'none',
            border: 'none',
            cursor: 'pointer',
            textAlign: 'left',
          }}
        >
          {/* Role icon + badge */}
          <span style={{ fontSize: '18px', lineHeight: 1 }}>{style.icon}</span>
          <div style={{ flex: 1, minWidth: 0 }}>
            <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexWrap: 'wrap' }}>
              <span style={{
                fontSize: '11px',
                fontWeight: 600,
                textTransform: 'uppercase',
                letterSpacing: '0.05em',
                color: style.text,
                background: `${style.border}20`,
                padding: '1px 7px',
                borderRadius: '4px',
              }}>
                {hop.role}
              </span>
              {hop.attestation_level && (
                <span style={{
                  fontSize: '10px',
                  color: '#6b7280',
                  background: '#f3f4f6',
                  padding: '1px 6px',
                  borderRadius: '4px',
                  border: '1px solid #e5e7eb',
                }}>
                  {hop.attestation_level}
                </span>
              )}
            </div>
            <div style={{
              fontSize: '13px',
              color: '#1f2937',
              fontFamily: 'ui-monospace, monospace',
              marginTop: '3px',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}>
              {truncateSub(hop.sub)}
            </div>
          </div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '8px', flexShrink: 0 }}>
            <span style={{ fontSize: '11px', color: '#6b7280', whiteSpace: 'nowrap' }}>
              {formatTimestamp(hop.timestamp)}
            </span>
            <span style={{ color: '#9ca3af', fontSize: '12px' }}>{expanded ? '▲' : '▼'}</span>
          </div>
        </button>

        {/* Expanded details */}
        {expanded && (
          <div style={{
            borderTop: `1px solid ${style.border}40`,
            padding: '12px 14px',
            display: 'flex',
            flexDirection: 'column',
            gap: '6px',
          }}>
            <DetailRow label="Subject (sub)" value={hop.sub} mono />
            {hop.spiffe_id && hop.spiffe_id !== hop.sub && (
              <DetailRow label="SPIFFE ID" value={hop.spiffe_id} mono />
            )}
            <DetailRow label="Role" value={hop.role} />
            <DetailRow label="Unix Timestamp" value={String(hop.timestamp)} mono />
            <DetailRow label="Formatted Time" value={formatTimestamp(hop.timestamp)} />
            {hop.attestation_level && (
              <DetailRow label="Attestation Level" value={hop.attestation_level} />
            )}
            {isAgent && hop.spiffe_id && onSelectAgent && (
              <div style={{ marginTop: '8px' }}>
                <button
                  onClick={() => onSelectAgent(hop.spiffe_id!)}
                  style={{
                    fontSize: '12px',
                    color: style.text,
                    background: `${style.border}15`,
                    border: `1px solid ${style.border}`,
                    borderRadius: '6px',
                    padding: '4px 12px',
                    cursor: 'pointer',
                    fontWeight: 500,
                  }}
                >
                  → View in Agent Registry
                </button>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}

function DetailRow({ label, value, mono = false }: { label: string; value: string; mono?: boolean }) {
  return (
    <div style={{ display: 'flex', gap: '8px', alignItems: 'flex-start', fontSize: '12px' }}>
      <span style={{ color: '#6b7280', minWidth: '130px', flexShrink: 0 }}>{label}:</span>
      <span style={{
        color: '#1f2937',
        fontFamily: mono ? 'ui-monospace, monospace' : undefined,
        wordBreak: 'break-all',
      }}>
        {value}
      </span>
    </div>
  );
}

// ─── Main Visualizer ──────────────────────────────────────────────────────────

/**
 * ActorChainVisualizer — renders the full lineage of an actor chain.
 *
 * Usage (inline mode):
 *   <ActorChainVisualizer actorChain={decodedJwt.actor_chain} correlationId={event.correlationId} />
 *
 * Usage (audit-event mode — fetches chain from API):
 *   <ActorChainVisualizer auditEventId="event-uuid" onSelectAgent={handleAgent} />
 */
export function ActorChainVisualizer({
  actorChain: propChain,
  auditEventId,
  correlationId,
  onSelectAgent,
  defaultCollapsed = false,
}: ActorChainVisualizerProps) {
  const [chain, setChain] = useState<ActorChainHop[]>(propChain || []);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [collapsed, setCollapsed] = useState(defaultCollapsed);

  // Fetch from audit API when auditEventId is provided
  useEffect(() => {
    if (auditEventId && !propChain) {
      setLoading(true);
      setError(null);
      fetch(`/api/v1/audit/events/${auditEventId}/actor-chain`)
        .then((res) => {
          if (!res.ok) throw new Error(`Failed to fetch actor chain: ${res.status}`);
          return res.json();
        })
        .then((data: { actor_chain: ActorChainHop[] }) => {
          setChain(data.actor_chain || []);
          setLoading(false);
        })
        .catch((err: Error) => {
          setError(err.message);
          setLoading(false);
        });
    } else if (propChain) {
      setChain(propChain);
    }
  }, [auditEventId, propChain]);

  // ── Render ──

  if (loading) {
    return (
      <div style={{ padding: '16px', color: '#6b7280', fontSize: '13px' }}>
        Loading actor chain…
      </div>
    );
  }

  if (error) {
    return (
      <div style={{
        padding: '12px',
        background: '#fef2f2',
        border: '1px solid #fecaca',
        borderRadius: '8px',
        color: '#991b1b',
        fontSize: '13px',
      }}>
        ⚠ {error}
      </div>
    );
  }

  if (chain.length === 0) {
    return (
      <div style={{
        padding: '12px 16px',
        background: '#f9fafb',
        border: '1px solid #e5e7eb',
        borderRadius: '8px',
        color: '#6b7280',
        fontSize: '13px',
      }}>
        No actor chain available for this event (pre-Sprint 25 token or system-initiated action).
      </div>
    );
  }

  return (
    <div style={{
      border: '1px solid #e5e7eb',
      borderRadius: '10px',
      overflow: 'hidden',
      background: '#fff',
    }}>
      {/* Header */}
      <button
        onClick={() => setCollapsed(!collapsed)}
        style={{
          width: '100%',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          padding: '12px 16px',
          background: '#f8fafc',
          border: 'none',
          borderBottom: collapsed ? 'none' : '1px solid #e5e7eb',
          cursor: 'pointer',
          textAlign: 'left',
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px' }}>
          <span style={{ fontSize: '15px' }}>🔗</span>
          <div>
            <div style={{ fontWeight: 600, fontSize: '13px', color: '#1f2937' }}>
              Actor Chain — {chain.length} hop{chain.length !== 1 ? 's' : ''}
            </div>
            {correlationId && (
              <div style={{ fontSize: '11px', color: '#6b7280', fontFamily: 'ui-monospace, monospace' }}>
                corr: {correlationId}
              </div>
            )}
          </div>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          {/* Role pills summary */}
          <div style={{ display: 'flex', gap: '4px', flexWrap: 'wrap' }}>
            {chain.map((hop, i) => {
              const s = getRoleStyle(hop.role);
              return (
                <span key={i} style={{
                  fontSize: '10px',
                  padding: '1px 6px',
                  borderRadius: '4px',
                  background: s.bg,
                  border: `1px solid ${s.border}`,
                  color: s.text,
                  fontWeight: 500,
                }}>
                  {s.icon}
                </span>
              );
            })}
          </div>
          <span style={{ color: '#9ca3af', fontSize: '12px' }}>{collapsed ? '▼' : '▲'}</span>
        </div>
      </button>

      {/* Chain timeline */}
      {!collapsed && (
        <div style={{ padding: '16px' }}>
          {chain.map((hop, index) => (
            <HopCard
              key={index}
              hop={hop}
              index={index}
              isFirst={index === 0}
              isLast={index === chain.length - 1}
              onSelectAgent={onSelectAgent}
            />
          ))}

          {/* Footer summary */}
          <div style={{
            marginTop: '12px',
            padding: '8px 12px',
            background: '#f8fafc',
            borderRadius: '6px',
            border: '1px solid #e5e7eb',
            fontSize: '11px',
            color: '#6b7280',
            display: 'flex',
            gap: '16px',
            flexWrap: 'wrap',
          }}>
            <span>Depth: <strong style={{ color: '#374151' }}>{chain.length}</strong></span>
            <span>Root: <strong style={{ color: '#374151', fontFamily: 'ui-monospace, monospace' }}>
              {truncateSub(chain[0].sub, 32)}
            </strong></span>
            {chain[chain.length - 1] && (
              <span>Terminal: <strong style={{ color: '#374151', fontFamily: 'ui-monospace, monospace' }}>
                {truncateSub(chain[chain.length - 1].sub, 32)}
              </strong></span>
            )}
            <span>Human-initiated: <strong style={{ color: '#374151' }}>
              {chain[0]?.role === 'human' ? 'Yes' : 'No'}
            </strong></span>
          </div>
        </div>
      )}
    </div>
  );
}

// ─── Audit Event Chain Panel ──────────────────────────────────────────────────

/**
 * AuditEventChainPanel — wraps an audit event row with an expandable actor chain.
 *
 * Usage: embed in the AgentDetailView audit trail to show chain for each event.
 */
interface AuditEventChainPanelProps {
  event: {
    id: string;
    action: string;
    resource: string;
    timestamp: string;
    correlationId: string;
    authorizationDecision?: string;
    metadata?: Record<string, unknown>;
  };
  onSelectAgent?: (spiffeId: string) => void;
}

export function AuditEventChainPanel({ event, onSelectAgent }: AuditEventChainPanelProps) {
  const [chainVisible, setChainVisible] = useState(false);

  // Extract actor chain from event metadata (logged by AuditService.writeEvent)
  const actorChain = (event.metadata?.actor_chain as ActorChainHop[] | undefined) || [];
  const chainDepth = event.metadata?.actor_chain_depth as number | undefined;
  const hasChain = actorChain.length > 0;

  return (
    <div style={{
      border: '1px solid #e5e7eb',
      borderRadius: '8px',
      overflow: 'hidden',
      marginBottom: '8px',
    }}>
      {/* Event summary row */}
      <div style={{
        display: 'flex',
        alignItems: 'center',
        gap: '12px',
        padding: '10px 14px',
        background: '#fff',
        flexWrap: 'wrap',
      }}>
        <span style={{
          fontSize: '11px',
          fontWeight: 600,
          fontFamily: 'ui-monospace, monospace',
          background: '#f3f4f6',
          padding: '2px 8px',
          borderRadius: '4px',
          color: '#374151',
        }}>
          {event.action}
        </span>
        <span style={{ fontSize: '12px', color: '#6b7280', flex: 1, minWidth: 0 }}>
          {event.resource}
        </span>
        {event.authorizationDecision && (
          <span style={{
            fontSize: '11px',
            padding: '1px 7px',
            borderRadius: '4px',
            fontWeight: 600,
            background: event.authorizationDecision === 'ALLOW' ? '#dcfce7' : '#fee2e2',
            color: event.authorizationDecision === 'ALLOW' ? '#15803d' : '#dc2626',
          }}>
            {event.authorizationDecision}
          </span>
        )}
        <span style={{ fontSize: '11px', color: '#9ca3af', whiteSpace: 'nowrap' }}>
          {new Date(event.timestamp).toLocaleString()}
        </span>
        {hasChain ? (
          <button
            onClick={() => setChainVisible(!chainVisible)}
            style={{
              fontSize: '11px',
              padding: '2px 10px',
              background: '#eff6ff',
              border: '1px solid #93c5fd',
              borderRadius: '5px',
              color: '#1e40af',
              cursor: 'pointer',
              fontWeight: 500,
              whiteSpace: 'nowrap',
            }}
          >
            🔗 Chain ({chainDepth ?? actorChain.length}) {chainVisible ? '▲' : '▼'}
          </button>
        ) : (
          <span style={{ fontSize: '11px', color: '#d1d5db', whiteSpace: 'nowrap' }}>
            No chain
          </span>
        )}
      </div>

      {/* Actor chain visualizer (expanded) */}
      {chainVisible && hasChain && (
        <div style={{
          borderTop: '1px solid #e5e7eb',
          padding: '12px 14px',
          background: '#f9fafb',
        }}>
          <ActorChainVisualizer
            actorChain={actorChain}
            correlationId={event.correlationId}
            onSelectAgent={onSelectAgent}
            defaultCollapsed={false}
          />
        </div>
      )}
    </div>
  );
}

export default ActorChainVisualizer;
