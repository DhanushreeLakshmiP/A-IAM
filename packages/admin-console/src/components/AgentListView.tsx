import React, { useEffect, useState } from 'react';
import { api } from '../api';

interface Props {
  onSelectAgent: (id: string) => void;
}

const STATUS_COLORS: Record<string, string> = {
  ACTIVE: '#22c55e',
  PENDING_ATTESTATION: '#f59e0b',
  SUSPENDED: '#ef4444',
  DEPROVISIONED: '#6b7280',
  QUARANTINED: '#dc2626',
};

/**
 * Agent List View — Sprint 6 Task 6.5
 *
 * Renders a searchable, filterable list of registered agents
 * with status badges, type, autonomy level, and human sponsor.
 */
export function AgentListView({ onSelectAgent }: Props) {
  const [agents, setAgents] = useState<any[]>([]);
  const [stats, setStats] = useState<any>(null);
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);

  const fetchAgents = async () => {
    setLoading(true);
    setError('');
    try {
      const params: Record<string, string> = {
        page: String(page),
        limit: '20',
      };
      if (search) params.search = search;
      if (statusFilter) params.status = statusFilter;

      const [result, statsResult] = await Promise.all([
        api.listAgents(params),
        api.getAgentStats(),
      ]);

      setAgents(result.data || []);
      setTotalPages(result.meta?.totalPages || 1);
      setStats(statsResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load agents');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { fetchAgents(); }, [page, statusFilter]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    fetchAgents();
  };

  return (
    <div>
      {/* Stats Cards */}
      {stats && (
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: '16px', marginBottom: '24px' }}>
          <StatCard label="Total Agents" value={stats.total} />
          <StatCard label="Active" value={stats.byStatus?.ACTIVE || 0} color="#22c55e" />
          <StatCard label="Pending" value={stats.byStatus?.PENDING_ATTESTATION || 0} color="#f59e0b" />
          <StatCard label="Suspended" value={stats.byStatus?.SUSPENDED || 0} color="#ef4444" />
        </div>
      )}

      {/* Search & Filter Bar */}
      <div style={{
        background: '#fff',
        borderRadius: '8px',
        padding: '16px',
        marginBottom: '16px',
        display: 'flex',
        gap: '12px',
        alignItems: 'center',
        boxShadow: '0 1px 3px rgba(0,0,0,0.1)',
      }}>
        <form onSubmit={handleSearch} style={{ flex: 1, display: 'flex', gap: '8px' }}>
          <input
            type="text"
            placeholder="Search agents by name, SPIFFE ID, or description..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            style={{
              flex: 1, padding: '8px 12px', border: '1px solid #d1d5db',
              borderRadius: '6px', fontSize: '14px',
            }}
          />
          <button type="submit" style={{
            padding: '8px 16px', background: '#3b82f6', color: '#fff',
            border: 'none', borderRadius: '6px', cursor: 'pointer', fontWeight: 500,
          }}>
            Search
          </button>
        </form>
        <select
          value={statusFilter}
          onChange={(e) => { setStatusFilter(e.target.value); setPage(1); }}
          style={{ padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: '6px', fontSize: '14px' }}
        >
          <option value="">All Statuses</option>
          <option value="ACTIVE">Active</option>
          <option value="PENDING_ATTESTATION">Pending Attestation</option>
          <option value="SUSPENDED">Suspended</option>
          <option value="DEPROVISIONED">Deprovisioned</option>
        </select>
      </div>

      {/* Error */}
      {error && (
        <div style={{ padding: '12px', background: '#fef2f2', color: '#dc2626', borderRadius: '8px', marginBottom: '16px' }}>
          {error}
        </div>
      )}

      {/* Agent Table */}
      <div style={{ background: '#fff', borderRadius: '8px', boxShadow: '0 1px 3px rgba(0,0,0,0.1)', overflow: 'hidden' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '14px' }}>
          <thead>
            <tr style={{ background: '#f9fafb', borderBottom: '1px solid #e5e7eb' }}>
              <th style={thStyle}>Name</th>
              <th style={thStyle}>SPIFFE ID</th>
              <th style={thStyle}>Status</th>
              <th style={thStyle}>Type</th>
              <th style={thStyle}>Autonomy</th>
              <th style={thStyle}>Environment</th>
              <th style={thStyle}>Sponsor</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={7} style={{ padding: '24px', textAlign: 'center', color: '#666' }}>Loading...</td></tr>
            ) : agents.length === 0 ? (
              <tr><td colSpan={7} style={{ padding: '24px', textAlign: 'center', color: '#666' }}>No agents found</td></tr>
            ) : (
              agents.map((agent) => (
                <tr
                  key={agent.id}
                  onClick={() => onSelectAgent(agent.id)}
                  style={{ borderBottom: '1px solid #f3f4f6', cursor: 'pointer' }}
                  onMouseEnter={(e) => { (e.currentTarget as HTMLElement).style.background = '#f9fafb'; }}
                  onMouseLeave={(e) => { (e.currentTarget as HTMLElement).style.background = ''; }}
                >
                  <td style={tdStyle}><strong>{agent.name}</strong></td>
                  <td style={{ ...tdStyle, fontSize: '12px', fontFamily: 'monospace', color: '#6b7280' }}>
                    {agent.spiffeId}
                  </td>
                  <td style={tdStyle}>
                    <span style={{
                      display: 'inline-block', padding: '2px 8px', borderRadius: '12px',
                      fontSize: '11px', fontWeight: 600,
                      background: (STATUS_COLORS[agent.status] || '#6b7280') + '20',
                      color: STATUS_COLORS[agent.status] || '#6b7280',
                    }}>
                      {agent.status}
                    </span>
                  </td>
                  <td style={tdStyle}>{agent.agentType}</td>
                  <td style={tdStyle}>{agent.autonomyLevel}</td>
                  <td style={tdStyle}>{agent.deploymentEnvironment}</td>
                  <td style={tdStyle}>{agent.humanSponsor?.email || '—'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Pagination */}
      {totalPages > 1 && (
        <div style={{ display: 'flex', justifyContent: 'center', gap: '8px', marginTop: '16px' }}>
          <button
            onClick={() => setPage(Math.max(1, page - 1))}
            disabled={page <= 1}
            style={paginationBtnStyle}
          >
            Previous
          </button>
          <span style={{ padding: '8px 12px', fontSize: '14px' }}>
            Page {page} of {totalPages}
          </span>
          <button
            onClick={() => setPage(Math.min(totalPages, page + 1))}
            disabled={page >= totalPages}
            style={paginationBtnStyle}
          >
            Next
          </button>
        </div>
      )}
    </div>
  );
}

function StatCard({ label, value, color }: { label: string; value: number; color?: string }) {
  return (
    <div style={{
      background: '#fff', borderRadius: '8px', padding: '16px',
      boxShadow: '0 1px 3px rgba(0,0,0,0.1)',
      borderLeft: color ? `4px solid ${color}` : '4px solid #3b82f6',
    }}>
      <div style={{ fontSize: '12px', color: '#6b7280', marginBottom: '4px' }}>{label}</div>
      <div style={{ fontSize: '28px', fontWeight: 700, color: color || '#1a1a2e' }}>{value}</div>
    </div>
  );
}

const thStyle: React.CSSProperties = {
  padding: '12px 16px', textAlign: 'left', fontWeight: 600, fontSize: '12px',
  textTransform: 'uppercase', color: '#6b7280', letterSpacing: '0.05em',
};

const tdStyle: React.CSSProperties = {
  padding: '12px 16px',
};

const paginationBtnStyle: React.CSSProperties = {
  padding: '8px 16px', background: '#fff', border: '1px solid #d1d5db',
  borderRadius: '6px', cursor: 'pointer', fontSize: '14px',
};
