import React, { useEffect, useState } from 'react';
import { api } from '../api';

/**
 * Agent Marketplace Catalog — Sprint 23, Task 23.4
 *
 * Browsable catalog of approved third-party agents:
 * - Security ratings, attestation levels, access requirements
 * - Filtering by category, security rating, search
 * - One-click provisioning with pre-configured policies
 * - Approval workflow status viewer
 *
 * Per AIMS Layer 8 (Policy), Task 23.4:
 * "Catalog displays approved agents; security ratings visible;
 *  one-click provisioning with pre-configured policies."
 */

// ─── Types ───────────────────────────────────────────────────────────────────

interface Publisher {
  name: string;
  email: string;
  verificationStatus: string;
  certifications: string[];
}

interface MarketplaceAgent {
  id: string;
  name: string;
  description: string;
  version: string;
  category: string;
  publisher: Publisher;
  status: string;
  securityRating: string;
  securityScore: number;
  attestationLevel: string;
  requiredScopes: string[];
  optionalScopes: string[];
  tags: string[];
  documentationUrl?: string;
  installationCount: number;
  averageRating: number;
  reviewCount: number;
  approvedAt?: string;
  updatedAt: string;
}

interface CatalogResponse {
  agents: MarketplaceAgent[];
  meta: { total: number; page: number; limit: number; totalPages: number };
  facets: {
    categories: Array<{ category: string; count: number }>;
    ratings: Array<{ rating: string; count: number }>;
  };
}

interface InstallModalState {
  agent: MarketplaceAgent;
  tenantId: string;
  grantedScopes: string[];
  enableMonitoring: boolean;
}

// ─── Utility Helpers ─────────────────────────────────────────────────────────

const RATING_COLORS: Record<string, { bg: string; fg: string }> = {
  A: { bg: '#dcfce7', fg: '#16a34a' },
  B: { bg: '#dbeafe', fg: '#2563eb' },
  C: { bg: '#fef9c3', fg: '#ca8a04' },
  D: { bg: '#ffedd5', fg: '#ea580c' },
  F: { bg: '#fee2e2', fg: '#dc2626' },
  PENDING: { bg: '#f3f4f6', fg: '#6b7280' },
};

const ATTESTATION_LABELS: Record<string, string> = {
  NONE: '⚠ None',
  BASIC: 'Basic',
  STANDARD: 'Standard',
  HIGH: 'High',
  HARDWARE_BACKED: '🔒 Hardware',
};

function SecurityRatingBadge({ rating }: { rating: string }) {
  const { bg, fg } = RATING_COLORS[rating] ?? RATING_COLORS.PENDING;
  return (
    <span style={{
      background: bg, color: fg, borderRadius: 4, padding: '2px 8px',
      fontWeight: 700, fontSize: 13, minWidth: 28, textAlign: 'center' as const,
      display: 'inline-block',
    }}>
      {rating}
    </span>
  );
}

function VerificationBadge({ status }: { status: string }) {
  if (status === 'CERTIFIED_PARTNER') return <span title="Certified Partner" style={{ color: '#2563eb' }}>✓ Partner</span>;
  if (status === 'ORGANIZATION_VERIFIED') return <span title="Verified Organization" style={{ color: '#16a34a' }}>✓ Org</span>;
  return <span title={status} style={{ color: '#9ca3af' }}>Unverified</span>;
}

function StarRating({ rating, count }: { rating: number; count: number }) {
  const stars = Array.from({ length: 5 }, (_, i) => i < Math.round(rating) ? '★' : '☆');
  return (
    <span style={{ fontSize: 12 }}>
      <span style={{ color: '#f59e0b' }}>{stars.join('')}</span>
      <span style={{ color: '#9ca3af', marginLeft: 4 }}>({count})</span>
    </span>
  );
}

// ─── Install Modal ────────────────────────────────────────────────────────────

function InstallModal({
  state,
  onClose,
  onInstall: _onInstall,
}: {
  state: InstallModalState;
  onClose: () => void;
  onInstall: (tenantId: string, scopes: string[], monitoring: boolean) => Promise<void>;
}) {
  const [tenantId, setTenantId] = useState(state.tenantId);
  const [selectedScopes, setSelectedScopes] = useState<string[]>(state.grantedScopes);
  const [monitoring, setMonitoring] = useState(state.enableMonitoring);
  const [installing, setInstalling] = useState(false);
  const [result, setResult] = useState<{ deployedSpiffeId: string; status: string } | null>(null);
  const [error, setError] = useState('');

  const toggleScope = (scope: string) => {
    setSelectedScopes(prev =>
      prev.includes(scope) ? prev.filter(s => s !== scope) : [...prev, scope],
    );
  };

  const handleInstall = async () => {
    if (!tenantId) return;
    setInstalling(true);
    setError('');
    try {
      const res = await api.post('/marketplace/install', {
        marketplaceAgentId: state.agent.id,
        tenantId,
        grantedScopes: selectedScopes,
        enableMonitoring: monitoring,
      });
      setResult(res.data);
    } catch (err: any) {
      setError(err.response?.data?.message ?? 'Installation failed');
    } finally {
      setInstalling(false);
    }
  };

  return (
    <div style={{
      position: 'fixed', inset: 0, background: 'rgba(0,0,0,0.5)',
      display: 'flex', alignItems: 'center', justifyContent: 'center', zIndex: 1000,
    }} onClick={onClose}>
      <div style={{
        background: '#fff', borderRadius: 12, padding: 28, width: 560,
        maxWidth: '95vw', maxHeight: '85vh', overflow: 'auto',
      }} onClick={e => e.stopPropagation()}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 20 }}>
          <h2 style={{ margin: 0, fontSize: 18 }}>Install {state.agent.name}</h2>
          <button onClick={onClose} style={{ border: 'none', background: 'none', cursor: 'pointer', fontSize: 18 }}>✕</button>
        </div>

        {result ? (
          <div>
            <div style={{ color: '#16a34a', fontSize: 16, fontWeight: 600, marginBottom: 12 }}>
              ✓ Agent installed successfully
            </div>
            <div style={{ background: '#f9fafb', borderRadius: 6, padding: 12, fontSize: 12 }}>
              <div><strong>SPIFFE ID:</strong> <code>{result.deployedSpiffeId}</code></div>
              <div style={{ marginTop: 4 }}><strong>Status:</strong> {result.status}</div>
            </div>
            <button
              onClick={onClose}
              style={{ marginTop: 16, background: '#2563eb', color: '#fff', border: 'none', borderRadius: 6, padding: '8px 20px', cursor: 'pointer' }}
            >
              Done
            </button>
          </div>
        ) : (
          <>
            <div style={{ marginBottom: 16 }}>
              <label style={{ fontSize: 13, fontWeight: 600 }}>Tenant ID *</label>
              <input
                type="text"
                value={tenantId}
                onChange={e => setTenantId(e.target.value)}
                placeholder="e.g., acme-corp"
                style={{ display: 'block', width: '100%', marginTop: 6, padding: '8px 10px', border: '1px solid #d1d5db', borderRadius: 6, fontSize: 13 }}
              />
            </div>

            <div style={{ marginBottom: 16 }}>
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>Grant Scopes</div>
              {state.agent.requiredScopes.map(scope => (
                <label key={scope} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes(scope)}
                    onChange={() => toggleScope(scope)}
                  />
                  <span style={{ fontSize: 12, fontFamily: 'monospace' }}>{scope}</span>
                  <span style={{ fontSize: 11, color: '#dc2626' }}>required</span>
                </label>
              ))}
              {state.agent.optionalScopes.map(scope => (
                <label key={scope} style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6, cursor: 'pointer' }}>
                  <input
                    type="checkbox"
                    checked={selectedScopes.includes(scope)}
                    onChange={() => toggleScope(scope)}
                  />
                  <span style={{ fontSize: 12, fontFamily: 'monospace' }}>{scope}</span>
                  <span style={{ fontSize: 11, color: '#6b7280' }}>optional</span>
                </label>
              ))}
            </div>

            <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 20, cursor: 'pointer' }}>
              <input
                type="checkbox"
                checked={monitoring}
                onChange={e => setMonitoring(e.target.checked)}
              />
              <span style={{ fontSize: 13 }}>Enable ongoing anomaly detection monitoring</span>
            </label>

            {error && <div style={{ color: '#dc2626', fontSize: 12, marginBottom: 12 }}>{error}</div>}

            <div style={{ display: 'flex', gap: 12 }}>
              <button
                onClick={handleInstall}
                disabled={installing || !tenantId}
                style={{
                  flex: 1, background: '#2563eb', color: '#fff', border: 'none',
                  borderRadius: 6, padding: '10px', cursor: 'pointer', fontSize: 14, fontWeight: 600,
                }}
              >
                {installing ? 'Installing…' : 'Install Agent'}
              </button>
              <button
                onClick={onClose}
                style={{ padding: '10px 20px', border: '1px solid #d1d5db', background: '#fff', borderRadius: 6, cursor: 'pointer' }}
              >
                Cancel
              </button>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

// ─── Agent Card ───────────────────────────────────────────────────────────────

function AgentCard({ agent, onInstall }: { agent: MarketplaceAgent; onInstall: (agent: MarketplaceAgent) => void }) {
  return (
    <div style={{
      background: '#fff', border: '1px solid #e5e7eb', borderRadius: 10, padding: 20,
      display: 'flex', flexDirection: 'column' as const, gap: 12,
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <div style={{ fontWeight: 700, fontSize: 15 }}>{agent.name}</div>
          <div style={{ fontSize: 11, color: '#9ca3af', marginTop: 2 }}>v{agent.version}</div>
        </div>
        <SecurityRatingBadge rating={agent.securityRating} />
      </div>

      <div style={{ fontSize: 12, color: '#6b7280', lineHeight: 1.5 }}>{agent.description}</div>

      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' as const }}>
        <span style={{ background: '#eff6ff', color: '#2563eb', borderRadius: 4, padding: '2px 8px', fontSize: 11 }}>
          {agent.category.replace(/_/g, ' ')}
        </span>
        <span style={{ background: '#f0fdf4', color: '#16a34a', borderRadius: 4, padding: '2px 8px', fontSize: 11 }}>
          {ATTESTATION_LABELS[agent.attestationLevel] ?? agent.attestationLevel}
        </span>
      </div>

      <div style={{ fontSize: 12 }}>
        <span style={{ color: '#6b7280' }}>Publisher: </span>
        <strong>{agent.publisher.name}</strong>
        <span style={{ marginLeft: 8 }}><VerificationBadge status={agent.publisher.verificationStatus} /></span>
      </div>

      <div style={{ fontSize: 12 }}>
        <span style={{ color: '#6b7280' }}>Security score: </span>
        <strong>{agent.securityScore}/100</strong>
        <span style={{ marginLeft: 8 }}>
          <StarRating rating={agent.averageRating} count={agent.reviewCount} />
        </span>
      </div>

      <div style={{ fontSize: 11, color: '#6b7280' }}>
        {agent.requiredScopes.length} required scope{agent.requiredScopes.length !== 1 ? 's' : ''}
        {agent.optionalScopes.length > 0 && ` • ${agent.optionalScopes.length} optional`}
        {agent.installationCount > 0 && ` • ${agent.installationCount.toLocaleString()} installations`}
      </div>

      {agent.tags.length > 0 && (
        <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap' as const }}>
          {agent.tags.slice(0, 4).map(tag => (
            <span key={tag} style={{ background: '#f3f4f6', color: '#374151', borderRadius: 3, padding: '1px 6px', fontSize: 10 }}>
              {tag}
            </span>
          ))}
        </div>
      )}

      <button
        onClick={() => onInstall(agent)}
        style={{
          background: '#2563eb', color: '#fff', border: 'none', borderRadius: 6,
          padding: '8px 16px', cursor: 'pointer', fontSize: 13, fontWeight: 600, marginTop: 4,
        }}
      >
        Install Agent
      </button>
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

export default function MarketplaceCatalog() {
  const [catalog, setCatalog] = useState<CatalogResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState('');
  const [page, setPage] = useState(1);
  const [installTarget, setInstallTarget] = useState<MarketplaceAgent | null>(null);

  const loadCatalog = async () => {
    setLoading(true);
    setError('');
    try {
      const params = new URLSearchParams({ page: String(page), limit: '12' });
      if (searchQuery) params.append('searchQuery', searchQuery);
      if (selectedCategory) params.append('category', selectedCategory);
      const res = await api.get(`/marketplace/catalog?${params}`);
      setCatalog(res.data);
    } catch {
      setError('Failed to load marketplace catalog');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => { loadCatalog(); }, [page, selectedCategory]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    loadCatalog();
  };

  const categories = catalog?.facets.categories ?? [];

  return (
    <div style={{ padding: 24, fontFamily: 'system-ui, sans-serif' }}>
      {installTarget && (
        <InstallModal
          state={{
            agent: installTarget,
            tenantId: '',
            grantedScopes: installTarget.requiredScopes,
            enableMonitoring: true,
          }}
          onClose={() => setInstallTarget(null)}
          onInstall={async () => { setInstallTarget(null); }}
        />
      )}

      <div style={{ marginBottom: 20 }}>
        <h1 style={{ margin: 0, fontSize: 22 }}>Agent Marketplace</h1>
        <p style={{ margin: '4px 0 0', color: '#6b7280', fontSize: 13 }}>
          AIMS Layer 8 — Approved third-party agents with security ratings and one-click provisioning
        </p>
      </div>

      {/* Search and filters */}
      <div style={{ display: 'flex', gap: 12, marginBottom: 20, alignItems: 'center' }}>
        <form onSubmit={handleSearch} style={{ flex: 1, display: 'flex', gap: 8 }}>
          <input
            type="text"
            value={searchQuery}
            onChange={e => setSearchQuery(e.target.value)}
            placeholder="Search agents…"
            style={{ flex: 1, padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: 6, fontSize: 13 }}
          />
          <button
            type="submit"
            style={{ background: '#2563eb', color: '#fff', border: 'none', borderRadius: 6, padding: '8px 16px', cursor: 'pointer', fontSize: 13 }}
          >
            Search
          </button>
        </form>
        <select
          value={selectedCategory}
          onChange={e => { setSelectedCategory(e.target.value); setPage(1); }}
          style={{ padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: 6, fontSize: 13 }}
        >
          <option value="">All Categories</option>
          {categories.map(c => (
            <option key={c.category} value={c.category}>
              {c.category.replace(/_/g, ' ')} ({c.count})
            </option>
          ))}
        </select>
      </div>

      {loading && <div style={{ textAlign: 'center', padding: 60, color: '#6b7280' }}>Loading marketplace…</div>}
      {error && <div style={{ color: '#dc2626', padding: 20 }}>{error}</div>}

      {catalog && (
        <>
          <div style={{ fontSize: 12, color: '#6b7280', marginBottom: 16 }}>
            {catalog.meta.total} agent{catalog.meta.total !== 1 ? 's' : ''} found
          </div>

          <div style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fill, minmax(280px, 1fr))',
            gap: 16,
            marginBottom: 24,
          }}>
            {catalog.agents.map(agent => (
              <AgentCard key={agent.id} agent={agent} onInstall={setInstallTarget} />
            ))}
          </div>

          {catalog.agents.length === 0 && (
            <div style={{ textAlign: 'center', padding: 60, color: '#9ca3af' }}>
              No approved agents found. Submit agents for review to populate the catalog.
            </div>
          )}

          {catalog.meta.totalPages > 1 && (
            <div style={{ display: 'flex', justifyContent: 'center', gap: 8 }}>
              <button
                disabled={page === 1}
                onClick={() => setPage(p => p - 1)}
                style={{ padding: '6px 14px', border: '1px solid #d1d5db', borderRadius: 6, cursor: page === 1 ? 'not-allowed' : 'pointer', background: '#fff' }}
              >
                ← Prev
              </button>
              <span style={{ padding: '6px 14px', fontSize: 13, color: '#6b7280' }}>
                Page {catalog.meta.page} of {catalog.meta.totalPages}
              </span>
              <button
                disabled={page === catalog.meta.totalPages}
                onClick={() => setPage(p => p + 1)}
                style={{ padding: '6px 14px', border: '1px solid #d1d5db', borderRadius: 6, cursor: page === catalog.meta.totalPages ? 'not-allowed' : 'pointer', background: '#fff' }}
              >
                Next →
              </button>
            </div>
          )}
        </>
      )}
    </div>
  );
}
