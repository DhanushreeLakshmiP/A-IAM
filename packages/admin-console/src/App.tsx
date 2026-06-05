import { useState } from 'react';
import { AgentListView } from './components/AgentListView';
import { AgentDetailView } from './components/AgentDetailView';
import { DiscoveryDashboard } from './components/DiscoveryDashboard';
import { ComplianceDashboard } from './components/ComplianceDashboard';
import { AccessReviewDashboard } from './components/AccessReviewDashboard';
import { TenantAdminDashboard } from './components/TenantAdminDashboard';
import { SecurityHardeningDashboard } from './components/SecurityHardeningDashboard';
// Sprint 20: Cross-Org Federation
import { FederationDashboard } from './components/FederationDashboard';
// Sprint 23: FAIR Risk Dashboard + Marketplace Catalog
import FairRiskDashboard from './components/FairRiskDashboard';
import MarketplaceCatalog from './components/MarketplaceCatalog';
// Sprint 26: Actor Chain Visualizer (Phase 5 — Uber-pattern)
import { ActorChainDashboard } from './components/ActorChainDashboard';
// Sprint 32: Unified Policy Enforcement Plane decision dashboard (Phase 5 — Task 32.7)
import UpepDashboard from './components/UpepDashboard';

/**
 * AgentIAM Admin Console
 * Sprint 6 Task 6.5 + Sprint 18 + Sprint 21 + Sprint 22 + Sprint 23 + Sprint 26 + Sprint 32
 *
 * Agent management UI with:
 * - Agent list view with search/filter
 * - Agent detail view (identity, credentials, sponsor, attestation, audit trail)
 * - Credential status with TTL countdown
 * - Audit trail viewer
 * - Sprint 15: Shadow Agent Discovery dashboard
 * - Sprint 17: Compliance dashboard (SOX, HIPAA, GDPR, EU AI Act, Privacy)
 * - Sprint 18: Access Review & Orphan Detection dashboard
 * - Sprint 21: Multi-Tenant SaaS admin (provisioning, billing, federation, RBAC)
 * - Sprint 22: Security Hardening & Certification (SOC2, ISO27001, PenTest, Vulns, Encryption, Chaos, PQC)
 * - Sprint 23: FAIR Risk Prioritization + Agent Marketplace Catalog
 * - Sprint 26: Actor Chain Visualizer — hop-by-hop lineage for any audit event
 * - Sprint 32: UPEP Decision Dashboard — cross-protocol policy decision timeline (Task 32.7)
 */
type NavView =
  | 'agents'
  | 'discovery'
  | 'compliance'
  | 'access-review'
  | 'tenants'
  | 'security'
  | 'federation'
  | 'risk'
  | 'marketplace'
  | 'actor-chain'
  | 'upep';

interface NavItem {
  id: NavView;
  label: string;
  color: string;
  emoji?: string;
  badge?: string;
}

const NAV_ITEMS: NavItem[] = [
  { id: 'agents',        label: 'Agents',           color: '#3b82f6' },
  { id: 'discovery',     label: 'Shadow Discovery',  color: '#3b82f6' },
  { id: 'compliance',    label: 'Compliance',        color: '#7c3aed' },
  { id: 'access-review', label: 'Access Reviews',    color: '#dc2626' },
  { id: 'tenants',       label: 'Multi-Tenant',      color: '#f59e0b' },
  { id: 'security',      label: 'Security Hardening',color: '#16a34a' },
  { id: 'federation',    label: 'Federation',        color: '#7c3aed' },
  { id: 'risk',          label: 'FAIR Risk',         color: '#dc2626' },
  { id: 'marketplace',   label: 'Marketplace',       color: '#7c3aed' },
  { id: 'actor-chain',   label: 'Actor Chains',      color: '#0891b2', emoji: '🔗' },
  { id: 'upep',          label: 'Policy (UPEP)',     color: '#6366f1', emoji: '🛡️', badge: 'Sprint 32' },
];

export function App() {
  const [selectedAgentId, setSelectedAgentId] = useState<string | null>(null);
  const [navView, setNavView] = useState<NavView>('agents');

  const handleNav = (view: NavView) => {
    setNavView(view);
    setSelectedAgentId(null);
  };

  return (
    <div style={{ minHeight: '100vh', background: '#f5f7fa' }}>
      {/* Header */}
      <header style={{
        background: '#1a1a2e',
        color: '#fff',
        padding: '16px 24px',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
          <h1 style={{ fontSize: '20px', fontWeight: 700, margin: 0 }}>AgentIAM</h1>
          <span style={{ fontSize: '12px', opacity: 0.7, background: '#333', padding: '2px 8px', borderRadius: '4px' }}>
            Admin Console
          </span>
        </div>
        <div style={{ fontSize: '12px', opacity: 0.6 }}>
          AIMS-Aligned IAM for AI Agents · Phase 5 Active
        </div>
      </header>

      {/* Navigation */}
      <nav style={{
        background: '#fff',
        borderBottom: '1px solid #e0e0e0',
        padding: '0 24px',
        display: 'flex',
        gap: '4px',
        overflowX: 'auto',
      }}>
        {NAV_ITEMS.map((item) => {
          const isActive = navView === item.id && !selectedAgentId;
          return (
            <button
              key={item.id}
              onClick={() => handleNav(item.id)}
              style={{
                padding: '12px 10px',
                background: 'none',
                border: 'none',
                borderBottom: isActive ? `2px solid ${item.color}` : '2px solid transparent',
                color: isActive ? item.color : '#666',
                cursor: 'pointer',
                fontWeight: 500,
                fontSize: '13px',
                whiteSpace: 'nowrap',
                display: 'flex',
                alignItems: 'center',
                gap: '4px',
                position: 'relative',
              }}
            >
              {item.emoji && <span>{item.emoji}</span>}
              {item.label}
              {item.badge && (
                <span style={{
                  fontSize: '9px',
                  fontWeight: 700,
                  background: '#fef3c7',
                  color: '#92400e',
                  padding: '1px 4px',
                  borderRadius: '4px',
                  border: '1px solid #fde68a',
                  marginLeft: '2px',
                }}>
                  {item.badge}
                </span>
              )}
            </button>
          );
        })}
        {selectedAgentId && (
          <span style={{
            padding: '12px 10px',
            color: '#3b82f6',
            fontWeight: 500,
            borderBottom: '2px solid #3b82f6',
            fontSize: '13px',
          }}>
            Agent Detail
          </span>
        )}
      </nav>

      {/* Main Content */}
      <main style={{ padding: '24px', maxWidth: '1400px', margin: '0 auto' }}>
        {selectedAgentId ? (
          <AgentDetailView
            agentId={selectedAgentId}
            onBack={() => setSelectedAgentId(null)}
          />
        ) : navView === 'discovery' ? (
          <DiscoveryDashboard />
        ) : navView === 'compliance' ? (
          <ComplianceDashboard />
        ) : navView === 'access-review' ? (
          <AccessReviewDashboard />
        ) : navView === 'tenants' ? (
          <TenantAdminDashboard />
        ) : navView === 'security' ? (
          <SecurityHardeningDashboard />
        ) : navView === 'federation' ? (
          <FederationDashboard />
        ) : navView === 'risk' ? (
          <FairRiskDashboard />
        ) : navView === 'marketplace' ? (
          <MarketplaceCatalog />
        ) : navView === 'actor-chain' ? (
          <ActorChainDashboard onSelectAgent={setSelectedAgentId} />
        ) : navView === 'upep' ? (
          // Sprint 32 Task 32.7: Unified Policy Enforcement Plane decision dashboard
          <UpepDashboard onSelectAgent={setSelectedAgentId} />
        ) : (
          <AgentListView onSelectAgent={setSelectedAgentId} />
        )}
      </main>
    </div>
  );
}
