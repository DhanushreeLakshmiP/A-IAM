/**
 * Multi-Tenant SaaS & Data Isolation types — Sprint 21
 *
 * Production-grade multi-tenancy for SaaS deployment model.
 *
 * Task 21.1: Multi-tenant data isolation (row-level security / schema-per-tenant)
 * Task 21.2: Tenant provisioning API — automated onboarding
 * Task 21.3: Tenant-scoped SPIRE trust domains
 * Task 21.4: Tenant billing and usage metering
 * Task 21.5: Tenant admin console — scoped views + RBAC
 * Task 21.6: SaaS deployment automation (Terraform/Pulumi — IaC artifacts)
 */

import type { CloudProvider } from './shadow-discovery';

// ─── Task 21.1: Multi-Tenant Data Isolation ───────────────────────────────────

/**
 * Core tenant entity.
 *
 * Each tenant is a SaaS customer organization with fully isolated:
 * - SPIFFE trust domain (SPIRE server per tenant)
 * - Keycloak realm
 * - OPA policy namespace
 * - Database rows (RLS via tenantId FK on all major tables)
 */
export interface Tenant {
  /** Unique identifier (UUID) */
  id: string;
  /** URL-safe slug, globally unique (e.g., "acme-corp") */
  slug: string;
  /** Human-readable display name */
  displayName: string;
  /** Contact email for the primary tenant admin */
  adminEmail: string;
  /** Tenant lifecycle status */
  status: TenantStatus;
  /** Subscription tier governing rate limits and features */
  tier: TenantTier;
  /** Isolated SPIFFE trust domain (e.g., "acme-corp.agentiam.io") */
  spiffeTrustDomain: string;
  /** Keycloak realm name for this tenant */
  keycloakRealm: string;
  /** OPA policy namespace (e.g., "agentiam/acme-corp") */
  opaPolicyNamespace: string;
  /** SPIRE server endpoint for this tenant's trust domain */
  spireServerEndpoint?: string;
  /** Whether cross-tenant SPIFFE federation is allowed (opt-in; default false) */
  crossTenantFederationEnabled: boolean;
  /** Allowed federation partner slugs when cross-tenant is enabled */
  allowedFederationPartners: string[];
  /** Maximum registered agents for this tier */
  maxAgents: number;
  /** Maximum API calls per day for this tier */
  maxApiCallsPerDay: number;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
  createdAt: Date;
  updatedAt: Date;
  deletedAt?: Date;
}

/** Tenant lifecycle status */
export type TenantStatus = 'PROVISIONING' | 'ACTIVE' | 'SUSPENDED' | 'DEPROVISIONED';

/** Subscription tier — governs rate limits, feature access, and billing */
export type TenantTier = 'STARTER' | 'PROFESSIONAL' | 'ENTERPRISE' | 'UNLIMITED';

/**
 * Rate limits by tier (Task 21.4 — enforced at gateway level).
 *
 * These limits are checked at runtime; violations return HTTP 429.
 */
export interface TierRateLimits {
  tier: TenantTier;
  maxAgents: number;
  maxApiCallsPerDay: number;
  maxCredentialIssuancesPerHour: number;
  maxTokenExchangesPerHour: number;
  maxConcurrentSessions: number;
  retentionDays: number;
  slaUptimePercent: number;
}

/**
 * Tenant data isolation context — injected into every request via middleware.
 *
 * Task 21.1: Used to scope all Prisma queries to the authenticated tenant.
 * All DB queries MUST include a `tenantId` WHERE clause when this context is set.
 */
export interface TenantIsolationContext {
  /** Authenticated tenant ID */
  tenantId: string;
  /** Tenant slug (for logging) */
  tenantSlug: string;
  /** Tenant SPIFFE trust domain (for credential validation) */
  spiffeTrustDomain: string;
  /** Current rate limit thresholds */
  rateLimits: TierRateLimits;
  /** Whether the caller has platform-admin privileges (cross-tenant access) */
  isPlatformAdmin: boolean;
}

// ─── Task 21.2: Tenant Provisioning API ──────────────────────────────────────

/**
 * Request to provision a new tenant.
 *
 * Task 21.2 AC: "New tenant provisioned via API; all components configured;
 * ready for agent registration within 5 minutes."
 */
export interface ProvisionTenantRequest {
  /** URL-safe slug for the tenant (e.g., "acme-corp") */
  slug: string;
  /** Display name (e.g., "Acme Corporation") */
  displayName: string;
  /** Primary admin email */
  adminEmail: string;
  /** Subscription tier */
  tier?: TenantTier;
  /** Custom SPIFFE trust domain (auto-generated from slug if omitted) */
  spiffeTrustDomain?: string;
  /** Custom Keycloak realm name (auto-generated from slug if omitted) */
  keycloakRealm?: string;
  /** Whether to enable cross-tenant SPIFFE federation from the start */
  crossTenantFederationEnabled?: boolean;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
}

/**
 * Result of tenant provisioning.
 *
 * Includes the tenant record plus status of each provisioned component.
 */
export interface ProvisionTenantResult {
  /** The provisioned tenant */
  tenant: Tenant;
  /** Whether the SPIRE trust domain was successfully created */
  spireProvisioned: boolean;
  /** SPIRE trust domain details */
  spireTrustDomain?: TenantSpireTrustDomain;
  /** Whether the Keycloak realm was successfully created */
  keycloakProvisioned: boolean;
  /** Keycloak realm details */
  keycloakRealmDetails?: TenantKeycloakRealm;
  /** Whether the OPA policy namespace was created */
  opaPolicyNamespaceProvisioned: boolean;
  /** Total provisioning duration in milliseconds */
  provisioningDurationMs: number;
  /** Whether tenant is ready for agent registration */
  readyForAgentRegistration: boolean;
  /** Correlation ID for audit */
  correlationId: string;
  /** Any warnings generated during provisioning */
  warnings: string[];
}

/**
 * Tenant deprovisioning request.
 */
export interface DeprovisionTenantRequest {
  /** Tenant slug to deprovision */
  slug: string;
  /** Reason for deprovisioning (required for audit) */
  reason: string;
  /** Whether to retain audit logs after deprovisioning */
  retainAuditLogs?: boolean;
  /** Grace period in hours before data deletion (0 = immediate) */
  gracePeriodHours?: number;
}

// ─── Task 21.3: Tenant-Scoped SPIRE Trust Domains ────────────────────────────

/**
 * SPIRE trust domain configuration for a tenant.
 *
 * Task 21.3 AC: "Tenant trust domains isolated by default; federation requires
 * bilateral configuration."
 *
 * Each tenant has its own SPIRE server (or dedicated namespace in a shared SPIRE server)
 * issuing SVIDs only under the tenant's trust domain.
 */
export interface TenantSpireTrustDomain {
  /** Tenant ID */
  tenantId: string;
  /** SPIFFE trust domain (e.g., "acme-corp.agentiam.io") */
  trustDomain: string;
  /** SPIRE server API endpoint */
  serverEndpoint: string;
  /** SPIRE server health status */
  serverStatus: 'HEALTHY' | 'DEGRADED' | 'UNREACHABLE';
  /** Current trust bundle (X.509 root CAs in PEM format) */
  trustBundle?: string;
  /** Trust bundle fingerprint (SHA-256) */
  bundleFingerprint?: string;
  /** When the trust bundle was last refreshed */
  bundleLastRefreshedAt?: Date;
  /** Registered SPIFFE entry count for this tenant */
  registeredEntryCount: number;
  /** Whether cross-tenant federation is configured */
  federationEnabled: boolean;
  /** Federated trust domains (bilateral, opt-in) */
  federatedDomains: string[];
}

/**
 * Request to establish cross-tenant SPIFFE federation.
 *
 * Task 21.3: "Federation requires bilateral configuration" — both tenants
 * must approve before federation is active.
 */
export interface CrossTenantFederationRequest {
  /** Requesting tenant slug */
  requestingTenantSlug: string;
  /** Target tenant slug */
  targetTenantSlug: string;
  /** Reason for federation (audit) */
  reason: string;
  /** Allowed SPIFFE paths in the foreign domain (empty = all) */
  allowedPaths?: string[];
  /** Maximum delegation depth for cross-tenant tokens */
  maxDelegationDepth?: number;
}

/**
 * Cross-tenant federation status.
 */
export interface CrossTenantFederationStatus {
  requestingTenantSlug: string;
  targetTenantSlug: string;
  status: 'PENDING_APPROVAL' | 'ACTIVE' | 'REJECTED' | 'REVOKED';
  /** Whether the requesting tenant has approved */
  requestingApproved: boolean;
  /** Whether the target tenant has approved */
  targetApproved: boolean;
  establishedAt?: Date;
  expiresAt?: Date;
}

// ─── Task 21.4: Tenant Billing & Usage Metering ──────────────────────────────

/** Metric types tracked per tenant */
export type TenantMetricType =
  | 'AGENT_REGISTRATIONS'
  | 'ACTIVE_AGENTS'
  | 'CREDENTIAL_ISSUANCES'
  | 'TOKEN_EXCHANGES'
  | 'API_CALLS'
  | 'SSF_EVENTS_EMITTED'
  | 'CIBA_ESCALATIONS'
  | 'SHADOW_AGENTS_DETECTED'
  | 'AUDIT_EVENTS_WRITTEN'
  | 'CONCURRENT_SESSIONS';

/**
 * Real-time usage meter — one record per tenant per metric per day.
 */
export interface TenantUsageMeter {
  id: string;
  tenantId: string;
  metricType: TenantMetricType;
  /** The day this meter covers (UTC, midnight) */
  meterDate: Date;
  /** Cumulative count for this metric on this day */
  count: number;
  /** Peak concurrency observed (for CONCURRENT_SESSIONS) */
  peakValue?: number;
  createdAt: Date;
  updatedAt: Date;
}

/**
 * Monthly billing report for a tenant.
 *
 * Task 21.4 AC: "Billing report generated per tenant."
 */
export interface TenantBillingReport {
  id: string;
  tenantId: string;
  /** Billing period start (UTC) */
  periodStart: Date;
  /** Billing period end (UTC) */
  periodEnd: Date;
  tier: TenantTier;
  /** Total agent registrations during period */
  totalAgentRegistrations: number;
  /** Peak active agents during period */
  peakActiveAgents: number;
  /** Total credential issuances */
  totalCredentialIssuances: number;
  /** Total token exchanges (Transaction Tokens + OAuth) */
  totalTokenExchanges: number;
  /** Total API calls */
  totalApiCalls: number;
  /** Total SSF events emitted */
  totalSsfEvents: number;
  /** Computed usage cost in USD cents */
  usageCostCents: number;
  /** Report status: DRAFT | FINALIZED */
  status: 'DRAFT' | 'FINALIZED';
  /** Full metric breakdown by day */
  metricBreakdown?: Record<string, Record<string, number>>;
  generatedAt: Date;
  updatedAt: Date;
}

/**
 * Current usage summary for a tenant (real-time).
 *
 * Used on the tenant admin dashboard to show live usage vs. limits.
 */
export interface TenantUsageSummary {
  tenantId: string;
  tenantSlug: string;
  tier: TenantTier;
  /** Today's usage per metric */
  todayUsage: Record<TenantMetricType, number>;
  /** Daily limits per metric */
  dailyLimits: Record<string, number>;
  /** Whether any limit has been exceeded today */
  rateLimitExceeded: boolean;
  /** Which metrics are currently throttled */
  throttledMetrics: TenantMetricType[];
  /** Current active agent count */
  currentActiveAgents: number;
  /** Percentage of agent quota used */
  agentQuotaUsedPercent: number;
  /** API call percentage used today */
  apiCallQuotaUsedPercent: number;
  /** Snapshot timestamp */
  snapshotAt: Date;
}

/**
 * Tenant-specific rate limit enforcement result.
 *
 * Task 21.4 AC: "Rate limits enforced per tier."
 */
export interface TenantRateLimitResult {
  /** Whether the request is allowed */
  allowed: boolean;
  /** Metric type being checked */
  metricType: TenantMetricType;
  /** Current count for today */
  currentCount: number;
  /** Daily limit */
  dailyLimit: number;
  /** Remaining budget */
  remaining: number;
  /** When the rate limit resets (midnight UTC) */
  resetsAt: Date;
  /** HTTP Retry-After seconds if throttled */
  retryAfterSeconds?: number;
}

// ─── Task 21.5: Tenant Admin Console ─────────────────────────────────────────

/**
 * Tenant admin role — governs what a user can see and do within a tenant.
 *
 * Task 21.5 AC: "Tenant admins see only their data; platform admins see cross-tenant views."
 */
export type TenantAdminRole = 'PLATFORM_ADMIN' | 'TENANT_ADMIN' | 'TENANT_VIEWER' | 'TENANT_OPERATOR';

/**
 * Tenant admin user — a human with administrative access to a tenant.
 */
export interface TenantAdminUser {
  /** User ID (from Keycloak) */
  userId: string;
  /** Email */
  email: string;
  /** Tenant ID this admin belongs to (null for platform admins) */
  tenantId?: string;
  /** Role within the tenant or platform */
  role: TenantAdminRole;
  /** Whether this user has cross-tenant (platform) access */
  isPlatformAdmin: boolean;
}

/**
 * Platform-level overview statistics (visible to PLATFORM_ADMIN only).
 *
 * Task 21.5: "Platform admins see cross-tenant views."
 */
export interface PlatformAdminStats {
  /** Total tenants registered */
  totalTenants: number;
  /** Active tenants */
  activeTenants: number;
  /** Tenants in provisioning state */
  provisioningTenants: number;
  /** Suspended tenants */
  suspendedTenants: number;
  /** Total agents across all tenants */
  totalAgentsAcrossTenants: number;
  /** Total API calls across all tenants today */
  totalApiCallsToday: number;
  /** Tenants that hit rate limits today */
  tenantsThrottledToday: number;
  /** Tenant breakdown by tier */
  tenantsByTier: Record<TenantTier, number>;
  /** Platform uptime percentage (last 30 days) */
  platformUptimePercent: number;
  /** Snapshot timestamp */
  snapshotAt: Date;
}

/**
 * Tenant-scoped dashboard stats (visible to TENANT_ADMIN and above within the tenant).
 *
 * Task 21.5: "Tenant admins see only their data."
 */
export interface TenantDashboardStats {
  tenant: Tenant;
  /** Current usage summary */
  usageSummary: TenantUsageSummary;
  /** Active agent count */
  activeAgentCount: number;
  /** Pending agent registrations */
  pendingAgentCount: number;
  /** Open access review campaigns */
  openAccessReviews: number;
  /** Unresolved anomaly alerts */
  unresolvedAnomalyAlerts: number;
  /** Active cross-tenant federations */
  activeFederations: number;
  /** SPIRE trust domain status */
  spireTrustDomain: TenantSpireTrustDomain;
  /** Recent audit events (last 10) */
  recentAuditEvents: TenantAuditEventSummary[];
  /** Snapshot timestamp */
  snapshotAt: Date;
}

/**
 * Summary of a tenant-scoped audit event (for dashboard display).
 */
export interface TenantAuditEventSummary {
  id: string;
  action: string;
  agentSpiffeId?: string;
  resource?: string;
  decision?: string;
  timestamp: Date;
}

// ─── Task 21.6: SaaS Deployment Automation ────────────────────────────────────

/**
 * Multi-region deployment configuration.
 *
 * Task 21.6 AC: "Platform deploys to 3 cloud providers; active-active multi-region;
 * < 5s replication lag verified."
 */
export interface MultiRegionDeploymentConfig {
  /** Deployment name / environment (e.g., "production", "staging") */
  environment: string;
  /** Cloud providers to deploy to */
  cloudProviders: CloudProvider[];
  /** Primary region per provider */
  primaryRegions: Record<CloudProvider, string>;
  /** Replica regions per provider */
  replicaRegions: Record<CloudProvider, string[]>;
  /** Whether active-active mode is enabled */
  activeActive: boolean;
  /** Maximum replication lag SLA in seconds */
  maxReplicationLagSeconds: number;
  /** Database connection pooling configuration */
  dbPoolConfig: DatabasePoolConfig;
  /** Redis cluster configuration */
  redisClusterConfig: RedisClusterConfig;
}

// CloudProvider is defined in ./shadow-discovery to avoid duplicate exports

/** Database connection pool config per region */
export interface DatabasePoolConfig {
  maxConnections: number;
  minConnections: number;
  connectionTimeoutMs: number;
  idleTimeoutMs: number;
}

/** Redis cluster config for distributed caching / session store */
export interface RedisClusterConfig {
  nodes: number;
  replicasPerNode: number;
  maxMemoryMb: number;
  evictionPolicy: 'allkeys-lru' | 'volatile-lru' | 'noeviction';
}

/**
 * Keycloak realm configuration created per tenant (Task 21.2).
 */
export interface TenantKeycloakRealm {
  /** Realm name (matches tenant.keycloakRealm) */
  realmName: string;
  /** Keycloak realm URL */
  realmUrl: string;
  /** OAuth 2.0 issuer URL */
  issuerUrl: string;
  /** JWKS URI */
  jwksUri: string;
  /** Token endpoint */
  tokenEndpoint: string;
  /** Whether realm was successfully created */
  created: boolean;
  /** Admin client ID pre-registered in this realm */
  adminClientId: string;
}

/**
 * Tenant provisioning status — used to poll provisioning progress (Task 21.2).
 */
export interface TenantProvisioningStatus {
  tenantId: string;
  tenantSlug: string;
  overallStatus: 'IN_PROGRESS' | 'COMPLETED' | 'FAILED' | 'PARTIAL';
  /** Step-by-step status */
  steps: TenantProvisioningStep[];
  /** Total elapsed time in ms */
  elapsedMs: number;
  /** Whether tenant is ready for agent registration */
  readyForAgentRegistration: boolean;
  /** Error message if FAILED */
  errorMessage?: string;
}

/** Individual step in the tenant provisioning workflow */
export interface TenantProvisioningStep {
  stepName: string;
  status: 'PENDING' | 'IN_PROGRESS' | 'COMPLETED' | 'FAILED' | 'SKIPPED';
  durationMs?: number;
  errorMessage?: string;
  details?: Record<string, unknown>;
}

/**
 * Replication lag check result (Task 21.6 AC: < 5s replication lag verified).
 */
export interface ReplicationLagStatus {
  /** Source region */
  sourceRegion: string;
  /** Target region */
  targetRegion: string;
  /** Cloud provider */
  cloudProvider: CloudProvider;
  /** Current replication lag in milliseconds */
  currentLagMs: number;
  /** SLA threshold in milliseconds (5000 = 5s) */
  slaThresholdMs: number;
  /** Whether within SLA */
  withinSla: boolean;
  /** Measured at */
  measuredAt: Date;
}
