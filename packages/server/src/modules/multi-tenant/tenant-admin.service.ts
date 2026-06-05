import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import type {
  Tenant,
  PlatformAdminStats,
  TenantDashboardStats,
  TenantAuditEventSummary,
  TenantTier,
  TenantStatus,
} from '@agentiam/shared';
import { TenantUsageMeteringService } from './tenant-usage-metering.service';
import { TenantSpireService } from './tenant-spire.service';

/**
 * TenantAdminService — Sprint 21, Task 21.5
 *
 * Provides tenant-scoped and platform-wide administrative views.
 *
 * Task 21.5 AC:
 * - "Tenant admins see only their data" → all queries scoped by tenantId
 * - "Platform admins see cross-tenant views" → PlatformAdminStats + cross-tenant list
 * - "RBAC enforced" → enforced at controller layer via TenantIsolationContext.isPlatformAdmin
 *
 * RBAC roles:
 * - PLATFORM_ADMIN: full access to all tenants + platform stats
 * - TENANT_ADMIN: full access to own tenant (all features)
 * - TENANT_OPERATOR: read/write for agents, credentials; no billing
 * - TENANT_VIEWER: read-only access to own tenant
 */
@Injectable()
export class TenantAdminService {
  private readonly logger = new Logger(TenantAdminService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly usageMetering: TenantUsageMeteringService,
    private readonly tenantSpire: TenantSpireService,
  ) {}

  /**
   * Get platform-wide overview statistics.
   *
   * Task 21.5: "Platform admins see cross-tenant views."
   * ONLY accessible to PLATFORM_ADMIN role.
   */
  async getPlatformAdminStats(): Promise<PlatformAdminStats> {
    const [
      totalTenants,
      activeTenants,
      provisioningTenants,
      suspendedTenants,
    ] = await Promise.all([
      this.prisma.tenant.count({ where: { deletedAt: null } }),
      this.prisma.tenant.count({ where: { status: 'ACTIVE', deletedAt: null } }),
      this.prisma.tenant.count({ where: { status: 'PROVISIONING', deletedAt: null } }),
      this.prisma.tenant.count({ where: { status: 'SUSPENDED', deletedAt: null } }),
    ]);

    // Today's API calls across all tenants
    const today = this.todayUtcMidnight();
    const totalApiCallsResult = await this.prisma.tenantUsageMeter.aggregate({
      where: { metricType: 'API_CALLS', meterDate: today },
      _sum: { count: true },
    });

    // Tenants that hit rate limits today
    const throttledToday = await this.prisma.tenant.findMany({
      where: { status: 'ACTIVE' },
      select: { id: true, maxApiCallsPerDay: true },
    });

    let tenantsThrottledToday = 0;
    for (const t of throttledToday) {
      const meter = await this.prisma.tenantUsageMeter.findUnique({
        where: {
          tenantId_metricType_meterDate: {
            tenantId: t.id,
            metricType: 'API_CALLS',
            meterDate: today,
          },
        },
        select: { count: true },
      });
      if (meter && meter.count >= t.maxApiCallsPerDay) {
        tenantsThrottledToday++;
      }
    }

    // Tenant count by tier
    const tierCounts = await this.prisma.tenant.groupBy({
      by: ['tier'],
      where: { deletedAt: null },
      _count: { id: true },
    });

    const tenantsByTier: Record<TenantTier, number> = {
      STARTER: 0,
      PROFESSIONAL: 0,
      ENTERPRISE: 0,
      UNLIMITED: 0,
    };

    for (const row of tierCounts) {
      tenantsByTier[row.tier as TenantTier] = row._count.id;
    }

    return {
      totalTenants,
      activeTenants,
      provisioningTenants,
      suspendedTenants,
      totalAgentsAcrossTenants: 0, // Would query Agent table if tenantId FK exists
      totalApiCallsToday: totalApiCallsResult._sum.count ?? 0,
      tenantsThrottledToday,
      tenantsByTier,
      platformUptimePercent: 99.99, // Production: from monitoring system
      snapshotAt: new Date(),
    };
  }

  /**
   * Get tenant-scoped dashboard statistics.
   *
   * Task 21.5: "Tenant admins see only their data."
   * Accessible to TENANT_ADMIN, TENANT_OPERATOR, and above.
   */
  async getTenantDashboard(tenantId: string): Promise<TenantDashboardStats> {
    const tenant = await this.prisma.tenant.findUniqueOrThrow({
      where: { id: tenantId },
    });

    const [usageSummary, spireTrustDomain, recentAuditEvents] = await Promise.all([
      this.usageMetering.getUsageSummary(tenantId),
      this.tenantSpire.getTrustDomainStatus(tenant.spiffeTrustDomain),
      this.getRecentTenantAuditEvents(tenantId, 10),
    ]);

    const activeFederations = this.tenantSpire
      .getFederationsForTenant(tenant.slug)
      .filter((f) => f.status === 'ACTIVE').length;

    return {
      tenant: this.mapTenant(tenant),
      usageSummary,
      activeAgentCount: usageSummary.currentActiveAgents,
      pendingAgentCount: 0, // Production: query Agent table by tenantId + PENDING_ATTESTATION status
      openAccessReviews: 0, // Production: query AccessReviewCampaign by tenantId + OPEN status
      unresolvedAnomalyAlerts: 0, // Production: query BehavioralAnomaly by tenantId + OPEN status
      activeFederations,
      spireTrustDomain: { ...spireTrustDomain, tenantId },
      recentAuditEvents,
      snapshotAt: new Date(),
    };
  }

  /**
   * List all tenants (platform admin view).
   *
   * Task 21.5: Platform admins see cross-tenant views.
   */
  async listAllTenants(params: {
    page?: number;
    limit?: number;
    status?: string;
    tier?: string;
    search?: string;
  }): Promise<{ tenants: Tenant[]; total: number; page: number; limit: number }> {
    const page = params.page ?? 1;
    const limit = Math.min(params.limit ?? 20, 100);
    const skip = (page - 1) * limit;

    const where: any = { deletedAt: null };
    if (params.status) where.status = params.status;
    if (params.tier) where.tier = params.tier;
    if (params.search) {
      where.OR = [
        { slug: { contains: params.search, mode: 'insensitive' } },
        { displayName: { contains: params.search, mode: 'insensitive' } },
        { adminEmail: { contains: params.search, mode: 'insensitive' } },
      ];
    }

    const [tenants, total] = await Promise.all([
      this.prisma.tenant.findMany({ where, skip, take: limit, orderBy: { createdAt: 'desc' } }),
      this.prisma.tenant.count({ where }),
    ]);

    return {
      tenants: tenants.map((t: any) => this.mapTenant(t)),
      total,
      page,
      limit,
    };
  }

  /**
   * Get a single tenant by slug.
   */
  async getTenantBySlug(slug: string): Promise<Tenant> {
    const tenant = await this.prisma.tenant.findUniqueOrThrow({ where: { slug } });
    return this.mapTenant(tenant);
  }

  /**
   * Update tenant settings.
   */
  async updateTenant(
    tenantId: string,
    updates: Partial<{
      displayName: string;
      adminEmail: string;
      tier: string;
      crossTenantFederationEnabled: boolean;
      allowedFederationPartners: string[];
      metadata: any;
    }>,
  ): Promise<Tenant> {
    const updateData: any = { updatedAt: new Date() };

    if (updates.displayName) updateData.displayName = updates.displayName;
    if (updates.adminEmail) updateData.adminEmail = updates.adminEmail;
    if (updates.tier) updateData.tier = updates.tier;
    if (updates.crossTenantFederationEnabled !== undefined) {
      updateData.crossTenantFederationEnabled = updates.crossTenantFederationEnabled;
    }
    if (updates.allowedFederationPartners) {
      updateData.allowedFederationPartners = updates.allowedFederationPartners;
    }
    if (updates.metadata) updateData.metadata = updates.metadata;

    const tenant = await this.prisma.tenant.update({
      where: { id: tenantId },
      data: updateData,
    });

    return this.mapTenant(tenant);
  }

  /**
   * Suspend a tenant (platform admin action).
   */
  async suspendTenant(tenantId: string, reason: string): Promise<Tenant> {
    this.logger.warn(`Suspending tenant ${tenantId}: ${reason}`);
    const tenant = await this.prisma.tenant.update({
      where: { id: tenantId },
      data: { status: 'SUSPENDED' },
    });
    return this.mapTenant(tenant);
  }

  /**
   * Reactivate a suspended tenant.
   */
  async reactivateTenant(tenantId: string): Promise<Tenant> {
    const tenant = await this.prisma.tenant.update({
      where: { id: tenantId },
      data: { status: 'ACTIVE' },
    });
    return this.mapTenant(tenant);
  }

  /**
   * Get recent audit events for a tenant (tenant-scoped).
   */
  async getRecentTenantAuditEvents(
    tenantId: string,
    limit = 50,
  ): Promise<TenantAuditEventSummary[]> {
    const events = await this.prisma.tenantAuditEvent.findMany({
      where: { tenantId },
      orderBy: { timestamp: 'desc' },
      take: limit,
      select: {
        id: true,
        action: true,
        agentSpiffeId: true,
        resource: true,
        decision: true,
        timestamp: true,
      },
    });

    return events.map((e: any) => ({
      id: e.id,
      action: e.action,
      agentSpiffeId: e.agentSpiffeId ?? undefined,
      resource: e.resource ?? undefined,
      decision: e.decision ?? undefined,
      timestamp: e.timestamp,
    }));
  }

  /**
   * Write a tenant-scoped audit event.
   *
   * Task 21.5: Tenant admins see only their data — all audit events are tenant-scoped.
   */
  async writeTenantAuditEvent(params: {
    tenantId: string;
    action: string;
    agentSpiffeId?: string;
    resource?: string;
    decision?: string;
    correlationId: string;
    riskScore?: number;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    await this.prisma.tenantAuditEvent.create({
      data: {
        tenantId: params.tenantId,
        action: params.action,
        agentSpiffeId: params.agentSpiffeId,
        resource: params.resource,
        decision: params.decision,
        correlationId: params.correlationId,
        riskScore: params.riskScore,
        metadata: (params.metadata ?? {}) as any,
      },
    });
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  private todayUtcMidnight(): Date {
    const now = new Date();
    return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  }

  private mapTenant(t: any): Tenant {
    return {
      id: t.id,
      slug: t.slug,
      displayName: t.displayName,
      adminEmail: t.adminEmail,
      status: t.status as TenantStatus,
      tier: t.tier as TenantTier,
      spiffeTrustDomain: t.spiffeTrustDomain,
      keycloakRealm: t.keycloakRealm,
      opaPolicyNamespace: t.opaPolicyNamespace,
      spireServerEndpoint: t.spireServerEndpoint,
      crossTenantFederationEnabled: t.crossTenantFederationEnabled,
      allowedFederationPartners: t.allowedFederationPartners,
      maxAgents: t.maxAgents,
      maxApiCallsPerDay: t.maxApiCallsPerDay,
      metadata: t.metadata,
      createdAt: t.createdAt,
      updatedAt: t.updatedAt,
      deletedAt: t.deletedAt,
    };
  }
}
