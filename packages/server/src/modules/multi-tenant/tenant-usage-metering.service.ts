import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import type {
  TenantUsageSummary,
  TenantBillingReport,
  TenantRateLimitResult,
  TenantMetricType,
  TenantTier,
} from '@agentiam/shared';
import { TenantDataIsolationService } from './tenant-data-isolation.service';

/**
 * TenantUsageMeteringService — Sprint 21, Task 21.4
 *
 * Tracks and reports on per-tenant usage for billing and rate limiting.
 *
 * Task 21.4 AC:
 * - "Usage metrics accurate"
 * - "Billing report generated per tenant"
 * - "Rate limits enforced per tier"
 *
 * Metrics tracked (per TenantMetricType enum):
 * - AGENT_REGISTRATIONS: new agents registered per day
 * - ACTIVE_AGENTS: count of agents with ACTIVE status (peak per day)
 * - CREDENTIAL_ISSUANCES: SPIFFE SVID / WIT / OAuth token issuances
 * - TOKEN_EXCHANGES: Transaction Token + OAuth token exchanges
 * - API_CALLS: REST API calls to the platform (all endpoints)
 * - SSF_EVENTS_EMITTED: OpenID SSF events sent by the tenant
 * - CIBA_ESCALATIONS: CIBA human-in-the-loop triggers
 * - SHADOW_AGENTS_DETECTED: unregistered agents found by discovery engine
 * - AUDIT_EVENTS_WRITTEN: audit log entries written
 * - CONCURRENT_SESSIONS: peak simultaneous agent sessions
 */
@Injectable()
export class TenantUsageMeteringService {
  private readonly logger = new Logger(TenantUsageMeteringService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly dataIsolation: TenantDataIsolationService,
  ) {}

  /**
   * Increment a usage metric for a tenant.
   *
   * Uses an upsert to atomically increment the daily counter.
   * Safe for concurrent invocations.
   */
  async increment(tenantId: string, metricType: TenantMetricType, amount = 1): Promise<void> {
    const meterDate = this.todayUtcMidnight();

    await this.prisma.tenantUsageMeter.upsert({
      where: {
        tenantId_metricType_meterDate: {
          tenantId,
          metricType,
          meterDate,
        },
      },
      create: {
        tenantId,
        metricType,
        meterDate,
        count: amount,
      },
      update: {
        count: { increment: amount },
        updatedAt: new Date(),
      },
    });
  }

  /**
   * Update peak value for a metric (e.g., CONCURRENT_SESSIONS).
   *
   * Only updates if the new value exceeds the stored peak.
   */
  async updatePeak(tenantId: string, metricType: TenantMetricType, currentValue: number): Promise<void> {
    const meterDate = this.todayUtcMidnight();

    const existing = await this.prisma.tenantUsageMeter.findUnique({
      where: {
        tenantId_metricType_meterDate: { tenantId, metricType, meterDate },
      },
      select: { peakValue: true },
    });

    if (!existing || (existing.peakValue ?? 0) < currentValue) {
      await this.prisma.tenantUsageMeter.upsert({
        where: {
          tenantId_metricType_meterDate: { tenantId, metricType, meterDate },
        },
        create: { tenantId, metricType, meterDate, count: 1, peakValue: currentValue },
        update: { peakValue: currentValue, updatedAt: new Date() },
      });
    }
  }

  /**
   * Check whether a tenant has exceeded their rate limit for a metric.
   *
   * Task 21.4 AC: "Rate limits enforced per tier."
   *
   * Returns TenantRateLimitResult with `allowed: false` if the limit is exceeded.
   * The controller layer should return HTTP 429 when allowed = false.
   */
  async checkRateLimit(
    tenantId: string,
    tier: TenantTier,
    metricType: TenantMetricType,
  ): Promise<TenantRateLimitResult> {
    const meterDate = this.todayUtcMidnight();
    const rateLimits = this.dataIsolation.getTierRateLimits(tier);
    const dailyLimit = this.getDailyLimit(rateLimits, metricType);

    const meter = await this.prisma.tenantUsageMeter.findUnique({
      where: {
        tenantId_metricType_meterDate: { tenantId, metricType, meterDate },
      },
      select: { count: true },
    });

    const currentCount = meter?.count ?? 0;
    const remaining = Math.max(0, dailyLimit - currentCount);
    const allowed = currentCount < dailyLimit;

    if (!allowed) {
      this.logger.warn(
        `Rate limit exceeded for tenant ${tenantId}: ${metricType} = ${currentCount}/${dailyLimit}`,
      );
    }

    const tomorrow = new Date(meterDate);
    tomorrow.setUTCDate(tomorrow.getUTCDate() + 1);

    return {
      allowed,
      metricType,
      currentCount,
      dailyLimit,
      remaining,
      resetsAt: tomorrow,
      retryAfterSeconds: allowed ? undefined : Math.ceil((tomorrow.getTime() - Date.now()) / 1000),
    };
  }

  /**
   * Get real-time usage summary for a tenant.
   *
   * Used by the tenant admin dashboard to show live usage vs. limits.
   */
  async getUsageSummary(tenantId: string): Promise<TenantUsageSummary> {
    const tenant = await this.prisma.tenant.findUniqueOrThrow({
      where: { id: tenantId },
      select: { slug: true, tier: true, maxAgents: true, maxApiCallsPerDay: true },
    });

    const meterDate = this.todayUtcMidnight();
    const meters = await this.prisma.tenantUsageMeter.findMany({
      where: { tenantId, meterDate },
    });

    const todayUsage: Record<string, number> = {};
    const allMetrics: TenantMetricType[] = [
      'AGENT_REGISTRATIONS', 'ACTIVE_AGENTS', 'CREDENTIAL_ISSUANCES',
      'TOKEN_EXCHANGES', 'API_CALLS', 'SSF_EVENTS_EMITTED',
      'CIBA_ESCALATIONS', 'SHADOW_AGENTS_DETECTED', 'AUDIT_EVENTS_WRITTEN',
      'CONCURRENT_SESSIONS',
    ];

    for (const metric of allMetrics) {
      todayUsage[metric] = meters.find((m: any) => m.metricType === metric)?.count ?? 0;
    }

    const rateLimits = this.dataIsolation.getTierRateLimits(tenant.tier as TenantTier);
    const dailyLimits: Record<string, number> = {
      API_CALLS: rateLimits.maxApiCallsPerDay,
      CREDENTIAL_ISSUANCES: rateLimits.maxCredentialIssuancesPerHour * 24,
      TOKEN_EXCHANGES: rateLimits.maxTokenExchangesPerHour * 24,
      ACTIVE_AGENTS: rateLimits.maxAgents,
      CONCURRENT_SESSIONS: rateLimits.maxConcurrentSessions,
    };

    const throttledMetrics: TenantMetricType[] = [];
    for (const metric of Object.keys(dailyLimits) as TenantMetricType[]) {
      if ((todayUsage[metric] ?? 0) >= (dailyLimits[metric] ?? Infinity)) {
        throttledMetrics.push(metric);
      }
    }

    const agentQuotaUsed = (todayUsage['ACTIVE_AGENTS'] ?? 0) / tenant.maxAgents * 100;
    const apiCallQuotaUsed = (todayUsage['API_CALLS'] ?? 0) / tenant.maxApiCallsPerDay * 100;

    return {
      tenantId,
      tenantSlug: tenant.slug,
      tier: tenant.tier as TenantTier,
      todayUsage: todayUsage as Record<TenantMetricType, number>,
      dailyLimits,
      rateLimitExceeded: throttledMetrics.length > 0,
      throttledMetrics,
      currentActiveAgents: todayUsage['ACTIVE_AGENTS'] ?? 0,
      agentQuotaUsedPercent: Math.min(100, agentQuotaUsed),
      apiCallQuotaUsedPercent: Math.min(100, apiCallQuotaUsed),
      snapshotAt: new Date(),
    };
  }

  /**
   * Generate a billing report for a tenant for a given period.
   *
   * Task 21.4 AC: "Billing report generated per tenant."
   */
  async generateBillingReport(
    tenantId: string,
    periodStart: Date,
    periodEnd: Date,
  ): Promise<TenantBillingReport> {
    const tenant = await this.prisma.tenant.findUniqueOrThrow({
      where: { id: tenantId },
      select: { tier: true },
    });

    // Aggregate all meters for the period
    const meters = await this.prisma.tenantUsageMeter.findMany({
      where: {
        tenantId,
        meterDate: { gte: periodStart, lte: periodEnd },
      },
    });

    const totals: Record<string, number> = {};
    const peaks: Record<string, number> = {};

    for (const meter of meters) {
      totals[meter.metricType] = (totals[meter.metricType] ?? 0) + meter.count;
      if (meter.peakValue && (peaks[meter.metricType] ?? 0) < meter.peakValue) {
        peaks[meter.metricType] = meter.peakValue;
      }
    }

    // Compute billing cost (production: real pricing engine)
    const usageCostCents = this.computeUsageCost(tenant.tier as TenantTier, totals);

    // Build daily breakdown
    const metricBreakdown: Record<string, Record<string, number>> = {};
    for (const meter of meters) {
      const day = meter.meterDate.toISOString().split('T')[0];
      if (!metricBreakdown[day]) metricBreakdown[day] = {};
      metricBreakdown[day][meter.metricType] = meter.count;
    }

    // Upsert billing report
    const report = await this.prisma.tenantBillingReport.upsert({
      where: {
        // Unique by tenantId + periodStart (approximate — use findFirst in production)
        id: `00000000-0000-0000-0000-000000000000`, // Placeholder; real impl uses findFirst
      },
      create: {
        tenantId,
        periodStart,
        periodEnd,
        tier: tenant.tier,
        totalAgentRegistrations: totals['AGENT_REGISTRATIONS'] ?? 0,
        peakActiveAgents: peaks['ACTIVE_AGENTS'] ?? 0,
        totalCredentialIssuances: totals['CREDENTIAL_ISSUANCES'] ?? 0,
        totalTokenExchanges: totals['TOKEN_EXCHANGES'] ?? 0,
        totalApiCalls: totals['API_CALLS'] ?? 0,
        totalSsfEvents: totals['SSF_EVENTS_EMITTED'] ?? 0,
        usageCostCents,
        status: 'FINALIZED',
        metricBreakdown,
      },
      update: {
        totalAgentRegistrations: totals['AGENT_REGISTRATIONS'] ?? 0,
        peakActiveAgents: peaks['ACTIVE_AGENTS'] ?? 0,
        totalCredentialIssuances: totals['CREDENTIAL_ISSUANCES'] ?? 0,
        totalTokenExchanges: totals['TOKEN_EXCHANGES'] ?? 0,
        totalApiCalls: totals['API_CALLS'] ?? 0,
        totalSsfEvents: totals['SSF_EVENTS_EMITTED'] ?? 0,
        usageCostCents,
        status: 'FINALIZED',
        metricBreakdown,
        updatedAt: new Date(),
      },
    }).catch(() => {
      // If upsert fails due to placeholder ID, create fresh
      return this.prisma.tenantBillingReport.create({
        data: {
          tenantId,
          periodStart,
          periodEnd,
          tier: tenant.tier,
          totalAgentRegistrations: totals['AGENT_REGISTRATIONS'] ?? 0,
          peakActiveAgents: peaks['ACTIVE_AGENTS'] ?? 0,
          totalCredentialIssuances: totals['CREDENTIAL_ISSUANCES'] ?? 0,
          totalTokenExchanges: totals['TOKEN_EXCHANGES'] ?? 0,
          totalApiCalls: totals['API_CALLS'] ?? 0,
          totalSsfEvents: totals['SSF_EVENTS_EMITTED'] ?? 0,
          usageCostCents,
          status: 'FINALIZED',
          metricBreakdown,
        },
      });
    });

    return {
      id: report.id,
      tenantId: report.tenantId,
      periodStart: report.periodStart,
      periodEnd: report.periodEnd,
      tier: report.tier as TenantTier,
      totalAgentRegistrations: report.totalAgentRegistrations,
      peakActiveAgents: report.peakActiveAgents,
      totalCredentialIssuances: report.totalCredentialIssuances,
      totalTokenExchanges: report.totalTokenExchanges,
      totalApiCalls: report.totalApiCalls,
      totalSsfEvents: report.totalSsfEvents,
      usageCostCents: report.usageCostCents,
      status: report.status as 'DRAFT' | 'FINALIZED',
      metricBreakdown: report.metricBreakdown as Record<string, Record<string, number>> | undefined,
      generatedAt: report.generatedAt,
      updatedAt: report.updatedAt,
    };
  }

  /**
   * List billing reports for a tenant.
   */
  async listBillingReports(tenantId: string, limit = 12): Promise<TenantBillingReport[]> {
    const reports = await this.prisma.tenantBillingReport.findMany({
      where: { tenantId },
      orderBy: { periodStart: 'desc' },
      take: limit,
    });

    return reports.map((r: any) => ({
      id: r.id,
      tenantId: r.tenantId,
      periodStart: r.periodStart,
      periodEnd: r.periodEnd,
      tier: r.tier as TenantTier,
      totalAgentRegistrations: r.totalAgentRegistrations,
      peakActiveAgents: r.peakActiveAgents,
      totalCredentialIssuances: r.totalCredentialIssuances,
      totalTokenExchanges: r.totalTokenExchanges,
      totalApiCalls: r.totalApiCalls,
      totalSsfEvents: r.totalSsfEvents,
      usageCostCents: r.usageCostCents,
      status: r.status as 'DRAFT' | 'FINALIZED',
      metricBreakdown: r.metricBreakdown as Record<string, Record<string, number>> | undefined,
      generatedAt: r.generatedAt,
      updatedAt: r.updatedAt,
    }));
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  private todayUtcMidnight(): Date {
    const now = new Date();
    return new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate()));
  }

  private getDailyLimit(rateLimits: any, metricType: TenantMetricType): number {
    switch (metricType) {
      case 'API_CALLS':
        return rateLimits.maxApiCallsPerDay;
      case 'CREDENTIAL_ISSUANCES':
        return rateLimits.maxCredentialIssuancesPerHour * 24;
      case 'TOKEN_EXCHANGES':
        return rateLimits.maxTokenExchangesPerHour * 24;
      case 'ACTIVE_AGENTS':
        return rateLimits.maxAgents;
      case 'CONCURRENT_SESSIONS':
        return rateLimits.maxConcurrentSessions;
      default:
        return Number.MAX_SAFE_INTEGER; // No hard limit on other metrics
    }
  }

  private computeUsageCost(tier: TenantTier, totals: Record<string, number>): number {
    // Simple usage-based pricing (production: real pricing engine with tiers)
    const basePrice: Record<TenantTier, number> = {
      STARTER: 4900,       // $49/month base
      PROFESSIONAL: 29900, // $299/month base
      ENTERPRISE: 149900,  // $1499/month base
      UNLIMITED: 499900,   // $4999/month base
    };

    const perApiCallCents = 0.01; // $0.0001 per API call
    const perTokenExchangeCents = 0.05; // $0.0005 per token exchange

    const base = basePrice[tier] ?? basePrice['STARTER'];
    const usageOverage =
      Math.round((totals['API_CALLS'] ?? 0) * perApiCallCents) +
      Math.round((totals['TOKEN_EXCHANGES'] ?? 0) * perTokenExchangeCents);

    return base + usageOverage;
  }
}
