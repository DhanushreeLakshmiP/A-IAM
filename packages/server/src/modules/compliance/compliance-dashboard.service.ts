import { Injectable, Logger, Inject } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  COMPLIANCE_DASHBOARD_CACHE_KEY,
  COMPLIANCE_DASHBOARD_CACHE_TTL_SECONDS,
  NIST_AI_RMF_CATEGORIES,
} from '@agentiam/shared';
import type {
  ComplianceDashboard,
  FrameworkComplianceSummary,
  NonCompliantAgentSummary,
  ComplianceFinding,
  NistAiRmfMapping,
  ExportComplianceDto,
  ComplianceFramework,
} from '@agentiam/shared';
import { SoxComplianceService } from './sox-compliance.service';
import { HipaaComplianceService } from './hipaa-compliance.service';
import { GdprComplianceService } from './gdpr-compliance.service';
import { EuAiActService } from './eu-ai-act.service';
import { PrivacyControlsService } from './privacy-controls.service';

/**
 * Compliance Dashboard Service — Sprint 17, Task 17.6
 *
 * Real-time compliance posture across all regulations; drill-down to
 * non-compliant agents/actions; evidence export (PDF/CSV/JSON).
 *
 * Per FR-16 (AIMS Layer 9): "Compliance dashboard: real-time compliance
 * posture across all regulations; drill-down to non-compliant agents/actions;
 * evidence export."
 *
 * Acceptance criteria (17.6):
 * - Dashboard shows compliance status per regulation
 * - Non-compliant items highlighted
 * - PDF/CSV export
 */
@Injectable()
export class ComplianceDashboardService {
  private readonly logger = new Logger(ComplianceDashboardService.name);

  /** NIST AI RMF control mappings */
  private readonly nistAiRmfMappings: NistAiRmfMapping[] = [
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 1.1 — Policies and procedures',
      platformControl: 'Policy-as-Code (OPA/Rego, Cedar)',
      coverageStatus: 'FULL',
      implementedBy: ['PolicyEngineModule', 'CedarPolicyModule', 'PolicyVersioningModule'],
    },
    {
      nistCategory: 'GOVERN',
      nistSubCategory: 'GOVERN 1.2 — AI roles and responsibilities',
      platformControl: 'Human sponsor linkage; agent registry; accountability chain',
      coverageStatus: 'FULL',
      implementedBy: ['AgentRegistryModule', 'AuditModule'],
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 1.1 — Context and scope',
      platformControl: 'WIMSE/SPIFFE identity; capability manifest; deployment environment',
      coverageStatus: 'FULL',
      implementedBy: ['AgentRegistryModule', 'SpireModule'],
    },
    {
      nistCategory: 'MAP',
      nistSubCategory: 'MAP 2.3 — Risk categorization',
      platformControl: 'EU AI Act risk classification; behavioral anomaly scoring',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule (EU AI Act)', 'BehavioralAnomalyModule'],
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 1.1 — Metrics and KPIs',
      platformControl: 'AIMS Layer 7 telemetry; anomaly scores; compliance scores',
      coverageStatus: 'FULL',
      implementedBy: ['SsfModule', 'BehavioralAnomalyModule', 'ComplianceModule'],
    },
    {
      nistCategory: 'MEASURE',
      nistSubCategory: 'MEASURE 2.5 — Privacy risks',
      platformControl: 'Claim minimization; opaque tokens; PII stripping (FR-17)',
      coverageStatus: 'FULL',
      implementedBy: ['ComplianceModule (Privacy Controls)'],
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 1.1 — Incident response',
      platformControl: 'Emergency revocation; SSF/CAEP signals; HIPAA breach notifications',
      coverageStatus: 'FULL',
      implementedBy: ['GuardianModule', 'SsfModule', 'ComplianceModule'],
    },
    {
      nistCategory: 'MANAGE',
      nistSubCategory: 'MANAGE 2.2 — Continuous monitoring',
      platformControl: 'OpenID SSF; behavioral anomaly ML; shadow agent discovery',
      coverageStatus: 'FULL',
      implementedBy: ['SsfModule', 'BehavioralAnomalyModule', 'ShadowAgentDiscoveryModule'],
    },
  ];

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly sox: SoxComplianceService,
    private readonly hipaa: HipaaComplianceService,
    private readonly gdpr: GdprComplianceService,
    private readonly euAiAct: EuAiActService,
    private readonly privacy: PrivacyControlsService,
  ) {
    this.logger.log('Compliance Dashboard Service initialized (Task 17.6: Dashboard)');
  }

  /**
   * Get the full compliance dashboard.
   * Cached in Redis for COMPLIANCE_DASHBOARD_CACHE_TTL_SECONDS seconds.
   */
  async getDashboard(): Promise<ComplianceDashboard> {
    const cached = await this.redis.get(COMPLIANCE_DASHBOARD_CACHE_KEY);
    if (cached) {
      return JSON.parse(cached) as ComplianceDashboard;
    }

    const dashboard = await this.buildDashboard();

    await this.redis.setex(
      COMPLIANCE_DASHBOARD_CACHE_KEY,
      COMPLIANCE_DASHBOARD_CACHE_TTL_SECONDS,
      JSON.stringify(dashboard),
    );

    return dashboard;
  }

  /**
   * Invalidate the cached dashboard (called after compliance state changes).
   */
  async invalidateDashboardCache(): Promise<void> {
    await this.redis.del(COMPLIANCE_DASHBOARD_CACHE_KEY);
  }

  /**
   * Get compliance findings for a specific framework with drill-down.
   */
  async getFrameworkFindings(
    framework: ComplianceFramework,
    params: { agentSpiffeId?: string; page?: number; limit?: number },
  ): Promise<{ data: ComplianceFinding[]; meta: { total: number; page: number; limit: number } }> {
    const { page = 1, limit = 20 } = params;
    const findings: ComplianceFinding[] = [];

    if (framework === 'SOX') {
      const violations = await this.sox.listViolations({
        agentSpiffeId: params.agentSpiffeId,
        page,
        limit,
      });
      for (const v of violations.data) {
        const agent = await this.prisma.agent.findFirst({
          where: { spiffeId: v.agentSpiffeId },
          select: { name: true },
        });
        findings.push({
          id: v.id,
          framework: 'SOX',
          controlId: v.ruleId,
          controlName: v.ruleName,
          severity: 'HIGH',
          agentSpiffeId: v.agentSpiffeId,
          agentName: agent?.name || 'Unknown',
          description: `SoD violation: ${v.action} on ${v.resource}`,
          remediation: 'Review agent role assignments; separate conflicting duties to different agents',
          status: 'NON_COMPLIANT',
          detectedAt: v.detectedAt,
          correlationId: v.correlationId,
        });
      }
      return {
        data: findings,
        meta: { total: violations.meta.total, page, limit },
      };
    }

    if (framework === 'HIPAA') {
      const breaches = await this.prisma.hipaaBreachNotification.findMany({
        where: {
          ...(params.agentSpiffeId && { agentSpiffeId: params.agentSpiffeId }),
          status: { notIn: ['NOT_A_BREACH', 'CLOSED'] },
        },
        skip: (page - 1) * limit,
        take: limit,
        orderBy: { detectedAt: 'desc' },
      });
      const total = await this.prisma.hipaaBreachNotification.count({
        where: {
          ...(params.agentSpiffeId && { agentSpiffeId: params.agentSpiffeId }),
          status: { notIn: ['NOT_A_BREACH', 'CLOSED'] },
        },
      });

      for (const b of breaches) {
        const agent = await this.prisma.agent.findFirst({
          where: { spiffeId: b.agentSpiffeId },
          select: { name: true },
        });
        findings.push({
          id: b.id,
          framework: 'HIPAA',
          controlId: 'HIPAA-BREACH-001',
          controlName: 'PHI Breach Notification',
          severity: b.severity as 'HIGH' | 'MEDIUM' | 'LOW',
          agentSpiffeId: b.agentSpiffeId,
          agentName: agent?.name || 'Unknown',
          description: `Potential PHI breach: trigger=${b.trigger}`,
          remediation: 'Review PHI access patterns; notify affected subjects if confirmed; file HHS report',
          status: 'NON_COMPLIANT',
          detectedAt: b.detectedAt,
        });
      }
      return { data: findings, meta: { total, page, limit } };
    }

    if (framework === 'GDPR' || framework === 'DPDPA') {
      // Find agents with processing without valid consent
      const agentsWithData = await this.prisma.phiAccessRecord.groupBy({
        by: ['agentSpiffeId'],
        _count: { id: true },
      });

      for (const entry of agentsWithData.slice((page - 1) * limit, page * limit)) {
        const consent = await this.prisma.dataSubjectConsent.count({
          where: { agentSpiffeId: entry.agentSpiffeId, active: true },
        });
        if (consent === 0) {
          const agent = await this.prisma.agent.findFirst({
            where: { spiffeId: entry.agentSpiffeId },
            select: { name: true },
          });
          findings.push({
            id: uuidv4(),
            framework,
            controlId: `${framework}-CONSENT-001`,
            controlName: 'Valid Legal Basis Required',
            severity: 'HIGH',
            agentSpiffeId: entry.agentSpiffeId,
            agentName: agent?.name || 'Unknown',
            description: `Agent processing data without valid consent record`,
            remediation: 'Record consent with appropriate legal basis before processing personal data',
            status: 'NON_COMPLIANT',
            detectedAt: new Date(),
          });
        }
      }
      return { data: findings, meta: { total: findings.length, page, limit } };
    }

    if (framework === 'EU_AI_ACT') {
      const highRisk = await this.prisma.euAiActClassification.findMany({
        where: {
          active: true,
          riskTier: { in: ['HIGH', 'UNACCEPTABLE'] },
          requiresCibaEscalation: true,
          ...(params.agentSpiffeId && { agentSpiffeId: params.agentSpiffeId }),
        },
        skip: (page - 1) * limit,
        take: limit,
        include: { agent: { select: { name: true } } },
      });
      const total = await this.prisma.euAiActClassification.count({
        where: { active: true, riskTier: { in: ['HIGH', 'UNACCEPTABLE'] } },
      });

      for (const c of highRisk) {
        // Check if CIBA escalation is actually in place
        const cibaCount = await this.prisma.cibaRequest.count({
          where: { agentId: c.agentId, status: 'APPROVED' },
        });

        if (cibaCount === 0) {
          findings.push({
            id: c.id,
            framework: 'EU_AI_ACT',
            controlId: 'EU-AI-ACT-ART14',
            controlName: 'Human Oversight Required (Article 14)',
            severity: c.riskTier === 'UNACCEPTABLE' ? 'CRITICAL' : 'HIGH',
            agentSpiffeId: c.agentSpiffeId,
            agentName: c.agent.name,
            description: `${c.riskTier} risk agent without verified CIBA escalation`,
            remediation: 'Configure CIBA flow for this agent; verify human oversight mechanisms are operational',
            status: 'NON_COMPLIANT',
            detectedAt: c.classifiedAt,
          });
        }
      }
      return { data: findings, meta: { total, page, limit } };
    }

    return { data: [], meta: { total: 0, page, limit } };
  }

  /**
   * Export compliance data in JSON, CSV, or PDF format.
   * Returns the serialized export content.
   */
  async exportCompliance(dto: ExportComplianceDto): Promise<{
    content: string;
    contentType: string;
    filename: string;
  }> {
    const correlationId = uuidv4();

    const startDate = dto.startDate ? new Date(dto.startDate as unknown as string) : undefined;
    const endDate = dto.endDate ? new Date(dto.endDate as unknown as string) : undefined;

    const findings = await this.getFrameworkFindings(dto.framework, {
      agentSpiffeId: dto.agentSpiffeId,
      limit: 1000,
    });

    const exportData = {
      framework: dto.framework,
      exportedAt: new Date().toISOString(),
      correlationId,
      period: { start: startDate, end: endDate },
      totalFindings: findings.meta.total,
      findings: findings.data,
    };

    if (dto.format === 'JSON') {
      return {
        content: JSON.stringify(exportData, null, 2),
        contentType: 'application/json',
        filename: `compliance-${dto.framework.toLowerCase()}-${Date.now()}.json`,
      };
    }

    if (dto.format === 'CSV') {
      const headers = ['id', 'framework', 'controlId', 'severity', 'agentSpiffeId', 'agentName', 'description', 'status', 'detectedAt'];
      const rows = findings.data.map(f => [
        f.id, f.framework, f.controlId, f.severity, f.agentSpiffeId, f.agentName,
        `"${f.description.replace(/"/g, '""')}"`, f.status, f.detectedAt.toISOString?.() ?? f.detectedAt,
      ].join(','));
      const csv = [headers.join(','), ...rows].join('\n');
      return {
        content: csv,
        contentType: 'text/csv',
        filename: `compliance-${dto.framework.toLowerCase()}-${Date.now()}.csv`,
      };
    }

    // PDF: return JSON with a note (actual PDF rendering requires a PDF library)
    const pdfContent = JSON.stringify({
      ...exportData,
      _note: 'PDF rendering requires a PDF library. This is the raw data payload.',
    }, null, 2);

    return {
      content: pdfContent,
      contentType: 'application/json',
      filename: `compliance-${dto.framework.toLowerCase()}-${Date.now()}.pdf.json`,
    };
  }

  /**
   * Get NIST AI RMF control mappings.
   */
  getNistAiRmfMappings(category?: string): NistAiRmfMapping[] {
    if (category) {
      return this.nistAiRmfMappings.filter(m => m.nistCategory === category);
    }
    return this.nistAiRmfMappings;
  }

  /**
   * Get NIST AI RMF coverage statistics.
   */
  getNistCoverageStats(): { category: string; total: number; full: number; partial: number; gap: number }[] {
    return NIST_AI_RMF_CATEGORIES.map(category => {
      const controls = this.nistAiRmfMappings.filter(m => m.nistCategory === category);
      return {
        category,
        total: controls.length,
        full: controls.filter(c => c.coverageStatus === 'FULL').length,
        partial: controls.filter(c => c.coverageStatus === 'PARTIAL').length,
        gap: controls.filter(c => c.coverageStatus === 'GAP').length,
      };
    });
  }

  // ─── Private Methods ──────────────────────────────────────────────────────

  private async buildDashboard(): Promise<ComplianceDashboard> {
    const totalAgents = await this.prisma.agent.count({ where: { deletedAt: null } });
    const currentQuarter = this.getCurrentQuarter();

    const [
      sodViolationsThisQuarter,
      hipaaBreachesOpen,
      dsarsPending,
      euAiActStats,
    ] = await Promise.all([
      this.prisma.sodViolation.count({ where: { quarter: currentQuarter } }),
      this.prisma.hipaaBreachNotification.count({
        where: { status: { notIn: ['NOT_A_BREACH', 'CLOSED'] } },
      }),
      this.prisma.dataSubjectAccessRequest.count({
        where: { status: { in: ['RECEIVED', 'IN_PROGRESS'] } },
      }),
      this.euAiAct.getClassificationStats(),
    ]);

    // Build per-framework summaries
    const frameworks = await this.buildFrameworkSummaries(
      totalAgents,
      sodViolationsThisQuarter,
      hipaaBreachesOpen,
      dsarsPending,
      euAiActStats,
    );

    // Calculate overall score
    const scores = frameworks.map(f => f.score);
    const overallScore = scores.length > 0
      ? Math.round(scores.reduce((s, v) => s + v, 0) / scores.length)
      : 100;

    // Get non-compliant agents
    const nonCompliantAgents = await this.buildNonCompliantAgentList();

    // Recent findings across all frameworks
    const recentFindings = await this.getRecentFindings();

    const agentsWithFindings = new Set(recentFindings.map(f => f.agentSpiffeId)).size;

    return {
      overallScore,
      overallStatus: overallScore >= 90 ? 'COMPLIANT' : overallScore >= 70 ? 'PARTIAL' : 'NON_COMPLIANT',
      frameworks,
      nonCompliantAgents,
      recentFindings: recentFindings.slice(0, 10),
      stats: {
        totalAgents,
        compliantAgents: totalAgents - agentsWithFindings,
        agentsWithFindings,
        openFindings: recentFindings.length,
        resolvedFindingsLast30Days: 0,
        sodViolationsThisQuarter,
        hipaaBreachesOpen,
        dsarsPending,
        highRiskAiAgents: euAiActStats.byTier.HIGH + euAiActStats.byTier.UNACCEPTABLE,
      },
      generatedAt: new Date(),
    };
  }

  private async buildFrameworkSummaries(
    totalAgents: number,
    sodViolationsThisQuarter: number,
    hipaaBreachesOpen: number,
    dsarsPending: number,
    euAiActStats: Awaited<ReturnType<EuAiActService['getClassificationStats']>>,
  ): Promise<FrameworkComplianceSummary[]> {
    const now = new Date();

    const frameworks: FrameworkComplianceSummary[] = [];

    // SOX
    const sodAgentsWithViolations = await this.prisma.sodViolation.groupBy({
      by: ['agentSpiffeId'],
      where: { detectedAt: { gte: new Date(now.getFullYear(), Math.floor(now.getMonth() / 3) * 3, 1) } },
    });
    const sodNonCompliant = sodAgentsWithViolations.length;
    frameworks.push({
      framework: 'SOX',
      status: sodViolationsThisQuarter === 0 ? 'COMPLIANT' : 'NON_COMPLIANT',
      score: Math.round(Math.max(0, 100 - (sodViolationsThisQuarter * 5))),
      compliantAgents: totalAgents - sodNonCompliant,
      nonCompliantAgents: sodNonCompliant,
      totalAgents,
      criticalFindings: 0,
      highFindings: sodViolationsThisQuarter,
      mediumFindings: 0,
      lowFindings: 0,
      lastAssessedAt: now,
      trend: sodViolationsThisQuarter === 0 ? 'STABLE' : 'DEGRADING',
    });

    // HIPAA
    const hipaaAgentsWithBreaches = await this.prisma.hipaaBreachNotification.groupBy({
      by: ['agentSpiffeId'],
      where: { status: { notIn: ['NOT_A_BREACH', 'CLOSED'] } },
    });
    const hipaaNonCompliant = hipaaAgentsWithBreaches.length;
    frameworks.push({
      framework: 'HIPAA',
      status: hipaaBreachesOpen === 0 ? 'COMPLIANT' : 'NON_COMPLIANT',
      score: Math.round(Math.max(0, 100 - (hipaaBreachesOpen * 10))),
      compliantAgents: totalAgents - hipaaNonCompliant,
      nonCompliantAgents: hipaaNonCompliant,
      totalAgents,
      criticalFindings: 0,
      highFindings: hipaaBreachesOpen,
      mediumFindings: 0,
      lowFindings: 0,
      lastAssessedAt: now,
      trend: hipaaBreachesOpen === 0 ? 'STABLE' : 'DEGRADING',
    });

    // GDPR
    const pendingDsarCount = dsarsPending;
    frameworks.push({
      framework: 'GDPR',
      status: pendingDsarCount === 0 ? 'COMPLIANT' : 'PARTIAL',
      score: Math.round(Math.max(0, 100 - (pendingDsarCount * 3))),
      compliantAgents: totalAgents,
      nonCompliantAgents: 0,
      totalAgents,
      criticalFindings: 0,
      highFindings: 0,
      mediumFindings: pendingDsarCount,
      lowFindings: 0,
      lastAssessedAt: now,
      trend: 'STABLE',
    });

    // EU AI Act
    const highRiskWithoutCiba = euAiActStats.requiresCibaEscalation;
    frameworks.push({
      framework: 'EU_AI_ACT',
      status: euAiActStats.byTier.UNACCEPTABLE > 0 ? 'NON_COMPLIANT'
        : highRiskWithoutCiba === 0 ? 'COMPLIANT' : 'PARTIAL',
      score: Math.round(Math.max(0, 100 - (euAiActStats.byTier.UNACCEPTABLE * 20) - (highRiskWithoutCiba * 5))),
      compliantAgents: totalAgents - euAiActStats.byTier.HIGH - euAiActStats.byTier.UNACCEPTABLE,
      nonCompliantAgents: euAiActStats.byTier.HIGH + euAiActStats.byTier.UNACCEPTABLE,
      totalAgents,
      criticalFindings: euAiActStats.byTier.UNACCEPTABLE,
      highFindings: euAiActStats.byTier.HIGH,
      mediumFindings: 0,
      lowFindings: 0,
      lastAssessedAt: now,
      trend: euAiActStats.byTier.UNACCEPTABLE > 0 ? 'DEGRADING' : 'STABLE',
    });

    // NIST AI RMF
    const nistCoverage = this.getNistCoverageStats();
    const totalControls = nistCoverage.reduce((s, c) => s + c.total, 0);
    const fullControls = nistCoverage.reduce((s, c) => s + c.full, 0);
    const nistScore = totalControls > 0 ? Math.round((fullControls / totalControls) * 100) : 100;

    frameworks.push({
      framework: 'NIST_AI_RMF',
      status: nistScore === 100 ? 'COMPLIANT' : nistScore >= 80 ? 'PARTIAL' : 'NON_COMPLIANT',
      score: nistScore,
      compliantAgents: totalAgents,
      nonCompliantAgents: 0,
      totalAgents,
      criticalFindings: 0,
      highFindings: 0,
      mediumFindings: nistCoverage.reduce((s, c) => s + c.partial, 0),
      lowFindings: nistCoverage.reduce((s, c) => s + c.gap, 0),
      lastAssessedAt: now,
      trend: 'STABLE',
    });

    return frameworks;
  }

  private async buildNonCompliantAgentList(): Promise<NonCompliantAgentSummary[]> {
    const summaries = new Map<string, NonCompliantAgentSummary>();

    // SOX violations
    const sodViolators = await this.prisma.sodViolation.groupBy({
      by: ['agentSpiffeId'],
      _count: { id: true },
      orderBy: { _count: { id: 'desc' } },
      take: 20,
    });

    for (const v of sodViolators) {
      const existing = summaries.get(v.agentSpiffeId);
      if (existing) {
        existing.frameworks.push('SOX');
        existing.findingCount += v._count.id;
        existing.criticalFindings += 0;
      } else {
        const agent = await this.prisma.agent.findFirst({
          where: { spiffeId: v.agentSpiffeId },
          select: { name: true },
        });
        const lastViolation = await this.prisma.sodViolation.findFirst({
          where: { agentSpiffeId: v.agentSpiffeId },
          orderBy: { detectedAt: 'desc' },
          select: { detectedAt: true },
        });
        summaries.set(v.agentSpiffeId, {
          agentSpiffeId: v.agentSpiffeId,
          agentName: agent?.name || 'Unknown',
          frameworks: ['SOX'],
          findingCount: v._count.id,
          criticalFindings: 0,
          riskScore: Math.min(1.0, v._count.id * 0.1),
          lastViolationAt: lastViolation?.detectedAt || new Date(),
        });
      }
    }

    return Array.from(summaries.values())
      .sort((a, b) => b.riskScore - a.riskScore)
      .slice(0, 10);
  }

  private async getRecentFindings(): Promise<ComplianceFinding[]> {
    const findings: ComplianceFinding[] = [];
    const since = new Date();
    since.setDate(since.getDate() - 7);

    // Recent SOX violations
    const sodViolations = await this.prisma.sodViolation.findMany({
      where: { detectedAt: { gte: since } },
      orderBy: { detectedAt: 'desc' },
      take: 5,
      include: { agent: { select: { name: true } } },
    });

    for (const v of sodViolations) {
      findings.push({
        id: v.id,
        framework: 'SOX',
        controlId: v.ruleId,
        controlName: v.ruleName,
        severity: 'HIGH',
        agentSpiffeId: v.agentSpiffeId,
        agentName: v.agent?.name || 'Unknown',
        description: `SoD violation: ${v.action} on ${v.resource}`,
        remediation: 'Separate conflicting duties to different agents',
        status: 'NON_COMPLIANT',
        detectedAt: v.detectedAt,
        correlationId: v.correlationId,
      });
    }

    // Recent HIPAA breaches
    const breaches = await this.prisma.hipaaBreachNotification.findMany({
      where: { detectedAt: { gte: since }, status: { notIn: ['NOT_A_BREACH', 'CLOSED'] } },
      orderBy: { detectedAt: 'desc' },
      take: 5,
      include: { agent: { select: { name: true } } },
    });

    for (const b of breaches) {
      findings.push({
        id: b.id,
        framework: 'HIPAA',
        controlId: 'HIPAA-BREACH-001',
        controlName: 'PHI Breach Notification',
        severity: (b.severity as 'HIGH' | 'MEDIUM' | 'LOW') || 'MEDIUM',
        agentSpiffeId: b.agentSpiffeId,
        agentName: b.agent?.name || 'Unknown',
        description: `Potential PHI breach detected: ${b.trigger}`,
        remediation: 'Investigate and notify affected parties per HIPAA §164.400',
        status: 'NON_COMPLIANT',
        detectedAt: b.detectedAt,
      });
    }

    return findings.sort((a, b) => b.detectedAt.getTime() - a.detectedAt.getTime());
  }

  private getCurrentQuarter(): string {
    const now = new Date();
    const year = now.getFullYear();
    const quarter = Math.ceil((now.getMonth() + 1) / 3);
    return `${year}-Q${quarter}`;
  }
}
