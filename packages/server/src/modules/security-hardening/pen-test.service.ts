import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { createHash } from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import { AuditService } from '../audit/audit.service';
import type {
  PenTestFinding,
  PenTestEngagement,
  PenTestScope,
  PenTestSeverity,
  CreatePenTestFindingDto,
  UpdatePenTestFindingDto,
} from '@agentiam/shared';

/**
 * Penetration Testing Service — Sprint 22, Task 22.3
 *
 * Manages penetration test engagements, scopes, findings, and remediation
 * tracking. Provides auditor-ready evidence with tamper-evident report hashes.
 *
 * Per the sprint plan acceptance criteria (22.3):
 * - Pen test scope includes all AIMS layers, gateway, auth flows, multi-tenant isolation
 * - Critical/high findings tracked through remediation
 * - Report archived with tamper-evident hash
 */
@Injectable()
export class PenTestService {
  private readonly logger = new Logger(PenTestService.name);

  private readonly engagements = new Map<string, PenTestEngagement>();

  constructor(private readonly audit: AuditService) {
    // Seed the default scope definition
    void this.initDefaultEngagement();
  }

  /** List all pen test engagements */
  listEngagements(): PenTestEngagement[] {
    return Array.from(this.engagements.values());
  }

  /** Get a specific engagement by ID */
  getEngagement(engagementId: string): PenTestEngagement {
    const engagement = this.engagements.get(engagementId);
    if (!engagement) throw new NotFoundException(`Pen test engagement ${engagementId} not found`);
    return engagement;
  }

  /** Create a new pen test engagement */
  async createEngagement(
    engagementName: string,
    vendor: string,
    scope: PenTestScope[],
    startDate: Date,
  ): Promise<PenTestEngagement> {
    const id = uuidv4();
    const engagement: PenTestEngagement = {
      id,
      engagementName,
      vendor,
      scope,
      status: 'PLANNED',
      startDate,
      findings: [],
      summary: { critical: 0, high: 0, medium: 0, low: 0, informational: 0, total: 0, remediatedCount: 0, openCount: 0 },
    };

    this.engagements.set(id, engagement);

    await this.audit.emit({
      action: 'PENTEST_ENGAGEMENT_CREATED',
      agentId: 'system:pen-test',
      resource: `pentest:engagements:${id}`,
      authorizationDecision: 'ALLOW',
      metadata: { engagementName, vendor, scope },
    });

    this.logger.log(`Pen test engagement created: ${id} (${engagementName}) — scope: ${scope.join(', ')}`);
    return engagement;
  }

  /** Add a finding to an engagement */
  async addFinding(dto: CreatePenTestFindingDto): Promise<PenTestFinding> {
    const engagement = this.getEngagement(dto.engagementId);

    const finding: PenTestFinding = {
      id: uuidv4(),
      engagementId: dto.engagementId,
      title: dto.title,
      description: dto.description,
      severity: dto.severity,
      status: 'OPEN',
      scope: dto.scope,
      affectedComponent: dto.affectedComponent,
      cvssScore: dto.cvssScore,
      cweId: dto.cweId,
      reproductionSteps: dto.reproductionSteps,
      evidence: dto.evidence,
      remediation: dto.remediation,
      discoveredAt: new Date(),
      retestRequired: dto.severity === 'CRITICAL' || dto.severity === 'HIGH',
    };

    engagement.findings.push(finding);
    this.updateEngagementSummary(engagement);

    await this.audit.emit({
      action: 'PENTEST_FINDING_ADDED',
      agentId: 'system:pen-test',
      resource: `pentest:findings:${finding.id}`,
      authorizationDecision: 'ALLOW',
      metadata: {
        engagementId: dto.engagementId,
        severity: dto.severity,
        title: dto.title,
        cvssScore: dto.cvssScore,
      },
    });

    this.logger.log(
      `Pen test finding added: ${finding.id} (${dto.severity}) — ${dto.title}`,
    );
    return finding;
  }

  /** Update the status of a finding (remediation tracking) */
  async updateFinding(
    engagementId: string,
    findingId: string,
    dto: UpdatePenTestFindingDto,
  ): Promise<PenTestFinding> {
    const engagement = this.getEngagement(engagementId);
    const finding = engagement.findings.find((f) => f.id === findingId);
    if (!finding) throw new NotFoundException(`Finding ${findingId} not found`);

    finding.status = dto.status;
    if (dto.remediationNotes) finding.remediationNotes = dto.remediationNotes;
    if (dto.retestRequired !== undefined) finding.retestRequired = dto.retestRequired;
    if (dto.status === 'REMEDIATED') finding.remediatedAt = new Date();

    this.updateEngagementSummary(engagement);

    await this.audit.emit({
      action: 'PENTEST_FINDING_UPDATED',
      agentId: 'system:pen-test',
      resource: `pentest:findings:${findingId}`,
      authorizationDecision: 'ALLOW',
      metadata: { status: dto.status, findingId },
    });

    return finding;
  }

  /** Archive the engagement report with tamper-evident hash */
  async archiveReport(engagementId: string): Promise<{ engagementId: string; reportHash: string; archivedAt: Date }> {
    const engagement = this.getEngagement(engagementId);
    engagement.status = 'COMPLETED';
    engagement.endDate = new Date();
    engagement.reportArchivedAt = new Date();

    const reportContent = JSON.stringify({
      engagement: { ...engagement, reportHash: '' },
      archivedAt: engagement.reportArchivedAt,
    });

    engagement.reportHash = createHash('sha256').update(reportContent).digest('hex');

    await this.audit.emit({
      action: 'PENTEST_REPORT_ARCHIVED',
      agentId: 'system:pen-test',
      resource: `pentest:reports:${engagementId}`,
      authorizationDecision: 'ALLOW',
      metadata: {
        reportHash: engagement.reportHash,
        criticalCount: engagement.summary.critical,
        highCount: engagement.summary.high,
        openCount: engagement.summary.openCount,
      },
    });

    this.logger.log(
      `Pen test report archived: ${engagementId} — hash: ${engagement.reportHash.substring(0, 16)}...`,
    );

    return { engagementId, reportHash: engagement.reportHash, archivedAt: engagement.reportArchivedAt };
  }

  /** Return aggregated findings summary across all engagements */
  getRemediationStatus(): {
    totalFindings: number;
    openCritical: number;
    openHigh: number;
    inRemediation: number;
    remediated: number;
    acceptedRisk: number;
    remediationRate: number;
  } {
    const allFindings = Array.from(this.engagements.values()).flatMap((e) => e.findings);

    const openCritical = allFindings.filter(
      (f) => f.severity === 'CRITICAL' && f.status === 'OPEN',
    ).length;
    const openHigh = allFindings.filter(
      (f) => f.severity === 'HIGH' && f.status === 'OPEN',
    ).length;
    const inRemediation = allFindings.filter((f) => f.status === 'IN_REMEDIATION').length;
    const remediated = allFindings.filter((f) => f.status === 'REMEDIATED').length;
    const acceptedRisk = allFindings.filter((f) => f.status === 'ACCEPTED_RISK').length;

    return {
      totalFindings: allFindings.length,
      openCritical,
      openHigh,
      inRemediation,
      remediated,
      acceptedRisk,
      remediationRate: allFindings.length > 0
        ? Math.round((remediated / allFindings.length) * 100)
        : 100,
    };
  }

  /** Return the full scope definition for a new pen test */
  getDefaultScope(): { scope: PenTestScope[]; description: string }[] {
    return [
      {
        scope: ['AGENT_GATEWAY'],
        description: 'Agent Identity Gateway — token validation, translation, CIBA flows, rate limiting',
      },
      {
        scope: ['AUTH_FLOWS'],
        description: 'Authentication flows — mTLS, WPT, OAuth 2.0, CIBA, cross-domain chaining',
      },
      {
        scope: ['MULTI_TENANT_ISOLATION'],
        description: 'Multi-tenant data isolation — tenant boundary bypass, cross-tenant data access',
      },
      {
        scope: ['AIMS_LAYERS'],
        description: 'Full AIMS stack — Layers 1–9 including SPIRE attestation, SSF signals, forensic reconstruction',
      },
      {
        scope: ['API_ENDPOINTS'],
        description: 'REST API endpoints — injection, broken auth, excessive data exposure, BOLA/BFLA',
      },
      {
        scope: ['CREDENTIAL_MANAGEMENT'],
        description: 'Credential lifecycle — SVID issuance, rotation, revocation, hardware key operations',
      },
      {
        scope: ['SPIRE_INTEGRATION'],
        description: 'SPIRE server/agent — workload attestation bypass, trust domain compromise',
      },
      {
        scope: ['SSF_SIGNALS'],
        description: 'SSF/CAEP/RISC signal handling — signal injection, replay, remediation bypass',
      },
    ];
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private updateEngagementSummary(engagement: PenTestEngagement): void {
    const findings = engagement.findings;
    engagement.summary = {
      critical: findings.filter((f) => f.severity === 'CRITICAL').length,
      high: findings.filter((f) => f.severity === 'HIGH').length,
      medium: findings.filter((f) => f.severity === 'MEDIUM').length,
      low: findings.filter((f) => f.severity === 'LOW').length,
      informational: findings.filter((f) => f.severity === 'INFORMATIONAL').length,
      total: findings.length,
      remediatedCount: findings.filter((f) => f.status === 'REMEDIATED').length,
      openCount: findings.filter((f) => f.status === 'OPEN').length,
    };
  }

  private async initDefaultEngagement(): Promise<void> {
    await this.createEngagement(
      'AgentIAM Platform Pen Test — Phase 4',
      'Third-Party Security Firm (TBD)',
      [
        'AGENT_GATEWAY',
        'AUTH_FLOWS',
        'MULTI_TENANT_ISOLATION',
        'AIMS_LAYERS',
        'API_ENDPOINTS',
        'CREDENTIAL_MANAGEMENT',
        'SPIRE_INTEGRATION',
        'SSF_SIGNALS',
      ] as PenTestScope[],
      new Date('2026-10-01'),
    );
  }
}
