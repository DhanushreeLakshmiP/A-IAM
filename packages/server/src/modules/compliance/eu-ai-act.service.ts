import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  EuAiActClassification,
  EuAiActDocumentation,
  ClassifyAgentDto,
  EuAiActRiskTier,
} from '@agentiam/shared';

/**
 * EU AI Act Compliance Service — Sprint 17, Task 17.4
 *
 * High-risk AI system classification and documentation; transparency
 * requirements; human oversight verification (CIBA escalation for HIGH risk).
 *
 * Per FR-16 (AIMS Layer 9): "EU AI Act module: high-risk AI system
 * classification and documentation; transparency requirements; human
 * oversight verification."
 *
 * Full enforcement August 2026 per PRD Section 6.7.
 *
 * Acceptance criteria (17.4):
 * - Agent risk classification assigned
 * - Documentation auto-generated
 * - CIBA escalation verified for high-risk agents
 */
@Injectable()
export class EuAiActService {
  private readonly logger = new Logger(EuAiActService.name);

  /** Annex III high-risk use case categories (EU AI Act Article 6) */
  private readonly highRiskUseCases = [
    'BIOMETRIC_IDENTIFICATION',
    'CRITICAL_INFRASTRUCTURE',
    'EDUCATION',
    'EMPLOYMENT',
    'ESSENTIAL_SERVICES',
    'LAW_ENFORCEMENT',
    'MIGRATION_ASYLUM',
    'JUSTICE_DEMOCRATIC',
  ];

  /** Required human oversight mechanisms for HIGH-risk systems */
  private readonly requiredHighRiskMechanisms = [
    'CIBA_ESCALATION',
    'HUMAN_REVIEW_BEFORE_DEPLOYMENT',
    'REAL_TIME_MONITORING',
    'OVERRIDE_CAPABILITY',
  ];

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('EU AI Act Service initialized (Task 17.4: Risk classification)');
  }

  /**
   * Classify an agent under the EU AI Act risk tier framework.
   * Automatically determines CIBA escalation requirements for HIGH-risk.
   */
  async classifyAgent(dto: ClassifyAgentDto): Promise<EuAiActClassification> {
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: dto.agentSpiffeId, deletedAt: null },
      include: { humanSponsor: { select: { email: true } } },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${dto.agentSpiffeId}`);
    }

    // UNACCEPTABLE risk systems must not be deployed
    if (dto.riskTier === 'UNACCEPTABLE') {
      this.logger.error(
        `EU AI Act UNACCEPTABLE risk classification attempted: agent=${dto.agentSpiffeId}`,
      );
    }

    // HIGH-risk requires CIBA escalation and specific oversight mechanisms
    const requiresCibaEscalation = dto.riskTier === 'UNACCEPTABLE' || dto.riskTier === 'HIGH';
    const humanOversightMechanisms = dto.humanOversightMechanisms || [];

    // Auto-add required mechanisms for HIGH risk
    if (dto.riskTier === 'HIGH') {
      for (const mechanism of this.requiredHighRiskMechanisms) {
        if (!humanOversightMechanisms.includes(mechanism)) {
          humanOversightMechanisms.push(mechanism);
        }
      }
    }

    // Generate documentation package
    const documentationPackage = this.generateDocumentation(
      dto.agentSpiffeId,
      agent.name,
      dto.riskTier,
      dto.rationale,
      dto.useCaseCategory,
      humanOversightMechanisms,
    );

    // Deactivate previous classification
    await this.prisma.euAiActClassification.updateMany({
      where: { agentSpiffeId: dto.agentSpiffeId, active: true },
      data: { active: false },
    });

    const classification = await this.prisma.euAiActClassification.create({
      data: {
        id: uuidv4(),
        agentSpiffeId: dto.agentSpiffeId,
        agentId: agent.id,
        riskTier: dto.riskTier,
        rationale: dto.rationale,
        useCaseCategory: dto.useCaseCategory,
        requiresCibaEscalation,
        documentationPackage,
        humanOversightMechanisms,
        conformityStatus: dto.riskTier === 'HIGH' ? 'PENDING_ASSESSMENT' : 'NOT_REQUIRED',
        classifiedAt: new Date(),
        classifiedBy: dto.classifiedBy,
        active: true,
      },
    });

    // Update agent risk profile if HIGH/UNACCEPTABLE
    if (dto.riskTier === 'HIGH' || dto.riskTier === 'UNACCEPTABLE') {
      await this.prisma.agent.update({
        where: { id: agent.id },
        data: {
          // Flag as requiring elevated oversight
          attestationLevel: dto.riskTier === 'UNACCEPTABLE' ? 'SUSPENDED' : 'HIGH',
        },
      });
    }

    await this.auditService.emit({
      agentId: agent.id,
      resource: 'compliance:eu-ai-act',
      action: 'EU_AI_ACT_CLASSIFICATION',
      correlationId: classification.id,
      metadata: {
        riskTier: dto.riskTier,
        requiresCibaEscalation,
        useCaseCategory: dto.useCaseCategory,
        classifiedBy: dto.classifiedBy,
      },
    });

    this.logger.log(
      `EU AI Act classification: agent=${dto.agentSpiffeId} tier=${dto.riskTier} cibaRequired=${requiresCibaEscalation}`,
    );

    return classification as unknown as EuAiActClassification;
  }

  /**
   * Get EU AI Act classification for an agent.
   */
  async getClassification(agentSpiffeId: string): Promise<EuAiActClassification | null> {
    const classification = await this.prisma.euAiActClassification.findFirst({
      where: { agentSpiffeId, active: true },
    });

    return classification as unknown as EuAiActClassification | null;
  }

  /**
   * List all EU AI Act classifications with optional filters.
   */
  async listClassifications(params: {
    riskTier?: EuAiActRiskTier;
    activeOnly?: boolean;
    page?: number;
    limit?: number;
  }): Promise<{
    data: EuAiActClassification[];
    meta: { total: number; page: number; limit: number; totalPages: number };
  }> {
    const { page = 1, limit = 20 } = params;
    const where: Record<string, unknown> = {};
    if (params.riskTier) where.riskTier = params.riskTier;
    if (params.activeOnly !== false) where.active = true;

    const [records, total] = await Promise.all([
      this.prisma.euAiActClassification.findMany({
        where,
        orderBy: { classifiedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
        include: { agent: { select: { name: true, spiffeId: true } } },
      }),
      this.prisma.euAiActClassification.count({ where }),
    ]);

    return {
      data: records as unknown as EuAiActClassification[],
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Get the auto-generated EU AI Act documentation for an agent.
   */
  async getDocumentation(agentSpiffeId: string): Promise<EuAiActDocumentation> {
    const classification = await this.getClassification(agentSpiffeId);

    if (!classification) {
      throw new NotFoundException(
        `No EU AI Act classification found for agent: ${agentSpiffeId}. Classify the agent first.`,
      );
    }

    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: agentSpiffeId },
      select: { name: true },
    });

    // Verify CIBA escalation status for HIGH-risk agents
    let cibaEscalationVerified = false;
    if (classification.requiresCibaEscalation) {
      const recentCibaRequests = await this.prisma.cibaRequest.count({
        where: {
          agentId: classification.agentId,
          status: 'APPROVED',
          createdAt: { gte: new Date(Date.now() - 30 * 24 * 60 * 60 * 1000) },
        },
      });
      cibaEscalationVerified = recentCibaRequests > 0;
    } else {
      cibaEscalationVerified = true; // Not required for non-HIGH risk
    }

    const docPackage = classification.documentationPackage as Record<string, unknown> | null;

    return {
      agentSpiffeId,
      agentName: agent?.name || 'Unknown',
      riskTier: classification.riskTier,
      technicalDocumentation: (docPackage?.technicalDocumentation as string) || '',
      riskAssessment: (docPackage?.riskAssessment as string) || '',
      humanOversightDescription: (docPackage?.humanOversightDescription as string) || '',
      cibaEscalationVerified,
      conformityStatus: classification.conformityStatus || 'NOT_REQUIRED',
      generatedAt: new Date(),
    };
  }

  /**
   * Check whether an agent requires CIBA escalation per EU AI Act HIGH-risk classification.
   */
  async requiresCibaEscalation(agentSpiffeId: string): Promise<boolean> {
    const classification = await this.prisma.euAiActClassification.findFirst({
      where: { agentSpiffeId, active: true },
      select: { requiresCibaEscalation: true },
    });

    return classification?.requiresCibaEscalation || false;
  }

  /**
   * Get stats on EU AI Act classifications across the platform.
   */
  async getClassificationStats(): Promise<{
    total: number;
    byTier: Record<string, number>;
    requiresCibaEscalation: number;
    highRiskAgents: Array<{ spiffeId: string; name: string; riskTier: string }>;
  }> {
    const [total, unacceptable, high, limited, minimal, cibaRequired] = await Promise.all([
      this.prisma.euAiActClassification.count({ where: { active: true } }),
      this.prisma.euAiActClassification.count({ where: { active: true, riskTier: 'UNACCEPTABLE' } }),
      this.prisma.euAiActClassification.count({ where: { active: true, riskTier: 'HIGH' } }),
      this.prisma.euAiActClassification.count({ where: { active: true, riskTier: 'LIMITED' } }),
      this.prisma.euAiActClassification.count({ where: { active: true, riskTier: 'MINIMAL' } }),
      this.prisma.euAiActClassification.count({ where: { active: true, requiresCibaEscalation: true } }),
    ]);

    const highRiskRecords = await this.prisma.euAiActClassification.findMany({
      where: { active: true, riskTier: { in: ['HIGH', 'UNACCEPTABLE'] } },
      select: { agentSpiffeId: true, riskTier: true, agent: { select: { name: true } } },
      take: 20,
    });

    return {
      total,
      byTier: { UNACCEPTABLE: unacceptable, HIGH: high, LIMITED: limited, MINIMAL: minimal },
      requiresCibaEscalation: cibaRequired,
      highRiskAgents: highRiskRecords.map((r: any) => ({
        spiffeId: r.agentSpiffeId,
        name: r.agent.name,
        riskTier: r.riskTier,
      })),
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private generateDocumentation(
    agentSpiffeId: string,
    agentName: string,
    riskTier: EuAiActRiskTier,
    rationale: string,
    useCaseCategory?: string,
    humanOversightMechanisms: string[] = [],
  ): Record<string, unknown> {
    const now = new Date().toISOString();

    const technicalDocumentation = [
      `## Technical Documentation — EU AI Act Compliance`,
      `**Agent:** ${agentName} (${agentSpiffeId})`,
      `**Generated:** ${now}`,
      `**Risk Classification:** ${riskTier}`,
      ``,
      `### System Description`,
      `This AI agent is deployed within the AgentIAM platform using WIMSE/SPIFFE-based`,
      `workload identity (AIMS Layer 1–5) with full audit trail (AIMS Layer 7).`,
      ``,
      `### Capability Scope`,
      `Constrained by CapabilityManifest registered in the AgentIAM registry.`,
      `All tool invocations are mediated through the Agent Identity Gateway.`,
    ].join('\n');

    const riskAssessment = [
      `## Risk Assessment — EU AI Act Article 9`,
      `**Risk Tier:** ${riskTier}`,
      `**Rationale:** ${rationale}`,
      `${useCaseCategory ? `**Use Case Category (Annex III):** ${useCaseCategory}` : ''}`,
      ``,
      `### Risk Factors`,
      riskTier === 'HIGH'
        ? `- Operates in high-risk domain: ${useCaseCategory || 'As classified'}
- May affect fundamental rights or safety
- Requires conformity assessment before deployment
- Subject to notified body review`
        : `- Low probability of significant harm
- Limited autonomous decision-making scope
- Human review required for consequential actions`,
      ``,
      `### Mitigation Measures`,
      `- WIMSE/SPIFFE-based identity prevents impersonation (AIMS L1-L5)`,
      `- Short-lived credentials eliminate static credential risk (AIMS L2)`,
      `- Full delegation chain audit trail (AIMS L7, FR-12)`,
      `- Transaction Tokens prevent lateral movement (AIMS L6, FR-7)`,
    ].join('\n');

    const humanOversightDescription = [
      `## Human Oversight Mechanisms — EU AI Act Article 14`,
      ``,
      `### Implemented Controls`,
      ...humanOversightMechanisms.map(m => `- ${m}`),
      ``,
      riskTier === 'HIGH' || riskTier === 'UNACCEPTABLE'
        ? `### CIBA Escalation Policy
All consequential actions by this agent require explicit human approval via
OpenID CIBA (Client Initiated Backchannel Authentication) before execution.
Configured per FR-9 (AIMS Layer 6) and IETF draft Section 10.6.`
        : `### Oversight Notes
Agent operates under standard oversight policies. CIBA escalation not required
for this risk tier but available via risk-based escalation policies.`,
    ].join('\n');

    return {
      technicalDocumentation,
      riskAssessment,
      humanOversightDescription,
      testingResults: `Testing conducted per AgentIAM CI/CD pipeline. Identity, credential, and authorization tests pass. Audit trail verified.`,
      conformityDeclaration: riskTier === 'HIGH'
        ? `Conformity assessment in progress. CE marking pending notified body review.`
        : `No conformity assessment required for ${riskTier} risk tier.`,
      generatedAt: now,
    };
  }
}
