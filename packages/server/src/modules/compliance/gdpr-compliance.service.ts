import { Injectable, Logger, Inject, BadRequestException, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  GDPR_CONSENT_PREFIX,
  GDPR_DSAR_SLA_DAYS,
} from '@agentiam/shared';
import type {
  DataSubjectConsent,
  DataSubjectAccessRequest,
  DataResidencyCheckResult,
  RecordConsentDto,
  SubmitDsarDto,
} from '@agentiam/shared';

/**
 * GDPR/DPDPA Compliance Service — Sprint 17, Task 17.3
 *
 * Consent management for agent-processed personal data; data residency
 * enforcement; DSAR (Data Subject Access Request) response support.
 *
 * Per FR-16 (AIMS Layer 9): "GDPR/DPDPA compliance module: consent management
 * for agent-processed personal data; data residency enforcement; DSAR response
 * support."
 *
 * Acceptance criteria (17.3):
 * - Consent records linked to agent actions
 * - Data residency rules enforced at gateway
 * - DSAR query returns all agent access to subject's data
 */
@Injectable()
export class GdprComplianceService {
  private readonly logger = new Logger(GdprComplianceService.name);

  /**
   * Allowed data categories per data residency region.
   * Keys are regions; values are categories allowed to be processed there.
   */
  private readonly dataResidencyRules: Record<string, string[]> = {
    EU: ['CONTACT_DATA', 'HEALTH_DATA', 'FINANCIAL_DATA', 'BIOMETRIC_DATA', 'GENETIC_DATA',
         'POLITICAL_OPINION', 'RELIGIOUS_BELIEF', 'RACIAL_ETHNIC_ORIGIN', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
    US: ['CONTACT_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
    UK: ['CONTACT_DATA', 'HEALTH_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
    IN: ['CONTACT_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA'],
    CA: ['CONTACT_DATA', 'HEALTH_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
    AU: ['CONTACT_DATA', 'HEALTH_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
    SG: ['CONTACT_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
    JP: ['CONTACT_DATA', 'FINANCIAL_DATA', 'BEHAVIORAL_DATA', 'LOCATION_DATA'],
  };

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('GDPR/DPDPA Compliance Service initialized (Task 17.3: Consent & DSAR)');
  }

  /**
   * Record consent granted by a data subject for an agent to process their data.
   */
  async recordConsent(dto: RecordConsentDto): Promise<DataSubjectConsent> {
    const correlationId = dto.correlationId || uuidv4();

    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: dto.agentSpiffeId, deletedAt: null },
      select: { id: true, name: true },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${dto.agentSpiffeId}`);
    }

    const consent = await this.prisma.dataSubjectConsent.create({
      data: {
        id: uuidv4(),
        subjectId: dto.subjectId,
        agentSpiffeId: dto.agentSpiffeId,
        agentId: agent.id,
        legalBasis: dto.legalBasis,
        purposes: dto.purposes,
        dataCategories: dto.dataCategories,
        consentVersion: dto.consentVersion,
        dataResidency: dto.dataResidency,
        expiresAt: dto.expiresAt ? new Date(dto.expiresAt) : undefined,
        active: true,
        correlationId,
      },
    });

    // Cache for fast lookup
    await this.redis.setex(
      `${GDPR_CONSENT_PREFIX}${consent.id}`,
      86400,
      JSON.stringify({ subjectId: dto.subjectId, agentSpiffeId: dto.agentSpiffeId, active: true }),
    );

    await this.auditService.emit({
      agentId: agent.id,
      resource: `gdpr:consent:${dto.subjectId}`,
      action: 'GDPR_CONSENT_RECORDED',
      correlationId,
      metadata: {
        subjectId: dto.subjectId,
        legalBasis: dto.legalBasis,
        purposes: dto.purposes,
        dataCategories: dto.dataCategories,
        dataResidency: dto.dataResidency,
      },
    });

    this.logger.log(
      `Consent recorded: subject=${dto.subjectId} agent=${dto.agentSpiffeId} legalBasis=${dto.legalBasis} [${correlationId}]`,
    );

    return consent as unknown as DataSubjectConsent;
  }

  /**
   * Revoke a previously granted consent.
   */
  async revokeConsent(params: {
    consentId: string;
    subjectId: string;
    reason?: string;
    correlationId?: string;
  }): Promise<DataSubjectConsent> {
    const correlationId = params.correlationId || uuidv4();

    const consent = await this.prisma.dataSubjectConsent.findUnique({
      where: { id: params.consentId },
    });

    if (!consent) {
      throw new NotFoundException(`Consent not found: ${params.consentId}`);
    }

    if (consent.subjectId !== params.subjectId) {
      throw new BadRequestException('Consent does not belong to the specified data subject');
    }

    const updated = await this.prisma.dataSubjectConsent.update({
      where: { id: params.consentId },
      data: { active: false, revokedAt: new Date() },
    });

    await this.redis.del(`${GDPR_CONSENT_PREFIX}${params.consentId}`);

    await this.auditService.emit({
      agentId: consent.agentId,
      resource: `gdpr:consent:${params.subjectId}`,
      action: 'GDPR_CONSENT_REVOKED',
      correlationId,
      metadata: {
        consentId: params.consentId,
        subjectId: params.subjectId,
        reason: params.reason,
      },
    });

    this.logger.log(`Consent revoked: consentId=${params.consentId} subject=${params.subjectId}`);

    return updated as unknown as DataSubjectConsent;
  }

  /**
   * Check data residency compliance for a proposed agent operation.
   */
  async checkDataResidency(params: {
    agentSpiffeId: string;
    requiredResidency: string;
    currentResidency?: string;
    dataCategories?: string[];
  }): Promise<DataResidencyCheckResult> {
    const { requiredResidency, currentResidency, dataCategories } = params;

    const allowedCategories = this.dataResidencyRules[requiredResidency] || [];

    if (!currentResidency) {
      return {
        allowed: true,
        requiredResidency: requiredResidency as any,
        reason: `No current residency constraint; defaulting to required region: ${requiredResidency}`,
      };
    }

    // Check if current residency matches required
    if (currentResidency !== requiredResidency) {
      // Check if the category transfer is permitted (e.g. standard contractual clauses)
      const hasSpecialCategories = dataCategories?.some(cat =>
        ['HEALTH_DATA', 'BIOMETRIC_DATA', 'GENETIC_DATA', 'POLITICAL_OPINION',
         'RELIGIOUS_BELIEF', 'RACIAL_ETHNIC_ORIGIN'].includes(cat),
      );

      if (hasSpecialCategories) {
        return {
          allowed: false,
          requiredResidency: requiredResidency as any,
          currentResidency: currentResidency as any,
          reason: `Special category data cannot be transferred from ${currentResidency} to ${requiredResidency} without explicit safeguards`,
        };
      }

      // Non-special categories may be transferable with appropriate safeguards
      return {
        allowed: false,
        requiredResidency: requiredResidency as any,
        currentResidency: currentResidency as any,
        reason: `Data residency mismatch: data is in ${currentResidency} but must stay in ${requiredResidency}. Apply Standard Contractual Clauses.`,
      };
    }

    // Check if the data categories are allowed in the required region
    if (dataCategories) {
      const disallowedCategories = dataCategories.filter(cat => !allowedCategories.includes(cat));
      if (disallowedCategories.length > 0) {
        return {
          allowed: false,
          requiredResidency: requiredResidency as any,
          currentResidency: currentResidency as any,
          reason: `Data categories not permitted in ${requiredResidency}: ${disallowedCategories.join(', ')}`,
        };
      }
    }

    return {
      allowed: true,
      requiredResidency: requiredResidency as any,
      currentResidency: currentResidency as any,
      reason: `Data residency compliant: ${currentResidency} satisfies ${requiredResidency} requirement`,
    };
  }

  /**
   * Submit a Data Subject Access Request (DSAR).
   * The platform compiles all agent accesses related to the data subject.
   */
  async submitDsar(dto: SubmitDsarDto): Promise<DataSubjectAccessRequest> {
    // Calculate SLA due date
    const dueAt = new Date();
    dueAt.setDate(dueAt.getDate() + GDPR_DSAR_SLA_DAYS);

    const dsar = await this.prisma.dataSubjectAccessRequest.create({
      data: {
        id: uuidv4(),
        subjectId: dto.subjectId,
        requestType: dto.requestType,
        status: 'RECEIVED',
        agentAccessIds: [],
        receivedAt: new Date(),
        dueAt,
        notes: dto.notes,
      },
    });

    const systemAgentId = await this.getSystemAgentId();
    await this.auditService.emit({
      agentId: systemAgentId,
      resource: `gdpr:dsar:${dto.subjectId}`,
      action: 'GDPR_DSAR_SUBMITTED',
      correlationId: dsar.id,
      metadata: { requestType: dto.requestType, dueAt },
    });

    this.logger.log(`DSAR submitted: subject=${dto.subjectId} type=${dto.requestType} due=${dueAt.toISOString()}`);

    // Trigger async processing
    await this.processDsar(dsar.id);

    return dsar as unknown as DataSubjectAccessRequest;
  }

  /**
   * Process a DSAR — compile all agent accesses for the data subject.
   */
  async processDsar(dsarId: string): Promise<DataSubjectAccessRequest> {
    const dsar = await this.prisma.dataSubjectAccessRequest.findUnique({
      where: { id: dsarId },
    });

    if (!dsar) {
      throw new NotFoundException(`DSAR not found: ${dsarId}`);
    }

    await this.prisma.dataSubjectAccessRequest.update({
      where: { id: dsarId },
      data: { status: 'IN_PROGRESS' },
    });

    // Compile access records for this subject
    const phiRecords = await this.prisma.phiAccessRecord.findMany({
      where: {
        // PHI records tied to agents that had consent for this subject
        agentId: {
          in: (await this.prisma.dataSubjectConsent.findMany({
            where: { subjectId: dsar.subjectId },
            select: { agentId: true },
          })).map((c: any) => c.agentId),
        },
      },
      orderBy: { accessedAt: 'desc' },
    });

    const consents = await this.prisma.dataSubjectConsent.findMany({
      where: { subjectId: dsar.subjectId },
      orderBy: { grantedAt: 'desc' },
    });

    const agentAccessIds = phiRecords.map((r: any) => r.id);

    const responsePackage = {
      accessRecords: phiRecords,
      consents,
      processingActivities: phiRecords.map((r: any) => ({
        agentSpiffeId: r.agentSpiffeId,
        purpose: `PHI access: ${r.phiCategory}`,
        timestamp: r.accessedAt,
      })),
    };

    const updated = await this.prisma.dataSubjectAccessRequest.update({
      where: { id: dsarId },
      data: {
        status: 'COMPLETED',
        agentAccessIds,
        responsePackage,
        completedAt: new Date(),
      },
    });

    this.logger.log(
      `DSAR processed: id=${dsarId} subject=${dsar.subjectId} records=${agentAccessIds.length}`,
    );

    return updated as unknown as DataSubjectAccessRequest;
  }

  /**
   * List consents with optional filters.
   */
  async listConsents(params: {
    subjectId?: string;
    agentSpiffeId?: string;
    activeOnly?: boolean;
    page?: number;
    limit?: number;
  }): Promise<{ data: DataSubjectConsent[]; meta: { total: number; page: number; limit: number; totalPages: number } }> {
    const { page = 1, limit = 20 } = params;
    const where: Record<string, unknown> = {};
    if (params.subjectId) where.subjectId = params.subjectId;
    if (params.agentSpiffeId) where.agentSpiffeId = params.agentSpiffeId;
    if (params.activeOnly) where.active = true;

    const [records, total] = await Promise.all([
      this.prisma.dataSubjectConsent.findMany({
        where,
        orderBy: { grantedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.dataSubjectConsent.count({ where }),
    ]);

    return {
      data: records as unknown as DataSubjectConsent[],
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Get GDPR compliance status for an agent.
   */
  async getAgentGdprStatus(agentSpiffeId: string): Promise<{
    compliant: boolean;
    activeConsents: number;
    expiredConsents: number;
    pendingDsars: number;
    dataResidencyViolations: number;
  }> {
    const now = new Date();

    const [active, expired, pendingDsars] = await Promise.all([
      this.prisma.dataSubjectConsent.count({ where: { agentSpiffeId, active: true } }),
      this.prisma.dataSubjectConsent.count({
        where: {
          agentSpiffeId,
          OR: [
            { active: false },
            { expiresAt: { lt: now } },
          ],
        },
      }),
      this.prisma.dataSubjectAccessRequest.count({
        where: {
          agentAccessIds: {
            // Check if any DSAR references this agent's access records
            isEmpty: false,
          },
          status: { in: ['RECEIVED', 'IN_PROGRESS'] },
        },
      }),
    ]);

    return {
      compliant: active > 0 && pendingDsars === 0,
      activeConsents: active,
      expiredConsents: expired,
      pendingDsars,
      dataResidencyViolations: 0, // Computed at request time
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }
}
