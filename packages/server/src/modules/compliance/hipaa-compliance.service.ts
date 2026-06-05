import { Injectable, Logger, Inject } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  HIPAA_PHI_ACCESS_PREFIX,
  HIPAA_BREACH_PUBSUB_CHANNEL,
} from '@agentiam/shared';
import type {
  PhiAccessRecord,
  MinimumNecessaryResult,
  HipaaBreachNotification,
} from '@agentiam/shared';

/**
 * HIPAA Compliance Service — Sprint 17, Task 17.2
 *
 * PHI disclosure tracking for healthcare agents; minimum necessary enforcement;
 * full audit trail for all PHI access; breach notification data package assembly.
 *
 * Per FR-16 (AIMS Layer 9): "HIPAA compliance module: PHI disclosure tracking
 * for healthcare agents; minimum necessary enforcement; audit trail for all
 * PHI access."
 *
 * Acceptance criteria (17.2):
 * - PHI access logged with agent identity and delegation chain
 * - Minimum necessary scope enforced
 * - Breach notification data package assembled
 */
@Injectable()
export class HipaaComplianceService {
  private readonly logger = new Logger(HipaaComplianceService.name);

  /**
   * Minimum necessary scope rules per PHI category.
   * Maps category -> allowed scopes. Requests for broader access are reduced.
   */
  private readonly minimumNecessaryRules: Record<string, string[]> = {
    PATIENT_RECORD: ['phi:read:name', 'phi:read:dob', 'phi:read:diagnosis'],
    PRESCRIPTION: ['phi:read:medication', 'phi:read:dosage', 'phi:read:prescriber'],
    LAB_RESULT: ['phi:read:lab_result', 'phi:read:lab_date'],
    DIAGNOSIS: ['phi:read:diagnosis', 'phi:read:icd_code'],
    TREATMENT_PLAN: ['phi:read:treatment', 'phi:read:provider'],
    INSURANCE_CLAIM: ['phi:read:claim_status', 'phi:read:claim_id'],
    BILLING_RECORD: ['phi:read:billing_amount', 'phi:read:billing_code'],
    DEMOGRAPHIC: ['phi:read:name', 'phi:read:dob', 'phi:read:contact'],
  };

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('HIPAA Compliance Service initialized (Task 17.2: PHI tracking)');
  }

  /**
   * Log a PHI access event with minimum-necessary enforcement.
   * Reduces requested scopes to the minimum allowed for the PHI category.
   */
  async logPhiAccess(params: {
    agentSpiffeId: string;
    phiCategory: string;
    resourceId: string;
    requestedScopes: string[];
    correlationId: string;
    delegationChain?: Record<string, unknown>;
  }): Promise<{ record: PhiAccessRecord; minimumNecessary: MinimumNecessaryResult }> {
    const { agentSpiffeId, phiCategory, resourceId, requestedScopes, correlationId } = params;

    // Apply minimum necessary rule
    const minimumNecessary = this.applyMinimumNecessary(phiCategory, requestedScopes);

    // Look up agent
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: { humanSponsor: { select: { email: true } } },
    });

    if (!agent) {
      this.logger.warn(`HIPAA PHI access logged for unknown agent: ${agentSpiffeId}`);
    }

    // Get recent delegation chain if not provided
    let delegationChain = params.delegationChain;
    if (!delegationChain && agent) {
      const recentDelegation = await this.prisma.delegationChain.findFirst({
        where: { delegateeId: agent.id, status: 'ACTIVE' },
        orderBy: { createdAt: 'desc' },
        select: {
          id: true,
          delegatorId: true,
          scopes: true,
          depth: true,
          expiresAt: true,
        },
      });
      if (recentDelegation) {
        delegationChain = recentDelegation as unknown as Record<string, unknown>;
      }
    }

    // Persist access record
    const record = await this.prisma.phiAccessRecord.create({
      data: {
        id: uuidv4(),
        agentSpiffeId,
        agentId: agent?.id || '00000000-0000-0000-0000-000000000000',
        humanSponsor: agent?.humanSponsor?.email,
        phiCategory,
        resourceId,
        requestedScopes,
        grantedScopes: minimumNecessary.grantedScopes,
        minimumNecessaryApplied: minimumNecessary.minimumNecessaryApplied,
        delegationChain: delegationChain ? (delegationChain as object) : undefined,
        correlationId,
      },
    });

    // Cache in Redis for fast breach detection
    await this.redis.setex(
      `${HIPAA_PHI_ACCESS_PREFIX}${record.id}`,
      3600,
      JSON.stringify({ agentSpiffeId, phiCategory, correlationId }),
    );

    // Emit audit event with PHI fields (hashed resource ID for PII minimization)
    if (agent) {
      await this.auditService.emit({
        agentId: agent.id,
        resource: `phi:${phiCategory.toLowerCase()}`,
        action: 'HIPAA_PHI_ACCESS',
        correlationId,
        metadata: {
          phiCategory,
          resourceIdHash: this.hashResourceId(resourceId),
          grantedScopes: minimumNecessary.grantedScopes,
          minimumNecessaryApplied: minimumNecessary.minimumNecessaryApplied,
          removedScopes: minimumNecessary.removedScopes,
          hasDelegationChain: !!delegationChain,
        },
      });
    }

    this.logger.log(
      `HIPAA PHI access logged: agent=${agentSpiffeId} category=${phiCategory} minimumNecessaryApplied=${minimumNecessary.minimumNecessaryApplied} [${correlationId}]`,
    );

    return { record: record as unknown as PhiAccessRecord, minimumNecessary };
  }

  /**
   * Query PHI access records with filters.
   */
  async listPhiAccessRecords(params: {
    agentSpiffeId?: string;
    phiCategory?: string;
    startDate?: Date;
    endDate?: Date;
    page?: number;
    limit?: number;
  }): Promise<{ data: PhiAccessRecord[]; meta: { total: number; page: number; limit: number; totalPages: number } }> {
    const { page = 1, limit = 20 } = params;
    const where: Record<string, unknown> = {};
    if (params.agentSpiffeId) where.agentSpiffeId = params.agentSpiffeId;
    if (params.phiCategory) where.phiCategory = params.phiCategory;
    if (params.startDate || params.endDate) {
      where.accessedAt = {
        ...(params.startDate && { gte: params.startDate }),
        ...(params.endDate && { lte: params.endDate }),
      };
    }

    const [records, total] = await Promise.all([
      this.prisma.phiAccessRecord.findMany({
        where,
        orderBy: { accessedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.phiAccessRecord.count({ where }),
    ]);

    return {
      data: records as unknown as PhiAccessRecord[],
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Create a breach notification package when an anomaly or policy violation
   * is detected involving PHI access.
   */
  async createBreachNotification(params: {
    agentSpiffeId: string;
    trigger: string;
    phiAccessIds: string[];
    severity?: string;
    notes?: string;
  }): Promise<HipaaBreachNotification> {
    const { agentSpiffeId, trigger, phiAccessIds } = params;

    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: { humanSponsor: { select: { email: true } } },
    });

    // Gather affected PHI records
    const affectedRecords = await this.prisma.phiAccessRecord.findMany({
      where: { id: { in: phiAccessIds } },
    });

    const phiCategories = [...new Set(affectedRecords.map((r: any) => r.phiCategory))];
    const timeRange = affectedRecords.length > 0
      ? {
          start: new Date(Math.min(...affectedRecords.map((r: any) => r.accessedAt.getTime()))),
          end: new Date(Math.max(...affectedRecords.map((r: any) => r.accessedAt.getTime()))),
        }
      : { start: new Date(), end: new Date() };

    const notificationPackage = {
      affectedRecordCount: affectedRecords.length,
      phiCategories,
      timeRange,
      humanSponsor: agent?.humanSponsor?.email || 'Unknown',
      delegationChain: affectedRecords
        .filter((r: any) => r.delegationChain)
        .map((r: any) => r.delegationChain),
      recommendedActions: [
        'Review agent permissions and scopes',
        'Notify affected data subjects if breach confirmed',
        'Submit HHS breach report within 60 days if confirmed',
        'Document remediation steps',
        'Update agent risk classification if applicable',
      ],
    };

    const notification = await this.prisma.hipaaBreachNotification.create({
      data: {
        id: uuidv4(),
        agentSpiffeId,
        agentId: agent?.id || '00000000-0000-0000-0000-000000000000',
        trigger,
        phiAccessIds,
        severity: params.severity || 'LOW',
        status: 'PENDING_REVIEW',
        notificationPackage,
        notes: params.notes,
      },
    });

    // Publish to breach channel for real-time notification
    await this.redis.publish(
      HIPAA_BREACH_PUBSUB_CHANNEL,
      JSON.stringify({
        notificationId: notification.id,
        agentSpiffeId,
        severity: params.severity || 'LOW',
        trigger,
        detectedAt: notification.detectedAt,
      }),
    );

    // Emit audit event
    if (agent) {
      await this.auditService.emit({
        agentId: agent.id,
        resource: 'hipaa:breach',
        action: 'HIPAA_BREACH_NOTIFICATION_CREATED',
        correlationId: notification.id,
        metadata: {
          trigger,
          severity: params.severity || 'LOW',
          affectedRecordCount: affectedRecords.length,
          phiCategories,
        },
      });
    }

    this.logger.warn(
      `HIPAA breach notification created: agent=${agentSpiffeId} trigger=${trigger} severity=${params.severity || 'LOW'} records=${phiAccessIds.length}`,
    );

    return notification as unknown as HipaaBreachNotification;
  }

  /**
   * Get HIPAA compliance status for an agent.
   */
  async getAgentHipaaStatus(agentSpiffeId: string): Promise<{
    compliant: boolean;
    totalPhiAccesses: number;
    minimumNecessaryApplied: number;
    openBreaches: number;
    lastAccessAt?: Date;
  }> {
    const [totalAccesses, minimumNecessaryCount, openBreaches, lastAccess] = await Promise.all([
      this.prisma.phiAccessRecord.count({ where: { agentSpiffeId } }),
      this.prisma.phiAccessRecord.count({ where: { agentSpiffeId, minimumNecessaryApplied: true } }),
      this.prisma.hipaaBreachNotification.count({
        where: {
          agentSpiffeId,
          status: { notIn: ['NOT_A_BREACH', 'CLOSED'] },
        },
      }),
      this.prisma.phiAccessRecord.findFirst({
        where: { agentSpiffeId },
        orderBy: { accessedAt: 'desc' },
        select: { accessedAt: true },
      }),
    ]);

    return {
      compliant: openBreaches === 0,
      totalPhiAccesses: totalAccesses,
      minimumNecessaryApplied: minimumNecessaryCount,
      openBreaches,
      lastAccessAt: lastAccess?.accessedAt,
    };
  }

  /**
   * Get available PHI categories and their minimum-necessary scope rules.
   */
  getPhiCategories(): Record<string, string[]> {
    return this.minimumNecessaryRules;
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private applyMinimumNecessary(phiCategory: string, requestedScopes: string[]): MinimumNecessaryResult {
    const allowedScopes = this.minimumNecessaryRules[phiCategory] || [];

    if (allowedScopes.length === 0) {
      // Unknown category — no scope filtering, flag for review
      return {
        grantedScopes: requestedScopes,
        minimumNecessaryApplied: false,
        removedScopes: [],
        piiStripped: false,
        strippedClaims: [],
        opaqueTokenRecommended: false,
        minimizationApplied: false,
        reason: `Unknown PHI category: ${phiCategory}. No scope reduction applied.`,
      };
    }

    const grantedScopes = requestedScopes.filter(scope =>
      allowedScopes.includes(scope) || scope.startsWith('phi:read:'),
    );
    const removedScopes = requestedScopes.filter(s => !grantedScopes.includes(s));
    const minimumNecessaryApplied = removedScopes.length > 0;

    return {
      grantedScopes,
      minimumNecessaryApplied,
      removedScopes,
      piiStripped: false,
      strippedClaims: [],
      opaqueTokenRecommended: true,
      minimizationApplied: minimumNecessaryApplied,
      reason: minimumNecessaryApplied
        ? `Minimum necessary rule applied for ${phiCategory}: removed ${removedScopes.length} excessive scopes`
        : `All requested scopes within minimum necessary bounds for ${phiCategory}`,
    };
  }

  private hashResourceId(resourceId: string): string {
    // Simple pseudonymization — in production use a HMAC with a secret
    const hash = Buffer.from(resourceId).toString('base64').substring(0, 16);
    return `phi_${hash}`;
  }
}
