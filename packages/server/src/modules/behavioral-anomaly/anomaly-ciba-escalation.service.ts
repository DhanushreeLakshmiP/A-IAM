import { Injectable, Logger } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { CibaService } from '../ciba/ciba.service';
import type { DetectedThreatPattern } from '@agentiam/shared';

/**
 * Anomaly-Triggered CIBA Escalation — Sprint 14, Task 14.5
 *
 * When a high anomaly score is detected, this service pauses the agent
 * and triggers a CIBA human-in-the-loop approval request to the agent's
 * human sponsor. The agent resumes on approval or is suspended on denial.
 *
 * Per FR-9 + FR-13: "High anomaly score automatically triggers CIBA human
 * approval for agent's next action."
 *
 * Acceptance criteria:
 * - Anomaly exceeding threshold pauses agent
 * - CIBA sent to sponsor
 * - Agent resumes on approval or is suspended on denial
 */
@Injectable()
export class AnomalyCibaEscalationService {
  private readonly logger = new Logger(AnomalyCibaEscalationService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly cibaService: CibaService,
  ) {
    this.logger.log('Anomaly CIBA escalation service initialized');
  }

  /**
   * Trigger CIBA escalation for an agent with high anomaly score.
   *
   * Flow:
   * 1. Pause the agent (set status to SUSPENDED)
   * 2. Find the agent's human sponsor
   * 3. Initiate CIBA auth request with anomaly details
   * 4. Record the escalation for tracking
   */
  async triggerEscalation(params: {
    anomalyScoreId: string;
    agentSpiffeId: string;
    agentId: string;
    anomalyScore: number;
    threatPatterns: DetectedThreatPattern[];
    correlationId: string;
  }): Promise<{ escalationId: string; cibaAuthReqId: string | null }> {
    const { anomalyScoreId, agentSpiffeId, agentId, anomalyScore, threatPatterns, correlationId } = params;

    this.logger.warn(
      `Triggering CIBA escalation: agent=${agentSpiffeId}, score=${anomalyScore.toFixed(3)}, ` +
      `threats=${threatPatterns.length}`,
    );

    // 1. Pause the agent
    await this.prisma.agent.updateMany({
      where: { spiffeId: agentSpiffeId, deletedAt: null, status: 'ACTIVE' },
      data: { status: 'SUSPENDED' },
    });

    // 2. Find the agent and its human sponsor
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: { humanSponsor: true },
    });

    let cibaAuthReqId: string | null = null;

    if (agent?.humanSponsor) {
      // 3. Initiate CIBA auth request
      const threatSummary = threatPatterns.length > 0
        ? threatPatterns.map((t) => t.description).join('; ')
        : 'Anomalous behavior detected';

      const bindingMessage =
        `[Anomaly Alert] Agent "${agent.name}" (score: ${anomalyScore.toFixed(2)}) ` +
        `requires your approval to continue. ${threatSummary}`;

      try {
        const cibaResult = await this.cibaService.initiateCibaRequest({
          agentSpiffeId,
          agentId,
          loginHint: agent.humanSponsor.email,
          bindingMessage,
          requestedScopes: ['agent:resume'],
          resource: `anomaly:escalation:${agentSpiffeId}`,
          action: 'ANOMALY_RESUME',
          correlationId,
        });

        cibaAuthReqId = cibaResult.authReqId;
      } catch (error) {
        this.logger.error(
          `CIBA initiation failed for anomaly escalation: ${error instanceof Error ? error.message : error}`,
        );
      }
    } else {
      this.logger.warn(`No human sponsor found for agent ${agentSpiffeId} — agent remains suspended`);
    }

    // 4. Record the escalation
    const escalation = await this.prisma.anomalyCibaEscalation.create({
      data: {
        anomalyScoreId,
        agentSpiffeId,
        agentId,
        anomalyScore,
        threatPatterns: threatPatterns as any,
        cibaAuthReqId,
        sponsorDecision: 'PENDING',
        correlationId,
      },
    });

    // Mark the anomaly score record as having triggered CIBA
    await this.prisma.anomalyScoreRecord.update({
      where: { id: anomalyScoreId },
      data: { cibaEscalationTriggered: true },
    });

    // Emit audit event
    await this.auditService.emit({
      agentId,
      resource: `anomaly:ciba-escalation:${agentSpiffeId}`,
      action: 'ANOMALY_CIBA_ESCALATION_TRIGGERED',
      riskState: 'HIGH',
      correlationId,
      metadata: {
        escalationId: escalation.id,
        anomalyScoreId,
        anomalyScore,
        threatPatternCount: threatPatterns.length,
        cibaAuthReqId,
        sponsorEmail: agent?.humanSponsor?.email,
      },
    });

    return { escalationId: escalation.id, cibaAuthReqId };
  }

  /**
   * Resolve a CIBA escalation with the sponsor's decision.
   *
   * - APPROVED: Resume the agent (set status back to ACTIVE)
   * - DENIED: Keep agent suspended
   * - TIMEOUT: Keep agent suspended (fail-safe)
   */
  async resolveEscalation(
    escalationId: string,
    decision: 'APPROVED' | 'DENIED' | 'TIMEOUT',
  ): Promise<void> {
    const escalation = await this.prisma.anomalyCibaEscalation.findUnique({
      where: { id: escalationId },
    });

    if (!escalation) {
      throw new Error(`Escalation not found: ${escalationId}`);
    }

    if (escalation.sponsorDecision !== 'PENDING') {
      this.logger.debug(`Escalation ${escalationId} already resolved: ${escalation.sponsorDecision}`);
      return;
    }

    // Update escalation record
    await this.prisma.anomalyCibaEscalation.update({
      where: { id: escalationId },
      data: {
        sponsorDecision: decision,
        resolvedAt: new Date(),
      },
    });

    if (decision === 'APPROVED') {
      // Resume the agent
      await this.prisma.agent.updateMany({
        where: { spiffeId: escalation.agentSpiffeId, deletedAt: null, status: 'SUSPENDED' },
        data: { status: 'ACTIVE' },
      });

      await this.auditService.emit({
        agentId: escalation.agentId,
        resource: `anomaly:ciba-escalation:${escalation.agentSpiffeId}`,
        action: 'ANOMALY_CIBA_ESCALATION_APPROVED',
        correlationId: escalation.correlationId,
        metadata: { escalationId, decision },
      });

      this.logger.log(`Anomaly CIBA escalation APPROVED: agent=${escalation.agentSpiffeId} resumed`);
    } else {
      // Keep agent suspended
      const auditAction = decision === 'DENIED'
        ? 'ANOMALY_CIBA_ESCALATION_DENIED'
        : 'ANOMALY_CIBA_ESCALATION_TIMEOUT';

      await this.auditService.emit({
        agentId: escalation.agentId,
        resource: `anomaly:ciba-escalation:${escalation.agentSpiffeId}`,
        action: auditAction,
        correlationId: escalation.correlationId,
        metadata: { escalationId, decision },
      });

      this.logger.warn(`Anomaly CIBA escalation ${decision}: agent=${escalation.agentSpiffeId} remains suspended`);
    }
  }

  /**
   * Get pending escalations for an agent.
   */
  async getPendingEscalations(agentSpiffeId?: string) {
    const where: any = { sponsorDecision: 'PENDING' };
    if (agentSpiffeId) where.agentSpiffeId = agentSpiffeId;

    return this.prisma.anomalyCibaEscalation.findMany({
      where,
      orderBy: { createdAt: 'desc' },
    });
  }

  /**
   * Get escalation history for an agent.
   */
  async getEscalationHistory(agentSpiffeId: string, limit = 20) {
    return this.prisma.anomalyCibaEscalation.findMany({
      where: { agentSpiffeId },
      orderBy: { createdAt: 'desc' },
      take: limit,
    });
  }
}
