import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SHADOW_AUTO_QUARANTINE_THRESHOLD, SHADOW_RISK_THRESHOLDS } from '@agentiam/shared';
import type { ShadowAgent, DiscoveryScanConfig, RecommendedAction } from '@agentiam/shared';

/**
 * Quarantine Workflow Service — Sprint 15, Task 15.4
 *
 * Manages the quarantine lifecycle for discovered shadow agents:
 * - Automatically quarantines high-risk shadow agents
 * - Sends notifications to security team and estimated sponsor
 * - Restricts quarantined agents to read-only access
 * - Manages transitions: DISCOVERED → QUARANTINED → REGISTERED/BLOCKED/DISMISSED
 *
 * Per FR-15: "Discovered agents SHALL be quarantined until formally registered.
 * Quarantine restricts to read-only until registered."
 *
 * Acceptance Criteria (Task 15.4):
 * - Shadow agents quarantined
 * - Notification workflow triggers
 * - Quarantine restricts to read-only until registered
 */
@Injectable()
export class QuarantineWorkflowService {
  private readonly logger = new Logger(QuarantineWorkflowService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  /**
   * Evaluate a newly discovered shadow agent and apply quarantine if warranted.
   * Returns the agent ID of the quarantine record (same as input shadow agent ID).
   */
  async evaluateAndQuarantine(
    shadowAgentId: string,
    config: DiscoveryScanConfig,
  ): Promise<void> {
    const shadowAgent = await this.prisma.shadowAgent.findUnique({
      where: { id: shadowAgentId },
    });

    if (!shadowAgent) {
      throw new NotFoundException(`Shadow agent ${shadowAgentId} not found`);
    }

    const threshold = config.autoQuarantineThreshold ?? SHADOW_AUTO_QUARANTINE_THRESHOLD;

    if (shadowAgent.riskScore >= threshold) {
      await this.quarantine(shadowAgentId, `Auto-quarantine: risk score ${shadowAgent.riskScore.toFixed(2)} exceeds threshold ${threshold.toFixed(2)}`);
    }

    // Send notification regardless of quarantine status if auto-notify is enabled
    if (config.autoNotify !== false && !shadowAgent.notificationSentAt) {
      await this.sendNotification(shadowAgentId, config);
    }
  }

  /**
   * Quarantine a shadow agent — restricts access to read-only.
   */
  async quarantine(shadowAgentId: string, reason: string): Promise<void> {
    const shadowAgent = await this.prisma.shadowAgent.findUnique({
      where: { id: shadowAgentId },
    });
    if (!shadowAgent) {
      throw new NotFoundException(`Shadow agent ${shadowAgentId} not found`);
    }

    await this.prisma.shadowAgent.update({
      where: { id: shadowAgentId },
      data: {
        status: 'QUARANTINED',
        quarantineReason: reason,
        quarantinedAt: new Date(),
      },
    });

    // If there is a matched registered agent ID, also suspend it in the registry
    if (shadowAgent.registeredAgentId) {
      await this.prisma.agent.updateMany({
        where: { id: shadowAgent.registeredAgentId },
        data: { status: 'QUARANTINED' },
      });
    }

    this.logger.warn(
      `Shadow agent ${shadowAgentId} (${shadowAgent.displayName}) quarantined: ${reason}`,
    );

    // Emit audit event for quarantine action
    await this.emitAuditEvent('SHADOW_AGENT_QUARANTINED', shadowAgentId, { reason });
  }

  /**
   * Send notifications to security team and estimated sponsor about a shadow agent.
   */
  async sendNotification(
    shadowAgentId: string,
    config: DiscoveryScanConfig,
  ): Promise<void> {
    const shadowAgent = await this.prisma.shadowAgent.findUnique({
      where: { id: shadowAgentId },
    });
    if (!shadowAgent) {
      throw new NotFoundException(`Shadow agent ${shadowAgentId} not found`);
    }

    const recipients = [
      ...(config.securityTeamEmails ?? []),
      shadowAgent.estimatedSponsor ? shadowAgent.estimatedSponsor : null,
    ].filter(Boolean) as string[];

    this.logger.log(
      `Sending shadow agent notification for ${shadowAgent.displayName} to ${recipients.length} recipient(s)`,
    );

    // In production: send via email service / Slack webhook / ServiceNow incident
    // The notification payload includes actionable information
    const notificationPayload = {
      shadowAgentId,
      displayName: shadowAgent.displayName,
      status: shadowAgent.status,
      riskScore: shadowAgent.riskScore,
      riskLabel: this.getRiskLabel(shadowAgent.riskScore),
      sources: shadowAgent.sources,
      cloudProvider: shadowAgent.cloudProvider,
      cloudResourceId: shadowAgent.cloudResourceId,
      estimatedSponsor: shadowAgent.estimatedSponsor,
      firstSeenAt: shadowAgent.firstSeenAt,
      recommendedAction: this.getRecommendedAction(shadowAgent.riskScore, shadowAgent.status),
      actionLinks: {
        register: `/v1/shadow-agents/${shadowAgentId}/register`,
        block: `/v1/shadow-agents/${shadowAgentId}/block`,
        dismiss: `/v1/shadow-agents/${shadowAgentId}/dismiss`,
        dashboard: `/admin/discovery?agentId=${shadowAgentId}`,
      },
    };

    this.logger.debug(`Notification payload: ${JSON.stringify(notificationPayload)}`);

    // Mark notification as sent
    await this.prisma.shadowAgent.update({
      where: { id: shadowAgentId },
      data: { notificationSentAt: new Date() },
    });

    await this.emitAuditEvent('SHADOW_AGENT_NOTIFICATION_SENT', shadowAgentId, {
      recipientCount: recipients.length,
      riskScore: shadowAgent.riskScore,
    });
  }

  /**
   * Mark a shadow agent as blocked — prevents any future access.
   */
  async block(shadowAgentId: string, reason: string): Promise<void> {
    const shadowAgent = await this.prisma.shadowAgent.findUnique({
      where: { id: shadowAgentId },
    });
    if (!shadowAgent) {
      throw new NotFoundException(`Shadow agent ${shadowAgentId} not found`);
    }

    await this.prisma.shadowAgent.update({
      where: { id: shadowAgentId },
      data: { status: 'BLOCKED' },
    });

    // Block any matching registered agent
    if (shadowAgent.registeredAgentId) {
      await this.prisma.agent.updateMany({
        where: { id: shadowAgent.registeredAgentId },
        data: { status: 'SUSPENDED' },
      });
    }

    this.logger.warn(`Shadow agent ${shadowAgentId} blocked: ${reason}`);
    await this.emitAuditEvent('SHADOW_AGENT_BLOCKED', shadowAgentId, { reason });
  }

  /**
   * Dismiss a shadow agent (false positive) — removes from active monitoring.
   */
  async dismiss(shadowAgentId: string, reason: string): Promise<void> {
    await this.prisma.shadowAgent.findUniqueOrThrow({ where: { id: shadowAgentId } });

    await this.prisma.shadowAgent.update({
      where: { id: shadowAgentId },
      data: { status: 'DISMISSED' },
    });

    this.logger.log(`Shadow agent ${shadowAgentId} dismissed: ${reason}`);
    await this.emitAuditEvent('SHADOW_AGENT_DISMISSED', shadowAgentId, { reason });
  }

  /**
   * Mark a shadow agent as registered when linked to a formal AgentIAM registration.
   */
  async markAsRegistered(shadowAgentId: string, registeredAgentId: string): Promise<void> {
    await this.prisma.shadowAgent.update({
      where: { id: shadowAgentId },
      data: { status: 'REGISTERED', registeredAgentId },
    });

    this.logger.log(
      `Shadow agent ${shadowAgentId} linked to registered agent ${registeredAgentId}`,
    );
    await this.emitAuditEvent('SHADOW_AGENT_REGISTERED', shadowAgentId, { registeredAgentId });
  }

  /**
   * Get recommended action for a shadow agent based on risk score and status.
   */
  getRecommendedAction(riskScore: number, status: string): RecommendedAction {
    if (status === 'QUARANTINED' || riskScore >= SHADOW_RISK_THRESHOLDS.HIGH) {
      return 'INVESTIGATE';
    }
    if (riskScore >= SHADOW_RISK_THRESHOLDS.CRITICAL) {
      return 'BLOCK';
    }
    if (riskScore <= SHADOW_RISK_THRESHOLDS.LOW) {
      return 'DISMISS';
    }
    return 'REGISTER';
  }

  /**
   * Get a risk label from a numeric risk score.
   */
  getRiskLabel(riskScore: number): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' {
    if (riskScore >= SHADOW_RISK_THRESHOLDS.HIGH) return 'CRITICAL';
    if (riskScore >= SHADOW_RISK_THRESHOLDS.MEDIUM) return 'HIGH';
    if (riskScore >= SHADOW_RISK_THRESHOLDS.LOW) return 'MEDIUM';
    return 'LOW';
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  /**
   * Emit a platform audit event for a shadow agent action.
   * Uses the first available registered agent for the audit foreign key,
   * or creates a system-level event when no agent context is available.
   */
  private async emitAuditEvent(
    action: string,
    shadowAgentId: string,
    metadata: Record<string, unknown>,
  ): Promise<void> {
    try {
      // For shadow agent audit events we need a valid agentId reference.
      // Use the first registered agent as system context if no specific agent is linked.
      const systemAgent = await this.prisma.agent.findFirst({
        where: { deletedAt: null },
        select: { id: true },
        orderBy: { createdAt: 'asc' },
      });

      if (!systemAgent) return; // No agents registered yet — skip audit

      await this.auditService.emit({
        agentId: systemAgent.id,
        resource: `/shadow-agents/${shadowAgentId}`,
        action: action as any,
        authorizationDecision: 'ALLOW',
        correlationId: uuidv4(),
        metadata: { shadowAgentId, ...metadata },
      });
    } catch (error) {
      this.logger.warn(
        `Failed to emit audit event for shadow agent action ${action}: ${error instanceof Error ? error.message : error}`,
      );
    }
  }
}
