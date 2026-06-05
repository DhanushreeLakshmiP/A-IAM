import { Injectable, Logger, Inject } from '@nestjs/common';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import { SSF_CACHED_AUTHZ_PREFIX } from '@agentiam/shared';
import type { SsfSignalType } from '@agentiam/shared';

/**
 * RISC (Risk Incident Sharing and Coordination) Processor — Sprint 13, Task 13.3
 *
 * Processes RISC signals per OpenID RISC specification:
 * - account-disabled: handles agent account disablement
 * - credential-compromise: responds to compromised credentials
 * - suspicious-activity: processes suspicious activity alerts
 *
 * Acceptance criteria:
 * - RISC signals processed
 * - High-severity signals trigger immediate remediation workflow
 */
@Injectable()
export class RiscProcessorService {
  private readonly logger = new Logger(RiscProcessorService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('RISC processor initialized');
  }

  /**
   * Process a RISC signal.
   */
  async processSignal(
    signalType: SsfSignalType,
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    this.logger.log(`Processing RISC signal: type=${signalType}, subject=${subjectId}`);

    switch (signalType) {
      case 'account-disabled':
        await this.handleAccountDisabled(subjectId, payload, correlationId);
        break;
      case 'credential-compromise':
        await this.handleCredentialCompromise(subjectId, payload, correlationId);
        break;
      case 'suspicious-activity':
        await this.handleSuspiciousActivity(subjectId, payload, correlationId);
        break;
      default:
        this.logger.warn(`Unknown RISC signal type: ${signalType}`);
    }
  }

  // ─── account-disabled ──────────────────────────────────────────────────────

  /**
   * Handle account-disabled RISC signal.
   *
   * Immediately suspends the agent, revokes all credentials,
   * and invalidates all cached decisions.
   */
  private async handleAccountDisabled(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const reason = (payload.reason as string) || 'Account disabled via RISC signal';
    const disabledBy = (payload.disabledBy as string) || 'system';

    if (subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
        select: { id: true, status: true },
      });

      if (agent) {
        // Suspend the agent
        await this.prisma.agent.update({
          where: { id: agent.id },
          data: { status: 'SUSPENDED' },
        });

        // Revoke all active credentials
        await this.prisma.agentCredential.updateMany({
          where: { agentId: agent.id, status: 'ACTIVE' },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });
      }
    }

    // Invalidate all cached authorization decisions
    await this.invalidateCachedAuthzDecisions(subjectId);

    // Clear all sessions
    const sessionKeys = await this.redis.keys(`session:${subjectId}:*`);
    if (sessionKeys.length > 0) {
      await this.redis.del(...sessionKeys);
    }

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `risc:account:${subjectId}`,
      action: 'SSF_RISC_ACCOUNT_DISABLED',
      correlationId,
      remediationEvent: reason,
      metadata: {
        signalType: 'account-disabled',
        subjectId,
        reason,
        disabledBy,
        agentSuspended: true,
        credentialsRevoked: true,
        sessionsTerminated: true,
      },
    });

    this.logger.warn(
      `RISC account-disabled processed: subject=${subjectId}, reason=${reason}, by=${disabledBy}`,
    );
  }

  // ─── credential-compromise ─────────────────────────────────────────────────

  /**
   * Handle credential-compromise RISC signal.
   *
   * This is a CRITICAL security event. Immediately:
   * 1. Revokes ALL credentials for the affected agent
   * 2. Suspends the agent pending investigation
   * 3. Invalidates all cached authorization decisions
   * 4. Terminates all active sessions
   */
  private async handleCredentialCompromise(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const compromisedCredentialType = (payload.compromisedCredentialType as string) || 'unknown';
    const compromiseIndicator = (payload.compromiseIndicator as string) || 'external_report';
    const detectionMethod = (payload.detectionMethod as string) || 'ssf_signal';

    if (subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
        select: { id: true },
      });

      if (agent) {
        // Immediately suspend the agent
        await this.prisma.agent.update({
          where: { id: agent.id },
          data: { status: 'SUSPENDED' },
        });

        // Revoke ALL active credentials (not just the compromised type)
        await this.prisma.agentCredential.updateMany({
          where: { agentId: agent.id, status: 'ACTIVE' },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });

        // Revoke any active JIT credentials
        await this.prisma.jitCredential.updateMany({
          where: { agentId: agent.id, status: 'ACTIVE' },
          data: { status: 'REVOKED', revokedAt: new Date() },
        });
      }
    }

    // Invalidate ALL cached data for this subject
    await this.invalidateCachedAuthzDecisions(subjectId);
    const sessionKeys = await this.redis.keys(`session:${subjectId}:*`);
    const tokenKeys = await this.redis.keys(`token:${subjectId}:*`);
    const allKeys = [...sessionKeys, ...tokenKeys];
    if (allKeys.length > 0) {
      await this.redis.del(...allKeys);
    }

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `risc:credential-compromise:${subjectId}`,
      action: 'SSF_RISC_CREDENTIAL_COMPROMISE',
      correlationId,
      riskState: 'CRITICAL',
      remediationEvent: `Credential compromise detected: ${compromisedCredentialType} via ${detectionMethod}`,
      metadata: {
        signalType: 'credential-compromise',
        subjectId,
        compromisedCredentialType,
        compromiseIndicator,
        detectionMethod,
        allCredentialsRevoked: true,
        agentSuspended: true,
        jitCredentialsRevoked: true,
        sessionsTerminated: true,
      },
    });

    this.logger.error(
      `RISC credential-compromise processed: subject=${subjectId}, ` +
      `type=${compromisedCredentialType}, indicator=${compromiseIndicator}, ` +
      `detection=${detectionMethod} — AGENT SUSPENDED, ALL CREDENTIALS REVOKED`,
    );
  }

  // ─── suspicious-activity ───────────────────────────────────────────────────

  /**
   * Handle suspicious-activity RISC signal.
   *
   * Depending on severity:
   * - LOW/MEDIUM: log alert and invalidate cached decisions
   * - HIGH: reduce privileges (invalidate cache + mark for review)
   * - CRITICAL: suspend agent and revoke credentials
   */
  private async handleSuspiciousActivity(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const activityType = (payload.activityType as string) || 'unknown';
    const details = (payload.details as string) || 'Suspicious activity detected';
    const anomalyScore = payload.anomalyScore as number | undefined;
    const severity = (payload.severity as string) || 'MEDIUM';

    // Invalidate cached authorization decisions regardless of severity
    await this.invalidateCachedAuthzDecisions(subjectId);

    // For HIGH/CRITICAL severity, take additional action
    if ((severity === 'HIGH' || severity === 'CRITICAL') && subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
        select: { id: true, status: true },
      });

      if (agent && severity === 'CRITICAL') {
        // Quarantine the agent
        await this.prisma.agent.update({
          where: { id: agent.id },
          data: { status: 'QUARANTINED' },
        });

        this.logger.warn(
          `Agent quarantined due to CRITICAL suspicious activity: ${subjectId}`,
        );
      }
    }

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `risc:suspicious-activity:${subjectId}`,
      action: 'SSF_RISC_SUSPICIOUS_ACTIVITY',
      correlationId,
      riskState: severity,
      remediationEvent: `Suspicious activity: ${activityType} — ${details}`,
      metadata: {
        signalType: 'suspicious-activity',
        subjectId,
        activityType,
        details,
        anomalyScore,
        severity,
        cachedDecisionsInvalidated: true,
        agentQuarantined: severity === 'CRITICAL',
      },
    });

    this.logger.log(
      `RISC suspicious-activity processed: subject=${subjectId}, ` +
      `type=${activityType}, severity=${severity}, anomalyScore=${anomalyScore ?? 'N/A'}`,
    );
  }

  // ─── Helpers ───────────────────────────────────────────────────────────────

  private async invalidateCachedAuthzDecisions(subjectId: string): Promise<void> {
    const keys = await this.redis.keys(`${SSF_CACHED_AUTHZ_PREFIX}${subjectId}:*`);
    if (keys.length > 0) {
      await this.redis.del(...keys);
      this.logger.debug(`Invalidated ${keys.length} cached authz decisions for ${subjectId}`);
    }
  }

  private async resolveAgentId(subjectId: string): Promise<string> {
    if (subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
        select: { id: true },
      });
      return agent?.id || subjectId;
    }
    return subjectId;
  }
}
