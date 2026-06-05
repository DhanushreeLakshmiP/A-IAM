import { Injectable, Logger, Inject, Optional } from '@nestjs/common';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import { SSF_CACHED_AUTHZ_PREFIX } from '@agentiam/shared';
import type { SsfSignalType } from '@agentiam/shared';
// Sprint 29: DAC CAEP signal adapter
import { DacSignalAggregatorService } from '../dac/dac-signal-aggregator.service';
import type { DacCaepEventType } from '@agentiam/shared';

/**
 * CAEP (Continuous Access Evaluation Profile) Processor — Sprint 13, Task 13.2
 *
 * Processes CAEP signals per OpenID CAEP specification:
 * - session-revoked: terminates agent sessions
 * - token-revoked: invalidates specific tokens
 * - credential-change: handles credential rotation/revocation
 * - risk-level-change: adjusts agent risk posture
 *
 * Acceptance criteria:
 * - CAEP signals received and processed
 * - Subscribers notified
 * - Signal types correctly parsed
 */
@Injectable()
export class CaepProcessorService {
  private readonly logger = new Logger(CaepProcessorService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    // Sprint 29 (Task 29.4): Optional to avoid circular dependency; DacModule loads after SsfModule
    @Optional() private readonly dacSignalAggregator?: DacSignalAggregatorService,
  ) {
    this.logger.log('CAEP processor initialized');
  }

  /**
   * Process a CAEP signal.
   *
   * Sprint 29 (Task 29.4): After each CAEP event is processed, the signal is
   * forwarded to the DAC SignalAggregator so the DAC coordinator can update
   * its access decisions within 1s. DENY returned for revoked sessions.
   */
  async processSignal(
    signalType: SsfSignalType,
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    this.logger.log(`Processing CAEP signal: type=${signalType}, subject=${subjectId}`);

    switch (signalType) {
      case 'session-revoked':
        await this.handleSessionRevoked(subjectId, payload, correlationId);
        break;
      case 'token-revoked':
        await this.handleTokenRevoked(subjectId, payload, correlationId);
        break;
      case 'credential-change':
        await this.handleCredentialChange(subjectId, payload, correlationId);
        break;
      case 'risk-level-change':
        await this.handleRiskLevelChange(subjectId, payload, correlationId);
        break;
      default:
        this.logger.warn(`Unknown CAEP signal type: ${signalType}`);
    }

    // Sprint 29 (Task 29.4): Forward CAEP signal to DAC for real-time decision updates.
    // DAC state must be updated within 1s of CAEP event receipt.
    await this.publishCaepSignalToDac(signalType, subjectId, payload, correlationId);
  }

  /**
   * Forward a processed CAEP event to the DAC Signal Aggregator.
   *
   * Mapping:
   *   session-revoked / token-revoked  → is_revoked=true  → DAC DENY
   *   credential-change (REVOKED)      → is_revoked=true  → DAC DENY
   *   credential-change (ROTATED)      → is_revoked=false → no DAC impact
   *   risk-level-change                → risk_level forwarded → DAC DENY if CRITICAL
   */
  private async publishCaepSignalToDac(
    signalType: SsfSignalType,
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    if (!this.dacSignalAggregator) return;

    try {
      const eventTypeMap: Partial<Record<SsfSignalType, DacCaepEventType>> = {
        'session-revoked': 'session_revoked',
        'token-revoked': 'token_revoked',
        'credential-change': 'credential_change',
        'risk-level-change': 'risk_level_change',
      };

      const dacEventType = eventTypeMap[signalType];
      if (!dacEventType) return;

      const isRevoked =
        signalType === 'session-revoked' ||
        signalType === 'token-revoked' ||
        (signalType === 'credential-change' && payload.changeType === 'REVOKED');

      const riskLevel = payload.currentLevel as 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | undefined;

      await this.dacSignalAggregator.publishCaepSignal({
        type: 'caep-state',
        subject_id: subjectId,
        event_type: dacEventType,
        risk_level: riskLevel,
        is_revoked: isRevoked,
        event_at: Date.now(),
        correlation_id: correlationId,
      });
    } catch (error) {
      // Non-fatal: DAC signal failure does not block CAEP processing
      this.logger.warn(
        `DAC CAEP signal forward failed (non-fatal): ${error instanceof Error ? error.message : error}`,
      );
    }
  }

  // ─── session-revoked ───────────────────────────────────────────────────────

  /**
   * Handle session-revoked CAEP signal.
   *
   * Per FR-11: upon receipt of session-revoked signal, recipients SHALL
   * remediate by terminating sessions.
   */
  private async handleSessionRevoked(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const sessionId = payload.sessionId as string;
    const reason = (payload.reason as string) || 'Session revoked via CAEP signal';

    // Invalidate all cached authorization decisions for this subject
    await this.invalidateCachedAuthzDecisions(subjectId);

    // Mark active sessions as revoked in Redis
    if (sessionId) {
      await this.redis.del(`session:${sessionId}`);
    }
    // Also invalidate all sessions for this subject
    const sessionKeys = await this.redis.keys(`session:${subjectId}:*`);
    if (sessionKeys.length > 0) {
      await this.redis.del(...sessionKeys);
    }

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `caep:session:${sessionId || 'all'}`,
      action: 'SSF_CAEP_SESSION_REVOKED',
      correlationId,
      remediationEvent: reason,
      metadata: {
        signalType: 'session-revoked',
        sessionId,
        subjectId,
        reason,
        initiator: payload.initiator,
        cachedDecisionsInvalidated: true,
      },
    });

    this.logger.log(
      `CAEP session-revoked processed: subject=${subjectId}, session=${sessionId || 'all'}`,
    );
  }

  // ─── token-revoked ─────────────────────────────────────────────────────────

  /**
   * Handle token-revoked CAEP signal.
   *
   * Per FR-11: recipients SHALL discard cached tokens upon revocation signal.
   * "Cached authorization decisions MUST NOT continue to be used after
   * revocation notifications."
   */
  private async handleTokenRevoked(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const tokenFingerprint = payload.tokenFingerprint as string;
    const tokenType = (payload.tokenType as string) || 'access_token';
    const reason = (payload.reason as string) || 'Token revoked via CAEP signal';

    // Remove the specific token from Redis cache
    if (tokenFingerprint) {
      await this.redis.del(`token:${tokenFingerprint}`);
      // Also remove from transaction token cache if applicable
      await this.redis.del(`txn_token:${tokenFingerprint}`);
    }

    // Invalidate ALL cached authorization decisions for this subject
    await this.invalidateCachedAuthzDecisions(subjectId);

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `caep:token:${tokenFingerprint || 'unknown'}`,
      action: 'SSF_CAEP_TOKEN_REVOKED',
      correlationId,
      remediationEvent: reason,
      metadata: {
        signalType: 'token-revoked',
        tokenFingerprint,
        tokenType,
        subjectId,
        reason,
        cachedDecisionsInvalidated: true,
      },
    });

    this.logger.log(
      `CAEP token-revoked processed: subject=${subjectId}, token=${tokenFingerprint || 'unknown'}, type=${tokenType}`,
    );
  }

  // ─── credential-change ─────────────────────────────────────────────────────

  /**
   * Handle credential-change CAEP signal.
   *
   * Handles credential rotation, revocation, and expiry notifications.
   */
  private async handleCredentialChange(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const changeType = (payload.changeType as string) || 'ROTATED';
    const credentialType = (payload.credentialType as string) || 'unknown';
    const previousFingerprint = payload.previousFingerprint as string | undefined;

    // If credential was revoked, update credential status in database
    if (changeType === 'REVOKED' && subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
        select: { id: true },
      });

      if (agent) {
        // Mark credentials as revoked
        await this.prisma.agentCredential.updateMany({
          where: {
            agentId: agent.id,
            status: 'ACTIVE',
            ...(previousFingerprint ? { fingerprint: previousFingerprint } : {}),
          },
          data: {
            status: 'REVOKED',
            revokedAt: new Date(),
          },
        });
      }
    }

    // Invalidate cached auth decisions for any credential change
    await this.invalidateCachedAuthzDecisions(subjectId);

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `caep:credential:${credentialType}`,
      action: 'SSF_CAEP_CREDENTIAL_CHANGE',
      correlationId,
      remediationEvent: `Credential ${changeType.toLowerCase()}: ${credentialType}`,
      metadata: {
        signalType: 'credential-change',
        changeType,
        credentialType,
        previousFingerprint,
        newFingerprint: payload.newFingerprint,
        subjectId,
      },
    });

    this.logger.log(
      `CAEP credential-change processed: subject=${subjectId}, type=${credentialType}, change=${changeType}`,
    );
  }

  // ─── risk-level-change ─────────────────────────────────────────────────────

  /**
   * Handle risk-level-change CAEP signal.
   *
   * Adjusts agent risk posture. If risk increases to HIGH/CRITICAL,
   * the agent may be suspended or require CIBA escalation.
   */
  private async handleRiskLevelChange(
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<void> {
    const previousLevel = payload.previousLevel as string;
    const currentLevel = payload.currentLevel as string;
    const riskFactors = (payload.riskFactors as string[]) || [];

    // If risk level increased to CRITICAL, suspend the agent
    if (currentLevel === 'CRITICAL' && subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
      });

      if (agent && agent.status === 'ACTIVE') {
        await this.prisma.agent.update({
          where: { id: agent.id },
          data: { status: 'SUSPENDED' },
        });

        this.logger.warn(
          `Agent suspended due to CRITICAL risk level: ${subjectId}`,
        );
      }
    }

    // Invalidate cached auth decisions — risk level change affects authorization
    await this.invalidateCachedAuthzDecisions(subjectId);

    const agentId = await this.resolveAgentId(subjectId);
    await this.auditService.emit({
      agentId,
      resource: `caep:risk-level:${subjectId}`,
      action: 'SSF_CAEP_RISK_LEVEL_CHANGE',
      correlationId,
      riskState: currentLevel,
      remediationEvent: `Risk level changed: ${previousLevel} → ${currentLevel}`,
      metadata: {
        signalType: 'risk-level-change',
        previousLevel,
        currentLevel,
        riskFactors,
        subjectId,
        agentSuspended: currentLevel === 'CRITICAL',
      },
    });

    this.logger.log(
      `CAEP risk-level-change processed: subject=${subjectId}, ${previousLevel} → ${currentLevel}`,
    );
  }

  // ─── Helpers ───────────────────────────────────────────────────────────────

  /**
   * Invalidate all cached authorization decisions for a subject.
   *
   * Per FR-11: "Cached authorization decisions MUST NOT continue to be used
   * after revocation notifications."
   */
  private async invalidateCachedAuthzDecisions(subjectId: string): Promise<void> {
    const keys = await this.redis.keys(`${SSF_CACHED_AUTHZ_PREFIX}${subjectId}:*`);
    if (keys.length > 0) {
      await this.redis.del(...keys);
      this.logger.debug(`Invalidated ${keys.length} cached authz decisions for ${subjectId}`);
    }
  }

  /**
   * Resolve agent UUID from SPIFFE ID.
   */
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
