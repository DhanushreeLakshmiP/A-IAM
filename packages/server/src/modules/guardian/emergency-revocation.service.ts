import { Injectable, Logger, Inject, NotFoundException, BadRequestException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SsfHubService } from '../ssf/ssf-hub.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  REVOCATION_TARGET_LATENCY_MS,
  REVOCATION_PREFIX,
  REVOCATION_PUBSUB_CHANNEL,
} from '@agentiam/shared';
import type {
  EmergencyRevocationRequest,
  EmergencyRevocationResult,
  RevocationAction,
  RevocationScope,
  RevocationReason,
} from '@agentiam/shared';

/**
 * Emergency Revocation Service — Sprint 16, Task 16.6
 *
 * Implements the instant kill-switch for agent identities:
 * - Revokes all active credentials
 * - Terminates all active sessions (cached authorization decisions)
 * - Revokes JIT credentials via Vault lease revocation
 * - Terminates active delegation chains
 * - Propagates SSF CREDENTIAL_COMPROMISE signal globally
 * - Optionally suspends the agent in the registry
 *
 * Per FR-4 (AIMS Layer 4) / Sprint 16 Task 16.6:
 * "Instant kill-switch for any agent identity — revokes all credentials,
 * terminates sessions, propagates SSF signals globally."
 *
 * Acceptance criteria:
 * - Revocation completes < 30s
 * - All downstream systems receive SSF signal
 * - Agent access fully terminated
 */
@Injectable()
export class EmergencyRevocationService {
  private readonly logger = new Logger(EmergencyRevocationService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly ssfHub: SsfHubService,
  ) {}

  /**
   * Execute emergency revocation for an agent.
   *
   * Performs all revocation actions in parallel where possible to minimize latency.
   * All actions are recorded in the RevocationEvent table for audit purposes.
   */
  async executeRevocation(request: EmergencyRevocationRequest): Promise<EmergencyRevocationResult> {
    const startTime = Date.now();
    const revocationId = uuidv4();
    const correlationId = request.correlationId || uuidv4();

    this.logger.warn(
      `Emergency revocation initiated: agentIdentifier=${request.agentIdentifier}, ` +
      `scope=${request.scope}, reason=${request.reason}, revocationId=${revocationId}`,
    );

    // 1. Resolve agent record
    const agent = await this.resolveAgent(request.agentIdentifier);
    if (!agent) {
      throw new NotFoundException(`Agent not found: ${request.agentIdentifier}`);
    }

    // 2. Create revocation event record (IN_PROGRESS)
    const revocationEvent = await this.prisma.revocationEvent.create({
      data: {
        id: revocationId,
        agentSpiffeId: agent.spiffeId,
        agentId: agent.id,
        scope: request.scope,
        reason: request.reason,
        justification: request.justification,
        status: 'IN_PROGRESS',
        guardianAgentId: request.guardianAgentId || null,
        correlationId,
      },
    });

    // 3. Execute revocation actions
    const actions: RevocationAction[] = [];
    let credentialsRevoked = 0;
    let sessionsTerminated = 0;
    let jitCredentialsRevoked = 0;
    let delegationChainsTerminated = 0;
    let ssfSignalPropagated = false;

    try {
      // ─── Revoke Credentials (always) ───────────────────────────────────────
      const credResult = await this.revokeCredentials(agent.id, agent.spiffeId, correlationId);
      actions.push(credResult.action);
      credentialsRevoked = credResult.count;

      // ─── Terminate Sessions (SESSIONS or ALL scope) ─────────────────────────
      if (request.scope === 'SESSIONS' || request.scope === 'ALL') {
        const sessionResult = await this.terminateSessions(agent.id, agent.spiffeId, correlationId);
        actions.push(sessionResult.action);
        sessionsTerminated = sessionResult.count;
      }

      // ─── Revoke JIT Credentials (ALL scope) ────────────────────────────────
      if (request.scope === 'ALL') {
        const jitResult = await this.revokeJitCredentials(agent.id, agent.spiffeId, correlationId);
        actions.push(jitResult.action);
        jitCredentialsRevoked = jitResult.count;

        const delegationResult = await this.terminateDelegationChains(agent.spiffeId, correlationId);
        actions.push(delegationResult.action);
        delegationChainsTerminated = delegationResult.count;
      }

      // ─── Propagate SSF Signal ────────────────────────────────────────────────
      const ssfResult = await this.propagateSsfSignal(
        agent.spiffeId, request.reason, request.justification, correlationId,
      );
      actions.push(ssfResult.action);
      ssfSignalPropagated = ssfResult.success;

      // ─── Suspend Agent (if requested) ───────────────────────────────────────
      if (request.suspendAgent !== false) {
        const suspendResult = await this.suspendAgent(agent.id, agent.spiffeId, correlationId);
        actions.push(suspendResult.action);
      }

      // ─── Cache revocation in Redis for fast downstream lookup ──────────────
      await this.redis.setex(
        `${REVOCATION_PREFIX}${agent.spiffeId}`,
        3600,
        JSON.stringify({
          revocationId,
          agentSpiffeId: agent.spiffeId,
          reason: request.reason,
          scope: request.scope,
          revokedAt: new Date().toISOString(),
        }),
      );

      // ─── Publish to Redis pub/sub for real-time notification ──────────────
      await this.redis.publish(
        REVOCATION_PUBSUB_CHANNEL,
        JSON.stringify({
          revocationId,
          agentSpiffeId: agent.spiffeId,
          reason: request.reason,
          scope: request.scope,
          correlationId,
        }),
      );

    } catch (error) {
      this.logger.error(
        `Emergency revocation error: revocationId=${revocationId}, error=${error instanceof Error ? error.message : error}`,
      );
      actions.push({
        action: 'REVOCATION_ERROR',
        success: false,
        details: error instanceof Error ? error.message : String(error),
        completedAt: new Date(),
      });
    }

    const latencyMs = Date.now() - startTime;
    const withinTarget = latencyMs <= REVOCATION_TARGET_LATENCY_MS;
    const status = actions.every(a => a.success) ? 'COMPLETED' : 'FAILED';

    // 4. Update revocation event record
    await this.prisma.revocationEvent.update({
      where: { id: revocationId },
      data: {
        status,
        actionsPerformed: actions as any,
        credentialsRevoked,
        sessionsTerminated,
        jitCredentialsRevoked,
        delegationChainsTerminated,
        ssfSignalPropagated,
        latencyMs,
        completedAt: new Date(),
      },
    });

    // 5. Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: `agent:${agent.spiffeId}`,
      action: status === 'COMPLETED' ? 'EMERGENCY_REVOCATION_COMPLETED' : 'EMERGENCY_REVOCATION_FAILED',
      correlationId,
      riskState: 'CRITICAL',
      remediationEvent: `Emergency revocation (${request.reason}): ${request.justification}`,
      metadata: {
        revocationId,
        scope: request.scope,
        reason: request.reason,
        credentialsRevoked,
        sessionsTerminated,
        jitCredentialsRevoked,
        delegationChainsTerminated,
        ssfSignalPropagated,
        latencyMs,
        withinTarget,
        guardianAgentId: request.guardianAgentId,
      },
    });

    if (!withinTarget) {
      this.logger.warn(
        `Emergency revocation exceeded target: ${latencyMs}ms > ${REVOCATION_TARGET_LATENCY_MS}ms for agent ${agent.spiffeId}`,
      );
    } else {
      this.logger.log(
        `Emergency revocation completed in ${latencyMs}ms for agent ${agent.spiffeId} (target: ${REVOCATION_TARGET_LATENCY_MS}ms)`,
      );
    }

    return {
      revocationId,
      agentSpiffeId: agent.spiffeId,
      agentId: agent.id,
      status: status as 'COMPLETED' | 'FAILED',
      scope: request.scope,
      actionsPerformed: actions,
      credentialsRevoked,
      sessionsTerminated,
      jitCredentialsRevoked,
      delegationChainsTerminated,
      ssfSignalPropagated,
      latencyMs,
      withinTargetLatency: withinTarget,
      correlationId,
      initiatedAt: revocationEvent.initiatedAt,
      completedAt: new Date(),
    };
  }

  /**
   * Get revocation history for an agent.
   */
  async getRevocationHistory(params: {
    agentSpiffeId?: string;
    status?: string;
    startDate?: Date;
    endDate?: Date;
    page?: number;
    limit?: number;
  }) {
    const { page = 1, limit = 20 } = params;

    const where: Record<string, unknown> = {
      ...(params.agentSpiffeId && { agentSpiffeId: params.agentSpiffeId }),
      ...(params.status && { status: params.status }),
      ...((params.startDate || params.endDate) && {
        initiatedAt: {
          ...(params.startDate && { gte: params.startDate }),
          ...(params.endDate && { lte: params.endDate }),
        },
      }),
    };

    const [events, total] = await Promise.all([
      this.prisma.revocationEvent.findMany({
        where,
        orderBy: { initiatedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.revocationEvent.count({ where }),
    ]);

    return {
      data: events,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Check if an agent is currently revoked (cached lookup).
   */
  async isRevoked(agentSpiffeId: string): Promise<boolean> {
    const cached = await this.redis.get(`${REVOCATION_PREFIX}${agentSpiffeId}`);
    return cached !== null;
  }

  // ─── Private: Revocation Actions ──────────────────────────────────────────

  private async revokeCredentials(
    agentId: string,
    agentSpiffeId: string,
    correlationId: string,
  ): Promise<{ action: RevocationAction; count: number }> {
    try {
      const result = await this.prisma.agentCredential.updateMany({
        where: { agentId, status: 'ACTIVE' },
        data: {
          status: 'REVOKED',
          revokedAt: new Date(),
        },
      });

      await this.auditService.emit({
        agentId,
        resource: `credentials:${agentSpiffeId}`,
        action: 'CREDENTIAL_REVOKED',
        correlationId,
        riskState: 'CRITICAL',
        remediationEvent: 'Emergency revocation — all credentials revoked',
        metadata: { credentialsRevoked: result.count, emergencyRevocation: true },
      });

      return {
        action: {
          action: 'REVOKE_CREDENTIALS',
          success: true,
          details: `Revoked ${result.count} active credentials`,
          completedAt: new Date(),
        },
        count: result.count,
      };
    } catch (error) {
      return {
        action: {
          action: 'REVOKE_CREDENTIALS',
          success: false,
          details: error instanceof Error ? error.message : String(error),
          completedAt: new Date(),
        },
        count: 0,
      };
    }
  }

  private async terminateSessions(
    agentId: string,
    agentSpiffeId: string,
    correlationId: string,
  ): Promise<{ action: RevocationAction; count: number }> {
    try {
      // Invalidate cached authorization decisions via Redis pattern delete
      const cachedAuthzKeys = await this.redis.keys(`cached_authz:${agentSpiffeId}*`);
      let deletedCount = 0;
      if (cachedAuthzKeys.length > 0) {
        deletedCount = await this.redis.del(...cachedAuthzKeys);
      }

      // Also delete any cached tokens
      const tokenKeys = await this.redis.keys(`*${agentSpiffeId}*token*`);
      if (tokenKeys.length > 0) {
        deletedCount += await this.redis.del(...tokenKeys);
      }

      return {
        action: {
          action: 'TERMINATE_SESSIONS',
          success: true,
          details: `Terminated ${deletedCount} cached sessions and authorization decisions`,
          completedAt: new Date(),
        },
        count: deletedCount,
      };
    } catch (error) {
      return {
        action: {
          action: 'TERMINATE_SESSIONS',
          success: false,
          details: error instanceof Error ? error.message : String(error),
          completedAt: new Date(),
        },
        count: 0,
      };
    }
  }

  private async revokeJitCredentials(
    agentId: string,
    agentSpiffeId: string,
    correlationId: string,
  ): Promise<{ action: RevocationAction; count: number }> {
    try {
      const result = await this.prisma.jitCredential.updateMany({
        where: { agentId, status: 'ACTIVE' },
        data: {
          status: 'REVOKED',
          revokedAt: new Date(),
        },
      });

      return {
        action: {
          action: 'REVOKE_JIT_CREDENTIALS',
          success: true,
          details: `Revoked ${result.count} active JIT credentials`,
          completedAt: new Date(),
        },
        count: result.count,
      };
    } catch (error) {
      return {
        action: {
          action: 'REVOKE_JIT_CREDENTIALS',
          success: false,
          details: error instanceof Error ? error.message : String(error),
          completedAt: new Date(),
        },
        count: 0,
      };
    }
  }

  private async terminateDelegationChains(
    agentSpiffeId: string,
    correlationId: string,
  ): Promise<{ action: RevocationAction; count: number }> {
    try {
      // Terminate chains where this agent is either delegator or delegatee
      const result = await this.prisma.delegationChain.updateMany({
        where: {
          OR: [{ delegatorId: agentSpiffeId }, { delegateeId: agentSpiffeId }],
          isActive: true,
        },
        data: { isActive: false },
      });

      return {
        action: {
          action: 'TERMINATE_DELEGATION_CHAINS',
          success: true,
          details: `Terminated ${result.count} active delegation chains`,
          completedAt: new Date(),
        },
        count: result.count,
      };
    } catch (error) {
      return {
        action: {
          action: 'TERMINATE_DELEGATION_CHAINS',
          success: false,
          details: error instanceof Error ? error.message : String(error),
          completedAt: new Date(),
        },
        count: 0,
      };
    }
  }

  private async propagateSsfSignal(
    agentSpiffeId: string,
    reason: RevocationReason,
    justification: string,
    correlationId: string,
  ): Promise<{ action: RevocationAction; success: boolean }> {
    try {
      await this.ssfHub.publishEvent({
        signalType: 'credential-compromise',
        severity: 'CRITICAL',
        subjectId: agentSpiffeId,
        subjectType: 'agent',
        payload: {
          reason,
          justification,
          emergencyRevocation: true,
          correlationId,
        },
        correlationId,
      });

      return {
        action: {
          action: 'PROPAGATE_SSF_SIGNAL',
          success: true,
          details: 'SSF CREDENTIAL_COMPROMISE signal propagated to all subscribers',
          completedAt: new Date(),
        },
        success: true,
      };
    } catch (error) {
      return {
        action: {
          action: 'PROPAGATE_SSF_SIGNAL',
          success: false,
          details: error instanceof Error ? error.message : String(error),
          completedAt: new Date(),
        },
        success: false,
      };
    }
  }

  private async suspendAgent(
    agentId: string,
    agentSpiffeId: string,
    correlationId: string,
  ): Promise<{ action: RevocationAction }> {
    try {
      await this.prisma.agent.update({
        where: { id: agentId, deletedAt: null },
        data: { status: 'SUSPENDED' },
      });

      await this.auditService.emit({
        agentId,
        resource: `agent:${agentSpiffeId}`,
        action: 'AGENT_SUSPENDED',
        correlationId,
        riskState: 'CRITICAL',
        remediationEvent: 'Agent suspended via emergency revocation',
        metadata: { emergencyRevocation: true },
      });

      return {
        action: {
          action: 'SUSPEND_AGENT',
          success: true,
          details: 'Agent suspended in registry — all future access denied',
          completedAt: new Date(),
        },
      };
    } catch (error) {
      return {
        action: {
          action: 'SUSPEND_AGENT',
          success: false,
          details: error instanceof Error ? error.message : String(error),
          completedAt: new Date(),
        },
      };
    }
  }

  private async resolveAgent(agentIdentifier: string) {
    if (agentIdentifier.startsWith('spiffe://')) {
      return this.prisma.agent.findUnique({
        where: { spiffeId: agentIdentifier, deletedAt: null },
        select: { id: true, spiffeId: true, name: true, status: true },
      });
    }
    return this.prisma.agent.findUnique({
      where: { id: agentIdentifier, deletedAt: null },
      select: { id: true, spiffeId: true, name: true, status: true },
    });
  }
}
