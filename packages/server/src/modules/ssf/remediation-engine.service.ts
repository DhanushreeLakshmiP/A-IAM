import { Injectable, Logger, Inject } from '@nestjs/common';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import { SSF_CACHED_AUTHZ_PREFIX, SSF_REMEDIATION_TARGET_MS } from '@agentiam/shared';
import type {
  SsfSignalType,
  SsfSeverity,
  RemediationActionType,
  RemediationPlan,
  RemediationResult,
  RemediationExecution,
} from '@agentiam/shared';

/**
 * Remediation Engine — Sprint 13, Task 13.4
 *
 * Executes automatic access attenuation in response to SSF signals:
 * - Terminate sessions
 * - Discard cached tokens
 * - Reduce privileges
 * - Re-run policy evaluation
 * - Revoke credentials
 * - Suspend/quarantine agents
 *
 * Per FR-11: "Upon receipt of relevant signals, recipients SHALL remediate by
 * attenuating access: terminating sessions, discarding cached tokens,
 * re-acquiring tokens, reducing privileges, or re-running policy evaluation."
 *
 * Acceptance criteria:
 * - Remediation actions execute within < 30s of signal receipt
 * - Cached tokens invalidated
 * - Sessions terminated
 */
@Injectable()
export class RemediationEngineService {
  private readonly logger = new Logger(RemediationEngineService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('Remediation engine initialized');
  }

  /**
   * Determine remediation actions based on signal type and severity.
   *
   * Returns an ordered list of actions to execute. More severe signals
   * trigger more aggressive remediation.
   */
  determineActions(signalType: SsfSignalType, severity: SsfSeverity): RemediationActionType[] {
    const actions: RemediationActionType[] = [];

    // All signals invalidate cached authorization decisions
    actions.push('DISCARD_CACHED_TOKENS');
    actions.push('RERUN_POLICY_EVALUATION');

    switch (signalType) {
      case 'session-revoked':
        actions.push('TERMINATE_SESSIONS');
        break;

      case 'token-revoked':
        actions.push('TERMINATE_SESSIONS');
        break;

      case 'credential-change':
        if (severity === 'HIGH' || severity === 'CRITICAL') {
          actions.push('REVOKE_CREDENTIALS');
          actions.push('TERMINATE_SESSIONS');
        }
        break;

      case 'risk-level-change':
        actions.push('REDUCE_PRIVILEGES');
        if (severity === 'CRITICAL') {
          actions.push('SUSPEND_AGENT');
          actions.push('TERMINATE_SESSIONS');
          actions.push('REVOKE_CREDENTIALS');
        }
        break;

      case 'account-disabled':
        actions.push('SUSPEND_AGENT');
        actions.push('REVOKE_CREDENTIALS');
        actions.push('TERMINATE_SESSIONS');
        break;

      case 'credential-compromise':
        actions.push('REVOKE_CREDENTIALS');
        actions.push('SUSPEND_AGENT');
        actions.push('TERMINATE_SESSIONS');
        break;

      case 'suspicious-activity':
        actions.push('REDUCE_PRIVILEGES');
        if (severity === 'CRITICAL') {
          actions.push('QUARANTINE_AGENT');
          actions.push('TERMINATE_SESSIONS');
        }
        break;
    }

    // Deduplicate while preserving order
    return [...new Set(actions)];
  }

  /**
   * Execute a remediation plan.
   *
   * Executes each action in order. Individual action failures do not
   * prevent other actions from executing (fail-open for remediation steps).
   */
  async executeRemediation(plan: RemediationPlan): Promise<RemediationExecution> {
    const startedAt = new Date();
    const startTime = Date.now();
    const results: RemediationResult[] = [];

    this.logger.log(
      `Remediation started: signal=${plan.signalType}, severity=${plan.severity}, ` +
      `subject=${plan.subjectId}, actions=${plan.actions.join(',')}`,
    );

    // Emit remediation started audit event
    const agentId = await this.resolveAgentId(plan.subjectId);
    await this.auditService.emit({
      agentId,
      resource: `ssf:remediation:${plan.subjectId}`,
      action: 'SSF_REMEDIATION_STARTED',
      correlationId: plan.correlationId,
      riskState: plan.severity,
      metadata: {
        signalType: plan.signalType,
        severity: plan.severity,
        plannedActions: plan.actions,
      },
    });

    // Execute each action
    for (const actionType of plan.actions) {
      const result = await this.executeAction(actionType, plan.subjectId, plan.correlationId);
      results.push(result);
    }

    const completedAt = new Date();
    const latencyMs = Date.now() - startTime;
    const overallSuccess = results.every((r) => r.success);

    // Persist remediation record
    await this.prisma.ssfRemediation.create({
      data: {
        eventId: plan.correlationId, // Use correlationId as link to SSF event
        subjectId: plan.subjectId,
        signalType: plan.signalType,
        actionsExecuted: results as any,
        success: overallSuccess,
        latencyMs,
        correlationId: plan.correlationId,
        startedAt,
        completedAt,
      },
    });

    // Emit completion audit event
    await this.auditService.emit({
      agentId,
      resource: `ssf:remediation:${plan.subjectId}`,
      action: overallSuccess ? 'SSF_REMEDIATION_COMPLETED' : 'SSF_REMEDIATION_FAILED',
      correlationId: plan.correlationId,
      riskState: plan.severity,
      remediationEvent: overallSuccess
        ? `Remediation completed in ${latencyMs}ms`
        : `Remediation partially failed in ${latencyMs}ms`,
      metadata: {
        signalType: plan.signalType,
        severity: plan.severity,
        actionsExecuted: results.length,
        actionsSucceeded: results.filter((r) => r.success).length,
        actionsFailed: results.filter((r) => !r.success).length,
        latencyMs,
        withinTarget: latencyMs <= SSF_REMEDIATION_TARGET_MS,
      },
    });

    if (latencyMs > SSF_REMEDIATION_TARGET_MS) {
      this.logger.warn(
        `Remediation exceeded target: ${latencyMs}ms > ${SSF_REMEDIATION_TARGET_MS}ms`,
      );
    }

    this.logger.log(
      `Remediation completed: subject=${plan.subjectId}, success=${overallSuccess}, ` +
      `latency=${latencyMs}ms, actions=${results.length} (${results.filter((r) => r.success).length} ok)`,
    );

    return { plan, results, startedAt, completedAt, overallSuccess, latencyMs };
  }

  /**
   * Get remediation history for a subject.
   */
  async getRemediationHistory(subjectId: string, limit = 20) {
    return this.prisma.ssfRemediation.findMany({
      where: { subjectId },
      orderBy: { startedAt: 'desc' },
      take: limit,
    });
  }

  // ─── Individual Remediation Actions ────────────────────────────────────────

  private async executeAction(
    actionType: RemediationActionType,
    subjectId: string,
    correlationId: string,
  ): Promise<RemediationResult> {
    const executedAt = new Date();

    try {
      switch (actionType) {
        case 'TERMINATE_SESSIONS':
          return await this.terminateSessions(subjectId, executedAt);

        case 'DISCARD_CACHED_TOKENS':
          return await this.discardCachedTokens(subjectId, executedAt);

        case 'REDUCE_PRIVILEGES':
          return await this.reducePrivileges(subjectId, executedAt);

        case 'RERUN_POLICY_EVALUATION':
          return await this.rerunPolicyEvaluation(subjectId, executedAt);

        case 'REVOKE_CREDENTIALS':
          return await this.revokeCredentials(subjectId, executedAt);

        case 'SUSPEND_AGENT':
          return await this.suspendAgent(subjectId, executedAt);

        case 'QUARANTINE_AGENT':
          return await this.quarantineAgent(subjectId, executedAt);

        default:
          return {
            actionType,
            success: false,
            targetId: subjectId,
            details: `Unknown remediation action: ${actionType}`,
            executedAt,
          };
      }
    } catch (error) {
      this.logger.error(
        `Remediation action failed: action=${actionType}, subject=${subjectId}, ` +
        `error=${error instanceof Error ? error.message : error}`,
      );

      return {
        actionType,
        success: false,
        targetId: subjectId,
        details: `Action failed: ${error instanceof Error ? error.message : 'Unknown error'}`,
        executedAt,
      };
    }
  }

  /**
   * Terminate all active sessions for the subject.
   */
  private async terminateSessions(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    const sessionKeys = await this.redis.keys(`session:${subjectId}:*`);
    if (sessionKeys.length > 0) {
      await this.redis.del(...sessionKeys);
    }

    return {
      actionType: 'TERMINATE_SESSIONS',
      success: true,
      targetId: subjectId,
      details: `Terminated ${sessionKeys.length} sessions`,
      executedAt,
    };
  }

  /**
   * Discard all cached tokens and authorization decisions.
   *
   * Per FR-11: "Cached authorization decisions MUST NOT continue to be used
   * after revocation notifications."
   */
  private async discardCachedTokens(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    let discarded = 0;

    // Invalidate cached authorization decisions
    const authzKeys = await this.redis.keys(`${SSF_CACHED_AUTHZ_PREFIX}${subjectId}:*`);
    if (authzKeys.length > 0) {
      await this.redis.del(...authzKeys);
      discarded += authzKeys.length;
    }

    // Invalidate cached tokens
    const tokenKeys = await this.redis.keys(`token:${subjectId}:*`);
    if (tokenKeys.length > 0) {
      await this.redis.del(...tokenKeys);
      discarded += tokenKeys.length;
    }

    // Invalidate transaction tokens
    const txnKeys = await this.redis.keys(`txn_token:${subjectId}:*`);
    if (txnKeys.length > 0) {
      await this.redis.del(...txnKeys);
      discarded += txnKeys.length;
    }

    return {
      actionType: 'DISCARD_CACHED_TOKENS',
      success: true,
      targetId: subjectId,
      details: `Discarded ${discarded} cached tokens/decisions`,
      executedAt,
    };
  }

  /**
   * Reduce privileges by downgrading the agent's autonomy level.
   */
  private async reducePrivileges(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    if (!subjectId.startsWith('spiffe://')) {
      return {
        actionType: 'REDUCE_PRIVILEGES',
        success: true,
        targetId: subjectId,
        details: 'Non-SPIFFE subject — cached decisions invalidated only',
        executedAt,
      };
    }

    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: subjectId, deletedAt: null },
    });

    if (!agent) {
      return {
        actionType: 'REDUCE_PRIVILEGES',
        success: false,
        targetId: subjectId,
        details: 'Agent not found',
        executedAt,
      };
    }

    // Downgrade autonomy level one step
    const downgradeMap: Record<string, string> = {
      FULLY_AUTONOMOUS: 'SEMI_AUTONOMOUS',
      SEMI_AUTONOMOUS: 'HUMAN_APPROVED',
      HUMAN_APPROVED: 'OBSERVATION_ONLY',
      OBSERVATION_ONLY: 'OBSERVATION_ONLY',
    };

    const newLevel = downgradeMap[agent.autonomyLevel] || 'OBSERVATION_ONLY';
    const previousLevel = agent.autonomyLevel;

    if (newLevel !== previousLevel) {
      await this.prisma.agent.update({
        where: { id: agent.id },
        data: { autonomyLevel: newLevel as any },
      });
    }

    return {
      actionType: 'REDUCE_PRIVILEGES',
      success: true,
      targetId: subjectId,
      details: `Autonomy level: ${previousLevel} → ${newLevel}`,
      executedAt,
    };
  }

  /**
   * Re-run policy evaluation by invalidating all cached decisions.
   * Future requests will trigger fresh policy evaluation.
   */
  private async rerunPolicyEvaluation(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    const keys = await this.redis.keys(`${SSF_CACHED_AUTHZ_PREFIX}${subjectId}:*`);
    if (keys.length > 0) {
      await this.redis.del(...keys);
    }

    return {
      actionType: 'RERUN_POLICY_EVALUATION',
      success: true,
      targetId: subjectId,
      details: `Invalidated ${keys.length} cached policy decisions — next request triggers fresh evaluation`,
      executedAt,
    };
  }

  /**
   * Revoke all active credentials for the agent.
   */
  private async revokeCredentials(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    if (!subjectId.startsWith('spiffe://')) {
      return {
        actionType: 'REVOKE_CREDENTIALS',
        success: true,
        targetId: subjectId,
        details: 'Non-SPIFFE subject — no credentials to revoke',
        executedAt,
      };
    }

    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: subjectId, deletedAt: null },
      select: { id: true },
    });

    if (!agent) {
      return {
        actionType: 'REVOKE_CREDENTIALS',
        success: false,
        targetId: subjectId,
        details: 'Agent not found',
        executedAt,
      };
    }

    const result = await this.prisma.agentCredential.updateMany({
      where: { agentId: agent.id, status: 'ACTIVE' },
      data: { status: 'REVOKED', revokedAt: new Date() },
    });

    // Also revoke JIT credentials
    const jitResult = await this.prisma.jitCredential.updateMany({
      where: { agentId: agent.id, status: 'ACTIVE' },
      data: { status: 'REVOKED', revokedAt: new Date() },
    });

    return {
      actionType: 'REVOKE_CREDENTIALS',
      success: true,
      targetId: subjectId,
      details: `Revoked ${result.count} credentials and ${jitResult.count} JIT credentials`,
      executedAt,
    };
  }

  /**
   * Suspend the agent — sets status to SUSPENDED.
   */
  private async suspendAgent(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    if (!subjectId.startsWith('spiffe://')) {
      return {
        actionType: 'SUSPEND_AGENT',
        success: false,
        targetId: subjectId,
        details: 'Non-SPIFFE subject — cannot suspend',
        executedAt,
      };
    }

    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: subjectId, deletedAt: null },
    });

    if (!agent) {
      return {
        actionType: 'SUSPEND_AGENT',
        success: false,
        targetId: subjectId,
        details: 'Agent not found',
        executedAt,
      };
    }

    if (agent.status === 'SUSPENDED') {
      return {
        actionType: 'SUSPEND_AGENT',
        success: true,
        targetId: subjectId,
        details: 'Agent already suspended',
        executedAt,
      };
    }

    await this.prisma.agent.update({
      where: { id: agent.id },
      data: { status: 'SUSPENDED' },
    });

    return {
      actionType: 'SUSPEND_AGENT',
      success: true,
      targetId: subjectId,
      details: `Agent suspended (was ${agent.status})`,
      executedAt,
    };
  }

  /**
   * Quarantine the agent — sets status to QUARANTINED.
   */
  private async quarantineAgent(subjectId: string, executedAt: Date): Promise<RemediationResult> {
    if (!subjectId.startsWith('spiffe://')) {
      return {
        actionType: 'QUARANTINE_AGENT',
        success: false,
        targetId: subjectId,
        details: 'Non-SPIFFE subject — cannot quarantine',
        executedAt,
      };
    }

    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: subjectId, deletedAt: null },
    });

    if (!agent) {
      return {
        actionType: 'QUARANTINE_AGENT',
        success: false,
        targetId: subjectId,
        details: 'Agent not found',
        executedAt,
      };
    }

    await this.prisma.agent.update({
      where: { id: agent.id },
      data: { status: 'QUARANTINED' },
    });

    return {
      actionType: 'QUARANTINE_AGENT',
      success: true,
      targetId: subjectId,
      details: `Agent quarantined (was ${agent.status})`,
      executedAt,
    };
  }

  // ─── Helpers ───────────────────────────────────────────────────────────────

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
