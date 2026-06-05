import { Injectable, Logger, Inject, OnModuleInit, OnModuleDestroy } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomUUID } from 'crypto';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import { AuditService } from '../audit/audit.service';
import { DacSignalAggregatorService } from './dac-signal-aggregator.service';
import {
  DAC_DECISION_CACHE_PREFIX,
  DAC_DEFAULT_ALLOW_TTL_SECONDS,
  DAC_DENY_ANOMALY_TTL_SECONDS,
  DAC_DENY_CAEP_TTL_SECONDS,
  DAC_ANOMALY_DENY_THRESHOLD,
  DAC_ANOMALY_ESCALATE_THRESHOLD,
  DAC_INVALIDATION_CHANNEL,
  DAC_OVERRIDE_KEY_PREFIX,
  DAC_OVERRIDE_INDEX_KEY,
  DAC_HISTORY_KEY_PREFIX,
  DAC_HISTORY_MAX_ENTRIES,
  DAC_HISTORY_RETENTION_MS,
} from '@agentiam/shared';
import type {
  DacDecision,
  DacDecisionOutcome,
  DacConstraint,
  DacSignalType,
  DacEvaluationContext,
  DacAgentSignalState,
  DacOverride,
  DacCreateOverrideRequest,
  DacHistoryEntry,
  DacAgentDashboardState,
} from '@agentiam/shared';

/**
 * DAC Service — Dynamic Access Control Coordinator — Sprint 29/30 (Phase 5)
 *
 * Sprint 29: Core DAC evaluate() with signal aggregation.
 * Sprint 30: Admin overrides, decision history, dashboard state, integration hooks.
 *
 * Decision precedence (first matching rule wins):
 *   0. Active admin override                                → forced ALLOW/DENY
 *   1. CAEP revocation (session_revoked / token_revoked)   → DENY (no cache)
 *   2. CAEP risk level CRITICAL                            → DENY
 *   3. Anomaly score ≥ DAC_ANOMALY_DENY_THRESHOLD          → DENY
 *   4. Anomaly score ≥ DAC_ANOMALY_ESCALATE_THRESHOLD      → ESCALATE
 *   5. All signals clear                                   → ALLOW (with constraints)
 */
@Injectable()
export class DacService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(DacService.name);

  private readonly anomalyDenyThresholdByRiskTier: Record<string, number>;
  private subRedis: Redis | null = null;
  private readonly defaultAnomalyDenyThreshold: number;
  private readonly defaultAnomalyEscalateThreshold: number;

  constructor(
    private readonly configService: ConfigService,
    private readonly signalAggregator: DacSignalAggregatorService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.defaultAnomalyDenyThreshold = DAC_ANOMALY_DENY_THRESHOLD;
    this.defaultAnomalyEscalateThreshold = DAC_ANOMALY_ESCALATE_THRESHOLD;

    this.anomalyDenyThresholdByRiskTier = {
      LOW: configService.get<number>('dac.anomalyDenyThreshold.LOW', 0.9),
      MEDIUM: configService.get<number>('dac.anomalyDenyThreshold.MEDIUM', 0.8),
      HIGH: configService.get<number>('dac.anomalyDenyThreshold.HIGH', 0.7),
      CRITICAL: configService.get<number>('dac.anomalyDenyThreshold.CRITICAL', 0.6),
    };
  }

  async onModuleInit(): Promise<void> {
    try {
      this.subRedis = this.redis.duplicate();
      await this.subRedis.subscribe(DAC_INVALIDATION_CHANNEL);
      this.subRedis.on('message', (_channel: string, message: string) => {
        this.handleInvalidationEvent(message);
      });
      this.logger.log('DAC Service initialized — subscribed to invalidation channel');
    } catch (error) {
      this.logger.warn(
        `DAC invalidation subscription failed (non-fatal): ${error instanceof Error ? error.message : error}`,
      );
    }
  }

  async onModuleDestroy(): Promise<void> {
    if (this.subRedis) {
      await this.subRedis.unsubscribe(DAC_INVALIDATION_CHANNEL);
      this.subRedis.disconnect();
      this.subRedis = null;
    }
  }

  // ─── Core Evaluate ───────────────────────────────────────────────────────────

  /**
   * Evaluate an access request and return a DAC decision.
   *
   * Sprint 30 addition: Check admin override first (Task 30.6), then signals.
   * Decision is stored in per-agent history sorted set (Task 30.5).
   */
  async evaluate(
    agentId: string,
    resource: string,
    action: string,
    context: DacEvaluationContext = {},
  ): Promise<DacDecision> {
    const evaluationId = randomUUID();

    // Task 30.6: Check active admin override FIRST (highest precedence)
    const override = await this.getActiveOverride(agentId);
    if (override) {
      const overrideDecision = this.buildDecision({
        agentId, resource, action,
        outcome: override.decision,
        ttl: override.ttl_seconds,
        constraints: [],
        reason: `Admin override by ${override.admin_id}: ${override.reason}`,
        signals: [],
      });
      overrideDecision.evaluation_id = evaluationId;
      await this.auditDecision(overrideDecision, context, true);
      await this.storeHistoryEntry(agentId, overrideDecision, true);
      this.logger.log(
        `DAC override applied: agent=${agentId}, decision=${override.decision}, admin=${override.admin_id}`,
      );
      return overrideDecision;
    }

    // Task 29.6: Check decision cache
    const cached = await this.getCachedDecision(agentId, resource, action);
    if (cached) {
      this.logger.debug(
        `DAC cache hit: agent=${agentId}, resource=${resource}, action=${action}, decision=${cached.decision}`,
      );
      return { ...cached, evaluation_id: evaluationId };
    }

    // Retrieve aggregated signal state
    const signalState = await this.signalAggregator.getSignalState(agentId);

    // Make the decision
    const decision = await this.makeDecision(agentId, resource, action, signalState, context);
    decision.evaluation_id = evaluationId;

    // Cache the decision
    if (decision.ttl_seconds > 0) {
      await this.cacheDecision(agentId, resource, action, decision);
    }

    // Audit log the decision
    await this.auditDecision(decision, context);

    // Task 30.5: Store in per-agent history
    await this.storeHistoryEntry(agentId, decision, false);

    return decision;
  }

  // ─── Decision Logic ──────────────────────────────────────────────────────────

  private async makeDecision(
    agentId: string,
    resource: string,
    action: string,
    signalState: DacAgentSignalState | null,
    context: DacEvaluationContext,
  ): Promise<DacDecision> {
    const signalsUsed: DacSignalType[] = [];
    const constraints: DacConstraint[] = [];

    // ── Rule 1 & 2: CAEP state ──────────────────────────────────────────────
    if (signalState?.caep) {
      signalsUsed.push('caep-state');
      const caep = signalState.caep;

      if (caep.is_revoked) {
        return this.buildDecision({
          agentId, resource, action,
          outcome: 'DENY',
          ttl: DAC_DENY_CAEP_TTL_SECONDS,
          constraints: [],
          reason: `CAEP signal: ${caep.event_type} — session/token revoked`,
          signals: [...signalsUsed],
        });
      }

      if (caep.risk_level === 'CRITICAL') {
        return this.buildDecision({
          agentId, resource, action,
          outcome: 'DENY',
          ttl: DAC_DENY_CAEP_TTL_SECONDS,
          constraints: [],
          reason: `CAEP signal: risk level CRITICAL — access denied`,
          signals: [...signalsUsed],
        });
      }
    }

    // ── Rule 3 & 4: Anomaly score ───────────────────────────────────────────
    if (signalState?.anomaly) {
      signalsUsed.push('anomaly-score');
      const { score, response_level } = signalState.anomaly;
      const denyThreshold = this.defaultAnomalyDenyThreshold;
      const escalateThreshold = this.defaultAnomalyEscalateThreshold;

      if (score >= denyThreshold || response_level === 'SUSPEND' || response_level === 'BLOCK') {
        return this.buildDecision({
          agentId, resource, action,
          outcome: 'DENY',
          ttl: DAC_DENY_ANOMALY_TTL_SECONDS,
          constraints: [],
          reason: `Behavioral anomaly: score=${score.toFixed(3)} ≥ threshold=${denyThreshold} (level=${response_level})`,
          signals: [...signalsUsed],
        });
      }

      if (score >= escalateThreshold) {
        return this.buildDecision({
          agentId, resource, action,
          outcome: 'ESCALATE',
          ttl: 0,
          constraints: [],
          reason: `Behavioral anomaly: score=${score.toFixed(3)} ≥ escalation threshold=${escalateThreshold} — CIBA required`,
          signals: [...signalsUsed],
        });
      }
    }

    // ── Rule 5: JIT grants ──────────────────────────────────────────────────
    const activeJitGrants = await this.signalAggregator.getActiveJitGrantsForResource(
      agentId,
      resource,
    );

    if (activeJitGrants.length > 0) {
      signalsUsed.push('jit-grant');
      for (const grant of activeJitGrants) {
        constraints.push({
          type: 'jit-scope',
          value: `${grant.resource} (lease: ${grant.vault_path}, justification: ${grant.justification})`,
          source: 'jit-grant',
        });
      }
    }

    // ── All signals clear → ALLOW ────────────────────────────────────────────
    return this.buildDecision({
      agentId, resource, action,
      outcome: 'ALLOW',
      ttl: DAC_DEFAULT_ALLOW_TTL_SECONDS,
      constraints,
      reason: signalState
        ? 'All signals clear — access permitted'
        : 'No signal state — default ALLOW (no anomaly, no CAEP revocation)',
      signals: signalsUsed,
    });
  }

  // ─── Task 30.6: Admin Override API ──────────────────────────────────────────

  /**
   * Create or replace an admin override for an agent.
   *
   * Acceptance criteria (Task 30.6):
   * - Override persisted with admin identity
   * - Expires after TTL
   * - Audit entry logged
   */
  async setOverride(request: DacCreateOverrideRequest): Promise<DacOverride> {
    const overrideId = randomUUID();
    const now = Date.now();
    const expiresAt = now + request.ttl_seconds * 1000;

    const override: DacOverride = {
      override_id: overrideId,
      agent_id: request.agent_id,
      decision: request.decision,
      reason: request.reason,
      ttl_seconds: request.ttl_seconds,
      admin_id: request.admin_id,
      created_at: now,
      expires_at: expiresAt,
    };

    // Store by agent ID (at most one active override per agent)
    await this.redis.setex(
      `${DAC_OVERRIDE_KEY_PREFIX}${request.agent_id}`,
      request.ttl_seconds,
      JSON.stringify(override),
    );

    // Track in sorted set for listing (score = expires_at for TTL-based pruning)
    await this.redis.zadd(DAC_OVERRIDE_INDEX_KEY, expiresAt, request.agent_id);

    // Invalidate decision cache for this agent (override takes immediate effect)
    await this.invalidateAgentCache(request.agent_id);

    // Audit the override creation
    try {
      await this.auditService.emit({
        agentId: request.agent_id,
        resource: 'dac:override',
        action: 'DAC_OVERRIDE_SET',
        authorizationDecision: request.decision === 'ALLOW' ? 'ALLOW' : 'DENY',
        metadata: {
          override_id: overrideId,
          forced_decision: request.decision,
          reason: request.reason,
          ttl_seconds: request.ttl_seconds,
          admin_id: request.admin_id,
          expires_at: expiresAt,
        },
      });
    } catch (error) {
      this.logger.warn(`DAC override audit failed: ${error instanceof Error ? error.message : error}`);
    }

    this.logger.log(
      `DAC override set: agent=${request.agent_id}, decision=${request.decision}, ` +
      `admin=${request.admin_id}, ttl=${request.ttl_seconds}s`,
    );

    return override;
  }

  /**
   * Get the active admin override for an agent, or null if none / expired.
   */
  async getActiveOverride(agentId: string): Promise<DacOverride | null> {
    const raw = await this.redis.get(`${DAC_OVERRIDE_KEY_PREFIX}${agentId}`);
    if (!raw) return null;

    try {
      const override = JSON.parse(raw) as DacOverride;
      // Double-check expiry (Redis TTL is authoritative, but belt+suspenders)
      if (override.expires_at <= Date.now()) {
        await this.redis.del(`${DAC_OVERRIDE_KEY_PREFIX}${agentId}`);
        return null;
      }
      return override;
    } catch {
      await this.redis.del(`${DAC_OVERRIDE_KEY_PREFIX}${agentId}`);
      return null;
    }
  }

  /**
   * Delete an active override for an agent.
   */
  async deleteOverride(agentId: string): Promise<boolean> {
    const existing = await this.getActiveOverride(agentId);
    if (!existing) return false;

    await this.redis.del(`${DAC_OVERRIDE_KEY_PREFIX}${agentId}`);
    await this.redis.zrem(DAC_OVERRIDE_INDEX_KEY, agentId);

    // Invalidate decision cache so signals take effect immediately
    await this.invalidateAgentCache(agentId);

    try {
      await this.auditService.emit({
        agentId,
        resource: 'dac:override',
        action: 'DAC_OVERRIDE_DELETED',
        authorizationDecision: 'ALLOW',
        metadata: {
          override_id: existing.override_id,
          deleted_decision: existing.decision,
        },
      });
    } catch {
      // Non-fatal
    }

    this.logger.log(`DAC override deleted: agent=${agentId}`);
    return true;
  }

  /**
   * List all currently active admin overrides.
   *
   * Task 30.6: "dashboard shows active overrides"
   */
  async listOverrides(): Promise<DacOverride[]> {
    const now = Date.now();
    // Prune expired entries from sorted set
    await this.redis.zremrangebyscore(DAC_OVERRIDE_INDEX_KEY, '-inf', now - 1);

    // Get all active agent IDs
    const agentIds = await this.redis.zrangebyscore(DAC_OVERRIDE_INDEX_KEY, now, '+inf');

    const overrides: DacOverride[] = [];
    for (const agentId of agentIds) {
      const override = await this.getActiveOverride(agentId);
      if (override) overrides.push(override);
    }

    return overrides;
  }

  // ─── Task 30.5: Dashboard & History ─────────────────────────────────────────

  /**
   * Get the full dashboard state for an agent.
   *
   * Returns: signal state + active override + last evaluated decision.
   */
  async getAgentDashboardState(agentId: string): Promise<DacAgentDashboardState> {
    const [signalState, activeOverride] = await Promise.all([
      this.signalAggregator.getSignalState(agentId),
      this.getActiveOverride(agentId),
    ]);

    // Get last decision from history
    const historyEntries = await this.getDecisionHistory(agentId, { limit: 1 });
    let lastDecision: DacDecision | null = null;
    if (historyEntries.length > 0) {
      const h = historyEntries[0];
      lastDecision = {
        decision: h.decision,
        ttl_seconds: 0,
        constraints: [],
        reason: h.reason,
        signals_used: h.signals_used,
        evaluation_id: h.evaluation_id,
        evaluated_at: h.evaluated_at,
        agent_id: agentId,
        resource: h.resource,
        action: h.action,
      };
    }

    return {
      agent_id: agentId,
      signal_state: signalState,
      active_override: activeOverride,
      last_decision: lastDecision,
      snapshot_at: Date.now(),
    };
  }

  /**
   * Get decision history for an agent.
   *
   * Task 30.5: "30-day decision history filterable by time/decision"
   *
   * @param agentId Agent to query
   * @param options.since   Unix timestamp (ms) — only return entries after this time
   * @param options.limit   Maximum entries to return (default 100)
   * @param options.decision Filter by decision outcome
   */
  async getDecisionHistory(
    agentId: string,
    options: { since?: number; limit?: number; decision?: DacDecisionOutcome } = {},
  ): Promise<DacHistoryEntry[]> {
    const key = `${DAC_HISTORY_KEY_PREFIX}${agentId}`;
    const limit = options.limit ?? 100;
    const since = options.since ?? (Date.now() - DAC_HISTORY_RETENTION_MS);

    // Get entries in reverse chronological order (newest first)
    const rawEntries = await this.redis.zrevrangebyscore(
      key,
      '+inf',
      since,
      'LIMIT',
      0,
      limit * 3, // Over-fetch to account for decision filter
    );

    const entries: DacHistoryEntry[] = [];
    for (const raw of rawEntries) {
      try {
        const entry = JSON.parse(raw) as DacHistoryEntry;
        if (options.decision && entry.decision !== options.decision) continue;
        entries.push(entry);
        if (entries.length >= limit) break;
      } catch {
        // Ignore corrupt entries
      }
    }

    return entries;
  }

  /**
   * Store a decision summary in the per-agent history sorted set.
   *
   * Uses timestamp as score for time-range queries.
   * Caps at DAC_HISTORY_MAX_ENTRIES (removes oldest if over limit).
   */
  private async storeHistoryEntry(
    agentId: string,
    decision: DacDecision,
    isOverride: boolean,
  ): Promise<void> {
    try {
      const key = `${DAC_HISTORY_KEY_PREFIX}${agentId}`;
      const entry: DacHistoryEntry = {
        evaluation_id: decision.evaluation_id,
        decision: decision.decision,
        reason: decision.reason,
        signals_used: decision.signals_used,
        is_override: isOverride,
        resource: decision.resource,
        action: decision.action,
        evaluated_at: decision.evaluated_at,
      };

      const score = decision.evaluated_at;
      await this.redis.zadd(key, score, JSON.stringify(entry));

      // Prune entries older than 30 days
      const cutoff = Date.now() - DAC_HISTORY_RETENTION_MS;
      await this.redis.zremrangebyscore(key, '-inf', cutoff);

      // Cap total entries
      const count = await this.redis.zcard(key);
      if (count > DAC_HISTORY_MAX_ENTRIES) {
        await this.redis.zremrangebyrank(key, 0, count - DAC_HISTORY_MAX_ENTRIES - 1);
      }
    } catch (error) {
      // History storage failure is non-fatal
      this.logger.warn(`DAC history store failed: ${error instanceof Error ? error.message : error}`);
    }
  }

  // ─── Task 29.6: Decision Cache ───────────────────────────────────────────────

  private async getCachedDecision(
    agentId: string,
    resource: string,
    action: string,
  ): Promise<DacDecision | null> {
    const key = this.cacheKey(agentId, resource, action);
    const raw = await this.redis.get(key);
    if (!raw) return null;
    try {
      return JSON.parse(raw) as DacDecision;
    } catch {
      await this.redis.del(key);
      return null;
    }
  }

  private async cacheDecision(
    agentId: string,
    resource: string,
    action: string,
    decision: DacDecision,
  ): Promise<void> {
    const key = this.cacheKey(agentId, resource, action);
    await this.redis.setex(key, decision.ttl_seconds, JSON.stringify(decision));
  }

  async invalidateAgentCache(agentId: string): Promise<number> {
    const pattern = `${DAC_DECISION_CACHE_PREFIX}${agentId}:*`;
    const keys = await this.redis.keys(pattern);
    if (keys.length === 0) return 0;
    await this.redis.del(...keys);
    this.logger.debug(`DAC cache invalidated: agent=${agentId}, keys=${keys.length}`);
    return keys.length;
  }

  private cacheKey(agentId: string, resource: string, action: string): string {
    const safeResource = resource.replace(/:/g, '_').slice(0, 128);
    const safeAction = action.replace(/:/g, '_').slice(0, 64);
    return `${DAC_DECISION_CACHE_PREFIX}${agentId}:${safeResource}:${safeAction}`;
  }

  // ─── Invalidation Event Handler ─────────────────────────────────────────────

  private handleInvalidationEvent(message: string): void {
    try {
      const { agent_id, reason } = JSON.parse(message) as { agent_id: string; reason: string };
      this.invalidateAgentCache(agent_id).then((count) => {
        if (count > 0) {
          this.logger.log(
            `DAC cache invalidated via ${reason}: agent=${agent_id}, cleared=${count} entries`,
          );
        }
      }).catch((error) => {
        this.logger.warn(`DAC cache invalidation error: ${error instanceof Error ? error.message : error}`);
      });
    } catch {
      // Malformed message — ignore
    }
  }

  // ─── Audit ───────────────────────────────────────────────────────────────────

  private async auditDecision(
    decision: DacDecision,
    context: DacEvaluationContext,
    isOverride = false,
  ): Promise<void> {
    try {
      await this.auditService.emit({
        agentId: decision.agent_id,
        resource: decision.resource,
        action: decision.action,
        authorizationDecision: decision.decision === 'ALLOW' ? 'ALLOW' : 'DENY',
        correlationId: context.correlation_id,
        metadata: {
          dac_decision: decision.decision,
          dac_reason: decision.reason,
          dac_signals_used: decision.signals_used,
          dac_constraints: decision.constraints,
          dac_ttl_seconds: decision.ttl_seconds,
          dac_evaluation_id: decision.evaluation_id,
          dac_is_override: isOverride,
          chain_depth: context.chain_depth,
          chain_id: context.chain_id,
          purpose: context.purpose,
        },
      });
    } catch (error) {
      this.logger.warn(
        `DAC audit emit failed: ${error instanceof Error ? error.message : error}`,
      );
    }
  }

  // ─── Builder ─────────────────────────────────────────────────────────────────

  private buildDecision(params: {
    agentId: string;
    resource: string;
    action: string;
    outcome: DacDecisionOutcome;
    ttl: number;
    constraints: DacConstraint[];
    reason: string;
    signals: DacSignalType[];
  }): DacDecision {
    return {
      decision: params.outcome,
      ttl_seconds: params.ttl,
      constraints: params.constraints,
      reason: params.reason,
      signals_used: params.signals,
      evaluation_id: '', // Filled in by evaluate()
      evaluated_at: Date.now(),
      agent_id: params.agentId,
      resource: params.resource,
      action: params.action,
    };
  }
}
