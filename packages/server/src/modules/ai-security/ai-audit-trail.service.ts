import { Injectable, Logger, Inject } from '@nestjs/common';
import { createHash } from 'crypto';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import { AuditService } from '../audit/audit.service';
import {
  AI_AUDIT_PREFIX,
  AI_AUDIT_TTL_SECONDS,
} from '@agentiam/shared';
import type {
  AiInteractionAuditRecord,
  AgentAiSecuritySummary,
} from '@agentiam/shared';

/**
 * AI Audit Trail Service — Sprint 35 (Phase 6)
 *
 * Structured, tamper-evident logging of every AI interaction with all
 * security control results. Provides full lineage for compliance and
 * forensic reconstruction without exposing raw prompt content.
 *
 * Design principles:
 * - NEVER stores raw prompt content; only SHA-256 hash
 * - Delegates tamper-evident chain integrity to existing AuditService
 * - Stores structured AiInteractionAuditRecord in Redis sorted set per agent
 * - Records capped at 10,000 per agent (configurable); older records auto-evicted
 * - TTL of 7 days on all records (configurable via AI_AUDIT_TTL_SECONDS)
 *
 * Redis key structure:
 *   ai_audit:<agentSpiffeId>:records   → ZSET scored by epoch ms
 *   ai_audit:<agentSpiffeId>:stats     → HASH (counters)
 *
 * AIMS Layer: L7 (Observability — AI interaction audit trail)
 * Sprint 35 Task: 35.5 / IETF draft § audit trail requirements
 */
@Injectable()
export class AiAuditTrailService {
  private readonly logger = new Logger(AiAuditTrailService.name);
  private readonly maxRecordsPerAgent = 10_000;

  constructor(
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('AI Audit Trail Service initialized — structured LLM interaction logging active');
  }

  // ─── Record Interaction ───────────────────────────────────────────────────

  /**
   * Record a completed AI interaction with all security check results.
   *
   * Implementation:
   * 1. Store JSON record in Redis ZSET (score = timestamp ms)
   * 2. Emit tamper-evident entry via AuditService (chain integrity)
   * 3. Update per-agent stats counters
   * 4. Evict oldest entries if cap is exceeded
   */
  async recordInteraction(record: AiInteractionAuditRecord): Promise<void> {
    const recordsKey = `${AI_AUDIT_PREFIX}${record.agent_spiffe_id}:records`;
    const statsKey = `${AI_AUDIT_PREFIX}${record.agent_spiffe_id}:stats`;
    const score = new Date(record.completed_at).getTime();

    try {
      // 1. Store record in sorted set
      await this.redis.zadd(recordsKey, score, JSON.stringify(record));
      await this.redis.expire(recordsKey, AI_AUDIT_TTL_SECONDS);

      // 2. Evict oldest entries beyond cap
      const count = await this.redis.zcard(recordsKey);
      if (count > this.maxRecordsPerAgent) {
        const removeCount = count - this.maxRecordsPerAgent;
        await this.redis.zremrangebyrank(recordsKey, 0, removeCount - 1);
      }

      // 3. Update stats counters (fire-and-forget)
      await this.redis.hincrby(statsKey, 'total_interactions', 1);
      if (record.injection_analysis?.injection_detected) {
        await this.redis.hincrby(statsKey, 'injection_detections', 1);
      }
      if (record.was_blocked) {
        await this.redis.hincrby(statsKey, 'blocked_interactions', 1);
      }
      if (record.output_validation && record.output_validation.action_taken !== 'PASSED') {
        await this.redis.hincrby(statsKey, 'output_violations', 1);
      }
      await this.redis.expire(statsKey, AI_AUDIT_TTL_SECONDS);

      // 4. Emit to tamper-evident AuditService chain
      await this.auditService.emit({
        agentId: record.agent_spiffe_id,
        resource: `ai-model:${record.model_id}`,
        action: 'AI_INTERACTION_RECORDED',
        authorizationDecision: record.was_blocked ? 'DENY' : 'ALLOW',
        correlationId: record.correlation_id ?? record.interaction_id,
        metadata: {
          interaction_id: record.interaction_id,
          model_id: record.model_id,
          provider: record.provider,
          prompt_hash: record.prompt_hash,
          input_tokens: record.input_tokens,
          output_tokens: record.output_tokens,
          cost_usd: record.cost_usd,
          injection_detected: record.injection_analysis?.injection_detected ?? false,
          output_action: record.output_validation?.action_taken ?? 'PASSED',
          was_blocked: record.was_blocked,
        },
      });

    } catch (error) {
      this.logger.error(
        `Failed to record AI interaction: agent=${record.agent_spiffe_id} ` +
        `interaction=${record.interaction_id}: ${error instanceof Error ? error.message : error}`,
      );
    }
  }

  // ─── Query ────────────────────────────────────────────────────────────────

  /**
   * Query AI interaction records for an agent within a time range.
   *
   * @param agentSpiffeId - Agent to query
   * @param options.since - Start of time range (Unix ms; default: 24h ago)
   * @param options.limit - Maximum records to return (default: 100, max: 1000)
   * @param options.modelId - Optional filter by model ID
   */
  async queryInteractions(
    agentSpiffeId: string,
    options?: {
      since?: number;
      until?: number;
      limit?: number;
      modelId?: string;
    },
  ): Promise<AiInteractionAuditRecord[]> {
    const recordsKey = `${AI_AUDIT_PREFIX}${agentSpiffeId}:records`;
    const since = options?.since ?? (Date.now() - 24 * 60 * 60 * 1000);
    const until = options?.until ?? Date.now();
    const limit = Math.min(options?.limit ?? 100, 1000);

    const rawRecords = await this.redis.zrangebyscore(
      recordsKey,
      since,
      until,
      'LIMIT',
      0,
      limit,
    );

    const records = rawRecords
      .map((raw: string) => {
        try {
          return JSON.parse(raw) as AiInteractionAuditRecord;
        } catch {
          return null;
        }
      })
      .filter((r): r is AiInteractionAuditRecord => r !== null);

    // Apply model filter if requested
    if (options?.modelId) {
      return records.filter(r => r.model_id === options.modelId);
    }

    return records;
  }

  // ─── Security Summary ─────────────────────────────────────────────────────

  /**
   * Get AI security summary for an agent (used by admin dashboard).
   */
  async getAgentSummary(agentSpiffeId: string): Promise<AgentAiSecuritySummary> {
    const statsKey = `${AI_AUDIT_PREFIX}${agentSpiffeId}:stats`;

    const stats = await this.redis.hgetall(statsKey);

    const totalInteractions = parseInt(stats['total_interactions'] ?? '0', 10);
    const injectionDetections = parseInt(stats['injection_detections'] ?? '0', 10);
    const blockedInteractions = parseInt(stats['blocked_interactions'] ?? '0', 10);
    const outputViolations = parseInt(stats['output_violations'] ?? '0', 10);

    // Compute AI risk score based on detection rates
    const injectionRate = totalInteractions > 0 ? injectionDetections / totalInteractions : 0;
    const blockRate = totalInteractions > 0 ? blockedInteractions / totalInteractions : 0;
    const aiRiskScore = Math.min(1, (injectionRate * 0.6) + (blockRate * 0.4));

    // Get most recent interaction
    const recentRaw = await this.redis.zrevrangebyscore(
      `${AI_AUDIT_PREFIX}${agentSpiffeId}:records`,
      '+inf',
      '-inf',
      'LIMIT',
      0,
      1,
    );

    let lastInteraction: string | undefined;
    let primaryModel: string | undefined;
    let totalCostUsd = 0;

    if (recentRaw.length > 0) {
      try {
        const recent = JSON.parse(recentRaw[0]) as AiInteractionAuditRecord;
        lastInteraction = recent.completed_at;
        primaryModel = recent.model_id;
        totalCostUsd = recent.cost_usd;
      } catch {
        // ignore parse error
      }
    }

    return {
      agent_spiffe_id: agentSpiffeId,
      total_interactions: totalInteractions,
      injection_detections: injectionDetections,
      blocked_interactions: blockedInteractions,
      output_violations: outputViolations,
      budget_utilization: 0, // populated by TokenBudgetService in the controller
      primary_model: primaryModel,
      total_cost_usd: totalCostUsd,
      ai_risk_score: Math.round(aiRiskScore * 1000) / 1000,
      last_interaction: lastInteraction,
    };
  }

  // ─── Utility ──────────────────────────────────────────────────────────────

  /**
   * Hash a prompt for safe storage in audit records.
   * NEVER call this with the raw prompt in any logging statement.
   */
  static hashPrompt(prompt: string): string {
    return createHash('sha256').update(prompt).digest('hex');
  }
}
