import { Injectable, Logger, Inject } from '@nestjs/common';
import { randomUUID } from 'crypto';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  AI_BUDGET_USAGE_PREFIX,
  AI_BUDGET_ALERT_CHANNEL,
  AI_DEFAULT_DAILY_INPUT_TOKENS,
  AI_DEFAULT_DAILY_OUTPUT_TOKENS,
  AI_DEFAULT_DAILY_COST_USD,
  AI_DEFAULT_BUDGET_ALERT_THRESHOLD,
} from '@agentiam/shared';
import type {
  AgentTokenBudget,
  TokenBudgetUsage,
  TokenBudgetCheckResult,
  TokenUsageRecord,
  BudgetPeriod,
} from '@agentiam/shared';

/**
 * Token Budget Manager Service — Sprint 35 (Phase 6)
 *
 * Enforces per-agent AI API token limits and cost controls on configurable
 * periods (HOURLY / DAILY / WEEKLY / MONTHLY).
 *
 * Design:
 * - Budget configuration stored in Redis as a hash per agent
 * - Usage tracked in Redis with atomic INCRBYFLOAT for thread safety
 * - Budget periods auto-reset based on Redis TTL
 * - Alert threshold crossing publishes to AI_BUDGET_ALERT_CHANNEL
 *
 * Redis key structure:
 *   ai_budget:<agentSpiffeId>:config    → AgentTokenBudget JSON
 *   ai_budget:<agentSpiffeId>:input     → current input token count
 *   ai_budget:<agentSpiffeId>:output    → current output token count
 *   ai_budget:<agentSpiffeId>:cost      → current cost in USD (float string)
 *
 * AIMS Layer: L6 (Authorization — token resource governance), L7 (Observability)
 * Sprint 35 Task: 35.4
 */
@Injectable()
export class TokenBudgetService {
  private readonly logger = new Logger(TokenBudgetService.name);

  constructor(
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('Token Budget Service initialized — per-agent AI token limits active');
  }

  // ─── Budget Configuration ─────────────────────────────────────────────────

  /**
   * Set or update the token budget for an agent.
   * Replaces any existing budget configuration.
   */
  async setBudget(budget: Omit<AgentTokenBudget, 'budget_id' | 'created_at'>): Promise<AgentTokenBudget> {
    const existing = await this.getBudget(budget.agent_spiffe_id);
    const now = new Date().toISOString();

    const fullBudget: AgentTokenBudget = {
      ...budget,
      budget_id: existing?.budget_id ?? randomUUID(),
      created_at: existing?.created_at ?? now,
    };

    const configKey = this.configKey(budget.agent_spiffe_id);
    await this.redis.set(configKey, JSON.stringify(fullBudget));

    // Set period TTL on usage keys if not already set (preserve existing counters)
    const ttl = this.periodTtlSeconds(budget.period);
    const inputKey = this.inputKey(budget.agent_spiffe_id);
    const outputKey = this.outputKey(budget.agent_spiffe_id);
    const costKey = this.costKey(budget.agent_spiffe_id);

    const existingInputTtl = await this.redis.ttl(inputKey);
    if (existingInputTtl < 0) {
      // No expiry set — initialize usage counters with TTL
      await Promise.all([
        this.redis.set(inputKey, '0', 'EX', ttl),
        this.redis.set(outputKey, '0', 'EX', ttl),
        this.redis.set(costKey, '0', 'EX', ttl),
      ]);
    }

    this.logger.log(
      `Token budget set: agent=${budget.agent_spiffe_id} period=${budget.period} ` +
      `maxInput=${budget.max_input_tokens} maxOutput=${budget.max_output_tokens} ` +
      `maxCost=$${budget.max_cost_usd}`,
    );
    return fullBudget;
  }

  /**
   * Get the budget configuration for an agent.
   */
  async getBudget(agentSpiffeId: string): Promise<AgentTokenBudget | null> {
    const raw = await this.redis.get(this.configKey(agentSpiffeId));
    if (!raw) return null;
    return JSON.parse(raw) as AgentTokenBudget;
  }

  /**
   * Get the default budget for agents with no explicit configuration.
   * Returns a daily budget with platform defaults.
   */
  getDefaultBudget(agentSpiffeId: string): AgentTokenBudget {
    const now = new Date().toISOString();
    return {
      budget_id: 'default',
      agent_spiffe_id: agentSpiffeId,
      max_input_tokens: AI_DEFAULT_DAILY_INPUT_TOKENS,
      max_output_tokens: AI_DEFAULT_DAILY_OUTPUT_TOKENS,
      max_cost_usd: AI_DEFAULT_DAILY_COST_USD,
      period: 'DAILY',
      alert_threshold: AI_DEFAULT_BUDGET_ALERT_THRESHOLD,
      block_on_exhaustion: false, // default: warn only, don't block
      created_at: now,
    };
  }

  // ─── Budget Check & Recording ─────────────────────────────────────────────

  /**
   * Pre-flight check: can the agent make an AI call with the given estimated tokens?
   *
   * Acceptance criteria (Task 35.4):
   * - Returns allowed=false when budget is exhausted and block_on_exhaustion=true
   * - Returns alert_active=true when utilization exceeds alert_threshold
   * - Decision completes within a single Redis round-trip per usage counter
   */
  async checkBudget(
    agentSpiffeId: string,
    modelId: string,
    estimatedInputTokens: number,
    costPerThousandInputTokens: number,
  ): Promise<TokenBudgetCheckResult> {
    const budget = await this.getBudget(agentSpiffeId) ?? this.getDefaultBudget(agentSpiffeId);
    const usage = await this.getCurrentUsage(agentSpiffeId, budget);

    const estimatedCost = (estimatedInputTokens / 1000) * costPerThousandInputTokens;

    // Would this call exhaust the budget?
    const projectedInputUsed = usage.input_tokens_used + estimatedInputTokens;
    const projectedCostUsed = usage.cost_usd_used + estimatedCost;

    const inputExhausted = projectedInputUsed > budget.max_input_tokens;
    const costExhausted = projectedCostUsed > budget.max_cost_usd;

    if (budget.block_on_exhaustion && (inputExhausted || costExhausted)) {
      const reason = inputExhausted
        ? `Input token budget exhausted (${usage.input_tokens_used}/${budget.max_input_tokens})`
        : `Cost budget exhausted ($${usage.cost_usd_used.toFixed(4)}/$${budget.max_cost_usd})`;

      this.logger.warn(`Budget exhausted: agent=${agentSpiffeId} model=${modelId} reason=${reason}`);

      return {
        allowed: false,
        usage: { ...usage, exhausted: true },
        estimated_cost_usd: estimatedCost,
        remaining_input_tokens: 0,
        reason,
      };
    }

    return {
      allowed: true,
      usage,
      estimated_cost_usd: estimatedCost,
      remaining_input_tokens: Math.max(0, budget.max_input_tokens - usage.input_tokens_used),
    };
  }

  /**
   * Record actual token usage after an AI call completes.
   * Updates Redis usage counters atomically.
   */
  async recordUsage(record: Omit<TokenUsageRecord, 'recorded_at'>): Promise<TokenBudgetUsage> {
    const { agent_spiffe_id, input_tokens, output_tokens, cost_usd } = record;

    // Atomic increments
    const [newInput, newOutput, newCost] = await Promise.all([
      this.redis.incrbyfloat(this.inputKey(agent_spiffe_id), input_tokens),
      this.redis.incrbyfloat(this.outputKey(agent_spiffe_id), output_tokens),
      this.redis.incrbyfloat(this.costKey(agent_spiffe_id), cost_usd),
    ]);

    const budget = await this.getBudget(agent_spiffe_id) ?? this.getDefaultBudget(agent_spiffe_id);
    const inputUsed = parseFloat(newInput as unknown as string);
    const outputUsed = parseFloat(newOutput as unknown as string);
    const costUsed = parseFloat(newCost as unknown as string);

    const usage = this.buildUsageSnapshot(agent_spiffe_id, budget, inputUsed, outputUsed, costUsed);

    // Alert if threshold crossed
    if (usage.alert_active) {
      await this.redis.publish(AI_BUDGET_ALERT_CHANNEL, JSON.stringify({
        agent_spiffe_id,
        utilization: usage.utilization,
        budget_period: budget.period,
        timestamp: new Date().toISOString(),
      })).catch((err: unknown) => {
        this.logger.warn(`Budget alert publish failed: ${err instanceof Error ? err.message : err}`);
      });
    }

    this.logger.debug(
      `Usage recorded: agent=${agent_spiffe_id} +input=${input_tokens} ` +
      `+output=${output_tokens} +cost=$${cost_usd.toFixed(6)} ` +
      `utilization=${(usage.utilization * 100).toFixed(1)}%`,
    );

    return usage;
  }

  // ─── Usage Queries ────────────────────────────────────────────────────────

  /**
   * Get the current usage snapshot for an agent.
   */
  async getCurrentUsage(agentSpiffeId: string, budget?: AgentTokenBudget): Promise<TokenBudgetUsage> {
    const resolvedBudget = budget ?? (await this.getBudget(agentSpiffeId)) ?? this.getDefaultBudget(agentSpiffeId);

    const [inputRaw, outputRaw, costRaw] = await Promise.all([
      this.redis.get(this.inputKey(agentSpiffeId)),
      this.redis.get(this.outputKey(agentSpiffeId)),
      this.redis.get(this.costKey(agentSpiffeId)),
    ]);

    const inputUsed = parseFloat(inputRaw ?? '0');
    const outputUsed = parseFloat(outputRaw ?? '0');
    const costUsed = parseFloat(costRaw ?? '0');

    return this.buildUsageSnapshot(agentSpiffeId, resolvedBudget, inputUsed, outputUsed, costUsed);
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private buildUsageSnapshot(
    agentSpiffeId: string,
    budget: AgentTokenBudget,
    inputUsed: number,
    outputUsed: number,
    costUsed: number,
  ): TokenBudgetUsage {
    const now = new Date();
    const periodStart = this.periodStart(now, budget.period);
    const periodEnd = this.periodEnd(now, budget.period);

    const inputRemaining = Math.max(0, budget.max_input_tokens - inputUsed);
    const outputRemaining = Math.max(0, budget.max_output_tokens - outputUsed);
    const costRemaining = Math.max(0, budget.max_cost_usd - costUsed);

    // Utilization = worst-case across dimensions
    const inputUtil = budget.max_input_tokens > 0 ? inputUsed / budget.max_input_tokens : 0;
    const outputUtil = budget.max_output_tokens > 0 ? outputUsed / budget.max_output_tokens : 0;
    const costUtil = budget.max_cost_usd > 0 ? costUsed / budget.max_cost_usd : 0;
    const utilization = Math.max(inputUtil, outputUtil, costUtil);

    return {
      agent_spiffe_id: agentSpiffeId,
      period: budget.period,
      period_start: periodStart.toISOString(),
      period_end: periodEnd.toISOString(),
      input_tokens_used: Math.round(inputUsed),
      output_tokens_used: Math.round(outputUsed),
      cost_usd_used: Math.round(costUsed * 1000000) / 1000000,
      input_tokens_remaining: inputRemaining,
      output_tokens_remaining: outputRemaining,
      cost_usd_remaining: Math.round(costRemaining * 1000000) / 1000000,
      utilization: Math.round(utilization * 1000) / 1000,
      alert_active: utilization >= (budget.alert_threshold ?? AI_DEFAULT_BUDGET_ALERT_THRESHOLD),
      exhausted: inputRemaining === 0 || outputRemaining === 0 || costRemaining === 0,
      last_updated: now.toISOString(),
    };
  }

  private periodTtlSeconds(period: BudgetPeriod): number {
    switch (period) {
      case 'HOURLY': return 3600;
      case 'DAILY': return 86400;
      case 'WEEKLY': return 7 * 86400;
      case 'MONTHLY': return 30 * 86400;
    }
  }

  private periodStart(now: Date, period: BudgetPeriod): Date {
    const start = new Date(now);
    switch (period) {
      case 'HOURLY':
        start.setMinutes(0, 0, 0);
        break;
      case 'DAILY':
        start.setHours(0, 0, 0, 0);
        break;
      case 'WEEKLY': {
        const day = start.getDay();
        start.setDate(start.getDate() - day);
        start.setHours(0, 0, 0, 0);
        break;
      }
      case 'MONTHLY':
        start.setDate(1);
        start.setHours(0, 0, 0, 0);
        break;
    }
    return start;
  }

  private periodEnd(now: Date, period: BudgetPeriod): Date {
    const end = this.periodStart(now, period);
    switch (period) {
      case 'HOURLY': end.setHours(end.getHours() + 1); break;
      case 'DAILY': end.setDate(end.getDate() + 1); break;
      case 'WEEKLY': end.setDate(end.getDate() + 7); break;
      case 'MONTHLY': end.setMonth(end.getMonth() + 1); break;
    }
    return end;
  }

  private configKey(agentSpiffeId: string): string {
    return `${AI_BUDGET_USAGE_PREFIX}${agentSpiffeId}:config`;
  }

  private inputKey(agentSpiffeId: string): string {
    return `${AI_BUDGET_USAGE_PREFIX}${agentSpiffeId}:input`;
  }

  private outputKey(agentSpiffeId: string): string {
    return `${AI_BUDGET_USAGE_PREFIX}${agentSpiffeId}:output`;
  }

  private costKey(agentSpiffeId: string): string {
    return `${AI_BUDGET_USAGE_PREFIX}${agentSpiffeId}:cost`;
  }
}
