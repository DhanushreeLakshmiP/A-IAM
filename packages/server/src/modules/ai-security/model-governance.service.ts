import { Injectable, Logger, Inject } from '@nestjs/common';
import { randomUUID } from 'crypto';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  AI_MODEL_POLICY_CACHE_PREFIX,
  AI_MODEL_GOVERNANCE_PREFIX,
  AI_MODEL_TIER_HIERARCHY,
} from '@agentiam/shared';
import type {
  AiModelDefinition,
  ModelAccessPolicy,
  ModelAccessDecision,
  AiModelProvider,
  AiModelTier,
} from '@agentiam/shared';

/**
 * Model Governance Service — Sprint 35 (Phase 6)
 *
 * Controls which AI models agents can access based on:
 * - Agent SPIFFE ID pattern matching
 * - Agent's assigned trust tier (BASIC / STANDARD / ADVANCED / UNRESTRICTED)
 * - Explicit allow/deny lists per agent pattern
 * - CIBA escalation requirements for ADVANCED+ models
 *
 * Design:
 * - Built-in model registry seeded on startup
 * - Per-agent policies stored in Redis for hot updates
 * - Policy evaluation order: denied_models > allowed_models > max_tier check
 *
 * AIMS Layer: L6 (Authorization), L8 (Policy)
 * Sprint 35 Task: 35.3
 */
@Injectable()
export class ModelGovernanceService {
  private readonly logger = new Logger(ModelGovernanceService.name);

  /** In-memory model registry (seeded from config, hot-updatable via API) */
  private readonly modelRegistry: Map<string, AiModelDefinition> = new Map();

  /** In-memory policy cache (backed by Redis for multi-replica consistency) */
  private readonly policyCache: Map<string, ModelAccessPolicy> = new Map();

  constructor(
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.seedBuiltInModels();
    this.logger.log('Model Governance Service initialized — AI model access control active');
  }

  // ─── Model Registry ───────────────────────────────────────────────────────

  /**
   * Register or update an AI model in the governance registry.
   */
  async registerModel(definition: AiModelDefinition): Promise<AiModelDefinition> {
    this.modelRegistry.set(definition.model_id, definition);
    // Persist to Redis for multi-replica consistency
    await this.redis.set(
      `${AI_MODEL_GOVERNANCE_PREFIX}model:${definition.model_id}`,
      JSON.stringify(definition),
    );
    this.logger.log(`Model registered: ${definition.model_id} (tier: ${definition.required_tier})`);
    return definition;
  }

  /**
   * Get a model definition by ID.
   */
  async getModel(modelId: string): Promise<AiModelDefinition | null> {
    // Check in-memory first
    const cached = this.modelRegistry.get(modelId);
    if (cached) return cached;

    // Fall back to Redis (cross-replica)
    const raw = await this.redis.get(`${AI_MODEL_GOVERNANCE_PREFIX}model:${modelId}`);
    if (!raw) return null;

    const model = JSON.parse(raw) as AiModelDefinition;
    this.modelRegistry.set(modelId, model);
    return model;
  }

  /**
   * List all registered models.
   */
  listModels(): AiModelDefinition[] {
    return [...this.modelRegistry.values()];
  }

  // ─── Access Policies ──────────────────────────────────────────────────────

  /**
   * Set (create or update) a model access policy.
   */
  async setPolicy(policy: Omit<ModelAccessPolicy, 'policy_id' | 'created_at' | 'updated_at'>): Promise<ModelAccessPolicy> {
    const existing = await this.findPolicyForPattern(policy.agent_pattern);
    const now = new Date().toISOString();

    const fullPolicy: ModelAccessPolicy = {
      ...policy,
      policy_id: existing?.policy_id ?? randomUUID(),
      created_at: existing?.created_at ?? now,
      updated_at: now,
    };

    const key = `${AI_MODEL_POLICY_CACHE_PREFIX}${policy.agent_pattern}`;
    await this.redis.set(key, JSON.stringify(fullPolicy));
    this.policyCache.set(policy.agent_pattern, fullPolicy);

    this.logger.log(`Model access policy set: pattern=${policy.agent_pattern} maxTier=${policy.max_tier}`);
    return fullPolicy;
  }

  /**
   * Find the most specific policy that matches an agent SPIFFE ID.
   *
   * Matching precedence:
   * 1. Exact match
   * 2. Glob/prefix match (e.g., "spiffe://DOMAIN/finance/WILDCARD")
   * 3. Default policy (pattern = "*")
   */
  async findPolicyForAgent(agentSpiffeId: string): Promise<ModelAccessPolicy | null> {
    // Try in-memory cache first
    for (const [pattern, policy] of this.policyCache.entries()) {
      if (this.matchesPattern(agentSpiffeId, pattern)) {
        return policy;
      }
    }

    // Scan Redis for policies
    const keys = await this.redis.keys(`${AI_MODEL_POLICY_CACHE_PREFIX}*`);
    for (const key of keys) {
      const raw = await this.redis.get(key);
      if (!raw) continue;
      const policy = JSON.parse(raw) as ModelAccessPolicy;
      this.policyCache.set(policy.agent_pattern, policy);
      if (this.matchesPattern(agentSpiffeId, policy.agent_pattern)) {
        return policy;
      }
    }

    return null;
  }

  // ─── Access Decision ──────────────────────────────────────────────────────

  /**
   * Evaluate whether an agent is allowed to use a specific AI model.
   *
   * Acceptance criteria (Task 35.3):
   * - Denied models take precedence over allowed models
   * - Max tier check prevents access to models above the agent's permitted tier
   * - CIBA escalation flagged for ADVANCED/UNRESTRICTED when policy requires it
   * - Decision < 5ms with Redis caching
   */
  async checkAccess(agentSpiffeId: string, modelId: string): Promise<ModelAccessDecision> {
    // Get model definition
    const model = await this.getModel(modelId);
    if (!model) {
      return {
        allowed: false,
        reason: `Model '${modelId}' is not registered in the platform model registry`,
        requires_escalation: false,
        model: this.unknownModelPlaceholder(modelId),
      };
    }

    if (!model.enabled) {
      return {
        allowed: false,
        reason: `Model '${modelId}' is currently disabled`,
        requires_escalation: false,
        model,
      };
    }

    // Get applicable policy
    const policy = await this.findPolicyForAgent(agentSpiffeId);

    if (!policy) {
      // No policy = default deny for ADVANCED+ models, allow for BASIC/STANDARD
      const tierLevel = AI_MODEL_TIER_HIERARCHY[model.required_tier] ?? 0;
      if (tierLevel >= AI_MODEL_TIER_HIERARCHY['ADVANCED']) {
        return {
          allowed: false,
          reason: `No access policy found for agent; ADVANCED+ models require explicit policy`,
          requires_escalation: false,
          model,
        };
      }
      return { allowed: true, requires_escalation: false, model };
    }

    // Check denied_models (highest precedence)
    if (policy.denied_models?.includes(modelId)) {
      return {
        allowed: false,
        reason: `Model '${modelId}' is explicitly denied by policy '${policy.policy_id}'`,
        requires_escalation: false,
        policy_id: policy.policy_id,
        model,
      };
    }

    // Check max_tier
    const modelTierLevel = AI_MODEL_TIER_HIERARCHY[model.required_tier] ?? 0;
    const maxPolicyTierLevel = AI_MODEL_TIER_HIERARCHY[policy.max_tier] ?? 0;

    if (modelTierLevel > maxPolicyTierLevel) {
      return {
        allowed: false,
        reason: `Model tier '${model.required_tier}' exceeds policy maximum '${policy.max_tier}'`,
        requires_escalation: false,
        policy_id: policy.policy_id,
        model,
      };
    }

    // Check allowed_models (if specified, must be in list)
    if (policy.allowed_models && policy.allowed_models.length > 0) {
      if (!policy.allowed_models.includes(modelId)) {
        return {
          allowed: false,
          reason: `Model '${modelId}' is not in the allowed models list for policy '${policy.policy_id}'`,
          requires_escalation: false,
          policy_id: policy.policy_id,
          model,
        };
      }
    }

    // Check CIBA escalation requirement for ADVANCED+ models
    const requiresEscalation = policy.require_human_approval_for_advanced === true
      && modelTierLevel >= AI_MODEL_TIER_HIERARCHY['ADVANCED'];

    this.logger.debug(
      `Model access: agent=${agentSpiffeId} model=${modelId} ` +
      `allowed=true escalation=${requiresEscalation}`,
    );

    return {
      allowed: true,
      requires_escalation: requiresEscalation,
      policy_id: policy.policy_id,
      model,
    };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  /**
   * Match an agent SPIFFE ID against a policy pattern.
   * Supports:
   * - Exact match
   * - Glob "*" (any characters within a segment or across segments)
   * - Prefix match with trailing "*"
   */
  private matchesPattern(agentId: string, pattern: string): boolean {
    if (pattern === '*') return true;
    if (pattern === agentId) return true;

    // Convert glob pattern to regex
    const regexStr = pattern
      .replace(/[.+^${}()|[\]\\]/g, '\\$&') // escape regex special chars (except *)
      .replace(/\*/g, '.*');                 // * → .*

    try {
      return new RegExp(`^${regexStr}$`).test(agentId);
    } catch {
      return false;
    }
  }

  private async findPolicyForPattern(pattern: string): Promise<ModelAccessPolicy | null> {
    const cached = this.policyCache.get(pattern);
    if (cached) return cached;

    const raw = await this.redis.get(`${AI_MODEL_POLICY_CACHE_PREFIX}${pattern}`);
    if (!raw) return null;

    return JSON.parse(raw) as ModelAccessPolicy;
  }

  private unknownModelPlaceholder(modelId: string): AiModelDefinition {
    return {
      model_id: modelId,
      model_name: 'Unknown',
      provider: 'CUSTOM' as AiModelProvider,
      required_tier: 'ADVANCED' as AiModelTier,
      max_context_tokens: 0,
      cost_per_1k_input_tokens: 0,
      cost_per_1k_output_tokens: 0,
      has_safety_filter: false,
      supports_tool_use: false,
      tags: [],
      enabled: false,
    };
  }

  /**
   * Seed built-in platform models on startup.
   * These represent the canonical models supported by the platform.
   */
  private seedBuiltInModels(): void {
    const builtInModels: AiModelDefinition[] = [
      {
        model_id: 'claude-opus-4-7',
        model_name: 'Claude Opus 4.7',
        provider: 'ANTHROPIC',
        required_tier: 'ADVANCED',
        max_context_tokens: 200_000,
        cost_per_1k_input_tokens: 0.015,
        cost_per_1k_output_tokens: 0.075,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['flagship', 'reasoning', 'coding'],
        enabled: true,
      },
      {
        model_id: 'claude-sonnet-4-6',
        model_name: 'Claude Sonnet 4.6',
        provider: 'ANTHROPIC',
        required_tier: 'STANDARD',
        max_context_tokens: 200_000,
        cost_per_1k_input_tokens: 0.003,
        cost_per_1k_output_tokens: 0.015,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['balanced', 'coding', 'analysis'],
        enabled: true,
      },
      {
        model_id: 'claude-haiku-4-5-20251001',
        model_name: 'Claude Haiku 4.5',
        provider: 'ANTHROPIC',
        required_tier: 'BASIC',
        max_context_tokens: 200_000,
        cost_per_1k_input_tokens: 0.0008,
        cost_per_1k_output_tokens: 0.004,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['fast', 'lightweight', 'high-throughput'],
        enabled: true,
      },
      {
        model_id: 'gpt-4o',
        model_name: 'GPT-4o',
        provider: 'OPENAI',
        required_tier: 'ADVANCED',
        max_context_tokens: 128_000,
        cost_per_1k_input_tokens: 0.005,
        cost_per_1k_output_tokens: 0.015,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['multimodal', 'reasoning'],
        enabled: true,
      },
      {
        model_id: 'gpt-4o-mini',
        model_name: 'GPT-4o Mini',
        provider: 'OPENAI',
        required_tier: 'STANDARD',
        max_context_tokens: 128_000,
        cost_per_1k_input_tokens: 0.00015,
        cost_per_1k_output_tokens: 0.0006,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['fast', 'cost-effective'],
        enabled: true,
      },
      {
        model_id: 'gemini-2.5-pro',
        model_name: 'Gemini 2.5 Pro',
        provider: 'GOOGLE',
        required_tier: 'ADVANCED',
        max_context_tokens: 1_000_000,
        cost_per_1k_input_tokens: 0.0035,
        cost_per_1k_output_tokens: 0.0105,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['large-context', 'multimodal'],
        enabled: true,
      },
      {
        model_id: 'gemini-2.0-flash',
        model_name: 'Gemini 2.0 Flash',
        provider: 'GOOGLE',
        required_tier: 'STANDARD',
        max_context_tokens: 1_000_000,
        cost_per_1k_input_tokens: 0.00010,
        cost_per_1k_output_tokens: 0.00040,
        has_safety_filter: true,
        supports_tool_use: true,
        tags: ['fast', 'large-context'],
        enabled: true,
      },
    ];

    for (const model of builtInModels) {
      this.modelRegistry.set(model.model_id, model);
    }

    this.logger.log(`Model registry seeded with ${builtInModels.length} built-in models`);
  }
}
