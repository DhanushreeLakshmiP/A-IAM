import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Autonomy tier configuration defining CIBA requirements, scope restrictions,
 * and monitoring intensity for each tier.
 */
export interface AutonomyTierConfig {
  tier: string;
  name: string;
  description: string;
  /** Whether every action requires CIBA human approval */
  cibaRequiredForAll: boolean;
  /** Action types that require CIBA regardless of other policies */
  cibaRequiredActions: string[];
  /** Allowed action types (empty = all allowed) */
  allowedActions: string[];
  /** Disallowed action types */
  disallowedActions: string[];
  /** Maximum scope depth allowed */
  maxScopeDepth: number;
  /** Monitoring intensity multiplier (1.0 = normal, higher = more monitoring) */
  monitoringIntensity: number;
}

/**
 * Result of a tiered autonomy evaluation.
 */
export interface AutonomyEvaluationResult {
  /** Whether the action is allowed at this tier */
  allowed: boolean;
  /** Agent's autonomy tier */
  tier: string;
  /** Whether CIBA escalation is required */
  cibaRequired: boolean;
  /** Reason for the decision */
  reason: string;
  /** Tier configuration applied */
  tierConfig: AutonomyTierConfig;
  /** Monitoring intensity for this action */
  monitoringIntensity: number;
  /** Evaluated at timestamp */
  evaluatedAt: Date;
}

/**
 * Tiered Autonomy Service — Sprint 12 Task 12.3
 *
 * Implements tiered autonomy levels: observation-only, human-supervised,
 * semi-autonomous, fully-autonomous — each tier with different CIBA
 * escalation requirements, scope limits, and monitoring intensity.
 *
 * Per FR-10: tiered autonomy levels with different CIBA escalation and
 * scope restrictions per tier.
 */
@Injectable()
export class TieredAutonomyService {
  private readonly logger = new Logger(TieredAutonomyService.name);
  private readonly tierConfigs: Map<string, AutonomyTierConfig> = new Map();

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.initializeDefaultTiers();
    this.logger.log('Tiered autonomy service initialized');
  }

  /**
   * Evaluate an agent's action against its autonomy tier.
   *
   * Returns whether the action is allowed, whether CIBA is required,
   * and the monitoring intensity for the action.
   */
  async evaluate(
    agentSpiffeId: string,
    resource: string,
    action: string,
    autonomyTierOverride?: string,
    context?: Record<string, unknown>,
  ): Promise<AutonomyEvaluationResult> {
    // Look up agent's autonomy level from registry
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
    });

    const tier = autonomyTierOverride || agent?.autonomyLevel || 'HUMAN_APPROVED';
    const tierConfig = this.tierConfigs.get(tier);

    if (!tierConfig) {
      return {
        allowed: false,
        tier,
        cibaRequired: true,
        reason: `Unknown autonomy tier: ${tier}`,
        tierConfig: this.tierConfigs.get('HUMAN_APPROVED')!,
        monitoringIntensity: 3.0,
        evaluatedAt: new Date(),
      };
    }

    // Check if action is disallowed at this tier
    if (tierConfig.disallowedActions.includes(action)) {
      const result: AutonomyEvaluationResult = {
        allowed: false,
        tier,
        cibaRequired: false,
        reason: `Action "${action}" is not permitted at autonomy tier "${tierConfig.name}"`,
        tierConfig,
        monitoringIntensity: tierConfig.monitoringIntensity,
        evaluatedAt: new Date(),
      };

      await this.emitAuditEvent(agentSpiffeId, resource, action, result);
      return result;
    }

    // Check if action is within allowed actions (if allowedActions is not empty)
    if (tierConfig.allowedActions.length > 0 && !tierConfig.allowedActions.includes(action)) {
      const result: AutonomyEvaluationResult = {
        allowed: false,
        tier,
        cibaRequired: false,
        reason: `Action "${action}" not in allowed actions for tier "${tierConfig.name}": [${tierConfig.allowedActions.join(', ')}]`,
        tierConfig,
        monitoringIntensity: tierConfig.monitoringIntensity,
        evaluatedAt: new Date(),
      };

      await this.emitAuditEvent(agentSpiffeId, resource, action, result);
      return result;
    }

    // Determine if CIBA is required
    const cibaRequired = tierConfig.cibaRequiredForAll || tierConfig.cibaRequiredActions.includes(action);

    const result: AutonomyEvaluationResult = {
      allowed: true,
      tier,
      cibaRequired,
      reason: cibaRequired
        ? `Action allowed at tier "${tierConfig.name}" but requires CIBA human approval`
        : `Action allowed at tier "${tierConfig.name}" — autonomous execution permitted`,
      tierConfig,
      monitoringIntensity: tierConfig.monitoringIntensity,
      evaluatedAt: new Date(),
    };

    await this.emitAuditEvent(agentSpiffeId, resource, action, result);
    return result;
  }

  /**
   * Get the tier configuration for a given level.
   */
  getTierConfig(tier: string): AutonomyTierConfig | undefined {
    return this.tierConfigs.get(tier);
  }

  /**
   * List all tier configurations.
   */
  listTierConfigs(): AutonomyTierConfig[] {
    return Array.from(this.tierConfigs.values());
  }

  /**
   * Update a tier configuration.
   */
  updateTierConfig(tier: string, config: Partial<AutonomyTierConfig>): AutonomyTierConfig | undefined {
    const existing = this.tierConfigs.get(tier);
    if (!existing) return undefined;

    const updated = { ...existing, ...config, tier };
    this.tierConfigs.set(tier, updated);
    this.logger.log(`Tier config updated: ${tier}`);
    return updated;
  }

  private async emitAuditEvent(
    agentSpiffeId: string,
    resource: string,
    action: string,
    result: AutonomyEvaluationResult,
  ): Promise<void> {
    await this.auditService.emit({
      agentId: agentSpiffeId,
      resource,
      action: result.cibaRequired ? 'AUTONOMY_TIER_CIBA_ESCALATION' : 'AUTONOMY_TIER_EVALUATED',
      authorizationDecision: result.allowed ? (result.cibaRequired ? 'ESCALATE' : 'ALLOW') : 'DENY',
      metadata: {
        tier: result.tier,
        requestedAction: action,
        cibaRequired: result.cibaRequired,
        monitoringIntensity: result.monitoringIntensity,
        reason: result.reason,
      },
    });
  }

  /**
   * Initialize default autonomy tier configurations.
   *
   * Four tiers per FR-10, each with progressively less human oversight:
   * 1. OBSERVATION_ONLY — can only observe, no write/execute
   * 2. HUMAN_APPROVED — all actions require CIBA human approval
   * 3. SEMI_AUTONOMOUS — low-risk actions autonomous, high-risk require CIBA
   * 4. FULLY_AUTONOMOUS — all actions autonomous (CIBA only for critical)
   */
  private initializeDefaultTiers(): void {
    this.tierConfigs.set('OBSERVATION_ONLY', {
      tier: 'OBSERVATION_ONLY',
      name: 'Observation Only',
      description: 'Agent can only observe and read — no write, delete, or execute operations',
      cibaRequiredForAll: false,
      cibaRequiredActions: [],
      allowedActions: ['read', 'query', 'list', 'observe'],
      disallowedActions: ['write', 'delete', 'update', 'create', 'execute', 'transfer'],
      maxScopeDepth: 1,
      monitoringIntensity: 1.0,
    });

    this.tierConfigs.set('HUMAN_APPROVED', {
      tier: 'HUMAN_APPROVED',
      name: 'Human Supervised',
      description: 'All non-read actions require CIBA human approval before execution',
      cibaRequiredForAll: false,
      cibaRequiredActions: ['write', 'delete', 'update', 'create', 'execute', 'transfer'],
      allowedActions: [],
      disallowedActions: [],
      maxScopeDepth: 2,
      monitoringIntensity: 2.0,
    });

    this.tierConfigs.set('SEMI_AUTONOMOUS', {
      tier: 'SEMI_AUTONOMOUS',
      name: 'Semi-Autonomous',
      description: 'Low-risk actions execute autonomously; high-risk require CIBA approval',
      cibaRequiredForAll: false,
      cibaRequiredActions: ['delete', 'execute', 'transfer'],
      allowedActions: [],
      disallowedActions: [],
      maxScopeDepth: 3,
      monitoringIntensity: 1.5,
    });

    this.tierConfigs.set('FULLY_AUTONOMOUS', {
      tier: 'FULLY_AUTONOMOUS',
      name: 'Fully Autonomous',
      description: 'All actions execute autonomously (CIBA only for explicitly critical resources)',
      cibaRequiredForAll: false,
      cibaRequiredActions: [],
      allowedActions: [],
      disallowedActions: [],
      maxScopeDepth: 5,
      monitoringIntensity: 1.0,
    });
  }
}
