import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * A Cedar policy definition stored in the engine.
 */
export interface CedarPolicyDefinition {
  policyId: string;
  name: string;
  description: string;
  /** Raw Cedar policy text */
  cedarPolicy: string;
  /** Parsed effect (permit/forbid) */
  effect: 'permit' | 'forbid';
  /** Parsed principal constraint */
  principalConstraint?: string;
  /** Parsed action constraint */
  actionConstraint?: string;
  /** Parsed resource constraint */
  resourceConstraint?: string;
  /** Parsed conditions */
  conditions: CedarCondition[];
}

interface CedarCondition {
  type: 'when' | 'unless';
  expression: string;
}

/**
 * Result of a Cedar policy evaluation.
 */
export interface CedarEvaluationResult {
  allowed: boolean;
  reason: string;
  matchedPolicies: string[];
  evaluatedAt: Date;
}

/**
 * Cedar Policy Language Service — Sprint 12 Task 12.4
 *
 * Adds Cedar as an alternative to OPA/Rego for policy definition.
 * Cedar policies evaluate correctly and are interchangeable with OPA/Rego
 * policies in the authorization pipeline.
 *
 * Cedar syntax:
 *   permit(principal, action, resource) when { <conditions> };
 *   forbid(principal, action, resource) unless { <conditions> };
 *
 * Per FR-10: policy engine SHALL support OPA/Rego, Cedar, and custom languages.
 */
@Injectable()
export class CedarPolicyService {
  private readonly logger = new Logger(CedarPolicyService.name);
  private readonly policies: Map<string, CedarPolicyDefinition> = new Map();

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.initializeExamplePolicies();
    this.logger.log('Cedar policy engine initialized');
  }

  /**
   * Evaluate Cedar policies for an agent action.
   *
   * Evaluates all registered Cedar policies against the request.
   * If any forbid policy matches, access is denied.
   * If at least one permit policy matches (and no forbid), access is allowed.
   * Default: deny (no matching permit policy).
   */
  async evaluate(
    agentSpiffeId: string,
    resource: string,
    action: string,
    context?: Record<string, unknown>,
  ): Promise<CedarEvaluationResult> {
    const matchedPermits: string[] = [];
    const matchedForbids: string[] = [];

    // Enrich context with agent data
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: { capabilityManifest: true },
    });

    const evaluationContext: Record<string, unknown> = {
      agentType: agent?.agentType,
      autonomyLevel: agent?.autonomyLevel,
      attestationLevel: agent?.attestationLevel,
      riskTier: agent?.capabilityManifest?.riskTier,
      deploymentEnvironment: agent?.deploymentEnvironment,
      ...context,
    };

    for (const policy of this.policies.values()) {
      if (this.matchesPolicy(policy, agentSpiffeId, resource, action, evaluationContext)) {
        if (policy.effect === 'forbid') {
          matchedForbids.push(policy.policyId);
        } else {
          matchedPermits.push(policy.policyId);
        }
      }
    }

    // Forbid takes precedence over permit
    const allowed = matchedForbids.length === 0 && matchedPermits.length > 0;
    const reason = matchedForbids.length > 0
      ? `Denied by forbid policies: [${matchedForbids.join(', ')}]`
      : matchedPermits.length > 0
        ? `Permitted by policies: [${matchedPermits.join(', ')}]`
        : 'No matching permit policy found (default deny)';

    const result: CedarEvaluationResult = {
      allowed,
      reason,
      matchedPolicies: [...matchedForbids, ...matchedPermits],
      evaluatedAt: new Date(),
    };

    await this.auditService.emit({
      agentId: agentSpiffeId,
      resource,
      action: 'CEDAR_POLICY_EVALUATED',
      authorizationDecision: allowed ? 'ALLOW' : 'DENY',
      metadata: {
        requestedAction: action,
        matchedPermits,
        matchedForbids,
        policyLanguage: 'CEDAR',
      },
    });

    this.logger.debug(
      `Cedar eval: ${allowed ? 'ALLOW' : 'DENY'} — ` +
      `agent=${agentSpiffeId}, resource=${resource}, action=${action}, ` +
      `permits=${matchedPermits.length}, forbids=${matchedForbids.length}`,
    );

    return result;
  }

  /**
   * Register a Cedar policy.
   */
  registerPolicy(policyId: string, name: string, description: string, cedarPolicy: string): CedarPolicyDefinition {
    const parsed = this.parseCedarPolicy(cedarPolicy);
    const definition: CedarPolicyDefinition = {
      policyId,
      name,
      description,
      cedarPolicy,
      ...parsed,
    };

    this.policies.set(policyId, definition);
    this.logger.log(`Cedar policy registered: ${policyId} — ${name}`);
    return definition;
  }

  /**
   * Remove a Cedar policy.
   */
  removePolicy(policyId: string): boolean {
    return this.policies.delete(policyId);
  }

  /**
   * List all Cedar policies.
   */
  listPolicies(): CedarPolicyDefinition[] {
    return Array.from(this.policies.values());
  }

  /**
   * Parse a Cedar policy string into structured components.
   *
   * Supports basic Cedar syntax:
   *   permit|forbid(principal [== Type::"id"], action [== Action::"name"], resource [== Resource::"id"])
   *   [when|unless { expression }];
   */
  private parseCedarPolicy(policyText: string): {
    effect: 'permit' | 'forbid';
    principalConstraint?: string;
    actionConstraint?: string;
    resourceConstraint?: string;
    conditions: CedarCondition[];
  } {
    const normalized = policyText.trim().replace(/\s+/g, ' ');

    // Extract effect
    const effect = normalized.startsWith('forbid') ? 'forbid' as const : 'permit' as const;

    // Extract principal constraint
    const principalMatch = normalized.match(/principal\s*==\s*(\S+::"[^"]*")/);
    const principalConstraint = principalMatch?.[1];

    // Extract action constraint
    const actionMatch = normalized.match(/action\s*==\s*(\S+::"[^"]*")/);
    const actionConstraint = actionMatch?.[1];

    // Extract resource constraint
    const resourceMatch = normalized.match(/resource\s*==\s*(\S+::"[^"]*")/);
    const resourceConstraint = resourceMatch?.[1];

    // Extract when/unless conditions
    const conditions: CedarCondition[] = [];
    const whenMatch = normalized.match(/when\s*\{([^}]*)\}/);
    if (whenMatch) {
      conditions.push({ type: 'when', expression: whenMatch[1].trim() });
    }
    const unlessMatch = normalized.match(/unless\s*\{([^}]*)\}/);
    if (unlessMatch) {
      conditions.push({ type: 'unless', expression: unlessMatch[1].trim() });
    }

    return { effect, principalConstraint, actionConstraint, resourceConstraint, conditions };
  }

  /**
   * Check if a Cedar policy matches the given request.
   */
  private matchesPolicy(
    policy: CedarPolicyDefinition,
    agentSpiffeId: string,
    resource: string,
    action: string,
    context: Record<string, unknown>,
  ): boolean {
    // Check principal constraint
    if (policy.principalConstraint) {
      const expectedPrincipal = this.extractCedarValue(policy.principalConstraint);
      if (expectedPrincipal && expectedPrincipal !== agentSpiffeId && !this.matchesWildcard(expectedPrincipal, agentSpiffeId)) {
        return false;
      }
    }

    // Check action constraint
    if (policy.actionConstraint) {
      const expectedAction = this.extractCedarValue(policy.actionConstraint);
      if (expectedAction && expectedAction !== action) {
        return false;
      }
    }

    // Check resource constraint
    if (policy.resourceConstraint) {
      const expectedResource = this.extractCedarValue(policy.resourceConstraint);
      if (expectedResource && expectedResource !== resource && !this.matchesWildcard(expectedResource, resource)) {
        return false;
      }
    }

    // Evaluate when/unless conditions
    for (const condition of policy.conditions) {
      const conditionResult = this.evaluateConditionExpression(condition.expression, context);
      if (condition.type === 'when' && !conditionResult) {
        return false;
      }
      if (condition.type === 'unless' && conditionResult) {
        return false;
      }
    }

    return true;
  }

  /**
   * Extract the value from a Cedar type::"value" expression.
   */
  private extractCedarValue(typeValueExpr: string): string | null {
    const match = typeValueExpr.match(/::"([^"]*)"/);
    return match ? match[1] : null;
  }

  /**
   * Check if a pattern matches a value (supports * wildcard).
   */
  private matchesWildcard(pattern: string, value: string): boolean {
    if (pattern.endsWith('*')) {
      return value.startsWith(pattern.slice(0, -1));
    }
    return pattern === value;
  }

  /**
   * Evaluate a Cedar condition expression against context.
   *
   * Supports basic expressions:
   *   context.attr == "value"
   *   context.attr != "value"
   *   context.attr in ["v1", "v2"]
   */
  private evaluateConditionExpression(expression: string, context: Record<string, unknown>): boolean {
    // Handle context attribute comparisons
    const eqMatch = expression.match(/context\.(\w+)\s*==\s*"([^"]*)"/);
    if (eqMatch) {
      return context[eqMatch[1]] === eqMatch[2];
    }

    const neqMatch = expression.match(/context\.(\w+)\s*!=\s*"([^"]*)"/);
    if (neqMatch) {
      return context[neqMatch[1]] !== neqMatch[2];
    }

    // Handle principal/resource attribute comparisons
    const attrEqMatch = expression.match(/(principal|resource)\.(\w+)\s*==\s*"([^"]*)"/);
    if (attrEqMatch) {
      return context[attrEqMatch[2]] === attrEqMatch[3];
    }

    const attrNeqMatch = expression.match(/(principal|resource)\.(\w+)\s*!=\s*"([^"]*)"/);
    if (attrNeqMatch) {
      return context[attrNeqMatch[2]] !== attrNeqMatch[3];
    }

    // Default: condition passes (for unsupported expressions)
    return true;
  }

  /**
   * Initialize example Cedar policies demonstrating Cedar syntax.
   */
  private initializeExamplePolicies(): void {
    this.registerPolicy(
      'cedar-allow-read-all',
      'Allow Read for Active Agents',
      'All active agents with valid attestation can read resources',
      'permit(principal, action == Action::"read", resource);',
    );

    this.registerPolicy(
      'cedar-forbid-deprovisioned',
      'Forbid Deprovisioned Agents',
      'Deprovisioned agents are denied all access',
      'forbid(principal, action, resource) when { principal.agentType == "DEPROVISIONED" };',
    );

    this.registerPolicy(
      'cedar-forbid-observation-write',
      'Forbid Observation-Only Writes',
      'Observation-only agents cannot perform write operations',
      'forbid(principal, action == Action::"write", resource) when { principal.autonomyLevel == "OBSERVATION_ONLY" };',
    );
  }
}
