import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Policy evaluation input containing agent identity and request context.
 */
export interface PolicyInput {
  /** Agent's SPIFFE ID */
  agentId: string;
  /** Agent database UUID */
  agentUuid?: string;
  /** Agent type (AUTONOMOUS, DELEGATED, etc.) */
  agentType?: string;
  /** Autonomy level */
  autonomyLevel?: string;
  /** Agent's attestation level */
  attestationLevel?: string;
  /** Risk tier from capability manifest */
  riskTier?: string;
  /** Deployment environment */
  deploymentEnvironment?: string;
  /** Target resource being accessed */
  resource: string;
  /** Action being performed */
  action: string;
  /** Allowed tools from capability manifest */
  allowedTools?: string[];
  /** Allowed resources from capability manifest */
  allowedResources?: string[];
  /** Additional context attributes */
  context?: Record<string, unknown>;
}

/**
 * Policy evaluation result.
 */
export interface PolicyResult {
  allowed: boolean;
  reason: string;
  policyId: string;
  evaluatedAt: Date;
  input: PolicyInput;
}

/**
 * Policy definition for ABAC evaluation.
 */
export interface PolicyRule {
  id: string;
  name: string;
  description: string;
  /** Conditions that must ALL be true for the rule to match */
  conditions: PolicyCondition[];
  /** Effect when the rule matches: ALLOW or DENY */
  effect: 'ALLOW' | 'DENY';
  /** Priority (lower = higher priority) */
  priority: number;
}

export interface PolicyCondition {
  attribute: string;
  operator: 'equals' | 'not_equals' | 'in' | 'not_in' | 'contains' | 'matches' | 'gte' | 'lte';
  value: unknown;
}

/**
 * OPA/Rego Policy Engine Service — Sprint 6 Task 6.7
 *
 * Basic ABAC (Attribute-Based Access Control) policy engine for agent access control.
 * Evaluates agent identity attributes + resource attributes against policy rules.
 *
 * Architecture:
 * - In production: delegates to OPA sidecar via REST API for Rego policy evaluation
 * - Fallback: built-in ABAC evaluation engine for development/testing
 *
 * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 8):
 * Policies SHALL be versioned, reviewable, and consistently evaluated across components.
 */
@Injectable()
export class PolicyEngineService {
  private readonly logger = new Logger(PolicyEngineService.name);
  private readonly opaUrl: string;
  /** Timeout for OPA sidecar HTTP calls (3 s). */
  private readonly OPA_TIMEOUT_MS = 3_000;
  private readonly policies: Map<string, PolicyRule> = new Map();

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.opaUrl = this.configService.get<string>('app.opa.url', 'http://localhost:8181');
    this.initializeDefaultPolicies();
    this.logger.log('Policy engine initialized with default ABAC policies');
  }

  /**
   * Evaluate a policy decision for an agent action.
   *
   * First attempts OPA sidecar evaluation, falls back to built-in ABAC engine.
   */
  async evaluate(input: PolicyInput): Promise<PolicyResult> {
    let result: PolicyResult;

    // Try OPA sidecar first
    try {
      result = await this.evaluateViaOpa(input);
    } catch (opaError) {
      // Log the OPA failure so operators can detect misconfiguration / outages
      this.logger.warn(
        `OPA evaluation failed — falling back to built-in ABAC engine. ` +
        `Error: ${opaError instanceof Error ? opaError.message : String(opaError)}`,
      );
      result = this.evaluateBuiltIn(input);
    }

    // Emit audit event for every policy evaluation
    await this.auditService.emit({
      agentId: input.agentUuid || input.agentId,
      resource: input.resource,
      action: 'POLICY_EVALUATED',
      authorizationDecision: result.allowed ? 'ALLOW' : 'DENY',
      metadata: {
        policyId: result.policyId,
        reason: result.reason,
        requestedAction: input.action,
        attestationLevel: input.attestationLevel,
        riskTier: input.riskTier,
      },
    });

    this.logger.debug(
      `Policy eval: ${result.allowed ? 'ALLOW' : 'DENY'} — ` +
      `agent=${input.agentId}, resource=${input.resource}, action=${input.action}, ` +
      `policy=${result.policyId}`,
    );

    return result;
  }

  /**
   * Evaluate policy via OPA sidecar REST API.
   */
  private async evaluateViaOpa(input: PolicyInput): Promise<PolicyResult> {
    const opaInput = {
      input: {
        agent: {
          spiffe_id: input.agentId,
          agent_type: input.agentType,
          autonomy_level: input.autonomyLevel,
          attestation_level: input.attestationLevel,
          risk_tier: input.riskTier,
          deployment_environment: input.deploymentEnvironment,
          allowed_tools: input.allowedTools || [],
          allowed_resources: input.allowedResources || [],
        },
        resource: input.resource,
        action: input.action,
        context: input.context || {},
      },
    };

    const response = await fetch(`${this.opaUrl}/v1/data/agentiam/authz`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(opaInput),
      signal: AbortSignal.timeout(this.OPA_TIMEOUT_MS),
    });

    if (!response.ok) {
      throw new Error(`OPA evaluation failed: ${response.status}`);
    }

    const data = await response.json() as any;
    const allowed = data.result?.allow === true;

    return {
      allowed,
      reason: data.result?.reason || (allowed ? 'OPA policy allows' : 'OPA policy denies'),
      policyId: 'opa:agentiam/authz',
      evaluatedAt: new Date(),
      input,
    };
  }

  /**
   * Built-in ABAC policy evaluation engine (fallback when OPA is unavailable).
   *
   * Evaluates registered policy rules against the input attributes.
   * Rules are evaluated in priority order; first matching rule determines the outcome.
   * Default: DENY (deny-by-default).
   */
  private evaluateBuiltIn(input: PolicyInput): PolicyResult {
    const sortedRules = Array.from(this.policies.values()).sort(
      (a, b) => a.priority - b.priority,
    );

    for (const rule of sortedRules) {
      if (this.matchesRule(input, rule)) {
        return {
          allowed: rule.effect === 'ALLOW',
          reason: `${rule.effect} by rule: ${rule.name} (${rule.description})`,
          policyId: `builtin:${rule.id}`,
          evaluatedAt: new Date(),
          input,
        };
      }
    }

    // Default deny
    return {
      allowed: false,
      reason: 'No matching policy rule found (default deny)',
      policyId: 'builtin:default-deny',
      evaluatedAt: new Date(),
      input,
    };
  }

  /**
   * Check if a policy rule matches the input attributes.
   */
  private matchesRule(input: PolicyInput, rule: PolicyRule): boolean {
    return rule.conditions.every((condition) => {
      const attributeValue = this.resolveAttribute(input, condition.attribute);
      return this.evaluateCondition(attributeValue, condition.operator, condition.value);
    });
  }

  /**
   * Resolve an attribute path from the policy input.
   */
  private resolveAttribute(input: PolicyInput, attribute: string): unknown {
    const attributeMap: Record<string, unknown> = {
      'agent.type': input.agentType,
      'agent.autonomyLevel': input.autonomyLevel,
      'agent.attestationLevel': input.attestationLevel,
      'agent.riskTier': input.riskTier,
      'agent.deploymentEnvironment': input.deploymentEnvironment,
      'agent.allowedTools': input.allowedTools,
      'agent.allowedResources': input.allowedResources,
      'resource': input.resource,
      'action': input.action,
    };

    // Check direct attribute map first
    if (attribute in attributeMap) {
      return attributeMap[attribute];
    }

    // Check context
    if (attribute.startsWith('context.') && input.context) {
      const contextKey = attribute.slice('context.'.length);
      return input.context[contextKey];
    }

    return undefined;
  }

  /**
   * Evaluate a single condition.
   */
  private evaluateCondition(
    attributeValue: unknown,
    operator: PolicyCondition['operator'],
    conditionValue: unknown,
  ): boolean {
    switch (operator) {
      case 'equals':
        return attributeValue === conditionValue;
      case 'not_equals':
        return attributeValue !== conditionValue;
      case 'in':
        return Array.isArray(conditionValue) && conditionValue.includes(attributeValue);
      case 'not_in':
        return Array.isArray(conditionValue) && !conditionValue.includes(attributeValue);
      case 'contains':
        return Array.isArray(attributeValue) && attributeValue.includes(conditionValue);
      case 'matches': {
        if (typeof attributeValue !== 'string' || typeof conditionValue !== 'string') {
          return false;
        }
        // Guard against ReDoS: reject patterns that are excessively long or contain
        // known catastrophic-backtracking structures before compiling the RegExp.
        if (conditionValue.length > 200) {
          this.logger.warn(`Policy 'matches' condition rejected: pattern too long (${conditionValue.length} chars)`);
          return false;
        }
        // Disallow nested quantifiers, e.g. (a+)+ or (a*)* which cause exponential backtracking
        if (/(\(.*[*+?]\).*[*+?]|\[[^\]]*\][*+?]{2})/.test(conditionValue)) {
          this.logger.warn(`Policy 'matches' condition rejected: potentially catastrophic pattern`);
          return false;
        }
        try {
          return new RegExp(conditionValue).test(attributeValue);
        } catch {
          this.logger.warn(`Policy 'matches' condition has invalid regex: ${conditionValue}`);
          return false;
        }
      }
      case 'gte':
        return typeof attributeValue === 'number' &&
          typeof conditionValue === 'number' &&
          attributeValue >= conditionValue;
      case 'lte':
        return typeof attributeValue === 'number' &&
          typeof conditionValue === 'number' &&
          attributeValue <= conditionValue;
      default:
        return false;
    }
  }

  /**
   * Register a new policy rule.
   */
  registerPolicy(rule: PolicyRule): void {
    this.policies.set(rule.id, rule);
    this.logger.log(`Policy registered: ${rule.id} — ${rule.name}`);
  }

  /**
   * Remove a policy rule.
   */
  removePolicy(ruleId: string): boolean {
    return this.policies.delete(ruleId);
  }

  /**
   * List all registered policy rules.
   */
  listPolicies(): PolicyRule[] {
    return Array.from(this.policies.values()).sort((a, b) => a.priority - b.priority);
  }

  /**
   * Enrich a policy input with agent data from the database.
   */
  async enrichInput(agentUuid: string, resource: string, action: string, context?: Record<string, unknown>): Promise<PolicyInput> {
    const agent = await this.prisma.agent.findUnique({
      where: { id: agentUuid, deletedAt: null },
      include: { capabilityManifest: true },
    });

    if (!agent) {
      return {
        agentId: agentUuid,
        agentUuid,
        resource,
        action,
        context,
      };
    }

    return {
      agentId: agent.spiffeId,
      agentUuid: agent.id,
      agentType: agent.agentType,
      autonomyLevel: agent.autonomyLevel,
      attestationLevel: agent.attestationLevel || 'BASIC',
      riskTier: agent.capabilityManifest?.riskTier || 'MEDIUM',
      deploymentEnvironment: agent.deploymentEnvironment,
      allowedTools: agent.capabilityManifest?.allowedTools || [],
      allowedResources: agent.capabilityManifest?.allowedResources || [],
      resource,
      action,
      context,
    };
  }

  /**
   * Initialize default ABAC policy rules.
   *
   * These encode basic security policies aligned with the IETF draft:
   * - Deprovisioned/quarantined agents are denied
   * - Production requires at least STANDARD attestation
   * - CRITICAL risk agents require HIGH attestation
   * - OBSERVATION_ONLY agents cannot perform write actions
   */
  private initializeDefaultPolicies(): void {
    // Rule 1: Deny deprovisioned agents (highest priority)
    this.registerPolicy({
      id: 'deny-inactive-agents',
      name: 'Deny Inactive Agents',
      description: 'Agents in DEPROVISIONED or QUARANTINED status are always denied',
      priority: 1,
      effect: 'DENY',
      conditions: [
        { attribute: 'agent.type', operator: 'in', value: ['DEPROVISIONED', 'QUARANTINED'] },
      ],
    });

    // Rule 2: Production requires STANDARD+ attestation
    this.registerPolicy({
      id: 'production-attestation-requirement',
      name: 'Production Attestation Requirement',
      description: 'Production agents require at least STANDARD attestation level',
      priority: 10,
      effect: 'DENY',
      conditions: [
        { attribute: 'agent.deploymentEnvironment', operator: 'equals', value: 'PRODUCTION' },
        { attribute: 'agent.attestationLevel', operator: 'equals', value: 'BASIC' },
      ],
    });

    // Rule 3: CRITICAL risk requires HIGH attestation
    this.registerPolicy({
      id: 'critical-risk-attestation',
      name: 'Critical Risk Attestation',
      description: 'CRITICAL risk agents require HIGH attestation level',
      priority: 15,
      effect: 'DENY',
      conditions: [
        { attribute: 'agent.riskTier', operator: 'equals', value: 'CRITICAL' },
        { attribute: 'agent.attestationLevel', operator: 'not_equals', value: 'HIGH' },
      ],
    });

    // Rule 4: Observation-only agents cannot write
    this.registerPolicy({
      id: 'observation-only-read',
      name: 'Observation Only — Read Access',
      description: 'OBSERVATION_ONLY agents can only perform read operations',
      priority: 20,
      effect: 'DENY',
      conditions: [
        { attribute: 'agent.autonomyLevel', operator: 'equals', value: 'OBSERVATION_ONLY' },
        { attribute: 'action', operator: 'in', value: ['write', 'delete', 'update', 'create', 'execute'] },
      ],
    });

    // Rule 5: Allow active agents with valid attestation (default allow)
    this.registerPolicy({
      id: 'default-allow-active',
      name: 'Default Allow Active Agents',
      description: 'Active agents with valid attestation are allowed by default',
      priority: 100,
      effect: 'ALLOW',
      conditions: [
        { attribute: 'agent.attestationLevel', operator: 'in', value: ['BASIC', 'STANDARD', 'HIGH'] },
      ],
    });
  }
}
