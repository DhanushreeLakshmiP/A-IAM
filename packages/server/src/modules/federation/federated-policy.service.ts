import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  FederatedPolicyContext,
  FederatedPolicyDecision,
  FederationTrustLevel,
} from '@agentiam/shared';

/**
 * FederatedPolicyService — Sprint 20, Task 20.3
 *
 * Authorization policy engine for cross-domain (federated) agent requests.
 * Considers:
 * ▸ Federation trust level  (FULL / PARTIAL / RESTRICTED / UNTRUSTED)
 * ▸ Agent attestation level (HIGH / STANDARD / BASIC)
 * ▸ Inter-org agreement constraints
 * ▸ Same-domain vs. cross-domain request origin
 *
 * Task 20.3 acceptance criteria:
 * ✓ Policies differentiate between same-domain and cross-domain agents
 * ✓ Trust level affects authorization scope
 *
 * Policy decision matrix
 * ──────────────────────
 * ┌────────────┬───────────────────────────────┬───────────────────────────┐
 * │ Trust level │ Allowed action patterns        │ Notes                    │
 * ├────────────┼───────────────────────────────┼───────────────────────────┤
 * │ FULL        │ .*                             │ Same as local; high-risk  │
 * │             │                               │ ops (DELETE_AGENT, EMERG) │
 * │             │                               │ require CIBA escalation   │
 * ├────────────┼───────────────────────────────┼───────────────────────────┤
 * │ PARTIAL     │ ^(read|list|get|query|view     │ Write/mutating actions    │
 * │             │  |fetch):                     │ hard-denied (no CIBA      │
 * │             │                               │ path — trust insufficient)│
 * ├────────────┼───────────────────────────────┼───────────────────────────┤
 * │ RESTRICTED  │ ^(read:public|list:public)     │ Only public resources;    │
 * │             │                               │ all else denied           │
 * ├────────────┼───────────────────────────────┼───────────────────────────┤
 * │ UNTRUSTED   │ (none)                         │ Always deny               │
 * └────────────┴───────────────────────────────┴───────────────────────────┘
 *
 * Important (PR #49 fix): PARTIAL trust never escalates to CIBA.
 * CIBA escalation is reserved for FULL-trust federations where the inter-org
 * agreement explicitly permits supervised write access.  Offering a CIBA path
 * to a PARTIAL-trust org violates least-privilege: the underlying trust
 * relationship is insufficient even with human approval.
 *
 * Integrates with the OPA/Rego engine (Sprint 6/12) by adding federation
 * attributes to the evaluation context.
 *
 * Reference: IETF draft-klrc-aiagent-auth-00 AIMS Layer 8 (Policy)
 */
@Injectable()
export class FederatedPolicyService {
  private readonly logger = new Logger(FederatedPolicyService.name);

  // ─── Policy Tables ─────────────────────────────────────────────────────────

  /**
   * Per-trust-level policy rules.
   *
   * requiresCibaPolicyActions: actions that ESCALATE to human-in-the-loop
   * approval (CIBA).  Empty for PARTIAL / RESTRICTED / UNTRUSTED — those
   * trust levels hard-deny any action that isn't explicitly allowed.
   */
  private static readonly TRUST_LEVEL_POLICIES: Record<
    FederationTrustLevel,
    {
      allowedActionPatterns: RegExp[];
      blockedActionPatterns: RegExp[];
      requiresCibaPolicyActions: RegExp[];
      maxScopeCount: number;
    }
  > = {
    FULL: {
      allowedActionPatterns: [/.*/],
      // Highest-risk destructive operations are blocked by default and require
      // CIBA human-in-the-loop approval before proceeding — even for FULL trust.
      blockedActionPatterns: [/^(DELETE_AGENT|EMERGENCY_REVOC|REVOKE_ALL)/],
      requiresCibaPolicyActions: [/^(DELETE_AGENT|EMERGENCY_REVOC|REVOKE_ALL)/],
      maxScopeCount: 50,
    },
    PARTIAL: {
      allowedActionPatterns: [/^(read|list|get|query|view|fetch):/i],
      blockedActionPatterns: [/^(write|delete|update|create|admin|manage):/i],
      // PARTIAL trust: no CIBA escalation path.  Write actions are hard-denied
      // because the underlying trust relationship is insufficient for supervised
      // write access.  (PR #49 correctness fix.)
      requiresCibaPolicyActions: [],
      maxScopeCount: 20,
    },
    RESTRICTED: {
      allowedActionPatterns: [/^(read:public|list:public)/i],
      blockedActionPatterns: [/.*/], // default-deny; allow patterns win
      requiresCibaPolicyActions: [],
      maxScopeCount: 5,
    },
    UNTRUSTED: {
      allowedActionPatterns: [],
      blockedActionPatterns: [/.*/],
      requiresCibaPolicyActions: [],
      maxScopeCount: 0,
    },
  };

  /**
   * Minimum attestation level required per trust level.
   *
   * A FULL-trust federation requires at least STANDARD attestation because the
   * inter-org agreement grants elevated access.  PARTIAL and RESTRICTED only
   * require BASIC attestation.
   */
  private static readonly ATTESTATION_REQUIREMENTS: Record<
    FederationTrustLevel,
    { minLevel: 'BASIC' | 'STANDARD' | 'HIGH' }
  > = {
    FULL: { minLevel: 'STANDARD' },
    PARTIAL: { minLevel: 'BASIC' },
    RESTRICTED: { minLevel: 'BASIC' },
    UNTRUSTED: { minLevel: 'HIGH' }, // unreachable — always denied
  };

  /** Numeric ordering for attestation levels (used in comparison). */
  private static readonly ATTESTATION_ORDER: Record<string, number> = {
    BASIC: 1,
    STANDARD: 2,
    HIGH: 3,
  };

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Policy Evaluation (Task 20.3) ───────────────────────────────────────────

  /**
   * Evaluate an authorization request for a (potentially) cross-domain agent.
   *
   * Evaluation pipeline:
   *  1. Same-domain → apply standard policy (always ALLOW).
   *  2. UNTRUSTED → hard deny.
   *  3. Attestation level check → deny if below minimum for trust level.
   *  4. Action check → deny or CIBA-escalate blocked actions.
   *  5. Allowlist check → deny actions not in the positive allow list.
   *  6. Scope count limit → deny if too many scopes requested.
   *  7. Compute granted (downscoped) scopes.
   *  8. Build conditions (e.g. agreement binding, audit requirement).
   *  9. Emit audit event and return decision.
   */
  async evaluate(
    context: FederatedPolicyContext,
    systemAgentId: string,
  ): Promise<FederatedPolicyDecision> {
    const startTime = Date.now();

    this.logger.debug(
      `Federated policy evaluation: "${context.agentSpiffeId}" ` +
        `→ "${context.resource}" [${context.action}] ` +
        `(trust=${context.federationTrustLevel}, crossDomain=${context.isCrossDomain})`,
    );

    // Rule 0: same-domain requests bypass federation policy
    if (!context.isCrossDomain) {
      return this.sameDomainDecision(context, startTime);
    }

    const trustPolicy =
      FederatedPolicyService.TRUST_LEVEL_POLICIES[context.federationTrustLevel];

    // Rule 1: UNTRUSTED — deny all
    if (context.federationTrustLevel === 'UNTRUSTED') {
      return this.buildAndEmitDecision({
        allowed: false,
        decision: 'DENY',
        reason: `Cross-domain agent from UNTRUSTED federation is denied all access.`,
        appliedPolicies: ['cross-domain:untrusted-deny'],
        effectiveTrustLevel: context.federationTrustLevel,
        startTime,
        context,
        systemAgentId,
      });
    }

    // Rule 2: Attestation level check
    const attestationCheck = this.checkAttestationLevel(context);
    if (!attestationCheck.pass) {
      return this.buildAndEmitDecision({
        allowed: false,
        decision: 'DENY',
        reason: attestationCheck.reason,
        appliedPolicies: ['cross-domain:attestation-insufficient'],
        effectiveTrustLevel: context.federationTrustLevel,
        startTime,
        context,
        systemAgentId,
      });
    }

    // Rule 3: Action blocked?
    const isBlocked = trustPolicy.blockedActionPatterns.some((p) =>
      p.test(context.action),
    );

    if (isBlocked) {
      // Check if CIBA escalation applies (only for FULL-trust high-risk ops)
      const needsCiba = trustPolicy.requiresCibaPolicyActions.some((p) =>
        p.test(context.action),
      );

      if (needsCiba) {
        return this.buildAndEmitDecision({
          allowed: false,
          decision: 'ESCALATE',
          reason: `Action "${context.action}" requires CIBA human-in-the-loop authorization for ${context.federationTrustLevel}-trust federation.`,
          appliedPolicies: ['cross-domain:ciba-escalation'],
          escalationAction: 'CIBA',
          effectiveTrustLevel: context.federationTrustLevel,
          startTime,
          context,
          systemAgentId,
        });
      }

      return this.buildAndEmitDecision({
        allowed: false,
        decision: 'DENY',
        reason: `Action "${context.action}" is hard-denied for ${context.federationTrustLevel}-trust federation (write/mutating actions not permitted).`,
        appliedPolicies: ['cross-domain:action-blocked'],
        effectiveTrustLevel: context.federationTrustLevel,
        startTime,
        context,
        systemAgentId,
      });
    }

    // Rule 4: Action explicitly allowed?
    const isExplicitlyAllowed = trustPolicy.allowedActionPatterns.some((p) =>
      p.test(context.action),
    );

    if (!isExplicitlyAllowed && context.federationTrustLevel !== 'FULL') {
      return this.buildAndEmitDecision({
        allowed: false,
        decision: 'DENY',
        reason: `Action "${context.action}" is not in the allow-list for ${context.federationTrustLevel}-trust federation.`,
        appliedPolicies: ['cross-domain:action-not-allowed'],
        effectiveTrustLevel: context.federationTrustLevel,
        startTime,
        context,
        systemAgentId,
      });
    }

    // Rule 5: Scope count limit
    if (context.requestedScopes.length > trustPolicy.maxScopeCount) {
      return this.buildAndEmitDecision({
        allowed: false,
        decision: 'DENY',
        reason:
          `Requested ${context.requestedScopes.length} scopes exceeds the maximum ` +
          `${trustPolicy.maxScopeCount} for ${context.federationTrustLevel}-trust federation.`,
        appliedPolicies: ['cross-domain:scope-limit-exceeded'],
        effectiveTrustLevel: context.federationTrustLevel,
        startTime,
        context,
        systemAgentId,
      });
    }

    // Rules 6-8: Compute granted scopes and conditions → ALLOW
    const grantedScopes = this.computeGrantedScopes(
      context.requestedScopes,
      context.federationTrustLevel,
    );

    const conditions = this.buildConditions(context);

    return this.buildAndEmitDecision({
      allowed: true,
      decision: 'ALLOW',
      reason: `Cross-domain access granted at ${context.federationTrustLevel} trust level.`,
      appliedPolicies: [
        'cross-domain:trust-level-check',
        'cross-domain:attestation-check',
        'cross-domain:action-allowed',
        'cross-domain:scope-downscoped',
      ],
      grantedScopes,
      conditions,
      effectiveTrustLevel: context.federationTrustLevel,
      startTime,
      context,
      systemAgentId,
    });
  }

  /**
   * Batch-evaluate multiple cross-domain requests (e.g. for policy simulation).
   */
  async batchEvaluate(
    contexts: FederatedPolicyContext[],
    systemAgentId: string,
  ): Promise<FederatedPolicyDecision[]> {
    return Promise.all(contexts.map((ctx) => this.evaluate(ctx, systemAgentId)));
  }

  /**
   * Get cross-domain policy statistics for the admin console dashboard.
   *
   * Aggregates audit events from the given time window and groups them by
   * trust level for the analytics panel.
   */
  async getCrossDomainPolicyStats(since: Date) {
    const auditEvents = await this.prisma.auditEvent.findMany({
      where: {
        action: {
          in: [
            'FEDERATED_POLICY_EVALUATED',
            'FEDERATED_POLICY_DENIED',
          ] as any,
        },
        timestamp: { gte: since },
      },
      select: { action: true, metadata: true, timestamp: true },
    });

    const total = auditEvents.length;
    const denials = auditEvents.filter(
      (e: any) => e.action === 'FEDERATED_POLICY_DENIED',
    ).length;
    const allows = total - denials;

    const byTrustLevel: Record<string, number> = {};
    for (const event of auditEvents) {
      const meta = event.metadata as Record<string, any>;
      const level = meta?.trustLevel ?? 'UNKNOWN';
      byTrustLevel[level] = (byTrustLevel[level] ?? 0) + 1;
    }

    return { total, allows, denials, byTrustLevel };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────────

  private sameDomainDecision(
    context: FederatedPolicyContext,
    startTime: number,
  ): FederatedPolicyDecision {
    return {
      allowed: true,
      decision: 'ALLOW',
      appliedPolicies: ['same-domain:default-allow'],
      reason: 'Same-domain agent — standard local policy applies.',
      grantedScopes: context.requestedScopes,
      effectiveTrustLevel: 'FULL',
      policyScope: 'SAME_DOMAIN',
      evaluationDurationMs: Date.now() - startTime,
    };
  }

  private checkAttestationLevel(
    context: FederatedPolicyContext,
  ): { pass: boolean; reason: string } {
    const requirement =
      FederatedPolicyService.ATTESTATION_REQUIREMENTS[
        context.federationTrustLevel
      ];
    const agentLevel = context.attestationLevel ?? 'BASIC';
    const minLevel = requirement.minLevel;

    const agentScore =
      FederatedPolicyService.ATTESTATION_ORDER[agentLevel] ?? 0;
    const minScore =
      FederatedPolicyService.ATTESTATION_ORDER[minLevel] ?? 0;

    if (agentScore < minScore) {
      return {
        pass: false,
        reason:
          `Federated agent attestation level "${agentLevel}" is below the minimum ` +
          `"${minLevel}" required for ${context.federationTrustLevel}-trust federation.`,
      };
    }
    return { pass: true, reason: '' };
  }

  /**
   * Downscope requested scopes for the given trust level.
   * Mirrors the scope logic in FederatedIdentityChainService for consistency.
   */
  private computeGrantedScopes(
    requestedScopes: string[],
    trustLevel: FederationTrustLevel,
  ): string[] {
    switch (trustLevel) {
      case 'FULL':
        return requestedScopes;

      case 'PARTIAL': {
        const mutatingPattern = /^(write:|delete:|admin:|manage:|create:|update:)/i;
        return requestedScopes.filter((s) => !mutatingPattern.test(s));
      }

      case 'RESTRICTED': {
        const allowedScopes = new Set(['openid', 'profile', 'email', 'read:public']);
        return requestedScopes.filter((s) => allowedScopes.has(s));
      }

      default:
        return [];
    }
  }

  /**
   * Build the conditions list attached to an ALLOW decision.
   *
   * Conditions are communicated back to the caller so it can enforce
   * them at the resource-server layer (e.g. strip PII from response if
   * 'no-pii-access' is set).
   */
  private buildConditions(context: FederatedPolicyContext): string[] {
    const conditions: string[] = [];

    if (context.federationTrustLevel !== 'FULL') {
      // All non-FULL cross-domain access must be fully audited
      conditions.push('cross-domain-audit-required');
    }

    if (context.interOrgAgreementRef) {
      conditions.push(`bound-to-agreement:${context.interOrgAgreementRef}`);
    }

    if (context.federationTrustLevel === 'RESTRICTED') {
      conditions.push('public-resources-only');
      conditions.push('no-pii-access');
    }

    return conditions;
  }

  /**
   * Emit an audit event and assemble the FederatedPolicyDecision return value.
   */
  private async buildAndEmitDecision(params: {
    allowed: boolean;
    decision: 'ALLOW' | 'DENY' | 'ESCALATE';
    reason: string;
    appliedPolicies: string[];
    grantedScopes?: string[];
    conditions?: string[];
    escalationAction?: 'CIBA' | 'MANUAL_REVIEW';
    effectiveTrustLevel: FederationTrustLevel;
    startTime: number;
    context: FederatedPolicyContext;
    systemAgentId: string;
  }): Promise<FederatedPolicyDecision> {
    const evaluationDurationMs = Date.now() - params.startTime;

    const auditAction = params.allowed
      ? 'FEDERATED_POLICY_EVALUATED'
      : 'FEDERATED_POLICY_DENIED';

    const authzDecision: 'ALLOW' | 'DENY' | 'ESCALATE' = params.allowed
      ? 'ALLOW'
      : params.decision === 'ESCALATE'
        ? 'ESCALATE'
        : 'DENY';

    await this.auditService.emit({
      agentId: params.systemAgentId,
      delegatedSubject: params.context.agentSpiffeId,
      resource: params.context.resource,
      action: auditAction as any,
      authorizationDecision: authzDecision,
      correlationId: params.context.correlationId,
      metadata: {
        agentSpiffeId: params.context.agentSpiffeId,
        sourceDomain: params.context.sourceDomain,
        action: params.context.action,
        trustLevel: params.context.federationTrustLevel,
        effectiveTrustLevel: params.effectiveTrustLevel,
        appliedPolicies: params.appliedPolicies,
        reason: params.reason,
        evaluationDurationMs,
        isCrossDomain: params.context.isCrossDomain,
        escalationAction: params.escalationAction,
      },
    });

    return {
      allowed: params.allowed,
      decision: params.decision,
      appliedPolicies: params.appliedPolicies,
      reason: params.reason,
      conditions: params.conditions,
      grantedScopes: params.grantedScopes,
      escalationAction: params.escalationAction,
      effectiveTrustLevel: params.effectiveTrustLevel,
      policyScope: params.context.isCrossDomain ? 'CROSS_DOMAIN' : 'SAME_DOMAIN',
      evaluationDurationMs,
    };
  }
}
