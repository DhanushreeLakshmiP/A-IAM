import { Injectable, Logger } from '@nestjs/common';
import { PolicyEngineService } from '../policy-engine/policy-engine.service';
import { CedarPolicyService } from '../cedar-policy/cedar-policy.service';
import { ReBACService } from '../rebac/rebac.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';
import type {
  AuthZENEvaluationRequest,
  AuthZENEvaluationResponse,
  AuthZENBatchEvaluationRequest,
  AuthZENBatchEvaluationResponse,
} from '@agentiam/shared';

/**
 * AuthZEN Authorization API Service — Sprint 12 Task 12.5
 *
 * Implements the OpenID AuthZEN interoperable authorization API for
 * PDP/PEP communication. External PDP systems can evaluate authorization
 * via the standard AuthZEN API.
 *
 * The AuthZEN service orchestrates across all policy engines:
 * - OPA/Rego (ABAC) via PolicyEngineService
 * - Cedar via CedarPolicyService
 * - ReBAC via ReBACService (backed by OpenFGA — Sprint 36)
 * - OpenFGA direct Check for relationship-only queries (Sprint 36)
 *
 * Sprint 36 enhancement: when the subject type is "agent" and resource type
 * is provided, OpenFGA is now the primary PDP for ReBAC decisions. This
 * enables arbitrary-depth graph traversal and the AuthZEN Subject→Action→Resource
 * model maps 1:1 to OpenFGA's User→Relation→Object.
 *
 * Per FR-10: integrate with the OpenID AuthZEN interoperable authorization API.
 *
 * Spec: OpenID AuthZEN Authorization API 1.0
 * Endpoints:
 *   POST /access/v1/evaluation    — single evaluation
 *   POST /access/v1/evaluations   — batch evaluation
 */
@Injectable()
export class AuthZENService {
  private readonly logger = new Logger(AuthZENService.name);

  constructor(
    private readonly policyEngine: PolicyEngineService,
    private readonly cedarPolicy: CedarPolicyService,
    private readonly rebacService: ReBACService,
    private readonly auditService: AuditService,
    private readonly openFga: OpenFgaService,
  ) {
    this.logger.log('AuthZEN API service initialized (OpenFGA-enhanced PDP)');
  }

  /**
   * Evaluate a single authorization request per AuthZEN spec.
   *
   * Orchestrates across all policy engines and returns a unified decision:
   * - If any engine returns DENY, the overall decision is DENY.
   * - If at least one engine returns ALLOW (and none DENY), ALLOW.
   */
  async evaluate(request: AuthZENEvaluationRequest): Promise<AuthZENEvaluationResponse> {
    const { subject, resource, action, context } = request;
    const reasons: string[] = [];
    let anyDeny = false;
    let anyAllow = false;
    let policyId = '';

    // 1. Evaluate ABAC (OPA/Rego) policy engine
    try {
      const abacInput = await this.policyEngine.enrichInput(
        subject.id,
        resource.id,
        action.name,
        { ...context, ...subject.properties, ...resource.properties, ...action.properties },
      );
      const abacResult = await this.policyEngine.evaluate(abacInput);

      if (abacResult.allowed) {
        anyAllow = true;
        reasons.push(`ABAC: ${abacResult.reason}`);
      } else {
        anyDeny = true;
        reasons.push(`ABAC: ${abacResult.reason}`);
      }
      policyId = abacResult.policyId;
    } catch (error) {
      this.logger.warn(`ABAC evaluation failed: ${error}`);
      reasons.push('ABAC: evaluation error (skipped)');
    }

    // 2. Evaluate Cedar policy engine
    try {
      const cedarResult = await this.cedarPolicy.evaluate(
        subject.id,
        resource.id,
        action.name,
        { ...context, ...subject.properties },
      );

      if (cedarResult.allowed) {
        anyAllow = true;
        reasons.push(`Cedar: ${cedarResult.reason}`);
      } else if (cedarResult.matchedPolicies.length > 0) {
        // Only count as deny if there were matching forbid policies
        anyDeny = true;
        reasons.push(`Cedar: ${cedarResult.reason}`);
      }
    } catch (error) {
      this.logger.warn(`Cedar evaluation failed: ${error}`);
      reasons.push('Cedar: evaluation error (skipped)');
    }

    // 3. ReBAC check via OpenFGA (Sprint 36 primary path) or Prisma fallback
    if (subject.type === 'agent' && resource.type) {
      // Normalize action names to OpenFGA relation names
      const relation =
        action.name === 'read' ? 'reader'
        : action.name === 'write' ? 'writer'
        : action.name;

      if (this.openFga.isAvailable()) {
        // Sprint 36: Use OpenFGA directly for AuthZEN ReBAC decisions.
        // AuthZEN Subject+Action+Resource maps 1:1 to OpenFGA User+Relation+Object.
        try {
          const fgaResult = await this.openFga.check(
            OpenFgaService.agentUser(subject.id),
            relation,
            `${resource.type}:${resource.id}`,
          );

          if (fgaResult.allowed) {
            anyAllow = true;
            reasons.push(`OpenFGA: relation=${relation} ALLOW`);
          }
          // OpenFGA "not allowed" is not a deny — absence of a tuple ≠ explicit deny
        } catch (fgaError) {
          this.logger.warn(`OpenFGA evaluation failed, falling back to ReBAC: ${fgaError}`);
          // Fall through to Prisma ReBAC below
          try {
            const rebacResult = await this.rebacService.check(
              subject.id, resource.id, resource.type, relation, context,
            );
            if (rebacResult.allowed) {
              anyAllow = true;
              reasons.push(`ReBAC (fallback): ${rebacResult.reason}`);
            }
          } catch (rebacError) {
            this.logger.warn(`ReBAC fallback evaluation also failed: ${rebacError}`);
          }
        }
      } else {
        // OpenFGA not available — use Prisma-based ReBAC
        try {
          const rebacResult = await this.rebacService.check(
            subject.id, resource.id, resource.type, relation, context,
          );
          if (rebacResult.allowed) {
            anyAllow = true;
            reasons.push(`ReBAC: ${rebacResult.reason}`);
          }
        } catch (error) {
          this.logger.warn(`ReBAC evaluation failed: ${error}`);
        }
      }
    }

    // Compute final decision: any explicit deny overrides, else need at least one allow
    const decision = !anyDeny && anyAllow;

    const response: AuthZENEvaluationResponse = {
      decision,
      context: {
        reason_admin: {
          en: reasons.join('; '),
        },
        reason_user: {
          en: decision ? 'Access granted' : 'Access denied by policy',
        },
        id: policyId,
      },
    };

    // Emit audit event
    await this.auditService.emit({
      agentId: subject.id,
      resource: resource.id,
      action: 'AUTHZEN_EVALUATION',
      authorizationDecision: decision ? 'ALLOW' : 'DENY',
      metadata: {
        subjectType: subject.type,
        resourceType: resource.type,
        requestedAction: action.name,
        reasons,
        policyId,
        rebacEngine: this.openFga.isAvailable() ? 'openfga' : 'prisma-fallback',
      },
    });

    this.logger.debug(
      `AuthZEN eval: ${decision ? 'ALLOW' : 'DENY'} — ` +
      `subject=${subject.id}, resource=${resource.id}, action=${action.name}`,
    );

    return response;
  }

  /**
   * Batch evaluate multiple authorization requests.
   */
  async evaluateBatch(request: AuthZENBatchEvaluationRequest): Promise<AuthZENBatchEvaluationResponse> {
    const evaluations = await Promise.all(
      request.evaluations.map((evalReq) => this.evaluate(evalReq)),
    );

    return { evaluations };
  }
}
