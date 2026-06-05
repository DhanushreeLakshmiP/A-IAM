import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import type { PolicyEvaluationRequest } from '@agentiam/shared';

/**
 * Gateway Policy Adapter — Sprint 32 Task 32.1 (stub created in Sprint 31)
 *
 * Translates gateway-specific request context into a canonical
 * PolicyEvaluationRequest for UpepService.enforce().
 *
 * Sprint 31: Stub with basic translation — full integration in Sprint 32.
 * Sprint 32 (Task 32.2): GatewayPipelineService migrates to use this adapter
 *   and removes all direct OPA/Cedar calls.
 *
 * AIMS Layer: L8 (Policy)
 */
@Injectable()
export class GatewayPolicyAdapter {
  private readonly logger = new Logger(GatewayPolicyAdapter.name);

  /**
   * Translate gateway request context to canonical PolicyEvaluationRequest.
   *
   * @param agentSpiffeId     SPIFFE ID of the requesting agent
   * @param agentUuid         Agent database UUID (optional — from registry lookup)
   * @param resource          Gateway-resolved resource path (e.g. "gateway:/v1/data")
   * @param action            HTTP method mapped to semantic action (e.g. "GET"→"read")
   * @param context           Additional gateway context (headers, metadata)
   */
  buildRequest(
    agentSpiffeId: string,
    agentUuid: string | undefined,
    resource: string,
    action: string,
    context?: {
      correlationId?: string;
      actorChain?: Array<{
        sub: string;
        spiffe_id?: string;
        role: 'human' | 'orchestrator' | 'agent' | 'tool';
        timestamp: number;
        attestation_level?: string;
      }>;
      riskTier?: string;
      attestationLevel?: string;
      purpose?: string;
      tenantId?: string;
      deploymentEnvironment?: string;
      [key: string]: unknown;
    },
  ): PolicyEvaluationRequest {
    // Map HTTP methods to semantic actions
    const semanticAction = this.mapHttpAction(action);

    const request: PolicyEvaluationRequest = {
      evaluation_id: randomUUID(),
      subject_id: agentSpiffeId,
      agent_uuid: agentUuid,
      risk_tier: context?.riskTier,
      attestation_level: context?.attestationLevel,
      actor_chain: context?.actorChain ?? [],
      resource,
      action: semanticAction,
      protocol_source: 'gateway',
      correlation_id: context?.correlationId,
      purpose: context?.purpose,
      tenant_id: context?.tenantId,
      deployment_environment: context?.deploymentEnvironment,
      context: this.extractAdditionalContext(context),
    };

    this.logger.debug(
      `GatewayPolicyAdapter: built request for ${agentSpiffeId} → ` +
        `${semanticAction} ${resource}`,
    );

    return request;
  }

  /**
   * Map HTTP method to semantic action name.
   * Sprint 32 will refine this mapping based on resource type.
   */
  private mapHttpAction(method: string): string {
    const map: Record<string, string> = {
      GET: 'read',
      HEAD: 'read',
      OPTIONS: 'read',
      POST: 'write',
      PUT: 'write',
      PATCH: 'write',
      DELETE: 'delete',
    };
    return map[method.toUpperCase()] ?? method.toLowerCase();
  }

  /**
   * Extract additional context fields, stripping known fields that are
   * already promoted to top-level PolicyEvaluationRequest properties.
   */
  private extractAdditionalContext(
    context?: Record<string, unknown>,
  ): Record<string, unknown> | undefined {
    if (!context) return undefined;
    const { correlationId: _c, actorChain: _a, riskTier: _r, attestationLevel: _at, purpose: _p, tenantId: _t, deploymentEnvironment: _d, ...rest } = context;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }
}
