import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import type { PolicyEvaluationRequest } from '@agentiam/shared';

/**
 * A2A Policy Adapter — Sprint 32 Task 32.1 (stub created in Sprint 31)
 *
 * Translates A2A task submission context into a canonical
 * PolicyEvaluationRequest for UpepService.enforce().
 *
 * Sprint 31: Stub with basic translation — full integration in Sprint 32.
 * Sprint 32 (Task 32.3): A2AService migrates task authorization to use this adapter.
 *
 * AIMS Layer: L8 (Policy)
 */
@Injectable()
export class A2APolicyAdapter {
  private readonly logger = new Logger(A2APolicyAdapter.name);

  /**
   * Translate A2A task context to canonical PolicyEvaluationRequest.
   *
   * @param callerSpiffeId    SPIFFE ID of the calling agent
   * @param callerUuid        Calling agent's database UUID (optional)
   * @param targetAgentId     Target agent's SPIFFE ID or UUID
   * @param taskMethod        A2A JSON-RPC method (e.g. "tasks/submit")
   * @param context           Additional A2A context
   */
  buildRequest(
    callerSpiffeId: string,
    callerUuid: string | undefined,
    targetAgentId: string,
    taskMethod: string,
    context?: {
      correlationId?: string;
      chainId?: string;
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
      [key: string]: unknown;
    },
  ): PolicyEvaluationRequest {
    // A2A resource: the target agent identity
    const resource = `a2a:agent:${targetAgentId}`;

    // A2A action: derived from the JSON-RPC method
    const action = this.mapA2AAction(taskMethod);

    const request: PolicyEvaluationRequest = {
      evaluation_id: randomUUID(),
      subject_id: callerSpiffeId,
      agent_uuid: callerUuid,
      risk_tier: context?.riskTier,
      attestation_level: context?.attestationLevel,
      actor_chain: context?.actorChain ?? [],
      resource,
      resource_type: 'a2a-agent',
      action,
      protocol_source: 'a2a',
      correlation_id: context?.correlationId,
      purpose: context?.purpose,
      tenant_id: context?.tenantId,
      context: this.extractAdditionalContext(context),
    };

    this.logger.debug(
      `A2APolicyAdapter: built request for ${callerSpiffeId} → ` +
        `${action} ${resource} (method=${taskMethod})`,
    );

    return request;
  }

  /**
   * Map A2A JSON-RPC method names to semantic actions.
   */
  private mapA2AAction(method: string): string {
    const map: Record<string, string> = {
      'tasks/submit': 'execute',
      'tasks/get': 'read',
      'tasks/cancel': 'write',
      'tasks/status': 'read',
      'capabilities/list': 'read',
      'agent/discover': 'read',
    };
    return map[method] ?? 'execute';
  }

  /**
   * Extract additional context fields, stripping promoted fields.
   */
  private extractAdditionalContext(
    context?: Record<string, unknown>,
  ): Record<string, unknown> | undefined {
    if (!context) return undefined;
    const { correlationId: _c, chainId: _ch, actorChain: _a, riskTier: _r, attestationLevel: _at, purpose: _p, tenantId: _t, ...rest } = context;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }
}
