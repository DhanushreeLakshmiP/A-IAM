import { Injectable, Logger } from '@nestjs/common';
import { randomUUID } from 'crypto';
import type { PolicyEvaluationRequest } from '@agentiam/shared';

/**
 * MCP Policy Adapter — Sprint 32 Task 32.1 (stub created in Sprint 31)
 *
 * Translates MCP tool invocation context into a canonical
 * PolicyEvaluationRequest for UpepService.enforce().
 *
 * Sprint 31: Stub with basic translation — full integration in Sprint 32.
 * Sprint 32 (Task 32.4): McpSecurityService migrates tool scope validation to use
 *   this adapter via UPEP.
 *
 * AIMS Layer: L8 (Policy)
 */
@Injectable()
export class McpPolicyAdapter {
  private readonly logger = new Logger(McpPolicyAdapter.name);

  /**
   * Translate MCP tool invocation context to canonical PolicyEvaluationRequest.
   *
   * @param agentSpiffeId     SPIFFE ID of the agent invoking the tool
   * @param agentUuid         Agent database UUID (optional)
   * @param toolName          MCP tool name being invoked (e.g. "search", "read_file")
   * @param mcpServerId       MCP server ID hosting the tool
   * @param context           Additional MCP context
   */
  buildRequest(
    agentSpiffeId: string,
    agentUuid: string | undefined,
    toolName: string,
    mcpServerId: string,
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
      toolInputSizeBytes?: number;
      sessionSpendUsd?: number;
      [key: string]: unknown;
    },
  ): PolicyEvaluationRequest {
    // MCP resource: the specific tool on the MCP server
    const resource = `mcp:tool:${mcpServerId}:${toolName}`;

    const request: PolicyEvaluationRequest = {
      evaluation_id: randomUUID(),
      subject_id: agentSpiffeId,
      agent_uuid: agentUuid,
      risk_tier: context?.riskTier,
      attestation_level: context?.attestationLevel,
      actor_chain: context?.actorChain ?? [],
      resource,
      resource_type: 'mcp-tool',
      action: 'execute',
      protocol_source: 'mcp',
      correlation_id: context?.correlationId,
      purpose: context?.purpose,
      tenant_id: context?.tenantId,
      session_spend_usd: context?.sessionSpendUsd,
      context: this.extractAdditionalContext(context),
    };

    this.logger.debug(
      `McpPolicyAdapter: built request for ${agentSpiffeId} → ` +
        `execute ${resource}`,
    );

    return request;
  }

  /**
   * Extract additional context fields, stripping promoted fields.
   */
  private extractAdditionalContext(
    context?: Record<string, unknown>,
  ): Record<string, unknown> | undefined {
    if (!context) return undefined;
    const { correlationId: _c, actorChain: _a, riskTier: _r, attestationLevel: _at, purpose: _p, tenantId: _t, toolInputSizeBytes: _s, sessionSpendUsd: _sp, ...rest } = context;
    return Object.keys(rest).length > 0 ? rest : undefined;
  }
}
