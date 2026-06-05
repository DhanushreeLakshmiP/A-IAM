import {
  Injectable,
  Logger,
  ForbiddenException,
  NotFoundException,
  Optional,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
// Sprint 30: DAC integration — MCP tool-level enforcement (Task 30.3)
import { DacService } from '../dac/dac.service';
// Sprint 32: UPEP integration — unified policy enforcement for MCP tools (Task 32.4)
import { UpepService } from '../upep/upep.service';
import { McpPolicyAdapter } from '../upep/protocol-adapters/mcp-policy.adapter';
import type {
  McpServerRegistration,
  McpToolDefinition,
  ProtectedResourceMetadata,
} from '@agentiam/shared';
import { MCP_TOOL_SCOPE_PREFIX, MCP_SERVER_SCOPE_PREFIX } from '@agentiam/shared';

/**
 * MCP Server Security Service — Sprint 11, Task 11.2 / Sprint 30, Task 30.3 / Sprint 32, Task 32.4
 *
 * Gateway mediates agent-to-MCP-server communication:
 * - Validates agent authorization for specific tools using scopes
 * - Publishes Protected Resource Metadata (RFC 9728) for each MCP server
 * - Blocks unauthorized tool calls
 * - Integrates with CIBA for high-risk tools
 * - Sprint 30 (Task 30.3): DAC evaluate() called after scope check
 * - Sprint 32 (Task 32.4): UPEP enforce() called before DAC for unified policy evaluation.
 *   MCP tool scope validation now flows through UPEP's McpPolicyAdapter.
 *
 * Acceptance Criteria:
 * "MCP server publishes resource metadata; gateway validates agent has
 *  tool-specific scope; unauthorized tool calls blocked; MCP tool scope
 *  validation via UPEP McpPolicyAdapter (Task 32.4)"
 */
@Injectable()
export class McpSecurityService {
  private readonly logger = new Logger(McpSecurityService.name);
  private readonly mcpServers: Map<string, McpServerRegistration> = new Map();
  private readonly trustDomain: string;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Optional() private readonly dacService?: DacService,
    @Optional() private readonly upepService?: UpepService,
    @Optional() private readonly mcpPolicyAdapter?: McpPolicyAdapter,
  ) {
    this.trustDomain = this.configService.get<string>('app.spire.trustDomain', 'agentiam.local');
    this.initializeDefaultMcpServers();
    this.logger.log(
      'MCP Security Service initialized' +
        (this.dacService ? ' with DAC evaluation (Sprint 30)' : '') +
        (this.upepService ? ' + UPEP unified policy (Sprint 32)' : ''),
    );
  }

  /**
   * Validate that an agent is authorized to invoke a specific MCP tool.
   *
   * Checks:
   * 1. MCP server is registered and active
   * 2. Tool exists on the server
   * 3. Agent has the required scope for the tool
   * 4. Tool risk level doesn't require CIBA (handled upstream)
   */
  async validateToolAccess(
    agentSpiffeId: string,
    mcpServerId: string,
    toolName: string,
    agentScopes: string[],
  ): Promise<{
    authorized: boolean;
    tool?: McpToolDefinition;
    requiresCiba: boolean;
    reason?: string;
  }> {
    const correlationId = uuidv4();

    // Step 1: Find the MCP server
    const server = this.mcpServers.get(mcpServerId);
    if (!server) {
      await this.auditService.emit({
        agentId: agentSpiffeId,
        resource: `mcp:${mcpServerId}:${toolName}`,
        action: 'MCP_TOOL_ACCESS_DENIED',
        authorizationDecision: 'DENY',
        correlationId,
        metadata: { reason: 'MCP server not found' },
      });
      return {
        authorized: false,
        requiresCiba: false,
        reason: `MCP server not found: ${mcpServerId}`,
      };
    }

    if (!server.active) {
      return {
        authorized: false,
        requiresCiba: false,
        reason: `MCP server is inactive: ${mcpServerId}`,
      };
    }

    // Step 2: Find the tool
    const tool = server.tools.find((t) => t.name === toolName);
    if (!tool) {
      await this.auditService.emit({
        agentId: agentSpiffeId,
        resource: `mcp:${mcpServerId}:${toolName}`,
        action: 'MCP_TOOL_ACCESS_DENIED',
        authorizationDecision: 'DENY',
        correlationId,
        metadata: { reason: 'Tool not found on MCP server' },
      });
      return {
        authorized: false,
        requiresCiba: false,
        reason: `Tool not found on MCP server: ${toolName}`,
      };
    }

    // Step 3: Check agent has the required scope
    const requiredScope = tool.requiredScope;
    const serverScope = `${MCP_SERVER_SCOPE_PREFIX}${mcpServerId}`;

    const hasToolScope = agentScopes.includes(requiredScope);
    const hasServerScope = agentScopes.includes(serverScope);
    const hasWildcardScope = agentScopes.includes('mcp:*');

    if (!hasToolScope && !hasServerScope && !hasWildcardScope) {
      await this.auditService.emit({
        agentId: agentSpiffeId,
        resource: `mcp:${mcpServerId}:${toolName}`,
        action: 'MCP_TOOL_ACCESS_DENIED',
        authorizationDecision: 'DENY',
        correlationId,
        metadata: {
          reason: 'Insufficient scope',
          requiredScope,
          agentScopes,
        },
      });

      this.logger.warn(
        `MCP tool access denied: agent=${agentSpiffeId}, server=${mcpServerId}, ` +
        `tool=${toolName}, required=${requiredScope}`,
      );

      return {
        authorized: false,
        tool,
        requiresCiba: false,
        reason: `Agent lacks required scope: ${requiredScope}`,
      };
    }

    // Step 3.5: UPEP policy evaluation (Sprint 32 — Task 32.4)
    // Unified policy enforcement for MCP tool invocations via McpPolicyAdapter.
    // Evaluates OPA→Cedar→AuthZEN in priority order; first DENY wins.
    // This runs BEFORE DAC to enforce business-level controls (purpose, data classification).
    if (this.upepService && this.mcpPolicyAdapter) {
      const upepRequest = this.mcpPolicyAdapter.buildRequest(
        agentSpiffeId,
        agentSpiffeId, // Use SPIFFE ID as UUID until agent registry lookup wired
        toolName,
        mcpServerId,
        {
          correlationId,
          toolInputSizeBytes: 0,
        },
      );

      const upepResult = await this.upepService.enforce(upepRequest);

      if (!upepResult.allowed) {
        await this.auditService.emit({
          agentId: agentSpiffeId,
          resource: `mcp:${mcpServerId}:${toolName}`,
          action: 'MCP_TOOL_UPEP_DENIED',
          authorizationDecision: 'DENY',
          correlationId,
          metadata: {
            upep_reason: upepResult.reason,
            upep_denying_backend: upepResult.denying_backend,
            upep_evaluation_id: upepResult.evaluation_id,
            upep_policy_version: upepResult.policy_version,
          },
        });
        this.logger.warn(
          `MCP tool UPEP-denied: agent=${agentSpiffeId}, tool=${toolName}, reason=${upepResult.reason}`,
        );
        return { authorized: false, tool, requiresCiba: false, reason: `UPEP denied: ${upepResult.reason}` };
      }

      this.logger.debug(
        `UPEP ALLOW for MCP tool: agent=${agentSpiffeId}, tool=${toolName}, evaluation_id=${upepResult.evaluation_id}`,
      );
    }

    // Step 4: DAC evaluation (Sprint 30 — Task 30.3)
    if (this.dacService) {
      const dacDecision = await this.dacService.evaluate(
        agentSpiffeId,
        `mcp:${mcpServerId}:${toolName}`,
        'invoke',
        { correlation_id: correlationId },
      );
      if (dacDecision.decision === 'DENY') {
        await this.auditService.emit({
          agentId: agentSpiffeId,
          resource: `mcp:${mcpServerId}:${toolName}`,
          action: 'MCP_TOOL_DAC_DENIED',
          authorizationDecision: 'DENY',
          correlationId,
          metadata: {
            dac_reason: dacDecision.reason,
            dac_signals: dacDecision.signals_used,
            dac_evaluation_id: dacDecision.evaluation_id,
          },
        });
        this.logger.warn(
          `MCP tool access DAC-denied: agent=${agentSpiffeId}, tool=${toolName}, reason=${dacDecision.reason}`,
        );
        return { authorized: false, tool, requiresCiba: false, reason: `DAC denied: ${dacDecision.reason}` };
      }
      if (dacDecision.decision === 'ESCALATE') {
        this.logger.log(
          `MCP tool access DAC-escalated: agent=${agentSpiffeId}, tool=${toolName}, reason=${dacDecision.reason}`,
        );
        return { authorized: true, tool, requiresCiba: true };
      }
    }

    // Step 5: Check if tool requires CIBA
    await this.auditService.emit({
      agentId: agentSpiffeId,
      resource: `mcp:${mcpServerId}:${toolName}`,
      action: 'MCP_TOOL_ACCESS_GRANTED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        tool: toolName,
        riskLevel: tool.riskLevel,
        requiresCiba: tool.requiresCiba,
        grantedVia: hasToolScope ? 'tool_scope' : hasServerScope ? 'server_scope' : 'wildcard',
      },
    });

    this.logger.debug(
      `MCP tool access granted: agent=${agentSpiffeId}, tool=${toolName}, risk=${tool.riskLevel}`,
    );

    return {
      authorized: true,
      tool,
      requiresCiba: tool.requiresCiba,
    };
  }

  /**
   * Register an MCP server with the gateway.
   */
  registerMcpServer(registration: McpServerRegistration): void {
    // Auto-generate tool scopes if not set
    for (const tool of registration.tools) {
      if (!tool.requiredScope) {
        tool.requiredScope = `${MCP_TOOL_SCOPE_PREFIX}${registration.id}:${tool.name}`;
      }
    }

    // Build Protected Resource Metadata
    if (!registration.resourceMetadata) {
      registration.resourceMetadata = this.buildResourceMetadata(registration);
    }

    this.mcpServers.set(registration.id, registration);
    this.logger.log(
      `MCP server registered: ${registration.id} (${registration.name}) with ` +
      `${registration.tools.length} tools at ${registration.endpoint}`,
    );
  }

  /**
   * Remove an MCP server registration.
   */
  removeMcpServer(serverId: string): boolean {
    const deleted = this.mcpServers.delete(serverId);
    if (deleted) {
      this.logger.log(`MCP server removed: ${serverId}`);
    }
    return deleted;
  }

  /**
   * List all registered MCP servers.
   */
  listMcpServers(): McpServerRegistration[] {
    return Array.from(this.mcpServers.values());
  }

  /**
   * Get an MCP server by ID.
   */
  getMcpServer(serverId: string): McpServerRegistration | undefined {
    return this.mcpServers.get(serverId);
  }

  /**
   * Get Protected Resource Metadata (RFC 9728) for an MCP server.
   */
  getResourceMetadata(serverId: string): ProtectedResourceMetadata {
    const server = this.mcpServers.get(serverId);
    if (!server) {
      throw new NotFoundException(`MCP server not found: ${serverId}`);
    }
    return server.resourceMetadata;
  }

  /**
   * List all tools across all MCP servers with their scopes.
   */
  listAllTools(): Array<McpToolDefinition & { serverId: string; serverName: string }> {
    const tools: Array<McpToolDefinition & { serverId: string; serverName: string }> = [];
    for (const server of this.mcpServers.values()) {
      for (const tool of server.tools) {
        tools.push({ ...tool, serverId: server.id, serverName: server.name });
      }
    }
    return tools;
  }

  /**
   * Build Protected Resource Metadata (RFC 9728) for an MCP server.
   */
  private buildResourceMetadata(server: McpServerRegistration): ProtectedResourceMetadata {
    return {
      resource: server.endpoint,
      authorization_servers: [`https://${this.trustDomain}/oauth`],
      bearer_methods_supported: ['header'],
      scopes_supported: [
        `${MCP_SERVER_SCOPE_PREFIX}${server.id}`,
        ...server.tools.map((t) => t.requiredScope),
      ],
      resource_documentation: `https://${this.trustDomain}/docs/mcp/${server.id}`,
    };
  }

  /**
   * Initialize default MCP server registrations for development.
   */
  private initializeDefaultMcpServers(): void {
    this.registerMcpServer({
      id: 'code-tools',
      name: 'Code Analysis Tools',
      endpoint: 'http://localhost:8090/mcp',
      tools: [
        {
          name: 'code-review',
          description: 'Automated code review',
          requiredScope: `${MCP_TOOL_SCOPE_PREFIX}code-tools:code-review`,
          riskLevel: 'LOW',
          requiresCiba: false,
        },
        {
          name: 'code-deploy',
          description: 'Deploy code to environment',
          requiredScope: `${MCP_TOOL_SCOPE_PREFIX}code-tools:code-deploy`,
          riskLevel: 'HIGH',
          requiresCiba: true,
        },
        {
          name: 'code-delete',
          description: 'Delete code repository',
          requiredScope: `${MCP_TOOL_SCOPE_PREFIX}code-tools:code-delete`,
          riskLevel: 'CRITICAL',
          requiresCiba: true,
        },
      ],
      resourceMetadata: {
        resource: 'http://localhost:8090/mcp',
        authorization_servers: [`https://${this.trustDomain}/oauth`],
        bearer_methods_supported: ['header'],
        scopes_supported: [
          `${MCP_SERVER_SCOPE_PREFIX}code-tools`,
          `${MCP_TOOL_SCOPE_PREFIX}code-tools:code-review`,
          `${MCP_TOOL_SCOPE_PREFIX}code-tools:code-deploy`,
          `${MCP_TOOL_SCOPE_PREFIX}code-tools:code-delete`,
        ],
      },
      active: true,
      requiredAuth: ['WPT'],
    });

    this.registerMcpServer({
      id: 'data-tools',
      name: 'Data Access Tools',
      endpoint: 'http://localhost:8091/mcp',
      tools: [
        {
          name: 'query-database',
          description: 'Execute read-only database queries',
          requiredScope: `${MCP_TOOL_SCOPE_PREFIX}data-tools:query-database`,
          riskLevel: 'MEDIUM',
          requiresCiba: false,
        },
        {
          name: 'write-database',
          description: 'Write to production database',
          requiredScope: `${MCP_TOOL_SCOPE_PREFIX}data-tools:write-database`,
          riskLevel: 'HIGH',
          requiresCiba: true,
        },
      ],
      resourceMetadata: {
        resource: 'http://localhost:8091/mcp',
        authorization_servers: [`https://${this.trustDomain}/oauth`],
        bearer_methods_supported: ['header'],
        scopes_supported: [
          `${MCP_SERVER_SCOPE_PREFIX}data-tools`,
          `${MCP_TOOL_SCOPE_PREFIX}data-tools:query-database`,
          `${MCP_TOOL_SCOPE_PREFIX}data-tools:write-database`,
        ],
      },
      active: true,
      requiredAuth: ['WPT'],
    });
  }
}
