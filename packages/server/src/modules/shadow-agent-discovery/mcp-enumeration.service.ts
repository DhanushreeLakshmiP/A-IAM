import { Injectable, Logger } from '@nestjs/common';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { SHADOW_DEFAULT_MCP_PORTS, SHADOW_MCP_PATTERNS } from '@agentiam/shared';
import type { McpServerFinding, McpConnectedAgent, DiscoveryScanConfig } from '@agentiam/shared';

/**
 * MCP Server Enumeration Service — Sprint 15, Task 15.3
 *
 * Discovers MCP servers on the network, identifies agents connecting to them,
 * and cross-references against the AgentIAM registry to flag unregistered agents.
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered AI agents
 * through MCP server enumeration."
 *
 * Acceptance Criteria (Task 15.3):
 * - MCP servers discovered
 * - Connected agents listed
 * - Unregistered agents flagged
 *
 * MCP (Model Context Protocol) is the de facto standard for agent-to-tool
 * communication. Agents connecting to MCP servers are prime candidates for
 * shadow agent discovery.
 */
@Injectable()
export class McpEnumerationService {
  private readonly logger = new Logger(McpEnumerationService.name);

  constructor(private readonly prisma: PrismaService) {}

  /**
   * Enumerate MCP servers and discover connected agents.
   */
  async scan(config: DiscoveryScanConfig): Promise<McpServerFinding[]> {
    const ports = config.mcpPorts ?? [...SHADOW_DEFAULT_MCP_PORTS];
    const cidrRanges = config.mcpCidrRanges ?? [];

    this.logger.log(
      `MCP enumeration scan: probing ports ${ports.join(',')} on ${cidrRanges.length || 'internal'} CIDR ranges`,
    );

    const findings: McpServerFinding[] = [];

    // 1. Check known MCP servers from gateway audit logs
    const discoveredFromLogs = await this.discoverMcpServersFromAuditLogs();
    findings.push(...discoveredFromLogs);

    // 2. Enumerate MCP servers from gateway's registered protected resources
    const discoveredFromGateway = await this.discoverMcpServersFromGatewayRegistry();
    findings.push(...discoveredFromGateway);

    // 3. Probe CIDR ranges for MCP-like services (when configured)
    if (cidrRanges.length > 0) {
      const probeFindings = await this.probeCidrRanges(cidrRanges, ports);
      findings.push(...probeFindings);
    }

    // Deduplicate by server URL
    const deduped = this.deduplicateFindings(findings);

    this.logger.log(
      `MCP enumeration complete: ${deduped.length} MCP servers found, ` +
        `${deduped.reduce((s, f) => s + f.connectedAgents.filter((a) => !a.registryMatch).length, 0)} unregistered agents`,
    );

    return deduped;
  }

  // ─── Discovery Methods ────────────────────────────────────────────────────

  /**
   * Discover MCP servers from gateway audit logs.
   * Looks for agent-authenticated requests to MCP-pattern endpoints.
   */
  private async discoverMcpServersFromAuditLogs(): Promise<McpServerFinding[]> {
    const since = new Date(Date.now() - 24 * 60 * 60 * 1000); // Last 24 hours

    // Find audit events involving MCP endpoints
    const mcpEvents = await this.prisma.auditEvent.findMany({
      where: {
        timestamp: { gte: since },
        resource: {
          contains: '/mcp/',
        },
      },
      select: {
        agentId: true,
        resource: true,
        timestamp: true,
        correlationId: true,
        metadata: true,
        action: true,
      },
      orderBy: { timestamp: 'desc' },
      take: 1000,
    });

    // Also check for /tools/call and /tools/list patterns
    const toolEvents = await this.prisma.auditEvent.findMany({
      where: {
        timestamp: { gte: since },
        resource: {
          in: [
            ...SHADOW_MCP_PATTERNS.map((p) => p),
          ],
        },
      },
      select: {
        agentId: true,
        resource: true,
        timestamp: true,
        correlationId: true,
        metadata: true,
        action: true,
      },
      orderBy: { timestamp: 'desc' },
      take: 500,
    });

    const allEvents = [...mcpEvents, ...toolEvents];
    if (allEvents.length === 0) return [];

    // Group by MCP server URL (extracted from resource path)
    const serverMap = new Map<string, {
      events: typeof allEvents;
      agentIds: Set<string>;
    }>();

    for (const event of allEvents) {
      const serverUrl = this.extractMcpServerUrl(event.resource);
      if (!serverMap.has(serverUrl)) {
        serverMap.set(serverUrl, { events: [], agentIds: new Set() });
      }
      const entry = serverMap.get(serverUrl)!;
      entry.events.push(event);
      entry.agentIds.add(event.agentId);
    }

    // Fetch registered agent IDs
    const registeredAgents = await this.prisma.agent.findMany({
      where: {
        id: { in: Array.from(new Set(allEvents.map((e) => e.agentId))) },
        deletedAt: null,
      },
      select: { id: true, spiffeId: true },
    });
    const registeredMap = new Map(registeredAgents.map((a: any) => [a.id, a.spiffeId]));

    const findings: McpServerFinding[] = [];

    for (const [serverUrl, data] of serverMap.entries()) {
      const connectedAgents: McpConnectedAgent[] = [];

      for (const agentId of data.agentIds) {
        const agentEvents = data.events.filter((e) => e.agentId === agentId);
        const timestamps = agentEvents.map((e) => e.timestamp).sort((a, b) => a.getTime() - b.getTime());
        const toolsInvoked = agentEvents
          .map((e) => {
            const meta = e.metadata as Record<string, unknown>;
            return (meta?.['tool_name'] as string) || this.extractToolFromPath(e.resource);
          })
          .filter((t) => t !== 'unknown');

        const isRegistered = registeredMap.has(agentId);

        connectedAgents.push({
          clientId: isRegistered ? registeredMap.get(agentId) as string : undefined,
          clientIp: `agent:${agentId.slice(0, 8)}`,
          firstConnectedAt: timestamps[0] || new Date(),
          lastConnectedAt: timestamps[timestamps.length - 1] || new Date(),
          toolsInvoked: [...new Set(toolsInvoked)],
          registryMatch: isRegistered,
          matchedSpiffeId: isRegistered ? registeredMap.get(agentId) as string : undefined,
        });
      }

      findings.push({
        serverUrl,
        serverName: this.extractServerName(serverUrl),
        discoveredAt: new Date(),
        connectedAgents,
      });
    }

    return findings;
  }

  /**
   * Discover MCP servers registered in the gateway as Protected Resources.
   * These are known MCP servers; we check if all agents connecting are registered.
   */
  private async discoverMcpServersFromGatewayRegistry(): Promise<McpServerFinding[]> {
    // In a full implementation, this would query the gateway's resource registry
    // for entries with scope prefix 'mcp:server:' (per MCP_SERVER_SCOPE_PREFIX)
    // and enumerate connected agents per server.
    //
    // For now, we detect from audit events that reference mcp: scopes
    const mcpScopeEvents = await this.prisma.auditEvent.findMany({
      where: {
        timestamp: { gte: new Date(Date.now() - 24 * 60 * 60 * 1000) },
        metadata: {
          path: ['scope'],
          string_contains: 'mcp:',
        },
      },
      select: {
        agentId: true,
        resource: true,
        timestamp: true,
        metadata: true,
      },
      take: 200,
    });

    if (mcpScopeEvents.length === 0) return [];

    const serverMap = new Map<string, Set<string>>();
    for (const event of mcpScopeEvents) {
      const serverUrl = this.extractMcpServerUrl(event.resource);
      if (!serverMap.has(serverUrl)) serverMap.set(serverUrl, new Set());
      serverMap.get(serverUrl)!.add(event.agentId);
    }

    const findings: McpServerFinding[] = [];
    for (const [serverUrl, agentIds] of serverMap.entries()) {
      const registeredAgents = await this.prisma.agent.findMany({
        where: { id: { in: Array.from(agentIds) }, deletedAt: null },
        select: { id: true, spiffeId: true },
      });
      const registeredMap = new Map(registeredAgents.map((a: any) => [a.id, a.spiffeId]));

      const connectedAgents: McpConnectedAgent[] = Array.from(agentIds).map((agentId) => ({
        clientIp: `agent:${agentId.slice(0, 8)}`,
        firstConnectedAt: new Date(),
        lastConnectedAt: new Date(),
        toolsInvoked: [],
        registryMatch: registeredMap.has(agentId),
        matchedSpiffeId: registeredMap.get(agentId) as string | undefined,
      }));

      findings.push({
        serverUrl,
        serverName: this.extractServerName(serverUrl),
        discoveredAt: new Date(),
        connectedAgents,
      });
    }

    return findings;
  }

  /**
   * Active probe of CIDR ranges for MCP-like HTTP services.
   * Sends GET requests to /.well-known/mcp.json or /mcp/info
   * to detect MCP server endpoints.
   *
   * Note: In production this would use net.Socket probing or HTTP HEAD requests.
   * This implementation demonstrates the interface without actually initiating
   * network connections to external ranges (security boundary).
   */
  private async probeCidrRanges(
    cidrRanges: string[],
    ports: number[],
  ): Promise<McpServerFinding[]> {
    this.logger.log(
      `CIDR range probe: ${cidrRanges.length} ranges × ${ports.length} ports (passive mode — full probe requires network access)`,
    );

    // Production implementation would:
    // 1. Expand CIDR ranges to individual IPs (bounded by config max)
    // 2. For each IP:port combo, attempt HTTP HEAD to /.well-known/mcp.json
    // 3. If successful, fetch MCP server info and enumerate connected clients
    // 4. Cross-reference client IDs against registry

    // Returning empty array — active network probing requires elevated permissions
    // and should be explicitly enabled via configuration with appropriate safeguards.
    return [];
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  private extractMcpServerUrl(resource: string): string {
    // Extract base server URL from resource path like https://mcp-server.local/mcp/tools/call
    try {
      const url = new URL(resource);
      return `${url.protocol}//${url.host}`;
    } catch {
      // If not a full URL, extract the service identifier
      const parts = resource.split('/');
      return parts.slice(0, 3).join('/') || resource;
    }
  }

  private extractServerName(serverUrl: string): string {
    try {
      return new URL(serverUrl).hostname;
    } catch {
      return serverUrl;
    }
  }

  private extractToolFromPath(resource: string): string {
    // Extract tool name from path like /mcp/tools/call/calculator or /tools/call/search
    const match = resource.match(/\/(?:mcp\/)?tools\/(?:call|list)\/([^/]+)/);
    return match ? match[1] : 'unknown';
  }

  private deduplicateFindings(findings: McpServerFinding[]): McpServerFinding[] {
    const serverMap = new Map<string, McpServerFinding>();

    for (const finding of findings) {
      if (!serverMap.has(finding.serverUrl)) {
        serverMap.set(finding.serverUrl, { ...finding, connectedAgents: [] });
      }

      const existing = serverMap.get(finding.serverUrl)!;
      const existingClientIps = new Set(existing.connectedAgents.map((a) => a.clientIp));

      for (const agent of finding.connectedAgents) {
        if (!existingClientIps.has(agent.clientIp)) {
          existing.connectedAgents.push(agent);
          existingClientIps.add(agent.clientIp);
        }
      }

      // Update server metadata if we have more details
      if (!existing.serverName && finding.serverName) {
        existing.serverName = finding.serverName;
      }
      if (!existing.protocolVersion && finding.protocolVersion) {
        existing.protocolVersion = finding.protocolVersion;
      }
    }

    return Array.from(serverMap.values());
  }

  /**
   * Compute deterministic fingerprint for a connected agent at an MCP server.
   */
  computeAgentFingerprint(serverUrl: string, agent: McpConnectedAgent): string {
    const key = `mcp:${serverUrl}:${agent.clientIp}:${agent.clientId ?? 'unknown'}`;
    return createHash('sha256').update(key).digest('hex').slice(0, 32);
  }
}
