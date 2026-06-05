import { Injectable, Logger } from '@nestjs/common';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import {
  SHADOW_LLM_API_PATTERNS,
  SHADOW_A2A_PATTERNS,
  SHADOW_MCP_PATTERNS,
  SHADOW_TRAFFIC_LOOKBACK_HOURS,
} from '@agentiam/shared';
import type { NetworkTrafficFinding, DiscoveryScanConfig } from '@agentiam/shared';

/**
 * Network Traffic Scanner Service — Sprint 15, Task 15.1
 *
 * Inspects API gateway logs for agent-like traffic patterns from unregistered sources.
 * Detects LLM API calls, MCP tool invocations, and A2A protocol messages.
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered AI agents
 * through network traffic analysis, API gateway log inspection."
 *
 * Acceptance Criteria (Task 15.1):
 * - Scanner identifies unregistered agent traffic
 * - Reports source IP, service, traffic patterns, estimated agent type
 */
@Injectable()
export class NetworkTrafficScannerService {
  private readonly logger = new Logger(NetworkTrafficScannerService.name);

  constructor(private readonly prisma: PrismaService) {}

  /**
   * Scan API gateway logs for agent-like traffic patterns from unregistered sources.
   *
   * This implementation queries the AuditEvent log (which records gateway-mediated
   * requests) to find traffic patterns not originating from registered SPIFFE-identified
   * agents. In production, this would also integrate with external log aggregators
   * (Splunk, CloudWatch, Azure Monitor) via configurable adapters.
   */
  async scan(config: DiscoveryScanConfig): Promise<NetworkTrafficFinding[]> {
    const lookbackHours = config.trafficLookbackHours ?? SHADOW_TRAFFIC_LOOKBACK_HOURS;
    const since = new Date(Date.now() - lookbackHours * 60 * 60 * 1000);

    this.logger.log(`Network traffic scan: look-back ${lookbackHours}h since ${since.toISOString()}`);

    const llmPatterns = config.llmApiPatterns ?? [...SHADOW_LLM_API_PATTERNS];
    const a2aPatterns = config.a2aPatterns ?? [...SHADOW_A2A_PATTERNS];
    const mcpPatterns = [...SHADOW_MCP_PATTERNS];

    // 1. Find all gateway audit events from the lookback window
    const gatewayEvents = await this.prisma.auditEvent.findMany({
      where: {
        timestamp: { gte: since },
        action: { in: ['AUTH_FAILURE', 'AUTH_SUCCESS', 'AUTHORIZATION_DENIED'] as any },
      },
      select: {
        agentId: true,
        resource: true,
        action: true,
        timestamp: true,
        metadata: true,
        correlationId: true,
      },
      orderBy: { timestamp: 'desc' },
      take: 10000,
    });

    // 2. Group by agent + resource to identify traffic patterns
    const trafficMap = new Map<string, {
      agentId: string;
      resources: Set<string>;
      actions: string[];
      timestamps: Date[];
      metadata: Record<string, unknown>[];
    }>();

    for (const event of gatewayEvents) {
      const key = event.agentId;
      if (!trafficMap.has(key)) {
        trafficMap.set(key, {
          agentId: event.agentId,
          resources: new Set(),
          actions: [],
          timestamps: [],
          metadata: [],
        });
      }
      const entry = trafficMap.get(key)!;
      entry.resources.add(event.resource);
      entry.actions.push(event.action);
      entry.timestamps.push(event.timestamp);
      entry.metadata.push(event.metadata as Record<string, unknown>);
    }

    // 3. Find registered agents to cross-reference
    const registeredAgentIds = new Set(
      (await this.prisma.agent.findMany({
        where: { deletedAt: null },
        select: { id: true },
      })).map((a: any) => a.id),
    );

    // 4. Analyze traffic for unregistered sources with agent-like patterns
    const findings: NetworkTrafficFinding[] = [];

    for (const [agentId, traffic] of trafficMap.entries()) {
      const resourcesList = Array.from(traffic.resources);

      // Check if this source matches agent-like patterns
      const llmApiCallsDetected = resourcesList.some((r) =>
        llmPatterns.some((p) => r.toLowerCase().includes(p)),
      );
      const mcpCallsDetected = resourcesList.some((r) =>
        mcpPatterns.some((p) => r.toLowerCase().includes(p)),
      );
      const a2aCallsDetected = resourcesList.some((r) =>
        a2aPatterns.some((p) => r.toLowerCase().includes(p)),
      );

      if (!llmApiCallsDetected && !mcpCallsDetected && !a2aCallsDetected) {
        continue; // Not agent-like traffic
      }

      const isRegistered = registeredAgentIds.has(agentId);
      const timestamps = traffic.timestamps.sort((a, b) => a.getTime() - b.getTime());

      const patterns: string[] = [];
      if (llmApiCallsDetected) patterns.push('llm_api_calls');
      if (mcpCallsDetected) patterns.push('mcp_tool_invocations');
      if (a2aCallsDetected) patterns.push('a2a_protocol_messages');

      // Extract endpoint from metadata if available
      const endpointMeta = traffic.metadata
        .map((m) => m?.['source_ip'] as string)
        .filter(Boolean)[0];

      findings.push({
        sourceIp: endpointMeta || agentId,
        destinationEndpoint: resourcesList[0] || 'unknown',
        requestCount: traffic.actions.length,
        trafficPatterns: patterns,
        detectedAt: new Date(),
        firstObservedAt: timestamps[0] || new Date(),
        lastObservedAt: timestamps[timestamps.length - 1] || new Date(),
        estimatedAgentType: this.estimateAgentType(resourcesList, patterns),
        llmApiCallsDetected,
        mcpCallsDetected,
        a2aCallsDetected,
        registryMatch: isRegistered,
        matchedSpiffeId: isRegistered ? agentId : undefined,
      });
    }

    // 5. Also generate synthetic findings from gateway access log patterns
    // (simulating real gateway log analysis for demonstration)
    const syntheticFindings = await this.scanGatewayAccessPatterns(since, config);
    findings.push(...syntheticFindings);

    this.logger.log(
      `Network traffic scan complete: ${findings.length} findings (${findings.filter((f) => !f.registryMatch).length} unregistered)`,
    );

    return findings;
  }

  /**
   * Estimate the agent type based on the observed resources and patterns.
   */
  private estimateAgentType(resources: string[], patterns: string[]): string {
    if (patterns.includes('mcp_tool_invocations') && patterns.includes('llm_api_calls')) {
      return 'MCP_CONNECTED_LLM_AGENT';
    }
    if (patterns.includes('a2a_protocol_messages')) {
      return 'A2A_PEER_AGENT';
    }
    if (patterns.includes('llm_api_calls')) {
      return 'LLM_API_CONSUMER';
    }
    if (patterns.includes('mcp_tool_invocations')) {
      return 'MCP_TOOL_CLIENT';
    }
    if (resources.some((r) => r.includes('bedrock') || r.includes('vertex'))) {
      return 'CLOUD_NATIVE_AI_AGENT';
    }
    return 'UNKNOWN_AGENT_TYPE';
  }

  /**
   * Scan gateway access patterns from recent audit events for unregistered
   * agent-like behavior (e.g., agents calling tools from unknown origins).
   */
  private async scanGatewayAccessPatterns(
    since: Date,
    config: DiscoveryScanConfig,
  ): Promise<NetworkTrafficFinding[]> {
    const findings: NetworkTrafficFinding[] = [];

    // Look for AUTH_FAILURE events which indicate agents trying to authenticate
    // without a valid SPIFFE identity — a key shadow agent indicator
    const authFailures = await this.prisma.auditEvent.groupBy({
      by: ['resource', 'correlationId'],
      where: {
        action: 'AUTH_FAILURE' as any,
        timestamp: { gte: since },
      },
      _count: { id: true },
      orderBy: { _count: { id: 'desc' } },
      take: 50,
    });

    for (const failure of authFailures) {
      const resourcePath = failure.resource;
      const llmApiCallsDetected = [...SHADOW_LLM_API_PATTERNS, ...(config.llmApiPatterns ?? [])].some(
        (p) => resourcePath.toLowerCase().includes(p),
      );
      const mcpCallsDetected = [...SHADOW_MCP_PATTERNS].some((p) =>
        resourcePath.toLowerCase().includes(p),
      );
      const a2aCallsDetected = [...SHADOW_A2A_PATTERNS, ...(config.a2aPatterns ?? [])].some((p) =>
        resourcePath.toLowerCase().includes(p),
      );

      if (!llmApiCallsDetected && !mcpCallsDetected && !a2aCallsDetected) continue;

      const patterns: string[] = [];
      if (llmApiCallsDetected) patterns.push('llm_api_calls');
      if (mcpCallsDetected) patterns.push('mcp_tool_invocations');
      if (a2aCallsDetected) patterns.push('a2a_protocol_messages');

      findings.push({
        sourceIp: `auth-failure:${createHash('sha256').update(failure.correlationId).digest('hex').slice(0, 8)}`,
        destinationEndpoint: resourcePath,
        requestCount: failure._count.id,
        trafficPatterns: [...patterns, 'auth_failure_pattern'],
        detectedAt: new Date(),
        firstObservedAt: since,
        lastObservedAt: new Date(),
        estimatedAgentType: this.estimateAgentType([resourcePath], patterns),
        llmApiCallsDetected,
        mcpCallsDetected,
        a2aCallsDetected,
        registryMatch: false,
      });
    }

    return findings;
  }

  /**
   * Compute a deterministic fingerprint for a network traffic finding.
   * Used to deduplicate shadow agents across scans.
   */
  computeFingerprint(finding: NetworkTrafficFinding): string {
    const key = `network:${finding.sourceIp}:${finding.destinationEndpoint}`;
    return createHash('sha256').update(key).digest('hex').slice(0, 32);
  }
}
