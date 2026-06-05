import { Injectable, Logger, NotFoundException, OnModuleInit } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { NetworkTrafficScannerService } from './network-traffic-scanner.service';
import { CloudProviderScannerService } from './cloud-provider-scanner.service';
import { McpEnumerationService } from './mcp-enumeration.service';
import { QuarantineWorkflowService } from './quarantine-workflow.service';
import { DiscoverySchedulerService } from './discovery-scheduler.service';
import {
  SHADOW_RISK_THRESHOLDS,
  SHADOW_AUTO_QUARANTINE_THRESHOLD,
} from '@agentiam/shared';
import type {
  DiscoverySource,
  DiscoveryScanConfig,
  DiscoveryDashboardOverview,
  ShadowAgentStatus,
  NetworkTrafficFinding,
  CloudProviderFinding,
  McpServerFinding,
  ShadowAgentWithRecommendation,
} from '@agentiam/shared';

/**
 * Shadow Agent Discovery Service — Sprint 15 Orchestrator
 *
 * Coordinates the full shadow agent discovery pipeline:
 * 1. Network traffic analysis (Task 15.1)
 * 2. Cloud provider scanning (Task 15.2)
 * 3. MCP server enumeration (Task 15.3)
 * 4. Shadow agent persistence and deduplication
 * 5. Quarantine workflow orchestration (Task 15.4)
 * 6. Discovery dashboard data aggregation (Task 15.5)
 * 7. Scheduled scan coordination (Task 15.6)
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered AI agents
 * through network traffic analysis, API gateway log inspection, cloud provider scanning
 * (AWS, Azure, GCP), and MCP server enumeration. Discovered agents SHALL be quarantined
 * until formally registered."
 */
@Injectable()
export class ShadowAgentDiscoveryService implements OnModuleInit {
  private readonly logger = new Logger(ShadowAgentDiscoveryService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly networkScanner: NetworkTrafficScannerService,
    private readonly cloudScanner: CloudProviderScannerService,
    private readonly mcpEnumerator: McpEnumerationService,
    private readonly quarantineWorkflow: QuarantineWorkflowService,
    private readonly scheduler: DiscoverySchedulerService,
  ) {}

  /**
   * Wire up circular dependency: scheduler needs discovery service reference.
   */
  onModuleInit(): void {
    this.scheduler.setDiscoveryService({
      runDiscoveryScan: this.runDiscoveryScan.bind(this),
    });
  }

  // ─── Core Discovery Pipeline ──────────────────────────────────────────────

  /**
   * Run a discovery scan across specified sources.
   * Creates a DiscoveryRun record, executes all scanners, persists findings,
   * and runs the quarantine workflow for high-risk agents.
   */
  async runDiscoveryScan(
    sources: string[],
    config: DiscoveryScanConfig,
    options: {
      triggeredBy?: 'SCHEDULED' | 'MANUAL';
      scheduledScanId?: string;
      runName?: string;
    } = {},
  ): Promise<{
    id: string;
    shadowAgentsFound: number;
    newAgentsFound: number;
    quarantinedCount: number;
  }> {
    const correlationId = uuidv4();
    const runName = options.runName ?? `Discovery Run ${new Date().toISOString()}`;

    // Create discovery run record
    const run = await this.prisma.discoveryRun.create({
      data: {
        name: runName,
        sources,
        status: 'RUNNING',
        triggeredBy: options.triggeredBy ?? 'MANUAL',
        scanConfig: config as object,
        correlationId,
        scheduledScanId: options.scheduledScanId,
      },
    });

    this.logger.log(
      `Discovery run ${run.id} started: sources=[${sources.join(',')}] triggered=${options.triggeredBy ?? 'MANUAL'}`,
    );

    await this.emitAuditEvent('DISCOVERY_RUN_STARTED', run.id, { sources, correlationId });

    const startTime = Date.now();
    let shadowAgentsFound = 0;
    let newAgentsFound = 0;
    let quarantinedCount = 0;

    try {
      // Execute scanners based on requested sources
      const allFindings = await this.executeScans(sources as DiscoverySource[], config);

      // Persist findings and get counts
      const persistResult = await this.persistFindings(allFindings, run.id, config);
      shadowAgentsFound = persistResult.total;
      newAgentsFound = persistResult.newCount;
      quarantinedCount = persistResult.quarantinedCount;

      // Compute delta from previous run
      const previousRun = await this.prisma.discoveryRun.findFirst({
        where: { id: { not: run.id }, status: 'COMPLETED' },
        orderBy: { startedAt: 'desc' },
      });

      const agentsRemoved = previousRun
        ? await this.countRemovedAgents(run.id, previousRun.id)
        : 0;

      // Mark run as complete
      const durationMs = Date.now() - startTime;
      await this.prisma.discoveryRun.update({
        where: { id: run.id },
        data: {
          status: 'COMPLETED',
          shadowAgentsFound,
          newAgentsFound,
          agentsRemoved,
          registeredAgentsConfirmed: persistResult.confirmedRegistered,
          completedAt: new Date(),
          durationMs,
        },
      });

      this.logger.log(
        `Discovery run ${run.id} completed in ${durationMs}ms: ` +
          `${shadowAgentsFound} found, ${newAgentsFound} new, ${quarantinedCount} quarantined`,
      );

      await this.emitAuditEvent('DISCOVERY_RUN_COMPLETED', run.id, {
        shadowAgentsFound,
        newAgentsFound,
        quarantinedCount,
        durationMs,
        correlationId,
      });
    } catch (error) {
      const errorMsg = error instanceof Error ? error.message : String(error);
      await this.prisma.discoveryRun.update({
        where: { id: run.id },
        data: {
          status: 'FAILED',
          errorDetails: errorMsg,
          completedAt: new Date(),
          durationMs: Date.now() - startTime,
        },
      });

      this.logger.error(`Discovery run ${run.id} failed: ${errorMsg}`);
      await this.emitAuditEvent('DISCOVERY_RUN_FAILED', run.id, { error: errorMsg, correlationId });
      throw error;
    }

    return { id: run.id, shadowAgentsFound, newAgentsFound, quarantinedCount };
  }

  // ─── Scanner Execution ────────────────────────────────────────────────────

  private async executeScans(
    sources: DiscoverySource[],
    config: DiscoveryScanConfig,
  ): Promise<{
    networkFindings: NetworkTrafficFinding[];
    cloudFindings: CloudProviderFinding[];
    mcpFindings: McpServerFinding[];
  }> {
    const [networkFindings, cloudFindings, mcpFindings] = await Promise.all([
      sources.includes('NETWORK_TRAFFIC')
        ? this.networkScanner.scan(config)
        : Promise.resolve([]),
      sources.some((s) => s.startsWith('CLOUD_'))
        ? this.cloudScanner.scan(config)
        : Promise.resolve([]),
      sources.includes('MCP_ENUMERATION')
        ? this.mcpEnumerator.scan(config)
        : Promise.resolve([]),
    ]);

    this.logger.debug(
      `Scan results: network=${networkFindings.length} cloud=${cloudFindings.length} mcp=${mcpFindings.length}`,
    );

    return { networkFindings, cloudFindings, mcpFindings };
  }

  // ─── Finding Persistence ──────────────────────────────────────────────────

  /**
   * Persist scan findings to the database, deduplicating by fingerprint.
   */
  private async persistFindings(
    findings: {
      networkFindings: NetworkTrafficFinding[];
      cloudFindings: CloudProviderFinding[];
      mcpFindings: McpServerFinding[];
    },
    runId: string,
    config: DiscoveryScanConfig,
  ): Promise<{
    total: number;
    newCount: number;
    quarantinedCount: number;
    confirmedRegistered: number;
  }> {
    let total = 0;
    let newCount = 0;
    let quarantinedCount = 0;
    let confirmedRegistered = 0;

    // Fetch registered SPIFFE IDs for cross-reference
    const registeredAgents = await this.prisma.agent.findMany({
      where: { deletedAt: null },
      select: { spiffeId: true, id: true },
    });
    const registeredSpiffeMap = new Map(registeredAgents.map((a: any) => [a.spiffeId, a.id]));

    // Process network traffic findings
    for (const finding of findings.networkFindings) {
      if (finding.registryMatch) {
        confirmedRegistered++;
        continue;
      }

      const fingerprint = this.networkScanner.computeFingerprint(finding);
      const result = await this.upsertShadowAgent({
        fingerprint,
        displayName: `Network:${finding.sourceIp}`,
        sources: ['NETWORK_TRAFFIC'],
        observedEndpoint: finding.destinationEndpoint,
        trafficPattern: finding.trafficPatterns.join(', '),
        estimatedAgentType: finding.estimatedAgentType,
        riskScore: this.computeNetworkRiskScore(finding),
        runId,
      });

      total++;
      if (result.isNew) newCount++;

      if (result.id && result.isNew) {
        await this.quarantineWorkflow.evaluateAndQuarantine(result.id, config);
        const updated = await this.prisma.shadowAgent.findUnique({
          where: { id: result.id },
          select: { status: true },
        });
        if (updated?.status === 'QUARANTINED') quarantinedCount++;
      }
    }

    // Process cloud provider findings
    for (const finding of findings.cloudFindings) {
      if (finding.hasWimseIdentity) {
        confirmedRegistered++;
        continue;
      }

      const fingerprint = this.cloudScanner.computeFingerprint(finding);
      const result = await this.upsertShadowAgent({
        fingerprint,
        displayName: `${finding.cloudProvider}:${finding.resourceName}`,
        sources: [`CLOUD_${finding.cloudProvider}` as DiscoverySource],
        cloudProvider: finding.cloudProvider,
        cloudResourceId: finding.resourceId,
        cloudRegion: finding.region,
        estimatedSponsor: finding.estimatedSponsor,
        estimatedAgentType: finding.resourceType,
        riskScore: this.computeCloudRiskScore(finding),
        runId,
      });

      total++;
      if (result.isNew) newCount++;

      if (result.id && result.isNew) {
        await this.quarantineWorkflow.evaluateAndQuarantine(result.id, config);
        const updated = await this.prisma.shadowAgent.findUnique({
          where: { id: result.id },
          select: { status: true },
        });
        if (updated?.status === 'QUARANTINED') quarantinedCount++;
      }
    }

    // Process MCP enumeration findings
    for (const serverFinding of findings.mcpFindings) {
      for (const connectedAgent of serverFinding.connectedAgents) {
        if (connectedAgent.registryMatch) {
          confirmedRegistered++;
          continue;
        }

        const fingerprint = this.mcpEnumerator.computeAgentFingerprint(
          serverFinding.serverUrl,
          connectedAgent,
        );

        const result = await this.upsertShadowAgent({
          fingerprint,
          displayName: `MCP:${connectedAgent.clientIp}@${serverFinding.serverName ?? serverFinding.serverUrl}`,
          sources: ['MCP_ENUMERATION'],
          mcpServerUrl: serverFinding.serverUrl,
          estimatedAgentType: 'MCP_CLIENT',
          riskScore: this.computeMcpRiskScore(connectedAgent, serverFinding),
          runId,
        });

        total++;
        if (result.isNew) newCount++;

        if (result.id && result.isNew) {
          await this.quarantineWorkflow.evaluateAndQuarantine(result.id, config);
          const updated = await this.prisma.shadowAgent.findUnique({
            where: { id: result.id },
            select: { status: true },
          });
          if (updated?.status === 'QUARANTINED') quarantinedCount++;
        }
      }
    }

    return { total, newCount, quarantinedCount, confirmedRegistered };
  }

  /**
   * Upsert a shadow agent by fingerprint.
   * If it already exists, update lastSeenAt. If new, create it.
   */
  private async upsertShadowAgent(params: {
    fingerprint: string;
    displayName: string;
    sources: DiscoverySource[];
    observedEndpoint?: string;
    mcpServerUrl?: string;
    trafficPattern?: string;
    cloudProvider?: string;
    cloudResourceId?: string;
    cloudRegion?: string;
    estimatedTrustDomain?: string;
    estimatedSponsor?: string;
    estimatedAgentType?: string;
    riskScore: number;
    runId: string;
  }): Promise<{ id: string; isNew: boolean }> {
    const existing = await this.prisma.shadowAgent.findUnique({
      where: { fingerprint: params.fingerprint },
    });

    if (existing) {
      // Update lastSeenAt and potentially elevate risk score
      await this.prisma.shadowAgent.update({
        where: { id: existing.id },
        data: {
          lastSeenAt: new Date(),
          riskScore: Math.max(existing.riskScore, params.riskScore),
          // Add new sources if not already present
          sources: {
            set: [...new Set([...existing.sources, ...params.sources])],
          },
        },
      });
      return { id: existing.id, isNew: false };
    }

    // Create new shadow agent
    const created = await this.prisma.shadowAgent.create({
      data: {
        fingerprint: params.fingerprint,
        displayName: params.displayName,
        sources: params.sources,
        observedEndpoint: params.observedEndpoint,
        mcpServerUrl: params.mcpServerUrl,
        trafficPattern: params.trafficPattern,
        cloudProvider: params.cloudProvider,
        cloudResourceId: params.cloudResourceId,
        cloudRegion: params.cloudRegion,
        estimatedTrustDomain: params.estimatedTrustDomain,
        estimatedSponsor: params.estimatedSponsor,
        estimatedAgentType: params.estimatedAgentType,
        riskScore: params.riskScore,
        discoveryRunId: params.runId,
        status: 'DISCOVERED',
      },
    });

    await this.emitAuditEvent('SHADOW_AGENT_DISCOVERED', created.id, {
      fingerprint: params.fingerprint,
      sources: params.sources,
      riskScore: params.riskScore,
    });

    return { id: created.id, isNew: true };
  }

  // ─── Dashboard (Task 15.5) ────────────────────────────────────────────────

  /**
   * Get discovery dashboard overview with aggregate metrics.
   *
   * Shows: total discovered agents, shadow agents active, quarantined,
   * registered from discovery, blocked, new in last 24h, high-risk agents,
   * last scan timestamp, by source breakdowns.
   */
  async getDashboardOverview(): Promise<DiscoveryDashboardOverview> {
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [
      totalDiscoveredAgents,
      shadowAgentsActive,
      quarantinedAgents,
      registeredFromDiscovery,
      blockedAgents,
      newAgentsLast24h,
      highRiskAgents,
      lastRun,
      nextScheduledScan,
    ] = await Promise.all([
      this.prisma.shadowAgent.count(),
      this.prisma.shadowAgent.count({ where: { status: 'DISCOVERED' } }),
      this.prisma.shadowAgent.count({ where: { status: 'QUARANTINED' } }),
      this.prisma.shadowAgent.count({ where: { status: 'REGISTERED' } }),
      this.prisma.shadowAgent.count({ where: { status: 'BLOCKED' } }),
      this.prisma.shadowAgent.count({ where: { firstSeenAt: { gte: oneDayAgo } } }),
      this.prisma.shadowAgent.count({ where: { riskScore: { gte: SHADOW_RISK_THRESHOLDS.HIGH } } }),
      this.prisma.discoveryRun.findFirst({
        where: { status: 'COMPLETED' },
        orderBy: { completedAt: 'desc' },
        select: { completedAt: true },
      }),
      this.prisma.scheduledScan.findFirst({
        where: { enabled: true },
        orderBy: { nextRunAt: 'asc' },
        select: { nextRunAt: true },
      }),
    ]);

    // Compute by-source breakdown
    const allShadowAgents = await this.prisma.shadowAgent.findMany({
      select: { sources: true, status: true, cloudProvider: true },
    });

    const bySource: Record<string, number> = {
      NETWORK_TRAFFIC: 0,
      CLOUD_AWS: 0,
      CLOUD_AZURE: 0,
      CLOUD_GCP: 0,
      MCP_ENUMERATION: 0,
    };
    const byCloudProvider: Record<string, number> = {};
    const byStatus: Record<string, number> = {
      DISCOVERED: 0,
      QUARANTINED: 0,
      REGISTERED: 0,
      BLOCKED: 0,
      DISMISSED: 0,
    };

    for (const agent of allShadowAgents) {
      for (const src of agent.sources) {
        bySource[src] = (bySource[src] ?? 0) + 1;
      }
      if (agent.cloudProvider) {
        byCloudProvider[agent.cloudProvider] = (byCloudProvider[agent.cloudProvider] ?? 0) + 1;
      }
      byStatus[agent.status] = (byStatus[agent.status] ?? 0) + 1;
    }

    return {
      totalDiscoveredAgents,
      shadowAgentsActive,
      quarantinedAgents,
      registeredFromDiscovery,
      blockedAgents,
      newAgentsLast24h,
      highRiskAgents,
      lastScanAt: lastRun?.completedAt ?? undefined,
      nextScheduledScanAt: nextScheduledScan?.nextRunAt ?? undefined,
      bySource: bySource as any,
      byCloudProvider,
      byStatus: byStatus as any,
    };
  }

  /**
   * List shadow agents with recommendations for the discovery dashboard.
   */
  async listShadowAgents(params: {
    page?: number;
    limit?: number;
    status?: ShadowAgentStatus;
    source?: string;
    cloudProvider?: string;
    minRiskScore?: number;
  }): Promise<{
    data: ShadowAgentWithRecommendation[];
    meta: { total: number; page: number; limit: number; totalPages: number };
  }> {
    const page = params.page ?? 1;
    const limit = params.limit ?? 20;

    const where: Record<string, unknown> = {};
    if (params.status) where['status'] = params.status;
    if (params.cloudProvider) where['cloudProvider'] = params.cloudProvider;
    if (params.minRiskScore !== undefined) where['riskScore'] = { gte: params.minRiskScore };
    if (params.source) where['sources'] = { has: params.source };

    const [agents, total] = await Promise.all([
      this.prisma.shadowAgent.findMany({
        where,
        orderBy: [{ riskScore: 'desc' }, { firstSeenAt: 'desc' }],
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.shadowAgent.count({ where }),
    ]);

    const data: ShadowAgentWithRecommendation[] = agents.map((agent: any) => ({
      id: agent.id,
      fingerprint: agent.fingerprint,
      displayName: agent.displayName,
      sources: agent.sources as any,
      cloudProvider: agent.cloudProvider as any,
      cloudResourceId: agent.cloudResourceId ?? undefined,
      cloudRegion: agent.cloudRegion ?? undefined,
      estimatedTrustDomain: agent.estimatedTrustDomain ?? undefined,
      observedEndpoint: agent.observedEndpoint ?? undefined,
      mcpServerUrl: agent.mcpServerUrl ?? undefined,
      trafficPattern: agent.trafficPattern ?? undefined,
      riskScore: agent.riskScore,
      estimatedAgentType: agent.estimatedAgentType ?? undefined,
      estimatedSponsor: agent.estimatedSponsor ?? undefined,
      status: agent.status as any,
      discoveryRunId: agent.discoveryRunId ?? undefined,
      quarantineReason: agent.quarantineReason ?? undefined,
      quarantinedAt: agent.quarantinedAt ?? undefined,
      notificationSentAt: agent.notificationSentAt ?? undefined,
      registeredAgentId: agent.registeredAgentId ?? undefined,
      cmdbCorrelationId: agent.cmdbCorrelationId ?? undefined,
      firstSeenAt: agent.firstSeenAt,
      lastSeenAt: agent.lastSeenAt,
      createdAt: agent.createdAt,
      updatedAt: agent.updatedAt,
      recommendedAction: this.quarantineWorkflow.getRecommendedAction(
        agent.riskScore,
        agent.status,
      ),
      riskLabel: this.quarantineWorkflow.getRiskLabel(agent.riskScore),
    }));

    return { data, meta: { total, page, limit, totalPages: Math.ceil(total / limit) } };
  }

  /**
   * Get a single shadow agent by ID with recommendation.
   */
  async getShadowAgent(id: string): Promise<ShadowAgentWithRecommendation> {
    const agent = await this.prisma.shadowAgent.findUnique({ where: { id } });
    if (!agent) throw new NotFoundException(`Shadow agent ${id} not found`);

    return {
      id: agent.id,
      fingerprint: agent.fingerprint,
      displayName: agent.displayName,
      sources: agent.sources as any,
      cloudProvider: agent.cloudProvider as any,
      cloudResourceId: agent.cloudResourceId ?? undefined,
      cloudRegion: agent.cloudRegion ?? undefined,
      estimatedTrustDomain: agent.estimatedTrustDomain ?? undefined,
      observedEndpoint: agent.observedEndpoint ?? undefined,
      mcpServerUrl: agent.mcpServerUrl ?? undefined,
      trafficPattern: agent.trafficPattern ?? undefined,
      riskScore: agent.riskScore,
      estimatedAgentType: agent.estimatedAgentType ?? undefined,
      estimatedSponsor: agent.estimatedSponsor ?? undefined,
      status: agent.status as any,
      discoveryRunId: agent.discoveryRunId ?? undefined,
      quarantineReason: agent.quarantineReason ?? undefined,
      quarantinedAt: agent.quarantinedAt ?? undefined,
      notificationSentAt: agent.notificationSentAt ?? undefined,
      registeredAgentId: agent.registeredAgentId ?? undefined,
      cmdbCorrelationId: agent.cmdbCorrelationId ?? undefined,
      firstSeenAt: agent.firstSeenAt,
      lastSeenAt: agent.lastSeenAt,
      createdAt: agent.createdAt,
      updatedAt: agent.updatedAt,
      recommendedAction: this.quarantineWorkflow.getRecommendedAction(
        agent.riskScore,
        agent.status,
      ),
      riskLabel: this.quarantineWorkflow.getRiskLabel(agent.riskScore),
    };
  }

  /**
   * Get discovery runs list with pagination.
   */
  async listDiscoveryRuns(page = 1, limit = 20): Promise<{
    data: Array<{
      id: string;
      name: string;
      status: string;
      sources: string[];
      shadowAgentsFound: number;
      newAgentsFound: number;
      agentsRemoved: number;
      triggeredBy: string;
      startedAt: Date;
      completedAt: Date | null;
      durationMs: number | null;
    }>;
    meta: { total: number; page: number; limit: number; totalPages: number };
  }> {
    const [data, total] = await Promise.all([
      this.prisma.discoveryRun.findMany({
        orderBy: { startedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
        select: {
          id: true,
          name: true,
          status: true,
          sources: true,
          shadowAgentsFound: true,
          newAgentsFound: true,
          agentsRemoved: true,
          triggeredBy: true,
          startedAt: true,
          completedAt: true,
          durationMs: true,
        },
      }),
      this.prisma.discoveryRun.count(),
    ]);

    return { data, meta: { total, page, limit, totalPages: Math.ceil(total / limit) } };
  }

  // ─── Risk Scoring ─────────────────────────────────────────────────────────

  private computeNetworkRiskScore(finding: NetworkTrafficFinding): number {
    let score = 0.3; // Base risk for unregistered agent
    if (finding.llmApiCallsDetected) score += 0.2;
    if (finding.mcpCallsDetected) score += 0.15;
    if (finding.a2aCallsDetected) score += 0.15;
    if (finding.requestCount > 100) score += 0.1;
    if (finding.trafficPatterns.includes('auth_failure_pattern')) score += 0.1;
    return Math.min(1.0, score);
  }

  private computeCloudRiskScore(finding: CloudProviderFinding): number {
    let score = 0.4; // Base risk for unregistered cloud workload
    if (finding.hasAgentIndicators) score += 0.2;
    if (finding.indicatorDetails.length > 2) score += 0.1;
    return Math.min(1.0, score);
  }

  private computeMcpRiskScore(
    agent: { toolsInvoked: string[]; firstConnectedAt: Date },
    server: McpServerFinding,
  ): number {
    let score = 0.35; // Base risk for unregistered MCP client
    if (agent.toolsInvoked.length > 5) score += 0.2;
    // Higher risk for agents connected to multiple tool servers
    if (server.connectedAgents.filter((a) => !a.registryMatch).length > 3) score += 0.1;
    return Math.min(1.0, score);
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  private async countRemovedAgents(currentRunId: string, previousRunId: string): Promise<number> {
    const current = await this.prisma.shadowAgent.findMany({
      where: { discoveryRunId: currentRunId },
      select: { fingerprint: true },
    });
    const previous = await this.prisma.shadowAgent.findMany({
      where: { discoveryRunId: previousRunId },
      select: { fingerprint: true },
    });

    const currentSet = new Set(current.map((a: any) => a.fingerprint));
    const previousSet = new Set(previous.map((a: any) => a.fingerprint));

    return [...previousSet].filter((f) => !currentSet.has(f)).length;
  }

  private async emitAuditEvent(
    action: string,
    resourceId: string,
    metadata: Record<string, unknown>,
  ): Promise<void> {
    try {
      const systemAgent = await this.prisma.agent.findFirst({
        where: { deletedAt: null },
        select: { id: true },
        orderBy: { createdAt: 'asc' },
      });
      if (!systemAgent) return;

      await this.auditService.emit({
        agentId: systemAgent.id,
        resource: `/discovery/${resourceId}`,
        action: action as any,
        authorizationDecision: 'ALLOW',
        correlationId: uuidv4(),
        metadata: { resourceId, ...metadata },
      });
    } catch {
      // Non-fatal — audit emission failure should not block discovery
    }
  }
}
