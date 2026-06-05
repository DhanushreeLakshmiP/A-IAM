import { Injectable, Logger, Inject } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import { SplunkService } from './splunk.service';
import { SentinelService } from './sentinel.service';
import { ChronicleService } from './chronicle.service';
import {
  SIEM_DEFAULT_BATCH_SIZE,
  SIEM_METRICS_PREFIX,
} from '@agentiam/shared';
import type {
  SiemPlatform,
  AgentIamSiemEvent,
  SiemForwardResult,
  SiemIntegrationStatus,
  ForwardAuditEventsDto,
} from '@agentiam/shared';

/**
 * SIEM Integration Service — Sprint 16 Orchestrator (Tasks 16.1–16.3)
 *
 * Coordinates forwarding of AgentIAM audit events to external SIEM platforms:
 * - Task 16.1: Splunk via HTTP Event Collector (HEC) in CIM format
 * - Task 16.2: Microsoft Sentinel via Azure Monitor Data Collector API
 * - Task 16.3: Google Chronicle via Chronicle Ingestion API in UDM format
 *
 * Responsibilities:
 * 1. Normalize audit events to AgentIamSiemEvent format
 * 2. Fan-out to configured SIEM connectors
 * 3. Track forwarding history in database
 * 4. Provide health/status endpoint
 *
 * Per FR-11 (AIMS Layer 7): "The platform SHALL implement SIEM integration
 * connectors (Splunk, Sentinel, Chronicle)."
 */
@Injectable()
export class SiemService {
  private readonly logger = new Logger(SiemService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly splunk: SplunkService,
    private readonly sentinel: SentinelService,
    private readonly chronicle: ChronicleService,
  ) {
    this.logger.log('SIEM integration service initialized (Splunk, Sentinel, Chronicle)');
  }

  /**
   * Forward audit events to one or all configured SIEM platforms.
   *
   * Steps:
   * 1. Query audit events from the database (with optional filters)
   * 2. Normalize each event to the AgentIamSiemEvent format
   * 3. Fan-out to each requested SIEM platform
   * 4. Persist forwarding results for audit
   */
  async forwardAuditEvents(dto: ForwardAuditEventsDto): Promise<{
    results: SiemForwardResult[];
    totalEventsForwarded: number;
    correlationId: string;
  }> {
    const correlationId = uuidv4();
    const platforms = dto.platforms || ['SPLUNK', 'SENTINEL', 'CHRONICLE'];
    const limit = dto.limit || SIEM_DEFAULT_BATCH_SIZE;

    // Fetch audit events to forward
    const where: Record<string, unknown> = {};
    if (dto.agentId) where.agentId = dto.agentId;
    if (dto.correlationId) where.correlationId = dto.correlationId;
    if (dto.startDate || dto.endDate) {
      where.timestamp = {
        ...(dto.startDate && { gte: dto.startDate }),
        ...(dto.endDate && { lte: dto.endDate }),
      };
    }

    const auditEvents = await this.prisma.auditEvent.findMany({
      where: Object.keys(where).length > 0 ? where : undefined,
      orderBy: { timestamp: 'desc' },
      take: limit,
      include: { agent: { include: { humanSponsor: true } } },
    });

    if (auditEvents.length === 0) {
      return {
        results: [],
        totalEventsForwarded: 0,
        correlationId,
      };
    }

    // Normalize to SIEM event format
    const siemEvents: AgentIamSiemEvent[] = auditEvents.map((event: any) => this.normalizeAuditEvent(event));

    // Fan-out to requested platforms in parallel
    const results = await Promise.all(
      platforms.map(platform => this.forwardToPlatform(platform as SiemPlatform, siemEvents)),
    );

    // Persist forwarding records
    await this.persistForwardingResults(auditEvents.map((e: any) => e.id), results, correlationId);

    const totalEventsForwarded = results.reduce((sum, r) => sum + r.eventsForwarded, 0);

    this.logger.log(
      `SIEM forwarding complete: ${totalEventsForwarded} events across ${platforms.join(', ')} [${correlationId}]`,
    );

    // Emit audit event
    const systemAgentId = await this.getSystemAgentId();
    await this.auditService.emit({
      agentId: systemAgentId,
      resource: 'siem:forward',
      action: 'SIEM_EVENTS_FORWARDED',
      correlationId,
      metadata: {
        platforms,
        eventCount: siemEvents.length,
        results: results.map(r => ({ platform: r.platform, status: r.status, eventsForwarded: r.eventsForwarded })),
      },
    });

    return { results, totalEventsForwarded, correlationId };
  }

  /**
   * Test connectivity to a specific SIEM platform.
   */
  async testConnectivity(platform: SiemPlatform): Promise<{
    platform: SiemPlatform;
    healthy: boolean;
    latencyMs: number;
    error?: string;
  }> {
    let result: { healthy: boolean; latencyMs: number; error?: string };

    switch (platform) {
      case 'SPLUNK':
        result = await this.splunk.testConnectivity();
        break;
      case 'SENTINEL':
        result = await this.sentinel.testConnectivity();
        break;
      case 'CHRONICLE':
        result = await this.chronicle.testConnectivity();
        break;
    }

    this.logger.log(`SIEM connectivity test: ${platform} → ${result.healthy ? 'healthy' : 'unhealthy'} (${result.latencyMs}ms)`);

    return { platform, ...result };
  }

  /**
   * Get status of all SIEM integrations.
   */
  async getIntegrationStatus(): Promise<SiemIntegrationStatus> {
    const connectors = [
      this.splunk.getHealth(),
      this.sentinel.getHealth(),
      this.chronicle.getHealth(),
    ];

    const totalEventsForwarded = connectors.reduce((sum, c) => sum + c.totalEventsForwarded, 0);

    const lastForward = await this.prisma.siemForwardEvent.findFirst({
      where: { status: 'SUCCESS' },
      orderBy: { forwardedAt: 'desc' },
      select: { forwardedAt: true },
    });

    const totalQueued = await this.redis.llen(`${SIEM_METRICS_PREFIX}queue`) || 0;

    return {
      connectors,
      totalEventsQueued: totalQueued,
      totalEventsForwarded,
      lastForwardAt: lastForward?.forwardedAt,
    };
  }

  /**
   * Get forwarding history with filters and pagination.
   */
  async getForwardHistory(params: {
    platform?: SiemPlatform;
    status?: string;
    startDate?: Date;
    endDate?: Date;
    page?: number;
    limit?: number;
  }) {
    const { page = 1, limit = 20 } = params;

    const where: Record<string, unknown> = {
      ...(params.platform && { platform: params.platform }),
      ...(params.status && { status: params.status }),
      ...((params.startDate || params.endDate) && {
        forwardedAt: {
          ...(params.startDate && { gte: params.startDate }),
          ...(params.endDate && { lte: params.endDate }),
        },
      }),
    };

    const [events, total] = await Promise.all([
      this.prisma.siemForwardEvent.findMany({
        where,
        orderBy: { forwardedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.siemForwardEvent.count({ where }),
    ]);

    return {
      data: events,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  // ─── Private Methods ───────────────────────────────────────────────────────

  private async forwardToPlatform(platform: SiemPlatform, events: AgentIamSiemEvent[]): Promise<SiemForwardResult> {
    switch (platform) {
      case 'SPLUNK': return this.splunk.forwardEvents(events);
      case 'SENTINEL': return this.sentinel.forwardEvents(events);
      case 'CHRONICLE': return this.chronicle.forwardEvents(events);
    }
  }

  /**
   * Normalize a Prisma AuditEvent (with relations) to AgentIamSiemEvent.
   */
  private normalizeAuditEvent(event: any): AgentIamSiemEvent {
    return {
      eventId: event.id,
      timestamp: event.timestamp.toISOString(),
      source: 'agentiam',
      severity: this.mapRiskToSeverity(event.riskState),
      category: this.resolveCategory(event.action),
      action: event.action,
      agentSpiffeId: event.agent?.spiffeId || event.agentId,
      agentId: event.agentId,
      agentName: event.agent?.name,
      humanSponsor: event.agent?.humanSponsor?.email,
      resource: event.resource || undefined,
      authorizationDecision: event.authorizationDecision || undefined,
      correlationId: event.correlationId,
      attestationState: event.attestationState || undefined,
      riskState: event.riskState || undefined,
      remediationEvent: event.remediationEvent || undefined,
      metadata: event.metadata as Record<string, unknown> || undefined,
    };
  }

  private mapRiskToSeverity(riskState?: string): AgentIamSiemEvent['severity'] {
    if (!riskState) return 'INFO';
    const map: Record<string, AgentIamSiemEvent['severity']> = {
      LOW: 'LOW',
      MEDIUM: 'MEDIUM',
      HIGH: 'HIGH',
      CRITICAL: 'CRITICAL',
    };
    return map[riskState.toUpperCase()] || 'INFO';
  }

  private resolveCategory(action: string): string {
    if (action.startsWith('AGENT_') || action.startsWith('SHADOW_')) return 'agent';
    if (action.startsWith('AUTH_') || action.startsWith('WPT_') || action.startsWith('MTLS_')) return 'authentication';
    if (action.startsWith('AUTHORIZATION_') || action.startsWith('REBAC_') || action.startsWith('CEDAR_')) return 'authorization';
    if (action.startsWith('CREDENTIAL_') || action.startsWith('JIT_')) return 'credential';
    if (action.startsWith('ATTESTATION_')) return 'attestation';
    if (action.startsWith('ANOMALY_')) return 'anomaly';
    if (action.startsWith('SSF_')) return 'ssf';
    if (action.startsWith('CIBA_')) return 'ciba';
    if (action.startsWith('DELEGATION_') || action.startsWith('OBO_')) return 'delegation';
    return 'audit';
  }

  private async persistForwardingResults(
    auditEventIds: string[],
    results: SiemForwardResult[],
    correlationId: string,
  ): Promise<void> {
    const records = results.flatMap(result =>
      auditEventIds.map(auditEventId => ({
        id: uuidv4(),
        auditEventId,
        platform: result.platform,
        status: result.status,
        eventsCount: 1,
        latencyMs: result.latencyMs,
        errorMessage: result.error || null,
        retryAttempt: 0,
        correlationId,
      })),
    );

    // Batch insert (skip if too many)
    if (records.length <= 1000) {
      await this.prisma.siemForwardEvent.createMany({ data: records, skipDuplicates: true });
    }
  }

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }
}
