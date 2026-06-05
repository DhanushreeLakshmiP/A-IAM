import { Injectable, Logger, Inject, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  FORENSIC_CHAIN_PREFIX,
  FORENSIC_CHAIN_CACHE_TTL_SECONDS,
  FORENSIC_MAX_CHAIN_EVENTS,
} from '@agentiam/shared';
import type {
  ForensicExecutionChain,
  ForensicChainStep,
  ForensicDelegationHop,
  ForensicExportFormat,
  ForensicChainQuery,
} from '@agentiam/shared';

/**
 * Forensic Investigation Service — Sprint 16, Task 16.7
 *
 * Reconstructs complete execution chains for any agent task using correlation IDs.
 *
 * Data sources integrated:
 * 1. AuditEvent — primary audit trail (tamper-evident, hash-chained)
 * 2. DelegationChain — OBO/delegation hops
 * 3. SsfEvent — SSF signals triggered during execution
 * 4. RevocationEvent — emergency revocations within the chain
 * 5. CrossDomainExchange — cross-domain token exchanges
 * 6. CibaRequest — CIBA human-in-the-loop approvals
 *
 * Per FR-12 (AIMS Layer 7):
 * "The platform SHALL enable reconstruction of complete execution chains across
 * service boundaries, including delegated authority, intermediate calls, and
 * resulting actions."
 *
 * Acceptance criteria (Task 16.7):
 * - Given a correlation ID, returns full execution chain with timeline
 * - Exportable as JSON/CSV
 */
@Injectable()
export class ForensicService {
  private readonly logger = new Logger(ForensicService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {}

  /**
   * Reconstruct a complete execution chain for a given correlation ID.
   *
   * Queries all data sources in parallel, then merges and orders events
   * chronologically to produce a complete timeline.
   */
  async reconstructChain(correlationId: string): Promise<ForensicExecutionChain> {
    // Check cache first
    const cached = await this.redis.get(`${FORENSIC_CHAIN_PREFIX}${correlationId}`);
    if (cached) {
      this.logger.debug(`Forensic chain cache hit: ${correlationId}`);
      return JSON.parse(cached);
    }

    this.logger.log(`Reconstructing forensic chain: correlationId=${correlationId}`);

    // Parallel queries across all data sources
    const [auditEvents, delegationChains, ssfEvents, revocationEvents, crossDomainExchanges, cibaRequests] =
      await Promise.all([
        this.prisma.auditEvent.findMany({
          where: { correlationId },
          orderBy: { timestamp: 'asc' },
          take: FORENSIC_MAX_CHAIN_EVENTS,
          include: {
            agent: { include: { humanSponsor: true } },
          },
        }),
        this.prisma.delegationChain.findMany({
          where: { correlationId },
          orderBy: { depth: 'asc' },
        }),
        this.prisma.ssfEvent.findMany({
          where: { correlationId },
          orderBy: { issuedAt: 'asc' },
        }),
        this.prisma.revocationEvent.findMany({
          where: { correlationId },
          orderBy: { initiatedAt: 'asc' },
        }),
        this.prisma.crossDomainExchange.findMany({
          where: { correlationId },
          orderBy: { createdAt: 'asc' },
        }),
        this.prisma.cibaRequest.findMany({
          where: { correlationId },
          orderBy: { createdAt: 'asc' },
        }),
      ]);

    // Build timeline from audit events
    const timeline: ForensicChainStep[] = auditEvents.map((event: any, index: any) =>
      this.auditEventToChainStep(event, index),
    );

    // Merge SSF events into timeline
    for (const ssfEvent of ssfEvents) {
      timeline.push({
        stepIndex: timeline.length,
        timestamp: ssfEvent.issuedAt,
        eventType: `SSF:${ssfEvent.signalType}`,
        agentSpiffeId: ssfEvent.subjectId,
        agentName: ssfEvent.subjectId,
        resource: `ssf:${ssfEvent.signalType}`,
        action: 'SSF_EVENT_RECEIVED',
        riskState: ssfEvent.severity,
        sourceSystem: 'ssf',
        correlationId,
        metadata: {
          signalType: ssfEvent.signalType,
          severity: ssfEvent.severity,
          payload: ssfEvent.payload,
        },
      });
    }

    // Merge revocation events into timeline
    for (const revEvent of revocationEvents) {
      timeline.push({
        stepIndex: timeline.length,
        timestamp: revEvent.initiatedAt,
        eventType: 'EMERGENCY_REVOCATION',
        agentSpiffeId: revEvent.agentSpiffeId,
        agentName: revEvent.agentSpiffeId,
        resource: `agent:${revEvent.agentSpiffeId}`,
        action: 'EMERGENCY_REVOCATION_INITIATED',
        riskState: 'CRITICAL',
        remediationEvent: `${revEvent.reason}: ${revEvent.justification}`,
        sourceSystem: 'revocation',
        correlationId,
        metadata: {
          scope: revEvent.scope,
          reason: revEvent.reason,
          status: revEvent.status,
        },
      });
    }

    // Merge CIBA events
    for (const ciba of cibaRequests) {
      timeline.push({
        stepIndex: timeline.length,
        timestamp: ciba.createdAt,
        eventType: `CIBA:${ciba.status}`,
        agentSpiffeId: ciba.agentSpiffeId,
        agentName: ciba.agentSpiffeId,
        resource: ciba.resource,
        action: 'CIBA_AUTH_INITIATED',
        sourceSystem: 'ciba',
        correlationId,
        metadata: {
          bindingMessage: ciba.bindingMessage,
          requestedScopes: ciba.requestedScopes,
          status: ciba.status,
          action: ciba.action,
        },
      });
    }

    // Merge cross-domain exchanges
    for (const exchange of crossDomainExchanges) {
      timeline.push({
        stepIndex: timeline.length,
        timestamp: exchange.createdAt,
        eventType: 'CROSS_DOMAIN_TOKEN_EXCHANGE',
        agentSpiffeId: exchange.agentSpiffeId,
        agentName: exchange.agentSpiffeId,
        resource: `domain:${exchange.targetDomain}`,
        action: 'CROSS_DOMAIN_TOKEN_EXCHANGE',
        sourceSystem: 'cross-domain',
        correlationId,
        metadata: {
          sourceDomain: exchange.sourceDomain,
          targetDomain: exchange.targetDomain,
          exchangeType: exchange.exchangeType,
          grantedScopes: exchange.grantedScopes,
        },
      });
    }

    // Sort timeline chronologically and re-index
    timeline.sort((a, b) => a.timestamp.getTime() - b.timestamp.getTime());
    timeline.forEach((step, idx) => (step.stepIndex = idx));

    // Extract delegation chain hops
    const delegationHops: ForensicDelegationHop[] = delegationChains.map((hop: any) => ({
      depth: hop.depth,
      delegatorId: hop.delegatorId,
      delegateeId: hop.delegateeId,
      scopes: hop.scopes,
      timestamp: hop.createdAt,
    }));

    // Identify unique agents involved
    const agentsMap = new Map<string, { spiffeId: string; name: string; role: 'initiator' | 'intermediary' | 'target' }>();
    for (const step of timeline) {
      if (step.agentSpiffeId && !agentsMap.has(step.agentSpiffeId)) {
        agentsMap.set(step.agentSpiffeId, {
          spiffeId: step.agentSpiffeId,
          name: step.agentName,
          role: agentsMap.size === 0 ? 'initiator' : 'intermediary',
        });
      }
    }

    // Mark last unique agent as 'target' if there are multiple
    const agentsInvolved = Array.from(agentsMap.values());
    if (agentsInvolved.length > 1) {
      agentsInvolved[agentsInvolved.length - 1].role = 'target';
    }

    // Verify audit chain integrity
    const integrityResult = await this.auditService.verifyChainIntegrity();
    const isComplete = timeline.length > 0 && auditEvents.length > 0;

    // Risk assessment
    const hasAnomalies = timeline.some(s => s.eventType.startsWith('ANOMALY'));
    const hasPolicyViolations = timeline.some(s =>
      s.authorizationDecision === 'DENY' ||
      s.action?.includes('VIOLATION') ||
      s.action?.includes('DENIED'),
    );
    const highRiskActions = timeline.filter(s =>
      s.riskState === 'HIGH' || s.riskState === 'CRITICAL',
    ).length;

    const overallRisk: ForensicExecutionChain['riskAssessment']['overallRisk'] =
      highRiskActions > 0 ? 'HIGH' :
      hasPolicyViolations ? 'MEDIUM' :
      hasAnomalies ? 'MEDIUM' : 'LOW';

    const humanSponsor = auditEvents[0]?.agent?.humanSponsor?.email;

    const chain: ForensicExecutionChain = {
      correlationId,
      totalSteps: timeline.length,
      isComplete,
      integrityVerified: integrityResult.valid,
      timeline,
      agentsInvolved,
      delegationChain: delegationHops.length > 0 ? delegationHops : undefined,
      ssfEvents: ssfEvents.map((e: any) => ({
        eventId: e.id,
        signalType: e.signalType,
        severity: e.severity,
        timestamp: e.issuedAt,
      })),
      startedAt: timeline[0]?.timestamp || new Date(),
      completedAt: timeline[timeline.length - 1]?.timestamp,
      durationMs: timeline.length > 1
        ? timeline[timeline.length - 1].timestamp.getTime() - timeline[0].timestamp.getTime()
        : undefined,
      riskAssessment: {
        overallRisk,
        anomalyDetected: hasAnomalies,
        policyViolationsFound: hasPolicyViolations,
        humanSponsor,
        notes: [
          ...(hasAnomalies ? ['Anomalous behavior detected in execution chain'] : []),
          ...(hasPolicyViolations ? ['Policy violations found in execution chain'] : []),
          ...(!integrityResult.valid ? [`Audit chain integrity broken at: ${integrityResult.brokenAt}`] : []),
          ...(delegationHops.length > 0 ? [`Chain includes ${delegationHops.length} delegation hop(s)`] : []),
        ],
      },
    };

    // Cache the result
    await this.redis.setex(
      `${FORENSIC_CHAIN_PREFIX}${correlationId}`,
      FORENSIC_CHAIN_CACHE_TTL_SECONDS,
      JSON.stringify(chain),
    );

    // Emit audit event for the forensic investigation
    const systemAgentId = await this.getSystemAgentId();
    await this.auditService.emit({
      agentId: systemAgentId,
      resource: `forensic:chain:${correlationId}`,
      action: 'FORENSIC_CHAIN_RECONSTRUCTED',
      correlationId: uuidv4(), // use a new correlation ID for the forensic event itself
      metadata: {
        targetCorrelationId: correlationId,
        totalSteps: timeline.length,
        agentsInvolved: agentsInvolved.length,
        integrityVerified: integrityResult.valid,
        riskLevel: overallRisk,
      },
    });

    return chain;
  }

  /**
   * Export a forensic chain in the requested format.
   *
   * JSON: full ForensicExecutionChain object
   * CSV: flattened timeline in CSV format for spreadsheet/SIEM import
   */
  async exportChain(
    correlationId: string,
    format: ForensicExportFormat = 'JSON',
  ): Promise<{ data: string; contentType: string; filename: string }> {
    const chain = await this.reconstructChain(correlationId);

    if (format === 'JSON') {
      return {
        data: JSON.stringify(chain, null, 2),
        contentType: 'application/json',
        filename: `forensic-chain-${correlationId}.json`,
      };
    }

    // CSV export — flatten the timeline
    const headers = [
      'stepIndex', 'timestamp', 'eventType', 'agentSpiffeId', 'agentName',
      'delegatedSubject', 'resource', 'action', 'authorizationDecision',
      'riskState', 'attestationState', 'remediationEvent', 'sourceSystem', 'correlationId',
    ];

    const rows = chain.timeline.map(step => [
      step.stepIndex,
      step.timestamp.toISOString(),
      step.eventType,
      step.agentSpiffeId,
      step.agentName,
      step.delegatedSubject || '',
      step.resource,
      step.action,
      step.authorizationDecision || '',
      step.riskState || '',
      step.attestationState || '',
      step.remediationEvent || '',
      step.sourceSystem,
      step.correlationId,
    ].map(v => `"${String(v).replace(/"/g, '""')}"`).join(','));

    const csv = [headers.join(','), ...rows].join('\n');

    return {
      data: csv,
      contentType: 'text/csv',
      filename: `forensic-chain-${correlationId}.csv`,
    };
  }

  /**
   * List all correlation IDs for an agent's activities (for investigation starting points).
   */
  async listAgentChains(
    agentSpiffeId: string,
    params: { page?: number; limit?: number; startDate?: Date; endDate?: Date },
  ) {
    const { page = 1, limit = 20 } = params;

    const where: Record<string, unknown> = {
      agent: { spiffeId: agentSpiffeId, deletedAt: null },
      ...((params.startDate || params.endDate) && {
        timestamp: {
          ...(params.startDate && { gte: params.startDate }),
          ...(params.endDate && { lte: params.endDate }),
        },
      }),
    };

    // Get unique correlation IDs for this agent
    const events = await this.prisma.auditEvent.findMany({
      where,
      select: {
        correlationId: true,
        timestamp: true,
        action: true,
        resource: true,
      },
      orderBy: { timestamp: 'desc' },
      distinct: ['correlationId'],
      skip: (page - 1) * limit,
      take: limit,
    });

    const total = await this.prisma.auditEvent.count({ where });

    return {
      data: events.map((e: any) => ({
        correlationId: e.correlationId,
        timestamp: e.timestamp,
        firstAction: e.action,
        resource: e.resource,
      })),
      meta: {
        agentSpiffeId,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private auditEventToChainStep(event: any, index: number): ForensicChainStep {
    return {
      stepIndex: index,
      timestamp: event.timestamp,
      eventType: event.action,
      agentSpiffeId: event.agent?.spiffeId || event.agentId,
      agentName: event.agent?.name || event.agentId,
      delegatedSubject: event.delegatedSubject || undefined,
      resource: event.resource,
      action: event.action,
      authorizationDecision: event.authorizationDecision || undefined,
      riskState: event.riskState || undefined,
      attestationState: event.attestationState || undefined,
      remediationEvent: event.remediationEvent || undefined,
      sourceSystem: 'audit',
      correlationId: event.correlationId,
      metadata: event.metadata as Record<string, unknown> || undefined,
    };
  }

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }
}
