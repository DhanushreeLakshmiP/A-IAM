import {
  Injectable,
  Logger,
  Inject,
  NotFoundException,
  ConflictException,
  BadRequestException,
} from '@nestjs/common';
import { createHash, randomBytes } from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  GUARDIAN_AGENT_PREFIX,
  GUARDIAN_ANOMALY_PUBSUB_CHANNEL,
  GUARDIAN_AUTHZ_QUERY_TARGET_MS,
  GUARDIAN_MAX_AGENTS,
} from '@agentiam/shared';
import type {
  GuardianAgent,
  GuardianAgentType,
  GuardianAuthorizationQuery,
  GuardianAuthorizationResult,
  GuardianAnomalyEvent,
  AnomalyFeedQuery,
} from '@agentiam/shared';
import { RegisterGuardianAgentDto, UpdateGuardianAgentDto } from './dto/guardian.dto';

/**
 * Guardian Agent Service — Sprint 16, Task 16.4
 *
 * Implements the REST + SSE interface for supervisory Guardian AI systems:
 *
 * 1. Guardian agent registration and management
 * 2. Real-time authorization engine queries (< 50ms at P99)
 * 3. Behavioral anomaly feeds via SSE (Server-Sent Events)
 *    — Guardian agents authenticate via SPIFFE ID
 *    — Real-time anomaly stream via SSE/WebSocket
 *    — Revocation API responds < 5s
 *
 * Per FR-13 (AIMS Layer 7):
 * "The platform SHALL provide APIs for Guardian Agents to query authorization
 * engines in real-time, receive behavioral anomaly feeds, and invoke emergency
 * revocation procedures."
 *
 * Acceptance criteria (Task 16.4):
 * - Guardian agents authenticate via SPIFFE
 * - Real-time anomaly stream via SSE/WebSocket
 * - Revocation API responds < 5s
 */
@Injectable()
export class GuardianAgentService {
  private readonly logger = new Logger(GuardianAgentService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly openFga: OpenFgaService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {}

  // ─── Registration ─────────────────────────────────────────────────────────

  /**
   * Register a new Guardian Agent.
   *
   * Generates a unique API key for bearer token authentication and caches
   * the guardian's configuration in Redis for fast lookup.
   */
  async registerGuardianAgent(dto: RegisterGuardianAgentDto): Promise<{
    guardian: GuardianAgent;
    apiKey: string;
  }> {
    // Check registration limit
    const count = await this.prisma.guardianAgent.count({
      where: { status: 'ACTIVE' },
    });
    if (count >= GUARDIAN_MAX_AGENTS) {
      throw new BadRequestException(`Maximum guardian agent limit (${GUARDIAN_MAX_AGENTS}) reached`);
    }

    // Check uniqueness
    const existing = await this.prisma.guardianAgent.findFirst({
      where: {
        OR: [
          { name: dto.name },
          { spiffeId: dto.spiffeId },
        ],
      },
    });
    if (existing) {
      throw new ConflictException(
        `Guardian agent with name '${dto.name}' or SPIFFE ID '${dto.spiffeId}' already exists`,
      );
    }

    // Generate API key
    const rawKey = `guardian_${randomBytes(32).toString('hex')}`;
    const apiKeyHash = createHash('sha256').update(rawKey).digest('hex');

    const guardian = await this.prisma.guardianAgent.create({
      data: {
        name: dto.name,
        spiffeId: dto.spiffeId,
        guardianType: dto.guardianType,
        description: dto.description || '',
        monitoredAgents: dto.monitoredAgents || ['*'],
        anomalyStreamEnabled: dto.anomalyStreamEnabled !== false,
        apiKeyHash,
        status: 'ACTIVE',
      },
    });

    // Cache in Redis for fast lookup
    await this.redis.setex(
      `${GUARDIAN_AGENT_PREFIX}${guardian.id}`,
      86400,
      JSON.stringify({
        id: guardian.id,
        name: guardian.name,
        spiffeId: guardian.spiffeId,
        guardianType: guardian.guardianType,
        monitoredAgents: guardian.monitoredAgents,
        anomalyStreamEnabled: guardian.anomalyStreamEnabled,
        status: guardian.status,
      }),
    );

    // Cache key hash for fast authentication
    await this.redis.setex(
      `${GUARDIAN_AGENT_PREFIX}key:${apiKeyHash}`,
      86400,
      guardian.id,
    );

    await this.auditService.emit({
      agentId: guardian.id,
      resource: `guardian:${guardian.spiffeId}`,
      action: 'GUARDIAN_AGENT_REGISTERED',
      metadata: {
        guardianId: guardian.id,
        guardianName: guardian.name,
        guardianType: guardian.guardianType,
        monitoredAgents: guardian.monitoredAgents,
      },
    });

    // Sprint 36: Sync guardian-monitors-agent tuples to OpenFGA
    // Wildcards ('*') mean the guardian monitors all agents; we skip those —
    // they must be handled via policy or explicit tuple creation.
    const specificAgents = (guardian.monitoredAgents as string[]).filter((id) => id !== '*');
    if (specificAgents.length > 0) {
      await this.openFga.syncGuardianRegistration({
        guardianSpiffeId: guardian.spiffeId,
        monitoredAgentSpiffeIds: specificAgents,
      });
    }

    this.logger.log(`Guardian agent registered: ${guardian.name} (${guardian.spiffeId})`);

    return {
      guardian: this.toGuardianAgentDto(guardian),
      apiKey: rawKey,
    };
  }

  /**
   * Update a guardian agent's configuration.
   */
  async updateGuardianAgent(guardianId: string, dto: UpdateGuardianAgentDto): Promise<GuardianAgent> {
    const guardian = await this.prisma.guardianAgent.findUnique({ where: { id: guardianId } });
    if (!guardian) throw new NotFoundException(`Guardian agent not found: ${guardianId}`);

    const updated = await this.prisma.guardianAgent.update({
      where: { id: guardianId },
      data: {
        ...(dto.description !== undefined && { description: dto.description }),
        ...(dto.monitoredAgents !== undefined && { monitoredAgents: dto.monitoredAgents }),
        ...(dto.anomalyStreamEnabled !== undefined && { anomalyStreamEnabled: dto.anomalyStreamEnabled }),
        lastActiveAt: new Date(),
      },
    });

    // Invalidate cache
    await this.redis.del(`${GUARDIAN_AGENT_PREFIX}${guardianId}`);

    this.logger.log(`Guardian agent updated: ${updated.name}`);
    return this.toGuardianAgentDto(updated);
  }

  /**
   * List all guardian agents with pagination.
   */
  async listGuardianAgents(page = 1, limit = 20) {
    const [guardians, total] = await Promise.all([
      this.prisma.guardianAgent.findMany({
        where: { status: { not: 'DEREGISTERED' } },
        orderBy: { registeredAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.guardianAgent.count({ where: { status: { not: 'DEREGISTERED' } } }),
    ]);

    return {
      data: guardians.map((g: any) => this.toGuardianAgentDto(g)),
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Get a specific guardian agent.
   */
  async getGuardianAgent(guardianId: string): Promise<GuardianAgent> {
    const guardian = await this.prisma.guardianAgent.findUnique({ where: { id: guardianId } });
    if (!guardian) throw new NotFoundException(`Guardian agent not found: ${guardianId}`);
    return this.toGuardianAgentDto(guardian);
  }

  /**
   * Deregister a guardian agent.
   */
  async deregisterGuardianAgent(guardianId: string): Promise<void> {
    const guardian = await this.prisma.guardianAgent.findUnique({ where: { id: guardianId } });
    if (!guardian) throw new NotFoundException(`Guardian agent not found: ${guardianId}`);

    await this.prisma.guardianAgent.update({
      where: { id: guardianId },
      data: { status: 'DEREGISTERED' },
    });

    await this.redis.del(`${GUARDIAN_AGENT_PREFIX}${guardianId}`);

    this.logger.log(`Guardian agent deregistered: ${guardian.name}`);
  }

  // ─── Authorization Query (Task 16.4) ──────────────────────────────────────

  /**
   * Real-time authorization query for a Guardian Agent.
   *
   * Queries the current authorization state for an agent+resource+action
   * combination, considering:
   * - Current agent status (ACTIVE/SUSPENDED/etc.)
   * - Current anomaly score
   * - Active revocations
   * - Agent capabilities manifest
   *
   * Target: < 50ms at P99 per acceptance criteria.
   */
  async queryAuthorization(
    query: GuardianAuthorizationQuery,
    guardianId: string,
  ): Promise<GuardianAuthorizationResult> {
    const startTime = Date.now();
    const correlationId = uuidv4();

    // Update last active
    await this.prisma.guardianAgent.update({
      where: { id: guardianId },
      data: { lastActiveAt: new Date() },
    }).catch(() => {});

    // Parallel lookups for speed
    const [agent, latestAnomalyScore, isRevoked] = await Promise.all([
      this.prisma.agent.findUnique({
        where: { spiffeId: query.agentSpiffeId, deletedAt: null },
        include: { capabilityManifest: true },
      }),
      this.prisma.anomalyScoreRecord.findFirst({
        where: { agentSpiffeId: query.agentSpiffeId },
        orderBy: { scoredAt: 'desc' },
        select: { overallScore: true, responseLevel: true },
      }),
      this.redis.get(`${GUARDIAN_AGENT_PREFIX.replace('guardian_agent:', 'revocation:')}${query.agentSpiffeId}`)
        .catch(() => null),
    ]);

    let decision: 'ALLOW' | 'DENY' | 'ESCALATE' = 'ALLOW';
    const policiesEvaluated: string[] = [];
    const reasons: string[] = [];

    // Policy 1: Agent existence and status
    policiesEvaluated.push('agent-status-check');
    if (!agent) {
      decision = 'DENY';
      reasons.push('Agent not found in registry');
    } else if (agent.status === 'SUSPENDED' || agent.status === 'DEPROVISIONED') {
      decision = 'DENY';
      reasons.push(`Agent is ${agent.status}`);
    } else if (agent.status === 'QUARANTINED') {
      decision = 'DENY';
      reasons.push('Agent is quarantined (shadow agent)');
    }

    // Policy 2: Active revocation
    policiesEvaluated.push('revocation-check');
    if (isRevoked) {
      decision = 'DENY';
      reasons.push('Agent has active emergency revocation');
    }

    // Policy 3: Anomaly score
    policiesEvaluated.push('anomaly-score-check');
    if (latestAnomalyScore) {
      if (latestAnomalyScore.responseLevel === 'BLOCK') {
        decision = 'DENY';
        reasons.push(`Anomaly score triggers BLOCK (score: ${latestAnomalyScore.overallScore.toFixed(2)})`);
      } else if (latestAnomalyScore.responseLevel === 'SUSPEND') {
        decision = 'DENY';
        reasons.push(`Anomaly score triggers SUSPEND (score: ${latestAnomalyScore.overallScore.toFixed(2)})`);
      } else if (latestAnomalyScore.responseLevel === 'ALERT') {
        if (decision === 'ALLOW') decision = 'ESCALATE';
        reasons.push(`Anomaly score triggers ALERT (score: ${latestAnomalyScore.overallScore.toFixed(2)})`);
      }
    }

    // Policy 4: Capability manifest check
    policiesEvaluated.push('capability-manifest-check');
    if (agent?.capabilityManifest && decision === 'ALLOW') {
      const manifest = agent.capabilityManifest;
      const isResourceAllowed = manifest.allowedResources.length === 0 ||
        manifest.allowedResources.some((r: any) => query.resource.startsWith(r) || r === '*');

      if (!isResourceAllowed) {
        decision = 'ESCALATE';
        reasons.push(`Resource '${query.resource}' not in agent's capability manifest`);
      }
    }

    const latencyMs = Date.now() - startTime;

    // Log slow queries
    if (latencyMs > GUARDIAN_AUTHZ_QUERY_TARGET_MS) {
      this.logger.warn(
        `Guardian authz query exceeded target: ${latencyMs}ms > ${GUARDIAN_AUTHZ_QUERY_TARGET_MS}ms`,
      );
    }

    await this.auditService.emit({
      agentId: agent?.id || query.agentSpiffeId,
      resource: query.resource,
      action: 'GUARDIAN_AUTHZ_QUERIED',
      authorizationDecision: decision,
      correlationId,
      metadata: {
        guardianId,
        query,
        policiesEvaluated,
        decision,
        latencyMs,
      },
    });

    return {
      agentSpiffeId: query.agentSpiffeId,
      decision,
      policiesEvaluated,
      reason: reasons.join('; ') || 'All policies passed',
      currentAnomalyScore: latestAnomalyScore?.overallScore,
      agentStatus: agent?.status || 'UNKNOWN',
      latencyMs,
      correlationId,
    };
  }

  // ─── Anomaly Feed (Task 16.4) ──────────────────────────────────────────────

  /**
   * Query historical anomaly events for guardian-monitored agents.
   */
  async queryAnomalyFeed(query: AnomalyFeedQuery, guardianId: string) {
    const { page = 1, limit = 20 } = query;

    // Get guardian's monitored agents
    const guardian = await this.prisma.guardianAgent.findUnique({
      where: { id: guardianId },
      select: { monitoredAgents: true },
    });

    const where: Record<string, unknown> = {
      responseLevel: { not: null },
    };

    // Filter to monitored agents (unless guardian monitors all)
    if (guardian && !guardian.monitoredAgents.includes('*')) {
      where.agentSpiffeId = { in: query.agentSpiffeIds || guardian.monitoredAgents };
    } else if (query.agentSpiffeIds?.length) {
      where.agentSpiffeId = { in: query.agentSpiffeIds };
    }

    if (query.minScore !== undefined) {
      where.overallScore = { gte: query.minScore };
    }
    if (query.responseLevel) {
      where.responseLevel = query.responseLevel;
    }
    if (query.startDate || query.endDate) {
      where.scoredAt = {
        ...(query.startDate && { gte: query.startDate }),
        ...(query.endDate && { lte: query.endDate }),
      };
    }

    const [scores, total] = await Promise.all([
      this.prisma.anomalyScoreRecord.findMany({
        where,
        orderBy: { scoredAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.anomalyScoreRecord.count({ where }),
    ]);

    // Enrich with agent names
    const enriched = await Promise.all(
      scores.map(async (score: any) => {
        const agent = await this.prisma.agent.findUnique({
          where: { spiffeId: score.agentSpiffeId, deletedAt: null },
          select: { name: true },
        });
        return {
          ...score,
          agentName: agent?.name || score.agentSpiffeId,
        };
      }),
    );

    return {
      data: enriched,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Authenticate a guardian agent by API key.
   * Returns the guardian agent record if valid, null otherwise.
   */
  async authenticateByApiKey(apiKey: string): Promise<{ id: string; name: string } | null> {
    const keyHash = createHash('sha256').update(apiKey).digest('hex');

    // Check Redis cache first
    const cachedId = await this.redis.get(`${GUARDIAN_AGENT_PREFIX}key:${keyHash}`);
    if (cachedId) {
      const guardian = await this.prisma.guardianAgent.findUnique({
        where: { id: cachedId, status: 'ACTIVE' },
        select: { id: true, name: true },
      });
      return guardian;
    }

    // Fallback to database
    const guardian = await this.prisma.guardianAgent.findFirst({
      where: { apiKeyHash: keyHash, status: 'ACTIVE' },
      select: { id: true, name: true },
    });

    if (guardian) {
      // Re-cache
      await this.redis.setex(`${GUARDIAN_AGENT_PREFIX}key:${keyHash}`, 86400, guardian.id);
    }

    return guardian;
  }

  /**
   * Publish an anomaly event to the Guardian anomaly SSE channel.
   * Called by the behavioral anomaly module when significant anomalies are detected.
   */
  async publishAnomalyEvent(event: GuardianAnomalyEvent): Promise<void> {
    await this.redis.publish(
      GUARDIAN_ANOMALY_PUBSUB_CHANNEL,
      JSON.stringify(event),
    );
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  private toGuardianAgentDto(guardian: any): GuardianAgent {
    return {
      id: guardian.id,
      name: guardian.name,
      spiffeId: guardian.spiffeId,
      guardianType: guardian.guardianType as GuardianAgentType,
      description: guardian.description,
      monitoredAgents: guardian.monitoredAgents,
      anomalyStreamEnabled: guardian.anomalyStreamEnabled,
      status: guardian.status,
      registeredAt: guardian.registeredAt,
      lastActiveAt: guardian.lastActiveAt || undefined,
    };
  }
}
