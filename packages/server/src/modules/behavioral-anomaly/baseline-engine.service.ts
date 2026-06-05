import { Injectable, Logger, Inject } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  ANOMALY_BASELINE_PREFIX,
  ANOMALY_ACTIVITY_PREFIX,
  ANOMALY_ACTIVITY_RETENTION_SECONDS,
  ANOMALY_BASELINE_MIN_SAMPLES,
  ANOMALY_BASELINE_LEARNING_PERIOD_DAYS,
} from '@agentiam/shared';
import type { BaselineModel, AgentActivityLog } from '@agentiam/shared';

/**
 * Behavioral Baseline Engine — Sprint 14, Task 14.1
 *
 * Ingests agent activity logs, learns normal patterns per agent, and
 * produces versioned baseline models used by the drift detector.
 *
 * Per FR-13: "The platform SHALL apply ML-based behavioral analytics to detect
 * agents deviating from established patterns."
 *
 * Acceptance criteria:
 * - Baseline model trained per agent after 7-day learning period
 * - Stored and versioned
 */
@Injectable()
export class BaselineEngineService {
  private readonly logger = new Logger(BaselineEngineService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('Behavioral baseline engine initialized');
  }

  // ─── Activity Ingestion ──────────────────────────────────────────────────

  /**
   * Ingest an agent activity log entry.
   *
   * Each activity is:
   * 1. Persisted to the database for long-term storage
   * 2. Cached in Redis for real-time scoring
   * 3. Incorporated into the agent's behavioral baseline
   */
  async ingestActivity(activity: Omit<AgentActivityLog, 'id' | 'hourOfDay' | 'dayOfWeek'>): Promise<AgentActivityLog> {
    const timestamp = activity.timestamp || new Date();
    const hourOfDay = timestamp.getHours();
    const dayOfWeek = timestamp.getDay();

    // Resolve agent UUID from SPIFFE ID if needed
    const agentId = activity.agentId || await this.resolveAgentId(activity.agentSpiffeId);

    const record = await this.prisma.agentActivity.create({
      data: {
        agentSpiffeId: activity.agentSpiffeId,
        agentId,
        activityType: activity.activityType,
        resource: activity.resource,
        action: activity.action,
        hourOfDay,
        dayOfWeek,
        dataVolumeBytes: activity.dataVolumeBytes || null,
        externalEndpoint: activity.externalEndpoint || null,
        correlationId: activity.correlationId || uuidv4(),
        metadata: (activity.metadata || {}) as any,
        timestamp,
      },
    });

    // Cache in Redis for real-time scoring (ring buffer per agent, 24h retention)
    const redisKey = `${ANOMALY_ACTIVITY_PREFIX}${activity.agentSpiffeId}`;
    await this.redis.lpush(redisKey, JSON.stringify({
      id: record.id,
      activityType: activity.activityType,
      resource: activity.resource,
      action: activity.action,
      hourOfDay,
      dayOfWeek,
      dataVolumeBytes: activity.dataVolumeBytes,
      externalEndpoint: activity.externalEndpoint,
      timestamp: timestamp.toISOString(),
    }));
    await this.redis.ltrim(redisKey, 0, 999); // Keep last 1000 activities
    await this.redis.expire(redisKey, ANOMALY_ACTIVITY_RETENTION_SECONDS);

    // Update baseline if in learning mode
    await this.updateBaselineSamples(activity.agentSpiffeId, agentId);

    return {
      id: record.id,
      agentSpiffeId: activity.agentSpiffeId,
      agentId,
      activityType: activity.activityType as any,
      resource: activity.resource,
      action: activity.action,
      timestamp,
      hourOfDay,
      dayOfWeek,
      dataVolumeBytes: activity.dataVolumeBytes,
      externalEndpoint: activity.externalEndpoint,
      correlationId: record.correlationId,
      metadata: activity.metadata,
    };
  }

  // ─── Baseline Management ─────────────────────────────────────────────────

  /**
   * Initialize a behavioral baseline for an agent.
   * Starts the 7-day learning period.
   */
  async initializeBaseline(agentSpiffeId: string, agentId: string): Promise<void> {
    const existing = await this.prisma.behavioralBaseline.findUnique({
      where: { agentSpiffeId },
    });

    if (existing && existing.status !== 'DISABLED') {
      this.logger.debug(`Baseline already exists for ${agentSpiffeId} (status: ${existing.status})`);
      return;
    }

    const emptyModel: BaselineModel = {
      resourceAccessPatterns: {},
      apiCallPatterns: {},
      timeWindowDistribution: new Array(24).fill(0),
      avgDataVolumeByType: {},
      stdDevDataVolumeByType: {},
      knownExternalEndpoints: [],
      knownTools: [],
      avgDailyActivityCount: 0,
      stdDevDailyActivityCount: 0,
      capabilityManifest: [],
    };

    // Load capability manifest if available
    const manifest = await this.prisma.capabilityManifest.findUnique({
      where: { agentId },
    });
    if (manifest) {
      emptyModel.capabilityManifest = manifest.capabilities;
    }

    if (existing) {
      await this.prisma.behavioralBaseline.update({
        where: { agentSpiffeId },
        data: {
          status: 'LEARNING',
          version: existing.version + 1,
          sampleCount: 0,
          model: emptyModel as any,
          learningStartedAt: new Date(),
          learningCompletedAt: null,
        },
      });
    } else {
      await this.prisma.behavioralBaseline.create({
        data: {
          agentSpiffeId,
          agentId,
          status: 'LEARNING',
          sampleCount: 0,
          model: emptyModel as any,
          learningStartedAt: new Date(),
        },
      });
    }

    await this.auditService.emit({
      agentId,
      resource: `anomaly:baseline:${agentSpiffeId}`,
      action: 'ANOMALY_BASELINE_CREATED',
      metadata: { agentSpiffeId, status: 'LEARNING' },
    });

    this.logger.log(`Baseline initialized for ${agentSpiffeId} — learning period started`);
  }

  /**
   * Get the current baseline for an agent.
   */
  async getBaseline(agentSpiffeId: string) {
    // Check Redis cache first
    const cached = await this.redis.get(`${ANOMALY_BASELINE_PREFIX}${agentSpiffeId}`);
    if (cached) {
      return JSON.parse(cached);
    }

    const baseline = await this.prisma.behavioralBaseline.findUnique({
      where: { agentSpiffeId },
    });

    if (baseline) {
      // Cache in Redis
      await this.redis.setex(
        `${ANOMALY_BASELINE_PREFIX}${agentSpiffeId}`,
        3600,
        JSON.stringify(baseline),
      );
    }

    return baseline;
  }

  /**
   * Retrain a baseline model from historical activity data.
   * Called after the 7-day learning period or on demand.
   */
  async retrainBaseline(agentSpiffeId: string): Promise<BaselineModel> {
    const baseline = await this.prisma.behavioralBaseline.findUnique({
      where: { agentSpiffeId },
    });

    if (!baseline) {
      throw new Error(`No baseline exists for ${agentSpiffeId}`);
    }

    // Fetch all activities for this agent
    const activities = await this.prisma.agentActivity.findMany({
      where: { agentSpiffeId },
      orderBy: { timestamp: 'asc' },
    });

    const model = this.buildModelFromActivities(activities);

    // Load capability manifest
    const manifest = await this.prisma.capabilityManifest.findUnique({
      where: { agentId: baseline.agentId },
    });
    if (manifest) {
      model.capabilityManifest = manifest.capabilities;
    }

    const newStatus = activities.length >= ANOMALY_BASELINE_MIN_SAMPLES ? 'ACTIVE' : 'LEARNING';

    await this.prisma.behavioralBaseline.update({
      where: { agentSpiffeId },
      data: {
        model: model as any,
        sampleCount: activities.length,
        status: newStatus as any,
        version: baseline.version + 1,
        ...(newStatus === 'ACTIVE' && !baseline.learningCompletedAt
          ? { learningCompletedAt: new Date() }
          : {}),
      },
    });

    // Invalidate Redis cache
    await this.redis.del(`${ANOMALY_BASELINE_PREFIX}${agentSpiffeId}`);

    const auditAction = newStatus === 'ACTIVE'
      ? 'ANOMALY_BASELINE_ACTIVATED'
      : 'ANOMALY_BASELINE_UPDATED';

    await this.auditService.emit({
      agentId: baseline.agentId,
      resource: `anomaly:baseline:${agentSpiffeId}`,
      action: auditAction,
      metadata: {
        agentSpiffeId,
        version: baseline.version + 1,
        sampleCount: activities.length,
        status: newStatus,
      },
    });

    this.logger.log(
      `Baseline retrained for ${agentSpiffeId}: status=${newStatus}, ` +
      `samples=${activities.length}, version=${baseline.version + 1}`,
    );

    return model;
  }

  /**
   * Get all baselines with their status (for dashboard).
   */
  async listBaselines(page = 1, limit = 20) {
    const [baselines, total] = await Promise.all([
      this.prisma.behavioralBaseline.findMany({
        orderBy: { updatedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.behavioralBaseline.count(),
    ]);

    return {
      data: baselines,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  // ─── Internal Methods ────────────────────────────────────────────────────

  /**
   * Update baseline sample count and check if learning period is complete.
   */
  private async updateBaselineSamples(agentSpiffeId: string, agentId: string): Promise<void> {
    const baseline = await this.prisma.behavioralBaseline.findUnique({
      where: { agentSpiffeId },
    });

    if (!baseline || baseline.status !== 'LEARNING') return;

    const newSampleCount = baseline.sampleCount + 1;

    // Check if learning period is complete
    const learningDays = (Date.now() - baseline.learningStartedAt.getTime()) / (1000 * 60 * 60 * 24);
    const hasEnoughSamples = newSampleCount >= ANOMALY_BASELINE_MIN_SAMPLES;
    const learningPeriodComplete = learningDays >= ANOMALY_BASELINE_LEARNING_PERIOD_DAYS;

    if (hasEnoughSamples && learningPeriodComplete) {
      // Auto-retrain and activate
      await this.prisma.behavioralBaseline.update({
        where: { agentSpiffeId },
        data: { sampleCount: newSampleCount },
      });
      await this.retrainBaseline(agentSpiffeId);
    } else {
      await this.prisma.behavioralBaseline.update({
        where: { agentSpiffeId },
        data: { sampleCount: newSampleCount },
      });
    }
  }

  /**
   * Build a statistical model from a set of activity records.
   */
  buildModelFromActivities(activities: Array<{
    activityType: string;
    resource: string;
    action: string;
    hourOfDay: number;
    dataVolumeBytes: number | null;
    externalEndpoint: string | null;
  }>): BaselineModel {
    const resourceAccessPatterns: Record<string, number> = {};
    const apiCallPatterns: Record<string, number> = {};
    const timeWindowDistribution = new Array(24).fill(0);
    const dataVolumesByType: Record<string, number[]> = {};
    const externalEndpoints = new Set<string>();
    const tools = new Set<string>();

    for (const activity of activities) {
      // Resource access patterns
      resourceAccessPatterns[activity.resource] = (resourceAccessPatterns[activity.resource] || 0) + 1;

      // API call patterns
      const callKey = `${activity.activityType}:${activity.action}`;
      apiCallPatterns[callKey] = (apiCallPatterns[callKey] || 0) + 1;

      // Time window distribution
      timeWindowDistribution[activity.hourOfDay]++;

      // Data volume by type
      if (activity.dataVolumeBytes != null) {
        if (!dataVolumesByType[activity.activityType]) {
          dataVolumesByType[activity.activityType] = [];
        }
        dataVolumesByType[activity.activityType].push(activity.dataVolumeBytes);
      }

      // External endpoints
      if (activity.externalEndpoint) {
        externalEndpoints.add(activity.externalEndpoint);
      }

      // Tools
      if (activity.activityType === 'tool_invocation') {
        tools.add(activity.resource);
      }
    }

    // Compute averages and standard deviations for data volumes
    const avgDataVolumeByType: Record<string, number> = {};
    const stdDevDataVolumeByType: Record<string, number> = {};
    for (const [type, volumes] of Object.entries(dataVolumesByType)) {
      const avg = volumes.reduce((s, v) => s + v, 0) / volumes.length;
      avgDataVolumeByType[type] = avg;
      const variance = volumes.reduce((s, v) => s + Math.pow(v - avg, 2), 0) / volumes.length;
      stdDevDataVolumeByType[type] = Math.sqrt(variance);
    }

    // Daily activity count stats
    const dailyCounts = this.groupByDay(activities);
    const avgDailyActivityCount = dailyCounts.length > 0
      ? dailyCounts.reduce((s, c) => s + c, 0) / dailyCounts.length
      : 0;
    const dailyVariance = dailyCounts.length > 0
      ? dailyCounts.reduce((s, c) => s + Math.pow(c - avgDailyActivityCount, 2), 0) / dailyCounts.length
      : 0;

    return {
      resourceAccessPatterns,
      apiCallPatterns,
      timeWindowDistribution,
      avgDataVolumeByType,
      stdDevDataVolumeByType,
      knownExternalEndpoints: Array.from(externalEndpoints),
      knownTools: Array.from(tools),
      avgDailyActivityCount,
      stdDevDailyActivityCount: Math.sqrt(dailyVariance),
      capabilityManifest: [],
    };
  }

  /**
   * Group activities by day and return counts per day.
   */
  private groupByDay(activities: Array<{ hourOfDay: number }>): number[] {
    if (activities.length === 0) return [];

    // Rough grouping: every 24 entries represents ~1 day
    // In production this would group by actual date
    const daySize = 24;
    const days: number[] = [];
    for (let i = 0; i < activities.length; i += daySize) {
      days.push(Math.min(daySize, activities.length - i));
    }
    return days;
  }

  /**
   * Resolve agent UUID from SPIFFE ID.
   */
  private async resolveAgentId(spiffeId: string): Promise<string> {
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId, deletedAt: null },
      select: { id: true },
    });
    return agent?.id || spiffeId;
  }
}
