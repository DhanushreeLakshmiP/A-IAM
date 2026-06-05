import { Injectable, Logger, Inject } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  ANOMALY_SCORE_PREFIX,
  ANOMALY_SCORE_TTL_SECONDS,
  ANOMALY_PUBSUB_CHANNEL,
  ANOMALY_ALERT_THRESHOLD,
  ANOMALY_SUSPEND_THRESHOLD,
  ANOMALY_BLOCK_THRESHOLD,
} from '@agentiam/shared';
import type {
  BaselineModel,
  AnomalyDimensionScores,
  AnomalyResponseLevel,
  AnomalyThresholdConfig,
  AgentActivityLog,
} from '@agentiam/shared';
import { DEFAULT_ANOMALY_THRESHOLDS } from '@agentiam/shared';

/**
 * Drift Detector Service — Sprint 14, Task 14.2
 *
 * Compares real-time agent activity against the learned behavioral baseline
 * and computes anomaly scores. Scores trigger configurable responses
 * (alert → suspend → block).
 *
 * Acceptance criteria:
 * - Anomaly scores computed in real-time
 * - Threshold breaches trigger configured response (alert → suspend → block)
 */
@Injectable()
export class DriftDetectorService {
  private readonly logger = new Logger(DriftDetectorService.name);
  private thresholds: AnomalyThresholdConfig = { ...DEFAULT_ANOMALY_THRESHOLDS };

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('Drift detector initialized');
  }

  // ─── Anomaly Scoring ─────────────────────────────────────────────────────

  /**
   * Score an activity against the agent's behavioral baseline.
   *
   * Returns an anomaly score (0.0 = normal, 1.0 = highly anomalous)
   * with per-dimension breakdowns and triggered response level.
   */
  async scoreActivity(
    activity: AgentActivityLog,
    baseline: { id: string; model: BaselineModel; agentId: string },
  ): Promise<{
    id: string;
    overallScore: number;
    dimensionScores: AnomalyDimensionScores;
    responseLevel: AnomalyResponseLevel | null;
  }> {
    const model = baseline.model;

    // Compute per-dimension anomaly scores
    const dimensionScores = this.computeDimensionScores(activity, model);

    // Compute weighted overall score
    const overallScore = this.computeOverallScore(dimensionScores);

    // Determine response level
    const responseLevel = this.determineResponseLevel(overallScore);

    // Persist score record
    const scoreRecord = await this.prisma.anomalyScoreRecord.create({
      data: {
        agentSpiffeId: activity.agentSpiffeId,
        agentId: baseline.agentId,
        overallScore,
        dimensionScores: dimensionScores as any,
        responseLevel,
        threatPatterns: [],
        triggeringActivityId: activity.id,
        cibaEscalationTriggered: false,
        correlationId: activity.correlationId,
        baselineId: baseline.id,
      },
    });

    // Cache latest score in Redis
    await this.redis.setex(
      `${ANOMALY_SCORE_PREFIX}${activity.agentSpiffeId}`,
      ANOMALY_SCORE_TTL_SECONDS,
      JSON.stringify({
        id: scoreRecord.id,
        overallScore,
        dimensionScores,
        responseLevel,
        scoredAt: scoreRecord.scoredAt.toISOString(),
      }),
    );

    // Publish to Redis pub/sub for real-time consumers
    await this.redis.publish(
      ANOMALY_PUBSUB_CHANNEL,
      JSON.stringify({
        id: scoreRecord.id,
        agentSpiffeId: activity.agentSpiffeId,
        agentId: baseline.agentId,
        overallScore,
        responseLevel,
        correlationId: activity.correlationId,
      }),
    );

    // Execute response based on threshold breach
    if (responseLevel) {
      await this.executeResponse(
        responseLevel,
        activity.agentSpiffeId,
        baseline.agentId,
        overallScore,
        activity.correlationId,
      );
    }

    // Emit audit event for significant scores
    if (overallScore >= this.thresholds.alertThreshold) {
      await this.auditService.emit({
        agentId: baseline.agentId,
        resource: `anomaly:score:${activity.agentSpiffeId}`,
        action: 'ANOMALY_SCORE_COMPUTED',
        riskState: responseLevel || 'NORMAL',
        correlationId: activity.correlationId,
        metadata: {
          overallScore,
          dimensionScores,
          responseLevel,
          activityId: activity.id,
          activityType: activity.activityType,
          resource: activity.resource,
        },
      });
    }

    return {
      id: scoreRecord.id,
      overallScore,
      dimensionScores,
      responseLevel,
    };
  }

  /**
   * Get the current anomaly score for an agent from Redis cache.
   */
  async getCurrentScore(agentSpiffeId: string): Promise<{
    overallScore: number;
    dimensionScores: AnomalyDimensionScores;
    responseLevel: AnomalyResponseLevel | null;
  } | null> {
    const cached = await this.redis.get(`${ANOMALY_SCORE_PREFIX}${agentSpiffeId}`);
    return cached ? JSON.parse(cached) : null;
  }

  /**
   * Query historical anomaly scores with filters.
   */
  async queryScores(params: {
    agentId?: string;
    agentSpiffeId?: string;
    minScore?: number;
    maxScore?: number;
    responseLevel?: string;
    startDate?: Date;
    endDate?: Date;
    page?: number;
    limit?: number;
  }) {
    const { page = 1, limit = 20 } = params;

    const where: any = {
      ...(params.agentId && { agentId: params.agentId }),
      ...(params.agentSpiffeId && { agentSpiffeId: params.agentSpiffeId }),
      ...(params.responseLevel && { responseLevel: params.responseLevel }),
      ...((params.minScore != null || params.maxScore != null) && {
        overallScore: {
          ...(params.minScore != null && { gte: params.minScore }),
          ...(params.maxScore != null && { lte: params.maxScore }),
        },
      }),
      ...((params.startDate || params.endDate) && {
        scoredAt: {
          ...(params.startDate && { gte: params.startDate }),
          ...(params.endDate && { lte: params.endDate }),
        },
      }),
    };

    const [scores, total] = await Promise.all([
      this.prisma.anomalyScoreRecord.findMany({
        where,
        orderBy: { scoredAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.anomalyScoreRecord.count({ where }),
    ]);

    return {
      data: scores,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Get anomaly timeline for trend charts (Task 14.4).
   */
  async getTimeline(agentSpiffeId: string, hours = 24): Promise<Array<{
    timestamp: Date;
    score: number;
    responseLevel: string | null;
  }>> {
    const since = new Date(Date.now() - hours * 60 * 60 * 1000);

    return this.prisma.anomalyScoreRecord.findMany({
      where: {
        agentSpiffeId,
        scoredAt: { gte: since },
      },
      select: {
        scoredAt: true,
        overallScore: true,
        responseLevel: true,
      },
      orderBy: { scoredAt: 'asc' },
    }).then((records: Array<{ scoredAt: Date; overallScore: number; responseLevel: string | null }>) => records.map((r) => ({
      timestamp: r.scoredAt,
      score: r.overallScore,
      responseLevel: r.responseLevel,
    })));
  }

  /**
   * Update anomaly detection thresholds.
   */
  updateThresholds(config: Partial<AnomalyThresholdConfig>): AnomalyThresholdConfig {
    this.thresholds = { ...this.thresholds, ...config };
    this.logger.log(`Thresholds updated: ${JSON.stringify(this.thresholds)}`);
    return this.thresholds;
  }

  /**
   * Get current thresholds.
   */
  getThresholds(): AnomalyThresholdConfig {
    return { ...this.thresholds };
  }

  // ─── Dimension Scoring ───────────────────────────────────────────────────

  /**
   * Compute anomaly scores for each dimension.
   */
  computeDimensionScores(
    activity: AgentActivityLog,
    model: BaselineModel,
  ): AnomalyDimensionScores {
    return {
      resourceAccess: this.scoreResourceAccess(activity.resource, model),
      timeWindow: this.scoreTimeWindow(activity.hourOfDay, model),
      dataVolume: this.scoreDataVolume(activity.activityType, activity.dataVolumeBytes, model),
      apiPattern: this.scoreApiPattern(activity.activityType, activity.action, model),
      externalCommunication: this.scoreExternalCommunication(activity.externalEndpoint, model),
    };
  }

  /**
   * Compute weighted overall anomaly score from dimension scores.
   */
  computeOverallScore(dimensions: AnomalyDimensionScores): number {
    const weights = {
      resourceAccess: 0.25,
      timeWindow: 0.15,
      dataVolume: 0.20,
      apiPattern: 0.20,
      externalCommunication: 0.20,
    };

    const weighted =
      dimensions.resourceAccess * weights.resourceAccess +
      dimensions.timeWindow * weights.timeWindow +
      dimensions.dataVolume * weights.dataVolume +
      dimensions.apiPattern * weights.apiPattern +
      dimensions.externalCommunication * weights.externalCommunication;

    return Math.min(1.0, Math.max(0.0, weighted));
  }

  /**
   * Score resource access anomaly.
   * Resources never seen in baseline get a high score.
   */
  private scoreResourceAccess(resource: string, model: BaselineModel): number {
    const totalAccesses = Object.values(model.resourceAccessPatterns).reduce((s, v) => s + v, 0);
    if (totalAccesses === 0) return 0; // No baseline data yet

    const resourceCount = model.resourceAccessPatterns[resource] || 0;
    if (resourceCount === 0) return 0.9; // Never seen this resource

    // Low frequency resources get higher anomaly scores
    const frequency = resourceCount / totalAccesses;
    if (frequency < 0.01) return 0.7; // Very rare resource
    if (frequency < 0.05) return 0.3; // Uncommon resource
    return 0.0; // Common resource
  }

  /**
   * Score time window anomaly.
   * Activity during hours with no historical activity is anomalous.
   */
  private scoreTimeWindow(hourOfDay: number, model: BaselineModel): number {
    const totalActivity = model.timeWindowDistribution.reduce((s, v) => s + v, 0);
    if (totalActivity === 0) return 0;

    const hourActivity = model.timeWindowDistribution[hourOfDay];
    if (hourActivity === 0) return 0.9; // No historical activity at this hour

    const hourFrequency = hourActivity / totalActivity;
    if (hourFrequency < 0.01) return 0.7; // Very rare hour
    if (hourFrequency < 0.05) return 0.3; // Uncommon hour
    return 0.0;
  }

  /**
   * Score data volume anomaly using z-score against baseline.
   */
  private scoreDataVolume(
    activityType: string,
    dataVolumeBytes: number | undefined,
    model: BaselineModel,
  ): number {
    if (dataVolumeBytes == null) return 0;

    const avg = model.avgDataVolumeByType[activityType];
    const stdDev = model.stdDevDataVolumeByType[activityType];

    if (avg == null || stdDev == null || stdDev === 0) return 0;

    const zScore = Math.abs(dataVolumeBytes - avg) / stdDev;

    // Map z-score to 0-1 anomaly score
    if (zScore <= 1) return 0.0;
    if (zScore <= 2) return 0.3;
    if (zScore <= 3) return 0.6;
    return Math.min(1.0, 0.6 + (zScore - 3) * 0.1);
  }

  /**
   * Score API call pattern anomaly.
   */
  private scoreApiPattern(activityType: string, action: string, model: BaselineModel): number {
    const callKey = `${activityType}:${action}`;
    const totalCalls = Object.values(model.apiCallPatterns).reduce((s, v) => s + v, 0);
    if (totalCalls === 0) return 0;

    const callCount = model.apiCallPatterns[callKey] || 0;
    if (callCount === 0) return 0.85; // Never seen this API pattern
    const frequency = callCount / totalCalls;
    if (frequency < 0.01) return 0.6;
    if (frequency < 0.05) return 0.2;
    return 0.0;
  }

  /**
   * Score external communication anomaly.
   * Unknown external endpoints are highly anomalous.
   */
  private scoreExternalCommunication(
    endpoint: string | undefined,
    model: BaselineModel,
  ): number {
    if (!endpoint) return 0;

    if (model.knownExternalEndpoints.length === 0) return 0.5; // No baseline for endpoints
    if (model.knownExternalEndpoints.includes(endpoint)) return 0.0;

    return 0.95; // Unknown external endpoint
  }

  // ─── Response Execution ──────────────────────────────────────────────────

  /**
   * Determine response level based on anomaly score.
   */
  determineResponseLevel(score: number): AnomalyResponseLevel | null {
    if (score >= this.thresholds.blockThreshold) return 'BLOCK';
    if (score >= this.thresholds.suspendThreshold) return 'SUSPEND';
    if (score >= this.thresholds.alertThreshold) return 'ALERT';
    return null;
  }

  /**
   * Execute the appropriate response for a threshold breach.
   */
  private async executeResponse(
    level: AnomalyResponseLevel,
    agentSpiffeId: string,
    agentId: string,
    score: number,
    correlationId: string,
  ): Promise<void> {
    switch (level) {
      case 'ALERT':
        await this.auditService.emit({
          agentId,
          resource: `anomaly:alert:${agentSpiffeId}`,
          action: 'ANOMALY_ALERT_TRIGGERED',
          riskState: 'ALERT',
          correlationId,
          metadata: { anomalyScore: score, agentSpiffeId },
        });
        this.logger.warn(`ANOMALY ALERT: agent=${agentSpiffeId}, score=${score.toFixed(3)}`);
        break;

      case 'SUSPEND':
        await this.prisma.agent.updateMany({
          where: { spiffeId: agentSpiffeId, deletedAt: null, status: 'ACTIVE' },
          data: { status: 'SUSPENDED' },
        });
        await this.auditService.emit({
          agentId,
          resource: `anomaly:suspend:${agentSpiffeId}`,
          action: 'ANOMALY_SUSPEND_TRIGGERED',
          riskState: 'SUSPEND',
          correlationId,
          metadata: { anomalyScore: score, agentSpiffeId },
        });
        this.logger.warn(`ANOMALY SUSPEND: agent=${agentSpiffeId}, score=${score.toFixed(3)}`);
        break;

      case 'BLOCK':
        await this.prisma.agent.updateMany({
          where: { spiffeId: agentSpiffeId, deletedAt: null },
          data: { status: 'QUARANTINED' },
        });
        await this.auditService.emit({
          agentId,
          resource: `anomaly:block:${agentSpiffeId}`,
          action: 'ANOMALY_BLOCK_TRIGGERED',
          riskState: 'BLOCK',
          correlationId,
          metadata: { anomalyScore: score, agentSpiffeId },
        });
        this.logger.error(`ANOMALY BLOCK: agent=${agentSpiffeId}, score=${score.toFixed(3)}`);
        break;
    }
  }
}
