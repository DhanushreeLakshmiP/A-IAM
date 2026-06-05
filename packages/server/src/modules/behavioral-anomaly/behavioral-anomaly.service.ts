import { Injectable, Logger, Inject, Optional } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import { ANOMALY_SCORE_PREFIX } from '@agentiam/shared';
import type {
  BaselineModel,
  AnomalyDashboardOverview,
  AgentAnomalySummary,
} from '@agentiam/shared';
import { BaselineEngineService } from './baseline-engine.service';
import { DriftDetectorService } from './drift-detector.service';
import { ThreatPatternDetectorService } from './threat-pattern-detector.service';
import { AnomalyCibaEscalationService } from './anomaly-ciba-escalation.service';
import { IngestActivityDto } from './dto/behavioral-anomaly.dto';
// Sprint 29: DAC signal publication
import { DacSignalAggregatorService } from '../dac/dac-signal-aggregator.service';

/**
 * Behavioral Anomaly Service — Sprint 14 Orchestrator
 *
 * Coordinates the full anomaly detection pipeline:
 * 1. Activity ingestion → baseline engine
 * 2. Drift detection → anomaly scoring
 * 3. Threat pattern detection → specific threat alerts
 * 4. CIBA escalation → human-in-the-loop for high anomaly
 * 5. Dashboard data aggregation
 *
 * Per FR-13: "The platform SHALL apply ML-based behavioral analytics to detect
 * agents deviating from established patterns. The platform SHALL provide APIs
 * for Guardian Agents to query authorization engines in real-time, receive
 * behavioral anomaly feeds, and invoke emergency revocation procedures."
 *
 * Sprint 29 (Task 29.3): After every score computation, publish the normalized
 * anomaly score to DacSignalAggregatorService. The DAC coordinator uses this
 * signal to drive ALLOW/DENY/ESCALATE decisions in place of the previous
 * direct agent-suspend calls (Task 29.7).
 */
@Injectable()
export class BehavioralAnomalyService {
  private readonly logger = new Logger(BehavioralAnomalyService.name);

  constructor(
    private readonly prisma: PrismaService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly baselineEngine: BaselineEngineService,
    private readonly driftDetector: DriftDetectorService,
    private readonly threatDetector: ThreatPatternDetectorService,
    private readonly cibaEscalation: AnomalyCibaEscalationService,
    // Sprint 29: Optional to avoid circular dependency during bootstrap; DacModule imports after BehavioralAnomalyModule
    @Optional() private readonly dacSignalAggregator?: DacSignalAggregatorService,
  ) {
    this.logger.log('Behavioral anomaly service initialized');
  }

  /**
   * Full anomaly detection pipeline: ingest activity, score, detect threats, escalate if needed.
   *
   * This is the main entry point for the behavioral anomaly detection system.
   */
  async ingestAndScore(dto: IngestActivityDto) {
    const correlationId = dto.correlationId || uuidv4();

    // 1. Ingest the activity
    const activity = await this.baselineEngine.ingestActivity({
      agentSpiffeId: dto.agentSpiffeId,
      agentId: '', // Will be resolved by baseline engine
      activityType: dto.activityType as any,
      resource: dto.resource,
      action: dto.action,
      timestamp: new Date(),
      dataVolumeBytes: dto.dataVolumeBytes,
      externalEndpoint: dto.externalEndpoint,
      correlationId,
      metadata: dto.metadata,
    });

    // 2. Get baseline for drift detection
    const baseline = await this.baselineEngine.getBaseline(dto.agentSpiffeId);

    if (!baseline || baseline.status !== 'ACTIVE') {
      // No active baseline — skip scoring, just return the activity
      return {
        activity,
        anomalyScore: null,
        message: baseline
          ? `Baseline is in ${baseline.status} state — scoring skipped`
          : 'No baseline exists — initialize one first',
      };
    }

    const model = baseline.model as unknown as BaselineModel;

    // 3. Compute anomaly score via drift detection
    const scoreResult = await this.driftDetector.scoreActivity(
      activity,
      { id: baseline.id, model, agentId: baseline.agentId },
    );

    // 4. Detect specific threat patterns
    const threats = await this.threatDetector.detectThreats(
      activity,
      model,
      baseline.agentId,
    );

    // Attach threats to the score record
    if (threats.length > 0) {
      await this.threatDetector.attachThreatsToScore(scoreResult.id, threats);
    }

    // 5. Sprint 29 (Task 29.3 & 29.7): Publish anomaly score to DAC Signal Aggregator.
    //    The DAC coordinator uses this signal to drive ALLOW/DENY/ESCALATE decisions.
    //    This replaces the previous direct agent-suspend logic (Task 29.7 consolidation).
    if (this.dacSignalAggregator) {
      try {
        await this.dacSignalAggregator.publishAnomalySignal({
          type: 'anomaly-score',
          agent_id: baseline.agentId,
          score: scoreResult.overallScore,
          response_level: scoreResult.responseLevel,
          scored_at: Date.now(),
          correlation_id: correlationId,
        });
      } catch (error) {
        // Non-fatal: DAC signal failure does not block the anomaly pipeline
        this.logger.warn(
          `DAC anomaly signal publish failed (non-fatal): ${error instanceof Error ? error.message : error}`,
        );
      }
    }

    // 6. Check if CIBA escalation is needed (Task 14.5)
    //    Note (Task 29.7): Direct agent suspension via anomaly now goes through DAC.
    //    CIBA escalation remains here as the human-notification path; the DAC ESCALATE
    //    decision (Sprint 30) will be the unified trigger in future sprints.
    const thresholds = this.driftDetector.getThresholds();
    let escalation = null;

    if (scoreResult.overallScore >= thresholds.cibaEscalationThreshold) {
      try {
        escalation = await this.cibaEscalation.triggerEscalation({
          anomalyScoreId: scoreResult.id,
          agentSpiffeId: dto.agentSpiffeId,
          agentId: baseline.agentId,
          anomalyScore: scoreResult.overallScore,
          threatPatterns: threats,
          correlationId,
        });
      } catch (error) {
        this.logger.error(
          `CIBA escalation failed: ${error instanceof Error ? error.message : error}`,
        );
      }
    }

    return {
      activity,
      anomalyScore: {
        id: scoreResult.id,
        overallScore: scoreResult.overallScore,
        dimensionScores: scoreResult.dimensionScores,
        responseLevel: scoreResult.responseLevel,
      },
      threatPatterns: threats,
      cibaEscalation: escalation,
    };
  }

  // ─── Dashboard Aggregation (Task 14.4) ───────────────────────────────────

  /**
   * Get the anomaly dashboard overview with aggregate metrics.
   *
   * Shows: total monitored agents, agents in alert/suspend/block states,
   * alert counts, threat pattern counts, CIBA escalation counts, and
   * average anomaly score.
   */
  async getDashboardOverview(): Promise<AnomalyDashboardOverview> {
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [
      totalMonitoredAgents,
      totalAlerts24h,
      suspendedScores24h,
      blockedScores24h,
      cibaEscalations24h,
      avgScoreResult,
      threatPatternScores24h,
    ] = await Promise.all([
      this.prisma.behavioralBaseline.count({ where: { status: 'ACTIVE' } }),
      this.prisma.anomalyScoreRecord.count({
        where: { responseLevel: 'ALERT', scoredAt: { gte: oneDayAgo } },
      }),
      this.prisma.anomalyScoreRecord.count({
        where: { responseLevel: 'SUSPEND', scoredAt: { gte: oneDayAgo } },
      }),
      this.prisma.anomalyScoreRecord.count({
        where: { responseLevel: 'BLOCK', scoredAt: { gte: oneDayAgo } },
      }),
      this.prisma.anomalyCibaEscalation.count({
        where: { createdAt: { gte: oneDayAgo } },
      }),
      this.prisma.anomalyScoreRecord.aggregate({
        _avg: { overallScore: true },
        where: { scoredAt: { gte: oneDayAgo } },
      }),
      // Count scores that have non-empty threat patterns
      this.prisma.anomalyScoreRecord.count({
        where: {
          scoredAt: { gte: oneDayAgo },
          NOT: { threatPatterns: { equals: [] } },
        },
      }),
    ]);

    // Count unique agents in each state from recent scores
    const agentsInAlert = await this.countDistinctAgentsInState('ALERT', oneDayAgo);
    const agentsSuspended = await this.countDistinctAgentsInState('SUSPEND', oneDayAgo);
    const agentsBlocked = await this.countDistinctAgentsInState('BLOCK', oneDayAgo);

    return {
      totalMonitoredAgents,
      agentsInAlert,
      agentsSuspended,
      agentsBlocked,
      totalAlerts24h,
      totalThreatPatterns24h: threatPatternScores24h,
      cibaEscalations24h,
      avgAnomalyScore: avgScoreResult._avg.overallScore || 0,
    };
  }

  /**
   * Get per-agent anomaly summaries for the dashboard.
   */
  async getAgentSummaries(page = 1, limit = 20): Promise<{
    data: AgentAnomalySummary[];
    meta: { total: number; page: number; limit: number; totalPages: number };
  }> {
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);

    // Get all baselines with agent info
    const [baselines, total] = await Promise.all([
      this.prisma.behavioralBaseline.findMany({
        orderBy: { updatedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.behavioralBaseline.count(),
    ]);

    const summaries: AgentAnomalySummary[] = [];

    for (const baseline of baselines) {
      // Get the latest score
      const latestScore = await this.prisma.anomalyScoreRecord.findFirst({
        where: { agentSpiffeId: baseline.agentSpiffeId },
        orderBy: { scoredAt: 'desc' },
      });

      // Get 24h alert count
      const alertCount24h = await this.prisma.anomalyScoreRecord.count({
        where: {
          agentSpiffeId: baseline.agentSpiffeId,
          responseLevel: { not: null },
          scoredAt: { gte: oneDayAgo },
        },
      });

      // Get 24h threat pattern count
      const threatPatternCount24h = await this.prisma.anomalyScoreRecord.count({
        where: {
          agentSpiffeId: baseline.agentSpiffeId,
          scoredAt: { gte: oneDayAgo },
          NOT: { threatPatterns: { equals: [] } },
        },
      });

      // Determine trend from last 2 scores
      const recentScores = await this.prisma.anomalyScoreRecord.findMany({
        where: { agentSpiffeId: baseline.agentSpiffeId },
        orderBy: { scoredAt: 'desc' },
        take: 2,
        select: { overallScore: true },
      });

      let trend: 'increasing' | 'decreasing' | 'stable' = 'stable';
      if (recentScores.length >= 2) {
        const diff = recentScores[0].overallScore - recentScores[1].overallScore;
        if (diff > 0.05) trend = 'increasing';
        else if (diff < -0.05) trend = 'decreasing';
      }

      // Get agent name
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: baseline.agentSpiffeId, deletedAt: null },
        select: { name: true },
      });

      summaries.push({
        agentId: baseline.agentId,
        agentSpiffeId: baseline.agentSpiffeId,
        agentName: agent?.name || baseline.agentSpiffeId,
        currentScore: latestScore?.overallScore || 0,
        trend,
        alertCount24h,
        threatPatternCount24h,
        currentResponseLevel: latestScore?.responseLevel as any || null,
        baselineStatus: baseline.status as any,
        lastScoredAt: latestScore?.scoredAt || null,
      });
    }

    return {
      data: summaries,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  // ─── Helpers ─────────────────────────────────────────────────────────────

  private async countDistinctAgentsInState(state: string, since: Date): Promise<number> {
    const result = await this.prisma.anomalyScoreRecord.findMany({
      where: {
        responseLevel: state,
        scoredAt: { gte: since },
      },
      select: { agentSpiffeId: true },
      distinct: ['agentSpiffeId'],
    });
    return result.length;
  }
}
