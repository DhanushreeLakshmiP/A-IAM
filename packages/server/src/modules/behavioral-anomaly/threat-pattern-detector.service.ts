import { Injectable, Logger } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  BaselineModel,
  AgentActivityLog,
  DetectedThreatPattern,
  ThreatPatternType,
} from '@agentiam/shared';

/**
 * Threat Pattern Detector — Sprint 14, Task 14.3
 *
 * Detects specific threat patterns in agent activity:
 * 1. Access outside capability manifest
 * 2. Operation outside normal time windows
 * 3. Unusual data access volumes
 * 4. Privilege escalation attempts
 * 5. Unexpected external endpoint communication
 *
 * Acceptance criteria:
 * - Each pattern type detected; specific alert type generated
 * - False positive rate < 5% after tuning
 */
@Injectable()
export class ThreatPatternDetectorService {
  private readonly logger = new Logger(ThreatPatternDetectorService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('Threat pattern detector initialized');
  }

  /**
   * Analyze an activity for all known threat patterns.
   *
   * Returns detected patterns with confidence scores and evidence.
   * Only patterns with confidence > 0.5 are returned.
   */
  async detectThreats(
    activity: AgentActivityLog,
    model: BaselineModel,
    agentId: string,
  ): Promise<DetectedThreatPattern[]> {
    const patterns: DetectedThreatPattern[] = [];

    // 1. Access outside capability manifest
    const capabilityThreat = this.detectAccessOutsideCapability(activity, model);
    if (capabilityThreat) patterns.push(capabilityThreat);

    // 2. Operation outside normal time windows
    const timeThreat = this.detectOperationOutsideTimeWindow(activity, model);
    if (timeThreat) patterns.push(timeThreat);

    // 3. Unusual data access volumes
    const volumeThreat = this.detectUnusualDataVolume(activity, model);
    if (volumeThreat) patterns.push(volumeThreat);

    // 4. Privilege escalation attempts
    const escalationThreat = this.detectPrivilegeEscalation(activity, model);
    if (escalationThreat) patterns.push(escalationThreat);

    // 5. Unexpected external endpoint communication
    const externalThreat = this.detectUnexpectedExternalCommunication(activity, model);
    if (externalThreat) patterns.push(externalThreat);

    // Emit audit events for each detected threat
    for (const pattern of patterns) {
      await this.auditService.emit({
        agentId,
        resource: `anomaly:threat:${activity.agentSpiffeId}`,
        action: 'ANOMALY_THREAT_DETECTED',
        riskState: pattern.confidence >= 0.9 ? 'CRITICAL' : 'HIGH',
        correlationId: activity.correlationId,
        metadata: {
          patternType: pattern.patternType,
          confidence: pattern.confidence,
          description: pattern.description,
          evidence: pattern.evidence,
          activityId: activity.id,
        },
      });
    }

    if (patterns.length > 0) {
      this.logger.warn(
        `Threat patterns detected for ${activity.agentSpiffeId}: ` +
        `${patterns.map((p) => `${p.patternType}(${p.confidence.toFixed(2)})`).join(', ')}`,
      );
    }

    return patterns;
  }

  /**
   * Update anomaly score record with detected threat patterns.
   */
  async attachThreatsToScore(scoreId: string, threats: DetectedThreatPattern[]): Promise<void> {
    if (threats.length === 0) return;

    await this.prisma.anomalyScoreRecord.update({
      where: { id: scoreId },
      data: {
        threatPatterns: threats as any,
      },
    });
  }

  // ─── Individual Pattern Detectors ────────────────────────────────────────

  /**
   * Detect access outside the agent's capability manifest.
   *
   * If the agent accesses a resource or uses a capability not in its manifest,
   * this is a strong indicator of compromise or misconfiguration.
   */
  private detectAccessOutsideCapability(
    activity: AgentActivityLog,
    model: BaselineModel,
  ): DetectedThreatPattern | null {
    if (model.capabilityManifest.length === 0) return null;

    // Check if the resource or action is outside the manifest
    const isResourceAllowed = model.capabilityManifest.some((cap) =>
      activity.resource.includes(cap) || cap.includes(activity.resource),
    );

    if (!isResourceAllowed) {
      return {
        patternType: 'access_outside_capability',
        confidence: 0.85,
        description: `Agent accessed resource "${activity.resource}" which is not in its capability manifest`,
        evidence: {
          resource: activity.resource,
          action: activity.action,
          capabilityManifest: model.capabilityManifest,
        },
      };
    }

    return null;
  }

  /**
   * Detect operations outside normal time windows.
   *
   * If the agent operates during hours when it has zero or very low
   * historical activity, this may indicate compromise.
   */
  private detectOperationOutsideTimeWindow(
    activity: AgentActivityLog,
    model: BaselineModel,
  ): DetectedThreatPattern | null {
    const totalActivity = model.timeWindowDistribution.reduce((s, v) => s + v, 0);
    if (totalActivity === 0) return null;

    const hourActivity = model.timeWindowDistribution[activity.hourOfDay];
    const hourFrequency = hourActivity / totalActivity;

    if (hourActivity === 0) {
      return {
        patternType: 'operation_outside_time_window',
        confidence: 0.80,
        description: `Agent operated at hour ${activity.hourOfDay}:00 which has zero historical activity`,
        evidence: {
          hourOfDay: activity.hourOfDay,
          dayOfWeek: activity.dayOfWeek,
          hourActivity: 0,
          totalActivity,
          timeWindowDistribution: model.timeWindowDistribution,
        },
      };
    }

    if (hourFrequency < 0.01) {
      return {
        patternType: 'operation_outside_time_window',
        confidence: 0.60,
        description: `Agent operated at hour ${activity.hourOfDay}:00 which has very low historical activity (${(hourFrequency * 100).toFixed(1)}%)`,
        evidence: {
          hourOfDay: activity.hourOfDay,
          hourFrequency,
          hourActivity,
          totalActivity,
        },
      };
    }

    return null;
  }

  /**
   * Detect unusual data access volumes.
   *
   * If the data volume is more than 3 standard deviations above the mean,
   * this indicates potential data exfiltration.
   */
  private detectUnusualDataVolume(
    activity: AgentActivityLog,
    model: BaselineModel,
  ): DetectedThreatPattern | null {
    if (activity.dataVolumeBytes == null) return null;

    const avg = model.avgDataVolumeByType[activity.activityType];
    const stdDev = model.stdDevDataVolumeByType[activity.activityType];

    if (avg == null || stdDev == null || stdDev === 0) return null;

    const zScore = (activity.dataVolumeBytes - avg) / stdDev;

    if (zScore > 5) {
      return {
        patternType: 'unusual_data_volume',
        confidence: 0.90,
        description: `Data volume ${activity.dataVolumeBytes} bytes is ${zScore.toFixed(1)} standard deviations above mean (${avg.toFixed(0)} bytes)`,
        evidence: {
          dataVolumeBytes: activity.dataVolumeBytes,
          mean: avg,
          stdDev,
          zScore,
          activityType: activity.activityType,
        },
      };
    }

    if (zScore > 3) {
      return {
        patternType: 'unusual_data_volume',
        confidence: 0.70,
        description: `Data volume ${activity.dataVolumeBytes} bytes is ${zScore.toFixed(1)} standard deviations above mean (${avg.toFixed(0)} bytes)`,
        evidence: {
          dataVolumeBytes: activity.dataVolumeBytes,
          mean: avg,
          stdDev,
          zScore,
          activityType: activity.activityType,
        },
      };
    }

    return null;
  }

  /**
   * Detect privilege escalation attempts.
   *
   * Detects delegation requests, credential escalation, or accessing
   * admin-level resources from non-admin agents.
   */
  private detectPrivilegeEscalation(
    activity: AgentActivityLog,
    model: BaselineModel,
  ): DetectedThreatPattern | null {
    // Check for delegation requests that have never been seen in the baseline
    if (activity.activityType === 'delegation_request') {
      const delegationPattern = `delegation_request:${activity.action}`;
      const seen = model.apiCallPatterns[delegationPattern] || 0;

      if (seen === 0) {
        return {
          patternType: 'privilege_escalation_attempt',
          confidence: 0.75,
          description: `Agent made a delegation request "${activity.action}" which has never been observed in baseline`,
          evidence: {
            activityType: activity.activityType,
            action: activity.action,
            resource: activity.resource,
            historicalCount: 0,
          },
        };
      }
    }

    // Check for credential usage patterns not in baseline
    if (activity.activityType === 'credential_usage') {
      const credPattern = `credential_usage:${activity.action}`;
      const seen = model.apiCallPatterns[credPattern] || 0;

      if (seen === 0) {
        return {
          patternType: 'privilege_escalation_attempt',
          confidence: 0.70,
          description: `Agent performed credential operation "${activity.action}" not seen in baseline`,
          evidence: {
            activityType: activity.activityType,
            action: activity.action,
            resource: activity.resource,
          },
        };
      }
    }

    return null;
  }

  /**
   * Detect unexpected external endpoint communication.
   *
   * Agents communicating with endpoints never seen in the baseline
   * may indicate command-and-control communication.
   */
  private detectUnexpectedExternalCommunication(
    activity: AgentActivityLog,
    model: BaselineModel,
  ): DetectedThreatPattern | null {
    if (!activity.externalEndpoint) return null;
    if (model.knownExternalEndpoints.length === 0) return null;

    if (!model.knownExternalEndpoints.includes(activity.externalEndpoint)) {
      return {
        patternType: 'unexpected_external_communication',
        confidence: 0.90,
        description: `Agent communicated with unknown external endpoint "${activity.externalEndpoint}"`,
        evidence: {
          externalEndpoint: activity.externalEndpoint,
          knownEndpoints: model.knownExternalEndpoints,
          activityType: activity.activityType,
          resource: activity.resource,
        },
      };
    }

    return null;
  }
}
