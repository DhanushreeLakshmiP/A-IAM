/**
 * Behavioral Anomaly Detection Types — Sprint 14
 *
 * Per FR-13 (AIMS Layer 7: Observability):
 * "The platform SHALL apply ML-based behavioral analytics to detect agents
 * deviating from established patterns."
 *
 * Implements:
 * - Task 14.1: Behavioral baseline engine (normal pattern learning)
 * - Task 14.2: Drift detection (real-time anomaly scoring)
 * - Task 14.3: Threat pattern detection (specific threat signatures)
 * - Task 14.4: Anomaly dashboard (admin console data)
 * - Task 14.5: Anomaly-triggered CIBA escalation
 */

// ─── Activity Log Types ─────────────────────────────────────────────────────

/** Types of agent activity events ingested by the baseline engine */
export type AgentActivityType =
  | 'resource_access'
  | 'api_call'
  | 'tool_invocation'
  | 'data_read'
  | 'data_write'
  | 'delegation_request'
  | 'external_communication'
  | 'credential_usage';

/** A single agent activity log entry */
export interface AgentActivityLog {
  /** Unique activity ID */
  id: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Activity type */
  activityType: AgentActivityType;
  /** Resource accessed */
  resource: string;
  /** Action performed */
  action: string;
  /** Timestamp of the activity */
  timestamp: Date;
  /** Hour of day (0-23) for time window analysis */
  hourOfDay: number;
  /** Day of week (0-6, 0=Sunday) */
  dayOfWeek: number;
  /** Data volume in bytes (if applicable) */
  dataVolumeBytes?: number;
  /** External endpoint (if applicable) */
  externalEndpoint?: string;
  /** Correlation ID for audit linkage */
  correlationId: string;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
}

// ─── Baseline Types ─────────────────────────────────────────────────────────

/** Status of a behavioral baseline model */
export type BaselineStatus = 'LEARNING' | 'ACTIVE' | 'STALE' | 'DISABLED';

/** A behavioral baseline model for a single agent */
export interface BehavioralBaseline {
  /** Unique baseline ID */
  id: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Baseline model version (incremented on each retraining) */
  version: number;
  /** Current baseline status */
  status: BaselineStatus;
  /** Number of activity samples used to build the baseline */
  sampleCount: number;
  /** Learning period start */
  learningStartedAt: Date;
  /** Learning period end (null if still learning) */
  learningCompletedAt: Date | null;
  /** Baseline model data (statistical profiles) */
  model: BaselineModel;
  /** Created timestamp */
  createdAt: Date;
  /** Updated timestamp */
  updatedAt: Date;
}

/** Statistical model of normal agent behavior */
export interface BaselineModel {
  /** Typical resources accessed (resource -> access count) */
  resourceAccessPatterns: Record<string, number>;
  /** Typical API call patterns (endpoint -> call count) */
  apiCallPatterns: Record<string, number>;
  /** Hourly activity distribution (hour 0-23 -> activity count) */
  timeWindowDistribution: number[];
  /** Average data volume per access type */
  avgDataVolumeByType: Record<string, number>;
  /** Standard deviation of data volume */
  stdDevDataVolumeByType: Record<string, number>;
  /** Known external endpoints */
  knownExternalEndpoints: string[];
  /** Typical tools invoked */
  knownTools: string[];
  /** Average daily activity count */
  avgDailyActivityCount: number;
  /** Standard deviation of daily activity count */
  stdDevDailyActivityCount: number;
  /** Capabilities from the agent's manifest */
  capabilityManifest: string[];
}

/** Minimum samples required before baseline is considered ACTIVE */
export const BASELINE_MIN_SAMPLES = 100;

/** Learning period in days */
export const BASELINE_LEARNING_PERIOD_DAYS = 7;

// ─── Anomaly Detection Types ────────────────────────────────────────────────

/** Anomaly severity / response level */
export type AnomalyResponseLevel = 'ALERT' | 'SUSPEND' | 'BLOCK';

/** Types of anomaly threats detected (Task 14.3) */
export type ThreatPatternType =
  | 'access_outside_capability'
  | 'operation_outside_time_window'
  | 'unusual_data_volume'
  | 'privilege_escalation_attempt'
  | 'unexpected_external_communication';

/** A single anomaly score result from drift detection */
export interface AnomalyScore {
  /** Unique anomaly score ID */
  id: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Overall anomaly score (0.0 = normal, 1.0 = highly anomalous) */
  overallScore: number;
  /** Individual dimension scores */
  dimensionScores: AnomalyDimensionScores;
  /** Triggered response level based on configured thresholds */
  responseLevel: AnomalyResponseLevel | null;
  /** Specific threat patterns detected (empty if none) */
  threatPatterns: DetectedThreatPattern[];
  /** Activity that triggered this score */
  triggeringActivityId: string;
  /** Whether CIBA escalation was triggered */
  cibaEscalationTriggered: boolean;
  /** Correlation ID */
  correlationId: string;
  /** Scored at timestamp */
  scoredAt: Date;
}

/** Scores for individual anomaly dimensions */
export interface AnomalyDimensionScores {
  /** Resource access anomaly (0.0 - 1.0) */
  resourceAccess: number;
  /** Time window anomaly (0.0 - 1.0) */
  timeWindow: number;
  /** Data volume anomaly (0.0 - 1.0) */
  dataVolume: number;
  /** API call pattern anomaly (0.0 - 1.0) */
  apiPattern: number;
  /** External communication anomaly (0.0 - 1.0) */
  externalCommunication: number;
}

/** A detected threat pattern (Task 14.3) */
export interface DetectedThreatPattern {
  /** Threat pattern type */
  patternType: ThreatPatternType;
  /** Confidence score (0.0 - 1.0) */
  confidence: number;
  /** Human-readable description */
  description: string;
  /** Evidence supporting the detection */
  evidence: Record<string, unknown>;
}

// ─── Configuration Types ────────────────────────────────────────────────────

/** Anomaly detection threshold configuration */
export interface AnomalyThresholdConfig {
  /** Score threshold to trigger ALERT (default: 0.6) */
  alertThreshold: number;
  /** Score threshold to trigger SUSPEND (default: 0.8) */
  suspendThreshold: number;
  /** Score threshold to trigger BLOCK (default: 0.95) */
  blockThreshold: number;
  /** Score threshold to trigger CIBA escalation (Task 14.5, default: 0.75) */
  cibaEscalationThreshold: number;
  /** Maximum acceptable false positive rate (default: 0.05 = 5%) */
  maxFalsePositiveRate: number;
}

/** Default threshold configuration */
export const DEFAULT_ANOMALY_THRESHOLDS: AnomalyThresholdConfig = {
  alertThreshold: 0.6,
  suspendThreshold: 0.8,
  blockThreshold: 0.95,
  cibaEscalationThreshold: 0.75,
  maxFalsePositiveRate: 0.05,
};

// ─── Dashboard Types (Task 14.4) ────────────────────────────────────────────

/** Anomaly dashboard summary for a single agent */
export interface AgentAnomalySummary {
  agentId: string;
  agentSpiffeId: string;
  agentName: string;
  /** Current real-time anomaly score */
  currentScore: number;
  /** Trend direction */
  trend: 'increasing' | 'decreasing' | 'stable';
  /** Number of alerts in the last 24h */
  alertCount24h: number;
  /** Number of threat patterns detected in the last 24h */
  threatPatternCount24h: number;
  /** Current response level (null if normal) */
  currentResponseLevel: AnomalyResponseLevel | null;
  /** Baseline status */
  baselineStatus: BaselineStatus;
  /** Last scored timestamp */
  lastScoredAt: Date | null;
}

/** Anomaly dashboard overview */
export interface AnomalyDashboardOverview {
  /** Total agents with active baselines */
  totalMonitoredAgents: number;
  /** Agents currently in ALERT state */
  agentsInAlert: number;
  /** Agents currently SUSPENDED due to anomaly */
  agentsSuspended: number;
  /** Agents currently BLOCKED due to anomaly */
  agentsBlocked: number;
  /** Total anomaly alerts in last 24h */
  totalAlerts24h: number;
  /** Total threat patterns detected in last 24h */
  totalThreatPatterns24h: number;
  /** CIBA escalations triggered by anomaly in last 24h */
  cibaEscalations24h: number;
  /** Average anomaly score across all agents */
  avgAnomalyScore: number;
}

/** Query parameters for anomaly events */
export interface AnomalyEventQuery {
  agentId?: string;
  agentSpiffeId?: string;
  minScore?: number;
  maxScore?: number;
  responseLevel?: AnomalyResponseLevel;
  threatPatternType?: ThreatPatternType;
  startDate?: Date;
  endDate?: Date;
  page?: number;
  limit?: number;
}

/** Anomaly timeline entry for trend charts */
export interface AnomalyTimelineEntry {
  timestamp: Date;
  score: number;
  responseLevel: AnomalyResponseLevel | null;
  threatPatternCount: number;
}

// ─── CIBA Escalation Types (Task 14.5) ──────────────────────────────────────

/** Anomaly-triggered CIBA escalation request */
export interface AnomalyCibaEscalation {
  /** Anomaly score that triggered the escalation */
  anomalyScoreId: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Agent database UUID */
  agentId: string;
  /** Anomaly score value */
  anomalyScore: number;
  /** Detected threat patterns */
  threatPatterns: DetectedThreatPattern[];
  /** CIBA auth request ID (from CIBA service) */
  cibaAuthReqId?: string;
  /** Sponsor action: approved, denied, or pending */
  sponsorDecision: 'PENDING' | 'APPROVED' | 'DENIED' | 'TIMEOUT';
  /** Correlation ID */
  correlationId: string;
  /** Created timestamp */
  createdAt: Date;
  /** Resolved timestamp */
  resolvedAt?: Date;
}
