/**
 * OpenID Shared Signals Framework (SSF) Types — Sprint 13
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-11:
 * "The platform SHALL implement OpenID SSF with both CAEP and RISC profiles.
 * All system participants SHALL be able to subscribe to change notifications.
 * Upon receipt of relevant signals, recipients SHALL remediate by attenuating access."
 *
 * Implements:
 * - CAEP (Continuous Access Evaluation Profile) signals
 * - RISC (Risk Incident Sharing and Coordination) signals
 * - SSF subscriber management
 * - Remediation actions
 */

// ─── SSF Event Types ─────────────────────────────────────────────────────────

/** CAEP signal types per OpenID CAEP specification */
export type CaepSignalType =
  | 'session-revoked'
  | 'token-revoked'
  | 'credential-change'
  | 'risk-level-change';

/** RISC signal types per OpenID RISC specification */
export type RiscSignalType =
  | 'account-disabled'
  | 'credential-compromise'
  | 'suspicious-activity';

/** All SSF signal types */
export type SsfSignalType = CaepSignalType | RiscSignalType;

/** SSF event severity levels */
export type SsfSeverity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

/** SSF event status */
export type SsfEventStatus = 'PENDING' | 'PROCESSING' | 'DISTRIBUTED' | 'FAILED';

// ─── SSF Events ──────────────────────────────────────────────────────────────

/** Base SSF event structure per OpenID SSF specification */
export interface SsfEvent {
  /** Unique event identifier (jti claim) */
  id: string;
  /** Signal type (CAEP or RISC) */
  signalType: SsfSignalType;
  /** Event severity */
  severity: SsfSeverity;
  /** Subject of the event (agent SPIFFE ID) */
  subjectId: string;
  /** Subject type */
  subjectType: 'agent' | 'credential' | 'session' | 'token';
  /** Issuer of the event */
  issuer: string;
  /** Event timestamp */
  issuedAt: Date;
  /** Event-specific payload */
  payload: Record<string, unknown>;
  /** Correlation ID for audit trail linkage */
  correlationId: string;
  /** Processing status */
  status: SsfEventStatus;
  /** Trust domain where event originated */
  sourceDomain?: string;
}

/** CAEP session-revoked event */
export interface CaepSessionRevokedEvent {
  signalType: 'session-revoked';
  sessionId: string;
  reason: string;
  initiator: string;
}

/** CAEP token-revoked event */
export interface CaepTokenRevokedEvent {
  signalType: 'token-revoked';
  tokenFingerprint: string;
  tokenType: 'access_token' | 'transaction_token' | 'obo_token';
  reason: string;
}

/** CAEP credential-change event */
export interface CaepCredentialChangeEvent {
  signalType: 'credential-change';
  credentialType: string;
  changeType: 'ROTATED' | 'REVOKED' | 'EXPIRED' | 'ISSUED';
  previousFingerprint?: string;
  newFingerprint?: string;
}

/** CAEP risk-level-change event */
export interface CaepRiskLevelChangeEvent {
  signalType: 'risk-level-change';
  previousLevel: SsfSeverity;
  currentLevel: SsfSeverity;
  riskFactors: string[];
}

/** RISC account-disabled event */
export interface RiscAccountDisabledEvent {
  signalType: 'account-disabled';
  reason: string;
  disabledBy: string;
}

/** RISC credential-compromise event */
export interface RiscCredentialCompromiseEvent {
  signalType: 'credential-compromise';
  compromisedCredentialType: string;
  compromiseIndicator: string;
  detectionMethod: string;
}

/** RISC suspicious-activity event */
export interface RiscSuspiciousActivityEvent {
  signalType: 'suspicious-activity';
  activityType: string;
  details: string;
  anomalyScore?: number;
}

// ─── SSF Subscribers ─────────────────────────────────────────────────────────

/** SSF subscriber status */
export type SubscriberStatus = 'ACTIVE' | 'PAUSED' | 'ERROR' | 'DISCONNECTED';

/** SSF delivery method */
export type SsfDeliveryMethod = 'PUSH' | 'POLL';

/** SSF subscriber registration */
export interface SsfSubscriber {
  /** Unique subscriber identifier */
  id: string;
  /** Subscriber name (e.g., 'gateway', 'policy-engine', 'credential-manager') */
  name: string;
  /** Signal types the subscriber wants to receive */
  signalTypes: SsfSignalType[];
  /** Webhook URL for push delivery */
  callbackUrl?: string;
  /** Delivery method */
  deliveryMethod: SsfDeliveryMethod;
  /** Subscriber status */
  status: SubscriberStatus;
  /** Last successful delivery timestamp */
  lastDeliveryAt?: Date;
  /** Last health check timestamp */
  lastHealthCheckAt?: Date;
  /** Number of consecutive delivery failures */
  failureCount: number;
  /** Maximum allowed failures before pausing */
  maxFailures: number;
  /** Registration timestamp */
  registeredAt: Date;
}

/** SSF subscriber registration request */
export interface SsfSubscriberRegistration {
  name: string;
  signalTypes: SsfSignalType[];
  callbackUrl?: string;
  deliveryMethod: SsfDeliveryMethod;
  maxFailures?: number;
}

// ─── Remediation ─────────────────────────────────────────────────────────────

/** Remediation action types */
export type RemediationActionType =
  | 'TERMINATE_SESSIONS'
  | 'DISCARD_CACHED_TOKENS'
  | 'REDUCE_PRIVILEGES'
  | 'RERUN_POLICY_EVALUATION'
  | 'REVOKE_CREDENTIALS'
  | 'SUSPEND_AGENT'
  | 'QUARANTINE_AGENT';

/** Remediation action result */
export interface RemediationResult {
  actionType: RemediationActionType;
  success: boolean;
  targetId: string;
  details: string;
  executedAt: Date;
}

/** Remediation plan — ordered list of actions to execute for a signal */
export interface RemediationPlan {
  signalType: SsfSignalType;
  severity: SsfSeverity;
  subjectId: string;
  actions: RemediationActionType[];
  correlationId: string;
}

/** Remediation execution result */
export interface RemediationExecution {
  plan: RemediationPlan;
  results: RemediationResult[];
  startedAt: Date;
  completedAt: Date;
  overallSuccess: boolean;
  latencyMs: number;
}

// ─── SSF Hub API DTOs ────────────────────────────────────────────────────────

/** Request to publish an SSF event */
export interface PublishSsfEventRequest {
  signalType: SsfSignalType;
  severity: SsfSeverity;
  subjectId: string;
  subjectType: 'agent' | 'credential' | 'session' | 'token';
  payload: Record<string, unknown>;
  correlationId?: string;
  sourceDomain?: string;
}

/** Response from publishing an SSF event */
export interface PublishSsfEventResponse {
  eventId: string;
  signalType: SsfSignalType;
  severity: SsfSeverity;
  subjectId: string;
  status: SsfEventStatus;
  subscribersNotified: number;
  remediationTriggered: boolean;
  issuedAt: Date;
}

/** SSF event query parameters */
export interface SsfEventQuery {
  signalType?: SsfSignalType;
  severity?: SsfSeverity;
  subjectId?: string;
  status?: SsfEventStatus;
  startDate?: Date;
  endDate?: Date;
  page?: number;
  limit?: number;
}

/** SSF Hub health / status response */
export interface SsfHubStatus {
  healthy: boolean;
  totalSubscribers: number;
  activeSubscribers: number;
  totalEventsProcessed: number;
  averageDistributionLatencyMs: number;
  lastEventAt?: Date;
}
