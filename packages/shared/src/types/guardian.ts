/**
 * Guardian Agent API Types — Sprint 16
 *
 * Types for the Guardian Agent REST API (Task 16.4), Guardian Agent SDK (Task 16.5),
 * Emergency Revocation API (Task 16.6), and Forensic Investigation Tool (Task 16.7).
 *
 * Per FR-13 (AIMS Layer 7: Observability):
 * "The platform SHALL provide APIs for Guardian Agents (Gartner-recommended supervisory
 * AI systems) to query authorization engines in real-time, receive behavioral anomaly
 * feeds, and invoke emergency revocation procedures."
 *
 * Per FR-12 (AIMS Layer 7): "The platform SHALL enable reconstruction of complete
 * execution chains across service boundaries."
 */

// ─── Guardian Agent Registration ────────────────────────────────────────────

/** Types of guardian agents */
export type GuardianAgentType = 'MONITOR' | 'ENFORCER' | 'AUDITOR' | 'ORCHESTRATOR';

/** Status of a registered guardian agent */
export type GuardianAgentStatus = 'ACTIVE' | 'SUSPENDED' | 'DEREGISTERED';

/** A registered Guardian Agent in the platform */
export interface GuardianAgent {
  /** Unique guardian agent ID */
  id: string;
  /** Guardian agent name */
  name: string;
  /** Guardian agent SPIFFE ID (must be registered in AgentIAM) */
  spiffeId: string;
  /** Guardian type */
  guardianType: GuardianAgentType;
  /** Human-readable description */
  description: string;
  /** Agents this guardian monitors (SPIFFE IDs or '*' for all) */
  monitoredAgents: string[];
  /** Whether anomaly stream subscription is active */
  anomalyStreamEnabled: boolean;
  /** Status */
  status: GuardianAgentStatus;
  /** Registration timestamp */
  registeredAt: Date;
  /** Last activity timestamp */
  lastActiveAt?: Date;
}

/** Request to register a new guardian agent */
export interface RegisterGuardianAgentDto {
  /** Guardian agent name */
  name: string;
  /** SPIFFE ID of the guardian agent */
  spiffeId: string;
  /** Guardian type */
  guardianType: GuardianAgentType;
  /** Description */
  description: string;
  /** Agents to monitor — SPIFFE ID list or ['*'] for all */
  monitoredAgents?: string[];
  /** Whether to enable real-time anomaly stream */
  anomalyStreamEnabled?: boolean;
}

// ─── Authorization Query Types (Task 16.4) ───────────────────────────────────

/** Real-time authorization query from a guardian agent */
export interface GuardianAuthorizationQuery {
  /** Agent SPIFFE ID to query */
  agentSpiffeId: string;
  /** Resource the agent is attempting to access */
  resource: string;
  /** Action being performed */
  action: string;
  /** Additional context for policy evaluation */
  context?: Record<string, unknown>;
}

/** Authorization query result */
export interface GuardianAuthorizationResult {
  /** The queried agent SPIFFE ID */
  agentSpiffeId: string;
  /** Authorization decision */
  decision: 'ALLOW' | 'DENY' | 'ESCALATE';
  /** Policies evaluated */
  policiesEvaluated: string[];
  /** Reason for the decision */
  reason: string;
  /** Current anomaly score (if available) */
  currentAnomalyScore?: number;
  /** Current agent status */
  agentStatus: string;
  /** Evaluation latency in milliseconds */
  latencyMs: number;
  /** Correlation ID */
  correlationId: string;
}

// ─── Anomaly Feed Types (Task 16.4) ──────────────────────────────────────────

/** Real-time anomaly event pushed to guardian agents via SSE stream */
export interface GuardianAnomalyEvent {
  /** Unique event ID */
  eventId: string;
  /** Agent SPIFFE ID with the anomaly */
  agentSpiffeId: string;
  /** Agent UUID */
  agentId: string;
  /** Agent display name */
  agentName: string;
  /** Overall anomaly score (0.0 - 1.0) */
  anomalyScore: number;
  /** Response level triggered */
  responseLevel: 'ALERT' | 'SUSPEND' | 'BLOCK' | null;
  /** Detected threat patterns */
  threatPatterns: Array<{
    patternType: string;
    confidence: number;
    description: string;
  }>;
  /** Whether CIBA escalation was triggered */
  cibaEscalationTriggered: boolean;
  /** Correlation ID */
  correlationId: string;
  /** Event timestamp */
  timestamp: Date;
}

/** Query parameters for anomaly feed history */
export interface AnomalyFeedQuery {
  /** Filter by specific agent SPIFFE IDs */
  agentSpiffeIds?: string[];
  /** Minimum anomaly score */
  minScore?: number;
  /** Response level filter */
  responseLevel?: 'ALERT' | 'SUSPEND' | 'BLOCK';
  /** Start date */
  startDate?: Date;
  /** End date */
  endDate?: Date;
  page?: number;
  limit?: number;
}

// ─── Emergency Revocation Types (Task 16.6) ──────────────────────────────────

/** Types of emergency revocation operations */
export type RevocationScope = 'CREDENTIALS' | 'SESSIONS' | 'ALL';

/** Reason for emergency revocation */
export type RevocationReason =
  | 'SECURITY_INCIDENT'
  | 'ANOMALY_DETECTED'
  | 'POLICY_VIOLATION'
  | 'COMPROMISED_CREDENTIAL'
  | 'UNAUTHORIZED_ACCESS'
  | 'MANUAL_OVERRIDE'
  | 'GUARDIAN_TRIGGERED';

/** Status of an emergency revocation operation */
export type RevocationStatus = 'PENDING' | 'IN_PROGRESS' | 'COMPLETED' | 'FAILED';

/** Request to invoke emergency revocation for an agent */
export interface EmergencyRevocationRequest {
  /** Agent SPIFFE ID to revoke (or agent UUID) */
  agentIdentifier: string;
  /** Scope of revocation */
  scope: RevocationScope;
  /** Reason for revocation */
  reason: RevocationReason;
  /** Human-readable justification */
  justification: string;
  /** ID of the guardian agent invoking revocation (if guardian-triggered) */
  guardianAgentId?: string;
  /** Whether to also suspend the agent in the registry */
  suspendAgent?: boolean;
  /** Correlation ID for audit trail */
  correlationId?: string;
}

/** Actions taken during emergency revocation */
export interface RevocationAction {
  /** Action type */
  action: string;
  /** Whether the action succeeded */
  success: boolean;
  /** Details about the action result */
  details: string;
  /** Timestamp when action completed */
  completedAt: Date;
}

/** Result of an emergency revocation operation */
export interface EmergencyRevocationResult {
  /** Revocation operation ID */
  revocationId: string;
  /** Agent SPIFFE ID that was revoked */
  agentSpiffeId: string;
  /** Agent UUID */
  agentId: string;
  /** Revocation status */
  status: RevocationStatus;
  /** Scope of revocation */
  scope: RevocationScope;
  /** Actions taken */
  actionsPerformed: RevocationAction[];
  /** Number of credentials revoked */
  credentialsRevoked: number;
  /** Number of sessions terminated */
  sessionsTerminated: number;
  /** Number of JIT credentials revoked */
  jitCredentialsRevoked: number;
  /** Number of delegation chains terminated */
  delegationChainsTerminated: number;
  /** Whether SSF signal was propagated */
  ssfSignalPropagated: boolean;
  /** Total revocation latency in milliseconds */
  latencyMs: number;
  /** Whether target latency (< 30s) was met */
  withinTargetLatency: boolean;
  /** Correlation ID */
  correlationId: string;
  /** Initiated at timestamp */
  initiatedAt: Date;
  /** Completed at timestamp */
  completedAt?: Date;
}

/** Persisted revocation event record */
export interface RevocationEvent {
  id: string;
  agentSpiffeId: string;
  agentId: string;
  scope: RevocationScope;
  reason: RevocationReason;
  justification: string;
  status: RevocationStatus;
  guardianAgentId?: string;
  actionsPerformed: RevocationAction[];
  credentialsRevoked: number;
  sessionsTerminated: number;
  jitCredentialsRevoked: number;
  delegationChainsTerminated: number;
  ssfSignalPropagated: boolean;
  latencyMs: number;
  correlationId: string;
  initiatedAt: Date;
  completedAt?: Date;
}

// ─── Forensic Investigation Types (Task 16.7) ────────────────────────────────

/** A single step in a forensic execution chain */
export interface ForensicChainStep {
  /** Step sequence number (0-based) */
  stepIndex: number;
  /** Timestamp of the event */
  timestamp: Date;
  /** Event type / audit action */
  eventType: string;
  /** Agent SPIFFE ID performing the action */
  agentSpiffeId: string;
  /** Agent display name */
  agentName: string;
  /** Delegated subject (user/system) if applicable */
  delegatedSubject?: string;
  /** Resource being accessed */
  resource: string;
  /** Action performed */
  action: string;
  /** Authorization decision */
  authorizationDecision?: 'ALLOW' | 'DENY' | 'ESCALATE';
  /** Risk state at time of event */
  riskState?: string;
  /** Attestation state at time of event */
  attestationState?: string;
  /** Remediation event if applicable */
  remediationEvent?: string;
  /** Source system (audit, ssf, delegation, etc.) */
  sourceSystem: string;
  /** Correlation ID */
  correlationId: string;
  /** Additional metadata */
  metadata?: Record<string, unknown>;
}

/** Delegation hop within a forensic chain */
export interface ForensicDelegationHop {
  /** Hop depth (0 = root delegator) */
  depth: number;
  /** Delegator SPIFFE ID */
  delegatorId: string;
  /** Delegatee SPIFFE ID */
  delegateeId: string;
  /** Scopes granted at this hop */
  scopes: string[];
  /** Timestamp of delegation */
  timestamp: Date;
}

/** Complete forensic execution chain for a correlation ID */
export interface ForensicExecutionChain {
  /** The correlation ID used for chain reconstruction */
  correlationId: string;
  /** Total number of steps in the chain */
  totalSteps: number;
  /** Whether the chain is complete (no gaps detected) */
  isComplete: boolean;
  /** Whether the audit log integrity is verified */
  integrityVerified: boolean;
  /** Timeline of events in chronological order */
  timeline: ForensicChainStep[];
  /** Unique agents involved in the chain */
  agentsInvolved: Array<{
    spiffeId: string;
    name: string;
    role: 'initiator' | 'intermediary' | 'target';
  }>;
  /** Delegation hops if chain spans a delegation */
  delegationChain?: ForensicDelegationHop[];
  /** SSF events triggered during execution */
  ssfEvents?: Array<{
    eventId: string;
    signalType: string;
    severity: string;
    timestamp: Date;
  }>;
  /** Chain start timestamp */
  startedAt: Date;
  /** Chain end timestamp */
  completedAt?: Date;
  /** Duration in milliseconds */
  durationMs?: number;
  /** Risk assessment for the chain */
  riskAssessment: {
    overallRisk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
    anomalyDetected: boolean;
    policyViolationsFound: boolean;
    humanSponsor?: string;
    notes: string[];
  };
}

/** Export format for forensic chains */
export type ForensicExportFormat = 'JSON' | 'CSV';

/** Query parameters for forensic chain reconstruction */
export interface ForensicChainQuery {
  /** Correlation ID (primary lookup key) */
  correlationId?: string;
  /** Agent SPIFFE ID to find chains for */
  agentSpiffeId?: string;
  /** Start date filter */
  startDate?: Date;
  /** End date filter */
  endDate?: Date;
  /** Export format */
  exportFormat?: ForensicExportFormat;
}
