/**
 * Dynamic Access Control (DAC) Types — Sprint 29 (Phase 5)
 *
 * Implements the Uber-pattern DAC Coordinator:
 * - Real-time, context-sensitive access decisions
 * - Aggregates live signals: anomaly score, CAEP state, JIT grants, risk tier
 * - Returns ALLOW / DENY / ESCALATE decisions with TTL and constraints
 *
 * Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md §2.5 (Dynamic Access Control)
 * AIMS Layers: L6 (Authorization), L7 (Observability)
 *
 * Sprint 29 tasks implemented here:
 * - 29.1: DacDecision type definition
 * - 29.3: Anomaly signal types
 * - 29.4: CAEP signal types
 * - 29.5: JIT signal types
 */

// ─── Decision ────────────────────────────────────────────────────────────────

/**
 * The three possible DAC decisions.
 *
 * - ALLOW:    All signals clear; proceed with the requested action.
 * - DENY:     One or more signals indicate access should be blocked.
 * - ESCALATE: Human-in-the-loop required (via CIBA) before proceeding.
 */
export type DacDecisionOutcome = 'ALLOW' | 'DENY' | 'ESCALATE';

/**
 * A single constraint that applies when the decision is ALLOW.
 *
 * Examples:
 * - `{type:'rate-limit', value:'100/min'}` — JIT-granted limited access
 * - `{type:'resource-scope', value:'read-only'}` — delegation-scope constraint
 * - `{type:'time-window', value:'08:00-18:00'}` — time-of-day constraint
 */
export interface DacConstraint {
  /** Constraint category */
  type: 'rate-limit' | 'resource-scope' | 'time-window' | 'jit-scope' | 'custom';
  /** Human-readable constraint value */
  value: string;
  /** Source of this constraint (which signal introduced it) */
  source: DacSignalType;
}

/**
 * The full DAC decision record returned by DacService.evaluate().
 *
 * Acceptance criteria (Task 29.2):
 * - decision is 'ALLOW' | 'DENY' | 'ESCALATE'
 * - ttl_seconds indicates cache lifetime for this decision
 * - constraints lists active access restrictions when decision=ALLOW
 * - reason is a human-readable explanation for audit/debug
 * - signals_used lists which signal types contributed to the decision
 */
export interface DacDecision {
  /** The access decision */
  decision: DacDecisionOutcome;

  /**
   * How long (seconds) this decision is valid.
   * Zero means the decision should not be cached (e.g., immediate DENY from CAEP revocation).
   */
  ttl_seconds: number;

  /**
   * Constraints applicable when decision=ALLOW.
   * Empty when decision=DENY or ESCALATE.
   */
  constraints: DacConstraint[];

  /** Human-readable reason for this decision (for audit and debug) */
  reason: string;

  /** Signal types that were evaluated and contributed to this decision */
  signals_used: DacSignalType[];

  /** Unique evaluation ID for tracing */
  evaluation_id: string;

  /** Unix timestamp (ms) when this decision was computed */
  evaluated_at: number;

  /** The agent ID for which this decision was made */
  agent_id: string;

  /** The resource being accessed */
  resource: string;

  /** The action being attempted */
  action: string;
}

// ─── Signal Types ────────────────────────────────────────────────────────────

/**
 * Signal types that the DAC coordinator aggregates.
 *
 * Each signal type represents a live data source that informs the access decision.
 */
export type DacSignalType =
  | 'anomaly-score'   // BehavioralAnomalyService score
  | 'caep-state'      // CAEP revocation / risk-level events from SSF
  | 'jit-grant'       // Active JIT entitlement from JitAccessService
  | 'risk-tier'       // Agent risk tier from registry
  | 'delegation-scope'; // Current delegation scope constraints

// ─── Anomaly Signal ──────────────────────────────────────────────────────────

/**
 * Normalized anomaly signal published by BehavioralAnomalyService to the DAC
 * SignalAggregator.
 *
 * Task 29.3: Score normalized to [0.0–1.0]; threshold for DENY configurable per risk tier.
 */
export interface DacAnomalySignal {
  type: 'anomaly-score';
  /** Agent ID (database UUID) */
  agent_id: string;
  /** Normalized anomaly score [0.0–1.0] */
  score: number;
  /** Response level from the behavioral engine */
  response_level: 'ALERT' | 'SUSPEND' | 'BLOCK' | null;
  /** Timestamp when score was computed */
  scored_at: number;
  /** Correlation ID linking to the anomaly score record */
  correlation_id: string;
}

// ─── CAEP Signal ─────────────────────────────────────────────────────────────

/**
 * CAEP event state pushed to the DAC SignalAggregator by the SSF processor.
 *
 * Task 29.4: CAEP events arrive via SSF; DAC state updated within 1s;
 * DENY returned for revoked sessions.
 */
export type DacCaepEventType =
  | 'token_revoked'
  | 'session_revoked'
  | 'credential_change'
  | 'risk_level_change';

export interface DacCaepSignal {
  type: 'caep-state';
  /** Agent ID (database UUID) or SPIFFE ID */
  subject_id: string;
  /** CAEP event that triggered this signal */
  event_type: DacCaepEventType;
  /** New risk level (for risk_level_change events) */
  risk_level?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  /** Whether the subject is currently in a revoked/blocked state */
  is_revoked: boolean;
  /** Timestamp of the CAEP event */
  event_at: number;
  /** Correlation ID from the SSF event */
  correlation_id: string;
}

// ─── JIT Grant Signal ────────────────────────────────────────────────────────

/**
 * Active JIT entitlement registered with the DAC SignalAggregator.
 *
 * Task 29.5: Active JIT grants register entitlements; expiry auto-removes.
 * DAC ALLOW includes JIT-granted permissions when grant is active.
 */
export interface DacJitGrantSignal {
  type: 'jit-grant';
  /** Agent ID (database UUID) */
  agent_id: string;
  /** JIT credential record ID */
  credential_id: string;
  /** Resource the JIT grant covers */
  resource: string;
  /** Vault path for the credential */
  vault_path: string;
  /** Grant expiry as Unix timestamp (ms) */
  expires_at: number;
  /** Justification provided when requesting JIT access */
  justification: string;
}

// ─── DAC Evaluation Request / Context ────────────────────────────────────────

/**
 * Context provided to DacService.evaluate() alongside the base access triple.
 *
 * Optional fields let callers pass richer context when available (e.g., from
 * the request JWT actor chain or gateway headers).
 */
export interface DacEvaluationContext {
  /** SPIFFE ID of the requesting agent workload */
  spiffe_id?: string;
  /** Correlation ID for audit linkage */
  correlation_id?: string;
  /** Actor chain depth (number of hops from the human initiator) */
  chain_depth?: number;
  /** Inbound request IP or source identifier */
  source?: string;
  /** Current delegation chain ID (if any) */
  chain_id?: string;
  /** Purpose of the operation (purpose-binding check) */
  purpose?: string;
  /** Additional caller-supplied context */
  metadata?: Record<string, unknown>;
}

// ─── DAC Signal State ────────────────────────────────────────────────────────

/**
 * Aggregated signal state for a single agent, as maintained by
 * DacSignalAggregatorService in Redis.
 *
 * This is the in-memory representation used during evaluate() to make
 * the access decision without additional I/O.
 */
export interface DacAgentSignalState {
  /** Agent database UUID */
  agent_id: string;

  /** Latest anomaly signal (null if not yet received) */
  anomaly: DacAnomalySignal | null;

  /** Latest CAEP signal (null if not yet received) */
  caep: DacCaepSignal | null;

  /** Active JIT grants, keyed by credential_id */
  jit_grants: Record<string, DacJitGrantSignal>;

  /** State last updated at (Unix ms) */
  updated_at: number;
}

// ─── DAC Constants ────────────────────────────────────────────────────────────
// Note: Runtime constants (Redis keys, TTLs, thresholds) are defined in
// @agentiam/shared/constants to avoid export ambiguity. Types only here.

// ─── Sprint 30: Admin Overrides & Dashboard ─────────────────────────────────

/**
 * A persisted admin override that forces a specific DAC decision for an agent.
 *
 * Task 30.6: "Override persisted with admin identity; expires after TTL;
 * audit entry logged; dashboard shows active overrides."
 */
export interface DacOverride {
  /** Unique override identifier (UUID) */
  override_id: string;
  /** Agent ID (database UUID) this override targets */
  agent_id: string;
  /** Forced decision — overrides all signal-based evaluation */
  decision: 'ALLOW' | 'DENY';
  /** Human-readable reason (for audit trail) */
  reason: string;
  /** How many seconds this override remains active */
  ttl_seconds: number;
  /** Identity of the admin who created this override */
  admin_id: string;
  /** Unix timestamp (ms) when this override was created */
  created_at: number;
  /** Unix timestamp (ms) when this override expires */
  expires_at: number;
}

/**
 * Request body for creating a DAC admin override.
 */
export interface DacCreateOverrideRequest {
  /** Agent ID to override */
  agent_id: string;
  /** Forced decision */
  decision: 'ALLOW' | 'DENY';
  /** Reason for the override (required for audit trail) */
  reason: string;
  /** Override TTL in seconds (1–86400) */
  ttl_seconds: number;
  /** Admin identity (Keycloak sub or service account ID) */
  admin_id: string;
}

/**
 * A summarized decision history entry stored per agent in Redis.
 *
 * Task 30.5: "30-day decision history filterable by time/decision"
 */
export interface DacHistoryEntry {
  /** Unique evaluation ID */
  evaluation_id: string;
  /** The decision outcome */
  decision: DacDecisionOutcome;
  /** Reason for the decision */
  reason: string;
  /** Signal types that contributed */
  signals_used: DacSignalType[];
  /** Whether this decision was overridden by an admin */
  is_override: boolean;
  /** Resource that was accessed */
  resource: string;
  /** Action attempted */
  action: string;
  /** Unix timestamp (ms) when evaluated */
  evaluated_at: number;
}

/**
 * Dashboard state returned for a single agent.
 *
 * Task 30.5: "Dashboard renders real-time DAC state per agent;
 * signals panel shows contributing factors; history filterable by time/decision"
 */
export interface DacAgentDashboardState {
  /** Agent ID */
  agent_id: string;
  /** Current signal state (raw signals feeding into the decision) */
  signal_state: DacAgentSignalState | null;
  /** Active admin override (if any) */
  active_override: DacOverride | null;
  /** Last evaluated decision (from cache or latest history entry) */
  last_decision: DacDecision | null;
  /** State snapshot timestamp (ms) */
  snapshot_at: number;
}
