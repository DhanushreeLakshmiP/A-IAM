/**
 * Agent Mesh Management Types — Sprint 33 (Phase 5)
 *
 * Implements the Uber-pattern "AI Agent Mesh" topology management:
 * - Edge event collection from A2A calls and gateway hops
 * - Directed adjacency graph with 5-min sliding window
 * - Per-edge metrics: call rate, P50/P95/P99 latency, error rate, token refresh rate
 * - Circular delegation detection with SSF alerting
 * - Orphaned node detection
 * - Prometheus metrics export
 *
 * Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md §Theme 6 (Agent Mesh)
 * AIMS Layer: L7 (Observability)
 *
 * Sprint 33 Tasks implemented here:
 * - 33.1: MeshEdgeEvent type
 * - 33.2: MeshTopology, MeshNode, MeshEdge types
 * - 33.3: MeshEdgeMetrics type
 * - 33.4: MeshCircularDelegationAlert type
 * - 33.6: MeshEdgeAnomaly type
 * - 33.7: MeshOrphanAlert type
 */

// ─── Edge Event (Task 33.1) ───────────────────────────────────────────────────

/**
 * Source of the mesh edge event.
 * - 'a2a': emitted by A2AService on task submission/completion
 * - 'gateway': emitted by GatewayPipelineService on hop forwarding
 */
export type MeshEdgeEventSource = 'a2a' | 'gateway';

/**
 * Outcome of the call represented by this edge event.
 */
export type MeshEdgeEventStatus = 'success' | 'error' | 'denied' | 'escalated';

/**
 * Edge event emitted per A2A call or gateway hop.
 *
 * Acceptance criteria (Task 33.1):
 * - Events emitted per call
 * - Stored in Redis time-series
 * - < 1ms overhead per call
 */
export interface MeshEdgeEvent {
  /** Unique event identifier */
  event_id: string;

  /** SPIFFE ID or agent ID of the calling agent */
  from: string;

  /** SPIFFE ID or agent ID of the receiving agent / service */
  to: string;

  /** Round-trip latency in milliseconds */
  latency_ms: number;

  /** Outcome of the call */
  status: MeshEdgeEventStatus;

  /** Source of this event (a2a or gateway) */
  source: MeshEdgeEventSource;

  /** Unix timestamp (ms) when the call occurred */
  timestamp: number;

  /** Optional correlation ID linking this to an actor chain */
  correlation_id?: string;

  /** Whether a token refresh occurred on this hop */
  token_refreshed?: boolean;
}

// ─── Mesh Topology (Task 33.2) ────────────────────────────────────────────────

/**
 * A node in the agent mesh topology graph.
 */
export interface MeshNode {
  /** Agent identifier (SPIFFE ID or agent UUID) */
  id: string;

  /** Human-readable display name */
  display_name?: string;

  /** Agent type from registry (e.g., ORCHESTRATOR, WORKER, TOOL) */
  agent_type?: string;

  /** Number of inbound edges (calls received) in the 5-min window */
  inbound_count: number;

  /** Number of outbound edges (calls made) in the 5-min window */
  outbound_count: number;

  /** Whether this node has been flagged as orphaned (Task 33.7) */
  is_orphan: boolean;

  /** Unix timestamp of the last activity seen on this node */
  last_seen: number;
}

/**
 * A directed edge in the agent mesh topology graph.
 */
export interface MeshEdge {
  /** Source agent identifier */
  from: string;

  /** Destination agent identifier */
  to: string;

  /** Total calls on this edge in the 5-min window */
  call_count: number;

  /** Error count in the 5-min window */
  error_count: number;

  /** Whether this edge is part of a detected circular delegation */
  is_in_cycle: boolean;

  /** Most recent call timestamp */
  last_call_at: number;
}

/**
 * Full agent mesh topology snapshot.
 *
 * Acceptance criteria (Task 33.2):
 * - Graph refreshed every 30s
 * - Stale edges expire after 5-min sliding window
 * - GET /v1/mesh/topology returns adjacency list
 */
export interface MeshTopology {
  /** List of all active nodes (agents) in the mesh */
  nodes: MeshNode[];

  /** List of all directed edges (call relationships) */
  edges: MeshEdge[];

  /** Unix timestamp when this snapshot was computed */
  computed_at: number;

  /** The sliding window duration (ms) used to compute this snapshot */
  window_ms: number;

  /** Whether any cycles were detected in this snapshot */
  has_cycles: boolean;

  /** Number of orphaned nodes detected */
  orphan_count: number;
}

// ─── Per-Edge Metrics (Task 33.3) ─────────────────────────────────────────────

/**
 * Aggregated metrics for a single directed edge in the mesh.
 *
 * Acceptance criteria (Task 33.3):
 * - call rate, P50/P95/P99 latency, error rate, token refresh rate
 * - Metrics accurate to within 1 refresh cycle
 */
export interface MeshEdgeMetrics {
  /** Source agent identifier */
  from: string;

  /** Destination agent identifier */
  to: string;

  /** Calls per minute over the 5-min window */
  call_rate_per_minute: number;

  /** Total call count in the window */
  call_count: number;

  /** Error count in the window */
  error_count: number;

  /** Error rate (0.0–1.0) */
  error_rate: number;

  /** P50 (median) latency in milliseconds */
  p50_latency_ms: number;

  /** P95 latency in milliseconds */
  p95_latency_ms: number;

  /** P99 latency in milliseconds */
  p99_latency_ms: number;

  /** Number of token refreshes on this edge */
  token_refresh_count: number;

  /** Token refresh rate (refreshes per call) */
  token_refresh_rate: number;

  /** Window start (Unix ms) */
  window_start: number;

  /** Window end (Unix ms) */
  window_end: number;
}

/**
 * Full mesh metrics response.
 */
export interface MeshMetricsResponse {
  /** Per-edge metrics for all edges in the current window */
  edges: MeshEdgeMetrics[];

  /** Computed at timestamp (Unix ms) */
  computed_at: number;

  /** Total call volume across all edges in the window */
  total_calls: number;

  /** Total error volume across all edges in the window */
  total_errors: number;
}

// ─── Circular Delegation Alert (Task 33.4) ────────────────────────────────────

/**
 * Alert emitted when a circular delegation is detected in the mesh.
 *
 * Emitted as an SSF event with signal type 'circular-delegation-detected'.
 *
 * Acceptance criteria (Task 33.4):
 * - Cycle detected within 1 refresh (≤ 30s)
 * - MeshCircularDelegationAlert emitted to SSF
 * - Admin notified
 */
export interface MeshCircularDelegationAlert {
  /** Unique alert ID */
  alert_id: string;

  /**
   * The cycle path — ordered list of agent IDs forming the cycle.
   * Example: ['agent-A', 'agent-B', 'agent-C', 'agent-A']
   */
  cycle_path: string[];

  /** Number of agents in the cycle */
  cycle_length: number;

  /** Unix timestamp when the cycle was first detected */
  detected_at: number;

  /** Which graph refresh cycle detected this (monotonic counter) */
  refresh_cycle: number;
}

// ─── Mesh Anomaly (Task 33.6) ─────────────────────────────────────────────────

/**
 * An edge-level anomaly surfaced by the mesh anomaly detector.
 *
 * Acceptance criteria (Task 33.6):
 * - Edges with 3× baseline call rate OR P99 > 500ms trigger alert
 * - Edge-level anomalies surfaced in dashboard
 * - Linked to BehavioralAnomalyService alert feed
 */
export type MeshEdgeAnomalyType = 'high-call-rate' | 'high-latency';

export interface MeshEdgeAnomaly {
  /** Unique anomaly event ID */
  anomaly_id: string;

  /** The anomalous edge */
  from: string;
  to: string;

  /** Anomaly type */
  type: MeshEdgeAnomalyType;

  /**
   * For high-call-rate: observed rate vs. baseline rate.
   * For high-latency: observed P99 latency in ms.
   */
  observed_value: number;

  /** The threshold that was exceeded */
  threshold_value: number;

  /** Human-readable explanation */
  description: string;

  /** Unix timestamp when anomaly was detected */
  detected_at: number;
}

// ─── Orphan Alert (Task 33.7) ──────────────────────────────────────────────────

/**
 * Alert for an orphaned mesh node — agent with no inbound edges and no recent
 * activity in the current 5-min window.
 *
 * Acceptance criteria (Task 33.7):
 * - Orphaned agents flagged in mesh view
 * - Linked to existing OrphanDetectionEvent workflow
 */
export interface MeshOrphanAlert {
  /** Agent identifier */
  agent_id: string;

  /** Last known activity timestamp (may be null if never seen) */
  last_seen_at: number | null;

  /** How long since the last inbound call (ms) */
  idle_for_ms: number;

  /** Unix timestamp when this orphan status was detected */
  detected_at: number;
}

// ─── Admin REST API response types ────────────────────────────────────────────

/**
 * Full mesh status summary for the admin dashboard.
 */
export interface MeshStatusSummary {
  /** Current topology snapshot */
  topology: MeshTopology;

  /** Per-edge metrics */
  metrics: MeshMetricsResponse;

  /** Active circular delegation alerts */
  active_cycle_alerts: MeshCircularDelegationAlert[];

  /** Current edge-level anomalies */
  edge_anomalies: MeshEdgeAnomaly[];

  /** Current orphaned nodes */
  orphan_alerts: MeshOrphanAlert[];
}
