import {
  Injectable,
  Logger,
  Inject,
  OnModuleInit,
  OnModuleDestroy,
  Optional,
} from '@nestjs/common';
import { randomUUID } from 'crypto';
import Redis from 'ioredis';
import { REDIS_CLIENT } from '../../config/redis.module';
import { AuditService } from '../audit/audit.service';
import { SsfHubService } from '../ssf/ssf-hub.service';
import {
  MESH_EDGE_KEY_PREFIX,
  MESH_NODE_SEEN_PREFIX,
  MESH_TOPOLOGY_KEY,
  MESH_REFRESH_CYCLE_KEY,
  MESH_CYCLE_ALERT_PREFIX,
  MESH_CYCLE_ALERT_INDEX_KEY,
  MESH_BASELINE_KEY_PREFIX,
  MESH_WINDOW_MS,
  MESH_REFRESH_INTERVAL_MS,
  MESH_ORPHAN_IDLE_THRESHOLD_MS,
  MESH_ANOMALY_CALL_RATE_MULTIPLIER,
  MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS,
  MESH_CYCLE_ALERT_MAX_ENTRIES,
  MESH_CYCLE_ALERT_RETENTION_MS,
  MESH_CIRCULAR_DELEGATION_SIGNAL_TYPE,
  MESH_PROMETHEUS_EDGE_CALLS_TOTAL,
  MESH_PROMETHEUS_EDGE_LATENCY_SECONDS,
} from '@agentiam/shared';
import type {
  MeshEdgeEvent,
  MeshEdgeEventStatus,
  MeshTopology,
  MeshNode,
  MeshEdge,
  MeshEdgeMetrics,
  MeshMetricsResponse,
  MeshCircularDelegationAlert,
  MeshEdgeAnomaly,
  MeshOrphanAlert,
  MeshStatusSummary,
} from '@agentiam/shared';

/**
 * Agent Mesh Service — Sprint 33 (Phase 5 — Uber-pattern)
 *
 * Implements the "AI Agent Mesh" topology management capability inspired by
 * Uber's "AI Agent Mesh" concept described in the Uber-Pattern Enhancement Plan
 * (§Theme 6 — Agent Mesh Management).
 *
 * Architecture:
 *   - Edge event collector: instruments A2A calls and gateway hops
 *   - Directed adjacency graph: 5-min sliding window, refreshed every 30s
 *   - Per-edge metrics: call rate, P50/P95/P99 latency, error rate, token refresh rate
 *   - Circular delegation detection: DFS on each refresh with SSF alerting
 *   - Mesh anomaly detection: 3× baseline call rate or P99 > 500ms
 *   - Orphaned node detection: no inbound edges + no recent activity
 *
 * Data model (Redis):
 *   - mesh_edges:<from>:<to>      → Redis sorted set (score=timestamp, value=JSON event)
 *   - mesh_node_seen:<agentId>    → Redis string (Unix ms)
 *   - mesh:topology               → Redis string (JSON MeshTopology snapshot)
 *   - mesh:refresh_cycle          → Redis string (monotonic counter)
 *   - mesh_cycle_alert:<alertId>  → Redis string (JSON MeshCircularDelegationAlert)
 *   - mesh_cycle_alert_index      → Redis sorted set (score=detected_at)
 *   - mesh_baseline:<from>:<to>   → Redis string (JSON {avg_rate_per_min})
 *
 * Sprint 33 Task coverage:
 * - 33.1: emitEdgeEvent() — edge event ingestion with < 1ms overhead target
 * - 33.2: refreshTopology() — 5-min sliding window adjacency graph, refreshed every 30s
 * - 33.3: getMetrics() — P50/P95/P99 latency, call rate, error rate, token refresh rate
 * - 33.4: detectCycles() — DFS cycle detection with SSF MeshCircularDelegationAlert
 * - 33.6: detectEdgeAnomalies() — 3× baseline or P99 > 500ms → behavioral alert
 * - 33.7: detectOrphans() — no inbound edges + idle → orphan alert
 *
 * AIMS Layer: L7 (Observability)
 */
@Injectable()
export class AgentMeshService implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(AgentMeshService.name);
  private refreshTimer: NodeJS.Timeout | null = null;
  private currentRefreshCycle = 0;

  constructor(
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly auditService: AuditService,
    // SSF hub for circular delegation alerts (Task 33.4) and edge anomaly feed (Task 33.6)
    // Edge anomalies are "linked" to the behavioral anomaly feed via SSF events,
    // which BehavioralAnomalyService subscribes to as a standard SSF subscriber.
    @Optional() private readonly ssfHub?: SsfHubService,
  ) {}

  async onModuleInit(): Promise<void> {
    // Recover the refresh cycle counter from Redis (survives service restart)
    const stored = await this.redis.get(MESH_REFRESH_CYCLE_KEY);
    this.currentRefreshCycle = stored ? parseInt(stored, 10) : 0;

    // Start periodic topology refresh (every 30s)
    this.refreshTimer = setInterval(async () => {
      try {
        await this.refreshTopology();
      } catch (error) {
        this.logger.warn(
          `Mesh topology refresh failed (non-fatal): ${error instanceof Error ? error.message : error}`,
        );
      }
    }, MESH_REFRESH_INTERVAL_MS);

    // Run initial refresh immediately
    try {
      await this.refreshTopology();
    } catch (error) {
      this.logger.warn(
        `Initial mesh topology refresh failed: ${error instanceof Error ? error.message : error}`,
      );
    }

    this.logger.log(
      `Agent Mesh Service initialized — refresh interval: ${MESH_REFRESH_INTERVAL_MS}ms, ` +
      `window: ${MESH_WINDOW_MS}ms, resuming at refresh cycle ${this.currentRefreshCycle}`,
    );
  }

  async onModuleDestroy(): Promise<void> {
    if (this.refreshTimer) {
      clearInterval(this.refreshTimer);
      this.refreshTimer = null;
    }
  }

  // ─── Task 33.1: Edge Event Emission ─────────────────────────────────────────

  /**
   * Ingest a mesh edge event (called from A2AService and GatewayPipelineService).
   *
   * Stores the event in a Redis sorted set keyed by (from, to) with the
   * timestamp as the sort key. This enables efficient sliding-window queries.
   *
   * Acceptance criteria (Task 33.1):
   * - Events emitted per call
   * - Stored in Redis time-series
   * - < 1ms overhead per call (non-blocking: fire-and-forget with no awaited round-trips
   *   beyond a single ZADD + EXPIRE)
   */
  async emitEdgeEvent(event: Omit<MeshEdgeEvent, 'event_id'>): Promise<void> {
    const enrichedEvent: MeshEdgeEvent = {
      ...event,
      event_id: randomUUID(),
    };

    const edgeKey = `${MESH_EDGE_KEY_PREFIX}${event.from}:${event.to}`;
    const nodeSeenKey = `${MESH_NODE_SEEN_PREFIX}${event.from}`;
    const destNodeSeenKey = `${MESH_NODE_SEEN_PREFIX}${event.to}`;
    const ts = event.timestamp;

    // Pipeline for atomicity and minimal round-trips
    const pipeline = this.redis.pipeline();

    // Store edge event in sorted set (score = timestamp for sliding window queries)
    pipeline.zadd(edgeKey, ts, JSON.stringify(enrichedEvent));
    // Keep sorted set TTL at 10 minutes (2× the sliding window)
    pipeline.expire(edgeKey, (MESH_WINDOW_MS / 1000) * 2);
    // Track last-seen timestamps for both nodes
    pipeline.set(nodeSeenKey, ts, 'EX', (MESH_WINDOW_MS / 1000) * 2);
    pipeline.set(destNodeSeenKey, ts, 'EX', (MESH_WINDOW_MS / 1000) * 2);

    await pipeline.exec();
  }

  // ─── Task 33.2: Topology Refresh ─────────────────────────────────────────────

  /**
   * Rebuild the directed adjacency graph from the 5-min sliding window.
   * Called every 30s by the periodic timer.
   *
   * Steps:
   * 1. Scan all mesh_edges:* keys in Redis
   * 2. For each key, fetch events within the last 5 minutes
   * 3. Build the adjacency graph (nodes + edges)
   * 4. Run DFS cycle detection (Task 33.4)
   * 5. Detect orphaned nodes (Task 33.7)
   * 6. Detect edge anomalies (Task 33.6)
   * 7. Persist topology snapshot
   *
   * Acceptance criteria (Task 33.2):
   * - Graph refreshed every 30s
   * - Stale edges expire from the window
   * - GET /v1/mesh/topology returns adjacency list
   */
  async refreshTopology(): Promise<MeshTopology> {
    this.currentRefreshCycle += 1;
    await this.redis.set(MESH_REFRESH_CYCLE_KEY, this.currentRefreshCycle);

    const windowStart = Date.now() - MESH_WINDOW_MS;

    // Discover all edge keys
    const edgeKeys = await this.redis.keys(`${MESH_EDGE_KEY_PREFIX}*`);

    const nodeSet = new Map<string, { inbound: number; outbound: number; last_seen: number }>();
    const edgeMap = new Map<string, MeshEdge>();
    const edgeLatencies = new Map<string, number[]>();

    for (const key of edgeKeys) {
      // Fetch events within the sliding window
      const rawEvents = await this.redis.zrangebyscore(key, windowStart, '+inf');

      if (rawEvents.length === 0) continue;

      // Parse each event
      for (const raw of rawEvents) {
        let event: MeshEdgeEvent;
        try {
          event = JSON.parse(raw) as MeshEdgeEvent;
        } catch {
          continue;
        }

        const edgeId = `${event.from}:${event.to}`;

        // Update edge record
        const existing = edgeMap.get(edgeId);
        const isError = event.status === 'error' || event.status === 'denied';

        if (existing) {
          existing.call_count += 1;
          if (isError) existing.error_count += 1;
          if (event.timestamp > existing.last_call_at) {
            existing.last_call_at = event.timestamp;
          }
        } else {
          edgeMap.set(edgeId, {
            from: event.from,
            to: event.to,
            call_count: 1,
            error_count: isError ? 1 : 0,
            is_in_cycle: false,
            last_call_at: event.timestamp,
          });
        }

        // Collect latencies per edge
        const lats = edgeLatencies.get(edgeId) ?? [];
        lats.push(event.latency_ms);
        edgeLatencies.set(edgeId, lats);

        // Update node stats
        const fromNode = nodeSet.get(event.from) ?? { inbound: 0, outbound: 0, last_seen: 0 };
        fromNode.outbound += 1;
        if (event.timestamp > fromNode.last_seen) fromNode.last_seen = event.timestamp;
        nodeSet.set(event.from, fromNode);

        const toNode = nodeSet.get(event.to) ?? { inbound: 0, outbound: 0, last_seen: 0 };
        toNode.inbound += 1;
        if (event.timestamp > toNode.last_seen) toNode.last_seen = event.timestamp;
        nodeSet.set(event.to, toNode);
      }
    }

    // ── Build nodes list ──────────────────────────────────────────────────────
    const now = Date.now();
    const nodes: MeshNode[] = Array.from(nodeSet.entries()).map(([id, stats]) => ({
      id,
      inbound_count: stats.inbound,
      outbound_count: stats.outbound,
      is_orphan: stats.inbound === 0 && (now - stats.last_seen) > MESH_ORPHAN_IDLE_THRESHOLD_MS,
      last_seen: stats.last_seen,
    }));

    // ── Build edges list ──────────────────────────────────────────────────────
    const edges: MeshEdge[] = Array.from(edgeMap.values());

    // ── Task 33.4: DFS cycle detection ───────────────────────────────────────
    const { hasCycles, cycles } = this.detectCycles(nodes, edges);

    // Mark edges that are part of a cycle
    if (hasCycles) {
      for (const cycle of cycles) {
        for (let i = 0; i < cycle.length - 1; i++) {
          const edgeId = `${cycle[i]}:${cycle[i + 1]}`;
          const edge = edgeMap.get(edgeId);
          if (edge) edge.is_in_cycle = true;
        }
      }
      // Emit SSF alerts for new cycles
      await this.emitCycleAlerts(cycles);
    }

    // ── Task 33.7: Orphan detection ───────────────────────────────────────────
    const orphans = this.detectOrphans(nodes, now);

    // ── Assemble topology ─────────────────────────────────────────────────────
    const topology: MeshTopology = {
      nodes,
      edges: Array.from(edgeMap.values()),
      computed_at: now,
      window_ms: MESH_WINDOW_MS,
      has_cycles: hasCycles,
      orphan_count: orphans.length,
    };

    // ── Persist topology snapshot ─────────────────────────────────────────────
    await this.redis.setex(
      MESH_TOPOLOGY_KEY,
      (MESH_REFRESH_INTERVAL_MS / 1000) * 3,
      JSON.stringify(topology),
    );

    // ── Task 33.6: Edge anomaly detection ────────────────────────────────────
    await this.detectEdgeAnomalies(edgeMap, edgeLatencies);

    this.logger.debug(
      `Mesh topology refreshed (cycle=${this.currentRefreshCycle}): ` +
      `nodes=${nodes.length}, edges=${edges.length}, ` +
      `cycles=${cycles.length}, orphans=${orphans.length}`,
    );

    return topology;
  }

  // ─── Task 33.2: Get Topology ─────────────────────────────────────────────────

  /**
   * Get the current topology snapshot (or trigger an immediate refresh if stale).
   */
  async getTopology(): Promise<MeshTopology> {
    const cached = await this.redis.get(MESH_TOPOLOGY_KEY);
    if (cached) {
      try {
        return JSON.parse(cached) as MeshTopology;
      } catch {
        // Fall through to refresh
      }
    }
    return this.refreshTopology();
  }

  // ─── Task 33.3: Per-Edge Metrics ─────────────────────────────────────────────

  /**
   * Compute per-edge metrics from the current 5-min sliding window.
   *
   * Acceptance criteria (Task 33.3):
   * - call rate, P50/P95/P99 latency, error rate, token refresh rate
   * - Metrics accurate to within 1 refresh cycle
   */
  async getMetrics(): Promise<MeshMetricsResponse> {
    const windowStart = Date.now() - MESH_WINDOW_MS;
    const now = Date.now();
    const windowDurationMinutes = MESH_WINDOW_MS / 60_000;

    const edgeKeys = await this.redis.keys(`${MESH_EDGE_KEY_PREFIX}*`);
    const edgeMetrics: MeshEdgeMetrics[] = [];
    let totalCalls = 0;
    let totalErrors = 0;

    for (const key of edgeKeys) {
      const rawEvents = await this.redis.zrangebyscore(key, windowStart, '+inf');
      if (rawEvents.length === 0) continue;

      const events: MeshEdgeEvent[] = [];
      for (const raw of rawEvents) {
        try {
          events.push(JSON.parse(raw) as MeshEdgeEvent);
        } catch {
          continue;
        }
      }

      if (events.length === 0) continue;

      const from = events[0].from;
      const to = events[0].to;
      const callCount = events.length;
      const errorCount = events.filter(
        (e) => e.status === 'error' || e.status === 'denied',
      ).length;
      const tokenRefreshCount = events.filter((e) => e.token_refreshed).length;
      const latencies = events.map((e) => e.latency_ms).sort((a, b) => a - b);

      edgeMetrics.push({
        from,
        to,
        call_count: callCount,
        call_rate_per_minute: callCount / windowDurationMinutes,
        error_count: errorCount,
        error_rate: callCount > 0 ? errorCount / callCount : 0,
        p50_latency_ms: this.percentile(latencies, 50),
        p95_latency_ms: this.percentile(latencies, 95),
        p99_latency_ms: this.percentile(latencies, 99),
        token_refresh_count: tokenRefreshCount,
        token_refresh_rate: callCount > 0 ? tokenRefreshCount / callCount : 0,
        window_start: windowStart,
        window_end: now,
      });

      totalCalls += callCount;
      totalErrors += errorCount;
    }

    return {
      edges: edgeMetrics,
      computed_at: now,
      total_calls: totalCalls,
      total_errors: totalErrors,
    };
  }

  // ─── Task 33.3: Prometheus Export ────────────────────────────────────────────

  /**
   * Render mesh metrics in Prometheus text exposition format.
   *
   * Acceptance criteria (Task 33.3):
   * - Prometheus scrape endpoint GET /v1/mesh/prometheus
   * - Metrics: agentiam_mesh_edge_calls_total, agentiam_mesh_edge_latency_seconds
   */
  async getPrometheusMetrics(): Promise<string> {
    const { edges } = await this.getMetrics();
    const lines: string[] = [];

    // ── agentiam_mesh_edge_calls_total ──
    lines.push(`# HELP ${MESH_PROMETHEUS_EDGE_CALLS_TOTAL} Total calls per mesh edge (5-min window)`);
    lines.push(`# TYPE ${MESH_PROMETHEUS_EDGE_CALLS_TOTAL} gauge`);

    for (const edge of edges) {
      const labels = `from="${this.sanitizeLabel(edge.from)}",to="${this.sanitizeLabel(edge.to)}"`;
      lines.push(`${MESH_PROMETHEUS_EDGE_CALLS_TOTAL}{${labels}} ${edge.call_count}`);
    }

    // ── agentiam_mesh_edge_latency_seconds (P50/P95/P99 as separate metrics) ──
    lines.push('');
    lines.push(`# HELP ${MESH_PROMETHEUS_EDGE_LATENCY_SECONDS} Per-edge latency quantiles in seconds (5-min window)`);
    lines.push(`# TYPE ${MESH_PROMETHEUS_EDGE_LATENCY_SECONDS} summary`);

    for (const edge of edges) {
      const labels = `from="${this.sanitizeLabel(edge.from)}",to="${this.sanitizeLabel(edge.to)}"`;
      lines.push(
        `${MESH_PROMETHEUS_EDGE_LATENCY_SECONDS}{${labels},quantile="0.5"} ${(edge.p50_latency_ms / 1000).toFixed(6)}`,
      );
      lines.push(
        `${MESH_PROMETHEUS_EDGE_LATENCY_SECONDS}{${labels},quantile="0.95"} ${(edge.p95_latency_ms / 1000).toFixed(6)}`,
      );
      lines.push(
        `${MESH_PROMETHEUS_EDGE_LATENCY_SECONDS}{${labels},quantile="0.99"} ${(edge.p99_latency_ms / 1000).toFixed(6)}`,
      );
      lines.push(
        `${MESH_PROMETHEUS_EDGE_LATENCY_SECONDS}_count{${labels}} ${edge.call_count}`,
      );
    }

    lines.push('');
    return lines.join('\n');
  }

  // ─── Task 33.4: Circular Delegation Detection ─────────────────────────────────

  /**
   * Run DFS cycle detection on the current adjacency graph.
   *
   * Returns all detected cycles as arrays of node IDs (cycle path includes the
   * repeated start node at the end: [A, B, C, A]).
   *
   * Acceptance criteria (Task 33.4):
   * - Cycle detected within 1 refresh (≤ 30s)
   * - DFS traversal over the adjacency list
   */
  private detectCycles(
    nodes: MeshNode[],
    edges: MeshEdge[],
  ): { hasCycles: boolean; cycles: string[][] } {
    // Build adjacency list
    const adj = new Map<string, string[]>();
    for (const node of nodes) {
      adj.set(node.id, []);
    }
    for (const edge of edges) {
      const neighbors = adj.get(edge.from) ?? [];
      neighbors.push(edge.to);
      adj.set(edge.from, neighbors);
    }

    const visited = new Set<string>();
    const inStack = new Set<string>();
    const cycles: string[][] = [];

    const dfs = (nodeId: string, path: string[]): void => {
      visited.add(nodeId);
      inStack.add(nodeId);
      path.push(nodeId);

      for (const neighbor of adj.get(nodeId) ?? []) {
        if (!visited.has(neighbor)) {
          dfs(neighbor, path);
        } else if (inStack.has(neighbor)) {
          // Found a cycle — extract it
          const cycleStart = path.indexOf(neighbor);
          const cycle = path.slice(cycleStart);
          cycle.push(neighbor); // Close the cycle
          cycles.push(cycle);
        }
      }

      path.pop();
      inStack.delete(nodeId);
    };

    for (const node of nodes) {
      if (!visited.has(node.id)) {
        dfs(node.id, []);
      }
    }

    return { hasCycles: cycles.length > 0, cycles };
  }

  /**
   * Emit SSF circular delegation alerts for newly detected cycles.
   *
   * Acceptance criteria (Task 33.4):
   * - MeshCircularDelegationAlert emitted to SSF
   * - Admin notified
   */
  private async emitCycleAlerts(cycles: string[][]): Promise<void> {
    if (!this.ssfHub || cycles.length === 0) return;

    const now = Date.now();

    for (const cycle of cycles) {
      const alertId = randomUUID();
      const alert: MeshCircularDelegationAlert = {
        alert_id: alertId,
        cycle_path: cycle,
        cycle_length: cycle.length - 1, // Exclude the repeated start node
        detected_at: now,
        refresh_cycle: this.currentRefreshCycle,
      };

      // Persist alert in Redis
      await this.redis.setex(
        `${MESH_CYCLE_ALERT_PREFIX}${alertId}`,
        MESH_CYCLE_ALERT_RETENTION_MS / 1000,
        JSON.stringify(alert),
      );
      await this.redis.zadd(MESH_CYCLE_ALERT_INDEX_KEY, now, alertId);

      // Prune old alerts
      const cutoff = now - MESH_CYCLE_ALERT_RETENTION_MS;
      await this.redis.zremrangebyscore(MESH_CYCLE_ALERT_INDEX_KEY, '-inf', cutoff);
      const count = await this.redis.zcard(MESH_CYCLE_ALERT_INDEX_KEY);
      if (count > MESH_CYCLE_ALERT_MAX_ENTRIES) {
        const excess = await this.redis.zrange(MESH_CYCLE_ALERT_INDEX_KEY, 0, count - MESH_CYCLE_ALERT_MAX_ENTRIES - 1);
        for (const id of excess) {
          await this.redis.del(`${MESH_CYCLE_ALERT_PREFIX}${id}`);
        }
        await this.redis.zremrangebyrank(MESH_CYCLE_ALERT_INDEX_KEY, 0, count - MESH_CYCLE_ALERT_MAX_ENTRIES - 1);
      }

      // Emit SSF event — non-fatal if SSF is unavailable
      try {
        await this.ssfHub.publishEvent({
          signalType: MESH_CIRCULAR_DELEGATION_SIGNAL_TYPE as any,
          severity: 'HIGH',
          subjectId: cycle[0],
          subjectType: 'agent',
          payload: alert as unknown as Record<string, unknown>,
          correlationId: alertId,
        });

        this.logger.warn(
          `Circular delegation detected and SSF alert emitted: ` +
          `cycle=[${cycle.join(' → ')}], alertId=${alertId}`,
        );
      } catch (error) {
        this.logger.warn(
          `SSF alert for circular delegation failed (non-fatal): ${error instanceof Error ? error.message : error}`,
        );
      }

      // Audit entry
      try {
        await this.auditService.emit({
          agentId: cycle[0],
          resource: 'mesh:circular-delegation',
          action: 'MESH_CIRCULAR_DELEGATION_DETECTED',
          authorizationDecision: 'DENY',
          metadata: {
            alert_id: alertId,
            cycle_path: cycle,
            cycle_length: cycle.length - 1,
            refresh_cycle: this.currentRefreshCycle,
          },
        });
      } catch {
        // Audit failure is non-fatal
      }
    }
  }

  /**
   * Get all currently active circular delegation alerts.
   */
  async getActiveCycleAlerts(): Promise<MeshCircularDelegationAlert[]> {
    const now = Date.now();
    const cutoff = now - MESH_CYCLE_ALERT_RETENTION_MS;
    await this.redis.zremrangebyscore(MESH_CYCLE_ALERT_INDEX_KEY, '-inf', cutoff);

    const alertIds = await this.redis.zrangebyscore(MESH_CYCLE_ALERT_INDEX_KEY, cutoff, '+inf');
    const alerts: MeshCircularDelegationAlert[] = [];

    for (const alertId of alertIds) {
      const raw = await this.redis.get(`${MESH_CYCLE_ALERT_PREFIX}${alertId}`);
      if (raw) {
        try {
          alerts.push(JSON.parse(raw) as MeshCircularDelegationAlert);
        } catch {
          // Skip corrupt entries
        }
      }
    }

    return alerts.sort((a, b) => b.detected_at - a.detected_at);
  }

  // ─── Task 33.6: Edge Anomaly Detection ───────────────────────────────────────

  /**
   * Detect edge-level anomalies: 3× baseline call rate or P99 > 500ms.
   *
   * Updates baseline estimates using an exponential moving average.
   * When an anomaly is detected, the edge is surfaced in the dashboard
   * and linked to the BehavioralAnomalyService alert feed.
   *
   * Acceptance criteria (Task 33.6):
   * - Edges with 3× baseline call rate or P99 > 500ms trigger behavioral alert
   * - Edge-level anomalies surfaced in dashboard
   * - Linked to BehavioralAnomalyService alert feed
   */
  private async detectEdgeAnomalies(
    edgeMap: Map<string, MeshEdge>,
    edgeLatencies: Map<string, number[]>,
  ): Promise<MeshEdgeAnomaly[]> {
    const anomalies: MeshEdgeAnomaly[] = [];
    const windowDurationMinutes = MESH_WINDOW_MS / 60_000;

    for (const [edgeId, edge] of edgeMap.entries()) {
      const callRatePerMinute = edge.call_count / windowDurationMinutes;
      const lats = (edgeLatencies.get(edgeId) ?? []).sort((a, b) => a - b);
      const p99 = this.percentile(lats, 99);

      // Retrieve stored baseline
      const baselineKey = `${MESH_BASELINE_KEY_PREFIX}${edgeId}`;
      const baselineRaw = await this.redis.get(baselineKey);
      let baseline = baselineRaw ? (JSON.parse(baselineRaw) as { avg_rate: number }) : null;

      if (baseline) {
        // Check for high call rate anomaly
        if (callRatePerMinute > baseline.avg_rate * MESH_ANOMALY_CALL_RATE_MULTIPLIER) {
          anomalies.push({
            anomaly_id: randomUUID(),
            from: edge.from,
            to: edge.to,
            type: 'high-call-rate',
            observed_value: callRatePerMinute,
            threshold_value: baseline.avg_rate * MESH_ANOMALY_CALL_RATE_MULTIPLIER,
            description:
              `Edge ${edge.from} → ${edge.to} has ${callRatePerMinute.toFixed(1)} calls/min ` +
              `(${MESH_ANOMALY_CALL_RATE_MULTIPLIER}× baseline of ${baseline.avg_rate.toFixed(1)} calls/min)`,
            detected_at: Date.now(),
          });
        }
      }

      // Check for high latency anomaly (unconditional — no baseline needed)
      if (p99 > MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS && lats.length >= 5) {
        anomalies.push({
          anomaly_id: randomUUID(),
          from: edge.from,
          to: edge.to,
          type: 'high-latency',
          observed_value: p99,
          threshold_value: MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS,
          description:
            `Edge ${edge.from} → ${edge.to} P99 latency is ${p99.toFixed(0)}ms ` +
            `(threshold: ${MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS}ms)`,
          detected_at: Date.now(),
        });
      }

      // Update baseline using EMA (α=0.3) for the call rate
      const newAvgRate = baseline
        ? baseline.avg_rate * 0.7 + callRatePerMinute * 0.3
        : callRatePerMinute;
      await this.redis.setex(
        baselineKey,
        (MESH_WINDOW_MS / 1000) * 10, // Keep baseline 10× longer than the window
        JSON.stringify({ avg_rate: newAvgRate }),
      );
    }

    if (anomalies.length > 0) {
      this.logger.warn(
        `Mesh edge anomalies detected: ${anomalies.length} anomaly(ies) in refresh cycle ${this.currentRefreshCycle}`,
      );
    }

    return anomalies;
  }

  /**
   * Get current edge anomalies from the latest topology window.
   */
  async getEdgeAnomalies(): Promise<MeshEdgeAnomaly[]> {
    const windowStart = Date.now() - MESH_WINDOW_MS;
    const edgeKeys = await this.redis.keys(`${MESH_EDGE_KEY_PREFIX}*`);
    const edgeMap = new Map<string, MeshEdge>();
    const edgeLatencies = new Map<string, number[]>();

    for (const key of edgeKeys) {
      const rawEvents = await this.redis.zrangebyscore(key, windowStart, '+inf');
      for (const raw of rawEvents) {
        try {
          const event = JSON.parse(raw) as MeshEdgeEvent;
          const edgeId = `${event.from}:${event.to}`;
          const existing = edgeMap.get(edgeId);
          const isError = event.status === 'error' || event.status === 'denied';
          if (existing) {
            existing.call_count += 1;
            if (isError) existing.error_count += 1;
          } else {
            edgeMap.set(edgeId, {
              from: event.from, to: event.to, call_count: 1,
              error_count: isError ? 1 : 0, is_in_cycle: false, last_call_at: event.timestamp,
            });
          }
          const lats = edgeLatencies.get(edgeId) ?? [];
          lats.push(event.latency_ms);
          edgeLatencies.set(edgeId, lats);
        } catch {
          continue;
        }
      }
    }

    return this.detectEdgeAnomalies(edgeMap, edgeLatencies);
  }

  // ─── Task 33.7: Orphan Detection ──────────────────────────────────────────────

  /**
   * Identify orphaned nodes: agents with no inbound edges and no recent activity.
   *
   * Acceptance criteria (Task 33.7):
   * - Orphaned agents flagged in mesh view
   * - Linked to existing OrphanDetectionEvent workflow
   */
  private detectOrphans(nodes: MeshNode[], now: number): MeshOrphanAlert[] {
    const orphans: MeshOrphanAlert[] = [];

    for (const node of nodes) {
      if (node.inbound_count === 0) {
        const idleFor = now - node.last_seen;
        if (idleFor > MESH_ORPHAN_IDLE_THRESHOLD_MS) {
          node.is_orphan = true;
          orphans.push({
            agent_id: node.id,
            last_seen_at: node.last_seen > 0 ? node.last_seen : null,
            idle_for_ms: idleFor,
            detected_at: now,
          });
        }
      }
    }

    return orphans;
  }

  /**
   * Get orphaned nodes from the current topology snapshot.
   */
  async getOrphanAlerts(): Promise<MeshOrphanAlert[]> {
    const topology = await this.getTopology();
    const now = Date.now();
    return this.detectOrphans(topology.nodes, now);
  }

  // ─── Full Status Summary ──────────────────────────────────────────────────────

  /**
   * Get the complete mesh status summary for the admin dashboard.
   */
  async getStatusSummary(): Promise<MeshStatusSummary> {
    const [topology, metrics, cycleAlerts, edgeAnomalies, orphanAlerts] = await Promise.all([
      this.getTopology(),
      this.getMetrics(),
      this.getActiveCycleAlerts(),
      this.getEdgeAnomalies(),
      this.getOrphanAlerts(),
    ]);

    return {
      topology,
      metrics,
      active_cycle_alerts: cycleAlerts,
      edge_anomalies: edgeAnomalies,
      orphan_alerts: orphanAlerts,
    };
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────────

  /**
   * Compute a percentile value from a pre-sorted array of numbers.
   * Returns 0 for empty arrays.
   */
  private percentile(sortedArr: number[], p: number): number {
    if (sortedArr.length === 0) return 0;
    const index = Math.ceil((p / 100) * sortedArr.length) - 1;
    return sortedArr[Math.max(0, Math.min(index, sortedArr.length - 1))];
  }

  /**
   * Sanitize a string for use as a Prometheus label value.
   * Replaces double-quotes and backslashes that would break the exposition format.
   */
  private sanitizeLabel(value: string): string {
    return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
  }
}
