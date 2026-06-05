import {
  Controller,
  Get,
  Post,
  Body,
  HttpCode,
  HttpStatus,
  Header,
  Logger,
} from '@nestjs/common';
import { AgentMeshService } from './agent-mesh.service';
import type {
  MeshEdgeEvent,
  MeshTopology,
  MeshMetricsResponse,
  MeshCircularDelegationAlert,
  MeshEdgeAnomaly,
  MeshOrphanAlert,
  MeshStatusSummary,
} from '@agentiam/shared';

/**
 * Agent Mesh Controller — Sprint 33 (Phase 5 — Uber-pattern)
 *
 * REST API endpoints for the Agent Mesh management capability.
 *
 * Endpoints:
 *   GET  /v1/mesh/topology        — Current topology snapshot (adjacency list)
 *   GET  /v1/mesh/metrics         — Per-edge metrics (call rate, P50/P95/P99, error rate)
 *   GET  /v1/mesh/prometheus      — Prometheus scrape endpoint (text/plain)
 *   GET  /v1/mesh/alerts/cycles   — Active circular delegation alerts
 *   GET  /v1/mesh/alerts/anomalies — Edge-level anomalies (Task 33.6)
 *   GET  /v1/mesh/alerts/orphans  — Orphaned node alerts (Task 33.7)
 *   GET  /v1/mesh/status          — Full status summary (dashboard)
 *   POST /v1/mesh/events          — Ingest a mesh edge event (internal use)
 *
 * Sprint 33 Task coverage:
 * - 33.2: GET /v1/mesh/topology
 * - 33.3: GET /v1/mesh/metrics, GET /v1/mesh/prometheus
 * - 33.4: GET /v1/mesh/alerts/cycles
 * - 33.6: GET /v1/mesh/alerts/anomalies
 * - 33.7: GET /v1/mesh/alerts/orphans
 *
 * AIMS Layer: L7 (Observability)
 */
@Controller('v1/mesh')
export class AgentMeshController {
  private readonly logger = new Logger(AgentMeshController.name);

  constructor(private readonly agentMeshService: AgentMeshService) {}

  /**
   * GET /v1/mesh/topology
   *
   * Returns the current 5-min sliding window topology snapshot as a directed
   * adjacency list with node metadata.
   *
   * Acceptance criteria (Task 33.2):
   * - Returns adjacency list of all active edges
   * - Refreshed every 30s
   * - Stale edges expire from the window
   */
  @Get('topology')
  async getTopology(): Promise<MeshTopology> {
    return this.agentMeshService.getTopology();
  }

  /**
   * GET /v1/mesh/metrics
   *
   * Returns per-edge metrics for all edges in the current 5-min window:
   * call rate, P50/P95/P99 latency, error rate, token refresh rate.
   *
   * Acceptance criteria (Task 33.3):
   * - Metrics accurate to within 1 refresh cycle
   * - Prometheus scrape endpoint also available at GET /v1/mesh/prometheus
   */
  @Get('metrics')
  async getMetrics(): Promise<MeshMetricsResponse> {
    return this.agentMeshService.getMetrics();
  }

  /**
   * GET /v1/mesh/prometheus
   *
   * Returns metrics in Prometheus text exposition format (text/plain;version=0.0.4).
   *
   * Metric families:
   *   - agentiam_mesh_edge_calls_total{from,to}                     gauge
   *   - agentiam_mesh_edge_latency_seconds{from,to,quantile}        summary
   *
   * Acceptance criteria (Task 33.3):
   * - Prometheus scrape endpoint GET /v1/mesh/prometheus
   */
  @Get('prometheus')
  @Header('Content-Type', 'text/plain; version=0.0.4; charset=utf-8')
  async getPrometheusMetrics(): Promise<string> {
    return this.agentMeshService.getPrometheusMetrics();
  }

  /**
   * GET /v1/mesh/alerts/cycles
   *
   * Returns all currently active circular delegation alerts.
   * Each alert includes the cycle path, detection timestamp, and refresh cycle.
   *
   * Acceptance criteria (Task 33.4):
   * - Returns MeshCircularDelegationAlert objects
   * - Cycle detected within 1 refresh (≤ 30s)
   */
  @Get('alerts/cycles')
  async getCycleAlerts(): Promise<{
    alerts: MeshCircularDelegationAlert[];
    count: number;
  }> {
    const alerts = await this.agentMeshService.getActiveCycleAlerts();
    return { alerts, count: alerts.length };
  }

  /**
   * GET /v1/mesh/alerts/anomalies
   *
   * Returns edge-level anomalies detected in the current window:
   * - high-call-rate: observed rate > 3× baseline
   * - high-latency: P99 > 500ms
   *
   * Acceptance criteria (Task 33.6):
   * - Edge-level anomalies surfaced in dashboard
   * - Linked to BehavioralAnomalyService alert feed
   */
  @Get('alerts/anomalies')
  async getEdgeAnomalies(): Promise<{
    anomalies: MeshEdgeAnomaly[];
    count: number;
  }> {
    const anomalies = await this.agentMeshService.getEdgeAnomalies();
    return { anomalies, count: anomalies.length };
  }

  /**
   * GET /v1/mesh/alerts/orphans
   *
   * Returns agents detected as orphaned: no inbound edges and no recent
   * activity within the 5-min sliding window.
   *
   * Acceptance criteria (Task 33.7):
   * - Orphaned agents flagged with idle_for_ms and last_seen_at
   * - Linked to existing OrphanDetectionEvent workflow
   */
  @Get('alerts/orphans')
  async getOrphanAlerts(): Promise<{
    orphans: MeshOrphanAlert[];
    count: number;
  }> {
    const orphans = await this.agentMeshService.getOrphanAlerts();
    return { orphans, count: orphans.length };
  }

  /**
   * GET /v1/mesh/status
   *
   * Full mesh status summary — all topology, metrics, and alert data in one
   * response. Suitable for the admin console dashboard initial page load.
   */
  @Get('status')
  async getStatusSummary(): Promise<MeshStatusSummary> {
    return this.agentMeshService.getStatusSummary();
  }

  /**
   * POST /v1/mesh/events
   *
   * Internal endpoint for services to emit mesh edge events directly
   * (supplements the in-process emission from A2AService/GatewayPipelineService).
   *
   * Body: Omit<MeshEdgeEvent, 'event_id'>
   */
  @Post('events')
  @HttpCode(HttpStatus.ACCEPTED)
  async emitEdgeEvent(
    @Body() body: Omit<MeshEdgeEvent, 'event_id'>,
  ): Promise<{ accepted: true }> {
    // Fire-and-forget; do not await to keep response latency minimal
    this.agentMeshService.emitEdgeEvent(body).catch((error) => {
      this.logger.warn(
        `Mesh edge event ingestion failed: ${error instanceof Error ? error.message : error}`,
      );
    });
    return { accepted: true };
  }
}
