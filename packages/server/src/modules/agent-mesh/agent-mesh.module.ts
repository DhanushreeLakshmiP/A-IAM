import { Module } from '@nestjs/common';
import { AgentMeshService } from './agent-mesh.service';
import { AgentMeshController } from './agent-mesh.controller';
import { AuditModule } from '../audit/audit.module';
import { SsfModule } from '../ssf/ssf.module';

/**
 * Agent Mesh Module — Sprint 33 (Phase 5 — Uber-pattern)
 *
 * Implements the "AI Agent Mesh" topology management capability, completing
 * Phase 5 of the Uber-Pattern Enhancement Plan.
 *
 * Architecture (§Theme 6 — Agent Mesh Management):
 *
 *   ┌─────────────────────────────────────────────────────────────┐
 *   │                    AGENT MESH                               │
 *   │  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
 *   │  │ Edge Events  │  │  Topology    │  │  Cycle Detection │  │
 *   │  │ (A2A +       │  │  Graph (5m   │  │  (DFS + SSF      │  │
 *   │  │  Gateway)    │  │  window)     │  │   alerts)        │  │
 *   │  └──────────────┘  └──────────────┘  └──────────────────┘  │
 *   │  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
 *   │  │ Per-Edge     │  │  Anomaly     │  │  Orphan          │  │
 *   │  │ Metrics      │  │  Detection   │  │  Detection       │  │
 *   │  │ (P50/95/99)  │  │  (3× + 500ms)│  │  (No inbound)    │  │
 *   │  └──────────────┘  └──────────────┘  └──────────────────┘  │
 *   └─────────────────────────────────────────────────────────────┘
 *
 * Components:
 *   - AgentMeshService: Core mesh service (topology, metrics, detection)
 *   - AgentMeshController: REST API (topology, metrics, prometheus, alerts)
 *
 * Integrations:
 *   - AuditModule: Audit logging for cycle alerts and orphan events
 *   - SsfModule: SSF event emission for MeshCircularDelegationAlert (Task 33.4)
 *     Also links edge anomalies to the behavioral anomaly feed via SSF events (Task 33.6)
 *
 * API endpoints registered:
 *   GET  /v1/mesh/topology          — Adjacency list (Task 33.2)
 *   GET  /v1/mesh/metrics           — Per-edge P50/P95/P99 metrics (Task 33.3)
 *   GET  /v1/mesh/prometheus        — Prometheus scrape endpoint (Task 33.3)
 *   GET  /v1/mesh/alerts/cycles     — Circular delegation alerts (Task 33.4)
 *   GET  /v1/mesh/alerts/anomalies  — Edge anomaly alerts (Task 33.6)
 *   GET  /v1/mesh/alerts/orphans    — Orphaned node alerts (Task 33.7)
 *   GET  /v1/mesh/status            — Full dashboard summary
 *   POST /v1/mesh/events            — Internal edge event ingestion (Task 33.1)
 *
 * Sprint 33 Tasks delivered:
 * - 33.1: Edge event instrumentation (emitEdgeEvent)
 * - 33.2: AgentMeshService directed adjacency graph + refreshTopology()
 * - 33.3: getMetrics() + getPrometheusMetrics()
 * - 33.4: detectCycles() + emitCycleAlerts() → SSF
 * - 33.5: AgentMeshVisualization.tsx (D3.js admin console — packages/admin-console)
 * - 33.6: detectEdgeAnomalies() (3× baseline call rate or P99 > 500ms)
 * - 33.7: detectOrphans() + getOrphanAlerts()
 *
 * AIMS Layer: L7 (Observability)
 * Reference: AgentIAM-Uber-Pattern-Enhancement-Plan.md §Theme 6
 */
@Module({
  imports: [
    AuditModule,
    SsfModule,
    // BehavioralAnomalyModule is intentionally NOT imported here to avoid circular dependencies.
    // Edge anomaly alerts are "linked" to the behavioral anomaly feed via SSF events,
    // which BehavioralAnomalyService subscribes to as a standard SSF subscriber (Task 33.6).
  ],
  controllers: [AgentMeshController],
  providers: [AgentMeshService],
  exports: [AgentMeshService],
})
export class AgentMeshModule {}
