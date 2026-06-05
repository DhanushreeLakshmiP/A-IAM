/**
 * Agent Mesh Circular Delegation Detection E2E Test — Sprint 33, Task 33.4
 *
 * Validates the Agent Mesh Service's circular delegation detection capability.
 *
 * Sprint 33 Acceptance Criteria (Task 33.4):
 *   ✓ Configure A→B→C→A delegation pattern
 *   ✓ MeshCircularDelegationAlert emitted to SSF within 1 refresh cycle (≤ 30s)
 *   ✓ Admin console shows cycle visualization (topology.has_cycles = true)
 *
 * Additional coverage (Sprint 33 Definition of Done):
 *   ✓ Mesh topology graph built from live agent interactions
 *   ✓ Per-edge latency and error metrics in Prometheus format
 *   ✓ Edge-level anomalies and orphaned node detection active
 *
 * This test runs in-process using NestJS Testing module (no external services).
 * Redis is mocked with an in-memory implementation.
 * SSF hub is mocked and call assertions verify SSF event emission.
 */

import { Test, TestingModule } from '@nestjs/testing';
import { AgentMeshService } from '../../packages/server/src/modules/agent-mesh/agent-mesh.service';
import { AuditService } from '../../packages/server/src/modules/audit/audit.service';
import { SsfHubService } from '../../packages/server/src/modules/ssf/ssf-hub.service';
import { REDIS_CLIENT } from '../../packages/server/src/config/redis.module';
import {
  MESH_WINDOW_MS,
  MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS,
  MESH_CIRCULAR_DELEGATION_SIGNAL_TYPE,
  MESH_PROMETHEUS_EDGE_CALLS_TOTAL,
  MESH_PROMETHEUS_EDGE_LATENCY_SECONDS,
} from '../../packages/shared/src';
import type { MeshEdgeEvent, MeshCircularDelegationAlert } from '../../packages/shared/src';

// ─── In-Memory Redis Mock ──────────────────────────────────────────────────────

class InMemoryRedis {
  private readonly store = new Map<string, string>();
  private readonly sortedSets = new Map<string, Array<{ score: number; member: string }>>();

  pipeline() {
    const ops: Array<() => Promise<void>> = [];
    const self = this;
    const pipe = {
      zadd: (key: string, score: number, member: string) => {
        ops.push(async () => { await self.zadd(key, score, member); });
        return pipe;
      },
      expire: (_key: string, _ttl: number) => {
        ops.push(async () => { /* mock — no-op */ });
        return pipe;
      },
      set: (key: string, value: string | number, ..._rest: unknown[]) => {
        ops.push(async () => { self.store.set(key, String(value)); });
        return pipe;
      },
      exec: async () => {
        for (const op of ops) await op();
        return [];
      },
    };
    return pipe;
  }

  async zadd(key: string, score: number, member: string): Promise<void> {
    let ss = this.sortedSets.get(key);
    if (!ss) { ss = []; this.sortedSets.set(key, ss); }
    // Remove existing member with same content
    const idx = ss.findIndex((e) => e.member === member);
    if (idx >= 0) ss.splice(idx, 1);
    ss.push({ score, member });
    ss.sort((a, b) => a.score - b.score);
  }

  async zrangebyscore(key: string, min: number | string, max: number | string): Promise<string[]> {
    const ss = this.sortedSets.get(key);
    if (!ss) return [];
    const lo = min === '-inf' ? -Infinity : Number(min);
    const hi = max === '+inf' ? Infinity : Number(max);
    return ss.filter((e) => e.score >= lo && e.score <= hi).map((e) => e.member);
  }

  async zremrangebyscore(_k: string, _min: string | number, _max: string | number): Promise<number> { return 0; }
  async zremrangebyrank(_k: string, _s: number, _e: number): Promise<number> { return 0; }
  async zcard(key: string): Promise<number> { return this.sortedSets.get(key)?.length ?? 0; }
  async zrange(key: string, start: number, stop: number): Promise<string[]> {
    const ss = this.sortedSets.get(key);
    if (!ss) return [];
    return ss.slice(start, stop + 1).map((e) => e.member);
  }

  async keys(pattern: string): Promise<string[]> {
    const prefix = pattern.endsWith('*') ? pattern.slice(0, -1) : pattern;
    const found = new Set<string>();
    for (const k of this.store.keys()) if (k.startsWith(prefix)) found.add(k);
    for (const k of this.sortedSets.keys()) if (k.startsWith(prefix)) found.add(k);
    return Array.from(found);
  }

  async get(key: string): Promise<string | null> { return this.store.get(key) ?? null; }
  async set(key: string, value: string, ..._rest: unknown[]): Promise<void> { this.store.set(key, value); }
  async setex(key: string, _ttl: number, value: string): Promise<void> { this.store.set(key, value); }
  async expire(_k: string, _t: number): Promise<void> {}
  async del(key: string): Promise<void> { this.store.delete(key); this.sortedSets.delete(key); }
}

// ─── Test Setup ────────────────────────────────────────────────────────────────

describe('Agent Mesh — Circular Detection E2E (Sprint 33)', () => {
  let module: TestingModule;
  let meshService: AgentMeshService;
  let mockSsfHub: { publishEvent: jest.Mock };
  let mockAuditService: { emit: jest.Mock };
  let redis: InMemoryRedis;

  beforeEach(async () => {
    redis = new InMemoryRedis();
    mockSsfHub = { publishEvent: jest.fn().mockResolvedValue({ eventId: 'ssf-test-id' }) };
    mockAuditService = { emit: jest.fn().mockResolvedValue(undefined) };

    module = await Test.createTestingModule({
      providers: [
        AgentMeshService,
        { provide: REDIS_CLIENT, useValue: redis },
        { provide: AuditService, useValue: mockAuditService },
        { provide: SsfHubService, useValue: mockSsfHub },
      ],
    }).compile();

    meshService = module.get<AgentMeshService>(AgentMeshService);

    // Suppress the periodic timer in unit tests
    jest.spyOn(global, 'setInterval').mockImplementation((_fn: unknown, _ms: unknown) => 0 as unknown as NodeJS.Timeout);
  });

  afterEach(async () => {
    await module.close();
    jest.restoreAllMocks();
  });

  // ─── Task 33.1: Edge Event Instrumentation ─────────────────────────────────

  describe('Task 33.1 — Edge event instrumentation', () => {
    it('emits edge events for A2A calls and gateway hops without blocking', async () => {
      const before = Date.now();

      // Simulate A2A event emission
      await meshService.emitEdgeEvent({
        from: 'spiffe://test/a2a-client',
        to:   'spiffe://test/a2a-server',
        latency_ms: 0,
        status: 'success',
        source: 'a2a',
        timestamp: Date.now(),
        token_refreshed: true,
      });

      // Simulate gateway event emission
      await meshService.emitEdgeEvent({
        from: 'spiffe://test/gateway-client',
        to:   '/api/v1/resource',
        latency_ms: 45,
        status: 'success',
        source: 'gateway',
        timestamp: Date.now(),
      });

      const elapsed = Date.now() - before;

      // Both events stored
      const keys = await redis.keys('mesh_edges:*');
      expect(keys).toHaveLength(2);

      // Overhead target: emitEdgeEvent itself should be fast
      // (Note: in unit tests, Redis is in-process; real < 1ms in production with fast Redis)
      expect(elapsed).toBeLessThan(100); // < 100ms in unit test (production < 1ms)
    });

    it('assigns unique event_ids to concurrent events on the same edge', async () => {
      const events = Array.from({ length: 5 }, () =>
        meshService.emitEdgeEvent({
          from: 'agent-concurrent-1', to: 'agent-concurrent-2',
          latency_ms: 10, status: 'success', source: 'a2a', timestamp: Date.now(),
        }),
      );

      await Promise.all(events);

      const raw = await redis.zrangebyscore('mesh_edges:agent-concurrent-1:agent-concurrent-2', '-inf', '+inf');
      const parsed = raw.map((r) => JSON.parse(r));
      const ids = new Set(parsed.map((e: MeshEdgeEvent) => e.event_id));
      expect(ids.size).toBe(5); // All unique
    });
  });

  // ─── Task 33.2: Topology Graph ─────────────────────────────────────────────

  describe('Task 33.2 — Directed adjacency graph', () => {
    it('builds correct topology from live edge events', async () => {
      await meshService.emitEdgeEvent({ from: 'orchestrator', to: 'worker-1', latency_ms: 20, status: 'success', source: 'a2a', timestamp: Date.now() });
      await meshService.emitEdgeEvent({ from: 'orchestrator', to: 'worker-2', latency_ms: 30, status: 'success', source: 'a2a', timestamp: Date.now() });
      await meshService.emitEdgeEvent({ from: 'worker-1', to: 'tool-db', latency_ms: 5, status: 'success', source: 'gateway', timestamp: Date.now() });

      const topology = await meshService.refreshTopology();

      expect(topology.nodes.map((n) => n.id)).toEqual(expect.arrayContaining([
        'orchestrator', 'worker-1', 'worker-2', 'tool-db',
      ]));

      const edgePairs = topology.edges.map((e) => `${e.from}:${e.to}`);
      expect(edgePairs).toContain('orchestrator:worker-1');
      expect(edgePairs).toContain('orchestrator:worker-2');
      expect(edgePairs).toContain('worker-1:tool-db');
    });

    it('returns correct window_ms in topology response', async () => {
      const topology = await meshService.refreshTopology();
      expect(topology.window_ms).toBe(MESH_WINDOW_MS);
      expect(topology.computed_at).toBeGreaterThan(0);
    });

    it('excludes events outside the 5-min sliding window', async () => {
      const stale = Date.now() - MESH_WINDOW_MS - 60_000;
      await meshService.emitEdgeEvent({
        from: 'stale-agent', to: 'stale-target', latency_ms: 10,
        status: 'success', source: 'a2a', timestamp: stale,
      });

      const topology = await meshService.refreshTopology();
      expect(topology.nodes.map((n) => n.id)).not.toContain('stale-agent');
    });
  });

  // ─── Task 33.3: Per-Edge Metrics ────────────────────────────────────────────

  describe('Task 33.3 — Per-edge metrics and Prometheus export', () => {
    it('computes P50/P95/P99 latency from edge events', async () => {
      const latencies = [10, 20, 30, 40, 50, 60, 70, 80, 90, 100];
      for (const lat of latencies) {
        await meshService.emitEdgeEvent({
          from: 'perf-source', to: 'perf-target', latency_ms: lat,
          status: 'success', source: 'a2a', timestamp: Date.now(),
        });
      }

      const { edges } = await meshService.getMetrics();
      const edge = edges.find((e) => e.from === 'perf-source' && e.to === 'perf-target');
      expect(edge).toBeDefined();
      expect(edge!.call_count).toBe(10);
      expect(edge!.p50_latency_ms).toBe(50);   // ceil(50%) of 10 = index 4 = 50ms
      expect(edge!.p99_latency_ms).toBe(100);  // ceil(99%) of 10 = index 9 = 100ms
    });

    it('computes error_rate and token_refresh_rate correctly', async () => {
      // 3 success, 1 error, 2 token refreshed out of 4 total
      for (const [status, refreshed] of [
        ['success', true], ['success', true], ['error', false], ['success', false],
      ] as const) {
        await meshService.emitEdgeEvent({
          from: 'rate-source', to: 'rate-target', latency_ms: 10,
          status, source: 'a2a', timestamp: Date.now(), token_refreshed: refreshed,
        });
      }

      const { edges } = await meshService.getMetrics();
      const edge = edges.find((e) => e.from === 'rate-source' && e.to === 'rate-target');
      expect(edge).toBeDefined();
      expect(edge!.error_rate).toBeCloseTo(0.25, 2);
      expect(edge!.token_refresh_rate).toBe(0.5);
    });

    it('emits Prometheus text with correct metric names and labels', async () => {
      await meshService.emitEdgeEvent({
        from: 'prom-A', to: 'prom-B', latency_ms: 50,
        status: 'success', source: 'gateway', timestamp: Date.now(),
      });

      const output = await meshService.getPrometheusMetrics();

      expect(output).toContain(MESH_PROMETHEUS_EDGE_CALLS_TOTAL);
      expect(output).toContain(MESH_PROMETHEUS_EDGE_LATENCY_SECONDS);
      expect(output).toContain('from="prom-A"');
      expect(output).toContain('to="prom-B"');
      expect(output).toContain('quantile="0.5"');
      expect(output).toContain('quantile="0.95"');
      expect(output).toContain('quantile="0.99"');
    });
  });

  // ─── Task 33.4: Circular Delegation Detection ──────────────────────────────

  describe('Task 33.4 — Circular delegation detection (CORE TEST)', () => {
    it('detects A→B→C→A cycle within one refresh cycle', async () => {
      const now = Date.now();

      // Configure A→B→C→A delegation pattern (acceptance criteria verbatim)
      await meshService.emitEdgeEvent({ from: 'agent-A', to: 'agent-B', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now });
      await meshService.emitEdgeEvent({ from: 'agent-B', to: 'agent-C', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now + 1 });
      await meshService.emitEdgeEvent({ from: 'agent-C', to: 'agent-A', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now + 2 });

      // One refresh cycle
      const topology = await meshService.refreshTopology();

      // Acceptance criteria: cycle detected within 1 refresh
      expect(topology.has_cycles).toBe(true);
    });

    it('emits SSF MeshCircularDelegationAlert on cycle detection', async () => {
      const now = Date.now();
      await meshService.emitEdgeEvent({ from: 'ssf-A', to: 'ssf-B', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now });
      await meshService.emitEdgeEvent({ from: 'ssf-B', to: 'ssf-A', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now + 1 });

      await meshService.refreshTopology();

      // Acceptance criteria: MeshCircularDelegationAlert emitted to SSF
      expect(mockSsfHub.publishEvent).toHaveBeenCalled();
      const call = mockSsfHub.publishEvent.mock.calls[0][0];
      expect(call.signalType).toBe(MESH_CIRCULAR_DELEGATION_SIGNAL_TYPE);
      expect(call.severity).toBe('HIGH');

      // Alert payload contains cycle_path
      const alert = call.payload as MeshCircularDelegationAlert;
      expect(alert.cycle_path).toBeDefined();
      expect(alert.cycle_path.length).toBeGreaterThanOrEqual(3); // At least [A, B, A]
      expect(alert.cycle_length).toBeGreaterThanOrEqual(2);
    });

    it('stores alert in Redis and returns it from getActiveCycleAlerts()', async () => {
      const now = Date.now();
      await meshService.emitEdgeEvent({ from: 'stored-A', to: 'stored-B', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now });
      await meshService.emitEdgeEvent({ from: 'stored-B', to: 'stored-A', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now + 1 });

      await meshService.refreshTopology();

      const alerts = await meshService.getActiveCycleAlerts();
      expect(alerts.length).toBeGreaterThan(0);
      expect(alerts[0]).toMatchObject({
        alert_id: expect.any(String),
        cycle_path: expect.any(Array),
        cycle_length: expect.any(Number),
        detected_at: expect.any(Number),
        refresh_cycle: expect.any(Number),
      });
    });

    it('marks edges in a cycle with is_in_cycle = true', async () => {
      const now = Date.now();
      await meshService.emitEdgeEvent({ from: 'mark-A', to: 'mark-B', latency_ms: 5, status: 'success', source: 'a2a', timestamp: now });
      await meshService.emitEdgeEvent({ from: 'mark-B', to: 'mark-C', latency_ms: 5, status: 'success', source: 'a2a', timestamp: now + 1 });
      await meshService.emitEdgeEvent({ from: 'mark-C', to: 'mark-A', latency_ms: 5, status: 'success', source: 'a2a', timestamp: now + 2 });

      const topology = await meshService.refreshTopology();
      const cycleEdges = topology.edges.filter((e) => e.is_in_cycle);
      expect(cycleEdges.length).toBeGreaterThan(0);
    });

    it('does NOT report cycles in a valid acyclic graph', async () => {
      const now = Date.now();
      // Linear chain: orchestrator → analyzer → summarizer → tool (no cycle)
      await meshService.emitEdgeEvent({ from: 'orchestrator-e2e', to: 'analyzer-e2e', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now });
      await meshService.emitEdgeEvent({ from: 'analyzer-e2e', to: 'summarizer-e2e', latency_ms: 15, status: 'success', source: 'a2a', timestamp: now + 1 });
      await meshService.emitEdgeEvent({ from: 'summarizer-e2e', to: 'tool-e2e', latency_ms: 5, status: 'success', source: 'gateway', timestamp: now + 2 });

      const topology = await meshService.refreshTopology();
      expect(topology.has_cycles).toBe(false);

      // SSF event NOT emitted for acyclic graph
      expect(mockSsfHub.publishEvent).not.toHaveBeenCalled();
    });

    it('audit service logs cycle detection event', async () => {
      const now = Date.now();
      await meshService.emitEdgeEvent({ from: 'audit-A', to: 'audit-B', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now });
      await meshService.emitEdgeEvent({ from: 'audit-B', to: 'audit-A', latency_ms: 10, status: 'success', source: 'a2a', timestamp: now + 1 });

      await meshService.refreshTopology();

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'MESH_CIRCULAR_DELEGATION_DETECTED',
          authorizationDecision: 'DENY',
          metadata: expect.objectContaining({
            cycle_path: expect.any(Array),
          }),
        }),
      );
    });
  });

  // ─── Task 33.6: Edge Anomaly Detection ─────────────────────────────────────

  describe('Task 33.6 — Edge anomaly detection', () => {
    it('detects high-latency anomaly when P99 > 500ms (with ≥ 5 samples)', async () => {
      for (let i = 0; i < 10; i++) {
        await meshService.emitEdgeEvent({
          from: 'slow-src', to: 'slow-dst', latency_ms: 700,
          status: 'success', source: 'gateway', timestamp: Date.now(),
        });
      }

      const anomalies = await meshService.getEdgeAnomalies();
      const latAnomaly = anomalies.find(
        (a) => a.from === 'slow-src' && a.to === 'slow-dst' && a.type === 'high-latency',
      );
      expect(latAnomaly).toBeDefined();
      expect(latAnomaly!.observed_value).toBeGreaterThan(MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS);
      expect(latAnomaly!.threshold_value).toBe(MESH_ANOMALY_P99_LATENCY_THRESHOLD_MS);
    });

    it('does NOT flag edge with P99 < 500ms as high-latency', async () => {
      for (let i = 0; i < 10; i++) {
        await meshService.emitEdgeEvent({
          from: 'fast-src', to: 'fast-dst', latency_ms: 50,
          status: 'success', source: 'a2a', timestamp: Date.now(),
        });
      }

      const anomalies = await meshService.getEdgeAnomalies();
      expect(
        anomalies.find((a) => a.from === 'fast-src' && a.type === 'high-latency'),
      ).toBeUndefined();
    });

    it('requires at least 5 samples before flagging high-latency (avoids false positives)', async () => {
      for (let i = 0; i < 3; i++) {
        await meshService.emitEdgeEvent({
          from: 'sparse-src', to: 'sparse-dst', latency_ms: 900,
          status: 'success', source: 'gateway', timestamp: Date.now(),
        });
      }

      const anomalies = await meshService.getEdgeAnomalies();
      expect(
        anomalies.find((a) => a.from === 'sparse-src' && a.type === 'high-latency'),
      ).toBeUndefined();
    });
  });

  // ─── Task 33.7: Orphan Detection ───────────────────────────────────────────

  describe('Task 33.7 — Orphaned node detection', () => {
    it('does NOT flag a node with inbound calls as orphaned', async () => {
      // source → active-node (active-node has 1 inbound)
      await meshService.emitEdgeEvent({
        from: 'some-source', to: 'active-node', latency_ms: 10,
        status: 'success', source: 'a2a', timestamp: Date.now(),
      });

      const topology = await meshService.refreshTopology();
      const activeNode = topology.nodes.find((n) => n.id === 'active-node');
      expect(activeNode).toBeDefined();
      expect(activeNode!.is_orphan).toBe(false);
    });

    it('topology.orphan_count matches orphaned nodes count', async () => {
      // Only emit outbound calls — no agent receives calls (all potential orphans)
      await meshService.emitEdgeEvent({
        from: 'lone-agent', to: 'external-service', latency_ms: 10,
        status: 'success', source: 'gateway', timestamp: Date.now(),
      });

      const topology = await meshService.refreshTopology();
      const orphanNodes = topology.nodes.filter((n) => n.is_orphan);
      expect(topology.orphan_count).toBe(orphanNodes.length);
    });
  });

  // ─── Status Summary ─────────────────────────────────────────────────────────

  describe('Status summary (admin console)', () => {
    it('getStatusSummary returns all required components', async () => {
      await meshService.emitEdgeEvent({
        from: 'summary-A', to: 'summary-B', latency_ms: 25,
        status: 'success', source: 'a2a', timestamp: Date.now(),
      });
      await meshService.refreshTopology();

      const summary = await meshService.getStatusSummary();

      expect(summary.topology).toBeDefined();
      expect(summary.metrics).toBeDefined();
      expect(summary.active_cycle_alerts).toBeDefined();
      expect(summary.edge_anomalies).toBeDefined();
      expect(summary.orphan_alerts).toBeDefined();
      expect(Array.isArray(summary.topology.nodes)).toBe(true);
      expect(Array.isArray(summary.topology.edges)).toBe(true);
    });
  });
});
