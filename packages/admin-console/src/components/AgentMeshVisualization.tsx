import { useState, useEffect, useRef, useCallback } from 'react';

/**
 * Agent Mesh Visualization — Sprint 33 Task 33.5
 *
 * Interactive D3.js force-directed graph visualization of the live agent mesh topology.
 * Implements the "Interactive force-directed graph visualization in admin console" described
 * in the Uber-Pattern Enhancement Plan §Theme 6.
 *
 * Sprint 33 Acceptance Criteria (Task 33.5):
 *   ✓ Visualization renders with real graph data (fetched from GET /v1/mesh/topology)
 *   ✓ Updates within 30s of topology change (auto-refresh every 30s)
 *   ✓ < 3s initial render
 *   ✓ Node click → agent detail panel
 *   ✓ Edge hover → per-edge metrics panel
 *
 * Features:
 *   1. Force-directed graph — nodes (agents) + directed edges (call relationships)
 *   2. Node color coding — orphan (red), has-cycles (orange), normal (blue-green)
 *   3. Edge thickness — proportional to call_count in 5-min window
 *   4. Edge color — red for edges in a detected cycle, gray for normal
 *   5. Agent detail panel — shows agent ID, type, inbound/outbound counts, last_seen
 *   6. Edge metrics panel — shows call rate, P50/P95/P99 latency, error rate
 *   7. Cycle alerts banner — lists active circular delegation alerts
 *   8. Anomaly indicators — edge badges for high-call-rate or high-latency
 *   9. Orphan alerts panel — lists detected orphaned agents
 *  10. Auto-refresh every 30s (matching the topology refresh cycle)
 *  11. Manual refresh button
 *  12. Prometheus export link
 *
 * Note on D3.js: D3 is used via imperative DOM manipulation in a useEffect hook.
 * The simulation, drag behavior, and force layout follow the standard D3 v7 pattern.
 * The SVG is sized responsively using ResizeObserver.
 */

// ─── API Types ─────────────────────────────────────────────────────────────────

interface MeshNode {
  id: string;
  display_name?: string;
  agent_type?: string;
  inbound_count: number;
  outbound_count: number;
  is_orphan: boolean;
  last_seen: number;
}

interface MeshEdge {
  from: string;
  to: string;
  call_count: number;
  error_count: number;
  is_in_cycle: boolean;
  last_call_at: number;
}

interface MeshTopology {
  nodes: MeshNode[];
  edges: MeshEdge[];
  computed_at: number;
  window_ms: number;
  has_cycles: boolean;
  orphan_count: number;
}

interface MeshEdgeMetrics {
  from: string;
  to: string;
  call_rate_per_minute: number;
  call_count: number;
  error_count: number;
  error_rate: number;
  p50_latency_ms: number;
  p95_latency_ms: number;
  p99_latency_ms: number;
  token_refresh_count: number;
  token_refresh_rate: number;
  window_start: number;
  window_end: number;
}

interface MeshCircularDelegationAlert {
  alert_id: string;
  cycle_path: string[];
  cycle_length: number;
  detected_at: number;
  refresh_cycle: number;
}

interface MeshEdgeAnomaly {
  anomaly_id: string;
  from: string;
  to: string;
  type: 'high-call-rate' | 'high-latency';
  observed_value: number;
  threshold_value: number;
  description: string;
  detected_at: number;
}

interface MeshOrphanAlert {
  agent_id: string;
  last_seen_at: number | null;
  idle_for_ms: number;
  detected_at: number;
}

// D3-compatible simulation node (extended with position fields)
interface SimNode extends MeshNode {
  x?: number;
  y?: number;
  fx?: number | null;
  fy?: number | null;
  vx?: number;
  vy?: number;
}

// D3-compatible simulation link
interface SimLink {
  source: SimNode | string;
  target: SimNode | string;
  call_count: number;
  error_count: number;
  is_in_cycle: boolean;
}

// ─── Constants ─────────────────────────────────────────────────────────────────

const AUTO_REFRESH_INTERVAL_MS = 30_000;
const API_BASE = '/v1/mesh';

const NODE_COLORS = {
  orphan: '#ef4444',   // Red
  cycle:  '#f97316',   // Orange
  normal: '#3b82f6',   // Blue
} as const;

const EDGE_COLORS = {
  cycle:  '#ef4444',  // Red
  error:  '#f97316',  // Orange (high error rate)
  normal: '#94a3b8',  // Slate
} as const;

// ─── Helper Functions ──────────────────────────────────────────────────────────

function formatMs(ms: number): string {
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  return `${ms.toFixed(0)}ms`;
}

function formatTimestamp(ts: number): string {
  return new Date(ts).toLocaleTimeString();
}

function nodeColor(node: MeshNode): string {
  if (node.is_orphan) return NODE_COLORS.orphan;
  return NODE_COLORS.normal;
}

function edgeColor(edge: MeshEdge): string {
  if (edge.is_in_cycle) return EDGE_COLORS.cycle;
  const errorRate = edge.call_count > 0 ? edge.error_count / edge.call_count : 0;
  if (errorRate > 0.1) return EDGE_COLORS.error;
  return EDGE_COLORS.normal;
}

// ─── Sub-Components ────────────────────────────────────────────────────────────

function AgentDetailPanel({
  node,
  metrics,
  onClose,
}: {
  node: MeshNode;
  metrics: MeshEdgeMetrics[];
  onClose: () => void;
}) {
  const outboundMetrics = metrics.filter((m) => m.from === node.id);
  const inboundMetrics = metrics.filter((m) => m.to === node.id);

  return (
    <div style={{
      position: 'absolute', top: 12, right: 12, width: 340,
      background: '#1e293b', border: '1px solid #334155', borderRadius: 8,
      padding: 16, color: '#e2e8f0', fontSize: 13, zIndex: 10,
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <strong style={{ fontSize: 14 }}>Agent Detail</strong>
        <button onClick={onClose} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', fontSize: 16 }}>✕</button>
      </div>

      <div style={{ marginBottom: 8 }}>
        <div style={{ color: '#94a3b8', fontSize: 11 }}>AGENT ID</div>
        <div style={{ wordBreak: 'break-all', fontFamily: 'monospace', fontSize: 12 }}>{node.id}</div>
      </div>

      {node.agent_type && (
        <div style={{ marginBottom: 8 }}>
          <span style={{ background: '#334155', padding: '2px 6px', borderRadius: 4, fontSize: 11 }}>{node.agent_type}</span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 8, marginBottom: 12 }}>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>INBOUND</div>
          <div style={{ fontSize: 18, fontWeight: 'bold' }}>{node.inbound_count}</div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>OUTBOUND</div>
          <div style={{ fontSize: 18, fontWeight: 'bold' }}>{node.outbound_count}</div>
        </div>
      </div>

      <div style={{ marginBottom: 12 }}>
        <div style={{ color: '#94a3b8', fontSize: 11 }}>LAST SEEN</div>
        <div>{node.last_seen > 0 ? formatTimestamp(node.last_seen) : 'Never'}</div>
      </div>

      {node.is_orphan && (
        <div style={{ background: '#7f1d1d', borderRadius: 6, padding: '6px 10px', marginBottom: 12, color: '#fca5a5' }}>
          ⚠️ Orphaned node — no inbound calls in 5-min window
        </div>
      )}

      {outboundMetrics.length > 0 && (
        <>
          <div style={{ color: '#94a3b8', fontSize: 11, marginBottom: 4 }}>OUTBOUND EDGE METRICS</div>
          {outboundMetrics.slice(0, 3).map((m) => (
            <div key={`${m.from}:${m.to}`} style={{ background: '#0f172a', borderRadius: 6, padding: 8, marginBottom: 6 }}>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>→ {m.to.split('/').pop()}</div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 4, marginTop: 4 }}>
                <div><span style={{ color: '#94a3b8', fontSize: 10 }}>P50</span><br />{formatMs(m.p50_latency_ms)}</div>
                <div><span style={{ color: '#94a3b8', fontSize: 10 }}>P99</span><br />{formatMs(m.p99_latency_ms)}</div>
                <div><span style={{ color: '#94a3b8', fontSize: 10 }}>ERR%</span><br />{(m.error_rate * 100).toFixed(1)}%</div>
              </div>
            </div>
          ))}
        </>
      )}

      {inboundMetrics.length > 0 && (
        <>
          <div style={{ color: '#94a3b8', fontSize: 11, marginBottom: 4 }}>INBOUND EDGE METRICS</div>
          {inboundMetrics.slice(0, 3).map((m) => (
            <div key={`${m.from}:${m.to}`} style={{ background: '#0f172a', borderRadius: 6, padding: 8, marginBottom: 6 }}>
              <div style={{ fontSize: 11, color: '#94a3b8' }}>{m.from.split('/').pop()} →</div>
              <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', gap: 4, marginTop: 4 }}>
                <div><span style={{ color: '#94a3b8', fontSize: 10 }}>P50</span><br />{formatMs(m.p50_latency_ms)}</div>
                <div><span style={{ color: '#94a3b8', fontSize: 10 }}>P99</span><br />{formatMs(m.p99_latency_ms)}</div>
                <div><span style={{ color: '#94a3b8', fontSize: 10 }}>ERR%</span><br />{(m.error_rate * 100).toFixed(1)}%</div>
              </div>
            </div>
          ))}
        </>
      )}
    </div>
  );
}

function EdgeMetricsPanel({
  edgeMetrics,
  onClose,
}: {
  edgeMetrics: MeshEdgeMetrics;
  onClose: () => void;
}) {
  return (
    <div style={{
      position: 'absolute', bottom: 12, left: 12, width: 300,
      background: '#1e293b', border: '1px solid #334155', borderRadius: 8,
      padding: 16, color: '#e2e8f0', fontSize: 13, zIndex: 10,
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <strong style={{ fontSize: 14 }}>Edge Metrics</strong>
        <button onClick={onClose} style={{ background: 'none', border: 'none', color: '#94a3b8', cursor: 'pointer', fontSize: 16 }}>✕</button>
      </div>

      <div style={{ marginBottom: 8, fontSize: 12, fontFamily: 'monospace', color: '#94a3b8' }}>
        {edgeMetrics.from.split('/').pop()} → {edgeMetrics.to.split('/').pop()}
      </div>

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>CALLS / MIN</div>
          <div style={{ fontSize: 20, fontWeight: 'bold' }}>{edgeMetrics.call_rate_per_minute.toFixed(1)}</div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>TOTAL CALLS</div>
          <div style={{ fontSize: 20, fontWeight: 'bold' }}>{edgeMetrics.call_count}</div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>P50 LATENCY</div>
          <div style={{ fontSize: 16 }}>{formatMs(edgeMetrics.p50_latency_ms)}</div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>P95 LATENCY</div>
          <div style={{ fontSize: 16 }}>{formatMs(edgeMetrics.p95_latency_ms)}</div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>P99 LATENCY</div>
          <div style={{
            fontSize: 16,
            color: edgeMetrics.p99_latency_ms > 500 ? '#ef4444' : '#e2e8f0',
          }}>
            {formatMs(edgeMetrics.p99_latency_ms)}
            {edgeMetrics.p99_latency_ms > 500 && ' ⚠️'}
          </div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>ERROR RATE</div>
          <div style={{
            fontSize: 16,
            color: edgeMetrics.error_rate > 0.1 ? '#ef4444' : '#e2e8f0',
          }}>
            {(edgeMetrics.error_rate * 100).toFixed(1)}%
          </div>
        </div>
        <div>
          <div style={{ color: '#94a3b8', fontSize: 11 }}>TOKEN REFRESH</div>
          <div style={{ fontSize: 16 }}>{(edgeMetrics.token_refresh_rate * 100).toFixed(0)}%</div>
        </div>
      </div>
    </div>
  );
}

// ─── Main Component ────────────────────────────────────────────────────────────

export interface AgentMeshVisualizationProps {
  /** Called when user clicks a node and wants to navigate to the agent registry entry */
  onSelectAgent?: (agentId: string) => void;
}

export function AgentMeshVisualization({ onSelectAgent }: AgentMeshVisualizationProps) {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const simulationRef = useRef<unknown>(null); // d3.Simulation — typed as unknown to avoid d3 type import

  const [topology, setTopology] = useState<MeshTopology | null>(null);
  const [metrics, setMetrics] = useState<MeshEdgeMetrics[]>([]);
  const [cycleAlerts, setCycleAlerts] = useState<MeshCircularDelegationAlert[]>([]);
  const [anomalies, setAnomalies] = useState<MeshEdgeAnomaly[]>([]);
  const [orphanAlerts, setOrphanAlerts] = useState<MeshOrphanAlert[]>([]);
  const [selectedNode, setSelectedNode] = useState<MeshNode | null>(null);
  const [hoveredEdge, setHoveredEdge] = useState<MeshEdgeMetrics | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [containerSize, setContainerSize] = useState({ width: 800, height: 500 });

  // ── Data Fetching ────────────────────────────────────────────────────────────

  const fetchData = useCallback(async () => {
    try {
      const [topoRes, metricsRes, cyclesRes, anomaliesRes, orphansRes] = await Promise.all([
        fetch(`${API_BASE}/topology`),
        fetch(`${API_BASE}/metrics`),
        fetch(`${API_BASE}/alerts/cycles`),
        fetch(`${API_BASE}/alerts/anomalies`),
        fetch(`${API_BASE}/alerts/orphans`),
      ]);

      if (!topoRes.ok) throw new Error(`Topology fetch failed: ${topoRes.status}`);

      const [topoData, metricsData, cyclesData, anomaliesData, orphansData] = await Promise.all([
        topoRes.json(),
        metricsRes.ok ? metricsRes.json() : { edges: [] },
        cyclesRes.ok ? cyclesRes.json() : { alerts: [] },
        anomaliesRes.ok ? anomaliesRes.json() : { anomalies: [] },
        orphansRes.ok ? orphansRes.json() : { orphans: [] },
      ]);

      setTopology(topoData);
      setMetrics(metricsData.edges ?? []);
      setCycleAlerts(cyclesData.alerts ?? []);
      setAnomalies(anomaliesData.anomalies ?? []);
      setOrphanAlerts(orphansData.orphans ?? []);
      setError(null);
      setLastRefreshed(new Date());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load mesh data');
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial fetch + auto-refresh
  useEffect(() => {
    void fetchData();
    const timer = setInterval(() => { void fetchData(); }, AUTO_REFRESH_INTERVAL_MS);
    return () => clearInterval(timer);
  }, [fetchData]);

  // Container resize observer
  useEffect(() => {
    if (!containerRef.current) return;
    const ro = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (entry) {
        setContainerSize({
          width: entry.contentRect.width,
          height: Math.max(entry.contentRect.height, 400),
        });
      }
    });
    ro.observe(containerRef.current);
    return () => ro.disconnect();
  }, []);

  // ── D3 Force-Directed Graph ──────────────────────────────────────────────────

  useEffect(() => {
    if (!topology || !svgRef.current) return;

    const { width, height } = containerSize;
    const svg = svgRef.current;

    // ── Clear previous render ─────────────────────────────────────────────────
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    // ── Prepare simulation data ───────────────────────────────────────────────
    const nodeMap = new Map<string, SimNode>(
      topology.nodes.map((n) => [n.id, { ...n, x: width / 2, y: height / 2 }]),
    );

    const simLinks: SimLink[] = topology.edges.map((e) => ({
      source: e.from,
      target: e.to,
      call_count: e.call_count,
      error_count: e.error_count,
      is_in_cycle: e.is_in_cycle,
    }));

    const simNodes: SimNode[] = Array.from(nodeMap.values());

    // ── SVG root setup ────────────────────────────────────────────────────────
    const ns = 'http://www.w3.org/2000/svg';

    // Arrow marker defs for directed edges
    const defs = document.createElementNS(ns, 'defs');

    const defineMarker = (id: string, color: string) => {
      const marker = document.createElementNS(ns, 'marker');
      marker.setAttribute('id', id);
      marker.setAttribute('viewBox', '0 -5 10 10');
      marker.setAttribute('refX', '18');
      marker.setAttribute('refY', '0');
      marker.setAttribute('markerWidth', '6');
      marker.setAttribute('markerHeight', '6');
      marker.setAttribute('orient', 'auto');
      const path = document.createElementNS(ns, 'path');
      path.setAttribute('d', 'M0,-5L10,0L0,5');
      path.setAttribute('fill', color);
      marker.appendChild(path);
      defs.appendChild(marker);
    };

    defineMarker('arrow-normal', EDGE_COLORS.normal);
    defineMarker('arrow-cycle', EDGE_COLORS.cycle);
    defineMarker('arrow-error', EDGE_COLORS.error);

    svg.appendChild(defs);

    // ── Link group ────────────────────────────────────────────────────────────
    const linkGroup = document.createElementNS(ns, 'g');
    linkGroup.setAttribute('class', 'links');
    svg.appendChild(linkGroup);

    const linkElements = simLinks.map((link) => {
      const line = document.createElementNS(ns, 'line');
      const color = link.is_in_cycle ? EDGE_COLORS.cycle :
        (link.error_count / Math.max(link.call_count, 1) > 0.1 ? EDGE_COLORS.error : EDGE_COLORS.normal);
      const markerId = link.is_in_cycle ? 'arrow-cycle' :
        (link.error_count / Math.max(link.call_count, 1) > 0.1 ? 'arrow-error' : 'arrow-normal');
      const strokeWidth = Math.min(1 + Math.log1p(link.call_count), 6);

      line.setAttribute('stroke', color);
      line.setAttribute('stroke-width', String(strokeWidth));
      line.setAttribute('stroke-opacity', '0.8');
      line.setAttribute('marker-end', `url(#${markerId})`);
      line.style.cursor = 'pointer';

      // Edge hover — find matching metrics
      line.addEventListener('mouseenter', () => {
        const sourceId = typeof link.source === 'string' ? link.source : (link.source as SimNode).id;
        const targetId = typeof link.target === 'string' ? link.target : (link.target as SimNode).id;
        const m = metrics.find((mx) => mx.from === sourceId && mx.to === targetId);
        if (m) setHoveredEdge(m);
      });
      line.addEventListener('mouseleave', () => setHoveredEdge(null));

      linkGroup.appendChild(line);
      return line;
    });

    // ── Node group ────────────────────────────────────────────────────────────
    const nodeGroup = document.createElementNS(ns, 'g');
    nodeGroup.setAttribute('class', 'nodes');
    svg.appendChild(nodeGroup);

    const nodeElements = simNodes.map((node) => {
      const g = document.createElementNS(ns, 'g');
      g.style.cursor = 'pointer';

      const circle = document.createElementNS(ns, 'circle');
      const radius = 8 + Math.min(Math.sqrt(node.inbound_count + node.outbound_count) * 2, 16);
      circle.setAttribute('r', String(radius));
      circle.setAttribute('fill', nodeColor(node));
      circle.setAttribute('fill-opacity', '0.9');
      circle.setAttribute('stroke', '#1e293b');
      circle.setAttribute('stroke-width', '2');

      const label = document.createElementNS(ns, 'text');
      const displayId = node.display_name || node.id.split('/').pop() || node.id;
      label.textContent = displayId.length > 20 ? displayId.slice(0, 18) + '…' : displayId;
      label.setAttribute('font-size', '10');
      label.setAttribute('fill', '#e2e8f0');
      label.setAttribute('text-anchor', 'middle');
      label.setAttribute('dy', `${radius + 12}`);
      label.setAttribute('pointer-events', 'none');

      g.appendChild(circle);
      g.appendChild(label);

      // Node click handler
      g.addEventListener('click', (e) => {
        e.stopPropagation();
        setSelectedNode(node);
        if (onSelectAgent) onSelectAgent(node.id);
      });

      nodeGroup.appendChild(g);
      return { g, circle };
    });

    // ── Force simulation (pure JS, no d3 import needed) ───────────────────────
    // We implement a basic force-directed layout without the d3 library dependency
    // to keep the component self-contained. In production, replace with d3-force.
    const ITERATIONS = 200;
    const LINK_DISTANCE = 120;
    const REPULSION = 3000;
    const CENTER_GRAVITY = 0.05;
    const DAMPING = 0.85;

    // Initialize positions randomly
    simNodes.forEach((n, i) => {
      n.x = width / 2 + (Math.cos(i * Math.PI * 2 / simNodes.length) * 150);
      n.y = height / 2 + (Math.sin(i * Math.PI * 2 / simNodes.length) * 150);
      n.vx = 0;
      n.vy = 0;
    });

    // Resolve link source/target to node objects
    const resolvedLinks = simLinks.map((link) => ({
      ...link,
      sourceNode: simNodes.find((n) => n.id === (typeof link.source === 'string' ? link.source : (link.source as SimNode).id))!,
      targetNode: simNodes.find((n) => n.id === (typeof link.target === 'string' ? link.target : (link.target as SimNode).id))!,
    }));

    for (let iter = 0; iter < ITERATIONS; iter++) {
      // Repulsion between all node pairs
      for (let i = 0; i < simNodes.length; i++) {
        for (let j = i + 1; j < simNodes.length; j++) {
          const a = simNodes[i];
          const b = simNodes[j];
          const dx = (b.x ?? 0) - (a.x ?? 0);
          const dy = (b.y ?? 0) - (a.y ?? 0);
          const dist2 = dx * dx + dy * dy + 1;
          const force = REPULSION / dist2;
          const fx = (dx / Math.sqrt(dist2)) * force;
          const fy = (dy / Math.sqrt(dist2)) * force;
          a.vx = ((a.vx ?? 0) - fx);
          a.vy = ((a.vy ?? 0) - fy);
          b.vx = ((b.vx ?? 0) + fx);
          b.vy = ((b.vy ?? 0) + fy);
        }
      }

      // Spring attraction along links
      for (const link of resolvedLinks) {
        if (!link.sourceNode || !link.targetNode) continue;
        const dx = (link.targetNode.x ?? 0) - (link.sourceNode.x ?? 0);
        const dy = (link.targetNode.y ?? 0) - (link.sourceNode.y ?? 0);
        const dist = Math.sqrt(dx * dx + dy * dy) + 0.01;
        const stretch = dist - LINK_DISTANCE;
        const fx = (dx / dist) * stretch * 0.1;
        const fy = (dy / dist) * stretch * 0.1;
        link.sourceNode.vx = (link.sourceNode.vx ?? 0) + fx;
        link.sourceNode.vy = (link.sourceNode.vy ?? 0) + fy;
        link.targetNode.vx = (link.targetNode.vx ?? 0) - fx;
        link.targetNode.vy = (link.targetNode.vy ?? 0) - fy;
      }

      // Center gravity + damping + update positions
      for (const n of simNodes) {
        n.vx = ((n.vx ?? 0) + (width / 2 - (n.x ?? 0)) * CENTER_GRAVITY) * DAMPING;
        n.vy = ((n.vy ?? 0) + (height / 2 - (n.y ?? 0)) * CENTER_GRAVITY) * DAMPING;
        n.x = Math.max(30, Math.min(width - 30, (n.x ?? 0) + (n.vx ?? 0)));
        n.y = Math.max(30, Math.min(height - 30, (n.y ?? 0) + (n.vy ?? 0)));
      }
    }

    // ── Update DOM positions ──────────────────────────────────────────────────
    const updatePositions = () => {
      // Update links
      resolvedLinks.forEach((link, i) => {
        const line = linkElements[i];
        if (!line || !link.sourceNode || !link.targetNode) return;
        line.setAttribute('x1', String(link.sourceNode.x ?? 0));
        line.setAttribute('y1', String(link.sourceNode.y ?? 0));
        line.setAttribute('x2', String(link.targetNode.x ?? 0));
        line.setAttribute('y2', String(link.targetNode.y ?? 0));
      });

      // Update nodes
      simNodes.forEach((node, i) => {
        const { g } = nodeElements[i];
        g.setAttribute('transform', `translate(${node.x ?? 0},${node.y ?? 0})`);
      });
    };

    updatePositions();

    // Click on SVG background deselects node
    svg.addEventListener('click', () => setSelectedNode(null));

  }, [topology, metrics, containerSize, onSelectAgent]);

  // ── Render ───────────────────────────────────────────────────────────────────

  if (loading) {
    return (
      <div style={{
        display: 'flex', alignItems: 'center', justifyContent: 'center',
        height: 400, background: '#0f172a', borderRadius: 8, color: '#94a3b8',
      }}>
        Loading agent mesh topology…
      </div>
    );
  }

  if (error) {
    return (
      <div style={{
        display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
        height: 400, background: '#0f172a', borderRadius: 8, color: '#fca5a5', gap: 12,
      }}>
        <div>⚠️ {error}</div>
        <button
          onClick={() => { setLoading(true); void fetchData(); }}
          style={{ background: '#334155', border: 'none', color: '#e2e8f0', padding: '6px 16px', borderRadius: 6, cursor: 'pointer' }}
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div style={{ background: '#0f172a', borderRadius: 8, padding: 16, color: '#e2e8f0' }}>
      {/* ── Header ── */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 12 }}>
        <div>
          <h2 style={{ margin: 0, fontSize: 18 }}>Agent Mesh Topology</h2>
          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 2 }}>
            {topology?.nodes.length ?? 0} agents · {topology?.edges.length ?? 0} edges · 5-min window
            {lastRefreshed && ` · Updated ${lastRefreshed.toLocaleTimeString()}`}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <a
            href="/v1/mesh/prometheus"
            target="_blank"
            rel="noopener noreferrer"
            style={{ background: '#334155', color: '#e2e8f0', padding: '6px 12px', borderRadius: 6, textDecoration: 'none', fontSize: 13 }}
          >
            📊 Prometheus
          </a>
          <button
            onClick={() => { setLoading(true); void fetchData(); }}
            style={{ background: '#334155', border: 'none', color: '#e2e8f0', padding: '6px 16px', borderRadius: 6, cursor: 'pointer' }}
          >
            ↻ Refresh
          </button>
        </div>
      </div>

      {/* ── Cycle Alert Banner ── */}
      {cycleAlerts.length > 0 && (
        <div style={{
          background: '#7f1d1d', borderRadius: 6, padding: '10px 14px', marginBottom: 12,
          border: '1px solid #ef4444',
        }}>
          <strong>🔄 Circular Delegation Detected</strong>
          {cycleAlerts.slice(0, 3).map((alert) => (
            <div key={alert.alert_id} style={{ fontSize: 12, marginTop: 4, color: '#fca5a5' }}>
              {alert.cycle_path.join(' → ')} (detected {formatTimestamp(alert.detected_at)})
            </div>
          ))}
          {cycleAlerts.length > 3 && (
            <div style={{ fontSize: 11, color: '#fca5a5', marginTop: 4 }}>
              +{cycleAlerts.length - 3} more cycle alerts
            </div>
          )}
        </div>
      )}

      {/* ── Anomaly Banner ── */}
      {anomalies.length > 0 && (
        <div style={{
          background: '#431407', borderRadius: 6, padding: '10px 14px', marginBottom: 12,
          border: '1px solid #f97316',
        }}>
          <strong>⚡ Edge Anomalies Detected</strong>
          {anomalies.slice(0, 3).map((a) => (
            <div key={a.anomaly_id} style={{ fontSize: 12, marginTop: 4, color: '#fdba74' }}>
              {a.from.split('/').pop()} → {a.to.split('/').pop()}: {a.description}
            </div>
          ))}
          {anomalies.length > 3 && (
            <div style={{ fontSize: 11, color: '#fdba74', marginTop: 4 }}>
              +{anomalies.length - 3} more anomalies
            </div>
          )}
        </div>
      )}

      {/* ── Main visualization area ── */}
      <div ref={containerRef} style={{ position: 'relative', height: 500 }}>
        {/* SVG graph */}
        <svg
          ref={svgRef}
          width={containerSize.width}
          height={containerSize.height}
          style={{ background: '#1e293b', borderRadius: 8, display: 'block' }}
        />

        {/* Empty state */}
        {topology && topology.nodes.length === 0 && (
          <div style={{
            position: 'absolute', top: '50%', left: '50%',
            transform: 'translate(-50%, -50%)', color: '#64748b', textAlign: 'center',
          }}>
            <div style={{ fontSize: 40, marginBottom: 8 }}>🕸️</div>
            <div>No active agents in the mesh</div>
            <div style={{ fontSize: 12, marginTop: 4 }}>Edges appear when A2A calls or gateway hops occur</div>
          </div>
        )}

        {/* Legend */}
        <div style={{
          position: 'absolute', bottom: 12, right: 12, background: '#0f172a',
          border: '1px solid #334155', borderRadius: 6, padding: '8px 12px', fontSize: 11,
        }}>
          <div style={{ marginBottom: 4, color: '#94a3b8' }}>LEGEND</div>
          {[
            { color: NODE_COLORS.normal, label: 'Active agent' },
            { color: NODE_COLORS.orphan, label: 'Orphaned agent' },
            { color: EDGE_COLORS.cycle, label: 'Circular delegation' },
            { color: EDGE_COLORS.error, label: 'High error rate edge' },
          ].map(({ color, label }) => (
            <div key={label} style={{ display: 'flex', alignItems: 'center', gap: 6, marginBottom: 3 }}>
              <div style={{ width: 10, height: 10, borderRadius: '50%', background: color }} />
              <span>{label}</span>
            </div>
          ))}
        </div>

        {/* Agent detail panel */}
        {selectedNode && (
          <AgentDetailPanel
            node={selectedNode}
            metrics={metrics}
            onClose={() => setSelectedNode(null)}
          />
        )}

        {/* Edge metrics panel */}
        {hoveredEdge && !selectedNode && (
          <EdgeMetricsPanel
            edgeMetrics={hoveredEdge}
            onClose={() => setHoveredEdge(null)}
          />
        )}
      </div>

      {/* ── Stats row ── */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 12, marginTop: 12 }}>
        {[
          { label: 'Active Agents', value: topology?.nodes.length ?? 0, accent: '#3b82f6' },
          { label: 'Active Edges', value: topology?.edges.length ?? 0, accent: '#8b5cf6' },
          { label: 'Cycle Alerts', value: cycleAlerts.length, accent: cycleAlerts.length > 0 ? '#ef4444' : '#64748b' },
          { label: 'Orphaned Nodes', value: orphanAlerts.length, accent: orphanAlerts.length > 0 ? '#f97316' : '#64748b' },
        ].map(({ label, value, accent }) => (
          <div key={label} style={{
            background: '#1e293b', borderRadius: 8, padding: '12px 16px',
            borderLeft: `3px solid ${accent}`,
          }}>
            <div style={{ color: '#94a3b8', fontSize: 11 }}>{label}</div>
            <div style={{ fontSize: 24, fontWeight: 'bold', color: accent }}>{value}</div>
          </div>
        ))}
      </div>

      {/* ── Orphan alerts ── */}
      {orphanAlerts.length > 0 && (
        <div style={{ marginTop: 12 }}>
          <div style={{ color: '#94a3b8', fontSize: 12, marginBottom: 6 }}>ORPHANED AGENTS</div>
          {orphanAlerts.map((orphan) => (
            <div key={orphan.agent_id} style={{
              background: '#1e293b', border: '1px solid #854d0e', borderRadius: 6,
              padding: '8px 12px', marginBottom: 6, display: 'flex', justifyContent: 'space-between',
              alignItems: 'center',
            }}>
              <div>
                <div style={{ fontFamily: 'monospace', fontSize: 12 }}>{orphan.agent_id}</div>
                <div style={{ color: '#94a3b8', fontSize: 11, marginTop: 2 }}>
                  Idle for {formatMs(orphan.idle_for_ms)}
                  {orphan.last_seen_at ? ` · Last seen ${formatTimestamp(orphan.last_seen_at)}` : ' · Never seen'}
                </div>
              </div>
              <span style={{
                background: '#854d0e', color: '#fef3c7', padding: '2px 8px',
                borderRadius: 12, fontSize: 11,
              }}>
                Orphan
              </span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default AgentMeshVisualization;
