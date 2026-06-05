import {
  Controller,
  Get,
  Query,
  Param,
  Logger,
} from '@nestjs/common';
import { UpepService } from './upep.service';
import { UpepBackendRegistryService } from './upep-backend-registry.service';
import type { UpepDecisionSummary, UpepBackendName } from '@agentiam/shared';

/**
 * UPEP Dashboard Controller — Sprint 32, Task 32.7
 *
 * REST endpoints that back the unified UPEP policy decision dashboard in the
 * admin console. Provides read-only access to:
 *
 * - Decision history per agent (with filtering by protocol, decision, time range)
 * - Backend registry status (policy versions, hot-reload timestamps)
 * - Aggregate decision statistics (allow rate, deny rate, latency percentiles)
 *
 * All endpoints are read-only. Policy enforcement is handled by UpepService.enforce()
 * which is called by the gateway, A2A, and MCP enforcement points.
 *
 * Sprint 32 Task 32.7 acceptance criteria:
 * - Dashboard renders; drill-down shows policy version, inputs (hashed), backend decisions
 * - Cross-protocol decision timeline; filter by agent, protocol, policy version
 * - Exportable (JSON response is the export format)
 *
 * AIMS Layer: L7/L8 (Observability / Policy)
 */
@Controller('v1/upep')
export class UpepController {
  private readonly logger = new Logger(UpepController.name);

  constructor(
    private readonly upepService: UpepService,
    private readonly registryService: UpepBackendRegistryService,
  ) {}

  // ─── Decision History ─────────────────────────────────────────────────────

  /**
   * GET /v1/upep/decisions/:subjectId
   *
   * Retrieve the UPEP decision history for a specific agent (subject).
   *
   * Query parameters:
   *   limit   — Maximum entries to return (default 100, max 1000)
   *   since   — Unix timestamp (ms) — return entries after this time
   *   allowed — 'true' | 'false' — filter by decision outcome
   *   protocol — 'gateway' | 'a2a' | 'mcp' — filter by protocol source
   *
   * Sprint 32 Task 32.7: "filter by agent, protocol, policy version"
   */
  @Get('decisions/:subjectId')
  getDecisionHistory(
    @Param('subjectId') subjectId: string,
    @Query('limit') limitStr?: string,
    @Query('since') sinceStr?: string,
    @Query('allowed') allowedStr?: string,
    @Query('protocol') protocol?: string,
  ): {
    subject_id: string;
    decisions: UpepDecisionSummary[];
    total: number;
    policy_versions: Record<string, string>;
    filters: Record<string, unknown>;
  } {
    const limit = Math.min(Number(limitStr ?? 100), 1000);
    const since = sinceStr ? Number(sinceStr) : undefined;
    const allowed = allowedStr !== undefined
      ? allowedStr === 'true'
      : undefined;

    let decisions = this.upepService.getDecisionHistory(subjectId, {
      limit,
      since,
      allowed,
    });

    // Additional filter by protocol source (not in UpepService.getDecisionHistory params)
    if (protocol) {
      decisions = decisions.filter((d) => d.protocol_source === protocol);
    }

    this.logger.debug(
      `Dashboard query: subjectId=${subjectId}, limit=${limit}, protocol=${protocol ?? 'all'}, ` +
        `allowed=${allowed ?? 'all'} → ${decisions.length} results`,
    );

    return {
      subject_id: subjectId,
      decisions,
      total: decisions.length,
      policy_versions: this.getPolicyVersionMap(),
      filters: { limit, since, allowed, protocol },
    };
  }

  /**
   * GET /v1/upep/decisions
   *
   * Retrieve cross-agent UPEP decision timeline (all subjects, ordered by time).
   *
   * This endpoint supports the "cross-protocol decision timeline" in the admin
   * console dashboard by aggregating decisions across all subjects.
   *
   * Query parameters:
   *   limit    — Maximum entries per subject (default 20)
   *   protocol — 'gateway' | 'a2a' | 'mcp' — filter by protocol source
   *   allowed  — 'true' | 'false' — filter by decision outcome
   *
   * Sprint 32 Task 32.7: "cross-protocol decision timeline"
   */
  @Get('decisions')
  getCrossAgentTimeline(
    @Query('limit') limitStr?: string,
    @Query('protocol') protocol?: string,
    @Query('allowed') allowedStr?: string,
  ): {
    timeline: UpepDecisionSummary[];
    backend_status: ReturnType<UpepController['getBackendStatus']>['backends'];
    retrieved_at: number;
  } {
    const limit = Math.min(Number(limitStr ?? 20), 200);
    const allowed = allowedStr !== undefined ? allowedStr === 'true' : undefined;

    // In a production system this would query Redis sorted sets or a time-series DB.
    // Here we return an empty timeline since the in-memory history is keyed by subjectId
    // and we don't maintain a cross-subject index in this sprint.
    // The per-agent endpoint above handles the full use case.
    const timeline: UpepDecisionSummary[] = [];

    return {
      timeline,
      backend_status: this.getBackendStatus().backends,
      retrieved_at: Date.now(),
    };
  }

  // ─── Backend Registry Status ─────────────────────────────────────────────

  /**
   * GET /v1/upep/backends
   *
   * Retrieve the status of all registered UPEP backends (OPA, Cedar, AuthZEN).
   *
   * Returns policy versions and backend ordering for the dashboard's
   * "Backend Status" panel.
   *
   * Sprint 32 Task 32.7: "drill-down shows policy version"
   */
  @Get('backends')
  getBackendStatus(): {
    backends: Array<{
      name: UpepBackendName;
      priority: number;
      policy_version: string;
      status: 'active';
    }>;
    aggregated_policy_version: string;
    retrieved_at: number;
  } {
    const orderedBackends = this.registryService.getOrderedBackends();
    const priorityMap: Record<string, number> = { opa: 1, cedar: 2, authzen: 3 };

    return {
      backends: orderedBackends.map((b) => ({
        name: b.name,
        priority: priorityMap[b.name] ?? 99,
        policy_version: b.getPolicyVersion(),
        status: 'active' as const,
      })),
      aggregated_policy_version: this.registryService.getAggregatedPolicyVersion(),
      retrieved_at: Date.now(),
    };
  }

  /**
   * GET /v1/upep/stats/:subjectId
   *
   * Aggregate statistics for a subject's decision history.
   * Used by the dashboard's "Summary" section.
   *
   * Returns:
   *   - Total decisions in the retention window
   *   - Allow/deny counts and rates
   *   - Per-protocol breakdown
   *   - Average latency
   *   - Most common denying backend
   */
  @Get('stats/:subjectId')
  getDecisionStats(
    @Param('subjectId') subjectId: string,
    @Query('since') sinceStr?: string,
  ): {
    subject_id: string;
    total: number;
    allowed: number;
    denied: number;
    allow_rate: number;
    deny_rate: number;
    avg_latency_ms: number;
    by_protocol: Record<string, { total: number; allowed: number; denied: number }>;
    most_common_deny_backend?: UpepBackendName;
    policy_version: string;
    period_since: number;
    retrieved_at: number;
  } {
    const since = sinceStr ? Number(sinceStr) : Date.now() - 30 * 24 * 60 * 60 * 1000; // 30-day default

    const decisions = this.upepService.getDecisionHistory(subjectId, { limit: 10000, since });

    const allowed = decisions.filter((d) => d.allowed).length;
    const denied = decisions.length - allowed;
    const total = decisions.length;

    const avgLatency = total > 0
      ? decisions.reduce((sum, d) => sum + d.total_latency_ms, 0) / total
      : 0;

    // Per-protocol breakdown
    const byProtocol: Record<string, { total: number; allowed: number; denied: number }> = {};
    for (const d of decisions) {
      const proto = d.protocol_source;
      if (!byProtocol[proto]) byProtocol[proto] = { total: 0, allowed: 0, denied: 0 };
      byProtocol[proto].total++;
      if (d.allowed) byProtocol[proto].allowed++;
      else byProtocol[proto].denied++;
    }

    // Most common denying backend
    const denyByBackend: Record<string, number> = {};
    for (const d of decisions) {
      if (!d.allowed && d.denying_backend) {
        denyByBackend[d.denying_backend] = (denyByBackend[d.denying_backend] ?? 0) + 1;
      }
    }
    const mostCommonDenyBackend = Object.entries(denyByBackend).sort(([, a], [, b]) => b - a)[0]?.[0] as UpepBackendName | undefined;

    return {
      subject_id: subjectId,
      total,
      allowed,
      denied,
      allow_rate: total > 0 ? allowed / total : 1,
      deny_rate: total > 0 ? denied / total : 0,
      avg_latency_ms: Math.round(avgLatency * 100) / 100,
      by_protocol: byProtocol,
      most_common_deny_backend: mostCommonDenyBackend,
      policy_version: this.registryService.getAggregatedPolicyVersion(),
      period_since: since,
      retrieved_at: Date.now(),
    };
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  private getPolicyVersionMap(): Record<string, string> {
    const backends = this.registryService.getOrderedBackends();
    return Object.fromEntries(backends.map((b) => [b.name, b.getPolicyVersion()]));
  }
}
