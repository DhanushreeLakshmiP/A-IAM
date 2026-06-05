import {
  Injectable,
  Logger,
} from '@nestjs/common';
import type {
  GatewayMetrics,
  PrometheusMetric,
} from '@agentiam/shared';
import { GATEWAY_METRICS_PREFIX } from '@agentiam/shared';

/**
 * Gateway Metrics / Observability Service — Sprint 11, Task 11.6
 *
 * Collects and exposes gateway metrics for Prometheus + Grafana dashboards:
 * - Request volume per agent and route
 * - Latency percentiles (P50, P95, P99)
 * - Error rates
 * - Authentication and authorization failure counts
 * - Rate limit rejections
 * - CIBA escalation counts
 * - Transaction token issuance counts
 *
 * Acceptance Criteria:
 * "Dashboard shows request volume, latency P50/P95/P99, error rates per agent;
 *  alerts configured"
 */
@Injectable()
export class GatewayMetricsService {
  private readonly logger = new Logger(GatewayMetricsService.name);
  private readonly startTime = Date.now();

  // Counters
  private totalRequests = 0;
  private authFailures = 0;
  private authzFailures = 0;
  private rateLimitRejections = 0;
  private cibaEscalations = 0;
  private transactionTokensIssued = 0;

  // Per-dimension counters
  private requestsByStatus: Map<number, number> = new Map();
  private requestsByAgent: Map<string, number> = new Map();
  private requestsByRoute: Map<string, number> = new Map();

  // Latency tracking (circular buffer for percentile calc)
  private readonly latencyBuffer: number[] = [];
  private readonly maxLatencyEntries = 10000;

  constructor() {
    this.logger.log('Gateway Metrics Service initialized');
  }

  /**
   * Record a gateway request.
   */
  recordRequest(
    agentSpiffeId: string,
    route: string,
    statusCode: number,
    latencyMs: number,
  ): void {
    this.totalRequests++;
    this.requestsByStatus.set(statusCode, (this.requestsByStatus.get(statusCode) || 0) + 1);
    this.requestsByAgent.set(agentSpiffeId, (this.requestsByAgent.get(agentSpiffeId) || 0) + 1);
    this.requestsByRoute.set(route, (this.requestsByRoute.get(route) || 0) + 1);

    // Track latency
    if (this.latencyBuffer.length >= this.maxLatencyEntries) {
      this.latencyBuffer.shift();
    }
    this.latencyBuffer.push(latencyMs);
  }

  /**
   * Record an authentication failure.
   */
  recordAuthFailure(agentSpiffeId: string): void {
    this.authFailures++;
  }

  /**
   * Record an authorization failure.
   */
  recordAuthzFailure(agentSpiffeId: string): void {
    this.authzFailures++;
  }

  /**
   * Record a rate limit rejection.
   */
  recordRateLimitRejection(agentSpiffeId: string): void {
    this.rateLimitRejections++;
  }

  /**
   * Record a CIBA escalation.
   */
  recordCibaEscalation(agentSpiffeId: string): void {
    this.cibaEscalations++;
  }

  /**
   * Record a Transaction Token issuance.
   */
  recordTransactionTokenIssued(agentSpiffeId: string): void {
    this.transactionTokensIssued++;
  }

  /**
   * Get a full metrics snapshot.
   */
  getMetrics(): GatewayMetrics {
    const latencyStats = this.calculateLatencyPercentiles();
    const errorCount = (this.requestsByStatus.get(400) || 0) +
      (this.requestsByStatus.get(401) || 0) +
      (this.requestsByStatus.get(403) || 0) +
      (this.requestsByStatus.get(500) || 0);

    return {
      totalRequests: this.totalRequests,
      requestsByStatus: Object.fromEntries(this.requestsByStatus),
      requestsByAgent: Object.fromEntries(this.requestsByAgent),
      requestsByRoute: Object.fromEntries(this.requestsByRoute),
      authFailures: this.authFailures,
      authzFailures: this.authzFailures,
      rateLimitRejections: this.rateLimitRejections,
      cibaEscalations: this.cibaEscalations,
      transactionTokensIssued: this.transactionTokensIssued,
      latency: latencyStats,
      errorRate: this.totalRequests > 0 ? (errorCount / this.totalRequests) * 100 : 0,
      uptimeSeconds: Math.floor((Date.now() - this.startTime) / 1000),
      collectedAt: new Date(),
    };
  }

  /**
   * Get metrics in Prometheus text exposition format.
   */
  getPrometheusMetrics(): string {
    const metrics = this.getMetrics();
    const lines: string[] = [];

    const addMetric = (name: string, help: string, type: string, value: number, labels?: Record<string, string>) => {
      const fullName = `${GATEWAY_METRICS_PREFIX}_${name}`;
      lines.push(`# HELP ${fullName} ${help}`);
      lines.push(`# TYPE ${fullName} ${type}`);
      const labelStr = labels
        ? `{${Object.entries(labels).map(([k, v]) => `${k}="${v}"`).join(',')}}`
        : '';
      lines.push(`${fullName}${labelStr} ${value}`);
    };

    // Total requests
    addMetric('requests_total', 'Total gateway requests processed', 'counter', metrics.totalRequests);

    // Requests by status code
    for (const [status, count] of Object.entries(metrics.requestsByStatus)) {
      addMetric('requests_by_status', 'Requests by HTTP status code', 'counter', count, { status_code: String(status) });
    }

    // Top agents by request count (limit to top 50)
    const topAgents = Object.entries(metrics.requestsByAgent)
      .sort(([, a], [, b]) => b - a)
      .slice(0, 50);
    for (const [agent, count] of topAgents) {
      addMetric('requests_by_agent', 'Requests by agent SPIFFE ID', 'counter', count, { agent_spiffe_id: agent });
    }

    // Auth failures
    addMetric('auth_failures_total', 'Authentication failures', 'counter', metrics.authFailures);
    addMetric('authz_failures_total', 'Authorization failures', 'counter', metrics.authzFailures);
    addMetric('rate_limit_rejections_total', 'Rate limit rejections', 'counter', metrics.rateLimitRejections);
    addMetric('ciba_escalations_total', 'CIBA escalations triggered', 'counter', metrics.cibaEscalations);
    addMetric('transaction_tokens_issued_total', 'Transaction tokens issued', 'counter', metrics.transactionTokensIssued);

    // Latency
    addMetric('request_latency_p50_ms', 'Request latency P50 (milliseconds)', 'gauge', metrics.latency.p50);
    addMetric('request_latency_p95_ms', 'Request latency P95 (milliseconds)', 'gauge', metrics.latency.p95);
    addMetric('request_latency_p99_ms', 'Request latency P99 (milliseconds)', 'gauge', metrics.latency.p99);
    addMetric('request_latency_avg_ms', 'Request latency average (milliseconds)', 'gauge', metrics.latency.avg);

    // Error rate
    addMetric('error_rate_percent', 'Error rate as percentage', 'gauge', metrics.errorRate);

    // Uptime
    addMetric('uptime_seconds', 'Gateway uptime in seconds', 'gauge', metrics.uptimeSeconds);

    return lines.join('\n') + '\n';
  }

  /**
   * Get a structured list of Prometheus metrics.
   */
  getPrometheusMetricsList(): PrometheusMetric[] {
    const metrics = this.getMetrics();
    const result: PrometheusMetric[] = [];

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_requests_total`,
      help: 'Total gateway requests processed',
      type: 'counter',
      value: metrics.totalRequests,
    });

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_auth_failures_total`,
      help: 'Authentication failures',
      type: 'counter',
      value: metrics.authFailures,
    });

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_authz_failures_total`,
      help: 'Authorization failures',
      type: 'counter',
      value: metrics.authzFailures,
    });

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_rate_limit_rejections_total`,
      help: 'Rate limit rejections',
      type: 'counter',
      value: metrics.rateLimitRejections,
    });

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_request_latency_p99_ms`,
      help: 'Request latency P99 (milliseconds)',
      type: 'gauge',
      value: metrics.latency.p99,
    });

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_error_rate_percent`,
      help: 'Error rate percentage',
      type: 'gauge',
      value: metrics.errorRate,
    });

    result.push({
      name: `${GATEWAY_METRICS_PREFIX}_uptime_seconds`,
      help: 'Gateway uptime in seconds',
      type: 'gauge',
      value: metrics.uptimeSeconds,
    });

    return result;
  }

  /**
   * Reset all metrics (for testing).
   */
  resetMetrics(): void {
    this.totalRequests = 0;
    this.authFailures = 0;
    this.authzFailures = 0;
    this.rateLimitRejections = 0;
    this.cibaEscalations = 0;
    this.transactionTokensIssued = 0;
    this.requestsByStatus.clear();
    this.requestsByAgent.clear();
    this.requestsByRoute.clear();
    this.latencyBuffer.length = 0;
    this.logger.log('Gateway metrics reset');
  }

  /**
   * Calculate latency percentiles from the buffer.
   */
  private calculateLatencyPercentiles(): { p50: number; p95: number; p99: number; avg: number } {
    if (this.latencyBuffer.length === 0) {
      return { p50: 0, p95: 0, p99: 0, avg: 0 };
    }

    const sorted = [...this.latencyBuffer].sort((a, b) => a - b);
    const len = sorted.length;

    const percentile = (p: number): number => {
      const index = Math.ceil((p / 100) * len) - 1;
      return sorted[Math.max(0, Math.min(index, len - 1))];
    };

    const sum = sorted.reduce((acc, val) => acc + val, 0);

    return {
      p50: percentile(50),
      p95: percentile(95),
      p99: percentile(99),
      avg: Math.round(sum / len),
    };
  }
}
