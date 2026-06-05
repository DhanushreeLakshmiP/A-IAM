/**
 * Gateway Metrics Service Tests — Sprint 11, Task 11.6
 *
 * Tests covering:
 * - Request volume tracking per agent and route
 * - Latency percentile calculations (P50, P95, P99)
 * - Error rate computation
 * - Prometheus text format export
 * - Counter incrementing for auth failures, CIBA, etc.
 */

import { Test, TestingModule } from '@nestjs/testing';
import { GatewayMetricsService } from './gateway-metrics.service';

describe('GatewayMetricsService', () => {
  let service: GatewayMetricsService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [GatewayMetricsService],
    }).compile();

    service = module.get(GatewayMetricsService);
    service.resetMetrics();
  });

  describe('metrics collection', () => {
    it('should track total requests', () => {
      service.recordRequest('agent-1', '/api/v1/test', 200, 10);
      service.recordRequest('agent-2', '/api/v1/test', 200, 15);
      service.recordRequest('agent-1', '/api/v1/data', 401, 5);

      const metrics = service.getMetrics();
      expect(metrics.totalRequests).toBe(3);
    });

    it('should track requests by status code', () => {
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-1', '/test', 401, 5);
      service.recordRequest('agent-1', '/test', 500, 100);

      const metrics = service.getMetrics();
      expect(metrics.requestsByStatus[200]).toBe(2);
      expect(metrics.requestsByStatus[401]).toBe(1);
      expect(metrics.requestsByStatus[500]).toBe(1);
    });

    it('should track requests by agent', () => {
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-2', '/test', 200, 10);

      const metrics = service.getMetrics();
      expect(metrics.requestsByAgent['agent-1']).toBe(2);
      expect(metrics.requestsByAgent['agent-2']).toBe(1);
    });

    it('should track requests by route', () => {
      service.recordRequest('agent-1', '/api/v1/tools', 200, 10);
      service.recordRequest('agent-1', '/api/v1/data', 200, 10);
      service.recordRequest('agent-1', '/api/v1/tools', 200, 10);

      const metrics = service.getMetrics();
      expect(metrics.requestsByRoute['/api/v1/tools']).toBe(2);
      expect(metrics.requestsByRoute['/api/v1/data']).toBe(1);
    });
  });

  describe('latency percentiles', () => {
    it('should calculate correct percentiles', () => {
      // Add 100 requests with varying latencies
      for (let i = 1; i <= 100; i++) {
        service.recordRequest('agent-1', '/test', 200, i);
      }

      const metrics = service.getMetrics();
      expect(metrics.latency.p50).toBe(50);
      expect(metrics.latency.p95).toBe(95);
      expect(metrics.latency.p99).toBe(99);
      expect(metrics.latency.avg).toBeGreaterThanOrEqual(50);
      expect(metrics.latency.avg).toBeLessThanOrEqual(51);
    });

    it('should handle empty latency buffer', () => {
      const metrics = service.getMetrics();
      expect(metrics.latency.p50).toBe(0);
      expect(metrics.latency.p95).toBe(0);
      expect(metrics.latency.p99).toBe(0);
      expect(metrics.latency.avg).toBe(0);
    });
  });

  describe('error rate', () => {
    it('should compute error rate correctly', () => {
      // 2 successful, 1 error = 33.33%
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-1', '/test', 500, 100);

      const metrics = service.getMetrics();
      expect(metrics.errorRate).toBeCloseTo(33.33, 0);
    });

    it('should be 0 with no errors', () => {
      service.recordRequest('agent-1', '/test', 200, 10);

      const metrics = service.getMetrics();
      expect(metrics.errorRate).toBe(0);
    });
  });

  describe('counter tracking', () => {
    it('should track auth failures', () => {
      service.recordAuthFailure('agent-1');
      service.recordAuthFailure('agent-1');

      const metrics = service.getMetrics();
      expect(metrics.authFailures).toBe(2);
    });

    it('should track authz failures', () => {
      service.recordAuthzFailure('agent-1');

      const metrics = service.getMetrics();
      expect(metrics.authzFailures).toBe(1);
    });

    it('should track rate limit rejections', () => {
      service.recordRateLimitRejection('agent-1');
      service.recordRateLimitRejection('agent-2');

      const metrics = service.getMetrics();
      expect(metrics.rateLimitRejections).toBe(2);
    });

    it('should track CIBA escalations', () => {
      service.recordCibaEscalation('agent-1');

      const metrics = service.getMetrics();
      expect(metrics.cibaEscalations).toBe(1);
    });

    it('should track transaction tokens issued', () => {
      service.recordTransactionTokenIssued('agent-1');
      service.recordTransactionTokenIssued('agent-1');
      service.recordTransactionTokenIssued('agent-1');

      const metrics = service.getMetrics();
      expect(metrics.transactionTokensIssued).toBe(3);
    });
  });

  describe('Prometheus format', () => {
    it('should generate valid Prometheus text exposition format', () => {
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordAuthFailure('agent-1');

      const prometheusText = service.getPrometheusMetrics();

      expect(prometheusText).toContain('# HELP');
      expect(prometheusText).toContain('# TYPE');
      expect(prometheusText).toContain('agentiam_gateway_requests_total');
      expect(prometheusText).toContain('agentiam_gateway_auth_failures_total');
      expect(prometheusText).toContain('agentiam_gateway_request_latency_p99_ms');
      expect(prometheusText).toContain('agentiam_gateway_uptime_seconds');
    });

    it('should include per-agent request counts', () => {
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordRequest('agent-2', '/test', 200, 15);

      const prometheusText = service.getPrometheusMetrics();
      expect(prometheusText).toContain('agent_spiffe_id="agent-1"');
      expect(prometheusText).toContain('agent_spiffe_id="agent-2"');
    });

    it('should return structured metric list', () => {
      service.recordRequest('agent-1', '/test', 200, 10);

      const metrics = service.getPrometheusMetricsList();
      expect(metrics.length).toBeGreaterThan(0);
      expect(metrics[0].name).toContain('agentiam_gateway');
      expect(metrics[0].type).toBeDefined();
    });
  });

  describe('reset', () => {
    it('should reset all metrics', () => {
      service.recordRequest('agent-1', '/test', 200, 10);
      service.recordAuthFailure('agent-1');
      service.recordRateLimitRejection('agent-1');

      service.resetMetrics();

      const metrics = service.getMetrics();
      expect(metrics.totalRequests).toBe(0);
      expect(metrics.authFailures).toBe(0);
      expect(metrics.rateLimitRejections).toBe(0);
    });
  });

  describe('uptime', () => {
    it('should report uptime in seconds', () => {
      const metrics = service.getMetrics();
      expect(metrics.uptimeSeconds).toBeGreaterThanOrEqual(0);
    });
  });
});
