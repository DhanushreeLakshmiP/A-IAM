/**
 * AgentIAM Load Test — Token Issuance Throughput
 * Sprint 24 Task 24.5 — Performance Load Testing
 *
 * NFR Target (PRD Section 7): Token issuance throughput
 * > 50,000 tokens/second per cluster.
 *
 * Run: k6 run throughput.js
 * Environment variables:
 *   AGENTIAM_BASE_URL  — AgentIAM API base URL
 *   AGENTIAM_TOKEN     — Admin bearer token
 */

import http from 'k6/http';
import { check } from 'k6';
import { Counter, Rate, Trend } from 'k6/metrics';

const tokenIssued = new Counter('tokens_issued_total');
const tokenErrors = new Counter('token_errors');
const issuanceLatency = new Trend('token_issuance_latency_ms', true);
const successRate = new Rate('token_success_rate');

export const options = {
  // Sustained maximum throughput test: 2x projected production load
  scenarios: {
    constant_throughput: {
      executor: 'constant-arrival-rate',
      rate: 100000,          // 100K requests/sec (2x NFR target of 50K)
      timeUnit: '1s',
      duration: '10m',       // Sustain 2x load for 10 minutes
      preAllocatedVUs: 500,
      maxVUs: 2000,
    },
  },
  thresholds: {
    // NFR-PERF-03: > 50,000 tokens/second (measured at 2x load = 100K TPS)
    'tokens_issued_total': ['count>3000000'],  // 50K/s × 60s minimum over 10min
    'token_success_rate': ['rate>0.999'],
    'token_issuance_latency_ms': ['p(99)<50'],
    'http_req_failed': ['rate<0.001'],
  },
};

const BASE_URL = __ENV.AGENTIAM_BASE_URL || 'http://localhost:3000';

const headers = {
  'Content-Type': 'application/json',
  'Authorization': `Bearer ${__ENV.AGENTIAM_TOKEN || 'test-token'}`,
};

export default function () {
  const start = Date.now();

  // Credential exchange: SVID → OAuth access token (primary token issuance path)
  const res = http.post(
    `${BASE_URL}/v1/credentials/exchange`,
    JSON.stringify({
      agentId: `agent-throughput-${__VU}`,
      audience: 'https://api.example.com',
      ttlSeconds: 3600,
    }),
    { headers },
  );

  const latency = Date.now() - start;
  issuanceLatency.add(latency);

  const ok = check(res, {
    'Token issued (200/201)': (r) => r.status === 200 || r.status === 201,
    'Token body valid': (r) => {
      try {
        const body = JSON.parse(r.body);
        return body.accessToken != null || body.token != null;
      } catch {
        return false;
      }
    },
  });

  if (ok) {
    tokenIssued.add(1);
    successRate.add(1);
  } else {
    tokenErrors.add(1);
    successRate.add(0);
  }
}

export function handleSummary(data) {
  const totalIssued = data.metrics['tokens_issued_total']?.values?.count;
  const duration = 600; // 10 minutes in seconds
  const tps = Math.round(totalIssued / duration);
  const p99 = data.metrics['token_issuance_latency_ms']?.values?.['p(99)'];

  const nfrMet = tps >= 50000;

  const report = {
    testName: 'Token Issuance Throughput',
    nfrTarget: 'NFR-PERF-03: > 50,000 tokens/second per cluster',
    executedAt: new Date().toISOString(),
    testDurationSeconds: duration,
    loadProfile: '2x production (100K TPS target)',
    results: {
      totalTokensIssued: totalIssued,
      avgThroughputTps: tps,
      p99LatencyMs: p99?.toFixed(2),
      successRate: data.metrics['token_success_rate']?.values?.rate,
    },
    nfrMet,
    summary: data,
  };

  return {
    'throughput-report.json': JSON.stringify(report, null, 2),
    stdout: `
NFR-PERF-03 Token Throughput Report (2x Load Test)
===================================================
Total Tokens Issued:  ${totalIssued?.toLocaleString()}
Avg Throughput:       ${tps?.toLocaleString()} TPS  (target: > 50,000 TPS) ${nfrMet ? '✅ PASS' : '❌ FAIL'}
P99 Latency:         ${p99?.toFixed(2)}ms
Success Rate:         ${(data.metrics['token_success_rate']?.values?.rate * 100)?.toFixed(3)}%
Duration:             10 minutes at 2x production load
NFR Status:           ${nfrMet ? '✅ VERIFIED' : '❌ BREACH'}
`,
  };
}
