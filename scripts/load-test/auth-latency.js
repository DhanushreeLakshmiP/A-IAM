/**
 * AgentIAM Load Test — Authentication Decision Latency
 * Sprint 24 Task 24.5 — Performance Load Testing
 *
 * NFR Target (PRD Section 7): Authentication decision latency
 * (WPT validation + policy eval) < 50ms at P99 for 10,000 concurrent sessions.
 *
 * Run: k6 run auth-latency.js
 * Environment variables:
 *   AGENTIAM_BASE_URL  — AgentIAM API base URL (default: http://localhost:3000)
 *   AGENTIAM_TOKEN     — Admin bearer token for test setup
 *   TEST_AGENT_ID      — Pre-registered test agent ID
 *   TEST_WPT           — Pre-generated WIMSE Proof Token for the test agent
 *
 * Prerequisites:
 *   1. Register a test agent and pre-generate a WPT
 *   2. Set environment variables above
 *   3. Install k6: https://k6.io/docs/getting-started/installation/
 */

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Counter, Rate } from 'k6/metrics';

// Custom metrics
const authLatency = new Trend('auth_decision_latency_ms', true);
const authErrors = new Counter('auth_errors');
const authSuccess = new Rate('auth_success_rate');

// Test configuration
export const options = {
  // Ramp up to 10,000 concurrent virtual users (10,000 concurrent sessions)
  stages: [
    { duration: '2m', target: 1000 },   // Warm up to 1K
    { duration: '3m', target: 5000 },   // Scale to 5K
    { duration: '5m', target: 10000 },  // Peak: 10K concurrent (NFR target)
    { duration: '5m', target: 10000 },  // Sustain peak for 5 minutes
    { duration: '2m', target: 0 },      // Ramp down
  ],
  thresholds: {
    // NFR-PERF-01: < 50ms at P99
    'auth_decision_latency_ms{type:wpt}': ['p(99)<50'],
    'auth_decision_latency_ms{type:policy}': ['p(99)<50'],
    // Overall auth success rate must be > 99.9%
    'auth_success_rate': ['rate>0.999'],
    // HTTP error rate < 0.1%
    'http_req_failed': ['rate<0.001'],
  },
};

const BASE_URL = __ENV.AGENTIAM_BASE_URL || 'http://localhost:3000';
const WPT = __ENV.TEST_WPT || 'eyJhbGciOiJFUzI1NiIsInR5cCI6IldQVCJ9.test';

const headers = {
  'Content-Type': 'application/json',
  'Authorization': `WPT ${WPT}`,
  'X-Agent-ID': __ENV.TEST_AGENT_ID || 'agent-test-01',
};

export default function () {
  // Test 1: WPT verification endpoint (AIMS Layer 5)
  const wptStart = Date.now();
  const wptRes = http.post(
    `${BASE_URL}/v1/wpt/verify`,
    JSON.stringify({
      token: WPT,
      audience: 'https://api.example.com',
    }),
    { headers, tags: { type: 'wpt' } },
  );
  const wptLatency = Date.now() - wptStart;
  authLatency.add(wptLatency, { type: 'wpt' });

  const wptOk = check(wptRes, {
    'WPT verify status 200': (r) => r.status === 200,
    'WPT verify < 50ms': () => wptLatency < 50,
    'WPT response has valid claim': (r) => {
      if (r.status !== 200) return false;
      try {
        const body = JSON.parse(r.body);
        return body.valid === true && body.agentId != null;
      } catch {
        return false;
      }
    },
  });

  if (!wptOk) authErrors.add(1);
  authSuccess.add(wptRes.status === 200 ? 1 : 0);

  // Test 2: Policy evaluation endpoint (AIMS Layer 6/8)
  const policyStart = Date.now();
  const policyRes = http.post(
    `${BASE_URL}/v1/policy/evaluate`,
    JSON.stringify({
      agentId: __ENV.TEST_AGENT_ID || 'agent-test-01',
      resource: 'invoices',
      action: 'read',
      context: { tenantId: 'tenant-test-01' },
    }),
    { headers, tags: { type: 'policy' } },
  );
  const policyLatency = Date.now() - policyStart;
  authLatency.add(policyLatency, { type: 'policy' });

  check(policyRes, {
    'Policy eval status 200': (r) => r.status === 200,
    'Policy eval < 50ms': () => policyLatency < 50,
    'Policy eval has decision': (r) => {
      if (r.status !== 200) return false;
      try {
        const body = JSON.parse(r.body);
        return body.decision === 'ALLOW' || body.decision === 'DENY';
      } catch {
        return false;
      }
    },
  });

  sleep(0.1); // 100ms think time between requests
}

export function handleSummary(data) {
  const p99Auth = data.metrics['auth_decision_latency_ms{type:wpt}']?.values?.['p(99)'];
  const p99Policy = data.metrics['auth_decision_latency_ms{type:policy}']?.values?.['p(99)'];

  const report = {
    testName: 'Authentication Decision Latency',
    nfrTarget: 'NFR-PERF-01: < 50ms P99',
    executedAt: new Date().toISOString(),
    results: {
      wptVerificationP99Ms: p99Auth?.toFixed(2),
      policyEvalP99Ms: p99Policy?.toFixed(2),
      authSuccessRate: data.metrics['auth_success_rate']?.values?.rate,
      httpErrorRate: data.metrics['http_req_failed']?.values?.rate,
      peakVirtualUsers: 10000,
    },
    nfrMet: p99Auth < 50 && p99Policy < 50,
    summary: data,
  };

  return {
    'auth-latency-report.json': JSON.stringify(report, null, 2),
    stdout: `
NFR-PERF-01 Authentication Latency Report
==========================================
WPT Verification P99:  ${p99Auth?.toFixed(2)}ms  (target: < 50ms) ${p99Auth < 50 ? '✅ PASS' : '❌ FAIL'}
Policy Eval P99:       ${p99Policy?.toFixed(2)}ms (target: < 50ms) ${p99Policy < 50 ? '✅ PASS' : '❌ FAIL'}
Auth Success Rate:     ${(data.metrics['auth_success_rate']?.values?.rate * 100)?.toFixed(3)}% (target: > 99.9%)
Peak VUs:              10,000
NFR Status:            ${p99Auth < 50 && p99Policy < 50 ? '✅ VERIFIED' : '❌ BREACH'}
`,
  };
}
