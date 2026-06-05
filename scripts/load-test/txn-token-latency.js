/**
 * AgentIAM Load Test — Transaction Token Issuance Latency
 * Sprint 24 Task 24.5 — Performance Load Testing
 *
 * NFR Target (PRD Section 7): Transaction Token issuance latency
 * < 15ms at P99 per token exchange.
 *
 * Run: k6 run txn-token-latency.js
 * Environment variables:
 *   AGENTIAM_BASE_URL  — AgentIAM API base URL
 *   AGENTIAM_TOKEN     — Admin/agent bearer token
 *   TEST_AGENT_ID      — Pre-registered test agent ID
 */

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Trend, Counter, Rate } from 'k6/metrics';

const txnLatency = new Trend('txn_token_issuance_ms', true);
const txnErrors = new Counter('txn_errors');
const txnSuccess = new Rate('txn_success_rate');

export const options = {
  stages: [
    { duration: '1m', target: 500 },
    { duration: '3m', target: 2000 },
    { duration: '5m', target: 5000 },
    { duration: '5m', target: 5000 },  // Sustain
    { duration: '1m', target: 0 },
  ],
  thresholds: {
    // NFR-PERF-02: Transaction Token issuance < 15ms at P99
    'txn_token_issuance_ms': ['p(99)<15'],
    'txn_success_rate': ['rate>0.999'],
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

  // POST /v1/txn-tokens — Transaction Token exchange (AIMS Layer 6)
  // This is the core operation: exchange access token for a Transaction Token
  // enriched with caller context, bound to a specific transaction.
  const res = http.post(
    `${BASE_URL}/v1/txn-tokens`,
    JSON.stringify({
      subjectToken: __ENV.AGENTIAM_TOKEN || 'test-access-token',
      subjectTokenType: 'urn:ietf:params:oauth:token-type:access_token',
      transactionDetails: {
        purpose: `load-test-${Date.now()}`,
        callerIp: '10.0.1.42',
        uniqueTxnId: `txn-${__VU}-${__ITER}`,
        resource: 'invoices',
        action: 'read',
      },
      requestedTokenType: 'urn:ietf:params:oauth:token-type:transaction-token',
    }),
    { headers },
  );

  const latency = Date.now() - start;
  txnLatency.add(latency);

  const ok = check(res, {
    'TxnToken status 201': (r) => r.status === 201,
    'TxnToken < 15ms': () => latency < 15,
    'TxnToken has token': (r) => {
      if (r.status !== 201) return false;
      try {
        const body = JSON.parse(r.body);
        return body.transactionToken != null && body.expiresIn > 0;
      } catch {
        return false;
      }
    },
  });

  if (!ok) txnErrors.add(1);
  txnSuccess.add(res.status === 201 ? 1 : 0);

  sleep(0.05); // 50ms think time
}

export function handleSummary(data) {
  const p99 = data.metrics['txn_token_issuance_ms']?.values?.['p(99)'];
  const p50 = data.metrics['txn_token_issuance_ms']?.values?.['p(50)'];
  const p95 = data.metrics['txn_token_issuance_ms']?.values?.['p(95)'];

  const report = {
    testName: 'Transaction Token Issuance Latency',
    nfrTarget: 'NFR-PERF-02: < 15ms P99',
    executedAt: new Date().toISOString(),
    results: {
      p50Ms: p50?.toFixed(2),
      p95Ms: p95?.toFixed(2),
      p99Ms: p99?.toFixed(2),
      successRate: data.metrics['txn_success_rate']?.values?.rate,
      peakVirtualUsers: 5000,
    },
    nfrMet: p99 < 15,
    summary: data,
  };

  return {
    'txn-token-latency-report.json': JSON.stringify(report, null, 2),
    stdout: `
NFR-PERF-02 Transaction Token Latency Report
=============================================
P50:          ${p50?.toFixed(2)}ms
P95:          ${p95?.toFixed(2)}ms
P99:          ${p99?.toFixed(2)}ms  (target: < 15ms) ${p99 < 15 ? '✅ PASS' : '❌ FAIL'}
Success Rate: ${(data.metrics['txn_success_rate']?.values?.rate * 100)?.toFixed(3)}%
NFR Status:   ${p99 < 15 ? '✅ VERIFIED' : '❌ BREACH'}
`,
  };
}
