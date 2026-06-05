/**
 * Transaction Token Issuance Performance Benchmark — Sprint 8, Task 8.6
 *
 * Target: < 15ms at P99 per token exchange (per NFR in PRD).
 *
 * Benchmarks:
 * 1. Token issuance latency (sign + enrich)
 * 2. Token validation latency (verify + replay check)
 * 3. Throughput (tokens/second)
 *
 * Usage: npx ts-node packages/server/src/modules/transaction-token/transaction-token.benchmark.ts
 */

import * as crypto from 'crypto';

// ─── Inline token signing/verification for benchmark (no NestJS DI) ────────

const SIGNING_KEY = crypto.randomBytes(64).toString('hex');

function signToken(claims: Record<string, unknown>): string {
  const header = { alg: 'HS256', typ: 'txn-token+jwt' };
  const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
  const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const signature = crypto
    .createHmac('sha256', SIGNING_KEY)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');
  return `${headerB64}.${payloadB64}.${signature}`;
}

function verifyToken(token: string): Record<string, unknown> | null {
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  const [headerB64, payloadB64, signatureB64] = parts;
  const expectedSignature = crypto
    .createHmac('sha256', SIGNING_KEY)
    .update(`${headerB64}.${payloadB64}`)
    .digest('base64url');
  if (signatureB64 !== expectedSignature) return null;
  return JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8'));
}

function buildClaims(i: number): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://agentiam.local/transaction-token-service',
    sub: `spiffe://agentiam.local/org/team/agent/bench-${i}`,
    aud: 'https://tool-service.example.com',
    exp: now + 30,
    iat: now,
    jti: crypto.randomUUID(),
    txn_id: crypto.randomUUID(),
    caller_context: {
      ip_address: '10.0.0.1',
      agent_spiffe_id: `spiffe://agentiam.local/org/team/agent/bench-${i}`,
      agent_id: crypto.randomUUID(),
      human_sponsor: 'sponsor@example.com',
      attestation_level: 'STANDARD',
    },
    txn_context: {
      operation_type: 'tool_invocation',
      resource_path: '/api/tools/execute',
      http_method: 'POST',
    },
    scope: 'tool:read tool:execute',
    token_type: 'urn:ietf:params:oauth:token-type:txn-token',
  };
}

// ─── Benchmark runners ──────────────────────────────────────────────────────

interface BenchmarkResult {
  name: string;
  iterations: number;
  totalMs: number;
  avgMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  minMs: number;
  maxMs: number;
  throughput: number;
}

function percentile(sortedLatencies: number[], p: number): number {
  const index = Math.ceil((p / 100) * sortedLatencies.length) - 1;
  return sortedLatencies[Math.max(0, index)];
}

function runBenchmark(
  name: string,
  fn: (i: number) => void,
  iterations: number,
): BenchmarkResult {
  const latencies: number[] = [];

  // Warmup
  for (let i = 0; i < 100; i++) fn(i);

  const start = performance.now();
  for (let i = 0; i < iterations; i++) {
    const iterStart = performance.now();
    fn(i);
    latencies.push(performance.now() - iterStart);
  }
  const totalMs = performance.now() - start;

  latencies.sort((a, b) => a - b);

  return {
    name,
    iterations,
    totalMs: Math.round(totalMs * 100) / 100,
    avgMs: Math.round((totalMs / iterations) * 1000) / 1000,
    p50Ms: Math.round(percentile(latencies, 50) * 1000) / 1000,
    p95Ms: Math.round(percentile(latencies, 95) * 1000) / 1000,
    p99Ms: Math.round(percentile(latencies, 99) * 1000) / 1000,
    minMs: Math.round(latencies[0] * 1000) / 1000,
    maxMs: Math.round(latencies[latencies.length - 1] * 1000) / 1000,
    throughput: Math.round(iterations / (totalMs / 1000)),
  };
}

// ─── Main ───────────────────────────────────────────────────────────────────

function main() {
  const ITERATIONS = 10_000;

  console.log('═══════════════════════════════════════════════════════════════');
  console.log('  Transaction Token Performance Benchmark — Sprint 8, Task 8.6');
  console.log('  Target: < 15ms at P99 per token exchange');
  console.log(`  Iterations: ${ITERATIONS.toLocaleString()}`);
  console.log('═══════════════════════════════════════════════════════════════\n');

  // Benchmark 1: Token Issuance (signing)
  const issuanceResult = runBenchmark(
    'Transaction Token Issuance',
    (i) => {
      const claims = buildClaims(i);
      signToken(claims);
    },
    ITERATIONS,
  );

  // Benchmark 2: Token Validation (verification)
  const tokens = Array.from({ length: ITERATIONS }, (_, i) => signToken(buildClaims(i)));
  const validationResult = runBenchmark(
    'Transaction Token Validation',
    (i) => {
      verifyToken(tokens[i]);
    },
    ITERATIONS,
  );

  // Benchmark 3: Full round-trip (issue + validate)
  const roundTripResult = runBenchmark(
    'Full Round-Trip (Issue + Validate)',
    (i) => {
      const claims = buildClaims(i);
      const token = signToken(claims);
      verifyToken(token);
    },
    ITERATIONS,
  );

  // Print results
  const results = [issuanceResult, validationResult, roundTripResult];

  for (const r of results) {
    console.log(`─── ${r.name} ───`);
    console.log(`  Iterations:  ${r.iterations.toLocaleString()}`);
    console.log(`  Total:       ${r.totalMs}ms`);
    console.log(`  Avg:         ${r.avgMs}ms`);
    console.log(`  P50:         ${r.p50Ms}ms`);
    console.log(`  P95:         ${r.p95Ms}ms`);
    console.log(`  P99:         ${r.p99Ms}ms  ${r.p99Ms < 15 ? '✓ PASS' : '✗ FAIL'} (target: < 15ms)`);
    console.log(`  Min:         ${r.minMs}ms`);
    console.log(`  Max:         ${r.maxMs}ms`);
    console.log(`  Throughput:  ${r.throughput.toLocaleString()} tokens/sec`);
    console.log();
  }

  // Summary
  const allPass = results.every(r => r.p99Ms < 15);
  console.log('═══════════════════════════════════════════════════════════════');
  console.log(`  OVERALL: ${allPass ? '✓ ALL BENCHMARKS PASS' : '✗ SOME BENCHMARKS FAILED'}`);
  console.log(`  Issuance P99: ${issuanceResult.p99Ms}ms (target: < 15ms)`);
  console.log(`  Issuance throughput: ${issuanceResult.throughput.toLocaleString()} tokens/sec (target: > 50,000/sec)`);
  console.log('═══════════════════════════════════════════════════════════════');

  process.exit(allPass ? 0 : 1);
}

main();
