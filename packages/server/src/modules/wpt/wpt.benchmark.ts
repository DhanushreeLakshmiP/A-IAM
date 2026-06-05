import { createHash, createSign, createVerify, generateKeyPairSync, randomUUID } from 'crypto';

/**
 * WPT Performance Benchmark — Sprint 5, Task 5.7
 *
 * Measures WPT generation and validation latency under load.
 *
 * Targets (per acceptance criteria):
 * - WPT generation: < 5ms at P99
 * - WPT validation: < 10ms at P99
 *
 * Run: npx ts-node src/modules/wpt/wpt.benchmark.ts
 */

interface BenchmarkResult {
  operation: string;
  iterations: number;
  totalMs: number;
  avgMs: number;
  minMs: number;
  maxMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  targetMet: boolean;
  targetMs: number;
}

function base64UrlEncode(data: string): string {
  return Buffer.from(data).toString('base64url');
}

function base64UrlDecode(data: string): string {
  return Buffer.from(data, 'base64url').toString('utf-8');
}

function generateWpt(
  privateKey: string,
  kid: string,
  spiffeId: string,
  audience: string,
  method: string,
  uri: string,
): string {
  const now = Math.floor(Date.now() / 1000);
  const jti = randomUUID();
  const wth = createHash('sha256').update(spiffeId).digest('base64url');

  const header = { alg: 'RS256', typ: 'wpt+jwt', kid };
  const claims = {
    iss: spiffeId,
    sub: spiffeId,
    aud: audience,
    exp: now + 60,
    iat: now,
    jti,
    wth,
    htm: method,
    htu: uri,
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(header));
  const encodedPayload = base64UrlEncode(JSON.stringify(claims));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const sign = createSign('SHA256');
  sign.update(signingInput);
  const signature = sign.sign(privateKey, 'base64url');

  return `${signingInput}.${signature}`;
}

function validateWpt(token: string, publicKey: string): boolean {
  const [encodedHeader, encodedPayload, signature] = token.split('.');

  const header = JSON.parse(base64UrlDecode(encodedHeader));
  if (header.typ !== 'wpt+jwt' || header.alg !== 'RS256') return false;

  const signingInput = `${encodedHeader}.${encodedPayload}`;
  const verify = createVerify('SHA256');
  verify.update(signingInput);
  if (!verify.verify(publicKey, signature, 'base64url')) return false;

  const claims = JSON.parse(base64UrlDecode(encodedPayload));
  const now = Math.floor(Date.now() / 1000);
  if (claims.exp < now) return false;
  if (!claims.iss.startsWith('spiffe://')) return false;

  return true;
}

function percentile(sortedValues: number[], p: number): number {
  const index = Math.ceil((p / 100) * sortedValues.length) - 1;
  return sortedValues[Math.max(0, index)];
}

function runBenchmark(
  name: string,
  iterations: number,
  targetMs: number,
  fn: () => void,
): BenchmarkResult {
  const timings: number[] = [];

  // Warm-up
  for (let i = 0; i < 100; i++) {
    fn();
  }

  // Measured runs
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    fn();
    const elapsed = performance.now() - start;
    timings.push(elapsed);
  }

  timings.sort((a, b) => a - b);

  const totalMs = timings.reduce((sum, t) => sum + t, 0);
  const p99 = percentile(timings, 99);

  return {
    operation: name,
    iterations,
    totalMs: Math.round(totalMs * 100) / 100,
    avgMs: Math.round((totalMs / iterations) * 100) / 100,
    minMs: Math.round(timings[0] * 100) / 100,
    maxMs: Math.round(timings[timings.length - 1] * 100) / 100,
    p50Ms: Math.round(percentile(timings, 50) * 100) / 100,
    p95Ms: Math.round(percentile(timings, 95) * 100) / 100,
    p99Ms: Math.round(p99 * 100) / 100,
    targetMet: p99 <= targetMs,
    targetMs,
  };
}

async function main() {
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('  AgentIAM WPT Performance Benchmark — Sprint 5, Task 5.7');
  console.log('═══════════════════════════════════════════════════════════════');
  console.log('');

  // Generate key pair
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048,
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const kid = createHash('sha256').update(publicKey).digest('hex').substring(0, 16);

  const spiffeId = 'spiffe://agentiam.local/engineering/platform/autonomous/bench-agent';
  const audience = 'spiffe://agentiam.local/services/data-api';
  const method = 'POST';
  const uri = '/api/v1/data/query';
  const iterations = 1000;

  // Benchmark: WPT Generation
  const genResult = runBenchmark(
    'WPT Generation',
    iterations,
    5, // Target: < 5ms at P99
    () => {
      generateWpt(privateKey, kid, spiffeId, audience, method, uri);
    },
  );

  // Pre-generate tokens for validation benchmark
  const tokens: string[] = [];
  for (let i = 0; i < iterations; i++) {
    tokens.push(generateWpt(privateKey, kid, spiffeId, audience, method, uri));
  }

  // Benchmark: WPT Validation
  let tokenIndex = 0;
  const valResult = runBenchmark(
    'WPT Validation',
    iterations,
    10, // Target: < 10ms at P99
    () => {
      validateWpt(tokens[tokenIndex % tokens.length], publicKey);
      tokenIndex++;
    },
  );

  // Print results
  const results = [genResult, valResult];
  console.log('Results:');
  console.log('─────────────────────────────────────────────────────────────');
  for (const r of results) {
    const status = r.targetMet ? 'PASS' : 'FAIL';
    console.log(`  ${r.operation}:`);
    console.log(`    Iterations: ${r.iterations}`);
    console.log(`    Avg: ${r.avgMs}ms | P50: ${r.p50Ms}ms | P95: ${r.p95Ms}ms | P99: ${r.p99Ms}ms`);
    console.log(`    Min: ${r.minMs}ms | Max: ${r.maxMs}ms`);
    console.log(`    Target (P99 < ${r.targetMs}ms): ${status}`);
    console.log('');
  }

  console.log('═══════════════════════════════════════════════════════════════');
  const allPassed = results.every((r) => r.targetMet);
  console.log(`  Overall: ${allPassed ? 'ALL TARGETS MET' : 'SOME TARGETS MISSED'}`);
  console.log('═══════════════════════════════════════════════════════════════');

  // Return results for programmatic use
  return results;
}

// Run if executed directly
main().catch(console.error);

export { main as runWptBenchmark, BenchmarkResult };
