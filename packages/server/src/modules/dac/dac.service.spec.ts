/**
 * DAC Service Unit Tests — Sprint 29, Task 29.8
 *
 * Tests all decision paths for DacService.evaluate():
 * - CAEP revocation → DENY (no cache)
 * - CAEP CRITICAL risk → DENY
 * - Anomaly score ≥ deny threshold → DENY
 * - Anomaly score ≥ escalate threshold → ESCALATE (but < deny)
 * - JIT grant active → ALLOW with JIT constraint
 * - No signals → ALLOW (default)
 *
 * Performance test:
 * - Simulates 1000 sequential evaluate() calls with warm cache
 *   and asserts P99 < 10ms (Task 29.8 acceptance criteria)
 *
 * Coverage target: ≥ 90% on dac.service.ts and dac-signal-aggregator.service.ts
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { DacService } from './dac.service';
import { DacSignalAggregatorService } from './dac-signal-aggregator.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import type { DacAgentSignalState, DacAnomalySignal, DacCaepSignal, DacJitGrantSignal } from '@agentiam/shared';

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeAnomalySignal(score: number, level: 'ALERT' | 'SUSPEND' | 'BLOCK' | null = null): DacAnomalySignal {
  return {
    type: 'anomaly-score',
    agent_id: 'agent-001',
    score,
    response_level: level,
    scored_at: Date.now(),
    correlation_id: 'corr-001',
  };
}

function makeCaepSignal(
  eventType: 'token_revoked' | 'session_revoked' | 'credential_change' | 'risk_level_change',
  revoked = true,
  riskLevel?: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL',
): DacCaepSignal {
  return {
    type: 'caep-state',
    subject_id: 'agent-001',
    event_type: eventType,
    risk_level: riskLevel,
    is_revoked: revoked,
    event_at: Date.now(),
    correlation_id: 'corr-caep-001',
  };
}

function makeJitGrant(resource = 'db/reports', expiresInMs = 60_000): DacJitGrantSignal {
  return {
    type: 'jit-grant',
    agent_id: 'agent-001',
    credential_id: 'cred-001',
    resource,
    vault_path: 'database/creds/reports-role',
    expires_at: Date.now() + expiresInMs,
    justification: 'Incident response',
  };
}

function makeSignalState(
  anomaly: DacAnomalySignal | null = null,
  caep: DacCaepSignal | null = null,
  jitGrants: Record<string, DacJitGrantSignal> = {},
): DacAgentSignalState {
  return {
    agent_id: 'agent-001',
    anomaly,
    caep,
    jit_grants: jitGrants,
    updated_at: Date.now(),
  };
}

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('DacService', () => {
  let service: DacService;
  let signalAggregator: jest.Mocked<DacSignalAggregatorService>;
  let auditService: jest.Mocked<AuditService>;

  /** Shared Redis mock that simulates a cold cache by default */
  const redisMock = {
    get: jest.fn().mockResolvedValue(null),
    set: jest.fn().mockResolvedValue('OK'),
    setex: jest.fn().mockResolvedValue('OK'),
    del: jest.fn().mockResolvedValue(1),
    keys: jest.fn().mockResolvedValue([]),
    subscribe: jest.fn().mockResolvedValue(undefined),
    unsubscribe: jest.fn().mockResolvedValue(undefined),
    on: jest.fn(),
    disconnect: jest.fn(),
    duplicate: jest.fn().mockReturnThis(),
    publish: jest.fn().mockResolvedValue(1),
  };

  beforeEach(async () => {
    jest.clearAllMocks();
    redisMock.get.mockResolvedValue(null); // cold cache by default

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        DacService,
        {
          provide: DacSignalAggregatorService,
          useValue: {
            getSignalState: jest.fn(),
            getActiveJitGrantsForResource: jest.fn().mockResolvedValue([]),
            publishAnomalySignal: jest.fn().mockResolvedValue(undefined),
            publishCaepSignal: jest.fn().mockResolvedValue(undefined),
            registerJitGrant: jest.fn().mockResolvedValue(undefined),
            deregisterJitGrant: jest.fn().mockResolvedValue(undefined),
            invalidateAgentCache: jest.fn().mockResolvedValue(0),
          },
        },
        {
          provide: AuditService,
          useValue: {
            emit: jest.fn().mockResolvedValue(undefined),
          },
        },
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string, def: number) => def),
          },
        },
        {
          provide: REDIS_CLIENT,
          useValue: redisMock,
        },
      ],
    }).compile();

    service = module.get<DacService>(DacService);
    signalAggregator = module.get(DacSignalAggregatorService) as jest.Mocked<DacSignalAggregatorService>;
    auditService = module.get(AuditService) as jest.Mocked<AuditService>;

    // Initialize module (subscribe to invalidation channel)
    await service.onModuleInit();
  });

  afterEach(async () => {
    await service.onModuleDestroy();
  });

  // ─── Task 29.1: DacDecision shape ─────────────────────────────────────────

  describe('DacDecision structure (Task 29.1)', () => {
    it('should return a well-formed DacDecision on ALLOW', async () => {
      signalAggregator.getSignalState.mockResolvedValue(null);

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision).toMatchObject({
        decision: 'ALLOW',
        agent_id: 'agent-001',
        resource: 'db/reports',
        action: 'read',
      });
      expect(typeof decision.ttl_seconds).toBe('number');
      expect(Array.isArray(decision.constraints)).toBe(true);
      expect(typeof decision.reason).toBe('string');
      expect(Array.isArray(decision.signals_used)).toBe(true);
      expect(typeof decision.evaluation_id).toBe('string');
      expect(decision.evaluation_id.length).toBeGreaterThan(0);
      expect(typeof decision.evaluated_at).toBe('number');
    });

    it('should return a well-formed DacDecision on DENY', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(makeAnomalySignal(0.95, 'BLOCK')),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('DENY');
      expect(typeof decision.reason).toBe('string');
      expect(decision.reason.length).toBeGreaterThan(0);
    });
  });

  // ─── Task 29.4: CAEP signal — DENY on revocation ──────────────────────────

  describe('CAEP signal adapter (Task 29.4)', () => {
    it('should DENY with no cache TTL when session is revoked', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(null, makeCaepSignal('session_revoked', true)),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('DENY');
      expect(decision.ttl_seconds).toBe(0); // do not cache CAEP denials
      expect(decision.reason).toContain('session_revoked');
      expect(decision.signals_used).toContain('caep-state');
    });

    it('should DENY with no cache TTL when token is revoked', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(null, makeCaepSignal('token_revoked', true)),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('DENY');
      expect(decision.ttl_seconds).toBe(0);
      expect(decision.signals_used).toContain('caep-state');
    });

    it('should DENY when CAEP risk level is CRITICAL', async () => {
      const caep = makeCaepSignal('risk_level_change', false, 'CRITICAL');
      signalAggregator.getSignalState.mockResolvedValue(makeSignalState(null, caep));

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('DENY');
      expect(decision.reason).toContain('CRITICAL');
    });

    it('should ALLOW when CAEP signal is non-revoked and non-critical risk', async () => {
      const caep = makeCaepSignal('risk_level_change', false, 'HIGH');
      signalAggregator.getSignalState.mockResolvedValue(makeSignalState(null, caep));

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ALLOW');
    });
  });

  // ─── Task 29.3: Anomaly signal — DENY/ESCALATE thresholds ─────────────────

  describe('Anomaly signal adapter (Task 29.3)', () => {
    it('should DENY when anomaly score is at or above deny threshold (0.8)', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(makeAnomalySignal(0.85, 'SUSPEND')),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('DENY');
      expect(decision.ttl_seconds).toBeGreaterThan(0);
      expect(decision.signals_used).toContain('anomaly-score');
    });

    it('should DENY on BLOCK response level even at lower score', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(makeAnomalySignal(0.82, 'BLOCK')),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('DENY');
    });

    it('should ESCALATE when score is between escalate and deny thresholds', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(makeAnomalySignal(0.77, 'ALERT')),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ESCALATE');
      expect(decision.ttl_seconds).toBe(0); // ESCALATE not cached
      expect(decision.reason).toContain('CIBA required');
    });

    it('should ALLOW when anomaly score is below escalate threshold', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(makeAnomalySignal(0.5, 'ALERT')),
      );

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ALLOW');
    });

    it('should ALLOW when no anomaly state exists', async () => {
      signalAggregator.getSignalState.mockResolvedValue(makeSignalState(null));

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ALLOW');
      expect(decision.signals_used).not.toContain('anomaly-score');
    });
  });

  // ─── Task 29.5: JIT grant — constraints in ALLOW ──────────────────────────

  describe('JIT grant signal adapter (Task 29.5)', () => {
    it('should include JIT constraint in ALLOW decision when active grant covers resource', async () => {
      signalAggregator.getSignalState.mockResolvedValue(makeSignalState(null, null));
      signalAggregator.getActiveJitGrantsForResource.mockResolvedValue([makeJitGrant('db/reports')]);

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ALLOW');
      expect(decision.signals_used).toContain('jit-grant');
      expect(decision.constraints.length).toBeGreaterThan(0);
      expect(decision.constraints[0].type).toBe('jit-scope');
    });

    it('should ALLOW without JIT constraint when no active grant for resource', async () => {
      signalAggregator.getSignalState.mockResolvedValue(makeSignalState(null, null));
      signalAggregator.getActiveJitGrantsForResource.mockResolvedValue([]);

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ALLOW');
      expect(decision.signals_used).not.toContain('jit-grant');
      expect(decision.constraints).toHaveLength(0);
    });
  });

  // ─── Default ALLOW ─────────────────────────────────────────────────────────

  describe('Default ALLOW (no signal state)', () => {
    it('should return ALLOW with 30s TTL when no signal state exists', async () => {
      signalAggregator.getSignalState.mockResolvedValue(null);

      const decision = await service.evaluate('agent-001', 'db/reports', 'read');

      expect(decision.decision).toBe('ALLOW');
      expect(decision.ttl_seconds).toBe(30);
      expect(decision.signals_used).toHaveLength(0);
    });
  });

  // ─── Task 29.6: Decision cache ─────────────────────────────────────────────

  describe('Decision cache (Task 29.6)', () => {
    it('should cache ALLOW decisions and return cached on second call', async () => {
      signalAggregator.getSignalState.mockResolvedValue(null);

      // First call — cache miss
      const first = await service.evaluate('agent-001', 'db/reports', 'read');
      expect(first.decision).toBe('ALLOW');
      expect(redisMock.setex).toHaveBeenCalled();

      // Simulate cache hit on second call
      redisMock.get.mockResolvedValue(JSON.stringify(first));
      const second = await service.evaluate('agent-001', 'db/reports', 'read');
      expect(second.decision).toBe('ALLOW');

      // Signal aggregator should only be called once (cache hit avoids it)
      expect(signalAggregator.getSignalState).toHaveBeenCalledTimes(1);
    });

    it('should NOT cache CAEP DENY decisions (ttl_seconds=0)', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(null, makeCaepSignal('session_revoked', true)),
      );

      await service.evaluate('agent-001', 'db/reports', 'read');

      // setex should NOT be called for ttl=0 decisions
      expect(redisMock.setex).not.toHaveBeenCalled();
    });

    it('should invalidate agent cache entries when invalidateAgentCache is called', async () => {
      redisMock.keys.mockResolvedValue([
        'dac_decision:agent-001:db_reports:read',
        'dac_decision:agent-001:db_reports:write',
      ]);

      const count = await service.invalidateAgentCache('agent-001');

      expect(count).toBe(2);
      expect(redisMock.del).toHaveBeenCalledWith(
        'dac_decision:agent-001:db_reports:read',
        'dac_decision:agent-001:db_reports:write',
      );
    });
  });

  // ─── Audit logging ─────────────────────────────────────────────────────────

  describe('Audit logging (Task 29.2)', () => {
    it('should emit an audit event for every evaluate() call', async () => {
      signalAggregator.getSignalState.mockResolvedValue(null);

      await service.evaluate('agent-001', 'db/reports', 'read', {
        correlation_id: 'corr-audit-001',
      });

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          agentId: 'agent-001',
          resource: 'db/reports',
          action: 'read',
          correlationId: 'corr-audit-001',
          metadata: expect.objectContaining({
            dac_decision: 'ALLOW',
          }),
        }),
      );
    });

    it('should log DENY to audit with correct decision', async () => {
      signalAggregator.getSignalState.mockResolvedValue(
        makeSignalState(makeAnomalySignal(0.9, 'BLOCK')),
      );

      await service.evaluate('agent-001', 'db/reports', 'read');

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          authorizationDecision: 'DENY',
          metadata: expect.objectContaining({ dac_decision: 'DENY' }),
        }),
      );
    });
  });

  // ─── Determinism ─────────────────────────────────────────────────────────────

  describe('Determinism (Task 29.2)', () => {
    it('should produce identical decisions for identical inputs', async () => {
      const state = makeSignalState(makeAnomalySignal(0.5, 'ALERT'));
      signalAggregator.getSignalState.mockResolvedValue(state);

      const d1 = await service.evaluate('agent-001', 'api/query', 'read');
      signalAggregator.getSignalState.mockResolvedValue(state);
      const d2 = await service.evaluate('agent-001', 'api/query', 'read');

      // evaluation_id will differ (UUID); all else should match
      expect(d1.decision).toBe(d2.decision);
      expect(d1.reason).toBe(d2.reason);
      expect(d1.signals_used).toEqual(d2.signals_used);
      expect(d1.ttl_seconds).toBe(d2.ttl_seconds);
    });
  });

  // ─── Task 29.8: Performance test (P99 < 10ms) ────────────────────────────

  describe('Performance (Task 29.8)', () => {
    it('should evaluate 1000 cached decisions with P99 < 10ms', async () => {
      signalAggregator.getSignalState.mockResolvedValue(null);

      // Pre-warm with a first call
      const warmDecision = await service.evaluate('agent-perf', 'resource/perf', 'read');
      // Simulate warm cache
      redisMock.get.mockResolvedValue(JSON.stringify(warmDecision));

      const latencies: number[] = [];
      const ITERATIONS = 1000;

      for (let i = 0; i < ITERATIONS; i++) {
        const start = performance.now();
        await service.evaluate('agent-perf', 'resource/perf', 'read');
        latencies.push(performance.now() - start);
      }

      latencies.sort((a, b) => a - b);
      const p99 = latencies[Math.floor(latencies.length * 0.99)];
      const p50 = latencies[Math.floor(latencies.length * 0.50)];

      console.log(`DAC Performance (${ITERATIONS} iterations, warm cache):`);
      console.log(`  P50: ${p50.toFixed(3)}ms`);
      console.log(`  P99: ${p99.toFixed(3)}ms`);

      // Task 29.8: P99 < 10ms
      expect(p99).toBeLessThan(10);
    });

    it('should evaluate 500 cold-cache decisions with P99 < 10ms', async () => {
      signalAggregator.getSignalState.mockResolvedValue(null);
      // Cold cache — always miss
      redisMock.get.mockResolvedValue(null);

      const latencies: number[] = [];
      const ITERATIONS = 500;

      for (let i = 0; i < ITERATIONS; i++) {
        const start = performance.now();
        await service.evaluate(`agent-cold-${i % 10}`, 'resource/perf', 'read');
        latencies.push(performance.now() - start);
      }

      latencies.sort((a, b) => a - b);
      const p99 = latencies[Math.floor(latencies.length * 0.99)];

      console.log(`DAC Performance (${ITERATIONS} iterations, cold cache): P99=${p99.toFixed(3)}ms`);

      // Cold cache includes Redis get + decision logic + Redis setex + audit emit (mocked)
      expect(p99).toBeLessThan(10);
    });
  });
});

// ─── DacSignalAggregatorService Tests ────────────────────────────────────────

describe('DacSignalAggregatorService', () => {
  let service: DacSignalAggregatorService;

  const redisData: Map<string, string> = new Map();
  const publishedMessages: Array<{ channel: string; message: string }> = [];

  const redisMock = {
    get: jest.fn((key: string) => Promise.resolve(redisData.get(key) ?? null)),
    setex: jest.fn((key: string, _ttl: number, value: string) => {
      redisData.set(key, value);
      return Promise.resolve('OK');
    }),
    del: jest.fn((key: string) => {
      redisData.delete(key);
      return Promise.resolve(1);
    }),
    keys: jest.fn((pattern: string) => {
      const prefix = pattern.replace('*', '');
      return Promise.resolve([...redisData.keys()].filter((k) => k.startsWith(prefix)));
    }),
    publish: jest.fn((channel: string, message: string) => {
      publishedMessages.push({ channel, message });
      return Promise.resolve(1);
    }),
  };

  beforeEach(async () => {
    redisData.clear();
    publishedMessages.length = 0;
    jest.clearAllMocks();

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        DacSignalAggregatorService,
        { provide: REDIS_CLIENT, useValue: redisMock },
      ],
    }).compile();

    service = module.get<DacSignalAggregatorService>(DacSignalAggregatorService);
    service.onModuleInit();
  });

  afterEach(() => {
    service.onModuleDestroy();
  });

  it('should return null when no state exists', async () => {
    const state = await service.getSignalState('agent-unknown');
    expect(state).toBeNull();
  });

  it('should store and retrieve anomaly signal', async () => {
    const signal: DacAnomalySignal = {
      type: 'anomaly-score',
      agent_id: 'agent-001',
      score: 0.72,
      response_level: 'ALERT',
      scored_at: Date.now(),
      correlation_id: 'corr-001',
    };

    await service.publishAnomalySignal(signal);

    const state = await service.getSignalState('agent-001');
    expect(state?.anomaly).toBeDefined();
    expect(state?.anomaly?.score).toBe(0.72);
  });

  it('should normalize anomaly score to [0, 1]', async () => {
    const signal: DacAnomalySignal = {
      type: 'anomaly-score',
      agent_id: 'agent-001',
      score: 1.5, // out of bounds
      response_level: null,
      scored_at: Date.now(),
      correlation_id: 'corr-001',
    };

    await service.publishAnomalySignal(signal);

    const state = await service.getSignalState('agent-001');
    expect(state?.anomaly?.score).toBe(1.0); // clamped
  });

  it('should store and retrieve CAEP signal, publish invalidation', async () => {
    const signal: DacCaepSignal = {
      type: 'caep-state',
      subject_id: 'agent-001',
      event_type: 'session_revoked',
      is_revoked: true,
      event_at: Date.now(),
      correlation_id: 'corr-caep',
    };

    await service.publishCaepSignal(signal);

    const state = await service.getSignalState('agent-001');
    expect(state?.caep?.is_revoked).toBe(true);

    // Should have published invalidation
    expect(publishedMessages.some((m) => m.channel === 'dac:invalidation')).toBe(true);
  });

  it('should register and retrieve JIT grant', async () => {
    const grant: DacJitGrantSignal = {
      type: 'jit-grant',
      agent_id: 'agent-001',
      credential_id: 'cred-001',
      resource: 'db/reports',
      vault_path: 'database/creds/reports-role',
      expires_at: Date.now() + 60_000,
      justification: 'Test',
    };

    await service.registerJitGrant(grant);

    const active = await service.getActiveJitGrantsForResource('agent-001', 'db/reports');
    expect(active).toHaveLength(1);
    expect(active[0].credential_id).toBe('cred-001');
  });

  it('should not return expired JIT grants', async () => {
    const grant: DacJitGrantSignal = {
      type: 'jit-grant',
      agent_id: 'agent-001',
      credential_id: 'cred-expired',
      resource: 'db/reports',
      vault_path: 'database/creds/reports-role',
      expires_at: Date.now() - 1000, // already expired
      justification: 'Expired',
    };

    await service.registerJitGrant(grant);

    const active = await service.getActiveJitGrantsForResource('agent-001', 'db/reports');
    expect(active).toHaveLength(0);
  });

  it('should deregister a JIT grant and publish invalidation', async () => {
    const grant: DacJitGrantSignal = {
      type: 'jit-grant',
      agent_id: 'agent-001',
      credential_id: 'cred-001',
      resource: 'db/reports',
      vault_path: 'database/creds/reports-role',
      expires_at: Date.now() + 60_000,
      justification: 'Test',
    };

    await service.registerJitGrant(grant);
    await service.deregisterJitGrant('agent-001', 'cred-001');

    const state = await service.getSignalState('agent-001');
    expect(state?.jit_grants?.['cred-001']).toBeUndefined();
    expect(publishedMessages.some((m) => m.channel === 'dac:invalidation')).toBe(true);
  });

  it('should match JIT grants by resource prefix', async () => {
    const grant: DacJitGrantSignal = {
      type: 'jit-grant',
      agent_id: 'agent-001',
      credential_id: 'cred-001',
      resource: 'db',
      vault_path: 'database/creds/general',
      expires_at: Date.now() + 60_000,
      justification: 'Test',
    };

    await service.registerJitGrant(grant);

    // Resource 'db/reports' starts with 'db' → should match
    const active = await service.getActiveJitGrantsForResource('agent-001', 'db/reports');
    expect(active).toHaveLength(1);
  });
});
