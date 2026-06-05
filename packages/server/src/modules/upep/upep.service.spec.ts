/**
 * UPEP Service Unit Tests — Sprint 31, Task 31.8
 *
 * Tests all enforcement paths for UpepService.enforce():
 * - OPA DENY (first backend) → immediate DENY, Cedar/AuthZEN skipped
 * - Cedar DENY (second backend) → DENY after OPA allows, AuthZEN skipped
 * - AuthZEN DENY (third backend) → DENY after OPA+Cedar allow
 * - All ALLOW → final ALLOW
 * - Backend error (fail-open) → evaluated as ALLOW with error reason
 * - Input hash determinism — same inputs produce same hash
 * - Policy version reflects aggregate of all backends
 * - Audit record emitted for every evaluation
 * - Decision history populated (dashboard backing store)
 *
 * Performance test (Task 31.8):
 * - 500 sequential enforce() calls across all mock backends
 * - Asserts P99 < 20ms
 *
 * Coverage target: ≥ 90% on upep.service.ts and upep-backend-registry.service.ts
 */

import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { UpepService } from './upep.service';
import { UpepBackendRegistryService } from './upep-backend-registry.service';
import { AuditService } from '../audit/audit.service';
import { PolicyEngineService } from '../policy-engine/policy-engine.service';
import { CedarPolicyService } from '../cedar-policy/cedar-policy.service';
import { AuthZENService } from '../authzen/authzen.service';
import type {
  PolicyEvaluationRequest,
  PolicyEvaluationResponse,
} from '@agentiam/shared';

// ─── Helpers ─────────────────────────────────────────────────────────────────

function makeRequest(overrides?: Partial<PolicyEvaluationRequest>): PolicyEvaluationRequest {
  return {
    evaluation_id: 'test-eval-001',
    subject_id: 'spiffe://agentiam.local/eng/test-agent/prod-01',
    agent_uuid: 'agent-uuid-001',
    agent_type: 'AUTONOMOUS',
    autonomy_level: 'SUPERVISED',
    attestation_level: 'STANDARD',
    risk_tier: 'MEDIUM',
    actor_chain: [],
    resource: 'db/reports',
    action: 'read',
    protocol_source: 'gateway',
    correlation_id: 'corr-test-001',
    ...overrides,
  };
}

// ─── Mock factories ───────────────────────────────────────────────────────────

function mockPolicyEngineAllow(): jest.Mocked<Partial<PolicyEngineService>> {
  return {
    enrichInput: jest.fn().mockResolvedValue({
      agentId: 'spiffe://agentiam.local/eng/test-agent/prod-01',
      resource: 'db/reports',
      action: 'read',
    }),
    evaluate: jest.fn().mockResolvedValue({
      allowed: true,
      reason: 'OPA allows',
      policyId: 'opa:test-policy',
      evaluatedAt: new Date(),
      input: {},
    }),
  };
}

function mockPolicyEngineDeny(): jest.Mocked<Partial<PolicyEngineService>> {
  return {
    enrichInput: jest.fn().mockResolvedValue({
      agentId: 'spiffe://agentiam.local/eng/test-agent/prod-01',
      resource: 'db/reports',
      action: 'read',
    }),
    evaluate: jest.fn().mockResolvedValue({
      allowed: false,
      reason: 'OPA denies: insufficient attestation',
      policyId: 'opa:production-attestation-requirement',
      evaluatedAt: new Date(),
      input: {},
    }),
  };
}

function mockCedarAllow(): jest.Mocked<Partial<CedarPolicyService>> {
  return {
    evaluate: jest.fn().mockResolvedValue({
      allowed: true,
      reason: 'Cedar permits: cedar-allow-read-all',
      matchedPolicies: ['cedar-allow-read-all'],
      evaluatedAt: new Date(),
    }),
  };
}

function mockCedarDeny(): jest.Mocked<Partial<CedarPolicyService>> {
  return {
    evaluate: jest.fn().mockResolvedValue({
      allowed: false,
      reason: 'Cedar forbids: cedar-forbid-deprovisioned',
      matchedPolicies: ['cedar-forbid-deprovisioned'],
      evaluatedAt: new Date(),
    }),
  };
}

function mockAuthZENAllow(): jest.Mocked<Partial<AuthZENService>> {
  return {
    evaluate: jest.fn().mockResolvedValue({
      decision: true,
      context: { reason_admin: { en: 'AuthZEN allows via ABAC+Cedar+ReBAC' }, id: 'authzen:allow' },
    }),
  };
}

function mockAuthZENDeny(): jest.Mocked<Partial<AuthZENService>> {
  return {
    evaluate: jest.fn().mockResolvedValue({
      decision: false,
      context: { reason_admin: { en: 'AuthZEN denies: purpose mismatch' }, id: 'authzen:deny' },
    }),
  };
}

const mockAuditService: jest.Mocked<Partial<AuditService>> = {
  emit: jest.fn().mockResolvedValue(undefined),
};

const mockConfigService: jest.Mocked<Partial<ConfigService>> = {
  get: jest.fn().mockReturnValue('policies'),
};

// ─── Test Suite ───────────────────────────────────────────────────────────────

describe('UpepService', () => {
  let upepService: UpepService;
  let registryService: UpepBackendRegistryService;

  /**
   * Build a testing module with customisable backend mocks.
   */
  async function buildModule(
    policyEngineMock: jest.Mocked<Partial<PolicyEngineService>>,
    cedarMock: jest.Mocked<Partial<CedarPolicyService>>,
    authzenMock: jest.Mocked<Partial<AuthZENService>>,
  ): Promise<TestingModule> {
    const module = await Test.createTestingModule({
      providers: [
        UpepService,
        UpepBackendRegistryService,
        { provide: PolicyEngineService, useValue: policyEngineMock },
        { provide: CedarPolicyService, useValue: cedarMock },
        { provide: AuthZENService, useValue: authzenMock },
        { provide: AuditService, useValue: mockAuditService },
        { provide: ConfigService, useValue: mockConfigService },
      ],
    }).compile();

    upepService = module.get(UpepService);
    registryService = module.get(UpepBackendRegistryService);

    // Init the registry (registers backends and starts watcher)
    registryService.onModuleInit();

    return module;
  }

  beforeEach(() => {
    jest.clearAllMocks();
  });

  // ─── Decision Algorithm ────────────────────────────────────────────────────

  describe('enforce() — decision algorithm', () => {
    it('returns ALLOW when all three backends allow', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const response = await upepService.enforce(makeRequest());

      expect(response.allowed).toBe(true);
      expect(response.denying_backend).toBeUndefined();
      expect(response.backend_decisions).toHaveLength(3);
      expect(response.backend_decisions.every((d) => !d.skipped)).toBe(true);
      expect(response.reason).toContain('ALLOW');
    });

    it('returns DENY when OPA (first backend) denies — Cedar and AuthZEN skipped', async () => {
      await buildModule(mockPolicyEngineDeny(), mockCedarAllow(), mockAuthZENAllow());

      const cedarEvaluateSpy = mockCedarAllow().evaluate as jest.Mock;

      const response = await upepService.enforce(makeRequest());

      expect(response.allowed).toBe(false);
      expect(response.denying_backend).toBe('opa');
      expect(response.reason).toContain('DENY by opa');

      // Cedar and AuthZEN should be skipped
      const skippedDecisions = response.backend_decisions.filter((d) => d.skipped);
      expect(skippedDecisions).toHaveLength(2);
      expect(skippedDecisions.map((d) => d.backend)).toEqual(
        expect.arrayContaining(['cedar', 'authzen']),
      );
    });

    it('returns DENY when Cedar (second backend) denies — AuthZEN skipped', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarDeny(), mockAuthZENAllow());

      const response = await upepService.enforce(makeRequest());

      expect(response.allowed).toBe(false);
      expect(response.denying_backend).toBe('cedar');
      expect(response.reason).toContain('DENY by cedar');

      // AuthZEN should be skipped, OPA should not be skipped
      const opaDecision = response.backend_decisions.find((d) => d.backend === 'opa');
      const authzenDecision = response.backend_decisions.find((d) => d.backend === 'authzen');
      expect(opaDecision?.skipped).toBe(false);
      expect(authzenDecision?.skipped).toBe(true);
    });

    it('returns DENY when AuthZEN (third backend) denies', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENDeny());

      const response = await upepService.enforce(makeRequest());

      expect(response.allowed).toBe(false);
      expect(response.denying_backend).toBe('authzen');
      expect(response.reason).toContain('DENY by authzen');

      // No backends should be skipped
      expect(response.backend_decisions.every((d) => !d.skipped)).toBe(true);
    });

    it('short-circuits: OPA DENY means Cedar.evaluate() is never called', async () => {
      const cedarMock = mockCedarAllow();
      await buildModule(mockPolicyEngineDeny(), cedarMock, mockAuthZENAllow());

      await upepService.enforce(makeRequest());

      // Cedar's evaluate should NOT have been called (skipped)
      expect(cedarMock.evaluate).not.toHaveBeenCalled();
    });
  });

  // ─── Audit Emission ────────────────────────────────────────────────────────

  describe('enforce() — audit records', () => {
    it('emits an audit record for every evaluation', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      await upepService.enforce(makeRequest());

      expect(mockAuditService.emit).toHaveBeenCalledTimes(1);
      const auditCall = (mockAuditService.emit as jest.Mock).mock.calls[0][0];
      expect(auditCall.action).toBe('UPEP_POLICY_EVALUATED');
      expect(auditCall.metadata.policy_version).toBeTruthy();
      expect(auditCall.metadata.input_hash).toMatch(/^[0-9a-f]{64}$/);
      expect(auditCall.metadata.total_latency_ms).toBeGreaterThanOrEqual(0);
      expect(auditCall.metadata.backend_decisions).toHaveLength(3);
    });

    it('includes the correct authorizationDecision in audit record', async () => {
      await buildModule(mockPolicyEngineDeny(), mockCedarAllow(), mockAuthZENAllow());

      await upepService.enforce(makeRequest());

      const auditCall = (mockAuditService.emit as jest.Mock).mock.calls[0][0];
      expect(auditCall.authorizationDecision).toBe('DENY');
    });

    it('includes correlation_id in audit record', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      await upepService.enforce(makeRequest({ correlation_id: 'test-corr-xyz' }));

      const auditCall = (mockAuditService.emit as jest.Mock).mock.calls[0][0];
      expect(auditCall.correlationId).toBe('test-corr-xyz');
    });

    it('does not throw if audit emission fails', async () => {
      (mockAuditService.emit as jest.Mock).mockRejectedValueOnce(
        new Error('Audit service unavailable'),
      );
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      // Should not throw even if audit fails
      await expect(upepService.enforce(makeRequest())).resolves.toBeDefined();
    });
  });

  // ─── Input Hash ────────────────────────────────────────────────────────────

  describe('enforce() — input hash', () => {
    it('produces a 64-character hex SHA-256 hash', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const response = await upepService.enforce(makeRequest());

      expect(response.input_hash).toMatch(/^[0-9a-f]{64}$/);
    });

    it('produces the same hash for identical inputs (evaluation_id excluded)', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const base = makeRequest();
      const r1 = await upepService.enforce({ ...base, evaluation_id: 'id-aaa' });
      const r2 = await upepService.enforce({ ...base, evaluation_id: 'id-bbb' });

      // Different evaluation_ids, same other inputs → same hash
      expect(r1.input_hash).toBe(r2.input_hash);
    });

    it('produces different hashes for different resources', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const r1 = await upepService.enforce(makeRequest({ resource: 'db/reports' }));
      const r2 = await upepService.enforce(makeRequest({ resource: 'db/secrets' }));

      expect(r1.input_hash).not.toBe(r2.input_hash);
    });
  });

  // ─── Policy Version ────────────────────────────────────────────────────────

  describe('policy_version', () => {
    it('includes all three backend versions in the aggregate', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const response = await upepService.enforce(makeRequest());

      // Format: "opa:1.0.0/cedar:1.0.0/authzen:1.0.0"
      expect(response.policy_version).toMatch(/opa:/);
      expect(response.policy_version).toMatch(/cedar:/);
      expect(response.policy_version).toMatch(/authzen:/);
    });
  });

  // ─── Backend Error Handling (Fail-Open) ────────────────────────────────────

  describe('enforce() — backend error handling', () => {
    it('treats OPA error as ALLOW (fail-open) and records error reason', async () => {
      const errorPolicyEngine: jest.Mocked<Partial<PolicyEngineService>> = {
        enrichInput: jest.fn().mockRejectedValue(new Error('OPA sidecar unreachable')),
        evaluate: jest.fn().mockRejectedValue(new Error('OPA sidecar unreachable')),
      };
      await buildModule(
        errorPolicyEngine as jest.Mocked<PolicyEngineService>,
        mockCedarAllow(),
        mockAuthZENAllow(),
      );

      const response = await upepService.enforce(makeRequest());

      // Fail-open: overall decision should be ALLOW
      expect(response.allowed).toBe(true);
      const opaDecision = response.backend_decisions.find((d) => d.backend === 'opa');
      expect(opaDecision?.reason).toContain('fail-open');
    });
  });

  // ─── Decision History ─────────────────────────────────────────────────────

  describe('getDecisionHistory()', () => {
    it('records each evaluation in history', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const req = makeRequest({ subject_id: 'spiffe://test/agent/hist-01' });
      await upepService.enforce(req);
      await upepService.enforce(req);

      const history = upepService.getDecisionHistory(req.subject_id);
      expect(history).toHaveLength(2);
    });

    it('filters history by allowed=false', async () => {
      await buildModule(mockPolicyEngineDeny(), mockCedarAllow(), mockAuthZENAllow());

      const req = makeRequest({ subject_id: 'spiffe://test/agent/hist-02' });
      await upepService.enforce(req);
      await upepService.enforce(req);

      const denied = upepService.getDecisionHistory(req.subject_id, { allowed: false });
      expect(denied).toHaveLength(2);
      expect(denied.every((e) => !e.allowed)).toBe(true);

      const allowed = upepService.getDecisionHistory(req.subject_id, { allowed: true });
      expect(allowed).toHaveLength(0);
    });
  });

  // ─── isAllowed() convenience ──────────────────────────────────────────────

  describe('isAllowed()', () => {
    it('returns true when all backends allow', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());
      await expect(upepService.isAllowed(makeRequest())).resolves.toBe(true);
    });

    it('returns false when OPA denies', async () => {
      await buildModule(mockPolicyEngineDeny(), mockCedarAllow(), mockAuthZENAllow());
      await expect(upepService.isAllowed(makeRequest())).resolves.toBe(false);
    });
  });

  // ─── enforceOrThrow() ─────────────────────────────────────────────────────

  describe('enforceOrThrow()', () => {
    it('returns response when allowed', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());
      const response = await upepService.enforceOrThrow(makeRequest());
      expect(response.allowed).toBe(true);
    });

    it('throws ForbiddenException when denied', async () => {
      await buildModule(mockPolicyEngineDeny(), mockCedarAllow(), mockAuthZENAllow());
      await expect(upepService.enforceOrThrow(makeRequest())).rejects.toThrow(
        /UPEP policy denied/,
      );
    });
  });

  // ─── Response Structure ───────────────────────────────────────────────────

  describe('enforce() — response structure', () => {
    it('includes evaluation_id from request', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const req = makeRequest({ evaluation_id: 'my-specific-id' });
      const response = await upepService.enforce(req);

      expect(response.evaluation_id).toBe('my-specific-id');
    });

    it('auto-generates evaluation_id if not provided', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const req = makeRequest();
      delete (req as any).evaluation_id;
      const response = await upepService.enforce(req);

      expect(response.evaluation_id).toBeTruthy();
      expect(response.evaluation_id).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/,
      );
    });

    it('includes total_latency_ms ≥ 0', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());
      const response = await upepService.enforce(makeRequest());
      expect(response.total_latency_ms).toBeGreaterThanOrEqual(0);
    });

    it('includes evaluated_at as a valid Unix timestamp', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());
      const before = Date.now();
      const response = await upepService.enforce(makeRequest());
      const after = Date.now();
      expect(response.evaluated_at).toBeGreaterThanOrEqual(before);
      expect(response.evaluated_at).toBeLessThanOrEqual(after);
    });
  });

  // ─── Backend Registry ─────────────────────────────────────────────────────

  describe('UpepBackendRegistryService', () => {
    it('registers exactly 3 backends on init', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const backends = registryService.getOrderedBackends();
      expect(backends).toHaveLength(3);
      expect(backends.map((b) => b.name)).toEqual(['opa', 'cedar', 'authzen']);
    });

    it('returns backends in priority order (OPA=1, Cedar=2, AuthZEN=3)', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const names = registryService.getBackendNames();
      expect(names).toEqual(['opa', 'cedar', 'authzen']);
    });

    it('reloadAllBackends() bumps policy version for all backends', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const versionBefore = registryService.getAggregatedPolicyVersion();
      await registryService.reloadAllBackends();
      const versionAfter = registryService.getAggregatedPolicyVersion();

      expect(versionAfter).not.toBe(versionBefore);
    });

    it('getAggregatedPolicyVersion() format matches opa:x/cedar:x/authzen:x', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const version = registryService.getAggregatedPolicyVersion();
      expect(version).toMatch(/^opa:\d+\.\d+\.\d+\/cedar:\d+\.\d+\.\d+\/authzen:\d+\.\d+\.\d+$/);
    });
  });

  // ─── Performance Test (Task 31.8) ─────────────────────────────────────────

  describe('performance: 500 RPS simulation', () => {
    it('P99 latency < 20ms across 500 sequential enforce() calls', async () => {
      await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

      const SAMPLE_COUNT = 500;
      const latencies: number[] = [];

      for (let i = 0; i < SAMPLE_COUNT; i++) {
        const start = Date.now();
        await upepService.enforce(
          makeRequest({
            evaluation_id: `perf-test-${i}`,
            subject_id: `spiffe://agentiam.local/eng/perf-agent/prod-${i % 10}`,
          }),
        );
        latencies.push(Date.now() - start);
      }

      // Sort ascending for P99 calculation
      latencies.sort((a, b) => a - b);
      const p99Index = Math.ceil(SAMPLE_COUNT * 0.99) - 1;
      const p99Latency = latencies[p99Index];
      const avgLatency = latencies.reduce((s, v) => s + v, 0) / SAMPLE_COUNT;

      console.log(
        `UPEP Performance (${SAMPLE_COUNT} calls): ` +
          `P50=${latencies[Math.ceil(SAMPLE_COUNT * 0.5) - 1]}ms, ` +
          `P95=${latencies[Math.ceil(SAMPLE_COUNT * 0.95) - 1]}ms, ` +
          `P99=${p99Latency}ms, ` +
          `AVG=${avgLatency.toFixed(1)}ms`,
      );

      expect(p99Latency).toBeLessThan(20);
    }, 30_000); // 30s timeout for 500 calls
  });

  // ─── Actor Chain in Evaluation ────────────────────────────────────────────

  describe('enforce() — actor chain propagation', () => {
    it('passes actor chain through to backend requests', async () => {
      const opaEnrichMock = jest.fn().mockResolvedValue({
        agentId: 'spiffe://test/agent-01',
        resource: 'db/reports',
        action: 'read',
      });
      const opaEvalMock = jest.fn().mockResolvedValue({
        allowed: true,
        reason: 'OPA allows',
        policyId: 'opa:test',
        evaluatedAt: new Date(),
        input: {},
      });

      const policyEngineMock: jest.Mocked<Partial<PolicyEngineService>> = {
        enrichInput: opaEnrichMock,
        evaluate: opaEvalMock,
      };

      await buildModule(
        policyEngineMock as jest.Mocked<PolicyEngineService>,
        mockCedarAllow(),
        mockAuthZENAllow(),
      );

      const chain = [
        {
          sub: 'alice@test.com',
          role: 'human' as const,
          timestamp: Date.now(),
        },
        {
          sub: 'spiffe://agentiam.local/orchestrator/prod-01',
          spiffe_id: 'spiffe://agentiam.local/orchestrator/prod-01',
          role: 'orchestrator' as const,
          timestamp: Date.now(),
        },
      ];

      await upepService.enforce(makeRequest({ actor_chain: chain }));

      // The actor chain should have been included in the enrichInput context
      expect(opaEnrichMock).toHaveBeenCalledWith(
        expect.any(String),
        expect.any(String),
        expect.any(String),
        expect.objectContaining({ actor_chain: chain }),
      );
    });
  });

  // ─── Protocol Source Routing ──────────────────────────────────────────────

  describe('enforce() — protocol source variants', () => {
    it.each(['gateway', 'a2a', 'mcp', 'direct'] as const)(
      'handles protocol_source=%s without error',
      async (protocol) => {
        await buildModule(mockPolicyEngineAllow(), mockCedarAllow(), mockAuthZENAllow());

        const response = await upepService.enforce(
          makeRequest({ protocol_source: protocol }),
        );
        expect(response.allowed).toBe(true);
      },
    );
  });
});
