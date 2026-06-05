import { Test, TestingModule } from '@nestjs/testing';
import { AuthZENService } from './authzen.service';
import { PolicyEngineService } from '../policy-engine/policy-engine.service';
import { CedarPolicyService } from '../cedar-policy/cedar-policy.service';
import { ReBACService } from '../rebac/rebac.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';

/**
 * AuthZEN API Tests — Sprint 12 Task 12.5
 *
 * Validates:
 * - AuthZEN evaluation returns compliant response format
 * - Multiple policy engines are orchestrated
 * - Batch evaluation works correctly
 */
describe('AuthZENService', () => {
  let service: AuthZENService;
  let policyEngine: any;
  let cedarPolicy: any;
  let rebacService: any;
  let auditService: any;

  beforeEach(async () => {
    auditService = { emit: jest.fn().mockResolvedValue({}) };

    policyEngine = {
      enrichInput: jest.fn().mockResolvedValue({
        agentId: 'spiffe://test/agent1',
        resource: 'database:users',
        action: 'read',
        attestationLevel: 'STANDARD',
      }),
      evaluate: jest.fn().mockResolvedValue({
        allowed: true,
        reason: 'ABAC allows',
        policyId: 'builtin:default-allow',
        evaluatedAt: new Date(),
      }),
    };

    cedarPolicy = {
      evaluate: jest.fn().mockResolvedValue({
        allowed: true,
        reason: 'Cedar permits',
        matchedPolicies: ['cedar-allow-read-all'],
        evaluatedAt: new Date(),
      }),
    };

    rebacService = {
      check: jest.fn().mockResolvedValue({
        allowed: true,
        matchingTuples: [{ subject: 'agent1', relation: 'reader', object: 'database:users' }],
        reason: 'ReBAC allows',
        evaluatedAt: new Date(),
      }),
    };

    // Sprint 36: OpenFGA disabled in unit tests — falls back to Prisma ReBAC
    const mockOpenFga = {
      isAvailable: jest.fn().mockReturnValue(false),
      check: jest.fn().mockResolvedValue({ allowed: false }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AuthZENService,
        { provide: PolicyEngineService, useValue: policyEngine },
        { provide: CedarPolicyService, useValue: cedarPolicy },
        { provide: ReBACService, useValue: rebacService },
        { provide: AuditService, useValue: auditService },
        { provide: OpenFgaService, useValue: mockOpenFga },
      ],
    }).compile();

    service = module.get<AuthZENService>(AuthZENService);
  });

  describe('evaluate', () => {
    it('should return AuthZEN-compliant allow response', async () => {
      const result = await service.evaluate({
        subject: { type: 'agent', id: 'spiffe://test/agent1' },
        resource: { type: 'database', id: 'database:users' },
        action: { name: 'read' },
      });

      expect(result.decision).toBe(true);
      expect(result.context).toBeDefined();
      expect(result.context!.reason_admin).toBeDefined();
      expect(result.context!.reason_user).toBeDefined();
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'AUTHZEN_EVALUATION' }),
      );
    });

    it('should deny when any engine returns deny', async () => {
      policyEngine.evaluate.mockResolvedValue({
        allowed: false,
        reason: 'ABAC denies — production requires HIGH attestation',
        policyId: 'builtin:production-attestation',
        evaluatedAt: new Date(),
      });

      const result = await service.evaluate({
        subject: { type: 'agent', id: 'spiffe://test/agent1' },
        resource: { type: 'database', id: 'database:users' },
        action: { name: 'read' },
      });

      expect(result.decision).toBe(false);
      expect(result.context!.reason_admin!.en).toContain('ABAC');
    });

    it('should check ReBAC when subject type is agent', async () => {
      await service.evaluate({
        subject: { type: 'agent', id: 'spiffe://test/agent1' },
        resource: { type: 'document', id: 'docs:project' },
        action: { name: 'read' },
      });

      expect(rebacService.check).toHaveBeenCalledWith(
        'spiffe://test/agent1', 'docs:project', 'document', 'reader', undefined,
      );
    });
  });

  describe('evaluateBatch', () => {
    it('should evaluate multiple requests in parallel', async () => {
      const result = await service.evaluateBatch({
        evaluations: [
          {
            subject: { type: 'agent', id: 'agent1' },
            resource: { type: 'db', id: 'db:users' },
            action: { name: 'read' },
          },
          {
            subject: { type: 'agent', id: 'agent2' },
            resource: { type: 'db', id: 'db:logs' },
            action: { name: 'read' },
          },
        ],
      });

      expect(result.evaluations).toHaveLength(2);
      expect(result.evaluations[0].decision).toBe(true);
      expect(result.evaluations[1].decision).toBe(true);
    });
  });
});
