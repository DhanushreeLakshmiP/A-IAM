import { Test, TestingModule } from '@nestjs/testing';
import { CedarPolicyService } from './cedar-policy.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Cedar Policy Engine Tests — Sprint 12 Task 12.4
 *
 * Validates:
 * - Cedar permit policies allow access
 * - Cedar forbid policies deny access (and override permits)
 * - Cedar conditional policies evaluate correctly
 * - Policy registration and removal
 */
describe('CedarPolicyService', () => {
  let service: CedarPolicyService;
  let auditService: any;

  beforeEach(async () => {
    auditService = { emit: jest.fn().mockResolvedValue({}) };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        CedarPolicyService,
        {
          provide: PrismaService,
          useValue: {
            agent: { findUnique: jest.fn().mockResolvedValue(null) },
          },
        },
        { provide: AuditService, useValue: auditService },
      ],
    }).compile();

    service = module.get<CedarPolicyService>(CedarPolicyService);
  });

  describe('evaluate', () => {
    it('should allow read via default permit policy', async () => {
      const result = await service.evaluate(
        'spiffe://agentiam.local/eng/platform/agent1',
        'docs:project-phoenix',
        'read',
      );

      expect(result.allowed).toBe(true);
      expect(result.matchedPolicies).toContain('cedar-allow-read-all');
    });

    it('should deny when forbid policy matches', async () => {
      const result = await service.evaluate(
        'spiffe://agentiam.local/eng/platform/agent1',
        'docs:project-phoenix',
        'write',
        { autonomyLevel: 'OBSERVATION_ONLY' },
      );

      expect(result.allowed).toBe(false);
      expect(result.matchedPolicies).toContain('cedar-forbid-observation-write');
    });

    it('should emit CEDAR_POLICY_EVALUATED audit event', async () => {
      await service.evaluate(
        'spiffe://test/agent1',
        'resource1',
        'read',
      );

      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'CEDAR_POLICY_EVALUATED',
          metadata: expect.objectContaining({ policyLanguage: 'CEDAR' }),
        }),
      );
    });
  });

  describe('policy management', () => {
    it('should register a custom Cedar policy', () => {
      const policy = service.registerPolicy(
        'custom-permit',
        'Custom Permit',
        'Custom permit rule',
        'permit(principal == Agent::"spiffe://test/agent1", action == Action::"execute", resource == Resource::"tool:calculator");',
      );

      expect(policy.policyId).toBe('custom-permit');
      expect(policy.effect).toBe('permit');
      expect(policy.principalConstraint).toContain('spiffe://test/agent1');
    });

    it('should list default policies', () => {
      const policies = service.listPolicies();
      expect(policies.length).toBeGreaterThanOrEqual(3);
      expect(policies.map((p) => p.policyId)).toContain('cedar-allow-read-all');
      expect(policies.map((p) => p.policyId)).toContain('cedar-forbid-deprovisioned');
    });

    it('should remove a policy', () => {
      const removed = service.removePolicy('cedar-allow-read-all');
      expect(removed).toBe(true);
      expect(service.listPolicies().map((p) => p.policyId)).not.toContain('cedar-allow-read-all');
    });

    it('should correctly parse forbid with when condition', () => {
      const policy = service.registerPolicy(
        'test-forbid-when',
        'Test',
        'Test forbid with when',
        'forbid(principal, action, resource) when { context.sensitivity == "RESTRICTED" };',
      );

      expect(policy.effect).toBe('forbid');
      expect(policy.conditions).toHaveLength(1);
      expect(policy.conditions[0].type).toBe('when');
    });
  });
});
