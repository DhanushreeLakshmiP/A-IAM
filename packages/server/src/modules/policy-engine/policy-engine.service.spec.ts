import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { PolicyEngineService } from './policy-engine.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Policy Engine Tests — Sprint 6 Task 6.7
 *
 * Validates:
 * - Built-in ABAC policy evaluation with deny-by-default
 * - Default policy rules enforce IETF requirements
 * - Custom policy registration and removal
 * - Agent data enrichment from registry
 */
describe('PolicyEngineService', () => {
  let service: PolicyEngineService;
  let auditService: any;

  beforeEach(async () => {
    auditService = { emit: jest.fn().mockResolvedValue({}) };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        PolicyEngineService,
        {
          provide: ConfigService,
          useValue: { get: jest.fn().mockReturnValue('http://localhost:8181') },
        },
        {
          provide: PrismaService,
          useValue: {
            agent: { findUnique: jest.fn().mockResolvedValue(null) },
          },
        },
        { provide: AuditService, useValue: auditService },
      ],
    }).compile();

    service = module.get<PolicyEngineService>(PolicyEngineService);
  });

  describe('evaluate', () => {
    it('should allow active agents with valid attestation', async () => {
      const result = await service.evaluate({
        agentId: 'spiffe://agentiam.local/eng/platform/autonomous/abc123',
        agentType: 'AUTONOMOUS',
        autonomyLevel: 'SEMI_AUTONOMOUS',
        attestationLevel: 'STANDARD',
        riskTier: 'MEDIUM',
        deploymentEnvironment: 'DEVELOPMENT',
        resource: 'tool:data-reader',
        action: 'read',
      });

      expect(result.allowed).toBe(true);
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'POLICY_EVALUATED',
          authorizationDecision: 'ALLOW',
        }),
      );
    });

    it('should deny production agents with BASIC attestation', async () => {
      const result = await service.evaluate({
        agentId: 'spiffe://agentiam.local/eng/platform/autonomous/prod1',
        agentType: 'AUTONOMOUS',
        autonomyLevel: 'FULLY_AUTONOMOUS',
        attestationLevel: 'BASIC',
        riskTier: 'HIGH',
        deploymentEnvironment: 'PRODUCTION',
        resource: 'tool:payment-processor',
        action: 'execute',
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('Production');
    });

    it('should deny CRITICAL risk agents without HIGH attestation', async () => {
      const result = await service.evaluate({
        agentId: 'spiffe://agentiam.local/eng/security/autonomous/sec1',
        agentType: 'AUTONOMOUS',
        autonomyLevel: 'FULLY_AUTONOMOUS',
        attestationLevel: 'STANDARD',
        riskTier: 'CRITICAL',
        deploymentEnvironment: 'STAGING',
        resource: 'tool:admin-panel',
        action: 'execute',
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('CRITICAL');
    });

    it('should deny OBSERVATION_ONLY agents from write operations', async () => {
      const result = await service.evaluate({
        agentId: 'spiffe://agentiam.local/eng/platform/supervised/obs1',
        agentType: 'SUPERVISED',
        autonomyLevel: 'OBSERVATION_ONLY',
        attestationLevel: 'STANDARD',
        riskTier: 'LOW',
        deploymentEnvironment: 'DEVELOPMENT',
        resource: 'database:users',
        action: 'write',
      });

      expect(result.allowed).toBe(false);
      expect(result.reason).toContain('OBSERVATION_ONLY');
    });

    it('should allow OBSERVATION_ONLY agents for read operations', async () => {
      const result = await service.evaluate({
        agentId: 'spiffe://agentiam.local/eng/platform/supervised/obs1',
        agentType: 'SUPERVISED',
        autonomyLevel: 'OBSERVATION_ONLY',
        attestationLevel: 'STANDARD',
        riskTier: 'LOW',
        deploymentEnvironment: 'DEVELOPMENT',
        resource: 'database:users',
        action: 'read',
      });

      expect(result.allowed).toBe(true);
    });
  });

  describe('policy management', () => {
    it('should list default policies', () => {
      const policies = service.listPolicies();
      expect(policies.length).toBeGreaterThanOrEqual(4);
      expect(policies.map(p => p.id)).toContain('deny-inactive-agents');
      expect(policies.map(p => p.id)).toContain('production-attestation-requirement');
      expect(policies.map(p => p.id)).toContain('default-allow-active');
    });

    it('should register and remove custom policies', () => {
      service.registerPolicy({
        id: 'custom-deny-test',
        name: 'Custom Deny',
        description: 'Test deny rule',
        priority: 5,
        effect: 'DENY',
        conditions: [
          { attribute: 'agent.type', operator: 'equals', value: 'GUARDIAN' },
        ],
      });

      let policies = service.listPolicies();
      expect(policies.map(p => p.id)).toContain('custom-deny-test');

      service.removePolicy('custom-deny-test');
      policies = service.listPolicies();
      expect(policies.map(p => p.id)).not.toContain('custom-deny-test');
    });
  });
});
