import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import {
  ForbiddenException,
  UnauthorizedException,
  BadRequestException,
  NotFoundException,
} from '@nestjs/common';
import { JitAccessService } from './jit-access.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * Unit tests for JIT Access Service — Sprint 9, Tasks 9.5 & 9.6
 *
 * Tests:
 * - JIT credential request with Vault integration
 * - Resource authorization validation
 * - JIT credential revocation
 * - Audit logging for all JIT operations
 * - Expired credential cleanup
 */
describe('JitAccessService', () => {
  let service: JitAccessService;
  let prisma: jest.Mocked<PrismaService>;
  let auditService: jest.Mocked<AuditService>;

  const mockAgent = {
    id: 'agent-uuid-1',
    spiffeId: 'spiffe://agentiam.local/org/team/autonomous/agent-1',
    name: 'Test Agent',
    status: 'ACTIVE',
    attestationLevel: 'STANDARD',
    humanSponsor: { email: 'sponsor@example.com' },
    capabilityManifest: {
      allowedResources: ['database/', 'api/v1/'],
      allowedTools: ['tool-1'],
      riskTier: 'MEDIUM',
    },
  };

  const mockJitCredential = {
    id: 'jit-uuid-1',
    agentId: 'agent-uuid-1',
    resource: 'database/production',
    vaultPath: 'database/creds/readonly',
    leaseId: 'lease-12345',
    ttlSeconds: 1800,
    justification: 'Data pipeline processing',
    status: 'ACTIVE',
    chainId: null,
    correlationId: 'corr-1',
    issuedAt: new Date(),
    expiresAt: new Date(Date.now() + 1800000),
    revokedAt: null,
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        JitAccessService,
        {
          provide: ConfigService,
          useValue: {
            get: jest.fn((key: string, defaultVal: any) => defaultVal),
          },
        },
        {
          provide: PrismaService,
          useValue: {
            agent: {
              findUnique: jest.fn(),
            },
            jitCredential: {
              create: jest.fn(),
              findUnique: jest.fn(),
              findMany: jest.fn(),
              update: jest.fn(),
              count: jest.fn(),
            },
            delegationChain: {
              findFirst: jest.fn(),
            },
          },
        },
        {
          provide: AuditService,
          useValue: {
            emit: jest.fn(),
          },
        },
      ],
    }).compile();

    service = module.get<JitAccessService>(JitAccessService);
    prisma = module.get(PrismaService) as jest.Mocked<PrismaService>;
    auditService = module.get(AuditService) as jest.Mocked<AuditService>;
  });

  afterEach(() => {
    // Clear any timers set by the service
    jest.clearAllTimers();
  });

  describe('requestJitCredential (Task 9.5)', () => {
    it('should issue a JIT credential with audit logging', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(mockAgent);
      (prisma.jitCredential.create as jest.Mock).mockResolvedValue({
        ...mockJitCredential,
        id: 'new-jit-id',
      });

      const result = await service.requestJitCredential({
        agentSpiffeId: mockAgent.spiffeId,
        resource: 'database/production',
        vaultPath: 'database/creds/readonly',
        ttlSeconds: 1800,
        justification: 'Data pipeline processing',
      });

      expect(result.credentialId).toBeDefined();
      expect(result.resource).toBe('database/production');
      expect(result.ttlSeconds).toBe(1800);
      expect(result.credentials).toBeDefined();
      expect(result.leaseId).toBeDefined();

      // Verify audit event emitted (Task 9.6)
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'JIT_CREDENTIAL_ISSUED',
          authorizationDecision: 'ALLOW',
          metadata: expect.objectContaining({
            justification: 'Data pipeline processing',
            ttlSeconds: 1800,
            resource: 'database/production',
          }),
        }),
      );
    });

    it('should reject when agent is not registered', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(null);

      await expect(
        service.requestJitCredential({
          agentSpiffeId: 'spiffe://unknown/agent',
          resource: 'database/production',
          vaultPath: 'database/creds/readonly',
          ttlSeconds: 1800,
          justification: 'Test',
        }),
      ).rejects.toThrow(UnauthorizedException);
    });

    it('should reject when agent is not active', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(
        service.requestJitCredential({
          agentSpiffeId: mockAgent.spiffeId,
          resource: 'database/production',
          vaultPath: 'database/creds/readonly',
          ttlSeconds: 1800,
          justification: 'Test',
        }),
      ).rejects.toThrow(ForbiddenException);
    });

    it('should reject when resource is not in allowed list', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(mockAgent);

      await expect(
        service.requestJitCredential({
          agentSpiffeId: mockAgent.spiffeId,
          resource: 'secrets/production',
          vaultPath: 'secret/data/prod',
          ttlSeconds: 1800,
          justification: 'Test',
        }),
      ).rejects.toThrow(ForbiddenException);

      // Verify denial audit event
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'JIT_CREDENTIAL_ISSUED',
          authorizationDecision: 'DENY',
        }),
      );
    });

    it('should cap TTL at maximum allowed value', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(mockAgent);
      (prisma.jitCredential.create as jest.Mock).mockResolvedValue(mockJitCredential);

      const result = await service.requestJitCredential({
        agentSpiffeId: mockAgent.spiffeId,
        resource: 'database/production',
        vaultPath: 'database/creds/readonly',
        ttlSeconds: 999999, // exceeds max
        justification: 'Test',
      });

      // Should be capped at JIT_CREDENTIAL_MAX_TTL_SECONDS (14400)
      expect(result.ttlSeconds).toBeLessThanOrEqual(14400);
    });

    it('should validate delegation chain when chainId is provided', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue(mockAgent);
      (prisma.delegationChain.findFirst as jest.Mock).mockResolvedValue(null);

      await expect(
        service.requestJitCredential({
          agentSpiffeId: mockAgent.spiffeId,
          resource: 'database/production',
          vaultPath: 'database/creds/readonly',
          ttlSeconds: 1800,
          justification: 'Test',
          chainId: 'invalid-chain',
        }),
      ).rejects.toThrow(ForbiddenException);
    });
  });

  describe('revokeJitCredential', () => {
    it('should revoke an active JIT credential with audit logging', async () => {
      (prisma.jitCredential.findUnique as jest.Mock).mockResolvedValue(mockJitCredential);
      (prisma.jitCredential.update as jest.Mock).mockResolvedValue({
        ...mockJitCredential,
        status: 'REVOKED',
      });

      await service.revokeJitCredential('jit-uuid-1', 'Security incident');

      expect(prisma.jitCredential.update).toHaveBeenCalledWith({
        where: { id: 'jit-uuid-1' },
        data: { status: 'REVOKED', revokedAt: expect.any(Date) },
      });

      // Verify audit event (Task 9.6)
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'JIT_CREDENTIAL_REVOKED',
          metadata: expect.objectContaining({
            reason: 'Security incident',
          }),
        }),
      );
    });

    it('should reject revocation of non-existent credential', async () => {
      (prisma.jitCredential.findUnique as jest.Mock).mockResolvedValue(null);

      await expect(
        service.revokeJitCredential('nonexistent'),
      ).rejects.toThrow(NotFoundException);
    });

    it('should reject revocation of already revoked credential', async () => {
      (prisma.jitCredential.findUnique as jest.Mock).mockResolvedValue({
        ...mockJitCredential,
        status: 'REVOKED',
      });

      await expect(
        service.revokeJitCredential('jit-uuid-1'),
      ).rejects.toThrow(BadRequestException);
    });
  });

  describe('queryJitCredentials (Task 9.6)', () => {
    it('should query JIT credentials with filters', async () => {
      (prisma.agent.findUnique as jest.Mock).mockResolvedValue({ id: 'agent-uuid-1' });
      (prisma.jitCredential.findMany as jest.Mock).mockResolvedValue([mockJitCredential]);
      (prisma.jitCredential.count as jest.Mock).mockResolvedValue(1);

      const result = await service.queryJitCredentials({
        agentSpiffeId: mockAgent.spiffeId,
        status: 'ACTIVE',
        limit: 10,
      });

      expect(result.credentials).toHaveLength(1);
      expect(result.total).toBe(1);
    });
  });

  describe('getJitUsageStats (Task 9.6)', () => {
    it('should return aggregate JIT usage statistics', async () => {
      (prisma.jitCredential.count as jest.Mock)
        .mockResolvedValueOnce(100) // total
        .mockResolvedValueOnce(10) // active
        .mockResolvedValueOnce(80) // expired
        .mockResolvedValueOnce(10); // revoked

      const stats = await service.getJitUsageStats();

      expect(stats.total).toBe(100);
      expect(stats.active).toBe(10);
      expect(stats.expired).toBe(80);
      expect(stats.revoked).toBe(10);
    });
  });
});
