import { Test, TestingModule } from '@nestjs/testing';
import { EmergencyRevocationService } from './emergency-revocation.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SsfHubService } from '../ssf/ssf-hub.service';
import { REDIS_CLIENT } from '../../config/redis.module';

describe('EmergencyRevocationService', () => {
  let service: EmergencyRevocationService;

  const mockAgent = {
    id: 'agent-uuid-1',
    spiffeId: 'spiffe://agentiam.local/test/agent',
    name: 'Test Agent',
    status: 'ACTIVE',
  };

  const mockPrisma = {
    agent: {
      findUnique: jest.fn(),
      update: jest.fn().mockResolvedValue({}),
    },
    agentCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 3 }),
    },
    jitCredential: {
      updateMany: jest.fn().mockResolvedValue({ count: 1 }),
    },
    delegationChain: {
      updateMany: jest.fn().mockResolvedValue({ count: 2 }),
    },
    revocationEvent: {
      create: jest.fn().mockResolvedValue({ id: 'rev-1', initiatedAt: new Date() }),
      update: jest.fn().mockResolvedValue({}),
      findMany: jest.fn().mockResolvedValue([]),
      count: jest.fn().mockResolvedValue(0),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockRedis = {
    setex: jest.fn().mockResolvedValue('OK'),
    keys: jest.fn().mockResolvedValue([]),
    del: jest.fn().mockResolvedValue(0),
    publish: jest.fn().mockResolvedValue(1),
    get: jest.fn().mockResolvedValue(null),
  };

  const mockSsfHub = {
    publishEvent: jest.fn().mockResolvedValue({}),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        EmergencyRevocationService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
        { provide: SsfHubService, useValue: mockSsfHub },
      ],
    }).compile();

    service = module.get<EmergencyRevocationService>(EmergencyRevocationService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('executeRevocation', () => {
    it('should execute full revocation (ALL scope) successfully', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const result = await service.executeRevocation({
        agentIdentifier: 'spiffe://agentiam.local/test/agent',
        scope: 'ALL',
        reason: 'SECURITY_INCIDENT',
        justification: 'Suspected credential compromise detected',
        suspendAgent: true,
      });

      expect(result.agentSpiffeId).toBe(mockAgent.spiffeId);
      expect(result.scope).toBe('ALL');
      expect(result.credentialsRevoked).toBe(3);
      expect(result.jitCredentialsRevoked).toBe(1);
      expect(result.delegationChainsTerminated).toBe(2);
      expect(result.ssfSignalPropagated).toBe(true);
      expect(mockSsfHub.publishEvent).toHaveBeenCalledWith(
        expect.objectContaining({ signalType: 'credential-compromise', severity: 'CRITICAL' }),
      );
    });

    it('should complete revocation within 30s target latency', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const result = await service.executeRevocation({
        agentIdentifier: mockAgent.spiffeId,
        scope: 'CREDENTIALS',
        reason: 'POLICY_VIOLATION',
        justification: 'Policy violation detected during audit',
      });

      expect(result.withinTargetLatency).toBe(true);
      expect(result.latencyMs).toBeLessThan(30000);
    });

    it('should throw NotFoundException for unknown agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(
        service.executeRevocation({
          agentIdentifier: 'spiffe://unknown/agent',
          scope: 'ALL',
          reason: 'MANUAL_OVERRIDE',
          justification: 'Manual override by security team',
        }),
      ).rejects.toThrow('not found');
    });

    it('should skip JIT and delegation actions for CREDENTIALS scope', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const result = await service.executeRevocation({
        agentIdentifier: mockAgent.spiffeId,
        scope: 'CREDENTIALS',
        reason: 'COMPROMISED_CREDENTIAL',
        justification: 'Credentials compromised',
      });

      expect(result.jitCredentialsRevoked).toBe(0);
      expect(result.delegationChainsTerminated).toBe(0);
      expect(result.credentialsRevoked).toBe(3);
    });
  });

  describe('isRevoked', () => {
    it('should return true when revocation is cached', async () => {
      mockRedis.get.mockResolvedValue(JSON.stringify({ revocationId: 'rev-1' }));

      const result = await service.isRevoked('spiffe://test/agent');

      expect(result).toBe(true);
    });

    it('should return false when no revocation cached', async () => {
      mockRedis.get.mockResolvedValue(null);

      const result = await service.isRevoked('spiffe://test/agent');

      expect(result).toBe(false);
    });
  });
});
