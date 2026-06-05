import { Test, TestingModule } from '@nestjs/testing';
import { GuardianAgentService } from './guardian-agent.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';
import { REDIS_CLIENT } from '../../config/redis.module';

describe('GuardianAgentService', () => {
  let service: GuardianAgentService;

  const mockPrisma = {
    guardianAgent: {
      count: jest.fn(),
      findFirst: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
      findMany: jest.fn(),
      findUnique: jest.fn(),
    },
    agent: {
      findUnique: jest.fn(),
    },
    anomalyScoreRecord: {
      findFirst: jest.fn(),
      findMany: jest.fn(),
      count: jest.fn(),
    },
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockRedis = {
    setex: jest.fn().mockResolvedValue('OK'),
    del: jest.fn().mockResolvedValue(1),
    get: jest.fn().mockResolvedValue(null),
    publish: jest.fn().mockResolvedValue(1),
  };

  // Sprint 36: OpenFGA mock — syncGuardianRegistration is a no-op when unavailable
  const mockOpenFga = {
    isAvailable: jest.fn().mockReturnValue(false),
    syncGuardianRegistration: jest.fn().mockResolvedValue(undefined),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        GuardianAgentService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: OpenFgaService, useValue: mockOpenFga },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<GuardianAgentService>(GuardianAgentService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('registerGuardianAgent', () => {
    it('should register a new guardian agent and return API key', async () => {
      mockPrisma.guardianAgent.count.mockResolvedValue(0);
      mockPrisma.guardianAgent.findFirst.mockResolvedValue(null);
      mockPrisma.guardianAgent.create.mockResolvedValue({
        id: 'guardian-1',
        name: 'test-guardian',
        spiffeId: 'spiffe://agentiam.local/guardians/test',
        guardianType: 'MONITOR',
        description: 'Test guardian',
        monitoredAgents: ['*'],
        anomalyStreamEnabled: true,
        status: 'ACTIVE',
        registeredAt: new Date(),
        lastActiveAt: null,
      });

      const result = await service.registerGuardianAgent({
        name: 'test-guardian',
        spiffeId: 'spiffe://agentiam.local/guardians/test',
        guardianType: 'MONITOR',
        description: 'Test guardian',
      });

      expect(result.guardian.name).toBe('test-guardian');
      expect(result.apiKey).toMatch(/^guardian_/);
      expect(mockRedis.setex).toHaveBeenCalledTimes(2); // registration + key cache
    });

    it('should throw ConflictException if name already exists', async () => {
      mockPrisma.guardianAgent.count.mockResolvedValue(0);
      mockPrisma.guardianAgent.findFirst.mockResolvedValue({ id: 'existing' });

      await expect(
        service.registerGuardianAgent({
          name: 'existing-guardian',
          spiffeId: 'spiffe://agentiam.local/guardians/new',
          guardianType: 'MONITOR',
        }),
      ).rejects.toThrow('already exists');
    });

    it('should throw BadRequestException if max agents reached', async () => {
      mockPrisma.guardianAgent.count.mockResolvedValue(100);

      await expect(
        service.registerGuardianAgent({
          name: 'new-guardian',
          spiffeId: 'spiffe://agentiam.local/guardians/new',
          guardianType: 'MONITOR',
        }),
      ).rejects.toThrow('Maximum guardian agent limit');
    });
  });

  describe('queryAuthorization', () => {
    it('should return ALLOW for a healthy agent with no anomalies', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        id: 'agent-1',
        spiffeId: 'spiffe://test',
        status: 'ACTIVE',
        capabilityManifest: { allowedResources: ['*'], allowedTools: [] },
      });
      mockPrisma.anomalyScoreRecord.findFirst.mockResolvedValue(null);
      mockRedis.get.mockResolvedValue(null);

      const result = await service.queryAuthorization(
        { agentSpiffeId: 'spiffe://test', resource: 'db://test', action: 'read' },
        'guardian-1',
      );

      expect(result.decision).toBe('ALLOW');
      expect(result.policiesEvaluated).toContain('agent-status-check');
    });

    it('should return DENY for a suspended agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        id: 'agent-1',
        spiffeId: 'spiffe://test',
        status: 'SUSPENDED',
        capabilityManifest: null,
      });
      mockPrisma.anomalyScoreRecord.findFirst.mockResolvedValue(null);
      mockRedis.get.mockResolvedValue(null);

      const result = await service.queryAuthorization(
        { agentSpiffeId: 'spiffe://test', resource: 'db://test', action: 'read' },
        'guardian-1',
      );

      expect(result.decision).toBe('DENY');
      expect(result.reason).toContain('SUSPENDED');
    });

    it('should return DENY for an agent with BLOCK anomaly score', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        id: 'agent-1',
        spiffeId: 'spiffe://test',
        status: 'ACTIVE',
        capabilityManifest: null,
      });
      mockPrisma.anomalyScoreRecord.findFirst.mockResolvedValue({
        overallScore: 0.97,
        responseLevel: 'BLOCK',
      });
      mockRedis.get.mockResolvedValue(null);

      const result = await service.queryAuthorization(
        { agentSpiffeId: 'spiffe://test', resource: 'db://test', action: 'read' },
        'guardian-1',
      );

      expect(result.decision).toBe('DENY');
      expect(result.reason).toContain('BLOCK');
    });

    it('should return DENY for a revoked agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        id: 'agent-1',
        spiffeId: 'spiffe://test',
        status: 'ACTIVE',
        capabilityManifest: null,
      });
      mockPrisma.anomalyScoreRecord.findFirst.mockResolvedValue(null);
      mockRedis.get.mockResolvedValue(JSON.stringify({ revocationId: 'rev-1' }));

      const result = await service.queryAuthorization(
        { agentSpiffeId: 'spiffe://test', resource: 'db://test', action: 'read' },
        'guardian-1',
      );

      expect(result.decision).toBe('DENY');
      expect(result.reason).toContain('revocation');
    });
  });

  describe('authenticateByApiKey', () => {
    it('should return guardian for valid API key (Redis cache hit)', async () => {
      mockRedis.get.mockResolvedValue('guardian-1');
      mockPrisma.guardianAgent.findUnique.mockResolvedValue({
        id: 'guardian-1',
        name: 'test-guardian',
      });

      const result = await service.authenticateByApiKey('guardian_valid_key');

      expect(result).not.toBeNull();
      expect(result?.id).toBe('guardian-1');
    });

    it('should return null for invalid API key', async () => {
      mockRedis.get.mockResolvedValue(null);
      mockPrisma.guardianAgent.findFirst.mockResolvedValue(null);

      const result = await service.authenticateByApiKey('invalid_key');

      expect(result).toBeNull();
    });
  });
});
