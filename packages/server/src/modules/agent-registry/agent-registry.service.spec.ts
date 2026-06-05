import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { BadRequestException, ConflictException, ForbiddenException, NotFoundException } from '@nestjs/common';
import { AgentRegistryService } from './agent-registry.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { KeycloakService } from '../keycloak/keycloak.service';
import { SpireService } from '../spire/spire.service';

describe('AgentRegistryService', () => {
  let service: AgentRegistryService;

  const mockPrisma: any = {
    agent: {
      findUnique: jest.fn(),
      findMany: jest.fn(),
      create: jest.fn(),
      update: jest.fn(),
      delete: jest.fn(),
      count: jest.fn(),
      groupBy: jest.fn(),
    },
    humanSponsor: {
      findUnique: jest.fn(),
    },
    capabilityManifest: {
      create: jest.fn(),
      upsert: jest.fn(),
    },
    agentCredential: {
      updateMany: jest.fn(),
    },
    attestationRecord: {
      create: jest.fn().mockResolvedValue({}),
      findFirst: jest.fn().mockResolvedValue(null),
      update: jest.fn().mockResolvedValue({}),
    },
    $transaction: jest.fn((fn: any) => fn(mockPrisma)),
  };

  // Sprint 3: Mock SpireService (Task 3.1)
  const mockSpireService = {
    createRegistrationEntry: jest.fn().mockResolvedValue({
      id: 'spire-entry-1',
      spiffeId: 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345',
      parentId: 'spiffe://agentiam.local/spire/agent',
      selectors: [{ type: 'k8s', value: 'ns:acme-corp-agents' }],
      ttl: 900,
      admin: false,
      createdAt: new Date().toISOString(),
    }),
    deleteRegistrationEntry: jest.fn().mockResolvedValue(undefined),
    buildK8sSelectors: jest.fn().mockReturnValue([
      { type: 'k8s', value: 'ns:acme-corp-agents' },
      { type: 'k8s', value: 'sa:code-review-agent' },
    ]),
    listEntriesForSpiffeId: jest.fn().mockResolvedValue([]),
  };

  const mockAuditService = {
    emit: jest.fn().mockResolvedValue({}),
  };

  const mockKeycloakService = {
    validateSponsor: jest.fn().mockResolvedValue({
      id: 'kc-user-1',
      username: 'alice',
      email: 'alice@acme-corp.example',
      firstName: 'Alice',
      lastName: 'Smith',
      enabled: true,
    }),
    findUserById: jest.fn(),
    findUserByEmail: jest.fn(),
  };

  const mockConfigService = {
    get: jest.fn((key: string, defaultValue?: any) => {
      const config: Record<string, any> = {
        'app.trustDomain': 'agentiam.local',
      };
      return config[key] ?? defaultValue;
    }),
  };

  const validDto: any = {
    name: 'code-review-agent',
    description: 'Automated code review',
    agentType: 'AUTONOMOUS',
    autonomyLevel: 'SEMI_AUTONOMOUS',
    deploymentEnvironment: 'DEVELOPMENT',
    humanSponsorId: '550e8400-e29b-41d4-a716-446655440000',
    organization: 'acme-corp',
    team: 'platform-eng',
  };

  const mockSponsor = {
    id: validDto.humanSponsorId,
    externalId: 'kc-ext-1',
    email: 'alice@acme-corp.example',
    displayName: 'Alice Smith',
    isActive: true,
    idpSource: 'keycloak',
  };

  const mockAgent = {
    id: 'agent-uuid-1',
    spiffeId: 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345',
    name: 'code-review-agent',
    description: 'Automated code review',
    agentType: 'AUTONOMOUS',
    status: 'ACTIVE',
    autonomyLevel: 'SEMI_AUTONOMOUS',
    deploymentEnvironment: 'DEVELOPMENT',
    humanSponsorId: validDto.humanSponsorId,
    trustDomain: 'agentiam.local',
    organization: 'acme-corp',
    team: 'platform-eng',
    instanceId: 'abc12345',
    version: 1,
    deletedAt: null,
    expiresAt: null,
    createdAt: new Date(),
    updatedAt: new Date(),
    humanSponsor: mockSponsor,
    capabilityManifest: {
      id: 'cap-1',
      capabilities: [],
      allowedTools: [],
      allowedResources: [],
      maxDelegationDepth: 3,
      riskTier: 'MEDIUM',
    },
    credentials: [],
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        AgentRegistryService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: KeycloakService, useValue: mockKeycloakService },
        { provide: ConfigService, useValue: mockConfigService },
        // Sprint 3: SpireService injected into AgentRegistryService (Task 3.1)
        { provide: SpireService, useValue: mockSpireService },
      ],
    }).compile();

    service = module.get<AgentRegistryService>(AgentRegistryService);
    jest.clearAllMocks();

    // Default mocks needed by Sprint 3 integration
    mockSpireService.createRegistrationEntry.mockResolvedValue({
      id: 'spire-entry-1',
      spiffeId: 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345',
      parentId: 'spiffe://agentiam.local/spire/agent',
      selectors: [],
      ttl: 900,
      admin: false,
      createdAt: new Date().toISOString(),
    });
    mockSpireService.deleteRegistrationEntry.mockResolvedValue(undefined);
    mockSpireService.buildK8sSelectors.mockReturnValue([
      { type: 'k8s', value: 'ns:acme-corp-agents' },
    ]);
    mockPrisma.attestationRecord.create.mockResolvedValue({});
    mockPrisma.attestationRecord.findFirst.mockResolvedValue(null);
    mockPrisma.attestationRecord.update.mockResolvedValue({});
  });

  // ─── createAgent (Task 2.1) ────────────────────────────────────────────────

  describe('createAgent', () => {
    it('should register a new agent with auto-generated SPIFFE ID', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null) // collision check
        .mockResolvedValueOnce(mockAgent); // findAgentById after creation
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      const result = await service.createAgent(validDto);

      expect(result).toBeDefined();
      expect(result.spiffeId).toMatch(/^spiffe:\/\/agentiam\.local\/acme-corp\/platform-eng\/autonomous\//);
      expect(mockPrisma.agent.create).toHaveBeenCalled();
      expect(mockPrisma.capabilityManifest.create).toHaveBeenCalled();
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'AGENT_REGISTERED' }),
      );
    });

    it('should use default trust domain when not provided', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent(validDto);

      expect(mockPrisma.agent.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ trustDomain: 'agentiam.local' }),
        }),
      );
    });

    it('should use custom trust domain when provided', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent({ ...validDto, trustDomain: 'custom.domain' });

      expect(mockPrisma.agent.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ trustDomain: 'custom.domain' }),
        }),
      );
    });

    it('should create capability manifest with provided values', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      const dtoWithCaps = {
        ...validDto,
        capabilities: ['code:review', 'pr:comment'],
        allowedTools: ['spiffe://agentiam.local/tools/github'],
        maxDelegationDepth: 2,
        riskTier: 'HIGH' as const,
      };

      await service.createAgent(dtoWithCaps);

      expect(mockPrisma.capabilityManifest.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            capabilities: ['code:review', 'pr:comment'],
            allowedTools: ['spiffe://agentiam.local/tools/github'],
            maxDelegationDepth: 2,
            riskTier: 'HIGH',
          }),
        }),
      );
    });

    it('should reject registration when sponsor not found in local DB', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(null);

      await expect(service.createAgent(validDto)).rejects.toThrow(BadRequestException);
    });

    it('should reject registration when sponsor is inactive', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue({
        ...mockSponsor,
        isActive: false,
      });

      await expect(service.createAgent(validDto)).rejects.toThrow(BadRequestException);
    });

    it('should reject registration when sponsor fails Keycloak validation (Task 2.5)', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockKeycloakService.validateSponsor.mockRejectedValue(
        new ForbiddenException('Human sponsor not found in corporate IdP'),
      );

      await expect(service.createAgent(validDto)).rejects.toThrow(ForbiddenException);
    });

    it('should gracefully degrade when Keycloak is unavailable', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockKeycloakService.validateSponsor.mockRejectedValue(
        new Error('Keycloak authentication failed: 503'),
      );
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      // Should not throw — gracefully degrades
      const result = await service.createAgent(validDto);
      expect(result).toBeDefined();
    });

    it('should detect and reject SPIFFE ID collisions (Task 2.6)', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique.mockResolvedValueOnce(mockAgent); // collision found

      await expect(service.createAgent(validDto)).rejects.toThrow(ConflictException);
    });

    // Task 2.6: Hierarchical naming validation
    it('should reject invalid trust domain', async () => {
      await expect(
        service.createAgent({ ...validDto, trustDomain: 'INVALID_DOMAIN' }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject trust domain with uppercase letters', async () => {
      await expect(
        service.createAgent({ ...validDto, trustDomain: 'MyDomain.com' }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject trust domain starting with hyphen', async () => {
      await expect(
        service.createAgent({ ...validDto, trustDomain: '-bad-domain' }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject invalid organization path segment', async () => {
      await expect(
        service.createAgent({ ...validDto, organization: 'invalid org' }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject organization with slashes', async () => {
      await expect(
        service.createAgent({ ...validDto, organization: 'acme/corp' }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject invalid team path segment', async () => {
      await expect(
        service.createAgent({ ...validDto, team: 'team@invalid' }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject overly long organization name', async () => {
      await expect(
        service.createAgent({ ...validDto, organization: 'a'.repeat(65) }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should reject overly long team name', async () => {
      await expect(
        service.createAgent({ ...validDto, team: 'a'.repeat(65) }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should accept valid hierarchical naming with dots and hyphens', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      const result = await service.createAgent({
        ...validDto,
        organization: 'acme-corp.us',
        team: 'platform_eng.v2',
      });
      expect(result).toBeDefined();
    });

    it('should set expiration date when provided', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent({ ...validDto, expiresAt: '2026-12-31T23:59:59Z' });

      expect(mockPrisma.agent.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            expiresAt: new Date('2026-12-31T23:59:59Z'),
          }),
        }),
      );
    });

    it('should emit audit event with sponsor email metadata', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent(validDto);

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'AGENT_REGISTERED',
          metadata: expect.objectContaining({
            sponsorEmail: 'alice@acme-corp.example',
          }),
        }),
      );
    });
  });

  // ─── findAgentById (Task 2.2) ──────────────────────────────────────────────

  describe('findAgentById', () => {
    it('should return agent with all related data', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const result = await service.findAgentById('agent-uuid-1');

      expect(result).toEqual(mockAgent);
      expect(result.humanSponsor).toBeDefined();
      expect(result.capabilityManifest).toBeDefined();
      expect(result.credentials).toBeDefined();
    });

    it('should throw NotFoundException for missing agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(service.findAgentById('nonexistent')).rejects.toThrow(NotFoundException);
    });

    it('should not return soft-deleted agents', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(service.findAgentById('deleted-agent')).rejects.toThrow(NotFoundException);
    });
  });

  // ─── findAgentBySpiffeId ───────────────────────────────────────────────────

  describe('findAgentBySpiffeId', () => {
    it('should return agent by SPIFFE ID', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      const result = await service.findAgentBySpiffeId(
        'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345',
      );
      expect(result.spiffeId).toBe(mockAgent.spiffeId);
    });

    it('should reject invalid SPIFFE ID format', async () => {
      await expect(service.findAgentBySpiffeId('not-a-spiffe-id')).rejects.toThrow(BadRequestException);
    });

    it('should throw NotFoundException when SPIFFE ID not found', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(
        service.findAgentBySpiffeId('spiffe://agentiam.local/org/team/type/inst'),
      ).rejects.toThrow(NotFoundException);
    });
  });

  // ─── findAgents (Task 2.2) ─────────────────────────────────────────────────

  describe('findAgents', () => {
    it('should return paginated results with defaults', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([mockAgent]);
      mockPrisma.agent.count.mockResolvedValue(1);

      const result = await service.findAgents({});

      expect(result.data).toHaveLength(1);
      expect(result.meta).toEqual({
        total: 1,
        page: 1,
        limit: 20,
        totalPages: 1,
      });
    });

    it('should apply pagination correctly', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(50);

      await service.findAgents({ page: 3, limit: 10 });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({ skip: 20, take: 10 }),
      );
    });

    it('should apply status filter', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ status: 'ACTIVE' as any });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ status: 'ACTIVE' }),
        }),
      );
    });

    it('should apply agentType filter', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ agentType: 'AUTONOMOUS' as any });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ agentType: 'AUTONOMOUS' }),
        }),
      );
    });

    it('should apply sponsor filter', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ humanSponsorId: 'sponsor-uuid' });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ humanSponsorId: 'sponsor-uuid' }),
        }),
      );
    });

    it('should apply team filter', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ team: 'platform-eng' });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ team: 'platform-eng' }),
        }),
      );
    });

    it('should apply organization filter', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ organization: 'acme-corp' });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ organization: 'acme-corp' }),
        }),
      );
    });

    it('should apply deploymentEnvironment filter', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ deploymentEnvironment: 'PRODUCTION' as any });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ deploymentEnvironment: 'PRODUCTION' }),
        }),
      );
    });

    it('should apply free-text search across name, description, spiffeId', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({ search: 'review' });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            OR: [
              { name: { contains: 'review', mode: 'insensitive' } },
              { description: { contains: 'review', mode: 'insensitive' } },
              { spiffeId: { contains: 'review', mode: 'insensitive' } },
            ],
          }),
        }),
      );
    });

    it('should combine multiple filters', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(0);

      await service.findAgents({
        status: 'ACTIVE' as any,
        team: 'platform-eng',
        organization: 'acme-corp',
      });

      expect(mockPrisma.agent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            status: 'ACTIVE',
            team: 'platform-eng',
            organization: 'acme-corp',
          }),
        }),
      );
    });

    it('should calculate totalPages correctly', async () => {
      mockPrisma.agent.findMany.mockResolvedValue([]);
      mockPrisma.agent.count.mockResolvedValue(45);

      const result = await service.findAgents({ page: 1, limit: 10 });
      expect(result.meta.totalPages).toBe(5);
    });
  });

  // ─── updateAgent (Task 2.3) ────────────────────────────────────────────────

  describe('updateAgent', () => {
    it('should update agent metadata and increment version', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, name: 'updated-name', version: 2 });

      await service.updateAgent('agent-uuid-1', { name: 'updated-name' });

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            name: 'updated-name',
            version: { increment: 1 },
          }),
        }),
      );
    });

    it('should emit AGENT_UPDATED audit event', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, version: 2 });

      await service.updateAgent('agent-uuid-1', { description: 'updated' });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'AGENT_UPDATED' }),
      );
    });

    it('should emit SPONSOR_CHANGED when sponsor is reassigned', async () => {
      const newSponsorId = '660e8400-e29b-41d4-a716-446655440001';
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.humanSponsor.findUnique.mockResolvedValue({
        id: newSponsorId,
        externalId: 'kc-ext-2',
        isActive: true,
      });
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, humanSponsorId: newSponsorId, version: 2 });

      await service.updateAgent('agent-uuid-1', { humanSponsorId: newSponsorId });

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SPONSOR_CHANGED' }),
      );
    });

    it('should validate new sponsor in Keycloak when reassigning (Task 2.5)', async () => {
      const newSponsorId = '660e8400-e29b-41d4-a716-446655440001';
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.humanSponsor.findUnique.mockResolvedValue({
        id: newSponsorId,
        externalId: 'kc-ext-2',
        isActive: true,
      });
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, version: 2 });

      await service.updateAgent('agent-uuid-1', { humanSponsorId: newSponsorId });

      expect(mockKeycloakService.validateSponsor).toHaveBeenCalledWith('kc-ext-2');
    });

    it('should reject update with inactive sponsor', async () => {
      const newSponsorId = '660e8400-e29b-41d4-a716-446655440001';
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.humanSponsor.findUnique.mockResolvedValue({
        id: newSponsorId,
        isActive: false,
      });

      await expect(
        service.updateAgent('agent-uuid-1', { humanSponsorId: newSponsorId }),
      ).rejects.toThrow(BadRequestException);
    });

    it('should throw NotFoundException for missing agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(
        service.updateAgent('nonexistent', { name: 'new' }),
      ).rejects.toThrow(NotFoundException);
    });

    it('should upsert capability manifest when capability fields provided', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, version: 2 });
      mockPrisma.capabilityManifest.upsert.mockResolvedValue({});

      await service.updateAgent('agent-uuid-1', {
        capabilities: ['new:capability'],
        riskTier: 'HIGH' as any,
      });

      expect(mockPrisma.capabilityManifest.upsert).toHaveBeenCalled();
    });

    it('should update description to empty string', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, description: '', version: 2 });

      await service.updateAgent('agent-uuid-1', { description: '' });

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ description: '' }),
        }),
      );
    });
  });

  // ─── softDeleteAgent (Task 2.4) ────────────────────────────────────────────

  describe('softDeleteAgent', () => {
    it('should mark agent as DEPROVISIONED and set deletedAt', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
        deletedAt: new Date(),
      });

      const result = await service.softDeleteAgent('agent-uuid-1');

      expect(result.message).toContain('deprovisioned');
      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: 'DEPROVISIONED' }),
        }),
      );
    });

    it('should revoke all active credentials on soft delete', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
        deletedAt: new Date(),
      });

      await service.softDeleteAgent('agent-uuid-1');

      expect(mockPrisma.agentCredential.updateMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { agentId: 'agent-uuid-1', status: 'ACTIVE' },
          data: expect.objectContaining({ status: 'REVOKED' }),
        }),
      );
    });

    it('should emit AGENT_DEPROVISIONED audit event', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
        deletedAt: new Date(),
      });

      await service.softDeleteAgent('agent-uuid-1');

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'AGENT_DEPROVISIONED',
        }),
      );
    });

    // Sprint 3 Task 3.7: SPIRE entry removed when agent is deprovisioned
    it('should remove SPIRE registration entry on soft delete (Task 3.7)', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
        deletedAt: new Date(),
      });
      mockPrisma.attestationRecord.findFirst.mockResolvedValue({
        id: 'attestation-1',
        agentId: 'agent-uuid-1',
        attestationType: 'KUBERNETES',
        status: 'VERIFIED',
        evidence: { spireEntryId: 'spire-entry-1' },
      });

      await service.softDeleteAgent('agent-uuid-1');

      expect(mockSpireService.deleteRegistrationEntry).toHaveBeenCalledWith(
        'spire-entry-1',
        mockAgent.spiffeId,
      );
    });

    it('should handle deprovisioning gracefully when no SPIRE entry exists (Task 3.7)', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
        deletedAt: new Date(),
      });
      mockPrisma.attestationRecord.findFirst.mockResolvedValue(null); // No attestation record

      // Should not throw
      const result = await service.softDeleteAgent('agent-uuid-1');
      expect(result.message).toContain('deprovisioned');
      expect(mockSpireService.deleteRegistrationEntry).not.toHaveBeenCalled();
    });

    it('should throw NotFoundException for missing agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(service.softDeleteAgent('nonexistent')).rejects.toThrow(NotFoundException);
    });
  });

  // ─── hardDeleteAgent (Task 2.4) ────────────────────────────────────────────

  describe('hardDeleteAgent', () => {
    it('should permanently delete a deprovisioned agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'DEPROVISIONED',
      });

      const result = await service.hardDeleteAgent('agent-uuid-1');

      expect(result.message).toContain('permanently deleted');
      expect(mockPrisma.agent.delete).toHaveBeenCalledWith({ where: { id: 'agent-uuid-1' } });
    });

    it('should reject hard delete of non-deprovisioned agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent); // status: ACTIVE

      await expect(service.hardDeleteAgent('agent-uuid-1')).rejects.toThrow(BadRequestException);
    });

    it('should throw NotFoundException for missing agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(null);

      await expect(service.hardDeleteAgent('nonexistent')).rejects.toThrow(NotFoundException);
    });
  });

  // ─── suspendAgent ──────────────────────────────────────────────────────────

  describe('suspendAgent', () => {
    it('should suspend an active agent and revoke credentials', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, status: 'SUSPENDED' });

      await service.suspendAgent('agent-uuid-1');

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({ data: { status: 'SUSPENDED' } }),
      );
      expect(mockPrisma.agentCredential.updateMany).toHaveBeenCalled();
    });

    it('should reject suspension of non-active agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });

      await expect(service.suspendAgent('agent-uuid-1')).rejects.toThrow(BadRequestException);
    });

    it('should emit AGENT_SUSPENDED audit event', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, status: 'SUSPENDED' });

      await service.suspendAgent('agent-uuid-1');

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'AGENT_SUSPENDED' }),
      );
    });
  });

  // ─── reactivateAgent ───────────────────────────────────────────────────────

  describe('reactivateAgent', () => {
    it('should reactivate a suspended agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, status: 'ACTIVE' });

      await service.reactivateAgent('agent-uuid-1');

      expect(mockPrisma.agent.update).toHaveBeenCalledWith(
        expect.objectContaining({ data: { status: 'ACTIVE' } }),
      );
    });

    it('should reject reactivation of non-suspended agent', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue(mockAgent);

      await expect(service.reactivateAgent('agent-uuid-1')).rejects.toThrow(BadRequestException);
    });

    it('should emit AGENT_REACTIVATED audit event', async () => {
      mockPrisma.agent.findUnique.mockResolvedValue({
        ...mockAgent,
        status: 'SUSPENDED',
      });
      mockPrisma.agent.update.mockResolvedValue({ ...mockAgent, status: 'ACTIVE' });

      await service.reactivateAgent('agent-uuid-1');

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'AGENT_REACTIVATED' }),
      );
    });
  });

  // ─── Sprint 3: SPIRE Integration (Task 3.1) ────────────────────────────────

  describe('createAgent — SPIRE registration (Task 3.1)', () => {
    it('should create SPIRE registration entry on agent provisioning', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent(validDto);

      expect(mockSpireService.createRegistrationEntry).toHaveBeenCalledWith(
        expect.stringMatching(/^spiffe:\/\//),
        expect.arrayContaining([
          expect.objectContaining({ type: 'k8s' }),
        ]),
      );
    });

    it('should record attestation record with SPIRE entry ID', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent(validDto);

      expect(mockPrisma.attestationRecord.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            attestationType: 'KUBERNETES',
            status: 'VERIFIED',
            evidence: expect.objectContaining({ spireEntryId: 'spire-entry-1' }),
          }),
        }),
      );
    });

    it('should continue agent registration if SPIRE is unavailable (graceful degradation)', async () => {
      mockSpireService.createRegistrationEntry.mockRejectedValue(
        new Error('SPIRE server unavailable'),
      );
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      // Should NOT throw — graceful degradation for SPIRE unavailability
      const result = await service.createAgent(validDto);
      expect(result).toBeDefined();
      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'AGENT_REGISTERED' }),
      );
    });

    it('should include SPIRE entry ID in audit event attestationState', async () => {
      mockPrisma.humanSponsor.findUnique.mockResolvedValue(mockSponsor);
      mockPrisma.agent.findUnique
        .mockResolvedValueOnce(null)
        .mockResolvedValueOnce(mockAgent);
      mockPrisma.agent.create.mockResolvedValue(mockAgent);
      mockPrisma.capabilityManifest.create.mockResolvedValue({});

      await service.createAgent(validDto);

      expect(mockAuditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({
          action: 'AGENT_REGISTERED',
          attestationState: expect.stringContaining('SPIRE_ENTRY'),
        }),
      );
    });
  });

  // ─── getAgentStats ─────────────────────────────────────────────────────────

  describe('getAgentStats', () => {
    it('should return aggregate statistics', async () => {
      mockPrisma.agent.count.mockResolvedValue(10);
      mockPrisma.agent.groupBy
        .mockResolvedValueOnce([
          { status: 'ACTIVE', _count: 7 },
          { status: 'SUSPENDED', _count: 3 },
        ])
        .mockResolvedValueOnce([
          { agentType: 'AUTONOMOUS', _count: 6 },
          { agentType: 'DELEGATED', _count: 4 },
        ])
        .mockResolvedValueOnce([
          { deploymentEnvironment: 'PRODUCTION', _count: 5 },
          { deploymentEnvironment: 'DEVELOPMENT', _count: 5 },
        ]);

      const result = await service.getAgentStats();

      expect(result.total).toBe(10);
      expect(result.byStatus).toEqual({ ACTIVE: 7, SUSPENDED: 3 });
      expect(result.byType).toEqual({ AUTONOMOUS: 6, DELEGATED: 4 });
      expect(result.byEnvironment).toEqual({ PRODUCTION: 5, DEVELOPMENT: 5 });
    });
  });
});
