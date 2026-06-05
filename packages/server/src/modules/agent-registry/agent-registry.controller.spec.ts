import { Test, TestingModule } from '@nestjs/testing';
import { AgentRegistryController } from './agent-registry.controller';
import { AgentRegistryService } from './agent-registry.service';

describe('AgentRegistryController', () => {
  let controller: AgentRegistryController;
  let service: AgentRegistryService;

  const mockAgent = {
    id: 'agent-uuid-1',
    spiffeId: 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345',
    name: 'code-review-agent',
    status: 'ACTIVE',
    version: 1,
    humanSponsor: { email: 'alice@acme-corp.example' },
    capabilityManifest: {},
    credentials: [],
  };

  const mockService = {
    createAgent: jest.fn().mockResolvedValue(mockAgent),
    findAgentById: jest.fn().mockResolvedValue(mockAgent),
    findAgentBySpiffeId: jest.fn().mockResolvedValue(mockAgent),
    findAgents: jest.fn().mockResolvedValue({
      data: [mockAgent],
      meta: { total: 1, page: 1, limit: 20, totalPages: 1 },
    }),
    updateAgent: jest.fn().mockResolvedValue({ ...mockAgent, version: 2 }),
    softDeleteAgent: jest.fn().mockResolvedValue({ message: 'deprovisioned' }),
    hardDeleteAgent: jest.fn().mockResolvedValue({ message: 'permanently deleted' }),
    suspendAgent: jest.fn().mockResolvedValue({ ...mockAgent, status: 'SUSPENDED' }),
    reactivateAgent: jest.fn().mockResolvedValue({ ...mockAgent, status: 'ACTIVE' }),
    getAgentStats: jest.fn().mockResolvedValue({
      total: 10,
      byStatus: { ACTIVE: 7, SUSPENDED: 3 },
      byType: { AUTONOMOUS: 10 },
      byEnvironment: { DEVELOPMENT: 10 },
    }),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      controllers: [AgentRegistryController],
      providers: [
        { provide: AgentRegistryService, useValue: mockService },
      ],
    }).compile();

    controller = module.get<AgentRegistryController>(AgentRegistryController);
    service = module.get<AgentRegistryService>(AgentRegistryService);
    jest.clearAllMocks();
  });

  describe('POST /agents', () => {
    it('should create agent and return 201', async () => {
      const dto: any = {
        name: 'test-agent',
        description: 'Test',
        agentType: 'AUTONOMOUS',
        autonomyLevel: 'HUMAN_APPROVED',
        deploymentEnvironment: 'DEVELOPMENT',
        humanSponsorId: 'sponsor-uuid',
        organization: 'acme',
        team: 'platform',
      };

      const result = await controller.create(dto);

      expect(result).toEqual(mockAgent);
      expect(mockService.createAgent).toHaveBeenCalledWith(dto);
    });
  });

  describe('GET /agents', () => {
    it('should return paginated agent list', async () => {
      const result = await controller.findAll({ page: 1, limit: 20 });

      expect(result.data).toHaveLength(1);
      expect(result.meta).toBeDefined();
      expect(mockService.findAgents).toHaveBeenCalledWith({ page: 1, limit: 20 });
    });

    it('should pass filters to service', async () => {
      await controller.findAll({ status: 'ACTIVE' as any, team: 'platform-eng' });

      expect(mockService.findAgents).toHaveBeenCalledWith(
        expect.objectContaining({ status: 'ACTIVE', team: 'platform-eng' }),
      );
    });
  });

  describe('GET /agents/stats', () => {
    it('should return agent statistics', async () => {
      const result = await controller.getStats();

      expect(result.total).toBe(10);
      expect(result.byStatus).toBeDefined();
      expect(mockService.getAgentStats).toHaveBeenCalled();
    });
  });

  describe('GET /agents/by-spiffe-id', () => {
    it('should return agent by SPIFFE ID', async () => {
      const spiffeId = 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/abc12345';
      const result = await controller.findBySpiffeId(spiffeId);

      expect(result).toEqual(mockAgent);
      expect(mockService.findAgentBySpiffeId).toHaveBeenCalledWith(spiffeId);
    });
  });

  describe('GET /agents/:id', () => {
    it('should return agent by ID', async () => {
      const result = await controller.findOne('agent-uuid-1');

      expect(result).toEqual(mockAgent);
      expect(mockService.findAgentById).toHaveBeenCalledWith('agent-uuid-1');
    });
  });

  describe('PATCH /agents/:id', () => {
    it('should update agent metadata', async () => {
      const dto = { name: 'updated-name' };
      const result = await controller.update('agent-uuid-1', dto);

      expect(result.version).toBe(2);
      expect(mockService.updateAgent).toHaveBeenCalledWith('agent-uuid-1', dto);
    });
  });

  describe('DELETE /agents/:id', () => {
    it('should soft-delete by default', async () => {
      await controller.remove('agent-uuid-1');

      expect(mockService.softDeleteAgent).toHaveBeenCalledWith('agent-uuid-1');
      expect(mockService.hardDeleteAgent).not.toHaveBeenCalled();
    });

    it('should hard-delete when hard=true', async () => {
      await controller.remove('agent-uuid-1', true);

      expect(mockService.hardDeleteAgent).toHaveBeenCalledWith('agent-uuid-1');
      expect(mockService.softDeleteAgent).not.toHaveBeenCalled();
    });
  });

  describe('POST /agents/:id/suspend', () => {
    it('should suspend agent', async () => {
      const result = await controller.suspend('agent-uuid-1');

      expect(result.status).toBe('SUSPENDED');
      expect(mockService.suspendAgent).toHaveBeenCalledWith('agent-uuid-1');
    });
  });

  describe('POST /agents/:id/reactivate', () => {
    it('should reactivate agent', async () => {
      const result = await controller.reactivate('agent-uuid-1');

      expect(result.status).toBe('ACTIVE');
      expect(mockService.reactivateAgent).toHaveBeenCalledWith('agent-uuid-1');
    });
  });
});
