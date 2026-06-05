import { Test, TestingModule } from '@nestjs/testing';
import { MarketplaceService } from './marketplace.service';
import { PrismaService } from '../../prisma/prisma.service';

/**
 * MarketplaceService Tests — Sprint 23 Task 23.2
 *
 * Tests cover:
 * - Approval workflow state transitions
 * - Security assessment scoring
 * - Sandbox test execution
 * - Catalog pagination / filtering
 * - Installation scope validation
 */

const mockPrisma: any = {
  marketplaceAgent: {
    create: jest.fn(),
    findUnique: jest.fn(),
    findMany: jest.fn(),
    update: jest.fn(),
    count: jest.fn(),
  },
  marketplaceWorkflowStep: {
    create: jest.fn(),
    createMany: jest.fn(),
    findFirst: jest.fn(),
    findMany: jest.fn(),
    update: jest.fn(),
  },
  marketplaceSecurityAssessment: {
    create: jest.fn(),
  },
  marketplaceSandboxTest: {
    create: jest.fn(),
  },
  marketplaceInstallation: {
    create: jest.fn(),
    findMany: jest.fn(),
  },
  anomalyScoreRecord: {
    count: jest.fn(),
  },
  agent: {
    create: jest.fn(),
  },
  $transaction: jest.fn((fn: any) => fn(mockPrisma)),
};

describe('MarketplaceService', () => {
  let service: MarketplaceService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        MarketplaceService,
        { provide: PrismaService, useValue: mockPrisma },
      ],
    }).compile();

    service = module.get<MarketplaceService>(MarketplaceService);
    jest.clearAllMocks();
  });

  // ─── Agent Submission ────────────────────────────────────────────────────────

  describe('submitAgent', () => {
    it('should create a marketplace agent with SUBMITTED status and 4 workflow steps', async () => {
      const dto = {
        name: 'DataSync Agent',
        description: 'Syncs data across enterprise systems',
        version: '1.0.0',
        publisherName: 'AcmeCorp',
        publisherEmail: 'security@acme.com',
        category: 'DATA_PROCESSING',
        requestedScopes: ['read:crm', 'write:warehouse'],
        tags: ['etl', 'integration'],
        containerImage: 'acmecorp/datasync:1.0.0',
        containerDigest: 'sha256:abc123def456',
        sourceRepositoryUrl: 'https://github.com/acmecorp/datasync',
      };

      const createdAgent = {
        id: 'marketplace-agent-uuid-1',
        ...dto,
        status: 'SUBMITTED',
        securityRating: 'UNRATED',
        createdAt: new Date(),
        updatedAt: new Date(),
      };

      const workflowSteps = [
        { id: 'step-1', stepType: 'SUBMISSION_REVIEW', status: 'PENDING' },
        { id: 'step-2', stepType: 'SECURITY_ASSESSMENT', status: 'PENDING' },
        { id: 'step-3', stepType: 'SANDBOX_TESTING', status: 'PENDING' },
        { id: 'step-4', stepType: 'FINAL_APPROVAL', status: 'PENDING' },
      ];

      mockPrisma.marketplaceAgent.create.mockResolvedValue(createdAgent);
      mockPrisma.marketplaceWorkflowStep.createMany.mockResolvedValue({ count: 4 });
      mockPrisma.marketplaceWorkflowStep.findMany.mockResolvedValue(workflowSteps);

      const result = await service.submitAgent(dto as any);

      expect(result.marketplaceAgent.status).toBe('SUBMITTED');
      expect(mockPrisma.marketplaceAgent.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: 'SUBMITTED', securityRating: 'UNRATED' }),
        }),
      );
      expect(mockPrisma.marketplaceWorkflowStep.createMany).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.arrayContaining([
            expect.objectContaining({ stepType: 'SUBMISSION_REVIEW' }),
            expect.objectContaining({ stepType: 'SECURITY_ASSESSMENT' }),
            expect.objectContaining({ stepType: 'SANDBOX_TESTING' }),
            expect.objectContaining({ stepType: 'FINAL_APPROVAL' }),
          ]),
        }),
      );
    });
  });

  // ─── Approval Workflow State Transitions ────────────────────────────────────

  describe('updateApprovalStatus', () => {
    it('should transition SUBMITTED → UNDER_REVIEW', async () => {
      const agent = {
        id: 'agent-wf-1',
        status: 'SUBMITTED',
        workflowSteps: [],
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);
      mockPrisma.marketplaceAgent.update.mockResolvedValue({ ...agent, status: 'UNDER_REVIEW' });
      mockPrisma.marketplaceWorkflowStep.findFirst.mockResolvedValue({ id: 'step-1', stepType: 'SUBMISSION_REVIEW', status: 'PENDING' });
      mockPrisma.marketplaceWorkflowStep.update.mockResolvedValue({ id: 'step-1', status: 'COMPLETED' });

      const result = await service.updateApprovalStatus({
        marketplaceAgentId: 'agent-wf-1',
        newStatus: 'UNDER_REVIEW',
        notes: 'Submission looks valid',
        reviewerId: 'reviewer-1',
      } as any);

      expect(result.agent.status).toBe('UNDER_REVIEW');
      expect(mockPrisma.marketplaceAgent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: 'agent-wf-1' },
          data: expect.objectContaining({ status: 'UNDER_REVIEW' }),
        }),
      );
    });

    it('should reject invalid state transition SUBMITTED → APPROVED', async () => {
      const agent = {
        id: 'agent-wf-2',
        status: 'SUBMITTED',
        workflowSteps: [],
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);

      await expect(
        service.updateApprovalStatus({
          marketplaceAgentId: 'agent-wf-2',
          newStatus: 'APPROVED',
          notes: 'Skip all review steps',
          reviewerId: 'reviewer-1',
        } as any),
      ).rejects.toThrow();
    });

    it('should transition SANDBOX_TESTING → APPROVED after full review', async () => {
      const agent = {
        id: 'agent-wf-3',
        status: 'SANDBOX_TESTING',
        workflowSteps: [
          { stepType: 'SUBMISSION_REVIEW', status: 'COMPLETED' },
          { stepType: 'SECURITY_ASSESSMENT', status: 'COMPLETED' },
          { stepType: 'SANDBOX_TESTING', status: 'COMPLETED' },
          { stepType: 'FINAL_APPROVAL', status: 'PENDING' },
        ],
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);
      mockPrisma.marketplaceAgent.update.mockResolvedValue({ ...agent, status: 'APPROVED' });
      mockPrisma.marketplaceWorkflowStep.findFirst.mockResolvedValue({ id: 'step-4', stepType: 'FINAL_APPROVAL', status: 'PENDING' });
      mockPrisma.marketplaceWorkflowStep.update.mockResolvedValue({ id: 'step-4', status: 'COMPLETED' });

      const result = await service.updateApprovalStatus({
        marketplaceAgentId: 'agent-wf-3',
        newStatus: 'APPROVED',
        notes: 'All tests passed',
        reviewerId: 'reviewer-1',
      } as any);

      expect(result.agent.status).toBe('APPROVED');
    });
  });

  // ─── Security Assessment Scoring ────────────────────────────────────────────

  describe('runSecurityAssessment', () => {
    it('should compute a security score and assign a rating', async () => {
      const agent = {
        id: 'agent-sec-1',
        status: 'UNDER_REVIEW',
        requestedScopes: ['read:data'],
        containerDigest: 'sha256:abc123def456',
        publisherEmail: 'security@trustedpub.com',
        sourceRepositoryUrl: 'https://github.com/trustedpub/agent',
        workflowSteps: [
          { stepType: 'SUBMISSION_REVIEW', status: 'COMPLETED' },
        ],
      };

      const assessment = {
        id: 'assessment-1',
        agentId: agent.id,
        securityScore: 82,
        rating: 'A',
        findings: [],
        assessedAt: new Date(),
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);
      mockPrisma.marketplaceSecurityAssessment.create.mockResolvedValue(assessment);
      mockPrisma.marketplaceAgent.update.mockResolvedValue({ ...agent, status: 'SANDBOX_TESTING', securityRating: 'A' });
      mockPrisma.marketplaceWorkflowStep.findFirst.mockResolvedValue({ id: 'step-2', stepType: 'SECURITY_ASSESSMENT', status: 'IN_PROGRESS' });
      mockPrisma.marketplaceWorkflowStep.update.mockResolvedValue({ id: 'step-2', status: 'COMPLETED' });

      const result = await service.runSecurityAssessment('agent-sec-1');

      expect(result.score).toBeGreaterThan(0);
      expect(result.score).toBeLessThanOrEqual(100);
      expect(['A', 'B', 'C', 'D', 'F']).toContain(result.rating);
    });

    it('should flag high-risk scopes as security findings', async () => {
      const agentWithAdminScopes = {
        id: 'agent-sec-2',
        status: 'UNDER_REVIEW',
        requestedScopes: ['admin:users', 'admin:billing', 'read:data', 'write:pii'],
        containerDigest: null, // no digest — additional finding
        publisherEmail: 'unknown@gmail.com',
        sourceRepositoryUrl: null,
        workflowSteps: [{ stepType: 'SUBMISSION_REVIEW', status: 'COMPLETED' }],
      };

      const assessment = {
        id: 'assessment-2',
        agentId: agentWithAdminScopes.id,
        securityScore: 35,
        rating: 'D',
        findings: [
          { severity: 'HIGH', category: 'SCOPE_ANALYSIS', description: 'Admin scopes requested' },
          { severity: 'MEDIUM', category: 'SUPPLY_CHAIN', description: 'No container digest' },
        ],
        assessedAt: new Date(),
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agentWithAdminScopes);
      mockPrisma.marketplaceSecurityAssessment.create.mockResolvedValue(assessment);
      mockPrisma.marketplaceAgent.update.mockResolvedValue({ ...agentWithAdminScopes, securityRating: 'D' });
      mockPrisma.marketplaceWorkflowStep.findFirst.mockResolvedValue({ id: 'step-2', status: 'IN_PROGRESS' });
      mockPrisma.marketplaceWorkflowStep.update.mockResolvedValue({ id: 'step-2', status: 'COMPLETED' });

      const result = await service.runSecurityAssessment('agent-sec-2');

      expect(result.findings.length).toBeGreaterThan(0);
      expect(result.score).toBeLessThan(50);
    });
  });

  // ─── Sandbox Testing ─────────────────────────────────────────────────────────

  describe('runSandboxTest', () => {
    it('should run sandbox test and return pass/fail result', async () => {
      const agent = {
        id: 'agent-sandbox-1',
        status: 'SANDBOX_TESTING',
        requestedScopes: ['read:data'],
        workflowSteps: [
          { stepType: 'SUBMISSION_REVIEW', status: 'COMPLETED' },
          { stepType: 'SECURITY_ASSESSMENT', status: 'COMPLETED' },
        ],
      };

      const sandboxResult = {
        id: 'sandbox-1',
        agentId: agent.id,
        passed: true,
        testDuration: 120,
        functionalTests: { passed: 5, failed: 0, total: 5 },
        securityTests: { passed: 8, failed: 0, total: 8 },
        performanceTests: { passed: 3, failed: 0, total: 3 },
        behavioralFindings: [],
        testedAt: new Date(),
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);
      mockPrisma.marketplaceSandboxTest.create.mockResolvedValue(sandboxResult);
      mockPrisma.marketplaceWorkflowStep.findFirst.mockResolvedValue({ id: 'step-3', stepType: 'SANDBOX_TESTING', status: 'IN_PROGRESS' });
      mockPrisma.marketplaceWorkflowStep.update.mockResolvedValue({ id: 'step-3', status: 'COMPLETED' });

      const result = await service.runSandboxTest('agent-sandbox-1');

      expect(result).toBeDefined();
      expect(typeof result.passed).toBe('boolean');
    });
  });

  // ─── Installation Scope Validation ──────────────────────────────────────────

  describe('installAgent', () => {
    it('should succeed when requested scopes are subset of approved permissions', async () => {
      const agent = {
        id: 'agent-install-1',
        status: 'APPROVED',
        name: 'Approved Agent',
        approvedScopes: ['read:data', 'write:data', 'read:analytics'],
        publisherName: 'TrustedCorp',
      };

      const installation = {
        id: 'install-1',
        marketplaceAgentId: agent.id,
        tenantId: 'tenant-123',
        grantedScopes: ['read:data'],
        agentSpiffeId: 'spiffe://tenant-123/marketplace/approved-agent',
        installedAt: new Date(),
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);
      mockPrisma.marketplaceInstallation.create.mockResolvedValue(installation);
      mockPrisma.agent.create.mockResolvedValue({ id: 'new-agent-uuid', spiffeId: installation.agentSpiffeId });

      const result = await service.installAgent({
        marketplaceAgentId: 'agent-install-1',
        tenantId: 'tenant-123',
        requestedScopes: ['read:data'],
        enableMonitoring: true,
      } as any);

      expect(result.grantedScopes).toContain('read:data');
      expect(result.deployedSpiffeId).toContain('tenant-123');
    });

    it('should reject installation when requesting scopes beyond approved permissions', async () => {
      const agent = {
        id: 'agent-install-2',
        status: 'APPROVED',
        name: 'Limited Agent',
        approvedScopes: ['read:data'],
        publisherName: 'TrustedCorp',
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);

      await expect(
        service.installAgent({
          marketplaceAgentId: 'agent-install-2',
          tenantId: 'tenant-456',
          requestedScopes: ['read:data', 'admin:users'], // admin:users not in approvedScopes
          enableMonitoring: false,
        } as any),
      ).rejects.toThrow();
    });

    it('should reject installation of non-APPROVED agents', async () => {
      const agent = {
        id: 'agent-install-3',
        status: 'UNDER_REVIEW',
        name: 'Pending Agent',
        approvedScopes: [],
        publisherName: 'SomeCorp',
      };

      mockPrisma.marketplaceAgent.findUnique.mockResolvedValue(agent);

      await expect(
        service.installAgent({
          marketplaceAgentId: 'agent-install-3',
          tenantId: 'tenant-789',
          requestedScopes: ['read:data'],
          enableMonitoring: false,
        } as any),
      ).rejects.toThrow();
    });
  });

  // ─── Catalog Pagination & Filtering ─────────────────────────────────────────

  describe('getCatalog', () => {
    it('should return paginated results with total count', async () => {
      const agents = Array.from({ length: 5 }, (_, i) => ({
        id: `catalog-agent-${i}`,
        name: `Agent ${i}`,
        status: 'APPROVED',
        category: 'DATA_PROCESSING',
        securityRating: 'A',
        tags: ['test'],
        installations: [],
        securityAssessments: [],
      }));

      mockPrisma.marketplaceAgent.findMany.mockResolvedValue(agents);
      mockPrisma.marketplaceAgent.count.mockResolvedValue(5);

      const result = await service.getCatalog({ page: 1, limit: 10 } as any);

      expect(result.agents).toHaveLength(5);
      expect(result.meta.total).toBe(5);
      expect(result.meta.page).toBe(1);
    });

    it('should filter by category', async () => {
      const filteredAgents = [
        {
          id: 'catalog-agent-filtered',
          name: 'ETL Agent',
          status: 'APPROVED',
          category: 'DATA_PROCESSING',
          securityRating: 'B',
          tags: ['etl'],
          installations: [],
          securityAssessments: [],
        },
      ];

      mockPrisma.marketplaceAgent.findMany.mockResolvedValue(filteredAgents);
      mockPrisma.marketplaceAgent.count.mockResolvedValue(1);

      const result = await service.getCatalog({ page: 1, limit: 10, category: 'DATA_PROCESSING' } as any);

      expect(mockPrisma.marketplaceAgent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ category: 'DATA_PROCESSING' }),
        }),
      );
      expect(result.agents).toHaveLength(1);
    });

    it('should apply full-text search filter', async () => {
      mockPrisma.marketplaceAgent.findMany.mockResolvedValue([]);
      mockPrisma.marketplaceAgent.count.mockResolvedValue(0);

      await service.getCatalog({ page: 1, limit: 10, search: 'customer' } as any);

      expect(mockPrisma.marketplaceAgent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({
            OR: expect.arrayContaining([
              expect.objectContaining({ name: expect.objectContaining({ contains: 'customer' }) }),
            ]),
          }),
        }),
      );
    });
  });
});
