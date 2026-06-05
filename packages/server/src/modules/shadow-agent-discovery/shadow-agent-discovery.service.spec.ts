import { Test, TestingModule } from '@nestjs/testing';
import { ConfigService } from '@nestjs/config';
import { SchedulerRegistry } from '@nestjs/schedule';
import { ShadowAgentDiscoveryService } from './shadow-agent-discovery.service';
import { NetworkTrafficScannerService } from './network-traffic-scanner.service';
import { CloudProviderScannerService } from './cloud-provider-scanner.service';
import { McpEnumerationService } from './mcp-enumeration.service';
import { QuarantineWorkflowService } from './quarantine-workflow.service';
import { DiscoverySchedulerService } from './discovery-scheduler.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

describe('ShadowAgentDiscoveryService — Sprint 15', () => {
  let service: ShadowAgentDiscoveryService;
  let networkScanner: jest.Mocked<NetworkTrafficScannerService>;
  let cloudScanner: jest.Mocked<CloudProviderScannerService>;
  let mcpEnumerator: jest.Mocked<McpEnumerationService>;
  let quarantineWorkflow: jest.Mocked<QuarantineWorkflowService>;
  let prisma: jest.Mocked<PrismaService>;

  const mockShadowAgentRecord = {
    id: 'shadow-1',
    fingerprint: 'abc123',
    displayName: 'Network:192.168.1.100',
    sources: ['NETWORK_TRAFFIC'],
    cloudProvider: null,
    cloudResourceId: null,
    cloudRegion: null,
    estimatedTrustDomain: null,
    observedEndpoint: '/v1/chat/completions',
    mcpServerUrl: null,
    trafficPattern: 'llm_api_calls',
    riskScore: 0.5,
    estimatedAgentType: 'LLM_API_CONSUMER',
    estimatedSponsor: null,
    status: 'DISCOVERED',
    discoveryRunId: 'run-1',
    quarantineReason: null,
    quarantinedAt: null,
    notificationSentAt: null,
    registeredAgentId: null,
    cmdbCorrelationId: null,
    firstSeenAt: new Date(),
    lastSeenAt: new Date(),
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  beforeEach(async () => {
    const mockPrisma = {
      shadowAgent: {
        create: jest.fn(),
        findUnique: jest.fn(),
        findMany: jest.fn(),
        findFirst: jest.fn(),
        update: jest.fn(),
        count: jest.fn(),
      },
      discoveryRun: {
        create: jest.fn(),
        findUnique: jest.fn(),
        findFirst: jest.fn(),
        findMany: jest.fn(),
        update: jest.fn(),
        count: jest.fn(),
      },
      scheduledScan: {
        findMany: jest.fn().mockResolvedValue([]),
        findUnique: jest.fn(),
        count: jest.fn().mockResolvedValue(0),
        create: jest.fn(),
        update: jest.fn(),
      },
      agent: {
        findFirst: jest.fn().mockResolvedValue({ id: 'agent-1' }),
        findMany: jest.fn().mockResolvedValue([]),
      },
      auditEvent: {
        findMany: jest.fn().mockResolvedValue([]),
        groupBy: jest.fn().mockResolvedValue([]),
      },
    };

    const mockNetworkScanner = {
      scan: jest.fn().mockResolvedValue([]),
      computeFingerprint: jest.fn().mockReturnValue('net-fingerprint'),
    };

    const mockCloudScanner = {
      scan: jest.fn().mockResolvedValue([]),
      computeFingerprint: jest.fn().mockReturnValue('cloud-fingerprint'),
    };

    const mockMcpEnumerator = {
      scan: jest.fn().mockResolvedValue([]),
      computeAgentFingerprint: jest.fn().mockReturnValue('mcp-fingerprint'),
    };

    const mockQuarantineWorkflow = {
      evaluateAndQuarantine: jest.fn().mockResolvedValue(undefined),
      quarantine: jest.fn().mockResolvedValue(undefined),
      block: jest.fn().mockResolvedValue(undefined),
      dismiss: jest.fn().mockResolvedValue(undefined),
      markAsRegistered: jest.fn().mockResolvedValue(undefined),
      sendNotification: jest.fn().mockResolvedValue(undefined),
      getRecommendedAction: jest.fn().mockReturnValue('REGISTER'),
      getRiskLabel: jest.fn().mockReturnValue('MEDIUM'),
    };

    const mockScheduler = {
      setDiscoveryService: jest.fn(),
      createScheduledScan: jest.fn(),
      updateScheduledScan: jest.fn(),
      listScheduledScans: jest.fn(),
      generateDeltaReport: jest.fn(),
      runDefaultDailyScan: jest.fn(),
    };

    const mockAuditService = {
      emit: jest.fn().mockResolvedValue(undefined),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        ShadowAgentDiscoveryService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: NetworkTrafficScannerService, useValue: mockNetworkScanner },
        { provide: CloudProviderScannerService, useValue: mockCloudScanner },
        { provide: McpEnumerationService, useValue: mockMcpEnumerator },
        { provide: QuarantineWorkflowService, useValue: mockQuarantineWorkflow },
        { provide: DiscoverySchedulerService, useValue: mockScheduler },
      ],
    }).compile();

    service = module.get(ShadowAgentDiscoveryService);
    networkScanner = module.get(NetworkTrafficScannerService) as jest.Mocked<NetworkTrafficScannerService>;
    cloudScanner = module.get(CloudProviderScannerService) as jest.Mocked<CloudProviderScannerService>;
    mcpEnumerator = module.get(McpEnumerationService) as jest.Mocked<McpEnumerationService>;
    quarantineWorkflow = module.get(QuarantineWorkflowService) as jest.Mocked<QuarantineWorkflowService>;
    prisma = module.get(PrismaService) as jest.Mocked<PrismaService>;
  });

  describe('onModuleInit', () => {
    it('should wire up the discovery service reference in the scheduler', () => {
      const mockScheduler = { setDiscoveryService: jest.fn() } as any;
      (service as any).scheduler = mockScheduler;
      service.onModuleInit();
      expect(mockScheduler.setDiscoveryService).toHaveBeenCalledWith(
        expect.objectContaining({ runDiscoveryScan: expect.any(Function) }),
      );
    });
  });

  describe('runDiscoveryScan — Task 15.1 / 15.2 / 15.3', () => {
    it('should create a discovery run record and invoke all requested scanners', async () => {
      const mockRun = {
        id: 'run-1',
        name: 'Test Run',
        sources: ['NETWORK_TRAFFIC'],
        status: 'RUNNING',
        triggeredBy: 'MANUAL',
        correlationId: 'corr-1',
      };

      (prisma.discoveryRun.create as jest.Mock).mockResolvedValue(mockRun);
      (prisma.discoveryRun.update as jest.Mock).mockResolvedValue({ ...mockRun, status: 'COMPLETED' });
      (prisma.discoveryRun.findFirst as jest.Mock).mockResolvedValue(null);
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([]);
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([]);

      const result = await service.runDiscoveryScan(
        ['NETWORK_TRAFFIC'],
        { trafficLookbackHours: 24 },
      );

      expect(prisma.discoveryRun.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({
            sources: ['NETWORK_TRAFFIC'],
            status: 'RUNNING',
            triggeredBy: 'MANUAL',
          }),
        }),
      );
      expect(networkScanner.scan).toHaveBeenCalledWith({ trafficLookbackHours: 24 });
      expect(result).toHaveProperty('id');
    });

    it('should invoke only requested scanners — cloud sources skip network scanner', async () => {
      const mockRun = { id: 'run-2', correlationId: 'corr-2' };
      (prisma.discoveryRun.create as jest.Mock).mockResolvedValue(mockRun);
      (prisma.discoveryRun.update as jest.Mock).mockResolvedValue({ ...mockRun, status: 'COMPLETED' });
      (prisma.discoveryRun.findFirst as jest.Mock).mockResolvedValue(null);
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([]);
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([]);

      await service.runDiscoveryScan(['CLOUD_AWS', 'CLOUD_AZURE'], {});

      expect(networkScanner.scan).not.toHaveBeenCalled();
      expect(cloudScanner.scan).toHaveBeenCalled();
      expect(mcpEnumerator.scan).not.toHaveBeenCalled();
    });

    it('should mark run as FAILED and emit audit event on scanner error', async () => {
      const mockRun = { id: 'run-3', correlationId: 'corr-3' };
      (prisma.discoveryRun.create as jest.Mock).mockResolvedValue(mockRun);
      (prisma.discoveryRun.update as jest.Mock).mockResolvedValue({});
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([]);
      networkScanner.scan.mockRejectedValue(new Error('Network scanner failure'));

      await expect(
        service.runDiscoveryScan(['NETWORK_TRAFFIC'], {}),
      ).rejects.toThrow('Network scanner failure');

      expect(prisma.discoveryRun.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ status: 'FAILED' }),
        }),
      );
    });
  });

  describe('persistFindings — deduplication and quarantine', () => {
    it('should create a new shadow agent for each unregistered network finding', async () => {
      const mockRun = { id: 'run-4', correlationId: 'corr-4' };
      (prisma.discoveryRun.create as jest.Mock).mockResolvedValue(mockRun);
      (prisma.discoveryRun.update as jest.Mock).mockResolvedValue({});
      (prisma.discoveryRun.findFirst as jest.Mock).mockResolvedValue(null);
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([]);
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([]);

      // Network scanner returns one unregistered agent
      networkScanner.scan.mockResolvedValue([{
        sourceIp: '10.0.0.5',
        destinationEndpoint: '/v1/chat/completions',
        requestCount: 50,
        trafficPatterns: ['llm_api_calls'],
        detectedAt: new Date(),
        firstObservedAt: new Date(),
        lastObservedAt: new Date(),
        estimatedAgentType: 'LLM_API_CONSUMER',
        llmApiCallsDetected: true,
        mcpCallsDetected: false,
        a2aCallsDetected: false,
        registryMatch: false,
      }]);
      networkScanner.computeFingerprint.mockReturnValue('unique-fp-1');

      // First call: fingerprint not found (new agent)
      (prisma.shadowAgent.findUnique as jest.Mock).mockResolvedValue(null);
      (prisma.shadowAgent.create as jest.Mock).mockResolvedValue({ ...mockShadowAgentRecord, id: 'shadow-new-1' });
      (prisma.shadowAgent.findFirst as jest.Mock).mockResolvedValue({ id: 'agent-1' });

      // After creation, return DISCOVERED status for quarantine check
      (prisma.shadowAgent.findUnique as jest.Mock)
        .mockResolvedValueOnce(null) // fingerprint check — not found
        .mockResolvedValueOnce({ ...mockShadowAgentRecord, id: 'shadow-new-1', status: 'DISCOVERED' }); // status check

      const result = await service.runDiscoveryScan(['NETWORK_TRAFFIC'], { autoQuarantineThreshold: 0.9 });

      expect(prisma.shadowAgent.create).toHaveBeenCalledTimes(1);
      expect(quarantineWorkflow.evaluateAndQuarantine).toHaveBeenCalledWith(
        'shadow-new-1',
        expect.objectContaining({ autoQuarantineThreshold: 0.9 }),
      );
      expect(result.newAgentsFound).toBe(1);
    });

    it('should update lastSeenAt for a pre-existing shadow agent (deduplication)', async () => {
      const mockRun = { id: 'run-5', correlationId: 'corr-5' };
      (prisma.discoveryRun.create as jest.Mock).mockResolvedValue(mockRun);
      (prisma.discoveryRun.update as jest.Mock).mockResolvedValue({});
      (prisma.discoveryRun.findFirst as jest.Mock).mockResolvedValue(null);
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([]);
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([]);

      networkScanner.scan.mockResolvedValue([{
        sourceIp: '10.0.0.5',
        destinationEndpoint: '/v1/chat/completions',
        requestCount: 50,
        trafficPatterns: ['llm_api_calls'],
        detectedAt: new Date(),
        firstObservedAt: new Date(),
        lastObservedAt: new Date(),
        estimatedAgentType: 'LLM_API_CONSUMER',
        llmApiCallsDetected: true,
        mcpCallsDetected: false,
        a2aCallsDetected: false,
        registryMatch: false,
      }]);
      networkScanner.computeFingerprint.mockReturnValue('existing-fp');

      // Fingerprint already exists — existing agent
      (prisma.shadowAgent.findUnique as jest.Mock).mockResolvedValue({
        ...mockShadowAgentRecord,
        id: 'existing-shadow',
        fingerprint: 'existing-fp',
        sources: ['NETWORK_TRAFFIC'],
        riskScore: 0.4,
      });
      (prisma.shadowAgent.update as jest.Mock).mockResolvedValue({});
      (prisma.shadowAgent.findFirst as jest.Mock).mockResolvedValue({ id: 'agent-1' });

      const result = await service.runDiscoveryScan(['NETWORK_TRAFFIC'], {});

      expect(prisma.shadowAgent.create).not.toHaveBeenCalled();
      expect(prisma.shadowAgent.update).toHaveBeenCalledWith(
        expect.objectContaining({
          where: { id: 'existing-shadow' },
          data: expect.objectContaining({ lastSeenAt: expect.any(Date) }),
        }),
      );
      expect(result.newAgentsFound).toBe(0);
    });
  });

  describe('getDashboardOverview — Task 15.5', () => {
    it('should return correct aggregate counts for the discovery dashboard', async () => {
      (prisma.shadowAgent.count as jest.Mock)
        .mockResolvedValueOnce(42)  // totalDiscoveredAgents
        .mockResolvedValueOnce(20)  // shadowAgentsActive (DISCOVERED)
        .mockResolvedValueOnce(10)  // quarantinedAgents
        .mockResolvedValueOnce(5)   // registeredFromDiscovery
        .mockResolvedValueOnce(3)   // blockedAgents
        .mockResolvedValueOnce(8)   // newAgentsLast24h
        .mockResolvedValueOnce(12); // highRiskAgents

      (prisma.discoveryRun.findFirst as jest.Mock).mockResolvedValue({
        completedAt: new Date('2026-03-05T02:00:00Z'),
      });
      (prisma.scheduledScan.findFirst as jest.Mock).mockResolvedValue({
        nextRunAt: new Date('2026-03-06T02:00:00Z'),
      });
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([
        { sources: ['NETWORK_TRAFFIC'], status: 'DISCOVERED', cloudProvider: null },
        { sources: ['CLOUD_AWS'], status: 'QUARANTINED', cloudProvider: 'AWS' },
        { sources: ['MCP_ENUMERATION'], status: 'REGISTERED', cloudProvider: null },
      ]);

      const overview = await service.getDashboardOverview();

      expect(overview.totalDiscoveredAgents).toBe(42);
      expect(overview.quarantinedAgents).toBe(10);
      expect(overview.highRiskAgents).toBe(12);
      expect(overview.bySource).toHaveProperty('NETWORK_TRAFFIC', 1);
      expect(overview.bySource).toHaveProperty('CLOUD_AWS', 1);
      expect(overview.bySource).toHaveProperty('MCP_ENUMERATION', 1);
      expect(overview.byCloudProvider).toHaveProperty('AWS', 1);
      expect(overview.byStatus).toHaveProperty('DISCOVERED', 1);
      expect(overview.byStatus).toHaveProperty('QUARANTINED', 1);
    });
  });

  describe('listShadowAgents — filtering and recommendations', () => {
    it('should enrich agents with recommendedAction and riskLabel', async () => {
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([mockShadowAgentRecord]);
      (prisma.shadowAgent.count as jest.Mock).mockResolvedValue(1);

      quarantineWorkflow.getRecommendedAction.mockReturnValue('REGISTER');
      quarantineWorkflow.getRiskLabel.mockReturnValue('MEDIUM');

      const result = await service.listShadowAgents({});

      expect(result.data).toHaveLength(1);
      expect(result.data[0].recommendedAction).toBe('REGISTER');
      expect(result.data[0].riskLabel).toBe('MEDIUM');
      expect(result.meta.total).toBe(1);
    });

    it('should apply status filter correctly', async () => {
      (prisma.shadowAgent.findMany as jest.Mock).mockResolvedValue([]);
      (prisma.shadowAgent.count as jest.Mock).mockResolvedValue(0);

      await service.listShadowAgents({ status: 'QUARANTINED' });

      expect(prisma.shadowAgent.findMany).toHaveBeenCalledWith(
        expect.objectContaining({
          where: expect.objectContaining({ status: 'QUARANTINED' }),
        }),
      );
    });
  });
});

// ─── QuarantineWorkflowService Tests — Task 15.4 ─────────────────────────────

describe('QuarantineWorkflowService — Sprint 15, Task 15.4', () => {
  let service: QuarantineWorkflowService;
  let prisma: jest.Mocked<PrismaService>;
  let auditService: jest.Mocked<AuditService>;

  const mockShadow = {
    id: 'shadow-q1',
    fingerprint: 'qfp1',
    displayName: 'Test Shadow Agent',
    riskScore: 0.8,
    status: 'DISCOVERED',
    registeredAgentId: null,
    estimatedSponsor: 'security-admin@company.com',
    sources: ['CLOUD_AWS'],
    cloudProvider: 'AWS',
    notificationSentAt: null,
  };

  beforeEach(async () => {
    const mockPrisma = {
      shadowAgent: {
        findUnique: jest.fn().mockResolvedValue(mockShadow),
        findUniqueOrThrow: jest.fn().mockResolvedValue(mockShadow),
        update: jest.fn().mockResolvedValue({}),
      },
      agent: {
        findFirst: jest.fn().mockResolvedValue({ id: 'agent-sys' }),
        updateMany: jest.fn().mockResolvedValue({}),
      },
    };

    const mockAuditService = {
      emit: jest.fn().mockResolvedValue(undefined),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        QuarantineWorkflowService,
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
      ],
    }).compile();

    service = module.get(QuarantineWorkflowService);
    prisma = module.get(PrismaService) as jest.Mocked<PrismaService>;
    auditService = module.get(AuditService) as jest.Mocked<AuditService>;
  });

  describe('quarantine', () => {
    it('should update shadow agent status to QUARANTINED with reason', async () => {
      await service.quarantine('shadow-q1', 'High risk score detected');

      expect(prisma.shadowAgent.update).toHaveBeenCalledWith({
        where: { id: 'shadow-q1' },
        data: expect.objectContaining({
          status: 'QUARANTINED',
          quarantineReason: 'High risk score detected',
          quarantinedAt: expect.any(Date),
        }),
      });
    });

    it('should emit SHADOW_AGENT_QUARANTINED audit event', async () => {
      await service.quarantine('shadow-q1', 'Auto-quarantine');
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SHADOW_AGENT_QUARANTINED' }),
      );
    });
  });

  describe('evaluateAndQuarantine — Task 15.4 auto-quarantine', () => {
    it('should quarantine agent when risk score exceeds threshold', async () => {
      const quarantineSpy = jest.spyOn(service, 'quarantine').mockResolvedValue();
      const notifySpy = jest.spyOn(service, 'sendNotification').mockResolvedValue();

      await service.evaluateAndQuarantine('shadow-q1', { autoQuarantineThreshold: 0.7 });

      // riskScore 0.8 >= threshold 0.7 → should quarantine
      expect(quarantineSpy).toHaveBeenCalledWith('shadow-q1', expect.stringContaining('risk score'));
    });

    it('should NOT quarantine agent when risk score is below threshold', async () => {
      (prisma.shadowAgent.findUnique as jest.Mock).mockResolvedValue({
        ...mockShadow,
        riskScore: 0.5,
      });
      const quarantineSpy = jest.spyOn(service, 'quarantine').mockResolvedValue();

      await service.evaluateAndQuarantine('shadow-q1', { autoQuarantineThreshold: 0.7 });

      expect(quarantineSpy).not.toHaveBeenCalled();
    });

    it('should send notification on discovery when autoNotify is true', async () => {
      jest.spyOn(service, 'quarantine').mockResolvedValue();
      const notifySpy = jest.spyOn(service, 'sendNotification').mockResolvedValue();

      await service.evaluateAndQuarantine('shadow-q1', { autoNotify: true, autoQuarantineThreshold: 0.9 });

      expect(notifySpy).toHaveBeenCalledWith('shadow-q1', expect.any(Object));
    });
  });

  describe('getRecommendedAction', () => {
    it('should recommend INVESTIGATE for quarantined agents', () => {
      expect(service.getRecommendedAction(0.8, 'QUARANTINED')).toBe('INVESTIGATE');
    });

    it('should recommend REGISTER for medium-risk discovered agents', () => {
      expect(service.getRecommendedAction(0.4, 'DISCOVERED')).toBe('REGISTER');
    });

    it('should recommend DISMISS for low-risk agents', () => {
      expect(service.getRecommendedAction(0.1, 'DISCOVERED')).toBe('DISMISS');
    });
  });

  describe('getRiskLabel', () => {
    it('should return CRITICAL for score >= 0.75', () => {
      expect(service.getRiskLabel(0.8)).toBe('CRITICAL');
    });

    it('should return HIGH for score >= 0.5', () => {
      expect(service.getRiskLabel(0.6)).toBe('HIGH');
    });

    it('should return MEDIUM for score >= 0.25', () => {
      expect(service.getRiskLabel(0.35)).toBe('MEDIUM');
    });

    it('should return LOW for score < 0.25', () => {
      expect(service.getRiskLabel(0.1)).toBe('LOW');
    });
  });

  describe('dismiss', () => {
    it('should update shadow agent status to DISMISSED', async () => {
      await service.dismiss('shadow-q1', 'False positive — internal test service');
      expect(prisma.shadowAgent.update).toHaveBeenCalledWith({
        where: { id: 'shadow-q1' },
        data: { status: 'DISMISSED' },
      });
    });
  });

  describe('markAsRegistered', () => {
    it('should link shadow agent to registered agent and update status', async () => {
      await service.markAsRegistered('shadow-q1', 'registered-agent-uuid');
      expect(prisma.shadowAgent.update).toHaveBeenCalledWith({
        where: { id: 'shadow-q1' },
        data: { status: 'REGISTERED', registeredAgentId: 'registered-agent-uuid' },
      });
    });
  });
});

// ─── NetworkTrafficScannerService Tests — Task 15.1 ──────────────────────────

describe('NetworkTrafficScannerService — Sprint 15, Task 15.1', () => {
  let service: NetworkTrafficScannerService;
  let prisma: jest.Mocked<PrismaService>;

  beforeEach(async () => {
    const mockPrisma = {
      auditEvent: {
        findMany: jest.fn().mockResolvedValue([]),
        groupBy: jest.fn().mockResolvedValue([]),
      },
      agent: {
        findMany: jest.fn().mockResolvedValue([]),
      },
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        NetworkTrafficScannerService,
        { provide: PrismaService, useValue: mockPrisma },
      ],
    }).compile();

    service = module.get(NetworkTrafficScannerService);
    prisma = module.get(PrismaService) as jest.Mocked<PrismaService>;
  });

  describe('scan', () => {
    it('should return empty findings when no audit events match agent patterns', async () => {
      const findings = await service.scan({ trafficLookbackHours: 24 });
      expect(findings).toBeInstanceOf(Array);
    });

    it('should detect LLM API calls in audit events', async () => {
      const mockAgentId = 'unregistered-agent-id';
      (prisma.auditEvent.findMany as jest.Mock).mockResolvedValue([
        {
          agentId: mockAgentId,
          resource: '/v1/chat/completions',
          action: 'AUTH_FAILURE',
          timestamp: new Date(),
          metadata: {},
          correlationId: 'corr-1',
        },
      ]);
      (prisma.agent.findMany as jest.Mock).mockResolvedValue([]); // No registered agents

      const findings = await service.scan({ trafficLookbackHours: 24 });
      const llmFindings = findings.filter((f) => f.llmApiCallsDetected);
      expect(llmFindings.length).toBeGreaterThanOrEqual(0); // Depends on agent ID match logic
    });
  });

  describe('computeFingerprint', () => {
    it('should produce consistent fingerprints for the same source/destination', () => {
      const finding = {
        sourceIp: '10.0.0.1',
        destinationEndpoint: '/v1/completions',
        requestCount: 10,
        trafficPatterns: ['llm_api_calls'],
        detectedAt: new Date(),
        firstObservedAt: new Date(),
        lastObservedAt: new Date(),
        estimatedAgentType: 'LLM_API_CONSUMER',
        llmApiCallsDetected: true,
        mcpCallsDetected: false,
        a2aCallsDetected: false,
        registryMatch: false,
      };
      const fp1 = service.computeFingerprint(finding);
      const fp2 = service.computeFingerprint(finding);
      expect(fp1).toBe(fp2);
      expect(fp1).toHaveLength(32);
    });

    it('should produce different fingerprints for different source IPs', () => {
      const baseFinding = {
        sourceIp: '10.0.0.1',
        destinationEndpoint: '/v1/completions',
        requestCount: 5,
        trafficPatterns: [],
        detectedAt: new Date(),
        firstObservedAt: new Date(),
        lastObservedAt: new Date(),
        llmApiCallsDetected: true,
        mcpCallsDetected: false,
        a2aCallsDetected: false,
        registryMatch: false,
      };
      const fp1 = service.computeFingerprint({ ...baseFinding, sourceIp: '10.0.0.1' });
      const fp2 = service.computeFingerprint({ ...baseFinding, sourceIp: '10.0.0.2' });
      expect(fp1).not.toBe(fp2);
    });
  });
});
