import { Test, TestingModule } from '@nestjs/testing';
import { SiemService } from './siem.service';
import { SplunkService } from './splunk.service';
import { SentinelService } from './sentinel.service';
import { ChronicleService } from './chronicle.service';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';

describe('SiemService', () => {
  let service: SiemService;
  let splunkService: jest.Mocked<SplunkService>;
  let sentinelService: jest.Mocked<SentinelService>;
  let chronicleService: jest.Mocked<ChronicleService>;

  const mockPrisma = {
    auditEvent: {
      findMany: jest.fn(),
      count: jest.fn(),
    },
    siemForwardEvent: {
      createMany: jest.fn(),
      findMany: jest.fn(),
      count: jest.fn(),
      findFirst: jest.fn(),
    },
    agent: {
      findFirst: jest.fn(),
    },
  };

  const mockAuditService = {
    emit: jest.fn(),
  };

  const mockRedis = {
    llen: jest.fn().mockResolvedValue(0),
  };

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        SiemService,
        {
          provide: SplunkService,
          useValue: {
            forwardEvents: jest.fn(),
            testConnectivity: jest.fn(),
            getHealth: jest.fn().mockReturnValue({
              platform: 'SPLUNK',
              healthy: true,
              consecutiveFailures: 0,
              totalEventsForwarded: 0,
              totalEventsFailed: 0,
              averageLatencyMs: 0,
            }),
          },
        },
        {
          provide: SentinelService,
          useValue: {
            forwardEvents: jest.fn(),
            testConnectivity: jest.fn(),
            getHealth: jest.fn().mockReturnValue({
              platform: 'SENTINEL',
              healthy: true,
              consecutiveFailures: 0,
              totalEventsForwarded: 0,
              totalEventsFailed: 0,
              averageLatencyMs: 0,
            }),
          },
        },
        {
          provide: ChronicleService,
          useValue: {
            forwardEvents: jest.fn(),
            testConnectivity: jest.fn(),
            getHealth: jest.fn().mockReturnValue({
              platform: 'CHRONICLE',
              healthy: true,
              consecutiveFailures: 0,
              totalEventsForwarded: 0,
              totalEventsFailed: 0,
              averageLatencyMs: 0,
            }),
          },
        },
        { provide: PrismaService, useValue: mockPrisma },
        { provide: AuditService, useValue: mockAuditService },
        { provide: REDIS_CLIENT, useValue: mockRedis },
      ],
    }).compile();

    service = module.get<SiemService>(SiemService);
    splunkService = module.get(SplunkService);
    sentinelService = module.get(SentinelService);
    chronicleService = module.get(ChronicleService);
  });

  afterEach(() => jest.clearAllMocks());

  describe('forwardAuditEvents', () => {
    it('should forward events to all platforms when no platforms specified', async () => {
      const mockAuditEvent = {
        id: 'audit-1',
        agentId: 'agent-1',
        correlationId: 'corr-1',
        timestamp: new Date(),
        action: 'AUTH_SUCCESS',
        resource: 'resource/test',
        riskState: 'LOW',
        authorizationDecision: 'ALLOW',
        attestationState: null,
        remediationEvent: null,
        metadata: {},
        agent: {
          spiffeId: 'spiffe://agentiam.local/test/agent',
          name: 'Test Agent',
          humanSponsor: { email: 'sponsor@example.com' },
        },
      };

      mockPrisma.auditEvent.findMany.mockResolvedValue([mockAuditEvent]);
      mockPrisma.siemForwardEvent.createMany.mockResolvedValue({ count: 3 });
      mockPrisma.agent.findFirst.mockResolvedValue({ id: 'system-agent-id' });

      (splunkService.forwardEvents as jest.Mock).mockResolvedValue({
        platform: 'SPLUNK', status: 'SUCCESS', eventsForwarded: 1, eventsFailed: 0, latencyMs: 50,
      });
      (sentinelService.forwardEvents as jest.Mock).mockResolvedValue({
        platform: 'SENTINEL', status: 'SUCCESS', eventsForwarded: 1, eventsFailed: 0, latencyMs: 80,
      });
      (chronicleService.forwardEvents as jest.Mock).mockResolvedValue({
        platform: 'CHRONICLE', status: 'SUCCESS', eventsForwarded: 1, eventsFailed: 0, latencyMs: 120,
      });

      const result = await service.forwardAuditEvents({ limit: 100 });

      expect(result.results).toHaveLength(3);
      expect(result.totalEventsForwarded).toBe(3);
      expect(splunkService.forwardEvents).toHaveBeenCalledTimes(1);
      expect(sentinelService.forwardEvents).toHaveBeenCalledTimes(1);
      expect(chronicleService.forwardEvents).toHaveBeenCalledTimes(1);
    });

    it('should forward only to specified platforms', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue([{
        id: 'audit-1', agentId: 'agent-1', correlationId: 'corr-1',
        timestamp: new Date(), action: 'AUTH_SUCCESS', resource: null,
        riskState: null, authorizationDecision: null, attestationState: null,
        remediationEvent: null, metadata: {}, agent: null,
      }]);
      mockPrisma.siemForwardEvent.createMany.mockResolvedValue({ count: 1 });
      mockPrisma.agent.findFirst.mockResolvedValue({ id: 'system-agent-id' });

      (splunkService.forwardEvents as jest.Mock).mockResolvedValue({
        platform: 'SPLUNK', status: 'SUCCESS', eventsForwarded: 1, eventsFailed: 0, latencyMs: 50,
      });

      const result = await service.forwardAuditEvents({ platforms: ['SPLUNK'] });

      expect(result.results).toHaveLength(1);
      expect(splunkService.forwardEvents).toHaveBeenCalledTimes(1);
      expect(sentinelService.forwardEvents).not.toHaveBeenCalled();
      expect(chronicleService.forwardEvents).not.toHaveBeenCalled();
    });

    it('should return empty results when no audit events found', async () => {
      mockPrisma.auditEvent.findMany.mockResolvedValue([]);

      const result = await service.forwardAuditEvents({});

      expect(result.results).toHaveLength(0);
      expect(result.totalEventsForwarded).toBe(0);
      expect(splunkService.forwardEvents).not.toHaveBeenCalled();
    });
  });

  describe('testConnectivity', () => {
    it('should test Splunk connectivity', async () => {
      (splunkService.testConnectivity as jest.Mock).mockResolvedValue({
        healthy: true, latencyMs: 42,
      });

      const result = await service.testConnectivity('SPLUNK');

      expect(result.platform).toBe('SPLUNK');
      expect(result.healthy).toBe(true);
      expect(result.latencyMs).toBe(42);
    });

    it('should test Sentinel connectivity', async () => {
      (sentinelService.testConnectivity as jest.Mock).mockResolvedValue({
        healthy: false, latencyMs: 0, error: 'Not configured',
      });

      const result = await service.testConnectivity('SENTINEL');

      expect(result.platform).toBe('SENTINEL');
      expect(result.healthy).toBe(false);
      expect(result.error).toBe('Not configured');
    });
  });

  describe('getIntegrationStatus', () => {
    it('should return status for all connectors', async () => {
      mockPrisma.siemForwardEvent.findFirst.mockResolvedValue({ forwardedAt: new Date() });
      mockRedis.llen.mockResolvedValue(5);

      const status = await service.getIntegrationStatus();

      expect(status.connectors).toHaveLength(3);
      expect(status.connectors[0].platform).toBe('SPLUNK');
      expect(status.connectors[1].platform).toBe('SENTINEL');
      expect(status.connectors[2].platform).toBe('CHRONICLE');
    });
  });
});
