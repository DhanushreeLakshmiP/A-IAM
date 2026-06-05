import { Test, TestingModule } from '@nestjs/testing';
import { NotFoundException, BadRequestException, ForbiddenException } from '@nestjs/common';
import { MissionService } from './mission.service';
import { AuditService } from '../audit/audit.service';
import { PurposeBoundAuthService } from '../purpose-bound-auth/purpose-bound-auth.service';
import { PrismaService } from '../../prisma/prisma.service';
import { MissionStatus, MissionPermissionDecision, MissionInteractionType } from '@agentiam/shared';

/**
 * Mission Contract Service Tests — Sprint 12.2 / draft-hardt-aauth-protocol-01
 *
 * Validates:
 * - Mission proposal/approval/denial lifecycle
 * - s256 hash computed on approval
 * - Per-action permission grant/deny
 * - Audit logging within mission context
 * - Interaction routing and completion termination
 * - TERMINATED mission returns mission_terminated error
 */
describe('MissionService', () => {
  let service: MissionService;
  let prisma: any;
  let auditService: any;
  let purposeBoundAuth: any;

  const agentId = 'agent-uuid-001';
  const missionId = 'mission-uuid-001';
  const approverUrl = 'https://ps.agentiam.local';
  const s256 = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';

  const baseMission = {
    id: missionId,
    agentId,
    approver: approverUrl,
    s256,
    description: '# Test Mission\n\nDo something useful.',
    blobBytes: Buffer.from('{}'),
    approvedAt: new Date(),
    status: MissionStatus.ACTIVE,
    capabilities: [],
    createdAt: new Date(),
    updatedAt: new Date(),
  };

  beforeEach(async () => {
    prisma = {
      mission: {
        create: jest.fn(),
        findUnique: jest.fn(),
        update: jest.fn(),
        findUniqueOrThrow: jest.fn(),
      },
      missionTool: {
        updateMany: jest.fn(),
        findMany: jest.fn(),
      },
      missionLogEntry: {
        create: jest.fn(),
        findMany: jest.fn(),
      },
      agent: {
        findUniqueOrThrow: jest.fn().mockResolvedValue({
          spiffeId: 'spiffe://agentiam.local/eng/platform/assistant',
        }),
      },
      $transaction: jest.fn().mockImplementation((ops) => Promise.all(ops)),
    };

    auditService = { emit: jest.fn().mockResolvedValue({}) };

    purposeBoundAuth = {
      check: jest.fn().mockResolvedValue({ allowed: true, violations: [] }),
    };

    const module: TestingModule = await Test.createTestingModule({
      providers: [
        MissionService,
        { provide: PrismaService, useValue: prisma },
        { provide: AuditService, useValue: auditService },
        { provide: PurposeBoundAuthService, useValue: purposeBoundAuth },
      ],
    }).compile();

    service = module.get<MissionService>(MissionService);
  });

  // ─── propose ──────────────────────────────────────────────────────────────

  describe('propose', () => {
    it('should create a PENDING mission and emit audit event', async () => {
      prisma.mission.create.mockResolvedValue({
        id: missionId,
        status: MissionStatus.PENDING,
      });

      const result = await service.propose(
        agentId,
        {
          description: '# Plan Japan Vacation\n\nBook a trip.',
          tools: [{ name: 'WebSearch', description: 'Search the web' }],
        },
        approverUrl,
      );

      expect(result.id).toBe(missionId);
      expect(result.status).toBe(MissionStatus.PENDING);
      expect(prisma.mission.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ agentId, approver: approverUrl }),
        }),
      );
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'MISSION_PROPOSED' }),
      );
    });
  });

  // ─── approve ──────────────────────────────────────────────────────────────

  describe('approve', () => {
    it('should set ACTIVE status and compute s256 hash', async () => {
      prisma.mission.findUnique.mockResolvedValue({
        ...baseMission,
        status: MissionStatus.PENDING,
        s256: null,
      });
      prisma.mission.update.mockResolvedValue({ id: missionId, status: MissionStatus.ACTIVE });
      prisma.missionTool.updateMany.mockResolvedValue({});
      prisma.missionLogEntry.create.mockResolvedValue({});

      const result = await service.approve(missionId, {
        approvedTools: [{ name: 'WebSearch', description: 'Search the web' }],
        capabilities: ['interaction'],
      });

      expect(result.status).toBe(MissionStatus.ACTIVE);
      expect(result.s256).toBeDefined();
      expect(typeof result.s256).toBe('string');
      expect(result.s256.length).toBeGreaterThan(0);
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'MISSION_APPROVED' }),
      );
    });

    it('should throw BadRequestException if mission is not PENDING', async () => {
      prisma.mission.findUnique.mockResolvedValue(baseMission); // ACTIVE

      await expect(
        service.approve(missionId, { approvedTools: [] }),
      ).rejects.toThrow(BadRequestException);
    });
  });

  // ─── deny ─────────────────────────────────────────────────────────────────

  describe('deny', () => {
    it('should set TERMINATED status and emit audit event', async () => {
      prisma.mission.findUnique.mockResolvedValue({
        ...baseMission,
        status: MissionStatus.PENDING,
      });
      prisma.mission.update.mockResolvedValue({ id: missionId, status: MissionStatus.TERMINATED });
      prisma.missionLogEntry.create.mockResolvedValue({});

      const result = await service.deny(missionId, 'Out of scope');

      expect(result.status).toBe(MissionStatus.TERMINATED);
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'MISSION_DENIED', authorizationDecision: 'DENY' }),
      );
    });
  });

  // ─── requestPermission ────────────────────────────────────────────────────

  describe('requestPermission', () => {
    it('should grant permission for a pre-approved tool', async () => {
      prisma.mission.findUnique.mockResolvedValue(baseMission);
      prisma.missionTool.findMany.mockResolvedValue([
        { name: 'WebSearch', approved: true },
      ]);
      prisma.missionLogEntry.create.mockResolvedValue({});

      const result = await service.requestPermission(missionId, {
        action: 'WebSearch',
        description: 'Search for flights',
        mission: { approver: approverUrl, s256 },
      });

      expect(result.decision).toBe(MissionPermissionDecision.GRANTED);
    });

    it('should deny permission when not pre-approved and purpose check fails', async () => {
      prisma.mission.findUnique.mockResolvedValue(baseMission);
      prisma.missionTool.findMany.mockResolvedValue([]);
      purposeBoundAuth.check.mockResolvedValue({
        allowed: false,
        violations: ['Action "SendEmail" not allowed'],
      });
      prisma.missionLogEntry.create.mockResolvedValue({});

      const result = await service.requestPermission(missionId, {
        action: 'SendEmail',
        description: 'Send spam',
        mission: { approver: approverUrl, s256 },
      });

      expect(result.decision).toBe(MissionPermissionDecision.DENIED);
      expect(result.reason).toBeDefined();
    });

    it('should throw ForbiddenException for terminated mission', async () => {
      prisma.mission.findUnique.mockResolvedValue({
        ...baseMission,
        status: MissionStatus.TERMINATED,
      });

      await expect(
        service.requestPermission(missionId, {
          action: 'WebSearch',
          description: 'test',
          mission: { approver: approverUrl, s256 },
        }),
      ).rejects.toThrow(ForbiddenException);
    });
  });

  // ─── recordAudit ──────────────────────────────────────────────────────────

  describe('recordAudit', () => {
    it('should create an AUDIT_RECORD log entry', async () => {
      prisma.mission.findUnique.mockResolvedValue(baseMission);
      prisma.missionLogEntry.create.mockResolvedValue({});

      const result = await service.recordAudit(missionId, {
        mission: { approver: approverUrl, s256 },
        action: 'WebSearch',
        description: 'Searched for flights to Tokyo',
        result: { status: 'completed', summary: 'Found 12 options' },
      });

      expect(result.recorded).toBe(true);
      expect(prisma.missionLogEntry.create).toHaveBeenCalledWith(
        expect.objectContaining({
          data: expect.objectContaining({ missionId }),
        }),
      );
    });
  });

  // ─── recordInteraction ────────────────────────────────────────────────────

  describe('recordInteraction', () => {
    it('should keep mission ACTIVE for non-completion interactions', async () => {
      prisma.mission.findUnique.mockResolvedValue(baseMission);
      prisma.missionLogEntry.create.mockResolvedValue({});

      const result = await service.recordInteraction(missionId, {
        type: MissionInteractionType.QUESTION,
        description: 'Which flight class do you prefer?',
      });

      expect(result.status).toBe(MissionStatus.ACTIVE);
      expect(prisma.mission.update).not.toHaveBeenCalled();
    });

    it('should terminate mission on completion interaction', async () => {
      prisma.mission.findUnique.mockResolvedValue(baseMission);
      prisma.missionLogEntry.create.mockResolvedValue({});
      prisma.mission.update.mockResolvedValue({ id: missionId, status: MissionStatus.TERMINATED });

      const result = await service.recordInteraction(missionId, {
        type: MissionInteractionType.COMPLETION,
        summary: '# Japan Trip Booked\n\nTotal cost: $4,850.',
      });

      expect(result.status).toBe(MissionStatus.TERMINATED);
      expect(prisma.mission.update).toHaveBeenCalledWith(
        expect.objectContaining({
          data: { status: MissionStatus.TERMINATED },
        }),
      );
      expect(auditService.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'MISSION_COMPLETED' }),
      );
    });
  });

  // ─── getLog ───────────────────────────────────────────────────────────────

  describe('getLog', () => {
    it('should return ordered mission log entries', async () => {
      const logEntries = [
        { id: 'log-1', entryType: 'PERMISSION_REQUEST', payload: {}, createdAt: new Date() },
        { id: 'log-2', entryType: 'AUDIT_RECORD', payload: {}, createdAt: new Date() },
      ];
      prisma.mission.findUnique.mockResolvedValue(baseMission);
      prisma.missionLogEntry.findMany.mockResolvedValue(logEntries);

      const result = await service.getLog(missionId);

      expect(result).toHaveLength(2);
      expect(prisma.missionLogEntry.findMany).toHaveBeenCalledWith(
        expect.objectContaining({ orderBy: { createdAt: 'asc' } }),
      );
    });

    it('should throw NotFoundException for unknown mission', async () => {
      prisma.mission.findUnique.mockResolvedValue(null);

      await expect(service.getLog('no-such-id')).rejects.toThrow(NotFoundException);
    });
  });

  // ─── buildMissionRef ──────────────────────────────────────────────────────

  describe('buildMissionRef', () => {
    it('should return approver and s256', () => {
      const ref = service.buildMissionRef({ approver: approverUrl, s256 });
      expect(ref).toEqual({ approver: approverUrl, s256 });
    });

    it('should throw BadRequestException if s256 is null', () => {
      expect(() =>
        service.buildMissionRef({ approver: approverUrl, s256: null }),
      ).toThrow(BadRequestException);
    });
  });
});
