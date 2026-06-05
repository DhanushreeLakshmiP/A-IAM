import {
  Injectable,
  Logger,
  NotFoundException,
  BadRequestException,
  ForbiddenException,
} from '@nestjs/common';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { PurposeBoundAuthService } from '../purpose-bound-auth/purpose-bound-auth.service';
import {
  MissionStatus,
  MissionLogEntryType,
  MissionPermissionDecision,
  MissionInteractionType,
  MissionBlob,
  MissionRef,
} from '@agentiam/shared';
import type {
  ProposeMissionDto,
  ApproveMissionDto,
  MissionPermissionRequestDto,
  MissionAuditRequestDto,
  MissionInteractionRequestDto,
} from './dto/mission.dto';

/**
 * AAuth Mission Contract Service — Sprint 12.2 / draft-hardt-aauth-protocol-01
 *
 * Implements the Person Server (PS) role for mission lifecycle management:
 * - Mission proposal and PS approval/denial
 * - Per-action permission requests (non-pre-approved tools)
 * - Action audit logging within mission context
 * - Agent→user interaction routing via PS
 * - Mission log (ordered record of all agent↔PS interactions)
 *
 * s256 = base64url(SHA-256(rawBlobBytes)) — blob bytes stored immutably on approval.
 */
@Injectable()
export class MissionService {
  private readonly logger = new Logger(MissionService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly purposeBoundAuth: PurposeBoundAuthService,
  ) {
    this.logger.log('Mission contract service initialized');
  }

  /**
   * Propose a new mission. Creates a PENDING mission awaiting PS approval.
   */
  async propose(agentId: string, dto: ProposeMissionDto, approverUrl: string) {
    const mission = await this.prisma.mission.create({
      data: {
        agentId,
        approver: approverUrl,
        description: dto.description,
        status: MissionStatus.PENDING,
        tools: {
          create: dto.tools.map((t) => ({
            name: t.name,
            description: t.description,
            approved: false,
          })),
        },
      },
    });

    await this.auditService.emit({
      agentId,
      resource: 'mission',
      action: 'MISSION_PROPOSED',
      authorizationDecision: 'ALLOW',
      metadata: { missionId: mission.id, toolCount: dto.tools.length },
    });

    this.logger.log(`Mission proposed: id=${mission.id}, agent=${agentId}`);
    return { id: mission.id, status: mission.status };
  }

  /**
   * PS approves a pending mission. Computes s256 from the immutable blob bytes.
   */
  async approve(id: string, dto: ApproveMissionDto) {
    const mission = await this.findActiveOrPending(id);
    if (mission.status !== MissionStatus.PENDING) {
      throw new BadRequestException(`Mission ${id} is not in PENDING status`);
    }

    const approvedAt = new Date().toISOString();
    const agent = await this.prisma.agent.findUniqueOrThrow({ where: { id: mission.agentId } });

    const blob: MissionBlob = {
      approver: mission.approver,
      agent: agent.spiffeId,
      approved_at: approvedAt,
      description: mission.description,
      approved_tools: dto.approvedTools,
      capabilities: dto.capabilities ?? [],
    };

    // Hash exact bytes — no re-serialization after this point
    const blobBytes = Buffer.from(JSON.stringify(blob));
    const s256 = createHash('sha256').update(blobBytes).digest('base64url');

    await this.prisma.$transaction([
      this.prisma.mission.update({
        where: { id },
        data: {
          status: MissionStatus.ACTIVE,
          s256,
          blobBytes,
          approvedAt: new Date(approvedAt),
          capabilities: dto.capabilities ?? [],
        },
      }),
      // Mark approved tools
      ...dto.approvedTools.map((t) =>
        this.prisma.missionTool.updateMany({
          where: { missionId: id, name: t.name },
          data: { approved: true },
        }),
      ),
      this.prisma.missionLogEntry.create({
        data: {
          missionId: id,
          entryType: MissionLogEntryType.INTERACTION_REQUEST,
          payload: { type: 'approval', approvedTools: dto.approvedTools, capabilities: dto.capabilities },
        },
      }),
    ]);

    await this.auditService.emit({
      agentId: mission.agentId,
      resource: 'mission',
      action: 'MISSION_APPROVED',
      authorizationDecision: 'ALLOW',
      metadata: { missionId: id, s256, approvedToolCount: dto.approvedTools.length },
    });

    this.logger.log(`Mission approved: id=${id}, s256=${s256}`);
    return { id, status: MissionStatus.ACTIVE, s256 };
  }

  /**
   * PS denies a pending mission, setting it to TERMINATED.
   */
  async deny(id: string, reason?: string) {
    const mission = await this.findActiveOrPending(id);
    if (mission.status !== MissionStatus.PENDING) {
      throw new BadRequestException(`Mission ${id} is not in PENDING status`);
    }

    await this.prisma.$transaction([
      this.prisma.mission.update({ where: { id }, data: { status: MissionStatus.TERMINATED } }),
      this.prisma.missionLogEntry.create({
        data: {
          missionId: id,
          entryType: MissionLogEntryType.INTERACTION_REQUEST,
          payload: { type: 'denial', reason },
        },
      }),
    ]);

    await this.auditService.emit({
      agentId: mission.agentId,
      resource: 'mission',
      action: 'MISSION_DENIED',
      authorizationDecision: 'DENY',
      metadata: { missionId: id, reason },
    });

    this.logger.log(`Mission denied: id=${id}`);
    return { id, status: MissionStatus.TERMINATED };
  }

  /**
   * Agent requests per-action permission for a non-pre-approved tool.
   * Validates mission is ACTIVE, checks against approved_tools, and
   * integrates with FR-10 purpose-bound auth.
   */
  async requestPermission(id: string, dto: MissionPermissionRequestDto) {
    const mission = await this.requireActive(id);
    this.verifyMissionRef(mission, dto.mission);

    const tools = await this.prisma.missionTool.findMany({ where: { missionId: id } });
    const isPreApproved = tools.some((t: { approved: boolean; name: string }) => t.approved && t.name === dto.action);

    // FR-10 integration: validate action aligns with declared mission purpose
    const purposeLine = (mission.description as string).split('\n').find((l: string) => l.trim()) ?? mission.description;
    const purposeCheck = await this.purposeBoundAuth.check(
      mission.agentId,
      purposeLine,
      dto.action,
      dto.action,
    );

    const granted = isPreApproved || purposeCheck.allowed;
    const decision = granted
      ? MissionPermissionDecision.GRANTED
      : MissionPermissionDecision.DENIED;

    await this.prisma.missionLogEntry.create({
      data: {
        missionId: id,
        entryType: MissionLogEntryType.PERMISSION_REQUEST,
        payload: {
          action: dto.action,
          description: dto.description,
          parameters: dto.parameters,
          decision,
          isPreApproved,
          purposeViolations: purposeCheck.violations,
        },
      },
    });

    await this.auditService.emit({
      agentId: mission.agentId,
      resource: dto.action,
      action: 'MISSION_PERMISSION_REQUEST',
      authorizationDecision: granted ? 'ALLOW' : 'DENY',
      metadata: { missionId: id, action: dto.action, isPreApproved, decision },
    });

    const result: { decision: MissionPermissionDecision; reason?: string } = { decision };
    if (!granted) {
      result.reason = `Action "${dto.action}" is not pre-approved and does not align with mission purpose`;
    }
    return result;
  }

  /**
   * Agent logs a completed action within the mission.
   */
  async recordAudit(id: string, dto: MissionAuditRequestDto) {
    const mission = await this.requireActive(id);
    this.verifyMissionRef(mission, dto.mission);

    await this.prisma.missionLogEntry.create({
      data: {
        missionId: id,
        entryType: MissionLogEntryType.AUDIT_RECORD,
        payload: {
          action: dto.action,
          description: dto.description,
          parameters: dto.parameters,
          result: dto.result,
        },
      },
    });

    await this.auditService.emit({
      agentId: mission.agentId,
      resource: dto.action,
      action: 'MISSION_ACTION_AUDIT',
      authorizationDecision: 'ALLOW',
      metadata: { missionId: id, action: dto.action, resultStatus: dto.result.status },
    });

    return { recorded: true };
  }

  /**
   * Agent communicates with the user via the PS (interaction, payment, question, completion).
   * A completion interaction terminates the mission.
   */
  async recordInteraction(id: string, dto: MissionInteractionRequestDto) {
    const mission = await this.requireActive(id);

    await this.prisma.missionLogEntry.create({
      data: {
        missionId: id,
        entryType: dto.type === MissionInteractionType.COMPLETION
          ? MissionLogEntryType.COMPLETION
          : MissionLogEntryType.INTERACTION_REQUEST,
        payload: {
          type: dto.type,
          description: dto.description,
          url: dto.url,
          code: dto.code,
          summary: dto.summary,
        },
      },
    });

    if (dto.type === MissionInteractionType.COMPLETION) {
      await this.prisma.mission.update({
        where: { id },
        data: { status: MissionStatus.TERMINATED },
      });

      await this.auditService.emit({
        agentId: mission.agentId,
        resource: 'mission',
        action: 'MISSION_COMPLETED',
        authorizationDecision: 'ALLOW',
        metadata: { missionId: id, summary: dto.summary },
      });

      this.logger.log(`Mission completed: id=${id}`);
      return { id, status: MissionStatus.TERMINATED };
    }

    await this.auditService.emit({
      agentId: mission.agentId,
      resource: 'mission',
      action: 'MISSION_INTERACTION',
      authorizationDecision: 'ALLOW',
      metadata: { missionId: id, interactionType: dto.type },
    });

    return { id, status: MissionStatus.ACTIVE };
  }

  /**
   * Get mission details with tool list.
   */
  async getMission(id: string) {
    const mission = await this.prisma.mission.findUnique({
      where: { id },
      include: { tools: true },
    });
    if (!mission) throw new NotFoundException(`Mission ${id} not found`);
    return mission;
  }

  /**
   * Get ordered mission log entries.
   */
  async getLog(id: string) {
    await this.getMission(id);
    return this.prisma.missionLogEntry.findMany({
      where: { missionId: id },
      orderBy: { createdAt: 'asc' },
    });
  }

  /**
   * Build an AAuth-Mission header value: approver="..."; s256="..."
   */
  buildMissionRef(mission: { approver: string; s256: string | null }): MissionRef {
    if (!mission.s256) throw new BadRequestException('Mission has not been approved yet');
    return { approver: mission.approver, s256: mission.s256 };
  }

  // ─── Private helpers ────────────────────────────────────────────────────────

  private async findActiveOrPending(id: string) {
    const mission = await this.prisma.mission.findUnique({ where: { id } });
    if (!mission) throw new NotFoundException(`Mission ${id} not found`);
    return mission;
  }

  /** Require mission to be ACTIVE; throw 403 with AAuth error if TERMINATED. */
  private async requireActive(id: string) {
    const mission = await this.prisma.mission.findUnique({ where: { id } });
    if (!mission) throw new NotFoundException(`Mission ${id} not found`);
    if (mission.status === MissionStatus.TERMINATED) {
      throw new ForbiddenException({
        error: 'mission_terminated',
        mission_status: 'terminated',
      });
    }
    if (mission.status !== MissionStatus.ACTIVE) {
      throw new BadRequestException(`Mission ${id} is not ACTIVE`);
    }
    return mission;
  }

  /** Verify the s256 in the request matches the stored mission blob hash. */
  private verifyMissionRef(
    mission: { s256: string | null; approver: string },
    ref: MissionRef,
  ) {
    if (mission.s256 !== ref.s256) {
      throw new ForbiddenException('Mission ref s256 does not match approved blob');
    }
    if (mission.approver !== ref.approver) {
      throw new ForbiddenException('Mission ref approver does not match');
    }
  }
}
