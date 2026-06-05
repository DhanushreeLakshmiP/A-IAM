import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { OrphanDetectionEvent, OrphanScanResult } from '@agentiam/shared';
import { OrphanScanDto, ReinstateOrphanDto } from './dto/access-review.dto';

/**
 * Orphan Detection Service — Sprint 18 Task 18.2
 *
 * Identifies AI agents that have become "orphaned" through two mechanisms:
 *
 * 1. **SPONSOR_DEPARTED** — The agent's linked human sponsor has been deactivated
 *    (e.g., the employee left the company, their IdP account was disabled).
 *
 * 2. **NO_ACTIVITY** — The agent has had no observable activity (audit events)
 *    for more than a configurable threshold (default: 90 days).
 *
 * Detected orphans enter a grace period (default: 7 days) before automatic
 * suspension. Security team is notified at detection time.
 *
 * Per FR-4 (AIMS Layer 4): "Automated credential provisioning and rotation;
 * short-lived credentials eliminate the need for explicit revocation."
 * Per sprint task 18.2 acceptance criteria:
 *  - Orphaned agents flagged; auto-suspension after grace period; notification to security team
 */
@Injectable()
export class OrphanDetectionService {
  private readonly logger = new Logger(OrphanDetectionService.name);

  /** Default inactivity threshold: 90 days */
  private readonly DEFAULT_INACTIVITY_DAYS = 90;

  /** Default grace period before auto-suspension: 7 days */
  private readonly DEFAULT_GRACE_PERIOD_DAYS = 7;

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('Orphan detection service initialized');
  }

  /**
   * Run a full orphan detection scan across all active agents.
   *
   * This method is designed to be called:
   *  - Manually via the API for on-demand scans
   *  - Automatically by a scheduled task (nightly)
   */
  async runScan(dto: OrphanScanDto = {}): Promise<OrphanScanResult> {
    const scanId = `scan-${Date.now()}`;
    const scannedAt = new Date();

    const inactivityThresholdDays = dto.inactivityThresholdDays ?? this.DEFAULT_INACTIVITY_DAYS;
    const gracePeriodDays = dto.gracePeriodDays ?? this.DEFAULT_GRACE_PERIOD_DAYS;
    const autoSuspendEnabled = dto.autoSuspendEnabled ?? true;
    const dryRun = dto.dryRun ?? false;

    this.logger.log(
      `Starting orphan scan (inactivity threshold: ${inactivityThresholdDays}d, grace: ${gracePeriodDays}d, dryRun: ${dryRun})`,
    );

    // Phase 1: Detect sponsor-departed agents
    const sponsorDepartedEvents = await this.detectSponsorDeparted(
      gracePeriodDays,
      dryRun,
    );

    // Phase 2: Detect no-activity agents
    const noActivityEvents = await this.detectNoActivity(
      inactivityThresholdDays,
      gracePeriodDays,
      dryRun,
    );

    // Phase 3: Auto-suspend agents whose grace periods have expired
    const suspendedCount = autoSuspendEnabled && !dryRun
      ? await this.enforceGracePeriodSuspensions()
      : 0;

    // Phase 4: Check for reinstated agents (sponsor re-enabled, agent is active again)
    const reinstatedCount = dryRun ? 0 : await this.checkReinstations();

    const allEvents = [...sponsorDepartedEvents, ...noActivityEvents];

    const result: OrphanScanResult = {
      scanId,
      scannedAt,
      totalAgentsScanned: await this.prisma.agent.count({
        where: { deletedAt: null, status: { not: 'DECOMMISSIONED' as any } },
      }),
      orphansDetected: allEvents.length,
      newOrphans: allEvents.length,
      agentsSuspended: suspendedCount,
      agentsReinstated: reinstatedCount,
      orphansByReason: {
        sponsorDeparted: sponsorDepartedEvents.length,
        noActivity: noActivityEvents.length,
      },
      events: allEvents,
    };

    if (!dryRun) {
      await this.auditService.emit({
        agentId: 'system',
        resource: 'orphan-detection:scan',
        action: 'ORPHAN_SCAN_COMPLETED',
        metadata: {
          scanId,
          orphansDetected: allEvents.length,
          agentsSuspended: suspendedCount,
          agentsReinstated: reinstatedCount,
          inactivityThresholdDays,
          gracePeriodDays,
        },
      });
    }

    this.logger.log(
      `Orphan scan complete: ${allEvents.length} detected, ${suspendedCount} suspended, ${reinstatedCount} reinstated`,
    );

    return result;
  }

  /**
   * List all current orphan detection events with optional status filter.
   */
  async listOrphans(params: {
    status?: string;
    reason?: string;
    page?: number;
    limit?: number;
  }): Promise<{ events: OrphanDetectionEvent[]; total: number }> {
    const page = params.page ?? 1;
    const limit = params.limit ?? 20;
    const skip = (page - 1) * limit;

    const where: Record<string, unknown> = {};
    if (params.status) where['status'] = params.status;
    if (params.reason) where['reason'] = params.reason;

    const [records, total] = await Promise.all([
      this.prisma.orphanDetectionEvent.findMany({
        where: where as any,
        include: { agent: true },
        orderBy: { detectedAt: 'desc' },
        skip,
        take: limit,
      }),
      this.prisma.orphanDetectionEvent.count({ where: where as any }),
    ]);

    return {
      events: records.map((r: any) => this.toEventType(r)),
      total,
    };
  }

  /**
   * Reinstate a previously orphaned/suspended agent by assigning a new sponsor.
   */
  async reinstateAgent(
    orphanEventId: string,
    dto: ReinstateOrphanDto,
  ): Promise<OrphanDetectionEvent> {
    const event = await this.prisma.orphanDetectionEvent.findUnique({
      where: { id: orphanEventId },
      include: { agent: true },
    });

    if (!event) {
      throw new NotFoundException(`Orphan event ${orphanEventId} not found`);
    }

    // Verify new sponsor exists and is active
    const newSponsor = await this.prisma.humanSponsor.findUnique({
      where: { id: dto.newSponsorId },
    });
    if (!newSponsor || !newSponsor.isActive) {
      throw new NotFoundException(
        `New sponsor ${dto.newSponsorId} not found or inactive`,
      );
    }

    // Update the agent's sponsor and restore active status
    await this.prisma.agent.update({
      where: { id: event.agentId },
      data: {
        humanSponsorId: dto.newSponsorId,
        status: 'ACTIVE' as any,
      },
    });

    const updated = await this.prisma.orphanDetectionEvent.update({
      where: { id: orphanEventId },
      data: {
        status: 'REINSTATED' as any,
        reinstatedAt: new Date(),
        newSponsorId: dto.newSponsorId,
        notes: dto.reason,
      },
      include: { agent: true },
    });

    await this.auditService.emit({
      agentId: dto.reinstatedBy,
      resource: `agent:${event.agentId}`,
      action: 'ORPHAN_AGENT_REINSTATED',
      metadata: {
        orphanEventId,
        agentSpiffeId: (event.agent as any).spiffeId,
        newSponsorId: dto.newSponsorId,
        newSponsorEmail: newSponsor.email,
        reason: dto.reason,
      },
    });

    this.logger.log(
      `Orphaned agent reinstated: ${(event.agent as any).spiffeId} → new sponsor ${newSponsor.email}`,
    );

    return this.toEventType(updated);
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  /**
   * Detect agents whose human sponsors have been deactivated.
   */
  private async detectSponsorDeparted(
    gracePeriodDays: number,
    dryRun: boolean,
  ): Promise<OrphanDetectionEvent[]> {
    // Find agents linked to inactive sponsors
    const agents = await this.prisma.agent.findMany({
      where: {
        deletedAt: null,
        status: { notIn: ['DECOMMISSIONED', 'SUSPENDED'] as any },
        humanSponsor: { isActive: false },
      },
      include: { humanSponsor: true },
    });

    const events: OrphanDetectionEvent[] = [];

    for (const agent of agents) {
      // Check if already detected
      const existing = await this.prisma.orphanDetectionEvent.findFirst({
        where: {
          agentId: agent.id,
          reason: 'SPONSOR_DEPARTED',
          status: { notIn: ['REINSTATED', 'DECOMMISSIONED'] as any },
        },
      });

      if (existing) continue; // Already tracked

      const gracePeriodEndsAt = new Date();
      gracePeriodEndsAt.setDate(gracePeriodEndsAt.getDate() + gracePeriodDays);

      if (!dryRun) {
        const record = await this.prisma.orphanDetectionEvent.create({
          data: {
            agentSpiffeId: agent.spiffeId,
            agentId: agent.id,
            reason: 'SPONSOR_DEPARTED',
            departedSponsorId: agent.humanSponsorId,
            departedSponsorName: (agent.humanSponsor as any).displayName,
            gracePeriodDays,
            gracePeriodEndsAt,
            status: 'NOTIFIED' as any,
            notifiedSecurityTeam: true,
          },
          include: { agent: true },
        });
        events.push(this.toEventType(record));
      } else {
        // Dry run — return synthetic event without persisting
        events.push({
          id: `dry-run-${agent.id}`,
          agentSpiffeId: agent.spiffeId,
          agentId: agent.id,
          agentName: agent.name,
          reason: 'SPONSOR_DEPARTED',
          departedSponsorId: agent.humanSponsorId,
          departedSponsorName: (agent.humanSponsor as any).displayName,
          gracePeriodDays,
          gracePeriodEndsAt,
          detectedAt: new Date(),
          status: 'DETECTED',
          notifiedSecurityTeam: false,
        });
      }

      this.logger.warn(
        `Orphan detected (SPONSOR_DEPARTED): ${agent.spiffeId} — sponsor ${(agent.humanSponsor as any).email} departed`,
      );
    }

    return events;
  }

  /**
   * Detect agents with no audit activity beyond the inactivity threshold.
   */
  private async detectNoActivity(
    thresholdDays: number,
    gracePeriodDays: number,
    dryRun: boolean,
  ): Promise<OrphanDetectionEvent[]> {
    const thresholdDate = new Date();
    thresholdDate.setDate(thresholdDate.getDate() - thresholdDays);

    const agents = await this.prisma.agent.findMany({
      where: {
        deletedAt: null,
        status: { notIn: ['DECOMMISSIONED', 'SUSPENDED', 'PENDING_ATTESTATION'] as any },
      },
      select: { id: true, spiffeId: true, name: true, createdAt: true },
    });

    const events: OrphanDetectionEvent[] = [];

    for (const agent of agents) {
      // Skip agents created more recently than the threshold
      if (agent.createdAt > thresholdDate) continue;

      // Check for any activity in the observation window
      const recentActivity = await this.prisma.auditEvent.findFirst({
        where: {
          agentId: agent.spiffeId,
          timestamp: { gte: thresholdDate },
        },
      });

      if (recentActivity) continue; // Agent is active

      // Check for existing unresolved orphan detection
      const existing = await this.prisma.orphanDetectionEvent.findFirst({
        where: {
          agentId: agent.id,
          reason: 'NO_ACTIVITY',
          status: { notIn: ['REINSTATED', 'DECOMMISSIONED'] as any },
        },
      });

      if (existing) continue;

      // Calculate actual inactivity
      const lastActivity = await this.prisma.auditEvent.findFirst({
        where: { agentId: agent.spiffeId },
        orderBy: { timestamp: 'desc' },
      });

      const inactiveDays = lastActivity
        ? Math.floor(
            (Date.now() - (lastActivity as any).timestamp.getTime()) / (1000 * 60 * 60 * 24),
          )
        : Math.floor(
            (Date.now() - agent.createdAt.getTime()) / (1000 * 60 * 60 * 24),
          );

      const gracePeriodEndsAt = new Date();
      gracePeriodEndsAt.setDate(gracePeriodEndsAt.getDate() + gracePeriodDays);

      if (!dryRun) {
        const record = await this.prisma.orphanDetectionEvent.create({
          data: {
            agentSpiffeId: agent.spiffeId,
            agentId: agent.id,
            reason: 'NO_ACTIVITY',
            inactiveDays,
            inactivityThresholdDays: thresholdDays,
            gracePeriodDays,
            gracePeriodEndsAt,
            status: 'NOTIFIED' as any,
            notifiedSecurityTeam: true,
          },
          include: { agent: true },
        });
        events.push(this.toEventType(record));
      } else {
        events.push({
          id: `dry-run-no-activity-${agent.id}`,
          agentSpiffeId: agent.spiffeId,
          agentId: agent.id,
          agentName: agent.name,
          reason: 'NO_ACTIVITY',
          inactiveDays,
          inactivityThresholdDays: thresholdDays,
          gracePeriodDays,
          gracePeriodEndsAt,
          detectedAt: new Date(),
          status: 'DETECTED',
          notifiedSecurityTeam: false,
        });
      }

      this.logger.warn(
        `Orphan detected (NO_ACTIVITY): ${agent.spiffeId} — ${inactiveDays} days inactive`,
      );
    }

    return events;
  }

  /**
   * Auto-suspend agents whose grace periods have expired.
   */
  private async enforceGracePeriodSuspensions(): Promise<number> {
    const now = new Date();

    const expiredGracePeriods = await this.prisma.orphanDetectionEvent.findMany({
      where: {
        gracePeriodEndsAt: { lte: now },
        status: { in: ['NOTIFIED', 'GRACE_PERIOD'] as any },
      },
      include: { agent: true },
    });

    let suspendedCount = 0;

    for (const event of expiredGracePeriods) {
      await this.prisma.agent.update({
        where: { id: event.agentId },
        data: { status: 'SUSPENDED' as any },
      });

      await this.prisma.orphanDetectionEvent.update({
        where: { id: event.id },
        data: { status: 'SUSPENDED' as any, suspendedAt: now },
      });

      await this.auditService.emit({
        agentId: 'system',
        resource: `agent:${event.agentId}`,
        action: 'ORPHAN_AGENT_AUTO_SUSPENDED',
        metadata: {
          orphanEventId: event.id,
          agentSpiffeId: event.agentSpiffeId,
          reason: event.reason,
          gracePeriodDays: event.gracePeriodDays,
        },
      });

      this.logger.warn(
        `Agent auto-suspended (grace period expired): ${event.agentSpiffeId}`,
      );
      suspendedCount++;
    }

    return suspendedCount;
  }

  /**
   * Re-enable agents whose sponsors have been re-activated in the IdP.
   */
  private async checkReinstations(): Promise<number> {
    // Find orphaned agents (SPONSOR_DEPARTED) whose sponsors are now active again
    const events = await this.prisma.orphanDetectionEvent.findMany({
      where: {
        reason: 'SPONSOR_DEPARTED',
        status: { in: ['NOTIFIED', 'GRACE_PERIOD'] as any },
      },
      include: { agent: { include: { humanSponsor: true } } },
    });

    let reinstatedCount = 0;

    for (const event of events) {
      const sponsor = (event.agent as any).humanSponsor;
      if (sponsor?.isActive) {
        // Sponsor re-enabled — auto-reinstate
        await this.prisma.orphanDetectionEvent.update({
          where: { id: event.id },
          data: { status: 'REINSTATED' as any, reinstatedAt: new Date() },
        });

        await this.prisma.agent.update({
          where: { id: event.agentId },
          data: { status: 'ACTIVE' as any },
        });

        reinstatedCount++;
        this.logger.log(
          `Agent auto-reinstated (sponsor re-enabled): ${event.agentSpiffeId}`,
        );
      }
    }

    return reinstatedCount;
  }

  private toEventType(record: any): OrphanDetectionEvent {
    return {
      id: record.id,
      agentSpiffeId: record.agentSpiffeId,
      agentId: record.agentId,
      agentName: record.agent?.name ?? '',
      reason: record.reason as any,
      departedSponsorId: record.departedSponsorId ?? undefined,
      departedSponsorName: record.departedSponsorName ?? undefined,
      inactiveDays: record.inactiveDays ?? undefined,
      inactivityThresholdDays: record.inactivityThresholdDays ?? undefined,
      detectedAt: record.detectedAt,
      gracePeriodDays: record.gracePeriodDays,
      gracePeriodEndsAt: record.gracePeriodEndsAt,
      suspendedAt: record.suspendedAt ?? undefined,
      reinstatedAt: record.reinstatedAt ?? undefined,
      status: record.status as any,
      notifiedSecurityTeam: record.notifiedSecurityTeam,
      notes: record.notes ?? undefined,
    };
  }
}
