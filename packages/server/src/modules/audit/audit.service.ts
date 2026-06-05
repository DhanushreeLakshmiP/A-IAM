import { Injectable, Logger } from '@nestjs/common';
import { createHash } from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import type { ActorChainClaim } from '@agentiam/shared';

export interface EmitAuditEventParams {
  agentId: string;
  delegatedSubject?: string;
  resource: string;
  action: string;
  authorizationDecision?: 'ALLOW' | 'DENY' | 'ESCALATE';
  correlationId?: string;
  attestationState?: string;
  riskState?: string;
  remediationEvent?: string;
  metadata?: Record<string, unknown>;
  /**
   * Sprint 26 — Actor Chain Lineage:
   * Full actor chain extracted from the inbound STS per-hop JWT.
   * When provided, the full lineage is logged alongside the audit event,
   * enabling forensic chain reconstruction without additional database joins.
   *
   * Populated automatically by the ActorChainAuditInterceptor on all
   * requests that carry an X-STS-Token header. Can also be set explicitly
   * by service code that already has the chain available.
   *
   * Absent on pre-Sprint-25 audit events (backward-compatible).
   */
  actor_chain?: ActorChainClaim[];
}

export interface AuditQueryParams {
  agentId?: string;
  action?: string;
  resource?: string;
  authorizationDecision?: string;
  startDate?: Date;
  endDate?: Date;
  correlationId?: string;
  page?: number;
  limit?: number;
}

export interface AuditStats {
  totalEvents: number;
  byAction: Record<string, number>;
  byDecision: Record<string, number>;
  recentEvents: number;
}

/**
 * Tamper-evident audit service implementing IETF-mandated audit trail (FR-12).
 *
 * Sprint 6 Task 6.1: Enhanced audit log service with full IETF-mandated fields,
 * hash-chained immutable storage, advanced querying, and integrity verification.
 *
 * Per IETF draft-klrc-aiagent-auth-00: audit logs SHALL be tamper-evident and
 * record all mandatory fields:
 * 1. Authenticated agent identifier
 * 2. Delegated subject (user/system) when present
 * 3. Resource/tool being accessed
 * 4. Action requested and authorization decision
 * 5. Timestamp and transaction/request correlation identifier
 * 6. Attestation or risk state influencing the decision
 * 7. Remediation or revocation events with their cause
 *
 * Each audit event is hash-chained: the hash of the previous event is included
 * in the current event, creating an append-only verifiable chain.
 */
@Injectable()
export class AuditService {
  private readonly logger = new Logger(AuditService.name);
  private lastHash = 'GENESIS';
  /**
   * Promise-based mutex: each emit() chains onto this promise, serialising
   * writes and preventing hash-chain desynchronisation under concurrency.
   */
  private emitQueue: Promise<unknown> = Promise.resolve();
  private initPromise: Promise<void> | null = null;

  constructor(private readonly prisma: PrismaService) {}

  /**
   * Initialize the hash chain from the last persisted event exactly once,
   * even if multiple callers race before initialization completes.
   */
  private ensureInitialized(): Promise<void> {
    if (!this.initPromise) {
      this.initPromise = this.prisma.auditEvent
        .findFirst({ orderBy: { timestamp: 'desc' }, select: { hash: true } })
        .then((lastEvent: any) => {
          if (lastEvent) this.lastHash = lastEvent.hash;
        })
        .catch((err: any) => {
          // Reset so the next call retries
          this.initPromise = null;
          throw err;
        });
    }
    return this.initPromise!;
  }

  /**
   * Emit a tamper-evident audit event with all IETF-mandated fields.
   *
   * Writes are serialised via a promise chain (emitQueue) so concurrent callers
   * cannot race on lastHash, and each event's previousHash is always correct.
   */
  async emit(params: EmitAuditEventParams) {
    // Chain onto the queue — each emit waits for the previous one to finish
    const result = (this.emitQueue = this.emitQueue
      .then(() => this.ensureInitialized())
      .then(() => this.writeEvent(params)));
    return result as ReturnType<typeof this.writeEvent>;
  }

  private async writeEvent(params: EmitAuditEventParams) {
    const correlationId = params.correlationId || uuidv4();
    const timestamp = new Date();

    // Sprint 26 Task 26.5: Merge actor_chain into metadata for full lineage logging.
    // This ensures all existing emit() call-sites automatically log the actor chain
    // when it is provided — without any call-site changes required.
    const enrichedMetadata: Record<string, unknown> = {
      ...(params.metadata || {}),
      ...(params.actor_chain && params.actor_chain.length > 0
        ? {
            actor_chain: params.actor_chain,
            actor_chain_depth: params.actor_chain.length,
            actor_chain_root: params.actor_chain[0]?.sub ?? null,
            actor_chain_summary: params.actor_chain
              .map((hop) => `${hop.role}:${hop.sub}`)
              .join(' → '),
          }
        : {}),
    };

    const eventContent = {
      agentId: params.agentId,
      delegatedSubject: params.delegatedSubject || null,
      resource: params.resource,
      action: params.action,
      authorizationDecision: params.authorizationDecision || null,
      timestamp: timestamp.toISOString(),
      correlationId,
      attestationState: params.attestationState || null,
      riskState: params.riskState || null,
      remediationEvent: params.remediationEvent || null,
      metadata: enrichedMetadata,
      previousHash: this.lastHash,
    };

    const hash = this.computeHash(eventContent);

    const event = await this.prisma.auditEvent.create({
      data: {
        agentId: params.agentId,
        delegatedSubject: params.delegatedSubject || null,
        resource: params.resource,
        action: params.action as any,
        authorizationDecision: (params.authorizationDecision as any) || null,
        timestamp,
        correlationId,
        attestationState: params.attestationState || null,
        riskState: params.riskState || null,
        remediationEvent: params.remediationEvent || null,
        metadata: enrichedMetadata as any,
        previousHash: this.lastHash,
        hash,
      },
    });

    // Update in-memory hash only after successful DB write
    this.lastHash = hash;

    if (params.actor_chain && params.actor_chain.length > 0) {
      this.logger.debug(
        `Audit event: ${params.action} for agent ${params.agentId} [${correlationId}] ` +
          `chain_depth=${params.actor_chain.length} root=${params.actor_chain[0]?.sub}`,
      );
    } else {
      this.logger.debug(`Audit event: ${params.action} for agent ${params.agentId} [${correlationId}]`);
    }

    return event;
  }

  /**
   * Query audit events for an agent with pagination.
   */
  async getAgentAuditTrail(agentId: string, page = 1, limit = 50) {
    const [events, total] = await Promise.all([
      this.prisma.auditEvent.findMany({
        where: { agentId },
        orderBy: { timestamp: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.auditEvent.count({ where: { agentId } }),
    ]);

    return {
      data: events,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Advanced audit query with multiple filter dimensions.
   * Sprint 6 Task 6.1: Supports filtering by action, resource, decision, date range.
   */
  async queryAuditEvents(params: AuditQueryParams) {
    const { page = 1, limit = 50 } = params;

    const where: any = {
      ...(params.agentId && { agentId: params.agentId }),
      ...(params.action && { action: params.action }),
      ...(params.resource && { resource: { contains: params.resource } }),
      ...(params.authorizationDecision && { authorizationDecision: params.authorizationDecision }),
      ...(params.correlationId && { correlationId: params.correlationId }),
      ...((params.startDate || params.endDate) && {
        timestamp: {
          ...(params.startDate && { gte: params.startDate }),
          ...(params.endDate && { lte: params.endDate }),
        },
      }),
    };

    const [events, total] = await Promise.all([
      this.prisma.auditEvent.findMany({
        where,
        orderBy: { timestamp: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.auditEvent.count({ where }),
    ]);

    return {
      data: events,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Query audit events by correlation ID for cross-service chain reconstruction.
   */
  async getByCorrelationId(correlationId: string) {
    return this.prisma.auditEvent.findMany({
      where: { correlationId },
      orderBy: { timestamp: 'asc' },
    });
  }

  /**
   * Get audit statistics for an agent or the entire system.
   * Sprint 6 Task 6.1: Aggregate statistics for compliance reporting.
   */
  async getAuditStats(agentId?: string): Promise<AuditStats> {
    const where = agentId ? { agentId } : {};
    const oneDayAgo = new Date(Date.now() - 24 * 60 * 60 * 1000);

    const [totalEvents, byAction, byDecision, recentEvents] = await Promise.all([
      this.prisma.auditEvent.count({ where }),
      this.prisma.auditEvent.groupBy({
        by: ['action'],
        _count: true,
        where,
      }),
      this.prisma.auditEvent.groupBy({
        by: ['authorizationDecision'],
        _count: true,
        where: { ...where, authorizationDecision: { not: null } },
      }),
      this.prisma.auditEvent.count({
        where: { ...where, timestamp: { gte: oneDayAgo } },
      }),
    ]);

    return {
      totalEvents,
      byAction: Object.fromEntries(byAction.map((a: any) => [a.action, a._count])),
      byDecision: Object.fromEntries(byDecision.map((d: any) => [d.authorizationDecision, d._count])),
      recentEvents,
    };
  }

  /**
   * Verify the integrity of the audit chain.
   * Returns detailed verification result including total events checked.
   */
  /** Maximum number of events loaded per integrity-check call. */
  private static readonly INTEGRITY_CHECK_BATCH_LIMIT = 50_000;

  async verifyChainIntegrity(agentId?: string): Promise<{
    valid: boolean;
    brokenAt?: string;
    eventsChecked: number;
  }> {
    const where = agentId ? { agentId } : {};
    const events = await this.prisma.auditEvent.findMany({
      where,
      orderBy: { timestamp: 'asc' },
      take: AuditService.INTEGRITY_CHECK_BATCH_LIMIT,
    });

    let previousHash = 'GENESIS';
    for (let i = 0; i < events.length; i++) {
      const event = events[i];
      if (event.previousHash !== previousHash) {
        return { valid: false, brokenAt: event.id, eventsChecked: i + 1 };
      }

      const expectedHash = this.computeHash({
        agentId: event.agentId,
        delegatedSubject: event.delegatedSubject,
        resource: event.resource,
        action: event.action,
        authorizationDecision: event.authorizationDecision,
        timestamp: event.timestamp.toISOString(),
        correlationId: event.correlationId,
        attestationState: event.attestationState,
        riskState: event.riskState,
        remediationEvent: event.remediationEvent,
        metadata: event.metadata,
        previousHash: event.previousHash,
      });

      if (event.hash !== expectedHash) {
        return { valid: false, brokenAt: event.id, eventsChecked: i + 1 };
      }

      previousHash = event.hash;
    }

    return { valid: true, eventsChecked: events.length };
  }

  /**
   * Export audit events for compliance reporting (FR-16).
   * Returns events in a flat format suitable for SIEM ingestion.
   */
  async exportAuditEvents(agentId?: string, startDate?: Date, endDate?: Date) {
    const where: any = {
      ...(agentId && { agentId }),
      ...((startDate || endDate) && {
        timestamp: {
          ...(startDate && { gte: startDate }),
          ...(endDate && { lte: endDate }),
        },
      }),
    };

    return this.prisma.auditEvent.findMany({
      where,
      orderBy: { timestamp: 'asc' },
      take: 10_000,
    });
  }

  private computeHash(content: Record<string, unknown>): string {
    return createHash('sha256').update(JSON.stringify(content)).digest('hex');
  }
}
