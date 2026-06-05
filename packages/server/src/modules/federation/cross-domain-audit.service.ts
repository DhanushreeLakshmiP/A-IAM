import {
  Injectable,
  Logger,
} from '@nestjs/common';
import { createHash } from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  CrossDomainAuditEntry,
  CrossDomainAuditChain,
  FederationTrustLevel,
} from '@agentiam/shared';

/**
 * CrossDomainAuditService — Sprint 20, Task 20.4
 *
 * Distributed tracing and tamper-evident audit logging across organizational
 * boundaries.  Two independent mechanisms are combined to allow audit entries
 * in org-A and org-B to be definitively linked and verified:
 *
 * 1. **Shared correlation IDs** — the same `correlationId` UUID is carried in
 *    HTTP headers and persisted in both domains, enabling a SQL JOIN across
 *    a federated query plane.
 *
 * 2. **Hash chaining** — each entry's `entryHash` is SHA-256 of:
 *
 *       correlationId | crossDomainChainId | sourceDomain | targetDomain |
 *       agentSpiffeId | action | resource | decision | timestamp.ISO |
 *       previousHash
 *
 *    where `previousHash` is the `entryHash` of the chronologically prior
 *    entry in the same chain (or the literal string "GENESIS" for the first
 *    entry).  Modifying any field in any entry invalidates every subsequent
 *    hash, making tampering immediately detectable.
 *
 * Task 20.4 acceptance criteria:
 * ✓ Audit entries from both domains linkable    (correlationId + chainId)
 * ✓ Log chain integrity verified across boundary (verifyChain())
 *
 * Reference: IETF draft-klrc-aiagent-auth-00 AIMS Layer 7 (Observability) + FR-12
 */
@Injectable()
export class CrossDomainAuditService {
  private readonly logger = new Logger(CrossDomainAuditService.name);

  /** Literal sentinel value for the genesis (first) entry in a chain. */
  static readonly GENESIS_HASH = 'GENESIS';

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Create Entry (Task 20.4) ─────────────────────────────────────────────────

  /**
   * Create a new cross-domain audit entry, automatically extending the hash chain.
   *
   * Steps:
   *  1. Look up the most-recent entry in this chain for the `previousHash`.
   *  2. Compute the deterministic `entryHash` over all significant fields.
   *  3. Persist the entry in the DB.
   *  4. Mirror the entry in the central audit log (standard AuditService).
   */
  async createEntry(params: {
    correlationId: string;
    crossDomainChainId: string;
    sourceDomain: string;
    targetDomain: string;
    federationId: string;
    agentSpiffeId: string;
    delegatedSubject?: string;
    action: string;
    resource: string;
    decision: 'ALLOW' | 'DENY' | 'ESCALATE';
    federationTrustLevel: FederationTrustLevel;
    sourceTokenFingerprint?: string;
    targetTokenFingerprint?: string;
    metadata?: Record<string, unknown>;
    systemAgentId: string;
  }): Promise<CrossDomainAuditEntry> {
    // 1. Fetch previous hash for chain continuation
    const previousEntry = await this.prisma.crossDomainAuditEntry.findFirst({
      where: { crossDomainChainId: params.crossDomainChainId },
      orderBy: { createdAt: 'desc' },
      select: { entryHash: true },
    });

    const previousHash =
      previousEntry?.entryHash ?? CrossDomainAuditService.GENESIS_HASH;
    const timestamp = new Date();

    // 2. Compute tamper-evident entry hash
    const entryHash = CrossDomainAuditService.computeEntryHash({
      correlationId: params.correlationId,
      crossDomainChainId: params.crossDomainChainId,
      sourceDomain: params.sourceDomain,
      targetDomain: params.targetDomain,
      agentSpiffeId: params.agentSpiffeId,
      action: params.action,
      resource: params.resource,
      decision: params.decision,
      timestamp: timestamp.toISOString(),
      previousHash,
    });

    // 3. Persist
    const dbEntry = await this.prisma.crossDomainAuditEntry.create({
      data: {
        correlationId: params.correlationId,
        crossDomainChainId: params.crossDomainChainId,
        sourceDomain: params.sourceDomain,
        targetDomain: params.targetDomain,
        federationId: params.federationId,
        agentSpiffeId: params.agentSpiffeId,
        delegatedSubject: params.delegatedSubject,
        action: params.action,
        resource: params.resource,
        decision: params.decision,
        federationTrustLevel: params.federationTrustLevel,
        sourceTokenFingerprint: params.sourceTokenFingerprint,
        targetTokenFingerprint: params.targetTokenFingerprint,
        entryHash,
        previousHash,
        timestamp,
        metadata: params.metadata ?? {},
      },
    });

    // 4. Mirror to central audit log
    await this.auditService.emit({
      agentId: params.systemAgentId,
      delegatedSubject: params.delegatedSubject ?? params.agentSpiffeId,
      resource: params.resource,
      action: 'CROSS_DOMAIN_AUDIT_ENTRY_CREATED' as any,
      authorizationDecision: params.decision as any,
      correlationId: params.correlationId,
      metadata: {
        crossDomainChainId: params.crossDomainChainId,
        sourceDomain: params.sourceDomain,
        targetDomain: params.targetDomain,
        agentSpiffeId: params.agentSpiffeId,
        federationTrustLevel: params.federationTrustLevel,
        entryHash,
        previousHash,
      },
    });

    this.logger.debug(
      `Cross-domain audit entry created: ` +
        `chain=${params.crossDomainChainId.slice(0, 8)}…, ` +
        `hash=${entryHash.slice(0, 12)}…, ` +
        `prev=${
          previousHash === CrossDomainAuditService.GENESIS_HASH
            ? 'GENESIS'
            : previousHash.slice(0, 12) + '…'
        }`,
    );

    return this.mapDbToEntry(dbEntry);
  }

  // ─── Chain Retrieval ──────────────────────────────────────────────────────────

  /**
   * Retrieve all audit entries linked by a shared correlationId.
   *
   * Entries may span multiple chains (if the same correlationId was used in
   * several cross-domain interactions) and are returned in chronological order.
   */
  async getChainByCorrelationId(
    correlationId: string,
  ): Promise<CrossDomainAuditChain> {
    const entries = await this.prisma.crossDomainAuditEntry.findMany({
      where: { correlationId },
      orderBy: { timestamp: 'asc' },
    });

    return this.buildChainResult(
      entries,
      correlationId,
      entries[0]?.crossDomainChainId ?? '',
    );
  }

  /**
   * Retrieve all audit entries in a specific cross-domain chain.
   */
  async getChainByChainId(
    crossDomainChainId: string,
  ): Promise<CrossDomainAuditChain> {
    const entries = await this.prisma.crossDomainAuditEntry.findMany({
      where: { crossDomainChainId },
      orderBy: { timestamp: 'asc' },
    });

    return this.buildChainResult(
      entries,
      entries[0]?.correlationId ?? '',
      crossDomainChainId,
    );
  }

  // ─── Chain Integrity Verification (Task 20.4) ─────────────────────────────────

  /**
   * Verify the hash-chain integrity of a cross-domain audit chain.
   *
   * For each entry (in chronological order), recomputes the expected hash from
   * its fields and compares it to the stored `entryHash`.  Also verifies that
   * each entry's `previousHash` matches the `entryHash` of the preceding entry.
   *
   * Returns a detailed report identifying any tampered entries.
   *
   * Per Task 20.4 AC: "Log chain integrity verified across boundary"
   */
  async verifyChain(
    crossDomainChainId: string,
    systemAgentId: string,
  ): Promise<{
    chainIntact: boolean;
    totalEntries: number;
    intactEntries: number;
    tamperedEntryIds: string[];
    brokenLinkEntryIds: string[];
    verifiedAt: Date;
  }> {
    const entries = await this.prisma.crossDomainAuditEntry.findMany({
      where: { crossDomainChainId },
      orderBy: { timestamp: 'asc' },
    });

    const tamperedEntryIds: string[] = [];
    const brokenLinkEntryIds: string[] = [];

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];

      // Recompute expected hash
      const expectedHash = CrossDomainAuditService.computeEntryHash({
        correlationId: entry.correlationId,
        crossDomainChainId: entry.crossDomainChainId,
        sourceDomain: entry.sourceDomain,
        targetDomain: entry.targetDomain,
        agentSpiffeId: entry.agentSpiffeId,
        action: entry.action,
        resource: entry.resource,
        decision: entry.decision,
        timestamp: entry.timestamp.toISOString(),
        previousHash: entry.previousHash,
      });

      if (expectedHash !== entry.entryHash) {
        tamperedEntryIds.push(entry.id);
      }

      // Verify backward link to preceding entry
      if (i > 0) {
        const prevEntry = entries[i - 1];
        if (entry.previousHash !== prevEntry.entryHash) {
          brokenLinkEntryIds.push(entry.id);
        }
      } else {
        // First entry must carry GENESIS sentinel
        if (entry.previousHash !== CrossDomainAuditService.GENESIS_HASH) {
          brokenLinkEntryIds.push(entry.id);
        }
      }
    }

    const chainIntact =
      tamperedEntryIds.length === 0 && brokenLinkEntryIds.length === 0;
    const intactEntries =
      entries.length -
      new Set([...tamperedEntryIds, ...brokenLinkEntryIds]).size;
    const verifiedAt = new Date();

    // Audit the verification event itself
    await this.auditService.emit({
      agentId: systemAgentId,
      resource: `federation:audit-chain:${crossDomainChainId}`,
      action: 'CROSS_DOMAIN_AUDIT_CHAIN_VERIFIED' as any,
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        crossDomainChainId,
        chainIntact,
        totalEntries: entries.length,
        intactEntries,
        tamperedEntryIds,
        brokenLinkEntryIds,
      },
    });

    if (!chainIntact) {
      this.logger.warn(
        `Chain integrity FAILED for "${crossDomainChainId}": ` +
          `${tamperedEntryIds.length} tampered, ${brokenLinkEntryIds.length} broken links`,
      );
    } else {
      this.logger.debug(
        `Chain integrity OK for "${crossDomainChainId}": ${entries.length} entries verified.`,
      );
    }

    return {
      chainIntact,
      totalEntries: entries.length,
      intactEntries,
      tamperedEntryIds,
      brokenLinkEntryIds,
      verifiedAt,
    };
  }

  // ─── List / Search ────────────────────────────────────────────────────────────

  /**
   * List cross-domain audit entries with optional domain / agent filtering.
   */
  async listEntries(params: {
    sourceDomain?: string;
    targetDomain?: string;
    agentSpiffeId?: string;
    crossDomainChainId?: string;
    page?: number;
    limit?: number;
  }) {
    const {
      page = 1,
      limit = 50,
      sourceDomain,
      targetDomain,
      agentSpiffeId,
      crossDomainChainId,
    } = params;

    const where: Record<string, unknown> = {
      ...(sourceDomain && { sourceDomain }),
      ...(targetDomain && { targetDomain }),
      ...(agentSpiffeId && { agentSpiffeId }),
      ...(crossDomainChainId && { crossDomainChainId }),
    };

    const [entries, total] = await Promise.all([
      this.prisma.crossDomainAuditEntry.findMany({
        where,
        orderBy: { timestamp: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.crossDomainAuditEntry.count({ where }),
    ]);

    return {
      data: entries.map((e: any) => this.mapDbToEntry(e)),
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  // ─── Utility Methods (public for integration tests) ───────────────────────────

  /** Generate a new cross-domain chain ID (UUID v4). */
  newCrossDomainChainId(): string {
    return uuidv4();
  }

  // ─── Static Helpers ───────────────────────────────────────────────────────────

  /**
   * Compute the tamper-evident SHA-256 hash for an audit entry.
   *
   * All significant fields are concatenated with a `|` delimiter and hashed.
   * Changing any field in any position changes the hash, making the chain
   * verifiably broken.
   *
   * Static so tests can call it independently to compute expected hashes.
   */
  static computeEntryHash(fields: {
    correlationId: string;
    crossDomainChainId: string;
    sourceDomain: string;
    targetDomain: string;
    agentSpiffeId: string;
    action: string;
    resource: string;
    decision: string;
    timestamp: string;
    previousHash: string;
  }): string {
    const content = [
      fields.correlationId,
      fields.crossDomainChainId,
      fields.sourceDomain,
      fields.targetDomain,
      fields.agentSpiffeId,
      fields.action,
      fields.resource,
      fields.decision,
      fields.timestamp,
      fields.previousHash,
    ].join('|');

    return createHash('sha256').update(content).digest('hex');
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────────

  private buildChainResult(
    entries: any[],
    correlationId: string,
    crossDomainChainId: string,
  ): CrossDomainAuditChain {
    const domains = [
      ...new Set(
        entries.flatMap((e: any) => [e.sourceDomain, e.targetDomain]),
      ),
    ];

    return {
      correlationId,
      crossDomainChainId,
      domains,
      entries: entries.map((e: any) => this.mapDbToEntry(e)),
      chainIntact: true, // run verifyChain() for full cryptographic check
      startedAt: entries[0]?.timestamp ?? new Date(),
      completedAt:
        entries.length > 0
          ? entries[entries.length - 1].timestamp
          : undefined,
      totalEntries: entries.length,
    };
  }

  private mapDbToEntry(db: any): CrossDomainAuditEntry {
    return {
      id: db.id,
      correlationId: db.correlationId,
      crossDomainChainId: db.crossDomainChainId,
      sourceDomain: db.sourceDomain,
      targetDomain: db.targetDomain,
      agentSpiffeId: db.agentSpiffeId,
      delegatedSubject: db.delegatedSubject ?? undefined,
      action: db.action,
      resource: db.resource,
      decision: db.decision as 'ALLOW' | 'DENY' | 'ESCALATE',
      federationTrustLevel: db.federationTrustLevel as FederationTrustLevel,
      sourceTokenFingerprint: db.sourceTokenFingerprint ?? undefined,
      targetTokenFingerprint: db.targetTokenFingerprint ?? undefined,
      entryHash: db.entryHash,
      previousHash: db.previousHash,
      timestamp: db.timestamp,
      metadata: (db.metadata as Record<string, unknown>) ?? undefined,
    };
  }
}
