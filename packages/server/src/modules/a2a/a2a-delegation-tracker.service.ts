import { Injectable, Logger, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { A2A_MAX_DELEGATION_DEPTH } from '@agentiam/shared';
import type {
  A2ADelegationHop,
  A2ADelegationChainSummary,
  ActorChainClaim,
} from '@agentiam/shared';

/**
 * A2A Cross-Agent Delegation Tracking Service — Sprint 19, Task 19.4
 *
 * Preserves the full delegation chain across A2A task boundaries, enabling
 * end-to-end forensic traceability from the root client agent through all
 * intermediate agent-to-agent delegations.
 *
 * Per Task 19.4 acceptance criteria:
 * - "Delegation chain spans A2A task boundary"
 * - "Forensic tool traces across agent-to-agent interactions"
 *
 * Architecture:
 * - Each A2A task delegation creates one or more A2ADelegationHop records
 * - Hops are keyed by chainId (shared across the full delegation tree)
 * - Depth tracking prevents unbounded delegation chains (max 3 per AIMS Layer 6)
 * - Integration with the existing ForensicService for cross-boundary reconstruction
 */
@Injectable()
export class A2ADelegationTrackerService {
  private readonly logger = new Logger(A2ADelegationTrackerService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Task 19.4: Create Delegation Hop ──────────────────────────────────────

  /**
   * Record a new delegation hop when a client agent delegates a task to a
   * server (remote) agent across an A2A boundary.
   *
   * Called during task submission to create the delegation record before
   * the task-scoped token is issued.
   *
   * Sprint 26 Task 26.6: The actor chain from the inbound STS JWT is now
   * recorded alongside the delegation hop, enabling cross-boundary lineage
   * tracing without additional database joins. The delegatee's actor chain
   * (returned from STS) is stored as `returnedActorChain`.
   *
   * @param params.chainId - Chain ID (generate new if starting fresh, or pass parent's chainId to continue)
   * @param params.parentChainId - Parent chain ID if this delegation is nested within another
   * @param params.delegatorSpiffeId - Client agent SPIFFE ID
   * @param params.delegateeSpiffeId - Server agent SPIFFE ID
   * @param params.scopes - Scopes granted for this task
   * @param params.parentScopes - Scopes available at the previous hop
   * @param params.taskId - A2A task ID
   * @param params.correlationId - Audit trail correlation ID
   * @param params.expiresAt - When this delegation expires (matches task token)
   * @param params.inboundActorChain - (Sprint 26) Actor chain from the delegator's inbound JWT
   * @param params.returnedActorChain - (Sprint 26) Extended actor chain returned by STS for this hop
   */
  async recordDelegationHop(params: {
    chainId?: string;
    parentChainId?: string;
    delegatorSpiffeId: string;
    delegateeSpiffeId: string;
    scopes: string[];
    parentScopes: string[];
    taskId: string;
    correlationId: string;
    expiresAt: Date;
    /** Sprint 26: Actor chain carried on the inbound STS JWT (from the delegator) */
    inboundActorChain?: ActorChainClaim[];
    /** Sprint 26: Extended actor chain returned by STS for this delegation hop */
    returnedActorChain?: ActorChainClaim[];
  }): Promise<{ hop: A2ADelegationHop; chainId: string; depth: number }> {
    const {
      delegatorSpiffeId,
      delegateeSpiffeId,
      scopes,
      parentScopes,
      taskId,
      correlationId,
      expiresAt,
      inboundActorChain,
      returnedActorChain,
    } = params;

    // Determine chain ID and depth
    const chainId = params.chainId || uuidv4();
    let depth = 0;

    if (params.parentChainId) {
      // This delegation continues an existing chain — find the current depth
      const parentChainDepth = await this.getChainDepth(params.parentChainId);
      depth = parentChainDepth + 1;
    }

    // Enforce maximum delegation depth (AIMS Layer 6)
    if (depth >= A2A_MAX_DELEGATION_DEPTH) {
      this.logger.warn(
        `A2A delegation depth limit exceeded: depth=${depth}, max=${A2A_MAX_DELEGATION_DEPTH}, ` +
        `delegator=${delegatorSpiffeId}, delegatee=${delegateeSpiffeId}`,
      );
      throw new Error(
        `A2A delegation depth limit exceeded (${A2A_MAX_DELEGATION_DEPTH}). ` +
        `Cannot delegate further down this chain.`,
      );
    }

    // Create the delegation hop record
    const hop = await this.prisma.a2ADelegationHop.create({
      data: {
        chainId,
        depth,
        delegatorSpiffeId,
        delegateeSpiffeId,
        scopes,
        parentScopes,
        taskId,
        correlationId,
        isActive: true,
        expiresAt,
      },
    });

    // Emit audit event for delegation hop creation
    // Sprint 26 Task 26.6: Include actor chain for full lineage in audit record.
    const delegatorAgentId = await this.getAgentIdBySpiffeId(delegatorSpiffeId);
    await this.auditService.emit({
      agentId: delegatorAgentId,
      delegatedSubject: delegateeSpiffeId,
      resource: `a2a:task:${taskId}`,
      action: 'A2A_DELEGATION_HOP_CREATED',
      authorizationDecision: 'ALLOW',
      correlationId,
      // Sprint 26: Log the returned (extended) actor chain so forensic tools can
      // reconstruct the full lineage from this audit entry alone.
      actor_chain: returnedActorChain || inboundActorChain,
      metadata: {
        chainId,
        depth,
        delegatorSpiffeId,
        delegateeSpiffeId,
        scopes,
        taskId,
        expiresAt: expiresAt.toISOString(),
        // Sprint 26: Record both chains for cross-boundary diff analysis
        inbound_actor_chain_depth: inboundActorChain?.length ?? 0,
        returned_actor_chain_depth: returnedActorChain?.length ?? 0,
        actor_chain_extended: (returnedActorChain?.length ?? 0) > (inboundActorChain?.length ?? 0),
      },
    });

    this.logger.log(
      `A2A delegation hop recorded: chainId=${chainId}, depth=${depth}, ` +
      `${delegatorSpiffeId} → ${delegateeSpiffeId}, taskId=${taskId}`,
    );

    return {
      hop: this.mapHopRecord(hop),
      chainId,
      depth,
    };
  }

  /**
   * Retrieve the complete delegation chain summary for a given chainId.
   *
   * Used by the forensic tool (ForensicService) to trace delegation across
   * A2A task boundaries — satisfying the Task 19.4 acceptance criterion:
   * "forensic tool traces across agent-to-agent interactions."
   */
  async getChainSummary(chainId: string): Promise<A2ADelegationChainSummary> {
    const hops = await this.prisma.a2ADelegationHop.findMany({
      where: { chainId },
      orderBy: { depth: 'asc' },
    });

    if (hops.length === 0) {
      throw new NotFoundException(`A2A delegation chain not found: ${chainId}`);
    }

    const rootHop = hops[0];
    const terminalHop = hops[hops.length - 1];
    const taskId = rootHop.taskId;
    const correlationId = rootHop.correlationId;
    const isActive = hops.some((h: any) => h.isActive);

    // Emit chain trace audit event
    const delegatorAgentId = await this.getAgentIdBySpiffeId(rootHop.delegatorSpiffeId);
    await this.auditService.emit({
      agentId: delegatorAgentId,
      resource: `a2a:delegation-chain:${chainId}`,
      action: 'A2A_DELEGATION_CHAIN_TRACED',
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: {
        chainId,
        totalHops: hops.length,
        rootClient: rootHop.delegatorSpiffeId,
        terminalServer: terminalHop.delegateeSpiffeId,
        taskId,
        isActive,
      },
    });

    return {
      chainId,
      totalHops: hops.length,
      rootClientSpiffeId: rootHop.delegatorSpiffeId,
      terminalServerSpiffeId: terminalHop.delegateeSpiffeId,
      hops: hops.map((h: any) => this.mapHopRecord(h)),
      taskId,
      correlationId,
      isActive,
      createdAt: rootHop.createdAt,
    };
  }

  /**
   * Get all delegation chains for a specific A2A task.
   * Returns the complete chain for forensic reconstruction.
   */
  async getChainsForTask(taskId: string): Promise<A2ADelegationChainSummary[]> {
    const hops = await this.prisma.a2ADelegationHop.findMany({
      where: { taskId },
      orderBy: [{ chainId: 'asc' }, { depth: 'asc' }],
    });

    if (hops.length === 0) return [];

    // Group hops by chainId
    const chainMap = new Map<string, typeof hops>();
    for (const hop of hops) {
      const existing = chainMap.get(hop.chainId) || [];
      existing.push(hop);
      chainMap.set(hop.chainId, existing);
    }

    const summaries: A2ADelegationChainSummary[] = [];
    for (const [chainId, chainHops] of chainMap) {
      const rootHop = chainHops[0];
      const terminalHop = chainHops[chainHops.length - 1];
      summaries.push({
        chainId,
        totalHops: chainHops.length,
        rootClientSpiffeId: rootHop.delegatorSpiffeId,
        terminalServerSpiffeId: terminalHop.delegateeSpiffeId,
        hops: chainHops.map((h: any) => this.mapHopRecord(h)),
        taskId,
        correlationId: rootHop.correlationId,
        isActive: chainHops.some((h: any) => h.isActive),
        createdAt: rootHop.createdAt,
      });
    }

    return summaries;
  }

  /**
   * Deactivate all delegation hops for a task when it reaches terminal state.
   * Marks all hops as inactive so future validations know the chain is expired.
   */
  async deactivateDelegationChain(taskId: string, correlationId: string): Promise<void> {
    const result = await this.prisma.a2ADelegationHop.updateMany({
      where: { taskId, isActive: true },
      data: { isActive: false },
    });

    if (result.count > 0) {
      this.logger.log(
        `A2A delegation chain deactivated: taskId=${taskId}, hops=${result.count}`,
      );

      // Emit audit for chain deactivation
      const systemAgentId = await this.getSystemAgentId();
      await this.auditService.emit({
        agentId: systemAgentId,
        resource: `a2a:task:${taskId}`,
        action: 'A2A_DELEGATION_HOP_CREATED', // Reuse closest action
        authorizationDecision: 'ALLOW',
        correlationId,
        metadata: { taskId, action: 'CHAIN_DEACTIVATED', hopsDeactivated: result.count },
      });
    }
  }

  /**
   * Get delegation hops for an agent (both as delegator and delegatee).
   * Used by forensic tools to trace an agent's participation in A2A chains.
   */
  async getHopsForAgent(
    agentSpiffeId: string,
    params: { page?: number; limit?: number; onlyActive?: boolean },
  ) {
    const { page = 1, limit = 20, onlyActive } = params;

    const where: Record<string, unknown> = {
      OR: [
        { delegatorSpiffeId: agentSpiffeId },
        { delegateeSpiffeId: agentSpiffeId },
      ],
      ...(onlyActive !== undefined && { isActive: onlyActive }),
    };

    const [hops, total] = await Promise.all([
      this.prisma.a2ADelegationHop.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.a2ADelegationHop.count({ where }),
    ]);

    return {
      data: hops.map((h: any) => this.mapHopRecord(h)),
      meta: {
        agentSpiffeId,
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private async getChainDepth(chainId: string): Promise<number> {
    const deepestHop = await this.prisma.a2ADelegationHop.findFirst({
      where: { chainId },
      orderBy: { depth: 'desc' },
      select: { depth: true },
    });
    return deepestHop?.depth ?? -1;
  }

  private mapHopRecord(hop: {
    id: string;
    chainId: string;
    depth: number;
    delegatorSpiffeId: string;
    delegateeSpiffeId: string;
    scopes: string[];
    parentScopes: string[];
    taskId: string;
    correlationId: string;
    isActive: boolean;
    createdAt: Date;
    expiresAt: Date;
  }): A2ADelegationHop {
    return {
      id: hop.id,
      chainId: hop.chainId,
      depth: hop.depth,
      delegatorSpiffeId: hop.delegatorSpiffeId,
      delegateeSpiffeId: hop.delegateeSpiffeId,
      scopes: hop.scopes,
      parentScopes: hop.parentScopes,
      taskId: hop.taskId,
      correlationId: hop.correlationId,
      isActive: hop.isActive,
      createdAt: hop.createdAt,
      expiresAt: hop.expiresAt,
    };
  }

  private async getAgentIdBySpiffeId(spiffeId: string): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId, deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }
}
