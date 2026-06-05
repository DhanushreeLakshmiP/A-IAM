import {
  Injectable,
  NotFoundException,
  ConflictException,
  BadRequestException,
  ForbiddenException,
  Logger,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { KeycloakService } from '../keycloak/keycloak.service';
import { SpireService } from '../spire/spire.service';
import { CredentialManagerService } from '../credential-manager/credential-manager.service';
import { CreateAgentDto, UpdateAgentDto, QueryAgentDto } from './dto';
import {
  buildSpiffeId,
  isValidSpiffeId,
  isValidPathSegment,
  isValidTrustDomain,
} from '@agentiam/shared';

@Injectable()
export class AgentRegistryService {
  private readonly logger = new Logger(AgentRegistryService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly auditService: AuditService,
    private readonly keycloakService: KeycloakService,
    private readonly spireService: SpireService,
  ) {}

  /**
   * Register a new agent with a WIMSE-compliant SPIFFE ID.
   * Per IETF draft: MUST assign exactly one WIMSE identifier per agent.
   *
   * Sprint 2 Task 2.1: POST /v1/agents with WIMSE identifier auto-generation
   * Sprint 2 Task 2.5: Human sponsor validation against Keycloak
   * Sprint 2 Task 2.6: Hierarchical naming validation
   */
  async createAgent(dto: CreateAgentDto) {
    const trustDomain = dto.trustDomain || this.configService.get<string>('app.trustDomain', 'agentiam.local');

    // Task 2.6: Validate hierarchical SPIFFE naming components
    this.validateSpiffeComponents(trustDomain, dto.organization, dto.team);

    // Verify human sponsor exists in local DB
    const sponsor = await this.prisma.humanSponsor.findUnique({
      where: { id: dto.humanSponsorId },
    });
    if (!sponsor) {
      throw new BadRequestException(
        `Human sponsor not found: ${dto.humanSponsorId}. Per IETF draft, every agent must be linked to a human sponsor.`,
      );
    }
    if (!sponsor.isActive) {
      throw new BadRequestException('Human sponsor is inactive. Cannot register agent with an inactive sponsor.');
    }

    // Task 2.5: Validate sponsor against Keycloak corporate IdP
    await this.validateSponsorInKeycloak(sponsor.externalId);

    // Generate unique instance ID and build SPIFFE ID
    const instanceId = uuidv4().slice(0, 8);
    const agentTypePath = dto.agentType.toLowerCase();
    const spiffeId = buildSpiffeId({
      trustDomain,
      organization: dto.organization,
      team: dto.team,
      agentType: agentTypePath,
      instanceId,
    });

    // Task 2.6: Collision detection for duplicate identifiers
    const existing = await this.prisma.agent.findUnique({ where: { spiffeId } });
    if (existing) {
      throw new ConflictException(`SPIFFE ID collision detected: ${spiffeId}`);
    }

    // Create agent with capability manifest in a transaction
    const agent = await this.prisma.$transaction(async (tx: any) => {
      const newAgent = await tx.agent.create({
        data: {
          spiffeId,
          name: dto.name,
          description: dto.description,
          agentType: dto.agentType,
          autonomyLevel: dto.autonomyLevel,
          deploymentEnvironment: dto.deploymentEnvironment,
          humanSponsorId: dto.humanSponsorId,
          trustDomain,
          organization: dto.organization,
          team: dto.team,
          instanceId,
          expiresAt: dto.expiresAt ? new Date(dto.expiresAt) : null,
        },
        include: {
          humanSponsor: true,
        },
      });

      // Create capability manifest
      await tx.capabilityManifest.create({
        data: {
          agentId: newAgent.id,
          capabilities: dto.capabilities || [],
          allowedTools: dto.allowedTools || [],
          allowedResources: dto.allowedResources || [],
          maxDelegationDepth: dto.maxDelegationDepth ?? 3,
          riskTier: dto.riskTier || 'MEDIUM',
        },
      });

      return newAgent;
    });

    // ── Sprint 3 Task 3.1: Auto-register SPIFFE entry in SPIRE ──────────────
    // Build K8s workload attestation selectors for the new agent.
    // In CI/CD-triggered registration, the namespace and SA are derived from
    // the agent's deployment metadata. We use sensible defaults here.
    const namespace = `${agent.organization.toLowerCase()}-agents`;
    const serviceAccountName = agent.name.toLowerCase().replace(/[^a-z0-9-]/g, '-');
    const selectors = this.spireService.buildK8sSelectors({ namespace, serviceAccountName });

    let spireEntryId: string | undefined;
    try {
      const spireEntry = await this.spireService.createRegistrationEntry(spiffeId, selectors);
      spireEntryId = spireEntry.id;

      // Record attestation entry so CredentialManager can look up the SPIRE entry ID
      await this.prisma.attestationRecord.create({
        data: {
          agentId: agent.id,
          attestationType: 'KUBERNETES',
          status: 'VERIFIED',
          evidence: {
            spireEntryId: spireEntry.id,
            selectors: selectors,
            namespace,
            serviceAccountName,
          },
          attestedAt: new Date(),
          // SPIRE entry inherits the SVID TTL as its validity window
          expiresAt: new Date(Date.now() + 365 * 24 * 3600 * 1000), // 1 year (entry lifecycle)
        },
      });

      this.logger.log(
        `SPIRE registration entry created for ${agent.name}: entryId=${spireEntry.id}`,
      );
    } catch (error) {
      this.logger.error(
        `SPIRE registration failed for agent ${agent.id} (${spiffeId}): ` +
          `${error instanceof Error ? error.message : error}. ` +
          'Agent registered in registry but may not receive SVIDs until SPIRE entry is created.',
      );
    }
    // ─────────────────────────────────────────────────────────────────────────

    // Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'agent-registry',
      action: 'AGENT_REGISTERED',
      attestationState: spireEntryId ? `SPIRE_ENTRY:${spireEntryId}` : 'SPIRE_ENTRY:PENDING',
      metadata: { spiffeId, sponsorEmail: sponsor.email, spireEntryId },
    });

    this.logger.log(`Agent registered: ${agent.name} (${spiffeId})`);

    return this.findAgentById(agent.id);
  }

  /**
   * Get a single agent by ID with all related data.
   * Sprint 2 Task 2.2: GET /v1/agents/{id}
   */
  async findAgentById(id: string) {
    const agent = await this.prisma.agent.findUnique({
      where: { id, deletedAt: null },
      include: {
        humanSponsor: true,
        capabilityManifest: true,
        credentials: {
          where: { status: 'ACTIVE' },
          orderBy: { issuedAt: 'desc' },
        },
      },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${id}`);
    }

    return agent;
  }

  /**
   * Find an agent by its SPIFFE ID.
   */
  async findAgentBySpiffeId(spiffeId: string) {
    if (!isValidSpiffeId(spiffeId)) {
      throw new BadRequestException(`Invalid SPIFFE ID format: ${spiffeId}`);
    }

    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId, deletedAt: null },
      include: {
        humanSponsor: true,
        capabilityManifest: true,
        credentials: {
          where: { status: 'ACTIVE' },
          orderBy: { issuedAt: 'desc' },
        },
      },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found with SPIFFE ID: ${spiffeId}`);
    }

    return agent;
  }

  /**
   * List agents with pagination and filters.
   * Sprint 2 Task 2.2: GET /v1/agents with query filters
   */
  async findAgents(query: QueryAgentDto) {
    const { page = 1, limit = 20, status, agentType, humanSponsorId, team, organization, trustDomain, search, deploymentEnvironment } = query;

    const where: any = {
      deletedAt: null,
      ...(status && { status }),
      ...(agentType && { agentType }),
      ...(humanSponsorId && { humanSponsorId }),
      ...(team && { team }),
      ...(organization && { organization }),
      ...(trustDomain && { trustDomain }),
      ...(deploymentEnvironment && { deploymentEnvironment }),
      ...(search && {
        OR: [
          { name: { contains: search, mode: 'insensitive' as const } },
          { description: { contains: search, mode: 'insensitive' as const } },
          { spiffeId: { contains: search, mode: 'insensitive' as const } },
        ],
      }),
    };

    const [agents, total] = await Promise.all([
      this.prisma.agent.findMany({
        where,
        include: {
          humanSponsor: true,
          capabilityManifest: true,
        },
        orderBy: { createdAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.agent.count({ where }),
    ]);

    return {
      data: agents,
      meta: {
        total,
        page,
        limit,
        totalPages: Math.ceil(total / limit),
      },
    };
  }

  /**
   * Update agent metadata. Increments version.
   * Sprint 2 Task 2.3: PATCH /v1/agents/{id}
   */
  async updateAgent(id: string, dto: UpdateAgentDto) {
    const existing = await this.findAgentById(id);

    // If reassigning sponsor, verify new sponsor exists and is valid in Keycloak
    if (dto.humanSponsorId && dto.humanSponsorId !== existing.humanSponsorId) {
      const newSponsor = await this.prisma.humanSponsor.findUnique({
        where: { id: dto.humanSponsorId },
      });
      if (!newSponsor || !newSponsor.isActive) {
        throw new BadRequestException('New human sponsor not found or inactive.');
      }
      // Task 2.5: Validate new sponsor against Keycloak
      await this.validateSponsorInKeycloak(newSponsor.externalId);
    }

    const agent = await this.prisma.$transaction(async (tx: any) => {
      const updated = await tx.agent.update({
        where: { id },
        data: {
          ...(dto.name && { name: dto.name }),
          ...(dto.description !== undefined && { description: dto.description }),
          ...(dto.agentType && { agentType: dto.agentType }),
          ...(dto.autonomyLevel && { autonomyLevel: dto.autonomyLevel }),
          ...(dto.deploymentEnvironment && { deploymentEnvironment: dto.deploymentEnvironment }),
          ...(dto.humanSponsorId && { humanSponsorId: dto.humanSponsorId }),
          ...(dto.expiresAt !== undefined && {
            expiresAt: dto.expiresAt ? new Date(dto.expiresAt) : null,
          }),
          version: { increment: 1 },
        },
        include: { humanSponsor: true },
      });

      // Update capability manifest if relevant fields provided
      if (dto.capabilities || dto.allowedTools || dto.allowedResources || dto.maxDelegationDepth || dto.riskTier) {
        await tx.capabilityManifest.upsert({
          where: { agentId: id },
          update: {
            ...(dto.capabilities && { capabilities: dto.capabilities }),
            ...(dto.allowedTools && { allowedTools: dto.allowedTools }),
            ...(dto.allowedResources && { allowedResources: dto.allowedResources }),
            ...(dto.maxDelegationDepth && { maxDelegationDepth: dto.maxDelegationDepth }),
            ...(dto.riskTier && { riskTier: dto.riskTier }),
          },
          create: {
            agentId: id,
            capabilities: dto.capabilities || [],
            allowedTools: dto.allowedTools || [],
            allowedResources: dto.allowedResources || [],
            maxDelegationDepth: dto.maxDelegationDepth ?? 3,
            riskTier: dto.riskTier || 'MEDIUM',
          },
        });
      }

      return updated;
    });

    const auditAction = dto.humanSponsorId && dto.humanSponsorId !== existing.humanSponsorId
      ? 'SPONSOR_CHANGED'
      : 'AGENT_UPDATED';

    await this.auditService.emit({
      agentId: id,
      resource: 'agent-registry',
      action: auditAction as any,
      metadata: { changes: Object.keys(dto), newVersion: agent.version },
    });

    this.logger.log(`Agent updated: ${agent.name} (v${agent.version})`);

    return this.findAgentById(id);
  }

  /**
   * Soft-delete an agent (marks as DEPROVISIONED, sets deletedAt).
   * Sprint 2 Task 2.4: DELETE /v1/agents/{id} with soft-delete mode
   * Sprint 3 Task 3.7: SPIRE entry removed when agent is deprovisioned.
   *
   * All database mutations run inside a single transaction so a partial
   * failure (e.g. credential revocation) rolls back the entire operation.
   */
  async softDeleteAgent(id: string) {
    const existingAgent = await this.findAgentById(id);

    const now = new Date();
    let attestationRecord: Awaited<ReturnType<typeof this.prisma.attestationRecord.findFirst>>;

    // Wrap all DB mutations in a single atomic transaction
    const agent = await this.prisma.$transaction(async (tx: any) => {
      const updated = await tx.agent.update({
        where: { id },
        data: { status: 'DEPROVISIONED', deletedAt: now },
      });

      // Revoke all active credentials atomically with the status change
      await this.revokeActiveCredentials(tx, id, now);

      // Read and expire the attestation record atomically with the deprovision
      attestationRecord = await tx.attestationRecord.findFirst({
        where: { agentId: id, attestationType: 'KUBERNETES' },
        orderBy: { createdAt: 'desc' },
      });
      if (attestationRecord) {
        await tx.attestationRecord.update({
          where: { id: attestationRecord.id },
          data: { status: 'EXPIRED' },
        });
      }

      return updated;
    });

    // ── Sprint 3 Task 3.7: Remove SPIRE registration entry (external call, outside tx) ──
    if (attestationRecord!) {
      const evidence = attestationRecord.evidence as Record<string, unknown>;
      const spireEntryId = evidence?.spireEntryId as string | undefined;
      if (spireEntryId) {
        try {
          await this.spireService.deleteRegistrationEntry(spireEntryId, existingAgent.spiffeId);
        } catch (err) {
          // SPIRE removal is best-effort; log but don't fail the deprovision
          this.logger.error(
            `SPIRE entry removal failed for agent ${id} (entryId=${spireEntryId}): ` +
            `${err instanceof Error ? err.message : err}. Manual cleanup may be required.`,
          );
        }
      }
    }
    // ─────────────────────────────────────────────────────────────────────────

    await this.auditService.emit({
      agentId: id,
      resource: 'agent-registry',
      action: 'AGENT_DEPROVISIONED',
      remediationEvent: 'SPIRE_ENTRY_REMOVED',
      metadata: { deleteType: 'soft' },
    });

    this.logger.log(`Agent deprovisioned (soft): ${agent.name}`);

    return { message: `Agent ${id} deprovisioned`, deletedAt: agent.deletedAt };
  }

  /**
   * Hard-delete an agent (permanent removal after retention period).
   * Sprint 2 Task 2.4: DELETE /v1/agents/{id} with hard-delete mode
   */
  async hardDeleteAgent(id: string) {
    const agent = await this.prisma.agent.findUnique({ where: { id } });
    if (!agent) {
      throw new NotFoundException(`Agent not found: ${id}`);
    }

    // Verify agent is already deprovisioned before hard delete
    if (agent.status !== 'DEPROVISIONED') {
      throw new BadRequestException(
        `Agent must be deprovisioned (soft-deleted) before permanent deletion. Current status: ${agent.status}`,
      );
    }

    await this.prisma.agent.delete({ where: { id } });

    this.logger.warn(`Agent permanently deleted: ${agent.name} (${agent.spiffeId})`);

    return { message: `Agent ${id} permanently deleted` };
  }

  /**
   * Suspend an active agent.
   */
  async suspendAgent(id: string) {
    const agent = await this.findAgentById(id);

    if (agent.status !== 'ACTIVE') {
      throw new BadRequestException(`Cannot suspend agent in ${agent.status} status`);
    }

    const now = new Date();
    const updated = await this.prisma.$transaction(async (tx: any) => {
      const result = await tx.agent.update({
        where: { id },
        data: { status: 'SUSPENDED' },
      });

      // Revoke active credentials atomically with the status change
      await this.revokeActiveCredentials(tx, id, now);

      return result;
    });

    await this.auditService.emit({
      agentId: id,
      resource: 'agent-registry',
      action: 'AGENT_SUSPENDED',
    });

    return updated;
  }

  /** Revoke all ACTIVE credentials for an agent within a Prisma transaction. */
  private async revokeActiveCredentials(tx: any, agentId: string, revokedAt: Date) {
    await tx.agentCredential.updateMany({
      where: { agentId, status: 'ACTIVE' },
      data: { status: 'REVOKED', revokedAt },
    });
  }

  /**
   * Reactivate a suspended agent.
   */
  async reactivateAgent(id: string) {
    const agent = await this.findAgentById(id);

    if (agent.status !== 'SUSPENDED') {
      throw new BadRequestException(`Cannot reactivate agent in ${agent.status} status`);
    }

    const updated = await this.prisma.agent.update({
      where: { id },
      data: { status: 'ACTIVE' },
    });

    await this.auditService.emit({
      agentId: id,
      resource: 'agent-registry',
      action: 'AGENT_REACTIVATED',
    });

    return updated;
  }

  /**
   * Get agent count statistics grouped by status.
   */
  async getAgentStats() {
    const [total, byStatus, byType, byEnvironment] = await Promise.all([
      this.prisma.agent.count({ where: { deletedAt: null } }),
      this.prisma.agent.groupBy({
        by: ['status'],
        _count: true,
        where: { deletedAt: null },
      }),
      this.prisma.agent.groupBy({
        by: ['agentType'],
        _count: true,
        where: { deletedAt: null },
      }),
      this.prisma.agent.groupBy({
        by: ['deploymentEnvironment'],
        _count: true,
        where: { deletedAt: null },
      }),
    ]);

    return {
      total,
      byStatus: Object.fromEntries(byStatus.map((s: any) => [s.status, s._count])),
      byType: Object.fromEntries(byType.map((t: any) => [t.agentType, t._count])),
      byEnvironment: Object.fromEntries(byEnvironment.map((e: any) => [e.deploymentEnvironment, e._count])),
    };
  }

  /**
   * Task 2.6: Validate hierarchical SPIFFE naming format.
   * Enforces spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>
   */
  private validateSpiffeComponents(trustDomain: string, organization: string, team: string) {
    if (!isValidTrustDomain(trustDomain)) {
      throw new BadRequestException(
        `Invalid trust domain: "${trustDomain}". Must be a valid DNS-like name (lowercase alphanumeric, dots, hyphens).`,
      );
    }
    if (!isValidPathSegment(organization)) {
      throw new BadRequestException(
        `Invalid organization: "${organization}". Must contain only alphanumeric characters, dots, hyphens, or underscores.`,
      );
    }
    if (!isValidPathSegment(team)) {
      throw new BadRequestException(
        `Invalid team: "${team}". Must contain only alphanumeric characters, dots, hyphens, or underscores.`,
      );
    }
    if (organization.length > 64) {
      throw new BadRequestException('Organization name must not exceed 64 characters.');
    }
    if (team.length > 64) {
      throw new BadRequestException('Team name must not exceed 64 characters.');
    }
  }

  // ─── Sprint 28: OAuth TxnTokens for Agents ─────────────────────────────────

  /**
   * Find an active agent by its OAuth client_id.
   *
   * Sprint 28 per draft-oauth-transaction-tokens-for-agents Section 3.7:
   * The TTS identifies agents from the `client_id` claim in inbound access tokens
   * and uses this lookup to populate `agentic_ctx` without requiring the SPIFFE ID.
   *
   * Returns null if no agent is registered with the given client_id or if the
   * agent exists but is not in ACTIVE status.
   */
  async findByClientId(clientId: string): Promise<any | null> {
    const agent = await this.prisma.agent.findFirst({
      where: {
        clientId,
        deletedAt: null,
      },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) return null;
    if (agent.status !== 'ACTIVE') {
      this.logger.warn(
        `Agent found by client_id=${clientId} but status is ${agent.status} — returning null`,
      );
      return null;
    }

    return agent;
  }

  /**
   * Task 2.5: Validate human sponsor against Keycloak corporate IdP.
   * Gracefully degrades if Keycloak is unavailable (logs warning, does not block).
   */
  private async validateSponsorInKeycloak(externalId: string): Promise<void> {
    try {
      await this.keycloakService.validateSponsor(externalId);
    } catch (error) {
      if (error instanceof ForbiddenException) {
        throw error;
      }
      // Keycloak unavailable — log warning but don't block registration
      // This allows the system to function in degraded mode during IdP outages
      this.logger.warn(
        `Keycloak validation skipped for sponsor ${externalId}: ${error instanceof Error ? error.message : error}. ` +
        `Sponsor validated against local database only.`,
      );
    }
  }
}
