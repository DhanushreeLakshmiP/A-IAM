import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  ForbiddenException,
  NotFoundException,
  Optional,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { randomUUID } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { JitAccessResponse } from '@agentiam/shared';
import {
  JIT_CREDENTIAL_DEFAULT_TTL_SECONDS,
  JIT_CREDENTIAL_MAX_TTL_SECONDS,
} from '@agentiam/shared';
// Sprint 29 (Task 29.5): Register/deregister JIT grants with DAC
import { DacSignalAggregatorService } from '../dac/dac-signal-aggregator.service';

/**
 * JIT (Just-in-Time) Access Service — Sprint 9, Tasks 9.5 & 9.6
 *
 * Implements:
 * - Task 9.5: Integration with HashiCorp Vault for dynamic secret issuance
 *   bounded to delegation scope and TTL
 * - Task 9.6: JIT access audit — every credential issuance logged with
 *   requestor identity, resource, TTL, and justification
 *
 * Per FR-8: agent requests JIT credential via Vault; credential issued for
 * specific resource with TTL matching task duration; auto-revoked on expiry.
 */
@Injectable()
export class JitAccessService {
  private readonly logger = new Logger(JitAccessService.name);
  private readonly vaultAddr: string;
  private readonly vaultToken: string;
  private readonly cleanupIntervalMs = 60_000; // 1 minute
  private cleanupTimer: ReturnType<typeof setInterval> | null = null;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    // Sprint 29 (Task 29.5): Optional to avoid circular dependency
    @Optional() private readonly dacSignalAggregator?: DacSignalAggregatorService,
  ) {
    this.vaultAddr = this.configService.get<string>('VAULT_ADDR', 'http://localhost:8200');
    this.vaultToken = this.configService.get<string>('VAULT_TOKEN', '');
    this.logger.log(`JIT Access Service initialized (Vault: ${this.vaultAddr})`);

    // Start periodic cleanup of expired JIT credentials
    this.cleanupTimer = setInterval(() => this.cleanupExpiredCredentials(), this.cleanupIntervalMs);
  }

  /**
   * Task 9.5: Request a JIT credential from Vault.
   *
   * Issues a dynamic, short-lived credential for a specific resource.
   * The credential is bounded to the delegation scope and has a TTL
   * matching the task duration. Auto-revoked on expiry.
   */
  async requestJitCredential(params: {
    agentSpiffeId: string;
    resource: string;
    vaultPath: string;
    ttlSeconds: number;
    justification: string;
    chainId?: string;
  }): Promise<JitAccessResponse> {
    const correlationId = randomUUID();

    // Step 1: Verify agent exists and is active
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: params.agentSpiffeId, deletedAt: null },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) {
      throw new UnauthorizedException(`Agent not registered: ${params.agentSpiffeId}`);
    }
    if (agent.status !== 'ACTIVE') {
      throw new ForbiddenException(
        `Agent is not active (status: ${agent.status}). Only ACTIVE agents can request JIT credentials.`,
      );
    }

    // Step 2: Validate TTL
    const ttl = Math.min(params.ttlSeconds, JIT_CREDENTIAL_MAX_TTL_SECONDS);
    if (ttl < 60) {
      throw new BadRequestException('JIT credential TTL must be at least 60 seconds');
    }

    // Step 3: Validate resource is within agent's allowed resources
    if (agent.capabilityManifest?.allowedResources?.length) {
      const allowed = agent.capabilityManifest.allowedResources.some(
        (r: string) => params.resource.startsWith(r) || r === '*',
      );
      if (!allowed) {
        await this.auditService.emit({
          agentId: agent.id,
          resource: `jit-access:${params.resource}`,
          action: 'JIT_CREDENTIAL_ISSUED',
          authorizationDecision: 'DENY',
          correlationId,
          metadata: {
            reason: 'Resource not in allowed list',
            requestedResource: params.resource,
            allowedResources: agent.capabilityManifest.allowedResources,
          },
        });
        throw new ForbiddenException(
          `Agent is not authorized to access resource: ${params.resource}`,
        );
      }
    }

    // Step 4: Validate delegation chain authorization if provided
    if (params.chainId) {
      const chain = await this.prisma.delegationChain.findFirst({
        where: {
          chainId: params.chainId,
          delegateeId: params.agentSpiffeId,
          isActive: true,
          expiresAt: { gt: new Date() },
        },
      });
      if (!chain) {
        throw new ForbiddenException(
          `No valid delegation chain found for agent: ${params.chainId}`,
        );
      }
    }

    // Step 5: Request dynamic credential from Vault
    let vaultResponse: { leaseId: string; credentials: Record<string, string> };
    try {
      vaultResponse = await this.issueVaultCredential(params.vaultPath, ttl);
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      // Dev mode: generate synthetic credentials
      this.logger.warn('Vault unavailable, generating synthetic JIT credential');
      vaultResponse = {
        leaseId: `lease-${randomUUID()}`,
        credentials: {
          username: `jit-${agent.name.toLowerCase().replace(/\s+/g, '-')}-${randomUUID().slice(0, 8)}`,
          password: randomUUID(),
        },
      };
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + ttl * 1000);

    // Step 6: Record JIT credential in database
    const jitRecord = await this.prisma.jitCredential.create({
      data: {
        agentId: agent.id,
        resource: params.resource,
        vaultPath: params.vaultPath,
        leaseId: vaultResponse.leaseId,
        ttlSeconds: ttl,
        justification: params.justification,
        status: 'ACTIVE',
        chainId: params.chainId,
        correlationId,
        issuedAt: now,
        expiresAt,
      },
    });

    // Step 7: Emit audit event (Task 9.6)
    await this.auditService.emit({
      agentId: agent.id,
      resource: `jit-access:${params.resource}`,
      action: 'JIT_CREDENTIAL_ISSUED',
      authorizationDecision: 'ALLOW',
      correlationId,
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        credentialId: jitRecord.id,
        vaultPath: params.vaultPath,
        leaseId: vaultResponse.leaseId,
        ttlSeconds: ttl,
        justification: params.justification,
        chainId: params.chainId,
        resource: params.resource,
        humanSponsor: agent.humanSponsor?.email,
      },
    });

    this.logger.log(
      `JIT credential issued: agent=${agent.name} (${params.agentSpiffeId}), ` +
      `resource=${params.resource}, ttl=${ttl}s, lease=${vaultResponse.leaseId}`,
    );

    // Sprint 29 (Task 29.5): Register the active JIT grant with the DAC.
    // DAC ALLOW includes JIT-granted permissions when grant is active.
    if (this.dacSignalAggregator) {
      try {
        await this.dacSignalAggregator.registerJitGrant({
          type: 'jit-grant',
          agent_id: agent.id,
          credential_id: jitRecord.id,
          resource: params.resource,
          vault_path: params.vaultPath,
          expires_at: expiresAt.getTime(),
          justification: params.justification,
        });
      } catch (error) {
        // Non-fatal: DAC registration failure does not block JIT issuance
        this.logger.warn(
          `DAC JIT grant registration failed (non-fatal): ${error instanceof Error ? error.message : error}`,
        );
      }
    }

    return {
      credentialId: jitRecord.id,
      resource: params.resource,
      credentials: vaultResponse.credentials,
      leaseId: vaultResponse.leaseId,
      ttlSeconds: ttl,
      issuedAt: now,
      expiresAt,
    };
  }

  /**
   * Revoke a JIT credential.
   *
   * Immediately revokes the Vault lease and marks the credential as revoked.
   */
  async revokeJitCredential(credentialId: string, reason?: string): Promise<void> {
    const jitCred = await this.prisma.jitCredential.findUnique({
      where: { id: credentialId },
    });

    if (!jitCred) {
      throw new NotFoundException(`JIT credential not found: ${credentialId}`);
    }

    if (jitCred.status !== 'ACTIVE') {
      throw new BadRequestException(
        `JIT credential is not active (status: ${jitCred.status})`,
      );
    }

    // Revoke Vault lease
    try {
      await this.revokeVaultLease(jitCred.leaseId);
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      this.logger.warn(`Vault lease revocation unavailable (dev mode): ${jitCred.leaseId}`);
    }

    // Update database
    await this.prisma.jitCredential.update({
      where: { id: credentialId },
      data: { status: 'REVOKED', revokedAt: new Date() },
    });

    // Emit audit event
    await this.auditService.emit({
      agentId: jitCred.agentId,
      resource: `jit-access:${jitCred.resource}`,
      action: 'JIT_CREDENTIAL_REVOKED',
      correlationId: jitCred.correlationId,
      metadata: {
        credentialId,
        leaseId: jitCred.leaseId,
        vaultPath: jitCred.vaultPath,
        reason: reason || 'Manual revocation',
        originalTtl: jitCred.ttlSeconds,
        timeRemaining: Math.max(0, Math.floor((jitCred.expiresAt.getTime() - Date.now()) / 1000)),
      },
    });

    // Sprint 29 (Task 29.5): Deregister the JIT grant from the DAC.
    // Expired grant → DAC re-evaluates without granted permissions.
    if (this.dacSignalAggregator) {
      try {
        await this.dacSignalAggregator.deregisterJitGrant(jitCred.agentId, credentialId);
      } catch (error) {
        this.logger.warn(
          `DAC JIT grant deregistration failed (non-fatal): ${error instanceof Error ? error.message : error}`,
        );
      }
    }

    this.logger.log(
      `JIT credential revoked: ${credentialId}, lease=${jitCred.leaseId}, reason=${reason || 'Manual'}`,
    );
  }

  /**
   * Query JIT credentials with filters.
   */
  async queryJitCredentials(params: {
    agentSpiffeId?: string;
    resource?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }) {
    const where: any = {};

    if (params.agentSpiffeId) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: params.agentSpiffeId },
        select: { id: true },
      });
      if (agent) where.agentId = agent.id;
    }

    if (params.resource) where.resource = { contains: params.resource };
    if (params.status) where.status = params.status;

    const [credentials, total] = await Promise.all([
      this.prisma.jitCredential.findMany({
        where,
        orderBy: { issuedAt: 'desc' },
        take: params.limit || 20,
        skip: params.offset || 0,
      }),
      this.prisma.jitCredential.count({ where }),
    ]);

    return {
      credentials,
      total,
      limit: params.limit || 20,
      offset: params.offset || 0,
    };
  }

  /**
   * Get JIT usage statistics for compliance reporting (Task 9.6).
   */
  async getJitUsageStats(agentId?: string) {
    const where: any = {};
    if (agentId) where.agentId = agentId;

    const [total, active, expired, revoked] = await Promise.all([
      this.prisma.jitCredential.count({ where }),
      this.prisma.jitCredential.count({ where: { ...where, status: 'ACTIVE' } }),
      this.prisma.jitCredential.count({ where: { ...where, status: 'EXPIRED' } }),
      this.prisma.jitCredential.count({ where: { ...where, status: 'REVOKED' } }),
    ]);

    return { total, active, expired, revoked };
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  /**
   * Issue a dynamic credential from HashiCorp Vault.
   */
  private async issueVaultCredential(
    vaultPath: string,
    ttlSeconds: number,
  ): Promise<{ leaseId: string; credentials: Record<string, string> }> {
    const url = `${this.vaultAddr}/v1/${vaultPath}`;

    const response = await fetch(url, {
      method: 'GET',
      headers: {
        'X-Vault-Token': this.vaultToken,
        'X-Vault-Request': 'true',
      },
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Vault credential request failed (${response.status}): ${errorText}`);
    }

    const data = await response.json() as any;

    return {
      leaseId: data.lease_id || `lease-${randomUUID()}`,
      credentials: data.data || {},
    };
  }

  /**
   * Revoke a Vault lease.
   */
  private async revokeVaultLease(leaseId: string): Promise<void> {
    const url = `${this.vaultAddr}/v1/sys/leases/revoke`;

    const response = await fetch(url, {
      method: 'PUT',
      headers: {
        'X-Vault-Token': this.vaultToken,
        'X-Vault-Request': 'true',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ lease_id: leaseId }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(`Vault lease revocation failed (${response.status}): ${errorText}`);
    }
  }

  /**
   * Periodic cleanup of expired JIT credentials (Task 9.6).
   *
   * Marks expired credentials in the database and revokes Vault leases.
   */
  private async cleanupExpiredCredentials(): Promise<void> {
    try {
      const expired = await this.prisma.jitCredential.findMany({
        where: {
          status: 'ACTIVE',
          expiresAt: { lte: new Date() },
        },
      });

      for (const cred of expired) {
        await this.prisma.jitCredential.update({
          where: { id: cred.id },
          data: { status: 'EXPIRED' },
        });

        // Try to revoke Vault lease (best-effort)
        try {
          await this.revokeVaultLease(cred.leaseId);
        } catch {
          // Vault may have already expired the lease
        }

        await this.auditService.emit({
          agentId: cred.agentId,
          resource: `jit-access:${cred.resource}`,
          action: 'JIT_CREDENTIAL_EXPIRED',
          correlationId: cred.correlationId,
          metadata: {
            credentialId: cred.id,
            leaseId: cred.leaseId,
            ttlSeconds: cred.ttlSeconds,
            issuedAt: cred.issuedAt,
            expiresAt: cred.expiresAt,
          },
        });

        // Sprint 29 (Task 29.5): Deregister expired JIT grant from DAC.
        if (this.dacSignalAggregator) {
          try {
            await this.dacSignalAggregator.deregisterJitGrant(cred.agentId, cred.id);
          } catch {
            // Best-effort; DacSignalAggregatorService has its own expiry sweep
          }
        }
      }

      if (expired.length > 0) {
        this.logger.debug(`Cleaned up ${expired.length} expired JIT credentials`);
      }
    } catch (error) {
      this.logger.warn(`JIT credential cleanup error: ${error instanceof Error ? error.message : error}`);
    }
  }
}
