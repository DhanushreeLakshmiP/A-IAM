import {
  Injectable,
  Logger,
  BadRequestException,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';
import { KeycloakService } from '../keycloak/keycloak.service';
import type { OauthTokenResponse } from '../keycloak/keycloak.service';
import type { X509SvidMetadata, JwtSvidMetadata } from '../spire/spire.service';
import { RequestX509SvidDto, RequestJwtSvidDto, CredentialExchangeDto } from './dto/credential-exchange.dto';

/**
 * Static API key pattern detector.
 * Used to enforce the IETF draft anti-pattern rule (Task 3.6).
 */
const STATIC_API_KEY_PATTERNS = [
  /^[A-Za-z0-9_\-]{20,}$/, // generic random token
  /^Bearer\s+/i,            // Bearer token prefix
  /^sk-[a-zA-Z0-9]{20,}/,  // OpenAI-style key
  /^ghp_[a-zA-Z0-9]{36}/,  // GitHub PAT
  /^xoxb-[0-9]+-/,          // Slack bot token
  /^AKIA[A-Z0-9]{16}/,      // AWS Access Key ID
];

/**
 * Response shape for X.509-SVID issuance endpoint.
 */
export interface X509SvidResponse {
  credentialId: string;
  agentId: string;
  spiffeId: string;
  credentialType: 'X509_SVID';
  fingerprint: string;
  /** TTL in seconds. Per task 3.2: TTL ≤ 1 hour enforced by SpireService. */
  ttlSeconds: number;
  issuedAt: Date;
  expiresAt: Date;
  entryId: string;
  /** SPIFFE Workload API socket path for fetching the actual certificate bytes. */
  workloadApiHint: string;
}

/**
 * Response shape for JWT-SVID issuance endpoint.
 */
export interface JwtSvidResponse {
  credentialId: string;
  agentId: string;
  spiffeId: string;
  credentialType: 'JWT_SVID';
  /** Compact JWT-SVID (short-lived; issued by SPIRE Agent Workload API). */
  token: string;
  fingerprint: string;
  audience: string[];
  ttlSeconds: number;
  issuedAt: Date;
  expiresAt: Date;
}

/**
 * Credential status with remaining TTL, used by `GET /v1/agents/:id/credentials`.
 */
export interface CredentialStatusEntry {
  id: string;
  credentialType: string;
  status: string;
  fingerprint: string;
  issuedAt: Date;
  expiresAt: Date;
  /** Remaining TTL in seconds. Negative means expired. */
  remainingTtlSeconds: number;
  metadata: Record<string, unknown>;
}

/**
 * CredentialManagerService — AIMS Layer 2 (Credentials).
 *
 * Implements the credential lifecycle for agent workloads:
 * - Task 3.1: Registers agents with SPIRE on creation (via SpireService).
 * - Task 3.2: Orchestrates X.509-SVID issuance and records metadata.
 * - Task 3.3: Orchestrates JWT-SVID issuance and records signed tokens.
 * - Task 3.4: Tracks active credentials; enforces max TTL; auto-cleans expired creds.
 * - Task 3.5: Exchanges JWT-SVID for OAuth 2.0 access token via Keycloak.
 * - Task 3.6: Detects and rejects static API key anti-patterns.
 *
 * Per IETF draft-klrc-aiagent-auth-00:
 * - Credentials MUST be short-lived with explicit expiration.
 * - No agent SHALL possess a credential at rest; credentials injected at runtime.
 * - Static API keys are an anti-pattern and SHALL be rejected.
 */
@Injectable()
export class CredentialManagerService {
  private readonly logger = new Logger(CredentialManagerService.name);
  private readonly maxTtlSeconds: number;

  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly auditService: AuditService,
    private readonly spireService: SpireService,
    private readonly keycloakService: KeycloakService,
  ) {
    this.maxTtlSeconds = this.configService.get<number>(
      'app.credential.maxTtlSeconds',
      3600,
    );
  }

  // ─── Task 3.2: X.509-SVID Issuance Flow ────────────────────────────────────

  /**
   * Request an X.509-SVID for an agent workload.
   *
   * The actual certificate bytes are delivered by the SPIRE Agent sidecar via the
   * SPIFFE Workload API Unix socket mounted into the agent pod. This method:
   * 1. Validates the agent exists and has a SPIRE entry (from registration).
   * 2. Calls SpireService to compute SVID metadata (fingerprint, TTL, expiry).
   * 3. Records the credential issuance in the AgentCredential table.
   * 4. Emits an audit event (CREDENTIAL_ISSUED).
   *
   * Acceptance criteria (Task 3.2):
   * - Agent pod receives valid X.509-SVID.
   * - Cert TTL ≤ 1 hour (enforced via maxTtlSeconds config, capped at 3600s).
   * - Auto-rotation before expiry verified (rotation monitor in Task 4.6).
   */
  async requestX509Svid(agentId: string, dto: RequestX509SvidDto): Promise<X509SvidResponse> {
    const agent = await this.getActiveAgent(agentId);

    // Lookup existing SPIRE entry ID from agent metadata or attestation records
    const entryId = await this.getSpireEntryId(agentId);
    if (!entryId && process.env.NODE_ENV === 'production') {
      throw new BadRequestException(
        `Agent ${agentId} has no SPIRE registration entry. ` +
          'Ensure the agent was provisioned via the registry with SPIRE integration enabled.',
      );
    }

    // Build SVID metadata (SpireService enforces TTL ≤ 1h)
    const metadata: X509SvidMetadata = this.spireService.buildX509SvidMetadata(
      agent.spiffeId,
      entryId || `synthetic-${agentId.slice(0, 8)}`,
    );

    // Record in database (never store the actual certificate bytes — only fingerprint)
    const credential = await this.prisma.agentCredential.create({
      data: {
        agentId,
        credentialType: 'X509_SVID',
        status: 'ACTIVE',
        fingerprint: metadata.fingerprint,
        issuedAt: new Date(),
        expiresAt: metadata.expiresAt,
        metadata: {
          entryId: metadata.entryId,
          ttlSeconds: metadata.ttlSeconds,
          namespace: dto.namespace,
          serviceAccountName: dto.serviceAccountName,
          imageDigest: dto.imageDigest,
          workloadApiSocket: '/run/spire/sockets/agent.sock',
        } as any,
      },
    });

    // Emit audit event
    await this.auditService.emit({
      agentId,
      resource: 'credential-manager',
      action: 'CREDENTIAL_ISSUED',
      attestationState: `X509_SVID:${metadata.fingerprint.slice(0, 16)}`,
      metadata: {
        credentialType: 'X509_SVID',
        ttlSeconds: metadata.ttlSeconds,
        fingerprint: metadata.fingerprint,
        entryId: metadata.entryId,
      },
    });

    this.logger.log(
      `X.509-SVID metadata recorded for agent ${agentId} (${agent.spiffeId}), TTL ${metadata.ttlSeconds}s`,
    );

    return {
      credentialId: credential.id,
      agentId,
      spiffeId: agent.spiffeId,
      credentialType: 'X509_SVID',
      fingerprint: metadata.fingerprint,
      ttlSeconds: metadata.ttlSeconds,
      issuedAt: credential.issuedAt,
      expiresAt: metadata.expiresAt,
      entryId: metadata.entryId,
      workloadApiHint:
        'Fetch the X.509-SVID from the SPIFFE Workload API socket at /run/spire/sockets/agent.sock ' +
        'using the SPIFFE Workload API (e.g., spiffe-helper or the Workload API client library).',
    };
  }

  // ─── Task 3.3: JWT-SVID Issuance Flow ──────────────────────────────────────

  /**
   * Issue a JWT-SVID for an agent workload.
   *
   * Unlike X.509-SVIDs, the platform fetches the JWT-SVID from the SPIRE Agent
   * Workload API and returns the signed token directly. The token is short-lived
   * and used for application-layer authentication (passed in HTTP headers).
   *
   * Acceptance criteria (Task 3.3):
   * - JWT-SVID issued with correct sub (SPIFFE ID), aud, exp claims.
   * - Validated by receiving service (resource server verifies against SPIRE trust bundle).
   */
  async requestJwtSvid(agentId: string, dto: RequestJwtSvidDto): Promise<JwtSvidResponse> {
    const agent = await this.getActiveAgent(agentId);

    if (!dto.audience || dto.audience.length === 0) {
      throw new BadRequestException('At least one audience URI is required for JWT-SVID issuance.');
    }

    // Issue JWT-SVID via SpireService (calls SPIRE Agent Workload API)
    const metadata: JwtSvidMetadata = await this.spireService.issueJwtSvid(
      agent.spiffeId,
      dto.audience,
    );

    // Record issuance in database — only fingerprint is stored, not the token itself
    // per IETF privacy consideration: agents SHALL NOT possess credentials at rest
    const credential = await this.prisma.agentCredential.create({
      data: {
        agentId,
        credentialType: 'JWT_SVID',
        status: 'ACTIVE',
        fingerprint: metadata.fingerprint,
        issuedAt: new Date(),
        expiresAt: metadata.expiresAt,
        metadata: {
          audience: metadata.audience,
          ttlSeconds: metadata.ttlSeconds,
          // Note: token itself is NOT persisted — delivered inline to caller only
        } as any,
      },
    });

    await this.auditService.emit({
      agentId,
      resource: 'credential-manager',
      action: 'CREDENTIAL_ISSUED',
      attestationState: `JWT_SVID:${metadata.fingerprint.slice(0, 16)}`,
      metadata: {
        credentialType: 'JWT_SVID',
        audience: metadata.audience,
        ttlSeconds: metadata.ttlSeconds,
        fingerprint: metadata.fingerprint,
      },
    });

    this.logger.log(
      `JWT-SVID issued for agent ${agentId} (${agent.spiffeId}), aud: ${dto.audience.join(',')}`,
    );

    return {
      credentialId: credential.id,
      agentId,
      spiffeId: agent.spiffeId,
      credentialType: 'JWT_SVID',
      token: metadata.token,
      fingerprint: metadata.fingerprint,
      audience: metadata.audience,
      ttlSeconds: metadata.ttlSeconds,
      issuedAt: credential.issuedAt,
      expiresAt: metadata.expiresAt,
    };
  }

  // ─── Task 3.4: Credential Status API ────────────────────────────────────────

  /**
   * Get active credentials for an agent with remaining TTL.
   *
   * Route: GET /v1/agents/:id/credentials
   *
   * Acceptance criteria (Task 3.4):
   * - `/v1/agents/{id}/credentials` returns active creds with TTL.
   * - Expired creds auto-cleaned (see cleanupExpiredCredentials).
   */
  async getActiveCredentials(agentId: string): Promise<{
    agentId: string;
    spiffeId: string;
    credentials: CredentialStatusEntry[];
    summary: { active: number; expired: number; revoked: number };
  }> {
    const agent = await this.getActiveAgent(agentId);
    const now = new Date();

    const allCredentials = await this.prisma.agentCredential.findMany({
      where: { agentId },
      orderBy: { issuedAt: 'desc' },
    });

    const credentials: CredentialStatusEntry[] = allCredentials.map((cred: any) => ({
      id: cred.id,
      credentialType: cred.credentialType,
      status: cred.status,
      fingerprint: cred.fingerprint,
      issuedAt: cred.issuedAt,
      expiresAt: cred.expiresAt,
      remainingTtlSeconds: Math.floor((cred.expiresAt.getTime() - now.getTime()) / 1000),
      metadata: cred.metadata as Record<string, unknown>,
    }));

    const activeCount = credentials.filter((c) => c.status === 'ACTIVE' && c.remainingTtlSeconds > 0).length;
    const expiredCount = credentials.filter((c) => c.status === 'EXPIRED' || c.remainingTtlSeconds <= 0).length;
    const revokedCount = credentials.filter((c) => c.status === 'REVOKED').length;

    return {
      agentId,
      spiffeId: agent.spiffeId,
      credentials,
      summary: { active: activeCount, expired: expiredCount, revoked: revokedCount },
    };
  }

  /**
   * Auto-clean expired credentials across all agents.
   * Should be called by a scheduler (e.g., every 5 minutes).
   *
   * Acceptance criteria (Task 3.4): Expired creds auto-cleaned.
   *
   * @returns Number of credentials marked as expired.
   */
  async cleanupExpiredCredentials(): Promise<number> {
    const result = await this.prisma.agentCredential.updateMany({
      where: {
        status: 'ACTIVE',
        expiresAt: { lt: new Date() },
      },
      data: { status: 'EXPIRED' },
    });

    if (result.count > 0) {
      this.logger.log(`Auto-cleaned ${result.count} expired credentials`);
    }

    return result.count;
  }

  /**
   * Enforce max TTL policy on a credential.
   * Returns the effective expiry date, capped at now + maxTtlSeconds.
   */
  enforceMaxTtl(requestedExpiresAt: Date): Date {
    const maxExpiry = new Date(Date.now() + this.maxTtlSeconds * 1000);
    return requestedExpiresAt > maxExpiry ? maxExpiry : requestedExpiresAt;
  }

  // ─── Task 3.5: Credential Exchange (SVID → OAuth Token) ────────────────────

  /**
   * Exchange a SPIFFE JWT-SVID for an OAuth 2.0 access token.
   *
   * Validates the JWT-SVID structure before forwarding to Keycloak,
   * providing an early rejection for obviously invalid tokens.
   *
   * Acceptance criteria (Task 3.5):
   * - Agent presents X.509-SVID or JWT-SVID; receives OAuth access token with correct scopes.
   *
   * Anti-pattern enforcement (Task 3.6):
   * - Static API key patterns are detected and rejected before any processing.
   */
  async exchangeCredentialForOauthToken(
    agentId: string,
    dto: CredentialExchangeDto,
  ): Promise<OauthTokenResponse & { agentId: string; spiffeId: string }> {
    const agent = await this.getActiveAgent(agentId);

    // Task 3.6: Detect and reject static API key anti-pattern
    this.rejectIfStaticApiKey(dto.jwtSvid);

    // Basic JWT structure validation (3 Base64url segments)
    this.validateJwtStructure(dto.jwtSvid);

    // Exchange via Keycloak JWT Authorization Grant (RFC 7523)
    const tokenResponse = await this.keycloakService.exchangeJwtSvidForOauthToken(
      dto.jwtSvid,
      dto.scopes || [],
      dto.audience,
    );

    // Record the OAuth token credential issuance (fingerprint only)
    const fingerprint = createHash('sha256')
      .update(tokenResponse.accessToken)
      .digest('hex');

    await this.prisma.agentCredential.create({
      data: {
        agentId,
        credentialType: 'OAUTH_CLIENT_CREDENTIAL',
        status: 'ACTIVE',
        fingerprint,
        issuedAt: tokenResponse.issuedAt,
        expiresAt: tokenResponse.expiresAt,
        metadata: {
          grantType: tokenResponse.grantType,
          scope: tokenResponse.scope,
          exchangedFrom: 'JWT_SVID',
        } as any,
      },
    });

    await this.auditService.emit({
      agentId,
      resource: 'keycloak',
      action: 'CREDENTIAL_ISSUED',
      authorizationDecision: 'ALLOW',
      attestationState: `OAUTH:${fingerprint.slice(0, 16)}`,
      metadata: {
        credentialType: 'OAUTH_CLIENT_CREDENTIAL',
        grantType: tokenResponse.grantType,
        scope: tokenResponse.scope,
        expiresIn: tokenResponse.expiresIn,
      },
    });

    this.logger.log(
      `JWT-SVID exchanged for OAuth token: agent ${agentId} (${agent.spiffeId}), ` +
        `scope: ${tokenResponse.scope}, expires in ${tokenResponse.expiresIn}s`,
    );

    return { ...tokenResponse, agentId, spiffeId: agent.spiffeId };
  }

  // ─── Task 3.6: Anti-Pattern Detection ──────────────────────────────────────

  /**
   * Detect whether a value looks like a static API key.
   *
   * Per IETF draft-klrc-aiagent-auth-00 §Anti-Patterns:
   * "Static API keys: Bearer artifacts that are not cryptographically bound,
   * do not convey identity, are long-lived, and operationally difficult to rotate.
   * Declared unsuitable for agent authentication."
   *
   * Sprint 3 Task 3.6.
   */
  static looksLikeStaticApiKey(value: string): boolean {
    if (!value || typeof value !== 'string') return false;
    return STATIC_API_KEY_PATTERNS.some((pattern) => pattern.test(value.trim()));
  }

  /**
   * Throw BadRequestException with IETF guidance if a static API key is detected.
   */
  rejectIfStaticApiKey(value: string, fieldName = 'credential'): void {
    if (CredentialManagerService.looksLikeStaticApiKey(value)) {
      this.logger.warn(
        `Anti-pattern detected: static API key submitted for ${fieldName}. ` +
          'Per IETF draft-klrc-aiagent-auth-00, static API keys are unsuitable for agent authentication.',
      );
      throw new BadRequestException({
        error: 'ANTI_PATTERN_STATIC_API_KEY',
        message:
          'Static API keys are an anti-pattern per IETF draft-klrc-aiagent-auth-00. ' +
          'Agents MUST authenticate using short-lived cryptographic credentials: ' +
          'SPIFFE X.509-SVIDs, JWT-SVIDs, or WIMSE Workload Identity Tokens (WITs). ' +
          'See: https://datatracker.ietf.org/doc/draft-klrc-aiagent-auth/',
        guidance: {
          recommended: ['X509_SVID', 'JWT_SVID', 'WIT'],
          antiPatterns: ['STATIC_API_KEY', 'USERNAME_PASSWORD', 'SHARED_SECRET'],
          reference: 'IETF draft-klrc-aiagent-auth-00 §Anti-Patterns',
        },
      });
    }
  }

  /**
   * Revoke a specific credential by ID.
   */
  async revokeCredential(agentId: string, credentialId: string): Promise<void> {
    const credential = await this.prisma.agentCredential.findFirst({
      where: { id: credentialId, agentId },
    });

    if (!credential) {
      throw new NotFoundException(`Credential ${credentialId} not found for agent ${agentId}`);
    }

    await this.prisma.agentCredential.update({
      where: { id: credentialId },
      data: { status: 'REVOKED', revokedAt: new Date() },
    });

    await this.auditService.emit({
      agentId,
      resource: 'credential-manager',
      action: 'CREDENTIAL_REVOKED',
      metadata: { credentialId, credentialType: credential.credentialType },
    });

    this.logger.log(`Credential ${credentialId} revoked for agent ${agentId}`);
  }

  // ─── Private Helpers ────────────────────────────────────────────────────────

  private async getActiveAgent(agentId: string) {
    const agent = await this.prisma.agent.findUnique({
      where: { id: agentId, deletedAt: null },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${agentId}`);
    }

    if (agent.status === 'DEPROVISIONED' || agent.status === 'QUARANTINED') {
      throw new BadRequestException(
        `Cannot issue credentials for agent in ${agent.status} status`,
      );
    }

    return agent;
  }

  private async getSpireEntryId(agentId: string): Promise<string | null> {
    // SPIRE entry ID is stored in the first attestation record's evidence field.
    const record = await this.prisma.attestationRecord.findFirst({
      where: { agentId, attestationType: 'KUBERNETES', status: 'VERIFIED' },
      orderBy: { attestedAt: 'desc' },
    });

    if (!record) return null;

    const evidence = record.evidence as Record<string, unknown>;
    return (evidence?.spireEntryId as string) || null;
  }

  private validateJwtStructure(token: string): void {
    const parts = token.split('.');
    if (parts.length !== 3) {
      throw new BadRequestException(
        'Invalid JWT-SVID format: expected 3 Base64url-encoded segments (header.payload.signature). ' +
          'Ensure you are providing a valid JWT-SVID issued by SPIRE Agent Workload API.',
      );
    }

    try {
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
      if (!payload.sub) {
        throw new BadRequestException(
          'JWT-SVID is missing required `sub` claim (SPIFFE ID). ' +
            'Per IETF draft, JWT-SVIDs MUST contain the SPIFFE ID in the `sub` claim.',
        );
      }
      if (!payload.exp) {
        throw new BadRequestException('JWT-SVID is missing required `exp` claim.');
      }
    } catch (error) {
      if (error instanceof BadRequestException) throw error;
      throw new BadRequestException(
        `JWT-SVID payload is not valid JSON: ${error instanceof Error ? error.message : error}`,
      );
    }
  }
}
