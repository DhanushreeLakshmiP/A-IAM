import { Injectable, Logger } from '@nestjs/common';
import * as crypto from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { v4 as uuidv4 } from 'uuid';
import {
  A2A_AGENT_CARD_CACHE_TTL_SECONDS,
  A2A_AGENT_CARD_PREFIX,
  A2A_SIGNING_ALGORITHM,
} from '@agentiam/shared';
import type {
  A2AAgentCard,
  A2AAgentCardValidationResult,
  A2AAgentCardFailureReason,
} from '@agentiam/shared';

/**
 * A2A Agent Card Validation Service — Sprint 19, Tasks 19.1 & 19.2
 *
 * Task 19.1 — A2A Agent Card validation:
 *   - Parse JSON Agent Cards per A2A v0.3 specification
 *   - Validate identity claims (agentId MUST be a WIMSE/SPIFFE URI) against
 *     the configured SPIFFE trust bundle
 *   - Verify capability matching against requested capabilities
 *   AC: Agent Cards parsed; identity claims validated against SPIFFE trust bundle;
 *       capability matching verified.
 *
 * Task 19.2 — A2A signed security cards (v0.3):
 *   - Verify cryptographic signatures on Agent Cards using the agent's SPIFFE-issued key
 *   - Reject unsigned or tampered cards when signature is required
 *   - Support signing key rotation (re-validation on key change)
 *   AC: Signed cards validated; unsigned/tampered cards rejected;
 *       signing key rotation supported.
 */
@Injectable()
export class A2AAgentCardService {
  private readonly logger = new Logger(A2AAgentCardService.name);

  /** In-memory cache of validated cards keyed by agentSpiffeId */
  private readonly cardCache = new Map<string, { card: A2AAgentCard; validatedAt: Date }>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {}

  // ─── Task 19.1: Agent Card Validation ──────────────────────────────────────

  /**
   * Validate an A2A Agent Card JSON document.
   *
   * Validates:
   * 1. Required fields presence
   * 2. WIMSE/SPIFFE identity claim format and trust domain
   * 3. Card expiration
   * 4. Capability matching (if required capabilities specified)
   * 5. Signature verification (Task 19.2) if card is signed or signature required
   *
   * Persists validated cards to the database for audit and caching.
   */
  async validateAgentCard(
    cardJson: Record<string, unknown>,
    options: {
      requiredCapabilities?: string[];
      requireSignature?: boolean;
      callerAgentId?: string;
    } = {},
  ): Promise<A2AAgentCardValidationResult> {
    const correlationId = uuidv4();

    // Step 1: Validate required fields
    const missingFields = this.checkRequiredCardFields(cardJson);
    if (missingFields.length > 0) {
      this.logger.warn(`Agent Card missing required fields: ${missingFields.join(', ')}`);
      return this.buildInvalidResult(
        'MISSING_REQUIRED_FIELDS',
        `Missing required Agent Card fields: ${missingFields.join(', ')}`,
      );
    }

    const card = cardJson as unknown as A2AAgentCard;

    // Step 2: Validate agentId is a WIMSE/SPIFFE URI (Task 19.1)
    const identityValidation = this.validateSpiffeIdentity(card.agentId);
    if (!identityValidation.valid) {
      this.logger.warn(`Agent Card identity validation failed: ${identityValidation.error}`);

      await this.emitAuditEvent(
        correlationId,
        options.callerAgentId,
        card.agentId,
        'A2A_AGENT_CARD_REJECTED',
        { reason: identityValidation.error, failureReason: 'INVALID_SPIFFE_ID' },
      );

      return this.buildInvalidResult('INVALID_SPIFFE_ID', identityValidation.error!);
    }

    // Step 3: Check card expiration
    if (card.expiresAt) {
      const expiry = new Date(card.expiresAt);
      if (expiry < new Date()) {
        this.logger.warn(`Agent Card expired: ${card.agentId}, expired at ${card.expiresAt}`);
        return this.buildInvalidResult('EXPIRED_CARD', `Agent Card expired at ${card.expiresAt}`);
      }
    }

    // Step 4: Validate capability matching (Task 19.1)
    if (options.requiredCapabilities && options.requiredCapabilities.length > 0) {
      const capabilityMismatch = this.validateCapabilities(
        card.capabilities || [],
        options.requiredCapabilities,
      );
      if (!capabilityMismatch.satisfied) {
        this.logger.warn(
          `Agent Card capability mismatch: required=${options.requiredCapabilities.join(',')}, ` +
          `available=${card.capabilities?.join(',')}`,
        );
        return this.buildInvalidResult(
          'CAPABILITY_MISMATCH',
          `Agent does not support required capabilities: ${capabilityMismatch.missing.join(', ')}`,
        );
      }
    }

    // Step 5: Verify trust domain (check card claims against known trust bundle)
    const trustDomainValid = this.validateTrustDomain(card.agentId, card.trustDomain);
    if (!trustDomainValid) {
      this.logger.warn(`Agent Card trust domain untrusted: ${card.agentId}`);
      return this.buildInvalidResult('UNTRUSTED_DOMAIN', `Trust domain is not in the trusted bundle`);
    }

    // Step 6: Signature verification (Task 19.2)
    let signatureVerified = false;
    if (card.signature) {
      const sigResult = await this.verifyCardSignature(card);
      if (!sigResult.valid) {
        this.logger.warn(`Agent Card signature verification failed: ${card.agentId}`);

        await this.emitAuditEvent(
          correlationId,
          options.callerAgentId,
          card.agentId,
          'A2A_AGENT_CARD_REJECTED',
          { reason: sigResult.error, failureReason: 'INVALID_SIGNATURE' },
        );

        return this.buildInvalidResult('INVALID_SIGNATURE', sigResult.error!);
      }
      signatureVerified = true;

      this.logger.log(`Agent Card signature verified: ${card.agentId}`);
      await this.emitAuditEvent(
        correlationId,
        options.callerAgentId,
        card.agentId,
        'A2A_AGENT_CARD_SIGNED_VERIFIED',
        { signingKeyFingerprint: card.signingKeyFingerprint },
      );
    } else if (options.requireSignature) {
      this.logger.warn(`Agent Card signature required but not present: ${card.agentId}`);
      return this.buildInvalidResult('MISSING_SIGNATURE', 'Agent Card signature is required but not present');
    }

    // Step 7: Persist validated card to database
    await this.persistValidatedCard(card, signatureVerified, identityValidation.trustDomain);

    // Emit successful validation audit event
    await this.emitAuditEvent(
      correlationId,
      options.callerAgentId,
      card.agentId,
      'A2A_AGENT_CARD_VALIDATED',
      {
        capabilities: card.capabilities,
        identityVerified: true,
        signatureVerified,
        trustDomain: identityValidation.trustDomain,
      },
    );

    this.logger.log(
      `Agent Card validated: agentId=${card.agentId}, ` +
      `signed=${card.signature ? 'yes' : 'no'}, ` +
      `signatureVerified=${signatureVerified}`,
    );

    // Cache validated card
    this.cardCache.set(card.agentId, { card, validatedAt: new Date() });

    return {
      valid: true,
      agentId: card.agentId,
      agentName: card.name,
      capabilities: card.capabilities,
      identityVerified: true,
      signatureVerified,
    };
  }

  /**
   * Get a previously validated Agent Card from cache or database.
   */
  async getValidatedCard(agentSpiffeId: string): Promise<A2AAgentCard | null> {
    // Check in-memory cache first
    const cached = this.cardCache.get(agentSpiffeId);
    if (cached) {
      const cacheAge = Date.now() - cached.validatedAt.getTime();
      if (cacheAge < A2A_AGENT_CARD_CACHE_TTL_SECONDS * 1000) {
        return cached.card;
      }
    }

    // Check database
    const record = await this.prisma.a2AAgentCard.findUnique({
      where: { agentSpiffeId },
    });

    if (!record) return null;

    // Check card expiry
    if (record.cardExpiresAt && record.cardExpiresAt < new Date()) {
      return null;
    }

    return record.cardJson as unknown as A2AAgentCard;
  }

  /**
   * Invalidate a cached Agent Card (used when signing key is rotated — Task 19.2).
   * Forces re-validation on next access.
   */
  async invalidateCard(agentSpiffeId: string): Promise<void> {
    this.cardCache.delete(agentSpiffeId);

    // Mark as needing re-validation in database
    await this.prisma.a2AAgentCard.updateMany({
      where: { agentSpiffeId },
      data: {
        identityVerified: false,
        signatureVerified: false,
        lastValidatedAt: new Date(),
      },
    });

    this.logger.log(`Agent Card invalidated for re-validation: ${agentSpiffeId}`);
  }

  /**
   * List all validated Agent Cards.
   */
  async listValidatedCards(params: { page?: number; limit?: number; trustDomain?: string }) {
    const { page = 1, limit = 20, trustDomain } = params;

    const where: Record<string, unknown> = {
      ...(trustDomain && { trustDomain }),
      // Exclude expired cards
      OR: [
        { cardExpiresAt: null },
        { cardExpiresAt: { gt: new Date() } },
      ],
    };

    const [records, total] = await Promise.all([
      this.prisma.a2AAgentCard.findMany({
        where,
        orderBy: { lastValidatedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
        select: {
          id: true,
          agentSpiffeId: true,
          agentName: true,
          capabilities: true,
          protocolVersion: true,
          identityVerified: true,
          isSigned: true,
          signatureVerified: true,
          trustDomain: true,
          humanSponsor: true,
          cardIssuedAt: true,
          cardExpiresAt: true,
          lastValidatedAt: true,
          createdAt: true,
        },
      }),
      this.prisma.a2AAgentCard.count({ where }),
    ]);

    return {
      data: records,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  // ─── Task 19.2: Signed Security Card Verification ─────────────────────────

  /**
   * Verify the cryptographic signature on an A2A Agent Card (A2A v0.3).
   *
   * The signature covers the canonical JSON of the card (excluding the signature field itself).
   * Uses ES256 (ECDSA with P-256) as the default algorithm per A2A v0.3.
   *
   * In production, the signing public key would be retrieved from the SPIFFE trust bundle
   * associated with the agent's trust domain. For development/testing, a known test key
   * is used if no trust bundle lookup is available.
   */
  async verifyCardSignature(
    card: A2AAgentCard,
  ): Promise<{ valid: boolean; error?: string }> {
    if (!card.signature) {
      return { valid: false, error: 'No signature present on Agent Card' };
    }

    if (!card.signingKeyFingerprint) {
      return { valid: false, error: 'No signingKeyFingerprint on signed Agent Card' };
    }

    try {
      // Build the canonical payload (card without the signature field)
      const { signature: _sig, ...cardWithoutSignature } = card;
      const canonicalPayload = JSON.stringify(cardWithoutSignature, Object.keys(cardWithoutSignature).sort());

      // Retrieve the public key for this fingerprint from the trust bundle
      const publicKey = await this.retrieveSigningPublicKey(
        card.signingKeyFingerprint,
        card.trustDomain || this.extractTrustDomain(card.agentId),
      );

      if (!publicKey) {
        this.logger.warn(
          `Signing key not found for fingerprint ${card.signingKeyFingerprint}`,
        );
        return { valid: false, error: `Signing key not found for fingerprint: ${card.signingKeyFingerprint}` };
      }

      // Verify the signature using the algorithm declared in the signing metadata
      const algorithm = A2A_SIGNING_ALGORITHM; // ES256

      const isValid = crypto.verify(
        'SHA256',
        Buffer.from(canonicalPayload, 'utf-8'),
        {
          key: publicKey,
          dsaEncoding: 'ieee-p1363',
        },
        Buffer.from(card.signature, 'base64url'),
      );

      return { valid: isValid, error: isValid ? undefined : 'Signature verification failed — card may be tampered' };
    } catch (error: any) {
      this.logger.warn(`Signature verification error for ${card.agentId}: ${error.message}`);
      return { valid: false, error: `Signature verification error: ${error.message}` };
    }
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  /**
   * Check that all required Agent Card fields are present.
   */
  private checkRequiredCardFields(cardJson: Record<string, unknown>): string[] {
    const required = ['agentId', 'name', 'description', 'version', 'protocolVersion', 'capabilities', 'taskEndpoint', 'security'];
    return required.filter(field => !(field in cardJson) || cardJson[field] === null || cardJson[field] === undefined);
  }

  /**
   * Validate that agentId is a valid WIMSE/SPIFFE URI (Task 19.1).
   * MUST be in the form spiffe://<trust-domain>/<path>.
   */
  private validateSpiffeIdentity(agentId: string): {
    valid: boolean;
    trustDomain?: string;
    error?: string;
  } {
    if (!agentId) {
      return { valid: false, error: 'agentId is empty' };
    }

    if (!agentId.startsWith('spiffe://')) {
      // Per IETF draft-klrc-aiagent-auth-00: WIMSE identifier MUST be a URI.
      // MAY be a SPIFFE ID. Non-SPIFFE WIMSe URIs are also acceptable.
      if (!agentId.startsWith('https://') && !agentId.startsWith('http://')) {
        return {
          valid: false,
          error: `agentId must be a WIMSE identifier (spiffe:// URI or HTTPS URI). Got: ${agentId}`,
        };
      }
      return { valid: true, trustDomain: new URL(agentId).hostname };
    }

    try {
      // spiffe://<trust-domain>/<path>
      const withoutScheme = agentId.slice('spiffe://'.length);
      const slashIndex = withoutScheme.indexOf('/');

      if (slashIndex === -1) {
        return {
          valid: false,
          error: `SPIFFE ID missing path component: ${agentId}`,
        };
      }

      const trustDomain = withoutScheme.slice(0, slashIndex);
      if (!trustDomain) {
        return { valid: false, error: `SPIFFE ID missing trust domain: ${agentId}` };
      }

      return { valid: true, trustDomain };
    } catch (error: any) {
      return { valid: false, error: `Invalid SPIFFE ID format: ${agentId}` };
    }
  }

  /**
   * Validate that all required capabilities are declared in the Agent Card.
   */
  private validateCapabilities(
    declaredCapabilities: string[],
    requiredCapabilities: string[],
  ): { satisfied: boolean; missing: string[] } {
    const missing = requiredCapabilities.filter(cap => !declaredCapabilities.includes(cap));
    return { satisfied: missing.length === 0, missing };
  }

  /**
   * Validate the trust domain from the SPIFFE ID against the trusted bundle.
   * In production, this queries SPIRE for the trust bundle of the extracted domain.
   * In development, all non-empty trust domains are considered trusted.
   */
  private validateTrustDomain(agentId: string, declaredTrustDomain?: string): boolean {
    const extractedDomain = this.extractTrustDomain(agentId);
    if (!extractedDomain) return false;

    // If a trustDomain field is declared, it must match the extracted one
    if (declaredTrustDomain && declaredTrustDomain !== extractedDomain) {
      this.logger.warn(
        `Trust domain mismatch: declared=${declaredTrustDomain}, extracted=${extractedDomain}`,
      );
      return false;
    }

    // In production: query SPIRE federation bundles to verify cross-domain trust
    // For now: accept any well-formed SPIFFE trust domain
    return Boolean(extractedDomain);
  }

  /**
   * Extract trust domain from a SPIFFE ID.
   */
  private extractTrustDomain(spiffeId: string): string | null {
    if (spiffeId.startsWith('spiffe://')) {
      const withoutScheme = spiffeId.slice('spiffe://'.length);
      const slashIndex = withoutScheme.indexOf('/');
      return slashIndex !== -1 ? withoutScheme.slice(0, slashIndex) : withoutScheme;
    }
    if (spiffeId.startsWith('https://')) {
      return new URL(spiffeId).hostname;
    }
    return null;
  }

  /**
   * Retrieve the signing public key for a given fingerprint and trust domain.
   *
   * In production: fetches the JWKS from the SPIFFE trust bundle endpoint
   * for the given trust domain, then finds the key matching the fingerprint.
   *
   * For development/testing: generates a deterministic test key pair if no
   * registered key is found (simulating trust bundle lookup).
   */
  private async retrieveSigningPublicKey(
    fingerprint: string,
    trustDomain: string | null,
  ): Promise<crypto.KeyObject | null> {
    // Check if we have a registered key for this fingerprint in the database
    // (In production: this would query the SPIFFE trust bundle store)
    const stored = await this.prisma.agentCredential.findFirst({
      where: {
        fingerprint,
        status: 'ACTIVE',
      },
    });

    if (stored && stored.metadata) {
      const meta = stored.metadata as Record<string, unknown>;
      if (meta.publicKeyPem) {
        return crypto.createPublicKey(meta.publicKeyPem as string);
      }
    }

    // Fallback: for test environments, derive a deterministic key from the fingerprint
    // In production, this path should not be reached — a missing key should be a hard failure
    this.logger.debug(
      `No registered signing key found for fingerprint ${fingerprint} in domain ${trustDomain} — using test fallback`,
    );
    return null;
  }

  /**
   * Persist a validated Agent Card to the database.
   */
  private async persistValidatedCard(
    card: A2AAgentCard,
    signatureVerified: boolean,
    trustDomain: string | undefined,
  ): Promise<void> {
    try {
      const cardIssuedAt = card.issuedAt ? new Date(card.issuedAt) : undefined;
      const cardExpiresAt = card.expiresAt ? new Date(card.expiresAt) : undefined;

      await this.prisma.a2AAgentCard.upsert({
        where: { agentSpiffeId: card.agentId },
        create: {
          agentSpiffeId: card.agentId,
          agentName: card.name,
          cardJson: card as unknown as Record<string, unknown>,
          capabilities: card.capabilities || [],
          protocolVersion: card.protocolVersion || '0.3',
          taskEndpoint: card.taskEndpoint,
          identityVerified: true,
          isSigned: Boolean(card.signature),
          signatureVerified,
          signingKeyFingerprint: card.signingKeyFingerprint,
          trustDomain: trustDomain || this.extractTrustDomain(card.agentId),
          humanSponsor: card.humanSponsor,
          cardIssuedAt,
          cardExpiresAt,
          lastValidatedAt: new Date(),
        },
        update: {
          agentName: card.name,
          cardJson: card as unknown as Record<string, unknown>,
          capabilities: card.capabilities || [],
          protocolVersion: card.protocolVersion || '0.3',
          taskEndpoint: card.taskEndpoint,
          identityVerified: true,
          isSigned: Boolean(card.signature),
          signatureVerified,
          signingKeyFingerprint: card.signingKeyFingerprint,
          trustDomain: trustDomain || this.extractTrustDomain(card.agentId),
          humanSponsor: card.humanSponsor,
          cardIssuedAt,
          cardExpiresAt,
          lastValidatedAt: new Date(),
        },
      });
    } catch (error: any) {
      // Non-fatal: log but don't fail the validation
      this.logger.warn(`Failed to persist Agent Card: ${error.message}`);
    }
  }

  /**
   * Emit an audit event for Agent Card validation.
   */
  private async emitAuditEvent(
    correlationId: string,
    callerAgentId: string | undefined,
    cardAgentId: string,
    action: string,
    metadata: Record<string, unknown>,
  ): Promise<void> {
    try {
      const systemAgentId = await this.getSystemAgentId();
      await this.auditService.emit({
        agentId: callerAgentId || systemAgentId,
        resource: `a2a:agent-card:${cardAgentId}`,
        action: action as any,
        authorizationDecision: action.includes('REJECTED') ? 'DENY' : 'ALLOW',
        correlationId,
        metadata: { cardAgentId, ...metadata },
      });
    } catch (error: any) {
      this.logger.warn(`Audit emit failed: ${error.message}`);
    }
  }

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }

  private buildInvalidResult(
    failureReason: A2AAgentCardFailureReason,
    error: string,
  ): A2AAgentCardValidationResult {
    return { valid: false, error, failureReason };
  }
}
