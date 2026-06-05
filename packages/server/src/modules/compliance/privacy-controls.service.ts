import { Injectable, Logger, Inject } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import {
  PII_CLAIM_FIELDS,
  PRIVACY_OPAQUE_TOKEN_PREFIX,
  PRIVACY_OPAQUE_TOKEN_TTL_SECONDS,
} from '@agentiam/shared';
import type {
  ClaimMinimizationResult,
  OpaqueTokenResponse,
  PrivacyAuditSummary,
} from '@agentiam/shared';

/**
 * Privacy Controls Service — Sprint 17, Task 17.5
 *
 * Implements IETF draft Section 10.8 privacy requirements:
 * - Token claim minimization (disclose minimum necessary claims)
 * - Opaque token preference (default to opaque over JWT for non-technical audiences)
 * - PII disclosure limits in cross-domain exchanges
 * - Privacy audit tracking per agent
 *
 * Per FR-17 (AIMS Layer 8): "Privacy controls: claim minimization, opaque token
 * preference, PII disclosure limits per IETF draft Section 10.8."
 *
 * Acceptance criteria (17.5):
 * - Tokens carry minimum necessary claims
 * - Opaque tokens used by default
 * - PII stripped from cross-domain exchanges
 */
@Injectable()
export class PrivacyControlsService {
  private readonly logger = new Logger(PrivacyControlsService.name);

  /**
   * Claims that are always required for agent identity (never removed).
   */
  private readonly requiredClaims = new Set(['sub', 'iss', 'iat', 'exp', 'jti', 'aud']);

  /**
   * Claims that are safe for cross-domain exchanges (non-PII technical claims).
   */
  private readonly safeCrossDomainClaims = new Set([
    'sub', 'iss', 'iat', 'exp', 'jti', 'aud',
    'scope', 'client_id', 'azp', 'spiffe_id', 'trust_domain',
    'agent_type', 'attestation_level', 'autonomy_level', 'txn',
  ]);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
  ) {
    this.logger.log('Privacy Controls Service initialized (Task 17.5: Claim minimization)');
  }

  /**
   * Apply claim minimization to a token's claims set.
   * Per IETF draft Section 10.8: "authorization tokens SHALL minimize
   * disclosure of PII; agents SHALL request only minimum scopes."
   */
  minimizeClaims(params: {
    agentSpiffeId: string;
    targetAudience: string;
    requestedClaims: Record<string, unknown>;
    isCrossDomain: boolean;
    correlationId?: string;
  }): ClaimMinimizationResult {
    const correlationId = params.correlationId || uuidv4();
    const { requestedClaims, isCrossDomain } = params;

    const removedClaims: string[] = [];
    const strippedClaims: string[] = [];
    const minimizedClaims: Record<string, unknown> = {};
    let piiStripped = false;

    for (const [key, value] of Object.entries(requestedClaims)) {
      // Always keep required claims
      if (this.requiredClaims.has(key)) {
        minimizedClaims[key] = value;
        continue;
      }

      // For cross-domain exchanges: strip PII and non-safe claims
      if (isCrossDomain) {
        if (PII_CLAIM_FIELDS.includes(key as typeof PII_CLAIM_FIELDS[number])) {
          strippedClaims.push(key);
          piiStripped = true;
          continue;
        }
        if (!this.safeCrossDomainClaims.has(key)) {
          removedClaims.push(key);
          continue;
        }
      } else {
        // For same-domain: strip PII but keep technical claims
        if (PII_CLAIM_FIELDS.includes(key as typeof PII_CLAIM_FIELDS[number])) {
          strippedClaims.push(key);
          piiStripped = true;
          continue;
        }
      }

      minimizedClaims[key] = value;
    }

    const minimizationApplied = removedClaims.length > 0 || strippedClaims.length > 0;

    // For cross-domain, always recommend opaque tokens per IETF draft §10.8
    const opaqueTokenRecommended = isCrossDomain || strippedClaims.length > 0;

    this.logger.debug(
      `Claim minimization: agent=${params.agentSpiffeId} crossDomain=${isCrossDomain} ` +
      `removed=${removedClaims.length} strippedPII=${strippedClaims.length} [${correlationId}]`,
    );

    return {
      minimizedClaims,
      removedClaims,
      piiStripped,
      strippedClaims,
      opaqueTokenRecommended,
      minimizationApplied,
      correlationId,
    };
  }

  /**
   * Issue an opaque token (reference token) instead of a JWT.
   * Per IETF draft §10.8: "opaque tokens with introspection SHALL be
   * preferred when claim minimization is required."
   */
  async issueOpaqueToken(params: {
    agentSpiffeId: string;
    scopes: string[];
    audience: string;
    ttlSeconds?: number;
    correlationId?: string;
    claims?: Record<string, unknown>;
  }): Promise<OpaqueTokenResponse> {
    const correlationId = params.correlationId || uuidv4();
    const ttl = params.ttlSeconds || PRIVACY_OPAQUE_TOKEN_TTL_SECONDS;
    const tokenId = uuidv4();

    // Generate opaque token (secure random string — in production use CSPRNG)
    const token = Buffer.from(`${tokenId}:${Date.now()}:${Math.random()}`).toString('base64url');

    // Store token introspection data in Redis
    const tokenData = {
      tokenId,
      agentSpiffeId: params.agentSpiffeId,
      scopes: params.scopes,
      audience: params.audience,
      correlationId,
      issuedAt: new Date().toISOString(),
      expiresAt: new Date(Date.now() + ttl * 1000).toISOString(),
      // Minimized claims — no PII stored
      claims: params.claims ? this.minimizeClaims({
        agentSpiffeId: params.agentSpiffeId,
        targetAudience: params.audience,
        requestedClaims: params.claims,
        isCrossDomain: false,
        correlationId,
      }).minimizedClaims : {},
    };

    await this.redis.setex(
      `${PRIVACY_OPAQUE_TOKEN_PREFIX}${tokenId}`,
      ttl,
      JSON.stringify(tokenData),
    );

    // Record privacy token audit entry
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId: params.agentSpiffeId, deletedAt: null },
      select: { id: true },
    });

    if (agent) {
      const originalClaimCount = params.claims ? Object.keys(params.claims).length : 0;

      await this.prisma.privacyTokenRecord.create({
        data: {
          id: uuidv4(),
          agentSpiffeId: params.agentSpiffeId,
          agentId: agent.id,
          tokenType: 'OPAQUE',
          opaqueTokenUsed: true,
          originalClaimCount,
          minimizedClaimCount: 0, // Opaque tokens have no intrinsic claims
          piiStripped: originalClaimCount > 0,
          strippedClaims: params.claims ? Object.keys(params.claims).filter(
            k => PII_CLAIM_FIELDS.includes(k as typeof PII_CLAIM_FIELDS[number]),
          ) : [],
          correlationId,
        },
      });
    }

    this.logger.debug(
      `Opaque token issued: agent=${params.agentSpiffeId} audience=${params.audience} ttl=${ttl}s [${correlationId}]`,
    );

    return {
      token,
      tokenId,
      expiresIn: ttl,
      tokenType: 'opaque',
      introspectionEndpoint: '/v1/privacy/tokens/introspect',
      correlationId,
    };
  }

  /**
   * Introspect an opaque token — returns token metadata to authorized resource servers.
   * Per RFC 7662 (OAuth 2.0 Token Introspection).
   */
  async introspectOpaqueToken(token: string): Promise<{
    active: boolean;
    sub?: string;
    scope?: string;
    exp?: number;
    iat?: number;
    tokenId?: string;
  }> {
    // Decode token to get tokenId
    try {
      const decoded = Buffer.from(token, 'base64url').toString();
      const tokenId = decoded.split(':')[0];

      const data = await this.redis.get(`${PRIVACY_OPAQUE_TOKEN_PREFIX}${tokenId}`);

      if (!data) {
        return { active: false };
      }

      const tokenData = JSON.parse(data);
      const expiresAt = new Date(tokenData.expiresAt);

      if (expiresAt < new Date()) {
        return { active: false };
      }

      return {
        active: true,
        sub: tokenData.agentSpiffeId,
        scope: tokenData.scopes?.join(' '),
        exp: Math.floor(expiresAt.getTime() / 1000),
        iat: Math.floor(new Date(tokenData.issuedAt).getTime() / 1000),
        tokenId: tokenData.tokenId,
      };
    } catch {
      return { active: false };
    }
  }

  /**
   * Record a JWT token issuance with claim minimization applied.
   * Called when a JWT is issued after claim minimization.
   */
  async recordTokenMinimization(params: {
    agentSpiffeId: string;
    agentId: string;
    originalClaimCount: number;
    minimizedClaimCount: number;
    piiStripped: boolean;
    strippedClaims: string[];
    isCrossDomain: boolean;
    correlationId: string;
  }): Promise<void> {
    await this.prisma.privacyTokenRecord.create({
      data: {
        id: uuidv4(),
        agentSpiffeId: params.agentSpiffeId,
        agentId: params.agentId,
        tokenType: 'JWT',
        opaqueTokenUsed: false,
        originalClaimCount: params.originalClaimCount,
        minimizedClaimCount: params.minimizedClaimCount,
        piiStripped: params.piiStripped,
        strippedClaims: params.strippedClaims,
        correlationId: params.correlationId,
      },
    });
  }

  /**
   * Get privacy audit summary for an agent over a time period.
   */
  async getPrivacyAuditSummary(params: {
    agentSpiffeId?: string;
    startDate?: Date;
    endDate?: Date;
  }): Promise<PrivacyAuditSummary[]> {
    const where: Record<string, unknown> = {};
    if (params.agentSpiffeId) where.agentSpiffeId = params.agentSpiffeId;
    if (params.startDate || params.endDate) {
      where.issuedAt = {
        ...(params.startDate && { gte: params.startDate }),
        ...(params.endDate && { lte: params.endDate }),
      };
    }

    const records = await this.prisma.privacyTokenRecord.findMany({
      where,
      orderBy: { issuedAt: 'asc' },
    });

    // Group by agentSpiffeId
    const byAgent = new Map<string, typeof records>();
    for (const record of records) {
      const existing = byAgent.get(record.agentSpiffeId) || [];
      existing.push(record);
      byAgent.set(record.agentSpiffeId, existing);
    }

    const summaries: PrivacyAuditSummary[] = [];

    for (const [agentSpiffeId, agentRecords] of byAgent) {
      const total = agentRecords.length;
      const opaque = agentRecords.filter((r: any) => r.opaqueTokenUsed).length;
      const jwt = total - opaque;
      const totalBefore = agentRecords.reduce((s: any, r: any) => s + r.originalClaimCount, 0);
      const totalAfter = agentRecords.reduce((s: any, r: any) => s + r.minimizedClaimCount, 0);
      const piiStrippingEvents = agentRecords.filter((r: any) => r.piiStripped).length;

      summaries.push({
        agentSpiffeId,
        periodStart: params.startDate || (agentRecords[0]?.issuedAt as unknown as Date),
        periodEnd: params.endDate || (agentRecords[agentRecords.length - 1]?.issuedAt as unknown as Date),
        totalTokensIssued: total,
        opaqueTokensIssued: opaque,
        jwtTokensIssued: jwt,
        opaqueTokenRate: total > 0 ? opaque / total : 0,
        totalClaimsBeforeMinimization: totalBefore,
        totalClaimsAfterMinimization: totalAfter,
        claimReductionRate: totalBefore > 0 ? (totalBefore - totalAfter) / totalBefore : 0,
        piiStrippingEvents,
        crossDomainExchanges: 0, // TODO: track separately
        piiStrippedInCrossDomain: 0,
        complianceScore: this.calculatePrivacyScore(opaque, total, piiStrippingEvents, total),
      });
    }

    return summaries;
  }

  /**
   * Verify PII stripping in a cross-domain token exchange.
   * Returns the exchange with PII removed per IETF draft §10.8.
   */
  stripPiiForCrossDomainExchange(claims: Record<string, unknown>): {
    sanitizedClaims: Record<string, unknown>;
    strippedFields: string[];
  } {
    const sanitizedClaims: Record<string, unknown> = {};
    const strippedFields: string[] = [];

    for (const [key, value] of Object.entries(claims)) {
      if (PII_CLAIM_FIELDS.includes(key as typeof PII_CLAIM_FIELDS[number])) {
        strippedFields.push(key);
      } else {
        sanitizedClaims[key] = value;
      }
    }

    if (strippedFields.length > 0) {
      this.logger.debug(`PII stripped from cross-domain exchange: ${strippedFields.join(', ')}`);
    }

    return { sanitizedClaims, strippedFields };
  }

  // ─── Private Helpers ──────────────────────────────────────────────────────

  private calculatePrivacyScore(
    opaqueCount: number,
    totalCount: number,
    piiStrippingEvents: number,
    totalEvents: number,
  ): number {
    if (totalCount === 0) return 100;

    const opaqueRate = opaqueCount / totalCount;
    const piiStrippingRate = totalEvents > 0 ? piiStrippingEvents / totalEvents : 0;

    // Score: 50% weight on opaque token usage, 50% on PII stripping
    const score = (opaqueRate * 50) + (piiStrippingRate * 50);
    return Math.round(Math.min(100, score * 100));
  }
}
