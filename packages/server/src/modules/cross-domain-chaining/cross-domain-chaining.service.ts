import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import { createHash } from 'crypto';
import * as crypto from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  CrossDomainTokenExchangeRequest,
  CrossDomainTokenExchangeResponse,
  IdentityAssertionGrantRequest,
  IdentityAssertionGrantResponse,
  ForeignAuthorizationServer,
  CrossDomainAuditEntry,
} from '@agentiam/shared';
import {
  CROSS_DOMAIN_GRANT_TYPE,
  CROSS_DOMAIN_TOKEN_DEFAULT_TTL_SECONDS,
} from '@agentiam/shared';

/**
 * Cross-Domain Authorization Chaining Service — Sprint 10, Tasks 10.4–10.6
 *
 * Implements:
 * - Task 10.4: OAuth Identity and Authorization Chaining Across Domains
 *   (draft-ietf-oauth-identity-chaining-08)
 * - Task 10.5: Identity Assertion JWT Authorization Grant (optimized flow)
 * - Task 10.6: Cross-domain audit trail with shared correlation IDs
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-8:
 * "When agents require access to resources protected by different OAuth 2.0
 * authorization servers, the platform SHALL implement OAuth Identity and
 * Authorization Chaining Across Domains."
 */
@Injectable()
export class CrossDomainChainingService {
  private readonly logger = new Logger(CrossDomainChainingService.name);
  private readonly issuer: string;
  private readonly signingKey: string;
  private readonly defaultTtl: number;

  // Registered foreign authorization servers
  private readonly foreignServers: Map<string, ForeignAuthorizationServer> = new Map();

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    const trustDomain = this.configService.get<string>('app.trustDomain', 'agentiam.local');
    this.issuer = `https://${trustDomain}/cross-domain-chaining`;
    this.signingKey = this.configService.get<string>(
      'CROSS_DOMAIN_SIGNING_KEY',
      crypto.randomBytes(64).toString('hex'),
    );
    this.defaultTtl = CROSS_DOMAIN_TOKEN_DEFAULT_TTL_SECONDS;
    this.initializeDefaultForeignServers();
    this.logger.log('Cross-Domain Chaining Service initialized');
  }

  // ─── Task 10.4: OAuth Identity and Authorization Chaining ─────────────────

  /**
   * Exchange an access token from source domain for an access token in target domain.
   *
   * Flow per draft-ietf-oauth-identity-chaining-08:
   * 1. Agent presents access token from AS-A (source domain)
   * 2. Platform generates a JWT authorization grant from the source token
   * 3. Platform sends the JWT grant to AS-B (target domain) token endpoint
   * 4. AS-B validates and issues an access token for the target domain
   * 5. Cross-domain audit entry created with shared correlation ID
   */
  async exchangeTokenCrossDomain(
    request: CrossDomainTokenExchangeRequest,
  ): Promise<CrossDomainTokenExchangeResponse> {
    const correlationId = request.correlationId || uuidv4();

    // Step 1: Validate source access token
    const sourceTokenClaims = this.decodeToken(request.sourceAccessToken);
    if (!sourceTokenClaims) {
      await this.emitCrossDomainAudit({
        correlationId,
        sourceDomain: request.sourceDomain,
        targetDomain: request.targetDomain,
        agentSpiffeId: request.agentSpiffeId,
        action: 'CROSS_DOMAIN_TOKEN_EXCHANGE_FAILED',
        resource: request.audience,
        decision: 'DENY',
        metadata: { reason: 'Invalid or expired source access token' },
      });
      throw new UnauthorizedException('Invalid or expired source access token');
    }

    // Step 2: Verify agent exists
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: request.agentSpiffeId, deletedAt: null },
      include: { humanSponsor: true },
    });

    if (!agent || agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        `Agent not found or not active: ${request.agentSpiffeId}`,
      );
    }

    // Step 3: Verify target domain is registered
    const foreignServer = this.foreignServers.get(request.targetDomain);
    if (!foreignServer || !foreignServer.active) {
      throw new BadRequestException(
        `Target domain not registered or inactive: ${request.targetDomain}`,
      );
    }

    // Step 4: Generate JWT authorization grant for the target domain
    const jwtGrant = this.generateJwtAuthorizationGrant({
      subject: sourceTokenClaims.sub || request.agentSpiffeId,
      agentSpiffeId: request.agentSpiffeId,
      sourceDomain: request.sourceDomain,
      targetAudience: foreignServer.issuer,
      scopes: request.requestedScopes,
      sourceTokenScopes: (sourceTokenClaims.scope || '').split(' ').filter(Boolean),
      correlationId,
      humanSponsor: agent.humanSponsor?.email,
    });

    // Step 5: Exchange JWT grant at the foreign authorization server
    let targetToken: {
      access_token: string;
      token_type: string;
      expires_in: number;
      scope?: string;
    };

    try {
      targetToken = await this.exchangeJwtGrantAtForeignServer(
        foreignServer,
        jwtGrant,
        request.requestedScopes,
        request.audience,
      );
    } catch (error) {
      // Dev/test fallback
      if (process.env.NODE_ENV === 'production') {
        await this.emitCrossDomainAudit({
          correlationId,
          sourceDomain: request.sourceDomain,
          targetDomain: request.targetDomain,
          agentSpiffeId: request.agentSpiffeId,
          action: 'CROSS_DOMAIN_TOKEN_EXCHANGE_FAILED',
          resource: request.audience,
          decision: 'DENY',
          metadata: { reason: error instanceof Error ? error.message : 'Exchange failed' },
        });
        throw error;
      }
      this.logger.warn(
        `Foreign AS unavailable (dev mode — synthetic token): ${error instanceof Error ? error.message : error}`,
      );
      targetToken = this.syntheticForeignToken(request.requestedScopes, request.audience);
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + targetToken.expires_in * 1000);
    const sourceTokenFingerprint = createHash('sha256').update(request.sourceAccessToken).digest('hex');
    const targetTokenFingerprint = createHash('sha256').update(targetToken.access_token).digest('hex');

    // Step 6: Record the cross-domain exchange in the database
    await this.prisma.crossDomainExchange.create({
      data: {
        agentSpiffeId: request.agentSpiffeId,
        sourceDomain: request.sourceDomain,
        targetDomain: request.targetDomain,
        grantedScopes: (targetToken.scope || request.requestedScopes.join(' ')).split(' ').filter(Boolean),
        correlationId,
        sourceTokenFingerprint,
        targetTokenFingerprint,
        exchangeType: 'TOKEN_EXCHANGE',
        isActive: true,
        expiresAt,
      },
    });

    // Step 7: Emit cross-domain audit events (Task 10.6)
    await this.emitCrossDomainAudit({
      correlationId,
      sourceDomain: request.sourceDomain,
      targetDomain: request.targetDomain,
      agentSpiffeId: request.agentSpiffeId,
      delegatedSubject: sourceTokenClaims.sub !== request.agentSpiffeId ? sourceTokenClaims.sub : undefined,
      action: 'CROSS_DOMAIN_TOKEN_EXCHANGE',
      resource: request.audience,
      decision: 'ALLOW',
      sourceTokenFingerprint,
      targetTokenFingerprint,
      metadata: {
        grantedScopes: targetToken.scope || request.requestedScopes.join(' '),
        expiresIn: targetToken.expires_in,
        foreignServerId: foreignServer.id,
      },
    });

    this.logger.log(
      `Cross-domain token exchange: ${request.sourceDomain} → ${request.targetDomain}, ` +
      `agent=${agent.name}, correlation=${correlationId}`,
    );

    return {
      accessToken: targetToken.access_token,
      tokenType: targetToken.token_type,
      expiresIn: targetToken.expires_in,
      scope: targetToken.scope || request.requestedScopes.join(' '),
      issuedAt: now,
      expiresAt,
      sourceDomain: request.sourceDomain,
      targetDomain: request.targetDomain,
      agentSpiffeId: request.agentSpiffeId,
      correlationId,
      jwtAuthorizationGrant: jwtGrant,
    };
  }

  // ─── Task 10.5: Identity Assertion JWT Authorization Grant ────────────────

  /**
   * Optimized cross-domain flow using OIDC ID Token.
   *
   * When a trusted IdP's ID Token is available, this flow skips
   * user re-authentication. The ID Token is used directly as an
   * assertion to obtain an access token from the target domain AS.
   */
  async identityAssertionGrant(
    request: IdentityAssertionGrantRequest,
  ): Promise<IdentityAssertionGrantResponse> {
    const correlationId = request.correlationId || uuidv4();

    // Step 1: Decode and validate the ID Token
    const idTokenClaims = this.decodeToken(request.idToken);
    if (!idTokenClaims) {
      await this.emitCrossDomainAudit({
        correlationId,
        sourceDomain: request.idpIssuer,
        targetDomain: request.targetDomain,
        agentSpiffeId: request.agentSpiffeId,
        action: 'IDENTITY_ASSERTION_GRANT_FAILED',
        resource: request.audience,
        decision: 'DENY',
        metadata: { reason: 'Invalid or expired ID Token' },
      });
      throw new UnauthorizedException('Invalid or expired ID Token');
    }

    // Step 2: Verify the IdP issuer matches
    if (idTokenClaims.iss && idTokenClaims.iss !== request.idpIssuer) {
      throw new BadRequestException(
        `ID Token issuer mismatch: expected ${request.idpIssuer}, got ${idTokenClaims.iss}`,
      );
    }

    // Step 3: Verify target domain is registered and trusts this IdP
    const foreignServer = this.foreignServers.get(request.targetDomain);
    if (!foreignServer || !foreignServer.active) {
      throw new BadRequestException(
        `Target domain not registered or inactive: ${request.targetDomain}`,
      );
    }

    if (!foreignServer.trustedForIdentityAssertion) {
      throw new BadRequestException(
        `Target domain does not support identity assertion grants: ${request.targetDomain}`,
      );
    }

    // Step 4: Verify agent exists
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: request.agentSpiffeId, deletedAt: null },
      include: { humanSponsor: true },
    });

    if (!agent || agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        `Agent not found or not active: ${request.agentSpiffeId}`,
      );
    }

    // Step 5: Exchange ID Token assertion at the foreign server
    let targetToken: {
      access_token: string;
      token_type: string;
      expires_in: number;
      scope?: string;
    };

    try {
      targetToken = await this.exchangeIdTokenAssertionAtForeignServer(
        foreignServer,
        request.idToken,
        request.requestedScopes,
        request.audience,
      );
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        await this.emitCrossDomainAudit({
          correlationId,
          sourceDomain: request.idpIssuer,
          targetDomain: request.targetDomain,
          agentSpiffeId: request.agentSpiffeId,
          action: 'IDENTITY_ASSERTION_GRANT_FAILED',
          resource: request.audience,
          decision: 'DENY',
          metadata: { reason: error instanceof Error ? error.message : 'Assertion failed' },
        });
        throw error;
      }
      this.logger.warn(
        `Foreign AS unavailable for identity assertion (dev mode — synthetic token): ${error instanceof Error ? error.message : error}`,
      );
      targetToken = this.syntheticForeignToken(request.requestedScopes, request.audience);
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + targetToken.expires_in * 1000);
    const targetTokenFingerprint = createHash('sha256').update(targetToken.access_token).digest('hex');

    // Step 6: Record the exchange
    await this.prisma.crossDomainExchange.create({
      data: {
        agentSpiffeId: request.agentSpiffeId,
        sourceDomain: request.idpIssuer,
        targetDomain: request.targetDomain,
        grantedScopes: (targetToken.scope || request.requestedScopes.join(' ')).split(' ').filter(Boolean),
        correlationId,
        sourceTokenFingerprint: createHash('sha256').update(request.idToken).digest('hex'),
        targetTokenFingerprint,
        exchangeType: 'IDENTITY_ASSERTION',
        isActive: true,
        expiresAt,
      },
    });

    // Step 7: Emit audit (Task 10.6)
    await this.emitCrossDomainAudit({
      correlationId,
      sourceDomain: request.idpIssuer,
      targetDomain: request.targetDomain,
      agentSpiffeId: request.agentSpiffeId,
      delegatedSubject: idTokenClaims.sub,
      action: 'IDENTITY_ASSERTION_GRANT',
      resource: request.audience,
      decision: 'ALLOW',
      targetTokenFingerprint,
      metadata: {
        idpIssuer: request.idpIssuer,
        grantedScopes: targetToken.scope || request.requestedScopes.join(' '),
        expiresIn: targetToken.expires_in,
        skipReAuth: true,
      },
    });

    this.logger.log(
      `Identity assertion grant: ${request.idpIssuer} → ${request.targetDomain}, ` +
      `agent=${agent.name}, correlation=${correlationId}`,
    );

    return {
      accessToken: targetToken.access_token,
      tokenType: targetToken.token_type,
      expiresIn: targetToken.expires_in,
      scope: targetToken.scope || request.requestedScopes.join(' '),
      issuedAt: now,
      expiresAt,
      idpIssuer: request.idpIssuer,
      targetDomain: request.targetDomain,
      agentSpiffeId: request.agentSpiffeId,
      correlationId,
    };
  }

  // ─── Task 10.6: Cross-Domain Audit Trail ──────────────────────────────────

  /**
   * Query cross-domain exchange history.
   *
   * Audit entries from domain A and domain B are linkable via shared correlation ID.
   */
  async queryCrossDomainExchanges(params: {
    agentSpiffeId?: string;
    sourceDomain?: string;
    targetDomain?: string;
    correlationId?: string;
    activeOnly?: boolean;
    limit?: number;
    offset?: number;
  }) {
    const where: any = {};
    if (params.agentSpiffeId) where.agentSpiffeId = params.agentSpiffeId;
    if (params.sourceDomain) where.sourceDomain = params.sourceDomain;
    if (params.targetDomain) where.targetDomain = params.targetDomain;
    if (params.correlationId) where.correlationId = params.correlationId;
    if (params.activeOnly !== false) {
      where.isActive = true;
      where.expiresAt = { gt: new Date() };
    }

    const [exchanges, total] = await Promise.all([
      this.prisma.crossDomainExchange.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        take: params.limit || 20,
        skip: params.offset || 0,
      }),
      this.prisma.crossDomainExchange.count({ where }),
    ]);

    return { exchanges, total, limit: params.limit || 20, offset: params.offset || 0 };
  }

  /**
   * Get a cross-domain audit trail by correlation ID.
   *
   * Returns all audit events and exchange records linked by the same
   * correlation ID, enabling reconstruction of the full cross-domain flow.
   */
  async getCrossDomainAuditTrail(correlationId: string) {
    const [auditEvents, exchanges] = await Promise.all([
      this.auditService.getByCorrelationId(correlationId),
      this.prisma.crossDomainExchange.findMany({
        where: { correlationId },
        orderBy: { createdAt: 'asc' },
      }),
    ]);

    return {
      correlationId,
      auditEvents,
      exchanges,
      eventCount: auditEvents.length,
      exchangeCount: exchanges.length,
      domains: [...new Set(exchanges.flatMap((e: any) => [e.sourceDomain, e.targetDomain]))],
    };
  }

  // ─── Foreign Authorization Server Management ──────────────────────────────

  /**
   * Register a foreign authorization server.
   */
  registerForeignServer(server: ForeignAuthorizationServer): void {
    this.foreignServers.set(server.domain, server);
    this.logger.log(
      `Foreign AS registered: ${server.domain} (${server.name}) → ${server.tokenEndpoint}`,
    );
  }

  /**
   * Remove a foreign authorization server.
   */
  removeForeignServer(domain: string): boolean {
    const deleted = this.foreignServers.delete(domain);
    if (deleted) {
      this.logger.log(`Foreign AS removed: ${domain}`);
    }
    return deleted;
  }

  /**
   * List all registered foreign authorization servers.
   */
  listForeignServers(): ForeignAuthorizationServer[] {
    return Array.from(this.foreignServers.values());
  }

  /**
   * Get a specific foreign authorization server.
   */
  getForeignServer(domain: string): ForeignAuthorizationServer | undefined {
    return this.foreignServers.get(domain);
  }

  // ─── Private helpers ─────────────────────────────────────────────────────

  /**
   * Generate a JWT authorization grant for cross-domain exchange.
   */
  private generateJwtAuthorizationGrant(params: {
    subject: string;
    agentSpiffeId: string;
    sourceDomain: string;
    targetAudience: string;
    scopes: string[];
    sourceTokenScopes: string[];
    correlationId: string;
    humanSponsor?: string;
  }): string {
    const now = Math.floor(Date.now() / 1000);
    const exp = now + 60; // JWT grant is very short-lived (60 seconds)

    // Scope attenuation: requested scopes must be subset of source
    const effectiveScopes = params.sourceTokenScopes.length > 0
      ? params.scopes.filter((s) => params.sourceTokenScopes.includes(s))
      : params.scopes;

    const claims = {
      iss: this.issuer,
      sub: params.subject,
      aud: params.targetAudience,
      exp,
      iat: now,
      jti: uuidv4(),
      scope: effectiveScopes.join(' '),
      agent_spiffe_id: params.agentSpiffeId,
      source_domain: params.sourceDomain,
      correlation_id: params.correlationId,
      human_sponsor: params.humanSponsor,
      grant_type: CROSS_DOMAIN_GRANT_TYPE,
    };

    return this.signToken(claims);
  }

  /**
   * Exchange a JWT authorization grant at a foreign authorization server.
   */
  private async exchangeJwtGrantAtForeignServer(
    server: ForeignAuthorizationServer,
    jwtGrant: string,
    requestedScopes: string[],
    audience: string,
  ): Promise<{ access_token: string; token_type: string; expires_in: number; scope?: string }> {
    const body = new URLSearchParams({
      grant_type: CROSS_DOMAIN_GRANT_TYPE,
      assertion: jwtGrant,
      client_id: server.clientId,
      ...(server.clientSecret && { client_secret: server.clientSecret }),
      scope: requestedScopes.join(' '),
      audience,
    });

    const response = await fetch(server.tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!response.ok) {
      const errorText = await response.text();
      this.logger.error(
        `Foreign AS token exchange failed (${server.domain}, ${response.status}): ${errorText}`,
      );
      throw new Error(`Cross-domain token exchange failed at ${server.domain}: ${response.status}`);
    }

    return (await response.json()) as {
      access_token: string;
      token_type: string;
      expires_in: number;
      scope?: string;
    };
  }

  /**
   * Exchange an ID Token assertion at a foreign authorization server (Task 10.5).
   */
  private async exchangeIdTokenAssertionAtForeignServer(
    server: ForeignAuthorizationServer,
    idToken: string,
    requestedScopes: string[],
    audience: string,
  ): Promise<{ access_token: string; token_type: string; expires_in: number; scope?: string }> {
    const body = new URLSearchParams({
      grant_type: CROSS_DOMAIN_GRANT_TYPE,
      assertion: idToken,
      client_id: server.clientId,
      ...(server.clientSecret && { client_secret: server.clientSecret }),
      scope: requestedScopes.join(' '),
      audience,
    });

    const response = await fetch(server.tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!response.ok) {
      const errorText = await response.text();
      this.logger.error(
        `Foreign AS identity assertion failed (${server.domain}, ${response.status}): ${errorText}`,
      );
      throw new Error(`Identity assertion grant failed at ${server.domain}: ${response.status}`);
    }

    return (await response.json()) as {
      access_token: string;
      token_type: string;
      expires_in: number;
      scope?: string;
    };
  }

  /**
   * Emit a cross-domain audit event (Task 10.6).
   *
   * Creates audit entries that span domain boundaries with shared correlation IDs.
   */
  private async emitCrossDomainAudit(params: {
    correlationId: string;
    sourceDomain: string;
    targetDomain: string;
    agentSpiffeId: string;
    delegatedSubject?: string;
    action: string;
    resource: string;
    decision: string;
    sourceTokenFingerprint?: string;
    targetTokenFingerprint?: string;
    metadata?: Record<string, unknown>;
  }): Promise<void> {
    // Emit the main audit event
    await this.auditService.emit({
      agentId: params.agentSpiffeId,
      delegatedSubject: params.delegatedSubject,
      resource: `cross-domain:${params.sourceDomain}→${params.targetDomain}:${params.resource}`,
      action: params.action,
      authorizationDecision: params.decision as any,
      correlationId: params.correlationId,
      metadata: {
        ...params.metadata,
        sourceDomain: params.sourceDomain,
        targetDomain: params.targetDomain,
        sourceTokenFingerprint: params.sourceTokenFingerprint,
        targetTokenFingerprint: params.targetTokenFingerprint,
        crossDomainExchange: true,
      },
    });

    // Emit a CROSS_DOMAIN_AUDIT_LINKED event for linkage tracking
    if (params.decision === 'ALLOW') {
      await this.auditService.emit({
        agentId: params.agentSpiffeId,
        delegatedSubject: params.delegatedSubject,
        resource: `cross-domain-link:${params.correlationId}`,
        action: 'CROSS_DOMAIN_AUDIT_LINKED',
        correlationId: params.correlationId,
        metadata: {
          sourceDomain: params.sourceDomain,
          targetDomain: params.targetDomain,
          sourceTokenFingerprint: params.sourceTokenFingerprint,
          targetTokenFingerprint: params.targetTokenFingerprint,
          linkedAction: params.action,
        },
      });
    }
  }

  /**
   * Decode a JWT token (without full verification — for dev/test).
   */
  private decodeToken(token: string): Record<string, any> | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) {
        return { sub: 'opaque-token', scope: '', exp: Math.floor(Date.now() / 1000) + 3600 };
      }
      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));
      if (payload.exp && payload.exp < Math.floor(Date.now() / 1000)) {
        return null;
      }
      return payload;
    } catch {
      return null;
    }
  }

  /**
   * Sign a JWT token.
   */
  private signToken(claims: Record<string, any>): string {
    const header = { alg: 'HS256', typ: 'at+jwt' };
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const signature = crypto
      .createHmac('sha256', this.signingKey)
      .update(`${headerB64}.${payloadB64}`)
      .digest('base64url');
    return `${headerB64}.${payloadB64}.${signature}`;
  }

  /**
   * Generate a synthetic foreign token for dev/test mode.
   */
  private syntheticForeignToken(scopes: string[], audience: string) {
    const now = Math.floor(Date.now() / 1000);
    const expiresIn = this.defaultTtl;
    const payload = {
      sub: 'cross-domain-agent',
      scope: scopes.join(' '),
      aud: audience,
      exp: now + expiresIn,
      iat: now,
      iss: 'synthetic-foreign-as',
    };
    const headerB64 = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    return {
      access_token: `${headerB64}.${payloadB64}.synthetic-foreign`,
      token_type: 'Bearer',
      expires_in: expiresIn,
      scope: scopes.join(' '),
    };
  }

  /**
   * Initialize default foreign authorization servers for development.
   */
  private initializeDefaultForeignServers(): void {
    this.registerForeignServer({
      id: 'partner-domain',
      domain: 'partner.example.com',
      name: 'Partner Domain Authorization Server',
      tokenEndpoint: 'https://auth.partner.example.com/oauth/token',
      jwksEndpoint: 'https://auth.partner.example.com/.well-known/jwks.json',
      issuer: 'https://auth.partner.example.com',
      trustedForIdentityAssertion: true,
      clientId: 'agentiam-cross-domain',
      supportedGrantTypes: [CROSS_DOMAIN_GRANT_TYPE, 'client_credentials'],
      active: true,
    });

    this.registerForeignServer({
      id: 'cloud-provider-domain',
      domain: 'cloud.example.com',
      name: 'Cloud Provider Authorization Server',
      tokenEndpoint: 'https://auth.cloud.example.com/oauth2/token',
      jwksEndpoint: 'https://auth.cloud.example.com/.well-known/jwks.json',
      issuer: 'https://auth.cloud.example.com',
      trustedForIdentityAssertion: false,
      clientId: 'agentiam-cloud-integration',
      supportedGrantTypes: [CROSS_DOMAIN_GRANT_TYPE],
      active: true,
    });
  }
}
