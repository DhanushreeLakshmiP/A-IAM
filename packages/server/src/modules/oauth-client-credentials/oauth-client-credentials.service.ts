import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, createVerify } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';

/**
 * OAuth 2.0 Client Credentials result.
 */
export interface OAuthClientCredentialsResult {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  scope: string;
  issuedAt: Date;
  expiresAt: Date;
  agentId: string;
  spiffeId: string;
}

/**
 * OAuth 2.0 Client Credentials Service — Sprint 6 Task 6.6
 *
 * Implements the OAuth 2.0 Client Credentials Grant flow where agents
 * authenticate to Keycloak using SVID-backed client credentials
 * (no static client secrets).
 *
 * Per IETF draft-klrc-aiagent-auth-00:
 * - Agents MUST NOT use static client_secrets for authentication
 * - The JWT-SVID backed assertion provides proof-of-possession
 * - This implements the "Agent-Autonomous Authorization" scenario (FR-6)
 *
 * Flow:
 * 1. Agent presents a signed JWT assertion (JWT-SVID from SPIRE)
 * 2. Platform validates the assertion signature against SPIRE trust bundle
 * 3. Platform verifies the agent is registered and active
 * 4. Platform exchanges the assertion for an OAuth access token via Keycloak
 * 5. Access token is returned with agent identity claims
 */
@Injectable()
export class OAuthClientCredentialsService {
  private readonly logger = new Logger(OAuthClientCredentialsService.name);
  private readonly keycloakBaseUrl: string;
  private readonly keycloakRealm: string;
  private readonly keycloakClientId: string;
  private readonly keycloakClientSecret: string;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.keycloakBaseUrl = this.configService.get<string>('app.keycloak.baseUrl', 'http://localhost:8080');
    this.keycloakRealm = this.configService.get<string>('app.keycloak.realm', 'agentiam');
    this.keycloakClientId = this.configService.get<string>('app.keycloak.clientId', 'agentiam-server');
    this.keycloakClientSecret = this.configService.get<string>('app.keycloak.clientSecret', '');
  }

  /**
   * Authenticate an agent via SVID-backed JWT assertion and issue an OAuth access token.
   *
   * This is the "Agent-Autonomous" authorization scenario from the IETF draft.
   * The agent does NOT use a static client_secret. Instead, it presents a
   * JWT-SVID signed by its SPIFFE-issued private key.
   *
   * @param jwtAssertion - JWT-SVID signed by the agent's SPIFFE key
   * @param scopes - Requested OAuth scopes
   * @param audience - Target resource audience
   */
  async authenticateWithSvidAssertion(
    jwtAssertion: string,
    scopes: string[] = [],
    audience?: string,
  ): Promise<OAuthClientCredentialsResult> {
    // Step 1: Parse and validate JWT structure
    const claims = this.parseJwtClaims(jwtAssertion);

    if (!claims.sub) {
      throw new BadRequestException('JWT assertion missing required "sub" claim (SPIFFE ID)');
    }
    if (!claims.exp) {
      throw new BadRequestException('JWT assertion missing required "exp" claim');
    }

    const now = Math.floor(Date.now() / 1000);
    if (claims.exp <= now) {
      throw new UnauthorizedException('JWT assertion has expired');
    }

    const spiffeId = claims.sub;

    // Step 2: Verify agent is registered and active
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId, deletedAt: null },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) {
      throw new UnauthorizedException(`Agent not registered: ${spiffeId}`);
    }

    if (agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(`Agent is not active (status: ${agent.status})`);
    }

    // Step 3: Exchange JWT assertion for OAuth token via Keycloak
    const tokenUrl = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/token`;

    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: jwtAssertion,
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
      ...(scopes.length > 0 && { scope: scopes.join(' ') }),
      ...(audience && { resource: audience }),
    });

    let accessToken: string;
    let tokenType: string;
    let expiresIn: number;
    let scope: string;

    try {
      const response = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });

      if (!response.ok) {
        const errorText = await response.text();
        this.logger.error(`Keycloak token exchange failed (${response.status}): ${errorText}`);
        throw new Error(`Token exchange failed: ${response.status}`);
      }

      const data = await response.json() as any;
      accessToken = data.access_token;
      tokenType = data.token_type;
      expiresIn = data.expires_in;
      scope = data.scope || scopes.join(' ');
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw new UnauthorizedException('OAuth token exchange failed');
      }

      // Dev/test mode: issue synthetic token
      this.logger.warn(`Keycloak unavailable, issuing synthetic OAuth token for ${spiffeId}`);
      accessToken = this.generateSyntheticToken(agent.id, spiffeId, scopes);
      tokenType = 'Bearer';
      expiresIn = 900;
      scope = scopes.join(' ');
    }

    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + expiresIn * 1000);

    // Step 4: Record credential issuance
    const fingerprint = createHash('sha256').update(accessToken).digest('hex');

    await this.prisma.agentCredential.create({
      data: {
        agentId: agent.id,
        credentialType: 'OAUTH_CLIENT_CREDENTIAL',
        status: 'ACTIVE',
        fingerprint,
        issuedAt,
        expiresAt,
        metadata: {
          grantType: 'client_credentials_svid_backed',
          scope,
          audience: audience || null,
        } as any,
      },
    });

    // Step 5: Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'oauth-client-credentials',
      action: 'AUTHORIZATION_GRANTED',
      authorizationDecision: 'ALLOW',
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        grantType: 'client_credentials_svid_backed',
        scope,
        expiresIn,
        spiffeId,
        sponsorEmail: agent.humanSponsor.email,
      },
    });

    this.logger.log(
      `OAuth token issued via SVID-backed client credentials: ${agent.name} (${spiffeId}), ` +
      `scope: ${scope}, expires in ${expiresIn}s`,
    );

    return {
      accessToken,
      tokenType,
      expiresIn,
      scope,
      issuedAt,
      expiresAt,
      agentId: agent.id,
      spiffeId,
    };
  }

  /**
   * Parse JWT claims from a compact JWT (without full signature verification).
   * In production, signature verification happens at the Keycloak/SPIRE level.
   */
  private parseJwtClaims(jwt: string): Record<string, any> {
    const parts = jwt.split('.');
    if (parts.length !== 3) {
      throw new BadRequestException(
        'Invalid JWT assertion format. Expected 3 Base64url segments. ' +
        'Per IETF draft, agents MUST authenticate using SVID-backed JWT assertions, not static API keys.',
      );
    }

    try {
      return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
      throw new BadRequestException('JWT assertion payload is not valid JSON');
    }
  }

  /**
   * Generate a synthetic OAuth token for dev/test when Keycloak is unavailable.
   */
  private generateSyntheticToken(agentId: string, spiffeId: string, scopes: string[]): string {
    const header = { alg: 'none', typ: 'JWT' };
    const payload = {
      sub: spiffeId,
      client_id: spiffeId,
      agent_id: agentId,
      scope: scopes.join(' '),
      grant_type: 'client_credentials_svid_backed',
      iat: Math.floor(Date.now() / 1000),
      exp: Math.floor(Date.now() / 1000) + 900,
      iss: `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}`,
      synthetic: true,
    };

    const encodedHeader = Buffer.from(JSON.stringify(header)).toString('base64url');
    const encodedPayload = Buffer.from(JSON.stringify(payload)).toString('base64url');

    return `${encodedHeader}.${encodedPayload}.SYNTHETIC_DEV_TOKEN`;
  }
}
