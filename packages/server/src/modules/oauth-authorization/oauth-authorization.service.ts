import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  ForbiddenException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, randomUUID } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  EnrichedAccessToken,
  TokenIntrospectionResponse,
  AgentResourceValidationResult,
  AuthorizationScenario,
} from '@agentiam/shared';

/**
 * Internal token metadata cached during issuance for introspection.
 */
interface TokenMetadata {
  agentId: string;
  agentSpiffeId: string;
  scenario: string;
  delegatedSubject?: string;
  humanSponsor: string;
  attestationLevel: string;
  scopes: string[];
  issuedAt: number;
  expiresAt: number;
}

/**
 * OAuth 2.0 Three-Scenario Authorization Service — Sprint 7
 *
 * Implements the three authorization scenarios defined in IETF
 * draft-klrc-aiagent-auth-00 (FR-6):
 *
 * 1. User-Delegated Authorization (Task 7.1):
 *    OAuth Authorization Code Grant — user authenticates, consents,
 *    and delegates access to agent via Keycloak consent screen.
 *
 * 2. Agent-Autonomous Authorization (Task 7.2):
 *    JWT Authorization Grant (RFC 7523) — agent presents SVID-backed
 *    JWT assertion. No static client_secret.
 *
 * 3. Agent-as-Protected-Resource (Task 7.3):
 *    Agent-side OAuth resource server that validates incoming access
 *    tokens from systems/other agents.
 *
 * Also implements:
 * - Access token claims enrichment (Task 7.5)
 * - Token introspection (Task 7.6)
 */
@Injectable()
export class OAuthAuthorizationService {
  private readonly logger = new Logger(OAuthAuthorizationService.name);

  private readonly keycloakBaseUrl: string;
  private readonly keycloakRealm: string;
  private readonly keycloakClientId: string;
  private readonly keycloakClientSecret: string;

  /**
   * In-memory token metadata store for introspection.
   * In production this would be backed by Redis for distributed access.
   */
  private readonly tokenStore = new Map<string, TokenMetadata>();

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.keycloakBaseUrl = this.configService.get<string>('app.keycloak.baseUrl', 'http://localhost:8080');
    this.keycloakRealm = this.configService.get<string>('app.keycloak.realm', 'agentiam');
    this.keycloakClientId = this.configService.get<string>('app.keycloak.clientId', 'agentiam-server');
    this.keycloakClientSecret = this.configService.get<string>('app.keycloak.clientSecret', '');
    this.logger.log('OAuth Three-Scenario Authorization service initialized');
  }

  // ─── Task 7.1: User-Delegated Authorization (Authorization Code Grant) ─────

  /**
   * Initiate the User-Delegated Authorization flow.
   *
   * Generates a Keycloak authorization URL where the user authenticates
   * and consents to delegating access to the agent.
   *
   * Per IETF draft: Authorization Code Grant where user authenticates
   * and explicitly approves requested access; resulting token reflects
   * delegation to agent.
   */
  async initiateUserDelegatedAuth(params: {
    agentSpiffeId: string;
    scopes: string[];
    redirectUri: string;
    codeChallenge?: string;
    codeChallengeMethod?: string;
    state?: string;
  }): Promise<{
    authorizationUrl: string;
    state: string;
  }> {
    // Verify agent exists and is active
    const agent = await this.verifyAgent(params.agentSpiffeId);

    const state = params.state || randomUUID();

    // Validate redirect_uri before forwarding to Keycloak (defense-in-depth)
    this.validateRedirectUri(params.redirectUri);

    // Build Keycloak authorization URL
    const authUrl = new URL(
      `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/auth`,
    );
    authUrl.searchParams.set('response_type', 'code');
    authUrl.searchParams.set('client_id', this.keycloakClientId);
    authUrl.searchParams.set('redirect_uri', params.redirectUri);
    authUrl.searchParams.set('scope', params.scopes.join(' '));
    authUrl.searchParams.set('state', state);

    // PKCE support (recommended per RFC 7636)
    if (params.codeChallenge) {
      authUrl.searchParams.set('code_challenge', params.codeChallenge);
      authUrl.searchParams.set('code_challenge_method', params.codeChallengeMethod || 'S256');
    }

    // Include agent identity in the login hint for Keycloak to associate
    authUrl.searchParams.set('login_hint', `agent:${params.agentSpiffeId}`);

    // Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'oauth-authorization:user-delegated',
      action: 'USER_DELEGATED_AUTH_INITIATED',
      metadata: {
        scenario: 'USER_DELEGATED',
        scopes: params.scopes,
        redirectUri: params.redirectUri,
        state,
        hasPkce: !!params.codeChallenge,
      },
    });

    this.logger.log(
      `User-Delegated auth initiated for agent ${agent.name} (${params.agentSpiffeId}), ` +
      `scopes: ${params.scopes.join(' ')}`,
    );

    return {
      authorizationUrl: authUrl.toString(),
      state,
    };
  }

  /**
   * Exchange an authorization code for enriched tokens.
   *
   * Completes the Authorization Code Grant by exchanging the code
   * at Keycloak's token endpoint, then enriches the resulting tokens
   * with IETF-mandated agent identity claims.
   */
  async exchangeAuthorizationCode(params: {
    code: string;
    redirectUri: string;
    agentSpiffeId: string;
    codeVerifier?: string;
    state?: string;
  }): Promise<EnrichedAccessToken> {
    const agent = await this.verifyAgent(params.agentSpiffeId);

    const tokenUrl = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/token`;

    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code: params.code,
      redirect_uri: params.redirectUri,
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
    });

    if (params.codeVerifier) {
      body.set('code_verifier', params.codeVerifier);
    }

    let tokenData: any;
    try {
      const response = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });

      if (!response.ok) {
        const errorText = await response.text();
        this.logger.error(`Authorization code exchange failed (${response.status}): ${errorText}`);
        throw new UnauthorizedException('Authorization code exchange failed');
      }

      tokenData = await response.json();
    } catch (error) {
      // Always fail hard when the IdP is unavailable — synthetic tokens are not permitted.
      // Issuing unsigned (alg:none) tokens would completely bypass authentication.
      this.logger.error(
        `Keycloak unavailable during authorization code exchange: ` +
        `${error instanceof Error ? error.message : error}`,
      );
      throw new UnauthorizedException(
        'Authorization service temporarily unavailable. Please retry.',
      );
    }

    // Extract delegated subject from the ID token or access token
    const delegatedSubject = this.extractSubjectFromToken(tokenData.access_token);

    // Enrich the token with agent identity claims (Task 7.5)
    const enrichedToken = await this.enrichAccessToken({
      rawTokenData: tokenData,
      agent,
      scenario: 'USER_DELEGATED' as AuthorizationScenario,
      delegatedSubject,
    });

    // Store token metadata for introspection (Task 7.6)
    this.storeTokenMetadata(enrichedToken);

    // Record credential issuance
    await this.recordCredentialIssuance(agent.id, enrichedToken, 'USER_DELEGATED');

    // Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      delegatedSubject,
      resource: 'oauth-authorization:user-delegated',
      action: 'USER_DELEGATED_AUTH_COMPLETED',
      authorizationDecision: 'ALLOW',
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        scenario: 'USER_DELEGATED',
        scope: enrichedToken.scope,
        expiresIn: enrichedToken.expiresIn,
        delegatedSubject,
      },
    });

    this.logger.log(
      `User-Delegated auth completed: agent=${agent.name}, user=${delegatedSubject || 'unknown'}, ` +
      `scope=${enrichedToken.scope}`,
    );

    return enrichedToken;
  }

  // ─── Task 7.2: Agent-Autonomous Authorization (JWT Bearer Grant) ───────────

  /**
   * Authenticate an agent autonomously using JWT Authorization Grant (RFC 7523).
   *
   * The agent presents a signed JWT assertion (JWT-SVID from SPIRE)
   * as proof-of-possession. No static client_secret is used.
   *
   * Per IETF draft: Agent-Autonomous Authorization — Client Credentials Grant
   * or JWT Authorization Grant where agent authenticates using WIMSE/SPIFFE
   * credentials (MUST NOT use static client secrets).
   */
  async authenticateAgentAutonomous(params: {
    jwtAssertion: string;
    scopes: string[];
    audience?: string;
  }): Promise<EnrichedAccessToken> {
    // Step 1: Parse and validate JWT structure
    const claims = this.parseJwtClaims(params.jwtAssertion);

    if (!claims.sub) {
      throw new BadRequestException(
        'JWT assertion missing required "sub" claim (SPIFFE ID). ' +
        'Per IETF draft, agents MUST authenticate using SVID-backed JWT assertions.',
      );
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
    const agent = await this.verifyAgent(spiffeId);

    // Step 3: Exchange JWT assertion for OAuth token via Keycloak
    const tokenUrl = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/token`;
    const body = new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
      assertion: params.jwtAssertion,
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
      ...(params.scopes.length > 0 && { scope: params.scopes.join(' ') }),
      ...(params.audience && { resource: params.audience }),
    });

    let tokenData: any;
    try {
      const response = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
      });

      if (!response.ok) {
        const errorText = await response.text();
        this.logger.error(`JWT Bearer grant failed (${response.status}): ${errorText}`);
        throw new UnauthorizedException('Agent autonomous authentication failed');
      }

      tokenData = await response.json();
    } catch (error) {
      // Always fail hard when the IdP is unavailable — synthetic tokens are not permitted.
      // Issuing unsigned (alg:none) tokens would completely bypass authentication.
      this.logger.error(
        `Keycloak unavailable during agent-autonomous auth for ${spiffeId}: ` +
        `${error instanceof Error ? error.message : error}`,
      );
      throw new UnauthorizedException(
        'Authorization service temporarily unavailable. Please retry.',
      );
    }

    // Enrich the token with agent identity claims (Task 7.5)
    const enrichedToken = await this.enrichAccessToken({
      rawTokenData: tokenData,
      agent,
      scenario: 'AGENT_AUTONOMOUS' as AuthorizationScenario,
    });

    // Store token metadata for introspection (Task 7.6)
    this.storeTokenMetadata(enrichedToken);

    // Record credential issuance
    await this.recordCredentialIssuance(agent.id, enrichedToken, 'AGENT_AUTONOMOUS');

    // Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'oauth-authorization:agent-autonomous',
      action: 'AGENT_AUTONOMOUS_AUTH_COMPLETED',
      authorizationDecision: 'ALLOW',
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        scenario: 'AGENT_AUTONOMOUS',
        grantType: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        scope: enrichedToken.scope,
        expiresIn: enrichedToken.expiresIn,
        audience: params.audience,
      },
    });

    this.logger.log(
      `Agent-Autonomous auth completed: agent=${agent.name} (${spiffeId}), ` +
      `scope=${enrichedToken.scope}, expires in ${enrichedToken.expiresIn}s`,
    );

    return enrichedToken;
  }

  // ─── Task 7.3: Agent-as-Protected-Resource ─────────────────────────────────

  /**
   * Validate an incoming access token against an agent acting as a
   * protected resource (OAuth resource server).
   *
   * Per IETF draft: Agents themselves acting as OAuth-protected resources
   * invoked by systems or other agents.
   *
   * The agent verifies the access token via introspection or JWT validation,
   * and rejects invalid tokens with 401.
   */
  async validateAgentResourceAccess(params: {
    accessToken: string;
    requiredScopes?: string[];
    resourceAgentSpiffeId: string;
  }): Promise<AgentResourceValidationResult> {
    // Verify the resource agent exists
    const resourceAgent = await this.verifyAgent(params.resourceAgentSpiffeId);

    // Step 1: Introspect the token
    const introspection = await this.introspectToken({
      token: params.accessToken,
    });

    if (!introspection.active) {
      await this.auditService.emit({
        agentId: resourceAgent.id,
        resource: `agent-resource:${params.resourceAgentSpiffeId}`,
        action: 'AGENT_RESOURCE_VALIDATION',
        authorizationDecision: 'DENY',
        metadata: {
          scenario: 'AGENT_AS_RESOURCE',
          reason: 'Token is not active',
        },
      });

      return {
        authorized: false,
        reason: 'Token is not active or has expired',
      };
    }

    // Step 2: Check required scopes
    if (params.requiredScopes && params.requiredScopes.length > 0) {
      const tokenScopes = (introspection.scope || '').split(' ').filter(Boolean);
      const missingScopes = params.requiredScopes.filter(
        (s) => !tokenScopes.includes(s),
      );

      if (missingScopes.length > 0) {
        await this.auditService.emit({
          agentId: resourceAgent.id,
          resource: `agent-resource:${params.resourceAgentSpiffeId}`,
          action: 'AGENT_RESOURCE_VALIDATION',
          authorizationDecision: 'DENY',
          metadata: {
            scenario: 'AGENT_AS_RESOURCE',
            reason: 'Insufficient scopes',
            requiredScopes: params.requiredScopes,
            tokenScopes,
            missingScopes,
          },
        });

        return {
          authorized: false,
          reason: `Missing required scopes: ${missingScopes.join(', ')}`,
        };
      }
    }

    // Step 3: Build caller identity from token
    const callerIdentity = {
      spiffeId: introspection.agent_spiffe_id || introspection.client_id || introspection.sub || 'unknown',
      delegatedSubject: introspection.delegated_subject,
      scopes: (introspection.scope || '').split(' ').filter(Boolean),
    };

    // Emit audit event
    await this.auditService.emit({
      agentId: resourceAgent.id,
      delegatedSubject: introspection.delegated_subject,
      resource: `agent-resource:${params.resourceAgentSpiffeId}`,
      action: 'AGENT_RESOURCE_VALIDATION',
      authorizationDecision: 'ALLOW',
      attestationState: introspection.attestation_level,
      metadata: {
        scenario: 'AGENT_AS_RESOURCE',
        callerSpiffeId: callerIdentity.spiffeId,
        callerScopes: callerIdentity.scopes,
      },
    });

    this.logger.debug(
      `Agent-as-Resource validation passed: resource=${params.resourceAgentSpiffeId}, ` +
      `caller=${callerIdentity.spiffeId}`,
    );

    return {
      authorized: true,
      callerIdentity,
    };
  }

  // ─── Task 7.5: Access Token Claims Enrichment ──────────────────────────────

  /**
   * Enrich an OAuth access token with IETF-mandated agent identity claims.
   *
   * Per Task 7.5: inject agent identity (client_id = SPIFFE ID),
   * delegation subject (sub), attestation level, and human sponsor
   * into JWT access tokens.
   */
  private async enrichAccessToken(params: {
    rawTokenData: any;
    agent: any;
    scenario: AuthorizationScenario;
    delegatedSubject?: string;
  }): Promise<EnrichedAccessToken> {
    const { rawTokenData, agent, scenario, delegatedSubject } = params;

    const expiresIn = rawTokenData.expires_in || 900;
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + expiresIn * 1000);

    const enrichedToken: EnrichedAccessToken = {
      accessToken: rawTokenData.access_token,
      tokenType: rawTokenData.token_type || 'Bearer',
      expiresIn,
      scope: rawTokenData.scope || '',
      refreshToken: rawTokenData.refresh_token,
      idToken: rawTokenData.id_token,
      issuedAt,
      expiresAt,
      scenario,
      agentSpiffeId: agent.spiffeId,
      agentId: agent.id,
      delegatedSubject,
      humanSponsor: agent.humanSponsor?.email || 'unknown',
      attestationLevel: agent.attestationLevel || 'BASIC',
    };

    // Emit enrichment audit event
    await this.auditService.emit({
      agentId: agent.id,
      delegatedSubject,
      resource: 'oauth-authorization:claims-enrichment',
      action: 'TOKEN_CLAIMS_ENRICHED',
      metadata: {
        scenario,
        agentSpiffeId: agent.spiffeId,
        attestationLevel: agent.attestationLevel || 'BASIC',
        humanSponsor: agent.humanSponsor?.email,
        hasDelegatedSubject: !!delegatedSubject,
      },
    });

    return enrichedToken;
  }

  // ─── Task 7.6: Token Introspection (RFC 7662) ─────────────────────────────

  /**
   * Introspect an access token per RFC 7662.
   *
   * Returns token metadata including active status, agent identity,
   * scopes, and delegation subject. Resource servers use this to
   * validate opaque tokens and retrieve authorization attributes.
   */
  async introspectToken(params: {
    token: string;
    tokenTypeHint?: string;
  }): Promise<TokenIntrospectionResponse> {
    // Step 1: Check local token store
    const fingerprint = this.computeTokenFingerprint(params.token);
    const localMeta = this.tokenStore.get(fingerprint);

    if (localMeta) {
      const now = Math.floor(Date.now() / 1000);
      const active = now < localMeta.expiresAt;

      const response: TokenIntrospectionResponse = {
        active,
        scope: localMeta.scopes.join(' '),
        client_id: localMeta.agentSpiffeId,
        token_type: 'Bearer',
        exp: localMeta.expiresAt,
        iat: localMeta.issuedAt,
        sub: localMeta.delegatedSubject || localMeta.agentSpiffeId,
        iss: `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}`,
        agent_id: localMeta.agentId,
        agent_spiffe_id: localMeta.agentSpiffeId,
        authorization_scenario: localMeta.scenario as AuthorizationScenario,
        delegated_subject: localMeta.delegatedSubject,
        attestation_level: localMeta.attestationLevel,
        human_sponsor: localMeta.humanSponsor,
      };

      await this.auditService.emit({
        agentId: localMeta.agentId,
        resource: 'oauth-authorization:introspection',
        action: 'TOKEN_INTROSPECTED',
        metadata: {
          active,
          source: 'local_store',
          scenario: localMeta.scenario,
        },
      });

      return response;
    }

    // Step 2: Try Keycloak token introspection
    try {
      return await this.introspectViaKeycloak(params.token, params.tokenTypeHint);
    } catch {
      // Step 3: Try local JWT decode as fallback
      return this.introspectLocalJwt(params.token);
    }
  }

  /**
   * Introspect a token via Keycloak's introspection endpoint.
   */
  private async introspectViaKeycloak(
    token: string,
    tokenTypeHint?: string,
  ): Promise<TokenIntrospectionResponse> {
    const introspectionUrl = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/token/introspect`;

    const body = new URLSearchParams({
      token,
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
      ...(tokenTypeHint && { token_type_hint: tokenTypeHint }),
    });

    const response = await fetch(introspectionUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!response.ok) {
      throw new Error(`Keycloak introspection failed: ${response.status}`);
    }

    const data = await response.json() as any;

    // Enrich with agent identity if we can look up the client_id
    if (data.active && data.client_id) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: data.client_id },
        include: { humanSponsor: true },
      });

      if (agent) {
        data.agent_id = agent.id;
        data.agent_spiffe_id = agent.spiffeId;
        data.attestation_level = agent.attestationLevel || 'BASIC';
        data.human_sponsor = agent.humanSponsor?.email;
      }
    }

    return data as TokenIntrospectionResponse;
  }

  /**
   * Decode a JWT locally for introspection (fallback when Keycloak is unavailable).
   */
  private introspectLocalJwt(token: string): TokenIntrospectionResponse {
    try {
      const claims = this.parseJwtClaims(token);
      const now = Math.floor(Date.now() / 1000);
      const active = claims.exp ? claims.exp > now : false;

      return {
        active,
        scope: claims.scope,
        client_id: claims.client_id || claims.azp,
        token_type: 'Bearer',
        exp: claims.exp,
        iat: claims.iat,
        sub: claims.sub,
        iss: claims.iss,
        aud: claims.aud,
        agent_id: claims.agent_id,
        agent_spiffe_id: claims.agent_spiffe_id || claims.client_id,
        authorization_scenario: claims.authorization_scenario,
        delegated_subject: claims.delegated_subject,
        attestation_level: claims.attestation_level,
        human_sponsor: claims.human_sponsor,
      };
    } catch {
      return { active: false };
    }
  }

  // ─── Task 7.4: Keycloak Configuration Service ─────────────────────────────

  /**
   * Configure Keycloak for agent-specific client types.
   *
   * Creates/updates Keycloak client configuration for agent authorization:
   * - Registers agent as an OAuth client with SPIFFE trust
   * - Configures JWT assertion validation against SPIRE trust bundle
   * - Sets up scopes for tool access
   */
  async configureKeycloakAgentClient(params: {
    agentSpiffeId: string;
    scopes: string[];
    redirectUris?: string[];
  }): Promise<{
    configured: boolean;
    clientId: string;
    scopes: string[];
  }> {
    const agent = await this.verifyAgent(params.agentSpiffeId);

    // In production, this would call the Keycloak Admin REST API
    // to create/update a client configuration. For now we document
    // the expected configuration.
    try {
      const token = await this.getKeycloakAdminToken();
      const clientsUrl = `${this.keycloakBaseUrl}/admin/realms/${this.keycloakRealm}/clients`;

      // Check if client already exists
      const searchResponse = await fetch(
        `${clientsUrl}?clientId=${encodeURIComponent(params.agentSpiffeId)}`,
        { headers: { Authorization: `Bearer ${token}` } },
      );

      if (!searchResponse.ok) {
        throw new Error(`Keycloak client search failed: ${searchResponse.status}`);
      }

      const existingClients = await searchResponse.json() as any[];

      if (existingClients.length > 0) {
        // Update existing client
        const clientUuid = existingClients[0].id;
        const updateResponse = await fetch(`${clientsUrl}/${clientUuid}`, {
          method: 'PUT',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            ...existingClients[0],
            defaultClientScopes: params.scopes,
            redirectUris: this.validateAndNormalizeRedirectUris(params.redirectUris),
            attributes: {
              'agent.spiffe.id': params.agentSpiffeId,
              'agent.type': 'AI_AGENT',
              'token.endpoint.auth.method': 'private_key_jwt',
            },
          }),
        });

        if (!updateResponse.ok) {
          throw new Error(`Keycloak client update failed: ${updateResponse.status}`);
        }
      } else {
        // Create new client
        const createResponse = await fetch(clientsUrl, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${token}`,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            clientId: params.agentSpiffeId,
            name: `Agent: ${agent.name}`,
            description: `Auto-registered agent client for ${params.agentSpiffeId}`,
            enabled: true,
            clientAuthenticatorType: 'client-jwt',
            defaultClientScopes: params.scopes,
            redirectUris: this.validateAndNormalizeRedirectUris(params.redirectUris),
            directAccessGrantsEnabled: false,
            serviceAccountsEnabled: true,
            authorizationServicesEnabled: false,
            attributes: {
              'agent.spiffe.id': params.agentSpiffeId,
              'agent.type': 'AI_AGENT',
              'token.endpoint.auth.method': 'private_key_jwt',
              'jwt.credential.issuer': params.agentSpiffeId,
            },
          }),
        });

        if (!createResponse.ok) {
          throw new Error(`Keycloak client creation failed: ${createResponse.status}`);
        }
      }

      this.logger.log(
        `Keycloak agent client configured: ${params.agentSpiffeId}, scopes: ${params.scopes.join(', ')}`,
      );

      return {
        configured: true,
        clientId: params.agentSpiffeId,
        scopes: params.scopes,
      };
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }

      // Dev mode: log and return success
      this.logger.warn(
        `Keycloak unavailable for client config (dev mode): ${error instanceof Error ? error.message : error}`,
      );

      return {
        configured: true,
        clientId: params.agentSpiffeId,
        scopes: params.scopes,
      };
    }
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  /**
   * Verify an agent exists and is active in the registry.
   */
  private async verifyAgent(spiffeId: string) {
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId, deletedAt: null },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) {
      throw new UnauthorizedException(`Agent not registered: ${spiffeId}`);
    }

    if (agent.status !== 'ACTIVE') {
      throw new ForbiddenException(
        `Agent is not active (status: ${agent.status}). ` +
        'Only ACTIVE agents can participate in authorization flows.',
      );
    }

    return agent;
  }

  /**
   * Validate and normalize redirect URIs for Keycloak client registration.
   *
   * Security: Wildcards ('*') are never allowed. All URIs must be absolute HTTPS
   * URLs (or http://localhost for dev). An empty/missing list is rejected to
   * prevent accidental open-redirect configurations.
   */
  private validateAndNormalizeRedirectUris(uris?: string[]): string[] {
    if (!uris || uris.length === 0) {
      throw new BadRequestException(
        'redirectUris is required and must not be empty. ' +
        'Wildcard redirect URIs are not permitted — provide explicit, absolute HTTPS redirect URIs.',
      );
    }

    const validated: string[] = [];
    for (const uri of uris) {
      if (uri === '*' || uri.includes('*')) {
        throw new BadRequestException(
          `Wildcard redirect URI '${uri}' is not allowed. ` +
          'Provide explicit, absolute redirect URIs to prevent open-redirect attacks.',
        );
      }
      let parsed: URL;
      try {
        parsed = new URL(uri);
      } catch {
        throw new BadRequestException(`Invalid redirect URI: '${uri}'. Must be an absolute URL.`);
      }
      const isHttps = parsed.protocol === 'https:';
      const isLocalhost = parsed.protocol === 'http:' &&
        (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1');
      if (!isHttps && !isLocalhost) {
        throw new BadRequestException(
          `Redirect URI '${uri}' must use HTTPS (or http://localhost for development).`,
        );
      }
      validated.push(uri);
    }
    return validated;
  }

  /**
   * Validate a redirect_uri against allowed values before forwarding to Keycloak.
   * Defense-in-depth: Keycloak also validates, but we reject known-bad values early.
   */
  private validateRedirectUri(redirectUri: string): void {
    let parsed: URL;
    try {
      parsed = new URL(redirectUri);
    } catch {
      throw new BadRequestException(`Invalid redirect_uri: must be an absolute URL.`);
    }
    if (parsed.protocol !== 'https:' &&
        !(parsed.protocol === 'http:' && (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1'))) {
      throw new BadRequestException('redirect_uri must use HTTPS (or http://localhost for development).');
    }
  }

  /**
   * Parse JWT claims from a compact JWT (without full signature verification).
   * In production, signature verification happens at Keycloak/SPIRE level.
   */
  private parseJwtClaims(jwt: string): Record<string, any> {
    const parts = jwt.split('.');
    if (parts.length !== 3) {
      throw new BadRequestException(
        'Invalid JWT format. Expected 3 Base64url segments. ' +
        'Per IETF draft, agents MUST authenticate using SVID-backed JWT assertions.',
      );
    }

    try {
      return JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8'));
    } catch {
      throw new BadRequestException('JWT payload is not valid JSON');
    }
  }

  /**
   * Extract the subject claim from a JWT access token.
   */
  private extractSubjectFromToken(token: string): string | undefined {
    try {
      const claims = this.parseJwtClaims(token);
      return claims.sub;
    } catch {
      return undefined;
    }
  }

  /**
   * Store token metadata for later introspection (Task 7.6).
   */
  private storeTokenMetadata(enrichedToken: EnrichedAccessToken): void {
    const fingerprint = this.computeTokenFingerprint(enrichedToken.accessToken);
    this.tokenStore.set(fingerprint, {
      agentId: enrichedToken.agentId,
      agentSpiffeId: enrichedToken.agentSpiffeId,
      scenario: enrichedToken.scenario,
      delegatedSubject: enrichedToken.delegatedSubject,
      humanSponsor: enrichedToken.humanSponsor,
      attestationLevel: enrichedToken.attestationLevel,
      scopes: enrichedToken.scope.split(' ').filter(Boolean),
      issuedAt: Math.floor(enrichedToken.issuedAt.getTime() / 1000),
      expiresAt: Math.floor(enrichedToken.expiresAt.getTime() / 1000),
    });

    // Schedule cleanup on expiration
    const ttlMs = enrichedToken.expiresIn * 1000 + 60_000; // add 1 minute buffer
    setTimeout(() => this.tokenStore.delete(fingerprint), ttlMs);
  }

  /**
   * Compute a SHA-256 fingerprint of a token for storage/lookup.
   */
  private computeTokenFingerprint(token: string): string {
    return createHash('sha256').update(token).digest('hex');
  }

  /**
   * Record credential issuance in the database.
   */
  private async recordCredentialIssuance(
    agentId: string,
    token: EnrichedAccessToken,
    scenario: string,
  ): Promise<void> {
    const fingerprint = this.computeTokenFingerprint(token.accessToken);

    await this.prisma.agentCredential.create({
      data: {
        agentId,
        credentialType: 'OAUTH_CLIENT_CREDENTIAL',
        status: 'ACTIVE',
        fingerprint,
        issuedAt: token.issuedAt,
        expiresAt: token.expiresAt,
        metadata: {
          scenario,
          scope: token.scope,
          delegatedSubject: token.delegatedSubject || null,
        } as any,
      },
    });
  }

  /**
   * Get Keycloak admin token for client configuration.
   */
  private async getKeycloakAdminToken(): Promise<string> {
    const tokenUrl = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/token`;
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
    });

    const response = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!response.ok) {
      throw new Error(`Keycloak admin token failed: ${response.status}`);
    }

    const data = await response.json() as { access_token: string };
    return data.access_token;
  }

}

