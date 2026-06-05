import { Injectable, Logger, ForbiddenException } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

/**
 * Keycloak user representation returned from the Admin REST API.
 */
export interface KeycloakUser {
  id: string;
  username: string;
  email: string;
  firstName: string;
  lastName: string;
  enabled: boolean;
  attributes?: Record<string, string[]>;
}

/**
 * Keycloak integration service for human sponsor validation.
 *
 * Per IETF draft-klrc-aiagent-auth-00: every agent SHALL be linked to a
 * human sponsor for accountability. This service validates sponsors
 * against the corporate IdP (Keycloak) before agent registration.
 *
 * Sprint 2 Task 2.5: Human Sponsor validation — verify sponsor exists
 * in corporate IdP (Keycloak lookup) before agent registration.
 */
@Injectable()
export class KeycloakService {
  private readonly logger = new Logger(KeycloakService.name);
  private readonly baseUrl: string;
  private readonly realm: string;
  private readonly clientId: string;
  private readonly clientSecret: string;
  private accessToken: string | null = null;
  private tokenExpiresAt = 0;

  constructor(private readonly configService: ConfigService) {
    this.baseUrl = this.configService.get<string>('app.keycloak.baseUrl', 'http://localhost:8080');
    this.realm = this.configService.get<string>('app.keycloak.realm', 'agentiam');
    this.clientId = this.configService.get<string>('app.keycloak.clientId', 'agentiam-server');
    this.clientSecret = this.configService.get<string>('app.keycloak.clientSecret', '');
  }

  /** Timeout for all Keycloak HTTP calls (5 s). */
  private readonly REQUEST_TIMEOUT_MS = 5_000;

  /** RFC 7523 JWT Bearer Token grant type URN. */
  private static readonly JWT_BEARER_GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:jwt-bearer';

  /**
   * Obtain a service account access token from Keycloak using client credentials.
   * Caches the token until 30 s before expiry. Invalidates cache on 401 errors.
   */
  private async getAdminToken(): Promise<string> {
    const now = Date.now();
    if (this.accessToken && now < this.tokenExpiresAt - 30_000) {
      return this.accessToken;
    }

    // Invalidate stale cache before fetching a fresh token
    this.accessToken = null;
    this.tokenExpiresAt = 0;

    const tokenUrl = `${this.baseUrl}/realms/${this.realm}/protocol/openid-connect/token`;
    const body = new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: this.clientId,
      client_secret: this.clientSecret,
    });

    const response = await fetch(tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
      signal: AbortSignal.timeout(this.REQUEST_TIMEOUT_MS),
    });

    if (!response.ok) {
      const errorText = await response.text();
      this.logger.error(`Failed to obtain Keycloak admin token: ${response.status} ${errorText}`);
      throw new Error(`Keycloak authentication failed: ${response.status}`);
    }

    const data = (await response.json()) as { access_token: string; expires_in: number };
    this.accessToken = data.access_token;
    this.tokenExpiresAt = now + data.expires_in * 1000;

    this.logger.debug('Keycloak admin token obtained');
    return this.accessToken!;
  }

  /**
   * Execute a Keycloak admin API request, retrying once on 401 by forcing a
   * token refresh (handles the case where the cached token was revoked).
   */
  private async keycloakRequest(url: string, retried = false): Promise<Response> {
    const token = await this.getAdminToken();
    const response = await fetch(url, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(this.REQUEST_TIMEOUT_MS),
    });

    if (response.status === 401 && !retried) {
      // Token was revoked or expired on the server side — invalidate and retry once
      this.logger.warn('Keycloak returned 401 — invalidating cached token and retrying');
      this.accessToken = null;
      this.tokenExpiresAt = 0;
      return this.keycloakRequest(url, true);
    }

    return response;
  }

  /**
   * Look up a user by their Keycloak user ID (sub claim).
   */
  async findUserById(userId: string): Promise<KeycloakUser | null> {
    try {
      const url = `${this.baseUrl}/admin/realms/${this.realm}/users/${userId}`;
      const response = await this.keycloakRequest(url);

      if (response.status === 404) {
        return null;
      }

      if (!response.ok) {
        this.logger.error(`Keycloak user lookup failed: ${response.status}`);
        throw new Error(`Keycloak user lookup failed: ${response.status}`);
      }

      return (await response.json()) as KeycloakUser;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Keycloak')) {
        throw error;
      }
      this.logger.warn(`Keycloak unavailable for user lookup: ${error}`);
      return null;
    }
  }

  /**
   * Look up a user by email address.
   */
  async findUserByEmail(email: string): Promise<KeycloakUser | null> {
    try {
      const url = `${this.baseUrl}/admin/realms/${this.realm}/users?email=${encodeURIComponent(email)}&exact=true`;
      const response = await this.keycloakRequest(url);

      if (!response.ok) {
        this.logger.error(`Keycloak user email lookup failed: ${response.status}`);
        throw new Error(`Keycloak user email lookup failed: ${response.status}`);
      }

      const users = (await response.json()) as KeycloakUser[];
      return users.length > 0 ? users[0] : null;
    } catch (error) {
      if (error instanceof Error && error.message.includes('Keycloak')) {
        throw error;
      }
      this.logger.warn(`Keycloak unavailable for email lookup: ${error}`);
      return null;
    }
  }

  /**
   * Validate a human sponsor against Keycloak.
   *
   * Per Sprint 2 Task 2.5: Registration fails with 403 if sponsor
   * not found in IdP; sponsor linkage verified.
   */
  async validateSponsor(externalId: string): Promise<KeycloakUser> {
    const user = await this.findUserById(externalId);

    if (!user) {
      throw new ForbiddenException(
        `Human sponsor not found in corporate IdP (Keycloak). ` +
        `External ID: ${externalId}. Per IETF draft, every agent must be linked to a verified human sponsor.`,
      );
    }

    if (!user.enabled) {
      throw new ForbiddenException(
        `Human sponsor is disabled in corporate IdP. ` +
        `User: ${user.email}. Cannot register agent with a disabled sponsor.`,
      );
    }

    this.logger.debug(`Sponsor validated in Keycloak: ${user.email} (${user.id})`);
    return user;
  }

  // ─── Sprint 3: Credential Exchange (Task 3.5) ──────────────────────────────

  /**
   * Exchange a SPIFFE JWT-SVID for an OAuth 2.0 access token via Keycloak.
   *
   * Implements the JWT Authorization Grant (RFC 7523) flow:
   * 1. Agent presents its JWT-SVID (issued by SPIRE) as a signed JWT assertion.
   * 2. Keycloak validates the assertion against the SPIRE trust bundle (configured as
   *    a trusted JWT issuer in the Keycloak realm).
   * 3. Keycloak issues an OAuth 2.0 access token with the agent's identity claims.
   *
   * The resulting access token carries:
   * - `sub`: agent SPIFFE ID
   * - `client_id`: agent SPIFFE ID (for machine-to-machine flows)
   * - `scope`: requested scopes
   *
   * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 5–6):
   * Agents MUST NOT use static client_secrets for authentication.
   * The JWT-SVID backed assertion provides proof-of-possession.
   *
   * Sprint 3 Task 3.5: Credential exchange endpoint.
   *
   * @param jwtSvid - Compact JWT-SVID from SPIRE Agent Workload API.
   * @param scopes - Requested OAuth 2.0 scopes.
   * @param audience - Optional resource indicator (RFC 8707).
   */
  async exchangeJwtSvidForOauthToken(
    jwtSvid: string,
    scopes: string[] = [],
    audience?: string,
  ): Promise<OauthTokenResponse> {
    const tokenUrl = `${this.baseUrl}/realms/${this.realm}/protocol/openid-connect/token`;

    // RFC 7523: JWT Bearer Token Grant
    const body = new URLSearchParams({
      grant_type: KeycloakService.JWT_BEARER_GRANT_TYPE,
      assertion: jwtSvid,
      client_id: this.clientId,
      client_secret: this.clientSecret,
      ...(scopes.length > 0 && { scope: scopes.join(' ') }),
      ...(audience && { resource: audience }),
    });

    try {
      const response = await fetch(tokenUrl, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: body.toString(),
        signal: AbortSignal.timeout(this.REQUEST_TIMEOUT_MS),
      });

      if (!response.ok) {
        const errorText = await response.text();
        this.logger.error(
          `JWT-SVID → OAuth exchange failed (${response.status}): ${errorText}`,
        );
        throw new Error(`Credential exchange failed: ${response.status} — ${errorText}`);
      }

      const data = (await response.json()) as {
        access_token: string;
        token_type: string;
        expires_in: number;
        scope?: string;
      };

      this.logger.log(`OAuth token issued via JWT-SVID grant (expires in ${data.expires_in}s)`);

      return {
        accessToken: data.access_token,
        tokenType: data.token_type,
        expiresIn: data.expires_in,
        scope: data.scope,
        grantType: KeycloakService.JWT_BEARER_GRANT_TYPE,
        issuedAt: new Date(),
        expiresAt: new Date(Date.now() + data.expires_in * 1000),
      };
    } catch (error) {
      // Only fall back to a synthetic token for connectivity failures (network
      // unreachable, connection refused, request timeout). Real HTTP errors from
      // Keycloak (e.g. 4xx for a bad assertion) must always propagate so that
      // misconfiguration is visible in every environment.
      const isConnectivityError =
        error instanceof TypeError || // fetch: network/DNS failure
        (error instanceof Error && (error.name === 'AbortError' || error.name === 'TimeoutError'));

      if (process.env.NODE_ENV === 'production' || !isConnectivityError) {
        throw error;
      }
      // Dev/test mode: return synthetic token when Keycloak is unreachable.
      this.logger.warn(
        `Keycloak unreachable for SVID exchange (dev mode — synthetic token issued): ` +
          `${error instanceof Error ? error.message : error}`,
      );
      return this.syntheticOauthToken(scopes);
    }
  }

  private syntheticOauthToken(scopes: string[]): OauthTokenResponse {
    const expiresIn = 900;
    return {
      accessToken: `dev.${Buffer.from(JSON.stringify({ dev: true, scopes })).toString('base64url')}.SYNTHETIC`,
      tokenType: 'Bearer',
      expiresIn,
      scope: scopes.join(' '),
      grantType: KeycloakService.JWT_BEARER_GRANT_TYPE,
      issuedAt: new Date(),
      expiresAt: new Date(Date.now() + expiresIn * 1000),
    };
  }
}

/**
 * OAuth 2.0 token response from Keycloak.
 * Returned when a JWT-SVID is exchanged for an access token (Task 3.5).
 */
export interface OauthTokenResponse {
  accessToken: string;
  tokenType: string;
  expiresIn: number;
  scope?: string;
  grantType: string;
  issuedAt: Date;
  expiresAt: Date;
}
