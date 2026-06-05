import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  ForbiddenException,
  GatewayTimeoutException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  CibaAuthRequest,
  CibaAuthResponse,
  CibaTokenResult,
  CibaRequestStatus,
  CibaEscalationPolicy,
  CibaEscalationCondition,
  CibaEscalationContext,
  CibaEscalationResult,
  CibaTimeoutConfig,
  CibaTimeoutFallback,
} from '@agentiam/shared';
import {
  CIBA_DEFAULT_TIMEOUT_SECONDS,
  CIBA_MAX_TIMEOUT_SECONDS,
  CIBA_DEFAULT_POLL_INTERVAL_SECONDS,
  CIBA_MAX_RETRIES,
} from '@agentiam/shared';

/**
 * CIBA (Client Initiated Backchannel Authentication) Service
 * Sprint 10, Tasks 10.1–10.3
 *
 * Implements OpenID CIBA for human-in-the-loop authorization:
 * - Task 10.1: CIBA flow integration with Keycloak
 * - Task 10.2: Risk-based CIBA escalation policy engine
 * - Task 10.3: CIBA timeout and fallback handling
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-9:
 * "The platform SHALL implement CIBA for scenarios where authorization
 * servers determine that requested access requires explicit user confirmation."
 *
 * "Local UI confirmation alone MUST NOT constitute sufficient authorization —
 * MUST bind to verifiable OAuth grant via CIBA."
 */
@Injectable()
export class CibaService {
  private readonly logger = new Logger(CibaService.name);
  private readonly keycloakBaseUrl: string;
  private readonly keycloakRealm: string;
  private readonly keycloakClientId: string;
  private readonly keycloakClientSecret: string;

  // Task 10.2: Escalation policies (in-memory, production would use DB/config)
  private readonly escalationPolicies: Map<string, CibaEscalationPolicy> = new Map();

  // Task 10.3: Timeout configuration
  private timeoutConfig: CibaTimeoutConfig = {
    defaultTimeoutSeconds: CIBA_DEFAULT_TIMEOUT_SECONDS,
    maxTimeoutSeconds: CIBA_MAX_TIMEOUT_SECONDS,
    maxRetries: CIBA_MAX_RETRIES,
    timeoutFallback: 'DENY' as CibaTimeoutFallback,
  };

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.keycloakBaseUrl = this.configService.get<string>('app.keycloak.baseUrl', 'http://localhost:8080');
    this.keycloakRealm = this.configService.get<string>('app.keycloak.realm', 'agentiam');
    this.keycloakClientId = this.configService.get<string>('app.keycloak.clientId', 'agentiam-server');
    this.keycloakClientSecret = this.configService.get<string>('app.keycloak.clientSecret', '');
    this.initializeDefaultEscalationPolicies();
    this.logger.log('CIBA service initialized');
  }

  // ─── Task 10.1: CIBA Flow Integration with Keycloak ──────────────────────

  /**
   * Initiate a CIBA authentication request.
   *
   * Sends a backchannel authentication request to Keycloak, which triggers
   * a push notification to the human sponsor's authenticator app.
   *
   * Flow:
   * 1. Agent requests high-risk action
   * 2. Platform sends CIBA request to Keycloak with login_hint (sponsor)
   * 3. Keycloak sends push notification to sponsor
   * 4. Sponsor approves/denies via authenticator
   * 5. Agent polls for result
   */
  async initiateCibaRequest(request: CibaAuthRequest): Promise<CibaAuthResponse> {
    const correlationId = request.correlationId || uuidv4();

    // Verify the agent exists and is active
    const agent = await this.prisma.agent.findFirst({
      where: {
        OR: [
          { spiffeId: request.agentSpiffeId },
          { id: request.agentId },
        ],
        deletedAt: null,
      },
      include: { humanSponsor: true },
    });

    if (!agent || agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        'Agent not found or not active for CIBA request',
      );
    }

    // Calculate expiry
    const expirySeconds = Math.min(
      request.requestedExpiry || this.timeoutConfig.defaultTimeoutSeconds,
      this.timeoutConfig.maxTimeoutSeconds,
    );

    // Send CIBA request to Keycloak
    let cibaResponse: { auth_req_id: string; interval: number; expires_in: number };

    try {
      cibaResponse = await this.sendCibaRequestToKeycloak({
        loginHint: request.loginHint || agent.humanSponsor.email,
        bindingMessage: request.bindingMessage,
        scopes: request.requestedScopes,
        requestedExpiry: expirySeconds,
      });
    } catch (error) {
      // Dev/test fallback: generate synthetic CIBA response
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      this.logger.warn(
        `Keycloak CIBA unavailable (dev mode — synthetic response): ${error instanceof Error ? error.message : error}`,
      );
      cibaResponse = {
        auth_req_id: `ciba-dev-${uuidv4()}`,
        interval: CIBA_DEFAULT_POLL_INTERVAL_SECONDS,
        expires_in: expirySeconds,
      };
    }

    const now = new Date();
    const expiresAt = new Date(now.getTime() + cibaResponse.expires_in * 1000);

    // Persist the CIBA request for tracking
    await this.prisma.cibaRequest.create({
      data: {
        authReqId: cibaResponse.auth_req_id,
        agentId: agent.id,
        agentSpiffeId: request.agentSpiffeId,
        loginHint: request.loginHint || agent.humanSponsor.email,
        bindingMessage: request.bindingMessage,
        requestedScopes: request.requestedScopes,
        resource: request.resource,
        action: request.action,
        status: 'PENDING',
        correlationId,
        pollInterval: cibaResponse.interval,
        expiresAt,
      },
    });

    // Emit audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: `ciba:${request.resource}`,
      action: 'CIBA_AUTH_INITIATED',
      authorizationDecision: 'ESCALATE',
      correlationId,
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        authReqId: cibaResponse.auth_req_id,
        loginHint: request.loginHint || agent.humanSponsor.email,
        bindingMessage: request.bindingMessage,
        requestedScopes: request.requestedScopes,
        targetResource: request.resource,
        targetAction: request.action,
        expirySeconds: cibaResponse.expires_in,
      },
    });

    this.logger.log(
      `CIBA request initiated: auth_req_id=${cibaResponse.auth_req_id}, ` +
      `agent=${agent.name}, sponsor=${request.loginHint || agent.humanSponsor.email}, ` +
      `expires_in=${cibaResponse.expires_in}s`,
    );

    return {
      authReqId: cibaResponse.auth_req_id,
      interval: cibaResponse.interval,
      expiresIn: cibaResponse.expires_in,
      issuedAt: now,
      expiresAt,
    };
  }

  /**
   * Poll for CIBA authentication result.
   *
   * Checks Keycloak token endpoint with the auth_req_id to see if
   * the human sponsor has approved or denied the request.
   */
  async pollCibaResult(authReqId: string): Promise<CibaTokenResult> {
    // Look up the persisted request
    const cibaRequest = await this.prisma.cibaRequest.findUnique({
      where: { authReqId },
    });

    if (!cibaRequest) {
      throw new BadRequestException(`CIBA request not found: ${authReqId}`);
    }

    // Check if already resolved
    if (cibaRequest.status !== 'PENDING') {
      return this.buildCibaTokenResult(cibaRequest.status as string, authReqId);
    }

    // Check if expired (Task 10.3)
    if (new Date() > cibaRequest.expiresAt) {
      await this.handleCibaTimeout(cibaRequest);
      return {
        status: 'EXPIRED' as CibaRequestStatus,
        error: `CIBA request expired after ${this.timeoutConfig.defaultTimeoutSeconds}s without human response`,
      };
    }

    // Poll Keycloak for token
    try {
      const tokenResult = await this.pollKeycloakCibaToken(authReqId);

      if (tokenResult.status === 'PENDING') {
        return { status: 'PENDING' as CibaRequestStatus };
      }

      if (tokenResult.status === 'APPROVED') {
        await this.prisma.cibaRequest.update({
          where: { authReqId },
          data: { status: 'APPROVED', resolvedAt: new Date() },
        });

        await this.auditService.emit({
          agentId: cibaRequest.agentId,
          resource: `ciba:${cibaRequest.resource}`,
          action: 'CIBA_AUTH_APPROVED',
          authorizationDecision: 'ALLOW',
          correlationId: cibaRequest.correlationId,
          metadata: {
            authReqId,
            loginHint: cibaRequest.loginHint,
            resource: cibaRequest.resource,
            action: cibaRequest.action,
          },
        });

        this.logger.log(`CIBA approved: auth_req_id=${authReqId}`);
      }

      if (tokenResult.status === 'DENIED') {
        await this.prisma.cibaRequest.update({
          where: { authReqId },
          data: { status: 'DENIED', resolvedAt: new Date() },
        });

        await this.auditService.emit({
          agentId: cibaRequest.agentId,
          resource: `ciba:${cibaRequest.resource}`,
          action: 'CIBA_AUTH_DENIED',
          authorizationDecision: 'DENY',
          correlationId: cibaRequest.correlationId,
          metadata: {
            authReqId,
            loginHint: cibaRequest.loginHint,
            resource: cibaRequest.resource,
            action: cibaRequest.action,
          },
        });

        this.logger.log(`CIBA denied: auth_req_id=${authReqId}`);
      }

      return tokenResult;
    } catch {
      // Dev mode: return PENDING for unavailable Keycloak
      if (process.env.NODE_ENV !== 'production') {
        return { status: 'PENDING' as CibaRequestStatus };
      }
      throw new Error('Failed to poll CIBA token from Keycloak');
    }
  }

  /**
   * Approve a CIBA request (dev/test helper — in production Keycloak handles this).
   */
  async approveCibaRequest(authReqId: string): Promise<CibaTokenResult> {
    const cibaRequest = await this.prisma.cibaRequest.findUnique({
      where: { authReqId },
    });

    if (!cibaRequest) {
      throw new BadRequestException(`CIBA request not found: ${authReqId}`);
    }

    if (cibaRequest.status !== 'PENDING') {
      throw new BadRequestException(`CIBA request already resolved: ${cibaRequest.status}`);
    }

    if (new Date() > cibaRequest.expiresAt) {
      throw new BadRequestException('CIBA request has expired');
    }

    await this.prisma.cibaRequest.update({
      where: { authReqId },
      data: { status: 'APPROVED', resolvedAt: new Date() },
    });

    await this.auditService.emit({
      agentId: cibaRequest.agentId,
      resource: `ciba:${cibaRequest.resource}`,
      action: 'CIBA_AUTH_APPROVED',
      authorizationDecision: 'ALLOW',
      correlationId: cibaRequest.correlationId,
      metadata: {
        authReqId,
        loginHint: cibaRequest.loginHint,
        resource: cibaRequest.resource,
        action: cibaRequest.action,
        approvedVia: 'manual',
      },
    });

    this.logger.log(`CIBA manually approved: auth_req_id=${authReqId}`);

    // Generate a synthetic access token for dev/test
    const now = Math.floor(Date.now() / 1000);
    const expiresIn = 900;
    const payload = {
      sub: cibaRequest.agentSpiffeId,
      scope: cibaRequest.requestedScopes.join(' '),
      exp: now + expiresIn,
      iat: now,
      ciba_auth_req_id: authReqId,
      iss: `https://${this.keycloakBaseUrl}/realms/${this.keycloakRealm}`,
    };
    const headerB64 = Buffer.from(JSON.stringify({ alg: 'none', typ: 'JWT' })).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const accessToken = `${headerB64}.${payloadB64}.ciba-approved`;

    return {
      status: 'APPROVED' as CibaRequestStatus,
      accessToken,
      tokenType: 'Bearer',
      expiresIn,
      scope: cibaRequest.requestedScopes.join(' '),
    };
  }

  /**
   * Deny a CIBA request (dev/test helper).
   */
  async denyCibaRequest(authReqId: string): Promise<CibaTokenResult> {
    const cibaRequest = await this.prisma.cibaRequest.findUnique({
      where: { authReqId },
    });

    if (!cibaRequest) {
      throw new BadRequestException(`CIBA request not found: ${authReqId}`);
    }

    if (cibaRequest.status !== 'PENDING') {
      throw new BadRequestException(`CIBA request already resolved: ${cibaRequest.status}`);
    }

    await this.prisma.cibaRequest.update({
      where: { authReqId },
      data: { status: 'DENIED', resolvedAt: new Date() },
    });

    await this.auditService.emit({
      agentId: cibaRequest.agentId,
      resource: `ciba:${cibaRequest.resource}`,
      action: 'CIBA_AUTH_DENIED',
      authorizationDecision: 'DENY',
      correlationId: cibaRequest.correlationId,
      metadata: {
        authReqId,
        loginHint: cibaRequest.loginHint,
        resource: cibaRequest.resource,
        action: cibaRequest.action,
        deniedVia: 'manual',
      },
    });

    this.logger.log(`CIBA manually denied: auth_req_id=${authReqId}`);

    return {
      status: 'DENIED' as CibaRequestStatus,
      error: 'Human sponsor denied the requested action',
    };
  }

  // ─── Task 10.2: Risk-Based CIBA Escalation Policy Engine ──────────────────

  /**
   * Evaluate whether a given action requires CIBA escalation.
   *
   * Evaluates registered escalation policies against the provided context.
   * If any active policy matches, CIBA escalation is required.
   */
  async evaluateEscalation(
    agentSpiffeId: string,
    resource: string,
    action: string,
    context: CibaEscalationContext = {},
  ): Promise<CibaEscalationResult> {
    // Enrich context with agent data from the database
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: { capabilityManifest: true },
    });

    const enrichedContext: CibaEscalationContext = {
      ...context,
      agentRiskTier: context.agentRiskTier || agent?.capabilityManifest?.riskTier || 'MEDIUM',
      agentAutonomyLevel: context.agentAutonomyLevel || agent?.autonomyLevel || 'HUMAN_APPROVED',
      agentAttestationLevel: context.agentAttestationLevel || agent?.attestationLevel || 'BASIC',
      deploymentEnvironment: context.deploymentEnvironment || agent?.deploymentEnvironment || 'DEVELOPMENT',
      resource,
      actionType: action,
    };

    // Evaluate policies in priority order
    const sortedPolicies = Array.from(this.escalationPolicies.values())
      .filter((p) => p.enabled)
      .sort((a, b) => a.priority - b.priority);

    for (const policy of sortedPolicies) {
      if (this.matchesEscalationPolicy(enrichedContext, policy)) {
        const result: CibaEscalationResult = {
          escalationRequired: true,
          triggeredPolicy: policy,
          reason: `CIBA escalation required by policy: ${policy.name} — ${policy.description}`,
          evaluatedAt: new Date(),
        };

        // Emit audit event
        await this.auditService.emit({
          agentId: agent?.id || 'unknown',
          resource: `ciba-escalation:${resource}`,
          action: 'CIBA_ESCALATION_EVALUATED',
          authorizationDecision: 'ESCALATE',
          metadata: {
            policyId: policy.id,
            policyName: policy.name,
            escalationRequired: true,
            context: enrichedContext,
          },
        });

        this.logger.log(
          `CIBA escalation triggered: policy=${policy.name}, agent=${agentSpiffeId}, resource=${resource}`,
        );

        return result;
      }
    }

    // No policy matched — no escalation needed
    const result: CibaEscalationResult = {
      escalationRequired: false,
      reason: 'No escalation policy matched — action can proceed without CIBA',
      evaluatedAt: new Date(),
    };

    await this.auditService.emit({
      agentId: agent?.id || 'unknown',
      resource: `ciba-escalation:${resource}`,
      action: 'CIBA_ESCALATION_EVALUATED',
      authorizationDecision: 'ALLOW',
      metadata: {
        escalationRequired: false,
        policiesEvaluated: sortedPolicies.length,
        context: enrichedContext,
      },
    });

    return result;
  }

  /**
   * Register a CIBA escalation policy.
   */
  registerEscalationPolicy(policy: CibaEscalationPolicy): void {
    this.escalationPolicies.set(policy.id, policy);
    this.logger.log(`CIBA escalation policy registered: ${policy.id} — ${policy.name}`);
  }

  /**
   * Remove a CIBA escalation policy.
   */
  removeEscalationPolicy(policyId: string): boolean {
    const deleted = this.escalationPolicies.delete(policyId);
    if (deleted) {
      this.logger.log(`CIBA escalation policy removed: ${policyId}`);
    }
    return deleted;
  }

  /**
   * List all CIBA escalation policies.
   */
  listEscalationPolicies(): CibaEscalationPolicy[] {
    return Array.from(this.escalationPolicies.values()).sort((a, b) => a.priority - b.priority);
  }

  // ─── Task 10.3: CIBA Timeout and Fallback ─────────────────────────────────

  /**
   * Get the current timeout configuration.
   */
  getTimeoutConfig(): CibaTimeoutConfig {
    return { ...this.timeoutConfig };
  }

  /**
   * Update the timeout configuration.
   */
  setTimeoutConfig(config: Partial<CibaTimeoutConfig>): CibaTimeoutConfig {
    if (config.defaultTimeoutSeconds !== undefined) {
      this.timeoutConfig.defaultTimeoutSeconds = Math.min(
        config.defaultTimeoutSeconds,
        this.timeoutConfig.maxTimeoutSeconds,
      );
    }
    if (config.maxTimeoutSeconds !== undefined) {
      this.timeoutConfig.maxTimeoutSeconds = Math.min(config.maxTimeoutSeconds, CIBA_MAX_TIMEOUT_SECONDS);
    }
    if (config.maxRetries !== undefined) {
      this.timeoutConfig.maxRetries = config.maxRetries;
    }
    if (config.timeoutFallback !== undefined) {
      this.timeoutConfig.timeoutFallback = config.timeoutFallback;
    }
    this.logger.log(`CIBA timeout config updated: ${JSON.stringify(this.timeoutConfig)}`);
    return { ...this.timeoutConfig };
  }

  /**
   * Get pending CIBA requests for an agent.
   */
  async getPendingRequests(agentSpiffeId: string) {
    return this.prisma.cibaRequest.findMany({
      where: {
        agentSpiffeId,
        status: 'PENDING',
        expiresAt: { gt: new Date() },
      },
      orderBy: { createdAt: 'desc' },
    });
  }

  /**
   * Get CIBA request history with filters.
   */
  async getRequestHistory(params: {
    agentSpiffeId?: string;
    status?: string;
    limit?: number;
    offset?: number;
  }) {
    const where: any = {};
    if (params.agentSpiffeId) where.agentSpiffeId = params.agentSpiffeId;
    if (params.status) where.status = params.status;

    const [requests, total] = await Promise.all([
      this.prisma.cibaRequest.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        take: params.limit || 20,
        skip: params.offset || 0,
      }),
      this.prisma.cibaRequest.count({ where }),
    ]);

    return { requests, total, limit: params.limit || 20, offset: params.offset || 0 };
  }

  // ─── Private helpers ─────────────────────────────────────────────────────

  /**
   * Send CIBA authentication request to Keycloak.
   */
  private async sendCibaRequestToKeycloak(params: {
    loginHint: string;
    bindingMessage: string;
    scopes: string[];
    requestedExpiry: number;
  }): Promise<{ auth_req_id: string; interval: number; expires_in: number }> {
    const cibaEndpoint = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/ext/ciba/auth`;

    const body = new URLSearchParams({
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
      login_hint: params.loginHint,
      binding_message: params.bindingMessage,
      scope: params.scopes.join(' '),
      requested_expiry: params.requestedExpiry.toString(),
    });

    const response = await fetch(cibaEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (!response.ok) {
      const errorText = await response.text();
      this.logger.error(`Keycloak CIBA request failed (${response.status}): ${errorText}`);
      throw new Error(`CIBA request failed: ${response.status} — ${errorText}`);
    }

    return (await response.json()) as { auth_req_id: string; interval: number; expires_in: number };
  }

  /**
   * Poll Keycloak token endpoint for CIBA result.
   */
  private async pollKeycloakCibaToken(authReqId: string): Promise<CibaTokenResult> {
    const tokenEndpoint = `${this.keycloakBaseUrl}/realms/${this.keycloakRealm}/protocol/openid-connect/token`;

    const body = new URLSearchParams({
      grant_type: 'urn:openid:params:grant-type:ciba',
      client_id: this.keycloakClientId,
      client_secret: this.keycloakClientSecret,
      auth_req_id: authReqId,
    });

    const response = await fetch(tokenEndpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: body.toString(),
    });

    if (response.status === 400) {
      const errorData = (await response.json()) as { error: string; error_description?: string };

      if (errorData.error === 'authorization_pending') {
        return { status: 'PENDING' as CibaRequestStatus };
      }
      if (errorData.error === 'slow_down') {
        return { status: 'PENDING' as CibaRequestStatus };
      }
      if (errorData.error === 'access_denied') {
        return {
          status: 'DENIED' as CibaRequestStatus,
          error: errorData.error_description || 'Access denied by human sponsor',
        };
      }
      if (errorData.error === 'expired_token') {
        return {
          status: 'EXPIRED' as CibaRequestStatus,
          error: 'CIBA request expired',
        };
      }

      throw new Error(`CIBA token poll error: ${errorData.error}`);
    }

    if (response.ok) {
      const tokenData = (await response.json()) as {
        access_token: string;
        token_type: string;
        expires_in: number;
        scope?: string;
        refresh_token?: string;
      };

      return {
        status: 'APPROVED' as CibaRequestStatus,
        accessToken: tokenData.access_token,
        tokenType: tokenData.token_type,
        expiresIn: tokenData.expires_in,
        scope: tokenData.scope,
        refreshToken: tokenData.refresh_token,
      };
    }

    throw new Error(`Unexpected CIBA token poll response: ${response.status}`);
  }

  /**
   * Handle CIBA request timeout (Task 10.3).
   */
  private async handleCibaTimeout(cibaRequest: {
    authReqId: string;
    agentId: string;
    correlationId: string;
    resource: string;
    action: string;
    retryCount: number;
  }): Promise<void> {
    const fallback = this.timeoutConfig.timeoutFallback;

    // Check if retry is available
    if (fallback === ('RETRY' as CibaTimeoutFallback) && cibaRequest.retryCount < this.timeoutConfig.maxRetries) {
      await this.prisma.cibaRequest.update({
        where: { authReqId: cibaRequest.authReqId },
        data: {
          retryCount: cibaRequest.retryCount + 1,
          expiresAt: new Date(Date.now() + this.timeoutConfig.defaultTimeoutSeconds * 1000),
        },
      });
      this.logger.log(
        `CIBA timeout retry: auth_req_id=${cibaRequest.authReqId}, attempt=${cibaRequest.retryCount + 1}/${this.timeoutConfig.maxRetries}`,
      );
      return;
    }

    // Mark as expired
    await this.prisma.cibaRequest.update({
      where: { authReqId: cibaRequest.authReqId },
      data: { status: 'EXPIRED', resolvedAt: new Date() },
    });

    // Emit timeout audit event
    await this.auditService.emit({
      agentId: cibaRequest.agentId,
      resource: `ciba:${cibaRequest.resource}`,
      action: 'CIBA_AUTH_TIMEOUT',
      authorizationDecision: 'DENY',
      correlationId: cibaRequest.correlationId,
      metadata: {
        authReqId: cibaRequest.authReqId,
        timeoutSeconds: this.timeoutConfig.defaultTimeoutSeconds,
        fallback,
        retryCount: cibaRequest.retryCount,
        resource: cibaRequest.resource,
        targetAction: cibaRequest.action,
      },
    });

    this.logger.warn(
      `CIBA timeout: auth_req_id=${cibaRequest.authReqId}, fallback=${fallback}`,
    );
  }

  /**
   * Build a CibaTokenResult from a resolved status.
   */
  private buildCibaTokenResult(status: string, authReqId: string): CibaTokenResult {
    switch (status) {
      case 'APPROVED':
        return { status: 'APPROVED' as CibaRequestStatus };
      case 'DENIED':
        return {
          status: 'DENIED' as CibaRequestStatus,
          error: 'Human sponsor denied the requested action',
        };
      case 'EXPIRED':
        return {
          status: 'EXPIRED' as CibaRequestStatus,
          error: 'CIBA request expired without response',
        };
      case 'CANCELLED':
        return {
          status: 'CANCELLED' as CibaRequestStatus,
          error: 'CIBA request was cancelled',
        };
      default:
        return { status: 'PENDING' as CibaRequestStatus };
    }
  }

  /**
   * Check if a context matches an escalation policy.
   */
  private matchesEscalationPolicy(
    context: CibaEscalationContext,
    policy: CibaEscalationPolicy,
  ): boolean {
    return policy.conditions.every((condition) => {
      const attributeValue = this.resolveEscalationAttribute(context, condition.attribute as string);
      return this.evaluateEscalationCondition(attributeValue, condition.operator, condition.value);
    });
  }

  /**
   * Resolve an attribute from the escalation context.
   */
  private resolveEscalationAttribute(context: CibaEscalationContext, attribute: string): unknown {
    const map: Record<string, unknown> = {
      action_sensitivity: context.actionSensitivity,
      data_classification: context.dataClassification,
      transaction_value: context.transactionValue,
      agent_risk_score: context.agentRiskScore,
      agent_risk_tier: context.agentRiskTier,
      agent_autonomy_level: context.agentAutonomyLevel,
      agent_attestation_level: context.agentAttestationLevel,
      resource_pattern: context.resource,
      action_type: context.actionType,
      deployment_environment: context.deploymentEnvironment,
    };
    return map[attribute];
  }

  /**
   * Evaluate a single escalation condition.
   */
  private evaluateEscalationCondition(
    attributeValue: unknown,
    operator: string,
    conditionValue: unknown,
  ): boolean {
    switch (operator) {
      case 'equals':
        return attributeValue === conditionValue;
      case 'not_equals':
        return attributeValue !== conditionValue;
      case 'in':
        return Array.isArray(conditionValue) && conditionValue.includes(attributeValue);
      case 'not_in':
        return Array.isArray(conditionValue) && !conditionValue.includes(attributeValue);
      case 'gte':
        return typeof attributeValue === 'number' &&
          typeof conditionValue === 'number' &&
          attributeValue >= conditionValue;
      case 'lte':
        return typeof attributeValue === 'number' &&
          typeof conditionValue === 'number' &&
          attributeValue <= conditionValue;
      case 'contains':
        return typeof attributeValue === 'string' &&
          typeof conditionValue === 'string' &&
          attributeValue.includes(conditionValue);
      case 'matches':
        return typeof attributeValue === 'string' &&
          typeof conditionValue === 'string' &&
          new RegExp(conditionValue).test(attributeValue);
      default:
        return false;
    }
  }

  /**
   * Initialize default CIBA escalation policies (Task 10.2).
   *
   * These encode the risk-based rules from FR-9:
   * - High/Critical sensitivity actions always require CIBA
   * - Financial transactions above $10,000 require CIBA
   * - CRITICAL risk tier agents always require CIBA
   * - Production + FULLY_AUTONOMOUS with HIGH sensitivity require CIBA
   */
  private initializeDefaultEscalationPolicies(): void {
    this.registerEscalationPolicy({
      id: 'critical-action-sensitivity',
      name: 'Critical Action Sensitivity',
      description: 'Actions with CRITICAL sensitivity always require human approval',
      conditions: [
        { attribute: 'action_sensitivity' as any, operator: 'equals', value: 'CRITICAL' },
      ],
      enabled: true,
      priority: 1,
    });

    this.registerEscalationPolicy({
      id: 'high-action-sensitivity',
      name: 'High Action Sensitivity',
      description: 'Actions with HIGH sensitivity require human approval',
      conditions: [
        { attribute: 'action_sensitivity' as any, operator: 'equals', value: 'HIGH' },
      ],
      enabled: true,
      priority: 5,
    });

    this.registerEscalationPolicy({
      id: 'high-value-transaction',
      name: 'High Value Transaction',
      description: 'Transactions exceeding $10,000 require human approval',
      conditions: [
        { attribute: 'transaction_value' as any, operator: 'gte', value: 10000 },
      ],
      enabled: true,
      priority: 10,
    });

    this.registerEscalationPolicy({
      id: 'critical-risk-tier',
      name: 'Critical Risk Tier Agent',
      description: 'CRITICAL risk tier agents always require human approval',
      conditions: [
        { attribute: 'agent_risk_tier' as any, operator: 'equals', value: 'CRITICAL' },
      ],
      enabled: true,
      priority: 15,
    });

    this.registerEscalationPolicy({
      id: 'restricted-data-classification',
      name: 'Restricted Data Classification',
      description: 'Accessing RESTRICTED data requires human approval',
      conditions: [
        { attribute: 'data_classification' as any, operator: 'equals', value: 'RESTRICTED' },
      ],
      enabled: true,
      priority: 20,
    });

    this.registerEscalationPolicy({
      id: 'production-autonomous-high',
      name: 'Production Fully-Autonomous High Sensitivity',
      description: 'Fully autonomous agents in production with HIGH+ sensitivity require CIBA',
      conditions: [
        { attribute: 'deployment_environment' as any, operator: 'equals', value: 'PRODUCTION' },
        { attribute: 'agent_autonomy_level' as any, operator: 'equals', value: 'FULLY_AUTONOMOUS' },
        { attribute: 'action_sensitivity' as any, operator: 'in', value: ['HIGH', 'CRITICAL'] },
      ],
      enabled: true,
      priority: 25,
    });
  }
}
