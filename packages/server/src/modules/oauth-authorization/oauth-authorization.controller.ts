import {
  Controller,
  Post,
  Body,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { OAuthAuthorizationService } from './oauth-authorization.service';
import {
  InitiateUserDelegatedAuthDto,
  ExchangeAuthorizationCodeDto,
  AgentAutonomousAuthDto,
  ValidateAgentResourceAccessDto,
  TokenIntrospectionDto,
} from './dto/oauth-authorization.dto';

/**
 * OAuth 2.0 Three-Scenario Authorization Controller — Sprint 7
 *
 * Exposes REST endpoints for the three authorization scenarios defined
 * in IETF draft-klrc-aiagent-auth-00 (FR-6):
 *
 * 1. POST /v1/oauth/authorize/user-delegated — Initiate user-delegated auth
 * 2. POST /v1/oauth/authorize/user-delegated/callback — Exchange auth code
 * 3. POST /v1/oauth/authorize/agent-autonomous — Agent JWT bearer grant
 * 4. POST /v1/oauth/validate/agent-resource — Agent-as-resource validation
 * 5. POST /v1/oauth/introspect — Token introspection (RFC 7662)
 * 6. POST /v1/oauth/configure/agent-client — Configure Keycloak agent client
 */
@ApiTags('OAuth Authorization (Sprint 7 — AIMS Layer 6)')
@Controller('v1/oauth')
export class OAuthAuthorizationController {
  constructor(private readonly oauthService: OAuthAuthorizationService) {}

  // ─── Task 7.1: User-Delegated Authorization ─────────────────────────────

  @Post('authorize/user-delegated')
  @ApiOperation({
    summary: 'Initiate User-Delegated Authorization (Authorization Code Grant)',
    description:
      'Generates a Keycloak authorization URL. The user authenticates and consents ' +
      'to delegating access to the agent. Per IETF draft FR-6 scenario 1.',
  })
  @ApiResponse({ status: 200, description: 'Authorization URL generated' })
  @ApiResponse({ status: 401, description: 'Agent not registered' })
  @ApiResponse({ status: 403, description: 'Agent not active' })
  async initiateUserDelegatedAuth(@Body() dto: InitiateUserDelegatedAuthDto) {
    return this.oauthService.initiateUserDelegatedAuth({
      agentSpiffeId: dto.agentSpiffeId,
      scopes: dto.scopes,
      redirectUri: dto.redirectUri,
      codeChallenge: dto.codeChallenge,
      codeChallengeMethod: dto.codeChallengeMethod,
      state: dto.state,
    });
  }

  @Post('authorize/user-delegated/callback')
  @ApiOperation({
    summary: 'Exchange authorization code for enriched tokens',
    description:
      'Completes the Authorization Code Grant by exchanging the code for ' +
      'tokens enriched with IETF-mandated agent identity claims (Task 7.5).',
  })
  @ApiResponse({ status: 200, description: 'Enriched access token issued' })
  @ApiResponse({ status: 401, description: 'Authorization code exchange failed' })
  async exchangeAuthorizationCode(@Body() dto: ExchangeAuthorizationCodeDto) {
    return this.oauthService.exchangeAuthorizationCode({
      code: dto.code,
      redirectUri: dto.redirectUri,
      agentSpiffeId: dto.agentSpiffeId,
      codeVerifier: dto.codeVerifier,
      state: dto.state,
    });
  }

  // ─── Task 7.2: Agent-Autonomous Authorization ──────────────────────────

  @Post('authorize/agent-autonomous')
  @ApiOperation({
    summary: 'Agent-Autonomous Authorization (JWT Bearer Grant — RFC 7523)',
    description:
      'Agent authenticates using a signed JWT-SVID assertion from SPIRE. ' +
      'No static client_secret. Per IETF draft FR-6 scenario 2.',
  })
  @ApiResponse({ status: 200, description: 'Enriched access token issued' })
  @ApiResponse({ status: 400, description: 'Invalid JWT assertion' })
  @ApiResponse({ status: 401, description: 'Authentication failed' })
  async authenticateAgentAutonomous(@Body() dto: AgentAutonomousAuthDto) {
    return this.oauthService.authenticateAgentAutonomous({
      jwtAssertion: dto.jwtAssertion,
      scopes: dto.scopes,
      audience: dto.audience,
    });
  }

  // ─── Task 7.3: Agent-as-Protected-Resource ─────────────────────────────

  @Post('validate/agent-resource')
  @ApiOperation({
    summary: 'Agent-as-Protected-Resource: validate incoming access token',
    description:
      'Validates an incoming access token against an agent acting as an ' +
      'OAuth-protected resource. Per IETF draft FR-6 scenario 3.',
  })
  @ApiResponse({ status: 200, description: 'Validation result' })
  @ApiResponse({ status: 401, description: 'Resource agent not registered' })
  async validateAgentResourceAccess(@Body() dto: ValidateAgentResourceAccessDto) {
    return this.oauthService.validateAgentResourceAccess({
      accessToken: dto.accessToken,
      requiredScopes: dto.requiredScopes,
      resourceAgentSpiffeId: dto.resourceAgentSpiffeId,
    });
  }

  // ─── Task 7.6: Token Introspection ─────────────────────────────────────

  @Post('introspect')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Token Introspection (RFC 7662)',
    description:
      'Introspect an access token. Returns token metadata including active status, ' +
      'agent identity, scopes, and delegation subject.',
  })
  @ApiResponse({ status: 200, description: 'Token introspection result' })
  async introspectToken(@Body() dto: TokenIntrospectionDto) {
    return this.oauthService.introspectToken({
      token: dto.token,
      tokenTypeHint: dto.tokenTypeHint,
    });
  }

  // ─── Task 7.4: Keycloak Agent Client Configuration ────────────────────

  @Post('configure/agent-client')
  @ApiOperation({
    summary: 'Configure Keycloak agent-specific client',
    description:
      'Creates or updates a Keycloak client configuration for an agent. ' +
      'Registers SPIFFE trust bundle for JWT assertion validation, sets up scopes.',
  })
  @ApiResponse({ status: 200, description: 'Client configured' })
  async configureAgentClient(
    @Body()
    body: {
      agentSpiffeId: string;
      scopes: string[];
      redirectUris?: string[];
    },
  ) {
    return this.oauthService.configureKeycloakAgentClient(body);
  }
}
