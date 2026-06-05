import {
  Controller,
  Get,
  Post,
  Delete,
  Body,
  Param,
  ParseUUIDPipe,
  HttpCode,
  HttpStatus,
  Logger,
  BadRequestException,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { CredentialManagerService } from './credential-manager.service';
import {
  RequestX509SvidDto,
  RequestJwtSvidDto,
  CredentialExchangeDto,
  LegacyCredentialDto,
} from './dto/credential-exchange.dto';

/**
 * CredentialManagerController — AIMS Layer 2 (Credentials).
 *
 * REST API for agent credential lifecycle management.
 *
 * Sprint 3 Tasks:
 * - Task 3.2: POST /v1/agents/:id/credentials/x509-svid — X.509-SVID issuance
 * - Task 3.3: POST /v1/agents/:id/credentials/jwt-svid — JWT-SVID issuance
 * - Task 3.4: GET /v1/agents/:id/credentials — credential status with TTL
 * - Task 3.5: POST /v1/agents/:id/credentials/exchange — SVID → OAuth token
 * - Task 3.6: POST /v1/agents/:id/credentials/legacy — anti-pattern rejection
 */
@ApiTags('credentials')
@Controller('agents/:agentId/credentials')
export class CredentialManagerController {
  private readonly logger = new Logger(CredentialManagerController.name);

  constructor(
    private readonly credentialManagerService: CredentialManagerService,
  ) {}

  /**
   * Task 3.4: Get active credentials for an agent with remaining TTL countdown.
   *
   * Acceptance criterion: `/v1/agents/{id}/credentials` returns active creds with TTL.
   */
  @Get()
  @ApiOperation({
    summary: 'Get agent credential status',
    description:
      'Returns all credentials for an agent with their current status and remaining TTL. ' +
      'Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 2): credentials MUST be short-lived. ' +
      'Expired credentials are automatically cleaned by the background scheduler.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({
    status: 200,
    description: 'Credential status with remaining TTL for each active credential',
  })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async getCredentials(@Param('agentId', ParseUUIDPipe) agentId: string) {
    return this.credentialManagerService.getActiveCredentials(agentId);
  }

  /**
   * Task 3.2: Request X.509-SVID for an agent workload.
   *
   * The platform records the SVID metadata. The actual X.509 certificate bytes
   * are fetched by the agent pod from the SPIRE Agent sidecar via the SPIFFE
   * Workload API Unix socket (/run/spire/sockets/agent.sock).
   */
  @Post('x509-svid')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Request X.509-SVID for agent workload',
    description:
      'Records an X.509-SVID issuance event and returns credential metadata. ' +
      'Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 2): X.509-SVIDs are the primary ' +
      'credential type for agent workloads. TTL is capped at 1 hour (enforced by SPIRE). ' +
      'The actual certificate bytes are delivered by the SPIRE Agent sidecar at ' +
      '/run/spire/sockets/agent.sock — not stored by this platform.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({
    status: 201,
    description: 'X.509-SVID metadata recorded; certificate available via SPIFFE Workload API',
  })
  @ApiResponse({
    status: 400,
    description: 'Agent has no SPIRE registration entry or is in invalid status',
  })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async requestX509Svid(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: RequestX509SvidDto,
  ) {
    return this.credentialManagerService.requestX509Svid(agentId, dto);
  }

  /**
   * Task 3.3: Issue a JWT-SVID for an agent workload.
   *
   * Returns the signed JWT-SVID for use in application-layer authentication
   * (e.g., as an Authorization header when calling downstream services).
   * The token is issued by SPIRE Agent and bound to the specified audience URIs.
   */
  @Post('jwt-svid')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Issue JWT-SVID for agent',
    description:
      'Issues a JWT-SVID for the agent from the SPIRE Agent Workload API. ' +
      'The JWT-SVID contains: sub (SPIFFE ID), aud (audience URIs), exp (expiry). ' +
      'Per IETF draft: JWT-SVIDs provide application-layer proof-of-possession. ' +
      'The token is short-lived (TTL ≤ 1 hour) and MUST NOT be stored at rest.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({
    status: 201,
    description: 'JWT-SVID issued with correct sub, aud, exp claims',
  })
  @ApiResponse({
    status: 400,
    description: 'Missing audience or agent in invalid status',
  })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async requestJwtSvid(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: RequestJwtSvidDto,
  ) {
    return this.credentialManagerService.requestJwtSvid(agentId, dto);
  }

  /**
   * Task 3.5: Exchange a JWT-SVID for an OAuth 2.0 access token.
   *
   * Implements the credential exchange flow:
   * JWT-SVID (SPIRE) → JWT Authorization Grant (RFC 7523) → OAuth 2.0 Access Token (Keycloak).
   * Agents use the resulting OAuth token for calls to resource servers and tools.
   */
  @Post('exchange')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Exchange JWT-SVID for OAuth 2.0 access token',
    description:
      'Exchanges a SPIFFE JWT-SVID for an OAuth 2.0 access token via Keycloak. ' +
      'Uses the JWT Authorization Grant (RFC 7523): the JWT-SVID is presented as a ' +
      'signed assertion to Keycloak, which validates it against the SPIRE trust bundle ' +
      'and issues a scoped access token. ' +
      'Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 5–6 — Agent-Autonomous Auth): ' +
      'agents MUST NOT use static client_secrets. The SVID-backed assertion provides ' +
      'cryptographic proof-of-possession.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({
    status: 200,
    description: 'OAuth 2.0 access token issued; agent authenticated via JWT-SVID assertion',
  })
  @ApiResponse({
    status: 400,
    description:
      'Invalid JWT-SVID format, static API key detected (anti-pattern), or invalid scopes',
  })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async exchangeCredential(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: CredentialExchangeDto,
  ) {
    return this.credentialManagerService.exchangeCredentialForOauthToken(agentId, dto);
  }

  /**
   * Task 3.6: Anti-pattern detection endpoint.
   *
   * Agents attempting to register static API keys, username/password, or shared
   * secrets are rejected with a 400 error and IETF-compliant guidance.
   *
   * Per IETF draft-klrc-aiagent-auth-00 §Anti-Patterns:
   * "Static API keys are declared unsuitable for agent authentication."
   */
  @Post('legacy')
  @HttpCode(HttpStatus.BAD_REQUEST)
  @ApiOperation({
    summary: 'Anti-pattern detector: reject legacy credentials',
    description:
      'All submissions to this endpoint are rejected. Per IETF draft-klrc-aiagent-auth-00, ' +
      'static API keys, username/password credentials, and shared secrets are anti-patterns ' +
      'for AI agent authentication. This endpoint exists to provide actionable guidance to ' +
      'developers attempting to use legacy credentials. ' +
      'Warning events are logged for audit purposes.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({
    status: 400,
    description: 'Static API key / legacy credential rejected per IETF anti-pattern rule',
  })
  async rejectLegacyCredential(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: LegacyCredentialDto,
  ) {
    this.logger.warn(
      `Anti-pattern: legacy credential (${dto.type}) submitted for agent ${agentId}. Rejecting.`,
    );
    // Always reject — rejectIfStaticApiKey throws BadRequestException
    this.credentialManagerService.rejectIfStaticApiKey(dto.value, dto.type);

    // If no pattern matched (e.g., LegacyCredentialType.USERNAME_PASSWORD without API key pattern),
    // still reject explicitly per IETF anti-pattern rule
    throw new BadRequestException(
      `${dto.type} is an anti-pattern per IETF draft-klrc-aiagent-auth-00. ` +
        'Use SPIFFE X.509-SVIDs or JWT-SVIDs instead.',
    );
  }

  /**
   * Revoke a specific credential.
   */
  @Delete(':credentialId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Revoke a credential',
    description:
      'Revokes a specific active credential. Emits a CREDENTIAL_REVOKED audit event. ' +
      'Short-lived SPIFFE SVIDs will also expire naturally; revocation provides immediate ' +
      'invalidation for longer-lived OAuth credentials.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiParam({ name: 'credentialId', description: 'Credential UUID' })
  @ApiResponse({ status: 204, description: 'Credential revoked' })
  @ApiResponse({ status: 404, description: 'Credential not found for agent' })
  async revokeCredential(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Param('credentialId', ParseUUIDPipe) credentialId: string,
  ) {
    await this.credentialManagerService.revokeCredential(agentId, credentialId);
  }
}
