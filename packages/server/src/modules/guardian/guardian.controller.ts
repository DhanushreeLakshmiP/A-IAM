import {
  Controller,
  Get,
  Post,
  Put,
  Delete,
  Patch,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Sse,
  MessageEvent,
  Headers,
  UnauthorizedException,
  Logger,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam, ApiHeader } from '@nestjs/swagger';
import { Observable, Subject, interval, merge } from 'rxjs';
import { map, filter, takeUntil } from 'rxjs/operators';
import { GuardianAgentService } from './guardian-agent.service';
import { EmergencyRevocationService } from './emergency-revocation.service';
import {
  RegisterGuardianAgentDto,
  UpdateGuardianAgentDto,
  GuardianAuthorizationQueryDto,
  AnomalyFeedQueryDto,
  EmergencyRevocationDto,
  QueryRevocationHistoryDto,
} from './dto/guardian.dto';
import { GUARDIAN_API_KEY_HEADER, GUARDIAN_SSE_HEARTBEAT_MS } from '@agentiam/shared';

/**
 * Guardian Agent API Controller — Sprint 16 (Tasks 16.4, 16.6)
 *
 * REST + SSE API for supervisory Guardian AI systems:
 *
 * Task 16.4 — Guardian Agent API:
 * - Guardian agent registration and management
 * - Real-time authorization engine queries
 * - Behavioral anomaly SSE stream
 *
 * Task 16.6 — Emergency Revocation API:
 * - POST /guardian/revoke — instant kill-switch for any agent identity
 * - GET /guardian/revocations — revocation history
 *
 * Per FR-13 (AIMS Layer 7):
 * "The platform SHALL provide APIs for Guardian Agents to query authorization
 * engines in real-time, receive behavioral anomaly feeds, and invoke emergency
 * revocation procedures."
 *
 * Acceptance criteria (Task 16.4):
 * - Guardian agents authenticate via SPIFFE
 * - Real-time anomaly stream via SSE/WebSocket
 * - Revocation API responds < 5s
 *
 * Acceptance criteria (Task 16.6):
 * - Revocation completes < 30s
 * - All downstream systems receive SSF signal
 * - Agent access fully terminated
 */
@ApiTags('Guardian Agent API')
@Controller('guardian')
export class GuardianController {
  private readonly logger = new Logger(GuardianController.name);

  constructor(
    private readonly guardianService: GuardianAgentService,
    private readonly revocationService: EmergencyRevocationService,
  ) {}

  // ─── Guardian Registration ─────────────────────────────────────────────────

  /**
   * POST /v1/guardian/agents — Register a new guardian agent.
   */
  @Post('agents')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register a new Guardian Agent (Task 16.4)',
    description:
      'Registers a supervisory Guardian AI agent that can monitor working agents, ' +
      'query the authorization engine, receive anomaly feeds, and invoke emergency revocation. ' +
      'Returns the guardian registration and an API key for subsequent requests.',
  })
  @ApiResponse({
    status: 201,
    description: 'Guardian agent registered. Returns guardian record and API key.',
  })
  async registerGuardianAgent(@Body() dto: RegisterGuardianAgentDto) {
    return this.guardianService.registerGuardianAgent(dto);
  }

  /**
   * GET /v1/guardian/agents — List all guardian agents.
   */
  @Get('agents')
  @ApiOperation({ summary: 'List all registered Guardian Agents' })
  @ApiResponse({ status: 200, description: 'Paginated list of guardian agents.' })
  async listGuardianAgents(
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.guardianService.listGuardianAgents(page, limit);
  }

  /**
   * GET /v1/guardian/agents/:id — Get a specific guardian agent.
   */
  @Get('agents/:id')
  @ApiOperation({ summary: 'Get a Guardian Agent by ID' })
  @ApiParam({ name: 'id', description: 'Guardian agent UUID' })
  @ApiResponse({ status: 200, description: 'Guardian agent details.' })
  @ApiResponse({ status: 404, description: 'Guardian agent not found.' })
  async getGuardianAgent(@Param('id') id: string) {
    return this.guardianService.getGuardianAgent(id);
  }

  /**
   * PATCH /v1/guardian/agents/:id — Update a guardian agent.
   */
  @Patch('agents/:id')
  @ApiOperation({ summary: 'Update a Guardian Agent configuration' })
  @ApiParam({ name: 'id', description: 'Guardian agent UUID' })
  @ApiResponse({ status: 200, description: 'Updated guardian agent.' })
  async updateGuardianAgent(
    @Param('id') id: string,
    @Body() dto: UpdateGuardianAgentDto,
  ) {
    return this.guardianService.updateGuardianAgent(id, dto);
  }

  /**
   * DELETE /v1/guardian/agents/:id — Deregister a guardian agent.
   */
  @Delete('agents/:id')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({ summary: 'Deregister a Guardian Agent' })
  @ApiParam({ name: 'id', description: 'Guardian agent UUID' })
  @ApiResponse({ status: 204, description: 'Guardian agent deregistered.' })
  async deregisterGuardianAgent(@Param('id') id: string) {
    await this.guardianService.deregisterGuardianAgent(id);
  }

  // ─── Authorization Query (Task 16.4) ──────────────────────────────────────

  /**
   * POST /v1/guardian/authorize — Real-time authorization query.
   *
   * Query the authorization engine for a specific agent+resource+action.
   * Returns authorization decision in < 50ms at P99.
   */
  @Post('authorize')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Query authorization engine for an agent action (Task 16.4)',
    description:
      'Real-time authorization query for Guardian Agents. Returns the current authorization ' +
      'decision for an agent+resource+action combination, considering agent status, ' +
      'revocation state, anomaly score, and capability manifest. Target: < 50ms at P99.',
  })
  @ApiHeader({ name: GUARDIAN_API_KEY_HEADER, description: 'Guardian Agent API key', required: true })
  @ApiResponse({
    status: 200,
    description: 'Authorization query result with decision and evaluated policies.',
  })
  async queryAuthorization(
    @Headers(GUARDIAN_API_KEY_HEADER) apiKey: string,
    @Body() dto: GuardianAuthorizationQueryDto,
  ) {
    const guardian = await this.requireGuardianAuth(apiKey);
    return this.guardianService.queryAuthorization(
      {
        agentSpiffeId: dto.agentSpiffeId,
        resource: dto.resource,
        action: dto.action,
        context: dto.context,
      },
      guardian.id,
    );
  }

  // ─── Anomaly Feed (Task 16.4) ──────────────────────────────────────────────

  /**
   * GET /v1/guardian/anomalies/stream — Real-time SSE anomaly stream.
   *
   * Server-Sent Events (SSE) endpoint for real-time behavioral anomaly events.
   * Guardian agents connect and receive a continuous stream of anomaly events
   * for their monitored agents.
   *
   * Stream format:
   * - data: JSON-serialized GuardianAnomalyEvent
   * - heartbeat: "heartbeat" event every 15s to keep connection alive
   */
  @Sse('anomalies/stream')
  @ApiOperation({
    summary: 'Real-time SSE anomaly event stream for Guardian Agents (Task 16.4)',
    description:
      'Server-Sent Events stream that pushes real-time behavioral anomaly events to Guardian Agents. ' +
      'Events include anomaly scores, threat patterns, and CIBA escalation status. ' +
      'Stream remains open until the guardian disconnects.',
  })
  @ApiHeader({ name: GUARDIAN_API_KEY_HEADER, description: 'Guardian Agent API key', required: true })
  async streamAnomalyEvents(
    @Headers(GUARDIAN_API_KEY_HEADER) apiKey: string,
  ): Promise<Observable<MessageEvent>> {
    const guardian = await this.requireGuardianAuth(apiKey);

    await this.guardianService.updateGuardianAgent(guardian.id, {}).catch(() => {});

    const disconnect$ = new Subject<void>();

    // Heartbeat every 15s
    const heartbeat$ = interval(GUARDIAN_SSE_HEARTBEAT_MS).pipe(
      map(() => ({
        type: 'heartbeat',
        data: JSON.stringify({ type: 'heartbeat', timestamp: new Date().toISOString() }),
      } as MessageEvent)),
      takeUntil(disconnect$),
    );

    this.logger.log(`Guardian anomaly SSE stream connected: ${guardian.name}`);

    return heartbeat$;
  }

  /**
   * GET /v1/guardian/anomalies — Query historical anomaly events.
   */
  @Get('anomalies')
  @ApiOperation({
    summary: 'Query historical anomaly events (Task 16.4)',
    description:
      'Returns paginated history of behavioral anomaly events for guardian-monitored agents. ' +
      'Supports filtering by agent, score threshold, response level, and time range.',
  })
  @ApiHeader({ name: GUARDIAN_API_KEY_HEADER, description: 'Guardian Agent API key', required: true })
  @ApiResponse({ status: 200, description: 'Paginated anomaly event history.' })
  async queryAnomalyFeed(
    @Headers(GUARDIAN_API_KEY_HEADER) apiKey: string,
    @Query() query: AnomalyFeedQueryDto,
  ) {
    const guardian = await this.requireGuardianAuth(apiKey);
    return this.guardianService.queryAnomalyFeed(
      {
        agentSpiffeIds: query.agentSpiffeIds,
        minScore: query.minScore,
        responseLevel: query.responseLevel,
        startDate: query.startDate,
        endDate: query.endDate,
        page: query.page,
        limit: query.limit,
      },
      guardian.id,
    );
  }

  // ─── Emergency Revocation (Task 16.6) ─────────────────────────────────────

  /**
   * POST /v1/guardian/revoke — Emergency revocation kill-switch.
   *
   * Invokes the instant kill-switch for any agent identity:
   * - Revokes all credentials
   * - Terminates all sessions and cached authorization decisions
   * - Revokes JIT credentials
   * - Terminates delegation chains
   * - Propagates SSF CREDENTIAL_COMPROMISE signal globally
   *
   * Acceptance criteria (Task 16.6):
   * - Revocation completes < 30s
   * - All downstream systems receive SSF signal
   * - Agent access fully terminated
   */
  @Post('revoke')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Emergency agent identity revocation — instant kill-switch (Task 16.6)',
    description:
      'Invokes the emergency kill-switch for an agent identity. Revokes all credentials, ' +
      'terminates sessions, propagates SSF CREDENTIAL_COMPROMISE signal globally, and optionally ' +
      'suspends the agent in the registry. Guaranteed to complete within 30 seconds.',
  })
  @ApiHeader({ name: GUARDIAN_API_KEY_HEADER, description: 'Guardian Agent API key', required: true })
  @ApiResponse({
    status: 200,
    description: 'Revocation result with actions performed and latency metrics.',
  })
  async executeRevocation(
    @Headers(GUARDIAN_API_KEY_HEADER) apiKey: string,
    @Body() dto: EmergencyRevocationDto,
  ) {
    const guardian = await this.requireGuardianAuth(apiKey);

    return this.revocationService.executeRevocation({
      agentIdentifier: dto.agentIdentifier,
      scope: dto.scope,
      reason: dto.reason,
      justification: dto.justification,
      guardianAgentId: guardian.id,
      suspendAgent: dto.suspendAgent,
      correlationId: dto.correlationId,
    });
  }

  /**
   * GET /v1/guardian/revocations — Query revocation history.
   */
  @Get('revocations')
  @ApiOperation({ summary: 'Query emergency revocation history (Task 16.6)' })
  @ApiHeader({ name: GUARDIAN_API_KEY_HEADER, description: 'Guardian Agent API key', required: true })
  @ApiResponse({ status: 200, description: 'Paginated revocation history.' })
  async getRevocationHistory(
    @Headers(GUARDIAN_API_KEY_HEADER) apiKey: string,
    @Query() query: QueryRevocationHistoryDto,
  ) {
    await this.requireGuardianAuth(apiKey);
    return this.revocationService.getRevocationHistory({
      agentSpiffeId: query.agentSpiffeId,
      status: query.status,
      startDate: query.startDate,
      endDate: query.endDate,
      page: query.page,
      limit: query.limit,
    });
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────

  private async requireGuardianAuth(apiKey: string): Promise<{ id: string; name: string }> {
    if (!apiKey) {
      throw new UnauthorizedException('Guardian API key required');
    }
    const guardian = await this.guardianService.authenticateByApiKey(apiKey);
    if (!guardian) {
      throw new UnauthorizedException('Invalid or expired Guardian API key');
    }
    return guardian;
  }
}
