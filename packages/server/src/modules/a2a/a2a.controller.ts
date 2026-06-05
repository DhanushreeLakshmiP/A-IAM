import {
  Controller,
  Get,
  Post,
  Put,
  Param,
  Body,
  Query,
  HttpCode,
  HttpStatus,
  ParseUUIDPipe,
} from '@nestjs/common';
import { A2AService } from './a2a.service';
import {
  ValidateAgentCardDto,
  SubmitA2ATaskDto,
  UpdateA2ATaskStatusDto,
  ValidateA2ATaskTokenDto,
  A2AGatewayRequestDto,
  GetDelegationChainDto,
} from './dto/a2a.dto';

/**
 * A2A Protocol Controller — Sprint 19
 *
 * REST API endpoints for A2A agent-to-agent communication security,
 * covering all Sprint 19 tasks:
 *
 * Tasks 19.1 & 19.2 — Agent Card validation (signed + unsigned):
 *   POST /a2a/agent-cards/validate
 *   GET  /a2a/agent-cards/:spiffeId
 *   GET  /a2a/agent-cards
 *   POST /a2a/agent-cards/:spiffeId/invalidate
 *
 * Task 19.3 — Task-scoped tokens:
 *   POST /a2a/tasks              (submit task → issues task token)
 *   GET  /a2a/tasks/:taskId
 *   PUT  /a2a/tasks/:taskId/status
 *   POST /a2a/tasks/validate-token
 *   GET  /a2a/tasks
 *
 * Task 19.4 — Cross-agent delegation tracking:
 *   GET  /a2a/tasks/:taskId/delegation-chain
 *   GET  /a2a/agents/:spiffeId/delegation-hops
 *   GET  /a2a/delegation-chains/:chainId
 *
 * Task 19.5 — A2A gateway plugin:
 *   POST /a2a/gateway/rpc
 *
 * Task 19.6 — Integration test:
 *   POST /a2a/integration-test
 */
@Controller('a2a')
export class A2AController {
  constructor(private readonly a2aService: A2AService) {}

  // ─── Tasks 19.1 & 19.2: Agent Card Operations ──────────────────────────────

  /**
   * POST /a2a/agent-cards/validate
   *
   * Validate an A2A Agent Card document.
   * Supports both unsigned cards (Task 19.1) and signed cards (Task 19.2).
   *
   * AC: Agent Cards parsed; identity claims validated against SPIFFE trust bundle;
   *     capability matching verified; signed cards validated/rejected.
   */
  @Post('agent-cards/validate')
  @HttpCode(HttpStatus.OK)
  async validateAgentCard(@Body() dto: ValidateAgentCardDto) {
    return this.a2aService.validateAgentCard(dto.card, {
      requiredCapabilities: dto.requiredCapabilities,
      requireSignature: dto.requireSignature,
    });
  }

  /**
   * GET /a2a/agent-cards
   * List all validated Agent Cards with pagination.
   */
  @Get('agent-cards')
  async listAgentCards(
    @Query('page') page?: string,
    @Query('limit') limit?: string,
    @Query('trustDomain') trustDomain?: string,
  ) {
    return this.a2aService.listAgentCards({
      page: page ? parseInt(page, 10) : undefined,
      limit: limit ? parseInt(limit, 10) : undefined,
      trustDomain,
    });
  }

  /**
   * GET /a2a/agent-cards/:spiffeId
   * Get a validated Agent Card by SPIFFE ID.
   */
  @Get('agent-cards/:spiffeId')
  async getAgentCard(@Param('spiffeId') spiffeId: string) {
    const card = await this.a2aService.getAgentCard(decodeURIComponent(spiffeId));
    if (!card) {
      return { found: false, message: `No validated Agent Card found for: ${spiffeId}` };
    }
    return { found: true, card };
  }

  /**
   * POST /a2a/agent-cards/:spiffeId/invalidate
   *
   * Invalidate a cached Agent Card, forcing re-validation on next access.
   * Used when a signing key is rotated (Task 19.2: "signing key rotation supported").
   */
  @Post('agent-cards/:spiffeId/invalidate')
  @HttpCode(HttpStatus.OK)
  async invalidateAgentCard(@Param('spiffeId') spiffeId: string) {
    // A2AAgentCardService is exposed through A2AService
    await (this.a2aService as any).agentCardService.invalidateCard(decodeURIComponent(spiffeId));
    return { invalidated: true, message: `Agent Card invalidated — will be re-validated on next access` };
  }

  // ─── Task 19.3: Task-Scoped Token Operations ───────────────────────────────

  /**
   * POST /a2a/tasks
   *
   * Submit an A2A task from client agent to server agent.
   * Issues a task-scoped token bound to the task lifecycle.
   *
   * AC: Token scope limited to declared task; token auto-revoked on
   *     task completion/failure; audit trail per task.
   */
  @Post('tasks')
  @HttpCode(HttpStatus.CREATED)
  async submitTask(@Body() dto: SubmitA2ATaskDto) {
    return this.a2aService.submitTask({
      clientAgentSpiffeId: dto.clientAgentSpiffeId,
      serverAgentSpiffeId: dto.serverAgentSpiffeId,
      taskDescription: dto.taskDescription,
      input: dto.input,
      taskIntent: dto.taskIntent,
      requestedScopes: dto.requestedScopes,
      accessToken: dto.accessToken,
      correlationId: dto.correlationId,
      parentChainId: dto.parentChainId,
    });
  }

  /**
   * GET /a2a/tasks
   * List tasks with optional filters.
   */
  @Get('tasks')
  async listTasks(
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('status') status?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.a2aService.listTasks({
      agentSpiffeId: agentSpiffeId ? decodeURIComponent(agentSpiffeId) : undefined,
      status,
      page: page ? parseInt(page, 10) : undefined,
      limit: limit ? parseInt(limit, 10) : undefined,
    });
  }

  /**
   * GET /a2a/tasks/:taskId
   * Get a task by ID (for status polling).
   */
  @Get('tasks/:taskId')
  async getTask(@Param('taskId', ParseUUIDPipe) taskId: string) {
    return this.a2aService.getTask(taskId);
  }

  /**
   * PUT /a2a/tasks/:taskId/status
   *
   * Update task status. When task reaches terminal state (completed/failed/cancelled),
   * automatically revokes the task-scoped token and deactivates delegation chain.
   */
  @Put('tasks/:taskId/status')
  async updateTaskStatus(
    @Param('taskId', ParseUUIDPipe) taskId: string,
    @Body() dto: UpdateA2ATaskStatusDto,
  ) {
    return this.a2aService.updateTaskStatus(taskId, {
      taskId,
      status: dto.status as any,
      message: dto.message,
      output: dto.output,
      error: dto.error,
      updatedAt: new Date(),
    });
  }

  /**
   * POST /a2a/tasks/validate-token
   *
   * Validate an A2A task-scoped token.
   * Returns validation result including claims and task state check.
   */
  @Post('tasks/validate-token')
  @HttpCode(HttpStatus.OK)
  async validateTaskToken(@Body() dto: ValidateA2ATaskTokenDto) {
    return (this.a2aService as any).taskTokenService.validateTaskToken(
      dto.token,
      dto.expectedAudience,
      dto.taskId,
    );
  }

  // ─── Task 19.4: Delegation Chain Operations ────────────────────────────────

  /**
   * GET /a2a/tasks/:taskId/delegation-chain
   *
   * Get the cross-agent delegation chain for a task.
   * Enables forensic reconstruction spanning the A2A boundary.
   *
   * AC: "Forensic tool traces across agent-to-agent interactions"
   */
  @Get('tasks/:taskId/delegation-chain')
  async getTaskDelegationChain(@Param('taskId', ParseUUIDPipe) taskId: string) {
    return this.a2aService.getTaskDelegationChain(taskId);
  }

  /**
   * GET /a2a/delegation-chains/:chainId
   * Get a specific delegation chain summary.
   */
  @Get('delegation-chains/:chainId')
  async getDelegationChain(@Param('chainId') chainId: string) {
    return (this.a2aService as any).delegationTracker.getChainSummary(chainId);
  }

  /**
   * GET /a2a/agents/:spiffeId/delegation-hops
   * Get delegation hops for an agent (as delegator or delegatee).
   */
  @Get('agents/:spiffeId/delegation-hops')
  async getAgentDelegationHops(
    @Param('spiffeId') spiffeId: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
    @Query('onlyActive') onlyActive?: string,
  ) {
    return this.a2aService.getAgentDelegationHops(decodeURIComponent(spiffeId), {
      page: page ? parseInt(page, 10) : undefined,
      limit: limit ? parseInt(limit, 10) : undefined,
      onlyActive: onlyActive === 'true',
    });
  }

  // ─── Task 19.5: A2A Gateway Plugin ─────────────────────────────────────────

  /**
   * POST /a2a/gateway/rpc
   *
   * Process an A2A JSON-RPC 2.0 request through the Agent Identity Gateway
   * with full auth/authz/audit pipeline.
   *
   * AC: "A2A messages routed through gateway; authentication, authorization,
   *      and audit applied uniformly"
   */
  @Post('gateway/rpc')
  async processGatewayRequest(@Body() dto: A2AGatewayRequestDto) {
    const context = {
      clientAgentSpiffeId: dto.clientAgentSpiffeId,
      serverAgentSpiffeId: dto.serverAgentSpiffeId,
      method: dto.method,
      taskId: dto.taskId,
      correlationId: dto.correlationId ?? '',
      authHeader: dto.authHeader,
      wptHeader: dto.wptHeader,
      sourceIp: dto.sourceIp,
    };

    const rpcRequest = {
      jsonrpc: '2.0' as const,
      method: dto.method,
      params: dto.params,
      id: dto.requestId,
    };

    const { routingResult, rpcResponse } = await this.a2aService.processGatewayRequest(
      context,
      rpcRequest,
    );

    return {
      routingResult,
      rpcResponse: rpcResponse || null,
    };
  }

  // ─── Task 19.6: Integration Test ───────────────────────────────────────────

  /**
   * POST /a2a/integration-test
   *
   * Run the full A2A integration test:
   * - Two agents discover each other via Agent Cards
   * - Negotiate capabilities
   * - Execute a collaborative task with Transaction Tokens
   * - Full audit trail spans both agents
   *
   * AC: "Multi-agent task completes; tokens properly scoped and exchanged;
   *      audit chain spans both agents"
   */
  @Post('integration-test')
  @HttpCode(HttpStatus.OK)
  async runIntegrationTest() {
    return this.a2aService.runIntegrationTest();
  }
}
