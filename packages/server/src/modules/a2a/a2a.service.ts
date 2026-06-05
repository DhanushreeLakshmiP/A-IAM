import {
  Injectable,
  Logger,
  BadRequestException,
  NotFoundException,
  ForbiddenException,
  Optional,
} from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { A2AAgentCardService } from './a2a-agent-card.service';
import { A2ATaskTokenService } from './a2a-task-token.service';
import { A2ADelegationTrackerService } from './a2a-delegation-tracker.service';
import { A2AGatewayService } from './a2a-gateway.service';
// Sprint 30: DAC integration — A2A task submission enforcement (Task 30.2)
import { DacService } from '../dac/dac.service';
// Sprint 32: UPEP integration — A2A task authorization via unified policy (Task 32.3)
import { UpepService } from '../upep/upep.service';
import { A2APolicyAdapter } from '../upep/protocol-adapters/a2a-policy.adapter';
// Sprint 33: Agent Mesh instrumentation — emit MeshEdgeEvent per A2A call (Task 33.1)
import { AgentMeshService } from '../agent-mesh/agent-mesh.service';
import {
  A2A_TASK_TOKEN_DEFAULT_TTL_SECONDS,
  A2A_METHODS,
} from '@agentiam/shared';
import type {
  A2AAgentCard,
  A2AAgentCardValidationResult,
  A2ATaskResponse,
  A2ATask,
  A2ATaskStatusUpdate,
  A2ATaskStatus,
  A2AJsonRpcRequest,
  A2AJsonRpcResponse,
  A2AGatewayRequestContext,
  A2AIntegrationTestResult,
  A2AIntegrationTestStep,
} from '@agentiam/shared';

/**
 * A2A Protocol Orchestration Service — Sprint 19 / Sprint 32 (UPEP)
 *
 * Central coordinator for all A2A operations:
 * - Task submission with card validation + task token issuance
 * - Task status management with automatic token revocation on completion
 * - JSON-RPC 2.0 request routing via the gateway plugin
 * - Integration test execution (Task 19.6)
 *
 * Sprint 32 changes (Task 32.3):
 * - A2A task authorization now flows through UPEP via A2APolicyAdapter.
 * - UPEP enforcement runs before DAC evaluation.
 * - Cross-protocol consistency: same PolicyEvaluationRequest structure as gateway/MCP.
 */
@Injectable()
export class A2AService {
  private readonly logger = new Logger(A2AService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly agentCardService: A2AAgentCardService,
    private readonly taskTokenService: A2ATaskTokenService,
    private readonly delegationTracker: A2ADelegationTrackerService,
    private readonly gatewayService: A2AGatewayService,
    @Optional() private readonly dacService?: DacService,
    @Optional() private readonly upepService?: UpepService,
    @Optional() private readonly a2aPolicyAdapter?: A2APolicyAdapter,
    // Sprint 33: Agent Mesh — @Optional() to avoid circular dependency during bootstrap
    @Optional() private readonly agentMeshService?: AgentMeshService,
  ) {}

  // ─── Agent Card Operations ─────────────────────────────────────────────────

  /**
   * Validate an A2A Agent Card document.
   */
  async validateAgentCard(
    cardJson: Record<string, unknown>,
    options: { requiredCapabilities?: string[]; requireSignature?: boolean; callerAgentId?: string } = {},
  ): Promise<A2AAgentCardValidationResult> {
    return this.agentCardService.validateAgentCard(cardJson, options);
  }

  /**
   * Get a validated agent card by SPIFFE ID.
   */
  async getAgentCard(agentSpiffeId: string): Promise<A2AAgentCard | null> {
    return this.agentCardService.getValidatedCard(agentSpiffeId);
  }

  /**
   * List all validated agent cards.
   */
  async listAgentCards(params: { page?: number; limit?: number; trustDomain?: string }) {
    return this.agentCardService.listValidatedCards(params);
  }

  // ─── Task Lifecycle ────────────────────────────────────────────────────────

  /**
   * Submit an A2A task from a client agent to a server agent.
   *
   * Full pipeline:
   * 1. Validate that both agents exist and are active in the registry
   * 2. Validate the server agent's Agent Card (Tasks 19.1, 19.2)
   * 3. Create the task record
   * 4. Record the delegation hop (Task 19.4)
   * 5. Issue a task-scoped token (Task 19.3)
   * 6. Emit audit event
   */
  async submitTask(params: {
    clientAgentSpiffeId: string;
    serverAgentSpiffeId: string;
    taskDescription: string;
    input: Record<string, unknown>;
    taskIntent: string;
    requestedScopes: string[];
    accessToken: string;
    correlationId?: string;
    parentChainId?: string;
  }): Promise<A2ATaskResponse> {
    const {
      clientAgentSpiffeId,
      serverAgentSpiffeId,
      taskDescription,
      input,
      taskIntent,
      requestedScopes,
      accessToken,
      parentChainId,
    } = params;

    const correlationId = params.correlationId || uuidv4();

    // Step 1: Verify both agents exist and are active
    await this.verifyActiveAgent(clientAgentSpiffeId);
    await this.verifyActiveAgent(serverAgentSpiffeId);

    // Step 2: Validate server agent's Agent Card (Tasks 19.1 & 19.2)
    const serverCard = await this.agentCardService.getValidatedCard(serverAgentSpiffeId);
    if (serverCard) {
      // Re-validate the card to ensure it's still current
      await this.agentCardService.validateAgentCard(serverCard as unknown as Record<string, unknown>, {
        callerAgentId: await this.getAgentIdBySpiffeId(clientAgentSpiffeId),
      });
    }
    // If no card found, still allow task — agent may not have published a card yet

    // Step 2.5: UPEP policy evaluation (Sprint 32 — Task 32.3)
    // A2A task authorization flows through UPEP for cross-protocol consistency.
    // Runs BEFORE DAC evaluation; OPA→Cedar→AuthZEN enforced in priority order.
    const clientAgentDbId = await this.getAgentIdBySpiffeId(clientAgentSpiffeId) || clientAgentSpiffeId;
    if (this.upepService && this.a2aPolicyAdapter) {
      const upepRequest = this.a2aPolicyAdapter.buildRequest(
        clientAgentSpiffeId,
        clientAgentDbId !== clientAgentSpiffeId ? clientAgentDbId : undefined,
        serverAgentSpiffeId,
        'tasks/submit',
        {
          correlationId,
          purpose: taskIntent,
        },
      );

      const upepResult = await this.upepService.enforce(upepRequest);

      if (!upepResult.allowed) {
        await this.auditService.emit({
          agentId: clientAgentDbId,
          delegatedSubject: serverAgentSpiffeId,
          resource: `a2a:task-submission:${serverAgentSpiffeId}`,
          action: 'UPEP_A2A_DENIED',
          authorizationDecision: 'DENY',
          correlationId,
          metadata: {
            upep_reason: upepResult.reason,
            upep_denying_backend: upepResult.denying_backend,
            upep_evaluation_id: upepResult.evaluation_id,
            upep_policy_version: upepResult.policy_version,
            taskIntent,
          },
        });
        throw new ForbiddenException(`A2A task rejected by UPEP: ${upepResult.reason}`);
      }

      this.logger.debug(
        `UPEP ALLOW for A2A task: ${clientAgentSpiffeId} → ${serverAgentSpiffeId} ` +
          `(evaluation_id=${upepResult.evaluation_id})`,
      );
    }

    // Step 2.6: DAC evaluation (Sprint 30 — Task 30.2)
    // Dynamic signals (anomaly, CAEP, JIT) evaluated after UPEP business policy.
    if (this.dacService && clientAgentDbId) {
      const dacDecision = await this.dacService.evaluate(
        clientAgentDbId,
        `a2a:task-submission:${serverAgentSpiffeId}`,
        'submit-task',
        { correlation_id: correlationId },
      );
      if (dacDecision.decision === 'DENY') {
        throw new ForbiddenException(`A2A task rejected by DAC: ${dacDecision.reason}`);
      }
      if (dacDecision.decision === 'ESCALATE') {
        throw new ForbiddenException(
          `A2A task requires CIBA escalation: ${dacDecision.reason}. ` +
          'Client must obtain human approval before resubmitting.',
        );
      }
    }

    // Step 3: Create the task record (initially PENDING)
    const chainId = uuidv4();
    const task = await this.prisma.a2ATask.create({
      data: {
        clientAgentSpiffeId,
        serverAgentSpiffeId,
        status: 'PENDING',
        taskDescription,
        taskIntent,
        input: input as any,
        correlationId,
        chainId,
        requestedScopes,
      },
    });

    // Step 4: Record the delegation hop (Task 19.4)
    const tokenTtl = A2A_TASK_TOKEN_DEFAULT_TTL_SECONDS;
    const expiresAt = new Date(Date.now() + tokenTtl * 1000);

    await this.delegationTracker.recordDelegationHop({
      chainId,
      parentChainId,
      delegatorSpiffeId: clientAgentSpiffeId,
      delegateeSpiffeId: serverAgentSpiffeId,
      scopes: requestedScopes,
      parentScopes: requestedScopes, // Root delegation — parent scopes = requested scopes
      taskId: task.id,
      correlationId,
      expiresAt,
    });

    // Step 5: Issue task-scoped token (Task 19.3)
    const { token, expiresAt: tokenExpiresAt, fingerprint } = await this.taskTokenService.issueTaskToken({
      taskId: task.id,
      clientSpiffeId: clientAgentSpiffeId,
      serverSpiffeId: serverAgentSpiffeId,
      chainId,
      correlationId,
      taskIntent,
      requestedScopes,
      accessToken,
    });

    // Emit submission audit event
    const clientAgentId = await this.getAgentIdBySpiffeId(clientAgentSpiffeId);
    await this.auditService.emit({
      agentId: clientAgentId,
      delegatedSubject: serverAgentSpiffeId,
      resource: `a2a:task:${task.id}`,
      action: 'A2A_TASK_SUBMITTED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        taskId: task.id,
        chainId,
        serverAgentSpiffeId,
        taskDescription,
        taskIntent,
        requestedScopes,
        tokenFingerprint: fingerprint,
        tokenExpiresAt: tokenExpiresAt.toISOString(),
      },
    });

    this.logger.log(
      `A2A task submitted: taskId=${task.id}, chainId=${chainId}, ` +
      `${clientAgentSpiffeId} → ${serverAgentSpiffeId}`,
    );

    // Sprint 33 (Task 33.1): Emit mesh edge event for A2A hop instrumentation.
    // Fire-and-forget — mesh observability must not block task submission.
    if (this.agentMeshService) {
      this.agentMeshService
        .emitEdgeEvent({
          from: clientAgentSpiffeId,
          to: serverAgentSpiffeId,
          latency_ms: 0, // Submission latency tracked in gateway; task token exchange is async
          status: 'success',
          source: 'a2a',
          timestamp: Date.now(),
          correlation_id: correlationId,
          token_refreshed: true, // A2A task always issues a fresh task token
        })
        .catch((err) => {
          this.logger.warn(
            `Mesh edge event emission failed (non-fatal): ${err instanceof Error ? err.message : err}`,
          );
        });
    }

    return {
      taskId: task.id,
      status: 'in-progress',
      taskToken: token,
      tokenExpiresAt,
      correlationId,
      chainId,
      createdAt: task.createdAt,
    };
  }

  /**
   * Get a task by ID (for polling task status).
   */
  async getTask(taskId: string): Promise<A2ATask> {
    const task = await this.prisma.a2ATask.findUnique({
      where: { id: taskId },
    });

    if (!task) {
      throw new NotFoundException(`A2A task not found: ${taskId}`);
    }

    return this.mapTask(task);
  }

  /**
   * Update task status.
   *
   * When task reaches a terminal state (completed, failed, cancelled):
   * - Automatically revokes the task-scoped token (Task 19.3)
   * - Deactivates the delegation chain (Task 19.4)
   */
  async updateTaskStatus(
    taskId: string,
    update: A2ATaskStatusUpdate,
  ): Promise<A2ATask> {
    const task = await this.prisma.a2ATask.findUnique({ where: { id: taskId } });
    if (!task) {
      throw new NotFoundException(`A2A task not found: ${taskId}`);
    }

    // Validate state transition
    this.validateStatusTransition(task.status as A2ATaskStatus, update.status as A2ATaskStatus);

    const terminalStates: A2ATaskStatus[] = ['completed', 'failed', 'cancelled'];
    const isTerminal = terminalStates.includes(update.status as A2ATaskStatus);

    const prismaStatus = update.status.toUpperCase().replace('-', '_') as any;

    const updated = await this.prisma.a2ATask.update({
      where: { id: taskId },
      data: {
        status: prismaStatus,
        output: update.output as any,
        errorMessage: update.error,
        completedAt: isTerminal ? new Date() : undefined,
        updatedAt: new Date(),
      },
    });

    // If terminal state: auto-revoke token + deactivate delegation chain
    if (isTerminal) {
      await Promise.all([
        this.taskTokenService.revokeTaskTokens(taskId, update.status, task.correlationId),
        this.delegationTracker.deactivateDelegationChain(taskId, task.correlationId),
      ]);
    }

    // Emit status update audit event
    const serverAgentId = await this.getAgentIdBySpiffeId(task.serverAgentSpiffeId);
    const auditAction = isTerminal
      ? (update.status === 'completed' ? 'A2A_TASK_COMPLETED' :
         update.status === 'failed' ? 'A2A_TASK_FAILED' : 'A2A_TASK_CANCELLED')
      : 'A2A_TASK_STATUS_UPDATED';

    await this.auditService.emit({
      agentId: serverAgentId,
      delegatedSubject: task.clientAgentSpiffeId,
      resource: `a2a:task:${taskId}`,
      action: auditAction as any,
      authorizationDecision: 'ALLOW',
      correlationId: task.correlationId,
      metadata: {
        taskId,
        chainId: task.chainId,
        previousStatus: task.status,
        newStatus: update.status,
        message: update.message,
        isTerminal,
      },
    });

    this.logger.log(
      `A2A task status updated: taskId=${taskId}, ${task.status} → ${update.status}`,
    );

    return this.mapTask(updated);
  }

  /**
   * List tasks for an agent (as client or server).
   */
  async listTasks(params: {
    agentSpiffeId?: string;
    status?: string;
    page?: number;
    limit?: number;
  }) {
    const { agentSpiffeId, status, page = 1, limit = 20 } = params;

    const where: Record<string, unknown> = {
      ...(agentSpiffeId && {
        OR: [
          { clientAgentSpiffeId: agentSpiffeId },
          { serverAgentSpiffeId: agentSpiffeId },
        ],
      }),
      ...(status && { status: status.toUpperCase().replace('-', '_') }),
    };

    const [tasks, total] = await Promise.all([
      this.prisma.a2ATask.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.a2ATask.count({ where }),
    ]);

    return {
      data: tasks.map((t: any) => this.mapTask(t)),
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  // ─── A2A Gateway (Task 19.5) ───────────────────────────────────────────────

  /**
   * Process an A2A JSON-RPC 2.0 request through the gateway pipeline.
   * Returns the routing result for the caller to act on.
   */
  async processGatewayRequest(
    context: A2AGatewayRequestContext,
    rpcRequest: A2AJsonRpcRequest,
  ): Promise<{ routingResult: any; rpcResponse?: A2AJsonRpcResponse }> {
    const routingResult = await this.gatewayService.routeA2ARequest(context, rpcRequest);

    if (!routingResult.allowed) {
      const errorCode = routingResult.denyReason?.includes('AUTHENTICATION')
        ? -32000
        : -32001;
      return {
        routingResult,
        rpcResponse: this.gatewayService.buildRpcErrorResponse(
          rpcRequest.id,
          errorCode,
          routingResult.denyReason || 'Request denied',
        ),
      };
    }

    // For CAPABILITIES_LIST and AGENT_DISCOVER — return server capabilities
    if (
      rpcRequest.method === A2A_METHODS.CAPABILITIES_LIST ||
      rpcRequest.method === A2A_METHODS.AGENT_DISCOVER
    ) {
      const serverCard = await this.agentCardService.getValidatedCard(context.serverAgentSpiffeId);
      return {
        routingResult,
        rpcResponse: this.gatewayService.buildRpcSuccessResponse(rpcRequest.id, {
          agentId: context.serverAgentSpiffeId,
          capabilities: serverCard?.capabilities || [],
          protocolVersion: serverCard?.protocolVersion || '0.3',
          taskEndpoint: serverCard?.taskEndpoint || '',
        }),
      };
    }

    return { routingResult };
  }

  // ─── Delegation Chain (Task 19.4) ──────────────────────────────────────────

  /**
   * Get the delegation chain for a task.
   */
  async getTaskDelegationChain(taskId: string) {
    return this.delegationTracker.getChainsForTask(taskId);
  }

  /**
   * Get delegation hops for an agent.
   */
  async getAgentDelegationHops(agentSpiffeId: string, params: { page?: number; limit?: number; onlyActive?: boolean }) {
    return this.delegationTracker.getHopsForAgent(agentSpiffeId, params);
  }

  // ─── Integration Test (Task 19.6) ─────────────────────────────────────────

  /**
   * Run the A2A integration test.
   *
   * Tests the full A2A lifecycle:
   * 1. Create test agents in the registry
   * 2. Publish Agent Cards for both agents (including capability negotiation)
   * 3. Route discovery request through gateway (Task 19.5)
   * 4. Submit a task from client to server (Tasks 19.1–19.4)
   * 5. Validate the task-scoped token
   * 6. Execute a task status update with gateway routing
   * 7. Complete the task and verify auto-revocation
   * 8. Reconstruct delegation chain for audit
   *
   * Per Task 19.6 acceptance criteria:
   * - "Multi-agent task completes"
   * - "Tokens properly scoped and exchanged"
   * - "Audit chain spans both agents"
   */
  async runIntegrationTest(): Promise<A2AIntegrationTestResult> {
    const testStartTime = Date.now();
    const correlationId = uuidv4();
    const steps: A2AIntegrationTestStep[] = [];

    const clientSpiffeId = `spiffe://agentiam.local/test/a2a/client-agent/integration-${correlationId.slice(0, 8)}`;
    const serverSpiffeId = `spiffe://agentiam.local/test/a2a/server-agent/integration-${correlationId.slice(0, 8)}`;

    let taskId: string | undefined;
    let chainId: string | undefined;
    let taskToken: string | undefined;

    try {
      // Step 1: Register test agents
      const step1Start = Date.now();
      let clientAgentDbId: string;
      let serverAgentDbId: string;
      try {
        const [clientAgent, serverAgent] = await Promise.all([
          this.ensureTestAgent(clientSpiffeId, 'A2A Integration Test Client Agent'),
          this.ensureTestAgent(serverSpiffeId, 'A2A Integration Test Server Agent'),
        ]);
        clientAgentDbId = clientAgent.id;
        serverAgentDbId = serverAgent.id;
        steps.push({
          step: 'register_test_agents',
          success: true,
          durationMs: Date.now() - step1Start,
          details: { clientSpiffeId, serverSpiffeId, clientAgentDbId, serverAgentDbId },
        });
      } catch (error: any) {
        steps.push({ step: 'register_test_agents', success: false, durationMs: Date.now() - step1Start, error: error.message });
        throw error;
      }

      // Step 2: Publish and validate Agent Cards for both agents
      const step2Start = Date.now();
      try {
        const clientCard = this.buildTestAgentCard(clientSpiffeId, 'A2A Integration Test Client Agent', ['urn:agentiam:capability:data-analysis']);
        const serverCard = this.buildTestAgentCard(serverSpiffeId, 'A2A Integration Test Server Agent', ['urn:agentiam:capability:report-generation', 'urn:agentiam:capability:data-analysis']);

        await Promise.all([
          this.agentCardService.validateAgentCard(clientCard as unknown as Record<string, unknown>),
          this.agentCardService.validateAgentCard(serverCard as unknown as Record<string, unknown>, {
            requiredCapabilities: ['urn:agentiam:capability:report-generation'],
          }),
        ]);
        steps.push({
          step: 'publish_and_validate_agent_cards',
          success: true,
          durationMs: Date.now() - step2Start,
          details: {
            clientCardCapabilities: clientCard.capabilities,
            serverCardCapabilities: serverCard.capabilities,
            identityVerified: true,
          },
        });
      } catch (error: any) {
        steps.push({ step: 'publish_and_validate_agent_cards', success: false, durationMs: Date.now() - step2Start, error: error.message });
        throw error;
      }

      // Step 3: Route discovery request through gateway (Task 19.5)
      const step3Start = Date.now();
      try {
        const discoveryRpc: A2AJsonRpcRequest = {
          jsonrpc: '2.0',
          method: A2A_METHODS.CAPABILITIES_LIST,
          params: {},
          id: 'discovery-1',
        };
        const context: A2AGatewayRequestContext = {
          clientAgentSpiffeId: clientSpiffeId,
          serverAgentSpiffeId: serverSpiffeId,
          method: A2A_METHODS.CAPABILITIES_LIST,
          correlationId,
          authHeader: 'Bearer test-integration-token',
        };
        const { routingResult, rpcResponse } = await this.processGatewayRequest(context, discoveryRpc);
        steps.push({
          step: 'gateway_capability_discovery',
          success: routingResult.allowed,
          durationMs: Date.now() - step3Start,
          details: {
            allowed: routingResult.allowed,
            authorizationDecision: routingResult.authorizationDecision,
            serverCapabilities: (rpcResponse?.result as any)?.capabilities || [],
          },
        });
        if (!routingResult.allowed) throw new Error(`Gateway denied discovery: ${routingResult.denyReason}`);
      } catch (error: any) {
        steps.push({ step: 'gateway_capability_discovery', success: false, durationMs: Date.now() - step3Start, error: error.message });
        throw error;
      }

      // Step 4: Submit an A2A task with Transaction Token
      const step4Start = Date.now();
      try {
        const taskResponse = await this.submitTask({
          clientAgentSpiffeId: clientSpiffeId,
          serverAgentSpiffeId: serverSpiffeId,
          taskDescription: 'Analyze data set and generate summary report',
          input: { dataSet: 'integration-test-data', format: 'csv' },
          taskIntent: 'data-analysis-and-reporting',
          requestedScopes: ['read:data', 'write:reports'],
          accessToken: 'test-access-token-integration',
          correlationId,
        });
        taskId = taskResponse.taskId;
        chainId = taskResponse.chainId;
        taskToken = taskResponse.taskToken;

        steps.push({
          step: 'submit_a2a_task',
          success: true,
          durationMs: Date.now() - step4Start,
          details: {
            taskId,
            chainId,
            status: taskResponse.status,
            tokenExpiresAt: taskResponse.tokenExpiresAt.toISOString(),
            correlationId,
          },
        });
      } catch (error: any) {
        steps.push({ step: 'submit_a2a_task', success: false, durationMs: Date.now() - step4Start, error: error.message });
        throw error;
      }

      // Step 5: Validate the task-scoped token
      const step5Start = Date.now();
      try {
        const validationResult = await this.taskTokenService.validateTaskToken(
          taskToken!,
          serverSpiffeId,
          taskId!,
        );
        steps.push({
          step: 'validate_task_token',
          success: validationResult.valid,
          durationMs: Date.now() - step5Start,
          details: {
            valid: validationResult.valid,
            taskId: validationResult.taskId,
            clientAgentSpiffeId: validationResult.clientAgentSpiffeId,
            scopes: validationResult.claims?.scope,
            chainId: validationResult.claims?.chain_id,
          },
        });
        if (!validationResult.valid) throw new Error(`Task token validation failed: ${validationResult.error}`);
      } catch (error: any) {
        steps.push({ step: 'validate_task_token', success: false, durationMs: Date.now() - step5Start, error: error.message });
        throw error;
      }

      // Step 6: Route an in-progress task method through gateway
      const step6Start = Date.now();
      try {
        const taskGetRpc: A2AJsonRpcRequest = {
          jsonrpc: '2.0',
          method: A2A_METHODS.TASK_GET,
          params: { taskId, taskToken },
          id: 'task-get-1',
        };
        const context: A2AGatewayRequestContext = {
          clientAgentSpiffeId: clientSpiffeId,
          serverAgentSpiffeId: serverSpiffeId,
          method: A2A_METHODS.TASK_GET,
          taskId,
          correlationId,
          authHeader: 'Bearer test-integration-token',
        };
        const { routingResult } = await this.processGatewayRequest(context, taskGetRpc);
        steps.push({
          step: 'gateway_task_get',
          success: routingResult.allowed,
          durationMs: Date.now() - step6Start,
          details: {
            allowed: routingResult.allowed,
            chainId: routingResult.chainId,
            appliedPolicies: routingResult.appliedPolicies,
          },
        });
        if (!routingResult.allowed) throw new Error(`Gateway denied task get: ${routingResult.denyReason}`);
      } catch (error: any) {
        steps.push({ step: 'gateway_task_get', success: false, durationMs: Date.now() - step6Start, error: error.message });
        throw error;
      }

      // Step 7: Complete the task and verify auto-revocation
      const step7Start = Date.now();
      try {
        const completedTask = await this.updateTaskStatus(taskId!, {
          taskId: taskId!,
          status: 'completed',
          message: 'Report generated successfully',
          output: { reportUrl: 'https://reports.agentiam.local/integration-test-report.pdf' },
          updatedAt: new Date(),
        });

        // Verify token is now invalid (auto-revoked)
        const revokedValidation = await this.taskTokenService.validateTaskToken(
          taskToken!,
          serverSpiffeId,
          taskId!,
        );

        steps.push({
          step: 'complete_task_and_verify_token_revocation',
          success: completedTask.status === 'completed' && !revokedValidation.valid,
          durationMs: Date.now() - step7Start,
          details: {
            taskStatus: completedTask.status,
            tokenRevokedOnCompletion: !revokedValidation.valid,
            revocationReason: revokedValidation.failureReason,
          },
        });

        if (revokedValidation.valid) {
          throw new Error('Task token should be revoked after task completion but is still valid');
        }
      } catch (error: any) {
        // If this was our own thrown error, re-throw; otherwise log and continue
        if (error.message.includes('should be revoked')) throw error;
        steps.push({ step: 'complete_task_and_verify_token_revocation', success: false, durationMs: Date.now() - step7Start, error: error.message });
        throw error;
      }

      // Step 8: Reconstruct delegation chain for audit
      const step8Start = Date.now();
      try {
        const chains = await this.delegationTracker.getChainsForTask(taskId!);
        const chain = chains[0];
        steps.push({
          step: 'reconstruct_delegation_chain',
          success: Boolean(chain && chain.totalHops > 0 && !chain.isActive),
          durationMs: Date.now() - step8Start,
          details: {
            chainId: chain?.chainId,
            totalHops: chain?.totalHops,
            rootClient: chain?.rootClientSpiffeId,
            terminalServer: chain?.terminalServerSpiffeId,
            isActive: chain?.isActive,
            correlationId: chain?.correlationId,
          },
        });
      } catch (error: any) {
        steps.push({ step: 'reconstruct_delegation_chain', success: false, durationMs: Date.now() - step8Start, error: error.message });
        throw error;
      }

      // Emit integration test completion audit event
      const systemAgentId = await this.getSystemAgentId();
      await this.auditService.emit({
        agentId: systemAgentId,
        resource: `a2a:integration-test:${correlationId}`,
        action: 'A2A_INTEGRATION_TEST_COMPLETED',
        authorizationDecision: 'ALLOW',
        correlationId,
        metadata: {
          success: true,
          totalSteps: steps.length,
          successfulSteps: steps.filter(s => s.success).length,
          taskId,
          chainId,
          totalDurationMs: Date.now() - testStartTime,
        },
      });

      this.logger.log(
        `A2A integration test passed: taskId=${taskId}, chainId=${chainId}, ` +
        `steps=${steps.length}, duration=${Date.now() - testStartTime}ms`,
      );

      return {
        success: true,
        clientAgentSpiffeId: clientSpiffeId,
        serverAgentSpiffeId: serverSpiffeId,
        steps,
        taskId,
        correlationId,
        chainId,
        totalDurationMs: Date.now() - testStartTime,
      };
    } catch (error: any) {
      this.logger.error(`A2A integration test failed: ${error.message}`);

      return {
        success: false,
        clientAgentSpiffeId: clientSpiffeId,
        serverAgentSpiffeId: serverSpiffeId,
        steps,
        taskId,
        correlationId,
        chainId,
        totalDurationMs: Date.now() - testStartTime,
        error: error.message,
      };
    }
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private async verifyActiveAgent(spiffeId: string): Promise<void> {
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId, deletedAt: null },
      select: { id: true, status: true },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${spiffeId}`);
    }

    if (agent.status !== 'ACTIVE') {
      throw new BadRequestException(`Agent is not active: ${spiffeId} (status: ${agent.status})`);
    }
  }

  private validateStatusTransition(
    currentStatus: A2ATaskStatus,
    newStatus: A2ATaskStatus,
  ): void {
    const terminalStates: A2ATaskStatus[] = ['completed', 'failed', 'cancelled'];

    // Normalize to lowercase
    const current = currentStatus.toLowerCase().replace('_', '-') as A2ATaskStatus;
    const next = newStatus.toLowerCase().replace('_', '-') as A2ATaskStatus;

    if (terminalStates.includes(current)) {
      throw new BadRequestException(
        `Cannot update task status: task is already in terminal state ${currentStatus}`,
      );
    }

    const validTransitions: Record<string, A2ATaskStatus[]> = {
      pending: ['in-progress', 'cancelled'],
      'in-progress': ['completed', 'failed', 'cancelled'],
    };

    const allowed = validTransitions[current] || [];
    if (!allowed.includes(next)) {
      throw new BadRequestException(
        `Invalid status transition: ${current} → ${next}. ` +
        `Allowed transitions: ${allowed.join(', ')}`,
      );
    }
  }

  private mapTask(task: {
    id: string;
    clientAgentSpiffeId: string;
    serverAgentSpiffeId: string;
    status: string;
    taskDescription: string;
    taskIntent: string;
    input: unknown;
    output: unknown;
    errorMessage: string | null;
    correlationId: string;
    chainId: string;
    requestedScopes: string[];
    tokenFingerprint: string | null;
    tokenExpiresAt: Date | null;
    createdAt: Date;
    updatedAt: Date;
    completedAt: Date | null;
  }): A2ATask {
    // Map Prisma status (UPPER_CASE) to A2A status (lowercase with hyphens)
    const statusMap: Record<string, A2ATaskStatus> = {
      PENDING: 'pending',
      IN_PROGRESS: 'in-progress',
      COMPLETED: 'completed',
      FAILED: 'failed',
      CANCELLED: 'cancelled',
    };

    return {
      id: task.id,
      clientAgentSpiffeId: task.clientAgentSpiffeId,
      serverAgentSpiffeId: task.serverAgentSpiffeId,
      status: statusMap[task.status] || 'pending',
      taskDescription: task.taskDescription,
      taskIntent: task.taskIntent,
      input: (task.input as Record<string, unknown>) || {},
      output: task.output as Record<string, unknown> | undefined,
      errorMessage: task.errorMessage || undefined,
      correlationId: task.correlationId,
      chainId: task.chainId,
      requestedScopes: task.requestedScopes,
      tokenFingerprint: task.tokenFingerprint || undefined,
      tokenExpiresAt: task.tokenExpiresAt || undefined,
      createdAt: task.createdAt,
      updatedAt: task.updatedAt,
      completedAt: task.completedAt || undefined,
    };
  }

  private buildTestAgentCard(spiffeId: string, name: string, capabilities: string[]): A2AAgentCard {
    const trustDomain = spiffeId.split('//')[1].split('/')[0];
    return {
      agentId: spiffeId,
      name,
      description: `Integration test agent: ${name}`,
      version: '1.0.0',
      protocolVersion: '0.3',
      capabilities,
      taskEndpoint: `https://${trustDomain}/a2a/tasks`,
      security: [
        {
          type: 'oauth2',
          tokenEndpoint: `https://${trustDomain}/oauth2/token`,
          requiredScopes: ['a2a:tasks'],
        },
      ],
      trustDomain,
      issuedAt: new Date().toISOString(),
    };
  }

  private async ensureTestAgent(spiffeId: string, name: string): Promise<{ id: string }> {
    const existing = await this.prisma.agent.findFirst({
      where: { spiffeId, deletedAt: null },
      select: { id: true },
    });

    if (existing) {
      // Ensure agent is active for the test
      await this.prisma.agent.update({
        where: { id: existing.id },
        data: { status: 'ACTIVE' },
      });
      return existing;
    }

    // Parse SPIFFE ID components
    const withoutScheme = spiffeId.replace('spiffe://', '');
    const parts = withoutScheme.split('/');
    const trustDomain = parts[0];

    return this.prisma.agent.create({
      data: {
        spiffeId,
        name,
        agentType: 'AUTONOMOUS',
        status: 'ACTIVE',
        autonomyLevel: 'SEMI_AUTONOMOUS',
        deploymentEnvironment: 'DEVELOPMENT',
        trustDomain,
        organization: parts[1] || 'test',
        team: parts[2] || 'a2a',
        instanceId: parts[parts.length - 1] || 'integration',
        capabilityManifest: {
          create: {
            capabilities: ['a2a:test'],
            allowedTools: [],
            allowedResources: [],
            maxDelegationDepth: 3,
            riskTier: 'LOW',
          },
        },
      },
      select: { id: true },
    });
  }

  private async getAgentIdBySpiffeId(spiffeId: string): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId, deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }

  private async getSystemAgentId(): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { name: 'AgentIAM Platform', deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }
}
