import {
  Controller,
  Post,
  Get,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { CibaService } from './ciba.service';
import {
  InitiateCibaDto,
  PollCibaDto,
  EvaluateCibaEscalationDto,
  RegisterCibaEscalationPolicyDto,
  ConfigureCibaTimeoutDto,
} from './dto/ciba.dto';
import { v4 as uuidv4 } from 'uuid';

/**
 * CIBA Human-in-the-Loop Authorization Controller — Sprint 10
 *
 * REST API for CIBA flows (Tasks 10.1–10.3):
 * - Initiate CIBA backchannel auth requests
 * - Poll for human sponsor approval/denial
 * - Evaluate CIBA escalation policies
 * - Manage escalation policies and timeout configuration
 */
@ApiTags('CIBA — Human-in-the-Loop Authorization')
@Controller('api/v1/ciba')
export class CibaController {
  constructor(private readonly cibaService: CibaService) {}

  // ─── Task 10.1: CIBA Flow ───────────────────────────────────────────────

  @Post('initiate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Initiate CIBA backchannel authentication request' })
  @ApiResponse({ status: 200, description: 'CIBA request initiated; poll for result' })
  async initiateCiba(@Body() dto: InitiateCibaDto) {
    return this.cibaService.initiateCibaRequest({
      agentSpiffeId: dto.agentSpiffeId,
      agentId: '',
      loginHint: dto.loginHint,
      bindingMessage: dto.bindingMessage,
      requestedScopes: dto.requestedScopes,
      resource: dto.resource,
      action: dto.action,
      correlationId: uuidv4(),
      requestedExpiry: dto.requestedExpiry,
    });
  }

  @Post('poll')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Poll for CIBA authentication result' })
  @ApiResponse({ status: 200, description: 'Current CIBA request status' })
  async pollCibaResult(@Body() dto: PollCibaDto) {
    return this.cibaService.pollCibaResult(dto.authReqId);
  }

  @Post(':authReqId/approve')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Approve a CIBA request (dev/test helper)' })
  @ApiResponse({ status: 200, description: 'CIBA request approved' })
  async approveCiba(@Param('authReqId') authReqId: string) {
    return this.cibaService.approveCibaRequest(authReqId);
  }

  @Post(':authReqId/deny')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Deny a CIBA request (dev/test helper)' })
  @ApiResponse({ status: 200, description: 'CIBA request denied' })
  async denyCiba(@Param('authReqId') authReqId: string) {
    return this.cibaService.denyCibaRequest(authReqId);
  }

  // ─── Task 10.2: Escalation Policies ─────────────────────────────────────

  @Post('escalation/evaluate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Evaluate CIBA escalation policies for an action' })
  @ApiResponse({ status: 200, description: 'Escalation evaluation result' })
  async evaluateEscalation(@Body() dto: EvaluateCibaEscalationDto) {
    return this.cibaService.evaluateEscalation(
      dto.agentSpiffeId,
      dto.resource,
      dto.action,
      {
        actionSensitivity: dto.actionSensitivity,
        dataClassification: dto.dataClassification,
        transactionValue: dto.transactionValue,
        agentRiskScore: dto.agentRiskScore,
      },
    );
  }

  @Get('escalation/policies')
  @ApiOperation({ summary: 'List all CIBA escalation policies' })
  @ApiResponse({ status: 200, description: 'List of escalation policies' })
  async listEscalationPolicies() {
    return this.cibaService.listEscalationPolicies();
  }

  @Post('escalation/policies')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register a CIBA escalation policy' })
  @ApiResponse({ status: 201, description: 'Policy registered' })
  async registerEscalationPolicy(@Body() dto: RegisterCibaEscalationPolicyDto) {
    const policyId = uuidv4();
    this.cibaService.registerEscalationPolicy({
      id: policyId,
      name: dto.name,
      description: dto.description,
      conditions: dto.conditions as any,
      enabled: dto.enabled ?? true,
      priority: dto.priority ?? 50,
    });
    return { id: policyId, name: dto.name, status: 'registered' };
  }

  // ─── Task 10.3: Timeout Configuration ────────────────────────────────────

  @Get('timeout/config')
  @ApiOperation({ summary: 'Get CIBA timeout configuration' })
  @ApiResponse({ status: 200, description: 'Current timeout configuration' })
  async getTimeoutConfig() {
    return this.cibaService.getTimeoutConfig();
  }

  @Post('timeout/config')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Update CIBA timeout configuration' })
  @ApiResponse({ status: 200, description: 'Updated timeout configuration' })
  async setTimeoutConfig(@Body() dto: ConfigureCibaTimeoutDto) {
    return this.cibaService.setTimeoutConfig({
      defaultTimeoutSeconds: dto.defaultTimeoutSeconds,
      maxTimeoutSeconds: dto.maxTimeoutSeconds,
      maxRetries: dto.maxRetries,
      timeoutFallback: dto.timeoutFallback as any,
    });
  }

  // ─── Request History ────────────────────────────────────────────────────

  @Get('requests')
  @ApiOperation({ summary: 'Get CIBA request history' })
  @ApiResponse({ status: 200, description: 'CIBA request history' })
  async getRequestHistory(
    @Query('agentSpiffeId') agentSpiffeId?: string,
    @Query('status') status?: string,
    @Query('limit') limit?: string,
    @Query('offset') offset?: string,
  ) {
    return this.cibaService.getRequestHistory({
      agentSpiffeId,
      status,
      limit: limit ? parseInt(limit, 10) : undefined,
      offset: offset ? parseInt(offset, 10) : undefined,
    });
  }

  @Get('requests/pending/:agentSpiffeId')
  @ApiOperation({ summary: 'Get pending CIBA requests for an agent' })
  @ApiResponse({ status: 200, description: 'Pending CIBA requests' })
  async getPendingRequests(@Param('agentSpiffeId') agentSpiffeId: string) {
    return this.cibaService.getPendingRequests(agentSpiffeId);
  }
}
