import {
  Controller,
  Get,
  Post,
  Put,
  Patch,
  Param,
  Body,
  Query,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { ShadowAgentDiscoveryService } from './shadow-agent-discovery.service';
import { QuarantineWorkflowService } from './quarantine-workflow.service';
import { DiscoverySchedulerService } from './discovery-scheduler.service';
import {
  TriggerDiscoveryScanDto,
  CreateScheduledScanDto,
  UpdateScheduledScanDto,
  QuarantineShadowAgentDto,
  DismissShadowAgentDto,
  RegisterShadowAgentDto,
  QueryShadowAgentsDto,
} from './dto/shadow-discovery.dto';

/**
 * Shadow Agent Discovery Controller — Sprint 15
 *
 * REST API for:
 * - Triggering manual and scheduled discovery scans
 * - Viewing and managing shadow agents (quarantine/block/dismiss/register)
 * - Discovery dashboard data (Task 15.5)
 * - Scheduled scan configuration (Task 15.6)
 * - Delta reports for scan comparison
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered AI agents
 * through network traffic analysis, API gateway log inspection, cloud provider scanning,
 * and MCP server enumeration."
 */
@ApiTags('Shadow Agent Discovery')
@Controller('discovery')
export class ShadowAgentDiscoveryController {
  constructor(
    private readonly discoveryService: ShadowAgentDiscoveryService,
    private readonly quarantineWorkflow: QuarantineWorkflowService,
    private readonly scheduler: DiscoverySchedulerService,
  ) {}

  // ─── Discovery Scans ──────────────────────────────────────────────────────

  /**
   * POST /v1/discovery/scans — Trigger a manual discovery scan.
   */
  @Post('scans')
  @HttpCode(HttpStatus.ACCEPTED)
  @ApiOperation({
    summary: 'Trigger a manual shadow agent discovery scan (Task 15.1–15.3)',
    description:
      'Executes network traffic analysis, cloud provider scanning, and MCP server enumeration in parallel.',
  })
  @ApiResponse({ status: 202, description: 'Scan accepted and running' })
  async triggerScan(@Body() dto: TriggerDiscoveryScanDto) {
    const result = await this.discoveryService.runDiscoveryScan(
      dto.sources,
      dto.scanConfig ?? {},
      { triggeredBy: 'MANUAL', runName: dto.name },
    );
    return {
      message: 'Discovery scan completed',
      runId: result.id,
      shadowAgentsFound: result.shadowAgentsFound,
      newAgentsFound: result.newAgentsFound,
      quarantinedCount: result.quarantinedCount,
    };
  }

  @Get('scans')
  @ApiOperation({ summary: 'List past discovery runs' })
  @ApiResponse({ status: 200, description: 'Paginated discovery runs' })
  async listRuns(
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.discoveryService.listDiscoveryRuns(page || 1, limit || 20);
  }

  @Get('scans/:runId/delta')
  @ApiOperation({
    summary: 'Get delta report for a discovery run (Task 15.6)',
    description: 'Compares run with previous run to show new/removed agents.',
  })
  @ApiParam({ name: 'runId', description: 'Discovery run ID' })
  @ApiResponse({ status: 200, description: 'Delta report' })
  async getDeltaReport(@Param('runId') runId: string) {
    return this.scheduler.generateDeltaReport(runId);
  }

  // ─── Shadow Agent Management ──────────────────────────────────────────────

  /**
   * GET /v1/discovery/agents — List shadow agents with filtering and recommendations.
   */
  @Get('agents')
  @ApiOperation({
    summary: 'List shadow agents with status, risk score, and recommended actions (Task 15.5)',
  })
  @ApiResponse({ status: 200, description: 'Paginated shadow agents with recommendations' })
  async listShadowAgents(@Query() query: QueryShadowAgentsDto) {
    return this.discoveryService.listShadowAgents({
      page: query.page,
      limit: query.limit,
      status: query.status,
      source: query.source,
      cloudProvider: query.cloudProvider,
      minRiskScore: query.minRiskScore,
    });
  }

  @Get('agents/:id')
  @ApiOperation({ summary: 'Get a single shadow agent by ID' })
  @ApiParam({ name: 'id', description: 'Shadow agent ID' })
  @ApiResponse({ status: 200, description: 'Shadow agent with recommendation' })
  async getShadowAgent(@Param('id') id: string) {
    return this.discoveryService.getShadowAgent(id);
  }

  /**
   * POST /v1/discovery/agents/:id/quarantine — Quarantine a shadow agent (Task 15.4).
   */
  @Post('agents/:id/quarantine')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Quarantine a shadow agent (Task 15.4)' })
  @ApiParam({ name: 'id', description: 'Shadow agent ID' })
  @ApiResponse({ status: 200, description: 'Shadow agent quarantined' })
  async quarantineAgent(
    @Param('id') id: string,
    @Body() dto: QuarantineShadowAgentDto,
  ) {
    await this.quarantineWorkflow.quarantine(id, dto.reason);
    return { message: 'Shadow agent quarantined', shadowAgentId: id };
  }

  /**
   * POST /v1/discovery/agents/:id/block — Block a shadow agent.
   */
  @Post('agents/:id/block')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Block a shadow agent from any future access' })
  @ApiParam({ name: 'id', description: 'Shadow agent ID' })
  @ApiResponse({ status: 200, description: 'Shadow agent blocked' })
  async blockAgent(
    @Param('id') id: string,
    @Body('reason') reason: string,
  ) {
    await this.quarantineWorkflow.block(id, reason ?? 'Blocked by administrator');
    return { message: 'Shadow agent blocked', shadowAgentId: id };
  }

  /**
   * POST /v1/discovery/agents/:id/dismiss — Dismiss a shadow agent (false positive).
   */
  @Post('agents/:id/dismiss')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Dismiss a shadow agent as a false positive' })
  @ApiParam({ name: 'id', description: 'Shadow agent ID' })
  @ApiResponse({ status: 200, description: 'Shadow agent dismissed' })
  async dismissAgent(
    @Param('id') id: string,
    @Body() dto: DismissShadowAgentDto,
  ) {
    await this.quarantineWorkflow.dismiss(id, dto.reason);
    return { message: 'Shadow agent dismissed', shadowAgentId: id };
  }

  /**
   * POST /v1/discovery/agents/:id/register — Link shadow agent to registered agent.
   */
  @Post('agents/:id/register')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Link a shadow agent to a formally registered AgentIAM agent',
  })
  @ApiParam({ name: 'id', description: 'Shadow agent ID' })
  @ApiResponse({ status: 200, description: 'Shadow agent linked to registered agent' })
  async registerAgent(
    @Param('id') id: string,
    @Body() dto: RegisterShadowAgentDto,
  ) {
    await this.quarantineWorkflow.markAsRegistered(id, dto.registeredAgentId);
    return {
      message: 'Shadow agent linked to registered agent',
      shadowAgentId: id,
      registeredAgentId: dto.registeredAgentId,
    };
  }

  // ─── Discovery Dashboard (Task 15.5) ─────────────────────────────────────

  /**
   * GET /v1/discovery/dashboard — Discovery dashboard overview.
   */
  @Get('dashboard')
  @ApiOperation({
    summary: 'Get discovery dashboard overview (Task 15.5)',
    description:
      'Aggregate metrics: total discovered, quarantined, registered, high-risk, last scan time, source breakdowns.',
  })
  @ApiResponse({ status: 200, description: 'Discovery dashboard overview' })
  async getDashboard() {
    return this.discoveryService.getDashboardOverview();
  }

  // ─── Scheduled Scans (Task 15.6) ─────────────────────────────────────────

  /**
   * POST /v1/discovery/scheduled-scans — Create a scheduled scan.
   */
  @Post('scheduled-scans')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Create a scheduled discovery scan (Task 15.6)',
    description: 'Configure hourly/daily/weekly scans with optional CMDB sync via ServiceNow.',
  })
  @ApiResponse({ status: 201, description: 'Scheduled scan created' })
  async createScheduledScan(@Body() dto: CreateScheduledScanDto) {
    const result = await this.scheduler.createScheduledScan({
      name: dto.name,
      description: dto.description,
      frequency: dto.frequency,
      sources: dto.sources,
      scanConfig: dto.scanConfig,
      cmdbEnabled: dto.cmdbEnabled,
      cmdbUrl: dto.cmdbUrl,
    });

    return {
      message: 'Scheduled scan created',
      id: result.id,
      nextRunAt: result.nextRunAt,
    };
  }

  @Get('scheduled-scans')
  @ApiOperation({ summary: 'List all scheduled scans' })
  @ApiResponse({ status: 200, description: 'List of scheduled scans' })
  async listScheduledScans() {
    return this.scheduler.listScheduledScans();
  }

  @Put('scheduled-scans/:id')
  @ApiOperation({ summary: 'Update a scheduled scan configuration' })
  @ApiParam({ name: 'id', description: 'Scheduled scan ID' })
  @ApiResponse({ status: 200, description: 'Scheduled scan updated' })
  async updateScheduledScan(
    @Param('id') id: string,
    @Body() dto: UpdateScheduledScanDto,
  ) {
    await this.scheduler.updateScheduledScan(id, {
      enabled: dto.enabled,
      frequency: dto.frequency,
      sources: dto.sources,
      scanConfig: dto.scanConfig,
      cmdbEnabled: dto.cmdbEnabled,
      cmdbUrl: dto.cmdbUrl,
    });
    return { message: 'Scheduled scan updated', id };
  }
}
