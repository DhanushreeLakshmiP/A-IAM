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
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { BehavioralAnomalyService } from './behavioral-anomaly.service';
import { BaselineEngineService } from './baseline-engine.service';
import { DriftDetectorService } from './drift-detector.service';
import { AnomalyCibaEscalationService } from './anomaly-ciba-escalation.service';
import {
  IngestActivityDto,
  UpdateThresholdsDto,
  QueryAnomalyScoresDto,
} from './dto/behavioral-anomaly.dto';

/**
 * Behavioral Anomaly Detection Controller — Sprint 14
 *
 * REST API for:
 * - Activity ingestion and anomaly scoring
 * - Baseline management
 * - Anomaly dashboard (Task 14.4)
 * - Threshold configuration
 * - CIBA escalation management
 *
 * Per FR-13: "The platform SHALL apply ML-based behavioral analytics
 * to detect agents deviating from established patterns."
 */
@ApiTags('Behavioral Anomaly Detection')
@Controller('anomaly')
export class BehavioralAnomalyController {
  constructor(
    private readonly anomalyService: BehavioralAnomalyService,
    private readonly baselineEngine: BaselineEngineService,
    private readonly driftDetector: DriftDetectorService,
    private readonly cibaEscalation: AnomalyCibaEscalationService,
  ) {}

  // ─── Activity Ingestion ──────────────────────────────────────────────────

  @Post('activity')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Ingest agent activity and compute anomaly score' })
  @ApiResponse({ status: 201, description: 'Activity ingested and scored' })
  async ingestActivity(@Body() dto: IngestActivityDto) {
    return this.anomalyService.ingestAndScore(dto);
  }

  // ─── Dashboard Endpoints (Task 14.4) ─────────────────────────────────────

  @Get('dashboard/overview')
  @ApiOperation({ summary: 'Get anomaly dashboard overview' })
  @ApiResponse({ status: 200, description: 'Dashboard overview with aggregate metrics' })
  async getDashboardOverview() {
    return this.anomalyService.getDashboardOverview();
  }

  @Get('dashboard/agents')
  @ApiOperation({ summary: 'Get per-agent anomaly summaries for dashboard' })
  @ApiResponse({ status: 200, description: 'List of agent anomaly summaries' })
  async getAgentSummaries(
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.anomalyService.getAgentSummaries(page || 1, limit || 20);
  }

  @Get('dashboard/agents/:agentSpiffeId/timeline')
  @ApiOperation({ summary: 'Get anomaly score timeline for trend charts' })
  @ApiParam({ name: 'agentSpiffeId', description: 'Agent SPIFFE ID' })
  @ApiResponse({ status: 200, description: 'Anomaly score timeline' })
  async getAgentTimeline(
    @Param('agentSpiffeId') agentSpiffeId: string,
    @Query('hours') hours?: number,
  ) {
    return this.driftDetector.getTimeline(agentSpiffeId, hours || 24);
  }

  // ─── Anomaly Scores ──────────────────────────────────────────────────────

  @Get('scores')
  @ApiOperation({ summary: 'Query anomaly scores with filters' })
  @ApiResponse({ status: 200, description: 'Paginated anomaly scores' })
  async queryScores(@Query() query: QueryAnomalyScoresDto) {
    return this.driftDetector.queryScores({
      ...query,
      startDate: query.startDate ? new Date(query.startDate) : undefined,
      endDate: query.endDate ? new Date(query.endDate) : undefined,
    });
  }

  @Get('scores/:agentSpiffeId/current')
  @ApiOperation({ summary: 'Get current real-time anomaly score for an agent' })
  @ApiParam({ name: 'agentSpiffeId', description: 'Agent SPIFFE ID' })
  @ApiResponse({ status: 200, description: 'Current anomaly score' })
  async getCurrentScore(@Param('agentSpiffeId') agentSpiffeId: string) {
    return this.driftDetector.getCurrentScore(agentSpiffeId);
  }

  // ─── Baselines ───────────────────────────────────────────────────────────

  @Get('baselines')
  @ApiOperation({ summary: 'List all behavioral baselines' })
  @ApiResponse({ status: 200, description: 'Paginated baselines' })
  async listBaselines(
    @Query('page') page?: number,
    @Query('limit') limit?: number,
  ) {
    return this.baselineEngine.listBaselines(page || 1, limit || 20);
  }

  @Get('baselines/:agentSpiffeId')
  @ApiOperation({ summary: 'Get behavioral baseline for an agent' })
  @ApiParam({ name: 'agentSpiffeId', description: 'Agent SPIFFE ID' })
  @ApiResponse({ status: 200, description: 'Agent behavioral baseline' })
  async getBaseline(@Param('agentSpiffeId') agentSpiffeId: string) {
    return this.baselineEngine.getBaseline(agentSpiffeId);
  }

  @Post('baselines/:agentSpiffeId/initialize')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Initialize a behavioral baseline for an agent' })
  @ApiParam({ name: 'agentSpiffeId', description: 'Agent SPIFFE ID' })
  @ApiResponse({ status: 201, description: 'Baseline initialized' })
  async initializeBaseline(
    @Param('agentSpiffeId') agentSpiffeId: string,
    @Body('agentId') agentId: string,
  ) {
    await this.baselineEngine.initializeBaseline(agentSpiffeId, agentId);
    return { message: 'Baseline initialized — learning period started', agentSpiffeId };
  }

  @Post('baselines/:agentSpiffeId/retrain')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Retrain a behavioral baseline from historical data' })
  @ApiParam({ name: 'agentSpiffeId', description: 'Agent SPIFFE ID' })
  @ApiResponse({ status: 200, description: 'Baseline retrained' })
  async retrainBaseline(@Param('agentSpiffeId') agentSpiffeId: string) {
    const model = await this.baselineEngine.retrainBaseline(agentSpiffeId);
    return { message: 'Baseline retrained', agentSpiffeId, model };
  }

  // ─── Thresholds ──────────────────────────────────────────────────────────

  @Get('thresholds')
  @ApiOperation({ summary: 'Get current anomaly detection thresholds' })
  @ApiResponse({ status: 200, description: 'Current threshold configuration' })
  getThresholds() {
    return this.driftDetector.getThresholds();
  }

  @Put('thresholds')
  @ApiOperation({ summary: 'Update anomaly detection thresholds' })
  @ApiResponse({ status: 200, description: 'Updated threshold configuration' })
  updateThresholds(@Body() dto: UpdateThresholdsDto) {
    return this.driftDetector.updateThresholds(dto);
  }

  // ─── CIBA Escalation (Task 14.5) ─────────────────────────────────────────

  @Get('escalations')
  @ApiOperation({ summary: 'Get pending CIBA escalations' })
  @ApiResponse({ status: 200, description: 'Pending CIBA escalations' })
  async getPendingEscalations(@Query('agentSpiffeId') agentSpiffeId?: string) {
    return this.cibaEscalation.getPendingEscalations(agentSpiffeId);
  }

  @Get('escalations/:agentSpiffeId/history')
  @ApiOperation({ summary: 'Get CIBA escalation history for an agent' })
  @ApiParam({ name: 'agentSpiffeId', description: 'Agent SPIFFE ID' })
  @ApiResponse({ status: 200, description: 'CIBA escalation history' })
  async getEscalationHistory(
    @Param('agentSpiffeId') agentSpiffeId: string,
    @Query('limit') limit?: number,
  ) {
    return this.cibaEscalation.getEscalationHistory(agentSpiffeId, limit || 20);
  }

  @Post('escalations/:escalationId/resolve')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Resolve a CIBA escalation (approve/deny)' })
  @ApiParam({ name: 'escalationId', description: 'Escalation ID' })
  @ApiResponse({ status: 200, description: 'Escalation resolved' })
  async resolveEscalation(
    @Param('escalationId') escalationId: string,
    @Body('decision') decision: 'APPROVED' | 'DENIED' | 'TIMEOUT',
  ) {
    await this.cibaEscalation.resolveEscalation(escalationId, decision);
    return { message: `Escalation ${decision.toLowerCase()}`, escalationId };
  }
}
