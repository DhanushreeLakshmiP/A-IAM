import {
  Controller,
  Get,
  Post,
  Delete,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import {
  ApiTags,
  ApiOperation,
  ApiResponse,
  ApiBody,
  ApiParam,
  ApiQuery,
} from '@nestjs/swagger';
import { DacService } from './dac.service';
import { DacSignalAggregatorService } from './dac-signal-aggregator.service';
import { CreateDacOverrideDto, GetDecisionHistoryQueryDto } from './dto/dac-override.dto';
import type {
  DacOverride,
  DacAgentDashboardState,
  DacHistoryEntry,
  DacDecisionOutcome,
} from '@agentiam/shared';

/**
 * DAC Controller — Sprint 30 (Phase 5)
 *
 * Exposes the DAC operational API:
 *   GET    /v1/dac/agents/:agentId/state      — Dashboard: current signals + decision (Task 30.5)
 *   GET    /v1/dac/agents/:agentId/history    — 30-day decision history (Task 30.5)
 *   POST   /v1/dac/overrides                  — Create admin override (Task 30.6)
 *   GET    /v1/dac/overrides                  — List active overrides (Task 30.6)
 *   DELETE /v1/dac/overrides/:agentId         — Remove override for agent (Task 30.6)
 *
 * AIMS Layer: L6 (Authorization), L7 (Observability)
 */
@ApiTags('Dynamic Access Control (DAC)')
@Controller('v1/dac')
export class DacController {
  private readonly logger = new Logger(DacController.name);

  constructor(
    private readonly dacService: DacService,
    private readonly signalAggregator: DacSignalAggregatorService,
  ) {}

  // ─── Task 30.5: Dashboard Endpoints ─────────────────────────────────────────

  /**
   * Get the real-time DAC dashboard state for an agent.
   *
   * Returns:
   * - Current signal state (anomaly score, CAEP state, JIT grants)
   * - Active admin override (if any)
   * - Last evaluated decision
   *
   * Acceptance criteria (Task 30.5):
   * "Dashboard renders real-time DAC state per agent; signals panel shows contributing factors"
   */
  @Get('agents/:agentId/state')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Get real-time DAC state for an agent',
    description:
      'Returns current signal state, active override, and last decision for an agent. ' +
      'Used by the DAC signals dashboard.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent database UUID' })
  @ApiResponse({
    status: 200,
    description: 'Agent DAC state returned',
  })
  async getAgentState(
    @Param('agentId') agentId: string,
  ): Promise<DacAgentDashboardState> {
    this.logger.debug(`DAC dashboard state request: agent=${agentId}`);
    return this.dacService.getAgentDashboardState(agentId);
  }

  /**
   * Get 30-day decision history for an agent.
   *
   * Acceptance criteria (Task 30.5):
   * "History filterable by time/decision"
   */
  @Get('agents/:agentId/history')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: '30-day DAC decision history for an agent',
    description:
      'Returns decision history entries in reverse chronological order. ' +
      'Filterable by time range and decision outcome.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent database UUID' })
  @ApiQuery({ name: 'since', required: false, description: 'Unix timestamp (ms) — filter entries after this time' })
  @ApiQuery({ name: 'limit', required: false, description: 'Max entries to return (default 100)' })
  @ApiQuery({ name: 'decision', required: false, enum: ['ALLOW', 'DENY', 'ESCALATE'], description: 'Filter by outcome' })
  @ApiResponse({
    status: 200,
    description: 'Decision history returned',
  })
  async getDecisionHistory(
    @Param('agentId') agentId: string,
    @Query('since') since?: string,
    @Query('limit') limit?: string,
    @Query('decision') decision?: string,
  ): Promise<{ agent_id: string; entries: DacHistoryEntry[]; total: number }> {
    const entries = await this.dacService.getDecisionHistory(agentId, {
      since: since ? parseInt(since, 10) : undefined,
      limit: limit ? parseInt(limit, 10) : undefined,
      decision: decision as DacDecisionOutcome | undefined,
    });

    return { agent_id: agentId, entries, total: entries.length };
  }

  // ─── Task 30.6: Admin Override API ──────────────────────────────────────────

  /**
   * Create or replace an admin override for an agent.
   *
   * Forces a specific DAC decision (ALLOW or DENY) regardless of live signals.
   * Used during incident response, testing, and controlled maintenance windows.
   *
   * Acceptance criteria (Task 30.6):
   * - Override persisted with admin identity
   * - Expires after TTL
   * - Audit entry logged
   * - Dashboard shows active overrides
   */
  @Post('overrides')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Create an admin DAC override',
    description:
      'Force a specific ALLOW or DENY decision for an agent, bypassing signal evaluation. ' +
      'The override expires after the specified TTL. Any existing override for the agent is replaced.',
  })
  @ApiBody({ type: CreateDacOverrideDto })
  @ApiResponse({ status: 201, description: 'Override created successfully' })
  @ApiResponse({ status: 400, description: 'Invalid request body' })
  async createOverride(
    @Body() dto: CreateDacOverrideDto,
  ): Promise<{ override: DacOverride; message: string }> {
    this.logger.log(
      `DAC override create request: agent=${dto.agentId}, decision=${dto.decision}, admin=${dto.adminId}`,
    );

    const override = await this.dacService.setOverride({
      agent_id: dto.agentId,
      decision: dto.decision,
      reason: dto.reason,
      ttl_seconds: dto.ttlSeconds,
      admin_id: dto.adminId,
    });

    return {
      override,
      message: `Override created: agent ${dto.agentId} will return ${dto.decision} for ${dto.ttlSeconds}s`,
    };
  }

  /**
   * List all currently active admin overrides.
   *
   * Acceptance criteria (Task 30.6): "dashboard shows active overrides"
   */
  @Get('overrides')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'List all active DAC admin overrides',
    description: 'Returns all non-expired admin overrides across all agents.',
  })
  @ApiResponse({ status: 200, description: 'Active overrides listed' })
  async listOverrides(): Promise<{ overrides: DacOverride[]; count: number }> {
    const overrides = await this.dacService.listOverrides();
    return { overrides, count: overrides.length };
  }

  /**
   * Delete an admin override for a specific agent.
   *
   * Returns the agent to normal signal-based DAC evaluation immediately.
   */
  @Delete('overrides/:agentId')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Delete a DAC admin override',
    description:
      'Removes the active override for the specified agent. ' +
      'Signal-based DAC evaluation resumes immediately.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent database UUID whose override to remove' })
  @ApiResponse({ status: 200, description: 'Override deleted' })
  @ApiResponse({ status: 404, description: 'No active override found for agent' })
  async deleteOverride(
    @Param('agentId') agentId: string,
  ): Promise<{ agent_id: string; deleted: boolean; message: string }> {
    const deleted = await this.dacService.deleteOverride(agentId);

    if (!deleted) {
      throw new NotFoundException(`No active DAC override found for agent: ${agentId}`);
    }

    return {
      agent_id: agentId,
      deleted: true,
      message: `Override removed — agent ${agentId} returned to signal-based DAC evaluation`,
    };
  }

  // ─── Signal State Management (for signal aggregator) ────────────────────────

  /**
   * Get the raw signal state for an agent (for diagnostics).
   */
  @Get('agents/:agentId/signals')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'Get raw DAC signal state for an agent' })
  @ApiParam({ name: 'agentId', description: 'Agent database UUID' })
  @ApiResponse({ status: 200, description: 'Signal state returned' })
  async getSignalState(@Param('agentId') agentId: string) {
    const state = await this.signalAggregator.getSignalState(agentId);
    return { agent_id: agentId, signal_state: state, snapshot_at: Date.now() };
  }
}
