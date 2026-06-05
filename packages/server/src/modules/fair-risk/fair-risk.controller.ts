import {
  Controller,
  Post,
  Get,
  Body,
  Param,
  HttpCode,
  HttpStatus,
  Query,
} from '@nestjs/common';
import { FairRiskService } from './fair-risk.service';
import { ComputeAgentRiskDto, RefreshAllRisksDto } from './dto/fair-risk.dto';

/**
 * FAIR Risk Quantification Controller — Sprint 23
 *
 * REST API for AIMS Layer 9 risk quantification:
 * - Task 23.1: Compute per-agent FAIR risk (LEF, LM, Monte Carlo)
 * - Task 23.2: Risk dashboard with ranked agents and remediation
 */
@Controller('fair-risk')
export class FairRiskController {
  constructor(private readonly fairRiskService: FairRiskService) {}

  /**
   * POST /api/v1/fair-risk/compute
   * Compute FAIR risk for a specific agent.
   */
  @Post('compute')
  @HttpCode(HttpStatus.OK)
  async computeAgentRisk(@Body() dto: ComputeAgentRiskDto) {
    return this.fairRiskService.computeAgentRisk(dto.agentSpiffeId, {
      monteCarloIterations: dto.monteCarloIterations,
      confidenceLevel: dto.confidenceLevel,
    });
  }

  /**
   * GET /api/v1/fair-risk/agents/:spiffeId
   * Get FAIR risk for a specific agent by SPIFFE ID.
   */
  @Get('agents/:spiffeId(*)')
  async getAgentRisk(
    @Param('spiffeId') spiffeId: string,
    @Query('iterations') iterations?: string,
    @Query('confidenceLevel') confidenceLevel?: string,
  ) {
    return this.fairRiskService.computeAgentRisk(spiffeId, {
      monteCarloIterations: iterations ? parseInt(iterations, 10) : undefined,
      confidenceLevel: confidenceLevel ? parseFloat(confidenceLevel) : undefined,
    });
  }

  /**
   * GET /api/v1/fair-risk/dashboard
   * Get the risk prioritization dashboard (top-10 riskiest agents, platform stats).
   */
  @Get('dashboard')
  async getRiskDashboard() {
    return this.fairRiskService.getRiskDashboard();
  }

  /**
   * POST /api/v1/fair-risk/refresh
   * Refresh risk scores for all agents (or incremental refresh for stale scores).
   */
  @Post('refresh')
  @HttpCode(HttpStatus.OK)
  async refreshAllRisks(@Body() dto: RefreshAllRisksDto) {
    return this.fairRiskService.refreshAllRisks({
      incrementalOnly: dto.incrementalOnly,
      refreshThresholdHours: dto.refreshThresholdHours,
    });
  }
}
