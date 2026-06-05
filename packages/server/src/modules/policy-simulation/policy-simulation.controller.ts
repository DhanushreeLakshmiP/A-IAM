import {
  Controller,
  Get,
  Post,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { PolicySimulationService } from './policy-simulation.service';
import {
  StartPolicySimulationDto,
  ListSimulationRunsDto,
} from './dto/policy-simulation.dto';

/**
 * Policy Simulation Controller — Sprint 18 Task 18.3
 *
 * REST API for "what-if" policy analysis against historical data.
 *
 *   POST /v1/policy-simulation/runs         — Start a simulation run
 *   GET  /v1/policy-simulation/runs         — List simulation runs
 *   GET  /v1/policy-simulation/runs/:id     — Get simulation run with diff report
 *
 * Per FR-10 (AIMS Layer 8): "Policy simulation tool: test policy changes against
 * historical data before deployment."
 * Per sprint task 18.3 acceptance criteria:
 *  - Simulation runs against 30-day history
 *  - Shows which decisions would change
 *  - Diff report generated
 */
@Controller('v1/policy-simulation')
export class PolicySimulationController {
  private readonly logger = new Logger(PolicySimulationController.name);

  constructor(private readonly simulation: PolicySimulationService) {}

  /**
   * POST /v1/policy-simulation/runs
   * Start a policy simulation — evaluates proposed policy against historical audit data.
   * Returns immediately with the completed diff report (synchronous execution).
   */
  @Post('runs')
  @HttpCode(HttpStatus.CREATED)
  startSimulation(@Body() dto: StartPolicySimulationDto) {
    return this.simulation.startSimulation(dto);
  }

  /**
   * GET /v1/policy-simulation/runs
   * List simulation runs, optionally filtered by policyId or status.
   */
  @Get('runs')
  listSimulations(@Query() query: ListSimulationRunsDto) {
    return this.simulation.listSimulations(query);
  }

  /**
   * GET /v1/policy-simulation/runs/:simulationId
   * Get a specific simulation run including the full diff report and changed decision sample.
   */
  @Get('runs/:simulationId')
  getSimulation(@Param('simulationId') simulationId: string) {
    return this.simulation.getSimulation(simulationId);
  }
}
