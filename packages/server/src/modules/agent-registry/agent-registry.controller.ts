import {
  Controller,
  Get,
  Post,
  Patch,
  Delete,
  Body,
  Param,
  Query,
  ParseUUIDPipe,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam, ApiQuery } from '@nestjs/swagger';
import { AgentRegistryService } from './agent-registry.service';
import { CreateAgentDto, UpdateAgentDto, QueryAgentDto } from './dto';

/**
 * Agent Registry Controller — Sprint 2 Tasks 2.1–2.4
 *
 * Full CRUD lifecycle for agent identities via REST API.
 * All endpoints follow the WIMSE/SPIFFE identity model per IETF draft-klrc-aiagent-auth-00.
 */
@ApiTags('agents')
@Controller('agents')
export class AgentRegistryController {
  constructor(private readonly agentRegistryService: AgentRegistryService) {}

  /**
   * Task 2.1: Register a new agent with WIMSE identifier auto-generation.
   */
  @Post()
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register a new agent',
    description:
      'Creates a new agent with a WIMSE-compliant SPIFFE ID. Per IETF draft-klrc-aiagent-auth-00, ' +
      'every agent MUST be assigned exactly one WIMSE identifier and linked to a human sponsor. ' +
      'The SPIFFE ID is auto-generated in the format: spiffe://<trust-domain>/<org>/<team>/<agent-type>/<instance>. ' +
      'Human sponsor is validated against the corporate IdP (Keycloak) before registration.',
  })
  @ApiResponse({ status: 201, description: 'Agent registered successfully with SPIFFE ID' })
  @ApiResponse({ status: 400, description: 'Invalid input or sponsor not found in local database' })
  @ApiResponse({ status: 403, description: 'Sponsor not found or disabled in corporate IdP (Keycloak)' })
  @ApiResponse({ status: 409, description: 'SPIFFE ID collision' })
  async create(@Body() dto: CreateAgentDto) {
    return this.agentRegistryService.createAgent(dto);
  }

  /**
   * Task 2.2: List and search agents with pagination and filters.
   */
  @Get()
  @ApiOperation({
    summary: 'List agents',
    description:
      'Retrieve a paginated list of agents with optional filters by status, type, sponsor, team, ' +
      'organization, trust domain, deployment environment, and free-text search.',
  })
  @ApiResponse({ status: 200, description: 'Paginated list of agents' })
  async findAll(@Query() query: QueryAgentDto) {
    return this.agentRegistryService.findAgents(query);
  }

  /**
   * Task 2.2: Get agent count statistics.
   */
  @Get('stats')
  @ApiOperation({
    summary: 'Get agent registry statistics',
    description: 'Returns aggregate counts of agents grouped by status, type, and deployment environment.',
  })
  @ApiResponse({ status: 200, description: 'Agent statistics' })
  async getStats() {
    return this.agentRegistryService.getAgentStats();
  }

  /**
   * Task 2.2: Look up agent by SPIFFE ID.
   */
  @Get('by-spiffe-id')
  @ApiOperation({
    summary: 'Find agent by SPIFFE ID',
    description: 'Retrieve a single agent by its WIMSE/SPIFFE identifier.',
  })
  @ApiQuery({ name: 'spiffeId', description: 'Full SPIFFE ID (e.g., spiffe://agentiam.local/org/team/type/inst)' })
  @ApiResponse({ status: 200, description: 'Agent details' })
  @ApiResponse({ status: 400, description: 'Invalid SPIFFE ID format' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async findBySpiffeId(@Query('spiffeId') spiffeId: string) {
    return this.agentRegistryService.findAgentBySpiffeId(spiffeId);
  }

  /**
   * Task 2.2: Get agent by UUID.
   */
  @Get(':id')
  @ApiOperation({
    summary: 'Get agent by ID',
    description:
      'Retrieve a single agent with full identity details, active credentials, capability manifest, and human sponsor.',
  })
  @ApiParam({ name: 'id', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Agent details with identity, credentials, and capabilities' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async findOne(@Param('id', ParseUUIDPipe) id: string) {
    return this.agentRegistryService.findAgentById(id);
  }

  /**
   * Task 2.3: Update agent metadata.
   */
  @Patch(':id')
  @ApiOperation({
    summary: 'Update agent metadata',
    description:
      'Update agent metadata fields including name, description, type, autonomy level, capabilities, ' +
      'and sponsor reassignment. Increments version number and emits audit event. ' +
      'Sponsor reassignment validates new sponsor against Keycloak.',
  })
  @ApiParam({ name: 'id', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Agent updated with incremented version' })
  @ApiResponse({ status: 400, description: 'Invalid input or new sponsor not found/inactive' })
  @ApiResponse({ status: 403, description: 'New sponsor not found or disabled in corporate IdP' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async update(@Param('id', ParseUUIDPipe) id: string, @Body() dto: UpdateAgentDto) {
    return this.agentRegistryService.updateAgent(id, dto);
  }

  /**
   * Task 2.4: Deprovision agent with soft-delete and hard-delete modes.
   */
  @Delete(':id')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Deprovision agent',
    description:
      'Soft-deletes an agent by default, marking it as DEPROVISIONED and revoking all active credentials. ' +
      'Use ?hard=true for permanent deletion (agent must already be deprovisioned). ' +
      'Emits audit events for compliance tracking.',
  })
  @ApiParam({ name: 'id', description: 'Agent UUID' })
  @ApiQuery({ name: 'hard', required: false, type: Boolean, description: 'Permanent deletion (requires prior soft-delete)' })
  @ApiResponse({ status: 200, description: 'Agent deprovisioned or permanently deleted' })
  @ApiResponse({ status: 400, description: 'Agent must be deprovisioned before hard delete' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async remove(
    @Param('id', ParseUUIDPipe) id: string,
    @Query('hard') hard?: boolean,
  ) {
    if (hard) {
      return this.agentRegistryService.hardDeleteAgent(id);
    }
    return this.agentRegistryService.softDeleteAgent(id);
  }

  @Post(':id/suspend')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Suspend an active agent',
    description: 'Suspends an active agent and revokes all active credentials. Only ACTIVE agents can be suspended.',
  })
  @ApiParam({ name: 'id', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Agent suspended' })
  @ApiResponse({ status: 400, description: 'Agent is not in ACTIVE status' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async suspend(@Param('id', ParseUUIDPipe) id: string) {
    return this.agentRegistryService.suspendAgent(id);
  }

  @Post(':id/reactivate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Reactivate a suspended agent',
    description: 'Reactivates a suspended agent, restoring it to ACTIVE status. Only SUSPENDED agents can be reactivated.',
  })
  @ApiParam({ name: 'id', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Agent reactivated' })
  @ApiResponse({ status: 400, description: 'Agent is not in SUSPENDED status' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async reactivate(@Param('id', ParseUUIDPipe) id: string) {
    return this.agentRegistryService.reactivateAgent(id);
  }
}
