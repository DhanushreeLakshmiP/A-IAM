import {
  Controller,
  Post,
  Get,
  Delete,
  Body,
  Query,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { OpenFgaService } from './openfga.service';
import {
  CheckRequestDto,
  CheckResponseDto,
  ListObjectsRequestDto,
  ListObjectsResponseDto,
  ListUsersRequestDto,
  ListUsersResponseDto,
  WriteTuplesRequestDto,
  WriteTuplesResponseDto,
  ExpandRequestDto,
  OpenFgaHealthResponseDto,
} from './dto/openfga.dto';

/**
 * OpenFGA Admin & Authorization REST API — Sprint 36 (Phase 6)
 *
 * Exposes management endpoints for the OpenFGA fine-grained authorization engine:
 *   - Ad-hoc authorization checks (Check)
 *   - ListObjects: all resources accessible by an agent
 *   - ListUsers: all agents that can access a resource
 *   - Relationship tuple management (write/delete)
 *   - Relationship graph expansion (debug)
 *   - Health/status endpoint
 *
 * In production these endpoints should be protected by an admin JWT guard.
 * Per AIMS Layer 8: authorization decisions SHALL be auditable.
 */
@ApiTags('Authorization (OpenFGA)')
@Controller('api/v1/authz/fga')
export class OpenFgaController {
  private readonly logger = new Logger(OpenFgaController.name);

  constructor(private readonly openFga: OpenFgaService) {}

  // ── Health ─────────────────────────────────────────────────────────────────

  @Get('health')
  @ApiOperation({
    summary: 'OpenFGA health check',
    description: 'Returns connectivity status, active store ID, and model ID.',
  })
  @ApiResponse({ status: 200, type: OpenFgaHealthResponseDto })
  getHealth(): OpenFgaHealthResponseDto {
    const connected = this.openFga.isAvailable();
    return {
      connected,
      storeId: this.openFga.getStoreId(),
      authorizationModelId: this.openFga.getAuthorizationModelId(),
      ...(!connected && { error: 'OpenFGA is unreachable — check OPENFGA_API_URL and server logs' }),
    };
  }

  // ── Check ──────────────────────────────────────────────────────────────────

  @Post('check')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Authorization check (ReBAC)',
    description:
      'Check whether a user/agent has a given relation on an object. ' +
      'Supports ephemeral contextual tuples for purpose-bound authorization.',
  })
  @ApiResponse({ status: 200, type: CheckResponseDto })
  async check(@Body() dto: CheckRequestDto): Promise<CheckResponseDto> {
    const contextualTuples = dto.contextualTuples
      ? OpenFgaService.fromContextualTupleDtos(dto.contextualTuples)
      : undefined;

    const result = await this.openFga.check(
      dto.user,
      dto.relation,
      dto.object,
      contextualTuples,
    );

    this.logger.debug(
      `FGA Check: ${dto.user} ${dto.relation} ${dto.object} → ${result.allowed ? 'ALLOW' : 'DENY'}`,
    );

    return result;
  }

  // ── ListObjects ────────────────────────────────────────────────────────────

  @Post('objects')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'List objects accessible by a user/agent',
    description:
      'Returns all objects of a given type that the user has the specified relation on. ' +
      'Example: all resources that agent X can "view".',
  })
  @ApiResponse({ status: 200, type: ListObjectsResponseDto })
  async listObjects(@Body() dto: ListObjectsRequestDto): Promise<ListObjectsResponseDto> {
    const contextualTuples = dto.contextualTuples
      ? OpenFgaService.fromContextualTupleDtos(dto.contextualTuples)
      : undefined;

    const objects = await this.openFga.listObjects(
      dto.user,
      dto.relation,
      dto.type,
      contextualTuples,
    );

    return { objects };
  }

  // ── ListUsers ──────────────────────────────────────────────────────────────

  @Post('users')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'List users/agents that have a relation on an object',
    description:
      'Returns all users of a given type that have the specified relation on the object. ' +
      'Example: all agents that can "edit" resource X.',
  })
  @ApiResponse({ status: 200, type: ListUsersResponseDto })
  async listUsers(@Body() dto: ListUsersRequestDto): Promise<ListUsersResponseDto> {
    const users = await this.openFga.listUsers(dto.object, dto.relation, dto.userType);
    return { users };
  }

  // ── WriteTuples ────────────────────────────────────────────────────────────

  @Post('tuples')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Write relationship tuples',
    description:
      'Atomically add and/or remove relationship tuples from the OpenFGA store. ' +
      'Both writes and deletes are optional but at least one must be provided.',
  })
  @ApiResponse({ status: 200, type: WriteTuplesResponseDto })
  async writeTuples(@Body() dto: WriteTuplesRequestDto): Promise<WriteTuplesResponseDto> {
    const writes = dto.writes ? OpenFgaService.fromContextualTupleDtos(dto.writes) : [];
    const deletes = dto.deletes ? OpenFgaService.fromContextualTupleDtos(dto.deletes) : [];

    await this.openFga.writeTuples(writes, deletes);

    this.logger.log(`FGA WriteTuples: +${writes.length} -${deletes.length}`);

    return {
      success: true,
      written: writes.length,
      deleted: deletes.length,
    };
  }

  @Delete('tuples')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Delete relationship tuples',
    description: 'Remove relationship tuples from the OpenFGA store.',
  })
  @ApiResponse({ status: 200, type: WriteTuplesResponseDto })
  async deleteTuples(@Body() dto: WriteTuplesRequestDto): Promise<WriteTuplesResponseDto> {
    const deletes = dto.deletes ? OpenFgaService.fromContextualTupleDtos(dto.deletes) : [];
    await this.openFga.writeTuples([], deletes);
    return { success: true, deleted: deletes.length };
  }

  // ── Expand ─────────────────────────────────────────────────────────────────

  @Post('expand')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Expand relationship graph',
    description:
      'Return the full relationship graph tree explaining why a user has (or lacks) ' +
      'a relation on an object. Useful for debugging permission chains.',
  })
  async expand(@Body() dto: ExpandRequestDto): Promise<unknown> {
    const tree = await this.openFga.expand(dto.user, dto.relation, dto.object);
    return { tree };
  }

  // ── Read (raw tuples) ──────────────────────────────────────────────────────

  @Get('tuples')
  @ApiOperation({
    summary: 'Read stored relationship tuples',
    description:
      'Read raw tuples from the store without applying authorization model logic. ' +
      'Filter by user, relation, and/or object.',
  })
  async readTuples(
    @Query('user') user?: string,
    @Query('relation') relation?: string,
    @Query('object') object?: string,
  ) {
    const tuples = await this.openFga.readTuples({ user, relation, object });
    return { tuples };
  }

  // ── Model DSL ──────────────────────────────────────────────────────────────

  @Get('model')
  @ApiOperation({
    summary: 'Get active authorization model',
    description: 'Returns the AgentIAM authorization model DSL and model ID.',
  })
  async getModel() {
    const { AGENTIAM_AUTHORIZATION_MODEL_DSL } = await import('./openfga-model');
    return {
      authorizationModelId: this.openFga.getAuthorizationModelId(),
      storeId: this.openFga.getStoreId(),
      dsl: AGENTIAM_AUTHORIZATION_MODEL_DSL,
    };
  }
}
