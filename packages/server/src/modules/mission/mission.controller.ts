import {
  Controller,
  Post,
  Get,
  Body,
  Param,
  HttpCode,
  HttpStatus,
  Headers,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam, ApiHeader } from '@nestjs/swagger';
import { MissionService } from './mission.service';
import {
  ProposeMissionDto,
  ApproveMissionDto,
  MissionPermissionRequestDto,
  MissionAuditRequestDto,
  MissionInteractionRequestDto,
} from './dto/mission.dto';

/**
 * Mission Contracts Controller — Sprint 12.2 / draft-hardt-aauth-protocol-01
 *
 * Implements the Person Server (PS) REST endpoints for AAuth mission lifecycle.
 */
@ApiTags('Mission Contracts')
@Controller('v1/missions')
export class MissionController {
  constructor(private readonly missionService: MissionService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Propose a mission',
    description:
      'Agent proposes a new mission with a Markdown description and requested tools. ' +
      'Returns a PENDING mission awaiting PS approval.',
  })
  @ApiResponse({ status: 201, description: 'Mission proposed — PENDING approval' })
  @ApiHeader({ name: 'X-Agent-Id', description: 'Agent database UUID', required: true })
  @ApiHeader({ name: 'X-PS-URL', description: 'Person Server HTTPS URL', required: true })
  async propose(
    @Body() dto: ProposeMissionDto,
    @Headers('x-agent-id') agentId: string,
    @Headers('x-ps-url') approverUrl: string,
  ) {
    return this.missionService.propose(agentId, dto, approverUrl);
  }

  @Get(':id')
  @ApiOperation({ summary: 'Get mission details' })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 200, description: 'Mission detail with tool list' })
  @ApiResponse({ status: 404, description: 'Mission not found' })
  async getMission(@Param('id') id: string) {
    return this.missionService.getMission(id);
  }

  @Post(':id/approve')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'PS approves a pending mission',
    description:
      'Person Server approves the mission. Computes s256 = base64url(SHA-256(blobBytes)) ' +
      'and sets status to ACTIVE. The approved blob is immutable.',
  })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 200, description: 'Mission approved — ACTIVE with s256' })
  @ApiResponse({ status: 400, description: 'Mission not in PENDING status' })
  async approve(@Param('id') id: string, @Body() dto: ApproveMissionDto) {
    return this.missionService.approve(id, dto);
  }

  @Post(':id/deny')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'PS denies a pending mission' })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 200, description: 'Mission denied — TERMINATED' })
  async deny(@Param('id') id: string, @Body() body: { reason?: string }) {
    return this.missionService.deny(id, body.reason);
  }

  @Post(':id/permissions')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Request per-action permission',
    description:
      'Agent requests permission for a non-pre-approved tool action. ' +
      'Validated against approved_tools and FR-10 purpose-bound auth.',
  })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 200, description: 'Permission decision (granted or denied)' })
  @ApiResponse({ status: 403, description: 'Mission terminated' })
  async requestPermission(
    @Param('id') id: string,
    @Body() dto: MissionPermissionRequestDto,
  ) {
    return this.missionService.requestPermission(id, dto);
  }

  @Post(':id/audit')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Log a completed action',
    description: 'Agent logs a completed tool action to the mission audit trail.',
  })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 201, description: 'Audit entry recorded' })
  @ApiResponse({ status: 403, description: 'Mission terminated' })
  async recordAudit(@Param('id') id: string, @Body() dto: MissionAuditRequestDto) {
    return this.missionService.recordAudit(id, dto);
  }

  @Post(':id/interactions')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Agent→user interaction via PS',
    description:
      'Routes interaction, payment, question, or completion to the user via the Person Server. ' +
      'A completion interaction terminates the mission.',
  })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 200, description: 'Interaction recorded; completion terminates mission' })
  @ApiResponse({ status: 403, description: 'Mission terminated' })
  async recordInteraction(
    @Param('id') id: string,
    @Body() dto: MissionInteractionRequestDto,
  ) {
    return this.missionService.recordInteraction(id, dto);
  }

  @Get(':id/log')
  @ApiOperation({
    summary: 'Get mission log',
    description:
      'Returns the ordered record of all agent↔PS interactions within the mission. ' +
      'Used by the PS to evaluate whether new requests are consistent with mission intent.',
  })
  @ApiParam({ name: 'id', description: 'Mission UUID' })
  @ApiResponse({ status: 200, description: 'Ordered mission log entries' })
  async getLog(@Param('id') id: string) {
    return this.missionService.getLog(id);
  }
}
