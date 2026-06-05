import { Controller, Post, Get, Delete, Body, Param, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { PolicyVersioningService } from './policy-versioning.service';
import { CreatePolicyVersionDto, RollbackPolicyDto } from './dto/policy-versioning.dto';

/**
 * Policy Versioning Controller — Sprint 12 Task 12.6
 *
 * REST endpoints for policy version management:
 * - Create new policy versions
 * - Rollback to previous versions
 * - View version history
 * - List active policies
 */
@ApiTags('policy-versions')
@Controller('policy-versions')
export class PolicyVersioningController {
  constructor(private readonly versioningService: PolicyVersioningService) {}

  @Post()
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Create a new policy version',
    description: 'Create or update a policy with versioning. Supports ABAC, OPA/Rego, and Cedar languages.',
  })
  @ApiResponse({ status: 201, description: 'Policy version created' })
  async createVersion(@Body() dto: CreatePolicyVersionDto) {
    return this.versioningService.createVersion({
      policyId: dto.policyId,
      language: dto.language,
      name: dto.name,
      description: dto.description,
      content: dto.content,
      author: dto.author,
      commitMessage: dto.commitMessage,
    });
  }

  @Post('rollback')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Rollback a policy to a previous version',
    description: 'Creates a new version with the content of the target version, preserving history.',
  })
  @ApiResponse({ status: 200, description: 'Policy rolled back' })
  async rollback(@Body() dto: RollbackPolicyDto) {
    return this.versioningService.rollback({
      policyId: dto.policyId,
      targetVersion: dto.targetVersion,
      author: dto.author,
      reason: dto.reason,
    });
  }

  @Get()
  @ApiOperation({ summary: 'List all active policies' })
  @ApiResponse({ status: 200, description: 'List of active policies (latest version)' })
  async listPolicies() {
    return this.versioningService.listPolicies();
  }

  @Get(':policyId')
  @ApiOperation({ summary: 'Get the active version of a policy' })
  @ApiResponse({ status: 200, description: 'Active policy version' })
  async getActiveVersion(@Param('policyId') policyId: string) {
    return this.versioningService.getActiveVersion(policyId);
  }

  @Get(':policyId/history')
  @ApiOperation({ summary: 'Get version history of a policy' })
  @ApiResponse({ status: 200, description: 'Policy version history' })
  async getVersionHistory(@Param('policyId') policyId: string) {
    return this.versioningService.getVersionHistory(policyId);
  }

  @Get(':policyId/versions/:version')
  @ApiOperation({ summary: 'Get a specific version of a policy' })
  async getVersion(
    @Param('policyId') policyId: string,
    @Param('version') version: string,
  ) {
    return this.versioningService.getVersion(policyId, parseInt(version, 10));
  }

  @Delete(':policyId')
  @ApiOperation({ summary: 'Delete a policy and all its versions' })
  async deletePolicy(@Param('policyId') policyId: string) {
    const count = await this.versioningService.deletePolicy(policyId);
    return { deleted: true, policyId, versionsRemoved: count };
  }
}
