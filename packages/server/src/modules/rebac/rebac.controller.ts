import { Controller, Post, Delete, Get, Body, Query, Param, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { ReBACService } from './rebac.service';
import { CreateRelationshipDto, ReBACCheckDto, ClassifyResourceDto, QueryRelationshipsDto } from './dto/rebac.dto';

/**
 * ReBAC Controller — Sprint 12 Task 12.1
 *
 * REST endpoints for relationship-based access control:
 * - Create/delete/query relationship tuples
 * - Check agent access to resources via relationships
 * - Classify resources with sensitivity labels
 */
@ApiTags('rebac')
@Controller('rebac')
export class ReBACController {
  constructor(private readonly rebacService: ReBACService) {}

  @Post('check')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Check ReBAC authorization',
    description: 'Evaluate if an agent has a specific relationship to a resource, considering data classification.',
  })
  @ApiResponse({ status: 200, description: 'ReBAC authorization result' })
  async check(@Body() dto: ReBACCheckDto) {
    return this.rebacService.check(
      dto.agentSpiffeId,
      dto.resource,
      dto.resourceType,
      dto.relation,
      dto.contextAttributes,
    );
  }

  @Post('relationships')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Create a relationship tuple',
    description: 'Add a new relationship tuple (subject, relation, object) to the ReBAC store.',
  })
  @ApiResponse({ status: 201, description: 'Relationship created' })
  async createRelationship(@Body() dto: CreateRelationshipDto) {
    return this.rebacService.createRelationship({
      subject: dto.subject,
      subjectType: dto.subjectType,
      relation: dto.relation,
      object: dto.object,
      objectType: dto.objectType,
      condition: dto.condition as any,
    });
  }

  @Delete('relationships/:subject/:relation/:object')
  @ApiOperation({ summary: 'Delete a relationship tuple' })
  @ApiResponse({ status: 200, description: 'Relationship deleted' })
  async deleteRelationship(
    @Param('subject') subject: string,
    @Param('relation') relation: string,
    @Param('object') object: string,
  ) {
    await this.rebacService.deleteRelationship(
      decodeURIComponent(subject),
      relation,
      decodeURIComponent(object),
    );
    return { deleted: true };
  }

  @Get('relationships')
  @ApiOperation({ summary: 'Query relationship tuples' })
  @ApiResponse({ status: 200, description: 'List of matching relationship tuples' })
  async queryRelationships(@Query() query: QueryRelationshipsDto) {
    return this.rebacService.queryRelationships(query);
  }

  @Post('classifications')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Classify a resource',
    description: 'Apply data classification labels, sensitivity, and categories to a resource.',
  })
  @ApiResponse({ status: 200, description: 'Resource classification applied' })
  async classifyResource(@Body() dto: ClassifyResourceDto) {
    return this.rebacService.classifyResource(
      dto.resourceId,
      dto.labels,
      dto.sensitivity,
      dto.categories || [],
    );
  }

  @Get('classifications/:resourceId')
  @ApiOperation({ summary: 'Get resource classification' })
  @ApiResponse({ status: 200, description: 'Resource classification' })
  async getClassification(@Param('resourceId') resourceId: string) {
    return this.rebacService.getResourceClassification(decodeURIComponent(resourceId));
  }
}
