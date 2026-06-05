import { Controller, Post, Get, Delete, Body, Param, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { PurposeBoundAuthService } from './purpose-bound-auth.service';
import { PurposeBoundCheckDto, RegisterPurposeMappingDto } from './dto/purpose-bound.dto';

/**
 * Purpose-Bound Authorization Controller — Sprint 12 Task 12.2
 */
@ApiTags('purpose-bound')
@Controller('purpose-bound')
export class PurposeBoundAuthController {
  constructor(private readonly purposeBoundService: PurposeBoundAuthService) {}

  @Post('check')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Check purpose-bound authorization',
    description: 'Validate that requested access aligns with the agent\'s declared task purpose.',
  })
  @ApiResponse({ status: 200, description: 'Purpose-bound authorization result' })
  async check(@Body() dto: PurposeBoundCheckDto) {
    return this.purposeBoundService.check(
      dto.agentSpiffeId,
      dto.declaredPurpose,
      dto.resource,
      dto.action,
      dto.requestedScopes,
    );
  }

  @Post('mappings')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({ summary: 'Register a purpose mapping' })
  @ApiResponse({ status: 201, description: 'Purpose mapping registered' })
  async registerMapping(@Body() dto: RegisterPurposeMappingDto) {
    this.purposeBoundService.registerPurposeMapping({
      purposeId: dto.purposeId,
      name: dto.name,
      description: dto.description,
      allowedResources: dto.allowedResources,
      allowedActions: dto.allowedActions,
      allowedScopes: dto.allowedScopes || [],
    });
    return { message: `Purpose mapping ${dto.purposeId} registered` };
  }

  @Get('mappings')
  @ApiOperation({ summary: 'List all purpose mappings' })
  @ApiResponse({ status: 200, description: 'List of purpose mappings' })
  async listMappings() {
    return this.purposeBoundService.listPurposeMappings();
  }

  @Get('mappings/:purposeId')
  @ApiOperation({ summary: 'Get a specific purpose mapping' })
  async getMapping(@Param('purposeId') purposeId: string) {
    return this.purposeBoundService.getPurposeMapping(purposeId);
  }

  @Delete('mappings/:purposeId')
  @ApiOperation({ summary: 'Remove a purpose mapping' })
  async removeMapping(@Param('purposeId') purposeId: string) {
    const removed = this.purposeBoundService.removePurposeMapping(purposeId);
    return { removed, purposeId };
  }
}
