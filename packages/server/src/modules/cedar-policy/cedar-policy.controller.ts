import { Controller, Post, Get, Delete, Body, Param, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { CedarPolicyService } from './cedar-policy.service';
import { CedarEvaluateDto, RegisterCedarPolicyDto } from './dto/cedar-policy.dto';

/**
 * Cedar Policy Controller — Sprint 12 Task 12.4
 */
@ApiTags('cedar')
@Controller('cedar')
export class CedarPolicyController {
  constructor(private readonly cedarService: CedarPolicyService) {}

  @Post('evaluate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Evaluate Cedar policies',
    description: 'Evaluate all registered Cedar policies for an agent action.',
  })
  @ApiResponse({ status: 200, description: 'Cedar policy evaluation result' })
  async evaluate(@Body() dto: CedarEvaluateDto) {
    return this.cedarService.evaluate(
      dto.agentSpiffeId,
      dto.resource,
      dto.action,
      dto.context,
    );
  }

  @Post('policies')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register a Cedar policy',
    description: 'Add a new Cedar policy to the engine.',
  })
  @ApiResponse({ status: 201, description: 'Cedar policy registered' })
  async registerPolicy(@Body() dto: RegisterCedarPolicyDto) {
    return this.cedarService.registerPolicy(
      dto.policyId,
      dto.name,
      dto.description,
      dto.cedarPolicy,
    );
  }

  @Get('policies')
  @ApiOperation({ summary: 'List all Cedar policies' })
  @ApiResponse({ status: 200, description: 'List of Cedar policies' })
  async listPolicies() {
    return this.cedarService.listPolicies();
  }

  @Delete('policies/:policyId')
  @ApiOperation({ summary: 'Remove a Cedar policy' })
  async removePolicy(@Param('policyId') policyId: string) {
    const removed = this.cedarService.removePolicy(policyId);
    return { removed, policyId };
  }
}
