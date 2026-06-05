import { Controller, Post, Get, Delete, Body, Param, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { IsString, IsOptional, IsObject } from 'class-validator';
import { PolicyEngineService, PolicyRule } from './policy-engine.service';

class EvaluatePolicyDto {
  @IsString()
  agentId!: string;

  @IsString()
  resource!: string;

  @IsString()
  action!: string;

  @IsObject()
  @IsOptional()
  context?: Record<string, unknown>;
}

/**
 * Policy Engine Controller — Sprint 6 Task 6.7
 *
 * REST endpoints for policy evaluation, rule management, and listing.
 */
@ApiTags('policy')
@Controller('policy')
export class PolicyEngineController {
  constructor(private readonly policyEngine: PolicyEngineService) {}

  @Post('evaluate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Evaluate authorization policy',
    description:
      'Evaluates ABAC policy for an agent action. Enriches input with agent registry data, ' +
      'evaluates via OPA sidecar (or built-in engine), and returns allow/deny decision.',
  })
  @ApiResponse({ status: 200, description: 'Policy evaluation result with allow/deny and reason' })
  async evaluate(@Body() dto: EvaluatePolicyDto) {
    const input = await this.policyEngine.enrichInput(
      dto.agentId,
      dto.resource,
      dto.action,
      dto.context,
    );

    return this.policyEngine.evaluate(input);
  }

  @Get('rules')
  @ApiOperation({
    summary: 'List all policy rules',
    description: 'Returns all registered ABAC policy rules sorted by priority.',
  })
  @ApiResponse({ status: 200, description: 'List of policy rules' })
  async listPolicies() {
    return this.policyEngine.listPolicies();
  }

  @Post('rules')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register a new policy rule',
    description: 'Add a new ABAC policy rule to the policy engine.',
  })
  @ApiResponse({ status: 201, description: 'Policy rule registered' })
  async registerPolicy(@Body() rule: PolicyRule) {
    this.policyEngine.registerPolicy(rule);
    return { message: `Policy ${rule.id} registered`, rule };
  }

  @Delete('rules/:ruleId')
  @ApiOperation({
    summary: 'Remove a policy rule',
    description: 'Remove a policy rule by its ID.',
  })
  @ApiResponse({ status: 200, description: 'Policy rule removed' })
  async removePolicy(@Param('ruleId') ruleId: string) {
    const removed = this.policyEngine.removePolicy(ruleId);
    return { removed, ruleId };
  }
}
