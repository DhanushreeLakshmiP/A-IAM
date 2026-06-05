import { Controller, Post, Get, Patch, Body, Param, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { TieredAutonomyService } from './tiered-autonomy.service';
import { EvaluateAutonomyDto, SetAgentAutonomyDto } from './dto/tiered-autonomy.dto';
import { PrismaService } from '../../prisma/prisma.service';

/**
 * Tiered Autonomy Controller — Sprint 12 Task 12.3
 */
@ApiTags('autonomy')
@Controller('autonomy')
export class TieredAutonomyController {
  constructor(
    private readonly autonomyService: TieredAutonomyService,
    private readonly prisma: PrismaService,
  ) {}

  @Post('evaluate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Evaluate action against agent autonomy tier',
    description: 'Check if an action is allowed at the agent\'s autonomy tier, and whether CIBA escalation is required.',
  })
  @ApiResponse({ status: 200, description: 'Autonomy evaluation result' })
  async evaluate(@Body() dto: EvaluateAutonomyDto) {
    return this.autonomyService.evaluate(
      dto.agentSpiffeId,
      dto.resource,
      dto.action,
      dto.autonomyTierOverride,
      dto.context,
    );
  }

  @Get('tiers')
  @ApiOperation({ summary: 'List all autonomy tier configurations' })
  @ApiResponse({ status: 200, description: 'List of tier configurations' })
  async listTiers() {
    return this.autonomyService.listTierConfigs();
  }

  @Get('tiers/:tier')
  @ApiOperation({ summary: 'Get a specific tier configuration' })
  async getTier(@Param('tier') tier: string) {
    return this.autonomyService.getTierConfig(tier);
  }

  @Patch('agents')
  @ApiOperation({
    summary: 'Set agent autonomy level',
    description: 'Update an agent\'s autonomy level in the registry.',
  })
  @ApiResponse({ status: 200, description: 'Agent autonomy level updated' })
  async setAgentAutonomy(@Body() dto: SetAgentAutonomyDto) {
    const agent = await this.prisma.agent.update({
      where: { spiffeId: dto.agentSpiffeId },
      data: { autonomyLevel: dto.autonomyLevel as any },
    });

    return {
      agentSpiffeId: agent.spiffeId,
      autonomyLevel: agent.autonomyLevel,
      updated: true,
    };
  }
}
