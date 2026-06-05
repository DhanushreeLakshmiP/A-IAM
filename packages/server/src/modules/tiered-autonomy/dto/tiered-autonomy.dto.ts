import { IsString, IsOptional, IsObject, IsIn } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class EvaluateAutonomyDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Resource being accessed' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Action being performed' })
  @IsString()
  action!: string;

  @ApiPropertyOptional({ description: 'Override the autonomy tier for this evaluation' })
  @IsIn(['OBSERVATION_ONLY', 'HUMAN_SUPERVISED', 'SEMI_AUTONOMOUS', 'FULLY_AUTONOMOUS'])
  @IsOptional()
  autonomyTierOverride?: string;

  @ApiPropertyOptional({ description: 'Additional context' })
  @IsObject()
  @IsOptional()
  context?: Record<string, unknown>;
}

export class SetAgentAutonomyDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ enum: ['OBSERVATION_ONLY', 'HUMAN_APPROVED', 'SEMI_AUTONOMOUS', 'FULLY_AUTONOMOUS'] })
  @IsIn(['OBSERVATION_ONLY', 'HUMAN_APPROVED', 'SEMI_AUTONOMOUS', 'FULLY_AUTONOMOUS'])
  autonomyLevel!: string;
}
