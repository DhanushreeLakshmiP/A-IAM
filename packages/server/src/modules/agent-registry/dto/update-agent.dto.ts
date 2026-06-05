import { ApiPropertyOptional } from '@nestjs/swagger';
import {
  IsString,
  IsEnum,
  IsUUID,
  IsOptional,
  IsArray,
  IsInt,
  Min,
  Max,
  IsDateString,
  MinLength,
  MaxLength,
} from 'class-validator';

enum AgentType {
  AUTONOMOUS = 'AUTONOMOUS',
  DELEGATED = 'DELEGATED',
  SUPERVISED = 'SUPERVISED',
  GUARDIAN = 'GUARDIAN',
}

enum AutonomyLevel {
  OBSERVATION_ONLY = 'OBSERVATION_ONLY',
  HUMAN_APPROVED = 'HUMAN_APPROVED',
  SEMI_AUTONOMOUS = 'SEMI_AUTONOMOUS',
  FULLY_AUTONOMOUS = 'FULLY_AUTONOMOUS',
}

enum DeploymentEnvironment {
  DEVELOPMENT = 'DEVELOPMENT',
  STAGING = 'STAGING',
  PRODUCTION = 'PRODUCTION',
}

enum RiskTier {
  LOW = 'LOW',
  MEDIUM = 'MEDIUM',
  HIGH = 'HIGH',
  CRITICAL = 'CRITICAL',
}

export class UpdateAgentDto {
  @ApiPropertyOptional({ description: 'Updated agent name' })
  @IsString()
  @MinLength(3)
  @MaxLength(128)
  @IsOptional()
  name?: string;

  @ApiPropertyOptional({ description: 'Updated description' })
  @IsString()
  @MaxLength(1024)
  @IsOptional()
  description?: string;

  @ApiPropertyOptional({ enum: AgentType })
  @IsEnum(AgentType)
  @IsOptional()
  agentType?: AgentType;

  @ApiPropertyOptional({ enum: AutonomyLevel })
  @IsEnum(AutonomyLevel)
  @IsOptional()
  autonomyLevel?: AutonomyLevel;

  @ApiPropertyOptional({ enum: DeploymentEnvironment })
  @IsEnum(DeploymentEnvironment)
  @IsOptional()
  deploymentEnvironment?: DeploymentEnvironment;

  @ApiPropertyOptional({ description: 'Reassign human sponsor' })
  @IsUUID()
  @IsOptional()
  humanSponsorId?: string;

  @ApiPropertyOptional({ description: 'Updated expiration date' })
  @IsDateString()
  @IsOptional()
  expiresAt?: string;

  @ApiPropertyOptional({ type: [String] })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  capabilities?: string[];

  @ApiPropertyOptional({ type: [String] })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  allowedTools?: string[];

  @ApiPropertyOptional({ type: [String] })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  allowedResources?: string[];

  @ApiPropertyOptional()
  @IsInt()
  @Min(1)
  @Max(5)
  @IsOptional()
  maxDelegationDepth?: number;

  @ApiPropertyOptional({ enum: RiskTier })
  @IsEnum(RiskTier)
  @IsOptional()
  riskTier?: RiskTier;
}
