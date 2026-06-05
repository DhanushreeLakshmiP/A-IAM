import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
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

export class CreateAgentDto {
  @ApiProperty({ description: 'Human-readable agent name', example: 'code-review-agent' })
  @IsString()
  @MinLength(3)
  @MaxLength(128)
  name!: string;

  @ApiProperty({ description: 'Agent purpose description', example: 'Automated code review agent for PR analysis' })
  @IsString()
  @MaxLength(1024)
  description!: string;

  @ApiProperty({ enum: AgentType, description: 'Agent operational type per AIMS classification' })
  @IsEnum(AgentType)
  agentType!: AgentType;

  @ApiProperty({ enum: AutonomyLevel, description: 'Level of autonomous operation permitted' })
  @IsEnum(AutonomyLevel)
  autonomyLevel!: AutonomyLevel;

  @ApiProperty({ enum: DeploymentEnvironment, description: 'Target deployment environment' })
  @IsEnum(DeploymentEnvironment)
  deploymentEnvironment!: DeploymentEnvironment;

  @ApiProperty({ description: 'UUID of the human sponsor accountable for this agent' })
  @IsUUID()
  humanSponsorId!: string;

  @ApiPropertyOptional({ description: 'Trust domain for SPIFFE ID', default: 'agentiam.local' })
  @IsString()
  @IsOptional()
  trustDomain?: string;

  @ApiProperty({ description: 'Organization path segment for SPIFFE ID', example: 'acme-corp' })
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  organization!: string;

  @ApiProperty({ description: 'Team path segment for SPIFFE ID', example: 'platform-eng' })
  @IsString()
  @MinLength(1)
  @MaxLength(64)
  team!: string;

  @ApiPropertyOptional({ description: 'Agent expiration date (ISO 8601)', example: '2026-12-31T23:59:59Z' })
  @IsDateString()
  @IsOptional()
  expiresAt?: string;

  // Capability manifest fields
  @ApiPropertyOptional({ description: 'List of capability URIs', type: [String] })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  capabilities?: string[];

  @ApiPropertyOptional({ description: 'List of allowed tool SPIFFE IDs', type: [String] })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  allowedTools?: string[];

  @ApiPropertyOptional({ description: 'List of allowed resource URIs', type: [String] })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  allowedResources?: string[];

  @ApiPropertyOptional({ description: 'Max delegation depth (1-5)', default: 3 })
  @IsInt()
  @Min(1)
  @Max(5)
  @IsOptional()
  maxDelegationDepth?: number;

  @ApiPropertyOptional({ enum: RiskTier, description: 'Risk classification tier', default: 'MEDIUM' })
  @IsEnum(RiskTier)
  @IsOptional()
  riskTier?: RiskTier;
}
