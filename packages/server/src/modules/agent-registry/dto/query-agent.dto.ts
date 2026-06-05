import { ApiPropertyOptional } from '@nestjs/swagger';
import { IsEnum, IsInt, IsOptional, IsString, IsUUID, Max, Min } from 'class-validator';

enum AgentStatus {
  PENDING_ATTESTATION = 'PENDING_ATTESTATION',
  ACTIVE = 'ACTIVE',
  SUSPENDED = 'SUSPENDED',
  DEPROVISIONED = 'DEPROVISIONED',
  QUARANTINED = 'QUARANTINED',
}

enum AgentType {
  AUTONOMOUS = 'AUTONOMOUS',
  DELEGATED = 'DELEGATED',
  SUPERVISED = 'SUPERVISED',
  GUARDIAN = 'GUARDIAN',
}

enum DeploymentEnvironment {
  DEVELOPMENT = 'DEVELOPMENT',
  STAGING = 'STAGING',
  PRODUCTION = 'PRODUCTION',
}

export class QueryAgentDto {
  @ApiPropertyOptional({ description: 'Page number (1-indexed)', default: 1 })
  @IsInt()
  @Min(1)
  @IsOptional()
  page?: number = 1;

  @ApiPropertyOptional({ description: 'Results per page (max 100)', default: 20 })
  @IsInt()
  @Min(1)
  @Max(100)
  @IsOptional()
  limit?: number = 20;

  @ApiPropertyOptional({ enum: AgentStatus, description: 'Filter by agent status' })
  @IsEnum(AgentStatus)
  @IsOptional()
  status?: AgentStatus;

  @ApiPropertyOptional({ enum: AgentType, description: 'Filter by agent type' })
  @IsEnum(AgentType)
  @IsOptional()
  agentType?: AgentType;

  @ApiPropertyOptional({ description: 'Filter by human sponsor UUID' })
  @IsUUID()
  @IsOptional()
  humanSponsorId?: string;

  @ApiPropertyOptional({ description: 'Filter by team path segment' })
  @IsString()
  @IsOptional()
  team?: string;

  @ApiPropertyOptional({ description: 'Filter by organization path segment' })
  @IsString()
  @IsOptional()
  organization?: string;

  @ApiPropertyOptional({ description: 'Filter by SPIFFE trust domain' })
  @IsString()
  @IsOptional()
  trustDomain?: string;

  @ApiPropertyOptional({ enum: DeploymentEnvironment, description: 'Filter by deployment environment' })
  @IsEnum(DeploymentEnvironment)
  @IsOptional()
  deploymentEnvironment?: DeploymentEnvironment;

  @ApiPropertyOptional({ description: 'Search by name, description, or SPIFFE ID (case-insensitive)' })
  @IsString()
  @IsOptional()
  search?: string;
}
