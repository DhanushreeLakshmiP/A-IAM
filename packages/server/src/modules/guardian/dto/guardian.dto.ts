import {
  IsString,
  IsEnum,
  IsOptional,
  IsBoolean,
  IsArray,
  IsNotEmpty,
  IsISO8601,
  IsInt,
  Min,
  Max,
  MinLength,
  MaxLength,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Transform, Type } from 'class-transformer';
import type {
  GuardianAgentType,
  RevocationScope,
  RevocationReason,
} from '@agentiam/shared';

// ─── Guardian Registration DTOs ──────────────────────────────────────────────

export class RegisterGuardianAgentDto {
  @ApiProperty({ description: 'Guardian agent name (unique)', example: 'security-guardian-prod' })
  @IsString()
  @IsNotEmpty()
  @MinLength(3)
  @MaxLength(64)
  name!: string;

  @ApiProperty({ description: 'SPIFFE ID of the guardian agent', example: 'spiffe://agentiam.local/guardians/security-guardian' })
  @IsString()
  @IsNotEmpty()
  spiffeId!: string;

  @ApiProperty({
    description: 'Guardian agent type',
    enum: ['MONITOR', 'ENFORCER', 'AUDITOR', 'ORCHESTRATOR'],
    example: 'MONITOR',
  })
  @IsEnum(['MONITOR', 'ENFORCER', 'AUDITOR', 'ORCHESTRATOR'])
  guardianType!: GuardianAgentType;

  @ApiPropertyOptional({ description: 'Human-readable description', maxLength: 255 })
  @IsOptional()
  @IsString()
  @MaxLength(255)
  description?: string;

  @ApiPropertyOptional({
    description: 'SPIFFE IDs of agents to monitor. Use [\'*\'] to monitor all agents.',
    example: ['spiffe://agentiam.local/org1/team1/agent/instance1'],
    isArray: true,
  })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  monitoredAgents?: string[];

  @ApiPropertyOptional({ description: 'Enable real-time anomaly stream subscription', default: true })
  @IsOptional()
  @IsBoolean()
  anomalyStreamEnabled?: boolean;
}

export class UpdateGuardianAgentDto {
  @ApiPropertyOptional({ description: 'Updated description' })
  @IsOptional()
  @IsString()
  @MaxLength(255)
  description?: string;

  @ApiPropertyOptional({ description: 'Updated list of monitored agent SPIFFE IDs' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  monitoredAgents?: string[];

  @ApiPropertyOptional({ description: 'Toggle anomaly stream subscription' })
  @IsOptional()
  @IsBoolean()
  anomalyStreamEnabled?: boolean;
}

// ─── Authorization Query DTO ──────────────────────────────────────────────────

export class GuardianAuthorizationQueryDto {
  @ApiProperty({ description: 'Agent SPIFFE ID to query authorization for', example: 'spiffe://agentiam.local/org/team/agent/instance' })
  @IsString()
  @IsNotEmpty()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Resource the agent is attempting to access', example: 'database://production/customer-data' })
  @IsString()
  @IsNotEmpty()
  resource!: string;

  @ApiProperty({ description: 'Action being performed', example: 'read' })
  @IsString()
  @IsNotEmpty()
  action!: string;

  @ApiPropertyOptional({ description: 'Additional context for policy evaluation' })
  @IsOptional()
  context?: Record<string, unknown>;
}

// ─── Anomaly Feed DTO ─────────────────────────────────────────────────────────

export class AnomalyFeedQueryDto {
  @ApiPropertyOptional({ description: 'Filter by agent SPIFFE IDs', isArray: true })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  agentSpiffeIds?: string[];

  @ApiPropertyOptional({ description: 'Minimum anomaly score (0.0 - 1.0)', minimum: 0, maximum: 1 })
  @IsOptional()
  @Type(() => Number)
  minScore?: number;

  @ApiPropertyOptional({ enum: ['ALERT', 'SUSPEND', 'BLOCK'] })
  @IsOptional()
  @IsEnum(['ALERT', 'SUSPEND', 'BLOCK'])
  responseLevel?: 'ALERT' | 'SUSPEND' | 'BLOCK';

  @ApiPropertyOptional()
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  startDate?: Date;

  @ApiPropertyOptional()
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  endDate?: Date;

  @ApiPropertyOptional({ default: 1 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number;

  @ApiPropertyOptional({ default: 20, maximum: 100 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;
}

// ─── Emergency Revocation DTO ─────────────────────────────────────────────────

export class EmergencyRevocationDto {
  @ApiProperty({
    description: 'Agent identifier — either SPIFFE ID or agent UUID',
    example: 'spiffe://agentiam.local/org/team/agent/instance',
  })
  @IsString()
  @IsNotEmpty()
  agentIdentifier!: string;

  @ApiProperty({
    description: 'Scope of revocation',
    enum: ['CREDENTIALS', 'SESSIONS', 'ALL'],
    example: 'ALL',
  })
  @IsEnum(['CREDENTIALS', 'SESSIONS', 'ALL'])
  scope!: RevocationScope;

  @ApiProperty({
    description: 'Reason for revocation',
    enum: ['SECURITY_INCIDENT', 'ANOMALY_DETECTED', 'POLICY_VIOLATION', 'COMPROMISED_CREDENTIAL', 'UNAUTHORIZED_ACCESS', 'MANUAL_OVERRIDE', 'GUARDIAN_TRIGGERED'],
    example: 'SECURITY_INCIDENT',
  })
  @IsEnum(['SECURITY_INCIDENT', 'ANOMALY_DETECTED', 'POLICY_VIOLATION', 'COMPROMISED_CREDENTIAL', 'UNAUTHORIZED_ACCESS', 'MANUAL_OVERRIDE', 'GUARDIAN_TRIGGERED'])
  reason!: RevocationReason;

  @ApiProperty({ description: 'Human-readable justification for the revocation', example: 'Suspected credential compromise detected in security audit' })
  @IsString()
  @IsNotEmpty()
  @MinLength(10)
  @MaxLength(1000)
  justification!: string;

  @ApiPropertyOptional({ description: 'Guardian agent ID invoking this revocation (if guardian-triggered)' })
  @IsOptional()
  @IsString()
  guardianAgentId?: string;

  @ApiPropertyOptional({ description: 'Whether to suspend the agent in the registry after revocation', default: true })
  @IsOptional()
  @IsBoolean()
  suspendAgent?: boolean;

  @ApiPropertyOptional({ description: 'Correlation ID for audit trail (generated if not provided)' })
  @IsOptional()
  @IsString()
  correlationId?: string;
}

export class QueryRevocationHistoryDto {
  @ApiPropertyOptional({ description: 'Filter by agent SPIFFE ID' })
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @ApiPropertyOptional({ enum: ['PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED'] })
  @IsOptional()
  @IsEnum(['PENDING', 'IN_PROGRESS', 'COMPLETED', 'FAILED'])
  status?: string;

  @ApiPropertyOptional()
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  startDate?: Date;

  @ApiPropertyOptional()
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  endDate?: Date;

  @ApiPropertyOptional({ default: 1 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number;

  @ApiPropertyOptional({ default: 20 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;
}
