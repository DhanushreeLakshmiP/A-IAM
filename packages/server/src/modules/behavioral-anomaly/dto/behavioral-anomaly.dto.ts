/**
 * DTOs for Behavioral Anomaly Detection — Sprint 14
 */

import { IsString, IsOptional, IsNumber, IsEnum, IsDateString, Min, Max } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';

// ─── Activity Ingestion ─────────────────────────────────────────────────────

export class IngestActivityDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Activity type', enum: ['resource_access', 'api_call', 'tool_invocation', 'data_read', 'data_write', 'delegation_request', 'external_communication', 'credential_usage'] })
  @IsString()
  activityType!: string;

  @ApiProperty({ description: 'Resource accessed' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Action performed' })
  @IsString()
  action!: string;

  @ApiPropertyOptional({ description: 'Data volume in bytes' })
  @IsOptional()
  @IsNumber()
  dataVolumeBytes?: number;

  @ApiPropertyOptional({ description: 'External endpoint (if applicable)' })
  @IsOptional()
  @IsString()
  externalEndpoint?: string;

  @ApiPropertyOptional({ description: 'Correlation ID' })
  @IsOptional()
  @IsString()
  correlationId?: string;

  @ApiPropertyOptional({ description: 'Additional metadata' })
  @IsOptional()
  metadata?: Record<string, unknown>;
}

// ─── Threshold Configuration ────────────────────────────────────────────────

export class UpdateThresholdsDto {
  @ApiPropertyOptional({ description: 'Alert threshold (0.0-1.0)' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  alertThreshold?: number;

  @ApiPropertyOptional({ description: 'Suspend threshold (0.0-1.0)' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  suspendThreshold?: number;

  @ApiPropertyOptional({ description: 'Block threshold (0.0-1.0)' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  blockThreshold?: number;

  @ApiPropertyOptional({ description: 'CIBA escalation threshold (0.0-1.0)' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  cibaEscalationThreshold?: number;
}

// ─── Query DTOs ─────────────────────────────────────────────────────────────

export class QueryAnomalyScoresDto {
  @ApiPropertyOptional({ description: 'Agent ID' })
  @IsOptional()
  @IsString()
  agentId?: string;

  @ApiPropertyOptional({ description: 'Agent SPIFFE ID' })
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @ApiPropertyOptional({ description: 'Minimum anomaly score' })
  @IsOptional()
  @IsNumber()
  @Type(() => Number)
  @Min(0)
  @Max(1)
  minScore?: number;

  @ApiPropertyOptional({ description: 'Maximum anomaly score' })
  @IsOptional()
  @IsNumber()
  @Type(() => Number)
  @Min(0)
  @Max(1)
  maxScore?: number;

  @ApiPropertyOptional({ description: 'Response level filter', enum: ['ALERT', 'SUSPEND', 'BLOCK'] })
  @IsOptional()
  @IsString()
  responseLevel?: string;

  @ApiPropertyOptional({ description: 'Threat pattern type filter' })
  @IsOptional()
  @IsString()
  threatPatternType?: string;

  @ApiPropertyOptional({ description: 'Start date' })
  @IsOptional()
  @IsDateString()
  startDate?: string;

  @ApiPropertyOptional({ description: 'End date' })
  @IsOptional()
  @IsDateString()
  endDate?: string;

  @ApiPropertyOptional({ description: 'Page number', default: 1 })
  @IsOptional()
  @IsNumber()
  @Type(() => Number)
  page?: number;

  @ApiPropertyOptional({ description: 'Items per page', default: 20 })
  @IsOptional()
  @IsNumber()
  @Type(() => Number)
  limit?: number;
}
