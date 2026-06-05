import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  IsArray,
  IsBoolean,
  IsEnum,
  IsNumber,
  IsOptional,
  IsString,
  IsUrl,
  Max,
  Min,
} from 'class-validator';
import type { DiscoverySource, ScanFrequency, ShadowAgentStatus } from '@agentiam/shared';

// ─── Discovery Source Enum ────────────────────────────────────────────────────

export enum DiscoverySourceEnum {
  NETWORK_TRAFFIC = 'NETWORK_TRAFFIC',
  CLOUD_AWS = 'CLOUD_AWS',
  CLOUD_AZURE = 'CLOUD_AZURE',
  CLOUD_GCP = 'CLOUD_GCP',
  MCP_ENUMERATION = 'MCP_ENUMERATION',
}

export enum ScanFrequencyEnum {
  HOURLY = 'HOURLY',
  DAILY = 'DAILY',
  WEEKLY = 'WEEKLY',
  MANUAL = 'MANUAL',
}

export enum ShadowAgentStatusEnum {
  DISCOVERED = 'DISCOVERED',
  QUARANTINED = 'QUARANTINED',
  REGISTERED = 'REGISTERED',
  BLOCKED = 'BLOCKED',
  DISMISSED = 'DISMISSED',
}

// ─── Scan Config ──────────────────────────────────────────────────────────────

export class DiscoveryScanConfigDto {
  @ApiPropertyOptional({ description: 'Gateway log look-back window in hours', default: 24 })
  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(168)
  trafficLookbackHours?: number;

  @ApiPropertyOptional({ description: 'Cloud regions to scan (empty = all)' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  cloudRegions?: string[];

  @ApiPropertyOptional({ description: 'Cloud account/subscription IDs to scope scan' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  cloudAccountIds?: string[];

  @ApiPropertyOptional({ description: 'MCP server CIDR ranges to probe' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  mcpCidrRanges?: string[];

  @ApiPropertyOptional({ description: 'MCP server ports to probe', default: [3000, 8080, 8443, 9000] })
  @IsOptional()
  @IsArray()
  @IsNumber({}, { each: true })
  mcpPorts?: number[];

  @ApiPropertyOptional({ description: 'LLM API patterns to match in gateway logs' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  llmApiPatterns?: string[];

  @ApiPropertyOptional({ description: 'A2A endpoint patterns to detect' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  a2aPatterns?: string[];

  @ApiPropertyOptional({
    description: 'Risk score threshold for immediate auto-quarantine',
    default: 0.7,
  })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  autoQuarantineThreshold?: number;

  @ApiPropertyOptional({ description: 'Send notifications automatically on discovery', default: true })
  @IsOptional()
  @IsBoolean()
  autoNotify?: boolean;

  @ApiPropertyOptional({ description: 'Security team emails for quarantine notifications' })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  securityTeamEmails?: string[];
}

// ─── Trigger Manual Scan ──────────────────────────────────────────────────────

export class TriggerDiscoveryScanDto {
  @ApiPropertyOptional({ description: 'Human-readable scan name' })
  @IsOptional()
  @IsString()
  name?: string;

  @ApiProperty({
    description: 'Discovery sources to include',
    enum: DiscoverySourceEnum,
    isArray: true,
    example: ['NETWORK_TRAFFIC', 'CLOUD_AWS'],
  })
  @IsArray()
  @IsEnum(DiscoverySourceEnum, { each: true })
  sources!: DiscoverySource[];

  @ApiPropertyOptional({ description: 'Scan configuration overrides' })
  @IsOptional()
  scanConfig?: DiscoveryScanConfigDto;
}

// ─── Create/Update Scheduled Scan ────────────────────────────────────────────

export class CreateScheduledScanDto {
  @ApiProperty({ description: 'Unique scan name' })
  @IsString()
  name!: string;

  @ApiPropertyOptional({ description: 'Scan description' })
  @IsOptional()
  @IsString()
  description?: string;

  @ApiProperty({
    description: 'Scan frequency',
    enum: ScanFrequencyEnum,
    example: 'DAILY',
  })
  @IsEnum(ScanFrequencyEnum)
  frequency!: ScanFrequency;

  @ApiProperty({
    description: 'Discovery sources',
    enum: DiscoverySourceEnum,
    isArray: true,
  })
  @IsArray()
  @IsEnum(DiscoverySourceEnum, { each: true })
  sources!: DiscoverySource[];

  @ApiPropertyOptional({ description: 'Scan configuration' })
  @IsOptional()
  scanConfig?: DiscoveryScanConfigDto;

  @ApiPropertyOptional({ description: 'Enable CMDB sync via ServiceNow', default: false })
  @IsOptional()
  @IsBoolean()
  cmdbEnabled?: boolean;

  @ApiPropertyOptional({ description: 'ServiceNow instance URL for CMDB sync' })
  @IsOptional()
  @IsUrl()
  cmdbUrl?: string;
}

export class UpdateScheduledScanDto {
  @ApiPropertyOptional({ description: 'Enable or disable the scan' })
  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @ApiPropertyOptional({ description: 'Scan frequency', enum: ScanFrequencyEnum })
  @IsOptional()
  @IsEnum(ScanFrequencyEnum)
  frequency?: ScanFrequency;

  @ApiPropertyOptional({ description: 'Discovery sources', enum: DiscoverySourceEnum, isArray: true })
  @IsOptional()
  @IsArray()
  @IsEnum(DiscoverySourceEnum, { each: true })
  sources?: DiscoverySource[];

  @ApiPropertyOptional({ description: 'Scan configuration overrides' })
  @IsOptional()
  scanConfig?: DiscoveryScanConfigDto;

  @ApiPropertyOptional({ description: 'Enable CMDB sync' })
  @IsOptional()
  @IsBoolean()
  cmdbEnabled?: boolean;

  @ApiPropertyOptional({ description: 'ServiceNow CMDB URL' })
  @IsOptional()
  @IsUrl()
  cmdbUrl?: string;
}

// ─── Shadow Agent Actions ─────────────────────────────────────────────────────

export class QuarantineShadowAgentDto {
  @ApiProperty({ description: 'Reason for quarantine' })
  @IsString()
  reason!: string;
}

export class DismissShadowAgentDto {
  @ApiProperty({ description: 'Reason for dismissal (false positive explanation)' })
  @IsString()
  reason!: string;
}

export class RegisterShadowAgentDto {
  @ApiProperty({ description: 'ID of the AgentIAM agent this shadow agent maps to' })
  @IsString()
  registeredAgentId!: string;
}

// ─── Query Shadow Agents ──────────────────────────────────────────────────────

export class QueryShadowAgentsDto {
  @ApiPropertyOptional({ description: 'Page number', default: 1 })
  @IsOptional()
  @IsNumber()
  @Min(1)
  page?: number;

  @ApiPropertyOptional({ description: 'Items per page', default: 20 })
  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(100)
  limit?: number;

  @ApiPropertyOptional({
    description: 'Filter by status',
    enum: ShadowAgentStatusEnum,
  })
  @IsOptional()
  @IsEnum(ShadowAgentStatusEnum)
  status?: ShadowAgentStatus;

  @ApiPropertyOptional({
    description: 'Filter by discovery source',
    enum: DiscoverySourceEnum,
  })
  @IsOptional()
  @IsEnum(DiscoverySourceEnum)
  source?: DiscoverySource;

  @ApiPropertyOptional({ description: 'Filter by cloud provider' })
  @IsOptional()
  @IsString()
  cloudProvider?: string;

  @ApiPropertyOptional({ description: 'Minimum risk score (0.0 - 1.0)' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(1)
  minRiskScore?: number;
}
