/**
 * DAC Override DTOs — Sprint 30 (Phase 5)
 *
 * Data Transfer Objects for the DAC admin override API.
 * Task 30.6: POST /v1/dac/overrides — force ALLOW/DENY with reason + TTL
 */

import { IsString, IsIn, IsNumber, Min, Max, MaxLength } from 'class-validator';
import { ApiProperty } from '@nestjs/swagger';

export class CreateDacOverrideDto {
  @ApiProperty({
    description: 'Agent database UUID to override',
    example: 'agent-uuid-123',
  })
  @IsString()
  agentId!: string;

  @ApiProperty({
    description: 'Forced decision — overrides all signal-based evaluation',
    enum: ['ALLOW', 'DENY'],
    example: 'ALLOW',
  })
  @IsIn(['ALLOW', 'DENY'])
  decision!: 'ALLOW' | 'DENY';

  @ApiProperty({
    description: 'Reason for the override (required for audit trail)',
    example: 'Temporary override during incident investigation — ticket #INC-001',
  })
  @IsString()
  @MaxLength(512)
  reason!: string;

  @ApiProperty({
    description: 'Override TTL in seconds (1–86400)',
    minimum: 1,
    maximum: 86400,
    example: 3600,
  })
  @IsNumber()
  @Min(1)
  @Max(86400)
  ttlSeconds!: number;

  @ApiProperty({
    description: 'Admin identity (Keycloak sub or service account ID)',
    example: 'admin@company.com',
  })
  @IsString()
  @MaxLength(256)
  adminId!: string;
}

export class GetDecisionHistoryQueryDto {
  @ApiProperty({
    description: 'Only return entries after this Unix timestamp (ms)',
    required: false,
  })
  since?: number;

  @ApiProperty({
    description: 'Maximum number of entries to return (default 100)',
    required: false,
    default: 100,
  })
  limit?: number;

  @ApiProperty({
    description: 'Filter by decision outcome',
    enum: ['ALLOW', 'DENY', 'ESCALATE'],
    required: false,
  })
  decision?: 'ALLOW' | 'DENY' | 'ESCALATE';
}
