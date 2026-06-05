import { IsEnum, IsOptional, IsString, IsInt, IsBoolean, Min, Max, IsISO8601, IsArray } from 'class-validator';
import { ApiPropertyOptional, ApiProperty } from '@nestjs/swagger';
import { Transform, Type } from 'class-transformer';
import type { SiemPlatform } from '@agentiam/shared';

export class ForwardAuditEventsDto {
  @ApiPropertyOptional({
    description: 'Target SIEM platform(s). If omitted, forwards to all configured platforms.',
    enum: ['SPLUNK', 'SENTINEL', 'CHRONICLE'],
    isArray: true,
    example: ['SPLUNK'],
  })
  @IsOptional()
  @IsArray()
  @IsEnum(['SPLUNK', 'SENTINEL', 'CHRONICLE'], { each: true })
  platforms?: SiemPlatform[];

  @ApiPropertyOptional({ description: 'Correlation ID to filter events for forwarding' })
  @IsOptional()
  @IsString()
  correlationId?: string;

  @ApiPropertyOptional({ description: 'Agent ID to filter events' })
  @IsOptional()
  @IsString()
  agentId?: string;

  @ApiPropertyOptional({ description: 'Start date for event range (ISO 8601)', example: '2026-03-01T00:00:00Z' })
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  startDate?: Date;

  @ApiPropertyOptional({ description: 'End date for event range (ISO 8601)', example: '2026-03-06T23:59:59Z' })
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  endDate?: Date;

  @ApiPropertyOptional({ description: 'Maximum events to forward (default: 100, max: 500)', default: 100 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(500)
  limit?: number;
}

export class TestSiemConnectivityDto {
  @ApiProperty({
    description: 'SIEM platform to test connectivity for',
    enum: ['SPLUNK', 'SENTINEL', 'CHRONICLE'],
    example: 'SPLUNK',
  })
  @IsEnum(['SPLUNK', 'SENTINEL', 'CHRONICLE'])
  platform!: SiemPlatform;
}

export class QuerySiemForwardHistoryDto {
  @ApiPropertyOptional({ enum: ['SPLUNK', 'SENTINEL', 'CHRONICLE'] })
  @IsOptional()
  @IsEnum(['SPLUNK', 'SENTINEL', 'CHRONICLE'])
  platform?: SiemPlatform;

  @ApiPropertyOptional({ enum: ['SUCCESS', 'FAILED', 'PARTIAL', 'SKIPPED'] })
  @IsOptional()
  @IsEnum(['SUCCESS', 'FAILED', 'PARTIAL', 'SKIPPED'])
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

  @ApiPropertyOptional({ default: 1, minimum: 1 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number;

  @ApiPropertyOptional({ default: 20, minimum: 1, maximum: 100 })
  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number;
}
