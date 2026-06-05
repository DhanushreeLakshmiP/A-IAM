import { IsString, IsOptional, IsISO8601, IsEnum, IsInt, Min, Max } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Transform, Type } from 'class-transformer';

export class ForensicChainQueryDto {
  @ApiPropertyOptional({
    description: 'Correlation ID for chain reconstruction (primary lookup key)',
    example: '550e8400-e29b-41d4-a716-446655440000',
  })
  @IsOptional()
  @IsString()
  correlationId?: string;

  @ApiPropertyOptional({
    description: 'Agent SPIFFE ID to find all chains for',
    example: 'spiffe://agentiam.local/org1/team1/agent/instance1',
  })
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @ApiPropertyOptional({
    description: 'Start date for chain search (ISO 8601)',
    example: '2026-03-01T00:00:00Z',
  })
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  startDate?: Date;

  @ApiPropertyOptional({
    description: 'End date for chain search (ISO 8601)',
    example: '2026-03-06T23:59:59Z',
  })
  @IsOptional()
  @IsISO8601()
  @Transform(({ value }) => value ? new Date(value) : undefined)
  endDate?: Date;

  @ApiPropertyOptional({
    description: 'Export format for the forensic chain',
    enum: ['JSON', 'CSV'],
    default: 'JSON',
  })
  @IsOptional()
  @IsEnum(['JSON', 'CSV'])
  exportFormat?: 'JSON' | 'CSV';
}

export class ForensicChainByCorrelationDto {
  @ApiProperty({
    description: 'Correlation ID to reconstruct the execution chain for',
    example: '550e8400-e29b-41d4-a716-446655440000',
  })
  @IsString()
  correlationId!: string;

  @ApiPropertyOptional({
    description: 'Export format',
    enum: ['JSON', 'CSV'],
    default: 'JSON',
  })
  @IsOptional()
  @IsEnum(['JSON', 'CSV'])
  exportFormat?: 'JSON' | 'CSV';
}

export class ListAgentChainsDto {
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
}
