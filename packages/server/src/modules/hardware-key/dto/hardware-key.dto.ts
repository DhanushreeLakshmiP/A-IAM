import { ApiPropertyOptional } from '@nestjs/swagger';
import { IsEnum, IsOptional, IsNumber, Min, Max } from 'class-validator';

/**
 * DTO for generating a key pair in hardware-backed or software storage.
 * Sprint 4 Task 4.7.
 */
export class GenerateKeyPairDto {
  @ApiPropertyOptional({
    description: 'Key algorithm. EC-P256 recommended for performance; RSA-4096 for legacy compatibility.',
    enum: ['EC-P256', 'EC-P384', 'RSA-2048', 'RSA-4096'],
    default: 'EC-P256',
  })
  @IsEnum(['EC-P256', 'EC-P384', 'RSA-2048', 'RSA-4096'])
  @IsOptional()
  algorithm?: 'EC-P256' | 'EC-P384' | 'RSA-2048' | 'RSA-4096';

  @ApiPropertyOptional({
    description: 'Key TTL in seconds. Default 3600 (1 hour), max 86400 (24 hours).',
    default: 3600,
  })
  @IsNumber()
  @Min(60)
  @Max(86400)
  @IsOptional()
  ttlSeconds?: number;
}
