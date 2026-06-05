import { IsString, IsOptional, IsNumber, Min, Max, IsIn } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class GenerateWptDto {
  @ApiProperty({
    description: 'Agent SPIFFE ID (becomes iss and sub claims)',
    example: 'spiffe://agentiam.local/engineering/platform/autonomous/abc12345',
  })
  @IsString()
  spiffeId!: string;

  @ApiProperty({
    description: 'Target audience URI (aud claim)',
    example: 'spiffe://agentiam.local/services/data-api',
  })
  @IsString()
  audience!: string;

  @ApiProperty({
    description: 'HTTP method of the request being authenticated',
    example: 'POST',
  })
  @IsString()
  @IsIn(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'])
  httpMethod!: string;

  @ApiProperty({
    description: 'HTTP target URI of the request being authenticated',
    example: '/api/v1/data/query',
  })
  @IsString()
  httpUri!: string;

  @ApiPropertyOptional({
    description: 'Workload Identity Token to hash-bind (optional — defaults to SPIFFE ID hash)',
  })
  @IsOptional()
  @IsString()
  wit?: string;

  @ApiPropertyOptional({
    description: 'Token TTL in seconds (default: 60, max: 300)',
    example: 60,
    default: 60,
  })
  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(300)
  ttlSeconds?: number;
}

export class ValidateWptDto {
  @ApiProperty({
    description: 'The WPT compact JWT string to validate',
  })
  @IsString()
  token!: string;

  @ApiProperty({
    description: 'Expected audience (aud claim must match)',
    example: 'spiffe://agentiam.local/services/data-api',
  })
  @IsString()
  expectedAudience!: string;

  @ApiProperty({
    description: 'Expected HTTP method (htm claim must match)',
    example: 'POST',
  })
  @IsString()
  expectedMethod!: string;

  @ApiProperty({
    description: 'Expected HTTP URI (htu claim must match)',
    example: '/api/v1/data/query',
  })
  @IsString()
  expectedUri!: string;
}
