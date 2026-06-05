import {
  IsString,
  IsNumber,
  IsOptional,
  Min,
  Max,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

/**
 * DTO for JIT (Just-in-Time) credential request (Task 9.5).
 *
 * Per FR-8: integration with HashiCorp Vault for dynamic secret
 * issuance bounded to delegation scope and TTL.
 */
export class JitAccessRequestDto {
  @ApiProperty({ description: 'SPIFFE ID of the requesting agent' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Target resource (e.g., database, API, cloud service)' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Vault secret engine path (e.g., "database/creds/readonly")' })
  @IsString()
  vaultPath!: string;

  @ApiProperty({ description: 'Requested TTL in seconds' })
  @IsNumber()
  @Min(60)
  @Max(14400)
  ttlSeconds!: number;

  @ApiProperty({ description: 'Business justification for the access request' })
  @IsString()
  justification!: string;

  @ApiPropertyOptional({ description: 'Delegation chain ID authorizing this request' })
  @IsOptional()
  @IsString()
  chainId?: string;
}

/**
 * DTO for revoking a JIT credential (Task 9.6).
 */
export class RevokeJitCredentialDto {
  @ApiProperty({ description: 'JIT credential ID to revoke' })
  @IsString()
  credentialId!: string;

  @ApiPropertyOptional({ description: 'Reason for revocation' })
  @IsOptional()
  @IsString()
  reason?: string;
}

/**
 * DTO for querying JIT credentials.
 */
export class QueryJitCredentialsDto {
  @ApiPropertyOptional({ description: 'Filter by agent SPIFFE ID' })
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @ApiPropertyOptional({ description: 'Filter by resource' })
  @IsOptional()
  @IsString()
  resource?: string;

  @ApiPropertyOptional({ description: 'Filter by status (ACTIVE, EXPIRED, REVOKED)' })
  @IsOptional()
  @IsString()
  status?: string;

  @ApiPropertyOptional({ description: 'Page limit', default: 20 })
  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(100)
  limit?: number;

  @ApiPropertyOptional({ description: 'Page offset', default: 0 })
  @IsOptional()
  @IsNumber()
  @Min(0)
  offset?: number;
}
