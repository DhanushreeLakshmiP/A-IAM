import {
  IsString,
  IsArray,
  IsOptional,
  IsEnum,
  IsNumber,
  Min,
  Max,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

/**
 * Token types for RFC 8693 token exchange.
 */
export enum TokenTypeDto {
  ACCESS_TOKEN = 'urn:ietf:params:oauth:token-type:access_token',
  REFRESH_TOKEN = 'urn:ietf:params:oauth:token-type:refresh_token',
  ID_TOKEN = 'urn:ietf:params:oauth:token-type:id_token',
  JWT = 'urn:ietf:params:oauth:token-type:jwt',
}

/**
 * DTO for OBO Token Exchange request (Task 9.1).
 *
 * Per RFC 8693: Token Exchange uses grant_type=urn:ietf:params:oauth:grant-type:token-exchange
 * with subject_token (user's token) and optional actor_token (agent's credential).
 */
export class OboTokenExchangeDto {
  @ApiProperty({ description: 'Subject token (user or parent agent access token)' })
  @IsString()
  subjectToken!: string;

  @ApiProperty({ description: 'Subject token type', enum: TokenTypeDto })
  @IsEnum(TokenTypeDto)
  subjectTokenType!: TokenTypeDto;

  @ApiPropertyOptional({ description: 'Actor token (requesting agent JWT-SVID or access token)' })
  @IsOptional()
  @IsString()
  actorToken?: string;

  @ApiPropertyOptional({ description: 'Actor token type', enum: TokenTypeDto })
  @IsOptional()
  @IsEnum(TokenTypeDto)
  actorTokenType?: TokenTypeDto;

  @ApiProperty({ description: 'SPIFFE ID of the agent requesting OBO exchange' })
  @IsString()
  agentSpiffeId!: string;

  @ApiPropertyOptional({ description: 'Requested scopes (must be subset of subject token scopes)', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  requestedScopes?: string[];

  @ApiPropertyOptional({ description: 'Target audience for the OBO token' })
  @IsOptional()
  @IsString()
  audience?: string;

  @ApiPropertyOptional({ description: 'Justification for the delegation' })
  @IsOptional()
  @IsString()
  justification?: string;
}

/**
 * DTO for querying delegation chains (Task 9.4).
 */
export class QueryDelegationChainsDto {
  @ApiPropertyOptional({ description: 'Filter by delegator SPIFFE ID' })
  @IsOptional()
  @IsString()
  delegatorId?: string;

  @ApiPropertyOptional({ description: 'Filter by delegatee SPIFFE ID' })
  @IsOptional()
  @IsString()
  delegateeId?: string;

  @ApiPropertyOptional({ description: 'Filter by chain ID' })
  @IsOptional()
  @IsString()
  chainId?: string;

  @ApiPropertyOptional({ description: 'Filter active only', default: true })
  @IsOptional()
  activeOnly?: boolean;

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

/**
 * DTO for introspecting delegation chain from a token (Task 9.3).
 */
export class IntrospectDelegationChainDto {
  @ApiProperty({ description: 'Access token containing delegation chain claims' })
  @IsString()
  accessToken!: string;
}

/**
 * DTO for revoking a delegation chain.
 */
export class RevokeDelegationChainDto {
  @ApiProperty({ description: 'Chain ID to revoke' })
  @IsString()
  chainId!: string;

  @ApiPropertyOptional({ description: 'Reason for revocation' })
  @IsOptional()
  @IsString()
  reason?: string;
}
