import {
  IsString,
  IsArray,
  IsOptional,
  IsBoolean,
  IsNumber,
  Min,
  Max,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

/**
 * DTO for cross-domain token exchange (Task 10.4).
 */
export class CrossDomainTokenExchangeDto {
  @ApiProperty({ description: 'Access token from the source domain' })
  @IsString()
  sourceAccessToken!: string;

  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Source authorization server domain' })
  @IsString()
  sourceDomain!: string;

  @ApiProperty({ description: 'Target authorization server domain' })
  @IsString()
  targetDomain!: string;

  @ApiProperty({ description: 'Requested scopes in the target domain', type: [String] })
  @IsArray()
  @IsString({ each: true })
  requestedScopes!: string[];

  @ApiProperty({ description: 'Target audience (resource server)' })
  @IsString()
  audience!: string;
}

/**
 * DTO for Identity Assertion JWT Authorization Grant (Task 10.5).
 */
export class IdentityAssertionGrantDto {
  @ApiProperty({ description: 'OIDC ID Token from the trusted IdP' })
  @IsString()
  idToken!: string;

  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Trusted IdP issuer URL' })
  @IsString()
  idpIssuer!: string;

  @ApiProperty({ description: 'Target authorization server domain' })
  @IsString()
  targetDomain!: string;

  @ApiProperty({ description: 'Requested scopes', type: [String] })
  @IsArray()
  @IsString({ each: true })
  requestedScopes!: string[];

  @ApiProperty({ description: 'Target audience' })
  @IsString()
  audience!: string;
}

/**
 * DTO for registering a foreign authorization server.
 */
export class RegisterForeignAuthServerDto {
  @ApiProperty({ description: 'Trust domain name' })
  @IsString()
  domain!: string;

  @ApiProperty({ description: 'Display name' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Token endpoint URL' })
  @IsString()
  tokenEndpoint!: string;

  @ApiPropertyOptional({ description: 'Authorization endpoint URL' })
  @IsOptional()
  @IsString()
  authorizationEndpoint?: string;

  @ApiProperty({ description: 'JWKS endpoint URL' })
  @IsString()
  jwksEndpoint!: string;

  @ApiProperty({ description: 'Issuer identifier' })
  @IsString()
  issuer!: string;

  @ApiPropertyOptional({ description: 'Trusted for identity assertion grants', default: false })
  @IsOptional()
  @IsBoolean()
  trustedForIdentityAssertion?: boolean;

  @ApiProperty({ description: 'Client ID at the foreign authorization server' })
  @IsString()
  clientId!: string;

  @ApiPropertyOptional({ description: 'Client secret' })
  @IsOptional()
  @IsString()
  clientSecret?: string;

  @ApiPropertyOptional({ description: 'Supported grant types', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  supportedGrantTypes?: string[];
}

/**
 * DTO for querying cross-domain exchange history (Task 10.6).
 */
export class QueryCrossDomainExchangesDto {
  @ApiPropertyOptional({ description: 'Filter by agent SPIFFE ID' })
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @ApiPropertyOptional({ description: 'Filter by source domain' })
  @IsOptional()
  @IsString()
  sourceDomain?: string;

  @ApiPropertyOptional({ description: 'Filter by target domain' })
  @IsOptional()
  @IsString()
  targetDomain?: string;

  @ApiPropertyOptional({ description: 'Filter by correlation ID' })
  @IsOptional()
  @IsString()
  correlationId?: string;

  @ApiPropertyOptional({ description: 'Active only', default: true })
  @IsOptional()
  @IsBoolean()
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
