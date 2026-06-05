import { IsString, IsArray, IsOptional, IsNotEmpty, IsEnum } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

/**
 * Task 7.1: Initiate User-Delegated Authorization (Authorization Code Grant).
 */
export class InitiateUserDelegatedAuthDto {
  @ApiProperty({ description: 'Agent SPIFFE ID (becomes client_id)' })
  @IsString()
  @IsNotEmpty()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Requested OAuth scopes', type: [String] })
  @IsArray()
  @IsString({ each: true })
  scopes!: string[];

  @ApiProperty({ description: 'OAuth redirect URI for authorization code callback' })
  @IsString()
  @IsNotEmpty()
  redirectUri!: string;

  @ApiPropertyOptional({ description: 'PKCE code challenge (S256)' })
  @IsOptional()
  @IsString()
  codeChallenge?: string;

  @ApiPropertyOptional({ description: 'PKCE code challenge method' })
  @IsOptional()
  @IsString()
  codeChallengeMethod?: string;

  @ApiPropertyOptional({ description: 'State parameter for CSRF protection' })
  @IsOptional()
  @IsString()
  state?: string;
}

/**
 * Task 7.1: Exchange authorization code for tokens.
 */
export class ExchangeAuthorizationCodeDto {
  @ApiProperty({ description: 'Authorization code from Keycloak callback' })
  @IsString()
  @IsNotEmpty()
  code!: string;

  @ApiProperty({ description: 'Redirect URI (must match the one used in auth request)' })
  @IsString()
  @IsNotEmpty()
  redirectUri!: string;

  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  @IsNotEmpty()
  agentSpiffeId!: string;

  @ApiPropertyOptional({ description: 'PKCE code verifier' })
  @IsOptional()
  @IsString()
  codeVerifier?: string;

  @ApiPropertyOptional({ description: 'State parameter for validation' })
  @IsOptional()
  @IsString()
  state?: string;
}

/**
 * Task 7.2: Agent-Autonomous Authorization (JWT Bearer Grant).
 */
export class AgentAutonomousAuthDto {
  @ApiProperty({ description: 'Signed JWT-SVID assertion from SPIRE' })
  @IsString()
  @IsNotEmpty()
  jwtAssertion!: string;

  @ApiProperty({ description: 'Requested OAuth scopes', type: [String] })
  @IsArray()
  @IsString({ each: true })
  scopes!: string[];

  @ApiPropertyOptional({ description: 'Target resource audience (RFC 8707)' })
  @IsOptional()
  @IsString()
  audience?: string;
}

/**
 * Task 7.3: Agent-as-Protected-Resource validation.
 */
export class ValidateAgentResourceAccessDto {
  @ApiProperty({ description: 'Bearer access token' })
  @IsString()
  @IsNotEmpty()
  accessToken!: string;

  @ApiPropertyOptional({ description: 'Required scopes for this resource', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  requiredScopes?: string[];

  @ApiProperty({ description: 'Agent SPIFFE ID acting as resource server' })
  @IsString()
  @IsNotEmpty()
  resourceAgentSpiffeId!: string;
}

/**
 * Task 7.6: Token Introspection (RFC 7662).
 */
export class TokenIntrospectionDto {
  @ApiProperty({ description: 'The token to introspect' })
  @IsString()
  @IsNotEmpty()
  token!: string;

  @ApiPropertyOptional({ description: 'Token type hint', enum: ['access_token', 'refresh_token'] })
  @IsOptional()
  @IsString()
  tokenTypeHint?: string;
}
