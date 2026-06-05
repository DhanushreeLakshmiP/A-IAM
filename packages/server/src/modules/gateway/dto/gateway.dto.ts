import { IsString, IsArray, IsOptional, IsBoolean, IsIn, IsNumber, IsObject } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class RegisterRouteDto {
  @ApiProperty({
    description: 'Unique route identifier',
    example: 'mcp-tools',
  })
  @IsString()
  id!: string;

  @ApiProperty({
    description: 'Path pattern (supports trailing wildcard with /*)',
    example: '/api/v1/tools/*',
  })
  @IsString()
  pathPattern!: string;

  @ApiProperty({
    description: 'Upstream target URL',
    example: 'http://mcp-server:8080',
  })
  @IsString()
  upstream!: string;

  @ApiProperty({
    description: 'Required authentication methods for this route',
    example: ['WPT'],
    type: [String],
  })
  @IsArray()
  @IsString({ each: true })
  requiredAuth!: string[];

  @ApiPropertyOptional({
    description: 'Whether to enrich request headers with agent identity context',
    default: true,
  })
  @IsOptional()
  @IsBoolean()
  enrichHeaders?: boolean;

  @ApiPropertyOptional({
    description: 'Minimum attestation level required for this route',
    example: 'STANDARD',
  })
  @IsOptional()
  @IsString()
  @IsIn(['BASIC', 'STANDARD', 'HIGH'])
  minAttestationLevel?: string;
}

// ─── Sprint 11 DTOs ───────────────────────────────────────────────────────

export class GatewayPipelineRequestDto {
  @ApiProperty({ description: 'Request path', example: '/api/v1/tools/code-review' })
  @IsString()
  path!: string;

  @ApiProperty({ description: 'HTTP method', example: 'POST' })
  @IsString()
  method!: string;

  @ApiPropertyOptional({ description: 'Whether to issue Transaction Token' })
  @IsOptional()
  @IsBoolean()
  issueTransactionToken?: boolean;

  @ApiPropertyOptional({ description: 'Transaction Token audience' })
  @IsOptional()
  @IsString()
  transactionTokenAudience?: string;

  @ApiPropertyOptional({ description: 'Whether to evaluate CIBA escalation' })
  @IsOptional()
  @IsBoolean()
  evaluateCibaEscalation?: boolean;

  @ApiPropertyOptional({ description: 'Requested scopes', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  requestedScopes?: string[];
}

export class McpToolAccessDto {
  @ApiProperty({ description: 'MCP server ID', example: 'code-tools' })
  @IsString()
  mcpServerId!: string;

  @ApiProperty({ description: 'Tool name', example: 'code-review' })
  @IsString()
  toolName!: string;

  @ApiProperty({ description: 'Agent scopes', type: [String] })
  @IsArray()
  @IsString({ each: true })
  agentScopes!: string[];
}

export class RegisterMcpServerDto {
  @ApiProperty({ description: 'MCP server ID', example: 'code-tools' })
  @IsString()
  id!: string;

  @ApiProperty({ description: 'Server name', example: 'Code Analysis Tools' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Server endpoint URL', example: 'http://localhost:8090/mcp' })
  @IsString()
  endpoint!: string;

  @ApiProperty({ description: 'Tools provided by this server', type: 'array' })
  @IsArray()
  tools!: Array<{
    name: string;
    description: string;
    requiredScope: string;
    riskLevel: string;
    requiresCiba: boolean;
  }>;

  @ApiPropertyOptional({ description: 'Required authentication methods', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  requiredAuth?: string[];
}

export class DynamicClientRegistrationDto {
  @ApiProperty({ description: 'SPIFFE SVID (JWT or X.509)', example: 'spiffe://agentiam.local/acme/eng/agent-1' })
  @IsString()
  spiffeSvid!: string;

  @ApiProperty({ description: 'Client name', example: 'Code Review Agent' })
  @IsString()
  clientName!: string;

  @ApiProperty({ description: 'Requested grant types', type: [String] })
  @IsArray()
  @IsString({ each: true })
  grantTypes!: string[];

  @ApiPropertyOptional({ description: 'Requested scopes' })
  @IsOptional()
  @IsString()
  scope?: string;

  @ApiPropertyOptional({ description: 'Redirect URIs', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  redirectUris?: string[];

  @ApiPropertyOptional({ description: 'Token endpoint auth method', example: 'private_key_jwt' })
  @IsOptional()
  @IsString()
  tokenEndpointAuthMethod?: string;
}

export class SetRateLimitDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Requests per minute', example: 30 })
  @IsNumber()
  requestsPerMinute!: number;

  @ApiPropertyOptional({ description: 'Burst capacity', example: 10 })
  @IsOptional()
  @IsNumber()
  burstCapacity?: number;

  @ApiPropertyOptional({ description: 'Whether rate limiting is enabled', default: true })
  @IsOptional()
  @IsBoolean()
  enabled?: boolean;
}
