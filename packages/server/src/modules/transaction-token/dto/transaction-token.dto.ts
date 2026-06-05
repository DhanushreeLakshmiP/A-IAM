import {
  IsString,
  IsOptional,
  IsArray,
  IsObject,
  ValidateNested,
  IsIn,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';

// ─── Sprint 28: New DTOs for draft-oauth-transaction-tokens-for-agents ────────

export class CallerContextDto {
  @ApiPropertyOptional({ description: 'Caller IP address' })
  @IsOptional()
  @IsString()
  ipAddress?: string;

  @ApiProperty({ description: 'Agent SPIFFE ID', example: 'spiffe://agentiam.local/org/team/agent/instance' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Agent database UUID' })
  @IsString()
  agentId!: string;

  @ApiPropertyOptional({ description: 'Human sponsor email' })
  @IsOptional()
  @IsString()
  humanSponsor?: string;

  @ApiPropertyOptional({ description: 'Attestation level', enum: ['BASIC', 'STANDARD', 'HIGH'] })
  @IsOptional()
  @IsString()
  attestationLevel?: string;

  @ApiPropertyOptional({ description: 'Authentication method used' })
  @IsOptional()
  @IsString()
  authMethod?: string;
}

export class TransactionContextDto {
  @ApiProperty({
    description: 'Type of operation',
    example: 'tool_invocation',
  })
  @IsString()
  operationType!: string;

  @ApiPropertyOptional({ description: 'Target resource path' })
  @IsOptional()
  @IsString()
  resourcePath?: string;

  @ApiPropertyOptional({ description: 'HTTP method for downstream call' })
  @IsOptional()
  @IsString()
  httpMethod?: string;

  @ApiPropertyOptional({ description: 'Transaction parameters' })
  @IsOptional()
  @IsObject()
  parameters?: Record<string, unknown>;
}

export class IssueTransactionTokenDto {
  @ApiProperty({ description: 'Access token to exchange for a transaction token' })
  @IsString()
  accessToken!: string;

  @ApiProperty({ description: 'Target audience (downstream service)', example: 'https://mcp-tool.example.com' })
  @IsString()
  audience!: string;

  @ApiPropertyOptional({ description: 'Requested scopes (must be subset of access token scopes)', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  requestedScopes?: string[];

  @ApiProperty({ description: 'Caller context enrichment', type: CallerContextDto })
  @ValidateNested()
  @Type(() => CallerContextDto)
  callerContext!: CallerContextDto;

  @ApiProperty({ description: 'Transaction context', type: TransactionContextDto })
  @ValidateNested()
  @Type(() => TransactionContextDto)
  transactionContext!: TransactionContextDto;
}

export class ValidateTransactionTokenDto {
  @ApiProperty({ description: 'Transaction token to validate' })
  @IsString()
  transactionToken!: string;

  @ApiProperty({ description: 'Expected audience' })
  @IsString()
  expectedAudience!: string;
}

export class GatewayExchangeDto {
  @ApiProperty({ description: 'Access token from the authenticated agent' })
  @IsString()
  accessToken!: string;

  @ApiProperty({ description: 'Target tool or service audience' })
  @IsString()
  targetAudience!: string;

  @ApiProperty({ description: 'Target resource path' })
  @IsString()
  resourcePath!: string;

  @ApiPropertyOptional({ description: 'HTTP method for the downstream call' })
  @IsOptional()
  @IsString()
  httpMethod?: string;

  @ApiPropertyOptional({ description: 'Operation type', example: 'tool_invocation' })
  @IsOptional()
  @IsString()
  operationType?: string;
}

export class AntiPatternEnforcementConfigDto {
  @ApiProperty({
    description: 'Enforcement mode for access token forwarding anti-pattern',
    enum: ['BLOCK', 'WARN', 'DISABLED'],
  })
  @IsString()
  @IsIn(['BLOCK', 'WARN', 'DISABLED'])
  mode!: string;
}

// ─── Sprint 28: Token Replacement ─────────────────────────────────────────────

/**
 * DTO for token replacement requests per draft-oauth-transaction-tokens-for-agents
 * Section 3.4 (Token Replacement Flow).
 *
 * Used when an internal agent receives a Txn-Token from another agent and needs
 * to issue a replacement reflecting itself as the new `current_actor`.
 */
export class ReplaceTransactionTokenDto {
  @ApiProperty({
    description:
      'The existing Txn-Token being handed off to the next agent. ' +
      'Must be valid (not expired, signature verified). ' +
      'Immutable claims (sub, txn_id, aud, act, originator) will be copied verbatim.',
  })
  @IsString()
  inboundToken!: string;

  @ApiProperty({
    description: 'SPIFFE ID of the agent now taking over execution (the new current_actor).',
    example: 'spiffe://agentiam.local/eng/billing/processor/prod-02',
  })
  @IsString()
  newActorSpiffeId!: string;

  @ApiPropertyOptional({
    description:
      'OAuth client_id of the new actor — used for Agent Registry lookup to retrieve ' +
      'assurance level for min_assurance_level attenuation. Falls back to SPIFFE ID lookup.',
  })
  @IsOptional()
  @IsString()
  newActorClientId?: string;

  @ApiPropertyOptional({
    description:
      'Optional scope attenuation — must be a strict subset of the inbound token scopes. ' +
      'Omit to carry forward all existing scopes unchanged.',
    type: [String],
  })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  requestedScopes?: string[];
}

// ─── Sprint 28: Egress Preparation ────────────────────────────────────────────

/**
 * DTO for egress token preparation per draft-oauth-transaction-tokens-for-agents
 * Section 5.8 (Data Leakage Prevention).
 *
 * Strips internal deployment-specific fields (posture, provenance) from agentic_ctx
 * before the token crosses a trust domain boundary to an external 3P service.
 */
export class EgressPrepareDto {
  @ApiProperty({
    description:
      'The Txn-Token to strip internal fields from before sending to an external service.',
  })
  @IsString()
  token!: string;

  @ApiProperty({
    description:
      'The external domain this token is being prepared for (logged for audit). ' +
      'Example: "partner.example.com"',
  })
  @IsString()
  targetDomain!: string;
}
