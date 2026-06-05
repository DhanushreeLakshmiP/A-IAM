import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsString, IsArray, IsOptional, IsEnum, MinLength, MaxLength } from 'class-validator';

/**
 * Request body for exchanging a SPIFFE JWT-SVID for an OAuth 2.0 access token.
 *
 * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 5–6):
 * - Agent presents a SPIFFE JWT-SVID as a JWT Authorization Grant (RFC 7523)
 * - The platform validates the SVID against the SPIRE trust bundle
 * - Keycloak issues an OAuth 2.0 access token with the agent's identity claims
 *
 * Sprint 3 Task 3.5: Credential exchange endpoint.
 */
export class CredentialExchangeDto {
  @ApiProperty({
    description:
      'Compact JWT-SVID issued by SPIRE Agent Workload API. ' +
      'This is the subject_token in the OAuth 2.0 Token Exchange (RFC 8693) flow. ' +
      'Per IETF draft: agents MUST NOT use static API keys for authentication.',
    example: 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9...',
  })
  @IsString()
  @MinLength(20)
  jwtSvid!: string;

  @ApiPropertyOptional({
    description: 'Requested OAuth 2.0 scopes (space-separated or array). Defaults to agent default scopes.',
    example: ['agent:read', 'tools:invoke'],
    type: [String],
  })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  scopes?: string[];

  @ApiPropertyOptional({
    description: 'Target audience for the OAuth token (resource indicator, RFC 8707)',
    example: 'https://api.agentiam.local',
  })
  @IsString()
  @IsOptional()
  audience?: string;
}

/**
 * Request body for requesting an X.509-SVID via the Credential Manager.
 *
 * Sprint 3 Task 3.2.
 */
export class RequestX509SvidDto {
  @ApiPropertyOptional({
    description: 'Kubernetes namespace where the agent is deployed',
    example: 'agents',
  })
  @IsString()
  @IsOptional()
  namespace?: string;

  @ApiPropertyOptional({
    description: 'Kubernetes ServiceAccount name bound to the agent pod',
    example: 'code-review-agent',
  })
  @IsString()
  @IsOptional()
  serviceAccountName?: string;

  @ApiPropertyOptional({
    description: 'Container image digest (sha256:...) for binary hash attestation',
    example: 'sha256:abc123...',
  })
  @IsString()
  @IsOptional()
  imageDigest?: string;
}

/**
 * Request body for requesting a JWT-SVID.
 *
 * Sprint 3 Task 3.3.
 */
export class RequestJwtSvidDto {
  @ApiProperty({
    description: 'Audience URIs the JWT-SVID will be bound to',
    example: ['https://api.resource-server.local'],
    type: [String],
  })
  @IsArray()
  @IsString({ each: true })
  audience!: string[];
}

/**
 * Anti-pattern detection DTO — used only to reject static API key submissions.
 *
 * Per IETF draft-klrc-aiagent-auth-00 §Anti-Patterns:
 * "Static API keys are bearer artifacts that are not cryptographically bound,
 * do not convey identity, are long-lived, and operationally difficult to rotate.
 * They are unsuitable for agent authentication."
 *
 * Sprint 3 Task 3.6.
 */
export enum LegacyCredentialType {
  STATIC_API_KEY = 'STATIC_API_KEY',
  USERNAME_PASSWORD = 'USERNAME_PASSWORD',
  SHARED_SECRET = 'SHARED_SECRET',
}

export class LegacyCredentialDto {
  @ApiProperty({
    enum: LegacyCredentialType,
    description: 'Type of legacy credential being submitted (all are rejected per IETF draft)',
  })
  @IsEnum(LegacyCredentialType)
  type!: LegacyCredentialType;

  @ApiProperty({ description: 'The credential value (will be rejected and not stored)' })
  @IsString()
  @MinLength(1)
  @MaxLength(4096)
  value!: string;
}
