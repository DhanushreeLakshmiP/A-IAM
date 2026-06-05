import {
  IsString,
  IsArray,
  IsOptional,
  IsNumber,
  IsBoolean,
  IsEnum,
  Min,
  Max,
  ValidateNested,
} from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';

/**
 * DTO for initiating a CIBA authentication request (Task 10.1).
 */
export class InitiateCibaDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Human sponsor identifier (login_hint for Keycloak)' })
  @IsString()
  loginHint!: string;

  @ApiProperty({ description: 'Human-readable description of the action requiring approval' })
  @IsString()
  bindingMessage!: string;

  @ApiProperty({ description: 'Requested OAuth scopes', type: [String] })
  @IsArray()
  @IsString({ each: true })
  requestedScopes!: string[];

  @ApiProperty({ description: 'Target resource the agent wants to access' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Action the agent wants to perform' })
  @IsString()
  action!: string;

  @ApiPropertyOptional({ description: 'Requested token lifetime in seconds' })
  @IsOptional()
  @IsNumber()
  @Min(30)
  @Max(600)
  requestedExpiry?: number;
}

/**
 * DTO for polling CIBA request status (Task 10.1).
 */
export class PollCibaDto {
  @ApiProperty({ description: 'CIBA auth_req_id returned from initiation' })
  @IsString()
  authReqId!: string;
}

/**
 * DTO for CIBA escalation policy evaluation context (Task 10.2).
 */
export class EvaluateCibaEscalationDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Target resource' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Action being performed' })
  @IsString()
  action!: string;

  @ApiPropertyOptional({ description: 'Action sensitivity level (LOW, MEDIUM, HIGH, CRITICAL)' })
  @IsOptional()
  @IsString()
  actionSensitivity?: string;

  @ApiPropertyOptional({ description: 'Data classification (PUBLIC, INTERNAL, CONFIDENTIAL, RESTRICTED)' })
  @IsOptional()
  @IsString()
  dataClassification?: string;

  @ApiPropertyOptional({ description: 'Estimated transaction value in USD' })
  @IsOptional()
  @IsNumber()
  transactionValue?: number;

  @ApiPropertyOptional({ description: 'Agent risk score (0-100)' })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(100)
  agentRiskScore?: number;
}

/**
 * DTO for registering a CIBA escalation policy (Task 10.2).
 */
export class RegisterCibaEscalationPolicyDto {
  @ApiProperty({ description: 'Policy name' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Policy description' })
  @IsString()
  description!: string;

  @ApiProperty({ description: 'Policy conditions', type: 'array' })
  @IsArray()
  conditions!: Array<{
    attribute: string;
    operator: string;
    value: unknown;
  }>;

  @ApiPropertyOptional({ description: 'Whether the policy is enabled', default: true })
  @IsOptional()
  @IsBoolean()
  enabled?: boolean;

  @ApiPropertyOptional({ description: 'Policy priority (lower = higher)', default: 50 })
  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(1000)
  priority?: number;
}

/**
 * DTO for configuring CIBA timeout (Task 10.3).
 */
export class ConfigureCibaTimeoutDto {
  @ApiPropertyOptional({ description: 'Default timeout in seconds (30-600)', default: 120 })
  @IsOptional()
  @IsNumber()
  @Min(30)
  @Max(600)
  defaultTimeoutSeconds?: number;

  @ApiPropertyOptional({ description: 'Maximum timeout in seconds', default: 600 })
  @IsOptional()
  @IsNumber()
  @Min(60)
  @Max(600)
  maxTimeoutSeconds?: number;

  @ApiPropertyOptional({ description: 'Maximum retry attempts', default: 3 })
  @IsOptional()
  @IsNumber()
  @Min(0)
  @Max(5)
  maxRetries?: number;

  @ApiPropertyOptional({ description: 'Fallback behavior on timeout: DENY, ALLOW_REDUCED_SCOPE, RETRY', default: 'DENY' })
  @IsOptional()
  @IsString()
  timeoutFallback?: string;
}
