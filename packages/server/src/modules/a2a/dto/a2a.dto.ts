import {
  IsString,
  IsArray,
  IsOptional,
  IsObject,
  IsNotEmpty,
  IsUrl,
  IsEnum,
} from 'class-validator';

/**
 * A2A DTOs — Sprint 19
 *
 * Data Transfer Objects for A2A Agent Card validation, task submission,
 * token validation, delegation tracking, and gateway routing.
 */

// ─── Task 19.1 & 19.2: Agent Card Validation ─────────────────────────────────

export class ValidateAgentCardDto {
  @IsObject()
  card!: Record<string, unknown>;

  @IsOptional()
  @IsArray()
  requiredCapabilities?: string[];

  /** If true, require a cryptographic signature (Task 19.2) */
  @IsOptional()
  requireSignature?: boolean;
}

export class FetchAndValidateAgentCardDto {
  @IsUrl()
  agentCardUrl!: string;

  @IsOptional()
  @IsArray()
  requiredCapabilities?: string[];

  @IsOptional()
  requireSignature?: boolean;
}

// ─── Task 19.3: Task-Scoped Tokens ───────────────────────────────────────────

export class SubmitA2ATaskDto {
  @IsString()
  @IsNotEmpty()
  clientAgentSpiffeId!: string;

  @IsString()
  @IsNotEmpty()
  serverAgentSpiffeId!: string;

  @IsString()
  @IsNotEmpty()
  taskDescription!: string;

  @IsObject()
  input!: Record<string, unknown>;

  @IsString()
  @IsNotEmpty()
  taskIntent!: string;

  @IsArray()
  requestedScopes!: string[];

  @IsString()
  @IsNotEmpty()
  accessToken!: string;

  @IsOptional()
  @IsString()
  correlationId?: string;

  /** Parent delegation chain ID (if this task is nested within a larger delegation) */
  @IsOptional()
  @IsString()
  parentChainId?: string;
}

export class UpdateA2ATaskStatusDto {
  @IsEnum(['pending', 'in-progress', 'completed', 'failed', 'cancelled'])
  status!: string;

  @IsOptional()
  @IsString()
  message?: string;

  @IsOptional()
  @IsObject()
  output?: Record<string, unknown>;

  @IsOptional()
  @IsString()
  error?: string;
}

export class ValidateA2ATaskTokenDto {
  @IsString()
  @IsNotEmpty()
  token!: string;

  @IsString()
  @IsNotEmpty()
  expectedAudience!: string;

  @IsString()
  @IsNotEmpty()
  taskId!: string;
}

// ─── Task 19.5: A2A Gateway Plugin ───────────────────────────────────────────

export class A2AGatewayRequestDto {
  @IsString()
  @IsNotEmpty()
  clientAgentSpiffeId!: string;

  @IsString()
  @IsNotEmpty()
  serverAgentSpiffeId!: string;

  @IsString()
  @IsNotEmpty()
  method!: string;

  @IsObject()
  params!: Record<string, unknown>;

  @IsString()
  requestId!: string;

  @IsOptional()
  @IsString()
  taskId?: string;

  @IsOptional()
  @IsString()
  correlationId?: string;

  @IsOptional()
  @IsString()
  authHeader?: string;

  @IsOptional()
  @IsString()
  wptHeader?: string;

  @IsOptional()
  @IsString()
  sourceIp?: string;
}

// ─── Task 19.4: Cross-Agent Delegation Tracking ──────────────────────────────

export class GetDelegationChainDto {
  @IsString()
  @IsNotEmpty()
  chainId!: string;
}

export class A2ADelegationHopDto {
  @IsString()
  @IsNotEmpty()
  chainId!: string;

  @IsString()
  @IsNotEmpty()
  delegatorSpiffeId!: string;

  @IsString()
  @IsNotEmpty()
  delegateeSpiffeId!: string;

  @IsArray()
  scopes!: string[];

  @IsArray()
  parentScopes!: string[];

  @IsString()
  @IsNotEmpty()
  taskId!: string;

  @IsString()
  @IsNotEmpty()
  correlationId!: string;

  @IsString()
  expiresAt!: string;
}
