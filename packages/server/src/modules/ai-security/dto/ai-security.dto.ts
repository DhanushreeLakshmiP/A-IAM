import { IsString, IsNumber, IsOptional, IsArray, IsBoolean, IsEnum, Min, Max } from 'class-validator';
import type { AiModelProvider, AiModelTier, BudgetPeriod } from '@agentiam/shared';

/**
 * DTOs for the AI-Native Security Controls REST API (Sprint 35)
 */

// ─── Prompt Injection Analysis ────────────────────────────────────────────────

export class AnalyzePromptDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsString()
  prompt!: string;

  @IsString()
  @IsOptional()
  target_model?: string;

  @IsString()
  @IsOptional()
  correlation_id?: string;
}

// ─── Model Governance ─────────────────────────────────────────────────────────

export class RegisterModelDto {
  @IsString()
  model_id!: string;

  @IsString()
  model_name!: string;

  @IsEnum(['ANTHROPIC', 'OPENAI', 'GOOGLE', 'META', 'MISTRAL', 'CUSTOM'])
  provider!: AiModelProvider;

  @IsEnum(['BASIC', 'STANDARD', 'ADVANCED', 'UNRESTRICTED'])
  required_tier!: AiModelTier;

  @IsNumber()
  @Min(0)
  max_context_tokens!: number;

  @IsNumber()
  @Min(0)
  cost_per_1k_input_tokens!: number;

  @IsNumber()
  @Min(0)
  cost_per_1k_output_tokens!: number;

  @IsBoolean()
  @IsOptional()
  has_safety_filter?: boolean;

  @IsBoolean()
  @IsOptional()
  supports_tool_use?: boolean;

  @IsArray()
  @IsOptional()
  tags?: string[];
}

export class CheckModelAccessDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsString()
  model_id!: string;
}

export class SetModelPolicyDto {
  @IsString()
  agent_pattern!: string;

  @IsArray()
  @IsOptional()
  allowed_models?: string[];

  @IsArray()
  @IsOptional()
  denied_models?: string[];

  @IsEnum(['BASIC', 'STANDARD', 'ADVANCED', 'UNRESTRICTED'])
  max_tier!: AiModelTier;

  @IsBoolean()
  @IsOptional()
  require_human_approval_for_advanced?: boolean;
}

// ─── Token Budget ─────────────────────────────────────────────────────────────

export class SetTokenBudgetDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsNumber()
  @Min(0)
  max_input_tokens!: number;

  @IsNumber()
  @Min(0)
  max_output_tokens!: number;

  @IsNumber()
  @Min(0)
  max_cost_usd!: number;

  @IsEnum(['HOURLY', 'DAILY', 'WEEKLY', 'MONTHLY'])
  period!: BudgetPeriod;

  @IsNumber()
  @Min(0)
  @Max(1)
  @IsOptional()
  alert_threshold?: number;

  @IsBoolean()
  @IsOptional()
  block_on_exhaustion?: boolean;
}

export class CheckBudgetDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsString()
  model_id!: string;

  @IsNumber()
  @Min(0)
  estimated_input_tokens!: number;
}

export class RecordUsageDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsString()
  model_id!: string;

  @IsNumber()
  @Min(0)
  input_tokens!: number;

  @IsNumber()
  @Min(0)
  output_tokens!: number;

  @IsNumber()
  @Min(0)
  cost_usd!: number;

  @IsString()
  @IsOptional()
  correlation_id?: string;
}

// ─── Output Validation ────────────────────────────────────────────────────────

export class ValidateOutputDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsString()
  model_id!: string;

  @IsString()
  output!: string;

  @IsString()
  @IsOptional()
  correlation_id?: string;
}

// ─── Gateway AI Security Check ────────────────────────────────────────────────

export class AiSecurityCheckDto {
  @IsString()
  agent_spiffe_id!: string;

  @IsString()
  model_id!: string;

  @IsString()
  prompt!: string;

  @IsNumber()
  @Min(0)
  @IsOptional()
  estimated_input_tokens?: number;

  @IsString()
  @IsOptional()
  correlation_id?: string;
}
