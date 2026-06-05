import {
  IsString,
  IsOptional,
  IsEnum,
  IsNumber,
  IsBoolean,
  Min,
  Max,
} from 'class-validator';

export enum RateLimitWindowEnum {
  SECOND = 'SECOND',
  MINUTE = 'MINUTE',
  HOUR = 'HOUR',
  DAY = 'DAY',
}

export enum RateLimitScopeEnum {
  AGENT = 'AGENT',
  TENANT = 'TENANT',
  API_ENDPOINT = 'API_ENDPOINT',
  AGENT_ENDPOINT = 'AGENT_ENDPOINT',
  TENANT_ENDPOINT = 'TENANT_ENDPOINT',
}

export enum RateLimitActionEnum {
  REJECT = 'REJECT',
  THROTTLE = 'THROTTLE',
  QUEUE = 'QUEUE',
  LOG_ONLY = 'LOG_ONLY',
}

export class CreateRateLimitRuleDto {
  @IsString()
  name!: string;

  @IsEnum(RateLimitScopeEnum)
  scope!: RateLimitScopeEnum;

  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @IsOptional()
  @IsString()
  tenantId?: string;

  @IsOptional()
  @IsString()
  endpointPattern?: string;

  @IsNumber()
  @Min(1)
  maxRequests!: number;

  @IsEnum(RateLimitWindowEnum)
  window!: RateLimitWindowEnum;

  @IsOptional()
  @IsNumber()
  @Min(0)
  burstAllowance?: number;

  @IsOptional()
  @IsEnum(RateLimitActionEnum)
  action?: RateLimitActionEnum;

  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(1000)
  priority?: number;
}

export class CheckRateLimitDto {
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @IsOptional()
  @IsString()
  tenantId?: string;

  @IsString()
  endpoint!: string;

  @IsString()
  method!: string;

  @IsOptional()
  @IsString()
  correlationId?: string;
}

export class RecordUsageDto {
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @IsOptional()
  @IsString()
  tenantId?: string;

  @IsString()
  endpoint!: string;

  @IsString()
  method!: string;

  @IsNumber()
  statusCode!: number;

  @IsBoolean()
  wasLimited!: boolean;

  @IsNumber()
  @Min(0)
  latencyMs!: number;

  @IsOptional()
  @IsString()
  correlationId?: string;
}

export class GetUsageMetricsDto {
  @IsEnum(['AGENT', 'TENANT', 'ENDPOINT', 'PLATFORM'])
  entityType!: 'AGENT' | 'TENANT' | 'ENDPOINT' | 'PLATFORM';

  @IsString()
  entityId!: string;

  @IsOptional()
  @IsString()
  periodStart?: string;

  @IsOptional()
  @IsString()
  periodEnd?: string;
}
