import { IsString, IsOptional, IsInt, IsBoolean, IsNumber, Min, Max } from 'class-validator';

export class ComputeAgentRiskDto {
  @IsString()
  agentSpiffeId!: string;

  @IsOptional()
  @IsInt()
  @Min(1000)
  @Max(100000)
  monteCarloIterations?: number;

  @IsOptional()
  @IsNumber()
  @Min(0.5)
  @Max(0.999)
  confidenceLevel?: number;
}

export class RefreshAllRisksDto {
  @IsOptional()
  @IsBoolean()
  incrementalOnly?: boolean;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(168)
  refreshThresholdHours?: number;
}
