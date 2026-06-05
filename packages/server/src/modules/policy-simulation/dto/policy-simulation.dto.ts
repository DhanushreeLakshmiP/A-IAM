import { IsString, IsInt, IsOptional, Min, Max } from 'class-validator';
import { Type } from 'class-transformer';

export class StartPolicySimulationDto {
  @IsString()
  policyId!: string;

  @IsString()
  proposedContent!: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(90)
  historyDays?: number = 30;

  @IsString()
  createdBy!: string;
}

export class ListSimulationRunsDto {
  @IsOptional()
  @IsString()
  policyId?: string;

  @IsOptional()
  @IsString()
  status?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number = 1;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(50)
  limit?: number = 20;
}
