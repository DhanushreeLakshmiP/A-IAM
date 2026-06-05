import { IsString, IsEnum, IsOptional, IsDateString, IsInt, Min, Max, IsBoolean } from 'class-validator';
import { Type } from 'class-transformer';

export class CreateAccessReviewCampaignDto {
  @IsString()
  name!: string;

  @IsEnum(['MONTHLY', 'QUARTERLY'])
  reviewCycle!: 'MONTHLY' | 'QUARTERLY';

  @IsOptional()
  @IsDateString()
  dueAt?: string;

  @IsOptional()
  @IsString()
  agentTypeFilter?: string;

  @IsOptional()
  @IsString()
  spiffePathFilter?: string;

  @IsString()
  createdBy!: string;
}

export class SubmitReviewDecisionDto {
  @IsString()
  reviewItemId!: string;

  @IsEnum(['APPROVE', 'REVOKE', 'MODIFY'])
  decision!: 'APPROVE' | 'REVOKE' | 'MODIFY';

  @IsString()
  reason!: string;

  @IsOptional()
  @IsString()
  modificationNotes?: string;

  @IsString()
  decidedBy!: string;
}

export class ListAccessReviewCampaignsDto {
  @IsOptional()
  @IsEnum(['DRAFT', 'ACTIVE', 'COMPLETED', 'CANCELLED'])
  status?: string;

  @IsOptional()
  @IsEnum(['MONTHLY', 'QUARTERLY'])
  reviewCycle?: string;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  page?: number = 1;

  @IsOptional()
  @Type(() => Number)
  @IsInt()
  @Min(1)
  @Max(100)
  limit?: number = 20;
}

export class OrphanScanDto {
  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(365)
  inactivityThresholdDays?: number;

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(30)
  gracePeriodDays?: number;

  @IsOptional()
  @IsBoolean()
  autoSuspendEnabled?: boolean;

  @IsOptional()
  @IsBoolean()
  dryRun?: boolean;
}

export class ReinstateOrphanDto {
  @IsString()
  newSponsorId!: string;

  @IsString()
  reason!: string;

  @IsString()
  reinstatedBy!: string;
}
