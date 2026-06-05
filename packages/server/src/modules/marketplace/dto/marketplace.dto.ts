import {
  IsString,
  IsOptional,
  IsArray,
  IsUrl,
  IsEmail,
  IsEnum,
  IsBoolean,
  IsNumber,
  Min,
  Max,
} from 'class-validator';

export enum MarketplaceCategoryEnum {
  DATA_ANALYSIS = 'DATA_ANALYSIS',
  WORKFLOW_AUTOMATION = 'WORKFLOW_AUTOMATION',
  SECURITY_MONITORING = 'SECURITY_MONITORING',
  CODE_GENERATION = 'CODE_GENERATION',
  CUSTOMER_INTERACTION = 'CUSTOMER_INTERACTION',
  FINANCIAL_OPERATIONS = 'FINANCIAL_OPERATIONS',
  COMPLIANCE_REPORTING = 'COMPLIANCE_REPORTING',
  INFRASTRUCTURE_MANAGEMENT = 'INFRASTRUCTURE_MANAGEMENT',
  RESEARCH_ASSISTANT = 'RESEARCH_ASSISTANT',
  OTHER = 'OTHER',
}

export enum MarketplaceStatusEnum {
  SUBMITTED = 'SUBMITTED',
  UNDER_REVIEW = 'UNDER_REVIEW',
  SANDBOX_TESTING = 'SANDBOX_TESTING',
  APPROVED = 'APPROVED',
  REJECTED = 'REJECTED',
  SUSPENDED = 'SUSPENDED',
  DEPRECATED = 'DEPRECATED',
}

export class SubmitMarketplaceAgentDto {
  @IsString()
  name!: string;

  @IsString()
  description!: string;

  @IsOptional()
  @IsString()
  longDescription?: string;

  @IsString()
  version!: string;

  @IsString()
  semver!: string;

  @IsEnum(MarketplaceCategoryEnum)
  category!: MarketplaceCategoryEnum;

  @IsString()
  publisherName!: string;

  @IsEmail()
  publisherEmail!: string;

  @IsOptional()
  @IsUrl()
  organizationUrl?: string;

  @IsArray()
  @IsString({ each: true })
  requiredScopes!: string[];

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  optionalScopes?: string[];

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  tags?: string[];

  @IsOptional()
  @IsUrl()
  documentationUrl?: string;

  @IsOptional()
  @IsString()
  containerImage?: string;

  @IsOptional()
  @IsString()
  imageDigest?: string;
}

export class MarketplaceCatalogFilterDto {
  @IsOptional()
  @IsEnum(MarketplaceCategoryEnum)
  category?: MarketplaceCategoryEnum;

  @IsOptional()
  @IsString()
  searchQuery?: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  tags?: string[];

  @IsOptional()
  @IsArray()
  @IsEnum(MarketplaceStatusEnum, { each: true })
  status?: MarketplaceStatusEnum[];

  @IsOptional()
  @IsNumber()
  @Min(1)
  page?: number;

  @IsOptional()
  @IsNumber()
  @Min(1)
  @Max(100)
  limit?: number;
}

export class UpdateApprovalStatusDto {
  @IsString()
  marketplaceAgentId!: string;

  @IsEnum(MarketplaceStatusEnum)
  newStatus!: MarketplaceStatusEnum;

  @IsOptional()
  @IsString()
  notes?: string;

  @IsString()
  reviewerId!: string;
}

export class InstallMarketplaceAgentDto {
  @IsString()
  marketplaceAgentId!: string;

  @IsString()
  tenantId!: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  grantedScopes?: string[];

  @IsOptional()
  @IsBoolean()
  enableMonitoring?: boolean;
}

export class RunSandboxTestDto {
  @IsString()
  marketplaceAgentId!: string;
}
