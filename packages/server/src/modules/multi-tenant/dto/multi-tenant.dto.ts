import { IsString, IsEmail, IsOptional, IsBoolean, IsEnum, IsArray, MinLength, MaxLength, Matches } from 'class-validator';
import type { TenantTier, CloudProvider } from '@agentiam/shared';

export class ProvisionTenantDto {
  @IsString()
  @MinLength(3)
  @MaxLength(50)
  @Matches(/^[a-z0-9-]+$/, { message: 'slug must be lowercase alphanumeric with hyphens only' })
  slug!: string;

  @IsString()
  @MinLength(2)
  @MaxLength(100)
  displayName!: string;

  @IsEmail()
  adminEmail!: string;

  @IsOptional()
  @IsEnum(['STARTER', 'PROFESSIONAL', 'ENTERPRISE', 'UNLIMITED'])
  tier?: TenantTier;

  @IsOptional()
  @IsString()
  spiffeTrustDomain?: string;

  @IsOptional()
  @IsString()
  keycloakRealm?: string;

  @IsOptional()
  @IsBoolean()
  crossTenantFederationEnabled?: boolean;

  @IsOptional()
  metadata?: Record<string, unknown>;
}

export class DeprovisionTenantDto {
  @IsString()
  slug!: string;

  @IsString()
  @MinLength(10)
  reason!: string;

  @IsOptional()
  @IsBoolean()
  retainAuditLogs?: boolean;

  @IsOptional()
  gracePeriodHours?: number;
}

export class UpdateTenantDto {
  @IsOptional()
  @IsString()
  displayName?: string;

  @IsOptional()
  @IsEmail()
  adminEmail?: string;

  @IsOptional()
  @IsEnum(['STARTER', 'PROFESSIONAL', 'ENTERPRISE', 'UNLIMITED'])
  tier?: TenantTier;

  @IsOptional()
  @IsBoolean()
  crossTenantFederationEnabled?: boolean;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  allowedFederationPartners?: string[];

  @IsOptional()
  metadata?: Record<string, unknown>;
}

export class CrossTenantFederationRequestDto {
  @IsString()
  requestingTenantSlug!: string;

  @IsString()
  targetTenantSlug!: string;

  @IsString()
  @MinLength(10)
  reason!: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  allowedPaths?: string[];

  @IsOptional()
  maxDelegationDepth?: number;
}

export class TenantListQueryDto {
  @IsOptional()
  page?: number;

  @IsOptional()
  limit?: number;

  @IsOptional()
  @IsEnum(['PROVISIONING', 'ACTIVE', 'SUSPENDED', 'DEPROVISIONED'])
  status?: string;

  @IsOptional()
  @IsEnum(['STARTER', 'PROFESSIONAL', 'ENTERPRISE', 'UNLIMITED'])
  tier?: string;

  @IsOptional()
  @IsString()
  search?: string;
}

export class GenerateBillingReportDto {
  @IsString()
  slug!: string;

  @IsString()
  periodStart!: string; // ISO 8601

  @IsString()
  periodEnd!: string; // ISO 8601
}

export class MultiRegionDeploymentDto {
  @IsString()
  environment!: string;

  @IsArray()
  @IsEnum(['AWS', 'AZURE', 'GCP'], { each: true })
  cloudProviders!: CloudProvider[];

  @IsOptional()
  @IsBoolean()
  activeActive?: boolean;

  @IsOptional()
  maxReplicationLagSeconds?: number;
}
