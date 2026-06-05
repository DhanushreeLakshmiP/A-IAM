/**
 * Compliance Module DTOs — Sprint 17
 *
 * Request/response validation objects for all compliance endpoints:
 * - SOX SoD enforcement (Task 17.1)
 * - HIPAA PHI tracking (Task 17.2)
 * - GDPR/DPDPA consent & DSAR (Task 17.3)
 * - EU AI Act classification (Task 17.4)
 * - Privacy controls (Task 17.5)
 * - Compliance dashboard (Task 17.6)
 */

import {
  IsString,
  IsOptional,
  IsEnum,
  IsArray,
  IsBoolean,
  IsDateString,
  IsNumber,
  IsUUID,
  Min,
  Max,
} from 'class-validator';
import { Type } from 'class-transformer';
import type {
  ComplianceFramework,
  ComplianceExportFormat,
  GdprLegalBasis,
  DataResidencyRegion,
  DsarType,
  EuAiActRiskTier,
  EuAiActUseCase,
} from '@agentiam/shared';

// ─── SOX DTOs ─────────────────────────────────────────────────────────────────

export class SodCheckRequestDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  resource!: string;

  @IsString()
  action!: string;

  @IsString()
  @IsOptional()
  correlationId?: string;
}

export class GenerateSoxEvidenceDto {
  /** Quarter in format "2026-Q1" */
  @IsString()
  quarter!: string;

  @IsBoolean()
  @IsOptional()
  includeDelegationChains?: boolean;
}

export class ListSodViolationsDto {
  @IsString()
  @IsOptional()
  agentSpiffeId?: string;

  @IsString()
  @IsOptional()
  quarter?: string;

  @IsString()
  @IsOptional()
  ruleId?: string;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  page?: number = 1;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  @Max(100)
  limit?: number = 20;
}

// ─── HIPAA DTOs ───────────────────────────────────────────────────────────────

export class LogPhiAccessDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  phiCategory!: string;

  @IsString()
  resourceId!: string;

  @IsArray()
  @IsString({ each: true })
  requestedScopes!: string[];

  @IsString()
  correlationId!: string;
}

export class ListPhiAccessDto {
  @IsString()
  @IsOptional()
  agentSpiffeId?: string;

  @IsString()
  @IsOptional()
  phiCategory?: string;

  @IsDateString()
  @IsOptional()
  startDate?: string;

  @IsDateString()
  @IsOptional()
  endDate?: string;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  page?: number = 1;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  @Max(100)
  limit?: number = 20;
}

export class CreateBreachNotificationDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  trigger!: string;

  @IsArray()
  @IsString({ each: true })
  phiAccessIds!: string[];

  @IsString()
  @IsOptional()
  severity?: string;

  @IsString()
  @IsOptional()
  notes?: string;
}

// ─── GDPR/DPDPA DTOs ──────────────────────────────────────────────────────────

export class RecordConsentDto {
  @IsString()
  subjectId!: string;

  @IsString()
  agentSpiffeId!: string;

  @IsString()
  legalBasis!: GdprLegalBasis;

  @IsArray()
  @IsString({ each: true })
  purposes!: string[];

  @IsArray()
  @IsString({ each: true })
  dataCategories!: string[];

  @IsString()
  consentVersion!: string;

  @IsString()
  @IsOptional()
  dataResidency?: DataResidencyRegion;

  @IsDateString()
  @IsOptional()
  expiresAt?: string;

  @IsString()
  @IsOptional()
  correlationId?: string;
}

export class RevokeConsentDto {
  @IsUUID()
  consentId!: string;

  @IsString()
  subjectId!: string;

  @IsString()
  @IsOptional()
  reason?: string;

  @IsString()
  @IsOptional()
  correlationId?: string;
}

export class DataResidencyCheckDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  requiredResidency!: DataResidencyRegion;

  @IsString()
  @IsOptional()
  currentResidency?: DataResidencyRegion;
}

export class SubmitDsarDto {
  @IsString()
  subjectId!: string;

  @IsString()
  requestType!: DsarType;

  @IsString()
  @IsOptional()
  notes?: string;
}

export class ListConsentsDto {
  @IsString()
  @IsOptional()
  subjectId?: string;

  @IsString()
  @IsOptional()
  agentSpiffeId?: string;

  @IsBoolean()
  @IsOptional()
  activeOnly?: boolean;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  page?: number = 1;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  @Max(100)
  limit?: number = 20;
}

// ─── EU AI Act DTOs ───────────────────────────────────────────────────────────

export class ClassifyAgentDto {
  @IsString()
  agentSpiffeId!: string;

  @IsEnum(['UNACCEPTABLE', 'HIGH', 'LIMITED', 'MINIMAL'])
  riskTier!: EuAiActRiskTier;

  @IsString()
  rationale!: string;

  @IsString()
  @IsOptional()
  useCaseCategory?: EuAiActUseCase;

  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  humanOversightMechanisms?: string[];

  @IsString()
  @IsOptional()
  classifiedBy?: string;
}

export class ListClassificationsDto {
  @IsEnum(['UNACCEPTABLE', 'HIGH', 'LIMITED', 'MINIMAL'])
  @IsOptional()
  riskTier?: EuAiActRiskTier;

  @IsBoolean()
  @IsOptional()
  activeOnly?: boolean;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  page?: number = 1;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(1)
  @Max(100)
  limit?: number = 20;
}

// ─── Privacy Controls DTOs ────────────────────────────────────────────────────

export class ClaimMinimizationRequestDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  targetAudience!: string;

  requestedClaims!: Record<string, unknown>;

  @IsBoolean()
  isCrossDomain!: boolean;

  @IsString()
  @IsOptional()
  correlationId?: string;
}

export class OpaqueTokenRequestDto {
  @IsString()
  agentSpiffeId!: string;

  @IsArray()
  @IsString({ each: true })
  scopes!: string[];

  @IsString()
  audience!: string;

  @Type(() => Number)
  @IsNumber()
  @IsOptional()
  @Min(60)
  @Max(3600)
  ttlSeconds?: number;

  @IsString()
  @IsOptional()
  correlationId?: string;
}

export class PrivacyAuditQueryDto {
  @IsString()
  @IsOptional()
  agentSpiffeId?: string;

  @IsDateString()
  @IsOptional()
  startDate?: string;

  @IsDateString()
  @IsOptional()
  endDate?: string;
}

// ─── Dashboard & Export DTOs ──────────────────────────────────────────────────

export class ExportComplianceDto {
  @IsEnum(['SOX', 'HIPAA', 'GDPR', 'DPDPA', 'EU_AI_ACT', 'NIST_AI_RMF'])
  framework!: ComplianceFramework;

  @IsEnum(['PDF', 'CSV', 'JSON'])
  format!: ComplianceExportFormat;

  @IsDateString()
  @IsOptional()
  startDate?: string;

  @IsDateString()
  @IsOptional()
  endDate?: string;

  @IsString()
  @IsOptional()
  agentSpiffeId?: string;

  @IsBoolean()
  @IsOptional()
  includeEvidence?: boolean;
}
