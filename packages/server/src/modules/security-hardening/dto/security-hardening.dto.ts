import { IsString, IsOptional, IsArray, IsBoolean, IsEnum, IsNumber, IsDateString } from 'class-validator';
import { Type } from 'class-transformer';
import type {
  Soc2TrustCriteria,
  Iso27001Domain,
  PenTestScope,
  PenTestSeverity,
  PenTestFindingStatus,
  VulnScanTool,
  ChaosScenario,
} from '@agentiam/shared';

// ─── SOC 2 DTOs ───────────────────────────────────────────────────────────────

export class GenerateSoc2EvidenceDto {
  @IsString()
  period!: string;

  @IsArray()
  @IsOptional()
  criteria?: Soc2TrustCriteria[];

  @IsBoolean()
  @IsOptional()
  includeEvidenceArtifacts?: boolean;
}

// ─── ISO 27001 DTOs ───────────────────────────────────────────────────────────

export class Iso27001FilterDto {
  @IsString()
  @IsOptional()
  domain?: Iso27001Domain;
}

// ─── Pen Test DTOs ────────────────────────────────────────────────────────────

export class CreateEngagementDto {
  @IsString()
  engagementName!: string;

  @IsString()
  vendor!: string;

  @IsArray()
  scope!: PenTestScope[];

  @IsDateString()
  startDate!: string;
}

export class CreatePenTestFindingDto {
  @IsString()
  engagementId!: string;

  @IsString()
  title!: string;

  @IsString()
  description!: string;

  @IsString()
  severity!: PenTestSeverity;

  @IsString()
  scope!: PenTestScope;

  @IsString()
  affectedComponent!: string;

  @IsNumber()
  @IsOptional()
  cvssScore?: number;

  @IsString()
  @IsOptional()
  cweId?: string;

  @IsArray()
  reproductionSteps!: string[];

  @IsString()
  evidence!: string;

  @IsString()
  remediation!: string;
}

export class UpdatePenTestFindingDto {
  @IsString()
  status!: PenTestFindingStatus;

  @IsString()
  @IsOptional()
  remediationNotes?: string;

  @IsBoolean()
  @IsOptional()
  retestRequired?: boolean;
}

// ─── Vulnerability Management DTOs ───────────────────────────────────────────

export class TriggerVulnScanDto {
  @IsString()
  tool!: VulnScanTool;

  @IsString()
  target!: string;

  @IsString()
  @IsOptional()
  triggeredBy?: 'PR' | 'SCHEDULED' | 'MANUAL';
}

// ─── Chaos Engineering DTOs ───────────────────────────────────────────────────

export class RunChaosScenarioDto {
  @IsString()
  scenario!: ChaosScenario;

  @IsBoolean()
  @IsOptional()
  dryRun?: boolean;
}
