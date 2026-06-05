import {
  IsString,
  IsArray,
  IsOptional,
  IsObject,
  IsEnum,
  ValidateNested,
  IsUrl,
} from 'class-validator';
import { Type } from 'class-transformer';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { MissionInteractionType } from '@agentiam/shared';

export class MissionToolDto {
  @ApiProperty({ description: 'Tool name (e.g., "WebSearch", "BookFlight")' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Human-readable description of the tool' })
  @IsString()
  description!: string;
}

export class MissionRefDto {
  @ApiProperty({ description: 'HTTPS URL of the approving Person Server' })
  @IsUrl()
  approver!: string;

  @ApiProperty({ description: 'base64url SHA-256 hash of the approved mission blob bytes' })
  @IsString()
  s256!: string;
}

export class ProposeMissionDto {
  @ApiProperty({ description: 'Markdown description of what the agent intends to accomplish' })
  @IsString()
  description!: string;

  @ApiProperty({ type: [MissionToolDto], description: 'Tools the agent requests permission to use' })
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => MissionToolDto)
  tools!: MissionToolDto[];
}

export class ApproveMissionDto {
  @ApiProperty({ type: [MissionToolDto], description: 'Tools approved by the PS (subset of proposed)' })
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => MissionToolDto)
  approvedTools!: MissionToolDto[];

  @ApiPropertyOptional({ type: [String], description: 'Capability strings granted (e.g., "interaction", "payment")' })
  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  capabilities?: string[];
}

export class MissionPermissionRequestDto {
  @ApiProperty({ description: 'Tool/action name being requested' })
  @IsString()
  action!: string;

  @ApiProperty({ description: 'Human-readable description of the specific invocation' })
  @IsString()
  description!: string;

  @ApiPropertyOptional({ description: 'Call parameters (presented to user for consent)' })
  @IsObject()
  @IsOptional()
  parameters?: Record<string, unknown>;

  @ApiProperty({ type: MissionRefDto, description: 'Mission reference binding this request' })
  @ValidateNested()
  @Type(() => MissionRefDto)
  mission!: MissionRefDto;
}

export class MissionAuditResultDto {
  @ApiProperty({ description: 'Outcome status of the action' })
  @IsString()
  status!: string;

  @ApiProperty({ description: 'Human-readable summary of the outcome' })
  @IsString()
  summary!: string;
}

export class MissionAuditRequestDto {
  @ApiProperty({ type: MissionRefDto })
  @ValidateNested()
  @Type(() => MissionRefDto)
  mission!: MissionRefDto;

  @ApiProperty({ description: 'Tool / action that was executed' })
  @IsString()
  action!: string;

  @ApiProperty({ description: 'Description of what was done' })
  @IsString()
  description!: string;

  @ApiPropertyOptional({ description: 'Parameters passed to the tool' })
  @IsObject()
  @IsOptional()
  parameters?: Record<string, unknown>;

  @ApiProperty({ type: MissionAuditResultDto })
  @ValidateNested()
  @Type(() => MissionAuditResultDto)
  result!: MissionAuditResultDto;
}

export class MissionInteractionRequestDto {
  @ApiProperty({ enum: MissionInteractionType, description: 'Type of interaction' })
  @IsEnum(MissionInteractionType)
  type!: MissionInteractionType;

  @ApiPropertyOptional({ description: 'Human-readable description' })
  @IsString()
  @IsOptional()
  description?: string;

  @ApiPropertyOptional({ description: 'URL for interactive confirmation' })
  @IsUrl()
  @IsOptional()
  url?: string;

  @ApiPropertyOptional({ description: 'Short code for out-of-band confirmation' })
  @IsString()
  @IsOptional()
  code?: string;

  @ApiPropertyOptional({ description: 'Markdown completion summary (required for type=completion)' })
  @IsString()
  @IsOptional()
  summary?: string;
}
