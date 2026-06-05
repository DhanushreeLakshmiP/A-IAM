import { IsString, IsOptional, IsArray, IsObject } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class PurposeBoundCheckDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Declared task purpose/intent' })
  @IsString()
  declaredPurpose!: string;

  @ApiProperty({ description: 'Resource being accessed' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Action being performed' })
  @IsString()
  action!: string;

  @ApiPropertyOptional({ description: 'Scopes requested' })
  @IsArray()
  @IsOptional()
  requestedScopes?: string[];

  @ApiPropertyOptional({ description: 'Additional context' })
  @IsObject()
  @IsOptional()
  context?: Record<string, unknown>;
}

export class RegisterPurposeMappingDto {
  @ApiProperty({ description: 'Purpose identifier' })
  @IsString()
  purposeId!: string;

  @ApiProperty({ description: 'Purpose name' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Purpose description' })
  @IsString()
  description!: string;

  @ApiProperty({ description: 'Allowed resources for this purpose' })
  @IsArray()
  allowedResources!: string[];

  @ApiProperty({ description: 'Allowed actions for this purpose' })
  @IsArray()
  allowedActions!: string[];

  @ApiPropertyOptional({ description: 'Allowed scopes for this purpose' })
  @IsArray()
  @IsOptional()
  allowedScopes?: string[];
}
