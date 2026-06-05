import { IsString, IsOptional, IsObject, IsArray, ValidateNested } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { Type } from 'class-transformer';

class AuthZENSubjectDto {
  @ApiProperty({ description: 'Subject type (e.g., agent, user)' })
  @IsString()
  type!: string;

  @ApiProperty({ description: 'Subject identifier (e.g., SPIFFE ID)' })
  @IsString()
  id!: string;

  @ApiPropertyOptional({ description: 'Additional subject properties' })
  @IsObject()
  @IsOptional()
  properties?: Record<string, unknown>;
}

class AuthZENResourceDto {
  @ApiProperty({ description: 'Resource type' })
  @IsString()
  type!: string;

  @ApiProperty({ description: 'Resource identifier' })
  @IsString()
  id!: string;

  @ApiPropertyOptional({ description: 'Additional resource properties' })
  @IsObject()
  @IsOptional()
  properties?: Record<string, unknown>;
}

class AuthZENActionDto {
  @ApiProperty({ description: 'Action name' })
  @IsString()
  name!: string;

  @ApiPropertyOptional({ description: 'Additional action properties' })
  @IsObject()
  @IsOptional()
  properties?: Record<string, unknown>;
}

export class AuthZENEvaluationDto {
  @ApiProperty({ description: 'Subject requesting access' })
  @ValidateNested()
  @Type(() => AuthZENSubjectDto)
  subject!: AuthZENSubjectDto;

  @ApiProperty({ description: 'Resource being accessed' })
  @ValidateNested()
  @Type(() => AuthZENResourceDto)
  resource!: AuthZENResourceDto;

  @ApiProperty({ description: 'Action being performed' })
  @ValidateNested()
  @Type(() => AuthZENActionDto)
  action!: AuthZENActionDto;

  @ApiPropertyOptional({ description: 'Additional context' })
  @IsObject()
  @IsOptional()
  context?: Record<string, unknown>;
}

export class AuthZENBatchEvaluationDto {
  @ApiProperty({ description: 'List of evaluation requests' })
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => AuthZENEvaluationDto)
  evaluations!: AuthZENEvaluationDto[];
}
