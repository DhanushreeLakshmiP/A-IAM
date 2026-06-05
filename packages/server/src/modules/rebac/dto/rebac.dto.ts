import { IsString, IsOptional, IsObject, IsArray, IsIn } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class CreateRelationshipDto {
  @ApiProperty({ description: 'Subject (e.g., agent SPIFFE ID)' })
  @IsString()
  subject!: string;

  @ApiProperty({ enum: ['agent', 'group', 'role'] })
  @IsIn(['agent', 'group', 'role'])
  subjectType!: 'agent' | 'group' | 'role';

  @ApiProperty({ description: 'Relationship type (e.g., reader, writer, owner)' })
  @IsString()
  relation!: string;

  @ApiProperty({ description: 'Object being accessed (resource URI)' })
  @IsString()
  object!: string;

  @ApiProperty({ description: 'Object type (e.g., document, database, tool)' })
  @IsString()
  objectType!: string;

  @ApiPropertyOptional({ description: 'Optional condition for conditional relationships' })
  @IsObject()
  @IsOptional()
  condition?: { attribute: string; operator: string; value: unknown };
}

export class ReBACCheckDto {
  @ApiProperty({ description: 'Agent SPIFFE ID' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Resource identifier' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Resource type' })
  @IsString()
  resourceType!: string;

  @ApiProperty({ description: 'Required relation (e.g., reader, writer)' })
  @IsString()
  relation!: string;

  @ApiPropertyOptional({ description: 'Context attributes for conditional evaluation' })
  @IsObject()
  @IsOptional()
  contextAttributes?: Record<string, unknown>;
}

export class ClassifyResourceDto {
  @ApiProperty({ description: 'Resource identifier' })
  @IsString()
  resourceId!: string;

  @ApiProperty({ description: 'Classification labels (key-value pairs)' })
  @IsObject()
  labels!: Record<string, string>;

  @ApiProperty({ enum: ['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'] })
  @IsIn(['PUBLIC', 'INTERNAL', 'CONFIDENTIAL', 'RESTRICTED'])
  sensitivity!: 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL' | 'RESTRICTED';

  @ApiPropertyOptional({ description: 'Data categories' })
  @IsArray()
  @IsOptional()
  categories?: string[];
}

export class QueryRelationshipsDto {
  @ApiPropertyOptional()
  @IsString()
  @IsOptional()
  subject?: string;

  @ApiPropertyOptional({ enum: ['agent', 'group', 'role'] })
  @IsOptional()
  subjectType?: 'agent' | 'group' | 'role';

  @ApiPropertyOptional()
  @IsString()
  @IsOptional()
  relation?: string;

  @ApiPropertyOptional()
  @IsString()
  @IsOptional()
  object?: string;

  @ApiPropertyOptional()
  @IsString()
  @IsOptional()
  objectType?: string;
}
