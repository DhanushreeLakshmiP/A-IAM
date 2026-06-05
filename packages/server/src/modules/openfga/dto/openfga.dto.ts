import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsString, IsNotEmpty, IsOptional, IsArray, ValidateNested, IsBoolean } from 'class-validator';
import { Type } from 'class-transformer';

// ─── Contextual Tuple ────────────────────────────────────────────────────────

export class ContextualTupleDto {
  @ApiProperty({ description: 'User/subject (e.g., "agent:spiffe://...")', example: 'agent:spiffe://agentiam.local/eng/ml/auto/001' })
  @IsString()
  @IsNotEmpty()
  user!: string;

  @ApiProperty({ description: 'Relationship relation (e.g., "viewer", "editor")', example: 'viewer' })
  @IsString()
  @IsNotEmpty()
  relation!: string;

  @ApiProperty({ description: 'Object (e.g., "resource:db://prod/users")', example: 'resource:db://prod/users' })
  @IsString()
  @IsNotEmpty()
  object!: string;
}

// ─── Check ───────────────────────────────────────────────────────────────────

export class CheckRequestDto {
  @ApiProperty({ description: 'Subject user/agent (e.g., "agent:<spiffeId>")', example: 'agent:spiffe://agentiam.local/eng/ml/auto/001' })
  @IsString()
  @IsNotEmpty()
  user!: string;

  @ApiProperty({ description: 'Relation to check (e.g., "viewer", "can_revoke")', example: 'viewer' })
  @IsString()
  @IsNotEmpty()
  relation!: string;

  @ApiProperty({ description: 'Object being accessed (e.g., "resource:db://...")', example: 'resource:db://prod/users' })
  @IsString()
  @IsNotEmpty()
  object!: string;

  @ApiPropertyOptional({ description: 'Ephemeral contextual tuples (not persisted)', type: [ContextualTupleDto] })
  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => ContextualTupleDto)
  contextualTuples?: ContextualTupleDto[];
}

export class CheckResponseDto {
  @ApiProperty({ description: 'Whether the subject has the relation on the object' })
  allowed!: boolean;

  @ApiPropertyOptional({ description: 'Resolution detail (debug only)' })
  resolution?: string;
}

// ─── ListObjects ─────────────────────────────────────────────────────────────

export class ListObjectsRequestDto {
  @ApiProperty({ description: 'Subject user/agent', example: 'agent:spiffe://agentiam.local/eng/ml/auto/001' })
  @IsString()
  @IsNotEmpty()
  user!: string;

  @ApiProperty({ description: 'Relation to query', example: 'viewer' })
  @IsString()
  @IsNotEmpty()
  relation!: string;

  @ApiProperty({ description: 'Object type to enumerate (e.g., "resource", "tool")', example: 'resource' })
  @IsString()
  @IsNotEmpty()
  type!: string;

  @ApiPropertyOptional({ description: 'Ephemeral contextual tuples', type: [ContextualTupleDto] })
  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => ContextualTupleDto)
  contextualTuples?: ContextualTupleDto[];
}

export class ListObjectsResponseDto {
  @ApiProperty({ description: 'List of object IDs the user has the relation on', type: [String] })
  objects!: string[];
}

// ─── ListUsers ───────────────────────────────────────────────────────────────

export class ListUsersRequestDto {
  @ApiProperty({ description: 'Object to query (e.g., "resource:db://prod/users")', example: 'resource:db://prod/users' })
  @IsString()
  @IsNotEmpty()
  object!: string;

  @ApiProperty({ description: 'Relation to query', example: 'viewer' })
  @IsString()
  @IsNotEmpty()
  relation!: string;

  @ApiProperty({ description: 'User type filter (e.g., "agent", "user")', example: 'agent' })
  @IsString()
  @IsNotEmpty()
  userType!: string;
}

export class ListUsersResponseDto {
  @ApiProperty({ description: 'List of users/agents that have the relation on the object', type: [String] })
  users!: string[];
}

// ─── Write Tuples ────────────────────────────────────────────────────────────

export class WriteTuplesRequestDto {
  @ApiPropertyOptional({ description: 'Tuples to add', type: [ContextualTupleDto] })
  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => ContextualTupleDto)
  writes?: ContextualTupleDto[];

  @ApiPropertyOptional({ description: 'Tuples to remove', type: [ContextualTupleDto] })
  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => ContextualTupleDto)
  deletes?: ContextualTupleDto[];
}

export class WriteTuplesResponseDto {
  @ApiProperty({ description: 'Whether the write was successful' })
  success!: boolean;

  @ApiPropertyOptional({ description: 'Number of tuples written' })
  written?: number;

  @ApiPropertyOptional({ description: 'Number of tuples deleted' })
  deleted?: number;
}

// ─── Expand ──────────────────────────────────────────────────────────────────

export class ExpandRequestDto {
  @ApiProperty({ description: 'Subject user/agent', example: 'agent:spiffe://agentiam.local/eng/ml/auto/001' })
  @IsString()
  @IsNotEmpty()
  user!: string;

  @ApiProperty({ description: 'Relation to expand', example: 'viewer' })
  @IsString()
  @IsNotEmpty()
  relation!: string;

  @ApiProperty({ description: 'Object', example: 'resource:db://prod/users' })
  @IsString()
  @IsNotEmpty()
  object!: string;
}

// ─── Health / Model Info ─────────────────────────────────────────────────────

export class OpenFgaHealthResponseDto {
  @ApiProperty({ description: 'Whether OpenFGA is reachable' })
  connected!: boolean;

  @ApiPropertyOptional({ description: 'Active store ID' })
  storeId?: string;

  @ApiPropertyOptional({ description: 'Active authorization model ID' })
  authorizationModelId?: string;

  @ApiPropertyOptional({ description: 'Error message if not connected' })
  error?: string;
}
