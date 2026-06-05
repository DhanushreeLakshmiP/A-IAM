import { IsString, IsOptional, IsIn, IsInt, Min } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class CreatePolicyVersionDto {
  @ApiPropertyOptional({ description: 'Policy ID (auto-generated if not provided)' })
  @IsString()
  @IsOptional()
  policyId?: string;

  @ApiProperty({ enum: ['ABAC', 'OPA_REGO', 'CEDAR'] })
  @IsIn(['ABAC', 'OPA_REGO', 'CEDAR'])
  language!: 'ABAC' | 'OPA_REGO' | 'CEDAR';

  @ApiProperty({ description: 'Policy name' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Policy description' })
  @IsString()
  description!: string;

  @ApiProperty({ description: 'Policy content (JSON for ABAC, Rego text, Cedar text)' })
  @IsString()
  content!: string;

  @ApiProperty({ description: 'Author of the change' })
  @IsString()
  author!: string;

  @ApiProperty({ description: 'Commit message describing the change' })
  @IsString()
  commitMessage!: string;
}

export class RollbackPolicyDto {
  @ApiProperty({ description: 'Policy ID to rollback' })
  @IsString()
  policyId!: string;

  @ApiProperty({ description: 'Target version to rollback to' })
  @IsInt()
  @Min(1)
  targetVersion!: number;

  @ApiProperty({ description: 'Who is performing the rollback' })
  @IsString()
  author!: string;

  @ApiProperty({ description: 'Reason for rollback' })
  @IsString()
  reason!: string;
}
