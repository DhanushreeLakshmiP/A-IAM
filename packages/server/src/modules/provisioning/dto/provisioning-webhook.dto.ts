import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  IsString,
  IsOptional,
  IsEnum,
  IsArray,
  ValidateNested,
  IsInt,
  IsObject,
} from 'class-validator';
import { Type } from 'class-transformer';

/**
 * Agent configuration embedded in CI/CD webhook payloads.
 * Sprint 4 Task 4.4.
 */
export class AgentConfigDto {
  @ApiProperty({ description: 'Agent display name', example: 'code-review-agent' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Agent type', example: 'AUTONOMOUS' })
  @IsString()
  agentType!: string;

  @ApiProperty({ description: 'Organization name', example: 'engineering' })
  @IsString()
  organization!: string;

  @ApiProperty({ description: 'Team name', example: 'platform' })
  @IsString()
  team!: string;

  @ApiProperty({ description: 'Human sponsor UUID', example: 'a1b2c3d4-...' })
  @IsString()
  humanSponsorId!: string;

  @ApiPropertyOptional({ description: 'Risk tier', enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] })
  @IsOptional()
  @IsString()
  riskTier?: string;

  @ApiPropertyOptional({ description: 'Agent capabilities', type: [String] })
  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  capabilities?: string[];

  @ApiPropertyOptional({ description: 'K8s namespace' })
  @IsOptional()
  @IsString()
  namespace?: string;

  @ApiPropertyOptional({ description: 'K8s service account name' })
  @IsOptional()
  @IsString()
  serviceAccountName?: string;

  @ApiPropertyOptional({ description: 'Container image digest (sha256:...)' })
  @IsOptional()
  @IsString()
  imageDigest?: string;
}

/**
 * GitHub Actions deployment creator.
 */
export class GitHubDeploymentCreatorDto {
  @IsString()
  login!: string;

  @IsInt()
  id!: number;
}

/**
 * GitHub Actions deployment object.
 */
export class GitHubDeploymentDto {
  @IsInt()
  id!: number;

  @IsString()
  sha!: string;

  @IsString()
  ref!: string;

  @IsString()
  environment!: string;

  @IsString()
  description!: string;

  @ValidateNested()
  @Type(() => GitHubDeploymentCreatorDto)
  creator!: GitHubDeploymentCreatorDto;
}

/**
 * GitHub Actions repository object.
 */
export class GitHubRepositoryDto {
  @IsString()
  full_name!: string;

  @ValidateNested()
  @Type(() => Object)
  owner!: { login: string };
}

/**
 * GitHub Actions deployment webhook payload DTO.
 * Sprint 4 Task 4.4.
 */
export class GitHubActionsWebhookDto {
  @ApiProperty({
    description: 'GitHub deployment event action',
    enum: ['created', 'completed', 'deleted'],
  })
  @IsEnum(['created', 'completed', 'deleted'])
  action!: 'created' | 'completed' | 'deleted';

  @ApiPropertyOptional({ description: 'Deployment object', type: GitHubDeploymentDto })
  @IsOptional()
  @ValidateNested()
  @Type(() => GitHubDeploymentDto)
  deployment?: GitHubDeploymentDto;

  @ApiProperty({ description: 'Repository information', type: GitHubRepositoryDto })
  @ValidateNested()
  @Type(() => GitHubRepositoryDto)
  repository!: GitHubRepositoryDto;

  @ApiPropertyOptional({ description: 'Agent configuration', type: AgentConfigDto })
  @IsOptional()
  @ValidateNested()
  @Type(() => AgentConfigDto)
  agentConfig?: AgentConfigDto;
}

/**
 * GitLab CI project object.
 */
export class GitLabProjectDto {
  @IsString()
  name!: string;

  @IsString()
  path_with_namespace!: string;
}

/**
 * GitLab CI user object.
 */
export class GitLabUserDto {
  @IsString()
  username!: string;

  @IsString()
  email!: string;
}

/**
 * GitLab CI deployment webhook payload DTO.
 * Sprint 4 Task 4.4.
 */
export class GitLabCiWebhookDto {
  @ApiProperty({ description: 'GitLab event type', example: 'deployment' })
  @IsString()
  object_kind!: string;

  @ApiProperty({
    description: 'Deployment status',
    enum: ['created', 'running', 'success', 'failed', 'canceled'],
  })
  @IsEnum(['created', 'running', 'success', 'failed', 'canceled'])
  status!: 'created' | 'running' | 'success' | 'failed' | 'canceled';

  @ApiProperty({ description: 'Deployment ID' })
  @IsInt()
  deployment_id!: number;

  @ApiProperty({ description: 'Target environment' })
  @IsString()
  environment!: string;

  @ApiProperty({ description: 'Project information', type: GitLabProjectDto })
  @ValidateNested()
  @Type(() => GitLabProjectDto)
  project!: GitLabProjectDto;

  @ApiProperty({ description: 'User who triggered the deployment', type: GitLabUserDto })
  @ValidateNested()
  @Type(() => GitLabUserDto)
  user!: GitLabUserDto;

  @ApiProperty({ description: 'Commit SHA' })
  @IsString()
  commit_sha!: string;

  @ApiPropertyOptional({ description: 'Agent configuration', type: AgentConfigDto })
  @IsOptional()
  @ValidateNested()
  @Type(() => AgentConfigDto)
  agentConfig?: AgentConfigDto;
}
