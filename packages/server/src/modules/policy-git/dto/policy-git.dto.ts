import {
  IsString,
  IsOptional,
  IsBoolean,
  IsUrl,
} from 'class-validator';

export class ConnectGitRepoDto {
  @IsString()
  name!: string;

  @IsString()
  repoUrl!: string;

  @IsOptional()
  @IsString()
  branch?: string;

  @IsOptional()
  @IsString()
  policyPath?: string;

  @IsOptional()
  @IsString()
  webhookSecret?: string;
}

export class RollbackGitDeploymentDto {
  @IsString()
  reason!: string;

  @IsString()
  rolledBackBy!: string;
}

export class GitWebhookPayloadDto {
  @IsString()
  provider!: string;

  @IsString()
  eventType!: string;

  @IsString()
  branch!: string;

  @IsString()
  commitSha!: string;

  @IsString()
  commitMessage!: string;

  @IsString()
  commitAuthor!: string;

  modifiedFiles!: string[];

  @IsOptional()
  pullRequestNumber?: number;

  @IsOptional()
  @IsString()
  sourceBranch?: string;

  @IsString()
  repoUrl!: string;
}
