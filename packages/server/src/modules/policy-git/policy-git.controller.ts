import {
  Controller,
  Get,
  Post,
  Put,
  Body,
  Param,
  Query,
  Headers,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { PolicyGitService } from './policy-git.service';
import {
  ConnectGitRepoDto,
  RollbackGitDeploymentDto,
  GitWebhookPayloadDto,
} from './dto/policy-git.dto';

/**
 * Policy Git Controller — Sprint 18 Task 18.4
 *
 * REST API for Policy-as-Code Git integration.
 *
 * Repository Management:
 *   POST /v1/policy-git/repos                   — Connect a Git repository
 *   GET  /v1/policy-git/repos                   — List connected repositories
 *   GET  /v1/policy-git/repos/:repoId           — Get repository details
 *
 * Deployment History:
 *   GET  /v1/policy-git/deployments             — List deployments (filter by repoId/policyId)
 *   PUT  /v1/policy-git/deployments/:id/rollback — Rollback a deployment
 *
 * Webhooks (Git provider calls these):
 *   POST /v1/policy-git/repos/:repoId/webhook   — Handle push/merge webhook (auto-deploy)
 *   POST /v1/policy-git/repos/:repoId/validate  — Validate PR changes (before merge)
 *
 * Per FR-10 (AIMS Layer 8): "Policy-as-Code Git integration: policies stored in
 * Git repository; PR-based review; auto-deploy on merge to main; rollback via revert."
 */
@Controller('v1/policy-git')
export class PolicyGitController {
  private readonly logger = new Logger(PolicyGitController.name);

  constructor(private readonly policyGit: PolicyGitService) {}

  // ─── Repository Management ────────────────────────────────────────────────

  /**
   * POST /v1/policy-git/repos
   * Connect a Git repository for policy storage.
   */
  @Post('repos')
  @HttpCode(HttpStatus.CREATED)
  connectRepo(@Body() dto: ConnectGitRepoDto) {
    return this.policyGit.connectRepository(dto);
  }

  /**
   * GET /v1/policy-git/repos
   * List all connected Git repositories.
   */
  @Get('repos')
  listRepos() {
    return this.policyGit.listRepositories();
  }

  /**
   * GET /v1/policy-git/repos/:repoId
   * Get details for a specific Git repository.
   */
  @Get('repos/:repoId')
  getRepo(@Param('repoId') repoId: string) {
    return this.policyGit.getRepository(repoId);
  }

  // ─── Deployment History ───────────────────────────────────────────────────

  /**
   * GET /v1/policy-git/deployments
   * List policy deployments with optional repo/policy filters.
   */
  @Get('deployments')
  listDeployments(
    @Query('repoId') repoId?: string,
    @Query('policyId') policyId?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.policyGit.listDeployments({
      repoId,
      policyId,
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
    });
  }

  /**
   * PUT /v1/policy-git/deployments/:deploymentId/rollback
   * Roll back a Git deployment to the previous policy version.
   * Creates a new policy version with the previous content — history preserved.
   */
  @Put('deployments/:deploymentId/rollback')
  @HttpCode(HttpStatus.OK)
  rollbackDeployment(
    @Param('deploymentId') deploymentId: string,
    @Body() dto: RollbackGitDeploymentDto,
  ) {
    return this.policyGit.rollbackDeployment(deploymentId, dto);
  }

  // ─── Webhook Endpoints ────────────────────────────────────────────────────

  /**
   * POST /v1/policy-git/repos/:repoId/webhook
   * Receive a push/merge webhook from a Git provider.
   * Auto-deploys modified policy files as new policy versions.
   * Validates HMAC-SHA256 signature if webhook secret is configured.
   */
  @Post('repos/:repoId/webhook')
  @HttpCode(HttpStatus.OK)
  handleWebhook(
    @Param('repoId') repoId: string,
    @Body() payload: GitWebhookPayloadDto,
    @Headers('x-hub-signature-256') githubSignature?: string,
    @Headers('x-gitlab-token') gitlabToken?: string,
  ) {
    const signatureHeader = githubSignature ?? gitlabToken;
    return this.policyGit.handleWebhook(repoId, payload, signatureHeader);
  }

  /**
   * POST /v1/policy-git/repos/:repoId/validate
   * Validate policy files in a PR/MR before merge.
   * Returns validation results for CI/CD pipeline status checks.
   */
  @Post('repos/:repoId/validate')
  @HttpCode(HttpStatus.OK)
  validateWebhook(
    @Param('repoId') repoId: string,
    @Body() payload: GitWebhookPayloadDto,
  ) {
    return this.policyGit.validatePolicyWebhook(repoId, payload);
  }
}
