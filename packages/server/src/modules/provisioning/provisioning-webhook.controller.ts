import {
  Controller,
  Post,
  Body,
  Headers,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiHeader, ApiBody } from '@nestjs/swagger';
import { ProvisioningWebhookService } from './provisioning-webhook.service';
import {
  GitHubActionsWebhookDto,
  GitLabCiWebhookDto,
} from './dto/provisioning-webhook.dto';

/**
 * ProvisioningWebhookController — AIMS Layer 4 (Provisioning).
 *
 * REST API for CI/CD provisioning webhooks.
 *
 * Sprint 4 Task 4.4:
 * - POST /v1/webhooks/github-actions — GitHub Actions deployment webhook
 * - POST /v1/webhooks/gitlab-ci — GitLab CI deployment webhook
 */
@ApiTags('provisioning')
@Controller('webhooks')
export class ProvisioningWebhookController {
  private readonly logger = new Logger(ProvisioningWebhookController.name);

  constructor(
    private readonly provisioningWebhookService: ProvisioningWebhookService,
  ) {}

  /**
   * GitHub Actions deployment webhook receiver.
   *
   * Sprint 4 Task 4.4: Auto-register agents when GitHub Actions deployment
   * pipeline triggers; deprovision on undeploy.
   */
  @Post('github-actions')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'GitHub Actions deployment webhook',
    description:
      'Receives GitHub Actions deployment events. On "created": auto-registers the agent ' +
      'with SPIRE entry and attestation. On "deleted": deprovisions the agent and revokes credentials. ' +
      'The deployment payload must include an `agentConfig` object with agent metadata.',
  })
  @ApiHeader({
    name: 'X-Hub-Signature-256',
    description: 'GitHub webhook HMAC-SHA256 signature',
    required: false,
  })
  @ApiHeader({
    name: 'X-GitHub-Event',
    description: 'GitHub event type (deployment)',
    required: false,
  })
  @ApiBody({ type: GitHubActionsWebhookDto })
  @ApiResponse({
    status: 200,
    description: 'Webhook processed; returns provisioning result',
  })
  @ApiResponse({ status: 401, description: 'Invalid webhook signature' })
  @ApiResponse({ status: 400, description: 'Invalid payload or missing sponsor' })
  async handleGitHubActions(
    @Body() payload: GitHubActionsWebhookDto,
    @Headers('x-hub-signature-256') signature?: string,
  ) {
    this.logger.log(
      `GitHub Actions webhook received: action=${payload.action}, repo=${payload.repository?.full_name}`,
    );
    return this.provisioningWebhookService.processGitHubActionsWebhook(payload, signature);
  }

  /**
   * GitLab CI deployment webhook receiver.
   *
   * Sprint 4 Task 4.4.
   */
  @Post('gitlab-ci')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'GitLab CI deployment webhook',
    description:
      'Receives GitLab CI deployment events. On "success": auto-registers the agent. ' +
      'On "canceled"/"failed": deprovisions the agent.',
  })
  @ApiHeader({
    name: 'X-Gitlab-Token',
    description: 'GitLab webhook secret token',
    required: false,
  })
  @ApiBody({ type: GitLabCiWebhookDto })
  @ApiResponse({
    status: 200,
    description: 'Webhook processed; returns provisioning result',
  })
  @ApiResponse({ status: 401, description: 'Invalid webhook token' })
  async handleGitLabCi(
    @Body() payload: GitLabCiWebhookDto,
    @Headers('x-gitlab-token') token?: string,
  ) {
    this.logger.log(
      `GitLab CI webhook received: status=${payload.status}, project=${payload.project?.path_with_namespace}`,
    );
    return this.provisioningWebhookService.processGitLabCiWebhook(payload as any, token);
  }
}
