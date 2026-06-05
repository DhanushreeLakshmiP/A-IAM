import {
  Controller,
  Get,
  Post,
  Put,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { AccessReviewService } from './access-review.service';
import { OrphanDetectionService } from './orphan-detection.service';
import {
  CreateAccessReviewCampaignDto,
  SubmitReviewDecisionDto,
  ListAccessReviewCampaignsDto,
  OrphanScanDto,
  ReinstateOrphanDto,
} from './dto/access-review.dto';

/**
 * Access Review Controller — Sprint 18 Tasks 18.1 & 18.2
 *
 * REST API for agent access certification campaigns and orphan detection.
 *
 * Task 18.1 — Access Review Campaigns:
 *   POST   /v1/access-reviews/campaigns          — Create campaign
 *   GET    /v1/access-reviews/campaigns           — List campaigns
 *   GET    /v1/access-reviews/campaigns/:id       — Get campaign + items
 *   PUT    /v1/access-reviews/items/:id/decide    — Submit reviewer decision
 *   GET    /v1/access-reviews/agents/:spiffeId/history — Agent review history
 *
 * Task 18.2 — Orphan Agent Detection:
 *   POST   /v1/access-reviews/orphans/scan        — Run orphan scan
 *   GET    /v1/access-reviews/orphans              — List orphan events
 *   PUT    /v1/access-reviews/orphans/:id/reinstate — Reinstate orphaned agent
 *
 * Per FR-16 (AIMS Layer 9): access review and recertification workflows.
 * Per FR-4 (AIMS Layer 4): automated lifecycle management.
 */
@Controller('access-reviews')
export class AccessReviewController {
  private readonly logger = new Logger(AccessReviewController.name);

  constructor(
    private readonly accessReview: AccessReviewService,
    private readonly orphanDetection: OrphanDetectionService,
  ) {}

  // ─── Campaign Endpoints (Task 18.1) ──────────────────────────────────────

  /**
   * POST /v1/access-reviews/campaigns
   * Create a new access review campaign. Automatically populates review items
   * for all eligible agents with 30-day usage analytics and risk scores.
   */
  @Post('campaigns')
  @HttpCode(HttpStatus.CREATED)
  createCampaign(@Body() dto: CreateAccessReviewCampaignDto) {
    return this.accessReview.createCampaign(dto);
  }

  /**
   * GET /v1/access-reviews/campaigns
   * List access review campaigns with optional status/cycle filters.
   */
  @Get('campaigns')
  listCampaigns(@Query() query: ListAccessReviewCampaignsDto) {
    return this.accessReview.listCampaigns(query);
  }

  /**
   * GET /v1/access-reviews/campaigns/:campaignId
   * Get a campaign with all its review items (agents, usage analytics, risk scores).
   */
  @Get('campaigns/:campaignId')
  getCampaign(@Param('campaignId') campaignId: string) {
    return this.accessReview.getCampaign(campaignId);
  }

  /**
   * PUT /v1/access-reviews/items/:reviewItemId/decide
   * Submit a reviewer decision (APPROVE / REVOKE / MODIFY) on an access review item.
   * REVOKE immediately suspends the agent and invalidates credentials.
   */
  @Put('items/:reviewItemId/decide')
  @HttpCode(HttpStatus.OK)
  submitDecision(
    @Param('reviewItemId') reviewItemId: string,
    @Body() dto: SubmitReviewDecisionDto,
  ) {
    return this.accessReview.submitDecision({ ...dto, reviewItemId });
  }

  /**
   * GET /v1/access-reviews/agents/:spiffeId/history
   * Get the access review history for a specific agent across all campaigns.
   */
  @Get('agents/:spiffeId/history')
  getAgentHistory(@Param('spiffeId') spiffeId: string) {
    return this.accessReview.getAgentReviewHistory(decodeURIComponent(spiffeId));
  }

  // ─── Orphan Detection Endpoints (Task 18.2) ───────────────────────────────

  /**
   * POST /v1/access-reviews/orphans/scan
   * Run an orphan detection scan. Detects agents with departed sponsors and
   * agents with no activity beyond the configured threshold.
   * Set dryRun=true to preview results without persisting.
   */
  @Post('orphans/scan')
  @HttpCode(HttpStatus.OK)
  runOrphanScan(@Body() dto: OrphanScanDto) {
    return this.orphanDetection.runScan(dto);
  }

  /**
   * GET /v1/access-reviews/orphans
   * List orphan detection events with optional status/reason filters.
   */
  @Get('orphans')
  listOrphans(
    @Query('status') status?: string,
    @Query('reason') reason?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
  ) {
    return this.orphanDetection.listOrphans({
      status,
      reason,
      page: page ? parseInt(page, 10) : 1,
      limit: limit ? parseInt(limit, 10) : 20,
    });
  }

  /**
   * PUT /v1/access-reviews/orphans/:orphanEventId/reinstate
   * Reinstate a suspended orphan agent by assigning a new human sponsor.
   */
  @Put('orphans/:orphanEventId/reinstate')
  @HttpCode(HttpStatus.OK)
  reinstateAgent(
    @Param('orphanEventId') orphanEventId: string,
    @Body() dto: ReinstateOrphanDto,
  ) {
    return this.orphanDetection.reinstateAgent(orphanEventId, dto);
  }
}
