import {
  Controller,
  Post,
  Get,
  Put,
  Body,
  Param,
  Query,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { MarketplaceService } from './marketplace.service';
import {
  SubmitMarketplaceAgentDto,
  UpdateApprovalStatusDto,
  InstallMarketplaceAgentDto,
  RunSandboxTestDto,
} from './dto/marketplace.dto';

/**
 * Agent Marketplace Governance Controller — Sprint 23
 *
 * REST API for AIMS Layer 8 marketplace governance:
 * - Task 23.3: Agent submission, security assessment, sandbox testing, approval workflow
 * - Task 23.4: Catalog browsing, installation, monitoring
 */
@Controller('marketplace')
export class MarketplaceController {
  constructor(private readonly marketplaceService: MarketplaceService) {}

  // ─── Submission & Governance (Task 23.3) ──────────────────────────────────

  /**
   * POST /api/v1/marketplace/agents
   * Submit a new third-party agent to the marketplace.
   */
  @Post('agents')
  @HttpCode(HttpStatus.CREATED)
  async submitAgent(@Body() dto: SubmitMarketplaceAgentDto) {
    return this.marketplaceService.submitAgent(dto);
  }

  /**
   * PUT /api/v1/marketplace/agents/:id/approval
   * Update approval status (for reviewers).
   */
  @Put('agents/:id/approval')
  async updateApproval(
    @Param('id') id: string,
    @Body() dto: UpdateApprovalStatusDto,
  ) {
    return this.marketplaceService.updateApprovalStatus({
      marketplaceAgentId: id,
      newStatus: dto.newStatus,
      notes: dto.notes,
      reviewerId: dto.reviewerId,
    });
  }

  /**
   * POST /api/v1/marketplace/agents/:id/security-assessment
   * Trigger automated security assessment.
   */
  @Post('agents/:id/security-assessment')
  @HttpCode(HttpStatus.OK)
  async runSecurityAssessment(@Param('id') id: string) {
    return this.marketplaceService.runSecurityAssessment(id);
  }

  /**
   * POST /api/v1/marketplace/agents/:id/sandbox-test
   * Trigger sandbox testing.
   */
  @Post('agents/:id/sandbox-test')
  @HttpCode(HttpStatus.OK)
  async runSandboxTest(@Param('id') id: string, @Body() _dto: RunSandboxTestDto) {
    return this.marketplaceService.runSandboxTest(id);
  }

  /**
   * GET /api/v1/marketplace/agents/:id/workflow
   * Get approval workflow status.
   */
  @Get('agents/:id/workflow')
  async getWorkflow(@Param('id') id: string) {
    return this.marketplaceService.getApprovalWorkflow(id);
  }

  /**
   * GET /api/v1/marketplace/agents/:id/monitoring
   * Get monitoring summary across all tenant installations.
   */
  @Get('agents/:id/monitoring')
  async getMonitoring(@Param('id') id: string) {
    return this.marketplaceService.getMonitoringSummary(id);
  }

  // ─── Catalog (Task 23.4) ──────────────────────────────────────────────────

  /**
   * GET /api/v1/marketplace/catalog
   * Browse the marketplace catalog with filtering and search.
   */
  @Get('catalog')
  async getCatalog(
    @Query('category') category?: string,
    @Query('searchQuery') searchQuery?: string,
    @Query('page') page?: string,
    @Query('limit') limit?: string,
    @Query('sortBy') sortBy?: string,
  ) {
    return this.marketplaceService.getCatalog({
      category: category as any,
      searchQuery,
      page: page ? parseInt(page, 10) : undefined,
      limit: limit ? parseInt(limit, 10) : undefined,
      sortBy: sortBy as any,
    });
  }

  /**
   * GET /api/v1/marketplace/agents/:id
   * Get a single marketplace agent by ID.
   */
  @Get('agents/:id')
  async getAgent(@Param('id') id: string) {
    return this.marketplaceService.getMarketplaceAgent(id);
  }

  /**
   * POST /api/v1/marketplace/install
   * One-click install a marketplace agent into a tenant environment.
   */
  @Post('install')
  @HttpCode(HttpStatus.CREATED)
  async installAgent(@Body() dto: InstallMarketplaceAgentDto) {
    return this.marketplaceService.installAgent({
      marketplaceAgentId: dto.marketplaceAgentId,
      tenantId: dto.tenantId,
      grantedScopes: dto.grantedScopes,
      enableMonitoring: dto.enableMonitoring,
    });
  }
}
