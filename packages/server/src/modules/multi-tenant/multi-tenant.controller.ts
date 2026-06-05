import {
  Controller,
  Get,
  Post,
  Put,
  Delete,
  Body,
  Param,
  Query,
  Logger,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { MultiTenantService } from './multi-tenant.service';
import {
  ProvisionTenantDto,
  DeprovisionTenantDto,
  UpdateTenantDto,
  CrossTenantFederationRequestDto,
  TenantListQueryDto,
  GenerateBillingReportDto,
  MultiRegionDeploymentDto,
} from './dto/multi-tenant.dto';

/**
 * MultiTenantController — Sprint 21
 *
 * REST API for multi-tenant SaaS operations.
 *
 * Endpoints:
 * ─ Tenant Management (Task 21.2):
 *   POST   /multi-tenant/tenants                         Provision a new tenant
 *   GET    /multi-tenant/tenants                         List all tenants (platform admin)
 *   GET    /multi-tenant/tenants/:slug                   Get tenant by slug
 *   PUT    /multi-tenant/tenants/:slug                   Update tenant settings
 *   DELETE /multi-tenant/tenants/:slug                   Deprovision tenant
 *   GET    /multi-tenant/tenants/:slug/provisioning-status Provisioning progress
 *
 * ─ Cross-Tenant Federation (Task 21.3):
 *   POST   /multi-tenant/federation/request              Request federation
 *   POST   /multi-tenant/federation/approve              Approve federation
 *   DELETE /multi-tenant/federation/:requesting/:target  Revoke federation
 *   GET    /multi-tenant/federation/:slug                List federations for tenant
 *
 * ─ Usage Metering & Billing (Task 21.4):
 *   GET    /multi-tenant/tenants/:slug/usage             Real-time usage summary
 *   GET    /multi-tenant/tenants/:slug/billing           List billing reports
 *   POST   /multi-tenant/tenants/:slug/billing/generate  Generate billing report
 *
 * ─ Admin Console (Task 21.5):
 *   GET    /multi-tenant/platform/stats                  Platform-wide stats (platform admin)
 *   GET    /multi-tenant/tenants/:slug/dashboard         Tenant dashboard
 *   GET    /multi-tenant/tenants/:slug/audit-events      Tenant audit trail
 *   POST   /multi-tenant/tenants/:slug/suspend           Suspend tenant (platform admin)
 *   POST   /multi-tenant/tenants/:slug/reactivate        Reactivate tenant (platform admin)
 *
 * ─ Infrastructure / Deployment (Task 21.6):
 *   GET    /multi-tenant/deployment/replication-lag      Verify replication lag
 *
 * ─ Integration Test:
 *   POST   /multi-tenant/integration-test                Run Sprint 21 integration test
 */
@Controller('multi-tenant')
export class MultiTenantController {
  private readonly logger = new Logger(MultiTenantController.name);
  private static readonly SYSTEM_AGENT_ID = 'system';

  constructor(private readonly multiTenant: MultiTenantService) {}

  // ─── Task 21.2: Tenant Provisioning ──────────────────────────────────────

  /**
   * POST /multi-tenant/tenants
   *
   * Provision a new tenant. Returns immediately after creating the tenant record;
   * poll /tenants/:slug/provisioning-status for completion.
   *
   * AC: "New tenant provisioned via API; all components configured;
   *      ready for agent registration within 5 minutes."
   */
  @Post('tenants')
  async provisionTenant(@Body() dto: ProvisionTenantDto) {
    return this.multiTenant.provisionTenant(dto, MultiTenantController.SYSTEM_AGENT_ID);
  }

  /**
   * GET /multi-tenant/tenants
   *
   * List all tenants (platform admin view).
   *
   * AC: "Platform admins see cross-tenant views."
   */
  @Get('tenants')
  async listTenants(@Query() query: TenantListQueryDto) {
    return this.multiTenant.listAllTenants({
      page: query.page ? Number(query.page) : 1,
      limit: query.limit ? Number(query.limit) : 20,
      status: query.status,
      tier: query.tier,
      search: query.search,
    });
  }

  /**
   * GET /multi-tenant/tenants/:slug
   *
   * Get tenant by slug.
   */
  @Get('tenants/:slug')
  async getTenant(@Param('slug') slug: string) {
    return this.multiTenant.getTenantBySlug(slug);
  }

  /**
   * PUT /multi-tenant/tenants/:slug
   *
   * Update tenant settings (tier, display name, federation config, etc.).
   */
  @Put('tenants/:slug')
  async updateTenant(@Param('slug') slug: string, @Body() dto: UpdateTenantDto) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.updateTenant(tenant.id, dto);
  }

  /**
   * DELETE /multi-tenant/tenants/:slug
   *
   * Deprovision a tenant. Revokes all SPIRE SVIDs, suspends Keycloak realm,
   * and marks the tenant as DEPROVISIONED.
   */
  @Delete('tenants/:slug')
  @HttpCode(HttpStatus.OK)
  async deprovisionTenant(@Param('slug') slug: string, @Body() dto: DeprovisionTenantDto) {
    return this.multiTenant.deprovisionTenant(
      slug,
      dto.reason,
      MultiTenantController.SYSTEM_AGENT_ID,
    );
  }

  /**
   * GET /multi-tenant/tenants/:slug/provisioning-status
   *
   * Poll provisioning progress. Returns step-by-step status.
   */
  @Get('tenants/:slug/provisioning-status')
  async getProvisioningStatus(@Param('slug') slug: string) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    const status = this.multiTenant.getProvisioningStatus(tenant.id);
    return status ?? { message: 'No provisioning in progress for this tenant', tenantId: tenant.id };
  }

  // ─── Task 21.3: Cross-Tenant Federation ──────────────────────────────────

  /**
   * POST /multi-tenant/federation/request
   *
   * Request cross-tenant SPIFFE federation (step 1 of bilateral approval).
   *
   * AC: "Federation requires bilateral configuration."
   */
  @Post('federation/request')
  async requestFederation(@Body() dto: CrossTenantFederationRequestDto) {
    return this.multiTenant.requestCrossTenantFederation(dto);
  }

  /**
   * POST /multi-tenant/federation/approve
   *
   * Approve a pending cross-tenant federation (step 2 of bilateral approval).
   * When both parties have approved, trust bundles are exchanged.
   */
  @Post('federation/approve')
  async approveFederation(
    @Body()
    body: {
      requestingTenantSlug: string;
      targetTenantSlug: string;
      approvingTenantSlug: string;
    },
  ) {
    return this.multiTenant.approveCrossTenantFederation(
      body.requestingTenantSlug,
      body.targetTenantSlug,
      body.approvingTenantSlug,
    );
  }

  /**
   * DELETE /multi-tenant/federation/:requesting/:target
   *
   * Revoke a cross-tenant federation. Either party can revoke.
   */
  @Delete('federation/:requesting/:target')
  @HttpCode(HttpStatus.OK)
  async revokeFederation(
    @Param('requesting') requestingTenantSlug: string,
    @Param('target') targetTenantSlug: string,
  ) {
    return this.multiTenant.revokeCrossTenantFederation(requestingTenantSlug, targetTenantSlug);
  }

  /**
   * GET /multi-tenant/federation/:slug
   *
   * List all cross-tenant federations for a tenant.
   */
  @Get('federation/:slug')
  async getFederationsForTenant(@Param('slug') slug: string) {
    return this.multiTenant.getFederationsForTenant(slug);
  }

  // ─── Task 21.4: Usage Metering & Billing ─────────────────────────────────

  /**
   * GET /multi-tenant/tenants/:slug/usage
   *
   * Real-time usage summary (today's metrics vs. tier limits).
   */
  @Get('tenants/:slug/usage')
  async getUsageSummary(@Param('slug') slug: string) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.getUsageSummary(tenant.id);
  }

  /**
   * GET /multi-tenant/tenants/:slug/billing
   *
   * List billing reports for a tenant (last 12 months).
   */
  @Get('tenants/:slug/billing')
  async listBillingReports(@Param('slug') slug: string) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.listBillingReports(tenant.id);
  }

  /**
   * POST /multi-tenant/tenants/:slug/billing/generate
   *
   * Generate a billing report for a specific period.
   *
   * AC: "Billing report generated per tenant."
   */
  @Post('tenants/:slug/billing/generate')
  async generateBillingReport(
    @Param('slug') slug: string,
    @Body() dto: GenerateBillingReportDto,
  ) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.generateBillingReport(
      tenant.id,
      new Date(dto.periodStart),
      new Date(dto.periodEnd),
    );
  }

  // ─── Task 21.5: Admin Console ─────────────────────────────────────────────

  /**
   * GET /multi-tenant/platform/stats
   *
   * Platform-wide overview statistics (platform admin only).
   *
   * AC: "Platform admins see cross-tenant views."
   */
  @Get('platform/stats')
  async getPlatformStats() {
    return this.multiTenant.getPlatformAdminStats();
  }

  /**
   * GET /multi-tenant/tenants/:slug/dashboard
   *
   * Tenant-scoped dashboard statistics.
   *
   * AC: "Tenant admins see only their data."
   */
  @Get('tenants/:slug/dashboard')
  async getTenantDashboard(@Param('slug') slug: string) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.getTenantDashboard(tenant.id);
  }

  /**
   * GET /multi-tenant/tenants/:slug/audit-events
   *
   * Tenant-scoped audit event trail.
   */
  @Get('tenants/:slug/audit-events')
  async getTenantAuditEvents(
    @Param('slug') slug: string,
    @Query('limit') limit?: string,
  ) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.admin.getRecentTenantAuditEvents(
      tenant.id,
      limit ? Number(limit) : 50,
    );
  }

  /**
   * POST /multi-tenant/tenants/:slug/suspend
   *
   * Suspend a tenant (platform admin action).
   */
  @Post('tenants/:slug/suspend')
  async suspendTenant(@Param('slug') slug: string, @Body() body: { reason: string }) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.suspendTenant(tenant.id, body.reason);
  }

  /**
   * POST /multi-tenant/tenants/:slug/reactivate
   *
   * Reactivate a suspended tenant (platform admin action).
   */
  @Post('tenants/:slug/reactivate')
  async reactivateTenant(@Param('slug') slug: string) {
    const tenant = await this.multiTenant.getTenantBySlug(slug);
    return this.multiTenant.reactivateTenant(tenant.id);
  }

  // ─── Task 21.6: Deployment Verification ──────────────────────────────────

  /**
   * GET /multi-tenant/deployment/replication-lag
   *
   * Verify replication lag across all configured cloud regions.
   *
   * AC: "< 5s replication lag verified."
   */
  @Get('deployment/replication-lag')
  async getReplicationLag(@Query() dto: MultiRegionDeploymentDto) {
    const providers = dto.cloudProviders ?? ['AWS', 'AZURE', 'GCP'];
    return this.multiTenant.verifyReplicationLag(providers);
  }

  // ─── Integration Test ─────────────────────────────────────────────────────

  /**
   * POST /multi-tenant/integration-test
   *
   * Run the Sprint 21 integration test. Verifies all 6 tasks.
   */
  @Post('integration-test')
  async runIntegrationTest() {
    return this.multiTenant.runIntegrationTest(MultiTenantController.SYSTEM_AGENT_ID);
  }
}
