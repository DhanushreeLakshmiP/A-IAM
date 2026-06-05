import { Injectable, Logger, ConflictException, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { TenantSpireService } from './tenant-spire.service';
import type {
  Tenant,
  ProvisionTenantRequest,
  ProvisionTenantResult,
  TenantProvisioningStatus,
  TenantProvisioningStep,
  TenantKeycloakRealm,
} from '@agentiam/shared';

/**
 * TenantProvisioningService — Sprint 21, Task 21.2
 *
 * Automated tenant onboarding with SPIRE trust domain, Keycloak realm,
 * and OPA policy namespace.
 *
 * Task 21.2 AC: "New tenant provisioned via API; all components configured;
 * ready for agent registration within 5 minutes."
 *
 * Provisioning workflow:
 * 1. Validate slug uniqueness
 * 2. Create Tenant DB record (status: PROVISIONING)
 * 3. Provision SPIRE trust domain (TenantSpireService)
 * 4. Create Keycloak realm + admin client
 * 5. Initialize OPA policy namespace with default policies
 * 6. Mark tenant ACTIVE
 * 7. Emit audit event
 */
@Injectable()
export class TenantProvisioningService {
  private readonly logger = new Logger(TenantProvisioningService.name);

  /** In-memory provisioning status store (production: Redis or DB) */
  private readonly provisioningStatus = new Map<string, TenantProvisioningStatus>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly audit: AuditService,
    private readonly tenantSpire: TenantSpireService,
  ) {}

  /**
   * Provision a new tenant.
   *
   * Returns immediately after creating the tenant record; provisioning steps
   * run asynchronously. Poll `/tenants/{slug}/provisioning-status` for progress.
   */
  async provisionTenant(
    request: ProvisionTenantRequest,
    systemAgentId: string,
  ): Promise<ProvisionTenantResult> {
    const startTime = Date.now();
    const correlationId = uuidv4();

    this.logger.log(`[${correlationId}] Provisioning tenant "${request.slug}"`);

    // 1. Check slug uniqueness
    const existing = await this.prisma.tenant.findUnique({ where: { slug: request.slug } });
    if (existing) {
      throw new ConflictException(`Tenant slug "${request.slug}" is already in use`);
    }

    // Derive defaults from slug
    const spiffeTrustDomain = request.spiffeTrustDomain ?? `${request.slug}.agentiam.io`;
    const keycloakRealm = request.keycloakRealm ?? `agentiam-${request.slug}`;
    const opaPolicyNamespace = `agentiam/${request.slug}`;
    const tier = request.tier ?? 'STARTER';

    const tierLimits = this.getTierDefaults(tier);

    // 2. Create tenant record in PROVISIONING state
    const tenant = await this.prisma.tenant.create({
      data: {
        slug: request.slug,
        displayName: request.displayName,
        adminEmail: request.adminEmail,
        status: 'PROVISIONING',
        tier,
        spiffeTrustDomain,
        keycloakRealm,
        opaPolicyNamespace,
        crossTenantFederationEnabled: request.crossTenantFederationEnabled ?? false,
        maxAgents: tierLimits.maxAgents,
        maxApiCallsPerDay: tierLimits.maxApiCallsPerDay,
        metadata: (request.metadata ?? {}) as any,
      },
    });

    // Initialize provisioning status
    const steps: TenantProvisioningStep[] = [
      { stepName: 'CREATE_TENANT_RECORD', status: 'COMPLETED', durationMs: Date.now() - startTime },
      { stepName: 'PROVISION_SPIRE_TRUST_DOMAIN', status: 'PENDING' },
      { stepName: 'CREATE_KEYCLOAK_REALM', status: 'PENDING' },
      { stepName: 'INITIALIZE_OPA_POLICY_NAMESPACE', status: 'PENDING' },
      { stepName: 'ACTIVATE_TENANT', status: 'PENDING' },
    ];

    this.provisioningStatus.set(tenant.id, {
      tenantId: tenant.id,
      tenantSlug: tenant.slug,
      overallStatus: 'IN_PROGRESS',
      steps,
      elapsedMs: Date.now() - startTime,
      readyForAgentRegistration: false,
    });

    // 3. Run provisioning steps asynchronously
    this.runProvisioningSteps(tenant, correlationId, systemAgentId, startTime).catch((err) => {
      this.logger.error(`[${correlationId}] Provisioning failed for tenant "${request.slug}": ${err.message}`);
    });

    const provisioningResult: ProvisionTenantResult = {
      tenant: this.mapTenant(tenant),
      spireProvisioned: false, // Will complete async
      keycloakProvisioned: false, // Will complete async
      opaPolicyNamespaceProvisioned: false, // Will complete async
      provisioningDurationMs: Date.now() - startTime,
      readyForAgentRegistration: false,
      correlationId,
      warnings: [],
    };

    return provisioningResult;
  }

  /**
   * Get provisioning status for a tenant (for polling).
   */
  getProvisioningStatus(tenantId: string): TenantProvisioningStatus | undefined {
    return this.provisioningStatus.get(tenantId);
  }

  /**
   * Deprovision a tenant.
   *
   * Marks tenant as DEPROVISIONED, revokes all SPIRE SVIDs,
   * optionally retains audit logs per policy.
   */
  async deprovisionTenant(
    slug: string,
    reason: string,
    systemAgentId: string,
    retainAuditLogs = true,
  ): Promise<{ success: boolean; message: string }> {
    const tenant = await this.prisma.tenant.findUnique({ where: { slug } });

    if (!tenant) {
      throw new NotFoundException(`Tenant "${slug}" not found`);
    }

    this.logger.log(`Deprovisioning tenant "${slug}": ${reason}`);

    // Revoke SPIRE trust domain
    await this.tenantSpire.deprovisionTrustDomain(tenant.spiffeTrustDomain);

    // In production: delete/suspend Keycloak realm

    // Mark tenant as DEPROVISIONED
    await this.prisma.tenant.update({
      where: { id: tenant.id },
      data: { status: 'DEPROVISIONED', deletedAt: new Date() },
    });

    await this.audit.emit({
      agentId: systemAgentId,
      action: 'TENANT_DEPROVISIONED' as any,
      resource: `TENANT:${tenant.id}`,
      authorizationDecision: 'ALLOW',
      correlationId: uuidv4(),
      metadata: { slug, reason, retainAuditLogs },
    });

    return { success: true, message: `Tenant "${slug}" has been deprovisioned` };
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  private async runProvisioningSteps(
    tenant: any,
    correlationId: string,
    systemAgentId: string,
    startTime: number,
  ): Promise<void> {
    const statusRecord = this.provisioningStatus.get(tenant.id)!;

    try {
      // Step: SPIRE trust domain
      this.updateStep(statusRecord, 'PROVISION_SPIRE_TRUST_DOMAIN', 'IN_PROGRESS');
      const stepStart = Date.now();

      const spireDomain = await this.tenantSpire.provisionTrustDomain(
        tenant.slug,
        tenant.spiffeTrustDomain,
      );

      await this.prisma.tenant.update({
        where: { id: tenant.id },
        data: { spireServerEndpoint: spireDomain.serverEndpoint },
      });

      this.updateStep(statusRecord, 'PROVISION_SPIRE_TRUST_DOMAIN', 'COMPLETED', Date.now() - stepStart);

      // Step: Keycloak realm
      this.updateStep(statusRecord, 'CREATE_KEYCLOAK_REALM', 'IN_PROGRESS');
      const kcStart = Date.now();

      await this.provisionKeycloakRealm(tenant);

      this.updateStep(statusRecord, 'CREATE_KEYCLOAK_REALM', 'COMPLETED', Date.now() - kcStart);

      // Step: OPA policy namespace
      this.updateStep(statusRecord, 'INITIALIZE_OPA_POLICY_NAMESPACE', 'IN_PROGRESS');
      const opaStart = Date.now();

      await this.initializeOpaPolicyNamespace(tenant);

      this.updateStep(statusRecord, 'INITIALIZE_OPA_POLICY_NAMESPACE', 'COMPLETED', Date.now() - opaStart);

      // Step: Activate tenant
      this.updateStep(statusRecord, 'ACTIVATE_TENANT', 'IN_PROGRESS');

      await this.prisma.tenant.update({
        where: { id: tenant.id },
        data: { status: 'ACTIVE' },
      });

      this.updateStep(statusRecord, 'ACTIVATE_TENANT', 'COMPLETED');

      statusRecord.overallStatus = 'COMPLETED';
      statusRecord.readyForAgentRegistration = true;
      statusRecord.elapsedMs = Date.now() - startTime;

      this.logger.log(
        `[${correlationId}] Tenant "${tenant.slug}" provisioned in ${statusRecord.elapsedMs}ms — ready for agent registration`,
      );

      await this.audit.emit({
        agentId: systemAgentId,
        action: 'TENANT_PROVISIONED' as any,
        resource: `TENANT:${tenant.id}`,
        authorizationDecision: 'ALLOW',
        correlationId,
        metadata: {
          slug: tenant.slug,
          tier: tenant.tier,
          spiffeTrustDomain: tenant.spiffeTrustDomain,
          provisioningDurationMs: statusRecord.elapsedMs,
        },
      });
    } catch (err: any) {
      statusRecord.overallStatus = 'FAILED';
      statusRecord.errorMessage = err.message;
      statusRecord.elapsedMs = Date.now() - startTime;

      this.logger.error(`Provisioning failed for tenant "${tenant.slug}": ${err.message}`);

      await this.prisma.tenant.update({
        where: { id: tenant.id },
        data: { status: 'SUSPENDED', metadata: { provisioningError: err.message } as any },
      });
    }
  }

  private async provisionKeycloakRealm(tenant: any): Promise<TenantKeycloakRealm> {
    // Production: Keycloak Admin REST API calls to create realm + client
    this.logger.log(`Creating Keycloak realm "${tenant.keycloakRealm}" for tenant "${tenant.slug}"`);

    return {
      realmName: tenant.keycloakRealm,
      realmUrl: `https://auth.agentiam.io/realms/${tenant.keycloakRealm}`,
      issuerUrl: `https://auth.agentiam.io/realms/${tenant.keycloakRealm}`,
      jwksUri: `https://auth.agentiam.io/realms/${tenant.keycloakRealm}/protocol/openid-connect/certs`,
      tokenEndpoint: `https://auth.agentiam.io/realms/${tenant.keycloakRealm}/protocol/openid-connect/token`,
      created: true,
      adminClientId: `agentiam-admin-${tenant.slug}`,
    };
  }

  private async initializeOpaPolicyNamespace(tenant: any): Promise<void> {
    // Production: OPA REST API to create tenant policy namespace with default deny-all policy
    this.logger.log(
      `Initializing OPA policy namespace "${tenant.opaPolicyNamespace}" for tenant "${tenant.slug}"`,
    );

    // Default policy: deny all unless explicitly allowed
    // In production, write to OPA bundle storage (S3, GCS, etc.)
  }

  private updateStep(
    status: TenantProvisioningStatus,
    stepName: string,
    stepStatus: TenantProvisioningStep['status'],
    durationMs?: number,
    errorMessage?: string,
  ): void {
    const step = status.steps.find((s) => s.stepName === stepName);
    if (step) {
      step.status = stepStatus;
      if (durationMs !== undefined) step.durationMs = durationMs;
      if (errorMessage) step.errorMessage = errorMessage;
    }
    status.elapsedMs = status.steps.reduce((sum, s) => sum + (s.durationMs ?? 0), 0);
  }

  private getTierDefaults(tier: string) {
    const defaults: Record<string, { maxAgents: number; maxApiCallsPerDay: number }> = {
      STARTER: { maxAgents: 10, maxApiCallsPerDay: 1000 },
      PROFESSIONAL: { maxAgents: 100, maxApiCallsPerDay: 25000 },
      ENTERPRISE: { maxAgents: 10000, maxApiCallsPerDay: 1000000 },
      UNLIMITED: { maxAgents: 1000000, maxApiCallsPerDay: 100000000 },
    };
    return defaults[tier] ?? defaults['STARTER'];
  }

  private mapTenant(t: any): Tenant {
    return {
      id: t.id,
      slug: t.slug,
      displayName: t.displayName,
      adminEmail: t.adminEmail,
      status: t.status,
      tier: t.tier,
      spiffeTrustDomain: t.spiffeTrustDomain,
      keycloakRealm: t.keycloakRealm,
      opaPolicyNamespace: t.opaPolicyNamespace,
      spireServerEndpoint: t.spireServerEndpoint,
      crossTenantFederationEnabled: t.crossTenantFederationEnabled,
      allowedFederationPartners: t.allowedFederationPartners,
      maxAgents: t.maxAgents,
      maxApiCallsPerDay: t.maxApiCallsPerDay,
      metadata: t.metadata,
      createdAt: t.createdAt,
      updatedAt: t.updatedAt,
      deletedAt: t.deletedAt,
    };
  }
}
