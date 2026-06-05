import { Module } from '@nestjs/common';
import { MultiTenantController } from './multi-tenant.controller';
import { MultiTenantService } from './multi-tenant.service';
import { TenantProvisioningService } from './tenant-provisioning.service';
import { TenantDataIsolationService } from './tenant-data-isolation.service';
import { TenantSpireService } from './tenant-spire.service';
import { TenantUsageMeteringService } from './tenant-usage-metering.service';
import { TenantAdminService } from './tenant-admin.service';

/**
 * MultiTenantModule — Sprint 21: Multi-Tenant SaaS & Data Isolation
 *
 * Phase 4 (Weeks 41–42): Enterprise Scale.
 *
 * Implements production-grade multi-tenancy for SaaS deployment model.
 *
 * Sprint 21 Tasks:
 * - Task 21.1: Multi-tenant data isolation (TenantDataIsolationService)
 *   Row-level security via tenantId FK; tenant A cannot read tenant B's data.
 *
 * - Task 21.2: Tenant provisioning API (TenantProvisioningService)
 *   Automated onboarding: SPIRE trust domain + Keycloak realm + OPA namespace.
 *   Ready for agent registration within 5 minutes.
 *
 * - Task 21.3: Tenant-scoped SPIRE trust domains (TenantSpireService)
 *   Each tenant gets isolated SPIFFE trust domain.
 *   Cross-tenant federation requires bilateral configuration.
 *
 * - Task 21.4: Tenant billing & usage metering (TenantUsageMeteringService)
 *   Per-tenant metric tracking; billing report generation; rate limit enforcement.
 *
 * - Task 21.5: Tenant admin console (TenantAdminService + MultiTenantController)
 *   Tenant-scoped views for tenant admins; platform-wide views for platform admins.
 *   RBAC enforced: PLATFORM_ADMIN | TENANT_ADMIN | TENANT_OPERATOR | TENANT_VIEWER.
 *
 * - Task 21.6: SaaS deployment automation
 *   Terraform/Pulumi IaC in /infrastructure/terraform/ for AWS, Azure, GCP.
 *   Active-active multi-region; < 5s replication lag.
 *
 * Dependencies:
 * - PrismaModule: @Global() — available without explicit import
 * - AuditModule: @Global() — available without explicit import
 * - ConfigModule: @Global() — available without explicit import
 */
@Module({
  controllers: [MultiTenantController],
  providers: [
    MultiTenantService,
    TenantProvisioningService,
    TenantDataIsolationService,
    TenantSpireService,
    TenantUsageMeteringService,
    TenantAdminService,
  ],
  exports: [
    MultiTenantService,
    TenantDataIsolationService,
    TenantUsageMeteringService,
    TenantAdminService,
  ],
})
export class MultiTenantModule {}
