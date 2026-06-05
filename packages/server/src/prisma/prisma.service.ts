/**
 * PrismaService — NestJS wrapper for PrismaClient with tenant-isolation middleware.
 *
 * OWASP A01 (Broken Access Control) / Sprint 21 Task 21.1:
 * Multi-tenant row-level security (RLS) is enforced via a Prisma query middleware
 * that automatically injects a `tenantId` WHERE clause into every `findMany`,
 * `findFirst`, `count`, `updateMany`, and `deleteMany` operation on tenant-scoped
 * models whenever a tenant context is active (see TenantContextService).
 *
 * Models that carry tenantId: Agent, DelegationChain, AgentCredential.
 * Add model names (camelCase) to TENANT_SCOPED_MODELS as new models gain the column.
 *
 * Platform administrators (isPlatformAdmin=true) bypass the filter so they can
 * perform cross-tenant operations.
 *
 * Background jobs running outside of an HTTP request (no active context) receive
 * unfiltered results — intentional for system-level operations.
 */
import {
  Injectable,
  OnModuleInit,
  OnModuleDestroy,
  Logger,
  Optional,
} from '@nestjs/common';
import { PrismaClient } from '@prisma/client';
import { TenantContextService } from '../common/tenant/tenant-context.service';

/**
 * Prisma model names (lowercase, matching Prisma's internal model name) for
 * tables that have a `tenantId` column and must be automatically tenant-scoped.
 */
const TENANT_SCOPED_MODELS = new Set([
  'agent',
  'delegationchain',
  'agentcredential',
]);

/**
 * Prisma operations that query/mutate multiple rows and therefore need the
 * tenantId filter injected.
 */
const SCOPED_OPERATIONS = new Set([
  'findMany',
  'findFirst',
  'count',
  'updateMany',
  'deleteMany',
]);

@Injectable()
export class PrismaService extends PrismaClient implements OnModuleInit, OnModuleDestroy {
  private readonly logger = new Logger(PrismaService.name);

  constructor(
    /**
     * TenantContextModule is @Global so it is present in every NestJS app context.
     * @Optional() prevents unit-test suites that don't import TenantContextModule
     * from failing to construct PrismaService.
     */
    @Optional() private readonly tenantContext?: TenantContextService,
  ) {
    super();
    this.installTenantMiddleware();
  }

  async onModuleInit() {
    await this.$connect();
  }

  async onModuleDestroy() {
    await this.$disconnect();
  }

  // ─── Tenant isolation query middleware ────────────────────────────────────────

  private installTenantMiddleware(): void {
    if (!this.tenantContext) {
      // No context service injected (isolated unit test) — skip.
      return;
    }

    const tenantCtx = this.tenantContext;
    const logger = this.logger;

    (this as PrismaClient).$use(async (params: any, next: any) => {
      const model = (params.model ?? '').toLowerCase();
      const op = params.action;

      // Only intercept models and operations that need tenant scoping.
      if (!TENANT_SCOPED_MODELS.has(model) || !SCOPED_OPERATIONS.has(op)) {
        return next(params);
      }

      const ctx = tenantCtx.getContext();

      if (!ctx) {
        // No active tenant context — background job or unauthenticated path.
        return next(params);
      }

      if (ctx.isPlatformAdmin) {
        // Platform admins have cross-tenant access.
        return next(params);
      }

      // Ensure `args` and `args.where` exist.
      if (!params.args) params.args = {};
      if (!params.args.where) params.args.where = {};

      // Detect and override cross-tenant filter attempts.
      const existingFilter = params.args.where.tenantId;
      if (existingFilter && existingFilter !== ctx.tenantId) {
        logger.warn(
          `Tenant isolation enforced: caller=${ctx.tenantId} ` +
            `tried to query tenantId=${existingFilter} ` +
            `model=${params.model} op=${op}`,
        );
      }

      // Inject (or override) with the caller's tenantId.
      params.args.where.tenantId = ctx.tenantId;

      return next(params);
    });
  }
}
