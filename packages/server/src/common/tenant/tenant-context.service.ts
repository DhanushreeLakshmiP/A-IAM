/**
 * TenantContextService — AsyncLocalStorage-based per-request tenant propagation.
 *
 * OWASP A01 (Broken Access Control) / Sprint 21 Task 21.1:
 * Row-level security requires every Prisma query to be scoped to the caller's
 * tenantId.  Without a mechanism to propagate the tenant across service boundaries
 * — without threading it through every method signature — cross-tenant data
 * leakage is possible in any service that calls `findMany` / `count` / `deleteMany`
 * without an explicit tenantId WHERE clause.
 *
 * This service uses Node.js AsyncLocalStorage to store the active tenantId for
 * the duration of a single HTTP request.  The PrismaService query middleware
 * (prisma.service.ts) reads from this context and automatically adds
 * `WHERE tenant_id = ?` to all applicable queries.
 *
 * Usage:
 *   // In a NestJS interceptor or middleware (runs per request):
 *   tenantContext.run({ tenantId: 'abc', isPlatformAdmin: false }, () => next.handle());
 *
 *   // In any service (no extra arguments needed):
 *   const context = tenantContext.getContext(); // returns active tenant or null
 */
import { Injectable } from '@nestjs/common';
import { AsyncLocalStorage } from 'async_hooks';

export interface TenantContext {
  tenantId: string;
  /** Platform admins bypass the tenant filter and can query across all tenants. */
  isPlatformAdmin: boolean;
}

@Injectable()
export class TenantContextService {
  private readonly storage = new AsyncLocalStorage<TenantContext>();

  /**
   * Execute `fn` within a tenant-scoped async context.
   * Every async operation started inside `fn` inherits this context.
   */
  run<T>(context: TenantContext, fn: () => T): T {
    return this.storage.run(context, fn);
  }

  /**
   * Return the active tenant context for the current request, or null if
   * no context has been established (e.g., background jobs, health probes).
   */
  getContext(): TenantContext | null {
    return this.storage.getStore() ?? null;
  }

  /**
   * Convenience: return only the tenantId, or null.
   */
  getTenantId(): string | null {
    return this.storage.getStore()?.tenantId ?? null;
  }

  /**
   * Returns true if the current caller is a platform admin
   * (cross-tenant reads are permitted).
   */
  isPlatformAdmin(): boolean {
    return this.storage.getStore()?.isPlatformAdmin ?? false;
  }
}
