import { Module, Global } from '@nestjs/common';
import { TenantContextService } from './tenant-context.service';
import { TenantContextInterceptor } from './tenant-context.interceptor';

/**
 * TenantContextModule — globally available tenant-scoping infrastructure.
 *
 * Exports TenantContextService so PrismaService and feature services can inject
 * it without needing per-module imports.
 */
@Global()
@Module({
  providers: [TenantContextService, TenantContextInterceptor],
  exports: [TenantContextService, TenantContextInterceptor],
})
export class TenantContextModule {}
