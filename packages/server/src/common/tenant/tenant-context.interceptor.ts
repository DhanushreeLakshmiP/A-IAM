/**
 * TenantContextInterceptor — extracts tenantId from the validated JWT and
 * installs it into TenantContextService for the lifetime of the request.
 *
 * The interceptor reads the `tenant_id` claim from the Bearer token that was
 * already decoded and verified by the authentication layer.  It then wraps
 * the downstream handler in TenantContextService.run() so that all Prisma
 * queries made during this request are automatically scoped.
 *
 * Apply globally in main.ts via:
 *   app.useGlobalInterceptors(new TenantContextInterceptor(tenantContextService));
 *
 * Or per-module via:
 *   { provide: APP_INTERCEPTOR, useClass: TenantContextInterceptor }
 */
import {
  Injectable,
  NestInterceptor,
  ExecutionContext,
  CallHandler,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { Request } from 'express';
import { TenantContextService } from './tenant-context.service';

/** JWT claim name that carries the tenant identifier. */
const TENANT_CLAIM = 'tenant_id';
/** JWT claim that marks a platform administrator. */
const PLATFORM_ADMIN_CLAIM = 'platform_admin';

@Injectable()
export class TenantContextInterceptor implements NestInterceptor {
  constructor(private readonly tenantContext: TenantContextService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<unknown> {
    const req = context.switchToHttp().getRequest<Request & { user?: Record<string, unknown> }>();

    // `req.user` is populated by the auth guard / JWT strategy after token verification.
    const user = req.user;

    if (!user) {
      // Unauthenticated request — no tenant context set; individual guards will
      // reject the request if authentication is required.
      return next.handle();
    }

    const tenantId = user[TENANT_CLAIM] as string | undefined;
    const isPlatformAdmin = Boolean(user[PLATFORM_ADMIN_CLAIM]);

    if (!tenantId && !isPlatformAdmin) {
      // Token has no tenant claim and is not a platform admin.
      // Allow the request through — service-level guards decide whether to reject.
      return next.handle();
    }

    return new Observable((subscriber) => {
      this.tenantContext.run(
        {
          tenantId: tenantId ?? 'platform',
          isPlatformAdmin,
        },
        () => {
          next
            .handle()
            .subscribe({
              next: (val) => subscriber.next(val),
              error: (err) => subscriber.error(err),
              complete: () => subscriber.complete(),
            });
        },
      );
    });
  }
}
