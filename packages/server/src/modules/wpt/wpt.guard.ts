import {
  Injectable,
  CanActivate,
  ExecutionContext,
  UnauthorizedException,
  Logger,
} from '@nestjs/common';
import { Request } from 'express';
import { WptService } from './wpt.service';
import { AuditService } from '../audit/audit.service';
import { PrismaService } from '../../prisma/prisma.service';
import { WPT_HEADER } from '@agentiam/shared';

/**
 * WPT Validation Guard — Sprint 5, Task 5.3
 *
 * NestJS guard that validates the Workload-Proof-Token header on incoming
 * requests. Ensures the WPT is valid, not expired, not replayed, and bound
 * to the current HTTP request method and URI.
 *
 * Usage: Apply to controllers or routes that require WPT authentication:
 *   @UseGuards(WptGuard)
 */
@Injectable()
export class WptGuard implements CanActivate {
  private readonly logger = new Logger(WptGuard.name);

  constructor(
    private readonly wptService: WptService,
    private readonly auditService: AuditService,
    private readonly prisma: PrismaService,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const request = context.switchToHttp().getRequest<Request>();

    // Extract WPT from header
    const token = request.headers[WPT_HEADER.toLowerCase()] as string;
    if (!token) {
      throw new UnauthorizedException(`Missing ${WPT_HEADER} header`);
    }

    // Determine expected audience from the request host
    const audience = this.buildAudience(request);

    // Validate the WPT
    const result = await this.wptService.validate(
      token,
      audience,
      request.method,
      request.path,
    );

    if (!result.valid) {
      // Try to extract SPIFFE ID for audit even from invalid token
      await this.emitAuthFailure(result.spiffeId || 'unknown', result.error || 'Unknown error');
      throw new UnauthorizedException(`WPT validation failed: ${result.error}`);
    }

    // Attach authenticated identity to request for downstream use
    (request as any).agentIdentity = {
      spiffeId: result.spiffeId,
      authMethod: 'WPT',
      claims: result.claims,
    };

    // Emit success audit
    const agentId = await this.resolveAgentId(result.spiffeId!);
    if (agentId) {
      await this.auditService.emit({
        agentId,
        resource: request.path,
        action: 'AUTH_SUCCESS',
        authorizationDecision: 'ALLOW',
        metadata: {
          authMethod: 'WPT',
          jti: result.claims!.jti,
          audience: result.claims!.aud,
        },
      });
    }

    return true;
  }

  private buildAudience(request: Request): string {
    const host = request.get('host') || 'localhost';
    const protocol = request.protocol || 'https';
    return `${protocol}://${host}`;
  }

  private async emitAuthFailure(spiffeId: string, reason: string): Promise<void> {
    const agentId = await this.resolveAgentId(spiffeId);
    if (agentId) {
      await this.auditService.emit({
        agentId,
        resource: 'wpt-authentication',
        action: 'AUTH_FAILURE',
        authorizationDecision: 'DENY',
        metadata: { authMethod: 'WPT', reason },
      });
    }
    this.logger.warn(`WPT auth failure: ${spiffeId} — ${reason}`);
  }

  private async resolveAgentId(spiffeId: string): Promise<string | null> {
    if (!spiffeId || spiffeId === 'unknown') return null;
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId },
      select: { id: true },
    });
    return agent?.id || null;
  }
}
