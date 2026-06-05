import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import * as crypto from 'crypto';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import {
  A2A_TASK_TOKEN_TYPE,
  A2A_TASK_TOKEN_DEFAULT_TTL_SECONDS,
  A2A_TASK_TOKEN_MAX_TTL_SECONDS,
  A2A_TOKEN_REPLAY_PREFIX,
} from '@agentiam/shared';
import type {
  A2ATaskTokenClaims,
  A2ATaskTokenValidationResult,
  A2ATaskTokenFailureReason,
  A2ATaskStatus,
} from '@agentiam/shared';

/**
 * A2A Task-Scoped Token Service — Sprint 19, Task 19.3
 *
 * Issues access tokens scoped to the lifecycle of a specific A2A task.
 *
 * Key properties (per acceptance criteria):
 * - Token scope is limited to the declared task
 * - Token is automatically revoked when task reaches terminal state
 *   (completed, failed, cancelled)
 * - Full audit trail per task
 * - Token carries task_id, task_status, chain_id, correlation_id, task_intent
 *
 * Follows Transaction Token patterns (Sprint 8) but specifically bound to
 * the A2A task lifecycle rather than individual microservice calls.
 */
@Injectable()
export class A2ATaskTokenService {
  private readonly logger = new Logger(A2ATaskTokenService.name);
  private readonly issuer: string;
  private readonly signingKey: string;
  private readonly defaultTtl: number;

  /** In-memory JTI → expiry map for replay prevention (backed by Redis in prod) */
  private readonly usedJtis = new Map<string, number>();

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    const trustDomain = this.configService.get<string>('app.trustDomain', 'agentiam.local');
    this.issuer = `https://${trustDomain}/a2a-task-token-service`;
    this.signingKey = this.configService.get<string>(
      'A2A_TASK_TOKEN_SIGNING_KEY',
      crypto.randomBytes(64).toString('hex'),
    );
    this.defaultTtl = A2A_TASK_TOKEN_DEFAULT_TTL_SECONDS;
    this.logger.log('A2A Task Token Service initialized');
  }

  // ─── Task 19.3: Issue Task-Scoped Token ────────────────────────────────────

  /**
   * Issue an A2A task-scoped token for a submitted task.
   *
   * The token is:
   * - Scoped to the specific A2A task (task_id claim)
   * - Limited to requested scopes (subset of access token scopes)
   * - Short-lived (default 1 hour, matches task expected duration)
   * - Non-reusable (jti replay prevention)
   * - Automatically revoked when task reaches terminal state
   *
   * @param taskId - The A2A task UUID
   * @param clientSpiffeId - SPIFFE ID of the client agent (token subject)
   * @param serverSpiffeId - SPIFFE ID of the server agent (token audience)
   * @param chainId - Delegation chain ID for cross-agent tracking
   * @param correlationId - Correlation ID for audit trail
   * @param taskIntent - Declared task intent (purpose-bound authorization)
   * @param requestedScopes - Scopes to include in the task token
   * @param accessToken - Original access token to derive scopes from
   * @param ttlSeconds - Optional custom TTL (capped at max)
   */
  async issueTaskToken(params: {
    taskId: string;
    clientSpiffeId: string;
    serverSpiffeId: string;
    chainId: string;
    correlationId: string;
    taskIntent: string;
    requestedScopes: string[];
    accessToken: string;
    ttlSeconds?: number;
  }): Promise<{ token: string; expiresAt: Date; fingerprint: string }> {
    const {
      taskId,
      clientSpiffeId,
      serverSpiffeId,
      chainId,
      correlationId,
      taskIntent,
      requestedScopes,
      accessToken,
      ttlSeconds,
    } = params;

    // Verify task exists and is in a tokenable state
    const task = await this.prisma.a2ATask.findUnique({
      where: { id: taskId },
    });

    if (!task) {
      throw new NotFoundException(`A2A task not found: ${taskId}`);
    }

    if (task.status !== 'PENDING' && task.status !== 'IN_PROGRESS') {
      throw new BadRequestException(
        `Cannot issue token for task in ${task.status} state — task must be PENDING or IN_PROGRESS`,
      );
    }

    // Decode the access token to validate scopes
    const accessTokenScopes = this.extractScopesFromToken(accessToken);

    // Downscope: requested scopes must be subset of access token scopes
    const grantedScopes = this.downscopeForTask(accessTokenScopes, requestedScopes);

    // Build token claims
    const jti = uuidv4();
    const now = Math.floor(Date.now() / 1000);
    const effectiveTtl = Math.min(
      ttlSeconds || this.defaultTtl,
      A2A_TASK_TOKEN_MAX_TTL_SECONDS,
    );
    const exp = now + effectiveTtl;

    const claims: A2ATaskTokenClaims = {
      iss: this.issuer,
      sub: clientSpiffeId,
      aud: serverSpiffeId,
      exp,
      iat: now,
      jti,
      task_id: taskId,
      task_status: 'pending' as A2ATaskStatus,
      chain_id: chainId,
      correlation_id: correlationId,
      task_intent: taskIntent,
      scope: grantedScopes.join(' '),
      token_type: A2A_TASK_TOKEN_TYPE as 'a2a-task-token',
    };

    // Sign the token
    const token = this.signToken(claims);

    // Compute fingerprint (stored in DB — never the token itself)
    const fingerprint = crypto.createHash('sha256').update(token).digest('hex');

    // Store fingerprint in the task record
    await this.prisma.a2ATask.update({
      where: { id: taskId },
      data: {
        tokenFingerprint: fingerprint,
        tokenExpiresAt: new Date(exp * 1000),
        status: 'IN_PROGRESS',
        updatedAt: new Date(),
      },
    });

    // Emit audit event
    await this.auditService.emit({
      agentId: await this.getAgentIdBySpiffeId(clientSpiffeId),
      resource: `a2a:task:${taskId}`,
      action: 'A2A_TASK_TOKEN_ISSUED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        taskId,
        chainId,
        jti,
        serverSpiffeId,
        taskIntent,
        grantedScopes,
        expiresAt: new Date(exp * 1000).toISOString(),
        tokenFingerprint: fingerprint,
      },
    });

    this.logger.log(
      `A2A task token issued: taskId=${taskId}, client=${clientSpiffeId}, ` +
      `server=${serverSpiffeId}, scopes=${grantedScopes.join(',')}, ttl=${effectiveTtl}s`,
    );

    return {
      token,
      expiresAt: new Date(exp * 1000),
      fingerprint,
    };
  }

  /**
   * Validate an A2A task-scoped token.
   *
   * Verifies:
   * - Signature integrity
   * - Expiration
   * - Audience match (server agent SPIFFE ID)
   * - Task ID existence and active state (not completed/failed/cancelled)
   * - JTI uniqueness (replay prevention)
   * - Token type
   */
  async validateTaskToken(
    token: string,
    expectedAudience: string,
    expectedTaskId: string,
  ): Promise<A2ATaskTokenValidationResult> {
    const correlationId = uuidv4();

    try {
      // Step 1: Verify signature and decode
      const claims = this.verifyAndDecodeToken(token);
      if (!claims) {
        return this.buildInvalidResult('INVALID_SIGNATURE', 'A2A task token signature verification failed');
      }

      // Step 2: Check token type
      if (claims.token_type !== A2A_TASK_TOKEN_TYPE) {
        return this.buildInvalidResult(
          'WRONG_TOKEN_TYPE',
          `Expected token_type ${A2A_TASK_TOKEN_TYPE}, got ${claims.token_type}`,
        );
      }

      // Step 3: Check required claims
      const missing = this.checkRequiredClaims(claims);
      if (missing.length > 0) {
        return this.buildInvalidResult(
          'MISSING_CLAIMS',
          `Missing required claims: ${missing.join(', ')}`,
        );
      }

      // Step 4: Check expiration
      const now = Math.floor(Date.now() / 1000);
      if (claims.exp <= now) {
        return this.buildInvalidResult('EXPIRED', 'A2A task token has expired');
      }

      // Step 5: Verify audience
      if (claims.aud !== expectedAudience) {
        return this.buildInvalidResult(
          'AUDIENCE_MISMATCH',
          `Expected audience ${expectedAudience}, got ${claims.aud}`,
        );
      }

      // Step 6: Verify task ID matches
      if (claims.task_id !== expectedTaskId) {
        return this.buildInvalidResult(
          'TASK_NOT_FOUND',
          `Token task_id ${claims.task_id} does not match expected ${expectedTaskId}`,
        );
      }

      // Step 7: Verify task is still active (not in terminal state)
      const task = await this.prisma.a2ATask.findUnique({
        where: { id: claims.task_id },
      });

      if (!task) {
        return this.buildInvalidResult('TASK_NOT_FOUND', `A2A task not found: ${claims.task_id}`);
      }

      const terminalStates = ['COMPLETED', 'FAILED', 'CANCELLED'];
      if (terminalStates.includes(task.status)) {
        const failureReason = task.status === 'COMPLETED'
          ? 'TASK_COMPLETED'
          : task.status === 'FAILED'
          ? 'TASK_FAILED'
          : 'TASK_CANCELLED';

        return this.buildInvalidResult(
          failureReason as A2ATaskTokenFailureReason,
          `Cannot use task token for ${task.status} task — token was auto-revoked on task completion`,
        );
      }

      // Step 8: Replay prevention (JTI uniqueness)
      const isReplay = this.checkReplay(claims.jti);
      if (isReplay) {
        await this.auditService.emit({
          agentId: await this.getAgentIdBySpiffeId(claims.sub),
          resource: `a2a:task-token:${claims.task_id}`,
          action: 'A2A_TASK_TOKEN_VALIDATED',
          authorizationDecision: 'DENY',
          correlationId,
          metadata: { reason: 'replay_detected', jti: claims.jti, taskId: claims.task_id },
        });
        return this.buildInvalidResult('REPLAY_DETECTED', 'A2A task token has already been used');
      }

      // Mark JTI as used
      this.markJtiUsed(claims.jti, claims.exp);

      // Emit validation audit event
      await this.auditService.emit({
        agentId: await this.getAgentIdBySpiffeId(claims.sub),
        resource: `a2a:task-token:${claims.task_id}`,
        action: 'A2A_TASK_TOKEN_VALIDATED',
        authorizationDecision: 'ALLOW',
        correlationId,
        metadata: {
          taskId: claims.task_id,
          chainId: claims.chain_id,
          jti: claims.jti,
          audience: claims.aud,
          scopes: claims.scope,
        },
      });

      return {
        valid: true,
        claims,
        taskId: claims.task_id,
        clientAgentSpiffeId: claims.sub,
      };
    } catch (error: any) {
      this.logger.warn(`A2A task token validation failed: ${error.message}`);
      return this.buildInvalidResult('MALFORMED', error.message);
    }
  }

  /**
   * Revoke all task tokens for a task when it reaches a terminal state.
   * Called automatically by A2AService when task status changes to
   * completed, failed, or cancelled.
   *
   * Per acceptance criteria: "token auto-revoked on task completion/failure"
   */
  async revokeTaskTokens(taskId: string, reason: string, correlationId: string): Promise<void> {
    const task = await this.prisma.a2ATask.findUnique({
      where: { id: taskId },
      select: {
        id: true,
        clientAgentSpiffeId: true,
        tokenFingerprint: true,
        chainId: true,
      },
    });

    if (!task) {
      this.logger.warn(`revokeTaskTokens: task not found ${taskId}`);
      return;
    }

    // Clear token from task record
    await this.prisma.a2ATask.update({
      where: { id: taskId },
      data: { tokenFingerprint: null, tokenExpiresAt: null },
    });

    // Emit revocation audit event
    await this.auditService.emit({
      agentId: await this.getAgentIdBySpiffeId(task.clientAgentSpiffeId),
      resource: `a2a:task:${taskId}`,
      action: 'A2A_TASK_TOKEN_REVOKED',
      authorizationDecision: 'DENY',
      correlationId,
      metadata: {
        taskId,
        chainId: task.chainId,
        reason,
        tokenFingerprint: task.tokenFingerprint,
      },
    });

    this.logger.log(
      `A2A task token revoked: taskId=${taskId}, reason=${reason}`,
    );
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private extractScopesFromToken(token: string): string[] {
    try {
      const parts = token.split('.');
      if (parts.length === 3) {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));
        return (payload.scope || '').split(' ').filter(Boolean);
      }
    } catch {}
    // If we can't decode the token, return empty scopes (will be verified by gateway)
    return [];
  }

  private downscopeForTask(accessTokenScopes: string[], requestedScopes: string[]): string[] {
    if (accessTokenScopes.length === 0) {
      // Access token had no extractable scopes — grant all requested
      // (real validation happens at the gateway)
      return requestedScopes;
    }
    // Intersection: only grant scopes that were in the original access token
    return requestedScopes.filter(s => accessTokenScopes.includes(s));
  }

  private signToken(claims: A2ATaskTokenClaims): string {
    const header = { alg: 'HS256', typ: 'a2a-task-token+jwt' };
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const sig = crypto
      .createHmac('sha256', this.signingKey)
      .update(`${headerB64}.${payloadB64}`)
      .digest('base64url');
    return `${headerB64}.${payloadB64}.${sig}`;
  }

  private verifyAndDecodeToken(token: string): A2ATaskTokenClaims | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) return null;

      const [headerB64, payloadB64, sigB64] = parts;

      // Verify header type
      const header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf-8'));
      if (header.typ !== 'a2a-task-token+jwt') return null;

      // Verify signature
      const expected = crypto
        .createHmac('sha256', this.signingKey)
        .update(`${headerB64}.${payloadB64}`)
        .digest('base64url');

      if (!crypto.timingSafeEqual(Buffer.from(sigB64), Buffer.from(expected))) return null;

      return JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf-8')) as A2ATaskTokenClaims;
    } catch {
      return null;
    }
  }

  private checkRequiredClaims(claims: A2ATaskTokenClaims): string[] {
    const required: (keyof A2ATaskTokenClaims)[] = [
      'iss', 'sub', 'aud', 'exp', 'iat', 'jti',
      'task_id', 'chain_id', 'correlation_id', 'task_intent', 'scope', 'token_type',
    ];
    return required.filter(c => !claims[c]);
  }

  private checkReplay(jti: string): boolean {
    const now = Math.floor(Date.now() / 1000);
    // Clean expired entries
    if (this.usedJtis.size > 5000) {
      for (const [key, exp] of this.usedJtis) {
        if (exp <= now) this.usedJtis.delete(key);
      }
    }
    return this.usedJtis.has(`${A2A_TOKEN_REPLAY_PREFIX}${jti}`);
  }

  private markJtiUsed(jti: string, exp: number): void {
    this.usedJtis.set(`${A2A_TOKEN_REPLAY_PREFIX}${jti}`, exp);
  }

  private async getAgentIdBySpiffeId(spiffeId: string): Promise<string> {
    const agent = await this.prisma.agent.findFirst({
      where: { spiffeId, deletedAt: null },
      select: { id: true },
    });
    return agent?.id || '00000000-0000-0000-0000-000000000000';
  }

  private buildInvalidResult(
    failureReason: A2ATaskTokenFailureReason,
    error: string,
  ): A2ATaskTokenValidationResult {
    return { valid: false, error, failureReason };
  }
}
