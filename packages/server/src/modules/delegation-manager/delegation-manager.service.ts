import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  ForbiddenException,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash, randomUUID } from 'crypto';
import * as crypto from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  DelegationChainClaims,
  DelegationHop,
  OboTokenExchangeResponse,
  DelegationValidationResult,
  DelegationTreeNode,
} from '@agentiam/shared';
import {
  MAX_DELEGATION_DEPTH,
  OBO_TOKEN_DEFAULT_TTL_SECONDS,
} from '@agentiam/shared';

/**
 * Delegation Manager Service — Sprint 9, Tasks 9.1–9.4
 *
 * Implements:
 * - Task 9.1: OAuth 2.0 Token Exchange (RFC 8693) for On-Behalf-Of delegation
 * - Task 9.2: Delegation depth limits, scope attenuation enforcement
 * - Task 9.3: Delegation chain serialization in access tokens
 * - Task 9.4: Delegation tree visualization for admin console
 *
 * Per IETF draft-klrc-aiagent-auth-00 FR-8:
 * - OBO token issued with `act` claim chain; original user preserved in `sub`
 * - Delegation beyond max depth rejected
 * - Scope requests exceeding parent scope rejected
 * - Chain recorded for audit
 */
@Injectable()
export class DelegationManagerService {
  private readonly logger = new Logger(DelegationManagerService.name);
  private readonly issuer: string;
  private readonly signingKey: string;
  private readonly defaultTtl: number;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    const trustDomain = this.configService.get<string>('app.trustDomain', 'agentiam.local');
    this.issuer = `https://${trustDomain}/delegation-manager`;

    const configuredKey = this.configService.get<string>('DELEGATION_SIGNING_KEY');
    if (!configuredKey || configuredKey.length < 64) {
      throw new Error(
        'DELEGATION_SIGNING_KEY environment variable is required and must be at least 64 characters. ' +
        'Generate with: openssl rand -hex 64',
      );
    }
    this.signingKey = configuredKey;

    this.defaultTtl = OBO_TOKEN_DEFAULT_TTL_SECONDS;
    this.logger.log('Delegation Manager initialized');
  }

  // ─── Task 9.1: OAuth 2.0 Token Exchange (RFC 8693) for OBO ─────────────────

  /**
   * Perform On-Behalf-Of token exchange per RFC 8693.
   *
   * The requesting agent exchanges a user's (or parent agent's) access token
   * for a scoped OBO token. The resulting token preserves the original user
   * in `sub` and records the agent in `act.sub`.
   */
  async exchangeOboToken(params: {
    subjectToken: string;
    subjectTokenType: string;
    actorToken?: string;
    actorTokenType?: string;
    agentSpiffeId: string;
    requestedScopes?: string[];
    audience?: string;
    justification?: string;
  }): Promise<OboTokenExchangeResponse> {
    const correlationId = randomUUID();

    // Step 1: Validate the subject token
    const subjectClaims = this.decodeToken(params.subjectToken);
    if (!subjectClaims) {
      await this.auditService.emit({
        agentId: 'unknown',
        resource: 'delegation-manager:obo-exchange',
        action: 'OBO_TOKEN_EXCHANGE_FAILED',
        authorizationDecision: 'DENY',
        correlationId,
        metadata: { reason: 'Invalid or expired subject token' },
      });
      throw new UnauthorizedException('Invalid or expired subject token');
    }

    // Step 2: Verify the requesting agent exists and is active
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: params.agentSpiffeId, deletedAt: null },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) {
      throw new UnauthorizedException(`Agent not registered: ${params.agentSpiffeId}`);
    }
    if (agent.status !== 'ACTIVE') {
      throw new ForbiddenException(
        `Agent is not active (status: ${agent.status}). Only ACTIVE agents can perform OBO exchange.`,
      );
    }

    // Step 3: Extract existing delegation chain from subject token (if any)
    const existingChain = this.extractDelegationChain(subjectClaims);
    const currentDepth = existingChain ? existingChain.current_depth + 1 : 0;

    // Step 4: Validate delegation (Task 9.2)
    const maxDepth = agent.capabilityManifest?.maxDelegationDepth ?? 3;
    const subjectScopes = (subjectClaims.scope || '').split(' ').filter(Boolean);
    const requestedScopes = params.requestedScopes || subjectScopes;

    const validation = this.validateDelegation({
      currentDepth,
      maxDepth: Math.min(maxDepth, MAX_DELEGATION_DEPTH),
      requestedScopes,
      parentScopes: subjectScopes,
      agentSpiffeId: params.agentSpiffeId,
    });

    if (!validation.valid) {
      const auditAction =
        validation.failureReason === 'DEPTH_EXCEEDED'
          ? 'DELEGATION_DEPTH_EXCEEDED'
          : validation.failureReason === 'SCOPE_WIDENING'
            ? 'DELEGATION_SCOPE_VIOLATION'
            : 'DELEGATION_CHAIN_REJECTED';

      await this.auditService.emit({
        agentId: agent.id,
        delegatedSubject: subjectClaims.sub,
        resource: 'delegation-manager:obo-exchange',
        action: auditAction as any,
        authorizationDecision: 'DENY',
        correlationId,
        metadata: {
          reason: validation.error,
          failureReason: validation.failureReason,
          currentDepth,
          maxDepth,
          requestedScopes,
          parentScopes: subjectScopes,
        },
      });

      throw new ForbiddenException(validation.error);
    }

    // Step 5: Build delegation chain claims (Task 9.3)
    const chainId = existingChain?.chain_id || randomUUID();
    const rootDelegator = existingChain?.root_delegator || subjectClaims.sub || 'unknown';

    const newHop: DelegationHop = {
      actor: params.agentSpiffeId,
      delegator: existingChain
        ? existingChain.leaf_delegatee
        : subjectClaims.sub || 'unknown',
      scope: validation.effectiveScopes,
      timestamp: new Date(),
      depth: currentDepth,
    };

    const delegationChain: DelegationChainClaims = {
      chain_id: chainId,
      hops: [...(existingChain?.hops || []), newHop],
      max_depth: Math.min(maxDepth, MAX_DELEGATION_DEPTH),
      current_depth: currentDepth,
      root_delegator: rootDelegator,
      leaf_delegatee: params.agentSpiffeId,
    };

    // Step 6: Issue OBO token with `act` claim chain
    const now = Math.floor(Date.now() / 1000);
    const exp = now + this.defaultTtl;
    const jti = randomUUID();

    const tokenClaims: Record<string, any> = {
      iss: this.issuer,
      sub: rootDelegator,
      aud: params.audience || this.issuer,
      exp,
      iat: now,
      jti,
      scope: validation.effectiveScopes.join(' '),
      // RFC 8693 `act` claim: nested actor chain
      act: this.buildActorChain(delegationChain),
      // Custom delegation chain claim for full visibility
      delegation_chain: delegationChain,
      // Agent identity claims
      agent_id: agent.id,
      agent_spiffe_id: params.agentSpiffeId,
      human_sponsor: agent.humanSponsor?.email,
      attestation_level: agent.attestationLevel || 'BASIC',
    };

    const oboToken = this.signToken(tokenClaims);
    const tokenFingerprint = createHash('sha256').update(oboToken).digest('hex');

    // Step 7: Record delegation chain in database
    await this.prisma.delegationChain.create({
      data: {
        chainId,
        depth: currentDepth,
        delegatorId: newHop.delegator,
        delegateeId: params.agentSpiffeId,
        scopes: validation.effectiveScopes,
        parentScopes: subjectScopes,
        correlationId,
        tokenFingerprint,
        isActive: true,
        maxDepth: Math.min(maxDepth, MAX_DELEGATION_DEPTH),
        expiresAt: new Date(exp * 1000),
      },
    });

    // Step 8: Emit audit events
    await this.auditService.emit({
      agentId: agent.id,
      delegatedSubject: rootDelegator,
      resource: 'delegation-manager:obo-exchange',
      action: 'OBO_TOKEN_ISSUED',
      authorizationDecision: 'ALLOW',
      correlationId,
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        chainId,
        depth: currentDepth,
        maxDepth,
        scopes: validation.effectiveScopes,
        delegator: newHop.delegator,
        delegatee: params.agentSpiffeId,
        audience: params.audience,
        justification: params.justification,
        ttlSeconds: this.defaultTtl,
      },
    });

    await this.auditService.emit({
      agentId: agent.id,
      delegatedSubject: rootDelegator,
      resource: 'delegation-manager:chain',
      action: 'DELEGATION_CHAIN_CREATED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        chainId,
        totalHops: delegationChain.hops.length,
        chain: delegationChain.hops.map((h) => ({
          actor: h.actor,
          delegator: h.delegator,
          scopeCount: h.scope.length,
          depth: h.depth,
        })),
      },
    });

    this.logger.log(
      `OBO token issued: chain=${chainId}, depth=${currentDepth}/${maxDepth}, ` +
      `agent=${agent.name} (${params.agentSpiffeId}), scopes=${validation.effectiveScopes.join(' ')}`,
    );

    const issuedAt = new Date(now * 1000);
    const expiresAt = new Date(exp * 1000);

    return {
      accessToken: oboToken,
      tokenType: 'Bearer',
      expiresIn: this.defaultTtl,
      scope: validation.effectiveScopes.join(' '),
      issuedAt,
      expiresAt,
      delegationChain,
      agentSpiffeId: params.agentSpiffeId,
      agentId: agent.id,
      delegatedSubject: rootDelegator,
      humanSponsor: agent.humanSponsor?.email || 'unknown',
    };
  }

  // ─── Task 9.2: Delegation Depth Limits & Scope Attenuation ─────────────────

  /**
   * Validate a delegation request against depth limits and scope attenuation rules.
   *
   * Rules:
   * - Delegation beyond max depth is rejected
   * - Requested scopes must be a subset of parent scopes (can only narrow, never widen)
   * - Agent must be active and authorized to delegate
   */
  validateDelegation(params: {
    currentDepth: number;
    maxDepth: number;
    requestedScopes: string[];
    parentScopes: string[];
    agentSpiffeId: string;
  }): DelegationValidationResult {
    // Check depth limit
    if (params.currentDepth >= params.maxDepth) {
      return {
        valid: false,
        currentDepth: params.currentDepth,
        maxDepth: params.maxDepth,
        effectiveScopes: [],
        error: `Delegation depth limit exceeded: ${params.currentDepth} >= max ${params.maxDepth}`,
        failureReason: 'DEPTH_EXCEEDED' as any,
      };
    }

    // Check scope attenuation (scopes can only narrow, never widen)
    if (params.parentScopes.length > 0) {
      const wideningScopes = params.requestedScopes.filter(
        (s) => !params.parentScopes.includes(s),
      );
      if (wideningScopes.length > 0) {
        return {
          valid: false,
          currentDepth: params.currentDepth,
          maxDepth: params.maxDepth,
          effectiveScopes: [],
          error: `Scope widening rejected: ${wideningScopes.join(', ')} not in parent scopes`,
          failureReason: 'SCOPE_WIDENING' as any,
        };
      }
    }

    // Effective scopes are the intersection of requested and parent scopes
    const effectiveScopes =
      params.parentScopes.length > 0
        ? params.requestedScopes.filter((s) => params.parentScopes.includes(s))
        : params.requestedScopes;

    return {
      valid: true,
      currentDepth: params.currentDepth,
      maxDepth: params.maxDepth,
      effectiveScopes,
    };
  }

  // ─── Task 9.3: Delegation Chain Serialization ──────────────────────────────

  /**
   * Extract and deserialize delegation chain from an access token.
   *
   * Returns the full chain of {actor, delegator, scope, timestamp} tuples
   * visible in token claims for audit and introspection.
   */
  introspectDelegationChain(accessToken: string): DelegationChainClaims | null {
    const claims = this.decodeToken(accessToken);
    if (!claims) return null;
    return this.extractDelegationChain(claims);
  }

  // ─── Task 9.4: Delegation Visualization ────────────────────────────────────

  /**
   * Get a delegation tree for an agent or chain.
   *
   * Returns a tree view showing agent → sub-agent → tool delegation chains
   * with scope narrowing at each hop.
   */
  async getDelegationTree(params: {
    chainId?: string;
    agentSpiffeId?: string;
    activeOnly?: boolean;
  }): Promise<DelegationTreeNode[]> {
    const where: any = {};
    if (params.chainId) where.chainId = params.chainId;
    if (params.agentSpiffeId) {
      where.OR = [
        { delegatorId: params.agentSpiffeId },
        { delegateeId: params.agentSpiffeId },
      ];
    }
    if (params.activeOnly !== false) {
      where.isActive = true;
      where.expiresAt = { gt: new Date() };
    }

    const chains = await this.prisma.delegationChain.findMany({
      where,
      orderBy: [{ chainId: 'asc' }, { depth: 'asc' }],
    });

    // Group by chainId and build trees
    const chainGroups = new Map<string, typeof chains>();
    for (const chain of chains) {
      const existing = chainGroups.get(chain.chainId) || [];
      existing.push(chain);
      chainGroups.set(chain.chainId, existing);
    }

    const trees: DelegationTreeNode[] = [];
    for (const [, hops] of chainGroups) {
      const tree = await this.buildDelegationTree(hops);
      if (tree) trees.push(tree);
    }

    return trees;
  }

  /**
   * Query delegation chains with filters.
   */
  async queryDelegationChains(params: {
    delegatorId?: string;
    delegateeId?: string;
    chainId?: string;
    activeOnly?: boolean;
    limit?: number;
    offset?: number;
  }) {
    const where: any = {};
    if (params.delegatorId) where.delegatorId = params.delegatorId;
    if (params.delegateeId) where.delegateeId = params.delegateeId;
    if (params.chainId) where.chainId = params.chainId;
    if (params.activeOnly !== false) {
      where.isActive = true;
      where.expiresAt = { gt: new Date() };
    }

    const [chains, total] = await Promise.all([
      this.prisma.delegationChain.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        take: params.limit || 20,
        skip: params.offset || 0,
      }),
      this.prisma.delegationChain.count({ where }),
    ]);

    return { chains, total, limit: params.limit || 20, offset: params.offset || 0 };
  }

  /**
   * Revoke a delegation chain.
   */
  async revokeDelegationChain(chainId: string, reason?: string): Promise<void> {
    const chains = await this.prisma.delegationChain.findMany({
      where: { chainId, isActive: true },
    });

    if (chains.length === 0) {
      throw new NotFoundException(`No active delegation chain found: ${chainId}`);
    }

    await this.prisma.delegationChain.updateMany({
      where: { chainId },
      data: { isActive: false },
    });

    // Emit audit events for each hop
    for (const chain of chains) {
      await this.auditService.emit({
        agentId: chain.delegateeId,
        delegatedSubject: chain.delegatorId,
        resource: 'delegation-manager:revoke',
        action: 'DELEGATION_CHAIN_REJECTED',
        correlationId: chain.correlationId,
        metadata: {
          chainId,
          depth: chain.depth,
          reason: reason || 'Manual revocation',
        },
      });
    }

    this.logger.log(`Delegation chain revoked: ${chainId} (${chains.length} hops), reason: ${reason || 'Manual'}`);
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  /**
   * Structurally validate and decode a JWT token.
   *
   * Full cryptographic signature verification is performed by the upstream gateway
   * (Keycloak JWKS or SPIRE). This method applies defense-in-depth checks:
   * rejects opaque tokens, tokens with alg:none, and tokens missing required claims.
   */
  private decodeToken(token: string): Record<string, any> | null {
    try {
      const parts = token.split('.');
      if (parts.length !== 3) {
        // Opaque tokens are rejected — the delegation manager requires verifiable JWTs.
        this.logger.warn('Rejected non-JWT subject token in OBO exchange');
        return null;
      }

      // Reject alg:none to prevent algorithm confusion attacks
      let header: Record<string, any>;
      try {
        header = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf-8'));
      } catch {
        return null;
      }
      if (!header.alg || header.alg === 'none') {
        this.logger.warn('Rejected subject token with missing or "none" algorithm in OBO exchange');
        return null;
      }

      const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));

      // Require standard claims
      if (!payload.sub || !payload.exp) {
        this.logger.warn('Rejected subject token missing sub or exp claims');
        return null;
      }

      const now = Math.floor(Date.now() / 1000);
      if (payload.exp < now) {
        return null;
      }

      return payload;
    } catch {
      return null;
    }
  }

  /**
   * Extract an existing delegation chain from token claims.
   */
  private extractDelegationChain(claims: Record<string, any>): DelegationChainClaims | null {
    if (claims.delegation_chain) {
      return claims.delegation_chain as DelegationChainClaims;
    }

    // Reconstruct from `act` claim if present
    if (claims.act) {
      const hops: DelegationHop[] = [];
      let currentAct = claims.act;
      let depth = 0;

      while (currentAct) {
        hops.unshift({
          actor: currentAct.sub,
          delegator: currentAct.act?.sub || claims.sub,
          scope: (currentAct.scope || claims.scope || '').split(' ').filter(Boolean),
          timestamp: new Date((currentAct.iat || claims.iat) * 1000),
          depth,
        });
        currentAct = currentAct.act;
        depth++;
      }

      return {
        chain_id: claims.chain_id || randomUUID(),
        hops,
        max_depth: claims.max_delegation_depth || MAX_DELEGATION_DEPTH,
        current_depth: hops.length,
        root_delegator: claims.sub,
        leaf_delegatee: hops[hops.length - 1]?.actor || claims.sub,
      };
    }

    return null;
  }

  /**
   * Build the RFC 8693 `act` claim chain (nested structure).
   *
   * The `act` claim follows this structure:
   * { sub: "agent-A", act: { sub: "agent-B", act: { sub: "original-user" } } }
   */
  private buildActorChain(chain: DelegationChainClaims): Record<string, any> {
    if (chain.hops.length === 0) {
      return { sub: chain.root_delegator };
    }

    // Build nested act claim from root to leaf
    let actClaim: Record<string, any> | undefined;

    for (let i = 0; i < chain.hops.length; i++) {
      const hop = chain.hops[i];
      const newAct: Record<string, any> = {
        sub: hop.actor,
        scope: hop.scope.join(' '),
        iat: Math.floor(hop.timestamp.getTime() / 1000),
      };
      if (actClaim) {
        newAct.act = actClaim;
      }
      actClaim = newAct;
    }

    return actClaim!;
  }

  /**
   * Build a delegation tree from database records.
   */
  private async buildDelegationTree(
    hops: Array<{
      chainId: string;
      depth: number;
      delegatorId: string;
      delegateeId: string;
      scopes: string[];
      isActive: boolean;
      createdAt: Date;
      expiresAt: Date;
    }>,
  ): Promise<DelegationTreeNode | null> {
    if (hops.length === 0) return null;

    const root = hops[0];

    // Look up agent info
    const agentIds = [...new Set(hops.flatMap((h) => [h.delegatorId, h.delegateeId]))];
    const agents = await this.prisma.agent.findMany({
      where: { spiffeId: { in: agentIds } },
      select: { spiffeId: true, name: true, agentType: true },
    }) as Array<{ spiffeId: string; name: string; agentType: string }>;
    const agentMap = new Map(agents.map((a: { spiffeId: string; name: string; agentType: string }) => [a.spiffeId, a]));

    const buildNode = (hop: typeof root, childHops: typeof hops): DelegationTreeNode => {
      const agentInfo = agentMap.get(hop.delegateeId);
      const children = childHops
        .filter((h) => h.depth === hop.depth + 1 && h.delegatorId === hop.delegateeId)
        .map((childHop) => buildNode(childHop, childHops));

      return {
        agentSpiffeId: hop.delegateeId,
        agentName: agentInfo?.name || hop.delegateeId,
        agentType: agentInfo?.agentType || 'UNKNOWN',
        scopes: hop.scopes,
        depth: hop.depth,
        isActive: hop.isActive,
        delegatedAt: hop.createdAt,
        expiresAt: hop.expiresAt,
        children,
      };
    };

    // Build root node from the delegator
    const rootAgent = agentMap.get(root.delegatorId) as { spiffeId: string; name: string; agentType: string } | undefined;
    return {
      agentSpiffeId: root.delegatorId,
      agentName: rootAgent?.name || root.delegatorId,
      agentType: rootAgent?.agentType || 'UNKNOWN',
      scopes: root.scopes,
      depth: 0,
      isActive: root.isActive,
      delegatedAt: root.createdAt,
      expiresAt: root.expiresAt,
      children: [buildNode(root, hops)],
    };
  }

  /**
   * Sign a token using HMAC-SHA256.
   */
  private signToken(claims: Record<string, any>): string {
    const header = { alg: 'HS256', typ: 'at+jwt' };
    const headerB64 = Buffer.from(JSON.stringify(header)).toString('base64url');
    const payloadB64 = Buffer.from(JSON.stringify(claims)).toString('base64url');
    const signature = crypto
      .createHmac('sha256', this.signingKey)
      .update(`${headerB64}.${payloadB64}`)
      .digest('base64url');
    return `${headerB64}.${payloadB64}.${signature}`;
  }
}
