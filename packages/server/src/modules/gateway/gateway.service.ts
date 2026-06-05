import {
  Injectable,
  Logger,
  NotFoundException,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { MtlsAuthService, RawClientCertificate } from '../mtls-auth/mtls-auth.service';
import { WptService } from '../wpt/wpt.service';
import type {
  AuthenticatedAgentContext,
  AuthMethod,
  GatewayRoute,
  MtlsPeerIdentity,
  WptValidationResult,
} from '@agentiam/shared';
import {
  AGENT_IDENTITY_HEADER,
  ATTESTATION_LEVEL_HEADER,
  HUMAN_SPONSOR_HEADER,
  WPT_HEADER,
} from '@agentiam/shared';

/**
 * Incoming gateway request containing authentication material.
 */
export interface GatewayRequest {
  /** Request path */
  path: string;
  /** HTTP method */
  method: string;
  /** Request headers */
  headers: Record<string, string | undefined>;
  /** Target host (for audience validation) */
  host: string;
}

/**
 * Gateway authentication result with enriched headers for downstream services.
 */
export interface GatewayAuthResult {
  authenticated: boolean;
  agentContext: AuthenticatedAgentContext;
  enrichedHeaders: Record<string, string>;
  route?: GatewayRoute;
}

/**
 * Agent Identity Gateway Service — Sprint 5, Tasks 5.5 & 5.6
 *
 * Central policy enforcement point positioned in front of protected resources
 * and MCP servers. Handles:
 * - Multi-protocol agent authentication (mTLS, WPTs)
 * - Request routing with auth plugin hooks
 * - Identity context enrichment for downstream services
 * - Health monitoring
 *
 * Per IETF draft-klrc-aiagent-auth-00 Section 8.2:
 * The Agent Identity Gateway serves as the AIMS Layer 5–6 enforcement point.
 */
@Injectable()
export class GatewayService {
  private readonly logger = new Logger(GatewayService.name);
  private readonly routes: Map<string, GatewayRoute> = new Map();
  private readonly trustDomain: string;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly mtlsAuthService: MtlsAuthService,
    private readonly wptService: WptService,
  ) {
    this.trustDomain = this.configService.get<string>('app.spire.trustDomain', 'agentiam.local');
    this.initializeDefaultRoutes();
    this.logger.log('Agent Identity Gateway initialized');
  }

  /**
   * Task 5.5: Process an incoming gateway request.
   *
   * Authenticates the agent via mTLS and/or WPT, matches the request to
   * a route, and enriches the request with agent identity context headers.
   */
  async processRequest(request: GatewayRequest): Promise<GatewayAuthResult> {
    const correlationId = uuidv4();

    // Step 1: Match route
    const route = this.matchRoute(request.path);

    // Step 2: Authenticate via available methods
    const authResult = await this.authenticate(request, route, correlationId);

    // Step 3: Verify minimum attestation level if required
    if (route?.minAttestationLevel) {
      await this.verifyAttestationLevel(authResult.spiffeId, route.minAttestationLevel);
    }

    // Step 4: Build enriched headers for downstream
    const enrichedHeaders = await this.buildEnrichedHeaders(authResult, correlationId);

    // Step 5: Emit audit event
    await this.auditService.emit({
      agentId: authResult.agentId,
      resource: `gateway:${request.method} ${request.path}`,
      action: 'AUTH_SUCCESS',
      authorizationDecision: 'ALLOW',
      correlationId,
      attestationState: authResult.attestationLevel,
      metadata: {
        authMethod: authResult.authMethod,
        route: route?.id || 'default',
        upstream: route?.upstream || 'none',
      },
    });

    const agentContext: AuthenticatedAgentContext = {
      spiffeId: authResult.spiffeId,
      authMethod: authResult.authMethod as AuthMethod,
      attestationLevel: authResult.attestationLevel,
      humanSponsor: authResult.humanSponsor,
      authenticatedAt: new Date(),
      correlationId,
    };

    return {
      authenticated: true,
      agentContext,
      enrichedHeaders,
      route,
    };
  }

  /**
   * Register a new gateway route.
   */
  registerRoute(route: GatewayRoute): void {
    this.routes.set(route.id, route);
    this.logger.log(`Route registered: ${route.id} → ${route.pathPattern} → ${route.upstream}`);
  }

  /**
   * Remove a gateway route.
   */
  removeRoute(routeId: string): boolean {
    const deleted = this.routes.delete(routeId);
    if (deleted) {
      this.logger.log(`Route removed: ${routeId}`);
    }
    return deleted;
  }

  /**
   * List all registered gateway routes.
   */
  listRoutes(): GatewayRoute[] {
    return Array.from(this.routes.values());
  }

  /**
   * Gateway health status including route count and service availability.
   */
  getHealth(): {
    status: string;
    routeCount: number;
    trustDomain: string;
    supportedAuth: string[];
  } {
    return {
      status: 'healthy',
      routeCount: this.routes.size,
      trustDomain: this.trustDomain,
      supportedAuth: ['MTLS', 'WPT', 'MTLS_AND_WPT'],
    };
  }

  /**
   * Authenticate the request using mTLS and/or WPT.
   */
  private async authenticate(
    request: GatewayRequest,
    route: GatewayRoute | undefined,
    correlationId: string,
  ): Promise<{
    spiffeId: string;
    authMethod: string;
    attestationLevel: string;
    humanSponsor: string;
    agentId: string;
  }> {
    const wptToken = request.headers[WPT_HEADER.toLowerCase()];
    const xfcc = request.headers['x-forwarded-client-cert'];

    let spiffeId: string | null = null;
    let authMethod: string = 'NONE';

    // Try WPT authentication
    if (wptToken) {
      const audience = `https://${request.host}`;
      const result = await this.wptService.validate(
        wptToken,
        audience,
        request.method,
        request.path,
      );

      if (result.valid && result.spiffeId) {
        spiffeId = result.spiffeId;
        authMethod = 'WPT';
      }
    }

    // Try mTLS authentication (from XFCC header)
    if (xfcc && !spiffeId) {
      const sanUri = this.parseXfccSpiffeId(xfcc);
      if (sanUri) {
        spiffeId = sanUri;
        authMethod = spiffeId && wptToken ? 'MTLS_AND_WPT' : 'MTLS';
      }
    }

    if (!spiffeId) {
      throw new UnauthorizedException('No valid authentication credentials provided');
    }

    // Look up agent in registry
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId },
      include: { humanSponsor: true },
    });

    if (!agent) {
      throw new UnauthorizedException('Agent not registered in the identity registry');
    }

    if (agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(`Agent is not active (status: ${agent.status})`);
    }

    return {
      spiffeId,
      authMethod,
      attestationLevel: agent.attestationLevel || 'BASIC',
      humanSponsor: agent.humanSponsor.email,
      agentId: agent.id,
    };
  }

  /**
   * Task 5.6: Build enriched headers for downstream services.
   *
   * Downstream services receive the agent's identity context via
   * standardized headers without needing to re-authenticate.
   */
  private async buildEnrichedHeaders(
    authResult: {
      spiffeId: string;
      authMethod: string;
      attestationLevel: string;
      humanSponsor: string;
      agentId: string;
    },
    correlationId: string,
  ): Promise<Record<string, string>> {
    return {
      [AGENT_IDENTITY_HEADER]: authResult.spiffeId,
      [ATTESTATION_LEVEL_HEADER]: authResult.attestationLevel,
      [HUMAN_SPONSOR_HEADER]: authResult.humanSponsor,
      'X-Auth-Method': authResult.authMethod,
      'X-Correlation-Id': correlationId,
      'X-Agent-Id': authResult.agentId,
    };
  }

  /**
   * Match a request path to a registered route.
   */
  private matchRoute(path: string): GatewayRoute | undefined {
    for (const route of this.routes.values()) {
      if (this.pathMatches(path, route.pathPattern)) {
        return route;
      }
    }
    return undefined;
  }

  /**
   * Simple path pattern matching (supports trailing wildcards).
   */
  private pathMatches(path: string, pattern: string): boolean {
    if (pattern.endsWith('/*')) {
      const prefix = pattern.slice(0, -2);
      return path.startsWith(prefix);
    }
    return path === pattern;
  }

  /**
   * Verify that an agent meets the minimum attestation level for a route.
   */
  private async verifyAttestationLevel(
    spiffeId: string,
    minLevel: string,
  ): Promise<void> {
    const levels = ['BASIC', 'STANDARD', 'HIGH'];
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId },
      select: { attestationLevel: true },
    });

    const agentLevel = agent?.attestationLevel || 'BASIC';
    const agentIndex = levels.indexOf(agentLevel);
    const requiredIndex = levels.indexOf(minLevel);

    if (agentIndex < requiredIndex) {
      throw new UnauthorizedException(
        `Insufficient attestation level: ${agentLevel} < ${minLevel}`,
      );
    }
  }

  /**
   * Parse SPIFFE ID from Envoy XFCC header.
   */
  private parseXfccSpiffeId(xfcc: string): string | undefined {
    const uriMatch = xfcc.match(/URI=([^;]+)/);
    if (uriMatch && uriMatch[1].startsWith('spiffe://')) {
      return uriMatch[1];
    }
    return undefined;
  }

  /**
   * Initialize default gateway routes.
   */
  private initializeDefaultRoutes(): void {
    this.registerRoute({
      id: 'api-agents',
      pathPattern: '/api/v1/agents/*',
      upstream: 'http://localhost:3000',
      requiredAuth: ['WPT' as AuthMethod],
      enrichHeaders: true,
    });

    this.registerRoute({
      id: 'api-auth',
      pathPattern: '/api/v1/auth/*',
      upstream: 'http://localhost:3000',
      requiredAuth: ['MTLS' as AuthMethod],
      enrichHeaders: true,
    });

    this.registerRoute({
      id: 'health',
      pathPattern: '/health',
      upstream: 'http://localhost:3000',
      requiredAuth: [],
      enrichHeaders: false,
    });
  }
}
