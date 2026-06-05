import {
  Injectable,
  Logger,
  BadRequestException,
  UnauthorizedException,
  ConflictException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { v4 as uuidv4 } from 'uuid';
import * as crypto from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  DynamicClientRegistrationRequest,
  DynamicClientRegistrationResponse,
} from '@agentiam/shared';

/**
 * Dynamic Client Registration Service — Sprint 11, Task 11.4
 *
 * Implements RFC 7591 (OAuth 2.0 Dynamic Client Registration):
 * - Agents with valid SPIFFE SVIDs auto-register as OAuth clients
 * - Registration scoped to the attested trust domain
 * - No static client secrets — uses private_key_jwt or tls_client_auth
 *
 * Acceptance Criteria:
 * "Agents with valid SVID auto-register as OAuth clients;
 *  registration scoped to attested trust domain"
 */
@Injectable()
export class DynamicClientRegistrationService {
  private readonly logger = new Logger(DynamicClientRegistrationService.name);
  private readonly trustDomain: string;
  private readonly baseUrl: string;

  // In-memory registry of dynamically registered clients
  // (Production would use Keycloak Dynamic Registration)
  private readonly registeredClients: Map<string, RegisteredClient> = new Map();

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.trustDomain = this.configService.get<string>('app.spire.trustDomain', 'agentiam.local');
    this.baseUrl = this.configService.get<string>('app.baseUrl', `https://${this.trustDomain}`);
    this.logger.log('Dynamic Client Registration Service initialized');
  }

  /**
   * Register an agent as an OAuth client via RFC 7591.
   *
   * The agent presents a SPIFFE SVID for attestation-based registration.
   * The extracted SPIFFE ID becomes the client_id.
   */
  async registerClient(
    request: DynamicClientRegistrationRequest,
  ): Promise<DynamicClientRegistrationResponse> {
    const correlationId = uuidv4();

    // Step 1: Validate the SPIFFE SVID
    const spiffeId = this.extractSpiffeIdFromSvid(request.spiffeSvid);
    if (!spiffeId) {
      throw new UnauthorizedException('Invalid SPIFFE SVID — cannot extract SPIFFE ID');
    }

    // Step 2: Verify the SPIFFE ID belongs to this trust domain
    if (!spiffeId.startsWith(`spiffe://${this.trustDomain}/`)) {
      throw new BadRequestException(
        `SPIFFE ID trust domain mismatch: expected ${this.trustDomain}, ` +
        `got ${spiffeId}`,
      );
    }

    // Step 3: Check if already registered
    if (this.registeredClients.has(spiffeId)) {
      throw new ConflictException(
        `Client already registered: ${spiffeId}. Use the configuration endpoint to update.`,
      );
    }

    // Step 4: Verify the agent exists in the registry
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId, deletedAt: null },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) {
      throw new UnauthorizedException(
        `Agent not found in registry: ${spiffeId}. Register the agent identity first.`,
      );
    }

    if (agent.status !== 'ACTIVE') {
      throw new UnauthorizedException(
        `Agent is not active (status: ${agent.status}). Only ACTIVE agents can register as OAuth clients.`,
      );
    }

    // Step 5: Validate requested grant types
    const allowedGrantTypes = [
      'client_credentials',
      'authorization_code',
      'urn:ietf:params:oauth:grant-type:jwt-bearer',
      'urn:ietf:params:oauth:grant-type:token-exchange',
      'urn:openid:params:grant-type:ciba',
    ];
    const invalidGrants = request.grantTypes.filter((g) => !allowedGrantTypes.includes(g));
    if (invalidGrants.length > 0) {
      throw new BadRequestException(`Unsupported grant types: ${invalidGrants.join(', ')}`);
    }

    // Step 6: Determine auth method (no static secrets per IETF)
    const authMethod = request.tokenEndpointAuthMethod || 'private_key_jwt';
    if (authMethod === 'client_secret_basic' || authMethod === 'client_secret_post') {
      throw new BadRequestException(
        'Static client secrets are an anti-pattern per IETF draft-klrc-aiagent-auth-00. ' +
        'Use private_key_jwt or tls_client_auth instead.',
      );
    }

    // Step 7: Generate registration access token
    const registrationAccessToken = crypto.randomBytes(32).toString('hex');
    const now = Math.floor(Date.now() / 1000);

    // Step 8: Build scope from agent capabilities
    const scope = request.scope ||
      (agent.capabilityManifest?.allowedResources || []).join(' ') ||
      'agent:read';

    // Step 9: Store the registration
    const registeredClient: RegisteredClient = {
      clientId: spiffeId,
      clientName: request.clientName,
      grantTypes: request.grantTypes,
      tokenEndpointAuthMethod: authMethod,
      scope,
      redirectUris: request.redirectUris || [],
      registrationAccessToken,
      registrationClientUri: `${this.baseUrl}/oauth/register/${encodeURIComponent(spiffeId)}`,
      clientIdIssuedAt: now,
      agentCapabilities: request.agentCapabilities || agent.capabilityManifest?.capabilities || [],
      agentId: agent.id,
    };

    this.registeredClients.set(spiffeId, registeredClient);

    // Step 10: Audit
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'dynamic-client-registration',
      action: 'OAUTH_CLIENT_REGISTERED',
      authorizationDecision: 'ALLOW',
      correlationId,
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        clientId: spiffeId,
        grantTypes: request.grantTypes,
        authMethod,
        scope,
        clientName: request.clientName,
      },
    });

    this.logger.log(
      `Dynamic client registered: ${spiffeId} (${request.clientName}), ` +
      `grants=${request.grantTypes.join(',')}, auth=${authMethod}`,
    );

    return {
      clientId: spiffeId,
      registrationAccessToken,
      registrationClientUri: registeredClient.registrationClientUri,
      grantTypes: request.grantTypes,
      tokenEndpointAuthMethod: authMethod,
      scope,
      clientName: request.clientName,
      clientIdIssuedAt: now,
    };
  }

  /**
   * Get a dynamically registered client's configuration.
   */
  getClient(clientId: string): RegisteredClient | undefined {
    return this.registeredClients.get(clientId);
  }

  /**
   * Remove a dynamically registered client.
   */
  async removeClient(clientId: string, registrationAccessToken: string): Promise<boolean> {
    const client = this.registeredClients.get(clientId);
    if (!client) {
      return false;
    }

    if (client.registrationAccessToken !== registrationAccessToken) {
      throw new UnauthorizedException('Invalid registration access token');
    }

    this.registeredClients.delete(clientId);

    await this.auditService.emit({
      agentId: client.agentId,
      resource: 'dynamic-client-registration',
      action: 'OAUTH_CLIENT_REMOVED',
      authorizationDecision: 'ALLOW',
      metadata: { clientId },
    });

    this.logger.log(`Dynamic client removed: ${clientId}`);
    return true;
  }

  /**
   * List all dynamically registered clients.
   */
  listClients(): Array<{ clientId: string; clientName: string; grantTypes: string[]; scope: string }> {
    return Array.from(this.registeredClients.values()).map((c) => ({
      clientId: c.clientId,
      clientName: c.clientName,
      grantTypes: c.grantTypes,
      scope: c.scope,
    }));
  }

  /**
   * Extract SPIFFE ID from an SVID (JWT or X.509 encoded).
   *
   * In production, this would fully validate the SVID against the SPIRE trust bundle.
   * For development, we accept JWT-SVIDs and extract the `sub` claim.
   */
  private extractSpiffeIdFromSvid(svid: string): string | null {
    try {
      // Try JWT-SVID format
      const parts = svid.split('.');
      if (parts.length === 3) {
        const payload = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf-8'));
        if (payload.sub?.startsWith('spiffe://')) {
          return payload.sub;
        }
      }

      // Try plain SPIFFE ID format (for dev/testing)
      if (svid.startsWith('spiffe://')) {
        return svid;
      }

      return null;
    } catch {
      return null;
    }
  }
}

/**
 * Internal representation of a dynamically registered client.
 */
interface RegisteredClient {
  clientId: string;
  clientName: string;
  grantTypes: string[];
  tokenEndpointAuthMethod: string;
  scope: string;
  redirectUris: string[];
  registrationAccessToken: string;
  registrationClientUri: string;
  clientIdIssuedAt: number;
  agentCapabilities: string[];
  agentId: string;
}
