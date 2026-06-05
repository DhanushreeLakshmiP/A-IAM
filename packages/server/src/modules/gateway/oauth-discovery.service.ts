import {
  Injectable,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../prisma/prisma.service';
import type {
  AuthorizationServerMetadata,
  ProtectedResourceMetadata,
  ClientIdMetadata,
} from '@agentiam/shared';

/**
 * OAuth 2.0 Discovery Service — Sprint 11, Task 11.3
 *
 * Implements:
 * - Authorization Server Metadata (RFC 8414) endpoint
 * - Protected Resource Metadata (RFC 9728) for tool advertisement
 * - Client ID Metadata Documents for agent capability advertisement
 *
 * Acceptance Criteria:
 * "Agents discover auth server endpoints dynamically; tools advertise
 *  protection requirements; agents advertise capabilities"
 */
@Injectable()
export class OAuthDiscoveryService {
  private readonly logger = new Logger(OAuthDiscoveryService.name);
  private readonly issuer: string;
  private readonly baseUrl: string;
  private readonly trustDomain: string;

  // Protected Resource Metadata registry (resource URI → metadata)
  private readonly resourceMetadata: Map<string, ProtectedResourceMetadata> = new Map();

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
  ) {
    this.trustDomain = this.configService.get<string>('app.spire.trustDomain', 'agentiam.local');
    this.baseUrl = this.configService.get<string>('app.baseUrl', `https://${this.trustDomain}`);
    this.issuer = this.baseUrl;
    this.logger.log('OAuth Discovery Service initialized');
  }

  /**
   * Get Authorization Server Metadata per RFC 8414.
   *
   * Published at /.well-known/oauth-authorization-server
   */
  getAuthorizationServerMetadata(): AuthorizationServerMetadata {
    return {
      issuer: this.issuer,
      authorization_endpoint: `${this.baseUrl}/oauth/authorize`,
      token_endpoint: `${this.baseUrl}/oauth/token`,
      introspection_endpoint: `${this.baseUrl}/oauth/introspect`,
      revocation_endpoint: `${this.baseUrl}/oauth/revoke`,
      jwks_uri: `${this.baseUrl}/.well-known/jwks.json`,
      registration_endpoint: `${this.baseUrl}/oauth/register`,
      scopes_supported: [
        'openid',
        'profile',
        'agent:read',
        'agent:write',
        'agent:admin',
        'tools:read',
        'tools:execute',
        'mcp:*',
        'delegation:obo',
        'gateway:authenticated',
      ],
      response_types_supported: ['code', 'token'],
      grant_types_supported: [
        'authorization_code',
        'client_credentials',
        'urn:ietf:params:oauth:grant-type:jwt-bearer',
        'urn:ietf:params:oauth:grant-type:token-exchange',
        'urn:openid:params:grant-type:ciba',
      ],
      token_endpoint_auth_methods_supported: [
        'private_key_jwt',
        'tls_client_auth',
        'self_signed_tls_client_auth',
      ],
      id_token_signing_alg_values_supported: ['RS256', 'ES256'],
      backchannel_authentication_endpoint: `${this.baseUrl}/oauth/ciba`,
      code_challenge_methods_supported: ['S256'],
      service_documentation: `${this.baseUrl}/docs/oauth`,
    };
  }

  /**
   * Get Protected Resource Metadata per RFC 9728.
   *
   * Published at /.well-known/oauth-protected-resource
   *
   * Allows tools and MCP servers to advertise their protection requirements.
   */
  getProtectedResourceMetadata(resourceId: string): ProtectedResourceMetadata {
    const metadata = this.resourceMetadata.get(resourceId);
    if (!metadata) {
      throw new NotFoundException(`Protected resource not found: ${resourceId}`);
    }
    return metadata;
  }

  /**
   * List all registered protected resources.
   */
  listProtectedResources(): ProtectedResourceMetadata[] {
    return Array.from(this.resourceMetadata.values());
  }

  /**
   * Register a protected resource's metadata.
   */
  registerProtectedResource(metadata: ProtectedResourceMetadata): void {
    this.resourceMetadata.set(metadata.resource, metadata);
    this.logger.log(`Protected resource registered: ${metadata.resource}`);
  }

  /**
   * Remove a protected resource.
   */
  removeProtectedResource(resourceUri: string): boolean {
    const deleted = this.resourceMetadata.delete(resourceUri);
    if (deleted) {
      this.logger.log(`Protected resource removed: ${resourceUri}`);
    }
    return deleted;
  }

  /**
   * Get Client ID Metadata Document for agent capability advertisement.
   *
   * Published at /.well-known/oauth-client/{agentSpiffeId}
   */
  async getClientIdMetadata(agentSpiffeId: string): Promise<ClientIdMetadata> {
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId: agentSpiffeId, deletedAt: null },
      include: { humanSponsor: true, capabilityManifest: true },
    });

    if (!agent) {
      throw new NotFoundException(`Agent not found: ${agentSpiffeId}`);
    }

    return {
      client_id: agent.spiffeId,
      client_name: agent.name,
      client_type: agent.agentType,
      grant_types: this.resolveGrantTypes(agent.agentType),
      response_types: agent.agentType === 'DELEGATED' ? ['code'] : undefined,
      token_endpoint_auth_method: 'private_key_jwt',
      scope: (agent.capabilityManifest?.allowedResources || []).join(' ') ||
        'agent:read agent:write',
      agent_capabilities: agent.capabilityManifest?.capabilities || [],
      agent_risk_tier: agent.capabilityManifest?.riskTier || 'MEDIUM',
      agent_human_sponsor: agent.humanSponsor?.email,
      agent_attestation_level: agent.attestationLevel || 'BASIC',
    };
  }

  /**
   * Resolve grant types based on agent type.
   */
  private resolveGrantTypes(agentType: string): string[] {
    switch (agentType) {
      case 'AUTONOMOUS':
        return ['client_credentials', 'urn:ietf:params:oauth:grant-type:jwt-bearer'];
      case 'DELEGATED':
        return [
          'authorization_code',
          'urn:ietf:params:oauth:grant-type:token-exchange',
          'urn:openid:params:grant-type:ciba',
        ];
      case 'SUPERVISED':
        return [
          'client_credentials',
          'urn:openid:params:grant-type:ciba',
        ];
      case 'GUARDIAN':
        return [
          'client_credentials',
          'urn:ietf:params:oauth:grant-type:jwt-bearer',
        ];
      default:
        return ['client_credentials'];
    }
  }
}
