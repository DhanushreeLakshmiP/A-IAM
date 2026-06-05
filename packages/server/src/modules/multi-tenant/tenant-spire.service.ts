import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import type {
  TenantSpireTrustDomain,
  CrossTenantFederationRequest,
  CrossTenantFederationStatus,
} from '@agentiam/shared';

/**
 * TenantSpireService — Sprint 21, Task 21.3
 *
 * Manages tenant-scoped SPIRE trust domains.
 *
 * Task 21.3 AC:
 * - "Tenant trust domains isolated by default"
 * - "Federation requires bilateral configuration"
 *
 * Architecture:
 * - Each tenant gets a dedicated SPIFFE trust domain (e.g., "acme-corp.agentiam.io")
 * - In production: dedicated SPIRE server namespace or separate SPIRE server per tenant
 * - Cross-tenant federation is disabled by default; requires bilateral opt-in
 * - Both tenants must approve before SPIFFE trust bundles are exchanged
 *
 * Per IETF draft-klrc-aiagent-auth-00 AIMS Layer 3 (Attestation):
 * Trust domains establish the boundary within which SVIDs are issued and trusted.
 */
@Injectable()
export class TenantSpireService {
  private readonly logger = new Logger(TenantSpireService.name);

  /** In-memory federation request store (production: persisted to DB) */
  private readonly federationRequests = new Map<string, CrossTenantFederationStatus>();

  constructor(private readonly config: ConfigService) {}

  /**
   * Provision a SPIRE trust domain for a new tenant.
   *
   * In production, this calls the SPIRE Admin API to:
   * 1. Register the tenant's trust domain
   * 2. Create a SPIRE entry for the tenant's namespace
   * 3. Issue an initial trust bundle
   */
  async provisionTrustDomain(
    tenantSlug: string,
    trustDomain: string,
  ): Promise<TenantSpireTrustDomain> {
    this.logger.log(`Provisioning SPIRE trust domain "${trustDomain}" for tenant "${tenantSlug}"`);

    // Simulate SPIRE API call (production: gRPC to SPIRE Admin API)
    const spireServerEndpoint = this.buildSpireEndpoint(trustDomain);

    // Generate a placeholder trust bundle (production: fetched from SPIRE server)
    const bundleFingerprint = this.computeBundleFingerprint(trustDomain);

    const trustDomainConfig: TenantSpireTrustDomain = {
      tenantId: '', // Will be set after tenant record is created
      trustDomain,
      serverEndpoint: spireServerEndpoint,
      serverStatus: 'HEALTHY',
      bundleFingerprint,
      bundleLastRefreshedAt: new Date(),
      registeredEntryCount: 0,
      federationEnabled: false,
      federatedDomains: [],
    };

    this.logger.log(
      `SPIRE trust domain "${trustDomain}" provisioned at "${spireServerEndpoint}"`,
    );

    return trustDomainConfig;
  }

  /**
   * Get the current SPIRE trust domain status for a tenant.
   */
  async getTrustDomainStatus(trustDomain: string): Promise<TenantSpireTrustDomain> {
    const spireServerEndpoint = this.buildSpireEndpoint(trustDomain);

    return {
      tenantId: '',
      trustDomain,
      serverEndpoint: spireServerEndpoint,
      serverStatus: 'HEALTHY',
      bundleFingerprint: this.computeBundleFingerprint(trustDomain),
      bundleLastRefreshedAt: new Date(),
      registeredEntryCount: 0,
      federationEnabled: false,
      federatedDomains: [],
    };
  }

  /**
   * Request cross-tenant SPIFFE federation — Step 1 of bilateral approval.
   *
   * Task 21.3 AC: "Federation requires bilateral configuration."
   * Both tenants must approve before SPIFFE trust bundles are exchanged.
   */
  async requestCrossTenantFederation(
    request: CrossTenantFederationRequest,
  ): Promise<CrossTenantFederationStatus> {
    const key = this.federationKey(request.requestingTenantSlug, request.targetTenantSlug);

    const status: CrossTenantFederationStatus = {
      requestingTenantSlug: request.requestingTenantSlug,
      targetTenantSlug: request.targetTenantSlug,
      status: 'PENDING_APPROVAL',
      requestingApproved: true, // Requesting tenant implicitly approves by initiating
      targetApproved: false, // Target must explicitly approve
      establishedAt: undefined,
      expiresAt: undefined,
    };

    this.federationRequests.set(key, status);

    this.logger.log(
      `Cross-tenant federation requested: ${request.requestingTenantSlug} → ${request.targetTenantSlug} (awaiting target approval)`,
    );

    return status;
  }

  /**
   * Approve a pending cross-tenant federation request — Step 2 of bilateral approval.
   *
   * When both parties have approved, the SPIFFE trust bundles are exchanged
   * and the federation becomes ACTIVE.
   */
  async approveCrossTenantFederation(
    requestingTenantSlug: string,
    targetTenantSlug: string,
    approvingTenantSlug: string,
  ): Promise<CrossTenantFederationStatus> {
    const key = this.federationKey(requestingTenantSlug, targetTenantSlug);
    const existing = this.federationRequests.get(key);

    if (!existing) {
      throw new Error(
        `No pending federation request found for ${requestingTenantSlug} → ${targetTenantSlug}`,
      );
    }

    if (approvingTenantSlug === targetTenantSlug) {
      existing.targetApproved = true;
    }

    if (existing.requestingApproved && existing.targetApproved) {
      existing.status = 'ACTIVE';
      existing.establishedAt = new Date();
      existing.expiresAt = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000); // 1 year

      this.logger.log(
        `Cross-tenant federation ACTIVATED: ${requestingTenantSlug} ↔ ${targetTenantSlug} (bilateral approval complete)`,
      );

      // In production: exchange SPIFFE trust bundles via SPIRE Federation API
      await this.exchangeSpiffeTrustBundles(requestingTenantSlug, targetTenantSlug);
    }

    this.federationRequests.set(key, existing);
    return existing;
  }

  /**
   * Revoke a cross-tenant federation.
   *
   * Either party can revoke; revocation is immediate.
   */
  async revokeCrossTenantFederation(
    requestingTenantSlug: string,
    targetTenantSlug: string,
  ): Promise<CrossTenantFederationStatus> {
    const key = this.federationKey(requestingTenantSlug, targetTenantSlug);
    const existing = this.federationRequests.get(key);

    if (!existing) {
      throw new Error(`No federation found for ${requestingTenantSlug} ↔ ${targetTenantSlug}`);
    }

    existing.status = 'REVOKED';
    this.federationRequests.set(key, existing);

    this.logger.log(
      `Cross-tenant federation REVOKED: ${requestingTenantSlug} ↔ ${targetTenantSlug}`,
    );

    // In production: remove SPIFFE trust bundle from SPIRE Federation config
    return existing;
  }

  /**
   * Get all cross-tenant federation relationships for a tenant.
   */
  getFederationsForTenant(tenantSlug: string): CrossTenantFederationStatus[] {
    return Array.from(this.federationRequests.values()).filter(
      (f) => f.requestingTenantSlug === tenantSlug || f.targetTenantSlug === tenantSlug,
    );
  }

  /**
   * Deprovision a tenant's SPIRE trust domain.
   *
   * Called during tenant deprovisioning (Task 21.2 reverse).
   * Revokes all SVIDs under the trust domain before removal.
   */
  async deprovisionTrustDomain(trustDomain: string): Promise<void> {
    this.logger.log(`Deprovisioning SPIRE trust domain "${trustDomain}"`);

    // In production: call SPIRE Admin API to:
    // 1. Revoke all active SVIDs under this trust domain
    // 2. Remove all registered entries
    // 3. Delete the trust domain configuration

    this.logger.log(`SPIRE trust domain "${trustDomain}" deprovisioned`);
  }

  // ─── Private helpers ───────────────────────────────────────────────────────

  private buildSpireEndpoint(trustDomain: string): string {
    const baseUrl = this.config.get('SPIRE_SERVER_BASE_URL', 'spire://spire.agentiam.io');
    return `${baseUrl}/tenants/${trustDomain}`;
  }

  private computeBundleFingerprint(trustDomain: string): string {
    // Production: SHA-256 of actual X.509 root CA certificate
    return `sha256:${Buffer.from(trustDomain + Date.now()).toString('base64').slice(0, 43)}`;
  }

  private federationKey(slugA: string, slugB: string): string {
    // Canonical key: alphabetically sorted to avoid duplicates
    return [slugA, slugB].sort().join('::');
  }

  private async exchangeSpiffeTrustBundles(
    requestingTenantSlug: string,
    targetTenantSlug: string,
  ): Promise<void> {
    // Production: SPIRE Federation API calls to exchange trust bundles bidirectionally
    this.logger.log(
      `Exchanging SPIFFE trust bundles: ${requestingTenantSlug} ↔ ${targetTenantSlug}`,
    );
  }
}
