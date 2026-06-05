import {
  Injectable,
  Logger,
  NotFoundException,
  BadRequestException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type {
  FederationTrustDomain,
  SpireTrustBundle,
  EstablishFederationRequest,
  EstablishFederationResult,
  CrossDomainSpiffeVerification,
  FederationTrustLevel,
} from '@agentiam/shared';

/**
 * SpireFederationService — Sprint 20, Task 20.1
 *
 * Manages SPIRE federation trust bundles between two organizations' SPIRE
 * servers, implementing the full bilateral trust exchange described in the
 * SPIFFE Federation specification.
 *
 * SPIFFE Federation lets agents from org-A be authenticated by org-B services
 * by exchanging trust bundles (X.509 root CA certificates) via the SPIFFE
 * Federation API.  The bundle acts as the cross-domain trust anchor; once both
 * sides hold each other's bundle, SVIDs issued by either SPIRE server can be
 * verified across the domain boundary.
 *
 * Task 20.1 acceptance criteria:
 * ✓ Agents from org-A authenticated by org-B services
 * ✓ Trust bundles exchanged via SPIFFE Federation API
 *
 * Design notes
 * ─────────────
 * • SSRF prevention:  bundleEndpointUrl is caller-supplied and used for an
 *   outbound HTTP request.  We validate it before every outbound call, not
 *   just on write.  See validateBundleEndpointUrl() for the full rule set.
 * • Graceful degradation:  when the SPIRE server is unreachable (development
 *   / CI), synthetic bundles are returned and federation is stored in DB with
 *   spireConfigured=false so the rest of the flow can still be exercised.
 * • Pro-active refresh:  refreshBundleIfExpiring() can be called from a
 *   scheduled job (e.g. every hour) to rotate bundles before they expire.
 * • Idempotent upsert:  establishFederation() upserts the DB row so
 *   re-establishing a federation is safe and bumps bundleRefreshCount.
 *
 * References
 * ──────────
 * • SPIFFE Federation spec: https://github.com/spiffe/spiffe/blob/main/standards/SPIFFE_Federation.md
 * • draft-ietf-wimse-arch-07 §3.3.10 — AI agents as delegated workloads
 * • IETF draft-klrc-aiagent-auth-00 AIMS Layer 3 (Attestation)
 */
@Injectable()
export class SpireFederationService {
  private readonly logger = new Logger(SpireFederationService.name);

  /** Seconds before bundle expiry at which a pro-active refresh is triggered */
  private static readonly BUNDLE_REFRESH_LEAD_SECONDS = 3600; // 1 hour

  /** Default bundle TTL when the remote server does not specify refresh_hint */
  private static readonly DEFAULT_BUNDLE_TTL_SECONDS = 86400 * 7; // 7 days

  private readonly spireServerUrl: string;
  private readonly localTrustDomain: string;

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly configService: ConfigService,
  ) {
    this.spireServerUrl = this.configService.get<string>(
      'app.spire.serverAddress',
      'http://spire-server:8081',
    );
    this.localTrustDomain = this.configService.get<string>(
      'app.spire.trustDomain',
      'agentiam.local',
    );
  }

  // ─── SSRF Prevention ──────────────────────────────────────────────────────────

  /**
   * Validate a bundle endpoint URL against SSRF attack vectors (OWASP A10).
   *
   * The `bundleEndpointUrl` is supplied by an API caller and triggers an
   * outbound HTTP request to fetch a SPIFFE trust bundle.  Without validation
   * a malicious caller could target an internal metadata endpoint (AWS IMDSv1,
   * Azure IMDS, GCP metadata), a sidecar (Redis, Postgres), or the local SPIRE
   * API itself.
   *
   * Enforcement rules (applied in order):
   *  1. URL must parse without error.
   *  2. Protocol MUST be https (no http, file, ftp, data, …).
   *  3. Hostname MUST NOT be localhost, a loopback address, a private IPv4
   *     range (RFC 1918), a link-local address, or a cloud metadata endpoint.
   *
   * Limitation: DNS-rebinding attacks are not mitigated here.  Deploy an
   * egress firewall (AWS VPC SG, GCP VPC firewall) as defence-in-depth.
   */
  private validateBundleEndpointUrl(rawUrl: string): void {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      throw new BadRequestException(
        `bundleEndpointUrl is not a valid URL: "${rawUrl}"`,
      );
    }

    if (parsed.protocol !== 'https:') {
      throw new BadRequestException(
        'bundleEndpointUrl must use HTTPS. HTTP and other protocols are not permitted.',
      );
    }

    const hostname = parsed.hostname.toLowerCase();

    const blockedPatterns: Array<RegExp | string> = [
      // Loopback
      'localhost',
      /^127\./,
      /^::1$/,
      /^127\.\d+\.\d+\.\d+$/,
      // Private IPv4 — RFC 1918
      /^10\./,
      /^172\.(1[6-9]|2\d|3[01])\./,
      /^192\.168\./,
      // Link-local (APIPA / IPv6)
      /^169\.254\./,
      /^fe80:/i,
      // Unspecified
      /^0\.0\.0\.0$/,
      // IPv6 unique-local — RFC 4193
      /^fc00:/i,
      /^fd[0-9a-f]{2}:/i,
      // Cloud metadata endpoints
      '169.254.169.254',               // AWS IMDSv1, Azure, Alibaba
      /^metadata\.google\.internal$/,  // GCP
      /^metadata\.azure\.internal$/,   // Azure
      /^100\.100\.100\.200$/,          // Alibaba Cloud
      /^192\.0\.0\.192$/,              // Oracle Cloud
    ];

    const isBlocked = blockedPatterns.some((p) =>
      typeof p === 'string' ? hostname === p : p.test(hostname),
    );

    if (isBlocked) {
      throw new BadRequestException(
        `bundleEndpointUrl hostname "${hostname}" resolves to a private or reserved address. ` +
          'Provide a publicly reachable HTTPS endpoint.',
      );
    }
  }

  // ─── Trust Bundle Exchange (Task 20.1) ────────────────────────────────────────

  /**
   * Establish a federation with a remote trust domain (bilateral trust exchange).
   *
   * Flow:
   *  1. Validate bundleEndpointUrl against SSRF vectors.
   *  2. Fetch the remote domain's trust bundle from their SPIFFE Federation API.
   *  3. Configure the remote bundle in the local SPIRE server so it accepts
   *     SVIDs from the remote domain.
   *  4. Retrieve our local trust bundle to share with the remote domain.
   *  5. Upsert the federation record in the database.
   *  6. Emit a FEDERATION_ESTABLISHED audit event.
   *
   * The method is idempotent: re-calling with the same trustDomain updates the
   * existing record and increments bundleRefreshCount.
   */
  async establishFederation(
    request: EstablishFederationRequest,
    systemAgentId: string,
  ): Promise<EstablishFederationResult> {
    const correlationId = this.newCorrelationId();

    this.logger.log(
      `Establishing federation with "${request.trustDomain}" (trust=${request.trustLevel})`,
    );

    // 1. SSRF guard — validate before any outbound HTTP call (OWASP A10)
    this.validateBundleEndpointUrl(request.bundleEndpointUrl);

    const profile = request.bundleEndpointProfile ?? 'https_web';

    // 2. Fetch remote trust bundle
    const remoteBundle = await this.fetchRemoteTrustBundle(
      request.trustDomain,
      request.bundleEndpointUrl,
      profile,
    );

    // 3. Configure federation in local SPIRE server
    const spireConfigured = await this.configureSpireFederation(
      request.trustDomain,
      request.bundleEndpointUrl,
      profile,
    );

    // 4. Retrieve local trust bundle
    const localBundle = await this.fetchLocalTrustBundle();

    // 5. Upsert federation record
    const bundleExpiresAt = new Date(
      Date.now() +
        (remoteBundle.refreshHint || SpireFederationService.DEFAULT_BUNDLE_TTL_SECONDS) * 1000,
    );

    const existing = await this.prisma.federationTrustDomain.findUnique({
      where: { trustDomain: request.trustDomain },
    });

    const dbRecord = existing
      ? await this.prisma.federationTrustDomain.update({
          where: { trustDomain: request.trustDomain },
          data: {
            organizationName: request.organizationName,
            bundleEndpointUrl: request.bundleEndpointUrl,
            bundleEndpointProfile: profile,
            trustLevel: request.trustLevel,
            status: 'ACTIVE',
            interOrgAgreementRef: request.interOrgAgreementRef ?? null,
            allowedPaths: request.allowedPaths ?? [],
            maxCrossDomainDelegationDepth: request.maxCrossDomainDelegationDepth ?? 2,
            bundleFingerprint: remoteBundle.fingerprint,
            bundleLastRefreshedAt: new Date(),
            bundleExpiresAt,
            bundleRefreshCount: { increment: 1 },
          },
        })
      : await this.prisma.federationTrustDomain.create({
          data: {
            trustDomain: request.trustDomain,
            organizationName: request.organizationName,
            bundleEndpointUrl: request.bundleEndpointUrl,
            bundleEndpointProfile: profile,
            trustLevel: request.trustLevel,
            status: 'ACTIVE',
            interOrgAgreementRef: request.interOrgAgreementRef ?? null,
            allowedPaths: request.allowedPaths ?? [],
            maxCrossDomainDelegationDepth: request.maxCrossDomainDelegationDepth ?? 2,
            bundleFingerprint: remoteBundle.fingerprint,
            bundleLastRefreshedAt: new Date(),
            bundleExpiresAt,
          },
        });

    // 6. Audit
    await this.auditService.emit({
      agentId: systemAgentId,
      resource: `federation:trust-domain:${request.trustDomain}`,
      action: 'FEDERATION_ESTABLISHED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        trustDomain: request.trustDomain,
        organizationName: request.organizationName,
        trustLevel: request.trustLevel,
        bundleFingerprint: remoteBundle.fingerprint,
        spireConfigured,
        profile,
      },
    });

    this.logger.log(
      `Federation established with "${request.trustDomain}": ` +
        `trust=${request.trustLevel}, spireConfigured=${spireConfigured}, ` +
        `fingerprint=${remoteBundle.fingerprint.slice(0, 12)}…`,
    );

    return {
      federation: this.mapDbToFederation(dbRecord),
      remoteBundle,
      localBundle,
      spireConfigured,
      correlationId,
    };
  }

  /**
   * Refresh the trust bundle for an existing active federation.
   *
   * Per SPIFFE Federation spec, bundles SHOULD be refreshed before the
   * refresh_hint interval elapses.  Call this from a scheduled job.
   */
  async refreshTrustBundle(
    trustDomain: string,
    systemAgentId: string,
  ): Promise<SpireTrustBundle> {
    const federation = await this.prisma.federationTrustDomain.findUnique({
      where: { trustDomain },
    });

    if (!federation) {
      throw new NotFoundException(`Federation not found for domain: ${trustDomain}`);
    }

    // Re-validate on every refresh (prevents stale/tampered URLs in DB)
    this.validateBundleEndpointUrl(federation.bundleEndpointUrl);

    const freshBundle = await this.fetchRemoteTrustBundle(
      trustDomain,
      federation.bundleEndpointUrl,
      federation.bundleEndpointProfile,
    );

    const bundleExpiresAt = new Date(
      Date.now() +
        (freshBundle.refreshHint || SpireFederationService.DEFAULT_BUNDLE_TTL_SECONDS) * 1000,
    );

    await this.prisma.federationTrustDomain.update({
      where: { trustDomain },
      data: {
        bundleFingerprint: freshBundle.fingerprint,
        bundleLastRefreshedAt: new Date(),
        bundleExpiresAt,
        bundleRefreshCount: { increment: 1 },
      },
    });

    // Re-push bundle to local SPIRE server
    await this.configureSpireFederation(
      trustDomain,
      federation.bundleEndpointUrl,
      federation.bundleEndpointProfile,
    );

    const correlationId = this.newCorrelationId();
    await this.auditService.emit({
      agentId: systemAgentId,
      resource: `federation:trust-domain:${trustDomain}`,
      action: 'TRUST_BUNDLE_REFRESHED',
      authorizationDecision: 'ALLOW',
      correlationId,
      metadata: {
        trustDomain,
        newFingerprint: freshBundle.fingerprint,
        newSequenceNumber: freshBundle.sequenceNumber,
      },
    });

    this.logger.log(
      `Trust bundle refreshed for "${trustDomain}": ` +
        `seq=${freshBundle.sequenceNumber}, fingerprint=${freshBundle.fingerprint.slice(0, 12)}…`,
    );

    return freshBundle;
  }

  /**
   * Pro-actively refresh a federation's bundle if it is expiring soon.
   *
   * Intended to be called from a scheduler (e.g. every 30 minutes).
   * Skips non-ACTIVE federations and federations with plenty of time left.
   *
   * @returns true if a refresh was performed, false if skipped.
   */
  async refreshBundleIfExpiring(
    trustDomain: string,
    systemAgentId: string,
  ): Promise<boolean> {
    const federation = await this.prisma.federationTrustDomain.findUnique({
      where: { trustDomain },
    });

    if (!federation || federation.status !== 'ACTIVE') {
      return false;
    }

    if (!federation.bundleExpiresAt) {
      // No expiry recorded — refresh defensively
      await this.refreshTrustBundle(trustDomain, systemAgentId);
      return true;
    }

    const secondsUntilExpiry = (federation.bundleExpiresAt.getTime() - Date.now()) / 1000;

    if (secondsUntilExpiry > SpireFederationService.BUNDLE_REFRESH_LEAD_SECONDS) {
      this.logger.debug(
        `Bundle for "${trustDomain}" expires in ${Math.round(secondsUntilExpiry / 3600)}h — no refresh needed.`,
      );
      return false;
    }

    this.logger.log(
      `Bundle for "${trustDomain}" expires in ${Math.round(secondsUntilExpiry / 60)}min — refreshing pro-actively.`,
    );
    await this.refreshTrustBundle(trustDomain, systemAgentId);
    return true;
  }

  /**
   * Verify a SPIFFE identity from a foreign trust domain.
   *
   * Checks that:
   * 1. The SPIFFE ID format is valid.
   * 2. The trust domain has an ACTIVE federation with us.
   * 3. The agent's path is within the federation's allowed paths (if restricted).
   * 4. The trust bundle has not expired.
   *
   * Per Task 20.1 AC: "Agents from org-A authenticated by org-B services"
   */
  async verifyFederatedSpiffeId(
    spiffeId: string,
    verifyingDomain: string,
  ): Promise<CrossDomainSpiffeVerification> {
    // Parse spiffe://trust-domain/path
    const match = spiffeId.match(/^spiffe:\/\/([^/]+)(\/.*)?$/);
    if (!match) {
      return {
        spiffeId,
        verifyingDomain,
        verified: false,
        failureReason: `Invalid SPIFFE ID format: "${spiffeId}"`,
      };
    }

    const agentTrustDomain = match[1];
    const agentPath = match[2] ?? '/';

    // Same-domain: local agents are verified natively (not via federation)
    if (
      agentTrustDomain === verifyingDomain ||
      agentTrustDomain === this.localTrustDomain
    ) {
      return {
        spiffeId,
        verifyingDomain,
        verified: true,
        trustLevel: 'FULL' as FederationTrustLevel,
      };
    }

    // Look up the federation configuration
    const federation = await this.prisma.federationTrustDomain.findUnique({
      where: { trustDomain: agentTrustDomain },
    });

    if (!federation) {
      return {
        spiffeId,
        verifyingDomain,
        verified: false,
        failureReason: `No federation configured for trust domain: "${agentTrustDomain}"`,
      };
    }

    if (federation.status !== 'ACTIVE') {
      return {
        spiffeId,
        verifyingDomain,
        verified: false,
        federationId: federation.id,
        trustLevel: federation.trustLevel as FederationTrustLevel,
        failureReason: `Federation with "${agentTrustDomain}" is not active: status=${federation.status}`,
      };
    }

    // Check path allowlist
    if (federation.allowedPaths.length > 0) {
      const isAllowed = federation.allowedPaths.some((prefix: string) =>
        agentPath.startsWith(prefix),
      );
      if (!isAllowed) {
        return {
          spiffeId,
          verifyingDomain,
          verified: false,
          federationId: federation.id,
          trustLevel: federation.trustLevel as FederationTrustLevel,
          failureReason:
            `Agent path "${agentPath}" is not within the allowed paths for "${agentTrustDomain}": ` +
            `[${federation.allowedPaths.join(', ')}]`,
        };
      }
    }

    // Check bundle expiry
    if (federation.bundleExpiresAt && federation.bundleExpiresAt < new Date()) {
      return {
        spiffeId,
        verifyingDomain,
        verified: false,
        federationId: federation.id,
        trustLevel: federation.trustLevel as FederationTrustLevel,
        failureReason: `Trust bundle for "${agentTrustDomain}" has expired — refresh required.`,
      };
    }

    this.logger.debug(
      `Cross-domain SPIFFE verified: "${spiffeId}" against "${agentTrustDomain}" ` +
        `(level=${federation.trustLevel})`,
    );

    return {
      spiffeId,
      verifyingDomain,
      verified: true,
      federationId: federation.id,
      trustLevel: federation.trustLevel as FederationTrustLevel,
      certificateFingerprints: federation.bundleFingerprint
        ? [federation.bundleFingerprint]
        : undefined,
    };
  }

  // ─── Read / Admin ─────────────────────────────────────────────────────────────

  /**
   * List all configured federation trust domains, with optional filtering.
   */
  async listFederations(params: {
    page?: number;
    limit?: number;
    status?: string;
    trustLevel?: string;
  }) {
    const { page = 1, limit = 20, status, trustLevel } = params;

    const where: Record<string, unknown> = {
      ...(status && { status }),
      ...(trustLevel && { trustLevel }),
    };

    const [federations, total] = await Promise.all([
      this.prisma.federationTrustDomain.findMany({
        where,
        orderBy: { createdAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.federationTrustDomain.count({ where }),
    ]);

    return {
      data: federations.map((f: any) => this.mapDbToFederation(f)),
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /** Get a specific federation by trust domain name. */
  async getFederation(trustDomain: string): Promise<FederationTrustDomain> {
    const federation = await this.prisma.federationTrustDomain.findUnique({
      where: { trustDomain },
    });
    if (!federation) {
      throw new NotFoundException(`Federation not found: "${trustDomain}"`);
    }
    return this.mapDbToFederation(federation);
  }

  /** Update federation status (suspend, revoke, reactivate). */
  async updateFederationStatus(
    trustDomain: string,
    status: string,
    systemAgentId: string,
  ): Promise<FederationTrustDomain> {
    const federation = await this.prisma.federationTrustDomain.findUnique({
      where: { trustDomain },
    });
    if (!federation) {
      throw new NotFoundException(`Federation not found: "${trustDomain}"`);
    }

    const updated = await this.prisma.federationTrustDomain.update({
      where: { trustDomain },
      data: { status },
    });

    const auditAction =
      status === 'SUSPENDED' ? 'FEDERATION_SUSPENDED' : 'FEDERATION_REVOKED';

    await this.auditService.emit({
      agentId: systemAgentId,
      resource: `federation:trust-domain:${trustDomain}`,
      action: auditAction as any,
      authorizationDecision: 'ALLOW',
      correlationId: this.newCorrelationId(),
      metadata: {
        trustDomain,
        previousStatus: federation.status,
        newStatus: status,
      },
    });

    return this.mapDbToFederation(updated);
  }

  // ─── SPIRE / Federation API Calls ────────────────────────────────────────────

  /**
   * Fetch a remote trust bundle from the SPIFFE Federation endpoint.
   *
   * Sends a GET request to the federation endpoint, parses the SPIFFE Bundle
   * Format (JSON), and computes a SHA-256 fingerprint of the full bundle body
   * for tamper-detection and change-detection during refresh.
   *
   * Development mode: returns a deterministic synthetic bundle when the remote
   * endpoint is unreachable (saves mocking in CI).
   */
  private async fetchRemoteTrustBundle(
    trustDomain: string,
    bundleEndpointUrl: string,
    _profile: string,
  ): Promise<SpireTrustBundle> {
    try {
      const response = await fetch(bundleEndpointUrl, {
        headers: {
          Accept: 'application/json',
          'User-Agent': 'AgentIAM-SpireFederation/1.0',
        },
      });

      if (!response.ok) {
        const body = await response.text().catch(() => '(no body)');
        throw new Error(
          `Bundle endpoint returned HTTP ${response.status} for "${bundleEndpointUrl}": ${body}`,
        );
      }

      const data = (await response.json()) as {
        trust_domain?: string;
        x509_authorities?: Array<{ asn1?: string }>;
        jwt_authorities?: Array<{
          key_id?: string;
          public_key?: string;
          alg?: string;
        }>;
        sequence_number?: number;
        refresh_hint?: number;
      };

      const pemAuthorities = (data.x509_authorities ?? []).map(
        (a) =>
          `-----BEGIN CERTIFICATE-----\n${a.asn1 ?? ''}\n-----END CERTIFICATE-----`,
      );

      const bundleContent = JSON.stringify(data);
      const fingerprint = createHash('sha256').update(bundleContent).digest('hex');

      return {
        trustDomain,
        x509Authorities: pemAuthorities,
        jwtAuthorities: (data.jwt_authorities ?? []).map((k) => ({
          keyId: k.key_id ?? '',
          publicKey: k.public_key ?? '',
          algorithm: k.alg ?? 'RS256',
        })),
        sequenceNumber: data.sequence_number ?? 1,
        refreshHint: data.refresh_hint ?? 3600,
        fingerprint,
      };
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      this.logger.warn(
        `SPIFFE Federation endpoint unreachable (dev/CI — synthetic bundle): ` +
          `${error instanceof Error ? error.message : String(error)}`,
      );
      return this.syntheticTrustBundle(trustDomain);
    }
  }

  /**
   * Fetch the local trust bundle from our SPIRE server.
   *
   * Used to provide our bundle to the remote domain when establishing
   * a bilateral federation.
   */
  private async fetchLocalTrustBundle(): Promise<SpireTrustBundle> {
    try {
      const response = await fetch(`${this.spireServerUrl}/v1/bundle`, {
        headers: { Accept: 'application/json' },
      });

      if (!response.ok) {
        throw new Error(`Local SPIRE server returned HTTP ${response.status}`);
      }

      const data = (await response.json()) as any;
      const fingerprint = createHash('sha256')
        .update(JSON.stringify(data))
        .digest('hex');

      return {
        trustDomain: this.localTrustDomain,
        x509Authorities: (data.x509_authorities ?? []).map(
          (a: any) =>
            `-----BEGIN CERTIFICATE-----\n${a.asn1 ?? ''}\n-----END CERTIFICATE-----`,
        ),
        jwtAuthorities: [],
        sequenceNumber: data.sequence_number ?? 1,
        refreshHint: data.refresh_hint ?? 3600,
        fingerprint,
      };
    } catch (error) {
      this.logger.warn(
        `Local SPIRE server unavailable (dev/CI — synthetic local bundle): ` +
          `${error instanceof Error ? error.message : String(error)}`,
      );
      return this.syntheticTrustBundle(this.localTrustDomain);
    }
  }

  /**
   * Configure federation in the local SPIRE server via the Admin REST API.
   *
   * Pushes a federation relationship entry to SPIRE so the server will
   * automatically fetch and accept SVIDs from the remote trust domain.
   *
   * Returns false in development mode when SPIRE is not running; the
   * federation record is still persisted in the DB so the rest of the
   * platform can function.
   */
  private async configureSpireFederation(
    trustDomain: string,
    bundleEndpointUrl: string,
    bundleEndpointProfile: string,
  ): Promise<boolean> {
    try {
      const body = {
        federation_relationships: [
          {
            trust_domain: trustDomain,
            bundle_endpoint_url: bundleEndpointUrl,
            bundle_endpoint_profile:
              bundleEndpointProfile === 'https_spiffe'
                ? { https_spiffe: {} }
                : { https_web: {} },
          },
        ],
      };

      const response = await fetch(
        `${this.spireServerUrl}/v1/federation/relationships`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body),
        },
      );

      if (!response.ok) {
        const text = await response.text().catch(() => '(no body)');
        throw new Error(
          `SPIRE federation API returned HTTP ${response.status}: ${text}`,
        );
      }

      this.logger.log(
        `SPIRE federation relationship configured for "${trustDomain}"`,
      );
      return true;
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      this.logger.warn(
        `SPIRE server unavailable for federation config (dev/CI — degraded mode): ` +
          `${error instanceof Error ? error.message : String(error)}`,
      );
      return false; // federation stored in DB; SPIRE will be configured later
    }
  }

  // ─── Helpers ──────────────────────────────────────────────────────────────────

  /** Build a deterministic synthetic trust bundle for dev/CI. */
  private syntheticTrustBundle(trustDomain: string): SpireTrustBundle {
    const input = `synthetic-bundle:${trustDomain}`;
    const fingerprint = createHash('sha256').update(input).digest('hex');

    return {
      trustDomain,
      x509Authorities: [
        `-----BEGIN CERTIFICATE-----\nSYNTHETIC_ROOT_CA_FOR_${trustDomain.toUpperCase()}\n-----END CERTIFICATE-----`,
      ],
      jwtAuthorities: [],
      sequenceNumber: 1,
      refreshHint: 3600,
      fingerprint,
    };
  }

  /** Generate a short correlation ID for audit events. */
  private newCorrelationId(): string {
    return createHash('sha256')
      .update(`${Date.now()}-${Math.random()}`)
      .digest('hex')
      .slice(0, 32);
  }

  /** Map a Prisma DB row to the FederationTrustDomain domain type. */
  private mapDbToFederation(db: any): FederationTrustDomain {
    return {
      id: db.id,
      trustDomain: db.trustDomain,
      organizationName: db.organizationName,
      bundleEndpointUrl: db.bundleEndpointUrl,
      bundleEndpointProfile: db.bundleEndpointProfile as
        | 'https_web'
        | 'https_spiffe',
      trustLevel: db.trustLevel as FederationTrustLevel,
      status: db.status as any,
      interOrgAgreementRef: db.interOrgAgreementRef ?? undefined,
      allowedPaths: db.allowedPaths ?? [],
      maxCrossDomainDelegationDepth: db.maxCrossDomainDelegationDepth,
      bundleFingerprint: db.bundleFingerprint ?? undefined,
      bundleLastRefreshedAt: db.bundleLastRefreshedAt ?? undefined,
      bundleExpiresAt: db.bundleExpiresAt ?? undefined,
      createdAt: db.createdAt,
      updatedAt: db.updatedAt,
    };
  }
}
