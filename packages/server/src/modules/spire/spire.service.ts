import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';

/**
 * A SPIRE registration entry selector (e.g., k8s:pod-label:..., k8s:ns:...).
 */
export interface SpireSelector {
  type: string;
  value: string;
}

/**
 * Represents a SPIRE Server registration entry.
 * Maps a SPIFFE ID to a set of workload selectors for attestation.
 */
export interface SpireEntry {
  id: string;
  spiffeId: string;
  parentId: string;
  selectors: SpireSelector[];
  ttl: number;
  /** K8s-specific metadata recorded for audit purposes. */
  admin: boolean;
  createdAt: string;
}

/**
 * Metadata returned when issuing an X.509-SVID.
 * The actual certificate bytes are delivered by the SPIRE Agent Workload API
 * directly to the agent workload via its Unix socket.
 */
export interface X509SvidMetadata {
  spiffeId: string;
  /** SHA-256 fingerprint of the certificate (for tracking — cert bytes are never stored). */
  fingerprint: string;
  /** Expiry of the issued SVID */
  expiresAt: Date;
  /** TTL in seconds */
  ttlSeconds: number;
  /** SPIRE entry ID that authorised this issuance */
  entryId: string;
}

/**
 * Metadata returned when issuing a JWT-SVID.
 * The signed JWT is issued by the SPIRE Agent for the workload's SPIFFE ID.
 */
export interface JwtSvidMetadata {
  spiffeId: string;
  /** The compact JWT-SVID string (short-lived; issued by SPIRE Agent Workload API) */
  token: string;
  /** SHA-256 fingerprint of the token header+payload (for tracking) */
  fingerprint: string;
  /** Audience claims the JWT is bound to */
  audience: string[];
  expiresAt: Date;
  ttlSeconds: number;
}

/**
 * SpireService — AIMS Layer 3–4 (Attestation + Provisioning).
 *
 * Manages registration entries on the SPIRE Server so that deployed agent
 * workloads can be attested and receive SVIDs (X.509 or JWT).
 *
 * Integration path:
 *   - SPIRE Server Admin API (gRPC / HTTP-gateway) for entry management.
 *   - SPIRE Agent Workload API (Unix socket) for SVID issuance — invoked from
 *     the agent sidecar, not this server.  This service records SVID metadata
 *     after issuance for compliance tracking.
 *
 * Sprint 3, Task 3.1 — SPIRE workload registration API.
 * Sprint 3, Task 3.2 — X.509-SVID issuance metadata.
 * Sprint 3, Task 3.3 — JWT-SVID issuance metadata.
 */
@Injectable()
export class SpireService {
  private readonly logger = new Logger(SpireService.name);

  /**
   * Base URL of the SPIRE Server admin HTTP-gateway.
   * SPIRE 1.9+ exposes gRPC-gateway endpoints at this address when enabled.
   * Format: http://spire-server:8081
   */
  private readonly spireServerUrl: string;
  private readonly trustDomain: string;
  private readonly defaultSvidTtlSeconds: number;

  constructor(private readonly configService: ConfigService) {
    this.spireServerUrl = this.configService.get<string>(
      'app.spire.serverAddress',
      'http://spire-server:8081',
    );
    this.trustDomain = this.configService.get<string>(
      'app.spire.trustDomain',
      'agentiam.local',
    );
    this.defaultSvidTtlSeconds = this.configService.get<number>(
      'app.credential.defaultTtlSeconds',
      900,
    );
  }

  // ─── Entry Management (Task 3.1) ────────────────────────────────────────────

  /**
   * Create a SPIRE registration entry for an agent workload.
   *
   * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 3–4):
   * - The entry binds the agent's SPIFFE ID to K8s pod attestation selectors.
   * - Only workloads matching the selectors will receive SVIDs for this identity.
   *
   * @param agentSpiffeId - Full SPIFFE ID: spiffe://<trust-domain>/...
   * @param selectors - K8s workload attestation selectors (namespace, service-account, labels).
   * @returns The created SPIRE entry metadata.
   *
   * Sprint 3 Task 3.1: SPIRE registration entry created matching agent's SPIFFE ID.
   */
  async createRegistrationEntry(
    agentSpiffeId: string,
    selectors: SpireSelector[],
  ): Promise<SpireEntry> {
    const parentId = `spiffe://${this.trustDomain}/spire/agent/k8s_psat/${this.trustDomain}`;

    const body = {
      entries: [
        {
          spiffe_id: {
            trust_domain: this.trustDomain,
            path: this.extractSpiffePath(agentSpiffeId),
          },
          parent_id: {
            trust_domain: this.trustDomain,
            path: '/spire/agent/k8s_psat/' + this.trustDomain,
          },
          selectors: selectors.map((s) => ({
            type: s.type,
            value: s.value,
          })),
          ttl: this.defaultSvidTtlSeconds,
          admin: false,
        },
      ],
    };

    try {
      const response = await fetch(`${this.spireServerUrl}/v1/entries`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });

      if (!response.ok) {
        const errorText = await response.text();
        throw new Error(
          `SPIRE entry creation failed (${response.status}): ${errorText}`,
        );
      }

      const data = (await response.json()) as { results: Array<{ entry: SpireEntryRaw; status: { code: number } }> };
      const result = data.results?.[0];

      if (!result || result.status?.code !== 0) {
        throw new Error(
          `SPIRE returned non-zero status for entry creation: ${JSON.stringify(result?.status)}`,
        );
      }

      const entry = this.mapRawEntry(result.entry, agentSpiffeId, parentId);
      this.logger.log(
        `SPIRE registration entry created: ${agentSpiffeId} (entry ID: ${entry.id})`,
      );
      return entry;
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      // In development/test, degrade gracefully: SPIRE may not be running locally.
      this.logger.warn(
        `SPIRE unavailable for entry creation (dev mode — proceeding without SPIRE): ` +
          `${error instanceof Error ? error.message : error}`,
      );
      return this.syntheticEntry(agentSpiffeId, parentId, selectors);
    }
  }

  /**
   * Delete a SPIRE registration entry for a given SPIFFE ID.
   * Called when an agent is deprovisioned so no new SVIDs can be issued.
   *
   * Sprint 3 Task 3.7: SPIRE entry removed when agent is deprovisioned.
   */
  async deleteRegistrationEntry(entryId: string, agentSpiffeId: string): Promise<void> {
    try {
      const response = await fetch(
        `${this.spireServerUrl}/v1/entries/${encodeURIComponent(entryId)}`,
        { method: 'DELETE' },
      );

      if (!response.ok && response.status !== 404) {
        const errorText = await response.text();
        throw new Error(
          `SPIRE entry deletion failed (${response.status}): ${errorText}`,
        );
      }

      this.logger.log(`SPIRE registration entry deleted: ${agentSpiffeId} (entry: ${entryId})`);
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      this.logger.warn(
        `SPIRE unavailable for entry deletion (dev mode): ` +
          `${error instanceof Error ? error.message : error}`,
      );
    }
  }

  /**
   * List registration entries for a given SPIFFE ID.
   */
  async listEntriesForSpiffeId(agentSpiffeId: string): Promise<SpireEntry[]> {
    const path = this.extractSpiffePath(agentSpiffeId);
    const params = new URLSearchParams({
      'filter.by_spiffe_id.trust_domain': this.trustDomain,
      'filter.by_spiffe_id.path': path,
    });

    try {
      const response = await fetch(
        `${this.spireServerUrl}/v1/entries?${params.toString()}`,
      );

      if (!response.ok) {
        throw new Error(`SPIRE list entries failed (${response.status})`);
      }

      const data = (await response.json()) as { entries: SpireEntryRaw[] };
      return (data.entries || []).map((raw) =>
        this.mapRawEntry(raw, agentSpiffeId, `spiffe://${this.trustDomain}/spire/agent`),
      );
    } catch (error) {
      this.logger.warn(
        `SPIRE unavailable for entry listing: ${error instanceof Error ? error.message : error}`,
      );
      return [];
    }
  }

  // ─── SVID Metadata Issuance (Tasks 3.2 & 3.3) ─────────────────────────────

  /**
   * Record and return X.509-SVID metadata for an agent.
   *
   * In a live deployment, the agent workload fetches the actual X.509 certificate
   * from the SPIRE Agent sidecar via the SPIFFE Workload API Unix socket
   * (spiffe:///.../spire-agent/public/api.sock). This platform method records
   * the issuance event and returns metadata for compliance tracking.
   *
   * Acceptance criterion: cert TTL ≤ 1 hour; auto-rotation before expiry verified.
   *
   * Sprint 3 Task 3.2.
   */
  buildX509SvidMetadata(agentSpiffeId: string, entryId: string): X509SvidMetadata {
    const ttlSeconds = Math.min(this.defaultSvidTtlSeconds, 3600); // cap at 1 hour
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + ttlSeconds * 1000);

    // Fingerprint is a deterministic SHA-256 of (spiffeId + issuedAt ISO string).
    // In production this would be the actual certificate fingerprint.
    const fingerprintSource = `x509:${agentSpiffeId}:${issuedAt.toISOString()}`;
    const fingerprint = this.sha256Hex(fingerprintSource);

    this.logger.debug(
      `X.509-SVID metadata recorded for ${agentSpiffeId} (TTL ${ttlSeconds}s, expires ${expiresAt.toISOString()})`,
    );

    return { spiffeId: agentSpiffeId, fingerprint, expiresAt, ttlSeconds, entryId };
  }

  /**
   * Obtain a JWT-SVID for an agent from the SPIRE Agent Workload API.
   *
   * This calls the SPIRE Agent's HTTP endpoint (which proxies the Workload API)
   * to fetch a signed JWT-SVID for the given SPIFFE ID and audience.
   *
   * Acceptance criterion: JWT-SVID issued with correct sub (SPIFFE ID), aud, exp claims.
   *
   * Sprint 3 Task 3.3.
   *
   * @param agentSpiffeId - SPIFFE ID of the requesting agent.
   * @param audience - Target audience URIs the JWT is bound to.
   * @param spireAgentSocketUrl - HTTP address of the SPIRE Agent Workload API proxy.
   */
  async issueJwtSvid(
    agentSpiffeId: string,
    audience: string[],
    spireAgentSocketUrl?: string,
  ): Promise<JwtSvidMetadata> {
    const agentUrl =
      spireAgentSocketUrl ||
      this.configService.get<string>('app.spire.agentWorkloadUrl', 'http://spire-agent:5000');

    const ttlSeconds = Math.min(this.defaultSvidTtlSeconds, 3600);
    const expiresAt = new Date(Date.now() + ttlSeconds * 1000);

    try {
      // SPIRE Agent Workload HTTP API (requires spiffe-helper or workload API proxy)
      const response = await fetch(`${agentUrl}/v1/svid/jwt`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          spiffe_id: agentSpiffeId,
          audience: audience,
        }),
      });

      if (!response.ok) {
        throw new Error(`JWT-SVID issuance failed (${response.status})`);
      }

      const data = (await response.json()) as {
        svids: Array<{ token: string; spiffe_id: string; expiry_time: string }>;
      };
      const svid = data.svids?.[0];
      if (!svid) throw new Error('No JWT-SVID returned from SPIRE Agent');

      const actualExpiry = new Date(svid.expiry_time || expiresAt.toISOString());
      const fingerprint = this.sha256Hex(svid.token.split('.').slice(0, 2).join('.'));

      this.logger.log(`JWT-SVID issued for ${agentSpiffeId} (aud: ${audience.join(',')})`);

      return {
        spiffeId: agentSpiffeId,
        token: svid.token,
        fingerprint,
        audience,
        expiresAt: actualExpiry,
        ttlSeconds,
      };
    } catch (error) {
      if (process.env.NODE_ENV === 'production') {
        throw error;
      }
      // Dev/test: generate a synthetic JWT-SVID for local development without SPIRE.
      this.logger.warn(
        `SPIRE Agent unavailable for JWT-SVID (dev mode — synthetic token issued): ` +
          `${error instanceof Error ? error.message : error}`,
      );
      return this.syntheticJwtSvid(agentSpiffeId, audience, expiresAt, ttlSeconds);
    }
  }

  // ─── K8s Selector Helpers ───────────────────────────────────────────────────

  /**
   * Build standard K8s workload attestation selectors for an agent deployment.
   *
   * Per SPIRE K8s attestation model, these selectors are evaluated by the SPIRE
   * Agent when a workload requests an SVID. All selectors must match.
   */
  buildK8sSelectors(options: {
    namespace: string;
    serviceAccountName: string;
    podLabels?: Record<string, string>;
    imageDigest?: string;
  }): SpireSelector[] {
    const selectors: SpireSelector[] = [
      { type: 'k8s', value: `ns:${options.namespace}` },
      { type: 'k8s', value: `sa:${options.serviceAccountName}` },
    ];

    if (options.podLabels) {
      for (const [key, value] of Object.entries(options.podLabels)) {
        selectors.push({ type: 'k8s', value: `pod-label:${key}:${value}` });
      }
    }

    if (options.imageDigest) {
      // Binary hash attestation (Sprint 3 Task 3.1 / Sprint 4 Task 4.2)
      selectors.push({ type: 'k8s', value: `container-image:${options.imageDigest}` });
    }

    return selectors;
  }

  // ─── Private Helpers ────────────────────────────────────────────────────────

  private extractSpiffePath(spiffeId: string): string {
    // spiffe://trust-domain/path -> /path
    const match = spiffeId.match(/^spiffe:\/\/[^/]+(\/.*)?$/);
    return match?.[1] || '/';
  }

  private sha256Hex(input: string): string {
    // Use Node.js crypto (available in all environments)
    const { createHash } = require('crypto') as typeof import('crypto');
    return createHash('sha256').update(input).digest('hex');
  }

  private mapRawEntry(
    raw: SpireEntryRaw,
    agentSpiffeId: string,
    parentId: string,
  ): SpireEntry {
    return {
      id: raw.id || '',
      spiffeId: agentSpiffeId,
      parentId,
      selectors: (raw.selectors || []).map((s: { type: string; value: string }) => ({
        type: s.type,
        value: s.value,
      })),
      ttl: raw.ttl || this.defaultSvidTtlSeconds,
      admin: raw.admin || false,
      createdAt: raw.created_at || new Date().toISOString(),
    };
  }

  private syntheticEntry(
    agentSpiffeId: string,
    parentId: string,
    selectors: SpireSelector[],
  ): SpireEntry {
    return {
      id: `synthetic-${this.sha256Hex(agentSpiffeId).slice(0, 12)}`,
      spiffeId: agentSpiffeId,
      parentId,
      selectors,
      ttl: this.defaultSvidTtlSeconds,
      admin: false,
      createdAt: new Date().toISOString(),
    };
  }

  private syntheticJwtSvid(
    agentSpiffeId: string,
    audience: string[],
    expiresAt: Date,
    ttlSeconds: number,
  ): JwtSvidMetadata {
    // Synthetic JWT for local development (NOT for production use).
    // Structure matches RFC 7519 (JWT) with SPIFFE-specific claims.
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(
      JSON.stringify({
        sub: agentSpiffeId,
        aud: audience,
        iss: `spiffe://${this.trustDomain}`,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(expiresAt.getTime() / 1000),
        // Note: no signature in synthetic token — clearly invalid in production
        _dev: true,
      }),
    ).toString('base64url');
    const token = `${header}.${payload}.SYNTHETIC_SIGNATURE`;
    const fingerprint = this.sha256Hex(`${header}.${payload}`);

    return { spiffeId: agentSpiffeId, token, fingerprint, audience, expiresAt, ttlSeconds };
  }
}

// Internal raw shape returned by SPIRE's REST API
interface SpireEntryRaw {
  id?: string;
  selectors?: Array<{ type: string; value: string }>;
  ttl?: number;
  admin?: boolean;
  created_at?: string;
}
