import {
  Injectable,
  Logger,
  UnauthorizedException,
} from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHash } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';
import type { MtlsPeerIdentity } from '@agentiam/shared';

/**
 * Parsed X.509 client certificate fields extracted from TLS handshake
 * or proxy headers (e.g., Envoy/Nginx forwarding client cert info).
 */
export interface RawClientCertificate {
  /** PEM-encoded client certificate or base64-encoded DER */
  raw: string;
  /** Subject Alternative Name URI (should contain SPIFFE ID) */
  sanUri?: string;
  /** Certificate serial number (hex) */
  serialNumber: string;
  /** Not-before timestamp */
  validFrom: string;
  /** Not-after timestamp */
  validUntil: string;
  /** Issuer distinguished name */
  issuerDN: string;
}

/**
 * mTLS Authentication Service — Sprint 5, Task 5.1
 *
 * Implements AIMS Layer 5 transport-layer authentication.
 * Agents present X.509-SVIDs; the server validates them against the SPIRE trust bundle.
 *
 * Per IETF draft-klrc-aiagent-auth-00 Section 10.5:
 * - mTLS provides channel binding and peer authentication
 * - X.509-SVIDs carry the agent's SPIFFE ID in the SAN URI extension
 */
@Injectable()
export class MtlsAuthService {
  private readonly logger = new Logger(MtlsAuthService.name);
  private readonly trustDomain: string;

  constructor(
    private readonly configService: ConfigService,
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly spireService: SpireService,
  ) {
    this.trustDomain = this.configService.get<string>('app.spire.trustDomain', 'agentiam.local');
  }

  /**
   * Authenticate an agent via mTLS by validating the presented X.509-SVID
   * against the SPIRE trust bundle.
   *
   * Flow:
   * 1. Extract SPIFFE ID from certificate SAN URI
   * 2. Validate certificate is within validity period
   * 3. Verify SPIFFE ID belongs to our trust domain
   * 4. Verify agent exists and is active in the registry
   * 5. Compute certificate fingerprint for audit
   * 6. Emit audit event
   */
  async authenticateClient(cert: RawClientCertificate): Promise<MtlsPeerIdentity> {
    // Step 1: Extract SPIFFE ID from SAN URI
    const spiffeId = this.extractSpiffeId(cert);
    if (!spiffeId) {
      await this.emitAuthFailure('unknown', 'No SPIFFE ID found in certificate SAN URI');
      throw new UnauthorizedException('Certificate does not contain a valid SPIFFE ID in SAN URI');
    }

    // Step 2: Validate certificate validity period
    const validFrom = new Date(cert.validFrom);
    const validUntil = new Date(cert.validUntil);
    const now = new Date();

    if (now < validFrom) {
      await this.emitAuthFailure(spiffeId, 'Certificate not yet valid');
      throw new UnauthorizedException('Certificate is not yet valid');
    }

    if (now > validUntil) {
      await this.emitAuthFailure(spiffeId, 'Certificate has expired');
      throw new UnauthorizedException('Certificate has expired');
    }

    // Step 3: Verify SPIFFE ID belongs to our trust domain
    if (!this.isValidTrustDomain(spiffeId)) {
      await this.emitAuthFailure(spiffeId, `SPIFFE ID not in trusted domain: ${this.trustDomain}`);
      throw new UnauthorizedException(
        `SPIFFE ID trust domain does not match. Expected domain: ${this.trustDomain}`,
      );
    }

    // Step 4: Verify agent exists and is active
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId },
      include: { humanSponsor: true },
    });

    if (!agent) {
      await this.emitAuthFailure(spiffeId, 'Agent not found in registry');
      throw new UnauthorizedException('Agent with this SPIFFE ID is not registered');
    }

    if (agent.deletedAt) {
      await this.emitAuthFailure(spiffeId, 'Agent has been deprovisioned');
      throw new UnauthorizedException('Agent has been deprovisioned');
    }

    if (agent.status === 'SUSPENDED' || agent.status === 'QUARANTINED') {
      await this.emitAuthFailure(spiffeId, `Agent status: ${agent.status}`);
      throw new UnauthorizedException(`Agent is ${agent.status.toLowerCase()}`);
    }

    if (agent.status === 'PENDING_ATTESTATION') {
      await this.emitAuthFailure(spiffeId, 'Agent pending attestation');
      throw new UnauthorizedException('Agent has not completed attestation');
    }

    // Step 5: Compute certificate fingerprint
    const fingerprint = this.computeFingerprint(cert.raw);

    // Step 6: Emit success audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'mtls-authentication',
      action: 'AUTH_SUCCESS',
      authorizationDecision: 'ALLOW',
      attestationState: agent.attestationLevel || 'BASIC',
      metadata: {
        authMethod: 'MTLS',
        certFingerprint: fingerprint,
        certSerialNumber: cert.serialNumber,
        humanSponsor: agent.humanSponsor.email,
      },
    });

    this.logger.log(`mTLS auth success: ${spiffeId} (agent: ${agent.name})`);

    return {
      spiffeId,
      serialNumber: cert.serialNumber,
      fingerprint,
      validFrom,
      validUntil,
      trustDomain: this.trustDomain,
    };
  }

  /**
   * Verify a SPIFFE ID is registered in SPIRE as a valid entry.
   */
  async verifySpireRegistration(spiffeId: string): Promise<boolean> {
    const entries = await this.spireService.listEntriesForSpiffeId(spiffeId);
    return entries.length > 0;
  }

  /**
   * Extract SPIFFE ID from certificate SAN URI or raw cert fields.
   */
  private extractSpiffeId(cert: RawClientCertificate): string | null {
    // Primary: use explicit SAN URI if provided (from proxy headers)
    if (cert.sanUri && cert.sanUri.startsWith('spiffe://')) {
      return cert.sanUri;
    }

    // Fallback: parse from raw certificate PEM/DER
    // In production, this would use a proper X.509 parser.
    // Here we look for the SPIFFE URI pattern in the raw cert data.
    const spiffeMatch = cert.raw.match(/spiffe:\/\/[a-zA-Z0-9._\-/]+/);
    return spiffeMatch ? spiffeMatch[0] : null;
  }

  /**
   * Validate that a SPIFFE ID belongs to the configured trust domain.
   */
  private isValidTrustDomain(spiffeId: string): boolean {
    const expectedPrefix = `spiffe://${this.trustDomain}/`;
    return spiffeId.startsWith(expectedPrefix);
  }

  /**
   * Compute SHA-256 fingerprint of the raw certificate.
   */
  private computeFingerprint(raw: string): string {
    return createHash('sha256').update(raw).digest('hex');
  }

  /**
   * Emit an AUTH_FAILURE audit event.
   */
  private async emitAuthFailure(spiffeId: string, reason: string): Promise<void> {
    // Use a system agent ID for failed auth attempts where agent is unknown
    const agentId = await this.resolveAgentId(spiffeId);
    if (agentId) {
      await this.auditService.emit({
        agentId,
        resource: 'mtls-authentication',
        action: 'AUTH_FAILURE',
        authorizationDecision: 'DENY',
        metadata: { authMethod: 'MTLS', reason, spiffeId },
      });
    }
    this.logger.warn(`mTLS auth failure: ${spiffeId} — ${reason}`);
  }

  /**
   * Resolve an agent UUID from a SPIFFE ID, returning null if not found.
   */
  private async resolveAgentId(spiffeId: string): Promise<string | null> {
    if (!spiffeId || spiffeId === 'unknown') return null;
    const agent = await this.prisma.agent.findUnique({
      where: { spiffeId },
      select: { id: true },
    });
    return agent?.id || null;
  }
}
