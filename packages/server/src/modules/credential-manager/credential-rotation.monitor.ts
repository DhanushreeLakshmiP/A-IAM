import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SpireService } from '../spire/spire.service';

/**
 * Result of a credential rotation attempt.
 */
export interface RotationResult {
  credentialId: string;
  agentId: string;
  spiffeId: string;
  credentialType: string;
  status: 'ROTATED' | 'FAILED' | 'DEAD_LETTERED';
  previousFingerprint: string;
  newFingerprint?: string;
  attempt: number;
  error?: string;
}

/**
 * CredentialRotationMonitor — AIMS Layer 4 (Provisioning).
 *
 * Sprint 4 Task 4.6: Credential rotation monitor.
 *
 * Monitors credentials approaching expiration and triggers automatic
 * rotation. Implements retry with exponential backoff for failed rotations.
 *
 * Acceptance criteria (Task 4.6):
 * - Failed rotations trigger alerts
 * - Retry succeeds within 3 attempts
 * - Dead-letter queue for persistent failures
 */
@Injectable()
export class CredentialRotationMonitor {
  private readonly logger = new Logger(CredentialRotationMonitor.name);
  private intervalHandle: ReturnType<typeof setInterval> | null = null;

  /** Rotation check interval: every 60 seconds */
  private readonly CHECK_INTERVAL_MS = 60 * 1000;

  /** Credentials expiring within this window are candidates for rotation */
  private readonly ROTATION_THRESHOLD_SECONDS: number;

  /** Maximum retry attempts before dead-lettering */
  private readonly MAX_RETRY_ATTEMPTS = 3;

  /** Base delay for exponential backoff (milliseconds). Set to 0 in test env. */
  private readonly BASE_RETRY_DELAY_MS: number;

  /** Dead-letter queue: credentials that persistently fail rotation */
  private readonly deadLetterQueue: Map<string, {
    credentialId: string;
    agentId: string;
    credentialType: string;
    lastError: string;
    failedAt: Date;
    attempts: number;
  }> = new Map();

  /** Track in-flight rotation attempts to prevent duplicates */
  private readonly inFlightRotations = new Set<string>();

  constructor(
    private readonly prisma: PrismaService,
    private readonly configService: ConfigService,
    private readonly auditService: AuditService,
    private readonly spireService: SpireService,
  ) {
    this.ROTATION_THRESHOLD_SECONDS = this.configService.get<number>(
      'app.credential.rotationThresholdSeconds',
      300, // 5 minutes before expiry
    );
    this.BASE_RETRY_DELAY_MS = this.configService.get<number>(
      'app.credential.retryBaseDelayMs',
      process.env.NODE_ENV === 'test' ? 0 : 2000,
    );
    this.startMonitor();
  }

  private startMonitor(): void {
    this.intervalHandle = setInterval(async () => {
      await this.checkAndRotateExpiring();
    }, this.CHECK_INTERVAL_MS);

    // Run initial check on startup
    setImmediate(() => this.checkAndRotateExpiring());

    this.logger.log(
      `Credential rotation monitor started (interval: ${this.CHECK_INTERVAL_MS / 1000}s, ` +
        `threshold: ${this.ROTATION_THRESHOLD_SECONDS}s before expiry)`,
    );
  }

  /**
   * Check for credentials approaching expiration and trigger rotation.
   */
  async checkAndRotateExpiring(): Promise<RotationResult[]> {
    const thresholdDate = new Date(
      Date.now() + this.ROTATION_THRESHOLD_SECONDS * 1000,
    );

    // Find active credentials expiring within the threshold window
    const expiringCredentials = await this.prisma.agentCredential.findMany({
      where: {
        status: 'ACTIVE',
        expiresAt: { lte: thresholdDate },
      },
      include: {
        agent: true,
      },
    });

    if (expiringCredentials.length === 0) return [];

    this.logger.log(`Found ${expiringCredentials.length} credential(s) approaching expiration`);

    const results: RotationResult[] = [];

    for (const cred of expiringCredentials) {
      // Skip if already in-flight or dead-lettered
      if (this.inFlightRotations.has(cred.id)) continue;
      if (this.deadLetterQueue.has(cred.id)) continue;

      const result = await this.rotateWithRetry(cred, cred.agent);
      results.push(result);
    }

    return results;
  }

  /**
   * Rotate a credential with exponential backoff retry.
   *
   * Acceptance criteria (Task 4.6):
   * - Retry succeeds within 3 attempts
   * - Dead-letter queue for persistent failures
   */
  private async rotateWithRetry(
    credential: any,
    agent: any,
  ): Promise<RotationResult> {
    this.inFlightRotations.add(credential.id);

    let lastError = '';
    for (let attempt = 1; attempt <= this.MAX_RETRY_ATTEMPTS; attempt++) {
      try {
        const result = await this.attemptRotation(credential, agent, attempt);
        this.inFlightRotations.delete(credential.id);
        return result;
      } catch (error) {
        lastError = error instanceof Error ? error.message : String(error);
        this.logger.warn(
          `Credential rotation attempt ${attempt}/${this.MAX_RETRY_ATTEMPTS} failed ` +
            `for ${credential.id}: ${lastError}`,
        );

        if (attempt < this.MAX_RETRY_ATTEMPTS) {
          // Exponential backoff: 2s, 4s, 8s
          const delay = this.BASE_RETRY_DELAY_MS * Math.pow(2, attempt - 1);
          await this.sleep(delay);
        }
      }
    }

    // All retries exhausted — dead-letter the credential
    this.inFlightRotations.delete(credential.id);

    this.deadLetterQueue.set(credential.id, {
      credentialId: credential.id,
      agentId: agent.id,
      credentialType: credential.credentialType,
      lastError,
      failedAt: new Date(),
      attempts: this.MAX_RETRY_ATTEMPTS,
    });

    // Mark credential as needing attention
    await this.prisma.agentCredential.update({
      where: { id: credential.id },
      data: { status: 'ROTATION_PENDING' },
    });

    // Emit alert audit event
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'credential-rotation-monitor',
      action: 'CREDENTIAL_ROTATED',
      attestationState: 'ROTATION_FAILED',
      riskState: 'HIGH',
      remediationEvent: 'DEAD_LETTERED',
      metadata: {
        credentialId: credential.id,
        credentialType: credential.credentialType,
        attempts: this.MAX_RETRY_ATTEMPTS,
        lastError,
      },
    });

    this.logger.error(
      `Credential ${credential.id} dead-lettered after ${this.MAX_RETRY_ATTEMPTS} failed rotation attempts: ${lastError}`,
    );

    return {
      credentialId: credential.id,
      agentId: agent.id,
      spiffeId: agent.spiffeId,
      credentialType: credential.credentialType,
      status: 'DEAD_LETTERED',
      previousFingerprint: credential.fingerprint,
      attempt: this.MAX_RETRY_ATTEMPTS,
      error: lastError,
    };
  }

  /**
   * Attempt a single credential rotation.
   */
  private async attemptRotation(
    credential: any,
    agent: any,
    attempt: number,
  ): Promise<RotationResult> {
    const { credentialType, fingerprint: previousFingerprint } = credential;

    // Mark the old credential as expired
    await this.prisma.agentCredential.update({
      where: { id: credential.id },
      data: { status: 'EXPIRED' },
    });

    let newFingerprint: string;

    if (credentialType === 'X509_SVID') {
      // Re-issue X.509-SVID metadata via SPIRE
      const metadata = this.spireService.buildX509SvidMetadata(
        agent.spiffeId,
        `rotated-${credential.id.slice(0, 8)}`,
      );
      newFingerprint = metadata.fingerprint;

      await this.prisma.agentCredential.create({
        data: {
          agentId: agent.id,
          credentialType: 'X509_SVID',
          status: 'ACTIVE',
          fingerprint: metadata.fingerprint,
          issuedAt: new Date(),
          expiresAt: metadata.expiresAt,
          metadata: {
            entryId: metadata.entryId,
            ttlSeconds: metadata.ttlSeconds,
            rotatedFrom: credential.id,
          } as any,
        },
      });
    } else if (credentialType === 'JWT_SVID') {
      // Re-issue JWT-SVID
      const audience = (credential.metadata as any)?.audience || ['https://api.agentiam.local'];
      const metadata = await this.spireService.issueJwtSvid(agent.spiffeId, audience);
      newFingerprint = metadata.fingerprint;

      await this.prisma.agentCredential.create({
        data: {
          agentId: agent.id,
          credentialType: 'JWT_SVID',
          status: 'ACTIVE',
          fingerprint: metadata.fingerprint,
          issuedAt: new Date(),
          expiresAt: metadata.expiresAt,
          metadata: {
            audience: metadata.audience,
            ttlSeconds: metadata.ttlSeconds,
            rotatedFrom: credential.id,
          } as any,
        },
      });
    } else {
      throw new Error(`Unsupported credential type for rotation: ${credentialType}`);
    }

    // Emit audit event for successful rotation
    await this.auditService.emit({
      agentId: agent.id,
      resource: 'credential-rotation-monitor',
      action: 'CREDENTIAL_ROTATED',
      attestationState: `${credentialType}:${newFingerprint.slice(0, 16)}`,
      metadata: {
        credentialType,
        previousFingerprint,
        newFingerprint,
        attempt,
        rotatedCredentialId: credential.id,
      },
    });

    this.logger.log(
      `Credential rotated for agent ${agent.id}: ${credentialType} ` +
        `(attempt ${attempt}, fp: ${previousFingerprint.slice(0, 12)}... → ${newFingerprint.slice(0, 12)}...)`,
    );

    return {
      credentialId: credential.id,
      agentId: agent.id,
      spiffeId: agent.spiffeId,
      credentialType,
      status: 'ROTATED',
      previousFingerprint,
      newFingerprint,
      attempt,
    };
  }

  // ─── Dead Letter Queue ─────────────────────────────────────────────────────

  /**
   * Get all credentials in the dead-letter queue.
   */
  getDeadLetterQueue() {
    return Array.from(this.deadLetterQueue.values());
  }

  /**
   * Retry a dead-lettered credential rotation.
   */
  async retryDeadLettered(credentialId: string): Promise<RotationResult | null> {
    const entry = this.deadLetterQueue.get(credentialId);
    if (!entry) return null;

    this.deadLetterQueue.delete(credentialId);

    const credential = await this.prisma.agentCredential.findUnique({
      where: { id: credentialId },
      include: { agent: true },
    });

    if (!credential) return null;

    return this.rotateWithRetry(credential, credential.agent);
  }

  /**
   * Get monitor status including dead-letter queue size.
   */
  getStatus() {
    return {
      running: this.intervalHandle !== null,
      checkIntervalMs: this.CHECK_INTERVAL_MS,
      rotationThresholdSeconds: this.ROTATION_THRESHOLD_SECONDS,
      maxRetryAttempts: this.MAX_RETRY_ATTEMPTS,
      deadLetterQueueSize: this.deadLetterQueue.size,
      inFlightRotations: this.inFlightRotations.size,
    };
  }

  // ─── Lifecycle ─────────────────────────────────────────────────────────────

  onModuleDestroy(): void {
    if (this.intervalHandle) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
      this.logger.log('Credential rotation monitor stopped');
    }
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}
