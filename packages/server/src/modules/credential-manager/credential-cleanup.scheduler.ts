import { Injectable, Logger } from '@nestjs/common';
import { CredentialManagerService } from './credential-manager.service';

/**
 * Background scheduler for expired credential cleanup.
 *
 * Per Sprint 3 Task 3.4 acceptance criteria:
 * "Expired creds auto-cleaned."
 *
 * Runs every 5 minutes to mark expired credentials as EXPIRED in the database.
 * Short-lived SPIFFE SVIDs (TTL ≤ 1 hour) and OAuth tokens are cleaned automatically.
 *
 * Note: In a production NestJS deployment, this would use @nestjs/schedule's
 * @Cron decorator. This implementation uses a plain interval to avoid adding
 * the @nestjs/schedule dependency for the prototype, while providing the same
 * functional behaviour.
 */
@Injectable()
export class CredentialCleanupScheduler {
  private readonly logger = new Logger(CredentialCleanupScheduler.name);
  private intervalHandle: ReturnType<typeof setInterval> | null = null;

  /** Cleanup interval: every 5 minutes */
  private readonly CLEANUP_INTERVAL_MS = 5 * 60 * 1000;

  constructor(
    private readonly credentialManagerService: CredentialManagerService,
  ) {
    this.startScheduler();
  }

  private startScheduler(): void {
    this.intervalHandle = setInterval(async () => {
      await this.runCleanup();
    }, this.CLEANUP_INTERVAL_MS);

    // Also run immediately on startup to clean any credentials that expired
    // while the server was down.
    setImmediate(() => this.runCleanup());

    this.logger.log(
      `Credential cleanup scheduler started (interval: ${this.CLEANUP_INTERVAL_MS / 1000}s)`,
    );
  }

  private async runCleanup(): Promise<void> {
    try {
      const count = await this.credentialManagerService.cleanupExpiredCredentials();
      if (count > 0) {
        this.logger.log(`[Scheduler] Cleaned ${count} expired credentials`);
      }
    } catch (error) {
      this.logger.error(
        `[Scheduler] Credential cleanup failed: ${error instanceof Error ? error.message : error}`,
      );
    }
  }

  onModuleDestroy(): void {
    if (this.intervalHandle) {
      clearInterval(this.intervalHandle);
      this.intervalHandle = null;
      this.logger.log('Credential cleanup scheduler stopped');
    }
  }
}
