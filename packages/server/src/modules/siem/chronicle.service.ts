import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import {
  CHRONICLE_PRODUCT_NAME,
  CHRONICLE_VENDOR_NAME,
  SIEM_DEFAULT_MAX_RETRIES,
} from '@agentiam/shared';
import type {
  AgentIamSiemEvent,
  ChronicleUdmEvent,
  ChronicleUdmEventType,
  ChronicleUdmSecurityResult,
  SiemForwardResult,
} from '@agentiam/shared';

/**
 * Google Chronicle Ingestion API Integration — Sprint 16, Task 16.3
 *
 * Forwards AgentIAM audit events to Google Chronicle via the Chronicle Ingestion API
 * in UDM (Unified Data Model) format.
 *
 * UDM is Chronicle's normalized event schema. Key mappings:
 * - metadata.event_type → UDM event classification
 * - principal → agent performing the action (with SPIFFE labels)
 * - target → resource being accessed
 * - security_result → authorization decision and risk
 *
 * Acceptance criteria (Task 16.3):
 * - Events ingested by Chronicle
 * - UDM mapping verified
 * - Detection rules template provided
 *
 * Per FR-11: "The platform SHALL implement SIEM integration (Splunk, Sentinel, Chronicle)."
 */
@Injectable()
export class ChronicleService {
  private readonly logger = new Logger(ChronicleService.name);

  private readonly customerId: string;
  private readonly serviceAccountKey: string;
  private readonly apiEndpoint: string;
  private readonly maxRetries: number;

  private cachedAccessToken?: string;
  private tokenExpiresAt?: Date;

  private totalEventsForwarded = 0;
  private totalEventsFailed = 0;
  private consecutiveFailures = 0;
  private lastSuccessAt?: Date;
  private lastFailureAt?: Date;
  private totalLatencyMs = 0;
  private forwardCount = 0;

  constructor(private readonly config: ConfigService) {
    this.customerId = this.config.get<string>('CHRONICLE_CUSTOMER_ID', '');
    this.serviceAccountKey = this.config.get<string>('CHRONICLE_SERVICE_ACCOUNT_KEY', '');
    this.apiEndpoint = this.config.get<string>(
      'CHRONICLE_API_ENDPOINT',
      'https://malachiteingestion-pa.googleapis.com',
    );
    this.maxRetries = this.config.get<number>('CHRONICLE_MAX_RETRIES', SIEM_DEFAULT_MAX_RETRIES);

    if (!this.customerId || !this.serviceAccountKey) {
      this.logger.warn(
        'CHRONICLE_CUSTOMER_ID or CHRONICLE_SERVICE_ACCOUNT_KEY not configured — Chronicle forwarding will be disabled',
      );
    }
  }

  /**
   * Forward a batch of AgentIAM events to Chronicle in UDM format.
   */
  async forwardEvents(events: AgentIamSiemEvent[]): Promise<SiemForwardResult> {
    const startTime = Date.now();

    if (!this.customerId || !this.serviceAccountKey) {
      return {
        platform: 'CHRONICLE',
        status: 'SKIPPED',
        eventsForwarded: 0,
        eventsFailed: 0,
        latencyMs: 0,
        error: 'Chronicle credentials not configured',
      };
    }

    const udmEvents = events.map(e => this.toUdmEvent(e));
    const payload = { events: udmEvents };
    const body = JSON.stringify(payload);

    let attempt = 0;
    let lastError: string | undefined;

    while (attempt <= this.maxRetries) {
      try {
        const accessToken = await this.getAccessToken();
        const url = `${this.apiEndpoint}/v2/udmevents?customer_id=${this.customerId}`;

        const response = await fetch(url, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Authorization': `Bearer ${accessToken}`,
          },
          body,
          signal: AbortSignal.timeout(15000),
        });

        if (!response.ok) {
          const errorText = await response.text();
          // Invalidate token on 401
          if (response.status === 401) {
            this.cachedAccessToken = undefined;
            this.tokenExpiresAt = undefined;
          }
          throw new Error(`Chronicle API returned ${response.status}: ${errorText}`);
        }

        const latencyMs = Date.now() - startTime;
        this.totalEventsForwarded += events.length;
        this.consecutiveFailures = 0;
        this.lastSuccessAt = new Date();
        this.totalLatencyMs += latencyMs;
        this.forwardCount++;

        this.logger.log(
          `Chronicle: forwarded ${events.length} events in ${latencyMs}ms (attempt ${attempt + 1})`,
        );

        return {
          platform: 'CHRONICLE',
          status: 'SUCCESS',
          eventsForwarded: events.length,
          eventsFailed: 0,
          latencyMs,
        };
      } catch (error) {
        attempt++;
        lastError = error instanceof Error ? error.message : String(error);
        this.logger.warn(
          `Chronicle attempt ${attempt}/${this.maxRetries + 1} failed: ${lastError}`,
        );

        if (attempt <= this.maxRetries) {
          await this.sleep(Math.pow(2, attempt - 1) * 1000);
        }
      }
    }

    const latencyMs = Date.now() - startTime;
    this.totalEventsFailed += events.length;
    this.consecutiveFailures++;
    this.lastFailureAt = new Date();

    this.logger.error(
      `Chronicle: failed to forward ${events.length} events after ${attempt} attempts: ${lastError}`,
    );

    return {
      platform: 'CHRONICLE',
      status: 'FAILED',
      eventsForwarded: 0,
      eventsFailed: events.length,
      latencyMs,
      error: lastError,
    };
  }

  /**
   * Test connectivity to Chronicle Ingestion API.
   */
  async testConnectivity(): Promise<{ healthy: boolean; latencyMs: number; error?: string }> {
    if (!this.customerId || !this.serviceAccountKey) {
      return { healthy: false, latencyMs: 0, error: 'Chronicle credentials not configured' };
    }

    const startTime = Date.now();
    try {
      const accessToken = await this.getAccessToken();
      // Use a minimal test event
      const testEvent = this.toUdmEvent({
        eventId: 'connectivity-test',
        timestamp: new Date().toISOString(),
        source: 'agentiam',
        severity: 'INFO',
        category: 'system',
        action: 'CONNECTIVITY_TEST',
        agentSpiffeId: 'spiffe://agentiam.local/system/test',
        agentId: '00000000-0000-0000-0000-000000000000',
        correlationId: 'connectivity-test',
      });

      const url = `${this.apiEndpoint}/v2/udmevents?customer_id=${this.customerId}`;
      const response = await fetch(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Authorization': `Bearer ${accessToken}`,
        },
        body: JSON.stringify({ events: [testEvent] }),
        signal: AbortSignal.timeout(5000),
      });

      const latencyMs = Date.now() - startTime;
      if (!response.ok) {
        const text = await response.text();
        return { healthy: false, latencyMs, error: `HTTP ${response.status}: ${text}` };
      }

      return { healthy: true, latencyMs };
    } catch (error) {
      return {
        healthy: false,
        latencyMs: Date.now() - startTime,
        error: error instanceof Error ? error.message : String(error),
      };
    }
  }

  /**
   * Get health metrics for the Chronicle connector.
   */
  getHealth() {
    return {
      platform: 'CHRONICLE' as const,
      healthy: this.consecutiveFailures === 0 && !!this.customerId && !!this.serviceAccountKey,
      lastSuccessAt: this.lastSuccessAt,
      lastFailureAt: this.lastFailureAt,
      consecutiveFailures: this.consecutiveFailures,
      totalEventsForwarded: this.totalEventsForwarded,
      totalEventsFailed: this.totalEventsFailed,
      averageLatencyMs: this.forwardCount > 0
        ? Math.round(this.totalLatencyMs / this.forwardCount)
        : 0,
    };
  }

  // ─── Private: UDM Mapping ──────────────────────────────────────────────────

  /**
   * Map an AgentIAM normalized event to Chronicle UDM format.
   *
   * UDM event type mapping:
   * - AUTH_SUCCESS → USER_LOGIN
   * - AUTH_FAILURE → USER_LOGIN (with BLOCK security result)
   * - AUTHORIZATION_GRANTED → USER_RESOURCE_ACCESS
   * - AUTHORIZATION_DENIED → USER_RESOURCE_UPDATE_DENY
   * - AGENT_REGISTERED → RESOURCE_CREATION
   * - AGENT_DEPROVISIONED → RESOURCE_DELETION
   * - Other → GENERIC_EVENT
   */
  private toUdmEvent(event: AgentIamSiemEvent): ChronicleUdmEvent {
    const eventType = this.mapToUdmEventType(event.action);

    const securityResult: ChronicleUdmSecurityResult = {
      action: this.mapToUdmAction(event.authorizationDecision),
      severity: this.mapToUdmSeverity(event.severity),
      description: `${event.action} — ${event.category}`,
      category: event.category,
    };

    if (event.riskState) {
      securityResult.risk_score = this.mapRiskStateToScore(event.riskState);
    }

    return {
      metadata: {
        event_timestamp: event.timestamp,
        event_type: eventType,
        product_name: CHRONICLE_PRODUCT_NAME,
        vendor_name: CHRONICLE_VENDOR_NAME,
        id: event.eventId,
        description: `AgentIAM: ${event.action}`,
        correlation_id: event.correlationId,
      },
      principal: {
        user: {
          userid: event.agentSpiffeId,
          user_display_name: event.agentName,
        },
        hostname: 'agentiam-platform',
        labels: [
          { key: 'agent_id', value: event.agentId },
          { key: 'agent_spiffe_id', value: event.agentSpiffeId },
          ...(event.humanSponsor ? [{ key: 'human_sponsor', value: event.humanSponsor }] : []),
          ...(event.attestationState ? [{ key: 'attestation_state', value: event.attestationState }] : []),
        ],
      },
      ...(event.resource ? {
        target: {
          url: event.resource,
          application: 'AgentIAM',
          resource: {
            name: event.resource,
            resource_type: event.category,
          },
        },
      } : {}),
      security_result: [securityResult],
      additional: {
        correlation_id: event.correlationId,
        aims_category: event.category,
        risk_state: event.riskState || '',
      },
    };
  }

  private mapToUdmEventType(action: string): ChronicleUdmEventType {
    if (action.includes('AUTH_SUCCESS') || action.includes('LOGIN')) return 'USER_LOGIN';
    if (action.includes('AUTH_FAILURE')) return 'USER_LOGIN';
    if (action.includes('AUTHORIZATION_GRANTED') || action.includes('RESOURCE_ACCESS')) return 'USER_RESOURCE_ACCESS';
    if (action.includes('AUTHORIZATION_DENIED') || action.includes('DENIED')) return 'USER_RESOURCE_UPDATE_DENY';
    if (action.includes('REGISTERED') || action.includes('CREATED')) return 'RESOURCE_CREATION';
    if (action.includes('DEPROVISIONED') || action.includes('DELETED')) return 'RESOURCE_DELETION';
    if (action.includes('UPDATED')) return 'STATUS_UPDATE';
    return 'GENERIC_EVENT';
  }

  private mapToUdmAction(decision?: string): ('ALLOW' | 'BLOCK' | 'UNKNOWN_ACTION')[] {
    if (decision === 'ALLOW') return ['ALLOW'];
    if (decision === 'DENY') return ['BLOCK'];
    return ['UNKNOWN_ACTION'];
  }

  private mapToUdmSeverity(severity: string): ChronicleUdmSecurityResult['severity'] {
    const map: Record<string, ChronicleUdmSecurityResult['severity']> = {
      INFO: 'INFORMATIONAL',
      LOW: 'LOW',
      MEDIUM: 'MEDIUM',
      HIGH: 'HIGH',
      CRITICAL: 'CRITICAL',
    };
    return map[severity] || 'NONE';
  }

  private mapRiskStateToScore(riskState: string): number {
    const map: Record<string, number> = {
      LOW: 25,
      MEDIUM: 50,
      HIGH: 75,
      CRITICAL: 100,
    };
    return map[riskState.toUpperCase()] || 0;
  }

  /**
   * Obtain a Google OAuth2 access token for the Chronicle Ingestion API.
   *
   * Uses the service account JSON key to generate a signed JWT and exchange
   * it for an access token via the Google token endpoint.
   * Token is cached until 5 minutes before expiry.
   */
  private async getAccessToken(): Promise<string> {
    const now = Date.now();

    if (this.cachedAccessToken && this.tokenExpiresAt && this.tokenExpiresAt.getTime() > now + 300_000) {
      return this.cachedAccessToken;
    }

    try {
      const serviceAccount = JSON.parse(this.serviceAccountKey);
      const jwtToken = await this.createServiceAccountJwt(serviceAccount);

      const response = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
          grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
          assertion: jwtToken,
        }),
        signal: AbortSignal.timeout(10000),
      });

      if (!response.ok) {
        throw new Error(`Token exchange failed: ${response.status}`);
      }

      const data = await response.json() as { access_token: string; expires_in: number };
      this.cachedAccessToken = data.access_token;
      this.tokenExpiresAt = new Date(now + data.expires_in * 1000);
      return this.cachedAccessToken;
    } catch (error) {
      this.logger.error(`Failed to obtain Chronicle access token: ${error instanceof Error ? error.message : error}`);
      throw error;
    }
  }

  /**
   * Create a signed JWT for Google OAuth2 service account authentication.
   *
   * JWT claims:
   * - iss: service account email
   * - sub: service account email
   * - aud: Google token endpoint
   * - scope: Chronicle ingestion scope
   * - iat/exp: issued at / expires (1 hour)
   *
   * Note: Uses RS256 signing with the service account private key.
   * In production, the @google-cloud/google-auth-library package provides
   * a more complete implementation; this is a lightweight alternative.
   */
  private async createServiceAccountJwt(serviceAccount: Record<string, string>): Promise<string> {
    const { createSign } = await import('crypto');

    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
    const payload = Buffer.from(JSON.stringify({
      iss: serviceAccount.client_email,
      sub: serviceAccount.client_email,
      aud: 'https://oauth2.googleapis.com/token',
      scope: 'https://www.googleapis.com/auth/chronicle-backstory',
      iat: now,
      exp: now + 3600,
    })).toString('base64url');

    const signingInput = `${header}.${payload}`;
    const sign = createSign('RSA-SHA256');
    sign.update(signingInput);
    const signature = sign.sign(serviceAccount.private_key, 'base64url');

    return `${signingInput}.${signature}`;
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}
