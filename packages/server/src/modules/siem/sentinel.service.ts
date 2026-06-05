import { Injectable, Logger } from '@nestjs/common';
import { ConfigService } from '@nestjs/config';
import { createHmac } from 'crypto';
import {
  SENTINEL_LOG_TYPE,
  SIEM_DEFAULT_MAX_RETRIES,
} from '@agentiam/shared';
import type {
  AgentIamSiemEvent,
  SentinelLogEvent,
  SiemForwardResult,
} from '@agentiam/shared';

/**
 * Microsoft Sentinel / Azure Monitor Data Collector API Integration — Sprint 16, Task 16.2
 *
 * Forwards AgentIAM audit events to Microsoft Sentinel via the Azure Monitor
 * Log Analytics Data Collector API (HTTP Data Collector API).
 *
 * Authentication: HMAC-SHA256 signature over:
 *   "POST\n<content-length>\napplication/json\nx-ms-date:<date>\n/api/logs"
 *
 * Acceptance criteria (Task 16.2):
 * - Events searchable in Sentinel
 * - KQL query templates provided
 * - Workbook template delivered
 *
 * Per FR-11: "The platform SHALL implement SIEM integration (Splunk, Sentinel, Chronicle)."
 */
@Injectable()
export class SentinelService {
  private readonly logger = new Logger(SentinelService.name);

  private readonly workspaceId: string;
  private readonly sharedKey: string;
  private readonly logType: string;
  private readonly maxRetries: number;

  private totalEventsForwarded = 0;
  private totalEventsFailed = 0;
  private consecutiveFailures = 0;
  private lastSuccessAt?: Date;
  private lastFailureAt?: Date;
  private totalLatencyMs = 0;
  private forwardCount = 0;

  constructor(private readonly config: ConfigService) {
    this.workspaceId = this.config.get<string>('SENTINEL_WORKSPACE_ID', '');
    this.sharedKey = this.config.get<string>('SENTINEL_SHARED_KEY', '');
    this.logType = this.config.get<string>('SENTINEL_LOG_TYPE', SENTINEL_LOG_TYPE);
    this.maxRetries = this.config.get<number>('SENTINEL_MAX_RETRIES', SIEM_DEFAULT_MAX_RETRIES);

    if (!this.workspaceId || !this.sharedKey) {
      this.logger.warn(
        'SENTINEL_WORKSPACE_ID or SENTINEL_SHARED_KEY not configured — Sentinel forwarding will be disabled',
      );
    }
  }

  /**
   * Forward a batch of AgentIAM events to Microsoft Sentinel.
   *
   * Uses the Azure Monitor HTTP Data Collector API (REST endpoint).
   * Events are serialized as a JSON array.
   */
  async forwardEvents(events: AgentIamSiemEvent[]): Promise<SiemForwardResult> {
    const startTime = Date.now();

    if (!this.workspaceId || !this.sharedKey) {
      return {
        platform: 'SENTINEL',
        status: 'SKIPPED',
        eventsForwarded: 0,
        eventsFailed: 0,
        latencyMs: 0,
        error: 'Sentinel workspace credentials not configured',
      };
    }

    const sentinelEvents = events.map(e => this.toSentinelEvent(e));
    const body = JSON.stringify(sentinelEvents);
    const rfc1123Date = new Date().toUTCString();

    let attempt = 0;
    let lastError: string | undefined;

    while (attempt <= this.maxRetries) {
      try {
        const signature = this.buildSignature(body, rfc1123Date);
        const endpoint = `https://${this.workspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01`;

        const response = await fetch(endpoint, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'Log-Type': this.logType,
            'Authorization': signature,
            'x-ms-date': rfc1123Date,
            'time-generated-field': 'TimeGenerated',
          },
          body,
          signal: AbortSignal.timeout(15000),
        });

        if (!response.ok) {
          const errorText = await response.text();
          throw new Error(`Sentinel API returned ${response.status}: ${errorText}`);
        }

        const latencyMs = Date.now() - startTime;
        this.totalEventsForwarded += events.length;
        this.consecutiveFailures = 0;
        this.lastSuccessAt = new Date();
        this.totalLatencyMs += latencyMs;
        this.forwardCount++;

        this.logger.log(
          `Sentinel: forwarded ${events.length} events in ${latencyMs}ms (attempt ${attempt + 1})`,
        );

        return {
          platform: 'SENTINEL',
          status: 'SUCCESS',
          eventsForwarded: events.length,
          eventsFailed: 0,
          latencyMs,
        };
      } catch (error) {
        attempt++;
        lastError = error instanceof Error ? error.message : String(error);
        this.logger.warn(
          `Sentinel attempt ${attempt}/${this.maxRetries + 1} failed: ${lastError}`,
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
      `Sentinel: failed to forward ${events.length} events after ${attempt} attempts: ${lastError}`,
    );

    return {
      platform: 'SENTINEL',
      status: 'FAILED',
      eventsForwarded: 0,
      eventsFailed: events.length,
      latencyMs,
      error: lastError,
    };
  }

  /**
   * Test connectivity to Azure Monitor Data Collector API.
   */
  async testConnectivity(): Promise<{ healthy: boolean; latencyMs: number; error?: string }> {
    if (!this.workspaceId || !this.sharedKey) {
      return { healthy: false, latencyMs: 0, error: 'Workspace credentials not configured' };
    }

    const startTime = Date.now();
    try {
      const testEvent: SentinelLogEvent = {
        TimeGenerated: new Date().toISOString(),
        SourceSystem: 'AgentIAM',
        Computer: 'agentiam-platform',
        AgentSpiffeId: 'spiffe://agentiam.local/system/test',
        AgentName: 'Connectivity Test',
        AgentSponsor: 'system',
        Category: 'system',
        EventAction: 'CONNECTIVITY_TEST',
        Severity: 'INFO',
        Resource: 'system',
        AuthorizationDecision: '',
        CorrelationId: 'connectivity-test',
        RiskState: '',
        AttestationState: '',
        AimsLayer: 'L7_OBSERVABILITY',
        MetadataJson: '{}',
      };

      const body = JSON.stringify([testEvent]);
      const rfc1123Date = new Date().toUTCString();
      const signature = this.buildSignature(body, rfc1123Date);
      const endpoint = `https://${this.workspaceId}.ods.opinsights.azure.com/api/logs?api-version=2016-04-01`;

      const response = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'Log-Type': this.logType,
          'Authorization': signature,
          'x-ms-date': rfc1123Date,
          'time-generated-field': 'TimeGenerated',
        },
        body,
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
   * Get health metrics for the Sentinel connector.
   */
  getHealth() {
    return {
      platform: 'SENTINEL' as const,
      healthy: this.consecutiveFailures === 0 && !!this.workspaceId && !!this.sharedKey,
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

  // ─── Private: Event Mapping ────────────────────────────────────────────────

  private toSentinelEvent(event: AgentIamSiemEvent): SentinelLogEvent {
    return {
      TimeGenerated: event.timestamp,
      SourceSystem: 'AgentIAM',
      Computer: 'agentiam-platform',
      AgentSpiffeId: event.agentSpiffeId,
      AgentName: event.agentName || event.agentSpiffeId,
      AgentSponsor: event.humanSponsor || '',
      Category: event.category,
      EventAction: event.action,
      Severity: event.severity,
      Resource: event.resource || '',
      AuthorizationDecision: event.authorizationDecision || '',
      CorrelationId: event.correlationId,
      RiskState: event.riskState || '',
      AttestationState: event.attestationState || '',
      AimsLayer: this.resolveAimsLayer(event.category),
      MetadataJson: event.metadata ? JSON.stringify(event.metadata) : '{}',
    };
  }

  /**
   * Build HMAC-SHA256 signature for Azure Monitor Data Collector API.
   *
   * Signature format (RFC 4634):
   *   StringToSign = "POST\n<content-length>\napplication/json\nx-ms-date:<date>\n/api/logs"
   *   Signature = Base64(HMAC-SHA256(StringToSign, Base64Decode(sharedKey)))
   *   Authorization = "SharedKey <workspaceId>:<signature>"
   */
  private buildSignature(body: string, rfc1123Date: string): string {
    const contentLength = Buffer.byteLength(body, 'utf8');
    const stringToSign =
      `POST\n${contentLength}\napplication/json\nx-ms-date:${rfc1123Date}\n/api/logs`;

    const decodedKey = Buffer.from(this.sharedKey, 'base64');
    const signature = createHmac('sha256', decodedKey)
      .update(stringToSign, 'utf8')
      .digest('base64');

    return `SharedKey ${this.workspaceId}:${signature}`;
  }

  private resolveAimsLayer(category: string): string {
    const categoryMap: Record<string, string> = {
      authentication: 'L5',
      authorization: 'L6',
      credential: 'L2',
      attestation: 'L3',
      anomaly: 'L7',
      ssf: 'L7',
      audit: 'L7',
      agent: 'L1',
    };
    return categoryMap[category.toLowerCase()] || 'L7';
  }

  private sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms));
  }
}
