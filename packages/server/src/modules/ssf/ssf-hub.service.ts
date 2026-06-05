import { Injectable, Logger, Inject, BadRequestException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import Redis from 'ioredis';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { REDIS_CLIENT } from '../../config/redis.module';
import { CaepProcessorService } from './caep-processor.service';
import { RiscProcessorService } from './risc-processor.service';
import { RemediationEngineService } from './remediation-engine.service';
import {
  SSF_EVENT_PREFIX,
  SSF_PUBSUB_CHANNEL,
  SSF_DISTRIBUTION_TARGET_MS,
  SSF_SIGNAL_TYPES,
} from '@agentiam/shared';
import type {
  SsfSignalType,
  SsfSeverity,
  SsfEventStatus,
  PublishSsfEventRequest,
  PublishSsfEventResponse,
  SsfEventQuery,
  SsfHubStatus,
} from '@agentiam/shared';

/**
 * SSF Hub Service — Sprint 13, Task 13.1
 *
 * Central Shared Signals Framework hub implementing:
 * - Event receiver: accepts CAEP and RISC signals
 * - Event store: persists all events to database
 * - Subscriber management: registers/deregisters signal consumers
 * - Event distribution engine: routes events to matching subscribers
 *
 * Per FR-11: "The platform SHALL implement OpenID SSF with both CAEP and RISC.
 * All system participants SHALL be able to subscribe to change notifications."
 *
 * Acceptance criteria:
 * - SSF Hub accepts events via standard SSF API
 * - Subscribers registered; events distributed within < 5s
 */
@Injectable()
export class SsfHubService {
  private readonly logger = new Logger(SsfHubService.name);
  private totalEventsProcessed = 0;
  private totalDistributionLatencyMs = 0;

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    @Inject(REDIS_CLIENT) private readonly redis: Redis,
    private readonly caepProcessor: CaepProcessorService,
    private readonly riscProcessor: RiscProcessorService,
    private readonly remediationEngine: RemediationEngineService,
  ) {
    this.logger.log('SSF Hub service initialized');
  }

  // ─── Event Receiver ────────────────────────────────────────────────────────

  /**
   * Publish an SSF event (CAEP or RISC signal).
   *
   * Flow:
   * 1. Validate signal type
   * 2. Persist event to database
   * 3. Process signal (CAEP or RISC specific logic)
   * 4. Trigger remediation for high-severity signals
   * 5. Distribute to all matching subscribers
   * 6. Emit audit event
   */
  async publishEvent(request: PublishSsfEventRequest): Promise<PublishSsfEventResponse> {
    const startTime = Date.now();
    const eventId = uuidv4();
    const correlationId = request.correlationId || uuidv4();

    // Validate signal type
    if (!SSF_SIGNAL_TYPES.includes(request.signalType as any)) {
      throw new BadRequestException(
        `Invalid signal type: ${request.signalType}. Valid types: ${SSF_SIGNAL_TYPES.join(', ')}`,
      );
    }

    // Persist event
    const ssfEvent = await this.prisma.ssfEvent.create({
      data: {
        id: eventId,
        signalType: request.signalType,
        severity: request.severity as any,
        subjectId: request.subjectId,
        subjectType: request.subjectType,
        issuer: 'agentiam-ssf-hub',
        payload: request.payload as any,
        correlationId,
        status: 'PROCESSING',
        sourceDomain: request.sourceDomain || null,
      },
    });

    this.logger.log(
      `SSF event received: type=${request.signalType}, severity=${request.severity}, ` +
      `subject=${request.subjectId}, eventId=${eventId}`,
    );

    // Process signal based on type (CAEP or RISC)
    let remediationTriggered = false;
    try {
      if (this.isCaepSignal(request.signalType as SsfSignalType)) {
        await this.caepProcessor.processSignal(
          request.signalType as SsfSignalType,
          request.subjectId,
          request.payload,
          correlationId,
        );
      } else {
        await this.riscProcessor.processSignal(
          request.signalType as SsfSignalType,
          request.subjectId,
          request.payload,
          correlationId,
        );
      }

      // Trigger remediation for HIGH/CRITICAL severity
      if (request.severity === 'HIGH' || request.severity === 'CRITICAL') {
        remediationTriggered = true;
        await this.remediationEngine.executeRemediation({
          signalType: request.signalType as SsfSignalType,
          severity: request.severity as SsfSeverity,
          subjectId: request.subjectId,
          actions: this.remediationEngine.determineActions(
            request.signalType as SsfSignalType,
            request.severity as SsfSeverity,
          ),
          correlationId,
        });
      }
    } catch (error) {
      this.logger.error(
        `SSF signal processing failed: eventId=${eventId}, error=${error instanceof Error ? error.message : error}`,
      );
    }

    // Distribute to subscribers
    const subscribersNotified = await this.distributeEvent(
      eventId,
      request.signalType as SsfSignalType,
      request.severity as SsfSeverity,
      request.subjectId,
      request.payload,
      correlationId,
    );

    // Update event status
    const distributionLatencyMs = Date.now() - startTime;
    await this.prisma.ssfEvent.update({
      where: { id: eventId },
      data: {
        status: 'DISTRIBUTED',
        subscribersNotified,
        distributionLatencyMs,
        processedAt: new Date(),
      },
    });

    // Track metrics
    this.totalEventsProcessed++;
    this.totalDistributionLatencyMs += distributionLatencyMs;

    // Cache event in Redis for fast lookups
    await this.redis.setex(
      `${SSF_EVENT_PREFIX}${eventId}`,
      3600,
      JSON.stringify({
        eventId,
        signalType: request.signalType,
        severity: request.severity,
        subjectId: request.subjectId,
        status: 'DISTRIBUTED',
        distributionLatencyMs,
      }),
    );

    // Emit audit event
    await this.auditService.emit({
      agentId: await this.resolveAgentId(request.subjectId),
      resource: `ssf:${request.signalType}`,
      action: 'SSF_EVENT_RECEIVED',
      correlationId,
      riskState: request.severity,
      metadata: {
        eventId,
        signalType: request.signalType,
        severity: request.severity,
        subjectId: request.subjectId,
        subscribersNotified,
        remediationTriggered,
        distributionLatencyMs,
        withinTarget: distributionLatencyMs <= SSF_DISTRIBUTION_TARGET_MS,
      },
    });

    if (distributionLatencyMs > SSF_DISTRIBUTION_TARGET_MS) {
      this.logger.warn(
        `SSF distribution exceeded target: ${distributionLatencyMs}ms > ${SSF_DISTRIBUTION_TARGET_MS}ms`,
      );
    }

    this.logger.log(
      `SSF event processed: eventId=${eventId}, subscribers=${subscribersNotified}, ` +
      `latency=${distributionLatencyMs}ms, remediation=${remediationTriggered}`,
    );

    return {
      eventId,
      signalType: request.signalType as SsfSignalType,
      severity: request.severity as SsfSeverity,
      subjectId: request.subjectId,
      status: 'DISTRIBUTED' as SsfEventStatus,
      subscribersNotified,
      remediationTriggered,
      issuedAt: ssfEvent.issuedAt,
    };
  }

  // ─── Event Store & Query ───────────────────────────────────────────────────

  /**
   * Query SSF events with filters and pagination.
   */
  async queryEvents(query: SsfEventQuery) {
    const { page = 1, limit = 20 } = query;

    const where: any = {
      ...(query.signalType && { signalType: query.signalType }),
      ...(query.severity && { severity: query.severity }),
      ...(query.subjectId && { subjectId: query.subjectId }),
      ...(query.status && { status: query.status }),
      ...((query.startDate || query.endDate) && {
        issuedAt: {
          ...(query.startDate && { gte: query.startDate }),
          ...(query.endDate && { lte: query.endDate }),
        },
      }),
    };

    const [events, total] = await Promise.all([
      this.prisma.ssfEvent.findMany({
        where,
        orderBy: { issuedAt: 'desc' },
        skip: (page - 1) * limit,
        take: limit,
      }),
      this.prisma.ssfEvent.count({ where }),
    ]);

    return {
      data: events,
      meta: { total, page, limit, totalPages: Math.ceil(total / limit) },
    };
  }

  /**
   * Get a specific SSF event by ID.
   */
  async getEvent(eventId: string) {
    return this.prisma.ssfEvent.findUnique({ where: { id: eventId } });
  }

  /**
   * Get events for a specific subject (agent).
   */
  async getSubjectEvents(subjectId: string, limit = 20) {
    return this.prisma.ssfEvent.findMany({
      where: { subjectId },
      orderBy: { issuedAt: 'desc' },
      take: limit,
    });
  }

  // ─── Hub Status ────────────────────────────────────────────────────────────

  /**
   * Get SSF Hub health/status information.
   */
  async getHubStatus(): Promise<SsfHubStatus> {
    const [totalSubscribers, activeSubscribers, lastEvent] = await Promise.all([
      this.prisma.ssfSubscriber.count(),
      this.prisma.ssfSubscriber.count({ where: { status: 'ACTIVE' } }),
      this.prisma.ssfEvent.findFirst({ orderBy: { issuedAt: 'desc' } }),
    ]);

    return {
      healthy: true,
      totalSubscribers,
      activeSubscribers,
      totalEventsProcessed: this.totalEventsProcessed,
      averageDistributionLatencyMs: this.totalEventsProcessed > 0
        ? Math.round(this.totalDistributionLatencyMs / this.totalEventsProcessed)
        : 0,
      lastEventAt: lastEvent?.issuedAt,
    };
  }

  // ─── Event Distribution ────────────────────────────────────────────────────

  /**
   * Distribute an SSF event to all matching subscribers.
   *
   * Subscribers are matched by signal type. Push subscribers receive
   * webhook calls; poll subscribers will pick up events via the query API.
   */
  private async distributeEvent(
    eventId: string,
    signalType: SsfSignalType,
    severity: SsfSeverity,
    subjectId: string,
    payload: Record<string, unknown>,
    correlationId: string,
  ): Promise<number> {
    // Find active subscribers matching the signal type
    const subscribers = await this.prisma.ssfSubscriber.findMany({
      where: {
        status: 'ACTIVE',
        signalTypes: { has: signalType },
      },
    });

    let notified = 0;

    for (const subscriber of subscribers) {
      try {
        if (subscriber.deliveryMethod === 'PUSH' && subscriber.callbackUrl) {
          await this.pushToSubscriber(subscriber, {
            eventId,
            signalType,
            severity,
            subjectId,
            payload,
            correlationId,
            issuedAt: new Date().toISOString(),
          });
        }

        // Update last delivery timestamp
        await this.prisma.ssfSubscriber.update({
          where: { id: subscriber.id },
          data: {
            lastDeliveryAt: new Date(),
            failureCount: 0,
          },
        });

        notified++;
      } catch (error) {
        this.logger.error(
          `SSF delivery failed: subscriber=${subscriber.name}, error=${error instanceof Error ? error.message : error}`,
        );

        // Increment failure count
        const updatedSubscriber = await this.prisma.ssfSubscriber.update({
          where: { id: subscriber.id },
          data: {
            failureCount: { increment: 1 },
          },
        });

        // Pause subscriber if too many failures
        if (updatedSubscriber.failureCount >= subscriber.maxFailures) {
          await this.prisma.ssfSubscriber.update({
            where: { id: subscriber.id },
            data: { status: 'PAUSED' },
          });

          await this.auditService.emit({
            agentId: await this.resolveAgentId(subjectId),
            resource: `ssf:subscriber:${subscriber.name}`,
            action: 'SSF_SUBSCRIBER_PAUSED',
            correlationId,
            metadata: {
              subscriberId: subscriber.id,
              subscriberName: subscriber.name,
              failureCount: updatedSubscriber.failureCount,
              reason: 'Max consecutive failures exceeded',
            },
          });

          this.logger.warn(
            `SSF subscriber paused due to failures: ${subscriber.name} (${updatedSubscriber.failureCount} failures)`,
          );
        }
      }
    }

    // Publish event to Redis pub/sub channel for real-time listeners
    await this.redis.publish(
      SSF_PUBSUB_CHANNEL,
      JSON.stringify({ eventId, signalType, severity, subjectId, correlationId }),
    );

    return notified;
  }

  /**
   * Push SSF event to a subscriber via webhook.
   */
  private async pushToSubscriber(
    subscriber: { name: string; callbackUrl: string | null },
    event: Record<string, unknown>,
  ): Promise<void> {
    if (!subscriber.callbackUrl) return;

    const response = await fetch(subscriber.callbackUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-SSF-Event-Type': event.signalType as string,
        'X-SSF-Severity': event.severity as string,
      },
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(5000),
    });

    if (!response.ok) {
      throw new Error(`Webhook failed: ${response.status} ${response.statusText}`);
    }
  }

  // ─── Helpers ───────────────────────────────────────────────────────────────

  private isCaepSignal(signalType: SsfSignalType): boolean {
    return [
      'session-revoked',
      'token-revoked',
      'credential-change',
      'risk-level-change',
    ].includes(signalType);
  }

  /**
   * Resolve an agent UUID from a SPIFFE ID or return the input as-is.
   */
  private async resolveAgentId(subjectId: string): Promise<string> {
    if (subjectId.startsWith('spiffe://')) {
      const agent = await this.prisma.agent.findUnique({
        where: { spiffeId: subjectId, deletedAt: null },
        select: { id: true },
      });
      return agent?.id || subjectId;
    }
    return subjectId;
  }
}
