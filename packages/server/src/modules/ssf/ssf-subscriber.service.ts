import { Injectable, Logger, BadRequestException, NotFoundException } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { SSF_SUBSCRIBER_MAX_FAILURES, SSF_SIGNAL_TYPES } from '@agentiam/shared';
import type { SsfSubscriberRegistration } from '@agentiam/shared';

/**
 * SSF Subscriber Management Service — Sprint 13, Task 13.5
 *
 * Manages subscriber registration for all platform components:
 * - Gateway
 * - Policy engine
 * - Registry
 * - Credential manager
 *
 * Acceptance criteria:
 * - All components subscribe to relevant signal types
 * - Heartbeat monitoring for subscriber health
 */
@Injectable()
export class SsfSubscriberService {
  private readonly logger = new Logger(SsfSubscriberService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('SSF subscriber service initialized');
  }

  /**
   * Register a new SSF subscriber.
   */
  async registerSubscriber(registration: SsfSubscriberRegistration) {
    // Validate signal types
    for (const st of registration.signalTypes) {
      if (!SSF_SIGNAL_TYPES.includes(st as any)) {
        throw new BadRequestException(
          `Invalid signal type: ${st}. Valid types: ${SSF_SIGNAL_TYPES.join(', ')}`,
        );
      }
    }

    // Check for duplicate name
    const existing = await this.prisma.ssfSubscriber.findUnique({
      where: { name: registration.name },
    });

    if (existing) {
      // Update existing subscriber
      const updated = await this.prisma.ssfSubscriber.update({
        where: { id: existing.id },
        data: {
          signalTypes: registration.signalTypes,
          callbackUrl: registration.callbackUrl || existing.callbackUrl,
          deliveryMethod: registration.deliveryMethod || existing.deliveryMethod,
          maxFailures: registration.maxFailures || existing.maxFailures,
          status: 'ACTIVE',
          failureCount: 0,
        },
      });

      this.logger.log(`SSF subscriber updated: ${registration.name}`);
      return updated;
    }

    const subscriber = await this.prisma.ssfSubscriber.create({
      data: {
        name: registration.name,
        signalTypes: registration.signalTypes,
        callbackUrl: registration.callbackUrl || null,
        deliveryMethod: registration.deliveryMethod || 'PUSH',
        maxFailures: registration.maxFailures || SSF_SUBSCRIBER_MAX_FAILURES,
        status: 'ACTIVE',
      },
    });

    await this.auditService.emit({
      agentId: 'system',
      resource: `ssf:subscriber:${registration.name}`,
      action: 'SSF_SUBSCRIBER_REGISTERED',
      correlationId: uuidv4(),
      metadata: {
        subscriberId: subscriber.id,
        subscriberName: registration.name,
        signalTypes: registration.signalTypes,
        deliveryMethod: registration.deliveryMethod || 'PUSH',
      },
    });

    this.logger.log(
      `SSF subscriber registered: ${registration.name}, signals=${registration.signalTypes.join(',')}`,
    );

    return subscriber;
  }

  /**
   * Unregister a subscriber.
   */
  async unregisterSubscriber(subscriberId: string) {
    const subscriber = await this.prisma.ssfSubscriber.findUnique({
      where: { id: subscriberId },
    });

    if (!subscriber) {
      throw new NotFoundException(`Subscriber not found: ${subscriberId}`);
    }

    await this.prisma.ssfSubscriber.delete({ where: { id: subscriberId } });

    this.logger.log(`SSF subscriber unregistered: ${subscriber.name}`);
    return { deleted: true, name: subscriber.name };
  }

  /**
   * Get all subscribers.
   */
  async listSubscribers() {
    return this.prisma.ssfSubscriber.findMany({
      orderBy: { registeredAt: 'asc' },
    });
  }

  /**
   * Get a subscriber by name.
   */
  async getSubscriber(name: string) {
    return this.prisma.ssfSubscriber.findUnique({ where: { name } });
  }

  /**
   * Pause a subscriber (stop sending events).
   */
  async pauseSubscriber(subscriberId: string) {
    const subscriber = await this.prisma.ssfSubscriber.findUnique({
      where: { id: subscriberId },
    });

    if (!subscriber) {
      throw new NotFoundException(`Subscriber not found: ${subscriberId}`);
    }

    const updated = await this.prisma.ssfSubscriber.update({
      where: { id: subscriberId },
      data: { status: 'PAUSED' },
    });

    await this.auditService.emit({
      agentId: 'system',
      resource: `ssf:subscriber:${subscriber.name}`,
      action: 'SSF_SUBSCRIBER_PAUSED',
      correlationId: uuidv4(),
      metadata: {
        subscriberId,
        subscriberName: subscriber.name,
        reason: 'Manual pause',
      },
    });

    this.logger.log(`SSF subscriber paused: ${subscriber.name}`);
    return updated;
  }

  /**
   * Resume a paused subscriber.
   */
  async resumeSubscriber(subscriberId: string) {
    const subscriber = await this.prisma.ssfSubscriber.findUnique({
      where: { id: subscriberId },
    });

    if (!subscriber) {
      throw new NotFoundException(`Subscriber not found: ${subscriberId}`);
    }

    const updated = await this.prisma.ssfSubscriber.update({
      where: { id: subscriberId },
      data: { status: 'ACTIVE', failureCount: 0 },
    });

    await this.auditService.emit({
      agentId: 'system',
      resource: `ssf:subscriber:${subscriber.name}`,
      action: 'SSF_SUBSCRIBER_RESUMED',
      correlationId: uuidv4(),
      metadata: {
        subscriberId,
        subscriberName: subscriber.name,
      },
    });

    this.logger.log(`SSF subscriber resumed: ${subscriber.name}`);
    return updated;
  }

  /**
   * Perform health check on all active subscribers.
   * Updates lastHealthCheckAt for each subscriber.
   */
  async healthCheckAll(): Promise<{
    total: number;
    healthy: number;
    unhealthy: number;
    results: Array<{ name: string; status: string; healthy: boolean }>;
  }> {
    const subscribers = await this.prisma.ssfSubscriber.findMany({
      where: { status: 'ACTIVE' },
    });

    const results: Array<{ name: string; status: string; healthy: boolean }> = [];

    for (const subscriber of subscribers) {
      let healthy = true;

      // For PUSH subscribers, try to reach their callback URL
      if (subscriber.deliveryMethod === 'PUSH' && subscriber.callbackUrl) {
        try {
          const response = await fetch(`${subscriber.callbackUrl}/health`, {
            method: 'GET',
            signal: AbortSignal.timeout(3000),
          });
          healthy = response.ok;
        } catch {
          healthy = false;
        }
      }

      await this.prisma.ssfSubscriber.update({
        where: { id: subscriber.id },
        data: { lastHealthCheckAt: new Date() },
      });

      results.push({
        name: subscriber.name,
        status: healthy ? 'HEALTHY' : 'UNHEALTHY',
        healthy,
      });
    }

    return {
      total: results.length,
      healthy: results.filter((r) => r.healthy).length,
      unhealthy: results.filter((r) => !r.healthy).length,
      results,
    };
  }

  /**
   * Register default platform component subscribers.
   *
   * Called during module initialization to ensure all platform components
   * are subscribed to relevant signal types.
   */
  async registerPlatformSubscribers(): Promise<void> {
    const platformSubscribers: SsfSubscriberRegistration[] = [
      {
        name: 'gateway',
        signalTypes: [
          'session-revoked',
          'token-revoked',
          'credential-change',
          'risk-level-change',
          'account-disabled',
          'credential-compromise',
          'suspicious-activity',
        ],
        deliveryMethod: 'POLL',
      },
      {
        name: 'policy-engine',
        signalTypes: [
          'risk-level-change',
          'credential-change',
          'account-disabled',
          'suspicious-activity',
        ],
        deliveryMethod: 'POLL',
      },
      {
        name: 'credential-manager',
        signalTypes: [
          'credential-change',
          'credential-compromise',
          'account-disabled',
        ],
        deliveryMethod: 'POLL',
      },
      {
        name: 'agent-registry',
        signalTypes: [
          'account-disabled',
          'risk-level-change',
          'suspicious-activity',
        ],
        deliveryMethod: 'POLL',
      },
    ];

    for (const sub of platformSubscribers) {
      try {
        await this.registerSubscriber(sub);
      } catch (error) {
        this.logger.warn(
          `Failed to register platform subscriber ${sub.name}: ${error instanceof Error ? error.message : error}`,
        );
      }
    }

    this.logger.log(
      `Platform subscribers registered: ${platformSubscribers.map((s) => s.name).join(', ')}`,
    );
  }
}
