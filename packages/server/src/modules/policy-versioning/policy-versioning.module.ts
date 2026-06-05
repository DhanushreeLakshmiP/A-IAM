import { Module } from '@nestjs/common';
import { PolicyVersioningService } from './policy-versioning.service';
import { PolicyVersioningController } from './policy-versioning.controller';

/**
 * Policy Versioning Module — Sprint 12 Task 12.6
 *
 * Version-controlled policy management with rollback support.
 * Per AIMS Layer 8: policies SHALL be versioned, reviewable,
 * and consistently evaluated across components.
 */
@Module({
  controllers: [PolicyVersioningController],
  providers: [PolicyVersioningService],
  exports: [PolicyVersioningService],
})
export class PolicyVersioningModule {}
