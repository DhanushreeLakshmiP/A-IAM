import { Module } from '@nestjs/common';
import { ReBACService } from './rebac.service';
import { ReBACController } from './rebac.controller';

/**
 * ReBAC Module — Sprint 12 Task 12.1
 *
 * Relationship-Based Access Control for data-classification-aware authorization.
 * Per FR-10: agents access classified data controlled by relationship rules.
 */
@Module({
  controllers: [ReBACController],
  providers: [ReBACService],
  exports: [ReBACService],
})
export class ReBACModule {}
