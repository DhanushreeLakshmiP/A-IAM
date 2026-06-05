import { Module } from '@nestjs/common';
import { TieredAutonomyService } from './tiered-autonomy.service';
import { TieredAutonomyController } from './tiered-autonomy.controller';

/**
 * Tiered Autonomy Module — Sprint 12 Task 12.3
 *
 * Implements tiered autonomy levels (observation-only, human-supervised,
 * semi-autonomous, fully-autonomous) with different CIBA escalation and
 * scope restrictions per tier.
 */
@Module({
  controllers: [TieredAutonomyController],
  providers: [TieredAutonomyService],
  exports: [TieredAutonomyService],
})
export class TieredAutonomyModule {}
