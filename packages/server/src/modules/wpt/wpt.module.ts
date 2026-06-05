import { Module } from '@nestjs/common';
import { WptController } from './wpt.controller';
import { WptService } from './wpt.service';
import { WptGuard } from './wpt.guard';

/**
 * WptModule — AIMS Layer 5 (Authentication), Application Layer.
 *
 * Sprint 5 Tasks 5.2 & 5.3:
 * - Task 5.2: WPT generation library (signed JWT with htm, htu, wth, jti claims)
 * - Task 5.3: WPT validation middleware with JTI replay detection via Redis
 *
 * AuditModule, PrismaModule, and RedisModule are @Global() and available without explicit import.
 */
@Module({
  controllers: [WptController],
  providers: [WptService, WptGuard],
  exports: [WptService, WptGuard],
})
export class WptModule {}
