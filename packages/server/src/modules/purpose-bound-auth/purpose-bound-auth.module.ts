import { Module } from '@nestjs/common';
import { PurposeBoundAuthService } from './purpose-bound-auth.service';
import { PurposeBoundAuthController } from './purpose-bound-auth.controller';

/**
 * Purpose-Bound Authorization Module — Sprint 12 Task 12.2
 *
 * Agents declare task intent at request time; the policy engine validates
 * that requested access aligns with the declared purpose.
 */
@Module({
  controllers: [PurposeBoundAuthController],
  providers: [PurposeBoundAuthService],
  exports: [PurposeBoundAuthService],
})
export class PurposeBoundAuthModule {}
