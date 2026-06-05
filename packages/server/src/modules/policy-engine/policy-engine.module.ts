import { Module } from '@nestjs/common';
import { PolicyEngineService } from './policy-engine.service';
import { PolicyEngineController } from './policy-engine.controller';

/**
 * Policy Engine Module — Sprint 6 Task 6.7
 *
 * Basic OPA/Rego + built-in ABAC policy engine for agent access control.
 * Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 8): policies SHALL be
 * versioned, reviewable, and consistently evaluated across components.
 */
@Module({
  controllers: [PolicyEngineController],
  providers: [PolicyEngineService],
  exports: [PolicyEngineService],
})
export class PolicyEngineModule {}
