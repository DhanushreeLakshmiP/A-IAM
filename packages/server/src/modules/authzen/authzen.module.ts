import { Module } from '@nestjs/common';
import { AuthZENService } from './authzen.service';
import { AuthZENController } from './authzen.controller';
import { PolicyEngineModule } from '../policy-engine/policy-engine.module';
import { CedarPolicyModule } from '../cedar-policy/cedar-policy.module';
import { ReBACModule } from '../rebac/rebac.module';

/**
 * AuthZEN Module — Sprint 12 Task 12.5
 *
 * OpenID AuthZEN interoperable authorization API.
 * Orchestrates across ABAC, Cedar, and ReBAC policy engines.
 *
 * Per FR-10: integrate with the OpenID AuthZEN interoperable authorization API.
 */
@Module({
  imports: [PolicyEngineModule, CedarPolicyModule, ReBACModule],
  controllers: [AuthZENController],
  providers: [AuthZENService],
  exports: [AuthZENService],
})
export class AuthZENModule {}
