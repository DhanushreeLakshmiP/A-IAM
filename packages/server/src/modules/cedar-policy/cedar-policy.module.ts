import { Module } from '@nestjs/common';
import { CedarPolicyService } from './cedar-policy.service';
import { CedarPolicyController } from './cedar-policy.controller';

/**
 * Cedar Policy Module — Sprint 12 Task 12.4
 *
 * Adds Cedar as an alternative policy language to OPA/Rego.
 * Per FR-10: policy engine SHALL support OPA/Rego, Cedar, and custom languages.
 */
@Module({
  controllers: [CedarPolicyController],
  providers: [CedarPolicyService],
  exports: [CedarPolicyService],
})
export class CedarPolicyModule {}
