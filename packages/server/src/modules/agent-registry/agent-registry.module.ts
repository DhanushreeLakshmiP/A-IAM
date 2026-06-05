import { Module } from '@nestjs/common';
import { AgentRegistryController } from './agent-registry.controller';
import { AgentRegistryService } from './agent-registry.service';
import { SpireModule } from '../spire/spire.module';

/**
 * AgentRegistryModule — AIMS Layer 1 (Identifier) + Layer 3 (Attestation).
 *
 * Sprint 2: Full CRUD lifecycle for agent identities.
 * Sprint 3: Integrated SPIRE workload registration on agent creation/deprovisioning.
 */
@Module({
  imports: [SpireModule],
  controllers: [AgentRegistryController],
  providers: [AgentRegistryService],
  exports: [AgentRegistryService],
})
export class AgentRegistryModule {}
