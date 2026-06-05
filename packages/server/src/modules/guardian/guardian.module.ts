import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { SsfModule } from '../ssf/ssf.module';
import { GuardianAgentService } from './guardian-agent.service';
import { EmergencyRevocationService } from './emergency-revocation.service';
import { GuardianController } from './guardian.controller';

/**
 * Guardian Agent API Module — Sprint 16 (Tasks 16.4, 16.6)
 *
 * Provides the REST + SSE interface for supervisory Guardian AI systems:
 *
 * Task 16.4 — Guardian Agent API:
 * - Guardian agent registration and lifecycle management
 * - Real-time authorization engine queries (< 50ms at P99)
 * - Behavioral anomaly event stream (SSE/WebSocket)
 *
 * Task 16.6 — Emergency Revocation API:
 * - Instant kill-switch for any agent identity
 * - Revokes all credentials, sessions, JIT credentials, delegation chains
 * - Propagates SSF CREDENTIAL_COMPROMISE signal globally (< 30s)
 *
 * Per FR-13 (AIMS Layer 7):
 * "The platform SHALL provide APIs for Guardian Agents to query authorization
 * engines in real-time, receive behavioral anomaly feeds, and invoke emergency
 * revocation procedures."
 */
@Module({
  imports: [AuditModule, SsfModule],
  providers: [
    GuardianAgentService,
    EmergencyRevocationService,
  ],
  controllers: [GuardianController],
  exports: [
    GuardianAgentService,
    EmergencyRevocationService,
  ],
})
export class GuardianModule {}
