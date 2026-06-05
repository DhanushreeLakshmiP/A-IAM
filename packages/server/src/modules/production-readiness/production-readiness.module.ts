import { Module } from '@nestjs/common';
import { ProductionReadinessController } from './production-readiness.controller';
import { ProductionReadinessService } from './production-readiness.service';

/**
 * Production Readiness Module — Sprint 24 Task 24.1
 *
 * Provides NFR verification and production deployment checklist endpoints.
 * Covers all PRD Section 7 Non-Functional Requirements:
 *  - Performance (auth latency < 50ms P99, txn token < 15ms P99, > 50K TPS)
 *  - Scalability (1M+ agent identities, active-active 3+ regions, < 5s replication)
 *  - Availability (99.99% SLA, < 30s SSF revocation propagation)
 *  - Security (zero credential at rest, TLS 1.3, AES-256)
 *  - Compliance (SOC 2 Type II, ISO 27001, FedRAMP Moderate)
 *  - Extensibility (OPA/Rego, Cedar, AuthZEN, custom policy)
 */
@Module({
  controllers: [ProductionReadinessController],
  providers: [ProductionReadinessService],
  exports: [ProductionReadinessService],
})
export class ProductionReadinessModule {}
