import { Controller, Get, Param, Logger } from '@nestjs/common';
import { ProductionReadinessService } from './production-readiness.service';

/**
 * Production Readiness Controller — Sprint 24 Task 24.1
 *
 * Exposes NFR verification and production deployment checklist endpoints.
 *
 * GET /v1/production-readiness/checklist   — Full production deployment checklist with NFR targets
 * GET /v1/production-readiness/nfr/:id    — Verify a specific NFR by ID
 * GET /v1/production-readiness/summary    — Quick summary of overall readiness status
 */
@Controller('v1/production-readiness')
export class ProductionReadinessController {
  private readonly logger = new Logger(ProductionReadinessController.name);

  constructor(private readonly service: ProductionReadinessService) {}

  /**
   * GET /v1/production-readiness/checklist
   *
   * Returns the full production deployment checklist with all NFR targets,
   * benchmark results, and verification methods.
   *
   * NFR categories:
   *  - performance: auth latency, txn token latency, throughput
   *  - scalability: identity capacity, multi-region
   *  - availability: uptime SLA, SSF propagation
   *  - security: zero credential at rest, TLS 1.3, AES-256
   *  - compliance: SOC 2 Type II, ISO 27001, FedRAMP Moderate
   *  - extensibility: policy-as-code engines
   */
  @Get('checklist')
  getChecklist() {
    this.logger.log('Production readiness checklist requested');
    return this.service.getDeploymentChecklist();
  }

  /**
   * GET /v1/production-readiness/nfr/:id
   *
   * Verify a specific NFR and return its current status.
   * Example: GET /v1/production-readiness/nfr/NFR-PERF-01
   */
  @Get('nfr/:id')
  verifyNfr(@Param('id') id: string) {
    this.logger.log(`NFR verification requested: ${id}`);
    return this.service.verifyNfr(id);
  }

  /**
   * GET /v1/production-readiness/summary
   *
   * Returns a quick summary of overall production readiness status.
   */
  @Get('summary')
  getSummary() {
    this.logger.log('Production readiness summary requested');
    const checklist = this.service.getDeploymentChecklist();
    return {
      generatedAt: checklist.generatedAt,
      sprint: checklist.sprint,
      phase: checklist.phase,
      summary: checklist.summary,
      nfrTargets: checklist.nfrTargets,
    };
  }
}
