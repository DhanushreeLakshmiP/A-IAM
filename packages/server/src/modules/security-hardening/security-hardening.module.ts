import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { Soc2EvidenceService } from './soc2-evidence.service';
import { Iso27001MappingService } from './iso27001-mapping.service';
import { PenTestService } from './pen-test.service';
import { VulnerabilityManagementService } from './vulnerability-management.service';
import { EncryptionAuditService } from './encryption-audit.service';
import { ChaosEngineeringService } from './chaos-engineering.service';
import { PqcAssessmentService } from './pqc-assessment.service';
import { SecurityHardeningController } from './security-hardening.controller';

/**
 * Security Hardening Module — Sprint 22 (Tasks 22.1–22.7)
 *
 * Security hardening and certification preparation for Phase 4:
 * - Task 22.1: SOC 2 Type II evidence automation — continuous control monitoring (AIMS L9)
 * - Task 22.2: ISO 27001:2022 Annex A control mapping & Statement of Applicability (AIMS L9)
 * - Task 22.3: Penetration testing scope & findings tracker (all AIMS layers)
 * - Task 22.4: Vulnerability management — Snyk/Trivy, SAST/DAST pipeline integration
 * - Task 22.5: Encryption audit — TLS 1.3, AES-256-GCM, KMS key rotation
 * - Task 22.6: Chaos engineering resilience testing — credential rotation, SPIRE failover, SSF loss
 * - Task 22.7: Post-quantum cryptography assessment & 2027 migration roadmap
 *
 * Sprint Velocity Target: 32 SP
 */
@Module({
  imports: [AuditModule],
  providers: [
    Soc2EvidenceService,
    Iso27001MappingService,
    PenTestService,
    VulnerabilityManagementService,
    EncryptionAuditService,
    ChaosEngineeringService,
    PqcAssessmentService,
  ],
  controllers: [SecurityHardeningController],
  exports: [
    Soc2EvidenceService,
    Iso27001MappingService,
    PenTestService,
    VulnerabilityManagementService,
    EncryptionAuditService,
    ChaosEngineeringService,
    PqcAssessmentService,
  ],
})
export class SecurityHardeningModule {}
