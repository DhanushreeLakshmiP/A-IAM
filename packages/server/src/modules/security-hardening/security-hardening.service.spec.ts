import { Test, TestingModule } from '@nestjs/testing';
import { Soc2EvidenceService } from './soc2-evidence.service';
import { Iso27001MappingService } from './iso27001-mapping.service';
import { PenTestService } from './pen-test.service';
import { VulnerabilityManagementService } from './vulnerability-management.service';
import { EncryptionAuditService } from './encryption-audit.service';
import { ChaosEngineeringService } from './chaos-engineering.service';
import { PqcAssessmentService } from './pqc-assessment.service';
import { AuditService } from '../audit/audit.service';
import type { Soc2Control, Iso27001ControlMapping, CryptoOperation } from '@agentiam/shared';

/**
 * Security Hardening Unit Tests — Sprint 22
 *
 * Covers all 7 sprint tasks:
 * - Task 22.1: SOC 2 Type II evidence automation (Soc2EvidenceService)
 * - Task 22.2: ISO 27001 Annex A control mapping (Iso27001MappingService)
 * - Task 22.3: Penetration testing (PenTestService)
 * - Task 22.4: Vulnerability management (VulnerabilityManagementService)
 * - Task 22.5: Encryption audit (EncryptionAuditService)
 * - Task 22.6: Chaos engineering (ChaosEngineeringService)
 * - Task 22.7: PQC assessment (PqcAssessmentService)
 */
describe('SecurityHardening', () => {
  const mockAudit = { emit: jest.fn().mockResolvedValue(undefined) };

  let soc2: Soc2EvidenceService;
  let iso27001: Iso27001MappingService;
  let penTest: PenTestService;
  let vulnMgmt: VulnerabilityManagementService;
  let encryptionAudit: EncryptionAuditService;
  let chaos: ChaosEngineeringService;
  let pqc: PqcAssessmentService;

  beforeEach(async () => {
    const module: TestingModule = await Test.createTestingModule({
      providers: [
        Soc2EvidenceService,
        Iso27001MappingService,
        PenTestService,
        VulnerabilityManagementService,
        EncryptionAuditService,
        ChaosEngineeringService,
        PqcAssessmentService,
        { provide: AuditService, useValue: mockAudit },
      ],
    }).compile();

    soc2 = module.get(Soc2EvidenceService);
    iso27001 = module.get(Iso27001MappingService);
    penTest = module.get(PenTestService);
    vulnMgmt = module.get(VulnerabilityManagementService);
    encryptionAudit = module.get(EncryptionAuditService);
    chaos = module.get(ChaosEngineeringService);
    pqc = module.get(PqcAssessmentService);

    jest.clearAllMocks();
  });

  // ─── Task 22.1: SOC 2 Type II Evidence Automation ─────────────────────────

  describe('Soc2EvidenceService (Task 22.1)', () => {
    it('should return SOC 2 control catalogue', () => {
      const controls = soc2.getControlCatalogue();
      expect(controls.length).toBeGreaterThan(0);
      expect(controls.every((c) => c.controlId && c.criteria)).toBe(true);
    });

    it('should filter controls by criteria', () => {
      const security = soc2.getControlCatalogue('SECURITY');
      expect(security.every((c) => c.criteria === 'SECURITY')).toBe(true);
      expect(security.length).toBeGreaterThan(0);
    });

    it('should monitor controls continuously', async () => {
      const results = await soc2.monitorControls();
      expect(results.length).toBeGreaterThan(0);
      expect(results.every((r) => r.controlId && r.status && r.monitoredAt)).toBe(true);
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SOC2_CONTROL_MONITOR' }),
      );
    });

    it('should generate evidence package with tamper-evident hash', async () => {
      const pkg = await soc2.generateEvidencePackage({ period: '2026-Q1' });
      expect(pkg.id).toBeDefined();
      expect(pkg.period).toBe('2026-Q1');
      expect(pkg.packageHash).toMatch(/^[a-f0-9]{64}$/);
      expect(pkg.auditorReadyFormat).toBe(true);
      expect(pkg.summary.totalControls).toBeGreaterThan(0);
      expect(pkg.summary.overallEffectivenessRate).toBeGreaterThanOrEqual(0);
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'SOC2_EVIDENCE_PACKAGE_GENERATED' }),
      );
    });

    it('should generate evidence only for requested criteria', async () => {
      const pkg = await soc2.generateEvidencePackage({
        period: '2026-Q2',
        criteria: ['SECURITY'],
      });
      expect(pkg.criteriaIncluded).toEqual(['SECURITY']);
      expect(pkg.controls.every((c: Soc2Control) => c.criteria === 'SECURITY')).toBe(true);
    });

    it('should list previously generated packages', async () => {
      await soc2.generateEvidencePackage({ period: '2026-Q1' });
      const packages = soc2.listPackages();
      expect(packages.length).toBeGreaterThan(0);
    });
  });

  // ─── Task 22.2: ISO 27001 Annex A Control Mapping ─────────────────────────

  describe('Iso27001MappingService (Task 22.2)', () => {
    it('should return all ISO 27001:2022 Annex A control mappings', () => {
      const mappings = iso27001.getMappings();
      expect(mappings.length).toBeGreaterThan(10);
      expect(mappings.every((m: Iso27001ControlMapping) => m.controlId && m.controlTitle && m.status)).toBe(true);
    });

    it('should filter mappings by domain', () => {
      const tech = iso27001.getMappings('TECHNOLOGICAL_CONTROLS');
      expect(tech.every((m) => m.domain === 'TECHNOLOGICAL_CONTROLS')).toBe(true);
    });

    it('should return gap analysis with implementation rate', () => {
      const gaps = iso27001.getGapAnalysis();
      expect(gaps.totalControls).toBeGreaterThan(0);
      expect(gaps.implementationRate).toBeGreaterThanOrEqual(0);
      expect(gaps.implementationRate).toBeLessThanOrEqual(100);
      expect(gaps.implemented + gaps.partiallyImplemented + gaps.notImplemented + gaps.notApplicable)
        .toBe(gaps.totalControls);
    });

    it('should generate a Statement of Applicability', async () => {
      const soa = await iso27001.generateStatementOfApplicability();
      expect(soa.id).toBeDefined();
      expect(soa.version).toBe('1.0');
      expect(soa.controls.length).toBeGreaterThan(0);
      expect(soa.totalApplicable + soa.totalExcluded).toBe(soa.controls.length);
      expect(soa.implementationCompleteness).toBeGreaterThanOrEqual(0);
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'ISO27001_SOA_GENERATED' }),
      );
    });

    it('should include A.5.16 Identity Management mapping to AIMS layers 1-4', () => {
      const mappings = iso27001.getMappings();
      const idMgmt = mappings.find((m) => m.controlId === 'A.5.16');
      expect(idMgmt).toBeDefined();
      expect(idMgmt!.aimsLayers).toEqual(expect.arrayContaining([1, 2, 3, 4]));
      expect(idMgmt!.status).toBe('IMPLEMENTED');
    });
  });

  // ─── Task 22.3: Penetration Testing ───────────────────────────────────────

  describe('PenTestService (Task 22.3)', () => {
    it('should list engagements (including default)', () => {
      const engagements = penTest.listEngagements();
      expect(engagements.length).toBeGreaterThan(0);
    });

    it('should return full scope definition', () => {
      const scope = penTest.getDefaultScope();
      expect(scope.length).toBe(8);
      expect(scope.some((s: { scope: string[] }) => s.scope.includes('AGENT_GATEWAY'))).toBe(true);
      expect(scope.some((s: { scope: string[] }) => s.scope.includes('AUTH_FLOWS'))).toBe(true);
      expect(scope.some((s: { scope: string[] }) => s.scope.includes('MULTI_TENANT_ISOLATION'))).toBe(true);
    });

    it('should create a new engagement', async () => {
      const engagement = await penTest.createEngagement(
        'Test Engagement',
        'Security Firm',
        ['AGENT_GATEWAY', 'AUTH_FLOWS'],
        new Date(),
      );
      expect(engagement.id).toBeDefined();
      expect(engagement.engagementName).toBe('Test Engagement');
      expect(engagement.status).toBe('PLANNED');
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'PENTEST_ENGAGEMENT_CREATED' }),
      );
    });

    it('should add a finding to an engagement', async () => {
      const engagements = penTest.listEngagements();
      const engagementId = engagements[0].id;

      const finding = await penTest.addFinding({
        engagementId,
        title: 'SQL Injection in agent query endpoint',
        description: 'Agent registry query endpoint vulnerable to SQL injection',
        severity: 'HIGH',
        scope: 'API_ENDPOINTS',
        affectedComponent: '/v1/agents?q=...',
        cvssScore: 8.1,
        cweId: 'CWE-89',
        reproductionSteps: ["Send payload ' OR 1=1 -- to query param"],
        evidence: 'HTTP request/response captured with SQLMap',
        remediation: 'Use parameterized queries',
      });

      expect(finding.id).toBeDefined();
      expect(finding.severity).toBe('HIGH');
      expect(finding.status).toBe('OPEN');
      expect(finding.retestRequired).toBe(true);
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'PENTEST_FINDING_ADDED' }),
      );
    });

    it('should update finding status to REMEDIATED', async () => {
      const engagements = penTest.listEngagements();
      const engagementId = engagements[0].id;
      const finding = await penTest.addFinding({
        engagementId,
        title: 'Test Finding',
        description: 'Test',
        severity: 'MEDIUM',
        scope: 'API_ENDPOINTS',
        affectedComponent: '/test',
        reproductionSteps: ['Step 1'],
        evidence: 'Evidence',
        remediation: 'Fix it',
      });

      const updated = await penTest.updateFinding(engagementId, finding.id, {
        status: 'REMEDIATED',
        remediationNotes: 'Fixed via parameterized query',
      });

      expect(updated.status).toBe('REMEDIATED');
      expect(updated.remediatedAt).toBeDefined();
    });

    it('should archive report with tamper-evident hash', async () => {
      const engagements = penTest.listEngagements();
      const result = await penTest.archiveReport(engagements[0].id);
      expect(result.reportHash).toMatch(/^[a-f0-9]{64}$/);
      expect(result.archivedAt).toBeDefined();
    });

    it('should return remediation status', () => {
      const status = penTest.getRemediationStatus();
      expect(status.totalFindings).toBeGreaterThanOrEqual(0);
      expect(status.remediationRate).toBeGreaterThanOrEqual(0);
      expect(status.remediationRate).toBeLessThanOrEqual(100);
    });
  });

  // ─── Task 22.4: Vulnerability Management ──────────────────────────────────

  describe('VulnerabilityManagementService (Task 22.4)', () => {
    it('should trigger a Snyk scan', async () => {
      const scan = await vulnMgmt.triggerScan({
        tool: 'SNYK',
        target: 'package.json',
        triggeredBy: 'PR',
      });
      expect(scan.id).toBeDefined();
      expect(scan.tool).toBe('SNYK');
      expect(scan.status).toBe('COMPLETED');
      expect(scan.summary.critical).toBe(0); // Gate: zero criticals
      expect(scan.gatePassed).toBe(true);
    });

    it('should trigger a Trivy container scan', async () => {
      const scan = await vulnMgmt.triggerScan({
        tool: 'TRIVY',
        target: 'agentiam/server:latest',
        triggeredBy: 'SCHEDULED',
      });
      expect(scan.gatePassed).toBe(true);
      expect(scan.summary.critical).toBe(0);
    });

    it('should return vulnerability dashboard with gate status', () => {
      const dashboard = vulnMgmt.getDashboard();
      expect(dashboard.gatePassed).toBeDefined();
      expect(dashboard.openByTool).toBeDefined();
      expect(dashboard.slaBreaches).toBeDefined();
    });

    it('should return pipeline integration spec with PR gate', () => {
      const spec = vulnMgmt.getPipelineIntegrationSpec();
      expect(spec.prGate.tools).toEqual(expect.arrayContaining(['SNYK', 'TRIVY', 'SAST']));
      expect(spec.prGate.failOn).toContain('CRITICAL');
      expect(spec.slaPolicy.critical).toBe(24); // 24-hour SLA for criticals
      expect(spec.slaPolicy.high).toBe(168);    // 7-day SLA for highs
    });

    it('should enforce 24-hour SLA for critical vulnerabilities', () => {
      const spec = vulnMgmt.getPipelineIntegrationSpec();
      expect(spec.slaPolicy.critical).toBeLessThanOrEqual(24);
    });
  });

  // ─── Task 22.5: Encryption Audit ──────────────────────────────────────────

  describe('EncryptionAuditService (Task 22.5)', () => {
    it('should run an encryption audit and return clean report', async () => {
      const report = await encryptionAudit.runAudit();
      expect(report.id).toBeDefined();
      expect(report.clean).toBe(true);
      expect(report.criticalFindings).toHaveLength(0);
      expect(report.summary.unencryptedDataPaths).toBe(0);
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'ENCRYPTION_AUDIT_COMPLETED' }),
      );
    });

    it('should report TLS 1.3 on all in-transit channels', async () => {
      const report = await encryptionAudit.runAudit();
      expect(report.summary.tls13Coverage).toBe(100);
    });

    it('should report AES-256 on all at-rest data stores', async () => {
      const report = await encryptionAudit.runAudit();
      expect(report.summary.aes256Coverage).toBe(100);
    });

    it('should return key rotation schedule', () => {
      const schedule = encryptionAudit.getKeyRotationSchedule();
      expect(schedule.length).toBeGreaterThan(0);
      expect(schedule.every((s: { component: string; rotationIntervalDays: number }) => s.component && s.rotationIntervalDays > 0)).toBe(true);
    });

    it('should cache the last report', async () => {
      await encryptionAudit.runAudit();
      const last = encryptionAudit.getLastReport();
      expect(last).not.toBeNull();
    });
  });

  // ─── Task 22.6: Chaos Engineering ─────────────────────────────────────────

  describe('ChaosEngineeringService (Task 22.6)', () => {
    it('should return chaos scenario catalogue', () => {
      const catalogue = chaos.getScenarioCatalogue();
      expect(catalogue.length).toBe(8);
      expect(catalogue.some((s: { scenario: string }) => s.scenario === 'CREDENTIAL_ROTATION_FAILURE')).toBe(true);
      expect(catalogue.some((s: { scenario: string }) => s.scenario === 'SPIRE_SERVER_FAILOVER')).toBe(true);
      expect(catalogue.some((s: { scenario: string }) => s.scenario === 'SSF_SIGNAL_LOSS')).toBe(true);
      expect(catalogue.some((s: { scenario: string }) => s.scenario === 'GATEWAY_OVERLOAD')).toBe(true);
      expect(catalogue.every((s: { runbookRef: string }) => s.runbookRef)).toBe(true);
    });

    it('should run credential rotation failure scenario and PASS', async () => {
      const run = await chaos.runScenario({
        scenario: 'CREDENTIAL_ROTATION_FAILURE',
        dryRun: true,
      });
      expect(run.result).toBe('PASS');
      expect(run.steadyStateVerified).toBe(true);
      expect(run.runbookCreated).toBe(true);
      expect(run.recoveryTimeSeconds).toBeLessThan(60);
    });

    it('should run SPIRE server failover scenario and PASS', async () => {
      const run = await chaos.runScenario({
        scenario: 'SPIRE_SERVER_FAILOVER',
        dryRun: true,
      });
      expect(run.result).toBe('PASS');
      expect(run.failovers.length).toBeGreaterThan(0);
      expect(run.failovers[0].successful).toBe(true);
    });

    it('should run tenant isolation breach scenario and PASS (no data exposed)', async () => {
      const run = await chaos.runScenario({
        scenario: 'TENANT_ISOLATION_BREACH',
        dryRun: true,
      });
      expect(run.result).toBe('PASS');
      expect(run.recoveryTimeSeconds).toBe(0); // No recovery needed — breach blocked
    });

    it('should return chaos suite summary', async () => {
      await chaos.runScenario({ scenario: 'GATEWAY_OVERLOAD', dryRun: true });
      const summary = chaos.getSuiteSummary();
      expect(summary.totalScenarios).toBeGreaterThan(0);
      expect(summary.suitePassed).toBe(true);
    });

    it('should emit audit log on scenario completion', async () => {
      await chaos.runScenario({ scenario: 'REDIS_FAILURE', dryRun: true });
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'CHAOS_SCENARIO_COMPLETED' }),
      );
    });
  });

  // ─── Task 22.7: Post-Quantum Cryptography Assessment ──────────────────────

  describe('PqcAssessmentService (Task 22.7)', () => {
    it('should generate PQC assessment', async () => {
      const assessment = await pqc.generateAssessment();
      expect(assessment.id).toBeDefined();
      expect(assessment.operations.length).toBeGreaterThan(0);
      expect(assessment.summary.totalOperations).toBeGreaterThan(0);
      expect(assessment.migrationRoadmap.length).toBeGreaterThan(0);
      expect(mockAudit.emit).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'PQC_ASSESSMENT_GENERATED' }),
      );
    });

    it('should identify quantum-vulnerable operations (RSA/ECDSA/ECDH)', async () => {
      const assessment = await pqc.generateAssessment();
      const vulnerable = assessment.operations.filter((op: CryptoOperation) => op.quantumVulnerable);
      expect(vulnerable.length).toBeGreaterThan(0);
      // JWT signing with RSA and TLS with ECDH must be flagged
      expect(vulnerable.some((op: CryptoOperation) => op.currentAlgorithm.includes('RSA'))).toBe(true);
      expect(vulnerable.some((op: CryptoOperation) => op.currentAlgorithm.includes('ECDH'))).toBe(true);
    });

    it('should recognize AES-256-GCM as quantum-resistant', async () => {
      const assessment = await pqc.generateAssessment();
      const aes = assessment.operations.find((op: CryptoOperation) => op.currentAlgorithm === 'AES-256-GCM');
      expect(aes).toBeDefined();
      expect(aes!.quantumVulnerable).toBe(false);
    });

    it('should include hybrid key exchange candidates', async () => {
      const assessment = await pqc.generateAssessment();
      expect(assessment.hybridKeyCandidates).toContain('HYBRID_X25519_ML_KEM');
    });

    it('should include 2027 migration roadmap', async () => {
      const assessment = await pqc.generateAssessment();
      expect(assessment.migrationRoadmap.some((step: { targetYear: number }) => step.targetYear === 2027)).toBe(true);
    });

    it('should include NIST FIPS 203/204/205 alignment', async () => {
      const assessment = await pqc.generateAssessment();
      expect(assessment.nistAlignment).toContain('FIPS 203');
      expect(assessment.nistAlignment).toContain('FIPS 204');
      expect(assessment.nistAlignment).toContain('FIPS 205');
    });

    it('should return migration roadmap standalone', () => {
      const roadmap = pqc.getMigrationRoadmap();
      expect(roadmap.length).toBeGreaterThan(0);
      expect(roadmap[0].targetYear).toBe(2027);
      expect(roadmap.every((step: { phase: string; algorithm: string }) => step.phase && step.algorithm)).toBe(true);
    });
  });
});
