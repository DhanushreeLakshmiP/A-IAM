import { Injectable, Logger } from '@nestjs/common';
import { v4 as uuidv4 } from 'uuid';
import { AuditService } from '../audit/audit.service';
import type {
  PqcAssessment,
  PqcReadinessLevel,
  CryptoOperation,
  PqcAlgorithm,
} from '@agentiam/shared';

/**
 * Post-Quantum Cryptography Assessment Service — Sprint 22, Task 22.7
 *
 * Evaluates the platform's readiness for post-quantum cryptography (PQC)
 * based on NIST FIPS 203 (ML-KEM / CRYSTALS-Kyber), FIPS 204 (ML-DSA /
 * CRYSTALS-Dilithium), and FIPS 205 (SLH-DSA / SPHINCS+).
 *
 * Identifies quantum-vulnerable algorithms (RSA, ECDSA/ECDH) and maps
 * migration paths to NIST-standardized PQC algorithms.
 *
 * The migration roadmap targets 2027 per NFR:
 * "Post-quantum cryptography readiness assessment and migration plan."
 *
 * Acceptance criteria (22.7):
 * - Assessment report delivered
 * - Hybrid key exchange candidates identified
 * - Migration roadmap for 2027
 */
@Injectable()
export class PqcAssessmentService {
  private readonly logger = new Logger(PqcAssessmentService.name);

  private lastAssessment: PqcAssessment | null = null;

  constructor(private readonly audit: AuditService) {}

  /** Generate a post-quantum cryptography readiness assessment */
  async generateAssessment(): Promise<PqcAssessment> {
    this.logger.log('Running post-quantum cryptography assessment...');

    const operations = this.buildCryptoInventory();
    const vulnerable = operations.filter((op) => op.quantumVulnerable);
    const resistant = operations.filter((op) => !op.quantumVulnerable);
    const hybridReady = operations.filter((op) => op.hybridCandidate !== undefined);

    const vulnerabilityRate =
      operations.length > 0 ? Math.round((vulnerable.length / operations.length) * 100) : 0;

    let overallReadiness: PqcReadinessLevel = 'NOT_READY';
    if (vulnerabilityRate === 0) overallReadiness = 'READY';
    else if (vulnerabilityRate <= 30) overallReadiness = 'PARTIALLY_READY';
    else overallReadiness = 'ASSESSED';

    const assessment: PqcAssessment = {
      id: uuidv4(),
      generatedAt: new Date(),
      overallReadiness,
      operations,
      summary: {
        totalOperations: operations.length,
        quantumVulnerable: vulnerable.length,
        quantumResistant: resistant.length,
        hybridReady: hybridReady.length,
        vulnerabilityRate,
      },
      migrationRoadmap: this.buildMigrationRoadmap(),
      nistAlignment: [
        'NIST FIPS 203 (ML-KEM — CRYSTALS-Kyber): Selected for key encapsulation.',
        'NIST FIPS 204 (ML-DSA — CRYSTALS-Dilithium): Selected for digital signatures.',
        'NIST FIPS 205 (SLH-DSA — SPHINCS+): Alternative signature scheme (stateless hash-based).',
        'NIST recommends hybrid schemes (classical + PQC) during transition period.',
        'Current platform uses RSA-2048/4096 and ECDSA/ECDH (P-256/P-384) — quantum-vulnerable.',
        'Migration to hybrid X25519+ML-KEM-768 recommended as first step for key exchange.',
      ].join(' '),
      hybridKeyCandidates: [
        'HYBRID_X25519_ML_KEM',
        'ML_KEM_768',
        'ML_DSA_65',
      ] as PqcAlgorithm[],
      assessmentNotes: [
        'Assessment conducted against NIST IR 8413 (Status Report on the 3rd Round of NIST PQC Standardization Process).',
        'Store-now-decrypt-later (SNDL) attacks pose risk to long-lived secrets; prioritize key exchange migration.',
        'SPIFFE SVID keys (short-lived) have lower SNDL risk; signature migration can follow key exchange.',
        'TLS 1.3 hybrid key exchange (X25519+MLKEM768) supported in BoringSSL and OpenSSL 3.3+.',
        'Estimated migration effort: 36 engineer-weeks across all AIMS layers.',
      ].join(' '),
    };

    this.lastAssessment = assessment;

    await this.audit.emit({
      action: 'PQC_ASSESSMENT_GENERATED',
      agentId: 'system:pqc-assessment',
      resource: `pqc:assessments:${assessment.id}`,
      authorizationDecision: 'ALLOW',
      metadata: {
        overallReadiness,
        vulnerableOperations: vulnerable.length,
        totalOperations: operations.length,
        vulnerabilityRate,
      },
    });

    this.logger.log(
      `PQC assessment ${assessment.id}: ${overallReadiness} — ` +
        `${vulnerable.length}/${operations.length} operations quantum-vulnerable`,
    );

    return assessment;
  }

  /** Return the last generated assessment (cached) */
  getLastAssessment(): PqcAssessment | null {
    return this.lastAssessment;
  }

  /** Return the migration roadmap standalone */
  getMigrationRoadmap(): PqcAssessment['migrationRoadmap'] {
    return this.buildMigrationRoadmap();
  }

  // ─── Private Helpers ───────────────────────────────────────────────────────

  private buildCryptoInventory(): CryptoOperation[] {
    return [
      // ── Key Exchange ─────────────────────────────────────────────────────
      {
        component: 'TLS Handshake (Gateway)',
        operationType: 'KEY_EXCHANGE',
        currentAlgorithm: 'ECDH-P256 (X25519)',
        quantumVulnerable: true,
        pqcReplacement: 'ML_KEM_768' as PqcAlgorithm,
        hybridCandidate: 'HYBRID_X25519_ML_KEM' as PqcAlgorithm,
        migrationComplexity: 'MEDIUM',
        migrationNotes: 'Upgrade to TLS 1.3 hybrid key exchange X25519+MLKEM768 via OpenSSL 3.3+ or BoringSSL.',
      },
      {
        component: 'TLS Handshake (mTLS Service Mesh)',
        operationType: 'KEY_EXCHANGE',
        currentAlgorithm: 'ECDH-P256',
        quantumVulnerable: true,
        pqcReplacement: 'ML_KEM_768' as PqcAlgorithm,
        hybridCandidate: 'HYBRID_X25519_ML_KEM' as PqcAlgorithm,
        migrationComplexity: 'HIGH',
        migrationNotes: 'Requires coordinated update of SPIRE-issued SVIDs and service mesh TLS configuration.',
      },
      {
        component: 'SPIFFE SVID Key Exchange',
        operationType: 'KEY_EXCHANGE',
        currentAlgorithm: 'ECDH-P256',
        quantumVulnerable: true,
        pqcReplacement: 'ML_KEM_768' as PqcAlgorithm,
        hybridCandidate: 'HYBRID_X25519_ML_KEM' as PqcAlgorithm,
        migrationComplexity: 'HIGH',
        migrationNotes:
          'SPIRE and SPIFFE spec must support PQC key types. Monitor IETF WIMSE working group for PQC guidance. Short-lived SVIDs reduce SNDL risk.',
      },
      // ── Digital Signatures ───────────────────────────────────────────────
      {
        component: 'JWT Signing (OAuth Access Tokens)',
        operationType: 'DIGITAL_SIGNATURE',
        currentAlgorithm: 'RS256 (RSA-2048)',
        quantumVulnerable: true,
        pqcReplacement: 'ML_DSA_65' as PqcAlgorithm,
        hybridCandidate: undefined,
        migrationComplexity: 'MEDIUM',
        migrationNotes:
          'JWT libraries must support ML-DSA signatures. JOSE working group PQC extensions (draft-ietf-jose-fully-specified-algorithms) required.',
      },
      {
        component: 'JWT Signing (WPT — WIMSE Proof Tokens)',
        operationType: 'DIGITAL_SIGNATURE',
        currentAlgorithm: 'ES256 (ECDSA-P256)',
        quantumVulnerable: true,
        pqcReplacement: 'ML_DSA_65' as PqcAlgorithm,
        hybridCandidate: undefined,
        migrationComplexity: 'MEDIUM',
        migrationNotes:
          'WPT signing key migration to ML-DSA. WIMSE WG must update draft-ietf-wimse-wpt for PQC algorithm support.',
      },
      {
        component: 'X.509 Certificate Signatures (SPIRE)',
        operationType: 'DIGITAL_SIGNATURE',
        currentAlgorithm: 'ECDSA-P256',
        quantumVulnerable: true,
        pqcReplacement: 'ML_DSA_65' as PqcAlgorithm,
        hybridCandidate: undefined,
        migrationComplexity: 'HIGH',
        migrationNotes:
          'Requires PQC-capable CA integration in SPIRE. RFC 9480 (Certificate Management over CMS) update expected for PQC X.509 certs.',
      },
      {
        component: 'Agent Card Signatures (A2A)',
        operationType: 'DIGITAL_SIGNATURE',
        currentAlgorithm: 'ECDSA-P256',
        quantumVulnerable: true,
        pqcReplacement: 'ML_DSA_65' as PqcAlgorithm,
        hybridCandidate: undefined,
        migrationComplexity: 'LOW',
        migrationNotes:
          'A2A Agent Card signature scheme update. Low complexity as A2A protocol is still evolving; PQC can be designed in from v1.0.',
      },
      {
        component: 'HTTP Message Signatures',
        operationType: 'DIGITAL_SIGNATURE',
        currentAlgorithm: 'ECDSA-P256',
        quantumVulnerable: true,
        pqcReplacement: 'ML_DSA_65' as PqcAlgorithm,
        hybridCandidate: undefined,
        migrationComplexity: 'MEDIUM',
        migrationNotes:
          'RFC 9421 (HTTP Message Signatures) algorithm registry needs PQC entries. Monitor HTTPBIS WG.',
      },
      // ── Symmetric Encryption (quantum-resistant already) ─────────────────
      {
        component: 'Data at Rest (AES-256-GCM)',
        operationType: 'ENCRYPTION',
        currentAlgorithm: 'AES-256-GCM',
        quantumVulnerable: false,
        migrationComplexity: 'LOW',
        migrationNotes: 'AES-256 is considered quantum-resistant (Grover halves effective key size to 128 bits; still sufficient).',
      },
      {
        component: 'KMS Key Encryption (AES-256-GCM)',
        operationType: 'ENCRYPTION',
        currentAlgorithm: 'AES-256-GCM',
        quantumVulnerable: false,
        migrationComplexity: 'LOW',
        migrationNotes: 'AES-256 is quantum-resistant. No migration needed for symmetric key encryption.',
      },
      // ── HMAC/MAC ─────────────────────────────────────────────────────────
      {
        component: 'Token Binding (HMAC-SHA256)',
        operationType: 'MAC',
        currentAlgorithm: 'HMAC-SHA256',
        quantumVulnerable: false,
        migrationComplexity: 'LOW',
        migrationNotes: 'HMAC-SHA256 provides 128-bit security against quantum attacks via Grover. Upgrade to HMAC-SHA384 for additional margin.',
      },
    ];
  }

  private buildMigrationRoadmap(): PqcAssessment['migrationRoadmap'] {
    return [
      {
        phase: 'Phase 1: Hybrid Key Exchange',
        targetYear: 2027,
        algorithm: 'HYBRID_X25519_ML_KEM' as PqcAlgorithm,
        affectedComponents: ['TLS Handshake (Gateway)', 'TLS Handshake (mTLS Service Mesh)'],
        estimatedEffortWeeks: 8,
        priority: 'HIGH',
      },
      {
        phase: 'Phase 2: JWT / JWS Algorithm Migration',
        targetYear: 2027,
        algorithm: 'ML_DSA_65' as PqcAlgorithm,
        affectedComponents: [
          'JWT Signing (OAuth Access Tokens)',
          'JWT Signing (WPT — WIMSE Proof Tokens)',
          'Agent Card Signatures (A2A)',
          'HTTP Message Signatures',
        ],
        estimatedEffortWeeks: 10,
        priority: 'HIGH',
      },
      {
        phase: 'Phase 3: SPIFFE / X.509 Certificate Migration',
        targetYear: 2027,
        algorithm: 'ML_DSA_65' as PqcAlgorithm,
        affectedComponents: ['X.509 Certificate Signatures (SPIRE)', 'SPIFFE SVID Key Exchange'],
        estimatedEffortWeeks: 12,
        priority: 'MEDIUM',
      },
      {
        phase: 'Phase 4: Full PQC — All Key Material',
        targetYear: 2028,
        algorithm: 'ML_KEM_768' as PqcAlgorithm,
        affectedComponents: ['All SPIFFE SVID key material', 'All OAuth client keys', 'All HSM root keys'],
        estimatedEffortWeeks: 6,
        priority: 'MEDIUM',
      },
    ];
  }
}
