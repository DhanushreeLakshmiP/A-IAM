/**
 * Agent Economic Identity Foundation Types — Sprint 23
 *
 * Task 23.5: Design for agent-held credentials for financial transactions
 * (FAPI 2.0 alignment); transaction intent verification.
 *
 * Per AIMS Layer 6 (Authorization): agents acting as economic actors require
 * purpose-bound transaction credentials with verifiable purchase intent,
 * aligned with FAPI 2.0 Security Profile and the emerging Agent Payments
 * Protocol (AP2) referenced in IETF draft-klrc-aiagent-auth-00 Section 12.3.
 *
 * Per PRD Section 12.3 (Agent Economic Identity): "The platform must eventually
 * support agent-driven e-commerce identity, verifiable intent for purchases,
 * and FAPI 2.0 compliance for high-security financial interactions."
 */

// ─── FAPI 2.0 Alignment Types ─────────────────────────────────────────────────

/** FAPI 2.0 security profile level */
export type Fapi2SecurityProfile = 'BASELINE' | 'ADVANCED';

/** FAPI 2.0 grant types permitted for financial transactions */
export type FinancialGrantType =
  | 'authorization_code'   // User-delegated (FAPI 2.0 Baseline)
  | 'client_credentials'   // Agent-autonomous (FAPI 2.0 Advanced with PAR)
  | 'urn:ietf:params:oauth:grant-type:jwt-bearer'; // JWT authorization grant

/** Payment intent categories */
export type PaymentIntentCategory =
  | 'PURCHASE'
  | 'SUBSCRIPTION'
  | 'REFUND'
  | 'TRANSFER'
  | 'ESCROW'
  | 'MICROPAYMENT'
  | 'B2B_INVOICE';

/** Currency codes (ISO 4217) */
export type CurrencyCode = 'USD' | 'EUR' | 'GBP' | 'JPY' | 'CAD' | 'AUD' | 'CHF' | 'CNY';

/** Financial transaction risk tier */
export type FinancialRiskTier = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

// ─── Economic Identity Credential ─────────────────────────────────────────────

/** An agent's economic identity credential for financial operations */
export interface EconomicIdentityCredential {
  id: string;
  /** Agent SPIFFE ID */
  agentSpiffeId: string;
  /** Issuing authorization server URL */
  issuer: string;
  /** FAPI 2.0 security profile applied */
  fapiProfile: Fapi2SecurityProfile;
  /** Cryptographic binding key (public key fingerprint) */
  dpopKeyThumbprint: string; // DPoP (Demonstrating Proof of Possession) per FAPI 2.0
  /** Permitted payment intent categories */
  permittedIntents: PaymentIntentCategory[];
  /** Maximum single transaction value (USD equivalent) */
  maxTransactionValue: number;
  /** Maximum daily transaction volume (USD equivalent) */
  maxDailyVolume: number;
  /** Permitted currencies */
  permittedCurrencies: CurrencyCode[];
  /** Credential validity window */
  issuedAt: Date;
  expiresAt: Date;
  /** Whether this credential requires CIBA human approval for each use */
  requiresCibaApproval: boolean;
  /** Minimum value threshold triggering CIBA approval (USD) */
  cibaThresholdUsd: number;
  status: 'ACTIVE' | 'REVOKED' | 'EXPIRED';
}

// ─── Transaction Intent Token ─────────────────────────────────────────────────

/**
 * Transaction Intent Token (TIT) — a signed JWT carrying verifiable
 * purchase intent, bound to a specific agent and economic identity credential.
 *
 * Per IETF draft-klrc-aiagent-auth-00 Section 12.3: agents need credentials
 * for financial transactions with verifiable intent and FAPI 2.0 compliance.
 */
export interface TransactionIntentToken {
  /** Token ID (jti) */
  tokenId: string;
  /** Agent SPIFFE ID (sub) */
  agentSpiffeId: string;
  /** Economic identity credential ID this token is bound to */
  credentialId: string;
  /** Issuing authorization server (iss) */
  issuer: string;
  /** Target payment processor / merchant (aud) */
  audience: string;
  /** Payment intent category */
  intentCategory: PaymentIntentCategory;
  /** Human-readable intent description */
  intentDescription: string;
  /** Transaction amount */
  amount: number;
  /** Currency */
  currency: CurrencyCode;
  /** Merchant identifier */
  merchantId: string;
  /** Merchant name */
  merchantName: string;
  /** Line items for the transaction */
  lineItems: Array<{
    description: string;
    quantity: number;
    unitPrice: number;
    totalPrice: number;
    currency: CurrencyCode;
  }>;
  /** Business justification (required for amounts above threshold) */
  businessJustification?: string;
  /** DPoP proof binding (per FAPI 2.0 Advanced) */
  dpopProof?: string;
  /** Human sponsor who authorized this economic action */
  humanSponsorId: string;
  /** Whether CIBA approval was obtained */
  cibaApprovalObtained: boolean;
  /** CIBA request ID (if approval was required) */
  cibaRequestId?: string;
  /** Transaction correlation ID for audit trail */
  correlationId: string;
  /** Token not-before (nbf) */
  notBefore: Date;
  /** Token expiration (exp) — short-lived, typically 60 seconds */
  expiresAt: Date;
  /** Token issued at (iat) */
  issuedAt: Date;
}

// ─── FAPI 2.0 Gap Analysis ───────────────────────────────────────────────────

/** A single gap identified in FAPI 2.0 compliance */
export interface Fapi2Gap {
  /** FAPI 2.0 requirement identifier */
  requirementId: string;
  /** Requirement description */
  requirement: string;
  /** FAPI profile this applies to */
  profile: Fapi2SecurityProfile;
  /** Current implementation status */
  status: 'IMPLEMENTED' | 'PARTIAL' | 'NOT_IMPLEMENTED' | 'NOT_APPLICABLE';
  /** Gap description (if status is PARTIAL or NOT_IMPLEMENTED) */
  gapDescription?: string;
  /** Recommended implementation approach */
  recommendation?: string;
  /** Priority for implementation */
  priority: 'P0' | 'P1' | 'P2' | 'P3';
  /** Target sprint for implementation */
  targetSprint?: number;
}

/** FAPI 2.0 gap analysis result */
export interface Fapi2GapAnalysis {
  agentSpiffeId?: string; // If agent-specific; null for platform-wide
  profileAnalyzed: Fapi2SecurityProfile;
  totalRequirements: number;
  implemented: number;
  partial: number;
  notImplemented: number;
  notApplicable: number;
  compliancePercentage: number;
  gaps: Fapi2Gap[];
  analysisDate: Date;
  nextReviewDate: Date;
}

// ─── Economic Identity Request/Response DTOs ─────────────────────────────────

/** Request to issue an economic identity credential for an agent */
export interface IssueEconomicCredentialDto {
  agentSpiffeId: string;
  fapiProfile: Fapi2SecurityProfile;
  permittedIntents: PaymentIntentCategory[];
  maxTransactionValue: number;
  maxDailyVolume: number;
  permittedCurrencies?: CurrencyCode[];
  /** TTL in seconds (default: 3600) */
  ttlSeconds?: number;
  requiresCibaApproval?: boolean;
  cibaThresholdUsd?: number;
}

/** Request to create a Transaction Intent Token */
export interface CreateTransactionIntentDto {
  agentSpiffeId: string;
  credentialId: string;
  audience: string;
  intentCategory: PaymentIntentCategory;
  intentDescription: string;
  amount: number;
  currency: CurrencyCode;
  merchantId: string;
  merchantName: string;
  lineItems: Array<{
    description: string;
    quantity: number;
    unitPrice: number;
    totalPrice: number;
    currency: CurrencyCode;
  }>;
  businessJustification?: string;
  correlationId?: string;
}

/** Result of a Transaction Intent Token creation */
export interface TransactionIntentResult {
  token: string; // Signed JWT
  tokenId: string;
  credentialId: string;
  amount: number;
  currency: CurrencyCode;
  cibaRequired: boolean;
  cibaRequestId?: string;
  expiresAt: Date;
  correlationId: string;
}

/** Request to run FAPI 2.0 gap analysis */
export interface RunFapi2GapAnalysisDto {
  /** If provided, analyze for a specific agent; otherwise platform-wide */
  agentSpiffeId?: string;
  profile: Fapi2SecurityProfile;
}

/** Economic identity usage summary */
export interface EconomicIdentitySummary {
  agentSpiffeId: string;
  activeCredentials: number;
  totalTransactionIntentsIssued: number;
  totalTransactionValueUsd: number;
  dailyVolumeUsed: number;
  dailyVolumeLimit: number;
  cibaEscalationsTriggered: number;
  lastTransactionAt?: Date;
  complianceStatus: 'COMPLIANT' | 'WARNING' | 'NON_COMPLIANT';
}
