/**
 * Credential types aligned with IETF AIMS Layer 2 (Credentials).
 *
 * Per the IETF draft: credentials MUST be short-lived, SHOULD use
 * asymmetric crypto, and static API keys are an anti-pattern.
 */

export enum CredentialType {
  X509_SVID = 'X509_SVID',
  JWT_SVID = 'JWT_SVID',
  WIT = 'WIT',
  OAUTH_CLIENT_CREDENTIAL = 'OAUTH_CLIENT_CREDENTIAL',
}

export enum CredentialStatus {
  ACTIVE = 'ACTIVE',
  EXPIRED = 'EXPIRED',
  REVOKED = 'REVOKED',
  ROTATION_PENDING = 'ROTATION_PENDING',
}

export interface AgentCredential {
  id: string;
  agentId: string;
  credentialType: CredentialType;
  status: CredentialStatus;
  issuedAt: Date;
  expiresAt: Date;
  fingerprint: string;
  metadata: Record<string, unknown>;
}

export enum AttestationType {
  KUBERNETES = 'KUBERNETES',
  BINARY_HASH = 'BINARY_HASH',
  TEE = 'TEE',
  PLATFORM = 'PLATFORM',
}

export enum AttestationStatus {
  PENDING = 'PENDING',
  VERIFIED = 'VERIFIED',
  FAILED = 'FAILED',
  EXPIRED = 'EXPIRED',
}

/**
 * Sprint 4: Attestation level based on number/type of verified signals.
 * Higher levels unlock more privileged credential issuance.
 */
export enum AttestationLevel {
  /** Single attestation signal (e.g., K8s only) */
  BASIC = 'BASIC',
  /** Two attestation signals (e.g., K8s + binary hash) */
  STANDARD = 'STANDARD',
  /** Three or more signals including hardware TEE evidence */
  HIGH = 'HIGH',
}

/**
 * Sprint 4: Hardware key storage backend type.
 */
export enum KeyStorageBackend {
  TPM = 'TPM',
  SGX = 'SGX',
  SEV = 'SEV',
  NITRO = 'NITRO',
  SOFTWARE = 'SOFTWARE',
}

/**
 * Sprint 4: CI/CD platform for auto-provisioning webhooks.
 */
export enum CiCdPlatform {
  GITHUB_ACTIONS = 'GITHUB_ACTIONS',
  GITLAB_CI = 'GITLAB_CI',
}
