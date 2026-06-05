import { IsString, IsOptional, IsArray, IsEnum, IsInt, IsUrl, Min, Max } from 'class-validator';

// ─── Federation Trust Domain DTOs ─────────────────────────────────────────────

export class EstablishFederationDto {
  @IsString()
  trustDomain!: string;

  @IsString()
  organizationName!: string;

  @IsUrl()
  bundleEndpointUrl!: string;

  @IsOptional()
  @IsEnum(['https_web', 'https_spiffe'])
  bundleEndpointProfile?: 'https_web' | 'https_spiffe';

  @IsEnum(['FULL', 'PARTIAL', 'RESTRICTED', 'UNTRUSTED'])
  trustLevel!: string;

  @IsOptional()
  @IsString()
  interOrgAgreementRef?: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  allowedPaths?: string[];

  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(5)
  maxCrossDomainDelegationDepth?: number;
}

export class UpdateFederationStatusDto {
  @IsEnum(['ACTIVE', 'SUSPENDED', 'REVOKED'])
  status!: string;
}

// ─── Federated Token Exchange DTOs ────────────────────────────────────────────

export class FederatedTokenExchangeDto {
  @IsString()
  sourceAccessToken!: string;

  @IsString()
  agentSpiffeId!: string;

  @IsString()
  sourceDomain!: string;

  @IsString()
  targetDomain!: string;

  @IsArray()
  @IsString({ each: true })
  requestedScopes!: string[];

  @IsString()
  audience!: string;

  @IsOptional()
  @IsString()
  correlationId?: string;

  @IsOptional()
  @IsEnum(['cross_domain', 'identity_assertion'])
  exchangeType?: 'cross_domain' | 'identity_assertion';

  @IsOptional()
  @IsString()
  idToken?: string;

  @IsOptional()
  @IsString()
  idpIssuer?: string;
}

// ─── Federated Policy DTOs ────────────────────────────────────────────────────

export class FederatedPolicyEvaluateDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  sourceDomain!: string;

  @IsString()
  resource!: string;

  @IsString()
  action!: string;

  @IsArray()
  @IsString({ each: true })
  requestedScopes!: string[];

  @IsEnum(['FULL', 'PARTIAL', 'RESTRICTED', 'UNTRUSTED'])
  federationTrustLevel!: string;

  @IsOptional()
  @IsEnum(['BASIC', 'STANDARD', 'HIGH'])
  attestationLevel?: string;

  @IsOptional()
  @IsString()
  interOrgAgreementRef?: string;

  @IsString()
  correlationId!: string;
}

// ─── HTTP Message Signature DTOs ──────────────────────────────────────────────

export class SignHttpMessageDto {
  @IsString()
  method!: string;

  @IsString()
  url!: string;

  headers!: Record<string, string>;

  @IsString()
  agentSpiffeId!: string;

  @IsString()
  signingCredential!: string;

  @IsOptional()
  @IsArray()
  @IsString({ each: true })
  signatureComponents?: string[];

  @IsOptional()
  @IsString()
  correlationId?: string;
}

export class VerifyHttpMessageSignatureDto {
  @IsString()
  method!: string;

  @IsString()
  url!: string;

  headers!: Record<string, string>;

  @IsString()
  verifyingDomain!: string;

  @IsOptional()
  @IsInt()
  @Min(1)
  maxAgeSeconds?: number;
}
