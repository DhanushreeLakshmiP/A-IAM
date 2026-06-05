import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import {
  IsString,
  IsOptional,
  IsObject,
  IsEnum,
  ValidateNested,
  Matches,
} from 'class-validator';
import { Type } from 'class-transformer';

/**
 * K8s workload attestation request.
 * Sprint 4 Task 4.1.
 */
export class K8sAttestationDto {
  @ApiProperty({
    description: 'Kubernetes namespace where the agent pod is deployed',
    example: 'platform-agents',
  })
  @IsString()
  namespace!: string;

  @ApiProperty({
    description: 'Kubernetes ServiceAccount name bound to the agent pod',
    example: 'code-review-agent',
  })
  @IsString()
  serviceAccountName!: string;

  @ApiPropertyOptional({
    description: 'Pod labels for additional attestation selectors',
    example: { 'app.kubernetes.io/name': 'code-review-agent', 'agentiam.io/risk-tier': 'HIGH' },
  })
  @IsObject()
  @IsOptional()
  podLabels?: Record<string, string>;
}

/**
 * Binary hash attestation request.
 * Sprint 4 Task 4.2.
 */
export class BinaryHashAttestationDto {
  @ApiProperty({
    description:
      'Container image digest (sha256:<64-hex-chars>). Must match an approved digest ' +
      'for attestation to succeed.',
    example: 'sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4',
  })
  @IsString()
  @Matches(/^sha256:[a-f0-9]{64}$/, {
    message: 'Image digest must be in format sha256:<64-hex-characters>',
  })
  imageDigest!: string;
}

/**
 * TEE evidence DTO for hardware-based attestation.
 * Sprint 4 Task 4.3.
 */
export class TeeEvidenceDto {
  @ApiProperty({
    description: 'TEE platform type',
    enum: ['SGX', 'SEV', 'TDX', 'NITRO'],
    example: 'NITRO',
  })
  @IsEnum(['SGX', 'SEV', 'TDX', 'NITRO'])
  platform!: 'SGX' | 'SEV' | 'TDX' | 'NITRO';

  @ApiProperty({
    description: 'Base64-encoded attestation quote from the TEE platform',
    example: 'SGVsbG8gV29ybGQ=...',
  })
  @IsString()
  quote!: string;

  @ApiPropertyOptional({
    description: 'Measurement registers or PCR values for additional verification',
    example: { 'PCR0': 'abc123...', 'PCR1': 'def456...' },
  })
  @IsObject()
  @IsOptional()
  measurements?: Record<string, string>;
}

/**
 * Multi-attestation request combining K8s + binary hash + optional TEE.
 * Sprint 4 Task 4.3.
 */
export class MultiAttestationDto {
  @ApiProperty({
    description: 'K8s workload metadata for platform attestation (always required)',
    type: K8sAttestationDto,
  })
  @ValidateNested()
  @Type(() => K8sAttestationDto)
  kubernetes!: K8sAttestationDto;

  @ApiPropertyOptional({
    description: 'Container image digest for binary hash attestation',
    example: 'sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4',
  })
  @IsString()
  @IsOptional()
  imageDigest?: string;

  @ApiPropertyOptional({
    description: 'TEE attestation evidence for hardware-based verification',
    type: TeeEvidenceDto,
  })
  @ValidateNested()
  @Type(() => TeeEvidenceDto)
  @IsOptional()
  teeEvidence?: TeeEvidenceDto;
}

/**
 * DTO for registering approved container image digests.
 * Sprint 4 Task 4.2.
 */
export class RegisterApprovedDigestDto {
  @ApiProperty({
    description: 'Container image digest to approve (sha256:<64-hex-chars>)',
    example: 'sha256:a3ed95caeb02ffe68cdd9fd84406680ae93d633cb16422d00e8a7c22955b46d4',
  })
  @IsString()
  @Matches(/^sha256:[a-f0-9]{64}$/, {
    message: 'Image digest must be in format sha256:<64-hex-characters>',
  })
  imageDigest!: string;
}
