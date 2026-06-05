import { IsString, IsOptional, IsDateString } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

/**
 * DTO for mTLS certificate verification request.
 *
 * Contains fields extracted from the client certificate during
 * TLS handshake (typically forwarded by a reverse proxy).
 */
export class MtlsVerifyDto {
  @ApiProperty({
    description: 'PEM-encoded or base64 DER client certificate',
    example: '-----BEGIN CERTIFICATE-----\nMIIB...\n-----END CERTIFICATE-----',
  })
  @IsString()
  certificate!: string;

  @ApiPropertyOptional({
    description: 'SPIFFE ID from the certificate SAN URI extension',
    example: 'spiffe://agentiam.local/engineering/platform/autonomous/abc12345',
  })
  @IsOptional()
  @IsString()
  sanUri?: string;

  @ApiProperty({
    description: 'Certificate serial number (hex)',
    example: '01:AB:CD:EF:12:34',
  })
  @IsString()
  serialNumber!: string;

  @ApiProperty({
    description: 'Certificate not-before date (ISO 8601)',
    example: '2026-03-06T00:00:00Z',
  })
  @IsDateString()
  validFrom!: string;

  @ApiProperty({
    description: 'Certificate not-after date (ISO 8601)',
    example: '2026-03-06T01:00:00Z',
  })
  @IsDateString()
  validUntil!: string;

  @ApiPropertyOptional({
    description: 'Certificate issuer distinguished name',
    example: 'CN=SPIRE CA,O=AgentIAM',
  })
  @IsOptional()
  @IsString()
  issuerDN?: string;
}
