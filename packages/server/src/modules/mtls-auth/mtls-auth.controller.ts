import {
  Controller,
  Post,
  Body,
  HttpCode,
  HttpStatus,
  Headers,
  Get,
  Param,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiHeader } from '@nestjs/swagger';
import { MtlsAuthService, RawClientCertificate } from './mtls-auth.service';
import { MtlsVerifyDto } from './dto/mtls-verify.dto';

/**
 * mTLS Authentication Controller — Sprint 5, Task 5.1
 *
 * Provides endpoints for mTLS-based agent authentication.
 * In production, mTLS is handled at the TLS layer (Envoy/Nginx).
 * This controller provides:
 *  1. A verification endpoint for proxy-forwarded client cert info
 *  2. A SPIRE registration check endpoint
 */
@ApiTags('authentication')
@Controller('auth/mtls')
export class MtlsAuthController {
  constructor(private readonly mtlsAuthService: MtlsAuthService) {}

  /**
   * Verify an agent's X.509-SVID certificate.
   *
   * In production, the TLS termination proxy (Envoy) extracts client cert
   * details and forwards them via headers. This endpoint validates the
   * forwarded certificate info against the SPIRE trust bundle and agent registry.
   */
  @Post('verify')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Verify agent mTLS certificate',
    description:
      'Validates an X.509-SVID presented during mTLS handshake. Extracts the SPIFFE ID ' +
      'from the certificate SAN URI, verifies it belongs to the configured trust domain, ' +
      'and confirms the agent is registered and active. Returns the authenticated peer identity.',
  })
  @ApiHeader({
    name: 'X-Forwarded-Client-Cert',
    description: 'Envoy-style forwarded client certificate header (XFCC)',
    required: false,
  })
  @ApiResponse({ status: 200, description: 'Certificate valid; agent authenticated' })
  @ApiResponse({ status: 401, description: 'Certificate invalid, expired, or agent not registered' })
  async verify(
    @Body() dto: MtlsVerifyDto,
    @Headers('x-forwarded-client-cert') xfcc?: string,
  ) {
    const cert: RawClientCertificate = {
      raw: dto.certificate,
      sanUri: dto.sanUri || this.parseXfccSpiffeId(xfcc),
      serialNumber: dto.serialNumber,
      validFrom: dto.validFrom,
      validUntil: dto.validUntil,
      issuerDN: dto.issuerDN || '',
    };

    const identity = await this.mtlsAuthService.authenticateClient(cert);

    return {
      authenticated: true,
      identity,
    };
  }

  /**
   * Check whether a SPIFFE ID has a valid SPIRE registration entry.
   */
  @Get('spire-check/:spiffeId')
  @ApiOperation({
    summary: 'Check SPIRE registration for a SPIFFE ID',
    description: 'Verifies that the given SPIFFE ID has a valid registration entry in SPIRE.',
  })
  @ApiResponse({ status: 200, description: 'Registration status returned' })
  async checkSpireRegistration(@Param('spiffeId') spiffeId: string) {
    // Decode URL-encoded SPIFFE ID (spiffe:// contains //)
    const decoded = decodeURIComponent(spiffeId);
    const registered = await this.mtlsAuthService.verifySpireRegistration(decoded);
    return { spiffeId: decoded, registered };
  }

  /**
   * Parse SPIFFE ID from Envoy X-Forwarded-Client-Cert (XFCC) header.
   * XFCC format: Hash=<hash>;URI=spiffe://...;Subject="..."
   */
  private parseXfccSpiffeId(xfcc?: string): string | undefined {
    if (!xfcc) return undefined;
    const uriMatch = xfcc.match(/URI=([^;]+)/);
    if (uriMatch && uriMatch[1].startsWith('spiffe://')) {
      return uriMatch[1];
    }
    return undefined;
  }
}
