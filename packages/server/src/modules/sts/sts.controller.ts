import {
  Controller,
  Post,
  Get,
  Body,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiBody } from '@nestjs/swagger';
import { StsService } from './sts.service';
import { StsTokenRequestDto } from './dto/sts.dto';
import type { StsTokenResponse, StsJwksResponse } from '@agentiam/shared';

/**
 * Security Token Service Controller — Sprint 25
 *
 * Exposes the STS API:
 *   POST /v1/sts/token                 — Mint a per-hop JWT (Task 25.1, 25.4)
 *   GET  /v1/sts/.well-known/jwks.json — JWKS for token verification (Task 25.5)
 *   GET  /v1/sts/health                — Liveness probe
 *
 * Security model:
 * - The /token endpoint authenticates via the SVID presented in the request body.
 *   No additional Bearer token is required (the SVID IS the credential).
 * - The JWKS endpoint is public (no auth required — public key distribution).
 *
 * AIMS Layer: L5 (Authentication) + L2 (Credentials)
 */
@ApiTags('Security Token Service (STS)')
@Controller('v1/sts')
export class StsController {
  private readonly logger = new Logger(StsController.name);

  constructor(private readonly stsService: StsService) {}

  /**
   * Task 25.1 / 25.4: Mint a per-hop JWT.
   *
   * The agent presents its SPIRE-issued JWT-SVID alongside its Agent Registry ID
   * and the destination SPIFFE ID. The STS validates both and mints a short-lived
   * (300s) audience-scoped JWT with the actor chain embedded.
   *
   * Acceptance criteria (Task 25.4):
   * - JWT issued with aud = destination, ttl = 300s, actor_chain = []|[...]
   * - Verifiable using the JWKS at /v1/sts/.well-known/jwks.json
   * - Unauthorized agent_id → 403
   * - Expired/tampered SVID → 401
   */
  @Post('token')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Mint a per-hop JWT',
    description:
      'Exchange a SPIRE-issued JWT-SVID for a short-lived, audience-scoped per-hop JWT. ' +
      'The STS is the sole mint authority for all agent-to-agent tokens.',
  })
  @ApiBody({ type: StsTokenRequestDto })
  @ApiResponse({
    status: 200,
    description: 'Per-hop JWT minted successfully',
    schema: {
      properties: {
        access_token: { type: 'string', description: 'Signed RS256 per-hop JWT (TTL 300s)' },
        token_type: { type: 'string', enum: ['Bearer'] },
        expires_in: { type: 'number', example: 300 },
        actor_chain: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              sub: { type: 'string' },
              spiffe_id: { type: 'string' },
              role: { type: 'string', enum: ['human', 'orchestrator', 'agent', 'tool'] },
              timestamp: { type: 'number' },
              attestation_level: { type: 'string' },
            },
          },
        },
        jti: { type: 'string' },
        issued_at: { type: 'number' },
      },
    },
  })
  @ApiResponse({ status: 401, description: 'SVID is invalid or expired' })
  @ApiResponse({ status: 403, description: 'agent_id not authorized for the presenting workload' })
  async mintToken(@Body() dto: StsTokenRequestDto): Promise<StsTokenResponse> {
    this.logger.log(
      `STS mint request: agent_id=${dto.agent_id} destination=${dto.destination}`,
    );
    return this.stsService.mintToken({
      svid: dto.svid,
      agent_id: dto.agent_id,
      destination: dto.destination,
      actor_chain: dto.actor_chain,
      human_initiator: dto.human_initiator,
    });
  }

  /**
   * Task 25.5: JWKS endpoint.
   *
   * Serves the STS RS256 public signing key in JWKS format so any downstream
   * service can verify per-hop JWTs independently (offline verification).
   *
   * Acceptance criteria (Task 25.5):
   * - Returns current signing key in JWK format
   * - kid matches the key used in issued tokens
   * - Key is rotatable via STS_RSA_PRIVATE_KEY / STS_RSA_PUBLIC_KEY env vars
   */
  @Get('.well-known/jwks.json')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'JWKS — STS public signing key',
    description:
      'Returns the JSON Web Key Set (JWKS) containing the STS RS256 public key. ' +
      'Downstream services use this to verify per-hop JWTs without calling the STS.',
  })
  @ApiResponse({
    status: 200,
    description: 'JWKS returned successfully',
    schema: {
      properties: {
        keys: {
          type: 'array',
          items: {
            type: 'object',
            properties: {
              kty: { type: 'string', example: 'RSA' },
              use: { type: 'string', example: 'sig' },
              alg: { type: 'string', example: 'RS256' },
              kid: { type: 'string' },
              n: { type: 'string', description: 'RSA modulus (base64url)' },
              e: { type: 'string', description: 'RSA exponent (base64url)' },
            },
          },
        },
      },
    },
  })
  getJwks(): StsJwksResponse {
    return this.stsService.getJwks();
  }

  /**
   * STS health / readiness probe.
   * Returns issuer URI and trust bundle key count for monitoring.
   */
  @Get('health')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({ summary: 'STS health probe' })
  @ApiResponse({ status: 200, description: 'STS is healthy' })
  getHealth(): { status: string; issuer: string; trust_bundle_keys: number } {
    return {
      status: 'ok',
      issuer: this.stsService.getIssuer(),
      trust_bundle_keys: this.stsService.getTrustBundleKeyCount(),
    };
  }
}
