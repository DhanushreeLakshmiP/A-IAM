import {
  Controller,
  Post,
  Body,
  Get,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { WptService } from './wpt.service';
import { GenerateWptDto, ValidateWptDto } from './dto/wpt.dto';

/**
 * WPT Controller — Sprint 5, Tasks 5.2 & 5.3
 *
 * Provides REST endpoints for WIMSE Proof Token operations:
 * - Token generation (for agents/SDK)
 * - Token validation (for resource servers)
 * - Public key retrieval (for external verifiers)
 */
@ApiTags('authentication')
@Controller('auth/wpt')
export class WptController {
  constructor(private readonly wptService: WptService) {}

  /**
   * Generate a WIMSE Proof Token binding agent identity to an HTTP request.
   */
  @Post('generate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Generate a WIMSE Proof Token (WPT)',
    description:
      'Creates a signed JWT (wpt+jwt) binding the agent\'s SPIFFE identity to a specific ' +
      'HTTP request (method + URI). The token provides proof-of-possession rather than ' +
      'bearer semantics. Per draft-ietf-wimse-wpt-00, includes aud, exp, jti, wth, htm, htu claims.',
  })
  @ApiResponse({ status: 200, description: 'WPT generated successfully' })
  @ApiResponse({ status: 400, description: 'Invalid parameters' })
  async generate(@Body() dto: GenerateWptDto) {
    const token = await this.wptService.generate({
      spiffeId: dto.spiffeId,
      audience: dto.audience,
      httpMethod: dto.httpMethod,
      httpUri: dto.httpUri,
      wit: dto.wit,
      ttlSeconds: dto.ttlSeconds,
    });

    return { token };
  }

  /**
   * Validate a WIMSE Proof Token.
   */
  @Post('validate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Validate a WIMSE Proof Token (WPT)',
    description:
      'Verifies a WPT\'s signature, expiration, audience, HTTP binding, and checks for ' +
      'replay via JTI cache. Returns the validated claims or an error reason.',
  })
  @ApiResponse({ status: 200, description: 'Validation result returned' })
  @ApiResponse({ status: 400, description: 'Invalid request' })
  async validate(@Body() dto: ValidateWptDto) {
    return this.wptService.validate(
      dto.token,
      dto.expectedAudience,
      dto.expectedMethod,
      dto.expectedUri,
    );
  }

  /**
   * Retrieve the public key for WPT signature verification.
   */
  @Get('public-key')
  @ApiOperation({
    summary: 'Get WPT signing public key',
    description:
      'Returns the public key used to sign WPTs, along with its key ID (kid) and algorithm. ' +
      'Downstream services can use this to independently verify WPT signatures.',
  })
  @ApiResponse({ status: 200, description: 'Public key returned' })
  async getPublicKey() {
    return this.wptService.getPublicKey();
  }
}
