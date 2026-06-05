import { Controller, Get } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';

/**
 * Well-Known Metadata Controller
 *
 * Serves AAuth Person Server (PS) discovery metadata per draft-hardt-aauth-protocol-01.
 * Agents use /.well-known/aauth-person.json to discover PS endpoint URLs.
 */
@ApiTags('well-known')
@Controller('.well-known')
export class WellKnownController {
  @Get('aauth-person.json')
  @ApiOperation({
    summary: 'AAuth Person Server Metadata',
    description:
      'Returns Person Server (PS) endpoint URLs per draft-hardt-aauth-protocol-01. ' +
      'Agents fetch this document to discover mission_endpoint, permission_endpoint, ' +
      'audit_endpoint, and interaction_endpoint.',
  })
  @ApiResponse({ status: 200, description: 'AAuth PS metadata' })
  getAauthPersonMetadata() {
    const base = process.env.BASE_URL ?? 'http://localhost:3000';
    return {
      issuer: base,
      mission_endpoint: `${base}/v1/missions`,
      permission_endpoint: `${base}/v1/missions/{id}/permissions`,
      audit_endpoint: `${base}/v1/missions/{id}/audit`,
      interaction_endpoint: `${base}/v1/missions/{id}/interactions`,
      mission_log_endpoint: `${base}/v1/missions/{id}/log`,
    };
  }
}
