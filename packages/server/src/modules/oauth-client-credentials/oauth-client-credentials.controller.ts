import { Controller, Post, Body, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { IsString, IsArray, IsOptional } from 'class-validator';
import { OAuthClientCredentialsService } from './oauth-client-credentials.service';

class SvidClientCredentialsDto {
  @IsString()
  jwtAssertion!: string;

  @IsArray()
  @IsString({ each: true })
  @IsOptional()
  scopes?: string[];

  @IsString()
  @IsOptional()
  audience?: string;
}

/**
 * OAuth 2.0 Client Credentials Controller — Sprint 6 Task 6.6
 *
 * Exposes the SVID-backed Client Credentials Grant endpoint.
 * Agents authenticate with a JWT-SVID assertion (no static client secrets).
 */
@ApiTags('oauth')
@Controller('oauth')
export class OAuthClientCredentialsController {
  constructor(
    private readonly oauthService: OAuthClientCredentialsService,
  ) {}

  @Post('token')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'OAuth 2.0 Client Credentials Grant (SVID-backed)',
    description:
      'Agent authenticates using a SPIFFE JWT-SVID assertion (no static client secrets). ' +
      'Per IETF draft-klrc-aiagent-auth-00, agents MUST NOT use static client_secrets. ' +
      'The JWT-SVID provides proof-of-possession bound to the agent\'s SPIFFE identity.',
  })
  @ApiResponse({ status: 200, description: 'OAuth access token issued' })
  @ApiResponse({ status: 400, description: 'Invalid JWT assertion format' })
  @ApiResponse({ status: 401, description: 'Authentication failed: agent not registered, inactive, or assertion invalid' })
  async tokenEndpoint(@Body() dto: SvidClientCredentialsDto) {
    const result = await this.oauthService.authenticateWithSvidAssertion(
      dto.jwtAssertion,
      dto.scopes,
      dto.audience,
    );

    // Return in standard OAuth 2.0 token response format
    return {
      access_token: result.accessToken,
      token_type: result.tokenType,
      expires_in: result.expiresIn,
      scope: result.scope,
      // AgentIAM-specific extensions
      agent_id: result.agentId,
      spiffe_id: result.spiffeId,
    };
  }
}
