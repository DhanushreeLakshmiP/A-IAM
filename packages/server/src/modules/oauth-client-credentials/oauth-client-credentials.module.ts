import { Module } from '@nestjs/common';
import { OAuthClientCredentialsService } from './oauth-client-credentials.service';
import { OAuthClientCredentialsController } from './oauth-client-credentials.controller';

/**
 * OAuth Client Credentials Module — Sprint 6 Task 6.6
 *
 * SVID-backed OAuth 2.0 Client Credentials Grant for agent-autonomous authorization.
 */
@Module({
  controllers: [OAuthClientCredentialsController],
  providers: [OAuthClientCredentialsService],
  exports: [OAuthClientCredentialsService],
})
export class OAuthClientCredentialsModule {}
