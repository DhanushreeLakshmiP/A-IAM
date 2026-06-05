import { Module } from '@nestjs/common';
import { OAuthAuthorizationService } from './oauth-authorization.service';
import { OAuthAuthorizationController } from './oauth-authorization.controller';

/**
 * OAuth 2.0 Three-Scenario Authorization Module — Sprint 7
 *
 * Implements IETF draft-klrc-aiagent-auth-00 FR-6:
 * 1. User-Delegated Authorization (Authorization Code Grant)
 * 2. Agent-Autonomous Authorization (JWT Bearer Grant / RFC 7523)
 * 3. Agent-as-Protected-Resource (OAuth Resource Server)
 *
 * Also implements:
 * - Task 7.4: Keycloak agent-specific client configuration
 * - Task 7.5: Access token claims enrichment with IETF-mandated fields
 * - Task 7.6: Token Introspection endpoint (RFC 7662)
 *
 * Dependencies (injected via global modules):
 * - PrismaModule: Database access for agent registry
 * - AuditModule: Tamper-evident audit trail
 * - KeycloakModule: Keycloak admin API integration
 */
@Module({
  controllers: [OAuthAuthorizationController],
  providers: [OAuthAuthorizationService],
  exports: [OAuthAuthorizationService],
})
export class OAuthAuthorizationModule {}
