import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { PolicyVersioningModule } from '../policy-versioning/policy-versioning.module';
import { PolicyGitService } from './policy-git.service';
import { PolicyGitController } from './policy-git.controller';

/**
 * Policy Git Module — Sprint 18 Task 18.4
 *
 * Policy-as-Code Git integration for AIMS Layer 8:
 * - Connects Git repositories for policy storage
 * - Validates policy files on PR events (CI/CD webhook)
 * - Auto-deploys on merge to main branch (push webhook)
 * - Maintains full deployment history with rollback support
 * - HMAC-SHA256 webhook signature verification
 *
 * Acceptance criteria (18.4):
 *  - Policy repo connected via REST API
 *  - PRs trigger validation pipeline (POST .../validate returns errors/pass)
 *  - Merge triggers auto-deployment as new policy version
 *  - Rollback via revert creates new version with previous content
 *
 * Per FR-10 (AIMS Layer 8): "Policies stored in Git repository; PR-based review;
 * auto-deploy on merge to main; rollback via revert."
 */
@Module({
  imports: [AuditModule, PolicyVersioningModule],
  providers: [PolicyGitService],
  controllers: [PolicyGitController],
  exports: [PolicyGitService],
})
export class PolicyGitModule {}
