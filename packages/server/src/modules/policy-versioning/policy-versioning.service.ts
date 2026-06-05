import { Injectable, Logger, NotFoundException, BadRequestException } from '@nestjs/common';
import { createHash, randomUUID } from 'crypto';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import type { PolicyVersion, PolicyLanguage } from '@agentiam/shared';

/**
 * Policy Versioning Service — Sprint 12 Task 12.6
 *
 * All policies are version-controlled with rollback support.
 * Per AIMS Layer 8: policies SHALL be versioned, reviewable,
 * and consistently evaluated across components.
 *
 * Features:
 * - Monotonically increasing version numbers per policy
 * - Content hashing for integrity verification
 * - Rollback to any previous version
 * - Full audit trail for policy changes
 */
@Injectable()
export class PolicyVersioningService {
  private readonly logger = new Logger(PolicyVersioningService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
  ) {
    this.logger.log('Policy versioning service initialized');
  }

  /**
   * Create a new version of a policy.
   *
   * If policyId is provided and exists, creates a new version.
   * If policyId is new or not provided, creates version 1.
   */
  async createVersion(params: {
    policyId?: string;
    language: PolicyLanguage;
    name: string;
    description: string;
    content: string;
    author: string;
    commitMessage: string;
  }): Promise<PolicyVersion> {
    const policyId = params.policyId || `policy-${randomUUID().slice(0, 8)}`;
    const contentHash = this.hashContent(params.content);

    // Find the latest version for this policy
    const latestVersion = await this.prisma.policyVersionRecord.findFirst({
      where: { policyId },
      orderBy: { version: 'desc' },
    });

    const newVersion = latestVersion ? latestVersion.version + 1 : 1;

    // Check for duplicate content
    if (latestVersion && latestVersion.contentHash === contentHash) {
      throw new BadRequestException(
        `Policy content is identical to version ${latestVersion.version} — no change detected`,
      );
    }

    // Deactivate the previous active version
    if (latestVersion) {
      await this.prisma.policyVersionRecord.updateMany({
        where: { policyId, isActive: true },
        data: { isActive: false },
      });
    }

    // Create the new version
    const created = await this.prisma.policyVersionRecord.create({
      data: {
        policyId,
        version: newVersion,
        language: params.language,
        name: params.name,
        description: params.description,
        content: params.content,
        contentHash,
        author: params.author,
        commitMessage: params.commitMessage,
        isActive: true,
      },
    });

    // Emit audit event
    await this.auditService.emit({
      agentId: params.author,
      resource: `policy:${policyId}`,
      action: 'POLICY_VERSION_CREATED',
      metadata: {
        policyId,
        version: newVersion,
        previousVersion: latestVersion?.version || null,
        language: params.language,
        contentHash,
        commitMessage: params.commitMessage,
      },
    });

    this.logger.log(
      `Policy version created: ${policyId} v${newVersion} by ${params.author} — ${params.commitMessage}`,
    );

    return this.toTypedVersion(created);
  }

  /**
   * Rollback a policy to a previous version.
   *
   * Creates a new version with the content of the target version,
   * preserving the full version history.
   */
  async rollback(params: {
    policyId: string;
    targetVersion: number;
    author: string;
    reason: string;
  }): Promise<PolicyVersion> {
    const targetVersionRecord = await this.prisma.policyVersionRecord.findUnique({
      where: {
        policyId_version: {
          policyId: params.policyId,
          version: params.targetVersion,
        },
      },
    });

    if (!targetVersionRecord) {
      throw new NotFoundException(
        `Policy ${params.policyId} version ${params.targetVersion} not found`,
      );
    }

    // Create a new version with the old content (rollback = new version with old content)
    const rolled = await this.createVersion({
      policyId: params.policyId,
      language: targetVersionRecord.language as PolicyLanguage,
      name: targetVersionRecord.name,
      description: targetVersionRecord.description,
      content: targetVersionRecord.content,
      author: params.author,
      commitMessage: `Rollback to v${params.targetVersion}: ${params.reason}`,
    });

    // Emit rollback audit event
    await this.auditService.emit({
      agentId: params.author,
      resource: `policy:${params.policyId}`,
      action: 'POLICY_VERSION_ROLLBACK',
      metadata: {
        policyId: params.policyId,
        targetVersion: params.targetVersion,
        newVersion: rolled.version,
        reason: params.reason,
      },
    });

    this.logger.log(
      `Policy rolled back: ${params.policyId} → v${params.targetVersion} (now v${rolled.version}) by ${params.author}`,
    );

    return rolled;
  }

  /**
   * Get the active version of a policy.
   */
  async getActiveVersion(policyId: string): Promise<PolicyVersion | null> {
    const record = await this.prisma.policyVersionRecord.findFirst({
      where: { policyId, isActive: true },
    });

    return record ? this.toTypedVersion(record) : null;
  }

  /**
   * Get a specific version of a policy.
   */
  async getVersion(policyId: string, version: number): Promise<PolicyVersion | null> {
    const record = await this.prisma.policyVersionRecord.findUnique({
      where: { policyId_version: { policyId, version } },
    });

    return record ? this.toTypedVersion(record) : null;
  }

  /**
   * Get the version history of a policy.
   */
  async getVersionHistory(policyId: string): Promise<PolicyVersion[]> {
    const records = await this.prisma.policyVersionRecord.findMany({
      where: { policyId },
      orderBy: { version: 'desc' },
    });

    return records.map((r: any) => this.toTypedVersion(r));
  }

  /**
   * List all policies (latest active version only).
   */
  async listPolicies(): Promise<PolicyVersion[]> {
    const records = await this.prisma.policyVersionRecord.findMany({
      where: { isActive: true },
      orderBy: { createdAt: 'desc' },
    });

    return records.map((r: any) => this.toTypedVersion(r));
  }

  /**
   * Delete a policy (all versions).
   */
  async deletePolicy(policyId: string): Promise<number> {
    const result = await this.prisma.policyVersionRecord.deleteMany({
      where: { policyId },
    });

    this.logger.log(`Policy deleted: ${policyId} (${result.count} versions removed)`);
    return result.count;
  }

  /**
   * Compute SHA-256 hash of policy content.
   */
  private hashContent(content: string): string {
    return createHash('sha256').update(content).digest('hex');
  }

  /**
   * Convert a Prisma record to the typed PolicyVersion interface.
   */
  private toTypedVersion(record: any): PolicyVersion {
    return {
      policyId: record.policyId,
      version: record.version,
      language: record.language as PolicyLanguage,
      name: record.name,
      description: record.description,
      content: record.content,
      contentHash: record.contentHash,
      author: record.author,
      commitMessage: record.commitMessage,
      isActive: record.isActive,
      createdAt: record.createdAt,
    };
  }
}
