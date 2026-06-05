import { Injectable, Logger, NotFoundException, ConflictException } from '@nestjs/common';
import { PrismaService } from '../../prisma/prisma.service';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';
import type {
  RelationshipTuple,
  ReBACCheckResult,
  DataClassification,
  RelationshipCondition,
} from '@agentiam/shared';

/**
 * ReBAC (Relationship-Based Access Control) Engine — Sprint 12 Task 12.1
 *
 * Implements relationship-based access control for data-classification-aware
 * authorization. Agents access classified data is controlled by relationship
 * tuples: (subject, relation, object).
 *
 * Example:
 *   Agent X has relation "reader" on "docs:project-phoenix" with condition
 *   { attribute: "sensitivity", operator: "not_equals", value: "RESTRICTED" }
 *   → Agent X can read project-phoenix docs unless sensitivity=RESTRICTED.
 *
 * Per FR-10 (AIMS Layer 6): ReBAC policies evaluate relationship tuples;
 * agent access to classified data controlled by relationship rules.
 *
 * Sprint 36 enhancement: OpenFGA is now the primary evaluation engine.
 * The existing Prisma RelationshipTuple table is kept as a backward-compat
 * store and as a fallback when OpenFGA is unreachable. All createRelationship /
 * deleteRelationship calls are dual-written to both stores.
 * New capabilities added via OpenFGA: listObjects(), listUsers(), expandRelationship().
 */
@Injectable()
export class ReBACService {
  private readonly logger = new Logger(ReBACService.name);

  constructor(
    private readonly prisma: PrismaService,
    private readonly auditService: AuditService,
    private readonly openFga: OpenFgaService,
  ) {
    this.logger.log('ReBAC engine initialized (OpenFGA + Prisma dual-engine)');
  }

  /**
   * Check if an agent has a specific relationship to a resource.
   *
   * Sprint 36: OpenFGA is now the primary evaluation engine.
   * If OpenFGA is unavailable, falls back to the Prisma-based engine that
   * evaluates direct relationships and conditional relationships against
   * resource classification labels.
   *
   * @param agentSpiffeId Full SPIFFE ID of the agent
   * @param resource      Resource URI / identifier
   * @param resourceType  Resource type (e.g., "document", "database", "tool")
   * @param relation      Relation to check (e.g., "reader", "viewer", "editor", "owner")
   * @param contextAttributes Optional attributes for conditional evaluation (Prisma path only)
   * @param contextualTuples  Optional ephemeral tuples for purpose-bound checks (OpenFGA path)
   */
  async check(
    agentSpiffeId: string,
    resource: string,
    resourceType: string,
    relation: string,
    contextAttributes?: Record<string, unknown>,
    contextualTuples?: Array<{ user: string; relation: string; object: string }>,
  ): Promise<ReBACCheckResult> {
    // ── OpenFGA path (primary) ──────────────────────────────────────────────
    if (this.openFga.isAvailable()) {
      return this.checkViaOpenFga(
        agentSpiffeId,
        resource,
        resourceType,
        relation,
        contextualTuples,
      );
    }

    // ── Prisma fallback ─────────────────────────────────────────────────────
    this.logger.warn('OpenFGA unavailable — falling back to Prisma ReBAC engine');
    return this.checkViaPrisma(agentSpiffeId, resource, resourceType, relation, contextAttributes);
  }

  /**
   * OpenFGA-backed check (primary path).
   * Maps the AgentIAM relation/object to OpenFGA's user/relation/object format.
   */
  private async checkViaOpenFga(
    agentSpiffeId: string,
    resource: string,
    resourceType: string,
    relation: string,
    contextualTuples?: Array<{ user: string; relation: string; object: string }>,
  ): Promise<ReBACCheckResult> {
    const fgaUser = OpenFgaService.agentUser(agentSpiffeId);
    const fgaObject = `${resourceType}:${resource}`;

    const fgaResult = await this.openFga.check(fgaUser, relation, fgaObject, contextualTuples);

    const allowed = fgaResult.allowed;

    // Fetch resource classification for the response (display only; does not influence decision)
    const classification = await this.prisma.resourceClassification.findUnique({
      where: { resourceId: resource },
    });

    const result: ReBACCheckResult = {
      allowed,
      matchingTuples: [],
      reason: allowed
        ? `Access granted via OpenFGA (relation=${relation})`
        : `Access denied by OpenFGA (relation=${relation})`,
      resourceClassification: classification
        ? {
            resourceId: classification.resourceId,
            labels: classification.labels as Record<string, string>,
            sensitivity: classification.sensitivity as DataClassification['sensitivity'],
            categories: classification.categories,
          }
        : undefined,
      evaluatedAt: new Date(),
    };

    await this.auditService.emit({
      agentId: agentSpiffeId,
      resource,
      action: allowed ? 'REBAC_CHECK_ALLOWED' : 'REBAC_CHECK_DENIED',
      authorizationDecision: allowed ? 'ALLOW' : 'DENY',
      metadata: {
        relation,
        resourceType,
        engine: 'openfga',
        contextualTupleCount: contextualTuples?.length ?? 0,
        resourceSensitivity: classification?.sensitivity,
      },
    });

    this.logger.debug(
      `[OpenFGA] ReBAC check: ${allowed ? 'ALLOW' : 'DENY'} — ` +
      `agent=${agentSpiffeId}, relation=${relation}, resource=${fgaObject}`,
    );

    return result;
  }

  /**
   * Prisma-based check (fallback).
   * Evaluates direct relationships and group memberships with conditional
   * clauses against resource classification labels.
   */
  private async checkViaPrisma(
    agentSpiffeId: string,
    resource: string,
    resourceType: string,
    relation: string,
    contextAttributes?: Record<string, unknown>,
  ): Promise<ReBACCheckResult> {
    // Find matching relationship tuples
    const tuples = await this.prisma.relationshipTuple.findMany({
      where: {
        OR: [
          // Direct agent relationship
          { subject: agentSpiffeId, subjectType: 'agent', relation, object: resource, objectType: resourceType },
          // Wildcard resource match (e.g., "docs:*")
          { subject: agentSpiffeId, subjectType: 'agent', relation, objectType: resourceType },
        ],
      },
    });

    // Also check group/role memberships
    const groupTuples = await this.prisma.relationshipTuple.findMany({
      where: {
        subject: agentSpiffeId,
        subjectType: 'agent',
        relation: 'member',
      },
    });

    // For each group the agent is a member of, check if the group has the relation
    for (const groupTuple of groupTuples) {
      const groupRelations = await this.prisma.relationshipTuple.findMany({
        where: {
          subject: groupTuple.object,
          subjectType: 'group',
          relation,
          OR: [
            { object: resource, objectType: resourceType },
            { objectType: resourceType },
          ],
        },
      });
      tuples.push(...groupRelations);
    }

    // Get resource classification for conditional evaluation
    const classification = await this.prisma.resourceClassification.findUnique({
      where: { resourceId: resource },
    });

    // Evaluate conditions on matching tuples
    const matchingTuples: RelationshipTuple[] = [];

    for (const tuple of tuples) {
      // Check object match (skip wildcard tuples that don't match)
      if (tuple.object !== resource && tuple.object !== '*') {
        continue;
      }

      // If tuple has a condition, evaluate it against classification and context
      if (tuple.condition) {
        const condition = tuple.condition as unknown as RelationshipCondition;
        const evaluationContext = {
          ...(classification?.labels as Record<string, unknown> || {}),
          sensitivity: classification?.sensitivity,
          categories: classification?.categories,
          ...contextAttributes,
        };

        if (!this.evaluateCondition(evaluationContext, condition)) {
          continue;
        }
      }

      matchingTuples.push({
        subject: tuple.subject,
        subjectType: tuple.subjectType as 'agent' | 'group' | 'role',
        relation: tuple.relation,
        object: tuple.object,
        objectType: tuple.objectType,
        condition: tuple.condition as unknown as RelationshipCondition | undefined,
      });
    }

    const allowed = matchingTuples.length > 0;
    const result: ReBACCheckResult = {
      allowed,
      matchingTuples,
      reason: allowed
        ? `[Prisma] Access granted via ${matchingTuples.length} relationship tuple(s)`
        : `[Prisma] No matching relationship found for ${agentSpiffeId} → ${relation} → ${resource}`,
      resourceClassification: classification
        ? {
            resourceId: classification.resourceId,
            labels: classification.labels as Record<string, string>,
            sensitivity: classification.sensitivity as DataClassification['sensitivity'],
            categories: classification.categories,
          }
        : undefined,
      evaluatedAt: new Date(),
    };

    // Emit audit event
    await this.auditService.emit({
      agentId: agentSpiffeId,
      resource,
      action: allowed ? 'REBAC_CHECK_ALLOWED' : 'REBAC_CHECK_DENIED',
      authorizationDecision: allowed ? 'ALLOW' : 'DENY',
      metadata: {
        relation,
        resourceType,
        engine: 'prisma-fallback',
        matchingTupleCount: matchingTuples.length,
        resourceSensitivity: classification?.sensitivity,
        contextAttributes,
      },
    });

    this.logger.debug(
      `[Prisma] ReBAC check: ${allowed ? 'ALLOW' : 'DENY'} — ` +
      `agent=${agentSpiffeId}, relation=${relation}, resource=${resource}, ` +
      `tuples=${matchingTuples.length}`,
    );

    return result;
  }

  // ── OpenFGA-exclusive capabilities (Sprint 36) ──────────────────────────────

  /**
   * List all resources of a given type that the agent can access via the
   * specified relation. Requires OpenFGA — throws if unavailable.
   *
   * @example
   *   listObjects('spiffe://...', 'viewer', 'resource')
   *   // → ['resource:db://prod/users', 'resource:s3://data/reports']
   */
  async listObjects(
    agentSpiffeId: string,
    relation: string,
    objectType: string,
  ): Promise<string[]> {
    if (!this.openFga.isAvailable()) {
      throw new Error('listObjects requires OpenFGA — it is currently unavailable');
    }

    return this.openFga.listObjects(
      OpenFgaService.agentUser(agentSpiffeId),
      relation,
      objectType,
    );
  }

  /**
   * List all agents that have the specified relation on the given resource.
   * Requires OpenFGA — throws if unavailable.
   */
  async listUsers(
    resource: string,
    resourceType: string,
    relation: string,
  ): Promise<string[]> {
    if (!this.openFga.isAvailable()) {
      throw new Error('listUsers requires OpenFGA — it is currently unavailable');
    }

    return this.openFga.listUsers(`${resourceType}:${resource}`, relation, 'agent');
  }

  /**
   * Expand the full relationship graph explaining why an agent has (or lacks)
   * a relation on a resource. Useful for debugging permission chains.
   * Requires OpenFGA — throws if unavailable.
   */
  async expandRelationship(
    agentSpiffeId: string,
    resource: string,
    resourceType: string,
    relation: string,
  ): Promise<unknown> {
    if (!this.openFga.isAvailable()) {
      throw new Error('expandRelationship requires OpenFGA — it is currently unavailable');
    }

    return this.openFga.expand(
      OpenFgaService.agentUser(agentSpiffeId),
      relation,
      `${resourceType}:${resource}`,
    );
  }

  /**
   * Create a relationship tuple.
   *
   * Sprint 36: Dual-write to both Prisma (backward compat) and OpenFGA (primary engine).
   */
  async createRelationship(tuple: RelationshipTuple): Promise<RelationshipTuple> {
    try {
      const created = await this.prisma.relationshipTuple.create({
        data: {
          subject: tuple.subject,
          subjectType: tuple.subjectType,
          relation: tuple.relation,
          object: tuple.object,
          objectType: tuple.objectType,
          condition: tuple.condition ? (tuple.condition as any) : undefined,
        },
      });

      // Sprint 36: Also write to OpenFGA for graph-traversal evaluation
      if (this.openFga.isAvailable()) {
        try {
          await this.openFga.writeTuples([
            {
              user: tuple.subjectType === 'agent'
                ? OpenFgaService.agentUser(tuple.subject)
                : `${tuple.subjectType}:${tuple.subject}`,
              relation: tuple.relation,
              object: `${tuple.objectType}:${tuple.object}`,
            },
          ]);
        } catch (fgaErr: unknown) {
          const msg = fgaErr instanceof Error ? fgaErr.message : String(fgaErr);
          this.logger.warn(`OpenFGA write failed for new relationship (continuing): ${msg}`);
        }
      }

      await this.auditService.emit({
        agentId: tuple.subject,
        resource: tuple.object,
        action: 'REBAC_RELATIONSHIP_CREATED',
        metadata: {
          subjectType: tuple.subjectType,
          relation: tuple.relation,
          objectType: tuple.objectType,
          condition: tuple.condition,
          openFgaSynced: this.openFga.isAvailable(),
        },
      });

      this.logger.log(
        `Relationship created: ${tuple.subject} → ${tuple.relation} → ${tuple.object}` +
        (this.openFga.isAvailable() ? ' (synced to OpenFGA)' : ' (OpenFGA unavailable)'),
      );

      return {
        subject: created.subject,
        subjectType: created.subjectType as 'agent' | 'group' | 'role',
        relation: created.relation,
        object: created.object,
        objectType: created.objectType,
        condition: created.condition as unknown as RelationshipCondition | undefined,
      };
    } catch (error: any) {
      if (error?.code === 'P2002') {
        throw new ConflictException(
          `Relationship already exists: ${tuple.subject} → ${tuple.relation} → ${tuple.object}`,
        );
      }
      throw error;
    }
  }

  /**
   * Delete a relationship tuple.
   *
   * Sprint 36: Dual-delete from both Prisma and OpenFGA.
   */
  async deleteRelationship(subject: string, relation: string, object: string): Promise<boolean> {
    const existing = await this.prisma.relationshipTuple.findUnique({
      where: { subject_relation_object: { subject, relation, object } },
    });

    if (!existing) {
      throw new NotFoundException(
        `Relationship not found: ${subject} → ${relation} → ${object}`,
      );
    }

    await this.prisma.relationshipTuple.delete({
      where: { subject_relation_object: { subject, relation, object } },
    });

    // Sprint 36: Also remove from OpenFGA
    if (this.openFga.isAvailable()) {
      try {
        await this.openFga.writeTuples([], [
          {
            user: existing.subjectType === 'agent'
              ? OpenFgaService.agentUser(subject)
              : `${existing.subjectType}:${subject}`,
            relation,
            object: `${existing.objectType}:${object}`,
          },
        ]);
      } catch (fgaErr: unknown) {
        const msg = fgaErr instanceof Error ? fgaErr.message : String(fgaErr);
        this.logger.warn(`OpenFGA delete failed for relationship (continuing): ${msg}`);
      }
    }

    await this.auditService.emit({
      agentId: subject,
      resource: object,
      action: 'REBAC_RELATIONSHIP_DELETED',
      metadata: {
        relation,
        openFgaSynced: this.openFga.isAvailable(),
      },
    });

    this.logger.log(
      `Relationship deleted: ${subject} → ${relation} → ${object}` +
      (this.openFga.isAvailable() ? ' (removed from OpenFGA)' : ' (OpenFGA unavailable)'),
    );
    return true;
  }

  /**
   * Query relationship tuples with filters.
   */
  async queryRelationships(query: {
    subject?: string;
    subjectType?: string;
    relation?: string;
    object?: string;
    objectType?: string;
  }): Promise<RelationshipTuple[]> {
    const where: any = {};
    if (query.subject) where.subject = query.subject;
    if (query.subjectType) where.subjectType = query.subjectType;
    if (query.relation) where.relation = query.relation;
    if (query.object) where.object = query.object;
    if (query.objectType) where.objectType = query.objectType;

    const tuples = await this.prisma.relationshipTuple.findMany({ where });

    return tuples.map((t: any) => ({
      subject: t.subject,
      subjectType: t.subjectType as 'agent' | 'group' | 'role',
      relation: t.relation,
      object: t.object,
      objectType: t.objectType,
      condition: t.condition as unknown as RelationshipCondition | undefined,
    }));
  }

  /**
   * Classify a resource with labels, sensitivity, and categories.
   */
  async classifyResource(
    resourceId: string,
    labels: Record<string, string>,
    sensitivity: string,
    categories: string[] = [],
  ): Promise<DataClassification> {
    const result = await this.prisma.resourceClassification.upsert({
      where: { resourceId },
      create: { resourceId, labels, sensitivity, categories },
      update: { labels, sensitivity, categories },
    });

    return {
      resourceId: result.resourceId,
      labels: result.labels as Record<string, string>,
      sensitivity: result.sensitivity as DataClassification['sensitivity'],
      categories: result.categories,
    };
  }

  /**
   * Get resource classification.
   */
  async getResourceClassification(resourceId: string): Promise<DataClassification | null> {
    const result = await this.prisma.resourceClassification.findUnique({
      where: { resourceId },
    });

    if (!result) return null;

    return {
      resourceId: result.resourceId,
      labels: result.labels as Record<string, string>,
      sensitivity: result.sensitivity as DataClassification['sensitivity'],
      categories: result.categories,
    };
  }

  /**
   * Evaluate a condition against a context of attributes.
   */
  private evaluateCondition(
    context: Record<string, unknown>,
    condition: RelationshipCondition,
  ): boolean {
    const value = context[condition.attribute];

    switch (condition.operator) {
      case 'equals':
        return value === condition.value;
      case 'not_equals':
        return value !== condition.value;
      case 'in':
        return Array.isArray(condition.value) && condition.value.includes(value);
      case 'not_in':
        return Array.isArray(condition.value) && !condition.value.includes(value);
      case 'contains':
        return Array.isArray(value) && value.includes(condition.value);
      case 'matches':
        return typeof value === 'string' &&
          typeof condition.value === 'string' &&
          new RegExp(condition.value).test(value);
      case 'gte':
        return typeof value === 'number' &&
          typeof condition.value === 'number' &&
          value >= condition.value;
      case 'lte':
        return typeof value === 'number' &&
          typeof condition.value === 'number' &&
          value <= condition.value;
      default:
        return false;
    }
  }
}
