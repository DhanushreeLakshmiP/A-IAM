import { Injectable, Logger } from '@nestjs/common';
import { AuditService } from '../audit/audit.service';
import { OpenFgaService } from '../openfga/openfga.service';

/**
 * Purpose mapping: defines what resources and actions are valid for a declared purpose.
 */
export interface PurposeMapping {
  purposeId: string;
  name: string;
  description: string;
  allowedResources: string[];
  allowedActions: string[];
  allowedScopes: string[];
}

/**
 * Result of a purpose-bound authorization check.
 */
export interface PurposeBoundResult {
  allowed: boolean;
  declaredPurpose: string;
  matchedMapping: PurposeMapping | null;
  violations: string[];
  evaluatedAt: Date;
}

/**
 * Purpose-Bound Authorization Service — Sprint 12 Task 12.2
 *
 * Agents declare task intent at request time; the policy engine validates that
 * the requested access aligns with the declared purpose.
 *
 * Mismatch between declared purpose and requested resource triggers a policy
 * violation that is logged and optionally blocked.
 *
 * Per FR-10: purpose-bound authorization — access scoped to declared task intent.
 *
 * Sprint 36 enhancement: when a missionId is provided, the service uses OpenFGA
 * contextual tuples to enforce purpose-scope without writing to the database.
 * This keeps purpose grants ephemeral — they exist only for the lifetime of the
 * authorization check request and are never stored as persistent relationship tuples.
 */
@Injectable()
export class PurposeBoundAuthService {
  private readonly logger = new Logger(PurposeBoundAuthService.name);
  private readonly purposeMappings: Map<string, PurposeMapping> = new Map();

  constructor(
    private readonly auditService: AuditService,
    private readonly openFga: OpenFgaService,
  ) {
    this.initializeDefaultMappings();
    this.logger.log('Purpose-bound authorization service initialized (OpenFGA contextual tuples)');
  }

  /**
   * Check if an agent's requested access aligns with its declared purpose.
   *
   * Sprint 36: if a missionId is provided and OpenFGA is available, the check is
   * additionally validated against the OpenFGA mission object using contextual tuples.
   * This means the resource and any tools must be declared on the mission for the
   * agent's access to be granted at the OpenFGA level — without any DB write.
   *
   * @param agentSpiffeId  Agent's SPIFFE ID
   * @param declaredPurpose Purpose ID (must be registered in purposeMappings)
   * @param resource       Resource URI being accessed
   * @param action         Action being performed
   * @param requestedScopes Optional OAuth scopes being requested
   * @param missionId      Optional mission/task ID for OpenFGA contextual validation
   */
  async check(
    agentSpiffeId: string,
    declaredPurpose: string,
    resource: string,
    action: string,
    requestedScopes?: string[],
    missionId?: string,
  ): Promise<PurposeBoundResult> {
    const mapping = this.purposeMappings.get(declaredPurpose);
    const violations: string[] = [];

    if (!mapping) {
      violations.push(`Unknown purpose: "${declaredPurpose}" — not registered in purpose mappings`);
    } else {
      // Check resource alignment
      const resourceAllowed = mapping.allowedResources.some((pattern) => {
        if (pattern === '*') return true;
        if (pattern.endsWith('*')) {
          return resource.startsWith(pattern.slice(0, -1));
        }
        return resource === pattern;
      });

      if (!resourceAllowed) {
        violations.push(
          `Resource "${resource}" not allowed for purpose "${declaredPurpose}". ` +
          `Allowed: [${mapping.allowedResources.join(', ')}]`,
        );
      }

      // Check action alignment
      const actionAllowed = mapping.allowedActions.includes('*') || mapping.allowedActions.includes(action);
      if (!actionAllowed) {
        violations.push(
          `Action "${action}" not allowed for purpose "${declaredPurpose}". ` +
          `Allowed: [${mapping.allowedActions.join(', ')}]`,
        );
      }

      // Check scope alignment (if scopes specified)
      if (requestedScopes && mapping.allowedScopes.length > 0) {
        const disallowedScopes = requestedScopes.filter(
          (s) => !mapping.allowedScopes.includes(s) && !mapping.allowedScopes.includes('*'),
        );
        if (disallowedScopes.length > 0) {
          violations.push(
            `Scopes [${disallowedScopes.join(', ')}] not allowed for purpose "${declaredPurpose}". ` +
            `Allowed: [${mapping.allowedScopes.join(', ')}]`,
          );
        }
      }
    }

    let openFgaValidated = false;

    // Sprint 36: If missionId is provided and OpenFGA is available, validate
    // the agent→resource/tool relationship using contextual tuples.
    // Contextual tuples are ephemeral — they are never written to the OpenFGA store.
    if (violations.length === 0 && missionId && this.openFga.isAvailable()) {
      try {
        const missionObject = OpenFgaService.missionObject(missionId);
        const agentUser = OpenFgaService.agentUser(agentSpiffeId);
        const resourceObject = OpenFgaService.resourceObject(resource);

        // Build contextual tuples representing mission-scoped access grants:
        //   agent → actor → mission
        //   resource → approved_resource → mission
        const contextualTuples = [
          { user: agentUser, relation: 'actor', object: missionObject },
          { user: resourceObject, relation: 'approved_resource', object: missionObject },
        ];

        // Check: does the agent have "viewer" on the resource via the mission scope?
        // We pass the mission membership as contextual (non-persistent) tuples.
        const fgaResult = await this.openFga.check(
          agentUser,
          'viewer',
          resourceObject,
          contextualTuples,
        );

        if (!fgaResult.allowed) {
          violations.push(
            `OpenFGA mission-scope check denied: agent lacks "viewer" on resource "${resource}" ` +
            `within mission "${missionId}" (contextual tuple validation)`,
          );
        } else {
          openFgaValidated = true;
        }
      } catch (fgaErr: unknown) {
        const msg = fgaErr instanceof Error ? fgaErr.message : String(fgaErr);
        // OpenFGA failure is non-fatal for purpose-bound checks — log and continue
        this.logger.warn(`OpenFGA contextual check failed for mission ${missionId}: ${msg}`);
      }
    }

    const allowed = violations.length === 0;

    // Emit audit event
    await this.auditService.emit({
      agentId: agentSpiffeId,
      resource,
      action: allowed ? 'PURPOSE_BOUND_CHECK' : 'PURPOSE_BOUND_VIOLATION',
      authorizationDecision: allowed ? 'ALLOW' : 'DENY',
      metadata: {
        declaredPurpose,
        requestedAction: action,
        requestedScopes,
        violations: violations.length > 0 ? violations : undefined,
        mappingId: mapping?.purposeId,
        missionId,
        openFgaContextualValidation: missionId ? openFgaValidated : 'n/a',
      },
    });

    if (!allowed) {
      this.logger.warn(
        `Purpose-bound violation: agent=${agentSpiffeId}, purpose=${declaredPurpose}, ` +
        `resource=${resource}, violations=${violations.length}`,
      );
    }

    return {
      allowed,
      declaredPurpose,
      matchedMapping: mapping || null,
      violations,
      evaluatedAt: new Date(),
    };
  }

  /**
   * Register a purpose mapping.
   */
  registerPurposeMapping(mapping: PurposeMapping): void {
    this.purposeMappings.set(mapping.purposeId, mapping);
    this.logger.log(`Purpose mapping registered: ${mapping.purposeId} — ${mapping.name}`);
  }

  /**
   * Remove a purpose mapping.
   */
  removePurposeMapping(purposeId: string): boolean {
    return this.purposeMappings.delete(purposeId);
  }

  /**
   * List all purpose mappings.
   */
  listPurposeMappings(): PurposeMapping[] {
    return Array.from(this.purposeMappings.values());
  }

  /**
   * Get a specific purpose mapping.
   */
  getPurposeMapping(purposeId: string): PurposeMapping | undefined {
    return this.purposeMappings.get(purposeId);
  }

  /**
   * Initialize default purpose mappings for common agent tasks.
   */
  private initializeDefaultMappings(): void {
    this.registerPurposeMapping({
      purposeId: 'data-analysis',
      name: 'Data Analysis',
      description: 'Read-only access to data sources for analytical processing',
      allowedResources: ['database:*', 'data:*', 'storage:*'],
      allowedActions: ['read', 'query', 'list'],
      allowedScopes: ['data:read', 'analytics:read'],
    });

    this.registerPurposeMapping({
      purposeId: 'document-processing',
      name: 'Document Processing',
      description: 'Read and write access to document stores',
      allowedResources: ['docs:*', 'storage:*', 'files:*'],
      allowedActions: ['read', 'write', 'list', 'create'],
      allowedScopes: ['documents:read', 'documents:write'],
    });

    this.registerPurposeMapping({
      purposeId: 'code-review',
      name: 'Code Review',
      description: 'Read-only access to source code repositories',
      allowedResources: ['repo:*', 'code:*', 'git:*'],
      allowedActions: ['read', 'list', 'query'],
      allowedScopes: ['code:read'],
    });

    this.registerPurposeMapping({
      purposeId: 'system-monitoring',
      name: 'System Monitoring',
      description: 'Read-only access to system metrics and logs',
      allowedResources: ['metrics:*', 'logs:*', 'health:*', 'monitoring:*'],
      allowedActions: ['read', 'query', 'list'],
      allowedScopes: ['monitoring:read'],
    });

    this.registerPurposeMapping({
      purposeId: 'financial-transaction',
      name: 'Financial Transaction',
      description: 'Access to payment and financial systems for transaction processing',
      allowedResources: ['payment:*', 'finance:*', 'ledger:*'],
      allowedActions: ['read', 'create', 'execute'],
      allowedScopes: ['finance:read', 'finance:write', 'payment:execute'],
    });
  }
}
