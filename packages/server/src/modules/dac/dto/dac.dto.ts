/**
 * DAC Request/Response DTOs — Sprint 29 (Phase 5)
 *
 * Data Transfer Objects for the Dynamic Access Control API surface.
 * Used by gateway, A2A, and MCP entry-points when calling DacService.evaluate().
 */

import { IsString, IsOptional, IsNumber, MaxLength } from 'class-validator';

/**
 * DTO for calling DacService.evaluate() from any enforcement point.
 *
 * The minimal required information is the access triple:
 *   (agentId, resource, action)
 *
 * All other fields are optional context that improves decision quality
 * (e.g., providing spiffe_id lets the DAC look up live signal state more
 * efficiently; correlation_id links the DAC decision to the request audit entry).
 */
export class EvaluateDacDto {
  /**
   * Agent database UUID (from AgentIAM registry).
   * This is the primary key used to look up signal state in Redis.
   */
  @IsString()
  agentId!: string;

  /**
   * The resource the agent wants to access.
   * Examples: 'investigation-db/query', 'mcp-tool:code_execute', 'api:/v1/reports'
   */
  @IsString()
  @MaxLength(512)
  resource!: string;

  /**
   * The action the agent wants to perform on the resource.
   * Examples: 'read', 'write', 'invoke', 'delete'
   */
  @IsString()
  @MaxLength(128)
  action!: string;

  /** SPIFFE ID of the requesting agent (improves signal lookup) */
  @IsString()
  @IsOptional()
  spiffeId?: string;

  /** Correlation ID from the inbound request (links DAC decision to audit trail) */
  @IsString()
  @IsOptional()
  correlationId?: string;

  /** Actor chain depth from the inbound STS JWT */
  @IsNumber()
  @IsOptional()
  chainDepth?: number;

  /** Active delegation chain ID */
  @IsString()
  @IsOptional()
  chainId?: string;

  /** Purpose label for purpose-binding enforcement */
  @IsString()
  @IsOptional()
  purpose?: string;
}
