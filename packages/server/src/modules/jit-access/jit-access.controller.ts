import {
  Controller,
  Post,
  Get,
  Delete,
  Body,
  Query,
  Param,
  HttpCode,
  HttpStatus,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { JitAccessService } from './jit-access.service';
import {
  JitAccessRequestDto,
  RevokeJitCredentialDto,
  QueryJitCredentialsDto,
} from './dto/jit-access.dto';

/**
 * JIT Access Controller — Sprint 9, Tasks 9.5 & 9.6
 *
 * REST API for Just-in-Time credential management with Vault integration.
 *
 * Endpoints:
 * - POST   /jit-access/credentials       — Request a JIT credential
 * - DELETE /jit-access/credentials/:id    — Revoke a JIT credential
 * - GET    /jit-access/credentials        — Query JIT credentials
 * - GET    /jit-access/stats              — Get JIT usage statistics
 */
@ApiTags('JIT Access (Sprint 9)')
@Controller('jit-access')
export class JitAccessController {
  constructor(private readonly jitAccessService: JitAccessService) {}

  /**
   * Task 9.5: Request a JIT credential from Vault.
   *
   * Issues a dynamic, short-lived credential for a specific resource
   * bounded to the delegation scope and TTL.
   */
  @Post('credentials')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Request a JIT credential via Vault',
    description:
      'Issues a dynamic, short-lived credential from HashiCorp Vault for a specific resource. ' +
      'The credential TTL matches the task duration and is auto-revoked on expiry. ' +
      'Every issuance is logged with requestor identity, resource, TTL, and justification.',
  })
  @ApiResponse({ status: 201, description: 'JIT credential issued' })
  @ApiResponse({ status: 401, description: 'Agent not registered' })
  @ApiResponse({ status: 403, description: 'Agent not authorized for resource' })
  async requestJitCredential(@Body() dto: JitAccessRequestDto) {
    return this.jitAccessService.requestJitCredential({
      agentSpiffeId: dto.agentSpiffeId,
      resource: dto.resource,
      vaultPath: dto.vaultPath,
      ttlSeconds: dto.ttlSeconds,
      justification: dto.justification,
      chainId: dto.chainId,
    });
  }

  /**
   * Revoke a JIT credential.
   *
   * Immediately revokes the Vault lease and marks the credential as revoked.
   */
  @Delete('credentials/:credentialId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Revoke a JIT credential',
    description: 'Immediately revokes the Vault lease and marks the credential as revoked in the database.',
  })
  @ApiResponse({ status: 204, description: 'JIT credential revoked' })
  @ApiResponse({ status: 404, description: 'Credential not found' })
  async revokeJitCredential(
    @Param('credentialId') credentialId: string,
    @Query('reason') reason?: string,
  ) {
    await this.jitAccessService.revokeJitCredential(credentialId, reason);
  }

  /**
   * Task 9.6: Query JIT credentials with filters.
   *
   * Returns paginated list of JIT credentials for compliance reporting.
   */
  @Get('credentials')
  @ApiOperation({
    summary: 'Query JIT credentials',
    description: 'List JIT credentials with optional filters by agent, resource, or status.',
  })
  @ApiResponse({ status: 200, description: 'JIT credentials returned' })
  async queryJitCredentials(@Query() dto: QueryJitCredentialsDto) {
    return this.jitAccessService.queryJitCredentials({
      agentSpiffeId: dto.agentSpiffeId,
      resource: dto.resource,
      status: dto.status,
      limit: dto.limit,
      offset: dto.offset,
    });
  }

  /**
   * Task 9.6: Get JIT usage statistics for compliance reporting.
   */
  @Get('stats')
  @ApiOperation({
    summary: 'Get JIT usage statistics',
    description: 'Returns aggregate statistics on JIT credential usage for compliance reporting.',
  })
  @ApiResponse({ status: 200, description: 'JIT usage stats returned' })
  async getJitUsageStats(@Query('agentId') agentId?: string) {
    return this.jitAccessService.getJitUsageStats(agentId);
  }
}
