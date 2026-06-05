import {
  Controller,
  Get,
  Post,
  Delete,
  Body,
  Param,
  ParseUUIDPipe,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { AttestationService, TeeEvidence } from './attestation.service';
import {
  K8sAttestationDto,
  BinaryHashAttestationDto,
  MultiAttestationDto,
  RegisterApprovedDigestDto,
} from './dto/attestation.dto';

/**
 * AttestationController — AIMS Layer 3 (Attestation).
 *
 * REST API for workload attestation operations.
 *
 * Sprint 4 Tasks:
 * - Task 4.1: POST /v1/agents/:id/attestation/k8s — K8s workload attestation
 * - Task 4.2: POST /v1/agents/:id/attestation/binary-hash — Image digest verification
 * - Task 4.3: POST /v1/agents/:id/attestation/multi — Multi-attestation engine
 */
@ApiTags('attestation')
@Controller()
export class AttestationController {
  private readonly logger = new Logger(AttestationController.name);

  constructor(private readonly attestationService: AttestationService) {}

  // ─── Task 4.1: K8s Workload Attestation ──────────────────────────────────

  @Post('agents/:agentId/attestation/k8s')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Perform K8s workload attestation',
    description:
      'Validates agent workload against K8s pod metadata (namespace, service account, labels). ' +
      'Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 3): attestation determines credential issuance. ' +
      'Unauthorized pods that do not match expected selectors will fail attestation.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'K8s attestation result' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async attestK8s(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: K8sAttestationDto,
  ) {
    return this.attestationService.attestK8sWorkload(agentId, dto);
  }

  // ─── Task 4.2: Binary Hash Attestation ────────────────────────────────────

  @Post('agents/:agentId/attestation/binary-hash')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Verify container image digest',
    description:
      'Verifies that the agent container image digest matches an approved digest. ' +
      'Per Sprint 4 Task 4.2: only agents with approved image digests receive SVIDs; ' +
      'tampered images are rejected.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Binary hash attestation result' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async attestBinaryHash(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: BinaryHashAttestationDto,
  ) {
    return this.attestationService.attestBinaryHash(agentId, dto.imageDigest);
  }

  // ─── Task 4.3: Multi-Attestation Engine ──────────────────────────────────

  @Post('agents/:agentId/attestation/multi')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Run multi-attestation engine',
    description:
      'Combines K8s workload attestation + binary hash verification + optional TEE evidence. ' +
      'Per IETF draft-klrc-aiagent-auth-00 (AIMS Layer 3): multi-attestation is required ' +
      'for high-risk agents. HIGH/CRITICAL risk tiers require 2+ attestation signals. ' +
      'Attestation level (BASIC/STANDARD/HIGH) is recorded in credential metadata.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Multi-attestation result with level and signals' })
  @ApiResponse({ status: 404, description: 'Agent not found' })
  async multiAttestation(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: MultiAttestationDto,
  ) {
    return this.attestationService.performMultiAttestation(agentId, {
      kubernetes: dto.kubernetes,
      imageDigest: dto.imageDigest,
      teeEvidence: dto.teeEvidence as TeeEvidence | undefined,
    });
  }

  // ─── Attestation Level ────────────────────────────────────────────────────

  @Get('agents/:agentId/attestation/level')
  @ApiOperation({
    summary: 'Get current attestation level for an agent',
    description:
      'Returns the current attestation level (BASIC/STANDARD/HIGH) based on ' +
      'verified attestation records.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Current attestation level and verified types' })
  async getAttestationLevel(
    @Param('agentId', ParseUUIDPipe) agentId: string,
  ) {
    return this.attestationService.getAttestationLevel(agentId);
  }

  // ─── Approved Digests Management ──────────────────────────────────────────

  @Post('attestation/approved-digests')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Register an approved container image digest',
    description:
      'Adds a container image digest to the approved list. Only images with ' +
      'approved digests will pass binary hash attestation (Task 4.2).',
  })
  @ApiResponse({ status: 201, description: 'Digest registered' })
  @ApiResponse({ status: 400, description: 'Invalid digest format' })
  async registerApprovedDigest(@Body() dto: RegisterApprovedDigestDto) {
    await this.attestationService.registerApprovedDigest(dto.imageDigest);
    return { registered: true, imageDigest: dto.imageDigest };
  }

  @Get('attestation/approved-digests')
  @ApiOperation({
    summary: 'List approved container image digests',
  })
  @ApiResponse({ status: 200, description: 'List of approved digests' })
  async getApprovedDigests() {
    return { digests: await this.attestationService.getApprovedDigests() };
  }

  @Delete('attestation/approved-digests/:digest')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Remove an approved container image digest',
  })
  async removeApprovedDigest(@Param('digest') digest: string) {
    await this.attestationService.removeApprovedDigest(decodeURIComponent(digest));
  }
}
