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
  NotFoundException,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { HardwareKeyService } from './hardware-key.service';
import { GenerateKeyPairDto } from './dto/hardware-key.dto';

/**
 * HardwareKeyController — AIMS Layer 2 (Credentials).
 *
 * REST API for hardware-backed key storage operations.
 *
 * Sprint 4 Task 4.7: Hardware-backed key storage integration.
 */
@ApiTags('hardware-keys')
@Controller()
export class HardwareKeyController {
  private readonly logger = new Logger(HardwareKeyController.name);

  constructor(private readonly hardwareKeyService: HardwareKeyService) {}

  @Get('hardware-keys/capabilities')
  @ApiOperation({
    summary: 'Get hardware key storage capabilities',
    description:
      'Reports the detected hardware key storage capabilities on the current host. ' +
      'Per Sprint 4 Task 4.7: detects TPM/secure enclave availability.',
  })
  @ApiResponse({ status: 200, description: 'Hardware key storage capabilities' })
  async getCapabilities() {
    return this.hardwareKeyService.getCapabilities();
  }

  @Post('agents/:agentId/keys')
  @HttpCode(HttpStatus.CREATED)
  @ApiOperation({
    summary: 'Generate a key pair for an agent',
    description:
      'Generates an asymmetric key pair stored in the best available backend ' +
      '(TPM > SGX > SEV > NITRO > Software). Per IETF draft (AIMS Layer 2): ' +
      'the platform SHALL support hardware-backed key storage where available.',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 201, description: 'Key pair generated; metadata returned' })
  async generateKeyPair(
    @Param('agentId', ParseUUIDPipe) agentId: string,
    @Body() dto: GenerateKeyPairDto,
  ) {
    return this.hardwareKeyService.generateKeyPair(agentId, {
      algorithm: dto.algorithm,
      ttlSeconds: dto.ttlSeconds,
    });
  }

  @Get('agents/:agentId/keys')
  @ApiOperation({
    summary: 'List key metadata for an agent',
  })
  @ApiParam({ name: 'agentId', description: 'Agent UUID' })
  @ApiResponse({ status: 200, description: 'Agent key metadata list' })
  async getAgentKeys(@Param('agentId', ParseUUIDPipe) agentId: string) {
    return { keys: this.hardwareKeyService.getAgentKeys(agentId) };
  }

  @Delete('keys/:keyId')
  @HttpCode(HttpStatus.NO_CONTENT)
  @ApiOperation({
    summary: 'Delete a key from storage',
  })
  @ApiParam({ name: 'keyId', description: 'Key ID' })
  @ApiResponse({ status: 204, description: 'Key deleted' })
  @ApiResponse({ status: 404, description: 'Key not found' })
  async deleteKey(@Param('keyId') keyId: string) {
    const deleted = await this.hardwareKeyService.deleteKey(keyId);
    if (!deleted) {
      throw new NotFoundException(`Key not found: ${keyId}`);
    }
  }
}
