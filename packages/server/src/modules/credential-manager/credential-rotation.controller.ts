import {
  Controller,
  Get,
  Post,
  Param,
  HttpCode,
  HttpStatus,
  Logger,
  NotFoundException,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse, ApiParam } from '@nestjs/swagger';
import { CredentialRotationMonitor } from './credential-rotation.monitor';

/**
 * CredentialRotationController — AIMS Layer 4 (Provisioning).
 *
 * REST API for credential rotation monitoring and dead-letter queue management.
 *
 * Sprint 4 Task 4.6:
 * - GET /v1/rotation/status — monitor health status
 * - GET /v1/rotation/dead-letter — view dead-lettered credentials
 * - POST /v1/rotation/dead-letter/:credentialId/retry — retry a dead-lettered rotation
 */
@ApiTags('credential-rotation')
@Controller('rotation')
export class CredentialRotationController {
  private readonly logger = new Logger(CredentialRotationController.name);

  constructor(private readonly rotationMonitor: CredentialRotationMonitor) {}

  @Get('status')
  @ApiOperation({
    summary: 'Get credential rotation monitor status',
    description:
      'Returns the current status of the credential rotation monitor, including ' +
      'whether it is running, check interval, rotation threshold, max retry attempts, ' +
      'dead-letter queue size, and in-flight rotation count.',
  })
  @ApiResponse({ status: 200, description: 'Rotation monitor status' })
  getStatus() {
    return this.rotationMonitor.getStatus();
  }

  @Get('dead-letter')
  @ApiOperation({
    summary: 'List dead-lettered credentials',
    description:
      'Returns all credentials that have persistently failed rotation after the ' +
      'maximum number of retry attempts (default 3). These credentials require ' +
      'manual investigation or retry. Sprint 4 Task 4.6.',
  })
  @ApiResponse({ status: 200, description: 'Dead-lettered credential list' })
  getDeadLetterQueue() {
    const entries = this.rotationMonitor.getDeadLetterQueue();
    return {
      count: entries.length,
      entries,
    };
  }

  @Post('dead-letter/:credentialId/retry')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Retry a dead-lettered credential rotation',
    description:
      'Removes the credential from the dead-letter queue and attempts rotation again ' +
      'with exponential backoff retry. Sprint 4 Task 4.6.',
  })
  @ApiParam({ name: 'credentialId', description: 'Credential UUID from the dead-letter queue' })
  @ApiResponse({ status: 200, description: 'Rotation retry result' })
  @ApiResponse({ status: 404, description: 'Credential not found in dead-letter queue' })
  async retryDeadLettered(@Param('credentialId') credentialId: string) {
    const result = await this.rotationMonitor.retryDeadLettered(credentialId);
    if (!result) {
      throw new NotFoundException(
        `Credential ${credentialId} not found in dead-letter queue`,
      );
    }
    return result;
  }
}
