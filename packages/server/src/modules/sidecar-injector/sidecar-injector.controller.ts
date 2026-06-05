import {
  Controller,
  Post,
  Body,
  HttpCode,
  HttpStatus,
  Logger,
} from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { SidecarInjectorService, AdmissionReviewRequest } from './sidecar-injector.service';

/**
 * SidecarInjectorController — Sprint 4 Task 4.5.
 *
 * Exposes the /mutate endpoint for the Kubernetes MutatingAdmissionWebhook.
 * The MutatingWebhookConfiguration routes pod CREATE requests to this handler,
 * which inspects annotations and injects the SPIRE agent sidecar.
 */
@ApiTags('sidecar-injector')
@Controller()
export class SidecarInjectorController {
  private readonly logger = new Logger(SidecarInjectorController.name);

  constructor(private readonly sidecarInjectorService: SidecarInjectorService) {}

  @Post('mutate')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'Kubernetes MutatingAdmissionWebhook handler',
    description:
      'Receives AdmissionReview requests from Kubernetes and injects the SPIRE agent ' +
      'sidecar into pods annotated with agentiam.io/inject-sidecar=true. ' +
      'Non-annotated pods are allowed without modification. ' +
      'Sprint 4 Task 4.5.',
  })
  @ApiResponse({ status: 200, description: 'AdmissionReview response with optional JSON Patch' })
  async handleMutate(@Body() review: AdmissionReviewRequest) {
    return this.sidecarInjectorService.handleAdmissionReview(review);
  }
}
