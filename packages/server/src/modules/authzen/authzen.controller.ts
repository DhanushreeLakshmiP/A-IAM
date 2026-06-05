import { Controller, Post, Body, HttpCode, HttpStatus } from '@nestjs/common';
import { ApiTags, ApiOperation, ApiResponse } from '@nestjs/swagger';
import { AuthZENService } from './authzen.service';
import { AuthZENEvaluationDto, AuthZENBatchEvaluationDto } from './dto/authzen.dto';

/**
 * AuthZEN Authorization API Controller — Sprint 12 Task 12.5
 *
 * OpenID AuthZEN interoperable authorization API endpoints.
 * Per spec: POST /access/v1/evaluation and /access/v1/evaluations
 */
@ApiTags('authzen')
@Controller('access/v1')
export class AuthZENController {
  constructor(private readonly authzenService: AuthZENService) {}

  @Post('evaluation')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'AuthZEN Access Evaluation',
    description:
      'Evaluate a single authorization request per the OpenID AuthZEN spec. ' +
      'Orchestrates across ABAC (OPA/Rego), Cedar, and ReBAC policy engines.',
  })
  @ApiResponse({
    status: 200,
    description: 'AuthZEN evaluation response with decision and context',
  })
  async evaluate(@Body() dto: AuthZENEvaluationDto) {
    return this.authzenService.evaluate({
      subject: dto.subject,
      resource: dto.resource,
      action: dto.action,
      context: dto.context,
    });
  }

  @Post('evaluations')
  @HttpCode(HttpStatus.OK)
  @ApiOperation({
    summary: 'AuthZEN Batch Access Evaluation',
    description: 'Evaluate multiple authorization requests in a single call.',
  })
  @ApiResponse({
    status: 200,
    description: 'AuthZEN batch evaluation response',
  })
  async evaluateBatch(@Body() dto: AuthZENBatchEvaluationDto) {
    return this.authzenService.evaluateBatch({
      evaluations: dto.evaluations.map((e) => ({
        subject: e.subject,
        resource: e.resource,
        action: e.action,
        context: e.context,
      })),
    });
  }
}
