import { IsString, IsOptional, IsObject } from 'class-validator';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class CedarEvaluateDto {
  @ApiProperty({ description: 'Agent SPIFFE ID (Cedar principal)' })
  @IsString()
  agentSpiffeId!: string;

  @ApiProperty({ description: 'Resource identifier' })
  @IsString()
  resource!: string;

  @ApiProperty({ description: 'Action being performed' })
  @IsString()
  action!: string;

  @ApiPropertyOptional({ description: 'Additional context attributes' })
  @IsObject()
  @IsOptional()
  context?: Record<string, unknown>;
}

export class RegisterCedarPolicyDto {
  @ApiProperty({ description: 'Policy ID' })
  @IsString()
  policyId!: string;

  @ApiProperty({ description: 'Policy name' })
  @IsString()
  name!: string;

  @ApiProperty({ description: 'Policy description' })
  @IsString()
  description!: string;

  @ApiProperty({
    description: 'Cedar policy text',
    example: 'permit(principal == Agent::"spiffe://example/agent1", action == Action::"read", resource == Resource::"docs:*");',
  })
  @IsString()
  cedarPolicy!: string;
}
