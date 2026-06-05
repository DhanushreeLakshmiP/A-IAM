/**
 * STS Data Transfer Objects — Sprint 25
 *
 * Request/response DTOs for the Security Token Service API.
 */
import { IsString, IsOptional, IsArray, ValidateNested } from 'class-validator';
import { Type } from 'class-transformer';
import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';

export class ActorChainClaimDto {
  @ApiProperty({ description: 'SPIFFE ID or human email of this actor' })
  @IsString()
  sub: string;

  @ApiPropertyOptional({ description: 'SPIFFE ID (agents only)' })
  @IsOptional()
  @IsString()
  spiffe_id?: string;

  @ApiProperty({ enum: ['human', 'orchestrator', 'agent', 'tool'] })
  @IsString()
  role: 'human' | 'orchestrator' | 'agent' | 'tool';

  @ApiProperty({ description: 'Unix timestamp (seconds) when this hop was added' })
  timestamp: number;

  @ApiPropertyOptional({ description: 'Attestation level of this actor' })
  @IsOptional()
  @IsString()
  attestation_level?: string;
}

export class StsTokenRequestDto {
  @ApiProperty({
    description:
      'JWT-SVID issued by the SPIRE Agent Workload API for the requesting workload',
  })
  @IsString()
  svid: string;

  @ApiProperty({
    description: 'Agent UUID from the AgentIAM registry',
  })
  @IsString()
  agent_id: string;

  @ApiProperty({
    description: 'Destination SPIFFE ID — becomes the `aud` claim in the issued JWT',
    example: 'spiffe://agentiam.local/acme/platform-eng/analyzer/prod-07',
  })
  @IsString()
  destination: string;

  @ApiPropertyOptional({
    description: 'Inbound actor chain from the previous hop (absent on first hop)',
    type: [ActorChainClaimDto],
  })
  @IsOptional()
  @IsArray()
  @ValidateNested({ each: true })
  @Type(() => ActorChainClaimDto)
  actor_chain?: ActorChainClaimDto[];

  @ApiPropertyOptional({
    description: 'Human initiator identity (Keycloak sub) for first-hop requests',
  })
  @IsOptional()
  @IsString()
  human_initiator?: string;
}
