import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsString, IsEnum, IsObject, IsOptional } from 'class-validator';

export class PublishSsfEventDto {
  @ApiProperty({
    description: 'SSF signal type (CAEP or RISC)',
    enum: [
      'session-revoked',
      'token-revoked',
      'credential-change',
      'risk-level-change',
      'account-disabled',
      'credential-compromise',
      'suspicious-activity',
    ],
  })
  @IsString()
  signalType!: string;

  @ApiProperty({
    description: 'Event severity',
    enum: ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
  })
  @IsEnum(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])
  severity!: string;

  @ApiProperty({ description: 'Subject of the event (agent SPIFFE ID)' })
  @IsString()
  subjectId!: string;

  @ApiProperty({
    description: 'Subject type',
    enum: ['agent', 'credential', 'session', 'token'],
  })
  @IsString()
  subjectType!: string;

  @ApiProperty({ description: 'Event-specific payload' })
  @IsObject()
  payload!: Record<string, unknown>;

  @ApiPropertyOptional({ description: 'Correlation ID for audit trail linkage' })
  @IsOptional()
  @IsString()
  correlationId?: string;

  @ApiPropertyOptional({ description: 'Trust domain where event originated' })
  @IsOptional()
  @IsString()
  sourceDomain?: string;
}
