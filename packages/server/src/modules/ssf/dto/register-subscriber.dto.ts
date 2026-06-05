import { ApiProperty, ApiPropertyOptional } from '@nestjs/swagger';
import { IsString, IsArray, IsOptional, IsInt, Min, Max } from 'class-validator';

export class RegisterSubscriberDto {
  @ApiProperty({ description: 'Subscriber name (unique identifier)' })
  @IsString()
  name!: string;

  @ApiProperty({
    description: 'Signal types the subscriber wants to receive',
    type: [String],
  })
  @IsArray()
  @IsString({ each: true })
  signalTypes!: string[];

  @ApiPropertyOptional({ description: 'Webhook URL for push delivery' })
  @IsOptional()
  @IsString()
  callbackUrl?: string;

  @ApiPropertyOptional({
    description: 'Delivery method',
    enum: ['PUSH', 'POLL'],
    default: 'PUSH',
  })
  @IsOptional()
  @IsString()
  deliveryMethod?: string;

  @ApiPropertyOptional({
    description: 'Maximum consecutive failures before pausing',
    default: 5,
  })
  @IsOptional()
  @IsInt()
  @Min(1)
  @Max(50)
  maxFailures?: number;
}
