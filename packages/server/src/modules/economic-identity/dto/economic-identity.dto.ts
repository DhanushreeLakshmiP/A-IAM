import {
  IsString,
  IsOptional,
  IsNumber,
  IsArray,
  IsEnum,
  IsBoolean,
  Min,
  Max,
} from 'class-validator';

export enum Fapi2SecurityProfileEnum {
  BASELINE = 'BASELINE',
  ADVANCED = 'ADVANCED',
}

export enum PaymentIntentCategoryEnum {
  PURCHASE = 'PURCHASE',
  SUBSCRIPTION = 'SUBSCRIPTION',
  REFUND = 'REFUND',
  TRANSFER = 'TRANSFER',
  ESCROW = 'ESCROW',
  MICROPAYMENT = 'MICROPAYMENT',
  B2B_INVOICE = 'B2B_INVOICE',
}

export enum CurrencyCodeEnum {
  USD = 'USD',
  EUR = 'EUR',
  GBP = 'GBP',
  JPY = 'JPY',
  CAD = 'CAD',
  AUD = 'AUD',
  CHF = 'CHF',
  CNY = 'CNY',
}

export class IssueEconomicCredentialDto {
  @IsString()
  agentSpiffeId!: string;

  @IsEnum(Fapi2SecurityProfileEnum)
  fapiProfile!: Fapi2SecurityProfileEnum;

  @IsArray()
  @IsEnum(PaymentIntentCategoryEnum, { each: true })
  permittedIntents!: PaymentIntentCategoryEnum[];

  @IsNumber()
  @Min(0.01)
  maxTransactionValue!: number;

  @IsNumber()
  @Min(0.01)
  maxDailyVolume!: number;

  @IsOptional()
  @IsArray()
  @IsEnum(CurrencyCodeEnum, { each: true })
  permittedCurrencies?: CurrencyCodeEnum[];

  @IsOptional()
  @IsNumber()
  @Min(60)
  @Max(86400)
  ttlSeconds?: number;

  @IsOptional()
  @IsBoolean()
  requiresCibaApproval?: boolean;

  @IsOptional()
  @IsNumber()
  @Min(0)
  cibaThresholdUsd?: number;
}

export class CreateTransactionIntentDto {
  @IsString()
  agentSpiffeId!: string;

  @IsString()
  credentialId!: string;

  @IsString()
  audience!: string;

  @IsEnum(PaymentIntentCategoryEnum)
  intentCategory!: PaymentIntentCategoryEnum;

  @IsString()
  intentDescription!: string;

  @IsNumber()
  @Min(0.01)
  amount!: number;

  @IsEnum(CurrencyCodeEnum)
  currency!: CurrencyCodeEnum;

  @IsString()
  merchantId!: string;

  @IsString()
  merchantName!: string;

  @IsArray()
  lineItems!: Array<{
    description: string;
    quantity: number;
    unitPrice: number;
    totalPrice: number;
    currency: string;
  }>;

  @IsOptional()
  @IsString()
  businessJustification?: string;

  @IsOptional()
  @IsString()
  correlationId?: string;
}

export class RunFapi2GapAnalysisDto {
  @IsOptional()
  @IsString()
  agentSpiffeId?: string;

  @IsEnum(Fapi2SecurityProfileEnum)
  profile!: Fapi2SecurityProfileEnum;
}
