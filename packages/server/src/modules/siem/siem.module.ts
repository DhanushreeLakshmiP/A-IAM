import { Module } from '@nestjs/common';
import { AuditModule } from '../audit/audit.module';
import { SplunkService } from './splunk.service';
import { SentinelService } from './sentinel.service';
import { ChronicleService } from './chronicle.service';
import { SiemService } from './siem.service';
import { SiemController } from './siem.controller';
import { SiemRateLimitGuard } from './siem-rate-limit.guard';

/**
 * SIEM Integration Module — Sprint 16 (Tasks 16.1–16.3)
 *
 * Integrates AgentIAM with enterprise SIEM platforms:
 * - Task 16.1: Splunk integration via HEC in CIM-compliant format
 * - Task 16.2: Microsoft Sentinel via Azure Monitor Data Collector API
 * - Task 16.3: Google Chronicle via Chronicle Ingestion API in UDM format
 *
 * Acceptance criteria:
 * 16.1: Events appear in Splunk; CIM fields mapped; dashboard template provided
 * 16.2: Events searchable in Sentinel; KQL query templates; workbook delivered
 * 16.3: Events ingested by Chronicle; UDM mapping verified; detection rules provided
 *
 * Per FR-11 (AIMS Layer 7): "SIEM integration connectors (Splunk, Sentinel, Chronicle)."
 */
@Module({
  imports: [AuditModule],
  providers: [
    SplunkService,
    SentinelService,
    ChronicleService,
    SiemService,
    SiemRateLimitGuard, // injected by @UseGuards at controller level
  ],
  controllers: [SiemController],
  exports: [SiemService, SplunkService, SentinelService, ChronicleService],
})
export class SiemModule {}
