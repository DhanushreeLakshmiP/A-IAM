import { Module } from '@nestjs/common';
import { ScheduleModule } from '@nestjs/schedule';
import { AuditModule } from '../audit/audit.module';
import { NetworkTrafficScannerService } from './network-traffic-scanner.service';
import { CloudProviderScannerService } from './cloud-provider-scanner.service';
import { McpEnumerationService } from './mcp-enumeration.service';
import { QuarantineWorkflowService } from './quarantine-workflow.service';
import { DiscoverySchedulerService } from './discovery-scheduler.service';
import { ShadowAgentDiscoveryService } from './shadow-agent-discovery.service';
import { ShadowAgentDiscoveryController } from './shadow-agent-discovery.controller';

/**
 * Shadow Agent Discovery Module — Sprint 15 (AIMS Layer 7: Observability)
 *
 * Automated discovery of unregistered AI agents across the enterprise:
 * - Task 15.1: Network traffic analysis scanner
 * - Task 15.2: Cloud provider API scanner (AWS, Azure, GCP)
 * - Task 15.3: MCP server enumeration
 * - Task 15.4: Quarantine workflow with notifications
 * - Task 15.5: Discovery dashboard (via controller + service)
 * - Task 15.6: Scheduled discovery scans with delta reporting + CMDB sync
 *
 * Per FR-15: "The platform SHALL provide automated discovery of unregistered AI agents
 * through network traffic analysis, API gateway log inspection, cloud provider scanning
 * (AWS, Azure, GCP), and MCP server enumeration. Discovered agents SHALL be quarantined
 * until formally registered."
 */
@Module({
  imports: [
    ScheduleModule.forRoot(),
    AuditModule,
  ],
  providers: [
    // Task 15.1: Network traffic analysis
    NetworkTrafficScannerService,
    // Task 15.2: Cloud provider scanning
    CloudProviderScannerService,
    // Task 15.3: MCP server enumeration
    McpEnumerationService,
    // Task 15.4: Quarantine workflow
    QuarantineWorkflowService,
    // Task 15.6: Scheduled scans + delta reporting + CMDB
    DiscoverySchedulerService,
    // Main orchestrator (Tasks 15.1–15.6)
    ShadowAgentDiscoveryService,
  ],
  controllers: [ShadowAgentDiscoveryController],
  exports: [
    ShadowAgentDiscoveryService,
    QuarantineWorkflowService,
    DiscoverySchedulerService,
    NetworkTrafficScannerService,
    CloudProviderScannerService,
    McpEnumerationService,
  ],
})
export class ShadowAgentDiscoveryModule {}
