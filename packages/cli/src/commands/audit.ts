/**
 * agentiam audit — Sprint 6 Task 6.3
 *
 * Query and verify IETF-mandated audit trails.
 */

import { Command } from 'commander';
import { apiRequest, output, handleError } from '../utils';

export const auditCommand = new Command('audit')
  .description('Query and verify IETF-mandated audit trails')
  .argument('<agent-id>', 'Agent UUID')
  .option('--page <page>', 'Page number', '1')
  .option('--limit <limit>', 'Results per page', '50')
  .option('--action <action>', 'Filter by audit action (e.g., AGENT_REGISTERED, CREDENTIAL_ISSUED)')
  .option('--verify', 'Verify hash chain integrity of the audit trail')
  .option('--stats', 'Show audit statistics')
  .option('--export', 'Export audit events in SIEM-compatible format')
  .option('--correlation <id>', 'Query by correlation ID for cross-service chain')
  .action(async (agentId: string, opts, cmd) => {
    try {
      if (opts.verify) {
        const result = await apiRequest(cmd, 'GET', `/audit/agents/${agentId}/verify`);
        if (result.valid) {
          console.log(`Audit chain integrity: VALID`);
          console.log(`  Events checked: ${result.eventsChecked}`);
        } else {
          console.log(`Audit chain integrity: BROKEN`);
          console.log(`  Broken at event: ${result.brokenAt}`);
          console.log(`  Events checked: ${result.eventsChecked}`);
          process.exit(1);
        }
        return;
      }

      if (opts.stats) {
        const result = await apiRequest(cmd, 'GET', `/audit/stats?agentId=${agentId}`);
        console.log('=== Audit Statistics ===');
        console.log(`  Total Events:    ${result.totalEvents}`);
        console.log(`  Recent (24h):    ${result.recentEvents}`);
        console.log(`  By Action:       ${JSON.stringify(result.byAction, null, 2)}`);
        console.log(`  By Decision:     ${JSON.stringify(result.byDecision, null, 2)}`);
        return;
      }

      if (opts.export) {
        const result = await apiRequest(cmd, 'GET', `/audit/export?agentId=${agentId}`);
        console.log(JSON.stringify(result, null, 2));
        return;
      }

      if (opts.correlation) {
        const result = await apiRequest(cmd, 'GET', `/audit/correlation/${opts.correlation}`);
        console.log(`=== Execution Chain (correlation: ${opts.correlation}) ===`);
        output(cmd, result, ['timestamp', 'agentId', 'action', 'resource', 'authorizationDecision']);
        return;
      }

      // Default: list audit events
      const params = new URLSearchParams({
        page: opts.page,
        limit: opts.limit,
      });
      if (opts.action) params.set('action', opts.action);

      const result = await apiRequest(cmd, 'GET', `/audit/agents/${agentId}?${params.toString()}`);
      output(cmd, result, ['timestamp', 'action', 'resource', 'authorizationDecision', 'correlationId']);
    } catch (error) {
      handleError(error);
    }
  });
