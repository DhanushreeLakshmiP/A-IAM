/**
 * agentiam revoke — Sprint 6 Task 6.3
 *
 * Revoke an agent (suspend or deprovision) and its credentials.
 */

import { Command } from 'commander';
import { apiRequest, handleError } from '../utils';

export const revokeCommand = new Command('revoke')
  .description('Suspend or deprovision an agent and revoke its credentials')
  .argument('<agent-id>', 'Agent UUID')
  .option('--suspend', 'Suspend the agent (can be reactivated later)')
  .option('--deprovision', 'Deprovision the agent (soft-delete)')
  .option('--hard-delete', 'Permanently delete a deprovisioned agent')
  .option('--credential <credentialId>', 'Revoke a specific credential by ID')
  .action(async (agentId: string, opts, cmd) => {
    try {
      if (opts.credential) {
        await apiRequest(cmd, 'DELETE', `/agents/${agentId}/credentials/${opts.credential}`);
        console.log(`Credential ${opts.credential} revoked for agent ${agentId}`);
        return;
      }

      if (opts.suspend) {
        const result = await apiRequest(cmd, 'POST', `/agents/${agentId}/suspend`);
        console.log(`Agent ${agentId} suspended.`);
        console.log(`  Status: ${result.status}`);
        return;
      }

      if (opts.hardDelete) {
        await apiRequest(cmd, 'DELETE', `/agents/${agentId}?hard=true`);
        console.log(`Agent ${agentId} permanently deleted.`);
        return;
      }

      // Default: deprovision (soft-delete)
      const result = await apiRequest(cmd, 'DELETE', `/agents/${agentId}`);
      console.log(`Agent ${agentId} deprovisioned.`);
      console.log(`  ${result.message}`);
    } catch (error) {
      handleError(error);
    }
  });
