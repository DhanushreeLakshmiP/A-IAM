/**
 * agentiam list — Sprint 6 Task 6.3
 *
 * List agents with pagination and filters.
 */

import { Command } from 'commander';
import { apiRequest, output, handleError } from '../utils';

export const listCommand = new Command('list')
  .description('List registered agents with optional filters')
  .option('--status <status>', 'Filter by status: ACTIVE | PENDING_ATTESTATION | SUSPENDED | DEPROVISIONED')
  .option('--type <agentType>', 'Filter by agent type')
  .option('--org <organization>', 'Filter by organization')
  .option('--team <team>', 'Filter by team')
  .option('--sponsor <sponsorId>', 'Filter by human sponsor UUID')
  .option('--search <query>', 'Free-text search across name, description, SPIFFE ID')
  .option('--env <environment>', 'Filter by deployment environment')
  .option('--page <page>', 'Page number', '1')
  .option('--limit <limit>', 'Results per page', '20')
  .action(async (opts, cmd) => {
    try {
      const params = new URLSearchParams();
      if (opts.status) params.set('status', opts.status.toUpperCase());
      if (opts.type) params.set('agentType', opts.type.toUpperCase());
      if (opts.org) params.set('organization', opts.org);
      if (opts.team) params.set('team', opts.team);
      if (opts.sponsor) params.set('humanSponsorId', opts.sponsor);
      if (opts.search) params.set('search', opts.search);
      if (opts.env) params.set('deploymentEnvironment', opts.env.toUpperCase());
      params.set('page', opts.page);
      params.set('limit', opts.limit);

      const query = params.toString();
      const result = await apiRequest(cmd, 'GET', `/agents?${query}`);

      output(cmd, result, ['id', 'name', 'spiffeId', 'status', 'agentType', 'autonomyLevel']);
    } catch (error) {
      handleError(error);
    }
  });
