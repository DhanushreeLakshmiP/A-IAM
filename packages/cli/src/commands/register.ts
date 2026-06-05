/**
 * agentiam register — Sprint 6 Task 6.3
 *
 * Register a new agent with a WIMSE-compliant SPIFFE ID.
 */

import { Command } from 'commander';
import { apiRequest, output, handleError } from '../utils';

export const registerCommand = new Command('register')
  .description('Register a new agent with WIMSE/SPIFFE identity')
  .requiredOption('--name <name>', 'Agent name')
  .requiredOption('--org <organization>', 'Organization')
  .requiredOption('--team <team>', 'Team')
  .requiredOption('--type <agentType>', 'Agent type: AUTONOMOUS | DELEGATED | SUPERVISED | GUARDIAN')
  .requiredOption('--sponsor <humanSponsorId>', 'Human sponsor UUID')
  .option('--description <desc>', 'Agent description', '')
  .option('--autonomy <level>', 'Autonomy level: OBSERVATION_ONLY | HUMAN_APPROVED | SEMI_AUTONOMOUS | FULLY_AUTONOMOUS', 'HUMAN_APPROVED')
  .option('--env <environment>', 'Deployment environment: DEVELOPMENT | STAGING | PRODUCTION', 'DEVELOPMENT')
  .option('--trust-domain <domain>', 'Trust domain', 'agentiam.local')
  .option('--capabilities <caps>', 'Comma-separated capability URIs')
  .option('--allowed-tools <tools>', 'Comma-separated allowed tool SPIFFE IDs')
  .option('--risk-tier <tier>', 'Risk tier: LOW | MEDIUM | HIGH | CRITICAL', 'MEDIUM')
  .option('--max-delegation-depth <depth>', 'Maximum delegation chain depth', '3')
  .action(async (opts, cmd) => {
    try {
      const body = {
        name: opts.name,
        description: opts.description,
        agentType: opts.type.toUpperCase(),
        autonomyLevel: opts.autonomy.toUpperCase(),
        deploymentEnvironment: opts.env.toUpperCase(),
        humanSponsorId: opts.sponsor,
        trustDomain: opts.trustDomain,
        organization: opts.org,
        team: opts.team,
        capabilities: opts.capabilities?.split(',').map((c: string) => c.trim()) || [],
        allowedTools: opts.allowedTools?.split(',').map((t: string) => t.trim()) || [],
        riskTier: opts.riskTier?.toUpperCase() || 'MEDIUM',
        maxDelegationDepth: parseInt(opts.maxDelegationDepth, 10),
      };

      const result = await apiRequest(cmd, 'POST', '/agents', body);
      console.log(`Agent registered successfully!`);
      console.log(`  ID:        ${result.id}`);
      console.log(`  SPIFFE ID: ${result.spiffeId}`);
      console.log(`  Name:      ${result.name}`);
      console.log(`  Status:    ${result.status}`);
      output(cmd, result);
    } catch (error) {
      handleError(error);
    }
  });
