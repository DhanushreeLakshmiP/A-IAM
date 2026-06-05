#!/usr/bin/env node
/**
 * AgentIAM CLI — Sprint 6 Task 6.3
 *
 * Command-line interface for managing AI agent identities.
 * Supports: register, list, inspect, revoke, audit
 *
 * Usage:
 *   agentiam register --name "my-agent" --org engineering --team platform --type AUTONOMOUS --sponsor <uuid>
 *   agentiam list [--status ACTIVE] [--type AUTONOMOUS] [--search "keyword"]
 *   agentiam inspect <agent-id>
 *   agentiam revoke <agent-id>
 *   agentiam audit <agent-id> [--page 1] [--limit 50]
 *   agentiam audit verify <agent-id>
 */

import { Command } from 'commander';
import { registerCommand } from './commands/register';
import { listCommand } from './commands/list';
import { inspectCommand } from './commands/inspect';
import { revokeCommand } from './commands/revoke';
import { auditCommand } from './commands/audit';

const program = new Command();

program
  .name('agentiam')
  .description('AgentIAM — Identity and Access Management for AI Agents')
  .version('0.1.0')
  .option('--base-url <url>', 'AgentIAM server URL', process.env.AGENTIAM_BASE_URL || 'http://localhost:3000')
  .option('--token <token>', 'Access token for authentication', process.env.AGENTIAM_TOKEN)
  .option('--format <format>', 'Output format: json | table', 'table');

program.addCommand(registerCommand);
program.addCommand(listCommand);
program.addCommand(inspectCommand);
program.addCommand(revokeCommand);
program.addCommand(auditCommand);

program.parse(process.argv);
