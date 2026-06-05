/**
 * agentiam inspect — Sprint 6 Task 6.3
 *
 * Inspect an agent's full identity, credentials, sponsor, and attestation details.
 */

import { Command } from 'commander';
import { apiRequest, output, handleError } from '../utils';

export const inspectCommand = new Command('inspect')
  .description('Inspect agent identity, credentials, attestation, and sponsor details')
  .argument('<agent-id>', 'Agent UUID or SPIFFE ID')
  .option('--credentials', 'Include active credentials with TTL countdown')
  .option('--audit', 'Include recent audit events')
  .action(async (agentId: string, opts, cmd) => {
    try {
      const isSpiffeId = agentId.startsWith('spiffe://');
      let agent: any;

      if (isSpiffeId) {
        agent = await apiRequest(cmd, 'GET', `/agents/by-spiffe-id?spiffeId=${encodeURIComponent(agentId)}`);
      } else {
        agent = await apiRequest(cmd, 'GET', `/agents/${agentId}`);
      }

      console.log('=== Agent Identity ===');
      console.log(`  ID:                 ${agent.id}`);
      console.log(`  SPIFFE ID:          ${agent.spiffeId}`);
      console.log(`  Name:               ${agent.name}`);
      console.log(`  Description:        ${agent.description || '(none)'}`);
      console.log(`  Type:               ${agent.agentType}`);
      console.log(`  Status:             ${agent.status}`);
      console.log(`  Autonomy Level:     ${agent.autonomyLevel}`);
      console.log(`  Environment:        ${agent.deploymentEnvironment}`);
      console.log(`  Attestation Level:  ${agent.attestationLevel || 'BASIC'}`);
      console.log(`  Version:            ${agent.version}`);
      console.log(`  Created:            ${agent.createdAt}`);
      console.log(`  Updated:            ${agent.updatedAt}`);
      if (agent.expiresAt) {
        console.log(`  Expires:            ${agent.expiresAt}`);
      }

      if (agent.humanSponsor) {
        console.log('\n=== Human Sponsor ===');
        console.log(`  Name:       ${agent.humanSponsor.displayName}`);
        console.log(`  Email:      ${agent.humanSponsor.email}`);
        console.log(`  Department: ${agent.humanSponsor.department}`);
        console.log(`  IdP Source: ${agent.humanSponsor.idpSource}`);
        console.log(`  Active:     ${agent.humanSponsor.isActive}`);
      }

      if (agent.capabilityManifest) {
        const cm = agent.capabilityManifest;
        console.log('\n=== Capability Manifest ===');
        console.log(`  Capabilities:        ${cm.capabilities?.join(', ') || '(none)'}`);
        console.log(`  Allowed Tools:       ${cm.allowedTools?.join(', ') || '(none)'}`);
        console.log(`  Allowed Resources:   ${cm.allowedResources?.join(', ') || '(none)'}`);
        console.log(`  Max Delegation Depth: ${cm.maxDelegationDepth}`);
        console.log(`  Risk Tier:           ${cm.riskTier}`);
      }

      if (opts.credentials && agent.credentials) {
        const now = Date.now();
        console.log('\n=== Active Credentials ===');
        if (agent.credentials.length === 0) {
          console.log('  No active credentials.');
        } else {
          for (const cred of agent.credentials) {
            const ttl = Math.floor((new Date(cred.expiresAt).getTime() - now) / 1000);
            console.log(`  [${cred.credentialType}] ${cred.id}`);
            console.log(`    Fingerprint: ${cred.fingerprint.slice(0, 16)}...`);
            console.log(`    Status:      ${cred.status}`);
            console.log(`    TTL:         ${ttl > 0 ? `${ttl}s remaining` : 'EXPIRED'}`);
            console.log(`    Issued:      ${cred.issuedAt}`);
          }
        }
      }

      if (opts.audit) {
        const auditResult = await apiRequest(cmd, 'GET', `/audit/agents/${agent.id}?limit=10`);
        console.log('\n=== Recent Audit Events (last 10) ===');
        if (auditResult.data.length === 0) {
          console.log('  No audit events.');
        } else {
          for (const event of auditResult.data) {
            const decision = event.authorizationDecision ? ` [${event.authorizationDecision}]` : '';
            console.log(`  ${event.timestamp} | ${event.action}${decision} | ${event.resource}`);
          }
        }
      }

      // Output raw JSON if format is json
      const format = cmd.optsWithGlobals?.()?.format || 'table';
      if (format === 'json') {
        console.log('\n' + JSON.stringify(agent, null, 2));
      }
    } catch (error) {
      handleError(error);
    }
  });
