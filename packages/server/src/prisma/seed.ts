import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

/**
 * Seed data for AgentIAM development environment.
 * Creates sample human sponsors and agents for testing.
 */
async function main() {
  console.log('Seeding AgentIAM database...');

  // ─── Human Sponsors ───────────────────────────────────────────────────────
  const sponsorAlice = await prisma.humanSponsor.upsert({
    where: { email: 'alice@acme-corp.example' },
    update: {},
    create: {
      externalId: 'keycloak-alice-001',
      email: 'alice@acme-corp.example',
      displayName: 'Alice Chen',
      department: 'Platform Engineering',
      idpSource: 'keycloak',
      isActive: true,
    },
  });

  const sponsorBob = await prisma.humanSponsor.upsert({
    where: { email: 'bob@acme-corp.example' },
    update: {},
    create: {
      externalId: 'keycloak-bob-002',
      email: 'bob@acme-corp.example',
      displayName: 'Bob Singh',
      department: 'AI/ML Engineering',
      idpSource: 'keycloak',
      isActive: true,
    },
  });

  const sponsorCarol = await prisma.humanSponsor.upsert({
    where: { email: 'carol@acme-corp.example' },
    update: {},
    create: {
      externalId: 'keycloak-carol-003',
      email: 'carol@acme-corp.example',
      displayName: 'Carol Martinez',
      department: 'Security Operations',
      idpSource: 'keycloak',
      isActive: true,
    },
  });

  console.log(`Created sponsors: ${sponsorAlice.displayName}, ${sponsorBob.displayName}, ${sponsorCarol.displayName}`);

  // ─── Agents ───────────────────────────────────────────────────────────────
  const agents = [
    {
      spiffeId: 'spiffe://agentiam.local/acme-corp/platform-eng/autonomous/cr-001',
      name: 'code-review-agent',
      description: 'Automated code review agent for PR analysis and security scanning',
      agentType: 'AUTONOMOUS' as const,
      status: 'ACTIVE' as const,
      autonomyLevel: 'SEMI_AUTONOMOUS' as const,
      deploymentEnvironment: 'DEVELOPMENT' as const,
      trustDomain: 'agentiam.local',
      organization: 'acme-corp',
      team: 'platform-eng',
      instanceId: 'cr-001',
      humanSponsorId: sponsorAlice.id,
      capabilities: ['code:review', 'code:suggest', 'pr:comment'],
      allowedTools: ['spiffe://agentiam.local/acme-corp/tools/github-api', 'spiffe://agentiam.local/acme-corp/tools/sonarqube'],
      riskTier: 'MEDIUM' as const,
    },
    {
      spiffeId: 'spiffe://agentiam.local/acme-corp/ml-eng/delegated/ds-001',
      name: 'data-pipeline-agent',
      description: 'ETL orchestration agent for ML training data pipelines',
      agentType: 'DELEGATED' as const,
      status: 'ACTIVE' as const,
      autonomyLevel: 'HUMAN_APPROVED' as const,
      deploymentEnvironment: 'STAGING' as const,
      trustDomain: 'agentiam.local',
      organization: 'acme-corp',
      team: 'ml-eng',
      instanceId: 'ds-001',
      humanSponsorId: sponsorBob.id,
      capabilities: ['data:read', 'data:transform', 'pipeline:execute'],
      allowedTools: ['spiffe://agentiam.local/acme-corp/tools/airflow', 'spiffe://agentiam.local/acme-corp/tools/spark'],
      riskTier: 'HIGH' as const,
    },
    {
      spiffeId: 'spiffe://agentiam.local/acme-corp/sec-ops/guardian/gd-001',
      name: 'security-guardian-agent',
      description: 'Guardian agent monitoring other agents for anomalous behavior',
      agentType: 'GUARDIAN' as const,
      status: 'ACTIVE' as const,
      autonomyLevel: 'FULLY_AUTONOMOUS' as const,
      deploymentEnvironment: 'PRODUCTION' as const,
      trustDomain: 'agentiam.local',
      organization: 'acme-corp',
      team: 'sec-ops',
      instanceId: 'gd-001',
      humanSponsorId: sponsorCarol.id,
      capabilities: ['agent:monitor', 'agent:suspend', 'alert:create', 'policy:evaluate'],
      allowedTools: ['spiffe://agentiam.local/acme-corp/tools/siem', 'spiffe://agentiam.local/acme-corp/tools/opa'],
      riskTier: 'CRITICAL' as const,
    },
  ];

  for (const agentData of agents) {
    const { capabilities, allowedTools, riskTier, ...agentFields } = agentData;

    const agent = await prisma.agent.upsert({
      where: { spiffeId: agentData.spiffeId },
      update: {},
      create: agentFields,
    });

    await prisma.capabilityManifest.upsert({
      where: { agentId: agent.id },
      update: {},
      create: {
        agentId: agent.id,
        capabilities,
        allowedTools,
        allowedResources: [],
        maxDelegationDepth: 3,
        riskTier,
      },
    });

    console.log(`Created agent: ${agent.name} (${agent.spiffeId})`);
  }

  console.log('Seed complete.');
}

main()
  .catch((e) => {
    console.error(e);
    process.exit(1);
  })
  .finally(async () => {
    await prisma.$disconnect();
  });
