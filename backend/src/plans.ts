import { PlanDefinition, PlanTier } from './types.ts';

export const PLAN_CATALOG: Record<PlanTier, PlanDefinition> = {
  [PlanTier.AUDIT]: {
    tier: PlanTier.AUDIT,
    name: 'Audit',
    tagline: 'Free pre-launch QA for side projects and one-off checks.',
    priceMonthlyUsd: 0,
    maxProjects: 1,
    monthlyScans: 10,
    maxPagesPerScan: 2,
    allowPrivateScans: false,
    retentionDays: 7,
    features: [
      '1 tracked project with deploy webhook',
      '10 launch audits per month',
      'Up to 2 same-origin pages per audit',
      'Public shareable scorecards & Markdown export',
      'Remote HTTP MCP + 1-command agent setup',
    ],
  },
  [PlanTier.BASE]: {
    tier: PlanTier.BASE,
    name: 'Base',
    tagline: 'Automated PR gates and deeper crawls for indie teams.',
    priceMonthlyUsd: 19,
    maxProjects: 5,
    monthlyScans: 75,
    maxPagesPerScan: 5,
    allowPrivateScans: true,
    retentionDays: 30,
    features: [
      '5 tracked projects & deploy webhooks',
      '75 launch audits per month',
      'Up to 5 pages crawled per audit',
      'Private or public scorecard visibility',
      'GitHub PR Action quality gates & 30-day history',
    ],
  },
  [PlanTier.PRO]: {
    tier: PlanTier.PRO,
    name: 'Pro',
    tagline: 'Full-pipeline release reliability for shipping products daily.',
    priceMonthlyUsd: 49,
    maxProjects: 25,
    monthlyScans: 300,
    maxPagesPerScan: 10,
    allowPrivateScans: true,
    retentionDays: 90,
    features: [
      '25 tracked projects & deploy webhooks',
      '300 launch audits per month',
      'Up to 10 pages crawled per audit',
      'Private staging audits & 90-day retention',
      'Full desktop & mobile screenshot evidence + priority CI triggers',
    ],
  },
};

export function getPlanDefinition(tier?: PlanTier | string | null): PlanDefinition {
  if (tier === PlanTier.BASE) return PLAN_CATALOG[PlanTier.BASE];
  if (tier === PlanTier.PRO) return PLAN_CATALOG[PlanTier.PRO];
  return PLAN_CATALOG[PlanTier.AUDIT];
}

export function listPlans(): PlanDefinition[] {
  return [
    PLAN_CATALOG[PlanTier.AUDIT],
    PLAN_CATALOG[PlanTier.BASE],
    PLAN_CATALOG[PlanTier.PRO],
  ];
}
