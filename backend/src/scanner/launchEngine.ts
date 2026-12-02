import crypto from 'node:crypto';
import {
  AUDIT_SCHEMA_VERSION,
  consolidateFindings,
  DEFAULT_POLICY_VERSION,
  evaluateAuditVerdict,
  type AuditCheck,
  type AuditDomain,
  type AuditReport,
  type Evidence,
  type Finding,
} from '../../../shared/auditCore.ts';

export interface CompleteLaunchInput {
  targetLabel: string;
  domainReports: AuditReport[];
  notApplicableDomains?: Array<Exclude<AuditDomain, 'launch'>>;
}

function sha256Short(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex').slice(0, 16);
}

const CORE_LAUNCH_DOMAINS: Array<Exclude<AuditDomain, 'launch'>> = [
  'development',
  'website',
  'business',
  'automation',
];

export function composeCompleteLaunchAudit(input: CompleteLaunchInput): AuditReport {
  const startedAt = new Date().toISOString();
  const notApplicable = new Set(input.notApplicableDomains ?? []);

  const reportByDomain = new Map<AuditDomain, AuditReport>();
  for (const r of input.domainReports) {
    for (const d of r.domains) {
      if (d !== 'launch') {
        reportByDomain.set(d, r);
      }
    }
  }

  const allChecks: AuditCheck[] = [];
  const rawFindings: Finding[] = [];
  const allEvidence: Evidence[] = [];
  const limitations: string[] = [];
  const assumptions: string[] = [
    'Complete Launch Gate is non-compensatory: a single blocker or unverified domain prevents READY regardless of scores elsewhere.',
  ];

  // Namespace evidence and checks per constituent domain
  for (const domain of CORE_LAUNCH_DOMAINS) {
    const rep = reportByDomain.get(domain);
    if (!rep) {
      if (notApplicable.has(domain)) {
        allChecks.push({
          id: `launch/domain-${domain}`,
          title: `${domain} domain verification`,
          domain: 'launch',
          required: true,
          status: 'not_applicable',
          evidenceIds: [],
          reason: `Explicitly marked not applicable for ${input.targetLabel}.`,
        });
      } else {
        allChecks.push({
          id: `launch/domain-${domain}`,
          title: `${domain} domain verification`,
          domain: 'launch',
          required: true,
          status: 'unassessed',
          evidenceIds: [],
          reason: `Missing ${domain} audit report.`,
        });
        limitations.push(`Missing constituent "${domain}" audit report; complete launch verdict cannot be READY.`);
      }
      continue;
    }

    const evIdMap = new Map<string, string>();
    rep.evidence.forEach((ev, idx) => {
      const namespacedId = `${domain}_${ev.id}_${idx + 1}`;
      evIdMap.set(ev.id, namespacedId);
      allEvidence.push({
        ...ev,
        id: namespacedId,
      });
    });

    const summaryEvId = `ev_launch_${domain}_summary`;
    allEvidence.push({
      id: summaryEvId,
      kind: 'observation',
      source: `shipcheck-${domain}-report`,
      capturedAt: rep.completedAt || rep.startedAt,
      locator: rep.id,
      artifactHash: sha256Short(rep.targetFingerprint),
      excerpt: `${domain} report ${rep.id} verdict=${rep.verdict} (${rep.findings.length} findings)`,
      confidence: 'high',
    });

    rep.checks.forEach((chk) => {
      allChecks.push({
        ...chk,
        id: chk.id,
        evidenceIds: chk.evidenceIds.map((id) => evIdMap.get(id) ?? id),
      });
    });

    allChecks.push({
      id: `launch/domain-${domain}`,
      title: `${domain} domain verification`,
      domain: 'launch',
      required: true,
      status:
        rep.verdict === 'blocked'
          ? 'failed'
          : rep.verdict === 'unverified'
            ? 'unassessed'
            : 'passed',
      evidenceIds: [summaryEvId],
      reason:
        rep.verdict === 'unverified'
          ? `${domain} audit returned UNVERIFIED (${rep.limitations[0] || 'missing evidence'}).`
          : undefined,
    });

    rep.findings.forEach((f, idx) => {
      rawFindings.push({
        ...f,
        id: `${domain}_${f.id}_${idx + 1}`,
        evidenceIds: f.evidenceIds.map((id) => evIdMap.get(id) ?? id),
      });
    });

    for (const lim of rep.limitations) {
      limitations.push(`[${domain}] ${lim}`);
    }
    for (const assump of rep.assumptions) {
      assumptions.push(`[${domain}] ${assump}`);
    }
  }

  // Cross-domain dependency & contradiction checks
  const devRep = reportByDomain.get('development');
  const webRep = reportByDomain.get('website');
  const bizRep = reportByDomain.get('business');
  const autoRep = reportByDomain.get('automation');

  const crossEvidenceIds: string[] = [];
  let crossGateFailed = false;

  if (
    (webRep?.verdict === 'ready' || webRep?.verdict === 'needs_work' || devRep?.verdict === 'ready') &&
    bizRep &&
    (bizRep.verdict === 'blocked' || bizRep.verdict === 'unverified')
  ) {
    const evId = 'ev_cross_tech_without_biz';
    crossEvidenceIds.push(evId);
    allEvidence.push({
      id: evId,
      kind: 'inference',
      source: 'launch-cross-domain-analyzer',
      capturedAt: new Date().toISOString(),
      locator: input.targetLabel,
      excerpt: `Technical readiness (${webRep?.verdict ?? devRep?.verdict}) paired with ${bizRep.verdict} commercial validation.`,
      confidence: 'high',
    });
    const isBizBlocked = bizRep.verdict === 'blocked';
    if (isBizBlocked) crossGateFailed = true;
    rawFindings.push({
      id: 'f_launch_unvalidated_offer',
      ruleId: 'launch/unvalidated-commercial-offer',
      domain: 'launch',
      title: 'Working product attached to commercially unvalidated or blocked offer',
      description: `Technical checks passed (${webRep?.verdict ?? devRep?.verdict}), but Business verification is ${bizRep.verdict}. Launching traffic before validating willingness to pay wastes acquisition spend.`,
      severity: isBizBlocked ? 'critical' : 'high',
      confidence: 'high',
      blocker: isBizBlocked,
      evidenceIds: [evId],
      remediation:
        'Resolve commercial blockers (unit economics, pricing clarity, or >=1 paid customer commitment) before full launch.',
      verificationCriteria: [
        'Re-run Business audit until biz/willingness-to-pay and biz/unit-economics pass.',
      ],
    });
  }

  if (
    autoRep?.verdict === 'blocked' &&
    (webRep?.verdict === 'ready' || webRep?.verdict === 'needs_work' || bizRep?.verdict === 'ready')
  ) {
    crossGateFailed = true;
    const evId = 'ev_cross_unsafe_automation';
    crossEvidenceIds.push(evId);
    allEvidence.push({
      id: evId,
      kind: 'inference',
      source: 'launch-cross-domain-analyzer',
      capturedAt: new Date().toISOString(),
      locator: input.targetLabel,
      excerpt: `Public launch readiness paired with BLOCKED automation safety (${autoRep.findings.length} findings).`,
      confidence: 'high',
    });
    rawFindings.push({
      id: 'f_launch_unsafe_automation',
      ruleId: 'launch/unsafe-live-automation',
      domain: 'launch',
      title: 'Live product relies on blocked automation workflows',
      description:
        'Shipping a live website or checkout flow backed by unguarded/non-idempotent automations risks duplicate charges or runaway agent spend.',
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: [evId],
      remediation: 'Pass automation permissions, budgets, kill switch, and controlled failure drills first.',
      verificationCriteria: ['Re-run Automation audit with --execute-drills and confirm verdict READY.'],
    });
  }

  if (
    bizRep?.verdict === 'ready' &&
    ((webRep && webRep.verdict === 'blocked') || (devRep && devRep.verdict === 'blocked'))
  ) {
    crossGateFailed = true;
    const evId = 'ev_cross_tech_blocker';
    crossEvidenceIds.push(evId);
    allEvidence.push({
      id: evId,
      kind: 'inference',
      source: 'launch-cross-domain-analyzer',
      capturedAt: new Date().toISOString(),
      locator: input.targetLabel,
      excerpt: `Commercial readiness paired with technical blocker (dev=${devRep?.verdict ?? 'missing'}, web=${webRep?.verdict ?? 'missing'}).`,
      confidence: 'high',
    });
    rawFindings.push({
      id: 'f_launch_tech_blocker',
      ruleId: 'launch/technical-blocker-on-live-offer',
      domain: 'launch',
      title: 'Validated business offer is blocked by technical defects',
      description:
        'Commercial validation passed, but critical engineering or runtime website blockers remain.',
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: [evId],
      remediation: 'Fix critical code/runtime defects before driving paid traffic to the offer.',
      verificationCriteria: ['Resolve all Development and Website blockers and re-run Complete Launch audit.'],
    });
  }

  if (crossEvidenceIds.length === 0 && input.domainReports.length > 0) {
    crossEvidenceIds.push('ev_launch_cross_ok');
    allEvidence.push({
      id: 'ev_launch_cross_ok',
      kind: 'inference',
      source: 'launch-cross-domain-analyzer',
      capturedAt: new Date().toISOString(),
      locator: input.targetLabel,
      excerpt: `Evaluated ${input.domainReports.length} domain report(s) for cross-domain contradictions.`,
      confidence: 'high',
    });
  }

  allChecks.push({
    id: 'launch/cross-domain-gate',
    title: 'Non-compensatory cross-domain dependency gate',
    domain: 'launch',
    required: true,
    status: crossGateFailed
      ? 'failed'
      : input.domainReports.length === 0
        ? 'unassessed'
        : 'passed',
    evidenceIds: crossEvidenceIds,
  });

  const evidenceMap = new Map(allEvidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(allChecks, findings);

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_launch_${crypto.randomBytes(5).toString('hex')}`,
    targetFingerprint: `launch:${sha256Short(
      input.domainReports.map((r) => `${r.domains.join(',')}:${r.targetFingerprint}`).join('|')
    )}`,
    domains: ['launch'],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks: allChecks,
    findings,
    evidence: allEvidence,
    limitations: Array.from(new Set(limitations)),
    assumptions: Array.from(new Set(assumptions)),
    startedAt,
    completedAt: new Date().toISOString(),
  };
}
