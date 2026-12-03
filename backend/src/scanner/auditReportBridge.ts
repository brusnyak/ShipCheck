import crypto from 'node:crypto';
import {
  AUDIT_SCHEMA_VERSION,
  consolidateFindings,
  DEFAULT_POLICY_VERSION,
  evaluateAuditVerdict,
  type AuditCheck,
  type AuditReport,
  type Confidence,
  type Evidence,
  type Finding,
  type FindingSeverity,
} from '../../../shared/auditCore.ts';
import {
  IssueCategory,
  IssueSeverity,
  ScanMode,
  type ScanIssueInput,
  type ScanRunRecord,
  type ScanSummary,
} from '../types.ts';

const CATEGORY_CHECK_MAP: Record<IssueCategory, { id: string; title: string }> = {
  [IssueCategory.CONSOLE]: { id: 'web/runtime-console', title: 'Runtime console & uncaught errors' },
  [IssueCategory.NETWORK]: { id: 'web/network-responses', title: 'HTTP & API response health' },
  [IssueCategory.MOBILE]: { id: 'web/mobile-layout', title: 'Mobile viewport layout (390×844)' },
  [IssueCategory.BROKEN_ASSET]: { id: 'web/assets', title: 'Images & static asset loading' },
  [IssueCategory.SEO]: { id: 'web/seo-metadata', title: 'SEO & OpenGraph metadata' },
  [IssueCategory.SECURITY]: { id: 'web/security-headers', title: 'Transport & security headers' },
  [IssueCategory.DATABASE]: { id: 'db/integrity', title: 'Database integrity & mutation safety' },
  [IssueCategory.PERFORMANCE]: { id: 'perf/query-bounds', title: 'Query bounds & blocking I/O' },
  [IssueCategory.OBSERVABILITY]: { id: 'obs/monitoring', title: 'Error monitoring & observability' },
  [IssueCategory.ACCESSIBILITY]: { id: 'a11y/interaction', title: 'Keyboard & screen-reader interaction' },
  [IssueCategory.RELIABILITY]: { id: 'rel/error-handling', title: 'Error handling & environment reliability' },
};
function mapSeverity(sev: IssueSeverity): FindingSeverity {
  if (sev === IssueSeverity.CRITICAL) return 'critical';
  if (sev === IssueSeverity.HIGH) return 'high';
  if (sev === IssueSeverity.MEDIUM) return 'medium';
  if (sev === IssueSeverity.WARNING) return 'medium';
  return 'info';
}

function mapConfidence(raw: unknown): Confidence {
  if (raw === 'low' || raw === 'medium' || raw === 'high') return raw;
  return 'high';
}

function sha256Short(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex').slice(0, 16);
}

export function buildWebsiteAuditReport(params: {
  id: string;
  targetUrl: string;
  scanMode: ScanMode;
  issues: ScanIssueInput[];
  summary: ScanSummary;
  pagesScanned: number;
  maxPages?: number;
  startedAt: string;
  completedAt: string;
}): AuditReport {
  const capturedAt = params.completedAt;
  const driverSource =
    params.scanMode === ScanMode.PLAYWRIGHT
      ? 'shipcheck-playwright-chromium'
      : 'shipcheck-http-cheerio';

  const evidence: Evidence[] = [
    {
      id: 'ev_driver_run',
      kind: 'tool',
      source: driverSource,
      capturedAt,
      locator: params.targetUrl,
      excerpt: `Audited ${params.pagesScanned} page(s) via ${params.scanMode}.`,
      confidence: params.scanMode === ScanMode.PLAYWRIGHT ? 'high' : 'medium',
    },
  ];

  const rawFindings: Finding[] = params.issues.map((issue, idx) => {
    const evId = `ev_issue_${idx + 1}`;
    const ruleId =
      typeof issue.evidence?.ruleId === 'string' && issue.evidence.ruleId.trim()
        ? issue.evidence.ruleId.trim()
        : `${issue.category.toLowerCase()}/${issue.severity.toLowerCase()}`;
    const confidence = mapConfidence(issue.evidence?.confidence);
    const isBlocker =
      typeof issue.evidence?.isBlocker === 'boolean'
        ? issue.evidence.isBlocker
        : issue.severity === IssueSeverity.CRITICAL;

    const evidencePayload = { ...issue.evidence };
    if (typeof evidencePayload.screenshotDataUrl === 'string') {
      evidencePayload.screenshotDataUrl = '[image-attached]';
    }

    evidence.push({
      id: evId,
      kind: issue.evidence?.screenshotDataUrl ? 'observation' : 'tool',
      source: driverSource,
      capturedAt,
      locator: issue.pageUrl,
      excerpt: issue.description.slice(0, 240),
      artifactHash: sha256Short(JSON.stringify(evidencePayload)),
      confidence,
    });

    return {
      id: `f_${idx + 1}`,
      ruleId,
      domain: 'website',
      title: issue.title,
      description: issue.description,
      severity: mapSeverity(issue.severity),
      confidence,
      blocker: isBlocker,
      evidenceIds: [evId],
      remediation: issue.remediation,
      verificationCriteria: [
        `Re-run website audit on ${issue.pageUrl} and verify ${ruleId} no longer triggers.`,
      ],
    };
  });

  if (params.summary.screenshots) {
    params.summary.screenshots.forEach((shot, idx) => {
      evidence.push({
        id: `ev_shot_${idx + 1}`,
        kind: 'observation',
        source: 'playwright-screenshot',
        capturedAt,
        locator: shot.pageUrl,
        excerpt: `${shot.label} (${shot.viewport})`,
        artifactHash: sha256Short(shot.dataUrl.slice(0, 512)),
        confidence: 'high',
      });
    });
  }

  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const unassessedSet = new Set(params.summary.assessmentCoverage?.unassessedCategories ?? []);

  const checks: AuditCheck[] = (Object.keys(CATEGORY_CHECK_MAP) as IssueCategory[]).map((cat) => {
    const meta = CATEGORY_CHECK_MAP[cat];
    if (unassessedSet.has(cat)) {
      return {
        id: meta.id,
        title: meta.title,
        domain: 'website',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: `${cat} was skipped or unavailable in ${params.scanMode} mode.`,
      };
    }

    const catIssues = params.issues
      .map((issue, idx) => ({ issue, evId: `ev_issue_${idx + 1}` }))
      .filter((entry) => entry.issue.category === cat);

    const hasBlocker = catIssues.some((entry) =>
      typeof entry.issue.evidence?.isBlocker === 'boolean'
        ? entry.issue.evidence.isBlocker
        : entry.issue.severity === IssueSeverity.CRITICAL
    );

    const checkEvidenceIds =
      catIssues.length > 0 ? catIssues.map((e) => e.evId) : ['ev_driver_run'];

    return {
      id: meta.id,
      title: meta.title,
      domain: 'website',
      required: true,
      status: hasBlocker ? 'failed' : 'passed',
      evidenceIds: checkEvidenceIds,
    };
  });

  const limitations: string[] = [];
  if (params.scanMode === ScanMode.HTTP_CHEERIO) {
    limitations.push(
      'Fast HTTP mode inspected HTML, inline scripts, CSS rules, assets, and response headers without executing hydrated client JavaScript or measuring live computed 390×844 layout.'
    );
  }
  if (params.maxPages && params.pagesScanned >= params.maxPages) {
    limitations.push(
      `Crawl reached the ${params.maxPages}-page plan cap; deeper same-origin routes were not scanned.`
    );
  }

  const assumptions: string[] = [
    `Verdict applies strictly to ${params.targetUrl} at capture time under policy ${DEFAULT_POLICY_VERSION}.`,
    'Authenticated user flows, gated checkout steps, and server-only code paths were not exercised.',
  ];

  const verdict = evaluateAuditVerdict(checks, findings);

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: params.id,
    targetFingerprint: `url:${sha256Short(params.targetUrl)}`,
    domains: ['website'],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt: params.startedAt,
    completedAt: params.completedAt,
  };
}

export function extractOrBuildAuditReport(scan: ScanRunRecord): AuditReport {
  if (scan.summary?.auditReport) {
    return scan.summary.auditReport;
  }

  const summary: ScanSummary = scan.summary ?? {
    criticalCount: 0,
    warningCount: 0,
    infoCount: 0,
    passedChecks: [],
  };

  return buildWebsiteAuditReport({
    id: scan.id,
    targetUrl: scan.targetUrl,
    scanMode: scan.scanMode,
    issues: scan.issues ?? [],
    summary,
    pagesScanned: scan.pagesScanned,
    startedAt: scan.startedAt ?? scan.createdAt,
    completedAt: scan.completedAt ?? scan.createdAt,
  });
}

function mapRuleCategory(ruleId: string): IssueCategory {
  const lower = ruleId.toLowerCase();
  if (lower.includes('console') || lower.includes('autoplay')) return IssueCategory.CONSOLE;
  if (lower.includes('asset') || lower.includes('media/')) return IssueCategory.BROKEN_ASSET;
  if (lower.includes('network') || lower.includes('http') || lower.includes('drill') || lower.includes('perf/') || lower.includes('link')) return IssueCategory.NETWORK;
  if (lower.includes('mobile') || lower.includes('cls')) return IssueCategory.MOBILE;
  if (lower.includes('seo') || lower.includes('h1') || lower.includes('heading') || lower.includes('a11y') || lower.includes('tier') || lower.includes('cta')) return IssueCategory.SEO;
  return IssueCategory.SECURITY;
}

export function auditReportToScanPersistence(
  report: AuditReport,
  targetUrl: string
): {
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  summary: ScanSummary;
  issues: ScanIssueInput[];
} {
  const evById = new Map(report.evidence.map((e) => [e.id, e]));

  const issues: ScanIssueInput[] = report.findings.map((f) => {
    const firstEv = evById.get(f.evidenceIds[0] ?? '');
    const severity =
      f.severity === 'critical' || f.severity === 'high'
        ? IssueSeverity.CRITICAL
        : f.severity === 'medium' || f.severity === 'low'
          ? IssueSeverity.WARNING
          : IssueSeverity.INFO;

    return {
      category: mapRuleCategory(f.ruleId),
      severity,
      title: f.title,
      description: f.description,
      remediation: f.remediation,
      pageUrl: firstEv?.locator || targetUrl,
      evidence: {
        ruleId: f.ruleId,
        domain: f.domain,
        confidence: f.confidence,
        isBlocker: f.blocker,
        verificationCriteria: f.verificationCriteria,
        evidenceIds: f.evidenceIds,
      },
    };
  });

  const criticalCount = issues.filter((i) => i.severity === IssueSeverity.CRITICAL).length;
  const warningCount = issues.filter((i) => i.severity === IssueSeverity.WARNING).length;
  const infoCount = issues.filter((i) => i.severity === IssueSeverity.INFO).length;
  const blockerCount = report.findings.filter((f) => f.blocker).length;

  let score = 100;
  score -= criticalCount * 22;
  score -= warningCount * 8;
  if (report.verdict === 'blocked' && score > 55) score = 52;
  if (report.verdict === 'unverified') {
    const unassessed = report.checks.filter((c) => c.status === 'unassessed' || c.status === 'error').length;
    score = Math.max(25, Math.min(score, 100 - unassessed * 12));
  }
  score = Math.max(0, Math.min(100, score));

  const grade: 'A' | 'B' | 'C' | 'D' | 'F' =
    score >= 90 ? 'A' : score >= 80 ? 'B' : score >= 70 ? 'C' : score >= 55 ? 'D' : 'F';

  const legacyVerdict =
    report.verdict === 'ready'
      ? 'READY'
      : report.verdict === 'needs_work'
        ? 'NEEDS_WORK'
        : report.verdict === 'blocked'
          ? 'NOT_READY'
          : 'UNVERIFIED';

  const passedChecks = report.checks
    .filter((c) => c.status === 'passed')
    .map((c) => c.title || c.id);

  return {
    score,
    grade,
    issues,
    summary: {
      verdict: legacyVerdict,
      blockerCount,
      criticalCount,
      warningCount,
      infoCount,
      passedChecks,
      auditReport: report,
    },
  };
}

