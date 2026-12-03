import { describe, expect, it } from 'vitest';
import {
  auditSecurityHeaders,
  detectExposedClientSecrets,
  detectTechStack,
} from '../../backend/src/scanner/checks.ts';
import { buildSarifReport } from '../../backend/src/scanner/sarif.ts';
import { calculateScore, gradeFromScore } from '../../backend/src/scanner/scoring.ts';
import {
  IssueCategory,
  IssueSeverity,
  ScanMode,
  ScanStatus,
  TriggerType,
  type ScanRunRecord,
} from '../../backend/src/types.ts';

import {
  consolidateFindings,
  evaluateAuditVerdict,
  exitCodeForVerdict,
  parseSarifToAuditData,
} from '../../shared/auditCore.ts';

describe('calculateScore()', () => {
  it('returns 100, Grade A, and READY verdict when zero issues exist', () => {
    const result = calculateScore([], ['HTTPS verified', 'Zero console errors', 'HTTPS verified']);
    expect(result.score).toBe(100);
    expect(result.grade).toBe('A');
    expect(result.summary.verdict).toBe('READY');
    expect(result.summary.blockerCount).toBe(0);
    expect(result.summary.passedChecks).toEqual(['HTTPS verified', 'Zero console errors']);
    expect(result.summary.assessmentCoverage).toEqual({
      assessedCategories: 11,
      totalCategories: 11,
      unassessedCategories: [],
    });
  });

  it('never returns READY when categories are unassessed, truncated, or execution errored', () => {
    const partial = calculateScore([], ['HTTPS verified'], [], {
      unassessedCategories: [IssueCategory.CONSOLE],
    });
    expect(partial.score).toBe(100);
    expect(partial.summary.verdict).toBe('UNVERIFIED');

    const truncated = calculateScore([], ['HTTPS verified'], [], { truncated: true });
    expect(truncated.summary.verdict).toBe('UNVERIFIED');

    const errored = calculateScore([], [], [], { executionError: true });
    expect(errored.summary.verdict).toBe('UNVERIFIED');
  });

  it('forces NOT_READY verdict when a blocking critical finding exists and ignores INFO penalties', () => {
    const result = calculateScore([
      {
        severity: IssueSeverity.CRITICAL,
        category: IssueCategory.SECURITY,
        evidence: { ruleId: 'security/stripe-secret-leak', confidence: 'high', isBlocker: true },
      },
      {
        severity: IssueSeverity.WARNING,
        category: IssueCategory.SEO,
        evidence: { ruleId: 'seo/missing-description', confidence: 'high' },
      },
      {
        severity: IssueSeverity.INFO,
        category: IssueCategory.SECURITY,
        evidence: { ruleId: 'security/missing-csp', confidence: 'high' },
      },
    ]);

    expect(result.summary.verdict).toBe('NOT_READY');
    expect(result.summary.blockerCount).toBe(1);
    expect(result.summary.criticalCount).toBe(1);
    expect(result.summary.warningCount).toBe(1);
    expect(result.summary.infoCount).toBe(1);

    const secCat = result.summary.categoryScores?.find((c) => c.category === IssueCategory.SECURITY);
    // Security only loses 38 points for the critical; INFO costs 0
    expect(secCat?.score).toBe(62);
  });

  it('applies diminishing returns for repeated hits of the same rule and excludes unassessed categories', () => {
    const repeatedAssets = Array.from({ length: 10 }, () => ({
      severity: IssueSeverity.CRITICAL,
      category: IssueCategory.BROKEN_ASSET,
      evidence: { ruleId: 'asset/broken-img', confidence: 'high' },
    }));

    const result = calculateScore(repeatedAssets, [], [], {
      unassessedCategories: [IssueCategory.CONSOLE],
    });

    const consoleCat = result.summary.categoryScores?.find((c) => c.category === IssueCategory.CONSOLE);
    const assetCat = result.summary.categoryScores?.find((c) => c.category === IssueCategory.BROKEN_ASSET);

    expect(consoleCat?.status).toBe('unassessed');
    expect(consoleCat?.score).toBeNull();
    // 38 * 2.5 = 95 -> category score = 5
    expect(assetCat?.score).toBe(5);
    expect(result.summary.assessmentCoverage?.assessedCategories).toBe(10);
  });

  it('maps grade boundary thresholds accurately', () => {
    expect(gradeFromScore(90)).toBe('A');
    expect(gradeFromScore(89)).toBe('B');
    expect(gradeFromScore(80)).toBe('B');
    expect(gradeFromScore(79)).toBe('C');
    expect(gradeFromScore(70)).toBe('C');
    expect(gradeFromScore(69)).toBe('D');
    expect(gradeFromScore(55)).toBe('D');
    expect(gradeFromScore(54)).toBe('F');
  });
});

describe('scanner checks & SARIF export', () => {
  it('detects exposed client secrets and masks them before persistence', () => {
    const syntheticKey = ['sk', 'test', '99887766554433221100aabbcc'].join('_');
    const html = `<script>window.__CFG__ = { stripe: "${syntheticKey}" };</script>`;

    const findings = detectExposedClientSecrets(html, 'https://example.com/');
    expect(findings).toHaveLength(1);
    expect(findings[0].severity).toBe(IssueSeverity.CRITICAL);
    expect(findings[0].evidence?.ruleId).toBe('security/stripe-secret-leak');
    expect(findings[0].evidence?.isBlocker).toBe(true);
    expect(findings[0].description).not.toContain(syntheticKey);
    expect(findings[0].evidence?.maskedPreview).toBe('sk_test_...bbcc');
  });

  it('audits security headers and fingerprints frameworks accurately', () => {
    const stack = detectTechStack(
      '<html><script id="__NEXT_DATA__">{}</script><script src="https://js.stripe.com/v3/"></script></html>',
      { 'x-vercel-id': 'fra1::abc', 'x-powered-by': 'Next.js' }
    );
    expect(stack).toEqual(expect.arrayContaining(['Next.js', 'Stripe', 'Vercel']));

    const headerIssues = auditSecurityHeaders(
      {
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
        'x-powered-by': 'Express',
      },
      'https://prod.example.com/'
    );
    const rules = headerIssues.map((i) => i.evidence?.ruleId);
    expect(rules).toContain('security/missing-hsts');
    expect(rules).toContain('security/missing-nosniff');
    expect(rules).toContain('security/permissive-cors-credentials');
    expect(rules).toContain('security/exposed-powered-by');
  });

  it('generates OASIS SARIF 2.1.0 output from a completed ScanRunRecord', () => {
    const now = new Date().toISOString();
    const scan: ScanRunRecord = {
      id: 'scan_sarif_1',
      shareSlug: 'sarif01',
      projectId: null,
      ownerId: null,
      isPublic: true,
      targetUrl: 'https://example.com',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.PLAYWRIGHT,
      status: ScanStatus.COMPLETED,
      score: 62,
      grade: 'D',
      pagesScanned: 3,
      durationMs: 420,
      errorMessage: null,
      summary: {
        verdict: 'NOT_READY',
        blockerCount: 1,
        criticalCount: 1,
        warningCount: 1,
        infoCount: 0,
        passedChecks: ['HTTPS verified'],
      },
      startedAt: now,
      completedAt: now,
      createdAt: now,
      issues: [
        {
          id: 'i1',
          scanRunId: 'scan_sarif_1',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.CRITICAL,
          title: 'Dangerous wildcard CORS',
          description: 'CORS allows * with credentials.',
          remediation: 'Restrict origin.',
          pageUrl: 'https://example.com/',
          evidence: { ruleId: 'security/permissive-cors-credentials', confidence: 'high', isBlocker: true },
          createdAt: now,
        },
        {
          id: 'i2',
          scanRunId: 'scan_sarif_1',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Missing meta description',
          description: 'No description tag.',
          remediation: 'Add meta description.',
          pageUrl: 'https://example.com/',
          evidence: { ruleId: 'seo/missing-description', confidence: 'high' },
          createdAt: now,
        },
      ],
    };

    const sarif = buildSarifReport(scan) as any;
    expect(sarif.version).toBe('2.1.0');
    expect(sarif.runs[0].tool.driver.name).toBe('ShipCheck');
    expect(sarif.runs[0].tool.driver.rules).toHaveLength(2);
    expect(sarif.runs[0].results[0].level).toBe('error');
    expect(sarif.runs[0].results[1].level).toBe('warning');
  });
});

describe('shared auditCore policy engine & SARIF ingestion', () => {
  it('enforces unverified when required checks lack evidence or are unassessed/stale', () => {
    expect(
      evaluateAuditVerdict(
        [{ id: 'dev/typecheck', required: true, status: 'passed', evidenceIds: [] }],
        []
      )
    ).toBe('unverified');

    expect(
      evaluateAuditVerdict(
        [{ id: 'dev/typecheck', required: true, status: 'unassessed', evidenceIds: [] }],
        []
      )
    ).toBe('unverified');

    expect(
      evaluateAuditVerdict(
        [{ id: 'dev/typecheck', required: true, status: 'passed', evidenceIds: ['ev1'] }],
        [],
        { stale: true }
      )
    ).toBe('unverified');

    expect(
      evaluateAuditVerdict(
        [{ id: 'dev/typecheck', required: true, status: 'passed', evidenceIds: ['ev1'] }],
        []
      )
    ).toBe('ready');
  });

  it('consolidates duplicate findings while preserving evidence provenance', () => {
    const evMap = new Map([
      ['ev1', { id: 'ev1', kind: 'tool' as const, source: 'gitleaks', capturedAt: '2026-01-01', locator: 'src/a.ts:10', confidence: 'high' as const }],
      ['ev2', { id: 'ev2', kind: 'tool' as const, source: 'semgrep', capturedAt: '2026-01-01', locator: 'src/a.ts:10', confidence: 'medium' as const }],
    ]);

    const consolidated = consolidateFindings(
      [
        {
          id: 'f1',
          ruleId: 'sec/hardcoded-token',
          domain: 'development',
          title: 'Hardcoded token',
          description: 'Found token',
          severity: 'high',
          confidence: 'medium',
          blocker: false,
          evidenceIds: ['ev2'],
          remediation: 'Move to env',
          verificationCriteria: ['Remove token'],
        },
        {
          id: 'f2',
          ruleId: 'sec/hardcoded-token',
          domain: 'development',
          title: 'Hardcoded token',
          description: 'Found token',
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: ['ev1'],
          remediation: 'Move to env',
          verificationCriteria: ['Rotate key'],
        },
      ],
      evMap
    );

    expect(consolidated).toHaveLength(1);
    expect(consolidated[0].severity).toBe('critical');
    expect(consolidated[0].blocker).toBe(true);
    expect(consolidated[0].evidenceIds).toEqual(['ev2', 'ev1']);
    expect(consolidated[0].verificationCriteria).toHaveLength(2);
  });

  it('parses external SARIF 2.1.0 and maps exit codes accurately', () => {
    const externalSarif = {
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: 'gitleaks',
              version: '8.18.0',
              rules: [
                {
                  id: 'generic-api-key',
                  shortDescription: { text: 'Generic API Key' },
                  help: { text: 'Revoke credential and use secret manager.' },
                },
              ],
            },
          },
          invocations: [{ executionSuccessful: true }],
          results: [
            {
              ruleId: 'generic-api-key',
              level: 'error',
              message: { text: 'Detected API key literal' },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: 'src/config.ts' },
                    region: { startLine: 14 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };

    const parsed = parseSarifToAuditData(externalSarif);
    expect(parsed.toolName).toBe('gitleaks');
    expect(parsed.executionSuccessful).toBe(true);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0].blocker).toBe(true);
    expect(parsed.evidence[0].locator).toBe('src/config.ts:14');

    expect(exitCodeForVerdict('ready')).toBe(0);
    expect(exitCodeForVerdict('blocked')).toBe(1);
    expect(exitCodeForVerdict('unverified')).toBe(4);
    expect(
      exitCodeForVerdict('needs_work', {
        policy: 'strict',
        findings: [
          {
            id: 'f1',
            ruleId: 'r1',
            domain: 'development',
            title: 'Medium issue',
            description: 'desc',
            severity: 'medium',
            confidence: 'high',
            blocker: false,
            evidenceIds: ['e1'],
            remediation: 'fix',
            verificationCriteria: [],
          },
        ],
      })
    ).toBe(1);
  });
});


