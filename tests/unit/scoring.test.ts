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

describe('calculateScore()', () => {
  it('returns 100, Grade A, and READY verdict when zero issues exist', () => {
    const result = calculateScore([], ['HTTPS verified', 'Zero console errors', 'HTTPS verified']);
    expect(result.score).toBe(100);
    expect(result.grade).toBe('A');
    expect(result.summary.verdict).toBe('READY');
    expect(result.summary.blockerCount).toBe(0);
    expect(result.summary.passedChecks).toEqual(['HTTPS verified', 'Zero console errors']);
    expect(result.summary.assessmentCoverage).toEqual({
      assessedCategories: 6,
      totalCategories: 6,
      unassessedCategories: [],
    });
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
    expect(result.summary.assessmentCoverage?.assessedCategories).toBe(5);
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

