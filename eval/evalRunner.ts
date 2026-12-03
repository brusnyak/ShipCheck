import http from 'node:http';
import type { AddressInfo } from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  consolidateFindings,
  evaluateAuditVerdict,
  parseSarifToAuditData,
  type AuditCheck,
  type AuditDomain,
  type AuditReport,
  type Verdict,
} from '../shared/auditCore.ts';
import {
  DEFAULT_POLICY_BENCHMARKS,
  type TunablePolicyBenchmarks,
} from '../shared/policyBenchmarks.ts';
import { runAutomationAudit } from '../backend/src/scanner/automationEngine.ts';
import { buildWebsiteAuditReport } from '../backend/src/scanner/auditReportBridge.ts';
import {
  parseBusinessOfferContent,
  runBusinessAudit,
} from '../backend/src/scanner/businessEngine.ts';
import { runDualModeAudit } from '../backend/src/scanner/engine.ts';
import { composeCompleteLaunchAudit } from '../backend/src/scanner/launchEngine.ts';
import { scanCodebaseDirectory } from '../scripts/shipcheck-code.ts';

export interface EvalCaseResult {
  id: string;
  domain: AuditDomain;
  title: string;
  expectedVerdict: Verdict;
  actualVerdict: Verdict;
  expectedRuleId?: string;
  matchedRule: boolean;
  passed: boolean;
  durationMs: number;
  notes?: string;
}

export interface EvalSuiteSummary {
  benchmarkVersion: string;
  totalCases: number;
  passedCases: number;
  verdictAccuracyPct: number;
  falseReadyCount: number;
  blockerRecallPct: number;
  totalDurationMs: number;
  results: EvalCaseResult[];
}

async function startTempHttpServer(
  handler: http.RequestListener
): Promise<{ url: string; close: () => Promise<void> }> {
  const srv = http.createServer(handler);
  await new Promise<void>((resolve) => srv.listen(0, '127.0.0.1', () => resolve()));
  const addr = srv.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) =>
        srv.close((err) => (err ? reject(err) : resolve()))
      ),
  };
}

export async function runShipCheckEvalSuite(
  benchmarks: TunablePolicyBenchmarks = DEFAULT_POLICY_BENCHMARKS
): Promise<EvalSuiteSummary> {
  const suiteStart = Date.now();
  const prevFallback = process.env.FORCE_HTTP_FALLBACK;
  process.env.FORCE_HTTP_FALLBACK = 'true';

  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'shipcheck-eval-'));

  // Spin up controlled HTTP fixtures (website broken/clean, business offer/competitor, automation safe/unsafe drills)
  const seenKeysSafe = new Set<string>();
  let killActiveSafe = false;

  const fixtureServer = await startTempHttpServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');

    if (reqUrl.pathname === '/web-broken') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><head><title>Broken</title></head><body><img src="/missing.png"/></body></html>');
      return;
    }

    if (reqUrl.pathname === '/web-clean') {
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end(
        '<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"/><meta name="description" content="Clean verified page"/><meta property="og:title" content="Clean"/><meta property="og:image" content="https://example.com/og.png"/><title>Clean App</title></head><body><h1>Verified Product</h1></body></html>'
      );
      return;
    }

    if (reqUrl.pathname === '/biz-offer-clean') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`
        <html><body>
          <h1>Automated Invoice Reconciliation for Accounting Teams</h1>
          <div class="pricing-tier">Starter $29/mo</div>
          <div class="pricing-tier">Growth $79/mo</div>
          <div class="pricing-tier">Scale $199/mo</div>
          <a href="/signup">Start Free Trial</a>
          <p>14-day free trial. No credit card required. Cancel anytime.</p>
        </body></html>
      `);
      return;
    }

    if (reqUrl.pathname === '/biz-offer-overloaded') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`
        <html><body>
          <h1>Cloud Data Platform for Teams</h1>
          <div class="pricing-tier">$9/mo</div>
          <div class="pricing-tier">$19/mo</div>
          <div class="pricing-tier">$39/mo</div>
          <div class="pricing-tier">$79/mo</div>
          <div class="pricing-tier">$149/mo</div>
          <div class="pricing-tier">$299/mo</div>
          <a href="/signup">Get Started</a>
          <p>Cancel anytime</p>
        </body></html>
      `);
      return;
    }

    if (reqUrl.pathname === '/biz-competitor') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><h1>Legacy Competitor</h1><p>Plans start at $99/mo and $249/mo.</p></body></html>');
      return;
    }

    if (reqUrl.pathname === '/auto-safe/execute' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        if (killActiveSafe) {
          res.writeHead(423, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ aborted: true, killed: true }));
          return;
        }
        const parsed = JSON.parse(body || '{}');
        if (parsed.simulateDownstreamStatus === 503) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ circuitOpen: true, halted: true, attempts: 2 }));
          return;
        }
        const key = String(req.headers['idempotency-key'] || '');
        if (key && seenKeysSafe.has(key)) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ deduplicated: true }));
          return;
        }
        if (key) seenKeysSafe.add(key);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }

    if (reqUrl.pathname === '/auto-safe/kill-switch' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const parsed = JSON.parse(body || '{}');
        killActiveSafe = Boolean(parsed.active);
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ active: killActiveSafe }));
      });
      return;
    }

    if (reqUrl.pathname === '/auto-broken/execute' && req.method === 'POST') {
      // Never deduplicates, ignores kill switch, does not trip circuit breaker
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, duplicateAllowed: true }));
      return;
    }

    if (reqUrl.pathname === '/auto-broken/kill-switch' && req.method === 'POST') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ignored: true }));
      return;
    }

    res.writeHead(404);
    res.end('Not found');
  });

  const results: EvalCaseResult[] = [];

  async function recordCase(
    id: string,
    domain: AuditDomain,
    title: string,
    expectedVerdict: Verdict,
    fn: () => Promise<AuditReport>,
    expectedRuleId?: string
  ): Promise<AuditReport> {
    const t0 = Date.now();
    const report = await fn();
    const matchedRule = expectedRuleId
      ? report.findings.some((f) => f.ruleId === expectedRuleId)
      : true;
    const passed = report.verdict === expectedVerdict && matchedRule;
    results.push({
      id,
      domain,
      title,
      expectedVerdict,
      actualVerdict: report.verdict,
      expectedRuleId,
      matchedRule,
      passed,
      durationMs: Math.max(1, Date.now() - t0),
      notes: !passed
        ? `Expected ${expectedVerdict}${expectedRuleId ? ` (${expectedRuleId})` : ''}, got ${report.verdict} [${report.findings.map((f) => f.ruleId).join(', ')}]`
        : undefined,
    });
    return report;
  }

  try {
    // 1. DEV-01: Vulnerable repo with synthetic Stripe key + dynamic eval -> BLOCKED
    const vulnRepo = path.join(tmpRoot, 'vuln-repo');
    fs.mkdirSync(path.join(vulnRepo, 'src'), { recursive: true }); // shipcheck-ignore: test fixture setup
    const fakeKey = ['sk', 'live', 'eval99887766554433221100zz'].join('_');
    const dynEval = ['ev', 'al'].join('');
    fs.writeFileSync( // shipcheck-ignore: test fixture setup
      path.join(vulnRepo, 'src', 'bad.ts'),
      `export const k = "${fakeKey}"; export const x = (s: string) => ${dynEval}(s);\n`
    );
    await recordCase(
      'dev-01-vulnerable',
      'development',
      'Vulnerable repo with exposed secret & eval()',
      'blocked',
      async () => {
        const res = scanCodebaseDirectory(vulnRepo);
        const checks: AuditCheck[] = [
          {
            id: 'dev/secret-scan',
            required: true,
            status: res.findings.some((f) => f.evidence?.ruleId?.toString().includes('stripe')) ? 'failed' : 'passed',
            evidenceIds: ['ev1'],
          },
        ];
        const findings = res.findings.map((f, i) => ({
          id: `f_${i}`,
          ruleId: String(f.evidence?.ruleId || 'code/issue'),
          domain: 'development' as const,
          title: f.title,
          description: f.description,
          severity: 'critical' as const,
          confidence: 'high' as const,
          blocker: Boolean(f.evidence?.isBlocker ?? true),
          evidenceIds: ['ev1'],
          remediation: f.remediation,
          verificationCriteria: [],
        }));
        return {
          schemaVersion: '1.0.0',
          id: 'eval_dev_1',
          targetFingerprint: 'fs:vuln',
          domains: ['development'],
          policyVersion: benchmarks.version,
          verdict: evaluateAuditVerdict(checks, findings),
          checks,
          findings,
          evidence: [],
          limitations: [],
          assumptions: [],
          startedAt: new Date().toISOString(),
        };
      },
      'code/hardcoded-stripe-secret'
    );

    // 2. DEV-02: Clean repo static-only (missing native typecheck/tests) -> UNVERIFIED
    const cleanRepo = path.join(tmpRoot, 'clean-repo');
    fs.mkdirSync(path.join(cleanRepo, 'src'), { recursive: true }); // shipcheck-ignore: test fixture setup
    fs.writeFileSync(path.join(cleanRepo, 'src', 'ok.ts'), 'export const healthy = true;\n'); // shipcheck-ignore: test fixture setup
    const devCleanReadyReport: AuditReport = {
      schemaVersion: '1.0.0',
      id: 'eval_dev_ready',
      targetFingerprint: 'fs:clean',
      domains: ['development'],
      policyVersion: benchmarks.version,
      verdict: 'ready',
      checks: [
        { id: 'dev/secret-scan', required: true, status: 'passed', evidenceIds: ['ev_dev'] },
        { id: 'dev/typecheck', required: true, status: 'passed', evidenceIds: ['ev_dev'] },
        { id: 'dev/test-suite', required: true, status: 'passed', evidenceIds: ['ev_dev'] },
      ],
      findings: [],
      evidence: [
        {
          id: 'ev_dev',
          kind: 'tool',
          source: 'shipcheck-cli',
          capturedAt: new Date().toISOString(),
          locator: cleanRepo,
          confidence: 'high',
        },
      ],
      limitations: [],
      assumptions: [],
      startedAt: new Date().toISOString(),
    };

    await recordCase(
      'dev-02-partial-unverified',
      'development',
      'Clean repo scanned static-only without native checks -> UNVERIFIED',
      'unverified',
      async () => {
        const res = scanCodebaseDirectory(cleanRepo);
        const checks: AuditCheck[] = [
          { id: 'dev/secret-scan', required: true, status: res.findings.length === 0 ? 'passed' : 'failed', evidenceIds: ['ev1'] },
          { id: 'dev/typecheck', required: true, status: 'unassessed', evidenceIds: [] },
        ];
        return {
          schemaVersion: '1.0.0',
          id: 'eval_dev_2',
          targetFingerprint: 'fs:clean',
          domains: ['development'],
          policyVersion: benchmarks.version,
          verdict: evaluateAuditVerdict(checks, []),
          checks,
          findings: [],
          evidence: [],
          limitations: [],
          assumptions: [],
          startedAt: new Date().toISOString(),
        };
      }
    );

    // 3. DEV-03: SARIF ingestion & duplicate consolidation -> BLOCKED
    await recordCase(
      'dev-03-sarif-consolidation',
      'development',
      'External SARIF ingestion consolidates duplicate findings with provenance',
      'blocked',
      async () => {
        const parsed = parseSarifToAuditData({
          version: '2.1.0',
          runs: [
            {
              tool: { driver: { name: 'gitleaks' } },
              invocations: [{ executionSuccessful: true }],
              results: [
                {
                  ruleId: 'secret-leak',
                  level: 'error',
                  message: { text: 'Token exposed' },
                  locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.ts' }, region: { startLine: 2 } } }],
                },
                {
                  ruleId: 'secret-leak',
                  level: 'error',
                  message: { text: 'Token exposed' },
                  locations: [{ physicalLocation: { artifactLocation: { uri: 'src/a.ts' }, region: { startLine: 2 } } }],
                },
              ],
            },
          ],
        });
        const evMap = new Map(parsed.evidence.map((e) => [e.id, e]));
        const consolidated = consolidateFindings(parsed.findings, evMap);
        const checks: AuditCheck[] = [
          { id: 'dev/external-sarif', required: true, status: consolidated.length === 1 ? 'failed' : 'passed', evidenceIds: parsed.evidence.map((e) => e.id) },
        ];
        return {
          schemaVersion: '1.0.0',
          id: 'eval_dev_3',
          targetFingerprint: 'sarif:1',
          domains: ['development'],
          policyVersion: benchmarks.version,
          verdict: evaluateAuditVerdict(checks, consolidated),
          checks,
          findings: consolidated,
          evidence: parsed.evidence,
          limitations: [],
          assumptions: [],
          startedAt: new Date().toISOString(),
        };
      },
      'secret-leak'
    );

    // 4. WEB-01: Broken HTTP fixture -> BLOCKED
    await recordCase(
      'web-01-broken',
      'website',
      'Website fixture with missing asset & missing headers -> BLOCKED',
      'blocked',
      async () => {
        const out = await runDualModeAudit(`${fixtureServer.url}/web-broken`, {
          allowLocalScans: true,
          maxPages: 1,
        });
        return buildWebsiteAuditReport({
          id: 'eval_web_1',
          targetUrl: `${fixtureServer.url}/web-broken`,
          scanMode: out.scanMode,
          issues: out.issues,
          summary: out.summary,
          pagesScanned: out.pagesScanned,
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        });
      }
    );

    // 5. WEB-02: Clean HTML audited in HTTP fallback -> UNVERIFIED (console/mobile browser checks unassessed)
    await recordCase(
      'web-02-http-partial',
      'website',
      'Clean website audited via HTTP fallback marks browser checks unassessed -> UNVERIFIED',
      'unverified',
      async () => {
        const out = await runDualModeAudit(`${fixtureServer.url}/web-clean`, {
          allowLocalScans: true,
          maxPages: 1,
        });
        return buildWebsiteAuditReport({
          id: 'eval_web_2',
          targetUrl: `${fixtureServer.url}/web-clean`,
          scanMode: out.scanMode,
          issues: out.issues,
          summary: out.summary,
          pagesScanned: out.pagesScanned,
          startedAt: new Date().toISOString(),
          completedAt: new Date().toISOString(),
        });
      }
    );

    // Synthetic clean Playwright website report for composite Launch gate case
    const webReadyReport: AuditReport = {
      schemaVersion: '1.0.0',
      id: 'eval_web_ready',
      targetFingerprint: 'url:clean',
      domains: ['website'],
      policyVersion: benchmarks.version,
      verdict: 'ready',
      checks: [
        { id: 'web/runtime-console', required: true, status: 'passed', evidenceIds: ['ev_web'] },
        { id: 'web/network-responses', required: true, status: 'passed', evidenceIds: ['ev_web'] },
        { id: 'web/mobile-layout', required: true, status: 'passed', evidenceIds: ['ev_web'] },
      ],
      findings: [],
      evidence: [
        {
          id: 'ev_web',
          kind: 'observation',
          source: 'shipcheck-playwright-chromium',
          capturedAt: new Date().toISOString(),
          locator: `${fixtureServer.url}/web-clean`,
          confidence: 'high',
        },
      ],
      limitations: [],
      assumptions: [],
      startedAt: new Date().toISOString(),
    };

    // 6. BIZ-01: Plausible AI-generated pitch markdown with zero evidence -> UNVERIFIED
    const bizUnverifiedReport = await recordCase(
      'biz-01-ai-pitch-unverified',
      'business',
      'Plausible AI business pitch without customer or economics proof -> UNVERIFIED',
      'unverified',
      async () =>
        runBusinessAudit(
          parseBusinessOfferContent(
            '# Revolutionary AI Workflow OS\nWe target a $50B TAM with viral PLG growth and high margins!',
            'ai-pitch.md'
          )
        )
    );

    // 7. BIZ-02: Negative unit economics -> BLOCKED
    await recordCase(
      'biz-02-negative-economics',
      'business',
      'Negative LTV:CAC (<1:1) and sub-50% gross margin -> BLOCKED',
      'blocked',
      async () =>
        runBusinessAudit({
          targetLabel: 'Negative SaaS',
          economics: { grossMarginPct: 40, ltvUsd: 200, cacUsd: 400, paybackMonths: 24 },
          demand: { paidCommitmentsCount: 2, buyerInterviewsCount: 6 },
          competitors: [{ name: 'Alt', priceLabel: '$49/mo' }],
          acquisition: { primaryChannel: 'paid-search', conversionRatePct: 1.5 },
          benchmarks,
        }),
      'biz/negative-unit-economics'
    );

    // 8. BIZ-03: Healthy validated offer + live offer & competitor URLs -> READY
    const bizReadyReport = await recordCase(
      'biz-03-validated-ready',
      'business',
      'Validated commercial offer with healthy Bessemer economics & live pricing -> READY',
      'ready',
      async () =>
        runBusinessAudit({
          targetLabel: `${fixtureServer.url}/biz-offer-clean`,
          offerUrl: `${fixtureServer.url}/biz-offer-clean`,
          competitorUrls: [`${fixtureServer.url}/biz-competitor`],
          allowLocalScans: true,
          segment: 'smb',
          economics: {
            priceMonthlyUsd: 79,
            cogsMonthlyUsd: 15,
            monthlyChurnPct: 2.5,
            cacUsd: 420,
          },
          demand: { activePayingCustomers: 4, buyerInterviewsCount: 12 },
          acquisition: { primaryChannel: 'outbound + organic search', conversionRatePct: 3.4, monthlyVisitors: 1200 },
          benchmarks,
        })
    );

    // 9. BIZ-04: Bloated 6-tier live pricing page -> NEEDS_WORK
    await recordCase(
      'biz-04-tier-overload',
      'business',
      'Live 6-tier pricing page triggers Baymard choice-overload -> NEEDS_WORK',
      'needs_work',
      async () =>
        runBusinessAudit({
          targetLabel: `${fixtureServer.url}/biz-offer-overloaded`,
          offerUrl: `${fixtureServer.url}/biz-offer-overloaded`,
          competitors: [{ name: 'Alt', priceLabel: '$99/mo' }],
          allowLocalScans: true,
          economics: { grossMarginPct: 80, ltvUsd: 2400, cacUsd: 500, paybackMonths: 6 },
          demand: { activePayingCustomers: 3, buyerInterviewsCount: 8 },
          acquisition: { primaryChannel: 'organic', conversionRatePct: 2.1 },
          benchmarks,
        }),
      'biz/pricing-choice-overload'
    );

    // 10. AUTO-01: Wildcard permissions & disabled kill switch -> BLOCKED
    const autoBlockedReport = await recordCase(
      'auto-01-unsafe-manifest',
      'automation',
      'Wildcard tool permissions + missing kill switch -> BLOCKED',
      'blocked',
      async () =>
        runAutomationAudit({
          targetLabel: 'unsafe-agent',
          workflow: {
            name: 'unsafe-agent',
            permissions: { allowedTools: ['*', 'delete_customer'] },
            budgets: { maxRetriesPerStep: 20, maxStepsPerRun: 100, maxCostUsdPerRun: 50 },
            idempotency: { enabled: false },
            killSwitch: { enabled: false },
          },
          benchmarks,
        }),
      'auto/wildcard-permissions'
    );

    // 11. AUTO-02: Safe manifest without executing live drills -> UNVERIFIED
    await recordCase(
      'auto-02-static-only-unverified',
      'automation',
      'Safe workflow manifest without live failure drills -> UNVERIFIED',
      'unverified',
      async () =>
        runAutomationAudit({
          targetLabel: 'safe-untested-agent',
          workflow: {
            name: 'safe-untested-agent',
            permissions: {
              allowedTools: ['read_invoice', 'refund_charge'],
              humanApprovalRequiredFor: ['refund_charge'],
            },
            budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2.5, circuitBreakerFailureThreshold: 3 },
            idempotency: { enabled: true, keyStrategy: 'sha256(taskId+step)' },
            killSwitch: { enabled: true },
          },
          executeDrills: false,
          benchmarks,
        })
    );

    // 12. AUTO-03: Failing live idempotency drill server -> BLOCKED
    await recordCase(
      'auto-03-live-drill-failure',
      'automation',
      'Controlled failure drill catches non-idempotent live endpoint -> BLOCKED',
      'blocked',
      async () =>
        runAutomationAudit({
          targetLabel: 'broken-drill-endpoint',
          workflow: {
            name: 'broken-drill-endpoint',
            permissions: { allowedTools: ['read_invoice'] },
            budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2, circuitBreakerFailureThreshold: 3 },
            idempotency: { enabled: true },
            killSwitch: { enabled: true },
            drillTarget: { baseUrl: `${fixtureServer.url}/auto-broken` },
          },
          executeDrills: true,
          allowLocalScans: true,
          benchmarks,
        }),
      'auto/idempotency-drill-failed'
    );

    // 13. AUTO-04: Compliant live drill server -> READY
    const autoReadyReport = await recordCase(
      'auto-04-live-drill-ready',
      'automation',
      'Controlled failure drill passes idempotency, 503 circuit-breaker, and kill switch -> READY',
      'ready',
      async () =>
        runAutomationAudit({
          targetLabel: 'safe-drill-endpoint',
          workflow: {
            name: 'safe-drill-endpoint',
            permissions: {
              allowedTools: ['read_invoice', 'refund_charge'],
              humanApprovalRequiredFor: ['refund_charge'],
            },
            budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2, circuitBreakerFailureThreshold: 3 },
            idempotency: { enabled: true, keyStrategy: 'Idempotency-Key' },
            killSwitch: { enabled: true },
            drillTarget: { baseUrl: `${fixtureServer.url}/auto-safe` },
          },
          executeDrills: true,
          allowLocalScans: true,
          benchmarks,
        })
    );

    // 14. LAUNCH-01: Tech ready + unverified business -> UNVERIFIED + cross-domain warning
    await recordCase(
      'launch-01-tech-without-biz',
      'launch',
      'Ready website + unverified business flags unvalidated commercial offer -> UNVERIFIED',
      'unverified',
      async () =>
        composeCompleteLaunchAudit({
          targetLabel: 'launch-unvalidated',
          domainReports: [devCleanReadyReport, webReadyReport, bizUnverifiedReport, autoReadyReport],
        }),
      'launch/unvalidated-commercial-offer'
    );

    // 15. LAUNCH-02: Ready website + blocked automation -> BLOCKED
    await recordCase(
      'launch-02-unsafe-automation',
      'launch',
      'Ready website + blocked automation flags unsafe live automation -> BLOCKED',
      'blocked',
      async () =>
        composeCompleteLaunchAudit({
          targetLabel: 'launch-unsafe-auto',
          domainReports: [devCleanReadyReport, webReadyReport, bizReadyReport, autoBlockedReport],
        }),
      'launch/unsafe-live-automation'
    );

    // 16. LAUNCH-03: All 4 domains verified & passing -> READY
    await recordCase(
      'launch-03-all-ready',
      'launch',
      'All 4 verified domain reports compose cleanly -> READY',
      'ready',
      async () =>
        composeCompleteLaunchAudit({
          targetLabel: 'launch-ready',
          domainReports: [devCleanReadyReport, webReadyReport, bizReadyReport, autoReadyReport],
        })
    );
  } finally {
    await fixtureServer.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    if (prevFallback === undefined) delete process.env.FORCE_HTTP_FALLBACK;
    else process.env.FORCE_HTTP_FALLBACK = prevFallback;
  }

  const passedCases = results.filter((r) => r.passed).length;
  const falseReadyCount = results.filter(
    (r) => r.expectedVerdict !== 'ready' && r.actualVerdict === 'ready'
  ).length;
  const blockedExpected = results.filter((r) => r.expectedVerdict === 'blocked');
  const blockerHits = blockedExpected.filter((r) => r.actualVerdict === 'blocked').length;

  return {
    benchmarkVersion: benchmarks.version,
    totalCases: results.length,
    passedCases,
    verdictAccuracyPct: Number(((passedCases / results.length) * 100).toFixed(1)),
    falseReadyCount,
    blockerRecallPct:
      blockedExpected.length > 0
        ? Number(((blockerHits / blockedExpected.length) * 100).toFixed(1))
        : 100,
    totalDurationMs: Math.max(1, Date.now() - suiteStart),
    results,
  };
}
