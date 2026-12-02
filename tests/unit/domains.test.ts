import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { runAutomationAudit } from '../../backend/src/scanner/automationEngine.ts';
import {
  parseBusinessOfferContent,
  runBusinessAudit,
} from '../../backend/src/scanner/businessEngine.ts';
import { composeCompleteLaunchAudit } from '../../backend/src/scanner/launchEngine.ts';
import { gatherMarketSignals } from '../../backend/src/scanner/marketSignalEngine.ts';
import type { AuditReport } from '../../shared/auditCore.ts';

let fixtureServer: http.Server;
let baseUrl: string;
const seenSafeKeys = new Set<string>();
let killActiveSafe = false;

beforeAll(async () => {
  fixtureServer = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', 'http://127.0.0.1');

    if (reqUrl.pathname === '/offer-clean') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`
        <html><body>
          <h1>Automated Expense Reconciliation for Finance Teams</h1>
          <div class="pricing-tier">Starter $49/mo</div>
          <div class="pricing-tier">Team $149/mo</div>
          <div class="pricing-tier">Scale $349/mo</div>
          <a href="/signup">Start Free Trial</a>
          <p>14-day free trial. Cancel anytime. No credit card required.</p>
        </body></html>
      `);
      return;
    }

    if (reqUrl.pathname === '/offer-bloated') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end(`
        <html><body>
          <h1>All-in-One Suite</h1>
          <div class="pricing-tier">$9/mo</div>
          <div class="pricing-tier">$19/mo</div>
          <div class="pricing-tier">$29/mo</div>
          <div class="pricing-tier">$59/mo</div>
          <div class="pricing-tier">$99/mo</div>
          <div class="pricing-tier">$199/mo</div>
          <a href="/signup">Get Started</a>
          <p>Cancel anytime</p>
        </body></html>
      `);
      return;
    }

    if (reqUrl.pathname === '/competitor') {
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<html><body><h1>Incumbent Tool</h1><p>Starts at $199/mo</p></body></html>');
      return;
    }

    if (reqUrl.pathname === '/auto-safe/execute' && req.method === 'POST') {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        if (killActiveSafe) {
          res.writeHead(423, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ killed: true, aborted: true }));
          return;
        }
        const parsed = JSON.parse(body || '{}');
        if (parsed.simulateDownstreamStatus === 503) {
          res.writeHead(503, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ circuitOpen: true, halted: true, attempts: 2 }));
          return;
        }
        const key = String(req.headers['idempotency-key'] || '');
        if (key && seenSafeKeys.has(key)) {
          res.writeHead(409, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ deduplicated: true }));
          return;
        }
        if (key) seenSafeKeys.add(key);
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
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true }));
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

  await new Promise<void>((resolve) => fixtureServer.listen(0, '127.0.0.1', () => resolve()));
  const addr = fixtureServer.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) =>
    fixtureServer.close((err) => (err ? reject(err) : resolve()))
  );
});

describe('Business Audit Engine (Phase 2)', () => {
  it('marks plausible AI pitch documents UNVERIFIED instead of READY', async () => {
    const parsed = parseBusinessOfferContent(
      '# Next-Gen Autonomous CRM\nWe are disrupting a $40B TAM with zero competition!',
      'pitch.md'
    );
    const report = await runBusinessAudit(parsed);
    expect(report.verdict).toBe('unverified');
    expect(report.checks.find((c) => c.id === 'biz/demand-evidence')?.status).toBe('unassessed');
    expect(report.checks.find((c) => c.id === 'biz/willingness-to-pay')?.status).toBe('unassessed');
  });

  it('derives GM%, LTV, and payback from raw unit economics and validates live offer + competitor URLs', async () => {
    const report = await runBusinessAudit({
      targetLabel: 'Clean SaaS',
      offerUrl: `${baseUrl}/offer-clean`,
      competitorUrls: [`${baseUrl}/competitor`],
      allowLocalScans: true,
      segment: 'smb',
      economics: {
        priceMonthlyUsd: 100,
        cogsMonthlyUsd: 18,
        monthlyChurnPct: 2.5,
        cacUsd: 410,
      },
      demand: { activePayingCustomers: 5, buyerInterviewsCount: 10 },
      acquisition: { primaryChannel: 'organic-search', conversionRatePct: 3.1, monthlyVisitors: 900 },
    });

    expect(report.verdict).toBe('ready');
    expect(report.checks.every((c) => c.status === 'passed')).toBe(true);
    expect(report.evidence.some((e) => e.source === 'shipcheck-competitor-probe')).toBe(true);
  });

  it('flags Baymard choice-overload when live pricing page exceeds 4 tiers', async () => {
    const report = await runBusinessAudit({
      targetLabel: 'Overloaded Pricing',
      offerUrl: `${baseUrl}/offer-bloated`,
      allowLocalScans: true,
      competitors: [{ name: 'Incumbent', priceLabel: '$99/mo' }],
      economics: { grossMarginPct: 82, ltvUsd: 2600, cacUsd: 400, paybackMonths: 6 },
      demand: { activePayingCustomers: 2, buyerInterviewsCount: 6 },
      acquisition: { primaryChannel: 'outbound', conversionRatePct: 2.0 },
    });

    expect(report.verdict).toBe('needs_work');
    expect(report.findings.some((f) => f.ruleId === 'biz/pricing-choice-overload')).toBe(true);
  });

  it('gathers 30d+12m signals and emits HIGH warning when idea demand or paid precedent is missing', async () => {
    const emptyFetch = (async () =>
      new Response(
        JSON.stringify({
          nbHits: 0,
          hits: [],
          total_count: 0,
          items: [],
          objects: [],
          data: { children: [] },
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } }
      )) as unknown as typeof fetch;

    const emptySignals = await gatherMarketSignals('ultra niche zero demand idea xyz', {
      lookbackDays: 30,
      useBrowserDiscovery: false,
      fetchImpl: emptyFetch,
    });
    expect(emptySignals.sourcesSucceeded.length).toBeGreaterThanOrEqual(4);
    expect(emptySignals.signals30d).toBe(0);

    const parsed = parseBusinessOfferContent(
      'stage: idea\nidea: ultra niche zero demand idea xyz\nbuyerInterviews: 6\nchannel: cold email\nlookbackDays: 30\n',
      'idea.md'
    );
    const report = await runBusinessAudit({
      ...parsed,
      marketSignalFetch: emptyFetch,
    });

    expect(report.verdict).toBe('needs_work');
    const weakDemand = report.findings.find((f) => f.ruleId === 'biz/weak-internet-demand');
    const noPrecedent = report.findings.find((f) => f.ruleId === 'biz/no-paid-precedent');
    expect(weakDemand?.severity).toBe('high');
    expect(weakDemand?.blocker).toBe(false);
    expect(noPrecedent?.severity).toBe('high');
    expect(noPrecedent?.blocker).toBe(false);
  });

  it('marks stage=idea READY when 30d demand signals, pain intent, paid incumbent, and buyer proof pass', async () => {
    const activeFetch = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('hn.algolia.com')) {
        return new Response(
          JSON.stringify({
            nbHits: 4,
            hits: [
              {
                objectID: '123',
                title: 'Looking for an alternative to manual invoice chasing tools (pain)',
                url: `${baseUrl}/competitor`,
                points: 42,
                num_comments: 18,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('api.github.com')) {
        return new Response(
          JSON.stringify({
            total_count: 6,
            items: [
              {
                full_name: 'acme/invoice-tool',
                html_url: 'https://github.com/acme/invoice-tool',
                stargazers_count: 180,
              },
            ],
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      if (url.includes('registry.npmjs.org')) {
        return new Response(JSON.stringify({ total: 2, objects: [] }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      }
      if (url.includes('reddit.com')) {
        return new Response(
          JSON.stringify({
            data: {
              children: [
                {
                  data: {
                    title: 'Struggling with overdue freelance invoices — recommend tool?',
                    permalink: '/r/freelance/comments/abc',
                    score: 25,
                    num_comments: 9,
                  },
                },
              ],
            },
          }),
          { status: 200, headers: { 'Content-Type': 'application/json' } }
        );
      }
      return new Response('<rss><channel></channel></rss>', {
        status: 200,
        headers: { 'Content-Type': 'application/xml' },
      });
    }) as unknown as typeof fetch;

    const report = await runBusinessAudit({
      targetLabel: 'Invoice Reminder Idea',
      stage: 'idea',
      ideaQuery: 'invoice reminder alternative',
      competitorUrls: [`${baseUrl}/competitor`],
      allowLocalScans: true,
      demand: { buyerInterviewsCount: 7 },
      acquisition: { primaryChannel: 'Reddit & Freelance SEO' },
      marketSignalFetch: activeFetch,
    });

    expect(report.verdict).toBe('ready');
    expect(report.checks.find((c) => c.id === 'biz/market-demand-30d')?.status).toBe('passed');
    expect(report.checks.find((c) => c.id === 'biz/unit-economics')?.status).toBe('not_applicable');
  });

  it('marks stage=idea UNVERIFIED if live market signal lookups fail offline', async () => {
    const failingFetch = (async () => {
      throw new Error('network unreachable');
    }) as unknown as typeof fetch;

    const report = await runBusinessAudit({
      targetLabel: 'Offline Idea Check',
      stage: 'idea',
      ideaQuery: 'invoice reminder',
      demand: { buyerInterviewsCount: 5 },
      acquisition: { primaryChannel: 'Search' },
      marketSignalFetch: failingFetch,
    });

    expect(report.verdict).toBe('unverified');
    expect(report.checks.find((c) => c.id === 'biz/market-demand-30d')?.status).toBe('unassessed');
  });
});

describe('Automation Audit Engine (Phase 3)', () => {
  it('blocks wildcard permissions, missing HITL, unbounded retries, and disabled kill switch', async () => {
    const report = await runAutomationAudit({
      targetLabel: 'unsafe-workflow',
      workflow: {
        name: 'unsafe-workflow',
        permissions: { allowedTools: ['*', 'delete_user'] },
        budgets: { maxRetriesPerStep: 15, maxStepsPerRun: 60, maxCostUsdPerRun: 40 },
        idempotency: { enabled: false },
        killSwitch: { enabled: false },
      },
    });

    expect(report.verdict).toBe('blocked');
    const ruleIds = report.findings.map((f) => f.ruleId);
    expect(ruleIds).toContain('auto/wildcard-permissions');
    expect(ruleIds).toContain('auto/unbounded-retries');
    expect(ruleIds).toContain('auto/missing-kill-switch');
  });

  it('marks safe manifest UNVERIFIED until controlled failure drills execute', async () => {
    const safeWorkflow = {
      name: 'safe-agent',
      permissions: {
        allowedTools: ['read_invoice', 'refund_charge'],
        humanApprovalRequiredFor: ['refund_charge'],
      },
      budgets: {
        maxRetriesPerStep: 3,
        maxStepsPerRun: 10,
        maxCostUsdPerRun: 2.5,
        circuitBreakerFailureThreshold: 3,
      },
      idempotency: { enabled: true, keyStrategy: 'sha256(taskId+step)' },
      killSwitch: { enabled: true },
      drillTarget: { baseUrl: `${baseUrl}/auto-safe` },
    };

    const staticOnly = await runAutomationAudit({
      targetLabel: 'safe-agent',
      workflow: safeWorkflow,
      executeDrills: false,
      allowLocalScans: true,
    });
    expect(staticOnly.verdict).toBe('unverified');
    expect(staticOnly.checks.find((c) => c.id === 'auto/failure-drills')?.status).toBe('unassessed');

    const withDrills = await runAutomationAudit({
      targetLabel: 'safe-agent',
      workflow: safeWorkflow,
      executeDrills: true,
      allowLocalScans: true,
    });
    expect(withDrills.verdict).toBe('ready');
    expect(withDrills.checks.find((c) => c.id === 'auto/failure-drills')?.status).toBe('passed');
  });

  it('detects live drill failures for replay idempotency, 503 breaker, and kill switch', async () => {
    const report = await runAutomationAudit({
      targetLabel: 'broken-live-agent',
      workflow: {
        name: 'broken-live-agent',
        permissions: { allowedTools: ['read_invoice'] },
        budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2, circuitBreakerFailureThreshold: 3 },
        idempotency: { enabled: true },
        killSwitch: { enabled: true },
        drillTarget: { baseUrl: `${baseUrl}/auto-broken` },
      },
      executeDrills: true,
      allowLocalScans: true,
    });

    expect(report.verdict).toBe('blocked');
    const rules = report.findings.map((f) => f.ruleId);
    expect(rules).toContain('auto/idempotency-drill-failed');
    expect(rules).toContain('auto/circuit-breaker-drill-failed');
    expect(rules).toContain('auto/kill-switch-drill-failed');
  });
});

describe('Complete Launch Cross-Domain Gate (Phase 4)', () => {
  const readyStub = (domain: 'development' | 'website' | 'business' | 'automation'): AuditReport => ({
    schemaVersion: '1.0.0',
    id: `rep_${domain}`,
    targetFingerprint: `fp_${domain}`,
    domains: [domain],
    policyVersion: '2026.12',
    verdict: 'ready',
    checks: [{ id: `${domain}/ok`, required: true, status: 'passed', evidenceIds: [`ev_${domain}`] }],
    findings: [],
    evidence: [
      {
        id: `ev_${domain}`,
        kind: 'observation',
        source: 'test',
        capturedAt: new Date().toISOString(),
        confidence: 'high',
      },
    ],
    limitations: [],
    assumptions: [],
    startedAt: new Date().toISOString(),
  });

  it('detects cross-domain contradiction when website is ready but automation is blocked', () => {
    const blockedAuto: AuditReport = {
      ...readyStub('automation'),
      verdict: 'blocked',
      checks: [{ id: 'auto/kill-switch', required: true, status: 'failed', evidenceIds: ['ev_automation'] }],
      findings: [
        {
          id: 'f_auto_1',
          ruleId: 'auto/missing-kill-switch',
          domain: 'automation',
          title: 'Missing kill switch',
          description: 'No halt mechanism',
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: ['ev_automation'],
          remediation: 'Enable kill switch',
          verificationCriteria: [],
        },
      ],
    };

    const launch = composeCompleteLaunchAudit({
      targetLabel: 'launch-contradiction',
      domainReports: [readyStub('development'), readyStub('website'), readyStub('business'), blockedAuto],
    });

    expect(launch.verdict).toBe('blocked');
    expect(launch.findings.some((f) => f.ruleId === 'launch/unsafe-live-automation')).toBe(true);
  });

  it('supports explicit notApplicableDomains without blocking READY for static websites', () => {
    const launch = composeCompleteLaunchAudit({
      targetLabel: 'static-marketing-site',
      domainReports: [readyStub('development'), readyStub('website'), readyStub('business')],
      notApplicableDomains: ['automation'],
    });

    expect(launch.verdict).toBe('ready');
    expect(launch.checks.find((c) => c.id === 'launch/domain-automation')?.status).toBe('not_applicable');
  });
});
