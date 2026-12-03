import type { AddressInfo } from 'node:net';
import http from 'node:http';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { createApp } from '../../backend/src/app.ts';
import { store } from '../../backend/src/db/store.ts';

let server: http.Server;
let baseUrl: string;

beforeAll(async () => {
  process.env.NODE_ENV = 'test';
  process.env.ALLOW_LOCAL_SCANS = 'true';
  process.env.ENABLE_DEMO_FIXTURE = 'true';
  process.env.TEST_AUTH_BYPASS = 'true';
  process.env.FORCE_HTTP_FALLBACK = 'true';

  const app = createApp();
  server = http.createServer(app);
  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', () => resolve());
  });
  const addr = server.address() as AddressInfo;
  baseUrl = `http://127.0.0.1:${addr.port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
});

beforeEach(async () => {
  await store.clearForTesting();
});

describe('ShipCheck API integration tests', () => {
  it('GET /api/health returns service ok', async () => {
    const res = await request(server).get('/api/health');
    expect(res.status).toBe(200);
    expect(res.body.ok).toBe(true);
    expect(res.body.service).toBe('shipcheck');
  });

  it('POST /api/scans rejects cloud metadata and embedded credentials', async () => {
    const metaRes = await request(server)
      .post('/api/scans')
      .send({ url: 'http://169.254.169.254/latest/meta-data/' });
    expect(metaRes.status).toBe(400);
    expect(metaRes.body.error).toMatch(/blocked/i);

    const credRes = await request(server)
      .post('/api/scans')
      .send({ url: 'https://user:pass@example.com' });
    expect(credRes.status).toBe(400);
  });

  it('POST /api/scans audits /api/demo/broken-target and finds Critical issues', async () => {
    const createRes = await request(server)
      .post('/api/scans')
      .send({ url: `${baseUrl}/api/demo/broken-target`, isDemo: true });

    expect(createRes.status).toBe(202);
    expect(createRes.body.shareSlug).toBeTruthy();

    let scan: any = null;
    for (let i = 0; i < 30; i += 1) {
      const poll = await request(server).get(`/api/scans/${createRes.body.shareSlug}`);
      expect(poll.status).toBe(200);
      scan = poll.body.scan;
      if (scan.status === 'COMPLETED' || scan.status === 'FAILED') {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(scan).toBeTruthy();
    expect(scan.status).toBe('COMPLETED');
    expect(scan.score).toBeGreaterThanOrEqual(80);
    expect(scan.summary.verdict).toBe('NOT_READY');
    expect(scan.summary.categoryScores).toHaveLength(11);
    expect(scan.summary.criticalCount).toBeGreaterThanOrEqual(2);
    expect(scan.issues.some((i: any) => i.severity === 'CRITICAL')).toBe(true);

    const sarifPublic = await request(server).get(`/api/scans/${createRes.body.shareSlug}/sarif`);
    expect(sarifPublic.status).toBe(200);
    expect(sarifPublic.headers['content-type']).toMatch(/sarif\+json/i);
    expect(sarifPublic.body.version).toBe('2.1.0');
    expect(sarifPublic.body.runs[0].results.length).toBeGreaterThanOrEqual(2);
  });

  it('requires authentication for /api/projects and triggers scans via deploy webhook', async () => {
    const unauth = await request(server).get('/api/projects');
    expect(unauth.status).toBe(401);

    const createProj = await request(server)
      .post('/api/projects')
      .set('Authorization', 'Bearer test-uid:engineer_1')
      .send({
        name: 'Demo Service',
        targetUrl: `${baseUrl}/api/demo/broken-target`,
      });

    expect(createProj.status).toBe(201);
    const project = createProj.body.project;
    expect(project.webhookToken).toMatch(/^sc_wh_/);

    const webhookRes = await request(server)
      .post(`/api/webhooks/deploy/${project.webhookToken}`)
      .send({});

    expect(webhookRes.status).toBe(202);
    expect(webhookRes.body.shareSlug).toBeTruthy();

    const listProj = await request(server)
      .get('/api/projects')
      .set('Authorization', 'Bearer test-uid:engineer_1');

    expect(listProj.status).toBe(200);
    expect(listProj.body.projects).toHaveLength(1);
    expect(listProj.body.projects[0].recentScans.length).toBeGreaterThanOrEqual(1);
  });

  it('POST /api/mcp exposes MCP tools and executes shipcheck_audit_url', async () => {
    const listRes = await request(server)
      .post('/api/mcp')
      .send({ jsonrpc: '2.0', id: 1, method: 'tools/list' });

    expect(listRes.status).toBe(200);
    expect(listRes.body.result.tools.map((t: any) => t.name)).toContain('shipcheck_audit_url');

    const callRes = await request(server)
      .post('/api/mcp')
      .send({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/call',
        params: {
          name: 'shipcheck_audit_url',
          arguments: { url: `${baseUrl}/api/demo/broken-target` },
        },
      });

    expect(callRes.status).toBe(200);
    const payload = JSON.parse(callRes.body.result.content[0].text);
    expect(payload.status).toBe('COMPLETED');
    expect(['B', 'D', 'F']).toContain(payload.grade);
    expect(payload.summary.verdict).toBe('NOT_READY');
    expect(payload.summary.criticalCount).toBeGreaterThanOrEqual(2);
  });

  it('GET /api/setup returns single-command installer for Claude, OMP, Pi, Cursor, and Codex', async () => {
    const res = await request(server).get('/api/setup');
    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toMatch(/shellscript|text\/x-shellscript/i);
    expect(res.text).toContain('/api/mcp');
    expect(res.text).toContain('/SKILL.md');
    expect(res.text).toContain('.omp/agent');
    expect(res.text).toContain('.pi/agent');
    expect(res.text).toContain('claude mcp add');
  });

  it('enforces AUDIT vs PRO plan quotas, private scan access control, and signed Stripe webhook upgrades', async () => {
    const plansRes = await request(server).get('/api/billing/plans');
    expect(plansRes.status).toBe(200);
    expect(plansRes.body.plans.map((p: any) => p.tier)).toEqual(['AUDIT', 'BASE', 'PRO']);

    // Free AUDIT user starts with 1 project limit
    const freeAuth = 'Bearer test-uid:trader_uid|email.trader4u@gmail.com';
    const meFree = await request(server).get('/api/me').set('Authorization', freeAuth);
    expect(meFree.status).toBe(200);
    expect(meFree.body.user.plan).toBe('AUDIT');

    const p1 = await request(server)
      .post('/api/projects')
      .set('Authorization', freeAuth)
      .send({ name: 'Free App 1', targetUrl: `${baseUrl}/api/demo/broken-target` });
    expect(p1.status).toBe(201);

    const p2 = await request(server)
      .post('/api/projects')
      .set('Authorization', freeAuth)
      .send({ name: 'Free App 2', targetUrl: `${baseUrl}/api/demo/broken-target` });
    expect(p2.status).toBe(403);
    expect(p2.body.code).toBe('PROJECT_LIMIT_REACHED');

    // Free user cannot create private reports
    const privAttempt = await request(server)
      .post('/api/scans')
      .set('Authorization', freeAuth)
      .send({ url: `${baseUrl}/api/demo/broken-target`, isPublic: false });
    expect(privAttempt.status).toBe(403);
    expect(privAttempt.body.code).toBe('PRIVATE_SCANS_UPGRADE_REQUIRED');

    // Upgrade via signed Stripe webhook
    const StripeMod = await import('stripe');
    const Stripe = StripeMod.default;
    process.env.STRIPE_SECRET_KEY = 'sk_test_mock_key_for_unit_tests';
    process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_secret_for_unit_tests';
    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

    const eventPayload = JSON.stringify({
      id: 'evt_test_upgrade_001',
      object: 'event',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_test_001',
          object: 'checkout.session',
          client_reference_id: 'trader_uid',
          customer: 'cus_live_test_001',
          subscription: null,
          metadata: {
            uid: 'trader_uid',
            targetTier: 'PRO',
          },
        },
      },
    });

    const badSigRes = await request(server)
      .post('/api/billing/webhook')
      .set('Content-Type', 'application/json')
      .set('stripe-signature', 't=123,v1=invalid')
      .send(eventPayload);
    expect(badSigRes.status).toBe(400);

    const validSig = stripe.webhooks.generateTestHeaderString({
      payload: eventPayload,
      secret: process.env.STRIPE_WEBHOOK_SECRET,
    });

    const webhookOk = await request(server)
      .post('/api/billing/webhook')
      .set('Content-Type', 'application/json')
      .set('stripe-signature', validSig)
      .send(eventPayload);
    expect(webhookOk.status).toBe(200);
    expect(webhookOk.body.received).toBe(true);

    // Duplicate event is ignored idempotently
    const webhookDup = await request(server)
      .post('/api/billing/webhook')
      .set('Content-Type', 'application/json')
      .set('stripe-signature', validSig)
      .send(eventPayload);
    expect(webhookDup.status).toBe(200);
    expect(webhookDup.body.duplicate).toBe(true);

    const mePro = await request(server).get('/api/me').set('Authorization', freeAuth);
    expect(mePro.status).toBe(200);
    expect(mePro.body.user.plan).toBe('PRO');
    expect(mePro.body.user.subscriptionStatus).toBe('ACTIVE');

    // Upgraded PRO user can now create a second project and private scan
    const p2After = await request(server)
      .post('/api/projects')
      .set('Authorization', freeAuth)
      .send({ name: 'Pro App 2', targetUrl: `${baseUrl}/api/demo/broken-target` });
    expect(p2After.status).toBe(201);

    const privScan = await request(server)
      .post('/api/scans')
      .set('Authorization', freeAuth)
      .send({ url: `${baseUrl}/api/demo/broken-target`, isPublic: false });
    expect(privScan.status).toBe(202);
    expect(privScan.body.isPublic).toBe(false);

    // Unauthenticated caller cannot view private report or SARIF export; owner can
    const unauthReport = await request(server).get(`/api/scans/${privScan.body.shareSlug}`);
    expect(unauthReport.status).toBe(403);

    const unauthSarif = await request(server).get(`/api/scans/${privScan.body.shareSlug}/sarif`);
    expect(unauthSarif.status).toBe(403);

    const ownerReport = await request(server)
      .get(`/api/scans/${privScan.body.shareSlug}`)
      .set('Authorization', freeAuth);
    expect(ownerReport.status).toBe(200);

    const ownerSarif = await request(server)
      .get(`/api/scans/${privScan.body.shareSlug}/sarif`)
      .set('Authorization', freeAuth);
    expect(ownerSarif.status).toBe(200);
    expect(ownerSarif.body.version).toBe('2.1.0');
  });

  it('exposes /api/audit-packs, /api/benchmarks, and unified AuditReport v1.0.0 across all 5 packs on /api/audits', async () => {
    const packsRes = await request(server).get('/api/audit-packs');
    expect(packsRes.status).toBe(200);
    expect(packsRes.body.packs).toHaveLength(5);
    const byId = Object.fromEntries(packsRes.body.packs.map((p: any) => [p.id, p]));
    expect(byId.development.status).toBe('available');
    expect(byId.website.status).toBe('available');
    expect(byId.business.status).toBe('available');
    expect(byId.automation.status).toBe('available');
    expect(byId.launch.status).toBe('available');

    const benchRes = await request(server).get('/api/benchmarks');
    expect(benchRes.status).toBe(200);
    expect(benchRes.body.benchmarks.business.grossMargin.blockerBelowPct).toBe(50);

    const devRemote = await request(server)
      .post('/api/audits')
      .send({ domain: 'development', target: '.' });
    expect(devRemote.status).toBe(400);
    expect(devRemote.body.code).toBe('CLI_REQUIRED_FOR_DEV_AUDIT');

    // Business Audit (Phase 2)
    const bizRes = await request(server)
      .post('/api/audits')
      .send({
        domain: 'business',
        target: 'negative-saas-offer',
        businessInput: {
          economics: { grossMarginPct: 38, ltvUsd: 150, cacUsd: 400, paybackMonths: 24 },
          demand: { activePayingCustomers: 1, buyerInterviewsCount: 5 },
          competitors: [{ name: 'Alt', priceLabel: '$49/mo' }],
          acquisition: { primaryChannel: 'paid-ads', conversionRatePct: 1.2 },
        },
      });
    expect(bizRes.status).toBe(202);
    expect(bizRes.body.domain).toBe('business');
    expect(bizRes.body.report.verdict).toBe('blocked');
    expect(bizRes.body.report.findings.some((f: any) => f.ruleId === 'biz/negative-unit-economics')).toBe(true);

    // Automation Audit (Phase 3) with live local drill server
    const drillSeen = new Set<string>();
    let drillKilled = false;
    const drillSrv = http.createServer((req, res) => {
      if (req.url === '/execute' && req.method === 'POST') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          if (drillKilled) {
            res.writeHead(423, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ killed: true }));
            return;
          }
          const payload = JSON.parse(body || '{}');
          if (payload.simulateDownstreamStatus === 503) {
            res.writeHead(503, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ circuitOpen: true, attempts: 2 }));
            return;
          }
          const key = String(req.headers['idempotency-key'] || '');
          if (key && drillSeen.has(key)) {
            res.writeHead(409, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ deduplicated: true }));
            return;
          }
          if (key) drillSeen.add(key);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true }));
        });
        return;
      }
      if (req.url === '/kill-switch' && req.method === 'POST') {
        let body = '';
        req.on('data', (c) => (body += c));
        req.on('end', () => {
          drillKilled = Boolean(JSON.parse(body || '{}').active);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ active: drillKilled }));
        });
        return;
      }
      res.writeHead(404);
      res.end();
    });
    await new Promise<void>((r) => drillSrv.listen(0, '127.0.0.1', () => r()));
    const drillPort = (drillSrv.address() as AddressInfo).port;

    try {
      const autoRes = await request(server)
        .post('/api/audits')
        .send({
          domain: 'automation',
          target: 'live-drill-agent',
          executeDrills: true,
          workflow: {
            name: 'live-drill-agent',
            permissions: {
              allowedTools: ['read_invoice', 'refund_charge'],
              humanApprovalRequiredFor: ['refund_charge'],
            },
            budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2.5, circuitBreakerFailureThreshold: 3 },
            idempotency: { enabled: true },
            killSwitch: { enabled: true },
            drillTarget: { baseUrl: `http://127.0.0.1:${drillPort}` },
          },
        });
      expect(autoRes.status).toBe(202);
      expect(autoRes.body.domain).toBe('automation');
      expect(autoRes.body.report.verdict).toBe('ready');
      expect(autoRes.body.report.checks.find((c: any) => c.id === 'auto/failure-drills')?.status).toBe('passed');
    } finally {
      await new Promise<void>((r) => drillSrv.close(() => r()));
    }

    // Complete Launch Audit (Phase 4)
    const launchRes = await request(server)
      .post('/api/audits')
      .send({
        domain: 'launch',
        target: `${baseUrl}/api/demo/broken-target`,
        businessInput: bizRes.body.report ? { demand: { paidCommitmentsCount: 0 } } : undefined,
        notApplicableDomains: ['development', 'automation'],
      });
    expect(launchRes.status).toBe(202);
    expect(launchRes.body.domain).toBe('launch');
    expect(launchRes.body.report.verdict).toBe('blocked');

    // Website Audit (Phase 1)
    const createRes = await request(server)
      .post('/api/audits')
      .send({ domain: 'website', target: `${baseUrl}/api/demo/broken-target`, isDemo: true });
    expect(createRes.status).toBe(202);
    expect(createRes.body.domain).toBe('website');

    let auditRes: any = null;
    for (let i = 0; i < 30; i += 1) {
      const poll = await request(server).get(`/api/audits/${createRes.body.shareSlug}`);
      expect(poll.status).toBe(200);
      auditRes = poll.body;
      if (auditRes.audit.status === 'COMPLETED' || auditRes.audit.status === 'FAILED') {
        break;
      }
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(auditRes.audit.status).toBe('COMPLETED');
    expect(auditRes.report).toBeTruthy();
    expect(auditRes.report.schemaVersion).toBe('1.0.0');
    expect(auditRes.report.verdict).toBe('blocked');
    expect(auditRes.report.checks.length).toBe(11);
    expect(auditRes.report.evidence.length).toBeGreaterThanOrEqual(2);
    expect(auditRes.report.limitations.length).toBeGreaterThanOrEqual(1);

    const reportEndpoint = await request(server).get(`/api/audits/${createRes.body.shareSlug}/report`);
    expect(reportEndpoint.status).toBe(200);
    expect(reportEndpoint.body.report.id).toBe(auditRes.audit.id);

    const recheckRes = await request(server).post(`/api/audits/${createRes.body.shareSlug}/recheck`);
    expect(recheckRes.status).toBe(202);
    expect(recheckRes.body.previousAuditId).toBe(auditRes.audit.id);
    expect(recheckRes.body.shareSlug).not.toBe(createRes.body.shareSlug);
  });

  it('enforces private ownership checks across /api/audits/:id endpoints', async () => {
    const proAuth = 'Bearer test-uid:pro_audit_owner|email.owner@shipcheck.dev';
    const meInit = await request(server).get('/api/me').set('Authorization', proAuth);
    expect(meInit.status).toBe(200);

    const StripeMod = await import('stripe');
    const Stripe = StripeMod.default;
    process.env.STRIPE_SECRET_KEY = 'sk_test_mock_key_for_unit_tests';
    process.env.STRIPE_WEBHOOK_SECRET = 'whsec_test_secret_for_unit_tests';
    const stripe = new Stripe(process.env.STRIPE_SECRET_KEY);

    const eventPayload = JSON.stringify({
      id: 'evt_test_pro_audit_001',
      object: 'event',
      type: 'checkout.session.completed',
      data: {
        object: {
          id: 'cs_test_audit_001',
          object: 'checkout.session',
          client_reference_id: 'pro_audit_owner',
          customer: 'cus_live_audit_001',
          subscription: null,
          metadata: { uid: 'pro_audit_owner', targetTier: 'PRO' },
        },
      },
    });
    const sig = stripe.webhooks.generateTestHeaderString({
      payload: eventPayload,
      secret: process.env.STRIPE_WEBHOOK_SECRET,
    });
    const webhookRes = await request(server)
      .post('/api/billing/webhook')
      .set('Content-Type', 'application/json')
      .set('stripe-signature', sig)
      .send(eventPayload);
    expect(webhookRes.status).toBe(200);

    const privAudit = await request(server)
      .post('/api/audits')
      .set('Authorization', proAuth)
      .send({ domain: 'website', target: `${baseUrl}/api/demo/broken-target`, isPublic: false });
    expect(privAudit.status).toBe(202);

    const otherAuth = 'Bearer test-uid:other_user|email.other@shipcheck.dev';
    const unauthGet = await request(server).get(`/api/audits/${privAudit.body.shareSlug}`);
    expect(unauthGet.status).toBe(403);

    const otherReport = await request(server)
      .get(`/api/audits/${privAudit.body.shareSlug}/report`)
      .set('Authorization', otherAuth);
    expect(otherReport.status).toBe(403);

    const otherRecheck = await request(server)
      .post(`/api/audits/${privAudit.body.shareSlug}/recheck`)
      .set('Authorization', otherAuth);
    expect(otherRecheck.status).toBe(403);

    const ownerGet = await request(server)
      .get(`/api/audits/${privAudit.body.shareSlug}`)
      .set('Authorization', proAuth);
    expect(ownerGet.status).toBe(200);
  });

  it('audits /api/demo/broken-media for broken video, audio, captions, and HLS streams + computes /diff', async () => {
    const createMedia = await request(server)
      .post('/api/scans')
      .send({ url: `${baseUrl}/api/demo/broken-media`, isDemo: true, probeMedia: true });
    expect(createMedia.status).toBe(202);

    let mediaScan: any = null;
    for (let i = 0; i < 30; i += 1) {
      const poll = await request(server).get(`/api/scans/${createMedia.body.shareSlug}`);
      mediaScan = poll.body.scan;
      if (mediaScan.status === 'COMPLETED' || mediaScan.status === 'FAILED') break;
      await new Promise((r) => setTimeout(r, 100));
    }

    expect(mediaScan.status).toBe('COMPLETED');
    expect(mediaScan.summary.mediaSummary).toBeTruthy();
    expect(mediaScan.summary.mediaSummary.videoCount).toBeGreaterThanOrEqual(1);
    expect(mediaScan.summary.mediaSummary.audioCount).toBeGreaterThanOrEqual(1);
    expect(mediaScan.summary.mediaSummary.streamCount).toBeGreaterThanOrEqual(1);
    expect(mediaScan.summary.mediaSummary.brokenCount).toBeGreaterThanOrEqual(2);
    expect(mediaScan.issues.some((i: any) => i.category === 'BROKEN_ASSET')).toBe(true);

    // Run a second scan of the same URL and verify /api/scans/:slug/diff finds the baseline
    const secondRun = await request(server)
      .post('/api/scans')
      .send({ url: `${baseUrl}/api/demo/broken-media`, isDemo: true });
    expect(secondRun.status).toBe(202);

    let secondScan: any = null;
    for (let i = 0; i < 30; i += 1) {
      const poll = await request(server).get(`/api/scans/${secondRun.body.shareSlug}`);
      secondScan = poll.body.scan;
      if (secondScan.status === 'COMPLETED' || secondScan.status === 'FAILED') break;
      await new Promise((r) => setTimeout(r, 100));
    }
    expect(secondScan.status).toBe('COMPLETED');

    const diffRes = await request(server).get(`/api/scans/${secondRun.body.shareSlug}/diff`);
    expect(diffRes.status).toBe(200);
    expect(diffRes.body.baselineSlug).toBe(createMedia.body.shareSlug);
    expect(diffRes.body.diff).toBeTruthy();
    expect(typeof diffRes.body.diff.scoreDelta).toBe('number');
    expect(diffRes.body.diff.unchangedCount).toBeGreaterThanOrEqual(2);
  });

  it('forwards ephemeral authHeaders strictly to same-origin target without persisting secret values', async () => {
    const receivedAuthHeaders: Array<{ header?: string; path?: string }> = [];
    const gatedSrv = http.createServer((req, res) => {
      receivedAuthHeaders.push({
        header: String(req.headers['x-vercel-protection-bypass'] || ''),
        path: req.url || '/',
      });
      if (req.headers['x-vercel-protection-bypass'] !== 'super-secret-bypass-value') {
        res.writeHead(401, { 'Content-Type': 'text/html' });
        res.end('<html><body>Unauthorized</body></html>');
        return;
      }
      res.writeHead(200, {
        'Content-Type': 'text/html',
        'X-Content-Type-Options': 'nosniff',
        'Content-Security-Policy': "default-src 'self'",
      });
      res.end('<!doctype html><html><head><title>Staging</title><meta name="description" content="Protected preview"/><meta name="viewport" content="width=device-width,initial-scale=1"/></head><body><main><h1>Staging Ready</h1></main></body></html>');
    });
    await new Promise<void>((r) => gatedSrv.listen(0, '127.0.0.1', () => r()));
    const gatedPort = (gatedSrv.address() as AddressInfo).port;

    try {
      const scanRes = await request(server)
        .post('/api/scans')
        .send({
          url: `http://127.0.0.1:${gatedPort}/`,
          authHeaders: {
            'x-vercel-protection-bypass': 'super-secret-bypass-value',
          },
        });
      expect(scanRes.status).toBe(202);

      let completed: any = null;
      for (let i = 0; i < 30; i += 1) {
        const poll = await request(server).get(`/api/scans/${scanRes.body.shareSlug}`);
        completed = poll.body.scan;
        if (completed.status === 'COMPLETED' || completed.status === 'FAILED') break;
        await new Promise((r) => setTimeout(r, 100));
      }
      expect(completed.status).toBe('COMPLETED');
      expect(receivedAuthHeaders.some((h) => h.header === 'super-secret-bypass-value')).toBe(true);
      expect(JSON.stringify(completed)).not.toContain('super-secret-bypass-value');
      expect(completed.summary.authHeaderNamesUsed).toContain('x-vercel-protection-bypass');
    } finally {
      await new Promise<void>((r) => gatedSrv.close(() => r()));
    }
  });

  it('supports expanded MCP tools (business, compare_reports) and optional SHIPCHECK_MCP_TOKEN guard', async () => {
    const bizTool = await request(server)
      .post('/api/mcp')
      .send({
        jsonrpc: '2.0',
        id: 10,
        method: 'tools/call',
        params: {
          name: 'shipcheck_audit_business',
          arguments: {
            target: 'mcp-biz-check',
            stage: 'prelaunch',
            economics: { grossMarginPct: 82, ltvUsd: 2400, cacUsd: 400, paybackMonths: 5 },
            demand: { buyerInterviewsCount: 6, paidCommitmentsCount: 0 },
            competitorUrls: [],
          },
        },
      });
    expect(bizTool.status).toBe(200);
    const bizPayload = JSON.parse(bizTool.body.result.content[0].text);
    expect(bizPayload.report.domains).toEqual(['business']);
    expect(bizPayload.report.verdict).toBe('unverified');

    const prevToken = process.env.SHIPCHECK_MCP_TOKEN;
    process.env.SHIPCHECK_MCP_TOKEN = 'mcp-secret-test-token';
    try {
      const denied = await request(server)
        .post('/api/mcp')
        .send({ jsonrpc: '2.0', id: 11, method: 'tools/list' });
      expect(denied.status).toBe(401);

      const allowed = await request(server)
        .post('/api/mcp')
        .set('Authorization', 'Bearer mcp-secret-test-token')
        .send({ jsonrpc: '2.0', id: 12, method: 'tools/list' });
      expect(allowed.status).toBe(200);
      const toolNames = allowed.body.result.tools.map((t: any) => t.name);
      expect(toolNames).toContain('shipcheck_audit_business');
      expect(toolNames).toContain('shipcheck_audit_automation');
      expect(toolNames).toContain('shipcheck_compose_launch');
      expect(toolNames).toContain('shipcheck_compare_reports');
    } finally {
      if (prevToken === undefined) delete process.env.SHIPCHECK_MCP_TOKEN;
      else process.env.SHIPCHECK_MCP_TOKEN = prevToken;
    }
  });

  it('POST /api/audits (domain=automation) audits a live MCP HTTP endpoint when mcpUrl is supplied', async () => {
    const mcpAuditRes = await request(server)
      .post('/api/audits')
      .send({
        domain: 'automation',
        target: `${baseUrl}/api/mcp`,
        mcpUrl: `${baseUrl}/api/mcp`,
      });
    expect(mcpAuditRes.status).toBe(202);
    expect(mcpAuditRes.body.domain).toBe('automation');
    expect(mcpAuditRes.body.report.checks.find((c: any) => c.id === 'auto/mcp-handshake')?.status).toBe('passed');
    expect(mcpAuditRes.body.report.checks.find((c: any) => c.id === 'auto/mcp-tool-schemas')?.status).toBe('passed');
  });
});
