import fs from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  auditAgentCodebase,
  auditMcpEndpoint,
} from '../../backend/src/scanner/automationEngine.ts';
import { resolveChromiumExecutablePath } from '../../backend/src/scanner/browserResolver.ts';
import { runBusinessAudit } from '../../backend/src/scanner/businessEngine.ts';
import { scanCodebaseDirectory, withBootedLocalApp } from '../../scripts/shipcheck-code.ts';

const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe('Chromium Browser Resolver & Upgraded CLI Dev Checks', () => {
  it('resolves a usable Chromium or headless-shell executable in this environment', () => {
    const exePath = resolveChromiumExecutablePath();
    expect(exePath).toBeTruthy();
    expect(fs.existsSync(exePath!)).toBe(true);
  });

  it('detects missing .env.example keys, dist bundle secret leaks, unprotected mutating routes, and client localhost fetches', () => {
    const repo = makeTempDir('shipcheck-dev-checks-');
    fs.mkdirSync(path.join(repo, 'src'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'server'), { recursive: true });
    fs.mkdirSync(path.join(repo, 'dist', 'assets'), { recursive: true });

    fs.writeFileSync(path.join(repo, 'package.json'), JSON.stringify({ name: 'test-app', dependencies: { express: '^4.21.0' } }));
    fs.writeFileSync(path.join(repo, 'package-lock.json'), '{}');
    fs.writeFileSync(path.join(repo, '.env.example'), 'PORT=3000\nKNOWN_KEY=\n');
    fs.writeFileSync(path.join(repo, '.gitignore'), 'node_modules/\n');
    fs.writeFileSync(
      path.join(repo, 'src', 'App.tsx'),
      `import React from 'react';\nexport async function load() {\n  return fetch('http://localhost:4000/api/data');\n}\n`
    );
    fs.writeFileSync(
      path.join(repo, 'server', 'routes.ts'),
      `import { Router } from 'express';\nconst router = Router();\nconst secret = process.env.UNDOCUMENTED_API_SECRET;\nrouter.post('/billing/refund', async (req, res) => {\n  res.json({ secret, ok: true });\n});\n`
    );
    const leakedLiveKey = ['sk', 'live', 'leakedbundlekey1234567890'].join('_');
    fs.writeFileSync(
      path.join(repo, 'dist', 'assets', 'index.js'),
      `window.__cfg = "${leakedLiveKey}";\n`
    );

    const res = scanCodebaseDirectory(repo);
    const rules = res.findings.map((f) => String(f.evidence?.ruleId));
    expect(rules).toContain('code/env-var-missing-in-example');
    expect(rules).toContain('code/env-not-gitignored');
    expect(rules).toContain('code/client-localhost-url');
    expect(rules).toContain('code/unprotected-mutating-route');
    expect(rules).toContain('code/bundle-secret-leak');
  });

  it('boots a local app on an ephemeral port with --start and tears it down cleanly', async () => {
    const appDir = makeTempDir('shipcheck-live-boot-');
    fs.writeFileSync(
      path.join(appDir, 'mini-server.mjs'),
      `import http from 'node:http';
const port = Number(process.env.PORT || 0);
const srv = http.createServer((req, res) => {
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end('<html><head><title>Mini Live App</title></head><body><h1>Live</h1></body></html>');
});
srv.listen(port, '127.0.0.1', () => console.log('READY on ' + port));`
    );

    const status = await withBootedLocalApp(appDir, 'node mini-server.mjs', async (liveUrl) => {
      const r = await fetch(liveUrl);
      return r.status;
    });
    expect(status).toBe(200);
  });
});

describe('Real MCP Endpoint, Agent Codebase & GEO Business Audits', () => {
  it('audits a live JSON-RPC 2.0 MCP endpoint for missing inputSchema & auth boundary', async () => {
    const srv = http.createServer((req, res) => {
      let body = '';
      req.on('data', (c) => (body += c));
      req.on('end', () => {
        const rpc = JSON.parse(body || '{}');
        if (rpc.method === 'initialize') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: { protocolVersion: '2024-11-05', serverInfo: { name: 'test-mcp', version: '1.0.0' } },
            })
          );
          return;
        }
        if (rpc.method === 'tools/list') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              jsonrpc: '2.0',
              id: rpc.id,
              result: {
                tools: [
                  { name: 'delete_user_record', description: 'short' },
                  { name: 'list_items', description: 'List read-only catalog items cleanly.', inputSchema: { type: 'object', properties: {} } },
                ],
              },
            })
          );
          return;
        }
        res.writeHead(404).end();
      });
    });

    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as AddressInfo).port;
    try {
      const report = await auditMcpEndpoint(`http://127.0.0.1:${port}/mcp`, { allowLocalScans: true });
      expect(report.verdict).toBe('blocked');
      const rules = report.findings.map((f) => f.ruleId);
      expect(rules).toContain('auto/mcp-missing-input-schema');
      expect(rules).toContain('auto/mcp-weak-tool-descriptions');
      expect(rules).toContain('auto/mcp-unauthenticated-endpoint');
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });

  it('audits agent SDK codebases for unbounded loops and missing token caps', async () => {
    const agentRepo = makeTempDir('shipcheck-agent-repo-');
    fs.writeFileSync(
      path.join(agentRepo, 'agent.ts'),
      `import { GoogleGenAI } from '@google/genai';
const ai = new GoogleGenAI({});
export async function runLoop() {
  while (true) {
    await ai.models.generateContent({ model: 'gemini-2.5-flash', contents: 'hi' });
  }
}
`
    );

    const report = await auditAgentCodebase(agentRepo);
    expect(report.verdict).toBe('blocked');
    const rules = report.findings.map((f) => f.ruleId);
    expect(rules).toContain('auto/agent-unbounded-loop');
    expect(rules).toContain('auto/agent-missing-token-budget');
  });

  it('detects GEO (/llms.txt, robots.txt, sitemap.xml, JSON-LD) and conversion analytics in Business Audit', async () => {
    const srv = http.createServer((req, res) => {
      if (req.url === '/robots.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' }).end('User-agent: *\nAllow: /\n');
        return;
      }
      if (req.url === '/sitemap.xml') {
        res.writeHead(200, { 'Content-Type': 'application/xml' }).end('<urlset></urlset>');
        return;
      }
      if (req.url === '/llms.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' }).end('# Clean SaaS\nDocs summary.');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html' }).end(`
        <html>
          <head>
            <script type="application/ld+json">{"@type":"SoftwareApplication","name":"Clean"}</script>
            <script src="https://us.i.posthog.com/static/array.js"></script>
          </head>
          <body>
            <h1>Automated Payroll Reconciliation for Modern Finance Teams</h1>
            <div class="pricing-tier">Starter $49/mo</div>
            <div class="pricing-tier">Growth $149/mo</div>
            <a href="/signup">Start Free Trial</a>
            <p>14-day free trial. Cancel anytime. No credit card required.</p>
          </body>
        </html>
      `);
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    const port = (srv.address() as AddressInfo).port;
    try {
      const report = await runBusinessAudit({
        targetLabel: 'Clean GEO SaaS',
        offerUrl: `http://127.0.0.1:${port}/`,
        allowLocalScans: true,
        competitors: [{ name: 'Alt', priceLabel: '$99/mo' }],
        economics: { grossMarginPct: 84, ltvUsd: 3000, cacUsd: 400, paybackMonths: 5 },
        demand: { activePayingCustomers: 4, buyerInterviewsCount: 10 },
        acquisition: { primaryChannel: 'organic', conversionRatePct: 3.2, monthlyVisitors: 1000 },
      });

      expect(report.verdict).toBe('ready');
      expect(report.findings.some((f) => f.ruleId === 'biz/missing-geo-discovery')).toBe(false);
      expect(report.findings.some((f) => f.ruleId === 'biz/missing-conversion-analytics')).toBe(false);
      const liveEv = report.evidence.find((e) => e.id === 'ev_live_offer');
      expect(liveEv?.excerpt).toContain('llms:true');
      expect(liveEv?.excerpt).toContain('jsonld:true');
      expect(liveEv?.excerpt).toContain('PostHog');
    } finally {
      await new Promise<void>((r) => srv.close(() => r()));
    }
  });
});
