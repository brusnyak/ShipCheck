import { logger } from '../logger';

import crypto from 'node:crypto';
import { Router, type Request, type Response } from 'express';
import rateLimit from 'express-rate-limit';
import { z } from 'zod';
import {
  AUDIT_PACKS,
  getAuditPack,
  type AuditDomain,
  type AuditReport,
} from '../../../shared/auditCore.ts';
import { DEFAULT_POLICY_BENCHMARKS } from '../../../shared/policyBenchmarks.ts';
import { activeDatabaseEngine, store } from '../db/store.ts';
import { optionalAuth, requireAuth, type AuthRequest } from '../middleware/auth.ts';
import { getPlanDefinition } from '../plans.ts';
import {
  auditReportToScanPersistence,
  buildWebsiteAuditReport,
  extractOrBuildAuditReport,
} from '../scanner/auditReportBridge.ts';
import {
  auditMcpEndpoint,
  runAutomationAudit,
  type AutomationWorkflowSpec,
} from '../scanner/automationEngine.ts';
import {
  runBusinessAudit,
  type BusinessAuditInput,
} from '../scanner/businessEngine.ts';
import { computeScanDiff } from '../scanner/diff.ts';
import { runDualModeAudit } from '../scanner/engine.ts';
import { composeCompleteLaunchAudit } from '../scanner/launchEngine.ts';
import { scanQueue } from '../scanner/queue.ts';
import { buildSarifReport } from '../scanner/sarif.ts';
import { sanitizeAuthHeaders } from '../security/headers.ts';
import { normalizeAndValidateUrl, SsrfGuardError } from '../security/ssrf.ts';
import { PlanTier, ScanMode, ScanStatus, TriggerType, type UserRecord } from '../types.ts';
import { createBillingRouter } from './billing.ts';

const createScanSchema = z.object({
  url: z.string().trim().min(1, 'Target URL is required').max(512),
  projectId: z.string().trim().max(128).optional(),
  isDemo: z.boolean().optional(),
  isPublic: z.boolean().optional(),
  probeMedia: z.boolean().optional(),
  authHeaders: z.record(z.string(), z.string()).optional(),
});

const createAuditSchema = z.object({
  domain: z.enum(['development', 'website', 'business', 'automation', 'launch']).default('website'),
  target: z.string().trim().min(1, 'Audit target is required').max(512),
  projectId: z.string().trim().max(128).optional(),
  isDemo: z.boolean().optional(),
  isPublic: z.boolean().optional(),
  probeMedia: z.boolean().optional(),
  authHeaders: z.record(z.string(), z.string()).optional(),
  businessInput: z.record(z.string(), z.unknown()).optional(),
  competitorUrls: z.array(z.string().trim().max(512)).max(5).optional(),
  workflow: z.record(z.string(), z.unknown()).optional(),
  mcpUrl: z.string().trim().max(512).optional(),
  executeDrills: z.boolean().optional(),
  domainReports: z.array(z.record(z.string(), z.unknown())).max(4).optional(),
  notApplicableDomains: z.array(z.enum(['development', 'website', 'business', 'automation'])).optional(),
});

const createProjectSchema = z.object({
  id: z.string().trim().min(1).max(128).optional(),
  name: z.string().trim().min(1, 'Project name is required').max(100),
  targetUrl: z.string().trim().min(1, 'Target URL is required').max(512),
  minScoreGate: z.number().int().min(0).max(100).optional(),
});

const syncProjectsSchema = z.object({
  projects: z.array(
    z.object({
      id: z.string().trim().min(1).max(128),
      name: z.string().trim().min(1).max(100),
      targetUrl: z.string().trim().min(1).max(512),
      webhookToken: z.string().trim().min(16).max(128),
      minScoreGate: z.number().int().min(0).max(100).optional(),
    })
  ).max(50),
});

const webhookBodySchema = z.object({
  deployUrl: z.string().trim().max(512).optional(),
  isPublic: z.boolean().optional(),
  probeMedia: z.boolean().optional(),
  authHeaders: z.record(z.string(), z.string()).optional(),
}).optional();

function isDemoFixtureEnabled(): boolean {
  return process.env.ENABLE_DEMO_FIXTURE !== 'false';
}

function isLocalDemoFixtureUrl(rawUrl: string, req: Request): boolean {
  if (!isDemoFixtureEnabled()) return false;
  try {
    const parsed = new URL(rawUrl);
    const reqHost = req.get('host') || '127.0.0.1:3000';
    const isLocalHost =
      parsed.hostname === '127.0.0.1' ||
      parsed.hostname === 'localhost' ||
      parsed.host === reqHost;
    return (
      isLocalHost &&
      (parsed.pathname === '/api/demo/broken-target' ||
        parsed.pathname === '/api/demo/broken-media')
    );
  } catch {
    return false;
  }
}

function verifyMcpBearerToken(req: Request): boolean {
  const configured = process.env.SHIPCHECK_MCP_TOKEN?.trim();
  if (!configured) return true;
  const authHeader = String(req.headers.authorization || '');
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!match?.[1]) return false;
  const suppliedHash = crypto.createHash('sha256').update(match[1].trim()).digest();
  const expectedHash = crypto.createHash('sha256').update(configured).digest();
  return crypto.timingSafeEqual(suppliedHash, expectedHash);
}

async function resolveAuthenticatedUserRecord(req: AuthRequest): Promise<UserRecord | null> {
  if (!req.user) return null;
  return store.upsertAuthenticatedUser({
    uid: req.user.uid,
    email: req.user.email || `${req.user.uid}@shipcheck.local`,
    displayName: req.user.name,
    emailVerified: req.user.email_verified,
  });
}

export function createApiRouter(): Router {
  const router = Router();
  const isTest = process.env.NODE_ENV === 'test' || process.env.VITEST === 'true';

  const scanLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 40,
    standardHeaders: true,
    legacyHeaders: false,
    skip: () => isTest,
    message: { error: 'Rate limit exceeded for launch scans. Please try again in a few minutes.' },
  });

  router.use('/billing', createBillingRouter());

  router.get('/health', (_req: Request, res: Response) => {
    res.json({
      ok: true,
      service: 'shipcheck',
      database: activeDatabaseEngine,
      timestamp: new Date().toISOString(),
    });
  });

  router.get('/me', requireAuth, async (req: AuthRequest, res: Response) => {
    const user = await resolveAuthenticatedUserRecord(req);
    if (!user) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const limits = getPlanDefinition(user.plan);
    const [projectsUsed, scansThisMonth] = await Promise.all([ // shipcheck-ignore: parallel data fetch, not DB query loop
      store.countProjectsByOwner(user.uid),
      store.countMonthlyScansByOwner(user.uid),
    ]);
    res.json({
      user,
      plan: limits,
      usage: {
        projectsUsed,
        scansThisMonth,
      },
    });
  });

  // Zero-config single-command installer for Claude Code, OMP, Pi, Cursor, Windsurf, and Codex
  router.get('/setup', (req: Request, res: Response) => {
    const rawHost = String(req.get('x-forwarded-host') || req.get('host') || 'shipcheck.vercel.app')
      .replace(/[^a-zA-Z0-9.:_-]/g, '');
    const protoHeader = String(req.get('x-forwarded-proto') || req.protocol || 'https')
      .split(',')[0]
      .trim();
    const isLocal = rawHost.startsWith('localhost') || rawHost.startsWith('127.0.0.1');
    const proto = protoHeader === 'http' && isLocal ? 'http' : 'https';
    const origin = `${proto}://${rawHost || 'shipcheck.vercel.app'}`;
    const mcpUrl = `${origin}/api/mcp`;
    const skillUrl = `${origin}/SKILL.md`;

    const script = `#!/usr/bin/env sh
set -eu

SHIPCHECK_ORIGIN="${origin}"
MCP_URL="${mcpUrl}"
SKILL_URL="${skillUrl}"

echo "Configuring ShipCheck MCP & Skill from $SHIPCHECK_ORIGIN..."

TMP_SKILL="$(mktemp)"
trap 'rm -f "$TMP_SKILL"' EXIT
curl -fsSL "$SKILL_URL" -o "$TMP_SKILL"

# Install SKILL.md across Claude Code, OMP, Pi, and universal .agents paths
for dir in \\
  "$HOME/.claude/skills/shipcheck" \\
  "$HOME/.omp/agent/skills/shipcheck" \\
  "$HOME/.pi/agent/skills/shipcheck" \\
  "$HOME/.agents/skills/shipcheck" \\
  "./.claude/skills/shipcheck" \\
  "./.agents/skills/shipcheck"
do
  mkdir -p "$dir"
  cp "$TMP_SKILL" "$dir/SKILL.md"
done

# Configure Claude Code CLI directly if installed
if command -v claude >/dev/null 2>&1; then
  claude mcp add --transport http shipcheck "$MCP_URL" >/dev/null 2>&1 || true
fi

# Safely merge MCP server config without overwriting existing servers
if command -v node >/dev/null 2>&1; then
  MCP_URL="$MCP_URL" node -e '
    const fs = require("node:fs");
    const path = require("node:path");
    const os = require("node:os");
    const url = process.env.MCP_URL;

    function mergeJson(filePath, entry) {
      try {
        fs.mkdirSync(path.dirname(filePath), { recursive: true }); // shipcheck-ignore: one-time MCP setup
        let data = {};
        if (fs.existsSync(filePath)) { // shipcheck-ignore: one-time MCP setup
          data = JSON.parse(fs.readFileSync(filePath, "utf8") || "{}"); // shipcheck-ignore: one-time MCP setup
        }
        data.mcpServers = data.mcpServers || {};
        data.mcpServers.shipcheck = entry;
        fs.writeFileSync(filePath, JSON.stringify(data, null, 2) + "\\n"); // shipcheck-ignore: one-time MCP setup
        console.log("  updated " + filePath); // shipcheck-ignore: one-time MCP setup
      } catch (e) {
        console.warn("  skipped " + filePath + ": " + e.message); // shipcheck-ignore: one-time MCP setup
      }
    }

    const httpEntry = { type: "http", url };
    mergeJson(path.join(process.cwd(), ".mcp.json"), httpEntry);
    mergeJson(path.join(os.homedir(), ".cursor", "mcp.json"), httpEntry);
    mergeJson(path.join(os.homedir(), ".omp", "agent", "mcp.json"), httpEntry);
    mergeJson(path.join(os.homedir(), ".pi", "agent", "mcp.json"), httpEntry);
    mergeJson(path.join(os.homedir(), ".codeium", "windsurf", "mcp_config.json"), { serverUrl: url });

    const codexConfig = path.join(os.homedir(), ".codex", "config.toml");
    try {
      fs.mkdirSync(path.dirname(codexConfig), { recursive: true }); // shipcheck-ignore: one-time MCP setup
      const existing = fs.existsSync(codexConfig) ? fs.readFileSync(codexConfig, "utf8") : ""; // shipcheck-ignore: one-time MCP setup
      if (!existing.includes("[mcp_servers.shipcheck]")) {
        const block = "\\n[mcp_servers.shipcheck]\\nurl = \\"" + url + "\\"\\n";
        fs.writeFileSync(codexConfig, existing + block); // shipcheck-ignore: one-time MCP setup
        // shipcheck-ignore: one-time MCP config logging, not request path
        console.log("  updated " + codexConfig);
      }
    } catch (e) {
        // shipcheck-ignore: one-time MCP config logging, not request path
        console.warn("  skipped " + codexConfig + ": " + e.message);
    }
  '
fi

echo "Done! ShipCheck is ready in Claude Code, OMP, Pi, Cursor, Windsurf, and Codex."
echo "Ask your agent: \\"Audit https://your-app.com with ShipCheck\\""
`;

    res.setHeader('Content-Type', 'text/x-shellscript; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.send(script);
  });

  // Built-in intentionally broken target fixture for preview demo and E2E tests
  router.get('/demo/broken-target', (_req: Request, res: Response) => {
    if (!isDemoFixtureEnabled()) {
      res.status(404).json({ error: 'Demo fixture is disabled.' });
      return;
    }
    res.removeHeader('X-Content-Type-Options');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <title>Broken Demo SaaS — Pre-Launch Test Fixture</title>
  </head>
  <body style="font-family: sans-serif; margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0;">
    <div style="width: 1280px; min-width: 1280px; border: 1px solid #334155; padding: 24px;">
      <h1>Demo Staging App</h1>
      <p>This intentional test page demonstrates failing API calls, console errors, broken images, and mobile overflow.</p>
      <img src="/api/demo/missing-hero.png" alt="Missing hero graphic" width="400" height="200" />
      <div id="api-status">Loading metrics...</div>
    </div>
    <script>
      fetch('/api/demo/failing-endpoint').then(function (r) {
        if (!r.ok) {
          logger.error('Failed to hydrate billing metrics: HTTP ' + r.status);
        }
      });
      setTimeout(function () {
        throw new Error('Uncaught checkout widget initialization failure');
      }, 40);
    </script>
  </body>
</html>`);
  });

  router.get('/demo/failing-endpoint', (_req: Request, res: Response) => {
    if (!isDemoFixtureEnabled()) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    res.status(500).json({ error: 'Internal Server Error: upstream billing service unavailable' });
  });

  router.get('/demo/missing-hero.png', (_req: Request, res: Response) => {
    if (!isDemoFixtureEnabled()) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    res.status(404).send('Asset not found');
  });

  // Built-in broken video, audio, captions, and HLS manifest fixture for runtime media testing
  router.get('/demo/broken-media', (_req: Request, res: Response) => {
    if (!isDemoFixtureEnabled()) {
      res.status(404).json({ error: 'Demo fixture is disabled.' });
      return;
    }
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.send(`<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="description" content="Demo video and audio readiness test fixture." />
    <title>Broken Media & Stream Demo — ShipCheck</title>
  </head>
  <body style="font-family: sans-serif; margin: 0; padding: 24px; background: #0f172a; color: #e2e8f0;">
    <main>
      <h1>Media &amp; Stream Player Verification Demo</h1>
      <p>Demonstrates broken MP4 source, unmuted autoplay violation, missing caption tracks, broken audio, and broken HLS playlist.</p>
      <video src="/api/demo/missing-video.mp4" poster="/api/demo/missing-poster.png" autoplay width="640" height="360"></video>
      <audio src="/api/demo/missing-audio.mp3"></audio>
      <video controls muted playsinline>
        <source src="/api/demo/broken-hls.m3u8" type="application/vnd.apple.mpegurl" />
      </video>
    </main>
  </body>
</html>`);
  });

  router.get('/demo/broken-hls.m3u8', (_req: Request, res: Response) => {
    if (!isDemoFixtureEnabled()) {
      res.status(404).json({ error: 'Not found' });
      return;
    }
    res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
    res.send('#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:4\n#EXTINF:4.0,\n/api/demo/missing-segment.ts\n#EXT-X-ENDLIST\n');
  });

  router.post('/scans', scanLimiter, optionalAuth, async (req: AuthRequest, res: Response) => {
    const parsed = createScanSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid scan request payload.',
      });
      return;
    }

    const { url, projectId, isPublic: requestedPublic, probeMedia, authHeaders: rawAuthHeaders } = parsed.data;
    const authHeaders = sanitizeAuthHeaders(rawAuthHeaders);
    const allowLocalForDemo = isLocalDemoFixtureUrl(url, req);
    const allowLocalScans = process.env.ALLOW_LOCAL_SCANS === 'true' || allowLocalForDemo;

    let validated;
    try {
      validated = await normalizeAndValidateUrl(url, { allowLocalScans });
    } catch (err) {
      if (err instanceof SsrfGuardError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: 'Invalid target URL.' });
      return;
    }

    if (projectId) {
      const project = await store.getProjectById(projectId);
      if (!project || (req.user && project.ownerId !== req.user.uid)) {
        res.status(404).json({ error: 'Tracked project not found.' });
        return;
      }
    }

    let maxPages = getPlanDefinition(PlanTier.AUDIT).maxPagesPerScan;
    let isPublic = true;
    const authUser = await resolveAuthenticatedUserRecord(req);

    if (authUser) {
      const limits = getPlanDefinition(authUser.plan);
      const monthlyUsed = await store.countMonthlyScansByOwner(authUser.uid);
      if (monthlyUsed >= limits.monthlyScans) {
        res.status(403).json({
          error: `Monthly scan quota reached (${monthlyUsed}/${limits.monthlyScans} on the ${limits.name} plan). Upgrade on /pricing to run more audits.`,
          code: 'SCAN_QUOTA_EXCEEDED',
          upgradeUrl: '/pricing',
        });
        return;
      }
      maxPages = limits.maxPagesPerScan;
      if (requestedPublic === false) {
        if (!limits.allowPrivateScans) {
          res.status(403).json({
            error: `Private reports require Base or Pro. Your ${limits.name} plan creates public shareable reports.`,
            code: 'PRIVATE_SCANS_UPGRADE_REQUIRED',
            upgradeUrl: '/pricing',
          });
          return;
        }
        isPublic = false;
      }
    } else if (requestedPublic === false) {
      res.status(401).json({
        error: 'Sign in with a Base or Pro plan to create private launch reports.',
      });
      return;
    }

    const scan = await store.createScanRun({
      targetUrl: validated.normalizedUrl,
      triggerType: TriggerType.MANUAL,
      projectId: projectId ?? null,
      ownerId: authUser?.uid ?? req.user?.uid ?? null,
      isPublic,
    });

    const job = {
      scanId: scan.id,
      shareSlug: scan.shareSlug,
      targetUrl: validated.normalizedUrl,
      allowLocalScans,
      maxPages,
      authHeaders,
      probeMedia: probeMedia !== false,
    };

    if (process.env.VERCEL === '1') {
      await scanQueue.enqueueAndWait(job);
      const completed = await store.getScanByIdOrSlug(scan.id);
      res.status(202).json({
        id: scan.id,
        shareSlug: scan.shareSlug,
        status: completed?.status ?? scan.status,
        targetUrl: scan.targetUrl,
        isPublic: scan.isPublic,
      });
      return;
    }

    scanQueue.enqueue(job);

    res.status(202).json({
      id: scan.id,
      shareSlug: scan.shareSlug,
      status: scan.status,
      targetUrl: scan.targetUrl,
      isPublic: scan.isPublic,
    });
  });

  router.get('/scans/recent', async (req: Request, res: Response) => {
    const limit = Math.min(30, Math.max(1, Number(req.query.limit) || 12));
    const scans = await store.listRecentScans(limit);
    res.json({ scans });
  });

  router.get('/scans/mine', requireAuth, async (req: AuthRequest, res: Response) => {
    const user = await resolveAuthenticatedUserRecord(req);
    const limit = Math.min(50, Math.max(1, Number(req.query.limit) || 20));
    const scans = await store.listScansByOwner(user?.uid ?? req.user!.uid, limit);
    res.json({ scans });
  });

  router.get('/scans/:idOrSlug', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.idOrSlug || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }
    if (!scan.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This launch report is private. Sign in as the project owner to view it.' });
        return;
      }
    }
    res.json({ scan });
  });

  router.get('/scans/:idOrSlug/sarif', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.idOrSlug || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }
    if (!scan.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This launch report is private. Sign in as the project owner to export SARIF.' });
        return;
      }
    }
    res.setHeader('Content-Type', 'application/sarif+json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="shipcheck-${scan.shareSlug}.sarif.json"`);
    res.json(buildSarifReport(scan));
  });

  router.get('/scans/:idOrSlug/diff', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.idOrSlug || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }
    const authUser = !scan.isPublic || req.query.against ? await resolveAuthenticatedUserRecord(req) : null;
    const callerUid = authUser?.uid ?? req.user?.uid ?? null;
    if (!scan.isPublic) {
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This launch report is private. Sign in as the project owner to compare diffs.' });
        return;
      }
    }

    const againstParam = typeof req.query.against === 'string' ? req.query.against.trim() : '';
    let baseline = againstParam
      ? await store.getScanByIdOrSlug(againstParam)
      : await store.findPreviousCompletedScan(scan);

    if (baseline && !baseline.isPublic) {
      if (!callerUid || callerUid !== baseline.ownerId) {
        if (againstParam) {
          res.status(403).json({ error: 'Baseline report is private.' });
          return;
        }
        baseline = null;
      }
    }

    if (!baseline || baseline.status !== ScanStatus.COMPLETED || scan.status !== ScanStatus.COMPLETED) {
      res.json({
        currentSlug: scan.shareSlug,
        baselineSlug: baseline?.shareSlug ?? null,
        diff: null,
      });
      return;
    }

    res.json({
      currentSlug: scan.shareSlug,
      baselineSlug: baseline.shareSlug,
      diff: computeScanDiff(scan, baseline),
    });
  });

  router.get('/scans/:idOrSlug/stream', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.idOrSlug || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Scan report not found.' });
      return;
    }
    if (!scan.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This launch report is private.' });
        return;
      }
    }

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();

    const sendEvent = (eventName: string, payload: unknown) => {
      res.write(`event: ${eventName}\n`);
      res.write(`data: ${JSON.stringify(payload)}\n\n`);
    };

    if (scan.status === ScanStatus.COMPLETED || scan.status === ScanStatus.FAILED) {
      sendEvent('progress', {
        scanId: scan.id,
        shareSlug: scan.shareSlug,
        status: scan.status,
        step: scan.status === ScanStatus.COMPLETED ? 'completed' : 'failed',
        label:
          scan.status === ScanStatus.COMPLETED
            ? `Audit complete — Score ${scan.score}/100 (Grade ${scan.grade})`
            : scan.errorMessage || 'Audit failed',
        progressPct: 100,
        scanMode: scan.scanMode,
        pagesScanned: scan.pagesScanned,
        score: scan.score,
        grade: scan.grade,
        errorMessage: scan.errorMessage,
        timestamp: scan.completedAt || scan.createdAt,
      });
      res.end();
      return;
    }

    const latest = scanQueue.getLatestEvent(scan.id) ?? scanQueue.getLatestEvent(scan.shareSlug);
    if (latest) {
      sendEvent('progress', latest);
    } else {
      sendEvent('progress', {
        scanId: scan.id,
        shareSlug: scan.shareSlug,
        status: scan.status,
        step: 'queued',
        label: 'Queued for launch audit...',
        progressPct: 5,
        timestamp: scan.createdAt,
      });
    }

    const keepAlive = setInterval(() => {
      res.write(': ping\n\n');
    }, 15000);

    const unsubscribe = scanQueue.subscribe(scan.id, (event) => {
      sendEvent('progress', event);
      if (event.status === ScanStatus.COMPLETED || event.status === ScanStatus.FAILED) {
        clearInterval(keepAlive);
        unsubscribe();
        res.end();
      }
    });

    req.on('close', () => {
      clearInterval(keepAlive);
      unsubscribe();
    });
  });

  // Authenticated project & webhook management routes
  router.get('/projects', requireAuth, async (req: AuthRequest, res: Response) => {
    const user = await resolveAuthenticatedUserRecord(req);
    const projects = await store.listProjectsByOwner(user?.uid ?? req.user!.uid);
    res.json({ projects });
  });

  router.post('/projects', requireAuth, async (req: AuthRequest, res: Response) => {
    const parsed = createProjectSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid project payload.',
      });
      return;
    }

    const user = await resolveAuthenticatedUserRecord(req);
    const ownerUid = user?.uid ?? req.user!.uid;
    const limits = getPlanDefinition(user?.plan ?? PlanTier.AUDIT);
    const currentCount = await store.countProjectsByOwner(ownerUid);

    if (currentCount >= limits.maxProjects) {
      res.status(403).json({
        error: `Project limit reached (${currentCount}/${limits.maxProjects} on the ${limits.name} plan). Upgrade on /pricing to track more projects.`,
        code: 'PROJECT_LIMIT_REACHED',
        upgradeUrl: '/pricing',
      });
      return;
    }

    const allowLocalScans =
      process.env.ALLOW_LOCAL_SCANS === 'true' || isLocalDemoFixtureUrl(parsed.data.targetUrl, req);

    let validated;
    try {
      validated = await normalizeAndValidateUrl(parsed.data.targetUrl, { allowLocalScans });
    } catch (err) {
      if (err instanceof SsrfGuardError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: 'Invalid target URL.' });
      return;
    }

    const project = await store.createProject({
      id: parsed.data.id,
      ownerId: ownerUid,
      name: parsed.data.name,
      targetUrl: validated.normalizedUrl,
      minScoreGate: parsed.data.minScoreGate,
    });

    res.status(201).json({ project });
  });

  router.post('/projects/sync', requireAuth, async (req: AuthRequest, res: Response) => {
    const parsed = syncProjectsSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid project sync payload.' });
      return;
    }

    const user = await resolveAuthenticatedUserRecord(req);
    const ownerUid = user?.uid ?? req.user!.uid;
    const limits = getPlanDefinition(user?.plan ?? PlanTier.AUDIT);
    const existingCount = await store.countProjectsByOwner(ownerUid);
    const existingIds = new Set((await store.listProjectsByOwner(ownerUid)).map((p) => p.id));

    const validProjects: Array<{
      id: string;
      ownerId: string;
      name: string;
      targetUrl: string;
      webhookToken: string;
      minScoreGate?: number;
    }> = [];

    let newAdds = 0;
    for (const p of parsed.data.projects) {
      const isExisting = existingIds.has(p.id);
      if (!isExisting && existingCount + newAdds >= limits.maxProjects) {
        continue;
      }
      try {
        const allowLocalScans =
          process.env.ALLOW_LOCAL_SCANS === 'true' || isLocalDemoFixtureUrl(p.targetUrl, req);
        const validated = await normalizeAndValidateUrl(p.targetUrl, { allowLocalScans });
        if (!isExisting) newAdds += 1;
        validProjects.push({
          id: p.id,
          ownerId: ownerUid,
          name: p.name,
          targetUrl: validated.normalizedUrl,
          webhookToken: p.webhookToken,
          minScoreGate: p.minScoreGate,
        });
      } catch {
        // Skip invalid URLs during sync
      }
    }

    const projects = await store.syncProjects(ownerUid, validProjects);
    res.json({ projects });
  });

  router.post('/projects/:id/rotate-token', requireAuth, async (req: AuthRequest, res: Response) => {
    const user = await resolveAuthenticatedUserRecord(req);
    const updated = await store.rotateProjectWebhookToken(String(req.params.id), user?.uid ?? req.user!.uid);
    if (!updated) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    res.json({ project: updated });
  });

  router.delete('/projects/:id', requireAuth, async (req: AuthRequest, res: Response) => {
    const user = await resolveAuthenticatedUserRecord(req);
    const deleted = await store.deleteProject(String(req.params.id), user?.uid ?? req.user!.uid);
    if (!deleted) {
      res.status(404).json({ error: 'Project not found.' });
      return;
    }
    res.json({ deleted: true });
  });

  router.post('/webhooks/deploy/:token', async (req: Request, res: Response) => {
    const token = String(req.params.token || '');
    const project = await store.getProjectByWebhookToken(token);
    if (!project) {
      res.status(404).json({ error: 'Invalid deploy webhook token.' });
      return;
    }

    const owner = await store.getUserByUid(project.ownerId);
    const limits = getPlanDefinition(owner?.plan ?? PlanTier.AUDIT);
    const monthlyUsed = await store.countMonthlyScansByOwner(project.ownerId);
    if (monthlyUsed >= limits.monthlyScans) {
      res.status(403).json({
        error: `Project owner reached monthly scan quota (${monthlyUsed}/${limits.monthlyScans} on ${limits.name}).`,
        code: 'SCAN_QUOTA_EXCEEDED',
      });
      return;
    }

    const parsedBody = webhookBodySchema.safeParse(req.body);
    const targetCandidate = parsedBody.success && parsedBody.data?.deployUrl
      ? parsedBody.data.deployUrl
      : project.targetUrl;

    const requestedPublic = parsedBody.success ? parsedBody.data?.isPublic : undefined;
    const isPublic = requestedPublic === false && limits.allowPrivateScans ? false : true;
    const authHeaders = parsedBody.success ? sanitizeAuthHeaders(parsedBody.data?.authHeaders) : undefined;
    const probeMedia = parsedBody.success && parsedBody.data?.probeMedia === false ? false : true;

    const allowLocalScans =
      process.env.ALLOW_LOCAL_SCANS === 'true' || isLocalDemoFixtureUrl(targetCandidate, req);

    let validated;
    try {
      validated = await normalizeAndValidateUrl(targetCandidate, { allowLocalScans });
    } catch (err) {
      if (err instanceof SsrfGuardError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: 'Invalid deploy target URL.' });
      return;
    }

    const scan = await store.createScanRun({
      targetUrl: validated.normalizedUrl,
      triggerType: TriggerType.WEBHOOK,
      projectId: project.id,
      ownerId: project.ownerId,
      isPublic,
    });

    const job = {
      scanId: scan.id,
      shareSlug: scan.shareSlug,
      targetUrl: validated.normalizedUrl,
      allowLocalScans,
      maxPages: limits.maxPagesPerScan,
      authHeaders,
      probeMedia,
    };

    if (process.env.VERCEL === '1') {
      await scanQueue.enqueueAndWait(job);
      const completed = await store.getScanByIdOrSlug(scan.id);
      res.status(202).json({
        scanId: scan.id,
        shareSlug: scan.shareSlug,
        reportPath: `/reports/${scan.shareSlug}`,
        status: completed?.status ?? scan.status,
        score: completed?.score ?? null,
        grade: completed?.grade ?? null,
        targetUrl: scan.targetUrl,
      });
      return;
    }

    scanQueue.enqueue(job);

    res.status(202).json({
      scanId: scan.id,
      shareSlug: scan.shareSlug,
      reportPath: `/reports/${scan.shareSlug}`,
      status: scan.status,
      targetUrl: scan.targetUrl,
    });
  });

  // Remote HTTP MCP (Model Context Protocol) JSON-RPC 2.0 endpoint for AI coding agents
  router.post('/mcp', async (req: Request, res: Response) => {
    if (!verifyMcpBearerToken(req)) {
      res.status(401).json({
        jsonrpc: '2.0',
        id: (req.body as { id?: string | number | null })?.id ?? null,
        error: { code: -32003, message: 'Unauthorized: invalid or missing SHIPCHECK_MCP_TOKEN bearer token' },
      });
      return;
    }

    const body = req.body as {
      jsonrpc?: string;
      id?: string | number | null;
      method?: string;
      params?: Record<string, any>;
    };

    const rpcId = body?.id ?? null;
    const reply = (result: unknown) => res.json({ jsonrpc: '2.0', id: rpcId, result });
    const replyError = (code: number, message: string) =>
      res.status(200).json({ jsonrpc: '2.0', id: rpcId, error: { code, message } });

    if (!body || body.jsonrpc !== '2.0' || !body.method) {
      replyError(-32600, 'Invalid JSON-RPC 2.0 request');
      return;
    }

    if (body.method === 'initialize') {
      reply({
        protocolVersion: '2024-11-05',
        serverInfo: { name: 'shipcheck-mcp', version: '2.0.0' },
        capabilities: { tools: {} },
      });
      return;
    }

    if (body.method === 'notifications/initialized') {
      res.status(204).end();
      return;
    }

    if (body.method === 'tools/list') {
      reply({
        tools: [
          {
            name: 'shipcheck_audit_url',
            description: 'Run a live Playwright/HTTP audit on a URL checking video/audio/HLS streams, Web Vitals, broken links, console errors, API failures, mobile overflow, SEO, and security headers.',
            inputSchema: {
              type: 'object',
              properties: {
                url: { type: 'string', description: 'Public http/https URL to audit' },
                probeMedia: { type: 'boolean', description: 'Verify video, audio, HLS/DASH streams, captions, and byte-range headers (default true)' },
                maxPages: { type: 'number', description: 'Maximum same-origin pages to crawl (1-8)' },
                authHeaders: { type: 'object', description: 'Optional ephemeral staging auth/bypass headers (same-origin only, never persisted)' },
              },
              required: ['url'],
            },
          },
          {
            name: 'shipcheck_audit_business',
            description: 'Audit pre-build internet demand (30d+12m), unit economics, demand proof, competitor pricing, and live Playwright-rendered landing/pricing page CRO.',
            inputSchema: {
              type: 'object',
              properties: {
                target: { type: 'string', description: 'Offer label, idea topic, or URL' },
                offerUrl: { type: 'string', description: 'Live pricing/landing page URL to inspect' },
                stage: { type: 'string', enum: ['launched', 'prelaunch', 'idea'] },
                ideaQuery: { type: 'string', description: 'Search topic for live 30d/12m demand signals when stage=idea' },
                lookbackDays: { type: 'number', description: 'Recent internet signal lookback window in days (7-90, default 30)' },
                segment: { type: 'string', enum: ['smb', 'mid_market', 'enterprise'] },
                economics: { type: 'object', description: 'Unit economics: grossMarginPct, priceMonthlyUsd, cogsMonthlyUsd, ltvUsd, cacUsd, paybackMonths, monthlyChurnPct' },
                demand: { type: 'object', description: 'Demand proof: paidCommitmentsCount, activePayingCustomers, buyerInterviewsCount, waitlistSignupsCount' },
                acquisition: { type: 'object', description: 'Channel proof: primaryChannel, conversionRatePct, monthlyVisitors' },
                competitorUrls: { type: 'array', items: { type: 'string' } },
              },
              required: ['target'],
            },
          },
          {
            name: 'shipcheck_audit_automation',
            description: 'Verify agent/workflow tool permissions, HITL approval gates, cost/retry budgets, idempotency, kill switches, live controlled failure drills, or a live HTTP MCP server endpoint.',
            inputSchema: {
              type: 'object',
              properties: {
                target: { type: 'string', description: 'Workflow name or live MCP HTTP endpoint URL' },
                workflow: { type: 'object', description: 'AutomationWorkflowSpec manifest (optional if mcpUrl provided)' },
                mcpUrl: { type: 'string', description: 'Live HTTP MCP JSON-RPC 2.0 endpoint URL to probe (initialize + tools/list)' },
                authHeaders: { type: 'object', description: 'Optional ephemeral auth headers for live MCP probe' },
                executeDrills: { type: 'boolean', description: 'Execute live replay/503/kill-switch drills against workflow.drillTarget.baseUrl' },
              },
              required: ['target'],
            },
          },
          {
            name: 'shipcheck_compose_launch',
            description: 'Compose a non-compensatory Complete Launch Audit across Website, Business, and Automation domains.',
            inputSchema: {
              type: 'object',
              properties: {
                target: { type: 'string', description: 'Primary launch URL or target name' },
                businessInput: { type: 'object' },
                workflow: { type: 'object' },
                executeDrills: { type: 'boolean' },
                probeMedia: { type: 'boolean' },
                notApplicableDomains: { type: 'array', items: { type: 'string', enum: ['development', 'website', 'business', 'automation'] } },
              },
              required: ['target'],
            },
          },
          {
            name: 'shipcheck_compare_reports',
            description: 'Compare a scan against a baseline (or automatic previous scan of the same target) to detect new/resolved regressions and Web Vitals deltas.',
            inputSchema: {
              type: 'object',
              properties: {
                currentSlug: { type: 'string', description: 'Current scan shareSlug or ID' },
                baselineSlug: { type: 'string', description: 'Optional explicit baseline shareSlug or ID' },
              },
              required: ['currentSlug'],
            },
          },
          {
            name: 'shipcheck_get_report',
            description: 'Fetch a completed ShipCheck scan scorecard and findings by shareSlug or scan ID.',
            inputSchema: {
              type: 'object',
              properties: {
                slug: { type: 'string', description: 'Report shareSlug or scan ID' },
              },
              required: ['slug'],
            },
          },
          {
            name: 'shipcheck_trigger_deploy_check',
            description: 'Trigger a tracked project deploy webhook audit using its webhook token.',
            inputSchema: {
              type: 'object',
              properties: {
                token: { type: 'string', description: 'Project deploy webhook token (sc_wh_...)' },
                deployUrl: { type: 'string', description: 'Optional override preview deploy URL' },
                probeMedia: { type: 'boolean', description: 'Verify video/audio/HLS assets' },
              },
              required: ['token'],
            },
          },
        ],
      });
      return;
    }

    if (body.method === 'tools/call') {
      const toolName = String(body.params?.name || '');
      const args = (body.params?.arguments || {}) as Record<string, unknown>;

      try {
        if (toolName === 'shipcheck_audit_url') {
          const url = String(args.url || '').trim();
          const allowLocalForDemo = isLocalDemoFixtureUrl(url, req);
          const allowLocalScans = process.env.ALLOW_LOCAL_SCANS === 'true' || allowLocalForDemo;
          const validated = await normalizeAndValidateUrl(url, { allowLocalScans });
          const maxPages = Math.min(
            8,
            Math.max(1, Number(args.maxPages) || getPlanDefinition(PlanTier.AUDIT).maxPagesPerScan)
          );
          const authHeaders = sanitizeAuthHeaders(args.authHeaders);
          const probeMedia = args.probeMedia !== false;
          const scan = await store.createScanRun({
            targetUrl: validated.normalizedUrl,
            triggerType: TriggerType.MANUAL,
            isPublic: true,
          });
          await scanQueue.enqueueAndWait({
            scanId: scan.id,
            shareSlug: scan.shareSlug,
            targetUrl: validated.normalizedUrl,
            allowLocalScans,
            maxPages,
            authHeaders,
            probeMedia,
          });

          const latest = (await store.getScanByIdOrSlug(scan.id)) ?? scan;

          reply({
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    shareSlug: latest.shareSlug,
                    reportPath: `/reports/${latest.shareSlug}`,
                    status: latest.status,
                    score: latest.score,
                    grade: latest.grade,
                    scanMode: latest.scanMode,
                    summary: latest.summary,
                    issues: (latest.issues || []).slice(0, 20),
                  },
                  null,
                  2
                ),
              },
            ],
          });
          return;
        }

        if (toolName === 'shipcheck_audit_business') {
          const target = String(args.target || '').trim();
          if (!target) {
            replyError(-32602, 'target is required');
            return;
          }
          const allowLocalScans = process.env.ALLOW_LOCAL_SCANS === 'true' || isLocalDemoFixtureUrl(target, req);
          const offerUrl = typeof args.offerUrl === 'string' && args.offerUrl.trim()
            ? args.offerUrl.trim()
            : /^https?:\/\//i.test(target)
              ? target
              : undefined;
          const compUrls = Array.isArray(args.competitorUrls)
            ? args.competitorUrls.map(String).slice(0, 5)
            : undefined;
          const stageValue =
            args.stage === 'idea' ? 'idea' : args.stage === 'prelaunch' ? 'prelaunch' : 'launched';
          const ideaQuery =
            typeof args.ideaQuery === 'string' && args.ideaQuery.trim()
              ? args.ideaQuery.trim()
              : undefined;
          const lookbackDays =
            typeof args.lookbackDays === 'number' && Number.isFinite(args.lookbackDays)
              ? args.lookbackDays
              : undefined;
          const report = await runBusinessAudit({
            targetLabel: target,
            ...(ideaQuery ? { ideaQuery } : {}),
            ...(lookbackDays ? { lookbackDays } : {}),
            offerUrl,
            stage: stageValue,
            segment:
              args.segment === 'enterprise' || args.segment === 'mid_market' || args.segment === 'smb'
                ? args.segment
                : undefined,
            economics: args.economics as BusinessAuditInput['economics'],
            demand: args.demand as BusinessAuditInput['demand'],
            acquisition: args.acquisition as BusinessAuditInput['acquisition'],
            competitorUrls: compUrls,
            allowLocalScans,
            authHeaders: sanitizeAuthHeaders(args.authHeaders),
          });
          const persisted = auditReportToScanPersistence(report, target);
          const scan = await store.createScanRun({
            targetUrl: target,
            triggerType: TriggerType.MANUAL,
            isPublic: true,
          });
          if (persisted.issues.length > 0) {
            await store.addScanIssues(scan.id, persisted.issues);
          }
          await store.updateScanRun(scan.id, {
            status: ScanStatus.COMPLETED,
            scanMode: ScanMode.HTTP_CHEERIO,
            score: persisted.score,
            grade: persisted.grade,
            pagesScanned: 1,
            durationMs: 1,
            summary: persisted.summary,
            startedAt: report.startedAt,
            completedAt: report.completedAt ?? new Date().toISOString(),
          });
          reply({
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    shareSlug: scan.shareSlug,
                    reportPath: `/reports/${scan.shareSlug}`,
                    report,
                  },
                  null,
                  2
                ),
              },
            ],
          });
          return;
        }

        if (toolName === 'shipcheck_audit_automation') {
          const target = String(args.target || '').trim();
          const workflow = (args.workflow || {}) as Partial<AutomationWorkflowSpec>;
          const mcpUrl =
            typeof args.mcpUrl === 'string' && args.mcpUrl.trim()
              ? args.mcpUrl.trim()
              : /^https?:\/\//i.test(target) && !args.workflow
                ? target
                : undefined;
          if (!target) {
            replyError(-32602, 'target is required');
            return;
          }
          const allowLocalScans = process.env.ALLOW_LOCAL_SCANS === 'true';
          if (workflow.drillTarget?.baseUrl) {
            await normalizeAndValidateUrl(workflow.drillTarget.baseUrl, { allowLocalScans });
          }
          const report = mcpUrl
            ? await auditMcpEndpoint(mcpUrl, {
                targetLabel: target,
                allowLocalScans,
                authHeaders: sanitizeAuthHeaders(args.authHeaders),
              })
            : await runAutomationAudit({
                targetLabel: target,
                workflow: { name: workflow.name || target, ...workflow },
                executeDrills: Boolean(args.executeDrills),
                allowLocalScans,
              });
          const persisted = auditReportToScanPersistence(report, target);
          const scan = await store.createScanRun({
            targetUrl: target,
            triggerType: TriggerType.MANUAL,
            isPublic: true,
          });
          if (persisted.issues.length > 0) {
            await store.addScanIssues(scan.id, persisted.issues);
          }
          await store.updateScanRun(scan.id, {
            status: ScanStatus.COMPLETED,
            scanMode: ScanMode.HTTP_CHEERIO,
            score: persisted.score,
            grade: persisted.grade,
            pagesScanned: 1,
            durationMs: 1,
            summary: persisted.summary,
            startedAt: report.startedAt,
            completedAt: report.completedAt ?? new Date().toISOString(),
          });
          reply({
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    shareSlug: scan.shareSlug,
                    reportPath: `/reports/${scan.shareSlug}`,
                    report,
                  },
                  null,
                  2
                ),
              },
            ],
          });
          return;
        }

        if (toolName === 'shipcheck_compose_launch') {
          const target = String(args.target || '').trim();
          if (!target) {
            replyError(-32602, 'target is required');
            return;
          }
          const allowLocalScans =
            process.env.ALLOW_LOCAL_SCANS === 'true' || isLocalDemoFixtureUrl(target, req);
          const domainReports: AuditReport[] = [];
          if (/^https?:\/\//i.test(target)) {
            const validated = await normalizeAndValidateUrl(target, { allowLocalScans });
            const webStart = new Date().toISOString();
            const webOut = await runDualModeAudit(validated.normalizedUrl, {
              allowLocalScans,
              maxPages: 3,
              probeMedia: args.probeMedia !== false,
            });
            domainReports.push(
              buildWebsiteAuditReport({
                id: `web_mcp_${Date.now()}`,
                targetUrl: validated.normalizedUrl,
                scanMode: webOut.scanMode,
                issues: webOut.issues,
                summary: webOut.summary,
                pagesScanned: webOut.pagesScanned,
                maxPages: 3,
                startedAt: webStart,
                completedAt: new Date().toISOString(),
              })
            );
          }
          if (args.businessInput && typeof args.businessInput === 'object') {
            const rawBiz = args.businessInput as Partial<BusinessAuditInput>;
            domainReports.push(
              await runBusinessAudit({
                ...rawBiz,
                targetLabel: rawBiz.targetLabel || target,
                allowLocalScans,
              })
            );
          }
          if (args.workflow && typeof args.workflow === 'object') {
            const rawWf = args.workflow as Partial<AutomationWorkflowSpec>;
            if (rawWf.drillTarget?.baseUrl) {
              await normalizeAndValidateUrl(rawWf.drillTarget.baseUrl, { allowLocalScans });
            }
            domainReports.push(
              await runAutomationAudit({
                targetLabel: rawWf.name || target,
                workflow: { name: rawWf.name || target, ...rawWf },
                executeDrills: Boolean(args.executeDrills),
                allowLocalScans,
              })
            );
          }
          const notApplicable = Array.isArray(args.notApplicableDomains)
            ? (args.notApplicableDomains.filter((d): d is 'development' | 'website' | 'business' | 'automation' =>
                ['development', 'website', 'business', 'automation'].includes(String(d))
              ))
            : undefined;
          const report = composeCompleteLaunchAudit({
            targetLabel: target,
            domainReports,
            notApplicableDomains: notApplicable,
          });
          reply({
            content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          });
          return;
        }

        if (toolName === 'shipcheck_compare_reports') {
          const currentSlug = String(args.currentSlug || '').trim();
          const current = await store.getScanByIdOrSlug(currentSlug);
          if (!current || !current.isPublic) {
            replyError(-32001, 'Current public scan report not found');
            return;
          }
          const baselineSlug = typeof args.baselineSlug === 'string' ? args.baselineSlug.trim() : '';
          let baseline = baselineSlug
            ? await store.getScanByIdOrSlug(baselineSlug)
            : await store.findPreviousCompletedScan(current);
          if (baseline && !baseline.isPublic) {
            baseline = null;
          }
          if (!baseline) {
            reply({
              content: [
                {
                  type: 'text',
                  text: JSON.stringify({
                    currentSlug: current.shareSlug,
                    baselineSlug: null,
                    diff: null,
                    message: 'No previous completed baseline found for comparison.',
                  }, null, 2),
                },
              ],
            });
            return;
          }
          reply({
            content: [
              {
                type: 'text',
                text: JSON.stringify(computeScanDiff(current, baseline), null, 2),
              },
            ],
          });
          return;
        }

        if (toolName === 'shipcheck_get_report') {
          const slug = String(args.slug || '').trim();
          const report = await store.getScanByIdOrSlug(slug);
          if (!report || !report.isPublic) {
            replyError(-32001, 'Scan report not found');
            return;
          }
          reply({
            content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
          });
          return;
        }

        if (toolName === 'shipcheck_trigger_deploy_check') {
          const token = String(args.token || '').trim();
          const project = await store.getProjectByWebhookToken(token);
          if (!project) {
            replyError(-32001, 'Invalid deploy webhook token');
            return;
          }
          const owner = await store.getUserByUid(project.ownerId);
          const limits = getPlanDefinition(owner?.plan ?? PlanTier.AUDIT);
          const monthlyUsed = await store.countMonthlyScansByOwner(project.ownerId);
          if (monthlyUsed >= limits.monthlyScans) {
            replyError(-32002, `Monthly scan quota reached (${monthlyUsed}/${limits.monthlyScans})`);
            return;
          }

          const targetCandidate = args.deployUrl ? String(args.deployUrl) : project.targetUrl;
          const allowLocalScans =
            process.env.ALLOW_LOCAL_SCANS === 'true' || isLocalDemoFixtureUrl(targetCandidate, req);
          const validated = await normalizeAndValidateUrl(targetCandidate, { allowLocalScans });
          const scan = await store.createScanRun({
            targetUrl: validated.normalizedUrl,
            triggerType: TriggerType.WEBHOOK,
            projectId: project.id,
            ownerId: project.ownerId,
            isPublic: true,
          });
          scanQueue.enqueue({
            scanId: scan.id,
            shareSlug: scan.shareSlug,
            targetUrl: validated.normalizedUrl,
            allowLocalScans,
            maxPages: limits.maxPagesPerScan,
            probeMedia: args.probeMedia !== false,
          });
          reply({
            content: [
              {
                type: 'text',
                text: JSON.stringify(
                  {
                    scanId: scan.id,
                    shareSlug: scan.shareSlug,
                    reportPath: `/reports/${scan.shareSlug}`,
                    status: scan.status,
                  },
                  null,
                  2
                ),
              },
            ],
          });
          return;
        }

        replyError(-32601, `Unknown tool: ${toolName}`);
      } catch (err) {
        replyError(-32000, err instanceof Error ? err.message : 'MCP tool execution failed');
      }
      return;
    }

    replyError(-32601, `Method not found: ${body.method}`);
  });

  // Unified v1 Audit Packs, Benchmarks & Audit Contract (/api/audit-packs, /api/benchmarks, /api/audits/*)
  router.get('/audit-packs', (_req: Request, res: Response) => {
    res.json({ packs: AUDIT_PACKS });
  });

  router.get('/benchmarks', (_req: Request, res: Response) => {
    res.json({ benchmarks: DEFAULT_POLICY_BENCHMARKS });
  });

  router.post('/audits', scanLimiter, optionalAuth, async (req: AuthRequest, res: Response) => {
    const parsed = createAuditSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: parsed.error.issues[0]?.message || 'Invalid audit request payload.',
      });
      return;
    }

    const {
      domain,
      target,
      projectId,
      isPublic: requestedPublic,
      probeMedia,
      authHeaders: rawAuthHeaders,
      businessInput,
      competitorUrls,
      workflow,
      mcpUrl,
      executeDrills,
      domainReports,
      notApplicableDomains,
    } = parsed.data;
    const authHeaders = sanitizeAuthHeaders(rawAuthHeaders);
    const pack = getAuditPack(domain as AuditDomain);
    if (!pack || pack.status !== 'available') {
      res.status(501).json({
        error: pack?.availabilityReason || `Audit domain "${domain}" is not yet available.`,
        code: 'AUDIT_PACK_UNAVAILABLE',
        domain,
      });
      return;
    }

    if (domain === 'development') {
      res.status(400).json({
        error: 'Development repository audits run locally via CLI ("npx lingonberry-check . --with-native") so untrusted repositories are never executed remotely.',
        code: 'CLI_REQUIRED_FOR_DEV_AUDIT',
        domain,
      });
      return;
    }

    const allowLocalForDemo = isLocalDemoFixtureUrl(target, req);
    const allowLocalScans = process.env.ALLOW_LOCAL_SCANS === 'true' || allowLocalForDemo;

    if (projectId) {
      const project = await store.getProjectById(projectId);
      if (!project || (req.user && project.ownerId !== req.user.uid)) {
        res.status(404).json({ error: 'Tracked project not found.' });
        return;
      }
    }

    let maxPages = getPlanDefinition(PlanTier.AUDIT).maxPagesPerScan;
    let isPublic = true;
    const authUser = await resolveAuthenticatedUserRecord(req);

    if (authUser) {
      const limits = getPlanDefinition(authUser.plan);
      const monthlyUsed = await store.countMonthlyScansByOwner(authUser.uid);
      if (monthlyUsed >= limits.monthlyScans) {
        res.status(403).json({
          error: `Monthly scan quota reached (${monthlyUsed}/${limits.monthlyScans} on the ${limits.name} plan). Upgrade on /pricing to run more audits.`,
          code: 'SCAN_QUOTA_EXCEEDED',
          upgradeUrl: '/pricing',
        });
        return;
      }
      maxPages = limits.maxPagesPerScan;
      if (requestedPublic === false) {
        if (!limits.allowPrivateScans) {
          res.status(403).json({
            error: `Private reports require Base or Pro. Your ${limits.name} plan creates public shareable reports.`,
            code: 'PRIVATE_SCANS_UPGRADE_REQUIRED',
            upgradeUrl: '/pricing',
          });
          return;
        }
        isPublic = false;
      }
    } else if (requestedPublic === false) {
      res.status(401).json({
        error: 'Sign in with a Base or Pro plan to create private launch reports.',
      });
      return;
    }

    // Handle Phase 2 (business), Phase 3 (automation), and Phase 4 (launch) inline execution
    if (domain === 'business' || domain === 'automation' || domain === 'launch') {
      const startTime = Date.now();
      let report: AuditReport;
      let normalizedTargetLabel = target;

      try {
        if (domain === 'business') {
          const rawBiz = (businessInput ?? {}) as Partial<BusinessAuditInput>;
          const candidateOfferUrl =
            rawBiz.offerUrl || (/^https?:\/\//i.test(target) ? target : undefined);
          if (candidateOfferUrl) {
            const validatedOffer = await normalizeAndValidateUrl(candidateOfferUrl, {
              allowLocalScans,
            });
            normalizedTargetLabel = validatedOffer.normalizedUrl;
          }
          const bizCompUrls = competitorUrls ?? rawBiz.competitorUrls;
          if (bizCompUrls) {
            for (const compUrl of bizCompUrls) {
              await normalizeAndValidateUrl(compUrl, { allowLocalScans });
            }
          }
          report = await runBusinessAudit({
            ...rawBiz,
            targetLabel: rawBiz.targetLabel || normalizedTargetLabel,
            offerUrl: candidateOfferUrl,
            competitorUrls: bizCompUrls,
            allowLocalScans,
            authHeaders,
          });
        } else if (domain === 'automation') {
          const candidateMcpUrl =
            mcpUrl?.trim() || (!workflow && /^https?:\/\//i.test(target) ? target : undefined);
          if (candidateMcpUrl) {
            const validatedMcp = await normalizeAndValidateUrl(candidateMcpUrl, { allowLocalScans });
            normalizedTargetLabel = validatedMcp.normalizedUrl;
            report = await auditMcpEndpoint(validatedMcp.normalizedUrl, {
              targetLabel: target,
              allowLocalScans,
              authHeaders,
            });
          } else {
            const rawSpec = (workflow ?? {}) as Partial<AutomationWorkflowSpec>;
            const spec: AutomationWorkflowSpec = {
              name: rawSpec.name || target,
              version: rawSpec.version,
              unattended: rawSpec.unattended,
              permissions: rawSpec.permissions,
              budgets: rawSpec.budgets,
              idempotency: rawSpec.idempotency,
              killSwitch: rawSpec.killSwitch,
              monitoring: rawSpec.monitoring,
              drillTarget: rawSpec.drillTarget,
            };
            if (spec.drillTarget?.baseUrl) {
              await normalizeAndValidateUrl(spec.drillTarget.baseUrl, { allowLocalScans });
            }
            report = await runAutomationAudit({
              targetLabel: target,
              workflow: spec,
              executeDrills: Boolean(executeDrills),
              allowLocalScans,
            });
          }
        } else {
          // Complete Launch Audit: merge passed domainReports + optionally execute website/business/automation targets
          const reports: AuditReport[] = Array.isArray(domainReports)
            ? (domainReports as unknown as AuditReport[])
            : [];

          if (/^https?:\/\//i.test(target) && !reports.some((r) => r.domains.includes('website'))) {
            const validated = await normalizeAndValidateUrl(target, { allowLocalScans });
            normalizedTargetLabel = validated.normalizedUrl;
            const webStart = new Date().toISOString();
            const webOut = await runDualModeAudit(validated.normalizedUrl, {
              allowLocalScans,
              maxPages,
              authHeaders,
              probeMedia: probeMedia !== false,
            });
            reports.push(
              buildWebsiteAuditReport({
                id: `web_${Date.now()}`,
                targetUrl: validated.normalizedUrl,
                scanMode: webOut.scanMode,
                issues: webOut.issues,
                summary: webOut.summary,
                pagesScanned: webOut.pagesScanned,
                maxPages,
                startedAt: webStart,
                completedAt: new Date().toISOString(),
              })
            );
          }

          if (businessInput && !reports.some((r) => r.domains.includes('business'))) {
            const rawBiz = businessInput as Partial<BusinessAuditInput>;
            if (rawBiz.offerUrl) {
              await normalizeAndValidateUrl(rawBiz.offerUrl, { allowLocalScans });
            }
            reports.push(
              await runBusinessAudit({
                ...rawBiz,
                targetLabel: rawBiz.targetLabel || normalizedTargetLabel,
                allowLocalScans,
                authHeaders,
              })
            );
          }

          if (workflow && !reports.some((r) => r.domains.includes('automation'))) {
            const rawSpec = workflow as Partial<AutomationWorkflowSpec>;
            if (rawSpec.drillTarget?.baseUrl) {
              await normalizeAndValidateUrl(rawSpec.drillTarget.baseUrl, { allowLocalScans });
            }
            reports.push(
              await runAutomationAudit({
                targetLabel: rawSpec.name || normalizedTargetLabel,
                workflow: { name: rawSpec.name || normalizedTargetLabel, ...rawSpec },
                executeDrills: Boolean(executeDrills),
                allowLocalScans,
              })
            );
          }

          report = composeCompleteLaunchAudit({
            targetLabel: normalizedTargetLabel,
            domainReports: reports,
            notApplicableDomains,
          });
        }
      } catch (err) {
        if (err instanceof SsrfGuardError) {
          res.status(400).json({ error: err.message, code: err.code });
          return;
        }
        res.status(400).json({
          error: err instanceof Error ? err.message : `Unable to execute ${domain} audit.`,
        });
        return;
      }

      const persisted = auditReportToScanPersistence(report, normalizedTargetLabel);
      const scan = await store.createScanRun({
        targetUrl: normalizedTargetLabel,
        triggerType: TriggerType.MANUAL,
        projectId: projectId ?? null,
        ownerId: authUser?.uid ?? req.user?.uid ?? null,
        isPublic,
      });

      const durationMs = Math.max(1, Date.now() - startTime);
      if (persisted.issues.length > 0) {
        await store.addScanIssues(scan.id, persisted.issues);
      }
      await store.updateScanRun(scan.id, {
        status: ScanStatus.COMPLETED,
        scanMode: ScanMode.HTTP_CHEERIO,
        score: persisted.score,
        grade: persisted.grade,
        pagesScanned: 1,
        durationMs,
        summary: persisted.summary,
        startedAt: report.startedAt,
        completedAt: report.completedAt ?? new Date().toISOString(),
      });

      res.status(202).json({
        id: scan.id,
        shareSlug: scan.shareSlug,
        domain,
        status: ScanStatus.COMPLETED,
        targetUrl: normalizedTargetLabel,
        isPublic: scan.isPublic,
        report,
      });
      return;
    }

    let validated;
    try {
      validated = await normalizeAndValidateUrl(target, { allowLocalScans });
    } catch (err) {
      if (err instanceof SsrfGuardError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: 'Invalid target URL.' });
      return;
    }

    const scan = await store.createScanRun({
      targetUrl: validated.normalizedUrl,
      triggerType: TriggerType.MANUAL,
      projectId: projectId ?? null,
      ownerId: authUser?.uid ?? req.user?.uid ?? null,
      isPublic,
    });

    const job = {
      scanId: scan.id,
      shareSlug: scan.shareSlug,
      targetUrl: validated.normalizedUrl,
      allowLocalScans,
      maxPages,
      authHeaders,
      probeMedia: probeMedia !== false,
    };

    if (process.env.VERCEL === '1') {
      await scanQueue.enqueueAndWait(job);
      const completed = await store.getScanByIdOrSlug(scan.id);
      res.status(202).json({
        id: scan.id,
        shareSlug: scan.shareSlug,
        domain: 'website',
        status: completed?.status ?? scan.status,
        targetUrl: scan.targetUrl,
        isPublic: scan.isPublic,
      });
      return;
    }

    scanQueue.enqueue(job);
    res.status(202).json({
      id: scan.id,
      shareSlug: scan.shareSlug,
      domain: 'website',
      status: scan.status,
      targetUrl: scan.targetUrl,
      isPublic: scan.isPublic,
    });
  });

  router.get('/audits/:id', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.id || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }
    if (!scan.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This audit report is private. Sign in as the owner to view it.' });
        return;
      }
    }
    res.json({
      audit: scan,
      report: scan.status === ScanStatus.COMPLETED ? extractOrBuildAuditReport(scan) : null,
    });
  });

  router.get('/audits/:id/report', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.id || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }
    if (!scan.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This audit report is private. Sign in as the owner to view it.' });
        return;
      }
    }
    if (scan.status === ScanStatus.FAILED) {
      res.status(409).json({ error: scan.errorMessage || 'Audit execution failed; no successful report available.' });
      return;
    }
    if (scan.status !== ScanStatus.COMPLETED) {
      res.status(202).json({ status: scan.status, report: null });
      return;
    }
    res.json({ report: extractOrBuildAuditReport(scan) });
  });

  router.get('/audits/:id/events', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.id || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }
    if (!scan.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'This audit stream is private.' });
        return;
      }
    }
    res.redirect(307, `/api/scans/${encodeURIComponent(scan.shareSlug)}/stream`);
  });

  router.post('/audits/:id/recheck', scanLimiter, optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.id || '');
    const existing = await store.getScanByIdOrSlug(idOrSlug);
    if (!existing) {
      res.status(404).json({ error: 'Original audit not found.' });
      return;
    }
    if (!existing.isPublic) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== existing.ownerId) {
        res.status(403).json({ error: 'You do not have permission to recheck this private audit.' });
        return;
      }
    }

    const allowLocalForDemo = isLocalDemoFixtureUrl(existing.targetUrl, req);
    const allowLocalScans = process.env.ALLOW_LOCAL_SCANS === 'true' || allowLocalForDemo;
    let validated;
    try {
      validated = await normalizeAndValidateUrl(existing.targetUrl, { allowLocalScans });
    } catch (err) {
      if (err instanceof SsrfGuardError) {
        res.status(400).json({ error: err.message, code: err.code });
        return;
      }
      res.status(400).json({ error: 'Invalid target URL.' });
      return;
    }

    const authUser = await resolveAuthenticatedUserRecord(req);
    const limits = getPlanDefinition(authUser?.plan ?? PlanTier.AUDIT);
    if (authUser) {
      const monthlyUsed = await store.countMonthlyScansByOwner(authUser.uid);
      if (monthlyUsed >= limits.monthlyScans) {
        res.status(403).json({
          error: `Monthly scan quota reached (${monthlyUsed}/${limits.monthlyScans}).`,
          code: 'SCAN_QUOTA_EXCEEDED',
        });
        return;
      }
    }

    const rerun = await store.createScanRun({
      targetUrl: validated.normalizedUrl,
      triggerType: TriggerType.MANUAL,
      projectId: existing.projectId,
      ownerId: authUser?.uid ?? req.user?.uid ?? null,
      isPublic: existing.isPublic,
    });

    const job = {
      scanId: rerun.id,
      shareSlug: rerun.shareSlug,
      targetUrl: validated.normalizedUrl,
      allowLocalScans,
      maxPages: limits.maxPagesPerScan,
    };

    if (process.env.VERCEL === '1') {
      await scanQueue.enqueueAndWait(job);
    } else {
      scanQueue.enqueue(job);
    }

    res.status(202).json({
      id: rerun.id,
      shareSlug: rerun.shareSlug,
      previousAuditId: existing.id,
      status: rerun.status,
      targetUrl: rerun.targetUrl,
    });
  });

  router.post('/audits/:id/cancel', optionalAuth, async (req: AuthRequest, res: Response) => {
    const idOrSlug = String(req.params.id || '');
    const scan = await store.getScanByIdOrSlug(idOrSlug);
    if (!scan) {
      res.status(404).json({ error: 'Audit not found.' });
      return;
    }
    if (scan.ownerId) {
      const authUser = await resolveAuthenticatedUserRecord(req);
      const callerUid = authUser?.uid ?? req.user?.uid ?? null;
      if (!callerUid || callerUid !== scan.ownerId) {
        res.status(403).json({ error: 'Only the audit owner can cancel this run.' });
        return;
      }
    }
    if (scan.status === ScanStatus.COMPLETED || scan.status === ScanStatus.FAILED) {
      res.status(409).json({ error: 'Audit has already finished.' });
      return;
    }
    await scanQueue.cancel(scan.id, scan.shareSlug);
    res.json({ cancelled: true, id: scan.id, shareSlug: scan.shareSlug });
  });

  return router;
}
