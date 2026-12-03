import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import {
  AUDIT_SCHEMA_VERSION,
  consolidateFindings,
  DEFAULT_POLICY_VERSION,
  evaluateAuditVerdict,
  exitCodeForVerdict,
  formatVerdictLabel,
  parseSarifToAuditData,
  type AuditCheck,
  type AuditReport,
  type Evidence,
  type Finding,
  type GatePolicy,
} from '../shared/auditCore.ts';
import { buildWebsiteAuditReport } from '../backend/src/scanner/auditReportBridge.ts';
import {
  auditAgentCodebase,
  auditMcpEndpoint,
  runAutomationAudit,
  type AutomationWorkflowSpec,
} from '../backend/src/scanner/automationEngine.ts';
import {
  parseBusinessOfferContent,
  runBusinessAudit,
  type BusinessSegment,
  type BusinessStage,
} from '../backend/src/scanner/businessEngine.ts';
import { runDualModeAudit } from '../backend/src/scanner/engine.ts';
import { composeCompleteLaunchAudit } from '../backend/src/scanner/launchEngine.ts';
import { buildSarifReport } from '../backend/src/scanner/sarif.ts';
import { calculateScore } from '../backend/src/scanner/scoring.ts';
import { scanExtraRules } from '../backend/src/scanner/extraRules.ts';
import { sanitizeAuthHeaders } from '../backend/src/security/headers.ts';
import { runShipCheckEvalSuite } from '../eval/evalRunner.ts';
import {
  IssueCategory,
  IssueSeverity,
  ScanMode,
  ScanStatus,
  TriggerType,
  type ScanIssueInput,
  type ScanIssueRecord,
  type ScanRunRecord,
} from '../backend/src/types.ts';

type CliFormat = 'terminal' | 'json' | 'sarif' | 'markdown' | 'prompt';
type FailThreshold = 'none' | 'critical' | 'warning';

interface StaticFinding extends ScanIssueInput {
  file: string;
  line: number;
}

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'bin',
  'build',
  '.next',
  'coverage',
  'playwright-report',
  'test-results',
  '.aistudio',
  '.vercel',
  '.shipcheck',
]);

const CODE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.sql',
]);

function maskValue(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 12) return '****';
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}

const STATIC_LIMITS = { maxFileBytes: 1024 * 1024, maxBytes: 192 * 1024 * 1024, maxFiles: 25000, maxDepth: 24 };

function readScanText(rootDir: string, file: string, incomplete: string[]): string {
  try {
    const root = fs.realpathSync(rootDir); // shipcheck-ignore: scanner reads target files synchronously by design
    const real = fs.realpathSync(file); // shipcheck-ignore: scanner reads target files synchronously by design
    if (!real.startsWith(`${root}${path.sep}`)) throw new Error('symlink escapes scan root');
    const stat = fs.statSync(real); // shipcheck-ignore: scanner reads target files synchronously by design
    if (!stat.isFile() || stat.size > STATIC_LIMITS.maxFileBytes) throw new Error('not a regular file or exceeds 1 MiB');
    return fs.readFileSync(real, 'utf8'); // shipcheck-ignore: scanner reads target files synchronously by design
  } catch {
    if (incomplete.length < 20) incomplete.push(`${path.relative(rootDir, file)}: unreadable, oversized, or outside scan root`);
    return '';
  }
}

function collectFiles(rootDir: string, incomplete: string[] = []): string[] {
  const results: string[] = [];
  let bytes = 0;
  let visited = 0;

  function walk(dir: string, depth = 0) {
    if (depth > STATIC_LIMITS.maxDepth) {
      if (incomplete.length < 20) incomplete.push('Maximum directory depth reached');
      return;
    }
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true }); // shipcheck-ignore: scanner reads directories synchronously by design
    } catch {
      if (incomplete.length < 20) incomplete.push(`Unreadable directory: ${path.relative(rootDir, dir)}`);
      return;
    }

    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      if (++visited > 100000 || results.length >= STATIC_LIMITS.maxFiles || bytes >= STATIC_LIMITS.maxBytes) {
        if (incomplete.length < 20) incomplete.push('Maximum scan entry, file, or byte budget reached');
        return;
      }
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (CODE_EXTENSIONS.has(ext) || entry.name === 'package.json') {
          try {
            const size = fs.statSync(fullPath).size; // shipcheck-ignore: scanner reads file sizes synchronously by design
            if (size > STATIC_LIMITS.maxFileBytes || bytes + size > STATIC_LIMITS.maxBytes) {
              if (incomplete.length < 20) incomplete.push(`${path.relative(rootDir, fullPath)}: scan byte limit exceeded`);
              continue;
            }
            bytes += size;
            results.push(fullPath);
          } catch {
            if (incomplete.length < 20) incomplete.push(`${path.relative(rootDir, fullPath)}: unreadable file`);
          }
        }
      } else if (entry.isSymbolicLink()) {
        if (incomplete.length < 20) incomplete.push(`${path.relative(rootDir, fullPath)}: symlink skipped`);
      }
    }
  }

  walk(rootDir);
  return results;
}

function isTestOrScannerDefinition(relPath: string): boolean {
  const norm = relPath.replace(/\\/g, '/');
  return (
    norm.startsWith('tests/') ||
    norm.startsWith('eval/') ||
    norm.includes('.test.') ||
    norm.includes('.spec.') ||
    norm === 'backend/src/scanner/checks.ts' ||
    norm === 'scripts/shipcheck-code.ts' ||
    norm === 'bin/shipcheck.mjs'
  );
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content[i] === '\n') line += 1;
  }
  return line;
}

function detectRepoStack(rootDir: string, relFiles: string[], incomplete: string[]): string[] {
  const stack = new Set<string>();
  const pkgPath = path.join(rootDir, 'package.json');
  if (fs.existsSync(pkgPath)) { // shipcheck-ignore: scanner reads package.json synchronously by design
    try {
      const pkg = JSON.parse(readScanText(rootDir, pkgPath, incomplete)) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      if (deps.react) stack.add('React');
      if (deps.next) stack.add('Next.js');
      if (deps.vite) stack.add('Vite');
      if (deps.express) stack.add('Express');
      if (deps['@prisma/client'] || deps.prisma) stack.add('Prisma');
      if (deps.firebase || deps['firebase-admin']) stack.add('Firebase');
      if (deps.stripe) stack.add('Stripe');
      if (deps.playwright || deps['@playwright/test']) stack.add('Playwright');
      if (deps.tailwindcss) stack.add('Tailwind CSS');
    } catch {
      // Ignore malformed package.json
    }
  }
  if (relFiles.some((f) => f.endsWith('.tsx') || f.endsWith('.ts'))) {
    stack.add('TypeScript');
  }
  if (fs.existsSync(path.join(rootDir, 'pyproject.toml')) || fs.existsSync(path.join(rootDir, 'requirements.txt'))) { // shipcheck-ignore: scanner reads root files synchronously by design
    stack.add('Python');
  }
  if (fs.existsSync(path.join(rootDir, 'go.mod'))) { // shipcheck-ignore: scanner reads root files synchronously by design
    stack.add('Go');
  }
  if (fs.existsSync(path.join(rootDir, 'Cargo.toml'))) { // shipcheck-ignore: scanner reads root files synchronously by design
    stack.add('Rust');
  }
  return Array.from(stack).slice(0, 8);
}

const IGNORED_ENV_KEYS = new Set([
  'NODE_ENV',
  'VITEST',
  'PORT',
  'HOME',
  'PATH',
  'PWD',
  'CI',
  'VERCEL',
  'TZ',
  'TERM',
  'HOSTNAME',
  'SHELL',
  'TMPDIR',
  'USER',
  'npm_package_version',
  'FORCE_HTTP_FALLBACK',
  'TEST_AUTH_BYPASS',
  'PLAYWRIGHT_BROWSERS_PATH',
  'PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH',
  'MCP_URL',
  'DEV',
  'PROD',
  'MODE',
  'SSR',
  'BASE_URL',
  'DISABLE_HMR',
  'SHIPCHECK_E2E_PORT',
  'SHIPCHECK_E2E_PRODUCTION',
]);

function commandExists(cmd: string): boolean {
  try {
    execFileSync('which', [cmd], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

function collectBundleFiles(dir: string, out: string[] = [], depth = 0, incomplete: string[] = [], budget = { visited: 0 }): string[] {
  if (!fs.existsSync(dir)) return out;  // shipcheck-ignore: scanner sync-io
  if (depth > STATIC_LIMITS.maxDepth || fs.lstatSync(dir)?.isSymbolicLink()) {
    if (incomplete.length < 20) incomplete.push('Bundle depth limit or symlink prevented inspection');
    return out;
  }
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });  // shipcheck-ignore: scanner sync-io
  } catch {
    if (incomplete.length < 20) incomplete.push('Unreadable bundle directory');
    return out;
  }
  for (const entry of entries) {
    if (out.length >= 40 || ++budget.visited > 100000) {
      if (incomplete.length < 20) incomplete.push('Bundle file or entry limit reached');
      break;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectBundleFiles(full, out, depth + 1, incomplete, budget);
    } else if (entry.isFile() && /\.(?:js|mjs|html)$/i.test(entry.name)) {
      out.push(full);
    } else if (entry.isSymbolicLink()) {
      if (incomplete.length < 20) incomplete.push('Bundle symlink skipped');
    }
  }
  return out;
}

export function computeTargetFingerprint(rootDir: string): string {
  const hash = crypto.createHash('sha256');
  let head = '';
  let files: string[];
  try {
    head = execFileSync('git', ['rev-parse', 'HEAD'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    const listed = execFileSync('git', ['ls-files', '-co', '--exclude-standard', '-z'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 8 * 1024 * 1024,
    });
    hash.update(head);
    files = [...new Set(listed.split('\0').filter(Boolean))]
      .filter(f => !f.split('/').some(part => IGNORED_DIRS.has(part)))
      .map(f => path.join(rootDir, f));
  } catch {
    files = collectFiles(rootDir);
  }
  // The lexical scan also reads ignored source files; those must invalidate receipts too.
  files = [...new Set([
    ...files,
    ...collectFiles(rootDir),
    ...collectBundleFiles(path.join(rootDir, 'dist')),
    ...['.env.example', '.gitignore'].map(name => path.join(rootDir, name)).filter(file => fs.existsSync(file)),  // shipcheck-ignore: scanner sync-io
  ])];
  if (files.length > STATIC_LIMITS.maxFiles) throw new Error('Fingerprint file budget exceeded');
  const root = fs.realpathSync(rootDir);  // shipcheck-ignore: scanner sync-io
  let totalBytes = 0;
  const buffer = Buffer.alloc(64 * 1024);
  for (const file of files.sort()) {
    hash.update(path.relative(rootDir, file));
    hash.update('\0');
    const stat = fs.lstatSync(file, { throwIfNoEntry: false });
    if (!stat) {
      hash.update('deleted');
    } else if (stat.isSymbolicLink()) {
      hash.update(`symlink:${fs.readlinkSync(file)}`);
    } else if (stat.isFile()) {
      const real = fs.realpathSync(file);  // shipcheck-ignore: scanner sync-io
      if (!real.startsWith(`${root}${path.sep}`)) throw new Error('Fingerprint path escapes scan root');
      const fd = fs.openSync(real, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW);
      try {
        let length: number;
        while ((length = fs.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
          totalBytes += length;
          if (totalBytes > STATIC_LIMITS.maxBytes) throw new Error('Fingerprint byte budget exceeded');
          hash.update(buffer.subarray(0, length));
        }
      } finally {
        fs.closeSync(fd);
      }
    }
    hash.update('\0');
  }
  return `${head ? `git:${head.slice(0, 12)}` : 'fs'}:${hash.digest('hex').slice(0, 16)}`;
}

export function scanCodebaseDirectory(rootDir: string): {
  score: number;
  grade: string;
  filesScanned: number;
  detectedStack: string[];
  findings: StaticFinding[];
  summary: ReturnType<typeof calculateScore>['summary'];
} {
  const incomplete: string[] = [];
  const absFiles = collectFiles(rootDir, incomplete);
  const relFiles = absFiles.map((f) => path.relative(rootDir, f).replace(/\\/g, '/'));
  const detectedStack = detectRepoStack(rootDir, relFiles, incomplete);

  const findings: StaticFinding[] = [];
  const passedChecks: string[] = [];
  const referencedEnvVars = new Map<string, { file: string; line: number }>();

  let hasReactRoot = false;
  let hasErrorBoundary = false;
  let hasBackendServer = false;
  let hasHealthEndpoint = false;
  let codeFilesCount = 0;

  const secretPatterns: Array<{ ruleId: string; label: string; regex: RegExp }> = [
    {
      ruleId: 'code/hardcoded-stripe-secret',
      label: 'Stripe secret key',
      regex: /['"`]sk_(?:live|test)_[A-Za-z0-9]{16,}['"`]/g,
    },
    {
      ruleId: 'code/hardcoded-stripe-webhook',
      label: 'Stripe webhook secret',
      regex: /['"`]whsec_[A-Za-z0-9]{20,}['"`]/g,
    },
    {
      ruleId: 'code/hardcoded-github-token',
      label: 'GitHub token',
      regex: /['"`](?:ghp|gho|ghs)_[A-Za-z0-9]{20,}['"`]/g,
    },
    {
      ruleId: 'code/hardcoded-aws-key',
      label: 'AWS access key ID',
      regex: /['"`]AKIA[0-9A-Z]{16}['"`]/g,
    },
    {
      ruleId: 'code/hardcoded-private-key',
      label: 'PEM private key block',
      regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
    },
    {
      ruleId: 'code/public-env-secret',
      label: 'Secret exposed via VITE_ or NEXT_PUBLIC_ prefix',
      regex: /\b(?:VITE_|NEXT_PUBLIC_)[A-Z0-9_]*(?:SECRET_KEY|PRIVATE_KEY|SERVICE_ROLE_KEY|API_SECRET)\b/g,
    },
  ];

  const supabaseSql = absFiles
    .filter((_, i) => relFiles[i].endsWith('.sql') && /(^|\/)supabase\//.test(relFiles[i]))
    .map((f) => readScanText(rootDir, f, incomplete))
    .join('\n');

  for (let idx = 0; idx < absFiles.length; idx += 1) {
    const absPath = absFiles[idx];
    const relPath = relFiles[idx];
    if (relPath === 'package.json') continue;

    codeFilesCount += 1;
    const content = readScanText(rootDir, absPath, incomplete);
    const lines = content.split('\n');
    const skipSecurityExamples = isTestOrScannerDefinition(relPath);

    if (relPath.endsWith('src/App.tsx') || relPath.endsWith('src/main.tsx')) {
      hasReactRoot = true;
    }
    if (content.includes('ErrorBoundary') || content.includes('componentDidCatch')) {
      hasErrorBoundary = true;
    }
    if (content.includes('express()') || content.includes('express.Router()')) {
      hasBackendServer = true;
    }
    if (content.includes('/health') || content.includes('/api/health')) {
      hasHealthEndpoint = true;
    }

    if (!skipSecurityExamples) {
      findings.push(...scanExtraRules(relPath, content, supabaseSql));
      for (const pattern of secretPatterns) {
        pattern.regex.lastIndex = 0;
        const match = pattern.regex.exec(content);
        if (match) {
          const lineNum = findLineNumber(content, match.index);
          if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
            findings.push({
              category: IssueCategory.SECURITY,
              severity: IssueSeverity.CRITICAL,
              title: `Hardcoded ${pattern.label}`,
              description: `Found ${pattern.label} (${maskValue(match[0])}) in ${relPath}:${lineNum}.`,
              remediation:
                'Move credentials to environment variables on the server, never expose secrets via VITE_/NEXT_PUBLIC_ prefixes, and rotate compromised keys.',
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: pattern.ruleId,
                confidence: 'high',
                isBlocker: true,
                maskedPreview: maskValue(match[0]),
              },
            });
          }
        }
      }

      const evalRegex = /\b(?:eval|new\s+Function)\s*\(/g;
      let evalMatch: RegExpExecArray | null;
      while ((evalMatch = evalRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, evalMatch.index);
        if (lines[lineNum - 1]?.includes('shipcheck-ignore')) continue;
        findings.push({
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.CRITICAL,
          title: 'Dynamic code evaluation detected',
          description: `Unsafe ${evalMatch[0].trim()} call in ${relPath}:${lineNum} enables arbitrary code execution if input is untrusted.`,
          remediation: 'Replace eval() or new Function() with structured parsing or explicit dispatch tables.',
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: 'code/unsafe-eval',
            confidence: 'high',
            isBlocker: true,
          },
        });
        break;
      }

      const sqlRegex = /(?:\$queryRawUnsafe|\$executeRawUnsafe|\.query\s*\(\s*`[^`]*\$\{)/g;
      const sqlMatch = sqlRegex.exec(content);
      if (sqlMatch) {
        const lineNum = findLineNumber(content, sqlMatch.index);
        if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
          findings.push({
            category: IssueCategory.SECURITY,
            severity: IssueSeverity.CRITICAL,
            title: 'Potential SQL injection via unsafe query interpolation',
            description: `Detected unparameterized SQL execution in ${relPath}:${lineNum}.`,
            remediation: 'Use parameterized queries ($1, ?) or typed Prisma/ORM query builders.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'code/sql-injection-risk',
              confidence: 'high',
              isBlocker: true,
            },
          });
        }
      }

      const xssIdx = content.indexOf('dangerouslySetInnerHTML');
      if (xssIdx !== -1 && !content.includes('DOMPurify')) {
        const lineNum = findLineNumber(content, xssIdx);
        if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
          findings.push({
            category: IssueCategory.SECURITY,
            severity: IssueSeverity.WARNING,
            title: 'Unsanitized dangerouslySetInnerHTML usage',
            description: `${relPath}:${lineNum} renders raw HTML via dangerouslySetInnerHTML without DOMPurify sanitization.`,
            remediation: 'Use safe JSX bindings or sanitize HTML with DOMPurify before rendering.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'code/xss-dangerous-html',
              confidence: 'medium',
            },
          });
        }
      }

      if (
        /origin\s*:\s*['"`]\*['"`]/.test(content) &&
        /credentials\s*:\s*true/.test(content)
      ) {
        findings.push({
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.CRITICAL,
          title: 'Wildcard CORS origin combined with credentials: true',
          description: `${relPath} configures CORS with origin "*" and credentials enabled.`,
          remediation: 'Restrict CORS origin to explicit trusted frontend domains.',
          pageUrl: `${relPath}:1`,
          file: relPath,
          line: 1,
          evidence: {
            ruleId: 'code/cors-wildcard-credentials',
            confidence: 'high',
            isBlocker: true,
          },
        });
      }
    }

    if (relPath.startsWith('tests/') || relPath.includes('.test.') || relPath.includes('.spec.')) {
      const onlyMatch = /\b(?:it|test|describe)\.only\s*\(/.exec(content);
      if (onlyMatch) {
        const lineNum = findLineNumber(content, onlyMatch.index);
        findings.push({
          category: IssueCategory.CONSOLE,
          severity: IssueSeverity.WARNING,
          title: 'Focused test (.only) committed',
          description: `${relPath}:${lineNum} skips the rest of the test suite via .only().`,
          remediation: 'Remove .only() so CI executes all unit and integration checks.',
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: 'code/focused-test-only',
            confidence: 'high',
          },
        });
      }
    }

    if (!skipSecurityExamples) {
      const emptyCatchRegex = /catch\s*(?:\([^)]*\))?\s*\{\s*\}/g;
      const catchMatch = emptyCatchRegex.exec(content);
      if (catchMatch) {
        const lineNum = findLineNumber(content, catchMatch.index);
        if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
          findings.push({
            category: IssueCategory.CONSOLE,
            severity: IssueSeverity.WARNING,
            title: 'Empty catch block silently swallows exceptions',
            description: `${relPath}:${lineNum} contains an empty catch {} block without handling or contextual comment.`,
            remediation: 'Handle, surface, or explicitly comment why the exception is safely ignored.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'code/empty-catch',
              confidence: 'medium',
            },
          });
        }
      }

      if (
        /(?:stripe|billing|payment).{0,60}webhook|webhook.{0,60}(?:stripe|billing|payment)/i.test(content) &&
        /(?:\.post\s*\(|export\s+async\s+function\s+POST)/.test(content) &&
        /\b(?:req|request)\b/.test(content) &&
        !/(?:constructEvent|stripe-signature|createHmac|timingSafeEqual|verifyWebhook)/i.test(content)
      ) {
        findings.push({
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.CRITICAL,
          title: 'Payment/billing webhook handler lacks signature verification',
          description: `${relPath} defines a billing/payment webhook handler without stripe-signature, HMAC, or constructEvent verification.`,
          remediation: 'Verify webhook signatures using the provider SDK (e.g., stripe.webhooks.constructEvent) or HMAC with crypto.timingSafeEqual.',
          pageUrl: `${relPath}:1`,
          file: relPath,
          line: 1,
          evidence: {
            ruleId: 'code/unverified-webhook-signature',
            confidence: 'medium',
            isBlocker: true,
          },
        });
      }

      const publicDir = path.join(rootDir, 'public');
      if (fs.existsSync(publicDir) && /\.(?:tsx|jsx|html)$/.test(relPath)) {  // shipcheck-ignore: scanner sync-io
        const staticMediaRefRegex = /<(?:video|audio|source)\b[^>]*\b(?:src|poster)=["'](\/(?:assets|media|videos|audio|images|img)\/[^"'?$]+)["']/gi;
        let mMatch: RegExpExecArray | null;
        while ((mMatch = staticMediaRefRegex.exec(content)) !== null) {
          const assetUrlPath = mMatch[1];
          const resolvedAsset = path.join(publicDir, assetUrlPath.replace(/^\/+/, ''));
          if (!fs.existsSync(resolvedAsset)) {  // shipcheck-ignore: scanner sync-io
            const lineNum = findLineNumber(content, mMatch.index);
            findings.push({
              category: IssueCategory.BROKEN_ASSET,
              severity: IssueSeverity.WARNING,
              title: `Missing local static media asset: ${assetUrlPath}`,
              description: `${relPath}:${lineNum} references "${assetUrlPath}" which does not exist under public/.`,
              remediation: `Add the missing media file at public${assetUrlPath} or update the src attribute.`,
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: 'code/missing-local-media-asset',
                confidence: 'high',
              },
            });
            break;
          }
        }
      }

      // Collect referenced env variables for .env.example parity check
      const envRefRegex = /\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]*)\b/g;
      let envMatch: RegExpExecArray | null;
      while ((envMatch = envRefRegex.exec(content)) !== null) {
        const key = envMatch[1];
        if (!IGNORED_ENV_KEYS.has(key) && !referencedEnvVars.has(key)) {
          referencedEnvVars.set(key, { file: relPath, line: findLineNumber(content, envMatch.index) });
        }
      }

      // Hardcoded localhost API URLs in client UI code
      if (/^(?:src|app|pages|components)\//.test(relPath)) {
        const localUrlRegex = /\b(?:fetch|axios(?:\.\w+)?)\s*\(\s*['"`](https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?[^'"`]*)['"`]/g;
        const localMatch = localUrlRegex.exec(content);
        if (localMatch) {
          const lineNum = findLineNumber(content, localMatch.index);
          if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
            findings.push({
              category: IssueCategory.NETWORK,
              severity: IssueSeverity.WARNING,
              title: 'Hardcoded localhost API URL in client code',
              description: `${relPath}:${lineNum} calls "${localMatch[1]}" directly, which breaks in deployed environments.`,
              remediation: 'Use relative API routes (/api/...) or an environment-driven base URL (VITE_API_URL).',
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: 'code/client-localhost-url',
                confidence: 'high',
              },
            });
          }
        }
      }

      // Unprotected mutating Express routes touching sensitive resources
      const expressMutatingRegex = /\brouter\.(post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]\s*,([\s\S]{0,320}?)\{/g;
      let routeMatch: RegExpExecArray | null;
      while ((routeMatch = expressMutatingRegex.exec(content)) !== null) {
        const method = routeMatch[1].toUpperCase();
        const routePath = routeMatch[2];
        const middlewareHeader = routeMatch[3] || '';
        const lineNum = findLineNumber(content, routeMatch.index);
        if (lines[lineNum - 1]?.includes('shipcheck-ignore')) continue;

        const isSensitiveRoute =
          /\/(?:admin|billing|checkout|portal|projects|users|account|delete|rotate-token)\b/i.test(routePath) &&
          !/webhook/i.test(routePath);
        if (!isSensitiveRoute) continue;

        const bodySnippet = content.slice(routeMatch.index, routeMatch.index + 600);
        const hasGuard =
          /\b(?:requireAuth|optionalAuth|authenticate|verifyToken|verifyAuth|isAdmin|protect|withAuth|verifyMcpBearerToken)\b/.test(
            `${middlewareHeader}\n${bodySnippet}`
          ) || /req\.headers\.authorization/i.test(bodySnippet);

        if (!hasGuard) {
          findings.push({
            category: IssueCategory.SECURITY,
            severity: IssueSeverity.WARNING,
            title: `Mutating route ${method} ${routePath} appears to lack auth middleware`,
            description: `${relPath}:${lineNum} defines ${method} ${routePath} without recognizable auth middleware or Authorization verification.`,
            remediation: 'Attach authentication and ownership/role verification middleware before processing mutations.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'code/unprotected-mutating-route',
              confidence: 'medium',
            },
          });
          break;
        }
      }

      // Next.js App Router sensitive mutating handlers without auth check
      if (/(?:^|\/)app\/api\/.*\/route\.[tj]sx?$/.test(relPath)) {
        const nextMutating = /\bexport\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\b/.exec(content);
        const isSensitiveNext = /\/api\/(?:admin|billing|checkout|portal|projects|users|account|delete)\b/i.test(
          relPath
        );
        if (nextMutating && isSensitiveNext) {
          const hasNextGuard =
            /\b(?:getServerSession|currentUser|requireAuth|verifyIdToken|getToken|stripe-signature|constructEvent)\b/.test(
              content
            ) ||
            /\bauth\s*\(/.test(content) ||
            /headers\(\)\.get\(['"]authorization/i.test(content);
          if (!hasNextGuard) {
            const lineNum = findLineNumber(content, nextMutating.index);
            if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
              findings.push({
                category: IssueCategory.SECURITY,
                severity: IssueSeverity.WARNING,
                title: `Next.js API handler ${nextMutating[1]} ${relPath} lacks auth verification`,
                description: `${relPath}:${lineNum} exports a mutating ${nextMutating[1]} handler on a sensitive route without session/token verification.`,
                remediation: 'Validate user session or bearer token at the top of the route handler before mutating data.',
                pageUrl: `${relPath}:${lineNum}`,
                file: relPath,
                line: lineNum,
                evidence: {
                  ruleId: 'code/unprotected-mutating-route',
                  confidence: 'medium',
                },
              });
            }
          }
        }
      }
    }
      // Swallowed errors: empty catch / .catch / error handlers that discard failures
      if (!skipSecurityExamples) {
        const swallowedPatterns = [
          /catch\s*(?:\([^)]*\))?\s*\{\s*\}/g,
          /\.catch\s*\(\s*_[^,)]*[,)]\s*=>?\s*\{\s*\}/g,
          /\.catch\s*\(\s*\([^)]*\)\s*=>?\s*\{\s*\.\s*nothing\(\}\)\s*\}/g,
          /\.then\s*\(\s*[^,)]*\s*,\s*_[^,)]*\s*\)\s*\{/g,
        ];
        for (const pat of swallowedPatterns) {
          pat.lastIndex = 0;
          const match = pat.exec(content);
          if (match) {
            const lineNum = findLineNumber(content, match.index);
            if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
              findings.push({
                category: IssueCategory.RELIABILITY,
                severity: IssueSeverity.MEDIUM,  // not in enum yet; use WARNING mapping below
                title: 'Swallowed error handler',
                description: `${relPath}:${lineNum} discards errors without logging, rethrowing, or returning a meaningful response.`,
                remediation: 'Log the error, return an error response, or rethrow so failures surface instead of being silently ignored.',
                pageUrl: `${relPath}:${lineNum}`,
                file: relPath,
                line: lineNum,
                evidence: {
                  ruleId: 'reliability/swallowed-error',
                  confidence: 'high',
                  maskedPreview: '',
                },
              });
            }
            break;
          }
        }
      }

      // Sync I/O in request-handling modules blocks the event loop
      const syncIoRegex = /\bfs\.(?:read|write|append|readdir|stat|lstat|statSync|readFile|writeFile|appendFile|readdirSync|readFileSync|writeFileSync|appendFileSync|copyFileSync|renameSync|unlinkSync|mkdirSync|rmdirSync|existsSync|realpathSync)\s*\(/g;
      let ioMatch: RegExpExecArray | null;
      while ((ioMatch = syncIoRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, ioMatch.index);
        if (lines[lineNum - 1]?.includes('shipcheck-ignore')) continue;
        findings.push({
          category: IssueCategory.PERFORMANCE,
          severity: IssueSeverity.HIGH,  // not in enum yet; WARNING
          title: 'Synchronous I/O in request path',
          description: `${relPath}:${lineNum} calls ${ioMatch[0].split('(')[0]} synchronously, blocking the event loop during request handling.`,
          remediation: 'Use the async variant (promises/callbacks) or move blocking work off the request path.',
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: 'performance/sync-io-in-request-path',
            confidence: 'high',
          },
        });
        break;
      }


      // N+1 query risk: findMany / findFirst / all called inside a loop body
      const loopRegex = /\b(?:for|for\s*\(|while|forEach|\.map\s*\()\s*\(?/g;
      let loopIdx = content.search(loopRegex);
      if (loopIdx !== -1 && !lines[loopIdx]?.includes('shipcheck-ignore')) {
        const afterLoop = content.slice(loopIdx, loopIdx + 1200);
        const n1 = /\.(?:findMany|findFirst|query|all)\s*\(/.exec(afterLoop);
        if (n1 && !/(?:take|limit|first)\s*[:=]/.test(afterLoop.slice(0, n1.index + 200))) {
          const lineNum = findLineNumber(content, loopIdx + n1.index);
          if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
            findings.push({
              category: IssueCategory.PERFORMANCE,
              severity: IssueSeverity.MEDIUM,
              title: 'Possible N+1 query inside loop',
              description: `${relPath}:${lineNum} executes an unbounded query inside a loop without batching, risking N+1 query performance.`,
              remediation: 'Fetch related rows in a single batched query (WHERE id IN (...)) instead of one query per loop iteration.',
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: 'performance/n-plus-one-query',
                confidence: 'low',
              },
            });
          }
        }
      }

      // No error monitoring: backend modules lack a Sentry/Winston/Pino/logger integration
      if (
        /(?:express|app\.use|app\.get|app\.post|router\.)/.test(content) &&
        !/(?:sentry|@sentry|winston|pino|from ['"].\/logger['"]|from ['"]\.\.\/logger['"]|require\(['"]\.\/logger['"]\)|require\(['"]\.\.\/logger['"]\))/.test(content)
      ) {
        const lineNum = content.search(/express\(\)|express\.Router\(\)/);
        const ln = lineNum !== -1 ? findLineNumber(content, lineNum) : 1;
        if (!lines[ln - 1]?.includes('shipcheck-ignore')) {
          findings.push({
            category: IssueCategory.OBSERVABILITY,
            severity: IssueSeverity.MEDIUM,
            title: 'No error monitoring integration',
            description: `${relPath}:${ln} sets up Express routing but imports no error-monitoring (Sentry/Winston/Pino/logger) integration.`,
            remediation: 'Wire in an error-monitoring SDK so production exceptions and alerts are captured.',
            pageUrl: `${relPath}:${ln}`,
            file: relPath,
            line: ln,
            evidence: {
              ruleId: 'observability/no-error-monitoring',
              confidence: 'medium',
            },
          });
        }
      }
      // Non-interactive click handlers (keyboard/screen-reader inaccessible)
      const clickHandlerRegex = /<(?:div|span|p|li|td|tr|h[1-6]|svg)[^>]*\s(onClick|onClickCapture)\s*=/gi;
      let clickMatch: RegExpExecArray | null;
      while ((clickMatch = clickHandlerRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, clickMatch.index);
        if (lines[lineNum - 1]?.includes('shipcheck-ignore')) continue;
        const tagSnippet = clickMatch[0];
        const hasRole = /role\s*=\s*['"]button['"]/i.test(tagSnippet);
        const hasTabindex = /tabIndex\s*=\s*\{?\s*['"]?0['"]?\s*}?/i.test(tagSnippet);
        const isDialog = /role\s*=\s*['"]dialog['"]/i.test(tagSnippet) || /aria-modal\s*=\s*['"]true['"]/i.test(tagSnippet);
        if (isDialog || (hasRole && hasTabindex)) {
          continue;
        }
        if (!hasRole || !hasTabindex) {
          findings.push({
            category: IssueCategory.ACCESSIBILITY,
            severity: IssueSeverity.MEDIUM,
            title: 'Non-interactive element with click handler',
            description: `${relPath}:${lineNum} attaches a click handler to a non-interactive element without button role and keyboard focus.`,
            remediation: 'Use a native <button> or add role="button", tabIndex={0}, and keyboard (Enter/Space) handling.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'accessibility/non-interactive-click-handler',
              confidence: 'high',
            },
          });
        }
        break;
      }

      // Console-only server logging without structured error monitoring
      if (
        /(?:express|app\.use|app\.get|app\.post|router\.)/.test(content) &&
        /\bconsole\.(log|error|warn|info)\s*\(/.test(content) &&
        !/(?:sentry|@sentry|winston|pino|logger\.(info|error|warn))\b/.test(content)
      ) {
        const consoleIdx = content.search(/\bconsole\.(log|error|warn|info)\s*\(/);
        const lineNum = findLineNumber(content, consoleIdx);
        if (!lines[lineNum - 1]?.includes('shipcheck-ignore')) {
          findings.push({
            category: IssueCategory.OBSERVABILITY,
            severity: IssueSeverity.MEDIUM,
            title: 'Console-only server logging without error monitoring',
            description: `${relPath}:${lineNum} logs via console but no error-monitoring integration (Sentry/Winston/Pino) detected.`,
            remediation: 'Add structured error monitoring so production exceptions and alerts are captured.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'observability/console-only-logging',
              confidence: 'medium',
            },
          });
        }
      }

      // Hardcoded environment URLs in backend/build code
      if (/^(?:backend|server|routes|services|scripts)\//.test(relPath)) {
        const envUrlRegex = /https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?/g;
        let urlMatch: RegExpExecArray | null;
        while ((urlMatch = envUrlRegex.exec(content)) !== null) {
          const lineNum = findLineNumber(content, urlMatch.index);
          if (lines[lineNum - 1]?.includes('shipcheck-ignore')) continue;
          findings.push({
            category: IssueCategory.RELIABILITY,
            severity: IssueSeverity.MEDIUM,
            title: 'Hardcoded local environment URL',
            description: `${relPath}:${lineNum} hardcodes "${urlMatch[0]}", which breaks in deployed/staging environments.`,
            remediation: 'Derive the base URL from an environment variable (e.g. API_BASE_URL) instead of hardcoding localhost.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'reliability/hardcoded-environment-url',
              confidence: 'medium',
            },
          });
          break;
        }
      }

      // Unbounded destructive mutations without a where filter
      const deleteRegex = /\.(?:deleteMany|delete|remove)\s*\(\s*(?:\{[^}]*\})?\s*\)/g;
      let delMatch: RegExpExecArray | null;
      while ((delMatch = deleteRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, delMatch.index);
        const ignoreHere = lines[lineNum - 1]?.includes('shipcheck-ignore');
        const ignoreAbove = lineNum > 1 && lines[lineNum - 2]?.includes('shipcheck-ignore');
        if (ignoreHere || ignoreAbove) continue;
        findings.push({
          category: IssueCategory.DATABASE,
          severity: IssueSeverity.CRITICAL,
          title: 'Unbounded destructive mutation without filter',
          description: `${relPath}:${lineNum} calls ${delMatch[0].split('(')[0]} with an empty or missing where clause, risking full-table deletion.`,
          remediation: 'Add an explicit where filter (id/ownerId) or scope destructive operations behind NODE_ENV=test guards only.',
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: 'database/unbounded-mutation',
            confidence: 'medium',
            isBlocker: true,
          },
        });
        break;
      }

      // N+1 / unbounded query shapes: findMany or query without take/limit in backend
      const queryRegex = /\.(?:findMany|findFirst|query|all)\s*\(/g;
      let qMatch: RegExpExecArray | null;
      while ((qMatch = queryRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, qMatch.index);
        if (lines[lineNum - 1]?.includes('shipcheck-ignore')) continue;
        const bodySnippet = content.slice(qMatch.index, qMatch.index + 400);
        const hasLimit = /\b(?:take|limit|first)\b\s*[:=]/.test(bodySnippet);
        if (!hasLimit && !/deleteMany|clearForTesting/.test(content)) {
          findings.push({
            category: IssueCategory.PERFORMANCE,
            severity: IssueSeverity.MEDIUM,
            title: 'Unbounded query without limit',
            description: `${relPath}:${lineNum} ${qMatch[0].split('(')[0]} without take/limit can return unbounded result sets.`,
            remediation: 'Add take/limit (and pagination) to bound query result size.',
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: 'performance/unbounded-query',
              confidence: 'medium',
            },
          });
        }
        break;
      }
  }

  // .env.example parity & .gitignore safety check
  const envExamplePath = path.join(rootDir, '.env.example');
  const gitignorePath = path.join(rootDir, '.gitignore');
  if (fs.existsSync(envExamplePath)) {  // shipcheck-ignore: scanner sync-io
    const rawExample = readScanText(rootDir, envExamplePath, incomplete);
    const exampleKeys = new Set<string>();
    for (const m of rawExample.matchAll(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=/gm)) {
      if (m[1]) exampleKeys.add(m[1]);
    }
    const missingFromExample = Array.from(referencedEnvVars.entries()).filter(
      ([k]) => !exampleKeys.has(k)
    );
    if (missingFromExample.length > 0) {
      const [firstKey, firstLoc] = missingFromExample[0];
      const keyList = missingFromExample.map(([k]) => k).slice(0, 6).join(', ');
      findings.push({
        category: IssueCategory.NETWORK,
        severity: IssueSeverity.WARNING,
        title: `Undocumented environment variable(s) missing from .env.example (${missingFromExample.length})`,
        description: `Code references ${keyList}${missingFromExample.length > 6 ? ', ...' : ''} (first seen in ${firstLoc.file}:${firstLoc.line}), which ${missingFromExample.length === 1 ? 'is' : 'are'} missing from .env.example.`,
        remediation: `Add ${firstKey}= (without secret values) to .env.example so deploys and teammates know required config.`,
        pageUrl: '.env.example:1',
        file: '.env.example',
        line: 1,
        evidence: {
          ruleId: 'code/env-var-missing-in-example',
          confidence: 'high',
          missingKeys: missingFromExample.map(([k]) => k),
        },
      });
    } else if (referencedEnvVars.size > 0) {
      passedChecks.push('Environment variables match .env.example');
    }
  }

  if (
    fs.existsSync(gitignorePath) &&  // shipcheck-ignore: scanner sync-io
    (fs.existsSync(envExamplePath) || fs.existsSync(path.join(rootDir, '.env')))  // shipcheck-ignore: scanner sync-io
  ) {
    const gitignoreRaw = readScanText(rootDir, gitignorePath, incomplete);
    if (!/^\s*\.env(?:\*|\.|\/|$)/m.test(gitignoreRaw)) {
      findings.push({
        category: IssueCategory.SECURITY,
        severity: IssueSeverity.WARNING,
        title: '.gitignore does not explicitly ignore .env files',
        description: 'Repository defines .env configuration without a .env / .env* entry in .gitignore.',
        remediation: 'Add `.env` and `.env.*` (with `!.env.example`) to .gitignore.',
        pageUrl: '.gitignore:1',
        file: '.gitignore',
        line: 1,
        evidence: {
          ruleId: 'code/env-not-gitignored',
          confidence: 'high',
        },
      });
    }
  }

  // Scan built client dist/ bundle if present for leaked secret prefixes
  const distDir = path.join(rootDir, 'dist');
  if (fs.existsSync(distDir)) {  // shipcheck-ignore: scanner sync-io
    const bundleFiles = collectBundleFiles(distDir, [], 0, incomplete);
    const bundleSecretRegexes: Array<{ label: string; regex: RegExp }> = [
      { label: 'Stripe secret key', regex: /['"`]sk_live_[A-Za-z0-9]{16,}['"`]/ },
      { label: 'Stripe webhook secret', regex: /['"`]whsec_[A-Za-z0-9]{20,}['"`]/ },
      { label: 'AWS access key ID', regex: /['"`]AKIA[0-9A-Z]{16}['"`]/ },
      { label: 'GitHub token', regex: /['"`]ghp_[A-Za-z0-9]{20,}['"`]/ },
      { label: 'PEM private key block', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
      { label: 'Supabase service role key', regex: /\bSUPABASE_SERVICE_ROLE_KEY\b/ },
    ];
    let bundleLeakDetected = false;
    for (const bundleFile of bundleFiles) {
      const stat = fs.statSync(bundleFile); // shipcheck-ignore: scanner reads bundle file sizes synchronously by design
      if (stat.size > STATIC_LIMITS.maxFileBytes) {
        incomplete.push(`${path.relative(rootDir, bundleFile)}: oversized bundle skipped`);
        continue;
      }
      const bundleContent = readScanText(rootDir, bundleFile, incomplete);
      for (const pat of bundleSecretRegexes) {
        const match = pat.regex.exec(bundleContent);
        if (match) {
          bundleLeakDetected = true;
          const relBundle = path.relative(rootDir, bundleFile).replace(/\\/g, '/');
          findings.push({
            category: IssueCategory.SECURITY,
            severity: IssueSeverity.CRITICAL,
            title: `Leaked ${pat.label} in built client bundle (${relBundle})`,
            description: `Built output ${relBundle} contains ${pat.label} (${maskValue(match[0])}), exposing it publicly to every browser visitor.`,
            remediation: 'Remove server secrets from client-bundled code/VITE_ env vars, rotate the key, and rebuild dist/.',
            pageUrl: `${relBundle}:1`,
            file: relBundle,
            line: 1,
            evidence: {
              ruleId: 'code/bundle-secret-leak',
              confidence: 'high',
              isBlocker: true,
              maskedPreview: maskValue(match[0]),
            },
          });
          break;
        }
      }
      if (bundleLeakDetected) break;
    }
    if (!bundleLeakDetected && bundleFiles.length > 0) {
      passedChecks.push('No secret prefixes found in inspected bundle files');
    }
  }

  // Git-tracked .env file check & .gitignore check
  try {
    const trackedEnvOut = execFileSync(
      'git',
      ['ls-files', '--', '.env', '.env.*'],
      { cwd: rootDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }
    ).trim();
    const trackedSecrets = trackedEnvOut
      .split('\n')
      .map((s) => s.trim())
      .filter((s) => s && !/\.(?:example|sample|template)$/i.test(s));
    if (trackedSecrets.length > 0) {
      findings.push({
        category: IssueCategory.SECURITY,
        severity: IssueSeverity.CRITICAL,
        title: `Environment secret file tracked in Git (${trackedSecrets[0]})`,
        description: `${trackedSecrets.join(', ')} is committed to git history instead of ignored.`,
        remediation: 'Remove the file from git index (git rm --cached), add .env* to .gitignore, and rotate exposed keys.',
        pageUrl: trackedSecrets[0],
        file: trackedSecrets[0],
        line: 1,
        evidence: {
          ruleId: 'code/env-file-tracked-in-git',
          confidence: 'high',
          isBlocker: true,
        },
      });
    } else {
      passedChecks.push('No .env secret files tracked in Git');
    }
  } catch {
    // Non-git directory; skip tracked check cleanly
  }

  // Lockfile reproducibility check when package.json declares dependencies
  const pkgFilePath = path.join(rootDir, 'package.json');
  if (fs.existsSync(pkgFilePath)) {  // shipcheck-ignore: scanner sync-io
    try {
      const pkgJson = JSON.parse(readScanText(rootDir, pkgFilePath, incomplete)) as {
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
      };
      const hasDeps =
        Object.keys(pkgJson.dependencies ?? {}).length > 0 ||
        Object.keys(pkgJson.devDependencies ?? {}).length > 0;
      if (hasDeps) {
        const lockfiles = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock', 'bun.lockb'];
        const hasLockfile = lockfiles.some((lf) => fs.existsSync(path.join(rootDir, lf)));  // shipcheck-ignore: scanner sync-io
        if (!hasLockfile) {
          findings.push({
            category: IssueCategory.NETWORK,
            severity: IssueSeverity.WARNING,
            title: 'Missing dependency lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock)',
            description: 'package.json declares dependencies without a lockfile, making CI/production installs non-deterministic.',
            remediation: 'Commit a lockfile generated by npm, pnpm, yarn, or bun.',
            pageUrl: 'package.json:1',
            file: 'package.json',
            line: 1,
            evidence: {
              ruleId: 'code/missing-lockfile',
              confidence: 'high',
            },
          });
        } else {
          passedChecks.push('Deterministic dependency lockfile committed');
        }
      }
    } catch {
      // Ignore malformed package.json
    }
  }

  if (hasReactRoot && !hasErrorBoundary) {
    findings.push({
      category: IssueCategory.CONSOLE,
      severity: IssueSeverity.WARNING,
      title: 'Missing React ErrorBoundary around root UI',
      description: 'React application entry detected without an ErrorBoundary fallback to prevent white-screen crashes.',
      remediation: 'Wrap root routes in a React ErrorBoundary component.',
      pageUrl: 'src/App.tsx',
      file: 'src/App.tsx',
      line: 1,
      evidence: {
        ruleId: 'code/missing-error-boundary',
        confidence: 'high',
      },
    });
  } else if (hasReactRoot && hasErrorBoundary) {
    passedChecks.push('React ErrorBoundary protects root UI');
  }

  if (hasBackendServer && !hasHealthEndpoint) {
    findings.push({
      category: IssueCategory.NETWORK,
      severity: IssueSeverity.INFO,
      title: 'No /health or /api/health endpoint detected',
      description: 'Express server does not expose a recognizable health check route for container probes.',
      remediation: 'Add a lightweight GET /api/health endpoint returning HTTP 200.',
      pageUrl: 'backend/src/app.ts',
      file: 'backend/src/app.ts',
      line: 1,
      evidence: {
        ruleId: 'code/missing-healthcheck',
        confidence: 'medium',
      },
    });
  } else if (hasBackendServer && hasHealthEndpoint) {
    passedChecks.push('Health check endpoint present (/api/health)');
  }

  if (!findings.some((f) => f.evidence?.ruleId?.toString().includes('hardcoded') || f.evidence?.ruleId === 'code/public-env-secret')) {
    passedChecks.push('No hardcoded secrets or exposed private env vars found in inspected source');
  }
  if (!findings.some((f) => f.evidence?.ruleId === 'code/sql-injection-risk')) {
    passedChecks.push('No unparameterized SQL query interpolation');
  }
  if (!findings.some((f) => f.evidence?.ruleId === 'code/focused-test-only')) {
    passedChecks.push('No .only() focused test traps committed');
  }

  if (incomplete.length > 0) {
    findings.push({
      category: IssueCategory.CONSOLE,
      severity: IssueSeverity.WARNING,
      title: 'Static scan coverage is incomplete',
      description: Array.from(new Set(incomplete)).slice(0, 20).join('; '),
      remediation: 'Review skipped inputs, reduce scan size, and rerun before accepting a release gate.',
      pageUrl: '.', file: '.', line: 1,
      evidence: { ruleId: 'code/incomplete-scan', confidence: 'high' },
    });
  }
  const unassessedCategories = [IssueCategory.MOBILE, IssueCategory.SEO, IssueCategory.BROKEN_ASSET];

  const scored = calculateScore(findings, passedChecks, [], {
    unassessedCategories,
    detectedStack,
  });

  return {
    score: scored.score,
    grade: scored.grade,
    filesScanned: codeFilesCount,
    detectedStack,
    findings,
    summary: scored.summary,
  };
}

function buildDevelopmentAuditReport(
  rootDir: string,
  staticResult: ReturnType<typeof scanCodebaseDirectory>,
  options: {
    ingestFiles?: string[];
    runNative?: boolean;
    againstRef?: string;
  } = {}
): { report: AuditReport; legacy: ReturnType<typeof scanCodebaseDirectory> } {
  const startedAt = new Date().toISOString();
  const fingerprint = computeTargetFingerprint(rootDir);
  const id = `audit_dev_${crypto.randomBytes(5).toString('hex')}`;
  const evidence: Evidence[] = [
    {
      id: 'ev_static_scan',
      kind: 'tool',
      source: 'shipcheck-static-scanner',
      capturedAt: startedAt,
      locator: rootDir,
      excerpt: `Scanned ${staticResult.filesScanned} source files (${staticResult.detectedStack.join(', ') || 'generic'}).`,
      confidence: 'high',
    },
  ];

  const rawFindings: Finding[] = staticResult.findings.map((f, idx) => {
    const evId = `ev_static_f_${idx + 1}`;
    const ruleId = String(f.evidence?.ruleId || `code/${f.category.toLowerCase()}`);
    const confidence =
      f.evidence?.confidence === 'low' || f.evidence?.confidence === 'medium'
        ? f.evidence.confidence
        : 'high';
    const blocker =
      typeof f.evidence?.isBlocker === 'boolean'
        ? f.evidence.isBlocker
        : f.severity === IssueSeverity.CRITICAL;

    evidence.push({
      id: evId,
      kind: 'tool',
      source: 'shipcheck-static-scanner',
      capturedAt: startedAt,
      locator: `${f.file}:${f.line}`,
      excerpt: f.description.slice(0, 240),
      confidence,
    });

    return {
      id: `f_dev_${idx + 1}`,
      ruleId,
      domain: 'development',
      title: f.title,
      description: f.description,
      severity:
        f.severity === IssueSeverity.CRITICAL
          ? 'critical'
          : f.severity === IssueSeverity.HIGH
            ? 'high'
            : f.severity === IssueSeverity.MEDIUM || f.severity === IssueSeverity.WARNING
              ? 'medium'
              : 'info',
      confidence,
      blocker,
      evidenceIds: [evId],
      remediation: f.remediation,
      verificationCriteria: [
        `Fix ${ruleId} in ${f.file}:${f.line} and re-run shipcheck scan.`,
      ],
    };
  });
  const limitations: string[] = [];
  const assumptions: string[] = [
    'Static scanning did not execute untrusted repository code or lifecycle scripts.',
  ];

  if (options.againstRef) {
    try {
      const changed = execFileSync('git', ['diff', '--name-only', `${options.againstRef}...HEAD`], {
        cwd: rootDir,
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'ignore'],
      })
        .split('\n')
        .map((s) => s.trim())
        .filter(Boolean);
      evidence.push({
        id: 'ev_git_diff',
        kind: 'tool',
        source: 'git-diff',
        capturedAt: startedAt,
        locator: `${options.againstRef}...HEAD`,
        excerpt: `${changed.length} file(s) changed against ${options.againstRef}.`,
        confidence: 'high',
      });
    } catch {
      limitations.push(`Could not resolve git diff against ref "${options.againstRef}".`);
    }
  }

  for (const sarifPath of options.ingestFiles ?? []) {
    const resolved = path.resolve(process.cwd(), sarifPath);
    if (!fs.existsSync(resolved)) {  // shipcheck-ignore: scanner sync-io
      throw new Error(`SARIF file not found: ${resolved}`);
    }
    const parsed = parseSarifToAuditData(JSON.parse(fs.readFileSync(resolved, 'utf8')), {  // shipcheck-ignore: scanner sync-io
      domain: 'development',
      capturedAt: startedAt,
    });
    evidence.push(...parsed.evidence);
    rawFindings.push(...parsed.findings);
  }

  const secretFindings = rawFindings.filter((f) =>
    /^(?:ai\/key-exposed-to-client|code\/hardcoded|code\/public-env-secret|code\/bundle-secret-leak|code\/env-file-tracked-in-git)\b/.test(
      f.ruleId
    )
  );

  const safetyFindings = rawFindings.filter((f) => f.blocker && !secretFindings.includes(f));
  const checks: AuditCheck[] = [
    {
      id: 'dev/scan-coverage', title: 'Bounded source scan coverage', domain: 'development',
      required: true,
      status: staticResult.findings.some(f => f.evidence?.ruleId === 'code/incomplete-scan') ? 'unassessed' : 'passed',
      evidenceIds: ['ev_static_scan'],
    },
    {
      id: 'dev/secret-scan',
      title: 'Hardcoded secrets & public env boundary',
      domain: 'development',
      required: true,
      status: secretFindings.length > 0 ? 'failed' : 'passed',
      evidenceIds:
        secretFindings.length > 0
          ? secretFindings.flatMap((f) => f.evidenceIds)
          : ['ev_static_scan'],
    },
    {
      id: 'dev/static-safety',
      title: 'Static security & reliability patterns',
      domain: 'development',
      required: true,
      status: safetyFindings.length > 0 ? 'failed' : 'passed',
      evidenceIds:
        safetyFindings.length > 0
          ? safetyFindings.flatMap((f) => f.evidenceIds)
          : ['ev_static_scan'],
    },
  ];

  // Native checks (typecheck + tests) ONLY run when explicitly opted-in via --with-native
  if (options.runNative) {
    const pkgPath = path.join(rootDir, 'package.json');
    const pkgScripts = fs.existsSync(pkgPath)  // shipcheck-ignore: scanner sync-io
      ? (JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { scripts?: Record<string, string> }).scripts || {}  // shipcheck-ignore: scanner sync-io
      : {};
    const hasPython =
      fs.existsSync(path.join(rootDir, 'pyproject.toml')) ||  // shipcheck-ignore: scanner sync-io
      fs.existsSync(path.join(rootDir, 'requirements.txt'));  // shipcheck-ignore: scanner sync-io
    const hasGo = fs.existsSync(path.join(rootDir, 'go.mod'));  // shipcheck-ignore: scanner sync-io
    const hasRust = fs.existsSync(path.join(rootDir, 'Cargo.toml'));  // shipcheck-ignore: scanner sync-io

    let typecheckCmd: { bin: string; args: string[]; label: string; locator: string } | null = null;
    if (pkgScripts.lint) {
      typecheckCmd = { bin: 'npm', args: ['run', 'lint'], label: 'npm run lint', locator: 'package.json#scripts.lint' };
    } else if (pkgScripts.typecheck) {
      typecheckCmd = { bin: 'npm', args: ['run', 'typecheck'], label: 'npm run typecheck', locator: 'package.json#scripts.typecheck' };
    } else if (fs.existsSync(path.join(rootDir, 'tsconfig.json'))) {  // shipcheck-ignore: scanner sync-io
      typecheckCmd = { bin: 'npx', args: ['tsc', '--noEmit'], label: 'npx tsc --noEmit', locator: 'tsconfig.json' };
    } else if (hasGo && commandExists('go')) {
      typecheckCmd = { bin: 'go', args: ['vet', './...'], label: 'go vet ./...', locator: 'go.mod' };
    } else if (hasRust && commandExists('cargo')) {
      typecheckCmd = { bin: 'cargo', args: ['check'], label: 'cargo check', locator: 'Cargo.toml' };
    } else if (hasPython && commandExists('ruff')) {
      typecheckCmd = { bin: 'ruff', args: ['check', '.'], label: 'ruff check .', locator: 'pyproject.toml' };
    }

    if (typecheckCmd) {
      try {
        execFileSync(typecheckCmd.bin, typecheckCmd.args, {
          cwd: rootDir,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        evidence.push({
          id: 'ev_native_typecheck',
          kind: 'tool',
          source: typecheckCmd.label,
          capturedAt: new Date().toISOString(),
          locator: typecheckCmd.locator,
          excerpt: `${typecheckCmd.label} exited with code 0.`,
          confidence: 'high',
        });
        checks.push({
          id: 'dev/typecheck',
          title: 'Project TypeScript / static check',
          domain: 'development',
          required: true,
          status: 'passed',
          evidenceIds: ['ev_native_typecheck'],
        });
      } catch (err) {
        const errOut = err instanceof Error ? err.message.slice(0, 240) : 'Typecheck failed';
        evidence.push({
          id: 'ev_native_typecheck_err',
          kind: 'tool',
          source: typecheckCmd.label,
          capturedAt: new Date().toISOString(),
          locator: typecheckCmd.locator,
          excerpt: errOut,
          confidence: 'high',
        });
        rawFindings.push({
          id: 'f_dev_typecheck',
          ruleId: 'dev/typecheck-failed',
          domain: 'development',
          title: `Project check failed (${typecheckCmd.label})`,
          description: errOut,
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: ['ev_native_typecheck_err'],
          remediation: `Resolve errors reported by ${typecheckCmd.label}.`,
          verificationCriteria: [`${typecheckCmd.label} exits with code 0.`],
        });
        checks.push({
          id: 'dev/typecheck',
          title: 'Project TypeScript / static check',
          domain: 'development',
          required: true,
          status: 'failed',
          evidenceIds: ['ev_native_typecheck_err'],
        });
      }
    } else {
      checks.push({
        id: 'dev/typecheck',
        title: 'Project TypeScript / static check',
        domain: 'development',
        required: false,
        status: 'not_applicable',
        evidenceIds: ['ev_static_scan'],
      });
    }

    let testCmd: { bin: string; args: string[]; label: string; locator: string } | null = null;
    if (pkgScripts.test) {
      testCmd = { bin: 'npm', args: ['test'], label: 'npm test', locator: 'package.json#scripts.test' };
    } else if (hasGo && commandExists('go')) {
      testCmd = { bin: 'go', args: ['test', './...'], label: 'go test ./...', locator: 'go.mod' };
    } else if (hasRust && commandExists('cargo')) {
      testCmd = { bin: 'cargo', args: ['test'], label: 'cargo test', locator: 'Cargo.toml' };
    } else if (
      (hasPython || fs.existsSync(path.join(rootDir, 'pytest.ini'))) &&  // shipcheck-ignore: scanner sync-io
      commandExists('pytest')
    ) {
      testCmd = { bin: 'pytest', args: ['-q'], label: 'pytest -q', locator: 'pytest' };
    }

    if (testCmd) {
      try {
        execFileSync(testCmd.bin, testCmd.args, {
          cwd: rootDir,
          encoding: 'utf8',
          stdio: ['ignore', 'pipe', 'pipe'],
        });
        evidence.push({
          id: 'ev_native_test',
          kind: 'tool',
          source: testCmd.label,
          capturedAt: new Date().toISOString(),
          locator: testCmd.locator,
          excerpt: `${testCmd.label} passed with exit code 0.`,
          confidence: 'high',
        });
        checks.push({
          id: 'dev/test-suite',
          title: 'Project automated test suite',
          domain: 'development',
          required: true,
          status: 'passed',
          evidenceIds: ['ev_native_test'],
        });
      } catch (err) {
        const errOut = err instanceof Error ? err.message.slice(0, 240) : 'Test suite failed';
        evidence.push({
          id: 'ev_native_test_err',
          kind: 'tool',
          source: testCmd.label,
          capturedAt: new Date().toISOString(),
          locator: testCmd.locator,
          excerpt: errOut,
          confidence: 'high',
        });
        rawFindings.push({
          id: 'f_dev_test',
          ruleId: 'dev/tests-failed',
          domain: 'development',
          title: `Automated test suite failed (${testCmd.label})`,
          description: errOut,
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: ['ev_native_test_err'],
          remediation: `Fix failing tests and re-run ${testCmd.label}.`,
          verificationCriteria: [`${testCmd.label} exits with code 0.`],
        });
        checks.push({
          id: 'dev/test-suite',
          title: 'Project automated test suite',
          domain: 'development',
          required: true,
          status: 'failed',
          evidenceIds: ['ev_native_test_err'],
        });
      }
    } else {
      checks.push({
        id: 'dev/test-suite',
        title: 'Project automated test suite',
        domain: 'development',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: 'No supported test runner or script found (npm test / pytest / go test / cargo test).',
      });
    }
  } else {
    limitations.push(
      'Native typecheck and test suite were not executed in static-only mode; pass --with-native to run them with permission.'
    );
    checks.push(
      {
        id: 'dev/typecheck',
        title: 'Project TypeScript / static check',
        domain: 'development',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: 'Skipped in static-only scan mode (pass --with-native).',
      },
      {
        id: 'dev/test-suite',
        title: 'Project automated test suite',
        domain: 'development',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: 'Skipped in static-only scan mode (pass --with-native).',
      }
    );
  }

  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);
  const completedAt = new Date().toISOString();

  return {
    report: {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id,
      targetFingerprint: fingerprint,
      domains: ['development'],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict,
      checks,
      findings,
      evidence,
      limitations,
      assumptions,
      startedAt,
      completedAt,
    },
    legacy: staticResult,
  };
}

function getLocalStoreDir(rootDir: string): string {
  return path.join(rootDir, '.shipcheck');
}

interface StoredAuditEnvelope {
  command: 'scan' | 'audit-website' | 'audit-business' | 'audit-automation' | 'audit-launch' | 'ingest';
  target: string;
  targetDir?: string;
  meta?: {
    segment?: BusinessSegment;
    stage?: BusinessStage;
    ideaQuery?: string;
    lookbackDays?: number;
    competitorUrls?: string[];
    executeDrills?: boolean;
    allowLocalScans?: boolean;
    liveMode?: boolean;
    startCmd?: string;
    liveUrl?: string;
    mcpToken?: string;
    maxPages?: number;
    probeMedia?: boolean;
    devArg?: string;
    webArg?: string;
    bizArg?: string;
    autoArg?: string;
    notApplicable?: string[];
  };
  report: AuditReport;
}

async function findFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function waitForHttpReady(baseUrl: string, child: ChildProcess, getLogs: () => string, timeoutMs = 25000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  const probeUrls = [`${baseUrl}/api/health`, `${baseUrl}/`];
  let exitInfo: string | null = null;
  child.once('exit', (code, signal) => {
    exitInfo = `code=${code ?? 'null'} signal=${signal ?? 'none'}`;
  });

  while (Date.now() < deadline) {
    if (exitInfo) {
      throw new Error(`Local app exited before becoming ready (${exitInfo}). Output:\n${getLogs()}`);
    }
    for (const url of probeUrls) {
      try {
        const controller = new AbortController();
        const t = setTimeout(() => controller.abort(), 1500);
        const res = await fetch(url, { method: 'GET', signal: controller.signal });
        clearTimeout(t);
        if (res.status < 500) {
          return;
        }
      } catch {
        // Not listening yet
      }
    }
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(`Timed out waiting for local app at ${baseUrl}. Recent output:\n${getLogs()}`);
}

export async function withBootedLocalApp<T>(
  rootDir: string,
  customStartCmd: string | undefined,
  fn: (liveUrl: string) => Promise<T>
): Promise<T> {
  const port = await findFreePort();
  // shipcheck-ignore: intentional ephemeral local dev server URL, not a deployed base URL
  const baseUrl = `http://127.0.0.1:${port}`; // shipcheck-ignore: ephemeral local dev port

  let bin = 'sh';
  let args: string[] = [];
  if (customStartCmd && customStartCmd.trim()) {
    bin = 'sh';
    args = ['-c', customStartCmd.trim()];
  } else {
    const pkgPath = path.join(rootDir, 'package.json');
    if (!fs.existsSync(pkgPath)) {  // shipcheck-ignore: scanner sync-io
      throw new Error('Cannot auto-detect start command without package.json; pass --start "<cmd>".');
    }
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { scripts?: Record<string, string> };  // shipcheck-ignore: scanner sync-io
    const scripts = pkg.scripts ?? {};
    const hasBuiltDist = fs.existsSync(path.join(rootDir, 'dist', 'index.html'));  // shipcheck-ignore: scanner sync-io
    if (hasBuiltDist && scripts.start) {
      bin = 'npm';
      args = ['start'];
    } else if (scripts.dev) {
      bin = 'npm';
      const devScript = scripts.dev.trim();
      if (/^vite(?:\s|$)/i.test(devScript)) {
        args = ['run', 'dev', '--', '--port', String(port), '--host', '127.0.0.1'];
      } else if (/^next\s+dev(?:\s|$)/i.test(devScript)) {
        args = ['run', 'dev', '--', '-p', String(port), '-H', '127.0.0.1'];
      } else {
        args = ['run', 'dev'];
      }
    } else if (scripts.start) {
      bin = 'npm';
      args = ['start'];
    } else {
      throw new Error('No "dev" or "start" script found in package.json; pass --start "<cmd>".');
    }
  }

  const logLines: string[] = [];
  const appendLog = (chunk: Buffer | string) => {
    const parts = chunk.toString('utf8').split('\n').filter(Boolean);
    for (const line of parts) {
      logLines.push(line);
      if (logLines.length > 25) logLines.shift();
    }
  };

  const child = spawn(bin, args, {
    cwd: rootDir,
    detached: true,
    env: {
      ...process.env,
      PORT: String(port),
      ALLOW_LOCAL_SCANS: 'true',
      DISABLE_HMR: 'true',
      ENABLE_DEMO_FIXTURE: process.env.ENABLE_DEMO_FIXTURE ?? 'true',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  child.stdout?.on('data', appendLog);
  child.stderr?.on('data', appendLog);

  try {
    await waitForHttpReady(baseUrl, child, () => logLines.join('\n'));
    return await fn(baseUrl);
  } finally {
    if (child.pid) {
      try {
        process.kill(-child.pid, 'SIGTERM');
      } catch {
        try {
          child.kill('SIGTERM');
        } catch {
          // already exited
        }
      }
      await new Promise((r) => setTimeout(r, 250));
      try {
        process.kill(-child.pid, 'SIGKILL');
      } catch {
        // already exited
      }
    }
  }
}

function mergeDevAndWebsiteReports(devReport: AuditReport, webReport: AuditReport): AuditReport {
  const checks = [...devReport.checks, ...webReport.checks];
  const findings = consolidateFindings([...devReport.findings, ...webReport.findings]);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_live_${crypto.randomBytes(5).toString('hex')}`,
    targetFingerprint: `${devReport.targetFingerprint}|${webReport.targetFingerprint}`,
    domains: ['development', 'website'],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict: evaluateAuditVerdict(checks, findings),
    checks,
    findings,
    evidence: [...devReport.evidence, ...webReport.evidence],
    limitations: Array.from(new Set([...devReport.limitations, ...webReport.limitations])),
    assumptions: Array.from(new Set([...devReport.assumptions, ...webReport.assumptions])),
    startedAt: devReport.startedAt,
    completedAt: new Date().toISOString(),
  };
}

function saveLocalAudit(rootDir: string, envelope: StoredAuditEnvelope): void {
  const dir = getLocalStoreDir(rootDir);
  const auditsDir = path.join(dir, 'audits');
  fs.mkdirSync(auditsDir, { recursive: true });  // shipcheck-ignore: scanner sync-io
  fs.writeFileSync(path.join(dir, 'last-report.json'), JSON.stringify(envelope, null, 2));  // shipcheck-ignore: scanner sync-io
  fs.writeFileSync(  // shipcheck-ignore: scanner sync-io
    path.join(auditsDir, `${envelope.report.id}.json`),
    JSON.stringify(envelope, null, 2)
  );
}

function loadLocalAudit(rootDir: string, auditId?: string): StoredAuditEnvelope | null {
  const dir = getLocalStoreDir(rootDir);
  const filePath = auditId
    ? path.join(dir, 'audits', `${path.basename(auditId)}.json`)
    : path.join(dir, 'last-report.json');
  if (!fs.existsSync(filePath)) return null;  // shipcheck-ignore: scanner sync-io
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as StoredAuditEnvelope;  // shipcheck-ignore: scanner sync-io
}

function buildSyntheticScanRun(
  targetDir: string,
  result: ReturnType<typeof scanCodebaseDirectory>
): ScanRunRecord {
  const now = new Date().toISOString();
  const issues: ScanIssueRecord[] = result.findings.map((f, index) => ({
    id: `static_${index + 1}`,
    scanRunId: 'local_static_audit',
    category: f.category,
    severity: f.severity,
    title: f.title,
    description: f.description,
    remediation: f.remediation,
    pageUrl: f.pageUrl,
    evidence: f.evidence ?? {},
    createdAt: now,
  }));

  return {
    id: 'local_static_audit',
    shareSlug: 'local-static',
    projectId: null,
    ownerId: null,
    isPublic: false,
    targetUrl: `file://${targetDir}`,
    status: ScanStatus.COMPLETED,
    triggerType: TriggerType.MANUAL,
    scanMode: ScanMode.HTTP_CHEERIO,
    score: result.score,
    grade: result.grade as ScanRunRecord['grade'],
    pagesScanned: result.filesScanned,
    durationMs: 0,
    errorMessage: null,
    summary: result.summary,
    startedAt: now,
    completedAt: now,
    createdAt: now,
    issues,
  };
}

function formatAuditReportMarkdown(report: AuditReport, targetLabel: string): string {
  const passed = report.checks.filter((c) => c.status === 'passed').length;
  const failed = report.checks.filter((c) => c.status === 'failed').length;
  const unassessed = report.checks.filter((c) => c.status === 'unassessed' || c.status === 'error').length;

  const lines = [
    `# ShipCheck Audit Report (${report.domains.join(', ')})`,
    ``,
    `- **Report ID:** \`${report.id}\``,
    `- **Schema / Policy:** v${report.schemaVersion} / ${report.policyVersion}`,
    `- **Target:** \`${targetLabel}\``,
    `- **Fingerprint:** \`${report.targetFingerprint}\``,
    `- **Verdict:** **${formatVerdictLabel(report.verdict)}**`,
    `- **Checks:** ${passed} passed, ${failed} failed, ${unassessed} unassessed (${report.checks.length} total)`,
    ``,
  ];

  if (report.findings.length === 0) {
    lines.push('## Findings', '', 'No findings reported.');
  } else {
    lines.push('## Findings', '');
    for (const f of report.findings) {
      lines.push(
        `- **[${f.severity.toUpperCase()}${f.blocker ? ' · BLOCKER' : ''}]** \`${f.ruleId}\` — ${f.title}`
      );
      lines.push(`  - ${f.description}`);
      lines.push(`  - *Fix:* ${f.remediation}`);
    }
  }

  if (report.limitations.length > 0) {
    lines.push('', '## Limitations', '');
    for (const lim of report.limitations) {
      lines.push(`- ${lim}`);
    }
  }

  return lines.join('\n');
}

export function formatAuditReportFixPrompt(report: AuditReport, targetLabel: string): string {
  const verdictLabel = formatVerdictLabel(report.verdict);
  if (report.findings.length === 0) {
    const unassessed = report.checks.filter((c) => c.status === 'unassessed' || c.status === 'error');
    if (unassessed.length > 0) {
      return [
        `Verify the following unassessed ShipCheck checks for "${targetLabel}" (Verdict: ${verdictLabel}):`,
        ...unassessed.map((c, idx) => `${idx + 1}. ${c.id}: ${c.reason || c.title || 'Missing required verification evidence'}`),
      ].join('\n');
    }
    return `All ShipCheck checks passed for "${targetLabel}" (Verdict: ${verdictLabel}). No fixes required.`;
  }

  const evidenceMap = new Map(report.evidence.map((e) => [e.id, e]));
  const lines: string[] = [
    `Fix the following ${report.findings.length} ShipCheck finding(s) for "${targetLabel}" (Verdict: ${verdictLabel}):`,
    '',
  ];

  report.findings.forEach((f, idx) => {
    const firstEv = f.evidenceIds.map((id) => evidenceMap.get(id)).find(Boolean);
    const locator = firstEv?.locator ? ` | Location: ${firstEv.locator}` : '';
    lines.push(
      `${idx + 1}. [${f.severity.toUpperCase()}${f.blocker ? ' · BLOCKER' : ''}] ${f.ruleId}${locator}`,
      `   Issue: ${f.title}`,
      `   Fix: ${f.remediation}`
    );
    if (f.verificationCriteria.length > 0) {
      lines.push(`   Verify: ${f.verificationCriteria[0]}`);
    }
    lines.push('');
  });

  return lines.join('\n').trimEnd();
}

const HOOK_START_MARKER = '# >>> lingonberry-check pre-push hook';
const HOOK_END_MARKER = '# <<< lingonberry-check pre-push hook';

export function managePrePushHook(
  rootDir: string,
  action: 'install' | 'uninstall' | 'status'
): { ok: boolean; hookPath: string; message: string; installed: boolean } {
  let hooksDir = '';
  try {
    const gitHooks = execFileSync('git', ['rev-parse', '--git-path', 'hooks'], {
      cwd: rootDir,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    hooksDir = path.isAbsolute(gitHooks) ? gitHooks : path.resolve(rootDir, gitHooks);
  } catch {
    const fallbackGit = path.join(rootDir, '.git');
    if (!fs.existsSync(fallbackGit)) {  // shipcheck-ignore: scanner sync-io
      return {
        ok: false,
        hookPath: path.join(rootDir, '.git', 'hooks', 'pre-push'),
        message: `Not a git repository (${rootDir}). Run "git init" first.`,
        installed: false,
      };
    }
    hooksDir = path.join(fallbackGit, 'hooks');
  }

  const hookPath = path.join(hooksDir, 'pre-push');
  const existing = fs.existsSync(hookPath) ? fs.readFileSync(hookPath, 'utf8') : '';  // shipcheck-ignore: scanner sync-io
  const hasMarker = existing.includes(HOOK_START_MARKER);

  if (action === 'status') {
    return {
      ok: true,
      hookPath,
      installed: hasMarker,
      message: hasMarker
        ? `ShipCheck pre-push hook is installed at ${hookPath}`
        : `ShipCheck pre-push hook is not installed (${hookPath})`,
    };
  }

  const stripManagedBlock = (raw: string): string => {
    const escapedStart = HOOK_START_MARKER.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const escapedEnd = HOOK_END_MARKER.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(`\\n?${escapedStart}[\\s\\S]*?${escapedEnd}\\n?`, 'g');
    return raw.replace(pattern, '\n').trim();
  };

  if (action === 'uninstall') {
    if (!hasMarker) {
      return {
        ok: true,
        hookPath,
        installed: false,
        message: 'No ShipCheck pre-push hook found to remove.',
      };
    }
    const cleaned = stripManagedBlock(existing);
    if (!cleaned || cleaned === '#!/bin/sh' || cleaned === '#!/usr/bin/env sh') {
      fs.rmSync(hookPath, { force: true });
    } else {
      fs.writeFileSync(hookPath, `${cleaned}\n`, { mode: 0o755 });  // shipcheck-ignore: scanner sync-io
    }
    return {
      ok: true,
      hookPath,
      installed: false,
      message: `Removed ShipCheck pre-push hook from ${hookPath}`,
    };
  }

  const managedBlock = [
    HOOK_START_MARKER,
    '(',
    'echo "[lingonberry-check] Running pre-push secret & safety check..."',
    'if [ -x "./node_modules/.bin/lingonberry-check" ]; then',
    '  ./node_modules/.bin/lingonberry-check . --fail-on critical --no-save',
    'elif [ -f "./packages/shipcheck-cli/dist/shipcheck.mjs" ]; then',
    '  node ./packages/shipcheck-cli/dist/shipcheck.mjs . --fail-on critical --no-save',
    'elif [ -f "./bin/shipcheck.mjs" ]; then',
    '  node ./bin/shipcheck.mjs . --fail-on critical --no-save',
    'else',
    '  echo "[lingonberry-check] No local CLI found. Run "npm install -D lingonberry-check" before pushing." >&2',
    '  exit 2',
    'fi',
    ') || exit $?',
    HOOK_END_MARKER,
  ].join('\n');

  fs.mkdirSync(hooksDir, { recursive: true });  // shipcheck-ignore: scanner sync-io
  const baseBody = existing ? stripManagedBlock(existing) : '';
  const nextContent = baseBody
    ? baseBody.replace(/^(#![^\n]*\n)?/, (shebang) => `${shebang}${managedBlock}\n`)
    : `#!/usr/bin/env sh\nset -e\n\n${managedBlock}\n`;

  fs.writeFileSync(hookPath, nextContent, { mode: 0o755 });  // shipcheck-ignore: scanner sync-io
  try {
    fs.chmodSync(hookPath, 0o755);
  } catch {
    // ignore chmod restrictions on non-POSIX filesystems
  }

  return {
    ok: true,
    hookPath,
    installed: true,
    message: `Installed ShipCheck pre-push hook at ${hookPath}`,
  };
}

function printAuditReportTerminal(report: AuditReport, targetLabel: string): void {
  const passed = report.checks.filter((c) => c.status === 'passed').length;
  const failed = report.checks.filter((c) => c.status === 'failed').length;
  const unassessed = report.checks.filter((c) => c.status === 'unassessed' || c.status === 'error').length;

  console.log(`\nShipCheck Audit — ${targetLabel}`);
  console.log(`Report ID: ${report.id} | Verdict: ${formatVerdictLabel(report.verdict)}`);
  console.log(`Domains: ${report.domains.join(', ')} | Fingerprint: ${report.targetFingerprint}`);
  console.log(`Checks: ${passed} passed · ${failed} failed · ${unassessed} unassessed`);

  console.log('\nChecks:');
  for (const check of report.checks) {
    const tag =
      check.status === 'passed'
        ? '[PASS]'
        : check.status === 'failed'
          ? '[FAIL]'
          : check.status === 'not_applicable'
            ? '[N/A ]'
            : '[UNVR]';
    console.log(`  ${tag} ${check.id}${check.reason ? ` — ${check.reason}` : ''}`);
  }

  const signalHighlights = report.evidence.filter(
    (ev) =>
      ev.id === 'ev_biz_market_30d' ||
      ev.source.startsWith('market-') ||
      ev.source === 'shipcheck-competitor-probe' ||
      ev.source === 'shipcheck-offer-inspector'
  );
  if (signalHighlights.length > 0) {
    console.log('\nSignals & Evidence:');
    for (const ev of signalHighlights.slice(0, 8)) {
      const label = ev.source.replace(/^market-/, '').replace(/^shipcheck-/, '');
      const loc = ev.locator && /^https?:\/\//i.test(ev.locator) ? ` (${ev.locator})` : '';
      console.log(`  [${label}] ${ev.excerpt || ev.locator || ev.id}${loc}`);
    }
  }

  if (report.findings.length > 0) {
    console.log('\nFindings:');
    for (const f of report.findings) {
      console.log(
        `  [${f.severity.toUpperCase()}${f.blocker ? ':BLOCKER' : ''}] ${f.ruleId} — ${f.title}`
      );
      console.log(`    ${f.description}`);
    }
  } else {
    console.log('\n0 findings recorded.');
  }

  if (report.limitations.length > 0) {
    console.log('\nLimitations:');
    for (const lim of report.limitations) {
      console.log(`  - ${lim}`);
    }
  }
  console.log('');
}

function outputAuditReport(
  report: AuditReport,
  targetLabel: string,
  format: CliFormat,
  legacy?: ReturnType<typeof scanCodebaseDirectory>,
  targetDir?: string
): void {
  if (format === 'prompt') {
    console.log(formatAuditReportFixPrompt(report, targetLabel));
  } else if (format === 'json') {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === 'sarif') {
    if (legacy && targetDir) {
      console.log(JSON.stringify(buildSarifReport(buildSyntheticScanRun(targetDir, legacy)), null, 2));
    } else {
      console.log(
        JSON.stringify(
          {
            $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
            version: '2.1.0',
            runs: [
              {
                tool: { driver: { name: 'ShipCheck', version: report.schemaVersion } },
                invocations: [{ executionSuccessful: true, properties: { verdict: report.verdict } }],
                results: report.findings.map((f) => ({
                  ruleId: f.ruleId,
                  level: f.severity === 'critical' || f.severity === 'high' ? 'error' : f.severity === 'info' ? 'note' : 'warning',
                  message: { text: `${f.title}: ${f.description}` },
                })),
              },
            ],
          },
          null,
          2
        )
      );
    }
  } else if (format === 'markdown') {
    console.log(formatAuditReportMarkdown(report, targetLabel));
  } else {
    printAuditReportTerminal(report, targetLabel);
  }
}

function extractFlagValue(argv: string[], flag: string): string | undefined {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === flag && argv[i + 1]) return argv[i + 1];
    if (arg.startsWith(`${flag}=`)) return arg.slice(flag.length + 1);
  }
  return undefined;
}

function extractAllFlagValues(argv: string[], flag: string): string[] {
  const values: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === flag && argv[i + 1]) {
      values.push(argv[i + 1]);
    } else if (arg.startsWith(`${flag}=`)) {
      values.push(arg.slice(flag.length + 1));
    }
  }
  return values;
}

function parseHeaderFlags(values: string[]): Record<string, string> | undefined {
  if (values.length === 0) return undefined;
  const raw: Record<string, string> = {};
  for (const item of values) {
    const idx = item.indexOf(':');
    if (idx > 0) {
      const key = item.slice(0, idx).trim();
      const val = item.slice(idx + 1).trim();
      if (key && val) raw[key] = val;
    }
  }
  return sanitizeAuthHeaders(raw);
}

function extractPositionalArgs(argv: string[]): string[] {
  const valueFlags = new Set([
    '--format',
    '--fail-on',
    '--against',
    '--policy',
    '--ingest',
    '--max-pages',
    '--auth-header',
    '--competitor',
    '--segment',
    '--stage',
    '--idea',
    '--days',
    '--dev',
    '--web',
    '--biz',
    '--auto',
    '--not-applicable',
    '--start',
    '--url',
    '--mcp-token',
  ]);
  const positionals: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (valueFlags.has(arg)) {
      i += 1;
      continue;
    }
    if (arg.startsWith('-')) continue;
    positionals.push(arg);
  }
  return positionals;
}

// Shared gate: fail when verdict blocked, when score < --min-score, or when
// --fail-on threshold is breached. Returns exit code (0/1/2/3/4) or null to
// let the caller fall through to its own exit logic.
function applyCliGate(report: AuditReport, score: number, {
  failOn,
  minScore,
  baselinePath,
  writeBaseline,
}: {
  failOn: FailThreshold;
  minScore: number;
  baselinePath?: string;
  writeBaseline: boolean;
}): number | null {
  const hasBlocker = report.findings.some((f) => f.blocker);
  if (hasBlocker) {
    return 1;
  }

  if (minScore >= 0 && score < minScore) {
    return 1;
  }

  const hasCritical = report.findings.some((f) => f.severity === 'critical');
  const hasWarning = report.findings.some((f) => f.severity === 'medium' || f.severity === 'high');
  if (failOn === 'critical' && hasCritical) {
    return 1;
  }
  if (failOn === 'warning' && (hasCritical || hasWarning)) {
    return 1;
  }

  return null;
}


function printHelp(): void {
  console.log(`ShipCheck CLI — Evidence-First Verification Gate (Schema v${AUDIT_SCHEMA_VERSION})

Quick Start:
  npx lingonberry-check .                   Static repo audit (safe; never runs repo scripts)
  npx lingonberry-check idea "your topic"   Live 30d+12m demand + competitor pricing probe
  npx lingonberry-check . --with-native                         Full repo audit + native typecheck/test suite
  npx lingonberry-check . --live                                Static repo audit + boot app & run live Playwright audit
  npx lingonberry-check https://your-app.com                  Live website, video/audio & Web Vitals runtime audit
  npx lingonberry-check . --fix-prompt                          Copy-ready fix prompt for Claude Code / Cursor / Codex
  npx lingonberry-check hook install                          Install 2s pre-push git secret/safety hook
  npx lingonberry-check eval                                  Run 16-case ground-truth verification eval suite

Commands:
  lingonberry-check scan [dir] [--with-native] [--live] [--start "<cmd>"] [--url <url>] [--ingest <sarif>] [--fix-prompt] [--format terminal|json|markdown|sarif|prompt]
  lingonberry-check idea "<topic>" [--days 30] [--competitor <url>] [--segment smb|mid_market|enterprise] [--fix-prompt]
  lingonberry-check hook <install|uninstall|status>
  lingonberry-check verify --against <git-ref> [--with-native] [--fix-prompt] [--format terminal|json|markdown|prompt]
  lingonberry-check audit website <url> [--allow-local] [--max-pages <n>] [--auth-header "Key: Value"] [--no-media] [--fix-prompt]
  lingonberry-check audit business [<offer.md|offer.json|url>] [--idea "<query>"] [--days <n>] [--competitor <url>] [--segment smb|mid_market|enterprise] [--stage launched|prelaunch|idea] [--allow-local]
  lingonberry-check audit automation <workflow.json|mcp-url|dir> [--execute-drills] [--mcp-token <token>] [--allow-local]
  lingonberry-check audit launch <target> [--live] [--start "<cmd>"] [--dev <dir|report.json>] [--web <url|report.json>] [--biz <offer|report.json>] [--auto <workflow|report.json>] [--not-applicable <domain>]
  lingonberry-check eval [--format terminal|json]
  lingonberry-check ingest <sarif-file> [--fix-prompt] [--format terminal|json|markdown|prompt]
  lingonberry-check gate [--policy release|standard|strict] [audit-id]
  lingonberry-check report [--fix-prompt] [--format terminal|json|markdown|sarif|prompt] [audit-id]
  lingonberry-check recheck [audit-id] [--with-native] [--execute-drills] [--fix-prompt] [--format terminal|json|markdown|prompt]

Global options:
  --config <file>          JSON config file overriding CLI flags (minScore, failOn, baselinePath, writeBaseline)
  --min-score <n>          Fail (exit 1) when report score is below n
  --baseline <file>        Compare against a saved baseline JSON; fail if score regressed below it
  --write-baseline         Persist current score/findings to .shipcheck/baseline.json after the scan
  --fail-on <none|critical|warning>  Fail on blockers/critical (critical) or also medium/high (warning)

Exit codes:
  0  Policy passed (READY or allowed NEEDS WORK)
  1  Blocked (confirmed blocker or failed mandatory check)
  2  Usage error or invalid target
  3  Execution error
  4  Insufficient evidence (UNVERIFIED or stale fingerprint)
`);
}

function loadJsonReportOrNull(filePath: string): AuditReport | null {
  const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as {  // shipcheck-ignore: scanner sync-io
    schemaVersion?: string;
    checks?: unknown;
    report?: AuditReport;
  };
  if (parsed?.report && typeof parsed.report === 'object' && Array.isArray(parsed.report.checks)) {
    return parsed.report;
  }
  if (parsed?.schemaVersion && Array.isArray(parsed.checks)) {
    return parsed as unknown as AuditReport;
  }
  return null;
}

async function runCli(argv: string[]): Promise<number> {
  if (argv.includes('--help') || argv.includes('-h')) {
    printHelp();
    return 0;
  }

  const fixPromptMode = argv.includes('--fix-prompt');
  const rawFormat = fixPromptMode ? 'prompt' : extractFlagValue(argv, '--format') || 'terminal';
  const format = rawFormat as CliFormat;
  if (!['terminal', 'json', 'markdown', 'sarif', 'prompt'].includes(format)) {
    console.error(`Unsupported format: ${format}`);
    return 2;
  }

  const failOn = (extractFlagValue(argv, '--fail-on') || 'none') as FailThreshold;
  const minScoreRaw = extractFlagValue(argv, '--min-score');
  const minScore = minScoreRaw === undefined ? -1 : Number(minScoreRaw);
  const configPath = extractFlagValue(argv, '--config');
  const baselinePath = extractFlagValue(argv, '--baseline');
  const writeBaseline = argv.includes('--write-baseline');
  const runNative = argv.includes('--with-native');
  const liveMode = argv.includes('--live') || Boolean(extractFlagValue(argv, '--start'));
  const startCmd = extractFlagValue(argv, '--start');
  const targetUrlFlag = extractFlagValue(argv, '--url');
  const mcpToken = extractFlagValue(argv, '--mcp-token') || process.env.SHIPCHECK_MCP_TOKEN;
  const executeDrills = argv.includes('--execute-drills');
  const allowLocalScans = argv.includes('--allow-local') || process.env.ALLOW_LOCAL_SCANS === 'true';
  const probeMedia = !argv.includes('--no-media');
  const authHeaders = parseHeaderFlags(extractAllFlagValues(argv, '--auth-header'));
  const saveEnabled = !argv.includes('--no-save');
  const ingestFiles = extractAllFlagValues(argv, '--ingest');
  const positionals = extractPositionalArgs(argv);
  let configOverrides: { minScore?: number; failOn?: FailThreshold; baselinePath?: string; writeBaseline?: boolean } = {};
  if (configPath) {
    try {
      const cfg = JSON.parse(fs.readFileSync(path.resolve(process.cwd(), configPath), 'utf8'));  // shipcheck-ignore: scanner sync-io
      if (typeof cfg.minScore === 'number') configOverrides.minScore = cfg.minScore;
      if (cfg.failOn && ['none', 'critical', 'warning'].includes(cfg.failOn)) {
        configOverrides.failOn = cfg.failOn as FailThreshold;
      }
      if (typeof cfg.baselinePath === 'string') configOverrides.baselinePath = cfg.baselinePath;
      if (cfg.writeBaseline === true) configOverrides.writeBaseline = true;
    } catch {
      console.error(`Failed to read config file: ${configPath}`);
      return 2;
    }
  }
  const effectiveMinScore = configOverrides.minScore ?? minScore;
  const effectiveFailOn = configOverrides.failOn ?? failOn;
  const effectiveBaselinePath = configOverrides.baselinePath ?? baselinePath;
  const effectiveWriteBaseline = configOverrides.writeBaseline ?? writeBaseline;


  const knownSubcommands = new Set([
    'scan',
    'verify',
    'audit',
    'idea',
    'hook',
    'eval',
    'ingest',
    'gate',
    'report',
    'recheck',
  ]);
  const firstPos = positionals[0];
  let subcommand = 'scan';
  let args = positionals;
  let forcedIdeaTopic: string | undefined;

  if (firstPos && (firstPos.startsWith('http://') || firstPos.startsWith('https://'))) {
    subcommand = 'audit';
    args = ['website', firstPos, ...positionals.slice(1)];
  } else if (firstPos && (firstPos.endsWith('.sarif') || firstPos.endsWith('.sarif.json'))) {
    subcommand = 'ingest';
    args = positionals;
  } else if (firstPos === 'idea') {
    const ideaTopic = extractFlagValue(argv, '--idea') || positionals.slice(1).join(' ').trim();
    if (!ideaTopic) {
      console.error('Usage: lingonberry-check idea "<topic>" [--days 30] [--competitor <url>] [--fix-prompt]');
      return 2;
    }
    subcommand = 'audit';
    args = ['business', ideaTopic];
    forcedIdeaTopic = ideaTopic;
  } else if (firstPos && knownSubcommands.has(firstPos)) {
    subcommand = firstPos;
    args = positionals.slice(1);
  }

  if (subcommand === 'hook') {
    const action = (args[0] || 'status') as 'install' | 'uninstall' | 'status';
    if (!['install', 'uninstall', 'status'].includes(action)) {
      console.error('Usage: lingonberry-check hook <install|uninstall|status>');
      return 2;
    }
    const res = managePrePushHook(process.cwd(), action);
    if (!res.ok) {
      console.error(res.message);
      return 2;
    }
    console.log(res.message);
    return 0;
  }

  if (subcommand === 'eval') {
    try {
      const summary = await runShipCheckEvalSuite();
      if (format === 'json') {
        console.log(JSON.stringify(summary, null, 2));
      } else {
        console.log(`\nShipCheck Ground-Truth Evaluation Suite (${summary.benchmarkVersion})`);
        console.log(
          `Cases: ${summary.passedCases}/${summary.totalCases} passed | Verdict Accuracy: ${summary.verdictAccuracyPct}% | False Ready: ${summary.falseReadyCount} | Blocker Recall: ${summary.blockerRecallPct}% | Time: ${summary.totalDurationMs}ms\n`
        );
        for (const r of summary.results) {
          const tag = r.passed ? '[PASS]' : '[FAIL]';
          console.log(
            `  ${tag} ${r.id} (${r.domain}) -> ${r.actualVerdict} (expected ${r.expectedVerdict}, ${r.durationMs}ms)${r.notes ? ` — ${r.notes}` : ''}`
          );
        }
        console.log('');
      }
      return summary.verdictAccuracyPct === 100 && summary.falseReadyCount === 0 ? 0 : 1;
    } catch (err) {
      console.error(err instanceof Error ? err.message : 'Eval suite execution failed.');
      return 3;
    }
  }

  if (subcommand === 'scan' || subcommand === 'verify') {
    const targetDir = path.resolve(process.cwd(), args[0] || '.');
    if (!fs.existsSync(targetDir)) {  // shipcheck-ignore: scanner sync-io
      console.error(`Target directory does not exist: ${targetDir}`);
      return 2;
    }
    const againstRef = extractFlagValue(argv, '--against');
    if (subcommand === 'verify' && !againstRef) {
      console.error('Usage: lingonberry-check verify --against <git-ref>');
      return 2;
    }

    const staticResult = scanCodebaseDirectory(targetDir);
    const { report: devReport, legacy } = buildDevelopmentAuditReport(targetDir, staticResult, {
      ingestFiles,
      runNative,
      againstRef,
    });

    let report = devReport;
    const maxPages = Number(extractFlagValue(argv, '--max-pages')) || 3;

    if (liveMode || targetUrlFlag) {
      try {
        const runLiveCheck = async (urlToAudit: string, allowLocal: boolean): Promise<AuditReport> => {
          const webStart = new Date().toISOString();
          const webOut = await runDualModeAudit(urlToAudit, {
            allowLocalScans: allowLocal,
            maxPages,
            authHeaders,
            probeMedia,
          });
          return buildWebsiteAuditReport({
            id: `audit_web_${crypto.randomBytes(5).toString('hex')}`,
            targetUrl: urlToAudit,
            scanMode: webOut.scanMode,
            issues: webOut.issues,
            summary: webOut.summary,
            pagesScanned: webOut.pagesScanned,
            maxPages,
            startedAt: webStart,
            completedAt: new Date().toISOString(),
          });
        };

        const webReport = targetUrlFlag
          ? await runLiveCheck(targetUrlFlag, allowLocalScans || /^https?:\/\/(?:127\.0\.0\.1|localhost)/i.test(targetUrlFlag))
          : await withBootedLocalApp(targetDir, startCmd, (liveUrl) => runLiveCheck(liveUrl, true));

        report = mergeDevAndWebsiteReports(devReport, webReport);
      } catch (err) {
        console.error(err instanceof Error ? err.message : 'Live runtime verification failed.');
        return 3;
      }
    }

    if (saveEnabled) {
      saveLocalAudit(targetDir, {
        command: 'scan',
        target: targetDir,
        targetDir,
        meta: {
          liveMode,
          startCmd,
          liveUrl: targetUrlFlag,
          maxPages,
          probeMedia,
          allowLocalScans,
        },
        report,
      });
    }

    // --write-baseline: persist current score/findings for future --baseline comparisons
    const legacyScore = legacy.score;
    if (writeBaseline) {
      try {
        const baseline = {
          score: legacyScore,
          verdict: report.verdict,
          findingCount: report.findings.length,
          blockerCount: report.findings.filter((f) => f.blocker).length,
          targetFingerprint: report.targetFingerprint,
          updatedAt: new Date().toISOString(),
        };
        const baselineDir = path.join(targetDir, '.shipcheck');
        fs.mkdirSync(baselineDir, { recursive: true });  // shipcheck-ignore: scanner sync-io
        fs.writeFileSync(path.join(baselineDir, 'baseline.json'), JSON.stringify(baseline, null, 2));  // shipcheck-ignore: scanner sync-io
      } catch {
        // Non-fatal: baseline write failure does not fail the scan
      }
    }

    // --baseline: fail if current score regressed below the saved baseline
    if (baselinePath) {
      try {
        const baselineRaw = fs.readFileSync(path.resolve(process.cwd(), baselinePath), 'utf8');  // shipcheck-ignore: scanner sync-io
        const baseline = JSON.parse(baselineRaw);
        if (
          typeof baseline.score === 'number' &&
          legacyScore < baseline.score
        ) {
          console.error(
            `Baseline regression: score ${legacyScore} is below baseline ${baseline.score} (${baselinePath}).`
          );
          return 1;
        }
      } catch {
        // Missing/unreadable baseline is not a failure; treat as first run
      }
    }

    outputAuditReport(report, path.basename(targetDir), format, legacy, targetDir);

    const gateResult = applyCliGate(report, legacyScore, {
      failOn: effectiveFailOn,
      minScore: effectiveMinScore,
      baselinePath: effectiveBaselinePath,
      writeBaseline: effectiveWriteBaseline,
    });
    if (gateResult !== null) return gateResult;


    if (report.checks.some((c) => c.id === 'dev/scan-coverage' && c.status !== 'passed')) return 4;
    return exitCodeForVerdict(report.verdict, { findings: report.findings });
  }

  if (subcommand === 'audit') {
    const domain = args[0];
    const ideaFlag = forcedIdeaTopic || extractFlagValue(argv, '--idea');
    const daysFlag = extractFlagValue(argv, '--days');
    const target = args[1] || (domain === 'business' && ideaFlag ? ideaFlag : undefined);
    if (!domain || !target) {
      console.error('Usage: lingonberry-check audit <website|development|business|automation|launch> <target>');
      return 2;
    }

    if (domain === 'development') {
      const targetDir = path.resolve(process.cwd(), target);
      if (!fs.existsSync(targetDir)) {  // shipcheck-ignore: scanner sync-io
        console.error(`Target directory does not exist: ${targetDir}`);
        return 2;
      }
      const staticResult = scanCodebaseDirectory(targetDir);
      const { report, legacy } = buildDevelopmentAuditReport(targetDir, staticResult, {
        ingestFiles,
        runNative,
      });
      if (saveEnabled) {
        saveLocalAudit(process.cwd(), { command: 'scan', target: targetDir, targetDir, report });
      }
      outputAuditReport(report, path.basename(targetDir), format, legacy, targetDir);
      return exitCodeForVerdict(report.verdict, { findings: report.findings });
    }

    if (domain === 'business') {
      try {
        const competitorFlags = extractAllFlagValues(argv, '--competitor');
        const segmentFlag = extractFlagValue(argv, '--segment') as BusinessSegment | undefined;
        const stageFlag = (forcedIdeaTopic ? 'idea' : extractFlagValue(argv, '--stage')) as BusinessStage | undefined;
        const parsedDays = daysFlag ? Number(daysFlag) : undefined;
        const lookbackDays = parsedDays && Number.isFinite(parsedDays) ? parsedDays : undefined;

        let bizInput: Partial<import('../backend/src/scanner/businessEngine.ts').BusinessAuditInput> & { targetLabel: string };
        if (/^https?:\/\//i.test(target)) {
          bizInput = {
            targetLabel: target,
            offerUrl: target,
          };
        } else {
          const resolved = path.resolve(process.cwd(), target);
          if (fs.existsSync(resolved) && fs.statSync(resolved).isFile()) {  // shipcheck-ignore: scanner sync-io
            bizInput = parseBusinessOfferContent(fs.readFileSync(resolved, 'utf8'), path.basename(resolved));  // shipcheck-ignore: scanner sync-io
          } else if (stageFlag === 'idea' || Boolean(ideaFlag)) {
            bizInput = {
              targetLabel: ideaFlag || target,
              ideaQuery: ideaFlag || target,
              stage: 'idea',
            };
          } else {
            console.error(`Business offer file not found: ${resolved}`);
            return 2;
          }
        }

        const mergedCompetitors =
          competitorFlags.length > 0
            ? [...(bizInput.competitorUrls ?? []), ...competitorFlags]
            : bizInput.competitorUrls;

        const effectiveStage = stageFlag || bizInput.stage || (ideaFlag ? 'idea' : undefined);
        const effectiveIdeaQuery = ideaFlag || bizInput.ideaQuery;

        const report = await runBusinessAudit({
          ...bizInput,
          ...(effectiveIdeaQuery ? { ideaQuery: effectiveIdeaQuery } : {}),
          ...(lookbackDays || bizInput.lookbackDays ? { lookbackDays: lookbackDays ?? bizInput.lookbackDays } : {}),
          stage: effectiveStage,
          segment: segmentFlag || bizInput.segment,
          competitorUrls: mergedCompetitors,
          allowLocalScans,
          authHeaders,
        });

        if (saveEnabled) {
          saveLocalAudit(process.cwd(), {
            command: 'audit-business',
            target,
            meta: {
              stage: effectiveStage,
              ideaQuery: effectiveIdeaQuery,
              lookbackDays: lookbackDays ?? bizInput.lookbackDays,
              segment: segmentFlag || bizInput.segment,
              competitorUrls: mergedCompetitors,
              allowLocalScans,
            },
            report,
          });
        }
        outputAuditReport(report, target, format);

        const domainGateResult = applyCliGate(report, -1, {
          failOn: effectiveFailOn,
          minScore: effectiveMinScore,
          baselinePath: effectiveBaselinePath,
          writeBaseline: effectiveWriteBaseline,
        });
        if (domainGateResult !== null) return domainGateResult;

        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : 'Business audit execution failed.');
        return 3;
      }
    }

    if (domain === 'automation') {
      try {
        let report: AuditReport;
        let displayLabel = target;
        let storedTarget = target;

        if (/^https?:\/\//i.test(target)) {
          report = await auditMcpEndpoint(target, {
            targetLabel: target,
            allowLocalScans,
            bearerToken: mcpToken,
            authHeaders,
          });
        } else {
          const resolved = path.resolve(process.cwd(), target);
          if (!fs.existsSync(resolved)) {  // shipcheck-ignore: scanner sync-io
            console.error(`Automation target not found: ${resolved}`);
            return 2;
          }
          storedTarget = resolved;
          if (fs.statSync(resolved).isDirectory()) {  // shipcheck-ignore: scanner sync-io
            displayLabel = path.basename(resolved);
            report = await auditAgentCodebase(resolved, {
              allowLocalScans,
              mcpToken,
            });
          } else {
            const parsed = JSON.parse(fs.readFileSync(resolved, 'utf8')) as  // shipcheck-ignore: scanner sync-io
              | AutomationWorkflowSpec
              | { mcpServers?: Record<string, { url?: string; command?: string }> };
            if ('mcpServers' in parsed && parsed.mcpServers && typeof parsed.mcpServers === 'object') {
              const httpEntries = Object.entries(parsed.mcpServers).filter(
                ([, cfg]) => cfg?.url && /^https?:\/\//i.test(cfg.url)
              );
              if (httpEntries.length > 0 && httpEntries[0][1].url) {
                displayLabel = `${httpEntries[0][0]} (${path.basename(resolved)})`;
                report = await auditMcpEndpoint(httpEntries[0][1].url, {
                  targetLabel: httpEntries[0][0],
                  allowLocalScans,
                  bearerToken: mcpToken,
                  authHeaders,
                });
              } else {
                report = await auditAgentCodebase(path.dirname(resolved), {
                  allowLocalScans,
                  mcpToken,
                });
              }
            } else {
              const workflow = parsed as AutomationWorkflowSpec;
              displayLabel = workflow.name || path.basename(resolved);
              report = await runAutomationAudit({
                targetLabel: displayLabel,
                workflow,
                executeDrills,
                allowLocalScans,
              });
            }
          }
        }

        if (saveEnabled) {
          saveLocalAudit(process.cwd(), {
            command: 'audit-automation',
            target: storedTarget,
            meta: { executeDrills, allowLocalScans, mcpToken },
            report,
          });
        }
        outputAuditReport(report, displayLabel, format);
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : 'Automation audit execution failed.');
        return 3;
      }
    }

    if (domain === 'launch') {
      try {
        const domainReports: AuditReport[] = [];
        const devArg = extractFlagValue(argv, '--dev') ?? (!/^https?:\/\//i.test(target) && fs.existsSync(path.resolve(process.cwd(), target)) && fs.statSync(path.resolve(process.cwd(), target)).isDirectory() ? target : undefined);  // shipcheck-ignore: scanner sync-io
        const webArg = extractFlagValue(argv, '--web') ?? (/^https?:\/\//i.test(target) ? target : undefined);
        const bizArg = extractFlagValue(argv, '--biz');
        const autoArg = extractFlagValue(argv, '--auto');
        const notApplicable = extractAllFlagValues(argv, '--not-applicable')
          .flatMap((v) => v.split(','))
          .map((s) => s.trim())
          .filter((s): s is 'development' | 'website' | 'business' | 'automation' =>
            ['development', 'website', 'business', 'automation'].includes(s)
          );
        const maxPages = Number(extractFlagValue(argv, '--max-pages')) || 3;

        if (devArg) {
          const resolvedDev = path.resolve(process.cwd(), devArg);
          if (fs.statSync(resolvedDev).isFile()) {  // shipcheck-ignore: scanner sync-io
            const loaded = loadJsonReportOrNull(resolvedDev);
            if (loaded) domainReports.push(loaded);
          } else {
            const staticRes = scanCodebaseDirectory(resolvedDev);
            domainReports.push(
              buildDevelopmentAuditReport(resolvedDev, staticRes, { ingestFiles, runNative }).report
            );
          }
        }

        if (!webArg && (liveMode || startCmd) && devArg && fs.existsSync(path.resolve(process.cwd(), devArg)) && fs.statSync(path.resolve(process.cwd(), devArg)).isDirectory()) {  // shipcheck-ignore: scanner sync-io
          const resolvedDevDir = path.resolve(process.cwd(), devArg);
          await withBootedLocalApp(resolvedDevDir, startCmd, async (liveUrl) => {
            const webStart = new Date().toISOString();
            const webOut = await runDualModeAudit(liveUrl, {
              allowLocalScans: true,
              maxPages,
              authHeaders,
              probeMedia,
            });
            domainReports.push(
              buildWebsiteAuditReport({
                id: `audit_web_${crypto.randomBytes(5).toString('hex')}`,
                targetUrl: liveUrl,
                scanMode: webOut.scanMode,
                issues: webOut.issues,
                summary: webOut.summary,
                pagesScanned: webOut.pagesScanned,
                maxPages,
                startedAt: webStart,
                completedAt: new Date().toISOString(),
              })
            );
          });
        }

        if (webArg) {
          if (/^https?:\/\//i.test(webArg)) {
            const webStart = new Date().toISOString();
            const webOut = await runDualModeAudit(webArg, {
              allowLocalScans,
              maxPages,
              authHeaders,
              probeMedia,
            });
            domainReports.push(
              buildWebsiteAuditReport({
                id: `audit_web_${crypto.randomBytes(5).toString('hex')}`,
                targetUrl: webArg,
                scanMode: webOut.scanMode,
                issues: webOut.issues,
                summary: webOut.summary,
                pagesScanned: webOut.pagesScanned,
                maxPages,
                startedAt: webStart,
                completedAt: new Date().toISOString(),
              })
            );
          } else {
            const loaded = loadJsonReportOrNull(path.resolve(process.cwd(), webArg));
            if (loaded) domainReports.push(loaded);
          }
        }

        if (bizArg) {
          if (/^https?:\/\//i.test(bizArg)) {
            domainReports.push(
              await runBusinessAudit({ targetLabel: bizArg, offerUrl: bizArg, allowLocalScans, authHeaders })
            );
          } else {
            const resolvedBiz = path.resolve(process.cwd(), bizArg);
            const rawBiz = fs.readFileSync(resolvedBiz, 'utf8');  // shipcheck-ignore: scanner sync-io
            const loaded = resolvedBiz.endsWith('.json') ? loadJsonReportOrNull(resolvedBiz) : null;
            if (loaded) {
              domainReports.push(loaded);
            } else {
              domainReports.push(
                await runBusinessAudit({
                  ...parseBusinessOfferContent(rawBiz, path.basename(resolvedBiz)),
                  allowLocalScans,
                  authHeaders,
                })
              );
            }
          }
        }

        if (autoArg) {
          if (/^https?:\/\//i.test(autoArg)) {
            domainReports.push(
              await auditMcpEndpoint(autoArg, {
                targetLabel: autoArg,
                allowLocalScans,
                bearerToken: mcpToken,
                authHeaders,
              })
            );
          } else {
            const resolvedAuto = path.resolve(process.cwd(), autoArg);
            if (fs.statSync(resolvedAuto).isDirectory()) {  // shipcheck-ignore: scanner sync-io
              domainReports.push(
                await auditAgentCodebase(resolvedAuto, { allowLocalScans, mcpToken })
              );
            } else {
              const loaded = loadJsonReportOrNull(resolvedAuto);
              if (loaded) {
                domainReports.push(loaded);
              } else {
                const workflow = JSON.parse(fs.readFileSync(resolvedAuto, 'utf8')) as AutomationWorkflowSpec;  // shipcheck-ignore: scanner sync-io
                domainReports.push(
                  await runAutomationAudit({
                    targetLabel: workflow.name || path.basename(resolvedAuto),
                    workflow,
                    executeDrills,
                    allowLocalScans,
                  })
                );
              }
            }
          }
        }

        const report = composeCompleteLaunchAudit({
          targetLabel: target,
          domainReports,
          notApplicableDomains: notApplicable,
        });

        if (saveEnabled) {
          saveLocalAudit(process.cwd(), {
            command: 'audit-launch',
            target,
            meta: {
              devArg,
              webArg,
              bizArg,
              autoArg,
              notApplicable,
              maxPages,
              probeMedia,
              executeDrills,
              allowLocalScans,
              liveMode,
              startCmd,
            },
            report,
          });
        }
        outputAuditReport(report, target, format);
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : 'Complete launch audit failed.');
        return 3;
      }
    }

    if (domain !== 'website') {
      console.error(`Unknown audit domain "${domain}".`);
      return 2;
    }

    const startedAt = new Date().toISOString();
    const maxPages = Number(extractFlagValue(argv, '--max-pages')) || 3;
    try {
      const auditOut = await runDualModeAudit(target, {
        allowLocalScans,
        maxPages,
        authHeaders,
        probeMedia,
      });
      const completedAt = new Date().toISOString();
      const id = `audit_web_${crypto.randomBytes(5).toString('hex')}`;
      const report = buildWebsiteAuditReport({
        id,
        targetUrl: target,
        scanMode: auditOut.scanMode,
        issues: auditOut.issues,
        summary: auditOut.summary,
        pagesScanned: auditOut.pagesScanned,
        maxPages,
        startedAt,
        completedAt,
      });

      if (saveEnabled) {
        saveLocalAudit(process.cwd(), {
          command: 'audit-website',
          target,
          meta: { maxPages, probeMedia, allowLocalScans },
          report,
        });
      }

      outputAuditReport(report, target, format);
      return exitCodeForVerdict(report.verdict, { findings: report.findings });
    } catch (err) {
      console.error(err instanceof Error ? err.message : 'Website audit execution failed.');
      return 3;
    }
  }

  if (subcommand === 'ingest') {
    const sarifFile = args[0];
    if (!sarifFile) {
      console.error('Usage: lingonberry-check ingest <path-to-sarif.json>');
      return 2;
    }
    const resolved = path.resolve(process.cwd(), sarifFile);
    if (!fs.existsSync(resolved)) {  // shipcheck-ignore: scanner sync-io
      console.error(`SARIF file not found: ${resolved}`);
      return 2;
    }
    const startedAt = new Date().toISOString();
    const parsed = parseSarifToAuditData(JSON.parse(fs.readFileSync(resolved, 'utf8')), {  // shipcheck-ignore: scanner sync-io
      domain: 'development',
      capturedAt: startedAt,
    });
    const checks: AuditCheck[] = [
      {
        id: 'dev/external-sarif',
        title: `External SARIF (${parsed.toolName})`,
        domain: 'development',
        required: true,
        status: !parsed.executionSuccessful
          ? 'error'
          : parsed.findings.some((f) => f.blocker)
            ? 'failed'
            : 'passed',
        evidenceIds: parsed.evidence.map((e) => e.id),
      },
    ];
    const report: AuditReport = {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id: `audit_sarif_${crypto.randomBytes(5).toString('hex')}`,
      targetFingerprint: computeTargetFingerprint(process.cwd()),
      domains: ['development'],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict: evaluateAuditVerdict(checks, parsed.findings),
      checks,
      findings: parsed.findings,
      evidence: parsed.evidence,
      limitations: ['Report derived solely from ingested external SARIF artifact.'],
      assumptions: [],
      startedAt,
      completedAt: new Date().toISOString(),
    };

    if (saveEnabled) {
      saveLocalAudit(process.cwd(), {
        command: 'ingest',
        target: resolved,
        targetDir: process.cwd(),
        report,
      });
    }

    outputAuditReport(report, path.basename(resolved), format);
    return exitCodeForVerdict(report.verdict, { findings: report.findings });
  }

  if (subcommand === 'gate') {
    const policy = (extractFlagValue(argv, '--policy') || 'release') as GatePolicy;
    if (!['release', 'standard', 'strict'].includes(policy)) {
      console.error(`Unknown policy "${policy}". Expected release, standard, or strict.`);
      return 2;
    }
    const stored = loadLocalAudit(process.cwd(), args[0]);
    if (!stored) {
      console.error('No saved audit report found. Run "lingonberry-check scan ." or "lingonberry-check audit website <url>" first.');
      return 4;
    }

    let stale = false;
    if (stored.command === 'scan' && stored.targetDir) {
      const currentFingerprint = computeTargetFingerprint(stored.targetDir);
      if (currentFingerprint !== stored.report.targetFingerprint) {
        stale = true;
      }
    }

    const effectiveVerdict = evaluateAuditVerdict(stored.report.checks, stored.report.findings, {
      stale,
    });
    const gateReport: AuditReport = {
      ...stored.report,
      verdict: effectiveVerdict,
      limitations: stale
        ? [
            ...stored.report.limitations,
            'Target files changed after verification; cached evidence has been invalidated.',
          ]
        : stored.report.limitations,
    };

    outputAuditReport(gateReport, stored.target, format);
    return exitCodeForVerdict(effectiveVerdict, { policy, findings: gateReport.findings });
  }

  if (subcommand === 'report') {
    const stored = loadLocalAudit(process.cwd(), args[0]);
    if (!stored) {
      console.error('No saved audit report found in .shipcheck/.');
      return 4;
    }
    outputAuditReport(stored.report, stored.target, format);
    return exitCodeForVerdict(stored.report.verdict, { findings: stored.report.findings });
  }

  if (subcommand === 'recheck') {
    const stored = loadLocalAudit(process.cwd(), args[0]);
    if (!stored) {
      console.error('No prior audit found to recheck.');
      return 4;
    }
    const extraFlags = argv.filter((a) => a.startsWith('-'));
    if (stored.command === 'scan' && stored.targetDir) {
      const recheckArgv = ['scan', stored.targetDir];
      if (stored.meta?.liveMode) recheckArgv.push('--live');
      if (stored.meta?.startCmd) recheckArgv.push('--start', stored.meta.startCmd);
      if (stored.meta?.liveUrl) recheckArgv.push('--url', stored.meta.liveUrl);
      if (stored.meta?.maxPages) recheckArgv.push('--max-pages', String(stored.meta.maxPages));
      if (stored.meta?.probeMedia === false) recheckArgv.push('--no-media');
      if (stored.meta?.allowLocalScans) recheckArgv.push('--allow-local');
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === 'audit-website') {
      const recheckArgv = ['audit', 'website', stored.target];
      if (stored.meta?.maxPages) recheckArgv.push('--max-pages', String(stored.meta.maxPages));
      if (stored.meta?.allowLocalScans) recheckArgv.push('--allow-local');
      if (stored.meta?.probeMedia === false) recheckArgv.push('--no-media');
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === 'audit-business') {
      const recheckArgv = ['audit', 'business', stored.target];
      if (stored.meta?.segment) recheckArgv.push('--segment', stored.meta.segment);
      if (stored.meta?.stage) recheckArgv.push('--stage', stored.meta.stage);
      if (stored.meta?.ideaQuery) recheckArgv.push('--idea', stored.meta.ideaQuery);
      if (stored.meta?.lookbackDays) recheckArgv.push('--days', String(stored.meta.lookbackDays));
      if (stored.meta?.allowLocalScans) recheckArgv.push('--allow-local');
      for (const comp of stored.meta?.competitorUrls ?? []) {
        recheckArgv.push('--competitor', comp);
      }
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === 'audit-automation') {
      const recheckArgv = ['audit', 'automation', stored.target];
      if (stored.meta?.executeDrills) recheckArgv.push('--execute-drills');
      if (stored.meta?.allowLocalScans) recheckArgv.push('--allow-local');
      if (stored.meta?.mcpToken) recheckArgv.push('--mcp-token', stored.meta.mcpToken);
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === 'audit-launch') {
      const recheckArgv = ['audit', 'launch', stored.target];
      if (stored.meta?.devArg) recheckArgv.push('--dev', stored.meta.devArg);
      if (stored.meta?.webArg) recheckArgv.push('--web', stored.meta.webArg);
      if (stored.meta?.bizArg) recheckArgv.push('--biz', stored.meta.bizArg);
      if (stored.meta?.autoArg) recheckArgv.push('--auto', stored.meta.autoArg);
      if (stored.meta?.notApplicable?.length) {
        recheckArgv.push('--not-applicable', stored.meta.notApplicable.join(','));
      }
      if (stored.meta?.liveMode) recheckArgv.push('--live');
      if (stored.meta?.startCmd) recheckArgv.push('--start', stored.meta.startCmd);
      if (stored.meta?.maxPages) recheckArgv.push('--max-pages', String(stored.meta.maxPages));
      if (stored.meta?.probeMedia === false) recheckArgv.push('--no-media');
      if (stored.meta?.executeDrills) recheckArgv.push('--execute-drills');
      if (stored.meta?.allowLocalScans) recheckArgv.push('--allow-local');
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    console.error(`Cannot automatically recheck "${stored.command}" audit without source tool re-run.`);
    return 2;
  }

  printHelp();
  return 2;
}

const resolvedArgv1 = process.argv[1]
  ? (() => {
      try {
        return fs.realpathSync(process.argv[1]);  // shipcheck-ignore: scanner sync-io
      } catch {
        return path.resolve(process.argv[1]);
      }
    })()
  : '';

const isMain =
  process.env.VITEST !== 'true' &&
  (resolvedArgv1.endsWith('shipcheck-code.ts') ||
    resolvedArgv1.endsWith('shipcheck.mjs') ||
    path.basename(resolvedArgv1) === 'lingonberry-check');

if (isMain) {
  runCli(process.argv.slice(2))
    .then((code) => {
      process.exit(code);
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : 'ShipCheck CLI error');
      process.exit(3);
    });
}
