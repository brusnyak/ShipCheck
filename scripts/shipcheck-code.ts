import fs from 'node:fs';
import path from 'node:path';
import { calculateScore } from '../backend/src/scanner/scoring.ts';
import { buildSarifReport } from '../backend/src/scanner/sarif.ts';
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

type CliFormat = 'terminal' | 'json' | 'sarif' | 'markdown';
type FailThreshold = 'none' | 'critical' | 'warning';

interface CliOptions {
  targetDir: string;
  format: CliFormat;
  failOn: FailThreshold;
}

interface StaticFinding extends ScanIssueInput {
  file: string;
  line: number;
}

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  'dist',
  'build',
  '.next',
  'coverage',
  'playwright-report',
  'test-results',
  '.aistudio',
  '.vercel',
]);

const CODE_EXTENSIONS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
]);

function maskValue(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 12) return '****';
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}

function parseArgs(argv: string[]): CliOptions {
  let targetDir = '.';
  let format: CliFormat = 'terminal';
  let failOn: FailThreshold = 'none';

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--format' && argv[i + 1]) {
      const val = argv[i + 1] as CliFormat;
      if (['terminal', 'json', 'sarif', 'markdown'].includes(val)) {
        format = val;
      }
      i += 1;
    } else if (arg.startsWith('--format=')) {
      const val = arg.split('=')[1] as CliFormat;
      if (['terminal', 'json', 'sarif', 'markdown'].includes(val)) {
        format = val;
      }
    } else if (arg === '--fail-on' && argv[i + 1]) {
      const val = argv[i + 1] as FailThreshold;
      if (['none', 'critical', 'warning'].includes(val)) {
        failOn = val;
      }
      i += 1;
    } else if (arg.startsWith('--fail-on=')) {
      const val = arg.split('=')[1] as FailThreshold;
      if (['none', 'critical', 'warning'].includes(val)) {
        failOn = val;
      }
    } else if (!arg.startsWith('-')) {
      targetDir = arg;
    }
  }

  return {
    targetDir: path.resolve(process.cwd(), targetDir),
    format,
    failOn,
  };
}

function collectFiles(rootDir: string): string[] {
  const results: string[] = [];

  function walk(dir: string) {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path.extname(entry.name).toLowerCase();
        if (CODE_EXTENSIONS.has(ext) || entry.name === 'package.json') {
          results.push(fullPath);
        }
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
    norm.includes('.test.') ||
    norm.includes('.spec.') ||
    norm === 'backend/src/scanner/checks.ts' ||
    norm === 'scripts/shipcheck-code.ts'
  );
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content[i] === '\n') line += 1;
  }
  return line;
}

function detectRepoStack(rootDir: string, relFiles: string[]): string[] {
  const stack = new Set<string>();
  const pkgPath = path.join(rootDir, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as {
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
  return Array.from(stack).slice(0, 8);
}

export function scanCodebaseDirectory(rootDir: string): {
  score: number;
  grade: string;
  filesScanned: number;
  detectedStack: string[];
  findings: StaticFinding[];
  summary: ReturnType<typeof calculateScore>['summary'];
} {
  const absFiles = collectFiles(rootDir);
  const relFiles = absFiles.map((f) => path.relative(rootDir, f).replace(/\\/g, '/'));
  const detectedStack = detectRepoStack(rootDir, relFiles);

  const findings: StaticFinding[] = [];
  const passedChecks: string[] = [];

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

  for (let idx = 0; idx < absFiles.length; idx += 1) {
    const absPath = absFiles[idx];
    const relPath = relFiles[idx];
    if (relPath === 'package.json') continue;

    codeFilesCount += 1;
    const content = fs.readFileSync(absPath, 'utf8');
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

    // 1. Secret leak rules (skip test fixtures and scanner rule definitions)
    if (!skipSecurityExamples) {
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

      // 2. Dynamic eval / new Function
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

      // 3. Unsafe SQL string interpolation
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

      // 4. dangerouslySetInnerHTML without obvious sanitization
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

      // 5. Wildcard CORS + credentials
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

    // 6. Focused test left committed (.only)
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

    // 7. Empty catch blocks (zero statements and zero comments inside braces)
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
    }
  }

  // 8. React ErrorBoundary check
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

  // 9. Healthcheck endpoint check
  if (hasBackendServer && !hasHealthEndpoint) {
    findings.push({
      category: IssueCategory.NETWORK,
      severity: IssueSeverity.INFO,
      title: 'No /health or /api/health endpoint detected',
      description: 'Express server does not expose a recognizable health check route for Render/Docker probes.',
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
    passedChecks.push('Zero hardcoded secrets or exposed private env vars');
  }
  if (!findings.some((f) => f.evidence?.ruleId === 'code/sql-injection-risk')) {
    passedChecks.push('No unparameterized SQL query interpolation');
  }
  if (!findings.some((f) => f.evidence?.ruleId === 'code/focused-test-only')) {
    passedChecks.push('No .only() focused test traps committed');
  }

  // Static code scan does not test live mobile viewport or SEO DOM tags directly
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
    triggerType: TriggerType.MANUAL,
    scanMode: ScanMode.HTTP_CHEERIO,
    status: ScanStatus.COMPLETED,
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

function formatMarkdown(
  targetDir: string,
  result: ReturnType<typeof scanCodebaseDirectory>
): string {
  const verdict = result.summary.verdict ?? 'READY';
  const lines = [
    `# ShipCheck Local Codebase Readiness Report`,
    ``,
    `- **Target:** \`${path.basename(targetDir)}\``,
    `- **Verdict:** **${verdict}** (${result.score}/100, Grade **${result.grade}**)`,
    `- **Files Scanned:** ${result.filesScanned}`,
    `- **Detected Stack:** ${result.detectedStack.join(', ') || 'Generic Node/TS'}`,
    `- **Coverage:** ${result.summary.assessmentCoverage?.assessedCategories ?? 0}/${result.summary.assessmentCoverage?.totalCategories ?? 6} categories assessed (runtime Mobile/SEO/Asset require live URL scan)`,
    ``,
  ];

  if (result.findings.length === 0) {
    lines.push('No static blockers or warnings found.');
  } else {
    lines.push('## Findings', '');
    for (const f of result.findings) {
      lines.push(`- **[${f.severity}]** \`${f.evidence?.ruleId}\` (${f.file}:${f.line}) — ${f.title}`);
      lines.push(`  - ${f.description}`);
      lines.push(`  - *Fix:* ${f.remediation}`);
    }
  }

  return lines.join('\n');
}

function printTerminal(
  targetDir: string,
  result: ReturnType<typeof scanCodebaseDirectory>
): void {
  const verdictLabel =
    result.summary.verdict === 'READY'
      ? 'READY TO SHIP'
      : result.summary.verdict === 'NEEDS_WORK'
        ? 'NEEDS WORK'
        : 'NOT READY';

  console.log(`\nShipCheck Local Static Readiness — ${path.basename(targetDir)}`);
  console.log(`Verdict: ${verdictLabel} | Score: ${result.score}/100 (Grade ${result.grade})`);
  console.log(`Files scanned: ${result.filesScanned} | Stack: ${result.detectedStack.join(', ') || 'None detected'}`);
  console.log(
    `Blockers: ${result.summary.blockerCount ?? 0} | Critical: ${result.summary.criticalCount} | Warnings: ${result.summary.warningCount} | Info: ${result.summary.infoCount}`
  );

  if (result.summary.categoryScores) {
    console.log('\nCategories:');
    for (const cat of result.summary.categoryScores) {
      const scoreText = cat.status === 'unassessed' ? 'N/A (runtime URL only)' : `${cat.score}/100`;
      console.log(`  - ${cat.category.padEnd(14)} ${scoreText}`);
    }
  }

  if (result.findings.length === 0) {
    console.log('\nPassed checks:');
    for (const check of result.summary.passedChecks) {
      console.log(`  [PASS] ${check}`);
    }
    console.log('\n0 static security/reliability issues found.');
  } else {
    console.log('\nFindings:');
    for (const f of result.findings) {
      console.log(`  [${f.severity}] ${f.file}:${f.line} (${f.evidence?.ruleId}) — ${f.title}`);
      console.log(`    ${f.description}`);
    }
  }
  console.log('');
}

const isMain = process.argv[1] && path.resolve(process.argv[1]).endsWith('shipcheck-code.ts');

if (isMain) {
  const opts = parseArgs(process.argv.slice(2));
  const result = scanCodebaseDirectory(opts.targetDir);

  if (opts.format === 'json') {
    console.log(JSON.stringify(result, null, 2));
  } else if (opts.format === 'sarif') {
    const sarif = buildSarifReport(buildSyntheticScanRun(opts.targetDir, result));
    console.log(JSON.stringify(sarif, null, 2));
  } else if (opts.format === 'markdown') {
    console.log(formatMarkdown(opts.targetDir, result));
  } else {
    printTerminal(opts.targetDir, result);
  }

  const hasCritical = result.summary.criticalCount > 0 || (result.summary.blockerCount ?? 0) > 0;
  const hasWarning = result.summary.warningCount > 0;
  if (opts.failOn === 'critical' && hasCritical) {
    process.exit(1);
  }
  if (opts.failOn === 'warning' && (hasCritical || hasWarning)) {
    process.exit(1);
  }
}
