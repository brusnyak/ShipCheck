import { IssueCategory, IssueSeverity, type ScanIssueInput } from '../types.ts';

function maskSecret(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed.length <= 12) return '****';
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}

interface SecretPattern {
  ruleId: string;
  label: string;
  regex: RegExp;
}

const CLIENT_SECRET_PATTERNS: SecretPattern[] = [
  {
    ruleId: 'security/stripe-secret-leak',
    label: 'Stripe Secret Key',
    regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    ruleId: 'security/stripe-webhook-leak',
    label: 'Stripe Webhook Signing Secret',
    regex: /\bwhsec_[A-Za-z0-9]{20,}\b/g,
  },
  {
    ruleId: 'security/github-token-leak',
    label: 'GitHub Personal Access Token',
    regex: /\b(?:ghp|gho|ghs)_[A-Za-z0-9]{20,}\b/g,
  },
  {
    ruleId: 'security/slack-token-leak',
    label: 'Slack Bot/User Token',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g,
  },
  {
    ruleId: 'security/private-key-leak',
    label: 'PEM Private Key Block',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  },
  {
    ruleId: 'security/supabase-service-role-leak',
    label: 'Supabase Service Role Env Reference',
    regex: /\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*SERVICE_ROLE_KEY\b/g,
  },
];

export function detectExposedClientSecrets(
  sourceText: string,
  pageUrl: string
): ScanIssueInput[] {
  const findings: ScanIssueInput[] = [];
  if (!sourceText) return findings;

  for (const pattern of CLIENT_SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec(sourceText);
    if (match) {
      findings.push({
        category: IssueCategory.SECURITY,
        severity: IssueSeverity.CRITICAL,
        title: `Exposed ${pattern.label} in client-delivered payload`,
        description: `Detected a sensitive ${pattern.label} (${maskSecret(match[0])}) inside HTML or client JavaScript delivered to browsers.`,
        remediation:
          'Remove secret keys from client bundles and public env prefixes immediately, move calls behind a server-side /api/* route, and rotate the exposed credential.',
        pageUrl,
        evidence: {
          ruleId: pattern.ruleId,
          confidence: 'high',
          isBlocker: true,
          maskedPreview: maskSecret(match[0]),
        },
      });
    }
  }

  return findings;
}

export function detectTechStack(
  html: string,
  headers: Record<string, string | undefined>
): string[] {
  const detected = new Set<string>();
  const lowerHtml = html.toLowerCase();

  if (html.includes('__NEXT_DATA__') || lowerHtml.includes('/_next/static/')) {
    detected.add('Next.js');
  }
  if (lowerHtml.includes('/@vite/client') || lowerHtml.includes('/assets/index-') || lowerHtml.includes('data-vite')) {
    detected.add('Vite');
  }
  if (lowerHtml.includes('data-reactroot') || lowerHtml.includes('__react') || lowerHtml.includes('react')) {
    detected.add('React');
  }
  if (lowerHtml.includes('astro-island') || lowerHtml.includes('/_astro/')) {
    detected.add('Astro');
  }
  if (lowerHtml.includes('__remixcontext')) {
    detected.add('Remix');
  }
  if (lowerHtml.includes('svelte')) {
    detected.add('SvelteKit');
  }
  if (lowerHtml.includes('firebase')) {
    detected.add('Firebase');
  }
  if (lowerHtml.includes('supabase')) {
    detected.add('Supabase');
  }
  if (lowerHtml.includes('js.stripe.com') || lowerHtml.includes('stripe')) {
    detected.add('Stripe');
  }

  const server = (headers['server'] || '').toLowerCase();
  if (headers['x-vercel-id'] || server.includes('vercel')) detected.add('Vercel');
  if (headers['x-render-origin-server'] || server.includes('render')) detected.add('Render');
  if (headers['cf-ray'] || server.includes('cloudflare')) detected.add('Cloudflare');

  return Array.from(detected).slice(0, 8);
}

export function auditSecurityHeaders(
  headers: Record<string, string | undefined>,
  pageUrl: string
): ScanIssueInput[] {
  const issues: ScanIssueInput[] = [];
  const parsedTarget = new URL(pageUrl);
  const isLocal = parsedTarget.hostname === '127.0.0.1' || parsedTarget.hostname === 'localhost';

  if (parsedTarget.protocol !== 'https:' && !isLocal) {
    issues.push({
      category: IssueCategory.SECURITY,
      severity: IssueSeverity.CRITICAL,
      title: 'Site is not served over HTTPS',
      description: 'Plaintext HTTP leaves user sessions, cookies, and API payloads exposed in transit.',
      remediation: 'Provision TLS certificates and force HTTP-to-HTTPS redirects at your edge proxy.',
      pageUrl,
      evidence: {
        ruleId: 'security/no-https',
        confidence: 'high',
        isBlocker: true,
        protocol: parsedTarget.protocol,
      },
    });
  }

  if (parsedTarget.protocol === 'https:' && !headers['strict-transport-security']) {
    issues.push({
      category: IssueCategory.SECURITY,
      severity: IssueSeverity.WARNING,
      title: 'Missing Strict-Transport-Security (HSTS) header',
      description: 'HTTPS site does not advertise HSTS, leaving first-visit downgrade windows open.',
      remediation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains.',
      pageUrl,
      evidence: {
        ruleId: 'security/missing-hsts',
        confidence: 'high',
        missingHeader: 'strict-transport-security',
      },
    });
  }

  if (!headers['x-content-type-options']) {
    issues.push({
      category: IssueCategory.SECURITY,
      severity: IssueSeverity.WARNING,
      title: 'Missing X-Content-Type-Options header',
      description: 'Responses lack "X-Content-Type-Options: nosniff" MIME-sniffing protection.',
      remediation: 'Add "X-Content-Type-Options: nosniff" via Helmet or your edge proxy.',
      pageUrl,
      evidence: {
        ruleId: 'security/missing-nosniff',
        confidence: 'high',
        missingHeader: 'x-content-type-options',
      },
    });
  }

  if (!headers['content-security-policy']) {
    issues.push({
      category: IssueCategory.SECURITY,
      severity: IssueSeverity.INFO,
      title: 'No Content-Security-Policy header detected',
      description: 'A Content-Security-Policy (CSP) reduces XSS blast radius by restricting script origins.',
      remediation: 'Configure a baseline Content-Security-Policy header tuned to your asset domains.',
      pageUrl,
      evidence: {
        ruleId: 'security/missing-csp',
        confidence: 'high',
        missingHeader: 'content-security-policy',
      },
    });
  }

  if (headers['access-control-allow-origin'] === '*' && headers['access-control-allow-credentials'] === 'true') {
    issues.push({
      category: IssueCategory.SECURITY,
      severity: IssueSeverity.CRITICAL,
      title: 'Dangerous wildcard CORS with credentials enabled',
      description: 'Response combines Access-Control-Allow-Origin: * with Allow-Credentials: true.',
      remediation: 'Restrict CORS_ORIGIN to trusted explicit frontend origins.',
      pageUrl,
      evidence: {
        ruleId: 'security/permissive-cors-credentials',
        confidence: 'high',
        isBlocker: true,
      },
    });
  }

  if (headers['x-powered-by']) {
    issues.push({
      category: IssueCategory.SECURITY,
      severity: IssueSeverity.INFO,
      title: 'Server framework exposed via X-Powered-By',
      description: `Response exposes "X-Powered-By: ${headers['x-powered-by']}".`,
      remediation: 'Disable X-Powered-By (app.disable("x-powered-by") or Helmet).',
      pageUrl,
      evidence: {
        ruleId: 'security/exposed-powered-by',
        confidence: 'high',
        xPoweredBy: headers['x-powered-by'],
      },
    });
  }

  return issues;
}
