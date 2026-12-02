export const AUDIT_SCHEMA_VERSION = '1.0.0';
export const DEFAULT_POLICY_VERSION = '2026.12';

export type AuditDomain =
  | 'development'
  | 'website'
  | 'business'
  | 'automation'
  | 'launch';

export type CheckStatus =
  | 'passed'
  | 'failed'
  | 'unassessed'
  | 'not_applicable'
  | 'error';

export type Verdict =
  | 'ready'
  | 'needs_work'
  | 'blocked'
  | 'unverified';

export type EvidenceKind =
  | 'tool'
  | 'source'
  | 'observation'
  | 'user_input'
  | 'inference';

export type Confidence = 'high' | 'medium' | 'low';

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface Evidence {
  id: string;
  kind: EvidenceKind;
  source: string;
  capturedAt: string;
  artifactHash?: string;
  locator?: string;
  excerpt?: string;
  confidence: Confidence;
}

export interface Finding {
  id: string;
  ruleId: string;
  domain: AuditDomain;
  title: string;
  description: string;
  severity: FindingSeverity;
  confidence: Confidence;
  blocker: boolean;
  evidenceIds: string[];
  remediation: string;
  verificationCriteria: string[];
}

export interface AuditCheck {
  id: string;
  title?: string;
  domain?: AuditDomain;
  required: boolean;
  status: CheckStatus;
  evidenceIds: string[];
  reason?: string;
}

export interface AuditReport {
  schemaVersion: string;
  id: string;
  targetFingerprint: string;
  domains: AuditDomain[];
  policyVersion: string;
  verdict: Verdict;
  checks: AuditCheck[];
  findings: Finding[];
  evidence: Evidence[];
  limitations: string[];
  assumptions: string[];
  startedAt: string;
  completedAt?: string;
}

export interface AuditPackDescriptor {
  id: AuditDomain;
  name: string;
  phase: 'Phase 1' | 'Phase 2' | 'Phase 3' | 'Phase 4';
  status: 'available' | 'unavailable';
  summary: string;
  executionMode: 'local_cli' | 'runtime_url' | 'research_agent' | 'sandbox_agent' | 'composite';
  requiredChecks: string[];
  availabilityReason?: string;
}

export const AUDIT_PACKS: AuditPackDescriptor[] = [
  {
    id: 'development',
    name: 'Development Audit',
    phase: 'Phase 1',
    status: 'available',
    summary:
      'Local-first repository verification: secret detection, unsafe patterns, native typecheck/tests, and external SARIF ingestion (Gitleaks, Semgrep, Trivy, ai-shipcheck).',
    executionMode: 'local_cli',
    requiredChecks: [
      'dev/secret-scan',
      'dev/static-safety',
      'dev/typecheck',
      'dev/test-suite',
    ],
  },
  {
    id: 'website',
    name: 'Website & UX Audit',
    phase: 'Phase 1',
    status: 'available',
    summary:
      'Live browser and HTTP verification across runtime console errors, 4xx/5xx API requests, broken assets, 390×844 mobile layout overflow, SEO tags, and security headers.',
    executionMode: 'runtime_url',
    requiredChecks: [
      'web/runtime-console',
      'web/network-responses',
      'web/mobile-layout',
      'web/assets',
      'web/seo-metadata',
      'web/security-headers',
    ],
  },
  {
    id: 'business',
    name: 'Business Audit',
    phase: 'Phase 2',
    status: 'available',
    summary:
      'Commercial verification grounded in Bessemer/OpenView unit economics, Baymard/CXL live pricing & offer clarity checks, competitor evidence, and real willingness-to-pay proof.',
    executionMode: 'research_agent',
    requiredChecks: [
      'biz/demand-evidence',
      'biz/competitor-pricing',
      'biz/unit-economics',
      'biz/acquisition-channel',
      'biz/willingness-to-pay',
    ],
  },
  {
    id: 'automation',
    name: 'Automation Audit',
    phase: 'Phase 3',
    status: 'available',
    summary:
      'Agent & workflow operational safety: least-privilege permissions, HITL gates, cost/step budgets, kill switches, and live controlled failure drills for idempotency and circuit breakers.',
    executionMode: 'sandbox_agent',
    requiredChecks: [
      'auto/permission-boundaries',
      'auto/budget-limits',
      'auto/retry-idempotency',
      'auto/kill-switch',
      'auto/failure-drills',
    ],
  },
  {
    id: 'launch',
    name: 'Complete Launch Audit',
    phase: 'Phase 4',
    status: 'available',
    summary:
      'Non-compensatory cross-domain due diligence across Development, Website, Business, and Automation without averaging away blockers or unverified claims.',
    executionMode: 'composite',
    requiredChecks: ['launch/cross-domain-gate'],
  },
];

export function getAuditPack(domain: AuditDomain): AuditPackDescriptor | undefined {
  return AUDIT_PACKS.find((pack) => pack.id === domain);
}

export interface VerdictEvaluationOptions {
  stale?: boolean;
  truncated?: boolean;
}

export function evaluateAuditVerdict(
  checks: AuditCheck[],
  findings: Finding[],
  options: VerdictEvaluationOptions = {}
): Verdict {
  if (findings.some((f) => f.blocker)) {
    return 'blocked';
  }

  if (checks.some((c) => c.required && c.status === 'failed')) {
    return 'blocked';
  }

  if (options.stale || options.truncated) {
    return 'unverified';
  }

  const requiredChecks = checks.filter((c) => c.required);
  if (checks.length === 0 || requiredChecks.length === 0) {
    return 'unverified';
  }

  for (const check of requiredChecks) {
    if (check.status === 'unassessed' || check.status === 'error') {
      return 'unverified';
    }
    if (check.status === 'passed' && check.evidenceIds.length === 0) {
      return 'unverified';
    }
  }

  const hasNonBlockingRisk = findings.some(
    (f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium' || f.severity === 'low'
  );
  if (hasNonBlockingRisk) {
    return 'needs_work';
  }

  return 'ready';
}

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const CONFIDENCE_RANK: Record<Confidence, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

export function consolidateFindings(
  findings: Finding[],
  evidenceById?: Map<string, Evidence>
): Finding[] {
  const grouped = new Map<string, Finding>();

  for (const item of findings) {
    const firstEvidence = evidenceById?.get(item.evidenceIds[0] ?? '');
    const locatorKey = firstEvidence?.locator ?? '';
    const key = `${item.domain}::${item.ruleId}::${item.title.trim().toLowerCase()}::${locatorKey}`;
    const existing = grouped.get(key);

    if (!existing) {
      grouped.set(key, {
        ...item,
        evidenceIds: Array.from(new Set(item.evidenceIds)),
        verificationCriteria: Array.from(new Set(item.verificationCriteria)),
      });
      continue;
    }

    const bestSeverity =
      SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity]
        ? item.severity
        : existing.severity;
    const bestConfidence =
      CONFIDENCE_RANK[item.confidence] > CONFIDENCE_RANK[existing.confidence]
        ? item.confidence
        : existing.confidence;

    grouped.set(key, {
      ...existing,
      severity: bestSeverity,
      confidence: bestConfidence,
      blocker: existing.blocker || item.blocker,
      evidenceIds: Array.from(new Set([...existing.evidenceIds, ...item.evidenceIds])),
      verificationCriteria: Array.from(
        new Set([...existing.verificationCriteria, ...item.verificationCriteria])
      ),
    });
  }

  return Array.from(grouped.values()).sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
  );
}

export type GatePolicy = 'release' | 'standard' | 'strict';

export function exitCodeForVerdict(
  verdict: Verdict,
  options: { policy?: GatePolicy; findings?: Finding[] } = {}
): 0 | 1 | 3 | 4 {
  if (verdict === 'blocked') return 1;
  if (verdict === 'unverified') return 4;

  const policy = options.policy ?? 'release';
  const findings = options.findings ?? [];

  if (policy === 'strict') {
    const hasHighOrMedium = findings.some(
      (f) => f.severity === 'critical' || f.severity === 'high' || f.severity === 'medium'
    );
    if (verdict === 'needs_work' && hasHighOrMedium) {
      return 1;
    }
  }

  return 0;
}

export interface SarifIngestResult {
  toolName: string;
  toolVersion?: string;
  findings: Finding[];
  evidence: Evidence[];
  executionSuccessful: boolean;
}

export function parseSarifToAuditData(
  sarifRaw: unknown,
  options: { domain?: AuditDomain; sourceLabel?: string; capturedAt?: string } = {}
): SarifIngestResult {
  const doc = sarifRaw as {
    version?: string;
    runs?: Array<{
      tool?: {
        driver?: {
          name?: string;
          version?: string;
          rules?: Array<{
            id?: string;
            name?: string;
            shortDescription?: { text?: string };
            help?: { text?: string };
          }>;
        };
      };
      invocations?: Array<{ executionSuccessful?: boolean }>;
      results?: Array<{
        ruleId?: string;
        level?: string;
        message?: { text?: string };
        locations?: Array<{
          physicalLocation?: {
            artifactLocation?: { uri?: string };
            region?: { startLine?: number; snippet?: { text?: string } };
          };
        }>;
        properties?: Record<string, unknown>;
      }>;
    }>;
  };

  if (!doc || !Array.isArray(doc.runs) || doc.runs.length === 0) {
    throw new Error('Invalid SARIF 2.1.0 payload: missing runs array.');
  }

  const domain = options.domain ?? 'development';
  const capturedAt = options.capturedAt ?? new Date().toISOString();
  const evidence: Evidence[] = [];
  const rawFindings: Finding[] = [];

  let primaryToolName = options.sourceLabel || 'sarif-tool';
  let primaryToolVersion: string | undefined;
  let executionSuccessful = true;

  doc.runs.forEach((run, runIdx) => {
    const driver = run.tool?.driver;
    const toolName = driver?.name || primaryToolName;
    const toolVersion = driver?.version;
    if (runIdx === 0) {
      primaryToolName = toolName;
      primaryToolVersion = toolVersion;
    }

    if (Array.isArray(run.invocations) && run.invocations.some((inv) => inv.executionSuccessful === false)) {
      executionSuccessful = false;
    }

    const rulesById = new Map<string, { title?: string; help?: string }>();
    for (const rule of driver?.rules ?? []) {
      if (rule.id) {
        rulesById.set(rule.id, {
          title: rule.shortDescription?.text || rule.name,
          help: rule.help?.text,
        });
      }
    }

    const results = run.results ?? [];
    results.forEach((result, resIdx) => {
      const ruleId = result.ruleId || `${toolName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}/finding`;
      const ruleMeta = rulesById.get(ruleId);
      const level = (result.level || 'warning').toLowerCase();
      const severity: FindingSeverity =
        level === 'error' ? 'critical' : level === 'note' ? 'info' : 'medium';

      const phys = result.locations?.[0]?.physicalLocation;
      const uri = phys?.artifactLocation?.uri || 'unknown';
      const line = phys?.region?.startLine;
      const locator = line ? `${uri}:${line}` : uri;
      const evId = `ev_sarif_${runIdx}_${resIdx}_${evidence.length + 1}`;
      const source = toolVersion ? `${toolName}@${toolVersion}` : toolName;

      evidence.push({
        id: evId,
        kind: 'tool',
        source,
        capturedAt,
        locator,
        excerpt: phys?.region?.snippet?.text || result.message?.text?.slice(0, 240),
        confidence:
          result.properties?.confidence === 'low' || result.properties?.confidence === 'medium'
            ? result.properties.confidence
            : 'high',
      });

      const explicitBlocker = result.properties?.isBlocker;
      const blocker =
        typeof explicitBlocker === 'boolean' ? explicitBlocker : severity === 'critical';

      rawFindings.push({
        id: `f_sarif_${runIdx}_${resIdx}`,
        ruleId,
        domain,
        title: ruleMeta?.title || result.message?.text?.split('\n')[0] || ruleId,
        description: result.message?.text || ruleMeta?.title || `Reported by ${toolName}`,
        severity,
        confidence:
          result.properties?.confidence === 'low' || result.properties?.confidence === 'medium'
            ? result.properties.confidence
            : 'high',
        blocker,
        evidenceIds: [evId],
        remediation:
          ruleMeta?.help || 'Inspect the referenced artifact location, resolve the defect, and re-run verification.',
        verificationCriteria: [
          `Re-run ${toolName} and confirm rule ${ruleId} no longer triggers at ${locator}.`,
        ],
      });
    });
  });

  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  return {
    toolName: primaryToolName,
    toolVersion: primaryToolVersion,
    findings: consolidateFindings(rawFindings, evidenceMap),
    evidence,
    executionSuccessful,
  };
}

export function formatVerdictLabel(verdict: Verdict): string {
  if (verdict === 'ready') return 'READY';
  if (verdict === 'needs_work') return 'NEEDS WORK';
  if (verdict === 'blocked') return 'BLOCKED';
  return 'UNVERIFIED';
}
