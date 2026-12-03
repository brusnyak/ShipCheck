import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  ArrowLeft,
  Camera,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  FileCode2,
  FileText,
  Film,
  GitCompare,
  HelpCircle,
  Info,
  Link2,
  Lock,
  RefreshCw,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import type { AuditDomain, AuditReport, Finding } from '../../shared/auditCore';
import { ScoreGauge } from '../components/ScoreGauge';
import { useAuth } from '../context/AuthContext';
import {
  createScan,
  fetchAuditReport,
  fetchScanDiff,
  fetchScanReport,
  recheckAudit,
} from '../lib/api';
import { fetchScanReportFromFirestore, persistScanReportToFirestore } from '../lib/firestoreRepo';
import type {
  IssueCategory,
  IssueSeverity,
  ScanDiffResult,
  ScanIssue,
  ScanProgressEvent,
  ScanRun,
} from '../types/shipcheck';

interface ReportPageProps {
  slug: string;
  onNavigate: (path: string) => void;
}

const CATEGORY_LABELS: Record<'ALL' | IssueCategory, string> = {
  ALL: 'All',
  CONSOLE: 'Console',
  NETWORK: 'Network',
  MOBILE: 'Mobile',
  BROKEN_ASSET: 'Broken Assets',
  SEO: 'SEO',
  SECURITY: 'Security',
};

const TIMELINE_STEPS = [
  { key: 'ssrf', label: 'URL normalization & SSRF DNS check' },
  { key: 'browser', label: 'Initialize headless browser / HTTP fallback' },
  { key: 'crawling', label: 'Crawl same-origin routes, assets & mobile layout' },
  { key: 'scoring', label: 'Compute readiness score & grade' },
];

function formatBytesKb(kb: number): string {
  if (!Number.isFinite(kb)) return '—';
  if (kb >= 1024) return `${(kb / 1024).toFixed(2)} MB`;
  return `${kb.toFixed(0)} KB`;
}

function buildMarkdownReport(scan: ScanRun, diff?: ScanDiffResult | null): string {
  const issues = scan.issues ?? [];
  const summary = scan.summary ?? {
    criticalCount: 0,
    warningCount: 0,
    infoCount: 0,
    passedChecks: [],
  };

  const auditReport = summary && 'auditReport' in summary ? summary.auditReport : undefined;
  const primaryDomain = auditReport?.domains?.[0];
  const isWebsiteReport = !primaryDomain || primaryDomain === 'website';
  const auditModeLabel =
    primaryDomain === 'business'
      ? 'Business Audit'
      : primaryDomain === 'automation'
        ? 'Automation Audit'
        : primaryDomain === 'launch'
          ? 'Complete Launch Audit'
          : primaryDomain === 'development'
            ? 'Development Audit'
            : scan.scanMode === 'PLAYWRIGHT'
              ? 'Full Browser Audit'
              : 'Fast HTTP Audit';
  const verdictText =
    (summary && 'verdict' in summary ? summary.verdict : undefined) ??
    (summary.criticalCount > 0 || (scan.score ?? 0) < 60 ? 'NOT_READY' : 'READY');

  const lines: string[] = [
    `# ShipCheck Launch Audit Report`,
    ``,
    `- **Target:** ${scan.targetUrl}`,
    `- **Verdict:** ${verdictText}`,
    ...(isWebsiteReport
      ? [`- **Launch Readiness Score:** ${scan.score ?? 0}/100 (Grade ${scan.grade ?? 'F'})`]
      : []),
    `- **Audit Mode:** ${auditModeLabel}`,
    `- **Pages Audited:** ${scan.pagesScanned}`,
    `- **Duration:** ${scan.durationMs ?? 0}ms`,
    `- **Findings:** ${summary.criticalCount} Critical, ${summary.warningCount} Warning, ${summary.infoCount} Info`,
    ``,
  ];

  if (summary.webVitals) {
    lines.push(
      '## Web Vitals & Performance',
      `- **LCP:** ${summary.webVitals.lcpMs !== null ? `${Math.round(summary.webVitals.lcpMs)}ms` : '—'}`,
      `- **TTFB:** ${summary.webVitals.ttfbMs !== null ? `${Math.round(summary.webVitals.ttfbMs)}ms` : '—'}`,
      `- **FCP:** ${summary.webVitals.fcpMs !== null ? `${Math.round(summary.webVitals.fcpMs)}ms` : '—'}`,
      `- **CLS:** ${summary.webVitals.cls !== null ? summary.webVitals.cls.toFixed(3) : '—'}`,
      `- **JS Payload:** ${formatBytesKb(summary.webVitals.jsPayloadKb)} · **DOM Nodes:** ${summary.webVitals.domNodes}`,
      ''
    );
  }

  if (summary.mediaSummary) {
    lines.push(
      '## Video, Audio & Stream Media Health',
      `- **Videos:** ${summary.mediaSummary.videoCount} · **Audio:** ${summary.mediaSummary.audioCount} · **Streams:** ${summary.mediaSummary.streamCount} · **Broken:** ${summary.mediaSummary.brokenCount}`,
      ''
    );
  }

  if (diff) {
    lines.push(
      `## Regression Diff (vs #${diff.baselineSlug})`,
      ...(isWebsiteReport && diff.scoreDelta !== null
        ? [`- **Score Delta:** ${diff.scoreDelta >= 0 ? `+${diff.scoreDelta}` : diff.scoreDelta}`]
        : []),
      `- **New Findings:** ${diff.newFindings.length} · **Resolved:** ${diff.resolvedFindings.length} · **Unchanged:** ${diff.unchangedCount}`,
      ''
    );
  }

  if (auditReport?.limitations?.length) {
    lines.push('## Limitations', ...auditReport.limitations.map((item) => `- ${item}`), '');
  }

  if (!isWebsiteReport && auditReport?.findings) {
    if (auditReport.findings.length === 0) {
      lines.push('## Findings', '', 'No domain findings recorded.');
    } else {
      lines.push('## Findings', '');
      auditReport.findings.forEach((f, idx) => {
        lines.push(
          `### ${idx + 1}. [${f.severity.toUpperCase()}] (${f.domain} · ${f.ruleId}) ${f.title}`,
          `- **Blocker:** ${f.blocker ? 'Yes' : 'No'} · **Confidence:** ${f.confidence}`,
          `- **Details:** ${f.description}`,
          `- **Remediation:** ${f.remediation}`,
          ''
        );
      });
    }
  } else if (issues.length === 0) {
    lines.push('## Findings', '', 'No issues detected. All audited checks passed.');
  } else {
    lines.push('## Findings', '');
    issues.forEach((issue, idx) => {
      lines.push(
        `### ${idx + 1}. [${issue.severity}] (${issue.category}) ${issue.title}`,
        `- **Page:** ${issue.pageUrl}`,
        `- **Details:** ${issue.description}`,
        `- **How to fix:** ${issue.remediation}`,
        ''
      );
    });
  }

  return lines.join('\n');
}

function buildAgentFixPrompt(scan: ScanRun, auditReport?: AuditReport | null): string {
  const verdict = scan.summary?.verdict ?? (auditReport?.verdict ? auditReport.verdict.toUpperCase() : 'UNKNOWN');
  if (auditReport && auditReport.findings.length > 0) {
    const evMap = new Map(auditReport.evidence.map((e) => [e.id, e]));
    const lines = [
      `Fix the following ${auditReport.findings.length} ShipCheck finding(s) for "${scan.targetUrl}" (Verdict: ${verdict}):`,
      '',
    ];
    auditReport.findings.forEach((f, idx) => {
      const ev = f.evidenceIds.map((id) => evMap.get(id)).find(Boolean);
      const loc = ev?.locator ? ` | Location: ${ev.locator}` : '';
      lines.push(
        `${idx + 1}. [${f.severity.toUpperCase()}${f.blocker ? ' · BLOCKER' : ''}] ${f.ruleId}${loc}`,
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

  const issues = scan.issues ?? [];
  if (issues.length === 0) {
    const unassessed = auditReport?.checks.filter((c) => c.status === 'unassessed' || c.status === 'error') ?? [];
    if (unassessed.length > 0) {
      return [
        `Verify the following unassessed ShipCheck checks for "${scan.targetUrl}" (Verdict: ${verdict}):`,
        ...unassessed.map((c, idx) => `${idx + 1}. ${c.id}: ${c.reason || c.title || 'Missing required evidence'}`),
      ].join('\n');
    }
    return `All ShipCheck checks passed for "${scan.targetUrl}" (Verdict: ${verdict}). No fixes required.`;
  }

  const lines = [
    `Fix the following ${issues.length} ShipCheck issue(s) for "${scan.targetUrl}" (Verdict: ${verdict}):`,
    '',
  ];
  issues.forEach((issue, idx) => {
    const ruleId = typeof issue.evidence?.ruleId === 'string' ? issue.evidence.ruleId : issue.category;
    lines.push(
      `${idx + 1}. [${issue.severity}] ${ruleId} | Location: ${issue.pageUrl}`,
      `   Issue: ${issue.title}`,
      `   Fix: ${issue.remediation}`,
      ''
    );
  });
  return lines.join('\n').trimEnd();
}

export function ReportPage({ slug, onNavigate }: ReportPageProps) {
  const { user, idToken, getFreshToken } = useAuth();
  const [scan, setScan] = useState<ScanRun | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [progress, setProgress] = useState<ScanProgressEvent | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | IssueCategory>('ALL');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | IssueSeverity>('ALL');
  const [domainFilter, setDomainFilter] = useState<'ALL' | AuditDomain>('ALL');
  const [domainSevFilter, setDomainSevFilter] = useState<'ALL' | 'HIGH_CRIT' | 'MEDIUM_LOW' | 'INFO'>('ALL');
  const [expandedIssueIds, setExpandedIssueIds] = useState<Set<string>>(new Set());
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);
  const [copiedFixPrompt, setCopiedFixPrompt] = useState(false);
  const [copiedAuditJson, setCopiedAuditJson] = useState(false);
  const [copiedLink, setCopiedLink] = useState(false);
  const [rerunning, setRerunning] = useState(false);
  const [auditReport, setAuditReport] = useState<AuditReport | null>(null);
  const [scanDiff, setScanDiff] = useState<ScanDiffResult | null>(null);
  const [showDiffDetails, setShowDiffDetails] = useState(false);
  const [showAllEvidence, setShowAllEvidence] = useState(false);
  const [lightboxShot, setLightboxShot] = useState<{ label: string; viewport: string; pageUrl: string; dataUrl: string } | null>(null);
  const syncedToFirestoreRef = useRef<string | null>(null);

  const loadScan = useCallback(async () => {
    try {
      const token = user ? (await getFreshToken()) || idToken : idToken;
      const data = await fetchScanReport(slug, token);
      setScan(data);
      setLoadError(null);
      if (data.summary?.auditReport) {
        setAuditReport(data.summary.auditReport);
      } else if (data.status === 'COMPLETED') {
        const fetchedReport = await fetchAuditReport(data.shareSlug, token).catch(() => null);
        setAuditReport(fetchedReport);
      }
      return data;
    } catch (err) {
      try {
        const fsReport = await fetchScanReportFromFirestore(slug);
        if (fsReport) {
          setScan(fsReport);
          setAuditReport(fsReport.summary?.auditReport ?? null);
          setLoadError(null);
          return fsReport;
        }
      } catch {
        // ignore secondary Firestore lookup failure
      }
      setLoadError(err instanceof Error ? err.message : 'Scan report not found.');
      return null;
    } finally {
      setLoading(false);
    }
  }, [slug, user, idToken, getFreshToken]);

  useEffect(() => {
    setLoading(true);
    setScan(null);
    setAuditReport(null);
    setScanDiff(null);
    setShowDiffDetails(false);
    setProgress(null);
    void loadScan();
  }, [loadScan]);

  useEffect(() => {
    if (!scan || scan.status !== 'COMPLETED') return;
    let cancelled = false;
    void (async () => {
      try {
        const token = user ? (await getFreshToken()) || idToken : idToken;
        const res = await fetchScanDiff(scan.shareSlug, { idToken: token });
        if (!cancelled) {
          setScanDiff(res.diff ?? null);
        }
      } catch {
        if (!cancelled) setScanDiff(null);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [scan?.shareSlug, scan?.status, user, idToken, getFreshToken]);

  useEffect(() => {
    if (!scan || (scan.status !== 'QUEUED' && scan.status !== 'RUNNING')) {
      return;
    }

    if (scan.isPublic === false) {
      const pollTimer = setInterval(() => {
        void loadScan();
      }, 1200);
      return () => clearInterval(pollTimer);
    }

    const es = new EventSource(`/api/scans/${encodeURIComponent(scan.shareSlug)}/stream`);
    const handleProgress = (evt: MessageEvent) => {
      try {
        const payload = JSON.parse(evt.data) as ScanProgressEvent;
        setProgress(payload);
        if (payload.status === 'COMPLETED' || payload.status === 'FAILED') {
          es.close();
          void loadScan();
        }
      } catch {
        // ignore malformed chunk
      }
    };

    es.addEventListener('progress', handleProgress);
    es.onerror = () => {
      es.close();
      setTimeout(() => {
        void loadScan();
      }, 1000);
    };

    return () => {
      es.removeEventListener('progress', handleProgress);
      es.close();
    };
  }, [scan?.status, scan?.shareSlug, scan?.isPublic, loadScan]);

  useEffect(() => {
    if (
      user &&
      scan &&
      (scan.status === 'COMPLETED' || scan.status === 'FAILED') &&
      syncedToFirestoreRef.current !== scan.shareSlug
    ) {
      syncedToFirestoreRef.current = scan.shareSlug;
      void persistScanReportToFirestore(scan, user.uid).catch((err) => {
        console.warn('Firestore report sync skipped:', err);
      });
    }
  }, [user, scan]);

  const issues = scan?.issues ?? [];

  const categoryCounts = useMemo(() => {
    const counts: Record<'ALL' | IssueCategory, number> = {
      ALL: issues.length,
      CONSOLE: 0,
      NETWORK: 0,
      MOBILE: 0,
      BROKEN_ASSET: 0,
      SEO: 0,
      SECURITY: 0,
    };
    for (const issue of issues) {
      counts[issue.category] = (counts[issue.category] || 0) + 1;
    }
    return counts;
  }, [issues]);

  const filteredIssues = useMemo(() => {
    return issues.filter((issue) => {
      if (categoryFilter !== 'ALL' && issue.category !== categoryFilter) return false;
      if (severityFilter !== 'ALL' && issue.severity !== severityFilter) return false;
      return true;
    });
  }, [issues, categoryFilter, severityFilter]);

  const toggleIssue = (id: string) => {
    setExpandedIssueIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleCopyMarkdown = async () => {
    if (!scan) return;
    await navigator.clipboard.writeText(buildMarkdownReport(scan, scanDiff));
    setCopiedMarkdown(true);
    setTimeout(() => setCopiedMarkdown(false), 2000);
  };

  const handleCopyFixPrompt = async () => {
    if (!scan) return;
    const effectiveReport = auditReport ?? scan.summary?.auditReport ?? null;
    await navigator.clipboard.writeText(buildAgentFixPrompt(scan, effectiveReport));
    setCopiedFixPrompt(true);
    setTimeout(() => setCopiedFixPrompt(false), 2000);
  };

  const handleCopyAuditJson = async () => {
    const payload = auditReport ?? scan?.summary?.auditReport;
    if (!payload) return;
    await navigator.clipboard.writeText(JSON.stringify(payload, null, 2));
    setCopiedAuditJson(true);
    setTimeout(() => setCopiedAuditJson(false), 2000);
  };

  const handleCopyLink = async () => {
    await navigator.clipboard.writeText(window.location.href);
    setCopiedLink(true);
    setTimeout(() => setCopiedLink(false), 2000);
  };

  const handleDownloadSarif = async () => {
    if (!scan) return;
    try {
      const token = user ? (await getFreshToken()) || idToken : idToken;
      const res = await fetch(`/api/scans/${encodeURIComponent(scan.shareSlug)}/sarif`, {
        headers: token ? { Authorization: `Bearer ${token}` } : undefined,
      });
      if (!res.ok) throw new Error('Unable to export SARIF report.');
      const sarif = await res.json();
      const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/sarif+json' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `shipcheck-${scan.shareSlug}.sarif.json`;
      document.body.appendChild(link);
      // shipcheck-ignore: DOM element cleanup, not a database mutation
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to export SARIF.');
    }
  };

  const handleRerun = async () => {
    if (!scan) return;
    setRerunning(true);
    try {
      const token = user ? (await getFreshToken()) || idToken : idToken;
      try {
        const res = await recheckAudit(scan.shareSlug, token);
        onNavigate(`/reports/${res.shareSlug}`);
        return;
      } catch {
        const isDemo =
          scan.targetUrl.includes('/api/demo/broken-target') ||
          scan.targetUrl.includes('/api/demo/broken-media');
        const res = await createScan(scan.targetUrl, {
          isDemo,
          isPublic: scan.isPublic,
          idToken: token,
        });
        onNavigate(`/reports/${res.shareSlug}`);
      }
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to re-run audit.');
    } finally {
      setRerunning(false);
    }
  };

  if (loading) {
    return (
      <div className="max-w-5xl mx-auto px-4 sm:px-6 py-12 space-y-6 animate-pulse">
        <div className="h-6 w-36 bg-zinc-200 dark:bg-zinc-800 rounded" />
        <div className="h-44 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60" />
        <div className="h-64 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60" />
      </div>
    );
  }

  if (loadError || !scan) {
    return (
      <div className="max-w-3xl mx-auto px-4 sm:px-6 py-16">
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 p-8 space-y-4">
          <div className="flex items-center gap-2.5 text-rose-600 dark:text-rose-400">
            <AlertCircle className="w-5 h-5" />
            <h1 className="text-lg font-semibold text-zinc-900 dark:text-zinc-100">
              Report Not Found
            </h1>
          </div>
          <p className="text-sm text-zinc-600 dark:text-zinc-400">
            {loadError || 'Unable to locate this audit report.'}
          </p>
          <button
            type="button"
            onClick={() => onNavigate('/')}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-800 dark:hover:bg-zinc-700 text-sm font-medium text-white transition-colors cursor-pointer"
          >
            <ArrowLeft className="w-4 h-4" />
            Back to Scanner
          </button>
        </div>
      </div>
    );
  }

  const isActive = scan.status === 'QUEUED' || scan.status === 'RUNNING';
  const activeStepKey = progress?.step || (scan.status === 'QUEUED' ? 'queued' : 'browser');
  const activePct = progress?.progressPct ?? (scan.status === 'QUEUED' ? 5 : 20);

  return (
    <div className="max-w-6xl mx-auto px-6 sm:px-10 py-12 sm:py-16 space-y-10">
      <div className="flex items-center justify-between gap-4">
        <button
          type="button"
          onClick={() => onNavigate('/')}
          className="inline-flex items-center gap-1.5 text-sm text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 transition-colors cursor-pointer"
        >
          <ArrowLeft className="w-4 h-4" />
          All Scans
        </button>

        <div className="flex items-center gap-2.5 text-xs font-mono text-zinc-500">
          {!scan.isPublic && (
            <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
              <Lock className="w-3 h-3" />
              Private
            </span>
          )}
          <span>Report #{scan.shareSlug}</span>
        </div>
      </div>

      {/* Live Scan Progress Timeline */}
      {isActive && (
        <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/80 p-6 sm:p-8 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5">
                <span
                  className="w-2.5 h-2.5 rounded-full bg-emerald-500 dark:bg-emerald-400 animate-pulse"
                  aria-hidden="true"
                />
                <h1 className="text-xl font-bold text-zinc-900 dark:text-zinc-50">
                  Running Pre-Launch Audit
                </h1>
              </div>
              <p className="text-sm font-mono text-zinc-500 dark:text-zinc-400 break-all">
                {scan.targetUrl}
              </p>
            </div>
            <span className="text-lg font-mono font-bold tabular-nums text-emerald-700 dark:text-emerald-400">
              {activePct}%
            </span>
          </div>

          <div className="h-2 w-full rounded-full bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 overflow-hidden">
            <div
              className="h-full bg-emerald-600 dark:bg-emerald-500 transition-all duration-300"
              style={{ width: `${activePct}%` }}
            />
          </div>

          <p className="text-sm text-zinc-700 dark:text-zinc-300 font-medium">
            {progress?.label || 'Preparing audit environment...'}
          </p>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
            {TIMELINE_STEPS.map((step, idx) => {
              const currentIdx = TIMELINE_STEPS.findIndex((s) => s.key === activeStepKey);
              const isDone =
                activeStepKey === 'completed' ||
                currentIdx > idx ||
                (activeStepKey === 'fallback' && idx === 0);
              const isCurrent =
                step.key === activeStepKey ||
                (activeStepKey === 'fallback' && step.key === 'browser');

              return (
                <div
                  key={step.key}
                  className={`rounded-lg border px-4 py-3 flex items-center gap-3 text-sm ${
                    isDone
                      ? 'border-emerald-500/40 bg-emerald-50 text-emerald-900 dark:bg-emerald-950/20 dark:text-emerald-200'
                      : isCurrent
                        ? 'border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100'
                        : 'border-zinc-200 dark:border-zinc-800/80 bg-white dark:bg-zinc-950/40 text-zinc-400 dark:text-zinc-500'
                  }`}
                >
                  {isDone ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
                  ) : (
                    <span className="w-4 h-4 rounded-full border border-current shrink-0 flex items-center justify-center text-[10px] font-mono">
                      {idx + 1}
                    </span>
                  )}
                  <span>{step.label}</span>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Failed State */}
      {scan.status === 'FAILED' && (
        <section className="rounded-xl border border-rose-300 dark:border-rose-500/40 bg-white dark:bg-zinc-900 p-6 sm:p-8 space-y-4">
          <div className="flex items-center gap-2.5 text-rose-600 dark:text-rose-400">
            <AlertCircle className="w-5 h-5" />
            <h1 className="text-xl font-bold text-zinc-900 dark:text-zinc-50">
              Launch Audit Failed
            </h1>
          </div>
          <p className="text-sm font-mono text-zinc-500 dark:text-zinc-400 break-all">
            {scan.targetUrl}
          </p>
          <p className="text-sm text-rose-700 dark:text-rose-200">
            {scan.errorMessage || 'The target site could not be audited.'}
          </p>
          <button
            type="button"
            disabled={rerunning}
            onClick={() => void handleRerun()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-medium text-white transition-colors cursor-pointer"
          >
            <RefreshCw className="w-4 h-4" />
            {rerunning ? 'Starting...' : 'Retry Audit'}
          </button>
        </section>
      )}

      {/* Completed Scorecard */}
      {scan.status === 'COMPLETED' && (() => {
        const effectiveReport = auditReport ?? scan.summary?.auditReport ?? null;
        const primaryDomain = effectiveReport?.domains?.[0];
        const isWebsiteReport = !primaryDomain || primaryDomain === 'website';
        const checksPassed = effectiveReport
          ? effectiveReport.checks.filter((c) => c.status === 'passed').length
          : 0;
        const totalChecks = effectiveReport ? effectiveReport.checks.length : 0;

        const verdict =
          scan.summary?.verdict ??
          ((scan.summary?.criticalCount ?? 0) > 0 || (scan.score ?? 0) < 60
            ? 'NOT_READY'
            : (scan.score ?? 0) < 85
              ? 'NEEDS_WORK'
              : 'UNVERIFIED');
        const blockers = scan.summary?.blockerCount ?? scan.summary?.criticalCount ?? 0;
        const unassessedCount =
          scan.summary?.assessmentCoverage?.unassessedCategories?.length ?? 0;

        const verdictBannerColor =
          verdict === 'READY'
            ? 'border-emerald-500/40 bg-emerald-50/70 dark:bg-emerald-950/20 text-emerald-800 dark:text-emerald-300'
            : verdict === 'NOT_READY'
              ? 'border-rose-500/40 bg-rose-50/70 dark:bg-rose-950/20 text-rose-800 dark:text-rose-300'
              : 'border-amber-500/40 bg-amber-50/70 dark:bg-amber-950/20 text-amber-800 dark:text-amber-300';

        const verdictTitle =
          verdict === 'READY'
            ? 'READY TO SHIP'
            : verdict === 'NEEDS_WORK'
              ? 'NEEDS WORK'
              : verdict === 'UNVERIFIED'
                ? 'UNVERIFIED'
                : 'BLOCKED';

        return (
        <>
          <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/80 p-6 sm:p-8 space-y-6">
            <div className="flex flex-col lg:flex-row lg:flex-wrap lg:items-center justify-between gap-6">
              {isWebsiteReport ? (
                <ScoreGauge score={scan.score ?? 0} grade={scan.grade ?? 'F'} />
              ) : (
                <div className={`rounded-xl border px-5 py-4 min-w-[190px] space-y-1 shrink-0 ${verdictBannerColor}`}>
                  <div className="text-[11px] font-mono uppercase tracking-wider opacity-80">
                    {primaryDomain === 'business'
                      ? 'Commercial Gate'
                      : primaryDomain === 'automation'
                        ? 'Safety Gate'
                        : primaryDomain === 'launch'
                          ? 'Cross-Domain Gate'
                          : 'Code Gate'}
                  </div>
                  <div className="text-xl font-bold font-mono tracking-tight">
                    {verdictTitle}
                  </div>
                  <div className="text-xs font-mono tabular-nums opacity-90">
                    {totalChecks > 0 ? `${checksPassed}/${totalChecks} checks passed` : 'Evidence audit'}
                  </div>
                </div>
              )}

              <div className="flex-1 min-w-0 space-y-2">
                <div className="flex flex-wrap items-center gap-2.5 text-xs">
                  {verdict === 'READY' ? (
                    <span className="font-mono font-bold text-emerald-700 dark:text-emerald-400">
                      READY TO SHIP
                    </span>
                  ) : verdict === 'NEEDS_WORK' ? (
                    <span className="font-mono font-bold text-amber-700 dark:text-amber-400">
                      NEEDS WORK
                    </span>
                  ) : verdict === 'UNVERIFIED' ? (
                    <span className="font-mono font-bold text-amber-700 dark:text-amber-400">
                      UNVERIFIED
                      {unassessedCount > 0 ? ` · ${unassessedCount} unassessed checks` : ' · incomplete evidence'}
                    </span>
                  ) : (
                    <span className="font-mono font-bold text-rose-700 dark:text-rose-400">
                      BLOCKED{blockers > 0 ? ` · ${blockers} blocking` : ''}
                    </span>
                  )}
                  {scan.summary?.detectedStack && scan.summary.detectedStack.length > 0 && (
                    <>
                      <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                      <span className="text-zinc-600 dark:text-zinc-300">
                        Stack: {scan.summary.detectedStack.join(', ')}
                      </span>
                    </>
                  )}
                </div>

                <h1 className="text-lg sm:text-xl font-semibold font-mono text-zinc-900 dark:text-zinc-100 break-all">
                  {scan.targetUrl}
                </h1>
                <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400">
                  <span className="font-medium text-zinc-800 dark:text-zinc-200">
                    {primaryDomain === 'business'
                      ? 'Business Audit'
                      : primaryDomain === 'automation'
                        ? 'Automation Audit'
                        : primaryDomain === 'launch'
                          ? 'Complete Launch Audit'
                          : primaryDomain === 'development'
                            ? 'Development CLI Audit'
                            : scan.scanMode === 'PLAYWRIGHT'
                              ? 'Full Browser Audit'
                              : 'Fast HTTP Audit'}
                  </span>
                  {isWebsiteReport && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">{scan.pagesScanned} pages audited</span>
                    </>
                  )}
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">
                    {scan.durationMs ? `${(scan.durationMs / 1000).toFixed(2)}s` : '—'}
                  </span>
                  <span aria-hidden="true">·</span>
                  <span>{scan.triggerType === 'WEBHOOK' ? 'Deploy Webhook' : 'Manual Scan'}</span>
                  {isWebsiteReport && scan.summary?.assessmentCoverage && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {scan.summary.assessmentCoverage.assessedCategories}/
                        {scan.summary.assessmentCoverage.totalCategories} categories scored
                      </span>
                    </>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 shrink-0 w-full">
                <button
                  type="button"
                  onClick={() => void handleCopyFixPrompt()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedFixPrompt ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      Copied Fix Prompt
                    </>
                  ) : (
                    <>
                      <Terminal className="w-3.5 h-3.5" />
                      Copy Fix Prompt
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => void handleCopyMarkdown()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedMarkdown ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      Copied Markdown
                    </>
                  ) : (
                    <>
                      <FileText className="w-3.5 h-3.5" />
                      Copy Markdown Bug Report
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={() => void handleDownloadSarif()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export SARIF
                </button>
                {effectiveReport && (
                  <button
                    type="button"
                    onClick={() => void handleCopyAuditJson()}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {copiedAuditJson ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                        Copied Audit JSON
                      </>
                    ) : (
                      <>
                        <FileCode2 className="w-3.5 h-3.5" />
                        Copy Audit JSON
                      </>
                    )}
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => void handleCopyLink()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedLink ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400" />
                      Link Copied
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" />
                      Copy Shareable Link
                    </>
                  )}
                </button>
                <button
                  type="button"
                  disabled={rerunning}
                  onClick={() => void handleRerun()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  {rerunning ? 'Re-running...' : 'Recheck'}
                </button>
              </div>
            </div>

            {/* Category Breakdown Bars (Website audits only) */}
            {isWebsiteReport && scan.summary?.categoryScores && scan.summary.categoryScores.length > 0 && (
              <div className="pt-5 border-t border-zinc-200 dark:border-zinc-800 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-3">
                {scan.summary.categoryScores.map((cat) => {
                  const catScore = cat.score ?? 0;
                  const barColor =
                    cat.status === 'unassessed'
                      ? 'bg-zinc-300 dark:bg-zinc-700'
                      : catScore >= 90
                        ? 'bg-emerald-600 dark:bg-emerald-500'
                        : catScore >= 70
                          ? 'bg-amber-500'
                          : 'bg-rose-600 dark:bg-rose-500';
                  return (
                    <div key={cat.category} className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-medium text-zinc-800 dark:text-zinc-200">
                          {CATEGORY_LABELS[cat.category]}
                        </span>
                        <span className="font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                          {cat.status === 'unassessed'
                            ? 'unassessed'
                            : `${catScore}/100${cat.findingsCount > 0 ? ` · ${cat.findingsCount}f` : ''}`}
                        </span>
                      </div>
                      <div className="h-1.5 rounded-full bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                        <div
                          className={`h-full transition-all ${barColor}`}
                          style={{ width: cat.status === 'unassessed' ? '0%' : `${catScore}%` }}
                        />
                      </div>
                    </div>
                  );
                })}
              </div>
            )}

            {/* Summary Metrics & Passed Checks */}
            <div className="pt-5 border-t border-zinc-200 dark:border-zinc-800 grid grid-cols-1 md:grid-cols-12 gap-6">
              <div className="md:col-span-5 grid grid-cols-3 gap-3">
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/70 p-3.5">
                  <div className="flex items-center gap-1.5 text-xs text-rose-700 dark:text-rose-400 font-medium">
                    <AlertCircle className="w-3.5 h-3.5" />
                    Critical
                  </div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-50 mt-1">
                    {scan.summary?.criticalCount ?? 0}
                  </div>
                </div>
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/70 p-3.5">
                  <div className="flex items-center gap-1.5 text-xs text-amber-700 dark:text-amber-400 font-medium">
                    <AlertTriangle className="w-3.5 h-3.5" />
                    Warning
                  </div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-50 mt-1">
                    {scan.summary?.warningCount ?? 0}
                  </div>
                </div>
                <div className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/70 p-3.5">
                  <div className="flex items-center gap-1.5 text-xs text-sky-700 dark:text-sky-400 font-medium">
                    <Info className="w-3.5 h-3.5" />
                    Info
                  </div>
                  <div className="text-2xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-50 mt-1">
                    {scan.summary?.infoCount ?? 0}
                  </div>
                </div>
              </div>

              <div className="md:col-span-7 space-y-2">
                <h2 className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                  Passed Checks
                </h2>
                {scan.summary?.passedChecks && scan.summary.passedChecks.length > 0 ? (
                  <ul className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-1.5 text-xs text-zinc-700 dark:text-zinc-300">
                    {scan.summary.passedChecks.map((check) => (
                      <li key={check} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                        <span>{check}</span>
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-xs text-zinc-500">
                    Resolve critical issues below to clear launch checks.
                  </p>
                )}
              </div>
            </div>
          </section>

          {/* Regression Diff vs Previous Completed Run */}
          {scanDiff && (
            <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-zinc-900 dark:text-zinc-100">
                    <GitCompare className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                    Regression Diff vs #{scanDiff.baselineSlug}
                  </span>
                  {isWebsiteReport && scanDiff.scoreDelta !== null && (
                    <>
                      <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                      <span
                        className={`font-mono font-semibold tabular-nums ${
                          scanDiff.scoreDelta > 0
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : scanDiff.scoreDelta < 0
                              ? 'text-rose-700 dark:text-rose-400'
                              : 'text-zinc-600 dark:text-zinc-400'
                        }`}
                      >
                        Score {scanDiff.scoreDelta >= 0 ? `+${scanDiff.scoreDelta}` : scanDiff.scoreDelta}
                      </span>
                    </>
                  )}
                  {scanDiff.verdictChanged && (
                    <>
                      <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                      <span className="font-mono text-zinc-700 dark:text-zinc-300">
                        {scanDiff.previousVerdict ?? '—'} → {scanDiff.currentVerdict ?? '—'}
                      </span>
                    </>
                  )}
                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                  <span className="font-mono tabular-nums text-rose-700 dark:text-rose-400">
                    +{scanDiff.newFindings.length} new
                  </span>
                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                  <span className="font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
                    -{scanDiff.resolvedFindings.length} resolved
                  </span>
                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                  <span className="font-mono tabular-nums text-zinc-500 dark:text-zinc-400">
                    {scanDiff.unchangedCount} unchanged
                  </span>
                  {scanDiff.vitalsDelta?.lcpDeltaMs !== null &&
                    scanDiff.vitalsDelta?.lcpDeltaMs !== undefined && (
                      <>
                        <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                        <span className="font-mono tabular-nums text-zinc-600 dark:text-zinc-300">
                          LCP {scanDiff.vitalsDelta.lcpDeltaMs > 0 ? '+' : ''}
                          {Math.round(scanDiff.vitalsDelta.lcpDeltaMs)}ms
                        </span>
                      </>
                    )}
                </div>

                <div className="flex items-center gap-3 shrink-0">
                  {(scanDiff.newFindings.length > 0 || scanDiff.resolvedFindings.length > 0) && (
                    <button
                      type="button"
                      onClick={() => setShowDiffDetails((v) => !v)}
                      className="text-xs font-medium text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      {showDiffDetails ? 'Hide delta details' : 'Inspect delta'}
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => onNavigate(`/reports/${scanDiff.baselineSlug}`)}
                    className="px-3 py-1.5 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    Open Baseline #{scanDiff.baselineSlug}
                  </button>
                </div>
              </div>

              {showDiffDetails && (
                <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800 grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
                  <div className="space-y-2">
                    <div className="font-semibold text-rose-700 dark:text-rose-400">
                      New Findings ({scanDiff.newFindings.length})
                    </div>
                    {scanDiff.newFindings.length === 0 ? (
                      <p className="text-zinc-500 dark:text-zinc-400">No newly introduced defects.</p>
                    ) : (
                      <ul className="space-y-1.5">
                        {scanDiff.newFindings.slice(0, 8).map((item, idx) => (
                          <li key={idx} className="text-zinc-700 dark:text-zinc-300 font-mono">
                            [{item.severity}] {item.title}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                  <div className="space-y-2">
                    <div className="font-semibold text-emerald-700 dark:text-emerald-400">
                      Resolved Findings ({scanDiff.resolvedFindings.length})
                    </div>
                    {scanDiff.resolvedFindings.length === 0 ? (
                      <p className="text-zinc-500 dark:text-zinc-400">No findings cleared since baseline.</p>
                    ) : (
                      <ul className="space-y-1.5">
                        {scanDiff.resolvedFindings.slice(0, 8).map((item, idx) => (
                          <li key={idx} className="text-zinc-700 dark:text-zinc-300 font-mono line-through opacity-80">
                            [{item.severity}] {item.title}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                </div>
              )}
            </section>
          )}

          {/* Web Vitals & Performance Telemetry */}
          {scan.summary?.webVitals && (() => {
            const v = scan.summary.webVitals;
            const lcpCls =
              v.lcpMs === null
                ? 'text-zinc-500 dark:text-zinc-400'
                : v.lcpMs <= 2500
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : v.lcpMs <= 4000
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-rose-700 dark:text-rose-400';
            const clsCls =
              v.cls === null
                ? 'text-zinc-500 dark:text-zinc-400'
                : v.cls <= 0.1
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : v.cls <= 0.25
                    ? 'text-amber-700 dark:text-amber-400'
                    : 'text-rose-700 dark:text-rose-400';
            return (
              <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Activity className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                    <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                      Core Web Vitals &amp; Payload Telemetry
                    </h2>
                  </div>
                  <span className="text-xs font-mono text-zinc-500 dark:text-zinc-400 tabular-nums">
                    {v.domNodes} DOM nodes · {v.uncompressedAssetsCount} uncompressed &gt;50KB
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
                  <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3">
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">LCP</div>
                    <div className={`text-lg font-bold font-mono tabular-nums mt-0.5 ${lcpCls}`}>
                      {v.lcpMs !== null ? `${Math.round(v.lcpMs)}ms` : '—'}
                    </div>
                  </div>
                  <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3">
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">TTFB</div>
                    <div className="text-lg font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-0.5">
                      {v.ttfbMs !== null ? `${Math.round(v.ttfbMs)}ms` : '—'}
                    </div>
                  </div>
                  <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3">
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">FCP</div>
                    <div className="text-lg font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-0.5">
                      {v.fcpMs !== null ? `${Math.round(v.fcpMs)}ms` : '—'}
                    </div>
                  </div>
                  <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3">
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">CLS</div>
                    <div className={`text-lg font-bold font-mono tabular-nums mt-0.5 ${clsCls}`}>
                      {v.cls !== null ? v.cls.toFixed(3) : '—'}
                    </div>
                  </div>
                  <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3">
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">JS Payload</div>
                    <div className="text-lg font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-0.5">
                      {formatBytesKb(v.jsPayloadKb)}
                    </div>
                  </div>
                  <div className="border-t border-zinc-200 dark:border-zinc-800 pt-3">
                    <div className="text-[11px] text-zinc-500 dark:text-zinc-400">Total Transfer</div>
                    <div className="text-lg font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-100 mt-0.5">
                      {formatBytesKb(v.totalTransferKb)}
                    </div>
                  </div>
                </div>
              </section>
            );
          })()}

          {/* Video, Audio & Stream Media Health */}
          {scan.summary?.mediaSummary && (() => {
            const media = scan.summary.mediaSummary;
            return (
              <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-5">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <Film className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                    <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                      Video, Audio &amp; Stream Health
                    </h2>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums text-zinc-600 dark:text-zinc-400">
                    <span>{media.videoCount} video</span>
                    <span aria-hidden="true">·</span>
                    <span>{media.audioCount} audio</span>
                    <span aria-hidden="true">·</span>
                    <span>{media.streamCount} streams</span>
                    <span aria-hidden="true">·</span>
                    <span className={media.brokenCount > 0 ? 'text-rose-700 dark:text-rose-400 font-semibold' : 'text-emerald-700 dark:text-emerald-400'}>
                      {media.brokenCount} broken
                    </span>
                    {media.autoplayBlockedRiskCount > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-amber-700 dark:text-amber-400">
                          {media.autoplayBlockedRiskCount} autoplay risk
                        </span>
                      </>
                    )}
                    {media.missingCaptionsCount > 0 && (
                      <>
                        <span aria-hidden="true">·</span>
                        <span className="text-amber-700 dark:text-amber-400">
                          {media.missingCaptionsCount} missing captions
                        </span>
                      </>
                    )}
                  </div>
                </div>

                {media.items.length === 0 ? (
                  <p className="text-xs text-zinc-500 dark:text-zinc-400">
                    No &lt;video&gt;, &lt;audio&gt;, or HLS/DASH stream sources detected on the audited pages.
                  </p>
                ) : (
                  <div className="overflow-x-auto rounded-lg border border-zinc-200 dark:border-zinc-800">
                    <table className="w-full text-left text-xs">
                      <thead className="bg-zinc-50 dark:bg-zinc-950 border-b border-zinc-200 dark:border-zinc-800 text-zinc-500 dark:text-zinc-400 font-medium">
                        <tr>
                          <th className="py-2.5 px-3">Type</th>
                          <th className="py-2.5 px-3">Source URL</th>
                          <th className="py-2.5 px-3 text-right">HTTP</th>
                          <th className="py-2.5 px-3">CORS / Range</th>
                          <th className="py-2.5 px-3">State</th>
                          <th className="py-2.5 px-3 text-right">Dimensions</th>
                          <th className="py-2.5 px-3">Diagnostics</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-zinc-200 dark:divide-zinc-800 font-mono">
                        {media.items.map((item, idx) => (
                          <tr key={`${item.src}-${idx}`} className="bg-white dark:bg-zinc-900/40">
                            <td className="py-2.5 px-3 text-zinc-800 dark:text-zinc-200 whitespace-nowrap">
                              {item.kind}
                            </td>
                            <td className="py-2.5 px-3 max-w-xs truncate text-zinc-600 dark:text-zinc-300" title={item.src}>
                              {item.src}
                            </td>
                            <td className={`py-2.5 px-3 text-right tabular-nums whitespace-nowrap ${
                              item.status !== null && item.status >= 200 && item.status < 400
                                ? 'text-emerald-700 dark:text-emerald-400'
                                : 'text-rose-700 dark:text-rose-400 font-semibold'
                            }`}>
                              {item.status ?? 'ERR'}
                            </td>
                            <td className="py-2.5 px-3 whitespace-nowrap text-zinc-600 dark:text-zinc-400">
                              {item.corsAllowed === false ? 'CORS blocked' : item.corsAllowed === true ? 'CORS ok' : 'same-origin'}
                              {' · '}
                              {item.acceptRanges ? 'Range' : 'No range'}
                            </td>
                            <td className={`py-2.5 px-3 whitespace-nowrap ${
                              item.playable ? 'text-emerald-700 dark:text-emerald-400' : 'text-rose-700 dark:text-rose-400'
                            }`}>
                              {item.playable ? 'Playable' : 'Unplayable'}
                            </td>
                            <td className="py-2.5 px-3 text-right tabular-nums whitespace-nowrap text-zinc-600 dark:text-zinc-400">
                              {item.videoWidth && item.videoHeight
                                ? `${item.videoWidth}×${item.videoHeight}`
                                : '—'}
                            </td>
                            <td className="py-2.5 px-3 font-sans text-zinc-700 dark:text-zinc-300">
                              {item.warnings.length > 0 ? item.warnings.join('; ') : 'Nominal'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </section>
            );
          })()}

          {/* Crawl Links, Accessibility & Ephemeral Auth Summary */}
          {(scan.summary?.linkSummary ||
            scan.summary?.a11ySummary ||
            (scan.summary?.authHeaderNamesUsed && scan.summary.authHeaderNamesUsed.length > 0)) && (
            <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-5">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {scan.summary?.linkSummary && (
                  <div className="space-y-2.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                      <Link2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                      Links &amp; Crawl Hygiene
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono tabular-nums text-zinc-600 dark:text-zinc-400">
                      <span>{scan.summary.linkSummary.checkedCount} checked</span>
                      <span aria-hidden="true">·</span>
                      <span className={scan.summary.linkSummary.brokenCount > 0 ? 'text-rose-700 dark:text-rose-400 font-semibold' : 'text-emerald-700 dark:text-emerald-400'}>
                        {scan.summary.linkSummary.brokenCount} broken
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>
                        robots.txt: {scan.summary.linkSummary.hasRobotsTxt === null ? '—' : scan.summary.linkSummary.hasRobotsTxt ? 'present' : 'missing'}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span>
                        sitemap.xml: {scan.summary.linkSummary.hasSitemapXml === null ? '—' : scan.summary.linkSummary.hasSitemapXml ? 'present' : 'missing'}
                      </span>
                    </div>
                    {scan.summary.linkSummary.brokenLinks.length > 0 && (
                      <ul className="space-y-1 text-xs font-mono text-rose-700 dark:text-rose-400 pt-1">
                        {scan.summary.linkSummary.brokenLinks.slice(0, 6).map((lnk, idx) => (
                          <li key={idx} className="truncate">
                            [{lnk.status ?? 'ERR'}] {lnk.url}
                          </li>
                        ))}
                      </ul>
                    )}
                  </div>
                )}

                {scan.summary?.a11ySummary && (
                  <div className="space-y-2.5">
                    <div className="flex items-center gap-2 text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                      <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                      Accessibility Semantics
                    </div>
                    <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs font-mono tabular-nums text-zinc-600 dark:text-zinc-400">
                      <span>Missing alt: {scan.summary.a11ySummary.missingAltCount}</span>
                      <span aria-hidden="true">·</span>
                      <span>Unlabeled controls: {scan.summary.a11ySummary.unlabeledControlsCount}</span>
                      <span aria-hidden="true">·</span>
                      <span>Missing form labels: {scan.summary.a11ySummary.missingFormLabelsCount}</span>
                      <span aria-hidden="true">·</span>
                      <span>Main landmark: {scan.summary.a11ySummary.missingMainLandmark ? 'missing' : 'present'}</span>
                      <span aria-hidden="true">·</span>
                      <span>Heading skips: {scan.summary.a11ySummary.headingSkipsCount}</span>
                    </div>
                  </div>
                )}
              </div>

              {scan.summary?.authHeaderNamesUsed && scan.summary.authHeaderNamesUsed.length > 0 && (
                <div className="pt-4 border-t border-zinc-200 dark:border-zinc-800 text-xs text-zinc-500 dark:text-zinc-400 font-mono">
                  Ephemeral staging headers used in memory only (not persisted):{' '}
                  {scan.summary.authHeaderNamesUsed.join(', ')}
                </div>
              )}
            </section>
          )}

          {/* Live Internet Market Signals & Competitors (Idea / Business Stage) */}
          {effectiveReport && (() => {
            const marketSummaryEv = effectiveReport.evidence.find((e) => e.id === 'ev_biz_market_30d');
            const signalLinks = effectiveReport.evidence.filter(
              (e) => e.source.startsWith('market-') || e.source === 'shipcheck-competitor-probe'
            );
            if (!marketSummaryEv && signalLinks.length === 0) return null;
            return (
              <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                    Live Internet Demand &amp; Competitors
                  </h2>
                  {marketSummaryEv?.excerpt && (
                    <span className="text-xs font-mono text-zinc-600 dark:text-zinc-300">
                      {marketSummaryEv.excerpt}
                    </span>
                  )}
                </div>
                {signalLinks.length > 0 && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {signalLinks.slice(0, 6).map((item) => {
                      const safeHref = item.locator && /^https?:\/\//i.test(item.locator) ? item.locator : null;
                      return (
                        <div
                          key={item.id}
                          className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60 p-3.5 space-y-1 text-xs"
                        >
                          <div className="font-mono text-[11px] uppercase tracking-wide text-zinc-500 dark:text-zinc-400">
                            {item.source.replace(/^market-/, '').replace(/^shipcheck-/, '')}
                          </div>
                          <div className="font-medium text-zinc-800 dark:text-zinc-200 truncate">
                            {item.excerpt || item.locator}
                          </div>
                          {safeHref && (
                            <a
                              href={safeHref}
                              target="_blank"
                              rel="noopener noreferrer"
                              className="block font-mono text-[11px] text-emerald-700 dark:text-emerald-400 hover:underline truncate"
                            >
                              {safeHref}
                            </a>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            );
          })()}

          {/* Evidence-Backed Verification Ledger (AuditReport v1.0.0) */}
          {(auditReport ?? scan.summary?.auditReport) && (() => {
            const report = (auditReport ?? scan.summary?.auditReport)!;
            const visibleEvidence = showAllEvidence ? report.evidence : report.evidence.slice(0, 6);
            return (
              <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-6">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="space-y-1">
                    <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                      Verification Ledger
                    </h2>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-zinc-500 dark:text-zinc-400">
                      <span>schema v{report.schemaVersion}</span>
                      <span aria-hidden="true">·</span>
                      <span>policy {report.policyVersion}</span>
                      <span aria-hidden="true">·</span>
                      <span>{report.targetFingerprint}</span>
                    </div>
                  </div>
                  <span className="text-xs font-mono font-semibold text-zinc-700 dark:text-zinc-300 tabular-nums">
                    {report.checks.filter((c) => c.status === 'passed').length}/{report.checks.length} checks passed · {report.evidence.length} evidence
                  </span>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                  {report.checks.map((check) => {
                    const statusStyle =
                      check.status === 'passed'
                        ? 'text-emerald-700 dark:text-emerald-400'
                        : check.status === 'failed'
                          ? 'text-rose-700 dark:text-rose-400'
                          : 'text-amber-700 dark:text-amber-400';
                    const StatusIcon =
                      check.status === 'passed'
                        ? CheckCircle2
                        : check.status === 'failed'
                          ? AlertCircle
                          : HelpCircle;
                    return (
                      <div
                        key={check.id}
                        className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60 p-3.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-mono text-zinc-800 dark:text-zinc-200 truncate">
                            {check.id}
                          </span>
                          <span className={`inline-flex items-center gap-1 font-mono font-semibold shrink-0 ${statusStyle}`}>
                            <StatusIcon className="w-3.5 h-3.5" />
                            {check.status}
                          </span>
                        </div>
                        {check.title && (
                          <p className="text-xs text-zinc-600 dark:text-zinc-400">
                            {check.title}
                          </p>
                        )}
                        <div className="text-[11px] font-mono text-zinc-500 dark:text-zinc-500">
                          {check.required ? 'required' : 'optional'} · {check.evidenceIds.length} evidence
                        </div>
                        {check.reason && (
                          <p className="text-xs text-amber-700 dark:text-amber-400">
                            {check.reason}
                          </p>
                        )}
                      </div>
                    );
                  })}
                </div>

                {(report.limitations.length > 0 || report.assumptions.length > 0) && (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-4 border-t border-zinc-200 dark:border-zinc-800">
                    <div className="space-y-2">
                      <p className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                        Limitations
                      </p>
                      {report.limitations.length === 0 ? (
                        <p className="text-xs text-zinc-500 dark:text-zinc-400">
                          Full browser checks executed within page cap.
                        </p>
                      ) : (
                        <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300">
                          {report.limitations.map((item) => (
                            <li key={item} className="flex items-start gap-2">
                              <AlertTriangle className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
                              <span>{item}</span>
                            </li>
                          ))}
                        </ul>
                      )}
                    </div>

                    <div className="space-y-2">
                      <p className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                        Assumptions
                      </p>
                      <ul className="space-y-1.5 text-xs text-zinc-700 dark:text-zinc-300">
                        {report.assumptions.map((item) => (
                          <li key={item} className="flex items-start gap-2">
                            <Info className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0 mt-0.5" />
                            <span>{item}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                )}

                {report.evidence.length > 0 && (
                  <div className="space-y-3 pt-4 border-t border-zinc-200 dark:border-zinc-800">
                    <div className="flex items-center justify-between gap-2">
                      <p className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                        Evidence Provenance ({report.evidence.length})
                      </p>
                      {report.evidence.length > 6 && (
                        <button
                          type="button"
                          onClick={() => setShowAllEvidence((v) => !v)}
                          className="text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
                        >
                          {showAllEvidence ? 'Show fewer' : `Show all ${report.evidence.length}`}
                        </button>
                      )}
                    </div>
                    <div className="divide-y divide-zinc-200 dark:divide-zinc-800 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950/60">
                      {visibleEvidence.map((ev) => (
                        <div key={ev.id} className="px-3.5 py-2.5 text-xs space-y-1">
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2 font-mono">
                              <span className="font-semibold text-zinc-800 dark:text-zinc-200">{ev.id}</span>
                              <span className="text-zinc-400">·</span>
                              <span className="text-zinc-600 dark:text-zinc-400">{ev.kind}</span>
                              <span className="text-zinc-400">·</span>
                              <span className="text-zinc-600 dark:text-zinc-400">{ev.source}</span>
                            </div>
                            <span className="font-mono text-zinc-500 dark:text-zinc-400">
                              confidence {ev.confidence}
                              {ev.artifactHash ? ` · #${ev.artifactHash}` : ''}
                            </span>
                          </div>
                          {ev.locator && (
                            <p className="font-mono text-[11px] text-zinc-500 dark:text-zinc-400 truncate">
                              {ev.locator}
                            </p>
                          )}
                          {ev.excerpt && (
                            <p className="text-zinc-700 dark:text-zinc-300 truncate">
                              {ev.excerpt}
                            </p>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </section>
            );
          })()}

          {/* Visual Screenshot Evidence */}
          {scan.summary?.screenshots && scan.summary.screenshots.length > 0 && (
            <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-5">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <Camera className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                  <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                    Viewport Screenshot Evidence
                  </h2>
                </div>
                <span className="text-xs text-zinc-500 dark:text-zinc-400">
                  Click any frame to inspect full capture
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {scan.summary.screenshots
                  .filter((shot) => typeof shot.dataUrl === 'string' && shot.dataUrl.startsWith('data:image/'))
                  .map((shot, idx) => (
                    <button
                      key={`${shot.viewport}-${idx}`}
                      type="button"
                      onClick={() => setLightboxShot(shot)}
                      className="text-left rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 overflow-hidden hover:border-emerald-500/60 transition-colors cursor-pointer group"
                    >
                      <div className="aspect-video w-full bg-zinc-100 dark:bg-zinc-900 overflow-hidden border-b border-zinc-200 dark:border-zinc-800">
                        <img
                          src={shot.dataUrl}
                          alt={`${shot.label} (${shot.viewport})`}
                          referrerPolicy="no-referrer"
                          className="w-full h-full object-cover object-top group-hover:scale-[1.01] transition-transform"
                        />
                      </div>
                      <div className="p-4 space-y-1">
                        <div className="flex items-center justify-between gap-2 text-xs">
                          <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                            {shot.label}
                          </span>
                          <span className="font-mono text-zinc-500 dark:text-zinc-400 tabular-nums">
                            {shot.viewport}
                          </span>
                        </div>
                        {shot.caption && (
                          <p className="text-xs text-zinc-600 dark:text-zinc-400 truncate">
                            {shot.caption}
                          </p>
                        )}
                      </div>
                    </button>
                  ))}
              </div>
            </section>
          )}

          {/* Interactive Filters & Expandable Issues (Domain-Native vs Website) */}
          {!isWebsiteReport && effectiveReport ? (() => {
            const evidenceMap = new Map(effectiveReport.evidence.map((ev) => [ev.id, ev]));
            const filteredDomainFindings = effectiveReport.findings.filter((f: Finding) => {
              if (domainFilter !== 'ALL' && f.domain !== domainFilter) return false;
              if (domainSevFilter === 'HIGH_CRIT' && f.severity !== 'critical' && f.severity !== 'high') {
                return false;
              }
              if (domainSevFilter === 'MEDIUM_LOW' && f.severity !== 'medium' && f.severity !== 'low') {
                return false;
              }
              if (domainSevFilter === 'INFO' && f.severity !== 'info') return false;
              return true;
            });

            return (
              <section className="space-y-4">
                <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                  {primaryDomain === 'launch' ? (
                    <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900">
                      {(
                        [
                          ['ALL', 'All Domains'],
                          ['development', 'Development'],
                          ['website', 'Website'],
                          ['business', 'Business'],
                          ['automation', 'Automation'],
                        ] as Array<['ALL' | AuditDomain, string]>
                      ).map(([dom, label]) => (
                        <button
                          key={dom}
                          type="button"
                          onClick={() => setDomainFilter(dom)}
                          className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                            domainFilter === dom
                              ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                              : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200'
                          }`}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  ) : (
                    <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                      Domain Findings ({effectiveReport.findings.length})
                    </div>
                  )}

                  <div className="flex flex-wrap max-w-full items-center gap-1 p-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 self-start">
                    {(
                      [
                        ['ALL', 'All Severities'],
                        ['HIGH_CRIT', 'Critical / High'],
                        ['MEDIUM_LOW', 'Medium / Low'],
                        ['INFO', 'Info'],
                      ] as const
                    ).map(([key, label]) => (
                      <button
                        key={key}
                        type="button"
                        onClick={() => setDomainSevFilter(key)}
                        className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          domainSevFilter === key
                            ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                            : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200'
                        }`}
                      >
                        {label}
                      </button>
                    ))}
                  </div>
                </div>

                {filteredDomainFindings.length === 0 ? (
                  <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 p-10 text-center space-y-2">
                    <CheckCircle2 className="w-7 h-7 text-emerald-600 dark:text-emerald-400 mx-auto" />
                    <p className="text-sm font-medium text-zinc-800 dark:text-zinc-200">
                      {effectiveReport.findings.length === 0
                        ? verdict === 'UNVERIFIED'
                          ? 'No defects flagged, but required checks remain unassessed (verdict: UNVERIFIED).'
                          : 'Zero domain findings — ready to ship.'
                        : 'No findings match the selected filters.'}
                    </p>
                  </div>
                ) : (
                  <div className="space-y-3">
                    {filteredDomainFindings.map((finding) => {
                      const isExpanded = expandedIssueIds.has(finding.id);
                      const isCrit = finding.severity === 'critical' || finding.severity === 'high';
                      const isMed = finding.severity === 'medium' || finding.severity === 'low';
                      const severityMeta = isCrit
                        ? { label: finding.severity.toUpperCase(), cls: 'text-rose-700 dark:text-rose-400', Icon: AlertCircle }
                        : isMed
                          ? { label: finding.severity.toUpperCase(), cls: 'text-amber-700 dark:text-amber-400', Icon: AlertTriangle }
                          : { label: 'INFO', cls: 'text-sky-700 dark:text-sky-400', Icon: Info };
                      const SevIcon = severityMeta.Icon;
                      const linkedEvidence = finding.evidenceIds
                        .map((id) => evidenceMap.get(id))
                        .filter((ev): ev is NonNullable<typeof ev> => Boolean(ev));

                      return (
                        <div
                          key={finding.id}
                          className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 overflow-hidden"
                        >
                          <button
                            type="button"
                            onClick={() => toggleIssue(finding.id)}
                            className="w-full text-left px-5 py-4 flex items-start justify-between gap-4 hover:bg-zinc-50 dark:hover:bg-zinc-800/30 transition-colors cursor-pointer"
                          >
                            <div className="space-y-1.5 min-w-0">
                              <div className="flex flex-wrap items-center gap-2 text-xs">
                                <span className={`inline-flex items-center gap-1 font-semibold font-mono ${severityMeta.cls}`}>
                                  <SevIcon className="w-3.5 h-3.5" />
                                  {severityMeta.label}
                                </span>
                                <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                                <span className="text-zinc-700 dark:text-zinc-300 font-medium capitalize">
                                  {finding.domain}
                                </span>
                                <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                                <span className="font-mono text-zinc-500 dark:text-zinc-400">
                                  {finding.ruleId}
                                </span>
                                <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                                <span className="text-zinc-500 dark:text-zinc-400">
                                  confidence {finding.confidence}
                                </span>
                                {finding.blocker && (
                                  <>
                                    <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                                    <span className="font-mono font-semibold text-rose-700 dark:text-rose-400">
                                      blocker
                                    </span>
                                  </>
                                )}
                              </div>
                              <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                                {finding.title}
                              </h3>
                              <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                                {finding.description}
                              </p>
                            </div>
                            <span className="text-zinc-400 shrink-0 mt-1">
                              {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                            </span>
                          </button>

                          {isExpanded && (
                            <div className="px-5 pb-5 pt-3 border-t border-zinc-200 dark:border-zinc-800/80 space-y-4 bg-zinc-50 dark:bg-zinc-950/50">
                              <div className="space-y-1">
                                <h4 className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                                  How to Fix
                                </h4>
                                <p className="text-sm text-zinc-700 dark:text-zinc-300 leading-relaxed">
                                  {finding.remediation}
                                </p>
                              </div>

                              {finding.verificationCriteria.length > 0 && (
                                <div className="space-y-1">
                                  <h4 className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                                    Verification Criteria
                                  </h4>
                                  <ul className="list-disc pl-5 space-y-1 text-xs text-zinc-700 dark:text-zinc-300">
                                    {finding.verificationCriteria.map((criterion, idx) => (
                                      <li key={idx}>{criterion}</li>
                                    ))}
                                  </ul>
                                </div>
                              )}

                              {linkedEvidence.length > 0 && (
                                <div className="space-y-1.5">
                                  <h4 className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                                    Linked Evidence
                                  </h4>
                                  <pre className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 p-3.5 text-xs font-mono text-zinc-800 dark:text-zinc-300 overflow-x-auto">
                                    {JSON.stringify(linkedEvidence, null, 2)}
                                  </pre>
                                </div>
                              )}
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </section>
            );
          })() : (
            <section className="space-y-4">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
                <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900">
                  {(Object.keys(CATEGORY_LABELS) as Array<'ALL' | IssueCategory>).map((cat) => {
                    const active = categoryFilter === cat;
                    return (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => setCategoryFilter(cat)}
                        className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                          active
                            ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                            : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200'
                        }`}
                      >
                        {CATEGORY_LABELS[cat]}{' '}
                        <span className="font-mono tabular-nums opacity-65 ml-1">
                          {categoryCounts[cat]}
                        </span>
                      </button>
                    );
                  })}
                </div>

                <div className="flex items-center gap-1 p-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 self-start">
                  {(['ALL', 'CRITICAL', 'WARNING', 'INFO'] as const).map((sev) => (
                    <button
                      key={sev}
                      type="button"
                      onClick={() => setSeverityFilter(sev)}
                      className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        severityFilter === sev
                          ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                          : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-200'
                      }`}
                    >
                      {sev === 'ALL'
                        ? 'All Severities'
                        : sev === 'CRITICAL'
                          ? 'Critical'
                          : sev === 'WARNING'
                            ? 'Warning'
                            : 'Info'}
                    </button>
                  ))}
                </div>
              </div>

              {filteredIssues.length === 0 ? (
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 p-10 text-center space-y-2">
                  <CheckCircle2 className="w-7 h-7 text-emerald-600 dark:text-emerald-400 mx-auto" />
                  <p className="text-sm font-medium text-zinc-800 dark:text-zinc-200">
                    {issues.length === 0
                      ? scan.summary?.verdict === 'UNVERIFIED'
                        ? 'No defects flagged, but required checks remain unassessed (verdict: UNVERIFIED).'
                        : 'Zero issues detected — ready to ship.'
                      : 'No issues match the selected filters.'}
                  </p>
                </div>
              ) : (
                <div className="space-y-3">
                  {filteredIssues.map((issue: ScanIssue) => {
                    const isExpanded = expandedIssueIds.has(issue.id);
                    const severityMeta =
                      issue.severity === 'CRITICAL'
                        ? { label: 'Critical', cls: 'text-rose-700 dark:text-rose-400', Icon: AlertCircle }
                        : issue.severity === 'WARNING'
                          ? { label: 'Warning', cls: 'text-amber-700 dark:text-amber-400', Icon: AlertTriangle }
                          : { label: 'Info', cls: 'text-sky-700 dark:text-sky-400', Icon: Info };
                    const SevIcon = severityMeta.Icon;

                    return (
                      <div
                        key={issue.id}
                        className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 overflow-hidden"
                      >
                        <button
                          type="button"
                          onClick={() => toggleIssue(issue.id)}
                          className="w-full text-left px-5 py-4 flex items-start justify-between gap-4 hover:bg-zinc-50 dark:hover:bg-zinc-800/30 transition-colors cursor-pointer"
                        >
                          <div className="space-y-1.5 min-w-0">
                            <div className="flex flex-wrap items-center gap-2 text-xs">
                              <span className={`inline-flex items-center gap-1 font-semibold ${severityMeta.cls}`}>
                                <SevIcon className="w-3.5 h-3.5" />
                                {severityMeta.label}
                              </span>
                              <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                              <span className="text-zinc-700 dark:text-zinc-300 font-medium">
                                {CATEGORY_LABELS[issue.category]}
                              </span>
                              {typeof issue.evidence?.ruleId === 'string' && (
                                <>
                                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                                  <span className="font-mono text-zinc-500 dark:text-zinc-400">
                                    {issue.evidence.ruleId}
                                  </span>
                                </>
                              )}
                              {typeof issue.evidence?.confidence === 'string' && (
                                <>
                                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                                  <span className="text-zinc-500 dark:text-zinc-400">
                                    confidence {issue.evidence.confidence}
                                  </span>
                                </>
                              )}
                              <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-600">·</span>
                              <span className="font-mono text-zinc-500 dark:text-zinc-400 truncate max-w-md">
                                {issue.pageUrl}
                              </span>
                            </div>
                            <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
                              {issue.title}
                            </h3>
                            <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
                              {issue.description}
                            </p>
                          </div>
                          <span className="text-zinc-400 shrink-0 mt-1">
                            {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                          </span>
                        </button>

                        {isExpanded && (
                          <div className="px-5 pb-5 pt-3 border-t border-zinc-200 dark:border-zinc-800/80 space-y-4 bg-zinc-50 dark:bg-zinc-950/50">
                            <div className="space-y-1">
                              <h4 className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                                How to Fix
                              </h4>
                              <p className="text-sm text-zinc-700 dark:text-zinc-300 leading-relaxed">
                                {issue.remediation}
                              </p>
                            </div>

                            <div className="space-y-1.5">
                              <h4 className="text-xs font-semibold text-zinc-500 dark:text-zinc-400">
                                Captured Evidence
                              </h4>
                              {typeof issue.evidence?.screenshotDataUrl === 'string' &&
                                issue.evidence.screenshotDataUrl.startsWith('data:image/') && (
                                  <div className="mb-3 rounded-lg border border-zinc-200 dark:border-zinc-800 overflow-hidden bg-zinc-100 dark:bg-zinc-950 max-w-md">
                                    <img
                                      src={issue.evidence.screenshotDataUrl}
                                      alt={`Screenshot evidence for ${issue.title}`}
                                      referrerPolicy="no-referrer"
                                      className="w-full h-auto object-contain"
                                    />
                                  </div>
                                )}
                              <pre className="rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 p-3.5 text-xs font-mono text-zinc-800 dark:text-zinc-300 overflow-x-auto">
                                {JSON.stringify(
                                  issue.evidence?.screenshotDataUrl
                                    ? { ...issue.evidence, screenshotDataUrl: '[screenshot rendered above]' }
                                    : issue.evidence,
                                  null,
                                  2
                                )}
                              </pre>
                            </div>
                          </div>
                        )}
                      </div>
                    );
                  })}
                </div>
              )}
            </section>
          )}
        </>
        );
      })()}

      {lightboxShot && (
        <div
          role="dialog"
          aria-modal="true"
          aria-label={lightboxShot.label}
          onClick={() => setLightboxShot(null)}
          className="fixed inset-0 z-50 bg-zinc-950/80 backdrop-blur-sm flex items-center justify-center p-6"
        >
          {/* shipcheck-ignore: inner lightbox content container; onClick only stops backdrop close */}
          <div onClick={(e) => e.stopPropagation()} /* shipcheck-ignore */ className="max-w-4xl w-full rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 overflow-hidden" >
            <div className="px-5 py-3.5 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-4">
              <div className="text-xs">
                <span className="font-semibold text-zinc-900 dark:text-zinc-100">
                  {lightboxShot.label}
                </span>
                <span className="mx-2 text-zinc-400">·</span>
                <span className="font-mono text-zinc-500 dark:text-zinc-400">
                  {lightboxShot.viewport}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setLightboxShot(null)}
                aria-label="Close screenshot preview"
                className="p-1.5 rounded-lg text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="p-4 bg-zinc-100 dark:bg-zinc-950 max-h-[75vh] overflow-auto">
              <img
                src={lightboxShot.dataUrl}
                alt={lightboxShot.label}
                referrerPolicy="no-referrer"
                className="w-full h-auto rounded border border-zinc-200 dark:border-zinc-800"
              />
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
