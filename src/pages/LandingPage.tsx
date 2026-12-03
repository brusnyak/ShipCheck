import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Bot,
  Check,
  ChevronDown,
  Copy,
  Film,
  FlaskConical,
  Globe,
  Lock,
  RefreshCw,
  SlidersHorizontal,
  Terminal,
  Webhook,
} from 'lucide-react';
import { AUDIT_PACKS, type AuditDomain, type AuditPackDescriptor } from '../../shared/auditCore';
import {
  createAudit,
  fetchAuditPacks,
  fetchMyScans,
  fetchRecentScans,
} from '../lib/api';
import { useAuth } from '../context/AuthContext';
import type { ScanRun } from '../types/shipcheck';

interface LandingPageProps {
  onNavigate: (path: string) => void;
}

function formatRelativeTime(iso: string): string {
  const diffSec = Math.max(1, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  return new Date(iso).toLocaleDateString();
}

function getGradeColorClass(grade: string | null): string {
  if (grade === 'A' || grade === 'B') return 'text-emerald-700 dark:text-emerald-400';
  if (grade === 'C' || grade === 'D') return 'text-amber-700 dark:text-amber-400';
  if (grade === 'F') return 'text-rose-700 dark:text-rose-400';
  return 'text-zinc-500 dark:text-zinc-400';
}

function getVerdictShortLabel(scan: ScanRun): string {
  const v = scan.summary?.verdict;
  if (v === 'READY') return 'READY';
  if (v === 'NEEDS_WORK') return 'NEEDS WORK';
  if (v === 'UNVERIFIED') return 'UNVERIFIED';
  if (v === 'NOT_READY') return 'BLOCKED';
  return scan.grade ?? '—';
}

export function LandingPage({ onNavigate }: LandingPageProps) {
  const { user, idToken, plan, usage, refreshAccount, getFreshToken } = useAuth();
  const [selectedDomain, setSelectedDomain] = useState<AuditDomain>('website');
  const [packs, setPacks] = useState<AuditPackDescriptor[]>(AUDIT_PACKS);
  const [urlInput, setUrlInput] = useState('');
  const [isPrivateScan, setIsPrivateScan] = useState(false);
  const [showWebsiteOptions, setShowWebsiteOptions] = useState(false);
  const [probeMedia, setProbeMedia] = useState(true);
  const [authHeaderName, setAuthHeaderName] = useState('');
  const [authHeaderValue, setAuthHeaderValue] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [recentScans, setRecentScans] = useState<ScanRun[]>([]);
  const [myScans, setMyScans] = useState<ScanRun[]>([]);
  const [feedTab, setFeedTab] = useState<'public' | 'mine'>('public');
  const [loadingFeed, setLoadingFeed] = useState(true);
  const [copiedCmd, setCopiedCmd] = useState<string | null>(null);

  // Business Audit inputs
  const [bizTargetLabel, setBizTargetLabel] = useState('');
  const [bizIdeaQuery, setBizIdeaQuery] = useState('');
  const [bizOfferUrl, setBizOfferUrl] = useState('');
  const [bizSegment, setBizSegment] = useState<'smb' | 'mid_market' | 'enterprise'>('smb');
  const [bizStage, setBizStage] = useState<'launched' | 'prelaunch' | 'idea'>('launched');
  const [bizGrossMarginPct, setBizGrossMarginPct] = useState('');
  const [bizLtvUsd, setBizLtvUsd] = useState('');
  const [bizCacUsd, setBizCacUsd] = useState('');
  const [bizPaybackMonths, setBizPaybackMonths] = useState('');
  const [bizPaidCustomers, setBizPaidCustomers] = useState('');
  const [bizBuyerInterviews, setBizBuyerInterviews] = useState('');
  const [bizPrimaryChannel, setBizPrimaryChannel] = useState('');
  const [bizConversionPct, setBizConversionPct] = useState('');
  const [bizCompetitorUrls, setBizCompetitorUrls] = useState('');

  // Automation Audit inputs
  const [autoWorkflowName, setAutoWorkflowName] = useState('billing-reconciler-agent');
  const [autoExecuteDrills, setAutoExecuteDrills] = useState(false);
  const [autoManifestJson, setAutoManifestJson] = useState(
    JSON.stringify(
      {
        name: 'billing-reconciler-agent',
        unattended: true,
        permissions: {
          allowedTools: ['read_invoice', 'refund_charge'],
          humanApprovalRequiredFor: ['refund_charge'],
        },
        budgets: {
          maxRetriesPerStep: 3,
          maxStepsPerRun: 12,
          maxCostUsdPerRun: 2.5,
          circuitBreakerFailureThreshold: 3,
        },
        idempotency: { enabled: true, keyStrategy: 'sha256(taskId+step)' },
        killSwitch: { enabled: true },
      },
      null,
      2
    )
  );

  // Complete Launch Audit inputs
  const [launchTargetUrl, setLaunchTargetUrl] = useState('');
  const [launchIncludeBiz, setLaunchIncludeBiz] = useState(true);
  const [launchIncludeAuto, setLaunchIncludeAuto] = useState(true);

  const loadRecent = useCallback(async () => {
    try {
      const publicScans = await fetchRecentScans(8);
      setRecentScans(publicScans);

      if (user) {
        const token = idToken || (await getFreshToken());
        if (token) {
          const mine = await fetchMyScans(token, 8).catch(() => [] as ScanRun[]);
          setMyScans(mine);
        }
      } else {
        setMyScans([]);
      }
    } catch {
      // preserve existing list on transient error
    } finally {
      setLoadingFeed(false);
    }
  }, [user, idToken, getFreshToken]);

  useEffect(() => {
    void fetchAuditPacks()
      .then((serverPacks) => {
        if (serverPacks.length > 0) setPacks(serverPacks);
      })
      .catch(() => {
        // fallback to shared static catalog
      });
  }, []);

  useEffect(() => {
    if (user && myScans.length > 0 && feedTab === 'public') {
      setFeedTab('mine');
    } else if (!user && feedTab === 'mine') {
      setFeedTab('public');
    }
  }, [user, myScans.length, feedTab]);

  useEffect(() => {
    void loadRecent();
    const timer = setInterval(() => {
      void loadRecent();
    }, 8000);
    return () => clearInterval(timer);
  }, [loadRecent]);

  const buildEphemeralAuthHeaders = (): Record<string, string> | undefined => {
    const name = authHeaderName.trim();
    const val = authHeaderValue.trim();
    if (!name || !val) return undefined;
    return { [name]: val };
  };

  const handleRunAudit = async (
    target: string,
    isDemo = false,
    overrides?: { probeMedia?: boolean }
  ) => {
    const trimmed = target.trim();
    if (!trimmed) {
      setErrorMsg('Enter a staging or production URL (e.g., https://example.com).');
      return;
    }

    setErrorMsg(null);
    setSubmitting(true);
    try {
      const token = user ? (await getFreshToken()) || idToken : null;
      const allowPrivate = Boolean(plan?.allowPrivateScans);
      const authHeaders = isDemo ? undefined : buildEphemeralAuthHeaders();
      const res = await createAudit('website', trimmed, {
        isDemo,
        idToken: token,
        isPublic: allowPrivate && isPrivateScan ? false : true,
        probeMedia: overrides?.probeMedia ?? probeMedia,
        ...(authHeaders ? { authHeaders } : {}),
      });
      if (authHeaders) {
        setAuthHeaderValue('');
      }
      void refreshAccount();
      onNavigate(`/reports/${res.shareSlug}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to start launch audit.');
    } finally {
      setSubmitting(false);
    }
  };

  const buildBusinessInputPayload = () => {
    const numOrUndef = (val: string) => {
      const n = Number(val.trim());
      return val.trim() !== '' && Number.isFinite(n) ? n : undefined;
    };
    const compUrls = bizCompetitorUrls
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter((s) => /^https?:\/\//i.test(s));

    const gm = numOrUndef(bizGrossMarginPct);
    const ltv = numOrUndef(bizLtvUsd);
    const cac = numOrUndef(bizCacUsd);
    const payback = numOrUndef(bizPaybackMonths);
    const paid = numOrUndef(bizPaidCustomers);
    const interviews = numOrUndef(bizBuyerInterviews);
    const conv = numOrUndef(bizConversionPct);

    return {
      targetLabel: bizTargetLabel.trim() || bizIdeaQuery.trim() || bizOfferUrl.trim() || 'commercial-offer',
      ...(bizStage === 'idea' && (bizIdeaQuery.trim() || bizTargetLabel.trim())
        ? { ideaQuery: (bizIdeaQuery.trim() || bizTargetLabel.trim()) }
        : {}),
      ...(bizOfferUrl.trim() ? { offerUrl: bizOfferUrl.trim() } : {}),
      segment: bizSegment,
      stage: bizStage,
      ...(gm !== undefined || ltv !== undefined || cac !== undefined || payback !== undefined
        ? {
            economics: {
              ...(gm !== undefined ? { grossMarginPct: gm } : {}),
              ...(ltv !== undefined ? { ltvUsd: ltv } : {}),
              ...(cac !== undefined ? { cacUsd: cac } : {}),
              ...(payback !== undefined ? { paybackMonths: payback } : {}),
            },
          }
        : {}),
      ...(paid !== undefined || interviews !== undefined
        ? {
            demand: {
              ...(paid !== undefined ? { activePayingCustomers: paid } : {}),
              ...(interviews !== undefined ? { buyerInterviewsCount: interviews } : {}),
            },
          }
        : {}),
      ...(bizPrimaryChannel.trim() || conv !== undefined
        ? {
            acquisition: {
              ...(bizPrimaryChannel.trim() ? { primaryChannel: bizPrimaryChannel.trim() } : {}),
              ...(conv !== undefined ? { conversionRatePct: conv } : {}),
            },
          }
        : {}),
      ...(compUrls.length > 0 ? { competitorUrls: compUrls } : {}),
    };
  };

  const loadBusinessPreset = (preset: 'ai_pitch' | 'validated' | 'idea_probe') => {
    setErrorMsg(null);
    if (preset === 'ai_pitch') {
      setBizTargetLabel('unvalidated-ai-pitch.md');
      setBizIdeaQuery('');
      setBizOfferUrl('');
      setBizSegment('smb');
      setBizStage('launched');
      setBizGrossMarginPct('');
      setBizLtvUsd('');
      setBizCacUsd('');
      setBizPaybackMonths('');
      setBizPaidCustomers('0');
      setBizBuyerInterviews('0');
      setBizPrimaryChannel('');
      setBizConversionPct('');
      setBizCompetitorUrls('');
    } else if (preset === 'idea_probe') {
      setBizTargetLabel('Playwright Website QA & Broken Media Monitor');
      setBizIdeaQuery('playwright broken link api website monitoring');
      setBizOfferUrl('');
      setBizSegment('smb');
      setBizStage('idea');
      setBizGrossMarginPct('');
      setBizLtvUsd('');
      setBizCacUsd('');
      setBizPaybackMonths('');
      setBizPaidCustomers('');
      setBizBuyerInterviews('6');
      setBizPrimaryChannel('GitHub & Developer CLI');
      setBizConversionPct('');
      setBizCompetitorUrls('');
    } else {
      setBizTargetLabel('Validated B2B SaaS Offer');
      setBizIdeaQuery('');
      setBizOfferUrl('');
      setBizSegment('smb');
      setBizStage('launched');
      setBizGrossMarginPct('81');
      setBizLtvUsd('2800');
      setBizCacUsd('480');
      setBizPaybackMonths('7');
      setBizPaidCustomers('4');
      setBizBuyerInterviews('11');
      setBizPrimaryChannel('Organic Search & Outbound');
      setBizConversionPct('3.2');
      setBizCompetitorUrls('');
    }
  };

  const handleBusinessSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const payload = buildBusinessInputPayload();
      const token = user ? (await getFreshToken()) || idToken : null;
      const allowPrivate = Boolean(plan?.allowPrivateScans);
      const res = await createAudit('business', payload.targetLabel, {
        idToken: token,
        isPublic: allowPrivate && isPrivateScan ? false : true,
        businessInput: payload,
        competitorUrls: payload.competitorUrls,
      });
      void refreshAccount();
      onNavigate(`/reports/${res.shareSlug}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to execute Business audit.');
    } finally {
      setSubmitting(false);
    }
  };

  const loadAutomationPreset = (preset: 'unsafe' | 'safe') => {
    setErrorMsg(null);
    if (preset === 'unsafe') {
      setAutoWorkflowName('unguarded-wildcard-agent');
      setAutoExecuteDrills(false);
      setAutoManifestJson(
        JSON.stringify(
          {
            name: 'unguarded-wildcard-agent',
            unattended: true,
            permissions: { allowedTools: ['*', 'delete_customer'] },
            budgets: { maxRetriesPerStep: 20, maxStepsPerRun: 80, maxCostUsdPerRun: 50 },
            idempotency: { enabled: false },
            killSwitch: { enabled: false },
          },
          null,
          2
        )
      );
    } else {
      setAutoWorkflowName('billing-reconciler-agent');
      setAutoExecuteDrills(false);
      setAutoManifestJson(
        JSON.stringify(
          {
            name: 'billing-reconciler-agent',
            unattended: true,
            permissions: {
              allowedTools: ['read_invoice', 'refund_charge'],
              humanApprovalRequiredFor: ['refund_charge'],
            },
            budgets: {
              maxRetriesPerStep: 3,
              maxStepsPerRun: 12,
              maxCostUsdPerRun: 2.5,
              circuitBreakerFailureThreshold: 3,
            },
            idempotency: { enabled: true, keyStrategy: 'sha256(taskId+step)' },
            killSwitch: { enabled: true },
          },
          null,
          2
        )
      );
    }
  };

  const handleAutomationSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErrorMsg(null);
    let parsedWorkflow: Record<string, unknown>;
    try {
      parsedWorkflow = JSON.parse(autoManifestJson) as Record<string, unknown>;
    } catch {
      setErrorMsg('Workflow manifest must be valid JSON.');
      return;
    }
    setSubmitting(true);
    try {
      const targetName = String(parsedWorkflow.name || autoWorkflowName || 'automation-workflow');
      const token = user ? (await getFreshToken()) || idToken : null;
      const allowPrivate = Boolean(plan?.allowPrivateScans);
      const res = await createAudit('automation', targetName, {
        idToken: token,
        isPublic: allowPrivate && isPrivateScan ? false : true,
        workflow: parsedWorkflow,
        executeDrills: autoExecuteDrills,
      });
      void refreshAccount();
      onNavigate(`/reports/${res.shareSlug}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to execute Automation audit.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleLaunchSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const target = launchTargetUrl.trim() || `${window.location.origin}/api/demo/broken-target`;
    setErrorMsg(null);
    let parsedWorkflow: Record<string, unknown> | undefined;
    if (launchIncludeAuto) {
      try {
        parsedWorkflow = JSON.parse(autoManifestJson) as Record<string, unknown>;
      } catch {
        setErrorMsg('Switch to Automation tab and fix invalid workflow JSON before composing Launch.');
        return;
      }
    }
    setSubmitting(true);
    try {
      const token = user ? (await getFreshToken()) || idToken : null;
      const allowPrivate = Boolean(plan?.allowPrivateScans);
      const authHeaders = buildEphemeralAuthHeaders();
      const res = await createAudit('launch', target, {
        idToken: token,
        isPublic: allowPrivate && isPrivateScan ? false : true,
        probeMedia,
        ...(authHeaders ? { authHeaders } : {}),
        ...(launchIncludeBiz ? { businessInput: buildBusinessInputPayload() } : {}),
        ...(parsedWorkflow ? { workflow: parsedWorkflow, executeDrills: autoExecuteDrills } : {}),
      });
      if (authHeaders) {
        setAuthHeaderValue('');
      }
      void refreshAccount();
      onNavigate(`/reports/${res.shareSlug}`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to execute Complete Launch audit.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleFormSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    void handleRunAudit(urlInput, false);
  };

  const handleTryBrokenDemo = () => {
    const demoUrl = `${window.location.origin}/api/demo/broken-target`;
    setSelectedDomain('website');
    setUrlInput(demoUrl);
    void handleRunAudit(demoUrl, true);
  };

  const handleTryBrokenMediaDemo = () => {
    const demoUrl = `${window.location.origin}/api/demo/broken-media`;
    setSelectedDomain('website');
    setUrlInput(demoUrl);
    void handleRunAudit(demoUrl, true, { probeMedia: true });
  };

  const handleCopyCommand = async (key: string, cmd: string) => {
    await navigator.clipboard.writeText(cmd);
    setCopiedCmd(key);
    setTimeout(() => setCopiedCmd(null), 1800);
  };

  const displayedScans = user && feedTab === 'mine' ? myScans : recentScans;
  const maxPagesLabel = plan?.maxPagesPerScan ?? 2;
  const activePack = packs.find((p) => p.id === selectedDomain) ?? packs[0];
  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://shipcheck.vercel.app';
  const cliScanCmd = 'npx lingonberry-check . --with-native';
  const setupCmd = `curl -fsSL "${origin}/api/setup" | sh`;

  return (
    <div className="max-w-7xl mx-auto px-6 sm:px-10 py-14 sm:py-20 lg:py-24 space-y-24 lg:space-y-28">
      {/* Focused Section: Asymmetric 12-Column Audit Workspace + Recent Audits */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-12 lg:gap-16 items-start">
        {/* Left 7 Columns: Proposition + Multi-Pack Selector + Command Bar */}
        <div className="lg:col-span-7 space-y-7">
          <div className="space-y-4">
            <h1
              className="text-3xl sm:text-5xl font-bold tracking-tight text-zinc-900 dark:text-zinc-50 leading-[1.12]"
              style={{ textWrap: 'balance' }}
            >
              Know what is ready. Know what isn&apos;t. Verify with evidence.
            </h1>
            <p className="text-base sm:text-lg text-zinc-600 dark:text-zinc-400 leading-relaxed max-w-2xl">
              An evidence-first verification gate across local CLI code scans, live browser runtime audits, and coding agent workflows. Missing checks never pass as ready.
            </p>
          </div>

          {/* Domain Pack Switcher */}
          <div className="space-y-3">
            <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900 self-start">
              {packs.map((pack) => {
                const active = selectedDomain === pack.id;
                const label =
                  pack.id === 'website'
                    ? 'Website'
                    : pack.id === 'development'
                      ? 'Development CLI'
                      : pack.id === 'business'
                        ? 'Business'
                        : pack.id === 'automation'
                          ? 'Automation'
                          : 'Complete Launch';
                return (
                  <button
                    key={pack.id}
                    type="button"
                    onClick={() => {
                      setErrorMsg(null);
                      setSelectedDomain(pack.id);
                    }}
                    className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-50'
                        : pack.status === 'unavailable'
                          ? 'text-zinc-400 hover:text-zinc-600 dark:text-zinc-500 dark:hover:text-zinc-300'
                          : 'text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100'
                    }`}
                  >
                    {label}
                  </button>
                );
              })}
            </div>

            {activePack && (
              <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400 px-1">
                <span className="font-medium text-zinc-700 dark:text-zinc-300">{activePack.phase}</span>
                <span aria-hidden="true">·</span>
                <span>{activePack.status === 'available' ? 'Active' : 'Unavailable'}</span>
                <span aria-hidden="true">·</span>
                <span>{activePack.summary}</span>
              </div>
            )}
          </div>

          {/* Active Pack Workspace */}
          {selectedDomain === 'website' ? (
            <div className="space-y-4">
              <form
                onSubmit={handleFormSubmit}
                className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5 p-2 rounded-xl border border-zinc-300 dark:border-zinc-800 bg-white dark:bg-zinc-900 focus-within:ring-2 focus-within:ring-emerald-500/40 focus-within:border-emerald-600 dark:focus-within:border-emerald-500 transition-shadow"
              >
                <div className="relative flex-1 flex items-center">
                  <Globe className="w-4 h-4 text-zinc-400 dark:text-zinc-500 ml-3.5 shrink-0 pointer-events-none" />
                  <input
                    type="text"
                    value={urlInput}
                    onChange={(e) => setUrlInput(e.target.value)}
                    placeholder="https://your-staging-app.com"
                    aria-label="Target URL to audit"
                    className="w-full h-12 px-3.5 bg-transparent text-zinc-900 dark:text-zinc-100 placeholder:text-zinc-400 dark:placeholder:text-zinc-500 font-mono text-sm focus:outline-none"
                  />
                </div>
                <button
                  type="submit"
                  disabled={submitting}
                  className="h-12 px-6 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-sm font-semibold text-white inline-flex items-center justify-center gap-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {submitting ? 'Starting...' : 'Run Launch Audit'}
                  <ArrowRight className="w-4 h-4" />
                </button>
              </form>

              <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-3 text-xs text-zinc-500 dark:text-zinc-400 px-1 pt-1">
                <div className="flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={handleTryBrokenDemo}
                    className="inline-flex items-center gap-1.5 font-medium text-zinc-700 dark:text-zinc-200 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <FlaskConical className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                    Try Sample Broken Site
                  </button>
                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                  <button
                    type="button"
                    disabled={submitting}
                    onClick={handleTryBrokenMediaDemo}
                    className="inline-flex items-center gap-1.5 font-medium text-zinc-700 dark:text-zinc-200 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Film className="w-3.5 h-3.5 text-rose-600 dark:text-rose-400" />
                    Try Broken Video/Audio
                  </button>
                  <span aria-hidden="true" className="text-zinc-300 dark:text-zinc-700">·</span>
                  <span className="tabular-nums">Up to {maxPagesLabel} same-origin pages</span>
                </div>

                <div className="flex flex-wrap items-center gap-4">
                  <button
                    type="button"
                    onClick={() => setShowWebsiteOptions((v) => !v)}
                    className="inline-flex items-center gap-1.5 font-medium text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <SlidersHorizontal className="w-3.5 h-3.5" />
                    Options: Media &amp; Auth
                    <ChevronDown
                      className={`w-3.5 h-3.5 transition-transform ${showWebsiteOptions ? 'rotate-180' : ''}`}
                    />
                  </button>
                  {user && plan && (
                    <label className="inline-flex items-center gap-1.5 cursor-pointer select-none whitespace-nowrap shrink-0">
                      <input
                        type="checkbox"
                        checked={isPrivateScan}
                        disabled={!plan.allowPrivateScans}
                        onChange={(e) => setIsPrivateScan(e.target.checked)}
                        className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                      />
                      <Lock className="w-3 h-3" />
                      <span className={!plan.allowPrivateScans ? 'opacity-60' : ''}>
                        Private report{!plan.allowPrivateScans ? ' (Base/Pro)' : ''}
                      </span>
                    </label>
                  )}
                  <button
                    type="button"
                    onClick={() => onNavigate('/projects')}
                    className="inline-flex items-center gap-1.5 font-medium text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Webhook className="w-3.5 h-3.5" />
                    PR Gates
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('/agents')}
                    className="inline-flex items-center gap-1.5 font-medium text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Bot className="w-3.5 h-3.5" />
                    CLI &amp; MCP Setup
                  </button>
                </div>
              </div>

              {showWebsiteOptions && (
                <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-4 space-y-3.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <label className="inline-flex items-center gap-2 font-medium text-zinc-800 dark:text-zinc-200 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={probeMedia}
                        onChange={(e) => setProbeMedia(e.target.checked)}
                        className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600 focus:ring-emerald-500"
                      />
                      Verify video, audio &amp; HLS/DASH streams (HTTP range, CORS, codec readiness, captions)
                    </label>
                  </div>

                  <div className="pt-3 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-zinc-700 dark:text-zinc-300">
                        Ephemeral Staging Auth Header (optional)
                      </span>
                      <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                        Held in memory only for same-origin requests, never saved or logged.
                      </span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5">
                      <input
                        type="text"
                        value={authHeaderName}
                        onChange={(e) => setAuthHeaderName(e.target.value)}
                        placeholder="Header name (e.g. x-vercel-protection-bypass)"
                        aria-label="Staging auth header name"
                        className="sm:col-span-5 h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                      />
                      <input
                        type="password"
                        value={authHeaderValue}
                        onChange={(e) => setAuthHeaderValue(e.target.value)}
                        placeholder="Header secret / Bearer token / Cookie"
                        aria-label="Staging auth header value"
                        className="sm:col-span-7 h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                      />
                    </div>
                    <div className="flex flex-wrap items-center gap-3 text-[11px] text-zinc-500 dark:text-zinc-400">
                      <span>Quick header name:</span>
                      {(['x-vercel-protection-bypass', 'Authorization', 'Cookie'] as const).map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          onClick={() => setAuthHeaderName(preset)}
                          className="font-mono text-zinc-700 dark:text-zinc-300 hover:text-emerald-600 dark:hover:text-emerald-400 underline underline-offset-2 cursor-pointer"
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>
                </div>
              )}
            </div>
          ) : selectedDomain === 'development' ? (
            <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="inline-flex items-center gap-2 text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  <Terminal className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                  Run Locally Without Uploading Repository Code
                </div>
                <button
                  type="button"
                  onClick={() => onNavigate('/agents')}
                  className="text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
                >
                  Full CLI &amp; Agent Docs
                </button>
              </div>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
                <pre className="flex-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-4 py-3 text-xs font-mono text-zinc-800 dark:text-zinc-200 overflow-x-auto">
                  {cliScanCmd}
                </pre>
                <button
                  type="button"
                  onClick={() => void handleCopyCommand('cli', cliScanCmd)}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedCmd === 'cli' ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCmd === 'cli' ? 'Copied' : 'Copy Command'}
                </button>
              </div>

              <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-2.5">
                <pre className="flex-1 rounded-lg border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 px-4 py-2.5 text-xs font-mono text-zinc-600 dark:text-zinc-400 overflow-x-auto">
                  {setupCmd}
                </pre>
                <button
                  type="button"
                  onClick={() => void handleCopyCommand('setup', setupCmd)}
                  className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedCmd === 'setup' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  {copiedCmd === 'setup' ? 'Copied' : 'Copy MCP Setup'}
                </button>
              </div>
            </div>
          ) : selectedDomain === 'business' ? (
            <form
              onSubmit={(e) => void handleBusinessSubmit(e)}
              className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  Commercial &amp; Unit Economics Audit (Bessemer / OpenView + Baymard CRO)
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => loadBusinessPreset('idea_probe')}
                    className="px-2.5 py-1 rounded border border-zinc-300 dark:border-zinc-700 text-[11px] font-medium text-amber-700 dark:text-amber-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                  >
                    Load Idea Demand Probe
                  </button>
                  <button
                    type="button"
                    onClick={() => loadBusinessPreset('ai_pitch')}
                    className="px-2.5 py-1 rounded border border-zinc-300 dark:border-zinc-700 text-[11px] font-medium text-zinc-700 dark:text-zinc-300 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                  >
                    Load Unvalidated Pitch
                  </button>
                  <button
                    type="button"
                    onClick={() => loadBusinessPreset('validated')}
                    className="px-2.5 py-1 rounded border border-zinc-300 dark:border-zinc-700 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                  >
                    Load Validated Offer
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Product / Idea Label</span>
                  <input
                    type="text"
                    value={bizTargetLabel}
                    onChange={(e) => setBizTargetLabel(e.target.value)}
                    placeholder="My SaaS Offer or Pre-Build Idea"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                {bizStage === 'idea' ? (
                  <label className="space-y-1">
                    <span className="text-zinc-600 dark:text-zinc-400">Live Internet Search Topic (30d + 12m)</span>
                    <input
                      type="text"
                      value={bizIdeaQuery}
                      onChange={(e) => setBizIdeaQuery(e.target.value)}
                      placeholder="e.g. ai invoice reminder freelancer pain"
                      className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                    />
                  </label>
                ) : (
                  <label className="space-y-1">
                    <span className="text-zinc-600 dark:text-zinc-400">Live Pricing / Offer URL (optional)</span>
                    <input
                      type="text"
                      value={bizOfferUrl}
                      onChange={(e) => setBizOfferUrl(e.target.value)}
                      placeholder="https://your-app.com/pricing"
                      className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                    />
                  </label>
                )}
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Stage</span>
                  <select
                    value={bizStage}
                    onChange={(e) => setBizStage(e.target.value as 'launched' | 'prelaunch' | 'idea')}
                    className="w-full h-9 px-2.5 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 text-xs"
                  >
                    <option value="launched">Launched SaaS</option>
                    <option value="prelaunch">Pre-Launch Offer / CRO</option>
                    <option value="idea">Pre-Build Idea Demand</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Segment</span>
                  <select
                    value={bizSegment}
                    onChange={(e) => setBizSegment(e.target.value as 'smb' | 'mid_market' | 'enterprise')}
                    className="w-full h-9 px-2.5 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 text-xs"
                  >
                    <option value="smb">SMB / PLG</option>
                    <option value="mid_market">Mid-Market</option>
                    <option value="enterprise">Enterprise</option>
                  </select>
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Gross Margin %</span>
                  <input
                    type="number"
                    step="0.1"
                    value={bizGrossMarginPct}
                    onChange={(e) => setBizGrossMarginPct(e.target.value)}
                    placeholder="80"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">LTV ($)</span>
                  <input
                    type="number"
                    value={bizLtvUsd}
                    onChange={(e) => setBizLtvUsd(e.target.value)}
                    placeholder="2400"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">CAC ($)</span>
                  <input
                    type="number"
                    value={bizCacUsd}
                    onChange={(e) => setBizCacUsd(e.target.value)}
                    placeholder="450"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Payback (mo)</span>
                  <input
                    type="number"
                    step="0.1"
                    value={bizPaybackMonths}
                    onChange={(e) => setBizPaybackMonths(e.target.value)}
                    placeholder="8"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Paid Customers</span>
                  <input
                    type="number"
                    value={bizPaidCustomers}
                    onChange={(e) => setBizPaidCustomers(e.target.value)}
                    placeholder="0"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Buyer Interviews</span>
                  <input
                    type="number"
                    value={bizBuyerInterviews}
                    onChange={(e) => setBizBuyerInterviews(e.target.value)}
                    placeholder="0"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Conversion %</span>
                  <input
                    type="number"
                    step="0.1"
                    value={bizConversionPct}
                    onChange={(e) => setBizConversionPct(e.target.value)}
                    placeholder="2.5"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Primary Acquisition Channel</span>
                  <input
                    type="text"
                    value={bizPrimaryChannel}
                    onChange={(e) => setBizPrimaryChannel(e.target.value)}
                    placeholder="e.g. Organic Search / Outbound"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 text-xs"
                  />
                </label>
                <label className="space-y-1">
                  <span className="text-zinc-600 dark:text-zinc-400">Competitor URLs (comma-separated)</span>
                  <input
                    type="text"
                    value={bizCompetitorUrls}
                    onChange={(e) => setBizCompetitorUrls(e.target.value)}
                    placeholder="https://competitor.com/pricing"
                    className="w-full h-9 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                  />
                </label>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <span className="text-[11px] text-zinc-500 dark:text-zinc-400">
                  Missing paid customer / interview proof forces UNVERIFIED instead of guessing.
                </span>
                <button
                  type="submit"
                  disabled={submitting}
                  className="h-10 px-5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white inline-flex items-center gap-2 cursor-pointer"
                >
                  {submitting ? 'Auditing...' : 'Run Business Audit'}
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </form>
          ) : selectedDomain === 'automation' ? (
            <form
              onSubmit={(e) => void handleAutomationSubmit(e)}
              className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 space-y-4"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                  Automation &amp; Agent Safety Guardrails (Manifest + Failure Drills)
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    onClick={() => loadAutomationPreset('unsafe')}
                    className="px-2.5 py-1 rounded border border-zinc-300 dark:border-zinc-700 text-[11px] font-medium text-rose-700 dark:text-rose-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                  >
                    Load Unsafe Wildcard Agent
                  </button>
                  <button
                    type="button"
                    onClick={() => loadAutomationPreset('safe')}
                    className="px-2.5 py-1 rounded border border-zinc-300 dark:border-zinc-700 text-[11px] font-medium text-emerald-700 dark:text-emerald-400 hover:bg-zinc-100 dark:hover:bg-zinc-800 cursor-pointer"
                  >
                    Load Guardrailed Manifest
                  </button>
                </div>
              </div>

              <label className="block space-y-1 text-xs">
                <span className="text-zinc-600 dark:text-zinc-400">Workflow Manifest (JSON)</span>
                <textarea
                  rows={8}
                  value={autoManifestJson}
                  onChange={(e) => setAutoManifestJson(e.target.value)}
                  className="w-full p-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs focus:outline-none focus:ring-2 focus:ring-emerald-500/40"
                />
              </label>

              <div className="flex flex-wrap items-center justify-between gap-3">
                <label className="inline-flex items-center gap-2 text-xs text-zinc-600 dark:text-zinc-400 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoExecuteDrills}
                    onChange={(e) => setAutoExecuteDrills(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600"
                  />
                  Execute live failure drills against <span className="font-mono">drillTarget.baseUrl</span>
                </label>

                <button
                  type="submit"
                  disabled={submitting}
                  className="h-10 px-5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white inline-flex items-center gap-2 cursor-pointer"
                >
                  {submitting ? 'Auditing...' : 'Run Automation Audit'}
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </form>
          ) : (
            <form
              onSubmit={(e) => void handleLaunchSubmit(e)}
              className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 space-y-4"
            >
              <div className="text-xs font-semibold text-zinc-900 dark:text-zinc-100">
                Complete Launch Gate (Non-Compensatory Cross-Domain Due Diligence)
              </div>
              <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                Composes Website runtime inspection with Business and Automation inputs. Any missing domain or unresolved blocker prevents READY. For local repo static+native checks, include CLI reports via <span className="font-mono">npx lingonberry-check audit launch</span>.
              </p>

              <label className="block space-y-1 text-xs">
                <span className="text-zinc-600 dark:text-zinc-400">Live Website URL (defaults to broken fixture if left blank)</span>
                <input
                  type="text"
                  value={launchTargetUrl}
                  onChange={(e) => setLaunchTargetUrl(e.target.value)}
                  placeholder="https://your-staging-app.com"
                  className="w-full h-10 px-3 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 text-zinc-900 dark:text-zinc-100 font-mono text-xs"
                />
              </label>

              <div className="flex flex-wrap items-center gap-5 text-xs text-zinc-700 dark:text-zinc-300">
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={launchIncludeBiz}
                    onChange={(e) => setLaunchIncludeBiz(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600"
                  />
                  Include Business tab inputs
                </label>
                <label className="inline-flex items-center gap-2 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={launchIncludeAuto}
                    onChange={(e) => setLaunchIncludeAuto(e.target.checked)}
                    className="rounded border-zinc-300 dark:border-zinc-700 text-emerald-600"
                  />
                  Include Automation manifest
                </label>
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={submitting}
                  className="h-10 px-5 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white inline-flex items-center gap-2 cursor-pointer"
                >
                  {submitting ? 'Composing...' : 'Run Complete Launch Audit'}
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </form>
          )}

          {user && plan && usage && (
            <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-xs text-zinc-500 dark:text-zinc-400">
              <span>
                <span className="font-semibold text-zinc-800 dark:text-zinc-200">{plan.name} Plan</span>
                {' · '}
                <span className="font-mono tabular-nums">
                  {usage.scansThisMonth}/{plan.monthlyScans}
                </span>{' '}
                monthly audits used
              </span>
              {plan.tier !== 'PRO' && (
                <button
                  type="button"
                  onClick={() => onNavigate('/pricing')}
                  className="font-medium text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
                >
                  Upgrade for deeper crawls &amp; private scans
                </button>
              )}
            </div>
          )}

          {errorMsg && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-lg border border-rose-300 dark:border-rose-500/40 bg-rose-50 dark:bg-rose-950/30 px-4 py-3.5 text-sm text-rose-800 dark:text-rose-200"
            >
              <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}
        </div>

        {/* Right 5 Columns: Real Audit Ledger (zero fake seeded scans) */}
        <div className="lg:col-span-5 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 overflow-hidden">
          <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                Recent Audits
              </h2>
              {user && (
                <div className="inline-flex items-center gap-0.5 p-0.5 rounded-md border border-zinc-200 dark:border-zinc-800 bg-zinc-50 dark:bg-zinc-950 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setFeedTab('mine')}
                    className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                      feedTab === 'mine'
                        ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400'
                    }`}
                  >
                    Mine
                  </button>
                  <button
                    type="button"
                    onClick={() => setFeedTab('public')}
                    className={`px-2 py-0.5 rounded font-medium cursor-pointer ${
                      feedTab === 'public'
                        ? 'bg-zinc-900 text-white dark:bg-zinc-800 dark:text-zinc-100'
                        : 'text-zinc-500 hover:text-zinc-900 dark:text-zinc-400'
                    }`}
                  >
                    Public
                  </button>
                </div>
              )}
            </div>
            <button
              type="button"
              onClick={() => void loadRecent()}
              aria-label="Refresh recent audits"
              className="inline-flex items-center gap-1.5 text-xs font-medium text-zinc-500 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 transition-colors cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              Refresh
            </button>
          </div>

          {loadingFeed ? (
            <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {[1, 2, 3, 4].map((row) => (
                <div key={row} className="px-6 py-4 flex items-center justify-between gap-4 animate-pulse">
                  <div className="h-3.5 w-44 bg-zinc-200 dark:bg-zinc-800 rounded" />
                  <div className="h-3.5 w-16 bg-zinc-200 dark:bg-zinc-800 rounded" />
                </div>
              ))}
            </div>
          ) : displayedScans.length === 0 ? (
            <div className="px-6 py-12 text-center space-y-4">
              <p className="text-sm font-medium text-zinc-700 dark:text-zinc-300">
                {feedTab === 'mine' ? 'No personal audits recorded yet' : 'No public audits recorded yet'}
              </p>
              <p className="text-xs text-zinc-500 dark:text-zinc-400 leading-relaxed max-w-xs mx-auto">
                ShipCheck never fabricates sample activity. Run a live URL check or trigger the broken target fixture to inspect an evidence report.
              </p>
              <button
                type="button"
                onClick={handleTryBrokenDemo}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors cursor-pointer"
              >
                <FlaskConical className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400" />
                Run Fixture Audit
              </button>
            </div>
          ) : (
            <div className="divide-y divide-zinc-100 dark:divide-zinc-800/80">
              {displayedScans.map((scan) => {
                const domain = scan.summary?.auditReport?.domains?.[0];
                const isNonWeb = Boolean(domain && domain !== 'website');
                const verdictColor =
                  scan.summary?.verdict === 'READY'
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : scan.summary?.verdict === 'NOT_READY'
                      ? 'text-rose-700 dark:text-rose-400'
                      : scan.summary?.verdict === 'NEEDS_WORK' || scan.summary?.verdict === 'UNVERIFIED'
                        ? 'text-amber-700 dark:text-amber-400'
                        : getGradeColorClass(scan.grade);

                return (
                  <button
                    key={scan.id}
                    type="button"
                    onClick={() => onNavigate(`/reports/${scan.shareSlug}`)}
                    className="w-full text-left px-6 py-4 flex items-center justify-between gap-4 hover:bg-zinc-50 dark:hover:bg-zinc-800/40 transition-colors cursor-pointer"
                  >
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="font-mono text-xs text-zinc-900 dark:text-zinc-100 truncate flex items-center gap-1.5">
                        {!scan.isPublic && (
                          <Lock className="w-3 h-3 text-zinc-400 shrink-0" aria-label="Private audit" />
                        )}
                        <span className="truncate">{scan.targetUrl.replace(/^https?:\/\//, '')}</span>
                      </div>
                      <div className="text-[11px] text-zinc-500 dark:text-zinc-400 flex items-center gap-1.5">
                        <span>
                          {domain === 'business'
                            ? 'Business'
                            : domain === 'automation'
                              ? 'Automation'
                              : domain === 'launch'
                                ? 'Launch'
                                : domain === 'development'
                                  ? 'Dev CLI'
                                  : scan.scanMode === 'PLAYWRIGHT'
                                    ? 'Browser'
                                    : 'HTTP'}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>{scan.triggerType === 'WEBHOOK' ? 'Webhook' : 'Manual'}</span>
                        <span aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">{formatRelativeTime(scan.createdAt)}</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums text-xs">
                      {scan.status === 'COMPLETED' ? (
                        <>
                          {!isNonWeb && scan.score !== null && (
                            <span className="text-zinc-600 dark:text-zinc-300">
                              {scan.score}
                            </span>
                          )}
                          <span className={`font-bold ${verdictColor}`}>
                            {getVerdictShortLabel(scan)}
                          </span>
                        </>
                      ) : scan.status === 'FAILED' ? (
                        <span className="text-rose-600 dark:text-rose-400 font-medium">Failed</span>
                      ) : (
                        <span className="text-amber-600 dark:text-amber-400 font-medium">Running</span>
                      )}
                    </div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Audit Pack Catalogue (Schema-backed Availability) */}
      <section className="space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3">
          <h2 className="text-xl font-semibold text-zinc-900 dark:text-zinc-100">
            One Verification Engine, Five Specialized Packs
          </h2>
          <span className="text-xs text-zinc-500 dark:text-zinc-400">
            Shared versioned schema (v1.0.0) across local CLI, MCP agents, and web reports
          </span>
        </div>

        <div className="divide-y divide-zinc-200 dark:divide-zinc-800 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/40 overflow-hidden">
          {packs.map((pack) => (
            <div
              key={pack.id}
              className="px-6 py-5 grid grid-cols-1 md:grid-cols-12 gap-4 items-center"
            >
              <div className="md:col-span-4 space-y-1">
                <div className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
                  {pack.name}
                </div>
                <div className="text-xs text-zinc-500 dark:text-zinc-400 flex items-center gap-2">
                  <span>{pack.phase}</span>
                  <span aria-hidden="true">·</span>
                  <span className={pack.status === 'available' ? 'text-emerald-700 dark:text-emerald-400 font-medium' : ''}>
                    {pack.status === 'available' ? 'Active' : 'Unavailable'}
                  </span>
                </div>
              </div>
              <p className="md:col-span-5 text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                {pack.summary}
              </p>
              <div className="md:col-span-3 md:text-right text-xs font-mono text-zinc-500 dark:text-zinc-400">
                {pack.requiredChecks.length} required check{pack.requiredChecks.length === 1 ? '' : 's'}
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Editorial How It Works */}
      <section id="how-it-works" className="pt-12 border-t border-zinc-200 dark:border-zinc-800/80 space-y-10">
        <div className="space-y-2">
          <h2 className="text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-50">
            How ShipCheck Works
          </h2>
          <p className="text-sm text-zinc-600 dark:text-zinc-400 max-w-2xl leading-relaxed">
            Every CLI scan, SARIF ingest, AI agent call, and runtime URL probe feeds the same strict verdict policy.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-10 lg:gap-12">
          <div className="pt-5 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
            <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400">
              01. Collect Evidence
            </span>
            <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              Local Tools &amp; Runtime Probes
            </h3>
            <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
              Run static repo checks and ingest external SARIF locally, or audit staging URLs via Playwright Chromium and SSRF-guarded HTTP inspection.
            </p>
          </div>

          <div className="pt-5 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
            <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400">
              02. Enforce Policy Gate
            </span>
            <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              No False Ready Verdicts
            </h3>
            <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
              Confirmed blockers force BLOCKED (exit 1). Missing, truncated, or stale checks force UNVERIFIED (exit 4) instead of inflating scores.
            </p>
          </div>

          <div className="pt-5 border-t border-zinc-200 dark:border-zinc-800 space-y-2.5">
            <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400">
              03. Recheck &amp; Prove
            </span>
            <h3 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              Agent Loops &amp; Shareable Reports
            </h3>
            <p className="text-sm text-zinc-600 dark:text-zinc-400 leading-relaxed">
              Coding agents call ShipCheck over MCP or CLI, remediate defects, and recheck against fresh git fingerprints until every mandatory check clears.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}
