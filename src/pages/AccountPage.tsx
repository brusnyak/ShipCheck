import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ArrowRight,
  Bot,
  CreditCard,
  ExternalLink,
  Globe,
  Lock,
  LogIn,
  LogOut,
  ShieldCheck,
  User as UserIcon,
  Webhook,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { createBillingPortalSession, fetchMyScans } from '../lib/api';
import type { ScanRun } from '../types/shipcheck';

interface AccountPageProps {
  onNavigate: (path: string) => void;
}

function getProviderLabel(providerId?: string): string {
  if (providerId === 'github.com') return 'GitHub';
  if (providerId === 'google.com') return 'Google';
  return 'Firebase Auth';
}

function getSubscriptionLabel(status?: string): string {
  if (status === 'ACTIVE') return 'Active Subscription';
  if (status === 'TRIALING') return 'Trial Active';
  if (status === 'PAST_DUE') return 'Payment Past Due';
  if (status === 'CANCELED') return 'Canceled';
  return 'Free Tier';
}

function getGradeClass(grade: string | null): string {
  if (grade === 'A' || grade === 'B') return 'text-emerald-700 dark:text-emerald-400';
  if (grade === 'C' || grade === 'D') return 'text-amber-700 dark:text-amber-400';
  if (grade === 'F') return 'text-rose-700 dark:text-rose-400';
  return 'text-zinc-500 dark:text-zinc-400';
}

export function AccountPage({ onNavigate }: AccountPageProps) {
  const {
    user,
    account,
    plan,
    usage,
    loading,
    openSignInModal,
    signOutUser,
    getFreshToken,
  } = useAuth();
  const [recentScans, setRecentScans] = useState<ScanRun[]>([]);
  const [loadingScans, setLoadingScans] = useState(false);
  const [portalBusy, setPortalBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const loadScans = useCallback(async () => {
    if (!user) return;
    setLoadingScans(true);
    try {
      const token = await getFreshToken();
      if (!token) return;
      const scans = await fetchMyScans(token, 12);
      setRecentScans(scans);
    } catch {
      // keep empty/previous list
    } finally {
      setLoadingScans(false);
    }
  }, [user, getFreshToken]);

  useEffect(() => {
    if (user) {
      void loadScans();
    } else {
      setRecentScans([]);
    }
  }, [user, loadScans]);

  const handleOpenPortal = async () => {
    setErrorMsg(null);
    setPortalBusy(true);
    try {
      const token = await getFreshToken();
      if (!token) throw new Error('Sign in required.');
      const res = await createBillingPortalSession(token);
      if (res.url) {
        window.location.assign(res.url);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to open Stripe billing portal.');
    } finally {
      setPortalBusy(false);
    }
  };

  if (loading) {
    return (
      <div className="max-w-5xl mx-auto px-6 sm:px-10 py-16 space-y-6 animate-pulse">
        <div className="h-24 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60" />
        <div className="h-56 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60" />
      </div>
    );
  }

  if (!user) {
    return (
      <div className="max-w-3xl mx-auto px-6 sm:px-10 py-20">
        <div className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/80 p-8 sm:p-12 space-y-6">
          <div className="flex items-center gap-3 text-emerald-700 dark:text-emerald-400">
            <UserIcon className="w-6 h-6" />
            <h1 className="text-2xl font-bold text-zinc-900 dark:text-zinc-50">
              Account &amp; Workspace
            </h1>
          </div>
          <p className="text-sm sm:text-base text-zinc-600 dark:text-zinc-400 leading-relaxed max-w-xl">
            Sign in with Google or GitHub to view your ShipCheck plan, monthly audit quotas, Stripe billing portal, and private scan history.
          </p>
          <button
            type="button"
            onClick={openSignInModal}
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-sm font-semibold text-white transition-colors cursor-pointer"
          >
            <LogIn className="w-4 h-4" />
            Sign In with Google or GitHub
          </button>
        </div>
      </div>
    );
  }

  const displayName = account?.displayName || user.displayName || user.email?.split('@')[0] || 'Engineer';
  const email = account?.email || user.email || 'Signed-in account';
  const initials = displayName
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0]?.toUpperCase() || '')
    .join('');
  const providerLabel = getProviderLabel(user.providerData?.[0]?.providerId);

  const scansPct =
    plan && usage
      ? Math.min(100, Math.round((usage.scansThisMonth / Math.max(1, plan.monthlyScans)) * 100))
      : 0;
  const projectsPct =
    plan && usage
      ? Math.min(100, Math.round((usage.projectsUsed / Math.max(1, plan.maxProjects)) * 100))
      : 0;

  const hasLiveStripeCustomer = Boolean(
    account?.stripeCustomerId && !account.stripeCustomerId.startsWith('cus_seed_')
  );

  return (
    <div className="max-w-5xl mx-auto px-6 sm:px-10 py-14 sm:py-20 space-y-10">
      {/* Identity Card */}
      <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 flex flex-col sm:flex-row sm:items-center justify-between gap-6">
        <div className="flex items-center gap-4 min-w-0">
          {user.photoURL ? (
            <img
              src={user.photoURL}
              alt={displayName}
              referrerPolicy="no-referrer"
              className="w-14 h-14 rounded-full border border-zinc-200 dark:border-zinc-700 object-cover shrink-0"
            />
          ) : (
            <div className="w-14 h-14 rounded-full border border-zinc-300 dark:border-zinc-700 bg-zinc-100 dark:bg-zinc-800 flex items-center justify-center text-base font-bold text-zinc-800 dark:text-zinc-100 shrink-0">
              {initials || 'SC'}
            </div>
          )}

          <div className="min-w-0 space-y-1">
            <h1 className="text-xl sm:text-2xl font-bold tracking-tight text-zinc-900 dark:text-zinc-50 truncate">
              {displayName}
            </h1>
            <div className="flex flex-wrap items-center gap-2 text-xs text-zinc-500 dark:text-zinc-400">
              <span className="font-mono truncate">{email}</span>
              <span aria-hidden="true">·</span>
              <span>Signed in with {providerLabel}</span>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate('/projects')}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Webhook className="w-3.5 h-3.5" />
            Projects
          </button>
          <button
            type="button"
            onClick={() => void signOutUser()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-900 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 transition-colors whitespace-nowrap cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign Out
          </button>
        </div>
      </section>

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-300 dark:border-rose-500/40 bg-rose-50 dark:bg-rose-950/30 px-5 py-4 text-sm text-rose-800 dark:text-rose-200"
        >
          <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Plan, Billing & Quotas */}
      {plan && usage && (
        <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-6 sm:p-8 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-2.5 text-xs text-zinc-500 dark:text-zinc-400">
                <span className="text-base font-bold text-zinc-900 dark:text-zinc-50">
                  {plan.name} Plan
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono font-medium text-emerald-700 dark:text-emerald-400">
                  {getSubscriptionLabel(account?.subscriptionStatus)}
                </span>
                {account?.currentPeriodEnd && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums">
                      Renews {new Date(account.currentPeriodEnd).toLocaleDateString()}
                    </span>
                  </>
                )}
              </div>
              <p className="text-xs text-zinc-600 dark:text-zinc-400">{plan.tagline}</p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              {hasLiveStripeCustomer && (
                <button
                  type="button"
                  disabled={portalBusy}
                  onClick={() => void handleOpenPortal()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-semibold text-zinc-800 dark:text-zinc-200 cursor-pointer"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  {portalBusy ? 'Opening Portal...' : 'Stripe Billing Portal'}
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigate('/pricing')}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white transition-colors whitespace-nowrap cursor-pointer"
              >
                <CreditCard className="w-3.5 h-3.5" />
                {plan.tier === 'PRO' ? 'View Plans' : 'Upgrade Plan'}
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 pt-5 border-t border-zinc-200 dark:border-zinc-800">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-zinc-500 dark:text-zinc-400">Monthly Audits</span>
                <span className="font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100">
                  {usage.scansThisMonth} / {plan.monthlyScans}
                </span>
              </div>
              <div className="h-2 rounded-full bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                <div
                  className="h-full bg-emerald-600 dark:bg-emerald-500 transition-all"
                  style={{ width: `${scansPct}%` }}
                />
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-zinc-500 dark:text-zinc-400">Tracked Projects</span>
                <span className="font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100">
                  {usage.projectsUsed} / {plan.maxProjects}
                </span>
              </div>
              <div className="h-2 rounded-full bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                <div
                  className="h-full bg-emerald-600 dark:bg-emerald-500 transition-all"
                  style={{ width: `${projectsPct}%` }}
                />
              </div>
            </div>

            <div className="space-y-1.5 text-xs">
              <span className="block text-zinc-500 dark:text-zinc-400">Audit Capabilities</span>
              <div className="font-medium text-zinc-900 dark:text-zinc-100 tabular-nums">
                {plan.maxPagesPerScan} pages/audit · {plan.retentionDays}d retention ·{' '}
                {plan.allowPrivateScans ? 'Private + Public' : 'Public only'}
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Recent Personal Audits */}
      <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 overflow-hidden">
        <div className="px-6 py-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between gap-4">
          <div className="space-y-0.5">
            <h2 className="text-sm font-semibold text-zinc-900 dark:text-zinc-100">
              Your Recent Audits
            </h2>
            <p className="text-xs text-zinc-500 dark:text-zinc-400">
              Private and public scorecards linked to this account
            </p>
          </div>
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => onNavigate('/agents')}
              className="hidden sm:inline-flex items-center gap-1.5 text-xs font-medium text-zinc-600 hover:text-zinc-900 dark:text-zinc-400 dark:hover:text-zinc-100 cursor-pointer"
            >
              <Bot className="w-3.5 h-3.5" />
              MCP Setup
            </button>
            <button
              type="button"
              onClick={() => onNavigate('/')}
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
            >
              New Audit
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {loadingScans ? (
          <div className="divide-y divide-zinc-200 dark:divide-zinc-800 animate-pulse">
            {[1, 2, 3].map((i) => (
              <div key={i} className="px-6 py-4 flex justify-between">
                <div className="h-4 w-56 bg-zinc-200 dark:bg-zinc-800 rounded" />
                <div className="h-4 w-20 bg-zinc-200 dark:bg-zinc-800 rounded" />
              </div>
            ))}
          </div>
        ) : recentScans.length === 0 ? (
          <div className="px-6 py-12 text-center space-y-3">
            <ShieldCheck className="w-6 h-6 text-zinc-400 mx-auto" />
            <p className="text-sm text-zinc-600 dark:text-zinc-400">
              No audits saved to this account yet.
            </p>
            <button
              type="button"
              onClick={() => onNavigate('/')}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white cursor-pointer"
            >
              Run Your First Audit
            </button>
          </div>
        ) : (
          <div className="divide-y divide-zinc-200 dark:divide-zinc-800">
            {recentScans.map((scan) => {
              let hostname = scan.targetUrl;
              try {
                const parsed = new URL(scan.targetUrl);
                hostname = parsed.host + (parsed.pathname !== '/' ? parsed.pathname : '');
              } catch {
                hostname = scan.targetUrl;
              }
              return (
                <button
                  key={scan.id}
                  type="button"
                  onClick={() => onNavigate(`/reports/${scan.shareSlug}`)}
                  className="w-full px-6 py-3.5 flex items-center justify-between gap-4 hover:bg-zinc-50 dark:hover:bg-zinc-800/50 transition-colors text-left cursor-pointer"
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 min-w-0">
                      {scan.isPublic ? (
                        <Globe className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
                      ) : (
                        <Lock className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
                      )}
                      <span className="font-mono text-xs font-medium text-zinc-900 dark:text-zinc-100 truncate">
                        {hostname}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px] text-zinc-500 dark:text-zinc-400 pl-5">
                      <span>{scan.isPublic ? 'Public' : 'Private'}</span>
                      <span aria-hidden="true">·</span>
                      <span>{scan.triggerType === 'WEBHOOK' ? 'Deploy Webhook' : 'Manual'}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">
                        {new Date(scan.createdAt).toLocaleDateString()}
                      </span>
                    </div>
                  </div>

                  <div className="flex items-center gap-3 shrink-0 font-mono tabular-nums text-xs">
                    {scan.status === 'COMPLETED' && scan.score !== null ? (
                      <span className={`font-bold ${getGradeClass(scan.grade)}`}>
                        {scan.score}/100 · {scan.grade}
                      </span>
                    ) : (
                      <span className="text-zinc-500 dark:text-zinc-400">{scan.status}</span>
                    )}
                    <ArrowRight className="w-3.5 h-3.5 text-zinc-400" />
                  </div>
                </button>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
