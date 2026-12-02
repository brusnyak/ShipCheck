import { useEffect, useState } from 'react';
import {
  AlertCircle,
  Check,
  CheckCircle2,
  CreditCard,
  ExternalLink,
  LogIn,
  ShieldCheck,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import {
  createBillingPortalSession,
  createCheckoutSession,
  fetchBillingPlans,
} from '../lib/api';
import type { BillingPlansResponse, PlanDefinition, PlanTier } from '../types/shipcheck';

interface PricingPageProps {
  onNavigate: (path: string) => void;
}

export function PricingPage({ onNavigate }: PricingPageProps) {
  const { user, account, plan: activePlan, usage, loading: authLoading, openSignInModal, getFreshToken, refreshAccount } = useAuth();
  const [catalog, setCatalog] = useState<BillingPlansResponse | null>(null);
  const [loadingPlans, setLoadingPlans] = useState(true);
  const [busyTier, setBusyTier] = useState<PlanTier | 'PORTAL' | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [checkoutNotice, setCheckoutNotice] = useState<{ type: 'success' | 'canceled'; message: string } | null>(null);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const checkout = params.get('checkout');
    const tier = params.get('tier');
    if (checkout === 'success') {
      setCheckoutNotice({
        type: 'success',
        message: `Stripe checkout completed${tier ? ` for the ${tier} plan` : ''}. Your account entitlements will refresh automatically once the webhook confirms payment.`,
      });
      void refreshAccount();
    } else if (checkout === 'canceled') {
      setCheckoutNotice({
        type: 'canceled',
        message: 'Stripe checkout was canceled. Your current plan remains unchanged.',
      });
    }
  }, [refreshAccount]);

  useEffect(() => {
    let active = true;
    fetchBillingPlans()
      .then((res) => {
        if (active) setCatalog(res);
      })
      .catch((err) => {
        if (active) setErrorMsg(err instanceof Error ? err.message : 'Unable to load plan catalog.');
      })
      .finally(() => {
        if (active) setLoadingPlans(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const handleCheckout = async (tier: Extract<PlanTier, 'BASE' | 'PRO'>) => {
    setErrorMsg(null);
    if (!user) {
      openSignInModal();
      return;
    }
    setBusyTier(tier);
    try {
      const token = await getFreshToken();
      if (!token) throw new Error('Sign in required before upgrading.');
      const res = await createCheckoutSession(token, tier);
      if (res.url) {
        window.location.assign(res.url);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to initiate Stripe Checkout.');
    } finally {
      setBusyTier(null);
    }
  };

  const handleOpenPortal = async () => {
    setErrorMsg(null);
    setBusyTier('PORTAL');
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
      setBusyTier(null);
    }
  };

  const plans: PlanDefinition[] = catalog?.plans ?? [];
  const currentTier: PlanTier = account?.plan ?? 'AUDIT';
  const scansPct =
    activePlan && usage
      ? Math.min(100, Math.round((usage.scansThisMonth / Math.max(1, activePlan.monthlyScans)) * 100))
      : 0;
  const projectsPct =
    activePlan && usage
      ? Math.min(100, Math.round((usage.projectsUsed / Math.max(1, activePlan.maxProjects)) * 100))
      : 0;

  return (
    <div className="max-w-6xl mx-auto px-6 sm:px-10 py-14 sm:py-20 space-y-12">
      <div className="space-y-4 max-w-2xl">
        <div className="inline-flex items-center gap-2 text-xs font-mono text-emerald-700 dark:text-emerald-400">
          <CreditCard className="w-4 h-4" />
          <span>Plans &amp; Stripe Billing</span>
        </div>
        <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-zinc-900 dark:text-zinc-50 leading-tight">
          Ship confidently on Audit, Base, or Pro
        </h1>
        <p className="text-base text-zinc-600 dark:text-zinc-400 leading-relaxed">
          Start on the free Audit tier with no credit card required, or upgrade via Stripe for deeper crawls, private staging scorecards, and multi-project PR gates — cancel anytime.
        </p>
      </div>

      {checkoutNotice && (
        <div
          role="status"
          className={`flex items-start gap-2.5 rounded-xl border px-5 py-4 text-sm ${
            checkoutNotice.type === 'success'
              ? 'border-emerald-300 dark:border-emerald-500/40 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-900 dark:text-emerald-200'
              : 'border-amber-300 dark:border-amber-500/40 bg-amber-50 dark:bg-amber-950/30 text-amber-900 dark:text-amber-200'
          }`}
        >
          <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
          <span>{checkoutNotice.message}</span>
        </div>
      )}

      {errorMsg && (
        <div
          role="alert"
          className="flex items-start gap-2.5 rounded-xl border border-rose-300 dark:border-rose-500/40 bg-rose-50 dark:bg-rose-950/30 px-5 py-4 text-sm text-rose-800 dark:text-rose-200"
        >
          <AlertCircle className="w-4 h-4 text-rose-600 dark:text-rose-400 shrink-0 mt-0.5" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Signed-in Account & Usage Card */}
      {!authLoading && user && activePlan && usage && (
        <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/70 p-7 sm:p-8 space-y-6">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center gap-2.5">
                <h2 className="text-lg font-bold text-zinc-900 dark:text-zinc-50">
                  {activePlan.name} Plan
                </h2>
                <span className="px-2 py-0.5 rounded-md border border-emerald-500/30 bg-emerald-50 dark:bg-emerald-950/40 text-xs font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                  {account?.subscriptionStatus === 'ACTIVE'
                    ? 'Active Subscription'
                    : account?.subscriptionStatus === 'PAST_DUE'
                      ? 'Past Due'
                      : 'Free Tier'}
                </span>
              </div>
              <p className="text-xs font-mono text-zinc-500 dark:text-zinc-400">
                {account?.email}
                {account?.currentPeriodEnd
                  ? ` · Renews ${new Date(account.currentPeriodEnd).toLocaleDateString()}`
                  : ''}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                onClick={() => onNavigate('/projects')}
                className="px-3.5 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-medium text-zinc-800 dark:text-zinc-200 cursor-pointer"
              >
                Manage Projects
              </button>
              {account?.stripeCustomerId && !account.stripeCustomerId.startsWith('cus_seed_') && (
                <button
                  type="button"
                  disabled={busyTier === 'PORTAL'}
                  onClick={() => void handleOpenPortal()}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-100 dark:hover:bg-zinc-200 text-xs font-semibold text-white dark:text-zinc-900 cursor-pointer"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  {busyTier === 'PORTAL' ? 'Opening Portal...' : 'Stripe Billing Portal'}
                </button>
              )}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-5 pt-4 border-t border-zinc-200 dark:border-zinc-800">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-zinc-500 dark:text-zinc-400">Monthly Audits</span>
                <span className="font-mono font-semibold tabular-nums text-zinc-900 dark:text-zinc-100">
                  {usage.scansThisMonth} / {activePlan.monthlyScans}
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
                  {usage.projectsUsed} / {activePlan.maxProjects}
                </span>
              </div>
              <div className="h-2 rounded-full bg-zinc-100 dark:bg-zinc-950 border border-zinc-200 dark:border-zinc-800 overflow-hidden">
                <div
                  className="h-full bg-emerald-600 dark:bg-emerald-500 transition-all"
                  style={{ width: `${projectsPct}%` }}
                />
              </div>
            </div>

            <div className="flex flex-col justify-center space-y-1 text-xs">
              <span className="text-zinc-500 dark:text-zinc-400">Crawl &amp; Visibility</span>
              <span className="font-medium text-zinc-900 dark:text-zinc-100">
                Up to {activePlan.maxPagesPerScan} pages/audit ·{' '}
                {activePlan.allowPrivateScans ? 'Private + Public reports' : 'Public reports'}
              </span>
            </div>
          </div>
        </section>
      )}

      {/* Plan Comparison Cards */}
      {loadingPlans ? (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 animate-pulse">
          {[1, 2, 3].map((n) => (
            <div key={n} className="h-96 rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 items-stretch">
          {plans.map((p) => {
            const isCurrent = Boolean(user && currentTier === p.tier);
            const isFeatured = p.tier === 'PRO';

            return (
              <article
                key={p.tier}
                className={`rounded-xl border p-7 sm:p-8 flex flex-col justify-between space-y-8 ${
                  isFeatured
                    ? 'border-emerald-600/60 dark:border-emerald-500/60 bg-white dark:bg-zinc-900/90'
                    : 'border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/60'
                }`}
              >
                <div className="space-y-6">
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <h3 className="text-lg font-bold text-zinc-900 dark:text-zinc-50">
                        {p.name}
                      </h3>
                      {isCurrent && (
                        <span className="text-[11px] font-mono font-semibold text-emerald-700 dark:text-emerald-400">
                          Current Plan
                        </span>
                      )}
                    </div>
                    <div className="flex items-baseline gap-1">
                      <span className="text-3xl font-bold font-mono tabular-nums text-zinc-900 dark:text-zinc-50">
                        ${p.priceMonthlyUsd}
                      </span>
                      <span className="text-xs text-zinc-500 dark:text-zinc-400">/month</span>
                    </div>
                    <p className="text-xs text-zinc-600 dark:text-zinc-400 leading-relaxed">
                      {p.tagline}
                    </p>
                  </div>

                  <ul className="space-y-3 text-xs text-zinc-700 dark:text-zinc-300 border-t border-zinc-200 dark:border-zinc-800 pt-5">
                    {p.features.map((feat) => (
                      <li key={feat} className="flex items-start gap-2.5">
                        <Check className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
                        <span>{feat}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div>
                  {p.tier === 'AUDIT' ? (
                    user ? (
                      <button
                        type="button"
                        onClick={() => onNavigate('/')}
                        className="w-full h-11 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-semibold text-zinc-800 dark:text-zinc-200 cursor-pointer"
                      >
                        {isCurrent ? 'Run Audit on Free Tier' : 'Included in Your Account'}
                      </button>
                    ) : (
                      <button
                        type="button"
                        onClick={openSignInModal}
                        className="w-full h-11 rounded-lg border border-zinc-300 dark:border-zinc-700 bg-zinc-50 dark:bg-zinc-950 hover:bg-zinc-100 dark:hover:bg-zinc-800 text-xs font-semibold text-zinc-800 dark:text-zinc-200 inline-flex items-center justify-center gap-1.5 cursor-pointer"
                      >
                        <LogIn className="w-3.5 h-3.5" />
                        Start Free on Audit
                      </button>
                    )
                  ) : isCurrent ? (
                    <button
                      type="button"
                      disabled
                      className="w-full h-11 rounded-lg border border-emerald-500/40 bg-emerald-50 dark:bg-emerald-950/30 text-xs font-semibold text-emerald-800 dark:text-emerald-300"
                    >
                      Active on {p.name}
                    </button>
                  ) : (
                    <button
                      type="button"
                      disabled={busyTier === p.tier}
                      onClick={() => void handleCheckout(p.tier as 'BASE' | 'PRO')}
                      className={`w-full h-11 rounded-lg text-xs font-semibold transition-colors cursor-pointer disabled:opacity-50 ${
                        isFeatured
                          ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                          : 'bg-zinc-900 hover:bg-zinc-800 dark:bg-zinc-100 dark:hover:bg-zinc-200 text-white dark:text-zinc-900'
                      }`}
                    >
                      {busyTier === p.tier
                        ? 'Redirecting to Stripe...'
                        : user
                          ? `Upgrade to ${p.name}`
                          : `Sign In & Upgrade to ${p.name}`}
                    </button>
                  )}
                </div>
              </article>
            );
          })}
        </div>
      )}

      {/* Stripe Configuration Status Note */}
      {catalog && !catalog.stripeConfigured && (
        <section className="rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-900/50 p-6 flex items-start gap-3 text-xs text-zinc-600 dark:text-zinc-400">
          <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <p className="font-semibold text-zinc-800 dark:text-zinc-200">
              Stripe Checkout Ready for Server Keys
            </p>
            <p className="leading-relaxed">
              Live Stripe Checkout sessions and signed webhook verification (<code className="font-mono">/api/billing/webhook</code>) activate as soon as{' '}
              <code className="font-mono">STRIPE_SECRET_KEY</code>, <code className="font-mono">STRIPE_WEBHOOK_SECRET</code>,{' '}
              <code className="font-mono">STRIPE_PRICE_BASE_MONTHLY</code>, and <code className="font-mono">STRIPE_PRICE_PRO_MONTHLY</code> are set in your server environment.
            </p>
          </div>
        </section>
      )}
    </div>
  );
}
