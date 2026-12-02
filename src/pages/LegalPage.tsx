interface LegalPageProps {
  doc: 'privacy' | 'terms';
  onNavigate: (path: string) => void;
}

export function LegalPage({ doc, onNavigate }: LegalPageProps) {
  const isPrivacy = doc === 'privacy';

  return (
    <div className="max-w-3xl mx-auto px-6 sm:px-10 py-14 sm:py-20 space-y-8">
      <div className="space-y-2">
        <button
          type="button"
          onClick={() => onNavigate('/')}
          className="text-xs font-mono text-emerald-700 dark:text-emerald-400 hover:underline cursor-pointer"
        >
          ← Back to Scanner
        </button>
        <h1 className="text-3xl font-bold tracking-tight text-zinc-900 dark:text-zinc-50">
          {isPrivacy ? 'Privacy Policy' : 'Terms of Service'}
        </h1>
        <p className="text-xs text-zinc-500 dark:text-zinc-400 font-mono">
          Last updated: December 2, 2026
        </p>
      </div>

      {isPrivacy ? (
        <div className="space-y-6 text-sm text-zinc-600 dark:text-zinc-300 leading-relaxed">
          <section className="space-y-2">
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              1. Local CLI vs. Web Scans
            </h2>
            <p>
              Local CLI source-code audits (`scripts/shipcheck-code.ts`) execute entirely on your machine. Source files are never uploaded to ShipCheck servers.
            </p>
          </section>
          <section className="space-y-2">
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              2. Hosted URL &amp; Account Data
            </h2>
            <p>
              Hosted URL audits store target URLs, HTTP/DOM inspection findings, and scorecard summaries. Ephemeral custom staging auth headers are sanitized in memory for the active scan and discarded immediately afterward without persistence.
            </p>
          </section>
          <section className="space-y-2">
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              3. Authentication &amp; Billing
            </h2>
            <p>
              Account sign-in uses Firebase Authentication, and paid plan billing is handled directly through Stripe Checkout and the Stripe Customer Billing Portal.
            </p>
          </section>
        </div>
      ) : (
        <div className="space-y-6 text-sm text-zinc-600 dark:text-zinc-300 leading-relaxed">
          <section className="space-y-2">
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              1. Authorized Targets Only
            </h2>
            <p>
              You may only run ShipCheck URL, MCP, or failure-drill audits against domains, staging environments, and APIs you own or have explicit authorization to test.
            </p>
          </section>
          <section className="space-y-2">
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              2. Verification Reports
            </h2>
            <p>
              ShipCheck scorecards and verdicts reflect automated observations at the time of inspection and do not constitute legal, compliance certification, or penetration-testing sign-off.
            </p>
          </section>
          <section className="space-y-2">
            <h2 className="text-base font-semibold text-zinc-900 dark:text-zinc-100">
              3. Subscriptions &amp; Cancellation
            </h2>
            <p>
              Paid plans renew monthly and can be canceled anytime via the Stripe Billing Portal on your Account or Pricing page.
            </p>
          </section>
        </div>
      )}
    </div>
  );
}
