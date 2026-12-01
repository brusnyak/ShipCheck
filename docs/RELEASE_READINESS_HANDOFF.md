# ShipCheck — Release Readiness & Local-Agent Handoff

**Purpose:** evidence-led checklist for turning the current repository into a credible, testable portfolio/job-application project. This is not a claim that the service is production-ready.

## Start here

- [Product direction](PRODUCT_DIRECTION.md) — agreed product thesis, audiences, packs, scope and non-goals.
- [Refactor roadmap](REFACTOR_ROADMAP.md) — phased implementation sequence and exit gates.
- [Agent rules](../AGENTS.md) — required execution, verification and security discipline.

The immediate assignment is **Phase 0 only** in the roadmap. Do not start a broad refactor or feature build until the baseline inventory and test report are reviewed.

## Current repository facts (reviewed 2026-12-01)

- Repository: https://github.com/brusnyak/ShipCheck
- Product in code: React/Vite frontend + Express API; Playwright/Chromium primary scanner with Cheerio fallback; in-memory scan queue; Firebase Authentication; Prisma/PostgreSQL or custom SQLite store; Stripe billing routes; MCP and GitHub Action integrations.
- The latest `main` commit has a successful Vercel deployment status check. This proves that Vercel reported a successful deployment for that commit; it does **not** prove that the public URL, authentication, scanning, persistence, or billing work end-to-end.
- README still describes the Vercel deployment at `https://shipcheck-lac.vercel.app`. A new Render Docker configuration was added later. Choose one canonical production architecture and make README, deployment config and handoff agree.
- No real customer usage, paying customers, or client count is evidenced by this repository. Do not claim these unless independently true and documented.
- Seed data contains four sample users, seven sample projects and sample reports, including synthetic ACTIVE/PRO subscriptions and webhook tokens. Treat all of this as fictional showcase data, not customer evidence. Remove it from production data or isolate it behind an explicit demo-only fixture.
- README's architecture/tech-stack text also mentions Cloud Firestore persistence, but the reviewed runtime store is Prisma/PostgreSQL or custom SQLite. Confirm whether any Firestore code is actually used; remove the stale Firestore claim if not. Firebase Authentication does not require Firestore or Firestore security rules. The supplied Google Studio summary is directionally consistent with the new files, but several deployment claims are inaccurate (see Hosting decision).

## Release blockers — fix before inviting external users

### P0 — Security and money correctness

- [ ] **SSRF containment:** review `backend/src/security/ssrf.ts`, `playwrightEngine.ts` and `httpCheerioEngine.ts`. URL validation resolves DNS, but Playwright navigation follows redirects and browser subrequests are not visibly revalidated/pinned to the validated IP. Prevent redirects, scripts, iframes, XHR/fetch and DNS rebinding from reaching loopback, RFC1918, link-local, metadata and other reserved destinations. Revalidate every hop/request and enforce network-level egress restrictions. Add tests for public URL → private-IP redirect, mixed public/private DNS answers, DNS rebinding, IPv4-mapped IPv6, internal subresources and redirect loops.
- [ ] **Stripe webhook idempotency:** in `backend/src/routes/billing.ts`, the event is inserted by `recordStripeEventIfNew()` *before* processing. If processing fails, Stripe retries are treated as duplicates and acknowledged, so the billing update can be lost permanently. Persist a PROCESSING/PROCESSED state or otherwise mark processed only after successful handling; handle concurrent duplicate deliveries. Test retries after injected DB/API failures.
- [ ] **Remove production seed identities:** do not seed fictitious users/plans/subscriptions/projects into a real customer database. Keep sample reports in a clearly labelled, read-only demo fixture or dedicated demo tenant. Never let a real login inherit a synthetic paid plan. Remove hard-coded sample webhook tokens from production data.
- [ ] **Fail closed on production persistence:** `backend/src/db/store.ts` currently falls back to SQLite when `DATABASE_URL` is absent, including a `/tmp` path on Vercel. Vercel `/tmp` and Render free filesystems are ephemeral. In production, require PostgreSQL and fail startup/health checks if it is missing; SQLite is development/test only.
- [ ] **Replace schema push with migrations:** `vercel.json` currently runs `prisma db push --accept-data-loss` during build when `DATABASE_URL` exists; Docker startup also runs `db push`. Do not mutate production schema during a build or allow data-loss flags. Commit Prisma migrations and run `prisma migrate deploy` as a controlled release step with backup/rollback instructions.
- [ ] **Durable scan jobs:** `backend/src/scanner/queue.ts` uses an in-process array and EventEmitter. Jobs/progress disappear on process restart and do not coordinate across serverless instances. Persist job state in Postgres and run a worker that can recover queued/running jobs after restart. If intentionally retaining an in-memory MVP queue, label it demo-only and do not promise reliable production scans.
- [ ] **Authentication and ownership tests:** prove Google and GitHub sign-in, token verification, account linking, project ownership, private report access and webhook-token rotation. Verify no endpoint accepts a client-supplied owner UID as authority. Test anonymous, User A and User B access paths.
- [ ] **Stripe plan enforcement:** server must derive entitlement from verified Stripe state, never client state. Test checkout, successful payment, renewal/update, cancellation, payment failure, duplicate/out-of-order webhooks, portal, and downgrade/expiry. Test mode only until all pass.

### P1 — Runtime, product and operational readiness

- [ ] Run clean install/build/typecheck/unit/integration/E2E from a clean checkout and save logs/artifacts. Current GitHub status shows a Vercel success check; do not treat that as a test-suite pass.
- [ ] Verify scanner correctness against owned test targets: healthy app, deliberately broken app, redirect chain, SPA, auth-gated route, API 4xx/5xx, failed image, mobile overflow, malformed URL, timeouts, huge page and browser-unavailable fallback.
- [ ] Check the score/verdict math and ensure unsupported checks are labelled **not assessed**, not passed. Explain what each check actually measures and known false-positive/false-negative cases.
- [ ] Test queue overload, request cancellation, worker restart, memory ceiling, browser cleanup, maximum scan duration/pages, rate limits and per-account quotas.
- [ ] Add monitoring: error reporting, structured logs with secrets/URLs redacted, uptime check, database backup/restore test, alerts, privacy/retention policy and incident contact.
- [ ] Add Terms, Privacy, acceptable-use/authorization rules for scanning, data-retention policy and clear disclaimer that this is not a security certification. Obtain legal review before commercial launch.
- [ ] Add a clear demo mode and sample report banner: synthetic sample data must never look like real customer activity.
- [ ] Update README and portfolio copy only after end-to-end checks. Include exact Node version, supported scanner scope, limitations, setup, architecture, test commands, demo URL and last verified date.

## Hosting decision

The statement “Render Free Docker + Neon = $0/month production, always available” is **false**.

- Render Free web services spin down after **15 minutes without inbound traffic**, take about a minute to wake, and have an ephemeral filesystem. Free instances are explicitly intended for testing/hobby use, not production. See https://render.com/docs/free
- The current Dockerfile bundles Chromium and sets Node heap to 384 MB. Render's Free web service has 512 MB RAM; Chromium plus Node/API can exceed that ceiling. Measure real peak RSS before selecting an instance.
- Neon is still a reasonable low-cost PostgreSQL choice, but Free compute scales to zero after **5 minutes idle** and wakes automatically on the next query. That is not the same as a 7-day project suspension, but first-request latency is possible and free compute limits apply. See https://neon.com/docs/introduction/scale-to-zero and https://neon.com/docs/introduction/plans
- Firebase Auth is separate from the database. Keep it unless a concrete auth limitation appears: Firebase's no-cost Spark plan includes most Authentication/social sign-in options. See https://firebase.google.com/docs/projects/billing/firebase-pricing-plans
- Recommended MVP topology: static frontend on Vercel (or equivalent CDN), persistent Docker backend/worker on a small always-on VM or paid container plan with enough RAM for Chromium, Neon PostgreSQL for durable state, Firebase Auth for Google/GitHub identity, Stripe in test mode first. Budget for hosting rather than claiming $0 production. A single always-on VM is simpler than serverless for the current browser scanner and queue, but the queue still needs durable job state before reliability claims.
- Do not use Render Free as the production API host if a warm, predictable first request is required. Render paid compute starts at a low monthly price and does not spin down; select a memory tier only after load testing.

## Deployment and configuration checklist

### GitHub OAuth through Firebase

- [ ] In Firebase Console, confirm project ID matches `firebase-applet-config.json`.
- [ ] Create a GitHub OAuth App. Set its Authorization callback URL to the exact callback shown by Firebase Authentication → Sign-in method → GitHub (typically `https://<firebase-project-id>.firebaseapp.com/__/auth/handler`).
- [ ] Enable GitHub provider in Firebase and enter GitHub Client ID + Client Secret there. Do not put the GitHub secret in Vite/client env vars or commit it.
- [ ] Add the production frontend hostname under Firebase Authentication → Settings → Authorized domains. Add localhost only for local development.
- [ ] Test sign-in/sign-out, refresh persistence, revoked/expired token, no public email on GitHub, provider errors, and account-linking collisions. Do not assume the provider is configured because the UI button exists.

### Neon PostgreSQL

- [ ] Create a production database and a separate staging/test database.
- [ ] Use the pooled connection string for application traffic where supported; keep credentials in host secret storage.
- [ ] Set `DATABASE_URL`; run committed migrations; verify health reports `database: postgres`.
- [ ] Test restart/redeploy persistence and a backup/restore. Never rely on container-local SQLite in production.
- [ ] Monitor free-plan compute/storage/transfer limits and first-query wake latency.

### Stripe

- [ ] Create Base and Pro recurring monthly products/prices in **Test mode** first; store exact Price IDs in `STRIPE_PRICE_BASE_MONTHLY` and `STRIPE_PRICE_PRO_MONTHLY`.
- [ ] Set `STRIPE_SECRET_KEY=sk_test_...` and `STRIPE_WEBHOOK_SECRET=whsec_...` only in backend secret settings.
- [ ] Configure webhook URL `https://<canonical-domain>/api/billing/webhook` for `checkout.session.completed`, `customer.subscription.created`, `customer.subscription.updated`, `customer.subscription.deleted`, and `invoice.payment_failed`.
- [ ] Enable/configure Stripe Customer Portal.
- [ ] Run the complete test matrix above and reconcile Stripe Dashboard subscriptions against local user entitlements.
- [ ] Switch to live keys only after webhook idempotency, cancellation/dunning, taxes/VAT, refund, terms and support flows have been checked. Never test with a real charge just to prove the integration.

### Backend environment

Set only the variables required by the chosen host. At minimum:
- `NODE_ENV=production`
- `PORT` (provided by host if applicable)
- `DATABASE_URL` (Neon PostgreSQL)
- `APP_URL` (one canonical HTTPS URL)
- `CORS_ORIGIN` (exact frontend origin(s), not wildcard)
- `STRIPE_SECRET_KEY`
- `STRIPE_WEBHOOK_SECRET`
- `STRIPE_PRICE_BASE_MONTHLY`
- `STRIPE_PRICE_PRO_MONTHLY`
- `MAX_CONCURRENT_SCANS` and `MAX_PAGES_PER_SCAN` set from load testing
- `ALLOW_LOCAL_SCANS=false`
- `ENABLE_DEMO_FIXTURE=true` only if the fixture is isolated and visibly synthetic
- `BROWSER_WS_ENDPOINT` only if using a secured remote browser provider

Never put secrets in GitHub, README, screenshots, Vite `VITE_*` variables, client bundles, MCP URLs, or issue comments. Rotate any secret ever committed or exposed.

## Evidence required before saying “live”

Record the date, deployment SHA and canonical URL, then attach evidence for:

1. Public landing page loads over HTTPS; no broken assets or browser console errors.
2. `GET /api/health` returns healthy status and PostgreSQL engine.
3. Anonymous demo scan completes and report survives service restart/redeploy.
4. Google and GitHub OAuth both work on the production domain.
5. Authenticated User A cannot see User B's private projects/reports.
6. Stripe test checkout + webhook + portal update entitlements correctly.
7. CI test/build/typecheck/E2E all pass on the same SHA.
8. Monitoring and backup/restore checks are active.

“Live demo” means a publicly reachable, smoke-tested deployment. “In beta” means real users can test it with known limitations. “Serving X clients” means X actual external users/organizations have used it; count only verifiable users, not seeded accounts or demo reports. If nobody has used it yet, say “public prototype” or “live demo”, not “serving clients”.

## Job-application positioning

A social-media presence is **not required**. A recruiter needs credible proof of your work:
- Public GitHub repository with readable commits, issues/PRs and a clear README.
- Working demo and one-click sample report with a synthetic-data label.
- Short architecture/security note explaining trade-offs and limitations.
- Reproducible test suite and CI evidence.
- A 60–90 second screen recording showing a scan, report, and one failure case.
- Honest statement of your role and what is implemented versus planned.

Suggested wording after the evidence checklist passes:

> Built and deployed ShipCheck, a web-based pre-launch QA scanner for web apps. It uses Playwright/Chromium with an HTTP fallback to detect runtime, network, asset, mobile-layout, SEO and security-header issues; provides shareable reports and CI/deploy integrations. I implemented the scanner, API, persistence and integrations, and validated it with automated tests and a live demo. This is a solo-built prototype/beta; sample accounts and reports are synthetic.

Adjust the last sentence to match actual test evidence and user adoption. Do not claim customers, revenue, certification, or production reliability without proof.

## Local-agent execution protocol

Work in this order; do not configure live Stripe keys or invite users until P0 is resolved.

1. Read this file, `README.md`, `DEPLOY_HANDOFF.md`, `vercel.json`, `render.yaml`, `Dockerfile.backend`, `.env.example`, auth, store, scanner, queue and billing source.
2. Produce a **baseline report first**: clean install, `npm run lint`, `npm test`, `npm run build`, `npm run test:e2e`; record exact commands, exit codes, versions and failures. Do not edit code before baseline.
3. Reproduce each P0 issue with a failing regression test. Fix one issue at a time; add tests; run the narrow test then the full suite.
4. Remove/isolate seed data and build a safe synthetic demo fixture.
5. Select one canonical hosting topology; remove contradictory/unsafe deployment instructions; add migrations and durable queue before reliability claims.
6. Configure Firebase GitHub OAuth and Stripe **test mode** using dashboard secrets; test all flows. Never ask the user to paste secrets into chat or commit them.
7. Deploy to staging, run the evidence checklist, capture redacted logs/screenshots and record deployment SHA.
8. Only after explicit approval, promote staging to production/live keys. Update README with verified facts and the verification date.

**Required handoff output:** a checklist with PASS/FAIL/BLOCKED, evidence links/log excerpts, changed files, test commands/results, remaining risks, exact dashboard settings still requiring the owner, and no secrets. Never report a task as done without the corresponding check passing.
