# ShipCheck Architecture & Technical Critique ("Roast Sheet")

This document exists so you can inspect every shortcut, weird bridge, brittle heuristic, and architectural compromise currently in the codebase—without marketing spin—and decide what to keep, rewrite, or delete.

---

## 1. The `npx .` Divergence Problem (Why It Can Be Unreliable)

Right now, `package.json` declares:

```json
"private": true,
"name": "shipcheck",
"bin": { "shipcheck": "./bin/shipcheck.mjs" }
```

Running `npx .` has **four real failure/divergence modes**:

1. **Compiled Bundle vs. TypeScript Source Divergence**
   - `npx .` executes `bin/shipcheck.mjs` (a pre-built esbuild bundle), whereas `npm run check:ship` (`tsx scripts/shipcheck-code.ts`) and Vitest (`npm test`) run the `.ts` files directly.
   - If you edit `scripts/shipcheck-code.ts`, `shared/policyBenchmarks.ts`, or `backend/src/scanner/*` and forget to run `npm run build:cli`, **`npx .` silently runs stale bundled logic** while the server and tests run new code.
2. **Working-Directory Coupling**
   - `npx .` resolves `.` against your current shell directory's `package.json`. It only works inside the ShipCheck repo itself—you cannot run `npx .` from `~/code/another-project`. Using `npm link` -> `shipcheck .` works across folders, but still points to `bin/shipcheck.mjs` in this repo (so staleness still applies).
3. **Heavy Dependency Coupling (`--packages=external`)**
   - `build:cli` bundles local TS files into `bin/shipcheck.mjs` with `--packages=external`, meaning runtime imports (`cheerio`, `playwright`, `zod`, etc.) resolve from the root `node_modules/` alongside Express, Prisma, Firebase, and Stripe.
   - You cannot publish the root package to npm cleanly because `"private": true`, `"name": "shipcheck"` collides on npm, and installing a React+Express+Prisma app just to run a CLI gate is bloated.
4. **Why `npm` Name Collision Exists**
   - Competitor `ai-shipcheck` avoids this by shipping a tiny standalone CLI package. Until ShipCheck extracts `shared/` + CLI scanners into a dedicated `packages/cli` (e.g. `@brusnyak/shipcheck`), `npx .` is strictly an in-repo convenience alias, **not** a reliable standalone distribution mechanism.

**Recommended Fix:**
- Split into a workspace (`packages/core`, `packages/cli`, `apps/web`), OR add a source-mtime/hash check in `bin/shipcheck.mjs` / wrapper that refuses to run stale builds, OR execute TypeScript directly via `tsx` during local iteration.

---

## 2. Weird Implementation Points & Technical Debt (Ready to Roast)

### A. Two Verdict Systems + Synthetic Numeric Scoring (`auditReportBridge.ts`)
- **Where:** `shared/auditCore.ts`, `backend/src/scanner/scoring.ts`, `backend/src/scanner/auditReportBridge.ts` (`auditReportToScanPersistence`).
- **What's weird:**
  - `AuditReport` uses lowercase verdicts: `'ready' | 'needs_work' | 'blocked' | 'unverified'`.
  - Legacy `ScanSummary` uses uppercase verdicts: `'READY' | 'NEEDS_WORK' | 'NOT_READY' | 'UNVERIFIED'` plus a `0–100` score and `A–F` grade.
  - Because `ReportPage.tsx` still renders `ScoreGauge` (`0–100`), `auditReportToScanPersistence` **invents a synthetic 0–100 score** for Phase 2–4 reports (`100 - critical*22 - warning*8`, clamped to `52` if `blocked`, `100 - unassessed*12` if `unverified`).
- **Why roast it:** Assigning a `score: 52, grade: F` or `score: 76` to a Business or Automation audit is arbitrary math designed purely to satisfy a legacy UI component. Business/Automation/Launch reports should drop `ScoreGauge` and show **Verdict + Check Matrix + Findings** directly.

### B. Regex & Keyword Heuristics Disguised as Analyzers
1. **Static Code Scanner (`scripts/shipcheck-code.ts`, `scanCodebaseDirectory`)**
   - Uses regexes (not a TypeScript/JS AST) for `eval()`, `new Function()`, `$queryRawUnsafe`, `dangerouslySetInnerHTML`, empty `catch {}`, and React `ErrorBoundary`.
   - `React` + `ErrorBoundary` check is repo-wide string matching (`content.includes('ErrorBoundary')`), not verifying the root route is actually wrapped.
   - `npm run lint` / `npm test` native checks assume an npm-based JS/TS project (`package.json`); Python/Go/Rust repos fall back to `unassessed` or partial checks.
2. **Business Live Offer Inspector (`backend/src/scanner/businessEngine.ts`, `inspectLiveOfferPage`)**
   - Uses raw `fetch` + `cheerio` (NOT Playwright), so client-rendered SPA pricing pages (React/Next client components) appear empty or missing `<h1>`/CTAs/prices.
   - `estimatedTierCount` counts DOM elements matching `[class*="pricing"]`, `[class*="tier"]`, `[class*="plan"]` with a `$`/`€`/`£` digit, or falls back to `priceMentions.length` — a single page mentioning 5 different dollar amounts in testimonials/FAQs can trigger `biz/pricing-choice-overload` (`>4 tiers`).
   - CTA (`get started|start free|...`) and trust microcopy (`no credit card|cancel anytime|...`) checks are **English-only regexes** and produce false positives/negatives on non-English sites or custom copy.
3. **HTTP Fallback Client Script Probing (`backend/src/scanner/httpCheerioEngine.ts`)**
   - Only inspects inline `<script>` tags matching literal `fetch('...')`. Bundled Vite/Next JS chunks are not executed or inspected in HTTP fallback mode.
   - Because `CONSOLE` and `MOBILE` are marked `unassessed` unless a static regex matches (`throw new Error`, fixed CSS `width > 480px`), HTTP fallback returns `UNVERIFIED` on clean pages (honest, but means Chromium is required to ever reach `READY` on a website).

### C. Questionable Defaults & Self-Reported Inputs in Phase 2–4
- **Business Willingness-to-Pay (`backend/src/scanner/businessEngine.ts` + `shared/policyBenchmarks.ts`)**:
  - `biz/willingness-to-pay` currently emits a **`critical` blocker** if `paidCommitmentsCount + activePayingCustomers === 0`, even if you ran 10 interviews. For pre-launch products validating *before* taking payments, blocking on 0 paying customers might be too strict—or right for a "Launch" gate, wrong for an "Offer Check".
  - All economics (`grossMarginPct`, `ltvUsd`, `cacUsd`, `paybackMonths`) and demand counts are **self-reported `user_input`** with zero verification against Stripe, bank feeds, or analytics (unlike Playwright/HTTP observations).
- **Automation Failure Drills (`backend/src/scanner/automationEngine.ts`)**:
  - Live drills assume the target implements three custom test conventions:
    1. `POST /execute` reading `Idempotency-Key` header and returning HTTP `409` or `{ deduplicated: true }`.
    2. `POST /execute` accepting `{ simulateDownstreamStatus: 503 }` and returning `503` / `{ circuitOpen: true }`.
    3. `POST /kill-switch` `{ active: true }` causing subsequent `/execute` calls to return `403`/`423`/`503`/`{ killed: true }`.
  - Real production agents won't understand `simulateDownstreamStatus: 503` unless you put a sandbox/adapter layer in front of them, and the drill sends synthetic write payloads (`{ taskId: 'drill-task-1', action: 'create_record', amount: 10 }`)—**never point `--execute-drills` at live production endpoints** without a sandbox flag.
- **Launch Gate (`backend/src/scanner/launchEngine.ts`)**:
  - `POST /api/audits` with `domain: 'launch'` does **not** run `development` checks remotely (correctly blocked for security), so web-triggered Complete Launch audits will mark `launch/domain-development` as `unassessed` (`UNVERIFIED`) unless you pass a pre-run `domainReports` JSON or mark `'development'` in `notApplicableDomains`—or run `npx . audit launch` locally.

### D. Evals Only Measure Internal Consistency Right Now (`eval/evalRunner.ts`)
- The 16 eval cases (`dev-01..03`, `web-01..02`, `biz-01..04`, `auto-01..04`, `launch-01..03`) run against **synthetic local fixtures written alongside the rules**.
- `100%` accuracy on `eval/evalRunner.ts` guarantees **no regressions and zero accidental `READY` leaks** on known failure shapes—it does **not** validate accuracy against 50 real SaaS pricing pages, messy monorepos, or real postmortem outcomes.
- To make evals genuinely authoritative, collect real labeled examples (real pricing URLs with human-labeled tier counts, real broken/healthy staging URLs, real workflow failure traces) into an external fixture corpus and run `evalRunner` against those.

### E. Surface Parity Gaps (MCP, CLI `recheck`, Storage)
- **MCP Server (`backend/src/routes/api.ts` `/api/mcp`)**: Only exposes 3 website tools (`shipcheck_audit_url`, `shipcheck_get_report`, `shipcheck_trigger_deploy_check`). Business, Automation, and Launch are **not** exposed over MCP yet.
- **CLI Persistence vs. Web DB**: CLI writes to `.shipcheck/last-report.json` & `.shipcheck/audits/*.json`. Web writes to SQLite / PostgreSQL (Prisma) + optional Firestore sync (`src/lib/firestoreRepo.ts`). They are completely separate stores.
- **CLI `recheck`**: Implemented only for `scan` (development) and `audit-website`. Running `recheck` on saved `audit-business`, `audit-automation`, or `audit-launch` reports exits with code `2`.

---

## 3. File Map for Auditing & Refactoring

| Area | Primary Files |
| :--- | :--- |
| **Tunable Thresholds & Citations** | `shared/policyBenchmarks.ts` |
| **Core Schema, Verdict Gate & SARIF** | `shared/auditCore.ts` |
| **CLI Entrypoint & Static Scanner** | `scripts/shipcheck-code.ts` → compiles to `bin/shipcheck.mjs` |
| **Website Engines & Legacy Scoring** | `backend/src/scanner/engine.ts`, `playwrightEngine.ts`, `httpCheerioEngine.ts`, `checks.ts`, `scoring.ts` |
| **Phase 2–4 Engines** | `backend/src/scanner/businessEngine.ts`, `automationEngine.ts`, `launchEngine.ts` |
| **Legacy Bridge (Synthetic Score)** | `backend/src/scanner/auditReportBridge.ts` |
| **API & MCP Endpoints** | `backend/src/routes/api.ts` |
| **Ground-Truth Eval Runner** | `eval/evalRunner.ts`, `tests/eval/shipcheck.eval.test.ts` |
| **Web UI** | `src/pages/LandingPage.tsx`, `src/pages/ReportPage.tsx`, `src/pages/AgentsPage.tsx` |
