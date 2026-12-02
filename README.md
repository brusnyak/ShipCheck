# ShipCheck — Pre-Launch & Deploy QA Verification Gate

ShipCheck is an **evidence-first pre-launch verification gate** for developers, indie builders, and AI coding agents. Unlike simple score aggregators, ShipCheck enforces a strict **non-compensatory verdict policy** (`READY`, `NEEDS WORK`, `BLOCKED`, `UNVERIFIED`): a passing security or lint score never hides a console crash, a broken mobile viewport, an unauthenticated mutating API, an open MCP endpoint, or unvalidated business economics.

> **Inspecting technical trade-offs & heuristics?** Read [`ARCHITECTURE_AND_CRITIQUE.md`](./ARCHITECTURE_AND_CRITIQUE.md) for a candid breakdown of heuristics, `npx .` caveats, and areas to harden next.

---

## Primary Use Cases

1. **Full-Stack Pre-Launch Sanity Check (`--live`)**: Before pushing to production or launching, run one local command (`npx tsx scripts/shipcheck-code.ts . --live --with-native`) to audit your codebase, run typecheck/tests, boot the app on an ephemeral port, and crawl it in real headless Chromium for uncaught errors, `5xx` responses, `390×844` mobile overflow, broken assets/media, and security headers.
2. **AI Coding Agent Verification Loop (MCP & CLI)**: Give Claude Code, Cursor, Windsurf, Codex, Pi, or OMP access to `/api/mcp` so agents must prove fixes with live browser, commercial, automation, and launch evidence rather than declaring "done" from a passing build alone.
3. **PR & Deploy QA Gate (CI + Webhooks)**: Trigger Playwright runtime scans from GitHub Actions (`/.github/actions/shipcheck/action.yml`) or deploy webhooks (`/api/webhooks/deploy/:token`), share evidence-backed reports at `/reports/:slug`, and diff regressions against baseline runs.
4. **MCP Server, Agent Codebase & Commercial Launch Audits**: Audit live HTTP MCP endpoints (`initialize` + `tools/list`), statically check LLM/MCP codebases for unsafe execution or unbounded loops, and test live SaaS pricing/offer pages for Baymard choice-overload, GEO discoverability (`/llms.txt`, `/robots.txt`, `/sitemap.xml`, JSON-LD), and unit-economics health.

---

## How ShipCheck Compares to Alternatives

| Tool / Category | Primary Strength | Where ShipCheck Differs |
| :--- | :--- | :--- |
| **`npx ai-shipcheck` (`sinceaihq/ai-shipcheck`)** | Ultra-lightweight, zero-signup local codebase readiness scan across AI-generated repos. | ShipCheck adds **local app booting (`--live`) + Playwright headless Chromium**, live HTTP MCP server inspection, pre-build 30d/12m internet demand verification (`--stage idea`), rendered SaaS offer/GEO/CRO probing, SARIF ingest, CI webhooks, and MCP tools. Run standalone via `npx @brusnyak/shipcheck` (`packages/shipcheck-cli`) without installing the Express/Prisma/Firebase stack. |
| **Snyk / Semgrep / Gitleaks** | Deep multi-language AST dataflow SAST, CVE dependency trees, and git-history secret scanning. | ShipCheck does fast static heuristics + `.env.example`/bundle/route checks and **ingests external SARIF 2.1.0** from Semgrep/Gitleaks/CodeQL, fusing those findings with runtime browser, business, and launch gates. |
| **Playwright / Lighthouse / Checkly** | Custom E2E test authoring, synthetic monitoring, and deep Core Web Vitals lab diagnostics. | ShipCheck runs **zero-config** multi-page Chromium crawls automatically (console errors, network failures, `390×844` overflow screenshots, media Range/codec checks, security headers) with no per-app test scripts required. |
| **`mcp-scan` (Invariant/Snyk) / Cisco AI Defense MCP Scanner** | Specialized tool-poisoning, YARA/LLM intent scanning, and tool-pinning ("rug pull") defense on local MCP configs. | ShipCheck audits **live HTTP MCP endpoints (`initialize` + `tools/list`)**, checks auth boundaries, schema hygiene, destructive/network tool blast radius, local `.mcp.json`/agent codebases, and failure drills alongside your web app & codebase. |

---

## Five Specialized Audit Packs

| Pack | What It Checks | Where It Runs |
| :--- | :--- | :--- |
| **Development** | Hardcoded secrets, `dist/` bundle secret leaks, `.env`/`.env.example`/`.gitignore` parity, `eval`/`new Function`, SQLi/XSS sinks, client `localhost` URLs, unprotected mutating routes, SARIF ingest, `--with-native` (`tsc`/lint/tests + Python `ruff`/`pytest`, Go, Rust fallbacks). | Local CLI (`scripts/shipcheck-code.ts`) |
| **Website & UX** | Headless Chromium crawl (`cheerio` HTTP fallback if unavailable), uncaught exceptions/`console.error`, `4xx`/`5xx` requests, `390×844` mobile overflow screenshots, broken `<img>` & `<video>`/`<audio>`/HLS/DASH media probes, Web Vitals, accessibility, SEO tags, and security headers. | Web UI, MCP, CI Webhook, `--live` CLI |
| **Business** | Pre-build internet demand (`--stage idea`: HN Algolia, GitHub, npm, Reddit, Google Search/News 30d+12m + Playwright competitor discovery; emits `high` warning if sparse/zero paid precedent), Bessemer/OpenView unit-economics benchmarks, Baymard pricing-tier choice overload, GEO discovery (`/robots.txt`, `/sitemap.xml`, `/llms.txt`, JSON-LD), and live offer/competitor probing. | Web UI, MCP, CLI (`audit business`) |
| **Automation** | Live HTTP MCP JSON-RPC endpoints (`initialize` + `tools/list` auth, schema completeness, risky tools), static agent codebase & `.mcp.json` guardrails (`auditAgentCodebase`), workflow manifest permission/budget/kill-switch checks, and optional controlled HTTP failure drills. | Web UI, MCP, CLI (`audit automation`) |
| **Complete Launch** | Non-compensatory cross-domain merge across **Development + Website + Business + Automation** (`BLOCKED` propagates immediately; skipped/partial domains mark `UNVERIFIED`). | Web UI, MCP, CLI (`audit launch`) |

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────────┐
│                     React 19 + Vite SPA & Local CLI                      │
│  Web: / (5-Pack Workspace)  /reports/:slug (Verification Ledger + SSE)   │
│  CLI: scripts/shipcheck-code.ts (tsx) -> bin/shipcheck.mjs (esbuild)     │
└──────────────┬─────────────────────────────────────────┬─────────────────┘
               │ REST + SSE (/api/audits, /api/scans)    │ Local Filesystem
               ▼                                         ▼
┌──────────────────────────────────────────┐  ┌────────────────────────────┐
│        Express API & SSRF Guard          │  │ .shipcheck/ & Local Engines│
│  Helmet · Rate Limit · Auth · Benchmarks │  │ Static Repo · SARIF · Eval │
│  Playwright Primary + Cheerio Fallback   │  └────────────────────────────┘
│  Business / Automation / Launch Engines  │
└──────────────────┬───────────────────────┘
                   ▼
┌──────────────────────────────────────────────────────────────────────────┐
│          SQLite (default local) / PostgreSQL (Prisma) / Firestore        │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## Tech Stack

- **Frontend:** React 19, TypeScript, Vite, Tailwind CSS v4, Lucide Icons
- **Backend:** Node.js, Express, TypeScript (`tsx`), Zod, Helmet, CORS, `express-rate-limit`
- **Audit Engines:** Playwright Chromium (auto-resolved via `browserResolver.ts`) + `cheerio` HTTP fallback, static codebase scanner, Bessemer/Baymard commercial + GEO evaluator, HTTP MCP & failure-drill engine
- **Persistence & Auth:** Node SQLite (`backend/src/db/store.ts`) by default, PostgreSQL via Prisma (`backend/prisma/schema.prisma`), Firebase Auth & Firestore, Stripe billing
- **Testing & Evals:** Vitest (unit + eval + Supertest API integration), `eval/evalRunner.ts` (16-case benchmark suite), Playwright E2E

---

## Local Setup & CLI Usage

1. **Install & configure:**
   ```bash
   npm install
   cp .env.example .env
   npm run build:cli   # Required before running bin/shipcheck.mjs or `npx .`
   ```

2. **Start the full-stack server (port `3000`):**
   ```bash
   npm run dev
   ```

3. **Run ShipCheck from the CLI:**
   - **Recommended while developing locally** (runs `scripts/shipcheck-code.ts` directly with no stale bundle risk):
     ```bash
     npx tsx scripts/shipcheck-code.ts . --with-native --no-save
     npx tsx scripts/shipcheck-code.ts . --live --max-pages 3 --no-save
     npx tsx scripts/shipcheck-code.ts . --fix-prompt
     npx tsx scripts/shipcheck-code.ts idea "ai invoice reminder" --days 30
     npx tsx scripts/shipcheck-code.ts hook install
     npx tsx scripts/shipcheck-code.ts audit website https://your-app.com
     npx tsx scripts/shipcheck-code.ts audit business https://your-app.com --stage prelaunch
     npx tsx scripts/shipcheck-code.ts audit automation http://127.0.0.1:3000/api/mcp --allow-local
     npx tsx scripts/shipcheck-code.ts audit launch . --live --biz offer.md --auto . --allow-local
     npx tsx scripts/shipcheck-code.ts eval
     ```
   - **Standalone `npx` CLI package (`packages/shipcheck-cli` -> `@brusnyak/shipcheck`) & `npx .`:**
     > `npm run build:cli` emits both `bin/shipcheck.mjs` and the standalone `packages/shipcheck-cli/dist/shipcheck.mjs` (only depends on `cheerio` + `playwright`, works outside this repo via `npx`).
     ```bash
     npm run build:cli
     npx ./packages/shipcheck-cli /path/to/any-repo
     npx ./packages/shipcheck-cli idea "ai invoice reminder" --days 30
     npx . --with-native
     npx . --live --max-pages 2
     npx . eval
     ```
   - See [`LOCAL_HANDOFF.md`](./LOCAL_HANDOFF.md) for flag combinations, SARIF ingestion, release gate checks, and benchmark tuning.

---

## Verification, Tests & Eval Suite

- **TypeScript check:** `npm run lint` (`tsc --noEmit`)
- **Build CLI bundle + Vite frontend:** `npm run build`
- **Unit, 16-case ground-truth eval, and API integration tests (50 tests):** `npm test`
- **Standalone eval benchmark (`shared/policyBenchmarks.ts`):** `npx tsx scripts/shipcheck-code.ts eval`
- **Playwright E2E tests (3 browser E2E scenarios):** `npm run test:e2e`

---

## AI Coding Agent Integration (`/api/mcp` & `/api/setup`)

Configure **Claude Code, OMP, Pi, Cursor, Windsurf, and Codex** in one step:

```bash
curl -fsSL https://<your-shipcheck-domain>/api/setup | sh
```

- **Remote HTTP MCP Endpoint:** `POST https://<your-shipcheck-domain>/api/mcp` (optional `SHIPCHECK_MCP_TOKEN` Bearer auth)
- **Drop-in Agent Skill:** `https://<your-shipcheck-domain>/SKILL.md`
- **Local Stdio Bridge:** `npm run mcp` (`mcp/shipcheck-mcp.ts`)

Exposed MCP tools (`7` tools):
- `shipcheck_audit_url` — Live Playwright/HTTP Website, media & Web Vitals audit
- `shipcheck_audit_business` — Unit economics, demand proof, competitor pricing & live CRO/GEO inspection
- `shipcheck_audit_automation` — Agent guardrails, controlled failure drills, or live HTTP MCP server inspection (`mcpUrl`)
- `shipcheck_compose_launch` — Non-compensatory Complete Launch Audit across domains
- `shipcheck_compare_reports` — Regression diff & Web Vitals comparison against baseline
- `shipcheck_get_report` — Fetch scorecard & findings by `shareSlug` or scan ID
- `shipcheck_trigger_deploy_check` — Trigger tracked project deploy webhook audit

*(Local source-code Development audits run strictly via CLI `npx tsx scripts/shipcheck-code.ts . --with-native` or `--live` so repository code never leaves your machine.)*

---

## Hosting

- **Docker + Render + Neon Postgres (Recommended for full Chromium support):** See [`DEPLOY_HANDOFF.md`](./DEPLOY_HANDOFF.md) (`Dockerfile.backend` + `render.yaml`).
- **Vercel (`api/index.ts` + `vercel.json`):** Supported for web UI + API; set `BROWSER_WS_ENDPOINT` to a remote Chromium endpoint for Playwright browser checks on serverless.
