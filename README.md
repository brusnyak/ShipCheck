# ShipCheck — Multi-Domain Pre-Launch & Verification Gate

ShipCheck is an evidence-first pre-launch verification engine spanning five audit packs: **Development** (local static + native checks & SARIF), **Website & UX** (Playwright Chromium + HTTP fallback), **Business** (unit economics + live offer/competitor inspection), **Automation** (agent guardrails + live failure drills), and **Complete Launch** (non-compensatory cross-domain gate).

> **Inspecting or critiquing the implementation?** Read [`ARCHITECTURE_AND_CRITIQUE.md`](./ARCHITECTURE_AND_CRITIQUE.md) for an unvarnished breakdown of weird bridges, naive regex heuristics, `npx .` caveats, and open improvement targets.

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────────┐
│                     React + Vite SPA & Local CLI                         │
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
- **Audit Engines:** Playwright Chromium + `cheerio` HTTP fallback, static TypeScript/JS scanner, Bessemer/Baymard commercial evaluator, HTTP failure-drill runner
- **Persistence & Auth:** Node SQLite (`backend/src/db/store.ts`) by default, PostgreSQL via Prisma (`backend/prisma/schema.prisma`), Firebase Auth & Firestore
- **Testing & Evals:** Vitest (unit + eval + Supertest API integration), `eval/evalRunner.ts` (16-case benchmark suite), Playwright E2E

---

## Local Setup & CLI Caveat

1. **Install & configure:**
   ```bash
   npm install
   cp .env.example .env
   npm run build:cli   # Required before running bin/shipcheck.mjs or `npx .`
   ```

2. **Start full-stack dev server (port 3000):**
   ```bash
   npm run dev
   ```

3. **Running the CLI reliably (Important Caveat on `npx .`):**
   - `npx .` executes the **pre-compiled** `bin/shipcheck.mjs` defined in the root `package.json`, and **only works when your CWD is this repo**. If you edit `.ts` source files without running `npm run build:cli`, `npx .` silently runs stale code.
   - **Recommended while developing locally:** run the TypeScript entrypoint directly with `tsx`:
     ```bash
     npx tsx scripts/shipcheck-code.ts --with-native --no-save
     npx tsx scripts/shipcheck-code.ts eval
     ```
   - **Using the built binary (`bin/shipcheck.mjs`):**
     ```bash
     npm run build:cli
     npx . --with-native
     npx . https://your-app.com
     npx . eval
     ```
   - See [`LOCAL_HANDOFF.md`](./LOCAL_HANDOFF.md) for `npm link`, Business/Automation/Launch flags, and benchmark tuning.

---

## Verification & Eval Commands

- **TypeScript check:**
  ```bash
  npm run lint
  ```
- **Build CLI bundle + Vite frontend:**
  ```bash
  npm run build
  ```
- **Unit, 16-case ground-truth eval, and API integration tests (35 tests):**
  ```bash
  npm test
  ```
- **Standalone eval report (`shared/policyBenchmarks.ts`):**
  ```bash
  npx tsx scripts/shipcheck-code.ts eval
  ```
- **Playwright E2E tests (broken Website fixture + Business Audit UI):**
  ```bash
  npx playwright install chromium
  npm run test:e2e
  ```

---

## Hosting (Vercel + Neon Postgres)

Repository: `https://github.com/brusnyak/shipcheck.git`

ShipCheck includes `api/index.ts` and `vercel.json` for Vercel deployment:

1. Import `brusnyak/shipcheck` into Vercel (Framework Preset: **Vite**).
2. Attach a **Neon Postgres** database (`DATABASE_URL`).
3. Add deployment domain to **Firebase Authentication → Authorized domains** if using Google Sign-In.
4. *(Optional for Playwright browser checks on serverless)* Set `BROWSER_WS_ENDPOINT` or deploy `Dockerfile.backend` with built-in Chromium.

---

## AI Coding Agent Integration (`/api/mcp` & `/api/setup`)

Configure **Claude Code, OMP, Pi, Cursor, Windsurf, and Codex** for Website URL audits:

```bash
curl -fsSL https://<your-shipcheck-domain>/api/setup | sh
```

- **Remote HTTP MCP Endpoint:** `POST https://<your-shipcheck-domain>/api/mcp`
- **Drop-in Agent Skill:** `https://<your-shipcheck-domain>/SKILL.md`
- **Local Stdio Bridge:** `npm run mcp` (`mcp/shipcheck-mcp.ts`)

Currently exposed MCP tools (Website pack only):
- `shipcheck_audit_url`
- `shipcheck_get_report`
- `shipcheck_trigger_deploy_check`

*(Note: Development, Business, Automation, and Complete Launch packs are currently executed via the CLI or `/api/audits`, not yet via MCP tools.)*
