# ShipCheck — Local Usage, `npx .` Pitfalls & Benchmark Tuning

## 1. CLI Invocation Options (Avoid `npx .` Staleness)

ShipCheck has two ways to run locally:

### Option A — Direct TypeScript (Recommended while iterating & tuning)
Always reflects your latest edits to `scripts/`, `shared/policyBenchmarks.ts`, and `backend/src/scanner/` with zero build step:

```bash
npx tsx scripts/shipcheck-code.ts . --with-native
npx tsx scripts/shipcheck-code.ts eval
npx tsx scripts/shipcheck-code.ts audit business offer.md --allow-local
npx tsx scripts/shipcheck-code.ts audit automation workflow.json --execute-drills --allow-local
npx tsx scripts/shipcheck-code.ts audit launch . --web https://your-app.com --biz offer.md --auto workflow.json
```

### Option B — Compiled Binary (`npx .` / `npm link`)
`package.json` maps `"bin": { "shipcheck": "./bin/shipcheck.mjs" }`.

> **Why `npx .` can surprise you:**
> 1. **Stale bundle drift:** `npx .` executes `bin/shipcheck.mjs`, **not** `scripts/shipcheck-code.ts`. Whenever you edit TypeScript source files, you **must** run `npm run build:cli` first or `npx .` will execute old code.
> 2. **CWD lock-in:** `npx .` only resolves inside the ShipCheck root directory. Running `npx .` inside another repo invokes *that* repo's package binary (or errors).
> 3. **Monorepo dependencies:** `bin/shipcheck.mjs` marks npm dependencies external (`--packages=external`), so it still relies on this repo's `node_modules/` (including Express, Prisma, Playwright, Stripe). Long-term, extract `packages/cli` into a dedicated publishable npm package (e.g., `@brusnyak/shipcheck`).

```bash
npm run build:cli                              # Rebuild bin/shipcheck.mjs after TS edits
npx . --with-native                            # Static + npm run lint + npm test
npx . https://your-app.com                     # Live website runtime audit
npx . tool.sarif                               # External SARIF 2.1.0 ingest
npx . eval                                     # 16-case ground-truth evaluation suite
npx . gate --policy release                    # Verify fresh git/file fingerprint (exit 4 if stale)
```

To expose the `shipcheck` command in other folders (still backed by this repo's `bin/shipcheck.mjs`):

```bash
npm install && npm run build:cli && npm link
```

---

## 2. Domain Packs & Current Implementation Scope

- **Development (`scripts/shipcheck-code.ts`)**: Regex-based static secret/sink checks, optional native `npm run lint` / `npm test` (`--with-native`), external SARIF ingestion, git diff targeting (`verify --against`), and fingerprint-invalidating release gates stored in `.shipcheck/`.
- **Website & UX (`backend/src/scanner/engine.ts`)**: Playwright Chromium primary + `cheerio` HTTP fallback. HTTP fallback explicitly marks `CONSOLE` and `MOBILE` `unassessed` (`UNVERIFIED`) unless static regex checks trigger concrete findings.
- **Business (`backend/src/scanner/businessEngine.ts`)**: Evaluates self-reported unit economics against Bessemer/OpenView benchmarks, probes live offer & competitor HTML with `cheerio` (static HTML only—not headless browser), and requires paid customer/commitment + buyer interview proof (`biz/demand-evidence`, `biz/willingness-to-pay`).
- **Automation (`backend/src/scanner/automationEngine.ts`)**: Validates permission allowlists, HITL gates, retry/step/cost ceilings, kill switches, and optionally runs 3 HTTP failure drills (`--execute-drills` against `drillTarget.baseUrl` using `Idempotency-Key`, `simulateDownstreamStatus: 503`, and `/kill-switch`).
- **Complete Launch (`backend/src/scanner/launchEngine.ts`)**: Non-compensatory merger across Development, Website, Business, and Automation reports with cross-domain contradiction checks.

*For known weirdness, synthetic score bridging, and heuristic pitfalls to challenge or replace, see [`ARCHITECTURE_AND_CRITIQUE.md`](./ARCHITECTURE_AND_CRITIQUE.md).*

---

## 3. Tuning Rules & Measuring Impact (`shared/policyBenchmarks.ts` + `eval/evalRunner.ts`)

All numeric thresholds and guardrail policies live in `shared/policyBenchmarks.ts` (mirrored read-only at `GET /api/benchmarks`).

Workflow for tuning rules from real experience:
1. Edit thresholds in `shared/policyBenchmarks.ts`.
2. Add real-world edge-case fixtures to `eval/evalRunner.ts` (today it uses 16 synthetic fixtures—replace/augment with real labeled examples!).
3. Run:
   ```bash
   npx tsx scripts/shipcheck-code.ts eval
   ```
4. If distributing the compiled CLI, rebuild before running `npx .`:
   ```bash
   npm run build:cli && npx . eval
   ```

---

## 4. Verification Commands

```bash
npm run lint         # TypeScript check (tsc --noEmit)
npm run build        # Compiles bin/shipcheck.mjs + Vite frontend bundle
npm test             # 35 Vitest tests (unit + 16-case eval + API integration)
npm run test:e2e     # Playwright Chromium E2E tests (Website + Business UI)
```
