# ShipCheck — Local Usage, `npx .` Pitfalls & Benchmark Tuning

## 1. CLI Invocation Options (Avoid `npx .` Staleness)

ShipCheck has two ways to run locally:

### Option A — Direct TypeScript (Recommended while iterating & tuning)
Always reflects your latest edits to `scripts/`, `shared/policyBenchmarks.ts`, and `backend/src/scanner/` with zero build step:

```bash
npx tsx scripts/shipcheck-code.ts . --with-native
npx tsx scripts/shipcheck-code.ts . --live --max-pages 3
npx tsx scripts/shipcheck-code.ts eval
npx tsx scripts/shipcheck-code.ts audit business offer.md --allow-local
npx tsx scripts/shipcheck-code.ts audit automation http://127.0.0.1:3000/api/mcp --allow-local
npx tsx scripts/shipcheck-code.ts audit automation . --allow-local
npx tsx scripts/shipcheck-code.ts audit launch . --live --biz offer.md --auto . --allow-local
```

### Option B — Standalone `npx` Package (`packages/shipcheck-cli`) & `npx .`
`npm run build:cli` compiles both `bin/shipcheck.mjs` and the standalone `packages/shipcheck-cli/dist/shipcheck.mjs` (`@brusnyak/shipcheck`, which only requires `cheerio` + `playwright` and runs against any directory outside this repo via `npx`).

> **Note:** Always run `npm run build:cli` after editing TypeScript files before invoking `npx .` or `npx ./packages/shipcheck-cli`.

```bash
npm run build:cli                              # Rebuild bin/shipcheck.mjs + packages/shipcheck-cli/dist/shipcheck.mjs
npx ./packages/shipcheck-cli /path/to/repo     # Run standalone against any external project
npx ./packages/shipcheck-cli idea "ai invoice reminder" --days 30
npx . --fix-prompt                             # Copy-ready fix prompt for coding agents
npx . hook install                             # Install 2s pre-push git hook
npx . --with-native                            # Static + npm run lint + npm test (plus Go/Rust/Python fallbacks)
npx . --live --max-pages 2                     # Static Dev checks + boot local app + Playwright audit
npx . --live --start "npm run dev" --max-pages 2
npx . https://your-app.com                     # Live website runtime audit
npx . tool.sarif                               # External SARIF 2.1.0 ingest
npx . eval                                     # 16-case ground-truth evaluation suite
npx . gate --policy release                    # Verify fresh git/file fingerprint (exit 4 if stale)
```

---

## 2. Domain Packs & Current Implementation Scope

- **Development (`scripts/shipcheck-code.ts`)**: Static secret/sink checks, `.env`/`.env.example`/`.gitignore` parity, `dist/` bundle secret leak scan, client hardcoded `localhost` URLs, unprotected mutating route checks, `--with-native` (`lint`/`typecheck`/`tsc`/`test` plus Python `ruff`/`pytest`, Go `go vet`/`go test`, Rust `cargo check`/`cargo test`), `--live` local app booting + Playwright crawl, external SARIF ingestion, git diff targeting (`verify --against`), and fingerprint-invalidating release gates stored in `.shipcheck/`.
- **Website & UX (`backend/src/scanner/engine.ts`)**: Playwright Chromium primary (auto-discovered via `browserResolver.ts`) + `cheerio` HTTP fallback. HTTP fallback explicitly marks `CONSOLE` and `MOBILE` `unassessed` (`UNVERIFIED`) unless static regex checks trigger concrete findings.
- **Business (`backend/src/scanner/businessEngine.ts` + `marketSignalEngine.ts`)**: Supports `--stage idea` for pre-build validation (live 30d + 12m signals from HN Algolia, GitHub, npm, Reddit, Google Search/News RSS, and Playwright competitor discovery; emits `high` warning if demand or paid precedent is missing), plus launched/prelaunch unit economics, live CRO/GEO checks, and customer/interview proof.
- **Automation (`backend/src/scanner/automationEngine.ts`)**: Audits live HTTP MCP endpoints (`auditMcpEndpoint` via JSON-RPC `initialize` + `tools/list`), inspects agent codebases & `.mcp.json` statically (`auditAgentCodebase`), validates workflow permission allowlists, HITL gates, retry/step/cost ceilings, and kill switches, and optionally runs 3 controlled HTTP failure drills (`--execute-drills`).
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
npm test             # 50 Vitest tests (unit + 16-case eval + API integration)
npm run test:e2e     # 3 Playwright Chromium E2E tests (Website + Business + Automation UI)
```
