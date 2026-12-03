# ShipCheck — Local Usage & Benchmark Tuning

## 1. CLI Invocation Options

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

### Option B — Built standalone package (`packages/shipcheck-cli`, published as `lingonberry-check`)
Run `npm run build:cli` after editing TypeScript, otherwise the bundle is stale.

```bash
npm run build:cli
npx ./packages/shipcheck-cli /path/to/repo
npx ./packages/shipcheck-cli . --fix-prompt
npx ./packages/shipcheck-cli . --live --max-pages 2
npx ./packages/shipcheck-cli eval
npx ./packages/shipcheck-cli gate --policy release
```

Publish (owner only, after `npm login`):

```bash
cd packages/shipcheck-cli && npm publish --access public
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
4. If distributing the compiled CLI, rebuild first:
   ```bash
   npm run build:cli && npx ./packages/shipcheck-cli eval
   ```

---

## 4. Verification Commands

```bash
npm run lint         # TypeScript check (tsc --noEmit)
npm run build        # Compiles bin/shipcheck.mjs + Vite frontend bundle
npm test             # Vitest: unit, 16-case eval, API integration
npm run test:e2e     # Playwright browser tests
```
