# lingonberry-check — ShipCheck Verification Gate Skill

A drop-in agent skill for auditing any codebase with `npx`, no install. Until the package is on the npm registry, replace `lingonberry-check` with `./packages/shipcheck-cli` inside this repo.

```bash
npx lingonberry-check /path/to/repo
npx lingonberry-check idea "ai invoice reminder" --days 30
npx lingonberry-check . --fail-on high --min-score 80   # CI gate
npx lingonberry-check . --with-native --no-save         # static + typecheck + tests
npx lingonberry-check . --live --max-pages 2            # + boot app + Playwright crawl
npx lingonberry-check https://your-app.com              # live website audit
npx lingonberry-check eval                              # 16-case ground-truth suite
```

## Purpose

ShipCheck (`lingonberry-check`) is an **evidence-first pre-launch verification gate** that enforces a non-compensatory verdict policy (`READY`, `NEEDS WORK`, `BLOCKED`, `UNVERIFIED`): a passing lint/score never hides a console crash, broken viewport, unauthenticated mutating API, open MCP endpoint, or unvalidated business economics.

## Capabilities

| Command | What it does |
|---|---|
| `scan [dir]` | Static codebase audit (secrets, eval, SQLi, CORS, webhook signatures, sync I/O, unbounded queries, swallowed errors, a11y click handlers, `.env`/`.gitignore` parity, bundle secret leaks) |
| `idea "<topic>"` | Pre-build demand + competitor pricing probe (30d+12m signals) |
| `audit business <offer\|url>` | Unit economics, willingness-to-pay, live CRO/GEO inspection |
| `audit automation <workflow\|mcp-url\|dir>` | MCP guardrails, permission allowlists, failure drills |
| `audit launch <target>` | Non-compensatory cross-domain merge (Dev + Website + Business + Automation) |
| `eval` | 16-case ground-truth verification suite |
| `gate [--policy]` | Verify fingerprint + verdict against saved audit |

## Gate flags (CI-friendly)

| Flag | Effect |
|---|---|
| `--fail-on none\|critical\|warning` | Exit 1 on blockers/critical (critical) or also medium+high (warning) |
| `--min-score <n>` | Exit 1 when report score < n |
| `--config <file>` | JSON config overriding CLI flags |
| `--baseline <file>` | Fail if score regressed below saved baseline |
| `--write-baseline` | Persist score/findings to `.shipcheck/baseline.json` |
| `--no-save` | Skip saving audit to `.shipcheck/` |

Exit codes: `0` pass, `1` threshold/blocker fail, `2` usage error, `3` internal error, `4` stale/incomplete fingerprint.

## Example agent invocation

```bash
# Audit a target repo end-to-end via zero-install npx
npx lingonberry-check /path/to/their-repo \
  --with-native --fail-on high --min-score 80 --no-save
```

## Built artifact

`packages/shipcheck-cli/dist/shipcheck.mjs` — only requires `cheerio` + `playwright`. Regenerate with `npm run build:cli` after any source edit.
