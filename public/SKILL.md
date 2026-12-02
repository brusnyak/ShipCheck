---
name: shipcheck-prelaunch-qa
description: Audit live URLs, commercial offers, MCP servers/workflows, and complete launches via ShipCheck MCP or run local Development + live booted gates via CLI.
---

# ShipCheck Verification Skill

Use ShipCheck to run non-compensatory pre-launch verification across Website/UX, Business, Automation/MCP, Development, and Complete Launch gates.

## Tools Available

### Option A: Remote & Stdio MCP Tools (Claude Code, Cursor, Windsurf, OMP, Pi, Codex)
Exposed on `/api/mcp` (HTTP JSON-RPC) and `npm run mcp` (`mcp/shipcheck-mcp.ts`):

1. `shipcheck_audit_url` — Audits a public `http://` or `https://` URL across runtime console errors, `4xx`/`5xx` requests, broken assets, media probes, `390×844` mobile overflow, Web Vitals, SEO tags, and security headers.
2. `shipcheck_audit_business` — Evaluates pre-build 30d/12m internet demand (`stage: "idea"`, `ideaQuery`, `lookbackDays`), unit economics (`GM%`, `LTV:CAC`, payback), demand proof, live offer/pricing tiers, GEO discovery (`/llms.txt`, `/robots.txt`, `/sitemap.xml`, JSON-LD), and competitor URLs.
3. `shipcheck_audit_automation` — Audits a live HTTP MCP server (`mcpUrl` via JSON-RPC `initialize` + `tools/list`), workflow permission/budget/kill-switch manifest, and optional controlled failure drills.
4. `shipcheck_compose_launch` — Merges domain reports into a non-compensatory Complete Launch Audit verdict (`ready`, `needs_work`, `blocked`, `unverified`).
5. `shipcheck_compare_reports` — Compares a baseline vs. current scan for resolved/new issues and Web Vitals regressions.
6. `shipcheck_get_report` — Retrieves the full scorecard, `AuditReport` checks/evidence ledger, and findings by `shareSlug` or scan ID.
7. `shipcheck_trigger_deploy_check` — Triggers an automated audit for a tracked project webhook token (`sc_wh_...`).

*(Local source-code `development` repository audits run locally via CLI so untrusted source code never leaves your machine.)*

### Option B: Direct HTTP Fallback (Bash / Pi / OMP without MCP)
```bash
curl -sS -X POST "${SHIPCHECK_URL:-http://127.0.0.1:3000}/api/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shipcheck_audit_url","arguments":{"url":"https://your-preview-url.vercel.app"}}}'
```

### Option C: Local & Standalone `npx` CLI (Development, `--live`, Pre-Build Idea Demand, Launch)

```bash
npx @brusnyak/shipcheck . --with-native
npx tsx scripts/shipcheck-code.ts . --live --with-native --max-pages 3
npx tsx scripts/shipcheck-code.ts audit business --idea "ai invoice reminder" --days 30
npx tsx scripts/shipcheck-code.ts audit business https://your-app.com --stage prelaunch
npx tsx scripts/shipcheck-code.ts audit automation http://127.0.0.1:3000/api/mcp --allow-local
npx tsx scripts/shipcheck-code.ts audit launch . --live --biz offer.md --auto . --allow-local
npx tsx scripts/shipcheck-code.ts eval
```

Exit codes: `0` (ready / allowed needs-work), `1` (blocked), `2` (usage error), `3` (execution error), `4` (unverified / insufficient or stale evidence).

## Workflow
1. Run `shipcheck_audit_url` on the preview URL (or local `--live` / `audit` CLI commands).
2. Inspect `verdict` (`ready`, `needs_work`, `blocked`, `unverified`)—never treat `unverified` or static-only `http` fallback runs without browser checks as ready.
3. Resolve blocking defects, re-run verification (`recheck` or fresh tool call), and include the `/reports/<shareSlug>` link in your PR summary.
