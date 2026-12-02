---
name: shipcheck-prelaunch-qa
description: Audit staging/production URLs via ShipCheck MCP, or run local Development, Business, Automation, and Complete Launch gates via CLI.
---

# ShipCheck Verification Skill

Use ShipCheck to catch runtime defects over MCP/HTTP and verify repositories, commercial assumptions, or automation guardrails locally.

## Tools Available

### Option A: Remote Website MCP Tools (Claude Code, Cursor, Windsurf, OMP MCP)
Exposed on `/api/mcp` (HTTP JSON-RPC) and `npm run mcp` (`mcp/shipcheck-mcp.ts`):

1. `shipcheck_audit_url` — Audits a public `http://` or `https://` URL across runtime console errors, `4xx`/`5xx` requests, broken assets, `390×844` mobile overflow, SEO tags, and security headers.
2. `shipcheck_get_report` — Retrieves the full scorecard, `AuditReport` checks/evidence ledger, and findings by `shareSlug`.
3. `shipcheck_trigger_deploy_check` — Triggers an automated audit for a tracked project webhook token (`sc_wh_...`).

*(Development, Business, Automation, and Complete Launch audits are not exposed as MCP tools yet; run them via Option B or `POST /api/audits`.)*

### Option B: Direct HTTP Fallback (Bash / Pi / OMP without MCP)
```bash
curl -sS -X POST "${SHIPCHECK_URL:-http://127.0.0.1:3000}/api/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shipcheck_audit_url","arguments":{"url":"https://your-preview-url.vercel.app"}}}'
```

### Option C: Local CLI (Development, Website, Business, Automation, Complete Launch)
Inside the ShipCheck repository:

```bash
npx tsx scripts/shipcheck-code.ts . --with-native
npx tsx scripts/shipcheck-code.ts audit business offer.md --allow-local
npx tsx scripts/shipcheck-code.ts audit automation workflow.json --execute-drills --allow-local
npx tsx scripts/shipcheck-code.ts audit launch . --web https://your-app.com --biz offer.md --auto workflow.json
npx tsx scripts/shipcheck-code.ts eval
```

Exit codes: `0` (ready / allowed needs-work), `1` (blocked), `2` (usage error), `3` (execution error), `4` (unverified / insufficient or stale evidence).

## Workflow
1. Run `shipcheck_audit_url` on the preview URL (or CLI `audit` locally).
2. Inspect `verdict` (`ready`, `needs_work`, `blocked`, `unverified`)—never treat `unverified` or `http` fallback runs without browser checks as ready.
3. Resolve blocking defects, re-run verification, and include the `/reports/<shareSlug>` link in your PR summary.
