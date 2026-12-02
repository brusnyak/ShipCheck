# @brusnyak/shipcheck

Standalone evidence-first CLI for pre-build demand checks, static repo QA, and live Playwright runtime audits — run anywhere via `npx` without installing the ShipCheck web server or database stack.

## Quick Start (`npx`)

```bash
# 1. Pre-build internet demand + competitor pricing probe (30d + 12m signals)
npx @brusnyak/shipcheck idea "ai invoice reminder" --days 30

# 2. Static repo security & architecture audit (safe: never executes repo scripts)
npx @brusnyak/shipcheck .

# 3. Copy-ready fix prompt for Claude Code / Cursor / Codex
npx @brusnyak/shipcheck . --fix-prompt

# 4. Install a 2s pre-push git hook blocking secret leaks, eval(), & SQLi
npx @brusnyak/shipcheck hook install

# 5. Full repo audit + native typecheck/test suite
npx @brusnyak/shipcheck . --with-native

# 6. Boot your local app & audit with real Chromium (console, API 5xx, media, Web Vitals)
npx @brusnyak/shipcheck . --live

# 7. Audit a live URL directly
npx @brusnyak/shipcheck https://your-app.com

# 8. Run the 16-case verification eval suite
npx @brusnyak/shipcheck eval
```
