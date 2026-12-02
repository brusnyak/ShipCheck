# @brusnyak/shipcheck

Standalone evidence-first CLI for pre-build demand checks, static repo QA, and live Playwright runtime audits — run anywhere via `npx` without installing the ShipCheck web server or database stack.

## Quick Start (`npx`)

```bash
# 1. Static repo security & architecture audit (safe: never executes repo scripts)
npx @brusnyak/shipcheck .

# 2. Full repo audit + native typecheck/test suite
npx @brusnyak/shipcheck . --with-native

# 3. Boot your local app & audit with real Chromium (console, API 5xx, media, Web Vitals)
npx @brusnyak/shipcheck . --live

# 4. Audit a live URL directly
npx @brusnyak/shipcheck https://your-app.com

# 5. Pre-build internet demand check (30d + 12m signals + competitor discovery)
npx @brusnyak/shipcheck audit business --idea "ai invoice reminder" --days 30

# 6. Run the 16-case verification eval suite
npx @brusnyak/shipcheck eval
```
