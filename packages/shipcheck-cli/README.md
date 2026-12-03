# lingonberry-check

Evidence-first launch gate for developers and founders: static repo audit, live browser audit,
business offer check and demand probe. No server, database or account needed.

## Quick start

```bash
npx lingonberry-check .                         # static repo audit, never runs repo scripts
npx lingonberry-check . --fix-prompt            # fix prompt for your coding agent
npx lingonberry-check . --with-native           # adds your typecheck and tests
npx lingonberry-check . --live                  # boots your app and audits it in Chromium
npx lingonberry-check https://your-app.com      # audits a live URL
npx lingonberry-check audit business offer.md   # checks offer economics and proof
npx lingonberry-check idea "ai invoice reminder" --days 30
```

Browser checks need Chromium once: `npx playwright install chromium`.

## CI gate

```bash
npx lingonberry-check . --with-native --fail-on critical --no-save
```

Exit codes: `0` passed, `1` blocked, `2` usage error, `3` execution error, `4` unverified or stale.

## Business input

The business audit scores `key: value` lines, not prose:

```text
price: €300
cogs: €60
cac: €200
churn: 3%
paying_customers: 3
interviews: 8
channel: cold email
competitor_urls: https://example.com
```

## Verdicts

`READY`, `NEEDS WORK`, `BLOCKED` or `UNVERIFIED`. A good score never hides a blocker, and a check
that did not run is never reported as passed. Static rules are heuristics, not a full SAST tool.

## Git hook

```bash
npm install -D lingonberry-check
npx lingonberry-check hook install
```
