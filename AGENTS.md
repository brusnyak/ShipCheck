# ShipCheck — Agent Rules

Read this file before changing code, docs, configuration or deployment.

## Product guardrails

- Follow docs/PRODUCT_DIRECTION.md and docs/REFACTOR_ROADMAP.md.
- ShipCheck is an evidence-first preflight tool, CLI-first, developer-first. Agencies are the next audience.
- Keep repository checks, deployed-site checks and future business-launch checks as separate assessment packs sharing a result contract.
- Do not add generic AI consulting, autonomous fixing, billing, account dashboards, social feeds or integrations without an approved roadmap decision.
- AI may explain verified evidence; it must not create findings, fabricate certainty or silently edit scanned projects.
- Do not add a numeric readiness score unless the documented scoring methodology and validation evidence are approved.

## Execution rules

1. Inspect before editing. Map callers, consumers, environment variables, tests and deployment dependencies before changing a module.
2. Establish the baseline first. Run the existing clean-install, typecheck, tests, build and E2E commands. Record exact commands, exit codes and relevant logs.
3. Do not silently fix baseline failures during the baseline task.
4. Make small, reviewable changes. One concern per PR/commit where practical.
5. Add a failing regression test before fixing a bug. For scanner rules, include vulnerable, secure and near-miss fixtures.
6. Run the narrow test first, then the full relevant suite. Report what was not run and why.
7. Preserve public CLI/API/report contracts deliberately. Version breaking JSON or CLI changes.
8. Never say "done", "working", "secure", "deployed" or "configured" without current verification evidence.
9. Report each task as PASS, FAIL or BLOCKED, with commands, results and evidence. A successful build alone does not prove a user journey works.
10. If a required secret, OAuth console, cloud account or external permission is unavailable, stop at the boundary and provide exact manual setup instructions. Never invent credentials or claim configuration.
11. Never run destructive database commands or production migrations without explicit approval, backup/rollback plan and reviewed migration.
12. Never deploy, merge, delete data, rotate credentials or change billing settings without explicit user approval.

## Security rules

- Scanned repository code is untrusted input. Never execute, import, evaluate, install or resolve it during static analysis.
- Repository scanning is offline by default. No telemetry or source upload.
- Mask secrets in terminal output, logs, JSON, Markdown, screenshots and test artifacts.
- Browser scans are an SSRF-sensitive boundary. URL parsing alone is insufficient. Enforce request/redirect validation and network-level egress restrictions in an isolated worker.
- Bound filesystem traversal, symlinks, file sizes, pages, response sizes, time, concurrency and browser resources.
- Never let client-supplied user IDs determine ownership or authorization.
- Treat webhook delivery as at-least-once. Make processing idempotent and retry-safe.

## Evidence contract

Every finding must include:
- stable rule ID and pack;
- severity and confidence as separate fields;
- status and reason;
- evidence location (file/line or URL/selector/response/screenshot/input field);
- concise explanation and remediation;
- applicability and known limitations.

Valid check statuses: pass, fail, not-applicable, unassessed, error. Unknown is never a pass. Partial/truncated scans must be prominent in the report.

## Current task discipline

Until Phase 0 of docs/REFACTOR_ROADMAP.md is accepted:
- do not implement new features;
- do not rewrite the frontend;
- do not replace the database/auth provider;
- do not delete modules based on guesses;
- do not add more scanner rules;
- do not change production infrastructure.

First produce the repository inventory, baseline test report, data-flow/security review and proposed PR sequence.
