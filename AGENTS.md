# ShipCheck — Agent Rules

Read this file and the linked product documents before making changes.

## Product guardrails

- Follow `docs/PRODUCT_DIRECTION.md`, `docs/BUSINESS_VALIDITY_SPEC.md`, `docs/COMPETITIVE_LANDSCAPE.md`, `docs/CLI_ENGINE_STRATEGY.md` and `docs/REFACTOR_ROADMAP.md`.
- ShipCheck is an evidence-first decision and readiness system. It helps users decide what is worth pursuing, what to test next, and whether the product/service/software is ready to deliver.
- Keep three assessment domains distinct: business validity, go-to-market effectiveness, and build/ship readiness. Share evidence and reporting infrastructure, not assumptions or scoring models.
- Default to validating customer/problem/value/demand before building scale infrastructure ("fish before factory"), except where a minimum technical, regulatory, safety, trust or delivery prerequisite is genuinely necessary.
- Never claim to predict success, guarantee revenue, certify a business, or infer market demand from a website or AI-generated analysis.
- Evidence and uncertainty must be visible. Unknown is never a pass.
- AI may help research, classify, summarise and propose experiments. It cannot invent evidence, fabricate customer quotes, mark assumptions as validated, or silently change the decision.
- No numeric overall viability score until a published method is tested against real cases and shown to be calibrated/useful.
- Do not rewrite the CLI in Rust or clone a competitor wholesale without a measured requirement, licence/provenance review and owner approval.
- Prefer specialist-tool adapters for commodity scanning; build original evidence, decision and domain-specific workflow capabilities.
- Record upstream code/rule/data provenance and preserve required notices. Never assume an engine licence covers its rules or datasets.
- Do not expand scope into generic coaching, financial/legal advice, business-plan generation or autonomous business operation.

## Execution and verification

1. Inspect before editing. Map callers, consumers, environment variables, tests and deployment dependencies.
2. Establish baseline before refactor. Record exact commands, versions, exit codes, logs and commit SHA.
3. Do not silently fix baseline failures during baseline capture.
4. Add a failing regression test before fixing a bug. For scanner rules, include vulnerable, secure and near-miss fixtures.
5. Keep changes small and reviewable. Preserve public CLI/API/report contracts deliberately.
6. Run narrow tests, then relevant full suites. Report what was not run and why.
7. Never claim "done", "working", "secure", "validated", "profitable", "deployed" or "configured" without current evidence.
8. Report PASS / FAIL / BLOCKED with evidence. A successful build or self-scan does not prove product validity or end-to-end correctness.
9. Never merge, deploy, delete data, rotate credentials, run destructive migrations or change billing without explicit owner approval.
10. If a secret, external account or permission is unavailable, stop at that boundary and provide exact manual steps. Never ask for secrets in chat.

## Evidence and decision contract

Every assessment item must record:
- stable ID, assessment domain and hypothesis/check;
- status: supported, contradicted, inconclusive, untested, not-applicable, or error;
- evidence source, timestamp, context and provenance;
- evidence strength and confidence separately;
- sample size, segment and relevant limitations where applicable;
- what observation would change the conclusion;
- next experiment or remediation, owner and cost/time estimate.

For business evidence, distinguish observed behaviour (payment, usage, retention, actual past action) from stated intent, compliments, survey answers, founder assumptions and AI inference. Do not treat all evidence as equally strong.

Every technical finding must include a stable rule ID, severity, confidence, status, reproducible evidence location, explanation, remediation and known limitations. Mask secrets in all output.

## Security

- Scanned repository code is untrusted. Never execute, import, evaluate, install or resolve it during static analysis.
- Repository scanning is offline by default; no telemetry or source upload.
- Browser scans are SSRF-sensitive. URL validation alone is insufficient; enforce request/redirect validation and network-level egress restrictions in an isolated worker.
- Bound filesystem traversal, symlinks, file sizes, pages, response sizes, time, concurrency and browser resources.
- Never let client-supplied user IDs determine ownership or authorization.
- Treat webhook delivery as at-least-once; processing must be idempotent and retry-safe.

## Current task discipline

Until Phase 0 is accepted:
- do not implement new product features;
- do not perform a broad rewrite;
- do not replace the database/auth provider;
- do not delete modules based on guesses;
- do not add more scanner rules;
- do not change production infrastructure.

First produce the repository inventory, full baseline, self-scan evaluation, data-flow/security review and a sequenced implementation proposal.
