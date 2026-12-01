# ShipCheck — Refactor and Product Roadmap

**Status:** proposed execution sequence  
**Date:** 2026-12-01  
**Rule:** establish truth first. Do not respond to a broad product ambition by layering features onto an unverified architecture.

This roadmap is staged and gated. It is not permission for an agent to build every phase in one pass.

## Phase 0 — Establish the truth (immediate assignment)

**Goal:** determine what currently exists, what works, what is unsafe, and whether the new self-check is meaningful.

- Read AGENTS.md, README, package scripts, scanner modules, tests, routes, data stores, deployment files and all handoff docs.
- Map UI/API/data/scanner/integration/deployment paths and identify duplicate or dead implementations.
- Run clean install, lint, typecheck, unit/integration tests, build and E2E where scripts exist. Record exact commands, versions, exit codes, logs and commit SHA. Do not silently repair baseline failures.
- Run the new repository self-check added in commit `95f9d8862e1bc8bea99cc22324194d4b403e7185` (inspect the actual package script first). Save the complete report.
- Critically evaluate the self-check itself: coverage, false positives, false negatives, file traversal/exclusions, evidence/line accuracy, deterministic output, exit codes, SARIF validity and whether scanning its own implementation causes blind spots. Add independent fixtures; do not treat a clean self-scan as proof of correctness.
- Compare the current implementation against AI Shipcheck, Bearer, Semgrep, Trivy, Gitleaks, OSV-Scanner, Lighthouse CI and OWASP ZAP. Use docs/COMPETITIVE_LANDSCAPE.md and docs/CLI_ENGINE_STRATEGY.md; distinguish direct competitors from specialist complements.
- Inspect AI Shipcheck's MIT licence and exact upstream commit. Produce a file/rule-level reuse proposal with attribution/provenance; do not copy wholesale or rewrite in Rust during Phase 0.
- Assess the exact-name product collision at useshipcheck.dev. Recommend brand clearance/rename options; do not make a trademark conclusion.
- Benchmark candidate scanners on the same pinned fixture corpus and record accuracy, runtime, memory, coverage, output compatibility, privacy and licence constraints.
- Review security/data flow, especially browser SSRF/egress, secrets, auth/ownership, billing/webhook retry, persistence, queue durability and synthetic seed data. Reproduce claims before changing code.
- Produce KEEP / REFACTOR / REMOVE / DEFER / UNKNOWN inventory and a small PR sequence.

**Exit gate:** checked-in baseline and self-check evaluation with evidence, explicit unknowns and proposed sequence. No feature implementation.

## Phase 1 — Simplify architecture and define shared evidence contracts

**Goal:** preserve useful existing capabilities while removing duplication and false certainty.

- Choose a modular-monolith architecture and a single canonical runtime/deployment model based on Phase 0 evidence.
- Define shared hypothesis/evidence/check/result primitives, provenance, timestamps, status, confidence, severity/risk where applicable, coverage and schema version.
- Keep business evidence and technical scanner findings as distinct typed domains; share storage/reporting patterns only where semantics genuinely match.
- Define deterministic CLI/API/report contracts and compatibility strategy using docs/CLI_ENGINE_STRATEGY.md.
- Choose native checks vs external adapters vs unsupported coverage per capability; publish a versioned coverage matrix.
- Keep TypeScript unless Phase 0 benchmarks demonstrate a material user-facing reason for a Rust implementation.
- Remove or defer modules only with usage/dependency evidence and tests.
- No microservices or dashboard rewrite by default.

**Exit gate:** approved architecture decision record, migration plan, contract tests and baseline regressions green.

## Phase 2 — Prove the self-check and technical scanner

**Goal:** make the code/site assessments trustworthy before expanding them.

- Add independent vulnerable, secure and near-miss fixtures for each shipped static rule.
- Test file/line evidence, secret masking, exclusions, symlinks, size limits, deterministic ordering, malformed inputs and exit codes.
- Validate SARIF schema and GitHub code-scanning compatibility.
- Separate scanner implementation from rules so the scanner cannot simply exempt broad classes of its own code.
- For deployed-site scanning, prove SSRF containment at request and network layers; test redirects, subresources, DNS rebinding, IPv4/IPv6 special ranges, timeouts and resource exhaustion.
- Distinguish target defects from scan errors and unassessed checks. Publish framework coverage and limitations.
- Replace unvalidated numeric score as headline with verdict + blockers + warnings + coverage, if compatibility analysis permits.

**Exit gate:** repeatable fixture corpus, independently reviewed precision/recall sample, security tests and documented limits.

## Phase 3 — Build the Business Decision Brief (first business product slice)

**Goal:** turn the business validity specification into a small, testable workflow—not a generic AI consultant.

- Capture business stage, objective, ICP, problem, offer, price, channel, delivery model and resource constraints.
- Maintain a hypothesis register and evidence ledger with provenance and contradictory evidence.
- Separate observed behaviour, costly commitments, reported past behaviour, stated intent, assumptions and AI inference.
- Prioritise risks by uncertainty × consequence × cost of being wrong.
- Generate one experiment card with predeclared thresholds, cost, time and decision consequences.
- Produce a decision brief: continue/test/pivot/invest in prerequisite/pause/stop/insufficient evidence.
- Start with manual input/import and deterministic templates. AI extraction is optional and user-confirmed. No autonomous market verdict or broad web research agent in v1.

**Exit gate:** schema/UX tests, no fabricated evidence, deterministic output, and a blind human-reviewed evaluation set meeting the provisional acceptance criteria in BUSINESS_VALIDITY_SPEC.md.

## Phase 4 — Go-to-market and copy experiments

**Goal:** connect offer and ICP decisions to observed acquisition/conversion behaviour.

- Capture one ICP, offer, channel, copy variant, CTA and intended conversion event.
- Qualitatively assess clarity, specificity, credibility and message/ICP alignment.
- Track outreach funnel stages and landing-page events with denominators, segments and dates.
- Recommend one controlled experiment; define success/failure/inconclusive thresholds before launch.
- Never label copy as high-converting without measured conversion data.
- Treat personal brand, content, paid ads, cold outreach, partnerships and marketplaces as channel hypotheses—not defaults.

**Exit gate:** at least one real pilot workflow with consented data and evidence that users make better next-step decisions.

## Phase 5 — Rebuild a focused developer workflow

**Goal:** retain ShipCheck's strongest technical entry point as a reliable product.

- Extract repository assessment into a local-first CLI; no login or network required by default.
- Reuse proven rule-quality practices and selectively port/adapt MIT-licensed AI Shipcheck rules only with provenance, retained notices and independent fixtures.
- Integrate specialist scanners through optional, pinned adapters where this is cheaper and more reliable than maintaining duplicate rules.
- Keep deployed-site/browser scanning as a separate adapter with strict isolation and bounded resources.
- Provide terminal, JSON and Markdown outputs; stable exit codes and versioned schemas.
- Add GitHub Action/SARIF only after CLI and evidence contracts are stable.
- MCP remains a thin adapter, not a separate implementation.
- Do not add hosted auth, Stripe or complex accounts as prerequisites for local value.

**Exit gate:** clean install/use from a fresh machine, reproducible tests, secure site scan and a compelling before/after demo.

## Phase 6 — Integrate the decision-to-delivery loop

**Goal:** make the three domains useful together without conflating them.

Example journey:
1. User defines an offer and ICP.
2. Business assessment identifies the riskiest assumption.
3. GTM assessment designs/measures an acquisition or conversion test.
4. Evidence updates the business decision.
5. Build/ship assessment checks the smallest product/service system needed to deliver.
6. Actual delivery outcomes feed back into the evidence ledger.

**Exit gate:** end-to-end pilot shows traceability from hypothesis to experiment to outcome to technical/delivery readiness.

## Phase 7 — Hosted product and commercialization

Only after a repeated user workflow and paid demand are demonstrated:
- shared project/workspace and evidence history;
- team/agency collaboration and client-facing reports;
- managed workers and scheduled scans;
- durable queue, Postgres, object storage, monitoring, backups and retention;
- account/auth and billing for an evidenced paid workflow.

Do not use billing, a personal brand, elaborate dashboards or infrastructure as proxies for product-market fit. Commercialize the workflow users repeatedly value and pay for.

## Immediate local-agent ticket

**Do Phase 0 only.** No refactor, new rules or product features.

Deliver:
1. repository map and KEEP / REFACTOR / REMOVE / DEFER / UNKNOWN inventory;
2. exact clean baseline results and logs;
3. output of the new self-check and an independent quality assessment;
4. fixture plan for scanner correctness and false-positive/negative testing;
5. data-flow/security/deployment findings with file/line evidence;
6. comparison with AI Shipcheck's design principles;
7. competitive comparison and a scanner capability matrix (native / adapter / defer / unsupported);
8. selective AI Shipcheck reuse proposal with exact upstream commit, licence notice/provenance plan and independent fixture requirements;
9. TypeScript-vs-Rust benchmark and recommendation (default: keep TypeScript unless measured evidence says otherwise);
10. brand collision/clearance recommendation for useshipcheck.dev;
11. proposed small PR sequence for Phases 1–7.

Every result must be PASS / FAIL / BLOCKED with evidence. Mark unavailable environments, credentials or external settings BLOCKED; do not invent results.
