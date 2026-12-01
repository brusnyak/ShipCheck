# ShipCheck — Product Direction

**Status:** proposed direction for review  
**Date:** 2026-12-01  
**Primary goal:** build a technically credible portfolio project with a realistic path to a commercial developer/agency product.

## Product thesis

**ShipCheck is a fast, evidence-first preflight system for software and digital launches.**

It helps developers and agencies answer: *what is actually ready, what is broken, what has not been checked, and what must be fixed before release?*

The product should be useful from a terminal first, integrate into CI second, and offer a hosted workspace only where collaboration/history makes it valuable. A dashboard is a presentation layer, not the product.

Do not position ShipCheck as an AI auditor that can certify arbitrary projects or businesses. Deterministic checks produce verdicts. AI may later explain evidence or suggest remediation, but must never invent findings, silently change code, or turn an unassessed check into a pass.

## Audience and sequence

1. **Individual developers** — primary user and first workflow.
2. **Small development agencies** — repeatable client preflight reports, multiple projects, shareable evidence and release gates.
3. **Product/engineering teams** — later, if there is demonstrated demand for team controls and integrations.

Portfolio credibility comes from reliable engineering, transparent limits, reproducible fixtures and a useful CLI—not from having billing, accounts, dashboards or many integrations.

## Product model: one engine, separate assessment packs

Build a shared check contract, evidence model, configuration, reporters and CLI. Keep assessment domains as independent packs with their own applicability and validation.

### Pack A — Repository readiness (developer core)

Static, local-first analysis of a repository:

- exposed secrets and unsafe configuration patterns;
- authentication/authorization and webhook handling;
- database safety and migrations;
- reliability, error handling and timeouts;
- CI, tests, build and typecheck configuration;
- observability and operational basics;
- performance and accessibility patterns;
- AI integration safety/cost controls where relevant.

Constraints:
- Never execute code from the scanned repository.
- No network access by default.
- Every actionable finding must cite file, line and a masked evidence snippet.
- State language/framework coverage and known blind spots.
- A rule must have vulnerable, secure and near-miss fixtures before release.

### Pack B — Deployed-site readiness (ShipCheck's existing advantage)

Audit a deployed preview or production URL using a hardened browser worker:

- HTTP reachability, redirect behaviour and TLS;
- JavaScript console errors and uncaught exceptions;
- failed network requests and broken assets;
- route/page availability and crawl limits;
- responsive layout and horizontal overflow;
- metadata, canonical/robots and Open Graph basics;
- selected accessibility and security-header checks;
- screenshots and before/after regression evidence.

This is not the same as static repository analysis. Keep the execution boundary explicit: untrusted target URLs are scanned in an isolated worker with strict egress controls, timeouts, resource limits and redirect/request validation. A URL pre-check alone is not an SSRF boundary.

### Pack C — Business launch readiness (later, deliberately narrow)

This pack should assess a business's *digital launch surface*, not claim to determine whether the business itself will succeed.

Potential checks, only when evidence is supplied:
- Is the offer understandable from the landing page?
- Is the intended audience/problem/outcome stated?
- Is there a clear next action and working enquiry/booking path?
- Are pricing or qualification expectations explained where relevant?
- Are contact details, trust signals and business identity visible?
- Are privacy, terms, consent and relevant disclosures present?
- Does the page support the intended customer journey on mobile?

Inputs may include a URL plus a short structured brief (audience, offer, desired action, geography, constraints). Each result must cite the exact page text, URL, screenshot, form path or supplied brief field. Missing information is **unassessed**, not a guessed failure.

Do **not** expand this into generic business coaching, market-size predictions, financial viability scores, legal advice, or an AI-generated business plan. Those require different evidence and domain expertise. If eventually validated, keep it as a separate pack and report type.

## What makes ShipCheck distinct

[AI Shipcheck](https://github.com/sinceaihq/ai-shipcheck) is a strong reference implementation for local-first static repository analysis. Its public README/docs describe a Node CLI, deterministic rules, evidence-backed findings, fixtures, baselines, JSON/Markdown/SARIF, GitHub Action integration and explicit limitations. It does not claim to inspect runtime deployment behaviour or business conversion journeys.

ShipCheck should complement—not clone—it:
- repository code/config checks inspired by its evidence discipline;
- live browser/deployment checks from ShipCheck's existing scanner;
- later, a carefully scoped business launch pack;
- one consistent report/check contract across packs.

The reference project declares an MIT licence. Do not copy its source, rules, docs or fixtures wholesale. If a specific implementation is later reused, review its current licence and notices, preserve required attribution, record the source and changes, and add it to a third-party notices file. Prefer independently designed rules and tests.

## Product principles (non-negotiable)

1. **Evidence before verdict.** Every finding points to reproducible evidence.
2. **Unknown is not pass.** Distinguish pass, fail, not-applicable, unassessed and error.
3. **Severity is not confidence.** Report both separately.
4. **Precision over rule count.** A noisy rule is a bug; removing it can be progress.
5. **No fake certainty.** Do not call a score a certification or compare unlike projects.
6. **Fast by default.** One bounded scan, one deterministic report, no account required for local use.
7. **Safe by design.** Never execute scanned code; isolate browser scans and enforce network egress controls.
8. **Stable automation contract.** Version JSON output, preserve exit-code semantics and test CLI behaviour.
9. **Human-readable remediation.** Say what failed, why it matters, where evidence lives and how to fix it.
10. **AI is optional assistance.** It may summarise or explain known evidence, never create the underlying check result.

## Verdict and scoring

Do not lead with a single arbitrary 0–100 score.

The primary verdict should be:
- **NOT READY** — one or more configured blockers failed;
- **READY WITH WARNINGS** — no blockers, but non-blocking findings remain;
- **READY** — configured checks passed;
- **PARTIAL** — important checks were unassessed, scan was truncated, or an adapter failed.

Show counts by severity/category and assessment coverage. A numeric score may be reconsidered only after a public methodology, category applicability, weights, confidence handling and validation corpus exist. Never compare scores across different packs or projects without proven comparability.

## Product surface

### First release
- CLI as the primary interface.
- Human terminal output.
- JSON and Markdown reports.
- Stable exit codes and config file.
- Repository fixtures and a small set of deterministic live-site fixtures.
- GitHub Actions example/integration once CLI contract is stable.

### Later, only when justified
- SARIF upload and PR annotations.
- Baselines for accepted existing findings.
- MCP adapter as a thin wrapper over the same engine.
- Hosted report history and agency workspaces.
- Stripe billing after repeated use proves a paid workflow.
- Business launch readiness pack after developer/site packs are trusted.

## Explicitly out of scope for the first release

- Subscription plans, checkout, customer portal and complex entitlement logic.
- Firebase/Google/GitHub account sign-in for local CLI use.
- Public activity feed, social features or elaborate dashboards.
- Autonomous code fixing or agents changing repositories.
- Generic "AI business consultant" functionality.
- Microservices, plugin marketplace or user-authored arbitrary code rules.
- Claims of security certification, accessibility compliance or business viability.

## Success criteria

A credible v1 means:
- a developer can run a scan locally without creating an account;
- repeated scans of the same fixture produce deterministic results;
- every finding has traceable evidence and a tested remediation;
- vulnerable fixtures trigger expected findings and secure/near-miss fixtures do not;
- unsupported and unassessed cases are visible;
- CLI output and exit codes work in CI;
- a live-site scan cannot reach private/internal infrastructure;
- a demo shows a real before/after change and the resulting report;
- documentation clearly states what ShipCheck cannot assess.

Commercial viability is a hypothesis until developers/agencies repeatedly use it and at least some agree to pay. Do not treat a polished dashboard as validation.
