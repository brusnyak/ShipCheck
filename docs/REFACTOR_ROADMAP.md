# ShipCheck — Refactor Roadmap

**Status:** proposed execution plan  
**Date:** 2026-12-01  
**Rule:** do not start feature expansion until the current system has a reproducible baseline and the core safety/correctness risks are understood.

This is a sequence of reviewable phases, not permission for an agent to rewrite the whole repository in one pass.

## Phase 0 — Establish the truth (first task)

**Goal:** discover what exists, what works, what is dead, and what is unsafe.

- Read AGENTS.md, README, deployment files, all scripts, route registrations, tests and environment examples.
- Map every UI route, API endpoint, database model, scanner module, integration and environment variable.
- Identify duplicate implementations, dead code, unused dependencies, stale docs and conflicting deployment paths.
- Run the existing install, typecheck, unit/integration tests, build and E2E tests from a clean checkout.
- Record exact commands, exit codes, durations and failures. Do not fix failures during the initial baseline run.
- Inspect GitHub Actions history and deployment config; distinguish a green build/deploy status from a verified end-to-end user journey.
- Produce a dependency/data-flow diagram and an inventory: KEEP, REFACTOR, REMOVE, DEFER, UNKNOWN.
- Reproduce every claimed security or billing issue with a focused test before changing implementation.

**Exit gate:** a checked-in baseline report with reproducible commands and evidence. No product features added.

## Phase 1 — Define and freeze the core contract

**Goal:** make findings trustworthy before adding checks.

Define shared types for:
- assessment pack and rule ID;
- result status: pass, fail, not-applicable, unassessed, error;
- severity and confidence as separate values;
- evidence (file/line/snippet, URL/selector, response metadata, screenshot reference, or supplied input field);
- explanation, remediation, references and stable fingerprint;
- scan metadata, coverage, truncation and schema version.

Rules must be deterministic and side-effect free. A failed rule execution becomes error/unassessed with a visible reason; it never becomes a pass. Output ordering must be deterministic.

Replace the current severity-only score as the headline with verdict + blockers + warnings + assessment coverage. Preserve legacy report compatibility only if a real consumer needs it; otherwise plan a deliberate schema/version migration.

**Exit gate:** unit tests for status semantics, evidence masking, stable IDs/fingerprints, deterministic output and report schema.

## Phase 2 — Secure and simplify deployed-site scanning

**Goal:** keep ShipCheck's browser-audit differentiator, but make it safe and honest.

- Separate URL validation, request policy, browser execution and reporting.
- Enforce egress restrictions at the worker/container/network layer, not only in application URL parsing.
- Validate every redirect and every browser request/subresource; block loopback, private, link-local, metadata, multicast and reserved ranges for IPv4/IPv6.
- Defend against mixed DNS answers, rebinding, alternate IP forms, IPv4-mapped IPv6 and redirect chains.
- Do not let a scan reach internal services even when the target page runs scripts or loads iframes/XHR.
- Bound pages, depth, time, response bytes, downloads, browser memory, concurrency and total scan duration.
- Capture evidence for each finding; distinguish a browser/navigation failure from a confirmed target defect.
- Add adversarial local test servers for redirects, DNS, subresources, oversized responses and timeouts.
- Persist scan state only if the selected runtime requires it; ensure jobs survive worker restart before claiming reliable hosted scanning.

**Exit gate:** security regression suite passes; adversarial tests demonstrate blocked egress; normal public-site fixtures still scan; resource-limit and worker-restart behaviour is documented.

## Phase 3 — Deliver a real CLI and local-first workflow

**Goal:** make ShipCheck useful without a hosted account.

- Extract the assessment engine from Express/UI code into importable modules.
- Add a CLI entry point with clear commands, help, version, config validation and stable exit codes.
- Local repository scans must not execute target project code or access the network by default.
- Local site scans must call the same hardened browser adapter used by hosted execution.
- Add terminal, JSON and Markdown reporters; add SARIF when the JSON/report model is stable.
- Keep machine-readable stdout clean; diagnostics go to stderr.
- Add config for enabled packs/rules, exclusions, thresholds and resource limits.
- Add baseline support only after finding fingerprints are stable.
- Add package smoke tests from a clean install/packed artifact.

Provisional CLI shape (final naming and flags require a CLI contract review):

    shipcheck repo .
    shipcheck site https://preview.example.com
    shipcheck explain <rule-id>
    shipcheck rules
    shipcheck repo . --format json
    shipcheck site https://preview.example.com --fail-on high

**Exit gate:** clean-machine install works; local scan requires no login/API key; CLI exit codes and output contract have automated tests; fixtures prove both positive and negative detection.

## Phase 4 — Add repository-readiness pack

**Goal:** add static source/config analysis without turning the project into a noisy grep collection.

Start with a narrow, high-confidence set for the stack actually present in this repo and common TypeScript web apps:
- secrets/public environment exposure;
- dangerous command execution and unsafe deserialization/eval;
- missing/weak auth around sensitive routes where the framework can be understood;
- webhook signature verification;
- unsafe database migrations and raw SQL patterns;
- missing test/typecheck/build gates;
- production debug/dev configuration and error handling.

Use a single bounded filesystem walk and a shared project index. Never execute, import, install or resolve scanned project code. No network access during a repository scan. Report unsupported languages/frameworks and dynamic patterns as unassessed.

Every rule requires:
- a vulnerable fixture;
- a secure fixture;
- near-miss and false-positive tests;
- documented applicability and limitations;
- exact file/line evidence;
- references and remediation.

Validate against a small pinned corpus of real public repositories. Record false positives and false negatives. Do not add a rule merely to increase the rule count.

**Exit gate:** every released rule has the full fixture suite; corpus results and known limitations are published; no untriaged false-positive spike.

## Phase 5 — CI and developer integrations

**Goal:** make the same engine easy to adopt.

- GitHub Action invokes the versioned CLI/package locally in the workflow; avoid requiring a ShipCheck-hosted backend for basic checks.
- Support PR summaries and SARIF only after stable report schema.
- MCP is a thin adapter to the same scan/explain functions; no second rule implementation.
- Keep GitHub tokens least-privileged; pin third-party actions and document permissions.
- Add a sample workflow and test it against fixture repositories.

**Exit gate:** demo repository shows pass/fail PR gate, annotations/summary and documented permission scope.

## Phase 6 — Hosted product for developers and agencies

**Goal:** add only the capabilities local CLI cannot provide.

Potential value:
- shared project registry;
- scan history and trend comparison;
- scheduled/remote scans;
- team/agency workspaces and client-facing reports;
- managed workers and retention controls.

Architecture direction:
- frontend remains a thin React/Vite client if it proves useful;
- API coordinates auth, projects, scan jobs and report access;
- isolated worker executes browser scans;
- PostgreSQL is the single hosted source of truth;
- durable job state/queue with retries and idempotency;
- object storage for screenshots/artifacts with retention limits.

Do not retain a production SQLite fallback. Do not make auth, database, Stripe or cloud accounts prerequisites for local CLI use. Choose account auth only when hosted multi-user workflows are implemented; GitHub App installation is likely more relevant to repository integration than Firebase social login.

**Exit gate:** multi-tenant ownership tests, durable queue recovery, privacy/retention policy, backups/restore test, monitoring and a complete hosted smoke test.

## Phase 7 — Business launch readiness pack (after developer core)

**Goal:** extend into business workflows without claiming to measure business success.

Start with one narrow job: review the digital launch journey for a small business or agency client. Inputs: public URL plus a structured brief. Outputs: evidence-backed findings about offer clarity, target audience, primary CTA, contact/booking path, trust, mobile experience and basic legal/disclosure visibility.

Do not infer market demand, revenue potential, unit economics, legal compliance or product-market fit from a website. Those require separately supplied evidence and expert review.

Pilot with a small number of real, consented examples. Measure agreement with human reviewers and false-positive rate before shipping this pack.

**Exit gate:** documented evaluation rubric, representative fixtures, human-reviewed precision, explicit limitations and evidence links for every finding.

## Phase 8 — Commercialization

Only after repeated developer/agency use:
- interview users and observe actual adoption;
- learn whether local CLI, hosted history, agency reports or managed scans are what they would pay for;
- add Stripe only for a proven paid workflow;
- define simple pricing from usage/costs, not arbitrary tiers;
- publish privacy, acceptable-use, retention, support and security policies.

No billing implementation is a v1 blocker while local-first value is unproven.

## First implementation ticket for the local agent

**Do only Phase 0.** Do not refactor or delete code yet.

Deliver:
1. repository map (UI/API/data/scanner/integrations/deploy);
2. KEEP / REFACTOR / REMOVE / DEFER / UNKNOWN inventory;
3. baseline command results with logs and exit codes;
4. security and data-flow findings with exact file/line evidence;
5. dependency and deployment conflicts;
6. proposed small PR sequence for Phase 1 onward.

A task is complete only when its acceptance checks pass and evidence is attached. If an environment variable, secret, OAuth console or cloud account is unavailable, mark the task BLOCKED and provide the exact manual step—never claim it was configured.
