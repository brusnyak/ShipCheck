# ShipCheck — CLI and Scanner Engine Strategy

**Status:** proposed architecture decision for owner review  
**Decision:** do not rewrite the scanner in Rust now. Establish accuracy, coverage, interoperability and runtime baselines first.

## 1. The CLI matters; Rust is not the product

A local-first CLI is valuable because it runs in developer workflows without account creation, becomes a stable interface for CI/GitHub Actions/MCP/editor integrations, keeps source local by default, and makes evidence/report contracts reusable by hosted workflows later.

It is not a differentiator merely because it is written in Rust. AI Shipcheck describes a one-runtime-dependency Node CLI and very fast local scans. A Rust rewrite adds engineering and maintenance cost without proving better accuracy or user value.

**Language decision:** keep TypeScript for the first validated CLI iteration, reusing the existing stack and ecosystem. Reconsider Rust only if measured cold-start, binary distribution, memory, sandboxing or cross-platform requirements cannot be met acceptably in TypeScript.

## 2. Reuse strategy

### A. Reuse AI Shipcheck's engineering practices

- Stable rule IDs, documentation, severity, confidence and explicit limitations.
- Vulnerable, secure and near-miss fixtures for every rule.
- Tests fail if vulnerable fixtures do not trigger or secure fixtures do.
- Independent repository corpus pinned to commit SHA, with triage records and regression tests.
- Explicit unassessed/not-applicable/error states.
- Bounded traversal, clear truncation, secret masking and no execution of scanned code.
- Stable CLI stdout/stderr, output formats, schema version and exit codes.
- Explain command and generated/checked rule documentation.
- GitHub Action with pinned, auditable release artifacts.

The upstream README reports 63 rules, nine categories, 20 public repos in its validation corpus and a 51% finding reduction after triage. Treat those as claims to inspect and reproduce.

### B. Selectively reuse MIT-licensed code/rules

AI Shipcheck declares MIT. A fork or selective code reuse is legally possible if the full MIT conditions are followed, including retaining copyright and permission notices in copies/substantial portions.

Before reuse:
1. Pin exact upstream commit.
2. Inventory each proposed file, rule, fixture, doc and dependency.
3. Record origin/modifications in THIRD_PARTY_NOTICES.md or a provenance manifest.
4. Retain required licence notices.
5. Keep upstream-derived code/rules distinguishable from original work.
6. Re-test every adopted rule against our own vulnerable/secure/near-miss fixtures.
7. Do not imply upstream authors endorse our product.

Do not copy the full catalogue just to inflate rule count. Adopt only checks that map to a user job and that we can maintain.

### C. Integrate specialist tools rather than rebuilding commodity engines

Evaluate thin adapters for Semgrep CE or compatible open engines; Gitleaks; Trivy and/or OSV-Scanner; Lighthouse CI and axe-core; OWASP ZAP.

These are candidates, not a mandatory default bundle. Check exact licences, rule/data terms, release health, network behaviour, privacy, platform support, output schema and install burden before shipping an adapter. Keep optional tools opt-in and version-pinned. Do not silently download or execute third-party scanners.

Bearer is a useful benchmark for AST/data-flow and privacy analysis, but its repository states ELv2. Do not copy/embed Bearer code or rules into a hosted commercial product without qualified licence review and any required permission.

### D. Build only the differentiated layer ourselves

Focus original engineering on:
- assessment contracts and versioned schemas;
- evidence provenance, source quality, timestamp, freshness and contradictions;
- explicit coverage and unassessed/error states;
- finding identity and cross-run history;
- repo/context graph where it materially improves reasoning;
- mapping a business/product promise to required behaviours and delivery controls;
- risk-aware prioritisation and next action;
- business hypothesis/evidence/experiment model;
- clear CLI/report/GitHub interfaces.

A large home-grown SAST rule catalogue is not the moat.

## 3. Proposed architecture

Keep a modular monolith with a stable core and adapters:

CLI / GitHub Action / MCP / hosted API
  -> command interface
  -> assessment orchestrator
  -> versioned evidence/result contracts
  -> native checks + tool adapters + user evidence
  -> normalisation layer
  -> domain-specific packs: build/ship, business, GTM
  -> traceable decision/report

The engine discovers inputs, runs checks/adapters, stores evidence and applies deterministic policy. Rule packs own domain-specific checks. AI is optional for explanation, evidence extraction and hypothesis suggestions; it never fabricates findings or silently changes deterministic status.

Business assessment must not depend on running code scanners. Code scanning must not depend on an LLM. They may share evidence storage/reporting contracts but remain independently runnable.

## 4. CLI contract to aim for

These are design targets, not existing verified commands:

- shipcheck repo . — local repository assessment.
- shipcheck site https://preview.example.com — authorised deployed-site assessment.
- shipcheck business assess ./brief.yaml — business hypothesis/evidence assessment.
- shipcheck gtm assess ./gtm.yaml — positioning/funnel assessment.
- shipcheck explain <rule-or-finding-id> — explain a finding and its evidence.
- shipcheck rules — list rule packs, versions and applicability.
- shipcheck repo . --format json — stable machine-readable output.

Terminal, JSON and Markdown first; SARIF only for compatible technical findings. Do not force business hypotheses into SARIF.

Stable exit codes:
- 0: configured policy satisfied;
- 1: configured blocking threshold not satisfied;
- 2: invalid invocation/configuration;
- 3: internal/engine failure.

A scan with zero findings but zero files, unreadable files, truncated traversal or missing required engines must never look like a successful clean assessment. Scan-incomplete/unsupported coverage must be explicit and policy must be able to fail closed.

## 5. Local-first and security requirements

- Static repository scan must not execute, import, install or resolve scanned project code.
- Offline by default. If an adapter requires network, show exactly what metadata is sent and require explicit opt-in.
- Bound traversal, symlinks, file size, total bytes, time, process count and output size.
- Redact secrets from logs, JSON, SARIF and AI context.
- Run third-party tools with least privilege and no access to ShipCheck secrets.
- Browser/dynamic scans require explicit target authorisation, isolated workers, redirect/request controls and network-level egress restrictions.
- Preserve raw adapter outputs with tool/version/config digest for auditability.
- Adapter errors or unsupported languages never pass.

## 6. When Rust becomes justified

Only consider a Rust rewrite after TypeScript correctness and performance are benchmarked. Measure cold/warm latency on small/medium/large repos, peak memory/CPU, binary size/install friction, OS/architecture support, incremental scan/cache behaviour, parser ecosystem, maintenance cost and contribution velocity.

Proceed only if a user-visible constraint materially improves and migration preserves rule behaviour, evidence IDs, output schemas and tests. Do not use a rewrite as a substitute for scanner accuracy or product-market evidence.

## 7. Build sequence

1. Phase 0: inventory current scanner and run independent benchmark fixtures.
2. Compare AI Shipcheck rules and selected specialist engines on a common pinned corpus.
3. Choose native vs adapter vs not-supported per check; publish coverage matrix.
4. Stabilise evidence/result schema and CLI contract.
5. Port only high-value, well-tested rules with clear licensing/provenance.
6. Add external adapters one at a time behind explicit opt-in and isolated execution.
7. Evaluate binary/performance requirements with real developer workflows.
8. Consider Rust only after measurements and owner approval.

## 8. Acceptance criteria

- No claim of comprehensive security or production readiness.
- Every technical finding has rule ID, location, evidence, severity, confidence, remediation and limitation.
- Every rule has vulnerable, secure and near-miss fixtures.
- Every adapter has pinned version, licence review, invocation contract, timeout, output schema tests and failure state.
- Same input/version/config produces deterministic normalized output.
- Missing coverage and failed scans are visible and cannot become false green.
- Source remains local unless the user explicitly enables a documented external operation.
- CLI install/use is validated on clean macOS, Linux and Windows before claiming cross-platform support.
