# ShipCheck — Competitive Landscape and Positioning

**Research snapshot:** 2026-12-01. Directional desk research, not a complete market census or hands-on benchmark. Vendor claims require independent testing.

## Executive decision

Do not build another general-purpose code scanner, SAST platform, website grader or AI startup-score generator. Strong specialist products already exist.

ShipCheck should coordinate and contextualise evidence from specialist tools, add a transparent decision/evidence layer, and connect software readiness to the business promise it must fulfil.

> Specialist tools tell you what they detect. ShipCheck should help explain what the evidence means for the decision in front of you, what remains unknown, and the cheapest useful next action.

This positioning is a hypothesis, not a validated moat. Test with developers first, then agencies and founders.

## Important naming collision

A separate product is publicly operating at https://useshipcheck.dev/ under the exact name **ShipCheck**. Its positioning is software behavioral memory and GitHub pull-request verification: it discovers existing behavior, turns it into Behavior Guards/Contracts, compares base and head, and publishes governed ship verdicts. Its public docs describe a beta with a GitHub App, team workspaces, behavior contracts, runtime comparisons and merge governance.

This is a material brand/search collision. Before public launch, the owner should assess whether the name should change; check domains, package names, GitHub org/repo names and social handles; and obtain qualified trademark advice for intended markets. Avoid copying its distinctive naming, UX, copy or behavior-contract terminology.

This is not a trademark or infringement determination. A repository name does not prove brand availability.

References:
- https://useshipcheck.dev/
- https://useshipcheck.dev/docs
- https://useshipcheck.dev/features
- https://useshipcheck.dev/security

## Developer tooling landscape

| Product | Primary job | Learn from | Gap / opportunity |
|---|---|---|---|
| [AI Shipcheck](https://github.com/sinceaihq/ai-shipcheck) | Local-first JS/TS production-readiness CLI | 63 documented rules across nine categories; vulnerable/secure fixtures; CLI contract; JSON/Markdown/SARIF; GitHub Action; bounded local scans; explicit limitations; public-repo corpus triage | Static lexical analysis; JS/TS focus; no infrastructure/runtime proof or customer/business validation |
| [Bearer CLI](https://github.com/Bearer/bearer) | SAST focused on security, privacy and data flows | AST/data discovery/classification, rules and prioritisation | Security/privacy specialist, not an overall ship-decision workflow. ELv2 licensing matters for hosted/commercial reuse |
| [Semgrep CE](https://semgrep.dev/products/community-edition/) | General pattern-based SAST | Broad language coverage, custom rules and mature ecosystem | Rule engine is not an evidence-to-investment product; check rule-pack licences |
| [Trivy](https://trivy.dev/docs/latest/guide/target/repository/) | Repository, dependency, secret, configuration and licence scanning | Reuses package databases; checks misconfiguration, secrets, licences and SBOMs | Integrate rather than duplicate package vulnerability intelligence |
| [Gitleaks](https://gitleaks.io/) | Secret detection in Git repositories/files | Focused secret detection and GitHub Action | Delegate commodity secret detection unless we prove a better use case |
| [OSV-Scanner](https://google.github.io/osv-scanner/usage/) | Dependency vulnerability matching | Ecosystem extraction matched against OSV vulnerability data | Dependency risk is one evidence source, not a complete ship verdict |
| [Lighthouse CI](https://github.com/GoogleChrome/lighthouse-ci) | Web performance/accessibility/SEO regression | Repeatable CI, historical results, budgets and base-vs-head comparison | Site quality does not establish buyer demand or business viability |
| [OWASP ZAP](https://www.zaproxy.org/docs/automate/automation-framework/) | Dynamic application security testing | Configurable automation against running apps/APIs | Requires explicit target authorisation, isolated execution and strict egress controls |
| [SonarQube](https://www.sonarsource.com/products/sonarqube/) | Code quality and security platform | Mature quality gates and team workflow | Established incumbent; do not compete on generic lint counts |
| [CodeQL](https://codeql.github.com/docs/) | Semantic code analysis/security queries | Query-based analysis with deeper program semantics | Review licensing and GitHub product constraints for target use |

## AI Shipcheck: what is worth learning

Its public README and package metadata declare MIT licensing, Node.js 22+, and one runtime dependency. It describes local-only scanning, no source upload, no execution of scanned code, no telemetry/network calls during scanning, 63 rules across nine categories, JSON/Markdown/SARIF output, a GitHub Action, rule documentation, vulnerable/secure fixtures, confidence separate from severity, bounded scans and secret masking.

The README reports validation against 20 public repositories pinned to commit SHAs and a 51% finding reduction after triage. Treat these as upstream-reported results until independently reproduced.

Its documented limitations matter:
- JavaScript and TypeScript only; other languages may be walked but are not analysed.
- Lexical rather than semantic analysis; no full cross-file reasoning or type-aware taint tracking.
- Framework-specific route/auth gaps are explicitly documented.
- Static scanning cannot see deployed infrastructure or prove runtime behaviour.

**Conclusion:** reuse the quality practices and consider selective MIT-licensed code/rule reuse after provenance review. Do not blindly adopt all rules, its scoring model or its entire product scope. Validate each adopted rule against independent fixtures and our target-stack corpus.

Primary sources:
- https://github.com/sinceaihq/ai-shipcheck
- https://github.com/sinceaihq/ai-shipcheck/blob/main/LICENSE
- https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/LIMITATIONS.md
- https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/ARCHITECTURE.md
- https://github.com/sinceaihq/ai-shipcheck/blob/main/docs/trust.md

## Business validation and go-to-market alternatives

These products solve different slices; many are complements rather than direct competitors.

| Product / method | Primary job | Learn from | Limitation |
|---|---|---|---|
| [Strategyzer](https://www.strategyzer.com/) | Value Proposition / Business Model Canvas and experiments | Explicit desirability, feasibility and viability hypotheses | Framework alone does not create customer evidence |
| [Leanstack](https://leanstack.com/) | Lean Canvas and validation workflow | Structured assumptions and risk-first learning | Workspace does not automatically validate demand |
| [The Mom Test](https://www.momtestbook.com/) | Customer discovery interviews | Questions about recent behaviour, workarounds and spend | Interview method; stated intent is weaker than observed commitment |
| [ValidatorAI](https://validatorai.com/) | Fast AI feedback on startup ideas | Fast initial challenge and idea framing | AI feedback/simulated reactions are not real customer validation |
| [DimeADozen](https://www.dimeadozen.ai/) | One-off market/competitor report | Structured, source-linked desk research | A long report is not proof a buyer will pay |
| [Preuve AI](https://preuve.ai/) | AI market/competitor research and build recommendation | Source-linked research and explicit assumptions | Desk research still requires checking; cannot establish willingness to pay |
| [IdeaBuddy](https://ideabuddy.com/) | Guided business planning and financial modelling | Structured business-plan and financial assumptions | Forecasts depend on input quality |
| [User Intuition](https://www.userintuition.com/) | AI-moderated research with participants | Access to customer conversations | Recruitment, method and actual behaviour need scrutiny |
| [Wynter](https://wynter.com/) | B2B message testing with target-audience panels | Validate positioning/copy with a defined audience | Message resonance is not purchase or retention |
| [Maze](https://maze.co/) | Prototype and usability testing | Test whether people can use a product | Usability does not prove demand or viable economics |

A current 2026 category scan also surfaces IdeaProof, VenturusAI, FounderPal, Buildpad, GoNoGo and other AI research/report tools. This list is a sample, not a complete census. Recheck features and prices before procurement or public comparison.

References:
- https://fonda.co/resources/alternatives/validatorai-alternatives
- https://startupconcept.ai/best-startup-idea-validation-tools
- https://gonogo.team/alternatives
- https://www.strategyzer.com/library/how-to-test-your-idea-start-with-the-most-critical-hypotheses

## Where ShipCheck should sit

Do not pitch one scanner as a replacement for Semgrep, Bearer, Trivy, Lighthouse, ZAP and every business tool. That is not credible and creates a maintenance trap.

Use three bounded assessment packs:
1. **Build/ship:** native checks plus optional specialist adapters for SAST, dependencies, secrets, IaC, tests and deployed-site checks.
2. **Business/offer:** customer/problem/ICP/offer/economics hypotheses with user-supplied evidence; keep sourced desk research distinct from actual customer behaviour.
3. **GTM:** positioning/copy review, channel/funnel definitions and measured conversion evidence.

The shared layer normalises evidence metadata and produces traceable reports. It must not flatten unlike evidence into one score.

### Differentiation hypotheses to test

- Evidence provenance: each conclusion links to source, observation, timestamp, segment and limitations.
- Unknown-aware verdicts: missing data, unsupported frameworks, scan errors and stale evidence remain visible; unknown never passes.
- Decision-specific recommendations: prioritise the next cheapest test or remediation by risk and cost of being wrong.
- Cross-domain traceability: connect the business promise to the minimum technical/operational capability required to fulfil it.
- Local-first trust: source stays local by default; optional external engines and AI are explicit, bounded and disclosed.
- Agency repeatability: reusable client assessments, evidence trails and before/after reports, only after solo developer workflow is proven.

These are hypotheses, not claimed moats.

## Competitive research protocol

For each candidate record exact product/version/date; target user/job; languages/frameworks/targets; analysis method (regex, AST, dataflow, runtime, human evidence); local/network/hosted processing; data sent; output schema and integrations; configuration/suppression/baselines; licences of engine/rules/datasets/dependencies separately; release health/security policy/limitations; install/runtime on representative repos; false positives/negatives on common fixtures.

Do not rank by stars, marketing claims, rule count or a self-scan. Run a controlled benchmark on the same fixtures.

## Commercial and legal cautions

- AI Shipcheck is MIT-licensed. Copying is permitted subject to the MIT conditions, including retaining copyright and permission notices in copies or substantial portions. Record copied files/rules and upstream commit in a provenance ledger.
- Bearer CLI's public repository states Elastic License 2.0. Do not assume it can be embedded in or offered as a hosted commercial service; obtain qualified licence review and any required permission.
- Check every scanner engine, rule repository, data source, fixture and dependency separately. A permissive engine licence does not automatically license every third-party rule pack or dataset.
- Do not copy competitors' branding, documentation, distinctive UX or proprietary data.
- Never market findings as security certification or business-success prediction.
