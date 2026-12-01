# ShipCheck — Product and Engineering Handoff

**Purpose:** owner-approved direction for the next local-agent cycle. This is a plan, not a claim that the product is validated or production-ready.

## Read first

1. [Product direction](PRODUCT_DIRECTION.md)
2. [Business validity specification](BUSINESS_VALIDITY_SPEC.md)
3. [Competitive landscape](COMPETITIVE_LANDSCAPE.md)
4. [CLI and scanner engine strategy](CLI_ENGINE_STRATEGY.md)
5. [Refactor and product roadmap](REFACTOR_ROADMAP.md)
6. [Agent rules](../AGENTS.md)

## Current known baseline

- Repository: https://github.com/brusnyak/ShipCheck
- Main commit at handoff: `95f9d8862e1bc8bea99cc22324194d4b403e7185`.
- A recent commit added a local static repository scan, SARIF output, scoring changes, scanner checks and tests.
- GitHub reported a successful Vercel check for that commit. This does not prove the scanner's correctness, the full test suite, or the product's business validity.
- The self-check's output has not yet been independently reviewed in this handoff. The local agent must run it, capture the result and test it against independent fixtures before treating it as useful.
- Existing architecture includes React/Vite, Express, Playwright/Chromium with Cheerio fallback, Firebase Auth, Prisma/PostgreSQL and a SQLite store, in-process queue, Stripe routes, MCP and GitHub Action integration. Verify all of this against current code before relying on it.
- Do not assume real customers, revenue, repeat usage or market demand. Require verifiable evidence.

## Product decision

ShipCheck should connect three distinct questions:

- **Business validity:** Is there a real customer/problem/offer and enough evidence to justify more investment?
- **Go-to-market effectiveness:** Does the ICP, message, offer, channel and conversion path produce qualified buyer action?
- **Build/ship readiness:** Can the product and delivery system fulfil the promise safely and reliably?

The default early-stage heuristic is fish before factory: test a reachable customer/problem/offer and seek real commitment before building scale infrastructure. Exceptions are valid where a minimum technical, safety, regulatory, security, trust or delivery prerequisite is demonstrated.

The product must not claim to predict success, guarantee revenue, or infer demand from a website, interviews alone or AI-generated personas. Its strongest output is an evidence-linked next decision and cheapest credible experiment.

## Local-agent assignment — Phase 0 only

Before editing implementation:

1. Read the four documents above and the complete README.
2. Inspect current package scripts; run clean install, lint, typecheck, tests, build, E2E and `npm run check:ship` if that exact script exists. Do not assume command names. Record versions, SHA, durations, exit codes and logs.
3. Evaluate the new self-check against independent fixtures. Check false positives/negatives, evidence line accuracy, scanner self-exemptions, exclusions, determinism, output contract, exit codes and SARIF validity.
4. Map routes, modules, dependencies, environment variables, data flow, deployment targets and security boundaries.
5. Reproduce potential SSRF, auth/ownership, billing/webhook, seed-data, persistence and queue risks before proposing fixes.
6. Compare AI Shipcheck, Bearer, Semgrep, Trivy, Gitleaks, OSV-Scanner, Lighthouse CI and OWASP ZAP. Separate direct competitors from tools we should integrate.
7. Inspect AI Shipcheck's MIT licence and prepare a file/rule-level selective reuse proposal. Preserve notices and provenance; add independent fixtures. Do not copy the full tool blindly.
8. Benchmark TypeScript CLI performance before considering Rust. Default recommendation is to keep TypeScript until measured evidence justifies a rewrite.
9. Assess the exact-name collision with https://useshipcheck.dev/ and recommend brand clearance or a rename; do not give a legal conclusion.
10. Deliver the inventory, baseline report, self-check assessment, security review, competitive capability matrix, reuse/licensing proposal, CLI language recommendation and small sequenced PR plan.

**Do not** merge, refactor broadly, add more scanner rules, change production infrastructure, configure live billing/auth, or delete data during Phase 0.

## Acceptance and reporting

Every claim needs evidence. Use PASS / FAIL / BLOCKED and include:
- exact command or test and exit code;
- relevant redacted logs/artifacts;
- files/lines inspected or changed;
- known limitations and untested areas;
- remaining risks and next owner action.

A green deployment status is not a test-suite pass. A successful self-scan is not proof of scanner accuracy. A good-looking business report is not proof of customer demand.

## Competitive and implementation references

- AI Shipcheck source and MIT licence: https://github.com/sinceaihq/ai-shipcheck
- Bearer CLI architecture/licence: https://github.com/Bearer/bearer
- Semgrep CE: https://semgrep.dev/products/community-edition/
- Trivy repository scan: https://trivy.dev/docs/latest/guide/target/repository/
- Gitleaks: https://gitleaks.io/
- OSV-Scanner: https://google.github.io/osv-scanner/usage/
- Lighthouse CI: https://github.com/GoogleChrome/lighthouse-ci
- OWASP ZAP Automation Framework: https://www.zaproxy.org/docs/automate/automation-framework/
- Same-name product collision: https://useshipcheck.dev/

## Research basis

The product design draws on established hypothesis-driven customer discovery and experimentation methods:
- NSF I-Corps: https://www.nsf.gov/funding/initiatives/i-corps/about-i-corps
- NASA I-Corps commercialization hypothesis areas: https://www.nasa.gov/sbir_sttr/icorps/
- Strategyzer business-model testing guide: https://strategyzr.s3.amazonaws.com/assets/resources/testing-your-business-model-a-reference-guide.pdf
- Lean Startup validated learning: https://theleanstartup.com/principles?level=1
- Y Combinator startup/user discovery guidance: https://www.ycombinator.com/library/4D-yc-s-essential-startup-advice
- The Mom Test: https://www.simonandschuster.net/books/The-Mom-Test/Rob-Fitzpatrick/9798893312560

These are inputs to an independently evaluated workflow, not authority to claim that ShipCheck's method is validated.
