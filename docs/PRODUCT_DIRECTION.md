# ShipCheck — Product Direction

**Status:** proposed direction for owner review  
**Date:** 2026-12-01  
**Product goal:** a technically credible portfolio project with a differentiated, testable path to commercial SaaS.

## Product thesis

**ShipCheck is an evidence-first decision and readiness system for deciding what is worth pursuing, what to test next, and whether a product or business is ready to deliver.**

It should help answer three linked questions:

1. **Should this exist?** Is there a real customer, painful problem, valuable offer and credible route to money?
2. **Can it sell?** Are the ICP, positioning, copy, pricing, acquisition channel and conversion path working with real prospects?
3. **Can it deliver?** Are the product, software, operations and infrastructure capable of fulfilling the promise safely and reliably?

The central output is not an AI opinion or a magic score. It is a traceable decision: **continue, run a specific test, change direction, invest in a constraint, pause, or stop**—with evidence, uncertainty and the cost of the next step visible.

The system must be willing to say that an idea has no demonstrated reason to exist, that a proposed business is currently a poor use of time/capital, or that more evidence is needed. It must not pretend it can know the future or prove that a business will make money.

## The "fish before factory" principle

Default sequence for an early, unvalidated offer:

1. Find a narrowly defined customer segment with a costly/recurrent problem.
2. Confirm the problem through recent behaviour, existing workarounds, spend and consequences—not compliments or hypothetical enthusiasm.
3. Form a specific offer with a measurable outcome and credible price.
4. Reach qualified prospects through a plausible channel.
5. Ask for a concrete commitment: paid pilot, deposit, purchase, procurement step or another costly action.
6. Deliver manually or with the smallest viable system; learn from outcomes.
7. Build automation, brand, product infrastructure and scale capacity when evidence shows they are the constraint.

This is a default heuristic, not dogma. Minimum infrastructure may need to precede selling where safety, regulation, security, trust, technical feasibility, procurement or delivery quality genuinely requires it. ShipCheck should state why the exception applies rather than blindly recommending "sell first".

A personal brand is one possible acquisition asset—not a prerequisite. Evaluate it as a channel hypothesis against alternatives using time-to-qualified-conversation, conversion, cost and attributable revenue. Do not confuse followers, impressions or polished assets with demand.

## Three separate assessment domains

They may share a hypothesis/evidence/reporting engine, but each requires its own rules, inputs, validation corpus and limitations.

### Domain A — Business validity

Assess the case for allocating more resources to an idea or business:

- Customer/ICP: who has the problem, who uses, who decides and who pays?
- Problem: frequency, severity, urgency, current workaround, existing spend and cost of inaction.
- Value proposition: specific outcome, measurable value, alternatives and reason to switch.
- Offer: scope, deliverable, promise, price, risk reversal, qualification and time-to-value.
- Demand: reachable buyers, evidence of active search, buying process, budget and actual commitments.
- Economics: price, gross margin, acquisition cost, sales cycle, delivery cost/capacity, repeatability and cash timing—only when supported by data.
- Founder/operating fit: access to customers, capability, credibility, constraints and unfair advantages.
- Strategic choice: continue, narrow ICP, change offer/channel/price, run a bounded test, partner/license, defer, or stop.

The assessment must be stage-aware: idea, pre-revenue service, early sales, repeatable business, or established operation. Do not demand mature SaaS metrics from a pre-revenue solo service; do not accept interview enthusiasm as proof of repeatable demand.

### Domain B — Go-to-market and conversion

Assess whether the intended customer can understand, trust and act on the offer:

- ICP specificity and evidence that the channel reaches that ICP;
- message-to-market fit: problem language, promised outcome, proof and differentiation;
- copy clarity and credibility, including claims and unsupported superlatives;
- offer packaging, pricing and buying friction;
- acquisition funnel: target list, outreach, reply, meeting, proposal, close;
- landing page, CTA, contact/booking path and follow-up;
- measured conversion by segment/channel/cohort where data exists.

AI may critique copy against an explicit ICP and offer brief. It cannot assert that copy converts without observed conversion data. Distinguish qualitative clarity review from measured conversion performance.

### Domain C — Build and ship readiness

Preserve ShipCheck's existing technical strengths:

- repository/code/config readiness;
- deployed-site/runtime behaviour;
- security, privacy, reliability, accessibility and performance checks;
- tests, build, CI, deployment and operational readiness.

A clean code scan does not prove customer demand. A compelling offer does not prove secure delivery. Reports must preserve these boundaries.

## Evidence model — the product's core differentiator

Every material conclusion must be traceable to an evidence item and the hypothesis it supports or contradicts.

Suggested evidence hierarchy (context-dependent, not a universal numeric score):

- **Observed outcomes:** paid orders, deposits, renewals, repeat use, retention, completed workflows, measured conversion and actual customer behaviour.
- **Costly commitments:** signed pilot, procurement step, scheduled implementation, data access, budget allocation or time spent adopting a solution.
- **Specific past behaviour:** recent examples, current workaround, existing vendor/spend, frequency, impact and decision process.
- **Stated preference:** interview opinions, survey responses, requested features or willingness-to-pay statements.
- **Unverified claims:** compliments, hypothetical intent, founder assumptions, competitor anecdotes without sources, and AI-generated inference.

Store provenance, date, segment, sample size, method, source quality, contradictions and limitations. A single paid pilot is stronger than many compliments but does not prove repeatability. A small sample may justify the next experiment, not a market-wide claim.

Unknown, missing, stale, contradictory and inaccessible evidence must remain visible. Never silently turn absence of evidence into evidence of failure—or into a pass.

## Decision output

Avoid a single arbitrary 0–100 business score. Each report should show:

- decision: **continue / test / pivot / invest in prerequisite / pause / stop**;
- what is known, contradicted, assumed and unknown;
- evidence supporting each conclusion and confidence/coverage;
- the riskiest remaining assumption;
- the cheapest credible experiment that could change the decision;
- predeclared success/failure thresholds, time/cost and next action;
- what not to build or spend on yet.

Use "commercial potential not established" rather than "bad business" when evidence is insufficient. Use "stop" only when a stated kill criterion is met or the owner explicitly chooses to stop. Explain when the evidence is too weak to make a decision.

## Product positioning and audience

Initial users: solo developers/founders and small product/service operators who need to make evidence-based build, offer and launch decisions. Developers remain an important entry point because ShipCheck already has a code/site scanner and can demonstrate strong engineering. Small agencies are a natural second audience: they can use technical and GTM assessments with clients. Broader founder/SME workflows should follow validated demand, not be assumed.

The product's differentiation is the connection between **business hypotheses → real-world experiments → evidence-backed decisions → delivery readiness**. Do not compete by generating a longer AI business plan.

## Existing methods and products — learn, don't reinvent

Research reviewed for this direction:

- [NSF I-Corps](https://www.nsf.gov/funding/initiatives/i-corps/about-i-corps) uses customer discovery to assess commercial potential. Its program emphasises learning from prospective customers, not simply writing a plan.
- [NASA I-Corps](https://www.nasa.gov/sbir_sttr/icorps/) describes hypothesis validation across value proposition, customer/problem, demand creation, channel, revenue model, partnerships and resources.
- [Strategyzer — Testing Your Business Model](https://strategyzr.s3.amazonaws.com/assets/resources/testing-your-business-model-a-reference-guide.pdf) distinguishes tests of interest/relevance, willingness/ability to pay and preferences/priorities. It stresses customer actions, not just interviews.
- [The Lean Startup](https://theleanstartup.com/principles?level=1) frames progress as validated learning through Build–Measure–Learn.
- [Y Combinator's user interview guidance](https://www.ycombinator.com/library/4D-yc-s-essential-startup-advice) and [interview guide](https://www.ycombinator.com/interviews) emphasise real customer problems, user behaviour and metrics.
- [The Mom Test](https://www.simonandschuster.net/books/The-Mom-Test/Rob-Fitzpatrick/9798893312560) is a useful reference for avoiding leading questions and false-positive interview data.
- Existing categories include canvases/assumption mapping, customer interview systems, survey/research tools, landing-page and experiment tools, and AI idea scorers. These can help with individual tasks; an AI-generated score/report is not validation. Reuse established methods and integrations where possible rather than recreating every tool.

No framework is universally sufficient. ShipCheck's job is to make the chain from hypothesis to evidence to decision auditable, and to connect it to technical readiness.

## Competitive position and implementation stance

Do not position this as a replacement for every code/security/website/business tool. Build an evidence and decision layer that uses specialist engines where they are better than a bespoke implementation.

- Developer wedge: excellent local-first CLI and CI workflow with trustworthy evidence, coverage and actionable findings.
- Specialist engines: optional, version-pinned adapters for commodity capabilities such as SAST, secrets, dependency intelligence, web performance/accessibility and authorised dynamic testing.
- Original product layer: evidence provenance, uncertainty, cross-run history, risk prioritisation, business hypotheses, customer experiments and the link between a business promise and delivery capability.
- Business/GTM workflows remain separate assessment packs, not generic LLM scores and not extensions of a code scanner's scoring model.

AI Shipcheck is a strong implementation reference. Its MIT licence permits reuse subject to preserving required notices. Selective code/rule reuse may be more rational than reimplementing proven checks, but only after exact commit pinning, provenance review and independent fixture validation. Do not copy the full catalogue blindly.

Keep TypeScript initially. A Rust rewrite is not a product strategy; it is an implementation choice that needs benchmark evidence showing material improvements in cold start, memory, binary distribution or deployment. AI Shipcheck already describes a lightweight Node CLI, so language alone is unlikely to differentiate.

A separate product already uses the exact ShipCheck name at https://useshipcheck.dev/ and occupies adjacent software ship-verification territory. Treat name clearance or renaming as a pre-launch decision. No trademark conclusion is made here.

See [Competitive Landscape](COMPETITIVE_LANDSCAPE.md) and [CLI Engine Strategy](CLI_ENGINE_STRATEGY.md) for the comparison, licence cautions, reuse rules and proposed architecture.

## Product principles

1. Evidence before verdict.
2. Behaviour beats stated intent; context still matters.
3. Unknown is not pass.
4. Confidence, severity, evidence strength and business risk are different dimensions.
5. Every test starts with a falsifiable hypothesis and a predeclared threshold.
6. Precision over breadth; noisy assessments are defects.
7. No fake certainty, success prediction or unvalidated global score.
8. Recommend the cheapest experiment that can change the decision.
9. Separate business, GTM and technical readiness.
10. AI assists analysis; it does not manufacture evidence or decide autonomously.

## First product slice

Do not build the entire platform immediately. The first useful slice should be a structured **Business Decision Brief**:

- capture stage, target ICP, problem, offer, price, channel, resources and objective;
- list assumptions and rank them by uncertainty × consequence;
- attach evidence with provenance and segment context;
- record customer interviews and observable commitments without inventing or over-weighting them;
- generate a test card with hypothesis, audience, method, threshold, cost, duration and owner;
- produce a decision brief with evidence, unknowns, contradictions and next action.

Start with manual evidence entry/import and deterministic templates. AI may help extract and organise evidence, with user review. Do not begin with integrations, autonomous web research or an AI verdict.

## Explicit non-goals

- Guaranteed revenue, business success prediction or automated "is this a good idea?" certainty.
- Generic business coaching, legal/tax/financial advice or full business-plan generation.
- Fake customer interviews, simulated buyer feedback presented as real evidence, or fabricated market statistics.
- Vanity metrics presented as demand.
- A giant all-in-one CRM, analytics, project management or social publishing suite.
- More auth, billing, dashboards or infrastructure before a repeated paid workflow is demonstrated.
- Copying third-party code, rule sets, content or proprietary frameworks wholesale.

## Success criteria

A credible v1 must:
- distinguish facts, claims, assumptions, inferences and unknowns;
- link conclusions to source evidence and the target segment;
- show contradictions and stale/missing evidence;
- propose testable experiments with thresholds set before results;
- produce the same deterministic decision structure from the same structured evidence;
- be reviewed against diverse cases by independent human evaluators;
- avoid claiming that a business is viable or non-viable when evidence is insufficient;
- retain the existing code/site scan capabilities only after their own accuracy and security are verified.

Commercial viability of ShipCheck itself remains unproven until target users repeatedly use it and some pay for it.
