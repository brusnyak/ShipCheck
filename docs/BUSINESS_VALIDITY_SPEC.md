# ShipCheck — Business Validity Assessment Specification

**Status:** design proposal; not an approved scoring model  
**Purpose:** define a testable business decision workflow without pretending that software can predict success.

## 1. Assessment question

Given a specific business, offer, target segment, stage and available evidence:

> Is there enough evidence to justify the next increment of time, money and operational commitment—and what is the cheapest next action that could change that decision?

This is narrower and more useful than "Is this a good business?" The system may recommend stop, but must explain the evidence and criteria. It must also be comfortable returning **insufficient evidence**.

## 2. Required context

A valid assessment needs, at minimum:

- business/idea stage and current objective;
- offer/product/service and intended outcome;
- proposed ICP: user, buyer, decision-maker, payer, geography and exclusions;
- problem and current alternatives/workarounds;
- price or intended revenue model;
- acquisition channel and evidence of access to the ICP;
- delivery model, capability and material constraints;
- time/capital available and decision horizon.

Optional but valuable: sales pipeline, customer notes/interviews, invoices, retention/repeat data, web analytics, campaign metrics, conversion funnel, competitor evidence, delivery hours/costs, cash flow and margin data. Ask only for inputs that materially affect the current decision.

## 3. Hypothesis register

Each assumption becomes a falsifiable hypothesis, not a prose paragraph.

Required fields:
- stable hypothesis ID and domain;
- statement with a defined segment and timeframe;
- why it matters if false;
- current confidence and evidence coverage (separate);
- supporting and contradicting evidence references;
- falsification condition;
- next test and predeclared pass/fail/inconclusive thresholds;
- estimated time, cash cost and owner;
- status: untested / testing / supported / contradicted / inconclusive / stale.

Prioritise hypotheses by **uncertainty × consequence × cost of being wrong**, not by which one is easiest or most exciting to discuss.

## 4. Evidence ledger

Every item records:
- source and exact location/link or user-provided reference;
- capture date, relevant event date and freshness;
- customer segment and sample size;
- method (transaction, product usage, interview, survey, analytics, public source, internal estimate);
- observed fact versus reported claim versus inference;
- strength and limitations;
- linked hypotheses;
- contradictory evidence and possible selection bias.

Never fabricate interviews, quotes, customers, prices, conversion rates or market statistics. If the user supplies a statement, label it as user-provided until independently verified. Do not scrape private data or access accounts without permission.

### Evidence interpretation

Evidence strength is contextual, not a universal points system.

- **High behavioural signal:** payment, deposit, renewal, repeated use, retention, completed workflow, measurable conversion or a real procurement commitment.
- **Meaningful behavioural/context signal:** recent specific problem examples, current workaround, existing spend, budget owner, switching costs and buying process.
- **Weak-to-moderate stated signal:** opinions, survey responses, feature requests, stated willingness to pay or interview enthusiasm.
- **Very weak signal:** compliments, hypothetical "would you use this?", likes, waitlist signups without qualification, founder belief, AI simulation.

Do not treat one purchase as proof of a repeatable business. Do not dismiss a long enterprise buying process merely because a deposit is not immediately available. Explain the context.

## 5. Assessment dimensions

Assess only dimensions relevant to the stage and decision.

| Dimension | Core question | Stronger evidence examples |
|---|---|---|
| ICP access | Can we identify and reach the buyer? | Named reachable buyers, channel response, introductions, list quality |
| Problem | Is the problem costly, frequent or urgent? | Recent incidents, workarounds, spend, measurable loss |
| Value | Does the outcome matter enough to change behaviour? | Adoption, switching, measurable result |
| Offer | Is scope, promise, price and risk clear? | Paid pilot, proposal acceptance, purchase |
| Demand | Are qualified buyers taking action? | Payment, procurement, repeated qualified pipeline |
| GTM | Can the segment be reached at acceptable effort/cost? | Channel-to-meeting and meeting-to-sale conversion |
| Economics | Can delivery and acquisition leave viable margin/cash? | Actual costs, hours, pricing, repeat rate, collection timing |
| Delivery | Can the promise be fulfilled reliably? | Pilot outcomes, capacity, quality, support load |
| Founder/constraints | Can this operator execute the next test? | Access, skills, time, capital, partner availability |
| Strategic case | Is this the best use of scarce resources? | Opportunity cost, alternatives, downside and learning value |

Do not force a single aggregate score across unlike businesses or stages. Report applicability and missing data.

## 6. "Fish before factory" decision rule

For an early offer with no demonstrated demand, default to the smallest credible customer-facing test before investing in scale infrastructure.

Examples:
- interview a tightly defined ICP about recent behaviour;
- offer a paid manual pilot before building a full SaaS;
- run targeted outreach with one specific promise and measure qualified replies/meetings;
- deliver manually before automating a workflow;
- test a landing page/CTA with qualified traffic before investing in a brand redesign.

Infrastructure-first may be correct where a minimum capability is necessary for safety, regulation, privacy, security, technical feasibility, procurement or credible delivery. The report must name the constraint, evidence and minimum scope needed—not recommend a speculative platform build.

Evaluate brand-building as an acquisition experiment. Measure qualified reach, trust effect, lead creation, conversion, time and cost; do not use follower counts as a proxy for revenue.

## 7. Decision states

- **CONTINUE:** evidence justifies the next bounded investment; not a claim of overall viability.
- **TEST:** key assumptions remain unresolved; run the specified experiment before building more.
- **PIVOT:** evidence contradicts an important assumption; change ICP, problem, offer, channel, price or delivery model.
- **INVEST IN PREREQUISITE:** a demonstrated technical/operational/legal/safety constraint blocks a fair market test; build only the minimum prerequisite.
- **PAUSE:** external timing, resources or dependencies make a test premature.
- **STOP:** a predeclared kill criterion is met, or the opportunity is dominated by a better use of resources.
- **INSUFFICIENT EVIDENCE:** not enough reliable evidence for a responsible recommendation.

Decision state must include rationale, evidence, uncertainty, downside, next review trigger and owner. A recommendation is advisory; the user owns the decision.

## 8. Experiment card

Each experiment must include:
- hypothesis and target segment;
- what action is being tested;
- test design and control/baseline if applicable;
- sample/recruitment plan and bias risks;
- success, failure and inconclusive thresholds set before running;
- time, cash and operational cost;
- data to collect and privacy/consent requirements;
- decision that follows each possible result.

Prefer experiments that observe real behaviour and commitments. Interviews are for understanding problems and buying context; they do not alone prove willingness to pay.

## 9. Copy and conversion assessment

Copy review requires an explicit ICP, offer, channel and desired action. Evaluate:
- immediate comprehension of who it is for and what changes;
- specificity and credibility of the promised outcome;
- relevance to evidenced customer pains;
- proof, risk, objections and differentiation;
- price/qualification clarity;
- CTA friction and consistency with the channel.

Label this as **qualitative copy assessment** until real conversion data exists. Measured conversion requires denominator, segment, source, timeframe and event definitions. Do not claim copy "converts" from an LLM critique.

## 10. Validation plan for the assessment method

Before shipping a business verdict feature:

1. Build a blind evaluation set of varied cases: pre-revenue solo service, agency, SaaS, local business, marketplace, regulated product, capital-intensive product, established business and intentionally weak/contradictory cases.
2. Have multiple experienced operators independently assess the same evidence without seeing ShipCheck's conclusion.
3. Compare agreement on facts, missing evidence, strongest risk, recommended next experiment and decision state.
4. Test for false confidence: thin evidence must produce insufficient evidence/test, not confident continue/stop.
5. Test for stage bias: do not penalise pre-revenue offers for lacking mature SaaS metrics.
6. Test for "factory bias": challenge infrastructure/branding recommendations when demand is untested, while preserving justified prerequisites.
7. Measure evidence traceability, unsupported-claim rate, reviewer agreement, decision usefulness and time saved.
8. Revise rubric and repeat. Do not tune a numeric score to match reviewers.

Initial acceptance targets are provisional and must be pre-registered before evaluation. Suggested gates: every material conclusion cites evidence; zero fabricated evidence; unsupported conclusions are marked unknown; at least 80% reviewer agreement on the next experiment and evidence classification in a small pilot. Treat this as a pilot threshold, not scientific validation or market proof.

## 11. Boundaries

ShipCheck cannot establish:
- future revenue, profitability or survival with certainty;
- legal, tax, investment or regulated-sector compliance;
- market size from a few interviews;
- willingness to pay from compliments or AI-generated personas;
- product-market fit from a landing page or one sale;
- copy conversion without actual funnel data.

Where specialist judgement is required, mark the assessment out of scope and recommend qualified review.
