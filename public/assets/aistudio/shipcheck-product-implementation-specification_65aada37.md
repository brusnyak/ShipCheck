# **ShipCheck — Product & implementation specification**

**Target:** Google AI Studio + local engineering agent  
**Audience:** Developers, founders, businesses and agencies  
**Business model:** Free tooling + paid deep audits + professional audit services  
**Delivery:** Progressive implementation, shared verification engine.

## **1\. Product vision**

**ShipCheck — Know what is ready. Know what isn't. Know what to fix.**

An independent auditing platform that evaluates software, websites, businesses and automated systems using specialized tools, research, independent reviewers and verifiable evidence.

Unlike generic AI consultants, ShipCheck must distinguish facts from assumptions, expose incomplete assessments and verify whether recommended fixes actually worked.

### **Product principles**

*   Evidence before conclusions.
    
*   Reuse proven tools instead of rebuilding them.
    
*   No fabricated results, scores, customer activity or market evidence.
    
*   Local-first technical verification; optional cloud capabilities.
    
*   One audit engine, multiple specialized audit products.
    

## **2\. Product catalogue**

**Development Audit**

Phase 1

Repository, architecture, security, testing, dependencies, deployment and regressions.

**Website & UX Audit**

Phase 1

Functionality, accessibility, performance, SEO, conversion friction and design quality.

**Business Audit**

Phase 2

Demand, competitors, offer, positioning, pricing, economics and acquisition.

**Automation Audit**

Phase 3

Agent reliability, operational safety, permissions, costs, retries and recovery.

**Complete Launch Audit**

Phase 4

Combined technical, commercial and operational due diligence.

## **3\. Competitive differentiation**

Existing solution

ShipCheck approach

AI Shipcheck

Reuse static analysis; extend into runtime verification

Helio Ship

Reuse workflow patterns; remain agent-independent

Lohani ShipCheck

Adopt independent regression and correctness review

Traditional SEO auditors

Include functional, UX and commercial assessments

AI business consultants

Require sourced evidence and falsifiable recommendations

Our defensible advantage must become the **verification methodology, evidence history, cross-domain assessments and accumulated benchmark data**, not the underlying LLM.

## **4\. System architecture**

### **Technology decisions**

Layer

Implementation

Frontend

Existing React, Vite, TypeScript

Core

Standalone TypeScript package

Local storage

SQLite or structured local files

Hosted persistence

Existing Prisma + PostgreSQL

Authentication

Existing Firebase

Payments

Existing Stripe

Browser

Existing Playwright engine

AI

Provider-independent adapters

Orchestration

Optional Lingonberry Router integration

Do not rewrite in Rust, migrate databases or introduce additional infrastructure without a demonstrated requirement.

## **5\. UX specification**

The following is an illustrative interface concept, not an actual running application.

## **ShipCheck**

WORKSPACE / NEW AUDIT

# **What are we checking?**

Get an independent assessment backed by evidence.

Development

Website

Business

Automation

Complete launch

Business, offer or product

Assessment depth

Quick scan

Free

Standard audit

Detailed checks

Deep audit

Research + reviewers

Preview audit planInteractive UX prototype — no actual ShipCheck backend connected.

### **Required application screens**

Screen

Purpose

Landing

Explain audit products and demonstrate value

New audit

Select target, scope, depth and permissions

Audit execution

Real progress, completed checks, failures and costs

Report

Verdict, evidence, risks, recommendations and coverage

Projects

History, regression tracking and re-auditing

Account

Usage, billing and integrations

Avoid unnecessary charts, fake activity feeds and oversized dashboards. Make the report the primary product.

### **Report design**

ILLUSTRATIVE REPORT / BUSINESS AUDIT

# **Needs validation**

Commercial readiness assessment

# **6/10**

Checks assessed

● 3 passed● 2 risks● 1 blocker● 4 unassessed

**Priority findings**

Blocker

**No demonstrated willingness to pay**

Customer payment evidence is missing.

Risk

**Weak competitive positioning**

Differentiation requires further validation.

Unassessed

**Acquisition cost unknown**

No conversion or acquisition data provided.

**Recommended next action**

Conduct 10 qualified buyer conversations and collect actual purchase commitments.

Example data only. No business assessment was performed.

## **6\. Shared audit schema**

Studio and the local agent must consume the same versioned schema.

```
type AuditDomain =
  | "development"
  | "website"
  | "business"
  | "automation"
  | "launch";

type CheckStatus =
  | "passed"
  | "failed"
  | "unassessed"
  | "not_applicable"
  | "error";

type Verdict =
  | "ready"
  | "needs_work"
  | "blocked"
  | "unverified";

interface Evidence {
  id: string;
  kind: "tool" | "source" | "observation"
      | "user_input" | "inference";
  source: string;
  capturedAt: string;
  artifactHash?: string;
  locator?: string;
  excerpt?: string;
  confidence: "high" | "medium" | "low";
}

interface Finding {
  id: string;
  ruleId: string;
  domain: AuditDomain;
  title: string;
  description: string;
  severity: "critical" | "high"
          | "medium" | "low" | "info";
  confidence: "high" | "medium" | "low";
  blocker: boolean;
  evidenceIds: string[];
  remediation: string;
  verificationCriteria: string[];
}

interface AuditReport {
  schemaVersion: string;
  id: string;
  targetFingerprint: string;
  domains: AuditDomain[];
  policyVersion: string;
  verdict: Verdict;
  checks: {
    id: string;
    required: boolean;
    status: CheckStatus;
    evidenceIds: string[];
  }[];
  findings: Finding[];
  evidence: Evidence[];
  limitations: string[];
  assumptions: string[];
  startedAt: string;
  completedAt?: string;
}
```

### **Verdict enforcement**

Condition

Result

Confirmed blocker

BLOCKED

Mandatory check missing, stale or failed to execute

UNVERIFIED

Mandatory check fails

BLOCKED

Non-blocking risks remain

NEEDS WORK

Required checks pass with valid evidence

READY

`READY` means ready against the specified policy and scope, never universally safe.

Scores are optional summaries. They cannot override blockers or missing evidence.

## **7\. Domain-specific assessment packs**

### **Development**

Reuse AI Shipcheck, Gitleaks, Semgrep, Trivy and native project tooling.

Evaluate security, architecture, dependency risks, authorization, testing, deployment, migrations and runtime behavior.

### **Website**

Reuse the existing browser scanner, Lighthouse and axe-core. Integrate your Design Engine where useful.

Evaluate broken functionality, mobile layouts, accessibility, performance, SEO, usability and conversion friction.

### **Business**

This must be a research-driven assessment, not a keyword checklist.

Category

Required evidence

Demand

Buyer requests, purchases, interviews

Competition

Actual alternatives and pricing

Economics

Costs, margins, customer value

Acquisition

Reachable buyers, channels, conversion evidence

Offer

Value proposition and willingness to pay

Operations

Delivery capacity and ongoing costs

Timing

Dated market signals and urgency

An AI-generated business idea cannot pass commercial validation solely because it sounds plausible.

Support hypotheses, experiments and validation tasks. Reassess when real results become available.

### **Automation**

Evaluate permissions, unattended execution, idempotency, retries, recovery, monitoring, budget limits, kill switches and human approval requirements.

Verify behavior using controlled failure scenarios rather than simply detecting keywords in source files.

### **Complete launch**

Combine domain reports without averaging away critical failures. Identify cross-domain dependencies, such as a functioning checkout attached to an commercially unvalidated offer.

## **8\. Reuse strategy**

Component

Decision

Existing ShipCheck scanner

Retain and improve

Existing SARIF implementation

Reuse

Existing scoring

Refactor into policy-based verdicts

AI Shipcheck

Integrate pinned releases

Helio Ship

Adopt isolated verification patterns

Lohani ShipCheck

Adopt regression review methodology

Design Engine

Optional website audit adapter

Lingonberry Router

Optional agent execution adapter

Verify licenses, preserve required attribution and test integrations before enabling them.

Do not make the core dependent on any particular agent, model provider or proprietary orchestration system.

## **9\. CLI and API contract**

```
shipcheck scan .
shipcheck verify --against main
shipcheck audit website https://example.com
shipcheck audit business ./offer.md
shipcheck audit automation ./workflow.json
shipcheck gate --policy release
shipcheck report --format json
shipcheck recheck <audit-id>
```

Proposed API:

```
POST /api/audits
GET  /api/audits/:id
GET  /api/audits/:id/events
GET  /api/audits/:id/report
POST /api/audits/:id/recheck
POST /api/audits/:id/cancel
GET  /api/audit-packs
```

Static scanning must not execute repository code. Runtime checks require explicit permissions and isolation. Business research requires network access.

Exit codes: `0` policy passed, `1` blocked, `2` usage error, `3` execution error, `4` insufficient evidence.

## **10\. Commercial model**

### **Proposed revenue model**

Illustrative pricing, not validated market rates.

**Free**

Local CLI and basic checks

€0

**Deep audit**

Specialized assessment

€49–99

**Launch audit**

Combined assessment

€199–499

**Professional**

Human-reviewed audit

€750–1,500+

**Monitoring**

Continuous verification

€29–99/mo

**Revenue scenario**

Paid audits per month

20

Average audit price

€199

Monthly gross revenue

# **€3,980**

Excludes acquisition, compute, labor, taxes and payment fees.

Start selling professional audits before completing the entire platform. Use actual engagements to determine which automated audit packs deserve further investment.

## **11\. Implementation phases**

### **Delivery checklist**

0/21

**P0 — Repair existing foundation**

Reproduce and fix CI failures

Correct false READY verdicts

Extract standalone audit core

Remove production demo-data ambiguity

**P1 — Technical MVP**

Ship local CLI with versioned schema

Integrate existing static analysis tools

Connect existing website scanner

Implement unified report UI

Verify real end-to-end execution

**P2 — Business audit**

Implement sourced research adapters

Build demand and competitor assessments

Add evidence-backed commercial reports

Support validation experiments and re-audits

**P3 — Automation audit**

Implement operational safety policies

Add controlled failure testing

Integrate independent agent reviewers

Add regression history

**P4 — Commercial expansion**

Enable combined launch audits

Verify Stripe checkout and entitlements

Add professional and white-label reports

Validate monitoring demand

## **12\. Acceptance criteria**

These are mandatory release gates, not aspirational features.

Test

Required outcome

Missing mandatory evidence

Never returns READY

Critical confirmed defect

Blocks regardless of score

Truncated scan

Explicitly reports incomplete coverage

Scanner unavailable

Reports execution error

Code changed after verification

Invalidates affected evidence

Duplicate findings

Consolidated without losing provenance

Unsupported market claim

Marked unverified

Untrusted repository

No unauthorized code execution

Failed payment

No paid entitlement

Cross-account report access

Denied unless explicitly shared

Failed audit execution

No fabricated successful report

Fresh installation

Documented setup and tests pass

Additionally, benchmark against the competitors using pinned repository revisions, vulnerable and secure fixtures, execution time, false positives and coverage.

## **13\. Studio execution instructions**

The following is the handoff directive accompanying this specification.

# ShipCheck implementation directive

Implement the ShipCheck product according to the accompanying architecture, UX, audit schemas, reuse strategy and acceptance criteria.

**Work incrementally. Do not rebuild the application from scratch.**

1.  Inspect the existing repository, implementation, tests and deployment configuration before modifying anything.
    
2.  Produce a gap analysis mapping existing capabilities to the specification.
    
3.  Preserve working scanner, authentication, billing and reporting functionality.
    
4.  Implement Phase 0 and Phase 1 first. Subsequent audit types must remain explicitly unavailable until their underlying execution engines are functional.
    
5.  Create reusable audit-pack interfaces and a shared, versioned evidence schema.
    
6.  Build a clean, professional, responsive product experience with a unified audit workspace and evidence-first reports.
    
7.  Never generate fabricated scanner findings, market research, progress events, customer activity or successful payment states.
    
8.  Clearly label demonstration fixtures and isolate them from production user data.
    
9.  Do not introduce new dependencies or infrastructure when existing components satisfy the requirement.
    
10.  Run type checking, unit tests, integration tests, production builds and relevant browser tests before claiming completion.
     

**Engineering ownership:** The local engineering agent owns deterministic verification, scanner adapters, execution permissions, security policies and release enforcement. Studio owns the application experience and integration with verified backend contracts.

**Definition of done:** A real user can submit a supported audit, observe genuine execution, receive an evidence-backed report, understand assessment limitations and recheck findings after remediation.

Document unresolved blockers and provide actual verification output. Do not claim production readiness without passing the defined release gates.

## **14\. Final assessment**

The broader product makes more sense than competing directly against established developer scanners. However, a generic platform that audits everything risks becoming excellent at nothing.

The right architecture supports multiple domains; the right execution strategy proves them individually.

**Status**

*   🟢 Grounded in the existing repository and previously inspected competitors.
    
*   🟡 Broader market positioning, pricing, integrations and architecture remain untested.
    
*   No repository modifications or PRs made.
    
*   Proposed decision: retain the ShipCheck name temporarily, pending brand clearance.