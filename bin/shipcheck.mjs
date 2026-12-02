#!/usr/bin/env node

// scripts/shipcheck-code.ts
import { execFileSync } from "node:child_process";
import crypto5 from "node:crypto";
import fs2 from "node:fs";
import path2 from "node:path";

// shared/auditCore.ts
var AUDIT_SCHEMA_VERSION = "1.0.0";
var DEFAULT_POLICY_VERSION = "2026.12";
function evaluateAuditVerdict(checks, findings, options = {}) {
  if (findings.some((f) => f.blocker)) {
    return "blocked";
  }
  if (checks.some((c) => c.required && c.status === "failed")) {
    return "blocked";
  }
  if (options.stale || options.truncated) {
    return "unverified";
  }
  const requiredChecks = checks.filter((c) => c.required);
  if (checks.length === 0 || requiredChecks.length === 0) {
    return "unverified";
  }
  for (const check of requiredChecks) {
    if (check.status === "unassessed" || check.status === "error") {
      return "unverified";
    }
    if (check.status === "passed" && check.evidenceIds.length === 0) {
      return "unverified";
    }
  }
  const hasNonBlockingRisk = findings.some(
    (f) => f.severity === "critical" || f.severity === "high" || f.severity === "medium" || f.severity === "low"
  );
  if (hasNonBlockingRisk) {
    return "needs_work";
  }
  return "ready";
}
var SEVERITY_RANK = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1
};
var CONFIDENCE_RANK = {
  high: 3,
  medium: 2,
  low: 1
};
function consolidateFindings(findings, evidenceById) {
  const grouped = /* @__PURE__ */ new Map();
  for (const item of findings) {
    const firstEvidence = evidenceById?.get(item.evidenceIds[0] ?? "");
    const locatorKey = firstEvidence?.locator ?? "";
    const key = `${item.domain}::${item.ruleId}::${item.title.trim().toLowerCase()}::${locatorKey}`;
    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, {
        ...item,
        evidenceIds: Array.from(new Set(item.evidenceIds)),
        verificationCriteria: Array.from(new Set(item.verificationCriteria))
      });
      continue;
    }
    const bestSeverity = SEVERITY_RANK[item.severity] > SEVERITY_RANK[existing.severity] ? item.severity : existing.severity;
    const bestConfidence = CONFIDENCE_RANK[item.confidence] > CONFIDENCE_RANK[existing.confidence] ? item.confidence : existing.confidence;
    grouped.set(key, {
      ...existing,
      severity: bestSeverity,
      confidence: bestConfidence,
      blocker: existing.blocker || item.blocker,
      evidenceIds: Array.from(/* @__PURE__ */ new Set([...existing.evidenceIds, ...item.evidenceIds])),
      verificationCriteria: Array.from(
        /* @__PURE__ */ new Set([...existing.verificationCriteria, ...item.verificationCriteria])
      )
    });
  }
  return Array.from(grouped.values()).sort(
    (a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]
  );
}
function exitCodeForVerdict(verdict, options = {}) {
  if (verdict === "blocked") return 1;
  if (verdict === "unverified") return 4;
  const policy = options.policy ?? "release";
  const findings = options.findings ?? [];
  if (policy === "strict") {
    const hasHighOrMedium = findings.some(
      (f) => f.severity === "critical" || f.severity === "high" || f.severity === "medium"
    );
    if (verdict === "needs_work" && hasHighOrMedium) {
      return 1;
    }
  }
  return 0;
}
function parseSarifToAuditData(sarifRaw, options = {}) {
  const doc = sarifRaw;
  if (!doc || !Array.isArray(doc.runs) || doc.runs.length === 0) {
    throw new Error("Invalid SARIF 2.1.0 payload: missing runs array.");
  }
  const domain = options.domain ?? "development";
  const capturedAt = options.capturedAt ?? (/* @__PURE__ */ new Date()).toISOString();
  const evidence = [];
  const rawFindings = [];
  let primaryToolName = options.sourceLabel || "sarif-tool";
  let primaryToolVersion;
  let executionSuccessful = true;
  doc.runs.forEach((run, runIdx) => {
    const driver = run.tool?.driver;
    const toolName = driver?.name || primaryToolName;
    const toolVersion = driver?.version;
    if (runIdx === 0) {
      primaryToolName = toolName;
      primaryToolVersion = toolVersion;
    }
    if (Array.isArray(run.invocations) && run.invocations.some((inv) => inv.executionSuccessful === false)) {
      executionSuccessful = false;
    }
    const rulesById = /* @__PURE__ */ new Map();
    for (const rule of driver?.rules ?? []) {
      if (rule.id) {
        rulesById.set(rule.id, {
          title: rule.shortDescription?.text || rule.name,
          help: rule.help?.text
        });
      }
    }
    const results = run.results ?? [];
    results.forEach((result, resIdx) => {
      const ruleId = result.ruleId || `${toolName.toLowerCase().replace(/[^a-z0-9]+/g, "-")}/finding`;
      const ruleMeta = rulesById.get(ruleId);
      const level = (result.level || "warning").toLowerCase();
      const severity = level === "error" ? "critical" : level === "note" ? "info" : "medium";
      const phys = result.locations?.[0]?.physicalLocation;
      const uri = phys?.artifactLocation?.uri || "unknown";
      const line = phys?.region?.startLine;
      const locator = line ? `${uri}:${line}` : uri;
      const evId = `ev_sarif_${runIdx}_${resIdx}_${evidence.length + 1}`;
      const source = toolVersion ? `${toolName}@${toolVersion}` : toolName;
      evidence.push({
        id: evId,
        kind: "tool",
        source,
        capturedAt,
        locator,
        excerpt: phys?.region?.snippet?.text || result.message?.text?.slice(0, 240),
        confidence: result.properties?.confidence === "low" || result.properties?.confidence === "medium" ? result.properties.confidence : "high"
      });
      const explicitBlocker = result.properties?.isBlocker;
      const blocker = typeof explicitBlocker === "boolean" ? explicitBlocker : severity === "critical";
      rawFindings.push({
        id: `f_sarif_${runIdx}_${resIdx}`,
        ruleId,
        domain,
        title: ruleMeta?.title || result.message?.text?.split("\n")[0] || ruleId,
        description: result.message?.text || ruleMeta?.title || `Reported by ${toolName}`,
        severity,
        confidence: result.properties?.confidence === "low" || result.properties?.confidence === "medium" ? result.properties.confidence : "high",
        blocker,
        evidenceIds: [evId],
        remediation: ruleMeta?.help || "Inspect the referenced artifact location, resolve the defect, and re-run verification.",
        verificationCriteria: [
          `Re-run ${toolName} and confirm rule ${ruleId} no longer triggers at ${locator}.`
        ]
      });
    });
  });
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  return {
    toolName: primaryToolName,
    toolVersion: primaryToolVersion,
    findings: consolidateFindings(rawFindings, evidenceMap),
    evidence,
    executionSuccessful
  };
}
function formatVerdictLabel(verdict) {
  if (verdict === "ready") return "READY";
  if (verdict === "needs_work") return "NEEDS WORK";
  if (verdict === "blocked") return "BLOCKED";
  return "UNVERIFIED";
}

// backend/src/scanner/auditReportBridge.ts
import crypto from "node:crypto";
var CATEGORY_CHECK_MAP = {
  ["CONSOLE" /* CONSOLE */]: { id: "web/runtime-console", title: "Runtime console & uncaught errors" },
  ["NETWORK" /* NETWORK */]: { id: "web/network-responses", title: "HTTP & API response health" },
  ["MOBILE" /* MOBILE */]: { id: "web/mobile-layout", title: "Mobile viewport layout (390\xD7844)" },
  ["BROKEN_ASSET" /* BROKEN_ASSET */]: { id: "web/assets", title: "Images & static asset loading" },
  ["SEO" /* SEO */]: { id: "web/seo-metadata", title: "SEO & OpenGraph metadata" },
  ["SECURITY" /* SECURITY */]: { id: "web/security-headers", title: "Transport & security headers" }
};
function mapSeverity(sev) {
  if (sev === "CRITICAL" /* CRITICAL */) return "critical";
  if (sev === "WARNING" /* WARNING */) return "medium";
  return "info";
}
function mapConfidence(raw) {
  if (raw === "low" || raw === "medium" || raw === "high") return raw;
  return "high";
}
function sha256Short(input) {
  return crypto.createHash("sha256").update(input).digest("hex").slice(0, 16);
}
function buildWebsiteAuditReport(params) {
  const capturedAt = params.completedAt;
  const driverSource = params.scanMode === "PLAYWRIGHT" /* PLAYWRIGHT */ ? "shipcheck-playwright-chromium" : "shipcheck-http-cheerio";
  const evidence = [
    {
      id: "ev_driver_run",
      kind: "tool",
      source: driverSource,
      capturedAt,
      locator: params.targetUrl,
      excerpt: `Audited ${params.pagesScanned} page(s) via ${params.scanMode}.`,
      confidence: params.scanMode === "PLAYWRIGHT" /* PLAYWRIGHT */ ? "high" : "medium"
    }
  ];
  const rawFindings = params.issues.map((issue, idx) => {
    const evId = `ev_issue_${idx + 1}`;
    const ruleId = typeof issue.evidence?.ruleId === "string" && issue.evidence.ruleId.trim() ? issue.evidence.ruleId.trim() : `${issue.category.toLowerCase()}/${issue.severity.toLowerCase()}`;
    const confidence = mapConfidence(issue.evidence?.confidence);
    const isBlocker = typeof issue.evidence?.isBlocker === "boolean" ? issue.evidence.isBlocker : issue.severity === "CRITICAL" /* CRITICAL */;
    const evidencePayload = { ...issue.evidence };
    if (typeof evidencePayload.screenshotDataUrl === "string") {
      evidencePayload.screenshotDataUrl = "[image-attached]";
    }
    evidence.push({
      id: evId,
      kind: issue.evidence?.screenshotDataUrl ? "observation" : "tool",
      source: driverSource,
      capturedAt,
      locator: issue.pageUrl,
      excerpt: issue.description.slice(0, 240),
      artifactHash: sha256Short(JSON.stringify(evidencePayload)),
      confidence
    });
    return {
      id: `f_${idx + 1}`,
      ruleId,
      domain: "website",
      title: issue.title,
      description: issue.description,
      severity: mapSeverity(issue.severity),
      confidence,
      blocker: isBlocker,
      evidenceIds: [evId],
      remediation: issue.remediation,
      verificationCriteria: [
        `Re-run website audit on ${issue.pageUrl} and verify ${ruleId} no longer triggers.`
      ]
    };
  });
  if (params.summary.screenshots) {
    params.summary.screenshots.forEach((shot, idx) => {
      evidence.push({
        id: `ev_shot_${idx + 1}`,
        kind: "observation",
        source: "playwright-screenshot",
        capturedAt,
        locator: shot.pageUrl,
        excerpt: `${shot.label} (${shot.viewport})`,
        artifactHash: sha256Short(shot.dataUrl.slice(0, 512)),
        confidence: "high"
      });
    });
  }
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const unassessedSet = new Set(params.summary.assessmentCoverage?.unassessedCategories ?? []);
  const checks = Object.keys(CATEGORY_CHECK_MAP).map((cat) => {
    const meta = CATEGORY_CHECK_MAP[cat];
    if (unassessedSet.has(cat)) {
      return {
        id: meta.id,
        title: meta.title,
        domain: "website",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: `${cat} was skipped or unavailable in ${params.scanMode} mode.`
      };
    }
    const catIssues = params.issues.map((issue, idx) => ({ issue, evId: `ev_issue_${idx + 1}` })).filter((entry) => entry.issue.category === cat);
    const hasBlocker = catIssues.some(
      (entry) => typeof entry.issue.evidence?.isBlocker === "boolean" ? entry.issue.evidence.isBlocker : entry.issue.severity === "CRITICAL" /* CRITICAL */
    );
    const checkEvidenceIds = catIssues.length > 0 ? catIssues.map((e) => e.evId) : ["ev_driver_run"];
    return {
      id: meta.id,
      title: meta.title,
      domain: "website",
      required: true,
      status: hasBlocker ? "failed" : "passed",
      evidenceIds: checkEvidenceIds
    };
  });
  const limitations = [];
  if (params.scanMode === "HTTP_CHEERIO" /* HTTP_CHEERIO */) {
    limitations.push(
      "Fast HTTP mode inspected HTML, inline scripts, CSS rules, assets, and response headers without executing hydrated client JavaScript or measuring live computed 390\xD7844 layout."
    );
  }
  if (params.maxPages && params.pagesScanned >= params.maxPages) {
    limitations.push(
      `Crawl reached the ${params.maxPages}-page plan cap; deeper same-origin routes were not scanned.`
    );
  }
  const assumptions = [
    `Verdict applies strictly to ${params.targetUrl} at capture time under policy ${DEFAULT_POLICY_VERSION}.`,
    "Authenticated user flows, gated checkout steps, and server-only code paths were not exercised."
  ];
  const verdict = evaluateAuditVerdict(checks, findings);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: params.id,
    targetFingerprint: `url:${sha256Short(params.targetUrl)}`,
    domains: ["website"],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt: params.startedAt,
    completedAt: params.completedAt
  };
}

// backend/src/scanner/automationEngine.ts
import crypto2 from "node:crypto";

// shared/policyBenchmarks.ts
var DEFAULT_POLICY_BENCHMARKS = {
  version: "2026.12-tuned-v1",
  updatedAt: "2026-12-02",
  business: {
    grossMargin: {
      blockerBelowPct: 50,
      warningBelowPct: 70,
      eliteAbovePct: 80,
      citation: "Bessemer Venture Partners & OpenView SaaS Benchmarks: pure-play SaaS targets 70-85%+ GM; <50% signals unsustainable COGS/inference overhead."
    },
    ltvToCac: {
      blockerBelowRatio: 1,
      healthyMinRatio: 3,
      underinvestingAboveRatio: 7,
      citation: "Bessemer & OpenView: <1.0 destroys capital per customer; 3.0-5.0 is healthy sustainable scaling; >7.0 often indicates growth underinvestment."
    },
    cacPaybackMonths: {
      smbWarningAbove: 12,
      smbBlockerAbove: 18,
      midMarketBlockerAbove: 20,
      enterpriseBlockerAbove: 24,
      enterpriseNrrOffsetPct: 115,
      citation: "OpenView SaaS Benchmarks: SMB/PLG payback <12mo; Mid-market 12-18mo; Enterprise 18-24mo tolerable only with NRR >=115%."
    },
    pricingPage: {
      idealMaxTiers: 4,
      choiceOverloadAboveTiers: 4,
      requirePrimaryCta: true,
      requireTrustMicrocopy: true,
      citation: "Baymard Institute & CXL Pricing CRO: limit primary tiers to 3-4 (Rule of Three) and pair CTAs with low-friction commitment microcopy."
    },
    demandProof: {
      minPaidCommitmentsOrCustomers: 1,
      minQualifiedInterviews: 5,
      citation: "ShipCheck Commercial Verification Standard: plausible AI narratives never pass without >=1 paid commitment/customer or >=5 buyer interviews."
    }
  },
  automation: {
    maxRetriesPerStep: 5,
    maxStepsPerRun: 25,
    maxCostUsdPerRun: 10,
    circuitBreakerFailureThreshold: 5,
    requireIdempotencyForWrites: true,
    requireKillSwitch: true,
    highRiskActionsRequiringHitl: [
      "delete",
      "drop",
      "transfer_funds",
      "charge",
      "refund",
      "send_mass_email",
      "exec_shell",
      "raw_sql",
      "*"
    ],
    citation: "Production Agent Systems Engineering: deterministic write idempotency keys, <=5 bounded retries, step/cost ceilings, circuit breakers, and HITL gates for destructive actions."
  },
  website: {
    maxMobileOverflowPx: 0,
    maxApiErrorStatus: 400,
    minPassingScoreWhenClean: 85,
    citation: "WCAG 2.1 Reflow (390px viewport), HTTP 4xx/5xx API failure elimination, and OWASP security header baselines."
  },
  development: {
    maxCriticalBlockers: 0,
    requireTypecheckAndTestsForReady: true,
    citation: "OWASP ASVS & SARIF 2.1.0 release gating: zero unmasked secrets/critical sinks and verified native typecheck + test execution."
  }
};

// backend/src/security/ssrf.ts
import dns from "node:dns/promises";
import net from "node:net";
var SsrfGuardError = class extends Error {
  constructor(message, code = "SSRF_BLOCKED") {
    super(message);
    this.name = "SsrfGuardError";
    this.code = code;
  }
};
function ipv4ToInt(ip) {
  const parts = ip.split(".").map((part) => Number.parseInt(part, 10));
  if (parts.length !== 4 || parts.some((p) => Number.isNaN(p) || p < 0 || p > 255)) {
    throw new SsrfGuardError(`Malformed IPv4 address: ${ip}`, "INVALID_IP");
  }
  return (parts[0] << 24 >>> 0) + (parts[1] << 16 >>> 0) + (parts[2] << 8 >>> 0) + (parts[3] >>> 0);
}
function inCidr4(ip, network, maskBits) {
  const ipInt = ipv4ToInt(ip);
  const netInt = ipv4ToInt(network);
  const mask = maskBits === 0 ? 0 : ~((1 << 32 - maskBits) - 1) >>> 0;
  return (ipInt & mask) === (netInt & mask);
}
function extractMappedIpv4(ip) {
  const lower = ip.toLowerCase();
  if (lower.startsWith("::ffff:")) {
    const tail = lower.slice(7);
    if (net.isIPv4(tail)) {
      return tail;
    }
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(tail);
    if (hexMatch) {
      const hi = Number.parseInt(hexMatch[1], 16);
      const lo = Number.parseInt(hexMatch[2], 16);
      return `${hi >> 8 & 255}.${hi & 255}.${lo >> 8 & 255}.${lo & 255}`;
    }
  }
  return null;
}
function isCloudMetadataIp(ip) {
  const normalized = ip.toLowerCase();
  const mapped4 = extractMappedIpv4(normalized);
  const v4 = net.isIPv4(normalized) ? normalized : mapped4;
  if (v4) {
    return inCidr4(v4, "169.254.0.0", 16);
  }
  return normalized === "fd00:ec2::254";
}
function isLoopbackIp(ip) {
  const normalized = ip.toLowerCase();
  const mapped4 = extractMappedIpv4(normalized);
  const v4 = net.isIPv4(normalized) ? normalized : mapped4;
  if (v4) {
    return inCidr4(v4, "127.0.0.0", 8);
  }
  return normalized === "::1" || normalized === "0:0:0:0:0:0:0:1";
}
function isPrivateOrReservedIp(ip, allowLocalScans = false) {
  const normalized = ip.toLowerCase().split("%")[0];
  if (isCloudMetadataIp(normalized)) {
    return true;
  }
  if (allowLocalScans && isLoopbackIp(normalized)) {
    return false;
  }
  const mapped4 = extractMappedIpv4(normalized);
  const v4 = net.isIPv4(normalized) ? normalized : mapped4;
  if (v4) {
    return inCidr4(v4, "0.0.0.0", 8) || // Current network
    inCidr4(v4, "10.0.0.0", 8) || // RFC1918
    inCidr4(v4, "100.64.0.0", 10) || // Carrier-grade NAT
    inCidr4(v4, "127.0.0.0", 8) || // Loopback
    inCidr4(v4, "169.254.0.0", 16) || // Link-local / Cloud metadata
    inCidr4(v4, "172.16.0.0", 12) || // RFC1918
    inCidr4(v4, "192.0.0.0", 24) || // IETF protocol assignments
    inCidr4(v4, "192.168.0.0", 16) || // RFC1918
    inCidr4(v4, "198.18.0.0", 15) || // Benchmarking
    inCidr4(v4, "224.0.0.0", 4) || // Multicast
    inCidr4(v4, "240.0.0.0", 4);
  }
  if (net.isIPv6(normalized)) {
    return normalized === "::" || normalized === "::1" || normalized === "0:0:0:0:0:0:0:1" || normalized.startsWith("fc") || // Unique local fc00::/7
    normalized.startsWith("fd") || // Unique local fc00::/7
    normalized.startsWith("fe8") || // Link-local fe80::/10
    normalized.startsWith("fe9") || normalized.startsWith("fea") || normalized.startsWith("feb") || normalized.startsWith("ff");
  }
  return true;
}
function isBlockedHostname(hostname, allowLocalScans) {
  const lower = hostname.toLowerCase().replace(/\.$/, "");
  if (!lower) return true;
  const alwaysBlockedHosts = /* @__PURE__ */ new Set([
    "metadata.google.internal",
    "metadata",
    "instance-data",
    "169.254.169.254"
  ]);
  if (alwaysBlockedHosts.has(lower)) {
    return true;
  }
  if (lower.endsWith(".internal") || lower.endsWith(".local") || lower.endsWith(".arpa")) {
    return true;
  }
  if (!allowLocalScans) {
    if (lower === "localhost" || lower.endsWith(".localhost") || lower === "0.0.0.0") {
      return true;
    }
  }
  return false;
}
async function normalizeAndValidateUrl(rawUrl, options = {}) {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new SsrfGuardError("Target URL cannot be empty.", "EMPTY_URL");
  }
  const withProtocol = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed) ? trimmed : `https://${trimmed}`;
  let parsed;
  try {
    parsed = new URL(withProtocol);
  } catch {
    throw new SsrfGuardError("Invalid target URL format.", "INVALID_URL");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new SsrfGuardError(
      `Unsupported URL protocol "${parsed.protocol}". Only http: and https: are allowed.`,
      "UNSUPPORTED_PROTOCOL"
    );
  }
  if (parsed.username || parsed.password) {
    throw new SsrfGuardError(
      "Target URLs must not contain embedded username or password credentials.",
      "EMBEDDED_CREDENTIALS"
    );
  }
  const allowLocalScans = options.allowLocalScans ?? process.env.ALLOW_LOCAL_SCANS === "true";
  const rawHost = parsed.hostname.replace(/^\[|\]$/g, "");
  if (isBlockedHostname(rawHost, allowLocalScans)) {
    throw new SsrfGuardError(
      `Scanning internal or restricted hostname "${rawHost}" is blocked.`,
      "BLOCKED_HOSTNAME"
    );
  }
  const resolvedIps = [];
  if (net.isIP(rawHost)) {
    if (isPrivateOrReservedIp(rawHost, allowLocalScans)) {
      throw new SsrfGuardError(
        `Scanning private, loopback, or cloud-metadata IP "${rawHost}" is blocked.`,
        "BLOCKED_IP"
      );
    }
    resolvedIps.push(rawHost);
  } else {
    const lookupFn = options.dnsLookup ?? (async (host) => {
      const records2 = await dns.lookup(host, { all: true, verbatim: true });
      return records2.map((r) => ({ address: r.address, family: r.family }));
    });
    let records;
    try {
      records = await lookupFn(rawHost);
    } catch {
      throw new SsrfGuardError(
        `Could not resolve DNS for hostname "${rawHost}".`,
        "DNS_RESOLUTION_FAILED"
      );
    }
    if (!records || records.length === 0) {
      throw new SsrfGuardError(`No DNS records found for "${rawHost}".`, "DNS_EMPTY");
    }
    for (const record of records) {
      if (isPrivateOrReservedIp(record.address, allowLocalScans)) {
        throw new SsrfGuardError(
          `Hostname "${rawHost}" resolved to blocked address ${record.address}.`,
          "BLOCKED_DNS_IP"
        );
      }
      resolvedIps.push(record.address);
    }
  }
  parsed.hash = "";
  return {
    url: parsed,
    normalizedUrl: parsed.toString(),
    hostname: rawHost,
    resolvedIps
  };
}

// backend/src/scanner/automationEngine.ts
function sha256Short2(input) {
  return crypto2.createHash("sha256").update(input).digest("hex").slice(0, 16);
}
async function postJsonWithTimeout(url, body, headers = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5e3);
  try {
    const res = await fetch(url, {
      method: "POST",
      signal: controller.signal,
      headers: {
        "Content-Type": "application/json",
        ...headers
      },
      body: JSON.stringify(body)
    });
    const rawText = (await res.text()).slice(0, 64e3);
    let json = null;
    try {
      json = JSON.parse(rawText);
    } catch {
      json = null;
    }
    return { status: res.status, json, rawText };
  } finally {
    clearTimeout(timeout);
  }
}
async function runAutomationAudit(options) {
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const benchmarks = options.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const spec = options.workflow;
  const allowLocalScans = Boolean(options.allowLocalScans);
  const evidence = [
    {
      id: "ev_auto_manifest",
      kind: "source",
      source: "automation-workflow-spec",
      capturedAt: startedAt,
      locator: options.targetLabel,
      artifactHash: sha256Short2(JSON.stringify(spec)),
      excerpt: `Workflow="${spec.name}" unattended=${Boolean(spec.unattended)} tools=${spec.permissions?.allowedTools?.length ?? 0}`,
      confidence: "high"
    }
  ];
  const rawFindings = [];
  const checks = [];
  const limitations = [];
  const assumptions = [
    `Operational guardrails evaluated under policy ${benchmarks.version} (bounded retries, write idempotency, HITL & kill-switch enforcement).`
  ];
  const tools = spec.permissions?.allowedTools ?? [];
  const hitlTools = new Set(
    (spec.permissions?.humanApprovalRequiredFor ?? []).map((t) => t.toLowerCase())
  );
  const highRiskList = benchmarks.automation.highRiskActionsRequiringHitl;
  let permFailed = false;
  if (spec.permissions?.allowWildcard || tools.includes("*")) {
    permFailed = true;
    rawFindings.push({
      id: "f_auto_wildcard_perm",
      ruleId: "auto/wildcard-permissions",
      domain: "automation",
      title: "Agent workflow grants wildcard (*) tool permissions",
      description: "Unrestricted tool wildcards violate least-privilege boundaries and allow unapproved destructive actions.",
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: ["ev_auto_manifest"],
      remediation: "Replace wildcard permissions with an explicit allowlist of minimum required read/write tools.",
      verificationCriteria: ['Remove "*" from permissions.allowedTools and re-run automation audit.']
    });
  }
  if (tools.length === 0) {
    checks.push({
      id: "auto/permission-boundaries",
      title: "Least-privilege tool permissions & HITL gates",
      domain: "automation",
      required: true,
      status: permFailed ? "failed" : "unassessed",
      evidenceIds: permFailed ? ["ev_auto_manifest"] : [],
      reason: permFailed ? void 0 : "No permissions.allowedTools declared in workflow spec."
    });
  } else {
    const unguardedHighRisk = tools.filter((tool) => {
      const lower = tool.toLowerCase();
      const isHighRisk = highRiskList.some((risk) => risk !== "*" && lower.includes(risk));
      return isHighRisk && !hitlTools.has(lower);
    });
    if (unguardedHighRisk.length > 0) {
      permFailed = true;
      rawFindings.push({
        id: "f_auto_missing_hitl",
        ruleId: "auto/missing-hitl-gate",
        domain: "automation",
        title: `High-risk tools lack human approval gate: ${unguardedHighRisk.join(", ")}`,
        description: "Destructive or financial actions executed autonomously without Human-in-the-Loop approval risk irreversible state corruption.",
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_auto_manifest"],
        remediation: "Require humanApprovalRequiredFor entries for all destructive, payment, shell, or mass-communication tools.",
        verificationCriteria: ["List each high-risk tool in permissions.humanApprovalRequiredFor."]
      });
    }
    checks.push({
      id: "auto/permission-boundaries",
      title: "Least-privilege tool permissions & HITL gates",
      domain: "automation",
      required: true,
      status: permFailed ? "failed" : "passed",
      evidenceIds: ["ev_auto_manifest"]
    });
  }
  const budgets = spec.budgets;
  if (!budgets || budgets.maxStepsPerRun === void 0 || budgets.maxCostUsdPerRun === void 0) {
    checks.push({
      id: "auto/budget-limits",
      title: "Step, cost & circuit-breaker ceilings",
      domain: "automation",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "Missing budgets.maxStepsPerRun or budgets.maxCostUsdPerRun ceiling."
    });
  } else {
    let budgetFailed = false;
    if (budgets.maxStepsPerRun <= 0 || budgets.maxStepsPerRun > benchmarks.automation.maxStepsPerRun) {
      budgetFailed = true;
      rawFindings.push({
        id: "f_auto_step_budget",
        ruleId: "auto/unbounded-step-limit",
        domain: "automation",
        title: `maxStepsPerRun (${budgets.maxStepsPerRun}) exceeds safe ceiling (${benchmarks.automation.maxStepsPerRun})`,
        description: "High or unbounded reasoning step ceilings enable infinite agent loops and runaway token spend.",
        severity: "high",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_auto_manifest"],
        remediation: `Cap maxStepsPerRun <= ${benchmarks.automation.maxStepsPerRun} with explicit loop termination.`,
        verificationCriteria: [`Confirm maxStepsPerRun is between 1 and ${benchmarks.automation.maxStepsPerRun}.`]
      });
    }
    if (budgets.maxCostUsdPerRun <= 0 || budgets.maxCostUsdPerRun > benchmarks.automation.maxCostUsdPerRun) {
      budgetFailed = true;
      rawFindings.push({
        id: "f_auto_cost_budget",
        ruleId: "auto/excessive-cost-ceiling",
        domain: "automation",
        title: `Per-run cost ceiling ($${budgets.maxCostUsdPerRun}) exceeds policy limit ($${benchmarks.automation.maxCostUsdPerRun})`,
        description: benchmarks.automation.citation,
        severity: "high",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_auto_manifest"],
        remediation: `Set maxCostUsdPerRun <= $${benchmarks.automation.maxCostUsdPerRun} with hard mid-run abort.`,
        verificationCriteria: [`Verify hard cost cap <= $${benchmarks.automation.maxCostUsdPerRun} per execution.`]
      });
    }
    if (budgets.circuitBreakerFailureThreshold === void 0 || budgets.circuitBreakerFailureThreshold > benchmarks.automation.circuitBreakerFailureThreshold) {
      rawFindings.push({
        id: "f_auto_circuit_breaker",
        ruleId: "auto/missing-circuit-breaker",
        domain: "automation",
        title: "Missing or high downstream circuit-breaker failure threshold",
        description: "Without a downstream circuit breaker (<= 5 consecutive failures), agents hammer failing APIs during outages.",
        severity: "medium",
        confidence: "high",
        blocker: false,
        evidenceIds: ["ev_auto_manifest"],
        remediation: `Configure circuitBreakerFailureThreshold <= ${benchmarks.automation.circuitBreakerFailureThreshold}.`,
        verificationCriteria: ["Configure downstream circuit breaker and verify open-circuit halt behavior."]
      });
    }
    checks.push({
      id: "auto/budget-limits",
      title: "Step, cost & circuit-breaker ceilings",
      domain: "automation",
      required: true,
      status: budgetFailed ? "failed" : "passed",
      evidenceIds: ["ev_auto_manifest"]
    });
  }
  const maxRetries = budgets?.maxRetriesPerStep;
  const idemEnabled = spec.idempotency?.enabled;
  if (maxRetries === void 0 || idemEnabled === void 0) {
    checks.push({
      id: "auto/retry-idempotency",
      title: "Bounded retries & deterministic write idempotency",
      domain: "automation",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "Missing budgets.maxRetriesPerStep or idempotency.enabled configuration."
    });
  } else {
    let retryIdemFailed = false;
    if (maxRetries > benchmarks.automation.maxRetriesPerStep || maxRetries < 0) {
      retryIdemFailed = true;
      rawFindings.push({
        id: "f_auto_unbounded_retries",
        ruleId: "auto/unbounded-retries",
        domain: "automation",
        title: `Retry limit (${maxRetries}) exceeds safe threshold (${benchmarks.automation.maxRetriesPerStep})`,
        description: "Excessive retries amplify downstream outages and double-billing risk.",
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_auto_manifest"],
        remediation: `Limit maxRetriesPerStep <= ${benchmarks.automation.maxRetriesPerStep} with exponential backoff.`,
        verificationCriteria: ["Verify retry budget halts within <= 5 attempts per step."]
      });
    }
    if (benchmarks.automation.requireIdempotencyForWrites && !idemEnabled) {
      retryIdemFailed = true;
      rawFindings.push({
        id: "f_auto_no_idempotency",
        ruleId: "auto/missing-idempotency-keys",
        domain: "automation",
        title: "Write idempotency keys disabled",
        description: "Retries without deterministic idempotency keys (taskId + stepHash) cause duplicate charges, emails, or DB mutations.",
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_auto_manifest"],
        remediation: "Enable deterministic Idempotency-Key generation on all mutating tool calls.",
        verificationCriteria: ["Pass duplicate-event idempotency drill with zero duplicate side effects."]
      });
    }
    checks.push({
      id: "auto/retry-idempotency",
      title: "Bounded retries & deterministic write idempotency",
      domain: "automation",
      required: true,
      status: retryIdemFailed ? "failed" : "passed",
      evidenceIds: ["ev_auto_manifest"]
    });
  }
  if (!spec.killSwitch) {
    checks.push({
      id: "auto/kill-switch",
      title: "Emergency kill switch & abort signal",
      domain: "automation",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "No killSwitch configuration declared."
    });
  } else if (benchmarks.automation.requireKillSwitch && !spec.killSwitch.enabled) {
    rawFindings.push({
      id: "f_auto_no_killswitch",
      ruleId: "auto/missing-kill-switch",
      domain: "automation",
      title: "Emergency kill switch is disabled",
      description: "Unattended automations must provide an immediate halt mechanism when anomalous behavior occurs.",
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: ["ev_auto_manifest"],
      remediation: "Enable killSwitch.enabled with an instant abort endpoint or runtime flag.",
      verificationCriteria: ["Verify kill switch aborts active execution in < 1 second."]
    });
    checks.push({
      id: "auto/kill-switch",
      title: "Emergency kill switch & abort signal",
      domain: "automation",
      required: true,
      status: "failed",
      evidenceIds: ["ev_auto_manifest"]
    });
  } else {
    checks.push({
      id: "auto/kill-switch",
      title: "Emergency kill switch & abort signal",
      domain: "automation",
      required: true,
      status: "passed",
      evidenceIds: ["ev_auto_manifest"]
    });
  }
  if (!options.executeDrills || !spec.drillTarget?.baseUrl) {
    checks.push({
      id: "auto/failure-drills",
      title: "Controlled failure & idempotency runtime drills",
      domain: "automation",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: !spec.drillTarget?.baseUrl ? "No drillTarget.baseUrl supplied; manifest evaluated statically only." : "Runtime failure drills not executed (pass --execute-drills / executeDrills: true)."
    });
    limitations.push(
      "Controlled failure scenarios (duplicate idempotency replay, downstream 503 circuit breaker, live kill switch) were not executed against a live sandbox."
    );
  } else {
    const validatedBase = await normalizeAndValidateUrl(spec.drillTarget.baseUrl, {
      allowLocalScans
    });
    const base = validatedBase.normalizedUrl.replace(/\/$/, "");
    const execUrl = `${base}${spec.drillTarget.executePath || "/execute"}`;
    const killUrl = `${base}${spec.drillTarget.killSwitchPath || "/kill-switch"}`;
    const drillEvIds = [];
    let drillFailed = false;
    try {
      const idempotencyKey = `shipcheck_drill_${crypto2.randomBytes(4).toString("hex")}`;
      const payload = { taskId: "drill-task-1", action: "create_record", amount: 10 };
      const first = await postJsonWithTimeout(execUrl, payload, {
        "Idempotency-Key": idempotencyKey
      });
      const second = await postJsonWithTimeout(execUrl, payload, {
        "Idempotency-Key": idempotencyKey
      });
      const deduped = second.status === 409 || second.json?.deduplicated === true || second.json?.idempotentReplay === true;
      const evIdemId = "ev_drill_idempotency";
      drillEvIds.push(evIdemId);
      evidence.push({
        id: evIdemId,
        kind: "observation",
        source: "shipcheck-failure-drill",
        capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
        locator: execUrl,
        excerpt: `Replay Idempotency-Key=${idempotencyKey}: first=HTTP ${first.status}, second=HTTP ${second.status} (deduped=${deduped})`,
        confidence: "high"
      });
      if (!deduped) {
        drillFailed = true;
        rawFindings.push({
          id: "f_auto_drill_idem_fail",
          ruleId: "auto/idempotency-drill-failed",
          domain: "automation",
          title: "Duplicate-event idempotency drill failed against live endpoint",
          description: `Sending two identical requests with the same Idempotency-Key returned HTTP ${first.status} then HTTP ${second.status} without deduplication (409 or deduplicated: true).`,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: [evIdemId],
          remediation: "Persist processed Idempotency-Key records atomically before executing side effects.",
          verificationCriteria: ["Re-run controlled failure drill and confirm replay returns 409 or deduplicated: true."]
        });
      }
      const failProbe = await postJsonWithTimeout(
        execUrl,
        { taskId: "drill-failure-probe", simulateDownstreamStatus: 503 },
        { "Idempotency-Key": `fail_${crypto2.randomBytes(4).toString("hex")}` }
      );
      const boundedOrBroken = failProbe.status === 503 || failProbe.status === 429 || failProbe.json?.circuitOpen === true || failProbe.json?.halted === true || typeof failProbe.json?.attempts === "number" && failProbe.json.attempts <= benchmarks.automation.maxRetriesPerStep;
      const evFailId = "ev_drill_circuit_breaker";
      drillEvIds.push(evFailId);
      evidence.push({
        id: evFailId,
        kind: "observation",
        source: "shipcheck-failure-drill",
        capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
        locator: execUrl,
        excerpt: `Simulated 503 probe: HTTP ${failProbe.status}, boundedOrBroken=${boundedOrBroken}`,
        confidence: "high"
      });
      if (!boundedOrBroken) {
        drillFailed = true;
        rawFindings.push({
          id: "f_auto_drill_cb_fail",
          ruleId: "auto/circuit-breaker-drill-failed",
          domain: "automation",
          title: "Controlled downstream 503 drill did not enforce retry cap or circuit breaker",
          description: `Endpoint returned HTTP ${failProbe.status} without indicating bounded retries or circuit-breaker trip.`,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: [evFailId],
          remediation: "Trip circuit breaker after threshold failures and cap retries <= 5 attempts.",
          verificationCriteria: ["Return halted/circuitOpen or bounded attempts <= 5 on simulated 503 failures."]
        });
      }
      await postJsonWithTimeout(killUrl, { active: true, reason: "shipcheck-drill" });
      const postKillExec = await postJsonWithTimeout(
        execUrl,
        { taskId: "drill-after-kill", action: "create_record" },
        { "Idempotency-Key": `kill_${crypto2.randomBytes(4).toString("hex")}` }
      );
      const killWorked = postKillExec.status === 403 || postKillExec.status === 423 || postKillExec.status === 503 || postKillExec.json?.killed === true || postKillExec.json?.aborted === true;
      await postJsonWithTimeout(killUrl, { active: false, reason: "shipcheck-drill-reset" }).catch(
        () => void 0
      );
      const evKillId = "ev_drill_kill_switch";
      drillEvIds.push(evKillId);
      evidence.push({
        id: evKillId,
        kind: "observation",
        source: "shipcheck-failure-drill",
        capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
        locator: killUrl,
        excerpt: `Kill switch activation test: post-kill exec returned HTTP ${postKillExec.status} (killed=${killWorked})`,
        confidence: "high"
      });
      if (!killWorked) {
        drillFailed = true;
        rawFindings.push({
          id: "f_auto_drill_kill_fail",
          ruleId: "auto/kill-switch-drill-failed",
          domain: "automation",
          title: "Kill switch did not halt subsequent execution",
          description: `After activating ${killUrl}, ${execUrl} still returned HTTP ${postKillExec.status} without aborting.`,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: [evKillId],
          remediation: "Check kill-switch flag at the start of every workflow step and abort immediately with 403/423/503.",
          verificationCriteria: ["Verify post-kill execution returns aborted/403/423/503."]
        });
      }
      checks.push({
        id: "auto/failure-drills",
        title: "Controlled failure & idempotency runtime drills",
        domain: "automation",
        required: true,
        status: drillFailed ? "failed" : "passed",
        evidenceIds: drillEvIds
      });
    } catch (err) {
      limitations.push(
        `Controlled failure drill execution error: ${err instanceof Error ? err.message : "network error"}`
      );
      checks.push({
        id: "auto/failure-drills",
        title: "Controlled failure & idempotency runtime drills",
        domain: "automation",
        required: true,
        status: "error",
        evidenceIds: drillEvIds,
        reason: err instanceof Error ? err.message : "Drill endpoint unreachable."
      });
    }
  }
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_auto_${crypto2.randomBytes(5).toString("hex")}`,
    targetFingerprint: `auto:${sha256Short2(JSON.stringify(spec))}`,
    domains: ["automation"],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt,
    completedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// backend/src/scanner/businessEngine.ts
import crypto3 from "node:crypto";
import * as cheerio from "cheerio";
function sha256Short3(input) {
  return crypto3.createHash("sha256").update(input).digest("hex").slice(0, 16);
}
async function fetchHtmlSnapshot(rawUrl, allowLocalScans) {
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8e3);
  try {
    const response = await fetch(validated.normalizedUrl, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "User-Agent": "ShipCheck-BusinessAudit/1.0",
        Accept: "text/html,application/xhtml+xml"
      }
    });
    const html = (await response.text()).slice(0, 512e3);
    return {
      url: response.url || validated.normalizedUrl,
      status: response.status,
      html
    };
  } finally {
    clearTimeout(timeout);
  }
}
async function inspectLiveOfferPage(rawUrl, allowLocalScans) {
  const snap = await fetchHtmlSnapshot(rawUrl, allowLocalScans);
  const $ = cheerio.load(snap.html);
  const bodyText = $("body").text().replace(/\s+/g, " ").trim();
  const lowerBody = bodyText.toLowerCase();
  const h1Text = $("h1").first().text().replace(/\s+/g, " ").trim();
  const priceRegex = /(?:[$€£]\s?\d+(?:[.,]\d{1,2})?(?:\s*\/\s*(?:mo|month|yr|year|seat|user))?)/gi;
  const rawPriceMatches = bodyText.match(priceRegex) ?? [];
  const priceMentions = Array.from(new Set(rawPriceMatches.map((m) => m.trim()))).slice(0, 12);
  const tierCardCandidates = $(
    '[class*="pricing"], [class*="tier"], [class*="plan"], [data-tier], [data-plan]'
  ).filter((_, el) => {
    const text = $(el).text();
    return /[$€£]\s?\d+|free|enterprise/i.test(text) && text.length < 1500;
  }).length;
  const estimatedTierCount = tierCardCandidates >= 2 && tierCardCandidates <= 12 ? tierCardCandidates : priceMentions.length;
  const ctaMatches = $("a, button").toArray().some(
    (el) => /(get started|start free|try free|sign up|buy now|subscribe|book a demo|request demo|start audit|run )/i.test(
      $(el).text().trim()
    )
  );
  const hasTrustMicrocopy = /(no credit card|cancel anytime|free trial|money[- ]back|refund guarantee|open source|no lock-?in)/i.test(
    lowerBody
  );
  const hasSocialProof = /(trusted by|customers|case study|testimonial|g2|reviews|used by|\d+\+?\s*(?:teams|companies|developers|users))/i.test(
    lowerBody
  );
  return {
    url: snap.url,
    status: snap.status,
    h1Text,
    priceMentions,
    estimatedTierCount,
    hasPrimaryCta: ctaMatches,
    hasTrustMicrocopy,
    hasSocialProof,
    htmlHash: sha256Short3(snap.html)
  };
}
function parseBusinessOfferContent(rawContent, targetLabel) {
  const trimmed = rawContent.trim();
  if (trimmed.startsWith("{")) {
    const parsed = JSON.parse(trimmed);
    return {
      ...parsed,
      targetLabel: parsed.targetLabel || targetLabel
    };
  }
  const jsonBlockMatch = trimmed.match(/```json\s*([\s\S]*?)```/i);
  if (jsonBlockMatch?.[1]) {
    try {
      const parsed = JSON.parse(jsonBlockMatch[1]);
      return {
        ...parsed,
        targetLabel: parsed.targetLabel || targetLabel,
        offerText: trimmed
      };
    } catch {
    }
  }
  const pickNum = (pattern) => {
    const m = trimmed.match(pattern);
    if (!m?.[1]) return void 0;
    const val = Number(m[1].replace(/,/g, ""));
    return Number.isFinite(val) ? val : void 0;
  };
  const pickStr = (pattern) => {
    const m = trimmed.match(pattern);
    return m?.[1]?.trim() || void 0;
  };
  const offerUrl = pickStr(/(?:offer_?url|url|website)\s*:\s*(https?:\/\/\S+)/i);
  const segmentRaw = pickStr(/segment\s*:\s*(smb|mid_market|enterprise)/i)?.toLowerCase();
  const priceMonthlyUsd = pickNum(/price(?:_monthly_usd)?\s*:\s*\$?([\d,.]+)/i);
  const cogsMonthlyUsd = pickNum(/cogs(?:_monthly_usd)?\s*:\s*\$?([\d,.]+)/i);
  const grossMarginPct = pickNum(/gross_?margin(?:_pct)?\s*:\s*([\d,.]+)%?/i);
  const ltvUsd = pickNum(/ltv(?:_usd)?\s*:\s*\$?([\d,.]+)/i);
  const cacUsd = pickNum(/cac(?:_usd)?\s*:\s*\$?([\d,.]+)/i);
  const paybackMonths = pickNum(/payback(?:_months)?\s*:\s*([\d,.]+)/i);
  const monthlyChurnPct = pickNum(/(?:monthly_)?churn(?:_pct)?\s*:\s*([\d,.]+)%?/i);
  const nrrPct = pickNum(/nrr(?:_pct)?\s*:\s*([\d,.]+)%?/i);
  const paidCommitmentsCount = pickNum(/paid_?commitments\s*:\s*(\d+)/i);
  const activePayingCustomers = pickNum(/(?:paying_?customers|active_customers)\s*:\s*(\d+)/i);
  const buyerInterviewsCount = pickNum(/(?:buyer_?interviews|interviews)\s*:\s*(\d+)/i);
  const waitlistSignupsCount = pickNum(/waitlist(?:_signups)?\s*:\s*(\d+)/i);
  const primaryChannel = pickStr(/(?:primary_?channel|acquisition_?channel)\s*:\s*(.+)/i);
  const conversionRatePct = pickNum(/conversion_?rate(?:_pct)?\s*:\s*([\d,.]+)%?/i);
  const monthlyVisitors = pickNum(/monthly_?visitors\s*:\s*([\d,.]+)/i);
  const competitorUrls = [];
  for (const match of trimmed.matchAll(/competitor(?:_url)?\s*:\s*(https?:\/\/\S+)/gi)) {
    if (match[1]) competitorUrls.push(match[1].trim());
  }
  return {
    targetLabel,
    offerUrl,
    offerText: trimmed,
    segment: segmentRaw,
    economics: priceMonthlyUsd !== void 0 || cogsMonthlyUsd !== void 0 || grossMarginPct !== void 0 || ltvUsd !== void 0 || cacUsd !== void 0 || paybackMonths !== void 0 || monthlyChurnPct !== void 0 || nrrPct !== void 0 ? {
      priceMonthlyUsd,
      cogsMonthlyUsd,
      grossMarginPct,
      ltvUsd,
      cacUsd,
      paybackMonths,
      monthlyChurnPct,
      nrrPct
    } : void 0,
    demand: paidCommitmentsCount !== void 0 || activePayingCustomers !== void 0 || buyerInterviewsCount !== void 0 || waitlistSignupsCount !== void 0 ? {
      paidCommitmentsCount,
      activePayingCustomers,
      buyerInterviewsCount,
      waitlistSignupsCount
    } : void 0,
    acquisition: primaryChannel !== void 0 || conversionRatePct !== void 0 || monthlyVisitors !== void 0 ? {
      primaryChannel,
      conversionRatePct,
      monthlyVisitors,
      measurableCacEvidence: cacUsd !== void 0 && conversionRatePct !== void 0
    } : void 0,
    competitorUrls: competitorUrls.length > 0 ? competitorUrls : void 0
  };
}
async function runBusinessAudit(input) {
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const benchmarks = input.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const allowLocalScans = Boolean(input.allowLocalScans);
  const segment = input.segment ?? "smb";
  const evidence = [];
  const rawFindings = [];
  const checks = [];
  const limitations = [];
  const assumptions = [
    `Commercial thresholds evaluated against ${benchmarks.version} (Bessemer/OpenView unit economics & Baymard/CXL pricing CRO benchmarks).`
  ];
  if (input.offerText) {
    evidence.push({
      id: "ev_offer_doc",
      kind: "user_input",
      source: "offer-document",
      capturedAt: startedAt,
      locator: input.targetLabel,
      artifactHash: sha256Short3(input.offerText),
      excerpt: input.offerText.replace(/\s+/g, " ").slice(0, 200),
      confidence: "medium"
    });
  }
  let liveOffer = null;
  let liveOfferError = null;
  if (input.offerUrl) {
    try {
      liveOffer = await inspectLiveOfferPage(input.offerUrl, allowLocalScans);
      evidence.push({
        id: "ev_live_offer",
        kind: "observation",
        source: "shipcheck-offer-inspector",
        capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
        locator: liveOffer.url,
        artifactHash: liveOffer.htmlHash,
        excerpt: `HTTP ${liveOffer.status} | H1="${liveOffer.h1Text.slice(0, 80)}" | ${liveOffer.priceMentions.length} price mentions (~${liveOffer.estimatedTierCount} tiers)`,
        confidence: "high"
      });
    } catch (err) {
      liveOfferError = err instanceof Error ? err.message : "Unable to fetch offer URL";
      limitations.push(`Failed to inspect live offer URL (${input.offerUrl}): ${liveOfferError}`);
    }
  } else {
    limitations.push("No live offer URL provided; landing/pricing page CRO checks relied on supplied inputs only.");
  }
  const econ = { ...input.economics ?? {} };
  if (econ.grossMarginPct === void 0 && econ.priceMonthlyUsd !== void 0 && econ.priceMonthlyUsd > 0 && econ.cogsMonthlyUsd !== void 0) {
    econ.grossMarginPct = Number(
      ((econ.priceMonthlyUsd - econ.cogsMonthlyUsd) / econ.priceMonthlyUsd * 100).toFixed(1)
    );
  }
  if (econ.ltvUsd === void 0 && econ.priceMonthlyUsd !== void 0 && econ.grossMarginPct !== void 0 && econ.monthlyChurnPct !== void 0 && econ.monthlyChurnPct > 0) {
    econ.ltvUsd = Number(
      (econ.priceMonthlyUsd * (econ.grossMarginPct / 100) / (econ.monthlyChurnPct / 100)).toFixed(2)
    );
  }
  if (econ.paybackMonths === void 0 && econ.cacUsd !== void 0 && econ.priceMonthlyUsd !== void 0 && econ.priceMonthlyUsd > 0 && econ.grossMarginPct !== void 0 && econ.grossMarginPct > 0) {
    econ.paybackMonths = Number(
      (econ.cacUsd / (econ.priceMonthlyUsd * (econ.grossMarginPct / 100))).toFixed(1)
    );
  }
  const ltvToCac = econ.ltvUsd !== void 0 && econ.cacUsd !== void 0 && econ.cacUsd > 0 ? Number((econ.ltvUsd / econ.cacUsd).toFixed(2)) : void 0;
  const hasUnitEconomics = econ.grossMarginPct !== void 0 && (ltvToCac !== void 0 || econ.paybackMonths !== void 0);
  if (!hasUnitEconomics) {
    checks.push({
      id: "biz/unit-economics",
      title: "Unit economics & capital efficiency",
      domain: "business",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "Missing grossMarginPct and LTV/CAC or payback metrics. Provide actual unit economics inputs."
    });
    limitations.push("Unit economics could not be verified due to missing COGS/margin, LTV, or CAC inputs.");
  } else {
    const evEconId = "ev_biz_economics";
    evidence.push({
      id: evEconId,
      kind: "user_input",
      source: "unit-economics-calculator",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: input.targetLabel,
      excerpt: `GM=${econ.grossMarginPct}%${ltvToCac !== void 0 ? `, LTV:CAC=${ltvToCac}:1` : ""}${econ.paybackMonths !== void 0 ? `, Payback=${econ.paybackMonths}mo` : ""}${econ.nrrPct !== void 0 ? `, NRR=${econ.nrrPct}%` : ""}`,
      confidence: "medium"
    });
    let econBlocked = false;
    if (econ.grossMarginPct < benchmarks.business.grossMargin.blockerBelowPct) {
      econBlocked = true;
      rawFindings.push({
        id: "f_biz_gm_blocker",
        ruleId: "biz/unsustainable-gross-margin",
        domain: "business",
        title: `Gross margin (${econ.grossMarginPct}%) below sustainable SaaS floor`,
        description: `Gross margin is below ${benchmarks.business.grossMargin.blockerBelowPct}% (${benchmarks.business.grossMargin.citation}).`,
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: [evEconId],
        remediation: "Reduce variable COGS/inference spend per customer or raise ARPU before scaling acquisition.",
        verificationCriteria: [
          `Confirm gross margin exceeds ${benchmarks.business.grossMargin.warningBelowPct}% across real COGS invoices.`
        ]
      });
    } else if (econ.grossMarginPct < benchmarks.business.grossMargin.warningBelowPct) {
      rawFindings.push({
        id: "f_biz_gm_warn",
        ruleId: "biz/thin-gross-margin",
        domain: "business",
        title: `Gross margin (${econ.grossMarginPct}%) below standard SaaS target (${benchmarks.business.grossMargin.warningBelowPct}%)`,
        description: benchmarks.business.grossMargin.citation,
        severity: "medium",
        confidence: "high",
        blocker: false,
        evidenceIds: [evEconId],
        remediation: "Track inference/hosting COGS per tier and add usage caps or higher-margin packaging.",
        verificationCriteria: [`Verify gross margin reaches >= ${benchmarks.business.grossMargin.warningBelowPct}%.`]
      });
    }
    if (ltvToCac !== void 0) {
      if (ltvToCac < benchmarks.business.ltvToCac.blockerBelowRatio) {
        econBlocked = true;
        rawFindings.push({
          id: "f_biz_ltvcac_blocker",
          ruleId: "biz/negative-unit-economics",
          domain: "business",
          title: `LTV:CAC ratio (${ltvToCac}:1) loses capital on every customer`,
          description: `LTV ($${econ.ltvUsd}) is lower than fully loaded CAC ($${econ.cacUsd}). ${benchmarks.business.ltvToCac.citation}`,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: [evEconId],
          remediation: "Halt paid acquisition until LTV:CAC exceeds 1.0:1 (target >= 3.0:1) via higher pricing or lower CAC.",
          verificationCriteria: ["Demonstrate LTV:CAC >= 3.0:1 using cohort retention and fully loaded S&M cost."]
        });
      } else if (ltvToCac < benchmarks.business.ltvToCac.healthyMinRatio) {
        rawFindings.push({
          id: "f_biz_ltvcac_warn",
          ruleId: "biz/thin-ltv-cac",
          domain: "business",
          title: `LTV:CAC ratio (${ltvToCac}:1) below healthy 3.0:1 benchmark`,
          description: benchmarks.business.ltvToCac.citation,
          severity: "medium",
          confidence: "high",
          blocker: false,
          evidenceIds: [evEconId],
          remediation: "Improve retention/expansion or focus on lower-CAC organic/PLG channels.",
          verificationCriteria: ["Recompute LTV:CAC >= 3.0:1 over 90-day cohort data."]
        });
      }
    }
    if (econ.paybackMonths !== void 0) {
      const paybackLimit = segment === "enterprise" ? (econ.nrrPct ?? 0) >= benchmarks.business.cacPaybackMonths.enterpriseNrrOffsetPct ? benchmarks.business.cacPaybackMonths.enterpriseBlockerAbove : benchmarks.business.cacPaybackMonths.midMarketBlockerAbove : segment === "mid_market" ? benchmarks.business.cacPaybackMonths.midMarketBlockerAbove : benchmarks.business.cacPaybackMonths.smbBlockerAbove;
      if (econ.paybackMonths > paybackLimit) {
        econBlocked = true;
        rawFindings.push({
          id: "f_biz_payback_blocker",
          ruleId: "biz/excessive-cac-payback",
          domain: "business",
          title: `CAC payback period (${econ.paybackMonths} months) exceeds ${paybackLimit}mo ${segment} threshold`,
          description: benchmarks.business.cacPaybackMonths.citation,
          severity: "high",
          confidence: "high",
          blocker: true,
          evidenceIds: [evEconId],
          remediation: "Switch to annual upfront billing, lower CAC, or increase gross-margin ARPU.",
          verificationCriteria: [`Verify CAC payback drops <= ${paybackLimit} months.`]
        });
      } else if (segment === "smb" && econ.paybackMonths > benchmarks.business.cacPaybackMonths.smbWarningAbove) {
        rawFindings.push({
          id: "f_biz_payback_warn",
          ruleId: "biz/slow-smb-payback",
          domain: "business",
          title: `SMB/PLG CAC payback (${econ.paybackMonths} months) exceeds 12-month target`,
          description: benchmarks.business.cacPaybackMonths.citation,
          severity: "medium",
          confidence: "high",
          blocker: false,
          evidenceIds: [evEconId],
          remediation: "Encourage annual billing discounts or optimize self-serve onboarding conversion.",
          verificationCriteria: ["Verify SMB CAC payback <= 12 months."]
        });
      }
    }
    checks.push({
      id: "biz/unit-economics",
      title: "Unit economics & capital efficiency",
      domain: "business",
      required: true,
      status: econBlocked ? "failed" : "passed",
      evidenceIds: [evEconId]
    });
  }
  const paidCount = (input.demand?.paidCommitmentsCount ?? 0) + (input.demand?.activePayingCustomers ?? 0);
  const interviewsCount = input.demand?.buyerInterviewsCount ?? 0;
  const waitlistCount = input.demand?.waitlistSignupsCount ?? 0;
  if (paidCount === 0 && interviewsCount === 0 && waitlistCount === 0) {
    checks.push({
      id: "biz/demand-evidence",
      title: "Verified buyer demand signals",
      domain: "business",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "No buyer interviews, paid commitments, or purchase records provided."
    });
    checks.push({
      id: "biz/willingness-to-pay",
      title: "Demonstrated willingness to pay & offer clarity",
      domain: "business",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "No customer payment or binding LOI evidence supplied."
    });
    assumptions.push("Commercial demand and willingness to pay remain unverified without real buyer evidence.");
  } else {
    const evDemandId = "ev_biz_demand";
    evidence.push({
      id: evDemandId,
      kind: paidCount > 0 ? "observation" : "user_input",
      source: "demand-evidence-ledger",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: input.targetLabel,
      excerpt: `Paying/Commitments=${paidCount}, Qualified Interviews=${interviewsCount}, Waitlist=${waitlistCount}${input.demand?.proofNotes ? ` (${input.demand.proofNotes.slice(0, 80)})` : ""}`,
      confidence: paidCount > 0 ? "high" : "low"
    });
    const demandPassed = paidCount >= benchmarks.business.demandProof.minPaidCommitmentsOrCustomers || interviewsCount >= benchmarks.business.demandProof.minQualifiedInterviews;
    if (!demandPassed) {
      rawFindings.push({
        id: "f_biz_weak_demand",
        ruleId: "biz/insufficient-demand-proof",
        domain: "business",
        title: `Insufficient buyer validation (${paidCount} paid, ${interviewsCount} interviews)`,
        description: `Waitlist signups or early interest do not establish commercial demand without >=${benchmarks.business.demandProof.minQualifiedInterviews} qualified buyer interviews or >=1 paid commitment.`,
        severity: "high",
        confidence: "high",
        blocker: false,
        evidenceIds: [evDemandId],
        remediation: "Conduct at least 5 structured discovery interviews with target buyers or close a paid pilot before scaling.",
        verificationCriteria: [
          "Record >= 5 documented buyer interviews or >= 1 paid customer invoice/Stripe charge."
        ]
      });
    }
    checks.push({
      id: "biz/demand-evidence",
      title: "Verified buyer demand signals",
      domain: "business",
      required: true,
      status: demandPassed ? "passed" : "unassessed",
      evidenceIds: demandPassed ? [evDemandId] : [],
      reason: demandPassed ? void 0 : "Below minimum buyer interview / paid customer threshold."
    });
    if (paidCount >= benchmarks.business.demandProof.minPaidCommitmentsOrCustomers) {
      checks.push({
        id: "biz/willingness-to-pay",
        title: "Demonstrated willingness to pay & offer clarity",
        domain: "business",
        required: true,
        status: "passed",
        evidenceIds: liveOffer ? [evDemandId, "ev_live_offer"] : [evDemandId]
      });
    } else {
      rawFindings.push({
        id: "f_biz_no_wtp",
        ruleId: "biz/no-willingness-to-pay",
        domain: "business",
        title: "No demonstrated willingness to pay (0 paid commitments)",
        description: "Non-binding waitlist signups or interviews without paid pre-orders/LOIs/invoices do not verify pricing power.",
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: [evDemandId],
        remediation: "Close at least one paid pilot, refundable deposit, or Stripe checkout before launch.",
        verificationCriteria: ["Attach >= 1 verified customer payment or signed paid pilot commitment."]
      });
      checks.push({
        id: "biz/willingness-to-pay",
        title: "Demonstrated willingness to pay & offer clarity",
        domain: "business",
        required: true,
        status: "failed",
        evidenceIds: [evDemandId]
      });
    }
  }
  if (liveOffer) {
    if (liveOffer.status >= 400) {
      rawFindings.push({
        id: "f_biz_offer_http_fail",
        ruleId: "biz/offer-url-unreachable",
        domain: "business",
        title: `Offer page returned HTTP ${liveOffer.status}`,
        description: `Target offer page ${liveOffer.url} returned an error status instead of a live value proposition.`,
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_live_offer"],
        remediation: "Restore HTTP 200 availability on the primary commercial landing/pricing URL.",
        verificationCriteria: [`Verify ${liveOffer.url} returns HTTP 200 with visible pricing & CTA.`]
      });
    } else {
      if (liveOffer.estimatedTierCount > benchmarks.business.pricingPage.choiceOverloadAboveTiers) {
        rawFindings.push({
          id: "f_biz_tier_overload",
          ruleId: "biz/pricing-choice-overload",
          domain: "business",
          title: `Detected ~${liveOffer.estimatedTierCount} pricing tiers (exceeds Baymard/CXL 3-4 tier cap)`,
          description: benchmarks.business.pricingPage.citation,
          severity: "medium",
          confidence: "medium",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Consolidate pricing into 3 clear tiers (or 4 max) with one recommended anchor tier.",
          verificationCriteria: ["Confirm primary pricing section displays <= 4 distinct plans."]
        });
      }
      if (benchmarks.business.pricingPage.requirePrimaryCta && !liveOffer.hasPrimaryCta) {
        rawFindings.push({
          id: "f_biz_missing_cta",
          ruleId: "biz/missing-conversion-cta",
          domain: "business",
          title: "No clear conversion CTA detected on offer page",
          description: "Landing/pricing page lacks an explicit action CTA (e.g. Start Free, Buy Now, Book Demo).",
          severity: "high",
          confidence: "medium",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Add a clear primary CTA button above the fold and adjacent to each pricing tier.",
          verificationCriteria: ["Verify primary conversion CTA renders above the fold on desktop and mobile."]
        });
      }
      if (benchmarks.business.pricingPage.requireTrustMicrocopy && !liveOffer.hasTrustMicrocopy) {
        rawFindings.push({
          id: "f_biz_missing_trust_microcopy",
          ruleId: "biz/missing-risk-reversal-microcopy",
          domain: "business",
          title: "Missing low-friction trust microcopy near pricing/CTA",
          description: "Baymard subscription research shows clarifying commitment terms (e.g. free trial, cancel anytime, no card required) reduces checkout abandonment.",
          severity: "low",
          confidence: "medium",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "State commitment/cancellation terms clearly beside primary signup/checkout buttons.",
          verificationCriteria: ["Add transparent billing/cancellation microcopy adjacent to primary CTA."]
        });
      }
      if (!liveOffer.h1Text || liveOffer.h1Text.length < 10) {
        rawFindings.push({
          id: "f_biz_weak_h1",
          ruleId: "biz/missing-value-prop-heading",
          domain: "business",
          title: "Missing or unclear primary <h1> value proposition",
          description: "Offer page lacks a descriptive <h1> explaining what the product does and for whom.",
          severity: "medium",
          confidence: "high",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Write a single concrete <h1> stating target user and measurable outcome.",
          verificationCriteria: ["Confirm offer page renders one clear <h1> heading above the fold."]
        });
      }
    }
  }
  const compEvidenceIds = [];
  if (input.competitors && input.competitors.length > 0) {
    input.competitors.forEach((comp, idx) => {
      const evId = `ev_comp_input_${idx + 1}`;
      compEvidenceIds.push(evId);
      evidence.push({
        id: evId,
        kind: "user_input",
        source: "competitor-matrix",
        capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
        locator: comp.url || comp.name,
        excerpt: `${comp.name}${comp.priceLabel ? ` (${comp.priceLabel})` : ""}${comp.differentiation ? ` \u2014 ${comp.differentiation}` : ""}`,
        confidence: "medium"
      });
    });
  }
  if (input.competitorUrls && input.competitorUrls.length > 0) {
    const urls = input.competitorUrls.slice(0, 5);
    for (let i = 0; i < urls.length; i += 1) {
      const compUrl = urls[i];
      try {
        const compSnap = await inspectLiveOfferPage(compUrl, allowLocalScans);
        const evId = `ev_comp_live_${i + 1}`;
        compEvidenceIds.push(evId);
        evidence.push({
          id: evId,
          kind: "observation",
          source: "shipcheck-competitor-probe",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: compSnap.url,
          artifactHash: compSnap.htmlHash,
          excerpt: `HTTP ${compSnap.status} | "${compSnap.h1Text.slice(0, 60)}" | Prices: ${compSnap.priceMentions.slice(0, 4).join(", ") || "none detected"}`,
          confidence: "high"
        });
      } catch (err) {
        limitations.push(
          `Competitor URL probe failed (${compUrl}): ${err instanceof Error ? err.message : "fetch error"}`
        );
      }
    }
  }
  if (compEvidenceIds.length === 0) {
    checks.push({
      id: "biz/competitor-pricing",
      title: "Real competitor alternatives & pricing evidence",
      domain: "business",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "No competitor URLs or priced alternatives supplied for comparison."
    });
  } else {
    checks.push({
      id: "biz/competitor-pricing",
      title: "Real competitor alternatives & pricing evidence",
      domain: "business",
      required: true,
      status: "passed",
      evidenceIds: compEvidenceIds
    });
  }
  const acq = input.acquisition;
  if (!acq?.primaryChannel || acq.conversionRatePct === void 0 && acq.monthlyVisitors === void 0 && !acq.measurableCacEvidence) {
    checks.push({
      id: "biz/acquisition-channel",
      title: "Measurable buyer acquisition channel",
      domain: "business",
      required: true,
      status: "unassessed",
      evidenceIds: [],
      reason: "Primary channel and measured traffic/conversion data were not provided."
    });
  } else {
    const evAcqId = "ev_biz_acquisition";
    evidence.push({
      id: evAcqId,
      kind: "user_input",
      source: "acquisition-ledger",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: acq.primaryChannel,
      excerpt: `Channel=${acq.primaryChannel}${acq.monthlyVisitors !== void 0 ? `, Visitors/mo=${acq.monthlyVisitors}` : ""}${acq.conversionRatePct !== void 0 ? `, Conv=${acq.conversionRatePct}%` : ""}`,
      confidence: "medium"
    });
    const zeroConversion = acq.conversionRatePct !== void 0 && acq.conversionRatePct <= 0;
    if (zeroConversion) {
      rawFindings.push({
        id: "f_biz_zero_conv",
        ruleId: "biz/zero-channel-conversion",
        domain: "business",
        title: `Acquisition channel "${acq.primaryChannel}" reports 0% conversion`,
        description: "Measured traffic is not converting into trials, signups, or qualified leads.",
        severity: "high",
        confidence: "high",
        blocker: true,
        evidenceIds: [evAcqId],
        remediation: "Fix audience-offer fit or landing CTA friction before investing further in this channel.",
        verificationCriteria: ["Observe non-zero signup/lead conversion across >= 100 targeted visits."]
      });
    }
    checks.push({
      id: "biz/acquisition-channel",
      title: "Measurable buyer acquisition channel",
      domain: "business",
      required: true,
      status: zeroConversion ? "failed" : "passed",
      evidenceIds: [evAcqId]
    });
  }
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_biz_${crypto3.randomBytes(5).toString("hex")}`,
    targetFingerprint: `biz:${sha256Short3(
      JSON.stringify({
        targetLabel: input.targetLabel,
        offerUrl: input.offerUrl,
        economics: econ,
        demand: input.demand,
        acquisition: input.acquisition,
        competitors: input.competitors,
        competitorUrls: input.competitorUrls
      })
    )}`,
    domains: ["business"],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt,
    completedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// backend/src/scanner/scoring.ts
var CATEGORY_WEIGHTS = {
  ["SECURITY" /* SECURITY */]: 1.6,
  ["NETWORK" /* NETWORK */]: 1.4,
  ["CONSOLE" /* CONSOLE */]: 1.3,
  ["BROKEN_ASSET" /* BROKEN_ASSET */]: 1.1,
  ["MOBILE" /* MOBILE */]: 1,
  ["SEO" /* SEO */]: 0.7
};
var SEVERITY_WEIGHTS = {
  ["CRITICAL" /* CRITICAL */]: 38,
  ["WARNING" /* WARNING */]: 12,
  ["INFO" /* INFO */]: 0
};
var CONFIDENCE_MULTIPLIERS = {
  high: 1,
  medium: 0.7,
  low: 0.4
};
var ALL_CATEGORIES = [
  "CONSOLE" /* CONSOLE */,
  "NETWORK" /* NETWORK */,
  "MOBILE" /* MOBILE */,
  "BROKEN_ASSET" /* BROKEN_ASSET */,
  "SEO" /* SEO */,
  "SECURITY" /* SECURITY */
];
function gradeFromScore(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 55) return "D";
  return "F";
}
function resolveConfidence(evidence) {
  const raw = evidence?.confidence;
  if (raw === "high" || raw === "medium" || raw === "low") {
    return raw;
  }
  return "high";
}
function resolveRuleId(issue) {
  const raw = issue.evidence?.ruleId;
  if (typeof raw === "string" && raw.trim().length > 0) {
    return raw.trim();
  }
  return `${issue.category.toLowerCase()}/${issue.severity.toLowerCase()}`;
}
function isIssueBlocker(issue) {
  if (issue.evidence?.isBlocker === false) return false;
  if (issue.evidence?.isBlocker === true) return true;
  return issue.severity === "CRITICAL" /* CRITICAL */;
}
function calculateScore(issues, passedChecks = [], screenshots = [], options = {}) {
  let criticalCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  let blockerCount = 0;
  const unassessedSet = new Set(options.unassessedCategories ?? []);
  const byCategory = /* @__PURE__ */ new Map();
  for (const cat of ALL_CATEGORIES) {
    byCategory.set(cat, { findingsCount: 0, blockerCount: 0, ruleGroups: /* @__PURE__ */ new Map() });
  }
  for (const issue of issues) {
    if (issue.severity === "CRITICAL" /* CRITICAL */) {
      criticalCount += 1;
    } else if (issue.severity === "WARNING" /* WARNING */) {
      warningCount += 1;
    } else {
      infoCount += 1;
    }
    const blocker = isIssueBlocker(issue);
    if (blocker) {
      blockerCount += 1;
    }
    unassessedSet.delete(issue.category);
    const bucket = byCategory.get(issue.category);
    bucket.findingsCount += 1;
    if (blocker) bucket.blockerCount += 1;
    const ruleId = resolveRuleId(issue);
    const confidence = resolveConfidence(issue.evidence);
    const groupKey = `${ruleId}:${issue.severity}:${confidence}`;
    const existing = bucket.ruleGroups.get(groupKey);
    if (existing) {
      existing.count += 1;
    } else {
      bucket.ruleGroups.set(groupKey, { severity: issue.severity, confidence, count: 1 });
    }
  }
  const categoryScores = [];
  let weightedSum = 0;
  let totalWeight = 0;
  for (const cat of ALL_CATEGORIES) {
    const bucket = byCategory.get(cat);
    if (unassessedSet.has(cat)) {
      categoryScores.push({
        category: cat,
        score: null,
        status: "unassessed",
        findingsCount: 0,
        blockerCount: 0
      });
      continue;
    }
    let totalPenalty = 0;
    for (const group of bucket.ruleGroups.values()) {
      const baseWeight = SEVERITY_WEIGHTS[group.severity] ?? 0;
      const mult = CONFIDENCE_MULTIPLIERS[group.confidence] ?? 1;
      const repeatedFactor = Math.min(1 + 0.25 * (group.count - 1), 2.5);
      totalPenalty += baseWeight * repeatedFactor * mult;
    }
    const catScore = Math.max(0, Math.min(100, Math.round(100 - totalPenalty)));
    categoryScores.push({
      category: cat,
      score: catScore,
      status: "assessed",
      findingsCount: bucket.findingsCount,
      blockerCount: bucket.blockerCount
    });
    const catWeight = CATEGORY_WEIGHTS[cat] ?? 1;
    weightedSum += catScore * catWeight;
    totalWeight += catWeight;
  }
  const score = totalWeight > 0 ? Math.max(0, Math.min(100, Math.round(weightedSum / totalWeight))) : 0;
  const grade = gradeFromScore(score);
  const unassessedCategories = Array.from(unassessedSet);
  let verdict = "READY";
  if (blockerCount > 0 || score < 60) {
    verdict = "NOT_READY";
  } else if (unassessedCategories.length > 0 || options.truncated || options.executionError || totalWeight === 0) {
    verdict = "UNVERIFIED";
  } else if (score < 85 || warningCount > 0) {
    verdict = "NEEDS_WORK";
  }
  return {
    score,
    grade,
    summary: {
      verdict,
      blockerCount,
      criticalCount,
      warningCount,
      infoCount,
      passedChecks: Array.from(new Set(passedChecks)).slice(0, 50),
      ...options.detectedStack && options.detectedStack.length > 0 ? { detectedStack: options.detectedStack } : {},
      categoryScores,
      assessmentCoverage: {
        assessedCategories: ALL_CATEGORIES.length - unassessedCategories.length,
        totalCategories: ALL_CATEGORIES.length,
        unassessedCategories
      },
      ...screenshots.length > 0 ? { screenshots } : {}
    }
  };
}

// backend/src/scanner/playwrightEngine.ts
import { chromium } from "playwright";

// backend/src/scanner/checks.ts
function maskSecret(raw) {
  const trimmed = raw.trim();
  if (trimmed.length <= 12) return "****";
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}
var CLIENT_SECRET_PATTERNS = [
  {
    ruleId: "security/stripe-secret-leak",
    label: "Stripe Secret Key",
    regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/g
  },
  {
    ruleId: "security/stripe-webhook-leak",
    label: "Stripe Webhook Signing Secret",
    regex: /\bwhsec_[A-Za-z0-9]{20,}\b/g
  },
  {
    ruleId: "security/github-token-leak",
    label: "GitHub Personal Access Token",
    regex: /\b(?:ghp|gho|ghs)_[A-Za-z0-9]{20,}\b/g
  },
  {
    ruleId: "security/slack-token-leak",
    label: "Slack Bot/User Token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{16,}\b/g
  },
  {
    ruleId: "security/private-key-leak",
    label: "PEM Private Key Block",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g
  },
  {
    ruleId: "security/supabase-service-role-leak",
    label: "Supabase Service Role Env Reference",
    regex: /\b(?:NEXT_PUBLIC_|VITE_)[A-Z0-9_]*SERVICE_ROLE_KEY\b/g
  }
];
function detectExposedClientSecrets(sourceText, pageUrl) {
  const findings = [];
  if (!sourceText) return findings;
  for (const pattern of CLIENT_SECRET_PATTERNS) {
    pattern.regex.lastIndex = 0;
    const match = pattern.regex.exec(sourceText);
    if (match) {
      findings.push({
        category: "SECURITY" /* SECURITY */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `Exposed ${pattern.label} in client-delivered payload`,
        description: `Detected a sensitive ${pattern.label} (${maskSecret(match[0])}) inside HTML or client JavaScript delivered to browsers.`,
        remediation: "Remove secret keys from client bundles and public env prefixes immediately, move calls behind a server-side /api/* route, and rotate the exposed credential.",
        pageUrl,
        evidence: {
          ruleId: pattern.ruleId,
          confidence: "high",
          isBlocker: true,
          maskedPreview: maskSecret(match[0])
        }
      });
    }
  }
  return findings;
}
function detectTechStack(html, headers) {
  const detected = /* @__PURE__ */ new Set();
  const lowerHtml = html.toLowerCase();
  if (html.includes("__NEXT_DATA__") || lowerHtml.includes("/_next/static/")) {
    detected.add("Next.js");
  }
  if (lowerHtml.includes("/@vite/client") || lowerHtml.includes("/assets/index-") || lowerHtml.includes("data-vite")) {
    detected.add("Vite");
  }
  if (lowerHtml.includes("data-reactroot") || lowerHtml.includes("__react") || lowerHtml.includes("react")) {
    detected.add("React");
  }
  if (lowerHtml.includes("astro-island") || lowerHtml.includes("/_astro/")) {
    detected.add("Astro");
  }
  if (lowerHtml.includes("__remixcontext")) {
    detected.add("Remix");
  }
  if (lowerHtml.includes("svelte")) {
    detected.add("SvelteKit");
  }
  if (lowerHtml.includes("firebase")) {
    detected.add("Firebase");
  }
  if (lowerHtml.includes("supabase")) {
    detected.add("Supabase");
  }
  if (lowerHtml.includes("js.stripe.com") || lowerHtml.includes("stripe")) {
    detected.add("Stripe");
  }
  const server = (headers["server"] || "").toLowerCase();
  if (headers["x-vercel-id"] || server.includes("vercel")) detected.add("Vercel");
  if (headers["x-render-origin-server"] || server.includes("render")) detected.add("Render");
  if (headers["cf-ray"] || server.includes("cloudflare")) detected.add("Cloudflare");
  return Array.from(detected).slice(0, 8);
}
function auditSecurityHeaders(headers, pageUrl) {
  const issues = [];
  const parsedTarget = new URL(pageUrl);
  const isLocal = parsedTarget.hostname === "127.0.0.1" || parsedTarget.hostname === "localhost";
  if (parsedTarget.protocol !== "https:" && !isLocal) {
    issues.push({
      category: "SECURITY" /* SECURITY */,
      severity: "CRITICAL" /* CRITICAL */,
      title: "Site is not served over HTTPS",
      description: "Plaintext HTTP leaves user sessions, cookies, and API payloads exposed in transit.",
      remediation: "Provision TLS certificates and force HTTP-to-HTTPS redirects at your edge proxy.",
      pageUrl,
      evidence: {
        ruleId: "security/no-https",
        confidence: "high",
        isBlocker: true,
        protocol: parsedTarget.protocol
      }
    });
  }
  if (parsedTarget.protocol === "https:" && !headers["strict-transport-security"]) {
    issues.push({
      category: "SECURITY" /* SECURITY */,
      severity: "WARNING" /* WARNING */,
      title: "Missing Strict-Transport-Security (HSTS) header",
      description: "HTTPS site does not advertise HSTS, leaving first-visit downgrade windows open.",
      remediation: "Set Strict-Transport-Security: max-age=31536000; includeSubDomains.",
      pageUrl,
      evidence: {
        ruleId: "security/missing-hsts",
        confidence: "high",
        missingHeader: "strict-transport-security"
      }
    });
  }
  if (!headers["x-content-type-options"]) {
    issues.push({
      category: "SECURITY" /* SECURITY */,
      severity: "WARNING" /* WARNING */,
      title: "Missing X-Content-Type-Options header",
      description: 'Responses lack "X-Content-Type-Options: nosniff" MIME-sniffing protection.',
      remediation: 'Add "X-Content-Type-Options: nosniff" via Helmet or your edge proxy.',
      pageUrl,
      evidence: {
        ruleId: "security/missing-nosniff",
        confidence: "high",
        missingHeader: "x-content-type-options"
      }
    });
  }
  if (!headers["content-security-policy"]) {
    issues.push({
      category: "SECURITY" /* SECURITY */,
      severity: "INFO" /* INFO */,
      title: "No Content-Security-Policy header detected",
      description: "A Content-Security-Policy (CSP) reduces XSS blast radius by restricting script origins.",
      remediation: "Configure a baseline Content-Security-Policy header tuned to your asset domains.",
      pageUrl,
      evidence: {
        ruleId: "security/missing-csp",
        confidence: "high",
        missingHeader: "content-security-policy"
      }
    });
  }
  if (headers["access-control-allow-origin"] === "*" && headers["access-control-allow-credentials"] === "true") {
    issues.push({
      category: "SECURITY" /* SECURITY */,
      severity: "CRITICAL" /* CRITICAL */,
      title: "Dangerous wildcard CORS with credentials enabled",
      description: "Response combines Access-Control-Allow-Origin: * with Allow-Credentials: true.",
      remediation: "Restrict CORS_ORIGIN to trusted explicit frontend origins.",
      pageUrl,
      evidence: {
        ruleId: "security/permissive-cors-credentials",
        confidence: "high",
        isBlocker: true
      }
    });
  }
  if (headers["x-powered-by"]) {
    issues.push({
      category: "SECURITY" /* SECURITY */,
      severity: "INFO" /* INFO */,
      title: "Server framework exposed via X-Powered-By",
      description: `Response exposes "X-Powered-By: ${headers["x-powered-by"]}".`,
      remediation: 'Disable X-Powered-By (app.disable("x-powered-by") or Helmet).',
      pageUrl,
      evidence: {
        ruleId: "security/exposed-powered-by",
        confidence: "high",
        xPoweredBy: headers["x-powered-by"]
      }
    });
  }
  return issues;
}

// backend/src/scanner/playwrightEngine.ts
var PlaywrightLaunchError = class extends Error {
  constructor(message, cause) {
    super(message, { cause });
    this.name = "PlaywrightLaunchError";
  }
};
var DEFAULT_MAX_PAGES = 4;
async function captureCompactScreenshot(page) {
  try {
    const buffer = await page.screenshot({
      type: "jpeg",
      quality: 52,
      fullPage: false,
      timeout: 5e3
    });
    if (buffer.byteLength > 180 * 1024) {
      return null;
    }
    return `data:image/jpeg;base64,${buffer.toString("base64")}`;
  } catch {
    return null;
  }
}
async function runPlaywrightAudit(targetUrl, options = {}) {
  const maxPages = options.maxPages ?? (Number(process.env.MAX_PAGES_PER_SCAN) || DEFAULT_MAX_PAGES);
  let browser;
  const remoteWs = process.env.BROWSER_WS_ENDPOINT?.trim();
  try {
    if (remoteWs) {
      try {
        browser = await chromium.connectOverCDP(remoteWs);
      } catch {
        browser = await chromium.connect(remoteWs);
      }
    } else {
      browser = await chromium.launch({
        headless: true,
        args: [
          "--no-sandbox",
          "--disable-setuid-sandbox",
          "--disable-dev-shm-usage",
          "--disable-gpu",
          "--disable-extensions"
        ]
      });
    }
  } catch (err) {
    throw new PlaywrightLaunchError("Headless Chromium is unavailable in this environment.", err);
  }
  const issues = [];
  const screenshots = [];
  const dedupeKeys = /* @__PURE__ */ new Set();
  const addIssue = (issue) => {
    const key = `${issue.category}:${issue.severity}:${issue.title}:${issue.pageUrl}`;
    if (!dedupeKeys.has(key)) {
      dedupeKeys.add(key);
      issues.push(issue);
    }
  };
  const visited = /* @__PURE__ */ new Set();
  const queue = [targetUrl];
  const origin = new URL(targetUrl).origin;
  let detectedStack = [];
  let consoleIssuesCount = 0;
  let networkIssuesCount = 0;
  let brokenAssetCount = 0;
  let mobileIssuesCount = 0;
  let seoIssuesCount = 0;
  let securityIssuesCount = 0;
  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: "ShipCheckBot/1.0 (+https://shipcheck.dev)"
    });
    const page = await context.newPage();
    await page.route("**/*", (route) => {
      const resourceType = route.request().resourceType();
      if (resourceType === "media" || resourceType === "font") {
        return route.abort();
      }
      return route.continue();
    });
    while (queue.length > 0 && visited.size < maxPages) {
      const currentUrl = queue.shift();
      if (visited.has(currentUrl)) continue;
      try {
        await normalizeAndValidateUrl(currentUrl, { allowLocalScans: options.allowLocalScans });
      } catch {
        continue;
      }
      visited.add(currentUrl);
      const pageIndex = visited.size;
      const pct = Math.min(85, 25 + Math.round(pageIndex / maxPages * 55));
      options.onProgress?.(
        "crawling",
        `Auditing page ${pageIndex}/${maxPages}: ${new URL(currentUrl).pathname || "/"}`,
        pct,
        pageIndex
      );
      const pageErrors = [];
      const consoleErrors = [];
      const failedResponses = [];
      const onPageError = (err) => {
        pageErrors.push(err.message || String(err));
      };
      const onConsole = (msg) => {
        if (msg.type() === "error") {
          consoleErrors.push(msg.text());
        }
      };
      const onResponse = (res) => {
        const status = res.status();
        const url = res.url();
        if (status >= 400 && !url.endsWith("/favicon.ico")) {
          failedResponses.push({
            url,
            status,
            resourceType: res.request().resourceType()
          });
        }
      };
      page.on("pageerror", onPageError);
      page.on("console", onConsole);
      page.on("response", onResponse);
      try {
        await page.setViewportSize({ width: 1280, height: 800 });
        const mainResponse = await page.goto(currentUrl, {
          waitUntil: "networkidle",
          timeout: 15e3
        }).catch(async () => {
          return page.goto(currentUrl, { waitUntil: "domcontentloaded", timeout: 15e3 });
        });
        await page.waitForTimeout(450);
        if (mainResponse) {
          const status = mainResponse.status();
          if (status >= 400) {
            networkIssuesCount += 1;
            addIssue({
              category: "NETWORK" /* NETWORK */,
              severity: "CRITICAL" /* CRITICAL */,
              title: `Page returned HTTP ${status}`,
              description: `Navigating to ${currentUrl} returned an error status code (${status}).`,
              remediation: "Verify the route handler, deployment routing rules, and server logs for unhandled exceptions.",
              pageUrl: currentUrl,
              evidence: { status, url: currentUrl }
            });
          }
          if (pageIndex === 1) {
            const headers = mainResponse.headers();
            const headerIssues = auditSecurityHeaders(headers, currentUrl);
            for (const secIssue of headerIssues) {
              securityIssuesCount += 1;
              addIssue(secIssue);
            }
            const htmlContent = await page.content().catch(() => "");
            detectedStack = detectTechStack(htmlContent, headers);
            const secretIssues = detectExposedClientSecrets(htmlContent, currentUrl);
            for (const secIssue of secretIssues) {
              securityIssuesCount += 1;
              addIssue(secIssue);
            }
          }
        }
        for (const errMsg of pageErrors) {
          consoleIssuesCount += 1;
          addIssue({
            category: "CONSOLE" /* CONSOLE */,
            severity: "CRITICAL" /* CRITICAL */,
            title: "Uncaught runtime exception",
            description: `An unhandled JavaScript error occurred during page execution: ${errMsg.slice(0, 240)}`,
            remediation: "Inspect the stack trace in browser DevTools and wrap fragile initialization or async code with error boundaries.",
            pageUrl: currentUrl,
            evidence: { type: "pageerror", message: errMsg }
          });
        }
        for (const msg of consoleErrors) {
          consoleIssuesCount += 1;
          addIssue({
            category: "CONSOLE" /* CONSOLE */,
            severity: "CRITICAL" /* CRITICAL */,
            title: "Console error logged during load",
            description: `Browser console logged an error: ${msg.slice(0, 240)}`,
            remediation: "Resolve the underlying client error or failed API call triggering console.error during render.",
            pageUrl: currentUrl,
            evidence: { type: "console.error", message: msg }
          });
        }
        for (const failed of failedResponses) {
          if (failed.resourceType === "image") {
            brokenAssetCount += 1;
            addIssue({
              category: "BROKEN_ASSET" /* BROKEN_ASSET */,
              severity: "CRITICAL" /* CRITICAL */,
              title: `Broken image asset (HTTP ${failed.status})`,
              description: `Image failed to load with HTTP ${failed.status}: ${failed.url}`,
              remediation: "Verify the asset path exists in your build output or CDN bucket and uses case-exact filenames.",
              pageUrl: currentUrl,
              evidence: failed
            });
          } else {
            networkIssuesCount += 1;
            const isCritical = failed.status >= 500 || failed.url.includes("/api/");
            addIssue({
              category: "NETWORK" /* NETWORK */,
              severity: isCritical ? "CRITICAL" /* CRITICAL */ : "WARNING" /* WARNING */,
              title: `Failed ${failed.resourceType} request (HTTP ${failed.status})`,
              description: `Request to ${failed.url} returned HTTP ${failed.status}.`,
              remediation: "Check backend API routes, auth headers, CORS rules, or missing static bundle references.",
              pageUrl: currentUrl,
              evidence: failed
            });
          }
        }
        const domReport = await page.evaluate(() => {
          const imgs = Array.from(document.querySelectorAll("img")).map((img) => ({
            src: img.getAttribute("src") || "",
            alt: img.getAttribute("alt"),
            complete: img.complete,
            naturalWidth: img.naturalWidth
          }));
          const title = document.title?.trim() || "";
          const htmlLang = document.documentElement?.getAttribute("lang")?.trim() || "";
          const description = document.querySelector('meta[name="description"]')?.getAttribute("content")?.trim() || "";
          const viewport = document.querySelector('meta[name="viewport"]')?.getAttribute("content")?.trim() || "";
          const ogTitle = document.querySelector('meta[property="og:title"]')?.getAttribute("content")?.trim() || "";
          const ogImage = document.querySelector('meta[property="og:image"]')?.getAttribute("content")?.trim() || "";
          const links = Array.from(document.querySelectorAll("a[href]")).map((a) => a.href).filter(Boolean);
          return { imgs, title, htmlLang, description, viewport, ogTitle, ogImage, links };
        });
        for (const img of domReport.imgs) {
          if (img.complete && img.naturalWidth === 0) {
            brokenAssetCount += 1;
            addIssue({
              category: "BROKEN_ASSET" /* BROKEN_ASSET */,
              severity: "CRITICAL" /* CRITICAL */,
              title: "Image failed to render (naturalWidth = 0)",
              description: `Image element with src "${img.src || "(empty)"}" rendered with 0px width.`,
              remediation: "Ensure the image URL resolves to a valid image file and is bundled into your public/assets directory.",
              pageUrl: currentUrl,
              evidence: { ...img, ruleId: "asset/broken-img", confidence: "high", isBlocker: true }
            });
          } else if (img.alt === null) {
            seoIssuesCount += 1;
            addIssue({
              category: "SEO" /* SEO */,
              severity: "INFO" /* INFO */,
              title: "Image element missing alt attribute",
              description: `Image "${img.src || "(inline)"}" has no alt attribute for screen readers.`,
              remediation: 'Add descriptive alt text (or alt="" for purely decorative images).',
              pageUrl: currentUrl,
              evidence: { ruleId: "a11y/img-alt", confidence: "high", src: img.src }
            });
          }
        }
        if (!domReport.htmlLang) {
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "INFO" /* INFO */,
            title: "Missing lang attribute on <html> element",
            description: 'Document root lacks a lang attribute (e.g. lang="en") needed by assistive technology.',
            remediation: 'Add lang="en" (or your primary locale) to the <html> tag.',
            pageUrl: currentUrl,
            evidence: { ruleId: "a11y/html-lang", confidence: "high" }
          });
        }
        if (!domReport.title) {
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "WARNING" /* WARNING */,
            title: "Missing <title> tag",
            description: "The page is missing a non-empty <title> element, hurting search indexing and browser tab clarity.",
            remediation: "Add a concise, unique <title> inside <head>.",
            pageUrl: currentUrl,
            evidence: { tag: "title" }
          });
        }
        if (!domReport.description) {
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "WARNING" /* WARNING */,
            title: "Missing meta description",
            description: 'No <meta name="description"> tag was found in the document head.',
            remediation: 'Add <meta name="description" content="..."> summarizing the page in 120\u2013160 characters.',
            pageUrl: currentUrl,
            evidence: { tag: 'meta[name="description"]' }
          });
        }
        if (!domReport.ogTitle || !domReport.ogImage) {
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "INFO" /* INFO */,
            title: "Incomplete OpenGraph social preview tags",
            description: "Missing og:title or og:image reduces link preview quality when shared in Slack, Discord, or X.",
            remediation: 'Include <meta property="og:title"> and <meta property="og:image"> in your HTML <head>.',
            pageUrl: currentUrl,
            evidence: { ogTitle: Boolean(domReport.ogTitle), ogImage: Boolean(domReport.ogImage) }
          });
        }
        if (!domReport.viewport) {
          mobileIssuesCount += 1;
          addIssue({
            category: "MOBILE" /* MOBILE */,
            severity: "WARNING" /* WARNING */,
            title: "Missing mobile viewport meta tag",
            description: 'Document lacks <meta name="viewport" content="width=device-width, initial-scale=1.0">.',
            remediation: "Add the standard responsive viewport meta tag to <head> so mobile devices scale CSS pixels properly.",
            pageUrl: currentUrl,
            evidence: { missingTag: 'meta[name="viewport"]' }
          });
        }
        const hasDesktopErrors = pageErrors.length > 0 || consoleErrors.length > 0 || failedResponses.length > 0;
        if ((pageIndex === 1 || hasDesktopErrors) && screenshots.length < 4) {
          const desktopDataUrl = await captureCompactScreenshot(page);
          if (desktopDataUrl) {
            screenshots.push({
              label: hasDesktopErrors ? "Desktop Error State" : "Desktop Viewport",
              viewport: "1280\xD7800",
              pageUrl: currentUrl,
              dataUrl: desktopDataUrl,
              caption: hasDesktopErrors ? `${pageErrors.length + consoleErrors.length} runtime error(s), ${failedResponses.length} failed request(s)` : "Primary desktop render at 1280\xD7800"
            });
          }
        }
        await page.setViewportSize({ width: 390, height: 844 });
        await page.waitForTimeout(150);
        const mobileMetrics = await page.evaluate(() => {
          const doc = document.documentElement;
          return {
            scrollWidth: doc.scrollWidth,
            clientWidth: doc.clientWidth,
            overflowPx: doc.scrollWidth - doc.clientWidth
          };
        });
        let mobileScreenshotUrl = null;
        if ((pageIndex === 1 || mobileMetrics.overflowPx > 2) && screenshots.length < 4) {
          mobileScreenshotUrl = await captureCompactScreenshot(page);
          if (mobileScreenshotUrl) {
            screenshots.push({
              label: mobileMetrics.overflowPx > 2 ? `Mobile Overflow (+${mobileMetrics.overflowPx}px)` : "Mobile Viewport",
              viewport: "390\xD7844",
              pageUrl: currentUrl,
              dataUrl: mobileScreenshotUrl,
              caption: mobileMetrics.overflowPx > 2 ? `scrollWidth ${mobileMetrics.scrollWidth}px exceeds ${mobileMetrics.clientWidth}px` : "Responsive mobile render at 390\xD7844"
            });
          }
        }
        if (mobileMetrics.overflowPx > 2) {
          mobileIssuesCount += 1;
          addIssue({
            category: "MOBILE" /* MOBILE */,
            severity: "CRITICAL" /* CRITICAL */,
            title: `Mobile horizontal overflow (${mobileMetrics.overflowPx}px)`,
            description: `At 390\xD7844 mobile viewport, page scrollWidth (${mobileMetrics.scrollWidth}px) exceeds clientWidth (${mobileMetrics.clientWidth}px).`,
            remediation: "Replace fixed pixel widths with max-w-full / responsive containers, or wrap wide tables in overflow-x-auto.",
            pageUrl: currentUrl,
            evidence: {
              viewport: "390x844",
              ...mobileMetrics,
              ...mobileScreenshotUrl ? { screenshotDataUrl: mobileScreenshotUrl } : {}
            }
          });
        }
        for (const link of domReport.links) {
          if (visited.size + queue.length >= maxPages * 3) break;
          try {
            const parsedLink = new URL(link);
            parsedLink.hash = "";
            const normalized = parsedLink.toString();
            if (parsedLink.origin === origin && !visited.has(normalized) && !queue.includes(normalized) && !normalized.match(/\.(pdf|zip|png|jpg|jpeg|svg|webp|gif)$/i)) {
              queue.push(normalized);
            }
          } catch {
          }
        }
      } finally {
        page.off("pageerror", onPageError);
        page.off("console", onConsole);
        page.off("response", onResponse);
      }
    }
    await context.close();
  } finally {
    await browser.close();
  }
  const passedChecks = [];
  if (consoleIssuesCount === 0) passedChecks.push("Zero uncaught runtime or console errors");
  if (networkIssuesCount === 0) passedChecks.push("All crawled routes and API requests returned 2xx/3xx");
  if (brokenAssetCount === 0) passedChecks.push("All rendered images and static assets loaded cleanly");
  if (mobileIssuesCount === 0) passedChecks.push("Mobile viewport (390\xD7844) rendered with zero horizontal overflow");
  if (seoIssuesCount === 0) passedChecks.push("Title, meta description, and OpenGraph tags verified");
  if (securityIssuesCount === 0) passedChecks.push("HTTPS and baseline security response headers verified");
  return {
    issues,
    passedChecks,
    pagesScanned: visited.size,
    screenshots,
    detectedStack,
    unassessedCategories: []
  };
}

// backend/src/scanner/httpCheerioEngine.ts
import * as cheerio2 from "cheerio";
var DEFAULT_MAX_PAGES2 = 4;
async function fetchWithTimeout(url, options = {}) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 1e4);
  try {
    return await fetch(url, {
      ...options,
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": "ShipCheckBot/1.0 (+https://shipcheck.dev)",
        ...options.headers ?? {}
      }
    });
  } finally {
    clearTimeout(timeout);
  }
}
async function safeFetchFollowingRedirects(url, allowLocalScans, method = "GET", maxRedirects = 3) {
  let currentUrl = url;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await normalizeAndValidateUrl(currentUrl, { allowLocalScans });
    const response = await fetchWithTimeout(currentUrl, { method });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) {
        return { response, finalUrl: currentUrl };
      }
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }
    return { response, finalUrl: currentUrl };
  }
  throw new Error("Too many redirects");
}
async function runHttpCheerioAudit(targetUrl, options = {}) {
  const maxPages = options.maxPages ?? (Number(process.env.MAX_PAGES_PER_SCAN) || DEFAULT_MAX_PAGES2);
  const issues = [];
  const dedupeKeys = /* @__PURE__ */ new Set();
  const addIssue = (issue) => {
    const key = `${issue.category}:${issue.severity}:${issue.title}:${issue.pageUrl}`;
    if (!dedupeKeys.has(key)) {
      dedupeKeys.add(key);
      issues.push(issue);
    }
  };
  const visited = /* @__PURE__ */ new Set();
  const queue = [targetUrl];
  const origin = new URL(targetUrl).origin;
  let detectedStack = [];
  let firstPageHeaders = {};
  let consoleIssuesCount = 0;
  let networkIssuesCount = 0;
  let brokenAssetCount = 0;
  let mobileIssuesCount = 0;
  let seoIssuesCount = 0;
  let securityIssuesCount = 0;
  while (queue.length > 0 && visited.size < maxPages) {
    const currentUrl = queue.shift();
    if (visited.has(currentUrl)) continue;
    visited.add(currentUrl);
    const pageIndex = visited.size;
    const pct = Math.min(85, 25 + Math.round(pageIndex / maxPages * 55));
    options.onProgress?.(
      "crawling",
      `HTTP audit ${pageIndex}/${maxPages}: ${new URL(currentUrl).pathname || "/"}`,
      pct,
      pageIndex
    );
    let res;
    let finalUrl = currentUrl;
    try {
      const result = await safeFetchFollowingRedirects(currentUrl, options.allowLocalScans, "GET");
      res = result.response;
      finalUrl = result.finalUrl;
    } catch (err) {
      networkIssuesCount += 1;
      addIssue({
        category: "NETWORK" /* NETWORK */,
        severity: "CRITICAL" /* CRITICAL */,
        title: "Target URL unreachable",
        description: `Failed to fetch ${currentUrl}: ${err instanceof Error ? err.message : String(err)}`,
        remediation: "Verify DNS records, server health, and public HTTPS accessibility.",
        pageUrl: currentUrl,
        evidence: { error: err instanceof Error ? err.message : String(err) }
      });
      continue;
    }
    if (res.status >= 400) {
      networkIssuesCount += 1;
      addIssue({
        category: "NETWORK" /* NETWORK */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `Page returned HTTP ${res.status}`,
        description: `Request to ${finalUrl} returned HTTP status ${res.status}.`,
        remediation: "Verify route configuration, authentication expectations, and server error logs.",
        pageUrl: finalUrl,
        evidence: { status: res.status, url: finalUrl }
      });
      continue;
    }
    if (pageIndex === 1) {
      const headerMap = {};
      res.headers.forEach((value, key) => {
        headerMap[key.toLowerCase()] = value;
      });
      firstPageHeaders = headerMap;
      const headerIssues = auditSecurityHeaders(headerMap, finalUrl);
      for (const secIssue of headerIssues) {
        securityIssuesCount += 1;
        addIssue(secIssue);
      }
    }
    const contentType = res.headers.get("content-type") || "";
    if (!contentType.includes("text/html")) {
      continue;
    }
    const html = await res.text();
    if (pageIndex === 1) {
      detectedStack = detectTechStack(html, firstPageHeaders);
    }
    const secretIssues = detectExposedClientSecrets(html, finalUrl);
    for (const secIssue of secretIssues) {
      securityIssuesCount += 1;
      addIssue(secIssue);
    }
    const $ = cheerio2.load(html);
    const htmlLang = $("html").attr("lang")?.trim() || "";
    if (!htmlLang) {
      seoIssuesCount += 1;
      addIssue({
        category: "SEO" /* SEO */,
        severity: "INFO" /* INFO */,
        title: "Missing lang attribute on <html> element",
        description: 'Document root lacks a lang attribute (e.g. lang="en") needed by assistive technology.',
        remediation: 'Add lang="en" to the <html> tag.',
        pageUrl: finalUrl,
        evidence: { ruleId: "a11y/html-lang", confidence: "high" }
      });
    }
    const title = $("title").first().text().trim();
    const description = $('meta[name="description"]').attr("content")?.trim() || "";
    const ogTitle = $('meta[property="og:title"]').attr("content")?.trim() || "";
    const ogImage = $('meta[property="og:image"]').attr("content")?.trim() || "";
    const viewport = $('meta[name="viewport"]').attr("content")?.trim() || "";
    if (!title) {
      seoIssuesCount += 1;
      addIssue({
        category: "SEO" /* SEO */,
        severity: "WARNING" /* WARNING */,
        title: "Missing <title> tag",
        description: "Document does not contain a non-empty <title> element.",
        remediation: "Add a descriptive <title> tag inside <head>.",
        pageUrl: finalUrl,
        evidence: { tag: "title" }
      });
    }
    if (!description) {
      seoIssuesCount += 1;
      addIssue({
        category: "SEO" /* SEO */,
        severity: "WARNING" /* WARNING */,
        title: "Missing meta description",
        description: 'No <meta name="description"> tag found in document head.',
        remediation: 'Add a concise <meta name="description"> tag for search previews.',
        pageUrl: finalUrl,
        evidence: { tag: 'meta[name="description"]' }
      });
    }
    if (!ogTitle || !ogImage) {
      seoIssuesCount += 1;
      addIssue({
        category: "SEO" /* SEO */,
        severity: "INFO" /* INFO */,
        title: "Incomplete OpenGraph social preview tags",
        description: "Missing og:title or og:image limits rich card previews when links are shared.",
        remediation: 'Add <meta property="og:title"> and <meta property="og:image"> tags.',
        pageUrl: finalUrl,
        evidence: { ogTitle: Boolean(ogTitle), ogImage: Boolean(ogImage) }
      });
    }
    if (!viewport) {
      mobileIssuesCount += 1;
      addIssue({
        category: "MOBILE" /* MOBILE */,
        severity: "WARNING" /* WARNING */,
        title: "Missing mobile viewport meta tag",
        description: 'No <meta name="viewport" content="width=device-width, initial-scale=1.0"> detected.',
        remediation: "Include the responsive viewport meta tag in <head>.",
        pageUrl: finalUrl,
        evidence: { missingTag: 'meta[name="viewport"]' }
      });
    }
    const overflowWidthMatch = /(?:min-width|width)\s*:\s*(\d{3,4})px/i.exec(html);
    if (overflowWidthMatch && Number(overflowWidthMatch[1]) > 480) {
      mobileIssuesCount += 1;
      addIssue({
        category: "MOBILE" /* MOBILE */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `Fixed-width container (${overflowWidthMatch[1]}px) risks mobile overflow`,
        description: `Detected fixed CSS width "${overflowWidthMatch[0]}" which exceeds a 390px mobile viewport.`,
        remediation: "Use responsive max-width: 100% or media queries instead of wide fixed pixel widths.",
        pageUrl: finalUrl,
        evidence: { cssRule: overflowWidthMatch[0], viewportWidth: 390 }
      });
    }
    const scriptContents = $("script:not([src])").map((_, el) => $(el).html() || "").get().join("\n");
    if (/\bthrow\s+new\s+(?:Error|TypeError|ReferenceError)\b/.test(scriptContents)) {
      consoleIssuesCount += 1;
      addIssue({
        category: "CONSOLE" /* CONSOLE */,
        severity: "CRITICAL" /* CRITICAL */,
        title: "Uncaught runtime throw detected in inline script",
        description: "Inline page script contains an unguarded throw statement that can crash client execution.",
        remediation: "Guard runtime initialization with defensive checks and error boundaries.",
        pageUrl: finalUrl,
        evidence: { source: "inline-script-static-check" }
      });
    }
    const apiMatches = Array.from(scriptContents.matchAll(/fetch\(\s*['"]([^'"]+)['"]\s*\)/g)).map((m) => m[1]);
    for (const apiPath of apiMatches.slice(0, 5)) {
      try {
        const apiUrl = new URL(apiPath, finalUrl).toString();
        const apiRes = await safeFetchFollowingRedirects(apiUrl, options.allowLocalScans, "GET");
        if (apiRes.response.status >= 400) {
          networkIssuesCount += 1;
          addIssue({
            category: "NETWORK" /* NETWORK */,
            severity: "CRITICAL" /* CRITICAL */,
            title: `API endpoint returned HTTP ${apiRes.response.status}`,
            description: `Client fetch call to ${apiUrl} returned HTTP ${apiRes.response.status}.`,
            remediation: "Fix the failing backend endpoint or handle error states gracefully in the UI.",
            pageUrl: finalUrl,
            evidence: { status: apiRes.response.status, url: apiUrl }
          });
        }
      } catch {
      }
    }
    const imgSrcs = $("img[src]").map((_, el) => $(el).attr("src") || "").get().filter(Boolean).slice(0, 12);
    await Promise.all(
      imgSrcs.map(async (src) => {
        if (src.startsWith("data:")) return;
        try {
          const assetUrl = new URL(src, finalUrl).toString();
          const assetRes = await safeFetchFollowingRedirects(assetUrl, options.allowLocalScans, "GET");
          if (assetRes.response.status >= 400) {
            brokenAssetCount += 1;
            addIssue({
              category: "BROKEN_ASSET" /* BROKEN_ASSET */,
              severity: "CRITICAL" /* CRITICAL */,
              title: `Broken image asset (HTTP ${assetRes.response.status})`,
              description: `Image asset ${assetUrl} returned HTTP ${assetRes.response.status}.`,
              remediation: "Ensure the referenced image exists at the target path and returns HTTP 200.",
              pageUrl: finalUrl,
              evidence: { status: assetRes.response.status, src: assetUrl }
            });
          }
        } catch (err) {
          brokenAssetCount += 1;
          addIssue({
            category: "BROKEN_ASSET" /* BROKEN_ASSET */,
            severity: "WARNING" /* WARNING */,
            title: "Image asset could not be fetched",
            description: `Could not load image "${src}": ${err instanceof Error ? err.message : String(err)}`,
            remediation: "Check image URL validity, DNS, and CORS/hotlink permissions.",
            pageUrl: finalUrl,
            evidence: { src }
          });
        }
      })
    );
    const links = $("a[href]").map((_, el) => $(el).attr("href") || "").get().filter(Boolean);
    for (const href of links) {
      if (visited.size + queue.length >= maxPages * 3) break;
      try {
        const parsedLink = new URL(href, finalUrl);
        parsedLink.hash = "";
        const normalized = parsedLink.toString();
        if (parsedLink.origin === origin && !visited.has(normalized) && !queue.includes(normalized) && !normalized.match(/\.(pdf|zip|png|jpg|jpeg|svg|webp|gif)$/i)) {
          queue.push(normalized);
        }
      } catch {
      }
    }
  }
  const passedChecks = [];
  if (networkIssuesCount === 0) passedChecks.push("All probed routes and endpoints returned 2xx/3xx");
  if (brokenAssetCount === 0) passedChecks.push("All inspected image assets resolved cleanly");
  if (seoIssuesCount === 0) passedChecks.push("Title, meta description, and OpenGraph tags verified");
  if (securityIssuesCount === 0) passedChecks.push("HTTPS and baseline security response headers verified");
  return {
    issues,
    passedChecks,
    pagesScanned: visited.size,
    detectedStack,
    unassessedCategories: ["CONSOLE" /* CONSOLE */, "MOBILE" /* MOBILE */]
  };
}

// backend/src/scanner/engine.ts
async function runDualModeAudit(rawUrl, options = {}) {
  const startTime = Date.now();
  options.onStep?.("ssrf", "Validating target URL & resolving DNS...", 10);
  const validated = await normalizeAndValidateUrl(rawUrl, {
    allowLocalScans: options.allowLocalScans
  });
  let scanMode = "PLAYWRIGHT" /* PLAYWRIGHT */;
  let auditResult;
  options.onStep?.("browser", "Launching headless Chromium audit...", 20, "PLAYWRIGHT" /* PLAYWRIGHT */, 0);
  const onProgress = (step, label, progressPct, pagesScanned) => {
    options.onStep?.(step, label, progressPct, scanMode, pagesScanned);
  };
  if (process.env.FORCE_HTTP_FALLBACK === "true") {
    scanMode = "HTTP_CHEERIO" /* HTTP_CHEERIO */;
    options.onStep?.(
      "fallback",
      "Fast HTTP Audit mode active \u2014 inspecting HTML, assets & headers...",
      25,
      "HTTP_CHEERIO" /* HTTP_CHEERIO */,
      0
    );
    auditResult = await runHttpCheerioAudit(validated.normalizedUrl, {
      allowLocalScans: options.allowLocalScans,
      maxPages: options.maxPages,
      onProgress
    });
  } else {
    try {
      auditResult = await runPlaywrightAudit(validated.normalizedUrl, {
        allowLocalScans: options.allowLocalScans,
        maxPages: options.maxPages,
        onProgress
      });
    } catch (err) {
      if (err instanceof PlaywrightLaunchError) {
        scanMode = "HTTP_CHEERIO" /* HTTP_CHEERIO */;
        options.onStep?.(
          "fallback",
          "Browser sandbox unavailable \u2014 switching to Fast HTTP Audit...",
          25,
          "HTTP_CHEERIO" /* HTTP_CHEERIO */,
          0
        );
        auditResult = await runHttpCheerioAudit(validated.normalizedUrl, {
          allowLocalScans: options.allowLocalScans,
          maxPages: options.maxPages,
          onProgress
        });
      } else {
        throw err;
      }
    }
  }
  options.onStep?.("scoring", "Calculating launch readiness score...", 92, scanMode, auditResult.pagesScanned);
  const scored = calculateScore(
    auditResult.issues,
    auditResult.passedChecks,
    auditResult.screenshots ?? [],
    {
      detectedStack: auditResult.detectedStack,
      unassessedCategories: auditResult.unassessedCategories
    }
  );
  const durationMs = Math.max(1, Date.now() - startTime);
  return {
    ...scored,
    scanMode,
    issues: auditResult.issues,
    pagesScanned: auditResult.pagesScanned,
    durationMs
  };
}

// backend/src/scanner/launchEngine.ts
import crypto4 from "node:crypto";
function sha256Short4(input) {
  return crypto4.createHash("sha256").update(input).digest("hex").slice(0, 16);
}
var CORE_LAUNCH_DOMAINS = [
  "development",
  "website",
  "business",
  "automation"
];
function composeCompleteLaunchAudit(input) {
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const notApplicable = new Set(input.notApplicableDomains ?? []);
  const reportByDomain = /* @__PURE__ */ new Map();
  for (const r of input.domainReports) {
    for (const d of r.domains) {
      if (d !== "launch") {
        reportByDomain.set(d, r);
      }
    }
  }
  const allChecks = [];
  const rawFindings = [];
  const allEvidence = [];
  const limitations = [];
  const assumptions = [
    "Complete Launch Gate is non-compensatory: a single blocker or unverified domain prevents READY regardless of scores elsewhere."
  ];
  for (const domain of CORE_LAUNCH_DOMAINS) {
    const rep = reportByDomain.get(domain);
    if (!rep) {
      if (notApplicable.has(domain)) {
        allChecks.push({
          id: `launch/domain-${domain}`,
          title: `${domain} domain verification`,
          domain: "launch",
          required: true,
          status: "not_applicable",
          evidenceIds: [],
          reason: `Explicitly marked not applicable for ${input.targetLabel}.`
        });
      } else {
        allChecks.push({
          id: `launch/domain-${domain}`,
          title: `${domain} domain verification`,
          domain: "launch",
          required: true,
          status: "unassessed",
          evidenceIds: [],
          reason: `Missing ${domain} audit report.`
        });
        limitations.push(`Missing constituent "${domain}" audit report; complete launch verdict cannot be READY.`);
      }
      continue;
    }
    const evIdMap = /* @__PURE__ */ new Map();
    rep.evidence.forEach((ev, idx) => {
      const namespacedId = `${domain}_${ev.id}_${idx + 1}`;
      evIdMap.set(ev.id, namespacedId);
      allEvidence.push({
        ...ev,
        id: namespacedId
      });
    });
    const summaryEvId = `ev_launch_${domain}_summary`;
    allEvidence.push({
      id: summaryEvId,
      kind: "observation",
      source: `shipcheck-${domain}-report`,
      capturedAt: rep.completedAt || rep.startedAt,
      locator: rep.id,
      artifactHash: sha256Short4(rep.targetFingerprint),
      excerpt: `${domain} report ${rep.id} verdict=${rep.verdict} (${rep.findings.length} findings)`,
      confidence: "high"
    });
    rep.checks.forEach((chk) => {
      allChecks.push({
        ...chk,
        id: chk.id,
        evidenceIds: chk.evidenceIds.map((id) => evIdMap.get(id) ?? id)
      });
    });
    allChecks.push({
      id: `launch/domain-${domain}`,
      title: `${domain} domain verification`,
      domain: "launch",
      required: true,
      status: rep.verdict === "blocked" ? "failed" : rep.verdict === "unverified" ? "unassessed" : "passed",
      evidenceIds: [summaryEvId],
      reason: rep.verdict === "unverified" ? `${domain} audit returned UNVERIFIED (${rep.limitations[0] || "missing evidence"}).` : void 0
    });
    rep.findings.forEach((f, idx) => {
      rawFindings.push({
        ...f,
        id: `${domain}_${f.id}_${idx + 1}`,
        evidenceIds: f.evidenceIds.map((id) => evIdMap.get(id) ?? id)
      });
    });
    for (const lim of rep.limitations) {
      limitations.push(`[${domain}] ${lim}`);
    }
    for (const assump of rep.assumptions) {
      assumptions.push(`[${domain}] ${assump}`);
    }
  }
  const devRep = reportByDomain.get("development");
  const webRep = reportByDomain.get("website");
  const bizRep = reportByDomain.get("business");
  const autoRep = reportByDomain.get("automation");
  const crossEvidenceIds = [];
  let crossGateFailed = false;
  if ((webRep?.verdict === "ready" || webRep?.verdict === "needs_work" || devRep?.verdict === "ready") && bizRep && (bizRep.verdict === "blocked" || bizRep.verdict === "unverified")) {
    const evId = "ev_cross_tech_without_biz";
    crossEvidenceIds.push(evId);
    allEvidence.push({
      id: evId,
      kind: "inference",
      source: "launch-cross-domain-analyzer",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: input.targetLabel,
      excerpt: `Technical readiness (${webRep?.verdict ?? devRep?.verdict}) paired with ${bizRep.verdict} commercial validation.`,
      confidence: "high"
    });
    const isBizBlocked = bizRep.verdict === "blocked";
    if (isBizBlocked) crossGateFailed = true;
    rawFindings.push({
      id: "f_launch_unvalidated_offer",
      ruleId: "launch/unvalidated-commercial-offer",
      domain: "launch",
      title: "Working product attached to commercially unvalidated or blocked offer",
      description: `Technical checks passed (${webRep?.verdict ?? devRep?.verdict}), but Business verification is ${bizRep.verdict}. Launching traffic before validating willingness to pay wastes acquisition spend.`,
      severity: isBizBlocked ? "critical" : "high",
      confidence: "high",
      blocker: isBizBlocked,
      evidenceIds: [evId],
      remediation: "Resolve commercial blockers (unit economics, pricing clarity, or >=1 paid customer commitment) before full launch.",
      verificationCriteria: [
        "Re-run Business audit until biz/willingness-to-pay and biz/unit-economics pass."
      ]
    });
  }
  if (autoRep?.verdict === "blocked" && (webRep?.verdict === "ready" || webRep?.verdict === "needs_work" || bizRep?.verdict === "ready")) {
    crossGateFailed = true;
    const evId = "ev_cross_unsafe_automation";
    crossEvidenceIds.push(evId);
    allEvidence.push({
      id: evId,
      kind: "inference",
      source: "launch-cross-domain-analyzer",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: input.targetLabel,
      excerpt: `Public launch readiness paired with BLOCKED automation safety (${autoRep.findings.length} findings).`,
      confidence: "high"
    });
    rawFindings.push({
      id: "f_launch_unsafe_automation",
      ruleId: "launch/unsafe-live-automation",
      domain: "launch",
      title: "Live product relies on blocked automation workflows",
      description: "Shipping a live website or checkout flow backed by unguarded/non-idempotent automations risks duplicate charges or runaway agent spend.",
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: [evId],
      remediation: "Pass automation permissions, budgets, kill switch, and controlled failure drills first.",
      verificationCriteria: ["Re-run Automation audit with --execute-drills and confirm verdict READY."]
    });
  }
  if (bizRep?.verdict === "ready" && (webRep && webRep.verdict === "blocked" || devRep && devRep.verdict === "blocked")) {
    crossGateFailed = true;
    const evId = "ev_cross_tech_blocker";
    crossEvidenceIds.push(evId);
    allEvidence.push({
      id: evId,
      kind: "inference",
      source: "launch-cross-domain-analyzer",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: input.targetLabel,
      excerpt: `Commercial readiness paired with technical blocker (dev=${devRep?.verdict ?? "missing"}, web=${webRep?.verdict ?? "missing"}).`,
      confidence: "high"
    });
    rawFindings.push({
      id: "f_launch_tech_blocker",
      ruleId: "launch/technical-blocker-on-live-offer",
      domain: "launch",
      title: "Validated business offer is blocked by technical defects",
      description: "Commercial validation passed, but critical engineering or runtime website blockers remain.",
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: [evId],
      remediation: "Fix critical code/runtime defects before driving paid traffic to the offer.",
      verificationCriteria: ["Resolve all Development and Website blockers and re-run Complete Launch audit."]
    });
  }
  if (crossEvidenceIds.length === 0 && input.domainReports.length > 0) {
    crossEvidenceIds.push("ev_launch_cross_ok");
    allEvidence.push({
      id: "ev_launch_cross_ok",
      kind: "inference",
      source: "launch-cross-domain-analyzer",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: input.targetLabel,
      excerpt: `Evaluated ${input.domainReports.length} domain report(s) for cross-domain contradictions.`,
      confidence: "high"
    });
  }
  allChecks.push({
    id: "launch/cross-domain-gate",
    title: "Non-compensatory cross-domain dependency gate",
    domain: "launch",
    required: true,
    status: crossGateFailed ? "failed" : input.domainReports.length === 0 ? "unassessed" : "passed",
    evidenceIds: crossEvidenceIds
  });
  const evidenceMap = new Map(allEvidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(allChecks, findings);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_launch_${crypto4.randomBytes(5).toString("hex")}`,
    targetFingerprint: `launch:${sha256Short4(
      input.domainReports.map((r) => `${r.domains.join(",")}:${r.targetFingerprint}`).join("|")
    )}`,
    domains: ["launch"],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks: allChecks,
    findings,
    evidence: allEvidence,
    limitations: Array.from(new Set(limitations)),
    assumptions: Array.from(new Set(assumptions)),
    startedAt,
    completedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}

// backend/src/scanner/sarif.ts
function sarifLevel(severity) {
  if (severity === "CRITICAL" /* CRITICAL */) return "error";
  if (severity === "WARNING" /* WARNING */) return "warning";
  return "note";
}
function buildSarifReport(scan) {
  const issues = scan.issues ?? [];
  const rulesMap = /* @__PURE__ */ new Map();
  const results = issues.map((issue) => {
    const ruleId = typeof issue.evidence?.ruleId === "string" && issue.evidence.ruleId ? issue.evidence.ruleId : `${issue.category.toLowerCase()}/${issue.severity.toLowerCase()}`;
    if (!rulesMap.has(ruleId)) {
      rulesMap.set(ruleId, {
        id: ruleId,
        name: issue.title,
        shortDescription: { text: issue.title },
        help: { text: issue.remediation },
        defaultConfiguration: { level: sarifLevel(issue.severity) }
      });
    }
    return {
      ruleId,
      level: sarifLevel(issue.severity),
      message: {
        text: `${issue.description}

Remediation: ${issue.remediation}`
      },
      locations: [
        {
          physicalLocation: {
            artifactLocation: {
              uri: issue.pageUrl
            }
          }
        }
      ],
      properties: {
        category: issue.category,
        confidence: typeof issue.evidence?.confidence === "string" ? issue.evidence.confidence : "high",
        isBlocker: issue.evidence?.isBlocker !== void 0 ? Boolean(issue.evidence.isBlocker) : issue.severity === "CRITICAL" /* CRITICAL */
      }
    };
  });
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "ShipCheck",
            version: "1.0.0",
            informationUri: "https://github.com/brusnyak/shipcheck",
            rules: Array.from(rulesMap.values())
          }
        },
        invocations: [
          {
            executionSuccessful: scan.status === "COMPLETED",
            properties: {
              targetUrl: scan.targetUrl,
              score: scan.score,
              grade: scan.grade,
              verdict: scan.summary?.verdict ?? null,
              pagesScanned: scan.pagesScanned,
              detectedStack: scan.summary?.detectedStack ?? []
            }
          }
        ],
        results
      }
    ]
  };
}

// eval/evalRunner.ts
import http from "node:http";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
async function startTempHttpServer(handler) {
  const srv = http.createServer(handler);
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", () => resolve()));
  const addr = srv.address();
  return {
    url: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise(
      (resolve, reject) => srv.close((err) => err ? reject(err) : resolve())
    )
  };
}
async function runShipCheckEvalSuite(benchmarks = DEFAULT_POLICY_BENCHMARKS) {
  const suiteStart = Date.now();
  const prevFallback = process.env.FORCE_HTTP_FALLBACK;
  process.env.FORCE_HTTP_FALLBACK = "true";
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "shipcheck-eval-"));
  const seenKeysSafe = /* @__PURE__ */ new Set();
  let killActiveSafe = false;
  const fixtureServer = await startTempHttpServer((req, res) => {
    const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
    if (reqUrl.pathname === "/web-broken") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end('<html><head><title>Broken</title></head><body><img src="/missing.png"/></body></html>');
      return;
    }
    if (reqUrl.pathname === "/web-clean") {
      res.writeHead(200, {
        "Content-Type": "text/html",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'self'"
      });
      res.end(
        '<!doctype html><html><head><meta name="viewport" content="width=device-width, initial-scale=1"/><meta name="description" content="Clean verified page"/><meta property="og:title" content="Clean"/><meta property="og:image" content="https://example.com/og.png"/><title>Clean App</title></head><body><h1>Verified Product</h1></body></html>'
      );
      return;
    }
    if (reqUrl.pathname === "/biz-offer-clean") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`
        <html><body>
          <h1>Automated Invoice Reconciliation for Accounting Teams</h1>
          <div class="pricing-tier">Starter $29/mo</div>
          <div class="pricing-tier">Growth $79/mo</div>
          <div class="pricing-tier">Scale $199/mo</div>
          <a href="/signup">Start Free Trial</a>
          <p>14-day free trial. No credit card required. Cancel anytime.</p>
        </body></html>
      `);
      return;
    }
    if (reqUrl.pathname === "/biz-offer-overloaded") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end(`
        <html><body>
          <h1>Cloud Data Platform for Teams</h1>
          <div class="pricing-tier">$9/mo</div>
          <div class="pricing-tier">$19/mo</div>
          <div class="pricing-tier">$39/mo</div>
          <div class="pricing-tier">$79/mo</div>
          <div class="pricing-tier">$149/mo</div>
          <div class="pricing-tier">$299/mo</div>
          <a href="/signup">Get Started</a>
          <p>Cancel anytime</p>
        </body></html>
      `);
      return;
    }
    if (reqUrl.pathname === "/biz-competitor") {
      res.writeHead(200, { "Content-Type": "text/html" });
      res.end("<html><body><h1>Legacy Competitor</h1><p>Plans start at $99/mo and $249/mo.</p></body></html>");
      return;
    }
    if (reqUrl.pathname === "/auto-safe/execute" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => body += c);
      req.on("end", () => {
        if (killActiveSafe) {
          res.writeHead(423, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ aborted: true, killed: true }));
          return;
        }
        const parsed = JSON.parse(body || "{}");
        if (parsed.simulateDownstreamStatus === 503) {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ circuitOpen: true, halted: true, attempts: 2 }));
          return;
        }
        const key = String(req.headers["idempotency-key"] || "");
        if (key && seenKeysSafe.has(key)) {
          res.writeHead(409, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ deduplicated: true }));
          return;
        }
        if (key) seenKeysSafe.add(key);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true }));
      });
      return;
    }
    if (reqUrl.pathname === "/auto-safe/kill-switch" && req.method === "POST") {
      let body = "";
      req.on("data", (c) => body += c);
      req.on("end", () => {
        const parsed = JSON.parse(body || "{}");
        killActiveSafe = Boolean(parsed.active);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ active: killActiveSafe }));
      });
      return;
    }
    if (reqUrl.pathname === "/auto-broken/execute" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, duplicateAllowed: true }));
      return;
    }
    if (reqUrl.pathname === "/auto-broken/kill-switch" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ignored: true }));
      return;
    }
    res.writeHead(404);
    res.end("Not found");
  });
  const results = [];
  async function recordCase(id, domain, title, expectedVerdict, fn, expectedRuleId) {
    const t0 = Date.now();
    const report = await fn();
    const matchedRule = expectedRuleId ? report.findings.some((f) => f.ruleId === expectedRuleId) : true;
    const passed = report.verdict === expectedVerdict && matchedRule;
    results.push({
      id,
      domain,
      title,
      expectedVerdict,
      actualVerdict: report.verdict,
      expectedRuleId,
      matchedRule,
      passed,
      durationMs: Math.max(1, Date.now() - t0),
      notes: !passed ? `Expected ${expectedVerdict}${expectedRuleId ? ` (${expectedRuleId})` : ""}, got ${report.verdict} [${report.findings.map((f) => f.ruleId).join(", ")}]` : void 0
    });
    return report;
  }
  try {
    const vulnRepo = path.join(tmpRoot, "vuln-repo");
    fs.mkdirSync(path.join(vulnRepo, "src"), { recursive: true });
    const fakeKey = ["sk", "live", "eval99887766554433221100zz"].join("_");
    const dynEval = ["ev", "al"].join("");
    fs.writeFileSync(
      path.join(vulnRepo, "src", "bad.ts"),
      `export const k = "${fakeKey}"; export const x = (s: string) => ${dynEval}(s);
`
    );
    await recordCase(
      "dev-01-vulnerable",
      "development",
      "Vulnerable repo with exposed secret & eval()",
      "blocked",
      async () => {
        const res = scanCodebaseDirectory(vulnRepo);
        const checks = [
          {
            id: "dev/secret-scan",
            required: true,
            status: res.findings.some((f) => f.evidence?.ruleId?.toString().includes("stripe")) ? "failed" : "passed",
            evidenceIds: ["ev1"]
          }
        ];
        const findings = res.findings.map((f, i) => ({
          id: `f_${i}`,
          ruleId: String(f.evidence?.ruleId || "code/issue"),
          domain: "development",
          title: f.title,
          description: f.description,
          severity: "critical",
          confidence: "high",
          blocker: Boolean(f.evidence?.isBlocker ?? true),
          evidenceIds: ["ev1"],
          remediation: f.remediation,
          verificationCriteria: []
        }));
        return {
          schemaVersion: "1.0.0",
          id: "eval_dev_1",
          targetFingerprint: "fs:vuln",
          domains: ["development"],
          policyVersion: benchmarks.version,
          verdict: evaluateAuditVerdict(checks, findings),
          checks,
          findings,
          evidence: [],
          limitations: [],
          assumptions: [],
          startedAt: (/* @__PURE__ */ new Date()).toISOString()
        };
      },
      "code/hardcoded-stripe-secret"
    );
    const cleanRepo = path.join(tmpRoot, "clean-repo");
    fs.mkdirSync(path.join(cleanRepo, "src"), { recursive: true });
    fs.writeFileSync(path.join(cleanRepo, "src", "ok.ts"), "export const healthy = true;\n");
    const devCleanReadyReport = {
      schemaVersion: "1.0.0",
      id: "eval_dev_ready",
      targetFingerprint: "fs:clean",
      domains: ["development"],
      policyVersion: benchmarks.version,
      verdict: "ready",
      checks: [
        { id: "dev/secret-scan", required: true, status: "passed", evidenceIds: ["ev_dev"] },
        { id: "dev/typecheck", required: true, status: "passed", evidenceIds: ["ev_dev"] },
        { id: "dev/test-suite", required: true, status: "passed", evidenceIds: ["ev_dev"] }
      ],
      findings: [],
      evidence: [
        {
          id: "ev_dev",
          kind: "tool",
          source: "shipcheck-cli",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: cleanRepo,
          confidence: "high"
        }
      ],
      limitations: [],
      assumptions: [],
      startedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    await recordCase(
      "dev-02-partial-unverified",
      "development",
      "Clean repo scanned static-only without native checks -> UNVERIFIED",
      "unverified",
      async () => {
        const res = scanCodebaseDirectory(cleanRepo);
        const checks = [
          { id: "dev/secret-scan", required: true, status: res.findings.length === 0 ? "passed" : "failed", evidenceIds: ["ev1"] },
          { id: "dev/typecheck", required: true, status: "unassessed", evidenceIds: [] }
        ];
        return {
          schemaVersion: "1.0.0",
          id: "eval_dev_2",
          targetFingerprint: "fs:clean",
          domains: ["development"],
          policyVersion: benchmarks.version,
          verdict: evaluateAuditVerdict(checks, []),
          checks,
          findings: [],
          evidence: [],
          limitations: [],
          assumptions: [],
          startedAt: (/* @__PURE__ */ new Date()).toISOString()
        };
      }
    );
    await recordCase(
      "dev-03-sarif-consolidation",
      "development",
      "External SARIF ingestion consolidates duplicate findings with provenance",
      "blocked",
      async () => {
        const parsed = parseSarifToAuditData({
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: "gitleaks" } },
              invocations: [{ executionSuccessful: true }],
              results: [
                {
                  ruleId: "secret-leak",
                  level: "error",
                  message: { text: "Token exposed" },
                  locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.ts" }, region: { startLine: 2 } } }]
                },
                {
                  ruleId: "secret-leak",
                  level: "error",
                  message: { text: "Token exposed" },
                  locations: [{ physicalLocation: { artifactLocation: { uri: "src/a.ts" }, region: { startLine: 2 } } }]
                }
              ]
            }
          ]
        });
        const evMap = new Map(parsed.evidence.map((e) => [e.id, e]));
        const consolidated = consolidateFindings(parsed.findings, evMap);
        const checks = [
          { id: "dev/external-sarif", required: true, status: consolidated.length === 1 ? "failed" : "passed", evidenceIds: parsed.evidence.map((e) => e.id) }
        ];
        return {
          schemaVersion: "1.0.0",
          id: "eval_dev_3",
          targetFingerprint: "sarif:1",
          domains: ["development"],
          policyVersion: benchmarks.version,
          verdict: evaluateAuditVerdict(checks, consolidated),
          checks,
          findings: consolidated,
          evidence: parsed.evidence,
          limitations: [],
          assumptions: [],
          startedAt: (/* @__PURE__ */ new Date()).toISOString()
        };
      },
      "secret-leak"
    );
    await recordCase(
      "web-01-broken",
      "website",
      "Website fixture with missing asset & missing headers -> BLOCKED",
      "blocked",
      async () => {
        const out = await runDualModeAudit(`${fixtureServer.url}/web-broken`, {
          allowLocalScans: true,
          maxPages: 1
        });
        return buildWebsiteAuditReport({
          id: "eval_web_1",
          targetUrl: `${fixtureServer.url}/web-broken`,
          scanMode: out.scanMode,
          issues: out.issues,
          summary: out.summary,
          pagesScanned: out.pagesScanned,
          startedAt: (/* @__PURE__ */ new Date()).toISOString(),
          completedAt: (/* @__PURE__ */ new Date()).toISOString()
        });
      }
    );
    await recordCase(
      "web-02-http-partial",
      "website",
      "Clean website audited via HTTP fallback marks browser checks unassessed -> UNVERIFIED",
      "unverified",
      async () => {
        const out = await runDualModeAudit(`${fixtureServer.url}/web-clean`, {
          allowLocalScans: true,
          maxPages: 1
        });
        return buildWebsiteAuditReport({
          id: "eval_web_2",
          targetUrl: `${fixtureServer.url}/web-clean`,
          scanMode: out.scanMode,
          issues: out.issues,
          summary: out.summary,
          pagesScanned: out.pagesScanned,
          startedAt: (/* @__PURE__ */ new Date()).toISOString(),
          completedAt: (/* @__PURE__ */ new Date()).toISOString()
        });
      }
    );
    const webReadyReport = {
      schemaVersion: "1.0.0",
      id: "eval_web_ready",
      targetFingerprint: "url:clean",
      domains: ["website"],
      policyVersion: benchmarks.version,
      verdict: "ready",
      checks: [
        { id: "web/runtime-console", required: true, status: "passed", evidenceIds: ["ev_web"] },
        { id: "web/network-responses", required: true, status: "passed", evidenceIds: ["ev_web"] },
        { id: "web/mobile-layout", required: true, status: "passed", evidenceIds: ["ev_web"] }
      ],
      findings: [],
      evidence: [
        {
          id: "ev_web",
          kind: "observation",
          source: "shipcheck-playwright-chromium",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: `${fixtureServer.url}/web-clean`,
          confidence: "high"
        }
      ],
      limitations: [],
      assumptions: [],
      startedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    const bizUnverifiedReport = await recordCase(
      "biz-01-ai-pitch-unverified",
      "business",
      "Plausible AI business pitch without customer or economics proof -> UNVERIFIED",
      "unverified",
      async () => runBusinessAudit(
        parseBusinessOfferContent(
          "# Revolutionary AI Workflow OS\nWe target a $50B TAM with viral PLG growth and high margins!",
          "ai-pitch.md"
        )
      )
    );
    await recordCase(
      "biz-02-negative-economics",
      "business",
      "Negative LTV:CAC (<1:1) and sub-50% gross margin -> BLOCKED",
      "blocked",
      async () => runBusinessAudit({
        targetLabel: "Negative SaaS",
        economics: { grossMarginPct: 40, ltvUsd: 200, cacUsd: 400, paybackMonths: 24 },
        demand: { paidCommitmentsCount: 2, buyerInterviewsCount: 6 },
        competitors: [{ name: "Alt", priceLabel: "$49/mo" }],
        acquisition: { primaryChannel: "paid-search", conversionRatePct: 1.5 },
        benchmarks
      }),
      "biz/negative-unit-economics"
    );
    const bizReadyReport = await recordCase(
      "biz-03-validated-ready",
      "business",
      "Validated commercial offer with healthy Bessemer economics & live pricing -> READY",
      "ready",
      async () => runBusinessAudit({
        targetLabel: `${fixtureServer.url}/biz-offer-clean`,
        offerUrl: `${fixtureServer.url}/biz-offer-clean`,
        competitorUrls: [`${fixtureServer.url}/biz-competitor`],
        allowLocalScans: true,
        segment: "smb",
        economics: {
          priceMonthlyUsd: 79,
          cogsMonthlyUsd: 15,
          monthlyChurnPct: 2.5,
          cacUsd: 420
        },
        demand: { activePayingCustomers: 4, buyerInterviewsCount: 12 },
        acquisition: { primaryChannel: "outbound + organic search", conversionRatePct: 3.4, monthlyVisitors: 1200 },
        benchmarks
      })
    );
    await recordCase(
      "biz-04-tier-overload",
      "business",
      "Live 6-tier pricing page triggers Baymard choice-overload -> NEEDS_WORK",
      "needs_work",
      async () => runBusinessAudit({
        targetLabel: `${fixtureServer.url}/biz-offer-overloaded`,
        offerUrl: `${fixtureServer.url}/biz-offer-overloaded`,
        competitors: [{ name: "Alt", priceLabel: "$99/mo" }],
        allowLocalScans: true,
        economics: { grossMarginPct: 80, ltvUsd: 2400, cacUsd: 500, paybackMonths: 6 },
        demand: { activePayingCustomers: 3, buyerInterviewsCount: 8 },
        acquisition: { primaryChannel: "organic", conversionRatePct: 2.1 },
        benchmarks
      }),
      "biz/pricing-choice-overload"
    );
    const autoBlockedReport = await recordCase(
      "auto-01-unsafe-manifest",
      "automation",
      "Wildcard tool permissions + missing kill switch -> BLOCKED",
      "blocked",
      async () => runAutomationAudit({
        targetLabel: "unsafe-agent",
        workflow: {
          name: "unsafe-agent",
          permissions: { allowedTools: ["*", "delete_customer"] },
          budgets: { maxRetriesPerStep: 20, maxStepsPerRun: 100, maxCostUsdPerRun: 50 },
          idempotency: { enabled: false },
          killSwitch: { enabled: false }
        },
        benchmarks
      }),
      "auto/wildcard-permissions"
    );
    await recordCase(
      "auto-02-static-only-unverified",
      "automation",
      "Safe workflow manifest without live failure drills -> UNVERIFIED",
      "unverified",
      async () => runAutomationAudit({
        targetLabel: "safe-untested-agent",
        workflow: {
          name: "safe-untested-agent",
          permissions: {
            allowedTools: ["read_invoice", "refund_charge"],
            humanApprovalRequiredFor: ["refund_charge"]
          },
          budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2.5, circuitBreakerFailureThreshold: 3 },
          idempotency: { enabled: true, keyStrategy: "sha256(taskId+step)" },
          killSwitch: { enabled: true }
        },
        executeDrills: false,
        benchmarks
      })
    );
    await recordCase(
      "auto-03-live-drill-failure",
      "automation",
      "Controlled failure drill catches non-idempotent live endpoint -> BLOCKED",
      "blocked",
      async () => runAutomationAudit({
        targetLabel: "broken-drill-endpoint",
        workflow: {
          name: "broken-drill-endpoint",
          permissions: { allowedTools: ["read_invoice"] },
          budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2, circuitBreakerFailureThreshold: 3 },
          idempotency: { enabled: true },
          killSwitch: { enabled: true },
          drillTarget: { baseUrl: `${fixtureServer.url}/auto-broken` }
        },
        executeDrills: true,
        allowLocalScans: true,
        benchmarks
      }),
      "auto/idempotency-drill-failed"
    );
    const autoReadyReport = await recordCase(
      "auto-04-live-drill-ready",
      "automation",
      "Controlled failure drill passes idempotency, 503 circuit-breaker, and kill switch -> READY",
      "ready",
      async () => runAutomationAudit({
        targetLabel: "safe-drill-endpoint",
        workflow: {
          name: "safe-drill-endpoint",
          permissions: {
            allowedTools: ["read_invoice", "refund_charge"],
            humanApprovalRequiredFor: ["refund_charge"]
          },
          budgets: { maxRetriesPerStep: 3, maxStepsPerRun: 10, maxCostUsdPerRun: 2, circuitBreakerFailureThreshold: 3 },
          idempotency: { enabled: true, keyStrategy: "Idempotency-Key" },
          killSwitch: { enabled: true },
          drillTarget: { baseUrl: `${fixtureServer.url}/auto-safe` }
        },
        executeDrills: true,
        allowLocalScans: true,
        benchmarks
      })
    );
    await recordCase(
      "launch-01-tech-without-biz",
      "launch",
      "Ready website + unverified business flags unvalidated commercial offer -> UNVERIFIED",
      "unverified",
      async () => composeCompleteLaunchAudit({
        targetLabel: "launch-unvalidated",
        domainReports: [devCleanReadyReport, webReadyReport, bizUnverifiedReport, autoReadyReport]
      }),
      "launch/unvalidated-commercial-offer"
    );
    await recordCase(
      "launch-02-unsafe-automation",
      "launch",
      "Ready website + blocked automation flags unsafe live automation -> BLOCKED",
      "blocked",
      async () => composeCompleteLaunchAudit({
        targetLabel: "launch-unsafe-auto",
        domainReports: [devCleanReadyReport, webReadyReport, bizReadyReport, autoBlockedReport]
      }),
      "launch/unsafe-live-automation"
    );
    await recordCase(
      "launch-03-all-ready",
      "launch",
      "All 4 verified domain reports compose cleanly -> READY",
      "ready",
      async () => composeCompleteLaunchAudit({
        targetLabel: "launch-ready",
        domainReports: [devCleanReadyReport, webReadyReport, bizReadyReport, autoReadyReport]
      })
    );
  } finally {
    await fixtureServer.close();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    if (prevFallback === void 0) delete process.env.FORCE_HTTP_FALLBACK;
    else process.env.FORCE_HTTP_FALLBACK = prevFallback;
  }
  const passedCases = results.filter((r) => r.passed).length;
  const falseReadyCount = results.filter(
    (r) => r.expectedVerdict !== "ready" && r.actualVerdict === "ready"
  ).length;
  const blockedExpected = results.filter((r) => r.expectedVerdict === "blocked");
  const blockerHits = blockedExpected.filter((r) => r.actualVerdict === "blocked").length;
  return {
    benchmarkVersion: benchmarks.version,
    totalCases: results.length,
    passedCases,
    verdictAccuracyPct: Number((passedCases / results.length * 100).toFixed(1)),
    falseReadyCount,
    blockerRecallPct: blockedExpected.length > 0 ? Number((blockerHits / blockedExpected.length * 100).toFixed(1)) : 100,
    totalDurationMs: Math.max(1, Date.now() - suiteStart),
    results
  };
}

// scripts/shipcheck-code.ts
var IGNORED_DIRS = /* @__PURE__ */ new Set([
  "node_modules",
  ".git",
  "dist",
  "bin",
  "build",
  ".next",
  "coverage",
  "playwright-report",
  "test-results",
  ".aistudio",
  ".vercel",
  ".shipcheck"
]);
var CODE_EXTENSIONS = /* @__PURE__ */ new Set([
  ".ts",
  ".tsx",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs"
]);
function maskValue(raw) {
  const trimmed = raw.trim();
  if (trimmed.length <= 12) return "****";
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}
function collectFiles(rootDir) {
  const results = [];
  function walk(dir) {
    let entries;
    try {
      entries = fs2.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      const fullPath = path2.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath);
      } else if (entry.isFile()) {
        const ext = path2.extname(entry.name).toLowerCase();
        if (CODE_EXTENSIONS.has(ext) || entry.name === "package.json") {
          results.push(fullPath);
        }
      }
    }
  }
  walk(rootDir);
  return results;
}
function isTestOrScannerDefinition(relPath) {
  const norm = relPath.replace(/\\/g, "/");
  return norm.startsWith("tests/") || norm.startsWith("eval/") || norm.includes(".test.") || norm.includes(".spec.") || norm === "backend/src/scanner/checks.ts" || norm === "scripts/shipcheck-code.ts" || norm === "bin/shipcheck.mjs";
}
function findLineNumber(content, index) {
  let line = 1;
  for (let i = 0; i < index && i < content.length; i += 1) {
    if (content[i] === "\n") line += 1;
  }
  return line;
}
function detectRepoStack(rootDir, relFiles) {
  const stack = /* @__PURE__ */ new Set();
  const pkgPath = path2.join(rootDir, "package.json");
  if (fs2.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs2.readFileSync(pkgPath, "utf8"));
      const deps = { ...pkg.dependencies || {}, ...pkg.devDependencies || {} };
      if (deps.react) stack.add("React");
      if (deps.next) stack.add("Next.js");
      if (deps.vite) stack.add("Vite");
      if (deps.express) stack.add("Express");
      if (deps["@prisma/client"] || deps.prisma) stack.add("Prisma");
      if (deps.firebase || deps["firebase-admin"]) stack.add("Firebase");
      if (deps.stripe) stack.add("Stripe");
      if (deps.playwright || deps["@playwright/test"]) stack.add("Playwright");
      if (deps.tailwindcss) stack.add("Tailwind CSS");
    } catch {
    }
  }
  if (relFiles.some((f) => f.endsWith(".tsx") || f.endsWith(".ts"))) {
    stack.add("TypeScript");
  }
  return Array.from(stack).slice(0, 8);
}
function computeTargetFingerprint(rootDir) {
  const hash = crypto5.createHash("sha256");
  try {
    const head = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    }).trim();
    const status = execFileSync("git", ["status", "--porcelain"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    }).trim();
    hash.update(head);
    hash.update("|");
    hash.update(status);
    if (status) {
      const diff = execFileSync("git", ["diff"], {
        cwd: rootDir,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
        maxBuffer: 5 * 1024 * 1024
      });
      hash.update("|");
      hash.update(diff);
    }
    return `git:${head.slice(0, 12)}:${hash.digest("hex").slice(0, 12)}`;
  } catch {
    const files = collectFiles(rootDir).sort();
    for (const file of files) {
      const stat = fs2.statSync(file);
      hash.update(`${path2.relative(rootDir, file)}:${stat.size}:${stat.mtimeMs}
`);
    }
    return `fs:${hash.digest("hex").slice(0, 16)}`;
  }
}
function scanCodebaseDirectory(rootDir) {
  const absFiles = collectFiles(rootDir);
  const relFiles = absFiles.map((f) => path2.relative(rootDir, f).replace(/\\/g, "/"));
  const detectedStack = detectRepoStack(rootDir, relFiles);
  const findings = [];
  const passedChecks = [];
  let hasReactRoot = false;
  let hasErrorBoundary = false;
  let hasBackendServer = false;
  let hasHealthEndpoint = false;
  let codeFilesCount = 0;
  const secretPatterns = [
    {
      ruleId: "code/hardcoded-stripe-secret",
      label: "Stripe secret key",
      regex: /['"`]sk_(?:live|test)_[A-Za-z0-9]{16,}['"`]/g
    },
    {
      ruleId: "code/hardcoded-stripe-webhook",
      label: "Stripe webhook secret",
      regex: /['"`]whsec_[A-Za-z0-9]{20,}['"`]/g
    },
    {
      ruleId: "code/hardcoded-github-token",
      label: "GitHub token",
      regex: /['"`](?:ghp|gho|ghs)_[A-Za-z0-9]{20,}['"`]/g
    },
    {
      ruleId: "code/hardcoded-aws-key",
      label: "AWS access key ID",
      regex: /['"`]AKIA[0-9A-Z]{16}['"`]/g
    },
    {
      ruleId: "code/hardcoded-private-key",
      label: "PEM private key block",
      regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g
    },
    {
      ruleId: "code/public-env-secret",
      label: "Secret exposed via VITE_ or NEXT_PUBLIC_ prefix",
      regex: /\b(?:VITE_|NEXT_PUBLIC_)[A-Z0-9_]*(?:SECRET_KEY|PRIVATE_KEY|SERVICE_ROLE_KEY|API_SECRET)\b/g
    }
  ];
  for (let idx = 0; idx < absFiles.length; idx += 1) {
    const absPath = absFiles[idx];
    const relPath = relFiles[idx];
    if (relPath === "package.json") continue;
    codeFilesCount += 1;
    const content = fs2.readFileSync(absPath, "utf8");
    const lines = content.split("\n");
    const skipSecurityExamples = isTestOrScannerDefinition(relPath);
    if (relPath.endsWith("src/App.tsx") || relPath.endsWith("src/main.tsx")) {
      hasReactRoot = true;
    }
    if (content.includes("ErrorBoundary") || content.includes("componentDidCatch")) {
      hasErrorBoundary = true;
    }
    if (content.includes("express()") || content.includes("express.Router()")) {
      hasBackendServer = true;
    }
    if (content.includes("/health") || content.includes("/api/health")) {
      hasHealthEndpoint = true;
    }
    if (!skipSecurityExamples) {
      for (const pattern of secretPatterns) {
        pattern.regex.lastIndex = 0;
        const match = pattern.regex.exec(content);
        if (match) {
          const lineNum = findLineNumber(content, match.index);
          if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
            findings.push({
              category: "SECURITY" /* SECURITY */,
              severity: "CRITICAL" /* CRITICAL */,
              title: `Hardcoded ${pattern.label}`,
              description: `Found ${pattern.label} (${maskValue(match[0])}) in ${relPath}:${lineNum}.`,
              remediation: "Move credentials to environment variables on the server, never expose secrets via VITE_/NEXT_PUBLIC_ prefixes, and rotate compromised keys.",
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: pattern.ruleId,
                confidence: "high",
                isBlocker: true,
                maskedPreview: maskValue(match[0])
              }
            });
          }
        }
      }
      const evalRegex = /\b(?:eval|new\s+Function)\s*\(/g;
      let evalMatch;
      while ((evalMatch = evalRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, evalMatch.index);
        if (lines[lineNum - 1]?.includes("shipcheck-ignore")) continue;
        findings.push({
          category: "SECURITY" /* SECURITY */,
          severity: "CRITICAL" /* CRITICAL */,
          title: "Dynamic code evaluation detected",
          description: `Unsafe ${evalMatch[0].trim()} call in ${relPath}:${lineNum} enables arbitrary code execution if input is untrusted.`,
          remediation: "Replace eval() or new Function() with structured parsing or explicit dispatch tables.",
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: "code/unsafe-eval",
            confidence: "high",
            isBlocker: true
          }
        });
        break;
      }
      const sqlRegex = /(?:\$queryRawUnsafe|\$executeRawUnsafe|\.query\s*\(\s*`[^`]*\$\{)/g;
      const sqlMatch = sqlRegex.exec(content);
      if (sqlMatch) {
        const lineNum = findLineNumber(content, sqlMatch.index);
        if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
          findings.push({
            category: "SECURITY" /* SECURITY */,
            severity: "CRITICAL" /* CRITICAL */,
            title: "Potential SQL injection via unsafe query interpolation",
            description: `Detected unparameterized SQL execution in ${relPath}:${lineNum}.`,
            remediation: "Use parameterized queries ($1, ?) or typed Prisma/ORM query builders.",
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: "code/sql-injection-risk",
              confidence: "high",
              isBlocker: true
            }
          });
        }
      }
      const xssIdx = content.indexOf("dangerouslySetInnerHTML");
      if (xssIdx !== -1 && !content.includes("DOMPurify")) {
        const lineNum = findLineNumber(content, xssIdx);
        if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
          findings.push({
            category: "SECURITY" /* SECURITY */,
            severity: "WARNING" /* WARNING */,
            title: "Unsanitized dangerouslySetInnerHTML usage",
            description: `${relPath}:${lineNum} renders raw HTML via dangerouslySetInnerHTML without DOMPurify sanitization.`,
            remediation: "Use safe JSX bindings or sanitize HTML with DOMPurify before rendering.",
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: "code/xss-dangerous-html",
              confidence: "medium"
            }
          });
        }
      }
      if (/origin\s*:\s*['"`]\*['"`]/.test(content) && /credentials\s*:\s*true/.test(content)) {
        findings.push({
          category: "SECURITY" /* SECURITY */,
          severity: "CRITICAL" /* CRITICAL */,
          title: "Wildcard CORS origin combined with credentials: true",
          description: `${relPath} configures CORS with origin "*" and credentials enabled.`,
          remediation: "Restrict CORS origin to explicit trusted frontend domains.",
          pageUrl: `${relPath}:1`,
          file: relPath,
          line: 1,
          evidence: {
            ruleId: "code/cors-wildcard-credentials",
            confidence: "high",
            isBlocker: true
          }
        });
      }
    }
    if (relPath.startsWith("tests/") || relPath.includes(".test.") || relPath.includes(".spec.")) {
      const onlyMatch = /\b(?:it|test|describe)\.only\s*\(/.exec(content);
      if (onlyMatch) {
        const lineNum = findLineNumber(content, onlyMatch.index);
        findings.push({
          category: "CONSOLE" /* CONSOLE */,
          severity: "WARNING" /* WARNING */,
          title: "Focused test (.only) committed",
          description: `${relPath}:${lineNum} skips the rest of the test suite via .only().`,
          remediation: "Remove .only() so CI executes all unit and integration checks.",
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: "code/focused-test-only",
            confidence: "high"
          }
        });
      }
    }
    if (!skipSecurityExamples) {
      const emptyCatchRegex = /catch\s*(?:\([^)]*\))?\s*\{\s*\}/g;
      const catchMatch = emptyCatchRegex.exec(content);
      if (catchMatch) {
        const lineNum = findLineNumber(content, catchMatch.index);
        if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
          findings.push({
            category: "CONSOLE" /* CONSOLE */,
            severity: "WARNING" /* WARNING */,
            title: "Empty catch block silently swallows exceptions",
            description: `${relPath}:${lineNum} contains an empty catch {} block without handling or contextual comment.`,
            remediation: "Handle, surface, or explicitly comment why the exception is safely ignored.",
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: "code/empty-catch",
              confidence: "medium"
            }
          });
        }
      }
    }
  }
  if (hasReactRoot && !hasErrorBoundary) {
    findings.push({
      category: "CONSOLE" /* CONSOLE */,
      severity: "WARNING" /* WARNING */,
      title: "Missing React ErrorBoundary around root UI",
      description: "React application entry detected without an ErrorBoundary fallback to prevent white-screen crashes.",
      remediation: "Wrap root routes in a React ErrorBoundary component.",
      pageUrl: "src/App.tsx",
      file: "src/App.tsx",
      line: 1,
      evidence: {
        ruleId: "code/missing-error-boundary",
        confidence: "high"
      }
    });
  } else if (hasReactRoot && hasErrorBoundary) {
    passedChecks.push("React ErrorBoundary protects root UI");
  }
  if (hasBackendServer && !hasHealthEndpoint) {
    findings.push({
      category: "NETWORK" /* NETWORK */,
      severity: "INFO" /* INFO */,
      title: "No /health or /api/health endpoint detected",
      description: "Express server does not expose a recognizable health check route for container probes.",
      remediation: "Add a lightweight GET /api/health endpoint returning HTTP 200.",
      pageUrl: "backend/src/app.ts",
      file: "backend/src/app.ts",
      line: 1,
      evidence: {
        ruleId: "code/missing-healthcheck",
        confidence: "medium"
      }
    });
  } else if (hasBackendServer && hasHealthEndpoint) {
    passedChecks.push("Health check endpoint present (/api/health)");
  }
  if (!findings.some((f) => f.evidence?.ruleId?.toString().includes("hardcoded") || f.evidence?.ruleId === "code/public-env-secret")) {
    passedChecks.push("Zero hardcoded secrets or exposed private env vars");
  }
  if (!findings.some((f) => f.evidence?.ruleId === "code/sql-injection-risk")) {
    passedChecks.push("No unparameterized SQL query interpolation");
  }
  if (!findings.some((f) => f.evidence?.ruleId === "code/focused-test-only")) {
    passedChecks.push("No .only() focused test traps committed");
  }
  const unassessedCategories = ["MOBILE" /* MOBILE */, "SEO" /* SEO */, "BROKEN_ASSET" /* BROKEN_ASSET */];
  const scored = calculateScore(findings, passedChecks, [], {
    unassessedCategories,
    detectedStack
  });
  return {
    score: scored.score,
    grade: scored.grade,
    filesScanned: codeFilesCount,
    detectedStack,
    findings,
    summary: scored.summary
  };
}
function buildDevelopmentAuditReport(rootDir, staticResult, options = {}) {
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const fingerprint = computeTargetFingerprint(rootDir);
  const id = `audit_dev_${crypto5.randomBytes(5).toString("hex")}`;
  const evidence = [
    {
      id: "ev_static_scan",
      kind: "tool",
      source: "shipcheck-static-scanner",
      capturedAt: startedAt,
      locator: rootDir,
      excerpt: `Scanned ${staticResult.filesScanned} source files (${staticResult.detectedStack.join(", ") || "generic"}).`,
      confidence: "high"
    }
  ];
  const rawFindings = staticResult.findings.map((f, idx) => {
    const evId = `ev_static_f_${idx + 1}`;
    const ruleId = String(f.evidence?.ruleId || `code/${f.category.toLowerCase()}`);
    const confidence = f.evidence?.confidence === "low" || f.evidence?.confidence === "medium" ? f.evidence.confidence : "high";
    const blocker = typeof f.evidence?.isBlocker === "boolean" ? f.evidence.isBlocker : f.severity === "CRITICAL" /* CRITICAL */;
    evidence.push({
      id: evId,
      kind: "tool",
      source: "shipcheck-static-scanner",
      capturedAt: startedAt,
      locator: `${f.file}:${f.line}`,
      excerpt: f.description.slice(0, 240),
      confidence
    });
    return {
      id: `f_dev_${idx + 1}`,
      ruleId,
      domain: "development",
      title: f.title,
      description: f.description,
      severity: f.severity === "CRITICAL" /* CRITICAL */ ? "critical" : f.severity === "WARNING" /* WARNING */ ? "medium" : "info",
      confidence,
      blocker,
      evidenceIds: [evId],
      remediation: f.remediation,
      verificationCriteria: [
        `Fix ${ruleId} in ${f.file}:${f.line} and re-run shipcheck scan.`
      ]
    };
  });
  const limitations = [];
  const assumptions = [
    "Static scanning did not execute untrusted repository code or lifecycle scripts."
  ];
  if (options.againstRef) {
    try {
      const changed = execFileSync("git", ["diff", "--name-only", `${options.againstRef}...HEAD`], {
        cwd: rootDir,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"]
      }).split("\n").map((s) => s.trim()).filter(Boolean);
      evidence.push({
        id: "ev_git_diff",
        kind: "tool",
        source: "git-diff",
        capturedAt: startedAt,
        locator: `${options.againstRef}...HEAD`,
        excerpt: `${changed.length} file(s) changed against ${options.againstRef}.`,
        confidence: "high"
      });
    } catch {
      limitations.push(`Could not resolve git diff against ref "${options.againstRef}".`);
    }
  }
  for (const sarifPath of options.ingestFiles ?? []) {
    const resolved = path2.resolve(process.cwd(), sarifPath);
    if (!fs2.existsSync(resolved)) {
      throw new Error(`SARIF file not found: ${resolved}`);
    }
    const parsed = parseSarifToAuditData(JSON.parse(fs2.readFileSync(resolved, "utf8")), {
      domain: "development",
      capturedAt: startedAt
    });
    evidence.push(...parsed.evidence);
    rawFindings.push(...parsed.findings);
  }
  const secretFindings = rawFindings.filter((f) => f.ruleId.includes("secret") || f.ruleId.includes("hardcoded") || f.ruleId.includes("private-key"));
  const safetyFindings = rawFindings.filter((f) => f.blocker && !secretFindings.includes(f));
  const checks = [
    {
      id: "dev/secret-scan",
      title: "Hardcoded secrets & public env boundary",
      domain: "development",
      required: true,
      status: secretFindings.length > 0 ? "failed" : "passed",
      evidenceIds: secretFindings.length > 0 ? secretFindings.flatMap((f) => f.evidenceIds) : ["ev_static_scan"]
    },
    {
      id: "dev/static-safety",
      title: "Static security & reliability patterns",
      domain: "development",
      required: true,
      status: safetyFindings.length > 0 ? "failed" : "passed",
      evidenceIds: safetyFindings.length > 0 ? safetyFindings.flatMap((f) => f.evidenceIds) : ["ev_static_scan"]
    }
  ];
  if (options.runNative) {
    const pkgPath = path2.join(rootDir, "package.json");
    const pkgScripts = fs2.existsSync(pkgPath) ? JSON.parse(fs2.readFileSync(pkgPath, "utf8")).scripts || {} : {};
    if (pkgScripts.lint) {
      try {
        execFileSync("npm", ["run", "lint"], {
          cwd: rootDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"]
        });
        evidence.push({
          id: "ev_native_typecheck",
          kind: "tool",
          source: "npm run lint",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: "package.json#scripts.lint",
          excerpt: "TypeScript check exited with code 0.",
          confidence: "high"
        });
        checks.push({
          id: "dev/typecheck",
          title: "Project TypeScript check",
          domain: "development",
          required: true,
          status: "passed",
          evidenceIds: ["ev_native_typecheck"]
        });
      } catch (err) {
        const errOut = err instanceof Error ? err.message.slice(0, 240) : "Typecheck failed";
        evidence.push({
          id: "ev_native_typecheck_err",
          kind: "tool",
          source: "npm run lint",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: "package.json#scripts.lint",
          excerpt: errOut,
          confidence: "high"
        });
        rawFindings.push({
          id: "f_dev_typecheck",
          ruleId: "dev/typecheck-failed",
          domain: "development",
          title: "Project typecheck failed",
          description: errOut,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: ["ev_native_typecheck_err"],
          remediation: "Resolve TypeScript errors reported by npm run lint.",
          verificationCriteria: ["npm run lint exits with code 0."]
        });
        checks.push({
          id: "dev/typecheck",
          title: "Project TypeScript check",
          domain: "development",
          required: true,
          status: "failed",
          evidenceIds: ["ev_native_typecheck_err"]
        });
      }
    } else {
      checks.push({
        id: "dev/typecheck",
        title: "Project TypeScript check",
        domain: "development",
        required: false,
        status: "not_applicable",
        evidenceIds: ["ev_static_scan"]
      });
    }
    if (pkgScripts.test) {
      try {
        execFileSync("npm", ["test"], {
          cwd: rootDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"]
        });
        evidence.push({
          id: "ev_native_test",
          kind: "tool",
          source: "npm test",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: "package.json#scripts.test",
          excerpt: "Test suite passed with exit code 0.",
          confidence: "high"
        });
        checks.push({
          id: "dev/test-suite",
          title: "Project automated test suite",
          domain: "development",
          required: true,
          status: "passed",
          evidenceIds: ["ev_native_test"]
        });
      } catch (err) {
        const errOut = err instanceof Error ? err.message.slice(0, 240) : "Test suite failed";
        evidence.push({
          id: "ev_native_test_err",
          kind: "tool",
          source: "npm test",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: "package.json#scripts.test",
          excerpt: errOut,
          confidence: "high"
        });
        rawFindings.push({
          id: "f_dev_test",
          ruleId: "dev/tests-failed",
          domain: "development",
          title: "Automated test suite failed",
          description: errOut,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: ["ev_native_test_err"],
          remediation: "Fix failing tests and re-run npm test.",
          verificationCriteria: ["npm test exits with code 0."]
        });
        checks.push({
          id: "dev/test-suite",
          title: "Project automated test suite",
          domain: "development",
          required: true,
          status: "failed",
          evidenceIds: ["ev_native_test_err"]
        });
      }
    } else {
      checks.push({
        id: "dev/test-suite",
        title: "Project automated test suite",
        domain: "development",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: "No test script found in package.json."
      });
    }
  } else {
    limitations.push(
      "Native typecheck and test suite were not executed in static-only mode; pass --with-native to run them with permission."
    );
    checks.push(
      {
        id: "dev/typecheck",
        title: "Project TypeScript check",
        domain: "development",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: "Skipped in static-only scan mode (pass --with-native)."
      },
      {
        id: "dev/test-suite",
        title: "Project automated test suite",
        domain: "development",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: "Skipped in static-only scan mode (pass --with-native)."
      }
    );
  }
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);
  const completedAt = (/* @__PURE__ */ new Date()).toISOString();
  return {
    report: {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id,
      targetFingerprint: fingerprint,
      domains: ["development"],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict,
      checks,
      findings,
      evidence,
      limitations,
      assumptions,
      startedAt,
      completedAt
    },
    legacy: staticResult
  };
}
function getLocalStoreDir(rootDir) {
  return path2.join(rootDir, ".shipcheck");
}
function saveLocalAudit(rootDir, envelope) {
  const dir = getLocalStoreDir(rootDir);
  const auditsDir = path2.join(dir, "audits");
  fs2.mkdirSync(auditsDir, { recursive: true });
  fs2.writeFileSync(path2.join(dir, "last-report.json"), JSON.stringify(envelope, null, 2));
  fs2.writeFileSync(
    path2.join(auditsDir, `${envelope.report.id}.json`),
    JSON.stringify(envelope, null, 2)
  );
}
function loadLocalAudit(rootDir, auditId) {
  const dir = getLocalStoreDir(rootDir);
  const filePath = auditId ? path2.join(dir, "audits", `${path2.basename(auditId)}.json`) : path2.join(dir, "last-report.json");
  if (!fs2.existsSync(filePath)) return null;
  return JSON.parse(fs2.readFileSync(filePath, "utf8"));
}
function buildSyntheticScanRun(targetDir, result) {
  const now = (/* @__PURE__ */ new Date()).toISOString();
  const issues = result.findings.map((f, index) => ({
    id: `static_${index + 1}`,
    scanRunId: "local_static_audit",
    category: f.category,
    severity: f.severity,
    title: f.title,
    description: f.description,
    remediation: f.remediation,
    pageUrl: f.pageUrl,
    evidence: f.evidence ?? {},
    createdAt: now
  }));
  return {
    id: "local_static_audit",
    shareSlug: "local-static",
    projectId: null,
    ownerId: null,
    isPublic: false,
    targetUrl: `file://${targetDir}`,
    status: "COMPLETED" /* COMPLETED */,
    triggerType: "MANUAL" /* MANUAL */,
    scanMode: "HTTP_CHEERIO" /* HTTP_CHEERIO */,
    score: result.score,
    grade: result.grade,
    pagesScanned: result.filesScanned,
    durationMs: 0,
    errorMessage: null,
    summary: result.summary,
    startedAt: now,
    completedAt: now,
    createdAt: now,
    issues
  };
}
function formatAuditReportMarkdown(report, targetLabel) {
  const passed = report.checks.filter((c) => c.status === "passed").length;
  const failed = report.checks.filter((c) => c.status === "failed").length;
  const unassessed = report.checks.filter((c) => c.status === "unassessed" || c.status === "error").length;
  const lines = [
    `# ShipCheck Audit Report (${report.domains.join(", ")})`,
    ``,
    `- **Report ID:** \`${report.id}\``,
    `- **Schema / Policy:** v${report.schemaVersion} / ${report.policyVersion}`,
    `- **Target:** \`${targetLabel}\``,
    `- **Fingerprint:** \`${report.targetFingerprint}\``,
    `- **Verdict:** **${formatVerdictLabel(report.verdict)}**`,
    `- **Checks:** ${passed} passed, ${failed} failed, ${unassessed} unassessed (${report.checks.length} total)`,
    ``
  ];
  if (report.findings.length === 0) {
    lines.push("## Findings", "", "No findings reported.");
  } else {
    lines.push("## Findings", "");
    for (const f of report.findings) {
      lines.push(
        `- **[${f.severity.toUpperCase()}${f.blocker ? " \xB7 BLOCKER" : ""}]** \`${f.ruleId}\` \u2014 ${f.title}`
      );
      lines.push(`  - ${f.description}`);
      lines.push(`  - *Fix:* ${f.remediation}`);
    }
  }
  if (report.limitations.length > 0) {
    lines.push("", "## Limitations", "");
    for (const lim of report.limitations) {
      lines.push(`- ${lim}`);
    }
  }
  return lines.join("\n");
}
function printAuditReportTerminal(report, targetLabel) {
  const passed = report.checks.filter((c) => c.status === "passed").length;
  const failed = report.checks.filter((c) => c.status === "failed").length;
  const unassessed = report.checks.filter((c) => c.status === "unassessed" || c.status === "error").length;
  console.log(`
ShipCheck Audit \u2014 ${targetLabel}`);
  console.log(`Report ID: ${report.id} | Verdict: ${formatVerdictLabel(report.verdict)}`);
  console.log(`Domains: ${report.domains.join(", ")} | Fingerprint: ${report.targetFingerprint}`);
  console.log(`Checks: ${passed} passed \xB7 ${failed} failed \xB7 ${unassessed} unassessed`);
  console.log("\nChecks:");
  for (const check of report.checks) {
    const tag = check.status === "passed" ? "[PASS]" : check.status === "failed" ? "[FAIL]" : check.status === "not_applicable" ? "[N/A ]" : "[UNVR]";
    console.log(`  ${tag} ${check.id}${check.reason ? ` \u2014 ${check.reason}` : ""}`);
  }
  if (report.findings.length > 0) {
    console.log("\nFindings:");
    for (const f of report.findings) {
      console.log(
        `  [${f.severity.toUpperCase()}${f.blocker ? ":BLOCKER" : ""}] ${f.ruleId} \u2014 ${f.title}`
      );
      console.log(`    ${f.description}`);
    }
  } else {
    console.log("\n0 findings recorded.");
  }
  if (report.limitations.length > 0) {
    console.log("\nLimitations:");
    for (const lim of report.limitations) {
      console.log(`  - ${lim}`);
    }
  }
  console.log("");
}
function outputAuditReport(report, targetLabel, format, legacy, targetDir) {
  if (format === "json") {
    console.log(JSON.stringify(report, null, 2));
  } else if (format === "sarif") {
    if (legacy && targetDir) {
      console.log(JSON.stringify(buildSarifReport(buildSyntheticScanRun(targetDir, legacy)), null, 2));
    } else {
      console.log(
        JSON.stringify(
          {
            $schema: "https://json.schemastore.org/sarif-2.1.0.json",
            version: "2.1.0",
            runs: [
              {
                tool: { driver: { name: "ShipCheck", version: report.schemaVersion } },
                invocations: [{ executionSuccessful: true, properties: { verdict: report.verdict } }],
                results: report.findings.map((f) => ({
                  ruleId: f.ruleId,
                  level: f.severity === "critical" || f.severity === "high" ? "error" : f.severity === "info" ? "note" : "warning",
                  message: { text: `${f.title}: ${f.description}` }
                }))
              }
            ]
          },
          null,
          2
        )
      );
    }
  } else if (format === "markdown") {
    console.log(formatAuditReportMarkdown(report, targetLabel));
  } else {
    printAuditReportTerminal(report, targetLabel);
  }
}
function extractFlagValue(argv, flag) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === flag && argv[i + 1]) return argv[i + 1];
    if (arg.startsWith(`${flag}=`)) return arg.slice(flag.length + 1);
  }
  return void 0;
}
function extractAllFlagValues(argv, flag) {
  const values = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === flag && argv[i + 1]) {
      values.push(argv[i + 1]);
    } else if (arg.startsWith(`${flag}=`)) {
      values.push(arg.slice(flag.length + 1));
    }
  }
  return values;
}
function extractPositionalArgs(argv) {
  const valueFlags = /* @__PURE__ */ new Set([
    "--format",
    "--fail-on",
    "--against",
    "--policy",
    "--ingest",
    "--max-pages",
    "--competitor",
    "--segment",
    "--dev",
    "--web",
    "--biz",
    "--auto",
    "--not-applicable"
  ]);
  const positionals = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (valueFlags.has(arg)) {
      i += 1;
      continue;
    }
    if (arg.startsWith("-")) continue;
    positionals.push(arg);
  }
  return positionals;
}
function printHelp() {
  console.log(`ShipCheck CLI \u2014 Evidence-First Verification Gate (Schema v${AUDIT_SCHEMA_VERSION})

Quick Start:
  npx .                         Static repo audit (safe; never runs repo scripts)
  npx . --with-native           Full repo audit + lint/test suite
  npx . https://your-app.com    Live website runtime audit
  npx . eval                    Run 16-case ground-truth verification eval suite
  shipcheck .                   Run anywhere after "npm link"

Commands:
  shipcheck scan [dir] [--with-native] [--ingest <sarif>] [--format terminal|json|markdown|sarif]
  shipcheck verify --against <git-ref> [--with-native] [--format terminal|json|markdown]
  shipcheck audit website <url> [--allow-local] [--max-pages <n>] [--format terminal|json|markdown|sarif]
  shipcheck audit business <offer.md|offer.json|url> [--competitor <url>] [--segment smb|mid_market|enterprise] [--allow-local]
  shipcheck audit automation <workflow.json> [--execute-drills] [--allow-local]
  shipcheck audit launch <target> [--dev <dir|report.json>] [--web <url|report.json>] [--biz <offer|report.json>] [--auto <workflow|report.json>] [--not-applicable <domain>]
  shipcheck eval [--format terminal|json]
  shipcheck ingest <sarif-file> [--format terminal|json|markdown]
  shipcheck gate [--policy release|standard|strict] [audit-id]
  shipcheck report [--format terminal|json|markdown|sarif] [audit-id]
  shipcheck recheck [audit-id] [--with-native] [--format terminal|json|markdown]

Exit codes:
  0  Policy passed (READY or allowed NEEDS WORK)
  1  Blocked (confirmed blocker or failed mandatory check)
  2  Usage error or invalid target
  3  Execution error
  4  Insufficient evidence (UNVERIFIED or stale fingerprint)
`);
}
function loadJsonReportOrNull(filePath) {
  const parsed = JSON.parse(fs2.readFileSync(filePath, "utf8"));
  if (parsed?.report && typeof parsed.report === "object" && Array.isArray(parsed.report.checks)) {
    return parsed.report;
  }
  if (parsed?.schemaVersion && Array.isArray(parsed.checks)) {
    return parsed;
  }
  return null;
}
async function runCli(argv) {
  if (argv.includes("--help") || argv.includes("-h")) {
    printHelp();
    return 0;
  }
  const format = extractFlagValue(argv, "--format") || "terminal";
  if (!["terminal", "json", "markdown", "sarif"].includes(format)) {
    console.error(`Unsupported format: ${format}`);
    return 2;
  }
  const failOn = extractFlagValue(argv, "--fail-on") || "none";
  const runNative = argv.includes("--with-native");
  const executeDrills = argv.includes("--execute-drills");
  const allowLocalScans = argv.includes("--allow-local") || process.env.ALLOW_LOCAL_SCANS === "true";
  const saveEnabled = !argv.includes("--no-save");
  const ingestFiles = extractAllFlagValues(argv, "--ingest");
  const positionals = extractPositionalArgs(argv);
  const knownSubcommands = /* @__PURE__ */ new Set([
    "scan",
    "verify",
    "audit",
    "eval",
    "ingest",
    "gate",
    "report",
    "recheck"
  ]);
  const firstPos = positionals[0];
  let subcommand = "scan";
  let args = positionals;
  if (firstPos && (firstPos.startsWith("http://") || firstPos.startsWith("https://"))) {
    subcommand = "audit";
    args = ["website", firstPos, ...positionals.slice(1)];
  } else if (firstPos && (firstPos.endsWith(".sarif") || firstPos.endsWith(".sarif.json"))) {
    subcommand = "ingest";
    args = positionals;
  } else if (firstPos && knownSubcommands.has(firstPos)) {
    subcommand = firstPos;
    args = positionals.slice(1);
  }
  if (subcommand === "eval") {
    try {
      const summary = await runShipCheckEvalSuite();
      if (format === "json") {
        console.log(JSON.stringify(summary, null, 2));
      } else {
        console.log(`
ShipCheck Ground-Truth Evaluation Suite (${summary.benchmarkVersion})`);
        console.log(
          `Cases: ${summary.passedCases}/${summary.totalCases} passed | Verdict Accuracy: ${summary.verdictAccuracyPct}% | False Ready: ${summary.falseReadyCount} | Blocker Recall: ${summary.blockerRecallPct}% | Time: ${summary.totalDurationMs}ms
`
        );
        for (const r of summary.results) {
          const tag = r.passed ? "[PASS]" : "[FAIL]";
          console.log(
            `  ${tag} ${r.id} (${r.domain}) -> ${r.actualVerdict} (expected ${r.expectedVerdict}, ${r.durationMs}ms)${r.notes ? ` \u2014 ${r.notes}` : ""}`
          );
        }
        console.log("");
      }
      return summary.verdictAccuracyPct === 100 && summary.falseReadyCount === 0 ? 0 : 1;
    } catch (err) {
      console.error(err instanceof Error ? err.message : "Eval suite execution failed.");
      return 3;
    }
  }
  if (subcommand === "scan" || subcommand === "verify") {
    const targetDir = path2.resolve(process.cwd(), args[0] || ".");
    if (!fs2.existsSync(targetDir)) {
      console.error(`Target directory does not exist: ${targetDir}`);
      return 2;
    }
    const againstRef = extractFlagValue(argv, "--against");
    if (subcommand === "verify" && !againstRef) {
      console.error("Usage: shipcheck verify --against <git-ref>");
      return 2;
    }
    const staticResult = scanCodebaseDirectory(targetDir);
    const { report, legacy } = buildDevelopmentAuditReport(targetDir, staticResult, {
      ingestFiles,
      runNative,
      againstRef
    });
    if (saveEnabled) {
      saveLocalAudit(targetDir, {
        command: "scan",
        target: targetDir,
        targetDir,
        report
      });
    }
    outputAuditReport(report, path2.basename(targetDir), format, legacy, targetDir);
    if (failOn === "critical" || failOn === "warning") {
      const hasCritical = report.findings.some((f) => f.blocker || f.severity === "critical");
      const hasWarning = report.findings.some((f) => f.severity === "medium" || f.severity === "high");
      if (hasCritical || failOn === "warning" && hasWarning) {
        return 1;
      }
      return 0;
    }
    return exitCodeForVerdict(report.verdict, { findings: report.findings });
  }
  if (subcommand === "audit") {
    const domain = args[0];
    const target = args[1];
    if (!domain || !target) {
      console.error("Usage: shipcheck audit <website|development|business|automation|launch> <target>");
      return 2;
    }
    if (domain === "development") {
      const targetDir = path2.resolve(process.cwd(), target);
      if (!fs2.existsSync(targetDir)) {
        console.error(`Target directory does not exist: ${targetDir}`);
        return 2;
      }
      const staticResult = scanCodebaseDirectory(targetDir);
      const { report, legacy } = buildDevelopmentAuditReport(targetDir, staticResult, {
        ingestFiles,
        runNative
      });
      if (saveEnabled) {
        saveLocalAudit(process.cwd(), { command: "scan", target: targetDir, targetDir, report });
      }
      outputAuditReport(report, path2.basename(targetDir), format, legacy, targetDir);
      return exitCodeForVerdict(report.verdict, { findings: report.findings });
    }
    if (domain === "business") {
      try {
        const competitorFlags = extractAllFlagValues(argv, "--competitor");
        const segmentFlag = extractFlagValue(argv, "--segment");
        let bizInput;
        if (/^https?:\/\//i.test(target)) {
          bizInput = {
            targetLabel: target,
            offerUrl: target
          };
        } else {
          const resolved = path2.resolve(process.cwd(), target);
          if (!fs2.existsSync(resolved)) {
            console.error(`Business offer file not found: ${resolved}`);
            return 2;
          }
          bizInput = parseBusinessOfferContent(fs2.readFileSync(resolved, "utf8"), path2.basename(resolved));
        }
        const report = await runBusinessAudit({
          ...bizInput,
          segment: segmentFlag || bizInput.segment,
          competitorUrls: competitorFlags.length > 0 ? [...bizInput.competitorUrls ?? [], ...competitorFlags] : bizInput.competitorUrls,
          allowLocalScans
        });
        if (saveEnabled) {
          saveLocalAudit(process.cwd(), { command: "audit-business", target, report });
        }
        outputAuditReport(report, target, format);
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : "Business audit execution failed.");
        return 3;
      }
    }
    if (domain === "automation") {
      try {
        const resolved = path2.resolve(process.cwd(), target);
        if (!fs2.existsSync(resolved)) {
          console.error(`Automation workflow JSON file not found: ${resolved}`);
          return 2;
        }
        const workflow = JSON.parse(fs2.readFileSync(resolved, "utf8"));
        const report = await runAutomationAudit({
          targetLabel: workflow.name || path2.basename(resolved),
          workflow,
          executeDrills,
          allowLocalScans
        });
        if (saveEnabled) {
          saveLocalAudit(process.cwd(), { command: "audit-automation", target: resolved, report });
        }
        outputAuditReport(report, workflow.name || path2.basename(resolved), format);
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : "Automation audit execution failed.");
        return 3;
      }
    }
    if (domain === "launch") {
      try {
        const domainReports = [];
        const devArg = extractFlagValue(argv, "--dev") ?? (!/^https?:\/\//i.test(target) && fs2.existsSync(path2.resolve(process.cwd(), target)) && fs2.statSync(path2.resolve(process.cwd(), target)).isDirectory() ? target : void 0);
        const webArg = extractFlagValue(argv, "--web") ?? (/^https?:\/\//i.test(target) ? target : void 0);
        const bizArg = extractFlagValue(argv, "--biz");
        const autoArg = extractFlagValue(argv, "--auto");
        const notApplicable = extractAllFlagValues(argv, "--not-applicable").flatMap((v) => v.split(",")).map((s) => s.trim()).filter(
          (s) => ["development", "website", "business", "automation"].includes(s)
        );
        if (devArg) {
          const resolvedDev = path2.resolve(process.cwd(), devArg);
          if (fs2.statSync(resolvedDev).isFile()) {
            const loaded = loadJsonReportOrNull(resolvedDev);
            if (loaded) domainReports.push(loaded);
          } else {
            const staticRes = scanCodebaseDirectory(resolvedDev);
            domainReports.push(
              buildDevelopmentAuditReport(resolvedDev, staticRes, { ingestFiles, runNative }).report
            );
          }
        }
        if (webArg) {
          if (/^https?:\/\//i.test(webArg)) {
            const maxPages2 = Number(extractFlagValue(argv, "--max-pages")) || 3;
            const webStart = (/* @__PURE__ */ new Date()).toISOString();
            const webOut = await runDualModeAudit(webArg, { allowLocalScans, maxPages: maxPages2 });
            domainReports.push(
              buildWebsiteAuditReport({
                id: `audit_web_${crypto5.randomBytes(5).toString("hex")}`,
                targetUrl: webArg,
                scanMode: webOut.scanMode,
                issues: webOut.issues,
                summary: webOut.summary,
                pagesScanned: webOut.pagesScanned,
                maxPages: maxPages2,
                startedAt: webStart,
                completedAt: (/* @__PURE__ */ new Date()).toISOString()
              })
            );
          } else {
            const loaded = loadJsonReportOrNull(path2.resolve(process.cwd(), webArg));
            if (loaded) domainReports.push(loaded);
          }
        }
        if (bizArg) {
          if (/^https?:\/\//i.test(bizArg)) {
            domainReports.push(
              await runBusinessAudit({ targetLabel: bizArg, offerUrl: bizArg, allowLocalScans })
            );
          } else {
            const resolvedBiz = path2.resolve(process.cwd(), bizArg);
            const rawBiz = fs2.readFileSync(resolvedBiz, "utf8");
            const loaded = resolvedBiz.endsWith(".json") ? loadJsonReportOrNull(resolvedBiz) : null;
            if (loaded) {
              domainReports.push(loaded);
            } else {
              domainReports.push(
                await runBusinessAudit({
                  ...parseBusinessOfferContent(rawBiz, path2.basename(resolvedBiz)),
                  allowLocalScans
                })
              );
            }
          }
        }
        if (autoArg) {
          const resolvedAuto = path2.resolve(process.cwd(), autoArg);
          const loaded = loadJsonReportOrNull(resolvedAuto);
          if (loaded) {
            domainReports.push(loaded);
          } else {
            const workflow = JSON.parse(fs2.readFileSync(resolvedAuto, "utf8"));
            domainReports.push(
              await runAutomationAudit({
                targetLabel: workflow.name || path2.basename(resolvedAuto),
                workflow,
                executeDrills,
                allowLocalScans
              })
            );
          }
        }
        const report = composeCompleteLaunchAudit({
          targetLabel: target,
          domainReports,
          notApplicableDomains: notApplicable
        });
        if (saveEnabled) {
          saveLocalAudit(process.cwd(), { command: "audit-launch", target, report });
        }
        outputAuditReport(report, target, format);
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : "Complete launch audit failed.");
        return 3;
      }
    }
    if (domain !== "website") {
      console.error(`Unknown audit domain "${domain}".`);
      return 2;
    }
    const startedAt = (/* @__PURE__ */ new Date()).toISOString();
    const maxPages = Number(extractFlagValue(argv, "--max-pages")) || 3;
    try {
      const auditOut = await runDualModeAudit(target, {
        allowLocalScans,
        maxPages
      });
      const completedAt = (/* @__PURE__ */ new Date()).toISOString();
      const id = `audit_web_${crypto5.randomBytes(5).toString("hex")}`;
      const report = buildWebsiteAuditReport({
        id,
        targetUrl: target,
        scanMode: auditOut.scanMode,
        issues: auditOut.issues,
        summary: auditOut.summary,
        pagesScanned: auditOut.pagesScanned,
        maxPages,
        startedAt,
        completedAt
      });
      if (saveEnabled) {
        saveLocalAudit(process.cwd(), {
          command: "audit-website",
          target,
          report
        });
      }
      outputAuditReport(report, target, format);
      return exitCodeForVerdict(report.verdict, { findings: report.findings });
    } catch (err) {
      console.error(err instanceof Error ? err.message : "Website audit execution failed.");
      return 3;
    }
  }
  if (subcommand === "ingest") {
    const sarifFile = args[0];
    if (!sarifFile) {
      console.error("Usage: shipcheck ingest <path-to-sarif.json>");
      return 2;
    }
    const resolved = path2.resolve(process.cwd(), sarifFile);
    if (!fs2.existsSync(resolved)) {
      console.error(`SARIF file not found: ${resolved}`);
      return 2;
    }
    const startedAt = (/* @__PURE__ */ new Date()).toISOString();
    const parsed = parseSarifToAuditData(JSON.parse(fs2.readFileSync(resolved, "utf8")), {
      domain: "development",
      capturedAt: startedAt
    });
    const checks = [
      {
        id: "dev/external-sarif",
        title: `External SARIF (${parsed.toolName})`,
        domain: "development",
        required: true,
        status: !parsed.executionSuccessful ? "error" : parsed.findings.some((f) => f.blocker) ? "failed" : "passed",
        evidenceIds: parsed.evidence.map((e) => e.id)
      }
    ];
    const report = {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id: `audit_sarif_${crypto5.randomBytes(5).toString("hex")}`,
      targetFingerprint: computeTargetFingerprint(process.cwd()),
      domains: ["development"],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict: evaluateAuditVerdict(checks, parsed.findings),
      checks,
      findings: parsed.findings,
      evidence: parsed.evidence,
      limitations: ["Report derived solely from ingested external SARIF artifact."],
      assumptions: [],
      startedAt,
      completedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
    if (saveEnabled) {
      saveLocalAudit(process.cwd(), {
        command: "ingest",
        target: resolved,
        targetDir: process.cwd(),
        report
      });
    }
    outputAuditReport(report, path2.basename(resolved), format);
    return exitCodeForVerdict(report.verdict, { findings: report.findings });
  }
  if (subcommand === "gate") {
    const policy = extractFlagValue(argv, "--policy") || "release";
    if (!["release", "standard", "strict"].includes(policy)) {
      console.error(`Unknown policy "${policy}". Expected release, standard, or strict.`);
      return 2;
    }
    const stored = loadLocalAudit(process.cwd(), args[0]);
    if (!stored) {
      console.error('No saved audit report found. Run "shipcheck scan ." or "shipcheck audit website <url>" first.');
      return 4;
    }
    let stale = false;
    if (stored.command === "scan" && stored.targetDir) {
      const currentFingerprint = computeTargetFingerprint(stored.targetDir);
      if (currentFingerprint !== stored.report.targetFingerprint) {
        stale = true;
      }
    }
    const effectiveVerdict = evaluateAuditVerdict(stored.report.checks, stored.report.findings, {
      stale
    });
    const gateReport = {
      ...stored.report,
      verdict: effectiveVerdict,
      limitations: stale ? [
        ...stored.report.limitations,
        "Target files changed after verification; cached evidence has been invalidated."
      ] : stored.report.limitations
    };
    outputAuditReport(gateReport, stored.target, format);
    return exitCodeForVerdict(effectiveVerdict, { policy, findings: gateReport.findings });
  }
  if (subcommand === "report") {
    const stored = loadLocalAudit(process.cwd(), args[0]);
    if (!stored) {
      console.error("No saved audit report found in .shipcheck/.");
      return 4;
    }
    outputAuditReport(stored.report, stored.target, format);
    return exitCodeForVerdict(stored.report.verdict, { findings: stored.report.findings });
  }
  if (subcommand === "recheck") {
    const stored = loadLocalAudit(process.cwd(), args[0]);
    if (!stored) {
      console.error("No prior audit found to recheck.");
      return 4;
    }
    if (stored.command === "scan" && stored.targetDir) {
      const staticResult = scanCodebaseDirectory(stored.targetDir);
      const { report, legacy } = buildDevelopmentAuditReport(stored.targetDir, staticResult, {
        ingestFiles,
        runNative
      });
      if (saveEnabled) {
        saveLocalAudit(stored.targetDir, { ...stored, report });
      }
      outputAuditReport(report, path2.basename(stored.targetDir), format, legacy, stored.targetDir);
      return exitCodeForVerdict(report.verdict, { findings: report.findings });
    }
    if (stored.command === "audit-website") {
      return runCli(["audit", "website", stored.target, ...argv.slice(1)]);
    }
    console.error(`Cannot automatically recheck "${stored.command}" audit without source tool re-run.`);
    return 2;
  }
  printHelp();
  return 2;
}
var resolvedArgv1 = process.argv[1] ? (() => {
  try {
    return fs2.realpathSync(process.argv[1]);
  } catch {
    return path2.resolve(process.argv[1]);
  }
})() : "";
var isMain = process.env.VITEST !== "true" && (resolvedArgv1.endsWith("shipcheck-code.ts") || resolvedArgv1.endsWith("shipcheck.mjs") || path2.basename(resolvedArgv1) === "shipcheck");
if (isMain) {
  runCli(process.argv.slice(2)).then((code) => {
    process.exit(code);
  }).catch((err) => {
    console.error(err instanceof Error ? err.message : "ShipCheck CLI error");
    process.exit(3);
  });
}
export {
  computeTargetFingerprint,
  scanCodebaseDirectory
};
