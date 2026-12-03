#!/usr/bin/env node
var __require = /* @__PURE__ */ ((x) => typeof require !== "undefined" ? require : typeof Proxy !== "undefined" ? new Proxy(x, {
  get: (a, b) => (typeof require !== "undefined" ? require : a)[b]
}) : x)(function(x) {
  if (typeof require !== "undefined") return require.apply(this, arguments);
  throw Error('Dynamic require of "' + x + '" is not supported');
});

// scripts/shipcheck-code.ts
import { execFileSync, spawn } from "node:child_process";
import crypto5 from "node:crypto";
import fs4 from "node:fs";
import net2 from "node:net";
import path4 from "node:path";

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
  ["SECURITY" /* SECURITY */]: { id: "web/security-headers", title: "Transport & security headers" },
  ["DATABASE" /* DATABASE */]: { id: "db/integrity", title: "Database integrity & mutation safety" },
  ["PERFORMANCE" /* PERFORMANCE */]: { id: "perf/query-bounds", title: "Query bounds & blocking I/O" },
  ["OBSERVABILITY" /* OBSERVABILITY */]: { id: "obs/monitoring", title: "Error monitoring & observability" },
  ["ACCESSIBILITY" /* ACCESSIBILITY */]: { id: "a11y/interaction", title: "Keyboard & screen-reader interaction" },
  ["RELIABILITY" /* RELIABILITY */]: { id: "rel/error-handling", title: "Error handling & environment reliability" }
};
function mapSeverity(sev) {
  if (sev === "CRITICAL" /* CRITICAL */) return "critical";
  if (sev === "HIGH" /* HIGH */) return "high";
  if (sev === "MEDIUM" /* MEDIUM */) return "medium";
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
import fs from "node:fs";
import path from "node:path";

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

// backend/src/security/headers.ts
var FORBIDDEN_HEADER_NAMES = /* @__PURE__ */ new Set([
  "host",
  "content-length",
  "connection",
  "transfer-encoding",
  "keep-alive",
  "upgrade",
  "te",
  "trailer",
  "forwarded",
  "x-forwarded-for",
  "x-forwarded-host",
  "x-forwarded-proto",
  "x-real-ip"
]);
function sanitizeAuthHeaders(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return void 0;
  }
  const sanitized = {};
  let count = 0;
  for (const [rawKey, rawVal] of Object.entries(raw)) {
    if (count >= 8) break;
    const key = String(rawKey || "").trim();
    if (!key || key.length > 100 || !/^[A-Za-z0-9-]+$/.test(key)) {
      continue;
    }
    if (FORBIDDEN_HEADER_NAMES.has(key.toLowerCase())) {
      continue;
    }
    if (typeof rawVal !== "string") {
      continue;
    }
    const val = rawVal.replace(/[\r\n]+/g, " ").trim();
    if (!val || val.length > 4096) {
      continue;
    }
    sanitized[key] = val;
    count += 1;
  }
  return count > 0 ? sanitized : void 0;
}
function listHeaderNames(headers) {
  if (!headers) return [];
  return Object.keys(headers);
}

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
var HIGH_RISK_MCP_TOOL_REGEX = /(?:shell|bash|exec|eval|cmd|terminal|sql|drop|delete|remove|refund|charge|transfer|payout|deploy|publish|trigger|write|update|create|send_email)/i;
var CRITICAL_UNAUTH_MCP_TOOL_REGEX = /(?:shell|bash|exec|eval|cmd|terminal|drop|delete_db|transfer|payout)/i;
async function auditMcpEndpoint(rawUrl, options = {}) {
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const benchmarks = options.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const allowLocalScans = Boolean(options.allowLocalScans);
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  const mcpUrl = validated.normalizedUrl;
  const parsedUrl = new URL(mcpUrl);
  const isLoopback = parsedUrl.hostname === "127.0.0.1" || parsedUrl.hostname === "localhost" || parsedUrl.hostname === "::1";
  const baseHeaders = {
    ...sanitizeAuthHeaders(options.authHeaders) ?? {}
  };
  if (options.bearerToken?.trim()) {
    baseHeaders.Authorization = `Bearer ${options.bearerToken.trim()}`;
  }
  const suppliedAuth = Boolean(baseHeaders.Authorization || Object.keys(baseHeaders).length > 0);
  const evidence = [];
  const rawFindings = [];
  const checks = [];
  const limitations = [];
  const assumptions = [
    `Live MCP endpoint probed via JSON-RPC 2.0 (initialize + tools/list) under policy ${benchmarks.version}.`
  ];
  let initStatus = 0;
  let initJson = null;
  try {
    const initRes = await postJsonWithTimeout(
      mcpUrl,
      {
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2024-11-05",
          clientInfo: { name: "shipcheck-mcp-auditor", version: "1.0.0" },
          capabilities: {}
        }
      },
      baseHeaders
    );
    initStatus = initRes.status;
    initJson = initRes.json;
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Network failure";
    evidence.push({
      id: "ev_mcp_connect_err",
      kind: "observation",
      source: "shipcheck-mcp-auditor",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: mcpUrl,
      excerpt: `Failed to reach MCP endpoint: ${msg}`,
      confidence: "high"
    });
    rawFindings.push({
      id: "f_mcp_unreachable",
      ruleId: "auto/mcp-endpoint-unreachable",
      domain: "automation",
      title: "Live MCP endpoint unreachable",
      description: `POST ${mcpUrl} failed during MCP initialize handshake: ${msg}`,
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: ["ev_mcp_connect_err"],
      remediation: "Ensure the MCP server is running and accepts JSON-RPC 2.0 POST requests.",
      verificationCriteria: [`Verify POST ${mcpUrl} responds to JSON-RPC initialize.`]
    });
    checks.push({
      id: "auto/mcp-handshake",
      title: "MCP JSON-RPC 2.0 initialize handshake",
      domain: "automation",
      required: true,
      status: "error",
      evidenceIds: ["ev_mcp_connect_err"],
      reason: msg
    });
    const evidenceMap2 = new Map(evidence.map((e) => [e.id, e]));
    const findings2 = consolidateFindings(rawFindings, evidenceMap2);
    return {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id: `audit_mcp_${crypto2.randomBytes(5).toString("hex")}`,
      targetFingerprint: `mcp:${sha256Short2(mcpUrl)}`,
      domains: ["automation"],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict: evaluateAuditVerdict(checks, findings2),
      checks,
      findings: findings2,
      evidence,
      limitations,
      assumptions,
      startedAt,
      completedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  if ((initStatus === 401 || initStatus === 403) && !suppliedAuth) {
    evidence.push({
      id: "ev_mcp_auth_challenge",
      kind: "observation",
      source: "shipcheck-mcp-auditor",
      capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
      locator: mcpUrl,
      excerpt: `MCP endpoint returned HTTP ${initStatus} without bearer token (authentication enforced).`,
      confidence: "high"
    });
    checks.push(
      {
        id: "auto/mcp-auth-boundary",
        title: "MCP endpoint authentication boundary",
        domain: "automation",
        required: true,
        status: "passed",
        evidenceIds: ["ev_mcp_auth_challenge"]
      },
      {
        id: "auto/mcp-tool-schemas",
        title: "MCP tools/list schema & risk inspection",
        domain: "automation",
        required: true,
        status: "unassessed",
        evidenceIds: ["ev_mcp_auth_challenge"],
        reason: "Endpoint enforces authentication; pass --mcp-token or authHeaders to inspect registered tools."
      }
    );
    limitations.push(
      "Authenticated MCP endpoint rejected unauthenticated initialize; supply --mcp-token to inspect tool schemas."
    );
    const evidenceMap2 = new Map(evidence.map((e) => [e.id, e]));
    const findings2 = consolidateFindings(rawFindings, evidenceMap2);
    return {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id: `audit_mcp_${crypto2.randomBytes(5).toString("hex")}`,
      targetFingerprint: `mcp:${sha256Short2(mcpUrl)}`,
      domains: ["automation"],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict: evaluateAuditVerdict(checks, findings2),
      checks,
      findings: findings2,
      evidence,
      limitations,
      assumptions,
      startedAt,
      completedAt: (/* @__PURE__ */ new Date()).toISOString()
    };
  }
  const initResult = initJson?.result ?? null;
  const initOk = initStatus >= 200 && initStatus < 300 && Boolean(initResult?.protocolVersion || initResult?.serverInfo);
  const serverInfo = initResult?.serverInfo ?? {};
  evidence.push({
    id: "ev_mcp_init",
    kind: "observation",
    source: "shipcheck-mcp-auditor",
    capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
    locator: mcpUrl,
    excerpt: `HTTP ${initStatus} | server=${serverInfo.name || "unknown"}@${serverInfo.version || "?"} | protocol=${String(initResult?.protocolVersion || "unknown")}`,
    confidence: "high"
  });
  if (!initOk) {
    rawFindings.push({
      id: "f_mcp_bad_init",
      ruleId: "auto/mcp-invalid-handshake",
      domain: "automation",
      title: `MCP initialize handshake failed (HTTP ${initStatus})`,
      description: `POST ${mcpUrl} did not return a valid JSON-RPC 2.0 initialize result.`,
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: ["ev_mcp_init"],
      remediation: "Implement JSON-RPC 2.0 initialize returning protocolVersion, capabilities, and serverInfo.",
      verificationCriteria: ["POST initialize returns HTTP 200 with result.protocolVersion."]
    });
  }
  checks.push({
    id: "auto/mcp-handshake",
    title: "MCP JSON-RPC 2.0 initialize handshake",
    domain: "automation",
    required: true,
    status: initOk ? "passed" : "failed",
    evidenceIds: ["ev_mcp_init"]
  });
  const toolsRes = await postJsonWithTimeout(
    mcpUrl,
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    baseHeaders
  );
  const toolsResult = toolsRes.json?.result ?? null;
  const tools = Array.isArray(toolsResult?.tools) ? toolsResult.tools : [];
  evidence.push({
    id: "ev_mcp_tools",
    kind: "observation",
    source: "shipcheck-mcp-auditor",
    capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
    locator: mcpUrl,
    artifactHash: sha256Short2(JSON.stringify(tools)),
    excerpt: `tools/list returned HTTP ${toolsRes.status} with ${tools.length} tool(s): ${tools.map((t) => t.name).filter(Boolean).slice(0, 8).join(", ") || "none"}`,
    confidence: "high"
  });
  if (!suppliedAuth && toolsRes.status >= 200 && toolsRes.status < 300) {
    const highRiskNames = tools.map((t) => t.name || "").filter((name) => HIGH_RISK_MCP_TOOL_REGEX.test(name));
    const criticalUnauthNames = highRiskNames.filter(
      (name) => CRITICAL_UNAUTH_MCP_TOOL_REGEX.test(name)
    );
    if (criticalUnauthNames.length > 0 && !isLoopback) {
      rawFindings.push({
        id: "f_mcp_unauth_crit",
        ruleId: "auto/mcp-unauthenticated-critical-tools",
        domain: "automation",
        title: `Unauthenticated MCP endpoint exposes high-risk tools: ${criticalUnauthNames.join(", ")}`,
        description: `Public MCP endpoint ${mcpUrl} allows unauthenticated tools/list and exposes destructive/execution tools.`,
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_mcp_tools"],
        remediation: "Require Bearer token / OAuth authentication on HTTP MCP endpoints before exposing mutating tools.",
        verificationCriteria: ["Unauthenticated POST to MCP endpoint returns HTTP 401."]
      });
      checks.push({
        id: "auto/mcp-auth-boundary",
        title: "MCP endpoint authentication boundary",
        domain: "automation",
        required: true,
        status: "failed",
        evidenceIds: ["ev_mcp_tools"]
      });
    } else if (highRiskNames.length > 0) {
      rawFindings.push({
        id: "f_mcp_unauth_warn",
        ruleId: "auto/mcp-unauthenticated-endpoint",
        domain: "automation",
        title: `MCP endpoint responds without bearer authentication (${highRiskNames.length} action tool(s))`,
        description: `${mcpUrl} accepted unauthenticated initialize/tools/list calls while exposing state-changing or network tools (${highRiskNames.slice(0, 4).join(", ")}).`,
        severity: isLoopback ? "low" : "medium",
        confidence: "high",
        blocker: false,
        evidenceIds: ["ev_mcp_tools"],
        remediation: "Configure bearer token auth (e.g., SHIPCHECK_MCP_TOKEN) before exposing this MCP server outside localhost.",
        verificationCriteria: ["Verify unauthenticated MCP requests return HTTP 401 in production."]
      });
      checks.push({
        id: "auto/mcp-auth-boundary",
        title: "MCP endpoint authentication boundary",
        domain: "automation",
        required: true,
        status: "passed",
        evidenceIds: ["ev_mcp_tools"]
      });
    } else {
      checks.push({
        id: "auto/mcp-auth-boundary",
        title: "MCP endpoint authentication boundary",
        domain: "automation",
        required: true,
        status: "passed",
        evidenceIds: ["ev_mcp_tools"]
      });
    }
  } else {
    checks.push({
      id: "auto/mcp-auth-boundary",
      title: "MCP endpoint authentication boundary",
      domain: "automation",
      required: true,
      status: "passed",
      evidenceIds: ["ev_mcp_init"]
    });
  }
  let toolSchemaFailed = toolsRes.status >= 400 || !Array.isArray(toolsResult?.tools);
  if (toolSchemaFailed) {
    rawFindings.push({
      id: "f_mcp_tools_list_fail",
      ruleId: "auto/mcp-tools-list-failed",
      domain: "automation",
      title: `MCP tools/list failed (HTTP ${toolsRes.status})`,
      description: "MCP server failed to return a tools array from tools/list.",
      severity: "critical",
      confidence: "high",
      blocker: true,
      evidenceIds: ["ev_mcp_tools"],
      remediation: "Return { tools: [...] } from JSON-RPC tools/list.",
      verificationCriteria: ["Verify tools/list returns HTTP 200 with a tools array."]
    });
  } else {
    const missingSchemas = [];
    const missingDescriptions = [];
    for (const tool of tools) {
      const name = tool.name || "(unnamed)";
      if (!tool.inputSchema || tool.inputSchema.type !== "object") {
        missingSchemas.push(name);
      }
      if (!tool.description || tool.description.trim().length < 10) {
        missingDescriptions.push(name);
      }
    }
    if (missingSchemas.length > 0) {
      toolSchemaFailed = true;
      rawFindings.push({
        id: "f_mcp_missing_schema",
        ruleId: "auto/mcp-missing-input-schema",
        domain: "automation",
        title: `MCP tools missing typed object inputSchema: ${missingSchemas.join(", ")}`,
        description: "Tools without JSON Schema object definitions invite malformed LLM arguments and runtime injection.",
        severity: "high",
        confidence: "high",
        blocker: true,
        evidenceIds: ["ev_mcp_tools"],
        remediation: 'Add explicit JSON Schema (type: "object", properties, required) to every MCP tool.',
        verificationCriteria: ["Confirm every tool in tools/list includes an object inputSchema."]
      });
    }
    if (missingDescriptions.length > 0) {
      rawFindings.push({
        id: "f_mcp_weak_desc",
        ruleId: "auto/mcp-weak-tool-descriptions",
        domain: "automation",
        title: `MCP tools lack clear descriptions: ${missingDescriptions.join(", ")}`,
        description: "Vague or empty tool descriptions increase mis-invocations by LLM planners.",
        severity: "medium",
        confidence: "high",
        blocker: false,
        evidenceIds: ["ev_mcp_tools"],
        remediation: "Provide concise descriptions specifying side effects, inputs, and preconditions for each tool.",
        verificationCriteria: ["Ensure every MCP tool has >= 10 char description."]
      });
    }
    if (tools.length > 40) {
      rawFindings.push({
        id: "f_mcp_tool_bloat",
        ruleId: "auto/mcp-tool-surface-bloat",
        domain: "automation",
        title: `Large MCP tool surface (${tools.length} tools) may degrade tool selection accuracy`,
        description: "Exposing >40 tools on one MCP endpoint bloats agent system prompts and increases mis-routing.",
        severity: "low",
        confidence: "medium",
        blocker: false,
        evidenceIds: ["ev_mcp_tools"],
        remediation: "Group or scope MCP tools by domain (<40 per server endpoint).",
        verificationCriteria: ["Keep exposed MCP tools focused and <= 40 per endpoint."]
      });
    }
  }
  checks.push({
    id: "auto/mcp-tool-schemas",
    title: "MCP tools/list schema & risk inspection",
    domain: "automation",
    required: true,
    status: toolSchemaFailed ? "failed" : "passed",
    evidenceIds: ["ev_mcp_tools"]
  });
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_mcp_${crypto2.randomBytes(5).toString("hex")}`,
    targetFingerprint: `mcp:${sha256Short2(`${mcpUrl}|${tools.length}`)}`,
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
function collectAgentCodeFiles(rootDir) {
  const ignored = /* @__PURE__ */ new Set([
    "node_modules",
    ".git",
    "dist",
    "bin",
    "build",
    ".next",
    "coverage",
    "playwright-report",
    ".shipcheck",
    "tests",
    "eval"
  ]);
  const results = [];
  const walk = (dir) => {
    let entries;
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (ignored.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && /\.(?:ts|tsx|js|jsx|mjs|cjs|py)$/i.test(entry.name)) {
        const rel = path.relative(rootDir, full).replace(/\\/g, "/");
        if (rel === "scripts/shipcheck-code.ts" || rel === "backend/src/scanner/automationEngine.ts" || rel.includes(".test.") || rel.includes(".spec.")) {
          continue;
        }
        results.push(full);
      }
    }
  };
  walk(rootDir);
  return results;
}
async function auditAgentCodebase(rootDir, options = {}) {
  const startedAt = (/* @__PURE__ */ new Date()).toISOString();
  const benchmarks = options.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const resolvedRoot = path.resolve(rootDir);
  const files = collectAgentCodeFiles(resolvedRoot);
  const evidence = [];
  const rawFindings = [];
  const checks = [];
  const limitations = [];
  const assumptions = [
    `Agent codebase & MCP config audited statically under policy ${benchmarks.version}.`
  ];
  let agentFilesDetected = 0;
  let hasUnsafeToolExec = false;
  let hasUnboundedLoop = false;
  let hasMissingTokenCap = false;
  const llmCallRegex = /\b(?:generateContent|chat\.completions\.create|messages\.create|generateText|streamText)\s*\(/g;
  const loopRegex = /\bwhile\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)/g;
  const unsafeExecRegex = /\b(?:eval|new\s+Function|execSync|child_process\.exec)\s*\(/g;
  for (const absPath of files) {
    const relPath = path.relative(resolvedRoot, absPath).replace(/\\/g, "/");
    const content = fs.readFileSync(absPath, "utf8");
    const isAgentFile = /@google\/genai|openai|@anthropic-ai|langchain|@modelcontextprotocol\/sdk|ai\/rsc|maxSteps|tools\/list/i.test(
      content
    );
    if (!isAgentFile) continue;
    agentFilesDetected += 1;
    const evId = `ev_agent_file_${agentFilesDetected}`;
    evidence.push({
      id: evId,
      kind: "source",
      source: "shipcheck-agent-static-scanner",
      capturedAt: startedAt,
      locator: relPath,
      artifactHash: sha256Short2(content),
      excerpt: `Detected AI/MCP integration patterns in ${relPath}.`,
      confidence: "high"
    });
    if (unsafeExecRegex.test(content) && !content.includes("shipcheck-ignore")) {
      hasUnsafeToolExec = true;
      rawFindings.push({
        id: `f_agent_exec_${agentFilesDetected}`,
        ruleId: "auto/agent-unsafe-tool-execution",
        domain: "automation",
        title: `Agent/MCP module invokes unsafe dynamic execution (${relPath})`,
        description: `${relPath} combines LLM/MCP integration with dynamic code evaluation or shell exec without isolation.`,
        severity: "critical",
        confidence: "high",
        blocker: true,
        evidenceIds: [evId],
        remediation: "Never pass LLM/tool arguments into dynamic eval or shell exec; use typed dispatch tables.",
        verificationCriteria: [`Remove unsafe dynamic execution calls from ${relPath}.`]
      });
    }
    if (loopRegex.test(content) && !/(?:maxSteps|maxIterations|maxTurns|circuitBreaker|abortSignal)/i.test(content)) {
      hasUnboundedLoop = true;
      rawFindings.push({
        id: `f_agent_loop_${agentFilesDetected}`,
        ruleId: "auto/agent-unbounded-loop",
        domain: "automation",
        title: `Potentially unbounded agent execution loop in ${relPath}`,
        description: `${relPath} uses an infinite while(true)/for(;;) loop without explicit maxSteps, maxIterations, or abortSignal caps.`,
        severity: "high",
        confidence: "medium",
        blocker: true,
        evidenceIds: [evId],
        remediation: "Enforce explicit maxSteps/maxIterations and a per-run cost/timeout budget.",
        verificationCriteria: [`Add explicit step limit and AbortSignal termination in ${relPath}.`]
      });
    }
    if (llmCallRegex.test(content) && !/(?:maxOutputTokens|max_tokens|maxTokens)/i.test(content)) {
      hasMissingTokenCap = true;
      rawFindings.push({
        id: `f_agent_tokens_${agentFilesDetected}`,
        ruleId: "auto/agent-missing-token-budget",
        domain: "automation",
        title: `LLM inference call lacks maxOutputTokens / max_tokens cap (${relPath})`,
        description: `${relPath} invokes an LLM SDK without setting explicit output token caps.`,
        severity: "medium",
        confidence: "medium",
        blocker: false,
        evidenceIds: [evId],
        remediation: "Set maxOutputTokens / max_tokens on inference calls to bound latency and cost.",
        verificationCriteria: [`Configure output token limit on LLM calls in ${relPath}.`]
      });
    }
  }
  const mcpJsonPath = path.join(resolvedRoot, ".mcp.json");
  const mcpReports = [];
  if (fs.existsSync(mcpJsonPath)) {
    try {
      const mcpDoc = JSON.parse(fs.readFileSync(mcpJsonPath, "utf8"));
      const servers = Object.entries(mcpDoc.mcpServers ?? {});
      evidence.push({
        id: "ev_agent_mcp_json",
        kind: "source",
        source: ".mcp.json",
        capturedAt: startedAt,
        locator: ".mcp.json",
        excerpt: `Declared ${servers.length} MCP server(s): ${servers.map(([k]) => k).join(", ")}`,
        confidence: "high"
      });
      for (const [name, cfg] of servers) {
        if (cfg.url && /^https?:\/\//i.test(cfg.url) && !cfg.url.includes("${")) {
          try {
            const sub = await auditMcpEndpoint(cfg.url, {
              targetLabel: name,
              allowLocalScans: options.allowLocalScans,
              bearerToken: options.mcpToken,
              benchmarks
            });
            mcpReports.push(sub);
          } catch (err) {
            limitations.push(
              `Skipped live probe of MCP server "${name}" (${cfg.url}): ${err instanceof Error ? err.message : "unreachable"}`
            );
          }
        }
      }
    } catch {
      limitations.push("Found .mcp.json but failed to parse JSON.");
    }
  }
  if (agentFilesDetected === 0 && mcpReports.length === 0) {
    checks.push({
      id: "auto/agent-code-guardrails",
      title: "Agent SDK & tool safety guardrails",
      domain: "automation",
      required: false,
      status: "not_applicable",
      evidenceIds: [],
      reason: "No AI agent SDK calls or live .mcp.json HTTP servers detected in directory."
    });
  } else {
    checks.push(
      {
        id: "auto/agent-code-guardrails",
        title: "Agent SDK & tool execution safety",
        domain: "automation",
        required: true,
        status: hasUnsafeToolExec || hasUnboundedLoop ? "failed" : "passed",
        evidenceIds: evidence.slice(0, 4).map((e) => e.id)
      },
      {
        id: "auto/agent-token-budgets",
        title: "LLM token & loop budget caps",
        domain: "automation",
        required: false,
        status: hasMissingTokenCap ? "failed" : "passed",
        evidenceIds: evidence.slice(0, 4).map((e) => e.id)
      }
    );
  }
  for (const sub of mcpReports) {
    checks.push(...sub.checks);
    rawFindings.push(...sub.findings);
    evidence.push(...sub.evidence);
    limitations.push(...sub.limitations);
  }
  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_agent_${crypto2.randomBytes(5).toString("hex")}`,
    targetFingerprint: `agent:${sha256Short2(`${resolvedRoot}|${agentFilesDetected}`)}`,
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
import { chromium as chromium2 } from "playwright";

// backend/src/scanner/browserResolver.ts
import fs2 from "node:fs";
import os from "node:os";
import path2 from "node:path";
var cachedExecutablePath;
function findBinaryInDir(baseDir) {
  if (!fs2.existsSync(baseDir)) return null;
  let entries;
  try {
    entries = fs2.readdirSync(baseDir, { withFileTypes: true });
  } catch {
    return null;
  }
  const sorted = [...entries].sort((a, b) => b.name.localeCompare(a.name, void 0, { numeric: true }));
  for (const entry of sorted) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith("chromium-")) {
      const linuxCandidate = path2.join(baseDir, entry.name, "chrome-linux64", "chrome");
      if (fs2.existsSync(linuxCandidate)) return linuxCandidate;
      const macCandidate = path2.join(
        baseDir,
        entry.name,
        "chrome-mac-arm64",
        "Google Chrome for Testing.app",
        "Contents",
        "MacOS",
        "Google Chrome for Testing"
      );
      if (fs2.existsSync(macCandidate)) return macCandidate;
      const macIntelCandidate = path2.join(
        baseDir,
        entry.name,
        "chrome-mac",
        "Google Chrome for Testing.app",
        "Contents",
        "MacOS",
        "Google Chrome for Testing"
      );
      if (fs2.existsSync(macIntelCandidate)) return macIntelCandidate;
    }
  }
  for (const entry of sorted) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith("headless_shell-")) {
      const linuxCandidate = path2.join(baseDir, entry.name, "headless_shell");
      if (fs2.existsSync(linuxCandidate)) return linuxCandidate;
      const macCandidate = path2.join(
        baseDir,
        entry.name,
        "chrome-headless-shell-mac-arm64",
        "chrome-headless-shell"
      );
      if (fs2.existsSync(macCandidate)) return macCandidate;
      const macIntelCandidate = path2.join(
        baseDir,
        entry.name,
        "chrome-headless-shell-mac",
        "chrome-headless-shell"
      );
      if (fs2.existsSync(macIntelCandidate)) return macIntelCandidate;
    }
  }
  return null;
}
function resolveChromiumExecutablePath() {
  if (cachedExecutablePath !== void 0) {
    return cachedExecutablePath ?? void 0;
  }
  const envPath = process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH?.trim();
  if (envPath && fs2.existsSync(envPath)) {
    cachedExecutablePath = envPath;
    return envPath;
  }
  try {
    const playwrightPkg = __require.resolve("playwright/package.json", {
      paths: [process.cwd()]
    });
    const browsersRoot = path2.join(
      path2.dirname(playwrightPkg),
      ".cache",
      "ms-playwright"
    );
    const found = findBinaryInDir(browsersRoot);
    if (found) {
      cachedExecutablePath = found;
      return found;
    }
  } catch {
  }
  const searchDirs = [
    path2.join(os.homedir(), "Library", "Caches", "ms-playwright"),
    path2.join(os.homedir(), ".cache", "ms-playwright"),
    "/ms-playwright",
    path2.join(process.cwd(), "node_modules", ".cache", "ms-playwright")
  ].filter((d) => Boolean(d));
  for (const dir of searchDirs) {
    const found = findBinaryInDir(dir);
    if (found) {
      cachedExecutablePath = found;
      return found;
    }
  }
  const systemCandidates = [
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable"
  ];
  for (const candidate of systemCandidates) {
    if (fs2.existsSync(candidate)) {
      cachedExecutablePath = candidate;
      return candidate;
    }
  }
  cachedExecutablePath = null;
  return void 0;
}

// backend/src/scanner/marketSignalEngine.ts
import { chromium } from "playwright";
async function fetchJsonWithTimeout(url, fetchImpl, init = {}, timeoutMs = 6e3) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      ...init,
      signal: controller.signal,
      headers: {
        "User-Agent": "ShipCheck-MarketProbe/1.0 (+https://shipcheck.dev)",
        Accept: "application/json",
        ...init.headers || {}
      }
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}
async function fetchTextWithTimeout(url, fetchImpl, timeoutMs = 6e3) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: "GET",
      signal: controller.signal,
      headers: {
        "User-Agent": "ShipCheck-MarketProbe/1.0 (+https://shipcheck.dev)",
        Accept: "application/rss+xml, application/xml, text/xml, text/html"
      }
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
    }
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}
function parseRssItems(xml) {
  const items = [];
  const itemMatches = xml.matchAll(/<item>([\s\S]*?)<\/item>/gi);
  for (const match of itemMatches) {
    const block = match[1] || "";
    const title = (block.match(/<title>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/title>/i)?.[1] || "").trim();
    const link = (block.match(/<link>([\s\S]*?)<\/link>/i)?.[1] || "").trim();
    const pubDate = (block.match(/<pubDate>([\s\S]*?)<\/pubDate>/i)?.[1] || "").trim();
    if (title && /^https?:\/\//i.test(link)) {
      items.push({ title, link, pubDate: pubDate || void 0 });
    }
    if (items.length >= 10) break;
  }
  return items;
}
function extractUrlsFromText(text) {
  const urls = [];
  for (const match of text.matchAll(/https?:\/\/[^\s"'<>)]+/gi)) {
    try {
      const parsed = new URL(match[0]);
      if (!parsed.hostname.includes("reddit.com") && !parsed.hostname.includes("news.ycombinator.com") && !parsed.hostname.includes("github.com") && !parsed.hostname.includes("google.com") && !parsed.hostname.includes("npmjs.com")) {
        urls.push(parsed.origin + (parsed.pathname.includes("pricing") ? parsed.pathname : ""));
      }
    } catch {
    }
  }
  return urls;
}
async function discoverCommercialUrlsWithBrowser(query, allowLocalScans) {
  if (process.env.FORCE_HTTP_FALLBACK === "true") {
    return [];
  }
  let browser;
  try {
    const remoteWs = process.env.BROWSER_WS_ENDPOINT?.trim();
    const executablePath = resolveChromiumExecutablePath();
    browser = remoteWs ? await chromium.connectOverCDP(remoteWs).catch(() => chromium.connect(remoteWs)) : await chromium.launch({
      ...executablePath ? { executablePath } : {},
      headless: true,
      args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]
    });
    const page = await browser.newPage();
    await page.route("**/*", async (route) => {
      const reqUrl = route.request().url();
      if (route.request().resourceType() === "image" || route.request().resourceType() === "font") {
        return route.abort();
      }
      if (reqUrl.startsWith("http")) {
        try {
          await normalizeAndValidateUrl(reqUrl, { allowLocalScans });
        } catch {
          return route.abort();
        }
      }
      return route.continue();
    });
    const searchUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(`${query} pricing software`)}`;
    await page.goto(searchUrl, { waitUntil: "domcontentloaded", timeout: 7e3 });
    const links = await page.evaluate(() => {
      return Array.from(document.querySelectorAll("a.result__a, a[href]")).map((el) => el.href).filter((h) => /^https?:\/\//i.test(h)).slice(0, 20);
    });
    const out = [];
    for (const link of links) {
      try {
        const parsed = new URL(link);
        if (parsed.hostname.includes("duckduckgo.com") || parsed.hostname.includes("reddit.com") || parsed.hostname.includes("wikipedia.org") || parsed.hostname.includes("youtube.com")) {
          continue;
        }
        await normalizeAndValidateUrl(link, { allowLocalScans });
        out.push(link);
        if (out.length >= 4) break;
      } catch {
      }
    }
    return out;
  } catch {
    return [];
  } finally {
    if (browser) await browser.close().catch(() => {
    });
  }
}
async function gatherMarketSignals(rawQuery, options = {}) {
  const query = rawQuery.trim();
  const lookbackDays = Math.max(7, Math.min(90, options.lookbackDays ?? 30));
  const fetchImpl = options.fetchImpl ?? fetch;
  const capturedAt = (/* @__PURE__ */ new Date()).toISOString();
  const nowSec = Math.floor(Date.now() / 1e3);
  const cutoffRecentSec = nowSec - lookbackDays * 86400;
  const cutoffYearSec = nowSec - 365 * 86400;
  const recentIsoDate = new Date(cutoffRecentSec * 1e3).toISOString().slice(0, 10);
  const sourcesQueried = [];
  const sourcesSucceeded = [];
  const limitations = [];
  const topMatches = [];
  const discoveredUrlSet = /* @__PURE__ */ new Set();
  let signals30d = 0;
  let signals365d = 0;
  let highIntentPainHits = 0;
  let openSourceRepoCount = 0;
  let topRepoStars = 0;
  const painRegex = /\b(alternative|replace|looking for|need a tool|recommend|pain|frustrat|pricing|broken|worth paying|hate|struggling|how do you)\b/i;
  const tasks = [];
  sourcesQueried.push("hacker_news");
  tasks.push(
    (async () => {
      try {
        const recentUrl = `https://hn.algolia.com/api/v1/search_by_date?query=${encodeURIComponent(
          query
        )}&tags=(story,ask_hn,show_hn)&numericFilters=created_at_i>${cutoffRecentSec}&hitsPerPage=10`;
        const yearUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(
          query
        )}&tags=(story,ask_hn,show_hn)&numericFilters=created_at_i>${cutoffYearSec}&hitsPerPage=5`;
        const [recentData, yearData] = await Promise.all([
          // shipcheck-ignore: Promise.all parallel fetch, not DB query loop
          fetchJsonWithTimeout(recentUrl, fetchImpl),
          fetchJsonWithTimeout(yearUrl, fetchImpl)
        ]);
        sourcesSucceeded.push("hacker_news");
        signals30d += recentData.nbHits ?? recentData.hits?.length ?? 0;
        signals365d += yearData.nbHits ?? recentData.nbHits ?? 0;
        for (const hit of recentData.hits ?? []) {
          const title = hit.title || "HN thread";
          if (painRegex.test(title)) highIntentPainHits += 1;
          topMatches.push({
            source: "hacker_news",
            title,
            url: hit.url || `https://news.ycombinator.com/item?id=${hit.objectID}`,
            publishedAt: hit.created_at,
            engagementScore: (hit.points ?? 0) + (hit.num_comments ?? 0)
          });
          if (hit.url) {
            for (const u of extractUrlsFromText(hit.url)) discoveredUrlSet.add(u);
          }
        }
      } catch (err) {
        limitations.push(
          `HN Algolia lookup unavailable (${err instanceof Error ? err.message : "network error"}).`
        );
      }
    })()
  );
  sourcesQueried.push("github");
  tasks.push(
    (async () => {
      try {
        const ghHeaders = {
          Accept: "application/vnd.github+json"
        };
        if (process.env.GITHUB_TOKEN) {
          ghHeaders.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
        }
        const repoUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(
          `${query} pushed:>=${recentIsoDate}`
        )}&sort=stars&order=desc&per_page=5`;
        const repoData = await fetchJsonWithTimeout(repoUrl, fetchImpl, { headers: ghHeaders });
        sourcesSucceeded.push("github");
        const repoHits = repoData.total_count ?? repoData.items?.length ?? 0;
        openSourceRepoCount = repoHits;
        signals30d += Math.min(repoHits, 50);
        signals365d += repoHits;
        for (const repo of repoData.items ?? []) {
          const stars = repo.stargazers_count ?? 0;
          if (stars > topRepoStars) topRepoStars = stars;
          topMatches.push({
            source: "github",
            title: `${repo.full_name} (${stars}\u2605)`,
            url: repo.html_url,
            publishedAt: repo.pushed_at,
            engagementScore: stars,
            snippet: repo.description || void 0
          });
          if (repo.homepage && /^https?:\/\//i.test(repo.homepage)) {
            discoveredUrlSet.add(repo.homepage);
          }
        }
      } catch (err) {
        limitations.push(
          `GitHub Search API lookup unavailable (${err instanceof Error ? err.message : "rate/network error"}).`
        );
      }
    })()
  );
  sourcesQueried.push("npm");
  tasks.push(
    (async () => {
      try {
        const npmUrl = `https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(query)}&size=5`;
        const npmData = await fetchJsonWithTimeout(npmUrl, fetchImpl);
        sourcesSucceeded.push("npm");
        const cutoffMs = cutoffRecentSec * 1e3;
        for (const obj of npmData.objects ?? []) {
          const pkg = obj.package;
          const pubMs = pkg.date ? Date.parse(pkg.date) : 0;
          if (pubMs >= cutoffMs) {
            signals30d += 1;
          }
          signals365d += 1;
          topMatches.push({
            source: "npm",
            title: `npm: ${pkg.name}`,
            url: pkg.links?.npm || `https://www.npmjs.com/package/${pkg.name}`,
            publishedAt: pkg.date,
            snippet: pkg.description
          });
        }
      } catch (err) {
        limitations.push(
          `npm registry lookup unavailable (${err instanceof Error ? err.message : "network error"}).`
        );
      }
    })()
  );
  sourcesQueried.push("reddit");
  tasks.push(
    (async () => {
      try {
        const redditUrl = `https://www.reddit.com/search.json?q=${encodeURIComponent(
          query
        )}&t=month&sort=relevance&limit=8`;
        const redditData = await fetchJsonWithTimeout(redditUrl, fetchImpl);
        sourcesSucceeded.push("reddit");
        const posts = redditData.data?.children ?? [];
        signals30d += posts.length;
        signals365d += posts.length;
        for (const child of posts) {
          const d = child.data;
          if (!d?.title) continue;
          if (painRegex.test(`${d.title} ${d.selftext || ""}`)) {
            highIntentPainHits += 1;
          }
          topMatches.push({
            source: "reddit",
            title: d.title,
            url: d.permalink ? `https://www.reddit.com${d.permalink}` : d.url || "https://www.reddit.com",
            publishedAt: d.created_utc ? new Date(d.created_utc * 1e3).toISOString() : void 0,
            engagementScore: (d.score ?? 0) + (d.num_comments ?? 0)
          });
          for (const u of extractUrlsFromText(d.selftext || "")) {
            discoveredUrlSet.add(u);
          }
        }
      } catch (err) {
        limitations.push(
          `Reddit search unavailable (${err instanceof Error ? err.message : "blocked/network error"}).`
        );
      }
    })()
  );
  const serperKey = process.env.SERPER_API_KEY?.trim();
  const googleKey = process.env.GOOGLE_SEARCH_API_KEY?.trim();
  const googleCx = process.env.GOOGLE_SEARCH_CX?.trim();
  if (serperKey) {
    sourcesQueried.push("google_search");
    tasks.push(
      (async () => {
        try {
          const data = await fetchJsonWithTimeout("https://google.serper.dev/search", fetchImpl, {
            method: "POST",
            headers: {
              "X-API-KEY": serperKey,
              "Content-Type": "application/json"
            },
            body: JSON.stringify({ q: query, tbs: "qdr:m", num: 8 })
          });
          sourcesSucceeded.push("google_search");
          const organic = data.organic ?? [];
          signals30d += organic.length;
          signals365d += organic.length;
          for (const item of organic) {
            if (!item.link || !item.title) continue;
            if (painRegex.test(`${item.title} ${item.snippet || ""}`)) highIntentPainHits += 1;
            topMatches.push({
              source: "google_search",
              title: item.title,
              url: item.link,
              publishedAt: item.date,
              snippet: item.snippet
            });
            for (const u of extractUrlsFromText(item.link)) discoveredUrlSet.add(u);
          }
        } catch (err) {
          limitations.push(
            `Google Serper search unavailable (${err instanceof Error ? err.message : "network error"}).`
          );
        }
      })()
    );
  } else if (googleKey && googleCx) {
    sourcesQueried.push("google_search");
    tasks.push(
      (async () => {
        try {
          const csUrl = `https://www.googleapis.com/customsearch/v1?key=${encodeURIComponent(
            googleKey
          )}&cx=${encodeURIComponent(googleCx)}&q=${encodeURIComponent(query)}&dateRestrict=m1&num=8`;
          const data = await fetchJsonWithTimeout(csUrl, fetchImpl);
          sourcesSucceeded.push("google_search");
          const items = data.items ?? [];
          signals30d += items.length;
          signals365d += Number(data.searchInformation?.totalResults || items.length);
          for (const item of items) {
            if (!item.link || !item.title) continue;
            if (painRegex.test(`${item.title} ${item.snippet || ""}`)) highIntentPainHits += 1;
            topMatches.push({
              source: "google_search",
              title: item.title,
              url: item.link,
              snippet: item.snippet
            });
            for (const u of extractUrlsFromText(item.link)) discoveredUrlSet.add(u);
          }
        } catch (err) {
          limitations.push(
            `Google Custom Search unavailable (${err instanceof Error ? err.message : "network error"}).`
          );
        }
      })()
    );
  } else {
    sourcesQueried.push("google_news");
    tasks.push(
      (async () => {
        try {
          const rssUrl = `https://news.google.com/rss/search?q=${encodeURIComponent(
            `${query} when:${lookbackDays}d`
          )}&hl=en-US&gl=US&ceid=US:en`;
          const xml = await fetchTextWithTimeout(rssUrl, fetchImpl);
          sourcesSucceeded.push("google_news");
          const items = parseRssItems(xml);
          signals30d += items.length;
          signals365d += items.length;
          for (const item of items) {
            if (painRegex.test(item.title)) highIntentPainHits += 1;
            topMatches.push({
              source: "google_news",
              title: item.title,
              url: item.link,
              publishedAt: item.pubDate
            });
          }
        } catch (err) {
          limitations.push(
            `Google News 30d feed unavailable (${err instanceof Error ? err.message : "network error"}).`
          );
        }
      })()
    );
  }
  await Promise.all(tasks);
  if (options.useBrowserDiscovery !== false && discoveredUrlSet.size < 2 && sourcesSucceeded.length > 0) {
    sourcesQueried.push("agent_browser");
    const browserUrls = await discoverCommercialUrlsWithBrowser(
      query,
      Boolean(options.allowLocalScans)
    );
    if (browserUrls.length > 0) {
      sourcesSucceeded.push("agent_browser");
      for (const u of browserUrls) {
        discoveredUrlSet.add(u);
        topMatches.push({
          source: "agent_browser",
          title: `Discovered competitor candidate: ${new URL(u).hostname}`,
          url: u
        });
      }
    }
  }
  return {
    query,
    lookbackDays,
    capturedAt,
    sourcesQueried,
    sourcesSucceeded,
    signals30d,
    signals365d,
    highIntentPainHits,
    openSourceRepoCount,
    topRepoStars,
    discoveredCommercialUrls: Array.from(discoveredUrlSet).slice(0, 5),
    topMatches: topMatches.slice(0, 15),
    limitations
  };
}

// backend/src/scanner/businessEngine.ts
function sha256Short3(input) {
  return crypto3.createHash("sha256").update(input).digest("hex").slice(0, 16);
}
async function fetchHtmlSnapshot(rawUrl, allowLocalScans, authHeaders) {
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  const origin = new URL(validated.normalizedUrl).origin;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8e3);
  try {
    const headers = {
      "User-Agent": "ShipCheck-BusinessAudit/1.0",
      Accept: "text/html,application/xhtml+xml"
    };
    if (authHeaders) {
      for (const [k, v] of Object.entries(authHeaders)) {
        headers[k] = v;
      }
    }
    const response = await fetch(validated.normalizedUrl, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers
    });
    if (response.url) {
      await normalizeAndValidateUrl(response.url, { allowLocalScans });
    }
    const finalOrigin = new URL(response.url || validated.normalizedUrl).origin;
    if (finalOrigin !== origin && authHeaders) {
    }
    const html = (await response.text()).slice(0, 512e3);
    return {
      url: response.url || validated.normalizedUrl,
      status: response.status,
      html,
      renderedVia: "http"
    };
  } finally {
    clearTimeout(timeout);
  }
}
async function fetchRenderedOfferSnapshot(rawUrl, allowLocalScans, authHeaders) {
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  if (process.env.FORCE_HTTP_FALLBACK === "true") {
    return fetchHtmlSnapshot(validated.normalizedUrl, allowLocalScans, authHeaders);
  }
  let browser;
  try {
    const remoteWs = process.env.BROWSER_WS_ENDPOINT?.trim();
    const executablePath = resolveChromiumExecutablePath();
    browser = remoteWs ? await chromium2.connectOverCDP(remoteWs).catch(() => chromium2.connect(remoteWs)) : await chromium2.launch({
      ...executablePath ? { executablePath } : {},
      headless: true,
      args: ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]
    });
  } catch {
    return fetchHtmlSnapshot(validated.normalizedUrl, allowLocalScans, authHeaders);
  }
  const origin = new URL(validated.normalizedUrl).origin;
  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: "ShipCheck-BusinessAudit/1.0"
    });
    const page = await context.newPage();
    await page.route("**/*", async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      const rType = req.resourceType();
      if (rType === "media" || rType === "font") {
        return route.abort();
      }
      if (reqUrl.startsWith("http://") || reqUrl.startsWith("https://")) {
        try {
          await normalizeAndValidateUrl(reqUrl, { allowLocalScans });
        } catch {
          return route.abort();
        }
      }
      if (authHeaders) {
        try {
          if (new URL(reqUrl).origin === origin) {
            return route.continue({ headers: { ...req.headers(), ...authHeaders } });
          }
        } catch {
        }
      }
      return route.continue();
    });
    const response = await page.goto(validated.normalizedUrl, {
      waitUntil: "domcontentloaded",
      timeout: 12e3
    });
    await page.waitForLoadState("networkidle", { timeout: 2500 }).catch(() => {
    });
    await page.waitForTimeout(350);
    const html = (await page.content()).slice(0, 512e3);
    return {
      url: page.url() || validated.normalizedUrl,
      status: response?.status() ?? 200,
      html,
      renderedVia: "playwright"
    };
  } catch {
    return fetchHtmlSnapshot(validated.normalizedUrl, allowLocalScans, authHeaders);
  } finally {
    await browser.close().catch(() => {
    });
  }
}
async function inspectLiveOfferPage(rawUrl, allowLocalScans, authHeaders) {
  const snap = await fetchRenderedOfferSnapshot(rawUrl, allowLocalScans, authHeaders);
  const $ = cheerio.load(snap.html);
  const bodyText = $("body").text().replace(/\s+/g, " ").trim();
  const lowerBody = bodyText.toLowerCase();
  const h1Text = $("h1").first().text().replace(/\s+/g, " ").trim() || $('[role="heading"][aria-level="1"]').first().text().replace(/\s+/g, " ").trim();
  const recurringPriceRegex = /(?:[$€£]\s?\d+(?:[.,]\d{1,2})?\s*\/\s*(?:mo|month|yr|year|seat|user))/gi;
  const generalPriceRegex = /(?:[$€£]\s?\d+(?:[.,]\d{1,2})?(?:\s*\/\s*(?:mo|month|yr|year|seat|user))?)/gi;
  const recurringMatches = bodyText.match(recurringPriceRegex) ?? [];
  const rawPriceMatches = recurringMatches.length > 0 ? recurringMatches : bodyText.match(generalPriceRegex) ?? [];
  const priceMentions = Array.from(new Set(rawPriceMatches.map((m) => m.trim()))).slice(0, 12);
  const cardSelector = '[class*="pricing"], [class*="tier"], [class*="plan"], [data-tier], [data-plan]';
  const tierCardCandidates = $(cardSelector).filter((_, el) => {
    const $el = $(el);
    if ($el.find(cardSelector).length >= 2) return false;
    const text = $el.text();
    return /[$€£]\s?\d+|free|enterprise/i.test(text) && text.length < 1500;
  }).length;
  const estimatedTierCount = tierCardCandidates >= 2 && tierCardCandidates <= 12 ? tierCardCandidates : priceMentions.length;
  const ctaPattern = /(get started|start free|try free|sign up|buy now|subscribe|book a demo|request demo|start audit|run |choose |select plan)/i;
  const ctaElements = $("a, button").toArray().filter((el) => ctaPattern.test($(el).text().trim()));
  const hasPrimaryCta = ctaElements.length > 0;
  const hasDeadPlaceholderCta = ctaElements.length > 0 && ctaElements.every((el) => {
    if (el.tagName?.toLowerCase() !== "a") return false;
    const href = ($(el).attr("href") || "").trim().toLowerCase();
    return href === "" || href === "#" || href.startsWith("javascript:void");
  });
  const hasBillingToggle = /(monthly|annual|yearly|billed\s+yearly|save\s+\d+%)/i.test(lowerBody);
  const hasTrustMicrocopy = /(no credit card|cancel anytime|free trial|money[- ]back|refund guarantee|open source|no lock-?in)/i.test(
    lowerBody
  );
  const hasLegalTrustLinks = $("a").toArray().some((el) => {
    const txt = $(el).text().toLowerCase();
    const href = ($(el).attr("href") || "").toLowerCase();
    return /(privacy|terms|refund|cancel|contact|security|dpa)/i.test(`${txt} ${href}`);
  });
  const hasSocialProof = /(trusted by|customers|case study|testimonial|g2|reviews|used by|\d+\+?\s*(?:teams|companies|developers|users))/i.test(
    lowerBody
  );
  const hasJsonLd = $('script[type="application/ld+json"]').length > 0;
  const analyticsChecks = [
    ["PostHog", /posthog/i],
    ["GA4/GTM", /googletagmanager|gtag\(/i],
    ["Plausible", /plausible\.io/i],
    ["Mixpanel", /mixpanel/i],
    ["Vercel Analytics", /_vercel\/insights|va\(['"]/i],
    ["Sentry", /sentry(?:\.io|Browser|_dsn)/i]
  ];
  const analyticsProviders = analyticsChecks.filter(([, re]) => re.test(snap.html)).map(([name]) => name);
  const hasAnalytics = analyticsProviders.length > 0;
  const probeOriginFile = async (originUrl, suffixPath) => {
    try {
      const target = new URL(suffixPath, originUrl).toString();
      await normalizeAndValidateUrl(target, { allowLocalScans });
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      try {
        const res = await fetch(target, {
          method: "GET",
          redirect: "follow",
          signal: controller.signal,
          headers: { "User-Agent": "ShipCheck-BusinessAudit/1.0" }
        });
        const body = res.status >= 200 && res.status < 300 ? (await res.text()).trim() : "";
        return res.status >= 200 && res.status < 300 && body.length > 0;
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return false;
    }
  };
  const offerOrigin = new URL(snap.url).origin;
  const [hasRobotsTxt, hasSitemapXml, hasLlmsTxt] = await Promise.all([
    // shipcheck-ignore: Promise.all parallel fetch, not DB query loop
    probeOriginFile(offerOrigin, "/robots.txt"),
    probeOriginFile(offerOrigin, "/sitemap.xml"),
    probeOriginFile(offerOrigin, "/llms.txt")
  ]);
  return {
    url: snap.url,
    status: snap.status,
    renderedVia: snap.renderedVia,
    h1Text,
    priceMentions,
    estimatedTierCount,
    hasPrimaryCta,
    hasDeadPlaceholderCta,
    hasBillingToggle,
    hasTrustMicrocopy,
    hasLegalTrustLinks,
    hasSocialProof,
    hasJsonLd,
    hasAnalytics,
    analyticsProviders,
    hasRobotsTxt,
    hasSitemapXml,
    hasLlmsTxt,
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
  const ideaQuery = pickStr(/(?:idea_?query|idea|problem|topic)\s*:\s*(.+)/i);
  const lookbackDays = pickNum(/(?:lookback_?days|days)\s*:\s*(\d+)/i);
  const stageRaw = pickStr(/stage\s*:\s*(launched|prelaunch|pre-launch|idea|pre-build|prebuild)/i)?.toLowerCase();
  const stage = stageRaw === "idea" || stageRaw === "pre-build" || stageRaw === "prebuild" ? "idea" : stageRaw === "pre-launch" || stageRaw === "prelaunch" ? "prelaunch" : stageRaw === "launched" ? "launched" : void 0;
  const segmentRaw = pickStr(/segment\s*:\s*(smb|mid_market|enterprise)/i)?.toLowerCase();
  const money = (key) => pickNum(new RegExp(`${key}\\s*:\\s*(?:\\$|\u20AC|\xA3|EUR|USD|GBP)?\\s*([\\d,.]+)`, "i"));
  const priceMonthlyUsd = money("price(?:_?monthly(?:_?(?:usd|eur))?)?");
  const cogsMonthlyUsd = money("cogs(?:_?monthly(?:_?(?:usd|eur))?)?");
  const grossMarginPct = pickNum(/gross_?margin(?:_?pct)?\s*:\s*([\d,.]+)%?/i);
  const ltvUsd = money("ltv(?:_?(?:usd|eur))?");
  const cacUsd = money("cac(?:_?(?:usd|eur))?");
  const paybackMonths = pickNum(/payback(?:_?months)?\s*:\s*([\d,.]+)/i);
  const monthlyChurnPct = pickNum(/(?:monthly_?)?churn(?:_?pct)?\s*:\s*([\d,.]+)%?/i);
  const nrrPct = pickNum(/nrr(?:_?pct)?\s*:\s*([\d,.]+)%?/i);
  const paidCommitmentsCount = pickNum(/paid_?commitments(?:_?count)?\s*:\s*(\d+)/i);
  const activePayingCustomers = pickNum(/(?:active_?)?(?:paying_?customers|customers)\s*:\s*(\d+)/i);
  const buyerInterviewsCount = pickNum(/(?:buyer_?)?interviews(?:_?count)?\s*:\s*(\d+)/i);
  const waitlistSignupsCount = pickNum(/waitlist(?:_?signups(?:_?count)?)?\s*:\s*(\d+)/i);
  const primaryChannel = pickStr(/(?:primary_?channel|acquisition_?channel|channel)\s*:\s*(.+)/i);
  const conversionRatePct = pickNum(/(?:landing_?)?conversion(?:_?rate)?(?:_?pct)?\s*:\s*([\d,.]+)%?/i);
  const monthlyVisitors = pickNum(/monthly_?visitors\s*:\s*([\d,.]+)/i);
  const competitorUrls = [];
  for (const lineMatch of trimmed.matchAll(/competitor(?:_?urls?)?\s*:\s*([^\n]+)/gi)) {
    const rawList = lineMatch[1] || "";
    for (const urlMatch of rawList.matchAll(/https?:\/\/[^\s,]+/gi)) {
      competitorUrls.push(urlMatch[0].trim());
    }
  }
  return {
    targetLabel,
    ideaQuery,
    lookbackDays,
    offerUrl,
    offerText: trimmed,
    stage,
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
  const stage = input.stage ?? "launched";
  const safeAuthHeaders = sanitizeAuthHeaders(input.authHeaders);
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
  if (input.offerText && !input.economics && !input.demand && !input.acquisition && !input.competitorUrls && !input.competitors) {
    limitations.push(
      'No structured inputs found; prose is not scored. Add lines such as "price: 300", "cogs: 60", "cac: 200", "churn: 3%", "paying_customers: 3", "interviews: 8", "channel: cold email", "competitor_urls: https://example.com".'
    );
  }
  let marketSignals = null;
  if (stage === "idea" || Boolean(input.ideaQuery?.trim())) {
    const query = input.ideaQuery?.trim() || input.targetLabel;
    marketSignals = await gatherMarketSignals(query, {
      lookbackDays: input.lookbackDays ?? 30,
      allowLocalScans,
      useBrowserDiscovery: !input.marketSignalFetch,
      fetchImpl: input.marketSignalFetch
    });
    for (const lim of marketSignals.limitations) {
      limitations.push(lim);
    }
    if (marketSignals.sourcesSucceeded.length === 0) {
      checks.push({
        id: "biz/market-demand-30d",
        title: `Live internet demand probe (last ${marketSignals.lookbackDays}d + 12m)`,
        domain: "business",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: "Live demand sources (HN, GitHub, Reddit, Google, npm) were unreachable."
      });
    } else {
      const evMarketId = "ev_biz_market_30d";
      const signalEvidenceIds = [evMarketId];
      evidence.push({
        id: evMarketId,
        kind: "observation",
        source: "shipcheck-market-signal-engine",
        capturedAt: marketSignals.capturedAt,
        locator: marketSignals.topMatches[0]?.url || marketSignals.query,
        excerpt: `Query="${marketSignals.query}" | ${marketSignals.lookbackDays}d=${marketSignals.signals30d} hits, 12m=${marketSignals.signals365d} hits, painHits=${marketSignals.highIntentPainHits}, ossRepos=${marketSignals.openSourceRepoCount} (top ${marketSignals.topRepoStars}\u2605) | sources=${marketSignals.sourcesSucceeded.join(",")}`,
        confidence: "high"
      });
      marketSignals.topMatches.slice(0, 3).forEach((m, idx) => {
        const evId = `ev_biz_signal_${idx + 1}`;
        signalEvidenceIds.push(evId);
        evidence.push({
          id: evId,
          kind: "observation",
          source: `market-${m.source}`,
          capturedAt: m.publishedAt || marketSignals.capturedAt,
          locator: m.url,
          excerpt: m.title.slice(0, 180),
          confidence: "medium"
        });
      });
      if (marketSignals.signals30d === 0 && marketSignals.signals365d < 3) {
        rawFindings.push({
          id: "f_biz_weak_internet_demand",
          ruleId: "biz/weak-internet-demand",
          domain: "business",
          title: `Sparse internet demand signals for "${marketSignals.query}" (${marketSignals.signals30d} in last ${marketSignals.lookbackDays}d, ${marketSignals.signals365d} in 12m)`,
          description: "Queried live public forums, code ecosystems, and search feeds with minimal recent pain or workaround activity detected.",
          severity: "high",
          confidence: "medium",
          blocker: false,
          evidenceIds: signalEvidenceIds,
          remediation: "Narrow the target pain query, verify exact buyer search language, or run 5+ discovery interviews before writing code.",
          verificationCriteria: [
            "Observe active recurring pain threads or buyer commitments before building."
          ]
        });
      } else if (marketSignals.highIntentPainHits === 0 && marketSignals.signals30d > 0) {
        rawFindings.push({
          id: "f_biz_low_pain_density",
          ruleId: "biz/low-pain-signal-density",
          domain: "business",
          title: `Discussion volume exists (${marketSignals.signals30d} hits in ${marketSignals.lookbackDays}d) without clear switching/pain complaints`,
          description: 'Recent hits discuss the topic generally, without explicit "alternative to / looking for / broken / worth paying" buyer pain triggers.',
          severity: "medium",
          confidence: "medium",
          blocker: false,
          evidenceIds: signalEvidenceIds,
          remediation: "Confirm whether existing users consider this an urgent paid problem rather than a casual nice-to-have.",
          verificationCriteria: ["Document concrete pain quotes or switching triggers from 5+ buyers."]
        });
      }
      checks.push({
        id: "biz/market-demand-30d",
        title: `Live internet demand probe (last ${marketSignals.lookbackDays}d + 12m)`,
        domain: "business",
        required: true,
        status: "passed",
        evidenceIds: signalEvidenceIds
      });
    }
  }
  let liveOffer = null;
  let liveOfferError = null;
  if (input.offerUrl) {
    try {
      liveOffer = await inspectLiveOfferPage(input.offerUrl, allowLocalScans, safeAuthHeaders);
      evidence.push({
        id: "ev_live_offer",
        kind: "observation",
        source: "shipcheck-offer-inspector",
        capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
        locator: liveOffer.url,
        artifactHash: liveOffer.htmlHash,
        excerpt: `HTTP ${liveOffer.status} (${liveOffer.renderedVia}) | H1="${liveOffer.h1Text.slice(0, 80)}" | ${liveOffer.priceMentions.length} price mentions (~${liveOffer.estimatedTierCount} tiers)${liveOffer.hasBillingToggle ? " | billing toggle" : ""}${liveOffer.hasLegalTrustLinks ? " | legal links" : ""} | GEO=[robots:${liveOffer.hasRobotsTxt},sitemap:${liveOffer.hasSitemapXml},llms:${liveOffer.hasLlmsTxt},jsonld:${liveOffer.hasJsonLd}] | telemetry=${liveOffer.analyticsProviders.join(",") || "none"}`,
        confidence: "high"
      });
      if (liveOffer.renderedVia === "http" && !liveOffer.h1Text && liveOffer.priceMentions.length === 0) {
        limitations.push(
          `Offer URL (${liveOffer.url}) returned empty pricing/heading HTML in static HTTP mode; client-side JavaScript rendering may require Playwright.`
        );
      }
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
    if (stage === "idea") {
      checks.push({
        id: "biz/unit-economics",
        title: "Unit economics & capital efficiency",
        domain: "business",
        required: false,
        status: "not_applicable",
        evidenceIds: [],
        reason: "Pre-build idea stage: unit economics marked optional prior to launch."
      });
    } else {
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
    }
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
    if (stage === "idea") {
      checks.push({
        id: "biz/willingness-to-pay",
        title: "Demonstrated willingness to pay & offer clarity",
        domain: "business",
        required: false,
        status: "not_applicable",
        evidenceIds: [],
        reason: "Pre-build idea stage checks buyer interviews/waitlist & paid market precedent instead of revenue."
      });
    } else {
      checks.push({
        id: "biz/willingness-to-pay",
        title: "Demonstrated willingness to pay & offer clarity",
        domain: "business",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: "No customer payment or binding LOI evidence supplied."
      });
    }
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
    const demandPassed = paidCount >= benchmarks.business.demandProof.minPaidCommitmentsOrCustomers || interviewsCount >= benchmarks.business.demandProof.minQualifiedInterviews || stage === "idea" && waitlistCount >= 10;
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
    } else if (stage === "idea") {
      checks.push({
        id: "biz/willingness-to-pay",
        title: "Demonstrated willingness to pay & offer clarity",
        domain: "business",
        required: false,
        status: "not_applicable",
        evidenceIds: [],
        reason: "Pre-build idea stage: awaiting paid market precedent & discovery validation."
      });
    } else if (stage === "prelaunch") {
      rawFindings.push({
        id: "f_biz_prelaunch_no_wtp",
        ruleId: "biz/prelaunch-no-paid-validation",
        domain: "business",
        title: "Pre-launch offer has 0 paid commitments yet",
        description: "Acceptable during discovery/pre-launch offer validation, but pricing power remains unverified until a buyer pays or signs a paid pilot.",
        severity: "medium",
        confidence: "high",
        blocker: false,
        evidenceIds: [evDemandId],
        remediation: "Convert top waitlist/interview leads with a refundable deposit or paid pilot offer.",
        verificationCriteria: ["Record >= 1 paid commitment before switching stage to launched."]
      });
      checks.push({
        id: "biz/willingness-to-pay",
        title: "Demonstrated willingness to pay & offer clarity",
        domain: "business",
        required: true,
        status: "unassessed",
        evidenceIds: [],
        reason: "Pre-launch mode: awaiting first paid pilot or customer charge."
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
      } else if (liveOffer.hasDeadPlaceholderCta) {
        rawFindings.push({
          id: "f_biz_dead_cta",
          ruleId: "biz/dead-conversion-cta",
          domain: "business",
          title: "Primary CTA uses empty or placeholder href (#)",
          description: 'Conversion links resolve to "#" or empty href without navigating to signup or checkout.',
          severity: "high",
          confidence: "high",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Wire primary CTA links to a working signup, checkout, or booking destination.",
          verificationCriteria: ["Verify primary CTA navigates cleanly to signup/checkout."]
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
      if (!liveOffer.hasLegalTrustLinks) {
        rawFindings.push({
          id: "f_biz_missing_legal_links",
          ruleId: "biz/missing-legal-trust-links",
          domain: "business",
          title: "No Privacy, Terms, Refund, or Contact links detected on offer page",
          description: "Commercial checkout/pricing pages build buyer trust when Terms, Privacy, and Contact/Refund policies are linked in the footer.",
          severity: "info",
          confidence: "medium",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Include clear Privacy Policy, Terms of Service, and support contact links on the landing/pricing footer.",
          verificationCriteria: ["Confirm Privacy, Terms, and Contact links return HTTP 200."]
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
      if (!liveOffer.hasLlmsTxt || !liveOffer.hasJsonLd || !liveOffer.hasRobotsTxt || !liveOffer.hasSitemapXml) {
        const missingGeo = [];
        if (!liveOffer.hasRobotsTxt) missingGeo.push("/robots.txt");
        if (!liveOffer.hasSitemapXml) missingGeo.push("/sitemap.xml");
        if (!liveOffer.hasLlmsTxt) missingGeo.push("/llms.txt");
        if (!liveOffer.hasJsonLd) missingGeo.push("JSON-LD schema");
        rawFindings.push({
          id: "f_biz_missing_geo",
          ruleId: "biz/missing-geo-discovery",
          domain: "business",
          title: `Missing search / AI discovery signals (${missingGeo.join(", ")})`,
          description: `Live domain probe found missing discovery artifacts (${missingGeo.join(", ")}), limiting organic SEO and LLM citation visibility.`,
          severity: "info",
          confidence: "high",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Publish robots.txt, sitemap.xml, /llms.txt summary, and SoftwareApplication/Offer JSON-LD structured data.",
          verificationCriteria: ["Confirm /robots.txt, /sitemap.xml, and /llms.txt return HTTP 200 with valid content."]
        });
      }
      if (!liveOffer.hasAnalytics) {
        rawFindings.push({
          id: "f_biz_missing_analytics",
          ruleId: "biz/missing-conversion-analytics",
          domain: "business",
          title: "No conversion analytics or client error telemetry detected on offer page",
          description: "Did not detect standard product/funnel telemetry snippets (PostHog, GA4/GTM, Plausible, Mixpanel, Vercel Analytics, or Sentry) in rendered HTML.",
          severity: "info",
          confidence: "medium",
          blocker: false,
          evidenceIds: ["ev_live_offer"],
          remediation: "Instrument funnel conversion events and runtime error tracking before scaling paid acquisition.",
          verificationCriteria: ["Verify funnel telemetry fires on pricing view and primary CTA click."]
        });
      }
    }
  }
  const compEvidenceIds = [];
  let paidCompetitorCount = 0;
  if (input.competitors && input.competitors.length > 0) {
    input.competitors.forEach((comp, idx) => {
      const evId = `ev_comp_input_${idx + 1}`;
      compEvidenceIds.push(evId);
      if (comp.priceLabel && /[$€£]\s?\d+|paid|month|year/i.test(comp.priceLabel)) {
        paidCompetitorCount += 1;
      }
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
  const combinedCompUrls = Array.from(
    /* @__PURE__ */ new Set([
      ...input.competitorUrls ?? [],
      ...stage === "idea" && marketSignals ? marketSignals.discoveredCommercialUrls : []
    ])
  ).slice(0, 5);
  if (combinedCompUrls.length > 0) {
    for (let i = 0; i < combinedCompUrls.length; i += 1) {
      const compUrl = combinedCompUrls[i];
      try {
        const compSnap = await inspectLiveOfferPage(compUrl, allowLocalScans);
        const evId = `ev_comp_live_${i + 1}`;
        compEvidenceIds.push(evId);
        if (compSnap.priceMentions.length > 0 || compSnap.estimatedTierCount >= 2) {
          paidCompetitorCount += 1;
        }
        evidence.push({
          id: evId,
          kind: "observation",
          source: "shipcheck-competitor-probe",
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: compSnap.url,
          artifactHash: compSnap.htmlHash,
          excerpt: `HTTP ${compSnap.status} (${compSnap.renderedVia}) | "${compSnap.h1Text.slice(0, 60)}" | Prices: ${compSnap.priceMentions.slice(0, 4).join(", ") || "none detected"}`,
          confidence: "high"
        });
      } catch (err) {
        limitations.push(
          `Competitor URL probe failed (${compUrl}): ${err instanceof Error ? err.message : "fetch error"}`
        );
      }
    }
  }
  if (stage === "idea" && marketSignals && marketSignals.sourcesSucceeded.length > 0 && paidCompetitorCount === 0) {
    const fallbackEvId = compEvidenceIds[0] ?? "ev_biz_market_30d";
    rawFindings.push({
      id: "f_biz_no_paid_precedent",
      ruleId: "biz/no-paid-precedent",
      domain: "business",
      title: "No paid incumbent pricing observed for this problem space",
      description: `Found ${marketSignals.openSourceRepoCount} open-source repo(s) and ${combinedCompUrls.length} probed candidate URL(s), with 0 confirmed paid pricing tiers.`,
      severity: "high",
      confidence: "medium",
      blocker: false,
      evidenceIds: [fallbackEvId],
      remediation: "Verify that buyers pay for a managed/hosted or workflow-integrated alternative instead of using free open-source tools before building.",
      verificationCriteria: [
        "Supply >= 1 live paid competitor pricing URL or >= 1 paid buyer commitment/LOI."
      ]
    });
    if (compEvidenceIds.length === 0) {
      compEvidenceIds.push("ev_biz_market_30d");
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
  const hasIdeaChannelOnly = stage === "idea" && Boolean(acq?.primaryChannel?.trim());
  if (!acq?.primaryChannel || !hasIdeaChannelOnly && acq.conversionRatePct === void 0 && acq.monthlyVisitors === void 0 && !acq.measurableCacEvidence) {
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
      confidence: hasIdeaChannelOnly ? "low" : "medium"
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
  ["DATABASE" /* DATABASE */]: 1.6,
  ["NETWORK" /* NETWORK */]: 1.4,
  ["PERFORMANCE" /* PERFORMANCE */]: 1.4,
  ["CONSOLE" /* CONSOLE */]: 1.3,
  ["OBSERVABILITY" /* OBSERVABILITY */]: 1.2,
  ["RELIABILITY" /* RELIABILITY */]: 1.2,
  ["BROKEN_ASSET" /* BROKEN_ASSET */]: 1.1,
  ["MOBILE" /* MOBILE */]: 1,
  ["ACCESSIBILITY" /* ACCESSIBILITY */]: 1,
  ["SEO" /* SEO */]: 0.7
};
var SEVERITY_WEIGHTS = {
  ["CRITICAL" /* CRITICAL */]: 38,
  ["HIGH" /* HIGH */]: 24,
  ["MEDIUM" /* MEDIUM */]: 12,
  ["WARNING" /* WARNING */]: 6,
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
  "SECURITY" /* SECURITY */,
  "DATABASE" /* DATABASE */,
  "PERFORMANCE" /* PERFORMANCE */,
  "OBSERVABILITY" /* OBSERVABILITY */,
  "ACCESSIBILITY" /* ACCESSIBILITY */,
  "RELIABILITY" /* RELIABILITY */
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
      ...screenshots.length > 0 ? { screenshots } : {},
      ...options.webVitals ? { webVitals: options.webVitals } : {},
      ...options.mediaSummary ? { mediaSummary: options.mediaSummary } : {},
      ...options.linkSummary ? { linkSummary: options.linkSummary } : {},
      ...options.a11ySummary ? { a11ySummary: options.a11ySummary } : {},
      ...options.authHeaderNamesUsed && options.authHeaderNamesUsed.length > 0 ? { authHeaderNamesUsed: options.authHeaderNamesUsed } : {}
    }
  };
}

// backend/src/scanner/playwrightEngine.ts
import { chromium as chromium3 } from "playwright";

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

// backend/src/scanner/mediaProbe.ts
var SAFE_REDIRECT_STATUSES = /* @__PURE__ */ new Set([301, 302, 303, 307, 308]);
function sameOriginHeaders(url, targetOrigin, authHeaders) {
  const base = {
    "User-Agent": "ShipCheckBot/1.0 (+https://shipcheck.dev)"
  };
  if (!authHeaders) return base;
  try {
    if (new URL(url).origin === targetOrigin) {
      return { ...authHeaders, ...base };
    }
  } catch {
  }
  return base;
}
async function safeProbeFetch(url, options) {
  const maxRedirects = options.maxRedirects ?? 3;
  let currentUrl = url;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await normalizeAndValidateUrl(currentUrl, { allowLocalScans: options.allowLocalScans });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 6e3);
    try {
      const response = await fetch(currentUrl, {
        method: options.method ?? "HEAD",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          ...sameOriginHeaders(currentUrl, options.targetOrigin, options.authHeaders),
          ...options.headers ?? {}
        }
      });
      if (SAFE_REDIRECT_STATUSES.has(response.status)) {
        try {
          await response.body?.cancel();
        } catch {
        }
        const location = response.headers.get("location");
        if (!location) {
          return { response, finalUrl: currentUrl };
        }
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }
      return { response, finalUrl: currentUrl };
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error("Too many redirects");
}
async function readBoundedText(response, maxBytes = 65536) {
  if (!response.body) return "";
  const reader = response.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      chunks.push(slice);
      total += slice.byteLength;
      if (value.byteLength > remaining) break;
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}
function isStreamManifestUrl(url, contentType) {
  const lowerUrl = url.split("?")[0].toLowerCase();
  const lowerType = (contentType || "").toLowerCase();
  if (lowerUrl.endsWith(".m3u8") || lowerType.includes("mpegurl")) return "hls";
  if (lowerUrl.endsWith(".mpd") || lowerType.includes("dash+xml")) return "dash";
  return null;
}
async function inspectMediaCandidate(candidate, pageUrl, options) {
  const issues = [];
  const warnings = [];
  let resolvedKind = isStreamManifestUrl(candidate.src || "", candidate.declaredType) ? "stream" : candidate.kind;
  if (!candidate.src || candidate.src.startsWith("blob:") || candidate.src.startsWith("data:")) {
    const playable2 = candidate.src.startsWith("blob:") || candidate.src.startsWith("data:") ? !candidate.mediaError : false;
    const item = {
      kind: resolvedKind,
      src: candidate.src || "(empty)",
      pageUrl,
      status: null,
      contentType: candidate.declaredType ?? null,
      acceptRanges: false,
      corsAllowed: null,
      hasControls: candidate.hasControls,
      autoplay: candidate.autoplay,
      muted: candidate.muted,
      hasCaptions: candidate.hasCaptions,
      posterUrl: candidate.posterUrl ?? null,
      posterOk: null,
      readyState: candidate.readyState ?? null,
      networkState: candidate.networkState ?? null,
      mediaError: candidate.mediaError ?? (!candidate.src ? "Missing media src" : null),
      videoWidth: candidate.videoWidth ?? null,
      videoHeight: candidate.videoHeight ?? null,
      durationSec: candidate.durationSec ?? null,
      playable: playable2,
      warnings
    };
    if (!candidate.src) {
      issues.push({
        category: "BROKEN_ASSET" /* BROKEN_ASSET */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `<${candidate.kind}> element has no playable source URL`,
        description: `Found a <${candidate.kind}> element on ${pageUrl} with no src or <source> attribute.`,
        remediation: `Provide a valid src or child <source src="..." type="..."> element on <${candidate.kind}>.`,
        pageUrl,
        evidence: { ruleId: "media/missing-source", confidence: "high", isBlocker: true, kind: candidate.kind }
      });
    } else if (candidate.mediaError) {
      issues.push({
        category: "BROKEN_ASSET" /* BROKEN_ASSET */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `${candidate.kind.toUpperCase()} playback failed (${candidate.mediaError})`,
        description: `Browser media element failed to decode/load stream "${candidate.src}": ${candidate.mediaError}.`,
        remediation: "Verify codec compatibility (H.264/AAC or VP9/Opus), MediaSource segments, and network responses.",
        pageUrl,
        evidence: { ruleId: "media/playback-error", confidence: "high", isBlocker: true, src: candidate.src, mediaError: candidate.mediaError }
      });
    }
    return { item, issues };
  }
  let resolvedSrc = candidate.src;
  try {
    resolvedSrc = new URL(candidate.src, pageUrl).toString();
  } catch {
    warnings.push("Malformed media URL");
  }
  let status = null;
  let contentType = candidate.declaredType ?? null;
  let acceptRanges = false;
  let corsAllowed = null;
  let posterOk = null;
  let playable = true;
  try {
    let probe = await safeProbeFetch(resolvedSrc, {
      ...options,
      method: "HEAD",
      timeoutMs: 6e3
    });
    if (probe.response.status === 405 || probe.response.status === 501 || probe.response.status === 403) {
      try {
        await probe.response.body?.cancel();
      } catch {
      }
      probe = await safeProbeFetch(resolvedSrc, {
        ...options,
        method: "GET",
        headers: { Range: "bytes=0-2047" },
        timeoutMs: 6e3
      });
    }
    status = probe.response.status;
    contentType = probe.response.headers.get("content-type") || contentType;
    const rangeHeader = (probe.response.headers.get("accept-ranges") || "").toLowerCase();
    acceptRanges = rangeHeader.includes("bytes") || status === 206;
    const srcOrigin = new URL(probe.finalUrl).origin;
    if (srcOrigin !== options.targetOrigin) {
      const acao = probe.response.headers.get("access-control-allow-origin");
      corsAllowed = acao === "*" || acao === options.targetOrigin;
    } else {
      corsAllowed = true;
    }
    const streamKind = isStreamManifestUrl(probe.finalUrl, contentType);
    if (streamKind) {
      resolvedKind = "stream";
    }
    let manifestBody = "";
    if (streamKind && status < 400) {
      if (probe.response.body) {
        manifestBody = await readBoundedText(probe.response, 32768);
      }
      if (!manifestBody) {
        const getManifest = await safeProbeFetch(probe.finalUrl, {
          ...options,
          method: "GET",
          timeoutMs: 6e3
        });
        manifestBody = await readBoundedText(getManifest.response, 32768);
      }
    } else {
      try {
        await probe.response.body?.cancel();
      } catch {
      }
    }
    if (status >= 400) {
      playable = false;
      issues.push({
        category: "BROKEN_ASSET" /* BROKEN_ASSET */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `Broken ${candidate.kind} asset (HTTP ${status})`,
        description: `Media resource "${probe.finalUrl}" returned HTTP ${status}.`,
        remediation: "Verify the media file/CDN URL exists, signed URLs have not expired, and public/CORS policies allow playback.",
        pageUrl,
        evidence: { ruleId: "media/http-error", confidence: "high", isBlocker: true, status, src: probe.finalUrl }
      });
    } else if (contentType && contentType.toLowerCase().includes("text/html")) {
      playable = false;
      issues.push({
        category: "BROKEN_ASSET" /* BROKEN_ASSET */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `Media URL returned HTML instead of audio/video stream`,
        description: `"${probe.finalUrl}" responded with Content-Type "${contentType}" (commonly an SPA fallback 404 rewrite).`,
        remediation: "Ensure your media file exists in public assets or CDN storage rather than hitting the SPA fallback route.",
        pageUrl,
        evidence: { ruleId: "media/html-masking-404", confidence: "high", isBlocker: true, contentType, src: probe.finalUrl }
      });
    } else if (streamKind === "hls") {
      if (!manifestBody.includes("#EXTM3U")) {
        playable = false;
        issues.push({
          category: "BROKEN_ASSET" /* BROKEN_ASSET */,
          severity: "CRITICAL" /* CRITICAL */,
          title: "Invalid HLS (.m3u8) manifest",
          description: `HLS playlist "${probe.finalUrl}" does not begin with valid #EXTM3U header.`,
          remediation: "Ensure the packager outputs a valid HLS M3U8 playlist with Content-Type application/vnd.apple.mpegurl.",
          pageUrl,
          evidence: { ruleId: "media/invalid-hls-manifest", confidence: "high", isBlocker: true, src: probe.finalUrl }
        });
      } else {
        const segmentLine = manifestBody.split(/\r?\n/).map((l) => l.trim()).find((l) => l.length > 0 && !l.startsWith("#"));
        if (segmentLine) {
          try {
            const segUrl = new URL(segmentLine, probe.finalUrl).toString();
            const segProbe = await safeProbeFetch(segUrl, {
              ...options,
              method: "HEAD",
              timeoutMs: 5e3
            });
            try {
              await segProbe.response.body?.cancel();
            } catch {
            }
            if (segProbe.response.status >= 400) {
              playable = false;
              issues.push({
                category: "BROKEN_ASSET" /* BROKEN_ASSET */,
                severity: "CRITICAL" /* CRITICAL */,
                title: `HLS stream segment unreachable (HTTP ${segProbe.response.status})`,
                description: `Playlist "${probe.finalUrl}" loaded, but segment/variant "${segUrl}" returned HTTP ${segProbe.response.status}.`,
                remediation: "Verify all transcoded HLS segments and variant playlists are uploaded and publicly readable.",
                pageUrl,
                evidence: { ruleId: "media/broken-hls-segment", confidence: "high", isBlocker: true, manifest: probe.finalUrl, segment: segUrl, status: segProbe.response.status }
              });
            }
          } catch (segErr) {
            warnings.push(`Segment probe skipped: ${segErr instanceof Error ? segErr.message : "unreachable"}`);
          }
        }
      }
    } else if (streamKind === "dash" && !manifestBody.includes("<MPD")) {
      playable = false;
      issues.push({
        category: "BROKEN_ASSET" /* BROKEN_ASSET */,
        severity: "CRITICAL" /* CRITICAL */,
        title: "Invalid MPEG-DASH (.mpd) manifest",
        description: `DASH manifest "${probe.finalUrl}" is missing an <MPD> root descriptor.`,
        remediation: "Verify DASH segmenter output and Content-Type application/dash+xml.",
        pageUrl,
        evidence: { ruleId: "media/invalid-dash-manifest", confidence: "high", isBlocker: true, src: probe.finalUrl }
      });
    } else if ((candidate.kind === "video" || candidate.kind === "audio") && !streamKind && !acceptRanges && status === 200) {
      warnings.push("Server did not advertise Accept-Ranges: bytes (Safari/iOS seeking may fail)");
      issues.push({
        category: "BROKEN_ASSET" /* BROKEN_ASSET */,
        severity: "WARNING" /* WARNING */,
        title: `Media server missing byte-range support (Accept-Ranges: bytes)`,
        description: `"${probe.finalUrl}" returned HTTP 200 without Accept-Ranges: bytes. iOS Safari and timeline scrubbing often fail without 206 Partial Content support.`,
        remediation: "Serve video/audio from a CDN or storage server that supports HTTP Range requests (206 Partial Content).",
        pageUrl,
        evidence: { ruleId: "media/missing-byte-ranges", confidence: "medium", src: probe.finalUrl }
      });
    }
    if (corsAllowed === false && (candidate.crossOriginAttr || streamKind)) {
      warnings.push("Cross-origin media lacks Access-Control-Allow-Origin");
      issues.push({
        category: "NETWORK" /* NETWORK */,
        severity: "CRITICAL" /* CRITICAL */,
        title: "Cross-origin media/stream blocked by missing CORS header",
        description: `Cross-origin media "${probe.finalUrl}" lacks Access-Control-Allow-Origin for ${options.targetOrigin}, breaking HLS.js, WebAudio, or <canvas> extraction.`,
        remediation: "Add Access-Control-Allow-Origin header on the media CDN/bucket for your app origin.",
        pageUrl,
        evidence: { ruleId: "media/cors-blocked", confidence: "high", isBlocker: true, src: probe.finalUrl }
      });
    }
  } catch (err) {
    playable = false;
    issues.push({
      category: "BROKEN_ASSET" /* BROKEN_ASSET */,
      severity: "WARNING" /* WARNING */,
      title: `Media URL unreachable (${candidate.kind})`,
      description: `Could not probe media source "${resolvedSrc}": ${err instanceof Error ? err.message : String(err)}`,
      remediation: "Confirm DNS, TLS certificate, SSRF/public accessibility, and signed URL validity.",
      pageUrl,
      evidence: { ruleId: "media/probe-failed", confidence: "medium", src: resolvedSrc }
    });
  }
  if (candidate.mediaError) {
    playable = false;
    issues.push({
      category: "BROKEN_ASSET" /* BROKEN_ASSET */,
      severity: "CRITICAL" /* CRITICAL */,
      title: `Browser ${candidate.kind} playback error: ${candidate.mediaError}`,
      description: `<${candidate.kind}> failed inside Chromium (${candidate.mediaError}) for "${resolvedSrc}".`,
      remediation: "Transcode to standard web codecs (H.264/AAC MP4 or VP9/Opus WebM) and verify CORS/stream headers.",
      pageUrl,
      evidence: { ruleId: "media/playback-error", confidence: "high", isBlocker: true, src: resolvedSrc, mediaError: candidate.mediaError }
    });
  } else if (candidate.kind === "video" && typeof candidate.readyState === "number" && candidate.readyState >= 1 && candidate.videoWidth === 0 && candidate.videoHeight === 0) {
    warnings.push("Video decoded with 0\xD70 dimensions (unsupported video codec or audio-only track)");
    issues.push({
      category: "BROKEN_ASSET" /* BROKEN_ASSET */,
      severity: "WARNING" /* WARNING */,
      title: "Video element has 0\xD70 video dimensions",
      description: `<video src="${resolvedSrc}"> loaded metadata with 0\xD70 resolution, indicating an unsupported video codec (e.g. HEVC/ProRes in Chromium) or missing video track.`,
      remediation: "Re-encode video with H.264 (avc1) or VP9/AV1 so browsers render video frames reliably.",
      pageUrl,
      evidence: { ruleId: "media/zero-dimension-video", confidence: "medium", src: resolvedSrc }
    });
  }
  if (candidate.autoplay && !candidate.muted) {
    warnings.push("Autoplay without muted attribute is blocked by modern browsers");
    issues.push({
      category: "CONSOLE" /* CONSOLE */,
      severity: "WARNING" /* WARNING */,
      title: `<${candidate.kind}> uses autoplay without muted (blocked by browser policy)`,
      description: `Unmuted autoplay on "${resolvedSrc}" triggers NotAllowedError / silent playback failure in Chrome, Safari, and Firefox.`,
      remediation: "Add muted playsinline to autoplay background videos, or trigger playback explicitly from a user click.",
      pageUrl,
      evidence: { ruleId: "media/autoplay-unmuted-trap", confidence: "high", src: resolvedSrc }
    });
  }
  if ((candidate.kind === "video" || candidate.kind === "audio") && !candidate.autoplay && !candidate.hasControls) {
    warnings.push("Missing native controls on non-autoplay media");
    issues.push({
      category: "MOBILE" /* MOBILE */,
      severity: "INFO" /* INFO */,
      title: `<${candidate.kind}> lacks controls attribute`,
      description: `Non-autoplay <${candidate.kind}> "${resolvedSrc}" has no native controls attribute (ensure custom accessible play/pause controls exist).`,
      remediation: "Add controls attribute or verify accessible keyboard/ARIA custom media controls.",
      pageUrl,
      evidence: { ruleId: "media/missing-controls", confidence: "medium", src: resolvedSrc }
    });
  }
  if (candidate.kind === "video" && !candidate.muted && candidate.hasCaptions === false) {
    warnings.push('Missing <track kind="captions"> for spoken/audio video');
    issues.push({
      category: "SEO" /* SEO */,
      severity: "INFO" /* INFO */,
      title: 'Video missing <track kind="captions"> for accessibility',
      description: `Unmuted <video> "${resolvedSrc}" has no caption/subtitle <track> element.`,
      remediation: 'Include <track kind="captions" src="captions.vtt" srclang="en" label="English"> inside <video>.',
      pageUrl,
      evidence: { ruleId: "media/missing-captions", confidence: "high", src: resolvedSrc }
    });
  }
  if (candidate.posterUrl) {
    try {
      const posterResolved = new URL(candidate.posterUrl, pageUrl).toString();
      const posterProbe = await safeProbeFetch(posterResolved, {
        ...options,
        method: "HEAD",
        timeoutMs: 4e3
      });
      try {
        await posterProbe.response.body?.cancel();
      } catch {
      }
      posterOk = posterProbe.response.status < 400;
      if (!posterOk) {
        issues.push({
          category: "BROKEN_ASSET" /* BROKEN_ASSET */,
          severity: "WARNING" /* WARNING */,
          title: `Broken video poster image (HTTP ${posterProbe.response.status})`,
          description: `Poster URL "${posterResolved}" on <video> returned HTTP ${posterProbe.response.status}.`,
          remediation: "Fix the poster image path so viewers see a crisp thumbnail before playback starts.",
          pageUrl,
          evidence: { ruleId: "media/broken-poster", confidence: "high", posterUrl: posterResolved, status: posterProbe.response.status }
        });
      }
    } catch {
      posterOk = false;
    }
  }
  return {
    item: {
      kind: resolvedKind,
      src: resolvedSrc,
      pageUrl,
      status,
      contentType,
      acceptRanges,
      corsAllowed,
      hasControls: candidate.hasControls,
      autoplay: candidate.autoplay,
      muted: candidate.muted,
      hasCaptions: candidate.hasCaptions,
      posterUrl: candidate.posterUrl ?? null,
      posterOk,
      readyState: candidate.readyState ?? null,
      networkState: candidate.networkState ?? null,
      mediaError: candidate.mediaError ?? null,
      videoWidth: candidate.videoWidth ?? null,
      videoHeight: candidate.videoHeight ?? null,
      durationSec: candidate.durationSec ?? null,
      playable,
      warnings
    },
    issues
  };
}
async function probeLinksBatch(candidates, options) {
  const limit = options.limit ?? 14;
  const deduped = /* @__PURE__ */ new Map();
  for (const item of candidates) {
    if (deduped.size >= limit) break;
    try {
      const parsed = new URL(item.url, item.sourcePage);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") continue;
      parsed.hash = "";
      const norm = parsed.toString();
      if (!deduped.has(norm)) {
        deduped.set(norm, item.sourcePage);
      }
    } catch {
    }
  }
  const entries = Array.from(deduped.entries());
  const brokenLinks = [];
  const issues = [];
  let checkedCount = 0;
  const CONCURRENCY = 4;
  for (let i = 0; i < entries.length; i += CONCURRENCY) {
    const batch = entries.slice(i, i + CONCURRENCY);
    await Promise.all(
      // shipcheck-ignore: Promise.all concurrency batching, not DB query loop
      batch.map(async ([linkUrl, sourcePage]) => {
        const internal = new URL(linkUrl).origin === options.targetOrigin;
        try {
          let res = await safeProbeFetch(linkUrl, {
            ...options,
            method: "HEAD",
            timeoutMs: 4500
          });
          if (res.response.status === 405 || res.response.status === 501) {
            try {
              await res.response.body?.cancel();
            } catch {
            }
            res = await safeProbeFetch(linkUrl, {
              ...options,
              method: "GET",
              timeoutMs: 4500
            });
          }
          try {
            await res.response.body?.cancel();
          } catch {
          }
          checkedCount += 1;
          const status = res.response.status;
          const isExternalBotBlock = !internal && (status === 403 || status === 429 || status === 999);
          if (status >= 400 && !isExternalBotBlock) {
            brokenLinks.push({ url: linkUrl, status, sourcePage, internal });
            issues.push({
              category: "NETWORK" /* NETWORK */,
              severity: internal && status >= 400 ? "CRITICAL" /* CRITICAL */ : "WARNING" /* WARNING */,
              title: `Broken ${internal ? "internal" : "external"} link (HTTP ${status})`,
              description: `Link "${linkUrl}" referenced on ${sourcePage} returned HTTP ${status}.`,
              remediation: internal ? "Fix the dead internal route or update the href target before shipping." : "Update or remove the broken outbound hyperlink.",
              pageUrl: sourcePage,
              evidence: {
                ruleId: "network/broken-link",
                confidence: internal ? "high" : "medium",
                isBlocker: internal && (status === 404 || status >= 500),
                href: linkUrl,
                status,
                internal
              }
            });
          }
        } catch {
          checkedCount += 1;
          brokenLinks.push({ url: linkUrl, status: null, sourcePage, internal });
          if (internal) {
            issues.push({
              category: "NETWORK" /* NETWORK */,
              severity: "WARNING" /* WARNING */,
              title: `Unreachable internal link`,
              description: `Internal link "${linkUrl}" referenced on ${sourcePage} could not be reached.`,
              remediation: "Verify route availability and server health.",
              pageUrl: sourcePage,
              evidence: { ruleId: "network/broken-link", confidence: "medium", href: linkUrl, internal }
            });
          }
        }
      })
    );
  }
  return { checkedCount, brokenLinks, issues };
}
async function probeRobotsAndSitemap(origin, options) {
  let hasRobotsTxt = null;
  let hasSitemapXml = null;
  await Promise.all([
    // shipcheck-ignore: Promise.all parallel fetch, not DB query loop
    (async () => {
      try {
        const res = await safeProbeFetch(`${origin}/robots.txt`, {
          ...options,
          method: "GET",
          timeoutMs: 3e3
        });
        const ct = (res.response.headers.get("content-type") || "").toLowerCase();
        await res.response.body?.cancel().catch(() => {
        });
        hasRobotsTxt = res.response.status === 200 && !ct.includes("text/html");
      } catch {
        hasRobotsTxt = false;
      }
    })(),
    (async () => {
      try {
        const res = await safeProbeFetch(`${origin}/sitemap.xml`, {
          ...options,
          method: "GET",
          timeoutMs: 3e3
        });
        const ct = (res.response.headers.get("content-type") || "").toLowerCase();
        await res.response.body?.cancel().catch(() => {
        });
        hasSitemapXml = res.response.status === 200 && !ct.includes("text/html");
      } catch {
        hasSitemapXml = false;
      }
    })()
  ]);
  return { hasRobotsTxt, hasSitemapXml };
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
  const probeMedia = options.probeMedia !== false;
  let browser;
  const remoteWs = process.env.BROWSER_WS_ENDPOINT?.trim();
  try {
    if (remoteWs) {
      try {
        browser = await chromium3.connectOverCDP(remoteWs);
      } catch {
        browser = await chromium3.connect(remoteWs);
      }
    } else {
      const executablePath = resolveChromiumExecutablePath();
      browser = await chromium3.launch({
        headless: true,
        ...executablePath ? { executablePath } : {},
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
  const collectedMediaItems = [];
  const collectedLinks = [];
  let insecureMediaDevicesContext = false;
  let webVitals;
  let totalUncompressedAssets = 0;
  const a11yTotals = {
    missingAltCount: 0,
    unlabeledControlsCount: 0,
    missingFormLabelsCount: 0,
    missingMainLandmark: false,
    headingSkipsCount: 0
  };
  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: "ShipCheckBot/1.0 (+https://shipcheck.dev)"
    });
    await context.addInitScript(() => {
      const vitals = { lcpMs: null, cls: 0 };
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            vitals.lcpMs = Math.round(entry.startTime);
          }
        }).observe({ type: "largest-contentful-paint", buffered: true });
      } catch {
      }
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            if (!entry.hadRecentInput && typeof entry.value === "number") {
              vitals.cls += entry.value;
            }
          }
        }).observe({ type: "layout-shift", buffered: true });
      } catch {
      }
      window.__shipcheckVitals = vitals;
    });
    const page = await context.newPage();
    const scannerSuppressedUrls = /* @__PURE__ */ new Set();
    await page.route("**/*", async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      const resourceType = req.resourceType();
      if (resourceType === "font") {
        scannerSuppressedUrls.add(reqUrl);
        return route.abort();
      }
      if (reqUrl.startsWith("http://") || reqUrl.startsWith("https://")) {
        try {
          await normalizeAndValidateUrl(reqUrl, { allowLocalScans: options.allowLocalScans });
        } catch {
          scannerSuppressedUrls.add(reqUrl);
          return route.abort();
        }
      }
      if (resourceType === "media" && !probeMedia) {
        return route.abort();
      }
      const headers = { ...req.headers() };
      let modified = false;
      if (options.authHeaders) {
        try {
          if (new URL(reqUrl).origin === origin) {
            for (const [k, v] of Object.entries(options.authHeaders)) {
              headers[k] = v;
            }
            modified = true;
          }
        } catch {
        }
      }
      if (resourceType === "media" && !headers.range && !headers.Range && !/\.(m3u8|mpd)(?:\?|$)/i.test(reqUrl)) {
        headers.Range = "bytes=0-65535";
        modified = true;
      }
      return route.continue(modified ? { headers } : void 0);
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
      const pct = Math.min(82, 22 + Math.round(pageIndex / maxPages * 52));
      options.onProgress?.(
        "crawling",
        `Auditing page ${pageIndex}/${maxPages}: ${new URL(currentUrl).pathname || "/"}`,
        pct,
        pageIndex
      );
      const pageErrors = [];
      const consoleErrors = [];
      const failedRequests = [];
      const failedResponses = [];
      const seenResponseUrls = /* @__PURE__ */ new Set();
      const onPageError = (err) => {
        pageErrors.push(err.message || String(err));
      };
      const onConsole = (msg) => {
        if (msg.type() === "error") {
          consoleErrors.push(msg.text());
        }
      };
      const onRequestFailed = (req) => {
        failedRequests.push({ url: req.url(), errorText: req.failure()?.errorText || "" });
      };
      const onResponse = (res) => {
        const status = res.status();
        const url = res.url();
        const rType = res.request().resourceType();
        if (status >= 400 && !url.endsWith("/favicon.ico")) {
          failedResponses.push({ url, status, resourceType: rType });
        } else if (status === 200 && !seenResponseUrls.has(url) && (rType === "document" || rType === "script" || rType === "stylesheet")) {
          seenResponseUrls.add(url);
          const hdrs = res.headers();
          const len = Number(hdrs["content-length"] || 0);
          if (len > 5e4 && !hdrs["content-encoding"]) {
            totalUncompressedAssets += 1;
            addIssue({
              category: "NETWORK" /* NETWORK */,
              severity: "INFO" /* INFO */,
              title: `Uncompressed ${rType} payload (${Math.round(len / 1024)} KB)`,
              description: `${url} was delivered (${Math.round(len / 1024)} KB) without gzip or brotli compression.`,
              remediation: "Enable brotli or gzip compression at your CDN or reverse proxy.",
              pageUrl: currentUrl,
              evidence: { ruleId: "perf/uncompressed-asset", confidence: "high", url, bytes: len, resourceType: rType }
            });
          }
        }
      };
      page.on("pageerror", onPageError);
      page.on("console", onConsole);
      page.on("requestfailed", onRequestFailed);
      page.on("response", onResponse);
      try {
        await page.setViewportSize({ width: 1280, height: 800 });
        const mainResponse = await page.goto(currentUrl, { waitUntil: "networkidle", timeout: 15e3 }).catch(async () => page.goto(currentUrl, { waitUntil: "domcontentloaded", timeout: 15e3 }));
        await page.waitForTimeout(550);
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
        if (pageIndex === 1) {
          const safeSelectors = await page.evaluate(() => {
            const candidates = Array.from(
              document.querySelectorAll('button, [role="tab"]')
            );
            const destructive = /delete|remove|destroy|sign out|log out|logout|pay|checkout|buy|purchase|submit|unsubscribe|reset/i;
            const out = [];
            candidates.forEach((el, idx) => {
              if (out.length >= 3) return;
              const rect = el.getBoundingClientRect();
              const text = (el.innerText || el.getAttribute("aria-label") || "").trim();
              if (rect.width > 0 && rect.height > 0 && text.length > 0 && !destructive.test(text) && !el.disabled) {
                el.setAttribute("data-shipcheck-probe-idx", String(idx));
                out.push(`[data-shipcheck-probe-idx="${idx}"]`);
              }
            });
            return out;
          });
          for (const sel of safeSelectors) {
            try {
              const beforeUrl = page.url();
              await page.click(sel, { timeout: 1200, noWaitAfter: true });
              await page.waitForTimeout(180);
              if (page.url() !== beforeUrl) {
                await page.goto(beforeUrl, { waitUntil: "domcontentloaded", timeout: 8e3 }).catch(() => {
                });
                await page.waitForTimeout(200);
              }
            } catch {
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
            evidence: { type: "pageerror", message: errMsg, ruleId: "console/uncaught-error", confidence: "high", isBlocker: true }
          });
        }
        const errFailedRequests = failedRequests.filter((r) => r.errorText === "net::ERR_FAILED");
        const nonFontOrSameOriginFailed = errFailedRequests.some(({ url }) => {
          if (scannerSuppressedUrls.has(url)) return false;
          try {
            const parsed = new URL(url);
            if (parsed.hostname === "fonts.googleapis.com" || parsed.hostname === "fonts.gstatic.com") {
              return false;
            }
          } catch {
          }
          return true;
        });
        for (const msg of consoleErrors) {
          if (msg.trim() === "Failed to load resource: net::ERR_FAILED" && errFailedRequests.length > 0 && !nonFontOrSameOriginFailed) {
            continue;
          }
          consoleIssuesCount += 1;
          addIssue({
            category: "CONSOLE" /* CONSOLE */,
            severity: "CRITICAL" /* CRITICAL */,
            title: "Console error logged during load",
            description: `Browser console logged an error: ${msg.slice(0, 240)}`,
            remediation: "Resolve the underlying client error or failed API call triggering console.error during render.",
            pageUrl: currentUrl,
            evidence: { type: "console.error", message: msg, ruleId: "console/error", confidence: "high", isBlocker: true }
          });
        }
        for (const failed of failedResponses) {
          if (failed.resourceType === "image" || failed.resourceType === "media") {
            brokenAssetCount += 1;
            addIssue({
              category: "BROKEN_ASSET" /* BROKEN_ASSET */,
              severity: "CRITICAL" /* CRITICAL */,
              title: `Broken ${failed.resourceType} asset (HTTP ${failed.status})`,
              description: `${failed.resourceType} failed to load with HTTP ${failed.status}: ${failed.url}`,
              remediation: "Verify the asset path exists in your build output or CDN bucket and uses case-exact filenames.",
              pageUrl: currentUrl,
              evidence: { ...failed, ruleId: failed.resourceType === "media" ? "media/http-error" : "asset/broken-img", isBlocker: true }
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
          const mediaElements = Array.from(document.querySelectorAll("video, audio")).map((el) => {
            const isVideo = el.tagName.toLowerCase() === "video";
            const mediaEl = el;
            const videoEl = isVideo ? el : null;
            const sourceChildren = Array.from(el.querySelectorAll("source")).map((s) => ({
              src: s.getAttribute("src") || "",
              type: s.getAttribute("type") || ""
            }));
            const primarySource = mediaEl.currentSrc || el.getAttribute("src") || sourceChildren.find((s) => s.src)?.src || "";
            const declaredType = sourceChildren.find((s) => s.src === primarySource || !primarySource)?.type || null;
            let mediaError = null;
            if (mediaEl.error) {
              const codeMap = {
                1: "MEDIA_ERR_ABORTED",
                2: "MEDIA_ERR_NETWORK",
                3: "MEDIA_ERR_DECODE",
                4: "MEDIA_ERR_SRC_NOT_SUPPORTED"
              };
              mediaError = codeMap[mediaEl.error.code] || `MEDIA_ERR_${mediaEl.error.code}`;
              if (mediaEl.error.message) {
                mediaError += `: ${mediaEl.error.message}`;
              }
            }
            const hasCaptions = isVideo ? Array.from(el.querySelectorAll("track")).some((t) => {
              const kind = (t.getAttribute("kind") || "subtitles").toLowerCase();
              return kind === "captions" || kind === "subtitles";
            }) : void 0;
            return {
              kind: isVideo ? "video" : "audio",
              src: primarySource,
              declaredType,
              hasControls: mediaEl.hasAttribute("controls"),
              autoplay: mediaEl.autoplay || el.hasAttribute("autoplay"),
              muted: mediaEl.muted || el.hasAttribute("muted"),
              hasCaptions,
              posterUrl: videoEl ? videoEl.getAttribute("poster") : null,
              crossOriginAttr: el.getAttribute("crossorigin"),
              readyState: mediaEl.readyState,
              networkState: mediaEl.networkState,
              mediaError,
              videoWidth: videoEl ? videoEl.videoWidth : null,
              videoHeight: videoEl ? videoEl.videoHeight : null,
              durationSec: Number.isFinite(mediaEl.duration) ? Number(mediaEl.duration.toFixed(1)) : null
            };
          });
          const htmlAndScripts = document.documentElement?.innerHTML || "";
          const streamMatches = Array.from(
            htmlAndScripts.matchAll(
              /["']((?:https?:\/\/|\/)[^"'\s]+\.(?:m3u8|mpd)(?:\?[^"'\s]*)?)["']/gi
            )
          ).map((m) => m[1]);
          const usesMediaDevices = /\b(?:navigator\.mediaDevices\.getUserMedia|new\s+(?:window\.)?(?:AudioContext|webkitAudioContext)|RTCPeerConnection|MediaRecorder)\b/.test(
            htmlAndScripts
          );
          const title = document.title?.trim() || "";
          const htmlLang = document.documentElement?.getAttribute("lang")?.trim() || "";
          const description = document.querySelector('meta[name="description"]')?.getAttribute("content")?.trim() || "";
          const viewport = document.querySelector('meta[name="viewport"]')?.getAttribute("content")?.trim() || "";
          const canonical = document.querySelector('link[rel="canonical"]')?.getAttribute("href")?.trim() || "";
          const ogTitle = document.querySelector('meta[property="og:title"]')?.getAttribute("content")?.trim() || "";
          const ogImage = document.querySelector('meta[property="og:image"]')?.getAttribute("content")?.trim() || "";
          const links = Array.from(document.querySelectorAll("a[href]")).map((a) => a.href).filter(Boolean);
          const hasMainLandmark = Boolean(
            document.querySelector('main, [role="main"]')
          );
          const headings = Array.from(document.querySelectorAll("h1, h2, h3, h4, h5, h6")).map(
            (h) => Number(h.tagName.slice(1))
          );
          let headingSkipsCount = 0;
          for (let i = 1; i < headings.length; i += 1) {
            if (headings[i] - headings[i - 1] > 1) headingSkipsCount += 1;
          }
          const unlabeledControlsCount = Array.from(
            document.querySelectorAll("button, a[href]")
          ).filter((el) => {
            const text = (el.textContent || "").trim();
            const aria = el.getAttribute("aria-label")?.trim() || el.getAttribute("aria-labelledby")?.trim() || el.getAttribute("title")?.trim();
            const imgAlt = el.querySelector("img[alt]")?.getAttribute("alt")?.trim();
            return !text && !aria && !imgAlt;
          }).length;
          const missingFormLabelsCount = Array.from(
            document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), select, textarea')
          ).filter((el) => {
            const id = el.getAttribute("id");
            const hasForLabel = id ? Boolean(document.querySelector(`label[for="${CSS.escape(id)}"]`)) : false;
            const wrappedLabel = Boolean(el.closest("label"));
            const aria = el.getAttribute("aria-label")?.trim() || el.getAttribute("aria-labelledby")?.trim() || el.getAttribute("placeholder")?.trim();
            return !hasForLabel && !wrappedLabel && !aria;
          }).length;
          const rootEl = document.querySelector("#root, #app, #__next") || document.body;
          const visibleTextLen = (rootEl?.textContent || "").replace(/\s+/g, "").length;
          const scriptSrcCount = document.querySelectorAll("script[src]").length;
          const nav = performance.getEntriesByType("navigation")[0];
          const paints = performance.getEntriesByType("paint");
          const fcpEntry = paints.find((p) => p.name === "first-contentful-paint");
          const resources = performance.getEntriesByType("resource");
          let jsBytes = 0;
          let totalBytes = nav?.transferSize || 0;
          for (const res of resources) {
            const size = res.transferSize || res.encodedBodySize || 0;
            totalBytes += size;
            if (res.initiatorType === "script" || /\.m?js(?:\?|$)/i.test(res.name)) {
              jsBytes += size;
            }
          }
          const capturedVitals = window.__shipcheckVitals;
          return {
            imgs,
            mediaElements,
            streamMatches,
            usesMediaDevices,
            title,
            htmlLang,
            description,
            viewport,
            canonical,
            ogTitle,
            ogImage,
            links,
            hasMainLandmark,
            headingSkipsCount,
            unlabeledControlsCount,
            missingFormLabelsCount,
            visibleTextLen,
            scriptSrcCount,
            vitals: {
              ttfbMs: nav ? Math.max(0, Math.round(nav.responseStart - nav.requestStart)) : null,
              fcpMs: fcpEntry ? Math.round(fcpEntry.startTime) : null,
              lcpMs: capturedVitals?.lcpMs ?? null,
              cls: typeof capturedVitals?.cls === "number" ? Number(capturedVitals.cls.toFixed(3)) : null,
              domNodes: document.querySelectorAll("*").length,
              jsPayloadKb: Math.round(jsBytes / 1024),
              totalTransferKb: Math.round(totalBytes / 1024)
            }
          };
        });
        if (pageIndex === 1) {
          webVitals = {
            ...domReport.vitals,
            uncompressedAssetsCount: totalUncompressedAssets
          };
          if (domReport.vitals.lcpMs !== null && domReport.vitals.lcpMs > 4e3) {
            networkIssuesCount += 1;
            addIssue({
              category: "NETWORK" /* NETWORK */,
              severity: "WARNING" /* WARNING */,
              title: `Slow Largest Contentful Paint (${(domReport.vitals.lcpMs / 1e3).toFixed(2)}s)`,
              description: `LCP measured ${domReport.vitals.lcpMs}ms, exceeding Google's 4.0s poor threshold.`,
              remediation: "Preload hero assets/images, inline critical CSS, and defer non-essential client scripts.",
              pageUrl: currentUrl,
              evidence: { ruleId: "perf/slow-lcp", confidence: "high", lcpMs: domReport.vitals.lcpMs }
            });
          }
          if (domReport.vitals.cls !== null && domReport.vitals.cls > 0.25) {
            mobileIssuesCount += 1;
            addIssue({
              category: "MOBILE" /* MOBILE */,
              severity: "WARNING" /* WARNING */,
              title: `High Cumulative Layout Shift (CLS ${domReport.vitals.cls})`,
              description: `Unexpected layout shifts totaled CLS ${domReport.vitals.cls} (healthy threshold <= 0.1).`,
              remediation: "Reserve explicit width/height or aspect-ratio boxes on images, videos, and dynamic banners.",
              pageUrl: currentUrl,
              evidence: { ruleId: "perf/high-cls", confidence: "high", cls: domReport.vitals.cls }
            });
          }
          if (domReport.vitals.jsPayloadKb > 1500) {
            networkIssuesCount += 1;
            addIssue({
              category: "NETWORK" /* NETWORK */,
              severity: "WARNING" /* WARNING */,
              title: `Heavy JavaScript bundle (${domReport.vitals.jsPayloadKb} KB transferred)`,
              description: `Initial load transferred ${domReport.vitals.jsPayloadKb} KB of JS, slowing Time-to-Interactive on mobile networks.`,
              remediation: "Code-split heavy routes/libraries with dynamic import() and remove unused client dependencies.",
              pageUrl: currentUrl,
              evidence: { ruleId: "perf/heavy-js-bundle", confidence: "high", jsPayloadKb: domReport.vitals.jsPayloadKb }
            });
          }
          if (domReport.visibleTextLen === 0 && domReport.scriptSrcCount > 0) {
            consoleIssuesCount += 1;
            addIssue({
              category: "CONSOLE" /* CONSOLE */,
              severity: "CRITICAL" /* CRITICAL */,
              title: "Blank / unhydrated SPA root detected",
              description: `Page loaded ${domReport.scriptSrcCount} script bundle(s) but rendered 0 visible characters inside the root container.`,
              remediation: "Check client hydration errors, missing router fallbacks, or uncaught startup exceptions.",
              pageUrl: currentUrl,
              evidence: { ruleId: "console/blank-root-hydration", confidence: "high", isBlocker: true }
            });
          }
        } else if (webVitals) {
          webVitals.uncompressedAssetsCount = totalUncompressedAssets;
        }
        if (probeMedia) {
          const candidates = [...domReport.mediaElements];
          const seenMediaUrls = new Set(candidates.map((c) => c.src).filter(Boolean));
          for (const streamUrl of domReport.streamMatches) {
            if (!seenMediaUrls.has(streamUrl)) {
              seenMediaUrls.add(streamUrl);
              candidates.push({ kind: "stream", src: streamUrl });
            }
          }
          for (const candidate of candidates.slice(0, 12)) {
            const probed = await inspectMediaCandidate(candidate, currentUrl, {
              allowLocalScans: options.allowLocalScans,
              targetOrigin: origin,
              authHeaders: options.authHeaders
            });
            collectedMediaItems.push(probed.item);
            for (const mediaIssue of probed.issues) {
              if (mediaIssue.category === "BROKEN_ASSET" /* BROKEN_ASSET */) brokenAssetCount += 1;
              else if (mediaIssue.category === "CONSOLE" /* CONSOLE */) consoleIssuesCount += 1;
              else if (mediaIssue.category === "NETWORK" /* NETWORK */) networkIssuesCount += 1;
              else if (mediaIssue.category === "MOBILE" /* MOBILE */) mobileIssuesCount += 1;
              else seoIssuesCount += 1;
              addIssue(mediaIssue);
            }
          }
          const parsedPage = new URL(currentUrl);
          const isLocal = parsedPage.hostname === "127.0.0.1" || parsedPage.hostname === "localhost";
          if (domReport.usesMediaDevices && parsedPage.protocol !== "https:" && !isLocal) {
            insecureMediaDevicesContext = true;
            securityIssuesCount += 1;
            addIssue({
              category: "SECURITY" /* SECURITY */,
              severity: "CRITICAL" /* CRITICAL */,
              title: "WebRTC / Audio/Media capture requires HTTPS secure context",
              description: "Page references getUserMedia/WebRTC/Audio APIs over plaintext HTTP, which browsers block outside localhost.",
              remediation: "Serve the application exclusively over HTTPS before deploying audio/video capture features.",
              pageUrl: currentUrl,
              evidence: { ruleId: "media/webrtc-insecure-context", confidence: "high", isBlocker: true }
            });
          }
        }
        for (const href of domReport.links) {
          collectedLinks.push({ url: href, sourcePage: currentUrl });
        }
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
            a11yTotals.missingAltCount += 1;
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
        if (pageIndex === 1 && !domReport.hasMainLandmark) {
          a11yTotals.missingMainLandmark = true;
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "INFO" /* INFO */,
            title: "Missing <main> landmark region",
            description: 'Document does not contain a <main> element or role="main" landmark for keyboard/screen-reader navigation.',
            remediation: "Wrap the primary page content in a single <main> landmark.",
            pageUrl: currentUrl,
            evidence: { ruleId: "a11y/missing-main-landmark", confidence: "high" }
          });
        }
        if (domReport.unlabeledControlsCount > 0) {
          a11yTotals.unlabeledControlsCount += domReport.unlabeledControlsCount;
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "WARNING" /* WARNING */,
            title: `${domReport.unlabeledControlsCount} interactive button/link(s) missing accessible name`,
            description: "Icon-only buttons or links lack visible text, aria-label, or title attributes.",
            remediation: "Add descriptive aria-label text to every icon-only <button> and <a> control.",
            pageUrl: currentUrl,
            evidence: { ruleId: "a11y/unlabeled-control", confidence: "high", count: domReport.unlabeledControlsCount }
          });
        }
        if (domReport.missingFormLabelsCount > 0) {
          a11yTotals.missingFormLabelsCount += domReport.missingFormLabelsCount;
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "INFO" /* INFO */,
            title: `${domReport.missingFormLabelsCount} form field(s) lack accessible label`,
            description: "Input/select elements were found without an associated <label>, aria-label, or placeholder.",
            remediation: 'Pair form controls with <label htmlFor="..."> or explicit aria-label attributes.',
            pageUrl: currentUrl,
            evidence: { ruleId: "a11y/missing-form-label", confidence: "medium", count: domReport.missingFormLabelsCount }
          });
        }
        if (domReport.headingSkipsCount > 0) {
          a11yTotals.headingSkipsCount += domReport.headingSkipsCount;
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
        if (pageIndex === 1 && !domReport.canonical) {
          seoIssuesCount += 1;
          addIssue({
            category: "SEO" /* SEO */,
            severity: "INFO" /* INFO */,
            title: 'Missing <link rel="canonical"> tag',
            description: "Primary page does not specify a canonical URL to prevent duplicate-index fragmentation.",
            remediation: 'Add <link rel="canonical" href="https://your-domain.com/..."> in <head>.',
            pageUrl: currentUrl,
            evidence: { ruleId: "seo/missing-canonical", confidence: "high" }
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
            if (parsedLink.origin === origin && !visited.has(normalized) && !queue.includes(normalized) && !normalized.match(/\.(pdf|zip|png|jpg|jpeg|svg|webp|gif|mp4|webm|mp3|wav|m3u8|mpd)$/i)) {
              queue.push(normalized);
            }
          } catch {
          }
        }
      } finally {
        page.off("pageerror", onPageError);
        page.off("console", onConsole);
        page.off("requestfailed", onRequestFailed);
        page.off("response", onResponse);
      }
    }
    await context.close();
  } finally {
    await browser.close();
  }
  options.onProgress?.("links", "Verifying outbound/internal links, robots.txt & sitemap...", 86, visited.size);
  const [linkProbe, robotsSitemap] = await Promise.all([
    probeLinksBatch(collectedLinks, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders,
      limit: 14
    }),
    probeRobotsAndSitemap(origin, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders
    })
  ]);
  for (const linkIssue of linkProbe.issues) {
    networkIssuesCount += 1;
    addIssue(linkIssue);
  }
  const linkSummary = {
    checkedCount: linkProbe.checkedCount,
    brokenCount: linkProbe.brokenLinks.length,
    hasRobotsTxt: robotsSitemap.hasRobotsTxt,
    hasSitemapXml: robotsSitemap.hasSitemapXml,
    brokenLinks: linkProbe.brokenLinks.slice(0, 12)
  };
  const mediaSummary = collectedMediaItems.length > 0 || insecureMediaDevicesContext ? {
    videoCount: collectedMediaItems.filter((m) => m.kind === "video").length,
    audioCount: collectedMediaItems.filter((m) => m.kind === "audio").length,
    streamCount: collectedMediaItems.filter((m) => m.kind === "stream").length,
    brokenCount: collectedMediaItems.filter((m) => !m.playable).length,
    autoplayBlockedRiskCount: collectedMediaItems.filter((m) => m.autoplay && !m.muted).length,
    missingCaptionsCount: collectedMediaItems.filter(
      (m) => m.kind === "video" && !m.muted && m.hasCaptions === false
    ).length,
    corsRestrictedCount: collectedMediaItems.filter((m) => m.corsAllowed === false).length,
    insecureMediaDevicesContext,
    items: collectedMediaItems.slice(0, 15)
  } : void 0;
  const passedChecks = [];
  if (consoleIssuesCount === 0) passedChecks.push("Zero uncaught runtime, click, or console errors");
  if (networkIssuesCount === 0) passedChecks.push("All crawled routes, API calls, and links returned 2xx/3xx");
  if (brokenAssetCount === 0) passedChecks.push("All rendered images, video, audio, and static assets loaded cleanly");
  if (mobileIssuesCount === 0) passedChecks.push("Mobile viewport (390\xD7844) rendered with zero horizontal overflow");
  if (seoIssuesCount === 0) passedChecks.push("Title, meta description, OpenGraph, canonical, and a11y tags verified");
  if (securityIssuesCount === 0) passedChecks.push("HTTPS and baseline security response headers verified");
  return {
    issues,
    passedChecks,
    pagesScanned: visited.size,
    screenshots,
    detectedStack,
    unassessedCategories: [],
    webVitals,
    mediaSummary,
    linkSummary,
    a11ySummary: a11yTotals,
    authHeaderNamesUsed: listHeaderNames(options.authHeaders)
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
async function safeFetchFollowingRedirects(url, targetOrigin, allowLocalScans, authHeaders, method = "GET", maxRedirects = 3) {
  let currentUrl = url;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await normalizeAndValidateUrl(currentUrl, { allowLocalScans });
    const headers = sameOriginHeaders(currentUrl, targetOrigin, authHeaders);
    const response = await fetchWithTimeout(currentUrl, { method, headers });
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
  const probeMedia = options.probeMedia !== false;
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
  const collectedMediaItems = [];
  const collectedLinks = [];
  let insecureMediaDevicesContext = false;
  const a11yTotals = {
    missingAltCount: 0,
    unlabeledControlsCount: 0,
    missingFormLabelsCount: 0,
    missingMainLandmark: false,
    headingSkipsCount: 0
  };
  while (queue.length > 0 && visited.size < maxPages) {
    const currentUrl = queue.shift();
    if (visited.has(currentUrl)) continue;
    visited.add(currentUrl);
    const pageIndex = visited.size;
    const pct = Math.min(82, 22 + Math.round(pageIndex / maxPages * 52));
    options.onProgress?.(
      "crawling",
      `HTTP audit ${pageIndex}/${maxPages}: ${new URL(currentUrl).pathname || "/"}`,
      pct,
      pageIndex
    );
    let res;
    let finalUrl = currentUrl;
    try {
      const result = await safeFetchFollowingRedirects(
        currentUrl,
        origin,
        options.allowLocalScans,
        options.authHeaders,
        "GET"
      );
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
    const canonical = $('link[rel="canonical"]').attr("href")?.trim() || "";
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
    if (pageIndex === 1 && !canonical) {
      seoIssuesCount += 1;
      addIssue({
        category: "SEO" /* SEO */,
        severity: "INFO" /* INFO */,
        title: 'Missing <link rel="canonical"> tag',
        description: "Document lacks a canonical link element for search indexing clarity.",
        remediation: 'Add <link rel="canonical" href="https://your-domain.com/..."> inside <head>.',
        pageUrl: finalUrl,
        evidence: { ruleId: "seo/missing-canonical", confidence: "high" }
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
    if (pageIndex === 1 && $('main, [role="main"]').length === 0) {
      a11yTotals.missingMainLandmark = true;
      seoIssuesCount += 1;
      addIssue({
        category: "SEO" /* SEO */,
        severity: "INFO" /* INFO */,
        title: "Missing <main> landmark region",
        description: 'Document does not contain a <main> or role="main" landmark for assistive navigation.',
        remediation: "Wrap the primary page content in a single <main> landmark.",
        pageUrl: finalUrl,
        evidence: { ruleId: "a11y/missing-main-landmark", confidence: "high" }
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
    const apiMatches = Array.from(scriptContents.matchAll(/fetch\(\s*['"]([^'"]+)['"]\s*\)/g)).map(
      (m) => m[1]
    );
    for (const apiPath of apiMatches.slice(0, 5)) {
      try {
        const apiUrl = new URL(apiPath, finalUrl).toString();
        const apiRes = await safeFetchFollowingRedirects(
          apiUrl,
          origin,
          options.allowLocalScans,
          options.authHeaders,
          "GET"
        );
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
    if (probeMedia) {
      const mediaCandidates = [];
      $("video, audio").each((_, el) => {
        const $el = $(el);
        const isVideo = el.tagName.toLowerCase() === "video";
        const firstSource = $el.find("source[src]").first();
        const src = $el.attr("src") || firstSource.attr("src") || "";
        const declaredType = firstSource.attr("type") || null;
        const hasCaptions = isVideo ? $el.find("track").toArray().some((t) => {
          const kind = ($(t).attr("kind") || "subtitles").toLowerCase();
          return kind === "captions" || kind === "subtitles";
        }) : void 0;
        mediaCandidates.push({
          kind: isVideo ? "video" : "audio",
          src,
          declaredType,
          hasControls: $el.attr("controls") !== void 0,
          autoplay: $el.attr("autoplay") !== void 0,
          muted: $el.attr("muted") !== void 0,
          hasCaptions,
          posterUrl: isVideo ? $el.attr("poster") ?? null : null,
          crossOriginAttr: $el.attr("crossorigin") ?? null
        });
      });
      const seenMedia = new Set(
        mediaCandidates.map((m) => {
          try {
            return new URL(m.src, finalUrl).toString();
          } catch {
            return m.src;
          }
        }).filter(Boolean)
      );
      for (const match of html.matchAll(
        /["']((?:https?:\/\/|\/)[^"'\s]+\.(?:m3u8|mpd)(?:\?[^"'\s]*)?)["']/gi
      )) {
        if (!match[1]) continue;
        try {
          const resolvedStreamUrl = new URL(match[1], finalUrl).toString();
          if (!seenMedia.has(resolvedStreamUrl)) {
            seenMedia.add(resolvedStreamUrl);
            mediaCandidates.push({ kind: "stream", src: resolvedStreamUrl });
          }
        } catch {
        }
      }
      for (const candidate of mediaCandidates.slice(0, 12)) {
        const probed = await inspectMediaCandidate(candidate, finalUrl, {
          allowLocalScans: options.allowLocalScans,
          targetOrigin: origin,
          authHeaders: options.authHeaders
        });
        collectedMediaItems.push(probed.item);
        for (const mediaIssue of probed.issues) {
          if (mediaIssue.category === "BROKEN_ASSET" /* BROKEN_ASSET */) brokenAssetCount += 1;
          else if (mediaIssue.category === "CONSOLE" /* CONSOLE */) consoleIssuesCount += 1;
          else if (mediaIssue.category === "NETWORK" /* NETWORK */) networkIssuesCount += 1;
          else if (mediaIssue.category === "MOBILE" /* MOBILE */) mobileIssuesCount += 1;
          else seoIssuesCount += 1;
          addIssue(mediaIssue);
        }
      }
      const usesMediaDevices = /\b(?:navigator\.mediaDevices\.getUserMedia|new\s+(?:window\.)?(?:AudioContext|webkitAudioContext)|RTCPeerConnection|MediaRecorder)\b/.test(
        html
      );
      const parsedPage = new URL(finalUrl);
      const isLocal = parsedPage.hostname === "127.0.0.1" || parsedPage.hostname === "localhost";
      if (usesMediaDevices && parsedPage.protocol !== "https:" && !isLocal) {
        insecureMediaDevicesContext = true;
        securityIssuesCount += 1;
        addIssue({
          category: "SECURITY" /* SECURITY */,
          severity: "CRITICAL" /* CRITICAL */,
          title: "WebRTC / Audio/Media capture requires HTTPS secure context",
          description: "Page references getUserMedia/WebRTC/Audio APIs over plaintext HTTP, which browsers block outside localhost.",
          remediation: "Serve the application exclusively over HTTPS before deploying audio/video capture features.",
          pageUrl: finalUrl,
          evidence: { ruleId: "media/webrtc-insecure-context", confidence: "high", isBlocker: true }
        });
      }
    }
    const imgSrcs = $("img[src]").map((_, el) => $(el).attr("src") || "").get().filter(Boolean).slice(0, 12);
    await Promise.all(
      // shipcheck-ignore: Promise.all asset probe batching, not DB query loop
      imgSrcs.map(async (src) => {
        if (src.startsWith("data:")) return;
        try {
          const assetUrl = new URL(src, finalUrl).toString();
          const assetRes = await safeFetchFollowingRedirects(
            assetUrl,
            origin,
            options.allowLocalScans,
            options.authHeaders,
            "GET"
          );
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
      try {
        const resolved = new URL(href, finalUrl);
        if (resolved.protocol === "http:" || resolved.protocol === "https:") {
          collectedLinks.push({ url: resolved.toString(), sourcePage: finalUrl });
        }
        if (visited.size + queue.length >= maxPages * 3) continue;
        resolved.hash = "";
        const normalized = resolved.toString();
        if (resolved.origin === origin && !visited.has(normalized) && !queue.includes(normalized) && !normalized.match(/\.(pdf|zip|png|jpg|jpeg|svg|webp|gif|mp4|webm|mp3|wav|m3u8|mpd)$/i)) {
          queue.push(normalized);
        }
      } catch {
      }
    }
  }
  const [linkProbe, robotsSitemap] = await Promise.all([
    probeLinksBatch(collectedLinks, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders,
      limit: 12
    }),
    probeRobotsAndSitemap(origin, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders
    })
  ]);
  for (const linkIssue of linkProbe.issues) {
    networkIssuesCount += 1;
    addIssue(linkIssue);
  }
  const linkSummary = {
    checkedCount: linkProbe.checkedCount,
    brokenCount: linkProbe.brokenLinks.length,
    hasRobotsTxt: robotsSitemap.hasRobotsTxt,
    hasSitemapXml: robotsSitemap.hasSitemapXml,
    brokenLinks: linkProbe.brokenLinks.slice(0, 12)
  };
  const mediaSummary = collectedMediaItems.length > 0 || insecureMediaDevicesContext ? {
    videoCount: collectedMediaItems.filter((m) => m.kind === "video").length,
    audioCount: collectedMediaItems.filter((m) => m.kind === "audio").length,
    streamCount: collectedMediaItems.filter((m) => m.kind === "stream").length,
    brokenCount: collectedMediaItems.filter((m) => !m.playable).length,
    autoplayBlockedRiskCount: collectedMediaItems.filter((m) => m.autoplay && !m.muted).length,
    missingCaptionsCount: collectedMediaItems.filter(
      (m) => m.kind === "video" && !m.muted && m.hasCaptions === false
    ).length,
    corsRestrictedCount: collectedMediaItems.filter((m) => m.corsAllowed === false).length,
    insecureMediaDevicesContext,
    items: collectedMediaItems.slice(0, 15)
  } : void 0;
  const passedChecks = [];
  if (networkIssuesCount === 0) passedChecks.push("All probed routes, links, and endpoints returned 2xx/3xx");
  if (brokenAssetCount === 0) passedChecks.push("All inspected image and media assets resolved cleanly");
  if (seoIssuesCount === 0) passedChecks.push("Title, meta description, canonical, and OpenGraph tags verified");
  if (securityIssuesCount === 0) passedChecks.push("HTTPS and baseline security response headers verified");
  if (consoleIssuesCount === 0) {
  }
  return {
    issues,
    passedChecks,
    pagesScanned: visited.size,
    detectedStack,
    unassessedCategories: ["CONSOLE" /* CONSOLE */, "MOBILE" /* MOBILE */],
    mediaSummary,
    linkSummary,
    a11ySummary: a11yTotals,
    authHeaderNamesUsed: listHeaderNames(options.authHeaders)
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
      "Fast HTTP Audit mode active \u2014 inspecting HTML, media, links & headers...",
      25,
      "HTTP_CHEERIO" /* HTTP_CHEERIO */,
      0
    );
    auditResult = await runHttpCheerioAudit(validated.normalizedUrl, {
      allowLocalScans: options.allowLocalScans,
      maxPages: options.maxPages,
      authHeaders: options.authHeaders,
      probeMedia: options.probeMedia,
      onProgress
    });
  } else {
    try {
      auditResult = await runPlaywrightAudit(validated.normalizedUrl, {
        allowLocalScans: options.allowLocalScans,
        maxPages: options.maxPages,
        authHeaders: options.authHeaders,
        probeMedia: options.probeMedia,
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
          authHeaders: options.authHeaders,
          probeMedia: options.probeMedia,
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
      unassessedCategories: auditResult.unassessedCategories,
      webVitals: auditResult.webVitals,
      mediaSummary: auditResult.mediaSummary,
      linkSummary: auditResult.linkSummary,
      a11ySummary: auditResult.a11ySummary,
      authHeaderNamesUsed: auditResult.authHeaderNamesUsed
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

// backend/src/scanner/extraRules.ts
var critical = { severity: "CRITICAL" /* CRITICAL */, blocker: true };
var RULES = [
  {
    ruleId: "code/hardcoded-ai-key",
    title: "Hardcoded AI provider API key",
    ...critical,
    regex: /['"`](?:sk-(?:ant|proj|or-v1)-|sk-|gsk_|nvapi-)[A-Za-z0-9_-]{32,}['"`]/,
    remediation: "Rotate the key and load it from server-side configuration."
  },
  {
    ruleId: "ai/key-exposed-to-client",
    title: "AI provider key exposed to the browser bundle",
    ...critical,
    regex: /\b(?:VITE|NEXT_PUBLIC|REACT_APP)_[A-Z0-9_]*(?:OPENAI|ANTHROPIC|GROQ|GEMINI|OPENROUTER|NVIDIA)[A-Z0-9_]*(?:KEY|TOKEN)\b/,
    remediation: "Call the model from a server route; never ship provider keys to the client."
  },
  {
    ruleId: "security/disabled-tls-verification",
    title: "TLS certificate verification disabled",
    ...critical,
    regex: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED['"\]]*\s*=\s*['"]?0/,
    remediation: "Keep verification on; trust a private CA explicitly if needed."
  },
  {
    ruleId: "auth/jwt-none-algorithm",
    title: 'JWT accepts the "none" algorithm',
    ...critical,
    regex: /algorithms?\s*:\s*\[?[^\]\n}]*['"]none['"]/i,
    requires: /jwt|jsonwebtoken|jose/i,
    remediation: "Pin the expected signing algorithm."
  },
  {
    ruleId: "security/shell-injection",
    title: "Request data interpolated into a shell command",
    ...critical,
    regex: /\bexec(?:Sync)?\s*\(\s*(?:`[^`\n]*\$\{|['"][^'"\n]*['"]\s*\+\s*)\s*req\.(?:body|query|params|headers)/,
    requires: /child_process/,
    remediation: "Use execFile with an argument array and validate input."
  },
  {
    ruleId: "security/open-redirect",
    title: "Redirect target taken directly from the request",
    severity: "HIGH" /* HIGH */,
    blocker: false,
    regex: /\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?(?:String\()?req\.(?:body|query|params)\b/,
    remediation: "Redirect only to relative paths or an allowlist."
  }
];
var LLM_CALL = /\b(?:chat\.completions\.create|messages\.create|responses\.create)\s*\(\s*\{/g;
var TOKEN_CAP = /max_tokens|max_completion_tokens|max_output_tokens|\.\.\./;
function objectBody(content, open) {
  let depth = 0;
  const end = Math.min(content.length, open + 4e3);
  for (let i = open; i < end; i += 1) {
    if (content[i] === "{") depth += 1;
    else if (content[i] === "}" && --depth === 0) return content.slice(open, i + 1);
  }
  return content.slice(open, end);
}
function sqlHits(content, allSql) {
  const hits = [];
  const bare = content.replace(/--[^\n]*/g, (m) => " ".repeat(m.length));
  for (const m of bare.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?public"?\.)?"?([a-z_][a-z0-9_]*)"?\s*\(/gi)) {
    const enabled = new RegExp(
      `alter\\s+table\\s+(?:if\\s+exists\\s+)?(?:only\\s+)?(?:"?public"?\\.)?"?${m[1]}"?\\s+enable\\s+row\\s+level\\s+security`,
      "i"
    );
    if (!enabled.test(allSql)) {
      hits.push({
        ruleId: "database/supabase-missing-rls",
        title: `Supabase table "${m[1]}" has no row level security`,
        remediation: "Enable row level security and add scoped policies.",
        ...critical,
        index: m.index
      });
    }
  }
  for (const m of bare.matchAll(/create\s+policy[^;]*?for\s+(?:all|insert|update|delete)\b[^;]*?(?:using|with\s+check)\s*\(\s*true\s*\)/gi)) {
    if (/to\s+service_role/i.test(m[0])) continue;
    hits.push({
      ruleId: "database/permissive-rls-policy",
      title: "RLS policy allows any caller to write",
      remediation: "Scope the policy to the signed-in user or a role.",
      ...critical,
      index: m.index
    });
  }
  return hits;
}
function scanExtraRules(relPath, content, supabaseSql) {
  let hits = [];
  if (relPath.endsWith(".sql")) {
    if (/(^|\/)supabase\//.test(relPath)) hits = sqlHits(content, supabaseSql);
  } else {
    for (const { regex, requires, ...rule } of RULES) {
      if (requires && !requires.test(content)) continue;
      for (const m of content.matchAll(new RegExp(regex.source, `${regex.flags}g`))) {
        const start = content.lastIndexOf("\n", m.index) + 1;
        if (/^\s*(?:\/\/|\*|\/\*)/.test(content.slice(start, m.index + 1))) continue;
        hits.push({ ...rule, index: m.index });
        break;
      }
    }
    for (const m of content.matchAll(LLM_CALL)) {
      if (TOKEN_CAP.test(objectBody(content, m.index + m[0].length - 1))) continue;
      hits.push({
        ruleId: "ai/missing-token-limit",
        title: "LLM call has no output token limit",
        remediation: "Set max_tokens (or the provider equivalent) to bound cost.",
        severity: "WARNING" /* WARNING */,
        blocker: false,
        index: m.index
      });
      break;
    }
  }
  const lines = content.split("\n");
  return hits.flatMap((hit) => {
    const line = content.slice(0, hit.index).split("\n").length;
    if (lines[line - 1]?.includes("shipcheck-ignore")) return [];
    return [{
      category: hit.ruleId.startsWith("database/") ? "DATABASE" /* DATABASE */ : "SECURITY" /* SECURITY */,
      severity: hit.severity,
      title: hit.title,
      description: `${hit.title} in ${relPath}:${line}.`,
      remediation: hit.remediation,
      pageUrl: `${relPath}:${line}`,
      file: relPath,
      line,
      evidence: { ruleId: hit.ruleId, confidence: "high", isBlocker: hit.blocker }
    }];
  });
}

// eval/evalRunner.ts
import http from "node:http";
import fs3 from "node:fs";
import os2 from "node:os";
import path3 from "node:path";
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
  const tmpRoot = fs3.mkdtempSync(path3.join(os2.tmpdir(), "shipcheck-eval-"));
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
    const vulnRepo = path3.join(tmpRoot, "vuln-repo");
    fs3.mkdirSync(path3.join(vulnRepo, "src"), { recursive: true });
    const fakeKey = ["sk", "live", "eval99887766554433221100zz"].join("_");
    const dynEval = ["ev", "al"].join("");
    fs3.writeFileSync(
      // shipcheck-ignore: test fixture setup
      path3.join(vulnRepo, "src", "bad.ts"),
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
    const cleanRepo = path3.join(tmpRoot, "clean-repo");
    fs3.mkdirSync(path3.join(cleanRepo, "src"), { recursive: true });
    fs3.writeFileSync(path3.join(cleanRepo, "src", "ok.ts"), "export const healthy = true;\n");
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
    fs3.rmSync(tmpRoot, { recursive: true, force: true });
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
  ".cjs",
  ".sql"
]);
function maskValue(raw) {
  const trimmed = raw.trim();
  if (trimmed.length <= 12) return "****";
  return `${trimmed.slice(0, 8)}...${trimmed.slice(-4)}`;
}
var STATIC_LIMITS = { maxFileBytes: 1024 * 1024, maxBytes: 192 * 1024 * 1024, maxFiles: 25e3, maxDepth: 24 };
function readScanText(rootDir, file, incomplete) {
  try {
    const root = fs4.realpathSync(rootDir);
    const real = fs4.realpathSync(file);
    if (!real.startsWith(`${root}${path4.sep}`)) throw new Error("symlink escapes scan root");
    const stat = fs4.statSync(real);
    if (!stat.isFile() || stat.size > STATIC_LIMITS.maxFileBytes) throw new Error("not a regular file or exceeds 1 MiB");
    return fs4.readFileSync(real, "utf8");
  } catch {
    if (incomplete.length < 20) incomplete.push(`${path4.relative(rootDir, file)}: unreadable, oversized, or outside scan root`);
    return "";
  }
}
function collectFiles(rootDir, incomplete = []) {
  const results = [];
  let bytes = 0;
  let visited = 0;
  function walk(dir, depth = 0) {
    if (depth > STATIC_LIMITS.maxDepth) {
      if (incomplete.length < 20) incomplete.push("Maximum directory depth reached");
      return;
    }
    let entries;
    try {
      entries = fs4.readdirSync(dir, { withFileTypes: true });
    } catch {
      if (incomplete.length < 20) incomplete.push(`Unreadable directory: ${path4.relative(rootDir, dir)}`);
      return;
    }
    for (const entry of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      if (++visited > 1e5 || results.length >= STATIC_LIMITS.maxFiles || bytes >= STATIC_LIMITS.maxBytes) {
        if (incomplete.length < 20) incomplete.push("Maximum scan entry, file, or byte budget reached");
        return;
      }
      const fullPath = path4.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(fullPath, depth + 1);
      } else if (entry.isFile()) {
        const ext = path4.extname(entry.name).toLowerCase();
        if (CODE_EXTENSIONS.has(ext) || entry.name === "package.json") {
          try {
            const size = fs4.statSync(fullPath).size;
            if (size > STATIC_LIMITS.maxFileBytes || bytes + size > STATIC_LIMITS.maxBytes) {
              if (incomplete.length < 20) incomplete.push(`${path4.relative(rootDir, fullPath)}: scan byte limit exceeded`);
              continue;
            }
            bytes += size;
            results.push(fullPath);
          } catch {
            if (incomplete.length < 20) incomplete.push(`${path4.relative(rootDir, fullPath)}: unreadable file`);
          }
        }
      } else if (entry.isSymbolicLink()) {
        if (incomplete.length < 20) incomplete.push(`${path4.relative(rootDir, fullPath)}: symlink skipped`);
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
function detectRepoStack(rootDir, relFiles, incomplete) {
  const stack = /* @__PURE__ */ new Set();
  const pkgPath = path4.join(rootDir, "package.json");
  if (fs4.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(readScanText(rootDir, pkgPath, incomplete));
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
  if (fs4.existsSync(path4.join(rootDir, "pyproject.toml")) || fs4.existsSync(path4.join(rootDir, "requirements.txt"))) {
    stack.add("Python");
  }
  if (fs4.existsSync(path4.join(rootDir, "go.mod"))) {
    stack.add("Go");
  }
  if (fs4.existsSync(path4.join(rootDir, "Cargo.toml"))) {
    stack.add("Rust");
  }
  return Array.from(stack).slice(0, 8);
}
var IGNORED_ENV_KEYS = /* @__PURE__ */ new Set([
  "NODE_ENV",
  "VITEST",
  "PORT",
  "HOME",
  "PATH",
  "PWD",
  "CI",
  "VERCEL",
  "TZ",
  "TERM",
  "HOSTNAME",
  "SHELL",
  "TMPDIR",
  "USER",
  "npm_package_version",
  "FORCE_HTTP_FALLBACK",
  "TEST_AUTH_BYPASS",
  "PLAYWRIGHT_BROWSERS_PATH",
  "PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH",
  "MCP_URL",
  "DEV",
  "PROD",
  "MODE",
  "SSR",
  "BASE_URL",
  "DISABLE_HMR",
  "SHIPCHECK_E2E_PORT",
  "SHIPCHECK_E2E_PRODUCTION"
]);
function commandExists(cmd) {
  try {
    execFileSync("which", [cmd], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}
function collectBundleFiles(dir, out = [], depth = 0, incomplete = [], budget = { visited: 0 }) {
  if (!fs4.existsSync(dir)) return out;
  if (depth > STATIC_LIMITS.maxDepth || fs4.lstatSync(dir)?.isSymbolicLink()) {
    if (incomplete.length < 20) incomplete.push("Bundle depth limit or symlink prevented inspection");
    return out;
  }
  let entries;
  try {
    entries = fs4.readdirSync(dir, { withFileTypes: true });
  } catch {
    if (incomplete.length < 20) incomplete.push("Unreadable bundle directory");
    return out;
  }
  for (const entry of entries) {
    if (out.length >= 40 || ++budget.visited > 1e5) {
      if (incomplete.length < 20) incomplete.push("Bundle file or entry limit reached");
      break;
    }
    const full = path4.join(dir, entry.name);
    if (entry.isDirectory()) {
      collectBundleFiles(full, out, depth + 1, incomplete, budget);
    } else if (entry.isFile() && /\.(?:js|mjs|html)$/i.test(entry.name)) {
      out.push(full);
    } else if (entry.isSymbolicLink()) {
      if (incomplete.length < 20) incomplete.push("Bundle symlink skipped");
    }
  }
  return out;
}
function computeTargetFingerprint(rootDir) {
  const hash = crypto5.createHash("sha256");
  let head = "";
  let files;
  try {
    head = execFileSync("git", ["rev-parse", "HEAD"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    }).trim();
    const listed = execFileSync("git", ["ls-files", "-co", "--exclude-standard", "-z"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      maxBuffer: 8 * 1024 * 1024
    });
    hash.update(head);
    files = [...new Set(listed.split("\0").filter(Boolean))].filter((f) => !f.split("/").some((part) => IGNORED_DIRS.has(part))).map((f) => path4.join(rootDir, f));
  } catch {
    files = collectFiles(rootDir);
  }
  files = [.../* @__PURE__ */ new Set([
    ...files,
    ...collectFiles(rootDir),
    ...collectBundleFiles(path4.join(rootDir, "dist")),
    ...[".env.example", ".gitignore"].map((name) => path4.join(rootDir, name)).filter((file) => fs4.existsSync(file))
    // shipcheck-ignore: scanner sync-io
  ])];
  if (files.length > STATIC_LIMITS.maxFiles) throw new Error("Fingerprint file budget exceeded");
  const root = fs4.realpathSync(rootDir);
  let totalBytes = 0;
  const buffer = Buffer.alloc(64 * 1024);
  for (const file of files.sort()) {
    hash.update(path4.relative(rootDir, file));
    hash.update("\0");
    const stat = fs4.lstatSync(file, { throwIfNoEntry: false });
    if (!stat) {
      hash.update("deleted");
    } else if (stat.isSymbolicLink()) {
      hash.update(`symlink:${fs4.readlinkSync(file)}`);
    } else if (stat.isFile()) {
      const real = fs4.realpathSync(file);
      if (!real.startsWith(`${root}${path4.sep}`)) throw new Error("Fingerprint path escapes scan root");
      const fd = fs4.openSync(real, fs4.constants.O_RDONLY | fs4.constants.O_NOFOLLOW);
      try {
        let length;
        while ((length = fs4.readSync(fd, buffer, 0, buffer.length, null)) > 0) {
          totalBytes += length;
          if (totalBytes > STATIC_LIMITS.maxBytes) throw new Error("Fingerprint byte budget exceeded");
          hash.update(buffer.subarray(0, length));
        }
      } finally {
        fs4.closeSync(fd);
      }
    }
    hash.update("\0");
  }
  return `${head ? `git:${head.slice(0, 12)}` : "fs"}:${hash.digest("hex").slice(0, 16)}`;
}
function scanCodebaseDirectory(rootDir) {
  const incomplete = [];
  const absFiles = collectFiles(rootDir, incomplete);
  const relFiles = absFiles.map((f) => path4.relative(rootDir, f).replace(/\\/g, "/"));
  const detectedStack = detectRepoStack(rootDir, relFiles, incomplete);
  const findings = [];
  const passedChecks = [];
  const referencedEnvVars = /* @__PURE__ */ new Map();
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
  const supabaseSql = absFiles.filter((_, i) => relFiles[i].endsWith(".sql") && /(^|\/)supabase\//.test(relFiles[i])).map((f) => readScanText(rootDir, f, incomplete)).join("\n");
  for (let idx = 0; idx < absFiles.length; idx += 1) {
    const absPath = absFiles[idx];
    const relPath = relFiles[idx];
    if (relPath === "package.json") continue;
    codeFilesCount += 1;
    const content = readScanText(rootDir, absPath, incomplete);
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
      findings.push(...scanExtraRules(relPath, content, supabaseSql));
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
      if (/(?:stripe|billing|payment).{0,60}webhook|webhook.{0,60}(?:stripe|billing|payment)/i.test(content) && /(?:\.post\s*\(|export\s+async\s+function\s+POST)/.test(content) && /\b(?:req|request)\b/.test(content) && !/(?:constructEvent|stripe-signature|createHmac|timingSafeEqual|verifyWebhook)/i.test(content)) {
        findings.push({
          category: "SECURITY" /* SECURITY */,
          severity: "CRITICAL" /* CRITICAL */,
          title: "Payment/billing webhook handler lacks signature verification",
          description: `${relPath} defines a billing/payment webhook handler without stripe-signature, HMAC, or constructEvent verification.`,
          remediation: "Verify webhook signatures using the provider SDK (e.g., stripe.webhooks.constructEvent) or HMAC with crypto.timingSafeEqual.",
          pageUrl: `${relPath}:1`,
          file: relPath,
          line: 1,
          evidence: {
            ruleId: "code/unverified-webhook-signature",
            confidence: "medium",
            isBlocker: true
          }
        });
      }
      const publicDir = path4.join(rootDir, "public");
      if (fs4.existsSync(publicDir) && /\.(?:tsx|jsx|html)$/.test(relPath)) {
        const staticMediaRefRegex = /<(?:video|audio|source)\b[^>]*\b(?:src|poster)=["'](\/(?:assets|media|videos|audio|images|img)\/[^"'?$]+)["']/gi;
        let mMatch;
        while ((mMatch = staticMediaRefRegex.exec(content)) !== null) {
          const assetUrlPath = mMatch[1];
          const resolvedAsset = path4.join(publicDir, assetUrlPath.replace(/^\/+/, ""));
          if (!fs4.existsSync(resolvedAsset)) {
            const lineNum = findLineNumber(content, mMatch.index);
            findings.push({
              category: "BROKEN_ASSET" /* BROKEN_ASSET */,
              severity: "WARNING" /* WARNING */,
              title: `Missing local static media asset: ${assetUrlPath}`,
              description: `${relPath}:${lineNum} references "${assetUrlPath}" which does not exist under public/.`,
              remediation: `Add the missing media file at public${assetUrlPath} or update the src attribute.`,
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: "code/missing-local-media-asset",
                confidence: "high"
              }
            });
            break;
          }
        }
      }
      const envRefRegex = /\b(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]*)\b/g;
      let envMatch;
      while ((envMatch = envRefRegex.exec(content)) !== null) {
        const key = envMatch[1];
        if (!IGNORED_ENV_KEYS.has(key) && !referencedEnvVars.has(key)) {
          referencedEnvVars.set(key, { file: relPath, line: findLineNumber(content, envMatch.index) });
        }
      }
      if (/^(?:src|app|pages|components)\//.test(relPath)) {
        const localUrlRegex = /\b(?:fetch|axios(?:\.\w+)?)\s*\(\s*['"`](https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?[^'"`]*)['"`]/g;
        const localMatch = localUrlRegex.exec(content);
        if (localMatch) {
          const lineNum = findLineNumber(content, localMatch.index);
          if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
            findings.push({
              category: "NETWORK" /* NETWORK */,
              severity: "WARNING" /* WARNING */,
              title: "Hardcoded localhost API URL in client code",
              description: `${relPath}:${lineNum} calls "${localMatch[1]}" directly, which breaks in deployed environments.`,
              remediation: "Use relative API routes (/api/...) or an environment-driven base URL (VITE_API_URL).",
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: "code/client-localhost-url",
                confidence: "high"
              }
            });
          }
        }
      }
      const expressMutatingRegex = /\brouter\.(post|put|patch|delete)\s*\(\s*['"`]([^'"`]+)['"`]\s*,([\s\S]{0,320}?)\{/g;
      let routeMatch;
      while ((routeMatch = expressMutatingRegex.exec(content)) !== null) {
        const method = routeMatch[1].toUpperCase();
        const routePath = routeMatch[2];
        const middlewareHeader = routeMatch[3] || "";
        const lineNum = findLineNumber(content, routeMatch.index);
        if (lines[lineNum - 1]?.includes("shipcheck-ignore")) continue;
        const isSensitiveRoute = /\/(?:admin|billing|checkout|portal|projects|users|account|delete|rotate-token)\b/i.test(routePath) && !/webhook/i.test(routePath);
        if (!isSensitiveRoute) continue;
        const bodySnippet = content.slice(routeMatch.index, routeMatch.index + 600);
        const hasGuard = /\b(?:requireAuth|optionalAuth|authenticate|verifyToken|verifyAuth|isAdmin|protect|withAuth|verifyMcpBearerToken)\b/.test(
          `${middlewareHeader}
${bodySnippet}`
        ) || /req\.headers\.authorization/i.test(bodySnippet);
        if (!hasGuard) {
          findings.push({
            category: "SECURITY" /* SECURITY */,
            severity: "WARNING" /* WARNING */,
            title: `Mutating route ${method} ${routePath} appears to lack auth middleware`,
            description: `${relPath}:${lineNum} defines ${method} ${routePath} without recognizable auth middleware or Authorization verification.`,
            remediation: "Attach authentication and ownership/role verification middleware before processing mutations.",
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: "code/unprotected-mutating-route",
              confidence: "medium"
            }
          });
          break;
        }
      }
      if (/(?:^|\/)app\/api\/.*\/route\.[tj]sx?$/.test(relPath)) {
        const nextMutating = /\bexport\s+async\s+function\s+(POST|PUT|PATCH|DELETE)\b/.exec(content);
        const isSensitiveNext = /\/api\/(?:admin|billing|checkout|portal|projects|users|account|delete)\b/i.test(
          relPath
        );
        if (nextMutating && isSensitiveNext) {
          const hasNextGuard = /\b(?:getServerSession|currentUser|requireAuth|verifyIdToken|getToken|stripe-signature|constructEvent)\b/.test(
            content
          ) || /\bauth\s*\(/.test(content) || /headers\(\)\.get\(['"]authorization/i.test(content);
          if (!hasNextGuard) {
            const lineNum = findLineNumber(content, nextMutating.index);
            if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
              findings.push({
                category: "SECURITY" /* SECURITY */,
                severity: "WARNING" /* WARNING */,
                title: `Next.js API handler ${nextMutating[1]} ${relPath} lacks auth verification`,
                description: `${relPath}:${lineNum} exports a mutating ${nextMutating[1]} handler on a sensitive route without session/token verification.`,
                remediation: "Validate user session or bearer token at the top of the route handler before mutating data.",
                pageUrl: `${relPath}:${lineNum}`,
                file: relPath,
                line: lineNum,
                evidence: {
                  ruleId: "code/unprotected-mutating-route",
                  confidence: "medium"
                }
              });
            }
          }
        }
      }
    }
    if (!skipSecurityExamples) {
      const swallowedPatterns = [
        /catch\s*(?:\([^)]*\))?\s*\{\s*\}/g,
        /\.catch\s*\(\s*_[^,)]*[,)]\s*=>?\s*\{\s*\}/g,
        /\.catch\s*\(\s*\([^)]*\)\s*=>?\s*\{\s*\.\s*nothing\(\}\)\s*\}/g,
        /\.then\s*\(\s*[^,)]*\s*,\s*_[^,)]*\s*\)\s*\{/g
      ];
      for (const pat of swallowedPatterns) {
        pat.lastIndex = 0;
        const match = pat.exec(content);
        if (match) {
          const lineNum = findLineNumber(content, match.index);
          if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
            findings.push({
              category: "RELIABILITY" /* RELIABILITY */,
              severity: "MEDIUM" /* MEDIUM */,
              // not in enum yet; use WARNING mapping below
              title: "Swallowed error handler",
              description: `${relPath}:${lineNum} discards errors without logging, rethrowing, or returning a meaningful response.`,
              remediation: "Log the error, return an error response, or rethrow so failures surface instead of being silently ignored.",
              pageUrl: `${relPath}:${lineNum}`,
              file: relPath,
              line: lineNum,
              evidence: {
                ruleId: "reliability/swallowed-error",
                confidence: "high",
                maskedPreview: ""
              }
            });
          }
          break;
        }
      }
    }
    const syncIoRegex = /\bfs\.(?:read|write|append|readdir|stat|lstat|statSync|readFile|writeFile|appendFile|readdirSync|readFileSync|writeFileSync|appendFileSync|copyFileSync|renameSync|unlinkSync|mkdirSync|rmdirSync|existsSync|realpathSync)\s*\(/g;
    let ioMatch;
    while ((ioMatch = syncIoRegex.exec(content)) !== null) {
      const lineNum = findLineNumber(content, ioMatch.index);
      if (lines[lineNum - 1]?.includes("shipcheck-ignore")) continue;
      findings.push({
        category: "PERFORMANCE" /* PERFORMANCE */,
        severity: "HIGH" /* HIGH */,
        // not in enum yet; WARNING
        title: "Synchronous I/O in request path",
        description: `${relPath}:${lineNum} calls ${ioMatch[0].split("(")[0]} synchronously, blocking the event loop during request handling.`,
        remediation: "Use the async variant (promises/callbacks) or move blocking work off the request path.",
        pageUrl: `${relPath}:${lineNum}`,
        file: relPath,
        line: lineNum,
        evidence: {
          ruleId: "performance/sync-io-in-request-path",
          confidence: "high"
        }
      });
      break;
    }
    const loopRegex = /\b(?:for|for\s*\(|while|forEach|\.map\s*\()\s*\(?/g;
    let loopIdx = content.search(loopRegex);
    if (loopIdx !== -1 && !lines[loopIdx]?.includes("shipcheck-ignore")) {
      const afterLoop = content.slice(loopIdx, loopIdx + 1200);
      const n1 = /\.(?:findMany|findFirst|query|all)\s*\(/.exec(afterLoop);
      if (n1 && !/(?:take|limit|first)\s*[:=]/.test(afterLoop.slice(0, n1.index + 200))) {
        const lineNum = findLineNumber(content, loopIdx + n1.index);
        if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
          findings.push({
            category: "PERFORMANCE" /* PERFORMANCE */,
            severity: "MEDIUM" /* MEDIUM */,
            title: "Possible N+1 query inside loop",
            description: `${relPath}:${lineNum} executes an unbounded query inside a loop without batching, risking N+1 query performance.`,
            remediation: "Fetch related rows in a single batched query (WHERE id IN (...)) instead of one query per loop iteration.",
            pageUrl: `${relPath}:${lineNum}`,
            file: relPath,
            line: lineNum,
            evidence: {
              ruleId: "performance/n-plus-one-query",
              confidence: "low"
            }
          });
        }
      }
    }
    if (/(?:express|app\.use|app\.get|app\.post|router\.)/.test(content) && !/(?:sentry|@sentry|winston|pino|from ['"].\/logger['"]|from ['"]\.\.\/logger['"]|require\(['"]\.\/logger['"]\)|require\(['"]\.\.\/logger['"]\))/.test(content)) {
      const lineNum = content.search(/express\(\)|express\.Router\(\)/);
      const ln = lineNum !== -1 ? findLineNumber(content, lineNum) : 1;
      if (!lines[ln - 1]?.includes("shipcheck-ignore")) {
        findings.push({
          category: "OBSERVABILITY" /* OBSERVABILITY */,
          severity: "MEDIUM" /* MEDIUM */,
          title: "No error monitoring integration",
          description: `${relPath}:${ln} sets up Express routing but imports no error-monitoring (Sentry/Winston/Pino/logger) integration.`,
          remediation: "Wire in an error-monitoring SDK so production exceptions and alerts are captured.",
          pageUrl: `${relPath}:${ln}`,
          file: relPath,
          line: ln,
          evidence: {
            ruleId: "observability/no-error-monitoring",
            confidence: "medium"
          }
        });
      }
    }
    const clickHandlerRegex = /<(?:div|span|p|li|td|tr|h[1-6]|svg)[^>]*\s(onClick|onClickCapture)\s*=/gi;
    let clickMatch;
    while ((clickMatch = clickHandlerRegex.exec(content)) !== null) {
      const lineNum = findLineNumber(content, clickMatch.index);
      if (lines[lineNum - 1]?.includes("shipcheck-ignore")) continue;
      const tagSnippet = clickMatch[0];
      const hasRole = /role\s*=\s*['"]button['"]/i.test(tagSnippet);
      const hasTabindex = /tabIndex\s*=\s*\{?\s*['"]?0['"]?\s*}?/i.test(tagSnippet);
      const isDialog = /role\s*=\s*['"]dialog['"]/i.test(tagSnippet) || /aria-modal\s*=\s*['"]true['"]/i.test(tagSnippet);
      if (isDialog || hasRole && hasTabindex) {
        continue;
      }
      if (!hasRole || !hasTabindex) {
        findings.push({
          category: "ACCESSIBILITY" /* ACCESSIBILITY */,
          severity: "MEDIUM" /* MEDIUM */,
          title: "Non-interactive element with click handler",
          description: `${relPath}:${lineNum} attaches a click handler to a non-interactive element without button role and keyboard focus.`,
          remediation: 'Use a native <button> or add role="button", tabIndex={0}, and keyboard (Enter/Space) handling.',
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: "accessibility/non-interactive-click-handler",
            confidence: "high"
          }
        });
      }
      break;
    }
    if (/(?:express|app\.use|app\.get|app\.post|router\.)/.test(content) && /\bconsole\.(log|error|warn|info)\s*\(/.test(content) && !/(?:sentry|@sentry|winston|pino|logger\.(info|error|warn))\b/.test(content)) {
      const consoleIdx = content.search(/\bconsole\.(log|error|warn|info)\s*\(/);
      const lineNum = findLineNumber(content, consoleIdx);
      if (!lines[lineNum - 1]?.includes("shipcheck-ignore")) {
        findings.push({
          category: "OBSERVABILITY" /* OBSERVABILITY */,
          severity: "MEDIUM" /* MEDIUM */,
          title: "Console-only server logging without error monitoring",
          description: `${relPath}:${lineNum} logs via console but no error-monitoring integration (Sentry/Winston/Pino) detected.`,
          remediation: "Add structured error monitoring so production exceptions and alerts are captured.",
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: "observability/console-only-logging",
            confidence: "medium"
          }
        });
      }
    }
    if (/^(?:backend|server|routes|services|scripts)\//.test(relPath)) {
      const envUrlRegex = /https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?/g;
      let urlMatch;
      while ((urlMatch = envUrlRegex.exec(content)) !== null) {
        const lineNum = findLineNumber(content, urlMatch.index);
        if (lines[lineNum - 1]?.includes("shipcheck-ignore")) continue;
        findings.push({
          category: "RELIABILITY" /* RELIABILITY */,
          severity: "MEDIUM" /* MEDIUM */,
          title: "Hardcoded local environment URL",
          description: `${relPath}:${lineNum} hardcodes "${urlMatch[0]}", which breaks in deployed/staging environments.`,
          remediation: "Derive the base URL from an environment variable (e.g. API_BASE_URL) instead of hardcoding localhost.",
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: "reliability/hardcoded-environment-url",
            confidence: "medium"
          }
        });
        break;
      }
    }
    const deleteRegex = /\.(?:deleteMany|delete|remove)\s*\(\s*(?:\{[^}]*\})?\s*\)/g;
    let delMatch;
    while ((delMatch = deleteRegex.exec(content)) !== null) {
      const lineNum = findLineNumber(content, delMatch.index);
      const ignoreHere = lines[lineNum - 1]?.includes("shipcheck-ignore");
      const ignoreAbove = lineNum > 1 && lines[lineNum - 2]?.includes("shipcheck-ignore");
      if (ignoreHere || ignoreAbove) continue;
      findings.push({
        category: "DATABASE" /* DATABASE */,
        severity: "CRITICAL" /* CRITICAL */,
        title: "Unbounded destructive mutation without filter",
        description: `${relPath}:${lineNum} calls ${delMatch[0].split("(")[0]} with an empty or missing where clause, risking full-table deletion.`,
        remediation: "Add an explicit where filter (id/ownerId) or scope destructive operations behind NODE_ENV=test guards only.",
        pageUrl: `${relPath}:${lineNum}`,
        file: relPath,
        line: lineNum,
        evidence: {
          ruleId: "database/unbounded-mutation",
          confidence: "medium",
          isBlocker: true
        }
      });
      break;
    }
    const queryRegex = /\.(?:findMany|findFirst|query|all)\s*\(/g;
    let qMatch;
    while ((qMatch = queryRegex.exec(content)) !== null) {
      const lineNum = findLineNumber(content, qMatch.index);
      if (lines[lineNum - 1]?.includes("shipcheck-ignore")) continue;
      const bodySnippet = content.slice(qMatch.index, qMatch.index + 400);
      const hasLimit = /\b(?:take|limit|first)\b\s*[:=]/.test(bodySnippet);
      if (!hasLimit && !/deleteMany|clearForTesting/.test(content)) {
        findings.push({
          category: "PERFORMANCE" /* PERFORMANCE */,
          severity: "MEDIUM" /* MEDIUM */,
          title: "Unbounded query without limit",
          description: `${relPath}:${lineNum} ${qMatch[0].split("(")[0]} without take/limit can return unbounded result sets.`,
          remediation: "Add take/limit (and pagination) to bound query result size.",
          pageUrl: `${relPath}:${lineNum}`,
          file: relPath,
          line: lineNum,
          evidence: {
            ruleId: "performance/unbounded-query",
            confidence: "medium"
          }
        });
      }
      break;
    }
  }
  const envExamplePath = path4.join(rootDir, ".env.example");
  const gitignorePath = path4.join(rootDir, ".gitignore");
  if (fs4.existsSync(envExamplePath)) {
    const rawExample = readScanText(rootDir, envExamplePath, incomplete);
    const exampleKeys = /* @__PURE__ */ new Set();
    for (const m of rawExample.matchAll(/^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=/gm)) {
      if (m[1]) exampleKeys.add(m[1]);
    }
    const missingFromExample = Array.from(referencedEnvVars.entries()).filter(
      ([k]) => !exampleKeys.has(k)
    );
    if (missingFromExample.length > 0) {
      const [firstKey, firstLoc] = missingFromExample[0];
      const keyList = missingFromExample.map(([k]) => k).slice(0, 6).join(", ");
      findings.push({
        category: "NETWORK" /* NETWORK */,
        severity: "WARNING" /* WARNING */,
        title: `Undocumented environment variable(s) missing from .env.example (${missingFromExample.length})`,
        description: `Code references ${keyList}${missingFromExample.length > 6 ? ", ..." : ""} (first seen in ${firstLoc.file}:${firstLoc.line}), which ${missingFromExample.length === 1 ? "is" : "are"} missing from .env.example.`,
        remediation: `Add ${firstKey}= (without secret values) to .env.example so deploys and teammates know required config.`,
        pageUrl: ".env.example:1",
        file: ".env.example",
        line: 1,
        evidence: {
          ruleId: "code/env-var-missing-in-example",
          confidence: "high",
          missingKeys: missingFromExample.map(([k]) => k)
        }
      });
    } else if (referencedEnvVars.size > 0) {
      passedChecks.push("Environment variables match .env.example");
    }
  }
  if (fs4.existsSync(gitignorePath) && // shipcheck-ignore: scanner sync-io
  (fs4.existsSync(envExamplePath) || fs4.existsSync(path4.join(rootDir, ".env")))) {
    const gitignoreRaw = readScanText(rootDir, gitignorePath, incomplete);
    if (!/^\s*\.env(?:\*|\.|\/|$)/m.test(gitignoreRaw)) {
      findings.push({
        category: "SECURITY" /* SECURITY */,
        severity: "WARNING" /* WARNING */,
        title: ".gitignore does not explicitly ignore .env files",
        description: "Repository defines .env configuration without a .env / .env* entry in .gitignore.",
        remediation: "Add `.env` and `.env.*` (with `!.env.example`) to .gitignore.",
        pageUrl: ".gitignore:1",
        file: ".gitignore",
        line: 1,
        evidence: {
          ruleId: "code/env-not-gitignored",
          confidence: "high"
        }
      });
    }
  }
  const distDir = path4.join(rootDir, "dist");
  if (fs4.existsSync(distDir)) {
    const bundleFiles = collectBundleFiles(distDir, [], 0, incomplete);
    const bundleSecretRegexes = [
      { label: "Stripe secret key", regex: /['"`]sk_live_[A-Za-z0-9]{16,}['"`]/ },
      { label: "Stripe webhook secret", regex: /['"`]whsec_[A-Za-z0-9]{20,}['"`]/ },
      { label: "AWS access key ID", regex: /['"`]AKIA[0-9A-Z]{16}['"`]/ },
      { label: "GitHub token", regex: /['"`]ghp_[A-Za-z0-9]{20,}['"`]/ },
      { label: "PEM private key block", regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
      { label: "Supabase service role key", regex: /\bSUPABASE_SERVICE_ROLE_KEY\b/ }
    ];
    let bundleLeakDetected = false;
    for (const bundleFile of bundleFiles) {
      const stat = fs4.statSync(bundleFile);
      if (stat.size > STATIC_LIMITS.maxFileBytes) {
        incomplete.push(`${path4.relative(rootDir, bundleFile)}: oversized bundle skipped`);
        continue;
      }
      const bundleContent = readScanText(rootDir, bundleFile, incomplete);
      for (const pat of bundleSecretRegexes) {
        const match = pat.regex.exec(bundleContent);
        if (match) {
          bundleLeakDetected = true;
          const relBundle = path4.relative(rootDir, bundleFile).replace(/\\/g, "/");
          findings.push({
            category: "SECURITY" /* SECURITY */,
            severity: "CRITICAL" /* CRITICAL */,
            title: `Leaked ${pat.label} in built client bundle (${relBundle})`,
            description: `Built output ${relBundle} contains ${pat.label} (${maskValue(match[0])}), exposing it publicly to every browser visitor.`,
            remediation: "Remove server secrets from client-bundled code/VITE_ env vars, rotate the key, and rebuild dist/.",
            pageUrl: `${relBundle}:1`,
            file: relBundle,
            line: 1,
            evidence: {
              ruleId: "code/bundle-secret-leak",
              confidence: "high",
              isBlocker: true,
              maskedPreview: maskValue(match[0])
            }
          });
          break;
        }
      }
      if (bundleLeakDetected) break;
    }
    if (!bundleLeakDetected && bundleFiles.length > 0) {
      passedChecks.push("No secret prefixes found in inspected bundle files");
    }
  }
  try {
    const trackedEnvOut = execFileSync(
      "git",
      ["ls-files", "--", ".env", ".env.*"],
      { cwd: rootDir, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }
    ).trim();
    const trackedSecrets = trackedEnvOut.split("\n").map((s) => s.trim()).filter((s) => s && !/\.(?:example|sample|template)$/i.test(s));
    if (trackedSecrets.length > 0) {
      findings.push({
        category: "SECURITY" /* SECURITY */,
        severity: "CRITICAL" /* CRITICAL */,
        title: `Environment secret file tracked in Git (${trackedSecrets[0]})`,
        description: `${trackedSecrets.join(", ")} is committed to git history instead of ignored.`,
        remediation: "Remove the file from git index (git rm --cached), add .env* to .gitignore, and rotate exposed keys.",
        pageUrl: trackedSecrets[0],
        file: trackedSecrets[0],
        line: 1,
        evidence: {
          ruleId: "code/env-file-tracked-in-git",
          confidence: "high",
          isBlocker: true
        }
      });
    } else {
      passedChecks.push("No .env secret files tracked in Git");
    }
  } catch {
  }
  const pkgFilePath = path4.join(rootDir, "package.json");
  if (fs4.existsSync(pkgFilePath)) {
    try {
      const pkgJson = JSON.parse(readScanText(rootDir, pkgFilePath, incomplete));
      const hasDeps = Object.keys(pkgJson.dependencies ?? {}).length > 0 || Object.keys(pkgJson.devDependencies ?? {}).length > 0;
      if (hasDeps) {
        const lockfiles = ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb"];
        const hasLockfile = lockfiles.some((lf) => fs4.existsSync(path4.join(rootDir, lf)));
        if (!hasLockfile) {
          findings.push({
            category: "NETWORK" /* NETWORK */,
            severity: "WARNING" /* WARNING */,
            title: "Missing dependency lockfile (package-lock.json / pnpm-lock.yaml / yarn.lock)",
            description: "package.json declares dependencies without a lockfile, making CI/production installs non-deterministic.",
            remediation: "Commit a lockfile generated by npm, pnpm, yarn, or bun.",
            pageUrl: "package.json:1",
            file: "package.json",
            line: 1,
            evidence: {
              ruleId: "code/missing-lockfile",
              confidence: "high"
            }
          });
        } else {
          passedChecks.push("Deterministic dependency lockfile committed");
        }
      }
    } catch {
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
    passedChecks.push("No hardcoded secrets or exposed private env vars found in inspected source");
  }
  if (!findings.some((f) => f.evidence?.ruleId === "code/sql-injection-risk")) {
    passedChecks.push("No unparameterized SQL query interpolation");
  }
  if (!findings.some((f) => f.evidence?.ruleId === "code/focused-test-only")) {
    passedChecks.push("No .only() focused test traps committed");
  }
  if (incomplete.length > 0) {
    findings.push({
      category: "CONSOLE" /* CONSOLE */,
      severity: "WARNING" /* WARNING */,
      title: "Static scan coverage is incomplete",
      description: Array.from(new Set(incomplete)).slice(0, 20).join("; "),
      remediation: "Review skipped inputs, reduce scan size, and rerun before accepting a release gate.",
      pageUrl: ".",
      file: ".",
      line: 1,
      evidence: { ruleId: "code/incomplete-scan", confidence: "high" }
    });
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
      severity: f.severity === "CRITICAL" /* CRITICAL */ ? "critical" : f.severity === "HIGH" /* HIGH */ ? "high" : f.severity === "MEDIUM" /* MEDIUM */ || f.severity === "WARNING" /* WARNING */ ? "medium" : "info",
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
    const resolved = path4.resolve(process.cwd(), sarifPath);
    if (!fs4.existsSync(resolved)) {
      throw new Error(`SARIF file not found: ${resolved}`);
    }
    const parsed = parseSarifToAuditData(JSON.parse(fs4.readFileSync(resolved, "utf8")), {
      // shipcheck-ignore: scanner sync-io
      domain: "development",
      capturedAt: startedAt
    });
    evidence.push(...parsed.evidence);
    rawFindings.push(...parsed.findings);
  }
  const secretFindings = rawFindings.filter(
    (f) => /^(?:ai\/key-exposed-to-client|code\/hardcoded|code\/public-env-secret|code\/bundle-secret-leak|code\/env-file-tracked-in-git)\b/.test(
      f.ruleId
    )
  );
  const safetyFindings = rawFindings.filter((f) => f.blocker && !secretFindings.includes(f));
  const checks = [
    {
      id: "dev/scan-coverage",
      title: "Bounded source scan coverage",
      domain: "development",
      required: true,
      status: staticResult.findings.some((f) => f.evidence?.ruleId === "code/incomplete-scan") ? "unassessed" : "passed",
      evidenceIds: ["ev_static_scan"]
    },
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
    const pkgPath = path4.join(rootDir, "package.json");
    const pkgScripts = fs4.existsSync(pkgPath) ? JSON.parse(fs4.readFileSync(pkgPath, "utf8")).scripts || {} : {};
    const hasPython = fs4.existsSync(path4.join(rootDir, "pyproject.toml")) || // shipcheck-ignore: scanner sync-io
    fs4.existsSync(path4.join(rootDir, "requirements.txt"));
    const hasGo = fs4.existsSync(path4.join(rootDir, "go.mod"));
    const hasRust = fs4.existsSync(path4.join(rootDir, "Cargo.toml"));
    let typecheckCmd = null;
    if (pkgScripts.lint) {
      typecheckCmd = { bin: "npm", args: ["run", "lint"], label: "npm run lint", locator: "package.json#scripts.lint" };
    } else if (pkgScripts.typecheck) {
      typecheckCmd = { bin: "npm", args: ["run", "typecheck"], label: "npm run typecheck", locator: "package.json#scripts.typecheck" };
    } else if (fs4.existsSync(path4.join(rootDir, "tsconfig.json"))) {
      typecheckCmd = { bin: "npx", args: ["tsc", "--noEmit"], label: "npx tsc --noEmit", locator: "tsconfig.json" };
    } else if (hasGo && commandExists("go")) {
      typecheckCmd = { bin: "go", args: ["vet", "./..."], label: "go vet ./...", locator: "go.mod" };
    } else if (hasRust && commandExists("cargo")) {
      typecheckCmd = { bin: "cargo", args: ["check"], label: "cargo check", locator: "Cargo.toml" };
    } else if (hasPython && commandExists("ruff")) {
      typecheckCmd = { bin: "ruff", args: ["check", "."], label: "ruff check .", locator: "pyproject.toml" };
    }
    if (typecheckCmd) {
      try {
        execFileSync(typecheckCmd.bin, typecheckCmd.args, {
          cwd: rootDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"]
        });
        evidence.push({
          id: "ev_native_typecheck",
          kind: "tool",
          source: typecheckCmd.label,
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: typecheckCmd.locator,
          excerpt: `${typecheckCmd.label} exited with code 0.`,
          confidence: "high"
        });
        checks.push({
          id: "dev/typecheck",
          title: "Project TypeScript / static check",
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
          source: typecheckCmd.label,
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: typecheckCmd.locator,
          excerpt: errOut,
          confidence: "high"
        });
        rawFindings.push({
          id: "f_dev_typecheck",
          ruleId: "dev/typecheck-failed",
          domain: "development",
          title: `Project check failed (${typecheckCmd.label})`,
          description: errOut,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: ["ev_native_typecheck_err"],
          remediation: `Resolve errors reported by ${typecheckCmd.label}.`,
          verificationCriteria: [`${typecheckCmd.label} exits with code 0.`]
        });
        checks.push({
          id: "dev/typecheck",
          title: "Project TypeScript / static check",
          domain: "development",
          required: true,
          status: "failed",
          evidenceIds: ["ev_native_typecheck_err"]
        });
      }
    } else {
      checks.push({
        id: "dev/typecheck",
        title: "Project TypeScript / static check",
        domain: "development",
        required: false,
        status: "not_applicable",
        evidenceIds: ["ev_static_scan"]
      });
    }
    let testCmd = null;
    if (pkgScripts.test) {
      testCmd = { bin: "npm", args: ["test"], label: "npm test", locator: "package.json#scripts.test" };
    } else if (hasGo && commandExists("go")) {
      testCmd = { bin: "go", args: ["test", "./..."], label: "go test ./...", locator: "go.mod" };
    } else if (hasRust && commandExists("cargo")) {
      testCmd = { bin: "cargo", args: ["test"], label: "cargo test", locator: "Cargo.toml" };
    } else if ((hasPython || fs4.existsSync(path4.join(rootDir, "pytest.ini"))) && // shipcheck-ignore: scanner sync-io
    commandExists("pytest")) {
      testCmd = { bin: "pytest", args: ["-q"], label: "pytest -q", locator: "pytest" };
    }
    if (testCmd) {
      try {
        execFileSync(testCmd.bin, testCmd.args, {
          cwd: rootDir,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "pipe"]
        });
        evidence.push({
          id: "ev_native_test",
          kind: "tool",
          source: testCmd.label,
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: testCmd.locator,
          excerpt: `${testCmd.label} passed with exit code 0.`,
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
          source: testCmd.label,
          capturedAt: (/* @__PURE__ */ new Date()).toISOString(),
          locator: testCmd.locator,
          excerpt: errOut,
          confidence: "high"
        });
        rawFindings.push({
          id: "f_dev_test",
          ruleId: "dev/tests-failed",
          domain: "development",
          title: `Automated test suite failed (${testCmd.label})`,
          description: errOut,
          severity: "critical",
          confidence: "high",
          blocker: true,
          evidenceIds: ["ev_native_test_err"],
          remediation: `Fix failing tests and re-run ${testCmd.label}.`,
          verificationCriteria: [`${testCmd.label} exits with code 0.`]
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
        reason: "No supported test runner or script found (npm test / pytest / go test / cargo test)."
      });
    }
  } else {
    limitations.push(
      "Native typecheck and test suite were not executed in static-only mode; pass --with-native to run them with permission."
    );
    checks.push(
      {
        id: "dev/typecheck",
        title: "Project TypeScript / static check",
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
  return path4.join(rootDir, ".shipcheck");
}
async function findFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net2.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}
async function waitForHttpReady(baseUrl, child, getLogs, timeoutMs = 25e3) {
  const deadline = Date.now() + timeoutMs;
  const probeUrls = [`${baseUrl}/api/health`, `${baseUrl}/`];
  let exitInfo = null;
  child.once("exit", (code, signal) => {
    exitInfo = `code=${code ?? "null"} signal=${signal ?? "none"}`;
  });
  while (Date.now() < deadline) {
    if (exitInfo) {
      throw new Error(`Local app exited before becoming ready (${exitInfo}). Output:
${getLogs()}`);
    }
    for (const url of probeUrls) {
      try {
        const controller = new AbortController();
        const t = setTimeout(() => controller.abort(), 1500);
        const res = await fetch(url, { method: "GET", signal: controller.signal });
        clearTimeout(t);
        if (res.status < 500) {
          return;
        }
      } catch {
      }
    }
    await new Promise((r) => setTimeout(r, 350));
  }
  throw new Error(`Timed out waiting for local app at ${baseUrl}. Recent output:
${getLogs()}`);
}
async function withBootedLocalApp(rootDir, customStartCmd, fn) {
  const port = await findFreePort();
  const baseUrl = `http://127.0.0.1:${port}`;
  let bin = "sh";
  let args = [];
  if (customStartCmd && customStartCmd.trim()) {
    bin = "sh";
    args = ["-c", customStartCmd.trim()];
  } else {
    const pkgPath = path4.join(rootDir, "package.json");
    if (!fs4.existsSync(pkgPath)) {
      throw new Error('Cannot auto-detect start command without package.json; pass --start "<cmd>".');
    }
    const pkg = JSON.parse(fs4.readFileSync(pkgPath, "utf8"));
    const scripts = pkg.scripts ?? {};
    const hasBuiltDist = fs4.existsSync(path4.join(rootDir, "dist", "index.html"));
    if (hasBuiltDist && scripts.start) {
      bin = "npm";
      args = ["start"];
    } else if (scripts.dev) {
      bin = "npm";
      const devScript = scripts.dev.trim();
      if (/^vite(?:\s|$)/i.test(devScript)) {
        args = ["run", "dev", "--", "--port", String(port), "--host", "127.0.0.1"];
      } else if (/^next\s+dev(?:\s|$)/i.test(devScript)) {
        args = ["run", "dev", "--", "-p", String(port), "-H", "127.0.0.1"];
      } else {
        args = ["run", "dev"];
      }
    } else if (scripts.start) {
      bin = "npm";
      args = ["start"];
    } else {
      throw new Error('No "dev" or "start" script found in package.json; pass --start "<cmd>".');
    }
  }
  const logLines = [];
  const appendLog = (chunk) => {
    const parts = chunk.toString("utf8").split("\n").filter(Boolean);
    for (const line of parts) {
      logLines.push(line);
      if (logLines.length > 25) logLines.shift();
    }
  };
  const child = spawn(bin, args, {
    cwd: rootDir,
    detached: true,
    env: {
      ...process.env,
      PORT: String(port),
      ALLOW_LOCAL_SCANS: "true",
      DISABLE_HMR: "true",
      ENABLE_DEMO_FIXTURE: process.env.ENABLE_DEMO_FIXTURE ?? "true"
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  child.stdout?.on("data", appendLog);
  child.stderr?.on("data", appendLog);
  try {
    await waitForHttpReady(baseUrl, child, () => logLines.join("\n"));
    return await fn(baseUrl);
  } finally {
    if (child.pid) {
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch {
        try {
          child.kill("SIGTERM");
        } catch {
        }
      }
      await new Promise((r) => setTimeout(r, 250));
      try {
        process.kill(-child.pid, "SIGKILL");
      } catch {
      }
    }
  }
}
function mergeDevAndWebsiteReports(devReport, webReport) {
  const checks = [...devReport.checks, ...webReport.checks];
  const findings = consolidateFindings([...devReport.findings, ...webReport.findings]);
  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_live_${crypto5.randomBytes(5).toString("hex")}`,
    targetFingerprint: `${devReport.targetFingerprint}|${webReport.targetFingerprint}`,
    domains: ["development", "website"],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict: evaluateAuditVerdict(checks, findings),
    checks,
    findings,
    evidence: [...devReport.evidence, ...webReport.evidence],
    limitations: Array.from(/* @__PURE__ */ new Set([...devReport.limitations, ...webReport.limitations])),
    assumptions: Array.from(/* @__PURE__ */ new Set([...devReport.assumptions, ...webReport.assumptions])),
    startedAt: devReport.startedAt,
    completedAt: (/* @__PURE__ */ new Date()).toISOString()
  };
}
function saveLocalAudit(rootDir, envelope) {
  const dir = getLocalStoreDir(rootDir);
  const auditsDir = path4.join(dir, "audits");
  fs4.mkdirSync(auditsDir, { recursive: true });
  fs4.writeFileSync(path4.join(dir, "last-report.json"), JSON.stringify(envelope, null, 2));
  fs4.writeFileSync(
    // shipcheck-ignore: scanner sync-io
    path4.join(auditsDir, `${envelope.report.id}.json`),
    JSON.stringify(envelope, null, 2)
  );
}
function loadLocalAudit(rootDir, auditId) {
  const dir = getLocalStoreDir(rootDir);
  const filePath = auditId ? path4.join(dir, "audits", `${path4.basename(auditId)}.json`) : path4.join(dir, "last-report.json");
  if (!fs4.existsSync(filePath)) return null;
  return JSON.parse(fs4.readFileSync(filePath, "utf8"));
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
function formatAuditReportFixPrompt(report, targetLabel) {
  const verdictLabel = formatVerdictLabel(report.verdict);
  if (report.findings.length === 0) {
    const unassessed = report.checks.filter((c) => c.status === "unassessed" || c.status === "error");
    if (unassessed.length > 0) {
      return [
        `Verify the following unassessed ShipCheck checks for "${targetLabel}" (Verdict: ${verdictLabel}):`,
        ...unassessed.map((c, idx) => `${idx + 1}. ${c.id}: ${c.reason || c.title || "Missing required verification evidence"}`)
      ].join("\n");
    }
    return `All ShipCheck checks passed for "${targetLabel}" (Verdict: ${verdictLabel}). No fixes required.`;
  }
  const evidenceMap = new Map(report.evidence.map((e) => [e.id, e]));
  const lines = [
    `Fix the following ${report.findings.length} ShipCheck finding(s) for "${targetLabel}" (Verdict: ${verdictLabel}):`,
    ""
  ];
  report.findings.forEach((f, idx) => {
    const firstEv = f.evidenceIds.map((id) => evidenceMap.get(id)).find(Boolean);
    const locator = firstEv?.locator ? ` | Location: ${firstEv.locator}` : "";
    lines.push(
      `${idx + 1}. [${f.severity.toUpperCase()}${f.blocker ? " \xB7 BLOCKER" : ""}] ${f.ruleId}${locator}`,
      `   Issue: ${f.title}`,
      `   Fix: ${f.remediation}`
    );
    if (f.verificationCriteria.length > 0) {
      lines.push(`   Verify: ${f.verificationCriteria[0]}`);
    }
    lines.push("");
  });
  return lines.join("\n").trimEnd();
}
var HOOK_START_MARKER = "# >>> lingonberry-check pre-push hook";
var HOOK_END_MARKER = "# <<< lingonberry-check pre-push hook";
function managePrePushHook(rootDir, action) {
  let hooksDir = "";
  try {
    const gitHooks = execFileSync("git", ["rev-parse", "--git-path", "hooks"], {
      cwd: rootDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"]
    }).trim();
    hooksDir = path4.isAbsolute(gitHooks) ? gitHooks : path4.resolve(rootDir, gitHooks);
  } catch {
    const fallbackGit = path4.join(rootDir, ".git");
    if (!fs4.existsSync(fallbackGit)) {
      return {
        ok: false,
        hookPath: path4.join(rootDir, ".git", "hooks", "pre-push"),
        message: `Not a git repository (${rootDir}). Run "git init" first.`,
        installed: false
      };
    }
    hooksDir = path4.join(fallbackGit, "hooks");
  }
  const hookPath = path4.join(hooksDir, "pre-push");
  const existing = fs4.existsSync(hookPath) ? fs4.readFileSync(hookPath, "utf8") : "";
  const hasMarker = existing.includes(HOOK_START_MARKER);
  if (action === "status") {
    return {
      ok: true,
      hookPath,
      installed: hasMarker,
      message: hasMarker ? `ShipCheck pre-push hook is installed at ${hookPath}` : `ShipCheck pre-push hook is not installed (${hookPath})`
    };
  }
  const stripManagedBlock = (raw) => {
    const escapedStart = HOOK_START_MARKER.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const escapedEnd = HOOK_END_MARKER.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = new RegExp(`\\n?${escapedStart}[\\s\\S]*?${escapedEnd}\\n?`, "g");
    return raw.replace(pattern, "\n").trim();
  };
  if (action === "uninstall") {
    if (!hasMarker) {
      return {
        ok: true,
        hookPath,
        installed: false,
        message: "No ShipCheck pre-push hook found to remove."
      };
    }
    const cleaned = stripManagedBlock(existing);
    if (!cleaned || cleaned === "#!/bin/sh" || cleaned === "#!/usr/bin/env sh") {
      fs4.rmSync(hookPath, { force: true });
    } else {
      fs4.writeFileSync(hookPath, `${cleaned}
`, { mode: 493 });
    }
    return {
      ok: true,
      hookPath,
      installed: false,
      message: `Removed ShipCheck pre-push hook from ${hookPath}`
    };
  }
  const managedBlock = [
    HOOK_START_MARKER,
    "(",
    'echo "[lingonberry-check] Running pre-push secret & safety check..."',
    'if [ -x "./node_modules/.bin/lingonberry-check" ]; then',
    "  ./node_modules/.bin/lingonberry-check . --fail-on critical --no-save",
    'elif [ -f "./packages/shipcheck-cli/dist/shipcheck.mjs" ]; then',
    "  node ./packages/shipcheck-cli/dist/shipcheck.mjs . --fail-on critical --no-save",
    'elif [ -f "./bin/shipcheck.mjs" ]; then',
    "  node ./bin/shipcheck.mjs . --fail-on critical --no-save",
    "else",
    '  echo "[lingonberry-check] No local CLI found. Run "npm install -D lingonberry-check" before pushing." >&2',
    "  exit 2",
    "fi",
    ") || exit $?",
    HOOK_END_MARKER
  ].join("\n");
  fs4.mkdirSync(hooksDir, { recursive: true });
  const baseBody = existing ? stripManagedBlock(existing) : "";
  const nextContent = baseBody ? baseBody.replace(/^(#![^\n]*\n)?/, (shebang) => `${shebang}${managedBlock}
`) : `#!/usr/bin/env sh
set -e

${managedBlock}
`;
  fs4.writeFileSync(hookPath, nextContent, { mode: 493 });
  try {
    fs4.chmodSync(hookPath, 493);
  } catch {
  }
  return {
    ok: true,
    hookPath,
    installed: true,
    message: `Installed ShipCheck pre-push hook at ${hookPath}`
  };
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
  const signalHighlights = report.evidence.filter(
    (ev) => ev.id === "ev_biz_market_30d" || ev.source.startsWith("market-") || ev.source === "shipcheck-competitor-probe" || ev.source === "shipcheck-offer-inspector"
  );
  if (signalHighlights.length > 0) {
    console.log("\nSignals & Evidence:");
    for (const ev of signalHighlights.slice(0, 8)) {
      const label = ev.source.replace(/^market-/, "").replace(/^shipcheck-/, "");
      const loc = ev.locator && /^https?:\/\//i.test(ev.locator) ? ` (${ev.locator})` : "";
      console.log(`  [${label}] ${ev.excerpt || ev.locator || ev.id}${loc}`);
    }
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
  if (format === "prompt") {
    console.log(formatAuditReportFixPrompt(report, targetLabel));
  } else if (format === "json") {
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
function parseHeaderFlags(values) {
  if (values.length === 0) return void 0;
  const raw = {};
  for (const item of values) {
    const idx = item.indexOf(":");
    if (idx > 0) {
      const key = item.slice(0, idx).trim();
      const val = item.slice(idx + 1).trim();
      if (key && val) raw[key] = val;
    }
  }
  return sanitizeAuthHeaders(raw);
}
function extractPositionalArgs(argv) {
  const valueFlags = /* @__PURE__ */ new Set([
    "--format",
    "--fail-on",
    "--against",
    "--policy",
    "--ingest",
    "--max-pages",
    "--auth-header",
    "--competitor",
    "--segment",
    "--stage",
    "--idea",
    "--days",
    "--dev",
    "--web",
    "--biz",
    "--auto",
    "--not-applicable",
    "--start",
    "--url",
    "--mcp-token"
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
function applyCliGate(report, score, {
  failOn,
  minScore,
  baselinePath,
  writeBaseline
}) {
  const hasBlocker = report.findings.some((f) => f.blocker);
  if (hasBlocker) {
    return 1;
  }
  if (minScore >= 0 && score < minScore) {
    return 1;
  }
  const hasCritical = report.findings.some((f) => f.severity === "critical");
  const hasWarning = report.findings.some((f) => f.severity === "medium" || f.severity === "high");
  if (failOn === "critical" && hasCritical) {
    return 1;
  }
  if (failOn === "warning" && (hasCritical || hasWarning)) {
    return 1;
  }
  return null;
}
function printHelp() {
  console.log(`ShipCheck CLI \u2014 Evidence-First Verification Gate (Schema v${AUDIT_SCHEMA_VERSION})

Quick Start:
  npx lingonberry-check .                   Static repo audit (safe; never runs repo scripts)
  npx lingonberry-check idea "your topic"   Live 30d+12m demand + competitor pricing probe
  npx lingonberry-check . --with-native                         Full repo audit + native typecheck/test suite
  npx lingonberry-check . --live                                Static repo audit + boot app & run live Playwright audit
  npx lingonberry-check https://your-app.com                  Live website, video/audio & Web Vitals runtime audit
  npx lingonberry-check . --fix-prompt                          Copy-ready fix prompt for Claude Code / Cursor / Codex
  npx lingonberry-check hook install                          Install 2s pre-push git secret/safety hook
  npx lingonberry-check eval                                  Run 16-case ground-truth verification eval suite

Commands:
  lingonberry-check scan [dir] [--with-native] [--live] [--start "<cmd>"] [--url <url>] [--ingest <sarif>] [--fix-prompt] [--format terminal|json|markdown|sarif|prompt]
  lingonberry-check idea "<topic>" [--days 30] [--competitor <url>] [--segment smb|mid_market|enterprise] [--fix-prompt]
  lingonberry-check hook <install|uninstall|status>
  lingonberry-check verify --against <git-ref> [--with-native] [--fix-prompt] [--format terminal|json|markdown|prompt]
  lingonberry-check audit website <url> [--allow-local] [--max-pages <n>] [--auth-header "Key: Value"] [--no-media] [--fix-prompt]
  lingonberry-check audit business [<offer.md|offer.json|url>] [--idea "<query>"] [--days <n>] [--competitor <url>] [--segment smb|mid_market|enterprise] [--stage launched|prelaunch|idea] [--allow-local]
  lingonberry-check audit automation <workflow.json|mcp-url|dir> [--execute-drills] [--mcp-token <token>] [--allow-local]
  lingonberry-check audit launch <target> [--live] [--start "<cmd>"] [--dev <dir|report.json>] [--web <url|report.json>] [--biz <offer|report.json>] [--auto <workflow|report.json>] [--not-applicable <domain>]
  lingonberry-check eval [--format terminal|json]
  lingonberry-check ingest <sarif-file> [--fix-prompt] [--format terminal|json|markdown|prompt]
  lingonberry-check gate [--policy release|standard|strict] [audit-id]
  lingonberry-check report [--fix-prompt] [--format terminal|json|markdown|sarif|prompt] [audit-id]
  lingonberry-check recheck [audit-id] [--with-native] [--execute-drills] [--fix-prompt] [--format terminal|json|markdown|prompt]

Global options:
  --config <file>          JSON config file overriding CLI flags (minScore, failOn, baselinePath, writeBaseline)
  --min-score <n>          Fail (exit 1) when report score is below n
  --baseline <file>        Compare against a saved baseline JSON; fail if score regressed below it
  --write-baseline         Persist current score/findings to .shipcheck/baseline.json after the scan
  --fail-on <none|critical|warning>  Fail on blockers/critical (critical) or also medium/high (warning)

Exit codes:
  0  Policy passed (READY or allowed NEEDS WORK)
  1  Blocked (confirmed blocker or failed mandatory check)
  2  Usage error or invalid target
  3  Execution error
  4  Insufficient evidence (UNVERIFIED or stale fingerprint)
`);
}
function loadJsonReportOrNull(filePath) {
  const parsed = JSON.parse(fs4.readFileSync(filePath, "utf8"));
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
  const fixPromptMode = argv.includes("--fix-prompt");
  const rawFormat = fixPromptMode ? "prompt" : extractFlagValue(argv, "--format") || "terminal";
  const format = rawFormat;
  if (!["terminal", "json", "markdown", "sarif", "prompt"].includes(format)) {
    console.error(`Unsupported format: ${format}`);
    return 2;
  }
  const failOn = extractFlagValue(argv, "--fail-on") || "none";
  const minScoreRaw = extractFlagValue(argv, "--min-score");
  const minScore = minScoreRaw === void 0 ? -1 : Number(minScoreRaw);
  const configPath = extractFlagValue(argv, "--config");
  const baselinePath = extractFlagValue(argv, "--baseline");
  const writeBaseline = argv.includes("--write-baseline");
  const runNative = argv.includes("--with-native");
  const liveMode = argv.includes("--live") || Boolean(extractFlagValue(argv, "--start"));
  const startCmd = extractFlagValue(argv, "--start");
  const targetUrlFlag = extractFlagValue(argv, "--url");
  const mcpToken = extractFlagValue(argv, "--mcp-token") || process.env.SHIPCHECK_MCP_TOKEN;
  const executeDrills = argv.includes("--execute-drills");
  const allowLocalScans = argv.includes("--allow-local") || process.env.ALLOW_LOCAL_SCANS === "true";
  const probeMedia = !argv.includes("--no-media");
  const authHeaders = parseHeaderFlags(extractAllFlagValues(argv, "--auth-header"));
  const saveEnabled = !argv.includes("--no-save");
  const ingestFiles = extractAllFlagValues(argv, "--ingest");
  const positionals = extractPositionalArgs(argv);
  let configOverrides = {};
  if (configPath) {
    try {
      const cfg = JSON.parse(fs4.readFileSync(path4.resolve(process.cwd(), configPath), "utf8"));
      if (typeof cfg.minScore === "number") configOverrides.minScore = cfg.minScore;
      if (cfg.failOn && ["none", "critical", "warning"].includes(cfg.failOn)) {
        configOverrides.failOn = cfg.failOn;
      }
      if (typeof cfg.baselinePath === "string") configOverrides.baselinePath = cfg.baselinePath;
      if (cfg.writeBaseline === true) configOverrides.writeBaseline = true;
    } catch {
      console.error(`Failed to read config file: ${configPath}`);
      return 2;
    }
  }
  const effectiveMinScore = configOverrides.minScore ?? minScore;
  const effectiveFailOn = configOverrides.failOn ?? failOn;
  const effectiveBaselinePath = configOverrides.baselinePath ?? baselinePath;
  const effectiveWriteBaseline = configOverrides.writeBaseline ?? writeBaseline;
  const knownSubcommands = /* @__PURE__ */ new Set([
    "scan",
    "verify",
    "audit",
    "idea",
    "hook",
    "eval",
    "ingest",
    "gate",
    "report",
    "recheck"
  ]);
  const firstPos = positionals[0];
  let subcommand = "scan";
  let args = positionals;
  let forcedIdeaTopic;
  if (firstPos && (firstPos.startsWith("http://") || firstPos.startsWith("https://"))) {
    subcommand = "audit";
    args = ["website", firstPos, ...positionals.slice(1)];
  } else if (firstPos && (firstPos.endsWith(".sarif") || firstPos.endsWith(".sarif.json"))) {
    subcommand = "ingest";
    args = positionals;
  } else if (firstPos === "idea") {
    const ideaTopic = extractFlagValue(argv, "--idea") || positionals.slice(1).join(" ").trim();
    if (!ideaTopic) {
      console.error('Usage: lingonberry-check idea "<topic>" [--days 30] [--competitor <url>] [--fix-prompt]');
      return 2;
    }
    subcommand = "audit";
    args = ["business", ideaTopic];
    forcedIdeaTopic = ideaTopic;
  } else if (firstPos && knownSubcommands.has(firstPos)) {
    subcommand = firstPos;
    args = positionals.slice(1);
  }
  if (subcommand === "hook") {
    const action = args[0] || "status";
    if (!["install", "uninstall", "status"].includes(action)) {
      console.error("Usage: lingonberry-check hook <install|uninstall|status>");
      return 2;
    }
    const res = managePrePushHook(process.cwd(), action);
    if (!res.ok) {
      console.error(res.message);
      return 2;
    }
    console.log(res.message);
    return 0;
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
    const targetDir = path4.resolve(process.cwd(), args[0] || ".");
    if (!fs4.existsSync(targetDir)) {
      console.error(`Target directory does not exist: ${targetDir}`);
      return 2;
    }
    const againstRef = extractFlagValue(argv, "--against");
    if (subcommand === "verify" && !againstRef) {
      console.error("Usage: lingonberry-check verify --against <git-ref>");
      return 2;
    }
    const staticResult = scanCodebaseDirectory(targetDir);
    const { report: devReport, legacy } = buildDevelopmentAuditReport(targetDir, staticResult, {
      ingestFiles,
      runNative,
      againstRef
    });
    let report = devReport;
    const maxPages = Number(extractFlagValue(argv, "--max-pages")) || 3;
    if (liveMode || targetUrlFlag) {
      try {
        const runLiveCheck = async (urlToAudit, allowLocal) => {
          const webStart = (/* @__PURE__ */ new Date()).toISOString();
          const webOut = await runDualModeAudit(urlToAudit, {
            allowLocalScans: allowLocal,
            maxPages,
            authHeaders,
            probeMedia
          });
          return buildWebsiteAuditReport({
            id: `audit_web_${crypto5.randomBytes(5).toString("hex")}`,
            targetUrl: urlToAudit,
            scanMode: webOut.scanMode,
            issues: webOut.issues,
            summary: webOut.summary,
            pagesScanned: webOut.pagesScanned,
            maxPages,
            startedAt: webStart,
            completedAt: (/* @__PURE__ */ new Date()).toISOString()
          });
        };
        const webReport = targetUrlFlag ? await runLiveCheck(targetUrlFlag, allowLocalScans || /^https?:\/\/(?:127\.0\.0\.1|localhost)/i.test(targetUrlFlag)) : await withBootedLocalApp(targetDir, startCmd, (liveUrl) => runLiveCheck(liveUrl, true));
        report = mergeDevAndWebsiteReports(devReport, webReport);
      } catch (err) {
        console.error(err instanceof Error ? err.message : "Live runtime verification failed.");
        return 3;
      }
    }
    if (saveEnabled) {
      saveLocalAudit(targetDir, {
        command: "scan",
        target: targetDir,
        targetDir,
        meta: {
          liveMode,
          startCmd,
          liveUrl: targetUrlFlag,
          maxPages,
          probeMedia,
          allowLocalScans
        },
        report
      });
    }
    const legacyScore = legacy.score;
    if (writeBaseline) {
      try {
        const baseline = {
          score: legacyScore,
          verdict: report.verdict,
          findingCount: report.findings.length,
          blockerCount: report.findings.filter((f) => f.blocker).length,
          targetFingerprint: report.targetFingerprint,
          updatedAt: (/* @__PURE__ */ new Date()).toISOString()
        };
        const baselineDir = path4.join(targetDir, ".shipcheck");
        fs4.mkdirSync(baselineDir, { recursive: true });
        fs4.writeFileSync(path4.join(baselineDir, "baseline.json"), JSON.stringify(baseline, null, 2));
      } catch {
      }
    }
    if (baselinePath) {
      try {
        const baselineRaw = fs4.readFileSync(path4.resolve(process.cwd(), baselinePath), "utf8");
        const baseline = JSON.parse(baselineRaw);
        if (typeof baseline.score === "number" && legacyScore < baseline.score) {
          console.error(
            `Baseline regression: score ${legacyScore} is below baseline ${baseline.score} (${baselinePath}).`
          );
          return 1;
        }
      } catch {
      }
    }
    outputAuditReport(report, path4.basename(targetDir), format, legacy, targetDir);
    const gateResult = applyCliGate(report, legacyScore, {
      failOn: effectiveFailOn,
      minScore: effectiveMinScore,
      baselinePath: effectiveBaselinePath,
      writeBaseline: effectiveWriteBaseline
    });
    if (gateResult !== null) return gateResult;
    if (report.checks.some((c) => c.id === "dev/scan-coverage" && c.status !== "passed")) return 4;
    return exitCodeForVerdict(report.verdict, { findings: report.findings });
  }
  if (subcommand === "audit") {
    const domain = args[0];
    const ideaFlag = forcedIdeaTopic || extractFlagValue(argv, "--idea");
    const daysFlag = extractFlagValue(argv, "--days");
    const target = args[1] || (domain === "business" && ideaFlag ? ideaFlag : void 0);
    if (!domain || !target) {
      console.error("Usage: lingonberry-check audit <website|development|business|automation|launch> <target>");
      return 2;
    }
    if (domain === "development") {
      const targetDir = path4.resolve(process.cwd(), target);
      if (!fs4.existsSync(targetDir)) {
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
      outputAuditReport(report, path4.basename(targetDir), format, legacy, targetDir);
      return exitCodeForVerdict(report.verdict, { findings: report.findings });
    }
    if (domain === "business") {
      try {
        const competitorFlags = extractAllFlagValues(argv, "--competitor");
        const segmentFlag = extractFlagValue(argv, "--segment");
        const stageFlag = forcedIdeaTopic ? "idea" : extractFlagValue(argv, "--stage");
        const parsedDays = daysFlag ? Number(daysFlag) : void 0;
        const lookbackDays = parsedDays && Number.isFinite(parsedDays) ? parsedDays : void 0;
        let bizInput;
        if (/^https?:\/\//i.test(target)) {
          bizInput = {
            targetLabel: target,
            offerUrl: target
          };
        } else {
          const resolved = path4.resolve(process.cwd(), target);
          if (fs4.existsSync(resolved) && fs4.statSync(resolved).isFile()) {
            bizInput = parseBusinessOfferContent(fs4.readFileSync(resolved, "utf8"), path4.basename(resolved));
          } else if (stageFlag === "idea" || Boolean(ideaFlag)) {
            bizInput = {
              targetLabel: ideaFlag || target,
              ideaQuery: ideaFlag || target,
              stage: "idea"
            };
          } else {
            console.error(`Business offer file not found: ${resolved}`);
            return 2;
          }
        }
        const mergedCompetitors = competitorFlags.length > 0 ? [...bizInput.competitorUrls ?? [], ...competitorFlags] : bizInput.competitorUrls;
        const effectiveStage = stageFlag || bizInput.stage || (ideaFlag ? "idea" : void 0);
        const effectiveIdeaQuery = ideaFlag || bizInput.ideaQuery;
        const report = await runBusinessAudit({
          ...bizInput,
          ...effectiveIdeaQuery ? { ideaQuery: effectiveIdeaQuery } : {},
          ...lookbackDays || bizInput.lookbackDays ? { lookbackDays: lookbackDays ?? bizInput.lookbackDays } : {},
          stage: effectiveStage,
          segment: segmentFlag || bizInput.segment,
          competitorUrls: mergedCompetitors,
          allowLocalScans,
          authHeaders
        });
        if (saveEnabled) {
          saveLocalAudit(process.cwd(), {
            command: "audit-business",
            target,
            meta: {
              stage: effectiveStage,
              ideaQuery: effectiveIdeaQuery,
              lookbackDays: lookbackDays ?? bizInput.lookbackDays,
              segment: segmentFlag || bizInput.segment,
              competitorUrls: mergedCompetitors,
              allowLocalScans
            },
            report
          });
        }
        outputAuditReport(report, target, format);
        const domainGateResult = applyCliGate(report, -1, {
          failOn: effectiveFailOn,
          minScore: effectiveMinScore,
          baselinePath: effectiveBaselinePath,
          writeBaseline: effectiveWriteBaseline
        });
        if (domainGateResult !== null) return domainGateResult;
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : "Business audit execution failed.");
        return 3;
      }
    }
    if (domain === "automation") {
      try {
        let report;
        let displayLabel = target;
        let storedTarget = target;
        if (/^https?:\/\//i.test(target)) {
          report = await auditMcpEndpoint(target, {
            targetLabel: target,
            allowLocalScans,
            bearerToken: mcpToken,
            authHeaders
          });
        } else {
          const resolved = path4.resolve(process.cwd(), target);
          if (!fs4.existsSync(resolved)) {
            console.error(`Automation target not found: ${resolved}`);
            return 2;
          }
          storedTarget = resolved;
          if (fs4.statSync(resolved).isDirectory()) {
            displayLabel = path4.basename(resolved);
            report = await auditAgentCodebase(resolved, {
              allowLocalScans,
              mcpToken
            });
          } else {
            const parsed = JSON.parse(fs4.readFileSync(resolved, "utf8"));
            if ("mcpServers" in parsed && parsed.mcpServers && typeof parsed.mcpServers === "object") {
              const httpEntries = Object.entries(parsed.mcpServers).filter(
                ([, cfg]) => cfg?.url && /^https?:\/\//i.test(cfg.url)
              );
              if (httpEntries.length > 0 && httpEntries[0][1].url) {
                displayLabel = `${httpEntries[0][0]} (${path4.basename(resolved)})`;
                report = await auditMcpEndpoint(httpEntries[0][1].url, {
                  targetLabel: httpEntries[0][0],
                  allowLocalScans,
                  bearerToken: mcpToken,
                  authHeaders
                });
              } else {
                report = await auditAgentCodebase(path4.dirname(resolved), {
                  allowLocalScans,
                  mcpToken
                });
              }
            } else {
              const workflow = parsed;
              displayLabel = workflow.name || path4.basename(resolved);
              report = await runAutomationAudit({
                targetLabel: displayLabel,
                workflow,
                executeDrills,
                allowLocalScans
              });
            }
          }
        }
        if (saveEnabled) {
          saveLocalAudit(process.cwd(), {
            command: "audit-automation",
            target: storedTarget,
            meta: { executeDrills, allowLocalScans, mcpToken },
            report
          });
        }
        outputAuditReport(report, displayLabel, format);
        return exitCodeForVerdict(report.verdict, { findings: report.findings });
      } catch (err) {
        console.error(err instanceof Error ? err.message : "Automation audit execution failed.");
        return 3;
      }
    }
    if (domain === "launch") {
      try {
        const domainReports = [];
        const devArg = extractFlagValue(argv, "--dev") ?? (!/^https?:\/\//i.test(target) && fs4.existsSync(path4.resolve(process.cwd(), target)) && fs4.statSync(path4.resolve(process.cwd(), target)).isDirectory() ? target : void 0);
        const webArg = extractFlagValue(argv, "--web") ?? (/^https?:\/\//i.test(target) ? target : void 0);
        const bizArg = extractFlagValue(argv, "--biz");
        const autoArg = extractFlagValue(argv, "--auto");
        const notApplicable = extractAllFlagValues(argv, "--not-applicable").flatMap((v) => v.split(",")).map((s) => s.trim()).filter(
          (s) => ["development", "website", "business", "automation"].includes(s)
        );
        const maxPages2 = Number(extractFlagValue(argv, "--max-pages")) || 3;
        if (devArg) {
          const resolvedDev = path4.resolve(process.cwd(), devArg);
          if (fs4.statSync(resolvedDev).isFile()) {
            const loaded = loadJsonReportOrNull(resolvedDev);
            if (loaded) domainReports.push(loaded);
          } else {
            const staticRes = scanCodebaseDirectory(resolvedDev);
            domainReports.push(
              buildDevelopmentAuditReport(resolvedDev, staticRes, { ingestFiles, runNative }).report
            );
          }
        }
        if (!webArg && (liveMode || startCmd) && devArg && fs4.existsSync(path4.resolve(process.cwd(), devArg)) && fs4.statSync(path4.resolve(process.cwd(), devArg)).isDirectory()) {
          const resolvedDevDir = path4.resolve(process.cwd(), devArg);
          await withBootedLocalApp(resolvedDevDir, startCmd, async (liveUrl) => {
            const webStart = (/* @__PURE__ */ new Date()).toISOString();
            const webOut = await runDualModeAudit(liveUrl, {
              allowLocalScans: true,
              maxPages: maxPages2,
              authHeaders,
              probeMedia
            });
            domainReports.push(
              buildWebsiteAuditReport({
                id: `audit_web_${crypto5.randomBytes(5).toString("hex")}`,
                targetUrl: liveUrl,
                scanMode: webOut.scanMode,
                issues: webOut.issues,
                summary: webOut.summary,
                pagesScanned: webOut.pagesScanned,
                maxPages: maxPages2,
                startedAt: webStart,
                completedAt: (/* @__PURE__ */ new Date()).toISOString()
              })
            );
          });
        }
        if (webArg) {
          if (/^https?:\/\//i.test(webArg)) {
            const webStart = (/* @__PURE__ */ new Date()).toISOString();
            const webOut = await runDualModeAudit(webArg, {
              allowLocalScans,
              maxPages: maxPages2,
              authHeaders,
              probeMedia
            });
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
            const loaded = loadJsonReportOrNull(path4.resolve(process.cwd(), webArg));
            if (loaded) domainReports.push(loaded);
          }
        }
        if (bizArg) {
          if (/^https?:\/\//i.test(bizArg)) {
            domainReports.push(
              await runBusinessAudit({ targetLabel: bizArg, offerUrl: bizArg, allowLocalScans, authHeaders })
            );
          } else {
            const resolvedBiz = path4.resolve(process.cwd(), bizArg);
            const rawBiz = fs4.readFileSync(resolvedBiz, "utf8");
            const loaded = resolvedBiz.endsWith(".json") ? loadJsonReportOrNull(resolvedBiz) : null;
            if (loaded) {
              domainReports.push(loaded);
            } else {
              domainReports.push(
                await runBusinessAudit({
                  ...parseBusinessOfferContent(rawBiz, path4.basename(resolvedBiz)),
                  allowLocalScans,
                  authHeaders
                })
              );
            }
          }
        }
        if (autoArg) {
          if (/^https?:\/\//i.test(autoArg)) {
            domainReports.push(
              await auditMcpEndpoint(autoArg, {
                targetLabel: autoArg,
                allowLocalScans,
                bearerToken: mcpToken,
                authHeaders
              })
            );
          } else {
            const resolvedAuto = path4.resolve(process.cwd(), autoArg);
            if (fs4.statSync(resolvedAuto).isDirectory()) {
              domainReports.push(
                await auditAgentCodebase(resolvedAuto, { allowLocalScans, mcpToken })
              );
            } else {
              const loaded = loadJsonReportOrNull(resolvedAuto);
              if (loaded) {
                domainReports.push(loaded);
              } else {
                const workflow = JSON.parse(fs4.readFileSync(resolvedAuto, "utf8"));
                domainReports.push(
                  await runAutomationAudit({
                    targetLabel: workflow.name || path4.basename(resolvedAuto),
                    workflow,
                    executeDrills,
                    allowLocalScans
                  })
                );
              }
            }
          }
        }
        const report = composeCompleteLaunchAudit({
          targetLabel: target,
          domainReports,
          notApplicableDomains: notApplicable
        });
        if (saveEnabled) {
          saveLocalAudit(process.cwd(), {
            command: "audit-launch",
            target,
            meta: {
              devArg,
              webArg,
              bizArg,
              autoArg,
              notApplicable,
              maxPages: maxPages2,
              probeMedia,
              executeDrills,
              allowLocalScans,
              liveMode,
              startCmd
            },
            report
          });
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
        maxPages,
        authHeaders,
        probeMedia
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
          meta: { maxPages, probeMedia, allowLocalScans },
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
      console.error("Usage: lingonberry-check ingest <path-to-sarif.json>");
      return 2;
    }
    const resolved = path4.resolve(process.cwd(), sarifFile);
    if (!fs4.existsSync(resolved)) {
      console.error(`SARIF file not found: ${resolved}`);
      return 2;
    }
    const startedAt = (/* @__PURE__ */ new Date()).toISOString();
    const parsed = parseSarifToAuditData(JSON.parse(fs4.readFileSync(resolved, "utf8")), {
      // shipcheck-ignore: scanner sync-io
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
    outputAuditReport(report, path4.basename(resolved), format);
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
      console.error('No saved audit report found. Run "lingonberry-check scan ." or "lingonberry-check audit website <url>" first.');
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
    const extraFlags = argv.filter((a) => a.startsWith("-"));
    if (stored.command === "scan" && stored.targetDir) {
      const recheckArgv = ["scan", stored.targetDir];
      if (stored.meta?.liveMode) recheckArgv.push("--live");
      if (stored.meta?.startCmd) recheckArgv.push("--start", stored.meta.startCmd);
      if (stored.meta?.liveUrl) recheckArgv.push("--url", stored.meta.liveUrl);
      if (stored.meta?.maxPages) recheckArgv.push("--max-pages", String(stored.meta.maxPages));
      if (stored.meta?.probeMedia === false) recheckArgv.push("--no-media");
      if (stored.meta?.allowLocalScans) recheckArgv.push("--allow-local");
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === "audit-website") {
      const recheckArgv = ["audit", "website", stored.target];
      if (stored.meta?.maxPages) recheckArgv.push("--max-pages", String(stored.meta.maxPages));
      if (stored.meta?.allowLocalScans) recheckArgv.push("--allow-local");
      if (stored.meta?.probeMedia === false) recheckArgv.push("--no-media");
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === "audit-business") {
      const recheckArgv = ["audit", "business", stored.target];
      if (stored.meta?.segment) recheckArgv.push("--segment", stored.meta.segment);
      if (stored.meta?.stage) recheckArgv.push("--stage", stored.meta.stage);
      if (stored.meta?.ideaQuery) recheckArgv.push("--idea", stored.meta.ideaQuery);
      if (stored.meta?.lookbackDays) recheckArgv.push("--days", String(stored.meta.lookbackDays));
      if (stored.meta?.allowLocalScans) recheckArgv.push("--allow-local");
      for (const comp of stored.meta?.competitorUrls ?? []) {
        recheckArgv.push("--competitor", comp);
      }
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === "audit-automation") {
      const recheckArgv = ["audit", "automation", stored.target];
      if (stored.meta?.executeDrills) recheckArgv.push("--execute-drills");
      if (stored.meta?.allowLocalScans) recheckArgv.push("--allow-local");
      if (stored.meta?.mcpToken) recheckArgv.push("--mcp-token", stored.meta.mcpToken);
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    if (stored.command === "audit-launch") {
      const recheckArgv = ["audit", "launch", stored.target];
      if (stored.meta?.devArg) recheckArgv.push("--dev", stored.meta.devArg);
      if (stored.meta?.webArg) recheckArgv.push("--web", stored.meta.webArg);
      if (stored.meta?.bizArg) recheckArgv.push("--biz", stored.meta.bizArg);
      if (stored.meta?.autoArg) recheckArgv.push("--auto", stored.meta.autoArg);
      if (stored.meta?.notApplicable?.length) {
        recheckArgv.push("--not-applicable", stored.meta.notApplicable.join(","));
      }
      if (stored.meta?.liveMode) recheckArgv.push("--live");
      if (stored.meta?.startCmd) recheckArgv.push("--start", stored.meta.startCmd);
      if (stored.meta?.maxPages) recheckArgv.push("--max-pages", String(stored.meta.maxPages));
      if (stored.meta?.probeMedia === false) recheckArgv.push("--no-media");
      if (stored.meta?.executeDrills) recheckArgv.push("--execute-drills");
      if (stored.meta?.allowLocalScans) recheckArgv.push("--allow-local");
      recheckArgv.push(...extraFlags);
      return runCli(recheckArgv);
    }
    console.error(`Cannot automatically recheck "${stored.command}" audit without source tool re-run.`);
    return 2;
  }
  printHelp();
  return 2;
}
var resolvedArgv1 = process.argv[1] ? (() => {
  try {
    return fs4.realpathSync(process.argv[1]);
  } catch {
    return path4.resolve(process.argv[1]);
  }
})() : "";
var isMain = process.env.VITEST !== "true" && (resolvedArgv1.endsWith("shipcheck-code.ts") || resolvedArgv1.endsWith("shipcheck.mjs") || path4.basename(resolvedArgv1) === "lingonberry-check");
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
  formatAuditReportFixPrompt,
  managePrePushHook,
  scanCodebaseDirectory,
  withBootedLocalApp
};
