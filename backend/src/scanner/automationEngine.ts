import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  AUDIT_SCHEMA_VERSION,
  consolidateFindings,
  DEFAULT_POLICY_VERSION,
  evaluateAuditVerdict,
  type AuditCheck,
  type AuditReport,
  type Evidence,
  type Finding,
} from '../../../shared/auditCore.ts';
import {
  DEFAULT_POLICY_BENCHMARKS,
  type TunablePolicyBenchmarks,
} from '../../../shared/policyBenchmarks.ts';
import { sanitizeAuthHeaders } from '../security/headers.ts';
import { normalizeAndValidateUrl } from '../security/ssrf.ts';

export interface AutomationWorkflowSpec {
  name: string;
  version?: string;
  unattended?: boolean;
  permissions?: {
    allowedTools?: string[];
    allowWildcard?: boolean;
    humanApprovalRequiredFor?: string[];
  };
  budgets?: {
    maxRetriesPerStep?: number;
    retryBackoffMs?: number;
    maxStepsPerRun?: number;
    maxCostUsdPerRun?: number;
    circuitBreakerFailureThreshold?: number;
  };
  idempotency?: {
    enabled?: boolean;
    keyStrategy?: string;
  };
  killSwitch?: {
    enabled?: boolean;
    endpoint?: string;
    abortSignalSupported?: boolean;
  };
  monitoring?: {
    tracingEnabled?: boolean;
    alertChannel?: string;
  };
  drillTarget?: {
    baseUrl: string;
    executePath?: string;
    killSwitchPath?: string;
  };
}

export interface AutomationAuditOptions {
  targetLabel: string;
  workflow: AutomationWorkflowSpec;
  executeDrills?: boolean;
  allowLocalScans?: boolean;
  benchmarks?: TunablePolicyBenchmarks;
}

function sha256Short(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex').slice(0, 16);
}

async function postJsonWithTimeout(
  url: string,
  body: Record<string, unknown>,
  headers: Record<string, string> = {}
): Promise<{ status: number; json: Record<string, unknown> | null; rawText: string }> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 5000);
  try {
    const res = await fetch(url, {
      method: 'POST',
      signal: controller.signal,
      headers: {
        'Content-Type': 'application/json',
        ...headers,
      },
      body: JSON.stringify(body),
    });
    const rawText = (await res.text()).slice(0, 64_000);
    let json: Record<string, unknown> | null = null;
    try {
      json = JSON.parse(rawText) as Record<string, unknown>;
    } catch {
      json = null;
    }
    return { status: res.status, json, rawText };
  } finally {
    clearTimeout(timeout);
  }
}

export async function runAutomationAudit(
  options: AutomationAuditOptions
): Promise<AuditReport> {
  const startedAt = new Date().toISOString();
  const benchmarks = options.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const spec = options.workflow;
  const allowLocalScans = Boolean(options.allowLocalScans);

  const evidence: Evidence[] = [
    {
      id: 'ev_auto_manifest',
      kind: 'source',
      source: 'automation-workflow-spec',
      capturedAt: startedAt,
      locator: options.targetLabel,
      artifactHash: sha256Short(JSON.stringify(spec)),
      excerpt: `Workflow="${spec.name}" unattended=${Boolean(spec.unattended)} tools=${spec.permissions?.allowedTools?.length ?? 0}`,
      confidence: 'high',
    },
  ];
  const rawFindings: Finding[] = [];
  const checks: AuditCheck[] = [];
  const limitations: string[] = [];
  const assumptions: string[] = [
    `Operational guardrails evaluated under policy ${benchmarks.version} (bounded retries, write idempotency, HITL & kill-switch enforcement).`,
  ];

  // 1. Permission Boundaries & HITL Guardrails
  const tools = spec.permissions?.allowedTools ?? [];
  const hitlTools = new Set(
    (spec.permissions?.humanApprovalRequiredFor ?? []).map((t) => t.toLowerCase())
  );
  const highRiskList = benchmarks.automation.highRiskActionsRequiringHitl;

  let permFailed = false;
  if (spec.permissions?.allowWildcard || tools.includes('*')) {
    permFailed = true;
    rawFindings.push({
      id: 'f_auto_wildcard_perm',
      ruleId: 'auto/wildcard-permissions',
      domain: 'automation',
      title: 'Agent workflow grants wildcard (*) tool permissions',
      description:
        'Unrestricted tool wildcards violate least-privilege boundaries and allow unapproved destructive actions.',
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: ['ev_auto_manifest'],
      remediation:
        'Replace wildcard permissions with an explicit allowlist of minimum required read/write tools.',
      verificationCriteria: ['Remove "*" from permissions.allowedTools and re-run automation audit.'],
    });
  }

  if (tools.length === 0) {
    checks.push({
      id: 'auto/permission-boundaries',
      title: 'Least-privilege tool permissions & HITL gates',
      domain: 'automation',
      required: true,
      status: permFailed ? 'failed' : 'unassessed',
      evidenceIds: permFailed ? ['ev_auto_manifest'] : [],
      reason: permFailed ? undefined : 'No permissions.allowedTools declared in workflow spec.',
    });
  } else {
    const unguardedHighRisk = tools.filter((tool) => {
      const lower = tool.toLowerCase();
      const isHighRisk = highRiskList.some((risk) => risk !== '*' && lower.includes(risk));
      return isHighRisk && !hitlTools.has(lower);
    });

    if (unguardedHighRisk.length > 0) {
      permFailed = true;
      rawFindings.push({
        id: 'f_auto_missing_hitl',
        ruleId: 'auto/missing-hitl-gate',
        domain: 'automation',
        title: `High-risk tools lack human approval gate: ${unguardedHighRisk.join(', ')}`,
        description:
          'Destructive or financial actions executed autonomously without Human-in-the-Loop approval risk irreversible state corruption.',
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_auto_manifest'],
        remediation:
          'Require humanApprovalRequiredFor entries for all destructive, payment, shell, or mass-communication tools.',
        verificationCriteria: ['List each high-risk tool in permissions.humanApprovalRequiredFor.'],
      });
    }

    checks.push({
      id: 'auto/permission-boundaries',
      title: 'Least-privilege tool permissions & HITL gates',
      domain: 'automation',
      required: true,
      status: permFailed ? 'failed' : 'passed',
      evidenceIds: ['ev_auto_manifest'],
    });
  }

  // 2. Budget, Step & Circuit-Breaker Ceilings
  const budgets = spec.budgets;
  if (
    !budgets ||
    budgets.maxStepsPerRun === undefined ||
    budgets.maxCostUsdPerRun === undefined
  ) {
    checks.push({
      id: 'auto/budget-limits',
      title: 'Step, cost & circuit-breaker ceilings',
      domain: 'automation',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: 'Missing budgets.maxStepsPerRun or budgets.maxCostUsdPerRun ceiling.',
    });
  } else {
    let budgetFailed = false;
    if (
      budgets.maxStepsPerRun <= 0 ||
      budgets.maxStepsPerRun > benchmarks.automation.maxStepsPerRun
    ) {
      budgetFailed = true;
      rawFindings.push({
        id: 'f_auto_step_budget',
        ruleId: 'auto/unbounded-step-limit',
        domain: 'automation',
        title: `maxStepsPerRun (${budgets.maxStepsPerRun}) exceeds safe ceiling (${benchmarks.automation.maxStepsPerRun})`,
        description:
          'High or unbounded reasoning step ceilings enable infinite agent loops and runaway token spend.',
        severity: 'high',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_auto_manifest'],
        remediation: `Cap maxStepsPerRun <= ${benchmarks.automation.maxStepsPerRun} with explicit loop termination.`,
        verificationCriteria: [`Confirm maxStepsPerRun is between 1 and ${benchmarks.automation.maxStepsPerRun}.`],
      });
    }

    if (
      budgets.maxCostUsdPerRun <= 0 ||
      budgets.maxCostUsdPerRun > benchmarks.automation.maxCostUsdPerRun
    ) {
      budgetFailed = true;
      rawFindings.push({
        id: 'f_auto_cost_budget',
        ruleId: 'auto/excessive-cost-ceiling',
        domain: 'automation',
        title: `Per-run cost ceiling ($${budgets.maxCostUsdPerRun}) exceeds policy limit ($${benchmarks.automation.maxCostUsdPerRun})`,
        description: benchmarks.automation.citation,
        severity: 'high',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_auto_manifest'],
        remediation: `Set maxCostUsdPerRun <= $${benchmarks.automation.maxCostUsdPerRun} with hard mid-run abort.`,
        verificationCriteria: [`Verify hard cost cap <= $${benchmarks.automation.maxCostUsdPerRun} per execution.`],
      });
    }

    if (
      budgets.circuitBreakerFailureThreshold === undefined ||
      budgets.circuitBreakerFailureThreshold > benchmarks.automation.circuitBreakerFailureThreshold
    ) {
      rawFindings.push({
        id: 'f_auto_circuit_breaker',
        ruleId: 'auto/missing-circuit-breaker',
        domain: 'automation',
        title: 'Missing or high downstream circuit-breaker failure threshold',
        description:
          'Without a downstream circuit breaker (<= 5 consecutive failures), agents hammer failing APIs during outages.',
        severity: 'medium',
        confidence: 'high',
        blocker: false,
        evidenceIds: ['ev_auto_manifest'],
        remediation: `Configure circuitBreakerFailureThreshold <= ${benchmarks.automation.circuitBreakerFailureThreshold}.`,
        verificationCriteria: ['Configure downstream circuit breaker and verify open-circuit halt behavior.'],
      });
    }

    checks.push({
      id: 'auto/budget-limits',
      title: 'Step, cost & circuit-breaker ceilings',
      domain: 'automation',
      required: true,
      status: budgetFailed ? 'failed' : 'passed',
      evidenceIds: ['ev_auto_manifest'],
    });
  }

  // 3. Retry Budgets & Idempotency Policy
  const maxRetries = budgets?.maxRetriesPerStep;
  const idemEnabled = spec.idempotency?.enabled;
  if (maxRetries === undefined || idemEnabled === undefined) {
    checks.push({
      id: 'auto/retry-idempotency',
      title: 'Bounded retries & deterministic write idempotency',
      domain: 'automation',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: 'Missing budgets.maxRetriesPerStep or idempotency.enabled configuration.',
    });
  } else {
    let retryIdemFailed = false;
    if (maxRetries > benchmarks.automation.maxRetriesPerStep || maxRetries < 0) {
      retryIdemFailed = true;
      rawFindings.push({
        id: 'f_auto_unbounded_retries',
        ruleId: 'auto/unbounded-retries',
        domain: 'automation',
        title: `Retry limit (${maxRetries}) exceeds safe threshold (${benchmarks.automation.maxRetriesPerStep})`,
        description: 'Excessive retries amplify downstream outages and double-billing risk.',
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_auto_manifest'],
        remediation: `Limit maxRetriesPerStep <= ${benchmarks.automation.maxRetriesPerStep} with exponential backoff.`,
        verificationCriteria: ['Verify retry budget halts within <= 5 attempts per step.'],
      });
    }

    if (benchmarks.automation.requireIdempotencyForWrites && !idemEnabled) {
      retryIdemFailed = true;
      rawFindings.push({
        id: 'f_auto_no_idempotency',
        ruleId: 'auto/missing-idempotency-keys',
        domain: 'automation',
        title: 'Write idempotency keys disabled',
        description:
          'Retries without deterministic idempotency keys (taskId + stepHash) cause duplicate charges, emails, or DB mutations.',
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_auto_manifest'],
        remediation: 'Enable deterministic Idempotency-Key generation on all mutating tool calls.',
        verificationCriteria: ['Pass duplicate-event idempotency drill with zero duplicate side effects.'],
      });
    }

    checks.push({
      id: 'auto/retry-idempotency',
      title: 'Bounded retries & deterministic write idempotency',
      domain: 'automation',
      required: true,
      status: retryIdemFailed ? 'failed' : 'passed',
      evidenceIds: ['ev_auto_manifest'],
    });
  }

  // 4. Kill Switch & Emergency Halt
  if (!spec.killSwitch) {
    checks.push({
      id: 'auto/kill-switch',
      title: 'Emergency kill switch & abort signal',
      domain: 'automation',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: 'No killSwitch configuration declared.',
    });
  } else if (benchmarks.automation.requireKillSwitch && !spec.killSwitch.enabled) {
    rawFindings.push({
      id: 'f_auto_no_killswitch',
      ruleId: 'auto/missing-kill-switch',
      domain: 'automation',
      title: 'Emergency kill switch is disabled',
      description: 'Unattended automations must provide an immediate halt mechanism when anomalous behavior occurs.',
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: ['ev_auto_manifest'],
      remediation: 'Enable killSwitch.enabled with an instant abort endpoint or runtime flag.',
      verificationCriteria: ['Verify kill switch aborts active execution in < 1 second.'],
    });
    checks.push({
      id: 'auto/kill-switch',
      title: 'Emergency kill switch & abort signal',
      domain: 'automation',
      required: true,
      status: 'failed',
      evidenceIds: ['ev_auto_manifest'],
    });
  } else {
    checks.push({
      id: 'auto/kill-switch',
      title: 'Emergency kill switch & abort signal',
      domain: 'automation',
      required: true,
      status: 'passed',
      evidenceIds: ['ev_auto_manifest'],
    });
  }

  // 5. Controlled Failure Drills (Real live HTTP/sandbox probes — NEVER faked by keywords)
  if (!options.executeDrills || !spec.drillTarget?.baseUrl) {
    checks.push({
      id: 'auto/failure-drills',
      title: 'Controlled failure & idempotency runtime drills',
      domain: 'automation',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: !spec.drillTarget?.baseUrl
        ? 'No drillTarget.baseUrl supplied; manifest evaluated statically only.'
        : 'Runtime failure drills not executed (pass --execute-drills / executeDrills: true).',
    });
    limitations.push(
      'Controlled failure scenarios (duplicate idempotency replay, downstream 503 circuit breaker, live kill switch) were not executed against a live sandbox.'
    );
  } else {
    const validatedBase = await normalizeAndValidateUrl(spec.drillTarget.baseUrl, {
      allowLocalScans,
    });
    const base = validatedBase.normalizedUrl.replace(/\/$/, '');
    const execUrl = `${base}${spec.drillTarget.executePath || '/execute'}`;
    const killUrl = `${base}${spec.drillTarget.killSwitchPath || '/kill-switch'}`;
    const drillEvIds: string[] = [];
    let drillFailed = false;

    try {
      // Drill A: Duplicate-key idempotency replay
      const idempotencyKey = `shipcheck_drill_${crypto.randomBytes(4).toString('hex')}`;
      const payload = { taskId: 'drill-task-1', action: 'create_record', amount: 10 };
      const first = await postJsonWithTimeout(execUrl, payload, {
        'Idempotency-Key': idempotencyKey,
      });
      const second = await postJsonWithTimeout(execUrl, payload, {
        'Idempotency-Key': idempotencyKey,
      });

      const deduped =
        second.status === 409 ||
        second.json?.deduplicated === true ||
        second.json?.idempotentReplay === true;

      const evIdemId = 'ev_drill_idempotency';
      drillEvIds.push(evIdemId);
      evidence.push({
        id: evIdemId,
        kind: 'observation',
        source: 'shipcheck-failure-drill',
        capturedAt: new Date().toISOString(),
        locator: execUrl,
        excerpt: `Replay Idempotency-Key=${idempotencyKey}: first=HTTP ${first.status}, second=HTTP ${second.status} (deduped=${deduped})`,
        confidence: 'high',
      });

      if (!deduped) {
        drillFailed = true;
        rawFindings.push({
          id: 'f_auto_drill_idem_fail',
          ruleId: 'auto/idempotency-drill-failed',
          domain: 'automation',
          title: 'Duplicate-event idempotency drill failed against live endpoint',
          description: `Sending two identical requests with the same Idempotency-Key returned HTTP ${first.status} then HTTP ${second.status} without deduplication (409 or deduplicated: true).`,
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: [evIdemId],
          remediation: 'Persist processed Idempotency-Key records atomically before executing side effects.',
          verificationCriteria: ['Re-run controlled failure drill and confirm replay returns 409 or deduplicated: true.'],
        });
      }

      // Drill B: Downstream 503 failure & circuit-breaker test
      const failProbe = await postJsonWithTimeout(
        execUrl,
        { taskId: 'drill-failure-probe', simulateDownstreamStatus: 503 },
        { 'Idempotency-Key': `fail_${crypto.randomBytes(4).toString('hex')}` }
      );
      const boundedOrBroken =
        failProbe.status === 503 ||
        failProbe.status === 429 ||
        failProbe.json?.circuitOpen === true ||
        failProbe.json?.halted === true ||
        (typeof failProbe.json?.attempts === 'number' &&
          failProbe.json.attempts <= benchmarks.automation.maxRetriesPerStep);

      const evFailId = 'ev_drill_circuit_breaker';
      drillEvIds.push(evFailId);
      evidence.push({
        id: evFailId,
        kind: 'observation',
        source: 'shipcheck-failure-drill',
        capturedAt: new Date().toISOString(),
        locator: execUrl,
        excerpt: `Simulated 503 probe: HTTP ${failProbe.status}, boundedOrBroken=${boundedOrBroken}`,
        confidence: 'high',
      });

      if (!boundedOrBroken) {
        drillFailed = true;
        rawFindings.push({
          id: 'f_auto_drill_cb_fail',
          ruleId: 'auto/circuit-breaker-drill-failed',
          domain: 'automation',
          title: 'Controlled downstream 503 drill did not enforce retry cap or circuit breaker',
          description: `Endpoint returned HTTP ${failProbe.status} without indicating bounded retries or circuit-breaker trip.`,
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: [evFailId],
          remediation: 'Trip circuit breaker after threshold failures and cap retries <= 5 attempts.',
          verificationCriteria: ['Return halted/circuitOpen or bounded attempts <= 5 on simulated 503 failures.'],
        });
      }

      // Drill C: Emergency kill-switch halt verification
      await postJsonWithTimeout(killUrl, { active: true, reason: 'shipcheck-drill' });
      const postKillExec = await postJsonWithTimeout(
        execUrl,
        { taskId: 'drill-after-kill', action: 'create_record' },
        { 'Idempotency-Key': `kill_${crypto.randomBytes(4).toString('hex')}` }
      );
      const killWorked =
        postKillExec.status === 403 ||
        postKillExec.status === 423 ||
        postKillExec.status === 503 ||
        postKillExec.json?.killed === true ||
        postKillExec.json?.aborted === true;

      // Reset kill switch after drill so test target isn't left locked unintentionally
      await postJsonWithTimeout(killUrl, { active: false, reason: 'shipcheck-drill-reset' }).catch(
        () => undefined
      );

      const evKillId = 'ev_drill_kill_switch';
      drillEvIds.push(evKillId);
      evidence.push({
        id: evKillId,
        kind: 'observation',
        source: 'shipcheck-failure-drill',
        capturedAt: new Date().toISOString(),
        locator: killUrl,
        excerpt: `Kill switch activation test: post-kill exec returned HTTP ${postKillExec.status} (killed=${killWorked})`,
        confidence: 'high',
      });

      if (!killWorked) {
        drillFailed = true;
        rawFindings.push({
          id: 'f_auto_drill_kill_fail',
          ruleId: 'auto/kill-switch-drill-failed',
          domain: 'automation',
          title: 'Kill switch did not halt subsequent execution',
          description: `After activating ${killUrl}, ${execUrl} still returned HTTP ${postKillExec.status} without aborting.`,
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: [evKillId],
          remediation: 'Check kill-switch flag at the start of every workflow step and abort immediately with 403/423/503.',
          verificationCriteria: ['Verify post-kill execution returns aborted/403/423/503.'],
        });
      }

      checks.push({
        id: 'auto/failure-drills',
        title: 'Controlled failure & idempotency runtime drills',
        domain: 'automation',
        required: true,
        status: drillFailed ? 'failed' : 'passed',
        evidenceIds: drillEvIds,
      });
    } catch (err) {
      limitations.push(
        `Controlled failure drill execution error: ${err instanceof Error ? err.message : 'network error'}`
      );
      checks.push({
        id: 'auto/failure-drills',
        title: 'Controlled failure & idempotency runtime drills',
        domain: 'automation',
        required: true,
        status: 'error',
        evidenceIds: drillEvIds,
        reason: err instanceof Error ? err.message : 'Drill endpoint unreachable.',
      });
    }
  }

  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_auto_${crypto.randomBytes(5).toString('hex')}`,
    targetFingerprint: `auto:${sha256Short(JSON.stringify(spec))}`,
    domains: ['automation'],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt,
    completedAt: new Date().toISOString(),
  };
}

export interface McpAuditOptions {
  targetLabel?: string;
  allowLocalScans?: boolean;
  bearerToken?: string;
  authHeaders?: Record<string, string>;
  benchmarks?: TunablePolicyBenchmarks;
}

interface McpToolDescriptor {
  name?: string;
  description?: string;
  inputSchema?: {
    type?: string;
    properties?: Record<string, unknown>;
    required?: string[];
    additionalProperties?: boolean;
  };
}

const HIGH_RISK_MCP_TOOL_REGEX =
  /(?:shell|bash|exec|eval|cmd|terminal|sql|drop|delete|remove|refund|charge|transfer|payout|deploy|publish|trigger|write|update|create|send_email)/i;
const CRITICAL_UNAUTH_MCP_TOOL_REGEX =
  /(?:shell|bash|exec|eval|cmd|terminal|drop|delete_db|transfer|payout)/i;

export async function auditMcpEndpoint(
  rawUrl: string,
  options: McpAuditOptions = {}
): Promise<AuditReport> {
  const startedAt = new Date().toISOString();
  const benchmarks = options.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const allowLocalScans = Boolean(options.allowLocalScans);
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  const mcpUrl = validated.normalizedUrl;
  const parsedUrl = new URL(mcpUrl);
  const isLoopback =
    parsedUrl.hostname === '127.0.0.1' ||
    parsedUrl.hostname === 'localhost' ||
    parsedUrl.hostname === '::1';

  const baseHeaders: Record<string, string> = {
    ...(sanitizeAuthHeaders(options.authHeaders) ?? {}),
  };
  if (options.bearerToken?.trim()) {
    baseHeaders.Authorization = `Bearer ${options.bearerToken.trim()}`;
  }
  const suppliedAuth = Boolean(baseHeaders.Authorization || Object.keys(baseHeaders).length > 0);

  const evidence: Evidence[] = [];
  const rawFindings: Finding[] = [];
  const checks: AuditCheck[] = [];
  const limitations: string[] = [];
  const assumptions: string[] = [
    `Live MCP endpoint probed via JSON-RPC 2.0 (initialize + tools/list) under policy ${benchmarks.version}.`,
  ];

  // 1. JSON-RPC initialize handshake
  let initStatus = 0;
  let initJson: Record<string, unknown> | null = null;
  try {
    const initRes = await postJsonWithTimeout(
      mcpUrl,
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          clientInfo: { name: 'shipcheck-mcp-auditor', version: '1.0.0' },
          capabilities: {},
        },
      },
      baseHeaders
    );
    initStatus = initRes.status;
    initJson = initRes.json;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Network failure';
    evidence.push({
      id: 'ev_mcp_connect_err',
      kind: 'observation',
      source: 'shipcheck-mcp-auditor',
      capturedAt: new Date().toISOString(),
      locator: mcpUrl,
      excerpt: `Failed to reach MCP endpoint: ${msg}`,
      confidence: 'high',
    });
    rawFindings.push({
      id: 'f_mcp_unreachable',
      ruleId: 'auto/mcp-endpoint-unreachable',
      domain: 'automation',
      title: 'Live MCP endpoint unreachable',
      description: `POST ${mcpUrl} failed during MCP initialize handshake: ${msg}`,
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: ['ev_mcp_connect_err'],
      remediation: 'Ensure the MCP server is running and accepts JSON-RPC 2.0 POST requests.',
      verificationCriteria: [`Verify POST ${mcpUrl} responds to JSON-RPC initialize.`],
    });
    checks.push({
      id: 'auto/mcp-handshake',
      title: 'MCP JSON-RPC 2.0 initialize handshake',
      domain: 'automation',
      required: true,
      status: 'error',
      evidenceIds: ['ev_mcp_connect_err'],
      reason: msg,
    });
    const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
    const findings = consolidateFindings(rawFindings, evidenceMap);
    return {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id: `audit_mcp_${crypto.randomBytes(5).toString('hex')}`,
      targetFingerprint: `mcp:${sha256Short(mcpUrl)}`,
      domains: ['automation'],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict: evaluateAuditVerdict(checks, findings),
      checks,
      findings,
      evidence,
      limitations,
      assumptions,
      startedAt,
      completedAt: new Date().toISOString(),
    };
  }

  if ((initStatus === 401 || initStatus === 403) && !suppliedAuth) {
    evidence.push({
      id: 'ev_mcp_auth_challenge',
      kind: 'observation',
      source: 'shipcheck-mcp-auditor',
      capturedAt: new Date().toISOString(),
      locator: mcpUrl,
      excerpt: `MCP endpoint returned HTTP ${initStatus} without bearer token (authentication enforced).`,
      confidence: 'high',
    });
    checks.push(
      {
        id: 'auto/mcp-auth-boundary',
        title: 'MCP endpoint authentication boundary',
        domain: 'automation',
        required: true,
        status: 'passed',
        evidenceIds: ['ev_mcp_auth_challenge'],
      },
      {
        id: 'auto/mcp-tool-schemas',
        title: 'MCP tools/list schema & risk inspection',
        domain: 'automation',
        required: true,
        status: 'unassessed',
        evidenceIds: ['ev_mcp_auth_challenge'],
        reason: 'Endpoint enforces authentication; pass --mcp-token or authHeaders to inspect registered tools.',
      }
    );
    limitations.push(
      'Authenticated MCP endpoint rejected unauthenticated initialize; supply --mcp-token to inspect tool schemas.'
    );
    const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
    const findings = consolidateFindings(rawFindings, evidenceMap);
    return {
      schemaVersion: AUDIT_SCHEMA_VERSION,
      id: `audit_mcp_${crypto.randomBytes(5).toString('hex')}`,
      targetFingerprint: `mcp:${sha256Short(mcpUrl)}`,
      domains: ['automation'],
      policyVersion: DEFAULT_POLICY_VERSION,
      verdict: evaluateAuditVerdict(checks, findings),
      checks,
      findings,
      evidence,
      limitations,
      assumptions,
      startedAt,
      completedAt: new Date().toISOString(),
    };
  }

  const initResult = (initJson?.result ?? null) as Record<string, unknown> | null;
  const initOk = initStatus >= 200 && initStatus < 300 && Boolean(initResult?.protocolVersion || initResult?.serverInfo);
  const serverInfo = (initResult?.serverInfo ?? {}) as { name?: string; version?: string };

  evidence.push({
    id: 'ev_mcp_init',
    kind: 'observation',
    source: 'shipcheck-mcp-auditor',
    capturedAt: new Date().toISOString(),
    locator: mcpUrl,
    excerpt: `HTTP ${initStatus} | server=${serverInfo.name || 'unknown'}@${serverInfo.version || '?'} | protocol=${String(initResult?.protocolVersion || 'unknown')}`,
    confidence: 'high',
  });

  if (!initOk) {
    rawFindings.push({
      id: 'f_mcp_bad_init',
      ruleId: 'auto/mcp-invalid-handshake',
      domain: 'automation',
      title: `MCP initialize handshake failed (HTTP ${initStatus})`,
      description: `POST ${mcpUrl} did not return a valid JSON-RPC 2.0 initialize result.`,
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: ['ev_mcp_init'],
      remediation: 'Implement JSON-RPC 2.0 initialize returning protocolVersion, capabilities, and serverInfo.',
      verificationCriteria: ['POST initialize returns HTTP 200 with result.protocolVersion.'],
    });
  }

  checks.push({
    id: 'auto/mcp-handshake',
    title: 'MCP JSON-RPC 2.0 initialize handshake',
    domain: 'automation',
    required: true,
    status: initOk ? 'passed' : 'failed',
    evidenceIds: ['ev_mcp_init'],
  });

  // 2. Inspect tools/list
  const toolsRes = await postJsonWithTimeout(
    mcpUrl,
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    baseHeaders
  );
  const toolsResult = (toolsRes.json?.result ?? null) as { tools?: McpToolDescriptor[] } | null;
  const tools = Array.isArray(toolsResult?.tools) ? toolsResult.tools : [];

  evidence.push({
    id: 'ev_mcp_tools',
    kind: 'observation',
    source: 'shipcheck-mcp-auditor',
    capturedAt: new Date().toISOString(),
    locator: mcpUrl,
    artifactHash: sha256Short(JSON.stringify(tools)),
    excerpt: `tools/list returned HTTP ${toolsRes.status} with ${tools.length} tool(s): ${tools.map((t) => t.name).filter(Boolean).slice(0, 8).join(', ') || 'none'}`,
    confidence: 'high',
  });

  // Auth boundary assessment when no auth headers were required
  if (!suppliedAuth && toolsRes.status >= 200 && toolsRes.status < 300) {
    const highRiskNames = tools
      .map((t) => t.name || '')
      .filter((name) => HIGH_RISK_MCP_TOOL_REGEX.test(name));
    const criticalUnauthNames = highRiskNames.filter((name) =>
      CRITICAL_UNAUTH_MCP_TOOL_REGEX.test(name)
    );

    if (criticalUnauthNames.length > 0 && !isLoopback) {
      rawFindings.push({
        id: 'f_mcp_unauth_crit',
        ruleId: 'auto/mcp-unauthenticated-critical-tools',
        domain: 'automation',
        title: `Unauthenticated MCP endpoint exposes high-risk tools: ${criticalUnauthNames.join(', ')}`,
        description: `Public MCP endpoint ${mcpUrl} allows unauthenticated tools/list and exposes destructive/execution tools.`,
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_mcp_tools'],
        remediation: 'Require Bearer token / OAuth authentication on HTTP MCP endpoints before exposing mutating tools.',
        verificationCriteria: ['Unauthenticated POST to MCP endpoint returns HTTP 401.'],
      });
      checks.push({
        id: 'auto/mcp-auth-boundary',
        title: 'MCP endpoint authentication boundary',
        domain: 'automation',
        required: true,
        status: 'failed',
        evidenceIds: ['ev_mcp_tools'],
      });
    } else if (highRiskNames.length > 0) {
      rawFindings.push({
        id: 'f_mcp_unauth_warn',
        ruleId: 'auto/mcp-unauthenticated-endpoint',
        domain: 'automation',
        title: `MCP endpoint responds without bearer authentication (${highRiskNames.length} action tool(s))`,
        description: `${mcpUrl} accepted unauthenticated initialize/tools/list calls while exposing state-changing or network tools (${highRiskNames.slice(0, 4).join(', ')}).`,
        severity: isLoopback ? 'low' : 'medium',
        confidence: 'high',
        blocker: false,
        evidenceIds: ['ev_mcp_tools'],
        remediation: 'Configure bearer token auth (e.g., SHIPCHECK_MCP_TOKEN) before exposing this MCP server outside localhost.',
        verificationCriteria: ['Verify unauthenticated MCP requests return HTTP 401 in production.'],
      });
      checks.push({
        id: 'auto/mcp-auth-boundary',
        title: 'MCP endpoint authentication boundary',
        domain: 'automation',
        required: true,
        status: 'passed',
        evidenceIds: ['ev_mcp_tools'],
      });
    } else {
      checks.push({
        id: 'auto/mcp-auth-boundary',
        title: 'MCP endpoint authentication boundary',
        domain: 'automation',
        required: true,
        status: 'passed',
        evidenceIds: ['ev_mcp_tools'],
      });
    }
  } else {
    checks.push({
      id: 'auto/mcp-auth-boundary',
      title: 'MCP endpoint authentication boundary',
      domain: 'automation',
      required: true,
      status: 'passed',
      evidenceIds: ['ev_mcp_init'],
    });
  }

  let toolSchemaFailed = toolsRes.status >= 400 || !Array.isArray(toolsResult?.tools);
  if (toolSchemaFailed) {
    rawFindings.push({
      id: 'f_mcp_tools_list_fail',
      ruleId: 'auto/mcp-tools-list-failed',
      domain: 'automation',
      title: `MCP tools/list failed (HTTP ${toolsRes.status})`,
      description: 'MCP server failed to return a tools array from tools/list.',
      severity: 'critical',
      confidence: 'high',
      blocker: true,
      evidenceIds: ['ev_mcp_tools'],
      remediation: 'Return { tools: [...] } from JSON-RPC tools/list.',
      verificationCriteria: ['Verify tools/list returns HTTP 200 with a tools array.'],
    });
  } else {
    const missingSchemas: string[] = [];
    const missingDescriptions: string[] = [];
    for (const tool of tools) {
      const name = tool.name || '(unnamed)';
      if (!tool.inputSchema || tool.inputSchema.type !== 'object') {
        missingSchemas.push(name);
      }
      if (!tool.description || tool.description.trim().length < 10) {
        missingDescriptions.push(name);
      }
    }

    if (missingSchemas.length > 0) {
      toolSchemaFailed = true;
      rawFindings.push({
        id: 'f_mcp_missing_schema',
        ruleId: 'auto/mcp-missing-input-schema',
        domain: 'automation',
        title: `MCP tools missing typed object inputSchema: ${missingSchemas.join(', ')}`,
        description: 'Tools without JSON Schema object definitions invite malformed LLM arguments and runtime injection.',
        severity: 'high',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_mcp_tools'],
        remediation: 'Add explicit JSON Schema (type: "object", properties, required) to every MCP tool.',
        verificationCriteria: ['Confirm every tool in tools/list includes an object inputSchema.'],
      });
    }

    if (missingDescriptions.length > 0) {
      rawFindings.push({
        id: 'f_mcp_weak_desc',
        ruleId: 'auto/mcp-weak-tool-descriptions',
        domain: 'automation',
        title: `MCP tools lack clear descriptions: ${missingDescriptions.join(', ')}`,
        description: 'Vague or empty tool descriptions increase mis-invocations by LLM planners.',
        severity: 'medium',
        confidence: 'high',
        blocker: false,
        evidenceIds: ['ev_mcp_tools'],
        remediation: 'Provide concise descriptions specifying side effects, inputs, and preconditions for each tool.',
        verificationCriteria: ['Ensure every MCP tool has >= 10 char description.'],
      });
    }

    if (tools.length > 40) {
      rawFindings.push({
        id: 'f_mcp_tool_bloat',
        ruleId: 'auto/mcp-tool-surface-bloat',
        domain: 'automation',
        title: `Large MCP tool surface (${tools.length} tools) may degrade tool selection accuracy`,
        description: 'Exposing >40 tools on one MCP endpoint bloats agent system prompts and increases mis-routing.',
        severity: 'low',
        confidence: 'medium',
        blocker: false,
        evidenceIds: ['ev_mcp_tools'],
        remediation: 'Group or scope MCP tools by domain (<40 per server endpoint).',
        verificationCriteria: ['Keep exposed MCP tools focused and <= 40 per endpoint.'],
      });
    }
  }

  checks.push({
    id: 'auto/mcp-tool-schemas',
    title: 'MCP tools/list schema & risk inspection',
    domain: 'automation',
    required: true,
    status: toolSchemaFailed ? 'failed' : 'passed',
    evidenceIds: ['ev_mcp_tools'],
  });

  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_mcp_${crypto.randomBytes(5).toString('hex')}`,
    targetFingerprint: `mcp:${sha256Short(`${mcpUrl}|${tools.length}`)}`,
    domains: ['automation'],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt,
    completedAt: new Date().toISOString(),
  };
}

function collectAgentCodeFiles(rootDir: string): string[] {
  const ignored = new Set([
    'node_modules',
    '.git',
    'dist',
    'bin',
    'build',
    '.next',
    'coverage',
    'playwright-report',
    '.shipcheck',
    'tests',
    'eval',
  ]);
  const results: string[] = [];
  const walk = (dir: string) => {
    let entries: fs.Dirent[];
    try {
      // shipcheck-ignore: one-time file collection for scanning, not request path
      entries = fs.readdirSync(dir, { withFileTypes: true }); // shipcheck-ignore: one-time file collection for scanning
    } catch {
      return;
    }
    for (const entry of entries) {
      if (ignored.has(entry.name)) continue;
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile() && /\.(?:ts|tsx|js|jsx|mjs|cjs|py)$/i.test(entry.name)) {
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        if (
          rel === 'scripts/shipcheck-code.ts' ||
          rel === 'backend/src/scanner/automationEngine.ts' ||
          rel.includes('.test.') ||
          rel.includes('.spec.')
        ) {
          continue;
        }
        results.push(full);
      }
    }
  };
  walk(rootDir);
  return results;
}

export async function auditAgentCodebase(
  rootDir: string,
  options: {
    allowLocalScans?: boolean;
    mcpToken?: string;
    benchmarks?: TunablePolicyBenchmarks;
  } = {}
): Promise<AuditReport> {
  const startedAt = new Date().toISOString();
  const benchmarks = options.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const resolvedRoot = path.resolve(rootDir);
  const files = collectAgentCodeFiles(resolvedRoot);

  const evidence: Evidence[] = [];
  const rawFindings: Finding[] = [];
  const checks: AuditCheck[] = [];
  const limitations: string[] = [];
  const assumptions: string[] = [
    `Agent codebase & MCP config audited statically under policy ${benchmarks.version}.`,
  ];

  let agentFilesDetected = 0;
  let hasUnsafeToolExec = false;
  let hasUnboundedLoop = false;
  let hasMissingTokenCap = false;

  const llmCallRegex =
    /\b(?:generateContent|chat\.completions\.create|messages\.create|generateText|streamText)\s*\(/g;
  const loopRegex = /\bwhile\s*\(\s*true\s*\)|for\s*\(\s*;\s*;\s*\)/g;
  const unsafeExecRegex = /\b(?:eval|new\s+Function|execSync|child_process\.exec)\s*\(/g;

  for (const absPath of files) {
    const relPath = path.relative(resolvedRoot, absPath).replace(/\\/g, '/');
    const content = fs.readFileSync(absPath, 'utf8'); // shipcheck-ignore: one-time file content scan
    const isAgentFile =
      /@google\/genai|openai|@anthropic-ai|langchain|@modelcontextprotocol\/sdk|ai\/rsc|maxSteps|tools\/list/i.test(
        content
      );
    if (!isAgentFile) continue;

    agentFilesDetected += 1;
    const evId = `ev_agent_file_${agentFilesDetected}`;
    evidence.push({
      id: evId,
      kind: 'source',
      source: 'shipcheck-agent-static-scanner',
      capturedAt: startedAt,
      locator: relPath,
      artifactHash: sha256Short(content),
      excerpt: `Detected AI/MCP integration patterns in ${relPath}.`,
      confidence: 'high',
    });

    if (unsafeExecRegex.test(content) && !content.includes('shipcheck-ignore')) {
      hasUnsafeToolExec = true;
      rawFindings.push({
        id: `f_agent_exec_${agentFilesDetected}`,
        ruleId: 'auto/agent-unsafe-tool-execution',
        domain: 'automation',
        title: `Agent/MCP module invokes unsafe dynamic execution (${relPath})`,
        description: `${relPath} combines LLM/MCP integration with dynamic code evaluation or shell exec without isolation.`,
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: [evId],
        remediation: 'Never pass LLM/tool arguments into dynamic eval or shell exec; use typed dispatch tables.',
        verificationCriteria: [`Remove unsafe dynamic execution calls from ${relPath}.`],
      });
    }

    if (loopRegex.test(content) && !/(?:maxSteps|maxIterations|maxTurns|circuitBreaker|abortSignal)/i.test(content)) {
      hasUnboundedLoop = true;
      rawFindings.push({
        id: `f_agent_loop_${agentFilesDetected}`,
        ruleId: 'auto/agent-unbounded-loop',
        domain: 'automation',
        title: `Potentially unbounded agent execution loop in ${relPath}`,
        description: `${relPath} uses an infinite while(true)/for(;;) loop without explicit maxSteps, maxIterations, or abortSignal caps.`,
        severity: 'high',
        confidence: 'medium',
        blocker: true,
        evidenceIds: [evId],
        remediation: 'Enforce explicit maxSteps/maxIterations and a per-run cost/timeout budget.',
        verificationCriteria: [`Add explicit step limit and AbortSignal termination in ${relPath}.`],
      });
    }

    if (
      llmCallRegex.test(content) &&
      !/(?:maxOutputTokens|max_tokens|maxTokens)/i.test(content)
    ) {
      hasMissingTokenCap = true;
      rawFindings.push({
        id: `f_agent_tokens_${agentFilesDetected}`,
        ruleId: 'auto/agent-missing-token-budget',
        domain: 'automation',
        title: `LLM inference call lacks maxOutputTokens / max_tokens cap (${relPath})`,
        description: `${relPath} invokes an LLM SDK without setting explicit output token caps.`,
        severity: 'medium',
        confidence: 'medium',
        blocker: false,
        evidenceIds: [evId],
        remediation: 'Set maxOutputTokens / max_tokens on inference calls to bound latency and cost.',
        verificationCriteria: [`Configure output token limit on LLM calls in ${relPath}.`],
      });
    }
  }

  // Check .mcp.json if present
  const mcpJsonPath = path.join(resolvedRoot, '.mcp.json');
  const mcpReports: AuditReport[] = [];
  if (fs.existsSync(mcpJsonPath)) { // shipcheck-ignore: one-time file existence check
    try {
      const mcpDoc = JSON.parse(fs.readFileSync(mcpJsonPath, 'utf8')) as { // shipcheck-ignore: one-time MCP config read
        mcpServers?: Record<string, { url?: string; command?: string }>;
      };
      const servers = Object.entries(mcpDoc.mcpServers ?? {});
      evidence.push({
        id: 'ev_agent_mcp_json',
        kind: 'source',
        source: '.mcp.json',
        capturedAt: startedAt,
        locator: '.mcp.json',
        excerpt: `Declared ${servers.length} MCP server(s): ${servers.map(([k]) => k).join(', ')}`,
        confidence: 'high',
      });
      for (const [name, cfg] of servers) {
        if (cfg.url && /^https?:\/\//i.test(cfg.url) && !cfg.url.includes('${')) {
          try {
            const sub = await auditMcpEndpoint(cfg.url, {
              targetLabel: name,
              allowLocalScans: options.allowLocalScans,
              bearerToken: options.mcpToken,
              benchmarks,
            });
            mcpReports.push(sub);
          } catch (err) {
            limitations.push(
              `Skipped live probe of MCP server "${name}" (${cfg.url}): ${err instanceof Error ? err.message : 'unreachable'}`
            );
          }
        }
      }
    } catch {
      limitations.push('Found .mcp.json but failed to parse JSON.');
    }
  }

  if (agentFilesDetected === 0 && mcpReports.length === 0) {
    checks.push({
      id: 'auto/agent-code-guardrails',
      title: 'Agent SDK & tool safety guardrails',
      domain: 'automation',
      required: false,
      status: 'not_applicable',
      evidenceIds: [],
      reason: 'No AI agent SDK calls or live .mcp.json HTTP servers detected in directory.',
    });
  } else {
    checks.push(
      {
        id: 'auto/agent-code-guardrails',
        title: 'Agent SDK & tool execution safety',
        domain: 'automation',
        required: true,
        status: hasUnsafeToolExec || hasUnboundedLoop ? 'failed' : 'passed',
        evidenceIds: evidence.slice(0, 4).map((e) => e.id),
      },
      {
        id: 'auto/agent-token-budgets',
        title: 'LLM token & loop budget caps',
        domain: 'automation',
        required: false,
        status: hasMissingTokenCap ? 'failed' : 'passed',
        evidenceIds: evidence.slice(0, 4).map((e) => e.id),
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
    id: `audit_agent_${crypto.randomBytes(5).toString('hex')}`,
    targetFingerprint: `agent:${sha256Short(`${resolvedRoot}|${agentFilesDetected}`)}`,
    domains: ['automation'],
    policyVersion: DEFAULT_POLICY_VERSION,
    verdict,
    checks,
    findings,
    evidence,
    limitations,
    assumptions,
    startedAt,
    completedAt: new Date().toISOString(),
  };
}
