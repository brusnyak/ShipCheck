import crypto from 'node:crypto';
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
