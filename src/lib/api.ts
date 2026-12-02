import type { AuditDomain, AuditPackDescriptor, AuditReport } from '../../shared/auditCore';
import type { TunablePolicyBenchmarks } from '../../shared/policyBenchmarks';
import type {
  AccountMeResponse,
  BillingPlansResponse,
  PlanTier,
  Project,
  ScanDiffResult,
  ScanRun,
} from '../types/shipcheck';

async function parseJson<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error((data as { error?: string }).error || `Request failed with HTTP ${res.status}`);
  }
  return data as T;
}

export async function fetchAccountMe(idToken: string): Promise<AccountMeResponse> {
  const res = await fetch('/api/me', {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  return parseJson(res);
}

export async function fetchBillingPlans(): Promise<BillingPlansResponse> {
  const res = await fetch('/api/billing/plans');
  return parseJson(res);
}

export async function createCheckoutSession(
  idToken: string,
  tier: Extract<PlanTier, 'BASE' | 'PRO'>
): Promise<{ url: string; sessionId: string }> {
  const res = await fetch('/api/billing/checkout', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify({ tier }),
  });
  return parseJson(res);
}

export async function createBillingPortalSession(idToken: string): Promise<{ url: string }> {
  const res = await fetch('/api/billing/portal', {
    method: 'POST',
    headers: { Authorization: `Bearer ${idToken}` },
  });
  return parseJson(res);
}

export async function fetchAuditPacks(): Promise<AuditPackDescriptor[]> {
  const res = await fetch('/api/audit-packs');
  const data = await parseJson<{ packs: AuditPackDescriptor[] }>(res);
  return data.packs;
}

export async function fetchBenchmarks(): Promise<TunablePolicyBenchmarks> {
  const res = await fetch('/api/benchmarks');
  const data = await parseJson<{ benchmarks: TunablePolicyBenchmarks }>(res);
  return data.benchmarks;
}

export async function createAudit(
  domain: AuditDomain,
  target: string,
  options: {
    projectId?: string;
    isDemo?: boolean;
    isPublic?: boolean;
    idToken?: string | null;
    probeMedia?: boolean;
    maxPages?: number;
    authHeaders?: Record<string, string>;
    businessInput?: Record<string, unknown>;
    competitorUrls?: string[];
    workflow?: Record<string, unknown>;
    executeDrills?: boolean;
    domainReports?: Array<Record<string, unknown>>;
    notApplicableDomains?: Array<Exclude<AuditDomain, 'launch'>>;
  } = {}
): Promise<{
  id: string;
  shareSlug: string;
  domain: AuditDomain;
  status: string;
  targetUrl: string;
  isPublic?: boolean;
  report?: AuditReport;
}> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (options.idToken) {
    headers.Authorization = `Bearer ${options.idToken}`;
  }
  const hasAuthHeaders = options.authHeaders && Object.keys(options.authHeaders).length > 0;
  const res = await fetch('/api/audits', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      domain,
      target,
      ...(options.projectId ? { projectId: options.projectId } : {}),
      ...(options.isDemo ? { isDemo: true } : {}),
      ...(options.isPublic !== undefined ? { isPublic: options.isPublic } : {}),
      ...(options.probeMedia !== undefined ? { probeMedia: options.probeMedia } : {}),
      ...(options.maxPages !== undefined ? { maxPages: options.maxPages } : {}),
      ...(hasAuthHeaders ? { authHeaders: options.authHeaders } : {}),
      ...(options.businessInput ? { businessInput: options.businessInput } : {}),
      ...(options.competitorUrls ? { competitorUrls: options.competitorUrls } : {}),
      ...(options.workflow ? { workflow: options.workflow } : {}),
      ...(options.executeDrills !== undefined ? { executeDrills: options.executeDrills } : {}),
      ...(options.domainReports ? { domainReports: options.domainReports } : {}),
      ...(options.notApplicableDomains ? { notApplicableDomains: options.notApplicableDomains } : {}),
    }),
  });
  return parseJson(res);
}

export async function fetchAuditReport(
  idOrSlug: string,
  idToken?: string | null
): Promise<AuditReport | null> {
  const headers: Record<string, string> = {};
  if (idToken) {
    headers.Authorization = `Bearer ${idToken}`;
  }
  const res = await fetch(`/api/audits/${encodeURIComponent(idOrSlug)}/report`, { headers });
  const data = await parseJson<{ report: AuditReport | null }>(res);
  return data.report;
}

export async function recheckAudit(
  idOrSlug: string,
  idToken?: string | null
): Promise<{ id: string; shareSlug: string; previousAuditId: string; status: string; targetUrl: string }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (idToken) {
    headers.Authorization = `Bearer ${idToken}`;
  }
  const res = await fetch(`/api/audits/${encodeURIComponent(idOrSlug)}/recheck`, {
    method: 'POST',
    headers,
  });
  return parseJson(res);
}

export async function createScan(
  url: string,
  options: {
    projectId?: string;
    isDemo?: boolean;
    isPublic?: boolean;
    idToken?: string | null;
    probeMedia?: boolean;
    maxPages?: number;
    authHeaders?: Record<string, string>;
  } = {}
): Promise<{ id: string; shareSlug: string; status: string; targetUrl: string; isPublic?: boolean }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (options.idToken) {
    headers.Authorization = `Bearer ${options.idToken}`;
  }
  const hasAuthHeaders = options.authHeaders && Object.keys(options.authHeaders).length > 0;
  const res = await fetch('/api/scans', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      url,
      ...(options.projectId ? { projectId: options.projectId } : {}),
      ...(options.isDemo ? { isDemo: true } : {}),
      ...(options.isPublic !== undefined ? { isPublic: options.isPublic } : {}),
      ...(options.probeMedia !== undefined ? { probeMedia: options.probeMedia } : {}),
      ...(options.maxPages !== undefined ? { maxPages: options.maxPages } : {}),
      ...(hasAuthHeaders ? { authHeaders: options.authHeaders } : {}),
    }),
  });
  return parseJson(res);
}

export async function fetchRecentScans(limit = 12): Promise<ScanRun[]> {
  const res = await fetch(`/api/scans/recent?limit=${limit}`);
  const data = await parseJson<{ scans: ScanRun[] }>(res);
  return data.scans;
}

export async function fetchMyScans(idToken: string, limit = 20): Promise<ScanRun[]> {
  const res = await fetch(`/api/scans/mine?limit=${limit}`, {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  const data = await parseJson<{ scans: ScanRun[] }>(res);
  return data.scans;
}

export async function fetchScanReport(idOrSlug: string, idToken?: string | null): Promise<ScanRun> {
  const headers: Record<string, string> = {};
  if (idToken) {
    headers.Authorization = `Bearer ${idToken}`;
  }
  const res = await fetch(`/api/scans/${encodeURIComponent(idOrSlug)}`, { headers });
  const data = await parseJson<{ scan: ScanRun }>(res);
  return data.scan;
}

export async function fetchScanDiff(
  idOrSlug: string,
  options: { against?: string; idToken?: string | null } = {}
): Promise<{ currentSlug: string; baselineSlug: string | null; diff: ScanDiffResult | null }> {
  const headers: Record<string, string> = {};
  if (options.idToken) {
    headers.Authorization = `Bearer ${options.idToken}`;
  }
  const query = options.against ? `?against=${encodeURIComponent(options.against)}` : '';
  const res = await fetch(`/api/scans/${encodeURIComponent(idOrSlug)}/diff${query}`, { headers });
  return parseJson(res);
}

export async function fetchProjects(idToken: string): Promise<Project[]> {
  const res = await fetch('/api/projects', {
    headers: { Authorization: `Bearer ${idToken}` },
  });
  const data = await parseJson<{ projects: Project[] }>(res);
  return data.projects;
}

export async function syncProjectsToBackend(idToken: string, projects: Project[]): Promise<Project[]> {
  const res = await fetch('/api/projects/sync', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify({
      projects: projects.map((p) => ({
        id: p.id,
        name: p.name,
        targetUrl: p.targetUrl,
        webhookToken: p.webhookToken,
        ...(p.minScoreGate !== undefined ? { minScoreGate: p.minScoreGate } : {}),
      })),
    }),
  });
  const data = await parseJson<{ projects: Project[] }>(res);
  return data.projects;
}

export async function createProjectApi(
  idToken: string,
  payload: { name: string; targetUrl: string; minScoreGate?: number }
): Promise<Project> {
  const res = await fetch('/api/projects', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Authorization: `Bearer ${idToken}`,
    },
    body: JSON.stringify(payload),
  });
  const data = await parseJson<{ project: Project }>(res);
  return data.project;
}

export async function rotateProjectTokenApi(idToken: string, projectId: string): Promise<Project> {
  const res = await fetch(`/api/projects/${encodeURIComponent(projectId)}/rotate-token`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${idToken}` },
  });
  const data = await parseJson<{ project: Project }>(res);
  return data.project;
}

export async function deleteProjectApi(idToken: string, projectId: string): Promise<void> {
  const res = await fetch(`/api/projects/${encodeURIComponent(projectId)}`, {
    method: 'DELETE',
    headers: { Authorization: `Bearer ${idToken}` },
  });
  await parseJson(res);
}

export async function triggerWebhookApi(token: string): Promise<{
  scanId: string;
  shareSlug: string;
  reportPath: string;
}> {
  const res = await fetch(`/api/webhooks/deploy/${encodeURIComponent(token)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({}),
  });
  return parseJson(res);
}
