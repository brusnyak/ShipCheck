import type { ScanIssueRecord, ScanRunRecord, ShipVerdict } from '../types.ts';

export interface DiffFindingSummary {
  category: string;
  severity: string;
  title: string;
  pageUrl: string;
  ruleId?: string;
}

export interface ScanDiffResult {
  currentSlug: string;
  baselineSlug: string;
  baselineCreatedAt: string;
  scoreDelta: number | null;
  criticalDelta: number;
  warningDelta: number;
  previousVerdict: ShipVerdict | null;
  currentVerdict: ShipVerdict | null;
  verdictChanged: boolean;
  newFindings: DiffFindingSummary[];
  resolvedFindings: DiffFindingSummary[];
  unchangedCount: number;
  vitalsDelta?: {
    lcpDeltaMs?: number | null;
    ttfbDeltaMs?: number | null;
    clsDelta?: number | null;
  };
}

function issueFingerprint(issue: ScanIssueRecord): string {
  const ruleId = typeof issue.evidence?.ruleId === 'string' ? issue.evidence.ruleId : '';
  let pathKey = issue.pageUrl;
  try {
    const parsed = new URL(issue.pageUrl);
    pathKey = parsed.pathname || '/';
  } catch {
    // keep raw locator
  }
  return `${issue.category}::${ruleId || issue.title.trim().toLowerCase()}::${pathKey}`;
}

function toSummary(issue: ScanIssueRecord): DiffFindingSummary {
  return {
    category: issue.category,
    severity: issue.severity,
    title: issue.title,
    pageUrl: issue.pageUrl,
    ...(typeof issue.evidence?.ruleId === 'string' ? { ruleId: issue.evidence.ruleId } : {}),
  };
}

export function computeScanDiff(
  current: ScanRunRecord,
  baseline: ScanRunRecord
): ScanDiffResult {
  const currentIssues = current.issues ?? [];
  const baselineIssues = baseline.issues ?? [];

  const baselineMap = new Map<string, ScanIssueRecord>();
  for (const issue of baselineIssues) {
    baselineMap.set(issueFingerprint(issue), issue);
  }

  const currentMap = new Map<string, ScanIssueRecord>();
  for (const issue of currentIssues) {
    currentMap.set(issueFingerprint(issue), issue);
  }

  const newFindings: DiffFindingSummary[] = [];
  let unchangedCount = 0;
  for (const [key, issue] of currentMap.entries()) {
    if (!baselineMap.has(key)) {
      newFindings.push(toSummary(issue));
    } else {
      unchangedCount += 1;
    }
  }

  const resolvedFindings: DiffFindingSummary[] = [];
  for (const [key, issue] of baselineMap.entries()) {
    if (!currentMap.has(key)) {
      resolvedFindings.push(toSummary(issue));
    }
  }

  const curCrit = current.summary?.criticalCount ?? 0;
  const baseCrit = baseline.summary?.criticalCount ?? 0;
  const curWarn = current.summary?.warningCount ?? 0;
  const baseWarn = baseline.summary?.warningCount ?? 0;

  const curVerdict = current.summary?.verdict ?? null;
  const prevVerdict = baseline.summary?.verdict ?? null;

  const curV = current.summary?.webVitals;
  const prevV = baseline.summary?.webVitals;

  return {
    currentSlug: current.shareSlug,
    baselineSlug: baseline.shareSlug,
    baselineCreatedAt: baseline.completedAt ?? baseline.createdAt,
    scoreDelta:
      current.score !== null && baseline.score !== null
        ? current.score - baseline.score
        : null,
    criticalDelta: curCrit - baseCrit,
    warningDelta: curWarn - baseWarn,
    previousVerdict: prevVerdict,
    currentVerdict: curVerdict,
    verdictChanged: curVerdict !== prevVerdict,
    newFindings,
    resolvedFindings,
    unchangedCount,
    ...(curV && prevV
      ? {
          vitalsDelta: {
            lcpDeltaMs:
              curV.lcpMs !== null && prevV.lcpMs !== null ? curV.lcpMs - prevV.lcpMs : null,
            ttfbDeltaMs:
              curV.ttfbMs !== null && prevV.ttfbMs !== null ? curV.ttfbMs - prevV.ttfbMs : null,
            clsDelta:
              curV.cls !== null && prevV.cls !== null
                ? Number((curV.cls - prevV.cls).toFixed(3))
                : null,
          },
        }
      : {}),
  };
}
