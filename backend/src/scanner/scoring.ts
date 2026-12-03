import {
  A11yAuditSummary,
  CategoryScoreEntry,
  ConfidenceLevel,
  IssueCategory,
  IssueSeverity,
  LaunchGrade,
  LinkAuditSummary,
  MediaAuditSummary,
  ScanSummary,
  ScreenshotEvidence,
  ShipVerdict,
  WebVitalsSummary,
} from '../types.ts';

export interface ScoreableIssue {
  severity: IssueSeverity;
  category: IssueCategory;
  evidence?: Record<string, unknown>;
}

export interface ScoreResult {
  score: number;
  grade: LaunchGrade;
  summary: ScanSummary;
}

export const CATEGORY_WEIGHTS: Record<IssueCategory, number> = {
  [IssueCategory.SECURITY]: 1.6,
  [IssueCategory.DATABASE]: 1.6,
  [IssueCategory.NETWORK]: 1.4,
  [IssueCategory.PERFORMANCE]: 1.4,
  [IssueCategory.CONSOLE]: 1.3,
  [IssueCategory.OBSERVABILITY]: 1.2,
  [IssueCategory.RELIABILITY]: 1.2,
  [IssueCategory.BROKEN_ASSET]: 1.1,
  [IssueCategory.MOBILE]: 1.0,
  [IssueCategory.ACCESSIBILITY]: 1.0,
  [IssueCategory.SEO]: 0.7,
};

export const SEVERITY_WEIGHTS: Record<IssueSeverity, number> = {
  [IssueSeverity.CRITICAL]: 38,
  [IssueSeverity.HIGH]: 24,
  [IssueSeverity.MEDIUM]: 12,
  [IssueSeverity.WARNING]: 6,
  [IssueSeverity.INFO]: 0,
};

export const CONFIDENCE_MULTIPLIERS: Record<ConfidenceLevel, number> = {
  high: 1.0,
  medium: 0.7,
  low: 0.4,
};

const ALL_CATEGORIES: IssueCategory[] = [
  IssueCategory.CONSOLE,
  IssueCategory.NETWORK,
  IssueCategory.MOBILE,
  IssueCategory.BROKEN_ASSET,
  IssueCategory.SEO,
  IssueCategory.SECURITY,
  IssueCategory.DATABASE,
  IssueCategory.PERFORMANCE,
  IssueCategory.OBSERVABILITY,
  IssueCategory.ACCESSIBILITY,
  IssueCategory.RELIABILITY,
];

export function gradeFromScore(score: number): LaunchGrade {
  if (score >= 90) return 'A';
  if (score >= 80) return 'B';
  if (score >= 70) return 'C';
  if (score >= 55) return 'D';
  return 'F';
}

function resolveConfidence(evidence?: Record<string, unknown>): ConfidenceLevel {
  const raw = evidence?.confidence;
  if (raw === 'high' || raw === 'medium' || raw === 'low') {
    return raw;
  }
  return 'high';
}

function resolveRuleId(issue: ScoreableIssue): string {
  const raw = issue.evidence?.ruleId;
  if (typeof raw === 'string' && raw.trim().length > 0) {
    return raw.trim();
  }
  return `${issue.category.toLowerCase()}/${issue.severity.toLowerCase()}`;
}

function isIssueBlocker(issue: ScoreableIssue): boolean {
  if (issue.evidence?.isBlocker === false) return false;
  if (issue.evidence?.isBlocker === true) return true;
  return issue.severity === IssueSeverity.CRITICAL;
}

export interface CalculateScoreOptions {
  unassessedCategories?: IssueCategory[];
  detectedStack?: string[];
  truncated?: boolean;
  executionError?: boolean;
  webVitals?: WebVitalsSummary;
  mediaSummary?: MediaAuditSummary;
  linkSummary?: LinkAuditSummary;
  a11ySummary?: A11yAuditSummary;
  authHeaderNamesUsed?: string[];
}

export function calculateScore(
  issues: ScoreableIssue[],
  passedChecks: string[] = [],
  screenshots: ScreenshotEvidence[] = [],
  options: CalculateScoreOptions = {}
): ScoreResult {
  let criticalCount = 0;
  let warningCount = 0;
  let infoCount = 0;
  let blockerCount = 0;

  const unassessedSet = new Set<IssueCategory>(options.unassessedCategories ?? []);
  const byCategory = new Map<
    IssueCategory,
    {
      findingsCount: number;
      blockerCount: number;
      ruleGroups: Map<string, { severity: IssueSeverity; confidence: ConfidenceLevel; count: number }>;
    }
  >();

  for (const cat of ALL_CATEGORIES) {
    byCategory.set(cat, { findingsCount: 0, blockerCount: 0, ruleGroups: new Map() });
  }

  for (const issue of issues) {
    if (issue.severity === IssueSeverity.CRITICAL) {
      criticalCount += 1;
    } else if (issue.severity === IssueSeverity.WARNING) {
      warningCount += 1;
    } else {
      infoCount += 1;
    }

    const blocker = isIssueBlocker(issue);
    if (blocker) {
      blockerCount += 1;
    }

    // Any category with concrete findings was clearly assessed
    unassessedSet.delete(issue.category);

    const bucket = byCategory.get(issue.category)!;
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

  const categoryScores: CategoryScoreEntry[] = [];
  let weightedSum = 0;
  let totalWeight = 0;

  for (const cat of ALL_CATEGORIES) {
    const bucket = byCategory.get(cat)!;
    if (unassessedSet.has(cat)) {
      categoryScores.push({
        category: cat,
        score: null,
        status: 'unassessed',
        findingsCount: 0,
        blockerCount: 0,
      });
      continue;
    }

    let totalPenalty = 0;
    for (const group of bucket.ruleGroups.values()) {
      const baseWeight = SEVERITY_WEIGHTS[group.severity] ?? 0;
      const mult = CONFIDENCE_MULTIPLIERS[group.confidence] ?? 1.0;
      const repeatedFactor = Math.min(1 + 0.25 * (group.count - 1), 2.5);
      totalPenalty += baseWeight * repeatedFactor * mult;
    }

    const catScore = Math.max(0, Math.min(100, Math.round(100 - totalPenalty)));
    categoryScores.push({
      category: cat,
      score: catScore,
      status: 'assessed',
      findingsCount: bucket.findingsCount,
      blockerCount: bucket.blockerCount,
    });

    const catWeight = CATEGORY_WEIGHTS[cat] ?? 1.0;
    weightedSum += catScore * catWeight;
    totalWeight += catWeight;
  }

  const score =
    totalWeight > 0 ? Math.max(0, Math.min(100, Math.round(weightedSum / totalWeight))) : 0;
  const grade = gradeFromScore(score);
  const unassessedCategories = Array.from(unassessedSet);

  let verdict: ShipVerdict = 'READY';
  if (blockerCount > 0 || score < 60) {
    verdict = 'NOT_READY';
  } else if (
    unassessedCategories.length > 0 ||
    options.truncated ||
    options.executionError ||
    totalWeight === 0
  ) {
    verdict = 'UNVERIFIED';
  } else if (score < 85 || warningCount > 0) {
    verdict = 'NEEDS_WORK';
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
      ...(options.detectedStack && options.detectedStack.length > 0
        ? { detectedStack: options.detectedStack }
        : {}),
      categoryScores,
      assessmentCoverage: {
        assessedCategories: ALL_CATEGORIES.length - unassessedCategories.length,
        totalCategories: ALL_CATEGORIES.length,
        unassessedCategories,
      },
      ...(screenshots.length > 0 ? { screenshots } : {}),
      ...(options.webVitals ? { webVitals: options.webVitals } : {}),
      ...(options.mediaSummary ? { mediaSummary: options.mediaSummary } : {}),
      ...(options.linkSummary ? { linkSummary: options.linkSummary } : {}),
      ...(options.a11ySummary ? { a11ySummary: options.a11ySummary } : {}),
      ...(options.authHeaderNamesUsed && options.authHeaderNamesUsed.length > 0
        ? { authHeaderNamesUsed: options.authHeaderNamesUsed }
        : {}),
    },
  };
}
