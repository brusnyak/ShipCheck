export type ScanStatus = 'QUEUED' | 'RUNNING' | 'COMPLETED' | 'FAILED';
export type TriggerType = 'MANUAL' | 'WEBHOOK';
export type ScanMode = 'PLAYWRIGHT' | 'HTTP_CHEERIO';
export type IssueCategory =
  | 'CONSOLE'
  | 'NETWORK'
  | 'MOBILE'
  | 'BROKEN_ASSET'
  | 'SEO'
  | 'SECURITY';
export type IssueSeverity = 'CRITICAL' | 'WARNING' | 'INFO';
export type LaunchGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type ShipVerdict = 'READY' | 'NEEDS_WORK' | 'NOT_READY';
export type CategoryStatus = 'assessed' | 'unassessed';
export type PlanTier = 'AUDIT' | 'BASE' | 'PRO';
export type SubscriptionStatus = 'NONE' | 'ACTIVE' | 'TRIALING' | 'PAST_DUE' | 'CANCELED';

export interface CategoryScoreEntry {
  category: IssueCategory;
  score: number | null;
  status: CategoryStatus;
  findingsCount: number;
  blockerCount: number;
}

export interface PlanDefinition {
  tier: PlanTier;
  name: string;
  tagline: string;
  priceMonthlyUsd: number;
  maxProjects: number;
  monthlyScans: number;
  maxPagesPerScan: number;
  allowPrivateScans: boolean;
  retentionDays: number;
  features: string[];
}

export interface UserAccount {
  uid: string;
  email: string;
  displayName: string;
  plan: PlanTier;
  subscriptionStatus: SubscriptionStatus;
  stripeCustomerId: string | null;
  stripeSubscriptionId: string | null;
  currentPeriodEnd: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface UsageSnapshot {
  projectsUsed: number;
  scansThisMonth: number;
}

export interface AccountMeResponse {
  user: UserAccount;
  plan: PlanDefinition;
  usage: UsageSnapshot;
}

export interface BillingPlansResponse {
  plans: PlanDefinition[];
  stripeConfigured: boolean;
  priceIdsConfigured: {
    BASE: boolean;
    PRO: boolean;
  };
}

export interface ScreenshotEvidence {
  label: string;
  viewport: '1280×800' | '390×844';
  pageUrl: string;
  dataUrl: string;
  caption?: string;
}

export interface ScanSummary {
  verdict?: ShipVerdict;
  blockerCount?: number;
  criticalCount: number;
  warningCount: number;
  infoCount: number;
  passedChecks: string[];
  detectedStack?: string[];
  categoryScores?: CategoryScoreEntry[];
  assessmentCoverage?: {
    assessedCategories: number;
    totalCategories: number;
    unassessedCategories: IssueCategory[];
  };
  screenshots?: ScreenshotEvidence[];
}

export interface ScanIssue {
  id: string;
  scanRunId: string;
  category: IssueCategory;
  severity: IssueSeverity;
  title: string;
  description: string;
  remediation: string;
  pageUrl: string;
  evidence: Record<string, unknown>;
  createdAt: string;
}

export interface ScanRun {
  id: string;
  shareSlug: string;
  ownerId: string | null;
  isPublic: boolean;
  targetUrl: string;
  status: ScanStatus;
  triggerType: TriggerType;
  scanMode: ScanMode;
  score: number | null;
  grade: LaunchGrade | null;
  summary: ScanSummary | null;
  pagesScanned: number;
  durationMs: number | null;
  errorMessage: string | null;
  projectId: string | null;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  issues?: ScanIssue[];
}

export interface Project {
  id: string;
  ownerId: string;
  name: string;
  targetUrl: string;
  webhookToken: string;
  minScoreGate?: number;
  createdAt: string;
  updatedAt: string;
  recentScans?: ScanRun[];
}

export interface ScanProgressEvent {
  scanId: string;
  shareSlug: string;
  status: ScanStatus;
  step: string;
  label: string;
  progressPct: number;
  scanMode?: ScanMode;
  pagesScanned?: number;
  score?: number | null;
  grade?: LaunchGrade | null;
  errorMessage?: string | null;
  timestamp: string;
}
