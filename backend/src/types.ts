export enum ScanStatus {
  QUEUED = 'QUEUED',
  RUNNING = 'RUNNING',
  COMPLETED = 'COMPLETED',
  FAILED = 'FAILED',
}

export enum TriggerType {
  MANUAL = 'MANUAL',
  WEBHOOK = 'WEBHOOK',
}

export enum ScanMode {
  PLAYWRIGHT = 'PLAYWRIGHT',
  HTTP_CHEERIO = 'HTTP_CHEERIO',
}

export enum IssueCategory {
  CONSOLE = 'CONSOLE',
  NETWORK = 'NETWORK',
  MOBILE = 'MOBILE',
  BROKEN_ASSET = 'BROKEN_ASSET',
  SEO = 'SEO',
  SECURITY = 'SECURITY',
}

export enum IssueSeverity {
  CRITICAL = 'CRITICAL',
  WARNING = 'WARNING',
  INFO = 'INFO',
}

export enum PlanTier {
  AUDIT = 'AUDIT',
  BASE = 'BASE',
  PRO = 'PRO',
}

export enum SubscriptionStatus {
  NONE = 'NONE',
  ACTIVE = 'ACTIVE',
  TRIALING = 'TRIALING',
  PAST_DUE = 'PAST_DUE',
  CANCELED = 'CANCELED',
}

export type LaunchGrade = 'A' | 'B' | 'C' | 'D' | 'F';
export type ShipVerdict = 'READY' | 'NEEDS_WORK' | 'NOT_READY';
export type ConfidenceLevel = 'high' | 'medium' | 'low';
export type CategoryStatus = 'assessed' | 'unassessed';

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

export interface UserRecord {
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

export interface ScanIssueInput {
  category: IssueCategory;
  severity: IssueSeverity;
  title: string;
  description: string;
  remediation: string;
  pageUrl: string;
  evidence: Record<string, unknown>;
}

export interface ScanIssueRecord extends ScanIssueInput {
  id: string;
  scanRunId: string;
  createdAt: string;
}

export interface ScanRunRecord {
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
  issues?: ScanIssueRecord[];
}

export interface ProjectRecord {
  id: string;
  ownerId: string;
  name: string;
  targetUrl: string;
  webhookToken: string;
  minScoreGate: number;
  createdAt: string;
  updatedAt: string;
  recentScans?: ScanRunRecord[];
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
