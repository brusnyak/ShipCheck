import type { AuditReport } from '../../shared/auditCore';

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
export type ShipVerdict = 'READY' | 'NEEDS_WORK' | 'NOT_READY' | 'UNVERIFIED';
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

export interface MediaProbeItem {
  kind: 'video' | 'audio' | 'stream';
  src: string;
  pageUrl: string;
  status: number | null;
  contentType: string | null;
  acceptRanges: boolean;
  corsAllowed: boolean | null;
  hasControls?: boolean;
  autoplay?: boolean;
  muted?: boolean;
  hasCaptions?: boolean;
  posterUrl?: string | null;
  posterOk?: boolean | null;
  readyState?: number | null;
  networkState?: number | null;
  mediaError?: string | null;
  videoWidth?: number | null;
  videoHeight?: number | null;
  durationSec?: number | null;
  playable: boolean;
  warnings: string[];
}

export interface MediaAuditSummary {
  videoCount: number;
  audioCount: number;
  streamCount: number;
  brokenCount: number;
  autoplayBlockedRiskCount: number;
  missingCaptionsCount: number;
  corsRestrictedCount: number;
  insecureMediaDevicesContext: boolean;
  items: MediaProbeItem[];
}

export interface WebVitalsSummary {
  ttfbMs: number | null;
  fcpMs: number | null;
  lcpMs: number | null;
  cls: number | null;
  domNodes: number;
  jsPayloadKb: number;
  totalTransferKb: number;
  uncompressedAssetsCount: number;
}

export interface LinkAuditSummary {
  checkedCount: number;
  brokenCount: number;
  hasRobotsTxt: boolean | null;
  hasSitemapXml: boolean | null;
  brokenLinks: Array<{
    url: string;
    status: number | null;
    sourcePage: string;
    internal: boolean;
  }>;
}

export interface A11yAuditSummary {
  missingAltCount: number;
  unlabeledControlsCount: number;
  missingFormLabelsCount: number;
  missingMainLandmark: boolean;
  headingSkipsCount: number;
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
  newFindings: Array<{
    category: string;
    severity: string;
    title: string;
    pageUrl: string;
    ruleId?: string;
  }>;
  resolvedFindings: Array<{
    category: string;
    severity: string;
    title: string;
    pageUrl: string;
    ruleId?: string;
  }>;
  unchangedCount: number;
  vitalsDelta?: {
    lcpDeltaMs?: number | null;
    ttfbDeltaMs?: number | null;
    clsDelta?: number | null;
  };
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
  webVitals?: WebVitalsSummary;
  mediaSummary?: MediaAuditSummary;
  linkSummary?: LinkAuditSummary;
  a11ySummary?: A11yAuditSummary;
  authHeaderNamesUsed?: string[];
  auditReport?: AuditReport;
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
