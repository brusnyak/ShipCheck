import type { DatabaseSync } from 'node:sqlite';
import {
  IssueCategory,
  IssueSeverity,
  PlanTier,
  ScanMode,
  ScanStatus,
  SubscriptionStatus,
  TriggerType,
} from '../types.ts';

function isoMinutesAgo(minutes: number): string {
  return new Date(Date.now() - minutes * 60 * 1000).toISOString();
}

function isoDaysFromNow(days: number): string {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

interface SeedIssue {
  id: string;
  category: IssueCategory;
  severity: IssueSeverity;
  title: string;
  description: string;
  remediation: string;
  pageUrl: string;
  evidence: Record<string, unknown>;
}

interface SeedScan {
  id: string;
  shareSlug: string;
  ownerId: string;
  projectId: string | null;
  isPublic: boolean;
  targetUrl: string;
  triggerType: TriggerType;
  scanMode: ScanMode;
  score: number;
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  pagesScanned: number;
  durationMs: number;
  minutesAgo: number;
  passedChecks: string[];
  issues: SeedIssue[];
}

export interface SeedData {
  users: Array<{
    uid: string;
    email: string;
    displayName: string;
    plan: PlanTier;
    subscriptionStatus: SubscriptionStatus;
    stripeCustomerId: string | null;
    stripeSubscriptionId: string | null;
    currentPeriodEnd: string | null;
    createdAt: string;
  }>;
  projects: Array<{
    id: string;
    ownerId: string;
    name: string;
    targetUrl: string;
    webhookToken: string;
    minScoreGate: number;
    createdAt: string;
  }>;
  scans: SeedScan[];
}

export function getSeedDataset(): SeedData {
  const users = [
    {
      uid: 'seed_trader4u_free',
      email: 'email.trader4u@gmail.com',
      displayName: 'Trader4U',
      plan: PlanTier.AUDIT,
      subscriptionStatus: SubscriptionStatus.NONE,
      stripeCustomerId: null,
      stripeSubscriptionId: null,
      currentPeriodEnd: null,
      createdAt: isoMinutesAgo(60 * 24 * 12),
    },
    {
      uid: 'seed_demetro_pro',
      email: 'demetro.by@gmail.com',
      displayName: 'Demetro',
      plan: PlanTier.PRO,
      subscriptionStatus: SubscriptionStatus.ACTIVE,
      stripeCustomerId: 'cus_seed_demetro_pro',
      stripeSubscriptionId: 'sub_seed_demetro_pro',
      currentPeriodEnd: isoDaysFromNow(27),
      createdAt: isoMinutesAgo(60 * 24 * 45),
    },
    {
      uid: 'seed_alex_base',
      email: 'alex.rivera@acme-launch.dev',
      displayName: 'Alex Rivera',
      plan: PlanTier.BASE,
      subscriptionStatus: SubscriptionStatus.ACTIVE,
      stripeCustomerId: 'cus_seed_alex_base',
      stripeSubscriptionId: 'sub_seed_alex_base',
      currentPeriodEnd: isoDaysFromNow(18),
      createdAt: isoMinutesAgo(60 * 24 * 28),
    },
    {
      uid: 'seed_maya_audit',
      email: 'maya.chen@indieforge.io',
      displayName: 'Maya Chen',
      plan: PlanTier.AUDIT,
      subscriptionStatus: SubscriptionStatus.NONE,
      stripeCustomerId: null,
      stripeSubscriptionId: null,
      currentPeriodEnd: null,
      createdAt: isoMinutesAgo(60 * 24 * 9),
    },
  ];

  const projects = [
    // Free Audit user (1/1 project used)
    {
      id: 'proj_trader4u_web',
      ownerId: 'seed_trader4u_free',
      name: 'Trader4U Markets Dashboard',
      targetUrl: 'https://trader4u-staging.vercel.app',
      webhookToken: 'sc_wh_trader4u_01a9f8c2d3e4b5a69788',
      minScoreGate: 80,
      createdAt: isoMinutesAgo(60 * 24 * 10),
    },
    // Pro user (3/25 projects)
    {
      id: 'proj_demetro_console',
      ownerId: 'seed_demetro_pro',
      name: 'Demetro Cloud Console',
      targetUrl: 'https://app.demetro.dev',
      webhookToken: 'sc_wh_demetro_console_9b41e7f2a0c812',
      minScoreGate: 90,
      createdAt: isoMinutesAgo(60 * 24 * 40),
    },
    {
      id: 'proj_demetro_checkout',
      ownerId: 'seed_demetro_pro',
      name: 'Demetro Checkout & Billing',
      targetUrl: 'https://checkout.demetro.dev',
      webhookToken: 'sc_wh_demetro_checkout_4e82c1d9a7b3f5',
      minScoreGate: 85,
      createdAt: isoMinutesAgo(60 * 24 * 32),
    },
    {
      id: 'proj_demetro_docs',
      ownerId: 'seed_demetro_pro',
      name: 'Demetro Docs & API Portal',
      targetUrl: 'https://docs.demetro.dev',
      webhookToken: 'sc_wh_demetro_docs_7c19f3a2e6b0d8',
      minScoreGate: 85,
      createdAt: isoMinutesAgo(60 * 24 * 20),
    },
    // Base user (2/5 projects)
    {
      id: 'proj_acme_marketing',
      ownerId: 'seed_alex_base',
      name: 'Acme Launchpad Marketing',
      targetUrl: 'https://acme-launch.dev',
      webhookToken: 'sc_wh_acme_mkt_8821b4f903c2a1d7',
      minScoreGate: 80,
      createdAt: isoMinutesAgo(60 * 24 * 24),
    },
    {
      id: 'proj_acme_waitlist',
      ownerId: 'seed_alex_base',
      name: 'Acme Early Access App',
      targetUrl: 'https://beta.acme-launch.dev',
      webhookToken: 'sc_wh_acme_beta_5592e1a4c8d7b2e0',
      minScoreGate: 75,
      createdAt: isoMinutesAgo(60 * 24 * 14),
    },
    // Second Audit user (1/1 project)
    {
      id: 'proj_indieforge_studio',
      ownerId: 'seed_maya_audit',
      name: 'IndieForge Portfolio',
      targetUrl: 'https://indieforge.io',
      webhookToken: 'sc_wh_indie_4420f8a1c3d9b7e2',
      minScoreGate: 80,
      createdAt: isoMinutesAgo(60 * 24 * 8),
    },
  ];

  const scans: SeedScan[] = [
    // Demetro Pro: Grade A (latest webhook deploy on Cloud Console)
    {
      id: 'scan_seed_demetro_01',
      shareSlug: 'dm96console',
      ownerId: 'seed_demetro_pro',
      projectId: 'proj_demetro_console',
      isPublic: true,
      targetUrl: 'https://app.demetro.dev',
      triggerType: TriggerType.WEBHOOK,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 98,
      grade: 'A',
      pagesScanned: 8,
      durationMs: 4210,
      minutesAgo: 18,
      passedChecks: [
        'Zero uncaught runtime or console errors',
        'All crawled routes and API requests returned 2xx/3xx',
        'All rendered images and static assets loaded cleanly',
        'Mobile viewport (390×844) rendered with zero horizontal overflow',
        'Title, meta description, and OpenGraph tags verified',
      ],
      issues: [
        {
          id: 'iss_seed_dm_01',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.INFO,
          title: 'Strict Content-Security-Policy report-uri recommended',
          description: 'CSP is present, but adding report-to / report-uri telemetry helps monitor blocked script violations in production.',
          remediation: 'Append a report-to directive to your edge Content-Security-Policy header.',
          pageUrl: 'https://app.demetro.dev',
          evidence: { header: 'content-security-policy', status: 'present-without-reporting' },
        },
      ],
    },
    // Demetro Pro: Private staging scan on Checkout (Grade B)
    {
      id: 'scan_seed_demetro_02',
      shareSlug: 'dm86chkout',
      ownerId: 'seed_demetro_pro',
      projectId: 'proj_demetro_checkout',
      isPublic: false,
      targetUrl: 'https://checkout.demetro.dev',
      triggerType: TriggerType.WEBHOOK,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 86,
      grade: 'B',
      pagesScanned: 6,
      durationMs: 3890,
      minutesAgo: 42,
      passedChecks: [
        'Zero uncaught runtime or console errors',
        'All crawled routes and API requests returned 2xx/3xx',
        'All rendered images and static assets loaded cleanly',
        'Mobile viewport (390×844) rendered with zero horizontal overflow',
      ],
      issues: [
        {
          id: 'iss_seed_dm_02',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Missing meta description on /pricing',
          description: 'Sub-route /pricing lacks a dedicated <meta name="description"> tag.',
          remediation: 'Add a unique 120–155 character meta description for the pricing route.',
          pageUrl: 'https://checkout.demetro.dev/pricing',
          evidence: { tag: 'meta[name="description"]' },
        },
        {
          id: 'iss_seed_dm_03',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.WARNING,
          title: 'Missing X-Content-Type-Options header on /pricing',
          description: 'Edge cache response omitted X-Content-Type-Options: nosniff.',
          remediation: 'Apply X-Content-Type-Options: nosniff globally in Vercel/CDN headers.',
          pageUrl: 'https://checkout.demetro.dev/pricing',
          evidence: { missingHeader: 'x-content-type-options' },
        },
      ],
    },
    // Demetro Pro: Docs Grade A
    {
      id: 'scan_seed_demetro_03',
      shareSlug: 'dm93docs',
      ownerId: 'seed_demetro_pro',
      projectId: 'proj_demetro_docs',
      isPublic: true,
      targetUrl: 'https://docs.demetro.dev',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 93,
      grade: 'A',
      pagesScanned: 10,
      durationMs: 5120,
      minutesAgo: 95,
      passedChecks: [
        'Zero uncaught runtime or console errors',
        'All crawled routes and API requests returned 2xx/3xx',
        'All rendered images and static assets loaded cleanly',
        'Mobile viewport (390×844) rendered with zero horizontal overflow',
        'HTTPS and baseline security response headers verified',
      ],
      issues: [
        {
          id: 'iss_seed_dm_04',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Missing og:image on /docs/webhooks',
          description: 'Documentation subpage lacks an OpenGraph image preview tag.',
          remediation: 'Configure a default og:image fallback in your docs layout head.',
          pageUrl: 'https://docs.demetro.dev/docs/webhooks',
          evidence: { ogTitle: true, ogImage: false },
        },
      ],
    },
    // Demetro Pro: Caught broken PR deploy earlier (Grade F)
    {
      id: 'scan_seed_demetro_04',
      shareSlug: 'dm46prgate',
      ownerId: 'seed_demetro_pro',
      projectId: 'proj_demetro_checkout',
      isPublic: true,
      targetUrl: 'https://pr-142-checkout.demetro.dev',
      triggerType: TriggerType.WEBHOOK,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 46,
      grade: 'F',
      pagesScanned: 4,
      durationMs: 3140,
      minutesAgo: 210,
      passedChecks: [
        'Title, meta description, and OpenGraph tags verified',
        'HTTPS and baseline security response headers verified',
      ],
      issues: [
        {
          id: 'iss_seed_dm_05',
          category: IssueCategory.NETWORK,
          severity: IssueSeverity.CRITICAL,
          title: 'Failed fetch request (HTTP 502) on /api/stripe/prices',
          description: 'Checkout client call to /api/stripe/prices returned HTTP 502 Bad Gateway.',
          remediation: 'Verify STRIPE_SECRET_KEY in staging environment variables and upstream handler error handling.',
          pageUrl: 'https://pr-142-checkout.demetro.dev',
          evidence: { status: 502, url: 'https://pr-142-checkout.demetro.dev/api/stripe/prices' },
        },
        {
          id: 'iss_seed_dm_06',
          category: IssueCategory.CONSOLE,
          severity: IssueSeverity.CRITICAL,
          title: 'Uncaught TypeError: Cannot read properties of undefined (reading "unit_amount")',
          description: 'Pricing card component crashed during hydration when price payload returned 502.',
          remediation: 'Guard missing price objects with fallback state and React ErrorBoundary.',
          pageUrl: 'https://pr-142-checkout.demetro.dev',
          evidence: { type: 'pageerror', message: 'Cannot read properties of undefined (reading "unit_amount")' },
        },
        {
          id: 'iss_seed_dm_07',
          category: IssueCategory.MOBILE,
          severity: IssueSeverity.CRITICAL,
          title: 'Mobile horizontal overflow (148px)',
          description: 'At 390×844 viewport, comparison table scrollWidth (538px) exceeds clientWidth (390px).',
          remediation: 'Wrap the pricing comparison table in overflow-x-auto and add min-w-0 on grid children.',
          pageUrl: 'https://pr-142-checkout.demetro.dev',
          evidence: { viewport: '390x844', scrollWidth: 538, clientWidth: 390, overflowPx: 148 },
        },
      ],
    },
    // Extra Demetro monthly scans for realistic Pro usage (5 total here -> 5/300)
    {
      id: 'scan_seed_demetro_05',
      shareSlug: 'dm91stage',
      ownerId: 'seed_demetro_pro',
      projectId: 'proj_demetro_console',
      isPublic: false,
      targetUrl: 'https://staging.demetro.dev',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 91,
      grade: 'A',
      pagesScanned: 7,
      durationMs: 4050,
      minutesAgo: 480,
      passedChecks: [
        'Zero uncaught runtime or console errors',
        'All crawled routes and API requests returned 2xx/3xx',
        'All rendered images and static assets loaded cleanly',
        'Mobile viewport (390×844) rendered with zero horizontal overflow',
        'HTTPS and baseline security response headers verified',
      ],
      issues: [
        {
          id: 'iss_seed_dm_08',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Missing meta description on /settings',
          description: 'Staging settings route lacks a meta description tag.',
          remediation: 'Add <meta name="description"> or noindex metadata for authenticated routes.',
          pageUrl: 'https://staging.demetro.dev/settings',
          evidence: { tag: 'meta[name="description"]' },
        },
        {
          id: 'iss_seed_dm_09',
          category: IssueCategory.SEO,
          severity: IssueSeverity.INFO,
          title: 'Incomplete OpenGraph social preview tags',
          description: 'Staging route omits og:image.',
          remediation: 'Include default og:image in root HTML.',
          pageUrl: 'https://staging.demetro.dev/settings',
          evidence: { ogTitle: true, ogImage: false },
        },
      ],
    },

    // Trader4U Freebie (AUDIT plan: 1/1 project, 6/10 scans this month!)
    {
      id: 'scan_seed_trader4u_01',
      shareSlug: 'tr73market',
      ownerId: 'seed_trader4u_free',
      projectId: 'proj_trader4u_web',
      isPublic: true,
      targetUrl: 'https://trader4u-staging.vercel.app',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.HTTP_CHEERIO,
      score: 73,
      grade: 'C',
      pagesScanned: 2,
      durationMs: 740,
      minutesAgo: 32,
      passedChecks: [
        'No unguarded inline script exceptions detected',
        'All probed routes and endpoints returned 2xx/3xx',
        'All inspected image assets resolved cleanly',
      ],
      issues: [
        {
          id: 'iss_seed_tr_01',
          category: IssueCategory.MOBILE,
          severity: IssueSeverity.CRITICAL,
          title: 'Fixed-width container (640px) risks mobile overflow',
          description: 'Detected fixed CSS width "width: 640px" on ticker strip which exceeds a 390px mobile viewport.',
          remediation: 'Use w-full max-w-full overflow-x-auto on the market ticker wrapper.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { cssRule: 'width: 640px', viewportWidth: 390 },
        },
        {
          id: 'iss_seed_tr_02',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Missing meta description',
          description: 'No <meta name="description"> tag found in document head.',
          remediation: 'Add a concise <meta name="description"> describing the dashboard.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { tag: 'meta[name="description"]' },
        },
        {
          id: 'iss_seed_tr_03',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.INFO,
          title: 'No Content-Security-Policy header detected',
          description: 'Adding a Content-Security-Policy header strengthens protection against XSS.',
          remediation: 'Configure a baseline Content-Security-Policy header in vercel.json.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { missingHeader: 'content-security-policy' },
        },
      ],
    },
    {
      id: 'scan_seed_trader4u_02',
      shareSlug: 'tr84charts',
      ownerId: 'seed_trader4u_free',
      projectId: 'proj_trader4u_web',
      isPublic: true,
      targetUrl: 'https://trader4u-staging.vercel.app',
      triggerType: TriggerType.WEBHOOK,
      scanMode: ScanMode.HTTP_CHEERIO,
      score: 84,
      grade: 'B',
      pagesScanned: 2,
      durationMs: 620,
      minutesAgo: 155,
      passedChecks: [
        'No unguarded inline script exceptions detected',
        'All probed routes and endpoints returned 2xx/3xx',
        'All inspected image assets resolved cleanly',
        'Viewport meta tag and responsive layout rules verified',
      ],
      issues: [
        {
          id: 'iss_seed_tr_04',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.WARNING,
          title: 'Missing X-Content-Type-Options header',
          description: 'Response lacks "X-Content-Type-Options: nosniff" MIME-sniffing protection.',
          remediation: 'Add "X-Content-Type-Options: nosniff" in response headers.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { missingHeader: 'x-content-type-options' },
        },
        {
          id: 'iss_seed_tr_05',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Missing meta description',
          description: 'No <meta name="description"> tag found in document head.',
          remediation: 'Add a concise <meta name="description"> tag.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { tag: 'meta[name="description"]' },
        },
        {
          id: 'iss_seed_tr_06',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.INFO,
          title: 'No Content-Security-Policy header detected',
          description: 'Baseline CSP header is absent.',
          remediation: 'Configure a baseline Content-Security-Policy header.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { missingHeader: 'content-security-policy' },
        },
      ],
    },
    {
      id: 'scan_seed_trader4u_03',
      shareSlug: 'tr41broken',
      ownerId: 'seed_trader4u_free',
      projectId: 'proj_trader4u_web',
      isPublic: true,
      targetUrl: 'https://trader4u-staging.vercel.app/watchlist',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.HTTP_CHEERIO,
      score: 41,
      grade: 'F',
      pagesScanned: 2,
      durationMs: 890,
      minutesAgo: 320,
      passedChecks: ['HTTPS and baseline security response headers verified'],
      issues: [
        {
          id: 'iss_seed_tr_07',
          category: IssueCategory.NETWORK,
          severity: IssueSeverity.CRITICAL,
          title: 'API endpoint returned HTTP 500',
          description: 'Client fetch call to /api/quotes/live returned HTTP 500.',
          remediation: 'Add upstream quote provider fallback and handle HTTP 500 states gracefully.',
          pageUrl: 'https://trader4u-staging.vercel.app/watchlist',
          evidence: { status: 500, url: 'https://trader4u-staging.vercel.app/api/quotes/live' },
        },
        {
          id: 'iss_seed_tr_08',
          category: IssueCategory.BROKEN_ASSET,
          severity: IssueSeverity.CRITICAL,
          title: 'Broken image asset (HTTP 404)',
          description: 'Image asset /assets/sparkline-placeholder.png returned HTTP 404.',
          remediation: 'Verify the image path exists in public/assets.',
          pageUrl: 'https://trader4u-staging.vercel.app/watchlist',
          evidence: { status: 404, src: 'https://trader4u-staging.vercel.app/assets/sparkline-placeholder.png' },
        },
        {
          id: 'iss_seed_tr_09',
          category: IssueCategory.CONSOLE,
          severity: IssueSeverity.CRITICAL,
          title: 'Uncaught runtime throw detected in inline script',
          description: 'Inline bootstrap script throws when window.__INITIAL_QUOTES__ is null.',
          remediation: 'Provide an empty array fallback before mapping quotes.',
          pageUrl: 'https://trader4u-staging.vercel.app/watchlist',
          evidence: { source: 'inline-script-static-check' },
        },
      ],
    },
    {
      id: 'scan_seed_trader4u_04',
      shareSlug: 'tr89v1',
      ownerId: 'seed_trader4u_free',
      projectId: 'proj_trader4u_web',
      isPublic: true,
      targetUrl: 'https://trader4u-staging.vercel.app',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.HTTP_CHEERIO,
      score: 89,
      grade: 'B',
      pagesScanned: 2,
      durationMs: 530,
      minutesAgo: 610,
      passedChecks: [
        'No unguarded inline script exceptions detected',
        'All probed routes and endpoints returned 2xx/3xx',
        'All inspected image assets resolved cleanly',
        'Viewport meta tag and responsive layout rules verified',
      ],
      issues: [
        {
          id: 'iss_seed_tr_10',
          category: IssueCategory.SEO,
          severity: IssueSeverity.WARNING,
          title: 'Incomplete OpenGraph tags',
          description: 'Missing og:image reduces preview quality on social platforms.',
          remediation: 'Add <meta property="og:image"> to head.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { ogTitle: true, ogImage: false },
        },
      ],
    },
    {
      id: 'scan_seed_trader4u_05',
      shareSlug: 'tr91v0',
      ownerId: 'seed_trader4u_free',
      projectId: 'proj_trader4u_web',
      isPublic: true,
      targetUrl: 'https://trader4u-staging.vercel.app',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.HTTP_CHEERIO,
      score: 91,
      grade: 'A',
      pagesScanned: 2,
      durationMs: 495,
      minutesAgo: 980,
      passedChecks: [
        'No unguarded inline script exceptions detected',
        'All probed routes and endpoints returned 2xx/3xx',
        'All inspected image assets resolved cleanly',
        'Viewport meta tag and responsive layout rules verified',
        'HTTPS and baseline security response headers verified',
      ],
      issues: [
        {
          id: 'iss_seed_tr_11',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.INFO,
          title: 'No Content-Security-Policy header detected',
          description: 'Baseline CSP header is absent.',
          remediation: 'Add a Content-Security-Policy response header.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { missingHeader: 'content-security-policy' },
        },
      ],
    },
    {
      id: 'scan_seed_trader4u_06',
      shareSlug: 'tr78init',
      ownerId: 'seed_trader4u_free',
      projectId: 'proj_trader4u_web',
      isPublic: true,
      targetUrl: 'https://trader4u-staging.vercel.app',
      triggerType: TriggerType.WEBHOOK,
      scanMode: ScanMode.HTTP_CHEERIO,
      score: 78,
      grade: 'C',
      pagesScanned: 2,
      durationMs: 680,
      minutesAgo: 1420,
      passedChecks: [
        'No unguarded inline script exceptions detected',
        'All probed routes and endpoints returned 2xx/3xx',
      ],
      issues: [
        {
          id: 'iss_seed_tr_12',
          category: IssueCategory.BROKEN_ASSET,
          severity: IssueSeverity.CRITICAL,
          title: 'Broken og:image asset (HTTP 404)',
          description: 'OpenGraph preview image returned 404.',
          remediation: 'Upload og-preview.png to public/.',
          pageUrl: 'https://trader4u-staging.vercel.app',
          evidence: { status: 404 },
        },
      ],
    },

    // Alex Base Plan: Public Showcase Scans
    {
      id: 'scan_seed_acme_01',
      shareSlug: 'ac88launch',
      ownerId: 'seed_alex_base',
      projectId: 'proj_acme_marketing',
      isPublic: true,
      targetUrl: 'https://acme-launch.dev',
      triggerType: TriggerType.WEBHOOK,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 88,
      grade: 'B',
      pagesScanned: 5,
      durationMs: 2810,
      minutesAgo: 64,
      passedChecks: [
        'Zero uncaught runtime or console errors',
        'All crawled routes and API requests returned 2xx/3xx',
        'All rendered images and static assets loaded cleanly',
        'Mobile viewport (390×844) rendered with zero horizontal overflow',
      ],
      issues: [
        {
          id: 'iss_seed_ac_01',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.WARNING,
          title: 'Missing X-Content-Type-Options header',
          description: 'Static landing page response omitted X-Content-Type-Options: nosniff.',
          remediation: 'Add X-Content-Type-Options: nosniff in hosting headers config.',
          pageUrl: 'https://acme-launch.dev',
          evidence: { missingHeader: 'x-content-type-options' },
        },
      ],
    },
    // Maya Audit Plan: Grade A Showcase Scan
    {
      id: 'scan_seed_indie_01',
      shareSlug: 'if95studio',
      ownerId: 'seed_maya_audit',
      projectId: 'proj_indieforge_studio',
      isPublic: true,
      targetUrl: 'https://indieforge.io',
      triggerType: TriggerType.MANUAL,
      scanMode: ScanMode.PLAYWRIGHT,
      score: 95,
      grade: 'A',
      pagesScanned: 2,
      durationMs: 1940,
      minutesAgo: 112,
      passedChecks: [
        'Zero uncaught runtime or console errors',
        'All crawled routes and API requests returned 2xx/3xx',
        'All rendered images and static assets loaded cleanly',
        'Mobile viewport (390×844) rendered with zero horizontal overflow',
        'Title, meta description, and OpenGraph tags verified',
      ],
      issues: [
        {
          id: 'iss_seed_if_01',
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.INFO,
          title: 'No Content-Security-Policy header detected',
          description: 'Adding a CSP header strengthens XSS mitigation.',
          remediation: 'Configure a baseline Content-Security-Policy header.',
          pageUrl: 'https://indieforge.io',
          evidence: { missingHeader: 'content-security-policy' },
        },
      ],
    },
  ];
  return { users, projects, scans };
}

export function seedDatabaseIfEmpty(db: DatabaseSync): void {
  const existingUsers = db.prepare('SELECT COUNT(*) AS cnt FROM users').get() as { cnt: number };
  if (Number(existingUsers?.cnt ?? 0) > 0) {
    return;
  }

  const { users, projects, scans } = getSeedDataset();

  const insertUser = db.prepare(`
    INSERT INTO users (
      uid, email, display_name, plan, subscription_status,
      stripe_customer_id, stripe_subscription_id, current_period_end,
      created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertProject = db.prepare(`
    INSERT INTO projects (
      id, owner_id, name, target_url, webhook_token, min_score_gate, created_at, updated_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);

  const insertScan = db.prepare(`
    INSERT INTO scan_runs (
      id, share_slug, owner_id, project_id, is_public, target_url,
      status, trigger_type, scan_mode, score, grade, summary_json,
      pages_scanned, duration_ms, error_message, created_at, started_at, completed_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?)
  `);

  const insertIssue = db.prepare(`
    INSERT INTO scan_issues (
      id, scan_run_id, category, severity, title, description, remediation, page_url, evidence_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  db.exec('BEGIN IMMEDIATE');
  try {
    for (const u of users) {
      insertUser.run(
        u.uid,
        u.email,
        u.displayName,
        u.plan,
        u.subscriptionStatus,
        u.stripeCustomerId,
        u.stripeSubscriptionId,
        u.currentPeriodEnd,
        u.createdAt,
        u.createdAt
      );
    }

    for (const p of projects) {
      insertProject.run(
        p.id,
        p.ownerId,
        p.name,
        p.targetUrl,
        p.webhookToken,
        p.minScoreGate,
        p.createdAt,
        p.createdAt
      );
    }

    for (const s of scans) {
      const createdAt = isoMinutesAgo(s.minutesAgo);
      const startedAt = isoMinutesAgo(s.minutesAgo);
      const completedAt = new Date(new Date(createdAt).getTime() + s.durationMs).toISOString();
      const summary = {
        criticalCount: s.issues.filter((i) => i.severity === IssueSeverity.CRITICAL).length,
        warningCount: s.issues.filter((i) => i.severity === IssueSeverity.WARNING).length,
        infoCount: s.issues.filter((i) => i.severity === IssueSeverity.INFO).length,
        passedChecks: s.passedChecks,
      };

      insertScan.run(
        s.id,
        s.shareSlug,
        s.ownerId,
        s.projectId,
        s.isPublic ? 1 : 0,
        s.targetUrl,
        ScanStatus.COMPLETED,
        s.triggerType,
        s.scanMode,
        s.score,
        s.grade,
        JSON.stringify(summary),
        s.pagesScanned,
        s.durationMs,
        createdAt,
        startedAt,
        completedAt
      );

      for (const issue of s.issues) {
        insertIssue.run(
          issue.id,
          s.id,
          issue.category,
          issue.severity,
          issue.title,
          issue.description,
          issue.remediation,
          issue.pageUrl,
          JSON.stringify(issue.evidence),
          completedAt
        );
      }
    }

    db.exec('COMMIT');
  } catch (err) {
    db.exec('ROLLBACK');
    throw err;
  }
}
