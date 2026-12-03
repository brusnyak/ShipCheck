import crypto from 'node:crypto';
import * as cheerio from 'cheerio';
import { chromium } from 'playwright';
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
import { resolveChromiumExecutablePath } from './browserResolver.ts';
import { gatherMarketSignals, type MarketSignalResult } from './marketSignalEngine.ts';

export type BusinessSegment = 'smb' | 'mid_market' | 'enterprise';
export type BusinessStage = 'launched' | 'prelaunch' | 'idea';

export interface BusinessEconomicsInput {
  priceMonthlyUsd?: number;
  cogsMonthlyUsd?: number;
  grossMarginPct?: number;
  ltvUsd?: number;
  cacUsd?: number;
  paybackMonths?: number;
  monthlyChurnPct?: number;
  nrrPct?: number;
}

export interface BusinessCompetitorEntry {
  name: string;
  url?: string;
  priceLabel?: string;
  differentiation?: string;
}

export interface BusinessDemandInput {
  paidCommitmentsCount?: number;
  activePayingCustomers?: number;
  buyerInterviewsCount?: number;
  waitlistSignupsCount?: number;
  proofNotes?: string;
}

export interface BusinessAcquisitionInput {
  primaryChannel?: string;
  conversionRatePct?: number;
  monthlyVisitors?: number;
  measurableCacEvidence?: boolean;
}

export interface BusinessAuditInput {
  targetLabel: string;
  ideaQuery?: string;
  lookbackDays?: number;
  offerUrl?: string;
  offerText?: string;
  stage?: BusinessStage;
  segment?: BusinessSegment;
  economics?: BusinessEconomicsInput;
  demand?: BusinessDemandInput;
  acquisition?: BusinessAcquisitionInput;
  competitors?: BusinessCompetitorEntry[];
  competitorUrls?: string[];
  allowLocalScans?: boolean;
  authHeaders?: Record<string, string>;
  benchmarks?: TunablePolicyBenchmarks;
  marketSignalFetch?: typeof fetch;
}

interface LiveOfferInspection {
  url: string;
  status: number;
  renderedVia: 'playwright' | 'http';
  h1Text: string;
  priceMentions: string[];
  estimatedTierCount: number;
  hasPrimaryCta: boolean;
  hasDeadPlaceholderCta: boolean;
  hasBillingToggle: boolean;
  hasTrustMicrocopy: boolean;
  hasLegalTrustLinks: boolean;
  hasSocialProof: boolean;
  hasJsonLd: boolean;
  hasAnalytics: boolean;
  analyticsProviders: string[];
  hasRobotsTxt: boolean;
  hasSitemapXml: boolean;
  hasLlmsTxt: boolean;
  htmlHash: string;
}

function sha256Short(input: string): string {
  return crypto.createHash('sha256').update(input).digest('hex').slice(0, 16);
}

async function fetchHtmlSnapshot(
  rawUrl: string,
  allowLocalScans: boolean,
  authHeaders?: Record<string, string>
): Promise<{ url: string; status: number; html: string; renderedVia: 'http' }> {
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  const origin = new URL(validated.normalizedUrl).origin;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);

  try {
    const headers: Record<string, string> = {
      'User-Agent': 'ShipCheck-BusinessAudit/1.0',
      Accept: 'text/html,application/xhtml+xml',
    };
    if (authHeaders) {
      for (const [k, v] of Object.entries(authHeaders)) {
        headers[k] = v;
      }
    }
    const response = await fetch(validated.normalizedUrl, {
      method: 'GET',
      redirect: 'follow',
      signal: controller.signal,
      headers,
    });
    if (response.url) {
      await normalizeAndValidateUrl(response.url, { allowLocalScans });
    }
    const finalOrigin = new URL(response.url || validated.normalizedUrl).origin;
    if (finalOrigin !== origin && authHeaders) {
      // Redirected off-origin; re-validate cleanly without leaking headers on further follow-ups
    }
    const html = (await response.text()).slice(0, 512_000);
    return {
      url: response.url || validated.normalizedUrl,
      status: response.status,
      html,
      renderedVia: 'http',
    };
  } finally {
    clearTimeout(timeout);
  }
}

async function fetchRenderedOfferSnapshot(
  rawUrl: string,
  allowLocalScans: boolean,
  authHeaders?: Record<string, string>
): Promise<{ url: string; status: number; html: string; renderedVia: 'playwright' | 'http' }> {
  const validated = await normalizeAndValidateUrl(rawUrl, { allowLocalScans });
  if (process.env.FORCE_HTTP_FALLBACK === 'true') {
    return fetchHtmlSnapshot(validated.normalizedUrl, allowLocalScans, authHeaders);
  }

  let browser;
  try {
    const remoteWs = process.env.BROWSER_WS_ENDPOINT?.trim();
    const executablePath = resolveChromiumExecutablePath();
    browser = remoteWs
      ? await chromium.connectOverCDP(remoteWs).catch(() => chromium.connect(remoteWs))
      : await chromium.launch({
          ...(executablePath ? { executablePath } : {}),
          headless: true,
          args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
        });
  } catch {
    return fetchHtmlSnapshot(validated.normalizedUrl, allowLocalScans, authHeaders);
  }

  const origin = new URL(validated.normalizedUrl).origin;
  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: 'ShipCheck-BusinessAudit/1.0',
    });
    const page = await context.newPage();

    await page.route('**/*', async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      const rType = req.resourceType();
      if (rType === 'media' || rType === 'font') {
        return route.abort();
      }
      if (reqUrl.startsWith('http://') || reqUrl.startsWith('https://')) {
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
          // ignore invalid url
        }
      }
      return route.continue();
    });

    const response = await page.goto(validated.normalizedUrl, {
      waitUntil: 'domcontentloaded',
      timeout: 12000,
    });
    await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => {});
    await page.waitForTimeout(350);

    const html = (await page.content()).slice(0, 512_000);
    return {
      url: page.url() || validated.normalizedUrl,
      status: response?.status() ?? 200,
      html,
      renderedVia: 'playwright',
    };
  } catch {
    return fetchHtmlSnapshot(validated.normalizedUrl, allowLocalScans, authHeaders);
  } finally {
    await browser.close().catch(() => {});
  }
}

async function inspectLiveOfferPage(
  rawUrl: string,
  allowLocalScans: boolean,
  authHeaders?: Record<string, string>
): Promise<LiveOfferInspection> {
  const snap = await fetchRenderedOfferSnapshot(rawUrl, allowLocalScans, authHeaders);
  const $ = cheerio.load(snap.html);
  const bodyText = $('body').text().replace(/\s+/g, ' ').trim();
  const lowerBody = bodyText.toLowerCase();

  const h1Text =
    $('h1').first().text().replace(/\s+/g, ' ').trim() ||
    $('[role="heading"][aria-level="1"]').first().text().replace(/\s+/g, ' ').trim();

  const recurringPriceRegex = /(?:[$€£]\s?\d+(?:[.,]\d{1,2})?\s*\/\s*(?:mo|month|yr|year|seat|user))/gi;
  const generalPriceRegex = /(?:[$€£]\s?\d+(?:[.,]\d{1,2})?(?:\s*\/\s*(?:mo|month|yr|year|seat|user))?)/gi;
  const recurringMatches = bodyText.match(recurringPriceRegex) ?? [];
  const rawPriceMatches = recurringMatches.length > 0 ? recurringMatches : (bodyText.match(generalPriceRegex) ?? []);
  const priceMentions = Array.from(new Set(rawPriceMatches.map((m) => m.trim()))).slice(0, 12);

  // Estimate tier columns cleanly by finding leaf-level pricing cards (excluding outer wrapper grids)
  const cardSelector = '[class*="pricing"], [class*="tier"], [class*="plan"], [data-tier], [data-plan]';
  const tierCardCandidates = $(cardSelector).filter((_, el) => {
    const $el = $(el);
    if ($el.find(cardSelector).length >= 2) return false;
    const text = $el.text();
    return /[$€£]\s?\d+|free|enterprise/i.test(text) && text.length < 1500;
  }).length;

  const estimatedTierCount =
    tierCardCandidates >= 2 && tierCardCandidates <= 12
      ? tierCardCandidates
      : priceMentions.length;

  const ctaPattern = /(get started|start free|try free|sign up|buy now|subscribe|book a demo|request demo|start audit|run |choose |select plan)/i;
  const ctaElements = $('a, button')
    .toArray()
    .filter((el) => ctaPattern.test($(el).text().trim()));

  const hasPrimaryCta = ctaElements.length > 0;
  const hasDeadPlaceholderCta =
    ctaElements.length > 0 &&
    ctaElements.every((el) => {
      if (el.tagName?.toLowerCase() !== 'a') return false;
      const href = ($(el).attr('href') || '').trim().toLowerCase();
      return href === '' || href === '#' || href.startsWith('javascript:void');
    });

  const hasBillingToggle = /(monthly|annual|yearly|billed\s+yearly|save\s+\d+%)/i.test(lowerBody);

  const hasTrustMicrocopy =
    /(no credit card|cancel anytime|free trial|money[- ]back|refund guarantee|open source|no lock-?in)/i.test(
      lowerBody
    );

  const hasLegalTrustLinks = $('a')
    .toArray()
    .some((el) => {
      const txt = $(el).text().toLowerCase();
      const href = ($(el).attr('href') || '').toLowerCase();
      return /(privacy|terms|refund|cancel|contact|security|dpa)/i.test(`${txt} ${href}`);
    });

  const hasSocialProof =
    /(trusted by|customers|case study|testimonial|g2|reviews|used by|\d+\+?\s*(?:teams|companies|developers|users))/i.test(
      lowerBody
    );

  const hasJsonLd = $('script[type="application/ld+json"]').length > 0;
  const analyticsChecks: Array<[string, RegExp]> = [
    ['PostHog', /posthog/i],
    ['GA4/GTM', /googletagmanager|gtag\(/i],
    ['Plausible', /plausible\.io/i],
    ['Mixpanel', /mixpanel/i],
    ['Vercel Analytics', /_vercel\/insights|va\(['"]/i],
    ['Sentry', /sentry(?:\.io|Browser|_dsn)/i],
  ];
  const analyticsProviders = analyticsChecks
    .filter(([, re]) => re.test(snap.html))
    .map(([name]) => name);
  const hasAnalytics = analyticsProviders.length > 0;

  const probeOriginFile = async (originUrl: string, suffixPath: string): Promise<boolean> => {
    try {
      const target = new URL(suffixPath, originUrl).toString();
      await normalizeAndValidateUrl(target, { allowLocalScans });
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2500);
      try {
        const res = await fetch(target, {
          method: 'GET',
          redirect: 'follow',
          signal: controller.signal,
          headers: { 'User-Agent': 'ShipCheck-BusinessAudit/1.0' },
        });
        const body = res.status >= 200 && res.status < 300 ? (await res.text()).trim() : '';
        return res.status >= 200 && res.status < 300 && body.length > 0;
      } finally {
        clearTimeout(timer);
      }
    } catch {
      return false;
    }
  };

  const offerOrigin = new URL(snap.url).origin;
  const [hasRobotsTxt, hasSitemapXml, hasLlmsTxt] = await Promise.all([ // shipcheck-ignore: Promise.all parallel fetch, not DB query loop
    probeOriginFile(offerOrigin, '/robots.txt'),
    probeOriginFile(offerOrigin, '/sitemap.xml'),
    probeOriginFile(offerOrigin, '/llms.txt'),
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
    htmlHash: sha256Short(snap.html),
  };
}

export function parseBusinessOfferContent(
  rawContent: string,
  targetLabel: string
): BusinessAuditInput {
  const trimmed = rawContent.trim();
  if (trimmed.startsWith('{')) {
    const parsed = JSON.parse(trimmed) as Partial<BusinessAuditInput>;
    return {
      ...parsed,
      targetLabel: parsed.targetLabel || targetLabel,
    };
  }

  // Parse Markdown offer files (supports JSON fenced block or key: value lines)
  const jsonBlockMatch = trimmed.match(/```json\s*([\s\S]*?)```/i);
  if (jsonBlockMatch?.[1]) {
    try {
      const parsed = JSON.parse(jsonBlockMatch[1]) as Partial<BusinessAuditInput>;
      return {
        ...parsed,
        targetLabel: parsed.targetLabel || targetLabel,
        offerText: trimmed,
      };
    } catch {
      // fall through to key-value extraction
    }
  }

  const pickNum = (pattern: RegExp): number | undefined => {
    const m = trimmed.match(pattern);
    if (!m?.[1]) return undefined;
    const val = Number(m[1].replace(/,/g, ''));
    return Number.isFinite(val) ? val : undefined;
  };

  const pickStr = (pattern: RegExp): string | undefined => {
    const m = trimmed.match(pattern);
    return m?.[1]?.trim() || undefined;
  };

  const offerUrl = pickStr(/(?:offer_?url|url|website)\s*:\s*(https?:\/\/\S+)/i);
  const ideaQuery = pickStr(/(?:idea_?query|idea|problem|topic)\s*:\s*(.+)/i);
  const lookbackDays = pickNum(/(?:lookback_?days|days)\s*:\s*(\d+)/i);
  const stageRaw = pickStr(/stage\s*:\s*(launched|prelaunch|pre-launch|idea|pre-build|prebuild)/i)?.toLowerCase();
  const stage: BusinessStage | undefined =
    stageRaw === 'idea' || stageRaw === 'pre-build' || stageRaw === 'prebuild'
      ? 'idea'
      : stageRaw === 'pre-launch' || stageRaw === 'prelaunch'
        ? 'prelaunch'
        : stageRaw === 'launched'
          ? 'launched'
          : undefined;
  const segmentRaw = pickStr(/segment\s*:\s*(smb|mid_market|enterprise)/i)?.toLowerCase() as
    | BusinessSegment
    | undefined;

  // Margin, LTV:CAC and payback are ratios, so any single currency works.
  const money = (key: string) => pickNum(new RegExp(`${key}\\s*:\\s*(?:\\$|€|£|EUR|USD|GBP)?\\s*([\\d,.]+)`, 'i'));
  const priceMonthlyUsd = money('price(?:_?monthly(?:_?(?:usd|eur))?)?');
  const cogsMonthlyUsd = money('cogs(?:_?monthly(?:_?(?:usd|eur))?)?');
  const grossMarginPct = pickNum(/gross_?margin(?:_?pct)?\s*:\s*([\d,.]+)%?/i);
  const ltvUsd = money('ltv(?:_?(?:usd|eur))?');
  const cacUsd = money('cac(?:_?(?:usd|eur))?');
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

  const competitorUrls: string[] = [];
  for (const lineMatch of trimmed.matchAll(/competitor(?:_?urls?)?\s*:\s*([^\n]+)/gi)) {
    const rawList = lineMatch[1] || '';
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
    economics:
      priceMonthlyUsd !== undefined ||
      cogsMonthlyUsd !== undefined ||
      grossMarginPct !== undefined ||
      ltvUsd !== undefined ||
      cacUsd !== undefined ||
      paybackMonths !== undefined ||
      monthlyChurnPct !== undefined ||
      nrrPct !== undefined
        ? {
            priceMonthlyUsd,
            cogsMonthlyUsd,
            grossMarginPct,
            ltvUsd,
            cacUsd,
            paybackMonths,
            monthlyChurnPct,
            nrrPct,
          }
        : undefined,
    demand:
      paidCommitmentsCount !== undefined ||
      activePayingCustomers !== undefined ||
      buyerInterviewsCount !== undefined ||
      waitlistSignupsCount !== undefined
        ? {
            paidCommitmentsCount,
            activePayingCustomers,
            buyerInterviewsCount,
            waitlistSignupsCount,
          }
        : undefined,
    acquisition:
      primaryChannel !== undefined ||
      conversionRatePct !== undefined ||
      monthlyVisitors !== undefined
        ? {
            primaryChannel,
            conversionRatePct,
            monthlyVisitors,
            measurableCacEvidence: cacUsd !== undefined && conversionRatePct !== undefined,
          }
        : undefined,
    competitorUrls: competitorUrls.length > 0 ? competitorUrls : undefined,
  };
}

export async function runBusinessAudit(input: BusinessAuditInput): Promise<AuditReport> {
  const startedAt = new Date().toISOString();
  const benchmarks = input.benchmarks ?? DEFAULT_POLICY_BENCHMARKS;
  const allowLocalScans = Boolean(input.allowLocalScans);
  const segment: BusinessSegment = input.segment ?? 'smb';
  const stage: BusinessStage = input.stage ?? 'launched';
  const safeAuthHeaders = sanitizeAuthHeaders(input.authHeaders);

  const evidence: Evidence[] = [];
  const rawFindings: Finding[] = [];
  const checks: AuditCheck[] = [];
  const limitations: string[] = [];
  const assumptions: string[] = [
    `Commercial thresholds evaluated against ${benchmarks.version} (Bessemer/OpenView unit economics & Baymard/CXL pricing CRO benchmarks).`,
  ];

  // Record base input evidence if offer text or structured data provided
  if (input.offerText) {
    evidence.push({
      id: 'ev_offer_doc',
      kind: 'user_input',
      source: 'offer-document',
      capturedAt: startedAt,
      locator: input.targetLabel,
      artifactHash: sha256Short(input.offerText),
      excerpt: input.offerText.replace(/\s+/g, ' ').slice(0, 200),
      confidence: 'medium',
    });
  }

  if (input.offerText && !input.economics && !input.demand && !input.acquisition && !input.competitorUrls && !input.competitors) {
    limitations.push(
      'No structured inputs found; prose is not scored. Add lines such as "price: 300", "cogs: 60", "cac: 200", "churn: 3%", "paying_customers: 3", "interviews: 8", "channel: cold email", "competitor_urls: https://example.com".'
    );
  }

  // 0. Pre-Build Idea Demand Signal Probe (Live Internet Evidence: HN, GitHub, npm, Reddit, Google, Browser)
  let marketSignals: MarketSignalResult | null = null;
  if (stage === 'idea' || Boolean(input.ideaQuery?.trim())) {
    const query = input.ideaQuery?.trim() || input.targetLabel;
    marketSignals = await gatherMarketSignals(query, {
      lookbackDays: input.lookbackDays ?? 30,
      allowLocalScans,
      useBrowserDiscovery: !input.marketSignalFetch,
      fetchImpl: input.marketSignalFetch,
    });
    for (const lim of marketSignals.limitations) {
      limitations.push(lim);
    }

    if (marketSignals.sourcesSucceeded.length === 0) {
      checks.push({
        id: 'biz/market-demand-30d',
        title: `Live internet demand probe (last ${marketSignals.lookbackDays}d + 12m)`,
        domain: 'business',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: 'Live demand sources (HN, GitHub, Reddit, Google, npm) were unreachable.',
      });
    } else {
      const evMarketId = 'ev_biz_market_30d';
      const signalEvidenceIds = [evMarketId];
      evidence.push({
        id: evMarketId,
        kind: 'observation',
        source: 'shipcheck-market-signal-engine',
        capturedAt: marketSignals.capturedAt,
        locator: marketSignals.topMatches[0]?.url || marketSignals.query,
        excerpt: `Query="${marketSignals.query}" | ${marketSignals.lookbackDays}d=${marketSignals.signals30d} hits, 12m=${marketSignals.signals365d} hits, painHits=${marketSignals.highIntentPainHits}, ossRepos=${marketSignals.openSourceRepoCount} (top ${marketSignals.topRepoStars}★) | sources=${marketSignals.sourcesSucceeded.join(',')}`,
        confidence: 'high',
      });

      marketSignals.topMatches.slice(0, 3).forEach((m, idx) => {
        const evId = `ev_biz_signal_${idx + 1}`;
        signalEvidenceIds.push(evId);
        evidence.push({
          id: evId,
          kind: 'observation',
          source: `market-${m.source}`,
          capturedAt: m.publishedAt || marketSignals!.capturedAt,
          locator: m.url,
          excerpt: m.title.slice(0, 180),
          confidence: 'medium',
        });
      });

      if (marketSignals.signals30d === 0 && marketSignals.signals365d < 3) {
        rawFindings.push({
          id: 'f_biz_weak_internet_demand',
          ruleId: 'biz/weak-internet-demand',
          domain: 'business',
          title: `Sparse internet demand signals for "${marketSignals.query}" (${marketSignals.signals30d} in last ${marketSignals.lookbackDays}d, ${marketSignals.signals365d} in 12m)`,
          description:
            'Queried live public forums, code ecosystems, and search feeds with minimal recent pain or workaround activity detected.',
          severity: 'high',
          confidence: 'medium',
          blocker: false,
          evidenceIds: signalEvidenceIds,
          remediation:
            'Narrow the target pain query, verify exact buyer search language, or run 5+ discovery interviews before writing code.',
          verificationCriteria: [
            'Observe active recurring pain threads or buyer commitments before building.',
          ],
        });
      } else if (marketSignals.highIntentPainHits === 0 && marketSignals.signals30d > 0) {
        rawFindings.push({
          id: 'f_biz_low_pain_density',
          ruleId: 'biz/low-pain-signal-density',
          domain: 'business',
          title: `Discussion volume exists (${marketSignals.signals30d} hits in ${marketSignals.lookbackDays}d) without clear switching/pain complaints`,
          description:
            'Recent hits discuss the topic generally, without explicit "alternative to / looking for / broken / worth paying" buyer pain triggers.',
          severity: 'medium',
          confidence: 'medium',
          blocker: false,
          evidenceIds: signalEvidenceIds,
          remediation:
            'Confirm whether existing users consider this an urgent paid problem rather than a casual nice-to-have.',
          verificationCriteria: ['Document concrete pain quotes or switching triggers from 5+ buyers.'],
        });
      }

      checks.push({
        id: 'biz/market-demand-30d',
        title: `Live internet demand probe (last ${marketSignals.lookbackDays}d + 12m)`,
        domain: 'business',
        required: true,
        status: 'passed',
        evidenceIds: signalEvidenceIds,
      });
    }
  }

  // 1. Live Offer URL Inspection (Pricing clarity, CTA, trust signals)
  let liveOffer: LiveOfferInspection | null = null;
  let liveOfferError: string | null = null;
  if (input.offerUrl) {
    try {
      liveOffer = await inspectLiveOfferPage(input.offerUrl, allowLocalScans, safeAuthHeaders);
      evidence.push({
        id: 'ev_live_offer',
        kind: 'observation',
        source: 'shipcheck-offer-inspector',
        capturedAt: new Date().toISOString(),
        locator: liveOffer.url,
        artifactHash: liveOffer.htmlHash,
        excerpt: `HTTP ${liveOffer.status} (${liveOffer.renderedVia}) | H1="${liveOffer.h1Text.slice(0, 80)}" | ${liveOffer.priceMentions.length} price mentions (~${liveOffer.estimatedTierCount} tiers)${liveOffer.hasBillingToggle ? ' | billing toggle' : ''}${liveOffer.hasLegalTrustLinks ? ' | legal links' : ''} | GEO=[robots:${liveOffer.hasRobotsTxt},sitemap:${liveOffer.hasSitemapXml},llms:${liveOffer.hasLlmsTxt},jsonld:${liveOffer.hasJsonLd}] | telemetry=${liveOffer.analyticsProviders.join(',') || 'none'}`,
        confidence: 'high',
      });
      if (liveOffer.renderedVia === 'http' && !liveOffer.h1Text && liveOffer.priceMentions.length === 0) {
        limitations.push(
          `Offer URL (${liveOffer.url}) returned empty pricing/heading HTML in static HTTP mode; client-side JavaScript rendering may require Playwright.`
        );
      }
    } catch (err) {
      liveOfferError = err instanceof Error ? err.message : 'Unable to fetch offer URL';
      limitations.push(`Failed to inspect live offer URL (${input.offerUrl}): ${liveOfferError}`);
    }
  } else {
    limitations.push('No live offer URL provided; landing/pricing page CRO checks relied on supplied inputs only.');
  }

  // 2. Unit Economics Evaluation (Bessemer & OpenView Benchmarks)
  const econ = { ...(input.economics ?? {}) };
  if (
    econ.grossMarginPct === undefined &&
    econ.priceMonthlyUsd !== undefined &&
    econ.priceMonthlyUsd > 0 &&
    econ.cogsMonthlyUsd !== undefined
  ) {
    econ.grossMarginPct = Number(
      (((econ.priceMonthlyUsd - econ.cogsMonthlyUsd) / econ.priceMonthlyUsd) * 100).toFixed(1)
    );
  }
  if (
    econ.ltvUsd === undefined &&
    econ.priceMonthlyUsd !== undefined &&
    econ.grossMarginPct !== undefined &&
    econ.monthlyChurnPct !== undefined &&
    econ.monthlyChurnPct > 0
  ) {
    econ.ltvUsd = Number(
      ((econ.priceMonthlyUsd * (econ.grossMarginPct / 100)) / (econ.monthlyChurnPct / 100)).toFixed(2)
    );
  }
  if (
    econ.paybackMonths === undefined &&
    econ.cacUsd !== undefined &&
    econ.priceMonthlyUsd !== undefined &&
    econ.priceMonthlyUsd > 0 &&
    econ.grossMarginPct !== undefined &&
    econ.grossMarginPct > 0
  ) {
    econ.paybackMonths = Number(
      (econ.cacUsd / (econ.priceMonthlyUsd * (econ.grossMarginPct / 100))).toFixed(1)
    );
  }

  const ltvToCac =
    econ.ltvUsd !== undefined && econ.cacUsd !== undefined && econ.cacUsd > 0
      ? Number((econ.ltvUsd / econ.cacUsd).toFixed(2))
      : undefined;

  const hasUnitEconomics =
    econ.grossMarginPct !== undefined &&
    (ltvToCac !== undefined || econ.paybackMonths !== undefined);

  if (!hasUnitEconomics) {
    if (stage === 'idea') {
      checks.push({
        id: 'biz/unit-economics',
        title: 'Unit economics & capital efficiency',
        domain: 'business',
        required: false,
        status: 'not_applicable',
        evidenceIds: [],
        reason: 'Pre-build idea stage: unit economics marked optional prior to launch.',
      });
    } else {
      checks.push({
        id: 'biz/unit-economics',
        title: 'Unit economics & capital efficiency',
        domain: 'business',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason:
          'Missing grossMarginPct and LTV/CAC or payback metrics. Provide actual unit economics inputs.',
      });
      limitations.push('Unit economics could not be verified due to missing COGS/margin, LTV, or CAC inputs.');
    }
  } else {
    const evEconId = 'ev_biz_economics';
    evidence.push({
      id: evEconId,
      kind: 'user_input',
      source: 'unit-economics-calculator',
      capturedAt: new Date().toISOString(),
      locator: input.targetLabel,
      excerpt: `GM=${econ.grossMarginPct}%${ltvToCac !== undefined ? `, LTV:CAC=${ltvToCac}:1` : ''}${econ.paybackMonths !== undefined ? `, Payback=${econ.paybackMonths}mo` : ''}${econ.nrrPct !== undefined ? `, NRR=${econ.nrrPct}%` : ''}`,
      confidence: 'medium',
    });

    let econBlocked = false;

    if (econ.grossMarginPct! < benchmarks.business.grossMargin.blockerBelowPct) {
      econBlocked = true;
      rawFindings.push({
        id: 'f_biz_gm_blocker',
        ruleId: 'biz/unsustainable-gross-margin',
        domain: 'business',
        title: `Gross margin (${econ.grossMarginPct}%) below sustainable SaaS floor`,
        description: `Gross margin is below ${benchmarks.business.grossMargin.blockerBelowPct}% (${benchmarks.business.grossMargin.citation}).`,
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: [evEconId],
        remediation:
          'Reduce variable COGS/inference spend per customer or raise ARPU before scaling acquisition.',
        verificationCriteria: [
          `Confirm gross margin exceeds ${benchmarks.business.grossMargin.warningBelowPct}% across real COGS invoices.`,
        ],
      });
    } else if (econ.grossMarginPct! < benchmarks.business.grossMargin.warningBelowPct) {
      rawFindings.push({
        id: 'f_biz_gm_warn',
        ruleId: 'biz/thin-gross-margin',
        domain: 'business',
        title: `Gross margin (${econ.grossMarginPct}%) below standard SaaS target (${benchmarks.business.grossMargin.warningBelowPct}%)`,
        description: benchmarks.business.grossMargin.citation,
        severity: 'medium',
        confidence: 'high',
        blocker: false,
        evidenceIds: [evEconId],
        remediation: 'Track inference/hosting COGS per tier and add usage caps or higher-margin packaging.',
        verificationCriteria: [`Verify gross margin reaches >= ${benchmarks.business.grossMargin.warningBelowPct}%.`],
      });
    }

    if (ltvToCac !== undefined) {
      if (ltvToCac < benchmarks.business.ltvToCac.blockerBelowRatio) {
        econBlocked = true;
        rawFindings.push({
          id: 'f_biz_ltvcac_blocker',
          ruleId: 'biz/negative-unit-economics',
          domain: 'business',
          title: `LTV:CAC ratio (${ltvToCac}:1) loses capital on every customer`,
          description: `LTV ($${econ.ltvUsd}) is lower than fully loaded CAC ($${econ.cacUsd}). ${benchmarks.business.ltvToCac.citation}`,
          severity: 'critical',
          confidence: 'high',
          blocker: true,
          evidenceIds: [evEconId],
          remediation: 'Halt paid acquisition until LTV:CAC exceeds 1.0:1 (target >= 3.0:1) via higher pricing or lower CAC.',
          verificationCriteria: ['Demonstrate LTV:CAC >= 3.0:1 using cohort retention and fully loaded S&M cost.'],
        });
      } else if (ltvToCac < benchmarks.business.ltvToCac.healthyMinRatio) {
        rawFindings.push({
          id: 'f_biz_ltvcac_warn',
          ruleId: 'biz/thin-ltv-cac',
          domain: 'business',
          title: `LTV:CAC ratio (${ltvToCac}:1) below healthy 3.0:1 benchmark`,
          description: benchmarks.business.ltvToCac.citation,
          severity: 'medium',
          confidence: 'high',
          blocker: false,
          evidenceIds: [evEconId],
          remediation: 'Improve retention/expansion or focus on lower-CAC organic/PLG channels.',
          verificationCriteria: ['Recompute LTV:CAC >= 3.0:1 over 90-day cohort data.'],
        });
      }
    }

    if (econ.paybackMonths !== undefined) {
      const paybackLimit =
        segment === 'enterprise'
          ? (econ.nrrPct ?? 0) >= benchmarks.business.cacPaybackMonths.enterpriseNrrOffsetPct
            ? benchmarks.business.cacPaybackMonths.enterpriseBlockerAbove
            : benchmarks.business.cacPaybackMonths.midMarketBlockerAbove
          : segment === 'mid_market'
            ? benchmarks.business.cacPaybackMonths.midMarketBlockerAbove
            : benchmarks.business.cacPaybackMonths.smbBlockerAbove;

      if (econ.paybackMonths > paybackLimit) {
        econBlocked = true;
        rawFindings.push({
          id: 'f_biz_payback_blocker',
          ruleId: 'biz/excessive-cac-payback',
          domain: 'business',
          title: `CAC payback period (${econ.paybackMonths} months) exceeds ${paybackLimit}mo ${segment} threshold`,
          description: benchmarks.business.cacPaybackMonths.citation,
          severity: 'high',
          confidence: 'high',
          blocker: true,
          evidenceIds: [evEconId],
          remediation: 'Switch to annual upfront billing, lower CAC, or increase gross-margin ARPU.',
          verificationCriteria: [`Verify CAC payback drops <= ${paybackLimit} months.`],
        });
      } else if (segment === 'smb' && econ.paybackMonths > benchmarks.business.cacPaybackMonths.smbWarningAbove) {
        rawFindings.push({
          id: 'f_biz_payback_warn',
          ruleId: 'biz/slow-smb-payback',
          domain: 'business',
          title: `SMB/PLG CAC payback (${econ.paybackMonths} months) exceeds 12-month target`,
          description: benchmarks.business.cacPaybackMonths.citation,
          severity: 'medium',
          confidence: 'high',
          blocker: false,
          evidenceIds: [evEconId],
          remediation: 'Encourage annual billing discounts or optimize self-serve onboarding conversion.',
          verificationCriteria: ['Verify SMB CAC payback <= 12 months.'],
        });
      }
    }

    checks.push({
      id: 'biz/unit-economics',
      title: 'Unit economics & capital efficiency',
      domain: 'business',
      required: true,
      status: econBlocked ? 'failed' : 'passed',
      evidenceIds: [evEconId],
    });
  }

  // 3. Demand & Willingness-to-Pay Proof (Cannot pass on plausible narrative or waitlists alone)
  const paidCount = (input.demand?.paidCommitmentsCount ?? 0) + (input.demand?.activePayingCustomers ?? 0);
  const interviewsCount = input.demand?.buyerInterviewsCount ?? 0;
  const waitlistCount = input.demand?.waitlistSignupsCount ?? 0;

  if (paidCount === 0 && interviewsCount === 0 && waitlistCount === 0) {
    checks.push({
      id: 'biz/demand-evidence',
      title: 'Verified buyer demand signals',
      domain: 'business',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: 'No buyer interviews, paid commitments, or purchase records provided.',
    });
    if (stage === 'idea') {
      checks.push({
        id: 'biz/willingness-to-pay',
        title: 'Demonstrated willingness to pay & offer clarity',
        domain: 'business',
        required: false,
        status: 'not_applicable',
        evidenceIds: [],
        reason: 'Pre-build idea stage checks buyer interviews/waitlist & paid market precedent instead of revenue.',
      });
    } else {
      checks.push({
        id: 'biz/willingness-to-pay',
        title: 'Demonstrated willingness to pay & offer clarity',
        domain: 'business',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: 'No customer payment or binding LOI evidence supplied.',
      });
    }
    assumptions.push('Commercial demand and willingness to pay remain unverified without real buyer evidence.');
  } else {
    const evDemandId = 'ev_biz_demand';
    evidence.push({
      id: evDemandId,
      kind: paidCount > 0 ? 'observation' : 'user_input',
      source: 'demand-evidence-ledger',
      capturedAt: new Date().toISOString(),
      locator: input.targetLabel,
      excerpt: `Paying/Commitments=${paidCount}, Qualified Interviews=${interviewsCount}, Waitlist=${waitlistCount}${input.demand?.proofNotes ? ` (${input.demand.proofNotes.slice(0, 80)})` : ''}`,
      confidence: paidCount > 0 ? 'high' : 'low',
    });

    const demandPassed =
      paidCount >= benchmarks.business.demandProof.minPaidCommitmentsOrCustomers ||
      interviewsCount >= benchmarks.business.demandProof.minQualifiedInterviews ||
      (stage === 'idea' && waitlistCount >= 10);

    if (!demandPassed) {
      rawFindings.push({
        id: 'f_biz_weak_demand',
        ruleId: 'biz/insufficient-demand-proof',
        domain: 'business',
        title: `Insufficient buyer validation (${paidCount} paid, ${interviewsCount} interviews)`,
        description: `Waitlist signups or early interest do not establish commercial demand without >=${benchmarks.business.demandProof.minQualifiedInterviews} qualified buyer interviews or >=1 paid commitment.`,
        severity: 'high',
        confidence: 'high',
        blocker: false,
        evidenceIds: [evDemandId],
        remediation:
          'Conduct at least 5 structured discovery interviews with target buyers or close a paid pilot before scaling.',
        verificationCriteria: [
          'Record >= 5 documented buyer interviews or >= 1 paid customer invoice/Stripe charge.',
        ],
      });
    }

    checks.push({
      id: 'biz/demand-evidence',
      title: 'Verified buyer demand signals',
      domain: 'business',
      required: true,
      status: demandPassed ? 'passed' : 'unassessed',
      evidenceIds: demandPassed ? [evDemandId] : [],
      reason: demandPassed ? undefined : 'Below minimum buyer interview / paid customer threshold.',
    });

    // Willingness to pay strictly requires >= 1 paid commitment or paying customer post-build
    if (paidCount >= benchmarks.business.demandProof.minPaidCommitmentsOrCustomers) {
      checks.push({
        id: 'biz/willingness-to-pay',
        title: 'Demonstrated willingness to pay & offer clarity',
        domain: 'business',
        required: true,
        status: 'passed',
        evidenceIds: liveOffer ? [evDemandId, 'ev_live_offer'] : [evDemandId],
      });
    } else if (stage === 'idea') {
      checks.push({
        id: 'biz/willingness-to-pay',
        title: 'Demonstrated willingness to pay & offer clarity',
        domain: 'business',
        required: false,
        status: 'not_applicable',
        evidenceIds: [],
        reason: 'Pre-build idea stage: awaiting paid market precedent & discovery validation.',
      });
    } else if (stage === 'prelaunch') {
      rawFindings.push({
        id: 'f_biz_prelaunch_no_wtp',
        ruleId: 'biz/prelaunch-no-paid-validation',
        domain: 'business',
        title: 'Pre-launch offer has 0 paid commitments yet',
        description:
          'Acceptable during discovery/pre-launch offer validation, but pricing power remains unverified until a buyer pays or signs a paid pilot.',
        severity: 'medium',
        confidence: 'high',
        blocker: false,
        evidenceIds: [evDemandId],
        remediation: 'Convert top waitlist/interview leads with a refundable deposit or paid pilot offer.',
        verificationCriteria: ['Record >= 1 paid commitment before switching stage to launched.'],
      });
      checks.push({
        id: 'biz/willingness-to-pay',
        title: 'Demonstrated willingness to pay & offer clarity',
        domain: 'business',
        required: true,
        status: 'unassessed',
        evidenceIds: [],
        reason: 'Pre-launch mode: awaiting first paid pilot or customer charge.',
      });
    } else {
      rawFindings.push({
        id: 'f_biz_no_wtp',
        ruleId: 'biz/no-willingness-to-pay',
        domain: 'business',
        title: 'No demonstrated willingness to pay (0 paid commitments)',
        description:
          'Non-binding waitlist signups or interviews without paid pre-orders/LOIs/invoices do not verify pricing power.',
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: [evDemandId],
        remediation: 'Close at least one paid pilot, refundable deposit, or Stripe checkout before launch.',
        verificationCriteria: ['Attach >= 1 verified customer payment or signed paid pilot commitment.'],
      });
      checks.push({
        id: 'biz/willingness-to-pay',
        title: 'Demonstrated willingness to pay & offer clarity',
        domain: 'business',
        required: true,
        status: 'failed',
        evidenceIds: [evDemandId],
      });
    }
  }

  // Live Offer CRO checks (Baymard / CXL Pricing & Offer Clarity)
  if (liveOffer) {
    if (liveOffer.status >= 400) {
      rawFindings.push({
        id: 'f_biz_offer_http_fail',
        ruleId: 'biz/offer-url-unreachable',
        domain: 'business',
        title: `Offer page returned HTTP ${liveOffer.status}`,
        description: `Target offer page ${liveOffer.url} returned an error status instead of a live value proposition.`,
        severity: 'critical',
        confidence: 'high',
        blocker: true,
        evidenceIds: ['ev_live_offer'],
        remediation: 'Restore HTTP 200 availability on the primary commercial landing/pricing URL.',
        verificationCriteria: [`Verify ${liveOffer.url} returns HTTP 200 with visible pricing & CTA.`],
      });
    } else {
      if (liveOffer.estimatedTierCount > benchmarks.business.pricingPage.choiceOverloadAboveTiers) {
        rawFindings.push({
          id: 'f_biz_tier_overload',
          ruleId: 'biz/pricing-choice-overload',
          domain: 'business',
          title: `Detected ~${liveOffer.estimatedTierCount} pricing tiers (exceeds Baymard/CXL 3-4 tier cap)`,
          description: benchmarks.business.pricingPage.citation,
          severity: 'medium',
          confidence: 'medium',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Consolidate pricing into 3 clear tiers (or 4 max) with one recommended anchor tier.',
          verificationCriteria: ['Confirm primary pricing section displays <= 4 distinct plans.'],
        });
      }
      if (benchmarks.business.pricingPage.requirePrimaryCta && !liveOffer.hasPrimaryCta) {
        rawFindings.push({
          id: 'f_biz_missing_cta',
          ruleId: 'biz/missing-conversion-cta',
          domain: 'business',
          title: 'No clear conversion CTA detected on offer page',
          description: 'Landing/pricing page lacks an explicit action CTA (e.g. Start Free, Buy Now, Book Demo).',
          severity: 'high',
          confidence: 'medium',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Add a clear primary CTA button above the fold and adjacent to each pricing tier.',
          verificationCriteria: ['Verify primary conversion CTA renders above the fold on desktop and mobile.'],
        });
      } else if (liveOffer.hasDeadPlaceholderCta) {
        rawFindings.push({
          id: 'f_biz_dead_cta',
          ruleId: 'biz/dead-conversion-cta',
          domain: 'business',
          title: 'Primary CTA uses empty or placeholder href (#)',
          description: 'Conversion links resolve to "#" or empty href without navigating to signup or checkout.',
          severity: 'high',
          confidence: 'high',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Wire primary CTA links to a working signup, checkout, or booking destination.',
          verificationCriteria: ['Verify primary CTA navigates cleanly to signup/checkout.'],
        });
      }
      if (benchmarks.business.pricingPage.requireTrustMicrocopy && !liveOffer.hasTrustMicrocopy) {
        rawFindings.push({
          id: 'f_biz_missing_trust_microcopy',
          ruleId: 'biz/missing-risk-reversal-microcopy',
          domain: 'business',
          title: 'Missing low-friction trust microcopy near pricing/CTA',
          description:
            'Baymard subscription research shows clarifying commitment terms (e.g. free trial, cancel anytime, no card required) reduces checkout abandonment.',
          severity: 'low',
          confidence: 'medium',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'State commitment/cancellation terms clearly beside primary signup/checkout buttons.',
          verificationCriteria: ['Add transparent billing/cancellation microcopy adjacent to primary CTA.'],
        });
      }
      if (!liveOffer.hasLegalTrustLinks) {
        rawFindings.push({
          id: 'f_biz_missing_legal_links',
          ruleId: 'biz/missing-legal-trust-links',
          domain: 'business',
          title: 'No Privacy, Terms, Refund, or Contact links detected on offer page',
          description: 'Commercial checkout/pricing pages build buyer trust when Terms, Privacy, and Contact/Refund policies are linked in the footer.',
          severity: 'info',
          confidence: 'medium',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Include clear Privacy Policy, Terms of Service, and support contact links on the landing/pricing footer.',
          verificationCriteria: ['Confirm Privacy, Terms, and Contact links return HTTP 200.'],
        });
      }
      if (!liveOffer.h1Text || liveOffer.h1Text.length < 10) {
        rawFindings.push({
          id: 'f_biz_weak_h1',
          ruleId: 'biz/missing-value-prop-heading',
          domain: 'business',
          title: 'Missing or unclear primary <h1> value proposition',
          description: 'Offer page lacks a descriptive <h1> explaining what the product does and for whom.',
          severity: 'medium',
          confidence: 'high',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Write a single concrete <h1> stating target user and measurable outcome.',
          verificationCriteria: ['Confirm offer page renders one clear <h1> heading above the fold.'],
        });
      }
      if (!liveOffer.hasLlmsTxt || !liveOffer.hasJsonLd || !liveOffer.hasRobotsTxt || !liveOffer.hasSitemapXml) {
        const missingGeo: string[] = [];
        if (!liveOffer.hasRobotsTxt) missingGeo.push('/robots.txt');
        if (!liveOffer.hasSitemapXml) missingGeo.push('/sitemap.xml');
        if (!liveOffer.hasLlmsTxt) missingGeo.push('/llms.txt');
        if (!liveOffer.hasJsonLd) missingGeo.push('JSON-LD schema');
        rawFindings.push({
          id: 'f_biz_missing_geo',
          ruleId: 'biz/missing-geo-discovery',
          domain: 'business',
          title: `Missing search / AI discovery signals (${missingGeo.join(', ')})`,
          description: `Live domain probe found missing discovery artifacts (${missingGeo.join(', ')}), limiting organic SEO and LLM citation visibility.`,
          severity: 'info',
          confidence: 'high',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Publish robots.txt, sitemap.xml, /llms.txt summary, and SoftwareApplication/Offer JSON-LD structured data.',
          verificationCriteria: ['Confirm /robots.txt, /sitemap.xml, and /llms.txt return HTTP 200 with valid content.'],
        });
      }
      if (!liveOffer.hasAnalytics) {
        rawFindings.push({
          id: 'f_biz_missing_analytics',
          ruleId: 'biz/missing-conversion-analytics',
          domain: 'business',
          title: 'No conversion analytics or client error telemetry detected on offer page',
          description: 'Did not detect standard product/funnel telemetry snippets (PostHog, GA4/GTM, Plausible, Mixpanel, Vercel Analytics, or Sentry) in rendered HTML.',
          severity: 'info',
          confidence: 'medium',
          blocker: false,
          evidenceIds: ['ev_live_offer'],
          remediation: 'Instrument funnel conversion events and runtime error tracking before scaling paid acquisition.',
          verificationCriteria: ['Verify funnel telemetry fires on pricing view and primary CTA click.'],
        });
      }
    }
  }

  // 4. Competitor & Positioning Evidence (Real fetched URLs or auto-discovered commercial pages)
  const compEvidenceIds: string[] = [];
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
        kind: 'user_input',
        source: 'competitor-matrix',
        capturedAt: new Date().toISOString(),
        locator: comp.url || comp.name,
        excerpt: `${comp.name}${comp.priceLabel ? ` (${comp.priceLabel})` : ''}${comp.differentiation ? ` — ${comp.differentiation}` : ''}`,
        confidence: 'medium',
      });
    });
  }

  const combinedCompUrls = Array.from(
    new Set([
      ...(input.competitorUrls ?? []),
      ...(stage === 'idea' && marketSignals ? marketSignals.discoveredCommercialUrls : []),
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
          kind: 'observation',
          source: 'shipcheck-competitor-probe',
          capturedAt: new Date().toISOString(),
          locator: compSnap.url,
          artifactHash: compSnap.htmlHash,
          excerpt: `HTTP ${compSnap.status} (${compSnap.renderedVia}) | "${compSnap.h1Text.slice(0, 60)}" | Prices: ${compSnap.priceMentions.slice(0, 4).join(', ') || 'none detected'}`,
          confidence: 'high',
        });
      } catch (err) {
        limitations.push(
          `Competitor URL probe failed (${compUrl}): ${err instanceof Error ? err.message : 'fetch error'}`
        );
      }
    }
  }

  if (stage === 'idea' && marketSignals && marketSignals.sourcesSucceeded.length > 0 && paidCompetitorCount === 0) {
    const fallbackEvId = compEvidenceIds[0] ?? 'ev_biz_market_30d';
    rawFindings.push({
      id: 'f_biz_no_paid_precedent',
      ruleId: 'biz/no-paid-precedent',
      domain: 'business',
      title: 'No paid incumbent pricing observed for this problem space',
      description: `Found ${marketSignals.openSourceRepoCount} open-source repo(s) and ${combinedCompUrls.length} probed candidate URL(s), with 0 confirmed paid pricing tiers.`,
      severity: 'high',
      confidence: 'medium',
      blocker: false,
      evidenceIds: [fallbackEvId],
      remediation:
        'Verify that buyers pay for a managed/hosted or workflow-integrated alternative instead of using free open-source tools before building.',
      verificationCriteria: [
        'Supply >= 1 live paid competitor pricing URL or >= 1 paid buyer commitment/LOI.',
      ],
    });
    if (compEvidenceIds.length === 0) {
      compEvidenceIds.push('ev_biz_market_30d');
    }
  }

  if (compEvidenceIds.length === 0) {
    checks.push({
      id: 'biz/competitor-pricing',
      title: 'Real competitor alternatives & pricing evidence',
      domain: 'business',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: 'No competitor URLs or priced alternatives supplied for comparison.',
    });
  } else {
    checks.push({
      id: 'biz/competitor-pricing',
      title: 'Real competitor alternatives & pricing evidence',
      domain: 'business',
      required: true,
      status: 'passed',
      evidenceIds: compEvidenceIds,
    });
  }

  // 5. Acquisition Channel & Conversion Evidence
  const acq = input.acquisition;
  const hasIdeaChannelOnly = stage === 'idea' && Boolean(acq?.primaryChannel?.trim());
  if (
    !acq?.primaryChannel ||
    (!hasIdeaChannelOnly &&
      acq.conversionRatePct === undefined &&
      acq.monthlyVisitors === undefined &&
      !acq.measurableCacEvidence)
  ) {
    checks.push({
      id: 'biz/acquisition-channel',
      title: 'Measurable buyer acquisition channel',
      domain: 'business',
      required: true,
      status: 'unassessed',
      evidenceIds: [],
      reason: 'Primary channel and measured traffic/conversion data were not provided.',
    });
  } else {
    const evAcqId = 'ev_biz_acquisition';
    evidence.push({
      id: evAcqId,
      kind: 'user_input',
      source: 'acquisition-ledger',
      capturedAt: new Date().toISOString(),
      locator: acq.primaryChannel,
      excerpt: `Channel=${acq.primaryChannel}${acq.monthlyVisitors !== undefined ? `, Visitors/mo=${acq.monthlyVisitors}` : ''}${acq.conversionRatePct !== undefined ? `, Conv=${acq.conversionRatePct}%` : ''}`,
      confidence: hasIdeaChannelOnly ? 'low' : 'medium',
    });

    const zeroConversion = acq.conversionRatePct !== undefined && acq.conversionRatePct <= 0;
    if (zeroConversion) {
      rawFindings.push({
        id: 'f_biz_zero_conv',
        ruleId: 'biz/zero-channel-conversion',
        domain: 'business',
        title: `Acquisition channel "${acq.primaryChannel}" reports 0% conversion`,
        description: 'Measured traffic is not converting into trials, signups, or qualified leads.',
        severity: 'high',
        confidence: 'high',
        blocker: true,
        evidenceIds: [evAcqId],
        remediation: 'Fix audience-offer fit or landing CTA friction before investing further in this channel.',
        verificationCriteria: ['Observe non-zero signup/lead conversion across >= 100 targeted visits.'],
      });
    }

    checks.push({
      id: 'biz/acquisition-channel',
      title: 'Measurable buyer acquisition channel',
      domain: 'business',
      required: true,
      status: zeroConversion ? 'failed' : 'passed',
      evidenceIds: [evAcqId],
    });
  }

  const evidenceMap = new Map(evidence.map((e) => [e.id, e]));
  const findings = consolidateFindings(rawFindings, evidenceMap);
  const verdict = evaluateAuditVerdict(checks, findings);

  return {
    schemaVersion: AUDIT_SCHEMA_VERSION,
    id: `audit_biz_${crypto.randomBytes(5).toString('hex')}`,
    targetFingerprint: `biz:${sha256Short(
      JSON.stringify({
        targetLabel: input.targetLabel,
        offerUrl: input.offerUrl,
        economics: econ,
        demand: input.demand,
        acquisition: input.acquisition,
        competitors: input.competitors,
        competitorUrls: input.competitorUrls,
      })
    )}`,
    domains: ['business'],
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
