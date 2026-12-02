import { chromium, type Browser, type Page } from 'playwright';
import { listHeaderNames } from '../security/headers.ts';
import { normalizeAndValidateUrl } from '../security/ssrf.ts';
import {
  A11yAuditSummary,
  IssueCategory,
  IssueSeverity,
  LinkAuditSummary,
  MediaAuditSummary,
  MediaProbeItem,
  ScanIssueInput,
  ScreenshotEvidence,
  WebVitalsSummary,
} from '../types.ts';
import { resolveChromiumExecutablePath } from './browserResolver.ts';
import { auditSecurityHeaders, detectExposedClientSecrets, detectTechStack } from './checks.ts';
import {
  inspectMediaCandidate,
  probeLinksBatch,
  probeRobotsAndSitemap,
  type RawMediaCandidate,
} from './mediaProbe.ts';

export class PlaywrightLaunchError extends Error {
  constructor(message: string, cause?: unknown) {
    super(message, { cause });
    this.name = 'PlaywrightLaunchError';
  }
}

export interface EngineAuditResult {
  issues: ScanIssueInput[];
  passedChecks: string[];
  pagesScanned: number;
  screenshots?: ScreenshotEvidence[];
  detectedStack?: string[];
  unassessedCategories?: IssueCategory[];
  webVitals?: WebVitalsSummary;
  mediaSummary?: MediaAuditSummary;
  linkSummary?: LinkAuditSummary;
  a11ySummary?: A11yAuditSummary;
  authHeaderNamesUsed?: string[];
}

export type ProgressCallback = (
  step: string,
  label: string,
  progressPct: number,
  pagesScanned: number
) => void;

const DEFAULT_MAX_PAGES = 4;

async function captureCompactScreenshot(page: Page): Promise<string | null> {
  try {
    const buffer = await page.screenshot({
      type: 'jpeg',
      quality: 52,
      fullPage: false,
      timeout: 5000,
    });
    if (buffer.byteLength > 180 * 1024) {
      return null;
    }
    return `data:image/jpeg;base64,${buffer.toString('base64')}`;
  } catch {
    return null;
  }
}

export async function runPlaywrightAudit(
  targetUrl: string,
  options: {
    allowLocalScans?: boolean;
    maxPages?: number;
    authHeaders?: Record<string, string>;
    probeMedia?: boolean;
    onProgress?: ProgressCallback;
  } = {}
): Promise<EngineAuditResult> {
  const maxPages = options.maxPages ?? (Number(process.env.MAX_PAGES_PER_SCAN) || DEFAULT_MAX_PAGES);
  const probeMedia = options.probeMedia !== false;
  let browser: Browser;

  const remoteWs = process.env.BROWSER_WS_ENDPOINT?.trim();
  try {
    if (remoteWs) {
      try {
        browser = await chromium.connectOverCDP(remoteWs);
      } catch {
        browser = await chromium.connect(remoteWs);
      }
    } else {
      const executablePath = resolveChromiumExecutablePath();
      browser = await chromium.launch({
        headless: true,
        ...(executablePath ? { executablePath } : {}),
        args: [
          '--no-sandbox',
          '--disable-setuid-sandbox',
          '--disable-dev-shm-usage',
          '--disable-gpu',
          '--disable-extensions',
        ],
      });
    }
  } catch (err) {
    throw new PlaywrightLaunchError('Headless Chromium is unavailable in this environment.', err);
  }

  const issues: ScanIssueInput[] = [];
  const screenshots: ScreenshotEvidence[] = [];
  const dedupeKeys = new Set<string>();
  const addIssue = (issue: ScanIssueInput) => {
    const key = `${issue.category}:${issue.severity}:${issue.title}:${issue.pageUrl}`;
    if (!dedupeKeys.has(key)) {
      dedupeKeys.add(key);
      issues.push(issue);
    }
  };

  const visited = new Set<string>();
  const queue: string[] = [targetUrl];
  const origin = new URL(targetUrl).origin;
  let detectedStack: string[] = [];

  let consoleIssuesCount = 0;
  let networkIssuesCount = 0;
  let brokenAssetCount = 0;
  let mobileIssuesCount = 0;
  let seoIssuesCount = 0;
  let securityIssuesCount = 0;

  const collectedMediaItems: MediaProbeItem[] = [];
  const collectedLinks: Array<{ url: string; sourcePage: string }> = [];
  let insecureMediaDevicesContext = false;
  let webVitals: WebVitalsSummary | undefined;
  let totalUncompressedAssets = 0;
  const a11yTotals: A11yAuditSummary = {
    missingAltCount: 0,
    unlabeledControlsCount: 0,
    missingFormLabelsCount: 0,
    missingMainLandmark: false,
    headingSkipsCount: 0,
  };

  try {
    const context = await browser.newContext({
      viewport: { width: 1280, height: 800 },
      userAgent: 'ShipCheckBot/1.0 (+https://shipcheck.dev)',
    });

    await context.addInitScript(() => {
      const vitals = { lcpMs: null as number | null, cls: 0 };
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            vitals.lcpMs = Math.round(entry.startTime);
          }
        }).observe({ type: 'largest-contentful-paint', buffered: true });
      } catch {
        // unsupported
      }
      try {
        new PerformanceObserver((list) => {
          for (const entry of list.getEntries() as Array<PerformanceEntry & { hadRecentInput?: boolean; value?: number }>) {
            if (!entry.hadRecentInput && typeof entry.value === 'number') {
              vitals.cls += entry.value;
            }
          }
        }).observe({ type: 'layout-shift', buffered: true });
      } catch {
        // unsupported
      }
      (window as unknown as { __shipcheckVitals?: typeof vitals }).__shipcheckVitals = vitals;
    });

    const page = await context.newPage();
    const scannerSuppressedUrls = new Set<string>();

    // Enforce SSRF validation in browser requests, keep auth headers strictly same-origin,
    // and bound media binary fetches with Range requests so memory stays low while testing real playback
    await page.route('**/*', async (route) => {
      const req = route.request();
      const reqUrl = req.url();
      const resourceType = req.resourceType();

      if (resourceType === 'font') {
        scannerSuppressedUrls.add(reqUrl);
        return route.abort();
      }

      if (reqUrl.startsWith('http://') || reqUrl.startsWith('https://')) {
        try {
          await normalizeAndValidateUrl(reqUrl, { allowLocalScans: options.allowLocalScans });
        } catch {
          scannerSuppressedUrls.add(reqUrl);
          return route.abort();
        }
      }

      if (resourceType === 'media' && !probeMedia) {
        return route.abort();
      }

      const headers: Record<string, string> = { ...req.headers() };
      let modified = false;

      if (options.authHeaders) {
        try {
          if (new URL(reqUrl).origin === origin) {
            for (const [k, v] of Object.entries(options.authHeaders)) {
              headers[k] = v;
            }
            modified = true;
          }
        } catch {
          // ignore
        }
      }

      if (
        resourceType === 'media' &&
        !headers.range &&
        !headers.Range &&
        !/\.(m3u8|mpd)(?:\?|$)/i.test(reqUrl)
      ) {
        headers.Range = 'bytes=0-65535';
        modified = true;
      }

      return route.continue(modified ? { headers } : undefined);
    });

    while (queue.length > 0 && visited.size < maxPages) {
      const currentUrl = queue.shift()!;
      if (visited.has(currentUrl)) continue;

      try {
        await normalizeAndValidateUrl(currentUrl, { allowLocalScans: options.allowLocalScans });
      } catch {
        continue;
      }

      visited.add(currentUrl);
      const pageIndex = visited.size;
      const pct = Math.min(82, 22 + Math.round((pageIndex / maxPages) * 52));
      options.onProgress?.(
        'crawling',
        `Auditing page ${pageIndex}/${maxPages}: ${new URL(currentUrl).pathname || '/'}`,
        pct,
        pageIndex
      );

      const pageErrors: string[] = [];
      const consoleErrors: string[] = [];
      const failedRequests: Array<{ url: string; errorText: string }> = [];
      const failedResponses: Array<{ url: string; status: number; resourceType: string }> = [];
      const seenResponseUrls = new Set<string>();

      const onPageError = (err: Error) => {
        pageErrors.push(err.message || String(err));
      };
      const onConsole = (msg: { type: () => string; text: () => string }) => {
        if (msg.type() === 'error') {
          consoleErrors.push(msg.text());
        }
      };
      const onRequestFailed = (req: { url: () => string; failure: () => { errorText: string } | null }) => {
        failedRequests.push({ url: req.url(), errorText: req.failure()?.errorText || '' });
      };
      const onResponse = (res: {
        url: () => string;
        status: () => number;
        headers: () => Record<string, string>;
        request: () => { resourceType: () => string };
      }) => {
        const status = res.status();
        const url = res.url();
        const rType = res.request().resourceType();
        if (status >= 400 && !url.endsWith('/favicon.ico')) {
          failedResponses.push({ url, status, resourceType: rType });
        } else if (
          status === 200 &&
          !seenResponseUrls.has(url) &&
          (rType === 'document' || rType === 'script' || rType === 'stylesheet')
        ) {
          seenResponseUrls.add(url);
          const hdrs = res.headers();
          const len = Number(hdrs['content-length'] || 0);
          if (len > 50_000 && !hdrs['content-encoding']) {
            totalUncompressedAssets += 1;
            addIssue({
              category: IssueCategory.NETWORK,
              severity: IssueSeverity.INFO,
              title: `Uncompressed ${rType} payload (${Math.round(len / 1024)} KB)`,
              description: `${url} was delivered (${Math.round(len / 1024)} KB) without gzip or brotli compression.`,
              remediation: 'Enable brotli or gzip compression at your CDN or reverse proxy.',
              pageUrl: currentUrl,
              evidence: { ruleId: 'perf/uncompressed-asset', confidence: 'high', url, bytes: len, resourceType: rType },
            });
          }
        }
      };

      page.on('pageerror', onPageError);
      page.on('console', onConsole);
      page.on('requestfailed', onRequestFailed);
      page.on('response', onResponse);

      try {
        await page.setViewportSize({ width: 1280, height: 800 });
        const mainResponse = await page
          .goto(currentUrl, { waitUntil: 'networkidle', timeout: 15000 })
          .catch(async () => page.goto(currentUrl, { waitUntil: 'domcontentloaded', timeout: 15000 }));

        await page.waitForTimeout(550);

        if (mainResponse) {
          const status = mainResponse.status();
          if (status >= 400) {
            networkIssuesCount += 1;
            addIssue({
              category: IssueCategory.NETWORK,
              severity: IssueSeverity.CRITICAL,
              title: `Page returned HTTP ${status}`,
              description: `Navigating to ${currentUrl} returned an error status code (${status}).`,
              remediation: 'Verify the route handler, deployment routing rules, and server logs for unhandled exceptions.',
              pageUrl: currentUrl,
              evidence: { status, url: currentUrl },
            });
          }

          if (pageIndex === 1) {
            const headers = mainResponse.headers();
            const headerIssues = auditSecurityHeaders(headers, currentUrl);
            for (const secIssue of headerIssues) {
              securityIssuesCount += 1;
              addIssue(secIssue);
            }
            const htmlContent = await page.content().catch(() => '');
            detectedStack = detectTechStack(htmlContent, headers);
            const secretIssues = detectExposedClientSecrets(htmlContent, currentUrl);
            for (const secIssue of secretIssues) {
              securityIssuesCount += 1;
              addIssue(secIssue);
            }
          }
        }

        // Interactive non-destructive click probe on page 1 (detect broken tabs/buttons/JS click crashes)
        if (pageIndex === 1) {
          const safeSelectors = await page.evaluate(() => {
            const candidates = Array.from(
              document.querySelectorAll('button, [role="tab"]')
            ) as HTMLElement[];
            const destructive = /delete|remove|destroy|sign out|log out|logout|pay|checkout|buy|purchase|submit|unsubscribe|reset/i;
            const out: string[] = [];
            candidates.forEach((el, idx) => {
              if (out.length >= 3) return;
              const rect = el.getBoundingClientRect();
              const text = (el.innerText || el.getAttribute('aria-label') || '').trim();
              if (
                rect.width > 0 &&
                rect.height > 0 &&
                text.length > 0 &&
                !destructive.test(text) &&
                !(el as HTMLButtonElement).disabled
              ) {
                el.setAttribute('data-shipcheck-probe-idx', String(idx));
                out.push(`[data-shipcheck-probe-idx="${idx}"]`);
              }
            });
            return out;
          });

          for (const sel of safeSelectors) {
            try {
              const beforeUrl = page.url();
              await page.click(sel, { timeout: 1200, noWaitAfter: true });
              await page.waitForTimeout(180);
              if (page.url() !== beforeUrl) {
                await page.goto(beforeUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
                await page.waitForTimeout(200);
              }
            } catch {
              // ignore unclickable or detached controls after DOM updates
            }
          }
        }

        for (const errMsg of pageErrors) {
          consoleIssuesCount += 1;
          addIssue({
            category: IssueCategory.CONSOLE,
            severity: IssueSeverity.CRITICAL,
            title: 'Uncaught runtime exception',
            description: `An unhandled JavaScript error occurred during page execution: ${errMsg.slice(0, 240)}`,
            remediation: 'Inspect the stack trace in browser DevTools and wrap fragile initialization or async code with error boundaries.',
            pageUrl: currentUrl,
            evidence: { type: 'pageerror', message: errMsg, ruleId: 'console/uncaught-error', confidence: 'high', isBlocker: true },
          });
        }

        const errFailedRequests = failedRequests.filter((r) => r.errorText === 'net::ERR_FAILED');
        const nonFontOrSameOriginFailed = errFailedRequests.some(({ url }) => {
          if (scannerSuppressedUrls.has(url)) return false;
          try {
            const parsed = new URL(url);
            if (
              parsed.hostname === 'fonts.googleapis.com' ||
              parsed.hostname === 'fonts.gstatic.com'
            ) {
              return false;
            }
          } catch {
            // keep non-URL entries
          }
          return true;
        });

        for (const msg of consoleErrors) {
          if (
            msg.trim() === 'Failed to load resource: net::ERR_FAILED' &&
            errFailedRequests.length > 0 &&
            !nonFontOrSameOriginFailed
          ) {
            continue;
          }
          consoleIssuesCount += 1;
          addIssue({
            category: IssueCategory.CONSOLE,
            severity: IssueSeverity.CRITICAL,
            title: 'Console error logged during load',
            description: `Browser console logged an error: ${msg.slice(0, 240)}`,
            remediation: 'Resolve the underlying client error or failed API call triggering console.error during render.',
            pageUrl: currentUrl,
            evidence: { type: 'console.error', message: msg, ruleId: 'console/error', confidence: 'high', isBlocker: true },
          });
        }

        for (const failed of failedResponses) {
          if (failed.resourceType === 'image' || failed.resourceType === 'media') {
            brokenAssetCount += 1;
            addIssue({
              category: IssueCategory.BROKEN_ASSET,
              severity: IssueSeverity.CRITICAL,
              title: `Broken ${failed.resourceType} asset (HTTP ${failed.status})`,
              description: `${failed.resourceType} failed to load with HTTP ${failed.status}: ${failed.url}`,
              remediation: 'Verify the asset path exists in your build output or CDN bucket and uses case-exact filenames.',
              pageUrl: currentUrl,
              evidence: { ...failed, ruleId: failed.resourceType === 'media' ? 'media/http-error' : 'asset/broken-img', isBlocker: true },
            });
          } else {
            networkIssuesCount += 1;
            const isCritical = failed.status >= 500 || failed.url.includes('/api/');
            addIssue({
              category: IssueCategory.NETWORK,
              severity: isCritical ? IssueSeverity.CRITICAL : IssueSeverity.WARNING,
              title: `Failed ${failed.resourceType} request (HTTP ${failed.status})`,
              description: `Request to ${failed.url} returned HTTP ${failed.status}.`,
              remediation: 'Check backend API routes, auth headers, CORS rules, or missing static bundle references.',
              pageUrl: currentUrl,
              evidence: failed,
            });
          }
        }

        // Comprehensive DOM, Media (video/audio/streams), A11y, Web Vitals & Blank-Hydration inspection
        const domReport = await page.evaluate(() => {
          const imgs = Array.from(document.querySelectorAll('img')).map((img) => ({
            src: img.getAttribute('src') || '',
            alt: img.getAttribute('alt'),
            complete: img.complete,
            naturalWidth: img.naturalWidth,
          }));

          const mediaElements = Array.from(document.querySelectorAll('video, audio')).map((el) => {
            const isVideo = el.tagName.toLowerCase() === 'video';
            const mediaEl = el as HTMLMediaElement;
            const videoEl = isVideo ? (el as HTMLVideoElement) : null;
            const sourceChildren = Array.from(el.querySelectorAll('source')).map((s) => ({
              src: s.getAttribute('src') || '',
              type: s.getAttribute('type') || '',
            }));
            const primarySource =
              mediaEl.currentSrc ||
              el.getAttribute('src') ||
              sourceChildren.find((s) => s.src)?.src ||
              '';
            const declaredType =
              sourceChildren.find((s) => s.src === primarySource || !primarySource)?.type || null;

            let mediaError: string | null = null;
            if (mediaEl.error) {
              const codeMap: Record<number, string> = {
                1: 'MEDIA_ERR_ABORTED',
                2: 'MEDIA_ERR_NETWORK',
                3: 'MEDIA_ERR_DECODE',
                4: 'MEDIA_ERR_SRC_NOT_SUPPORTED',
              };
              mediaError = codeMap[mediaEl.error.code] || `MEDIA_ERR_${mediaEl.error.code}`;
              if (mediaEl.error.message) {
                mediaError += `: ${mediaEl.error.message}`;
              }
            }

            const hasCaptions = isVideo
              ? Array.from(el.querySelectorAll('track')).some((t) => {
                  const kind = (t.getAttribute('kind') || 'subtitles').toLowerCase();
                  return kind === 'captions' || kind === 'subtitles';
                })
              : undefined;

            return {
              kind: isVideo ? ('video' as const) : ('audio' as const),
              src: primarySource,
              declaredType,
              hasControls: mediaEl.hasAttribute('controls'),
              autoplay: mediaEl.autoplay || el.hasAttribute('autoplay'),
              muted: mediaEl.muted || el.hasAttribute('muted'),
              hasCaptions,
              posterUrl: videoEl ? videoEl.getAttribute('poster') : null,
              crossOriginAttr: el.getAttribute('crossorigin'),
              readyState: mediaEl.readyState,
              networkState: mediaEl.networkState,
              mediaError,
              videoWidth: videoEl ? videoEl.videoWidth : null,
              videoHeight: videoEl ? videoEl.videoHeight : null,
              durationSec: Number.isFinite(mediaEl.duration) ? Number(mediaEl.duration.toFixed(1)) : null,
            };
          });

          // Scan script/DOM references for HLS .m3u8 / DASH .mpd stream URLs not already attached to <video>
          const htmlAndScripts = document.documentElement?.innerHTML || '';
          const streamMatches = Array.from(
            htmlAndScripts.matchAll(
              /["']((?:https?:\/\/|\/)[^"'\s]+\.(?:m3u8|mpd)(?:\?[^"'\s]*)?)["']/gi
            )
          ).map((m) => m[1]);

          const usesMediaDevices =
            /\b(?:navigator\.mediaDevices\.getUserMedia|new\s+(?:window\.)?(?:AudioContext|webkitAudioContext)|RTCPeerConnection|MediaRecorder)\b/.test(
              htmlAndScripts
            );

          const title = document.title?.trim() || '';
          const htmlLang = document.documentElement?.getAttribute('lang')?.trim() || '';
          const description =
            document.querySelector('meta[name="description"]')?.getAttribute('content')?.trim() || '';
          const viewport =
            document.querySelector('meta[name="viewport"]')?.getAttribute('content')?.trim() || '';
          const canonical =
            document.querySelector('link[rel="canonical"]')?.getAttribute('href')?.trim() || '';
          const ogTitle =
            document.querySelector('meta[property="og:title"]')?.getAttribute('content')?.trim() || '';
          const ogImage =
            document.querySelector('meta[property="og:image"]')?.getAttribute('content')?.trim() || '';

          const links = Array.from(document.querySelectorAll('a[href]'))
            .map((a) => (a as HTMLAnchorElement).href)
            .filter(Boolean);

          // A11y checks
          const hasMainLandmark = Boolean(
            document.querySelector('main, [role="main"]')
          );
          const headings = Array.from(document.querySelectorAll('h1, h2, h3, h4, h5, h6')).map((h) =>
            Number(h.tagName.slice(1))
          );
          let headingSkipsCount = 0;
          for (let i = 1; i < headings.length; i += 1) {
            if (headings[i] - headings[i - 1] > 1) headingSkipsCount += 1;
          }

          const unlabeledControlsCount = Array.from(
            document.querySelectorAll('button, a[href]')
          ).filter((el) => {
            const text = (el.textContent || '').trim();
            const aria =
              el.getAttribute('aria-label')?.trim() ||
              el.getAttribute('aria-labelledby')?.trim() ||
              el.getAttribute('title')?.trim();
            const imgAlt = el.querySelector('img[alt]')?.getAttribute('alt')?.trim();
            return !text && !aria && !imgAlt;
          }).length;

          const missingFormLabelsCount = Array.from(
            document.querySelectorAll('input:not([type="hidden"]):not([type="submit"]):not([type="button"]), select, textarea')
          ).filter((el) => {
            const id = el.getAttribute('id');
            const hasForLabel = id ? Boolean(document.querySelector(`label[for="${CSS.escape(id)}"]`)) : false;
            const wrappedLabel = Boolean(el.closest('label'));
            const aria =
              el.getAttribute('aria-label')?.trim() ||
              el.getAttribute('aria-labelledby')?.trim() ||
              el.getAttribute('placeholder')?.trim();
            return !hasForLabel && !wrappedLabel && !aria;
          }).length;

          // Blank screen / unhydrated root check
          const rootEl =
            document.querySelector('#root, #app, #__next') || document.body;
          const visibleTextLen = (rootEl?.textContent || '').replace(/\s+/g, '').length;
          const scriptSrcCount = document.querySelectorAll('script[src]').length;

          // Web Vitals + Performance Timing
          const nav = performance.getEntriesByType('navigation')[0] as
            | PerformanceNavigationTiming
            | undefined;
          const paints = performance.getEntriesByType('paint');
          const fcpEntry = paints.find((p) => p.name === 'first-contentful-paint');
          const resources = performance.getEntriesByType('resource') as PerformanceResourceTiming[];

          let jsBytes = 0;
          let totalBytes = nav?.transferSize || 0;
          for (const res of resources) {
            const size = res.transferSize || res.encodedBodySize || 0;
            totalBytes += size;
            if (res.initiatorType === 'script' || /\.m?js(?:\?|$)/i.test(res.name)) {
              jsBytes += size;
            }
          }

          const capturedVitals = (
            window as unknown as { __shipcheckVitals?: { lcpMs: number | null; cls: number } }
          ).__shipcheckVitals;

          return {
            imgs,
            mediaElements,
            streamMatches,
            usesMediaDevices,
            title,
            htmlLang,
            description,
            viewport,
            canonical,
            ogTitle,
            ogImage,
            links,
            hasMainLandmark,
            headingSkipsCount,
            unlabeledControlsCount,
            missingFormLabelsCount,
            visibleTextLen,
            scriptSrcCount,
            vitals: {
              ttfbMs: nav ? Math.max(0, Math.round(nav.responseStart - nav.requestStart)) : null,
              fcpMs: fcpEntry ? Math.round(fcpEntry.startTime) : null,
              lcpMs: capturedVitals?.lcpMs ?? null,
              cls:
                typeof capturedVitals?.cls === 'number'
                  ? Number(capturedVitals.cls.toFixed(3))
                  : null,
              domNodes: document.querySelectorAll('*').length,
              jsPayloadKb: Math.round(jsBytes / 1024),
              totalTransferKb: Math.round(totalBytes / 1024),
            },
          };
        });

        // Capture first-page Web Vitals
        if (pageIndex === 1) {
          webVitals = {
            ...domReport.vitals,
            uncompressedAssetsCount: totalUncompressedAssets,
          };

          if (domReport.vitals.lcpMs !== null && domReport.vitals.lcpMs > 4000) {
            networkIssuesCount += 1;
            addIssue({
              category: IssueCategory.NETWORK,
              severity: IssueSeverity.WARNING,
              title: `Slow Largest Contentful Paint (${(domReport.vitals.lcpMs / 1000).toFixed(2)}s)`,
              description: `LCP measured ${domReport.vitals.lcpMs}ms, exceeding Google's 4.0s poor threshold.`,
              remediation: 'Preload hero assets/images, inline critical CSS, and defer non-essential client scripts.',
              pageUrl: currentUrl,
              evidence: { ruleId: 'perf/slow-lcp', confidence: 'high', lcpMs: domReport.vitals.lcpMs },
            });
          }

          if (domReport.vitals.cls !== null && domReport.vitals.cls > 0.25) {
            mobileIssuesCount += 1;
            addIssue({
              category: IssueCategory.MOBILE,
              severity: IssueSeverity.WARNING,
              title: `High Cumulative Layout Shift (CLS ${domReport.vitals.cls})`,
              description: `Unexpected layout shifts totaled CLS ${domReport.vitals.cls} (healthy threshold <= 0.1).`,
              remediation: 'Reserve explicit width/height or aspect-ratio boxes on images, videos, and dynamic banners.',
              pageUrl: currentUrl,
              evidence: { ruleId: 'perf/high-cls', confidence: 'high', cls: domReport.vitals.cls },
            });
          }

          if (domReport.vitals.jsPayloadKb > 1500) {
            networkIssuesCount += 1;
            addIssue({
              category: IssueCategory.NETWORK,
              severity: IssueSeverity.WARNING,
              title: `Heavy JavaScript bundle (${domReport.vitals.jsPayloadKb} KB transferred)`,
              description: `Initial load transferred ${domReport.vitals.jsPayloadKb} KB of JS, slowing Time-to-Interactive on mobile networks.`,
              remediation: 'Code-split heavy routes/libraries with dynamic import() and remove unused client dependencies.',
              pageUrl: currentUrl,
              evidence: { ruleId: 'perf/heavy-js-bundle', confidence: 'high', jsPayloadKb: domReport.vitals.jsPayloadKb },
            });
          }

          if (domReport.visibleTextLen === 0 && domReport.scriptSrcCount > 0) {
            consoleIssuesCount += 1;
            addIssue({
              category: IssueCategory.CONSOLE,
              severity: IssueSeverity.CRITICAL,
              title: 'Blank / unhydrated SPA root detected',
              description: `Page loaded ${domReport.scriptSrcCount} script bundle(s) but rendered 0 visible characters inside the root container.`,
              remediation: 'Check client hydration errors, missing router fallbacks, or uncaught startup exceptions.',
              pageUrl: currentUrl,
              evidence: { ruleId: 'console/blank-root-hydration', confidence: 'high', isBlocker: true },
            });
          }
        } else if (webVitals) {
          webVitals.uncompressedAssetsCount = totalUncompressedAssets;
        }

        // Inspect Video / Audio / HLS / DASH media candidates
        if (probeMedia) {
          const candidates: RawMediaCandidate[] = [...domReport.mediaElements];
          const seenMediaUrls = new Set(candidates.map((c) => c.src).filter(Boolean));
          for (const streamUrl of domReport.streamMatches) {
            if (!seenMediaUrls.has(streamUrl)) {
              seenMediaUrls.add(streamUrl);
              candidates.push({ kind: 'stream', src: streamUrl });
            }
          }

          for (const candidate of candidates.slice(0, 12)) {
            const probed = await inspectMediaCandidate(candidate, currentUrl, {
              allowLocalScans: options.allowLocalScans,
              targetOrigin: origin,
              authHeaders: options.authHeaders,
            });
            collectedMediaItems.push(probed.item);
            for (const mediaIssue of probed.issues) {
              if (mediaIssue.category === IssueCategory.BROKEN_ASSET) brokenAssetCount += 1;
              else if (mediaIssue.category === IssueCategory.CONSOLE) consoleIssuesCount += 1;
              else if (mediaIssue.category === IssueCategory.NETWORK) networkIssuesCount += 1;
              else if (mediaIssue.category === IssueCategory.MOBILE) mobileIssuesCount += 1;
              else seoIssuesCount += 1;
              addIssue(mediaIssue);
            }
          }

          const parsedPage = new URL(currentUrl);
          const isLocal = parsedPage.hostname === '127.0.0.1' || parsedPage.hostname === 'localhost';
          if (domReport.usesMediaDevices && parsedPage.protocol !== 'https:' && !isLocal) {
            insecureMediaDevicesContext = true;
            securityIssuesCount += 1;
            addIssue({
              category: IssueCategory.SECURITY,
              severity: IssueSeverity.CRITICAL,
              title: 'WebRTC / Audio/Media capture requires HTTPS secure context',
              description: 'Page references getUserMedia/WebRTC/Audio APIs over plaintext HTTP, which browsers block outside localhost.',
              remediation: 'Serve the application exclusively over HTTPS before deploying audio/video capture features.',
              pageUrl: currentUrl,
              evidence: { ruleId: 'media/webrtc-insecure-context', confidence: 'high', isBlocker: true },
            });
          }
        }

        // Collect links for broken-link verification
        for (const href of domReport.links) {
          collectedLinks.push({ url: href, sourcePage: currentUrl });
        }

        for (const img of domReport.imgs) {
          if (img.complete && img.naturalWidth === 0) {
            brokenAssetCount += 1;
            addIssue({
              category: IssueCategory.BROKEN_ASSET,
              severity: IssueSeverity.CRITICAL,
              title: 'Image failed to render (naturalWidth = 0)',
              description: `Image element with src "${img.src || '(empty)'}" rendered with 0px width.`,
              remediation: 'Ensure the image URL resolves to a valid image file and is bundled into your public/assets directory.',
              pageUrl: currentUrl,
              evidence: { ...img, ruleId: 'asset/broken-img', confidence: 'high', isBlocker: true },
            });
          } else if (img.alt === null) {
            a11yTotals.missingAltCount += 1;
            seoIssuesCount += 1;
            addIssue({
              category: IssueCategory.SEO,
              severity: IssueSeverity.INFO,
              title: 'Image element missing alt attribute',
              description: `Image "${img.src || '(inline)'}" has no alt attribute for screen readers.`,
              remediation: 'Add descriptive alt text (or alt="" for purely decorative images).',
              pageUrl: currentUrl,
              evidence: { ruleId: 'a11y/img-alt', confidence: 'high', src: img.src },
            });
          }
        }

        // Accessibility structure checks
        if (pageIndex === 1 && !domReport.hasMainLandmark) {
          a11yTotals.missingMainLandmark = true;
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.INFO,
            title: 'Missing <main> landmark region',
            description: 'Document does not contain a <main> element or role="main" landmark for keyboard/screen-reader navigation.',
            remediation: 'Wrap the primary page content in a single <main> landmark.',
            pageUrl: currentUrl,
            evidence: { ruleId: 'a11y/missing-main-landmark', confidence: 'high' },
          });
        }
        if (domReport.unlabeledControlsCount > 0) {
          a11yTotals.unlabeledControlsCount += domReport.unlabeledControlsCount;
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.WARNING,
            title: `${domReport.unlabeledControlsCount} interactive button/link(s) missing accessible name`,
            description: 'Icon-only buttons or links lack visible text, aria-label, or title attributes.',
            remediation: 'Add descriptive aria-label text to every icon-only <button> and <a> control.',
            pageUrl: currentUrl,
            evidence: { ruleId: 'a11y/unlabeled-control', confidence: 'high', count: domReport.unlabeledControlsCount },
          });
        }
        if (domReport.missingFormLabelsCount > 0) {
          a11yTotals.missingFormLabelsCount += domReport.missingFormLabelsCount;
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.INFO,
            title: `${domReport.missingFormLabelsCount} form field(s) lack accessible label`,
            description: 'Input/select elements were found without an associated <label>, aria-label, or placeholder.',
            remediation: 'Pair form controls with <label htmlFor="..."> or explicit aria-label attributes.',
            pageUrl: currentUrl,
            evidence: { ruleId: 'a11y/missing-form-label', confidence: 'medium', count: domReport.missingFormLabelsCount },
          });
        }
        if (domReport.headingSkipsCount > 0) {
          a11yTotals.headingSkipsCount += domReport.headingSkipsCount;
        }

        if (!domReport.htmlLang) {
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.INFO,
            title: 'Missing lang attribute on <html> element',
            description: 'Document root lacks a lang attribute (e.g. lang="en") needed by assistive technology.',
            remediation: 'Add lang="en" (or your primary locale) to the <html> tag.',
            pageUrl: currentUrl,
            evidence: { ruleId: 'a11y/html-lang', confidence: 'high' },
          });
        }

        if (!domReport.title) {
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.WARNING,
            title: 'Missing <title> tag',
            description: 'The page is missing a non-empty <title> element, hurting search indexing and browser tab clarity.',
            remediation: 'Add a concise, unique <title> inside <head>.',
            pageUrl: currentUrl,
            evidence: { tag: 'title' },
          });
        }

        if (!domReport.description) {
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.WARNING,
            title: 'Missing meta description',
            description: 'No <meta name="description"> tag was found in the document head.',
            remediation: 'Add <meta name="description" content="..."> summarizing the page in 120–160 characters.',
            pageUrl: currentUrl,
            evidence: { tag: 'meta[name="description"]' },
          });
        }

        if (pageIndex === 1 && !domReport.canonical) {
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.INFO,
            title: 'Missing <link rel="canonical"> tag',
            description: 'Primary page does not specify a canonical URL to prevent duplicate-index fragmentation.',
            remediation: 'Add <link rel="canonical" href="https://your-domain.com/..."> in <head>.',
            pageUrl: currentUrl,
            evidence: { ruleId: 'seo/missing-canonical', confidence: 'high' },
          });
        }

        if (!domReport.ogTitle || !domReport.ogImage) {
          seoIssuesCount += 1;
          addIssue({
            category: IssueCategory.SEO,
            severity: IssueSeverity.INFO,
            title: 'Incomplete OpenGraph social preview tags',
            description: 'Missing og:title or og:image reduces link preview quality when shared in Slack, Discord, or X.',
            remediation: 'Include <meta property="og:title"> and <meta property="og:image"> in your HTML <head>.',
            pageUrl: currentUrl,
            evidence: { ogTitle: Boolean(domReport.ogTitle), ogImage: Boolean(domReport.ogImage) },
          });
        }

        if (!domReport.viewport) {
          mobileIssuesCount += 1;
          addIssue({
            category: IssueCategory.MOBILE,
            severity: IssueSeverity.WARNING,
            title: 'Missing mobile viewport meta tag',
            description: 'Document lacks <meta name="viewport" content="width=device-width, initial-scale=1.0">.',
            remediation: 'Add the standard responsive viewport meta tag to <head> so mobile devices scale CSS pixels properly.',
            pageUrl: currentUrl,
            evidence: { missingTag: 'meta[name="viewport"]' },
          });
        }

        const hasDesktopErrors =
          pageErrors.length > 0 || consoleErrors.length > 0 || failedResponses.length > 0;
        if ((pageIndex === 1 || hasDesktopErrors) && screenshots.length < 4) {
          const desktopDataUrl = await captureCompactScreenshot(page);
          if (desktopDataUrl) {
            screenshots.push({
              label: hasDesktopErrors ? 'Desktop Error State' : 'Desktop Viewport',
              viewport: '1280×800',
              pageUrl: currentUrl,
              dataUrl: desktopDataUrl,
              caption: hasDesktopErrors
                ? `${pageErrors.length + consoleErrors.length} runtime error(s), ${failedResponses.length} failed request(s)`
                : 'Primary desktop render at 1280×800',
            });
          }
        }

        // Mobile 390x844 horizontal overflow check
        await page.setViewportSize({ width: 390, height: 844 });
        await page.waitForTimeout(150);
        const mobileMetrics = await page.evaluate(() => {
          const doc = document.documentElement;
          return {
            scrollWidth: doc.scrollWidth,
            clientWidth: doc.clientWidth,
            overflowPx: doc.scrollWidth - doc.clientWidth,
          };
        });

        let mobileScreenshotUrl: string | null = null;
        if ((pageIndex === 1 || mobileMetrics.overflowPx > 2) && screenshots.length < 4) {
          mobileScreenshotUrl = await captureCompactScreenshot(page);
          if (mobileScreenshotUrl) {
            screenshots.push({
              label:
                mobileMetrics.overflowPx > 2
                  ? `Mobile Overflow (+${mobileMetrics.overflowPx}px)`
                  : 'Mobile Viewport',
              viewport: '390×844',
              pageUrl: currentUrl,
              dataUrl: mobileScreenshotUrl,
              caption:
                mobileMetrics.overflowPx > 2
                  ? `scrollWidth ${mobileMetrics.scrollWidth}px exceeds ${mobileMetrics.clientWidth}px`
                  : 'Responsive mobile render at 390×844',
            });
          }
        }

        if (mobileMetrics.overflowPx > 2) {
          mobileIssuesCount += 1;
          addIssue({
            category: IssueCategory.MOBILE,
            severity: IssueSeverity.CRITICAL,
            title: `Mobile horizontal overflow (${mobileMetrics.overflowPx}px)`,
            description: `At 390×844 mobile viewport, page scrollWidth (${mobileMetrics.scrollWidth}px) exceeds clientWidth (${mobileMetrics.clientWidth}px).`,
            remediation: 'Replace fixed pixel widths with max-w-full / responsive containers, or wrap wide tables in overflow-x-auto.',
            pageUrl: currentUrl,
            evidence: {
              viewport: '390x844',
              ...mobileMetrics,
              ...(mobileScreenshotUrl ? { screenshotDataUrl: mobileScreenshotUrl } : {}),
            },
          });
        }

        for (const link of domReport.links) {
          if (visited.size + queue.length >= maxPages * 3) break;
          try {
            const parsedLink = new URL(link);
            parsedLink.hash = '';
            const normalized = parsedLink.toString();
            if (
              parsedLink.origin === origin &&
              !visited.has(normalized) &&
              !queue.includes(normalized) &&
              !normalized.match(/\.(pdf|zip|png|jpg|jpeg|svg|webp|gif|mp4|webm|mp3|wav|m3u8|mpd)$/i)
            ) {
              queue.push(normalized);
            }
          } catch {
            // ignore malformed href
          }
        }
      } finally {
        page.off('pageerror', onPageError);
        page.off('console', onConsole);
        page.off('requestfailed', onRequestFailed);
        page.off('response', onResponse);
      }
    }

    await context.close();
  } finally {
    await browser.close();
  }

  // Probe collected links & robots.txt / sitemap.xml
  options.onProgress?.('links', 'Verifying outbound/internal links, robots.txt & sitemap...', 86, visited.size);
  const [linkProbe, robotsSitemap] = await Promise.all([
    probeLinksBatch(collectedLinks, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders,
      limit: 14,
    }),
    probeRobotsAndSitemap(origin, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders,
    }),
  ]);

  for (const linkIssue of linkProbe.issues) {
    networkIssuesCount += 1;
    addIssue(linkIssue);
  }

  const linkSummary: LinkAuditSummary = {
    checkedCount: linkProbe.checkedCount,
    brokenCount: linkProbe.brokenLinks.length,
    hasRobotsTxt: robotsSitemap.hasRobotsTxt,
    hasSitemapXml: robotsSitemap.hasSitemapXml,
    brokenLinks: linkProbe.brokenLinks.slice(0, 12),
  };

  const mediaSummary: MediaAuditSummary | undefined =
    collectedMediaItems.length > 0 || insecureMediaDevicesContext
      ? {
          videoCount: collectedMediaItems.filter((m) => m.kind === 'video').length,
          audioCount: collectedMediaItems.filter((m) => m.kind === 'audio').length,
          streamCount: collectedMediaItems.filter((m) => m.kind === 'stream').length,
          brokenCount: collectedMediaItems.filter((m) => !m.playable).length,
          autoplayBlockedRiskCount: collectedMediaItems.filter((m) => m.autoplay && !m.muted).length,
          missingCaptionsCount: collectedMediaItems.filter(
            (m) => m.kind === 'video' && !m.muted && m.hasCaptions === false
          ).length,
          corsRestrictedCount: collectedMediaItems.filter((m) => m.corsAllowed === false).length,
          insecureMediaDevicesContext,
          items: collectedMediaItems.slice(0, 15),
        }
      : undefined;

  const passedChecks: string[] = [];
  if (consoleIssuesCount === 0) passedChecks.push('Zero uncaught runtime, click, or console errors');
  if (networkIssuesCount === 0) passedChecks.push('All crawled routes, API calls, and links returned 2xx/3xx');
  if (brokenAssetCount === 0) passedChecks.push('All rendered images, video, audio, and static assets loaded cleanly');
  if (mobileIssuesCount === 0) passedChecks.push('Mobile viewport (390×844) rendered with zero horizontal overflow');
  if (seoIssuesCount === 0) passedChecks.push('Title, meta description, OpenGraph, canonical, and a11y tags verified');
  if (securityIssuesCount === 0) passedChecks.push('HTTPS and baseline security response headers verified');

  return {
    issues,
    passedChecks,
    pagesScanned: visited.size,
    screenshots,
    detectedStack,
    unassessedCategories: [],
    webVitals,
    mediaSummary,
    linkSummary,
    a11ySummary: a11yTotals,
    authHeaderNamesUsed: listHeaderNames(options.authHeaders),
  };
}
