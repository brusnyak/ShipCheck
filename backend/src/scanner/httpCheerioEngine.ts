import * as cheerio from 'cheerio';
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
} from '../types.ts';
import { auditSecurityHeaders, detectExposedClientSecrets, detectTechStack } from './checks.ts';
import {
  inspectMediaCandidate,
  probeLinksBatch,
  probeRobotsAndSitemap,
  sameOriginHeaders,
  type RawMediaCandidate,
} from './mediaProbe.ts';
import type { EngineAuditResult, ProgressCallback } from './playwrightEngine.ts';

const DEFAULT_MAX_PAGES = 4;

async function fetchWithTimeout(
  url: string,
  options: RequestInit & { timeoutMs?: number } = {}
): Promise<Response> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), options.timeoutMs ?? 10000);
  try {
    return await fetch(url, {
      ...options,
      redirect: 'manual',
      signal: controller.signal,
      headers: {
        'User-Agent': 'ShipCheckBot/1.0 (+https://shipcheck.dev)',
        ...(options.headers ?? {}),
      },
    });
  } finally {
    clearTimeout(timeout);
  }
}

async function safeFetchFollowingRedirects(
  url: string,
  targetOrigin: string,
  allowLocalScans?: boolean,
  authHeaders?: Record<string, string>,
  method: 'GET' | 'HEAD' = 'GET',
  maxRedirects = 3
): Promise<{ response: Response; finalUrl: string }> {
  let currentUrl = url;
  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await normalizeAndValidateUrl(currentUrl, { allowLocalScans });
    const headers = sameOriginHeaders(currentUrl, targetOrigin, authHeaders);
    const response = await fetchWithTimeout(currentUrl, { method, headers });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        return { response, finalUrl: currentUrl };
      }
      currentUrl = new URL(location, currentUrl).toString();
      continue;
    }
    return { response, finalUrl: currentUrl };
  }
  throw new Error('Too many redirects');
}

export async function runHttpCheerioAudit(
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
  const issues: ScanIssueInput[] = [];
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
  let firstPageHeaders: Record<string, string | undefined> = {};

  let consoleIssuesCount = 0;
  let networkIssuesCount = 0;
  let brokenAssetCount = 0;
  let mobileIssuesCount = 0;
  let seoIssuesCount = 0;
  let securityIssuesCount = 0;

  const collectedMediaItems: MediaProbeItem[] = [];
  const collectedLinks: Array<{ url: string; sourcePage: string }> = [];
  let insecureMediaDevicesContext = false;
  const a11yTotals: A11yAuditSummary = {
    missingAltCount: 0,
    unlabeledControlsCount: 0,
    missingFormLabelsCount: 0,
    missingMainLandmark: false,
    headingSkipsCount: 0,
  };

  while (queue.length > 0 && visited.size < maxPages) {
    const currentUrl = queue.shift()!;
    if (visited.has(currentUrl)) continue;

    visited.add(currentUrl);
    const pageIndex = visited.size;
    const pct = Math.min(82, 22 + Math.round((pageIndex / maxPages) * 52));
    options.onProgress?.(
      'crawling',
      `HTTP audit ${pageIndex}/${maxPages}: ${new URL(currentUrl).pathname || '/'}`,
      pct,
      pageIndex
    );

    let res: Response;
    let finalUrl = currentUrl;
    try {
      const result = await safeFetchFollowingRedirects(
        currentUrl,
        origin,
        options.allowLocalScans,
        options.authHeaders,
        'GET'
      );
      res = result.response;
      finalUrl = result.finalUrl;
    } catch (err) {
      networkIssuesCount += 1;
      addIssue({
        category: IssueCategory.NETWORK,
        severity: IssueSeverity.CRITICAL,
        title: 'Target URL unreachable',
        description: `Failed to fetch ${currentUrl}: ${err instanceof Error ? err.message : String(err)}`,
        remediation: 'Verify DNS records, server health, and public HTTPS accessibility.',
        pageUrl: currentUrl,
        evidence: { error: err instanceof Error ? err.message : String(err) },
      });
      continue;
    }

    if (res.status >= 400) {
      networkIssuesCount += 1;
      addIssue({
        category: IssueCategory.NETWORK,
        severity: IssueSeverity.CRITICAL,
        title: `Page returned HTTP ${res.status}`,
        description: `Request to ${finalUrl} returned HTTP status ${res.status}.`,
        remediation: 'Verify route configuration, authentication expectations, and server error logs.',
        pageUrl: finalUrl,
        evidence: { status: res.status, url: finalUrl },
      });
      continue;
    }

    if (pageIndex === 1) {
      const headerMap: Record<string, string | undefined> = {};
      res.headers.forEach((value, key) => {
        headerMap[key.toLowerCase()] = value;
      });
      firstPageHeaders = headerMap;
      const headerIssues = auditSecurityHeaders(headerMap, finalUrl);
      for (const secIssue of headerIssues) {
        securityIssuesCount += 1;
        addIssue(secIssue);
      }
    }

    const contentType = res.headers.get('content-type') || '';
    if (!contentType.includes('text/html')) {
      continue;
    }

    const html = await res.text();
    if (pageIndex === 1) {
      detectedStack = detectTechStack(html, firstPageHeaders);
    }
    const secretIssues = detectExposedClientSecrets(html, finalUrl);
    for (const secIssue of secretIssues) {
      securityIssuesCount += 1;
      addIssue(secIssue);
    }

    const $ = cheerio.load(html);
    const htmlLang = $('html').attr('lang')?.trim() || '';
    if (!htmlLang) {
      seoIssuesCount += 1;
      addIssue({
        category: IssueCategory.SEO,
        severity: IssueSeverity.INFO,
        title: 'Missing lang attribute on <html> element',
        description: 'Document root lacks a lang attribute (e.g. lang="en") needed by assistive technology.',
        remediation: 'Add lang="en" to the <html> tag.',
        pageUrl: finalUrl,
        evidence: { ruleId: 'a11y/html-lang', confidence: 'high' },
      });
    }

    // SEO & Accessibility checks
    const title = $('title').first().text().trim();
    const description = $('meta[name="description"]').attr('content')?.trim() || '';
    const ogTitle = $('meta[property="og:title"]').attr('content')?.trim() || '';
    const ogImage = $('meta[property="og:image"]').attr('content')?.trim() || '';
    const canonical = $('link[rel="canonical"]').attr('href')?.trim() || '';
    const viewport = $('meta[name="viewport"]').attr('content')?.trim() || '';

    if (!title) {
      seoIssuesCount += 1;
      addIssue({
        category: IssueCategory.SEO,
        severity: IssueSeverity.WARNING,
        title: 'Missing <title> tag',
        description: 'Document does not contain a non-empty <title> element.',
        remediation: 'Add a descriptive <title> tag inside <head>.',
        pageUrl: finalUrl,
        evidence: { tag: 'title' },
      });
    }

    if (!description) {
      seoIssuesCount += 1;
      addIssue({
        category: IssueCategory.SEO,
        severity: IssueSeverity.WARNING,
        title: 'Missing meta description',
        description: 'No <meta name="description"> tag found in document head.',
        remediation: 'Add a concise <meta name="description"> tag for search previews.',
        pageUrl: finalUrl,
        evidence: { tag: 'meta[name="description"]' },
      });
    }

    if (pageIndex === 1 && !canonical) {
      seoIssuesCount += 1;
      addIssue({
        category: IssueCategory.SEO,
        severity: IssueSeverity.INFO,
        title: 'Missing <link rel="canonical"> tag',
        description: 'Document lacks a canonical link element for search indexing clarity.',
        remediation: 'Add <link rel="canonical" href="https://your-domain.com/..."> inside <head>.',
        pageUrl: finalUrl,
        evidence: { ruleId: 'seo/missing-canonical', confidence: 'high' },
      });
    }

    if (!ogTitle || !ogImage) {
      seoIssuesCount += 1;
      addIssue({
        category: IssueCategory.SEO,
        severity: IssueSeverity.INFO,
        title: 'Incomplete OpenGraph social preview tags',
        description: 'Missing og:title or og:image limits rich card previews when links are shared.',
        remediation: 'Add <meta property="og:title"> and <meta property="og:image"> tags.',
        pageUrl: finalUrl,
        evidence: { ogTitle: Boolean(ogTitle), ogImage: Boolean(ogImage) },
      });
    }

    if (!viewport) {
      mobileIssuesCount += 1;
      addIssue({
        category: IssueCategory.MOBILE,
        severity: IssueSeverity.WARNING,
        title: 'Missing mobile viewport meta tag',
        description: 'No <meta name="viewport" content="width=device-width, initial-scale=1.0"> detected.',
        remediation: 'Include the responsive viewport meta tag in <head>.',
        pageUrl: finalUrl,
        evidence: { missingTag: 'meta[name="viewport"]' },
      });
    }

    if (pageIndex === 1 && $('main, [role="main"]').length === 0) {
      a11yTotals.missingMainLandmark = true;
      seoIssuesCount += 1;
      addIssue({
        category: IssueCategory.SEO,
        severity: IssueSeverity.INFO,
        title: 'Missing <main> landmark region',
        description: 'Document does not contain a <main> or role="main" landmark for assistive navigation.',
        remediation: 'Wrap the primary page content in a single <main> landmark.',
        pageUrl: finalUrl,
        evidence: { ruleId: 'a11y/missing-main-landmark', confidence: 'high' },
      });
    }

    const overflowWidthMatch = /(?:min-width|width)\s*:\s*(\d{3,4})px/i.exec(html);
    if (overflowWidthMatch && Number(overflowWidthMatch[1]) > 480) {
      mobileIssuesCount += 1;
      addIssue({
        category: IssueCategory.MOBILE,
        severity: IssueSeverity.CRITICAL,
        title: `Fixed-width container (${overflowWidthMatch[1]}px) risks mobile overflow`,
        description: `Detected fixed CSS width "${overflowWidthMatch[0]}" which exceeds a 390px mobile viewport.`,
        remediation: 'Use responsive max-width: 100% or media queries instead of wide fixed pixel widths.',
        pageUrl: finalUrl,
        evidence: { cssRule: overflowWidthMatch[0], viewportWidth: 390 },
      });
    }

    const scriptContents = $('script:not([src])')
      .map((_, el) => $(el).html() || '')
      .get()
      .join('\n');

    if (/\bthrow\s+new\s+(?:Error|TypeError|ReferenceError)\b/.test(scriptContents)) {
      consoleIssuesCount += 1;
      addIssue({
        category: IssueCategory.CONSOLE,
        severity: IssueSeverity.CRITICAL,
        title: 'Uncaught runtime throw detected in inline script',
        description: 'Inline page script contains an unguarded throw statement that can crash client execution.',
        remediation: 'Guard runtime initialization with defensive checks and error boundaries.',
        pageUrl: finalUrl,
        evidence: { source: 'inline-script-static-check' },
      });
    }

    const apiMatches = Array.from(scriptContents.matchAll(/fetch\(\s*['"]([^'"]+)['"]\s*\)/g)).map(
      (m) => m[1]
    );
    for (const apiPath of apiMatches.slice(0, 5)) {
      try {
        const apiUrl = new URL(apiPath, finalUrl).toString();
        const apiRes = await safeFetchFollowingRedirects(
          apiUrl,
          origin,
          options.allowLocalScans,
          options.authHeaders,
          'GET'
        );
        if (apiRes.response.status >= 400) {
          networkIssuesCount += 1;
          addIssue({
            category: IssueCategory.NETWORK,
            severity: IssueSeverity.CRITICAL,
            title: `API endpoint returned HTTP ${apiRes.response.status}`,
            description: `Client fetch call to ${apiUrl} returned HTTP ${apiRes.response.status}.`,
            remediation: 'Fix the failing backend endpoint or handle error states gracefully in the UI.',
            pageUrl: finalUrl,
            evidence: { status: apiRes.response.status, url: apiUrl },
          });
        }
      } catch {
        // ignore invalid or external script fetch targets
      }
    }

    // Video, Audio & HLS/DASH Stream auditing
    if (probeMedia) {
      const mediaCandidates: RawMediaCandidate[] = [];
      $('video, audio').each((_, el) => {
        const $el = $(el);
        const isVideo = el.tagName.toLowerCase() === 'video';
        const firstSource = $el.find('source[src]').first();
        const src = $el.attr('src') || firstSource.attr('src') || '';
        const declaredType = firstSource.attr('type') || null;
        const hasCaptions = isVideo
          ? $el.find('track').toArray().some((t) => {
              const kind = ($(t).attr('kind') || 'subtitles').toLowerCase();
              return kind === 'captions' || kind === 'subtitles';
            })
          : undefined;

        mediaCandidates.push({
          kind: isVideo ? 'video' : 'audio',
          src,
          declaredType,
          hasControls: $el.attr('controls') !== undefined,
          autoplay: $el.attr('autoplay') !== undefined,
          muted: $el.attr('muted') !== undefined,
          hasCaptions,
          posterUrl: isVideo ? $el.attr('poster') ?? null : null,
          crossOriginAttr: $el.attr('crossorigin') ?? null,
        });
      });

      const seenMedia = new Set(
        mediaCandidates
          .map((m) => {
            try {
              return new URL(m.src, finalUrl).toString();
            } catch {
              return m.src;
            }
          })
          .filter(Boolean)
      );
      for (const match of html.matchAll(
        /["']((?:https?:\/\/|\/)[^"'\s]+\.(?:m3u8|mpd)(?:\?[^"'\s]*)?)["']/gi
      )) {
        if (!match[1]) continue;
        try {
          const resolvedStreamUrl = new URL(match[1], finalUrl).toString();
          if (!seenMedia.has(resolvedStreamUrl)) {
            seenMedia.add(resolvedStreamUrl);
            mediaCandidates.push({ kind: 'stream', src: resolvedStreamUrl });
          }
        } catch {
          // ignore malformed stream match
        }
      }

      for (const candidate of mediaCandidates.slice(0, 12)) {
        const probed = await inspectMediaCandidate(candidate, finalUrl, {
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

      const usesMediaDevices =
        /\b(?:navigator\.mediaDevices\.getUserMedia|new\s+(?:window\.)?(?:AudioContext|webkitAudioContext)|RTCPeerConnection|MediaRecorder)\b/.test(
          html
        );
      const parsedPage = new URL(finalUrl);
      const isLocal = parsedPage.hostname === '127.0.0.1' || parsedPage.hostname === 'localhost';
      if (usesMediaDevices && parsedPage.protocol !== 'https:' && !isLocal) {
        insecureMediaDevicesContext = true;
        securityIssuesCount += 1;
        addIssue({
          category: IssueCategory.SECURITY,
          severity: IssueSeverity.CRITICAL,
          title: 'WebRTC / Audio/Media capture requires HTTPS secure context',
          description: 'Page references getUserMedia/WebRTC/Audio APIs over plaintext HTTP, which browsers block outside localhost.',
          remediation: 'Serve the application exclusively over HTTPS before deploying audio/video capture features.',
          pageUrl: finalUrl,
          evidence: { ruleId: 'media/webrtc-insecure-context', confidence: 'high', isBlocker: true },
        });
      }
    }

    // Check <img> assets (up to 12 per page)
    const imgSrcs = $('img[src]')
      .map((_, el) => $(el).attr('src') || '')
      .get()
      .filter(Boolean)
      .slice(0, 12);

    await Promise.all( // shipcheck-ignore: Promise.all asset probe batching, not DB query loop
      imgSrcs.map(async (src) => {
        if (src.startsWith('data:')) return;
        try {
          const assetUrl = new URL(src, finalUrl).toString();
          const assetRes = await safeFetchFollowingRedirects(
            assetUrl,
            origin,
            options.allowLocalScans,
            options.authHeaders,
            'GET'
          );
          if (assetRes.response.status >= 400) {
            brokenAssetCount += 1;
            addIssue({
              category: IssueCategory.BROKEN_ASSET,
              severity: IssueSeverity.CRITICAL,
              title: `Broken image asset (HTTP ${assetRes.response.status})`,
              description: `Image asset ${assetUrl} returned HTTP ${assetRes.response.status}.`,
              remediation: 'Ensure the referenced image exists at the target path and returns HTTP 200.',
              pageUrl: finalUrl,
              evidence: { status: assetRes.response.status, src: assetUrl },
            });
          }
        } catch (err) {
          brokenAssetCount += 1;
          addIssue({
            category: IssueCategory.BROKEN_ASSET,
            severity: IssueSeverity.WARNING,
            title: 'Image asset could not be fetched',
            description: `Could not load image "${src}": ${err instanceof Error ? err.message : String(err)}`,
            remediation: 'Check image URL validity, DNS, and CORS/hotlink permissions.',
            pageUrl: finalUrl,
            evidence: { src },
          });
        }
      })
    );

    const links = $('a[href]')
      .map((_, el) => $(el).attr('href') || '')
      .get()
      .filter(Boolean);

    for (const href of links) {
      try {
        const resolved = new URL(href, finalUrl);
        if (resolved.protocol === 'http:' || resolved.protocol === 'https:') {
          collectedLinks.push({ url: resolved.toString(), sourcePage: finalUrl });
        }
        if (visited.size + queue.length >= maxPages * 3) continue;
        resolved.hash = '';
        const normalized = resolved.toString();
        if (
          resolved.origin === origin &&
          !visited.has(normalized) &&
          !queue.includes(normalized) &&
          !normalized.match(/\.(pdf|zip|png|jpg|jpeg|svg|webp|gif|mp4|webm|mp3|wav|m3u8|mpd)$/i)
        ) {
          queue.push(normalized);
        }
      } catch {
        // ignore invalid href
      }
    }
  }

  // Probe links + robots/sitemap cleanly
  const [linkProbe, robotsSitemap] = await Promise.all([
    probeLinksBatch(collectedLinks, {
      allowLocalScans: options.allowLocalScans,
      targetOrigin: origin,
      authHeaders: options.authHeaders,
      limit: 12,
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
  if (networkIssuesCount === 0) passedChecks.push('All probed routes, links, and endpoints returned 2xx/3xx');
  if (brokenAssetCount === 0) passedChecks.push('All inspected image and media assets resolved cleanly');
  if (seoIssuesCount === 0) passedChecks.push('Title, meta description, canonical, and OpenGraph tags verified');
  if (securityIssuesCount === 0) passedChecks.push('HTTPS and baseline security response headers verified');
  if (consoleIssuesCount === 0) {
    // Only browser execution clears runtime console
  }

  return {
    issues,
    passedChecks,
    pagesScanned: visited.size,
    detectedStack,
    unassessedCategories: [IssueCategory.CONSOLE, IssueCategory.MOBILE],
    mediaSummary,
    linkSummary,
    a11ySummary: a11yTotals,
    authHeaderNamesUsed: listHeaderNames(options.authHeaders),
  };
}
