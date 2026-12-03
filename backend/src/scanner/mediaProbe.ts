import { normalizeAndValidateUrl } from '../security/ssrf.ts';
import { IssueCategory, IssueSeverity, type MediaProbeItem, type ScanIssueInput } from '../types.ts';

export interface ProbeRequestOptions {
  allowLocalScans?: boolean;
  targetOrigin: string;
  authHeaders?: Record<string, string>;
}

const SAFE_REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export function sameOriginHeaders(
  url: string,
  targetOrigin: string,
  authHeaders?: Record<string, string>
): Record<string, string> {
  const base: Record<string, string> = {
    'User-Agent': 'ShipCheckBot/1.0 (+https://shipcheck.dev)',
  };
  if (!authHeaders) return base;
  try {
    if (new URL(url).origin === targetOrigin) {
      return { ...authHeaders, ...base };
    }
  } catch {
    // ignore malformed URL
  }
  return base;
}

export async function safeProbeFetch(
  url: string,
  options: ProbeRequestOptions & {
    method?: 'HEAD' | 'GET';
    headers?: Record<string, string>;
    timeoutMs?: number;
    maxRedirects?: number;
  }
): Promise<{ response: Response; finalUrl: string }> {
  const maxRedirects = options.maxRedirects ?? 3;
  let currentUrl = url;

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    await normalizeAndValidateUrl(currentUrl, { allowLocalScans: options.allowLocalScans });
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), options.timeoutMs ?? 6000);

    try {
      const response = await fetch(currentUrl, {
        method: options.method ?? 'HEAD',
        redirect: 'manual',
        signal: controller.signal,
        headers: {
          ...sameOriginHeaders(currentUrl, options.targetOrigin, options.authHeaders),
          ...(options.headers ?? {}),
        },
      });

      if (SAFE_REDIRECT_STATUSES.has(response.status)) {
        try {
          await response.body?.cancel();
        } catch {
          // ignore
        }
        const location = response.headers.get('location');
        if (!location) {
          return { response, finalUrl: currentUrl };
        }
        currentUrl = new URL(location, currentUrl).toString();
        continue;
      }

      return { response, finalUrl: currentUrl };
    } finally {
      clearTimeout(timer);
    }
  }

  throw new Error('Too many redirects');
}

export async function readBoundedText(response: Response, maxBytes = 65_536): Promise<string> {
  if (!response.body) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (total < maxBytes) {
      const { value, done } = await reader.read();
      if (done || !value) break;
      const remaining = maxBytes - total;
      const slice = value.byteLength > remaining ? value.subarray(0, remaining) : value;
      chunks.push(slice);
      total += slice.byteLength;
      if (value.byteLength > remaining) break;
    }
  } finally {
    try {
      await reader.cancel();
    } catch {
      // ignore cancel errors
    }
  }

  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(merged);
}

export interface RawMediaCandidate {
  kind: 'video' | 'audio' | 'stream';
  src: string;
  declaredType?: string | null;
  hasControls?: boolean;
  autoplay?: boolean;
  muted?: boolean;
  hasCaptions?: boolean;
  posterUrl?: string | null;
  crossOriginAttr?: string | null;
  readyState?: number | null;
  networkState?: number | null;
  mediaError?: string | null;
  videoWidth?: number | null;
  videoHeight?: number | null;
  durationSec?: number | null;
}

function isStreamManifestUrl(url: string, contentType?: string | null): 'hls' | 'dash' | null {
  const lowerUrl = url.split('?')[0].toLowerCase();
  const lowerType = (contentType || '').toLowerCase();
  if (lowerUrl.endsWith('.m3u8') || lowerType.includes('mpegurl')) return 'hls';
  if (lowerUrl.endsWith('.mpd') || lowerType.includes('dash+xml')) return 'dash';
  return null;
}

export async function inspectMediaCandidate(
  candidate: RawMediaCandidate,
  pageUrl: string,
  options: ProbeRequestOptions
): Promise<{ item: MediaProbeItem; issues: ScanIssueInput[] }> {
  const issues: ScanIssueInput[] = [];
  const warnings: string[] = [];
  let resolvedKind: 'video' | 'audio' | 'stream' =
    isStreamManifestUrl(candidate.src || '', candidate.declaredType) ? 'stream' : candidate.kind;

  if (!candidate.src || candidate.src.startsWith('blob:') || candidate.src.startsWith('data:')) {
    const playable =
      candidate.src.startsWith('blob:') || candidate.src.startsWith('data:')
        ? !candidate.mediaError
        : false;
    const item: MediaProbeItem = {
      kind: resolvedKind,
      src: candidate.src || '(empty)',
      pageUrl,
      status: null,
      contentType: candidate.declaredType ?? null,
      acceptRanges: false,
      corsAllowed: null,
      hasControls: candidate.hasControls,
      autoplay: candidate.autoplay,
      muted: candidate.muted,
      hasCaptions: candidate.hasCaptions,
      posterUrl: candidate.posterUrl ?? null,
      posterOk: null,
      readyState: candidate.readyState ?? null,
      networkState: candidate.networkState ?? null,
      mediaError: candidate.mediaError ?? (!candidate.src ? 'Missing media src' : null),
      videoWidth: candidate.videoWidth ?? null,
      videoHeight: candidate.videoHeight ?? null,
      durationSec: candidate.durationSec ?? null,
      playable,
      warnings,
    };

    if (!candidate.src) {
      issues.push({
        category: IssueCategory.BROKEN_ASSET,
        severity: IssueSeverity.CRITICAL,
        title: `<${candidate.kind}> element has no playable source URL`,
        description: `Found a <${candidate.kind}> element on ${pageUrl} with no src or <source> attribute.`,
        remediation: `Provide a valid src or child <source src="..." type="..."> element on <${candidate.kind}>.`,
        pageUrl,
        evidence: { ruleId: 'media/missing-source', confidence: 'high', isBlocker: true, kind: candidate.kind },
      });
    } else if (candidate.mediaError) {
      issues.push({
        category: IssueCategory.BROKEN_ASSET,
        severity: IssueSeverity.CRITICAL,
        title: `${candidate.kind.toUpperCase()} playback failed (${candidate.mediaError})`,
        description: `Browser media element failed to decode/load stream "${candidate.src}": ${candidate.mediaError}.`,
        remediation: 'Verify codec compatibility (H.264/AAC or VP9/Opus), MediaSource segments, and network responses.',
        pageUrl,
        evidence: { ruleId: 'media/playback-error', confidence: 'high', isBlocker: true, src: candidate.src, mediaError: candidate.mediaError },
      });
    }

    return { item, issues };
  }

  let resolvedSrc = candidate.src;
  try {
    resolvedSrc = new URL(candidate.src, pageUrl).toString();
  } catch {
    warnings.push('Malformed media URL');
  }

  let status: number | null = null;
  let contentType: string | null = candidate.declaredType ?? null;
  let acceptRanges = false;
  let corsAllowed: boolean | null = null;
  let posterOk: boolean | null = null;
  let playable = true;

  try {
    let probe = await safeProbeFetch(resolvedSrc, {
      ...options,
      method: 'HEAD',
      timeoutMs: 6000,
    });

    // Many streaming CDNs or object stores reject HEAD with 405/403/501 — fall back to 2KB Range GET
    if (probe.response.status === 405 || probe.response.status === 501 || probe.response.status === 403) {
      try {
        await probe.response.body?.cancel();
      } catch {
        // ignore
      }
      probe = await safeProbeFetch(resolvedSrc, {
        ...options,
        method: 'GET',
        headers: { Range: 'bytes=0-2047' },
        timeoutMs: 6000,
      });
    }

    status = probe.response.status;
    contentType = probe.response.headers.get('content-type') || contentType;
    const rangeHeader = (probe.response.headers.get('accept-ranges') || '').toLowerCase();
    acceptRanges = rangeHeader.includes('bytes') || status === 206;

    const srcOrigin = new URL(probe.finalUrl).origin;
    if (srcOrigin !== options.targetOrigin) {
      const acao = probe.response.headers.get('access-control-allow-origin');
      corsAllowed = acao === '*' || acao === options.targetOrigin;
    } else {
      corsAllowed = true;
    }

    const streamKind = isStreamManifestUrl(probe.finalUrl, contentType);
    if (streamKind) {
      resolvedKind = 'stream';
    }
    let manifestBody = '';
    if (streamKind && status < 400) {
      if (probe.response.body) {
        manifestBody = await readBoundedText(probe.response, 32_768);
      }
      if (!manifestBody) {
        const getManifest = await safeProbeFetch(probe.finalUrl, {
          ...options,
          method: 'GET',
          timeoutMs: 6000,
        });
        manifestBody = await readBoundedText(getManifest.response, 32_768);
      }
    } else {
      try {
        await probe.response.body?.cancel();
      } catch {
        // ignore
      }
    }

    if (status >= 400) {
      playable = false;
      issues.push({
        category: IssueCategory.BROKEN_ASSET,
        severity: IssueSeverity.CRITICAL,
        title: `Broken ${candidate.kind} asset (HTTP ${status})`,
        description: `Media resource "${probe.finalUrl}" returned HTTP ${status}.`,
        remediation: 'Verify the media file/CDN URL exists, signed URLs have not expired, and public/CORS policies allow playback.',
        pageUrl,
        evidence: { ruleId: 'media/http-error', confidence: 'high', isBlocker: true, status, src: probe.finalUrl },
      });
    } else if (contentType && contentType.toLowerCase().includes('text/html')) {
      playable = false;
      issues.push({
        category: IssueCategory.BROKEN_ASSET,
        severity: IssueSeverity.CRITICAL,
        title: `Media URL returned HTML instead of audio/video stream`,
        description: `"${probe.finalUrl}" responded with Content-Type "${contentType}" (commonly an SPA fallback 404 rewrite).`,
        remediation: 'Ensure your media file exists in public assets or CDN storage rather than hitting the SPA fallback route.',
        pageUrl,
        evidence: { ruleId: 'media/html-masking-404', confidence: 'high', isBlocker: true, contentType, src: probe.finalUrl },
      });
    } else if (streamKind === 'hls') {
      if (!manifestBody.includes('#EXTM3U')) {
        playable = false;
        issues.push({
          category: IssueCategory.BROKEN_ASSET,
          severity: IssueSeverity.CRITICAL,
          title: 'Invalid HLS (.m3u8) manifest',
          description: `HLS playlist "${probe.finalUrl}" does not begin with valid #EXTM3U header.`,
          remediation: 'Ensure the packager outputs a valid HLS M3U8 playlist with Content-Type application/vnd.apple.mpegurl.',
          pageUrl,
          evidence: { ruleId: 'media/invalid-hls-manifest', confidence: 'high', isBlocker: true, src: probe.finalUrl },
        });
      } else {
        const segmentLine = manifestBody
          .split(/\r?\n/)
          .map((l) => l.trim())
          .find((l) => l.length > 0 && !l.startsWith('#'));
        if (segmentLine) {
          try {
            const segUrl = new URL(segmentLine, probe.finalUrl).toString();
            const segProbe = await safeProbeFetch(segUrl, {
              ...options,
              method: 'HEAD',
              timeoutMs: 5000,
            });
            try {
              await segProbe.response.body?.cancel();
            } catch {
              // ignore
            }
            if (segProbe.response.status >= 400) {
              playable = false;
              issues.push({
                category: IssueCategory.BROKEN_ASSET,
                severity: IssueSeverity.CRITICAL,
                title: `HLS stream segment unreachable (HTTP ${segProbe.response.status})`,
                description: `Playlist "${probe.finalUrl}" loaded, but segment/variant "${segUrl}" returned HTTP ${segProbe.response.status}.`,
                remediation: 'Verify all transcoded HLS segments and variant playlists are uploaded and publicly readable.',
                pageUrl,
                evidence: { ruleId: 'media/broken-hls-segment', confidence: 'high', isBlocker: true, manifest: probe.finalUrl, segment: segUrl, status: segProbe.response.status },
              });
            }
          } catch (segErr) {
            warnings.push(`Segment probe skipped: ${segErr instanceof Error ? segErr.message : 'unreachable'}`);
          }
        }
      }
    } else if (streamKind === 'dash' && !manifestBody.includes('<MPD')) {
      playable = false;
      issues.push({
        category: IssueCategory.BROKEN_ASSET,
        severity: IssueSeverity.CRITICAL,
        title: 'Invalid MPEG-DASH (.mpd) manifest',
        description: `DASH manifest "${probe.finalUrl}" is missing an <MPD> root descriptor.`,
        remediation: 'Verify DASH segmenter output and Content-Type application/dash+xml.',
        pageUrl,
        evidence: { ruleId: 'media/invalid-dash-manifest', confidence: 'high', isBlocker: true, src: probe.finalUrl },
      });
    } else if (
      (candidate.kind === 'video' || candidate.kind === 'audio') &&
      !streamKind &&
      !acceptRanges &&
      status === 200
    ) {
      warnings.push('Server did not advertise Accept-Ranges: bytes (Safari/iOS seeking may fail)');
      issues.push({
        category: IssueCategory.BROKEN_ASSET,
        severity: IssueSeverity.WARNING,
        title: `Media server missing byte-range support (Accept-Ranges: bytes)`,
        description: `"${probe.finalUrl}" returned HTTP 200 without Accept-Ranges: bytes. iOS Safari and timeline scrubbing often fail without 206 Partial Content support.`,
        remediation: 'Serve video/audio from a CDN or storage server that supports HTTP Range requests (206 Partial Content).',
        pageUrl,
        evidence: { ruleId: 'media/missing-byte-ranges', confidence: 'medium', src: probe.finalUrl },
      });
    }

    if (corsAllowed === false && (candidate.crossOriginAttr || streamKind)) {
      warnings.push('Cross-origin media lacks Access-Control-Allow-Origin');
      issues.push({
        category: IssueCategory.NETWORK,
        severity: IssueSeverity.CRITICAL,
        title: 'Cross-origin media/stream blocked by missing CORS header',
        description: `Cross-origin media "${probe.finalUrl}" lacks Access-Control-Allow-Origin for ${options.targetOrigin}, breaking HLS.js, WebAudio, or <canvas> extraction.`,
        remediation: 'Add Access-Control-Allow-Origin header on the media CDN/bucket for your app origin.',
        pageUrl,
        evidence: { ruleId: 'media/cors-blocked', confidence: 'high', isBlocker: true, src: probe.finalUrl },
      });
    }
  } catch (err) {
    playable = false;
    issues.push({
      category: IssueCategory.BROKEN_ASSET,
      severity: IssueSeverity.WARNING,
      title: `Media URL unreachable (${candidate.kind})`,
      description: `Could not probe media source "${resolvedSrc}": ${err instanceof Error ? err.message : String(err)}`,
      remediation: 'Confirm DNS, TLS certificate, SSRF/public accessibility, and signed URL validity.',
      pageUrl,
      evidence: { ruleId: 'media/probe-failed', confidence: 'medium', src: resolvedSrc },
    });
  }

  // Runtime browser playback errors (when executed in Playwright)
  if (candidate.mediaError) {
    playable = false;
    issues.push({
      category: IssueCategory.BROKEN_ASSET,
      severity: IssueSeverity.CRITICAL,
      title: `Browser ${candidate.kind} playback error: ${candidate.mediaError}`,
      description: `<${candidate.kind}> failed inside Chromium (${candidate.mediaError}) for "${resolvedSrc}".`,
      remediation: 'Transcode to standard web codecs (H.264/AAC MP4 or VP9/Opus WebM) and verify CORS/stream headers.',
      pageUrl,
      evidence: { ruleId: 'media/playback-error', confidence: 'high', isBlocker: true, src: resolvedSrc, mediaError: candidate.mediaError },
    });
  } else if (
    candidate.kind === 'video' &&
    typeof candidate.readyState === 'number' &&
    candidate.readyState >= 1 &&
    candidate.videoWidth === 0 &&
    candidate.videoHeight === 0
  ) {
    warnings.push('Video decoded with 0×0 dimensions (unsupported video codec or audio-only track)');
    issues.push({
      category: IssueCategory.BROKEN_ASSET,
      severity: IssueSeverity.WARNING,
      title: 'Video element has 0×0 video dimensions',
      description: `<video src="${resolvedSrc}"> loaded metadata with 0×0 resolution, indicating an unsupported video codec (e.g. HEVC/ProRes in Chromium) or missing video track.`,
      remediation: 'Re-encode video with H.264 (avc1) or VP9/AV1 so browsers render video frames reliably.',
      pageUrl,
      evidence: { ruleId: 'media/zero-dimension-video', confidence: 'medium', src: resolvedSrc },
    });
  }

  // Browser UX & Accessibility checks on media elements
  if (candidate.autoplay && !candidate.muted) {
    warnings.push('Autoplay without muted attribute is blocked by modern browsers');
    issues.push({
      category: IssueCategory.CONSOLE,
      severity: IssueSeverity.WARNING,
      title: `<${candidate.kind}> uses autoplay without muted (blocked by browser policy)`,
      description: `Unmuted autoplay on "${resolvedSrc}" triggers NotAllowedError / silent playback failure in Chrome, Safari, and Firefox.`,
      remediation: 'Add muted playsinline to autoplay background videos, or trigger playback explicitly from a user click.',
      pageUrl,
      evidence: { ruleId: 'media/autoplay-unmuted-trap', confidence: 'high', src: resolvedSrc },
    });
  }

  if ((candidate.kind === 'video' || candidate.kind === 'audio') && !candidate.autoplay && !candidate.hasControls) {
    warnings.push('Missing native controls on non-autoplay media');
    issues.push({
      category: IssueCategory.MOBILE,
      severity: IssueSeverity.INFO,
      title: `<${candidate.kind}> lacks controls attribute`,
      description: `Non-autoplay <${candidate.kind}> "${resolvedSrc}" has no native controls attribute (ensure custom accessible play/pause controls exist).`,
      remediation: 'Add controls attribute or verify accessible keyboard/ARIA custom media controls.',
      pageUrl,
      evidence: { ruleId: 'media/missing-controls', confidence: 'medium', src: resolvedSrc },
    });
  }

  if (candidate.kind === 'video' && !candidate.muted && candidate.hasCaptions === false) {
    warnings.push('Missing <track kind="captions"> for spoken/audio video');
    issues.push({
      category: IssueCategory.SEO,
      severity: IssueSeverity.INFO,
      title: 'Video missing <track kind="captions"> for accessibility',
      description: `Unmuted <video> "${resolvedSrc}" has no caption/subtitle <track> element.`,
      remediation: 'Include <track kind="captions" src="captions.vtt" srclang="en" label="English"> inside <video>.',
      pageUrl,
      evidence: { ruleId: 'media/missing-captions', confidence: 'high', src: resolvedSrc },
    });
  }

  // Probe poster image if specified
  if (candidate.posterUrl) {
    try {
      const posterResolved = new URL(candidate.posterUrl, pageUrl).toString();
      const posterProbe = await safeProbeFetch(posterResolved, {
        ...options,
        method: 'HEAD',
        timeoutMs: 4000,
      });
      try {
        await posterProbe.response.body?.cancel();
      } catch {
        // ignore
      }
      posterOk = posterProbe.response.status < 400;
      if (!posterOk) {
        issues.push({
          category: IssueCategory.BROKEN_ASSET,
          severity: IssueSeverity.WARNING,
          title: `Broken video poster image (HTTP ${posterProbe.response.status})`,
          description: `Poster URL "${posterResolved}" on <video> returned HTTP ${posterProbe.response.status}.`,
          remediation: 'Fix the poster image path so viewers see a crisp thumbnail before playback starts.',
          pageUrl,
          evidence: { ruleId: 'media/broken-poster', confidence: 'high', posterUrl: posterResolved, status: posterProbe.response.status },
        });
      }
    } catch {
      posterOk = false;
    }
  }

  return {
    item: {
      kind: resolvedKind,
      src: resolvedSrc,
      pageUrl,
      status,
      contentType,
      acceptRanges,
      corsAllowed,
      hasControls: candidate.hasControls,
      autoplay: candidate.autoplay,
      muted: candidate.muted,
      hasCaptions: candidate.hasCaptions,
      posterUrl: candidate.posterUrl ?? null,
      posterOk,
      readyState: candidate.readyState ?? null,
      networkState: candidate.networkState ?? null,
      mediaError: candidate.mediaError ?? null,
      videoWidth: candidate.videoWidth ?? null,
      videoHeight: candidate.videoHeight ?? null,
      durationSec: candidate.durationSec ?? null,
      playable,
      warnings,
    },
    issues,
  };
}

export async function probeLinksBatch(
  candidates: Array<{ url: string; sourcePage: string }>,
  options: ProbeRequestOptions & { limit?: number }
): Promise<{
  checkedCount: number;
  brokenLinks: Array<{ url: string; status: number | null; sourcePage: string; internal: boolean }>;
  issues: ScanIssueInput[];
}> {
  const limit = options.limit ?? 14;
  const deduped = new Map<string, string>();

  for (const item of candidates) {
    if (deduped.size >= limit) break;
    try {
      const parsed = new URL(item.url, item.sourcePage);
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') continue;
      parsed.hash = '';
      const norm = parsed.toString();
      if (!deduped.has(norm)) {
        deduped.set(norm, item.sourcePage);
      }
    } catch {
      // ignore invalid URL
    }
  }

  const entries = Array.from(deduped.entries());
  const brokenLinks: Array<{ url: string; status: number | null; sourcePage: string; internal: boolean }> = [];
  const issues: ScanIssueInput[] = [];
  let checkedCount = 0;

  const CONCURRENCY = 4;
  for (let i = 0; i < entries.length; i += CONCURRENCY) {
    const batch = entries.slice(i, i + CONCURRENCY);
    await Promise.all( // shipcheck-ignore: Promise.all concurrency batching, not DB query loop
      batch.map(async ([linkUrl, sourcePage]) => {
        const internal = new URL(linkUrl).origin === options.targetOrigin;
        try {
          let res = await safeProbeFetch(linkUrl, {
            ...options,
            method: 'HEAD',
            timeoutMs: 4500,
          });
          if (res.response.status === 405 || res.response.status === 501) {
            try {
              await res.response.body?.cancel();
            } catch {
              // ignore
            }
            res = await safeProbeFetch(linkUrl, {
              ...options,
              method: 'GET',
              timeoutMs: 4500,
            });
          }
          try {
            await res.response.body?.cancel();
          } catch {
            // ignore
          }
          checkedCount += 1;

          const status = res.response.status;
          // Note 403/429 on external bot-protected domains (LinkedIn, Cloudflare) shouldn't hard-fail builds
          const isExternalBotBlock = !internal && (status === 403 || status === 429 || status === 999);
          if (status >= 400 && !isExternalBotBlock) {
            brokenLinks.push({ url: linkUrl, status, sourcePage, internal });
            issues.push({
              category: IssueCategory.NETWORK,
              severity: internal && status >= 400 ? IssueSeverity.CRITICAL : IssueSeverity.WARNING,
              title: `Broken ${internal ? 'internal' : 'external'} link (HTTP ${status})`,
              description: `Link "${linkUrl}" referenced on ${sourcePage} returned HTTP ${status}.`,
              remediation: internal
                ? 'Fix the dead internal route or update the href target before shipping.'
                : 'Update or remove the broken outbound hyperlink.',
              pageUrl: sourcePage,
              evidence: {
                ruleId: 'network/broken-link',
                confidence: internal ? 'high' : 'medium',
                isBlocker: internal && (status === 404 || status >= 500),
                href: linkUrl,
                status,
                internal,
              },
            });
          }
        } catch {
          checkedCount += 1;
          brokenLinks.push({ url: linkUrl, status: null, sourcePage, internal });
          if (internal) {
            issues.push({
              category: IssueCategory.NETWORK,
              severity: IssueSeverity.WARNING,
              title: `Unreachable internal link`,
              description: `Internal link "${linkUrl}" referenced on ${sourcePage} could not be reached.`,
              remediation: 'Verify route availability and server health.',
              pageUrl: sourcePage,
              evidence: { ruleId: 'network/broken-link', confidence: 'medium', href: linkUrl, internal },
            });
          }
        }
      })
    );
  }

  return { checkedCount, brokenLinks, issues };
}

export async function probeRobotsAndSitemap(
  origin: string,
  options: ProbeRequestOptions
): Promise<{ hasRobotsTxt: boolean | null; hasSitemapXml: boolean | null }> {
  let hasRobotsTxt: boolean | null = null;
  let hasSitemapXml: boolean | null = null;

  await Promise.all([ // shipcheck-ignore: Promise.all parallel fetch, not DB query loop
    (async () => {
      try {
        const res = await safeProbeFetch(`${origin}/robots.txt`, {
          ...options,
          method: 'GET',
          timeoutMs: 3000,
        });
        const ct = (res.response.headers.get('content-type') || '').toLowerCase();
        await res.response.body?.cancel().catch(() => {});
        hasRobotsTxt = res.response.status === 200 && !ct.includes('text/html');
      } catch {
        hasRobotsTxt = false;
      }
    })(),
    (async () => {
      try {
        const res = await safeProbeFetch(`${origin}/sitemap.xml`, {
          ...options,
          method: 'GET',
          timeoutMs: 3000,
        });
        const ct = (res.response.headers.get('content-type') || '').toLowerCase();
        await res.response.body?.cancel().catch(() => {});
        hasSitemapXml = res.response.status === 200 && !ct.includes('text/html');
      } catch {
        hasSitemapXml = false;
      }
    })(),
  ]);

  return { hasRobotsTxt, hasSitemapXml };
}
