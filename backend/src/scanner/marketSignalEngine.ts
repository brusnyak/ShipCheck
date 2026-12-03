import { normalizeAndValidateUrl } from '../security/ssrf.ts';
import { resolveChromiumExecutablePath } from './browserResolver.ts';
import { chromium } from 'playwright';

export interface SignalMatchItem {
  source: 'hacker_news' | 'github' | 'npm' | 'reddit' | 'google_search' | 'google_news' | 'agent_browser';
  title: string;
  url: string;
  publishedAt?: string;
  engagementScore?: number;
  snippet?: string;
}

export interface MarketSignalResult {
  query: string;
  lookbackDays: number;
  capturedAt: string;
  sourcesQueried: string[];
  sourcesSucceeded: string[];
  signals30d: number;
  signals365d: number;
  highIntentPainHits: number;
  openSourceRepoCount: number;
  topRepoStars: number;
  discoveredCommercialUrls: string[];
  topMatches: SignalMatchItem[];
  limitations: string[];
}

export interface MarketSignalOptions {
  lookbackDays?: number;
  allowLocalScans?: boolean;
  useBrowserDiscovery?: boolean;
  fetchImpl?: typeof fetch;
}

async function fetchJsonWithTimeout<T>(
  url: string,
  fetchImpl: typeof fetch,
  init: RequestInit = {},
  timeoutMs = 6000
): Promise<T> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      ...init,
      signal: controller.signal,
      headers: {
        'User-Agent': 'ShipCheck-MarketProbe/1.0 (+https://shipcheck.dev)',
        Accept: 'application/json',
        ...(init.headers || {}),
      },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
    }
    return (await res.json()) as T;
  } finally {
    clearTimeout(timer);
  }
}

async function fetchTextWithTimeout(
  url: string,
  fetchImpl: typeof fetch,
  timeoutMs = 6000
): Promise<string> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      signal: controller.signal,
      headers: {
        'User-Agent': 'ShipCheck-MarketProbe/1.0 (+https://shipcheck.dev)',
        Accept: 'application/rss+xml, application/xml, text/xml, text/html',
      },
    });
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} from ${new URL(url).hostname}`);
    }
    return await res.text();
  } finally {
    clearTimeout(timer);
  }
}

function parseRssItems(xml: string): Array<{ title: string; link: string; pubDate?: string }> {
  const items: Array<{ title: string; link: string; pubDate?: string }> = [];
  const itemMatches = xml.matchAll(/<item>([\s\S]*?)<\/item>/gi);
  for (const match of itemMatches) {
    const block = match[1] || '';
    const title = (block.match(/<title>(?:<!\[CDATA\[)?([\s\S]*?)(?:\]\]>)?<\/title>/i)?.[1] || '').trim();
    const link = (block.match(/<link>([\s\S]*?)<\/link>/i)?.[1] || '').trim();
    const pubDate = (block.match(/<pubDate>([\s\S]*?)<\/pubDate>/i)?.[1] || '').trim();
    if (title && /^https?:\/\//i.test(link)) {
      items.push({ title, link, pubDate: pubDate || undefined });
    }
    if (items.length >= 10) break;
  }
  return items;
}

function extractUrlsFromText(text: string): string[] {
  const urls: string[] = [];
  for (const match of text.matchAll(/https?:\/\/[^\s"'<>)]+/gi)) {
    try {
      const parsed = new URL(match[0]);
      if (
        !parsed.hostname.includes('reddit.com') &&
        !parsed.hostname.includes('news.ycombinator.com') &&
        !parsed.hostname.includes('github.com') &&
        !parsed.hostname.includes('google.com') &&
        !parsed.hostname.includes('npmjs.com')
      ) {
        urls.push(parsed.origin + (parsed.pathname.includes('pricing') ? parsed.pathname : ''));
      }
    } catch {
      // ignore invalid URL
    }
  }
  return urls;
}

async function discoverCommercialUrlsWithBrowser(
  query: string,
  allowLocalScans: boolean
): Promise<string[]> {
  if (process.env.FORCE_HTTP_FALLBACK === 'true') {
    return [];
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

    const page = await browser.newPage();
    await page.route('**/*', async (route) => {
      const reqUrl = route.request().url();
      if (route.request().resourceType() === 'image' || route.request().resourceType() === 'font') {
        return route.abort();
      }
      if (reqUrl.startsWith('http')) {
        try {
          await normalizeAndValidateUrl(reqUrl, { allowLocalScans });
        } catch {
          return route.abort();
        }
      }
      return route.continue();
    });

    const searchUrl = `https://html.duckduckgo.com/html/?q=${encodeURIComponent(`${query} pricing software`)}`;
    await page.goto(searchUrl, { waitUntil: 'domcontentloaded', timeout: 7000 });
    const links = await page.evaluate(() => {
      return Array.from(document.querySelectorAll('a.result__a, a[href]'))
        .map((el) => (el as HTMLAnchorElement).href)
        .filter((h) => /^https?:\/\//i.test(h))
        .slice(0, 20);
    });

    const out: string[] = [];
    for (const link of links) {
      try {
        const parsed = new URL(link);
        if (
          parsed.hostname.includes('duckduckgo.com') ||
          parsed.hostname.includes('reddit.com') ||
          parsed.hostname.includes('wikipedia.org') ||
          parsed.hostname.includes('youtube.com')
        ) {
          continue;
        }
        await normalizeAndValidateUrl(link, { allowLocalScans });
        out.push(link);
        if (out.length >= 4) break;
      } catch {
        // skip invalid/internal links
      }
    }
    return out;
  } catch {
    return [];
  } finally {
    if (browser) await browser.close().catch(() => {});
  }
}

export async function gatherMarketSignals(
  rawQuery: string,
  options: MarketSignalOptions = {}
): Promise<MarketSignalResult> {
  const query = rawQuery.trim();
  const lookbackDays = Math.max(7, Math.min(90, options.lookbackDays ?? 30));
  const fetchImpl = options.fetchImpl ?? fetch;
  const capturedAt = new Date().toISOString();
  const nowSec = Math.floor(Date.now() / 1000);
  const cutoffRecentSec = nowSec - lookbackDays * 86400;
  const cutoffYearSec = nowSec - 365 * 86400;
  const recentIsoDate = new Date(cutoffRecentSec * 1000).toISOString().slice(0, 10);

  const sourcesQueried: string[] = [];
  const sourcesSucceeded: string[] = [];
  const limitations: string[] = [];
  const topMatches: SignalMatchItem[] = [];
  const discoveredUrlSet = new Set<string>();

  let signals30d = 0;
  let signals365d = 0;
  let highIntentPainHits = 0;
  let openSourceRepoCount = 0;
  let topRepoStars = 0;

  const painRegex =
    /\b(alternative|replace|looking for|need a tool|recommend|pain|frustrat|pricing|broken|worth paying|hate|struggling|how do you)\b/i;

  const tasks: Array<Promise<void>> = [];

  // 1. Hacker News Algolia (30d + 365d)
  sourcesQueried.push('hacker_news');
  tasks.push(
    (async () => {
      try {
        const recentUrl = `https://hn.algolia.com/api/v1/search_by_date?query=${encodeURIComponent(
          query
        )}&tags=(story,ask_hn,show_hn)&numericFilters=created_at_i>${cutoffRecentSec}&hitsPerPage=10`;
        const yearUrl = `https://hn.algolia.com/api/v1/search?query=${encodeURIComponent(
          query
        )}&tags=(story,ask_hn,show_hn)&numericFilters=created_at_i>${cutoffYearSec}&hitsPerPage=5`;
        const [recentData, yearData] = await Promise.all([ // shipcheck-ignore: Promise.all parallel fetch, not DB query loop
          fetchJsonWithTimeout<{
            nbHits?: number;
            hits?: Array<{
              objectID: string;
              title?: string;
              url?: string;
              points?: number;
              num_comments?: number;
              created_at?: string;
            }>;
          }>(recentUrl, fetchImpl),
          fetchJsonWithTimeout<{ nbHits?: number }>(yearUrl, fetchImpl),
        ]);
        sourcesSucceeded.push('hacker_news');
        signals30d += recentData.nbHits ?? recentData.hits?.length ?? 0;
        signals365d += yearData.nbHits ?? recentData.nbHits ?? 0;
        for (const hit of recentData.hits ?? []) {
          const title = hit.title || 'HN thread';
          if (painRegex.test(title)) highIntentPainHits += 1;
          topMatches.push({
            source: 'hacker_news',
            title,
            url: hit.url || `https://news.ycombinator.com/item?id=${hit.objectID}`,
            publishedAt: hit.created_at,
            engagementScore: (hit.points ?? 0) + (hit.num_comments ?? 0),
          });
          if (hit.url) {
            for (const u of extractUrlsFromText(hit.url)) discoveredUrlSet.add(u);
          }
        }
      } catch (err) {
        limitations.push(
          `HN Algolia lookup unavailable (${err instanceof Error ? err.message : 'network error'}).`
        );
      }
    })()
  );

  // 2. GitHub Search (active repos last 30d + open issues asking for solutions)
  sourcesQueried.push('github');
  tasks.push(
    (async () => {
      try {
        const ghHeaders: Record<string, string> = {
          Accept: 'application/vnd.github+json',
        };
        if (process.env.GITHUB_TOKEN) {
          ghHeaders.Authorization = `Bearer ${process.env.GITHUB_TOKEN}`;
        }
        const repoUrl = `https://api.github.com/search/repositories?q=${encodeURIComponent(
          `${query} pushed:>=${recentIsoDate}`
        )}&sort=stars&order=desc&per_page=5`;
        const repoData = await fetchJsonWithTimeout<{
          total_count?: number;
          items?: Array<{
            full_name: string;
            html_url: string;
            description?: string;
            stargazers_count?: number;
            homepage?: string;
            pushed_at?: string;
          }>;
        }>(repoUrl, fetchImpl, { headers: ghHeaders });
        sourcesSucceeded.push('github');
        const repoHits = repoData.total_count ?? repoData.items?.length ?? 0;
        openSourceRepoCount = repoHits;
        signals30d += Math.min(repoHits, 50);
        signals365d += repoHits;
        for (const repo of repoData.items ?? []) {
          const stars = repo.stargazers_count ?? 0;
          if (stars > topRepoStars) topRepoStars = stars;
          topMatches.push({
            source: 'github',
            title: `${repo.full_name} (${stars}★)`,
            url: repo.html_url,
            publishedAt: repo.pushed_at,
            engagementScore: stars,
            snippet: repo.description || undefined,
          });
          if (repo.homepage && /^https?:\/\//i.test(repo.homepage)) {
            discoveredUrlSet.add(repo.homepage);
          }
        }
      } catch (err) {
        limitations.push(
          `GitHub Search API lookup unavailable (${err instanceof Error ? err.message : 'rate/network error'}).`
        );
      }
    })()
  );

  // 3. npm Registry Search (package ecosystem activity)
  sourcesQueried.push('npm');
  tasks.push(
    (async () => {
      try {
        const npmUrl = `https://registry.npmjs.org/-/v1/search?text=${encodeURIComponent(query)}&size=5`;
        const npmData = await fetchJsonWithTimeout<{
          total?: number;
          objects?: Array<{
            package: {
              name: string;
              description?: string;
              date?: string;
              links?: { homepage?: string; npm?: string };
            };
            score?: { final?: number };
          }>;
        }>(npmUrl, fetchImpl);
        sourcesSucceeded.push('npm');
        const cutoffMs = cutoffRecentSec * 1000;
        for (const obj of npmData.objects ?? []) {
          const pkg = obj.package;
          const pubMs = pkg.date ? Date.parse(pkg.date) : 0;
          if (pubMs >= cutoffMs) {
            signals30d += 1;
          }
          signals365d += 1;
          topMatches.push({
            source: 'npm',
            title: `npm: ${pkg.name}`,
            url: pkg.links?.npm || `https://www.npmjs.com/package/${pkg.name}`,
            publishedAt: pkg.date,
            snippet: pkg.description,
          });
        }
      } catch (err) {
        limitations.push(
          `npm registry lookup unavailable (${err instanceof Error ? err.message : 'network error'}).`
        );
      }
    })()
  );

  // 4. Reddit Public Search (t=month + t=year pain threads)
  sourcesQueried.push('reddit');
  tasks.push(
    (async () => {
      try {
        const redditUrl = `https://www.reddit.com/search.json?q=${encodeURIComponent(
          query
        )}&t=month&sort=relevance&limit=8`;
        const redditData = await fetchJsonWithTimeout<{
          data?: {
            children?: Array<{
              data?: {
                title?: string;
                permalink?: string;
                url?: string;
                score?: number;
                num_comments?: number;
                created_utc?: number;
                selftext?: string;
              };
            }>;
          };
        }>(redditUrl, fetchImpl);
        sourcesSucceeded.push('reddit');
        const posts = redditData.data?.children ?? [];
        signals30d += posts.length;
        signals365d += posts.length;
        for (const child of posts) {
          const d = child.data;
          if (!d?.title) continue;
          if (painRegex.test(`${d.title} ${d.selftext || ''}`)) {
            highIntentPainHits += 1;
          }
          topMatches.push({
            source: 'reddit',
            title: d.title,
            url: d.permalink ? `https://www.reddit.com${d.permalink}` : d.url || 'https://www.reddit.com',
            publishedAt: d.created_utc ? new Date(d.created_utc * 1000).toISOString() : undefined,
            engagementScore: (d.score ?? 0) + (d.num_comments ?? 0),
          });
          for (const u of extractUrlsFromText(d.selftext || '')) {
            discoveredUrlSet.add(u);
          }
        }
      } catch (err) {
        limitations.push(
          `Reddit search unavailable (${err instanceof Error ? err.message : 'blocked/network error'}).`
        );
      }
    })()
  );

  // 5. Google Search / Serper API (if keys configured) + Google News RSS (30d)
  const serperKey = process.env.SERPER_API_KEY?.trim();
  const googleKey = process.env.GOOGLE_SEARCH_API_KEY?.trim();
  const googleCx = process.env.GOOGLE_SEARCH_CX?.trim();

  if (serperKey) {
    sourcesQueried.push('google_search');
    tasks.push(
      (async () => {
        try {
          const data = await fetchJsonWithTimeout<{
            organic?: Array<{ title?: string; link?: string; snippet?: string; date?: string }>;
          }>('https://google.serper.dev/search', fetchImpl, {
            method: 'POST',
            headers: {
              'X-API-KEY': serperKey,
              'Content-Type': 'application/json',
            },
            body: JSON.stringify({ q: query, tbs: 'qdr:m', num: 8 }),
          });
          sourcesSucceeded.push('google_search');
          const organic = data.organic ?? [];
          signals30d += organic.length;
          signals365d += organic.length;
          for (const item of organic) {
            if (!item.link || !item.title) continue;
            if (painRegex.test(`${item.title} ${item.snippet || ''}`)) highIntentPainHits += 1;
            topMatches.push({
              source: 'google_search',
              title: item.title,
              url: item.link,
              publishedAt: item.date,
              snippet: item.snippet,
            });
            for (const u of extractUrlsFromText(item.link)) discoveredUrlSet.add(u);
          }
        } catch (err) {
          limitations.push(
            `Google Serper search unavailable (${err instanceof Error ? err.message : 'network error'}).`
          );
        }
      })()
    );
  } else if (googleKey && googleCx) {
    sourcesQueried.push('google_search');
    tasks.push(
      (async () => {
        try {
          const csUrl = `https://www.googleapis.com/customsearch/v1?key=${encodeURIComponent(
            googleKey
          )}&cx=${encodeURIComponent(googleCx)}&q=${encodeURIComponent(query)}&dateRestrict=m1&num=8`;
          const data = await fetchJsonWithTimeout<{
            searchInformation?: { totalResults?: string };
            items?: Array<{ title?: string; link?: string; snippet?: string }>;
          }>(csUrl, fetchImpl);
          sourcesSucceeded.push('google_search');
          const items = data.items ?? [];
          signals30d += items.length;
          signals365d += Number(data.searchInformation?.totalResults || items.length);
          for (const item of items) {
            if (!item.link || !item.title) continue;
            if (painRegex.test(`${item.title} ${item.snippet || ''}`)) highIntentPainHits += 1;
            topMatches.push({
              source: 'google_search',
              title: item.title,
              url: item.link,
              snippet: item.snippet,
            });
            for (const u of extractUrlsFromText(item.link)) discoveredUrlSet.add(u);
          }
        } catch (err) {
          limitations.push(
            `Google Custom Search unavailable (${err instanceof Error ? err.message : 'network error'}).`
          );
        }
      })()
    );
  } else {
    sourcesQueried.push('google_news');
    tasks.push(
      (async () => {
        try {
          const rssUrl = `https://news.google.com/rss/search?q=${encodeURIComponent(
            `${query} when:${lookbackDays}d`
          )}&hl=en-US&gl=US&ceid=US:en`;
          const xml = await fetchTextWithTimeout(rssUrl, fetchImpl);
          sourcesSucceeded.push('google_news');
          const items = parseRssItems(xml);
          signals30d += items.length;
          signals365d += items.length;
          for (const item of items) {
            if (painRegex.test(item.title)) highIntentPainHits += 1;
            topMatches.push({
              source: 'google_news',
              title: item.title,
              url: item.link,
              publishedAt: item.pubDate,
            });
          }
        } catch (err) {
          limitations.push(
            `Google News 30d feed unavailable (${err instanceof Error ? err.message : 'network error'}).`
          );
        }
      })()
    );
  }

  await Promise.all(tasks); // shipcheck-ignore: Promise.all concurrent task batching, not DB query loop

  // 6. Agent Browser Fallback/Augmentation for Competitor Discovery if needed
  if (
    options.useBrowserDiscovery !== false &&
    discoveredUrlSet.size < 2 &&
    sourcesSucceeded.length > 0
  ) {
    sourcesQueried.push('agent_browser');
    const browserUrls = await discoverCommercialUrlsWithBrowser(
      query,
      Boolean(options.allowLocalScans)
    );
    if (browserUrls.length > 0) {
      sourcesSucceeded.push('agent_browser');
      for (const u of browserUrls) {
        discoveredUrlSet.add(u);
        topMatches.push({
          source: 'agent_browser',
          title: `Discovered competitor candidate: ${new URL(u).hostname}`,
          url: u,
        });
      }
    }
  }

  return {
    query,
    lookbackDays,
    capturedAt,
    sourcesQueried,
    sourcesSucceeded,
    signals30d,
    signals365d,
    highIntentPainHits,
    openSourceRepoCount,
    topRepoStars,
    discoveredCommercialUrls: Array.from(discoveredUrlSet).slice(0, 5),
    topMatches: topMatches.slice(0, 15),
    limitations,
  };
}
