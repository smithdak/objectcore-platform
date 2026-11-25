export interface RobotsPolicy {
  allowRules: string[];
  disallowRules: string[];
  crawlDelaySeconds: number | null;
  sitemaps: string[];
}

export interface SitemapEntry {
  loc: string;
  lastmod: string | null;
  hreflangAlternates: Record<string, string>;
}

/**
 * Parses a standard robots.txt document for `*` and `objectcore` user-agent directives.
 */
export function parseRobotsTxt(robotsTxt: string | null | undefined): RobotsPolicy {
  const policy: RobotsPolicy = {
    allowRules: [],
    disallowRules: [],
    crawlDelaySeconds: null,
    sitemaps: [],
  };
  if (!robotsTxt) return policy;

  let activeAgentApplies = false;
  const lines = robotsTxt.split(/\r?\n/);

  for (const rawLine of lines) {
    const line = rawLine.replace(/#.*$/, '').trim();
    if (!line) continue;
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;

    const directive = line.slice(0, colonIdx).trim().toLowerCase();
    const value = line.slice(colonIdx + 1).trim();

    if (directive === 'user-agent') {
      const ua = value.toLowerCase();
      activeAgentApplies = ua === '*' || ua.includes('objectcore');
    } else if (directive === 'sitemap' && value.length > 0) {
      policy.sitemaps.push(value);
    } else if (activeAgentApplies) {
      if (directive === 'disallow' && value.length > 0) {
        policy.disallowRules.push(value);
      } else if (directive === 'allow' && value.length > 0) {
        policy.allowRules.push(value);
      } else if (directive === 'crawl-delay') {
        const parsed = Number.parseFloat(value);
        if (Number.isFinite(parsed) && parsed >= 0) {
          policy.crawlDelaySeconds = parsed;
        }
      }
    }
  }

  return policy;
}

/**
 * Evaluates longest-prefix Allow/Disallow precedence per robots.txt semantics.
 */
export function isPathAllowedByRobots(path: string, policy: RobotsPolicy): boolean {
  let bestAllowLen = -1;
  for (const allow of policy.allowRules) {
    if (path.startsWith(allow) && allow.length > bestAllowLen) {
      bestAllowLen = allow.length;
    }
  }
  let bestDisallowLen = -1;
  for (const disallow of policy.disallowRules) {
    if (path.startsWith(disallow) && disallow.length > bestDisallowLen) {
      bestDisallowLen = disallow.length;
    }
  }
  if (bestDisallowLen === -1) return true;
  return bestAllowLen >= bestDisallowLen;
}

/**
 * Parses a standard XML sitemap (<urlset>) extracting <loc>, <lastmod>, and xhtml:link hreflang alternates.
 */
export function parseSitemapXml(sitemapXml: string | null | undefined): SitemapEntry[] {
  if (!sitemapXml) return [];
  const entries: SitemapEntry[] = [];
  const urlBlockRegex = /<url\b[^>]*>([\s\S]*?)<\/url>/gi;
  let match: RegExpExecArray | null;

  while ((match = urlBlockRegex.exec(sitemapXml)) !== null) {
    const block = match[1] ?? '';
    const locMatch = /<loc\b[^>]*>([\s\S]*?)<\/loc>/i.exec(block);
    if (!locMatch || !locMatch[1]) continue;
    const loc = locMatch[1].trim();
    const lastmodMatch = /<lastmod\b[^>]*>([\s\S]*?)<\/lastmod>/i.exec(block);
    const lastmod = lastmodMatch?.[1]?.trim() || null;

    const hreflangAlternates: Record<string, string> = {};
    const altRegex = /<(?:xhtml:)?link\b[^>]*rel=["']alternate["'][^>]*>/gi;
    let altMatch: RegExpExecArray | null;
    while ((altMatch = altRegex.exec(block)) !== null) {
      const tag = altMatch[0];
      const langMatch = /\bhreflang=["']([^"']+)["']/i.exec(tag);
      const hrefMatch = /\bhref=["']([^"']+)["']/i.exec(tag);
      if (langMatch?.[1] && hrefMatch?.[1]) {
        hreflangAlternates[langMatch[1].trim()] = hrefMatch[1].trim();
      }
    }

    entries.push({ loc, lastmod, hreflangAlternates });
  }

  return entries;
}
