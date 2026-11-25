import type { GenericDiscoveryMode } from '@objectcore/protocol-contracts';
import type { GenericWebSourceInput } from './types.js';

export function buildDefaultGenericSource(
  baseEndpoint: string,
  mode: GenericDiscoveryMode,
): GenericWebSourceInput {
  const base = baseEndpoint.replace(/\/$/, '');

  const defaultDomPages = [
    {
      url: `${base}/home`,
      path: '/home',
      locale: 'en-US',
      status: 200,
      etag: 'W/"home-v1"',
      last_modified: '2026-01-01T00:00:00Z',
      html: `<!doctype html>
<html lang="en-US">
<head>
  <title>Generic Web Home</title>
  <meta name="description" content="Canonical generic web platform landing page" />
  <link rel="canonical" href="${base}/home" />
  <link rel="alternate" hreflang="en-US" href="${base}/home" />
  <script type="application/ld+json">{"@context":"https://schema.org","@type":"Article","headline":"Generic Web Home","slug":"/home"}</script>
</head>
<body>
  <header><h1>Platform Portal</h1></header>
  <nav><a href="/home">Home</a><a href="/search">Search</a><a href="/contact">Contact</a></nav>
  <main>
    <section>
      <h2>Featured Overview</h2>
      <img src="${base}/media/hero.png" alt="Portal hero illustration" width="1200" height="630" />
    </section>
    <div data-hydrate="interactive-card"><script>window.__CARD_STATE__={};</script></div>
    <div id="root"></div>
  </main>
  <footer><p>Public Portal Footer</p></footer>
</body>
</html>`,
      persona_variants: [
        {
          persona_id: 'eu_visitor',
          geo_country: 'DE',
          slot_name: 'main',
          variant_heading: 'Regional EU Portal Overview',
        },
      ],
    },
    {
      url: `${base}/contact`,
      path: '/contact',
      locale: 'en-US',
      status: 200,
      etag: 'W/"contact-v1"',
      last_modified: '2026-01-01T00:00:00Z',
      html: `<!doctype html>
<html lang="en-US">
<head>
  <title>Contact</title>
  <link rel="canonical" href="${base}/contact" />
</head>
<body>
  <main>
    <h1>Contact Us</h1>
    <form action="/api/contact" method="POST">
      <input type="email" name="email" required />
      <textarea name="message"></textarea>
    </form>
  </main>
</body>
</html>`,
    },
    {
      url: `${base}/search`,
      path: '/search',
      locale: 'en-US',
      status: 200,
      etag: 'W/"search-v1"',
      last_modified: '2026-01-01T00:00:00Z',
      html: `<!doctype html>
<html lang="en-US">
<head>
  <title>Search</title>
  <link rel="canonical" href="${base}/search" />
</head>
<body>
  <main>
    <h1>Site Search</h1>
    <form action="/api/search" method="GET">
      <input type="search" name="q" />
    </form>
  </main>
</body>
</html>`,
    },
    {
      url: `${base}/member/portal`,
      path: '/member/portal',
      locale: 'en-US',
      status: 401,
      html: `<html><head><title>Protected Portal</title></head><body><main><h1>Sign in required</h1></main></body></html>`,
    },
  ];

  const defaultRobots = `User-agent: *\nDisallow: /internal/\nAllow: /\nCrawl-delay: 0.1\nSitemap: ${base}/sitemap.xml\n`;
  const defaultSitemap = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">
  <url>
    <loc>${base}/home</loc>
    <lastmod>2026-01-01T00:00:00Z</lastmod>
    <xhtml:link rel="alternate" hreflang="en-US" href="${base}/home" />
  </url>
  <url>
    <loc>${base}/contact</loc>
    <lastmod>2026-01-01T00:00:00Z</lastmod>
  </url>
  <url>
    <loc>${base}/search</loc>
    <lastmod>2026-01-01T00:00:00Z</lastmod>
  </url>
</urlset>`;

  if (mode === 'OPENAPI_REST') {
    return {
      discovery_mode: mode,
      base_url: base,
      robots_txt: defaultRobots,
      sitemap_xml: defaultSitemap,
      dom_pages: defaultDomPages,
      openapi: {
        openapi: '3.1.0',
        info: { title: 'Generic Headless Content API', version: '1.0.0' },
        servers: [{ url: base }],
        components: {
          schemas: {
            Article: {
              type: 'object',
              required: ['slug', 'title', 'status'],
              properties: {
                slug: { type: 'string', pattern: '^/[a-z0-9-/]+$' },
                title: { type: 'string', minLength: 1, maxLength: 200 },
                status: { type: 'string', enum: ['draft', 'review', 'published'] },
                tags: { type: 'array', items: { type: 'string' } },
              },
            },
          },
          securitySchemes: {
            oidcBearer: {
              type: 'openIdConnect',
              openIdConnectUrl: `${base}/.well-known/openid-configuration`,
            },
          },
        },
        paths: {
          '/api/articles': {
            get: { summary: 'List articles' },
          },
          '/api/search': {
            get: { summary: 'Search content index' },
          },
          '/api/contact': {
            post: { operationId: 'submitContactForm', summary: 'Submit contact inquiry' },
          },
        },
        webhooks: {
          contentUpdated: { post: { summary: 'Content update notification' } },
        },
        sample_records: {
          Article: [
            { slug: '/articles/welcome', title: 'Welcome Guide', status: 'published' },
          ],
        },
      },
    };
  }

  if (mode === 'GRAPHQL_INTROSPECTION') {
    return {
      discovery_mode: mode,
      base_url: base,
      robots_txt: defaultRobots,
      sitemap_xml: defaultSitemap,
      dom_pages: defaultDomPages,
      graphql: {
        __schema: {
          queryType: { name: 'Query' },
          mutationType: { name: 'Mutation' },
          types: [
            {
              kind: 'ENUM',
              name: 'ContentStatus',
              enumValues: [{ name: 'DRAFT' }, { name: 'REVIEW' }, { name: 'PUBLISHED' }],
            },
            {
              kind: 'OBJECT',
              name: 'Page',
              fields: [
                { name: 'slug', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'String' } } },
                { name: 'title', type: { kind: 'NON_NULL', ofType: { kind: 'SCALAR', name: 'String' } } },
                { name: 'status', type: { kind: 'ENUM', name: 'ContentStatus' } },
              ],
            },
            {
              kind: 'OBJECT',
              name: 'Query',
              fields: [
                { name: 'searchPages', type: { kind: 'LIST', ofType: { kind: 'OBJECT', name: 'Page' } } },
              ],
            },
            {
              kind: 'OBJECT',
              name: 'Mutation',
              fields: [
                { name: 'submitInquiry', type: { kind: 'SCALAR', name: 'Boolean' } },
              ],
            },
          ],
        },
        sample_entities: {
          Page: [{ slug: '/pages/overview', title: 'Platform Overview', status: 'PUBLISHED' }],
        },
      },
      oidc_discovery: {
        issuer: base,
        roles_claim_key: 'roles',
        role_mappings: [
          {
            role_name: 'content_reader',
            claim_values: ['reader'],
            capability_class: 'read_author',
            allowed_paths: ['/api/*'],
          },
        ],
      },
    };
  }

  if (mode === 'READONLY_SQL_EXPORT') {
    return {
      discovery_mode: mode,
      base_url: base,
      robots_txt: defaultRobots,
      sitemap_xml: defaultSitemap,
      dom_pages: defaultDomPages,
      sql_export: {
        database_dialect: 'postgresql-readonly',
        watermark_iso: '2026-01-01T00:00:00.000Z',
        tables: [
          {
            table_name: 'pages',
            primary_key: 'id',
            watermark_column: 'updated_at',
            columns: [
              { name: 'id', data_type: 'string', nullable: false },
              { name: 'slug', data_type: 'string', nullable: false, max_length: 256 },
              { name: 'title', data_type: 'string', nullable: false, localized: true },
              { name: 'status', data_type: 'string', nullable: false, enum_values: ['draft', 'published'] },
            ],
            rows: [
              { id: 'pg-1', slug: '/docs/start', title: 'Getting Started', status: 'published' },
            ],
          },
        ],
        workflows: [
          {
            name: 'EditorialSqlFlow',
            states: [
              { name: 'draft', is_terminal: false, is_published_equivalent: false },
              { name: 'published', is_terminal: true, is_published_equivalent: true },
            ],
            transitions: [{ from: 'draft', to: 'published', trigger: 'publish' }],
            in_flight: [{ entity_slug: '/docs/start', revision: 'rev-1', state: 'published', pending_approvals: 0 }],
          },
        ],
        media: [
          {
            filename: 'diagram.png',
            mime_type: 'image/png',
            content_text: 'sql-media-diagram-bytes',
            width_px: 800,
            height_px: 450,
            alt_text: 'Architecture diagram',
            entity_slug: '/docs/start',
          },
        ],
      },
      oidc_discovery: {
        issuer: base,
        roles_claim_key: 'groups',
        role_mappings: [
          {
            role_name: 'sql_readonly_auditor',
            claim_values: ['auditor'],
            capability_class: 'read_author',
          },
        ],
      },
    };
  }

  // HEADLESS_DOM_CRAWL
  return {
    discovery_mode: mode,
    base_url: base,
    robots_txt: defaultRobots,
    sitemap_xml: defaultSitemap,
    dom_pages: defaultDomPages,
  };
}
