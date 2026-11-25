import type {
  IRCanonicalValue,
  IRCompositionNode,
  IRExperiencePolicy,
  IRFieldSpec,
  IRFormSpec,
  IRNodeId,
  OpaqueFragment,
  TimestampUTC,
} from '@objectcore/ir-contracts';
import {
  computeSpecificityTuple,
  emptyUnknownBag,
  makeBlake3BlobDigest,
  makeNodeId,
  makePhash16,
  makeProvenance,
  makeSha256BlobDigest,
  normalizeUrlHostAndPath,
} from '../id-utils.js';
import type { DomPageFixture } from '../types.js';
import type { ExtractedIRSet } from './extracted-set.js';
import { isPathAllowedByRobots, type RobotsPolicy, type SitemapEntry } from './robots-sitemap.js';

function stripTags(html: string): string {
  return html.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim();
}

function extractTagAttr(tag: string, attr: string): string | null {
  const re = new RegExp(`\\b${attr}=["']([^"']*)["']`, 'i');
  const m = re.exec(tag);
  return m?.[1] !== undefined ? m[1].trim() : null;
}

function makeOpaqueFragment(params: {
  rawPayload: string;
  mediaType: string;
  dialectHint: string;
  freeVars: string[];
  sideEffectMarkers: string[];
  liftableConfidence: number;
}): OpaqueFragment {
  const fragHash = makeBlake3BlobDigest(`${params.dialectHint}:${params.rawPayload}`);
  const blobDigest = makeSha256BlobDigest(params.rawPayload);
  const byteLen = Buffer.byteLength(params.rawPayload, 'utf8');
  return {
    fragment_hash: fragHash,
    media_type: params.mediaType,
    source_dialect_hint: params.dialectHint,
    raw_payload_ref: {
      blob_id: `frag-${blobDigest.digest_hex.slice(0, 12)}`,
      content_digest: blobDigest,
      byte_length: byteLen,
      media_type: params.mediaType,
      storage_scheme: 'cas-blob',
    },
    extracted_free_variables: [...new Set(params.freeVars)].sort(),
    side_effect_markers: [...new Set(params.sideEffectMarkers)].sort(),
    liftable_confidence: params.liftableConfidence,
  };
}

export function extractJsonLdBlocks(html: string): Array<Record<string, IRCanonicalValue>> {
  const blocks: Array<Record<string, IRCanonicalValue>> = [];
  const re = /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(html)) !== null) {
    const raw = (m[1] ?? '').trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        blocks.push(parsed as Record<string, IRCanonicalValue>);
      }
    } catch {
      // Ignore malformed JSON-LD gracefully
    }
  }
  return blocks;
}

export function extractHtmlSemanticSummary(html: string, baseUrl: string): {
  title: string;
  metaDescription: string | null;
  canonicalUrl: string | null;
  hreflangLinks: Record<string, string>;
  headingsOutline: string[];
  jsonLdBlocks: IRCanonicalValue[];
  ariaLandmarks: string[];
  internalLinks: string[];
} {
  const titleMatch = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  const title = titleMatch?.[1] ? stripTags(titleMatch[1]) : 'Untitled Page';

  let metaDescription: string | null = null;
  const metaRegex = /<meta\b[^>]*>/gi;
  let metaMatch: RegExpExecArray | null;
  while ((metaMatch = metaRegex.exec(html)) !== null) {
    const name = extractTagAttr(metaMatch[0], 'name')?.toLowerCase();
    if (name === 'description') {
      metaDescription = extractTagAttr(metaMatch[0], 'content');
      break;
    }
  }

  let canonicalUrl: string | null = null;
  const hreflangLinks: Record<string, string> = {};
  const linkRegex = /<link\b[^>]*>/gi;
  let linkMatch: RegExpExecArray | null;
  while ((linkMatch = linkRegex.exec(html)) !== null) {
    const rel = extractTagAttr(linkMatch[0], 'rel')?.toLowerCase();
    const href = extractTagAttr(linkMatch[0], 'href');
    if (rel === 'canonical' && href) {
      canonicalUrl = href;
    } else if (rel === 'alternate' && href) {
      const hreflang = extractTagAttr(linkMatch[0], 'hreflang');
      if (hreflang) {
        hreflangLinks[hreflang] = href;
      }
    }
  }

  const headingsOutline: string[] = [];
  const headingRegex = /<h([1-6])\b[^>]*>([\s\S]*?)<\/h\1>/gi;
  let hMatch: RegExpExecArray | null;
  while ((hMatch = headingRegex.exec(html)) !== null) {
    const text = stripTags(hMatch[2] ?? '');
    if (text) headingsOutline.push(text);
  }

  const jsonLdBlocks = extractJsonLdBlocks(html);

  const landmarkSet = new Set<string>();
  const tagSlotMap: Array<[RegExp, string]> = [
    [/<header\b|role=["']banner["']/i, 'banner'],
    [/<nav\b|role=["']navigation["']/i, 'navigation'],
    [/<main\b|role=["']main["']/i, 'main'],
    [/<aside\b|role=["']complementary["']/i, 'complementary'],
    [/<footer\b|role=["']contentinfo["']/i, 'contentinfo'],
  ];
  for (const [re, name] of tagSlotMap) {
    if (re.test(html)) landmarkSet.add(name);
  }
  const ariaLandmarks = [...landmarkSet].sort();

  const internalLinksSet = new Set<string>();
  const aRegex = /<a\b[^>]*href=["']([^"']+)["'][^>]*>/gi;
  let aMatch: RegExpExecArray | null;
  let baseHost = '';
  try {
    baseHost = new URL(baseUrl).hostname;
  } catch {
    baseHost = '';
  }
  while ((aMatch = aRegex.exec(html)) !== null) {
    const href = aMatch[1]?.trim();
    if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('javascript:')) continue;
    if (href.startsWith('/')) {
      internalLinksSet.add(href);
    } else {
      try {
        const u = new URL(href);
        if (baseHost && u.hostname === baseHost) {
          internalLinksSet.add(u.pathname || '/');
        }
      } catch {
        // Ignore invalid URL
      }
    }
  }

  return {
    title,
    metaDescription,
    canonicalUrl,
    hreflangLinks,
    headingsOutline,
    jsonLdBlocks,
    ariaLandmarks,
    internalLinks: [...internalLinksSet].sort(),
  };
}

export function extractFromDomPages(params: {
  pages: DomPageFixture[];
  sitemapEntries: SitemapEntry[];
  robotsPolicy: RobotsPolicy;
  respectRobotsTxt: boolean;
  baseEndpoint: string;
  defaultLocale: string;
  ts: TimestampUTC;
  out: ExtractedIRSet;
}): void {
  const {
    pages,
    sitemapEntries,
    robotsPolicy,
    respectRobotsTxt,
    baseEndpoint,
    defaultLocale,
    ts,
    out,
  } = params;

  const sourceSystemKind = 'generic-headless-dom';
  const { host: defaultHost, scheme: defaultScheme } = normalizeUrlHostAndPath(baseEndpoint, 'web.example.com');
  const seenRouteKeys = new Set<string>();
  let routeRank = out.route_entries.length;

  // Map sitemap lastmod & hreflang by path
  const sitemapByPath = new Map<string, SitemapEntry>();
  for (const sm of sitemapEntries) {
    const { path } = normalizeUrlHostAndPath(sm.loc, defaultHost);
    sitemapByPath.set(path, sm);
  }

  // Ensure a base WebPage schema exists if needed
  const getOrCreateSchemaForType = (typeName: string, jsonLdProps: string[]): IRNodeId => {
    const existing = out.schemas.find((s) => s.logical_name === typeName);
    if (existing) return existing.schema_id;
    const schemaId = makeNodeId('schemas_content', `dom:schema:${typeName}`);
    const fieldNames = new Set(['title', 'description', 'slug', ...jsonLdProps]);
    const fields: IRFieldSpec[] = [...fieldNames].sort().map((fname) => ({
      field_name: fname,
      field_type: { kind: 'Primitive', primitive: 'string' },
      required: fname === 'title' || fname === 'slug',
      localized: fname === 'title' || fname === 'description',
      shared_across_versions: false,
      default_value: null,
      deprecation_note: null,
    }));
    out.schemas.push({
      schema_id: schemaId,
      logical_name: typeName,
      version: '1.0.0',
      inheritance_parent_ids: [],
      composition_mixin_ids: [],
      fields,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[schemaId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: `${baseEndpoint.replace(/\/$/, '')}#schema:${typeName}`,
      extractedAt: ts,
      fidelityTier: 'crawl_assisted',
      confidenceScore: jsonLdProps.length > 0 ? 0.8 : 0.65,
      extractionNotes: [
        jsonLdProps.length > 0
          ? 'Inferred from JSON-LD structured data'
          : 'Inferred from structural DOM landmark clustering',
      ],
    });
    return schemaId;
  };

  for (const page of pages) {
    const pagePath = page.path.startsWith('/') ? page.path : `/${page.path}`;
    if (respectRobotsTxt && !isPathAllowedByRobots(pagePath, robotsPolicy)) {
      continue;
    }

    const locale = page.locale ?? defaultLocale;
    const { host, scheme } = normalizeUrlHostAndPath(page.url, defaultHost);
    const status = page.status ?? 200;
    const summary = extractHtmlSemanticSummary(page.html, page.url);
    const smEntry = sitemapByPath.get(pagePath);

    // 1. Auth boundary detection (401/403)
    if (status === 401 || status === 403) {
      const policyId = makeNodeId('identity_policies', `dom:auth-boundary:${pagePath}`);
      out.identity_policies.push({
        policy_id: policyId,
        subject_kind: 'claim_principal',
        external_role_name: `authenticated_route_${pagePath.replace(/[^a-zA-Z0-9]+/g, '_')}`,
        oidc_mapping: {
          issuer_hint: `${scheme}://${host}/.well-known/openid-configuration`,
          claim_key: 'sub',
          claim_values: ['authenticated'],
          suggested_capability_class: 'read_author',
        },
        abac_rules: [
          {
            resource_selector: `route:${pagePath}`,
            allowed_actions: ['read'],
            condition: {
              kind: 'ContextCompare',
              attribute: 'principal.authenticated',
              operator: 'eq',
              value: false,
            },
            effect: 'deny',
          },
          {
            resource_selector: `route:${pagePath}`,
            allowed_actions: ['read'],
            condition: {
              kind: 'ContextCompare',
              attribute: 'principal.authenticated',
              operator: 'eq',
              value: true,
            },
            effect: 'allow',
          },
        ],
        privilege_scope_summary: `HTTP ${status} auth boundary detected on ${pagePath}`,
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[policyId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: page.url,
        extractedAt: ts,
        fidelityTier: 'crawl_assisted',
        confidenceScore: 0.92,
        extractionNotes: [`HTTP ${status} unauthenticated boundary probe`],
      });
    }

    // 2. Entity & Schema from JSON-LD / HTML metadata
    const primaryJsonLd = summary.jsonLdBlocks[0] as Record<string, IRCanonicalValue> | undefined;
    const typeName =
      primaryJsonLd && typeof primaryJsonLd['@type'] === 'string'
        ? primaryJsonLd['@type']
        : 'WebPage';
    const jsonLdKeys = primaryJsonLd
      ? Object.keys(primaryJsonLd).filter((k) => !k.startsWith('@') && !k.startsWith('_'))
      : [];
    const schemaId = getOrCreateSchemaForType(typeName, jsonLdKeys);
    const entityId = makeNodeId('schemas_content', `dom:entity:${locale}:${pagePath}`);

    const sharedFields: Record<string, IRCanonicalValue> = {
      slug: pagePath,
      http_status: status,
    };
    if (primaryJsonLd) {
      for (const k of jsonLdKeys) {
        sharedFields[k] = primaryJsonLd[k] ?? null;
      }
    }

    out.entities.push({
      entity_id: entityId,
      schema_id: schemaId,
      canonical_slug: pagePath,
      version_id: page.etag ?? page.last_modified ?? 'v1',
      lifecycle_state_ref: 'published',
      is_fallback_shared: true,
      localized_fields: {
        [locale]: {
          title: summary.title,
          description: summary.metaDescription ?? summary.headingsOutline[0] ?? summary.title,
        },
      },
      shared_fields: sharedFields,
      parent_entity_id: null,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[entityId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: page.url,
      sourceRevision: page.etag ?? page.last_modified ?? smEntry?.lastmod ?? null,
      extractedAt: ts,
      fidelityTier: 'crawl_assisted',
      confidenceScore: primaryJsonLd ? 0.82 : 0.68,
      extractionNotes: [
        primaryJsonLd
          ? 'Extracted from HTML JSON-LD + semantic headings'
          : 'Extracted from structural HTML crawl',
      ],
    });

    // 3. Routes (Serve200 / Redirect3xx / Gone410)
    const hreflangs: Record<string, string> = {
      [locale]: summary.canonicalUrl ?? page.url,
      ...(smEntry?.hreflangAlternates ?? {}),
      ...summary.hreflangLinks,
    };
    const routeUniqueKey = `${host}\0${pagePath}\0${locale}`;
    if (!seenRouteKeys.has(routeUniqueKey)) {
      seenRouteKeys.add(routeUniqueKey);
      const routeId = makeNodeId('routes', `dom:route:${host}:${locale}:${pagePath}`);
      const isRedirect = status >= 300 && status < 400 && Boolean(page.redirect_target_url);
      const isGone = status === 410;
      out.route_entries.push({
        route_id: routeId,
        host_pattern: host,
        path_pattern: pagePath,
        query_matchers: {},
        locale,
        precedence_rank: routeRank++,
        specificity_tuple: computeSpecificityTuple(pagePath),
        disposition: isRedirect ? 'Redirect3xx' : isGone ? 'Gone410' : status === 200 ? 'Serve200' : 'CustomStatus',
        target_entity_id: isRedirect || isGone ? null : entityId,
        redirect_target_url: isRedirect ? (page.redirect_target_url ?? null) : null,
        status_code: status,
        canonical_url: summary.canonicalUrl ?? `${scheme}://${host}${pagePath}`,
        hreflang_alternates: hreflangs,
        preserve_query_string: false,
      });
    }

    // Ensure host_binding exists
    if (!out.host_bindings.some((hb) => hb.host_pattern === host)) {
      out.host_bindings.push({
        host_pattern: host,
        scheme,
        port: null,
        default_locale: defaultLocale,
        root_entity_id: pagePath === '/' || pagePath === '/home' ? entityId : null,
        site_key: 'default',
      });
    }

    // 4. Composition Tree (ARIA landmarks + purity classification + OpaqueFragment quarantine)
    const treeId = makeNodeId('compositions', `dom:tree:${locale}:${pagePath}`);
    const rootSlots: Record<string, IRCompositionNode[]> = {};

    const addSlotNode = (slot: string, node: IRCompositionNode): void => {
      if (!rootSlots[slot]) rootSlots[slot] = [];
      rootSlots[slot]!.push(node);
    };

    const landmarkRegexes: Array<{ slot: string; regex: RegExp; intent: string }> = [
      { slot: 'header', regex: /<header\b[^>]*>([\s\S]*?)<\/header>/gi, intent: 'SiteHeader' },
      { slot: 'nav', regex: /<nav\b[^>]*>([\s\S]*?)<\/nav>/gi, intent: 'NavigationMenu' },
      { slot: 'main', regex: /<main\b[^>]*>([\s\S]*?)<\/main>/gi, intent: 'MainContentSection' },
      { slot: 'aside', regex: /<aside\b[^>]*>([\s\S]*?)<\/aside>/gi, intent: 'ComplementarySidebar' },
      { slot: 'footer', regex: /<footer\b[^>]*>([\s\S]*?)<\/footer>/gi, intent: 'SiteFooter' },
    ];

    let primaryMainNodeId: IRNodeId | null = null;
    for (const lm of landmarkRegexes) {
      let lmMatch: RegExpExecArray | null;
      let idx = 0;
      while ((lmMatch = lm.regex.exec(page.html)) !== null) {
        const innerHtml = lmMatch[1] ?? '';
        const nodeId = makeNodeId('compositions', `dom:node:${locale}:${pagePath}:${lm.slot}:${idx}`);
        if (lm.slot === 'main' && primaryMainNodeId === null) {
          primaryMainNodeId = nodeId;
        }

        const hasOpaqueSpa = /<canvas\b|data-spa-root|id=["'](?:root|app|__next)["']\s*>\s*<\/div>/i.test(lmMatch[0])
          || /g-recaptcha|h-captcha|turnstile/i.test(innerHtml);
        const hasHybridWidget = !hasOpaqueSpa && (/data-hydrate|hx-get|hx-post|<script\b/i.test(innerHtml));

        const purity = hasOpaqueSpa ? 'opaque_imperative' : hasHybridWidget ? 'hybrid' : 'pure_data';
        const residual =
          purity === 'pure_data'
            ? null
            : makeOpaqueFragment({
                rawPayload: lmMatch[0],
                mediaType: 'text/html',
                dialectHint: hasOpaqueSpa ? 'generic-dom-spa' : 'generic-dom-ssr-widget',
                freeVars: hasHybridWidget ? ['widget_state'] : ['spa_mount_props'],
                sideEffectMarkers: /hx-post|<form/i.test(innerHtml) ? ['dom_network_submit'] : [],
                liftableConfidence: hasOpaqueSpa ? 0.25 : 0.65,
              });

        const headingText = stripTags(innerHtml).slice(0, 120) || summary.title;
        addSlotNode(lm.slot, {
          node_id: nodeId,
          slot_name: lm.slot,
          order_index: idx,
          component_intent: {
            component_name: lm.intent,
            intent_category: lm.slot,
            prop_schema_ref: schemaId,
          },
          props: {
            text_preview: { value_type: 'string', value: headingText },
          },
          data_bindings:
            lm.slot === 'main'
              ? [
                  {
                    target_prop: 'text_preview',
                    source_entity_id: entityId,
                    source_field_path: 'title',
                    transform_expr: null,
                  },
                ]
              : [],
          purity,
          residual_template_ast_or_markup: residual,
          children: [],
          personalization_policy_ref: null,
          unknown_fields: emptyUnknownBag(),
        });
        idx++;
      }
    }

    // Fallback main slot if page had no explicit landmark
    if (Object.keys(rootSlots).length === 0) {
      const mainNodeId = makeNodeId('compositions', `dom:node:${locale}:${pagePath}:main:0`);
      primaryMainNodeId = mainNodeId;
      addSlotNode('main', {
        node_id: mainNodeId,
        slot_name: 'main',
        order_index: 0,
        component_intent: {
          component_name: 'DocumentBody',
          intent_category: 'main',
          prop_schema_ref: schemaId,
        },
        props: {
          heading: { value_type: 'string', value: summary.headingsOutline[0] ?? summary.title },
        },
        data_bindings: [
          {
            target_prop: 'heading',
            source_entity_id: entityId,
            source_field_path: 'title',
            transform_expr: null,
          },
        ],
        purity: 'pure_data',
        residual_template_ast_or_markup: null,
        children: [],
        personalization_policy_ref: null,
        unknown_fields: emptyUnknownBag(),
      });
    }

    // 5. Multi-persona differential matrix -> IRExperiencePolicy (INV-IR-005 total)
    if (page.persona_variants && page.persona_variants.length > 0 && primaryMainNodeId) {
      const policyId = makeNodeId('experience_policies', `dom:policy:${locale}:${pagePath}`);
      let tree: IRExperiencePolicy['decision_tree'] = {
        node_id: 'leaf-default-anon',
        action: { kind: 'NoOp' },
        priority: 0,
      };
      // Build total decision chain from variants (reverse order so first variant has highest priority)
      for (let i = page.persona_variants.length - 1; i >= 0; i--) {
        const pv = page.persona_variants[i]!;
        const pred = pv.geo_country
          ? ({ kind: 'GeoFence', countries: [pv.geo_country] } as const)
          : ({
              kind: 'ContextCompare',
              attribute: pv.match_header ?? 'persona_id',
              operator: 'eq',
              value: pv.match_value ?? pv.persona_id,
            } as const);
        tree = {
          node_id: `branch-${pv.persona_id}-${i}`,
          predicate: pred,
          on_true: {
            node_id: `leaf-${pv.persona_id}-${i}`,
            action: {
              kind: 'RenderVariant',
              variant_id: pv.persona_id,
              slot_name: pv.slot_name ?? 'main',
            },
            priority: i + 1,
          },
          on_false: tree,
        };
      }

      out.experience_policies.push({
        policy_id: policyId,
        target_scope: {
          scope_kind: 'composition_node',
          target_node_id: primaryMainNodeId,
          slot_name: 'main',
        },
        evaluation_mode: 'first_match',
        decision_tree: tree,
        default_action: { kind: 'NoOp' },
        unknown_fields: emptyUnknownBag(),
      });
      out.provenance_index[policyId] = makeProvenance({
        sourceSystemKind,
        sourceLocator: page.url,
        extractedAt: ts,
        fidelityTier: 'crawl_assisted',
        confidenceScore: 0.76,
        extractionNotes: ['Inferred from multi-persona headless crawl differential matrix'],
      });

      // Attach policy ref onto targeted main node
      const mainNodes = rootSlots.main ?? [];
      if (mainNodes[0]) {
        mainNodes[0].personalization_policy_ref = policyId;
      }
    }

    out.compositions.push({
      tree_id: treeId,
      target_entity_id: entityId,
      scope_locale: locale,
      channel_hint: 'web',
      root_slots: rootSlots,
    });
    out.provenance_index[treeId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: page.url,
      extractedAt: ts,
      fidelityTier: 'crawl_assisted',
      confidenceScore: 0.78,
      extractionNotes: ['ARIA landmark segmentation from rendered DOM'],
    });

    // 6. Media & Assets from <img> tags (+ blocked_asset_urls -> dangling_refs)
    const imgRegex = /<img\b[^>]*>/gi;
    let imgMatch: RegExpExecArray | null;
    while ((imgMatch = imgRegex.exec(page.html)) !== null) {
      const src = extractTagAttr(imgMatch[0], 'src');
      if (!src) continue;
      const alt = extractTagAttr(imgMatch[0], 'alt');
      const widthAttr = extractTagAttr(imgMatch[0], 'width');
      const heightAttr = extractTagAttr(imgMatch[0], 'height');
      const filename = src.split('/').pop()?.split('?')[0] || 'image.png';
      const assetId = makeNodeId('assets', `dom:asset:${src}`);
      if (!out.assets.some((a) => a.asset_id === assetId)) {
        const syntheticBytesPayload = `asset:${src}:${alt ?? ''}`;
        const digest = makeSha256BlobDigest(syntheticBytesPayload);
        const byteLen = Buffer.byteLength(syntheticBytesPayload, 'utf8');
        const ext = filename.split('.').pop()?.toLowerCase();
        const mime = ext === 'jpg' || ext === 'jpeg' ? 'image/jpeg' : ext === 'svg' ? 'image/svg+xml' : ext === 'webp' ? 'image/webp' : 'image/png';
        out.assets.push({
          asset_id: assetId,
          sha256_hex: digest.digest_hex,
          phash_hex: makePhash16(src),
          byte_length: byteLen,
          mime_type: mime,
          filename,
          width_px: widthAttr ? Number.parseInt(widthAttr, 10) || null : 800,
          height_px: heightAttr ? Number.parseInt(heightAttr, 10) || null : 600,
          duration_ms: null,
          focal_rect: { x_norm: 0.25, y_norm: 0.25, width_norm: 0.5, height_norm: 0.5 },
          localized_metadata: {
            [locale]: {
              alt_text: alt ?? filename,
              title: alt ?? filename,
              caption: null,
              copyright: null,
            },
          },
          content_blob_ref: {
            blob_id: `blob-${digest.digest_hex.slice(0, 12)}`,
            content_digest: digest,
            byte_length: byteLen,
            media_type: mime,
            storage_scheme: 'cas-blob',
          },
          usage_edges: [{ source_node_id: entityId, field_path: 'shared_fields.media', crop_preset: null }],
          unknown_fields: emptyUnknownBag(),
        });
        out.provenance_index[assetId] = makeProvenance({
          sourceSystemKind,
          sourceLocator: src.startsWith('http') ? src : `${defaultScheme}://${host}${src.startsWith('/') ? src : `/${src}`}`,
          extractedAt: ts,
          fidelityTier: 'crawl_assisted',
          confidenceScore: 0.84,
          extractionNotes: ['Extracted from crawled <img> DOM element'],
        });
      }
    }

    for (const blockedUrl of page.blocked_asset_urls ?? []) {
      const missingId = makeNodeId('assets', `dom:blocked-asset:${blockedUrl}`);
      out.dangling_refs.push({
        referencing_node_id: entityId,
        referencing_field: 'shared_fields.blocked_media',
        missing_target_id: missingId,
        source_locator_hint: blockedUrl,
        severity: 'WARN',
      });
    }

    // 7. Side Effects: <form> DOM trees & search forms
    const formRegex = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
    let formMatch: RegExpExecArray | null;
    let formIdx = 0;
    while ((formMatch = formRegex.exec(page.html)) !== null) {
      const attrs = formMatch[1] ?? '';
      const body = formMatch[2] ?? '';
      const action = extractTagAttr(`<form ${attrs}>`, 'action') ?? pagePath;
      const method = (extractTagAttr(`<form ${attrs}>`, 'method') ?? 'GET').toUpperCase();
      const hasCaptcha = /g-recaptcha|h-captcha|turnstile|captcha/i.test(body);
      const isSearchForm =
        method === 'GET' && (/search|q=|query/i.test(action) || /name=["'](?:q|query|search)["']/i.test(body));

      if (isSearchForm) {
        const searchId = makeNodeId('side_effects', `dom:search:${pagePath}:${formIdx}`);
        out.side_effects.push({
          effect_id: searchId,
          kind: 'search_index',
          name: `SiteSearch_${formIdx + 1}`,
          trigger_binding: 'on_query',
          endpoint_descriptor: {
            method: 'GET',
            target_url_or_path: action,
            auth_mode: 'public_readonly',
          },
          search_schema: {
            index_name: 'dom_site_search',
            analyzer_kind: 'standard',
            tokenized_fields: ['title', 'body'],
            facet_fields: ['locale'],
            boost_weights: { title: 2 },
            synonym_sets: {},
          },
          form_schema: null,
          pii_classification: 'none',
          idempotency_hint: 'read_only_probe',
          quarantined_opaque: null,
          unknown_fields: emptyUnknownBag(),
        });
        out.provenance_index[searchId] = makeProvenance({
          sourceSystemKind,
          sourceLocator: `${page.url}#form:${formIdx}`,
          extractedAt: ts,
          fidelityTier: 'crawl_assisted',
          confidenceScore: 0.83,
          extractionNotes: ['Extracted GET search form from DOM'],
        });
      } else {
        const formId = makeNodeId('side_effects', `dom:form:${pagePath}:${formIdx}`);
        const formFields: IRFormSpec['fields'] = [];
        const inputRegex = /<(?:input|textarea|select)\b[^>]*>/gi;
        let inpMatch: RegExpExecArray | null;
        while ((inpMatch = inputRegex.exec(body)) !== null) {
          const fname = extractTagAttr(inpMatch[0], 'name');
          const ftype = extractTagAttr(inpMatch[0], 'type') ?? 'text';
          if (!fname || ftype === 'submit' || ftype === 'hidden') continue;
          formFields.push({
            field_name: fname,
            field_type: {
              kind: 'Primitive',
              primitive: ftype === 'number' ? 'number' : ftype === 'checkbox' ? 'boolean' : 'string',
            },
            required: /\brequired\b/i.test(inpMatch[0]),
            localized: false,
            shared_across_versions: true,
            default_value: null,
            deprecation_note: null,
          });
        }
        if (formFields.length === 0) {
          formFields.push({
            field_name: 'payload',
            field_type: { kind: 'Primitive', primitive: 'string' },
            required: true,
            localized: false,
            shared_across_versions: true,
            default_value: null,
            deprecation_note: null,
          });
        }

        const hasPiiField = formFields.some((f) => /email|phone|name|address|ssn/i.test(f.field_name));
        out.side_effects.push({
          effect_id: formId,
          kind: 'form_submission',
          name: `DomForm_${formIdx + 1}`,
          trigger_binding: 'on_submit',
          endpoint_descriptor: {
            method,
            target_url_or_path: action,
            auth_mode: hasCaptcha ? 'captcha_protected' : 'anonymous_dry_run',
          },
          search_schema: null,
          form_schema: hasCaptcha
            ? null
            : {
                form_id: `dom-form-${formIdx + 1}`,
                fields: formFields,
                validation_rules: [],
                submit_actions: [`submit:${action}`],
                anti_spam_kind: 'honeypot',
              },
          pii_classification: hasPiiField ? 'moderate_contact' : 'low_pseudonymous',
          idempotency_hint: 'non_probing',
          quarantined_opaque: hasCaptcha
            ? makeOpaqueFragment({
                rawPayload: formMatch[0],
                mediaType: 'text/html',
                dialectHint: 'generic-dom-captcha-form',
                freeVars: formFields.map((f) => f.field_name),
                sideEffectMarkers: ['captcha_gated_submit'],
                liftableConfidence: 0.2,
              })
            : null,
          unknown_fields: emptyUnknownBag(),
        });
        out.provenance_index[formId] = makeProvenance({
          sourceSystemKind,
          sourceLocator: `${page.url}#form:${formIdx}`,
          extractedAt: ts,
          fidelityTier: 'crawl_assisted',
          confidenceScore: hasCaptcha ? 0.55 : 0.81,
          extractionNotes: [
            hasCaptcha
              ? 'CAPTCHA-gated form quarantined as non_probing OpaqueFragment'
              : 'Extracted <form> DOM schema (default non_probing)',
          ],
        });
      }
      formIdx++;
    }
  }

  // Ensure sitemap URLs not yet covered by crawled pages also appear in IRRouteTable
  for (const sm of sitemapEntries) {
    const { host, path, scheme } = normalizeUrlHostAndPath(sm.loc, defaultHost);
    if (respectRobotsTxt && !isPathAllowedByRobots(path, robotsPolicy)) continue;
    const key = `${host}\0${path}\0${defaultLocale}`;
    if (seenRouteKeys.has(key)) continue;
    seenRouteKeys.add(key);

    const routeId = makeNodeId('routes', `sitemap:route:${host}:${defaultLocale}:${path}`);
    out.route_entries.push({
      route_id: routeId,
      host_pattern: host,
      path_pattern: path,
      query_matchers: {},
      locale: defaultLocale,
      precedence_rank: routeRank++,
      specificity_tuple: computeSpecificityTuple(path),
      disposition: 'Serve200',
      target_entity_id: null,
      redirect_target_url: null,
      status_code: 200,
      canonical_url: `${scheme}://${host}${path}`,
      hreflang_alternates: { [defaultLocale]: sm.loc, ...sm.hreflangAlternates },
      preserve_query_string: false,
    });
  }
}
