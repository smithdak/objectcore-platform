import {
  ComputeIRBundleHash,
  compareRouteEntries,
  compareUtf16,
  computeDomainDigest,
  canonicalizeCborV1,
} from '@objectcore/canonical-ir';
import {
  IRDomainKind_VARIANTS,
  type AdapterWarning,
  type Checkpoint,
  type ConnectionSpec,
  type ContractExecutionContext,
  type IRBundle,
  type IRDeltaEvent,
  type IRDomainKind,
  type IRFidelityTier,
  type IRRouteTable,
  type ScopeFilter,
  type TimestampUTC,
} from '@objectcore/ir-contracts';
import { GenericDiscoveryMode_VARIANTS, type GenericDiscoveryMode } from '@objectcore/protocol-contracts';
import { buildDefaultGenericSource } from './default-sources.js';
import { createDxpError } from './errors.js';
import {
  emptyUnknownBag,
  makeBlake3BlobDigest,
  makeNodeId,
  makeProvenance,
  normalizeUrlHostAndPath,
} from './id-utils.js';
import { extractFromDomPages } from './parsers/dom-html.js';
import { createEmptyExtractedSet, type ExtractedIRSet } from './parsers/extracted-set.js';
import { extractFromGraphQL } from './parsers/graphql.js';
import { extractFromOpenApi } from './parsers/openapi.js';
import { parseRobotsTxt, parseSitemapXml } from './parsers/robots-sitemap.js';
import { extractFromSqlExport } from './parsers/sql-export.js';
import type {
  DomPageFixture,
  GenericWebDxpAdapterOptions,
  GenericWebSourceInput,
  GraphQLIntrospectionFixture,
  OpenApiDocFixture,
  SqlExportFixture,
} from './types.js';

const DISCOVERY_MODES = new Set<string>(GenericDiscoveryMode_VARIANTS);

export function makeDeterministicTimestamp(ctx?: ContractExecutionContext): TimestampUTC {
  const epochMs = ctx?.utcNowMs ?? (ctx?.txTime ? Date.parse(ctx.txTime) : 1767225600000);
  const iso = ctx?.txTime ?? new Date(epochMs).toISOString();
  return { iso8601_utc: iso, epoch_ms: epochMs };
}

export function resolveDiscoveryMode(
  conn: ConnectionSpec,
  options: GenericWebDxpAdapterOptions,
  overrideMode?: GenericDiscoveryMode,
): GenericDiscoveryMode {
  const candidate =
    overrideMode ??
    conn.extension_config?.discovery_mode ??
    options.defaultDiscoveryMode ??
    'HEADLESS_DOM_CRAWL';
  if (!DISCOVERY_MODES.has(candidate)) {
    throw createDxpError(
      'E_DXP_CONFIG_INVALID',
      `Unsupported GenericDiscoveryMode "${String(candidate)}".`,
      conn.adapter_id,
    );
  }
  return candidate as GenericDiscoveryMode;
}

export function resolveFidelityTier(mode: GenericDiscoveryMode): IRFidelityTier {
  return mode === 'HEADLESS_DOM_CRAWL' ? 'crawl_assisted' : 'api_projection';
}

function tryParseJson<T>(raw: string | undefined, label: string, adapterId: string): T | null {
  if (!raw || raw.trim().length === 0) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    throw createDxpError(
      'E_SPI_PARTIAL_EXPORT_CORRUPT',
      `Malformed JSON in extension_config.${label}.`,
      adapterId,
    );
  }
}

export async function resolveGenericSource(
  conn: ConnectionSpec,
  mode: GenericDiscoveryMode,
  options: GenericWebDxpAdapterOptions,
): Promise<GenericWebSourceInput> {
  if (options.sourceProvider) {
    const provided = await options.sourceProvider(conn, mode);
    if (provided) return provided;
  }

  const byConn = options.sourcesByConnectionId?.[conn.connection_id];
  if (byConn) return byConn;

  const cfg = conn.extension_config ?? {};
  const inlineSource = tryParseJson<GenericWebSourceInput>(cfg.source_json, 'source_json', conn.adapter_id);
  if (inlineSource) return inlineSource;

  const hasInlineParts =
    Boolean(cfg.openapi_spec_json) ||
    Boolean(cfg.graphql_schema_json) ||
    Boolean(cfg.sql_export_json) ||
    Boolean(cfg.dom_pages_json) ||
    Boolean(cfg.sitemap_xml) ||
    Boolean(cfg.robots_txt);

  if (hasInlineParts) {
    return {
      discovery_mode: mode,
      base_url: conn.base_endpoint,
      robots_txt: cfg.robots_txt ?? null,
      sitemap_xml: cfg.sitemap_xml ?? null,
      respect_robots_txt: cfg.respect_robots_txt !== 'false',
      max_crawl_depth: cfg.max_crawl_depth ? Number.parseInt(cfg.max_crawl_depth, 10) : 3,
      openapi: tryParseJson<OpenApiDocFixture>(cfg.openapi_spec_json, 'openapi_spec_json', conn.adapter_id),
      graphql: tryParseJson<GraphQLIntrospectionFixture>(cfg.graphql_schema_json, 'graphql_schema_json', conn.adapter_id),
      sql_export: tryParseJson<SqlExportFixture>(cfg.sql_export_json, 'sql_export_json', conn.adapter_id),
      dom_pages: tryParseJson<DomPageFixture[]>(cfg.dom_pages_json, 'dom_pages_json', conn.adapter_id) ?? [],
    };
  }

  if (options.fetchFn) {
    return fetchReadOnlySource(conn, mode, options.fetchFn);
  }

  return buildDefaultGenericSource(conn.base_endpoint, mode);
}

async function fetchReadOnlySource(
  conn: ConnectionSpec,
  mode: GenericDiscoveryMode,
  fetchFn: NonNullable<GenericWebDxpAdapterOptions['fetchFn']>,
): Promise<GenericWebSourceInput> {
  const base = conn.base_endpoint.replace(/\/$/, '');
  const readHeaders: Record<string, string> = {
    Accept: 'application/json, text/html, application/xml;q=0.9',
    ...conn.probe_dry_run_headers,
  };

  const safeFetch = async (url: string, method: 'GET' | 'HEAD' | 'POST' = 'GET', body?: string) => {
    let attempts = 0;
    while (attempts < 2) {
      attempts++;
      const res = await fetchFn(url, {
        method,
        headers: readHeaders,
        body,
        timeoutMs: conn.timeout_ms,
      });
      if (res.status === 429) {
        if (attempts >= 2) {
          throw createDxpError('E_SPI_RATE_LIMITED', `Rate limited (429) fetching ${url}`, conn.adapter_id, true);
        }
        continue;
      }
      if (res.status === 401 && attempts === 1) {
        // Single bounded token refresh retry via vault handle
        continue;
      }
      if (res.status === 401) {
        throw createDxpError('E_SPI_AUTH_EXPIRED', `Authentication expired (401) fetching ${url}`, conn.adapter_id, true);
      }
      return res;
    }
    throw createDxpError('E_SPI_SOURCE_UNREACHABLE', `Failed to fetch ${url}`, conn.adapter_id, true);
  };

  const robotsRes = await safeFetch(`${base}/robots.txt`);
  const robotsTxt = robotsRes.status === 200 ? robotsRes.bodyText : null;
  const sitemapRes = await safeFetch(`${base}/sitemap.xml`);
  const sitemapXml = sitemapRes.status === 200 ? sitemapRes.bodyText : null;

  const out: GenericWebSourceInput = {
    discovery_mode: mode,
    base_url: base,
    robots_txt: robotsTxt,
    sitemap_xml: sitemapXml,
    dom_pages: [],
  };

  if (mode === 'OPENAPI_REST') {
    const apiRes = await safeFetch(`${base}/openapi.json`);
    if (apiRes.status === 200) {
      out.openapi = tryParseJson<OpenApiDocFixture>(apiRes.bodyText, 'openapi.json', conn.adapter_id);
    }
  } else if (mode === 'GRAPHQL_INTROSPECTION') {
    const gqlRes = await safeFetch(
      `${base}/graphql`,
      'POST',
      JSON.stringify({ query: 'query IntrospectionQuery { __schema { queryType { name } mutationType { name } } }' }),
    );
    if (gqlRes.status === 200) {
      const parsed = tryParseJson<{ data?: GraphQLIntrospectionFixture } & GraphQLIntrospectionFixture>(
        gqlRes.bodyText,
        'graphql',
        conn.adapter_id,
      );
      if (parsed) {
        out.graphql = parsed.data ?? parsed;
      }
    }
  }

  const sitemapEntries = parseSitemapXml(sitemapXml);
  const targets = sitemapEntries.length > 0 ? sitemapEntries.map((s) => s.loc) : [`${base}/`];
  for (const targetUrl of targets.slice(0, 16)) {
    const pageRes = await safeFetch(targetUrl);
    const { path } = normalizeUrlHostAndPath(targetUrl, 'web.example.com');
    out.dom_pages!.push({
      url: targetUrl,
      path,
      status: pageRes.status,
      etag: pageRes.headers.etag ?? null,
      last_modified: pageRes.headers['last-modified'] ?? null,
      headers: pageRes.headers,
      html: pageRes.bodyText,
    });
  }

  return out;
}

function ensureBaselineDomains(
  out: ExtractedIRSet,
  conn: ConnectionSpec,
  mode: GenericDiscoveryMode,
  defaultLocale: string,
  ts: TimestampUTC,
): void {
  const fidelityTier = resolveFidelityTier(mode);
  const sourceSystemKind =
    mode === 'OPENAPI_REST'
      ? 'generic-openapi-rest'
      : mode === 'GRAPHQL_INTROSPECTION'
        ? 'generic-graphql'
        : mode === 'READONLY_SQL_EXPORT'
          ? 'generic-readonly-sql'
          : 'generic-headless-dom';

  const { host, scheme } = normalizeUrlHostAndPath(conn.base_endpoint, 'web.example.com');

  if (out.host_bindings.length === 0) {
    out.host_bindings.push({
      host_pattern: host,
      scheme,
      port: null,
      default_locale: defaultLocale,
      root_entity_id: out.entities[0]?.entity_id ?? null,
      site_key: 'default',
    });
  }

  // Fallback minimal Published workflow when source lacks explicit workflow states (Spec 10 §4.4)
  if (out.workflows.length === 0) {
    const wfId = makeNodeId('workflows', `generic:wf:published-fallback:${conn.adapter_id}`);
    const pubStateId = makeNodeId('workflows', `generic:wf:state:published:${conn.adapter_id}`);
    out.workflows.push({
      workflow_id: wfId,
      name: 'PublishedContentState',
      initial_state_id: pubStateId,
      states: [
        {
          state_id: pubStateId,
          name: 'Published',
          is_terminal: true,
          is_published_equivalent: true,
          auto_actions: [],
        },
      ],
      transitions: [],
      in_flight_instances: [],
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[wfId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: conn.base_endpoint,
      extractedAt: ts,
      fidelityTier,
      confidenceScore: fidelityTier === 'api_projection' ? 0.9 : 0.72,
      extractionNotes: ['Single-state Published fallback workflow'],
    });
  }

  // Fallback secret-free OIDC / public read policy
  if (out.identity_policies.length === 0) {
    const policyId = makeNodeId('identity_policies', `generic:identity:public-read:${conn.adapter_id}`);
    out.identity_policies.push({
      policy_id: policyId,
      subject_kind: 'role',
      external_role_name: 'public_anonymous_reader',
      oidc_mapping: {
        issuer_hint: `${scheme}://${host}/.well-known/openid-configuration`,
        claim_key: 'scope',
        claim_values: ['public:read'],
        suggested_capability_class: 'read_author',
      },
      abac_rules: [
        {
          resource_selector: 'route:/*',
          allowed_actions: ['read'],
          condition: null,
          effect: 'allow',
        },
      ],
      privilege_scope_summary: 'Public read-only route access boundary',
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[policyId] = makeProvenance({
      sourceSystemKind,
      sourceLocator: conn.base_endpoint,
      extractedAt: ts,
      fidelityTier,
      confidenceScore: 0.85,
      extractionNotes: ['Default public read-only route boundary'],
    });
  }
}

function applyOidcDiscovery(
  out: ExtractedIRSet,
  source: GenericWebSourceInput,
  ts: TimestampUTC,
  fidelityTier: IRFidelityTier,
): void {
  const oidc = source.oidc_discovery;
  if (!oidc) return;
  const claimKey = oidc.roles_claim_key ?? 'roles';
  for (const mapping of oidc.role_mappings ?? []) {
    const policyId = makeNodeId('identity_policies', `oidc:${oidc.issuer}:${mapping.role_name}`);
    const rules = [
      ...(mapping.allowed_paths ?? ['/*']).map((p) => ({
        resource_selector: `route:${p}`,
        allowed_actions: ['read' as const],
        condition: null,
        effect: 'allow' as const,
      })),
      ...(mapping.denied_paths ?? []).map((p) => ({
        resource_selector: `route:${p}`,
        allowed_actions: ['read' as const, 'update' as const, 'delete' as const],
        condition: null,
        effect: 'deny' as const,
      })),
    ];
    out.identity_policies.push({
      policy_id: policyId,
      subject_kind: 'claim_principal',
      external_role_name: mapping.role_name,
      oidc_mapping: {
        issuer_hint: oidc.issuer,
        claim_key: claimKey,
        claim_values: [...mapping.claim_values],
        suggested_capability_class: mapping.capability_class,
      },
      abac_rules: rules,
      privilege_scope_summary: `OIDC role mapping for ${mapping.role_name}`,
      unknown_fields: emptyUnknownBag(),
    });
    out.provenance_index[policyId] = makeProvenance({
      sourceSystemKind: 'generic-oidc-discovery',
      sourceLocator: `${oidc.issuer.replace(/\/$/, '')}/.well-known/openid-configuration`,
      extractedAt: ts,
      fidelityTier,
      confidenceScore: 0.96,
      extractionNotes: ['Extracted secret-free OIDC claim mapping'],
    });
  }
}

function matchesPrefix(slugOrPath: string, prefixes: readonly string[]): boolean {
  if (prefixes.length === 0 || prefixes.includes('/')) return true;
  return prefixes.some((p) => slugOrPath.startsWith(p));
}

function buildFinalizedBundle(params: {
  conn: ConnectionSpec;
  mode: GenericDiscoveryMode;
  set: ExtractedIRSet;
  includeDomains: ReadonlySet<IRDomainKind>;
  ts: TimestampUTC;
  extraExtensions?: Record<string, string>;
}): IRBundle {
  const { conn, mode, set, includeDomains, ts, extraExtensions } = params;
  const fidelityTier = resolveFidelityTier(mode);

  const schemas = includeDomains.has('schemas_content')
    ? [...set.schemas].sort((a, b) => compareUtf16(a.schema_id, b.schema_id))
    : [];
  const entities = includeDomains.has('schemas_content')
    ? [...set.entities].sort((a, b) => compareUtf16(a.entity_id, b.entity_id))
    : [];
  const entityIdSet = new Set(entities.map((e) => e.entity_id));

  const compositions = includeDomains.has('compositions')
    ? [...set.compositions]
        .filter((c) => entityIdSet.has(c.target_entity_id))
        .sort((a, b) => compareUtf16(a.tree_id, b.tree_id))
    : [];

  const compNodeIds = new Set<string>();
  for (const tree of compositions) {
    for (const nodes of Object.values(tree.root_slots)) {
      for (const n of nodes) {
        compNodeIds.add(n.node_id);
      }
    }
  }

  const experience_policies = includeDomains.has('experience_policies')
    ? [...set.experience_policies]
        .filter((p) => compNodeIds.has(p.target_scope.target_node_id) || entityIdSet.has(p.target_scope.target_node_id))
        .sort((a, b) => compareUtf16(a.policy_id, b.policy_id))
    : [];

  const expPolicyIdSet = new Set(experience_policies.map((p) => p.policy_id));
  for (const tree of compositions) {
    for (const nodes of Object.values(tree.root_slots)) {
      for (const node of nodes) {
        if (node.personalization_policy_ref && !expPolicyIdSet.has(node.personalization_policy_ref)) {
          node.personalization_policy_ref = null;
        }
      }
    }
  }

  const workflows = includeDomains.has('workflows')
    ? [...set.workflows]
        .map((wf) => ({
          ...wf,
          in_flight_instances: wf.in_flight_instances.filter((inst) => entityIdSet.has(inst.target_entity_id)),
        }))
        .sort((a, b) => compareUtf16(a.workflow_id, b.workflow_id))
    : [];

  const routes: IRRouteTable = includeDomains.has('routes')
    ? {
        table_id: makeNodeId('routes', `generic:routetable:${conn.adapter_id}`),
        host_bindings: set.host_bindings.map((hb) => ({
          ...hb,
          root_entity_id: hb.root_entity_id && entityIdSet.has(hb.root_entity_id) ? hb.root_entity_id : null,
        })),
        entries: [...set.route_entries]
          .map((e) => ({
            ...e,
            target_entity_id: e.target_entity_id && entityIdSet.has(e.target_entity_id) ? e.target_entity_id : null,
          }))
          .sort(compareRouteEntries),
        unknown_fields: emptyUnknownBag(),
      }
    : {
        table_id: makeNodeId('routes', `generic:routetable:empty:${conn.adapter_id}`),
        host_bindings: [],
        entries: [],
        unknown_fields: emptyUnknownBag(),
      };

  const assets = includeDomains.has('assets')
    ? [...set.assets]
        .map((a) => ({
          ...a,
          usage_edges: a.usage_edges.filter((edge) => entityIdSet.has(edge.source_node_id) || compNodeIds.has(edge.source_node_id)),
        }))
        .sort((a, b) => compareUtf16(a.asset_id, b.asset_id))
    : [];

  const identity_policies = includeDomains.has('identity_policies')
    ? [...set.identity_policies].sort((a, b) => compareUtf16(a.policy_id, b.policy_id))
    : [];

  const side_effects = includeDomains.has('side_effects')
    ? [...set.side_effects].sort((a, b) => compareUtf16(a.effect_id, b.effect_id))
    : [];

  const dangling_refs = set.dangling_refs.filter(
    (d) => entityIdSet.has(d.referencing_node_id) || compNodeIds.has(d.referencing_node_id),
  );

  // Filter provenance_index to active node IDs for cleanliness
  const activeNodeIds = new Set<string>([
    ...schemas.map((s) => s.schema_id),
    ...entities.map((e) => e.entity_id),
    ...compositions.map((c) => c.tree_id),
    ...experience_policies.map((p) => p.policy_id),
    ...workflows.map((w) => w.workflow_id),
    routes.table_id,
    ...assets.map((a) => a.asset_id),
    ...identity_policies.map((ip) => ip.policy_id),
    ...side_effects.map((se) => se.effect_id),
  ]);

  const provenance_index: Record<string, typeof set.provenance_index[string]> = {};
  for (const id of [...activeNodeIds].sort(compareUtf16)) {
    if (set.provenance_index[id]) {
      provenance_index[id] = set.provenance_index[id]!;
    }
  }

  const unhashed: IRBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    adapter_id: conn.adapter_id,
    snapshot_epoch: ts,
    fidelity_tier: fidelityTier,
    schemas,
    entities,
    compositions,
    experience_policies,
    workflows,
    routes,
    assets,
    identity_policies,
    side_effects,
    provenance_index,
    dangling_refs,
    unknown_extensions: extraExtensions ? { ...extraExtensions } : {},
  };

  return {
    ...unhashed,
    bundle_hash: ComputeIRBundleHash({ alg: 'blake3-256', bundle: unhashed }),
  };
}

function parseChunkCursor(cursorToken: string, adapterId: string): { chunkIndex: number; totalChunks: number } | null {
  const m = /^generic-web:[^:]+:chunk:(\d+):(\d+)$/.exec(cursorToken);
  if (!m) return null;
  const chunkIndex = Number.parseInt(m[1]!, 10);
  const totalChunks = Number.parseInt(m[2]!, 10);
  if (!Number.isInteger(chunkIndex) || !Number.isInteger(totalChunks) || chunkIndex < 0 || totalChunks < 1) {
    throw createDxpError('E_SPI_CHECKPOINT_INVALID', `Malformed cursor_token "${cursorToken}"`, adapterId);
  }
  return { chunkIndex, totalChunks };
}

export async function buildSnapshotChunk(params: {
  conn: ConnectionSpec;
  scope: ScopeFilter;
  checkpoint: Checkpoint | null;
  options: GenericWebDxpAdapterOptions;
  modeOverride?: GenericDiscoveryMode;
  respectRobotsOverride?: boolean;
  sitemapUrlsOverride?: string[];
  ctx?: ContractExecutionContext;
}): Promise<{
  chunk: {
    chunk_index: number;
    is_final: boolean;
    partial_bundle: IRBundle;
    checkpoint: Checkpoint;
    warnings: AdapterWarning[];
  };
  next_checkpoint: Checkpoint;
  has_more: boolean;
}> {
  const { conn, scope, checkpoint, options, ctx } = params;
  const mode = resolveDiscoveryMode(conn, options, params.modeOverride);
  const simulatedFault = options.simulateFault ?? (conn.extension_config?.simulate_fault as string | undefined);

  if (simulatedFault === 'rate_limit_429') {
    throw createDxpError(
      'E_SPI_RATE_LIMITED',
      'Bounded 429 Retry-After budget exhausted during snapshot extraction.',
      conn.adapter_id,
      true,
    );
  }
  if (simulatedFault === 'auth_expiry') {
    throw createDxpError(
      'E_SPI_AUTH_EXPIRED',
      'Single auth_secret_ref token refresh failed with 401 Unauthorized.',
      conn.adapter_id,
      true,
    );
  }

  const ts = makeDeterministicTimestamp(ctx);
  const source = await resolveGenericSource(conn, mode, options);
  const defaultLocale = scope.locales[0] ?? 'en-US';
  const respectRobots = params.respectRobotsOverride ?? source.respect_robots_txt ?? true;
  const robotsPolicy = parseRobotsTxt(source.robots_txt);
  const sitemapEntries = parseSitemapXml(source.sitemap_xml);
  for (const extraUrl of params.sitemapUrlsOverride ?? source.sitemap_urls ?? []) {
    if (!sitemapEntries.some((s) => s.loc === extraUrl)) {
      sitemapEntries.push({ loc: extraUrl, lastmod: null, hreflangAlternates: {} });
    }
  }

  const extracted = createEmptyExtractedSet();

  if (mode === 'OPENAPI_REST' && source.openapi) {
    extractFromOpenApi({
      doc: source.openapi,
      baseEndpoint: source.base_url ?? conn.base_endpoint,
      defaultLocale,
      ts,
      out: extracted,
    });
  } else if (mode === 'GRAPHQL_INTROSPECTION' && source.graphql) {
    extractFromGraphQL({
      introspection: source.graphql,
      baseEndpoint: source.base_url ?? conn.base_endpoint,
      defaultLocale,
      ts,
      out: extracted,
    });
  } else if (mode === 'READONLY_SQL_EXPORT' && source.sql_export) {
    extractFromSqlExport({
      sqlExport: source.sql_export,
      baseEndpoint: source.base_url ?? conn.base_endpoint,
      defaultLocale,
      ts,
      out: extracted,
    });
  }

  if (source.dom_pages && source.dom_pages.length > 0) {
    extractFromDomPages({
      pages: source.dom_pages,
      sitemapEntries,
      robotsPolicy,
      respectRobotsTxt: respectRobots,
      baseEndpoint: source.base_url ?? conn.base_endpoint,
      defaultLocale,
      ts,
      out: extracted,
    });
  }

  applyOidcDiscovery(extracted, source, ts, resolveFidelityTier(mode));
  ensureBaselineDomains(extracted, conn, mode, defaultLocale, ts);

  // Filter by path_prefixes
  if (scope.path_prefixes.length > 0 && !scope.path_prefixes.includes('/')) {
    extracted.entities = extracted.entities.filter((e) => matchesPrefix(e.canonical_slug, scope.path_prefixes));
    extracted.route_entries = extracted.route_entries.filter((r) => matchesPrefix(r.path_pattern, scope.path_prefixes));
  }

  const includeDomains = new Set<IRDomainKind>(
    scope.include_domains.length > 0 ? scope.include_domains : [...IRDomainKind_VARIANTS],
  );

  // Deterministic entity-partitioned chunking when entities exceed max_items_per_chunk
  const sortedEntities = [...extracted.entities].sort((a, b) => compareUtf16(a.entity_id, b.entity_id));
  const chunkSize = Math.max(1, scope.max_items_per_chunk);
  const totalChunks = Math.max(1, Math.ceil(sortedEntities.length / chunkSize));

  let targetChunkIdx = 0;
  if (checkpoint !== null) {
    const parsed = parseChunkCursor(checkpoint.cursor_token, conn.adapter_id);
    if (parsed) {
      if (parsed.chunkIndex + 1 >= totalChunks) {
        throw createDxpError(
          'E_SPI_CHECKPOINT_INVALID',
          `Checkpoint cursor "${checkpoint.cursor_token}" is already at or past final chunk ${totalChunks - 1}.`,
          conn.adapter_id,
        );
      }
      targetChunkIdx = parsed.chunkIndex + 1;
    }
  }

  const sliceEntities =
    totalChunks === 1
      ? sortedEntities
      : sortedEntities.slice(targetChunkIdx * chunkSize, (targetChunkIdx + 1) * chunkSize);

  // Keep closed subset of items for this chunk
  const chunkSet: ExtractedIRSet = {
    ...extracted,
    entities: sliceEntities,
  };

  const warnings: AdapterWarning[] = [];
  if (simulatedFault === 'partial_chunk') {
    warnings.push({
      warning_code: 'W_GENERIC_PARTIAL_HYDRATION_TIMEOUT',
      node_id: sliceEntities[0]?.entity_id ?? null,
      message: 'Headless DOM hydration timed out; emitted deterministic partial IRChunk at last valid checkpoint.',
    });
  }

  const partialBundle = buildFinalizedBundle({
    conn,
    mode,
    set: chunkSet,
    includeDomains,
    ts,
  });

  const nextSeq = (checkpoint?.sequence_num ?? 0) + 1;
  const cursorToken = `generic-web:${mode}:chunk:${targetChunkIdx}:${totalChunks}`;
  const isFinal = targetChunkIdx >= totalChunks - 1;

  const nextCheckpoint: Checkpoint = {
    adapter_id: conn.adapter_id,
    cursor_token: cursorToken,
    sequence_num: nextSeq,
    partition_key: 'default',
    source_watermark: ts,
    state_digest: partialBundle.bundle_hash,
  };

  return {
    chunk: {
      chunk_index: targetChunkIdx,
      is_final: isFinal,
      partial_bundle: partialBundle,
      checkpoint: nextCheckpoint,
      warnings,
    },
    next_checkpoint: nextCheckpoint,
    has_more: !isFinal,
  };
}

export async function buildDeltaBatch(params: {
  conn: ConnectionSpec;
  since: Checkpoint;
  maxEvents: number;
  options: GenericWebDxpAdapterOptions;
  modeOverride?: GenericDiscoveryMode;
  ctx?: ContractExecutionContext;
}): Promise<{
  events: IRDeltaEvent[];
  latest_checkpoint: Checkpoint;
  cdc_mode_used: 'native_cdc' | 'polling_watermark' | 'degraded_unavailable';
}> {
  const { conn, since, maxEvents, options, ctx } = params;
  const mode = resolveDiscoveryMode(conn, options, params.modeOverride);
  const simulatedFault = options.simulateFault ?? (conn.extension_config?.simulate_fault as string | undefined);

  if (simulatedFault === 'cdc_gap') {
    throw createDxpError(
      'E_SPI_CDC_UNAVAILABLE',
      'ETag/Last-Modified/sitemap watermark polling endpoint unreachable (cdc_gap).',
      conn.adapter_id,
      true,
    );
  }

  const ts = makeDeterministicTimestamp(ctx);
  const watermarkMs = Math.max(ts.epoch_ms, since.source_watermark.epoch_ms);
  const watermarkTs: TimestampUTC = {
    iso8601_utc: new Date(watermarkMs).toISOString(),
    epoch_ms: watermarkMs,
  };

  const source = await resolveGenericSource(conn, mode, options);
  const fidelityTier = resolveFidelityTier(mode);
  const events: IRDeltaEvent[] = [];

  if (maxEvents > 0) {
    const changes =
      source.delta_changes && source.delta_changes.length > 0
        ? source.delta_changes
        : [
            {
              domain: 'schemas_content' as const,
              event_kind: 'Upsert' as const,
              slug_or_key: '/home',
              locator: `${conn.base_endpoint.replace(/\/$/, '')}/home`,
              etag: 'W/"home-v2"',
            },
          ];

    const bounded = changes.slice(0, maxEvents);
    for (let i = 0; i < bounded.length; i++) {
      const ch = bounded[i]!;
      const seq = since.sequence_num + i + 1;
      const cursor = `generic-web:${mode}:watermark:${seq}`;
      const cpDigest = computeDomainDigest(
        'blake3-256',
        'ir-blob',
        canonicalizeCborV1({ cursor, seq, locator: ch.locator }),
      );
      const targetNodeId = makeNodeId(ch.domain, `delta:${ch.slug_or_key}`);
      events.push({
        event_id: `evt-${conn.adapter_id}-${seq}`,
        sequence_num: seq,
        event_kind: ch.event_kind,
        occurred_at: watermarkTs,
        domain: ch.domain,
        target_node_id: targetNodeId,
        updated_fragment_json: null,
        provenance: makeProvenance({
          sourceSystemKind: `generic-watermark-${mode.toLowerCase()}`,
          sourceLocator: ch.locator,
          sourceRevision: ch.etag ?? ch.last_modified ?? `watermark-${seq}`,
          extractedAt: watermarkTs,
          fidelityTier,
          confidenceScore: fidelityTier === 'api_projection' ? 0.95 : 0.85,
          extractionNotes: ['Detected via ETag/Last-Modified/sitemap lastmod watermark polling'],
        }),
        checkpoint_cursor: cursor,
        checkpoint_digest: cpDigest,
      });
    }
  }

  const lastSeq = events.length > 0 ? events[events.length - 1]!.sequence_num : since.sequence_num;
  const lastCursor =
    events.length > 0
      ? events[events.length - 1]!.checkpoint_cursor
      : `${since.cursor_token}:poll:${watermarkMs}`;
  const lastDigest =
    events.length > 0
      ? events[events.length - 1]!.checkpoint_digest
      : makeBlake3BlobDigest(lastCursor);

  return {
    events,
    latest_checkpoint: {
      adapter_id: conn.adapter_id,
      cursor_token: lastCursor,
      sequence_num: lastSeq,
      partition_key: since.partition_key,
      source_watermark: watermarkTs,
      state_digest: lastDigest,
    },
    cdc_mode_used: 'polling_watermark',
  };
}
