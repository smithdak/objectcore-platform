import { ComputeBehavioralTraceHash } from '@objectcore/canonical-ir';
import { validateCaptureBaselineInput } from '@objectcore/adapter-spi';
import type {
  BehavioralTraceEntry,
  CaptureBaselineInput,
  ContractExecutionContext,
  IRBehavioralTraceBundle,
  PersonaEvaluationTrace,
  RedirectHop,
  SideEffectProbeOutcome,
} from '@objectcore/ir-contracts';
import type { GenericDiscoveryMode } from '@objectcore/protocol-contracts';
import { makeDeterministicTimestamp, resolveDiscoveryMode, resolveGenericSource } from './bundle-builder.js';
import { makeNodeId, makeSha256BlobDigest } from './id-utils.js';
import { extractHtmlSemanticSummary } from './parsers/dom-html.js';
import type { DomPageFixture, GenericWebDxpAdapterOptions } from './types.js';

const SENSITIVE_HEADER_NAMES = new Set(['authorization', 'cookie', 'set-cookie', 'x-api-key', 'proxy-authorization']);

function sanitizeHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (!SENSITIVE_HEADER_NAMES.has(k.toLowerCase())) {
      out[k.toLowerCase()] = v;
    }
  }
  return out;
}

export async function executeBehavioralBaseline(
  input: CaptureBaselineInput,
  options: GenericWebDxpAdapterOptions,
  modeOverride?: GenericDiscoveryMode,
  ctx?: ContractExecutionContext,
): Promise<IRBehavioralTraceBundle> {
  validateCaptureBaselineInput(input);
  const ts = makeDeterministicTimestamp(ctx);
  const mode = resolveDiscoveryMode(input.conn, options, modeOverride);
  const source = await resolveGenericSource(input.conn, mode, options);
  const baseUrl = (source.base_url ?? input.conn.base_endpoint).replace(/\/$/, '');

  const pagesByPath = new Map<string, DomPageFixture>();
  for (const page of source.dom_pages ?? []) {
    const p = page.path.startsWith('/') ? page.path : `/${page.path}`;
    pagesByPath.set(`${p}::${page.locale ?? 'en-US'}`, page);
    if (!pagesByPath.has(p)) {
      pagesByPath.set(p, page);
    }
  }

  const routes =
    input.probes.routes.length > 0
      ? input.probes.routes
      : [{ path: '/home', query: '', locales: ['en-US'] }];
  const personas =
    input.probes.persona_profiles.length > 0
      ? input.probes.persona_profiles
      : [{ persona_id: 'anonymous', headers: {}, geo_country: null }];
  const viewports =
    input.probes.viewport_profiles.length > 0
      ? input.probes.viewport_profiles
      : ['desktop_1440'];

  const traces: Record<string, BehavioralTraceEntry> = {};

  for (const route of routes) {
    const normalizedPath = route.path.startsWith('/') ? route.path : `/${route.path}`;
    const locales = route.locales.length > 0 ? route.locales : ['en-US'];

    for (const locale of locales) {
      const matchedPage = pagesByPath.get(`${normalizedPath}::${locale}`) ?? pagesByPath.get(normalizedPath);

      for (const persona of personas) {
        for (const viewport of viewports) {
          const queryCanonical = route.query.startsWith('?') ? route.query.slice(1) : route.query;
          const traceKey = `GET:${normalizedPath}:${queryCanonical}:${persona.persona_id}:${locale}:${viewport}`;
          const targetUrl = `${baseUrl}${normalizedPath}${queryCanonical ? `?${queryCanonical}` : ''}`;

          const variant = matchedPage?.persona_variants?.find(
            (pv) =>
              pv.persona_id === persona.persona_id ||
              (pv.geo_country && persona.geo_country && pv.geo_country === persona.geo_country),
          );

          const htmlBody =
            variant?.html ??
            matchedPage?.html ??
            `<!doctype html><html lang="${locale}"><head><title>${normalizedPath}</title><link rel="canonical" href="${targetUrl}" /></head><body><main><h1>${normalizedPath}</h1></main></body></html>`;

          const domDigest = makeSha256BlobDigest(`${viewport}:${persona.persona_id}:${htmlBody}`);
          const byteLen = Buffer.byteLength(htmlBody, 'utf8');
          const summary = extractHtmlSemanticSummary(htmlBody, targetUrl);
          const status = matchedPage?.status ?? 200;

          const redirectChain: RedirectHop[] =
            status >= 300 && status < 400 && matchedPage?.redirect_target_url
              ? [{ url: targetUrl, status, location: matchedPage.redirect_target_url }]
              : [];

          const matchedPolicyId = variant
            ? makeNodeId('experience_policies', `dom:policy:${locale}:${normalizedPath}`)
            : null;

          const personaOutcomes: PersonaEvaluationTrace[] = [
            {
              persona_id: persona.persona_id,
              matched_policy_id: matchedPolicyId,
              observed_variant_digest: domDigest,
              vary_headers: ['Accept-Language', 'X-Geo-Country'],
            },
          ];

          const probeResults: SideEffectProbeOutcome[] = [
            ...input.probes.synthetic_form_probes.map((fp) => ({
              effect_id: fp.effect_id,
              probe_kind: 'form_dry_run',
              input_digest: makeSha256BlobDigest(JSON.stringify(fp.sample_payload)),
              response_status: 200,
              response_digest: makeSha256BlobDigest(`dry-run:${fp.effect_id}:${fp.endpoint_path}`),
              non_mutating_verified: true,
              latency_ms: 2,
            })),
            ...input.probes.synthetic_search_probes.map((sp) => ({
              effect_id: sp.effect_id,
              probe_kind: 'search_readonly',
              input_digest: makeSha256BlobDigest(`${sp.query_text}:${sp.top_k}`),
              response_status: 200,
              response_digest: makeSha256BlobDigest(`search-ok:${sp.effect_id}:${sp.query_text}`),
              non_mutating_verified: true,
              latency_ms: 3,
            })),
          ];

          traces[traceKey] = {
            request: {
              method: 'GET',
              url: targetUrl,
              sanitized_headers: sanitizeHeaders({
                accept: 'text/html',
                'accept-language': locale,
                ...persona.headers,
                ...input.conn.probe_dry_run_headers,
              }),
              body_digest: null,
            },
            status,
            headers: {
              'content-type': 'text/html; charset=utf-8',
              ...(matchedPage?.etag ? { etag: matchedPage.etag } : {}),
            },
            redirect_chain: redirectChain,
            rendered_dom_digest: domDigest,
            rendered_dom_snapshot: {
              blob_id: `dom-${domDigest.digest_hex.slice(0, 12)}`,
              content_digest: domDigest,
              byte_length: byteLen,
              media_type: 'text/html',
              storage_scheme: 'cas-blob',
            },
            semantic_extract: {
              title: summary.title,
              meta_description: summary.metaDescription,
              canonical_url: summary.canonicalUrl ?? targetUrl,
              hreflang_links:
                Object.keys(summary.hreflangLinks).length > 0
                  ? summary.hreflangLinks
                  : { [locale]: targetUrl },
              headings_outline: summary.headingsOutline,
              json_ld_blocks: summary.jsonLdBlocks,
              aria_landmarks: summary.ariaLandmarks,
              internal_links: summary.internalLinks,
            },
            persona_matrix_outcomes: personaOutcomes,
            synthetic_probe_results: probeResults,
            probe_error: null,
          };
        }
      }
    }
  }

  const unhashed: IRBehavioralTraceBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-trace', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    captured_at: ts,
    source_base_url: input.conn.base_endpoint,
    traces,
    unknown_extensions: {},
  };

  return {
    ...unhashed,
    bundle_hash: ComputeBehavioralTraceHash(unhashed),
  };
}
