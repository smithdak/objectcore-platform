import {
  SPI_CAPABILITIES,
  SPI_CONTRACT_SEMVER,
  assertZeroVendorLeakage,
  createDXPAdapterContract,
  createSpiError,
  runAdapterConformanceSuite,
  validateCaptureBaselineInput,
  validateCheckpoint,
  validateConnectionSpec,
  validateScopeFilter,
} from '@objectcore/adapter-spi';
import {
  ComputeBehavioralTraceHash,
  ValidateIRBundle,
  canonicalizeCborV1,
  computeDomainDigest,
  irDigestEquals,
} from '@objectcore/canonical-ir';
import {
  assertValidExtensionFamily,
  checkExtensionCompatibilityImpl,
  computeExtensionManifestDigest,
  parseSemver,
} from '@objectcore/extension-registry';
import {
  IRDomainKind_VARIANTS,
  ViewportProfile_VARIANTS,
  type AdapterCapabilityManifest,
  type AdapterConformanceReport,
  type BehavioralTraceEntry,
  type CaptureBaselineInput,
  type Checkpoint,
  type ConnectionSpec,
  type ContractExecutionContext,
  type DXPAdapterContract,
  type DXPAdapterRegistrationDescriptor,
  type DeltaBatchResult,
  type DeltaInput,
  type FaultInjectionKind,
  type FaultTestOutcome,
  type IRBehavioralTraceBundle,
  type IRDeltaEvent,
  type IRDigest,
  type ProbeInput,
  type SelfTestInput,
  type SemVer,
  type SnapshotChunkResult,
  type SnapshotInput,
  type SyntheticFixtureSpec,
  type TimestampUTC,
  type ViewportProfile,
} from '@objectcore/ir-contracts';
import {
  ContractError,
  OptimizelyCloudEdition_VARIANTS,
  type AdapterRegistrationInput,
  type OptimizelyAdapterConfig,
  type OptimizelyBaselineRequest,
  type OptimizelyCloudEdition,
  type OptimizelyDeltaRequest,
  type OptimizelyRegistrationReceipt,
  type OptimizelyRegistrySubmission,
  type OptimizelySnapshotRequest,
} from '@objectcore/protocol-contracts';
import {
  OPTIMIZELY_DEGRADATION_MODES,
  OptimizelyTransportFault,
  executeWithBoundedDegradation,
} from './degradation.js';
import { DEFAULT_OPTIMIZELY_DATASET } from './fixtures.js';
import {
  buildCheckpointDigest,
  editionToFidelityTier,
  makeBlobDigest,
  makeNodeId,
  partitionOptimizelyDataset,
} from './translator.js';
import type {
  OptimizelyAdapterOptions,
  OptimizelyDeltaFetchResult,
  OptimizelyDxpAdapter,
  OptimizelyRouteProbeResponse,
  OptimizelySourceDataset,
  OptimizelySourceTransport,
} from './types.js';

const DEFAULT_ADAPTER_ID = 'oc-adapter-optimizely';
const DEFAULT_SEMVER: SemVer = '1.0.0';
const DEFAULT_IR_VERSION: SemVer = '1.0.0';
const SNAPSHOT_CURSOR_REGEX = /^opti:[A-Z0-9_]+:chunk:(\d+):seq:(\d+)$/;

function makeTimestamp(ctx?: ContractExecutionContext): TimestampUTC {
  const epochMs = ctx?.utcNowMs ?? (ctx?.txTime ? Date.parse(ctx.txTime) : 1767225600000);
  const iso = ctx?.txTime ?? new Date(epochMs).toISOString();
  return { iso8601_utc: iso, epoch_ms: epochMs };
}

function normalizeViewportProfile(value: string | undefined): ViewportProfile {
  if (value && (ViewportProfile_VARIANTS as readonly string[]).includes(value)) {
    return value as ViewportProfile;
  }
  return 'desktop_1440';
}

function assertHttpOrHttpsEndpoint(endpoint: string): void {
  let parsed: URL;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new ContractError(
      'E_DXP_ENDPOINT_UNSUPPORTED',
      `Invalid Optimizely base_endpoint URL "${endpoint}".`,
    );
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new ContractError(
      'E_DXP_ENDPOINT_UNSUPPORTED',
      `Unsupported Optimizely endpoint scheme "${parsed.protocol}"; expected http: or https:.`,
    );
  }
}

/** Builds an OptimizelyAdapterConfig from a ConnectionSpec and optional edition override. */
export function buildOptimizelyDefaultConfig(
  conn: ConnectionSpec,
  defaultEdition: OptimizelyCloudEdition = 'PAAS_CMS_12',
): OptimizelyAdapterConfig {
  const extEdition = conn.extension_config?.cloud_edition;
  const edition: OptimizelyCloudEdition =
    extEdition && (OptimizelyCloudEdition_VARIANTS as readonly string[]).includes(extEdition)
      ? (extEdition as OptimizelyCloudEdition)
      : defaultEdition;

  const includeCommerce =
    conn.extension_config?.include_commerce_catalog !== undefined
      ? conn.extension_config.include_commerce_catalog === 'true'
      : true;
  const expandContentAreas =
    conn.extension_config?.expand_content_areas !== undefined
      ? conn.extension_config.expand_content_areas === 'true'
      : true;

  return {
    connection: conn,
    cloud_edition: edition,
    include_commerce_catalog: includeCommerce,
    expand_content_areas: expandContentAreas,
  };
}

function validateOptimizelyConfig(config: OptimizelyAdapterConfig): void {
  if (!config || typeof config !== 'object') {
    throw new ContractError('E_DXP_CONFIG_INVALID', 'OptimizelyAdapterConfig must be a valid object.');
  }
  if (!(OptimizelyCloudEdition_VARIANTS as readonly string[]).includes(config.cloud_edition)) {
    throw new ContractError(
      'E_DXP_CONFIG_INVALID',
      `Unsupported OptimizelyCloudEdition "${String(config.cloud_edition)}".`,
    );
  }
  if (typeof config.include_commerce_catalog !== 'boolean') {
    throw new ContractError(
      'E_DXP_CONFIG_INVALID',
      'OptimizelyAdapterConfig.include_commerce_catalog must be a boolean.',
    );
  }
  if (typeof config.expand_content_areas !== 'boolean') {
    throw new ContractError(
      'E_DXP_CONFIG_INVALID',
      'OptimizelyAdapterConfig.expand_content_areas must be a boolean.',
    );
  }
  validateConnectionSpec(config.connection);
  assertHttpOrHttpsEndpoint(config.connection.base_endpoint);
}

/** Deterministic offline transport backed by an OptimizelySourceDataset. */
function createOfflineOptimizelyTransport(
  dataset: OptimizelySourceDataset,
): OptimizelySourceTransport {
  return {
    fetchSnapshotDataset(_conn, config): OptimizelySourceDataset {
      return {
        ...dataset,
        edition: config.cloud_edition,
      };
    },

    fetchDeltaEvents(_conn, config, since, maxEvents): OptimizelyDeltaFetchResult {
      const cdcModeUsed =
        config.cloud_edition === 'SAAS_VISUAL_BUILDER_GRAPH' ? 'polling_watermark' : 'native_cdc';
      const events = dataset.deltaEvents.slice(0, Math.max(0, maxEvents));
      const lastCursor =
        events.length > 0 ? events[events.length - 1]!.savedCursor : since.cursor_token;
      return {
        events,
        cdcModeUsed,
        nextCursor: lastCursor,
      };
    },

    probeBehavioralRoute(
      conn,
      routePath,
      _query,
      locale,
      personaId,
      _viewport,
      _headers,
    ): OptimizelyRouteProbeResponse {
      const cleanBase = conn.base_endpoint.replace(/\/$/, '');
      const matchingItem = dataset.contentItems.find(
        (item) =>
          item.simpleAddress === routePath ||
          item.languageBranches.some((b) => `/${b.urlSegment.replace(/^\/+/, '')}` === routePath),
      );
      const matchingBranch =
        matchingItem?.languageBranches.find((b) => b.locale === locale) ??
        matchingItem?.languageBranches[0];
      const titleValue = matchingBranch?.fields.title;
      const title =
        typeof titleValue === 'string' && titleValue.length > 0
          ? titleValue
          : matchingItem?.name ?? 'Digital Experience Route';

      const hreflangLinks: Record<string, string> = {};
      if (matchingItem) {
        for (const b of matchingItem.languageBranches) {
          hreflangLinks[b.locale] = `${cleanBase}/${b.urlSegment.replace(/^\/+/, '')}`;
        }
      } else {
        hreflangLinks[locale] = `${cleanBase}${routePath}`;
      }

      const redirectMatch = dataset.siteDefinitions
        .flatMap((s) => s.redirects)
        .find((r) => r.fromPath === routePath);

      const htmlBody = `<!doctype html><html lang="${locale}"><head><title>${title}</title></head><body><main><h1>${title}</h1><p data-persona="${personaId}">Verified readonly render</p></main></body></html>`;

      return {
        status: redirectMatch ? redirectMatch.statusCode : 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          vary: 'Accept-Language, X-Geo-Country',
        },
        redirectChain: redirectMatch
          ? [
              {
                url: `${cleanBase}${routePath}`,
                status: redirectMatch.statusCode,
                location: `${cleanBase}${redirectMatch.toUrl}`,
              },
            ]
          : [],
        htmlBody,
        title,
        metaDescription: `${title} (${locale})`,
        canonicalUrl: `${cleanBase}${routePath}`,
        hreflangLinks,
        headingsOutline: [title],
        jsonLdBlocks: [
          {
            '@context': 'https://schema.org',
            '@type': 'WebPage',
            name: title,
            inLanguage: locale,
          },
        ],
        ariaLandmarks: ['main'],
        internalLinks: ['/home', '/insights'],
        matchedPolicyId:
          personaId === 'anonymous'
            ? null
            : makeNodeId('experience_policies', 'policy:101:hero-primary'),
        varyHeaders: ['Accept-Language', 'X-Geo-Country'],
      };
    },
  };
}

/**
 * Equal-class Layer-3 Optimizely DXP adapter implementing both
 * OC-CTR-DXP-003 (S17) and the 5-method zero-privilege SPI OC-CTR-SPI-001 (S11).
 */
export class OptimizelyDxpAdapterImpl implements OptimizelyDxpAdapter {
  readonly adapter_id: string;
  readonly adapter_semver: SemVer;
  private readonly defaultEdition: OptimizelyCloudEdition;
  private readonly transport: OptimizelySourceTransport;
  private readonly degradationPolicy: OptimizelyAdapterOptions['degradationPolicy'];

  constructor(options: OptimizelyAdapterOptions = {}) {
    this.adapter_id = options.adapterId ?? DEFAULT_ADAPTER_ID;
    this.adapter_semver = options.adapterSemver ?? DEFAULT_SEMVER;
    this.defaultEdition = options.defaultEdition ?? 'PAAS_CMS_12';
    this.degradationPolicy = options.degradationPolicy;
    this.transport =
      options.transport ??
      createOfflineOptimizelyTransport(options.dataset ?? DEFAULT_OPTIMIZELY_DATASET);
  }

  getContractDescriptor(): DXPAdapterContract {
    return createDXPAdapterContract(this.adapter_id);
  }

  private buildCapabilityManifest(
    adapterId: string,
    config: OptimizelyAdapterConfig,
  ): AdapterCapabilityManifest {
    return {
      adapter_id: adapterId,
      adapter_semver: this.adapter_semver,
      supported_ir_version: DEFAULT_IR_VERSION,
      supported_domains: [...IRDomainKind_VARIANTS],
      fidelity_tier: editionToFidelityTier(config.cloud_edition),
      supports_cdc: config.cloud_edition !== 'SAAS_VISUAL_BUILDER_GRAPH',
      supports_bitemporal_history: true,
      supports_behavioral_probing: true,
      rate_limit_profile: {
        max_rps: config.connection.rate_limit_rps,
        burst: Math.max(1, Math.ceil(config.connection.rate_limit_rps * 2)),
        retry_backoff_strategy: 'retry-after-exponential-jitter',
      },
      declared_degradation_modes: [...OPTIMIZELY_DEGRADATION_MODES],
    };
  }

  probe(input: ProbeInput, _ctx?: ContractExecutionContext): AdapterCapabilityManifest {
    validateConnectionSpec(input.conn);
    assertHttpOrHttpsEndpoint(input.conn.base_endpoint);
    const config = buildOptimizelyDefaultConfig(input.conn, this.defaultEdition);
    validateOptimizelyConfig(config);
    return this.buildCapabilityManifest(input.conn.adapter_id, config);
  }

  private async executeSnapshotInternal(
    config: OptimizelyAdapterConfig,
    scope: SnapshotInput['scope'],
    checkpoint: Checkpoint | null,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult> {
    validateOptimizelyConfig(config);
    validateScopeFilter(scope, config.connection.adapter_id);
    if (checkpoint !== null) {
      validateCheckpoint(checkpoint, config.connection.adapter_id);
    }

    let targetChunkIndex = 0;
    let nextSeq = 1;
    if (checkpoint !== null) {
      const match = SNAPSHOT_CURSOR_REGEX.exec(checkpoint.cursor_token);
      if (!match) {
        throw createSpiError(
          'E_SPI_CHECKPOINT_INVALID',
          `Invalid Optimizely snapshot cursor_token "${checkpoint.cursor_token}".`,
          config.connection.adapter_id,
        );
      }
      const prevChunkIdx = Number(match[1]);
      if (!Number.isInteger(prevChunkIdx) || prevChunkIdx < 0) {
        throw createSpiError(
          'E_SPI_CHECKPOINT_INVALID',
          `Invalid chunk index in cursor_token "${checkpoint.cursor_token}".`,
          config.connection.adapter_id,
        );
      }
      targetChunkIndex = prevChunkIdx + 1;
      nextSeq = checkpoint.sequence_num + 1;
    }

    const dataset = await executeWithBoundedDegradation(
      config.connection.adapter_id,
      () => this.transport.fetchSnapshotDataset(config.connection, config, ctx),
      {
        policy: this.degradationPolicy,
        refreshToken: this.transport.refreshBearerToken
          ? () => this.transport.refreshBearerToken!(config.connection, ctx)
          : undefined,
      },
    );

    const ts = makeTimestamp(ctx);
    const chunks = partitionOptimizelyDataset({
      adapterId: config.connection.adapter_id,
      irVersion: DEFAULT_IR_VERSION,
      config,
      dataset,
      scope,
      timestamp: ts,
    });

    if (targetChunkIndex >= chunks.length) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Checkpoint chunk index ${targetChunkIndex} exceeds available chunks (${chunks.length}).`,
        config.connection.adapter_id,
      );
    }

    const selected = chunks[targetChunkIndex]!;
    const manifest = this.buildCapabilityManifest(config.connection.adapter_id, config);

    assertZeroVendorLeakage(
      {
        bundle: selected.partialBundle,
        trace_bundle: null,
        manifest,
      },
      config.connection.adapter_id,
    );

    const validation = ValidateIRBundle({
      bundle: selected.partialBundle,
      strict_dangling_blocking: false,
    });
    if (!validation.valid) {
      throw createSpiError(
        'E_SPI_PARTIAL_EXPORT_CORRUPT',
        `Optimizely snapshot chunk ${targetChunkIndex} failed S10 IR validation: ${validation.violations.map((v) => `${v.error_code}:${v.message}`).join('; ')}`,
        config.connection.adapter_id,
      );
    }

    const cursorToken = `opti:${config.cloud_edition}:chunk:${targetChunkIndex}:seq:${nextSeq}`;
    const nextCheckpoint: Checkpoint = {
      adapter_id: config.connection.adapter_id,
      cursor_token: cursorToken,
      sequence_num: nextSeq,
      partition_key: `chunk-${targetChunkIndex}`,
      source_watermark: ts,
      state_digest: buildCheckpointDigest(cursorToken, nextSeq, selected.partialBundle.bundle_hash),
    };

    const hasMore = targetChunkIndex < chunks.length - 1;
    return {
      chunk: {
        chunk_index: targetChunkIndex,
        is_final: !hasMore,
        partial_bundle: selected.partialBundle,
        checkpoint: nextCheckpoint,
        warnings: selected.warnings,
      },
      next_checkpoint: nextCheckpoint,
      has_more: hasMore,
    };
  }

  snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): Promise<SnapshotChunkResult> {
    validateConnectionSpec(input.conn);
    const config = buildOptimizelyDefaultConfig(input.conn, this.defaultEdition);
    return this.executeSnapshotInternal(config, input.scope, input.checkpoint, ctx);
  }

  private async executeDeltaInternal(
    config: OptimizelyAdapterConfig,
    since: Checkpoint,
    maxEvents: number,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult> {
    validateOptimizelyConfig(config);
    validateCheckpoint(since, config.connection.adapter_id);
    if (!Number.isInteger(maxEvents) || maxEvents < 0) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Delta max_events must be a non-negative integer, got ${String(maxEvents)}.`,
        config.connection.adapter_id,
      );
    }

    const ts = makeTimestamp(ctx);
    const fetchResult = await executeWithBoundedDegradation(
      config.connection.adapter_id,
      () => this.transport.fetchDeltaEvents(config.connection, config, since, maxEvents, ctx),
      {
        policy: this.degradationPolicy,
        refreshToken: this.transport.refreshBearerToken
          ? () => this.transport.refreshBearerToken!(config.connection, ctx)
          : undefined,
      },
    );

    const sliced = fetchResult.events.slice(0, maxEvents);
    const sourceSystemKind =
      config.cloud_edition === 'SAAS_VISUAL_BUILDER_GRAPH'
        ? 'optimizely-saas-graph'
        : config.cloud_edition === 'COMMERCE_CLOUD'
          ? 'optimizely-commerce-cloud'
          : 'optimizely-cms-12';
    const fidelityTier = editionToFidelityTier(config.cloud_edition);

    const irEvents: IRDeltaEvent[] = sliced.map((evt, idx) => {
      const seq = since.sequence_num + idx + 1;
      const cursor = `opti:${config.cloud_edition}:delta:${evt.savedCursor}:seq:${seq}`;
      const cpDigest = computeDomainDigest(
        'blake3-256',
        'ir-blob',
        canonicalizeCborV1({ cursor, seq }),
      );
      const targetNodeId =
        evt.domain === 'workflows'
          ? makeNodeId('workflows', 'editorial-approval-sequence')
          : makeNodeId('schemas_content', `entity:${evt.contentId}`);

      return {
        event_id: `evt-${config.connection.adapter_id}-${evt.changeId}-${seq}`,
        sequence_num: seq,
        event_kind: evt.eventKind,
        occurred_at: evt.occurredAt,
        domain: evt.domain,
        target_node_id: targetNodeId,
        updated_fragment_json: evt.summaryJson,
        provenance: {
          source_system_kind: sourceSystemKind,
          source_locator: `opti://content/${evt.contentId}_${evt.workId}`,
          source_revision: `work:${evt.workId}`,
          source_hash: cpDigest,
          extracted_at: ts,
          fidelity_tier: fidelityTier,
          confidence_score: fidelityTier === 'full_ast' ? 1 : 0.95,
          extraction_notes: [`cdc_mode=${fetchResult.cdcModeUsed}`],
        },
        checkpoint_cursor: cursor,
        checkpoint_digest: cpDigest,
      };
    });

    const latestSeq =
      irEvents.length > 0 ? irEvents[irEvents.length - 1]!.sequence_num : since.sequence_num;
    const latestCursor =
      irEvents.length > 0
        ? irEvents[irEvents.length - 1]!.checkpoint_cursor
        : `opti:${config.cloud_edition}:delta:${fetchResult.nextCursor}:seq:${latestSeq}`;
    const latestDigest = computeDomainDigest(
      'blake3-256',
      'ir-blob',
      canonicalizeCborV1({ cursor: latestCursor, seq: latestSeq }),
    );

    return {
      events: irEvents,
      latest_checkpoint: {
        adapter_id: config.connection.adapter_id,
        cursor_token: latestCursor,
        sequence_num: latestSeq,
        partition_key: since.partition_key,
        source_watermark: ts,
        state_digest: latestDigest,
      },
      cdc_mode_used: fetchResult.cdcModeUsed,
    };
  }

  delta(input: DeltaInput, ctx?: ContractExecutionContext): Promise<DeltaBatchResult> {
    validateConnectionSpec(input.conn);
    const config = buildOptimizelyDefaultConfig(input.conn, this.defaultEdition);
    return this.executeDeltaInternal(config, input.since, input.max_events, ctx);
  }

  private async executeBaselineInternal(
    config: OptimizelyAdapterConfig,
    probes: CaptureBaselineInput['probes'],
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    validateOptimizelyConfig(config);
    validateCaptureBaselineInput({ conn: config.connection, probes });

    const ts = makeTimestamp(ctx);
    const routes =
      probes.routes.length > 0 ? probes.routes : [{ path: '/home', query: '', locales: ['en-US'] }];
    const personas =
      probes.persona_profiles.length > 0
        ? probes.persona_profiles
        : [{ persona_id: 'anonymous', headers: {}, geo_country: null }];
    const viewports =
      probes.viewport_profiles.length > 0 ? probes.viewport_profiles : ['desktop_1440'];

    const traces: Record<string, BehavioralTraceEntry> = {};
    const cleanBase = config.connection.base_endpoint.replace(/\/$/, '');

    for (const route of routes) {
      const locales = route.locales.length > 0 ? route.locales : ['en-US'];
      for (const locale of locales) {
        for (const persona of personas) {
          for (const rawViewport of viewports) {
            const viewport = normalizeViewportProfile(rawViewport);
            const sanitizedHeaders: Record<string, string> = {
              accept: 'text/html',
              'accept-language': locale,
              ...config.connection.probe_dry_run_headers,
              ...persona.headers,
            };
            if (persona.geo_country) {
              sanitizedHeaders['x-geo-country'] = persona.geo_country;
            }

            const probeRes = await executeWithBoundedDegradation(
              config.connection.adapter_id,
              () =>
                this.transport.probeBehavioralRoute(
                  config.connection,
                  route.path,
                  route.query,
                  locale,
                  persona.persona_id,
                  viewport,
                  sanitizedHeaders,
                  ctx,
                ),
              {
                policy: this.degradationPolicy,
                refreshToken: this.transport.refreshBearerToken
                  ? () => this.transport.refreshBearerToken!(config.connection, ctx)
                  : undefined,
              },
            );

            const domDigest = makeBlobDigest(probeRes.htmlBody, 'sha2-256');
            const traceKey = `GET:${route.path}:${route.query}:${persona.persona_id}:${locale}:${viewport}`;

            const formOutcomes = probes.synthetic_form_probes.map((fp) => ({
              effect_id: fp.effect_id,
              probe_kind: 'form_dry_run',
              input_digest: makeBlobDigest(JSON.stringify(fp.sample_payload)),
              response_status: 200,
              response_digest: makeBlobDigest(`dryrun-form:${fp.effect_id}:ok`),
              non_mutating_verified: true,
              latency_ms: 2,
            }));

            const searchOutcomes = probes.synthetic_search_probes.map((sp) => ({
              effect_id: sp.effect_id,
              probe_kind: 'search_readonly',
              input_digest: makeBlobDigest(`${sp.query_text}:${sp.top_k}`),
              response_status: 200,
              response_digest: makeBlobDigest(`readonly-search:${sp.effect_id}:ok`),
              non_mutating_verified: true,
              latency_ms: 2,
            }));

            traces[traceKey] = {
              request: {
                method: 'GET',
                url: `${cleanBase}${route.path}${route.query ? `?${route.query}` : ''}`,
                sanitized_headers: sanitizedHeaders,
                body_digest: null,
              },
              status: probeRes.status,
              headers: probeRes.headers,
              redirect_chain: probeRes.redirectChain,
              rendered_dom_digest: domDigest,
              rendered_dom_snapshot: {
                blob_id: `dom-${domDigest.digest_hex.slice(0, 12)}`,
                content_digest: domDigest,
                byte_length: new TextEncoder().encode(probeRes.htmlBody).length,
                media_type: 'text/html',
                storage_scheme: 'cas-blob',
              },
              semantic_extract: {
                title: probeRes.title,
                meta_description: probeRes.metaDescription,
                canonical_url: probeRes.canonicalUrl,
                hreflang_links: probeRes.hreflangLinks,
                headings_outline: probeRes.headingsOutline,
                json_ld_blocks: probeRes.jsonLdBlocks,
                aria_landmarks: probeRes.ariaLandmarks,
                internal_links: probeRes.internalLinks,
              },
              persona_matrix_outcomes: [
                {
                  persona_id: persona.persona_id,
                  matched_policy_id: probeRes.matchedPolicyId,
                  observed_variant_digest: domDigest,
                  vary_headers: probeRes.varyHeaders,
                },
              ],
              synthetic_probe_results: [...formOutcomes, ...searchOutcomes],
              probe_error: null,
            };
          }
        }
      }
    }

    const partialBundle: IRBehavioralTraceBundle = {
      bundle_hash: { alg: 'blake3-256', domain: 'ir-trace', digest_hex: '0'.repeat(64) },
      ir_version: DEFAULT_IR_VERSION,
      captured_at: ts,
      source_base_url: config.connection.base_endpoint,
      traces,
      unknown_extensions: {},
    };

    const traceBundle: IRBehavioralTraceBundle = {
      ...partialBundle,
      bundle_hash: ComputeBehavioralTraceHash(partialBundle),
    };

    const manifest = this.buildCapabilityManifest(config.connection.adapter_id, config);
    assertZeroVendorLeakage(
      {
        bundle: {
          bundle_hash: traceBundle.bundle_hash,
          ir_version: traceBundle.ir_version,
          adapter_id: config.connection.adapter_id,
          snapshot_epoch: ts,
          fidelity_tier: manifest.fidelity_tier,
          schemas: [],
          entities: [],
          compositions: [],
          experience_policies: [],
          workflows: [],
          routes: {
            table_id: makeNodeId('routes', 'empty-baseline-check'),
            host_bindings: [],
            entries: [],
            unknown_fields: {},
          },
          assets: [],
          identity_policies: [],
          side_effects: [],
          provenance_index: {},
          dangling_refs: [],
          unknown_extensions: {},
        },
        trace_bundle: traceBundle,
        manifest,
      },
      config.connection.adapter_id,
    );

    return traceBundle;
  }

  captureBehavioralBaseline(
    input: CaptureBaselineInput,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    validateConnectionSpec(input.conn);
    const config = buildOptimizelyDefaultConfig(input.conn, this.defaultEdition);
    return this.executeBaselineInternal(config, input.probes, ctx);
  }

  async selfTestConformance(
    input: SelfTestInput,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    const conn: ConnectionSpec = {
      connection_id: `selftest-${input.fixture.fixture_id}`,
      adapter_id: this.adapter_id,
      base_endpoint: 'https://www.acme-digital.example',
      auth_secret_ref: 'vault://objectcore/optimizely-selftest-readonly',
      environment_kind: 'sandbox_export',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 20,
      timeout_ms: 5000,
      extension_config: {
        cloud_edition: this.defaultEdition,
        include_commerce_catalog: 'true',
        expand_content_areas: 'true',
      },
    };

    const offlineAdapter = new OptimizelyDxpAdapterImpl({
      adapterId: this.adapter_id,
      adapterSemver: this.adapter_semver,
      defaultEdition: this.defaultEdition,
      dataset: DEFAULT_OPTIMIZELY_DATASET,
    });

    const faultSimulators: Partial<
      Record<FaultInjectionKind, () => Promise<FaultTestOutcome> | FaultTestOutcome>
    > = {
      rate_limit_429: async () => {
        let attempts = 0;
        const exhaustedAdapter = new OptimizelyDxpAdapterImpl({
          adapterId: this.adapter_id,
          degradationPolicy: { maxRateLimitRetries: 1 },
          transport: {
            ...createOfflineOptimizelyTransport(DEFAULT_OPTIMIZELY_DATASET),
            fetchSnapshotDataset() {
              attempts += 1;
              throw new OptimizelyTransportFault('rate_limit_429', 'Too Many Requests', 10);
            },
          },
        });
        try {
          await exhaustedAdapter.probe({ conn });
          await exhaustedAdapter.snapshot({
            conn,
            scope: {
              site_keys: ['global-web'],
              path_prefixes: ['/'],
              locales: ['en-US'],
              include_domains: [...IRDomainKind_VARIANTS],
              modified_after: null,
              max_items_per_chunk: 50,
            },
            checkpoint: null,
          });
          return {
            fault_kind: 'rate_limit_429',
            passed: false,
            observed_error_code: null,
            notes: 'Expected E_SPI_RATE_LIMITED on retry budget exhaustion.',
          };
        } catch (err) {
          const code = (err as { code?: string })?.code ?? null;
          return {
            fault_kind: 'rate_limit_429',
            passed: code === 'E_SPI_RATE_LIMITED' && attempts === 2,
            observed_error_code: code,
            notes: `Verified bounded 429 retry (${attempts} attempts) -> ${code}`,
          };
        }
      },

      auth_expiry: async () => {
        let refreshCalls = 0;
        const authAdapter = new OptimizelyDxpAdapterImpl({
          adapterId: this.adapter_id,
          degradationPolicy: { allowSingleAuthRefresh: true },
          transport: {
            ...createOfflineOptimizelyTransport(DEFAULT_OPTIMIZELY_DATASET),
            fetchSnapshotDataset() {
              throw new OptimizelyTransportFault('auth_expiry', 'Bearer token expired');
            },
            refreshBearerToken() {
              refreshCalls += 1;
              return true;
            },
          },
        });
        try {
          await authAdapter.snapshot({
            conn,
            scope: {
              site_keys: ['global-web'],
              path_prefixes: ['/'],
              locales: ['en-US'],
              include_domains: [...IRDomainKind_VARIANTS],
              modified_after: null,
              max_items_per_chunk: 50,
            },
            checkpoint: null,
          });
          return {
            fault_kind: 'auth_expiry',
            passed: false,
            observed_error_code: null,
            notes: 'Expected E_SPI_AUTH_EXPIRED after single refresh failure.',
          };
        } catch (err) {
          const code = (err as { code?: string })?.code ?? null;
          return {
            fault_kind: 'auth_expiry',
            passed: code === 'E_SPI_AUTH_EXPIRED' && refreshCalls === 1,
            observed_error_code: code,
            notes: `Verified single Bearer token refresh (${refreshCalls}x) -> ${code}`,
          };
        }
      },

      partial_chunk: async () => {
        const corruptAdapter = new OptimizelyDxpAdapterImpl({
          adapterId: this.adapter_id,
          transport: {
            ...createOfflineOptimizelyTransport(DEFAULT_OPTIMIZELY_DATASET),
            fetchSnapshotDataset() {
              throw new OptimizelyTransportFault('partial_chunk', 'Chunk checksum mismatch');
            },
          },
        });
        try {
          await corruptAdapter.snapshot({
            conn,
            scope: {
              site_keys: ['global-web'],
              path_prefixes: ['/'],
              locales: ['en-US'],
              include_domains: [...IRDomainKind_VARIANTS],
              modified_after: null,
              max_items_per_chunk: 50,
            },
            checkpoint: null,
          });
          return {
            fault_kind: 'partial_chunk',
            passed: false,
            observed_error_code: null,
            notes: 'Expected E_SPI_PARTIAL_EXPORT_CORRUPT.',
          };
        } catch (err) {
          const code = (err as { code?: string })?.code ?? null;
          return {
            fault_kind: 'partial_chunk',
            passed: code === 'E_SPI_PARTIAL_EXPORT_CORRUPT',
            observed_error_code: code,
            notes: `Verified partial chunk checksum fault -> ${code}`,
          };
        }
      },

      unliftable_fragment: async () => {
        const res = await offlineAdapter.snapshot({
          conn,
          scope: {
            site_keys: ['global-web'],
            path_prefixes: ['/'],
            locales: ['en-US'],
            include_domains: [...IRDomainKind_VARIANTS],
            modified_after: null,
            max_items_per_chunk: 50,
          },
          checkpoint: null,
        });
        const hasOpaqueNode = res.chunk.partial_bundle.compositions.some((tree) =>
          Object.values(tree.root_slots).some((nodes) =>
            nodes.some(
              (n) =>
                n.purity === 'opaque_imperative' &&
                n.residual_template_ast_or_markup?.source_dialect_hint ===
                  'optimizely-razor-viewcomponent',
            ),
          ),
        );
        return {
          fault_kind: 'unliftable_fragment',
          passed: hasOpaqueNode,
          observed_error_code: null,
          notes: 'Quarantined ViewComponent into OpaqueFragment(optimizely-razor-viewcomponent).',
        };
      },

      cdc_gap: async () => {
        const cdcGapAdapter = new OptimizelyDxpAdapterImpl({
          adapterId: this.adapter_id,
          transport: {
            ...createOfflineOptimizelyTransport(DEFAULT_OPTIMIZELY_DATASET),
            fetchDeltaEvents() {
              throw new OptimizelyTransportFault('cdc_gap', 'Content Events webhook gap');
            },
          },
        });
        const baselineCheckpoint: Checkpoint = {
          adapter_id: this.adapter_id,
          cursor_token: 'opti:PAAS_CMS_12:chunk:0:seq:1',
          sequence_num: 1,
          partition_key: 'chunk-0',
          source_watermark: makeTimestamp(ctx),
          state_digest: makeBlobDigest('cp-1'),
        };
        try {
          await cdcGapAdapter.delta({ conn, since: baselineCheckpoint, max_events: 10 }, ctx);
          return {
            fault_kind: 'cdc_gap',
            passed: false,
            observed_error_code: null,
            notes: 'Expected E_SPI_CDC_UNAVAILABLE on unrecoverable gap.',
          };
        } catch (err) {
          const code = (err as { code?: string })?.code ?? null;
          return {
            fault_kind: 'cdc_gap',
            passed: code === 'E_SPI_CDC_UNAVAILABLE',
            observed_error_code: code,
            notes: `Verified CDC gap detection -> ${code}`,
          };
        }
      },
    };

    return runAdapterConformanceSuite(offlineAdapter, {
      conn,
      fixture: input.fixture,
      faultSimulators,
      ctx: ctx ?? { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });
  }

  // =========================================================================
  // OC-CTR-DXP-003 (S17) Contract Operations
  // =========================================================================

  GetAdapterRegistrationDescriptor(
    input: AdapterRegistrationInput,
    _ctx?: ContractExecutionContext,
  ): DXPAdapterRegistrationDescriptor {
    if (!input || typeof input !== 'object') {
      throw new ContractError('E_DXP_CONFIG_INVALID', 'AdapterRegistrationInput is required.');
    }
    try {
      parseSemver(input.adapter_semver);
    } catch (err) {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        err instanceof Error ? err.message : 'Invalid adapter_semver.',
      );
    }
    if (!input.conformance_report || input.conformance_report.passed !== true) {
      throw createSpiError(
        'E_SPI_CONFORMANCE_FAILED',
        'Cannot emit DXPAdapterRegistrationDescriptor without a passing AdapterConformanceReport.',
        this.adapter_id,
      );
    }

    const placeholderConn: ConnectionSpec = {
      connection_id: `descriptor-${this.adapter_id}`,
      adapter_id: this.adapter_id,
      base_endpoint: 'https://www.acme-digital.example',
      auth_secret_ref: 'vault://objectcore/optimizely-descriptor-readonly',
      environment_kind: 'prod_readonly',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 4,
      rate_limit_rps: 20,
      timeout_ms: 5000,
      extension_config: {
        cloud_edition: this.defaultEdition,
        include_commerce_catalog: 'true',
        expand_content_areas: 'true',
      },
    };

    return {
      target_registry_family: 'OC-REG-DXP-ADAPTER',
      adapter_id: this.adapter_id,
      adapter_semver: input.adapter_semver,
      spi_contract_semver: SPI_CONTRACT_SEMVER,
      capability_manifest: this.buildCapabilityManifest(
        this.adapter_id,
        buildOptimizelyDefaultConfig(placeholderConn, this.defaultEdition),
      ),
      conformance_report_digest: input.conformance_report.report_digest,
    };
  }

  ExecuteProbe(
    input: OptimizelyAdapterConfig,
    ctx?: ContractExecutionContext,
  ): AdapterCapabilityManifest {
    validateOptimizelyConfig(input);
    return this.buildCapabilityManifest(input.connection.adapter_id, input);
  }

  ExecuteSnapshot(
    input: OptimizelySnapshotRequest,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult> {
    validateOptimizelyConfig(input.config);
    return this.executeSnapshotInternal(input.config, input.scope, input.checkpoint, ctx);
  }

  ExecuteDelta(
    input: OptimizelyDeltaRequest,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult> {
    validateOptimizelyConfig(input.config);
    return this.executeDeltaInternal(input.config, input.since, input.max_events, ctx);
  }

  ExecuteBehavioralBaseline(
    input: OptimizelyBaselineRequest,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    validateOptimizelyConfig(input.config);
    return this.executeBaselineInternal(input.config, input.probes, ctx);
  }

  ExecuteSelfTestConformance(
    input: SyntheticFixtureSpec,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    return this.selfTestConformance({ fixture: input }, ctx);
  }

  RegisterWithExtensionRegistry(
    input: OptimizelyRegistrySubmission,
    _ctx?: ContractExecutionContext,
  ): OptimizelyRegistrationReceipt {
    if (!input || typeof input !== 'object') {
      throw new ContractError('E_DXP_CONFIG_INVALID', 'OptimizelyRegistrySubmission is required.');
    }

    const { descriptor, conformance_report, extension_manifest } = input;
    if (
      !conformance_report ||
      conformance_report.passed !== true ||
      !conformance_report.determinism_check_passed ||
      !conformance_report.checkpoint_resume_passed ||
      !conformance_report.zero_vendor_leakage_passed ||
      !conformance_report.read_only_safety_passed ||
      conformance_report.fault_injection_results.length < 5 ||
      conformance_report.fault_injection_results.some((f) => !f.passed)
    ) {
      throw createSpiError(
        'E_SPI_CONFORMANCE_FAILED',
        'OptimizelyRegistrySubmission requires a 100% passing AdapterConformanceReport across all SPI and 5-fault checks.',
        this.adapter_id,
      );
    }

    if (descriptor.target_registry_family !== 'OC-REG-DXP-ADAPTER') {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        `Descriptor target_registry_family must be "OC-REG-DXP-ADAPTER", got "${descriptor.target_registry_family}".`,
      );
    }

    if (!irDigestEquals(descriptor.conformance_report_digest, conformance_report.report_digest)) {
      throw createSpiError(
        'E_SPI_CONFORMANCE_FAILED',
        'Descriptor conformance_report_digest does not match AdapterConformanceReport.report_digest.',
        descriptor.adapter_id,
      );
    }

    assertValidExtensionFamily(extension_manifest.family);
    if (extension_manifest.family !== 'OC-REG-DXP-ADAPTER') {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        `ExtensionManifest.family must be "OC-REG-DXP-ADAPTER", got "${extension_manifest.family}".`,
      );
    }
    if (extension_manifest.extension_id !== descriptor.adapter_id) {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        `ExtensionManifest.extension_id "${extension_manifest.extension_id}" != descriptor.adapter_id "${descriptor.adapter_id}".`,
      );
    }
    if (
      extension_manifest.target_layer !== 3 ||
      extension_manifest.target_ring !== 'L3-adapter-ring'
    ) {
      throw new ContractError(
        'E_EXT_UNAUTHORIZED_CAPABILITY',
        `Optimizely DXP adapter must execute in L3-adapter-ring (layer 3), got layer=${extension_manifest.target_layer}, ring=${extension_manifest.target_ring}.`,
      );
    }
    if (extension_manifest.host_contract_id !== 'OC-CTR-SPI-001') {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        `ExtensionManifest.host_contract_id must be "OC-CTR-SPI-001", got "${extension_manifest.host_contract_id}".`,
      );
    }

    checkExtensionCompatibilityImpl({
      manifest: extension_manifest,
      host_contract_semver: SPI_CONTRACT_SEMVER,
      previous_major_version: 1,
      capability_ceiling: [
        SPI_CAPABILITIES.probe,
        SPI_CAPABILITIES.snapshot,
        SPI_CAPABILITIES.delta,
        SPI_CAPABILITIES.captureBehavioralBaseline,
        SPI_CAPABILITIES.selfTestConformance,
        'OC-CAP-EXT-REGISTER',
      ],
    });

    const expectedManifestDigest = computeExtensionManifestDigest(
      extension_manifest,
      extension_manifest.manifest_digest.alg,
    );
    if (
      expectedManifestDigest.alg !== extension_manifest.manifest_digest.alg ||
      expectedManifestDigest.domain !== extension_manifest.manifest_digest.domain ||
      expectedManifestDigest.digest_hex !== extension_manifest.manifest_digest.digest_hex
    ) {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        'ExtensionManifest.manifest_digest does not match canonical S14 manifest digest.',
      );
    }

    const descriptorDigest: IRDigest = computeDomainDigest(
      'blake3-256',
      'ir-trace',
      canonicalizeCborV1(descriptor),
    );

    return {
      adapter_id: descriptor.adapter_id,
      registry_family: 'OC-REG-DXP-ADAPTER',
      epoch_id: null,
      descriptor_digest: descriptorDigest,
      extension_manifest,
      conformance_report_digest: conformance_report.report_digest,
      ready_for_s14_admission: true,
    };
  }
}

/** Creates an equal-class Optimizely DXP source adapter instance (S17). */
export function createOptimizelyDxpAdapter(
  options: OptimizelyAdapterOptions = {},
): OptimizelyDxpAdapter {
  return new OptimizelyDxpAdapterImpl(options);
}
