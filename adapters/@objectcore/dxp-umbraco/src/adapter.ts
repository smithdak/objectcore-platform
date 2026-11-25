import {
  SPI_CONTRACT_SEMVER,
  assertZeroVendorLeakage,
  createDXPAdapterContract,
  runAdapterConformanceSuite,
  validateCaptureBaselineInput,
  validateCheckpoint,
  validateConnectionSpec,
  validateScopeFilter,
} from '@objectcore/adapter-spi';
import {
  ComputeIRBundleHash,
  canonicalizeCborV1,
  computeDomainDigest,
  irDigestEquals,
  isValidHex64,
} from '@objectcore/canonical-ir';
import {
  assertValidExtensionFamily,
  checkExtensionCompatibilityImpl,
  computeExtensionManifestDigest,
  isL0Target,
  parseSemver,
} from '@objectcore/extension-registry';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type AdapterCapabilityManifest,
  type AdapterConformanceReport,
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
  type IRBundle,
  type ProbeInput,
  type SelfTestInput,
  type SnapshotChunkResult,
  type SnapshotInput,
  type SyntheticFixtureSpec,
  type TimestampUTC,
} from '@objectcore/ir-contracts';
import type {
  AdapterRegistrationInput,
  OcCtrDxp002Contract,
  UmbracoAdapterConfig,
  UmbracoBaselineRequest,
  UmbracoDeltaRequest,
  UmbracoExtractionMode,
  UmbracoRegistrationReceipt,
  UmbracoRegistrySubmission,
  UmbracoSnapshotRequest,
} from '@objectcore/protocol-contracts';
import {
  createUmbracoError,
  executeWithBoundedDegradation,
  validateUmbracoConfig,
} from './errors.js';
import { createDefaultUmbracoSourceSnapshot } from './fixtures.js';
import {
  buildUmbracoBehavioralTraceBundle,
  fidelityTierForMode,
  makeUmbracoNodeId,
  mapUmbracoDeltasToEvents,
  mapUmbracoSnapshotToIRBundle,
  sliceIRBundleIntoChunks,
} from './mapper.js';
import type { UmbracoAdapterOptions, UmbracoSourceSnapshot } from './types.js';

export const DEFAULT_UMBRACO_ADAPTER_ID = 'oc:dxp:umbraco' as const;
export const DEFAULT_UMBRACO_ADAPTER_SEMVER = '1.0.0' as const;

const ALLOWED_UMBRACO_ADAPTER_CAPABILITIES = new Set<string>([
  'OC-CAP-SPI-PROBE',
  'OC-CAP-SPI-SNAPSHOT',
  'OC-CAP-SPI-DELTA',
  'OC-CAP-SPI-BASELINE',
  'OC-CAP-SPI-SELFTEST',
  'OC-CAP-EXT-REGISTER',
]);

function resolveTimestamp(ctx?: ContractExecutionContext): TimestampUTC {
  const epochMs = ctx?.utcNowMs ?? (ctx?.txTime ? Date.parse(ctx.txTime) : 1767225600000);
  const safeEpoch = Number.isFinite(epochMs) ? epochMs : 1767225600000;
  const iso = ctx?.txTime ?? new Date(safeEpoch).toISOString();
  return { iso8601_utc: iso, epoch_ms: safeEpoch };
}

function parseSnapshotCursor(cursorToken: string): number {
  const match = /:chunk:(\d+):seq:(\d+)(?::|$)/.exec(cursorToken);
  if (!match) {
    throw createUmbracoError(
      'E_SPI_CHECKPOINT_INVALID',
      `Malformed Umbraco snapshot checkpoint cursor "${cursorToken}".`,
    );
  }
  return Number.parseInt(match[1]!, 10);
}

function buildEmptyClosedBundle(adapterId: string, mode: UmbracoExtractionMode, ts: TimestampUTC): IRBundle {
  const routeTableId = makeUmbracoNodeId('routes', 'empty');
  const partial: IRBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    adapter_id: adapterId,
    snapshot_epoch: ts,
    fidelity_tier: fidelityTierForMode(mode),
    schemas: [],
    entities: [],
    compositions: [],
    experience_policies: [],
    workflows: [],
    routes: { table_id: routeTableId, host_bindings: [], entries: [], unknown_fields: {} },
    assets: [],
    identity_policies: [],
    side_effects: [],
    provenance_index: {},
    dangling_refs: [],
    unknown_extensions: {},
  };
  return {
    ...partial,
    bundle_hash: ComputeIRBundleHash({ alg: 'blake3-256', bundle: partial }),
  };
}

function buildUmbracoManifest(
  conn: ConnectionSpec,
  adapterSemver: string,
  mode: UmbracoExtractionMode,
  webhooksEnabled: boolean,
): AdapterCapabilityManifest {
  return {
    adapter_id: conn.adapter_id,
    adapter_semver: adapterSemver,
    supported_ir_version: '1.0.0',
    supported_domains: [...IRDomainKind_VARIANTS],
    fidelity_tier: fidelityTierForMode(mode),
    supports_cdc: mode === 'MANAGEMENT_AND_DELIVERY_API' && webhooksEnabled,
    supports_bitemporal_history: true,
    supports_behavioral_probing: true,
    rate_limit_profile: {
      max_rps: conn.rate_limit_rps,
      burst: Math.max(1, Math.ceil(conn.rate_limit_rps * 2)),
      retry_backoff_strategy: 'exponential-jitter-bounded',
    },
    declared_degradation_modes: [
      {
        fault_kind: 'rate_limit_429',
        fallback_behavior: 'Jittered bounded backoff on Management/Delivery API 429; E_SPI_RATE_LIMITED on budget exhaustion.',
        preserves_partial_bundle: true,
      },
      {
        fault_kind: 'auth_expiry',
        fallback_behavior: 'Single OAuth2/API-key refresh attempt; E_SPI_AUTH_EXPIRED on persistent expiry.',
        preserves_partial_bundle: true,
      },
      {
        fault_kind: 'partial_chunk',
        fallback_behavior: 'Quarantine broken UDI references to dangling_refs with WARN severity while preserving partial IRBundle.',
        preserves_partial_bundle: true,
      },
      {
        fault_kind: 'unliftable_fragment',
        fallback_behavior: 'Isolate Razor/SurfaceController views into OpaqueFragment (source_dialect_hint="umbraco-razor-cshtml") and non_probing side effects.',
        preserves_partial_bundle: true,
      },
      {
        fault_kind: 'cdc_gap',
        fallback_behavior: 'Degrade gracefully from content webhooks to updateDate + key cursor polling_watermark.',
        preserves_partial_bundle: true,
      },
    ],
  };
}

/**
 * Equal-Class Layer-3 Umbraco CMS DXP Adapter (S16: OC-ADAPTER-UMBRACO)
 * implementing both OcCtrDxp002Contract and the zero-privilege 5-method OcCtrSpi001Contract.
 */
export class UmbracoDxpAdapter implements OcCtrDxp002Contract {
  private readonly defaultAdapterId: string;
  private readonly adapterSemver: string;
  private readonly defaultMode: UmbracoExtractionMode;
  private readonly defaultIncludeDrafts: boolean;
  private readonly defaultPreserveBlockGridAreas: boolean;
  private readonly baseSnapshot: UmbracoSourceSnapshot;
  private readonly options: UmbracoAdapterOptions;

  constructor(options: UmbracoAdapterOptions = {}) {
    this.options = options;
    this.defaultAdapterId = options.adapterId ?? DEFAULT_UMBRACO_ADAPTER_ID;
    this.adapterSemver = options.adapterSemver ?? DEFAULT_UMBRACO_ADAPTER_SEMVER;
    this.defaultMode = options.extractionMode ?? 'MANAGEMENT_AND_DELIVERY_API';
    this.defaultIncludeDrafts = options.includeUnpublishedDrafts ?? true;
    this.defaultPreserveBlockGridAreas = options.preserveBlockGridAreas ?? true;
    this.baseSnapshot = options.sourceSnapshot ?? createDefaultUmbracoSourceSnapshot();
  }

  getContractDescriptor(adapterId = this.defaultAdapterId): DXPAdapterContract {
    return createDXPAdapterContract(adapterId);
  }

  private configFromConnection(conn: ConnectionSpec): UmbracoAdapterConfig {
    const modeRaw = conn.extension_config['extraction_mode'];
    const mode: UmbracoExtractionMode =
      modeRaw === 'MANAGEMENT_AND_DELIVERY_API' ||
      modeRaw === 'USYNC_EXPORT_SNAPSHOT' ||
      modeRaw === 'READONLY_SQL_REPLICA'
        ? modeRaw
        : this.defaultMode;
    const includeDrafts =
      conn.extension_config['include_unpublished_drafts'] !== undefined
        ? conn.extension_config['include_unpublished_drafts'] === 'true'
        : this.defaultIncludeDrafts;
    const preserveAreas =
      conn.extension_config['preserve_block_grid_areas'] !== undefined
        ? conn.extension_config['preserve_block_grid_areas'] === 'true'
        : this.defaultPreserveBlockGridAreas;

    return {
      connection: conn,
      extraction_mode: mode,
      include_unpublished_drafts: includeDrafts,
      preserve_block_grid_areas: preserveAreas,
    };
  }

  private async loadSnapshot(config: UmbracoAdapterConfig): Promise<UmbracoSourceSnapshot> {
    if (!this.options.transport) {
      return this.baseSnapshot;
    }
    return executeWithBoundedDegradation(
      () => this.options.transport!.fetchSnapshot(config.connection, config.extraction_mode),
      {
        maxRateLimitRetries: this.options.maxRateLimitRetries ?? 2,
        refreshAuth: this.options.transport.refreshAuth
          ? () => this.options.transport!.refreshAuth!(config.connection)
          : undefined,
      },
    );
  }

  // =========================================================================
  // Zero-Privilege 5-Method SPI Contract (OC-CTR-SPI-001)
  // =========================================================================

  async probe(input: ProbeInput): Promise<AdapterCapabilityManifest> {
    const config = this.configFromConnection(input.conn);
    return this.ExecuteProbe(config);
  }

  async snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): Promise<SnapshotChunkResult> {
    const config = this.configFromConnection(input.conn);
    return this.ExecuteSnapshot(
      {
        config,
        scope: input.scope,
        checkpoint: input.checkpoint,
      },
      ctx,
    );
  }

  async delta(input: DeltaInput, ctx?: ContractExecutionContext): Promise<DeltaBatchResult> {
    const config = this.configFromConnection(input.conn);
    return this.ExecuteDelta(
      {
        config,
        since: input.since,
        max_events: input.max_events,
      },
      ctx,
    );
  }

  async captureBehavioralBaseline(
    input: CaptureBaselineInput,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    const config = this.configFromConnection(input.conn);
    return this.ExecuteBehavioralBaseline(
      {
        config,
        probes: input.probes,
      },
      ctx,
    );
  }

  async selfTestConformance(
    input: SelfTestInput,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    return this.ExecuteSelfTestConformance(input.fixture, ctx);
  }

  // =========================================================================
  // OC-CTR-DXP-002 Equal-Class Umbraco CMS Adapter Contract
  // =========================================================================

  GetAdapterRegistrationDescriptor(
    input: AdapterRegistrationInput,
  ): DXPAdapterRegistrationDescriptor {
    if (!input || !input.conformance_report) {
      throw createUmbracoError(
        'E_SPI_CONFORMANCE_FAILED',
        'AdapterRegistrationInput requires a valid AdapterConformanceReport.',
      );
    }
    parseSemver(input.adapter_semver);
    const report = input.conformance_report;
    if (
      report.passed !== true ||
      report.determinism_check_passed !== true ||
      report.checkpoint_resume_passed !== true ||
      report.zero_vendor_leakage_passed !== true ||
      report.read_only_safety_passed !== true
    ) {
      throw createUmbracoError(
        'E_SPI_CONFORMANCE_FAILED',
        `Cannot issue registration descriptor: conformance report "${report.report_id}" did not pass all SPI checks.`,
      );
    }
    if (!report.report_digest || !isValidHex64(report.report_digest.digest_hex)) {
      throw createUmbracoError(
        'E_SPI_CONFORMANCE_FAILED',
        'AdapterConformanceReport.report_digest must contain a valid 64-char hex digest.',
      );
    }

    const adapterId = report.adapter_id || this.defaultAdapterId;
    const dummyConn: ConnectionSpec = {
      connection_id: `reg-${adapterId}`,
      adapter_id: adapterId,
      base_endpoint: 'https://umbraco.example.com',
      auth_secret_ref: 'vault://objectcore/umbraco-readonly',
      environment_kind: 'prod_readonly',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };
    const manifest = buildUmbracoManifest(
      dummyConn,
      input.adapter_semver,
      this.defaultMode,
      this.baseSnapshot.webhooks_enabled,
    );

    return {
      target_registry_family: 'OC-REG-DXP-ADAPTER',
      adapter_id: adapterId,
      adapter_semver: input.adapter_semver,
      spi_contract_semver: SPI_CONTRACT_SEMVER,
      capability_manifest: manifest,
      conformance_report_digest: report.report_digest,
    };
  }

  async ExecuteProbe(input: UmbracoAdapterConfig): Promise<AdapterCapabilityManifest> {
    validateUmbracoConfig(input);
    let sourceWebhooks = this.baseSnapshot.webhooks_enabled;
    if (this.options.transport?.probeCapabilities) {
      const probed = await executeWithBoundedDegradation(
        () => this.options.transport!.probeCapabilities!(input.connection, input.extraction_mode),
        {
          maxRateLimitRetries: this.options.maxRateLimitRetries ?? 2,
          refreshAuth: this.options.transport.refreshAuth
            ? () => this.options.transport!.refreshAuth!(input.connection)
            : undefined,
        },
      );
      sourceWebhooks = probed.webhooksEnabled;
    }

    const manifest = buildUmbracoManifest(
      input.connection,
      this.adapterSemver,
      input.extraction_mode,
      sourceWebhooks,
    );
    const emptyBundle = buildEmptyClosedBundle(
      input.connection.adapter_id,
      input.extraction_mode,
      resolveTimestamp(),
    );
    assertZeroVendorLeakage({ bundle: emptyBundle, trace_bundle: null, manifest }, input.connection.adapter_id);
    return manifest;
  }

  async ExecuteSnapshot(
    input: UmbracoSnapshotRequest,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult> {
    validateUmbracoConfig(input.config);
    validateScopeFilter(input.scope, input.config.connection.adapter_id);
    if (input.checkpoint !== null) {
      validateCheckpoint(input.checkpoint, input.config.connection.adapter_id);
    }

    const ts = resolveTimestamp(ctx);
    const source = await this.loadSnapshot(input.config);
    const mapped = mapUmbracoSnapshotToIRBundle(source, input.config, ts, input.scope);
    const chunks = sliceIRBundleIntoChunks(mapped.full_bundle, input.scope.max_items_per_chunk);

    let targetIndex = 0;
    let nextSeq = 1;
    if (input.checkpoint !== null) {
      const prevChunkIndex = parseSnapshotCursor(input.checkpoint.cursor_token);
      targetIndex = prevChunkIndex + 1;
      nextSeq = input.checkpoint.sequence_num + 1;
    }

    const adapterId = input.config.connection.adapter_id;
    const partialBundle =
      targetIndex < chunks.length
        ? chunks[targetIndex]!
        : buildEmptyClosedBundle(adapterId, input.config.extraction_mode, ts);

    const isFinal = targetIndex >= chunks.length - 1;
    const hasMore = targetIndex < chunks.length - 1;

    const watermarkMs = Math.max(
      ts.epoch_ms,
      input.checkpoint?.source_watermark.epoch_ms ?? ts.epoch_ms,
    );
    const watermark: TimestampUTC = {
      iso8601_utc: new Date(watermarkMs).toISOString(),
      epoch_ms: watermarkMs,
    };

    const checkpoint: Checkpoint = {
      adapter_id: adapterId,
      cursor_token: `umbraco:${adapterId}:chunk:${targetIndex}:seq:${nextSeq}:mode:${input.config.extraction_mode}`,
      sequence_num: nextSeq,
      partition_key: input.scope.site_keys[0] ?? 'default',
      source_watermark: watermark,
      state_digest: partialBundle.bundle_hash,
    };

    const manifest = buildUmbracoManifest(
      input.config.connection,
      this.adapterSemver,
      input.config.extraction_mode,
      source.webhooks_enabled,
    );
    assertZeroVendorLeakage({ bundle: partialBundle, trace_bundle: null, manifest }, adapterId);

    return {
      chunk: {
        chunk_index: targetIndex,
        is_final: isFinal,
        partial_bundle: partialBundle,
        checkpoint,
        warnings: targetIndex === 0 ? mapped.warnings : [],
      },
      next_checkpoint: checkpoint,
      has_more: hasMore,
    };
  }

  async ExecuteDelta(
    input: UmbracoDeltaRequest,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult> {
    validateUmbracoConfig(input.config);
    const adapterId = input.config.connection.adapter_id;
    validateCheckpoint(input.since, adapterId);

    if (!Number.isInteger(input.max_events) || input.max_events < 0) {
      throw createUmbracoError('E_DXP_CONFIG_INVALID', 'ExecuteDelta max_events must be a non-negative integer.');
    }

    const ts = resolveTimestamp(ctx);
    let deltaRecords = this.baseSnapshot.pending_deltas;
    let webhooksAvailable = this.baseSnapshot.webhooks_enabled;

    if (this.options.transport?.fetchDeltas) {
      const fetched = await executeWithBoundedDegradation(
        () =>
          this.options.transport!.fetchDeltas!(
            input.config.connection,
            input.config.extraction_mode,
            input.since.cursor_token,
            input.max_events,
          ),
        {
          maxRateLimitRetries: this.options.maxRateLimitRetries ?? 2,
          refreshAuth: this.options.transport.refreshAuth
            ? () => this.options.transport!.refreshAuth!(input.config.connection)
            : undefined,
        },
      );
      deltaRecords = fetched.records;
      webhooksAvailable = fetched.webhooksAvailable;
    }

    const cdcMode =
      input.config.extraction_mode === 'MANAGEMENT_AND_DELIVERY_API' &&
      webhooksAvailable &&
      this.options.injectedFault !== 'cdc_gap'
        ? ('native_cdc' as const)
        : ('polling_watermark' as const);

    const sliced = input.max_events === 0 ? [] : deltaRecords.slice(0, input.max_events);
    const events = mapUmbracoDeltasToEvents(
      sliced,
      input.since.sequence_num,
      adapterId,
      fidelityTierForMode(input.config.extraction_mode),
      ts,
    );

    const lastEvent = events[events.length - 1];
    const latestSeq = lastEvent ? lastEvent.sequence_num : input.since.sequence_num;
    const latestCursor = lastEvent
      ? lastEvent.checkpoint_cursor
      : `${input.since.cursor_token}:polled:${latestSeq}`;
    const latestWatermarkMs = Math.max(
      input.since.source_watermark.epoch_ms,
      lastEvent ? lastEvent.occurred_at.epoch_ms : ts.epoch_ms,
    );
    const latestWatermark: TimestampUTC = {
      iso8601_utc: new Date(latestWatermarkMs).toISOString(),
      epoch_ms: latestWatermarkMs,
    };
    const latestDigest = lastEvent
      ? lastEvent.checkpoint_digest
      : computeDomainDigest('blake3-256', 'ir-blob', canonicalizeCborV1({ cursor: latestCursor, seq: latestSeq }));

    return {
      events,
      latest_checkpoint: {
        adapter_id: adapterId,
        cursor_token: latestCursor,
        sequence_num: latestSeq,
        partition_key: input.since.partition_key,
        source_watermark: latestWatermark,
        state_digest: latestDigest,
      },
      cdc_mode_used: cdcMode,
    };
  }

  async ExecuteBehavioralBaseline(
    input: UmbracoBaselineRequest,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    validateUmbracoConfig(input.config);
    validateCaptureBaselineInput({ conn: input.config.connection, probes: input.probes });

    const ts = resolveTimestamp(ctx);
    const source = await this.loadSnapshot(input.config);

    let routeOverrides: Map<string, { status: number; html: string; headers?: Record<string, string> }> | undefined;
    if (this.options.transport?.probeRoute) {
      routeOverrides = new Map();
      const routes =
        input.probes.routes.length > 0
          ? input.probes.routes
          : [{ path: '/home', query: '', locales: ['en-US'] }];
      const personas =
        input.probes.persona_profiles.length > 0
          ? input.probes.persona_profiles
          : [{ persona_id: 'anonymous', headers: {}, geo_country: null }];

      for (const route of routes) {
        const normalizedPath = route.path.startsWith('/') ? route.path : `/${route.path}`;
        for (const locale of route.locales.length > 0 ? route.locales : ['en-US']) {
          for (const persona of personas) {
            const res = await executeWithBoundedDegradation(
              () =>
                this.options.transport!.probeRoute!(input.config.connection, normalizedPath, locale, {
                  ...input.config.connection.probe_dry_run_headers,
                  ...persona.headers,
                }),
              {
                maxRateLimitRetries: this.options.maxRateLimitRetries ?? 2,
                refreshAuth: this.options.transport.refreshAuth
                  ? () => this.options.transport!.refreshAuth!(input.config.connection)
                  : undefined,
              },
            );
            routeOverrides.set(`${normalizedPath}:${locale}:${persona.persona_id}`, res);
          }
        }
      }
    }

    const traceBundle = buildUmbracoBehavioralTraceBundle(
      { conn: input.config.connection, probes: input.probes },
      source,
      ts,
      routeOverrides,
    );

    const manifest = buildUmbracoManifest(
      input.config.connection,
      this.adapterSemver,
      input.config.extraction_mode,
      source.webhooks_enabled,
    );
    const emptyBundle = buildEmptyClosedBundle(
      input.config.connection.adapter_id,
      input.config.extraction_mode,
      ts,
    );
    assertZeroVendorLeakage(
      { bundle: emptyBundle, trace_bundle: traceBundle, manifest },
      input.config.connection.adapter_id,
    );

    return traceBundle;
  }

  async ExecuteSelfTestConformance(
    input: SyntheticFixtureSpec,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    const conn: ConnectionSpec = {
      connection_id: `umbraco-selftest-${input.fixture_id}`,
      adapter_id: this.defaultAdapterId,
      base_endpoint: 'https://umbraco-sandbox.example.com',
      auth_secret_ref: 'vault://objectcore/umbraco-selftest-readonly',
      environment_kind: 'sandbox_export',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {
        extraction_mode: this.defaultMode,
        include_unpublished_drafts: String(this.defaultIncludeDrafts),
        preserve_block_grid_areas: String(this.defaultPreserveBlockGridAreas),
      },
    };

    const faultSimulators: Partial<Record<FaultInjectionKind, () => Promise<FaultTestOutcome>>> = {
      rate_limit_429: async () => {
        let attempts = 0;
        try {
          await executeWithBoundedDegradation(
            () => {
              attempts++;
              throw createUmbracoError('E_SPI_RATE_LIMITED', '429 Too Many Requests');
            },
            { maxRateLimitRetries: 1 },
          );
          return { fault_kind: 'rate_limit_429', passed: false, observed_error_code: null, notes: 'Expected rate limit error.' };
        } catch (err) {
          const code = err instanceof Error && 'code' in err ? String((err as { code: unknown }).code) : 'E_SPI_RATE_LIMITED';
          return {
            fault_kind: 'rate_limit_429',
            passed: code === 'E_SPI_RATE_LIMITED' && attempts === 2,
            observed_error_code: code,
            notes: `Bounded backoff retried once before failing with ${code}.`,
          };
        }
      },
      auth_expiry: async () => {
        let refreshes = 0;
        try {
          await executeWithBoundedDegradation(
            () => {
              throw createUmbracoError('E_SPI_AUTH_EXPIRED', '401 Token Expired');
            },
            {
              maxRateLimitRetries: 1,
              refreshAuth: () => {
                refreshes++;
                return false;
              },
            },
          );
          return { fault_kind: 'auth_expiry', passed: false, observed_error_code: null, notes: 'Expected auth expiry.' };
        } catch (err) {
          const code = err instanceof Error && 'code' in err ? String((err as { code: unknown }).code) : 'E_SPI_AUTH_EXPIRED';
          return {
            fault_kind: 'auth_expiry',
            passed: code === 'E_SPI_AUTH_EXPIRED' && refreshes === 1,
            observed_error_code: code,
            notes: `Single OAuth2/API-key refresh attempted (${refreshes}) before emitting ${code}.`,
          };
        }
      },
      partial_chunk: async () => {
        const snapWithBrokenMedia: UmbracoSourceSnapshot = {
          ...this.baseSnapshot,
          content_nodes: this.baseSnapshot.content_nodes.map((n, i) =>
            i === 0
              ? {
                  ...n,
                  media_refs: [
                    ...n.media_refs,
                    { field_alias: 'missingMedia', media_udi: 'umb://media/00000000000000000000000000000099', crop_preset: null },
                  ],
                }
              : n,
          ),
        };
        const mapped = mapUmbracoSnapshotToIRBundle(
          snapWithBrokenMedia,
          this.configFromConnection(conn),
          resolveTimestamp(ctx),
        );
        const passed =
          mapped.full_bundle.dangling_refs.length > 0 &&
          mapped.full_bundle.entities.length > 0;
        return {
          fault_kind: 'partial_chunk',
          passed,
          observed_error_code: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
          notes: `Quarantined ${mapped.full_bundle.dangling_refs.length} broken UDI ref(s) while preserving partial bundle.`,
        };
      },
      unliftable_fragment: async () => {
        const snapRes = await this.snapshot(
          {
            conn,
            scope: {
              site_keys: ['default'],
              path_prefixes: ['/'],
              locales: ['en-US'],
              include_domains: [...IRDomainKind_VARIANTS],
              modified_after: null,
              max_items_per_chunk: 500,
            },
            checkpoint: null,
          },
          ctx,
        );
        const hasOpaqueNode = snapRes.chunk.partial_bundle.compositions.some((tree) =>
          Object.values(tree.root_slots)
            .flat()
            .some(
              (node) =>
                (node.purity === 'hybrid' || node.purity === 'opaque_imperative') &&
                node.residual_template_ast_or_markup?.source_dialect_hint === 'umbraco-razor-cshtml',
            ),
        );
        const hasNonProbingEffect = snapRes.chunk.partial_bundle.side_effects.some(
          (se) => se.quarantined_opaque !== null && se.idempotency_hint === 'non_probing',
        );
        return {
          fault_kind: 'unliftable_fragment',
          passed: hasOpaqueNode && hasNonProbingEffect,
          observed_error_code: null,
          notes: 'Isolated Razor/SurfaceController views into OpaqueFragment and non_probing side effects.',
        };
      },
      cdc_gap: async () => {
        const degradedAdapter = new UmbracoDxpAdapter({
          ...this.options,
          adapterId: this.defaultAdapterId,
          injectedFault: 'cdc_gap',
        });
        const snapRes = await degradedAdapter.snapshot(
          {
            conn,
            scope: {
              site_keys: ['default'],
              path_prefixes: ['/'],
              locales: ['en-US'],
              include_domains: [...IRDomainKind_VARIANTS],
              modified_after: null,
              max_items_per_chunk: 500,
            },
            checkpoint: null,
          },
          ctx,
        );
        const deltaRes = await degradedAdapter.delta(
          { conn, since: snapRes.next_checkpoint, max_events: 10 },
          ctx,
        );
        return {
          fault_kind: 'cdc_gap',
          passed: deltaRes.cdc_mode_used === 'polling_watermark',
          observed_error_code: deltaRes.cdc_mode_used === 'polling_watermark' ? 'E_SPI_CDC_UNAVAILABLE' : null,
          notes: `Degraded cleanly to ${deltaRes.cdc_mode_used} via updateDate + key watermark polling.`,
        };
      },
    };

    const effectiveSimulators =
      FaultInjectionKind_VARIANTS.every((f) => input.inject_faults.includes(f))
        ? faultSimulators
        : undefined;

    return runAdapterConformanceSuite(this, {
      conn,
      fixture: input,
      faultSimulators: effectiveSimulators,
      ctx: ctx ?? { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });
  }

  RegisterWithExtensionRegistry(
    input: UmbracoRegistrySubmission,
  ): UmbracoRegistrationReceipt {
    if (!input || !input.descriptor || !input.conformance_report || !input.extension_manifest) {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        'UmbracoRegistrySubmission must provide descriptor, conformance_report, and extension_manifest.',
      );
    }

    const { descriptor, conformance_report: report, extension_manifest: manifest } = input;

    if (
      report.passed !== true ||
      report.determinism_check_passed !== true ||
      report.checkpoint_resume_passed !== true ||
      report.zero_vendor_leakage_passed !== true ||
      report.read_only_safety_passed !== true
    ) {
      throw createUmbracoError(
        'E_SPI_CONFORMANCE_FAILED',
        `Cannot register Umbraco adapter: conformance report "${report.report_id}" failed.`,
      );
    }

    if (descriptor.target_registry_family !== 'OC-REG-DXP-ADAPTER') {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        `Descriptor target_registry_family must be "OC-REG-DXP-ADAPTER", got "${descriptor.target_registry_family}".`,
      );
    }

    if (descriptor.adapter_id !== report.adapter_id) {
      throw createUmbracoError(
        'E_SPI_CONFORMANCE_FAILED',
        `Descriptor adapter_id "${descriptor.adapter_id}" does not match conformance report "${report.adapter_id}".`,
      );
    }

    if (!irDigestEquals(descriptor.conformance_report_digest, report.report_digest)) {
      throw createUmbracoError(
        'E_SPI_CONFORMANCE_FAILED',
        'Descriptor conformance_report_digest does not match conformance_report.report_digest.',
      );
    }

    const emptyBundle = buildEmptyClosedBundle(
      descriptor.adapter_id,
      this.defaultMode,
      resolveTimestamp(),
    );
    assertZeroVendorLeakage(
      { bundle: emptyBundle, trace_bundle: null, manifest: descriptor.capability_manifest },
      descriptor.adapter_id,
    );

    assertValidExtensionFamily(manifest.family);
    if (manifest.family !== 'OC-REG-DXP-ADAPTER') {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        `ExtensionManifest.family must be "OC-REG-DXP-ADAPTER", got "${manifest.family}".`,
      );
    }

    if (isL0Target(manifest.target_layer, manifest.target_ring)) {
      throw createUmbracoError(
        'E_EXT_UNAUTHORIZED_CAPABILITY',
        'L3 Umbraco adapter cannot target immutable L0 TCB.',
      );
    }

    if (manifest.target_layer !== 3 || manifest.target_ring !== 'L3-adapter-ring') {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        `Umbraco adapter ExtensionManifest must target layer 3 / "L3-adapter-ring", got layer ${manifest.target_layer} / "${manifest.target_ring}".`,
      );
    }

    for (const cap of manifest.declared_capabilities) {
      if (!ALLOWED_UMBRACO_ADAPTER_CAPABILITIES.has(cap)) {
        throw createUmbracoError(
          'E_EXT_UNAUTHORIZED_CAPABILITY',
          `Capability "${cap}" exceeds Layer-3 zero-privilege Umbraco DXP adapter ceiling.`,
        );
      }
    }

    const compat = checkExtensionCompatibilityImpl({
      manifest,
      host_contract_semver: SPI_CONTRACT_SEMVER,
      previous_major_version: 1,
      capability_ceiling: [...ALLOWED_UMBRACO_ADAPTER_CAPABILITIES],
    });
    if (!compat.compatible) {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        `ExtensionManifest failed S14 compatibility meet: ${compat.reason_code ?? 'incompatible'}.`,
      );
    }

    if (manifest.semver !== descriptor.adapter_semver) {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        `ExtensionManifest semver "${manifest.semver}" != descriptor semver "${descriptor.adapter_semver}".`,
      );
    }

    const expectedManifestDigest = computeExtensionManifestDigest(
      manifest,
      manifest.manifest_digest.alg,
    );
    if (
      manifest.manifest_digest.domain !== expectedManifestDigest.domain ||
      manifest.manifest_digest.digest_hex !== expectedManifestDigest.digest_hex
    ) {
      throw createUmbracoError(
        'E_DXP_CONFIG_INVALID',
        'ExtensionManifest.manifest_digest does not match canonical manifest digest.',
      );
    }

    const descriptorDigest = computeDomainDigest(
      'blake3-256',
      'ir-trace',
      canonicalizeCborV1(descriptor),
    );

    return {
      adapter_id: descriptor.adapter_id,
      registry_family: 'OC-REG-DXP-ADAPTER',
      epoch_id: null,
      descriptor_digest: descriptorDigest,
      extension_manifest: manifest,
      conformance_report_digest: report.report_digest,
      ready_for_s14_admission: true,
    };
  }
}

/**
 * Factory creating an equal-class Layer-3 Umbraco CMS DXP adapter implementing
 * both OcCtrDxp002Contract and the zero-privilege 5-method OcCtrSpi001Contract.
 */
export function createUmbracoDxpAdapter(options: UmbracoAdapterOptions = {}): UmbracoDxpAdapter {
  return new UmbracoDxpAdapter(options);
}
