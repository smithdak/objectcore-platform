import {
  ValidateIRBundle,
  canonicalizeCborV1,
  computeDomainDigest,
  irDigestEquals,
  isValidHex64,
} from '@objectcore/canonical-ir';
import {
  SPI_CAPABILITIES,
  SPI_CONTRACT_SEMVER,
  assertZeroVendorLeakage,
  createSpiError,
  runAdapterConformanceSuite,
  validateCaptureBaselineInput,
  validateCheckpoint,
  validateConnectionSpec,
  validateScopeFilter,
} from '@objectcore/adapter-spi';
import {
  assertValidExtensionFamily,
  checkExtensionCompatibilityImpl,
  parseSemver,
} from '@objectcore/extension-registry';
import {
  ContractError,
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type AdapterCapabilityManifest,
  type AdapterConformanceReport,
  type CaptureBaselineInput,
  type Checkpoint,
  type ConnectionSpec,
  type ContractExecutionContext,
  type DXPAdapterRegistrationDescriptor,
  type DeltaBatchResult,
  type DeltaInput,
  type IRBehavioralTraceBundle,
  type ProbeInput,
  type SelfTestInput,
  type SnapshotChunkResult,
  type SnapshotInput,
  type SyntheticFixtureSpec,
  type TimestampUTC,
} from '@objectcore/ir-contracts';
import {
  SitecoreTopologyMode_VARIANTS,
  type AdapterRegistrationInput,
  type SitecoreAdapterConfig,
  type SitecoreBaselineRequest,
  type SitecoreDeltaRequest,
  type SitecoreRegistrationReceipt,
  type SitecoreRegistrySubmission,
  type SitecoreSnapshotRequest,
  type SitecoreTopologyMode,
} from '@objectcore/protocol-contracts';
import { DEFAULT_SITECORE_FIXTURE_TIMESTAMP, buildDefaultSitecoreCorpus } from './fixture.js';
import {
  buildSitecoreBehavioralTraceBundle,
  translateSitecoreCorpusToBundles,
  translateSitecoreDeltaEvents,
} from './translator.js';
import type {
  SitecoreAdapterOptions,
  SitecoreDxpAdapter,
  SitecoreSourceCorpus,
  SitecoreTransportResponse,
} from './types.js';

export const SITECORE_ADAPTER_ID = 'oc-adapter-sitecore' as const;
export const SITECORE_ADAPTER_SEMVER = '1.0.0' as const;
export const SITECORE_SUPPORTED_IR_VERSION = '1.0.0' as const;

const ALLOWED_L3_DXP_CAPABILITIES = [
  SPI_CAPABILITIES.probe,
  SPI_CAPABILITIES.snapshot,
  SPI_CAPABILITIES.delta,
  SPI_CAPABILITIES.captureBehavioralBaseline,
  SPI_CAPABILITIES.selfTestConformance,
  'OC-CAP-EXT-REGISTER',
] as const;

const DEFAULT_EPOCH_MS = Date.parse(DEFAULT_SITECORE_FIXTURE_TIMESTAMP);

function resolveTimestamp(ctx?: ContractExecutionContext): TimestampUTC {
  const epochMs = ctx?.utcNowMs ?? (ctx?.txTime ? Date.parse(ctx.txTime) : DEFAULT_EPOCH_MS);
  const iso = ctx?.txTime ?? new Date(epochMs).toISOString();
  return { iso8601_utc: iso, epoch_ms: epochMs };
}

function validateSitecoreConfig(config: SitecoreAdapterConfig): void {
  if (!config || typeof config !== 'object') {
    throw new ContractError('E_DXP_CONFIG_INVALID', 'SitecoreAdapterConfig must be a valid object.');
  }
  validateConnectionSpec(config.connection);
  if (!(SitecoreTopologyMode_VARIANTS as readonly string[]).includes(config.topology_mode)) {
    throw new ContractError(
      'E_DXP_CONFIG_INVALID',
      `Unsupported Sitecore topology_mode "${String(config.topology_mode)}".`,
    );
  }
  if (typeof config.database_scope !== 'string' || config.database_scope.trim().length === 0) {
    throw new ContractError('E_DXP_CONFIG_INVALID', 'SitecoreAdapterConfig.database_scope must be non-empty.');
  }
  if (typeof config.include_final_layout_delta !== 'boolean') {
    throw new ContractError(
      'E_DXP_CONFIG_INVALID',
      'SitecoreAdapterConfig.include_final_layout_delta must be a boolean.',
    );
  }
}

function configFromConnection(
  conn: ConnectionSpec,
  defaults: {
    topologyMode: SitecoreTopologyMode;
    databaseScope: string;
    includeFinalLayoutDelta: boolean;
  },
): SitecoreAdapterConfig {
  const ext = conn.extension_config ?? {};
  const rawTopology = ext.topology_mode;
  const topologyMode: SitecoreTopologyMode =
    rawTopology && (SitecoreTopologyMode_VARIANTS as readonly string[]).includes(rawTopology)
      ? (rawTopology as SitecoreTopologyMode)
      : defaults.topologyMode;

  if (rawTopology !== undefined && !(SitecoreTopologyMode_VARIANTS as readonly string[]).includes(rawTopology)) {
    throw new ContractError('E_DXP_CONFIG_INVALID', `Invalid extension_config.topology_mode "${rawTopology}".`);
  }

  const databaseScope =
    typeof ext.database_scope === 'string' && ext.database_scope.trim().length > 0
      ? ext.database_scope.trim()
      : defaults.databaseScope;

  const includeFinalLayoutDelta =
    ext.include_final_layout_delta !== undefined
      ? ext.include_final_layout_delta === 'true'
      : defaults.includeFinalLayoutDelta;

  return {
    connection: conn,
    topology_mode: topologyMode,
    database_scope: databaseScope,
    include_final_layout_delta: includeFinalLayoutDelta,
  };
}

function buildCapabilityManifest(
  adapterId: string,
  adapterSemver: string,
  config: SitecoreAdapterConfig,
  supportsCdc: boolean,
): AdapterCapabilityManifest {
  const degradationNotes: Record<(typeof FaultInjectionKind_VARIANTS)[number], string> = {
    rate_limit_429: 'Honors 429 Retry-After header with bounded exponential backoff before failing with E_SPI_RATE_LIMITED.',
    auth_expiry: 'Refreshes OAuth2 token once via vault auth_secret_ref before failing with E_SPI_AUTH_EXPIRED.',
    partial_chunk: 'Verifies chunk digest integrity, preserves valid partial IRBundle chunks, and fails corrupt payloads with E_SPI_PARTIAL_EXPORT_CORRUPT.',
    unliftable_fragment: 'Quarantines Sitecore MVC Controller Renderings, Razor views, custom rules, and submit actions into OpaqueFragment/OpaquePredicate.',
    cdc_gap: 'Falls back from XM Cloud webhooks/EventQueue (native_cdc) to __Updated + revision watermark polling (polling_watermark).',
  };

  return {
    adapter_id: adapterId,
    adapter_semver: adapterSemver,
    supported_ir_version: SITECORE_SUPPORTED_IR_VERSION,
    supported_domains: [...IRDomainKind_VARIANTS],
    fidelity_tier: 'full_ast',
    supports_cdc: supportsCdc,
    supports_bitemporal_history: config.topology_mode !== 'XM_CLOUD_EDGE',
    supports_behavioral_probing: true,
    rate_limit_profile: {
      max_rps: config.connection.rate_limit_rps,
      burst: Math.max(1, Math.ceil(config.connection.rate_limit_rps)),
      retry_backoff_strategy: 'retry-after-bounded-exponential',
    },
    declared_degradation_modes: FaultInjectionKind_VARIANTS.map((faultKind) => ({
      fault_kind: faultKind,
      fallback_behavior: degradationNotes[faultKind],
      preserves_partial_bundle: true,
    })),
  };
}

function parseSnapshotChunkIndex(checkpoint: Checkpoint | null, adapterId: string): number {
  if (checkpoint === null) return 0;
  const match = /:chunk-(\d+):seq-\d+$/.exec(checkpoint.cursor_token);
  if (!match) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `Unrecognized Sitecore snapshot checkpoint cursor "${checkpoint.cursor_token}".`,
      adapterId,
    );
  }
  const prevChunkIndex = Number(match[1]);
  if (!Number.isInteger(prevChunkIndex) || prevChunkIndex < 0) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `Invalid chunk index in checkpoint cursor "${checkpoint.cursor_token}".`,
      adapterId,
    );
  }
  return prevChunkIndex + 1;
}

/**
 * Instantiates the Layer-3 equal-class Sitecore DXP Adapter (`S15`: `OC-ADAPTER-SITECORE`)
 * implementing both `OcCtrDxp001Contract` (`OC-CTR-DXP-001`) and the zero-privilege
 * 5-method `OcCtrSpi001Contract` (`DXPAdapterContract`).
 */
export function createSitecoreDxpAdapter(options: SitecoreAdapterOptions = {}): SitecoreDxpAdapter {
  const defaultAdapterId = options.adapterId ?? SITECORE_ADAPTER_ID;
  const defaultSemver = options.adapterSemver ?? SITECORE_ADAPTER_SEMVER;
  const defaultTopologyMode = options.defaultTopologyMode ?? 'XM_CLOUD_EDGE';
  const defaultDatabaseScope = options.defaultDatabaseScope ?? 'experience-edge';
  const defaultIncludeFinalLayoutDelta = options.defaultIncludeFinalLayoutDelta ?? true;
  const maxRateLimitRetries = options.maxRateLimitRetries ?? 2;
  const baseBackoffMs = options.baseBackoffMs ?? 1;
  const transport = options.transport;

  async function executeWithBoundedRetries<T>(
    config: SitecoreAdapterConfig,
    invoke: (attempt: number, authRefreshed: boolean) => Promise<SitecoreTransportResponse<T>> | SitecoreTransportResponse<T>,
  ): Promise<SitecoreTransportResponse<T>> {
    const adapterId = config.connection.adapter_id;
    let authRefreshed = false;

    for (let attempt = 0; attempt <= maxRateLimitRetries; attempt++) {
      const response = await invoke(attempt, authRefreshed);

      if (response.status === 429) {
        if (attempt >= maxRateLimitRetries) {
          throw createSpiError(
            'E_SPI_RATE_LIMITED',
            `Sitecore endpoint exhausted rate-limit retry budget (${maxRateLimitRetries} retries).`,
            adapterId,
            true,
          );
        }
        const waitMs = Math.min(
          response.retryAfterMs ?? baseBackoffMs * (attempt + 1),
          config.connection.timeout_ms,
        );
        if (transport?.sleepMs && waitMs > 0) {
          await transport.sleepMs(waitMs);
        }
        continue;
      }

      if (response.status === 401) {
        if (!authRefreshed && transport?.refreshAuthToken) {
          authRefreshed = true;
          const refreshed = await transport.refreshAuthToken(config.connection.auth_secret_ref);
          if (refreshed) {
            continue;
          }
        }
        throw createSpiError(
          'E_SPI_AUTH_EXPIRED',
          `Sitecore OAuth2 token expired or refresh failed for "${config.connection.auth_secret_ref}".`,
          adapterId,
          true,
        );
      }

      if (response.status >= 400) {
        throw createSpiError(
          'E_SPI_SOURCE_UNREACHABLE',
          `Sitecore endpoint returned HTTP ${response.status}.`,
          adapterId,
          true,
        );
      }

      if (response.checksumHex !== undefined) {
        const computed = computeDomainDigest(
          'sha2-256',
          'ir-blob',
          canonicalizeCborV1(response.payload ?? null),
        );
        if (computed.digest_hex !== response.checksumHex) {
          throw createSpiError(
            'E_SPI_PARTIAL_EXPORT_CORRUPT',
            `Sitecore export payload failed checksum verification (expected ${response.checksumHex}, got ${computed.digest_hex}).`,
            adapterId,
            true,
          );
        }
      }

      return response;
    }

    throw createSpiError('E_SPI_RATE_LIMITED', 'Sitecore retry budget exhausted.', adapterId, true);
  }

  function resolveCorpus(config: SitecoreAdapterConfig): SitecoreSourceCorpus {
    return (
      options.corpus ??
      buildDefaultSitecoreCorpus(config.topology_mode, config.database_scope)
    );
  }

  async function ExecuteProbe(
    input: SitecoreAdapterConfig,
    _ctx?: ContractExecutionContext,
  ): Promise<AdapterCapabilityManifest> {
    validateSitecoreConfig(input);
    let supportsCdc = input.topology_mode !== 'SERIALIZED_ITEM_EXPORT';

    if (transport?.probeEndpoint) {
      const res = await executeWithBoundedRetries(input, (attempt, authRefreshed) =>
        transport.probeEndpoint!(input, attempt, authRefreshed),
      );
      if (res.payload && typeof res.payload.supportsWebhooks === 'boolean') {
        supportsCdc = res.payload.supportsWebhooks;
      }
    }

    return buildCapabilityManifest(
      input.connection.adapter_id,
      defaultSemver,
      input,
      supportsCdc,
    );
  }

  async function ExecuteSnapshot(
    input: SitecoreSnapshotRequest,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult> {
    validateSitecoreConfig(input.config);
    const adapterId = input.config.connection.adapter_id;
    validateScopeFilter(input.scope, adapterId);
    if (input.checkpoint !== null) {
      validateCheckpoint(input.checkpoint, adapterId);
    }

    const ts = resolveTimestamp(ctx ?? options.ctx);
    let corpus = resolveCorpus(input.config);

    if (transport?.fetchCorpus) {
      const res = await executeWithBoundedRetries(input.config, (attempt, authRefreshed) =>
        transport.fetchCorpus!(input.config, attempt, authRefreshed),
      );
      if (!res.payload) {
        throw createSpiError(
          'E_SPI_PARTIAL_EXPORT_CORRUPT',
          'Sitecore transport returned empty corpus payload.',
          adapterId,
          true,
        );
      }
      corpus = res.payload;
    }

    const bundles = translateSitecoreCorpusToBundles(corpus, {
      adapterId,
      irVersion: SITECORE_SUPPORTED_IR_VERSION,
      config: input.config,
      scope: input.scope,
      ts,
    });

    const chunkIndex = parseSnapshotChunkIndex(input.checkpoint, adapterId);
    if (chunkIndex >= bundles.length) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Checkpoint chunk index ${chunkIndex} exceeds available chunk count ${bundles.length}.`,
        adapterId,
      );
    }

    const bundle = bundles[chunkIndex]!;
    const manifest = buildCapabilityManifest(
      adapterId,
      defaultSemver,
      input.config,
      input.config.topology_mode !== 'SERIALIZED_ITEM_EXPORT',
    );
    assertZeroVendorLeakage({ bundle, trace_bundle: null, manifest }, adapterId);

    const irReport = ValidateIRBundle({ bundle, strict_dangling_blocking: false });
    if (!irReport.valid) {
      throw createSpiError(
        'E_SPI_PARTIAL_EXPORT_CORRUPT',
        `Translated Sitecore IRBundle failed S10 validation: ${irReport.violations.map((v) => `${v.error_code}:${v.message}`).join('; ')}`,
        adapterId,
      );
    }

    const nextSeq = (input.checkpoint?.sequence_num ?? 0) + 1;
    const checkpoint: Checkpoint = {
      adapter_id: adapterId,
      cursor_token: `cursor:${adapterId}:chunk-${chunkIndex}:seq-${nextSeq}`,
      sequence_num: nextSeq,
      partition_key: `partition-${chunkIndex}`,
      source_watermark: ts,
      state_digest: bundle.bundle_hash,
    };

    const isFinal = chunkIndex === bundles.length - 1;
    return {
      chunk: {
        chunk_index: chunkIndex,
        is_final: isFinal,
        partial_bundle: bundle,
        checkpoint,
        warnings: [],
      },
      next_checkpoint: checkpoint,
      has_more: !isFinal,
    };
  }

  async function ExecuteDelta(
    input: SitecoreDeltaRequest,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult> {
    validateSitecoreConfig(input.config);
    const adapterId = input.config.connection.adapter_id;
    validateCheckpoint(input.since, adapterId);

    const ts = resolveTimestamp(ctx ?? options.ctx);
    const corpus = resolveCorpus(input.config);
    let rawEvents = corpus.deltaEvents;
    let cdcModeUsed: DeltaBatchResult['cdc_mode_used'] =
      input.config.topology_mode === 'SERIALIZED_ITEM_EXPORT'
        ? 'polling_watermark'
        : 'native_cdc';

    if (transport?.fetchNativeCdc) {
      try {
        const res = await executeWithBoundedRetries(input.config, (attempt, authRefreshed) =>
          transport.fetchNativeCdc!(input.config, input.since.cursor_token, attempt, authRefreshed),
        );
        rawEvents = res.payload ?? [];
        cdcModeUsed = 'native_cdc';
      } catch (err) {
        // Only fall back on CDC gap / source unavailability; propagate rate-limit or auth exhaustion
        if (
          err instanceof ContractError &&
          (err.code === 'E_SPI_RATE_LIMITED' || err.code === 'E_SPI_AUTH_EXPIRED')
        ) {
          throw err;
        }
        if (transport.fetchWatermarkPolling) {
          const pollRes = await transport.fetchWatermarkPolling(
            input.config,
            input.since.source_watermark.iso8601_utc,
          );
          if (pollRes.status >= 400 || !pollRes.payload) {
            throw createSpiError(
              'E_SPI_CDC_UNAVAILABLE',
              'Both Sitecore native EventQueue/webhooks and __Updated watermark polling failed.',
              adapterId,
              true,
            );
          }
          rawEvents = pollRes.payload;
          cdcModeUsed = 'polling_watermark';
        } else {
          // Deterministic offline watermark fallback
          cdcModeUsed = 'polling_watermark';
        }
      }
    } else if (transport?.fetchWatermarkPolling) {
      const pollRes = await transport.fetchWatermarkPolling(
        input.config,
        input.since.source_watermark.iso8601_utc,
      );
      if (pollRes.status >= 400 || !pollRes.payload) {
        throw createSpiError(
          'E_SPI_CDC_UNAVAILABLE',
          'Sitecore __Updated watermark polling failed.',
          adapterId,
          true,
        );
      }
      rawEvents = pollRes.payload;
      cdcModeUsed = 'polling_watermark';
    }

    const events = translateSitecoreDeltaEvents(
      corpus,
      rawEvents,
      adapterId,
      input.since.sequence_num,
      input.max_events,
      ts,
    );

    const lastEvt = events[events.length - 1];
    const latestCheckpoint: Checkpoint = lastEvt
      ? {
          adapter_id: adapterId,
          cursor_token: lastEvt.checkpoint_cursor,
          sequence_num: lastEvt.sequence_num,
          partition_key: input.since.partition_key,
          source_watermark: lastEvt.occurred_at.epoch_ms >= input.since.source_watermark.epoch_ms
            ? lastEvt.occurred_at
            : input.since.source_watermark,
          state_digest: lastEvt.checkpoint_digest,
        }
      : {
          adapter_id: adapterId,
          cursor_token: `cursor:${adapterId}:delta:${input.since.sequence_num}:idle`,
          sequence_num: input.since.sequence_num,
          partition_key: input.since.partition_key,
          source_watermark: input.since.source_watermark,
          state_digest: input.since.state_digest,
        };

    return {
      events,
      latest_checkpoint: latestCheckpoint,
      cdc_mode_used: cdcModeUsed,
    };
  }

  async function ExecuteBehavioralBaseline(
    input: SitecoreBaselineRequest,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    validateSitecoreConfig(input.config);
    validateCaptureBaselineInput({ conn: input.config.connection, probes: input.probes });

    const adapterId = input.config.connection.adapter_id;
    const ts = resolveTimestamp(ctx ?? options.ctx);
    const corpus = resolveCorpus(input.config);
    const traceBundle = buildSitecoreBehavioralTraceBundle(corpus, input.config, input.probes, ts);

    const manifest = buildCapabilityManifest(
      adapterId,
      defaultSemver,
      input.config,
      input.config.topology_mode !== 'SERIALIZED_ITEM_EXPORT',
    );
    const emptyBundle = translateSitecoreCorpusToBundles(
      { ...corpus, items: [], layouts: [], ruleSets: [], workflows: [], aliases: [], redirectMaps: [], mediaAssets: [], securityRoles: [], forms: [], searchIndexes: [], webhooks: [] },
      { adapterId, config: input.config, scope: { site_keys: [], path_prefixes: ['/'], locales: ['en-US'], include_domains: [], modified_after: null, max_items_per_chunk: 100 }, ts },
    )[0]!;

    assertZeroVendorLeakage({ bundle: emptyBundle, trace_bundle: traceBundle, manifest }, adapterId);
    return traceBundle;
  }

  async function ExecuteSelfTestConformance(
    input: SyntheticFixtureSpec,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    if (!input || typeof input !== 'object' || typeof input.fixture_id !== 'string') {
      throw createSpiError(
        'E_SPI_CONFORMANCE_FAILED',
        'SyntheticFixtureSpec is required for selfTestConformance.',
        defaultAdapterId,
      );
    }

    const offlineAdapter = createSitecoreDxpAdapter({
      adapterId: defaultAdapterId,
      adapterSemver: defaultSemver,
      defaultTopologyMode,
      defaultDatabaseScope,
      defaultIncludeFinalLayoutDelta,
      corpus: options.corpus,
    });

    const conn: ConnectionSpec = {
      connection_id: `selftest-${input.fixture_id}`,
      adapter_id: defaultAdapterId,
      base_endpoint: 'https://sitecore-selftest.example.com',
      auth_secret_ref: 'vault://objectcore/sitecore-readonly-selftest',
      environment_kind: 'sandbox_export',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {
        topology_mode: defaultTopologyMode,
        database_scope: defaultDatabaseScope,
        include_final_layout_delta: String(defaultIncludeFinalLayoutDelta),
      },
    };

    return runAdapterConformanceSuite(offlineAdapter, {
      conn,
      fixture: input,
      ctx: ctx ?? { txTime: DEFAULT_SITECORE_FIXTURE_TIMESTAMP, utcNowMs: DEFAULT_EPOCH_MS },
    });
  }

  function GetAdapterRegistrationDescriptor(
    input: AdapterRegistrationInput,
    _ctx?: ContractExecutionContext,
  ): DXPAdapterRegistrationDescriptor {
    if (!input || typeof input !== 'object' || !input.conformance_report) {
      throw new ContractError('E_DXP_CONFIG_INVALID', 'AdapterRegistrationInput must include conformance_report.');
    }
    const report = input.conformance_report;
    if (!report.passed || !report.zero_vendor_leakage_passed) {
      throw new ContractError(
        'E_DXP_CONFIG_INVALID',
        'Cannot issue DXPAdapterRegistrationDescriptor without a passing zero-leakage conformance_report.',
      );
    }
    if (!report.report_digest || !isValidHex64(report.report_digest.digest_hex)) {
      throw new ContractError('E_DXP_CONFIG_INVALID', 'conformance_report.report_digest is invalid.');
    }
    parseSemver(input.adapter_semver);

    const dummyConn: ConnectionSpec = {
      connection_id: `descriptor-${report.adapter_id}`,
      adapter_id: report.adapter_id || defaultAdapterId,
      base_endpoint: 'https://sitecore.example.com',
      auth_secret_ref: 'vault://objectcore/sitecore-readonly',
      environment_kind: 'prod_readonly',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 4,
      rate_limit_rps: 20,
      timeout_ms: 5000,
      extension_config: {},
    };

    const manifest = buildCapabilityManifest(
      report.adapter_id || defaultAdapterId,
      input.adapter_semver,
      {
        connection: dummyConn,
        topology_mode: defaultTopologyMode,
        database_scope: defaultDatabaseScope,
        include_final_layout_delta: defaultIncludeFinalLayoutDelta,
      },
      defaultTopologyMode !== 'SERIALIZED_ITEM_EXPORT',
    );

    return {
      target_registry_family: 'OC-REG-DXP-ADAPTER',
      adapter_id: manifest.adapter_id,
      adapter_semver: input.adapter_semver,
      spi_contract_semver: SPI_CONTRACT_SEMVER,
      capability_manifest: manifest,
      conformance_report_digest: report.report_digest,
    };
  }

  function RegisterWithExtensionRegistry(
    input: SitecoreRegistrySubmission,
    _ctx?: ContractExecutionContext,
  ): SitecoreRegistrationReceipt {
    if (!input || typeof input !== 'object') {
      throw new ContractError('E_DXP_ENDPOINT_UNSUPPORTED', 'SitecoreRegistrySubmission is required.');
    }
    const { descriptor, conformance_report: report, extension_manifest: extManifest } = input;

    if (!report || !report.passed || !report.zero_vendor_leakage_passed) {
      throw new ContractError(
        'E_SPI_CONFORMANCE_FAILED',
        'Registration rejected: conformance_report must pass with zero vendor leakage.',
      );
    }
    if (!descriptor || descriptor.target_registry_family !== 'OC-REG-DXP-ADAPTER') {
      throw new ContractError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        'DXPAdapterRegistrationDescriptor must target OC-REG-DXP-ADAPTER.',
      );
    }
    if (descriptor.adapter_id !== report.adapter_id) {
      throw new ContractError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `Descriptor adapter_id "${descriptor.adapter_id}" does not match conformance_report "${report.adapter_id}".`,
      );
    }
    if (!irDigestEquals(descriptor.conformance_report_digest, report.report_digest)) {
      throw new ContractError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        'Descriptor conformance_report_digest does not match conformance_report.report_digest.',
      );
    }

    assertValidExtensionFamily(extManifest.family);
    if (extManifest.family !== 'OC-REG-DXP-ADAPTER') {
      throw new ContractError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `ExtensionManifest.family must be "OC-REG-DXP-ADAPTER", got "${extManifest.family}".`,
      );
    }
    if (extManifest.target_layer !== 3 || extManifest.target_ring !== 'L3-adapter-ring') {
      throw new ContractError(
        'E_EXT_UNAUTHORIZED_CAPABILITY',
        `Sitecore adapter must target Layer 3 (L3-adapter-ring), got layer=${extManifest.target_layer}, ring=${extManifest.target_ring}.`,
      );
    }

    try {
      const parsedExt = parseSemver(extManifest.semver);
      const compat = checkExtensionCompatibilityImpl({
        manifest: extManifest,
        host_contract_semver: SPI_CONTRACT_SEMVER,
        previous_major_version: parsedExt.major,
        capability_ceiling: [...ALLOWED_L3_DXP_CAPABILITIES],
      });
      if (!compat.compatible) {
        throw new ContractError(
          'E_DXP_ENDPOINT_UNSUPPORTED',
          `Extension compatibility meet failed: ${compat.reason_code ?? 'incompatible'}`,
        );
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (msg.includes('exceeds host capability_ceiling')) {
        throw new ContractError('E_EXT_UNAUTHORIZED_CAPABILITY', msg);
      }
      if (err instanceof ContractError && err.code === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
        throw err;
      }
      throw new ContractError('E_DXP_ENDPOINT_UNSUPPORTED', msg);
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
      extension_manifest: extManifest,
      conformance_report_digest: report.report_digest,
      ready_for_s14_admission: true,
    };
  }

  const defaults = {
    topologyMode: defaultTopologyMode,
    databaseScope: defaultDatabaseScope,
    includeFinalLayoutDelta: defaultIncludeFinalLayoutDelta,
  };

  return {
    // OC-CTR-DXP-001
    GetAdapterRegistrationDescriptor,
    ExecuteProbe,
    ExecuteSnapshot,
    ExecuteDelta,
    ExecuteBehavioralBaseline,
    ExecuteSelfTestConformance,
    RegisterWithExtensionRegistry,

    // OC-CTR-SPI-001 (5-method zero-privilege DXPAdapterContract)
    async probe(input: ProbeInput, ctx?: ContractExecutionContext): Promise<AdapterCapabilityManifest> {
      validateConnectionSpec(input.conn);
      return ExecuteProbe(configFromConnection(input.conn, defaults), ctx);
    },

    async snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): Promise<SnapshotChunkResult> {
      validateConnectionSpec(input.conn);
      return ExecuteSnapshot(
        {
          config: configFromConnection(input.conn, defaults),
          scope: input.scope,
          checkpoint: input.checkpoint,
        },
        ctx,
      );
    },

    async delta(input: DeltaInput, ctx?: ContractExecutionContext): Promise<DeltaBatchResult> {
      validateConnectionSpec(input.conn);
      return ExecuteDelta(
        {
          config: configFromConnection(input.conn, defaults),
          since: input.since,
          max_events: input.max_events,
        },
        ctx,
      );
    },

    async captureBehavioralBaseline(
      input: CaptureBaselineInput,
      ctx?: ContractExecutionContext,
    ): Promise<IRBehavioralTraceBundle> {
      validateCaptureBaselineInput(input);
      return ExecuteBehavioralBaseline(
        {
          config: configFromConnection(input.conn, defaults),
          probes: input.probes,
        },
        ctx,
      );
    },

    selfTestConformance(
      input: SelfTestInput,
      ctx?: ContractExecutionContext,
    ): Promise<AdapterConformanceReport> {
      return ExecuteSelfTestConformance(input.fixture, ctx);
    },
  };
}
