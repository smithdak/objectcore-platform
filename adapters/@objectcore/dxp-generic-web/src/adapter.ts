import {
  SPI_CAPABILITIES,
  SPI_CONTRACT_SEMVER,
  assertZeroVendorLeakage,
  createDXPAdapterContract,
  runAdapterConformanceSuite,
  validateCheckpoint,
  validateConnectionSpec,
  validateScopeFilter,
} from '@objectcore/adapter-spi';
import {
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
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type AdapterCapabilityManifest,
  type AdapterConformanceReport,
  type CaptureBaselineInput,
  type ConnectionSpec,
  type ContractExecutionContext,
  type DXPAdapterContract,
  type DXPAdapterRegistrationDescriptor,
  type DeltaBatchResult,
  type DeltaInput,
  type IRBehavioralTraceBundle,
  type OcCtrSpi001Contract,
  type ProbeInput,
  type SelfTestInput,
  type SnapshotChunkResult,
  type SnapshotInput,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import {
  GenericDiscoveryMode_VARIANTS,
  type AdapterRegistrationInput,
  type GenericDXPAdapterConfig,
  type GenericDXPBaselineRequest,
  type GenericDXPDeltaRequest,
  type GenericDXPRegistrationReceipt,
  type GenericDXPRegistrySubmission,
  type GenericDXPSnapshotRequest,
  type GenericDiscoveryMode,
  type OcCtrDxp004Contract,
} from '@objectcore/protocol-contracts';
import { executeBehavioralBaseline } from './baseline.js';
import {
  buildDeltaBatch,
  buildSnapshotChunk,
  resolveDiscoveryMode,
  resolveFidelityTier,
} from './bundle-builder.js';
import { createDxpError } from './errors.js';
import type { GenericWebDxpAdapterOptions } from './types.js';

export const GENERIC_WEB_ADAPTER_ID = 'oc-adapter-generic-web' as const;
export const GENERIC_WEB_ADAPTER_SEMVER = '1.0.0' as const;
export const GENERIC_WEB_SPI_SEMVER = SPI_CONTRACT_SEMVER;

const ALLOWED_DISCOVERY_MODES = new Set<string>(GenericDiscoveryMode_VARIANTS);

const DXP_CAPABILITY_CEILING: readonly string[] = [
  SPI_CAPABILITIES.probe,
  SPI_CAPABILITIES.snapshot,
  SPI_CAPABILITIES.delta,
  SPI_CAPABILITIES.captureBehavioralBaseline,
  SPI_CAPABILITIES.selfTestConformance,
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
];

const DEGRADATION_DESCRIPTIONS: Record<(typeof FaultInjectionKind_VARIANTS)[number], string> = {
  rate_limit_429: 'Honors robots.txt Crawl-delay, rate_limit_rps, and Retry-After backoff; throws E_SPI_RATE_LIMITED on budget exhaustion.',
  auth_expiry: 'Attempts single auth_secret_ref token refresh; throws E_SPI_AUTH_EXPIRED if unauthorized persists.',
  partial_chunk: 'Preserves valid partial IRChunk up to last valid URL Checkpoint on hydration timeout.',
  unliftable_fragment: 'Quarantines opaque SPAs, canvas, and CAPTCHA widgets in OpaqueFragment preserving partial bundles.',
  cdc_gap: 'Declares supports_cdc=false and falls back to ETag/Last-Modified/sitemap lastmod watermark polling or E_SPI_CDC_UNAVAILABLE.',
};

export function buildGenericWebManifest(
  adapterId: string,
  adapterSemver: string,
  rateLimitRps: number,
  discoveryMode: GenericDiscoveryMode = 'HEADLESS_DOM_CRAWL',
): AdapterCapabilityManifest {
  return {
    adapter_id: adapterId,
    adapter_semver: adapterSemver,
    supported_ir_version: '1.0.0',
    supported_domains: [...IRDomainKind_VARIANTS],
    fidelity_tier: resolveFidelityTier(discoveryMode),
    supports_cdc: false,
    supports_bitemporal_history: false,
    supports_behavioral_probing: true,
    rate_limit_profile: {
      max_rps: rateLimitRps,
      burst: Math.max(1, Math.ceil(rateLimitRps)),
      retry_backoff_strategy: 'robots-crawl-delay-retry-after-bounded',
    },
    declared_degradation_modes: FaultInjectionKind_VARIANTS.map((faultKind) => ({
      fault_kind: faultKind,
      fallback_behavior: DEGRADATION_DESCRIPTIONS[faultKind],
      preserves_partial_bundle: true,
    })),
  };
}

function validateGenericConfig(config: GenericDXPAdapterConfig): void {
  if (!config || typeof config !== 'object') {
    throw createDxpError('E_DXP_CONFIG_INVALID', 'GenericDXPAdapterConfig must be a valid object.');
  }
  validateConnectionSpec(config.connection);
  const adapterId = config.connection.adapter_id;
  if (!ALLOWED_DISCOVERY_MODES.has(config.discovery_mode)) {
    throw createDxpError(
      'E_DXP_CONFIG_INVALID',
      `Invalid GenericDiscoveryMode "${String(config.discovery_mode)}".`,
      adapterId,
    );
  }
  if (typeof config.respect_robots_txt !== 'boolean') {
    throw createDxpError(
      'E_DXP_CONFIG_INVALID',
      'GenericDXPAdapterConfig.respect_robots_txt must be boolean.',
      adapterId,
    );
  }
  if (!Number.isInteger(config.max_crawl_depth) || config.max_crawl_depth < 0) {
    throw createDxpError(
      'E_DXP_CONFIG_INVALID',
      'GenericDXPAdapterConfig.max_crawl_depth must be a non-negative integer.',
      adapterId,
    );
  }
  if (!Array.isArray(config.sitemap_urls)) {
    throw createDxpError(
      'E_DXP_CONFIG_INVALID',
      'GenericDXPAdapterConfig.sitemap_urls must be an array of strings.',
      adapterId,
    );
  }
}

function mergeConfigIntoConnection(config: GenericDXPAdapterConfig): ConnectionSpec {
  return {
    ...config.connection,
    extension_config: {
      ...config.connection.extension_config,
      discovery_mode: config.discovery_mode,
      respect_robots_txt: String(config.respect_robots_txt),
      max_crawl_depth: String(config.max_crawl_depth),
    },
  };
}

/**
 * S18 Equal-Class Generic Protocol & Crawl-Assisted DXP Adapter implementing:
 * - OC-CTR-DXP-004 (`OcCtrDxp004Contract`)
 * - OC-CTR-SPI-001 (`OcCtrSpi001Contract` & `DXPAdapterContract`)
 */
export class GenericWebDxpAdapter
  implements OcCtrDxp004Contract, OcCtrSpi001Contract, DXPAdapterContract
{
  readonly adapter_id: string;
  readonly spi_semver: string;
  readonly probe_op = 'probe' as const;
  readonly snapshot_op = 'snapshot' as const;
  readonly delta_op = 'delta' as const;
  readonly baseline_op = 'captureBehavioralBaseline' as const;
  readonly selftest_op = 'selfTestConformance' as const;

  private readonly adapterSemver: string;
  private readonly options: GenericWebDxpAdapterOptions;

  constructor(options: GenericWebDxpAdapterOptions = {}) {
    this.options = options;
    this.adapter_id = options.adapterId ?? GENERIC_WEB_ADAPTER_ID;
    this.adapterSemver = options.adapterSemver ?? GENERIC_WEB_ADAPTER_SEMVER;
    this.spi_semver = GENERIC_WEB_SPI_SEMVER;
  }

  getContractDescriptor(): DXPAdapterContract {
    return createDXPAdapterContract(this.adapter_id);
  }

  // --- OC-CTR-SPI-001 (5-Method Zero-Privilege SPI) ---

  probe(input: ProbeInput): AdapterCapabilityManifest {
    validateConnectionSpec(input.conn);
    const mode = resolveDiscoveryMode(input.conn, this.options);
    return buildGenericWebManifest(
      input.conn.adapter_id,
      this.adapterSemver,
      input.conn.rate_limit_rps,
      mode,
    );
  }

  async snapshot(
    input: SnapshotInput,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult> {
    validateConnectionSpec(input.conn);
    validateScopeFilter(input.scope, input.conn.adapter_id);
    if (input.checkpoint !== null) {
      validateCheckpoint(input.checkpoint, input.conn.adapter_id);
    }
    const mode = resolveDiscoveryMode(input.conn, this.options);
    const result = await buildSnapshotChunk({
      conn: input.conn,
      scope: input.scope,
      checkpoint: input.checkpoint,
      options: this.options,
      modeOverride: mode,
      ctx,
    });
    const manifest = this.probe({ conn: input.conn });
    assertZeroVendorLeakage(
      { bundle: result.chunk.partial_bundle, trace_bundle: null, manifest },
      input.conn.adapter_id,
    );
    return result;
  }

  async delta(
    input: DeltaInput,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult> {
    validateConnectionSpec(input.conn);
    validateCheckpoint(input.since, input.conn.adapter_id);
    const mode = resolveDiscoveryMode(input.conn, this.options);
    return buildDeltaBatch({
      conn: input.conn,
      since: input.since,
      maxEvents: input.max_events,
      options: this.options,
      modeOverride: mode,
      ctx,
    });
  }

  async captureBehavioralBaseline(
    input: CaptureBaselineInput,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    const mode = resolveDiscoveryMode(input.conn, this.options);
    const traceBundle = await executeBehavioralBaseline(input, this.options, mode, ctx);
    const manifest = this.probe({ conn: input.conn });
    assertZeroVendorLeakage(
      {
        bundle: {
          bundle_hash: traceBundle.bundle_hash,
          ir_version: traceBundle.ir_version,
          adapter_id: input.conn.adapter_id,
          snapshot_epoch: traceBundle.captured_at,
          fidelity_tier: manifest.fidelity_tier,
          schemas: [],
          entities: [],
          compositions: [],
          experience_policies: [],
          workflows: [],
          routes: {
            table_id: 'oc:ir:routes:empty',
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
      input.conn.adapter_id,
    );
    return traceBundle;
  }

  async selfTestConformance(
    input: SelfTestInput,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    const mode = this.options.defaultDiscoveryMode ?? 'HEADLESS_DOM_CRAWL';
    const conn: ConnectionSpec = {
      connection_id: `selftest-${input.fixture.fixture_id}`,
      adapter_id: this.adapter_id,
      base_endpoint: 'https://selftest.generic-web.example.com',
      auth_secret_ref: 'vault://objectcore/generic-web-selftest-readonly',
      environment_kind: 'sandbox_export',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {
        discovery_mode: mode,
      },
    };

    const selfTestAdapter = new GenericWebDxpAdapter({
      ...this.options,
      adapterId: this.adapter_id,
      adapterSemver: this.adapterSemver,
      simulateFault: null,
    });

    return runAdapterConformanceSuite(selfTestAdapter, {
      conn,
      fixture: input.fixture,
      ctx: ctx ?? { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });
  }

  // --- OC-CTR-DXP-004 (7-Operation S18 Adapter Contract) ---

  GetAdapterRegistrationDescriptor(
    input: AdapterRegistrationInput,
  ): DXPAdapterRegistrationDescriptor {
    if (
      !input?.conformance_report ||
      input.conformance_report.passed !== true ||
      input.conformance_report.zero_vendor_leakage_passed !== true
    ) {
      throw createDxpError(
        'E_DXP_CONFIG_INVALID',
        'Conformance report must pass with zero_vendor_leakage_passed=true before descriptor generation.',
        this.adapter_id,
      );
    }
    try {
      parseSemver(input.adapter_semver);
    } catch {
      throw createDxpError(
        'E_DXP_CONFIG_INVALID',
        `Invalid adapter_semver "${String(input.adapter_semver)}".`,
        this.adapter_id,
      );
    }

    const mode = this.options.defaultDiscoveryMode ?? 'HEADLESS_DOM_CRAWL';
    return {
      target_registry_family: 'OC-REG-DXP-ADAPTER',
      adapter_id: input.conformance_report.adapter_id,
      adapter_semver: input.adapter_semver,
      spi_contract_semver: GENERIC_WEB_SPI_SEMVER,
      capability_manifest: buildGenericWebManifest(
        input.conformance_report.adapter_id,
        input.adapter_semver,
        10,
        mode,
      ),
      conformance_report_digest: input.conformance_report.report_digest,
    };
  }

  ExecuteProbe(config: GenericDXPAdapterConfig): AdapterCapabilityManifest {
    validateGenericConfig(config);
    return this.probe({ conn: mergeConfigIntoConnection(config) });
  }

  async ExecuteSnapshot(
    input: GenericDXPSnapshotRequest,
    ctx?: ContractExecutionContext,
  ): Promise<SnapshotChunkResult> {
    validateGenericConfig(input.config);
    const conn = mergeConfigIntoConnection(input.config);
    validateScopeFilter(input.scope, conn.adapter_id);
    if (input.checkpoint !== null) {
      validateCheckpoint(input.checkpoint, conn.adapter_id);
    }
    const result = await buildSnapshotChunk({
      conn,
      scope: input.scope,
      checkpoint: input.checkpoint,
      options: this.options,
      modeOverride: input.config.discovery_mode,
      respectRobotsOverride: input.config.respect_robots_txt,
      sitemapUrlsOverride: input.config.sitemap_urls,
      ctx,
    });
    const manifest = this.ExecuteProbe(input.config);
    assertZeroVendorLeakage(
      { bundle: result.chunk.partial_bundle, trace_bundle: null, manifest },
      conn.adapter_id,
    );
    return result;
  }

  async ExecuteDelta(
    input: GenericDXPDeltaRequest,
    ctx?: ContractExecutionContext,
  ): Promise<DeltaBatchResult> {
    validateGenericConfig(input.config);
    const conn = mergeConfigIntoConnection(input.config);
    validateCheckpoint(input.since, conn.adapter_id);
    return buildDeltaBatch({
      conn,
      since: input.since,
      maxEvents: input.max_events,
      options: this.options,
      modeOverride: input.config.discovery_mode,
      ctx,
    });
  }

  async ExecuteBehavioralBaseline(
    input: GenericDXPBaselineRequest,
    ctx?: ContractExecutionContext,
  ): Promise<IRBehavioralTraceBundle> {
    validateGenericConfig(input.config);
    const conn = mergeConfigIntoConnection(input.config);
    return executeBehavioralBaseline(
      { conn, probes: input.probes },
      this.options,
      input.config.discovery_mode,
      ctx,
    );
  }

  async ExecuteSelfTestConformance(
    input: SyntheticFixtureSpec,
    ctx?: ContractExecutionContext,
  ): Promise<AdapterConformanceReport> {
    return this.selfTestConformance({ fixture: input }, ctx);
  }

  RegisterWithExtensionRegistry(
    input: GenericDXPRegistrySubmission,
  ): GenericDXPRegistrationReceipt {
    if (!input || typeof input !== 'object') {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        'GenericDXPRegistrySubmission payload is required.',
        this.adapter_id,
      );
    }

    const { descriptor, conformance_report, extension_manifest } = input;
    if (
      !conformance_report ||
      conformance_report.passed !== true ||
      conformance_report.zero_vendor_leakage_passed !== true
    ) {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        'Cannot register adapter: conformance_report must pass with zero_vendor_leakage_passed=true.',
        this.adapter_id,
      );
    }

    if (descriptor.target_registry_family !== 'OC-REG-DXP-ADAPTER') {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `Descriptor target_registry_family must be "OC-REG-DXP-ADAPTER", got "${descriptor.target_registry_family}".`,
        this.adapter_id,
      );
    }
    if (descriptor.adapter_id !== conformance_report.adapter_id) {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `Descriptor adapter_id "${descriptor.adapter_id}" != conformance_report.adapter_id "${conformance_report.adapter_id}".`,
        this.adapter_id,
      );
    }
    if (!irDigestEquals(descriptor.conformance_report_digest, conformance_report.report_digest)) {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        'Descriptor conformance_report_digest does not match conformance_report.report_digest.',
        this.adapter_id,
      );
    }

    try {
      assertValidExtensionFamily(extension_manifest.family);
    } catch (err) {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        err instanceof Error ? err.message : 'Invalid extension family.',
        this.adapter_id,
      );
    }

    if (extension_manifest.family !== 'OC-REG-DXP-ADAPTER') {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `ExtensionManifest.family must be "OC-REG-DXP-ADAPTER", got "${extension_manifest.family}".`,
        this.adapter_id,
      );
    }
    if (extension_manifest.target_layer !== 3 || extension_manifest.target_ring !== 'L3-adapter-ring') {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `S18 adapter ExtensionManifest must target Layer 3 / L3-adapter-ring.`,
        this.adapter_id,
      );
    }

    const expectedManifestDigest = computeExtensionManifestDigest(
      extension_manifest,
      extension_manifest.manifest_digest.alg,
    );
    if (expectedManifestDigest.digest_hex !== extension_manifest.manifest_digest.digest_hex) {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        'ExtensionManifest.manifest_digest does not match canonical manifest body.',
        this.adapter_id,
      );
    }

    try {
      const compat = checkExtensionCompatibilityImpl({
        manifest: extension_manifest,
        host_contract_semver: GENERIC_WEB_SPI_SEMVER,
        previous_major_version: 1,
        capability_ceiling: [...DXP_CAPABILITY_CEILING],
      });
      if (!compat.compatible) {
        throw new Error(compat.reason_code ?? 'incompatible');
      }
    } catch (err) {
      throw createDxpError(
        'E_DXP_ENDPOINT_UNSUPPORTED',
        `ExtensionManifest compatibility check failed: ${err instanceof Error ? err.message : String(err)}`,
        this.adapter_id,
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
      extension_manifest,
      conformance_report_digest: conformance_report.report_digest,
      ready_for_s14_admission: true,
    };
  }
}

export function createGenericWebDxpAdapter(
  options: GenericWebDxpAdapterOptions = {},
): GenericWebDxpAdapter {
  return new GenericWebDxpAdapter(options);
}
