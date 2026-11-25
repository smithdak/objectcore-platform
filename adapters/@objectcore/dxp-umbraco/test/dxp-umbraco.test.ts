import {
  AuditZeroVendorLeakage,
  createAdapterSpiHost,
  runAdapterConformanceSuite,
} from '@objectcore/adapter-spi';
import {
  CheckReferentialClosure,
  ValidateIRBundle,
  computeDomainDigest,
} from '@objectcore/canonical-ir';
import type { ExtensionManifest } from '@objectcore/decision-contracts';
import {
  GLOBAL_LATTICE_SCOPE,
  computeExtensionManifestDigest,
} from '@objectcore/extension-registry';
import {
  IRDomainKind_VARIANTS,
  type ConnectionSpec,
} from '@objectcore/ir-contracts';
import type { UmbracoAdapterConfig } from '@objectcore/protocol-contracts';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_UMBRACO_ADAPTER_ID,
  createDefaultUmbracoFixture,
  createDefaultUmbracoSourceSnapshot,
  createUmbracoDxpAdapter,
  createUmbracoError,
  type UmbracoSourceSnapshot,
} from '../src/index.js';

function makeConn(overrides: Partial<ConnectionSpec> = {}): ConnectionSpec {
  return {
    connection_id: 'conn-umbraco-test',
    adapter_id: DEFAULT_UMBRACO_ADAPTER_ID,
    base_endpoint: 'https://umbraco-cms.example.com',
    auth_secret_ref: 'vault://objectcore/umbraco-readonly-token',
    environment_kind: 'prod_readonly',
    read_only_enforced: true,
    probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
    max_concurrency: 4,
    rate_limit_rps: 20,
    timeout_ms: 5000,
    extension_config: {},
    ...overrides,
  };
}

function makeConfig(overrides: Partial<UmbracoAdapterConfig> = {}): UmbracoAdapterConfig {
  return {
    connection: makeConn(),
    extraction_mode: 'MANAGEMENT_AND_DELIVERY_API',
    include_unpublished_drafts: true,
    preserve_block_grid_areas: true,
    ...overrides,
  };
}

function makeSignedExtensionManifest(
  overrides: Partial<ExtensionManifest> = {},
): ExtensionManifest {
  const artifact = computeDomainDigest(
    'blake3-256',
    'ir-bundle',
    new TextEncoder().encode('umbraco-dxp-adapter-artifact-v1'),
  );
  const body = {
    extension_id: DEFAULT_UMBRACO_ADAPTER_ID,
    family: 'OC-REG-DXP-ADAPTER' as const,
    target_layer: 3,
    target_ring: 'L3-adapter-ring' as const,
    semver: '1.0.0',
    host_contract_id: 'OC-CTR-SPI-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: [
      'OC-CAP-SPI-PROBE',
      'OC-CAP-SPI-SNAPSHOT',
      'OC-CAP-SPI-DELTA',
      'OC-CAP-SPI-BASELINE',
      'OC-CAP-SPI-SELFTEST',
      'OC-CAP-EXT-REGISTER',
    ],
    lattice_scope: GLOBAL_LATTICE_SCOPE,
    artifact_digest: {
      alg: 'blake3-256' as const,
      domain: 'ir-bundle' as const,
      digest_hex: artifact.digest_hex,
    },
    author_principal: {
      id: 'principal:dxp-umbraco-publisher',
      principal_class: 'AUTONOMOUS_AGENT' as const,
      key_id: 'key-umbraco-1',
      key_epoch: 1,
      public_key_alg: 'ed25519' as const,
      public_key_hex: 'a'.repeat(64),
      trust_anchor_digest: {
        alg: 'blake3-256' as const,
        domain: 'root-set' as const,
        digest_hex: 'b'.repeat(64),
      },
    },
    ...overrides,
  };

  const manifestDigest = computeExtensionManifestDigest(body, 'blake3-256');
  return {
    ...body,
    manifest_digest: overrides.manifest_digest ?? manifestDigest,
    author_signature: overrides.author_signature ?? {
      sig_alg: 'ed25519',
      key_id: 'key-umbraco-1',
      key_epoch: 1,
      signature_hex: 'c'.repeat(128),
    },
  } as ExtensionManifest;
}

describe('@objectcore/dxp-umbraco (S16 OC-CTR-DXP-002 + OC-CTR-SPI-001)', () => {
  it('passes @objectcore/adapter-spi black-box ConformanceHarness (runAdapterConformanceSuite) with 100% pass and zero vendor leakage', async () => {
    const adapter = createUmbracoDxpAdapter();
    const fixture = createDefaultUmbracoFixture('umbraco-blackbox-suite');
    const conn = makeConn();

    const report = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      ctx: { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });

    expect(report.passed).toBe(true);
    expect(report.failures).toEqual([]);
    expect(report.determinism_check_passed).toBe(true);
    expect(report.checkpoint_resume_passed).toBe(true);
    expect(report.zero_vendor_leakage_passed).toBe(true);
    expect(report.read_only_safety_passed).toBe(true);
    expect(report.fault_injection_results).toHaveLength(5);
    expect(report.fault_injection_results.every((f) => f.passed)).toBe(true);
    for (const domain of IRDomainKind_VARIANTS) {
      expect(report.domain_coverage_matrix[domain]).toBe('PASS');
    }
  });

  it('passes multi-chunk ConformanceHarness with deterministic checkpoint resumption', async () => {
    const adapter = createUmbracoDxpAdapter();
    const fixture = createDefaultUmbracoFixture('umbraco-multichunk-suite');
    const conn = makeConn();

    const report = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      scope: {
        site_keys: ['default', 'denmark'],
        path_prefixes: ['/'],
        locales: ['en-US', 'da-DK'],
        include_domains: [...IRDomainKind_VARIANTS],
        modified_after: null,
        max_items_per_chunk: 2,
      },
      ctx: { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });

    expect(report.passed).toBe(true);
    expect(report.failures).toEqual([]);
    expect(report.determinism_check_passed).toBe(true);
    expect(report.checkpoint_resume_passed).toBe(true);
    expect(report.zero_vendor_leakage_passed).toBe(true);
  });

  it('runs cleanly through Layer-1 createAdapterSpiHost guards', async () => {
    const adapter = createUmbracoDxpAdapter();
    const host = createAdapterSpiHost({
      adapters: {
        [DEFAULT_UMBRACO_ADAPTER_ID]: adapter,
      },
      strictAdapterLookup: true,
    });
    const conn = makeConn();
    const manifest = await host.probe({ conn });
    expect(manifest.adapter_id).toBe(DEFAULT_UMBRACO_ADAPTER_ID);
    expect(manifest.supported_domains).toEqual([...IRDomainKind_VARIANTS]);

    const snap = await host.snapshot({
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
    });
    expect(snap.chunk.is_final).toBe(true);
    expect(snap.chunk.partial_bundle.schemas.length).toBeGreaterThan(0);

    const selfTest = await host.selfTestConformance({
      fixture: createDefaultUmbracoFixture('spi-host-selftest'),
    });
    expect(selfTest.passed).toBe(true);
  });

  it('executes ExecuteSelfTestConformance offline with all 5 fault simulations verified', async () => {
    const adapter = createUmbracoDxpAdapter();
    const report = await adapter.ExecuteSelfTestConformance(
      createDefaultUmbracoFixture('offline-selftest'),
    );

    expect(report.passed).toBe(true);
    expect(report.failures).toEqual([]);
    expect(report.zero_vendor_leakage_passed).toBe(true);
    expect(report.fault_injection_results.every((f) => f.passed)).toBe(true);
  });

  it('maps all 8 Umbraco domains losslessly while quarantining vendor identifiers', async () => {
    const adapter = createUmbracoDxpAdapter();
    const config = makeConfig();
    const snap = await adapter.ExecuteSnapshot(
      {
        config,
        scope: {
          site_keys: ['default', 'denmark'],
          path_prefixes: ['/'],
          locales: ['en-US', 'da-DK'],
          include_domains: [...IRDomainKind_VARIANTS],
          modified_after: null,
          max_items_per_chunk: 500,
        },
        checkpoint: null,
      },
      { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    );

    const bundle = snap.chunk.partial_bundle;
    const validation = ValidateIRBundle({ bundle, strict_dangling_blocking: false });
    expect(validation.valid).toBe(true);
    expect(CheckReferentialClosure(bundle).closed).toBe(true);

    const manifest = await adapter.ExecuteProbe(config);
    const leakage = AuditZeroVendorLeakage({ bundle, trace_bundle: null, manifest });
    expect(leakage.clean).toBe(true);
    expect(leakage.leaked_paths).toEqual([]);

    // Domain 1: Document Types, Compositions & DataType Refinements
    const homeSchema = bundle.schemas.find((s) => s.logical_name === 'HomePage');
    expect(homeSchema).toBeDefined();
    expect(homeSchema!.inheritance_parent_ids.length).toBe(1);
    expect(homeSchema!.composition_mixin_ids.length).toBe(1);

    const seoSchema = bundle.schemas.find((s) => s.logical_name === 'SeoMetadataComposition');
    expect(seoSchema!.fields.some((f) => f.field_name === 'url_alias')).toBe(true);
    expect(seoSchema!.fields.some((f) => f.field_name === 'nav_hidden')).toBe(true);

    // Domain 2: Block Grid areas preserved as root_slots + Razor/SurfaceController OpaqueFragment
    const homeTree = bundle.compositions[0]!;
    expect(Object.keys(homeTree.root_slots)).toContain('area_left');
    expect(Object.keys(homeTree.root_slots)).toContain('area_right');
    expect(Object.keys(homeTree.root_slots)).toContain('template_view');
    const tplNodes = bundle.compositions.flatMap((c) => c.root_slots['template_view'] ?? []);
    expect(tplNodes.some((n) => n.purity === 'hybrid')).toBe(true);
    expect(tplNodes.some((n) => n.purity === 'opaque_imperative')).toBe(true);

    // Domain 3: Segment personalization policy with mandatory default_action
    expect(bundle.experience_policies.length).toBeGreaterThan(0);
    expect(bundle.experience_policies[0]!.default_action.kind).toBe('NoOp');

    // Domain 4: Workflow states & ScheduledPublish in-flight instance
    expect(bundle.workflows[0]!.states.some((s) => s.is_published_equivalent)).toBe(true);
    expect(bundle.workflows[0]!.in_flight_instances.length).toBe(2);

    // Domain 5: umbracoUrlAlias (rank 0) outranks node segment (rank 1) & redirect (rank 2)
    const aliasEntry = bundle.routes.entries.find((e) => e.path_pattern === '/welcome-home');
    const segmentEntry = bundle.routes.entries.find((e) => e.path_pattern === '/home');
    const redirectEntry = bundle.routes.entries.find((e) => e.path_pattern === '/legacy-home');
    expect(aliasEntry?.precedence_rank).toBe(0);
    expect(segmentEntry?.precedence_rank).toBe(1);
    expect(redirectEntry?.precedence_rank).toBe(2);
    expect(redirectEntry?.disposition).toBe('Redirect3xx');

    // Domain 6: Media FocalRect bounds
    expect(bundle.assets[0]!.focal_rect).not.toBeNull();

    // Domain 7: Member group explicit allow + deny fallback
    const memberPolicy = bundle.identity_policies.find((p) => p.subject_kind === 'group');
    expect(memberPolicy?.abac_rules.some((r) => r.effect === 'allow')).toBe(true);
    expect(memberPolicy?.abac_rules.some((r) => r.effect === 'deny')).toBe(true);

    // Domain 8: Umbraco Forms, Examine search, and quarantined SurfaceController
    expect(bundle.side_effects.some((se) => se.kind === 'form_submission' && se.form_schema !== null)).toBe(true);
    expect(bundle.side_effects.some((se) => se.kind === 'search_index' && se.search_schema !== null)).toBe(true);
    expect(
      bundle.side_effects.some((se) => se.quarantined_opaque !== null && se.idempotency_hint === 'non_probing'),
    ).toBe(true);
  });

  it('respects preserve_block_grid_areas=false and include_unpublished_drafts=false', async () => {
    const base = createDefaultUmbracoSourceSnapshot();
    const withDraft: UmbracoSourceSnapshot = {
      ...base,
      content_nodes: [
        ...base.content_nodes,
        {
          ...base.content_nodes[1]!,
          udi: 'umb://document/c1000000000000000000000000000099',
          key: 'c1000000-0000-0000-0000-000000000099',
          url_segment: 'draft-secret-page',
          lifecycle_state: 'Draft',
        },
      ],
    };

    const adapter = createUmbracoDxpAdapter({ sourceSnapshot: withDraft });
    const res = await adapter.ExecuteSnapshot({
      config: makeConfig({
        preserve_block_grid_areas: false,
        include_unpublished_drafts: false,
      }),
      scope: {
        site_keys: ['default'],
        path_prefixes: ['/'],
        locales: ['en-US'],
        include_domains: [...IRDomainKind_VARIANTS],
        modified_after: null,
        max_items_per_chunk: 500,
      },
      checkpoint: null,
    });

    const bundle = res.chunk.partial_bundle;
    expect(bundle.entities.some((e) => e.canonical_slug === '/draft-secret-page')).toBe(false);
    expect(Object.keys(bundle.compositions[0]!.root_slots)).not.toContain('area_left');
    expect(bundle.compositions[0]!.root_slots['main']![0]!.children.length).toBeGreaterThan(0);
  });

  it('quarantines broken media UDI links into dangling_refs while preserving partial bundle', async () => {
    const base = createDefaultUmbracoSourceSnapshot();
    const brokenSnap: UmbracoSourceSnapshot = {
      ...base,
      content_nodes: base.content_nodes.map((n, i) =>
        i === 0
          ? {
              ...n,
              media_refs: [
                ...n.media_refs,
                { field_alias: 'missingBanner', media_udi: 'umb://media/deadbeef000000000000000000000000', crop_preset: null },
              ],
            }
          : n,
      ),
    };
    const adapter = createUmbracoDxpAdapter({ sourceSnapshot: brokenSnap });
    const snap = await adapter.ExecuteSnapshot({
      config: makeConfig(),
      scope: {
        site_keys: ['default'],
        path_prefixes: ['/'],
        locales: ['en-US'],
        include_domains: [...IRDomainKind_VARIANTS],
        modified_after: null,
        max_items_per_chunk: 500,
      },
      checkpoint: null,
    });

    expect(snap.chunk.partial_bundle.dangling_refs.length).toBe(1);
    expect(snap.chunk.partial_bundle.dangling_refs[0]!.severity).toBe('WARN');
    expect(snap.chunk.warnings.length).toBe(1);
    expect(
      ValidateIRBundle({ bundle: snap.chunk.partial_bundle, strict_dangling_blocking: false }).valid,
    ).toBe(true);
  });

  it('supports all 3 UmbracoExtractionMode modes and degrades delta() to polling_watermark on CDC gap', async () => {
    const adapter = createUmbracoDxpAdapter();

    const apiManifest = await adapter.ExecuteProbe(makeConfig({ extraction_mode: 'MANAGEMENT_AND_DELIVERY_API' }));
    expect(apiManifest.fidelity_tier).toBe('full_ast');
    expect(apiManifest.supports_cdc).toBe(true);

    const usyncManifest = await adapter.ExecuteProbe(
      makeConfig({
        extraction_mode: 'USYNC_EXPORT_SNAPSHOT',
        connection: makeConn({ base_endpoint: 'usync://exports/site-snapshot' }),
      }),
    );
    expect(usyncManifest.fidelity_tier).toBe('full_ast');
    expect(usyncManifest.supports_cdc).toBe(false);

    const sqlManifest = await adapter.ExecuteProbe(
      makeConfig({
        extraction_mode: 'READONLY_SQL_REPLICA',
        connection: makeConn({ base_endpoint: 'postgres://readonly-replica.internal:5432/umbraco' }),
      }),
    );
    expect(sqlManifest.fidelity_tier).toBe('api_projection');
    expect(sqlManifest.supports_cdc).toBe(false);

    const snap = await adapter.ExecuteSnapshot({
      config: makeConfig(),
      scope: {
        site_keys: ['default'],
        path_prefixes: ['/'],
        locales: ['en-US'],
        include_domains: [...IRDomainKind_VARIANTS],
        modified_after: null,
        max_items_per_chunk: 500,
      },
      checkpoint: null,
    });

    const nativeDelta = await adapter.ExecuteDelta({
      config: makeConfig(),
      since: snap.next_checkpoint,
      max_events: 10,
    });
    expect(nativeDelta.cdc_mode_used).toBe('native_cdc');
    expect(nativeDelta.events.length).toBe(2);

    const usyncDelta = await adapter.ExecuteDelta({
      config: makeConfig({
        extraction_mode: 'USYNC_EXPORT_SNAPSHOT',
        connection: makeConn({ base_endpoint: 'usync://exports/site-snapshot' }),
      }),
      since: snap.next_checkpoint,
      max_events: 1,
    });
    expect(usyncDelta.cdc_mode_used).toBe('polling_watermark');
    expect(usyncDelta.events.length).toBe(1);
  });

  it('enforces bounded rate-limit retry, single auth refresh, and typed OC-CTR-DXP-002 errors', async () => {
    let rateCalls = 0;
    let authCalls = 0;
    let refreshCount = 0;

    const recoveringAdapter = createUmbracoDxpAdapter({
      maxRateLimitRetries: 2,
      transport: {
        probeCapabilities: () => {
          rateCalls++;
          if (rateCalls === 1) {
            throw createUmbracoError('E_SPI_RATE_LIMITED', '429 Retry-After');
          }
          return { sourceVersion: '13.5.2', webhooksEnabled: true };
        },
        fetchSnapshot: () => {
          authCalls++;
          if (authCalls === 1) {
            throw createUmbracoError('E_SPI_AUTH_EXPIRED', '401 Expired');
          }
          return createDefaultUmbracoSourceSnapshot();
        },
        refreshAuth: () => {
          refreshCount++;
          return true;
        },
      },
    });

    const manifest = await recoveringAdapter.ExecuteProbe(makeConfig());
    expect(rateCalls).toBe(2);
    expect(manifest.supports_cdc).toBe(true);

    const snap = await recoveringAdapter.ExecuteSnapshot({
      config: makeConfig(),
      scope: {
        site_keys: ['default'],
        path_prefixes: ['/'],
        locales: ['en-US'],
        include_domains: [...IRDomainKind_VARIANTS],
        modified_after: null,
        max_items_per_chunk: 500,
      },
      checkpoint: null,
    });
    expect(authCalls).toBe(2);
    expect(refreshCount).toBe(1);
    expect(snap.chunk.partial_bundle.entities.length).toBeGreaterThan(0);

    // Exhausted auth refresh throws E_SPI_AUTH_EXPIRED
    const failingAuthAdapter = createUmbracoDxpAdapter({
      transport: {
        fetchSnapshot: () => {
          throw createUmbracoError('E_SPI_AUTH_EXPIRED', '401 Persistent');
        },
        refreshAuth: () => false,
      },
    });
    await expect(
      failingAuthAdapter.ExecuteSnapshot({
        config: makeConfig(),
        scope: {
          site_keys: ['default'],
          path_prefixes: ['/'],
          locales: ['en-US'],
          include_domains: [...IRDomainKind_VARIANTS],
          modified_after: null,
          max_items_per_chunk: 500,
        },
        checkpoint: null,
      }),
    ).rejects.toMatchObject({ code: 'E_SPI_AUTH_EXPIRED' });

    // Invalid config & unsupported endpoint & non-readonly enforcement
    await expect(
      recoveringAdapter.ExecuteProbe({
        ...makeConfig(),
        extraction_mode: 'INVALID_MODE' as UmbracoAdapterConfig['extraction_mode'],
      }),
    ).rejects.toMatchObject({ code: 'E_DXP_CONFIG_INVALID' });

    await expect(
      recoveringAdapter.ExecuteProbe(
        makeConfig({
          extraction_mode: 'MANAGEMENT_AND_DELIVERY_API',
          connection: makeConn({ base_endpoint: 'postgres://db:5432/umbraco' }),
        }),
      ),
    ).rejects.toMatchObject({ code: 'E_DXP_ENDPOINT_UNSUPPORTED' });

    await expect(
      recoveringAdapter.ExecuteProbe(
        makeConfig({
          connection: makeConn({ read_only_enforced: false }),
        }),
      ),
    ).rejects.toMatchObject({ code: 'E_SPI_AUTH_INSUFFICIENT_READONLY' });
  });

  it('constructs registration descriptor and validates S14 OC-REG-DXP-ADAPTER submission bundle', async () => {
    const adapter = createUmbracoDxpAdapter();
    const conformanceReport = await adapter.ExecuteSelfTestConformance(
      createDefaultUmbracoFixture('registration-selftest'),
    );
    expect(conformanceReport.passed).toBe(true);

    const descriptor = adapter.GetAdapterRegistrationDescriptor({
      adapter_semver: '1.0.0',
      conformance_report: conformanceReport,
    });
    expect(descriptor.target_registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(descriptor.adapter_id).toBe(DEFAULT_UMBRACO_ADAPTER_ID);

    const manifest = makeSignedExtensionManifest();
    const receipt = adapter.RegisterWithExtensionRegistry({
      descriptor,
      conformance_report: conformanceReport,
      extension_manifest: manifest,
    });

    expect(receipt.ready_for_s14_admission).toBe(true);
    expect(receipt.registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(receipt.epoch_id).toBeNull();
    expect(receipt.conformance_report_digest).toEqual(conformanceReport.report_digest);

    // Reject failed conformance report
    expect(() =>
      adapter.GetAdapterRegistrationDescriptor({
        adapter_semver: '1.0.0',
        conformance_report: { ...conformanceReport, passed: false },
      }),
    ).toThrow(/E_SPI_CONFORMANCE_FAILED/);

    // Reject unauthorized capability escalation
    const badCapManifest = makeSignedExtensionManifest({
      declared_capabilities: ['OC-CAP-SPI-PROBE', 'OC-CAP-TCB-ROOT-WRITE'],
    });
    expect(() =>
      adapter.RegisterWithExtensionRegistry({
        descriptor,
        conformance_report: conformanceReport,
        extension_manifest: badCapManifest,
      }),
    ).toThrow(/E_EXT_UNAUTHORIZED_CAPABILITY/);

    // Reject L0 target
    const l0Manifest = makeSignedExtensionManifest({
      target_layer: 0,
      target_ring: 'L0-immutable-tcb',
    });
    expect(() =>
      adapter.RegisterWithExtensionRegistry({
        descriptor,
        conformance_report: conformanceReport,
        extension_manifest: l0Manifest,
      }),
    ).toThrow(/E_EXT_UNAUTHORIZED_CAPABILITY/);
  });
});
