import {
  AuditZeroVendorLeakage,
  createAdapterSpiHost,
  runAdapterConformanceSuite,
  wrapAdapterWithSpiGuards,
} from '@objectcore/adapter-spi';
import {
  ValidateIRBundle,
  canonicalizeCborV1,
  computeDomainDigest,
} from '@objectcore/canonical-ir';
import type { ExtensionManifest } from '@objectcore/decision-contracts';
import { GLOBAL_LATTICE_SCOPE } from '@objectcore/extension-registry';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type ConnectionSpec,
  type RouteProbeSet,
  type ScopeFilter,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import type { SitecoreAdapterConfig } from '@objectcore/protocol-contracts';
import { describe, expect, it } from 'vitest';
import {
  SITECORE_ADAPTER_ID,
  SITECORE_ADAPTER_SEMVER,
  buildDefaultSitecoreCorpus,
  createSitecoreDxpAdapter,
} from '../src/index.js';

function makeReadOnlyConnection(adapterId = SITECORE_ADAPTER_ID): ConnectionSpec {
  return {
    connection_id: 'conn-sitecore-prod-ro',
    adapter_id: adapterId,
    base_endpoint: 'https://edge.sitecorecloud.io/api/graphql/v1',
    auth_secret_ref: 'vault://objectcore/sitecore-edge-readonly-token',
    environment_kind: 'prod_readonly',
    read_only_enforced: true,
    probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
    max_concurrency: 4,
    rate_limit_rps: 25,
    timeout_ms: 5000,
    extension_config: {
      topology_mode: 'XM_CLOUD_EDGE',
      database_scope: 'experience-edge',
      include_final_layout_delta: 'true',
    },
  };
}

function makeSitecoreConfig(
  overrides: Partial<SitecoreAdapterConfig> = {},
): SitecoreAdapterConfig {
  return {
    connection: makeReadOnlyConnection(),
    topology_mode: 'XM_CLOUD_EDGE',
    database_scope: 'experience-edge',
    include_final_layout_delta: true,
    ...overrides,
  };
}

function makeProbeSet(): RouteProbeSet {
  return {
    probe_set_id: 'sitecore-probes-001',
    routes: [
      { path: '/home', query: '', locales: ['en-US'] },
      { path: '/campaign', query: '', locales: ['en-US'] },
    ],
    persona_profiles: [
      { persona_id: 'anonymous', headers: {}, geo_country: null },
      { persona_id: 'enterprise-us', headers: { 'x-geo-country': 'US' }, geo_country: 'US' },
    ],
    synthetic_form_probes: [
      {
        effect_id: 'oc:ir:side_effects:contact-form',
        endpoint_path: '/api/forms/contact',
        sample_payload: { email: 'probe@example.com' },
        require_non_mutating_marker: true,
      },
    ],
    synthetic_search_probes: [
      {
        effect_id: 'oc:ir:side_effects:corporate-search',
        query_text: 'objectcore',
        top_k: 5,
      },
    ],
    viewport_profiles: ['desktop_1440'],
    require_non_mutating_marker: true,
  };
}

function makeFixture(overrides: Partial<SyntheticFixtureSpec> = {}): SyntheticFixtureSpec {
  return {
    fixture_id: 'fixture-sitecore-001',
    ir_version: '1.0.0',
    expected_domains: [...IRDomainKind_VARIANTS],
    source_mock_bundle_ref: {
      blob_id: 'sitecore-mock-corpus',
      content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'b'.repeat(64) },
      byte_length: 1024,
      media_type: 'application/json',
      storage_scheme: 'cas-blob',
    },
    expected_route_probes: makeProbeSet(),
    inject_faults: [...FaultInjectionKind_VARIANTS],
    ...overrides,
  };
}

function makeScope(overrides: Partial<ScopeFilter> = {}): ScopeFilter {
  return {
    site_keys: ['corporate'],
    path_prefixes: ['/'],
    locales: ['en-US'],
    include_domains: [...IRDomainKind_VARIANTS],
    modified_after: null,
    max_items_per_chunk: 500,
    ...overrides,
  };
}

function makeExtensionManifest(
  capabilities: string[] = [
    'OC-CAP-SPI-PROBE',
    'OC-CAP-SPI-SNAPSHOT',
    'OC-CAP-SPI-DELTA',
    'OC-CAP-SPI-BASELINE',
    'OC-CAP-SPI-SELFTEST',
    'OC-CAP-EXT-REGISTER',
  ],
): ExtensionManifest {
  return {
    extension_id: SITECORE_ADAPTER_ID,
    family: 'OC-REG-DXP-ADAPTER',
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: SITECORE_ADAPTER_SEMVER,
    host_contract_id: 'OC-CTR-SPI-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: capabilities,
    lattice_scope: GLOBAL_LATTICE_SCOPE,
    artifact_digest: {
      alg: 'blake3-256',
      domain: 'proposal',
      digest_hex: '1'.repeat(64),
    },
    manifest_digest: {
      alg: 'blake3-256',
      domain: 'proposal',
      digest_hex: '2'.repeat(64),
    },
    author_principal: {
      id: 'principal:s15-publisher',
      principal_class: 'AUTHOR',
      key_id: 'key-s15-author-1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      trust_anchor_digest: {
        alg: 'blake3-256',
        domain: 'proposal',
        digest_hex: '3'.repeat(64),
      },
      kernel_measurement_digest: null,
    },
    author_signature: {
      sig_alg: 'ed25519',
      key_id: 'key-s15-author-1',
      key_epoch: 1,
      signature_hex: 'ab'.repeat(64),
    },
  };
}

describe('@objectcore/dxp-sitecore (S15 OC-CTR-DXP-001 & OC-CTR-SPI-001)', () => {
  it('passes black-box ConformanceHarness across all 8 domains with zero vendor leakage', async () => {
    const adapter = createSitecoreDxpAdapter();
    const conn = makeReadOnlyConnection();
    const fixture = makeFixture();
    const ctx = { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 };

    const report = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      ctx,
    });

    expect(report.passed).toBe(true);
    expect(report.determinism_check_passed).toBe(true);
    expect(report.checkpoint_resume_passed).toBe(true);
    expect(report.zero_vendor_leakage_passed).toBe(true);
    expect(report.read_only_safety_passed).toBe(true);
    expect(report.failures).toEqual([]);
    expect(report.fault_injection_results).toHaveLength(5);
    expect(report.fault_injection_results.every((r) => r.passed)).toBe(true);

    for (const domain of IRDomainKind_VARIANTS) {
      expect(report.domain_coverage_matrix[domain]).toBe('PASS');
    }
  });

  it('passes multi-chunk ConformanceHarness and deterministic checkpoint resumption', async () => {
    const adapter = createSitecoreDxpAdapter();
    const conn = makeReadOnlyConnection();
    const fixture = makeFixture();
    const ctx = { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 };

    const report = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      scope: makeScope({ max_items_per_chunk: 1 }),
      ctx,
    });

    expect(report.passed).toBe(true);
    expect(report.checkpoint_resume_passed).toBe(true);
    expect(report.zero_vendor_leakage_passed).toBe(true);

    const c0 = await adapter.snapshot({ conn, scope: makeScope({ max_items_per_chunk: 1 }), checkpoint: null }, ctx);
    expect(c0.chunk.chunk_index).toBe(0);
    expect(c0.chunk.is_final).toBe(false);
    expect(c0.has_more).toBe(true);

    const c1 = await adapter.snapshot(
      { conn, scope: makeScope({ max_items_per_chunk: 1 }), checkpoint: c0.next_checkpoint },
      ctx,
    );
    expect(c1.chunk.chunk_index).toBe(1);
    expect(c1.chunk.is_final).toBe(true);
    expect(c1.has_more).toBe(false);
  });

  it('passes offline selfTestConformance and ExecuteSelfTestConformance under SPI host guards', async () => {
    const adapter = createSitecoreDxpAdapter();
    const guarded = wrapAdapterWithSpiGuards(adapter);
    const host = createAdapterSpiHost({
      adapters: { [SITECORE_ADAPTER_ID]: adapter },
      strictAdapterLookup: true,
    });

    const fixture = makeFixture();
    const selfReport = await adapter.selfTestConformance({ fixture });
    const execReport = await adapter.ExecuteSelfTestConformance(fixture);
    const hostReport = await host.selfTestConformance({ fixture });
    const guardedReport = await guarded.selfTestConformance({ fixture });

    expect(selfReport.passed).toBe(true);
    expect(execReport.passed).toBe(true);
    expect(hostReport.passed).toBe(true);
    expect(guardedReport.passed).toBe(true);
    expect(selfReport.zero_vendor_leakage_passed).toBe(true);
  });

  it('isolates Sitecore provenance, OpaqueFragments, Final Layout delta, and unknown_fields cleanly', async () => {
    const adapter = createSitecoreDxpAdapter();
    const configWithFinal = makeSitecoreConfig({ include_final_layout_delta: true });
    const configSharedOnly = makeSitecoreConfig({ include_final_layout_delta: false });
    const scope = makeScope();
    const ctx = { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 };

    const snapFinal = await adapter.ExecuteSnapshot({ config: configWithFinal, scope, checkpoint: null }, ctx);
    const snapShared = await adapter.ExecuteSnapshot({ config: configSharedOnly, scope, checkpoint: null }, ctx);

    const bundleFinal = snapFinal.chunk.partial_bundle;
    const bundleShared = snapShared.chunk.partial_bundle;

    // 1. Purity classification across JSON JSS (pure_data), Razor View (hybrid), MVC Controller (opaque_imperative)
    const homeTree = bundleFinal.compositions.find((c) => c.target_entity_id === bundleFinal.entities[0]!.entity_id)!;
    const mainHero = homeTree.root_slots.main![0]!;
    const headerNode = homeTree.root_slots.header![0]!;
    const sidebarCtrl = homeTree.root_slots.sidebar![0]!;

    expect(mainHero.purity).toBe('pure_data');
    expect(mainHero.residual_template_ast_or_markup).toBeNull();
    expect(mainHero.props.variant?.value).toBe('final-localized-hero');
    expect(mainHero.unknown_fields.applied_final_layout_delta).toBe(true);

    expect(headerNode.purity).toBe('hybrid');
    expect(headerNode.residual_template_ast_or_markup?.source_dialect_hint).toBe('sitecore-razor-view');

    expect(sidebarCtrl.purity).toBe('opaque_imperative');
    expect(sidebarCtrl.residual_template_ast_or_markup?.source_dialect_hint).toBe('sitecore-mvc-pipeline');

    // Shared-only mode omits Final Layout delta controller rendering and keeps shared hero variant
    const sharedHomeTree = bundleShared.compositions.find((c) => c.target_entity_id === bundleShared.entities[0]!.entity_id)!;
    expect(sharedHomeTree.root_slots.main![0]!.props.variant?.value).toBe('shared-default');
    expect(sharedHomeTree.root_slots.sidebar).toEqual([]);

    // 2. Provenance quarantine preserves Sitecore GUIDs and paths outside core typed IR
    const provValues = Object.values(bundleFinal.provenance_index);
    expect(provValues.length).toBeGreaterThan(0);
    expect(provValues.every((p) => p.source_system_kind === 'sitecore')).toBe(true);
    expect(provValues.some((p) => p.source_locator.startsWith('sitecore://experience-edge/sitecore/'))).toBe(true);

    // 3. Personalization totality, workflow Final state, alias precedence, RBAC deny-first, and quarantined side effects
    expect(bundleFinal.experience_policies.every((p) => p.default_action.kind === 'NoOp')).toBe(true);
    expect(bundleFinal.workflows[0]!.states.some((s) => s.name === 'Final' && s.is_published_equivalent)).toBe(true);
    expect(bundleFinal.routes.entries[0]!.path_pattern).toBe('/launch'); // Alias precedence_rank=0 outranks item path
    expect(bundleFinal.identity_policies[0]!.abac_rules[0]!.effect).toBe('deny');
    expect(bundleFinal.side_effects.some((se) => se.kind === 'form_submission' && se.quarantined_opaque !== null && se.idempotency_hint === 'non_probing')).toBe(true);
    expect(bundleFinal.side_effects.some((se) => se.kind === 'search_index' && se.idempotency_hint === 'read_only_probe')).toBe(true);

    const manifest = await adapter.ExecuteProbe(configWithFinal, ctx);
    const audit = AuditZeroVendorLeakage({ bundle: bundleFinal, trace_bundle: null, manifest });
    expect(audit).toEqual({ clean: true, leaked_paths: [] });
  });

  it('records broken Sitecore template/media GUID references into dangling_refs (WARN)', async () => {
    const corpus = buildDefaultSitecoreCorpus();
    corpus.danglingSourceRefs.push({
      referencingSourceId: corpus.items[0]!.itemId,
      referencingField: 'shared_fields.missingMediaRef',
      missingTargetGuid: '{99999999-dead-4000-8000-000000000000}',
      sourceLocatorHint: 'media-guid:{99999999-dead-4000-8000-000000000000}',
      severity: 'WARN',
    });

    const adapter = createSitecoreDxpAdapter({ corpus });
    const snap = await adapter.ExecuteSnapshot({
      config: makeSitecoreConfig(),
      scope: makeScope(),
      checkpoint: null,
    });

    expect(snap.chunk.partial_bundle.dangling_refs).toHaveLength(1);
    expect(snap.chunk.partial_bundle.dangling_refs[0]!.severity).toBe('WARN');

    const report = ValidateIRBundle({
      bundle: snap.chunk.partial_bundle,
      strict_dangling_blocking: false,
    });
    expect(report.valid).toBe(true);
    expect(report.warnings.length).toBeGreaterThan(0);
  });

  it('completes GetAdapterRegistrationDescriptor and RegisterWithExtensionRegistry handshake targeting S14', async () => {
    const adapter = createSitecoreDxpAdapter();
    const conformanceReport = await adapter.ExecuteSelfTestConformance(makeFixture());
    const descriptor = adapter.GetAdapterRegistrationDescriptor({
      adapter_semver: SITECORE_ADAPTER_SEMVER,
      conformance_report: conformanceReport,
    });

    expect(descriptor.target_registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(descriptor.adapter_id).toBe(SITECORE_ADAPTER_ID);

    const manifest = makeExtensionManifest();
    const receipt = await adapter.RegisterWithExtensionRegistry({
      descriptor,
      conformance_report: conformanceReport,
      extension_manifest: manifest,
    });

    expect(receipt.adapter_id).toBe(SITECORE_ADAPTER_ID);
    expect(receipt.registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(receipt.epoch_id).toBeNull();
    expect(receipt.ready_for_s14_admission).toBe(true);
    expect(receipt.conformance_report_digest).toEqual(conformanceReport.report_digest);
  });

  it('handles all 5 bounded fault degradation scenarios deterministically', async () => {
    // 1. rate_limit_429 retries then succeeds, and exhausts to E_SPI_RATE_LIMITED
    let probeAttempts = 0;
    const retryingAdapter = createSitecoreDxpAdapter({
      maxRateLimitRetries: 2,
      transport: {
        probeEndpoint() {
          probeAttempts++;
          if (probeAttempts < 3) {
            return { status: 429, retryAfterMs: 1 };
          }
          return { status: 200, payload: { supportsWebhooks: true } };
        },
      },
    });
    const manifest = await retryingAdapter.ExecuteProbe(makeSitecoreConfig());
    expect(probeAttempts).toBe(3);
    expect(manifest.supports_cdc).toBe(true);

    const exhaustedAdapter = createSitecoreDxpAdapter({
      maxRateLimitRetries: 1,
      transport: {
        probeEndpoint: () => ({ status: 429, retryAfterMs: 1 }),
      },
    });
    await expect(exhaustedAdapter.ExecuteProbe(makeSitecoreConfig())).rejects.toThrow(/E_SPI_RATE_LIMITED/);

    // 2. auth_expiry refreshes once then succeeds, or fails with E_SPI_AUTH_EXPIRED
    let authCalls = 0;
    let refreshCount = 0;
    const authRefreshAdapter = createSitecoreDxpAdapter({
      transport: {
        probeEndpoint(_cfg, _attempt, authRefreshed) {
          authCalls++;
          return authRefreshed
            ? { status: 200, payload: { supportsWebhooks: true } }
            : { status: 401 };
        },
        refreshAuthToken() {
          refreshCount++;
          return true;
        },
      },
    });
    await authRefreshAdapter.ExecuteProbe(makeSitecoreConfig());
    expect(authCalls).toBe(2);
    expect(refreshCount).toBe(1);

    const authFailAdapter = createSitecoreDxpAdapter({
      transport: {
        probeEndpoint: () => ({ status: 401 }),
        refreshAuthToken: () => false,
      },
    });
    await expect(authFailAdapter.ExecuteProbe(makeSitecoreConfig())).rejects.toThrow(/E_SPI_AUTH_EXPIRED/);

    // 3. partial_chunk checksum mismatch triggers E_SPI_PARTIAL_EXPORT_CORRUPT
    const corpus = buildDefaultSitecoreCorpus();
    const validChecksum = computeDomainDigest('sha2-256', 'ir-blob', canonicalizeCborV1(corpus)).digest_hex;
    const corruptAdapter = createSitecoreDxpAdapter({
      transport: {
        fetchCorpus: () => ({
          status: 200,
          payload: corpus,
          checksumHex: 'f'.repeat(64) === validChecksum ? 'e'.repeat(64) : 'f'.repeat(64),
        }),
      },
    });
    await expect(
      corruptAdapter.ExecuteSnapshot({ config: makeSitecoreConfig(), scope: makeScope(), checkpoint: null }),
    ).rejects.toThrow(/E_SPI_PARTIAL_EXPORT_CORRUPT/);

    // 4. cdc_gap falls back from native_cdc to polling_watermark, or E_SPI_CDC_UNAVAILABLE when both fail
    const snapSeed = await createSitecoreDxpAdapter().ExecuteSnapshot({
      config: makeSitecoreConfig(),
      scope: makeScope(),
      checkpoint: null,
    });

    const cdcFallbackAdapter = createSitecoreDxpAdapter({
      transport: {
        fetchNativeCdc: () => ({ status: 503 }),
        fetchWatermarkPolling: () => ({ status: 200, payload: corpus.deltaEvents }),
      },
    });
    const deltaFallback = await cdcFallbackAdapter.ExecuteDelta({
      config: makeSitecoreConfig(),
      since: snapSeed.next_checkpoint,
      max_events: 10,
    });
    expect(deltaFallback.cdc_mode_used).toBe('polling_watermark');
    expect(deltaFallback.events).toHaveLength(2);

    const cdcUnavailableAdapter = createSitecoreDxpAdapter({
      transport: {
        fetchNativeCdc: () => ({ status: 503 }),
        fetchWatermarkPolling: () => ({ status: 503 }),
      },
    });
    await expect(
      cdcUnavailableAdapter.ExecuteDelta({
        config: makeSitecoreConfig(),
        since: snapSeed.next_checkpoint,
        max_events: 10,
      }),
    ).rejects.toThrow(/E_SPI_CDC_UNAVAILABLE/);
  });

  it('rejects non-readonly connections, inline secrets, mutating probes, invalid config, and capability escalation', async () => {
    const adapter = createSitecoreDxpAdapter();

    await expect(
      adapter.probe({ conn: { ...makeReadOnlyConnection(), read_only_enforced: false } }),
    ).rejects.toThrow(/E_SPI_AUTH_INSUFFICIENT_READONLY/);

    await expect(
      adapter.probe({ conn: { ...makeReadOnlyConnection(), auth_secret_ref: 'Bearer eyJhbGciOiJIUzI1NiJ9.abcdef.ghijkl' } }),
    ).rejects.toThrow(/E_SPI_AUTH_INSUFFICIENT_READONLY/);

    await expect(
      adapter.ExecuteProbe({
        connection: makeReadOnlyConnection(),
        topology_mode: 'XM_CLOUD_EDGE',
        database_scope: '',
        include_final_layout_delta: true,
      }),
    ).rejects.toThrow(/E_DXP_CONFIG_INVALID/);

    await expect(
      adapter.captureBehavioralBaseline({
        conn: makeReadOnlyConnection(),
        probes: {
          ...makeProbeSet(),
          require_non_mutating_marker: false,
        },
      }),
    ).rejects.toThrow(/E_SPI_SOURCE_MUTATION_FORBIDDEN/);

    const conformanceReport = await adapter.ExecuteSelfTestConformance(makeFixture());
    const descriptor = adapter.GetAdapterRegistrationDescriptor({
      adapter_semver: SITECORE_ADAPTER_SEMVER,
      conformance_report: conformanceReport,
    });

    expect(() =>
      adapter.RegisterWithExtensionRegistry({
        descriptor,
        conformance_report: conformanceReport,
        extension_manifest: makeExtensionManifest(['OC-CAP-TCB-KERNEL-ADMIN']),
      }),
    ).toThrow(/E_EXT_UNAUTHORIZED_CAPABILITY/);
  });
});
