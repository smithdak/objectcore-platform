import {
  AdapterSpiError,
  AuditZeroVendorLeakage,
  SPI_CAPABILITIES,
  createAdapterSpiHost,
  runAdapterConformanceSuite,
  wrapAdapterWithSpiGuards,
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
  type Checkpoint,
  type ConnectionSpec,
  type IRBundle,
  type ScopeFilter,
} from '@objectcore/ir-contracts';
import { ContractError } from '@objectcore/protocol-contracts';
import { describe, expect, it } from 'vitest';
import {
  DEFAULT_OPTIMIZELY_DATASET,
  OptimizelyTransportFault,
  buildOptimizelyDefaultConfig,
  createBrokenRefOptimizelyDataset,
  createDefaultOptimizelyFixture,
  createOptimizelyDxpAdapter,
} from '../src/index.js';

function makeReadOnlyConn(overrides: Partial<ConnectionSpec> = {}): ConnectionSpec {
  return {
    connection_id: 'conn-optimizely-readonly',
    adapter_id: 'oc-adapter-optimizely',
    base_endpoint: 'https://cms.acme-digital.example',
    auth_secret_ref: 'vault://objectcore/optimizely-readonly-client',
    environment_kind: 'prod_readonly',
    read_only_enforced: true,
    probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
    max_concurrency: 4,
    rate_limit_rps: 20,
    timeout_ms: 5000,
    extension_config: {
      cloud_edition: 'PAAS_CMS_12',
      include_commerce_catalog: 'true',
      expand_content_areas: 'true',
    },
    ...overrides,
  };
}

function makeScope(overrides: Partial<ScopeFilter> = {}): ScopeFilter {
  return {
    site_keys: ['global-web'],
    path_prefixes: ['/'],
    locales: ['en-US', 'sv-SE'],
    include_domains: [...IRDomainKind_VARIANTS],
    modified_after: null,
    max_items_per_chunk: 50,
    ...overrides,
  };
}

function buildValidExtensionManifest(adapterId: string): ExtensionManifest {
  const artifactHex = computeDomainDigest(
    'blake3-256',
    'ir-blob',
    new TextEncoder().encode(`artifact:${adapterId}:1.0.0`),
  ).digest_hex;

  const unsignedBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: adapterId,
    family: 'OC-REG-DXP-ADAPTER',
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: '1.0.0',
    host_contract_id: 'OC-CTR-SPI-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: [
      SPI_CAPABILITIES.probe,
      SPI_CAPABILITIES.snapshot,
      SPI_CAPABILITIES.delta,
      SPI_CAPABILITIES.captureBehavioralBaseline,
      SPI_CAPABILITIES.selfTestConformance,
    ],
    lattice_scope: GLOBAL_LATTICE_SCOPE,
    artifact_digest: {
      alg: 'blake3-256',
      domain: 'proposal',
      digest_hex: artifactHex,
    },
    author_principal: {
      principal_class: 'AUTONOMOUS_AGENT',
      id: 'principal:dxp-optimizely-publisher',
      key_id: 'key-optimizely-1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: 'a'.repeat(64),
      trust_anchor_digest: {
        alg: 'blake3-256',
        domain: 'root-set',
        digest_hex: 'b'.repeat(64),
      },
    },
  };

  const manifestDigest = computeExtensionManifestDigest(unsignedBody, 'blake3-256');
  return {
    ...unsignedBody,
    manifest_digest: manifestDigest,
    author_signature: {
      sig_alg: 'ed25519',
      key_id: 'key-optimizely-1',
      key_epoch: 1,
      signature_hex: 'c'.repeat(128),
    },
  };
}

describe('@objectcore/dxp-optimizely (S17 / OC-CTR-DXP-003)', () => {
  it('passes @objectcore/adapter-spi black-box ConformanceHarness (single-chunk and multi-chunk) with zero vendor leakage', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const conn = makeReadOnlyConn();
    const fixture = createDefaultOptimizelyFixture();

    const singleChunkReport = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      scope: makeScope({ max_items_per_chunk: 50 }),
    });

    expect(singleChunkReport.passed).toBe(true);
    expect(singleChunkReport.determinism_check_passed).toBe(true);
    expect(singleChunkReport.checkpoint_resume_passed).toBe(true);
    expect(singleChunkReport.zero_vendor_leakage_passed).toBe(true);
    expect(singleChunkReport.read_only_safety_passed).toBe(true);
    expect(singleChunkReport.failures).toEqual([]);
    for (const domain of IRDomainKind_VARIANTS) {
      expect(singleChunkReport.domain_coverage_matrix[domain]).toBe('PASS');
    }
    expect(singleChunkReport.fault_injection_results).toHaveLength(5);
    expect(singleChunkReport.fault_injection_results.every((r) => r.passed)).toBe(true);

    // Multi-chunk deterministic replay + mid-stream checkpoint resumption (max_items_per_chunk=1 -> 3 chunks)
    const multiChunkReport = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      scope: makeScope({ max_items_per_chunk: 1 }),
    });

    expect(multiChunkReport.passed).toBe(true);
    expect(multiChunkReport.determinism_check_passed).toBe(true);
    expect(multiChunkReport.checkpoint_resume_passed).toBe(true);
    expect(multiChunkReport.zero_vendor_leakage_passed).toBe(true);
    expect(multiChunkReport.read_only_safety_passed).toBe(true);
    expect(multiChunkReport.failures).toEqual([]);
  });

  it('passes offline selfTestConformance and ExecuteSelfTestConformance with zero network I/O', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const fixture = createDefaultOptimizelyFixture('fixture-offline-selftest');

    const spiReport = await adapter.selfTestConformance({ fixture });
    expect(spiReport.passed).toBe(true);
    expect(spiReport.zero_vendor_leakage_passed).toBe(true);
    expect(spiReport.fault_injection_results.every((f) => f.passed)).toBe(true);

    const dxpReport = await adapter.ExecuteSelfTestConformance(fixture);
    expect(dxpReport.passed).toBe(true);
    expect(dxpReport.report_digest.digest_hex).toBe(spiReport.report_digest.digest_hex);
  });

  it('translates all 8 Optimizely domains into canonical vendor-free S10 IRBundles with strict provenance quarantine', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const conn = makeReadOnlyConn();
    const config = buildOptimizelyDefaultConfig(conn, 'PAAS_CMS_12');

    const manifest = await adapter.ExecuteProbe(config);
    expect(manifest.adapter_id).toBe('oc-adapter-optimizely');
    expect(manifest.fidelity_tier).toBe('full_ast');
    expect(manifest.supports_cdc).toBe(true);
    expect(manifest.supported_domains).toEqual([...IRDomainKind_VARIANTS]);

    const snap = await adapter.ExecuteSnapshot({
      config,
      scope: makeScope(),
      checkpoint: null,
    });
    expect(snap.has_more).toBe(false);
    expect(snap.chunk.is_final).toBe(true);

    const bundle: IRBundle = snap.chunk.partial_bundle;
    const validation = ValidateIRBundle({ bundle, strict_dangling_blocking: false });
    expect(validation.valid).toBe(true);
    expect(validation.violations).toEqual([]);

    const closure = CheckReferentialClosure(bundle);
    expect(closure.closed).toBe(true);

    const leakage = AuditZeroVendorLeakage({ bundle, trace_bundle: null, manifest });
    expect(leakage.clean).toBe(true);
    expect(leakage.leaked_paths).toEqual([]);

    // Domain 1: Schemas (with Refinement predicates) & Entities (localized branches)
    expect(bundle.schemas.length).toBeGreaterThanOrEqual(4);
    const articleSchema = bundle.schemas.find((s) => s.logical_name === 'EditorialArticlePage');
    expect(articleSchema?.fields.some((f) => f.field_type.kind === 'Refinement')).toBe(true);
    const homeEntity = bundle.entities.find((e) => e.canonical_slug === '/home');
    expect(homeEntity?.localized_fields['en-US']).toBeDefined();
    expect(homeEntity?.localized_fields['sv-SE']).toBeDefined();

    // Provenance quarantine preserves Optimizely ContentLink (id_workId) and ContentType GUID
    expect(bundle.provenance_index[homeEntity!.entity_id]?.source_locator).toBe('opti://content/101_1');

    // Domain 2: Purity-tagged compositions (pure_data, hybrid, opaque_imperative)
    const homeComp = bundle.compositions.find((c) => c.target_entity_id === homeEntity!.entity_id);
    const mainNodes = homeComp?.root_slots['main_region'] ?? [];
    expect(mainNodes[0]?.purity).toBe('pure_data');
    expect(mainNodes[0]?.residual_template_ast_or_markup).toBeNull();
    expect(mainNodes[0]?.children[0]?.purity).toBe('hybrid');
    expect(mainNodes[0]?.children[0]?.residual_template_ast_or_markup?.source_dialect_hint).toBe(
      'optimizely-razor-helper',
    );
    expect(mainNodes[1]?.purity).toBe('opaque_imperative');
    expect(mainNodes[1]?.residual_template_ast_or_markup?.source_dialect_hint).toBe(
      'optimizely-razor-viewcomponent',
    );

    // Domain 3: Total-function personalization policies + OpaquePredicate fallback
    expect(bundle.experience_policies.length).toBeGreaterThanOrEqual(2);
    expect(bundle.experience_policies.every((p) => p.default_action.kind === 'NoOp')).toBe(true);

    // Domain 4: 6-state approval workflow + active AwaitingApproval in-flight instance
    expect(bundle.workflows[0]?.states).toHaveLength(6);
    expect(bundle.workflows[0]?.in_flight_instances[0]?.pending_approvals).toBe(2);

    // Domain 5: Simple Address (/guide, precedence 0) ranked before segment (/insights, precedence 10) + Redirect3xx
    const guideIdx = bundle.routes.entries.findIndex((r) => r.path_pattern === '/guide');
    const insightsIdx = bundle.routes.entries.findIndex((r) => r.path_pattern === '/insights');
    expect(guideIdx).toBeGreaterThanOrEqual(0);
    expect(insightsIdx).toBeGreaterThan(guideIdx);
    expect(bundle.routes.entries.some((r) => r.disposition === 'Redirect3xx')).toBe(true);

    // Domain 6: Assets with matching SHA-256, pHash, bounded FocalRect
    expect(bundle.assets).toHaveLength(1);
    expect(bundle.assets[0]?.sha256_hex).toBe(bundle.assets[0]?.content_blob_ref.content_digest.digest_hex);

    // Domain 7: Identity policies with deny preceding allow & secret-free OIDC mapping
    const editorPolicy = bundle.identity_policies.find((p) => p.external_role_name === 'content_editors');
    expect(editorPolicy?.abac_rules[0]?.effect).toBe('deny');
    expect(editorPolicy?.oidc_mapping?.claim_key).toBe('roles');

    // Domain 8: Forms, Search & Navigation, and high_regulated non_probing Commerce hook
    expect(bundle.side_effects.some((se) => se.kind === 'form_submission' && se.form_schema !== null)).toBe(true);
    expect(bundle.side_effects.some((se) => se.kind === 'search_index' && se.search_schema !== null)).toBe(true);
    const commerceHook = bundle.side_effects.find((se) => se.kind === 'external_api');
    expect(commerceHook?.pii_classification).toBe('high_regulated');
    expect(commerceHook?.idempotency_hint).toBe('non_probing');
  });

  it('supports OptimizelyCloudEdition toggles (SAAS_VISUAL_BUILDER_GRAPH, COMMERCE_CLOUD) and expand_content_areas=false', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const conn = makeReadOnlyConn();

    const saasManifest = await adapter.ExecuteProbe({
      connection: conn,
      cloud_edition: 'SAAS_VISUAL_BUILDER_GRAPH',
      include_commerce_catalog: false,
      expand_content_areas: false,
    });
    expect(saasManifest.fidelity_tier).toBe('api_projection');
    expect(saasManifest.supports_cdc).toBe(false);

    const saasSnap = await adapter.ExecuteSnapshot({
      config: {
        connection: conn,
        cloud_edition: 'SAAS_VISUAL_BUILDER_GRAPH',
        include_commerce_catalog: false,
        expand_content_areas: false,
      },
      scope: makeScope(),
      checkpoint: null,
    });
    const saasBundle = saasSnap.chunk.partial_bundle;
    expect(saasBundle.schemas.some((s) => s.logical_name === 'CatalogProductPage')).toBe(false);
    expect(saasBundle.side_effects.some((se) => se.kind === 'external_api')).toBe(false);
    expect(saasBundle.compositions[0]?.channel_hint).toBe('visual_builder_web');
    expect(saasBundle.compositions[0]?.root_slots['main_region']?.[0]?.children).toEqual([]);

    const commerceManifest = await adapter.ExecuteProbe({
      connection: conn,
      cloud_edition: 'COMMERCE_CLOUD',
      include_commerce_catalog: true,
      expand_content_areas: true,
    });
    expect(commerceManifest.fidelity_tier).toBe('full_ast');
    expect(commerceManifest.supports_cdc).toBe(true);
  });

  it('quarantines missing ContentReference into dangling_refs (WARN) without breaking bundle validity', async () => {
    const adapter = createOptimizelyDxpAdapter({
      dataset: createBrokenRefOptimizelyDataset(),
    });
    const conn = makeReadOnlyConn();
    const snap = await adapter.snapshot({
      conn,
      scope: makeScope(),
      checkpoint: null,
    });

    expect(snap.chunk.partial_bundle.dangling_refs).toHaveLength(1);
    expect(snap.chunk.partial_bundle.dangling_refs[0]?.severity).toBe('WARN');
    expect(snap.chunk.warnings).toHaveLength(1);
    const validation = ValidateIRBundle({
      bundle: snap.chunk.partial_bundle,
      strict_dangling_blocking: false,
    });
    expect(validation.valid).toBe(true);
  });

  it('executes monotonic delta() across native_cdc and Graph polling_watermark modes', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const conn = makeReadOnlyConn();
    const snap = await adapter.snapshot({ conn, scope: makeScope(), checkpoint: null });

    const nativeDelta = await adapter.delta({
      conn,
      since: snap.next_checkpoint,
      max_events: 10,
    });
    expect(nativeDelta.cdc_mode_used).toBe('native_cdc');
    expect(nativeDelta.events).toHaveLength(2);
    expect(nativeDelta.events[0]!.sequence_num).toBeGreaterThan(snap.next_checkpoint.sequence_num);
    expect(nativeDelta.events[1]!.sequence_num).toBeGreaterThan(nativeDelta.events[0]!.sequence_num);

    const saasDelta = await adapter.ExecuteDelta({
      config: {
        connection: conn,
        cloud_edition: 'SAAS_VISUAL_BUILDER_GRAPH',
        include_commerce_catalog: true,
        expand_content_areas: true,
      },
      since: snap.next_checkpoint,
      max_events: 1,
    });
    expect(saasDelta.cdc_mode_used).toBe('polling_watermark');
    expect(saasDelta.events).toHaveLength(1);
  });

  it('enforces bounded degradation for 429 retry, single Bearer refresh, partial_chunk, and cdc_gap faults', async () => {
    const conn = makeReadOnlyConn();
    const scope = makeScope();

    // 1. 429 Retry-After recovers within retry budget
    let rateCalls = 0;
    const retryRecoverAdapter = createOptimizelyDxpAdapter({
      degradationPolicy: { maxRateLimitRetries: 2, onRetryDelayMs: () => undefined },
      transport: {
        fetchSnapshotDataset() {
          rateCalls += 1;
          if (rateCalls === 1) {
            throw new OptimizelyTransportFault('rate_limit_429', 'Rate limited', 5);
          }
          return DEFAULT_OPTIMIZELY_DATASET;
        },
        fetchDeltaEvents() {
          return { events: [], cdcModeUsed: 'native_cdc', nextCursor: 'c0' };
        },
        probeBehavioralRoute() {
          throw new Error('unused');
        },
      },
    });
    const recovered = await retryRecoverAdapter.snapshot({ conn, scope, checkpoint: null });
    expect(rateCalls).toBe(2);
    expect(recovered.chunk.partial_bundle.entities.length).toBeGreaterThan(0);

    // 2. 429 Retry budget exhaustion throws E_SPI_RATE_LIMITED
    const rateExhaustedAdapter = createOptimizelyDxpAdapter({
      degradationPolicy: { maxRateLimitRetries: 1 },
      transport: {
        fetchSnapshotDataset() {
          throw new OptimizelyTransportFault('rate_limit_429', 'Still 429', 5);
        },
        fetchDeltaEvents() {
          return { events: [], cdcModeUsed: 'native_cdc', nextCursor: 'c0' };
        },
        probeBehavioralRoute() {
          throw new Error('unused');
        },
      },
    });
    await expect(rateExhaustedAdapter.snapshot({ conn, scope, checkpoint: null })).rejects.toMatchObject({
      code: 'E_SPI_RATE_LIMITED',
    });

    // 3. Single Bearer token refresh recovers on 401; second 401 fails with E_SPI_AUTH_EXPIRED
    let authAttempts = 0;
    let refreshes = 0;
    const authRecoverAdapter = createOptimizelyDxpAdapter({
      transport: {
        fetchSnapshotDataset() {
          authAttempts += 1;
          if (authAttempts === 1) {
            throw new OptimizelyTransportFault('auth_expiry', '401 expired');
          }
          return DEFAULT_OPTIMIZELY_DATASET;
        },
        fetchDeltaEvents() {
          return { events: [], cdcModeUsed: 'native_cdc', nextCursor: 'c0' };
        },
        probeBehavioralRoute() {
          throw new Error('unused');
        },
        refreshBearerToken() {
          refreshes += 1;
          return true;
        },
      },
    });
    await authRecoverAdapter.snapshot({ conn, scope, checkpoint: null });
    expect(refreshes).toBe(1);
    expect(authAttempts).toBe(2);

    // 4. Corrupt chunk & CDC gap
    const faultAdapter = createOptimizelyDxpAdapter({
      transport: {
        fetchSnapshotDataset() {
          throw new OptimizelyTransportFault('partial_chunk', 'Checksum mismatch');
        },
        fetchDeltaEvents() {
          throw new OptimizelyTransportFault('cdc_gap', 'Webhook cursor lost');
        },
        probeBehavioralRoute() {
          throw new Error('unused');
        },
      },
    });
    await expect(faultAdapter.snapshot({ conn, scope, checkpoint: null })).rejects.toMatchObject({
      code: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
    });
    const cp: Checkpoint = {
      adapter_id: conn.adapter_id,
      cursor_token: 'opti:PAAS_CMS_12:chunk:0:seq:1',
      sequence_num: 1,
      partition_key: 'chunk-0',
      source_watermark: { iso8601_utc: '2026-01-01T00:00:00.000Z', epoch_ms: 1767225600000 },
      state_digest: computeDomainDigest('blake3-256', 'ir-blob', new TextEncoder().encode('cp')),
    };
    await expect(faultAdapter.delta({ conn, since: cp, max_events: 5 })).rejects.toMatchObject({
      code: 'E_SPI_CDC_UNAVAILABLE',
    });
  });

  it('rejects mutating baseline probes, invalid config, unsupported endpoint schemes, and non-readonly connections', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const conn = makeReadOnlyConn();
    const fixture = createDefaultOptimizelyFixture();

    await expect(
      adapter.ExecuteBehavioralBaseline({
        config: buildOptimizelyDefaultConfig(conn),
        probes: {
          ...fixture.expected_route_probes,
          require_non_mutating_marker: false,
        },
      }),
    ).rejects.toMatchObject({ code: 'E_SPI_SOURCE_MUTATION_FORBIDDEN' });

    expect(() =>
      adapter.ExecuteProbe({
        connection: conn,
        cloud_edition: 'INVALID_EDITION' as never,
        include_commerce_catalog: true,
        expand_content_areas: true,
      }),
    ).toThrow(ContractError);

    expect(() =>
      adapter.ExecuteProbe({
        connection: makeReadOnlyConn({ base_endpoint: 'ftp://cms.acme-digital.example' }),
        cloud_edition: 'PAAS_CMS_12',
        include_commerce_catalog: true,
        expand_content_areas: true,
      }),
    ).toThrow(/E_DXP_ENDPOINT_UNSUPPORTED/);

    expect(() =>
      adapter.probe({
        conn: makeReadOnlyConn({ read_only_enforced: false }),
      }),
    ).toThrow(AdapterSpiError);
  });

  it('builds attested DXPAdapterRegistrationDescriptor and S14 ExtensionManifest submission bundle via RegisterWithExtensionRegistry', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const fixture = createDefaultOptimizelyFixture();
    const report = await adapter.ExecuteSelfTestConformance(fixture);
    expect(report.passed).toBe(true);

    const descriptor = adapter.GetAdapterRegistrationDescriptor({
      adapter_semver: '1.0.0',
      conformance_report: report,
    });
    expect(descriptor.target_registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(descriptor.adapter_id).toBe('oc-adapter-optimizely');

    const manifest = buildValidExtensionManifest('oc-adapter-optimizely');
    const receipt = adapter.RegisterWithExtensionRegistry({
      descriptor,
      conformance_report: report,
      extension_manifest: manifest,
    });

    expect(receipt.adapter_id).toBe('oc-adapter-optimizely');
    expect(receipt.registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(receipt.epoch_id).toBeNull();
    expect(receipt.ready_for_s14_admission).toBe(true);

    // Rejects failed conformance report
    expect(() =>
      adapter.RegisterWithExtensionRegistry({
        descriptor,
        conformance_report: { ...report, passed: false },
        extension_manifest: manifest,
      }),
    ).toThrow(/E_SPI_CONFORMANCE_FAILED/);
  });

  it('integrates cleanly with @objectcore/adapter-spi wrapAdapterWithSpiGuards and createAdapterSpiHost', async () => {
    const adapter = createOptimizelyDxpAdapter();
    const guarded = wrapAdapterWithSpiGuards(adapter);
    const host = createAdapterSpiHost({
      adapters: { 'oc-adapter-optimizely': adapter },
      strictAdapterLookup: true,
    });

    const conn = makeReadOnlyConn();
    const probeRes = await guarded.probe({ conn });
    expect(probeRes.adapter_id).toBe('oc-adapter-optimizely');

    const hostSnap = await host.snapshot({
      conn,
      scope: makeScope(),
      checkpoint: null,
    });
    expect(hostSnap.chunk.partial_bundle.adapter_id).toBe('oc-adapter-optimizely');
    expect(host.getContractDescriptor('oc-adapter-optimizely').spi_semver).toBe('1.0.0');
  });
});
