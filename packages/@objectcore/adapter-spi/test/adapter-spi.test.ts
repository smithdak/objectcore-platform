import { createCanonicalIRService, ComputeIRBundleHash } from '@objectcore/canonical-ir';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type Checkpoint,
  type ConnectionSpec,
  type OcCtrSpi001Contract,
  type RouteProbeSet,
  type ScopeFilter,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import { HARNESS_ID, verifyContractImplementations } from '@objectcore/ir-contracts/harness';
import { describe, expect, it } from 'vitest';
import {
  AdapterSpiError,
  AuditZeroVendorLeakage,
  ReferenceSpiAdapter,
  RunConformanceSuite,
  assertZeroVendorLeakage,
  buildDeterministicReferenceBundle,
  checkCheckpointMonotonicity,
  createAdapterSpiHost,
  runAdapterConformanceSuite,
  validateDeltaMonotonicity,
  validateSnapshotCheckpointTransition,
} from '../src/index.js';

function makeReadOnlyConn(adapterId = 'test-dxp-adapter'): ConnectionSpec {
  return {
    connection_id: `conn-${adapterId}`,
    adapter_id: adapterId,
    base_endpoint: 'https://readonly.dxp.example.com',
    auth_secret_ref: 'vault://objectcore/dxp-readonly-token',
    environment_kind: 'prod_readonly',
    read_only_enforced: true,
    probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
    max_concurrency: 4,
    rate_limit_rps: 10,
    timeout_ms: 5000,
    extension_config: {},
  };
}

function makeProbeSet(): RouteProbeSet {
  return {
    probe_set_id: 'probes-default',
    routes: [{ path: '/home', query: '', locales: ['en-US'] }],
    persona_profiles: [{ persona_id: 'anonymous', headers: {}, geo_country: null }],
    synthetic_form_probes: [
      {
        effect_id: 'oc:ir:side_effects:contact',
        endpoint_path: '/api/contact',
        sample_payload: { email: 'probe@example.com' },
        require_non_mutating_marker: true,
      },
    ],
    synthetic_search_probes: [
      {
        effect_id: 'oc:ir:side_effects:search',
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
    fixture_id: 'fixture-spi-001',
    ir_version: '1.0.0',
    expected_domains: [...IRDomainKind_VARIANTS],
    source_mock_bundle_ref: {
      blob_id: 'mock-bundle-1',
      content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'a'.repeat(64) },
      byte_length: 128,
      media_type: 'application/json',
      storage_scheme: 'cas-blob',
    },
    expected_route_probes: makeProbeSet(),
    inject_faults: [...FaultInjectionKind_VARIANTS],
    ...overrides,
  };
}

function makeScope(): ScopeFilter {
  return {
    site_keys: ['default'],
    path_prefixes: ['/'],
    locales: ['en-US'],
    include_domains: [...IRDomainKind_VARIANTS],
    modified_after: null,
    max_items_per_chunk: 100,
  };
}

describe('@objectcore/adapter-spi (OC-CTR-SPI-001 & OC-CTR-SPI-002)', () => {
  it('passes black-box ConformanceHarness on ReferenceSpiAdapter and multi-chunk adapter', async () => {
    const adapter = new ReferenceSpiAdapter('multi-chunk-adapter');
    const conn = makeReadOnlyConn('multi-chunk-adapter');
    const baseBundle = buildDeterministicReferenceBundle('multi-chunk-adapter');

    const chunk1Bundle = {
      ...baseBundle,
      entities: [],
      compositions: [],
      experience_policies: [],
      workflows: [],
      routes: {
        ...baseBundle.routes,
        host_bindings: [],
        entries: [],
      },
      assets: [],
    };
    chunk1Bundle.bundle_hash = ComputeIRBundleHash({ alg: 'blake3-256', bundle: chunk1Bundle });

    const multiChunkAdapter: OcCtrSpi001Contract = {
      probe: (input) => adapter.probe(input),
      snapshot(input, ctx) {
        if (!input.checkpoint) {
          const cp1: Checkpoint = {
            adapter_id: input.conn.adapter_id,
            cursor_token: 'cursor-page-1',
            sequence_num: 1,
            partition_key: 'default',
            source_watermark: { iso8601_utc: '2026-01-01T00:00:00.000Z', epoch_ms: 1767225600000 },
            state_digest: chunk1Bundle.bundle_hash,
          };
          return {
            chunk: {
              chunk_index: 0,
              is_final: false,
              partial_bundle: chunk1Bundle,
              checkpoint: cp1,
              warnings: [],
            },
            next_checkpoint: cp1,
            has_more: true,
          };
        }
        const cp2: Checkpoint = {
          adapter_id: input.conn.adapter_id,
          cursor_token: 'cursor-page-2',
          sequence_num: 2,
          partition_key: 'default',
          source_watermark: { iso8601_utc: '2026-01-01T00:00:01.000Z', epoch_ms: 1767225601000 },
          state_digest: baseBundle.bundle_hash,
        };
        return {
          chunk: {
            chunk_index: 1,
            is_final: true,
            partial_bundle: baseBundle,
            checkpoint: cp2,
            warnings: [],
          },
          next_checkpoint: cp2,
          has_more: false,
        };
      },
      delta: (input, ctx) => adapter.delta(input, ctx),
      captureBehavioralBaseline: (input, ctx) => adapter.captureBehavioralBaseline(input, ctx),
      selfTestConformance: (input, ctx) => adapter.selfTestConformance(input, ctx),
    };

    const report = await runAdapterConformanceSuite(multiChunkAdapter, {
      conn,
      fixture: makeFixture(),
      ctx: { txTime: '2026-01-01T00:00:05.000Z', utcNowMs: 1767225605000 },
    });

    expect(report.passed).toBe(true);
    expect(report.determinism_check_passed).toBe(true);
    expect(report.checkpoint_resume_passed).toBe(true);
    expect(report.zero_vendor_leakage_passed).toBe(true);
    expect(report.read_only_safety_passed).toBe(true);
    expect(report.fault_injection_results).toHaveLength(5);
    expect(report.fault_injection_results.every((f) => f.passed)).toBe(true);
    expect(report.failures).toEqual([]);
  });

  it('fails black-box ConformanceHarness on non-deterministic replay, missing fault mode, and unguarded mutating probes', async () => {
    const ref = new ReferenceSpiAdapter('flaky-adapter');
    const conn = makeReadOnlyConn('flaky-adapter');
    let snapshotCalls = 0;

    const nonConformantAdapter: OcCtrSpi001Contract = {
      probe(input) {
        const m = ref.probe(input);
        return {
          ...m,
          supported_domains: m.supported_domains.filter((d) => d !== 'workflows'),
          declared_degradation_modes: m.declared_degradation_modes.filter((d) => d.fault_kind !== 'cdc_gap'),
        };
      },
      snapshot(input, ctx) {
        snapshotCalls++;
        const res = ref.snapshot(input, ctx);
        const mutated = {
          ...res.chunk.partial_bundle,
          entities: snapshotCalls === 1 ? res.chunk.partial_bundle.entities : [],
        };
        mutated.bundle_hash = ComputeIRBundleHash({ alg: 'blake3-256', bundle: mutated });
        return {
          ...res,
          chunk: { ...res.chunk, partial_bundle: mutated },
        };
      },
      delta: (input, ctx) => ref.delta(input, ctx),
      captureBehavioralBaseline(input, ctx) {
        // Deliberately bypasses validateCaptureBaselineInput so the harness catches unsafe probe acceptance
        return ref.captureBehavioralBaseline(
          {
            conn: { ...input.conn, probe_dry_run_headers: { 'X-Fake': '1' } },
            probes: {
              ...input.probes,
              require_non_mutating_marker: true,
              synthetic_form_probes: input.probes.synthetic_form_probes.map((p) => ({
                ...p,
                require_non_mutating_marker: true,
              })),
            },
          },
          ctx,
        );
      },
      selfTestConformance: (input, ctx) => ref.selfTestConformance(input, ctx),
    };

    const report = await runAdapterConformanceSuite(nonConformantAdapter, {
      conn,
      fixture: makeFixture(),
    });

    expect(report.passed).toBe(false);
    expect(report.determinism_check_passed).toBe(false);
    expect(report.read_only_safety_passed).toBe(false);
    expect(report.domain_coverage_matrix['workflows']).toBe('FAIL');
    expect(report.fault_injection_results.find((f) => f.fault_kind === 'cdc_gap')?.passed).toBe(false);
    expect(report.failures.some((f) => f.error_code === 'E_SPI_UNSUPPORTED_DOMAIN')).toBe(true);
    expect(report.failures.some((f) => f.error_code === 'E_SPI_SOURCE_MUTATION_FORBIDDEN')).toBe(true);
  });

  it('detects vendor-proprietary leakage outside unknown_fields/unknown_extensions while allowing quarantined fields', async () => {
    const adapter = new ReferenceSpiAdapter('clean-adapter');
    const conn = makeReadOnlyConn('clean-adapter');
    const manifest = adapter.probe({ conn });
    const cleanBundle = buildDeterministicReferenceBundle('clean-adapter');
    const traceBundle = adapter.captureBehavioralBaseline({ conn, probes: makeProbeSet() });

    // 1. Clean bundle + quarantined SourceProvenance + unknown_fields/unknown_extensions passes
    const cleanWithExtensions = {
      ...cleanBundle,
      unknown_extensions: { sitecore_raw_hint: 'allowed-inside-unknown_extensions' },
      entities: cleanBundle.entities.map((e) => ({
        ...e,
        unknown_fields: { umbraco_custom_prop: 'allowed-inside-unknown_fields' },
      })),
    };
    expect(AuditZeroVendorLeakage({ bundle: cleanWithExtensions, trace_bundle: traceBundle, manifest })).toEqual({
      clean: true,
      leaked_paths: [],
    });

    // 2. Vendor-proprietary property directly on IREntity or inside shared_fields is rejected
    const leakedBundle = {
      ...cleanBundle,
      entities: cleanBundle.entities.map((e) => ({
        ...e,
        sitecore_template_id: '{11111111-2222-3333-4444-555555555555}',
        shared_fields: {
          ...e.shared_fields,
          __Renderings: '<r></r>',
          legacy_ref: 'umb://document/abc123',
        },
      })),
    };
    const audit = AuditZeroVendorLeakage({
      bundle: leakedBundle,
      trace_bundle: traceBundle,
      manifest,
    });
    expect(audit.clean).toBe(false);
    expect(audit.leaked_paths).toContain('bundle.entities[0].sitecore_template_id');
    expect(audit.leaked_paths).toContain('bundle.entities[0].shared_fields.__Renderings');
    expect(audit.leaked_paths).toContain('bundle.entities[0].shared_fields.legacy_ref');

    expect(() =>
      assertZeroVendorLeakage({ bundle: leakedBundle, trace_bundle: null, manifest }, 'clean-adapter'),
    ).toThrowError(AdapterSpiError);

    try {
      assertZeroVendorLeakage({ bundle: leakedBundle, trace_bundle: null, manifest }, 'clean-adapter');
    } catch (err) {
      expect((err as AdapterSpiError).code).toBe('E_SPI_VENDOR_LEAKAGE_DETECTED');
    }

    // 3. ConformanceSuite rejects leaked bundle with E_SPI_VENDOR_LEAKAGE_DETECTED
    const snapshotChunk = adapter.snapshot({ conn, scope: makeScope(), checkpoint: null }).chunk;
    const leakedReport = RunConformanceSuite({
      adapter_descriptor: {
        target_registry_family: 'OC-REG-DXP-ADAPTER',
        adapter_id: 'clean-adapter',
        adapter_semver: '1.0.0',
        spi_contract_semver: '1.0.0',
        capability_manifest: manifest,
        conformance_report_digest: cleanBundle.bundle_hash,
      },
      fixture: makeFixture(),
      snapshot_chunks_a: [{ ...snapshotChunk, partial_bundle: leakedBundle }],
      snapshot_chunks_b: [{ ...snapshotChunk, partial_bundle: leakedBundle }],
      delta_events: [],
      trace_bundle: traceBundle,
    });
    expect(leakedReport.passed).toBe(false);
    expect(leakedReport.zero_vendor_leakage_passed).toBe(false);
    expect(leakedReport.failures.some((f) => f.error_code === 'E_SPI_VENDOR_LEAKAGE_DETECTED')).toBe(true);

    // 4. createAdapterSpiHost() blocks leaked adapter snapshot output at runtime
    const host = createAdapterSpiHost({
      adapters: {
        'leaking-adapter': {
          probe: (input) => ({ ...adapter.probe(input), adapter_id: 'leaking-adapter' }),
          snapshot(input, ctx) {
            const res = adapter.snapshot(input, ctx);
            return {
              ...res,
              chunk: {
                ...res.chunk,
                partial_bundle: {
                  ...res.chunk.partial_bundle,
                  entities: res.chunk.partial_bundle.entities.map((e) => ({
                    ...e,
                    vendor_leaked_key: 'bad',
                  })),
                },
              },
            };
          },
          delta: (input, ctx) => adapter.delta(input, ctx),
          captureBehavioralBaseline: (input, ctx) => adapter.captureBehavioralBaseline(input, ctx),
          selfTestConformance: (input, ctx) => adapter.selfTestConformance(input, ctx),
        },
      },
    });
    await expect(
      host.snapshot({ conn: makeReadOnlyConn('leaking-adapter'), scope: makeScope(), checkpoint: null }),
    ).rejects.toMatchObject({ code: 'E_SPI_VENDOR_LEAKAGE_DETECTED' });
  });

  it('enforces checkpoint monotonicity and zero-privilege read-only guards', async () => {
    const host = createAdapterSpiHost();
    const conn = makeReadOnlyConn('reference-spi-adapter');

    // Rejects non-readonly ConnectionSpec
    await expect(
      Promise.resolve().then(() => host.probe({ conn: { ...conn, read_only_enforced: false } })),
    ).rejects.toMatchObject({ code: 'E_SPI_AUTH_INSUFFICIENT_READONLY' });

    // Rejects inline secret in auth_secret_ref
    await expect(
      Promise.resolve().then(() => host.probe({ conn: { ...conn, auth_secret_ref: 'Bearer super-secret-token' } })),
    ).rejects.toMatchObject({ code: 'E_SPI_AUTH_INSUFFICIENT_READONLY' });

    // Rejects mutating SyntheticFormProbe
    await expect(
      Promise.resolve().then(() =>
        host.captureBehavioralBaseline({
          conn,
          probes: {
            ...makeProbeSet(),
            synthetic_form_probes: [
              {
                effect_id: 'oc:ir:side_effects:unsafe',
                endpoint_path: '/submit',
                sample_payload: { x: '1' },
                require_non_mutating_marker: false,
              },
            ],
          },
        }),
      ),
    ).rejects.toMatchObject({ code: 'E_SPI_SOURCE_MUTATION_FORBIDDEN' });

    // Checkpoint monotonicity checks
    const cp1: Checkpoint = {
      adapter_id: 'a1',
      cursor_token: 'c1',
      sequence_num: 1,
      partition_key: 'default',
      source_watermark: { iso8601_utc: '2026-01-01T00:00:01.000Z', epoch_ms: 1767225601000 },
      state_digest: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: 'a'.repeat(64) },
    };
    const cp2Regressed: Checkpoint = {
      ...cp1,
      cursor_token: 'c2',
      sequence_num: 1, // non-increasing!
    };
    expect(checkCheckpointMonotonicity([cp1, cp2Regressed]).valid).toBe(false);

    const refSnap = await host.snapshot({ conn, scope: makeScope(), checkpoint: null });
    expect(() =>
      validateSnapshotCheckpointTransition(
        { ...refSnap.next_checkpoint, sequence_num: 5, cursor_token: 'prev-5' },
        refSnap.chunk,
        refSnap.next_checkpoint,
        conn.adapter_id,
      ),
    ).toThrowError(/E_SPI_CHECKPOINT_INVALID/);

    const deltaRes = await host.delta({ conn, since: refSnap.next_checkpoint, max_events: 10 });
    expect(deltaRes.events).toHaveLength(1);
    expect(() =>
      validateDeltaMonotonicity(
        { ...refSnap.next_checkpoint, sequence_num: 99 },
        deltaRes,
        conn.adapter_id,
      ),
    ).toThrowError(/E_SPI_CHECKPOINT_INVALID/);

    // Built-in selfTestConformance passes deterministically
    const selfTest = await host.selfTestConformance({ fixture: makeFixture() });
    expect(selfTest.passed).toBe(true);
  });

  it('passes OC-HARNESS-IR-CONTRACTS verifyContractImplementations combining canonical-ir and adapter-spi', () => {
    const irService = createCanonicalIRService();
    const spiHost = createAdapterSpiHost();

    const result = verifyContractImplementations({
      'OC-CTR-IR-001': {
        ComputeIRBundleHash: (input) => irService.ComputeIRBundleHash(input as never),
        ValidateIRBundle: (input) => irService.ValidateIRBundle(input as never),
        CheckReferentialClosure: (input) => irService.CheckReferentialClosure(input as never),
      },
      'OC-CTR-IR-002': {
        ComputeBehavioralTraceHash: (input) => irService.ComputeBehavioralTraceHash(input as never),
        UpgradeIRBundle: (input) => irService.UpgradeIRBundle(input as never),
        DowngradeIRBundle: (input) => irService.DowngradeIRBundle(input as never),
        VerifyCodecRoundTrip: (input) => irService.VerifyCodecRoundTrip(input as never),
      },
      'OC-CTR-SPI-001': {
        probe: (input) => spiHost.probe(input as never),
        snapshot: (input) => spiHost.snapshot(input as never),
        delta: (input) => spiHost.delta(input as never),
        captureBehavioralBaseline: (input) => spiHost.captureBehavioralBaseline(input as never),
        selfTestConformance: (input) => spiHost.selfTestConformance(input as never),
      },
      'OC-CTR-SPI-002': {
        RunConformanceSuite: (input) => spiHost.RunConformanceSuite(input as never),
        AuditZeroVendorLeakage: (input) => spiHost.AuditZeroVendorLeakage(input as never),
      },
    });

    expect(result).toEqual({
      harnessId: HARNESS_ID,
      conformanceMode: 'property-based-fuzzer',
      passed: true,
      checkedContracts: 4,
      checkedOperations: 14,
      failures: [],
    });
  });
});
