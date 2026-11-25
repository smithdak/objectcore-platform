import {
  AuditZeroVendorLeakage,
  createAdapterSpiHost,
  runAdapterConformanceSuite,
} from '@objectcore/adapter-spi';
import { ValidateIRBundle } from '@objectcore/canonical-ir';
import type { ExtensionManifest } from '@objectcore/decision-contracts';
import { computeExtensionManifestDigest } from '@objectcore/extension-registry';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type ConnectionSpec,
  type RouteProbeSet,
  type ScopeFilter,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import {
  GenericDiscoveryMode_VARIANTS,
  OC_CTR_DXP_004_METADATA,
  type GenericDiscoveryMode,
} from '@objectcore/protocol-contracts';
import { describe, expect, it } from 'vitest';
import {
  GENERIC_WEB_ADAPTER_ID,
  GENERIC_WEB_ADAPTER_SEMVER,
  createGenericWebDxpAdapter,
} from '../src/index.js';

function makeReadOnlyConn(
  mode: GenericDiscoveryMode = 'HEADLESS_DOM_CRAWL',
  overrides: Partial<ConnectionSpec> = {},
): ConnectionSpec {
  return {
    connection_id: `conn-generic-${mode.toLowerCase()}`,
    adapter_id: GENERIC_WEB_ADAPTER_ID,
    base_endpoint: 'https://portal.example.com',
    auth_secret_ref: 'vault://objectcore/generic-web-readonly-token',
    environment_kind: 'prod_readonly',
    read_only_enforced: true,
    probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
    max_concurrency: 4,
    rate_limit_rps: 10,
    timeout_ms: 5000,
    extension_config: {
      discovery_mode: mode,
    },
    ...overrides,
  };
}

function makeProbeSet(): RouteProbeSet {
  return {
    probe_set_id: 'generic-web-probes-v1',
    routes: [
      { path: '/home', query: '', locales: ['en-US'] },
      { path: '/contact', query: '', locales: ['en-US'] },
      { path: '/search', query: 'q=objectcore', locales: ['en-US'] },
    ],
    persona_profiles: [
      { persona_id: 'anonymous', headers: {}, geo_country: null },
      { persona_id: 'eu_visitor', headers: { 'X-Geo-Country': 'DE' }, geo_country: 'DE' },
    ],
    synthetic_form_probes: [
      {
        effect_id: 'oc:ir:side_effects:contact-form',
        endpoint_path: '/api/contact',
        sample_payload: { email: 'probe@example.com' },
        require_non_mutating_marker: true,
      },
    ],
    synthetic_search_probes: [
      {
        effect_id: 'oc:ir:side_effects:site-search',
        query_text: 'objectcore',
        top_k: 5,
      },
    ],
    viewport_profiles: ['desktop_1440', 'mobile_390'],
    require_non_mutating_marker: true,
  };
}

function makeFixture(overrides: Partial<SyntheticFixtureSpec> = {}): SyntheticFixtureSpec {
  return {
    fixture_id: 'fixture-generic-web-001',
    ir_version: '1.0.0',
    expected_domains: [...IRDomainKind_VARIANTS],
    source_mock_bundle_ref: {
      blob_id: 'mock-generic-web-bundle',
      content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'b'.repeat(64) },
      byte_length: 256,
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
    site_keys: ['default'],
    path_prefixes: ['/'],
    locales: ['en-US'],
    include_domains: [...IRDomainKind_VARIANTS],
    modified_after: null,
    max_items_per_chunk: 500,
    ...overrides,
  };
}

describe('@objectcore/dxp-generic-web (OC-CTR-DXP-004 & OC-CTR-SPI-001)', () => {
  it.each(GenericDiscoveryMode_VARIANTS)(
    'passes black-box ConformanceHarness across all 8 domains in %s mode with zero vendor leakage',
    async (mode) => {
      const adapter = createGenericWebDxpAdapter({ defaultDiscoveryMode: mode });
      const conn = makeReadOnlyConn(mode);
      const fixture = makeFixture({ fixture_id: `fixture-${mode.toLowerCase()}` });

      const report = await runAdapterConformanceSuite(adapter, {
        conn,
        fixture,
        ctx: { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
      });

      expect(report.passed).toBe(true);
      expect(report.determinism_check_passed).toBe(true);
      expect(report.checkpoint_resume_passed).toBe(true);
      expect(report.zero_vendor_leakage_passed).toBe(true);
      expect(report.read_only_safety_passed).toBe(true);
      expect(report.failures).toEqual([]);
      expect(report.fault_injection_results).toHaveLength(5);
      expect(report.fault_injection_results.every((f) => f.passed)).toBe(true);
      for (const domain of IRDomainKind_VARIANTS) {
        expect(report.domain_coverage_matrix[domain]).toBe('PASS');
      }

      // Verify manifest declares supports_cdc: false and expected fidelity_tier
      const manifest = adapter.probe({ conn });
      expect(manifest.supports_cdc).toBe(false);
      expect(manifest.fidelity_tier).toBe(
        mode === 'HEADLESS_DOM_CRAWL' ? 'crawl_assisted' : 'api_projection',
      );

      // Verify all 8 domains are non-empty in snapshot
      const snap = await adapter.snapshot({ conn, scope: makeScope(), checkpoint: null });
      const bundle = snap.chunk.partial_bundle;
      expect(bundle.schemas.length).toBeGreaterThan(0);
      expect(bundle.entities.length).toBeGreaterThan(0);
      expect(bundle.compositions.length).toBeGreaterThan(0);
      expect(bundle.experience_policies.length).toBeGreaterThan(0);
      expect(bundle.workflows.length).toBeGreaterThan(0);
      expect(bundle.routes.entries.length).toBeGreaterThan(0);
      expect(bundle.assets.length).toBeGreaterThan(0);
      expect(bundle.identity_policies.length).toBeGreaterThan(0);
      expect(bundle.side_effects.length).toBeGreaterThan(0);

      const irVal = ValidateIRBundle({ bundle, strict_dangling_blocking: false });
      expect(irVal.valid).toBe(true);
      expect(
        AuditZeroVendorLeakage({ bundle, trace_bundle: null, manifest }),
      ).toEqual({ clean: true, leaked_paths: [] });
    },
  );

  it('passes black-box ConformanceHarness with multi-chunk pagination and checkpoint resumption', async () => {
    const adapter = createGenericWebDxpAdapter({ defaultDiscoveryMode: 'HEADLESS_DOM_CRAWL' });
    const conn = makeReadOnlyConn('HEADLESS_DOM_CRAWL');
    const report = await runAdapterConformanceSuite(adapter, {
      conn,
      fixture: makeFixture(),
      scope: makeScope({ max_items_per_chunk: 1 }),
      ctx: { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });

    expect(report.passed).toBe(true);
    expect(report.determinism_check_passed).toBe(true);
    expect(report.checkpoint_resume_passed).toBe(true);
    expect(report.zero_vendor_leakage_passed).toBe(true);
    expect(report.failures).toEqual([]);
  });

  it('registers cleanly into createAdapterSpiHost() and enforces read-only & zero-leakage SPI guards', async () => {
    const adapter = createGenericWebDxpAdapter();
    const host = createAdapterSpiHost({
      adapters: { [GENERIC_WEB_ADAPTER_ID]: adapter },
      strictAdapterLookup: true,
    });

    const conn = makeReadOnlyConn('OPENAPI_REST');
    const selfTest = await host.selfTestConformance({ fixture: makeFixture() });
    expect(selfTest.passed).toBe(true);
    expect(selfTest.zero_vendor_leakage_passed).toBe(true);

    // Non-readonly ConnectionSpec rejected
    await expect(
      Promise.resolve().then(() => host.probe({ conn: { ...conn, read_only_enforced: false } })),
    ).rejects.toMatchObject({ code: 'E_SPI_AUTH_INSUFFICIENT_READONLY' });

    // Delta emits polling_watermark monotonic events
    const snap = await host.snapshot({ conn, scope: makeScope(), checkpoint: null });
    const deltaRes = await host.delta({ conn, since: snap.next_checkpoint, max_events: 5 });
    expect(deltaRes.cdc_mode_used).toBe('polling_watermark');
    expect(deltaRes.events.length).toBeGreaterThan(0);
    expect(deltaRes.events[0]!.sequence_num).toBeGreaterThan(snap.next_checkpoint.sequence_num);
  });

  it('respects robots.txt Disallow rules, quarantines SPA/CAPTCHA fragments, and records blocked assets in dangling_refs', async () => {
    const conn = makeReadOnlyConn('HEADLESS_DOM_CRAWL');
    const adapter = createGenericWebDxpAdapter({
      sourcesByConnectionId: {
        [conn.connection_id]: {
          discovery_mode: 'HEADLESS_DOM_CRAWL',
          base_url: 'https://portal.example.com',
          robots_txt: 'User-agent: *\nDisallow: /private/\nAllow: /\nCrawl-delay: 1',
          sitemap_xml:
            '<urlset><url><loc>https://portal.example.com/public</loc><lastmod>2026-01-02T00:00:00Z</lastmod></url></urlset>',
          dom_pages: [
            {
              url: 'https://portal.example.com/public',
              path: '/public',
              locale: 'en-US',
              status: 200,
              html: `<html><head><title>Public</title></head><body>
                <main><div id="root"></div><form action="/submit" method="POST"><div class="g-recaptcha"></div><input name="email" required /></form></main>
              </body></html>`,
              blocked_asset_urls: ['https://cdn-blocked.example.net/secret.png'],
            },
            {
              url: 'https://portal.example.com/private/admin',
              path: '/private/admin',
              locale: 'en-US',
              status: 200,
              html: '<html><head><title>Private</title></head><body><main>Secret</main></body></html>',
            },
          ],
        },
      },
    });

    const snap = await adapter.snapshot({ conn, scope: makeScope(), checkpoint: null });
    const bundle = snap.chunk.partial_bundle;
    const paths = bundle.routes.entries.map((r) => r.path_pattern);
    expect(paths).toContain('/public');
    expect(paths).not.toContain('/private/admin');

    // SPA root quarantined as opaque_imperative
    const mainNodes = bundle.compositions[0]!.root_slots.main!;
    expect(mainNodes[0]!.purity).toBe('opaque_imperative');
    expect(mainNodes[0]!.residual_template_ast_or_markup?.source_dialect_hint).toBe('generic-dom-spa');

    // CAPTCHA form quarantined as non_probing OpaqueFragment
    const captchaForm = bundle.side_effects.find((se) => se.kind === 'form_submission');
    expect(captchaForm?.idempotency_hint).toBe('non_probing');
    expect(captchaForm?.quarantined_opaque?.source_dialect_hint).toBe('generic-dom-captcha-form');

    // Blocked external asset recorded in dangling_refs
    expect(bundle.dangling_refs.length).toBe(1);
    expect(bundle.dangling_refs[0]!.severity).toBe('WARN');

    const validation = ValidateIRBundle({ bundle, strict_dangling_blocking: false });
    expect(validation.valid).toBe(true);
  });

  it('verifies bounded 5-fault degradation at runtime via faultSimulators', async () => {
    const conn = makeReadOnlyConn('HEADLESS_DOM_CRAWL');
    const baseAdapter = createGenericWebDxpAdapter();
    const snap = await baseAdapter.snapshot({ conn, scope: makeScope(), checkpoint: null });

    const report = await runAdapterConformanceSuite(baseAdapter, {
      conn,
      fixture: makeFixture(),
      faultSimulators: {
        rate_limit_429: async () => {
          const a = createGenericWebDxpAdapter({ simulateFault: 'rate_limit_429' });
          try {
            await a.snapshot({ conn, scope: makeScope(), checkpoint: null });
            return { fault_kind: 'rate_limit_429', passed: false, observed_error_code: null, notes: 'Expected E_SPI_RATE_LIMITED' };
          } catch (err: unknown) {
            const code = (err as { code?: string }).code ?? null;
            return { fault_kind: 'rate_limit_429', passed: code === 'E_SPI_RATE_LIMITED', observed_error_code: code, notes: 'Verified 429 backoff exhaustion' };
          }
        },
        auth_expiry: async () => {
          const a = createGenericWebDxpAdapter({ simulateFault: 'auth_expiry' });
          try {
            await a.snapshot({ conn, scope: makeScope(), checkpoint: null });
            return { fault_kind: 'auth_expiry', passed: false, observed_error_code: null, notes: 'Expected E_SPI_AUTH_EXPIRED' };
          } catch (err: unknown) {
            const code = (err as { code?: string }).code ?? null;
            return { fault_kind: 'auth_expiry', passed: code === 'E_SPI_AUTH_EXPIRED', observed_error_code: code, notes: 'Verified single refresh expiry' };
          }
        },
        partial_chunk: async () => {
          const a = createGenericWebDxpAdapter({ simulateFault: 'partial_chunk' });
          const partial = await a.snapshot({ conn, scope: makeScope(), checkpoint: null });
          return {
            fault_kind: 'partial_chunk',
            passed: partial.chunk.warnings.length > 0 && partial.chunk.partial_bundle.entities.length > 0,
            observed_error_code: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
            notes: 'Verified partial chunk preserved on hydration timeout',
          };
        },
        unliftable_fragment: async () => {
          const hasOpaque = snap.chunk.partial_bundle.compositions.some((c) =>
            Object.values(c.root_slots).some((nodes) =>
              nodes.some((n) => n.purity === 'opaque_imperative' && n.residual_template_ast_or_markup !== null),
            ),
          );
          return {
            fault_kind: 'unliftable_fragment',
            passed: hasOpaque,
            observed_error_code: null,
            notes: 'Verified SPA/opaque DOM quarantined into OpaqueFragment',
          };
        },
        cdc_gap: async () => {
          const a = createGenericWebDxpAdapter({ simulateFault: 'cdc_gap' });
          try {
            await a.delta({ conn, since: snap.next_checkpoint, max_events: 5 });
            return { fault_kind: 'cdc_gap', passed: false, observed_error_code: null, notes: 'Expected E_SPI_CDC_UNAVAILABLE' };
          } catch (err: unknown) {
            const code = (err as { code?: string }).code ?? null;
            return { fault_kind: 'cdc_gap', passed: code === 'E_SPI_CDC_UNAVAILABLE', observed_error_code: code, notes: 'Verified CDC gap degradation' };
          }
        },
      },
    });

    expect(report.passed).toBe(true);
    expect(report.fault_injection_results.every((f) => f.passed)).toBe(true);
  });

  it('implements all 7 OcCtrDxp004Contract operations and builds a valid S14 OC-REG-DXP-ADAPTER submission receipt', async () => {
    const adapter = createGenericWebDxpAdapter({ defaultDiscoveryMode: 'OPENAPI_REST' });

    // Check all metadata operations exist on adapter
    for (const op of OC_CTR_DXP_004_METADATA.operations) {
      expect(typeof (adapter as unknown as Record<string, unknown>)[op.name]).toBe('function');
    }

    const config = {
      connection: makeReadOnlyConn('OPENAPI_REST'),
      discovery_mode: 'OPENAPI_REST' as const,
      respect_robots_txt: true,
      max_crawl_depth: 3,
      sitemap_urls: ['https://portal.example.com/sitemap.xml'],
    };

    const probeManifest = adapter.ExecuteProbe(config);
    expect(probeManifest.adapter_id).toBe(GENERIC_WEB_ADAPTER_ID);

    const snap = await adapter.ExecuteSnapshot({
      config,
      scope: makeScope(),
      checkpoint: null,
    });
    expect(snap.chunk.partial_bundle.schemas.length).toBeGreaterThan(0);

    const delta = await adapter.ExecuteDelta({
      config,
      since: snap.next_checkpoint,
      max_events: 10,
    });
    expect(delta.cdc_mode_used).toBe('polling_watermark');

    const baseline = await adapter.ExecuteBehavioralBaseline({
      config,
      probes: makeProbeSet(),
    });
    expect(Object.keys(baseline.traces).length).toBeGreaterThan(0);

    const conformanceReport = await adapter.ExecuteSelfTestConformance(makeFixture());
    expect(conformanceReport.passed).toBe(true);

    const descriptor = adapter.GetAdapterRegistrationDescriptor({
      adapter_semver: GENERIC_WEB_ADAPTER_SEMVER,
      conformance_report: conformanceReport,
    });
    expect(descriptor.target_registry_family).toBe('OC-REG-DXP-ADAPTER');

    const unsignedManifest: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
      extension_id: GENERIC_WEB_ADAPTER_ID,
      family: 'OC-REG-DXP-ADAPTER',
      target_layer: 3,
      target_ring: 'L3-adapter-ring',
      semver: GENERIC_WEB_ADAPTER_SEMVER,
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
      ],
      lattice_scope: {
        brand: { mode: 'ALL', values: [] },
        region: { mode: 'ALL', values: [] },
        locale: { mode: 'ALL', values: [] },
        channel: { mode: 'ALL', values: [] },
      },
      artifact_digest: {
        alg: 'blake3-256',
        domain: 'proposal',
        digest_hex: conformanceReport.report_digest.digest_hex,
      },
      author_principal: {
        principal_class: 'AUTONOMOUS_AGENT',
        id: 'principal-s18-adapter-author',
        key_id: 'key-s18-author',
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

    const manifestDigest = computeExtensionManifestDigest(unsignedManifest, 'blake3-256');
    const extensionManifest: ExtensionManifest = {
      ...unsignedManifest,
      manifest_digest: manifestDigest,
      author_signature: {
        sig_alg: 'ed25519',
        key_id: 'key-s18-author',
        key_epoch: 1,
        signature_hex: 'c'.repeat(128),
      },
    };

    const receipt = adapter.RegisterWithExtensionRegistry({
      descriptor,
      conformance_report: conformanceReport,
      extension_manifest: extensionManifest,
    });

    expect(receipt.ready_for_s14_admission).toBe(true);
    expect(receipt.registry_family).toBe('OC-REG-DXP-ADAPTER');
    expect(receipt.adapter_id).toBe(GENERIC_WEB_ADAPTER_ID);
  });

  it('supports injectable read-only fetchFn discovery with zero ambient network calls', async () => {
    const fetchedUrls: string[] = [];
    const adapter = createGenericWebDxpAdapter({
      defaultDiscoveryMode: 'HEADLESS_DOM_CRAWL',
      fetchFn: async (url, init) => {
        fetchedUrls.push(`${init.method}:${url}`);
        if (url.endsWith('/robots.txt')) {
          return { status: 200, headers: {} as Record<string, string>, bodyText: 'User-agent: *\nAllow: /' };
        }
        if (url.endsWith('/sitemap.xml')) {
          return {
            status: 200,
            headers: {} as Record<string, string>,
            bodyText: '<urlset><url><loc>https://fetch.example.com/about</loc></url></urlset>',
          };
        }
        return {
          status: 200,
          headers: { etag: '"about-1"' } as Record<string, string>,
          bodyText: '<html><head><title>About Us</title></head><body><main><h1>About</h1></main></body></html>',
        };
      },
    });

    const conn = makeReadOnlyConn('HEADLESS_DOM_CRAWL', {
      base_endpoint: 'https://fetch.example.com',
    });
    const snap = await adapter.snapshot({ conn, scope: makeScope(), checkpoint: null });
    expect(fetchedUrls).toEqual([
      'GET:https://fetch.example.com/robots.txt',
      'GET:https://fetch.example.com/sitemap.xml',
      'GET:https://fetch.example.com/about',
    ]);
    expect(snap.chunk.partial_bundle.routes.entries.some((r) => r.path_pattern === '/about')).toBe(true);
  });
});
