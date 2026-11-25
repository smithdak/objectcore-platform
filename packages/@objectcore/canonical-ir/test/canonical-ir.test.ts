import { describe, expect, it } from 'vitest';
import {
  ContractError,
  type IRBehavioralTraceBundle,
  type IRBundle,
  type IRDigest,
  type IRRouteEntry,
} from '@objectcore/ir-contracts';
import {
  blake3_256,
  canonicalizeCborV1,
  canonicalizeJsonV1Text,
  compareRouteEntries,
  createCanonicalIRService,
  type RegisteredCodec,
} from '../src/index.js';

const ZERO_HEX = '0'.repeat(64);
const SAMPLE_SHA256_A = 'a'.repeat(64);
const SAMPLE_SHA256_B = 'b'.repeat(64);
const SAMPLE_SHA256_C = 'c'.repeat(64);
const SAMPLE_PHASH = '0123456789abcdef';

function makeDigest(domain: IRDigest['domain'], hex = SAMPLE_SHA256_A, alg: IRDigest['alg'] = 'blake3-256'): IRDigest {
  return { alg, domain, digest_hex: hex };
}

function makeValidEightDomainBundle(
  service = createCanonicalIRService(),
  alg: 'blake3-256' | 'sha2-256' = 'blake3-256'
): IRBundle {
  const draft: IRBundle = {
    bundle_hash: makeDigest('ir-bundle', ZERO_HEX, alg),
    ir_version: '1.0.0',
    adapter_id: 'oc-adapter-generic-test',
    snapshot_epoch: { iso8601_utc: '2026-11-25T09:00:00Z', epoch_ms: 1795597200000 },
    fidelity_tier: 'full_ast',
    schemas: [
      {
        schema_id: 'oc:ir:schema:00000000000000000000000000000001',
        logical_name: 'BasePage',
        version: '1.0.0',
        inheritance_parent_ids: [],
        composition_mixin_ids: [],
        fields: [
          {
            field_name: 'title',
            field_type: {
              kind: 'Refinement',
              base: { kind: 'Primitive', primitive: 'string' },
              predicates: [
                {
                  predicate_kind: 'length_max',
                  expression: 'len <= 120',
                  error_message: 'Title too long',
                },
              ],
            },
            required: true,
            localized: true,
            shared_across_versions: false,
            default_value: null,
            deprecation_note: null,
          },
          {
            field_name: 'vendor_custom_bag',
            field_type: {
              kind: 'UnknownType',
              source_token: 'custom_rich_blob_v9',
            },
            required: false,
            localized: false,
            shared_across_versions: true,
            default_value: null,
            deprecation_note: null,
          },
        ],
        unknown_fields: { custom_schema_ext: 'preserved_v1' },
      },
    ],
    entities: [
      {
        entity_id: 'oc:ir:entity:00000000000000000000000000000001',
        schema_id: 'oc:ir:schema:00000000000000000000000000000001',
        canonical_slug: '/home',
        version_id: 'v1',
        lifecycle_state_ref: 'oc:ir:wfstate:00000000000000000000000000000002',
        is_fallback_shared: true,
        localized_fields: {
          'en-US': { title: 'Home Page' },
          'fr-FR': { title: 'Accueil' },
        },
        shared_fields: { featured: true },
        parent_entity_id: null,
        unknown_fields: { legacy_flag: 42 },
      },
    ],
    compositions: [
      {
        tree_id: 'oc:ir:comp:00000000000000000000000000000001',
        target_entity_id: 'oc:ir:entity:00000000000000000000000000000001',
        scope_locale: 'en-US',
        channel_hint: 'web',
        root_slots: {
          main: [
            {
              node_id: 'oc:ir:cnode:00000000000000000000000000000001',
              slot_name: 'main',
              order_index: 0,
              component_intent: {
                component_name: 'HeroBanner',
                intent_category: 'hero',
                prop_schema_ref: 'oc:ir:schema:00000000000000000000000000000001',
              },
              props: {
                heading: { value_type: 'string', value: 'Welcome' },
              },
              data_bindings: [
                {
                  target_prop: 'heading',
                  source_entity_id: 'oc:ir:entity:00000000000000000000000000000001',
                  source_field_path: 'localized_fields.title',
                  transform_expr: null,
                },
              ],
              purity: 'pure_data',
              residual_template_ast_or_markup: null,
              children: [
                {
                  node_id: 'oc:ir:cnode:00000000000000000000000000000002',
                  slot_name: 'cta',
                  order_index: 1,
                  component_intent: {
                    component_name: 'LegacyWidget',
                    intent_category: 'interactive',
                    prop_schema_ref: null,
                  },
                  props: {},
                  data_bindings: [],
                  purity: 'hybrid',
                  residual_template_ast_or_markup: {
                    fragment_hash: makeDigest('ir-blob', SAMPLE_SHA256_B, alg),
                    media_type: 'text/html',
                    source_dialect_hint: 'generic-template',
                    raw_payload_ref: {
                      blob_id: 'blob-frag-1',
                      content_digest: makeDigest('ir-blob', SAMPLE_SHA256_B, alg),
                      byte_length: 128,
                      media_type: 'text/html',
                      storage_scheme: 'cas-blob',
                    },
                    extracted_free_variables: ['ctaLabel'],
                    side_effect_markers: [],
                    liftable_confidence: 0.75,
                  },
                  children: [],
                  personalization_policy_ref: 'oc:ir:policy:00000000000000000000000000000001',
                  unknown_fields: {},
                },
              ],
              personalization_policy_ref: null,
              unknown_fields: { custom_slot_hint: 'preserved' },
            },
          ],
        },
      },
    ],
    experience_policies: [
      {
        policy_id: 'oc:ir:policy:00000000000000000000000000000001',
        target_scope: {
          scope_kind: 'composition_node',
          target_node_id: 'oc:ir:cnode:00000000000000000000000000000002',
          slot_name: 'cta',
        },
        evaluation_mode: 'first_match',
        decision_tree: {
          node_id: 'branch-1',
          predicate: {
            kind: 'GeoFence',
            country: 'US',
          },
          on_true: {
            node_id: 'leaf-us',
            action: { kind: 'RenderVariant', variant_id: 'us-cta' },
            priority: 10,
          },
          on_false: {
            node_id: 'leaf-default',
            action: { kind: 'NoOp' },
            priority: 0,
          },
        },
        default_action: { kind: 'NoOp' },
        unknown_fields: { policy_note: 'open_variant_ok' },
      },
    ],
    workflows: [
      {
        workflow_id: 'oc:ir:wf:00000000000000000000000000000001',
        name: 'EditorialReview',
        initial_state_id: 'oc:ir:wfstate:00000000000000000000000000000001',
        states: [
          {
            state_id: 'oc:ir:wfstate:00000000000000000000000000000001',
            name: 'Draft',
            is_terminal: false,
            is_published_equivalent: false,
            auto_actions: [],
          },
          {
            state_id: 'oc:ir:wfstate:00000000000000000000000000000002',
            name: 'Published',
            is_terminal: true,
            is_published_equivalent: true,
            auto_actions: ['oc:ir:effect:00000000000000000000000000000001'],
          },
        ],
        transitions: [
          {
            transition_id: 'oc:ir:wftr:00000000000000000000000000000001',
            from_state_id: 'oc:ir:wfstate:00000000000000000000000000000001',
            to_state_id: 'oc:ir:wfstate:00000000000000000000000000000002',
            trigger_name: 'publish',
            allowed_role_ids: ['oc:ir:idpol:00000000000000000000000000000001'],
            guard_predicates: [],
            side_effect_refs: ['oc:ir:effect:00000000000000000000000000000001'],
            requires_comment: false,
          },
        ],
        in_flight_instances: [
          {
            instance_id: 'inst-1',
            target_entity_id: 'oc:ir:entity:00000000000000000000000000000001',
            entity_revision: 'rev-1',
            current_state_id: 'oc:ir:wfstate:00000000000000000000000000000001',
            entered_at: { iso8601_utc: '2026-11-25T08:00:00Z', epoch_ms: 1795593600000 },
            assigned_principal_refs: ['editor@example.com'],
            pending_approvals: 1,
            payload_digest: makeDigest('ir-blob', SAMPLE_SHA256_C, alg),
          },
        ],
        unknown_fields: {},
      },
    ],
    routes: {
      table_id: 'oc:ir:routes:00000000000000000000000000000001',
      host_bindings: [
        {
          host_pattern: 'www.example.com',
          scheme: 'https',
          port: null,
          default_locale: 'en-US',
          root_entity_id: 'oc:ir:entity:00000000000000000000000000000001',
          site_key: 'main',
        },
      ],
      entries: [
        {
          route_id: 'oc:ir:route:00000000000000000000000000000001',
          host_pattern: 'www.example.com',
          path_pattern: '/home',
          query_matchers: {},
          locale: 'en-US',
          precedence_rank: 10,
          specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
          disposition: 'Serve200',
          target_entity_id: 'oc:ir:entity:00000000000000000000000000000001',
          redirect_target_url: null,
          status_code: 200,
          canonical_url: 'https://www.example.com/home',
          hreflang_alternates: { 'fr-FR': 'https://www.example.com/fr/accueil' },
          preserve_query_string: true,
        },
        {
          route_id: 'oc:ir:route:00000000000000000000000000000002',
          host_pattern: 'www.example.com',
          path_pattern: '/old-home',
          query_matchers: {},
          locale: 'en-US',
          precedence_rank: 20,
          specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
          disposition: 'Redirect3xx',
          target_entity_id: null,
          redirect_target_url: '/home',
          status_code: 301,
          canonical_url: null,
          hreflang_alternates: {},
          preserve_query_string: true,
        },
      ],
      unknown_fields: {},
    },
    assets: [
      {
        asset_id: 'oc:ir:asset:00000000000000000000000000000001',
        sha256_hex: SAMPLE_SHA256_A,
        phash_hex: SAMPLE_PHASH,
        byte_length: 2048,
        mime_type: 'image/webp',
        filename: 'hero.webp',
        width_px: 1200,
        height_px: 630,
        duration_ms: null,
        focal_rect: { x_norm: 0.25, y_norm: 0.2, width_norm: 0.5, height_norm: 0.6 },
        localized_metadata: {
          'en-US': {
            alt_text: 'Hero image',
            title: 'Hero',
            caption: null,
            copyright: 'Example Corp',
          },
        },
        content_blob_ref: {
          blob_id: 'blob-asset-1',
          content_digest: makeDigest('ir-blob', SAMPLE_SHA256_A, 'sha2-256'),
          byte_length: 2048,
          media_type: 'image/webp',
          storage_scheme: 'cas-blob',
        },
        usage_edges: [
          {
            source_node_id: 'oc:ir:entity:00000000000000000000000000000001',
            field_path: 'shared_fields.hero',
            crop_preset: '16:9',
          },
        ],
        unknown_fields: {},
      },
    ],
    identity_policies: [
      {
        policy_id: 'oc:ir:idpol:00000000000000000000000000000001',
        subject_kind: 'role',
        external_role_name: 'publisher',
        oidc_mapping: {
          issuer_hint: 'https://idp.example.com',
          claim_key: 'roles',
          claim_values: ['publisher', 'admin'],
          suggested_capability_class: 'publisher',
        },
        abac_rules: [
          {
            resource_selector: 'entity:*',
            allowed_actions: ['read', 'update', 'publish'],
            condition: null,
            effect: 'allow',
          },
        ],
        privilege_scope_summary: 'Publish approved content',
        unknown_fields: {},
      },
    ],
    side_effects: [
      {
        effect_id: 'oc:ir:effect:00000000000000000000000000000001',
        kind: 'search_index',
        name: 'SiteSearchIndex',
        trigger_binding: 'on_publish',
        endpoint_descriptor: {
          method: 'POST',
          target_url_or_path: '/internal/index',
          auth_mode: 'vault://search/api-token',
        },
        search_schema: {
          index_name: 'pages_v1',
          analyzer_kind: 'standard',
          tokenized_fields: ['title'],
          facet_fields: ['locale'],
          boost_weights: { title: 2.0 },
          synonym_sets: { home: ['landing', 'start'] },
        },
        form_schema: null,
        pii_classification: 'none',
        idempotency_hint: 'read_only_probe',
        quarantined_opaque: null,
        unknown_fields: {},
      },
    ],
    provenance_index: {
      'oc:ir:entity:00000000000000000000000000000001': {
        source_system_kind: 'generic-web',
        source_locator: 'https://legacy.example.com/home',
        source_revision: 'rev-1',
        source_hash: makeDigest('ir-blob', SAMPLE_SHA256_C, alg),
        extracted_at: { iso8601_utc: '2026-11-25T09:00:00Z', epoch_ms: 1795597200000 },
        fidelity_tier: 'full_ast',
        confidence_score: 0.99,
        extraction_notes: ['clean extraction'],
      },
    },
    dangling_refs: [],
    unknown_extensions: { custom_v1_ext: { enabled: true, tags: ['alpha', 'beta'] } },
  };

  draft.bundle_hash = service.ComputeIRBundleHash({ alg, bundle: draft });
  return draft;
}

describe('@objectcore/canonical-ir (S10 OC-CTR-IR-001 & OC-CTR-IR-002)', () => {
  it('computes official BLAKE3-256 vectors including empty and multi-chunk (>1024B) inputs', () => {
    expect(blake3_256(new Uint8Array(0))).toBe(
      'af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262'
    );
    // Official BLAKE3 vector for 3-byte input [0, 1, 2]
    expect(blake3_256(new Uint8Array([0, 1, 2]))).toBe(
      'e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f'
    );
    // Official BLAKE3 vector for 1025-byte sequence i % 251 (2 chunks, triggers parent tree merge)
    const seq1025 = new Uint8Array(1025);
    for (let i = 0; i < seq1025.length; i++) seq1025[i] = i % 251;
    expect(blake3_256(seq1025)).toBe(
      'd00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444'
    );
  });

  it('validates a complete 8-domain IRBundle and verifies referential closure', () => {
    const service = createCanonicalIRService();
    const bundle = makeValidEightDomainBundle(service);

    const report = service.ValidateIRBundle({ bundle, strict_dangling_blocking: false });
    expect(report.valid).toBe(true);
    expect(report.violations).toEqual([]);
    expect(report.warnings).toEqual([]);
    expect(report.bundle_hash).toEqual(bundle.bundle_hash);

    const closure = service.CheckReferentialClosure(bundle);
    expect(closure.closed).toBe(true);
    expect(closure.unresolved_ids).toEqual([]);
    expect(closure.declared_dangling_count).toBe(0);
  });

  it('produces order-invariant hashes across shuffled domains and map keys', () => {
    const service = createCanonicalIRService();
    const bundleA = makeValidEightDomainBundle(service);
    const bundleB = structuredClone(bundleA);

    // Reverse routes entries and localized_fields map insertion order
    bundleB.routes.entries = [...bundleB.routes.entries].reverse();
    bundleB.workflows[0].states = [...bundleB.workflows[0].states].reverse();
    bundleB.entities[0].localized_fields = {
      'fr-FR': { title: 'Accueil' },
      'en-US': { title: 'Home Page' },
    };

    const hashA = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: bundleA });
    const hashB = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: bundleB });
    expect(hashA).toEqual(hashB);

    const shaA = service.ComputeIRBundleHash({ alg: 'sha2-256', bundle: bundleA });
    const shaB = service.ComputeIRBundleHash({ alg: 'sha2-256', bundle: bundleB });
    expect(shaA).toEqual(shaB);
    expect(shaA.alg).toBe('sha2-256');
    expect(shaA.domain).toBe('ir-bundle');
    expect(shaA.digest_hex).not.toBe(hashA.digest_hex);
  });

  it('computes canonical behavioral trace hashes via OC-CANON-CBOR-v1', () => {
    const service = createCanonicalIRService();
    const traceA: IRBehavioralTraceBundle = {
      bundle_hash: makeDigest('ir-trace', ZERO_HEX),
      ir_version: '1.0.0',
      captured_at: { iso8601_utc: '2026-11-25T09:00:00Z', epoch_ms: 1795597200000 },
      source_base_url: 'https://www.example.com',
      traces: {
        'GET|/home||anon|en-US|desktop_1440': {
          request: {
            method: 'GET',
            url: 'https://www.example.com/home',
            sanitized_headers: { accept: 'text/html', 'accept-language': 'en-US' },
            body_digest: null,
          },
          status: 200,
          headers: { 'content-type': 'text/html', 'cache-control': 'public' },
          redirect_chain: [],
          rendered_dom_digest: makeDigest('ir-blob', SAMPLE_SHA256_B),
          rendered_dom_snapshot: {
            blob_id: 'dom-1',
            content_digest: makeDigest('ir-blob', SAMPLE_SHA256_B),
            byte_length: 512,
            media_type: 'text/html',
            storage_scheme: 'cas-blob',
          },
          semantic_extract: {
            title: 'Home Page',
            meta_description: 'Welcome',
            canonical_url: 'https://www.example.com/home',
            hreflang_links: { 'en-US': 'https://www.example.com/home' },
            headings_outline: ['h1:Home Page'],
            json_ld_blocks: [{ '@type': 'WebPage', name: 'Home' }],
            aria_landmarks: ['main', 'navigation'],
            internal_links: ['/about'],
          },
          persona_matrix_outcomes: [
            {
              persona_id: 'anon',
              matched_policy_id: null,
              observed_variant_digest: makeDigest('ir-blob', SAMPLE_SHA256_C),
              vary_headers: ['Accept-Language', 'Cookie'],
            },
          ],
          synthetic_probe_results: [],
          probe_error: null,
        },
      },
      unknown_extensions: { trace_ext: 'v1' },
    };

    const traceB = structuredClone(traceA);
    traceB.traces['GET|/home||anon|en-US|desktop_1440'].persona_matrix_outcomes[0].vary_headers.reverse();
    traceB.traces['GET|/home||anon|en-US|desktop_1440'].headers = {
      'cache-control': 'public',
      'content-type': 'text/html',
    };

    const dA = service.ComputeBehavioralTraceHash(traceA);
    const dB = service.ComputeBehavioralTraceHash(traceB);
    expect(dA.domain).toBe('ir-trace');
    expect(dA).toEqual(dB);
  });

  it('rejects non-NFC strings, unescaped __oc_codec_v keys, and digest mismatches', () => {
    const service = createCanonicalIRService();

    // Unescaped __oc_codec_v key in unknown_extensions
    const codecKeyBundle = makeValidEightDomainBundle(service);
    codecKeyBundle.unknown_extensions = { __oc_codec_v2_illegal: true };
    codecKeyBundle.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: codecKeyBundle });
    const codecReport = service.ValidateIRBundle({ bundle: codecKeyBundle, strict_dangling_blocking: false });
    expect(codecReport.valid).toBe(false);
    expect(codecReport.violations.some((v) => v.error_code === 'E_IR_CANONICAL_ENCODING_FAILED')).toBe(true);

    // Non-NFC string (e + combining acute accent)
    const nonNfcBundle = makeValidEightDomainBundle(service);
    nonNfcBundle.entities[0].shared_fields = { label: 'Cafe\u0301' };
    const nfcReport = service.ValidateIRBundle({ bundle: nonNfcBundle, strict_dangling_blocking: false });
    expect(nfcReport.valid).toBe(false);
    expect(nfcReport.violations.some((v) => v.error_code === 'E_IR_CANONICAL_ENCODING_FAILED')).toBe(true);

    // Tampered bundle_hash
    const tampered = makeValidEightDomainBundle(service);
    tampered.bundle_hash = makeDigest('ir-bundle', 'f'.repeat(64));
    const hashReport = service.ValidateIRBundle({ bundle: tampered, strict_dangling_blocking: false });
    expect(hashReport.valid).toBe(false);
    expect(hashReport.violations.some((v) => v.error_code === 'E_IR_DIGEST_MISMATCH')).toBe(true);
  });

  it('enforces INV-IR-003..INV-IR-010 across all domains and dangling_refs policies', () => {
    const service = createCanonicalIRService();

    // 1. Undeclared dangling ref
    const undeclared = makeValidEightDomainBundle(service);
    undeclared.entities[0].schema_id = 'oc:ir:schema:missing';
    undeclared.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: undeclared });
    const undeclaredRep = service.ValidateIRBundle({ bundle: undeclared, strict_dangling_blocking: false });
    expect(undeclaredRep.valid).toBe(false);
    expect(undeclaredRep.violations.some((v) => v.error_code === 'E_IR_DANGLING_REF_UNDECLARED')).toBe(true);

    // Declared WARN dangling ref passes when strict_dangling_blocking=false, fails when true
    undeclared.dangling_refs.push({
      referencing_node_id: undeclared.entities[0].entity_id,
      referencing_field: 'schema_id',
      missing_target_id: 'oc:ir:schema:missing',
      source_locator_hint: 'legacy-template-missing',
      severity: 'WARN',
    });
    undeclared.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: undeclared });
    expect(service.CheckReferentialClosure(undeclared).closed).toBe(true);
    const warnRep = service.ValidateIRBundle({ bundle: undeclared, strict_dangling_blocking: false });
    expect(warnRep.valid).toBe(true);
    expect(warnRep.warnings.length).toBe(1);
    const strictRep = service.ValidateIRBundle({ bundle: undeclared, strict_dangling_blocking: true });
    expect(strictRep.valid).toBe(false);
    expect(strictRep.violations.some((v) => v.error_code === 'E_IR_DANGLING_REF_UNDECLARED')).toBe(true);

    // 2. INV-IR-004 Purity violation
    const badPurity = makeValidEightDomainBundle(service);
    badPurity.compositions[0].root_slots.main[0].children[0].residual_template_ast_or_markup = null;
    badPurity.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: badPurity });
    expect(
      service.ValidateIRBundle({ bundle: badPurity, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_PURITY_INVARIANT_VIOLATED');

    // 3. INV-IR-005 Policy not total
    const partialPolicy = makeValidEightDomainBundle(service);
    (partialPolicy.experience_policies[0].decision_tree as unknown as Record<string, unknown>).on_false = null;
    partialPolicy.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: partialPolicy });
    expect(
      service.ValidateIRBundle({ bundle: partialPolicy, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_POLICY_NOT_TOTAL');

    // 4. INV-IR-006 Workflow orphan state
    const orphanWf = makeValidEightDomainBundle(service);
    orphanWf.workflows[0].states.push({
      state_id: 'oc:ir:wfstate:00000000000000000000000000000099',
      name: 'UnreachableArchive',
      is_terminal: true,
      is_published_equivalent: false,
      auto_actions: [],
    });
    orphanWf.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: orphanWf });
    expect(
      service.ValidateIRBundle({ bundle: orphanWf, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_WORKFLOW_ORPHAN_STATE');

    // 5. INV-IR-007 Ambiguous route & redirect cycle & specificity ranking
    const badRoutes = makeValidEightDomainBundle(service);
    const dupRoute: IRRouteEntry = {
      ...badRoutes.routes.entries[0],
      route_id: 'oc:ir:route:00000000000000000000000000000099',
    };
    badRoutes.routes.entries.push(dupRoute);
    badRoutes.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: badRoutes });
    expect(
      service.ValidateIRBundle({ bundle: badRoutes, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_ROUTE_AMBIGUOUS');

    const cycleRoutes = makeValidEightDomainBundle(service);
    cycleRoutes.routes.entries = [
      {
        ...cycleRoutes.routes.entries[1],
        route_id: 'oc:ir:route:a',
        path_pattern: '/a',
        redirect_target_url: '/b',
      },
      {
        ...cycleRoutes.routes.entries[1],
        route_id: 'oc:ir:route:b',
        path_pattern: '/b',
        redirect_target_url: '/a',
      },
    ];
    cycleRoutes.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: cycleRoutes });
    expect(
      service.ValidateIRBundle({ bundle: cycleRoutes, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_ROUTE_REDIRECT_CYCLE');

    // Verify route specificity ordering: exact host beats wildcard host
    const exactHostEntry: IRRouteEntry = { ...dupRoute, host_pattern: 'www.example.com', route_id: 'r1' };
    const wildcardHostEntry: IRRouteEntry = { ...dupRoute, host_pattern: '*.example.com', route_id: 'r0' };
    expect(compareRouteEntries(exactHostEntry, wildcardHostEntry)).toBeLessThan(0);

    // 6. INV-IR-008 Asset digest invalid & focal rect out of bounds
    const badAsset = makeValidEightDomainBundle(service);
    badAsset.assets[0].sha256_hex = SAMPLE_SHA256_B; // mismatches content_blob_ref sha2-256
    badAsset.assets[0].focal_rect = { x_norm: 0.6, y_norm: 0.2, width_norm: 0.5, height_norm: 0.5 };
    badAsset.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: badAsset });
    const assetCodes = service.ValidateIRBundle({ bundle: badAsset, strict_dangling_blocking: false }).violations.map(
      (v) => v.error_code
    );
    expect(assetCodes).toContain('E_IR_ASSET_DIGEST_INVALID');
    expect(assetCodes).toContain('E_IR_FOCAL_RECT_OUT_OF_BOUNDS');

    // 7. INV-IR-009 / INV-IR-010 Secret leak detection
    const secretLeak = makeValidEightDomainBundle(service);
    secretLeak.side_effects[0].endpoint_descriptor.auth_mode = 'Bearer sk_live_secret1234567890';
    secretLeak.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: secretLeak });
    expect(
      service.ValidateIRBundle({ bundle: secretLeak, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_SECRET_LEAK_DETECTED');
  });

  it('satisfies Codec Laws C1 and C2 with bit-identical round-trip and preserves unknown_extensions & UnknownType', () => {
    const service = createCanonicalIRService();
    const v1Bundle = makeValidEightDomainBundle(service);

    // Law C1: Downgrade(Upgrade(v1)) == v1 bit-identical
    const c1Report = service.VerifyCodecRoundTrip({ bundle: v1Bundle, target_version: '2.0.0' });
    expect(c1Report.lossless).toBe(true);
    expect(c1Report.original_hash).toEqual(c1Report.roundtrip_hash);
    expect(c1Report.lossy_downgrade_fields).toEqual([]);

    const upgraded = service.UpgradeIRBundle({
      bundle_bytes: canonicalizeJsonV1Text(v1Bundle),
      from_version: '1.0.0',
      to_version: '2.0.0',
    });
    expect(upgraded.transformed_bundle.ir_version).toBe('2.0.0');
    expect(upgraded.transformed_bundle.unknown_extensions).toEqual(v1Bundle.unknown_extensions);
    expect(upgraded.transformed_bundle.schemas[0].unknown_fields).toEqual(v1Bundle.schemas[0].unknown_fields);
    expect(upgraded.transformed_bundle.schemas[0].fields[1].field_type).toEqual({
      kind: 'UnknownType',
      source_token: 'custom_rich_blob_v9',
    });

    // Upgraded v2 bundle still passes ValidateIRBundle cleanly
    expect(
      service.ValidateIRBundle({ bundle: upgraded.transformed_bundle, strict_dangling_blocking: false }).valid
    ).toBe(true);

    // Law C2: Upgrade(Downgrade(v2)) == v2 bit-identical, stashing V2-only fields under __oc_codec_v*
    const v2BundleWithExtra = structuredClone(upgraded.transformed_bundle) as IRBundle & Record<string, unknown>;
    v2BundleWithExtra.v2_epoch_feature = { mode: 'hypergraph-direct', weight: 1.5 };
    v2BundleWithExtra.bundle_hash = service.ComputeIRBundleHash({
      alg: 'blake3-256',
      bundle: v2BundleWithExtra,
    });

    const downgraded = service.DowngradeIRBundle({
      bundle_bytes: canonicalizeJsonV1Text(v2BundleWithExtra),
      from_version: '2.0.0',
      to_version: '1.0.0',
    });
    expect(downgraded.transformed_bundle.ir_version).toBe('1.0.0');
    expect(
      Object.keys(downgraded.transformed_bundle.unknown_extensions).some((k) => k.startsWith('__oc_codec_v'))
    ).toBe(true);
    expect(downgraded.transformed_bundle.unknown_extensions.custom_v1_ext).toEqual(
      v1Bundle.unknown_extensions.custom_v1_ext
    );

    const c2Report = service.VerifyCodecRoundTrip({
      bundle: v2BundleWithExtra,
      target_version: '1.0.0',
    });
    expect(c2Report.lossless).toBe(true);
    expect(c2Report.original_hash).toEqual(c2Report.roundtrip_hash);

    // Bit-identical CBOR verification
    const reUpgraded = service.UpgradeIRBundle({
      bundle_bytes: canonicalizeJsonV1Text(downgraded.transformed_bundle),
      from_version: '1.0.0',
      to_version: '2.0.0',
    });
    expect(canonicalizeCborV1(reUpgraded.transformed_bundle)).toEqual(canonicalizeCborV1(v2BundleWithExtra));
  });

  it('rejects unregistered codecs and throws E_IR_CODEC_ROUNDTRIP_LOSS on undeclared loss', () => {
    const service = createCanonicalIRService();
    const v1Bundle = makeValidEightDomainBundle(service);

    expect(() =>
      service.UpgradeIRBundle({
        bundle_bytes: canonicalizeJsonV1Text(v1Bundle),
        from_version: '1.0.0',
        to_version: '99.0.0',
      })
    ).toThrowError(ContractError);

    try {
      service.VerifyCodecRoundTrip({ bundle: v1Bundle, target_version: '99.0.0' });
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_IR_CODEC_UNREGISTERED');
    }

    // Register a deliberately lossy codec without declaring lossy_downgrade_fields
    const brokenCodec: RegisteredCodec = {
      codec_id: 'broken-v2-to-v3',
      from_version: '2.0.0',
      to_version: '3.0.0',
      bidirectional: true,
      lossy_downgrade_fields: [],
      upgrade: (b) => ({ ...structuredClone(b), ir_version: '3.0.0' }),
      downgrade: (b) => {
        const out = structuredClone(b);
        out.unknown_extensions = {}; // silently drops unknown_extensions!
        out.ir_version = '2.0.0';
        return out;
      },
    };
    service.registerCodec(brokenCodec);

    const v2Bundle = service.UpgradeIRBundle({
      bundle_bytes: canonicalizeJsonV1Text(v1Bundle),
      from_version: '1.0.0',
      to_version: '2.0.0',
    }).transformed_bundle;

    let caught: unknown;
    try {
      service.VerifyCodecRoundTrip({ bundle: v2Bundle, target_version: '3.0.0' });
    } catch (err) {
      caught = err;
    }
    expect(caught).toBeInstanceOf(ContractError);
    expect((caught as ContractError).code).toBe('E_IR_CODEC_ROUNDTRIP_LOSS');

    // Also test declared lossy_downgrade_fields returns lossless: false without throwing
    const declaredLossyCodec: RegisteredCodec = {
      codec_id: 'declared-lossy-v2-to-v4',
      from_version: '2.0.0',
      to_version: '4.0.0',
      bidirectional: true,
      lossy_downgrade_fields: ['unknown_extensions'],
      upgrade: (b) => ({ ...structuredClone(b), ir_version: '4.0.0' }),
      downgrade: (b) => {
        const out = structuredClone(b);
        out.unknown_extensions = {};
        out.ir_version = '2.0.0';
        return out;
      },
    };
    service.registerCodec(declaredLossyCodec);
    const lossyReport = service.VerifyCodecRoundTrip({ bundle: v2Bundle, target_version: '4.0.0' });
    expect(lossyReport.lossless).toBe(false);
    expect(lossyReport.lossy_downgrade_fields).toEqual(['unknown_extensions']);
  });

  it('supports multi-hop codec chaining and preserves open variants verbatim', () => {
    const service = createCanonicalIRService();
    const v1Bundle = makeValidEightDomainBundle(service);
    // Use open string-tagged discriminants outside UnknownType
    v1Bundle.experience_policies[0].target_scope.scope_kind = 'custom_edge_slot_variant_x';
    v1Bundle.schemas[0].fields[0].field_type = {
      kind: 'Refinement',
      base: { kind: 'Primitive', primitive: 'string' },
      predicates: [
        {
          predicate_kind: 'custom_decidable_charset_v2',
          expression: 'ascii_only',
          error_message: null,
        },
      ],
    };
    v1Bundle.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: v1Bundle });

    const v2ToV3: RegisteredCodec = {
      codec_id: 'oc-ir-codec-v2-to-v3',
      from_version: '2.0.0',
      to_version: '3.0.0',
      bidirectional: true,
      lossy_downgrade_fields: [],
      upgrade: (b) => ({ ...structuredClone(b), ir_version: '3.0.0' }),
      downgrade: (b) => ({ ...structuredClone(b), ir_version: '2.0.0' }),
    };
    service.registerCodec(v2ToV3);

    const chainedReport = service.VerifyCodecRoundTrip({ bundle: v1Bundle, target_version: '3.0.0' });
    expect(chainedReport.lossless).toBe(true);
    expect(chainedReport.original_hash).toEqual(chainedReport.roundtrip_hash);

    const up3 = service.UpgradeIRBundle({
      bundle_bytes: canonicalizeJsonV1Text(v1Bundle),
      from_version: '1.0.0',
      to_version: '3.0.0',
    });
    expect(up3.transformed_bundle.experience_policies[0].target_scope.scope_kind).toBe(
      'custom_edge_slot_variant_x'
    );
  });

  it('catches PEM secret leaks in identity_policies, OpaquePredicate missing fallback, and invalid form side effects', () => {
    const service = createCanonicalIRService();

    const pemBundle = makeValidEightDomainBundle(service);
    pemBundle.identity_policies[0].unknown_fields = {
      exported_key: '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
    };
    pemBundle.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: pemBundle });
    expect(
      service.ValidateIRBundle({ bundle: pemBundle, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_SECRET_LEAK_DETECTED');

    const badOpaquePred = makeValidEightDomainBundle(service);
    badOpaquePred.experience_policies[0].decision_tree = {
      node_id: 'branch-opaque',
      predicate: {
        predicate_id: 'oc:ir:opred:1',
        fragment_ref: {
          fragment_hash: makeDigest('ir-blob', SAMPLE_SHA256_B),
          media_type: 'text/plain',
          source_dialect_hint: 'custom',
          raw_payload_ref: {
            blob_id: 'b1',
            content_digest: makeDigest('ir-blob', SAMPLE_SHA256_B),
            byte_length: 10,
            media_type: 'text/plain',
            storage_scheme: 'cas-blob',
          },
          extracted_free_variables: [],
          side_effect_markers: [],
          liftable_confidence: 0.1,
        },
        fallback_result: 'not-a-boolean' as unknown as boolean,
        eval_timeout_ms: 50,
      },
      on_true: { node_id: 'l1', action: { kind: 'NoOp' }, priority: 1 },
      on_false: { node_id: 'l2', action: { kind: 'NoOp' }, priority: 0 },
    };
    badOpaquePred.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: badOpaquePred });
    expect(
      service.ValidateIRBundle({ bundle: badOpaquePred, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_POLICY_NOT_TOTAL');

    const badForm = makeValidEightDomainBundle(service);
    badForm.side_effects[0].kind = 'form_submission';
    badForm.side_effects[0].search_schema = null;
    badForm.side_effects[0].form_schema = null;
    badForm.bundle_hash = service.ComputeIRBundleHash({ alg: 'blake3-256', bundle: badForm });
    expect(
      service.ValidateIRBundle({ bundle: badForm, strict_dangling_blocking: false }).violations.map((v) => v.error_code)
    ).toContain('E_IR_CANONICAL_ENCODING_FAILED');
  });
});
