import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
  canonicalizeCborV1,
  computeDomainDigest,
} from '@objectcore/canonical-ir';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type AdapterCapabilityManifest,
  type BehavioralTraceEntry,
  type CaptureBaselineInput,
  type Checkpoint,
  type ContractExecutionContext,
  type DeltaBatchResult,
  type DeltaInput,
  type IRBehavioralTraceBundle,
  type IRBundle,
  type IRDigest,
  type IRDomainKind,
  type OcCtrSpi001Contract,
  type ProbeInput,
  type SelfTestInput,
  type SnapshotChunkResult,
  type SnapshotInput,
  type TimestampUTC,
} from '@objectcore/ir-contracts';
import { runAdapterConformanceSuite } from './conformance.js';
import { validateCaptureBaselineInput, validateCheckpoint, validateConnectionSpec, validateScopeFilter } from './validation.js';

function makeZeroTimestamp(ctx?: ContractExecutionContext): TimestampUTC {
  const epochMs = ctx?.utcNowMs ?? (ctx?.txTime ? Date.parse(ctx.txTime) : 1767225600000);
  const iso = ctx?.txTime ?? new Date(epochMs).toISOString();
  return { iso8601_utc: iso, epoch_ms: epochMs };
}

function makeNodeId(domainSlug: string, seed: string): string {
  const digest = computeDomainDigest('blake3-256', 'ir-blob', new TextEncoder().encode(`${domainSlug}:${seed}`));
  return `oc:ir:${domainSlug}:${digest.digest_hex.slice(0, 32)}`;
}

function makeBlobDigest(content: string): IRDigest {
  return computeDomainDigest('sha2-256', 'ir-blob', new TextEncoder().encode(content));
}

export function buildDeterministicReferenceBundle(
  adapterId: string,
  irVersion = '1.0.0',
  ts: TimestampUTC = makeZeroTimestamp(),
): IRBundle {
  const schemaId = makeNodeId('schemas_content', 'article');
  const entityId = makeNodeId('schemas_content', 'home-article');
  const treeId = makeNodeId('compositions', 'home-tree');
  const compNodeId = makeNodeId('compositions', 'hero-node');
  const policyId = makeNodeId('experience_policies', 'default-policy');
  const workflowId = makeNodeId('workflows', 'editorial');
  const draftStateId = makeNodeId('workflows', 'state-draft');
  const pubStateId = makeNodeId('workflows', 'state-published');
  const transitionId = makeNodeId('workflows', 'tr-publish');
  const routeTableId = makeNodeId('routes', 'main-table');
  const routeId = makeNodeId('routes', 'home-route');
  const assetId = makeNodeId('assets', 'hero-image');
  const identityId = makeNodeId('identity_policies', 'editor-role');
  const formEffectId = makeNodeId('side_effects', 'contact-form');
  const searchEffectId = makeNodeId('side_effects', 'site-search');

  const assetDigest = makeBlobDigest('reference-hero-image-bytes');
  const wfPayloadDigest = makeBlobDigest('reference-workflow-payload');
  const provDigest = makeBlobDigest(`prov:${adapterId}`);

  const provenance = {
    source_system_kind: 'reference-spi',
    source_locator: 'ref://site/home',
    source_revision: 'rev-1',
    source_hash: provDigest,
    extracted_at: ts,
    fidelity_tier: 'full_ast' as const,
    confidence_score: 1,
    extraction_notes: ['deterministic reference fixture'],
  };

  const bundleWithoutHash: Omit<IRBundle, 'bundle_hash'> & { bundle_hash: IRDigest } = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
    ir_version: irVersion,
    adapter_id: adapterId,
    snapshot_epoch: ts,
    fidelity_tier: 'full_ast',
    schemas: [
      {
        schema_id: schemaId,
        logical_name: 'ArticlePage',
        version: '1.0.0',
        inheritance_parent_ids: [],
        composition_mixin_ids: [],
        fields: [
          {
            field_name: 'title',
            field_type: { kind: 'Primitive', primitive: 'string' },
            required: true,
            localized: true,
            shared_across_versions: false,
            default_value: null,
            deprecation_note: null,
          },
        ],
        unknown_fields: {},
      },
    ],
    entities: [
      {
        entity_id: entityId,
        schema_id: schemaId,
        canonical_slug: '/home',
        version_id: 'v1',
        lifecycle_state_ref: pubStateId,
        is_fallback_shared: true,
        localized_fields: { 'en-US': { title: 'ObjectCore Reference Home' } },
        shared_fields: { slug: 'home' },
        parent_entity_id: null,
        unknown_fields: {},
      },
    ],
    compositions: [
      {
        tree_id: treeId,
        target_entity_id: entityId,
        scope_locale: 'en-US',
        channel_hint: 'web',
        root_slots: {
          main: [
            {
              node_id: compNodeId,
              slot_name: 'main',
              order_index: 0,
              component_intent: {
                component_name: 'HeroBanner',
                intent_category: 'hero',
                prop_schema_ref: schemaId,
              },
              props: {
                heading: { value_type: 'string', value: 'Welcome' },
              },
              data_bindings: [
                {
                  target_prop: 'heading',
                  source_entity_id: entityId,
                  source_field_path: 'title',
                  transform_expr: null,
                },
              ],
              purity: 'pure_data',
              residual_template_ast_or_markup: null,
              children: [],
              personalization_policy_ref: policyId,
              unknown_fields: {},
            },
          ],
        },
      },
    ],
    experience_policies: [
      {
        policy_id: policyId,
        target_scope: {
          scope_kind: 'composition_node',
          target_node_id: compNodeId,
          slot_name: 'main',
        },
        evaluation_mode: 'first_match',
        decision_tree: {
          node_id: 'leaf-default',
          action: { kind: 'NoOp' },
          priority: 0,
        },
        default_action: { kind: 'NoOp' },
        unknown_fields: {},
      },
    ],
    workflows: [
      {
        workflow_id: workflowId,
        name: 'StandardEditorial',
        initial_state_id: draftStateId,
        states: [
          {
            state_id: draftStateId,
            name: 'Draft',
            is_terminal: false,
            is_published_equivalent: false,
            auto_actions: [],
          },
          {
            state_id: pubStateId,
            name: 'Published',
            is_terminal: true,
            is_published_equivalent: true,
            auto_actions: [],
          },
        ],
        transitions: [
          {
            transition_id: transitionId,
            from_state_id: draftStateId,
            to_state_id: pubStateId,
            trigger_name: 'publish',
            allowed_role_ids: [identityId],
            guard_predicates: [],
            side_effect_refs: [],
            requires_comment: false,
          },
        ],
        in_flight_instances: [
          {
            instance_id: 'wf-inst-1',
            target_entity_id: entityId,
            entity_revision: 'v1',
            current_state_id: pubStateId,
            entered_at: ts,
            assigned_principal_refs: ['role:editor'],
            pending_approvals: 0,
            payload_digest: wfPayloadDigest,
          },
        ],
        unknown_fields: {},
      },
    ],
    routes: {
      table_id: routeTableId,
      host_bindings: [
        {
          host_pattern: 'example.com',
          scheme: 'https',
          port: null,
          default_locale: 'en-US',
          root_entity_id: entityId,
          site_key: 'default',
        },
      ],
      entries: [
        {
          route_id: routeId,
          host_pattern: 'example.com',
          path_pattern: '/home',
          query_matchers: {},
          locale: 'en-US',
          precedence_rank: 0,
          specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
          disposition: 'Serve200',
          target_entity_id: entityId,
          redirect_target_url: null,
          status_code: 200,
          canonical_url: 'https://example.com/home',
          hreflang_alternates: { 'en-US': 'https://example.com/home' },
          preserve_query_string: false,
        },
      ],
      unknown_fields: {},
    },
    assets: [
      {
        asset_id: assetId,
        sha256_hex: assetDigest.digest_hex,
        phash_hex: '0f0f0f0f0f0f0f0f',
        byte_length: 26,
        mime_type: 'image/png',
        filename: 'hero.png',
        width_px: 1200,
        height_px: 630,
        duration_ms: null,
        focal_rect: { x_norm: 0.25, y_norm: 0.25, width_norm: 0.5, height_norm: 0.5 },
        localized_metadata: {
          'en-US': {
            alt_text: 'Hero graphic',
            title: 'Hero',
            caption: null,
            copyright: null,
          },
        },
        content_blob_ref: {
          blob_id: 'blob-hero-1',
          content_digest: assetDigest,
          byte_length: 26,
          media_type: 'image/png',
          storage_scheme: 'cas-blob',
        },
        usage_edges: [
          {
            source_node_id: entityId,
            field_path: 'shared_fields.hero',
            crop_preset: null,
          },
        ],
        unknown_fields: {},
      },
    ],
    identity_policies: [
      {
        policy_id: identityId,
        subject_kind: 'role',
        external_role_name: 'content_editor',
        oidc_mapping: {
          issuer_hint: 'https://idp.example.com',
          claim_key: 'roles',
          claim_values: ['editor'],
          suggested_capability_class: 'read_author',
        },
        abac_rules: [
          {
            resource_selector: 'entity:*',
            allowed_actions: ['read', 'update'],
            condition: null,
            effect: 'allow',
          },
        ],
        privilege_scope_summary: 'Read and author editorial content',
        unknown_fields: {},
      },
    ],
    side_effects: [
      {
        effect_id: formEffectId,
        kind: 'form_submission',
        name: 'ContactForm',
        trigger_binding: 'on_submit',
        endpoint_descriptor: {
          method: 'POST',
          target_url_or_path: '/api/contact',
          auth_mode: 'anonymous_dry_run',
        },
        search_schema: null,
        form_schema: {
          form_id: 'contact-v1',
          fields: [
            {
              field_name: 'email',
              field_type: { kind: 'Primitive', primitive: 'string' },
              required: true,
              localized: false,
              shared_across_versions: true,
              default_value: null,
              deprecation_note: null,
            },
          ],
          validation_rules: [],
          submit_actions: ['notify'],
          anti_spam_kind: 'honeypot',
        },
        pii_classification: 'moderate_contact',
        idempotency_hint: 'read_only_probe',
        quarantined_opaque: null,
        unknown_fields: {},
      },
      {
        effect_id: searchEffectId,
        kind: 'search_index',
        name: 'SiteSearch',
        trigger_binding: 'on_query',
        endpoint_descriptor: {
          method: 'GET',
          target_url_or_path: '/api/search',
          auth_mode: 'public_readonly',
        },
        search_schema: {
          index_name: 'pages',
          analyzer_kind: 'standard',
          tokenized_fields: ['title'],
          facet_fields: ['locale'],
          boost_weights: { title: 2 },
          synonym_sets: {},
        },
        form_schema: null,
        pii_classification: 'none',
        idempotency_hint: 'read_only_probe',
        quarantined_opaque: null,
        unknown_fields: {},
      },
    ],
    provenance_index: {
      [schemaId]: provenance,
      [entityId]: provenance,
      [treeId]: provenance,
      [policyId]: provenance,
      [workflowId]: provenance,
      [routeTableId]: provenance,
      [assetId]: provenance,
      [identityId]: provenance,
      [formEffectId]: provenance,
      [searchEffectId]: provenance,
    },
    dangling_refs: [],
    unknown_extensions: {},
  };

  const computedHash = ComputeIRBundleHash({ alg: 'blake3-256', bundle: bundleWithoutHash });
  return {
    ...bundleWithoutHash,
    bundle_hash: computedHash,
  };
}

/**
 * Deterministic zero-network reference implementation of OcCtrSpi001Contract
 * used for offline selfTestConformance and standalone SPI host verification.
 */
export class ReferenceSpiAdapter implements OcCtrSpi001Contract {
  private readonly defaultAdapterId: string;

  constructor(defaultAdapterId = 'reference-spi-adapter') {
    this.defaultAdapterId = defaultAdapterId;
  }

  probe(input: ProbeInput): AdapterCapabilityManifest {
    validateConnectionSpec(input.conn);
    return {
      adapter_id: input.conn.adapter_id,
      adapter_semver: '1.0.0',
      supported_ir_version: '1.0.0',
      supported_domains: [...IRDomainKind_VARIANTS],
      fidelity_tier: 'full_ast',
      supports_cdc: true,
      supports_bitemporal_history: true,
      supports_behavioral_probing: true,
      rate_limit_profile: {
        max_rps: input.conn.rate_limit_rps,
        burst: Math.max(1, Math.ceil(input.conn.rate_limit_rps)),
        retry_backoff_strategy: 'exponential-jitter-bounded',
      },
      declared_degradation_modes: FaultInjectionKind_VARIANTS.map((faultKind) => ({
        fault_kind: faultKind,
        fallback_behavior: `bounded-${faultKind}-fallback`,
        preserves_partial_bundle: true,
      })),
    };
  }

  snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): SnapshotChunkResult {
    validateConnectionSpec(input.conn);
    validateScopeFilter(input.scope, input.conn.adapter_id);
    if (input.checkpoint !== null) {
      validateCheckpoint(input.checkpoint, input.conn.adapter_id);
    }

    const ts = makeZeroTimestamp(ctx);
    const bundle = buildDeterministicReferenceBundle(input.conn.adapter_id, '1.0.0', ts);
    const nextSeq = (input.checkpoint?.sequence_num ?? 0) + 1;
    const checkpoint: Checkpoint = {
      adapter_id: input.conn.adapter_id,
      cursor_token: `cursor:${input.conn.adapter_id}:seq-${nextSeq}`,
      sequence_num: nextSeq,
      partition_key: 'default',
      source_watermark: ts,
      state_digest: bundle.bundle_hash,
    };

    return {
      chunk: {
        chunk_index: 0,
        is_final: true,
        partial_bundle: bundle,
        checkpoint,
        warnings: [],
      },
      next_checkpoint: checkpoint,
      has_more: false,
    };
  }

  delta(input: DeltaInput, ctx?: ContractExecutionContext): DeltaBatchResult {
    validateConnectionSpec(input.conn);
    validateCheckpoint(input.since, input.conn.adapter_id);
    const ts = makeZeroTimestamp(ctx);
    const nextSeq = input.since.sequence_num + 1;
    const targetNodeId = makeNodeId('schemas_content', 'home-article');
    const cpCursor = `cursor:${input.conn.adapter_id}:delta-${nextSeq}`;
    const cpDigest = computeDomainDigest(
      'blake3-256',
      'ir-blob',
      canonicalizeCborV1({ cursor: cpCursor, seq: nextSeq }),
    );

    const events =
      input.max_events > 0
        ? [
            {
              event_id: `evt-${input.conn.adapter_id}-${nextSeq}`,
              sequence_num: nextSeq,
              event_kind: 'Upsert' as const,
              occurred_at: ts,
              domain: 'schemas_content' as IRDomainKind,
              target_node_id: targetNodeId,
              updated_fragment_json: null,
              provenance: {
                source_system_kind: 'reference-spi',
                source_locator: 'ref://site/home',
                source_revision: `rev-${nextSeq}`,
                source_hash: cpDigest,
                extracted_at: ts,
                fidelity_tier: 'full_ast' as const,
                confidence_score: 1,
                extraction_notes: [],
              },
              checkpoint_cursor: cpCursor,
              checkpoint_digest: cpDigest,
            },
          ]
        : [];

    return {
      events,
      latest_checkpoint: {
        adapter_id: input.conn.adapter_id,
        cursor_token: cpCursor,
        sequence_num: events.length > 0 ? nextSeq : input.since.sequence_num,
        partition_key: input.since.partition_key,
        source_watermark: ts,
        state_digest: cpDigest,
      },
      cdc_mode_used: 'native_cdc',
    };
  }

  captureBehavioralBaseline(
    input: CaptureBaselineInput,
    ctx?: ContractExecutionContext,
  ): IRBehavioralTraceBundle {
    validateCaptureBaselineInput(input);
    const ts = makeZeroTimestamp(ctx);
    const traces: Record<string, BehavioralTraceEntry> = {};

    const routes =
      input.probes.routes.length > 0
        ? input.probes.routes
        : [{ path: '/home', query: '', locales: ['en-US'] }];

    for (const route of routes) {
      const locale = route.locales[0] ?? 'en-US';
      const viewport = input.probes.viewport_profiles[0] ?? 'desktop_1440';
      const persona = input.probes.persona_profiles[0]?.persona_id ?? 'anonymous';
      const key = `GET:${route.path}:${route.query}:${persona}:${locale}:${viewport}`;
      const domText = `<html><head><title>Home</title></head><body><main><h1>Welcome</h1></main></body></html>`;
      const domDigest = makeBlobDigest(domText);

      traces[key] = {
        request: {
          method: 'GET',
          url: `${input.conn.base_endpoint.replace(/\/$/, '')}${route.path}`,
          sanitized_headers: { accept: 'text/html' },
          body_digest: null,
        },
        status: 200,
        headers: { 'content-type': 'text/html; charset=utf-8' },
        redirect_chain: [],
        rendered_dom_digest: domDigest,
        rendered_dom_snapshot: {
          blob_id: `dom-${domDigest.digest_hex.slice(0, 12)}`,
          content_digest: domDigest,
          byte_length: domText.length,
          media_type: 'text/html',
          storage_scheme: 'cas-blob',
        },
        semantic_extract: {
          title: 'Home',
          meta_description: null,
          canonical_url: `${input.conn.base_endpoint.replace(/\/$/, '')}${route.path}`,
          hreflang_links: { [locale]: `${input.conn.base_endpoint.replace(/\/$/, '')}${route.path}` },
          headings_outline: ['Welcome'],
          json_ld_blocks: [],
          aria_landmarks: ['main'],
          internal_links: [],
        },
        persona_matrix_outcomes: [
          {
            persona_id: persona,
            matched_policy_id: null,
            observed_variant_digest: domDigest,
            vary_headers: ['Accept-Language'],
          },
        ],
        synthetic_probe_results: input.probes.synthetic_form_probes.map((fp) => ({
          effect_id: fp.effect_id,
          probe_kind: 'form_dry_run',
          input_digest: makeBlobDigest(JSON.stringify(fp.sample_payload)),
          response_status: 200,
          response_digest: makeBlobDigest('dry-run-ok'),
          non_mutating_verified: true,
          latency_ms: 1,
        })),
        probe_error: null,
      };
    }

    const partialBundle: IRBehavioralTraceBundle = {
      bundle_hash: { alg: 'blake3-256', domain: 'ir-trace', digest_hex: '0'.repeat(64) },
      ir_version: '1.0.0',
      captured_at: ts,
      source_base_url: input.conn.base_endpoint,
      traces,
      unknown_extensions: {},
    };

    return {
      ...partialBundle,
      bundle_hash: ComputeBehavioralTraceHash(partialBundle),
    };
  }

  async selfTestConformance(
    input: SelfTestInput,
    ctx?: ContractExecutionContext,
  ) {
    const conn = {
      connection_id: `selftest-${input.fixture.fixture_id}`,
      adapter_id: this.defaultAdapterId,
      base_endpoint: 'https://reference.example.com',
      auth_secret_ref: 'vault://objectcore/selftest-readonly',
      environment_kind: 'sandbox_export' as const,
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };
    return runAdapterConformanceSuite(this, {
      conn,
      fixture: input.fixture,
      ctx: ctx ?? { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: 1767225600000 },
    });
  }
}
