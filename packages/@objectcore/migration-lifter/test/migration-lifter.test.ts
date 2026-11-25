import { describe, expect, it } from 'vitest';
import { ComputeIRBundleHash } from '@objectcore/canonical-ir';
import { computeCapabilityTokenDigest, type CapabilityTokenBody } from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type BRLCInferencePolicy,
  type LiftPolicy,
} from '@objectcore/decision-contracts';
import { verifyContractImplementations } from '@objectcore/decision-contracts/harness';
import type { ValidWindow } from '@objectcore/graph-contracts';
import type {
  IRAsset,
  IRBundle,
  IRCompositionTree,
  IRDeltaEvent,
  IRDigest,
  IREntity,
  IRExperiencePolicy,
  IRIdentityPolicy,
  IRRouteTable,
  IRSchema,
  IRSideEffect,
  IRWorkflow,
  OpaqueFragment,
  SourceProvenance,
} from '@objectcore/ir-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import {
  createMigrationLifter,
  toCanonicalValue,
  type MigrationLifterEvent,
} from '../src/index.js';

const NOW_TX = 10;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: 1_000,
  valid_to_ns: 100_000_000_000,
};

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_LIFT_POLICY: LiftPolicy = {
  dedup_phash_max_hamming: 4,
  dedup_semantic_min_cosine: 0.75,
  overlap_policy: 'REPLACE_SLICE',
  auto_repair_workflow_cycles: true,
  max_workflow_retry_bound: 3,
  drop_policy_rules: [],
};

const DEFAULT_BRLC_POLICY: BRLCInferencePolicy = {
  default_brand: 'acme',
  default_region: '*',
  default_locale: 'en-US',
  default_channel: 'web',
  axis_priority: ['B', 'R', 'L', 'C'],
  allow_auto_override_from_route_rank: true,
};

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  makeToken: (actions: string[], overrides?: Partial<CapabilityTokenBody>) => CapabilityToken;
  signDigest: (
    signer: { principal: PrincipalId; kp: Ed25519Keypair },
    digest: ContentDigest
  ) => SignatureEnvelope;
}

function makeTestUniverse(): TestUniverse {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root: 's12-test-universe', epoch: 1 },
  });

  const rootPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root1-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const agentPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:00000000000000000000000000000002',
    key_id: 'agent1-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const rootKeySet: RootKeySet = {
    epoch: 1,
    active_principals: [rootPrincipal],
    root_set_digest: rootAnchor,
  };

  const revRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revRoot,
    revoked_token_digests: [],
    revoked_key_ids: [],
    revoked_principal_ids: [],
    signer_principal: rootPrincipal,
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalValue(frontierBody),
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyPem),
  };

  let tokCounter = 0;

  return {
    rootKeySet,
    frontier,
    root1: { principal: rootPrincipal, kp: rootKp },
    agent: { principal: agentPrincipal, kp: agentKp },
    makeToken: (actions, overrides) => {
      tokCounter += 1;
      const body: CapabilityTokenBody = {
        token_id: `tok-s12-test-${tokCounter}`,
        issuer: rootPrincipal,
        subject: agentPrincipal,
        actions,
        lattice_scope: ALL_LATTICE_SCOPE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S12'] },
          node_prefixes: ['/subsystems/s12'],
          max_blast_radius_tier: 'MEDIUM',
        },
        not_before_tx: 0,
        not_after_tx: 1000,
        not_before_utc_ms: NOW_UTC_MS - 60_000,
        not_after_utc_ms: NOW_UTC_MS + 3_600_000,
        max_delegation_depth: 1,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: `nonce-${tokCounter}`,
        ...overrides,
      };
      const tokenDigest = computeCapabilityTokenDigest(body);
      return {
        ...body,
        token_digest: tokenDigest,
        signature: signDigestEd25519(tokenDigest, rootPrincipal, rootKp.privateKeyPem),
      };
    },
    signDigest: (signer, digest) =>
      signDigestEd25519(digest, signer.principal, signer.kp.privateKeyPem),
  };
}

function makeIrDigest(seed: string, domain: 'ir-bundle' | 'ir-trace' | 'ir-blob' = 'ir-blob'): IRDigest {
  const c = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-node',
    profile: 'OC-CANON-JSON-v1',
    value: { seed },
  });
  return { alg: 'blake3-256', domain, digest_hex: c.digest_hex };
}

function makeProvenance(systemKind: string, locator: string): SourceProvenance {
  return {
    source_system_kind: systemKind,
    source_locator: locator,
    source_revision: 'rev-1',
    source_hash: makeIrDigest(`${systemKind}:${locator}`),
    extracted_at: { iso8601_utc: '2026-11-25T10:00:00Z', epoch_ms: NOW_UTC_MS },
    fidelity_tier: 'full_ast',
    confidence_score: 1.0,
    extraction_notes: [],
  };
}

function makeOpaqueFragment(seed: string, markers: string[] = []): OpaqueFragment {
  const digest = makeIrDigest(`frag:${seed}`, 'ir-blob');
  return {
    fragment_hash: digest,
    media_type: 'text/x-imperative-view',
    source_dialect_hint: 'legacy-mvc-template',
    raw_payload_ref: {
      blob_id: `blob-${seed}`,
      content_digest: digest,
      byte_length: 128,
      media_type: 'text/x-imperative-view',
      storage_scheme: 'cas-blob',
    },
    extracted_free_variables: ['userEmail', 'cartCount'],
    side_effect_markers: markers,
    liftable_confidence: markers.length > 0 ? 0.25 : 0.7,
  };
}

function finalizeBundle(partial: Omit<IRBundle, 'bundle_hash'>): IRBundle {
  const draft: IRBundle = {
    ...partial,
    bundle_hash: {
      alg: 'blake3-256',
      domain: 'ir-bundle',
      digest_hex: '0'.repeat(64),
    },
  };
  const hash = ComputeIRBundleHash({ alg: 'blake3-256', bundle: draft });
  return { ...draft, bundle_hash: hash };
}

function buildRichSampleBundle(sourceKind = 'generic-dxp'): IRBundle {
  const schemaA: IRSchema = {
    schema_id: 'oc:ir:schema:00000000000000000000000000000001',
    logical_name: 'ArticleAlpha',
    version: '1.0.0',
    inheritance_parent_ids: [],
    composition_mixin_ids: [],
    fields: [
      {
        field_name: 'headline',
        field_type: {
          kind: 'Refinement',
          base: { kind: 'Primitive', primitive: 'string' },
          predicates: [{ predicate_kind: 'min_length', expression: '3', error_message: null }],
        },
        required: true,
        localized: true,
        shared_across_versions: false,
        default_value: null,
        deprecation_note: null,
      },
      {
        field_name: 'sku',
        field_type: { kind: 'Primitive', primitive: 'string' },
        required: true,
        localized: false,
        shared_across_versions: true,
        default_value: null,
        deprecation_note: null,
      },
    ],
    unknown_fields: {},
  };

  // Isomorphic schema with different field names
  const schemaB: IRSchema = {
    schema_id: 'oc:ir:schema:00000000000000000000000000000002',
    logical_name: 'ArticleBeta',
    version: '1.0.0',
    inheritance_parent_ids: [],
    composition_mixin_ids: [],
    fields: [
      {
        field_name: 'title_text',
        field_type: {
          kind: 'Refinement',
          base: { kind: 'Primitive', primitive: 'string' },
          predicates: [{ predicate_kind: 'min_length', expression: '5', error_message: null }],
        },
        required: true,
        localized: true,
        shared_across_versions: false,
        default_value: null,
        deprecation_note: null,
      },
      {
        field_name: 'product_code',
        field_type: { kind: 'Primitive', primitive: 'string' },
        required: true,
        localized: false,
        shared_across_versions: true,
        default_value: null,
        deprecation_note: null,
      },
    ],
    unknown_fields: {},
  };

  // Two semantically similar entities sharing consolidated LUB schema across locales
  const entityUs: IREntity = {
    entity_id: 'oc:ir:entity:00000000000000000000000000000001',
    schema_id: schemaA.schema_id,
    canonical_slug: '/articles/launch',
    version_id: 'v1',
    lifecycle_state_ref: 'Published',
    is_fallback_shared: false,
    shared_fields: {
      sku: 'LAUNCH-2026',
      category: 'enterprise cloud platform launch guide',
      author: 'objectcore editorial team',
    },
    localized_fields: {
      'en-US': { headline: 'ObjectCore Launch US', summary: 'Fast autonomous platform launch' },
    },
    parent_entity_id: null,
    unknown_fields: {},
  };

  const entityGb: IREntity = {
    entity_id: 'oc:ir:entity:00000000000000000000000000000002',
    schema_id: schemaB.schema_id,
    canonical_slug: '/articles/launch-uk',
    version_id: 'v1',
    lifecycle_state_ref: 'Published',
    is_fallback_shared: false,
    shared_fields: {
      sku: 'LAUNCH-2026',
      category: 'enterprise cloud platform launch guide',
      author: 'objectcore editorial team',
    },
    localized_fields: {
      'en-GB': { headline: 'ObjectCore Launch UK', summary: 'Fast autonomous platform launch' },
    },
    parent_entity_id: null,
    unknown_fields: {},
  };

  const composition: IRCompositionTree = {
    tree_id: 'oc:ir:tree:00000000000000000000000000000001',
    target_entity_id: entityUs.entity_id,
    scope_locale: 'en-US',
    channel_hint: 'web',
    root_slots: {
      main: [
        {
          node_id: 'oc:ir:comp:00000000000000000000000000000001',
          slot_name: 'main',
          order_index: 0,
          component_intent: {
            component_name: 'HeroBanner',
            intent_category: 'hero',
            prop_schema_ref: null,
          },
          props: {
            tone: { value_type: 'string', value: 'primary' },
          },
          data_bindings: [
            {
              target_prop: 'title',
              source_entity_id: entityUs.entity_id,
              source_field_path: 'localized_fields.en-US.headline',
              transform_expr: null,
            },
          ],
          purity: 'pure_data',
          residual_template_ast_or_markup: null,
          children: [
            {
              node_id: 'oc:ir:comp:00000000000000000000000000000002',
              slot_name: 'main',
              order_index: 1,
              component_intent: {
                component_name: 'CartBadge',
                intent_category: 'widget',
                prop_schema_ref: null,
              },
              props: {},
              data_bindings: [
                {
                  target_prop: 'label',
                  source_entity_id: entityUs.entity_id,
                  source_field_path: 'shared_fields.sku',
                  transform_expr: null,
                },
              ],
              purity: 'hybrid',
              residual_template_ast_or_markup: makeOpaqueFragment('hybrid-badge'),
              children: [],
              personalization_policy_ref: null,
              unknown_fields: {},
            },
          ],
          personalization_policy_ref: 'oc:ir:policy:00000000000000000000000000000001',
          unknown_fields: {},
        },
        {
          node_id: 'oc:ir:comp:00000000000000000000000000000003',
          slot_name: 'main',
          order_index: 2,
          component_intent: {
            component_name: 'LegacyCheckoutController',
            intent_category: 'custom',
            prop_schema_ref: null,
          },
          props: {},
          data_bindings: [],
          purity: 'opaque_imperative',
          residual_template_ast_or_markup: makeOpaqueFragment('opaque-ctrl', ['checkout_submit']),
          children: [],
          personalization_policy_ref: null,
          unknown_fields: {},
        },
      ],
    },
  };

  const experiencePolicy: IRExperiencePolicy = {
    policy_id: 'oc:ir:policy:00000000000000000000000000000001',
    target_scope: {
      scope_kind: 'entity',
      target_node_id: entityUs.entity_id,
      slot_name: 'main',
    },
    evaluation_mode: 'first_match',
    decision_tree: {
      node_id: 'branch-1',
      predicate: { kind: 'GeoFence', country: 'US' },
      on_true: {
        node_id: 'leaf-us',
        action: { kind: 'RenderVariant', variant_id: 'us-hero' },
        priority: 10,
      },
      on_false: {
        node_id: 'leaf-default',
        action: { kind: 'NoOp' },
        priority: 1,
      },
    },
    default_action: { kind: 'NoOp' },
    unknown_fields: {},
  };

  const identityPolicy: IRIdentityPolicy = {
    policy_id: 'oc:ir:idpol:00000000000000000000000000000001',
    subject_kind: 'role',
    external_role_name: 'ContentPublisher',
    oidc_mapping: {
      issuer_hint: 'https://idp.example.com',
      claim_key: 'roles',
      claim_values: ['publisher'],
      suggested_capability_class: 'publisher',
    },
    abac_rules: [
      {
        resource_selector: '/articles/*',
        allowed_actions: ['read', 'publish'],
        condition: null,
        effect: 'allow',
      },
    ],
    privilege_scope_summary: 'Publishers can read and publish articles',
    unknown_fields: {},
  };

  const workflow: IRWorkflow = {
    workflow_id: 'oc:ir:wf:00000000000000000000000000000001',
    name: 'EditorialApproval',
    initial_state_id: 'draft',
    states: [
      {
        state_id: 'draft',
        name: 'Draft',
        is_terminal: false,
        is_published_equivalent: false,
        auto_actions: [],
      },
      {
        state_id: 'published',
        name: 'Published',
        is_terminal: true,
        is_published_equivalent: true,
        auto_actions: [],
      },
    ],
    transitions: [
      {
        transition_id: 'tr-revise',
        from_state_id: 'draft',
        to_state_id: 'draft',
        trigger_name: 'REVISE',
        allowed_role_ids: [identityPolicy.policy_id],
        guard_predicates: [],
        side_effect_refs: [],
        requires_comment: false,
      },
      {
        transition_id: 'tr-publish',
        from_state_id: 'draft',
        to_state_id: 'published',
        trigger_name: 'PUBLISH',
        allowed_role_ids: [identityPolicy.policy_id],
        guard_predicates: [],
        side_effect_refs: [],
        requires_comment: false,
      },
    ],
    in_flight_instances: [
      {
        instance_id: '01950000-0000-7000-8000-000000000001',
        target_entity_id: entityUs.entity_id,
        entity_revision: 'rev-1',
        current_state_id: 'draft',
        entered_at: { iso8601_utc: '2026-11-25T10:00:00Z', epoch_ms: NOW_UTC_MS },
        assigned_principal_refs: ['editor@example.com'],
        pending_approvals: 1,
        payload_digest: makeIrDigest('wf-inst-1'),
      },
    ],
    unknown_fields: {},
  };

  const routes: IRRouteTable = {
    table_id: 'oc:ir:routes:00000000000000000000000000000001',
    host_bindings: [
      {
        host_pattern: 'www.acme.com',
        scheme: 'https',
        port: null,
        default_locale: 'en-US',
        root_entity_id: entityUs.entity_id,
        site_key: 'acme',
      },
    ],
    entries: [
      {
        route_id: 'oc:ir:route:00000000000000000000000000000001',
        host_pattern: 'www.acme.com',
        path_pattern: '/articles/launch',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 10,
        specificity_tuple: { exact_literal_segs: 2, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Serve200',
        target_entity_id: entityUs.entity_id,
        redirect_target_url: null,
        status_code: 200,
        canonical_url: 'https://www.acme.com/articles/launch',
        hreflang_alternates: { 'en-GB': 'https://www.acme.com/en-gb/articles/launch-uk' },
        preserve_query_string: true,
      },
      {
        route_id: 'oc:ir:route:00000000000000000000000000000002',
        host_pattern: 'www.acme.com',
        path_pattern: '/en-gb/articles/launch-uk',
        query_matchers: {},
        locale: 'en-GB',
        precedence_rank: 10,
        specificity_tuple: { exact_literal_segs: 3, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Serve200',
        target_entity_id: entityGb.entity_id,
        redirect_target_url: null,
        status_code: 200,
        canonical_url: 'https://www.acme.com/en-gb/articles/launch-uk',
        hreflang_alternates: { 'en-US': 'https://www.acme.com/articles/launch' },
        preserve_query_string: true,
      },
    ],
    unknown_fields: {},
  };

  // Tier 1 exact sha256 duplicate assets + Tier 2 perceptual pHash duplicate assets
  const shaDup = 'a'.repeat(64);
  const shaPhash1 = 'b'.repeat(64);
  const shaPhash2 = 'c'.repeat(64);

  const assets: IRAsset[] = [
    {
      asset_id: 'oc:ir:asset:00000000000000000000000000000001',
      sha256_hex: shaDup,
      phash_hex: '0000000000000000',
      byte_length: 1024,
      mime_type: 'image/png',
      filename: 'logo.png',
      width_px: 200,
      height_px: 100,
      duration_ms: null,
      focal_rect: { x_norm: 0.1, y_norm: 0.1, width_norm: 0.8, height_norm: 0.8 },
      localized_metadata: { 'en-US': { alt_text: 'Logo', title: 'Logo', caption: null, copyright: null } },
      content_blob_ref: {
        blob_id: 'blob-logo-1',
        content_digest: { alg: 'sha2-256', domain: 'ir-blob', digest_hex: shaDup },
        byte_length: 1024,
        media_type: 'image/png',
        storage_scheme: 'cas-blob',
      },
      usage_edges: [{ source_node_id: entityUs.entity_id, field_path: 'logo', crop_preset: null }],
      unknown_fields: {},
    },
    {
      asset_id: 'oc:ir:asset:00000000000000000000000000000002',
      sha256_hex: shaDup,
      phash_hex: '0000000000000000',
      byte_length: 1024,
      mime_type: 'image/png',
      filename: 'logo-copy.png',
      width_px: 200,
      height_px: 100,
      duration_ms: null,
      focal_rect: { x_norm: 0.1, y_norm: 0.1, width_norm: 0.8, height_norm: 0.8 },
      localized_metadata: { 'en-GB': { alt_text: 'Logo UK', title: 'Logo', caption: null, copyright: null } },
      content_blob_ref: {
        blob_id: 'blob-logo-2',
        content_digest: { alg: 'sha2-256', domain: 'ir-blob', digest_hex: shaDup },
        byte_length: 1024,
        media_type: 'image/png',
        storage_scheme: 'cas-blob',
      },
      usage_edges: [{ source_node_id: entityGb.entity_id, field_path: 'logo', crop_preset: null }],
      unknown_fields: {},
    },
    {
      asset_id: 'oc:ir:asset:00000000000000000000000000000003',
      sha256_hex: shaPhash1,
      phash_hex: 'ff00ff00ff00ff00',
      byte_length: 4096,
      mime_type: 'image/jpeg',
      filename: 'hero-lg.jpg',
      width_px: 1600,
      height_px: 900,
      duration_ms: null,
      focal_rect: { x_norm: 0.2, y_norm: 0.2, width_norm: 0.5, height_norm: 0.5 },
      localized_metadata: {},
      content_blob_ref: {
        blob_id: 'blob-hero-1',
        content_digest: { alg: 'sha2-256', domain: 'ir-blob', digest_hex: shaPhash1 },
        byte_length: 4096,
        media_type: 'image/jpeg',
        storage_scheme: 'cas-blob',
      },
      usage_edges: [],
      unknown_fields: {},
    },
    {
      asset_id: 'oc:ir:asset:00000000000000000000000000000004',
      sha256_hex: shaPhash2,
      phash_hex: 'ff00ff00ff00ff03', // Hamming distance = 2 <= 4
      byte_length: 2048,
      mime_type: 'image/webp',
      filename: 'hero-sm.webp',
      width_px: 800,
      height_px: 450,
      duration_ms: null,
      focal_rect: { x_norm: 0.3, y_norm: 0.1, width_norm: 0.4, height_norm: 0.6 },
      localized_metadata: {},
      content_blob_ref: {
        blob_id: 'blob-hero-2',
        content_digest: { alg: 'sha2-256', domain: 'ir-blob', digest_hex: shaPhash2 },
        byte_length: 2048,
        media_type: 'image/webp',
        storage_scheme: 'cas-blob',
      },
      usage_edges: [],
      unknown_fields: {},
    },
  ];

  const sideEffects: IRSideEffect[] = [
    {
      effect_id: 'oc:ir:se:00000000000000000000000000000001',
      kind: 'form_submission',
      name: 'NewsletterSignup',
      trigger_binding: 'onSubmit',
      endpoint_descriptor: {
        method: 'POST',
        target_url_or_path: '/api/newsletter',
        auth_mode: 'none',
      },
      search_schema: null,
      form_schema: {
        form_id: 'newsletter-form',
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
        submit_actions: ['subscribe'],
        anti_spam_kind: 'turnstile',
      },
      pii_classification: 'moderate_contact',
      idempotency_hint: 'side_effecting_sandbox_only',
      quarantined_opaque: null,
      unknown_fields: {},
    },
    {
      effect_id: 'oc:ir:se:00000000000000000000000000000002',
      kind: 'webhook',
      name: 'LegacyErpWebhook',
      trigger_binding: 'onCheckout',
      endpoint_descriptor: {
        method: 'POST',
        target_url_or_path: 'https://erp.internal/hook',
        auth_mode: 'hmac',
      },
      search_schema: null,
      form_schema: null,
      pii_classification: 'high_regulated',
      idempotency_hint: 'non_probing',
      quarantined_opaque: makeOpaqueFragment('erp-hook', ['external_write', 'payment_sync']),
      unknown_fields: {},
    },
  ];

  const provenanceIndex: Record<string, SourceProvenance> = {
    [schemaA.schema_id]: makeProvenance(sourceKind, 'template/article-a'),
    [schemaB.schema_id]: makeProvenance(sourceKind, 'template/article-b'),
    [entityUs.entity_id]: makeProvenance(sourceKind, 'content/launch-us'),
    [entityGb.entity_id]: makeProvenance(sourceKind, 'content/launch-gb'),
    [composition.tree_id]: makeProvenance(sourceKind, 'layout/main'),
    [experiencePolicy.policy_id]: makeProvenance(sourceKind, 'rules/us-hero'),
    [workflow.workflow_id]: makeProvenance(sourceKind, 'workflow/editorial'),
    [identityPolicy.policy_id]: makeProvenance(sourceKind, 'roles/publisher'),
    [sideEffects[0]!.effect_id]: makeProvenance(sourceKind, 'forms/newsletter'),
    [sideEffects[1]!.effect_id]: makeProvenance(sourceKind, 'hooks/erp'),
  };

  return finalizeBundle({
    ir_version: '1.0.0',
    adapter_id: `adapter-${sourceKind}`,
    snapshot_epoch: { iso8601_utc: '2026-11-25T10:00:00Z', epoch_ms: NOW_UTC_MS },
    fidelity_tier: 'full_ast',
    schemas: [schemaA, schemaB],
    entities: [entityUs, entityGb],
    compositions: [composition],
    experience_policies: [experiencePolicy],
    workflows: [workflow],
    routes,
    assets,
    identity_policies: [identityPolicy],
    side_effects: sideEffects,
    provenance_index: provenanceIndex,
    dangling_refs: [],
    unknown_extensions: {},
  });
}

describe('@objectcore/migration-lifter (S12 OC-CTR-LIFT-001)', () => {
  it('passes @objectcore/decision-contracts harness conformance', () => {
    const lifter = createMigrationLifter();
    const res = verifyContractImplementations({
      'OC-CTR-LIFT-001': lifter as unknown as Record<string, (...args: unknown[]) => unknown>,
    });
    expect(res.failures.filter((f) => f.includes('OC-CTR-LIFT-001'))).toEqual([]);
  });

  it('executes full 4-stage lifting, 3-tier dedup, quarantine, S03/S05 lowering, and bijective trace verification', () => {
    const u = makeTestUniverse();
    const events: MigrationLifterEvent[] = [];
    const lifter = createMigrationLifter({ onEvent: (e) => events.push(e) });
    const bundle = buildRichSampleBundle();
    const token = u.makeToken(['OC-CAP-LIFT-EXECUTE']);

    const result = lifter.liftBundle({
      ir_bundle: bundle,
      target_branch_id: 'br-migration-001',
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(result.branch_id).toBe('br-migration-001');
    expect(result.conflict_tickets).toEqual([]);

    // Trunk remains completely untouched (INV-LIFT-001)
    const trunk = lifter.getHypergraphStore().getBranch('trunk');
    expect(trunk?.base_tx_seq).toBe(0);
    expect(trunk?.head_merkle_root).toEqual(trunk?.base_merkle_root);

    // Stage 1: Quarantined effects for hybrid residual, opaque_imperative node, and opaque webhook
    expect(result.quarantined_effects.length).toBe(3);
    const reasons = result.quarantined_effects.map((q) => q.reason).sort();
    expect(reasons).toEqual([
      'HYBRID_IMPERATIVE_RESIDUAL',
      'OPAQUE_IMPERATIVE_NODE',
      'UNSUPPORTED_SIDE_EFFECT',
    ]);
    for (const q of result.quarantined_effects) {
      expect(q.opaque_fragment_digest.domain).toBe('ir-blob');
      expect(q.source_provenance_digest.domain).toBe('proof-node');
    }

    // Stage 2: Schema consolidation merged schemaA and schemaB into 1 consolidated class
    expect(result.schema_merge_report.input_schema_count).toBe(2);
    expect(result.schema_merge_report.consolidated_schema_count).toBe(1);
    expect(result.schema_merge_report.classes[0]!.field_mappings.some((m) => m.coercion_kind === 'NAME_ALIAS')).toBe(true);

    // Stage 2: 3-Tier DedupLedger (Tier 1 SHA256 + Tier 2 pHash + Tier 3 semantic cluster)
    const tiers = result.dedup_ledger.clusters.map((c) => c.match_tier).sort();
    expect(tiers).toEqual(['EXACT_SHA256', 'PERCEPTUAL_PHASH', 'SEMANTIC_CLUSTER']);
    for (const cluster of result.dedup_ledger.clusters) {
      expect(cluster.lossless_reconstructible).toBe(true);
    }
    const phashCluster = result.dedup_ledger.clusters.find((c) => c.match_tier === 'PERCEPTUAL_PHASH')!;
    expect(phashCluster.delta_node_ids.length).toBe(2);
    expect(phashCluster.delta_edge_ids.length).toBe(2);

    const semCluster = result.dedup_ledger.clusters.find((c) => c.match_tier === 'SEMANTIC_CLUSTER')!;
    expect(semCluster.lca_coord).toEqual({
      brand: 'acme',
      region: '*',
      locale: 'en',
      channel: 'web',
    });
    expect(semCluster.delta_node_ids.length).toBe(2);

    // Stage 4: Lowered S05 policies and S03 verified FSM machines
    expect(result.lowered_policies.length).toBe(1);
    expect(result.lowered_policies[0]!.symbolic_gate_rule_ids.length).toBeGreaterThanOrEqual(1);
    expect(lifter.getNeuroSymbolicEngine().getRegisteredInvariants().length).toBeGreaterThanOrEqual(1);

    expect(result.lowered_machine_receipts.length).toBe(1);
    const machineId = result.lowered_machine_receipts[0]!.machine_id;
    expect(machineId.startsWith('OC-FSM-')).toBe(true);

    // Bijective trace completeness verification
    const expectedIds = result.trace_map.forward_index.map((f) => f.ir_node_id);
    expect(expectedIds.length).toBe(20);
    const completeness = lifter.verifyTraceCompleteness({
      ir_bundle_hash: result.trace_map.ir_bundle_hash,
      expected_ir_node_ids: expectedIds,
      trace_map: result.trace_map,
      dedup_ledger: result.dedup_ledger,
    });
    expect(completeness.complete).toBe(true);
    expect(completeness.missing_ir_node_ids).toEqual([]);
    expect(completeness.unmapped_s02_node_ids).toEqual([]);

    // Ledger events emitted
    expect(events.some((e) => e.event_id === 'OC-EVT-LIFT-BUNDLE-COMPLETED')).toBe(true);
    expect(events.filter((e) => e.event_id === 'OC-EVT-LIFT-EFFECT-QUARANTINED').length).toBe(3);
  });

  it('rejects trunk target_branch_id across liftBundle, applyDelta, and resolveConflictTicket (E_LIFT_TRUNK_WRITE_FORBIDDEN)', () => {
    const u = makeTestUniverse();
    const lifter = createMigrationLifter();
    const bundle = buildRichSampleBundle();
    const execToken = u.makeToken(['OC-CAP-LIFT-EXECUTE']);
    const resolveToken = u.makeToken(['OC-CAP-LIFT-CONFLICT-RESOLVE']);

    expect(() =>
      lifter.liftBundle({
        ir_bundle: bundle,
        target_branch_id: 'trunk',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: execToken,
      })
    ).toThrowError(ContractError);

    try {
      lifter.liftBundle({
        ir_bundle: bundle,
        target_branch_id: 'trunk',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: execToken,
      });
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_TRUNK_WRITE_FORBIDDEN');
    }

    const validLift = lifter.liftBundle({
      ir_bundle: bundle,
      target_branch_id: 'br-trunk-guard',
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: execToken,
    });

    const deltaEvent: IRDeltaEvent = {
      event_id: 'evt-del-1',
      sequence_num: 1,
      event_kind: 'Delete',
      occurred_at: { iso8601_utc: '2026-11-25T10:01:00Z', epoch_ms: NOW_UTC_MS + 1000 },
      domain: 'schemas_content',
      target_node_id: bundle.entities[0]!.entity_id,
      updated_fragment_json: null,
      provenance: makeProvenance('generic', 'del'),
      checkpoint_cursor: 'cur-1',
      checkpoint_digest: makeIrDigest('cur-1'),
    };

    try {
      lifter.applyDelta({
        delta_event: deltaEvent,
        target_branch_id: 'trunk',
        prior_trace_map: validLift.trace_map,
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: execToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_TRUNK_WRITE_FORBIDDEN');
    }

    const dummyHash = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proof-node',
      profile: 'OC-CANON-JSON-v1',
      value: { dummy: 1 },
    });
    try {
      lifter.resolveConflictTicket({
        branch_id: 'trunk',
        ticket_id: 'tkt-none',
        resolution_attestation: {
          conflict_hash: dummyHash,
          resolution_strategy: 'EXPLICIT_OVERRIDE',
          signer: u.root1.principal,
          signature: u.signDigest(u.root1, dummyHash),
        },
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: resolveToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_TRUNK_WRITE_FORBIDDEN');
    }
  });

  it('rejects unauthorized capability tokens and invalid bundle digests', () => {
    const u = makeTestUniverse();
    const lifter = createMigrationLifter();
    const bundle = buildRichSampleBundle();

    const wrongCapToken = u.makeToken(['OC-CAP-GRAPH-READ']);
    try {
      lifter.liftBundle({
        ir_bundle: bundle,
        target_branch_id: 'br-auth-test',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: wrongCapToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_UNAUTHORIZED_CAPABILITY');
    }

    const validToken = u.makeToken(['OC-CAP-LIFT-EXECUTE']);
    const tamperedBundle: IRBundle = {
      ...bundle,
      bundle_hash: { ...bundle.bundle_hash, digest_hex: 'f'.repeat(64) },
    };
    try {
      lifter.liftBundle({
        ir_bundle: tamperedBundle,
        target_branch_id: 'br-digest-test',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: validToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_INVALID_IR_BUNDLE');
    }
  });

  it('detects lattice cycles, schema unification errors, policy totality violations, and workflow model-check failures', () => {
    const u = makeTestUniverse();
    const lifter = createMigrationLifter();
    const token = u.makeToken(['OC-CAP-LIFT-EXECUTE']);
    const base = buildRichSampleBundle();

    // 1. Lattice cycle -> E_LIFT_LATTICE_CYCLE_DETECTED
    const cyclicLatticeBundle = finalizeBundle({
      ...base,
      unknown_extensions: {
        brlc_axis_edges: {
          R: {
            US: ['NA'],
            NA: ['US'],
          },
        },
      },
    });
    try {
      lifter.liftBundle({
        ir_bundle: cyclicLatticeBundle,
        target_branch_id: 'br-cycle-lattice',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_LATTICE_CYCLE_DETECTED');
    }

    // 2. Contradictory schema refinement -> E_LIFT_SCHEMA_UNIFICATION_FAILED
    const badSchema: IRSchema = {
      ...base.schemas[0]!,
      fields: [
        {
          field_name: 'age',
          field_type: {
            kind: 'Refinement',
            base: { kind: 'Primitive', primitive: 'number' },
            predicates: [
              { predicate_kind: 'min', expression: '50', error_message: null },
              { predicate_kind: 'max', expression: '10', error_message: null },
            ],
          },
          required: true,
          localized: false,
          shared_across_versions: true,
          default_value: null,
          deprecation_note: null,
        },
      ],
    };
    const badSchemaBundle = finalizeBundle({
      ...base,
      schemas: [badSchema],
      entities: [],
      compositions: [],
      experience_policies: [],
      workflows: [],
      routes: {
        ...base.routes,
        host_bindings: base.routes.host_bindings.map((hb) => ({
          ...hb,
          root_entity_id: null,
        })),
        entries: [],
      },
      assets: [],
      identity_policies: [],
      side_effects: [],
    });
    try {
      lifter.liftBundle({
        ir_bundle: badSchemaBundle,
        target_branch_id: 'br-bad-schema',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_SCHEMA_UNIFICATION_FAILED');
    }

    // 3. Partial personalization policy -> E_LIFT_POLICY_TOTALITY_VIOLATION
    const partialPolicyBundle = finalizeBundle({
      ...base,
      experience_policies: [
        {
          ...base.experience_policies[0]!,
          default_action: null as unknown as IRExperiencePolicy['default_action'],
        },
      ],
    });
    try {
      lifter.liftBundle({
        ir_bundle: partialPolicyBundle,
        target_branch_id: 'br-partial-policy',
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_POLICY_TOTALITY_VIOLATION');
    }

    // 4. Unbounded workflow self-loop when auto_repair_workflow_cycles = false -> E_LIFT_WORKFLOW_MODEL_CHECK_FAILED
    try {
      lifter.liftBundle({
        ir_bundle: base,
        target_branch_id: 'br-wf-livelock',
        lift_policy: { ...DEFAULT_LIFT_POLICY, auto_repair_workflow_cycles: false },
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_WORKFLOW_MODEL_CHECK_FAILED');
    }
  });

  it('escalates BRLC diamond conflicts to ConflictTickets and resolves them with S01-signed ResolutionAttestation', () => {
    const u = makeTestUniverse();
    const lifter = createMigrationLifter();
    const execToken = u.makeToken(['OC-CAP-LIFT-EXECUTE']);
    const resolveToken = u.makeToken(['OC-CAP-LIFT-CONFLICT-RESOLVE']);

    const base = buildRichSampleBundle();
    const singletonEntity: IREntity = {
      ...base.entities[0]!,
      entity_id: 'oc:ir:entity:00000000000000000000000000000099',
      unknown_fields: {
        s02_target_node_id: 'oc:s02:entity:diamond-target',
        brlc_coord: { brand: 'acme', region: 'US', locale: '*', channel: 'web' },
      },
    };
    const initialBundle = finalizeBundle({
      ...base,
      schemas: [base.schemas[0]!],
      entities: [singletonEntity],
      compositions: [],
      experience_policies: [],
      workflows: [],
      routes: {
        ...base.routes,
        host_bindings: base.routes.host_bindings.map((hb) => ({
          ...hb,
          root_entity_id: null,
        })),
        entries: [],
      },
      assets: [],
      identity_policies: [],
      side_effects: [],
    });

    const liftRes = lifter.liftBundle({
      ir_bundle: initialBundle,
      target_branch_id: 'br-diamond-001',
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: execToken,
    });
    expect(liftRes.conflict_tickets).toEqual([]);

    // Delta introduces incomparable equal-rank assertion at (brand: 'acme', region: 'US', locale: 'en', channel: '*')
    const deltaRes = lifter.applyDelta({
      delta_event: {
        event_id: 'evt-diamond-1',
        sequence_num: 1,
        event_kind: 'Upsert',
        occurred_at: { iso8601_utc: '2026-11-25T10:02:00Z', epoch_ms: NOW_UTC_MS + 2000 },
        domain: 'schemas_content',
        target_node_id: singletonEntity.entity_id,
        updated_fragment_json: JSON.stringify({
          entity_id: singletonEntity.entity_id,
          shared_fields: { sku: 'DIAMOND-CONFLICT' },
          brlc_coord: { brand: 'acme', region: 'US', locale: 'en', channel: '*' },
        }),
        provenance: makeProvenance('generic', 'diamond'),
        checkpoint_cursor: 'cur-d1',
        checkpoint_digest: makeIrDigest('cur-d1'),
      },
      target_branch_id: 'br-diamond-001',
      prior_trace_map: liftRes.trace_map,
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: execToken,
    });

    expect(deltaRes.new_conflict_tickets.length).toBe(1);
    const ticket = deltaRes.new_conflict_tickets[0]!;
    expect(ticket.conflict_kind).toBe('CONFLICT_AMBIGUOUS_DIAMOND');
    expect(ticket.status).toBe('OPEN');
    expect(ticket.competing_assertions.length).toBe(2);

    // Invalid signature must fail closed
    try {
      lifter.resolveConflictTicket({
        branch_id: 'br-diamond-001',
        ticket_id: ticket.ticket_id,
        resolution_attestation: {
          conflict_hash: ticket.conflict_hash,
          resolution_strategy: 'EXPLICIT_OVERRIDE',
          signer: u.root1.principal,
          signature: {
            sig_alg: 'ed25519',
            key_id: u.root1.principal.key_id,
            key_epoch: u.root1.principal.key_epoch,
            signature_hex: '0'.repeat(128),
          },
        },
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 3000,
        eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
        cap_token: resolveToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_UNAUTHORIZED_CAPABILITY');
    }

    // Valid S01-signed ResolutionAttestation resolves ticket
    const receipt = lifter.resolveConflictTicket({
      branch_id: 'br-diamond-001',
      ticket_id: ticket.ticket_id,
      resolution_attestation: {
        conflict_hash: ticket.conflict_hash,
        resolution_strategy: 'EXPLICIT_OVERRIDE',
        signer: u.root1.principal,
        signature: u.signDigest(u.root1, ticket.conflict_hash),
      },
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
      cap_token: resolveToken,
    });

    expect(receipt.status).toBe('RESOLVED');
    expect(receipt.ticket_id).toBe(ticket.ticket_id);
    expect(lifter.getConflictTickets('br-diamond-001')[0]!.status).toBe('RESOLVED');
  });

  it('supports append-only Delete supersession in applyDelta and detects missing/unmapped trace nodes', () => {
    const u = makeTestUniverse();
    const lifter = createMigrationLifter();
    const execToken = u.makeToken(['OC-CAP-LIFT-EXECUTE']);
    const bundle = buildRichSampleBundle();

    const liftRes = lifter.liftBundle({
      ir_bundle: bundle,
      target_branch_id: 'br-delta-del',
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: execToken,
    });

    // Wrong prior_trace_map branch_id fails with E_LIFT_BRANCH_ISOLATION_VIOLATION
    try {
      lifter.applyDelta({
        delta_event: {
          event_id: 'evt-bad-br',
          sequence_num: 1,
          event_kind: 'Delete',
          occurred_at: { iso8601_utc: '2026-11-25T10:05:00Z', epoch_ms: NOW_UTC_MS + 5000 },
          domain: 'side_effects',
          target_node_id: bundle.side_effects[0]!.effect_id,
          updated_fragment_json: null,
          provenance: makeProvenance('generic', 'se'),
          checkpoint_cursor: 'cur-bad',
          checkpoint_digest: makeIrDigest('cur-bad'),
        },
        target_branch_id: 'br-other',
        prior_trace_map: liftRes.trace_map,
        lift_policy: DEFAULT_LIFT_POLICY,
        brlc_policy: DEFAULT_BRLC_POLICY,
        valid_window: VALID_WINDOW,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX + 1,
        now_utc_ms: NOW_UTC_MS + 5000,
        eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
        cap_token: execToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_BRANCH_ISOLATION_VIOLATION');
    }

    const delRes = lifter.applyDelta({
      delta_event: {
        event_id: 'evt-del-se',
        sequence_num: 2,
        event_kind: 'Delete',
        occurred_at: { iso8601_utc: '2026-11-25T10:05:00Z', epoch_ms: NOW_UTC_MS + 5000 },
        domain: 'side_effects',
        target_node_id: bundle.side_effects[0]!.effect_id,
        updated_fragment_json: null,
        provenance: makeProvenance('generic', 'se'),
        checkpoint_cursor: 'cur-2',
        checkpoint_digest: makeIrDigest('cur-2'),
      },
      target_branch_id: 'br-delta-del',
      prior_trace_map: liftRes.trace_map,
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 5000,
      eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
      cap_token: execToken,
    });

    expect(delRes.updated_forward_entries[0]!.disposition).toBe('SUPERSEDED');
    expect(delRes.updated_forward_entries[0]!.target_assertion_id).toBeNull();

    // Missing expected_ir_node_ids reported by verifyTraceCompleteness
    const incompleteReport = lifter.verifyTraceCompleteness({
      ir_bundle_hash: liftRes.trace_map.ir_bundle_hash,
      expected_ir_node_ids: [
        ...liftRes.trace_map.forward_index.map((f) => f.ir_node_id),
        'oc:ir:entity:missing-999',
      ],
      trace_map: liftRes.trace_map,
      dedup_ledger: liftRes.dedup_ledger,
    });
    expect(incompleteReport.complete).toBe(false);
    expect(incompleteReport.missing_ir_node_ids).toEqual(['oc:ir:entity:missing-999']);
  });

  it('produces identical lifted semantics regardless of source_system_kind (INV-LIFT-007)', () => {
    const u = makeTestUniverse();
    const token = u.makeToken(['OC-CAP-LIFT-EXECUTE']);

    const bundleA = buildRichSampleBundle('vendor-alpha');
    const bundleB = buildRichSampleBundle('vendor-beta');

    const lifterA = createMigrationLifter();
    const lifterB = createMigrationLifter();

    const resA = lifterA.liftBundle({
      ir_bundle: bundleA,
      target_branch_id: 'br-eq-a',
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const resB = lifterB.liftBundle({
      ir_bundle: bundleB,
      target_branch_id: 'br-eq-b',
      lift_policy: DEFAULT_LIFT_POLICY,
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(resA.dedup_ledger).toEqual(resB.dedup_ledger);
    expect(resA.schema_merge_report).toEqual(resB.schema_merge_report);
    expect(resA.lowered_policies).toEqual(resB.lowered_policies);
    expect(resA.lowered_machine_receipts.map((m) => m.spec_digest)).toEqual(
      resB.lowered_machine_receipts.map((m) => m.spec_digest)
    );
    expect(resA.quarantined_effects.map((q) => ({ reason: q.reason, pii: q.pii_classification }))).toEqual(
      resB.quarantined_effects.map((q) => ({ reason: q.reason, pii: q.pii_classification }))
    );
  });

  it('handles drop_policy_rules, IR version upgrades, temporal overlap conflicts, and trace tampering detection', () => {
    const u = makeTestUniverse();
    const execToken = u.makeToken(['OC-CAP-LIFT-EXECUTE']);
    const resolveToken = u.makeToken(['OC-CAP-LIFT-CONFLICT-RESOLVE']);
    const bundle = buildRichSampleBundle();

    const lifterV2 = createMigrationLifter({ activeIRVersion: '2.0.0' });
    const droppedSeId = bundle.side_effects[0]!.effect_id;
    const res = lifterV2.liftBundle({
      ir_bundle: bundle,
      target_branch_id: 'br-drop-v2',
      lift_policy: {
        ...DEFAULT_LIFT_POLICY,
        drop_policy_rules: [droppedSeId],
        overlap_policy: 'STRICT_REJECT',
      },
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: execToken,
    });

    const droppedEntry = res.trace_map.forward_index.find(
      (f) => f.ir_node_id === droppedSeId
    )!;
    expect(droppedEntry.disposition).toBe('DROPPED_BY_POLICY');
    expect(droppedEntry.target_s02_node_id).toBeNull();

    const completeness = lifterV2.verifyTraceCompleteness({
      ir_bundle_hash: res.trace_map.ir_bundle_hash,
      expected_ir_node_ids: res.trace_map.forward_index.map((f) => f.ir_node_id),
      trace_map: res.trace_map,
      dedup_ledger: res.dedup_ledger,
    });
    expect(completeness.complete).toBe(true);

    // Tampered trace_digest throws E_LIFT_TRACE_COMPLETENESS_FAILED
    try {
      lifterV2.verifyTraceCompleteness({
        ir_bundle_hash: res.trace_map.ir_bundle_hash,
        expected_ir_node_ids: res.trace_map.forward_index.map((f) => f.ir_node_id),
        trace_map: {
          ...res.trace_map,
          trace_digest: { ...res.trace_map.trace_digest, digest_hex: 'd'.repeat(64) },
        },
        dedup_ledger: res.dedup_ledger,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_TRACE_COMPLETENESS_FAILED');
    }

    // Temporal overlap under STRICT_REJECT produces CONFLICT_TEMPORAL_OVERLAP ticket
    const singletonEntity: IREntity = {
      ...bundle.entities[0]!,
      entity_id: 'oc:ir:entity:00000000000000000000000000000088',
      unknown_fields: {
        s02_target_node_id: 'oc:s02:entity:overlap-target',
        brlc_coord: { brand: 'acme', region: '*', locale: 'en-US', channel: 'web' },
      },
    };
    const overlapBundle = finalizeBundle({
      ...bundle,
      schemas: [bundle.schemas[0]!],
      entities: [singletonEntity],
      compositions: [],
      experience_policies: [],
      workflows: [],
      routes: {
        ...bundle.routes,
        host_bindings: bundle.routes.host_bindings.map((hb) => ({
          ...hb,
          root_entity_id: null,
        })),
        entries: [],
      },
      assets: [],
      identity_policies: [],
      side_effects: [],
    });

    const ovLift = lifterV2.liftBundle({
      ir_bundle: overlapBundle,
      target_branch_id: 'br-overlap-strict',
      lift_policy: { ...DEFAULT_LIFT_POLICY, overlap_policy: 'STRICT_REJECT' },
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: execToken,
    });

    const ovDelta = lifterV2.applyDelta({
      delta_event: {
        event_id: 'evt-ov-1',
        sequence_num: 1,
        event_kind: 'Upsert',
        occurred_at: { iso8601_utc: '2026-11-25T10:06:00Z', epoch_ms: NOW_UTC_MS + 6000 },
        domain: 'schemas_content',
        target_node_id: singletonEntity.entity_id,
        updated_fragment_json: JSON.stringify({
          entity_id: singletonEntity.entity_id,
          shared_fields: { sku: 'OVERLAP-NEW' },
        }),
        provenance: makeProvenance('generic', 'overlap'),
        checkpoint_cursor: 'cur-ov-1',
        checkpoint_digest: makeIrDigest('cur-ov-1'),
      },
      target_branch_id: 'br-overlap-strict',
      prior_trace_map: ovLift.trace_map,
      lift_policy: { ...DEFAULT_LIFT_POLICY, overlap_policy: 'STRICT_REJECT' },
      brlc_policy: DEFAULT_BRLC_POLICY,
      valid_window: VALID_WINDOW,
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 6000,
      eval_time_ns: EVAL_TIME_NS + 6_000_000_000,
      cap_token: execToken,
    });

    expect(ovDelta.new_conflict_tickets.length).toBe(1);
    const ovTicket = ovDelta.new_conflict_tickets[0]!;
    expect(ovTicket.conflict_kind).toBe('CONFLICT_TEMPORAL_OVERLAP');

    const ovReceipt = lifterV2.resolveConflictTicket({
      branch_id: 'br-overlap-strict',
      ticket_id: ovTicket.ticket_id,
      resolution_attestation: {
        conflict_hash: ovTicket.conflict_hash,
        resolution_strategy: 'RETRACT_COMPETITOR',
        signer: u.root1.principal,
        signature: u.signDigest(u.root1, ovTicket.conflict_hash),
      },
      revocation_frontier: u.frontier,
      root_key_set: u.rootKeySet,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 7000,
      eval_time_ns: EVAL_TIME_NS + 7_000_000_000,
      cap_token: resolveToken,
    });
    expect(ovReceipt.status).toBe('RESOLVED');

    // Resolving an already-resolved ticket fails with E_LIFT_CONFLICT_TICKET_NOT_FOUND
    try {
      lifterV2.resolveConflictTicket({
        branch_id: 'br-overlap-strict',
        ticket_id: ovTicket.ticket_id,
        resolution_attestation: {
          conflict_hash: ovTicket.conflict_hash,
          resolution_strategy: 'RETRACT_COMPETITOR',
          signer: u.root1.principal,
          signature: u.signDigest(u.root1, ovTicket.conflict_hash),
        },
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: NOW_TX + 3,
        now_utc_ms: NOW_UTC_MS + 8000,
        eval_time_ns: EVAL_TIME_NS + 8_000_000_000,
        cap_token: resolveToken,
      });
      expect.unreachable();
    } catch (err) {
      expect((err as ContractError).code).toBe('E_LIFT_CONFLICT_TICKET_NOT_FOUND');
    }
  });
});
