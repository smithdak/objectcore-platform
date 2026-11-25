import { describe, expect, it } from 'vitest';
import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
} from '@objectcore/canonical-ir';
import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type DedupLedger,
  type GenerateCertificateInput,
  type LiftTraceForwardEntry,
  type LiftTraceMap,
  type LiftTraceReverseEntry,
  type ParityThresholdPolicy,
  type ParityWaiver,
  type QuarantinedEffect,
  type TrafficCorpusProbeSet,
  type VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import { verifyContractImplementations } from '@objectcore/decision-contracts/harness';
import type { BranchId, LatticeCoord, TxCommitHash, ValidWindow } from '@objectcore/graph-contracts';
import type {
  IRBehavioralTraceBundle,
  IRBundle,
  IRDigest,
  IRRouteEntry,
  SourceProvenance,
} from '@objectcore/ir-contracts';
import {
  collectAllBundleIrNodeIds,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  computeTraceMapDigest,
  irBundleHashToContentDigest,
} from '@objectcore/migration-lifter';
import type { ClaimGraphSnapshot } from '@objectcore/proof-verifier';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  buildParityDiscrepancy,
  computeParityWaiverDigest,
  createParityProver,
  toCanonicalAst,
  type ParityProverEvent,
} from '../src/index.js';

const NOW_TX = 20;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_POLICY: ParityThresholdPolicy = {
  max_redirect_hops: 2,
  min_dom_structural_score: 0.9,
  max_perceptual_diff_ratio: 0.05,
  min_search_topk_overlap: 0.85,
  require_agent_surface_parity: true,
  forbid_critical_waivers: true,
  max_waivable_severity: 'HIGH',
  max_certificate_ttl_ms: 86_400_000,
};

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: 0,
  valid_to_ns: EVAL_TIME_NS + 1_000_000_000_000,
};

interface ParityTestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  verifierKeysByKeyId: Record<string, string>;
  makeToken: (actions: string[], overrides?: Partial<CapabilityTokenBody>) => CapabilityToken;
  makeWaiver: (
    discrepancyDigest: ContentDigest,
    overrides?: Partial<ParityWaiver>,
    signerOverride?: { principal: PrincipalId; kp: Ed25519Keypair }
  ) => ParityWaiver;
}

function makeTestUniverse(): ParityTestUniverse {
  const rootKp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root: 's13-parity-test-universe', epoch: 1 },
  });

  const kernelMeasurement = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { kernel: 's13-parity-prover' },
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

  const proposerPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:lifter-proposer-0001',
    key_id: 'proposer-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: proposerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:parity-verifier-0001',
    key_id: 'verifier-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelMeasurement,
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
    revoked_principal_ids: [],
    revoked_key_ids: [],
    signer_principal: rootPrincipal,
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(frontierBody),
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyPem),
  };

  const verifiersByKind = {
    PARITY_CERT: [verifierPrincipal],
    COUNTEREXAMPLE_WITNESS: [verifierPrincipal],
    DESIGN_A11Y: [verifierPrincipal],
    CLAIM_EVIDENCE: [verifierPrincipal],
    EDGE_RENDER: [verifierPrincipal],
  };
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(verifiersByKind),
    }),
    verifiers_by_kind: verifiersByKind,
  };

  let tokSeq = 0;
  let waiverSeq = 0;

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1: { principal: rootPrincipal, kp: rootKp },
    proposer: { principal: proposerPrincipal, kp: proposerKp },
    verifier: { principal: verifierPrincipal, kp: verifierKp },
    verifierKeysByKeyId: {
      [verifierPrincipal.key_id]: verifierKp.privateKeyPem,
    },
    makeToken: (actions, overrides) => {
      tokSeq++;
      const body: CapabilityTokenBody = {
        token_id: `tok-s13-${tokSeq}`,
        issuer: rootPrincipal,
        subject: proposerPrincipal,
        actions,
        lattice_scope: ALL_LATTICE_SCOPE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S13'] },
          node_prefixes: ['/subsystems/s13'],
          max_blast_radius_tier: 'MEDIUM',
        },
        not_before_tx: 0,
        not_after_tx: 1000,
        not_before_utc_ms: NOW_UTC_MS - 60_000,
        not_after_utc_ms: NOW_UTC_MS + 10_000_000,
        max_delegation_depth: 1,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: `s13-nonce-${tokSeq}`,
        ...overrides,
      };
      const tokenDigest = computeCapabilityTokenDigest(body);
      return {
        ...body,
        token_digest: tokenDigest,
        signature: signDigestEd25519(tokenDigest, rootPrincipal, rootKp.privateKeyPem),
      };
    },
    makeWaiver: (discrepancyDigest, overrides, signerOverride) => {
      waiverSeq++;
      const signer = signerOverride ?? { principal: rootPrincipal, kp: rootKp };
      const base = {
        waiver_id: overrides?.waiver_id ?? `waiver-s13-${waiverSeq}`,
        discrepancy_digest: discrepancyDigest,
        justification: overrides?.justification ?? 'Approved by HMC operator after review',
        signer: overrides?.signer ?? signer.principal,
        issued_at_utc_ms: overrides?.issued_at_utc_ms ?? NOW_UTC_MS - 1_000,
        expires_at_utc_ms: overrides?.expires_at_utc_ms ?? NOW_UTC_MS + 3_600_000,
      };
      const waiverDigest = computeParityWaiverDigest(base, discrepancyDigest.alg);
      return {
        ...base,
        quorum_attestation: overrides?.quorum_attestation ?? null,
        signature:
          overrides?.signature ??
          signDigestEd25519(waiverDigest, base.signer, signer.kp.privateKeyPem),
      };
    },
  };
}

function makeIrDigest(domain: IRDigest['domain'], label: string): IRDigest {
  const cd = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: { label },
  });
  return {
    alg: 'blake3-256',
    domain,
    digest_hex: cd.digest_hex,
  };
}

function makeProvenance(locator: string): SourceProvenance {
  return {
    source_system_kind: 'generic-web',
    source_locator: locator,
    source_revision: 'rev-1',
    source_hash: makeIrDigest('ir-blob', locator),
    extracted_at: { iso8601_utc: '2026-11-25T00:00:00Z', epoch_ms: NOW_UTC_MS },
    fidelity_tier: 'full_ast',
    confidence_score: 1.0,
    extraction_notes: [],
  };
}

function makeBaselineBundle(options?: {
  routes?: Array<{
    key: string;
    url: string;
    status: number;
    canonicalUrl?: string | null;
    hreflangLinks?: Record<string, string>;
    internalLinks?: string[];
    formEffectId?: string;
    searchEffectId?: string;
    nonMutatingForm?: boolean;
  }>;
}): IRBehavioralTraceBundle {
  const routes = options?.routes ?? [
    {
      key: 'GET:/en-us/home:anon:en-US:desktop_1440',
      url: 'https://acme.example.com/en-us/home',
      status: 200,
      canonicalUrl: 'https://acme.example.com/en-us/home',
      hreflangLinks: {
        'en-US': 'https://acme.example.com/en-us/home',
        'fr-FR': 'https://acme.example.com/fr-fr/accueil',
      },
      internalLinks: ['/fr-fr/accueil'],
      formEffectId: 'oc:ir:side_effect:contact_form',
      searchEffectId: 'oc:ir:side_effect:site_search',
      nonMutatingForm: true,
    },
    {
      key: 'GET:/fr-fr/accueil:anon:fr-FR:desktop_1440',
      url: 'https://acme.example.com/fr-fr/accueil',
      status: 200,
      canonicalUrl: 'https://acme.example.com/fr-fr/accueil',
      hreflangLinks: {
        'en-US': 'https://acme.example.com/en-us/home',
        'fr-FR': 'https://acme.example.com/fr-fr/accueil',
      },
      internalLinks: ['/en-us/home'],
    },
  ];

  const traces: IRBehavioralTraceBundle['traces'] = {};
  for (const r of routes) {
    const probes = [];
    if (r.formEffectId) {
      probes.push({
        effect_id: r.formEffectId,
        probe_kind: 'form_submission',
        input_digest: makeIrDigest('ir-trace', `form-in-${r.key}`),
        response_status: 200,
        response_digest: makeIrDigest('ir-trace', `form-out-${r.key}`),
        non_mutating_verified: r.nonMutatingForm ?? true,
        latency_ms: 12,
      });
    }
    if (r.searchEffectId) {
      probes.push({
        effect_id: r.searchEffectId,
        probe_kind: 'search_index',
        input_digest: makeIrDigest('ir-trace', `search-in-${r.key}`),
        response_status: 200,
        response_digest: makeIrDigest('ir-trace', `search-out-${r.key}`),
        non_mutating_verified: true,
        latency_ms: 8,
      });
    }

    const domDigest = makeIrDigest('ir-trace', `dom-${r.key}`);
    traces[r.key] = {
      request: {
        method: 'GET',
        url: r.url,
        sanitized_headers: { 'accept-language': r.key.includes('fr-FR') ? 'fr-FR' : 'en-US' },
        body_digest: null,
      },
      status: r.status,
      headers: { 'content-type': 'text/html; charset=utf-8' },
      redirect_chain: [],
      rendered_dom_digest: domDigest,
      rendered_dom_snapshot: {
        blob_id: `blob-${r.key}`,
        content_digest: domDigest,
        byte_length: 256,
        media_type: 'text/html',
        storage_scheme: 'cas-blob',
      },
      semantic_extract: {
        title: `Page ${r.url}`,
        meta_description: 'Canonical migration page',
        canonical_url: r.canonicalUrl ?? r.url,
        hreflang_links: r.hreflangLinks ?? {},
        headings_outline: ['h1:Welcome'],
        json_ld_blocks: [{ '@type': 'WebPage', name: 'Acme' }],
        aria_landmarks: ['banner', 'main', 'contentinfo'],
        internal_links: r.internalLinks ?? [],
      },
      persona_matrix_outcomes: [],
      synthetic_probe_results: probes,
      probe_error: null,
    };
  }

  const unsigned: IRBehavioralTraceBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-trace', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    captured_at: { iso8601_utc: '2026-11-25T00:00:00Z', epoch_ms: NOW_UTC_MS },
    source_base_url: 'https://acme.example.com',
    traces,
    unknown_extensions: {},
  };
  return {
    ...unsigned,
    bundle_hash: ComputeBehavioralTraceHash(unsigned),
  };
}

function makeIRBundle(routeOverrides?: IRRouteEntry[]): IRBundle {
  const defaultRoutes: IRRouteEntry[] = routeOverrides ?? [
    {
      route_id: 'oc:ir:route:home_en',
      host_pattern: 'acme.example.com',
      path_pattern: '/en-us/home',
      query_matchers: {},
      locale: 'en-US',
      precedence_rank: 10,
      specificity_tuple: { exact_literal_segs: 2, param_segs: 0, wildcard_segs: 0 },
      disposition: 'Serve200',
      target_entity_id: 'oc:ir:entity:home_en',
      redirect_target_url: null,
      status_code: 200,
      canonical_url: 'https://acme.example.com/en-us/home',
      hreflang_alternates: {
        'en-US': 'https://acme.example.com/en-us/home',
        'fr-FR': 'https://acme.example.com/fr-fr/accueil',
      },
      preserve_query_string: true,
    },
    {
      route_id: 'oc:ir:route:home_fr',
      host_pattern: 'acme.example.com',
      path_pattern: '/fr-fr/accueil',
      query_matchers: {},
      locale: 'fr-FR',
      precedence_rank: 10,
      specificity_tuple: { exact_literal_segs: 2, param_segs: 0, wildcard_segs: 0 },
      disposition: 'Serve200',
      target_entity_id: 'oc:ir:entity:home_fr',
      redirect_target_url: null,
      status_code: 200,
      canonical_url: 'https://acme.example.com/fr-fr/accueil',
      hreflang_alternates: {
        'en-US': 'https://acme.example.com/en-us/home',
        'fr-FR': 'https://acme.example.com/fr-fr/accueil',
      },
      preserve_query_string: true,
    },
  ];

  const unsigned: IRBundle = {
    bundle_hash: { alg: 'blake3-256', domain: 'ir-bundle', digest_hex: '0'.repeat(64) },
    ir_version: '1.0.0',
    adapter_id: 'generic-web',
    snapshot_epoch: { iso8601_utc: '2026-11-25T00:00:00Z', epoch_ms: NOW_UTC_MS },
    fidelity_tier: 'full_ast',
    schemas: [
      {
        schema_id: 'oc:ir:schema:landing_page',
        logical_name: 'LandingPage',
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
        entity_id: 'oc:ir:entity:home_en',
        schema_id: 'oc:ir:schema:landing_page',
        canonical_slug: '/en-us/home',
        version_id: 'v1',
        lifecycle_state_ref: 'published',
        is_fallback_shared: false,
        localized_fields: { 'en-US': { title: 'Welcome' } },
        shared_fields: {},
        parent_entity_id: null,
        unknown_fields: {},
      },
      {
        entity_id: 'oc:ir:entity:home_fr',
        schema_id: 'oc:ir:schema:landing_page',
        canonical_slug: '/fr-fr/accueil',
        version_id: 'v1',
        lifecycle_state_ref: 'published',
        is_fallback_shared: false,
        localized_fields: { 'fr-FR': { title: 'Bienvenue' } },
        shared_fields: {},
        parent_entity_id: null,
        unknown_fields: {},
      },
    ],
    compositions: [
      {
        tree_id: 'oc:ir:comp:home_en_tree',
        target_entity_id: 'oc:ir:entity:home_en',
        scope_locale: 'en-US',
        channel_hint: 'web',
        root_slots: {
          main: [
            {
              node_id: 'oc:ir:compnode:hero',
              slot_name: 'main',
              order_index: 0,
              component_intent: {
                component_name: 'HeroBanner',
                intent_category: 'hero',
                prop_schema_ref: null,
              },
              props: {
                heading: { value_type: 'string', value: 'Welcome' },
              },
              data_bindings: [],
              purity: 'pure_data',
              residual_template_ast_or_markup: null,
              children: [],
              personalization_policy_ref: null,
              unknown_fields: {},
            },
          ],
        },
      },
    ],
    experience_policies: [],
    workflows: [],
    routes: {
      table_id: 'oc:ir:routetable:main',
      host_bindings: [
        {
          host_pattern: 'acme.example.com',
          scheme: 'https',
          port: null,
          default_locale: 'en-US',
          root_entity_id: 'oc:ir:entity:home_en',
          site_key: 'acme-main',
        },
      ],
      entries: defaultRoutes,
      unknown_fields: {},
    },
    assets: [],
    identity_policies: [],
    side_effects: [
      {
        effect_id: 'oc:ir:side_effect:contact_form',
        kind: 'form_submission',
        name: 'ContactForm',
        trigger_binding: 'submit',
        endpoint_descriptor: {
          method: 'POST',
          target_url_or_path: '/api/contact',
          auth_mode: 'anonymous',
        },
        search_schema: null,
        form_schema: {
          form_id: 'contact',
          fields: [],
          validation_rules: [],
          submit_actions: ['notify'],
          anti_spam_kind: null,
        },
        pii_classification: 'moderate_contact',
        idempotency_hint: 'side_effecting_sandbox_only',
        quarantined_opaque: null,
        unknown_fields: {},
      },
      {
        effect_id: 'oc:ir:side_effect:site_search',
        kind: 'search_index',
        name: 'SiteSearch',
        trigger_binding: 'query',
        endpoint_descriptor: {
          method: 'GET',
          target_url_or_path: '/api/search',
          auth_mode: 'anonymous',
        },
        search_schema: {
          index_name: 'site-pages',
          analyzer_kind: 'standard',
          tokenized_fields: ['title', 'body'],
          facet_fields: ['locale'],
          boost_weights: { title: 2.0 },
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
      'oc:ir:entity:home_en': makeProvenance('entity/home_en'),
      'oc:ir:entity:home_fr': makeProvenance('entity/home_fr'),
    },
    dangling_refs: [],
    unknown_extensions: {},
  };

  return {
    ...unsigned,
    bundle_hash: ComputeIRBundleHash({ alg: 'blake3-256', bundle: unsigned }),
  };
}

function buildBijectiveTraceAndDedup(
  bundle: IRBundle,
  branchId: BranchId,
  branchCommitHash: TxCommitHash
): { traceMap: LiftTraceMap; dedupLedger: DedupLedger } {
  const irBundleHash = irBundleHashToContentDigest(bundle);
  const allItems = collectAllBundleIrNodeIds(bundle);

  const forwardIndex: LiftTraceForwardEntry[] = [];
  const reverseIndex: LiftTraceReverseEntry[] = [];
  const seen = new Set<string>();

  for (const item of allItems) {
    if (seen.has(item.ir_node_id)) continue;
    seen.add(item.ir_node_id);
    const s02NodeId = `s02:node:${item.ir_node_id}`;
    const assertionId = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { s02NodeId, ir_node_id: item.ir_node_id },
    });
    forwardIndex.push({
      ir_node_id: item.ir_node_id,
      ir_domain: item.ir_domain,
      disposition: 'LIFTED',
      target_s02_node_id: s02NodeId,
      target_assertion_id: assertionId,
      target_coord: { brand: 'acme', region: '*', locale: '*', channel: 'web' },
      dedup_cluster_id: null,
      quarantine_id: null,
      source_provenance_digest: computeSourceProvenanceDigest(
        bundle.provenance_index[item.ir_node_id],
        { ir_node_id: item.ir_node_id, bundle_hash: bundle.bundle_hash }
      ),
    });
    reverseIndex.push({
      s02_node_id: s02NodeId,
      ir_node_ids: [item.ir_node_id],
      dedup_cluster_id: null,
      related_edge_ids: [],
      lowered_machine_ids: [],
      lowered_policy_ids: [],
    });
  }

  const traceBody = {
    trace_map_id: `trc-${irBundleHash.digest_hex.slice(0, 16)}`,
    ir_bundle_hash: irBundleHash,
    branch_id: branchId,
    branch_commit_hash: branchCommitHash,
    forward_index: forwardIndex,
    reverse_index: reverseIndex,
  };
  const traceMap: LiftTraceMap = {
    ...traceBody,
    trace_digest: computeTraceMapDigest(traceBody),
  };

  const ledgerBody = {
    clusters: [],
    total_input_items: forwardIndex.length,
    total_canonical_nodes: reverseIndex.length,
    compression_ratio: 1,
  };
  const dedupLedger: DedupLedger = {
    ...ledgerBody,
    ledger_digest: computeLiftDigest(ledgerBody, 'proof-node'),
  };

  return { traceMap, dedupLedger };
}

function makeBranchCommitHash(label: string): TxCommitHash {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'branch',
    profile: 'OC-CANON-JSON-v1',
    value: { branch: label },
  });
}

function makeValidGenerateInput(
  u: ParityTestUniverse,
  overrides?: Partial<GenerateCertificateInput>
): GenerateCertificateInput {
  const irBundle = overrides?.ir_bundle ?? makeIRBundle();
  const baselineBundle = overrides?.baseline_bundle ?? makeBaselineBundle();
  const r1BranchId = overrides?.r1_branch_id ?? 'r1-migration-branch';
  const r1CommitHash = overrides?.r1_branch_commit_hash ?? makeBranchCommitHash(r1BranchId);
  const { traceMap, dedupLedger } = buildBijectiveTraceAndDedup(
    irBundle,
    r1BranchId,
    r1CommitHash
  );

  const trafficCorpus: TrafficCorpusProbeSet = overrides?.traffic_corpus ?? {
    corpus_id: 'corpus-acme-v1',
    urls: [
      'https://acme.example.com/en-us/home',
      'https://acme.example.com/fr-fr/accueil',
    ],
    expected_statuses: {
      'https://acme.example.com/en-us/home': 200,
      'https://acme.example.com/fr-fr/accueil': 200,
    },
  };

  return {
    ir_bundle: irBundle,
    baseline_bundle: baselineBundle,
    traffic_corpus: trafficCorpus,
    trace_map: overrides?.trace_map ?? traceMap,
    dedup_ledger: overrides?.dedup_ledger ?? dedupLedger,
    quarantined_effects: overrides?.quarantined_effects ?? [],
    r1_branch_id: r1BranchId,
    r1_branch_commit_hash: r1CommitHash,
    lattice_scope: overrides?.lattice_scope ?? ALL_LATTICE_SCOPE,
    policy: overrides?.policy ?? DEFAULT_POLICY,
    candidate_waivers: overrides?.candidate_waivers ?? [],
    proposer_principal_id: overrides?.proposer_principal_id ?? u.proposer.principal.id,
    verifier_principal: overrides?.verifier_principal ?? u.verifier.principal,
    root_key_set: overrides?.root_key_set ?? u.rootKeySet,
    revocation_frontier: overrides?.revocation_frontier ?? u.frontier,
    now_tx: overrides?.now_tx ?? NOW_TX,
    now_utc_ms: overrides?.now_utc_ms ?? NOW_UTC_MS,
    eval_time_ns: overrides?.eval_time_ns ?? EVAL_TIME_NS,
    cap_token: overrides?.cap_token ?? u.makeToken(['OC-CAP-PARITY-CERTIFY', 'OC-CAP-PARITY-VERIFY']),
  };
}

describe('@objectcore/migration-parity (S13, OC-CTR-PARITY-001)', () => {
  it('conforms to OC-CTR-PARITY-001 contract operation shape', () => {
    const prover = createParityProver();
    const res = verifyContractImplementations({
      'OC-CTR-PARITY-001': prover as unknown as Record<string, (...args: unknown[]) => unknown>,
    });
    const parityFailures = res.failures.filter((f) => f.includes('OC-CTR-PARITY-001'));
    expect(parityFailures).toEqual([]);
  });

  it('generates and verifies a TCB-signed 3-plane PASS MigrationParityCertificate and evaluates OC-PROOF-MIGRATION-PARITY plugin', () => {
    const u = makeTestUniverse();
    const events: ParityProverEvent[] = [];
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      onEvent: (ev) => events.push(ev),
    });

    const genInput = makeValidGenerateInput(u);
    const cert = prover.generateCertificate(genInput);

    expect(cert.verdict).toBe('PASS');
    expect(cert.counterexample_witness_digests).toEqual([]);
    expect(cert.signed_waivers).toEqual([]);

    // Plane 1: Cert_Routing
    expect(cert.cert_routing.ir_route_coverage_pct).toBe(100);
    expect(cert.cert_routing.corpus_coverage_pct).toBe(100);
    expect(cert.cert_routing.status_equivalence_passed).toBe(true);
    expect(cert.cert_routing.canonical_hreflang_symmetric).toBe(true);
    expect(cert.cert_routing.redirect_cycles_detected).toBe(0);
    expect(cert.cert_routing.unwaived_404_5xx_count).toBe(0);
    expect(cert.cert_routing.discrepancies).toEqual([]);

    // Plane 2: Cert_Semantic
    expect(cert.cert_semantic.ir_entities_expected).toBe(2);
    expect(cert.cert_semantic.ir_entities_accounted).toBe(2);
    expect(cert.cert_semantic.injective_reverse_verified).toBe(true);
    expect(cert.cert_semantic.broken_internal_links_count).toBe(0);
    expect(cert.cert_semantic.s04_design_a11y_receipt_digests.length).toBeGreaterThan(0);
    expect(cert.cert_semantic.s04_claim_evidence_receipt_digests.length).toBeGreaterThan(0);
    expect(cert.cert_semantic.discrepancies).toEqual([]);

    // Plane 3: Cert_Behavior
    expect(cert.cert_behavior.matrix_cells_evaluated).toBe(2);
    expect(cert.cert_behavior.dom_structural_score_min).toBeGreaterThanOrEqual(
      DEFAULT_POLICY.min_dom_structural_score
    );
    expect(cert.cert_behavior.perceptual_diff_ratio_max).toBeLessThanOrEqual(
      DEFAULT_POLICY.max_perceptual_diff_ratio
    );
    expect(cert.cert_behavior.form_sink_parity_passed).toBe(true);
    expect(cert.cert_behavior.search_topk_overlap_min).toBeGreaterThanOrEqual(
      DEFAULT_POLICY.min_search_topk_overlap
    );
    expect(cert.cert_behavior.agent_surface_parity_passed).toBe(true);
    expect(cert.cert_behavior.s04_edge_render_receipt_digests.length).toBeGreaterThan(0);
    expect(cert.cert_behavior.discrepancies).toEqual([]);

    // TCB ProofReceipt & Signature
    expect(cert.parity_proof_receipt.proof_kind).toBe('PARITY_CERT');
    expect(cert.parity_proof_receipt.predicate_id).toBe('OC-PROOF-MIGRATION-PARITY');
    expect(cert.cert_digest.domain).toBe('parity-cert');
    expect(events.map((e) => e.event_id)).toEqual(['OC-EVT-PARITY-CERT-ISSUED']);

    // Verify certificate signature & cutover admission
    const verdict = prover.verifyCertificateSignature({
      certificate: cert,
      expected_ir_bundle_hash: irBundleHashToContentDigest(genInput.ir_bundle),
      expected_baseline_hash: genInput.baseline_bundle.bundle_hash,
      expected_r1_branch_commit_hash: genInput.r1_branch_commit_hash,
      committed_merkle_roots: [cert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });

    expect(verdict.valid_signature).toBe(true);
    expect(verdict.valid_proof_receipt).toBe(true);
    expect(verdict.binding_matched).toBe(true);
    expect(verdict.waivers_valid).toBe(true);
    expect(verdict.expired).toBe(false);
    expect(verdict.verdict).toBe('PASS');
    expect(verdict.valid_for_cutover).toBe(true);
    expect(verdict.rejection_codes).toEqual([]);

    // Evaluate S04 OC-REG-PROOF-RULE plugin
    const ruleOut = prover.evaluateParityRulePlugin({
      certificate: cert,
      expected_branch_commit_hash: genInput.r1_branch_commit_hash,
      cap_token: u.makeToken(['OC-CAP-PARITY-CERTIFY']),
    });
    expect(ruleOut.predicate_id).toBe('OC-PROOF-MIGRATION-PARITY');
    expect(ruleOut.passed).toBe(true);
    expect(ruleOut.verdict).toBe('PASS');
    expect(ruleOut.counterexample_witness_digests).toEqual([]);
  });

  it('rejects self-attestation, unauthorized capabilities, and triple hash mismatches', () => {
    const u = makeTestUniverse();
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });

    // Self-attestation forbidden (AXIOM-TCB-07)
    const selfInput = makeValidGenerateInput(u, {
      proposer_principal_id: u.verifier.principal.id,
    });
    expect(() => prover.generateCertificate(selfInput)).toThrowError(ContractError);
    try {
      prover.generateCertificate(selfInput);
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_SELF_ATTESTATION_FORBIDDEN');
    }

    // Unauthorized capability
    const badCapInput = makeValidGenerateInput(u, {
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']), // lacks OC-CAP-PARITY-CERTIFY
    });
    try {
      prover.generateCertificate(badCapInput);
      expect.unreachable('expected E_PARITY_UNAUTHORIZED_CAPABILITY');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_UNAUTHORIZED_CAPABILITY');
    }

    // TraceMap branch commit mismatch
    const baseInput = makeValidGenerateInput(u);
    const badCommitInput: GenerateCertificateInput = {
      ...baseInput,
      r1_branch_commit_hash: makeBranchCommitHash('different-branch-commit'),
    };
    try {
      prover.generateCertificate(badCommitInput);
      expect.unreachable('expected E_PARITY_HASH_BINDING_MISMATCH');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_HASH_BINDING_MISMATCH');
    }
  });

  it('detects signature tampering, uncommitted Merkle roots, hash binding drift, and TTL expiry in verifyCertificateSignature', () => {
    const u = makeTestUniverse();
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });
    const genInput = makeValidGenerateInput(u);
    const cert = prover.generateCertificate(genInput);
    const expectedIrHash = irBundleHashToContentDigest(genInput.ir_bundle);

    // 1. Tampered signature
    const badSigCert = {
      ...cert,
      signature: {
        ...cert.signature,
        signature_hex: '0'.repeat(128),
      },
    };
    const badSigVerdict = prover.verifyCertificateSignature({
      certificate: badSigCert,
      expected_ir_bundle_hash: expectedIrHash,
      expected_baseline_hash: genInput.baseline_bundle.bundle_hash,
      expected_r1_branch_commit_hash: genInput.r1_branch_commit_hash,
      committed_merkle_roots: [cert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });
    expect(badSigVerdict.valid_signature).toBe(false);
    expect(badSigVerdict.valid_for_cutover).toBe(false);
    expect(badSigVerdict.rejection_codes).toContain('E_PARITY_SIGNATURE_INVALID');

    // 2. Branch commit mismatch
    const wrongCommitVerdict = prover.verifyCertificateSignature({
      certificate: cert,
      expected_ir_bundle_hash: expectedIrHash,
      expected_baseline_hash: genInput.baseline_bundle.bundle_hash,
      expected_r1_branch_commit_hash: makeBranchCommitHash('mutated-branch'),
      committed_merkle_roots: [cert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });
    expect(wrongCommitVerdict.binding_matched).toBe(false);
    expect(wrongCommitVerdict.valid_for_cutover).toBe(false);
    expect(wrongCommitVerdict.rejection_codes).toContain('E_PARITY_BRANCH_COMMIT_MISMATCH');

    // 3. Uncommitted Merkle root
    const badMerkleVerdict = prover.verifyCertificateSignature({
      certificate: cert,
      expected_ir_bundle_hash: expectedIrHash,
      expected_baseline_hash: genInput.baseline_bundle.bundle_hash,
      expected_r1_branch_commit_hash: genInput.r1_branch_commit_hash,
      committed_merkle_roots: [makeBranchCommitHash('uncommitted-root')],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });
    expect(badMerkleVerdict.valid_proof_receipt).toBe(false);
    expect(badMerkleVerdict.valid_for_cutover).toBe(false);
    expect(badMerkleVerdict.rejection_codes).toContain('E_PARITY_PROOF_RECEIPT_INVALID');

    // 4. Expired certificate (using fresh RevocationFrontier at the later timestamp)
    const futureUtcMs = cert.expires_at_utc_ms + 1;
    const futureFrontierBody = {
      frontier_epoch: 2,
      issued_at_tx: NOW_TX,
      issued_at_utc_ms: futureUtcMs,
      max_staleness_ms: 86_400_000,
      revoked_token_merkle_root: u.frontier.revoked_token_merkle_root,
      revoked_token_digests: [],
      revoked_key_ids: [],
      revoked_principal_ids: [],
      signer_principal: u.root1.principal,
    };
    const futureFrontierDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'revocation',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(futureFrontierBody),
    });
    const futureFrontier: RevocationFrontier = {
      ...futureFrontierBody,
      frontier_digest: futureFrontierDigest,
      signature: signDigestEd25519(futureFrontierDigest, u.root1.principal, u.root1.kp.privateKeyPem),
    };
    const expiredVerdict = prover.verifyCertificateSignature({
      certificate: cert,
      expected_ir_bundle_hash: expectedIrHash,
      expected_baseline_hash: genInput.baseline_bundle.bundle_hash,
      expected_r1_branch_commit_hash: genInput.r1_branch_commit_hash,
      committed_merkle_roots: [cert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: futureFrontier,
      now_tx: NOW_TX,
      now_utc_ms: futureUtcMs,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY'], {
        not_after_utc_ms: futureUtcMs + 1_000_000,
      }),
    });
    expect(expiredVerdict.expired).toBe(true);
    expect(expiredVerdict.valid_for_cutover).toBe(false);
    expect(expiredVerdict.rejection_codes).toContain('E_PARITY_CERTIFICATE_EXPIRED');

    // 5. evaluateParityRulePlugin rejects branch commit mismatch
    try {
      prover.evaluateParityRulePlugin({
        certificate: cert,
        expected_branch_commit_hash: makeBranchCommitHash('wrong-commit'),
        cap_token: u.makeToken(['OC-CAP-PARITY-CERTIFY']),
      });
      expect.unreachable('expected E_PARITY_HASH_BINDING_MISMATCH');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_HASH_BINDING_MISMATCH');
    }
  });

  it('rejects redirect cycles via Tarjan SCC (E_PARITY_ROUTING_CYCLE_DETECTED) and catches corpus 404/hreflang failures', () => {
    const u = makeTestUniverse();
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });

    // 2-node redirect cycle: /old-a -> /old-b -> /old-a
    const cycleRoutes: IRRouteEntry[] = [
      {
        route_id: 'oc:ir:route:cycle_a',
        host_pattern: 'acme.example.com',
        path_pattern: '/old-a',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 1,
        specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Redirect3xx',
        target_entity_id: null,
        redirect_target_url: 'https://acme.example.com/old-b',
        status_code: 301,
        canonical_url: null,
        hreflang_alternates: {},
        preserve_query_string: true,
      },
      {
        route_id: 'oc:ir:route:cycle_b',
        host_pattern: 'acme.example.com',
        path_pattern: '/old-b',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 1,
        specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Redirect3xx',
        target_entity_id: null,
        redirect_target_url: 'https://acme.example.com/old-a',
        status_code: 301,
        canonical_url: null,
        hreflang_alternates: {},
        preserve_query_string: true,
      },
    ];
    const cycleIr = makeIRBundle(cycleRoutes);
    const cycleInput = makeValidGenerateInput(u, { ir_bundle: cycleIr });
    try {
      prover.generateCertificate(cycleInput);
      expect.unreachable('expected E_PARITY_ROUTING_CYCLE_DETECTED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_ROUTING_CYCLE_DETECTED');
    }

    // Unmapped corpus URL (404) & asymmetric hreflang
    const asymRoutes = makeIRBundle().routes.entries.map((r) =>
      r.route_id === 'oc:ir:route:home_fr' ? { ...r, hreflang_alternates: {} } : r
    );
    const asymIr = makeIRBundle(asymRoutes);
    const asymInput = makeValidGenerateInput(u, {
      ir_bundle: asymIr,
      traffic_corpus: {
        corpus_id: 'corpus-with-missing-url',
        urls: [
          'https://acme.example.com/en-us/home',
          'https://acme.example.com/fr-fr/accueil',
          'https://acme.example.com/missing-page',
        ],
        expected_statuses: {
          'https://acme.example.com/en-us/home': 200,
          'https://acme.example.com/fr-fr/accueil': 200,
          'https://acme.example.com/missing-page': 200,
        },
      },
    });
    const failCert = prover.generateCertificate(asymInput);
    expect(failCert.verdict).toBe('FAIL');
    expect(failCert.cert_routing.status_equivalence_passed).toBe(false);
    expect(failCert.cert_routing.canonical_hreflang_symmetric).toBe(false);
    expect(failCert.cert_routing.unwaived_404_5xx_count).toBe(1);
    expect(failCert.cert_routing.corpus_coverage_pct).toBeLessThan(100);
    expect(failCert.counterexample_witness_digests.length).toBeGreaterThan(0);
    expect(failCert.parity_proof_receipt.proof_kind).toBe('COUNTEREXAMPLE_WITNESS');
  });

  it('throws E_PARITY_ACCOUNTING_INCOMPLETE on incomplete LiftTraceMap and detects broken internal links and S04 proof failures', () => {
    const u = makeTestUniverse();
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });

    // 1. Incomplete LiftTraceMap
    const baseInput = makeValidGenerateInput(u);
    const strippedForward = baseInput.trace_map.forward_index.slice(0, -1);
    const strippedBody = {
      trace_map_id: baseInput.trace_map.trace_map_id,
      ir_bundle_hash: baseInput.trace_map.ir_bundle_hash,
      branch_id: baseInput.trace_map.branch_id,
      branch_commit_hash: baseInput.trace_map.branch_commit_hash,
      forward_index: strippedForward,
      reverse_index: baseInput.trace_map.reverse_index,
    };
    const badTraceMap: LiftTraceMap = {
      ...strippedBody,
      trace_digest: computeTraceMapDigest(strippedBody),
    };
    try {
      prover.generateCertificate({ ...baseInput, trace_map: badTraceMap });
      expect.unreachable('expected E_PARITY_ACCOUNTING_INCOMPLETE');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_ACCOUNTING_INCOMPLETE');
    }

    // 2. Broken internal link in baseline trace
    const brokenBaseline = makeBaselineBundle({
      routes: [
        {
          key: 'GET:/en-us/home:anon:en-US:desktop_1440',
          url: 'https://acme.example.com/en-us/home',
          status: 200,
          hreflangLinks: {
            'en-US': 'https://acme.example.com/en-us/home',
            'fr-FR': 'https://acme.example.com/fr-fr/accueil',
          },
          internalLinks: ['/non-existent-internal-link'],
        },
        {
          key: 'GET:/fr-fr/accueil:anon:fr-FR:desktop_1440',
          url: 'https://acme.example.com/fr-fr/accueil',
          status: 200,
          hreflangLinks: {
            'en-US': 'https://acme.example.com/en-us/home',
            'fr-FR': 'https://acme.example.com/fr-fr/accueil',
          },
          internalLinks: ['/en-us/home'],
        },
      ],
    });
    const brokenLinkCert = prover.generateCertificate(
      makeValidGenerateInput(u, { baseline_bundle: brokenBaseline })
    );
    expect(brokenLinkCert.verdict).toBe('FAIL');
    expect(brokenLinkCert.cert_semantic.broken_internal_links_count).toBe(1);

    // 3. S04 Design/A11y contrast failure & Claim closure failure
    const failingA11yArtifact: VerifiableArtifactIR = {
      artifact_id: 'a11y-bad-contrast',
      artifact_digest: makeIrDigest('ir-bundle', 'a11y-bad') as unknown as ContentDigest,
      target_coord: { brand: 'acme', region: '*', locale: 'en-US', channel: 'web' },
      conformance_level: 'WCAG_22_AA',
      design_tokens: [],
      style_nodes: [
        {
          node_id: 'low-contrast-btn',
          fg_srgb_hex: '#9ca3af',
          bg_srgb_hex: '#ffffff',
          font_size_px_milli: 14000,
          font_weight: 400,
          is_ui_component: false,
          bounding_width_px_milli: 100000,
          bounding_height_px_milli: 40000,
        },
      ],
      initial_focus_node_id: null,
      focus_edges: [],
      landmarks: [
        {
          node_id: 'lm-main',
          landmark_role: 'MAIN',
          heading_level: 1,
          accessible_name: 'Main',
          parent_landmark_id: null,
        },
      ],
      viewport_checks: [],
    };
    const uncitedClaimGraph: ClaimGraphSnapshot = {
      claims: [
        {
          claim_id: 's02:claim:uncited-1',
          assertion_digest: ComputeCanonicalDigest({
            alg: 'blake3-256',
            domain: 'node',
            profile: 'OC-CANON-JSON-v1',
            value: { claim: 1 },
          }),
          polarity: 'NORMATIVE',
          requires_citation: true,
          statement_digest: ComputeCanonicalDigest({
            alg: 'blake3-256',
            domain: 'proof-leaf',
            profile: 'OC-CANON-JSON-v1',
            value: { stmt: '99.99% uptime' },
          }),
          lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
          valid_window: VALID_WINDOW,
        },
      ],
      evidence: [],
      claimEdges: [],
      negatesEdges: [],
    };
    const s04FailProver = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      designA11yArtifacts: [failingA11yArtifact],
      claimGraph: uncitedClaimGraph,
    });
    const s04FailCert = s04FailProver.generateCertificate(makeValidGenerateInput(u));
    expect(s04FailCert.verdict).toBe('FAIL');
    expect(
      s04FailCert.cert_semantic.discrepancies.some((d) =>
        d.actual_summary.includes('E_PROOF_WCAG_CONTRAST_FAILED')
      )
    ).toBe(true);
    expect(
      s04FailCert.cert_semantic.discrepancies.some((d) =>
        d.actual_summary.includes('E_PROOF_CLAIM_UNCITED')
      )
    ).toBe(true);
  });

  it('fails Cert_Behavior when DOM structural, perceptual diff, search overlap, form sink, or agent surface thresholds fail', () => {
    const u = makeTestUniverse();
    const events: ParityProverEvent[] = [];
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      onEvent: (ev) => events.push(ev),
      behaviorCellEvaluator: ({ cellKey }) => {
        if (cellKey.includes('en-us/home')) {
          return {
            dom_structural_score: 0.72,
            perceptual_diff_ratio: 0.14,
            search_topk_overlap: 0.5,
            form_sink_parity_passed: false,
            agent_surface_parity_passed: false,
          };
        }
        return undefined;
      },
    });

    const genInput = makeValidGenerateInput(u);
    const cert = prover.generateCertificate(genInput);

    expect(cert.verdict).toBe('FAIL');
    expect(cert.cert_behavior.dom_structural_score_min).toBe(0.72);
    expect(cert.cert_behavior.perceptual_diff_ratio_max).toBe(0.14);
    expect(cert.cert_behavior.search_topk_overlap_min).toBe(0.5);
    expect(cert.cert_behavior.form_sink_parity_passed).toBe(false);
    expect(cert.cert_behavior.agent_surface_parity_passed).toBe(false);
    expect(cert.cert_behavior.discrepancies.length).toBe(5);
    expect(cert.counterexample_witness_digests.length).toBe(5);
    expect(events.map((e) => e.event_id)).toEqual(['OC-EVT-PARITY-CERT-FAILED']);

    // Verify certificate signature is valid cryptographically, yet valid_for_cutover is false due to FAIL verdict
    const verdict = prover.verifyCertificateSignature({
      certificate: cert,
      expected_ir_bundle_hash: irBundleHashToContentDigest(genInput.ir_bundle),
      expected_baseline_hash: genInput.baseline_bundle.bundle_hash,
      expected_r1_branch_commit_hash: genInput.r1_branch_commit_hash,
      committed_merkle_roots: [cert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });
    expect(verdict.valid_signature).toBe(true);
    expect(verdict.valid_proof_receipt).toBe(true);
    expect(verdict.valid_for_cutover).toBe(false);
    expect(verdict.verdict).toBe('FAIL');

    const ruleOut = prover.evaluateParityRulePlugin({
      certificate: cert,
      expected_branch_commit_hash: genInput.r1_branch_commit_hash,
      cap_token: u.makeToken(['OC-CAP-PARITY-CERTIFY']),
    });
    expect(ruleOut.passed).toBe(false);
    expect(ruleOut.counterexample_witness_digests.length).toBe(5);
  });

  it('supports HUMAN_ROOT-signed ParityWaivers (PASS_WITH_WAIVERS) and rejects expired, over-severity, and CRITICAL waivers', () => {
    const u = makeTestUniverse();
    const events: ParityProverEvent[] = [];
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      onEvent: (ev) => events.push(ev),
    });

    const quarantine: QuarantinedEffect = {
      quarantine_id: 'quar-custom-widget-1',
      ir_node_id: 'oc:ir:compnode:hero',
      reason: 'HYBRID_IMPERATIVE_RESIDUAL',
      opaque_fragment_digest: makeIrDigest('ir-blob', 'opaque-widget'),
      source_provenance_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proof-node',
        profile: 'OC-CANON-JSON-v1',
        value: { prov: 'widget' },
      }),
      inferred_io_contract: {},
      pii_classification: 'NONE',
      remediation_path: 'HMC_WAIVER',
      s02_artifact_node_id: 's02:node:quar-custom-widget-1',
    };

    // Unwaived quarantine -> FAIL
    const unwaivedCert = prover.generateCertificate(
      makeValidGenerateInput(u, { quarantined_effects: [quarantine] })
    );
    expect(unwaivedCert.verdict).toBe('FAIL');
    expect(unwaivedCert.cert_semantic.discrepancies).toHaveLength(1);
    const discDigest = unwaivedCert.cert_semantic.discrepancies[0]!.discrepancy_digest;

    // 1. Valid HUMAN_ROOT waiver -> PASS_WITH_WAIVERS
    const validWaiver = u.makeWaiver(discDigest);
    const waivedCert = prover.generateCertificate(
      makeValidGenerateInput(u, {
        quarantined_effects: [quarantine],
        candidate_waivers: [validWaiver],
      })
    );
    expect(waivedCert.verdict).toBe('PASS_WITH_WAIVERS');
    expect(waivedCert.signed_waivers).toHaveLength(1);
    expect(waivedCert.counterexample_witness_digests).toEqual([]);
    expect(events.some((e) => e.event_id === 'OC-EVT-PARITY-WAIVER-APPLIED')).toBe(true);

    const waivedVerify = prover.verifyCertificateSignature({
      certificate: waivedCert,
      expected_ir_bundle_hash: waivedCert.ir_bundle_hash,
      expected_baseline_hash: waivedCert.baseline_hash,
      expected_r1_branch_commit_hash: waivedCert.r1_branch_commit_hash,
      committed_merkle_roots: [waivedCert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });
    expect(waivedVerify.valid_for_cutover).toBe(true);
    expect(waivedVerify.waivers_valid).toBe(true);
    expect(waivedVerify.verdict).toBe('PASS_WITH_WAIVERS');

    // Verify certificate rejects once waiver expires (before certificate TTL)
    const afterWaiverExpiry = prover.verifyCertificateSignature({
      certificate: waivedCert,
      expected_ir_bundle_hash: waivedCert.ir_bundle_hash,
      expected_baseline_hash: waivedCert.baseline_hash,
      expected_r1_branch_commit_hash: waivedCert.r1_branch_commit_hash,
      committed_merkle_roots: [waivedCert.parity_proof_receipt.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: validWaiver.expires_at_utc_ms + 1,
      cap_token: u.makeToken(['OC-CAP-PARITY-VERIFY']),
    });
    expect(afterWaiverExpiry.waivers_valid).toBe(false);
    expect(afterWaiverExpiry.valid_for_cutover).toBe(false);
    expect(afterWaiverExpiry.rejection_codes).toContain('E_PARITY_WAIVER_INVALID_OR_EXPIRED');

    // 2. Expired waiver rejected on generateCertificate
    const expiredWaiver = u.makeWaiver(discDigest, {
      issued_at_utc_ms: NOW_UTC_MS - 10_000,
      expires_at_utc_ms: NOW_UTC_MS - 1,
    });
    try {
      prover.generateCertificate(
        makeValidGenerateInput(u, {
          quarantined_effects: [quarantine],
          candidate_waivers: [expiredWaiver],
        })
      );
      expect.unreachable('expected E_PARITY_WAIVER_INVALID_OR_EXPIRED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_WAIVER_INVALID_OR_EXPIRED');
    }

    // 3. Waiver severity exceeding max_waivable_severity rejected
    try {
      prover.generateCertificate(
        makeValidGenerateInput(u, {
          quarantined_effects: [quarantine],
          candidate_waivers: [validWaiver],
          policy: { ...DEFAULT_POLICY, max_waivable_severity: 'WARNING' },
        })
      );
      expect.unreachable('expected E_PARITY_WAIVER_INVALID_OR_EXPIRED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_WAIVER_INVALID_OR_EXPIRED');
    }

    // 4. CRITICAL discrepancy waiver forbidden when forbid_critical_waivers == true
    const critical5xxRoutes = makeIRBundle().routes.entries.map((r) =>
      r.route_id === 'oc:ir:route:home_en' ? { ...r, status_code: 500 } : r
    );
    const criticalIr = makeIRBundle(critical5xxRoutes);
    const criticalDisc = buildParityDiscrepancy({
      plane: 'ROUTING',
      severity: 'CRITICAL',
      route_or_entity_ref: 'https://acme.example.com/en-us/home',
      expected_summary: 'status=200',
      actual_summary: 'status=500',
    });
    const criticalWaiver = u.makeWaiver(criticalDisc.discrepancy_digest);
    try {
      prover.generateCertificate(
        makeValidGenerateInput(u, {
          ir_bundle: criticalIr,
          candidate_waivers: [criticalWaiver],
        })
      );
      expect.unreachable('expected E_PARITY_CRITICAL_WAIVER_FORBIDDEN');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_CRITICAL_WAIVER_FORBIDDEN');
    }
  });

  it('rejects self-loop redirect cycles, excessive redirect hops, and non-lossless DedupLedger entries', () => {
    const u = makeTestUniverse();
    const prover = createParityProver({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });

    // Self-loop redirect cycle: /self -> /self
    const selfLoopRoutes: IRRouteEntry[] = [
      {
        route_id: 'oc:ir:route:self_loop',
        host_pattern: 'acme.example.com',
        path_pattern: '/self',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 1,
        specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Redirect3xx',
        target_entity_id: null,
        redirect_target_url: 'https://acme.example.com/self',
        status_code: 301,
        canonical_url: null,
        hreflang_alternates: {},
        preserve_query_string: true,
      },
    ];
    try {
      prover.generateCertificate(
        makeValidGenerateInput(u, { ir_bundle: makeIRBundle(selfLoopRoutes) })
      );
      expect.unreachable('expected E_PARITY_ROUTING_CYCLE_DETECTED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_ROUTING_CYCLE_DETECTED');
    }

    // Excessive redirect hop chain (/hop1 -> /hop2 -> /hop3 -> /en-us/home with max_redirect_hops=2)
    const baseRoutes = makeIRBundle().routes.entries;
    const hopRoutes: IRRouteEntry[] = [
      ...baseRoutes,
      {
        route_id: 'oc:ir:route:hop1',
        host_pattern: 'acme.example.com',
        path_pattern: '/hop1',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 1,
        specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Redirect3xx',
        target_entity_id: null,
        redirect_target_url: 'https://acme.example.com/hop2',
        status_code: 301,
        canonical_url: null,
        hreflang_alternates: {},
        preserve_query_string: true,
      },
      {
        route_id: 'oc:ir:route:hop2',
        host_pattern: 'acme.example.com',
        path_pattern: '/hop2',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 1,
        specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Redirect3xx',
        target_entity_id: null,
        redirect_target_url: 'https://acme.example.com/hop3',
        status_code: 301,
        canonical_url: null,
        hreflang_alternates: {},
        preserve_query_string: true,
      },
      {
        route_id: 'oc:ir:route:hop3',
        host_pattern: 'acme.example.com',
        path_pattern: '/hop3',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 1,
        specificity_tuple: { exact_literal_segs: 1, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Redirect3xx',
        target_entity_id: null,
        redirect_target_url: 'https://acme.example.com/en-us/home',
        status_code: 301,
        canonical_url: null,
        hreflang_alternates: {},
        preserve_query_string: true,
      },
    ];
    const hopCert = prover.generateCertificate(
      makeValidGenerateInput(u, { ir_bundle: makeIRBundle(hopRoutes) })
    );
    expect(hopCert.verdict).toBe('FAIL');
    expect(
      hopCert.cert_routing.discrepancies.some((d) =>
        d.expected_summary.includes('redirect_hops <= 2')
      )
    ).toBe(true);

    // Non-lossless DedupLedger cluster -> E_PARITY_ACCOUNTING_INCOMPLETE
    const baseInput = makeValidGenerateInput(u);
    const badDedupInput = {
      ...baseInput,
      dedup_ledger: {
        ...baseInput.dedup_ledger,
        clusters: [
          {
            cluster_id: 'cls-lossy',
            canonical_node_id: baseInput.trace_map.reverse_index[0]!.s02_node_id,
            lca_coord: { brand: 'acme', region: '*', locale: '*', channel: 'web' },
            merged_ir_node_ids: baseInput.trace_map.reverse_index[0]!.ir_node_ids,
            match_tier: 'SEMANTIC_CLUSTER' as const,
            similarity_score: 0.9,
            delta_node_ids: [],
            delta_edge_ids: [],
            lossless_reconstructible: false,
          },
        ],
      },
    };
    try {
      prover.generateCertificate(badDedupInput);
      expect.unreachable('expected E_PARITY_ACCOUNTING_INCOMPLETE');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PARITY_ACCOUNTING_INCOMPLETE');
    }
  });
});
