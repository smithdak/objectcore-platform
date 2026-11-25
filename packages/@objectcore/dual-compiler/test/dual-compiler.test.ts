import { describe, expect, it } from 'vitest';
import {
  OC_CTR_DECIDE_002_METADATA,
  type ClaimClosurePolicy,
  type ExtensionManifest,
  type RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry,
} from '@objectcore/extension-registry';
import {
  ContractError,
  type HyperEdge,
  type HyperNode,
  type LatticeCoord,
  type ResolvedProjection,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import {
  buildSignedProofReceipt,
  computeProofBundleDigest,
  createProofVerifier,
} from '@objectcore/proof-verifier';
import {
  OC_CTR_SURF_001_METADATA,
  OC_CTR_SURF_002_METADATA,
  OC_CTR_SURF_003_METADATA,
} from '@objectcore/protocol-contracts';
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
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeAgentSurfaceDigest,
  createDualCompiler,
  type DualCompilerEvent,
} from '../src/index.js';

const NOW_TX = 12;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const EU_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'eu',
  locale: 'en-GB',
  channel: 'web',
};

const US_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'us',
  locale: 'en-US',
  channel: 'web',
};

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: EVAL_TIME_NS - 60_000_000_000,
  valid_to_ns: EVAL_TIME_NS + 3_600_000_000_000,
};

const ALL_CAPS = [
  'OC-CAP-SURF-COMPILE',
  'OC-CAP-SURF-PROVE',
  'OC-CAP-SURF-READ',
  'OC-CAP-SURF-COMPILER-REGISTER',
  'OC-CAP-PROOF-COMPILE',
  'OC-CAP-PROOF-READ',
  'OC-CAP-PROOF-VERIFY-CLAIM',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
];

function digestOf(domain: ContentDigest['domain'], value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: value as never,
  });
}

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  allCapsToken: CapabilityToken;
  surfProveOnlyToken: CapabilityToken;
  verifierKeysByKeyId: Record<string, string>;
  makeToken: (
    actions: string[],
    scope?: LatticeScopeDescriptor,
    subsystems?: string[]
  ) => CapabilityToken;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const rootAnchor = digestOf('root-set', { root: 'dual-compiler-test', epoch: 1 });

  const root1Principal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:alice',
    key_id: 'alice-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
  };

  const proposerPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:proposer-1',
    key_id: 'proposer-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: proposerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:verifier-1',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: digestOf('root-set', { verifier: 's04-test' }),
  };

  const compilerPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:compiler-1',
    key_id: 'compiler-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: compilerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: digestOf('root-set', { compiler: 's06-test' }),
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1Principal, verifierPrincipal, compilerPrincipal],
    epoch: 1,
  };

  const revokedDigests: ContentDigest[] = [];
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 60_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot(revokedDigests),
    revoked_token_digests: revokedDigests,
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: root1Principal,
  };
  const frontierDigest = digestOf('revocation', frontierBody);
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, root1Principal, root1Kp.privateKeyHex),
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: digestOf('root-set', { verifiers: [verifierPrincipal.id] }),
    verifiers_by_kind: {
      PARITY_CERT: [verifierPrincipal],
      DESIGN_A11Y: [verifierPrincipal],
      CLAIM_EVIDENCE: [verifierPrincipal],
      TCB_FORMAL_SPEC: [verifierPrincipal],
    },
  };

  const makeToken = (
    actions: string[],
    scope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE,
    subsystems?: string[]
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok-${actions.join('-')}`,
      issuer: root1Principal,
      subject: proposerPrincipal,
      actions,
      lattice_scope: scope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: subsystems
          ? { mode: 'EXACT_SET', values: subsystems }
          : { mode: 'ALL', values: [] },
        node_prefixes: ['*'],
        max_blast_radius_tier: 'CRITICAL',
      },
      not_before_tx: 0,
      not_after_tx: 1000,
      not_before_utc_ms: NOW_UTC_MS - 100_000,
      not_after_utc_ms: NOW_UTC_MS + 100_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-${actions.length}-${subsystems?.join(',') ?? 'all'}`,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, root1Principal, root1Kp.privateKeyHex),
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1: { principal: root1Principal, kp: root1Kp },
    proposer: { principal: proposerPrincipal, kp: proposerKp },
    verifier: { principal: verifierPrincipal, kp: verifierKp },
    compiler: { principal: compilerPrincipal, kp: compilerKp },
    allCapsToken: makeToken(ALL_CAPS),
    surfProveOnlyToken: makeToken(['OC-CAP-SURF-PROVE'], ALL_LATTICE_SCOPE, ['S06']),
    verifierKeysByKeyId: {
      [verifierPrincipal.key_id]: verifierKp.privateKeyHex,
      [compilerPrincipal.key_id]: compilerKp.privateKeyHex,
    },
    makeToken,
  };
}

function makeHyperNode(params: {
  node_id: string;
  node_kind: string;
  payload: Record<string, unknown>;
  tx_commit_hash: ContentDigest;
  author: PrincipalId;
  coord?: LatticeCoord;
  valid_window?: ValidWindow;
}): HyperNode {
  const payload_digest = digestOf('node', params.payload);
  const coord = params.coord ?? EU_COORD;
  const valid_window = params.valid_window ?? VALID_WINDOW;
  const assertion_id = digestOf('node', {
    node_id: params.node_id,
    node_kind: params.node_kind,
    payload_digest,
    coord,
    valid_window,
  });
  return {
    node_id: params.node_id,
    assertion_id,
    node_kind: params.node_kind,
    payload: params.payload,
    payload_digest,
    lattice_coord: coord,
    tx_window: { tx_from: 1, tx_to: null },
    valid_window,
    supersedes_assertion: null,
    merkle_commit: params.tx_commit_hash,
    author_principal: params.author,
    cap_token_digest: digestOf('cap-token', { id: 'tok' }),
  };
}

function makeHyperEdge(params: {
  edge_id: string;
  edge_kind: string;
  participants: HyperEdge['participants'];
  attributes: Record<string, unknown>;
  tx_commit_hash: ContentDigest;
  author: PrincipalId;
  coord?: LatticeCoord;
  valid_window?: ValidWindow;
}): HyperEdge {
  const attributes_digest = digestOf('edge', params.attributes);
  const coord = params.coord ?? EU_COORD;
  const valid_window = params.valid_window ?? VALID_WINDOW;
  const assertion_id = digestOf('edge', {
    edge_id: params.edge_id,
    edge_kind: params.edge_kind,
    participants: params.participants,
    attributes_digest,
  });
  return {
    edge_id: params.edge_id,
    assertion_id,
    edge_kind: params.edge_kind,
    participants: params.participants,
    attributes: params.attributes,
    attributes_digest,
    lattice_coord: coord,
    tx_window: { tx_from: 1, tx_to: null },
    valid_window,
    supersedes_assertion: null,
    merkle_commit: params.tx_commit_hash,
    author_principal: params.author,
    cap_token_digest: digestOf('cap-token', { id: 'tok' }),
  };
}

function makeSampleProjectionAndDirective(
  u: TestUniverse,
  overrides?: {
    extraNodes?: HyperNode[];
    extraEdges?: HyperEdge[];
    directiveCoord?: LatticeCoord;
    directiveCommitHash?: ContentDigest;
    requiresHumanSignoff?: boolean;
    autonomyTier?: RankedDecisionDirective['effective_autonomy_tier'];
    validWindow?: ValidWindow;
  }
): {
  projection: ResolvedProjection;
  directive: RankedDecisionDirective;
  txCommitHash: ContentDigest;
} {
  const txCommitHash = digestOf('branch', { tx: NOW_TX, coord: EU_COORD });

  const heroNode = makeHyperNode({
    node_id: 'node-hero-1',
    node_kind: 'ExperienceFragment',
    payload: { title: 'Autonomous Platform', cta: 'deploy_preview' },
    tx_commit_hash: txCommitHash,
    author: u.proposer.principal,
  });

  const evidenceNode = makeHyperNode({
    node_id: 'ev-sla-999',
    node_kind: 'EvidenceRecord',
    payload: {
      confidence_bps: 9800,
      revoked: false,
      source_digest: digestOf('node', { doc: 'sla-benchmark-2026' }),
    },
    tx_commit_hash: txCommitHash,
    author: u.proposer.principal,
    valid_window: overrides?.validWindow ?? VALID_WINDOW,
  });

  const claimNode = makeHyperNode({
    node_id: 'claim-sla-uptime',
    node_kind: 'ClaimNode',
    payload: {
      polarity: 'NORMATIVE',
      requires_citation: true,
      statement_digest: digestOf('node', { statement: '99.9% verified uptime' }),
    },
    tx_commit_hash: txCommitHash,
    author: u.proposer.principal,
  });

  const claimEdge = makeHyperEdge({
    edge_id: 'edge-claim-ev-1',
    edge_kind: 'ClaimEvidence',
    participants: {
      claim: [{ node_id: 'claim-sla-uptime', pinned_assertion_id: null }],
      evidence: [{ node_id: 'ev-sla-999', pinned_assertion_id: null }],
    },
    attributes: {
      claim_id: 'claim-sla-uptime',
      evidence_ids: ['ev-sla-999'],
      derivation_depth: 1,
    },
    tx_commit_hash: txCommitHash,
    author: u.proposer.principal,
  });

  const policyNode = makeHyperNode({
    node_id: 'policy-eu-compliance',
    node_kind: 'PolicyRule',
    payload: {
      autonomy_tier: overrides?.autonomyTier ?? 'A3',
      requires_human_signoff: overrides?.requiresHumanSignoff ?? false,
    },
    tx_commit_hash: txCommitHash,
    author: u.proposer.principal,
  });

  const resolved_nodes = [
    heroNode,
    evidenceNode,
    claimNode,
    policyNode,
    ...(overrides?.extraNodes ?? []),
  ];
  const resolved_edges = [claimEdge, ...(overrides?.extraEdges ?? [])];

  const projection: ResolvedProjection = {
    tx_commit_hash: txCommitHash,
    target_coord: EU_COORD,
    resolved_nodes,
    resolved_edges,
    provenance_traces: [
      {
        target_coord: EU_COORD,
        entity_id: 'node-hero-1',
        field_provenance: [
          {
            field_path: 'title',
            source_assertion_id: heroNode.assertion_id,
            source_coord: EU_COORD,
            inherited_axes: [],
            overridden_axes: [],
            resolution_rule: 'EXACT_COORD',
          },
        ],
        diamond_resolved_by_policy: false,
        suppressed_competitors: [],
        trace_digest: digestOf('node', { trace: 'node-hero-1' }),
      },
    ],
    projection_digest: digestOf('branch', {
      nodes: resolved_nodes.map((n) => n.assertion_id),
      edges: resolved_edges.map((e) => e.assertion_id),
    }),
  };

  const directiveBody = {
    directive_id: 'dir-001',
    tx_commit_hash: overrides?.directiveCommitHash ?? txCommitHash,
    target_coord: overrides?.directiveCoord ?? EU_COORD,
    selected_action_id: 'deploy_preview',
    ranked_candidates: [
      {
        action_id: 'deploy_preview',
        expected_uplift_bps: 250,
        ci_low_bps: 120,
        ci_high_bps: 380,
        propensity_milli: 650,
        lexicographic_feasible: true,
        estimated_blast_radius: 'LOW' as const,
      },
      {
        action_id: 'run_canary_check',
        expected_uplift_bps: 140,
        ci_low_bps: 40,
        ci_high_bps: 240,
        propensity_milli: 350,
        lexicographic_feasible: true,
        estimated_blast_radius: 'LOW' as const,
      },
      {
        action_id: 'vetoed_risky_op',
        expected_uplift_bps: 500,
        ci_low_bps: 100,
        ci_high_bps: 900,
        propensity_milli: 100,
        lexicographic_feasible: false,
        estimated_blast_radius: 'CRITICAL' as const,
      },
    ],
    fallback_action_id: 'run_canary_check',
    effective_autonomy_tier: overrides?.autonomyTier ?? ('A3' as const),
    requires_human_signoff: overrides?.requiresHumanSignoff ?? false,
    seed_digest: digestOf('axiom-eval', { seed: 42 }),
    causal_trace_digest: digestOf('proof-leaf', { trace: 'dir-001' }),
    engine_principal: u.proposer.principal,
  };
  const directive_digest = digestOf('proposal', directiveBody);

  const directive: RankedDecisionDirective = {
    ...directiveBody,
    directive_digest,
    engine_signature: signDigestEd25519(
      directive_digest,
      u.proposer.principal,
      u.proposer.kp.privateKeyHex
    ),
  };

  return { projection, directive, txCommitHash };
}

const DEFAULT_CLAIM_POLICY: ClaimClosurePolicy = {
  min_confidence_bps: 8000,
  max_derivation_depth: 3,
  allow_descriptive_uncited: false,
  strict_contradiction_fail: true,
};

describe('@objectcore/dual-compiler (S06)', () => {
  it('exposes contract metadata and implements OC-CTR-SURF-001/002/003', () => {
    expect(OC_CTR_SURF_001_METADATA.contract_id).toBe('OC-CTR-SURF-001');
    expect(OC_CTR_SURF_002_METADATA.contract_id).toBe('OC-CTR-SURF-002');
    expect(OC_CTR_SURF_003_METADATA.contract_id).toBe('OC-CTR-SURF-003');
    expect(OC_CTR_DECIDE_002_METADATA.contract_id).toBe('OC-CTR-DECIDE-002');

    const compiler = createDualCompiler();
    expect(typeof compiler.CompileHumanSurface).toBe('function');
    expect(typeof compiler.RegisterSurfaceCompilerPlugin).toBe('function');
    expect(typeof compiler.CompileAgentSurface).toBe('function');
    expect(typeof compiler.CompileAndProveDualSurface).toBe('function');
    expect(typeof compiler.VerifyCrossSurfaceParity).toBe('function');
  });

  it('compiles HumanExperienceIR with embedded VerifiableArtifactIR and emits OC-EVT-SURF-HUMAN-COMPILED', () => {
    const u = makeTestUniverse();
    const events: DualCompilerEvent[] = [];
    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      onEvent: (evt) => events.push(evt),
    });

    const { projection, directive, txCommitHash } = makeSampleProjectionAndDirective(u);

    const humanIr = compiler.CompileHumanSurface({
      projection,
      directive,
      conformance_level: 'WCAG_22_AAA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    expect(humanIr.experience_id).toMatch(/^human-exp:[0-9a-f]{24}$/);
    expect(humanIr.tx_commit_hash).toEqual(txCommitHash);
    expect(humanIr.target_coord).toEqual(EU_COORD);
    expect(humanIr.directive_digest).toEqual(directive.directive_digest);
    expect(humanIr.verifiable_ir.conformance_level).toBe('WCAG_22_AAA');
    expect(humanIr.verifiable_ir.landmarks.some((l) => l.landmark_role === 'MAIN')).toBe(true);
    expect(humanIr.claim_disclosures).toHaveLength(1);
    expect(humanIr.claim_disclosures[0].claim_id).toBe('claim-sla-uptime');
    expect(humanIr.claim_disclosures[0].evidence_digests).toHaveLength(1);
    expect(humanIr.interactive_affordances.map((a) => a.action_id)).toEqual([
      'deploy_preview',
      'run_canary_check',
    ]);
    expect(events.some((e) => e.event_id === 'OC-EVT-SURF-HUMAN-COMPILED')).toBe(true);
  });

  it('enforces INV-SURF-001 snapshot & coord lock and capability checks', () => {
    const u = makeTestUniverse();
    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    // Coordinate mismatch
    const mismatchCoord = makeSampleProjectionAndDirective(u, { directiveCoord: US_COORD });
    expect(() =>
      compiler.CompileHumanSurface({
        projection: mismatchCoord.projection,
        directive: mismatchCoord.directive,
        conformance_level: 'WCAG_22_AA',
        compiler_plugin_id: null,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_DIRECTIVE_COORD_MISMATCH/);

    // Commit hash mismatch
    const mismatchCommit = makeSampleProjectionAndDirective(u, {
      directiveCommitHash: digestOf('branch', { tx: 999 }),
    });
    expect(() =>
      compiler.CompileAgentSurface({
        projection: mismatchCommit.projection,
        directive: mismatchCommit.directive,
        canonical_profile: 'OC-CANON-JSON-v1',
        compiler_plugin_id: null,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_DIRECTIVE_COORD_MISMATCH/);

    // Capability denied
    const valid = makeSampleProjectionAndDirective(u);
    const readOnlyTok = u.makeToken(['OC-CAP-SURF-READ']);
    expect(() =>
      compiler.CompileHumanSurface({
        projection: valid.projection,
        directive: valid.directive,
        conformance_level: 'WCAG_22_AA',
        compiler_plugin_id: null,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: readOnlyTok,
      })
    ).toThrowError(/E_SURF_UNAUTHORIZED_CAPABILITY/);
  });

  it('compiles bit-deterministic AgentSurfaceIR under JSON and CBOR profiles regardless of input order (INV-SURF-003)', () => {
    const u = makeTestUniverse();
    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    const { projection, directive } = makeSampleProjectionAndDirective(u);

    const agentJson1 = compiler.CompileAgentSurface({
      projection,
      directive,
      canonical_profile: 'OC-CANON-JSON-v1',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    // Reverse all input arrays and compile again
    const reversedProjection: ResolvedProjection = {
      ...projection,
      resolved_nodes: [...projection.resolved_nodes].reverse(),
      resolved_edges: [...projection.resolved_edges].reverse(),
    };
    const reversedDirective: RankedDecisionDirective = {
      ...directive,
      ranked_candidates: [...directive.ranked_candidates].reverse(),
    };

    const agentJson2 = compiler.CompileAgentSurface({
      projection: reversedProjection,
      directive: reversedDirective,
      canonical_profile: 'OC-CANON-JSON-v1',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    expect(agentJson1).toEqual(agentJson2);
    expect(agentJson1.agent_ir_digest).toEqual(agentJson2.agent_ir_digest);
    expect(agentJson1.canonical_entities.map((e) => e.node_id)).toEqual([
      'claim-sla-uptime',
      'ev-sla-999',
      'node-hero-1',
      'policy-eu-compliance',
    ]);
    expect(agentJson1.typed_capabilities.map((c) => c.action_id)).toEqual([
      'deploy_preview',
      'run_canary_check',
    ]);

    // CBOR profile yields deterministic CBOR-hashed digest
    const agentCbor = compiler.CompileAgentSurface({
      projection,
      directive,
      canonical_profile: 'OC-CANON-CBOR-v1',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    expect(agentCbor.canonical_profile).toBe('OC-CANON-CBOR-v1');
    expect(agentCbor.agent_ir_digest).toEqual(
      computeAgentSurfaceDigest(agentCbor, 'OC-CANON-CBOR-v1')
    );

    // Non-finite numbers fail closed with E_SURF_AGENT_NONDETERMINISTIC
    const nanNode: HyperNode = {
      ...makeHyperNode({
        node_id: 'node-nan',
        node_kind: 'Concept',
        payload: { score: 0 },
        tx_commit_hash: projection.tx_commit_hash,
        author: u.proposer.principal,
      }),
      payload: { score: Number.NaN },
    };
    expect(() =>
      compiler.CompileAgentSurface({
        projection: {
          ...projection,
          resolved_nodes: [...projection.resolved_nodes, nanNode],
        },
        directive,
        canonical_profile: 'OC-CANON-JSON-v1',
        compiler_plugin_id: null,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_AGENT_NONDETERMINISTIC/);
  });

  it('supports OC-REG-SURFACE-COMPILER plugin registration, S14 resolution, and compatibility guards (INV-SURF-007)', () => {
    const u = makeTestUniverse();
    const extRegistry = createExtensionRegistry();
    const proofVerifier = createProofVerifier({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });

    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      extensionRegistry: extRegistry,
      s14CapTokenChain: [u.allCapsToken],
      humanPluginEmitters: {
        'plugin-human-editorial': ({ directive }) => ({
          layout_tree: [
            {
              component_id: 'comp:editorial-root',
              component_kind: 'EditorialShell',
              source_node_id: 'node-hero-1',
              props: { selected: directive.selected_action_id },
              slot_children: [],
              token_bindings: [],
            },
          ],
        }),
      },
    });

    const { projection, directive } = makeSampleProjectionAndDirective(u);

    // Unregistered plugin fails with E_SURF_COMPILER_PLUGIN_NOT_FOUND
    expect(() =>
      compiler.CompileHumanSurface({
        projection,
        directive,
        conformance_level: 'WCAG_22_AA',
        compiler_plugin_id: 'missing-plugin',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_COMPILER_PLUGIN_NOT_FOUND/);

    // Incompatible major version fails with E_SURF_COMPILER_PLUGIN_INCOMPATIBLE
    expect(() =>
      compiler.RegisterSurfaceCompilerPlugin({
        plugin_id: 'plugin-v2',
        target_kind: 'HUMAN_EXPERIENCE',
        semver: '2.0.0',
        pure_emitter_digest: digestOf('node', { emitter: 'v2' }),
        author_principal: u.proposer.principal,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_COMPILER_PLUGIN_INCOMPATIBLE/);

    // Register HUMAN_EXPERIENCE plugin
    const regReceipt = compiler.RegisterSurfaceCompilerPlugin({
      plugin_id: 'plugin-human-editorial',
      target_kind: 'HUMAN_EXPERIENCE',
      semver: '1.2.0',
      pure_emitter_digest: digestOf('node', { emitter: 'editorial' }),
      author_principal: u.proposer.principal,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    expect(regReceipt.plugin_id).toBe('plugin-human-editorial');
    expect(compiler.getRegisteredPlugins()).toHaveLength(1);

    const customHuman = compiler.CompileHumanSurface({
      projection,
      directive,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: 'plugin-human-editorial',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    expect(customHuman.layout_tree[0].component_kind).toBe('EditorialShell');

    // Register AGENT_SURFACE plugin and verify target mismatch rejection on HumanSurface
    compiler.RegisterSurfaceCompilerPlugin({
      plugin_id: 'plugin-agent-compact',
      target_kind: 'AGENT_SURFACE',
      semver: '1.0.0',
      pure_emitter_digest: digestOf('node', { emitter: 'compact-agent' }),
      author_principal: u.proposer.principal,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    expect(() =>
      compiler.CompileHumanSurface({
        projection,
        directive,
        conformance_level: 'WCAG_22_AA',
        compiler_plugin_id: 'plugin-agent-compact',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_COMPILER_PLUGIN_INCOMPATIBLE/);

    // Also verify dynamic S14 ExtensionRegistry resolution under OC-REG-SURFACE-COMPILER
    const artifactDigest = digestOf('ir-bundle', { plugin: 's14-human-emitter' });
    const s14Receipt = buildSignedProofReceipt({
      proof_kind: 'TCB_FORMAL_SPEC',
      artifact_digest: artifactDigest,
      predicate_id: 'OC-PROOF-EXT-SURFACE',
      lattice_scope: ALL_LATTICE_SCOPE,
      verifier_principal: u.verifier.principal,
      proposer_principal_id: u.proposer.principal.id,
      issued_at_tx: NOW_TX,
      valid_until_tx: 1000,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 100_000,
      counterexample_digest: null,
      options: { verifierPrivateKeysByKeyId: u.verifierKeysByKeyId },
    });

    const compilerSigKey = u.compiler.kp.privateKeyHex;
    const bundleBody = {
      bundle_id: 'bundle-s14-surf',
      target_artifact_digest: artifactDigest,
      target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      tx_commit_hash: projection.tx_commit_hash,
      merkle_root: computeMerkleRoot([s14Receipt.receipt_digest], 'blake3-256'),
      receipts: [s14Receipt],
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: NOW_TX,
      compiler_principal: u.compiler.principal,
    };
    const bundleDigest = computeProofBundleDigest(bundleBody);
    const s14Bundle = proofVerifier.AssembleProofBundle({
      ...bundleBody,
      required_proof_kinds: ['TCB_FORMAL_SPEC'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      compiler_signature: signDigestEd25519(bundleDigest, u.compiler.principal, compilerSigKey),
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.allCapsToken,
    });

    const manifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
      extension_id: 's14-registered-surface-plugin',
      family: 'OC-REG-SURFACE-COMPILER',
      target_layer: 3,
      target_ring: 'L3-adapter-ring',
      semver: '1.1.0',
      host_contract_id: 'OC-CTR-SURF-001',
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-SURF-COMPILE'],
      lattice_scope: ALL_LATTICE_SCOPE,
      artifact_digest: artifactDigest,
      author_principal: u.proposer.principal,
      _preservedExtensions: { target_kind: 'HUMAN_EXPERIENCE' },
    };
    const manifestDigest = computeExtensionManifestDigest(manifestBody);
    const manifest: ExtensionManifest = {
      ...manifestBody,
      manifest_digest: manifestDigest,
      author_signature: signDigestEd25519(
        manifestDigest,
        u.proposer.principal,
        u.proposer.kp.privateKeyHex
      ),
    };

    extRegistry.RegisterExtension({
      manifest,
      proof_bundle: s14Bundle,
      required_proof_kinds: ['TCB_FORMAL_SPEC'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [u.allCapsToken],
    });

    const s14Compiled = compiler.CompileHumanSurface({
      projection,
      directive,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: 's14-registered-surface-plugin',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    expect(s14Compiled._preservedExtensions?.compiler_plugin_id).toBe(
      's14-registered-surface-plugin'
    );
  });

  it('verifies 3-way cross-surface parity and detects claim, affordance, policy, and self-attestation drift', () => {
    const u = makeTestUniverse();
    const events: DualCompilerEvent[] = [];
    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      onEvent: (evt) => events.push(evt),
    });

    const { projection, directive } = makeSampleProjectionAndDirective(u);
    const humanIr = compiler.CompileHumanSurface({
      projection,
      directive,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    const agentIr = compiler.CompileAgentSurface({
      projection,
      directive,
      canonical_profile: 'OC-CANON-JSON-v1',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    const sig = signDigestEd25519(
      humanIr.human_ir_digest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    const proof = compiler.VerifyCrossSurfaceParity({
      human_ir: humanIr,
      agent_ir: agentIr,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: sig,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    expect(proof.claim_bijection_verified).toBe(true);
    expect(proof.affordance_bijection_verified).toBe(true);
    expect(proof.policy_parity_verified).toBe(true);
    expect(proof.parity_receipt.proof_kind).toBe('PARITY_CERT');
    expect(proof.parity_receipt.predicate_id).toBe('OC-PROOF-SURFACE-PARITY');
    expect(events.some((e) => e.event_id === 'OC-EVT-SURF-PARITY-PROVEN')).toBe(true);

    // Self-attestation rejected
    expect(() =>
      compiler.VerifyCrossSurfaceParity({
        human_ir: humanIr,
        agent_ir: agentIr,
        proposer_principal_id: u.verifier.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);

    // Claim drift detected
    const driftedClaimsAgentBody = {
      ...agentIr,
      claim_evidence_graph: [],
    };
    const driftedClaimsAgent = {
      ...driftedClaimsAgentBody,
      agent_ir_digest: computeAgentSurfaceDigest(driftedClaimsAgentBody, 'OC-CANON-JSON-v1'),
    };
    expect(() =>
      compiler.VerifyCrossSurfaceParity({
        human_ir: humanIr,
        agent_ir: driftedClaimsAgent,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_CLAIM_PARITY_DRIFT/);
    expect(events.some((e) => e.event_id === 'OC-EVT-SURF-PARITY-DRIFT')).toBe(true);

    // Affordance drift detected
    const driftedAffBody = {
      ...agentIr,
      typed_capabilities: agentIr.typed_capabilities.slice(0, 1),
    };
    const driftedAffAgent = {
      ...driftedAffBody,
      agent_ir_digest: computeAgentSurfaceDigest(driftedAffBody, 'OC-CANON-JSON-v1'),
    };
    expect(() =>
      compiler.VerifyCrossSurfaceParity({
        human_ir: humanIr,
        agent_ir: driftedAffAgent,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_AFFORDANCE_DRIFT/);

    // Policy parity drift detected
    const driftedPolicyBody = {
      ...agentIr,
      policy_constraints: agentIr.policy_constraints.map((g) => ({
        ...g,
        requires_human_signoff: true,
      })),
    };
    const driftedPolicyAgent = {
      ...driftedPolicyBody,
      agent_ir_digest: computeAgentSurfaceDigest(driftedPolicyBody, 'OC-CANON-JSON-v1'),
    };
    expect(() =>
      compiler.VerifyCrossSurfaceParity({
        human_ir: humanIr,
        agent_ir: driftedPolicyAgent,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_POLICY_PARITY_DRIFT/);
  });

  it('atomically compiles DualSurfaceCompilationBundle and passes S04 VerifyProofBundle (INV-SURF-006, INV-SYS-005, INV-SYS-007)', () => {
    const u = makeTestUniverse();
    const compiler = createDualCompiler({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      compilerPrincipal: u.compiler.principal,
      compilerPrivateKey: u.compiler.kp.privateKeyHex,
    });

    const { projection, directive } = makeSampleProjectionAndDirective(u);
    const sig = signDigestEd25519(
      projection.projection_digest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    const bundle = compiler.CompileAndProveDualSurface({
      branch_id: 'trunk',
      projection,
      directive,
      conformance_level: 'WCAG_22_AAA',
      canonical_profile: 'OC-CANON-JSON-v1',
      claim_policy: DEFAULT_CLAIM_POLICY,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: sig,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    expect(bundle.proof_bundle.bundle_passed).toBe(true);
    expect(bundle.proof_bundle.receipts.map((r) => r.proof_kind).sort()).toEqual([
      'CLAIM_EVIDENCE',
      'DESIGN_A11Y',
      'PARITY_CERT',
    ]);
    expect(bundle.parity_proof.claim_bijection_verified).toBe(true);
    expect(bundle.parity_proof.affordance_bijection_verified).toBe(true);
    expect(bundle.parity_proof.policy_parity_verified).toBe(true);

    // Independently verify ProofBundle with S04 ProofVerifier
    const verifierCheck = compiler.getProofVerifier().VerifyProofBundle({
      bundle: bundle.proof_bundle,
      expected_artifact_digest: bundle.human_ir.verifiable_ir.artifact_digest,
      expected_lattice_scope: {
        brand: { mode: 'EXACT_SET', values: ['acme'] },
        region: { mode: 'EXACT_SET', values: ['eu'] },
        locale: { mode: 'EXACT_SET', values: ['en-GB'] },
        channel: { mode: 'EXACT_SET', values: ['web'] },
      },
      required_proof_kinds: ['PARITY_CERT', 'DESIGN_A11Y', 'CLAIM_EVIDENCE'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: u.allCapsToken,
    });
    expect(verifierCheck.valid).toBe(true);
    expect(verifierCheck.verified_receipt_count).toBe(3);

    // Also works when caller only holds OC-CAP-SURF-PROVE scoped to S06
    const bundleSurfOnly = compiler.CompileAndProveDualSurface({
      branch_id: 'trunk',
      projection,
      directive,
      conformance_level: 'WCAG_22_AA',
      canonical_profile: 'OC-CANON-CBOR-v1',
      claim_policy: DEFAULT_CLAIM_POLICY,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: sig,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.surfProveOnlyToken,
    });
    expect(bundleSurfOnly.proof_bundle.bundle_passed).toBe(true);
  });

  it('fails closed with E_SURF_PROOF_GATE_FAILED on raw token override, contrast failure, uncited claim, or NegatesEdge contradiction', () => {
    const u = makeTestUniverse();
    const compiler = createDualCompiler({
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      compilerPrincipal: u.compiler.principal,
      compilerPrivateKey: u.compiler.kp.privateKeyHex,
    });
    const sig = signDigestEd25519(
      digestOf('node', { dummy: 1 }),
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    // 1. Raw literal token override -> DesignA11y proof gate fails
    const rawTokenNode = makeHyperNode({
      node_id: 'tok-raw-override',
      node_kind: 'DesignToken',
      payload: {
        token_id: 'tok:raw-red',
        token_category: 'COLOR',
        bound_value: '#FF0000',
        is_raw_literal_override: true,
      },
      tx_commit_hash: digestOf('branch', { tx: NOW_TX, coord: EU_COORD }),
      author: u.proposer.principal,
    });
    const rawSample = makeSampleProjectionAndDirective(u, { extraNodes: [rawTokenNode] });
    expect(() =>
      compiler.CompileAndProveDualSurface({
        branch_id: 'trunk',
        projection: rawSample.projection,
        directive: rawSample.directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: DEFAULT_CLAIM_POLICY,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);

    // 2. Low contrast failure -> DesignA11y proof gate fails
    const lowContrastNode = makeHyperNode({
      node_id: 'node-low-contrast',
      node_kind: 'ExperienceFragment',
      payload: {
        computed_style: {
          fg_srgb_hex: '#CCCCCC',
          bg_srgb_hex: '#FFFFFF',
          font_size_px_milli: 14000,
          font_weight: 400,
          is_ui_component: false,
          bounding_width_px_milli: 100000,
          bounding_height_px_milli: 48000,
        },
      },
      tx_commit_hash: digestOf('branch', { tx: NOW_TX, coord: EU_COORD }),
      author: u.proposer.principal,
    });
    const lowContrastSample = makeSampleProjectionAndDirective(u, {
      extraNodes: [lowContrastNode],
    });
    expect(() =>
      compiler.CompileAndProveDualSurface({
        branch_id: 'trunk',
        projection: lowContrastSample.projection,
        directive: lowContrastSample.directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: DEFAULT_CLAIM_POLICY,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);

    // 3. Uncited normative claim -> Claim closure gate fails
    const uncitedClaim = makeHyperNode({
      node_id: 'claim-uncited-normative',
      node_kind: 'ClaimNode',
      payload: { polarity: 'NORMATIVE', requires_citation: true },
      tx_commit_hash: digestOf('branch', { tx: NOW_TX, coord: EU_COORD }),
      author: u.proposer.principal,
    });
    const uncitedSample = makeSampleProjectionAndDirective(u, { extraNodes: [uncitedClaim] });
    expect(() =>
      compiler.CompileAndProveDualSurface({
        branch_id: 'trunk',
        projection: uncitedSample.projection,
        directive: uncitedSample.directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: DEFAULT_CLAIM_POLICY,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);

    // 4. NegatesEdge contradiction in S02 HypergraphStore -> Claim closure gate fails
    const store = createHypergraphStore();
    const negEdge = makeHyperEdge({
      edge_id: 'edge-negates-sla',
      edge_kind: 'NegatesEdge',
      participants: {
        claim: [{ node_id: 'claim-sla-uptime', pinned_assertion_id: null }],
      },
      attributes: { claim_id: 'claim-sla-uptime' },
      tx_commit_hash: digestOf('branch', { tx: NOW_TX, coord: EU_COORD }),
      author: u.proposer.principal,
    });
    const contradictedSample = makeSampleProjectionAndDirective(u, {
      extraEdges: [negEdge],
    });
    expect(() =>
      compiler.CompileAndProveDualSurface({
        branch_id: 'trunk',
        projection: contradictedSample.projection,
        directive: contradictedSample.directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: DEFAULT_CLAIM_POLICY,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);
    expect(store).toBeDefined();
  });

  it('clamps CLAIM_EVIDENCE valid_until_utc_ms to min_evidence_valid_until_ns and rejects expired evidence or S02 NegatesEdge', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore();
    const compiler = createDualCompiler({
      hypergraphStore: store,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      compilerPrincipal: u.compiler.principal,
      compilerPrivateKey: u.compiler.kp.privateKeyHex,
    });
    const sig = signDigestEd25519(
      digestOf('node', { dummy: 2 }),
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    // Finite evidence expiry clamps CLAIM_EVIDENCE receipt valid_until_utc_ms
    const finiteExpiryNs = EVAL_TIME_NS + 30_000_000_000;
    const finiteSample = makeSampleProjectionAndDirective(u, {
      validWindow: {
        valid_from_ns: EVAL_TIME_NS - 10_000_000_000,
        valid_to_ns: finiteExpiryNs,
      },
    });
    const bundle = compiler.CompileAndProveDualSurface({
      branch_id: 'trunk',
      projection: finiteSample.projection,
      directive: finiteSample.directive,
      conformance_level: 'WCAG_22_AA',
      canonical_profile: 'OC-CANON-JSON-v1',
      claim_policy: DEFAULT_CLAIM_POLICY,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: sig,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    const claimReceipt = bundle.proof_bundle.receipts.find(
      (r) => r.proof_kind === 'CLAIM_EVIDENCE'
    );
    expect(claimReceipt?.valid_until_utc_ms).toBe(Math.floor(finiteExpiryNs / 1_000_000));

    // Expired evidence fails closed with E_SURF_PROOF_GATE_FAILED
    const expiredSample = makeSampleProjectionAndDirective(u, {
      validWindow: {
        valid_from_ns: EVAL_TIME_NS - 60_000_000_000,
        valid_to_ns: EVAL_TIME_NS - 1_000_000,
      },
    });
    expect(() =>
      compiler.CompileAndProveDualSurface({
        branch_id: 'trunk',
        projection: expiredSample.projection,
        directive: expiredSample.directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: DEFAULT_CLAIM_POLICY,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);

    // External S02 HypergraphStore NegatesEdge fails closed with E_SURF_PROOF_GATE_FAILED
    const graphCap = u.makeToken(['OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-READ']);
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'claim-sla-uptime',
          node_kind: 'ClaimNode',
          payload: { polarity: 'NORMATIVE', requires_citation: true },
        },
      ],
      edges: [
        {
          edge_id: 'edge-s02-negates',
          edge_kind: 'NegatesEdge',
          participants: {
            claim: [{ node_id: 'claim-sla-uptime', pinned_assertion_id: null }],
          },
          attributes: { claim_id: 'claim-sla-uptime' },
        },
      ],
      valid_window: VALID_WINDOW,
      lattice_coord: EU_COORD,
      overlap_policy: 'REPLACE_SLICE',
      request_nonce: 'neg-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphCap,
    });
    expect(() =>
      compiler.CompileAndProveDualSurface({
        branch_id: 'trunk',
        projection: finiteSample.projection,
        directive: finiteSample.directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: DEFAULT_CLAIM_POLICY,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_PROOF_GATE_FAILED/);
  });

  it('rejects tampered AgentSurfaceIR digest and cross-surface directive/coord mismatch in VerifyCrossSurfaceParity', () => {
    const u = makeTestUniverse();
    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    });

    const s1 = makeSampleProjectionAndDirective(u);
    const s2 = makeSampleProjectionAndDirective(u, { requiresHumanSignoff: true });

    const human1 = compiler.CompileHumanSurface({
      projection: s1.projection,
      directive: s1.directive,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    const agent2 = compiler.CompileAgentSurface({
      projection: s2.projection,
      directive: s2.directive,
      canonical_profile: 'OC-CANON-JSON-v1',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });

    const sig = signDigestEd25519(
      human1.human_ir_digest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    // Different directive_digest between surfaces -> E_SURF_DIRECTIVE_COORD_MISMATCH
    expect(() =>
      compiler.VerifyCrossSurfaceParity({
        human_ir: human1,
        agent_ir: agent2,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_DIRECTIVE_COORD_MISMATCH/);

    // Tampered agent_ir_digest -> E_SURF_AGENT_NONDETERMINISTIC
    const agent1 = compiler.CompileAgentSurface({
      projection: s1.projection,
      directive: s1.directive,
      canonical_profile: 'OC-CANON-JSON-v1',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.allCapsToken,
    });
    const tamperedAgent = {
      ...agent1,
      agent_ir_digest: {
        ...agent1.agent_ir_digest,
        digest_hex: 'f'.repeat(64),
      },
    };
    expect(() =>
      compiler.VerifyCrossSurfaceParity({
        human_ir: human1,
        agent_ir: tamperedAgent,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      })
    ).toThrowError(/E_SURF_AGENT_NONDETERMINISTIC/);
  });
});
