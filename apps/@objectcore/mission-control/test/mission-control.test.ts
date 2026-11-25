import { describe, expect, it } from 'vitest';
import {
  ContractError,
  OC_CTR_CTRL_001_METADATA,
  OC_CTR_CTRL_002_METADATA,
  OC_CTR_CTRL_003_METADATA,
  type ApprovalRequest,
  type AutonomyBudget,
  type ComputeBlastRadiusDiffRequest,
} from '@objectcore/company-contracts';
import { createDefaultGovernanceVerifierIdentity } from '@objectcore/company-primitives';
import type {
  AutonomyPolicyEnvelope,
  AutonomyStateSnapshot,
  ProofBundle,
} from '@objectcore/decision-contracts';
import type { LatticeCoord, ValidWindow } from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import {
  buildSignedProofReceipt,
  createDefaultProofVerifierIdentity,
  createProofVerifier,
} from '@objectcore/proof-verifier';
import type {
  CapabilityToken,
  CeremonyKind,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
  QuorumAttestation,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeQuorumChallengeDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeAutonomyCalibrationTargetDigest,
  computeCircuitBreakerResetTargetDigest,
  computeQuorumDecisionDigest,
  createDefaultMissionControlVerifierIdentity,
  createMissionControlApp,
  toCanonicalAst,
  type MissionControlEvent,
} from '../src/index.js';

const NOW_TX = 50;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const GLOBAL_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const ENG_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
  region: { mode: 'EXACT_SET', values: ['US'] },
  locale: { mode: 'EXACT_SET', values: ['en-US'] },
  channel: { mode: 'EXACT_SET', values: ['agent_mcp'] },
};

const ENG_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'US',
  locale: 'en-US',
  channel: 'agent_mcp',
};

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: EVAL_TIME_NS - 1_000_000_000,
  valid_to_ns: EVAL_TIME_NS + 10_000_000_000_000,
};

const ALL_CTRL_CAPS = [
  'OC-CAP-CTRL-INSPECT',
  'OC-CAP-CTRL-DOSSIER-CREATE',
  'OC-CAP-CTRL-QUORUM-SIGN',
  'OC-CAP-CTRL-SYSTEM-SWEEP',
  'OC-CAP-CTRL-AUTONOMY-CALIBRATE',
  'OC-CAP-CTRL-CIRCUIT-TRIP',
  'OC-CAP-CTRL-CIRCUIT-RESET',
];

const ALL_GRAPH_CAPS = [
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-MERGE',
];

const ALL_PROOF_CAPS = [
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-PROOF-READ',
];

function expectContractErrorCode(fn: () => unknown, expectedCode: string): ContractError {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(ContractError);
  expect((caught as ContractError).code).toBe(expectedCode);
  return caught as ContractError;
}

interface CtrlTestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  root3: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  s09Identity: ReturnType<typeof createDefaultMissionControlVerifierIdentity>;
  budget: AutonomyBudget;
  makeToken: (params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    issuer?: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystemIds?: string[];
    nonce?: string;
  }) => CapabilityToken;
  makeQuorum: (params: {
    ceremonyKind: CeremonyKind;
    targetDigest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    thresholdM?: number;
    policyId?: string;
    nonce?: string;
  }) => QuorumAttestation;
  makeProof: (params: {
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    proposerId: string;
    latticeScope?: LatticeScopeDescriptor;
    verifierOverride?: { principal: PrincipalId; kp: Ed25519Keypair };
  }) => ProofReceipt;
  makeDigest: (label: string, domain?: ContentDigest['domain']) => ContentDigest;
}

function makeUniverse(): CtrlTestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const root3Kp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: {
      keys: [
        root1Kp.publicKeyHex,
        root2Kp.publicKeyHex,
        root3Kp.publicKeyHex,
        proposerKp.publicKeyHex,
      ],
    },
  });

  const makePrincipal = (
    principalClass: PrincipalId['principal_class'],
    id: string,
    keyId: string,
    kp: Ed25519Keypair
  ): PrincipalId => ({
    principal_class: principalClass,
    id,
    key_id: keyId,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: kp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    ...(principalClass === 'SYSTEM_KERNEL'
      ? { kernel_measurement_digest: rootSetDigest }
      : {}),
  });

  const root1 = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:root-1', 'k-root-1', root1Kp),
    kp: root1Kp,
  };
  const root2 = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:root-2', 'k-root-2', root2Kp),
    kp: root2Kp,
  };
  const root3 = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:root-3', 'k-root-3', root3Kp),
    kp: root3Kp,
  };
  const proposer = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:proposer-4', 'k-prop-4', proposerKp),
    kp: proposerKp,
  };
  const agent = {
    principal: makePrincipal('AUTONOMOUS_AGENT', 'oc:agent:eng-1', 'k-agent-1', agentKp),
    kp: agentKp,
  };
  const verifier = {
    principal: makePrincipal('SYSTEM_KERNEL', 'oc:kernel:verifier-1', 'k-ver-1', verifierKp),
    kp: verifierKp,
  };

  const s09Identity = createDefaultMissionControlVerifierIdentity(rootSetDigest);
  const govIdentity = createDefaultGovernanceVerifierIdentity(rootSetDigest);
  const proofIdentity = createDefaultProofVerifierIdentity(rootSetDigest);

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [
      root1.principal,
      root2.principal,
      root3.principal,
      proposer.principal,
    ],
    epoch: 1,
  };

  const revokedRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX - 1,
    issued_at_utc_ms: NOW_UTC_MS - 1_000,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revokedRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: root1.principal,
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
    signature: signDigestEd25519(frontierDigest, root1.principal, root1.kp.privateKeyHex),
  };

  const allVerifiers = [
    verifier.principal,
    s09Identity.principal,
    govIdentity.principal,
    proofIdentity.principal,
  ];
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: allVerifiers.map((v) => v.id) },
    }),
    verifiers_by_kind: {
      BLAST_RADIUS_DIGEST: allVerifiers,
      STRUCTURAL_SCHEMA: allVerifiers,
      COUNTEREXAMPLE_WITNESS: allVerifiers,
      SIGNOFF_ATTESTATION: allVerifiers,
      CIRCUIT_BREAKER: allVerifiers,
      AUTONOMY_POLICY: allVerifiers,
      TCB_FORMAL_SPEC: allVerifiers,
      DESIGN_A11Y: allVerifiers,
      CLAIM_EVIDENCE: allVerifiers,
      PARITY_CERT: allVerifiers,
    },
  };

  const makeDigest = (
    label: string,
    domain: ContentDigest['domain'] = 'proposal'
  ): ContentDigest =>
    ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain,
      profile: 'OC-CANON-JSON-v1',
      value: { label },
    });

  const makeToken: CtrlTestUniverse['makeToken'] = ({
    subject,
    issuer = root1,
    actions,
    latticeScope = GLOBAL_SCOPE,
    subsystemIds,
    nonce = `nonce-${Math.random()}`,
  }) => {
    const body = {
      token_id: `tok-${nonce}`,
      issuer: issuer.principal,
      subject: subject.principal,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL' as const, values: [] },
        subsystem_ids: subsystemIds
          ? { mode: 'EXACT_SET' as const, values: subsystemIds }
          : { mode: 'ALL' as const, values: [] },
        node_prefixes: ['*'],
        max_blast_radius_tier: 'CRITICAL' as const,
      },
      not_before_tx: 0,
      not_after_tx: NOW_TX + 5_000,
      not_before_utc_ms: NOW_UTC_MS - 1_000_000,
      not_after_utc_ms: NOW_UTC_MS + 86_400_000,
      max_delegation_depth: 3,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 0,
      nonce,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, issuer.principal, issuer.kp.privateKeyHex),
    };
  };

  const makeQuorum: CtrlTestUniverse['makeQuorum'] = ({
    ceremonyKind,
    targetDigest,
    signers,
    thresholdM = signers.length,
    policyId = 'policy-ctrl-v1',
    nonce = `q-nonce-${Math.random()}`,
  }) => {
    const body = {
      attestation_id: `att-${nonce}`,
      ceremony_kind: ceremonyKind,
      target_digest: targetDigest,
      policy_id: policyId,
      threshold_m: thresholdM,
      eligible_root_count_n: 3,
      root_set_digest: rootSetDigest,
      nonce,
      issued_at_tx: NOW_TX - 1,
      expires_at_tx: NOW_TX + 500,
      issued_at_utc_ms: NOW_UTC_MS - 1_000,
      expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
    };
    const challengeDigest = computeQuorumChallengeDigest(body);
    return {
      ...body,
      signatures: signers.map((s) => ({
        principal_id: s.principal,
        key_id: s.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, s.principal, s.kp.privateKeyHex),
      })),
    };
  };

  const makeProof: CtrlTestUniverse['makeProof'] = ({
    proofKind,
    predicateId,
    artifactDigest,
    proposerId,
    latticeScope = ENG_SCOPE,
    verifierOverride = verifier,
  }) =>
    buildSignedProofReceipt({
      proof_kind: proofKind,
      artifact_digest: artifactDigest,
      predicate_id: predicateId,
      lattice_scope: latticeScope,
      verifier_principal: verifierOverride.principal,
      proposer_principal_id: proposerId,
      issued_at_tx: NOW_TX - 1,
      valid_until_tx: NOW_TX + 1_000,
      issued_at_utc_ms: NOW_UTC_MS - 1_000,
      valid_until_utc_ms: NOW_UTC_MS + 3_600_000,
      counterexample_digest: null,
      options: { verifierPrivateKey: verifierOverride.kp.privateKeyHex },
    });

  const budgetBody = {
    budget_id: 'budget-eng-01',
    team_id: 'ENGINEERING' as const,
    lattice_scope: ENG_SCOPE,
    max_autonomy_tier: 'A3' as const,
    max_blast_radius_tier: 'HIGH' as const,
    max_impact_score_bps: 7000,
    max_daily_compute_usd_cents: 100_000,
    max_daily_external_spend_usd_cents: 50_000,
    max_concurrent_speculative_branches: 5,
    min_neurosymbolic_confidence_bps: 8000,
    required_quorum_m: 2,
    mandatory_hmc_actions: ['TCB_AMEND' as const, 'AUTONOMY_CEILING_ELEVATION' as const],
    effective_tx: NOW_TX,
  };
  const budget: AutonomyBudget = {
    ...budgetBody,
    budget_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proposal',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(budgetBody),
    }),
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1,
    root2,
    root3,
    proposer,
    agent,
    verifier,
    s09Identity,
    budget,
    makeToken,
    makeQuorum,
    makeProof,
    makeDigest,
  };
}

function buildValidApprovalFixture(params: {
  u: CtrlTestUniverse;
  store: ReturnType<typeof createHypergraphStore>;
  sourceBranchId: string;
  targetBranchId: string;
  subjectEntityId: string;
  subjectDigest: ContentDigest;
  proposerId: string;
  diff: ReturnType<ReturnType<typeof createMissionControlApp>['ComputeBlastRadiusDiff']>;
  capTokenGraph: CapabilityToken;
  capTokenProof: CapabilityToken;
}): { approvalRequest: ApprovalRequest; proofBundle: ProofBundle } {
  const { u, subjectEntityId, subjectDigest, proposerId, diff, capTokenProof } = params;

  const proofVerifier = createProofVerifier({
    hypergraphStore: params.store,
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
  });

  const schemaReceipt = u.makeProof({
    proofKind: 'STRUCTURAL_SCHEMA',
    predicateId: 'OC-PROOF-PROOF-BUNDLE',
    artifactDigest: subjectDigest,
    proposerId,
    latticeScope: ENG_SCOPE,
  });

  const bundleSig = signDigestEd25519(
    subjectDigest,
    u.verifier.principal,
    u.verifier.kp.privateKeyHex
  );

  const proofBundle = proofVerifier.AssembleProofBundle({
    bundle_id: `bundle-${subjectEntityId}`,
    target_artifact_digest: subjectDigest,
    target_coord: ENG_COORD,
    tx_commit_hash: diff.candidate_tx_commit,
    receipts: [schemaReceipt],
    parity_witnesses: [],
    counterexamples: [],
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    compiler_principal: u.verifier.principal,
    compiler_signature: bundleSig,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token: capTokenProof,
  });

  const approvalRequest: ApprovalRequest = {
    request_id: `req-${subjectEntityId}`,
    team_id: 'ENGINEERING',
    proposer_principal_id: proposerId,
    action_class: 'TCB_AMEND',
    target_branch_id: params.sourceBranchId,
    subject_entity_id: subjectEntityId,
    subject_digest: subjectDigest,
    transition_ref: {
      machine_id: 'OC-FSM-LIFECYCLE',
      instance_id: `inst-${subjectEntityId}`,
      event_type: 'SUBMIT_REVIEW',
      expected_seq_num: 0,
    },
    lattice_scope: ENG_SCOPE,
    computed_blast_radius_tier: diff.computed_tier,
    attached_proof_receipts: [schemaReceipt],
    proof_bundle_digest: proofBundle.bundle_digest,
    rollback_plan_hash: u.makeDigest(`rollback-${subjectEntityId}`, 'branch'),
    budget_delta: {
      compute_usd_cents: 100,
      external_spend_usd_cents: 0,
      active_speculative_branches: 1,
      impact_score_bps: diff.impact_score_bps,
    },
    created_at_tx: NOW_TX,
    created_at_ns: EVAL_TIME_NS,
  };

  return { approvalRequest, proofBundle };
}

describe('apps/@objectcore/mission-control (S09 Human Mission Control)', () => {
  it('computes bounded transitive BlastRadiusGraphDiff across S02 nodes, edges, routes, claims, and memories', () => {
    const u = makeUniverse();
    const store = createHypergraphStore();
    const events: MissionControlEvent[] = [];
    const app = createMissionControlApp({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      onEvent: (evt) => events.push(evt),
    });

    const graphToken = u.makeToken({
      subject: u.root1,
      actions: ALL_GRAPH_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'g1',
    });
    const ctrlToken = u.makeToken({
      subject: u.root1,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c1',
    });

    // Seed trunk with connected nodes: n-seed -> n-hop1 -> n-hop2 -> n-hop3
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'n-hop1',
          node_kind: 'SurfaceRoute',
          payload: { surface_route: '/pricing' },
        },
        {
          node_id: 'n-hop2',
          node_kind: 'ClaimNode',
          payload: { claim_id: 'n-hop2', text: '99.99% uptime' },
        },
        {
          node_id: 'n-hop3',
          node_kind: 'MemoryEnvelopeRef',
          payload: { memory_id: 'mem-deep-01' },
        },
      ],
      edges: [
        {
          edge_id: 'e-1-2',
          edge_kind: 'RendersClaim',
          participants: {
            source: [{ node_id: 'n-hop1', pinned_assertion_id: null }],
            target: [{ node_id: 'n-hop2', pinned_assertion_id: null }],
          },
          attributes: {},
        },
        {
          edge_id: 'e-2-3',
          edge_kind: 'BackedByMemory',
          participants: {
            claim: [{ node_id: 'n-hop2', pinned_assertion_id: null }],
            memory: [{ node_id: 'n-hop3', pinned_assertion_id: null }],
          },
          attributes: {},
        },
      ],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-trunk-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    // Fork a speculative branch and attach n-seed -> n-hop1
    const branch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: ENG_COORD,
      request_nonce: 'fork-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    store.AppendAssertion({
      branch_id: branch.branch_id,
      nodes: [
        {
          node_id: 'n-seed',
          node_kind: 'ExperienceComponent',
          payload: { title: 'Updated Hero' },
        },
      ],
      edges: [
        {
          edge_id: 'e-seed-1',
          edge_kind: 'TargetsRoute',
          participants: {
            component: [{ node_id: 'n-seed', pinned_assertion_id: null }],
            route: [{ node_id: 'n-hop1', pinned_assertion_id: null }],
          },
          attributes: {},
        },
      ],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'branch-append-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    // 1-hop closure reaches n-seed, n-hop1, e-seed-1, e-1-2, n-hop2
    const hop1Diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 1,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    expect(hop1Diff.affected_node_ids).toContain('n-seed');
    expect(hop1Diff.affected_node_ids).toContain('n-hop1');
    expect(hop1Diff.affected_surface_routes).toEqual(['/pricing']);
    expect(hop1Diff.affected_memory_ids).not.toContain('mem-deep-01');

    // 3-hop closure reaches all the way to n-hop3 / mem-deep-01
    const hop3Diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 3,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    expect(hop3Diff.affected_node_ids).toEqual(['n-hop1', 'n-hop2', 'n-hop3', 'n-seed']);
    expect(hop3Diff.affected_edge_ids).toEqual(['e-1-2', 'e-2-3', 'e-seed-1']);
    expect(hop3Diff.affected_surface_routes).toEqual(['/pricing']);
    expect(hop3Diff.affected_claim_ids).toEqual(['n-hop2']);
    expect(hop3Diff.affected_memory_ids).toEqual(['mem-deep-01']);
    expect(hop3Diff.blast_radius_proof.proof_kind).toBe('BLAST_RADIUS_DIGEST');
    expect(hop3Diff.blast_radius_proof.predicate_id).toBe('OC-PROOF-BLAST-RADIUS');
    expect(events.some((e) => e.event_id === 'OC-EVT-CTRL-BLAST-RADIUS-COMPUTED')).toBe(true);

    // Bounds check: max_closure_hops > 32 or budget ceiling exceeded -> E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED
    const baseReq: ComputeBlastRadiusDiffRequest = {
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 33,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    };
    expectContractErrorCode(
      () => app.ComputeBlastRadiusDiff(baseReq),
      'E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED'
    );

    const tightBudget: AutonomyBudget = {
      ...u.budget,
      max_impact_score_bps: 100,
    };
    expectContractErrorCode(
      () =>
        app.ComputeBlastRadiusDiff({
          ...baseReq,
          max_closure_hops: 3,
          autonomy_budget: tightBudget,
        }),
      'E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED'
    );

    // Capability enforcement
    const badToken = u.makeToken({
      subject: u.root1,
      actions: ['OC-CAP-CTRL-SYSTEM-SWEEP'],
      nonce: 'bad-inspect',
    });
    expectContractErrorCode(
      () =>
        app.ComputeBlastRadiusDiff({
          ...baseReq,
          max_closure_hops: 2,
          cap_token: badToken,
        }),
      'E_CTRL_UNAUTHORIZED_CAPABILITY'
    );
  });

  it('produces side-by-side DualSurfacePreview via S06 DualCompiler and S04 ProofVerifier', () => {
    const u = makeUniverse();
    const store = createHypergraphStore();
    const app = createMissionControlApp({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
    });

    const graphToken = u.makeToken({
      subject: u.root1,
      actions: ALL_GRAPH_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'g-preview',
    });
    const ctrlToken = u.makeToken({
      subject: u.root1,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c-preview',
    });

    const branch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: ENG_COORD,
      request_nonce: 'fork-preview',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });
    store.AppendAssertion({
      branch_id: branch.branch_id,
      nodes: [
        {
          node_id: 'entity-hero-1',
          node_kind: 'ExperienceComponent',
          payload: {
            component_kind: 'HeroBanner',
            title: 'Enterprise Control Plane',
            action_id: 'inspect-diff',
            required_cap_action: 'OC-CAP-CTRL-INSPECT',
          },
        },
      ],
      edges: [],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-preview',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    const diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 2,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    const preview = app.InspectDualSurfacePreview({
      diff_id: diff.diff_id,
      branch_id: branch.branch_id,
      lattice_coord: ENG_COORD,
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    expect(preview.diff_id).toBe(diff.diff_id);
    expect(preview.parity_proof.claim_bijection_verified).toBe(true);
    expect(preview.parity_proof.affordance_bijection_verified).toBe(true);
    expect(preview.parity_proof.policy_parity_verified).toBe(true);
    expect(preview.proof_bundle.bundle_passed).toBe(true);
    expect(preview.human_surface.target_coord).toEqual(ENG_COORD);
    expect(preview.agent_surface.target_coord).toEqual(ENG_COORD);
  });

  it('enforces Separation of Duties, M-of-N HUMAN_ROOT quorum, duplicate/role checks, and atomic S02 merge', () => {
    const u = makeUniverse();
    const store = createHypergraphStore();
    const app = createMissionControlApp({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
    });

    const graphToken = u.makeToken({
      subject: u.proposer,
      actions: ALL_GRAPH_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'g-sod',
    });
    const proofToken = u.makeToken({
      subject: u.root1,
      actions: ALL_PROOF_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'p-sod',
    });
    const ctrlToken = u.makeToken({
      subject: u.root1,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c-sod',
    });

    const branch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: ENG_COORD,
      request_nonce: 'fork-sod',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    store.AppendAssertion({
      branch_id: branch.branch_id,
      nodes: [
        {
          node_id: 'feature-approved-node',
          node_kind: 'PolicyNode',
          payload: { enabled: true },
        },
      ],
      edges: [],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-sod',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    const diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 2,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    const subjectDigest = u.makeDigest('subject-sod', 'proposal');
    const { approvalRequest, proofBundle } = buildValidApprovalFixture({
      u,
      store,
      sourceBranchId: branch.branch_id,
      targetBranchId: 'trunk',
      subjectEntityId: 'feature-approved-node',
      subjectDigest,
      proposerId: u.proposer.principal.id,
      diff,
      capTokenGraph: graphToken,
      capTokenProof: proofToken,
    });

    const ttlNs = 60_000_000_000;
    const dossier = app.AssembleApprovalDossier({
      dossier_id: 'dossier-sod-01',
      approval_request: approvalRequest,
      principal_role: 'TCB_CUSTODIAN',
      blast_radius_diff: diff,
      proof_bundle: proofBundle,
      ceremony_kind: 'TCB_MUTATION',
      required_quorum_m: 2,
      eligible_root_count_n: 3,
      ttl_ns: ttlNs,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    expect(dossier.expires_at_ns).toBe(EVAL_TIME_NS + ttlNs);
    const status0 = app.GetDossierStatus({
      dossier_id: 'dossier-sod-01',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    expect(status0.fsm_state.active_config).toEqual(['UnderHumanReview']);
    expect(status0.chain_verified).toBe(true);

    const rationaleDigest = u.makeDigest('rationale-ok');

    // 1. Separation of Duties: proposer cannot sign their own ApprovalRequest
    const proposerDecisionDigest = computeQuorumDecisionDigest({
      dossier_id: dossier.dossier_id,
      decision: 'APPROVE',
      signer_role: 'TCB_CUSTODIAN',
      rationale_digest: rationaleDigest,
    });
    expectContractErrorCode(
      () =>
        app.SubmitQuorumDecision({
          dossier_id: dossier.dossier_id,
          decision: 'APPROVE',
          signer_principal: u.proposer.principal,
          signer_role: 'TCB_CUSTODIAN',
          signer_signature: signDigestEd25519(
            proposerDecisionDigest,
            u.proposer.principal,
            u.proposer.kp.privateKeyHex
          ),
          rationale_digest: rationaleDigest,
          quorum_attestation: null,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS + 1_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_INELIGIBLE_ROLE'
    );

    // 2. Non-HUMAN_ROOT (AUTONOMOUS_AGENT) rejected with E_CTRL_QUORUM_REQUIRED
    expectContractErrorCode(
      () =>
        app.SubmitQuorumDecision({
          dossier_id: dossier.dossier_id,
          decision: 'APPROVE',
          signer_principal: u.agent.principal,
          signer_role: 'TCB_CUSTODIAN',
          signer_signature: signDigestEd25519(
            proposerDecisionDigest,
            u.agent.principal,
            u.agent.kp.privateKeyHex
          ),
          rationale_digest: rationaleDigest,
          quorum_attestation: null,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS + 1_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_QUORUM_REQUIRED'
    );

    // 3. Ineligible role rejected with E_CTRL_INELIGIBLE_ROLE
    const ineligibleDigest = computeQuorumDecisionDigest({
      dossier_id: dossier.dossier_id,
      decision: 'APPROVE',
      signer_role: 'EMERGENCY_BREAKER',
      rationale_digest: rationaleDigest,
    });
    expectContractErrorCode(
      () =>
        app.SubmitQuorumDecision({
          dossier_id: dossier.dossier_id,
          decision: 'APPROVE',
          signer_principal: u.root1.principal,
          signer_role: 'EMERGENCY_BREAKER',
          signer_signature: signDigestEd25519(
            ineligibleDigest,
            u.root1.principal,
            u.root1.kp.privateKeyHex
          ),
          rationale_digest: rationaleDigest,
          quorum_attestation: null,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS + 1_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_INELIGIBLE_ROLE'
    );

    // 4. First valid HUMAN_ROOT vote (root1) -> QuorumPartial (SO-T04)
    const root1Sig = signDigestEd25519(
      proposerDecisionDigest,
      u.root1.principal,
      u.root1.kp.privateKeyHex
    );
    const vote1 = app.SubmitQuorumDecision({
      dossier_id: dossier.dossier_id,
      decision: 'APPROVE',
      signer_principal: u.root1.principal,
      signer_role: 'TCB_CUSTODIAN',
      signer_signature: root1Sig,
      rationale_digest: rationaleDigest,
      quorum_attestation: null,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS + 2_000,
      cap_token: ctrlToken,
    });
    expect(vote1.fsm_state.active_config).toEqual(['QuorumPartial']);
    expect(vote1.quorum_satisfied).toBe(false);
    expect(vote1.merge_result).toBeNull();

    // 5. Duplicate vote by root1 rejected with E_CTRL_DUPLICATE_SIGNER
    expectContractErrorCode(
      () =>
        app.SubmitQuorumDecision({
          dossier_id: dossier.dossier_id,
          decision: 'APPROVE',
          signer_principal: u.root1.principal,
          signer_role: 'TCB_CUSTODIAN',
          signer_signature: root1Sig,
          rationale_digest: rationaleDigest,
          quorum_attestation: null,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS + 3_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_DUPLICATE_SIGNER'
    );

    // 6. Second distinct HUMAN_ROOT vote (root2) with M-of-N QuorumAttestation -> Approved (SO-T07) + atomic ResolveAndMerge
    const quorumAtt = u.makeQuorum({
      ceremonyKind: 'TCB_MUTATION',
      targetDigest: subjectDigest,
      signers: [u.root1, u.root2],
      thresholdM: 2,
      nonce: 'q-approve-sod',
    });
    const vote2 = app.SubmitQuorumDecision({
      dossier_id: dossier.dossier_id,
      decision: 'APPROVE',
      signer_principal: u.root2.principal,
      signer_role: 'TCB_CUSTODIAN',
      signer_signature: signDigestEd25519(
        proposerDecisionDigest,
        u.root2.principal,
        u.root2.kp.privateKeyHex
      ),
      rationale_digest: rationaleDigest,
      quorum_attestation: quorumAtt,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS + 4_000,
      cap_token: ctrlToken,
    });
    expect(vote2.fsm_state.active_config).toEqual(['Approved']);
    expect(vote2.quorum_satisfied).toBe(true);
    expect(vote2.merge_result).not.toBeNull();
    expect(vote2.merge_result?.target_branch_id).toBe('trunk');
    expect(vote2.merge_result?.source_branch_id).toBe(branch.branch_id);

    // Confirm merged node is now visible on trunk
    const trunkQuery = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: ENG_COORD,
      pattern: { entity_ids: ['feature-approved-node'], include_inherited_lattice: true },
      eval_time_ns: EVAL_TIME_NS + 5_000,
      cap_token: graphToken,
    });
    expect(trunkQuery.nodes.map((n) => n.node_id)).toEqual(['feature-approved-node']);
  });

  it('persists SO-T02 Rejected transition receipt on invalid ProofBundle and handles veto & TTL expiry sweep', () => {
    const u = makeUniverse();
    const store = createHypergraphStore();
    const app = createMissionControlApp({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
    });

    const graphToken = u.makeToken({
      subject: u.proposer,
      actions: ALL_GRAPH_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'g-t02',
    });
    const proofToken = u.makeToken({
      subject: u.root1,
      actions: ALL_PROOF_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'p-t02',
    });
    const ctrlToken = u.makeToken({
      subject: u.root1,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c-t02',
    });

    const branch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: ENG_COORD,
      request_nonce: 'fork-t02',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });
    store.AppendAssertion({
      branch_id: branch.branch_id,
      nodes: [{ node_id: 'n-t02', node_kind: 'PolicyNode', payload: { v: 1 } }],
      edges: [],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'app-t02',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    const diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 2,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    const subjectDigest = u.makeDigest('subj-t02');
    const { approvalRequest, proofBundle } = buildValidApprovalFixture({
      u,
      store,
      sourceBranchId: branch.branch_id,
      targetBranchId: 'trunk',
      subjectEntityId: 'n-t02',
      subjectDigest,
      proposerId: u.proposer.principal.id,
      diff,
      capTokenGraph: graphToken,
      capTokenProof: proofToken,
    });

    // 1. Pre-FSM invalid ttl_ns <= 0 fails immediately with E_CTRL_DOSSIER_INVALID
    expectContractErrorCode(
      () =>
        app.AssembleApprovalDossier({
          dossier_id: 'dossier-bad-ttl',
          approval_request: approvalRequest,
          principal_role: 'TCB_CUSTODIAN',
          blast_radius_diff: diff,
          proof_bundle: proofBundle,
          ceremony_kind: 'TCB_MUTATION',
          required_quorum_m: 2,
          eligible_root_count_n: 3,
          ttl_ns: 0,
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: ctrlToken,
        }),
      'E_CTRL_DOSSIER_INVALID'
    );

    // 2. Tampered ProofBundle triggers SO-T02 (DOSSIER_INVALID -> Rejected) persistence + E_CTRL_DOSSIER_INVALID
    const badBundle: ProofBundle = {
      ...proofBundle,
      bundle_passed: false,
    };
    expectContractErrorCode(
      () =>
        app.AssembleApprovalDossier({
          dossier_id: 'dossier-t02',
          approval_request: approvalRequest,
          principal_role: 'TCB_CUSTODIAN',
          blast_radius_diff: diff,
          proof_bundle: badBundle,
          ceremony_kind: 'TCB_MUTATION',
          required_quorum_m: 2,
          eligible_root_count_n: 3,
          ttl_ns: 30_000_000_000,
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: ctrlToken,
        }),
      'E_CTRL_DOSSIER_INVALID'
    );

    const fsmReceipts = app.getFsmEngine().getTransitionReceipts('signoff-dossier-t02');
    expect(fsmReceipts).toHaveLength(1);
    expect(fsmReceipts[0].event_type).toBe('DOSSIER_INVALID');
    expect(fsmReceipts[0].to_config).toEqual(['Rejected']);

    // 3. Valid dossier vetoed via REJECT (SO-T08)
    const vetoDossier = app.AssembleApprovalDossier({
      dossier_id: 'dossier-veto',
      approval_request: approvalRequest,
      principal_role: 'TCB_CUSTODIAN',
      blast_radius_diff: diff,
      proof_bundle: proofBundle,
      ceremony_kind: 'TCB_MUTATION',
      required_quorum_m: 2,
      eligible_root_count_n: 3,
      ttl_ns: 30_000_000_000,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    const vetoRationale = u.makeDigest('veto-reason');
    const vetoDigest = computeQuorumDecisionDigest({
      dossier_id: vetoDossier.dossier_id,
      decision: 'REJECT',
      signer_role: 'TCB_CUSTODIAN',
      rationale_digest: vetoRationale,
    });
    const vetoOutcome = app.SubmitQuorumDecision({
      dossier_id: vetoDossier.dossier_id,
      decision: 'REJECT',
      signer_principal: u.root1.principal,
      signer_role: 'TCB_CUSTODIAN',
      signer_signature: signDigestEd25519(
        vetoDigest,
        u.root1.principal,
        u.root1.kp.privateKeyHex
      ),
      rationale_digest: vetoRationale,
      quorum_attestation: null,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS + 1_000,
      cap_token: ctrlToken,
    });
    expect(vetoOutcome.fsm_state.active_config).toEqual(['Rejected']);
    expect(vetoOutcome.quorum_satisfied).toBe(false);
    expect(vetoOutcome.merge_result).toBeNull();

    // 4. Stale dossier expires via SweepExpiredDossiers (SO-T10) & rejects late vote
    const expDossier = app.AssembleApprovalDossier({
      dossier_id: 'dossier-exp',
      approval_request: approvalRequest,
      principal_role: 'TCB_CUSTODIAN',
      blast_radius_diff: diff,
      proof_bundle: proofBundle,
      ceremony_kind: 'TCB_MUTATION',
      required_quorum_m: 2,
      eligible_root_count_n: 3,
      ttl_ns: 5_000,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    const lateDigest = computeQuorumDecisionDigest({
      dossier_id: expDossier.dossier_id,
      decision: 'APPROVE',
      signer_role: 'TCB_CUSTODIAN',
      rationale_digest: vetoRationale,
    });
    expectContractErrorCode(
      () =>
        app.SubmitQuorumDecision({
          dossier_id: expDossier.dossier_id,
          decision: 'APPROVE',
          signer_principal: u.root1.principal,
          signer_role: 'TCB_CUSTODIAN',
          signer_signature: signDigestEd25519(
            lateDigest,
            u.root1.principal,
            u.root1.kp.privateKeyHex
          ),
          rationale_digest: vetoRationale,
          quorum_attestation: null,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: expDossier.expires_at_ns,
          cap_token: ctrlToken,
        }),
      'E_CTRL_DOSSIER_EXPIRED'
    );

    const sweep = app.SweepExpiredDossiers({
      dossier_ids: ['dossier-exp', 'dossier-veto'],
      lattice_scope: GLOBAL_SCOPE,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX + 1,
      eval_time_ns: expDossier.expires_at_ns + 100,
      cap_token: ctrlToken,
    });
    expect(sweep.expired_dossier_ids).toEqual(['dossier-exp']);
    expect(sweep.transition_receipts[0].to_config).toEqual(['Expired']);

    const expiredView = app.GetDossierStatus({
      dossier_id: 'dossier-exp',
      eval_time_ns: expDossier.expires_at_ns + 100,
      cap_token: ctrlToken,
    });
    expect(expiredView.fsm_state.active_config).toEqual(['Expired']);
    expect(expiredView.chain_verified).toBe(true);
  });

  it('enforces asymmetric autonomy dial and emergency circuit breaker trip + human-only reset', () => {
    const u = makeUniverse();
    const store = createHypergraphStore();
    const app = createMissionControlApp({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
    });

    const graphToken = u.makeToken({
      subject: u.proposer,
      actions: ALL_GRAPH_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'g-cb',
    });
    const proofToken = u.makeToken({
      subject: u.root1,
      actions: ALL_PROOF_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'p-cb',
    });
    const ctrlToken = u.makeToken({
      subject: u.root1,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c-cb',
    });
    const agentCtrlToken = u.makeToken({
      subject: u.agent,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c-agent-cb',
    });

    const policyEnvelope: AutonomyPolicyEnvelope = {
      policy_id: 'pol-eng-01',
      configured_tier: 'A3',
      ceiling_tier: 'A3',
      max_ece_milli: 50,
      max_drift_milli: 50,
      max_blast_radius: 'HIGH',
      lattice_scope: ENG_SCOPE,
    };

    const stateSnapshot: AutonomyStateSnapshot = {
      policy_id: 'pol-eng-01',
      effective_tier: 'A3',
      throttled: false,
      observed_ece_milli: 10,
      observed_drift_milli: 10,
      throttle_reason_code: null,
      updated_at_tx: NOW_TX,
      snapshot_digest: u.makeDigest('snap-eng-01', 'axiom-eval'),
    };

    const verifierSig = signDigestEd25519(
      stateSnapshot.snapshot_digest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    // 1. Fast-path downgrade A3 -> A1 succeeds without quorum
    const downgraded = app.CalibrateAutonomyDial({
      policy_id: 'pol-eng-01',
      lattice_scope: ENG_SCOPE,
      requested_tier: 'A1',
      current_policy_envelope: policyEnvelope,
      current_state: stateSnapshot,
      autonomy_budget: u.budget,
      quorum_attestation: null,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: verifierSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    expect(downgraded.target_autonomy_tier).toBe('A1');

    // 2. Elevation to A4 without quorum fails closed with E_CTRL_AUTONOMY_CEILING_EXCEEDED
    expectContractErrorCode(
      () =>
        app.CalibrateAutonomyDial({
          policy_id: 'pol-eng-01',
          lattice_scope: ENG_SCOPE,
          requested_tier: 'A4',
          current_policy_envelope: policyEnvelope,
          current_state: stateSnapshot,
          autonomy_budget: u.budget,
          quorum_attestation: null,
          proposer_principal_id: u.proposer.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: verifierSig,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: ctrlToken,
        }),
      'E_CTRL_AUTONOMY_CEILING_EXCEEDED'
    );

    // 3. Elevation to A4 with verified M-of-N AUTONOMY_CEILING_ELEVATION quorum succeeds
    const elevTargetDigest = computeAutonomyCalibrationTargetDigest({
      policy_id: 'pol-eng-01',
      requested_tier: 'A4',
      eval_tx: NOW_TX,
    });
    const elevQuorum = u.makeQuorum({
      ceremonyKind: 'AUTONOMY_CEILING_ELEVATION',
      targetDigest: elevTargetDigest,
      signers: [u.root1, u.root2],
      thresholdM: 2,
      nonce: 'q-elev-a4',
    });
    const elevated = app.CalibrateAutonomyDial({
      policy_id: 'pol-eng-01',
      lattice_scope: ENG_SCOPE,
      requested_tier: 'A4',
      current_policy_envelope: policyEnvelope,
      current_state: stateSnapshot,
      autonomy_budget: u.budget,
      quorum_attestation: elevQuorum,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: verifierSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    expect(elevated.target_autonomy_tier).toBe('A4');

    // Assemble an active SignOffFSM dossier so we can verify SO-T13 propagation on trip
    const branch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: ENG_COORD,
      request_nonce: 'fork-cb',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });
    store.AppendAssertion({
      branch_id: branch.branch_id,
      nodes: [{ node_id: 'n-cb', node_kind: 'PolicyNode', payload: { x: 1 } }],
      edges: [],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'app-cb',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });
    const diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 2,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });
    const subjDigest = u.makeDigest('subj-cb');
    const { approvalRequest, proofBundle } = buildValidApprovalFixture({
      u,
      store,
      sourceBranchId: branch.branch_id,
      targetBranchId: 'trunk',
      subjectEntityId: 'n-cb',
      subjectDigest: subjDigest,
      proposerId: u.proposer.principal.id,
      diff,
      capTokenGraph: graphToken,
      capTokenProof: proofToken,
    });
    const activeDossier = app.AssembleApprovalDossier({
      dossier_id: 'dossier-cb-01',
      approval_request: approvalRequest,
      principal_role: 'TCB_CUSTODIAN',
      blast_radius_diff: diff,
      proof_bundle: proofBundle,
      ceremony_kind: 'TCB_MUTATION',
      required_quorum_m: 2,
      eligible_root_count_n: 3,
      ttl_ns: 60_000_000_000,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: ctrlToken,
    });

    // 4. TripGlobalCircuitBreaker freezes autonomy to A0 and trips SignOffFSM (SO-T13 -> CircuitBroken)
    const cbReceipt = u.makeProof({
      proofKind: 'CIRCUIT_BREAKER',
      predicateId: 'OC-PROOF-CIRCUIT-BREAKER',
      artifactDigest: subjDigest,
      proposerId: u.proposer.principal.id,
      latticeScope: GLOBAL_SCOPE,
    });

    const tripped = app.TripGlobalCircuitBreaker({
      breaker_id: 'global-breaker-01',
      lattice_scope: GLOBAL_SCOPE,
      reason_code: 'DRIFT_EMERGENCY',
      affected_fsm_instance_ids: [activeDossier.fsm_instance_id],
      caller_principal: u.root1.principal,
      circuit_breaker_receipt: cbReceipt,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX + 1,
      eval_time_ns: EVAL_TIME_NS + 10_000,
      cap_token: ctrlToken,
    });
    expect(tripped.state).toBe('TRIPPED_FROZEN');
    expect(app.getAutonomyDialPolicy('pol-eng-01')?.target_autonomy_tier).toBe('A0');
    expect(
      app.GetDossierStatus({
        dossier_id: 'dossier-cb-01',
        eval_time_ns: EVAL_TIME_NS + 10_000,
        cap_token: ctrlToken,
      }).fsm_state.active_config
    ).toEqual(['CircuitBroken']);

    // Double-trip throws E_CTRL_CIRCUIT_ALREADY_TRIPPED
    expectContractErrorCode(
      () =>
        app.TripGlobalCircuitBreaker({
          breaker_id: 'global-breaker-01',
          lattice_scope: GLOBAL_SCOPE,
          reason_code: 'DRIFT_EMERGENCY_2',
          affected_fsm_instance_ids: [],
          caller_principal: u.root1.principal,
          circuit_breaker_receipt: cbReceipt,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX + 2,
          eval_time_ns: EVAL_TIME_NS + 20_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_CIRCUIT_ALREADY_TRIPPED'
    );

    // 5. Autonomous agent attempting ResetGlobalCircuitBreaker is unconditionally rejected (INV-CTRL-006)
    const resetTargetDigest = computeCircuitBreakerResetTargetDigest('global-breaker-01');
    const resetQuorum = u.makeQuorum({
      ceremonyKind: 'EMERGENCY_CIRCUIT_BREAK_RESET',
      targetDigest: resetTargetDigest,
      signers: [u.root1, u.root2],
      thresholdM: 2,
      nonce: 'q-reset-01',
    });
    const replayDigest = u.makeDigest('replay-healthy', 'axiom-eval');
    const healthyRecovery = {
      policy: policyEnvelope,
      replay_ece_milli: 15,
      replay_drift_milli: 15,
      replay_artifact_digest: replayDigest,
      quorum_attestation: null,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: verifierSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX + 3,
      eval_time_ns: EVAL_TIME_NS + 30_000,
      cap_token: ctrlToken,
    };

    expectContractErrorCode(
      () =>
        app.ResetGlobalCircuitBreaker({
          breaker_id: 'global-breaker-01',
          caller_principal: u.agent.principal,
          quorum_attestation: resetQuorum,
          recovery_input: healthyRecovery,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX + 3,
          eval_time_ns: EVAL_TIME_NS + 30_000,
          cap_token: agentCtrlToken,
        }),
      'E_CTRL_AGENT_RESET_FORBIDDEN'
    );

    // 6. Unhealthy replay calibration blocks reset with E_CTRL_QUORUM_REQUIRED (and doesn't consume quorum nonce)
    expectContractErrorCode(
      () =>
        app.ResetGlobalCircuitBreaker({
          breaker_id: 'global-breaker-01',
          caller_principal: u.root1.principal,
          quorum_attestation: resetQuorum,
          recovery_input: {
            ...healthyRecovery,
            replay_ece_milli: 150,
          },
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX + 3,
          eval_time_ns: EVAL_TIME_NS + 30_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_QUORUM_REQUIRED'
    );

    // 7. HUMAN_ROOT M-of-N quorum + healthy replay calibration resets GlobalCircuitBreaker to ARMED_NOMINAL
    const reset = app.ResetGlobalCircuitBreaker({
      breaker_id: 'global-breaker-01',
      caller_principal: u.root1.principal,
      quorum_attestation: resetQuorum,
      recovery_input: healthyRecovery,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX + 4,
      eval_time_ns: EVAL_TIME_NS + 40_000,
      cap_token: ctrlToken,
    });
    expect(reset.state).toBe('ARMED_NOMINAL');
    expect(reset.reason_code).toBeNull();
    expect(app.getEvents().some((e) => e.event_id === 'OC-EVT-CTRL-CIRCUIT-RESET')).toBe(true);

    // 8. Fast-path downgrade to A0 succeeds without quorum
    const a0Policy = app.CalibrateAutonomyDial({
      policy_id: 'pol-eng-01',
      lattice_scope: ENG_SCOPE,
      requested_tier: 'A0',
      current_policy_envelope: policyEnvelope,
      current_state: stateSnapshot,
      autonomy_budget: u.budget,
      quorum_attestation: null,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: verifierSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX + 5,
      eval_time_ns: EVAL_TIME_NS + 50_000,
      cap_token: ctrlToken,
    });
    expect(a0Policy.target_autonomy_tier).toBe('A0');
  });

  it('implements all C09 operations and blocks conflicting S02 merges with E_CTRL_MERGE_BLOCKED', () => {
    const u = makeUniverse();
    const store = createHypergraphStore();
    const app = createMissionControlApp({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
    });

    for (const meta of [
      OC_CTR_CTRL_001_METADATA,
      OC_CTR_CTRL_002_METADATA,
      OC_CTR_CTRL_003_METADATA,
    ]) {
      for (const op of meta.operations) {
        expect(typeof (app as unknown as Record<string, unknown>)[op.name]).toBe('function');
      }
    }

    const graphToken = u.makeToken({
      subject: u.proposer,
      actions: ALL_GRAPH_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'g-merge-block',
    });
    const proofToken = u.makeToken({
      subject: u.root1,
      actions: ALL_PROOF_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'p-merge-block',
    });
    const ctrlToken = u.makeToken({
      subject: u.root1,
      actions: ALL_CTRL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      nonce: 'c-merge-block',
    });

    expectContractErrorCode(
      () =>
        app.GetDossierStatus({
          dossier_id: 'non-existent-dossier',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: ctrlToken,
        }),
      'E_CTRL_DOSSIER_INVALID'
    );

    const trunkSeed = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'shared-node', node_kind: 'PolicyNode', payload: { val: 'v0' } }],
      edges: [],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-shared',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    const branch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: ENG_COORD,
      request_nonce: 'fork-conflict',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphToken,
    });

    // Branch supersedes shared-node -> v-branch
    store.SupersedeAssertion({
      branch_id: branch.branch_id,
      target_assertion_id: trunkSeed.assertion_ids[0],
      replacement_node: {
        node_id: 'shared-node',
        node_kind: 'PolicyNode',
        payload: { val: 'v-branch' },
      },
      reason_code: 'PROPOSE_CHANGE',
      request_nonce: 'sup-branch',
      eval_time_ns: EVAL_TIME_NS + 1_000,
      cap_token: graphToken,
    });

    const diff = app.ComputeBlastRadiusDiff({
      source_branch_id: branch.branch_id,
      target_branch_id: 'trunk',
      lattice_scope: ENG_SCOPE,
      valid_window: VALID_WINDOW,
      max_closure_hops: 2,
      autonomy_budget: u.budget,
      eval_time_ns: EVAL_TIME_NS + 2_000,
      cap_token: ctrlToken,
    });

    const subjDigest = u.makeDigest('subj-conflict');
    const { approvalRequest, proofBundle } = buildValidApprovalFixture({
      u,
      store,
      sourceBranchId: branch.branch_id,
      targetBranchId: 'trunk',
      subjectEntityId: 'shared-node',
      subjectDigest: subjDigest,
      proposerId: u.proposer.principal.id,
      diff,
      capTokenGraph: graphToken,
      capTokenProof: proofToken,
    });

    const dossier = app.AssembleApprovalDossier({
      dossier_id: 'dossier-conflict-01',
      approval_request: approvalRequest,
      principal_role: 'TCB_CUSTODIAN',
      blast_radius_diff: diff,
      proof_bundle: proofBundle,
      ceremony_kind: 'TCB_MUTATION',
      required_quorum_m: 2,
      eligible_root_count_n: 3,
      ttl_ns: 60_000_000_000,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS + 3_000,
      cap_token: ctrlToken,
    });

    // Concurrent conflicting supersession on trunk -> v-trunk
    store.SupersedeAssertion({
      branch_id: 'trunk',
      target_assertion_id: trunkSeed.assertion_ids[0],
      replacement_node: {
        node_id: 'shared-node',
        node_kind: 'PolicyNode',
        payload: { val: 'v-trunk' },
      },
      reason_code: 'CONCURRENT_TRUNK_UPDATE',
      request_nonce: 'sup-trunk',
      eval_time_ns: EVAL_TIME_NS + 4_000,
      cap_token: graphToken,
    });

    const rationale = u.makeDigest('rationale-conflict');
    const decDigest = computeQuorumDecisionDigest({
      dossier_id: dossier.dossier_id,
      decision: 'APPROVE',
      signer_role: 'TCB_CUSTODIAN',
      rationale_digest: rationale,
    });

    app.SubmitQuorumDecision({
      dossier_id: dossier.dossier_id,
      decision: 'APPROVE',
      signer_principal: u.root1.principal,
      signer_role: 'TCB_CUSTODIAN',
      signer_signature: signDigestEd25519(
        decDigest,
        u.root1.principal,
        u.root1.kp.privateKeyHex
      ),
      rationale_digest: rationale,
      quorum_attestation: null,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS + 5_000,
      cap_token: ctrlToken,
    });

    // Final vote triggers atomic S02::ResolveAndMerge, which aborts with E_CTRL_MERGE_BLOCKED
    expectContractErrorCode(
      () =>
        app.SubmitQuorumDecision({
          dossier_id: dossier.dossier_id,
          decision: 'APPROVE',
          signer_principal: u.root2.principal,
          signer_role: 'TCB_CUSTODIAN',
          signer_signature: signDigestEd25519(
            decDigest,
            u.root2.principal,
            u.root2.kp.privateKeyHex
          ),
          rationale_digest: rationale,
          quorum_attestation: null,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS + 6_000,
          cap_token: ctrlToken,
        }),
      'E_CTRL_MERGE_BLOCKED'
    );
  });
});
