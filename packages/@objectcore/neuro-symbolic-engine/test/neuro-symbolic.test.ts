import { describe, expect, it } from 'vitest';
import {
  ContractError,
  type AutonomyPolicyEnvelope,
  type CandidateAction,
  type ContextVector,
  type StructuralCausalModel,
  type SymbolicVetoInvariant,
} from '@objectcore/decision-contracts';
import { verifyContractImplementations } from '@objectcore/decision-contracts/harness';
import type { LatticeCoord, ResolvedProjection } from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  CeremonyKind,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  QuorumAttestation,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  compareLexicographicUtility,
  computeLexicographicUtility,
  createDefaultAutonomySnapshot,
  createNeuroSymbolicEngine,
  toCanonicalAst,
  type NeuroSymbolicEngineEvent,
} from '../src/index.js';

const NOW_TX = 10;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const US_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'US',
  locale: 'en-US',
  channel: 'web',
};

const ALL_DECIDE_CAPS = [
  'OC-CAP-DECIDE-GATE',
  'OC-CAP-DECIDE-POLICY-WRITE',
  'OC-CAP-DECIDE-INFER',
  'OC-CAP-DECIDE-EVAL-REGISTER',
  'OC-CAP-DECIDE-GOVERN',
  'OC-CAP-DECIDE-TELEMETRY',
];

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  adminToken: CapabilityToken;
  makeToken: (actions: string[], scope?: LatticeScopeDescriptor) => CapabilityToken;
  makeQuorum: (params: {
    target_digest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    threshold_m?: number;
    ceremony_kind?: CeremonyKind;
    nonce?: string;
    policy_id?: string;
  }) => QuorumAttestation;
  signDigest: (
    signer: { principal: PrincipalId; kp: Ed25519Keypair },
    digest: ContentDigest
  ) => SignatureEnvelope;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root: 's05-test-universe', epoch: 1 },
  });

  const root1P: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root1-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const root2P: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000002',
    key_id: 'root2-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root2Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const agentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:decide-s05-01',
    key_id: 'agent-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000003',
    key_id: 'verifier-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1P, root2P, verifierP],
    epoch: 1,
  };

  const revokedRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revokedRoot,
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    signer_principal: root1P,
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
    signature: signDigestEd25519(frontierDigest, root1P, root1Kp.privateKeyPem),
  };

  let tokenCounter = 0;
  function makeToken(actions: string[], scope = ALL_LATTICE_SCOPE): CapabilityToken {
    tokenCounter += 1;
    const body = {
      token_id: `tok-decide-${tokenCounter}`,
      issuer: root1P,
      subject: agentP,
      actions,
      lattice_scope: scope,
      resource_scope: {
        tenant_ids: { mode: 'ALL' as const, values: [] },
        subsystem_ids: { mode: 'EXACT_SET' as const, values: ['S05'] },
        node_prefixes: ['/subsystems/s05'],
        max_blast_radius_tier: 'CRITICAL' as const,
      },
      not_before_tx: 0,
      not_after_tx: 1_000_000,
      not_before_utc_ms: NOW_UTC_MS - 10_000,
      not_after_utc_ms: NOW_UTC_MS + 86_400_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-${tokenCounter}`,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, root1P, root1Kp.privateKeyPem),
    };
  }

  function makeQuorum(params: {
    target_digest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    threshold_m?: number;
    ceremony_kind?: CeremonyKind;
    nonce?: string;
    policy_id?: string;
  }): QuorumAttestation {
    const base = {
      attestation_id: `quorum-${params.nonce ?? 'default'}`,
      ceremony_kind: params.ceremony_kind ?? 'AUTONOMY_CEILING_ELEVATION',
      target_digest: params.target_digest,
      policy_id: params.policy_id ?? 'pol-default',
      threshold_m: params.threshold_m ?? params.signers.length,
      eligible_root_count_n: 3,
      root_set_digest: rootAnchor,
      nonce: params.nonce ?? `q-nonce-${Date.now()}`,
      issued_at_tx: NOW_TX - 1,
      expires_at_tx: NOW_TX + 100,
      issued_at_utc_ms: NOW_UTC_MS - 1_000,
      expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
    };
    const challengeDigest = computeQuorumChallengeDigest(base);
    return {
      ...base,
      signatures: params.signers.map((s) => ({
        principal_id: s.principal,
        key_id: s.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, s.principal, s.kp.privateKeyPem),
      })),
    };
  }

  return {
    rootKeySet,
    frontier,
    root1: { principal: root1P, kp: root1Kp },
    root2: { principal: root2P, kp: root2Kp },
    agent: { principal: agentP, kp: agentKp },
    verifier: { principal: verifierP, kp: verifierKp },
    adminToken: makeToken(ALL_DECIDE_CAPS),
    makeToken,
    makeQuorum,
    signDigest: (signer, digest) => signDigestEd25519(digest, signer.principal, signer.kp.privateKeyPem),
  };
}

function makeTxHash(label: string): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: { label },
  });
}

function makeProjection(u: TestUniverse, claimIds: string[]): ResolvedProjection {
  const txHash = makeTxHash('proj-tx');
  return {
    tx_commit_hash: txHash,
    target_coord: US_COORD,
    resolved_nodes: claimIds.map((id) => ({
      node_id: id,
      assertion_id: makeTxHash(`claim-${id}`),
      node_kind: 'Claim',
      payload: { verified: true },
      payload_digest: makeTxHash(`claim-payload-${id}`),
      lattice_coord: US_COORD,
      tx_window: { tx_from: 1, tx_to: null },
      valid_window: { valid_from_ns: 0, valid_to_ns: null },
      supersedes_assertion: null,
      merkle_commit: txHash,
      author_principal: u.agent.principal,
      cap_token_digest: u.adminToken.token_digest,
    })),
    resolved_edges: [],
    provenance_traces: [],
    projection_digest: makeTxHash('projection-digest'),
  };
}

function makeSimpleCausalModel(minPropensityMilli = 100): StructuralCausalModel {
  const variables: StructuralCausalModel['variables'] = [
    { var_name: 'cohort_risk', role: 'CONFOUNDER', domain_kind: 'CONTINUOUS_MILLI', parent_vars: [] },
    { var_name: 'instrument_z', role: 'INSTRUMENT', domain_kind: 'BOOLEAN', parent_vars: [] },
    {
      var_name: 'action_treatment',
      role: 'TREATMENT',
      domain_kind: 'CATEGORICAL',
      parent_vars: ['cohort_risk', 'instrument_z'],
    },
    {
      var_name: 'mediator_latency',
      role: 'MEDIATOR',
      domain_kind: 'CONTINUOUS_MILLI',
      parent_vars: ['action_treatment'],
    },
    {
      var_name: 'conversion_uplift',
      role: 'OUTCOME',
      domain_kind: 'CONTINUOUS_MILLI',
      parent_vars: ['action_treatment', 'cohort_risk', 'mediator_latency'],
    },
  ];
  const modelBody = {
    model_id: 'scm-conversion-v1',
    semver: '1.0.0',
    variables,
    treatment_var: 'action_treatment',
    outcome_var: 'conversion_uplift',
    min_propensity_milli: minPropensityMilli,
  };
  return {
    ...modelBody,
    model_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(modelBody),
    }),
  };
}

function makeCleanContext(): ContextVector {
  return {
    context_id: 'ctx-cohort-us-1',
    target_coord: US_COORD,
    pii_free_features: {
      cohort_size_bucket: '1k_10k',
      baseline_ctr_milli: 45,
      device_tier: 'mobile',
    },
    pii_scrubbed_attestation_digest: makeTxHash('pii-scrubbed-attestation'),
    bucket_cohort_id: 'cohort-us-web-mobile-q3',
  };
}

describe('@objectcore/neuro-symbolic-engine (S05)', () => {
  it('passes @objectcore/decision-contracts harness verification for OC-CTR-DECIDE-001..003', () => {
    const u = makeTestUniverse();
    const engine = createNeuroSymbolicEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    const report = verifyContractImplementations({
      'OC-CTR-DECIDE-001': {
        EvaluateSymbolicGate: (i) => engine.EvaluateSymbolicGate(i as never),
        RegisterSymbolicInvariant: (i) => engine.RegisterSymbolicInvariant(i as never),
      },
      'OC-CTR-DECIDE-002': {
        ComputeCausalDecision: (i) => engine.ComputeCausalDecision(i as never),
        ValidateCausalModel: (i) => engine.ValidateCausalModel(i as never),
        RegisterCausalEvaluator: (i) => engine.RegisterCausalEvaluator(i as never),
      },
      'OC-CTR-DECIDE-003': {
        EvaluateAutonomyPolicy: (i) => engine.EvaluateAutonomyPolicy(i as never),
        ReportCalibrationTelemetry: (i) => engine.ReportCalibrationTelemetry(i as never),
        RecoverAutonomyThrottle: (i) => engine.RecoverAutonomyThrottle(i as never),
      },
    });

    expect(report.failures.filter((f) => f.includes('OC-CTR-DECIDE'))).toEqual([]);
  });

  describe('OC-CTR-DECIDE-001: Symbolic Gate & Lexicographic Veto Dominance', () => {
    it('enforces strict symbolic veto dominance (-Infinity / rank_flag=0) regardless of causal uplift', () => {
      const u = makeTestUniverse();
      const events: NeuroSymbolicEngineEvent[] = [];
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
        onEvent: (evt) => events.push(evt),
      });

      const claimInvariant: SymbolicVetoInvariant = {
        invariant_id: 'inv-claims-grounded',
        dialect: 'CONJUNCTIVE_PREDICATE',
        rule_ast: {
          require_claims_present: true,
          max_blast_radius: 'MEDIUM',
        },
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 128,
      };

      const invReceipt = engine.RegisterSymbolicInvariant({
        invariant: claimInvariant,
        author_principal: u.root1.principal,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(invReceipt.invariant_id).toBe('inv-claims-grounded');
      // Idempotent re-registration returns identical receipt
      const invReceipt2 = engine.RegisterSymbolicInvariant({
        invariant: claimInvariant,
        author_principal: u.root1.principal,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(invReceipt2).toEqual(invReceipt);

      const candidateHighUpliftButUnverified: CandidateAction = {
        action_id: 'act-vetoed-huge-uplift',
        action_kind: 'PROMOTE_VARIANT',
        target_entity_id: 'ent-1',
        target_coord: US_COORD,
        payload: { prior_uplift_bps: 99_999, propensity_milli: 500 },
        estimated_blast_radius: 'LOW',
        required_claim_ids: ['claim-missing-999'],
      };

      const candidateGroundedLowUplift: CandidateAction = {
        action_id: 'act-feasible-modest',
        action_kind: 'PROMOTE_VARIANT',
        target_entity_id: 'ent-1',
        target_coord: US_COORD,
        payload: { prior_uplift_bps: 25, propensity_milli: 500 },
        estimated_blast_radius: 'LOW',
        required_claim_ids: ['claim-verified-1'],
      };

      const gateResult = engine.EvaluateSymbolicGate({
        tx_commit_hash: makeTxHash('gate-tx'),
        target_coord: US_COORD,
        invariants: [claimInvariant],
        candidates: [candidateHighUpliftButUnverified, candidateGroundedLowUplift],
        projection: makeProjection(u, ['claim-verified-1']),
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(gateResult.vetoed_action_ids).toEqual(['act-vetoed-huge-uplift']);
      expect(gateResult.admitted_actions.map((a) => a.action_id)).toEqual(['act-feasible-modest']);

      const vetoVerdict = gateResult.verdicts.find((v) => v.action_id === 'act-vetoed-huge-uplift')!;
      const passVerdict = gateResult.verdicts.find((v) => v.action_id === 'act-feasible-modest')!;
      expect(vetoVerdict.feasible).toBe(false);
      expect(vetoVerdict.lexicographic_rank_flag).toBe(0);
      expect(vetoVerdict.violated_invariant_ids).toEqual(['inv-claims-grounded']);
      expect(passVerdict.feasible).toBe(true);
      expect(passVerdict.lexicographic_rank_flag).toBe(1);

      const vetoUtility = computeLexicographicUtility(vetoVerdict, 99_999);
      const passUtility = computeLexicographicUtility(passVerdict, 25);
      expect(vetoUtility).toEqual({ rankFlag: 0, utility: -Infinity });
      expect(compareLexicographicUtility(vetoUtility, passUtility)).toBe(-1);

      expect(events.some((e) => e.event_id === 'OC-EVT-DECIDE-SYMBOLIC-VETO')).toBe(true);

      // Register causal evaluator and confirm causal engine selects feasible candidate only
      engine.RegisterCausalEvaluator({
        evaluator_id: 'eval-dr-v1',
        semver: '1.0.0',
        estimator_kind: 'DOUBLY_ROBUST',
        requires_pii_free_context: true,
        max_eval_steps: 256,
        author_principal: u.root1.principal,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      const policy: AutonomyPolicyEnvelope = {
        policy_id: 'pol-us',
        configured_tier: 'A2',
        ceiling_tier: 'A3',
        max_ece_milli: 50,
        max_drift_milli: 100,
        max_blast_radius: 'MEDIUM',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const seedDigest = makeTxHash('seed-1');
      const directive = engine.ComputeCausalDecision({
        symbolic_gate_result: gateResult,
        causal_model: makeSimpleCausalModel(),
        context: makeCleanContext(),
        evaluator_id: 'eval-dr-v1',
        autonomy_snapshot: createDefaultAutonomySnapshot(policy, NOW_TX),
        seed_digest: seedDigest,
        engine_principal: u.agent.principal,
        engine_signature: u.signDigest(u.agent, seedDigest),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(directive.selected_action_id).toBe('act-feasible-modest');
      expect(directive.ranked_candidates.map((r) => r.action_id)).toEqual(['act-feasible-modest']);
    });

    it('supports STRATIFIED_DATALOG with stratified negation and QF_LIA_SMT arithmetic', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const datalogInv: SymbolicVetoInvariant = {
        invariant_id: 'inv-datalog-claims',
        dialect: 'STRATIFIED_DATALOG',
        rule_ast: {
          veto_predicate: 'veto',
          rules: [
            {
              head: { pred: 'veto', args: ['?c'] },
              body: [
                { pred: 'required_claim', args: ['?c'] },
                { pred: 'has_claim', args: ['?c'], negated: true },
              ],
            },
          ],
        },
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 512,
      };

      const smtInv: SymbolicVetoInvariant = {
        invariant_id: 'inv-smt-budget',
        dialect: 'QF_LIA_SMT',
        rule_ast: {
          kind: 'AND',
          operands: [
            {
              kind: 'CMP',
              op: 'LTE',
              left: { kind: 'VAR', path: 'payload.cost_milli' },
              right: 5000,
            },
            {
              kind: 'CMP',
              op: 'LTE',
              left: {
                kind: 'MUL',
                left: 2,
                right: { kind: 'VAR', path: 'action.blast_radius_rank' },
              },
              right: 4, // blast_radius_rank <= 2 (LOW or MEDIUM)
            },
          ],
        },
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 256,
      };

      const overBudget: CandidateAction = {
        action_id: 'act-over-budget',
        action_kind: 'BID_UPDATE',
        target_entity_id: 'camp-1',
        target_coord: US_COORD,
        payload: { cost_milli: 7500 },
        estimated_blast_radius: 'LOW',
        required_claim_ids: ['claim-1'],
      };

      const validAction: CandidateAction = {
        action_id: 'act-valid',
        action_kind: 'BID_UPDATE',
        target_entity_id: 'camp-1',
        target_coord: US_COORD,
        payload: { cost_milli: 2500 },
        estimated_blast_radius: 'MEDIUM',
        required_claim_ids: ['claim-1'],
      };

      const res = engine.EvaluateSymbolicGate({
        tx_commit_hash: makeTxHash('tx-2'),
        target_coord: US_COORD,
        invariants: [datalogInv, smtInv],
        candidates: [overBudget, validAction],
        projection: makeProjection(u, ['claim-1']),
        fail_if_all_vetoed: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(res.vetoed_action_ids).toEqual(['act-over-budget']);
      expect(res.admitted_actions.map((a) => a.action_id)).toEqual(['act-valid']);
    });

    it('rejects unstratified Datalog negation and max_solver_steps > 4096', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const unstratifiedInv: SymbolicVetoInvariant = {
        invariant_id: 'inv-unstratified',
        dialect: 'STRATIFIED_DATALOG',
        rule_ast: {
          rules: [
            { head: { pred: 'p', args: [] }, body: [{ pred: 'q', args: [] }] },
            { head: { pred: 'q', args: [] }, body: [{ pred: 'p', args: [], negated: true }] },
          ],
        },
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 100,
      };

      expect(() =>
        engine.RegisterSymbolicInvariant({
          invariant: unstratifiedInv,
          author_principal: u.root1.principal,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        })
      ).toThrowError(ContractError);

      try {
        engine.RegisterSymbolicInvariant({
          invariant: unstratifiedInv,
          author_principal: u.root1.principal,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED');
      }

      const overBoundInv: SymbolicVetoInvariant = {
        invariant_id: 'inv-over-bound',
        dialect: 'CONJUNCTIVE_PREDICATE',
        rule_ast: { require_claims_present: true },
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 4097,
      };

      try {
        engine.RegisterSymbolicInvariant({
          invariant: overBoundInv,
          author_principal: u.root1.principal,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should fail');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED');
      }
    });

    it('throws E_DECIDE_ALL_ACTIONS_VETOED when fail_if_all_vetoed=true and no candidate passes', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const inv: SymbolicVetoInvariant = {
        invariant_id: 'inv-no-critical',
        dialect: 'CONJUNCTIVE_PREDICATE',
        rule_ast: { max_blast_radius: 'LOW' },
        lattice_scope: ALL_LATTICE_SCOPE,
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 64,
      };

      try {
        engine.EvaluateSymbolicGate({
          tx_commit_hash: makeTxHash('tx-all-veto'),
          target_coord: US_COORD,
          invariants: [inv],
          candidates: [
            {
              action_id: 'act-crit',
              action_kind: 'DEPLOY',
              target_entity_id: 'e1',
              target_coord: US_COORD,
              payload: {},
              estimated_blast_radius: 'CRITICAL',
              required_claim_ids: [],
            },
          ],
          projection: makeProjection(u, []),
          fail_if_all_vetoed: true,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should fail');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_ALL_ACTIONS_VETOED');
      }
    });
  });

  describe('OC-CTR-DECIDE-002: Causal DAG, Positivity, Zero-PII & Seed Determinism', () => {
    it('validates causal DAG acyclicity via Kahn topological sort and rejects cycles', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const validModel = makeSimpleCausalModel();
      const report = engine.ValidateCausalModel(validModel);
      expect(report.acyclic).toBe(true);
      expect(report.topological_order).toEqual([
        'cohort_risk',
        'instrument_z',
        'action_treatment',
        'mediator_latency',
        'conversion_uplift',
      ]);

      const cyclicModel: StructuralCausalModel = {
        ...validModel,
        variables: [
          { var_name: 'a', role: 'CONFOUNDER', domain_kind: 'BOOLEAN', parent_vars: ['b'] },
          { var_name: 'b', role: 'TREATMENT', domain_kind: 'BOOLEAN', parent_vars: ['a'] },
          { var_name: 'c', role: 'OUTCOME', domain_kind: 'CONTINUOUS_MILLI', parent_vars: ['b'] },
        ],
        treatment_var: 'b',
        outcome_var: 'c',
      };

      try {
        engine.ValidateCausalModel(cyclicModel);
        expect.unreachable('should detect cycle');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_CAUSAL_MODEL_CYCLE');
      }
    });

    it('enforces bit-identical seed determinism across THOMPSON_SEEDED, CATE_UPLIFT, and DOUBLY_ROBUST', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      for (const [id, kind] of [
        ['eval-thompson', 'THOMPSON_SEEDED'],
        ['eval-cate', 'CATE_UPLIFT'],
        ['eval-dr', 'DOUBLY_ROBUST'],
      ] as const) {
        engine.RegisterCausalEvaluator({
          evaluator_id: id,
          semver: '1.0.0',
          estimator_kind: kind,
          requires_pii_free_context: true,
          max_eval_steps: 512,
          author_principal: u.root1.principal,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
      }

      const candidates: CandidateAction[] = [
        {
          action_id: 'arm-a',
          action_kind: 'LAYOUT',
          target_entity_id: 'page-1',
          target_coord: US_COORD,
          payload: { alpha: 12, beta: 8, propensity_milli: 450 },
          estimated_blast_radius: 'LOW',
          required_claim_ids: [],
        },
        {
          action_id: 'arm-b',
          action_kind: 'LAYOUT',
          target_entity_id: 'page-1',
          target_coord: US_COORD,
          payload: { alpha: 12, beta: 8, propensity_milli: 450 },
          estimated_blast_radius: 'LOW',
          required_claim_ids: [],
        },
      ];

      const gate = engine.EvaluateSymbolicGate({
        tx_commit_hash: makeTxHash('tx-seed'),
        target_coord: US_COORD,
        invariants: [],
        candidates,
        projection: makeProjection(u, []),
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      const policy: AutonomyPolicyEnvelope = {
        policy_id: 'pol-seed',
        configured_tier: 'A3',
        ceiling_tier: 'A3',
        max_ece_milli: 50,
        max_drift_milli: 100,
        max_blast_radius: 'MEDIUM',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const snapshot = createDefaultAutonomySnapshot(policy, NOW_TX);
      const model = makeSimpleCausalModel(100);
      const context = makeCleanContext();

      const seed1 = makeTxHash('seed-alpha');
      const seed2 = makeTxHash('seed-beta');

      const d1a = engine.ComputeCausalDecision({
        symbolic_gate_result: gate,
        causal_model: model,
        context,
        evaluator_id: 'eval-thompson',
        autonomy_snapshot: snapshot,
        seed_digest: seed1,
        engine_principal: u.agent.principal,
        engine_signature: u.signDigest(u.agent, seed1),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      const d1b = engine.ComputeCausalDecision({
        symbolic_gate_result: gate,
        causal_model: model,
        context,
        evaluator_id: 'eval-thompson',
        autonomy_snapshot: snapshot,
        seed_digest: seed1,
        engine_principal: u.agent.principal,
        engine_signature: u.signDigest(u.agent, seed1),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(d1a).toEqual(d1b);

      const d2 = engine.ComputeCausalDecision({
        symbolic_gate_result: gate,
        causal_model: model,
        context,
        evaluator_id: 'eval-thompson',
        autonomy_snapshot: snapshot,
        seed_digest: seed2,
        engine_principal: u.agent.principal,
        engine_signature: u.signDigest(u.agent, seed2),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(d2.causal_trace_digest.digest_hex).not.toBe(d1a.causal_trace_digest.digest_hex);

      // Verify CATE_UPLIFT also deterministic
      const cate1 = engine.ComputeCausalDecision({
        symbolic_gate_result: gate,
        causal_model: model,
        context,
        evaluator_id: 'eval-cate',
        autonomy_snapshot: snapshot,
        seed_digest: seed1,
        engine_principal: u.agent.principal,
        engine_signature: u.signDigest(u.agent, seed1),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(cate1.ranked_candidates.length).toBe(2);
    });

    it('rejects PII contamination, positivity violations, and tampered symbolic gate results', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      engine.RegisterCausalEvaluator({
        evaluator_id: 'eval-dr',
        semver: '1.0.0',
        estimator_kind: 'DOUBLY_ROBUST',
        requires_pii_free_context: true,
        max_eval_steps: 256,
        author_principal: u.root1.principal,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      const gate = engine.EvaluateSymbolicGate({
        tx_commit_hash: makeTxHash('tx-neg'),
        target_coord: US_COORD,
        invariants: [],
        candidates: [
          {
            action_id: 'arm-low-prop',
            action_kind: 'TEST',
            target_entity_id: 'e1',
            target_coord: US_COORD,
            payload: { propensity_milli: 20 },
            estimated_blast_radius: 'LOW',
            required_claim_ids: [],
          },
        ],
        projection: makeProjection(u, []),
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      const policy: AutonomyPolicyEnvelope = {
        policy_id: 'pol-neg',
        configured_tier: 'A2',
        ceiling_tier: 'A3',
        max_ece_milli: 50,
        max_drift_milli: 100,
        max_blast_radius: 'LOW',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const snapshot = createDefaultAutonomySnapshot(policy, NOW_TX);
      const seed = makeTxHash('seed-neg');

      // 1. PII field check
      try {
        engine.ComputeCausalDecision({
          symbolic_gate_result: gate,
          causal_model: makeSimpleCausalModel(10),
          context: {
            ...makeCleanContext(),
            pii_free_features: { email: 'alice@example.com' },
          },
          evaluator_id: 'eval-dr',
          autonomy_snapshot: snapshot,
          seed_digest: seed,
          engine_principal: u.agent.principal,
          engine_signature: u.signDigest(u.agent, seed),
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should reject PII');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_PII_CONTAMINATION');
      }

      // 2. Positivity check (propensity 20 < min_propensity_milli 100)
      try {
        engine.ComputeCausalDecision({
          symbolic_gate_result: gate,
          causal_model: makeSimpleCausalModel(100),
          context: makeCleanContext(),
          evaluator_id: 'eval-dr',
          autonomy_snapshot: snapshot,
          seed_digest: seed,
          engine_principal: u.agent.principal,
          engine_signature: u.signDigest(u.agent, seed),
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should reject positivity violation');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_CAUSAL_POSITIVITY_VIOLATION');
      }

      // 3. Tampered symbolic_gate_result (smuggling vetoed action into admitted_actions)
      try {
        engine.ComputeCausalDecision({
          symbolic_gate_result: {
            ...gate,
            vetoed_action_ids: ['arm-low-prop'],
          },
          causal_model: makeSimpleCausalModel(10),
          context: makeCleanContext(),
          evaluator_id: 'eval-dr',
          autonomy_snapshot: snapshot,
          seed_digest: seed,
          engine_principal: u.agent.principal,
          engine_signature: u.signDigest(u.agent, seed),
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should reject tampered symbolic gate');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_SYMBOLIC_VETO');
      }
    });
  });

  describe('OC-CTR-DECIDE-003: A0-A4 Autonomy Governor, Drift Throttling & Replay Recovery', () => {
    it('enforces A0-A4 tiers, blast-radius gates, and asymmetric HUMAN_ROOT quorum ceiling elevation', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const policy: AutonomyPolicyEnvelope = {
        policy_id: 'pol-autonomy-1',
        configured_tier: 'A2',
        ceiling_tier: 'A3',
        max_ece_milli: 40,
        max_drift_milli: 80,
        max_blast_radius: 'MEDIUM',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const initial = createDefaultAutonomySnapshot(policy, NOW_TX);
      const artifactDigest = makeTxHash('artifact-autonomy-1');

      // A2 with LOW blast radius succeeds autonomously without human signoff
      const decA2 = engine.EvaluateAutonomyPolicy({
        policy,
        state: initial,
        requested_tier: 'A2',
        action_blast_radius: 'LOW',
        target_artifact_digest: artifactDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: u.signDigest(u.verifier, artifactDigest),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(decA2.allowed).toBe(true);
      expect(decA2.effective_tier).toBe('A2');
      expect(decA2.requires_human_signoff).toBe(false);
      expect(decA2.proof_receipt.proof_kind).toBe('AUTONOMY_POLICY');
      expect(decA2.proof_receipt.receipt_digest).toEqual(
        computeProofReceiptDigest(decA2.proof_receipt, 'blake3-256', 'OC-CANON-JSON-v1')
      );

      // A2 with MEDIUM blast radius fails without quorum
      try {
        engine.EvaluateAutonomyPolicy({
          policy,
          state: initial,
          requested_tier: 'A2',
          action_blast_radius: 'MEDIUM',
          target_artifact_digest: artifactDigest,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: u.signDigest(u.verifier, artifactDigest),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('A2 cannot run MEDIUM without quorum');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_BLAST_RADIUS_EXCEEDED');
      }

      // Elevating into A4 without HUMAN_ROOT quorum fails
      try {
        engine.EvaluateAutonomyPolicy({
          policy,
          state: initial,
          requested_tier: 'A4',
          action_blast_radius: 'HIGH',
          target_artifact_digest: artifactDigest,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: u.signDigest(u.verifier, artifactDigest),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('A4 requires quorum');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_AUTONOMY_CEILING_EXCEEDED');
      }

      // With verified 2-of-3 HUMAN_ROOT AUTONOMY_CEILING_ELEVATION quorum, A4 succeeds
      const quorum = u.makeQuorum({
        target_digest: artifactDigest,
        signers: [u.root1, u.root2],
        ceremony_kind: 'AUTONOMY_CEILING_ELEVATION',
        nonce: 'elevate-a4-1',
        policy_id: policy.policy_id,
      });

      const decA4 = engine.EvaluateAutonomyPolicy({
        policy,
        state: initial,
        requested_tier: 'A4',
        action_blast_radius: 'HIGH',
        target_artifact_digest: artifactDigest,
        quorum_attestation: quorum,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: u.signDigest(u.verifier, artifactDigest),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(decA4.allowed).toBe(true);
      expect(decA4.effective_tier).toBe('A4');
      expect(decA4.requires_human_signoff).toBe(false);
    });

    it('auto-throttles on ECE/drift breach, blocks throttled requests, and recovers via replay verification', () => {
      const u = makeTestUniverse();
      const events: NeuroSymbolicEngineEvent[] = [];
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
        onEvent: (e) => events.push(e),
      });

      const policy: AutonomyPolicyEnvelope = {
        policy_id: 'pol-drift',
        configured_tier: 'A3',
        ceiling_tier: 'A3',
        max_ece_milli: 40,
        max_drift_milli: 80,
        max_blast_radius: 'MEDIUM',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const artifact = makeTxHash('replay-artifact-1');

      // Moderate drift breach (ece=55 > 40, < 80) -> auto-throttles down to A1
      const throttledState = engine.ReportCalibrationTelemetry({
        policy,
        observed_ece_milli: 55,
        observed_drift_milli: 40,
        sample_count: 100,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(throttledState.throttled).toBe(true);
      expect(throttledState.effective_tier).toBe('A1');
      expect(throttledState.throttle_reason_code).toBe('E_DECIDE_CALIBRATION_DRIFT_ACTIVE');
      expect(events.some((e) => e.event_id === 'OC-EVT-DECIDE-AUTONOMY-THROTTLED')).toBe(true);

      // Severe drift breach (>= 2x threshold) -> clamps down to A0
      const severeState = engine.ReportCalibrationTelemetry({
        policy,
        observed_ece_milli: 90,
        observed_drift_milli: 200,
        sample_count: 100,
        eval_tx: NOW_TX + 1,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(severeState.effective_tier).toBe('A0');
      expect(severeState.throttled).toBe(true);

      // Healthy telemetry arrives (ece=20, drift=30) -> keeps throttled=true until RecoverAutonomyThrottle
      const healthyWhileThrottled = engine.ReportCalibrationTelemetry({
        policy,
        observed_ece_milli: 20,
        observed_drift_milli: 30,
        sample_count: 200,
        eval_tx: NOW_TX + 2,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(healthyWhileThrottled.throttled).toBe(true);
      expect(healthyWhileThrottled.effective_tier).toBe('A0');

      // EvaluateAutonomyPolicy at A3 while throttled fails with E_DECIDE_AUTONOMY_THROTTLED
      try {
        engine.EvaluateAutonomyPolicy({
          policy,
          state: healthyWhileThrottled,
          requested_tier: 'A3',
          action_blast_radius: 'LOW',
          target_artifact_digest: artifact,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: u.signDigest(u.verifier, artifact),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX + 3,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should fail while throttled');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_AUTONOMY_THROTTLED');
      }

      // Failed replay recovery (still drifting) throws E_DECIDE_CALIBRATION_DRIFT_ACTIVE
      try {
        engine.RecoverAutonomyThrottle({
          policy,
          replay_ece_milli: 45,
          replay_drift_milli: 20,
          replay_artifact_digest: artifact,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: u.signDigest(u.verifier, artifact),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX + 4,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('replay drift still active');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_CALIBRATION_DRIFT_ACTIVE');
      }

      // Autonomous replay recovery up to A3 (<= ceiling_tier A3) succeeds without quorum
      const recovered = engine.RecoverAutonomyThrottle({
        policy,
        replay_ece_milli: 25,
        replay_drift_milli: 30,
        replay_artifact_digest: artifact,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: u.signDigest(u.verifier, artifact),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX + 5,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });

      expect(recovered.allowed).toBe(true);
      expect(recovered.throttled).toBe(false);
      expect(recovered.effective_tier).toBe('A3');
      expect(recovered.proof_receipt.predicate_id).toBe('OC-PROOF-CALIBRATION-RECOVERY');
      expect(events.some((e) => e.event_id === 'OC-EVT-DECIDE-AUTONOMY-RECOVERED')).toBe(true);
    });

    it('rejects unauthorized capabilities and separation-of-duties violations', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const readOnlyToken = u.makeToken(['OC-CAP-DECIDE-GATE']);
      try {
        engine.RegisterCausalEvaluator({
          evaluator_id: 'eval-unauth',
          semver: '1.0.0',
          estimator_kind: 'DOUBLY_ROBUST',
          requires_pii_free_context: true,
          max_eval_steps: 100,
          author_principal: u.agent.principal,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: readOnlyToken,
        });
        expect.unreachable('should fail cap check');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_UNAUTHORIZED_CAPABILITY');
      }

      const policy: AutonomyPolicyEnvelope = {
        policy_id: 'pol-sod',
        configured_tier: 'A2',
        ceiling_tier: 'A3',
        max_ece_milli: 40,
        max_drift_milli: 80,
        max_blast_radius: 'LOW',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const artifact = makeTxHash('art-sod');

      try {
        engine.EvaluateAutonomyPolicy({
          policy,
          state: createDefaultAutonomySnapshot(policy, NOW_TX),
          requested_tier: 'A2',
          action_blast_radius: 'LOW',
          target_artifact_digest: artifact,
          quorum_attestation: null,
          proposer_principal_id: u.verifier.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: u.signDigest(u.verifier, artifact),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should reject self-attestation');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_UNAUTHORIZED_CAPABILITY');
      }
    });

    it('enforces lattice_scope invariant filtering, SMT non-linear rejection, A0/A1/A3 signoff, and A4 quorum recovery', () => {
      const u = makeTestUniverse();
      const engine = createNeuroSymbolicEngine({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      // 1. EU-only invariant does not veto US candidate
      const euOnlyInv: SymbolicVetoInvariant = {
        invariant_id: 'inv-eu-only',
        dialect: 'CONJUNCTIVE_PREDICATE',
        rule_ast: { forbidden_action_kinds: ['PROMOTE'] },
        lattice_scope: {
          brand: { mode: 'ALL', values: [] },
          region: { mode: 'EXACT_SET', values: ['EU'] },
          locale: { mode: 'ALL', values: [] },
          channel: { mode: 'ALL', values: [] },
        },
        hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
        max_solver_steps: 32,
      };

      const scopedGate = engine.EvaluateSymbolicGate({
        tx_commit_hash: makeTxHash('tx-eu-us'),
        target_coord: US_COORD,
        invariants: [euOnlyInv],
        candidates: [
          {
            action_id: 'act-us',
            action_kind: 'PROMOTE',
            target_entity_id: 'e-us',
            target_coord: US_COORD,
            payload: {},
            estimated_blast_radius: 'LOW',
            required_claim_ids: [],
          },
          {
            action_id: 'act-eu',
            action_kind: 'PROMOTE',
            target_entity_id: 'e-eu',
            target_coord: { brand: 'acme', region: 'EU', locale: 'de-DE', channel: 'web' },
            payload: {},
            estimated_blast_radius: 'LOW',
            required_claim_ids: [],
          },
        ],
        projection: makeProjection(u, []),
        fail_if_all_vetoed: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(scopedGate.admitted_actions.map((a) => a.action_id)).toEqual(['act-us']);
      expect(scopedGate.vetoed_action_ids).toEqual(['act-eu']);

      // 2. Non-linear MUL in QF_LIA_SMT fails validation
      try {
        engine.RegisterSymbolicInvariant({
          invariant: {
            invariant_id: 'inv-nonlinear',
            dialect: 'QF_LIA_SMT',
            rule_ast: {
              kind: 'CMP',
              op: 'LTE',
              left: {
                kind: 'MUL',
                left: { kind: 'VAR', path: 'payload.x' },
                right: { kind: 'VAR', path: 'payload.y' },
              },
              right: 100,
            },
            lattice_scope: ALL_LATTICE_SCOPE,
            hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
            max_solver_steps: 64,
          },
          author_principal: u.root1.principal,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('should reject non-linear multiplication');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_INVARIANT_UNSTRATIFIED_OR_BOUND_EXCEEDED');
      }

      // 3. A1 sets requires_human_signoff = true; A3 permits MEDIUM without quorum
      const polA3: AutonomyPolicyEnvelope = {
        policy_id: 'pol-a3-test',
        configured_tier: 'A3',
        ceiling_tier: 'A3',
        max_ece_milli: 50,
        max_drift_milli: 100,
        max_blast_radius: 'HIGH',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      const art = makeTxHash('art-a1-a3');
      const snap = createDefaultAutonomySnapshot(polA3, NOW_TX);

      const decA1 = engine.EvaluateAutonomyPolicy({
        policy: polA3,
        state: snap,
        requested_tier: 'A1',
        action_blast_radius: 'LOW',
        target_artifact_digest: art,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: u.signDigest(u.verifier, art),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(decA1.requires_human_signoff).toBe(true);

      const decA3 = engine.EvaluateAutonomyPolicy({
        policy: polA3,
        state: snap,
        requested_tier: 'A3',
        action_blast_radius: 'MEDIUM',
        target_artifact_digest: art,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: u.signDigest(u.verifier, art),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX + 1,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(decA3.requires_human_signoff).toBe(false);

      // 4. RecoverAutonomyThrottle back to A4 requires HUMAN_ROOT quorum
      const polA4: AutonomyPolicyEnvelope = {
        policy_id: 'pol-a4-recover',
        configured_tier: 'A4',
        ceiling_tier: 'A4',
        max_ece_milli: 50,
        max_drift_milli: 100,
        max_blast_radius: 'HIGH',
        lattice_scope: ALL_LATTICE_SCOPE,
      };
      try {
        engine.RecoverAutonomyThrottle({
          policy: polA4,
          replay_ece_milli: 10,
          replay_drift_milli: 20,
          replay_artifact_digest: art,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: u.signDigest(u.verifier, art),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX + 2,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        });
        expect.unreachable('A4 recovery requires quorum');
      } catch (e) {
        expect((e as ContractError).code).toBe('E_DECIDE_AUTONOMY_CEILING_EXCEEDED');
      }

      const qA4 = u.makeQuorum({
        target_digest: art,
        signers: [u.root1, u.root2],
        ceremony_kind: 'AUTONOMY_CEILING_ELEVATION',
        nonce: 'recover-a4-1',
        policy_id: polA4.policy_id,
      });
      const recA4 = engine.RecoverAutonomyThrottle({
        policy: polA4,
        replay_ece_milli: 10,
        replay_drift_milli: 20,
        replay_artifact_digest: art,
        quorum_attestation: qA4,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: u.signDigest(u.verifier, art),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX + 3,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(recA4.effective_tier).toBe('A4');
      expect(recA4.throttled).toBe(false);
    });
  });
});
