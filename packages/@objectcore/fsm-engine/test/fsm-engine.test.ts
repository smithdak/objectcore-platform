import { describe, expect, it } from 'vitest';
import {
  ContractError,
  type CustomGuardSpec,
  type GuardAST,
  type LatticeCoord,
  type ProofCarryingGuard,
  type StatechartSpec,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import {
  HARNESS_ID,
  verifyContractImplementations,
} from '@objectcore/graph-contracts/harness';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import { createLatticeResolver } from '@objectcore/lattice-core';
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
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  createFsmEngine,
  GENESIS_HASH,
  type FsmEngineEvent,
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

const ALL_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const DEFAULT_VALID_WINDOW: ValidWindow = {
  valid_from_ns: EVAL_TIME_NS - 1_000_000_000,
  valid_to_ns: EVAL_TIME_NS + 86_400_000_000_000,
};

const ALL_FSM_CAPS = [
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-SPEC-READ',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-FSM-GUARD-REGISTER',
  'OC-CAP-FSM-LIFECYCLE-SUBMIT',
  'OC-CAP-FSM-LIFECYCLE-PROVE',
  'OC-CAP-FSM-LIFECYCLE-VALIDATE',
  'OC-CAP-FSM-LIFECYCLE-ACTIVATE',
  'OC-CAP-FSM-LIFECYCLE-DEPRECATE',
  'OC-CAP-FSM-LIFECYCLE-QUARANTINE',
  'OC-CAP-FSM-LIFECYCLE-REMEDIATE',
  'OC-CAP-FSM-LIFECYCLE-ARCHIVE',
  'OC-CAP-FSM-WATCHDOG-SIGNAL',
  'OC-CAP-FSM-SYSTEM-TIMER',
  'OC-CAP-FSM-PUBLISH-STAGE',
  'OC-CAP-FSM-PUBLISH-VERIFY',
  'OC-CAP-FSM-PUBLISH-CANARY',
  'OC-CAP-FSM-PUBLISH-WATCHDOG',
  'OC-CAP-FSM-PUBLISH-PROMOTE',
  'OC-CAP-FSM-PUBLISH-ROLLBACK',
  'OC-CAP-FSM-PUBLISH-SUSPEND',
  'OC-CAP-FSM-PUBLISH-UNPUBLISH',
  'OC-CAP-FSM-SIGNOFF-SUBMIT',
  'OC-CAP-FSM-SIGNOFF-ATTEST',
  'OC-CAP-FSM-SIGNOFF-REJECT',
  'OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK',
];

const TRUE_AST: GuardAST = { kind: 'CMP', op: 'EQ', left: 1, right: 1 };

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  committedMerkleRoots: ContentDigest[];
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  adminToken: CapabilityToken;
  readOnlyToken: CapabilityToken;
  makeToken: (actions: string[], scope?: LatticeScopeDescriptor) => CapabilityToken;
  makeProof: (params: {
    proof_kind: ProofKind;
    predicate_id: string;
    artifact_digest: ContentDigest;
    issued_at_utc_ms?: number;
    valid_until_utc_ms?: number;
    valid_until_tx?: number;
    useUntrustedVerifier?: boolean;
  }) => ProofReceipt;
  makeQuorum: (params: {
    target_digest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    threshold_m?: number;
    ceremony_kind?: CeremonyKind;
    nonce?: string;
  }) => QuorumAttestation;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const rogueKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root: 'fsm-test-universe', epoch: 1 },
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
    id: 'oc:principal:autonomous-agent:00000000000000000000000000000010',
    key_id: 'agent-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:00000000000000000000000000000020',
    key_id: 'verifier-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { kernel: 'verifier-v1' },
    }),
  };

  const rogueP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:autonomous-agent:rogue',
    key_id: 'rogue-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rogueKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1P, root2P],
    epoch: 1,
  };

  const verifiersByKind: Record<string, PrincipalId[]> = {};
  const allKinds: ProofKind[] = [
    'DESIGN_A11Y',
    'CLAIM_EVIDENCE',
    'EDGE_RENDER',
    'FSM_STATIC',
    'PARITY_CERT',
    'MIGRATION_CODEC',
    'TCB_FORMAL_SPEC',
    'STRUCTURAL_SCHEMA',
    'SIGNOFF_ATTESTATION',
    'AUTONOMY_POLICY',
    'CANARY_TELEMETRY',
    'ROLLBACK_TRIGGER',
    'CIRCUIT_BREAKER',
    'BLAST_RADIUS_DIGEST',
    'COUNTEREXAMPLE_WITNESS',
  ];
  for (const kind of allKinds) {
    verifiersByKind[kind] = [verifierP];
  }

  const registryDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { verifiers: verifierP.id },
  });

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: registryDigest,
    verifiers_by_kind: verifiersByKind,
  };

  const revokedMerkleRoot = computeRevocationMerkleRoot([]);
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX - 2,
    issued_at_utc_ms: NOW_UTC_MS - 1_000,
    max_staleness_ms: 300_000,
    revoked_token_merkle_root: revokedMerkleRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: {
      frontier_epoch: frontierBody.frontier_epoch,
      issued_at_tx: frontierBody.issued_at_tx,
      issued_at_utc_ms: frontierBody.issued_at_utc_ms,
      max_staleness_ms: frontierBody.max_staleness_ms,
      revoked_token_merkle_root: frontierBody.revoked_token_merkle_root as unknown as Record<
        string,
        string
      >,
      revoked_token_digests: [],
      revoked_principal_ids: [],
      revoked_key_ids: [],
    },
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signer_principal: root1P,
    signature: signDigestEd25519(frontierDigest, root1P, root1Kp.privateKeyPem),
  };

  const committedMerkleRoots: ContentDigest[] = [];

  let tokSeq = 0;
  const makeToken = (
    actions: string[],
    latticeScope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE
  ): CapabilityToken => {
    tokSeq += 1;
    const body: Omit<CapabilityToken, 'token_digest' | 'signature'> = {
      token_id: `tok-fsm-${tokSeq}`,
      issuer: root1P,
      subject: agentP,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S03'] },
        node_prefixes: ['/subsystems/s03'],
        max_blast_radius_tier: 'HIGH',
      },
      not_before_tx: 0,
      not_after_tx: 1000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 600_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-fsm-tok-${tokSeq}`,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, root1P, root1Kp.privateKeyPem),
    };
  };

  let proofSeq = 0;
  const makeProof = (params: {
    proof_kind: ProofKind;
    predicate_id: string;
    artifact_digest: ContentDigest;
    issued_at_utc_ms?: number;
    valid_until_utc_ms?: number;
    valid_until_tx?: number;
    useUntrustedVerifier?: boolean;
  }): ProofReceipt => {
    proofSeq += 1;
    const vPrincipal = params.useUntrustedVerifier ? rogueP : verifierP;
    const vKp = params.useUntrustedVerifier ? rogueKp : verifierKp;
    const baseBody = {
      receipt_id: `proof-fsm-${proofSeq}`,
      proof_kind: params.proof_kind,
      artifact_digest: params.artifact_digest,
      predicate_id: params.predicate_id,
      lattice_scope: ALL_LATTICE_SCOPE,
      merkle_leaf_index: 0,
      verifier_principal: vPrincipal,
      proposer_principal_id: agentP.id,
      issued_at_tx: 0,
      valid_until_tx: params.valid_until_tx ?? 1000,
      issued_at_utc_ms: params.issued_at_utc_ms ?? NOW_UTC_MS - 1_000,
      valid_until_utc_ms: params.valid_until_utc_ms ?? NOW_UTC_MS + 600_000,
      counterexample_digest: null,
    };
    const leafDigest = computeProofReceiptDigest(baseBody, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkleRoot = computeMerkleRoot([leafDigest]);
    const inclusion = buildMerkleProof([leafDigest], 0);
    committedMerkleRoots.push(merkleRoot);

    return {
      ...baseBody,
      merkle_root: merkleRoot,
      merkle_inclusion_path: inclusion.steps,
      receipt_digest: leafDigest,
      signature: signDigestEd25519(leafDigest, vPrincipal, vKp.privateKeyPem),
    };
  };

  let qSeq = 0;
  const makeQuorum = (params: {
    target_digest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    threshold_m?: number;
    ceremony_kind?: CeremonyKind;
    nonce?: string;
  }): QuorumAttestation => {
    qSeq += 1;
    const body = {
      attestation_id: `quorum-fsm-${qSeq}`,
      ceremony_kind: params.ceremony_kind ?? ('TCB_MUTATION' as CeremonyKind),
      target_digest: params.target_digest,
      policy_id: 'OC-POL-SIGNOFF-V1',
      threshold_m: params.threshold_m ?? params.signers.length,
      eligible_root_count_n: 2,
      root_set_digest: rootAnchor,
      nonce: params.nonce ?? `q-nonce-${qSeq}`,
      issued_at_tx: 0,
      expires_at_tx: 1000,
      issued_at_utc_ms: NOW_UTC_MS - 1_000,
      expires_at_utc_ms: NOW_UTC_MS + 600_000,
    };
    const challenge = computeQuorumChallengeDigest(body);
    return {
      ...body,
      signatures: params.signers.map((s) => ({
        principal_id: s.principal,
        key_id: s.principal.key_id,
        signed_at_tx: 0,
        signature: signDigestEd25519(challenge, s.principal, s.kp.privateKeyPem),
      })),
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    committedMerkleRoots,
    root1: { principal: root1P, kp: root1Kp },
    root2: { principal: root2P, kp: root2Kp },
    agent: { principal: agentP, kp: agentKp },
    verifier: { principal: verifierP, kp: verifierKp },
    adminToken: makeToken(ALL_FSM_CAPS),
    readOnlyToken: makeToken(['OC-CAP-FSM-SPEC-READ', 'OC-CAP-FSM-INSTANCE-READ']),
    makeToken,
    makeProof,
    makeQuorum,
  };
}

function expectContractErrorCode(fn: () => unknown, expectedCode: string): ContractError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(ContractError);
    expect((err as ContractError).code).toBe(expectedCode);
    return err as ContractError;
  }
  throw new Error(`Expected ContractError(${expectedCode}), but no error was thrown`);
}

function makeGuard(
  guard_id: string,
  required_cap_action: string,
  required_proofs: ProofCarryingGuard['required_proofs'] = [],
  options?: {
    predicate_expr?: GuardAST;
    min_quorum?: number;
    max_proof_age_secs?: number | null;
    custom_guard_id?: string | null;
  }
): ProofCarryingGuard {
  return {
    guard_id,
    predicate_expr: options?.predicate_expr ?? TRUE_AST,
    required_proofs,
    required_cap_action,
    min_quorum: options?.min_quorum ?? 0,
    max_proof_age_secs: options?.max_proof_age_secs ?? null,
    custom_guard_id: options?.custom_guard_id ?? null,
  };
}

function buildLifecycleSpec(): StatechartSpec {
  const events = [
    'SUBMIT_FOR_VALIDATION',
    'VALIDATION_PASSED',
    'VALIDATION_FAILED',
    'ACTIVATE',
    'PROOF_EXPIRED',
    'DRIFT_DETECTED',
    'SLIGHT_DEGRADATION',
    'DRIFT_CLEARED',
    'DEPRECATE',
    'QUARANTINE',
    'ARCHIVE',
    'REMEDIATE_TO_DRAFT',
    'FORCE_ARCHIVE',
    'ABANDON_TO_ARCHIVE',
  ].map((event_type) => ({ event_type, payload_schema_id: 'OC-SCHEMA-EVT-V1', is_internal: false }));

  const guards: ProofCarryingGuard[] = [
    makeGuard('G-LC-T01', 'OC-CAP-FSM-LIFECYCLE-SUBMIT'),
    makeGuard('G-LC-T02', 'OC-CAP-FSM-LIFECYCLE-PROVE', [
      { acceptable_proofs: [{ proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-STRUCTURAL-SCHEMA' }] },
      {
        acceptable_proofs: [
          { proof_kind: 'DESIGN_A11Y', predicate_id: 'OC-PROOF-DESIGN-A11Y' },
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-CLOSURE' },
        ],
      },
    ]),
    makeGuard('G-LC-T03', 'OC-CAP-FSM-LIFECYCLE-VALIDATE', [
      { acceptable_proofs: [{ proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-COUNTEREXAMPLE' }] },
    ]),
    makeGuard('G-LC-T04', 'OC-CAP-FSM-LIFECYCLE-ACTIVATE', [
      {
        acceptable_proofs: [
          { proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-SIGNOFF-APPROVED' },
          { proof_kind: 'AUTONOMY_POLICY', predicate_id: 'OC-PROOF-AUTONOMY-POLICY' },
        ],
      },
    ]),
    makeGuard('G-LC-T05', 'OC-CAP-FSM-SYSTEM-TIMER'),
    makeGuard('G-LC-T06', 'OC-CAP-FSM-WATCHDOG-SIGNAL', [
      { acceptable_proofs: [{ proof_kind: 'AUTONOMY_POLICY', predicate_id: 'OC-PROOF-CALIBRATION-DRIFT' }] },
    ]),
    makeGuard('G-LC-T07', 'OC-CAP-FSM-WATCHDOG-SIGNAL'),
    makeGuard('G-LC-T08', 'OC-CAP-FSM-WATCHDOG-SIGNAL', [
      { acceptable_proofs: [{ proof_kind: 'AUTONOMY_POLICY', predicate_id: 'OC-PROOF-CALIBRATION-RECOVERY' }] },
    ]),
    makeGuard('G-LC-T09', 'OC-CAP-FSM-LIFECYCLE-DEPRECATE'),
    makeGuard('G-LC-T10', 'OC-CAP-FSM-LIFECYCLE-QUARANTINE', [
      {
        acceptable_proofs: [
          { proof_kind: 'TCB_FORMAL_SPEC', predicate_id: 'OC-PROOF-INVARIANT-VIOLATION' },
          { proof_kind: 'CIRCUIT_BREAKER', predicate_id: 'OC-PROOF-CIRCUIT-BREAKER' },
        ],
      },
    ]),
    makeGuard('G-LC-T11', 'OC-CAP-FSM-LIFECYCLE-QUARANTINE', [
      { acceptable_proofs: [{ proof_kind: 'TCB_FORMAL_SPEC', predicate_id: 'OC-PROOF-INVARIANT-VIOLATION' }] },
    ]),
    makeGuard('G-LC-T12', 'OC-CAP-FSM-LIFECYCLE-ARCHIVE', [
      { acceptable_proofs: [{ proof_kind: 'MIGRATION_CODEC', predicate_id: 'OC-PROOF-RETENTION-POLICY' }] },
    ]),
    makeGuard(
      'G-LC-T13',
      'OC-CAP-FSM-LIFECYCLE-REMEDIATE',
      [{ acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-REMEDIATION' }] }],
      { min_quorum: 1 }
    ),
    makeGuard(
      'G-LC-T14',
      'OC-CAP-FSM-LIFECYCLE-ARCHIVE',
      [{ acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-QUORUM-ATTESTATION' }] }],
      { min_quorum: 1 }
    ),
    makeGuard('G-LC-T15', 'OC-CAP-FSM-LIFECYCLE-ARCHIVE'),
  ];

  return {
    machine_id: 'OC-FSM-LIFECYCLE',
    semver: '1.0.0',
    initial_state: 'Draft',
    max_rtc_microsteps: 16,
    states: [
      { state_id: 'Draft', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Validating', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Proven', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Active', kind: 'ORTHOGONAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Active.ServingReady', kind: 'ATOMIC', parent_id: 'Active', region_id: 'R1_Serving', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Active.ServingDegraded', kind: 'ATOMIC', parent_id: 'Active', region_id: 'R1_Serving', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Active.TelemetryNominal', kind: 'ATOMIC', parent_id: 'Active', region_id: 'R2_Watchdog', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Active.DriftAlert', kind: 'ATOMIC', parent_id: 'Active', region_id: 'R2_Watchdog', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Deprecated', kind: 'SAFE_REST', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Quarantined', kind: 'SAFE_REST', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Archived', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
    ],
    events,
    guards,
    transitions: [
      { transition_id: 'LC-T01', from_state: 'Draft', event_type: 'SUBMIT_FOR_VALIDATION', guard_id: 'G-LC-T01', priority: 10, to_state: 'Validating', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T02', from_state: 'Validating', event_type: 'VALIDATION_PASSED', guard_id: 'G-LC-T02', priority: 10, to_state: 'Proven', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T03', from_state: 'Validating', event_type: 'VALIDATION_FAILED', guard_id: 'G-LC-T03', priority: 10, to_state: 'Draft', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T04', from_state: 'Proven', event_type: 'ACTIVATE', guard_id: 'G-LC-T04', priority: 10, to_state: 'Active', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T05', from_state: 'Proven', event_type: 'PROOF_EXPIRED', guard_id: 'G-LC-T05', priority: 20, to_state: 'Draft', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T05a', from_state: 'Active.ServingReady', event_type: 'PROOF_EXPIRED', guard_id: 'G-LC-T05', priority: 20, to_state: 'Draft', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T05b', from_state: 'Active.ServingDegraded', event_type: 'PROOF_EXPIRED', guard_id: 'G-LC-T05', priority: 20, to_state: 'Draft', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T06', from_state: 'Active.TelemetryNominal', event_type: 'DRIFT_DETECTED', guard_id: 'G-LC-T06', priority: 10, to_state: 'Active.DriftAlert', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T07', from_state: 'Active.ServingReady', event_type: 'SLIGHT_DEGRADATION', guard_id: 'G-LC-T07', priority: 10, to_state: 'Active.ServingDegraded', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T08', from_state: 'Active.DriftAlert', event_type: 'DRIFT_CLEARED', guard_id: 'G-LC-T08', priority: 10, to_state: 'Active.TelemetryNominal', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T09', from_state: 'Active', event_type: 'DEPRECATE', guard_id: 'G-LC-T09', priority: 10, to_state: 'Deprecated', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T10', from_state: 'Active', event_type: 'QUARANTINE', guard_id: 'G-LC-T10', priority: 100, to_state: 'Quarantined', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T11', from_state: 'Proven', event_type: 'QUARANTINE', guard_id: 'G-LC-T11', priority: 100, to_state: 'Quarantined', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T12', from_state: 'Deprecated', event_type: 'ARCHIVE', guard_id: 'G-LC-T12', priority: 10, to_state: 'Archived', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T13', from_state: 'Quarantined', event_type: 'REMEDIATE_TO_DRAFT', guard_id: 'G-LC-T13', priority: 10, to_state: 'Draft', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T14', from_state: 'Quarantined', event_type: 'FORCE_ARCHIVE', guard_id: 'G-LC-T14', priority: 10, to_state: 'Archived', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'LC-T15', from_state: 'Draft', event_type: 'ABANDON_TO_ARCHIVE', guard_id: 'G-LC-T15', priority: 5, to_state: 'Archived', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
    ],
  };
}

function buildSignOffSpec(): StatechartSpec {
  const events = [
    'DOSSIER_READY',
    'DOSSIER_INVALID',
    'TTL_EXPIRED',
    'CAST_APPROVAL',
    'CAST_REJECTION',
    'CIRCUIT_BREAK',
  ].map((event_type) => ({ event_type, payload_schema_id: 'OC-SCHEMA-EVT-V1', is_internal: false }));

  const guards: ProofCarryingGuard[] = [
    makeGuard('G-SO-T01', 'OC-CAP-FSM-SIGNOFF-SUBMIT', [
      { acceptable_proofs: [{ proof_kind: 'BLAST_RADIUS_DIGEST', predicate_id: 'OC-PROOF-BLAST-RADIUS' }] },
      { acceptable_proofs: [{ proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-PROOF-BUNDLE' }] },
    ]),
    makeGuard('G-SO-T02', 'OC-CAP-FSM-SIGNOFF-REJECT', [
      { acceptable_proofs: [{ proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-DOSSIER-ERROR' }] },
    ]),
    makeGuard('G-SO-T03', 'OC-CAP-FSM-SYSTEM-TIMER'),
    makeGuard(
      'G-SO-T04',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }] }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'CMP',
          op: 'LT',
          left: { kind: 'SNAPSHOT_ATTR', attr: 'valid_distinct_approvals', add: 1 },
          right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
        },
      }
    ),
    makeGuard(
      'G-SO-T05',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }] }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'CMP',
          op: 'GTE',
          left: { kind: 'QUORUM_COUNT' },
          right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
        },
      }
    ),
    makeGuard(
      'G-SO-T06',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }] }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'AND',
          operands: [
            { kind: 'SNAPSHOT_ATTR', attr: 'signer_not_yet_recorded' },
            {
              kind: 'CMP',
              op: 'LT',
              left: { kind: 'SNAPSHOT_ATTR', attr: 'valid_distinct_approvals', add: 1 },
              right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
            },
          ],
        },
      }
    ),
    makeGuard(
      'G-SO-T07',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }] }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'AND',
          operands: [
            { kind: 'SNAPSHOT_ATTR', attr: 'signer_not_yet_recorded' },
            {
              kind: 'CMP',
              op: 'GTE',
              left: { kind: 'QUORUM_COUNT' },
              right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
            },
          ],
        },
      }
    ),
    makeGuard('G-SO-T08', 'OC-CAP-FSM-SIGNOFF-REJECT', [
      { acceptable_proofs: [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-REJECTION' }] },
    ]),
    makeGuard('G-SO-T12', 'OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK', [
      { acceptable_proofs: [{ proof_kind: 'CIRCUIT_BREAKER', predicate_id: 'OC-PROOF-CIRCUIT-BREAKER' }] },
    ]),
  ];

  return {
    machine_id: 'OC-FSM-SIGNOFF',
    semver: '1.0.0',
    initial_state: 'PendingDossier',
    max_rtc_microsteps: 16,
    states: [
      { state_id: 'PendingDossier', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'UnderHumanReview', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'QuorumPartial', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Approved', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Rejected', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Expired', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CircuitBroken', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
    ],
    events,
    guards,
    transitions: [
      { transition_id: 'SO-T01', from_state: 'PendingDossier', event_type: 'DOSSIER_READY', guard_id: 'G-SO-T01', priority: 10, to_state: 'UnderHumanReview', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T02', from_state: 'PendingDossier', event_type: 'DOSSIER_INVALID', guard_id: 'G-SO-T02', priority: 10, to_state: 'Rejected', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T03', from_state: 'PendingDossier', event_type: 'TTL_EXPIRED', guard_id: 'G-SO-T03', priority: 20, to_state: 'Expired', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T04', from_state: 'UnderHumanReview', event_type: 'CAST_APPROVAL', guard_id: 'G-SO-T04', priority: 10, to_state: 'QuorumPartial', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T05', from_state: 'UnderHumanReview', event_type: 'CAST_APPROVAL', guard_id: 'G-SO-T05', priority: 20, to_state: 'Approved', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T06', from_state: 'QuorumPartial', event_type: 'CAST_APPROVAL', guard_id: 'G-SO-T06', priority: 10, to_state: 'QuorumPartial', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: 64 },
      { transition_id: 'SO-T07', from_state: 'QuorumPartial', event_type: 'CAST_APPROVAL', guard_id: 'G-SO-T07', priority: 20, to_state: 'Approved', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T08', from_state: 'UnderHumanReview', event_type: 'CAST_REJECTION', guard_id: 'G-SO-T08', priority: 30, to_state: 'Rejected', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T09', from_state: 'QuorumPartial', event_type: 'CAST_REJECTION', guard_id: 'G-SO-T08', priority: 30, to_state: 'Rejected', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T10', from_state: 'UnderHumanReview', event_type: 'TTL_EXPIRED', guard_id: 'G-SO-T03', priority: 50, to_state: 'Expired', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T11', from_state: 'QuorumPartial', event_type: 'TTL_EXPIRED', guard_id: 'G-SO-T03', priority: 50, to_state: 'Expired', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T12', from_state: 'PendingDossier', event_type: 'CIRCUIT_BREAK', guard_id: 'G-SO-T12', priority: 100, to_state: 'CircuitBroken', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T13', from_state: 'UnderHumanReview', event_type: 'CIRCUIT_BREAK', guard_id: 'G-SO-T12', priority: 100, to_state: 'CircuitBroken', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'SO-T14', from_state: 'QuorumPartial', event_type: 'CIRCUIT_BREAK', guard_id: 'G-SO-T12', priority: 100, to_state: 'CircuitBroken', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
    ],
  };
}

function buildPublishingSpec(): StatechartSpec {
  const events = [
    'STAGE_SHADOW',
    'RUN_EDGE_PROOFS',
    'ABORT_STAGE',
    'EDGE_PROOFS_VERIFIED',
    'EDGE_PROOFS_FAILED',
    'STEP_CANARY_25',
    'STEP_CANARY_50',
    'CANARY_PROBE_DEGRADED',
    'PROMOTE_LIVE',
    'ROLLBACK',
    'SUSPEND',
    'UNPUBLISH',
    'RESTAGE',
    'RESET_UNPUBLISHED',
    'REVERT_TO_ROLLBACK',
    'RESUME_TO_STAGE',
  ].map((event_type) => ({ event_type, payload_schema_id: 'OC-SCHEMA-EVT-V1', is_internal: false }));

  const guards: ProofCarryingGuard[] = [
    makeGuard('G-PB-STAGE', 'OC-CAP-FSM-PUBLISH-STAGE'),
    makeGuard('G-PB-STEP25', 'OC-CAP-FSM-PUBLISH-CANARY', [], {
      predicate_expr: { kind: 'IN_STATE', state_id: 'CanaryRollout.ProbesHealthy' },
    }),
    makeGuard('G-PB-STEP50', 'OC-CAP-FSM-PUBLISH-CANARY', [], {
      predicate_expr: { kind: 'IN_STATE', state_id: 'CanaryRollout.ProbesHealthy' },
    }),
    makeGuard('G-PB-DEGRADE', 'OC-CAP-FSM-PUBLISH-WATCHDOG'),
    makeGuard('G-PB-PROMOTE', 'OC-CAP-FSM-PUBLISH-PROMOTE', [], {
      predicate_expr: {
        kind: 'AND',
        operands: [
          { kind: 'IN_STATE', state_id: 'CanaryRollout.Cohort50Pct' },
          { kind: 'IN_STATE', state_id: 'CanaryRollout.ProbesHealthy' },
        ],
      },
    }),
    makeGuard('G-PB-ROLLBACK', 'OC-CAP-FSM-PUBLISH-ROLLBACK'),
    makeGuard('G-PB-SUSPEND', 'OC-CAP-FSM-PUBLISH-SUSPEND'),
    makeGuard('G-PB-UNPUBLISH', 'OC-CAP-FSM-PUBLISH-UNPUBLISH'),
  ];

  return {
    machine_id: 'OC-FSM-PUBLISHING',
    semver: '1.0.0',
    initial_state: 'Unpublished',
    max_rtc_microsteps: 16,
    states: [
      { state_id: 'Unpublished', kind: 'SAFE_REST', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'StagingShadow', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'ProofVerifying', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CanaryRollout', kind: 'ORTHOGONAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CanaryRollout.Cohort5Pct', kind: 'ATOMIC', parent_id: 'CanaryRollout', region_id: 'R1_Traffic', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CanaryRollout.Cohort25Pct', kind: 'ATOMIC', parent_id: 'CanaryRollout', region_id: 'R1_Traffic', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CanaryRollout.Cohort50Pct', kind: 'ATOMIC', parent_id: 'CanaryRollout', region_id: 'R1_Traffic', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CanaryRollout.ProbesHealthy', kind: 'ATOMIC', parent_id: 'CanaryRollout', region_id: 'R2_EdgeHealth', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'CanaryRollout.ProbesDegraded', kind: 'ATOMIC', parent_id: 'CanaryRollout', region_id: 'R2_EdgeHealth', initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'PublishedLive', kind: 'SAFE_REST', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'RolledBack', kind: 'SAFE_REST', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      { state_id: 'Suspended', kind: 'SAFE_REST', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
    ],
    events,
    guards,
    transitions: [
      { transition_id: 'PB-T01', from_state: 'Unpublished', event_type: 'STAGE_SHADOW', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'StagingShadow', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T02', from_state: 'StagingShadow', event_type: 'RUN_EDGE_PROOFS', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'ProofVerifying', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T03', from_state: 'StagingShadow', event_type: 'ABORT_STAGE', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'Unpublished', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T04', from_state: 'ProofVerifying', event_type: 'EDGE_PROOFS_VERIFIED', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'CanaryRollout', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T05', from_state: 'ProofVerifying', event_type: 'EDGE_PROOFS_FAILED', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'StagingShadow', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T06', from_state: 'CanaryRollout.Cohort5Pct', event_type: 'STEP_CANARY_25', guard_id: 'G-PB-STEP25', priority: 10, to_state: 'CanaryRollout.Cohort25Pct', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T07', from_state: 'CanaryRollout.Cohort25Pct', event_type: 'STEP_CANARY_50', guard_id: 'G-PB-STEP50', priority: 10, to_state: 'CanaryRollout.Cohort50Pct', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T08', from_state: 'CanaryRollout.ProbesHealthy', event_type: 'CANARY_PROBE_DEGRADED', guard_id: 'G-PB-DEGRADE', priority: 50, to_state: 'CanaryRollout.ProbesDegraded', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T09', from_state: 'CanaryRollout', event_type: 'PROMOTE_LIVE', guard_id: 'G-PB-PROMOTE', priority: 10, to_state: 'PublishedLive', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T10', from_state: 'CanaryRollout', event_type: 'ROLLBACK', guard_id: 'G-PB-ROLLBACK', priority: 100, to_state: 'RolledBack', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T11', from_state: 'PublishedLive', event_type: 'ROLLBACK', guard_id: 'G-PB-ROLLBACK', priority: 100, to_state: 'RolledBack', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T12', from_state: 'PublishedLive', event_type: 'SUSPEND', guard_id: 'G-PB-SUSPEND', priority: 100, to_state: 'Suspended', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T13', from_state: 'CanaryRollout', event_type: 'SUSPEND', guard_id: 'G-PB-SUSPEND', priority: 100, to_state: 'Suspended', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T14', from_state: 'PublishedLive', event_type: 'UNPUBLISH', guard_id: 'G-PB-UNPUBLISH', priority: 10, to_state: 'Unpublished', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T15', from_state: 'RolledBack', event_type: 'RESTAGE', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'StagingShadow', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T16', from_state: 'RolledBack', event_type: 'RESET_UNPUBLISHED', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'Unpublished', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T17', from_state: 'Suspended', event_type: 'REVERT_TO_ROLLBACK', guard_id: 'G-PB-ROLLBACK', priority: 10, to_state: 'RolledBack', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      { transition_id: 'PB-T18', from_state: 'Suspended', event_type: 'RESUME_TO_STAGE', guard_id: 'G-PB-STAGE', priority: 10, to_state: 'StagingShadow', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
    ],
  };
}

describe('@objectcore/fsm-engine (S03: OC-CTR-FSM-001 & OC-CTR-FSM-002)', () => {
  it('verifies and registers canonical LifecycleFSM, PublishingFSM, and SignOffFSM statecharts', () => {
    const u = makeTestUniverse();
    const emitted: FsmEngineEvent[] = [];
    const engine = createFsmEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      committedMerkleRoots: u.committedMerkleRoots,
      trustedVerifiers: u.trustedVerifiers,
      onEvent: (evt) => emitted.push(evt),
    });

    for (const spec of [buildLifecycleSpec(), buildPublishingSpec(), buildSignOffSpec()]) {
      const report = engine.VerifyStatechartModel(spec);
      expect(report.passed).toBe(true);
      expect(report.violations).toEqual([]);
      expect(report.reachable_states_count).toBe(spec.states.length);

      const receipt = engine.RegisterStateMachine({
        spec,
        max_states_checked: 65_536,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect(receipt.machine_id).toBe(spec.machine_id);
      expect(receipt.spec_digest).toEqual(report.spec_digest);

      const bundle = engine.GetStateMachineSpec({
        machine_id: spec.machine_id,
        spec_digest: receipt.spec_digest,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.readOnlyToken,
      });
      expect(bundle.spec.machine_id).toBe(spec.machine_id);
      expect(bundle.receipt.spec_digest).toEqual(receipt.spec_digest);
    }

    const registeredEvents = emitted.filter((e) => e.event_id === 'OC-EVT-FSM-SPEC-REGISTERED');
    expect(registeredEvents).toHaveLength(3);
  });

  it('rejects static deadlocks, unreachable states, Tarjan SCC livelocks, nondeterminism, and structural defects', () => {
    const u = makeTestUniverse();
    const emitted: FsmEngineEvent[] = [];
    const engine = createFsmEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      onEvent: (evt) => emitted.push(evt),
    });

    // 1. Deadlock: non-terminal ATOMIC state with zero outgoing transitions
    const deadlockSpec: StatechartSpec = {
      machine_id: 'OC-FSM-DEADLOCK',
      semver: '1.0.0',
      initial_state: 'Start',
      max_rtc_microsteps: 16,
      states: [
        { state_id: 'Start', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Stuck', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Done', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [
        { event_type: 'GO_STUCK', payload_schema_id: 'S', is_internal: false },
        { event_type: 'FINISH', payload_schema_id: 'S', is_internal: false },
      ],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T1', from_state: 'Start', event_type: 'GO_STUCK', guard_id: 'G1', priority: 10, to_state: 'Stuck', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T2', from_state: 'Start', event_type: 'FINISH', guard_id: 'G1', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    const dlReport = engine.VerifyStatechartModel(deadlockSpec);
    expect(dlReport.passed).toBe(false);
    expect(dlReport.violations.some((v) => v.error_code === 'E_FSM_DEADLOCK_DETECTED')).toBe(true);
    expectContractErrorCode(
      () =>
        engine.RegisterStateMachine({
          spec: deadlockSpec,
          max_states_checked: 1024,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_DEADLOCK_DETECTED'
    );

    // 2. Tarjan SCC Livelock: internal cycle without max_retry_bound
    const livelockSpec: StatechartSpec = {
      machine_id: 'OC-FSM-LIVELOCK',
      semver: '1.0.0',
      initial_state: 'A',
      max_rtc_microsteps: 16,
      states: [
        { state_id: 'A', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'B', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Done', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [
        { event_type: 'PING', payload_schema_id: 'S', is_internal: true },
        { event_type: 'PONG', payload_schema_id: 'S', is_internal: true },
        { event_type: 'EXIT', payload_schema_id: 'S', is_internal: false },
      ],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T1', from_state: 'A', event_type: 'PING', guard_id: 'G1', priority: 10, to_state: 'B', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T2', from_state: 'B', event_type: 'PONG', guard_id: 'G1', priority: 10, to_state: 'A', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T3', from_state: 'A', event_type: 'EXIT', guard_id: 'G1', priority: 5, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    const llReport = engine.VerifyStatechartModel(livelockSpec);
    expect(llReport.passed).toBe(false);
    expect(llReport.violations.some((v) => v.error_code === 'E_FSM_LIVELOCK_DETECTED')).toBe(true);
    expectContractErrorCode(
      () =>
        engine.RegisterStateMachine({
          spec: livelockSpec,
          max_states_checked: 1024,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_LIVELOCK_DETECTED'
    );

    // Adding max_retry_bound breaks the livelock cycle statically
    const boundedSpec: StatechartSpec = {
      ...livelockSpec,
      machine_id: 'OC-FSM-BOUNDED-CYCLE',
      transitions: [
        livelockSpec.transitions[0],
        { ...livelockSpec.transitions[1], max_retry_bound: 3 },
        livelockSpec.transitions[2],
      ],
    };
    expect(engine.VerifyStatechartModel(boundedSpec).passed).toBe(true);

    // 3. Unreachable state
    const unreachableSpec: StatechartSpec = {
      machine_id: 'OC-FSM-UNREACHABLE',
      semver: '1.0.0',
      initial_state: 'Start',
      max_rtc_microsteps: 16,
      states: [
        { state_id: 'Start', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Island', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Done', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'DONE', payload_schema_id: 'S', is_internal: false }],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T1', from_state: 'Start', event_type: 'DONE', guard_id: 'G1', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T2', from_state: 'Island', event_type: 'DONE', guard_id: 'G1', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    expect(engine.VerifyStatechartModel(unreachableSpec).violations[0].error_code).toBe(
      'E_FSM_UNREACHABLE_STATE'
    );

    // 4. Nondeterministic equal-priority transitions
    const nondetSpec: StatechartSpec = {
      machine_id: 'OC-FSM-NONDET',
      semver: '1.0.0',
      initial_state: 'Start',
      max_rtc_microsteps: 16,
      states: [
        { state_id: 'Start', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'DoneA', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'DoneB', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'GO', payload_schema_id: 'S', is_internal: false }],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T1', from_state: 'Start', event_type: 'GO', guard_id: 'G1', priority: 10, to_state: 'DoneA', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T2', from_state: 'Start', event_type: 'GO', guard_id: 'G1', priority: 10, to_state: 'DoneB', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    expect(
      engine.VerifyStatechartModel(nondetSpec).violations.some(
        (v) => v.error_code === 'E_FSM_NONDETERMINISTIC_TRANSITION'
      )
    ).toBe(true);

    // 5. Terminal outgoing transition rejected (INV-FSM-010)
    const terminalExitSpec: StatechartSpec = {
      machine_id: 'OC-FSM-TERMINAL-EXIT',
      semver: '1.0.0',
      initial_state: 'End',
      max_rtc_microsteps: 16,
      states: [
        { state_id: 'End', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'ESCAPE', payload_schema_id: 'S', is_internal: false }],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T1', from_state: 'End', event_type: 'ESCAPE', guard_id: 'G1', priority: 10, to_state: 'End', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    expect(
      engine.VerifyStatechartModel(terminalExitSpec).violations[0].error_code
    ).toBe('E_FSM_INVALID_SPEC_STRUCTURE');

    // 6. State explosion bound
    expectContractErrorCode(
      () =>
        engine.RegisterStateMachine({
          spec: buildLifecycleSpec(),
          max_states_checked: 3,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_MODEL_STATE_EXPLOSION'
    );

    expect(emitted.some((e) => e.event_id === 'OC-EVT-FSM-MODEL-CHECK-FAILED')).toBe(true);
  });

  it('enforces ProofCarryingGuard (S01 capability, ProofReceipt, QuorumAttestation) & hash-chained TransitionReceipt ledger', () => {
    const u = makeTestUniverse();
    const emitted: FsmEngineEvent[] = [];
    const engine = createFsmEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      committedMerkleRoots: u.committedMerkleRoots,
      trustedVerifiers: u.trustedVerifiers,
      onEvent: (evt) => emitted.push(evt),
    });

    const specReceipt = engine.RegisterStateMachine({
      spec: buildLifecycleSpec(),
      max_states_checked: 65_536,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const subjectDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { entity_id: 'claim-1001', version: 1 },
    });

    const inst = engine.InstantiateMachine({
      instance_id: 'inst-lc-001',
      machine_id: 'OC-FSM-LIFECYCLE',
      spec_digest: specReceipt.spec_digest,
      subject_entity_id: 'claim-1001',
      subject_digest: subjectDigest,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    expect(inst.active_config).toEqual(['Draft']);
    expect(inst.current_seq_num).toBe(0);
    expect(inst.head_receipt_hash).toEqual(GENESIS_HASH);

    // Step 0: Draft -> Validating (LC-T01)
    const r0 = engine.RequestTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 0,
      event_type: 'SUBMIT_FOR_VALIDATION',
      event_payload: { submitter: 'agent-1' },
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r0.seq_num).toBe(0);
    expect(r0.prev_receipt_hash).toEqual(GENESIS_HASH);
    expect(r0.from_config).toEqual(['Draft']);
    expect(r0.to_config).toEqual(['Validating']);

    // Simulate missing proofs -> does not mutate state
    const simMissing = engine.SimulateTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 1,
      event_type: 'VALIDATION_PASSED',
      event_payload: {},
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(simMissing.would_succeed).toBe(false);
    expect(simMissing.rejection_code).toBe('E_FSM_GUARD_PROOF_MISSING');
    expect(simMissing.missing_proof_kinds).toContain('STRUCTURAL_SCHEMA');

    // RequestTransition with missing proof throws E_FSM_GUARD_PROOF_MISSING & emits rejection event
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-lc-001',
          expected_seq_num: 1,
          event_type: 'VALIDATION_PASSED',
          event_payload: {},
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_GUARD_PROOF_MISSING'
    );
    expect(emitted.some((e) => e.event_id === 'OC-EVT-FSM-TRANSITION-REJECTED')).toBe(true);

    // Untrusted verifier proof throws E_FSM_GUARD_PROOF_INVALID
    const schemaProof = u.makeProof({
      proof_kind: 'STRUCTURAL_SCHEMA',
      predicate_id: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifact_digest: subjectDigest,
    });
    const badClosureProof = u.makeProof({
      proof_kind: 'CLAIM_EVIDENCE',
      predicate_id: 'OC-PROOF-CLAIM-CLOSURE',
      artifact_digest: subjectDigest,
      useUntrustedVerifier: true,
    });
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-lc-001',
          expected_seq_num: 1,
          event_type: 'VALIDATION_PASSED',
          event_payload: {},
          proof_receipts: [schemaProof, badClosureProof],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_GUARD_PROOF_INVALID'
    );

    // Optimistic concurrency mismatch
    const validClosureProof = u.makeProof({
      proof_kind: 'CLAIM_EVIDENCE',
      predicate_id: 'OC-PROOF-CLAIM-CLOSURE',
      artifact_digest: subjectDigest,
    });
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-lc-001',
          expected_seq_num: 0,
          event_type: 'VALIDATION_PASSED',
          event_payload: {},
          proof_receipts: [schemaProof, validClosureProof],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_CONCURRENT_MODIFICATION'
    );

    // Unauthorized guard action capability
    const onlyExecCap = u.makeToken(['OC-CAP-FSM-TRANSITION-EXECUTE']);
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-lc-001',
          expected_seq_num: 1,
          event_type: 'VALIDATION_PASSED',
          event_payload: {},
          proof_receipts: [schemaProof, validClosureProof],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: onlyExecCap,
        }),
      'E_FSM_UNAUTHORIZED_CAPABILITY'
    );

    // Step 1: Validating -> Proven (LC-T02)
    const r1 = engine.RequestTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 1,
      event_type: 'VALIDATION_PASSED',
      event_payload: {},
      proof_receipts: [schemaProof, validClosureProof],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r1.seq_num).toBe(1);
    expect(r1.prev_receipt_hash).toEqual(r0.receipt_hash);
    expect(r1.to_config).toEqual(['Proven']);

    // Step 2: Proven -> Active (orthogonal: ServingReady || TelemetryNominal)
    const activateProof = u.makeProof({
      proof_kind: 'SIGNOFF_ATTESTATION',
      predicate_id: 'OC-PROOF-SIGNOFF-APPROVED',
      artifact_digest: subjectDigest,
    });
    const r2 = engine.RequestTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 2,
      event_type: 'ACTIVATE',
      event_payload: {},
      proof_receipts: [activateProof],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r2.to_config).toEqual(['Active', 'Active.ServingReady', 'Active.TelemetryNominal']);

    // Step 3: Orthogonal sub-transition in R1_Serving (ServingReady -> ServingDegraded)
    const r3 = engine.RequestTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 3,
      event_type: 'SLIGHT_DEGRADATION',
      event_payload: {},
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r3.to_config).toEqual(['Active', 'Active.ServingDegraded', 'Active.TelemetryNominal']);

    // Step 4: Quarantine (Active -> Quarantined) exits both orthogonal regions
    const cbProof = u.makeProof({
      proof_kind: 'CIRCUIT_BREAKER',
      predicate_id: 'OC-PROOF-CIRCUIT-BREAKER',
      artifact_digest: subjectDigest,
    });
    const r4 = engine.RequestTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 4,
      event_type: 'QUARANTINE',
      event_payload: {},
      proof_receipts: [cbProof],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r4.to_config).toEqual(['Quarantined']);

    // Step 5: Quarantined -> Archived requires min_quorum: 1 + SIGNOFF_ATTESTATION
    const archiveProof = u.makeProof({
      proof_kind: 'SIGNOFF_ATTESTATION',
      predicate_id: 'OC-PROOF-QUORUM-ATTESTATION',
      artifact_digest: subjectDigest,
    });
    // Missing quorum rejected
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-lc-001',
          expected_seq_num: 5,
          event_type: 'FORCE_ARCHIVE',
          event_payload: {},
          proof_receipts: [archiveProof],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_QUORUM_INSUFFICIENT'
    );

    const qAtt = u.makeQuorum({
      target_digest: subjectDigest,
      signers: [u.root1],
    });
    const r5 = engine.RequestTransition({
      instance_id: 'inst-lc-001',
      expected_seq_num: 5,
      event_type: 'FORCE_ARCHIVE',
      event_payload: {},
      proof_receipts: [archiveProof],
      quorum_attestations: [qAtt],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r5.to_config).toEqual(['Archived']);

    // Terminal state lock (INV-FSM-010)
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-lc-001',
          expected_seq_num: 6,
          event_type: 'SUBMIT_FOR_VALIDATION',
          event_payload: {},
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_TERMINAL_STATE_LOCKED'
    );

    // Historical GetInstanceState & VerifyTransitionChain
    const hist0 = engine.GetInstanceState({
      instance_id: 'inst-lc-001',
      tx_time: 0,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(hist0.active_config).toEqual(['Draft']);
    expect(hist0.current_seq_num).toBe(0);

    const hist3 = engine.GetInstanceState({
      instance_id: 'inst-lc-001',
      tx_time: 3,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(hist3.active_config).toEqual(['Active', 'Active.ServingReady', 'Active.TelemetryNominal']);

    const chain = engine.VerifyTransitionChain({
      instance_id: 'inst-lc-001',
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(chain.valid).toBe(true);
    expect(chain.verified_length).toBe(6);
    expect(chain.head_receipt_hash).toEqual(r5.receipt_hash);

    // S02 hypergraph contains TransitionRecord nodes and FSMTransitionBinding edges
    const s02Query = engine.getHypergraphStore().QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: ALL_COORD,
      pattern: {
        node_kinds: ['TransitionRecord'],
        edge_kinds: ['FSMTransitionBinding'],
        include_inherited_lattice: false,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: createFsmEngine() ? u.makeToken(['OC-CAP-GRAPH-READ']) : u.readOnlyToken,
    });
    expect(s02Query.nodes).toHaveLength(6);
    expect(s02Query.edges).toHaveLength(6);
  });

  it('supports priority-ordered SignOffFSM M-of-N incremental quorum and pure RegisterCustomGuard', () => {
    const u = makeTestUniverse();
    const engine = createFsmEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      committedMerkleRoots: u.committedMerkleRoots,
      trustedVerifiers: u.trustedVerifiers,
    });

    const signoffSpec = buildSignOffSpec();
    const receipt = engine.RegisterStateMachine({
      spec: signoffSpec,
      max_states_checked: 65_536,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const dossierDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proposal',
      profile: 'OC-CANON-JSON-v1',
      value: { dossier: 'upgrade-v2', risk: 'HIGH' },
    });

    engine.InstantiateMachine({
      instance_id: 'inst-so-001',
      machine_id: 'OC-FSM-SIGNOFF',
      spec_digest: receipt.spec_digest,
      subject_entity_id: 'dossier-upgrade-v2',
      subject_digest: dossierDigest,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      required_quorum_m: 2,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const blastProof = u.makeProof({
      proof_kind: 'BLAST_RADIUS_DIGEST',
      predicate_id: 'OC-PROOF-BLAST-RADIUS',
      artifact_digest: dossierDigest,
    });
    const bundleProof = u.makeProof({
      proof_kind: 'STRUCTURAL_SCHEMA',
      predicate_id: 'OC-PROOF-PROOF-BUNDLE',
      artifact_digest: dossierDigest,
    });

    // PendingDossier -> UnderHumanReview
    engine.RequestTransition({
      instance_id: 'inst-so-001',
      expected_seq_num: 0,
      event_type: 'DOSSIER_READY',
      event_payload: {},
      proof_receipts: [blastProof, bundleProof],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const approvalProof = u.makeProof({
      proof_kind: 'SIGNOFF_ATTESTATION',
      predicate_id: 'OC-PROOF-HUMAN-APPROVAL',
      artifact_digest: dossierDigest,
    });

    // First signer (root1): priority 20 (SO-T05, count >= 2) fails GuardAST, falls through to priority 10 (SO-T04 -> QuorumPartial)
    const q1 = u.makeQuorum({
      target_digest: dossierDigest,
      signers: [u.root1],
      nonce: 'so-nonce-1',
    });
    // SimulateTransition must NOT consume nonce 'so-nonce-1'
    const simPartial = engine.SimulateTransition({
      instance_id: 'inst-so-001',
      expected_seq_num: 1,
      event_type: 'CAST_APPROVAL',
      event_payload: {},
      proof_receipts: [approvalProof],
      quorum_attestations: [q1],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(simPartial.would_succeed).toBe(true);
    expect(simPartial.predicted_to_config).toEqual(['QuorumPartial']);

    const r1 = engine.RequestTransition({
      instance_id: 'inst-so-001',
      expected_seq_num: 1,
      event_type: 'CAST_APPROVAL',
      event_payload: {},
      proof_receipts: [approvalProof],
      quorum_attestations: [q1],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r1.to_config).toEqual(['QuorumPartial']);

    // Duplicate signer root1 with fresh nonce rejected by signer_not_yet_recorded GuardAST
    const q1Dup = u.makeQuorum({
      target_digest: dossierDigest,
      signers: [u.root1],
      nonce: 'so-nonce-dup',
    });
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-so-001',
          expected_seq_num: 2,
          event_type: 'CAST_APPROVAL',
          event_payload: {},
          proof_receipts: [approvalProof],
          quorum_attestations: [q1Dup],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_GUARD_PREDICATE_FALSE'
    );

    // Second distinct signer (root2): completes 2-of-2 quorum via SO-T07 (priority 20) -> Approved
    const q2 = u.makeQuorum({
      target_digest: dossierDigest,
      signers: [u.root2],
      nonce: 'so-nonce-2',
    });
    const r2 = engine.RequestTransition({
      instance_id: 'inst-so-001',
      expected_seq_num: 2,
      event_type: 'CAST_APPROVAL',
      event_payload: {},
      proof_receipts: [approvalProof],
      quorum_attestations: [q2],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r2.to_config).toEqual(['Approved']);

    const latest = engine.GetInstanceState({
      instance_id: 'inst-so-001',
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(latest.collected_signers).toHaveLength(2);

    // Custom guard purity enforcement (INV-FSM-008)
    const impureSpec: CustomGuardSpec = {
      custom_guard_id: 'CG-IMPURE',
      semver: '1.0.0',
      guard_ast: { kind: 'RNG' } as unknown as GuardAST,
      declared_read_attributes: [],
      max_eval_steps: 10,
      author_principal: u.agent.principal,
      cap_token: u.adminToken,
    };
    expectContractErrorCode(() => engine.RegisterCustomGuard(impureSpec), 'E_FSM_IMPURE_CUSTOM_GUARD');

    const overBoundSpec: CustomGuardSpec = {
      custom_guard_id: 'CG-OVERBOUND',
      semver: '1.0.0',
      guard_ast: TRUE_AST,
      declared_read_attributes: [],
      max_eval_steps: 5000,
      author_principal: u.agent.principal,
      cap_token: u.adminToken,
    };
    expectContractErrorCode(
      () => engine.RegisterCustomGuard(overBoundSpec),
      'E_FSM_IMPURE_CUSTOM_GUARD'
    );

    const pureCustomSpec: CustomGuardSpec = {
      custom_guard_id: 'CG-RISK-BELOW-THRESHOLD',
      semver: '1.0.0',
      guard_ast: {
        kind: 'CMP',
        op: 'LTE',
        left: { kind: 'SNAPSHOT_ATTR', attr: 'event_payload.risk_score' },
        right: 50,
      },
      declared_read_attributes: ['event_payload.risk_score'],
      max_eval_steps: 16,
      author_principal: u.agent.principal,
      cap_token: u.adminToken,
    };
    const cgReceipt = engine.RegisterCustomGuard(pureCustomSpec);
    expect(cgReceipt.custom_guard_id).toBe('CG-RISK-BELOW-THRESHOLD');

    // Verify custom guard is evaluated during transition
    const customSpec: StatechartSpec = {
      machine_id: 'OC-FSM-CUSTOM-GUARD-TEST',
      semver: '1.0.0',
      initial_state: 'Open',
      max_rtc_microsteps: 8,
      states: [
        { state_id: 'Open', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Closed', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'CLOSE', payload_schema_id: 'S', is_internal: false }],
      guards: [
        makeGuard('G-CUSTOM', 'OC-CAP-FSM-LIFECYCLE-ARCHIVE', [], {
          custom_guard_id: 'CG-RISK-BELOW-THRESHOLD',
        }),
      ],
      transitions: [
        { transition_id: 'T-CLOSE', from_state: 'Open', event_type: 'CLOSE', guard_id: 'G-CUSTOM', priority: 10, to_state: 'Closed', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    const customSpecReceipt = engine.RegisterStateMachine({
      spec: customSpec,
      max_states_checked: 100,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    engine.InstantiateMachine({
      instance_id: 'inst-cg-1',
      machine_id: 'OC-FSM-CUSTOM-GUARD-TEST',
      spec_digest: customSpecReceipt.spec_digest,
      subject_entity_id: 'item-1',
      subject_digest: dossierDigest,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Rejected when risk_score > 50
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-cg-1',
          expected_seq_num: 0,
          event_type: 'CLOSE',
          event_payload: { risk_score: 80 },
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_GUARD_PREDICATE_FALSE'
    );

    // Accepted when risk_score <= 50
    const cgTx = engine.RequestTransition({
      instance_id: 'inst-cg-1',
      expected_seq_num: 0,
      event_type: 'CLOSE',
      event_payload: { risk_score: 25 },
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(cgTx.to_config).toEqual(['Closed']);
  });

  it('detects tampered TransitionReceipt ledger via VerifyTransitionChain (E_FSM_LEDGER_CHAIN_BROKEN)', () => {
    const u = makeTestUniverse();
    const hypergraphStore = createHypergraphStore();
    const engine = createFsmEngine({
      hypergraphStore,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    const spec: StatechartSpec = {
      machine_id: 'OC-FSM-CHAIN-TEST',
      semver: '1.0.0',
      initial_state: 'S0',
      max_rtc_microsteps: 8,
      states: [
        { state_id: 'S0', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'S1', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'STEP', payload_schema_id: 'S', is_internal: false }],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T1', from_state: 'S0', event_type: 'STEP', guard_id: 'G1', priority: 10, to_state: 'S1', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };

    const receipt = engine.RegisterStateMachine({
      spec,
      max_states_checked: 100,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const subj = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { id: 'chain-subj' },
    });

    engine.InstantiateMachine({
      instance_id: 'inst-chain-1',
      machine_id: 'OC-FSM-CHAIN-TEST',
      spec_digest: receipt.spec_digest,
      subject_entity_id: 'chain-subj',
      subject_digest: subj,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    engine.RequestTransition({
      instance_id: 'inst-chain-1',
      expected_seq_num: 0,
      event_type: 'STEP',
      event_payload: {},
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Supersede/corrupt the S02 TransitionRecord node in hypergraphStore to simulate ledger tampering
    const queryRes = hypergraphStore.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: ALL_COORD,
      pattern: {
        node_kinds: ['TransitionRecord'],
        entity_ids: ['fsm-tx:inst-chain-1:0'],
        include_inherited_lattice: false,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.makeToken(['OC-CAP-GRAPH-READ']),
    });
    expect(queryRes.nodes).toHaveLength(1);
    hypergraphStore.SupersedeAssertion({
      branch_id: 'trunk',
      target_assertion_id: queryRes.nodes[0].assertion_id,
      replacement_node: {
        node_id: queryRes.nodes[0].node_id,
        node_kind: 'TransitionRecord',
        payload: {
          ...queryRes.nodes[0].payload,
          seq_num: 999,
        },
        supersedes_assertion: queryRes.nodes[0].assertion_id,
      },
      replacement_edge: null,
      reason_code: 'SIMULATE_TAMPER',
      request_nonce: 'tamper-nonce-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.makeToken(['OC-CAP-GRAPH-WRITE']),
    });

    expectContractErrorCode(
      () =>
        engine.VerifyTransitionChain({
          instance_id: 'inst-chain-1',
          tx_time: 'LATEST',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.readOnlyToken,
        }),
      'E_FSM_LEDGER_CHAIN_BROKEN'
    );
  });

  it('passes OC-HARNESS-GRAPH-CONTRACTS verifyContractImplementations combining hypergraph-core, lattice-core, and fsm-engine', () => {
    const hypergraphStore = createHypergraphStore();
    const latticeResolver = createLatticeResolver();
    const fsmEngine = createFsmEngine({
      hypergraphStore,
    });

    const result = verifyContractImplementations({
      'OC-CTR-GRAPH-001': hypergraphStore as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-GRAPH-002': latticeResolver as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-GRAPH-003': hypergraphStore as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-FSM-001': fsmEngine as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-FSM-002': fsmEngine as unknown as Record<string, (...args: unknown[]) => unknown>,
    });

    expect(result.harnessId).toBe(HARNESS_ID);
    expect(result.passed).toBe(true);
    expect(result.checkedContracts).toBe(5);
    expect(result.checkedOperations).toBe(20);
    expect(result.failures).toEqual([]);
  });

  it('enforces orthogonal conflict detection, concurrent orthogonal transitions, PublishingFSM IN_STATE gates, and max_proof_age_secs', () => {
    const u = makeTestUniverse();
    const engine = createFsmEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      committedMerkleRoots: u.committedMerkleRoots,
      trustedVerifiers: u.trustedVerifiers,
    });

    // 1. Static E_FSM_ORTHOGONAL_CONFLICT: two regions both exiting orthogonal parent on same event
    const conflictSpec: StatechartSpec = {
      machine_id: 'OC-FSM-ORTHO-CONFLICT',
      semver: '1.0.0',
      initial_state: 'Ortho',
      max_rtc_microsteps: 8,
      states: [
        { state_id: 'Ortho', kind: 'ORTHOGONAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Ortho.R1A', kind: 'ATOMIC', parent_id: 'Ortho', region_id: 'R1', initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Ortho.R2A', kind: 'ATOMIC', parent_id: 'Ortho', region_id: 'R2', initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Done', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'EXIT_BOTH', payload_schema_id: 'S', is_internal: false }],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-ARCHIVE')],
      transitions: [
        { transition_id: 'T1', from_state: 'Ortho.R1A', event_type: 'EXIT_BOTH', guard_id: 'G1', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T2', from_state: 'Ortho.R2A', event_type: 'EXIT_BOTH', guard_id: 'G1', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    const conflictReport = engine.VerifyStatechartModel(conflictSpec);
    expect(conflictReport.passed).toBe(false);
    expect(
      conflictReport.violations.some((v) => v.error_code === 'E_FSM_ORTHOGONAL_CONFLICT')
    ).toBe(true);

    // 2. Concurrent orthogonal transitions with disjoint exit_sets fire simultaneously
    const concurrentSpec: StatechartSpec = {
      machine_id: 'OC-FSM-CONCURRENT-ORTHO',
      semver: '1.0.0',
      initial_state: 'Ortho',
      max_rtc_microsteps: 8,
      states: [
        { state_id: 'Ortho', kind: 'ORTHOGONAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Ortho.R1A', kind: 'ATOMIC', parent_id: 'Ortho', region_id: 'R1', initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Ortho.R1B', kind: 'ATOMIC', parent_id: 'Ortho', region_id: 'R1', initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Ortho.R2A', kind: 'ATOMIC', parent_id: 'Ortho', region_id: 'R2', initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Ortho.R2B', kind: 'ATOMIC', parent_id: 'Ortho', region_id: 'R2', initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Done', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [
        { event_type: 'TICK', payload_schema_id: 'S', is_internal: false },
        { event_type: 'FINISH', payload_schema_id: 'S', is_internal: false },
      ],
      guards: [makeGuard('G1', 'OC-CAP-FSM-LIFECYCLE-SUBMIT')],
      transitions: [
        { transition_id: 'T-R1', from_state: 'Ortho.R1A', event_type: 'TICK', guard_id: 'G1', priority: 10, to_state: 'Ortho.R1B', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T-R2', from_state: 'Ortho.R2A', event_type: 'TICK', guard_id: 'G1', priority: 10, to_state: 'Ortho.R2B', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
        { transition_id: 'T-DONE', from_state: 'Ortho', event_type: 'FINISH', guard_id: 'G1', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    const concRec = engine.RegisterStateMachine({
      spec: concurrentSpec,
      max_states_checked: 100,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    const subj = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { ortho: true },
    });
    engine.InstantiateMachine({
      instance_id: 'inst-ortho-1',
      machine_id: 'OC-FSM-CONCURRENT-ORTHO',
      spec_digest: concRec.spec_digest,
      subject_entity_id: 'ortho-1',
      subject_digest: subj,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    const tickTx = engine.RequestTransition({
      instance_id: 'inst-ortho-1',
      expected_seq_num: 0,
      event_type: 'TICK',
      event_payload: {},
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(tickTx.to_config).toEqual(['Ortho', 'Ortho.R1B', 'Ortho.R2B']);

    // 3. PublishingFSM IN_STATE health gate blocks canary step-up when ProbesDegraded
    const pubRec = engine.RegisterStateMachine({
      spec: buildPublishingSpec(),
      max_states_checked: 65_536,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    engine.InstantiateMachine({
      instance_id: 'inst-pub-1',
      machine_id: 'OC-FSM-PUBLISHING',
      spec_digest: pubRec.spec_digest,
      subject_entity_id: 'pub-bundle-1',
      subject_digest: subj,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    let seq = 0;
    for (const evt of ['STAGE_SHADOW', 'RUN_EDGE_PROOFS', 'EDGE_PROOFS_VERIFIED', 'CANARY_PROBE_DEGRADED']) {
      engine.RequestTransition({
        instance_id: 'inst-pub-1',
        expected_seq_num: seq++,
        event_type: evt,
        event_payload: {},
        proof_receipts: [],
        quorum_attestations: [],
        revocation_frontier: u.frontier,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
    }
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-pub-1',
          expected_seq_num: seq,
          event_type: 'STEP_CANARY_25',
          event_payload: {},
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_GUARD_PREDICATE_FALSE'
    );

    // 4. max_proof_age_secs rejects stale proof receipt
    const agedSpec: StatechartSpec = {
      machine_id: 'OC-FSM-PROOF-AGE',
      semver: '1.0.0',
      initial_state: 'Init',
      max_rtc_microsteps: 8,
      states: [
        { state_id: 'Init', kind: 'ATOMIC', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
        { state_id: 'Done', kind: 'TERMINAL', parent_id: null, region_id: null, initial_child_id: null, entry_actions: [], exit_actions: [] },
      ],
      events: [{ event_type: 'GO', payload_schema_id: 'S', is_internal: false }],
      guards: [
        makeGuard(
          'G-FRESH',
          'OC-CAP-FSM-LIFECYCLE-PROVE',
          [{ acceptable_proofs: [{ proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-FRESH' }] }],
          { max_proof_age_secs: 5 }
        ),
      ],
      transitions: [
        { transition_id: 'T1', from_state: 'Init', event_type: 'GO', guard_id: 'G-FRESH', priority: 10, to_state: 'Done', kind: 'EXTERNAL', transition_actions: [], max_retry_bound: null },
      ],
    };
    const agedRec = engine.RegisterStateMachine({
      spec: agedSpec,
      max_states_checked: 100,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    engine.InstantiateMachine({
      instance_id: 'inst-age-1',
      machine_id: 'OC-FSM-PROOF-AGE',
      spec_digest: agedRec.spec_digest,
      subject_entity_id: 'age-1',
      subject_digest: subj,
      lattice_coord: ALL_COORD,
      valid_window: DEFAULT_VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    const staleProof = u.makeProof({
      proof_kind: 'STRUCTURAL_SCHEMA',
      predicate_id: 'OC-PROOF-FRESH',
      artifact_digest: subj,
      issued_at_utc_ms: NOW_UTC_MS - 30_000, // 30s old > 5s max_proof_age_secs
    });
    expectContractErrorCode(
      () =>
        engine.RequestTransition({
          instance_id: 'inst-age-1',
          expected_seq_num: 0,
          event_type: 'GO',
          event_payload: {},
          proof_receipts: [staleProof],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_FSM_GUARD_PROOF_INVALID'
    );
  });
});
