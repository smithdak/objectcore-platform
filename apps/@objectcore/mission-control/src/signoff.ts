import { CEREMONY_ALLOWED_ROLES } from '@objectcore/company-primitives';
import {
  ContractError,
  HumanDecision_VARIANTS,
  PrincipalRole_VARIANTS,
  type ApprovalDossier,
  type AssembleApprovalDossierRequest,
  type ContractExecutionContext,
  type DossierExpirySweepResult,
  type DossierStatusView,
  type GetDossierStatusRequest,
  type PrincipalRole,
  type QuorumDecisionOutcome,
  type SubmitQuorumDecisionRequest,
  type SweepExpiredDossiersRequest,
} from '@objectcore/company-contracts';
import { VerifyQuorumAttestation } from '@objectcore/capability-tokens';
import {
  assertValidContentDigest,
  computeMerkleRoot,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  FSMInstanceState,
  MergeResult,
  TransitionReceipt,
} from '@objectcore/graph-contracts';
import { ConflictMergeError, type HypergraphStore } from '@objectcore/hypergraph-core';
import {
  buildExactLatticeScope,
  buildSignedProofReceipt,
  computeProofBundleDigest,
  sortProofReceiptsCanonical,
  type ProofVerifier,
} from '@objectcore/proof-verifier';
import {
  CeremonyKind_VARIANTS,
  type CapabilityToken,
  type CeremonyKind,
  type ContentDigest,
  type ProofReceipt,
  type QuorumAttestation,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  MAX_QUORUM_SIGNERS,
} from '@objectcore/tcb-kernel';
import {
  authorizeCtrlCapability,
  createInternalBridgeToken,
  resolveControlTrustAnchors,
  resolveEvalTimestamps,
  resolveVerifierSigningIdentity,
} from './auth.js';
import {
  buildSignOffStatechartSpec,
  compareUtf16,
  computeApprovalDossierDigest,
  computeBlastRadiusDiffDigest,
  computeQuorumDecisionDigest,
  deepClone,
  scopeToLatticeCoord,
  toCanonicalAst,
} from './canonical.js';
import {
  GLOBAL_LATTICE_SCOPE,
  throwCtrlError,
  type MissionControlAppOptions,
  type MissionControlEvent,
} from './types.js';

const PRINCIPAL_ROLES = new Set<string>(PrincipalRole_VARIANTS);
const CEREMONY_KINDS = new Set<string>(CeremonyKind_VARIANTS);
const HUMAN_DECISIONS = new Set<string>(HumanDecision_VARIANTS);

export interface SignOffDeps {
  hypergraphStore: HypergraphStore;
  fsmEngine: FsmEngine;
  proofVerifier: ProofVerifier;
  options?: MissionControlAppOptions;
  dossiersById: Map<string, ApprovalDossier>;
  dossierRequestDigests: Map<string, ContentDigest>;
  mintedMerkleRoots: ContentDigest[];
  consumedQuorumNonces: ContentDigest[];
  emitEvent: (event: MissionControlEvent) => void;
  getSignOffSpecDigest: () => ContentDigest;
}

const ALL_FSM_BRIDGE_ACTIONS = [
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-SPEC-READ',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-FSM-SIGNOFF-SUBMIT',
  'OC-CAP-FSM-SIGNOFF-ATTEST',
  'OC-CAP-FSM-SIGNOFF-REJECT',
  'OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK',
  'OC-CAP-FSM-SYSTEM-TIMER',
];

export function resolveS03BridgeToken(
  callerToken: CapabilityToken,
  options?: MissionControlAppOptions
): CapabilityToken {
  if (options?.s03CapToken) {
    return options.s03CapToken;
  }
  return createInternalBridgeToken('tok-s09-s03-bridge', ALL_FSM_BRIDGE_ACTIONS);
}

/** Ensures OC-FSM-SIGNOFF is registered in S03 FsmEngine and returns its spec_digest. */
export function ensureSignOffSpecRegistered(
  fsmEngine: FsmEngine,
  options?: MissionControlAppOptions
): ContentDigest {
  const bridgeToken =
    options?.s03CapToken ??
    createInternalBridgeToken('tok-s09-s03-spec', ALL_FSM_BRIDGE_ACTIONS);
  try {
    const existing = fsmEngine.GetStateMachineSpec({
      machine_id: 'OC-FSM-SIGNOFF',
      spec_digest: null,
      eval_time_ns: 0,
      cap_token: bridgeToken,
    });
    return deepClone(existing.receipt.spec_digest);
  } catch {
    const spec = buildSignOffStatechartSpec();
    const receipt = fsmEngine.RegisterStateMachine({
      spec,
      max_states_checked: 65_536,
      eval_time_ns: 0,
      cap_token: bridgeToken,
    });
    return deepClone(receipt.spec_digest);
  }
}

function isRoleEligibleForDossierCeremony(
  ceremonyKind: CeremonyKind,
  dossierRole: PrincipalRole,
  signerRole: PrincipalRole
): boolean {
  if (signerRole !== dossierRole) {
    return false;
  }
  if (ceremonyKind === 'EMERGENCY_CIRCUIT_BREAK_RESET') {
    return signerRole === 'EMERGENCY_BREAKER';
  }
  if (ceremonyKind === 'ROOT_KEY_ROTATION') {
    return signerRole === 'TCB_CUSTODIAN';
  }
  const baseAllowed = CEREMONY_ALLOWED_ROLES[ceremonyKind];
  if (baseAllowed.includes(signerRole)) {
    return true;
  }
  // Spec 11 §2: CONSTITUTIONAL_SIGNER is also eligible for S09 OC-FSM-SIGNOFF ApprovalDossiers
  return signerRole === 'CONSTITUTIONAL_SIGNER';
}

function isTerminalSignOffState(state: FSMInstanceState): boolean {
  return state.active_config.some(
    (s) => s === 'Approved' || s === 'Rejected' || s === 'Expired' || s === 'CircuitBroken'
  );
}

/** Implements OC-CTR-CTRL-002 AssembleApprovalDossier (SO-T01 & fail-closed SO-T02). */
export function assembleApprovalDossierImpl(
  input: AssembleApprovalDossierRequest,
  deps: SignOffDeps,
  ctx?: ContractExecutionContext
): ApprovalDossier {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing AssembleApprovalDossierRequest');
  }

  const reqLatticeScope =
    input.approval_request?.lattice_scope ?? GLOBAL_LATTICE_SCOPE;

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-DOSSIER-CREATE',
    requiredLatticeScope: reqLatticeScope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options: deps.options,
  });

  if (typeof input.dossier_id !== 'string' || input.dossier_id.trim().length === 0) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'dossier_id must be a non-empty string');
  }

  const reqDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      dossier_id: input.dossier_id,
      request_id: input.approval_request?.request_id ?? null,
      diff_id: input.blast_radius_diff?.diff_id ?? null,
      bundle_id: input.proof_bundle?.bundle_id ?? null,
      ceremony_kind: input.ceremony_kind,
      required_quorum_m: input.required_quorum_m,
      ttl_ns: input.ttl_ns,
    }),
  });

  const existingDossier = deps.dossiersById.get(input.dossier_id);
  if (existingDossier) {
    const existingReqDigest = deps.dossierRequestDigests.get(input.dossier_id);
    if (existingReqDigest && contentDigestEquals(existingReqDigest, reqDigest)) {
      return deepClone(existingDossier);
    }
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `ApprovalDossier "${input.dossier_id}" already exists with conflicting payload`
    );
  }

  // Structural pre-checks BEFORE OC-FSM-SIGNOFF initialization (fail closed immediately)
  if (!input.approval_request || typeof input.approval_request !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing approval_request');
  }
  if (
    typeof input.approval_request.request_id !== 'string' ||
    input.approval_request.request_id.trim().length === 0 ||
    typeof input.approval_request.proposer_principal_id !== 'string' ||
    input.approval_request.proposer_principal_id.trim().length === 0 ||
    typeof input.approval_request.subject_entity_id !== 'string' ||
    input.approval_request.subject_entity_id.trim().length === 0
  ) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Malformed approval_request identity fields');
  }
  try {
    assertValidContentDigest(input.approval_request.subject_digest, 'E_TCB_DIGEST_MISMATCH');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `Invalid approval_request.subject_digest: ${msg}`);
  }

  if (typeof input.principal_role !== 'string' || !PRINCIPAL_ROLES.has(input.principal_role)) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `Invalid principal_role "${String(input.principal_role)}"`);
  }
  if (typeof input.ceremony_kind !== 'string' || !CEREMONY_KINDS.has(input.ceremony_kind)) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `Invalid ceremony_kind "${String(input.ceremony_kind)}"`);
  }

  if (
    typeof input.eval_time_ns !== 'number' ||
    !Number.isFinite(input.eval_time_ns) ||
    typeof input.ttl_ns !== 'number' ||
    !Number.isFinite(input.ttl_ns) ||
    input.ttl_ns <= 0
  ) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `Invalid ttl_ns (${String(input.ttl_ns)}) or eval_time_ns; expires_at_ns must exceed issued_at_ns`
    );
  }
  const issued_at_ns = input.eval_time_ns;
  const expires_at_ns = issued_at_ns + input.ttl_ns;
  if (!Number.isFinite(expires_at_ns) || expires_at_ns <= issued_at_ns) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'expires_at_ns must strictly exceed issued_at_ns');
  }

  if (
    !Number.isSafeInteger(input.required_quorum_m) ||
    !Number.isSafeInteger(input.eligible_root_count_n) ||
    input.required_quorum_m < 1 ||
    input.required_quorum_m > input.eligible_root_count_n ||
    input.required_quorum_m > MAX_QUORUM_SIGNERS
  ) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `Invalid quorum bounds (${input.required_quorum_m}-of-${input.eligible_root_count_n})`
    );
  }

  if (!input.blast_radius_diff || typeof input.blast_radius_diff !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing blast_radius_diff');
  }
  if (!input.proof_bundle || typeof input.proof_bundle !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing proof_bundle');
  }

  if (
    Array.isArray(input.blast_radius_diff.conflicts) &&
    input.blast_radius_diff.conflicts.length > 0
  ) {
    throwCtrlError(
      'E_CTRL_MERGE_BLOCKED',
      `BlastRadiusGraphDiff contains ${input.blast_radius_diff.conflicts.length} unresolved S02 conflict(s)`
    );
  }

  if (input.required_quorum_m < input.blast_radius_diff.required_quorum_m) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `required_quorum_m (${input.required_quorum_m}) is below blast_radius_diff.required_quorum_m (${input.blast_radius_diff.required_quorum_m})`
    );
  }

  // Instantiate OC-FSM-SIGNOFF instance before running deep cryptographic verification
  // so any proof/bundle verification failure persists SO-T02 (DOSSIER_INVALID -> Rejected)
  const s03Token = resolveS03BridgeToken(input.cap_token, deps.options);
  const fsmInstanceId = `signoff-${input.dossier_id}`;
  const specDigest = deps.getSignOffSpecDigest();
  const instanceCoord = scopeToLatticeCoord(input.approval_request.lattice_scope);

  deps.fsmEngine.InstantiateMachine(
    {
      instance_id: fsmInstanceId,
      machine_id: 'OC-FSM-SIGNOFF',
      spec_digest: specDigest,
      subject_entity_id: input.approval_request.subject_entity_id,
      subject_digest: deepClone(input.approval_request.subject_digest),
      lattice_coord: instanceCoord,
      valid_window: {
        valid_from_ns: issued_at_ns,
        valid_to_ns: expires_at_ns,
      },
      required_quorum_m: input.required_quorum_m,
      eval_time_ns: input.eval_time_ns,
      cap_token: s03Token,
    },
    ctx
  );

  const anchors = resolveControlTrustAnchors(
    deps.options,
    input.root_key_set,
    input.revocation_frontier,
    input.trusted_verifiers
  );
  const rootKeySet = anchors.rootKeySet ?? input.root_key_set;
  const revocationFrontier = anchors.revocationFrontier ?? input.revocation_frontier;
  const trustedVerifiers = anchors.trustedVerifiers ?? input.trusted_verifiers;
  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    ctx,
    revocationFrontier,
  });

  const verifierIdentity = resolveVerifierSigningIdentity(
    deps.options,
    rootKeySet.root_set_digest
  );
  const ttlTx = deps.options?.proofTtlTx ?? 1000;
  const ttlMs = deps.options?.proofTtlMs ?? 3_600_000;

  try {
    // 1. Verify BlastRadiusGraphDiff canonical digest + BLAST_RADIUS_DIGEST ProofReceipt
    const {
      diff_digest: _diffDigest,
      blast_radius_proof: blastProof,
      ...diffBody
    } = input.blast_radius_diff;
    const expectedDiffDigest = computeBlastRadiusDiffDigest(diffBody);
    if (!contentDigestEquals(expectedDiffDigest, input.blast_radius_diff.diff_digest)) {
      throw new Error('BlastRadiusGraphDiff diff_digest mismatch');
    }
    if (!blastProof || blastProof.predicate_id !== 'OC-PROOF-BLAST-RADIUS') {
      throw new Error('BlastRadiusGraphDiff proof predicate_id must be OC-PROOF-BLAST-RADIUS');
    }
    if (blastProof.verifier_principal?.id === input.approval_request.proposer_principal_id) {
      throw new Error('BlastRadiusGraphDiff verifier_principal cannot equal proposer_principal_id');
    }

    const blastCommittedRoots = anchors.committedMerkleRoots ?? [
      ...deps.mintedMerkleRoots,
      blastProof.merkle_root,
    ];
    VerifyProofReceipt(
      {
        receipt: blastProof,
        expected_artifact_digest: input.blast_radius_diff.diff_digest,
        expected_proof_kind: 'BLAST_RADIUS_DIGEST',
        expected_lattice_scope: input.approval_request.lattice_scope,
        committed_merkle_roots: blastCommittedRoots,
        trusted_verifiers: trustedVerifiers,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_tx: input.eval_tx,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );

    // 2. Verify ProofBundle binding to ApprovalRequest + S04::VerifyProofBundle
    const bundleMatchesSubject = contentDigestEquals(
      input.proof_bundle.target_artifact_digest,
      input.approval_request.subject_digest
    );
    const bundleMatchesDigest = contentDigestEquals(
      input.proof_bundle.bundle_digest,
      input.approval_request.proof_bundle_digest
    );
    if (!bundleMatchesSubject && !bundleMatchesDigest) {
      throw new Error(
        'ProofBundle is not bound to approval_request.subject_digest or approval_request.proof_bundle_digest'
      );
    }

    const hasS04Token =
      deps.options?.s04CapToken !== undefined ||
      input.cap_token.actions.includes('OC-CAP-PROOF-READ');

    if (hasS04Token) {
      const s04Token = deps.options?.s04CapToken ?? input.cap_token;
      const bundleCheck = deps.proofVerifier.VerifyProofBundle(
        {
          bundle: input.proof_bundle,
          expected_artifact_digest: input.proof_bundle.target_artifact_digest,
          expected_lattice_scope: input.approval_request.lattice_scope,
          required_proof_kinds: [],
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: input.eval_tx,
          now_utc_ms: nowUtcMs,
          cap_token: s04Token,
        },
        ctx
      );
      if (!bundleCheck.valid) {
        throw new Error('S04::VerifyProofBundle returned valid == false');
      }
    } else {
      const bundle = input.proof_bundle;
      const bundleCoordScope = buildExactLatticeScope(bundle.target_coord);
      if (
        !isLatticeScopeRefinedBy(input.approval_request.lattice_scope, bundleCoordScope) &&
        !isLatticeScopeRefinedBy(bundleCoordScope, input.approval_request.lattice_scope)
      ) {
        throw new Error('ProofBundle.target_coord is incompatible with approval_request.lattice_scope');
      }
      const expectedBundleDigest = computeProofBundleDigest(bundle, bundle.bundle_digest.alg);
      if (!contentDigestEquals(expectedBundleDigest, bundle.bundle_digest)) {
        throw new Error('ProofBundle.bundle_digest does not match canonical bundle body');
      }
      const sortedBundleReceipts = sortProofReceiptsCanonical(bundle.receipts);
      const expectedMerkleRoot = computeMerkleRoot(
        sortedBundleReceipts.map((r) => r.receipt_digest),
        bundle.merkle_root.alg
      );
      if (!contentDigestEquals(expectedMerkleRoot, bundle.merkle_root)) {
        throw new Error('ProofBundle.merkle_root does not match recomputed Merkle root');
      }
      if (
        !bundle.bundle_passed ||
        bundle.counterexamples.length > 0 ||
        sortedBundleReceipts.some((r) => r.proof_kind === 'COUNTEREXAMPLE_WITNESS') ||
        bundle.parity_witnesses.some((pw) => !pw.semantic_equivalence_passed)
      ) {
        throw new Error('ProofBundle contains failure counterexamples or bundle_passed == false');
      }
      for (const receipt of sortedBundleReceipts) {
        const roots = anchors.committedMerkleRoots ?? [bundle.merkle_root, receipt.merkle_root];
        VerifyProofReceipt(
          {
            receipt,
            expected_artifact_digest: bundle.target_artifact_digest,
            expected_proof_kind: receipt.proof_kind,
            expected_lattice_scope: input.approval_request.lattice_scope,
            committed_merkle_roots: roots,
            trusted_verifiers: trustedVerifiers,
            root_key_set: rootKeySet,
            revocation_frontier: revocationFrontier,
            now_tx: input.eval_tx,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
      }
    }

    // 3. Verify all attached ProofReceipts on ApprovalRequest
    for (let i = 0; i < input.approval_request.attached_proof_receipts.length; i++) {
      const receipt = input.approval_request.attached_proof_receipts[i];
      if (receipt.verifier_principal?.id === input.approval_request.proposer_principal_id) {
        throw new Error(
          `Attached ProofReceipt[${i}] verifier_principal matches proposer_principal_id`
        );
      }
      const expectedArt = contentDigestEquals(
        receipt.artifact_digest,
        input.approval_request.proof_bundle_digest
      )
        ? input.approval_request.proof_bundle_digest
        : input.approval_request.subject_digest;
      const roots = anchors.committedMerkleRoots ?? [
        ...deps.mintedMerkleRoots,
        receipt.merkle_root,
      ];
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: expectedArt,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: input.approval_request.lattice_scope,
          committed_merkle_roots: roots,
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: input.eval_tx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    }

    // 4. Mint S09 subject-bound receipts for SignOffFSM SO-T01 (DOSSIER_READY)
    const blast_radius_receipt = buildSignedProofReceipt({
      proof_kind: 'BLAST_RADIUS_DIGEST',
      artifact_digest: input.approval_request.subject_digest,
      predicate_id: 'OC-PROOF-BLAST-RADIUS',
      lattice_scope: input.approval_request.lattice_scope,
      verifier_principal: verifierIdentity.principal,
      proposer_principal_id: input.approval_request.proposer_principal_id,
      issued_at_tx: 0,
      valid_until_tx: input.eval_tx + ttlTx,
      issued_at_utc_ms: nowUtcMs,
      valid_until_utc_ms: nowUtcMs + ttlMs,
      counterexample_digest: null,
      options: verifierIdentity.privateKeyHex
        ? { verifierPrivateKey: verifierIdentity.privateKeyHex }
        : undefined,
    });

    const bundle_receipt = buildSignedProofReceipt({
      proof_kind: 'STRUCTURAL_SCHEMA',
      artifact_digest: input.approval_request.subject_digest,
      predicate_id: 'OC-PROOF-PROOF-BUNDLE',
      lattice_scope: input.approval_request.lattice_scope,
      verifier_principal: verifierIdentity.principal,
      proposer_principal_id: input.approval_request.proposer_principal_id,
      issued_at_tx: 0,
      valid_until_tx: input.eval_tx + ttlTx,
      issued_at_utc_ms: nowUtcMs,
      valid_until_utc_ms: nowUtcMs + ttlMs,
      counterexample_digest: null,
      options: verifierIdentity.privateKeyHex
        ? { verifierPrivateKey: verifierIdentity.privateKeyHex }
        : undefined,
    });

    deps.mintedMerkleRoots.push(
      deepClone(blast_radius_receipt.merkle_root),
      deepClone(bundle_receipt.merkle_root)
    );

    const fsmCtx: ContractExecutionContext = {
      ...ctx,
      txTime: String(input.eval_tx),
      utcNowMs: nowUtcMs,
    };

    // 5. Fire SignOffFSM SO-T01 (DOSSIER_READY -> UnderHumanReview)
    deps.fsmEngine.RequestTransition(
      {
        instance_id: fsmInstanceId,
        expected_seq_num: 0,
        event_type: 'DOSSIER_READY',
        event_payload: {
          dossier_id: input.dossier_id,
          expires_at_ns,
        },
        proof_receipts: [blast_radius_receipt, bundle_receipt],
        quorum_attestations: [],
        revocation_frontier: revocationFrontier,
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      fsmCtx
    );

    const supporting_proof_receipts: ProofReceipt[] = [
      ...deepClone(input.approval_request.attached_proof_receipts),
      ...deepClone(input.proof_bundle.receipts),
    ];

    const dossierBody: Omit<ApprovalDossier, 'dossier_digest'> = {
      dossier_id: input.dossier_id,
      approval_request: deepClone(input.approval_request),
      principal_role: input.principal_role,
      fsm_instance_id: fsmInstanceId,
      subject_entity_id: input.approval_request.subject_entity_id,
      subject_digest: deepClone(input.approval_request.subject_digest),
      lattice_scope: deepClone(input.approval_request.lattice_scope),
      blast_radius_diff: deepClone(input.blast_radius_diff),
      blast_radius_receipt,
      proof_bundle: deepClone(input.proof_bundle),
      bundle_receipt,
      supporting_proof_receipts,
      ceremony_kind: input.ceremony_kind,
      required_quorum_m: input.required_quorum_m,
      eligible_root_count_n: input.eligible_root_count_n,
      collected_signer_ids: [],
      issued_at_ns,
      expires_at_ns,
    };

    const dossier: ApprovalDossier = {
      ...dossierBody,
      dossier_digest: computeApprovalDossierDigest(dossierBody),
    };

    deps.dossiersById.set(input.dossier_id, deepClone(dossier));
    deps.dossierRequestDigests.set(input.dossier_id, reqDigest);

    deps.emitEvent({
      event_id: 'OC-EVT-CTRL-DOSSIER-ASSEMBLED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(dossier),
    });

    return deepClone(dossier);
  } catch (err) {
    const reason = err instanceof Error ? err.message : String(err);
    const counterexampleDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        dossier_id: input.dossier_id,
        error: reason,
        eval_time_ns: input.eval_time_ns,
      }),
    });

    const counterexampleReceipt = buildSignedProofReceipt({
      proof_kind: 'COUNTEREXAMPLE_WITNESS',
      artifact_digest: input.approval_request.subject_digest,
      predicate_id: 'OC-PROOF-DOSSIER-ERROR',
      lattice_scope: input.approval_request.lattice_scope,
      verifier_principal: verifierIdentity.principal,
      proposer_principal_id: input.approval_request.proposer_principal_id,
      issued_at_tx: 0,
      valid_until_tx: input.eval_tx + ttlTx,
      issued_at_utc_ms: nowUtcMs,
      valid_until_utc_ms: nowUtcMs + ttlMs,
      counterexample_digest: counterexampleDigest,
      options: verifierIdentity.privateKeyHex
        ? { verifierPrivateKey: verifierIdentity.privateKeyHex }
        : undefined,
    });
    deps.mintedMerkleRoots.push(deepClone(counterexampleReceipt.merkle_root));

    // Persist SO-T02 (DOSSIER_INVALID -> Rejected) transition receipt deterministically
    deps.fsmEngine.RequestTransition(
      {
        instance_id: fsmInstanceId,
        expected_seq_num: 0,
        event_type: 'DOSSIER_INVALID',
        event_payload: {
          dossier_id: input.dossier_id,
          reason,
        },
        proof_receipts: [counterexampleReceipt],
        quorum_attestations: [],
        revocation_frontier: revocationFrontier,
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      {
        ...ctx,
        txTime: String(input.eval_tx),
        utcNowMs: nowUtcMs,
      }
    );

    throwCtrlError('E_CTRL_DOSSIER_INVALID', `ApprovalDossier verification failed: ${reason}`);
  }
}

/** Implements OC-CTR-CTRL-002 SubmitQuorumDecision. */
export function submitQuorumDecisionImpl(
  input: SubmitQuorumDecisionRequest,
  deps: SignOffDeps,
  ctx?: ContractExecutionContext
): QuorumDecisionOutcome {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing SubmitQuorumDecisionRequest');
  }

  const dossier = deps.dossiersById.get(input.dossier_id);
  const targetScope = dossier?.lattice_scope ?? GLOBAL_LATTICE_SCOPE;

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-QUORUM-SIGN',
    requiredLatticeScope: targetScope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options: deps.options,
  });

  if (!dossier) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `ApprovalDossier "${input.dossier_id}" not found`);
  }

  if (typeof input.decision !== 'string' || !HUMAN_DECISIONS.has(input.decision)) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `Invalid HumanDecision "${String(input.decision)}"`);
  }

  // INV-CTRL-003: Check TTL expiry before accepting any vote
  if (input.eval_time_ns >= dossier.expires_at_ns) {
    throwCtrlError(
      'E_CTRL_DOSSIER_EXPIRED',
      `ApprovalDossier "${dossier.dossier_id}" expired at ${dossier.expires_at_ns} (eval_time_ns=${input.eval_time_ns})`
    );
  }

  // 1. Enforce HUMAN_ROOT principal class
  if (
    !input.signer_principal ||
    typeof input.signer_principal !== 'object' ||
    input.signer_principal.principal_class !== 'HUMAN_ROOT'
  ) {
    throwCtrlError(
      'E_CTRL_QUORUM_REQUIRED',
      `Signer principal "${input.signer_principal?.id ?? 'unknown'}" must have principal_class HUMAN_ROOT`
    );
  }

  // 2. Enforce Separation of Duties & Role Eligibility (INV-CTRL-007)
  if (input.signer_principal.id === dossier.approval_request.proposer_principal_id) {
    throwCtrlError(
      'E_CTRL_INELIGIBLE_ROLE',
      `Separation of Duties violation: signer "${input.signer_principal.id}" cannot match proposer "${dossier.approval_request.proposer_principal_id}"`
    );
  }

  if (
    typeof input.signer_role !== 'string' ||
    !PRINCIPAL_ROLES.has(input.signer_role) ||
    !isRoleEligibleForDossierCeremony(
      dossier.ceremony_kind,
      dossier.principal_role,
      input.signer_role as PrincipalRole
    )
  ) {
    throwCtrlError(
      'E_CTRL_INELIGIBLE_ROLE',
      `Signer role "${String(input.signer_role)}" is ineligible for dossier role "${dossier.principal_role}" and ceremony "${dossier.ceremony_kind}"`
    );
  }

  // 3. Enforce no duplicate voting
  if (dossier.collected_signer_ids.includes(input.signer_principal.id)) {
    throwCtrlError(
      'E_CTRL_DUPLICATE_SIGNER',
      `Signer "${input.signer_principal.id}" already voted on dossier "${dossier.dossier_id}"`
    );
  }

  // 4. Verify signer_signature via S01::VerifySignature
  const anchors = resolveControlTrustAnchors(
    deps.options,
    input.root_key_set,
    input.revocation_frontier
  );
  const rootKeySet = anchors.rootKeySet ?? input.root_key_set;
  const revocationFrontier = anchors.revocationFrontier ?? input.revocation_frontier;
  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    ctx,
    revocationFrontier,
  });

  const decisionDigest = computeQuorumDecisionDigest({
    dossier_id: dossier.dossier_id,
    decision: input.decision,
    signer_role: input.signer_role,
    rationale_digest: input.rationale_digest,
  });
  const candidateDigests = [decisionDigest, dossier.dossier_digest, dossier.subject_digest];

  let sigVerified = false;
  let lastSigErr = 'Signature verification failed';
  for (const digest of candidateDigests) {
    try {
      const res = VerifySignature(
        {
          digest,
          signature: input.signer_signature,
          signer: input.signer_principal,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      if (res.valid) {
        sigVerified = true;
        break;
      }
    } catch (err) {
      lastSigErr = err instanceof Error ? err.message : String(err);
    }
  }
  if (!sigVerified) {
    throwCtrlError('E_CTRL_QUORUM_REQUIRED', `Signer signature invalid: ${lastSigErr}`);
  }

  // 5. Verify optional QuorumAttestation via S01::VerifyQuorumAttestation
  if (input.quorum_attestation !== null) {
    for (const entry of input.quorum_attestation.signatures) {
      if (entry.principal_id.id === dossier.approval_request.proposer_principal_id) {
        throwCtrlError(
          'E_CTRL_INELIGIBLE_ROLE',
          `Separation of Duties violation inside QuorumAttestation: signer "${entry.principal_id.id}" matches proposer`
        );
      }
    }
    const targetMatches =
      contentDigestEquals(input.quorum_attestation.target_digest, dossier.subject_digest) ||
      contentDigestEquals(input.quorum_attestation.target_digest, dossier.dossier_digest);
    if (!targetMatches) {
      throwCtrlError(
        'E_CTRL_QUORUM_REQUIRED',
        'QuorumAttestation target_digest does not match dossier subject_digest or dossier_digest'
      );
    }
    try {
      VerifyQuorumAttestation(
        {
          attestation: input.quorum_attestation,
          expected_ceremony_kind: dossier.ceremony_kind,
          expected_target_digest: input.quorum_attestation.target_digest,
          root_key_set: rootKeySet,
          consumed_nonces: [...deps.consumedQuorumNonces],
          revocation_frontier: revocationFrontier,
          now_tx: input.eval_tx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCtrlError('E_CTRL_QUORUM_REQUIRED', msg);
    }
  }

  // 6. Inspect SignOffFSM state and execute SO-T04..T09
  const s03Token = resolveS03BridgeToken(input.cap_token, deps.options);
  const currentFsmState = deps.fsmEngine.GetInstanceState(
    {
      instance_id: dossier.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: input.eval_time_ns,
      cap_token: s03Token,
    },
    ctx
  );

  if (currentFsmState.active_config.includes('Expired')) {
    throwCtrlError('E_CTRL_DOSSIER_EXPIRED', `ApprovalDossier "${dossier.dossier_id}" is Expired`);
  }
  if (isTerminalSignOffState(currentFsmState)) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `ApprovalDossier "${dossier.dossier_id}" is in terminal state [${currentFsmState.active_config.join(', ')}]`
    );
  }

  const verifierIdentity = resolveVerifierSigningIdentity(
    deps.options,
    rootKeySet.root_set_digest
  );
  const ttlTx = deps.options?.proofTtlTx ?? 1000;
  const ttlMs = deps.options?.proofTtlMs ?? 3_600_000;

  const fsmCtx: ContractExecutionContext = {
    ...ctx,
    txTime: String(input.eval_tx),
    utcNowMs: nowUtcMs,
  };

  let transitionReceipt: TransitionReceipt;
  let mergeResult: MergeResult | null = null;

  if (input.decision === 'APPROVE') {
    const approvalProof = buildSignedProofReceipt({
      proof_kind: 'SIGNOFF_ATTESTATION',
      artifact_digest: dossier.subject_digest,
      predicate_id: 'OC-PROOF-HUMAN-APPROVAL',
      lattice_scope: dossier.lattice_scope,
      verifier_principal: verifierIdentity.principal,
      proposer_principal_id: dossier.approval_request.proposer_principal_id,
      issued_at_tx: 0,
      valid_until_tx: input.eval_tx + ttlTx,
      issued_at_utc_ms: nowUtcMs,
      valid_until_utc_ms: nowUtcMs + ttlMs,
      counterexample_digest: null,
      options: verifierIdentity.privateKeyHex
        ? { verifierPrivateKey: verifierIdentity.privateKeyHex }
        : undefined,
    });
    deps.mintedMerkleRoots.push(deepClone(approvalProof.merkle_root));

    const stepAttestation: QuorumAttestation =
      input.quorum_attestation !== null &&
      contentDigestEquals(input.quorum_attestation.target_digest, dossier.subject_digest)
        ? deepClone(input.quorum_attestation)
        : {
            attestation_id: `step-att:${dossier.dossier_id}:${input.signer_principal.id}:${input.eval_tx}`,
            ceremony_kind: dossier.ceremony_kind,
            target_digest: deepClone(dossier.subject_digest),
            policy_id: dossier.approval_request.request_id,
            threshold_m: 1,
            eligible_root_count_n: dossier.eligible_root_count_n,
            root_set_digest: deepClone(rootKeySet.root_set_digest),
            nonce: `hmc-step-${dossier.dossier_id}-${input.signer_principal.id}-${input.eval_tx}-${input.eval_time_ns}`,
            issued_at_tx: input.eval_tx,
            expires_at_tx: input.eval_tx + ttlTx,
            issued_at_utc_ms: nowUtcMs,
            expires_at_utc_ms: nowUtcMs + ttlMs,
            signatures: [
              {
                principal_id: deepClone(input.signer_principal),
                key_id: input.signer_principal.key_id,
                signed_at_tx: input.eval_tx,
                signature: deepClone(input.signer_signature),
              },
            ],
          };

    try {
      transitionReceipt = deps.fsmEngine.RequestTransition(
        {
          instance_id: dossier.fsm_instance_id,
          expected_seq_num: currentFsmState.current_seq_num,
          event_type: 'CAST_APPROVAL',
          event_payload: {
            dossier_id: dossier.dossier_id,
            signer_id: input.signer_principal.id,
            rationale_digest: input.rationale_digest,
          },
          proof_receipts: [approvalProof],
          quorum_attestations: [stepAttestation],
          revocation_frontier: revocationFrontier,
          eval_time_ns: input.eval_time_ns,
          cap_token: s03Token,
        },
        fsmCtx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (err instanceof ContractError && err.code === 'E_FSM_QUORUM_INSUFFICIENT') {
        throwCtrlError('E_CTRL_QUORUM_REQUIRED', msg);
      }
      throwCtrlError('E_CTRL_DOSSIER_INVALID', msg);
    }

    dossier.collected_signer_ids = [
      ...new Set([...dossier.collected_signer_ids, input.signer_principal.id]),
    ].sort(compareUtf16);
  } else {
    const rejectionProof = buildSignedProofReceipt({
      proof_kind: 'SIGNOFF_ATTESTATION',
      artifact_digest: dossier.subject_digest,
      predicate_id: 'OC-PROOF-HUMAN-REJECTION',
      lattice_scope: dossier.lattice_scope,
      verifier_principal: verifierIdentity.principal,
      proposer_principal_id: dossier.approval_request.proposer_principal_id,
      issued_at_tx: 0,
      valid_until_tx: input.eval_tx + ttlTx,
      issued_at_utc_ms: nowUtcMs,
      valid_until_utc_ms: nowUtcMs + ttlMs,
      counterexample_digest: null,
      options: verifierIdentity.privateKeyHex
        ? { verifierPrivateKey: verifierIdentity.privateKeyHex }
        : undefined,
    });
    deps.mintedMerkleRoots.push(deepClone(rejectionProof.merkle_root));

    transitionReceipt = deps.fsmEngine.RequestTransition(
      {
        instance_id: dossier.fsm_instance_id,
        expected_seq_num: currentFsmState.current_seq_num,
        event_type: 'CAST_REJECTION',
        event_payload: {
          dossier_id: dossier.dossier_id,
          signer_id: input.signer_principal.id,
          rationale_digest: input.rationale_digest,
        },
        proof_receipts: [rejectionProof],
        quorum_attestations: [],
        revocation_frontier: revocationFrontier,
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      fsmCtx
    );

    dossier.collected_signer_ids = [
      ...new Set([...dossier.collected_signer_ids, input.signer_principal.id]),
    ].sort(compareUtf16);
  }

  const nextFsmState = deps.fsmEngine.GetInstanceState(
    {
      instance_id: dossier.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: input.eval_time_ns,
      cap_token: s03Token,
    },
    ctx
  );

  const quorum_satisfied = nextFsmState.active_config.includes('Approved');

  if (quorum_satisfied) {
    if (deps.options?.resolveAndMerge) {
      try {
        mergeResult = deps.options.resolveAndMerge(deepClone(dossier), input, ctx);
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwCtrlError('E_CTRL_MERGE_BLOCKED', msg);
      }
    } else {
      const srcBranchId = dossier.blast_radius_diff.source_branch_id;
      const tgtBranchId = dossier.blast_radius_diff.target_branch_id;
      const srcBranch = deps.hypergraphStore.getBranch(srcBranchId);
      const tgtBranch = deps.hypergraphStore.getBranch(tgtBranchId);

      if (srcBranch && tgtBranch && srcBranchId !== tgtBranchId) {
        const s02MergeToken =
          deps.options?.s02CapToken ??
          (input.cap_token.actions.includes('OC-CAP-GRAPH-BRANCH-MERGE')
            ? input.cap_token
            : createInternalBridgeToken('tok-s09-s02-merge', ['OC-CAP-GRAPH-BRANCH-MERGE']));
        try {
          mergeResult = deps.hypergraphStore.ResolveAndMerge(
            {
              source_branch_id: srcBranchId,
              target_branch_id: tgtBranchId,
              merge_policy: 'STRICT_FAIL_ON_CONFLICT',
              resolution_attestations: [],
              request_nonce: `hmc-merge-${dossier.dossier_id}-${input.eval_tx}`,
              eval_time_ns: input.eval_time_ns,
              cap_token: s02MergeToken,
            },
            ctx
          );
        } catch (err) {
          if (err instanceof ConflictMergeError) {
            throwCtrlError('E_CTRL_MERGE_BLOCKED', err.message);
          }
          const msg = err instanceof Error ? err.message : String(err);
          throwCtrlError('E_CTRL_MERGE_BLOCKED', `ResolveAndMerge failed: ${msg}`);
        }
      } else if (deps.options?.requireBranchMerge) {
        throwCtrlError(
          'E_CTRL_MERGE_BLOCKED',
          `Cannot resolve branches (${srcBranchId} -> ${tgtBranchId}) for atomic merge`
        );
      }
    }
  }

  const outcome: QuorumDecisionOutcome = {
    dossier_id: dossier.dossier_id,
    fsm_state: deepClone(nextFsmState),
    transition_receipt: deepClone(transitionReceipt),
    quorum_satisfied,
    merge_result: mergeResult ? deepClone(mergeResult) : null,
  };

  deps.emitEvent({
    event_id: 'OC-EVT-CTRL-QUORUM-DECISION',
    emission_guarantee: 'exactly-once-ledger',
    payload: deepClone(outcome),
  });

  return outcome;
}

/** Implements OC-CTR-CTRL-002 SweepExpiredDossiers (SO-T03, SO-T10, SO-T11). */
export function sweepExpiredDossiersImpl(
  input: SweepExpiredDossiersRequest,
  deps: SignOffDeps,
  ctx?: ContractExecutionContext
): DossierExpirySweepResult {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing SweepExpiredDossiersRequest');
  }

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-SYSTEM-SWEEP',
    requiredLatticeScope: input.lattice_scope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputFrontier: input.revocation_frontier,
    ctx,
    options: deps.options,
  });

  const s03Token = resolveS03BridgeToken(input.cap_token, deps.options);
  const expired_dossier_ids: string[] = [];
  const transition_receipts: TransitionReceipt[] = [];

  for (const dossierId of input.dossier_ids) {
    const dossier = deps.dossiersById.get(dossierId);
    if (!dossier) continue;
    if (dossier.expires_at_ns > input.eval_time_ns) continue;

    const fsmState = deps.fsmEngine.GetInstanceState(
      {
        instance_id: dossier.fsm_instance_id,
        tx_time: 'LATEST',
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      ctx
    );

    if (isTerminalSignOffState(fsmState)) {
      continue;
    }

    const receipt = deps.fsmEngine.RequestTransition(
      {
        instance_id: dossier.fsm_instance_id,
        expected_seq_num: fsmState.current_seq_num,
        event_type: 'TTL_EXPIRED',
        event_payload: {
          dossier: {
            expires_at_ns: dossier.expires_at_ns,
          },
        },
        proof_receipts: [],
        quorum_attestations: [],
        revocation_frontier: input.revocation_frontier,
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      {
        ...ctx,
        txTime: String(input.eval_tx),
        utcNowMs: Math.floor(input.eval_time_ns / 1_000_000),
      }
    );

    expired_dossier_ids.push(dossierId);
    transition_receipts.push(deepClone(receipt));
  }

  const result: DossierExpirySweepResult = {
    expired_dossier_ids,
    transition_receipts,
  };

  if (expired_dossier_ids.length > 0) {
    deps.emitEvent({
      event_id: 'OC-EVT-CTRL-DOSSIER-EXPIRED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(result),
    });
  }

  return result;
}

/** Implements OC-CTR-CTRL-002 GetDossierStatus. */
export function getDossierStatusImpl(
  input: GetDossierStatusRequest,
  deps: SignOffDeps,
  ctx?: ContractExecutionContext
): DossierStatusView {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing GetDossierStatusRequest');
  }

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-INSPECT',
    requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
    evalTimeNs: input.eval_time_ns,
    ctx,
    options: deps.options,
  });

  const dossier = deps.dossiersById.get(input.dossier_id);
  if (!dossier) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `ApprovalDossier "${input.dossier_id}" not found`);
  }

  const s03Token = resolveS03BridgeToken(input.cap_token, deps.options);
  try {
    const fsmState = deps.fsmEngine.GetInstanceState(
      {
        instance_id: dossier.fsm_instance_id,
        tx_time: 'LATEST',
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      ctx
    );
    const chainResult = deps.fsmEngine.VerifyTransitionChain(
      {
        instance_id: dossier.fsm_instance_id,
        tx_time: 'LATEST',
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      ctx
    );
    if (!chainResult.valid) {
      throwCtrlError(
        'E_CTRL_DOSSIER_INVALID',
        `TransitionReceipt chain verification failed for dossier "${dossier.dossier_id}"`
      );
    }
    return {
      dossier: deepClone(dossier),
      fsm_state: deepClone(fsmState),
      chain_verified: true,
    };
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_CTRL_DOSSIER_INVALID') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `GetDossierStatus failed: ${msg}`);
  }
}
