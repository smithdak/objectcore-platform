import {
  computeQuorumNonceDigest,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  computeMerkleRoot,
  computeProofReceiptDigest,
  formatContentDigestUrn,
} from '@objectcore/crypto-proofs';
import type {
  AutonomyGovernanceDecision,
  AutonomyPolicyEnvelope,
  AutonomyStateSnapshot,
  AutonomyThrottleNotice,
  CalibrationTelemetryInput,
  EvaluateAutonomyInput,
  RecoverAutonomyInput,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import type {
  AutonomyTier,
  BlastRadiusTier,
  ContentDigest,
  ProofReceipt,
  PrincipalId,
  QuorumAttestation,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { resolveEvalTimestamps } from './auth.js';
import { computeAutonomySnapshotDigest, deepClone } from './canonical.js';
import { throwDecideError } from './types.js';

export const TIER_ORDER: Record<AutonomyTier, number> = {
  A0: 0,
  A1: 1,
  A2: 2,
  A3: 3,
  A4: 4,
};

export const BLAST_RADIUS_ORDER: Record<BlastRadiusTier, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

const TIER_MAX_BLAST_WITHOUT_QUORUM: Record<AutonomyTier, number> = {
  A0: 0, // NONE
  A1: 1, // LOW (draft-only)
  A2: 1, // LOW
  A3: 2, // MEDIUM
  A4: 3, // HIGH (CRITICAL always requires quorum)
};

function minTier(a: AutonomyTier, b: AutonomyTier): AutonomyTier {
  return TIER_ORDER[a] <= TIER_ORDER[b] ? a : b;
}

function buildSnapshot(body: Omit<AutonomyStateSnapshot, 'snapshot_digest'>): AutonomyStateSnapshot {
  return {
    ...body,
    snapshot_digest: computeAutonomySnapshotDigest(body),
  };
}

/** Create a canonical initial AutonomyStateSnapshot for an AutonomyPolicyEnvelope. */
export function createDefaultAutonomySnapshot(
  policy: AutonomyPolicyEnvelope,
  updatedAtTx = 0
): AutonomyStateSnapshot {
  const initialTier = minTier(policy.configured_tier, policy.ceiling_tier);
  return buildSnapshot({
    policy_id: policy.policy_id,
    effective_tier: initialTier,
    throttled: false,
    observed_ece_milli: 0,
    observed_drift_milli: 0,
    throttle_reason_code: null,
    updated_at_tx: updatedAtTx,
  });
}

function buildAutonomyProofReceipt(params: {
  predicateId: 'OC-PROOF-AUTONOMY-POLICY' | 'OC-PROOF-CALIBRATION-DRIFT' | 'OC-PROOF-CALIBRATION-RECOVERY';
  artifactDigest: ContentDigest;
  policy: AutonomyPolicyEnvelope;
  verifierPrincipal: PrincipalId;
  proposerPrincipalId: string;
  verifierSignature: SignatureEnvelope;
  evalTx: number;
  nowUtcMs: number;
}): ProofReceipt {
  const {
    predicateId,
    artifactDigest,
    policy,
    verifierPrincipal,
    proposerPrincipalId,
    verifierSignature,
    evalTx,
    nowUtcMs,
  } = params;

  const receiptBody = {
    receipt_id: `rcpt-${predicateId.toLowerCase()}-${policy.policy_id}-${evalTx}`,
    proof_kind: 'AUTONOMY_POLICY' as const,
    artifact_digest: deepClone(artifactDigest),
    predicate_id: predicateId,
    lattice_scope: deepClone(policy.lattice_scope),
    verifier_principal: deepClone(verifierPrincipal),
    proposer_principal_id: proposerPrincipalId,
    issued_at_tx: evalTx,
    valid_until_tx: evalTx + 1000,
    issued_at_utc_ms: nowUtcMs,
    valid_until_utc_ms: nowUtcMs + 3_600_000,
    counterexample_digest: null,
  };

  const receiptDigest = computeProofReceiptDigest(receiptBody, 'blake3-256', 'OC-CANON-JSON-v1');
  const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');

  return {
    ...receiptBody,
    merkle_root: merkleRoot,
    merkle_leaf_index: 0,
    merkle_inclusion_path: [],
    receipt_digest: receiptDigest,
    signature: deepClone(verifierSignature),
  };
}

function verifyOptionalQuorum(params: {
  quorum: QuorumAttestation | null;
  expectedTargetDigest: ContentDigest;
  requireElevationCeremony: boolean;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  consumedQuorumNonces: ContentDigest[];
  evalTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): boolean {
  const {
    quorum,
    expectedTargetDigest,
    requireElevationCeremony,
    rootKeySet,
    revocationFrontier,
    consumedQuorumNonces,
    evalTx,
    nowUtcMs,
    ctx,
  } = params;

  if (quorum === null) {
    return false;
  }

  if (requireElevationCeremony && quorum.ceremony_kind !== 'AUTONOMY_CEILING_ELEVATION') {
    throwDecideError(
      'E_DECIDE_AUTONOMY_CEILING_EXCEEDED',
      `Elevation requires ceremony_kind "AUTONOMY_CEILING_ELEVATION", got "${quorum.ceremony_kind}"`
    );
  }

  try {
    VerifyQuorumAttestation(
      {
        attestation: quorum,
        expected_ceremony_kind: quorum.ceremony_kind,
        expected_target_digest: expectedTargetDigest,
        root_key_set: rootKeySet,
        consumed_nonces: [...consumedQuorumNonces],
        revocation_frontier: revocationFrontier,
        now_tx: evalTx,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwDecideError('E_DECIDE_AUTONOMY_CEILING_EXCEEDED', msg);
  }

  const nonceDigest = computeQuorumNonceDigest(
    quorum.ceremony_kind,
    quorum.target_digest,
    quorum.nonce
  );
  const urn = formatContentDigestUrn(nonceDigest);
  if (!consumedQuorumNonces.some((d) => formatContentDigestUrn(d) === urn)) {
    consumedQuorumNonces.push(nonceDigest);
  }
  return true;
}

function computeThrottledTier(
  previousTier: AutonomyTier,
  observedEceMilli: number,
  observedDriftMilli: number,
  policy: AutonomyPolicyEnvelope
): AutonomyTier {
  const severeDrift =
    observedEceMilli >= policy.max_ece_milli * 2 ||
    observedDriftMilli >= policy.max_drift_milli * 2;
  if (severeDrift || previousTier === 'A0') {
    return 'A0';
  }
  return 'A1';
}

/**
 * Ingests calibration ECE and drift telemetry and triggers automatic autonomy
 * downgrade whenever policy thresholds breach (OC-CTR-DECIDE-003 ReportCalibrationTelemetry).
 */
export function reportCalibrationTelemetryLogic(params: {
  input: CalibrationTelemetryInput;
  priorState?: AutonomyStateSnapshot;
}): { snapshot: AutonomyStateSnapshot; throttleNotice: AutonomyThrottleNotice | null } {
  const { input, priorState } = params;
  const { policy, observed_ece_milli, observed_drift_milli, sample_count, eval_tx } = input;

  if (!Number.isSafeInteger(sample_count) || sample_count < 1) {
    throwDecideError(
      'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
      `Calibration telemetry sample_count (${String(sample_count)}) must be >= 1`
    );
  }

  const baseState = priorState ?? createDefaultAutonomySnapshot(policy, eval_tx);
  const breached =
    observed_ece_milli > policy.max_ece_milli || observed_drift_milli > policy.max_drift_milli;

  if (breached) {
    const throttledTo = computeThrottledTier(
      baseState.effective_tier,
      observed_ece_milli,
      observed_drift_milli,
      policy
    );
    const snapshot = buildSnapshot({
      policy_id: policy.policy_id,
      effective_tier: throttledTo,
      throttled: true,
      observed_ece_milli,
      observed_drift_milli,
      throttle_reason_code: 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
      updated_at_tx: eval_tx,
    });
    const throttleNotice: AutonomyThrottleNotice = {
      policy_id: policy.policy_id,
      previous_tier: baseState.effective_tier,
      throttled_to_tier: throttledTo,
      reason_code: 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
      observed_ece_milli,
      observed_drift_milli,
    };
    return { snapshot, throttleNotice };
  }

  // Healthy telemetry updates metrics without unilaterally clearing an active throttle
  const snapshot = buildSnapshot({
    policy_id: policy.policy_id,
    effective_tier: baseState.effective_tier,
    throttled: baseState.throttled,
    observed_ece_milli,
    observed_drift_milli,
    throttle_reason_code: baseState.throttle_reason_code,
    updated_at_tx: eval_tx,
  });

  return { snapshot, throttleNotice: null };
}

/**
 * Evaluates requested autonomy tier against AutonomyPolicyEnvelope, blast radius,
 * ECE/drift health, and optional HUMAN_ROOT QuorumAttestation (OC-CTR-DECIDE-003 EvaluateAutonomyPolicy).
 */
export function evaluateAutonomyPolicyLogic(params: {
  input: EvaluateAutonomyInput;
  consumedQuorumNonces: ContentDigest[];
  ctx?: ContractExecutionContext;
  onThrottle?: (notice: AutonomyThrottleNotice, newState: AutonomyStateSnapshot) => void;
}): AutonomyGovernanceDecision {
  const { input, consumedQuorumNonces, ctx, onThrottle } = params;
  const { policy, state, requested_tier, action_blast_radius } = input;

  if (input.verifier_principal.id === input.proposer_principal_id) {
    throwDecideError(
      'E_DECIDE_UNAUTHORIZED_CAPABILITY',
      `Separation of duties violation: verifier "${input.verifier_principal.id}" cannot match proposer`
    );
  }

  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    ctx,
    revocationFrontier: input.revocation_frontier,
  });

  // 1. Check live ECE / drift breach on current state
  const liveDriftBreached =
    state.observed_ece_milli > policy.max_ece_milli ||
    state.observed_drift_milli > policy.max_drift_milli;

  if (liveDriftBreached) {
    const throttledTo = computeThrottledTier(
      state.effective_tier,
      state.observed_ece_milli,
      state.observed_drift_milli,
      policy
    );
    const throttledState = buildSnapshot({
      policy_id: policy.policy_id,
      effective_tier: throttledTo,
      throttled: true,
      observed_ece_milli: state.observed_ece_milli,
      observed_drift_milli: state.observed_drift_milli,
      throttle_reason_code: 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
      updated_at_tx: input.eval_tx,
    });
    if (onThrottle) {
      onThrottle(
        {
          policy_id: policy.policy_id,
          previous_tier: state.effective_tier,
          throttled_to_tier: throttledTo,
          reason_code: 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
          observed_ece_milli: state.observed_ece_milli,
          observed_drift_milli: state.observed_drift_milli,
        },
        throttledState
      );
    }
    throwDecideError(
      'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
      `Calibration drift active (ece=${state.observed_ece_milli}, drift=${state.observed_drift_milli}); autonomy throttled to ${throttledTo}`
    );
  }

  // 2. Verify optional HUMAN_ROOT QuorumAttestation
  const needsElevationQuorum =
    TIER_ORDER[requested_tier] > TIER_ORDER[policy.ceiling_tier] || requested_tier === 'A4';

  const quorumVerified = verifyOptionalQuorum({
    quorum: input.quorum_attestation,
    expectedTargetDigest: input.target_artifact_digest,
    requireElevationCeremony: needsElevationQuorum,
    rootKeySet: input.root_key_set,
    revocationFrontier: input.revocation_frontier,
    consumedQuorumNonces,
    evalTx: input.eval_tx,
    nowUtcMs,
    ctx,
  });

  // 3. Enforce active throttle unless A0 observer or human quorum overrides
  if (state.throttled && !quorumVerified) {
    if (TIER_ORDER[requested_tier] > 0) {
      throwDecideError(
        'E_DECIDE_AUTONOMY_THROTTLED',
        `Policy "${policy.policy_id}" is throttled (${state.throttle_reason_code ?? 'DRIFT'}); requested tier ${requested_tier} denied`
      );
    }
  }

  // 4. Asymmetric ceiling elevation check (INV-DECIDE-007)
  if (needsElevationQuorum && !quorumVerified) {
    throwDecideError(
      'E_DECIDE_AUTONOMY_CEILING_EXCEEDED',
      `Requested tier ${requested_tier} exceeds ceiling ${policy.ceiling_tier} or enters A4 without verified HUMAN_ROOT AUTONOMY_CEILING_ELEVATION quorum`
    );
  }

  // 5. Blast-radius governance gate (INV-DECIDE-009)
  const blastRank = BLAST_RADIUS_ORDER[action_blast_radius];
  const policyMaxBlastRank = BLAST_RADIUS_ORDER[policy.max_blast_radius];
  const tierMaxBlastRank = TIER_MAX_BLAST_WITHOUT_QUORUM[requested_tier];

  if (!quorumVerified) {
    if (action_blast_radius === 'CRITICAL') {
      throwDecideError(
        'E_DECIDE_BLAST_RADIUS_EXCEEDED',
        'CRITICAL blast radius always requires verified HUMAN_ROOT quorum'
      );
    }
    if (blastRank > policyMaxBlastRank || blastRank > tierMaxBlastRank) {
      throwDecideError(
        'E_DECIDE_BLAST_RADIUS_EXCEEDED',
        `Action blast radius ${action_blast_radius} exceeds permitted threshold for tier ${requested_tier} / policy max ${policy.max_blast_radius} without human quorum`
      );
    }
  }

  const updatedState = buildSnapshot({
    policy_id: policy.policy_id,
    effective_tier: requested_tier,
    throttled: state.throttled,
    observed_ece_milli: state.observed_ece_milli,
    observed_drift_milli: state.observed_drift_milli,
    throttle_reason_code: state.throttle_reason_code,
    updated_at_tx: input.eval_tx,
  });

  const requiresHumanSignoff =
    (requested_tier === 'A0' || requested_tier === 'A1') && !quorumVerified;

  const proofReceipt = buildAutonomyProofReceipt({
    predicateId: 'OC-PROOF-AUTONOMY-POLICY',
    artifactDigest: input.target_artifact_digest,
    policy,
    verifierPrincipal: input.verifier_principal,
    proposerPrincipalId: input.proposer_principal_id,
    verifierSignature: input.verifier_signature,
    evalTx: input.eval_tx,
    nowUtcMs,
  });

  return {
    allowed: true,
    effective_tier: requested_tier,
    throttled: updatedState.throttled,
    requires_human_signoff: requiresHumanSignoff,
    proof_receipt: proofReceipt,
    updated_state: updatedState,
  };
}

/**
 * Evaluates replay calibration recovery proof and optional human quorum to restore
 * autonomy tier and emit OC-PROOF-CALIBRATION-RECOVERY (OC-CTR-DECIDE-003 RecoverAutonomyThrottle).
 */
export function recoverAutonomyThrottleLogic(params: {
  input: RecoverAutonomyInput;
  consumedQuorumNonces: ContentDigest[];
  ctx?: ContractExecutionContext;
}): AutonomyGovernanceDecision {
  const { input, consumedQuorumNonces, ctx } = params;
  const { policy, replay_ece_milli, replay_drift_milli } = input;

  if (input.verifier_principal.id === input.proposer_principal_id) {
    throwDecideError(
      'E_DECIDE_UNAUTHORIZED_CAPABILITY',
      `Separation of duties violation: verifier "${input.verifier_principal.id}" cannot match proposer`
    );
  }

  if (replay_ece_milli > policy.max_ece_milli || replay_drift_milli > policy.max_drift_milli) {
    throwDecideError(
      'E_DECIDE_CALIBRATION_DRIFT_ACTIVE',
      `Replay calibration still breaches envelope (ece=${replay_ece_milli}/${policy.max_ece_milli}, drift=${replay_drift_milli}/${policy.max_drift_milli})`
    );
  }

  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    ctx,
    revocationFrontier: input.revocation_frontier,
  });

  const needsQuorum =
    policy.configured_tier === 'A4' ||
    TIER_ORDER[policy.configured_tier] > TIER_ORDER[policy.ceiling_tier];

  const quorumVerified = verifyOptionalQuorum({
    quorum: input.quorum_attestation,
    expectedTargetDigest: input.replay_artifact_digest,
    requireElevationCeremony: policy.configured_tier === 'A4' || TIER_ORDER[policy.configured_tier] > TIER_ORDER[policy.ceiling_tier],
    rootKeySet: input.root_key_set,
    revocationFrontier: input.revocation_frontier,
    consumedQuorumNonces,
    evalTx: input.eval_tx,
    nowUtcMs,
    ctx,
  });

  if (needsQuorum && !quorumVerified) {
    throwDecideError(
      'E_DECIDE_AUTONOMY_CEILING_EXCEEDED',
      `Recovery to tier ${policy.configured_tier} above ceiling ${policy.ceiling_tier} or into A4 requires verified HUMAN_ROOT QuorumAttestation`
    );
  }

  const restoredTier = policy.configured_tier;

  const updatedState = buildSnapshot({
    policy_id: policy.policy_id,
    effective_tier: restoredTier,
    throttled: false,
    observed_ece_milli: replay_ece_milli,
    observed_drift_milli: replay_drift_milli,
    throttle_reason_code: null,
    updated_at_tx: input.eval_tx,
  });

  const proofReceipt = buildAutonomyProofReceipt({
    predicateId: 'OC-PROOF-CALIBRATION-RECOVERY',
    artifactDigest: input.replay_artifact_digest,
    policy,
    verifierPrincipal: input.verifier_principal,
    proposerPrincipalId: input.proposer_principal_id,
    verifierSignature: input.verifier_signature,
    evalTx: input.eval_tx,
    nowUtcMs,
  });

  return {
    allowed: true,
    effective_tier: restoredTier,
    throttled: false,
    requires_human_signoff: (restoredTier === 'A0' || restoredTier === 'A1') && !quorumVerified,
    proof_receipt: proofReceipt,
    updated_state: updatedState,
  };
}
