import { VerifyQuorumAttestation, computeQuorumNonceDigest } from '@objectcore/capability-tokens';
import {
  ContractError,
  type AutonomyDialPolicy,
  type CalibrateAutonomyDialRequest,
  type ContractExecutionContext,
  type GlobalCircuitBreaker,
  type ResetGlobalCircuitBreakerRequest,
  type TripGlobalCircuitBreakerRequest,
} from '@objectcore/company-contracts';
import {
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import type { FsmEngine } from '@objectcore/fsm-engine';
import {
  evaluateAutonomyPolicyLogic,
  recoverAutonomyThrottleLogic,
  type NeuroSymbolicEngine,
} from '@objectcore/neuro-symbolic-engine';
import { buildSignedProofReceipt } from '@objectcore/proof-verifier';
import type {
  CapabilityToken,
  ContentDigest,
  ProofReceipt,
} from '@objectcore/tcb-contracts';
import { computeProofReceiptDigest } from '@objectcore/tcb-kernel';
import {
  authorizeCtrlCapability,
  createInternalBridgeToken,
  resolveControlTrustAnchors,
  resolveEvalTimestamps,
  resolveVerifierSigningIdentity,
} from './auth.js';
import {
  computeAutonomyCalibrationTargetDigest,
  computeAutonomyDialPolicyDigest,
  computeCircuitBreakerResetTargetDigest,
  coordToLatticeScope,
  deepClone,
  latticeScopesOverlap,
} from './canonical.js';
import { resolveS03BridgeToken } from './signoff.js';
import {
  AUTONOMY_TIER_ORDER,
  GLOBAL_LATTICE_SCOPE,
  throwCtrlError,
  type MissionControlAppOptions,
  type MissionControlEvent,
} from './types.js';

export interface AutonomyBreakerDeps {
  fsmEngine: FsmEngine;
  neuroSymbolicEngine: NeuroSymbolicEngine;
  options?: MissionControlAppOptions;
  autonomyPolicies: Map<string, AutonomyDialPolicy>;
  circuitBreakers: Map<string, GlobalCircuitBreaker>;
  mintedMerkleRoots: ContentDigest[];
  consumedQuorumNonces: ContentDigest[];
  emitEvent: (event: MissionControlEvent) => void;
}

function resolveS05BridgeToken(
  callerToken: CapabilityToken,
  options?: MissionControlAppOptions
): CapabilityToken {
  if (options?.s05CapToken) {
    return options.s05CapToken;
  }
  return createInternalBridgeToken('tok-s09-s05-bridge', [
    'OC-CAP-DECIDE-GOVERN',
    'OC-CAP-DECIDE-TELEMETRY',
  ]);
}

/** Implements OC-CTR-CTRL-003 CalibrateAutonomyDial. */
export function calibrateAutonomyDialImpl(
  input: CalibrateAutonomyDialRequest,
  deps: AutonomyBreakerDeps,
  ctx?: ContractExecutionContext
): AutonomyDialPolicy {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_AUTONOMY_CEILING_EXCEEDED', 'Missing CalibrateAutonomyDialRequest');
  }

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-AUTONOMY-CALIBRATE',
    requiredLatticeScope: input.lattice_scope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options: deps.options,
  });

  if (typeof input.policy_id !== 'string' || input.policy_id.trim().length === 0) {
    throwCtrlError('E_CTRL_AUTONOMY_CEILING_EXCEEDED', 'policy_id must be a non-empty string');
  }

  if (input.verifier_principal?.id === input.proposer_principal_id) {
    throwCtrlError(
      'E_CTRL_UNAUTHORIZED_CAPABILITY',
      `Separation of Duties violation: verifier "${input.verifier_principal.id}" cannot equal proposer`
    );
  }

  // Enforce active GlobalCircuitBreaker freeze clamp across overlapping lattice_scope
  for (const breaker of deps.circuitBreakers.values()) {
    if (
      breaker.state === 'TRIPPED_FROZEN' &&
      latticeScopesOverlap(breaker.lattice_scope, input.lattice_scope) &&
      input.requested_tier !== 'A0'
    ) {
      throwCtrlError(
        'E_CTRL_AUTONOMY_CEILING_EXCEEDED',
        `GlobalCircuitBreaker "${breaker.breaker_id}" is TRIPPED_FROZEN; autonomy clamped to A0`
      );
    }
  }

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

  const needsElevationQuorum =
    AUTONOMY_TIER_ORDER[input.requested_tier] >
      AUTONOMY_TIER_ORDER[input.current_policy_envelope.ceiling_tier] ||
    input.requested_tier === 'A4' ||
    AUTONOMY_TIER_ORDER[input.requested_tier] >
      AUTONOMY_TIER_ORDER[input.autonomy_budget.max_autonomy_tier];

  const defaultTargetDigest = computeAutonomyCalibrationTargetDigest({
    policy_id: input.policy_id,
    requested_tier: input.requested_tier,
    eval_tx: input.eval_tx,
  });

  let targetArtifactDigest = defaultTargetDigest;
  let verifiedNonceDigest: ContentDigest | null = null;

  if (input.quorum_attestation !== null) {
    const validTargets = [
      defaultTargetDigest,
      input.current_state.snapshot_digest,
      input.autonomy_budget.budget_digest,
    ];
    const matchedTarget = validTargets.find((d) =>
      contentDigestEquals(d, input.quorum_attestation!.target_digest)
    );
    if (!matchedTarget) {
      throwCtrlError(
        'E_CTRL_QUORUM_REQUIRED',
        'QuorumAttestation target_digest does not match calibration target, state snapshot, or budget digest'
      );
    }
    targetArtifactDigest = matchedTarget;

    if (
      needsElevationQuorum &&
      input.quorum_attestation.ceremony_kind !== 'AUTONOMY_CEILING_ELEVATION'
    ) {
      throwCtrlError(
        'E_CTRL_QUORUM_REQUIRED',
        `Elevation requires ceremony_kind "AUTONOMY_CEILING_ELEVATION", got "${input.quorum_attestation.ceremony_kind}"`
      );
    }

    try {
      VerifyQuorumAttestation(
        {
          attestation: input.quorum_attestation,
          expected_ceremony_kind: input.quorum_attestation.ceremony_kind,
          expected_target_digest: targetArtifactDigest,
          root_key_set: rootKeySet,
          consumed_nonces: [...deps.consumedQuorumNonces],
          revocation_frontier: revocationFrontier,
          now_tx: input.eval_tx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      verifiedNonceDigest = computeQuorumNonceDigest(
        input.quorum_attestation.ceremony_kind,
        input.quorum_attestation.target_digest,
        input.quorum_attestation.nonce
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCtrlError('E_CTRL_QUORUM_REQUIRED', msg);
    }
  } else if (needsElevationQuorum) {
    throwCtrlError(
      'E_CTRL_AUTONOMY_CEILING_EXCEEDED',
      `Raising autonomy to ${input.requested_tier} above ceiling ${input.current_policy_envelope.ceiling_tier} / budget max ${input.autonomy_budget.max_autonomy_tier} or into A4 requires verified M-of-N HUMAN_ROOT AUTONOMY_CEILING_ELEVATION quorum`
    );
  }

  let policyProof: ProofReceipt;
  let effectiveTier = input.requested_tier;

  if (input.requested_tier === 'A0' && input.quorum_attestation === null) {
    // Fast-path emergency downgrade to A0 observer mode
    const signer = resolveVerifierSigningIdentity(
      deps.options,
      rootKeySet.root_set_digest
    );
    const ttlTx = deps.options?.proofTtlTx ?? 1000;
    const ttlMs = deps.options?.proofTtlMs ?? 3_600_000;
    policyProof = buildSignedProofReceipt({
      proof_kind: 'AUTONOMY_POLICY',
      artifact_digest: targetArtifactDigest,
      predicate_id: 'OC-PROOF-AUTONOMY-POLICY',
      lattice_scope: input.lattice_scope,
      verifier_principal: input.verifier_principal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: input.eval_tx,
      valid_until_tx: input.eval_tx + ttlTx,
      issued_at_utc_ms: nowUtcMs,
      valid_until_utc_ms: nowUtcMs + ttlMs,
      counterexample_digest: null,
      fallbackSignature: input.verifier_signature,
      options: signer.privateKeyHex ? { verifierPrivateKey: signer.privateKeyHex } : undefined,
    });
    deps.mintedMerkleRoots.push(deepClone(policyProof.merkle_root));
  } else {
    const useExternalS05 =
      deps.options?.s05CapToken !== undefined ||
      input.cap_token.actions.includes('OC-CAP-DECIDE-GOVERN');
    const s05Token = useExternalS05
      ? (deps.options?.s05CapToken ?? input.cap_token)
      : resolveS05BridgeToken(input.cap_token, deps.options);
    const evalInput = {
      policy: input.current_policy_envelope,
      state: input.current_state,
      requested_tier: input.requested_tier,
      action_blast_radius: 'LOW' as const,
      target_artifact_digest: targetArtifactDigest,
      quorum_attestation: input.quorum_attestation,
      proposer_principal_id: input.proposer_principal_id,
      verifier_principal: input.verifier_principal,
      verifier_signature: input.verifier_signature,
      root_key_set: rootKeySet,
      revocation_frontier: revocationFrontier,
      eval_tx: input.eval_tx,
      eval_time_ns: input.eval_time_ns,
      cap_token: s05Token,
    };
    try {
      const decision = useExternalS05
        ? deps.neuroSymbolicEngine.EvaluateAutonomyPolicy(evalInput, ctx)
        : evaluateAutonomyPolicyLogic({
            input: evalInput,
            consumedQuorumNonces: [],
            ctx,
          });
      effectiveTier = decision.effective_tier;
      policyProof = decision.proof_receipt;
      deps.mintedMerkleRoots.push(deepClone(policyProof.merkle_root));
    } catch (err) {
      if (err instanceof ContractError) {
        if (err.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
          throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', err.message);
        }
        throwCtrlError('E_CTRL_AUTONOMY_CEILING_EXCEEDED', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwCtrlError('E_CTRL_AUTONOMY_CEILING_EXCEEDED', msg);
    }
  }

  if (verifiedNonceDigest) {
    deps.consumedQuorumNonces.push(verifiedNonceDigest);
  }

  const policyBody: Omit<AutonomyDialPolicy, 'policy_digest'> = {
    policy_id: input.policy_id,
    lattice_scope: deepClone(input.lattice_scope),
    target_autonomy_tier: effectiveTier,
    autonomy_budget: deepClone(input.autonomy_budget),
    max_blast_radius_without_quorum: input.current_policy_envelope.max_blast_radius,
    auto_downgrade_on_drift: true,
    policy_proof: deepClone(policyProof),
    effective_tx: input.eval_tx,
  };

  const policy: AutonomyDialPolicy = {
    ...policyBody,
    policy_digest: computeAutonomyDialPolicyDigest(policyBody),
  };

  deps.autonomyPolicies.set(input.policy_id, deepClone(policy));

  deps.emitEvent({
    event_id: 'OC-EVT-CTRL-AUTONOMY-CALIBRATED',
    emission_guarantee: 'exactly-once-ledger',
    payload: deepClone(policy),
  });

  return deepClone(policy);
}

/** Implements OC-CTR-CTRL-003 TripGlobalCircuitBreaker. */
export function tripGlobalCircuitBreakerImpl(
  input: TripGlobalCircuitBreakerRequest,
  deps: AutonomyBreakerDeps,
  ctx?: ContractExecutionContext
): GlobalCircuitBreaker {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', 'Missing TripGlobalCircuitBreakerRequest');
  }

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-CIRCUIT-TRIP',
    requiredLatticeScope: input.lattice_scope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputFrontier: input.revocation_frontier,
    ctx,
    options: deps.options,
  });

  if (typeof input.breaker_id !== 'string' || input.breaker_id.trim().length === 0) {
    throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', 'breaker_id must be a non-empty string');
  }
  if (typeof input.reason_code !== 'string' || input.reason_code.trim().length === 0) {
    throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', 'reason_code must be a non-empty string');
  }

  const existing = deps.circuitBreakers.get(input.breaker_id);
  if (existing && existing.state === 'TRIPPED_FROZEN') {
    throwCtrlError(
      'E_CTRL_CIRCUIT_ALREADY_TRIPPED',
      `GlobalCircuitBreaker "${input.breaker_id}" is already TRIPPED_FROZEN`
    );
  }

  const receipt = input.circuit_breaker_receipt;
  if (
    !receipt ||
    receipt.proof_kind !== 'CIRCUIT_BREAKER' ||
    receipt.predicate_id !== 'OC-PROOF-CIRCUIT-BREAKER'
  ) {
    throwCtrlError(
      'E_CTRL_UNAUTHORIZED_CAPABILITY',
      'TripGlobalCircuitBreaker requires a CIRCUIT_BREAKER (OC-PROOF-CIRCUIT-BREAKER) ProofReceipt'
    );
  }

  const anchors = resolveControlTrustAnchors(
    deps.options,
    undefined,
    input.revocation_frontier
  );
  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    ctx,
    revocationFrontier: anchors.revocationFrontier ?? input.revocation_frontier,
  });

  if (anchors.rootKeySet && anchors.trustedVerifiers) {
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: receipt.artifact_digest,
          expected_proof_kind: 'CIRCUIT_BREAKER',
          expected_lattice_scope: input.lattice_scope,
          committed_merkle_roots: anchors.committedMerkleRoots ?? [
            ...deps.mintedMerkleRoots,
            receipt.merkle_root,
          ],
          trusted_verifiers: anchors.trustedVerifiers,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier ?? input.revocation_frontier,
          now_tx: input.eval_tx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', `Invalid circuit_breaker_receipt: ${msg}`);
    }
  } else {
    const expectedDigest = computeProofReceiptDigest(
      receipt,
      receipt.receipt_digest.alg,
      'OC-CANON-JSON-v1'
    );
    if (!contentDigestEquals(expectedDigest, receipt.receipt_digest)) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        'circuit_breaker_receipt receipt_digest mismatch'
      );
    }
    if (!isLatticeScopeRefinedBy(input.lattice_scope, receipt.lattice_scope)) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        'circuit_breaker_receipt lattice_scope does not cover target lattice_scope'
      );
    }
  }

  // Clamp all AutonomyDialPolicy entries overlapping lattice_scope to A0
  for (const [policyId, policy] of deps.autonomyPolicies.entries()) {
    if (latticeScopesOverlap(policy.lattice_scope, input.lattice_scope)) {
      const clampedBody: Omit<AutonomyDialPolicy, 'policy_digest'> = {
        ...deepClone(policy),
        target_autonomy_tier: 'A0',
        effective_tx: input.eval_tx,
      };
      delete (clampedBody as Record<string, unknown>).policy_digest;
      const clamped: AutonomyDialPolicy = {
        ...clampedBody,
        policy_digest: computeAutonomyDialPolicyDigest(clampedBody),
      };
      deps.autonomyPolicies.set(policyId, clamped);
    }
  }

  // Propagate CIRCUIT_BREAK / SUSPEND / QUARANTINE across affected S03 statecharts
  const s03Token = resolveS03BridgeToken(input.cap_token, deps.options);
  const verifierIdentity = resolveVerifierSigningIdentity(
    deps.options,
    anchors.rootKeySet?.root_set_digest
  );
  const ttlTx = deps.options?.proofTtlTx ?? 1000;
  const ttlMs = deps.options?.proofTtlMs ?? 3_600_000;

  for (const fsmInstanceId of input.affected_fsm_instance_ids) {
    const fsmState = deps.fsmEngine.GetInstanceState(
      {
        instance_id: fsmInstanceId,
        tx_time: 'LATEST',
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      ctx
    );

    const terminalStates = new Set([
      'Approved',
      'Rejected',
      'Expired',
      'CircuitBroken',
      'Archived',
      'Retired',
    ]);
    if (fsmState.active_config.some((s) => terminalStates.has(s))) {
      continue;
    }

    const eventType =
      fsmState.machine_id === 'OC-FSM-PUBLISHING'
        ? 'SUSPEND'
        : fsmState.machine_id === 'OC-FSM-LIFECYCLE'
          ? 'QUARANTINE'
          : 'CIRCUIT_BREAK';

    const subjectBoundReceipt: ProofReceipt = contentDigestEquals(
      receipt.artifact_digest,
      fsmState.subject_digest
    )
      ? deepClone(receipt)
      : buildSignedProofReceipt({
          proof_kind: 'CIRCUIT_BREAKER',
          artifact_digest: fsmState.subject_digest,
          predicate_id: 'OC-PROOF-CIRCUIT-BREAKER',
          lattice_scope: coordToLatticeScope(fsmState.lattice_coord),
          verifier_principal: verifierIdentity.principal,
          proposer_principal_id: input.caller_principal.id,
          issued_at_tx: 0,
          valid_until_tx: input.eval_tx + ttlTx,
          issued_at_utc_ms: nowUtcMs,
          valid_until_utc_ms: nowUtcMs + ttlMs,
          counterexample_digest: null,
          options: verifierIdentity.privateKeyHex
            ? { verifierPrivateKey: verifierIdentity.privateKeyHex }
            : undefined,
        });
    deps.mintedMerkleRoots.push(deepClone(subjectBoundReceipt.merkle_root));

    deps.fsmEngine.RequestTransition(
      {
        instance_id: fsmInstanceId,
        expected_seq_num: fsmState.current_seq_num,
        event_type: eventType,
        event_payload: {
          breaker_id: input.breaker_id,
          reason_code: input.reason_code,
          triggered_by: input.caller_principal.id,
        },
        proof_receipts: [subjectBoundReceipt],
        quorum_attestations: [],
        revocation_frontier: input.revocation_frontier,
        eval_time_ns: input.eval_time_ns,
        cap_token: s03Token,
      },
      {
        ...ctx,
        txTime: String(input.eval_tx),
        utcNowMs: nowUtcMs,
      }
    );
  }

  const breaker: GlobalCircuitBreaker = {
    breaker_id: input.breaker_id,
    state: 'TRIPPED_FROZEN',
    lattice_scope: deepClone(input.lattice_scope),
    reason_code: input.reason_code,
    tripped_by_principal_id: input.caller_principal.id,
    circuit_breaker_receipt: deepClone(receipt),
    updated_at_tx: input.eval_tx,
    updated_at_ns: input.eval_time_ns,
  };

  deps.circuitBreakers.set(input.breaker_id, deepClone(breaker));

  deps.emitEvent({
    event_id: 'OC-EVT-CTRL-CIRCUIT-TRIPPED',
    emission_guarantee: 'exactly-once-ledger',
    payload: deepClone(breaker),
  });

  return deepClone(breaker);
}

/** Implements OC-CTR-CTRL-003 ResetGlobalCircuitBreaker (INV-CTRL-006 human-root-only). */
export function resetGlobalCircuitBreakerImpl(
  input: ResetGlobalCircuitBreakerRequest,
  deps: AutonomyBreakerDeps,
  ctx?: ContractExecutionContext
): GlobalCircuitBreaker {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_QUORUM_REQUIRED', 'Missing ResetGlobalCircuitBreakerRequest');
  }

  // INV-CTRL-006: Unconditionally reject AUTONOMOUS_AGENT or non-HUMAN_ROOT callers
  if (
    !input.caller_principal ||
    input.caller_principal.principal_class !== 'HUMAN_ROOT' ||
    input.cap_token?.subject?.principal_class === 'AUTONOMOUS_AGENT'
  ) {
    throwCtrlError(
      'E_CTRL_AGENT_RESET_FORBIDDEN',
      `Caller "${input.caller_principal?.id ?? 'unknown'}" (${input.caller_principal?.principal_class ?? 'unknown'}) is unconditionally forbidden from resetting GlobalCircuitBreaker`
    );
  }

  const existing = deps.circuitBreakers.get(input.breaker_id);
  const targetScope = existing?.lattice_scope ?? GLOBAL_LATTICE_SCOPE;

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-CIRCUIT-RESET',
    requiredLatticeScope: targetScope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options: deps.options,
  });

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

  if (!input.quorum_attestation || typeof input.quorum_attestation !== 'object') {
    throwCtrlError(
      'E_CTRL_QUORUM_REQUIRED',
      'ResetGlobalCircuitBreaker requires an M-of-N HUMAN_ROOT EMERGENCY_CIRCUIT_BREAK_RESET QuorumAttestation'
    );
  }
  if (input.quorum_attestation.ceremony_kind !== 'EMERGENCY_CIRCUIT_BREAK_RESET') {
    throwCtrlError(
      'E_CTRL_QUORUM_REQUIRED',
      `ResetGlobalCircuitBreaker requires ceremony_kind "EMERGENCY_CIRCUIT_BREAK_RESET", got "${input.quorum_attestation.ceremony_kind}"`
    );
  }

  const resetTargetDigest = computeCircuitBreakerResetTargetDigest(input.breaker_id);
  const validTargets: ContentDigest[] = [
    resetTargetDigest,
    input.recovery_input.replay_artifact_digest,
  ];
  if (existing?.circuit_breaker_receipt) {
    validTargets.push(existing.circuit_breaker_receipt.receipt_digest);
  }
  const matchedTarget = validTargets.find((d) =>
    contentDigestEquals(d, input.quorum_attestation.target_digest)
  );
  if (!matchedTarget) {
    throwCtrlError(
      'E_CTRL_QUORUM_REQUIRED',
      'QuorumAttestation target_digest does not match circuit breaker reset target'
    );
  }

  try {
    VerifyQuorumAttestation(
      {
        attestation: input.quorum_attestation,
        expected_ceremony_kind: 'EMERGENCY_CIRCUIT_BREAK_RESET',
        expected_target_digest: matchedTarget,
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

  // Verify healthy replay calibration via S05::RecoverAutonomyThrottle
  const useExternalS05 =
    deps.options?.s05CapToken !== undefined ||
    input.cap_token.actions.includes('OC-CAP-DECIDE-GOVERN');
  const s05Token = useExternalS05
    ? (deps.options?.s05CapToken ?? input.cap_token)
    : resolveS05BridgeToken(input.cap_token, deps.options);
  const recoveryPayload = {
    ...deepClone(input.recovery_input),
    root_key_set: rootKeySet,
    revocation_frontier: revocationFrontier,
    cap_token: s05Token,
  };
  try {
    if (useExternalS05) {
      deps.neuroSymbolicEngine.RecoverAutonomyThrottle(recoveryPayload, ctx);
    } else {
      recoverAutonomyThrottleLogic({
        input: recoveryPayload,
        consumedQuorumNonces: [],
        ctx,
      });
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
      throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', err.message);
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwCtrlError(
      'E_CTRL_QUORUM_REQUIRED',
      `S05::RecoverAutonomyThrottle replay calibration check failed: ${msg}`
    );
  }

  const nonceDigest = computeQuorumNonceDigest(
    input.quorum_attestation.ceremony_kind,
    input.quorum_attestation.target_digest,
    input.quorum_attestation.nonce
  );
  deps.consumedQuorumNonces.push(nonceDigest);

  const breaker: GlobalCircuitBreaker = {
    breaker_id: input.breaker_id,
    state: 'ARMED_NOMINAL',
    lattice_scope: existing
      ? deepClone(existing.lattice_scope)
      : deepClone(GLOBAL_LATTICE_SCOPE),
    reason_code: null,
    tripped_by_principal_id: null,
    circuit_breaker_receipt: existing?.circuit_breaker_receipt
      ? deepClone(existing.circuit_breaker_receipt)
      : null,
    updated_at_tx: input.eval_tx,
    updated_at_ns: input.eval_time_ns,
  };

  deps.circuitBreakers.set(input.breaker_id, deepClone(breaker));

  deps.emitEvent({
    event_id: 'OC-EVT-CTRL-CIRCUIT-RESET',
    emission_guarantee: 'exactly-once-ledger',
    payload: deepClone(breaker),
  });

  return deepClone(breaker);
}
