import {
  elideOcCtrGov001Defaults,
  type ApprovalRequest,
  type AutonomyBudget,
  type BudgetEvaluationInput,
  type BudgetVerdictKind,
  type ConstitutionalPolicyContract,
  type EmergencyFreezeReceipt,
  type OutcomeTelemetryEvent,
} from '@objectcore/company-contracts';
import { ComputeCanonicalDigest } from '@objectcore/crypto-proofs';
import { createDefaultProofVerifierIdentity } from '@objectcore/proof-verifier';
import type {
  CanonicalValueAST,
  ContentDigest,
  HashAlg,
  PrincipalId,
} from '@objectcore/tcb-contracts';

export type AutonomyBudgetBody = Omit<AutonomyBudget, 'budget_digest'>;

export type ConstitutionalPolicyBody = Omit<
  ConstitutionalPolicyContract,
  'policy_digest' | 'quorum_attestation'
>;

export type EmergencyFreezeReceiptBody = Omit<EmergencyFreezeReceipt, 'receipt_digest'>;

export type OutcomeTelemetryEventBody = Omit<
  OutcomeTelemetryEvent,
  'event_digest' | 'producer_signature'
>;

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Converts an arbitrary JSON-compatible value into a canonically sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const v = record[key];
      if (v !== undefined) {
        out[key] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

/** Deep-clones plain JSON-compatible structures. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== undefined) {
      out[k] = deepClone(v);
    }
  }
  return out as T;
}

/** Computes canonical ContentDigest over a ConstitutionalPolicyContract body (domain: 'admission'). */
export function computePolicyContractDigest(
  policy: ConstitutionalPolicyBody,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const rawBody: Record<string, unknown> = {
    policy_id: policy.policy_id,
    m_of_n_threshold: policy.m_of_n_threshold,
    eligible_root_count_n: policy.eligible_root_count_n,
    root_key_set: policy.root_key_set,
    role_bindings: policy.role_bindings,
    immutable_l0_packages: policy.immutable_l0_packages,
    emergency_frozen: policy.emergency_frozen,
    ...(policy._preservedExtensions !== undefined
      ? { _preservedExtensions: policy._preservedExtensions }
      : {}),
  };
  const elided = elideOcCtrGov001Defaults('ConstitutionalPolicyContract', rawBody);
  return ComputeCanonicalDigest({
    alg,
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical ContentDigest over an AutonomyBudget body (domain: 'proposal'). */
export function computeAutonomyBudgetDigest(
  budget: AutonomyBudgetBody,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const rawBody: Record<string, unknown> = {
    budget_id: budget.budget_id,
    team_id: budget.team_id,
    lattice_scope: budget.lattice_scope,
    max_autonomy_tier: budget.max_autonomy_tier,
    max_blast_radius_tier: budget.max_blast_radius_tier,
    max_impact_score_bps: budget.max_impact_score_bps,
    max_daily_compute_usd_cents: budget.max_daily_compute_usd_cents,
    max_daily_external_spend_usd_cents: budget.max_daily_external_spend_usd_cents,
    max_concurrent_speculative_branches: budget.max_concurrent_speculative_branches,
    min_neurosymbolic_confidence_bps: budget.min_neurosymbolic_confidence_bps,
    required_quorum_m: budget.required_quorum_m,
    mandatory_hmc_actions: [...budget.mandatory_hmc_actions],
    effective_tx: budget.effective_tx,
    ...(budget._preservedExtensions !== undefined
      ? { _preservedExtensions: budget._preservedExtensions }
      : {}),
  };
  const elided = elideOcCtrGov001Defaults('AutonomyBudget', rawBody);
  return ComputeCanonicalDigest({
    alg,
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical ContentDigest over an ApprovalRequest (domain: 'proposal'). */
export function computeApprovalRequestDigest(
  request: ApprovalRequest,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const elided = elideOcCtrGov001Defaults(
    'ApprovalRequest',
    request as unknown as Record<string, unknown>
  );
  return ComputeCanonicalDigest({
    alg,
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical ContentDigest for TriggerEmergencyFreeze signing and quorum reset (domain: 'admission'). */
export function computeEmergencyFreezeActionDigest(
  params: {
    policy_id: string;
    target_frozen_state: boolean;
    reason_code: string;
    now_tx: number;
  },
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      policy_id: params.policy_id,
      target_frozen_state: params.target_frozen_state,
      reason_code: params.reason_code,
      now_tx: params.now_tx,
    }),
  });
}

/** Computes canonical ContentDigest over an EmergencyFreezeReceipt body (domain: 'admission'). */
export function computeEmergencyFreezeReceiptDigest(
  receipt: EmergencyFreezeReceiptBody,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(receipt),
  });
}

/**
 * Computes canonical ContentDigest over an OutcomeTelemetryEvent body
 * using domain: 'memory-trace' as specified by OC-CTR-GOV-001 (S21).
 */
export function computeOutcomeTelemetryEventDigest(
  event: OutcomeTelemetryEventBody,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const rawBody: Record<string, unknown> = {
    event_id: event.event_id,
    team_id: event.team_id,
    outcome_kind: event.outcome_kind,
    target_branch_id: event.target_branch_id,
    lattice_scope: event.lattice_scope,
    autonomy_tier: event.autonomy_tier,
    blast_radius_tier: event.blast_radius_tier,
    proof_bundle_verification: event.proof_bundle_verification,
    memory_class: event.memory_class,
    memory_id: event.memory_id,
    metrics_map_digest: event.metrics_map_digest,
    success: event.success,
    recorded_at_tx: event.recorded_at_tx,
    recorded_at_ns: event.recorded_at_ns,
    producer_principal: event.producer_principal,
    ...(event._preservedExtensions !== undefined
      ? { _preservedExtensions: event._preservedExtensions }
      : {}),
  };
  const elided = elideOcCtrGov001Defaults('OutcomeTelemetryEvent', rawBody);
  return ComputeCanonicalDigest({
    alg,
    domain: 'memory-trace',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical artifact digest bound into EvaluateAutonomyBudget's policy_proof ProofReceipt. */
export function computeBudgetEvaluationArtifactDigest(
  input: BudgetEvaluationInput,
  verdict: BudgetVerdictKind,
  requiresHmcEscalation: boolean,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      policy_id: input.policy.policy_id,
      emergency_frozen: input.policy.emergency_frozen,
      budget_id: input.autonomy_budget.budget_id,
      budget_digest: input.autonomy_budget.budget_digest,
      team_id: input.autonomy_budget.team_id,
      proposer_principal_id: input.proposer_principal_id,
      action_class: input.action_class,
      requested_autonomy_tier: input.requested_autonomy_tier,
      computed_blast_radius_tier: input.computed_blast_radius_tier,
      neurosymbolic_confidence_bps: input.neurosymbolic_confidence_bps,
      budget_delta: input.budget_delta,
      subject_digest: input.subject_digest,
      verdict,
      requires_hmc_escalation: requiresHmcEscalation,
      now_tx: input.now_tx,
    }),
  });
}

/**
 * Returns a deterministic SYSTEM_KERNEL PrincipalId + Ed25519 private keypair
 * for signing EvaluateAutonomyBudget policy_proof receipts when no custom verifier key is provided.
 */
export function createDefaultGovernanceVerifierIdentity(
  trustAnchorDigest?: ContentDigest
): {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
} {
  return createDefaultProofVerifierIdentity(trustAnchorDigest);
}
