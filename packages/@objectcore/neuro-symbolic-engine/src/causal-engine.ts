import { assertValidContentDigest } from '@objectcore/crypto-proofs';
import {
  CausalVariableRole_VARIANTS,
  type CandidateAction,
  type CausalModelCheckReport,
  type ComputeCausalDecisionInput,
  type ContextVector,
  type RankedActionScore,
  type RankedDecisionDirective,
  type RegisterCausalEvalInput,
  type StructuralCausalModel,
  type SymbolicGateResult,
} from '@objectcore/decision-contracts';
import type { AutonomyTier, BlastRadiusTier, ContentDigest } from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';
import {
  compareUtf16,
  computeCausalModelDigest,
  computeCausalTraceDigest,
  computeDirectiveDigest,
  deepClone,
  toCanonicalAst,
} from './canonical.js';
import { MAX_SOLVER_STEPS } from './symbolic-gate.js';
import { throwDecideError, type CausalEvaluatorRecord } from './types.js';

const CAUSAL_ROLES = new Set<string>(CausalVariableRole_VARIANTS);
const ESTIMATOR_KINDS = new Set<string>(['DOUBLY_ROBUST', 'CATE_UPLIFT', 'THOMPSON_SEEDED']);

const DISALLOWED_PII_KEYS = new Set<string>([
  'email',
  'email_address',
  'phone',
  'phone_number',
  'mobile',
  'mobile_number',
  'ssn',
  'social_security',
  'social_security_number',
  'passport',
  'passport_number',
  'drivers_license',
  'ip',
  'ip_address',
  'ipv4',
  'ipv6',
  'mac_address',
  'street_address',
  'home_address',
  'mailing_address',
  'full_name',
  'first_name',
  'last_name',
  'dob',
  'date_of_birth',
  'credit_card',
  'card_number',
  'iban',
  'bank_account',
  'user_id',
  'raw_user_id',
  'raw_email',
  'raw_phone',
  'pii',
  'raw_pii',
  'national_id',
  'tax_id',
]);

const EMAIL_PATTERN = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/;
const SSN_PATTERN = /\b\d{3}-\d{2}-\d{4}\b/;

const TIER_MAX_AUTONOMOUS_BLAST: Record<AutonomyTier, number> = {
  A0: 0, // NONE
  A1: 1, // Draft only; activation always requires signoff
  A2: 1, // LOW
  A3: 2, // MEDIUM
  A4: 3, // HIGH (CRITICAL = 4 always requires human quorum)
};

const BLAST_ORDER: Record<BlastRadiusTier, number> = {
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Pure Kahn topological validation confirming StructuralCausalModel DAG acyclicity
 * and valid variable roles (OC-CTR-DECIDE-002 ValidateCausalModel, INV-DECIDE-003).
 */
export function validateCausalModelPure(model: StructuralCausalModel): CausalModelCheckReport {
  if (!model || typeof model !== 'object') {
    throwDecideError('E_DECIDE_CAUSAL_MODEL_CYCLE', 'Missing StructuralCausalModel');
  }
  if (typeof model.model_id !== 'string' || model.model_id.length === 0) {
    throwDecideError('E_DECIDE_CAUSAL_MODEL_CYCLE', 'StructuralCausalModel.model_id must be non-empty');
  }
  if (!Array.isArray(model.variables) || model.variables.length === 0) {
    throwDecideError('E_DECIDE_CAUSAL_MODEL_CYCLE', 'StructuralCausalModel.variables must be non-empty');
  }
  if (typeof model.treatment_var !== 'string' || model.treatment_var.length === 0) {
    throwDecideError('E_DECIDE_CAUSAL_MODEL_CYCLE', 'StructuralCausalModel.treatment_var must be non-empty');
  }
  if (typeof model.outcome_var !== 'string' || model.outcome_var.length === 0) {
    throwDecideError('E_DECIDE_CAUSAL_MODEL_CYCLE', 'StructuralCausalModel.outcome_var must be non-empty');
  }
  if (
    !Number.isFinite(model.min_propensity_milli) ||
    model.min_propensity_milli < 0 ||
    model.min_propensity_milli > 1000
  ) {
    throwDecideError(
      'E_DECIDE_CAUSAL_MODEL_CYCLE',
      `Invalid min_propensity_milli: ${String(model.min_propensity_milli)}`
    );
  }

  const varByName = new Map<string, StructuralCausalModel['variables'][number]>();
  for (const v of model.variables) {
    if (!v || typeof v !== 'object' || typeof v.var_name !== 'string' || v.var_name.length === 0) {
      throwDecideError('E_DECIDE_CAUSAL_MODEL_CYCLE', 'CausalVariable missing var_name');
    }
    if (typeof v.role !== 'string' || !CAUSAL_ROLES.has(v.role)) {
      throwDecideError(
        'E_DECIDE_CAUSAL_MODEL_CYCLE',
        `Unsupported CausalVariableRole "${String(v.role)}" for "${v.var_name}"`
      );
    }
    if (varByName.has(v.var_name)) {
      throwDecideError(
        'E_DECIDE_CAUSAL_MODEL_CYCLE',
        `Duplicate CausalVariable "${v.var_name}" in StructuralCausalModel`
      );
    }
    if (!Array.isArray(v.parent_vars)) {
      throwDecideError(
        'E_DECIDE_CAUSAL_MODEL_CYCLE',
        `CausalVariable "${v.var_name}" parent_vars must be an array`
      );
    }
    varByName.set(v.var_name, v);
  }

  const treatmentVar = varByName.get(model.treatment_var);
  if (!treatmentVar || treatmentVar.role !== 'TREATMENT') {
    throwDecideError(
      'E_DECIDE_CAUSAL_MODEL_CYCLE',
      `treatment_var "${model.treatment_var}" must exist with role TREATMENT`
    );
  }
  const outcomeVar = varByName.get(model.outcome_var);
  if (!outcomeVar || outcomeVar.role !== 'OUTCOME') {
    throwDecideError(
      'E_DECIDE_CAUSAL_MODEL_CYCLE',
      `outcome_var "${model.outcome_var}" must exist with role OUTCOME`
    );
  }

  const inDegree = new Map<string, number>();
  const children = new Map<string, string[]>();
  for (const name of varByName.keys()) {
    inDegree.set(name, 0);
    children.set(name, []);
  }

  for (const v of model.variables) {
    const seenParents = new Set<string>();
    for (const parent of v.parent_vars) {
      if (typeof parent !== 'string' || !varByName.has(parent)) {
        throwDecideError(
          'E_DECIDE_CAUSAL_MODEL_CYCLE',
          `Dangling parent_vars reference "${String(parent)}" on variable "${v.var_name}"`
        );
      }
      if (parent === v.var_name) {
        throwDecideError(
          'E_DECIDE_CAUSAL_MODEL_CYCLE',
          `Self-loop cycle detected on causal variable "${v.var_name}"`
        );
      }
      if (!seenParents.has(parent)) {
        seenParents.add(parent);
        children.get(parent)!.push(v.var_name);
        inDegree.set(v.var_name, (inDegree.get(v.var_name) ?? 0) + 1);
      }
    }
  }

  // Deterministic Kahn topological sort with UTF-16 lexicographic tie-breaking
  const queue: string[] = [];
  for (const [name, deg] of inDegree.entries()) {
    if (deg === 0) {
      queue.push(name);
    }
  }
  queue.sort(compareUtf16);

  const topological_order: string[] = [];
  while (queue.length > 0) {
    const current = queue.shift()!;
    topological_order.push(current);
    const nextNodes = children.get(current) ?? [];
    for (const child of nextNodes) {
      const nextDeg = (inDegree.get(child) ?? 0) - 1;
      inDegree.set(child, nextDeg);
      if (nextDeg === 0) {
        queue.push(child);
        queue.sort(compareUtf16);
      }
    }
  }

  if (topological_order.length !== model.variables.length) {
    throwDecideError(
      'E_DECIDE_CAUSAL_MODEL_CYCLE',
      'Directed cycle detected in StructuralCausalModel DAG'
    );
  }

  let reportDigest: ContentDigest;
  try {
    assertValidContentDigest(model.model_digest);
    reportDigest = deepClone(model.model_digest);
  } catch {
    reportDigest = computeCausalModelDigest({
      model_id: model.model_id,
      semver: model.semver,
      variables: model.variables,
      treatment_var: model.treatment_var,
      outcome_var: model.outcome_var,
      min_propensity_milli: model.min_propensity_milli,
    });
  }

  return {
    acyclic: true,
    topological_order,
    model_digest: reportDigest,
  };
}

/** Validate a RegisterCausalEvalInput plugin registration request (INV-DECIDE-004, INV-DECIDE-008). */
export function validateCausalEvaluatorSpec(input: RegisterCausalEvalInput): void {
  if (!input || typeof input !== 'object') {
    throwDecideError('E_DECIDE_EVALUATOR_IMPURE', 'Missing RegisterCausalEvalInput');
  }
  if (typeof input.evaluator_id !== 'string' || input.evaluator_id.length === 0) {
    throwDecideError('E_DECIDE_EVALUATOR_IMPURE', 'evaluator_id must be a non-empty string');
  }
  if (typeof input.semver !== 'string' || input.semver.length === 0) {
    throwDecideError('E_DECIDE_EVALUATOR_IMPURE', 'semver must be a non-empty string');
  }
  if (typeof input.estimator_kind !== 'string' || !ESTIMATOR_KINDS.has(input.estimator_kind)) {
    throwDecideError(
      'E_DECIDE_EVALUATOR_IMPURE',
      `Unsupported estimator_kind: ${String(input.estimator_kind)}`
    );
  }
  if (input.requires_pii_free_context !== true) {
    throwDecideError(
      'E_DECIDE_EVALUATOR_IMPURE',
      'Causal evaluator must enforce requires_pii_free_context === true'
    );
  }
  if (
    !Number.isSafeInteger(input.max_eval_steps) ||
    input.max_eval_steps < 1 ||
    input.max_eval_steps > MAX_SOLVER_STEPS
  ) {
    throwDecideError(
      'E_DECIDE_EVALUATOR_IMPURE',
      `max_eval_steps (${String(input.max_eval_steps)}) must be in [1, ${MAX_SOLVER_STEPS}]`
    );
  }
}

function scanForPii(value: unknown, path: string): void {
  if (typeof value === 'string') {
    if (EMAIL_PATTERN.test(value) || SSN_PATTERN.test(value)) {
      throwDecideError(
        'E_DECIDE_PII_CONTAMINATION',
        `Raw PII pattern detected in ContextVector at "${path}"`
      );
    }
    return;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanForPii(value[i], `${path}[${i}]`);
    }
    return;
  }
  if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) {
      const normalized = k.trim().toLowerCase();
      if (DISALLOWED_PII_KEYS.has(normalized)) {
        throwDecideError(
          'E_DECIDE_PII_CONTAMINATION',
          `Disallowed raw PII field "${k}" detected in ContextVector`
        );
      }
      scanForPii(v, `${path}.${k}`);
    }
  }
}

/** Validate zero-PII attestation and payload hygiene on ContextVector (INV-DECIDE-004). */
export function validatePiiFreeContext(context: ContextVector): void {
  if (!context || typeof context !== 'object') {
    throwDecideError('E_DECIDE_PII_CONTAMINATION', 'Missing ContextVector');
  }
  if (typeof context.context_id !== 'string' || context.context_id.length === 0) {
    throwDecideError('E_DECIDE_PII_CONTAMINATION', 'ContextVector.context_id must be non-empty');
  }
  if (typeof context.bucket_cohort_id !== 'string' || context.bucket_cohort_id.length === 0) {
    throwDecideError(
      'E_DECIDE_PII_CONTAMINATION',
      'ContextVector.bucket_cohort_id must be a non-empty cohort identifier'
    );
  }
  assertValidContentDigest(context.pii_scrubbed_attestation_digest, 'E_DECIDE_PII_CONTAMINATION');
  if (/^0{64}$/.test(context.pii_scrubbed_attestation_digest.digest_hex)) {
    throwDecideError(
      'E_DECIDE_PII_CONTAMINATION',
      'ContextVector.pii_scrubbed_attestation_digest cannot be null/zeroed'
    );
  }
  if (!isRecord(context.pii_free_features)) {
    throwDecideError(
      'E_DECIDE_PII_CONTAMINATION',
      'ContextVector.pii_free_features must be a plain object'
    );
  }
  scanForPii(context.pii_free_features, 'pii_free_features');
}

/**
 * Verify symbolic gate integrity prior to causal ranking (INV-DECIDE-001 / INV-SYS-006):
 * zero vetoed action may ever enter causal scoring.
 */
export function verifySymbolicGateIntegrity(gateResult: SymbolicGateResult): void {
  if (!gateResult || typeof gateResult !== 'object') {
    throwDecideError('E_DECIDE_SYMBOLIC_VETO', 'Missing SymbolicGateResult');
  }
  assertValidContentDigest(gateResult.gate_digest, 'E_DECIDE_SYMBOLIC_VETO');
  if (
    !Array.isArray(gateResult.admitted_actions) ||
    !Array.isArray(gateResult.vetoed_action_ids) ||
    !Array.isArray(gateResult.verdicts)
  ) {
    throwDecideError('E_DECIDE_SYMBOLIC_VETO', 'Malformed SymbolicGateResult structure');
  }

  const vetoedSet = new Set(gateResult.vetoed_action_ids);
  const verdictById = new Map(gateResult.verdicts.map((v) => [v.action_id, v]));

  for (const action of gateResult.admitted_actions) {
    if (vetoedSet.has(action.action_id)) {
      throwDecideError(
        'E_DECIDE_SYMBOLIC_VETO',
        `Symbolic veto violation: action "${action.action_id}" is present in vetoed_action_ids`
      );
    }
    const v = verdictById.get(action.action_id);
    if (
      v &&
      (!v.feasible || v.lexicographic_rank_flag === 0 || v.violated_invariant_ids.length > 0)
    ) {
      throwDecideError(
        'E_DECIDE_SYMBOLIC_VETO',
        `Symbolic veto violation: action "${action.action_id}" has non-feasible symbolic verdict`
      );
    }
  }

  if (gateResult.admitted_actions.length === 0) {
    throwDecideError(
      'E_DECIDE_ALL_ACTIONS_VETOED',
      'All candidate actions were vetoed by the symbolic gate'
    );
  }
}

function deriveSeededU32Pair(seedDigest: ContentDigest, label: string, payload: unknown): [number, number] {
  const digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      seed_digest: seedDigest,
      label,
      payload,
    }),
  });
  const u1 = Number.parseInt(digest.digest_hex.slice(0, 8), 16) >>> 0;
  const u2 = Number.parseInt(digest.digest_hex.slice(8, 16), 16) >>> 0;
  return [u1, u2];
}

function seededNormal(seedDigest: ContentDigest, label: string, payload: unknown): number {
  const [u1Raw, u2Raw] = deriveSeededU32Pair(seedDigest, label, payload);
  // Map to (0, 1] safely to avoid log(0)
  const u1 = (u1Raw + 1) / 4294967297;
  const u2 = u2Raw / 4294967296;
  return Math.sqrt(-2 * Math.log(u1)) * Math.cos(2 * Math.PI * u2);
}

function summarizeNumericFeatures(features: Record<string, unknown>): number {
  let acc = 0;
  for (const [key, val] of Object.entries(features)) {
    if (typeof val === 'number' && Number.isFinite(val)) {
      acc += val;
    } else if (typeof val === 'boolean') {
      acc += val ? 1 : -1;
    } else if (typeof val === 'string') {
      acc += (key.length + val.length) * 0.1;
    }
  }
  return acc;
}

function estimatePropensityMilli(
  action: CandidateAction,
  context: ContextVector,
  seedDigest: ContentDigest
): number {
  const explicit = action.payload.propensity_milli;
  if (typeof explicit === 'number' && Number.isFinite(explicit)) {
    return Math.max(0, Math.min(1000, Math.round(explicit)));
  }
  const [u] = deriveSeededU32Pair(seedDigest, 'propensity', {
    action_id: action.action_id,
    action_kind: action.action_kind,
    cohort: context.bucket_cohort_id,
    features: context.pii_free_features,
  });
  // Deterministic covariate-modulated propensity in [150, 850]
  const featShift = Math.round(Math.tanh(summarizeNumericFeatures(context.pii_free_features) / 100) * 100);
  const base = 150 + (u % 701);
  return Math.max(100, Math.min(900, base + featShift));
}

function readNumericHint(payload: Record<string, unknown>, keys: readonly string[]): number | null {
  for (const k of keys) {
    const v = payload[k];
    if (typeof v === 'number' && Number.isFinite(v)) {
      return v;
    }
  }
  return null;
}

function scoreAdmittedCandidate(params: {
  action: CandidateAction;
  model: StructuralCausalModel;
  topologicalOrder: readonly string[];
  context: ContextVector;
  evaluator: CausalEvaluatorRecord;
  seedDigest: ContentDigest;
  snapshotDigest: ContentDigest;
}): RankedActionScore {
  const { action, model, topologicalOrder, context, evaluator, seedDigest, snapshotDigest } = params;

  const propensity_milli = estimatePropensityMilli(action, context, seedDigest);
  if (propensity_milli < model.min_propensity_milli) {
    throwDecideError(
      'E_DECIDE_CAUSAL_POSITIVITY_VIOLATION',
      `Action "${action.action_id}" propensity_milli=${propensity_milli} < min_propensity_milli=${model.min_propensity_milli}`
    );
  }

  const seedPayload = {
    action_id: action.action_id,
    action_kind: action.action_kind,
    payload: action.payload,
    cohort: context.bucket_cohort_id,
    features: context.pii_free_features,
    model_digest: model.model_digest,
    evaluator_digest: evaluator.evaluator_digest,
    snapshot_digest: snapshotDigest,
  };

  const priorBps = readNumericHint(action.payload, ['prior_uplift_bps', 'cate_bps', 'expected_uplift_bps', 'reward_bps']);
  const featSummary = summarizeNumericFeatures(context.pii_free_features);
  const [u1] = deriveSeededU32Pair(seedDigest, `${evaluator.estimator_kind}:${action.action_id}`, seedPayload);
  const z = seededNormal(seedDigest, `z:${evaluator.estimator_kind}:${action.action_id}`, seedPayload);

  let expected_uplift_bps: number;
  let halfWidthBps: number;

  if (evaluator.estimator_kind === 'DOUBLY_ROBUST') {
    const muHat = priorBps ?? Math.round((u1 % 800) - 100 + Math.tanh(featSummary / 50) * 150);
    const residual = Math.round(z * 40);
    const ipwAdjustment = Math.round((residual * 1000) / Math.max(propensity_milli, 1));
    expected_uplift_bps = Math.trunc(muHat + ipwAdjustment * 0.25);
    halfWidthBps = Math.max(25, Math.round(30000 / Math.max(propensity_milli, 50)));
  } else if (evaluator.estimator_kind === 'CATE_UPLIFT') {
    const dagDepthWeight = topologicalOrder.length * 12;
    const base = priorBps ?? Math.round(((u1 % 900) - 150) + dagDepthWeight + featSummary * 0.5);
    expected_uplift_bps = Math.trunc(base + Math.round(z * 15));
    halfWidthBps = Math.max(20, Math.round(120 + 10000 / Math.max(propensity_milli, 100)));
  } else {
    // THOMPSON_SEEDED: bounded stochastic posterior draw purely from seed_digest
    const alpha = readNumericHint(action.payload, ['alpha']) ?? 2 + (u1 % 15);
    const beta = readNumericHint(action.payload, ['beta']) ?? 2 + ((u1 >>> 8) % 15);
    const meanBps = priorBps ?? Math.round(((alpha / (alpha + beta)) - 0.35) * 1000);
    const stdBps = Math.max(30, Math.round(450 / Math.sqrt(alpha + beta)));
    expected_uplift_bps = Math.trunc(meanBps + z * stdBps);
    halfWidthBps = Math.round(1.96 * stdBps);
  }

  return {
    action_id: action.action_id,
    expected_uplift_bps,
    ci_low_bps: expected_uplift_bps - halfWidthBps,
    ci_high_bps: expected_uplift_bps + halfWidthBps,
    propensity_milli,
    lexicographic_feasible: true,
    estimated_blast_radius: action.estimated_blast_radius,
  };
}

/**
 * Pure deterministic causal decision computation over symbolically admitted actions
 * (OC-CTR-DECIDE-002 ComputeCausalDecision).
 */
export function computeCausalDecisionLogic(
  input: ComputeCausalDecisionInput,
  evaluator: CausalEvaluatorRecord
): RankedDecisionDirective {
  verifySymbolicGateIntegrity(input.symbolic_gate_result);
  validatePiiFreeContext(input.context);
  assertValidContentDigest(input.seed_digest, 'E_DECIDE_EVALUATOR_IMPURE');

  const modelReport = validateCausalModelPure(input.causal_model);

  const scored = input.symbolic_gate_result.admitted_actions.map((action) =>
    scoreAdmittedCandidate({
      action,
      model: input.causal_model,
      topologicalOrder: modelReport.topological_order,
      context: input.context,
      evaluator,
      seedDigest: input.seed_digest,
      snapshotDigest: input.autonomy_snapshot.snapshot_digest,
    })
  );

  // Deterministic ranking: highest uplift, then highest lower CI, then UTF-16 action_id
  scored.sort((a, b) => {
    if (a.expected_uplift_bps !== b.expected_uplift_bps) {
      return b.expected_uplift_bps - a.expected_uplift_bps;
    }
    if (a.ci_low_bps !== b.ci_low_bps) {
      return b.ci_low_bps - a.ci_low_bps;
    }
    return compareUtf16(a.action_id, b.action_id);
  });

  const selected = scored[0];
  const fallback = scored.length > 1 ? scored[1] : scored[0];
  const effectiveTier = input.autonomy_snapshot.effective_tier;
  const maxAutoBlast = TIER_MAX_AUTONOMOUS_BLAST[effectiveTier];
  const requiresHumanSignoff =
    effectiveTier === 'A0' ||
    effectiveTier === 'A1' ||
    BLAST_ORDER[selected.estimated_blast_radius] > maxAutoBlast;

  const causalTraceDigest = computeCausalTraceDigest({
    model_digest: modelReport.model_digest,
    topological_order: modelReport.topological_order,
    context_id: input.context.context_id,
    bucket_cohort_id: input.context.bucket_cohort_id,
    pii_scrubbed_attestation_digest: input.context.pii_scrubbed_attestation_digest,
    evaluator_id: evaluator.evaluator_id,
    evaluator_digest: evaluator.evaluator_digest,
    seed_digest: input.seed_digest,
    ranked_candidates: scored,
  });

  const directiveId = `dir-${causalTraceDigest.digest_hex.slice(0, 16)}`;
  const txCommitHash = input.symbolic_gate_result.gate_digest;

  const directiveBody = {
    directive_id: directiveId,
    tx_commit_hash: txCommitHash,
    target_coord: deepClone(input.context.target_coord),
    selected_action_id: selected.action_id,
    ranked_candidates: scored,
    fallback_action_id: fallback.action_id,
    effective_autonomy_tier: effectiveTier,
    requires_human_signoff: requiresHumanSignoff,
    seed_digest: deepClone(input.seed_digest),
    causal_trace_digest: causalTraceDigest,
    engine_principal: deepClone(input.engine_principal),
  };

  return {
    ...directiveBody,
    directive_digest: computeDirectiveDigest(directiveBody),
    engine_signature: deepClone(input.engine_signature),
  };
}
