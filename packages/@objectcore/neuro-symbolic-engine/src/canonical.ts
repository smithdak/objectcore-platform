import type {
  AutonomyStateSnapshot,
  CausalEvalRegistrationReceipt,
  RankedActionScore,
  RankedDecisionDirective,
  RegisterCausalEvalInput,
  StructuralCausalModel,
  SymbolicActionVerdict,
  SymbolicGateResult,
  SymbolicVetoInvariant,
} from '@objectcore/decision-contracts';
import type { CanonicalValueAST, ContentDigest } from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';

/** Code-unit UTF-16 lexicographic comparator for canonical deterministic sorting. */
export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/** Recursively clone plain JSON/Canonical AST values cleanly. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    const v = (value as Record<string, unknown>)[key];
    if (v !== undefined) {
      out[key] = deepClone(v);
    }
  }
  return out as T;
}

/** Recursively freeze objects/arrays in place. */
export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    deepFreeze(record[key]);
  }
  return Object.freeze(value);
}

/** Convert an arbitrary JS structure into a canonical sorted-key CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number cannot be canonicalized: ${String(value)}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sortedKeys = Object.keys(record).sort(compareUtf16);
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of sortedKeys) {
      const prop = record[key];
      if (prop !== undefined) {
        out[key] = toCanonicalAst(prop);
      }
    }
    return out;
  }
  throw new Error(`Unsupported value type in canonical AST: ${typeof value}`);
}

/** Compute canonical digest for a SymbolicVetoInvariant. */
export function computeInvariantDigest(invariant: SymbolicVetoInvariant): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(invariant),
  });
}

/** Compute canonical gate_digest for a SymbolicGateResult body. */
export function computeSymbolicGateDigest(
  body: Omit<SymbolicGateResult, 'gate_digest'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body),
  });
}

/** Compute canonical digest for a StructuralCausalModel. */
export function computeCausalModelDigest(
  model: Omit<StructuralCausalModel, 'model_digest' | '_preservedExtensions'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(model),
  });
}

/** Compute canonical digest for a registered OC-REG-CAUSAL-EVAL evaluator. */
export function computeCausalEvaluatorDigest(
  input: Pick<
    RegisterCausalEvalInput,
    'evaluator_id' | 'semver' | 'estimator_kind' | 'requires_pii_free_context' | 'max_eval_steps' | 'author_principal'
  >
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(input),
  });
}

/** Compute canonical causal_trace_digest over model, topological order, context, seed, and scores. */
export function computeCausalTraceDigest(params: {
  model_digest: ContentDigest;
  topological_order: readonly string[];
  context_id: string;
  bucket_cohort_id: string;
  pii_scrubbed_attestation_digest: ContentDigest;
  evaluator_id: string;
  evaluator_digest: ContentDigest;
  seed_digest: ContentDigest;
  ranked_candidates: readonly RankedActionScore[];
}): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(params),
  });
}

/** Compute canonical directive_digest over RankedDecisionDirective body. */
export function computeDirectiveDigest(
  directive: Omit<RankedDecisionDirective, 'directive_digest' | 'engine_signature' | '_preservedExtensions'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(directive),
  });
}

/** Compute canonical snapshot_digest for an AutonomyStateSnapshot body. */
export function computeAutonomySnapshotDigest(
  snapshot: Omit<AutonomyStateSnapshot, 'snapshot_digest'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(snapshot),
  });
}

/** Compute canonical digest for a CausalEvalRegistrationReceipt body. */
export function computeEvalReceiptDigest(receipt: CausalEvalRegistrationReceipt): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(receipt),
  });
}

/** Sort SymbolicActionVerdicts deterministically by action_id. */
export function sortVerdicts(verdicts: readonly SymbolicActionVerdict[]): SymbolicActionVerdict[] {
  return [...verdicts].sort((a, b) => compareUtf16(a.action_id, b.action_id));
}
