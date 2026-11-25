import {
  elideOcCtrFsm001Defaults,
  elideOcCtrFsm002Defaults,
  type CustomGuardSpec,
  type StatechartSpec,
  type TransitionReceipt,
} from '@objectcore/graph-contracts';
import type { CanonicalValueAST, ContentDigest, ProofKind } from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';

export const GENESIS_HASH: ContentDigest = Object.freeze({
  alg: 'blake3-256',
  domain: 'fsm-tx',
  digest_hex: '0'.repeat(64),
});

export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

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

export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number ${String(value)} cannot be canonicalized`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item === undefined ? null : item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16);
    const out: Record<string, CanonicalValueAST> = {};
    for (const k of keys) {
      const v = record[k];
      if (v !== undefined) {
        out[k] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

export function computeSpecDigest(spec: StatechartSpec): ContentDigest {
  const elided = elideOcCtrFsm001Defaults('StatechartSpec', spec as unknown as Record<string, unknown>);
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'fsm-spec',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

export function computeCustomGuardDigest(spec: CustomGuardSpec): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'fsm-spec',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      custom_guard_id: spec.custom_guard_id,
      semver: spec.semver,
      guard_ast: spec.guard_ast,
      declared_read_attributes: [...spec.declared_read_attributes],
      max_eval_steps: spec.max_eval_steps,
      author_principal: spec.author_principal,
    }),
  });
}

export function computeEventDigest(eventType: string, payload: Record<string, unknown>): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'fsm-tx',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      event_type: eventType,
      event_payload: payload,
    }),
  });
}

export function computeGuardEvaluationDigest(params: {
  guard_id: string;
  passed: boolean;
  eval_time_ns: number;
  proof_receipt_hashes: readonly ContentDigest[];
  quorum_attestation_hashes: readonly ContentDigest[];
  collected_signers: readonly string[];
}): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'fsm-tx',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(params),
  });
}

export type TransitionReceiptBody = Omit<TransitionReceipt, 'receipt_hash'>;

export function computeTransitionReceiptHash(body: TransitionReceiptBody): ContentDigest {
  const elided = elideOcCtrFsm002Defaults(
    'TransitionReceipt',
    body as unknown as Record<string, unknown>
  );
  delete elided.receipt_hash;
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'fsm-tx',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

export function computeSimulationReceiptDigest(params: {
  instance_id: string;
  would_succeed: boolean;
  from_config: readonly string[];
  predicted_to_config: readonly string[];
  missing_proof_kinds: readonly ProofKind[];
  rejection_code: string | null;
  eval_time_ns: number;
}): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'fsm-tx',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(params),
  });
}
