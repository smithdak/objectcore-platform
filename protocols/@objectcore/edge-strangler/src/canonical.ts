import { ComputeCanonicalDigest } from '@objectcore/crypto-proofs';
import type {
  CdcSyncBatchReceipt,
  CompensationRecord,
  DecommissionAttestation,
  RollbackAttestation,
} from '@objectcore/protocol-contracts';
import type {
  AxisScope,
  CanonicalValueAST,
  ContentDigest,
  LatticeScopeDescriptor,
} from '@objectcore/tcb-contracts';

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
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    out[k] = deepClone(v);
  }
  return out as T;
}

export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Object.isFrozen(value)) {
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
      throw new Error(`Cannot canonicalize non-finite number: ${String(value)}`);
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

export function computeQueueDigest(records: readonly CompensationRecord[]): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'edge',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      kind: 'WriteCompensationQueue',
      records,
    }),
  });
}

export function computeBatchDigest(
  receipt: Omit<CdcSyncBatchReceipt, 'batch_digest'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(receipt),
  });
}

export function computeRollbackAttestationDigest(
  attestation: Omit<RollbackAttestation, 'attestation_digest'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'edge',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(attestation),
  });
}

export function computeDecommissionAttestationDigest(
  attestation: Omit<DecommissionAttestation, 'attestation_digest'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(attestation),
  });
}

function joinAxisScope(a: AxisScope, b: AxisScope): AxisScope {
  if (a.mode === 'ALL' || b.mode === 'ALL') {
    return { mode: 'ALL', values: [] };
  }
  const merged = new Set<string>([...a.values, ...b.values]);
  return {
    mode: 'EXACT_SET',
    values: [...merged].sort(compareUtf16),
  };
}

/**
 * Computes the minimal covering S01 LatticeScopeDescriptor across one or more
 * cohort scopes without importing S02 lattice-core (INV-CUTOVER-004).
 */
export function joinLatticeScopes(
  scopes: readonly LatticeScopeDescriptor[],
  fallback: LatticeScopeDescriptor
): LatticeScopeDescriptor {
  if (scopes.length === 0) {
    return deepClone(fallback);
  }
  let acc = deepClone(scopes[0]!);
  for (let i = 1; i < scopes.length; i++) {
    const next = scopes[i]!;
    acc = {
      brand: joinAxisScope(acc.brand, next.brand),
      region: joinAxisScope(acc.region, next.region),
      locale: joinAxisScope(acc.locale, next.locale),
      channel: joinAxisScope(acc.channel, next.channel),
    };
  }
  return acc;
}
