import {
  elideOcCtrExt001Defaults,
  type ExtensionManifest,
  type HotSwapState,
  type TcbRingTag,
} from '@objectcore/decision-contracts';
import {
  ComputeCanonicalDigest,
  isL0Package,
} from '@objectcore/tcb-kernel';
import type {
  CanonicalValueAST,
  ContentDigest,
  HashAlg,
} from '@objectcore/tcb-contracts';

const L0_EXTRA_IDENTIFIERS: ReadonlySet<string> = new Set([
  'S01',
  'OC-TCB-KERNEL',
  'oc-tcb-kernel',
  'L0-immutable-tcb',
]);

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Deep-clones plain JSON-compatible structures while stripping undefined properties. */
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

/** Returns true iff target_layer === 0 or target_ring === "L0-immutable-tcb". */
export function isL0Target(targetLayer: number, targetRing: TcbRingTag | string): boolean {
  return targetLayer === 0 || targetRing === 'L0-immutable-tcb';
}

/** Returns true iff an extension_id explicitly identifies a Layer-0 TCB package or subsystem. */
export function isL0ExtensionId(extensionId: string): boolean {
  if (typeof extensionId !== 'string') return false;
  const trimmed = extensionId.trim();
  return L0_EXTRA_IDENTIFIERS.has(trimmed) || isL0Package(trimmed);
}

/**
 * Computes the canonical ContentDigest ("proposal") over an ExtensionManifest body
 * (excluding manifest_digest and author_signature), applying Rule E2 default-elision
 * on _preservedExtensions: {}.
 */
export function computeExtensionManifestDigest(
  manifest: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const {
    manifest_digest: _md,
    author_signature: _as,
    ...rest
  } = manifest as ExtensionManifest;
  const elided = elideOcCtrExt001Defaults('ExtensionManifest', rest as Record<string, unknown>);
  return ComputeCanonicalDigest({
    alg,
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/**
 * Computes the canonical ContentDigest ("fsm-tx") over a HotSwapState body
 * (excluding state_digest).
 */
export function computeHotSwapStateDigest(
  state: Omit<HotSwapState, 'state_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { state_digest: _sd, ...rest } = state as HotSwapState;
  return ComputeCanonicalDigest({
    alg,
    domain: 'fsm-tx',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(rest),
  });
}
