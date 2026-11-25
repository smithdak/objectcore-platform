import { ComputeCanonicalDigest } from '@objectcore/crypto-proofs';
import type { IRDigest, SourceProvenance } from '@objectcore/ir-contracts';
import type { CanonicalValueAST, ContentDigest, DomainKind, HashAlg } from '@objectcore/tcb-contracts';

export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function deepClone<T>(value: T): T {
  return structuredClone(value);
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
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    deepFreeze(obj[key]);
  }
  return Object.freeze(value);
}

/** Convert an arbitrary JSON-like value into an NFC-normalized, key-sorted CanonicalValueAST. */
export function toCanonicalValue(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) {
    return null;
  }
  if (typeof value === 'boolean') {
    return value;
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      return 0;
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === 'string') {
    return value.normalize('NFC');
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalValue(item));
  }
  if (typeof value === 'object') {
    const out: Record<string, CanonicalValueAST> = {};
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const entry = record[key];
      if (entry !== undefined) {
        out[key.normalize('NFC')] = toCanonicalValue(entry);
      }
    }
    return out;
  }
  return String(value).normalize('NFC');
}

export function computeLiftDigest(
  value: unknown,
  domain: DomainKind = 'proof-node',
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalValue(value),
  });
}

export function convertIrDigestToContentDigest(
  digest: IRDigest,
  targetDomain: DomainKind = 'ir-bundle'
): ContentDigest {
  return {
    alg: digest.alg,
    domain: targetDomain,
    digest_hex: digest.digest_hex,
  };
}

export function convertContentDigestToIrDigest(
  digest: ContentDigest,
  targetDomain: 'ir-bundle' | 'ir-trace' | 'ir-blob' = 'ir-blob'
): IRDigest {
  return {
    alg: digest.alg,
    domain: targetDomain,
    digest_hex: digest.digest_hex,
  };
}

/**
 * Computes source_provenance_digest via S01::ComputeCanonicalDigest over the canonical
 * SourceProvenance record under registered S01::DomainKind "proof-node".
 */
export function computeSourceProvenanceDigest(
  provenance: SourceProvenance | undefined,
  fallbackContext: { ir_node_id: string; bundle_hash: IRDigest }
): ContentDigest {
  if (provenance) {
    return computeLiftDigest(provenance, 'proof-node');
  }
  return computeLiftDigest(
    {
      synthetic_provenance: true,
      ir_node_id: fallbackContext.ir_node_id,
      bundle_hash: fallbackContext.bundle_hash,
    },
    'proof-node'
  );
}

export function makeDeterministicId(prefix: string, seedValue: unknown, hexLen = 24): string {
  const digest = computeLiftDigest(seedValue, 'proof-node');
  return `${prefix}${digest.digest_hex.slice(0, hexLen)}`;
}

export function makeS02NodeId(kindSlug: string, key: unknown): string {
  const digest = computeLiftDigest({ kindSlug, key }, 'node');
  return `oc:s02:${kindSlug}:${digest.digest_hex.slice(0, 24)}`;
}

export function makeS02EdgeId(kindSlug: string, key: unknown): string {
  const digest = computeLiftDigest({ kindSlug, key }, 'edge');
  return `oc:s02:edge:${kindSlug}:${digest.digest_hex.slice(0, 24)}`;
}
