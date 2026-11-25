import { ComputeIRBundleHash } from '@objectcore/canonical-ir';
import { formatContentDigestUrn } from '@objectcore/crypto-proofs';
import type { LatticeCoord } from '@objectcore/graph-contracts';
import type { IRBundle, IRChunk } from '@objectcore/ir-contracts';
import { findPiiViolation } from '@objectcore/memory-ledger';
import type { ContentDigest, LatticeScopeDescriptor } from '@objectcore/tcb-contracts';

/** Deep-clones plain JSON-compatible structures. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    out[key] = deepClone((value as Record<string, unknown>)[key]);
  }
  return out as T;
}

/** Recursively freezes plain JSON-compatible structures for immutable event emission. */
export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
  } else {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      deepFreeze((value as Record<string, unknown>)[key]);
    }
  }
  return Object.freeze(value);
}

function resolveAxisCoordValue(mode: 'ALL' | 'EXACT_SET', values: readonly string[]): string {
  if (mode === 'EXACT_SET' && values.length === 1) {
    return values[0] ?? '*';
  }
  return '*';
}

/** Projects an S01 4D BRLC LatticeScopeDescriptor to a representative S02 LatticeCoord. */
export function latticeScopeToCoord(scope: LatticeScopeDescriptor): LatticeCoord {
  return {
    brand: resolveAxisCoordValue(scope.brand.mode, scope.brand.values),
    region: resolveAxisCoordValue(scope.region.mode, scope.region.values),
    locale: resolveAxisCoordValue(scope.locale.mode, scope.locale.values),
    channel: resolveAxisCoordValue(scope.channel.mode, scope.channel.values),
  };
}

/** Deduplicates ContentDigest[] by canonical URN while preserving insertion order. */
export function dedupContentDigests(digests: readonly ContentDigest[]): ContentDigest[] {
  const seen = new Set<string>();
  const out: ContentDigest[] = [];
  for (const d of digests) {
    const urn = formatContentDigestUrn(d);
    if (!seen.has(urn)) {
      seen.add(urn);
      out.push(deepClone(d));
    }
  }
  return out;
}

/** Folds one or more paginated S11 IRChunks into a single canonical IRBundle. */
export function foldIRBundleChunks(chunks: readonly IRChunk[], adapterId: string): IRBundle {
  if (chunks.length === 0) {
    throw new Error('Cannot fold empty IRChunk array');
  }
  if (chunks.length === 1) {
    return deepClone(chunks[0]!.partial_bundle);
  }
  const first = chunks[0]!.partial_bundle;
  const last = chunks[chunks.length - 1]!.partial_bundle;
  const merged: IRBundle = {
    bundle_hash: deepClone(last.bundle_hash),
    ir_version: first.ir_version,
    adapter_id: adapterId || first.adapter_id,
    snapshot_epoch: deepClone(last.snapshot_epoch),
    fidelity_tier: first.fidelity_tier,
    schemas: [],
    entities: [],
    compositions: [],
    experience_policies: [],
    workflows: [],
    routes: {
      table_id: first.routes.table_id,
      host_bindings: [],
      entries: [],
      unknown_fields: {},
    },
    assets: [],
    identity_policies: [],
    side_effects: [],
    provenance_index: {},
    dangling_refs: [],
    unknown_extensions: {},
  };

  for (const chunk of chunks) {
    const b = chunk.partial_bundle;
    merged.schemas.push(...deepClone(b.schemas));
    merged.entities.push(...deepClone(b.entities));
    merged.compositions.push(...deepClone(b.compositions));
    merged.experience_policies.push(...deepClone(b.experience_policies));
    merged.workflows.push(...deepClone(b.workflows));
    merged.routes.host_bindings.push(...deepClone(b.routes.host_bindings));
    merged.routes.entries.push(...deepClone(b.routes.entries));
    Object.assign(merged.routes.unknown_fields, deepClone(b.routes.unknown_fields));
    merged.assets.push(...deepClone(b.assets));
    merged.identity_policies.push(...deepClone(b.identity_policies));
    merged.side_effects.push(...deepClone(b.side_effects));
    Object.assign(merged.provenance_index, deepClone(b.provenance_index));
    merged.dangling_refs.push(...deepClone(b.dangling_refs));
    Object.assign(merged.unknown_extensions, deepClone(b.unknown_extensions));
  }

  merged.bundle_hash = ComputeIRBundleHash({
    alg: first.bundle_hash.alg,
    bundle: merged,
  });
  return merged;
}

const URL_PATTERN = /https?:\/\/[^\s"'`]+/i;
const CREDENTIAL_KEY_PATTERN = /(?:password|passwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token|private[_-]?key|auth[_-]?secret|bearer)/i;
const BEARER_VALUE_PATTERN = /\bbearer\s+[a-z0-9._-]{8,}/i;
const EMAIL_PATTERN = /[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/i;

/**
 * Defense-in-depth scanner verifying anonymized lessons contain zero PII,
 * tenant identifiers, source URLs, or credentials (INV-DELIV-006).
 */
export function scanForTenantOrPiiLeakage(
  value: unknown,
  forbiddenTenantId?: string,
  path = 'payload'
): string | null {
  const s08Violation = findPiiViolation(value, path);
  if (s08Violation) {
    return s08Violation;
  }
  if (typeof value === 'string') {
    if (forbiddenTenantId && forbiddenTenantId.length > 0 && value.includes(forbiddenTenantId)) {
      return `${path} leaks tenant identifier "${forbiddenTenantId}"`;
    }
    if (URL_PATTERN.test(value)) {
      return `${path} contains source URL`;
    }
    if (BEARER_VALUE_PATTERN.test(value)) {
      return `${path} contains bearer credential`;
    }
    if (EMAIL_PATTERN.test(value)) {
      return `${path} contains email address`;
    }
    return null;
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      const hit = scanForTenantOrPiiLeakage(value[i], forbiddenTenantId, `${path}[${i}]`);
      if (hit) return hit;
    }
    return null;
  }
  if (value !== null && typeof value === 'object') {
    for (const key of Object.keys(value as Record<string, unknown>)) {
      if (CREDENTIAL_KEY_PATTERN.test(key)) {
        return `${path}.${key} exposes forbidden credential key`;
      }
      if (forbiddenTenantId && forbiddenTenantId.length > 0 && key.includes(forbiddenTenantId)) {
        return `${path}.${key} leaks tenant identifier "${forbiddenTenantId}"`;
      }
      const hit = scanForTenantOrPiiLeakage(
        (value as Record<string, unknown>)[key],
        forbiddenTenantId,
        `${path}.${key}`
      );
      if (hit) return hit;
    }
  }
  return null;
}
