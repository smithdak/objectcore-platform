import { ComputeCanonicalDigest, formatContentDigestUrn } from '@objectcore/crypto-proofs';
import type { CanonicalValueAST, ContentDigest, DomainKind } from '@objectcore/tcb-contracts';
import {
  elideOcCtrGraph001Defaults,
  type CanonicalMap,
  type HyperEdge,
  type HyperNode,
  type NodeRef,
  type ProvenanceTrace,
} from '@objectcore/graph-contracts';

/** UTF-16 code unit lexicographical comparator (RFC 8785 §3.2.3). */
export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Recursively converts an arbitrary JSON-compatible value into a sorted CanonicalValueAST,
 * omitting `undefined` object properties.
 */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => (item === undefined ? null : toCanonicalAst(item)));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const sorted: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const prop = record[key];
      if (prop !== undefined) {
        sorted[key] = toCanonicalAst(prop);
      }
    }
    return sorted;
  }
  return String(value);
}

/** Canonical string key for a ContentDigest. */
export function digestKey(digest: ContentDigest): string {
  return formatContentDigestUrn(digest);
}

/** Deterministic comparator for two ContentDigests. */
export function compareDigests(a: ContentDigest, b: ContentDigest): number {
  return compareUtf16(digestKey(a), digestKey(b));
}

/** Deduplicate and canonically sort an array of ContentDigests. */
export function dedupAndSortDigests(digests: readonly ContentDigest[]): ContentDigest[] {
  const seen = new Map<string, ContentDigest>();
  for (const d of digests) {
    const key = digestKey(d);
    if (!seen.has(key)) {
      seen.set(key, d);
    }
  }
  return [...seen.entries()]
    .sort(([ka], [kb]) => compareUtf16(ka, kb))
    .map(([, d]) => d);
}

/** Compute a blake3-256 OC-CANON-JSON-v1 ContentDigest over any canonicalizable value. */
export function computeGraphDigest(domain: DomainKind, value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(value),
  });
}

/** Canonically sort a HyperNode's payload and elide defaults for hashing. */
export function canonicalizeNodeForDigest(node: HyperNode): CanonicalValueAST {
  return toCanonicalAst(elideOcCtrGraph001Defaults('HyperNode', node as unknown as Record<string, unknown>));
}

/** Canonically sort a HyperEdge's participants (RoleName ASC, node_id ASC, pinned_assertion_id ASC). */
export function sortEdgeParticipants(
  participants: Record<string, NodeRef[]>
): Record<string, NodeRef[]> {
  const out: Record<string, NodeRef[]> = {};
  for (const role of Object.keys(participants).sort(compareUtf16)) {
    const refs = [...(participants[role] ?? [])].sort((a, b) => {
      const idCmp = compareUtf16(a.node_id, b.node_id);
      if (idCmp !== 0) return idCmp;
      const pa = a.pinned_assertion_id ? digestKey(a.pinned_assertion_id) : '';
      const pb = b.pinned_assertion_id ? digestKey(b.pinned_assertion_id) : '';
      return compareUtf16(pa, pb);
    });
    out[role] = refs;
  }
  return out;
}

/** Canonically sort HyperNodes by (node_id ASC, valid_from_ns ASC, assertion_id ASC). */
export function sortResolvedNodes(nodes: readonly HyperNode[]): HyperNode[] {
  return [...nodes].sort((a, b) => {
    const idCmp = compareUtf16(a.node_id, b.node_id);
    if (idCmp !== 0) return idCmp;
    const validCmp = a.valid_window.valid_from_ns - b.valid_window.valid_from_ns;
    if (validCmp !== 0) return validCmp;
    return compareDigests(a.assertion_id, b.assertion_id);
  });
}

/** Canonically sort HyperEdges by (edge_id ASC, valid_from_ns ASC, assertion_id ASC) with sorted participants. */
export function sortResolvedEdges(edges: readonly HyperEdge[]): HyperEdge[] {
  return [...edges]
    .map((edge) => ({
      ...edge,
      participants: sortEdgeParticipants(edge.participants),
    }))
    .sort((a, b) => {
      const idCmp = compareUtf16(a.edge_id, b.edge_id);
      if (idCmp !== 0) return idCmp;
      const validCmp = a.valid_window.valid_from_ns - b.valid_window.valid_from_ns;
      if (validCmp !== 0) return validCmp;
      return compareDigests(a.assertion_id, b.assertion_id);
    });
}

/** Canonically sort ProvenanceTraces by entity_id ASC. */
export function sortProvenanceTraces(traces: readonly ProvenanceTrace[]): ProvenanceTrace[] {
  return [...traces].sort((a, b) => compareUtf16(a.entity_id, b.entity_id));
}

/** Sort keys of a CanonicalMap recursively by UTF-16 code unit sequence. */
export function canonicalizeMap(map: CanonicalMap): CanonicalMap {
  return toCanonicalAst(map) as CanonicalMap;
}
