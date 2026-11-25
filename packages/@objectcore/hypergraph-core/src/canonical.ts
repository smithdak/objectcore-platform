import {
  ContractError,
  elideOcCtrGraph001Defaults,
  type HyperEdge,
  type HyperNode,
  type LatticeCoord,
  type NodeRef,
  type RoleCardinality,
  type TxCommitHash,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import type {
  CanonicalValueAST,
  ContentDigest,
  DomainKind,
  PrincipalId,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeMerkleRoot,
  contentDigestEquals,
  formatContentDigestUrn,
} from '@objectcore/tcb-kernel';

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

/** Convert arbitrary JSON-compatible data into a strict CanonicalValueAST (dropping undefined object keys). */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number') {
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
  throw new ContractError(
    'E_GRAPH_NONDETERMINISTIC_QUERY',
    `Unsupported non-canonical value type: ${typeof value}`
  );
}

export function digestCanonical(domain: DomainKind, value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(value),
  });
}

export function serializeDigest(d: ContentDigest): CanonicalValueAST {
  return {
    alg: d.alg,
    domain: d.domain,
    digest_hex: d.digest_hex,
  };
}

export function serializePrincipal(p: PrincipalId): CanonicalValueAST {
  return {
    principal_class: p.principal_class,
    id: p.id,
    key_id: p.key_id,
    key_epoch: p.key_epoch,
    public_key_alg: p.public_key_alg,
    public_key_hex: p.public_key_hex,
    trust_anchor_digest: serializeDigest(p.trust_anchor_digest),
    ...(p.kernel_measurement_digest != null
      ? { kernel_measurement_digest: serializeDigest(p.kernel_measurement_digest) }
      : {}),
  };
}

export function canonicalizeParticipants(
  participants: Record<string, NodeRef[]>
): Record<string, NodeRef[]> {
  const sortedRoles = Object.keys(participants).sort(compareUtf16);
  const out: Record<string, NodeRef[]> = {};
  for (const role of sortedRoles) {
    const refs = participants[role] ?? [];
    const clonedRefs: NodeRef[] = refs.map((r) => ({
      node_id: r.node_id,
      pinned_assertion_id: r.pinned_assertion_id ? { ...r.pinned_assertion_id } : null,
    }));
    clonedRefs.sort((a, b) => {
      const nodeCmp = compareUtf16(a.node_id, b.node_id);
      if (nodeCmp !== 0) return nodeCmp;
      const aPin = a.pinned_assertion_id ? formatContentDigestUrn(a.pinned_assertion_id) : '';
      const bPin = b.pinned_assertion_id ? formatContentDigestUrn(b.pinned_assertion_id) : '';
      return compareUtf16(aPin, bPin);
    });
    out[role] = clonedRefs;
  }
  return out;
}

export function computeNodeAssertionId(params: {
  node_id: string;
  node_kind: string;
  payload_digest: ContentDigest;
  lattice_coord: LatticeCoord;
  valid_window: ValidWindow;
  tx_from: number;
  supersedes_assertion: ContentDigest | null;
  author_principal: PrincipalId;
}): ContentDigest {
  return digestCanonical('node', {
    node_id: params.node_id,
    node_kind: params.node_kind,
    payload_digest: serializeDigest(params.payload_digest),
    lattice_coord: params.lattice_coord,
    valid_window: params.valid_window,
    tx_from: params.tx_from,
    supersedes_assertion: params.supersedes_assertion
      ? serializeDigest(params.supersedes_assertion)
      : null,
    author_principal: serializePrincipal(params.author_principal),
  });
}

export function computeEdgeAssertionId(params: {
  edge_id: string;
  edge_kind: string;
  participants: Record<string, NodeRef[]>;
  attributes_digest: ContentDigest;
  lattice_coord: LatticeCoord;
  valid_window: ValidWindow;
  tx_from: number;
  supersedes_assertion: ContentDigest | null;
  author_principal: PrincipalId;
}): ContentDigest {
  return digestCanonical('edge', {
    edge_id: params.edge_id,
    edge_kind: params.edge_kind,
    participants: params.participants,
    attributes_digest: serializeDigest(params.attributes_digest),
    lattice_coord: params.lattice_coord,
    valid_window: params.valid_window,
    tx_from: params.tx_from,
    supersedes_assertion: params.supersedes_assertion
      ? serializeDigest(params.supersedes_assertion)
      : null,
    author_principal: serializePrincipal(params.author_principal),
  });
}

export function computeCommitHash(params: {
  txSeq: number;
  parentCommits: readonly TxCommitHash[];
  nodesByUrn: ReadonlyMap<string, HyperNode>;
  edgesByUrn: ReadonlyMap<string, HyperEdge>;
  closedAtTxByUrn: ReadonlyMap<string, number>;
  roleVocab: ReadonlyMap<string, Readonly<Record<string, RoleCardinality>>>;
}): TxCommitHash {
  const nodeLeaves = [...params.nodesByUrn.keys()]
    .sort(compareUtf16)
    .map((urn) => params.nodesByUrn.get(urn)!.assertion_id);
  const edgeLeaves = [...params.edgesByUrn.keys()]
    .sort(compareUtf16)
    .map((urn) => params.edgesByUrn.get(urn)!.assertion_id);
  const closedLeaves = [...params.closedAtTxByUrn.keys()]
    .sort(compareUtf16)
    .map((urn) =>
      digestCanonical('proof-leaf', {
        urn,
        closed_at_tx: params.closedAtTxByUrn.get(urn)!,
      })
    );
  const schemaLeaves = [...params.roleVocab.keys()]
    .sort(compareUtf16)
    .map((edgeKind) =>
      digestCanonical('proof-leaf', {
        edge_kind: edgeKind,
        roles: params.roleVocab.get(edgeKind)!,
      })
    );

  const nodeRoot = computeMerkleRoot(nodeLeaves, 'blake3-256');
  const edgeRoot = computeMerkleRoot(edgeLeaves, 'blake3-256');
  const closedRoot = computeMerkleRoot(closedLeaves, 'blake3-256');
  const schemaRoot = computeMerkleRoot(schemaLeaves, 'blake3-256');

  return digestCanonical('branch', {
    tx_seq: params.txSeq,
    parent_commits: params.parentCommits.map(serializeDigest),
    node_root: serializeDigest(nodeRoot),
    edge_root: serializeDigest(edgeRoot),
    closed_root: serializeDigest(closedRoot),
    schema_root: serializeDigest(schemaRoot),
  });
}

export function sortNodesCanonical(nodes: HyperNode[]): HyperNode[] {
  return [...nodes].sort((a, b) => {
    const idCmp = compareUtf16(a.node_id, b.node_id);
    if (idCmp !== 0) return idCmp;
    const validCmp = a.valid_window.valid_from_ns - b.valid_window.valid_from_ns;
    if (validCmp !== 0) return validCmp;
    return compareUtf16(a.assertion_id.digest_hex, b.assertion_id.digest_hex);
  });
}

export function sortEdgesCanonical(edges: HyperEdge[]): HyperEdge[] {
  return [...edges].sort((a, b) => {
    const idCmp = compareUtf16(a.edge_id, b.edge_id);
    if (idCmp !== 0) return idCmp;
    const validCmp = a.valid_window.valid_from_ns - b.valid_window.valid_from_ns;
    if (validCmp !== 0) return validCmp;
    return compareUtf16(a.assertion_id.digest_hex, b.assertion_id.digest_hex);
  });
}

export function computeQueryResultDigest(
  txCommitHash: TxCommitHash,
  nodes: readonly HyperNode[],
  edges: readonly HyperEdge[]
): ContentDigest {
  return digestCanonical('node', {
    tx_commit_hash: serializeDigest(txCommitHash),
    nodes: nodes.map((n) => elideOcCtrGraph001Defaults('HyperNode', n as unknown as Record<string, unknown>)),
    edges: edges.map((e) => elideOcCtrGraph001Defaults('HyperEdge', e as unknown as Record<string, unknown>)),
  });
}

export function assertValidEvalTime(evalTimeNs: number): void {
  if (typeof evalTimeNs !== 'number' || !Number.isFinite(evalTimeNs) || evalTimeNs < 0) {
    throw new ContractError(
      'E_GRAPH_INVALID_TEMPORAL_COORD',
      `Invalid eval_time_ns: ${String(evalTimeNs)}`
    );
  }
}

export function assertValidWindow(window: ValidWindow | null | undefined, label = 'valid_window'): void {
  if (!window || typeof window !== 'object') {
    throw new ContractError('E_GRAPH_INVALID_TEMPORAL_COORD', `Missing ${label}`);
  }
  if (typeof window.valid_from_ns !== 'number' || !Number.isFinite(window.valid_from_ns)) {
    throw new ContractError(
      'E_GRAPH_INVALID_TEMPORAL_COORD',
      `Invalid ${label}.valid_from_ns: ${String(window.valid_from_ns)}`
    );
  }
  if (window.valid_to_ns !== null) {
    if (typeof window.valid_to_ns !== 'number' || !Number.isFinite(window.valid_to_ns)) {
      throw new ContractError(
        'E_GRAPH_INVALID_TEMPORAL_COORD',
        `Invalid ${label}.valid_to_ns: ${String(window.valid_to_ns)}`
      );
    }
    if (window.valid_from_ns >= window.valid_to_ns) {
      throw new ContractError(
        'E_GRAPH_INVALID_TEMPORAL_COORD',
        `${label} must satisfy valid_from_ns (${window.valid_from_ns}) < valid_to_ns (${window.valid_to_ns})`
      );
    }
  }
}

export function assertValidLatticeCoord(coord: LatticeCoord | null | undefined, label = 'lattice_coord'): void {
  if (!coord || typeof coord !== 'object') {
    throw new ContractError('E_GRAPH_INVALID_TEMPORAL_COORD', `Missing ${label}`);
  }
  for (const key of ['brand', 'region', 'locale', 'channel'] as const) {
    const val = coord[key];
    if (typeof val !== 'string' || val.length === 0) {
      throw new ContractError(
        'E_GRAPH_INVALID_TEMPORAL_COORD',
        `Invalid ${label}.${key}: expected non-empty string`
      );
    }
  }
}

export function windowsOverlap(a: ValidWindow, b: ValidWindow): boolean {
  const aEnd = a.valid_to_ns ?? Infinity;
  const bEnd = b.valid_to_ns ?? Infinity;
  return a.valid_from_ns < bEnd && b.valid_from_ns < aEnd;
}

export function intersectWindows(a: ValidWindow, b: ValidWindow): ValidWindow | null {
  if (!windowsOverlap(a, b)) return null;
  const valid_from_ns = Math.max(a.valid_from_ns, b.valid_from_ns);
  let valid_to_ns: number | null;
  if (a.valid_to_ns === null) {
    valid_to_ns = b.valid_to_ns;
  } else if (b.valid_to_ns === null) {
    valid_to_ns = a.valid_to_ns;
  } else {
    valid_to_ns = Math.min(a.valid_to_ns, b.valid_to_ns);
  }
  return { valid_from_ns, valid_to_ns };
}

export function isWindowContainedIn(inner: ValidWindow, outer: ValidWindow): boolean {
  if (inner.valid_from_ns < outer.valid_from_ns) {
    return false;
  }
  if (outer.valid_to_ns === null) {
    return true;
  }
  if (inner.valid_to_ns === null) {
    return false;
  }
  return inner.valid_to_ns <= outer.valid_to_ns;
}

export function isCoordEqual(a: LatticeCoord, b: LatticeCoord): boolean {
  return (
    a.brand === b.brand &&
    a.region === b.region &&
    a.locale === b.locale &&
    a.channel === b.channel
  );
}

export function coordKey(c: LatticeCoord): string {
  return JSON.stringify([c.brand, c.region, c.locale, c.channel]);
}

export function isAxisSpecializedBy(
  axis: 'B' | 'R' | 'L' | 'C',
  narrow: string,
  wide: string,
  customPred?: (axis: 'B' | 'R' | 'L' | 'C', narrow: string, wide: string) => boolean
): boolean {
  if (narrow === wide || wide === '*') return true;
  if (customPred) return customPred(axis, narrow, wide);
  return false;
}

export function isCoordRefinedBy(
  narrow: LatticeCoord,
  wide: LatticeCoord,
  customPred?: (axis: 'B' | 'R' | 'L' | 'C', narrow: string, wide: string) => boolean
): boolean {
  return (
    isAxisSpecializedBy('B', narrow.brand, wide.brand, customPred) &&
    isAxisSpecializedBy('R', narrow.region, wide.region, customPred) &&
    isAxisSpecializedBy('L', narrow.locale, wide.locale, customPred) &&
    isAxisSpecializedBy('C', narrow.channel, wide.channel, customPred)
  );
}

export function coordSpecificity(
  coord: LatticeCoord,
  customDepth?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => number
): number {
  if (customDepth) {
    return (
      customDepth('B', coord.brand) +
      customDepth('R', coord.region) +
      customDepth('L', coord.locale) +
      customDepth('C', coord.channel)
    );
  }
  return (
    (coord.brand === '*' ? 0 : 1) +
    (coord.region === '*' ? 0 : 1) +
    (coord.locale === '*' ? 0 : 1) +
    (coord.channel === '*' ? 0 : 1)
  );
}

function escapeFieldSegment(segment: string): string {
  return segment.replace(/\\/g, '\\\\').replace(/\./g, '\\.');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Recursively decompose a CanonicalMap into canonical dot-escaped leaf field paths
 * per Spec 02 §2.2 (scalars, arrays, and empty maps `{}` are atomic leaf values).
 */
export function flattenCanonicalMapLeaves(
  map: Record<string, unknown>,
  prefix = '',
  out: Map<string, CanonicalValueAST> = new Map()
): Map<string, CanonicalValueAST> {
  const keys = Object.keys(map).sort(compareUtf16);
  if (keys.length === 0) {
    if (prefix.length > 0) {
      out.set(prefix, {});
    }
    return out;
  }
  for (const k of keys) {
    const val = map[k];
    if (val === undefined) continue;
    const escaped = escapeFieldSegment(k);
    const nextPath = prefix.length === 0 ? escaped : `${prefix}.${escaped}`;
    if (isPlainObject(val) && Object.keys(val).length > 0) {
      flattenCanonicalMapLeaves(val, nextPath, out);
    } else {
      out.set(nextPath, toCanonicalAst(val));
    }
  }
  return out;
}

export function formatDeterministicBranchId(evalTimeNs: number, seedDigest: ContentDigest): string {
  const ms = BigInt(Math.floor(evalTimeNs / 1_000_000)) & ((1n << 48n) - 1n);
  const timeHex = ms.toString(16).padStart(12, '0');
  const randHex = seedDigest.digest_hex;
  // UUIDv7 layout: 8-4-7xxx-yxxx-12
  const part1 = timeHex.slice(0, 8);
  const part2 = timeHex.slice(8, 12);
  const part3 = `7${randHex.slice(0, 3)}`;
  const variantNibble = (0x8 | (Number.parseInt(randHex.slice(3, 4), 16) & 0x3)).toString(16);
  const part4 = `${variantNibble}${randHex.slice(4, 7)}`;
  const part5 = randHex.slice(7, 19);
  return `br-${part1}-${part2}-${part3}-${part4}-${part5}`;
}

export function sameDigest(a: ContentDigest | null | undefined, b: ContentDigest | null | undefined): boolean {
  if (a == null && b == null) return true;
  if (a == null || b == null) return false;
  return contentDigestEquals(a, b);
}
