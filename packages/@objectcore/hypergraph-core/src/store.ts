import {
  ContractError,
  type AbandonBranchRequest,
  type AppendAssertionReceipt,
  type AppendAssertionRequest,
  type AttributeOverrideDiff,
  type BranchId,
  type ConflictBundle,
  type ConflictItem,
  type ContractExecutionContext,
  type DiffBranchRequest,
  type ForkBranchRequest,
  type HyperEdge,
  type HyperEdgeInput,
  type HyperNode,
  type HyperNodeInput,
  type LatticeCoord,
  type LatticeShiftDiff,
  type MergeResult,
  type QueryAtRequest,
  type QueryResult,
  type ResolutionAttestation,
  type ResolveAndMergeRequest,
  type RoleCardinality,
  type RoleVocabularySpec,
  type SemanticDelta,
  type SpeculativeBranch,
  type SupersedeAssertionRequest,
  type SupersessionPair,
  type TemporalOverlapDiff,
  type TxCommitHash,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import type { ContentDigest, PrincipalId } from '@objectcore/tcb-contracts';
import { formatContentDigestUrn } from '@objectcore/tcb-kernel';
import { authorizeGraphCapability, verifyResolutionAttestationSignature } from './auth.js';
import {
  assertValidEvalTime,
  assertValidLatticeCoord,
  assertValidWindow,
  canonicalizeParticipants,
  compareUtf16,
  computeCommitHash,
  computeEdgeAssertionId,
  computeNodeAssertionId,
  computeQueryResultDigest,
  coordKey,
  coordSpecificity,
  deepClone,
  deepFreeze,
  digestCanonical,
  flattenCanonicalMapLeaves,
  formatDeterministicBranchId,
  intersectWindows,
  isCoordEqual,
  isCoordRefinedBy,
  isWindowContainedIn,
  sameDigest,
  serializeDigest,
  sortEdgesCanonical,
  sortNodesCanonical,
  windowsOverlap,
} from './canonical.js';
import {
  ConflictMergeError,
  type CommitSnapshot,
  type HypergraphEvent,
  type HypergraphStore,
  type HypergraphStoreOptions,
  type InternalBranchState,
} from './types.js';

const TRUNK_BRANCH_ID: BranchId = 'trunk';
const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};
const TRUNK_VALID_WINDOW: ValidWindow = {
  valid_from_ns: Number.MIN_SAFE_INTEGER,
  valid_to_ns: null,
};
const SYSTEM_GENESIS_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:hypergraph-genesis',
  key_id: 'hypergraph-genesis-k1',
  key_epoch: 1,
  public_key_alg: 'ed25519',
  public_key_hex: '0'.repeat(64),
  trust_anchor_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
  kernel_measurement_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
};

function isAssertionOpenAt(snapshot: CommitSnapshot, urn: string, txSeq: number): boolean {
  const closedAt = snapshot.closedAtTxByUrn.get(urn);
  return closedAt === undefined || txSeq < closedAt;
}

function getOpenNodesAt(snapshot: CommitSnapshot, txSeq: number): HyperNode[] {
  const out: HyperNode[] = [];
  for (const [urn, node] of snapshot.nodesByUrn) {
    if (node.tx_window.tx_from <= txSeq && isAssertionOpenAt(snapshot, urn, txSeq)) {
      out.push(node);
    }
  }
  return sortNodesCanonical(out);
}

function getOpenEdgesAt(snapshot: CommitSnapshot, txSeq: number): HyperEdge[] {
  const out: HyperEdge[] = [];
  for (const [urn, edge] of snapshot.edgesByUrn) {
    if (edge.tx_window.tx_from <= txSeq && isAssertionOpenAt(snapshot, urn, txSeq)) {
      out.push(edge);
    }
  }
  return sortEdgesCanonical(out);
}

function buildHyperNode(params: {
  node_id: string;
  node_kind: string;
  payload: Record<string, unknown>;
  lattice_coord: LatticeCoord;
  valid_window: ValidWindow;
  tx_from: number;
  supersedes_assertion: ContentDigest | null;
  author_principal: PrincipalId;
  cap_token_digest: ContentDigest;
  preservedExtensions?: Record<string, unknown>;
}): Omit<HyperNode, 'merkle_commit'> & { merkle_commit?: TxCommitHash } {
  const clonedPayload = deepClone(params.payload);
  const payload_digest = digestCanonical('node', clonedPayload);
  const clonedCoord = { ...params.lattice_coord };
  const clonedWindow = { ...params.valid_window };
  const clonedSupersedes = params.supersedes_assertion ? { ...params.supersedes_assertion } : null;
  const clonedAuthor = deepClone(params.author_principal);
  const assertion_id = computeNodeAssertionId({
    node_id: params.node_id,
    node_kind: params.node_kind,
    payload_digest,
    lattice_coord: clonedCoord,
    valid_window: clonedWindow,
    tx_from: params.tx_from,
    supersedes_assertion: clonedSupersedes,
    author_principal: clonedAuthor,
  });

  const node: Omit<HyperNode, 'merkle_commit'> & { merkle_commit?: TxCommitHash } = {
    node_id: params.node_id,
    assertion_id,
    node_kind: params.node_kind,
    payload: clonedPayload,
    payload_digest,
    lattice_coord: clonedCoord,
    tx_window: { tx_from: params.tx_from, tx_to: null },
    valid_window: clonedWindow,
    supersedes_assertion: clonedSupersedes,
    author_principal: clonedAuthor,
    cap_token_digest: { ...params.cap_token_digest },
  };
  if (params.preservedExtensions && Object.keys(params.preservedExtensions).length > 0) {
    node._preservedExtensions = deepClone(params.preservedExtensions);
  }
  return node;
}

function buildHyperEdge(params: {
  edge_id: string;
  edge_kind: string;
  participants: Record<string, { node_id: string; pinned_assertion_id: ContentDigest | null }[]>;
  attributes: Record<string, unknown>;
  lattice_coord: LatticeCoord;
  valid_window: ValidWindow;
  tx_from: number;
  supersedes_assertion: ContentDigest | null;
  author_principal: PrincipalId;
  cap_token_digest: ContentDigest;
  preservedExtensions?: Record<string, unknown>;
}): Omit<HyperEdge, 'merkle_commit'> & { merkle_commit?: TxCommitHash } {
  const canonicalParticipants = canonicalizeParticipants(params.participants);
  const clonedAttrs = deepClone(params.attributes);
  const attributes_digest = digestCanonical('edge', clonedAttrs);
  const clonedCoord = { ...params.lattice_coord };
  const clonedWindow = { ...params.valid_window };
  const clonedSupersedes = params.supersedes_assertion ? { ...params.supersedes_assertion } : null;
  const clonedAuthor = deepClone(params.author_principal);
  const assertion_id = computeEdgeAssertionId({
    edge_id: params.edge_id,
    edge_kind: params.edge_kind,
    participants: canonicalParticipants,
    attributes_digest,
    lattice_coord: clonedCoord,
    valid_window: clonedWindow,
    tx_from: params.tx_from,
    supersedes_assertion: clonedSupersedes,
    author_principal: clonedAuthor,
  });

  const edge: Omit<HyperEdge, 'merkle_commit'> & { merkle_commit?: TxCommitHash } = {
    edge_id: params.edge_id,
    assertion_id,
    edge_kind: params.edge_kind,
    participants: canonicalParticipants,
    attributes: clonedAttrs,
    attributes_digest,
    lattice_coord: clonedCoord,
    tx_window: { tx_from: params.tx_from, tx_to: null },
    valid_window: clonedWindow,
    supersedes_assertion: clonedSupersedes,
    author_principal: clonedAuthor,
    cap_token_digest: { ...params.cap_token_digest },
  };
  if (params.preservedExtensions && Object.keys(params.preservedExtensions).length > 0) {
    edge._preservedExtensions = deepClone(params.preservedExtensions);
  }
  return edge;
}

function validateEdgeAgainstVocabulary(
  edge: Pick<HyperEdge, 'edge_id' | 'edge_kind' | 'participants'>,
  roleVocab: ReadonlyMap<string, Readonly<Record<string, RoleCardinality>>>
): void {
  const schema = roleVocab.get(edge.edge_kind);
  if (!schema) {
    return;
  }
  for (const roleName of Object.keys(edge.participants)) {
    if (!Object.prototype.hasOwnProperty.call(schema, roleName)) {
      throw new ContractError(
        'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
        `HyperEdge "${edge.edge_id}" (${edge.edge_kind}) uses unregistered role "${roleName}"`
      );
    }
  }
  for (const [roleName, bounds] of Object.entries(schema)) {
    const count = (edge.participants[roleName] ?? []).length;
    if (count < bounds.min_cardinality) {
      throw new ContractError(
        'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
        `HyperEdge "${edge.edge_id}" (${edge.edge_kind}) role "${roleName}" has ${count} participant(s), below min_cardinality ${bounds.min_cardinality}`
      );
    }
    if (bounds.max_cardinality !== null && count > bounds.max_cardinality) {
      throw new ContractError(
        'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
        `HyperEdge "${edge.edge_id}" (${edge.edge_kind}) role "${roleName}" has ${count} participant(s), exceeding max_cardinality ${bounds.max_cardinality}`
      );
    }
  }
}

/**
 * Instantiate an S02 OC-HYPERGRAPH store implementing both OC-CTR-GRAPH-001
 * (bi-temporal append-only hypergraph) and OC-CTR-GRAPH-003 (CoW speculative branching & merge).
 */
export function createHypergraphStore(options?: HypergraphStoreOptions): HypergraphStore {
  const branches = new Map<BranchId, InternalBranchState>();
  const commitsByHashUrn = new Map<string, CommitSnapshot>();
  const assertionBranchIndex = new Map<string, Set<BranchId>>();
  const globalRoleVocab = new Map<string, Readonly<Record<string, RoleCardinality>>>();
  const events: HypergraphEvent[] = [];
  let branchForkCounter = 0;

  // Initialize trunk genesis commit at tx_seq = 0
  const genesisNodes = new Map<string, HyperNode>();
  const genesisEdges = new Map<string, HyperEdge>();
  const genesisClosed = new Map<string, number>();
  const genesisClosedRepl = new Map<string, ContentDigest | null>();
  const genesisVocab = new Map<string, Readonly<Record<string, RoleCardinality>>>();
  const genesisCommitHash = computeCommitHash({
    txSeq: 0,
    parentCommits: [],
    nodesByUrn: genesisNodes,
    edgesByUrn: genesisEdges,
    closedAtTxByUrn: genesisClosed,
    roleVocab: genesisVocab,
  });

  const genesisSnapshot: CommitSnapshot = {
    commitHash: genesisCommitHash,
    txSeq: 0,
    parentCommits: [],
    branchId: TRUNK_BRANCH_ID,
    nodesByUrn: genesisNodes,
    edgesByUrn: genesisEdges,
    closedAtTxByUrn: genesisClosed,
    closedByReplacement: genesisClosedRepl,
    roleVocab: genesisVocab,
  };
  commitsByHashUrn.set(formatContentDigestUrn(genesisCommitHash), genesisSnapshot);

  const trunkBranch: SpeculativeBranch = {
    branch_id: TRUNK_BRANCH_ID,
    parent_branch_id: TRUNK_BRANCH_ID,
    base_tx_seq: 0,
    base_merkle_root: deepClone(genesisCommitHash),
    head_merkle_root: deepClone(genesisCommitHash),
    valid_window_scope: { ...TRUNK_VALID_WINDOW },
    lattice_scope: { ...ALL_LATTICE_COORD },
    status: 'OPEN',
    created_by: deepClone(SYSTEM_GENESIS_PRINCIPAL),
    created_at_ns: 0,
  };

  branches.set(TRUNK_BRANCH_ID, {
    branch: trunkBranch,
    txSeq: 0,
    commitsBySeq: [genesisSnapshot],
    usedNonces: new Map(),
  });

  function emitEvent(event: HypergraphEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    if (options?.onEvent) {
      options.onEvent(frozen);
    }
  }

  function recordAssertionOwnership(assertionId: ContentDigest, branchId: BranchId): void {
    const urn = formatContentDigestUrn(assertionId);
    let set = assertionBranchIndex.get(urn);
    if (!set) {
      set = new Set<BranchId>();
      assertionBranchIndex.set(urn, set);
    }
    set.add(branchId);
  }

  function getBranchOrThrow(branchId: BranchId): InternalBranchState {
    const state = branches.get(branchId);
    if (!state) {
      throw new ContractError('E_GRAPH_BRANCH_NOT_FOUND', `Branch "${branchId}" not found`);
    }
    return state;
  }

  function assertOpenForMutation(state: InternalBranchState, opName: string): void {
    if (state.branch.status !== 'OPEN') {
      throw new ContractError(
        'E_GRAPH_IMMUTABILITY_VIOLATION',
        `${opName} rejected: branch "${state.branch.branch_id}" is ${state.branch.status} and immutable`
      );
    }
  }

  function validateNodeRefsAgainstSnapshot(
    edgesToCheck: readonly Pick<HyperEdge, 'edge_id' | 'participants' | 'valid_window'>[],
    nodesByUrn: ReadonlyMap<string, HyperNode>,
    closedAtTxByUrn: ReadonlyMap<string, number>,
    txSeq: number
  ): void {
    const openNodesById = new Map<string, HyperNode[]>();
    for (const [urn, node] of nodesByUrn) {
      if (node.tx_window.tx_from <= txSeq && !closedAtTxByUrn.has(urn)) {
        const list = openNodesById.get(node.node_id) ?? [];
        list.push(node);
        openNodesById.set(node.node_id, list);
      }
    }

    for (const edge of edgesToCheck) {
      for (const refs of Object.values(edge.participants)) {
        for (const ref of refs) {
          if (ref.pinned_assertion_id !== null) {
            const pinnedUrn = formatContentDigestUrn(ref.pinned_assertion_id);
            const targetNode = nodesByUrn.get(pinnedUrn);
            if (!targetNode) {
              if (assertionBranchIndex.has(pinnedUrn)) {
                throw new ContractError(
                  'E_GRAPH_BRANCH_ISOLATION_BREACH',
                  `HyperEdge "${edge.edge_id}" references pinned assertion from outside branch lineage`
                );
              }
              throw new ContractError(
                'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
                `HyperEdge "${edge.edge_id}" pinned_assertion_id not found for node "${ref.node_id}"`
              );
            }
            if (targetNode.node_id !== ref.node_id) {
              throw new ContractError(
                'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
                `HyperEdge "${edge.edge_id}" pinned_assertion_id belongs to "${targetNode.node_id}", expected "${ref.node_id}"`
              );
            }
            if (closedAtTxByUrn.has(pinnedUrn)) {
              throw new ContractError(
                'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
                `HyperEdge "${edge.edge_id}" pins closed/superseded node assertion "${pinnedUrn}"`
              );
            }
          } else {
            const candidates = openNodesById.get(ref.node_id) ?? [];
            const hasActiveMatch = candidates.some((n) =>
              windowsOverlap(n.valid_window, edge.valid_window)
            );
            if (!hasActiveMatch) {
              throw new ContractError(
                'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
                `HyperEdge "${edge.edge_id}" references missing or closed participant node "${ref.node_id}"`
              );
            }
          }
        }
      }
    }
  }

  function findLCA(headA: TxCommitHash, headB: TxCommitHash): CommitSnapshot {
    const urnA = formatContentDigestUrn(headA);
    const urnB = formatContentDigestUrn(headB);
    if (urnA === urnB) {
      const same = commitsByHashUrn.get(urnA);
      if (same) return same;
    }

    const ancestorsA = new Set<string>();
    const queueA: string[] = [urnA];
    while (queueA.length > 0) {
      const cur = queueA.shift()!;
      if (ancestorsA.has(cur)) continue;
      ancestorsA.add(cur);
      const snap = commitsByHashUrn.get(cur);
      if (!snap) continue;
      for (const p of snap.parentCommits) {
        queueA.push(formatContentDigestUrn(p));
      }
    }

    const visitedB = new Set<string>();
    const queueB: string[] = [urnB];
    const common: CommitSnapshot[] = [];
    while (queueB.length > 0) {
      const cur = queueB.shift()!;
      if (visitedB.has(cur)) continue;
      visitedB.add(cur);
      const snap = commitsByHashUrn.get(cur);
      if (!snap) continue;
      if (ancestorsA.has(cur)) {
        common.push(snap);
        continue;
      }
      for (const p of snap.parentCommits) {
        queueB.push(formatContentDigestUrn(p));
      }
    }

    if (common.length === 0) {
      throw new ContractError(
        'E_GRAPH_BRANCH_ISOLATION_BREACH',
        'Branches do not share a common Merkle-DAG ancestor'
      );
    }

    common.sort((a, b) => {
      const txCmp = b.txSeq - a.txSeq;
      if (txCmp !== 0) return txCmp;
      return compareUtf16(a.commitHash.digest_hex, b.commitHash.digest_hex);
    });
    return common[0];
  }

  function commitNewSnapshot(params: {
    state: InternalBranchState;
    txSeq: number;
    parentCommits: TxCommitHash[];
    nodesByUrn: Map<string, HyperNode>;
    edgesByUrn: Map<string, HyperEdge>;
    closedAtTxByUrn: Map<string, number>;
    closedByReplacement: Map<string, ContentDigest | null>;
    pendingNodes: (Omit<HyperNode, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[];
    pendingEdges: (Omit<HyperEdge, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[];
    nonce?: string;
  }): { snapshot: CommitSnapshot; commitHash: TxCommitHash } {
    const {
      state,
      txSeq,
      parentCommits,
      nodesByUrn,
      edgesByUrn,
      closedAtTxByUrn,
      closedByReplacement,
      pendingNodes,
      pendingEdges,
      nonce,
    } = params;

    // Pre-insert pending nodes/edges with placeholder commit hash for root computation
    // (assertion_id does not depend on merkle_commit per Spec 02 §1.2)
    for (const n of pendingNodes) {
      const urn = formatContentDigestUrn(n.assertion_id);
      if (nodesByUrn.has(urn) && closedAtTxByUrn.has(urn)) {
        throw new ContractError(
          'E_GRAPH_IMMUTABILITY_VIOLATION',
          `Cannot overwrite existing historical HyperNode assertion "${urn}"`
        );
      }
      nodesByUrn.set(urn, n as HyperNode);
    }
    for (const e of pendingEdges) {
      const urn = formatContentDigestUrn(e.assertion_id);
      if (edgesByUrn.has(urn) && closedAtTxByUrn.has(urn)) {
        throw new ContractError(
          'E_GRAPH_IMMUTABILITY_VIOLATION',
          `Cannot overwrite existing historical HyperEdge assertion "${urn}"`
        );
      }
      edgesByUrn.set(urn, e as HyperEdge);
    }

    const vocabClone = new Map(globalRoleVocab);
    const commitHash = computeCommitHash({
      txSeq,
      parentCommits,
      nodesByUrn,
      edgesByUrn,
      closedAtTxByUrn,
      roleVocab: vocabClone,
    });

    for (const n of pendingNodes) {
      const finalized: HyperNode = deepFreeze({
        ...n,
        merkle_commit: { ...commitHash },
      });
      const urn = formatContentDigestUrn(finalized.assertion_id);
      nodesByUrn.set(urn, finalized);
      recordAssertionOwnership(finalized.assertion_id, state.branch.branch_id);
    }
    for (const e of pendingEdges) {
      const finalized: HyperEdge = deepFreeze({
        ...e,
        merkle_commit: { ...commitHash },
      });
      const urn = formatContentDigestUrn(finalized.assertion_id);
      edgesByUrn.set(urn, finalized);
      recordAssertionOwnership(finalized.assertion_id, state.branch.branch_id);
    }

    const snapshot: CommitSnapshot = {
      commitHash,
      txSeq,
      parentCommits: parentCommits.map((p) => ({ ...p })),
      branchId: state.branch.branch_id,
      nodesByUrn,
      edgesByUrn,
      closedAtTxByUrn,
      closedByReplacement,
      roleVocab: vocabClone,
    };

    commitsByHashUrn.set(formatContentDigestUrn(commitHash), snapshot);
    state.txSeq = txSeq;
    state.commitsBySeq[txSeq] = snapshot;
    state.branch.head_merkle_root = deepClone(commitHash);
    if (nonce !== undefined) {
      state.usedNonces.set(nonce, commitHash);
    }

    return { snapshot, commitHash };
  }

  function AppendAssertion(
    input: AppendAssertionRequest,
    ctx?: ContractExecutionContext
  ): AppendAssertionReceipt {
    const state = getBranchOrThrow(input.branch_id);
    assertValidEvalTime(input.eval_time_ns);
    assertValidWindow(input.valid_window, 'valid_window');
    assertValidLatticeCoord(input.lattice_coord, 'lattice_coord');

    const authorPrincipal = authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-WRITE',
      requiredLatticeCoord: input.lattice_coord,
      currentTxSeq: state.txSeq,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    assertOpenForMutation(state, 'AppendAssertion');

    if (typeof input.request_nonce !== 'string' || input.request_nonce.length === 0) {
      throw new ContractError(
        'E_GRAPH_IMMUTABILITY_VIOLATION',
        'AppendAssertion requires a non-empty request_nonce'
      );
    }
    if (state.usedNonces.has(input.request_nonce)) {
      throw new ContractError(
        'E_GRAPH_IMMUTABILITY_VIOLATION',
        `Duplicate request_nonce "${input.request_nonce}" cannot mutate committed history`
      );
    }

    if (
      !isWindowContainedIn(input.valid_window, state.branch.valid_window_scope) ||
      !isCoordRefinedBy(input.lattice_coord, state.branch.lattice_scope, options?.isAxisRefinedBy)
    ) {
      throw new ContractError(
        'E_GRAPH_OUT_OF_BRANCH_SCOPE',
        `AppendAssertion payload falls outside branch "${state.branch.branch_id}" scope`
      );
    }

    // Check internal duplicate entity IDs in the same request (identical valid_window + coord)
    const seenNodeIds = new Set<string>();
    for (const n of input.nodes) {
      if (typeof n.node_id !== 'string' || n.node_id.length === 0 || typeof n.node_kind !== 'string' || n.node_kind.length === 0) {
        throw new ContractError('E_GRAPH_IMMUTABILITY_VIOLATION', 'Invalid HyperNodeInput');
      }
      if (seenNodeIds.has(n.node_id)) {
        throw new ContractError(
          'E_GRAPH_TEMPORAL_OVERLAP',
          `Duplicate node_id "${n.node_id}" within single AppendAssertion transaction`
        );
      }
      seenNodeIds.add(n.node_id);
    }
    const seenEdgeIds = new Set<string>();
    for (const e of input.edges) {
      if (typeof e.edge_id !== 'string' || e.edge_id.length === 0 || typeof e.edge_kind !== 'string' || e.edge_kind.length === 0) {
        throw new ContractError('E_GRAPH_ROLE_INTEGRITY_VIOLATION', 'Invalid HyperEdgeInput');
      }
      if (seenEdgeIds.has(e.edge_id)) {
        throw new ContractError(
          'E_GRAPH_TEMPORAL_OVERLAP',
          `Duplicate edge_id "${e.edge_id}" within single AppendAssertion transaction`
        );
      }
      seenEdgeIds.add(e.edge_id);
    }

    const head = state.commitsBySeq[state.txSeq];
    const txNew = state.txSeq + 1;
    const nextNodes = new Map(head.nodesByUrn);
    const nextEdges = new Map(head.edgesByUrn);
    const nextClosedAtTx = new Map(head.closedAtTxByUrn);
    const nextClosedRepl = new Map(head.closedByReplacement);

    const pendingNodes: (Omit<HyperNode, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[] = [];
    const pendingEdges: (Omit<HyperEdge, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[] = [];
    const createdAssertionIds: ContentDigest[] = [];
    const closedAssertionIds: ContentDigest[] = [];

    // 1. Process nodes + Allen interval splitting
    for (const nodeIn of input.nodes) {
      let explicitTarget: HyperNode | null = null;
      if (nodeIn.supersedes_assertion != null) {
        const targetUrn = formatContentDigestUrn(nodeIn.supersedes_assertion);
        const existing = nextNodes.get(targetUrn);
        if (!existing) {
          if (nextEdges.has(targetUrn)) {
            throw new ContractError(
              'E_GRAPH_IMMUTABILITY_VIOLATION',
              'supersedes_assertion points to a HyperEdge, not a HyperNode'
            );
          }
          if (assertionBranchIndex.has(targetUrn)) {
            throw new ContractError(
              'E_GRAPH_BRANCH_ISOLATION_BREACH',
              `supersedes_assertion "${targetUrn}" belongs to another branch outside lineage`
            );
          }
          throw new ContractError(
            'E_GRAPH_ASSERTION_NOT_FOUND',
            `supersedes_assertion "${targetUrn}" not found`
          );
        }
        if (existing.node_id !== nodeIn.node_id) {
          throw new ContractError(
            'E_GRAPH_IMMUTABILITY_VIOLATION',
            `Cannot supersede node "${existing.node_id}" under different node_id "${nodeIn.node_id}"`
          );
        }
        if (nextClosedAtTx.has(targetUrn)) {
          throw new ContractError(
            'E_GRAPH_ALREADY_SUPERSEDED',
            `Assertion "${targetUrn}" is already superseded`
          );
        }
        explicitTarget = existing;
      }

      const overlapping: HyperNode[] = [];
      for (const [urn, existing] of nextNodes) {
        if (
          !nextClosedAtTx.has(urn) &&
          existing.node_id === nodeIn.node_id &&
          isCoordEqual(existing.lattice_coord, input.lattice_coord) &&
          windowsOverlap(existing.valid_window, input.valid_window)
        ) {
          overlapping.push(existing);
        }
      }
      overlapping.sort((a, b) => a.valid_window.valid_from_ns - b.valid_window.valid_from_ns);

      let primarySupersedes: ContentDigest | null = explicitTarget ? explicitTarget.assertion_id : null;

      if (overlapping.length > 0) {
        const unSupersededOverlaps = explicitTarget
          ? overlapping.filter((o) => !sameDigest(o.assertion_id, explicitTarget!.assertion_id))
          : overlapping;

        if (input.overlap_policy === 'STRICT_REJECT' && unSupersededOverlaps.length > 0) {
          throw new ContractError(
            'E_GRAPH_TEMPORAL_OVERLAP',
            `HyperNode "${nodeIn.node_id}" overlaps existing open valid_window under STRICT_REJECT`
          );
        }

        const first = overlapping[0];
        const last = overlapping[overlapping.length - 1];
        if (!primarySupersedes) {
          primarySupersedes = first.assertion_id;
        }

        const mainNode = buildHyperNode({
          node_id: nodeIn.node_id,
          node_kind: nodeIn.node_kind,
          payload: nodeIn.payload,
          lattice_coord: input.lattice_coord,
          valid_window: input.valid_window,
          tx_from: txNew,
          supersedes_assertion: primarySupersedes,
          author_principal: authorPrincipal,
          cap_token_digest: input.cap_token.token_digest,
        });

        for (const slice of overlapping) {
          const sliceUrn = formatContentDigestUrn(slice.assertion_id);
          if (!nextClosedAtTx.has(sliceUrn)) {
            nextClosedAtTx.set(sliceUrn, txNew);
            nextClosedRepl.set(sliceUrn, mainNode.assertion_id);
            closedAssertionIds.push({ ...slice.assertion_id });
          }
        }

        // Left remainder A_L[s_1, t_2)
        if (
          input.overlap_policy === 'REPLACE_SLICE' &&
          first.valid_window.valid_from_ns < input.valid_window.valid_from_ns
        ) {
          const leftNode = buildHyperNode({
            node_id: first.node_id,
            node_kind: first.node_kind,
            payload: first.payload,
            lattice_coord: first.lattice_coord,
            valid_window: {
              valid_from_ns: first.valid_window.valid_from_ns,
              valid_to_ns: input.valid_window.valid_from_ns,
            },
            tx_from: txNew,
            supersedes_assertion: first.assertion_id,
            author_principal: first.author_principal,
            cap_token_digest: input.cap_token.token_digest,
            preservedExtensions: first._preservedExtensions,
          });
          pendingNodes.push(leftNode);
          createdAssertionIds.push({ ...leftNode.assertion_id });
        }

        pendingNodes.push(mainNode);
        createdAssertionIds.push({ ...mainNode.assertion_id });

        // Right remainder A_R[t_3, e_k)
        if (
          input.overlap_policy === 'REPLACE_SLICE' &&
          input.valid_window.valid_to_ns !== null &&
          (last.valid_window.valid_to_ns === null ||
            input.valid_window.valid_to_ns < last.valid_window.valid_to_ns)
        ) {
          const rightNode = buildHyperNode({
            node_id: last.node_id,
            node_kind: last.node_kind,
            payload: last.payload,
            lattice_coord: last.lattice_coord,
            valid_window: {
              valid_from_ns: input.valid_window.valid_to_ns,
              valid_to_ns: last.valid_window.valid_to_ns,
            },
            tx_from: txNew,
            supersedes_assertion: last.assertion_id,
            author_principal: last.author_principal,
            cap_token_digest: input.cap_token.token_digest,
            preservedExtensions: last._preservedExtensions,
          });
          pendingNodes.push(rightNode);
          createdAssertionIds.push({ ...rightNode.assertion_id });
        }
      } else {
        const mainNode = buildHyperNode({
          node_id: nodeIn.node_id,
          node_kind: nodeIn.node_kind,
          payload: nodeIn.payload,
          lattice_coord: input.lattice_coord,
          valid_window: input.valid_window,
          tx_from: txNew,
          supersedes_assertion: primarySupersedes,
          author_principal: authorPrincipal,
          cap_token_digest: input.cap_token.token_digest,
        });
        if (explicitTarget) {
          const targetUrn = formatContentDigestUrn(explicitTarget.assertion_id);
          nextClosedAtTx.set(targetUrn, txNew);
          nextClosedRepl.set(targetUrn, mainNode.assertion_id);
          closedAssertionIds.push({ ...explicitTarget.assertion_id });
        }
        pendingNodes.push(mainNode);
        createdAssertionIds.push({ ...mainNode.assertion_id });
      }
    }

    // 2. Process edges + Allen interval splitting + vocabulary validation
    for (const edgeIn of input.edges) {
      let explicitTarget: HyperEdge | null = null;
      if (edgeIn.supersedes_assertion != null) {
        const targetUrn = formatContentDigestUrn(edgeIn.supersedes_assertion);
        const existing = nextEdges.get(targetUrn);
        if (!existing) {
          if (nextNodes.has(targetUrn)) {
            throw new ContractError(
              'E_GRAPH_IMMUTABILITY_VIOLATION',
              'supersedes_assertion points to a HyperNode, not a HyperEdge'
            );
          }
          if (assertionBranchIndex.has(targetUrn)) {
            throw new ContractError(
              'E_GRAPH_BRANCH_ISOLATION_BREACH',
              `supersedes_assertion "${targetUrn}" belongs to another branch outside lineage`
            );
          }
          throw new ContractError(
            'E_GRAPH_ASSERTION_NOT_FOUND',
            `supersedes_assertion "${targetUrn}" not found`
          );
        }
        if (existing.edge_id !== edgeIn.edge_id) {
          throw new ContractError(
            'E_GRAPH_IMMUTABILITY_VIOLATION',
            `Cannot supersede edge "${existing.edge_id}" under different edge_id "${edgeIn.edge_id}"`
          );
        }
        if (nextClosedAtTx.has(targetUrn)) {
          throw new ContractError(
            'E_GRAPH_ALREADY_SUPERSEDED',
            `Assertion "${targetUrn}" is already superseded`
          );
        }
        explicitTarget = existing;
      }

      const overlapping: HyperEdge[] = [];
      for (const [urn, existing] of nextEdges) {
        if (
          !nextClosedAtTx.has(urn) &&
          existing.edge_id === edgeIn.edge_id &&
          isCoordEqual(existing.lattice_coord, input.lattice_coord) &&
          windowsOverlap(existing.valid_window, input.valid_window)
        ) {
          overlapping.push(existing);
        }
      }
      overlapping.sort((a, b) => a.valid_window.valid_from_ns - b.valid_window.valid_from_ns);

      let primarySupersedes: ContentDigest | null = explicitTarget ? explicitTarget.assertion_id : null;

      if (overlapping.length > 0) {
        const unSupersededOverlaps = explicitTarget
          ? overlapping.filter((o) => !sameDigest(o.assertion_id, explicitTarget!.assertion_id))
          : overlapping;

        if (input.overlap_policy === 'STRICT_REJECT' && unSupersededOverlaps.length > 0) {
          throw new ContractError(
            'E_GRAPH_TEMPORAL_OVERLAP',
            `HyperEdge "${edgeIn.edge_id}" overlaps existing open valid_window under STRICT_REJECT`
          );
        }

        const first = overlapping[0];
        const last = overlapping[overlapping.length - 1];
        if (!primarySupersedes) {
          primarySupersedes = first.assertion_id;
        }

        const mainEdge = buildHyperEdge({
          edge_id: edgeIn.edge_id,
          edge_kind: edgeIn.edge_kind,
          participants: edgeIn.participants,
          attributes: edgeIn.attributes,
          lattice_coord: input.lattice_coord,
          valid_window: input.valid_window,
          tx_from: txNew,
          supersedes_assertion: primarySupersedes,
          author_principal: authorPrincipal,
          cap_token_digest: input.cap_token.token_digest,
        });
        validateEdgeAgainstVocabulary(mainEdge, globalRoleVocab);

        for (const slice of overlapping) {
          const sliceUrn = formatContentDigestUrn(slice.assertion_id);
          if (!nextClosedAtTx.has(sliceUrn)) {
            nextClosedAtTx.set(sliceUrn, txNew);
            nextClosedRepl.set(sliceUrn, mainEdge.assertion_id);
            closedAssertionIds.push({ ...slice.assertion_id });
          }
        }

        if (
          input.overlap_policy === 'REPLACE_SLICE' &&
          first.valid_window.valid_from_ns < input.valid_window.valid_from_ns
        ) {
          const leftEdge = buildHyperEdge({
            edge_id: first.edge_id,
            edge_kind: first.edge_kind,
            participants: first.participants,
            attributes: first.attributes,
            lattice_coord: first.lattice_coord,
            valid_window: {
              valid_from_ns: first.valid_window.valid_from_ns,
              valid_to_ns: input.valid_window.valid_from_ns,
            },
            tx_from: txNew,
            supersedes_assertion: first.assertion_id,
            author_principal: first.author_principal,
            cap_token_digest: input.cap_token.token_digest,
            preservedExtensions: first._preservedExtensions,
          });
          validateEdgeAgainstVocabulary(leftEdge, globalRoleVocab);
          pendingEdges.push(leftEdge);
          createdAssertionIds.push({ ...leftEdge.assertion_id });
        }

        pendingEdges.push(mainEdge);
        createdAssertionIds.push({ ...mainEdge.assertion_id });

        if (
          input.overlap_policy === 'REPLACE_SLICE' &&
          input.valid_window.valid_to_ns !== null &&
          (last.valid_window.valid_to_ns === null ||
            input.valid_window.valid_to_ns < last.valid_window.valid_to_ns)
        ) {
          const rightEdge = buildHyperEdge({
            edge_id: last.edge_id,
            edge_kind: last.edge_kind,
            participants: last.participants,
            attributes: last.attributes,
            lattice_coord: last.lattice_coord,
            valid_window: {
              valid_from_ns: input.valid_window.valid_to_ns,
              valid_to_ns: last.valid_window.valid_to_ns,
            },
            tx_from: txNew,
            supersedes_assertion: last.assertion_id,
            author_principal: last.author_principal,
            cap_token_digest: input.cap_token.token_digest,
            preservedExtensions: last._preservedExtensions,
          });
          validateEdgeAgainstVocabulary(rightEdge, globalRoleVocab);
          pendingEdges.push(rightEdge);
          createdAssertionIds.push({ ...rightEdge.assertion_id });
        }
      } else {
        const mainEdge = buildHyperEdge({
          edge_id: edgeIn.edge_id,
          edge_kind: edgeIn.edge_kind,
          participants: edgeIn.participants,
          attributes: edgeIn.attributes,
          lattice_coord: input.lattice_coord,
          valid_window: input.valid_window,
          tx_from: txNew,
          supersedes_assertion: primarySupersedes,
          author_principal: authorPrincipal,
          cap_token_digest: input.cap_token.token_digest,
        });
        validateEdgeAgainstVocabulary(mainEdge, globalRoleVocab);
        if (explicitTarget) {
          const targetUrn = formatContentDigestUrn(explicitTarget.assertion_id);
          nextClosedAtTx.set(targetUrn, txNew);
          nextClosedRepl.set(targetUrn, mainEdge.assertion_id);
          closedAssertionIds.push({ ...explicitTarget.assertion_id });
        }
        pendingEdges.push(mainEdge);
        createdAssertionIds.push({ ...mainEdge.assertion_id });
      }
    }

    // 3. Validate referential integrity (INV-GRAPH-007) across ALL open edges after applying pending nodes/edges
    const postNodes = new Map(nextNodes);
    for (const n of pendingNodes) {
      postNodes.set(formatContentDigestUrn(n.assertion_id), n as HyperNode);
    }
    const postEdges: Pick<HyperEdge, 'edge_id' | 'participants' | 'valid_window'>[] = [];
    for (const [urn, e] of nextEdges) {
      if (!nextClosedAtTx.has(urn)) {
        postEdges.push(e);
      }
    }
    for (const e of pendingEdges) {
      postEdges.push(e);
    }
    validateNodeRefsAgainstSnapshot(postEdges, postNodes, nextClosedAtTx, txNew);

    const { commitHash } = commitNewSnapshot({
      state,
      txSeq: txNew,
      parentCommits: [head.commitHash],
      nodesByUrn: nextNodes,
      edgesByUrn: nextEdges,
      closedAtTxByUrn: nextClosedAtTx,
      closedByReplacement: nextClosedRepl,
      pendingNodes,
      pendingEdges,
      nonce: input.request_nonce,
    });

    const receipt: AppendAssertionReceipt = {
      branch_id: state.branch.branch_id,
      tx_seq: txNew,
      tx_commit_hash: commitHash,
      assertion_ids: createdAssertionIds,
      closed_assertion_ids: closedAssertionIds,
    };

    emitEvent({
      event_id: 'OC-EVT-GRAPH-ASSERTION-APPENDED',
      emission_guarantee: 'exactly-once-ledger',
      payload: receipt,
    });

    return receipt;
  }

  function SupersedeAssertion(
    input: SupersedeAssertionRequest,
    ctx?: ContractExecutionContext
  ): AppendAssertionReceipt {
    const state = getBranchOrThrow(input.branch_id);
    assertValidEvalTime(input.eval_time_ns);

    const head = state.commitsBySeq[state.txSeq];
    const targetUrn = formatContentDigestUrn(input.target_assertion_id);
    const targetNode = head.nodesByUrn.get(targetUrn);
    const targetEdge = head.edgesByUrn.get(targetUrn);
    const authCoord = targetNode?.lattice_coord ?? targetEdge?.lattice_coord ?? state.branch.lattice_scope;

    const authorPrincipal = authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-WRITE',
      requiredLatticeCoord: authCoord,
      currentTxSeq: state.txSeq,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    assertOpenForMutation(state, 'SupersedeAssertion');

    if (typeof input.request_nonce !== 'string' || input.request_nonce.length === 0) {
      throw new ContractError(
        'E_GRAPH_IMMUTABILITY_VIOLATION',
        'SupersedeAssertion requires a non-empty request_nonce'
      );
    }
    if (state.usedNonces.has(input.request_nonce)) {
      throw new ContractError(
        'E_GRAPH_IMMUTABILITY_VIOLATION',
        `Duplicate request_nonce "${input.request_nonce}"`
      );
    }

    if (!targetNode && !targetEdge) {
      if (assertionBranchIndex.has(targetUrn)) {
        throw new ContractError(
          'E_GRAPH_BRANCH_ISOLATION_BREACH',
          `Target assertion "${targetUrn}" belongs to another branch outside lineage`
        );
      }
      throw new ContractError(
        'E_GRAPH_ASSERTION_NOT_FOUND',
        `Target assertion "${targetUrn}" not found`
      );
    }

    if (head.closedAtTxByUrn.has(targetUrn)) {
      throw new ContractError(
        'E_GRAPH_ALREADY_SUPERSEDED',
        `Target assertion "${targetUrn}" is already superseded`
      );
    }

    if (input.replacement_node && input.replacement_edge) {
      throw new ContractError(
        'E_GRAPH_IMMUTABILITY_VIOLATION',
        'SupersedeAssertion cannot supply both replacement_node and replacement_edge'
      );
    }

    const txNew = state.txSeq + 1;
    const nextNodes = new Map(head.nodesByUrn);
    const nextEdges = new Map(head.edgesByUrn);
    const nextClosedAtTx = new Map(head.closedAtTxByUrn);
    const nextClosedRepl = new Map(head.closedByReplacement);

    const pendingNodes: (Omit<HyperNode, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[] = [];
    const pendingEdges: (Omit<HyperEdge, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[] = [];
    const createdAssertionIds: ContentDigest[] = [];
    let replacementDigest: ContentDigest | null = null;

    if (targetNode) {
      if (input.replacement_edge) {
        throw new ContractError(
          'E_GRAPH_IMMUTABILITY_VIOLATION',
          'Cannot replace a HyperNode with a HyperEdge'
        );
      }
      if (input.replacement_node) {
        if (input.replacement_node.node_id !== targetNode.node_id) {
          throw new ContractError(
            'E_GRAPH_IMMUTABILITY_VIOLATION',
            `Replacement node_id "${input.replacement_node.node_id}" does not match target "${targetNode.node_id}"`
          );
        }
        if (
          input.replacement_node.supersedes_assertion &&
          !sameDigest(input.replacement_node.supersedes_assertion, targetNode.assertion_id)
        ) {
          throw new ContractError(
            'E_GRAPH_IMMUTABILITY_VIOLATION',
            'Replacement supersedes_assertion does not match target_assertion_id'
          );
        }
        const replacement = buildHyperNode({
          node_id: targetNode.node_id,
          node_kind: input.replacement_node.node_kind,
          payload: input.replacement_node.payload,
          lattice_coord: targetNode.lattice_coord,
          valid_window: targetNode.valid_window,
          tx_from: txNew,
          supersedes_assertion: targetNode.assertion_id,
          author_principal: authorPrincipal,
          cap_token_digest: input.cap_token.token_digest,
        });
        pendingNodes.push(replacement);
        createdAssertionIds.push({ ...replacement.assertion_id });
        replacementDigest = replacement.assertion_id;
      }
    } else if (targetEdge) {
      if (input.replacement_node) {
        throw new ContractError(
          'E_GRAPH_IMMUTABILITY_VIOLATION',
          'Cannot replace a HyperEdge with a HyperNode'
        );
      }
      if (input.replacement_edge) {
        if (input.replacement_edge.edge_id !== targetEdge.edge_id) {
          throw new ContractError(
            'E_GRAPH_IMMUTABILITY_VIOLATION',
            `Replacement edge_id "${input.replacement_edge.edge_id}" does not match target "${targetEdge.edge_id}"`
          );
        }
        if (
          input.replacement_edge.supersedes_assertion &&
          !sameDigest(input.replacement_edge.supersedes_assertion, targetEdge.assertion_id)
        ) {
          throw new ContractError(
            'E_GRAPH_IMMUTABILITY_VIOLATION',
            'Replacement supersedes_assertion does not match target_assertion_id'
          );
        }
        const replacement = buildHyperEdge({
          edge_id: targetEdge.edge_id,
          edge_kind: input.replacement_edge.edge_kind,
          participants: input.replacement_edge.participants,
          attributes: input.replacement_edge.attributes,
          lattice_coord: targetEdge.lattice_coord,
          valid_window: targetEdge.valid_window,
          tx_from: txNew,
          supersedes_assertion: targetEdge.assertion_id,
          author_principal: authorPrincipal,
          cap_token_digest: input.cap_token.token_digest,
        });
        validateEdgeAgainstVocabulary(replacement, globalRoleVocab);
        pendingEdges.push(replacement);
        createdAssertionIds.push({ ...replacement.assertion_id });
        replacementDigest = replacement.assertion_id;
      }
    }

    nextClosedAtTx.set(targetUrn, txNew);
    nextClosedRepl.set(targetUrn, replacementDigest);

    // Check referential integrity (e.g., retracting/closing a pinned node breaks open HyperEdges)
    const postNodes = new Map(nextNodes);
    for (const n of pendingNodes) {
      postNodes.set(formatContentDigestUrn(n.assertion_id), n as HyperNode);
    }
    const postEdges: Pick<HyperEdge, 'edge_id' | 'participants' | 'valid_window'>[] = [];
    for (const [urn, e] of nextEdges) {
      if (!nextClosedAtTx.has(urn)) {
        postEdges.push(e);
      }
    }
    for (const e of pendingEdges) {
      postEdges.push(e);
    }
    validateNodeRefsAgainstSnapshot(postEdges, postNodes, nextClosedAtTx, txNew);

    const { commitHash } = commitNewSnapshot({
      state,
      txSeq: txNew,
      parentCommits: [head.commitHash],
      nodesByUrn: nextNodes,
      edgesByUrn: nextEdges,
      closedAtTxByUrn: nextClosedAtTx,
      closedByReplacement: nextClosedRepl,
      pendingNodes,
      pendingEdges,
      nonce: input.request_nonce,
    });

    const receipt: AppendAssertionReceipt = {
      branch_id: state.branch.branch_id,
      tx_seq: txNew,
      tx_commit_hash: commitHash,
      assertion_ids: createdAssertionIds,
      closed_assertion_ids: [{ ...input.target_assertion_id }],
    };

    emitEvent({
      event_id: 'OC-EVT-GRAPH-ASSERTION-SUPERSEDED',
      emission_guarantee: 'exactly-once-ledger',
      payload: {
        branch_id: state.branch.branch_id,
        tx_commit_hash: commitHash,
        closed_assertion_id: { ...input.target_assertion_id },
        replacement_assertion_id: replacementDigest ? { ...replacementDigest } : null,
      },
    });

    return receipt;
  }

  function QueryAt(input: QueryAtRequest, ctx?: ContractExecutionContext): QueryResult {
    const state = getBranchOrThrow(input.branch_id);
    assertValidEvalTime(input.eval_time_ns);
    assertValidLatticeCoord(input.lattice_coord, 'lattice_coord');

    authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-READ',
      requiredLatticeCoord: input.lattice_coord,
      currentTxSeq: state.txSeq,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    if (typeof input.valid_time_ns !== 'number' || !Number.isFinite(input.valid_time_ns)) {
      throw new ContractError(
        'E_GRAPH_INVALID_TEMPORAL_COORD',
        `Invalid valid_time_ns: ${String(input.valid_time_ns)}`
      );
    }

    let targetTxSeq: number;
    if (input.tx_time === 'LATEST') {
      targetTxSeq = state.txSeq;
    } else {
      if (
        typeof input.tx_time !== 'number' ||
        !Number.isInteger(input.tx_time) ||
        input.tx_time < 0 ||
        input.tx_time > state.txSeq
      ) {
        throw new ContractError(
          'E_GRAPH_INVALID_TEMPORAL_COORD',
          `Invalid tx_time ${String(input.tx_time)} for branch "${state.branch.branch_id}" (head=${state.txSeq})`
        );
      }
      targetTxSeq = input.tx_time;
    }

    const snapshot = state.commitsBySeq[targetTxSeq];
    if (!snapshot) {
      throw new ContractError(
        'E_GRAPH_INVALID_TEMPORAL_COORD',
        `No commit snapshot at tx_time=${targetTxSeq}`
      );
    }

    const pattern = input.pattern ?? { include_inherited_lattice: false };
    const nodeKindSet =
      pattern.node_kinds && pattern.node_kinds.length > 0 ? new Set(pattern.node_kinds) : null;
    const edgeKindSet =
      pattern.edge_kinds && pattern.edge_kinds.length > 0 ? new Set(pattern.edge_kinds) : null;
    const entityIdSet =
      pattern.entity_ids && pattern.entity_ids.length > 0 ? new Set(pattern.entity_ids) : null;

    const visibleNodes: HyperNode[] = [];
    for (const [urn, node] of snapshot.nodesByUrn) {
      if (node.tx_window.tx_from > targetTxSeq) continue;
      if (!isAssertionOpenAt(snapshot, urn, targetTxSeq)) continue;
      const validEnd = node.valid_window.valid_to_ns ?? Infinity;
      if (input.valid_time_ns < node.valid_window.valid_from_ns || input.valid_time_ns >= validEnd) {
        continue;
      }
      const latticeMatch = pattern.include_inherited_lattice
        ? isCoordRefinedBy(input.lattice_coord, node.lattice_coord, options?.isAxisRefinedBy)
        : isCoordEqual(input.lattice_coord, node.lattice_coord);
      if (!latticeMatch) continue;
      if (nodeKindSet && !nodeKindSet.has(node.node_kind)) continue;
      if (entityIdSet && !entityIdSet.has(node.node_id)) continue;
      visibleNodes.push(deepFreeze(deepClone(node)));
    }

    const visibleEdges: HyperEdge[] = [];
    for (const [urn, edge] of snapshot.edgesByUrn) {
      if (edge.tx_window.tx_from > targetTxSeq) continue;
      if (!isAssertionOpenAt(snapshot, urn, targetTxSeq)) continue;
      const validEnd = edge.valid_window.valid_to_ns ?? Infinity;
      if (input.valid_time_ns < edge.valid_window.valid_from_ns || input.valid_time_ns >= validEnd) {
        continue;
      }
      const latticeMatch = pattern.include_inherited_lattice
        ? isCoordRefinedBy(input.lattice_coord, edge.lattice_coord, options?.isAxisRefinedBy)
        : isCoordEqual(input.lattice_coord, edge.lattice_coord);
      if (!latticeMatch) continue;
      if (edgeKindSet && !edgeKindSet.has(edge.edge_kind)) continue;
      if (entityIdSet) {
        const directMatch = entityIdSet.has(edge.edge_id);
        const participantMatch = Object.values(edge.participants).some((refs) =>
          refs.some((r) => entityIdSet.has(r.node_id))
        );
        if (!directMatch && !participantMatch) continue;
      }
      visibleEdges.push(deepFreeze(deepClone(edge)));
    }

    const sortedNodes = sortNodesCanonical(visibleNodes);
    const sortedEdges = sortEdgesCanonical(visibleEdges);
    const result_digest = computeQueryResultDigest(snapshot.commitHash, sortedNodes, sortedEdges);

    return {
      tx_commit_hash: deepClone(snapshot.commitHash),
      nodes: sortedNodes,
      edges: sortedEdges,
      result_digest,
    };
  }

  function RegisterRoleVocabulary(
    input: RoleVocabularySpec,
    ctx?: ContractExecutionContext
  ): TxCommitHash {
    const trunk = branches.get(TRUNK_BRANCH_ID)!;
    authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-SCHEMA-WRITE',
      requiredLatticeCoord: ALL_LATTICE_COORD,
      currentTxSeq: trunk.txSeq,
      ctx,
      options,
    });

    if (typeof input.edge_kind !== 'string' || input.edge_kind.length === 0) {
      throw new ContractError(
        'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
        'RoleVocabularySpec.edge_kind must be a non-empty string'
      );
    }
    if (!input.roles || typeof input.roles !== 'object' || Object.keys(input.roles).length === 0) {
      throw new ContractError(
        'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
        'RoleVocabularySpec.roles must define at least one role'
      );
    }

    const normalizedRoles: Record<string, RoleCardinality> = {};
    for (const roleName of Object.keys(input.roles).sort(compareUtf16)) {
      const bounds = input.roles[roleName];
      if (
        !bounds ||
        !Number.isInteger(bounds.min_cardinality) ||
        bounds.min_cardinality < 0 ||
        (bounds.max_cardinality !== null &&
          (!Number.isInteger(bounds.max_cardinality) ||
            bounds.max_cardinality < bounds.min_cardinality))
      ) {
        throw new ContractError(
          'E_GRAPH_ROLE_INTEGRITY_VIOLATION',
          `Invalid cardinality bounds for role "${roleName}" on edge_kind "${input.edge_kind}"`
        );
      }
      normalizedRoles[roleName] = {
        min_cardinality: bounds.min_cardinality,
        max_cardinality: bounds.max_cardinality,
      };
    }

    const existing = globalRoleVocab.get(input.edge_kind);
    if (existing) {
      const existingDigest = digestCanonical('branch', existing);
      const nextDigest = digestCanonical('branch', normalizedRoles);
      if (!sameDigest(existingDigest, nextDigest)) {
        throw new ContractError(
          'E_GRAPH_IMMUTABILITY_VIOLATION',
          `Cannot mutate already-registered RoleVocabulary for edge_kind "${input.edge_kind}"`
        );
      }
    } else {
      globalRoleVocab.set(input.edge_kind, deepFreeze(normalizedRoles));
    }

    const schemaEntries = [...globalRoleVocab.keys()]
      .sort(compareUtf16)
      .map((k) => ({ edge_kind: k, roles: globalRoleVocab.get(k)! }));
    return digestCanonical('branch', {
      schema_entries: schemaEntries,
      trunk_head: serializeDigest(trunk.branch.head_merkle_root),
    });
  }

  function ForkBranch(
    input: ForkBranchRequest,
    ctx?: ContractExecutionContext
  ): SpeculativeBranch {
    assertValidEvalTime(input.eval_time_ns);
    assertValidWindow(input.valid_window_scope, 'valid_window_scope');
    assertValidLatticeCoord(input.lattice_scope, 'lattice_scope');

    const parentState = getBranchOrThrow(input.parent_branch_id);

    const creator = authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-BRANCH-FORK',
      requiredLatticeCoord: input.lattice_scope,
      currentTxSeq: parentState.txSeq,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    if (parentState.branch.status === 'ABANDONED') {
      throw new ContractError(
        'E_GRAPH_BRANCH_ALREADY_CLOSED',
        `Cannot fork from ABANDONED branch "${parentState.branch.branch_id}"`
      );
    }

    let baseTxSeq: number;
    if (input.base_tx_time === 'LATEST') {
      baseTxSeq = parentState.txSeq;
    } else {
      if (
        typeof input.base_tx_time !== 'number' ||
        !Number.isInteger(input.base_tx_time) ||
        input.base_tx_time < 0 ||
        input.base_tx_time > parentState.txSeq
      ) {
        throw new ContractError(
          'E_GRAPH_INVALID_TEMPORAL_COORD',
          `Invalid base_tx_time ${String(input.base_tx_time)} for parent "${parentState.branch.branch_id}"`
        );
      }
      baseTxSeq = input.base_tx_time;
    }

    if (
      !isWindowContainedIn(input.valid_window_scope, parentState.branch.valid_window_scope) ||
      !isCoordRefinedBy(input.lattice_scope, parentState.branch.lattice_scope, options?.isAxisRefinedBy)
    ) {
      throw new ContractError(
        'E_GRAPH_OUT_OF_BRANCH_SCOPE',
        `ForkBranch scope exceeds parent branch "${parentState.branch.branch_id}" scope`
      );
    }

    const baseSnapshot = parentState.commitsBySeq[baseTxSeq];
    branchForkCounter += 1;
    const entropyDigest = digestCanonical('branch', {
      parent_branch_id: parentState.branch.branch_id,
      base_merkle_root: serializeDigest(baseSnapshot.commitHash),
      request_nonce: input.request_nonce,
      eval_time_ns: input.eval_time_ns,
      fork_seq: branchForkCounter,
    });
    const branchId = formatDeterministicBranchId(input.eval_time_ns, entropyDigest);

    const branchHeader: SpeculativeBranch = {
      branch_id: branchId,
      parent_branch_id: parentState.branch.branch_id,
      base_tx_seq: baseTxSeq,
      base_merkle_root: deepClone(baseSnapshot.commitHash),
      head_merkle_root: deepClone(baseSnapshot.commitHash),
      valid_window_scope: { ...input.valid_window_scope },
      lattice_scope: { ...input.lattice_scope },
      status: 'OPEN',
      created_by: deepClone(creator),
      created_at_ns: input.eval_time_ns,
    };

    // O(1) CoW allocation: share immutable CommitSnapshot references up to baseTxSeq without copying data
    const commitsBySeq: CommitSnapshot[] = [];
    commitsBySeq[baseTxSeq] = baseSnapshot;

    branches.set(branchId, {
      branch: branchHeader,
      txSeq: baseTxSeq,
      commitsBySeq,
      usedNonces: new Map(),
    });

    emitEvent({
      event_id: 'OC-EVT-GRAPH-BRANCH-FORKED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(branchHeader),
    });

    return deepFreeze(deepClone(branchHeader));
  }

  function DiffBranch(input: DiffBranchRequest, ctx?: ContractExecutionContext): SemanticDelta {
    assertValidEvalTime(input.eval_time_ns);
    assertValidWindow(input.valid_window, 'valid_window');
    assertValidLatticeCoord(input.lattice_scope, 'lattice_scope');

    const stateA = getBranchOrThrow(input.branch_a);
    const stateB = getBranchOrThrow(input.branch_b);

    authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-READ',
      requiredLatticeCoord: input.lattice_scope,
      currentTxSeq: Math.max(stateA.txSeq, stateB.txSeq),
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    const snapA = stateA.commitsBySeq[stateA.txSeq];
    const snapB = stateB.commitsBySeq[stateB.txSeq];
    const lca = findLCA(snapA.commitHash, snapB.commitHash);

    const matchesScope = (w: ValidWindow, c: LatticeCoord): boolean =>
      windowsOverlap(w, input.valid_window) &&
      isCoordRefinedBy(c, input.lattice_scope, options?.isAxisRefinedBy);

    const lcaOpenNodes = getOpenNodesAt(lca, lca.txSeq).filter((n) =>
      matchesScope(n.valid_window, n.lattice_coord)
    );
    const lcaOpenEdges = getOpenEdgesAt(lca, lca.txSeq).filter((e) =>
      matchesScope(e.valid_window, e.lattice_coord)
    );
    const openNodesA = getOpenNodesAt(snapA, snapA.txSeq).filter((n) =>
      matchesScope(n.valid_window, n.lattice_coord)
    );
    const openNodesB = getOpenNodesAt(snapB, snapB.txSeq).filter((n) =>
      matchesScope(n.valid_window, n.lattice_coord)
    );
    const openEdgesA = getOpenEdgesAt(snapA, snapA.txSeq).filter((e) =>
      matchesScope(e.valid_window, e.lattice_coord)
    );
    const openEdgesB = getOpenEdgesAt(snapB, snapB.txSeq).filter((e) =>
      matchesScope(e.valid_window, e.lattice_coord)
    );

    const lcaNodeUrns = new Set(lcaOpenNodes.map((n) => formatContentDigestUrn(n.assertion_id)));
    const lcaEdgeUrns = new Set(lcaOpenEdges.map((e) => formatContentDigestUrn(e.assertion_id)));

    const addedNodesMap = new Map<string, HyperNode>();
    for (const n of [...openNodesA, ...openNodesB]) {
      const urn = formatContentDigestUrn(n.assertion_id);
      if (!lcaNodeUrns.has(urn) && !addedNodesMap.has(urn)) {
        addedNodesMap.set(urn, deepFreeze(deepClone(n)));
      }
    }
    const added_nodes = sortNodesCanonical([...addedNodesMap.values()]);

    const addedEdgesMap = new Map<string, HyperEdge>();
    for (const e of [...openEdgesA, ...openEdgesB]) {
      const urn = formatContentDigestUrn(e.assertion_id);
      if (!lcaEdgeUrns.has(urn) && !addedEdgesMap.has(urn)) {
        addedEdgesMap.set(urn, deepFreeze(deepClone(e)));
      }
    }
    const added_edges = sortEdgesCanonical([...addedEdgesMap.values()]);

    const supersededNodesMap = new Map<string, SupersessionPair>();
    for (const n of lcaOpenNodes) {
      const urn = formatContentDigestUrn(n.assertion_id);
      for (const snap of [snapA, snapB]) {
        if (snap.closedAtTxByUrn.has(urn)) {
          const repl = snap.closedByReplacement.get(urn) ?? null;
          const pairKey = `${urn}->${repl ? formatContentDigestUrn(repl) : 'null'}`;
          if (!supersededNodesMap.has(pairKey)) {
            supersededNodesMap.set(pairKey, {
              old_assertion_id: { ...n.assertion_id },
              new_assertion_id: repl ? { ...repl } : null,
            });
          }
        }
      }
    }
    const superseded_nodes = [...supersededNodesMap.entries()]
      .sort(([ka], [kb]) => compareUtf16(ka, kb))
      .map(([, v]) => v);

    const supersededEdgesMap = new Map<string, SupersessionPair>();
    for (const e of lcaOpenEdges) {
      const urn = formatContentDigestUrn(e.assertion_id);
      for (const snap of [snapA, snapB]) {
        if (snap.closedAtTxByUrn.has(urn)) {
          const repl = snap.closedByReplacement.get(urn) ?? null;
          const pairKey = `${urn}->${repl ? formatContentDigestUrn(repl) : 'null'}`;
          if (!supersededEdgesMap.has(pairKey)) {
            supersededEdgesMap.set(pairKey, {
              old_assertion_id: { ...e.assertion_id },
              new_assertion_id: repl ? { ...repl } : null,
            });
          }
        }
      }
    }
    const superseded_edges = [...supersededEdgesMap.entries()]
      .sort(([ka], [kb]) => compareUtf16(ka, kb))
      .map(([, v]) => v);

    // Attribute overrides & temporal overlaps between active assertions in A and B
    const attribute_overrides: AttributeOverrideDiff[] = [];
    const temporal_overlaps: TemporalOverlapDiff[] = [];

    for (const na of openNodesA) {
      const urnA = formatContentDigestUrn(na.assertion_id);
      for (const nb of openNodesB) {
        const urnB = formatContentDigestUrn(nb.assertion_id);
        if (urnA === urnB) continue;
        if (na.node_id !== nb.node_id || !isCoordEqual(na.lattice_coord, nb.lattice_coord)) continue;
        const inter = intersectWindows(na.valid_window, nb.valid_window);
        if (!inter) continue;

        if (!lcaNodeUrns.has(urnA) || !lcaNodeUrns.has(urnB)) {
          temporal_overlaps.push({
            entity_id: na.node_id,
            lattice_coord: { ...na.lattice_coord },
            window_a: { ...na.valid_window },
            window_b: { ...nb.valid_window },
            intersection_window: inter,
          });
        }

        const leavesA = flattenCanonicalMapLeaves(na.payload);
        const leavesB = flattenCanonicalMapLeaves(nb.payload);
        const allPaths = new Set([...leavesA.keys(), ...leavesB.keys()]);
        for (const fieldPath of [...allPaths].sort(compareUtf16)) {
          const valA = leavesA.has(fieldPath) ? leavesA.get(fieldPath)! : null;
          const valB = leavesB.has(fieldPath) ? leavesB.get(fieldPath)! : null;
          const dA = digestCanonical('node', valA);
          const dB = digestCanonical('node', valB);
          if (!sameDigest(dA, dB)) {
            attribute_overrides.push({
              entity_id: na.node_id,
              field_path: fieldPath,
              val_a_digest: dA,
              val_b_digest: dB,
              lattice_coord: { ...na.lattice_coord },
              valid_window: inter,
            });
          }
        }
      }
    }

    for (const ea of openEdgesA) {
      const urnA = formatContentDigestUrn(ea.assertion_id);
      for (const eb of openEdgesB) {
        const urnB = formatContentDigestUrn(eb.assertion_id);
        if (urnA === urnB) continue;
        if (ea.edge_id !== eb.edge_id || !isCoordEqual(ea.lattice_coord, eb.lattice_coord)) continue;
        const inter = intersectWindows(ea.valid_window, eb.valid_window);
        if (!inter) continue;

        if (!lcaEdgeUrns.has(urnA) || !lcaEdgeUrns.has(urnB)) {
          temporal_overlaps.push({
            entity_id: ea.edge_id,
            lattice_coord: { ...ea.lattice_coord },
            window_a: { ...ea.valid_window },
            window_b: { ...eb.valid_window },
            intersection_window: inter,
          });
        }

        const leavesA = flattenCanonicalMapLeaves(ea.attributes);
        const leavesB = flattenCanonicalMapLeaves(eb.attributes);
        const allPaths = new Set([...leavesA.keys(), ...leavesB.keys()]);
        for (const fieldPath of [...allPaths].sort(compareUtf16)) {
          const valA = leavesA.has(fieldPath) ? leavesA.get(fieldPath)! : null;
          const valB = leavesB.has(fieldPath) ? leavesB.get(fieldPath)! : null;
          const dA = digestCanonical('edge', valA);
          const dB = digestCanonical('edge', valB);
          if (!sameDigest(dA, dB)) {
            attribute_overrides.push({
              entity_id: ea.edge_id,
              field_path: fieldPath,
              val_a_digest: dA,
              val_b_digest: dB,
              lattice_coord: { ...ea.lattice_coord },
              valid_window: inter,
            });
          }
        }
      }
    }

    // Lattice coord shifts relative to LCA
    const latticeShiftMap = new Map<string, LatticeShiftDiff>();
    const lcaCoordsByEntity = new Map<string, LatticeCoord[]>();
    for (const n of lcaOpenNodes) {
      const list = lcaCoordsByEntity.get(n.node_id) ?? [];
      list.push(n.lattice_coord);
      lcaCoordsByEntity.set(n.node_id, list);
    }
    for (const n of added_nodes) {
      const baseCoords = lcaCoordsByEntity.get(n.node_id) ?? [];
      for (const oldCoord of baseCoords) {
        if (isCoordEqual(oldCoord, n.lattice_coord)) continue;
        let direction: LatticeShiftDiff['direction'] = 'SHIFTED';
        if (isCoordRefinedBy(oldCoord, n.lattice_coord, options?.isAxisRefinedBy)) {
          direction = 'WIDENED';
        } else if (isCoordRefinedBy(n.lattice_coord, oldCoord, options?.isAxisRefinedBy)) {
          direction = 'NARROWED';
        }
        const key = `${n.node_id}|${coordKey(oldCoord)}->${coordKey(n.lattice_coord)}`;
        if (!latticeShiftMap.has(key)) {
          latticeShiftMap.set(key, {
            entity_id: n.node_id,
            old_coord: { ...oldCoord },
            new_coord: { ...n.lattice_coord },
            direction,
          });
        }
      }
    }
    const lattice_coord_shifts = [...latticeShiftMap.entries()]
      .sort(([ka], [kb]) => compareUtf16(ka, kb))
      .map(([, v]) => v);

    attribute_overrides.sort((a, b) => {
      const ec = compareUtf16(a.entity_id, b.entity_id);
      if (ec !== 0) return ec;
      return compareUtf16(a.field_path, b.field_path);
    });
    temporal_overlaps.sort((a, b) => {
      const ec = compareUtf16(a.entity_id, b.entity_id);
      if (ec !== 0) return ec;
      return a.intersection_window.valid_from_ns - b.intersection_window.valid_from_ns;
    });

    const deltaBody = {
      lca_merkle_root: deepClone(lca.commitHash),
      added_nodes,
      superseded_nodes,
      added_edges,
      superseded_edges,
      attribute_overrides,
      lattice_coord_shifts,
      temporal_overlaps,
    };
    const delta_digest = digestCanonical('branch', deltaBody);

    return {
      ...deltaBody,
      delta_digest,
    };
  }

  function makeConflictItem(params: Omit<ConflictItem, 'conflict_hash'>): ConflictItem {
    const conflict_hash = digestCanonical('branch', {
      kind: params.kind,
      entity_id: params.entity_id,
      lattice_coord: params.lattice_coord,
      valid_window: params.valid_window,
      source_assertion_id: params.source_assertion_id
        ? serializeDigest(params.source_assertion_id)
        : null,
      target_assertion_id: params.target_assertion_id
        ? serializeDigest(params.target_assertion_id)
        : null,
    });
    return {
      conflict_hash,
      ...params,
    };
  }

  function ResolveAndMerge(
    input: ResolveAndMergeRequest,
    ctx?: ContractExecutionContext
  ): MergeResult {
    assertValidEvalTime(input.eval_time_ns);

    const sourceState = getBranchOrThrow(input.source_branch_id);
    const targetState = getBranchOrThrow(input.target_branch_id);

    authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-BRANCH-MERGE',
      requiredLatticeCoord: sourceState.branch.lattice_scope,
      currentTxSeq: Math.max(sourceState.txSeq, targetState.txSeq),
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    if (sourceState.branch.branch_id === targetState.branch.branch_id) {
      throw new ContractError(
        'E_GRAPH_BRANCH_ISOLATION_BREACH',
        'Cannot merge a branch into itself'
      );
    }

    if (
      sourceState.branch.status !== 'OPEN' &&
      sourceState.branch.status !== 'CONFLICT_BLOCKED'
    ) {
      throw new ContractError(
        'E_GRAPH_BRANCH_ALREADY_CLOSED',
        `Source branch "${sourceState.branch.branch_id}" is already ${sourceState.branch.status}`
      );
    }
    if (targetState.branch.status !== 'OPEN') {
      throw new ContractError(
        'E_GRAPH_BRANCH_ALREADY_CLOSED',
        `Target branch "${targetState.branch.branch_id}" is ${targetState.branch.status}`
      );
    }

    if (typeof input.request_nonce !== 'string' || input.request_nonce.length === 0) {
      throw new ContractError(
        'E_GRAPH_BRANCH_ISOLATION_BREACH',
        'ResolveAndMerge requires a non-empty request_nonce'
      );
    }
    if (targetState.usedNonces.has(input.request_nonce)) {
      throw new ContractError(
        'E_GRAPH_BRANCH_ISOLATION_BREACH',
        `Duplicate merge request_nonce "${input.request_nonce}"`
      );
    }

    const srcHead = sourceState.commitsBySeq[sourceState.txSeq];
    const tgtHead = targetState.commitsBySeq[targetState.txSeq];
    const lca = findLCA(srcHead.commitHash, tgtHead.commitHash);

    const lcaNodes = getOpenNodesAt(lca, lca.txSeq);
    const lcaEdges = getOpenEdgesAt(lca, lca.txSeq);
    const srcOpenNodes = getOpenNodesAt(srcHead, srcHead.txSeq);
    const srcOpenEdges = getOpenEdgesAt(srcHead, srcHead.txSeq);
    const tgtOpenNodes = getOpenNodesAt(tgtHead, tgtHead.txSeq);
    const tgtOpenEdges = getOpenEdgesAt(tgtHead, tgtHead.txSeq);

    const lcaNodeUrns = new Set(lcaNodes.map((n) => formatContentDigestUrn(n.assertion_id)));
    const lcaEdgeUrns = new Set(lcaEdges.map((e) => formatContentDigestUrn(e.assertion_id)));
    const srcOpenNodeUrns = new Set(srcOpenNodes.map((n) => formatContentDigestUrn(n.assertion_id)));
    const tgtOpenNodeUrns = new Set(tgtOpenNodes.map((n) => formatContentDigestUrn(n.assertion_id)));

    const srcAddedNodes = srcOpenNodes.filter(
      (n) => !lcaNodeUrns.has(formatContentDigestUrn(n.assertion_id))
    );
    const tgtAddedNodes = tgtOpenNodes.filter(
      (n) => !lcaNodeUrns.has(formatContentDigestUrn(n.assertion_id))
    );
    const srcAddedEdges = srcOpenEdges.filter(
      (e) => !lcaEdgeUrns.has(formatContentDigestUrn(e.assertion_id))
    );
    const tgtAddedEdges = tgtOpenEdges.filter(
      (e) => !lcaEdgeUrns.has(formatContentDigestUrn(e.assertion_id))
    );

    const conflictMap = new Map<string, ConflictItem>();
    const addConflict = (item: ConflictItem): void => {
      const key = formatContentDigestUrn(item.conflict_hash);
      if (!conflictMap.has(key)) {
        conflictMap.set(key, item);
      }
    };

    // Track structural dual-supersession pairs so we don't double-report them as temporal overlap
    const dualSupersededPairs = new Set<string>();

    // 1. CONFLICT_STRUCTURAL: Dual supersession of shared LCA nodes/edges with differing replacements
    for (const lcaNode of lcaNodes) {
      const urn = formatContentDigestUrn(lcaNode.assertion_id);
      const srcClosed = srcHead.closedAtTxByUrn.has(urn);
      const tgtClosed = tgtHead.closedAtTxByUrn.has(urn);
      if (srcClosed && tgtClosed) {
        const srcRepl = srcHead.closedByReplacement.get(urn) ?? null;
        const tgtRepl = tgtHead.closedByReplacement.get(urn) ?? null;
        const srcNode = srcRepl ? srcHead.nodesByUrn.get(formatContentDigestUrn(srcRepl)) : null;
        const tgtNode = tgtRepl ? tgtHead.nodesByUrn.get(formatContentDigestUrn(tgtRepl)) : null;
        const sameOutcome =
          (srcNode === null && tgtNode === null) ||
          (srcNode !== null &&
            srcNode !== undefined &&
            tgtNode !== null &&
            tgtNode !== undefined &&
            sameDigest(srcNode.payload_digest, tgtNode.payload_digest) &&
            isCoordEqual(srcNode.lattice_coord, tgtNode.lattice_coord) &&
            srcNode.valid_window.valid_from_ns === tgtNode.valid_window.valid_from_ns &&
            srcNode.valid_window.valid_to_ns === tgtNode.valid_window.valid_to_ns);

        if (!sameOutcome) {
          if (srcRepl && tgtRepl) {
            dualSupersededPairs.add(
              `${formatContentDigestUrn(srcRepl)}|${formatContentDigestUrn(tgtRepl)}`
            );
          }
          addConflict(
            makeConflictItem({
              kind: 'CONFLICT_STRUCTURAL',
              entity_id: lcaNode.node_id,
              lattice_coord: { ...lcaNode.lattice_coord },
              valid_window: { ...lcaNode.valid_window },
              source_assertion_id: srcRepl ? { ...srcRepl } : { ...lcaNode.assertion_id },
              target_assertion_id: tgtRepl ? { ...tgtRepl } : { ...lcaNode.assertion_id },
              auto_resolvable: false,
              description: `Divergent supersession of HyperNode "${lcaNode.node_id}" across source and target branches`,
            })
          );
        }
      }
    }

    for (const lcaEdge of lcaEdges) {
      const urn = formatContentDigestUrn(lcaEdge.assertion_id);
      const srcClosed = srcHead.closedAtTxByUrn.has(urn);
      const tgtClosed = tgtHead.closedAtTxByUrn.has(urn);
      if (srcClosed && tgtClosed) {
        const srcRepl = srcHead.closedByReplacement.get(urn) ?? null;
        const tgtRepl = tgtHead.closedByReplacement.get(urn) ?? null;
        const srcEdge = srcRepl ? srcHead.edgesByUrn.get(formatContentDigestUrn(srcRepl)) : null;
        const tgtEdge = tgtRepl ? tgtHead.edgesByUrn.get(formatContentDigestUrn(tgtRepl)) : null;
        const sameOutcome =
          (srcEdge === null && tgtEdge === null) ||
          (srcEdge !== null &&
            srcEdge !== undefined &&
            tgtEdge !== null &&
            tgtEdge !== undefined &&
            sameDigest(srcEdge.attributes_digest, tgtEdge.attributes_digest) &&
            isCoordEqual(srcEdge.lattice_coord, tgtEdge.lattice_coord));

        if (!sameOutcome) {
          if (srcRepl && tgtRepl) {
            dualSupersededPairs.add(
              `${formatContentDigestUrn(srcRepl)}|${formatContentDigestUrn(tgtRepl)}`
            );
          }
          addConflict(
            makeConflictItem({
              kind: 'CONFLICT_STRUCTURAL',
              entity_id: lcaEdge.edge_id,
              lattice_coord: { ...lcaEdge.lattice_coord },
              valid_window: { ...lcaEdge.valid_window },
              source_assertion_id: srcRepl ? { ...srcRepl } : { ...lcaEdge.assertion_id },
              target_assertion_id: tgtRepl ? { ...tgtRepl } : { ...lcaEdge.assertion_id },
              auto_resolvable: false,
              description: `Divergent supersession of HyperEdge "${lcaEdge.edge_id}" across source and target branches`,
            })
          );
        }
      }
    }

    // Dangling HyperEdge referencing node retracted in the other branch (INV-GRAPH-007)
    const tgtOpenNodeIds = new Set(tgtOpenNodes.map((n) => n.node_id));
    for (const edge of srcAddedEdges) {
      for (const refs of Object.values(edge.participants)) {
        for (const ref of refs) {
          if (ref.pinned_assertion_id !== null) {
            const pinUrn = formatContentDigestUrn(ref.pinned_assertion_id);
            if (!tgtOpenNodeUrns.has(pinUrn) && !srcOpenNodeUrns.has(pinUrn)) {
              addConflict(
                makeConflictItem({
                  kind: 'CONFLICT_STRUCTURAL',
                  entity_id: edge.edge_id,
                  lattice_coord: { ...edge.lattice_coord },
                  valid_window: { ...edge.valid_window },
                  source_assertion_id: { ...edge.assertion_id },
                  target_assertion_id: { ...ref.pinned_assertion_id },
                  auto_resolvable: false,
                  description: `Source HyperEdge "${edge.edge_id}" pins retracted node assertion "${pinUrn}"`,
                })
              );
            } else if (tgtHead.closedAtTxByUrn.has(pinUrn)) {
              addConflict(
                makeConflictItem({
                  kind: 'CONFLICT_STRUCTURAL',
                  entity_id: edge.edge_id,
                  lattice_coord: { ...edge.lattice_coord },
                  valid_window: { ...edge.valid_window },
                  source_assertion_id: { ...edge.assertion_id },
                  target_assertion_id: { ...ref.pinned_assertion_id },
                  auto_resolvable: false,
                  description: `Source HyperEdge "${edge.edge_id}" pins node assertion "${pinUrn}" retracted on target`,
                })
              );
            }
          } else if (!tgtOpenNodeIds.has(ref.node_id) && !srcOpenNodes.some((n) => n.node_id === ref.node_id)) {
            addConflict(
              makeConflictItem({
                kind: 'CONFLICT_STRUCTURAL',
                entity_id: edge.edge_id,
                lattice_coord: { ...edge.lattice_coord },
                valid_window: { ...edge.valid_window },
                source_assertion_id: { ...edge.assertion_id },
                target_assertion_id: null,
                auto_resolvable: false,
                description: `Source HyperEdge "${edge.edge_id}" references node "${ref.node_id}" missing in merged state`,
              })
            );
          } else if (
            lcaNodes.some((ln) => ln.node_id === ref.node_id) &&
            !tgtOpenNodeIds.has(ref.node_id)
          ) {
            addConflict(
              makeConflictItem({
                kind: 'CONFLICT_STRUCTURAL',
                entity_id: edge.edge_id,
                lattice_coord: { ...edge.lattice_coord },
                valid_window: { ...edge.valid_window },
                source_assertion_id: { ...edge.assertion_id },
                target_assertion_id: null,
                auto_resolvable: false,
                description: `Source HyperEdge "${edge.edge_id}" references node "${ref.node_id}" retracted on target`,
              })
            );
          }
        }
      }
    }

    const srcOpenNodeIds = new Set(srcOpenNodes.map((n) => n.node_id));
    for (const edge of tgtAddedEdges) {
      for (const refs of Object.values(edge.participants)) {
        for (const ref of refs) {
          if (ref.pinned_assertion_id !== null) {
            const pinUrn = formatContentDigestUrn(ref.pinned_assertion_id);
            if (srcHead.closedAtTxByUrn.has(pinUrn)) {
              addConflict(
                makeConflictItem({
                  kind: 'CONFLICT_STRUCTURAL',
                  entity_id: edge.edge_id,
                  lattice_coord: { ...edge.lattice_coord },
                  valid_window: { ...edge.valid_window },
                  source_assertion_id: { ...ref.pinned_assertion_id },
                  target_assertion_id: { ...edge.assertion_id },
                  auto_resolvable: false,
                  description: `Target HyperEdge "${edge.edge_id}" pins node assertion "${pinUrn}" retracted on source`,
                })
              );
            }
          } else if (
            lcaNodes.some((ln) => ln.node_id === ref.node_id) &&
            !srcOpenNodeIds.has(ref.node_id)
          ) {
            addConflict(
              makeConflictItem({
                kind: 'CONFLICT_STRUCTURAL',
                entity_id: edge.edge_id,
                lattice_coord: { ...edge.lattice_coord },
                valid_window: { ...edge.valid_window },
                source_assertion_id: null,
                target_assertion_id: { ...edge.assertion_id },
                auto_resolvable: false,
                description: `Target HyperEdge "${edge.edge_id}" references node "${ref.node_id}" retracted on source`,
              })
            );
          }
        }
      }
    }

    // 2. CONFLICT_TEMPORAL_OVERLAP & 3. CONFLICT_AMBIGUOUS_DIAMOND
    const effectiveTgtNodesForCompare = tgtOpenNodes.filter(
      (tn) => !srcHead.closedAtTxByUrn.has(formatContentDigestUrn(tn.assertion_id))
    );
    const effectiveTgtEdgesForCompare = tgtOpenEdges.filter(
      (te) => !srcHead.closedAtTxByUrn.has(formatContentDigestUrn(te.assertion_id))
    );

    for (const nSrc of srcAddedNodes) {
      const urnSrc = formatContentDigestUrn(nSrc.assertion_id);
      for (const nTgt of effectiveTgtNodesForCompare) {
        const urnTgt = formatContentDigestUrn(nTgt.assertion_id);
        if (urnSrc === urnTgt || nSrc.node_id !== nTgt.node_id) continue;
        if (dualSupersededPairs.has(`${urnSrc}|${urnTgt}`)) continue;
        const inter = intersectWindows(nSrc.valid_window, nTgt.valid_window);
        if (!inter) continue;

        if (isCoordEqual(nSrc.lattice_coord, nTgt.lattice_coord)) {
          if (!sameDigest(nSrc.payload_digest, nTgt.payload_digest)) {
            addConflict(
              makeConflictItem({
                kind: 'CONFLICT_TEMPORAL_OVERLAP',
                entity_id: nSrc.node_id,
                lattice_coord: { ...nSrc.lattice_coord },
                valid_window: inter,
                source_assertion_id: { ...nSrc.assertion_id },
                target_assertion_id: { ...nTgt.assertion_id },
                auto_resolvable: false,
                description: `Overlapping valid_window for HyperNode "${nSrc.node_id}" at identical coordinate`,
              })
            );
          }
        } else {
          const srcRefinesTgt = isCoordRefinedBy(
            nSrc.lattice_coord,
            nTgt.lattice_coord,
            options?.isAxisRefinedBy
          );
          const tgtRefinesSrc = isCoordRefinedBy(
            nTgt.lattice_coord,
            nSrc.lattice_coord,
            options?.isAxisRefinedBy
          );
          if (
            !srcRefinesTgt &&
            !tgtRefinesSrc &&
            coordSpecificity(nSrc.lattice_coord) === coordSpecificity(nTgt.lattice_coord) &&
            !sameDigest(nSrc.payload_digest, nTgt.payload_digest)
          ) {
            addConflict(
              makeConflictItem({
                kind: 'CONFLICT_AMBIGUOUS_DIAMOND',
                entity_id: nSrc.node_id,
                lattice_coord: { ...nSrc.lattice_coord },
                valid_window: inter,
                source_assertion_id: { ...nSrc.assertion_id },
                target_assertion_id: { ...nTgt.assertion_id },
                auto_resolvable: false,
                description: `Incomparable equal-rank lattice diamond on HyperNode "${nSrc.node_id}"`,
              })
            );
          }
        }
      }
    }

    for (const eSrc of srcAddedEdges) {
      const urnSrc = formatContentDigestUrn(eSrc.assertion_id);
      for (const eTgt of effectiveTgtEdgesForCompare) {
        const urnTgt = formatContentDigestUrn(eTgt.assertion_id);
        if (urnSrc === urnTgt || eSrc.edge_id !== eTgt.edge_id) continue;
        if (dualSupersededPairs.has(`${urnSrc}|${urnTgt}`)) continue;
        const inter = intersectWindows(eSrc.valid_window, eTgt.valid_window);
        if (!inter) continue;

        if (isCoordEqual(eSrc.lattice_coord, eTgt.lattice_coord)) {
          if (!sameDigest(eSrc.attributes_digest, eTgt.attributes_digest)) {
            addConflict(
              makeConflictItem({
                kind: 'CONFLICT_TEMPORAL_OVERLAP',
                entity_id: eSrc.edge_id,
                lattice_coord: { ...eSrc.lattice_coord },
                valid_window: inter,
                source_assertion_id: { ...eSrc.assertion_id },
                target_assertion_id: { ...eTgt.assertion_id },
                auto_resolvable: false,
                description: `Overlapping valid_window for HyperEdge "${eSrc.edge_id}" at identical coordinate`,
              })
            );
          }
        }
      }
    }

    // 4. CONFLICT_SEMANTIC_INVARIANT: Active Claim paired with NegatesEdge at overlapping (valid_window, lattice_coord)
    const combinedNodesMap = new Map<string, HyperNode>();
    for (const n of effectiveTgtNodesForCompare) {
      combinedNodesMap.set(formatContentDigestUrn(n.assertion_id), n);
    }
    for (const n of srcAddedNodes) {
      combinedNodesMap.set(formatContentDigestUrn(n.assertion_id), n);
    }
    const combinedEdgesMap = new Map<string, HyperEdge>();
    for (const e of effectiveTgtEdgesForCompare) {
      combinedEdgesMap.set(formatContentDigestUrn(e.assertion_id), e);
    }
    for (const e of srcAddedEdges) {
      combinedEdgesMap.set(formatContentDigestUrn(e.assertion_id), e);
    }

    const claimNodes = [...combinedNodesMap.values()].filter((n) => n.node_kind === 'Claim');
    const negatesEdges = [...combinedEdgesMap.values()].filter(
      (e) => e.edge_kind === 'NegatesEdge'
    );
    for (const negEdge of negatesEdges) {
      const referencedIds = new Set<string>();
      for (const refs of Object.values(negEdge.participants)) {
        for (const r of refs) {
          referencedIds.add(r.node_id);
        }
      }
      for (const claim of claimNodes) {
        if (!referencedIds.has(claim.node_id)) continue;
        const inter = intersectWindows(claim.valid_window, negEdge.valid_window);
        if (!inter) continue;
        const coordCompatible =
          isCoordRefinedBy(claim.lattice_coord, negEdge.lattice_coord, options?.isAxisRefinedBy) ||
          isCoordRefinedBy(negEdge.lattice_coord, claim.lattice_coord, options?.isAxisRefinedBy);
        if (!coordCompatible) continue;
        addConflict(
          makeConflictItem({
            kind: 'CONFLICT_SEMANTIC_INVARIANT',
            entity_id: claim.node_id,
            lattice_coord: { ...claim.lattice_coord },
            valid_window: inter,
            source_assertion_id: { ...negEdge.assertion_id },
            target_assertion_id: { ...claim.assertion_id },
            auto_resolvable: false,
            description: `Semantic invariant violation: active Claim "${claim.node_id}" paired with NegatesEdge "${negEdge.edge_id}"`,
          })
        );
      }
    }

    const conflicts = [...conflictMap.values()].sort((a, b) =>
      compareUtf16(a.conflict_hash.digest_hex, b.conflict_hash.digest_hex)
    );

    // Build ResolutionAttestation map if ATTESTED_RESOLUTION
    const resolvedAttestations = new Map<string, ResolutionAttestation>();
    let hasUnresolvedConflict = false;

    if (conflicts.length > 0) {
      if (input.merge_policy === 'STRICT_FAIL_ON_CONFLICT') {
        hasUnresolvedConflict = true;
      } else {
        const attestationsByHash = new Map<string, ResolutionAttestation>();
        for (const att of input.resolution_attestations ?? []) {
          attestationsByHash.set(formatContentDigestUrn(att.conflict_hash), att);
        }

        for (const conflict of conflicts) {
          const hashUrn = formatContentDigestUrn(conflict.conflict_hash);
          const att = attestationsByHash.get(hashUrn);
          if (!att) {
            hasUnresolvedConflict = true;
            break;
          }
          // Semantic invariant contradictions can never be bypassed with EXPLICIT_OVERRIDE
          if (
            conflict.kind === 'CONFLICT_SEMANTIC_INVARIANT' &&
            att.resolution_strategy === 'EXPLICIT_OVERRIDE'
          ) {
            hasUnresolvedConflict = true;
            break;
          }
          const sigValid = verifyResolutionAttestationSignature({
            digest: conflict.conflict_hash,
            signature: att.signature,
            signer: att.signer,
            evalTimeNs: input.eval_time_ns,
            currentTxSeq: targetState.txSeq,
            ctx,
            options,
          });
          if (!sigValid) {
            hasUnresolvedConflict = true;
            break;
          }
          resolvedAttestations.set(hashUrn, att);
        }
      }
    }

    if (hasUnresolvedConflict) {
      const affectedCoordsMap = new Map<string, LatticeCoord>();
      for (const c of conflicts) {
        affectedCoordsMap.set(coordKey(c.lattice_coord), { ...c.lattice_coord });
      }
      const affected_lattice_coords = [...affectedCoordsMap.entries()]
        .sort(([ka], [kb]) => compareUtf16(ka, kb))
        .map(([, v]) => v);
      const escalation_targets = ['S05', 'S09'];
      const bundleBody = {
        source_branch_id: sourceState.branch.branch_id,
        target_branch_id: targetState.branch.branch_id,
        lca_merkle_root: deepClone(lca.commitHash),
        conflicts,
        affected_lattice_coords,
        escalation_targets,
      };
      const bundle_digest = digestCanonical('branch', bundleBody);
      const bundle: ConflictBundle = {
        conflict_bundle_id: `cb-${bundle_digest.digest_hex.slice(0, 16)}`,
        ...bundleBody,
        bundle_digest,
      };

      // Fail-closed: target_branch stays byte-for-byte unchanged; source_branch transitions to CONFLICT_BLOCKED
      sourceState.branch.status = 'CONFLICT_BLOCKED';

      emitEvent({
        event_id: 'OC-EVT-GRAPH-BRANCH-MERGE-BLOCKED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(bundle),
      });

      throw new ConflictMergeError(bundle);
    }

    // Apply conflict-free (or attested) merge onto target_branch atomically
    const mergeTxSeq = targetState.txSeq + 1;
    const nextNodes = new Map(tgtHead.nodesByUrn);
    const nextEdges = new Map(tgtHead.edgesByUrn);
    const nextClosedAtTx = new Map(tgtHead.closedAtTxByUrn);
    const nextClosedRepl = new Map(tgtHead.closedByReplacement);
    const pendingNodes: (Omit<HyperNode, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[] = [];
    const pendingEdges: (Omit<HyperEdge, 'merkle_commit'> & { merkle_commit?: TxCommitHash })[] = [];

    const retractedSourceUrns = new Set<string>();
    const overrideTargetCloseMap = new Map<string, ContentDigest | null>();
    const splitTargets = new Map<string, HyperNode>();

    for (const conflict of conflicts) {
      const att = resolvedAttestations.get(formatContentDigestUrn(conflict.conflict_hash))!;
      const srcUrn = conflict.source_assertion_id
        ? formatContentDigestUrn(conflict.source_assertion_id)
        : null;
      const tgtUrn = conflict.target_assertion_id
        ? formatContentDigestUrn(conflict.target_assertion_id)
        : null;

      if (att.resolution_strategy === 'RETRACT_COMPETITOR') {
        if (srcUrn) retractedSourceUrns.add(srcUrn);
      } else if (att.resolution_strategy === 'EXPLICIT_OVERRIDE') {
        if (tgtUrn && !nextClosedAtTx.has(tgtUrn)) {
          overrideTargetCloseMap.set(tgtUrn, conflict.source_assertion_id);
        }
      } else if (att.resolution_strategy === 'SPLIT_INTERVAL') {
        if (srcUrn && tgtUrn && nextNodes.has(tgtUrn) && srcHead.nodesByUrn.has(srcUrn)) {
          splitTargets.set(tgtUrn, srcHead.nodesByUrn.get(srcUrn)!);
        } else if (tgtUrn && !nextClosedAtTx.has(tgtUrn)) {
          overrideTargetCloseMap.set(tgtUrn, conflict.source_assertion_id);
        }
      }
    }

    // Close LCA assertions closed in source (unless source's replacement was retracted by attestation)
    for (const lcaNode of lcaNodes) {
      const urn = formatContentDigestUrn(lcaNode.assertion_id);
      if (srcHead.closedAtTxByUrn.has(urn) && !nextClosedAtTx.has(urn)) {
        const repl = srcHead.closedByReplacement.get(urn) ?? null;
        if (repl && retractedSourceUrns.has(formatContentDigestUrn(repl))) {
          continue;
        }
        nextClosedAtTx.set(urn, mergeTxSeq);
        nextClosedRepl.set(urn, repl ? { ...repl } : null);
      }
    }
    for (const lcaEdge of lcaEdges) {
      const urn = formatContentDigestUrn(lcaEdge.assertion_id);
      if (srcHead.closedAtTxByUrn.has(urn) && !nextClosedAtTx.has(urn)) {
        const repl = srcHead.closedByReplacement.get(urn) ?? null;
        if (repl && retractedSourceUrns.has(formatContentDigestUrn(repl))) {
          continue;
        }
        nextClosedAtTx.set(urn, mergeTxSeq);
        nextClosedRepl.set(urn, repl ? { ...repl } : null);
      }
    }

    // Apply attested EXPLICIT_OVERRIDE closures on target
    for (const [tgtUrn, repl] of overrideTargetCloseMap) {
      if (!nextClosedAtTx.has(tgtUrn)) {
        nextClosedAtTx.set(tgtUrn, mergeTxSeq);
        nextClosedRepl.set(tgtUrn, repl ? { ...repl } : null);
      }
    }

    // Apply attested SPLIT_INTERVAL slices on target nodes
    for (const [tgtUrn, nSrc] of splitTargets) {
      const nTgt = nextNodes.get(tgtUrn)!;
      if (!nextClosedAtTx.has(tgtUrn)) {
        nextClosedAtTx.set(tgtUrn, mergeTxSeq);
        nextClosedRepl.set(tgtUrn, { ...nSrc.assertion_id });
      }
      if (nTgt.valid_window.valid_from_ns < nSrc.valid_window.valid_from_ns) {
        pendingNodes.push(
          buildHyperNode({
            node_id: nTgt.node_id,
            node_kind: nTgt.node_kind,
            payload: nTgt.payload,
            lattice_coord: nTgt.lattice_coord,
            valid_window: {
              valid_from_ns: nTgt.valid_window.valid_from_ns,
              valid_to_ns: nSrc.valid_window.valid_from_ns,
            },
            tx_from: mergeTxSeq,
            supersedes_assertion: nTgt.assertion_id,
            author_principal: nTgt.author_principal,
            cap_token_digest: input.cap_token.token_digest,
            preservedExtensions: nTgt._preservedExtensions,
          })
        );
      }
      if (
        nSrc.valid_window.valid_to_ns !== null &&
        (nTgt.valid_window.valid_to_ns === null ||
          nSrc.valid_window.valid_to_ns < nTgt.valid_window.valid_to_ns)
      ) {
        pendingNodes.push(
          buildHyperNode({
            node_id: nTgt.node_id,
            node_kind: nTgt.node_kind,
            payload: nTgt.payload,
            lattice_coord: nTgt.lattice_coord,
            valid_window: {
              valid_from_ns: nSrc.valid_window.valid_to_ns,
              valid_to_ns: nTgt.valid_window.valid_to_ns,
            },
            tx_from: mergeTxSeq,
            supersedes_assertion: nTgt.assertion_id,
            author_principal: nTgt.author_principal,
            cap_token_digest: input.cap_token.token_digest,
            preservedExtensions: nTgt._preservedExtensions,
          })
        );
      }
    }

    // Add surviving source nodes and edges
    for (const n of srcAddedNodes) {
      const urn = formatContentDigestUrn(n.assertion_id);
      if (retractedSourceUrns.has(urn)) continue;
      if (!nextNodes.has(urn)) {
        pendingNodes.push({
          ...deepClone(n),
          tx_window: { tx_from: mergeTxSeq, tx_to: null },
        });
      }
    }
    for (const e of srcAddedEdges) {
      const urn = formatContentDigestUrn(e.assertion_id);
      if (retractedSourceUrns.has(urn)) continue;
      if (!nextEdges.has(urn)) {
        pendingEdges.push({
          ...deepClone(e),
          tx_window: { tx_from: mergeTxSeq, tx_to: null },
        });
      }
    }

    const appliedDeltaDigest = digestCanonical('branch', {
      lca_merkle_root: serializeDigest(lca.commitHash),
      source_head: serializeDigest(srcHead.commitHash),
      target_head: serializeDigest(tgtHead.commitHash),
      added_node_ids: pendingNodes.map((n) => serializeDigest(n.assertion_id)),
      added_edge_ids: pendingEdges.map((e) => serializeDigest(e.assertion_id)),
    });

    const merkle_parents = [deepClone(tgtHead.commitHash), deepClone(srcHead.commitHash)];
    const { commitHash } = commitNewSnapshot({
      state: targetState,
      txSeq: mergeTxSeq,
      parentCommits: merkle_parents,
      nodesByUrn: nextNodes,
      edgesByUrn: nextEdges,
      closedAtTxByUrn: nextClosedAtTx,
      closedByReplacement: nextClosedRepl,
      pendingNodes,
      pendingEdges,
      nonce: input.request_nonce,
    });

    sourceState.branch.status = 'MERGED';

    const result: MergeResult = {
      target_branch_id: targetState.branch.branch_id,
      source_branch_id: sourceState.branch.branch_id,
      merge_tx_commit_hash: commitHash,
      merkle_parents,
      applied_delta_digest: appliedDeltaDigest,
    };

    emitEvent({
      event_id: 'OC-EVT-GRAPH-BRANCH-MERGED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(result),
    });

    return result;
  }

  function AbandonBranch(
    input: AbandonBranchRequest,
    ctx?: ContractExecutionContext
  ): SpeculativeBranch {
    assertValidEvalTime(input.eval_time_ns);
    const state = getBranchOrThrow(input.branch_id);

    authorizeGraphCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-BRANCH-MERGE',
      requiredLatticeCoord: state.branch.lattice_scope,
      currentTxSeq: state.txSeq,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    if (state.branch.branch_id === TRUNK_BRANCH_ID) {
      throw new ContractError(
        'E_GRAPH_BRANCH_ISOLATION_BREACH',
        'Cannot abandon trunk branch'
      );
    }

    if (state.branch.status === 'MERGED' || state.branch.status === 'ABANDONED') {
      throw new ContractError(
        'E_GRAPH_BRANCH_ALREADY_CLOSED',
        `Branch "${state.branch.branch_id}" is already ${state.branch.status}`
      );
    }

    state.branch.status = 'ABANDONED';
    return deepFreeze(deepClone(state.branch));
  }

  return {
    AppendAssertion,
    SupersedeAssertion,
    QueryAt,
    RegisterRoleVocabulary,
    ForkBranch,
    DiffBranch,
    ResolveAndMerge,
    AbandonBranch,
    getBranch(branchId: BranchId): SpeculativeBranch | undefined {
      const found = branches.get(branchId);
      return found ? deepFreeze(deepClone(found.branch)) : undefined;
    },
    getEvents(): readonly HypergraphEvent[] {
      return [...events];
    },
  };
}
