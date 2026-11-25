import {
  AxisKind_VARIANTS,
  type AppendAssertionReceipt,
  type AxisKind,
  type AxisPoset,
  type AxisPosetSpec,
  type AxisPosetUpdatedEvent,
  type BranchId,
  type CanonicalMap,
  type ContractExecutionContext,
  type DiamondConflictDetail,
  type FieldProvenance,
  type HyperEdge,
  type HyperNode,
  type LatticeCoord,
  type LatticeDiamondDetectedEvent,
  type OcCtrGraph002Contract,
  type OverrideEdgeInput,
  type ProvenanceTrace,
  type ResolvedProjection,
  type ResolveEffectiveGraphRequest,
  type TxCommitHash,
  type TxWindow,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import { authorizeGraphOperation, type LatticeTrustContext } from './auth.js';
import {
  canonicalizeMap,
  compareDigests,
  compareUtf16,
  computeGraphDigest,
  dedupAndSortDigests,
  digestKey,
  sortEdgeParticipants,
  sortProvenanceTraces,
  sortResolvedEdges,
  sortResolvedNodes,
} from './canonical.js';
import { throwLatticeError } from './errors.js';
import {
  decomposeCanonicalMap,
  isStrictSegmentPrefix,
  reconstructCanonicalMap,
  type DecomposedLeaf,
} from './overlay.js';
import { coordEquals, ProductLatticeRegistry, UNIVERSAL_TOP } from './poset.js';

export type LatticeGraphEvent = AxisPosetUpdatedEvent | LatticeDiamondDetectedEvent;

export interface LatticeResolverOptions {
  initialPosets?: Partial<Record<AxisKind, AxisPoset>>;
  initialNodes?: readonly HyperNode[];
  initialEdges?: readonly HyperEdge[];
  branches?: readonly { branchId: BranchId; parentBranchId?: BranchId | null; baseTxSeq?: number }[];
  trustContext?: LatticeTrustContext;
  onEvent?: (event: LatticeGraphEvent) => void;
}

interface StoredOverrideEdge {
  assertionId: ContentDigest;
  winnerAssertionId: ContentDigest;
  loserAssertionId: ContentDigest;
  scopeCoord: LatticeCoord;
  txWindow: TxWindow;
  validWindow: ValidWindow;
}

interface BranchState {
  branchId: BranchId;
  parentBranchId: BranchId | null;
  baseTxSeq: number;
  txSeq: number;
  commits: Map<number, TxCommitHash>;
  nodes: HyperNode[];
  edges: HyperEdge[];
  overrideEdges: StoredOverrideEdge[];
}

export interface LatticeResolver extends OcCtrGraph002Contract {
  RegisterAxisPoset(input: AxisPosetSpec, ctx?: ContractExecutionContext): TxCommitHash;
  AddOverrideEdge(input: OverrideEdgeInput, ctx?: ContractExecutionContext): AppendAssertionReceipt;
  ResolveEffectiveGraph(input: ResolveEffectiveGraphRequest, ctx?: ContractExecutionContext): ResolvedProjection;
  registerBranch(branchId: BranchId, parentBranchId?: BranchId | null, baseTxSeq?: number): void;
  ingestNode(branchId: BranchId, node: HyperNode): void;
  ingestNodes(branchId: BranchId, nodes: readonly HyperNode[]): void;
  ingestEdge(branchId: BranchId, edge: HyperEdge): void;
  ingestEdges(branchId: BranchId, edges: readonly HyperEdge[]): void;
  setTrustContext(trustContext: LatticeTrustContext | undefined): void;
  getPoset(axis: AxisKind): AxisPoset;
  getAxisDepth(axis: AxisKind, element: string): number;
  isCoordSpecializing(narrow: LatticeCoord, wide: LatticeCoord): boolean;
  getEmittedEvents(): readonly LatticeGraphEvent[];
  clearEmittedEvents(): void;
}

const ALL_WILDCARD_COORD: LatticeCoord = {
  brand: UNIVERSAL_TOP,
  region: UNIVERSAL_TOP,
  locale: UNIVERSAL_TOP,
  channel: UNIVERSAL_TOP,
};

function isVisible(
  txWindow: TxWindow,
  validWindow: ValidWindow,
  txTime: number,
  validTimeNs: number
): boolean {
  const txOk =
    txTime >= txWindow.tx_from && (txWindow.tx_to === null || txTime < txWindow.tx_to);
  const validOk =
    validTimeNs >= validWindow.valid_from_ns &&
    (validWindow.valid_to_ns === null || validTimeNs < validWindow.valid_to_ns);
  return txOk && validOk;
}

function validWindowsOverlap(a: ValidWindow, b: ValidWindow): boolean {
  const aEnd = a.valid_to_ns ?? Number.POSITIVE_INFINITY;
  const bEnd = b.valid_to_ns ?? Number.POSITIVE_INFINITY;
  return a.valid_from_ns < bEnd && b.valid_from_ns < aEnd;
}

function normalizeAxisPriority(priority: readonly AxisKind[]): AxisKind[] {
  const seen = new Set<AxisKind>();
  const out: AxisKind[] = [];
  for (const axis of priority) {
    if (AxisKind_VARIANTS.includes(axis) && !seen.has(axis)) {
      seen.add(axis);
      out.push(axis);
    }
  }
  for (const axis of AxisKind_VARIANTS) {
    if (!seen.has(axis)) {
      seen.add(axis);
      out.push(axis);
    }
  }
  return out;
}

const AXIS_PROP_MAP: Record<AxisKind, keyof LatticeCoord> = {
  B: 'brand',
  R: 'region',
  L: 'locale',
  C: 'channel',
};

/**
 * Instantiates the S02 4D BRLC Product Lattice Resolver implementing OcCtrGraph002Contract.
 */
export function createLatticeResolver(options: LatticeResolverOptions = {}): LatticeResolver {
  const registry = new ProductLatticeRegistry(options.initialPosets);
  const branches = new Map<BranchId, BranchState>();
  const emittedEvents: LatticeGraphEvent[] = [];
  let trustContext = options.trustContext;
  let globalPosetSeq = 0;

  const emit = (event: LatticeGraphEvent): void => {
    emittedEvents.push(event);
    options.onEvent?.(event);
  };

  const ensureBranchInit = (
    branchId: BranchId,
    parentBranchId: BranchId | null = null,
    baseTxSeq = 0
  ): BranchState => {
    const existing = branches.get(branchId);
    if (existing) return existing;
    if (parentBranchId !== null && !branches.has(parentBranchId)) {
      throwLatticeError('E_GRAPH_BRANCH_NOT_FOUND', `Parent branch "${parentBranchId}" not found`);
    }
    const genesisCommit = computeGraphDigest('branch', {
      branch_id: branchId,
      parent_branch_id: parentBranchId,
      base_tx_seq: baseTxSeq,
      tx_seq: baseTxSeq,
    });
    const state: BranchState = {
      branchId,
      parentBranchId,
      baseTxSeq,
      txSeq: baseTxSeq,
      commits: new Map([[baseTxSeq, genesisCommit]]),
      nodes: [],
      edges: [],
      overrideEdges: [],
    };
    branches.set(branchId, state);
    return state;
  };

  // Initialize trunk by default
  ensureBranchInit('trunk', null, 0);
  if (options.branches) {
    for (const b of options.branches) {
      ensureBranchInit(b.branchId, b.parentBranchId ?? null, b.baseTxSeq ?? 0);
    }
  }

  const getBranchOrThrow = (branchId: BranchId): BranchState => {
    const branch = branches.get(branchId);
    if (!branch) {
      throwLatticeError('E_GRAPH_BRANCH_NOT_FOUND', `Branch "${branchId}" not found`);
    }
    return branch;
  };

  const collectLineageData = (
    branchId: BranchId
  ): {
    nodes: HyperNode[];
    edges: HyperEdge[];
    overrideEdges: StoredOverrideEdge[];
  } => {
    const chain: Array<{ branch: BranchState; maxTx: number }> = [];
    let current: BranchState | undefined = getBranchOrThrow(branchId);
    let maxTx = Number.POSITIVE_INFINITY;

    while (current) {
      chain.push({ branch: current, maxTx });
      if (current.parentBranchId === null) break;
      maxTx = current.baseTxSeq;
      current = branches.get(current.parentBranchId);
    }

    const nodes: HyperNode[] = [];
    const edges: HyperEdge[] = [];
    const overrideEdges: StoredOverrideEdge[] = [];

    for (let i = chain.length - 1; i >= 0; i--) {
      const { branch, maxTx: capTx } = chain[i]!;
      for (const n of branch.nodes) {
        if (n.tx_window.tx_from <= capTx) nodes.push(n);
      }
      for (const e of branch.edges) {
        if (e.tx_window.tx_from <= capTx) edges.push(e);
      }
      for (const o of branch.overrideEdges) {
        if (o.txWindow.tx_from <= capTx) overrideEdges.push(o);
      }
    }

    return { nodes, edges, overrideEdges };
  };

  const resolveCommitHashAtTx = (branch: BranchState, txTime: number): TxCommitHash => {
    let bestSeq = -1;
    let bestHash: TxCommitHash | undefined;
    for (const [seq, hash] of branch.commits.entries()) {
      if (seq <= txTime && seq > bestSeq) {
        bestSeq = seq;
        bestHash = hash;
      }
    }
    if (bestHash) return bestHash;
    return computeGraphDigest('branch', { branch_id: branch.branchId, tx_seq: txTime });
  };

  const ingestNode = (branchId: BranchId, node: HyperNode): void => {
    const branch = getBranchOrThrow(branchId);
    branch.nodes.push(node);
    if (node.tx_window.tx_from > branch.txSeq) {
      branch.txSeq = node.tx_window.tx_from;
      branch.commits.set(
        branch.txSeq,
        node.merkle_commit ?? computeGraphDigest('branch', { branch_id: branchId, tx_seq: branch.txSeq })
      );
    }
  };

  const ingestEdge = (branchId: BranchId, edge: HyperEdge): void => {
    const branch = getBranchOrThrow(branchId);
    branch.edges.push(edge);
    if (edge.tx_window.tx_from > branch.txSeq) {
      branch.txSeq = edge.tx_window.tx_from;
      branch.commits.set(
        branch.txSeq,
        edge.merkle_commit ?? computeGraphDigest('branch', { branch_id: branchId, tx_seq: branch.txSeq })
      );
    }
  };

  if (options.initialNodes) {
    for (const n of options.initialNodes) {
      ingestNode('trunk', n);
    }
  }
  if (options.initialEdges) {
    for (const e of options.initialEdges) {
      ingestEdge('trunk', e);
    }
  }

  // --- Lattice Resolution Helpers ---

  const precedes = (a: LatticeCoord, b: LatticeCoord): boolean => {
    if (registry.isCoordStrictLess(a, b)) return true;
    if (registry.isCoordStrictLess(b, a)) return false;
    return registry.getTotalSpecificity(a) > registry.getTotalSpecificity(b);
  };

  const computeMaximalSet = <T extends { lattice_coord: LatticeCoord }>(candidates: readonly T[]): T[] => {
    if (candidates.length <= 1) return [...candidates];
    return candidates.filter(
      (a, idx) =>
        !candidates.some((b, jdx) => idx !== jdx && precedes(b.lattice_coord, a.lattice_coord))
    );
  };

  const compareTiebreak = <T extends { assertion_id: ContentDigest; lattice_coord: LatticeCoord }>(
    a: T,
    b: T,
    axisPriority: readonly AxisKind[]
  ): number => {
    for (const axis of axisPriority) {
      const prop = AXIS_PROP_MAP[axis];
      const depthA = registry.getAxisDepth(axis, a.lattice_coord[prop]);
      const depthB = registry.getAxisDepth(axis, b.lattice_coord[prop]);
      if (depthA !== depthB) {
        return depthB - depthA; // Higher specificity depth wins
      }
    }
    return compareDigests(a.assertion_id, b.assertion_id);
  };

  const computeAxisLineage = <T extends { lattice_coord: LatticeCoord }>(
    winner: T,
    competitors: readonly T[],
    targetCoord: LatticeCoord
  ): { inherited_axes: AxisKind[]; overridden_axes: AxisKind[] } => {
    const inherited_axes: AxisKind[] = [];
    const overridden_axes: AxisKind[] = [];

    for (const axis of AxisKind_VARIANTS) {
      const prop = AXIS_PROP_MAP[axis];
      if (winner.lattice_coord[prop] !== targetCoord[prop]) {
        inherited_axes.push(axis);
      }
      const overrode = competitors.some((comp) =>
        registry.isAxisStrictLess(axis, winner.lattice_coord[prop], comp.lattice_coord[prop])
      );
      if (overrode) {
        overridden_axes.push(axis);
      }
    }

    return { inherited_axes, overridden_axes };
  };

  /**
   * Builds transitive override reachability among visible scoped OverrideEdges:
   * returns a map winnerKey -> Set<loserKey> under transitive closure ≻_ovr^+.
   */
  const buildOverrideClosure = (
    activeOverrides: readonly StoredOverrideEdge[]
  ): Map<string, Set<string>> => {
    const direct = new Map<string, Set<string>>();
    for (const edge of activeOverrides) {
      const wKey = digestKey(edge.winnerAssertionId);
      const lKey = digestKey(edge.loserAssertionId);
      if (!direct.has(wKey)) direct.set(wKey, new Set());
      direct.get(wKey)!.add(lKey);
    }

    const closure = new Map<string, Set<string>>();
    for (const startKey of direct.keys()) {
      const visited = new Set<string>();
      const stack = [...(direct.get(startKey) ?? [])];
      while (stack.length > 0) {
        const cur = stack.pop()!;
        if (visited.has(cur)) continue;
        visited.add(cur);
        const next = direct.get(cur);
        if (next) {
          for (const n of next) {
            if (!visited.has(n)) stack.push(n);
          }
        }
      }
      closure.set(startKey, visited);
    }
    return closure;
  };

  const resolveEntityAssertions = <
    T extends { assertion_id: ContentDigest; lattice_coord: LatticeCoord },
  >(params: {
    entityId: string;
    candidates: readonly T[];
    getMap: (item: T) => CanonicalMap;
    materializeWhole: (winner: T) => T;
    materializeOverlay: (primary: T, mergedMap: CanonicalMap, singleSource: boolean) => T;
    targetCoord: LatticeCoord;
    mergeStrategy: 'FIELD_LEVEL_OVERLAY' | 'WHOLE_ENTITY_REPLACE';
    resolutionMode: 'STRICT_FAIL_AMBIGUOUS' | 'DETERMINISTIC_AXIS_PRIORITY';
    axisPriority: readonly AxisKind[];
    overrideClosure: ReadonlyMap<string, ReadonlySet<string>>;
  }): { resolved: T; trace: ProvenanceTrace } => {
    const {
      entityId,
      candidates,
      getMap,
      materializeWhole,
      materializeOverlay,
      targetCoord,
      mergeStrategy,
      resolutionMode,
      axisPriority,
      overrideClosure,
    } = params;

    const candKeys = candidates.map((c) => digestKey(c.assertion_id));
    const doesOverride = (winner: T, loser: T): boolean => {
      const wKey = digestKey(winner.assertion_id);
      const lKey = digestKey(loser.assertion_id);
      return overrideClosure.get(wKey)?.has(lKey) ?? false;
    };

    // Step 3: Filter out all ≻_ovr^+ dominated candidates FIRST -> A'
    const unoverridden = candidates.filter(
      (cand, idx) =>
        !candidates.some(
          (other, jdx) => idx !== jdx && candKeys[idx] !== candKeys[jdx] && doesOverride(other, cand)
        )
    );
    const unoverriddenKeySet = new Set(unoverridden.map((c) => digestKey(c.assertion_id)));

    if (mergeStrategy === 'WHOLE_ENTITY_REPLACE') {
      const maximal = computeMaximalSet(unoverridden);
      const isDiamond = maximal.length > 1;

      if (isDiamond) {
        const detail: DiamondConflictDetail = {
          entity_id: entityId,
          target_coord: targetCoord,
          competing_assertions: dedupAndSortDigests(maximal.map((m) => m.assertion_id)),
          field_path: null,
        };
        emit({
          event_id: 'OC-EVT-GRAPH-LATTICE-DIAMOND-DETECTED',
          emission_guarantee: 'at-least-once',
          payload: detail,
        });
        if (resolutionMode === 'STRICT_FAIL_AMBIGUOUS') {
          throwLatticeError(
            'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND',
            `Ambiguous diamond conflict on entity "${entityId}" under STRICT_FAIL_AMBIGUOUS`,
            detail
          );
        }
      }

      const winner =
        maximal.length === 1
          ? maximal[0]!
          : [...maximal].sort((a, b) => compareTiebreak(a, b, axisPriority))[0]!;
      const winnerKey = digestKey(winner.assertion_id);
      const competitors = candidates.filter((c) => digestKey(c.assertion_id) !== winnerKey);
      const overrodeCompetitor = competitors.some(
        (c) => !unoverriddenKeySet.has(digestKey(c.assertion_id)) && doesOverride(winner, c)
      );

      let resolutionRule: FieldProvenance['resolution_rule'];
      if (overrodeCompetitor) {
        resolutionRule = 'EXPLICIT_OVERRIDE_EDGE';
      } else if (isDiamond) {
        resolutionRule = 'AXIS_PRIORITY_TIEBREAK';
      } else if (coordEquals(winner.lattice_coord, targetCoord)) {
        resolutionRule = 'EXACT_COORD';
      } else {
        resolutionRule = 'INHERITED_SPECIFICITY';
      }

      const { inherited_axes, overridden_axes } = computeAxisLineage(
        winner,
        competitors,
        targetCoord
      );
      const leaves = decomposeCanonicalMap(getMap(winner));
      const field_provenance: FieldProvenance[] =
        leaves.length > 0
          ? leaves.map((leaf) => ({
              field_path: leaf.field_path,
              source_assertion_id: winner.assertion_id,
              source_coord: winner.lattice_coord,
              inherited_axes,
              overridden_axes,
              resolution_rule: resolutionRule,
            }))
          : [
              {
                field_path: '*',
                source_assertion_id: winner.assertion_id,
                source_coord: winner.lattice_coord,
                inherited_axes,
                overridden_axes,
                resolution_rule: resolutionRule,
              },
            ];

      const suppressed_competitors = dedupAndSortDigests(competitors.map((c) => c.assertion_id));
      const traceWithoutDigest = {
        target_coord: targetCoord,
        entity_id: entityId,
        field_provenance,
        diamond_resolved_by_policy: isDiamond,
        suppressed_competitors,
      };
      const trace: ProvenanceTrace = {
        ...traceWithoutDigest,
        trace_digest: computeGraphDigest('node', traceWithoutDigest),
      };

      return {
        resolved: materializeWhole(winner),
        trace,
      };
    }

    // FIELD_LEVEL_OVERLAY
    const decomposedByKey = new Map<string, Map<string, DecomposedLeaf>>();
    for (const cand of candidates) {
      const key = digestKey(cand.assertion_id);
      if (!decomposedByKey.has(key)) {
        const leafMap = new Map<string, DecomposedLeaf>();
        for (const leaf of decomposeCanonicalMap(getMap(cand))) {
          leafMap.set(leaf.field_path, leaf);
        }
        decomposedByKey.set(key, leafMap);
      }
    }

    const allFieldPathsSet = new Set<string>();
    for (const item of unoverridden) {
      const leafMap = decomposedByKey.get(digestKey(item.assertion_id))!;
      for (const fp of leafMap.keys()) {
        allFieldPathsSet.add(fp);
      }
    }
    const allFieldPaths = [...allFieldPathsSet].sort(compareUtf16);

    interface FieldCandidateResolution {
      field_path: string;
      segments: readonly string[];
      value: DecomposedLeaf['value'];
      winner: T;
      competitorsForField: T[];
      diamondResolved: boolean;
      overrodeCompetitor: boolean;
      discardedSuppressed: ContentDigest[];
    }

    const collisionsByPath = new Map<string, ContentDigest[]>();
    const recordCollision = (fieldPath: string, digests: readonly ContentDigest[]): void => {
      const existing = collisionsByPath.get(fieldPath) ?? [];
      collisionsByPath.set(fieldPath, dedupAndSortDigests([...existing, ...digests]));
    };

    const leafResolutions = new Map<string, FieldCandidateResolution>();

    for (const fieldPath of allFieldPaths) {
      const candForField = candidates.filter((c) =>
        decomposedByKey.get(digestKey(c.assertion_id))!.has(fieldPath)
      );
      const activeForField = unoverridden.filter((c) =>
        decomposedByKey.get(digestKey(c.assertion_id))!.has(fieldPath)
      );
      const maximalForField = computeMaximalSet(activeForField);
      const isDiamond = maximalForField.length > 1;

      if (isDiamond) {
        recordCollision(
          fieldPath,
          maximalForField.map((m) => m.assertion_id)
        );
      }

      const winner =
        maximalForField.length === 1
          ? maximalForField[0]!
          : [...maximalForField].sort((a, b) => compareTiebreak(a, b, axisPriority))[0]!;
      const winnerKey = digestKey(winner.assertion_id);
      const leaf = decomposedByKey.get(winnerKey)!.get(fieldPath)!;
      const competitorsForField = candForField.filter(
        (c) => digestKey(c.assertion_id) !== winnerKey
      );
      const overrodeCompetitor = competitorsForField.some(
        (c) => !unoverriddenKeySet.has(digestKey(c.assertion_id)) && doesOverride(winner, c)
      );

      leafResolutions.set(fieldPath, {
        field_path: fieldPath,
        segments: leaf.segments,
        value: leaf.value,
        winner,
        competitorsForField,
        diamondResolved: isDiamond,
        overrodeCompetitor,
        discardedSuppressed: [],
      });
    }

    // Deterministic Prefix-Dominance Resolution: compare every overlapping (p, p.*) pair
    const entries = [...leafResolutions.values()];
    const discardedPaths = new Set<string>();
    let anyPrefixDiamondResolved = false;

    for (let i = 0; i < entries.length; i++) {
      const pEntry = entries[i]!;
      for (let j = 0; j < entries.length; j++) {
        if (i === j) continue;
        const dEntry = entries[j]!;
        if (!isStrictSegmentPrefix(pEntry.segments, dEntry.segments)) continue;

        if (precedes(pEntry.winner.lattice_coord, dEntry.winner.lattice_coord)) {
          discardedPaths.add(dEntry.field_path);
          dEntry.discardedSuppressed.push(dEntry.winner.assertion_id);
        } else if (precedes(dEntry.winner.lattice_coord, pEntry.winner.lattice_coord)) {
          discardedPaths.add(pEntry.field_path);
          pEntry.discardedSuppressed.push(pEntry.winner.assertion_id);
        } else {
          // Incomparable under ≻_prec -> ambiguous prefix diamond at field_path = p
          recordCollision(pEntry.field_path, [
            pEntry.winner.assertion_id,
            dEntry.winner.assertion_id,
          ]);
          if (resolutionMode === 'DETERMINISTIC_AXIS_PRIORITY') {
            anyPrefixDiamondResolved = true;
            const cmp = compareTiebreak(pEntry.winner, dEntry.winner, axisPriority);
            if (cmp <= 0) {
              discardedPaths.add(dEntry.field_path);
              pEntry.diamondResolved = true;
              dEntry.discardedSuppressed.push(dEntry.winner.assertion_id);
            } else {
              discardedPaths.add(pEntry.field_path);
              dEntry.diamondResolved = true;
              pEntry.discardedSuppressed.push(pEntry.winner.assertion_id);
            }
          }
        }
      }
    }

    if (collisionsByPath.size > 0) {
      const collidingPaths = [...collisionsByPath.keys()].sort(compareUtf16);
      if (resolutionMode === 'STRICT_FAIL_AMBIGUOUS') {
        const smallestPath = collidingPaths[0]!;
        const detail: DiamondConflictDetail = {
          entity_id: entityId,
          target_coord: targetCoord,
          competing_assertions: collisionsByPath.get(smallestPath)!,
          field_path: smallestPath,
        };
        emit({
          event_id: 'OC-EVT-GRAPH-LATTICE-DIAMOND-DETECTED',
          emission_guarantee: 'at-least-once',
          payload: detail,
        });
        throwLatticeError(
          'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND',
          `Ambiguous diamond conflict on entity "${entityId}" at field "${smallestPath}" under STRICT_FAIL_AMBIGUOUS`,
          detail
        );
      }

      for (const path of collidingPaths) {
        emit({
          event_id: 'OC-EVT-GRAPH-LATTICE-DIAMOND-DETECTED',
          emission_guarantee: 'at-least-once',
          payload: {
            entity_id: entityId,
            target_coord: targetCoord,
            competing_assertions: collisionsByPath.get(path)!,
            field_path: path,
          },
        });
      }
    }

    // Remove all dominated paths simultaneously before map reconstruction
    const survivingLeaves = entries.filter((e) => !discardedPaths.has(e.field_path));
    const mergedMap = reconstructCanonicalMap(survivingLeaves);

    const field_provenance: FieldProvenance[] = survivingLeaves.map((leaf) => {
      let resolutionRule: FieldProvenance['resolution_rule'];
      if (leaf.overrodeCompetitor) {
        resolutionRule = 'EXPLICIT_OVERRIDE_EDGE';
      } else if (leaf.diamondResolved) {
        resolutionRule = 'AXIS_PRIORITY_TIEBREAK';
      } else if (coordEquals(leaf.winner.lattice_coord, targetCoord)) {
        resolutionRule = 'EXACT_COORD';
      } else {
        resolutionRule = 'INHERITED_SPECIFICITY';
      }

      const { inherited_axes, overridden_axes } = computeAxisLineage(
        leaf.winner,
        leaf.competitorsForField,
        targetCoord
      );

      return {
        field_path: leaf.field_path,
        source_assertion_id: leaf.winner.assertion_id,
        source_coord: leaf.winner.lattice_coord,
        inherited_axes,
        overridden_axes,
        resolution_rule: resolutionRule,
      };
    });

    // Collect suppressed_competitors ordered by field_path ASC (deduplicated preserving first occurrence)
    const suppressedOrdered: ContentDigest[] = [];
    const seenSuppressed = new Set<string>();
    for (const entry of entries) {
      const perFieldSuppressed = dedupAndSortDigests([
        ...entry.competitorsForField.map((c) => c.assertion_id),
        ...entry.discardedSuppressed,
      ]);
      for (const digest of perFieldSuppressed) {
        const key = digestKey(digest);
        if (!seenSuppressed.has(key)) {
          seenSuppressed.add(key);
          suppressedOrdered.push(digest);
        }
      }
    }

    // Choose primary metadata assertion among surviving leaf winners (or entity-level maximal winner)
    const survivingWinnerSet = new Set(survivingLeaves.map((l) => digestKey(l.winner.assertion_id)));
    const survivingWinners = unoverridden.filter((c) =>
      survivingWinnerSet.has(digestKey(c.assertion_id))
    );
    const primaryPool = survivingWinners.length > 0 ? computeMaximalSet(survivingWinners) : computeMaximalSet(unoverridden);
    const primary = [...primaryPool].sort((a, b) => compareTiebreak(a, b, axisPriority))[0]!;
    const singleSource =
      survivingWinnerSet.size === 1 &&
      coordEquals(primary.lattice_coord, targetCoord) &&
      discardedPaths.size === 0;

    const diamondResolvedByPolicy =
      collisionsByPath.size > 0 ||
      anyPrefixDiamondResolved ||
      survivingLeaves.some((l) => l.diamondResolved);

    const traceWithoutDigest = {
      target_coord: targetCoord,
      entity_id: entityId,
      field_provenance,
      diamond_resolved_by_policy: diamondResolvedByPolicy,
      suppressed_competitors: suppressedOrdered,
    };
    const trace: ProvenanceTrace = {
      ...traceWithoutDigest,
      trace_digest: computeGraphDigest('node', traceWithoutDigest),
    };

    return {
      resolved: materializeOverlay(primary, mergedMap, singleSource),
      trace,
    };
  };

  // --- Contract Operations (OcCtrGraph002Contract) ---

  const RegisterAxisPoset = (
    input: AxisPosetSpec,
    ctx?: ContractExecutionContext
  ): TxCommitHash => {
    const trunk = getBranchOrThrow('trunk');
    authorizeGraphOperation({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-LATTICE-WRITE',
      targetCoord: ALL_WILDCARD_COORD,
      registry,
      branchTxSeq: trunk.txSeq,
      evalTimeNs: input.eval_time_ns,
      trustContext,
      ctx,
    });

    const compiled = registry.registerPoset(input.poset);
    globalPosetSeq += 1;
    const commitHash = computeGraphDigest('branch', {
      op: 'RegisterAxisPoset',
      seq: globalPosetSeq,
      eval_time_ns: input.eval_time_ns,
      poset: compiled.raw,
    });

    emit({
      event_id: 'OC-EVT-GRAPH-AXIS-POSET-UPDATED',
      emission_guarantee: 'exactly-once-ledger',
      payload: compiled.raw,
    });

    return commitHash;
  };

  const AddOverrideEdge = (
    input: OverrideEdgeInput,
    ctx?: ContractExecutionContext
  ): AppendAssertionReceipt => {
    const branch = branches.get(input.branch_id);
    authorizeGraphOperation({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-LATTICE-WRITE',
      targetCoord: input.scope_coord,
      registry,
      branchTxSeq: branch?.txSeq ?? 0,
      trustContext,
      ctx,
    });

    const targetBranch = getBranchOrThrow(input.branch_id);

    if (
      input.valid_window.valid_to_ns !== null &&
      input.valid_window.valid_from_ns >= input.valid_window.valid_to_ns
    ) {
      throwLatticeError(
        'E_GRAPH_INVALID_TEMPORAL_COORD',
        'OverrideEdge valid_window must satisfy valid_from_ns < valid_to_ns'
      );
    }

    const { nodes, edges, overrideEdges } = collectLineageData(input.branch_id);
    const knownAssertionKeys = new Set<string>([
      ...nodes.map((n) => digestKey(n.assertion_id)),
      ...edges.map((e) => digestKey(e.assertion_id)),
    ]);

    const winnerKey = digestKey(input.winner_assertion_id);
    const loserKey = digestKey(input.loser_assertion_id);

    if (!knownAssertionKeys.has(winnerKey)) {
      throwLatticeError(
        'E_GRAPH_ASSERTION_NOT_FOUND',
        `winner_assertion_id "${winnerKey}" not found in branch "${input.branch_id}"`
      );
    }
    if (!knownAssertionKeys.has(loserKey)) {
      throwLatticeError(
        'E_GRAPH_ASSERTION_NOT_FOUND',
        `loser_assertion_id "${loserKey}" not found in branch "${input.branch_id}"`
      );
    }

    if (winnerKey === loserKey) {
      throwLatticeError(
        'E_GRAPH_OVERRIDE_CYCLE',
        `Self-override cycle detected for assertion "${winnerKey}"`
      );
    }

    // Cycle check across open override edges with overlapping valid_windows
    const adj = new Map<string, Set<string>>();
    for (const existing of overrideEdges) {
      if (existing.txWindow.tx_to !== null) continue;
      if (!validWindowsOverlap(existing.validWindow, input.valid_window)) continue;
      const w = digestKey(existing.winnerAssertionId);
      const l = digestKey(existing.loserAssertionId);
      if (!adj.has(w)) adj.set(w, new Set());
      adj.get(w)!.add(l);
    }

    // Check if winnerKey is already reachable from loserKey (which adding winner -> loser would close)
    const visited = new Set<string>();
    const stack = [loserKey];
    while (stack.length > 0) {
      const cur = stack.pop()!;
      if (cur === winnerKey) {
        throwLatticeError(
          'E_GRAPH_OVERRIDE_CYCLE',
          `Adding OverrideEdge (${winnerKey} -> ${loserKey}) would create a cycle`
        );
      }
      if (visited.has(cur)) continue;
      visited.add(cur);
      const next = adj.get(cur);
      if (next) {
        for (const n of next) {
          if (!visited.has(n)) stack.push(n);
        }
      }
    }

    const nextTxSeq = targetBranch.txSeq + 1;
    const assertionId = computeGraphDigest('edge', {
      edge_kind: 'OverrideEdge',
      branch_id: input.branch_id,
      tx_seq: nextTxSeq,
      winner_assertion_id: input.winner_assertion_id,
      loser_assertion_id: input.loser_assertion_id,
      scope_coord: input.scope_coord,
      valid_window: input.valid_window,
    });
    const txCommitHash = computeGraphDigest('branch', {
      branch_id: input.branch_id,
      tx_seq: nextTxSeq,
      assertion_id: assertionId,
    });

    targetBranch.txSeq = nextTxSeq;
    targetBranch.commits.set(nextTxSeq, txCommitHash);
    targetBranch.overrideEdges.push({
      assertionId,
      winnerAssertionId: input.winner_assertion_id,
      loserAssertionId: input.loser_assertion_id,
      scopeCoord: input.scope_coord,
      txWindow: { tx_from: nextTxSeq, tx_to: null },
      validWindow: input.valid_window,
    });

    return {
      branch_id: input.branch_id,
      tx_seq: nextTxSeq,
      tx_commit_hash: txCommitHash,
      assertion_ids: [assertionId],
      closed_assertion_ids: [],
    };
  };

  const ResolveEffectiveGraph = (
    input: ResolveEffectiveGraphRequest,
    ctx?: ContractExecutionContext
  ): ResolvedProjection => {
    const branch = branches.get(input.branch_id);
    authorizeGraphOperation({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-GRAPH-READ',
      targetCoord: input.target_coord,
      registry,
      branchTxSeq: branch?.txSeq ?? 0,
      evalTimeNs: input.eval_time_ns,
      trustContext,
      ctx,
    });

    const targetBranch = getBranchOrThrow(input.branch_id);
    const tTx = input.tx_time === 'LATEST' ? targetBranch.txSeq : input.tx_time;
    const tV = input.valid_time_ns;
    const axisPriority = normalizeAxisPriority(input.axis_priority);
    const entityFilter =
      input.entity_ids.length > 0 ? new Set(input.entity_ids) : null;

    const { nodes, edges, overrideEdges } = collectLineageData(input.branch_id);

    const activeOverrides = overrideEdges.filter(
      (oe) =>
        isVisible(oe.txWindow, oe.validWindow, tTx, tV) &&
        registry.isCoordLessOrEqual(input.target_coord, oe.scopeCoord)
    );
    const overrideClosure = buildOverrideClosure(activeOverrides);

    // Group visible & applicable HyperNodes by node_id
    const nodesByEntity = new Map<string, HyperNode[]>();
    for (const node of nodes) {
      if (entityFilter && !entityFilter.has(node.node_id)) continue;
      if (!isVisible(node.tx_window, node.valid_window, tTx, tV)) continue;
      if (!registry.isCoordLessOrEqual(input.target_coord, node.lattice_coord)) continue;
      const list = nodesByEntity.get(node.node_id) ?? [];
      list.push(node);
      nodesByEntity.set(node.node_id, list);
    }

    // Group visible & applicable HyperEdges by edge_id
    const edgesByEntity = new Map<string, HyperEdge[]>();
    for (const edge of edges) {
      if (entityFilter && !entityFilter.has(edge.edge_id)) continue;
      if (!isVisible(edge.tx_window, edge.valid_window, tTx, tV)) continue;
      if (!registry.isCoordLessOrEqual(input.target_coord, edge.lattice_coord)) continue;
      const list = edgesByEntity.get(edge.edge_id) ?? [];
      list.push(edge);
      edgesByEntity.set(edge.edge_id, list);
    }

    const resolvedNodesRaw: HyperNode[] = [];
    const resolvedEdgesRaw: HyperEdge[] = [];
    const provenanceTracesRaw: ProvenanceTrace[] = [];

    for (const nodeId of [...nodesByEntity.keys()].sort(compareUtf16)) {
      const candidates = nodesByEntity.get(nodeId)!;
      const { resolved, trace } = resolveEntityAssertions({
        entityId: nodeId,
        candidates,
        getMap: (n) => n.payload,
        materializeWhole: (winner) => ({
          ...winner,
          payload: canonicalizeMap(winner.payload),
        }),
        materializeOverlay: (primary, mergedMap, singleSource) => {
          const payloadDigest = computeGraphDigest('node', mergedMap);
          const assertionId = singleSource
            ? primary.assertion_id
            : computeGraphDigest('node', {
                node_id: primary.node_id,
                node_kind: primary.node_kind,
                payload_digest: payloadDigest,
                lattice_coord: input.target_coord,
                valid_window: primary.valid_window,
                tx_from: primary.tx_window.tx_from,
                author_principal: primary.author_principal.id,
              });
          return {
            ...primary,
            assertion_id: assertionId,
            payload: mergedMap,
            payload_digest: payloadDigest,
            lattice_coord: input.target_coord,
          };
        },
        targetCoord: input.target_coord,
        mergeStrategy: input.merge_strategy,
        resolutionMode: input.resolution_mode,
        axisPriority,
        overrideClosure,
      });
      resolvedNodesRaw.push(resolved);
      provenanceTracesRaw.push(trace);
    }

    for (const edgeId of [...edgesByEntity.keys()].sort(compareUtf16)) {
      const candidates = edgesByEntity.get(edgeId)!;
      const { resolved, trace } = resolveEntityAssertions({
        entityId: edgeId,
        candidates,
        getMap: (e) => e.attributes,
        materializeWhole: (winner) => ({
          ...winner,
          participants: sortEdgeParticipants(winner.participants),
          attributes: canonicalizeMap(winner.attributes),
        }),
        materializeOverlay: (primary, mergedMap, singleSource) => {
          const attributesDigest = computeGraphDigest('edge', mergedMap);
          const participants = sortEdgeParticipants(primary.participants);
          const assertionId = singleSource
            ? primary.assertion_id
            : computeGraphDigest('edge', {
                edge_id: primary.edge_id,
                edge_kind: primary.edge_kind,
                participants,
                attributes_digest: attributesDigest,
                lattice_coord: input.target_coord,
                valid_window: primary.valid_window,
                tx_from: primary.tx_window.tx_from,
                author_principal: primary.author_principal.id,
              });
          return {
            ...primary,
            assertion_id: assertionId,
            participants,
            attributes: mergedMap,
            attributes_digest: attributesDigest,
            lattice_coord: input.target_coord,
          };
        },
        targetCoord: input.target_coord,
        mergeStrategy: input.merge_strategy,
        resolutionMode: input.resolution_mode,
        axisPriority,
        overrideClosure,
      });
      resolvedEdgesRaw.push(resolved);
      provenanceTracesRaw.push(trace);
    }

    const txCommitHash = resolveCommitHashAtTx(targetBranch, tTx);
    const resolved_nodes = sortResolvedNodes(resolvedNodesRaw);
    const resolved_edges = sortResolvedEdges(resolvedEdgesRaw);
    const provenance_traces = sortProvenanceTraces(provenanceTracesRaw);

    const projection_digest = computeGraphDigest('node', {
      tx_commit_hash: txCommitHash,
      target_coord: input.target_coord,
      resolved_nodes,
      resolved_edges,
      provenance_traces,
    });

    return {
      tx_commit_hash: txCommitHash,
      target_coord: input.target_coord,
      resolved_nodes,
      resolved_edges,
      provenance_traces,
      projection_digest,
    };
  };

  return {
    RegisterAxisPoset,
    AddOverrideEdge,
    ResolveEffectiveGraph,
    registerBranch(branchId, parentBranchId = null, baseTxSeq = 0) {
      ensureBranchInit(branchId, parentBranchId, baseTxSeq);
    },
    ingestNode,
    ingestNodes(branchId, nodes) {
      for (const node of nodes) {
        ingestNode(branchId, node);
      }
    },
    ingestEdge,
    ingestEdges(branchId, edges) {
      for (const edge of edges) {
        ingestEdge(branchId, edge);
      }
    },
    setTrustContext(nextTrustContext) {
      trustContext = nextTrustContext;
    },
    getPoset(axis) {
      return registry.getCompiledPoset(axis).raw;
    },
    getAxisDepth(axis, element) {
      return registry.getAxisDepth(axis, element);
    },
    isCoordSpecializing(narrow, wide) {
      return registry.isCoordLessOrEqual(narrow, wide);
    },
    getEmittedEvents() {
      return [...emittedEvents];
    },
    clearEmittedEvents() {
      emittedEvents.length = 0;
    },
  };
}
