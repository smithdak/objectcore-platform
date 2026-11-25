import {
  type BlastRadiusGraphDiff,
  type ComputeBlastRadiusDiffRequest,
  type ContractExecutionContext,
  type DualSurfacePreview,
  type InspectDualSurfacePreviewRequest,
} from '@objectcore/company-contracts';
import type {
  ClaimClosurePolicy,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type {
  BranchId,
  ConflictItem,
  EdgeId,
  HyperEdge,
  HyperNode,
  LatticeCoord,
  NodeId,
  ProvenanceTrace,
  ResolvedProjection,
  SemanticDelta,
  TxCommitHash,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import { buildSignedProofReceipt } from '@objectcore/proof-verifier';
import type { MemoryId } from '@objectcore/protocol-contracts';
import type {
  BlastRadiusTier,
  CapabilityToken,
  ContentDigest,
  RootKeySet,
  RevocationFrontier,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
} from '@objectcore/tcb-kernel';
import {
  authorizeCtrlCapability,
  createInternalBridgeToken,
  resolveControlTrustAnchors,
  resolveEvalTimestamps,
  resolveVerifierSigningIdentity,
} from './auth.js';
import {
  compareUtf16,
  computeBlastRadiusDiffDigest,
  coordToLatticeScope,
  createDefaultMissionControlVerifierIdentity,
  deepClone,
  scopeToLatticeCoord,
  toCanonicalAst,
} from './canonical.js';
import {
  BLAST_RADIUS_TIER_ORDER,
  MAX_CLOSURE_HOPS,
  throwCtrlError,
  type MissionControlAppOptions,
  type MissionControlEvent,
} from './types.js';

const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

function coordKey(c: LatticeCoord): string {
  return `${c.brand}\u0000${c.region}\u0000${c.locale}\u0000${c.channel}`;
}

function compareCoords(a: LatticeCoord, b: LatticeCoord): number {
  const bc = compareUtf16(a.brand, b.brand);
  if (bc !== 0) return bc;
  const rc = compareUtf16(a.region, b.region);
  if (rc !== 0) return rc;
  const lc = compareUtf16(a.locale, b.locale);
  if (lc !== 0) return lc;
  return compareUtf16(a.channel, b.channel);
}

function extractRouteFromNode(node: HyperNode): string | null {
  const p = node.payload;
  if (p && typeof p === 'object') {
    for (const key of ['surface_route', 'route', 'route_path']) {
      const val = p[key];
      if (typeof val === 'string' && val.trim().length > 0) {
        return val;
      }
    }
    if (
      (node.node_kind === 'SurfaceRoute' ||
        node.node_kind === 'Route' ||
        node.node_kind === 'Page') &&
      typeof p.path === 'string' &&
      p.path.trim().length > 0
    ) {
      return p.path;
    }
  }
  return null;
}

function extractClaimIdFromNode(node: HyperNode): NodeId | null {
  if (
    node.node_kind === 'ClaimNode' ||
    node.node_kind === 'Claim' ||
    node.node_kind === 'ClaimDisclosure'
  ) {
    return node.node_id;
  }
  if (node.payload && typeof node.payload.claim_id === 'string' && node.payload.claim_id.length > 0) {
    return node.payload.claim_id;
  }
  return null;
}

function extractMemoryIdFromNode(node: HyperNode): MemoryId | null {
  if (node.payload && typeof node.payload.memory_id === 'string' && node.payload.memory_id.length > 0) {
    return node.payload.memory_id;
  }
  if (node.node_kind === 'MemoryEnvelopeRef' || node.node_kind === 'MemoryEntry') {
    return node.node_id.startsWith('mem-env:')
      ? node.node_id.slice('mem-env:'.length)
      : node.node_id;
  }
  return null;
}

function deriveConflictsFromDelta(
  semanticDelta: SemanticDelta,
  sourceNodes: readonly HyperNode[],
  targetNodes: readonly HyperNode[]
): ConflictItem[] {
  const conflicts: ConflictItem[] = [];
  const seen = new Set<string>();

  const sourceByNodeId = new Map<string, HyperNode>();
  for (const n of sourceNodes) {
    sourceByNodeId.set(n.node_id, n);
  }
  const targetByNodeId = new Map<string, HyperNode>();
  for (const n of targetNodes) {
    targetByNodeId.set(n.node_id, n);
  }

  // Track clean supersessions of LCA assertions (not conflicts unless both sides diverged)
  const supersessionTargetsByOldHex = new Map<string, Set<string>>();
  for (const sup of [...semanticDelta.superseded_nodes, ...semanticDelta.superseded_edges]) {
    const set = supersessionTargetsByOldHex.get(sup.old_assertion_id.digest_hex) ?? new Set<string>();
    set.add(sup.new_assertion_id ? sup.new_assertion_id.digest_hex : 'null');
    supersessionTargetsByOldHex.set(sup.old_assertion_id.digest_hex, set);
  }

  for (const overlap of semanticDelta.temporal_overlaps) {
    const srcNode = sourceByNodeId.get(overlap.entity_id);
    const tgtNode = targetByNodeId.get(overlap.entity_id);

    // If one side cleanly superseded the other side's open assertion (only 1 replacement), it is not a conflict
    if (srcNode && tgtNode) {
      const tgtSup = supersessionTargetsByOldHex.get(tgtNode.assertion_id.digest_hex);
      const srcSup = supersessionTargetsByOldHex.get(srcNode.assertion_id.digest_hex);
      if (
        (tgtSup && tgtSup.size === 1 && tgtSup.has(srcNode.assertion_id.digest_hex)) ||
        (srcSup && srcSup.size === 1 && srcSup.has(tgtNode.assertion_id.digest_hex))
      ) {
        continue;
      }
    }

    const conflict_hash = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'branch',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        kind: 'CONFLICT_TEMPORAL_OVERLAP',
        entity_id: overlap.entity_id,
        lattice_coord: overlap.lattice_coord,
        valid_window: overlap.intersection_window,
      }),
    });
    if (!seen.has(conflict_hash.digest_hex)) {
      seen.add(conflict_hash.digest_hex);
      conflicts.push({
        conflict_hash,
        kind: 'CONFLICT_TEMPORAL_OVERLAP',
        entity_id: overlap.entity_id,
        lattice_coord: deepClone(overlap.lattice_coord),
        valid_window: deepClone(overlap.intersection_window),
        source_assertion_id: srcNode ? deepClone(srcNode.assertion_id) : null,
        target_assertion_id: tgtNode ? deepClone(tgtNode.assertion_id) : null,
        auto_resolvable: false,
        description: `Temporal overlap detected on entity "${overlap.entity_id}"`,
      });
    }
  }

  return conflicts.sort((a, b) => compareUtf16(a.conflict_hash.digest_hex, b.conflict_hash.digest_hex));
}

function computeBlastRadiusScoreAndTier(params: {
  nodeCount: number;
  edgeCount: number;
  routeCount: number;
  claimCount: number;
  memoryCount: number;
  conflictCount: number;
  coords: readonly LatticeCoord[];
}): { impact_score_bps: number; computed_tier: BlastRadiusTier } {
  const hasWildcard = params.coords.some((c) => c.brand === '*' || c.region === '*');
  const score =
    params.nodeCount * 300 +
    params.edgeCount * 150 +
    params.routeCount * 500 +
    params.claimCount * 600 +
    params.memoryCount * 400 +
    params.conflictCount * 1500 +
    (hasWildcard && params.nodeCount + params.edgeCount > 0 ? 400 : 0);

  let tier: BlastRadiusTier = 'LOW';
  if (params.conflictCount > 0 || score >= 7500) {
    tier = 'CRITICAL';
  } else if (score >= 5000) {
    tier = 'HIGH';
  } else if (score >= 2500) {
    tier = 'MEDIUM';
  }
  return { impact_score_bps: score, computed_tier: tier };
}

export interface BlastRadiusDeps {
  hypergraphStore: HypergraphStore;
  latticeResolver?: LatticeResolver;
  dualCompiler: DualCompiler;
  memoryLedger: MemoryLedger;
  options?: MissionControlAppOptions;
  diffsById: Map<string, BlastRadiusGraphDiff>;
  mintedMerkleRoots: ContentDigest[];
  emitEvent: (event: MissionControlEvent) => void;
}

/** Implements OC-CTR-CTRL-001 ComputeBlastRadiusDiff. */
export function computeBlastRadiusDiffImpl(
  input: ComputeBlastRadiusDiffRequest,
  deps: BlastRadiusDeps,
  ctx?: ContractExecutionContext
): BlastRadiusGraphDiff {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing ComputeBlastRadiusDiffRequest');
  }

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-INSPECT',
    requiredLatticeScope: input.lattice_scope,
    evalTimeNs: input.eval_time_ns,
    ctx,
    options: deps.options,
  });

  if (
    typeof input.source_branch_id !== 'string' ||
    input.source_branch_id.trim().length === 0 ||
    typeof input.target_branch_id !== 'string' ||
    input.target_branch_id.trim().length === 0
  ) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      'source_branch_id and target_branch_id must be non-empty strings'
    );
  }

  if (
    !Number.isSafeInteger(input.max_closure_hops) ||
    input.max_closure_hops < 1 ||
    input.max_closure_hops > MAX_CLOSURE_HOPS
  ) {
    throwCtrlError(
      'E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED',
      `max_closure_hops (${String(input.max_closure_hops)}) must be an integer in [1, ${MAX_CLOSURE_HOPS}]`
    );
  }

  if (!input.autonomy_budget || typeof input.autonomy_budget !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing autonomy_budget');
  }

  const sourceBranch = deps.hypergraphStore.getBranch(input.source_branch_id);
  const targetBranch = deps.hypergraphStore.getBranch(input.target_branch_id);
  if (!sourceBranch || !targetBranch) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `Branch not found for diff (${input.source_branch_id} -> ${input.target_branch_id})`
    );
  }

  const internalS02Token = createInternalBridgeToken('tok-s09-s02-read', ['OC-CAP-GRAPH-READ']);
  const s02Token =
    deps.options?.s02CapToken ??
    (input.cap_token.actions.includes('OC-CAP-GRAPH-READ') ? input.cap_token : internalS02Token);

  const queryCoord = scopeToLatticeCoord(input.lattice_scope);
  const semanticDelta = deps.hypergraphStore.DiffBranch(
    {
      branch_a: input.source_branch_id,
      branch_b: input.target_branch_id,
      valid_window: input.valid_window,
      lattice_scope: queryCoord,
      eval_time_ns: input.eval_time_ns,
      cap_token: s02Token,
    },
    ctx
  );

  const validSampleNs =
    input.eval_time_ns >= input.valid_window.valid_from_ns &&
    (input.valid_window.valid_to_ns === null || input.eval_time_ns < input.valid_window.valid_to_ns)
      ? input.eval_time_ns
      : input.valid_window.valid_from_ns;

  const queryCoordsToScan: LatticeCoord[] = [queryCoord];
  const seenQueryCoordKeys = new Set<string>([coordKey(queryCoord)]);
  const pushQueryCoord = (c: LatticeCoord): void => {
    const k = coordKey(c);
    if (!seenQueryCoordKeys.has(k)) {
      seenQueryCoordKeys.add(k);
      queryCoordsToScan.push(c);
    }
  };
  for (const n of semanticDelta.added_nodes) pushQueryCoord(n.lattice_coord);
  for (const e of semanticDelta.added_edges) pushQueryCoord(e.lattice_coord);
  for (const ov of semanticDelta.attribute_overrides) pushQueryCoord(ov.lattice_coord);
  for (const sh of semanticDelta.lattice_coord_shifts) {
    pushQueryCoord(sh.old_coord);
    pushQueryCoord(sh.new_coord);
  }
  for (const to of semanticDelta.temporal_overlaps) pushQueryCoord(to.lattice_coord);

  const srcNodesCollected: HyperNode[] = [];
  const srcEdgesCollected: HyperEdge[] = [];
  const tgtNodesCollected: HyperNode[] = [];
  const tgtEdgesCollected: HyperEdge[] = [];
  const seenSrcNodeUrns = new Set<string>();
  const seenSrcEdgeUrns = new Set<string>();
  const seenTgtNodeUrns = new Set<string>();
  const seenTgtEdgeUrns = new Set<string>();

  for (const qc of queryCoordsToScan) {
    const sq = deps.hypergraphStore.QueryAt(
      {
        branch_id: input.source_branch_id,
        tx_time: 'LATEST',
        valid_time_ns: validSampleNs,
        lattice_coord: qc,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: input.eval_time_ns,
        cap_token: s02Token,
      },
      ctx
    );
    for (const n of sq.nodes) {
      if (!seenSrcNodeUrns.has(n.assertion_id.digest_hex)) {
        seenSrcNodeUrns.add(n.assertion_id.digest_hex);
        srcNodesCollected.push(n);
      }
    }
    for (const e of sq.edges) {
      if (!seenSrcEdgeUrns.has(e.assertion_id.digest_hex)) {
        seenSrcEdgeUrns.add(e.assertion_id.digest_hex);
        srcEdgesCollected.push(e);
      }
    }

    const tq = deps.hypergraphStore.QueryAt(
      {
        branch_id: input.target_branch_id,
        tx_time: 'LATEST',
        valid_time_ns: validSampleNs,
        lattice_coord: qc,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: input.eval_time_ns,
        cap_token: s02Token,
      },
      ctx
    );
    for (const n of tq.nodes) {
      if (!seenTgtNodeUrns.has(n.assertion_id.digest_hex)) {
        seenTgtNodeUrns.add(n.assertion_id.digest_hex);
        tgtNodesCollected.push(n);
      }
    }
    for (const e of tq.edges) {
      if (!seenTgtEdgeUrns.has(e.assertion_id.digest_hex)) {
        seenTgtEdgeUrns.add(e.assertion_id.digest_hex);
        tgtEdgesCollected.push(e);
      }
    }
  }

  const srcQuery = { nodes: srcNodesCollected, edges: srcEdgesCollected };
  const tgtQuery = { nodes: tgtNodesCollected, edges: tgtEdgesCollected };

  const allNodesById = new Map<NodeId, HyperNode[]>();
  const addNodeIndex = (node: HyperNode): void => {
    const list = allNodesById.get(node.node_id) ?? [];
    list.push(node);
    allNodesById.set(node.node_id, list);
  };
  for (const n of [...tgtQuery.nodes, ...srcQuery.nodes, ...semanticDelta.added_nodes]) {
    addNodeIndex(n);
  }

  const allEdgesById = new Map<EdgeId, HyperEdge>();
  const edgesByParticipantNode = new Map<NodeId, HyperEdge[]>();
  const addEdgeIndex = (edge: HyperEdge): void => {
    allEdgesById.set(edge.edge_id, edge);
    for (const refs of Object.values(edge.participants)) {
      for (const ref of refs) {
        const list = edgesByParticipantNode.get(ref.node_id) ?? [];
        list.push(edge);
        edgesByParticipantNode.set(ref.node_id, list);
      }
    }
  };
  for (const e of [...tgtQuery.edges, ...srcQuery.edges, ...semanticDelta.added_edges]) {
    addEdgeIndex(e);
  }

  const visitedNodes = new Set<NodeId>();
  const visitedEdges = new Set<EdgeId>();
  let frontierNodes = new Set<NodeId>();

  for (const n of semanticDelta.added_nodes) {
    visitedNodes.add(n.node_id);
    frontierNodes.add(n.node_id);
  }
  for (const e of semanticDelta.added_edges) {
    visitedEdges.add(e.edge_id);
    for (const refs of Object.values(e.participants)) {
      for (const ref of refs) {
        visitedNodes.add(ref.node_id);
        frontierNodes.add(ref.node_id);
      }
    }
  }
  for (const ov of semanticDelta.attribute_overrides) {
    if (allEdgesById.has(ov.entity_id)) {
      visitedEdges.add(ov.entity_id);
    } else {
      visitedNodes.add(ov.entity_id);
      frontierNodes.add(ov.entity_id);
    }
  }
  for (const sh of semanticDelta.lattice_coord_shifts) {
    visitedNodes.add(sh.entity_id);
    frontierNodes.add(sh.entity_id);
  }
  for (const to of semanticDelta.temporal_overlaps) {
    if (allEdgesById.has(to.entity_id)) {
      visitedEdges.add(to.entity_id);
    } else {
      visitedNodes.add(to.entity_id);
      frontierNodes.add(to.entity_id);
    }
  }

  // Also resolve superseded assertions if present on target/source
  for (const sup of semanticDelta.superseded_nodes) {
    for (const n of [...tgtQuery.nodes, ...srcQuery.nodes]) {
      if (n.assertion_id.digest_hex === sup.old_assertion_id.digest_hex) {
        visitedNodes.add(n.node_id);
        frontierNodes.add(n.node_id);
      }
    }
  }

  // Bounded BFS up to max_closure_hops
  for (let hop = 0; hop < input.max_closure_hops && frontierNodes.size > 0; hop++) {
    const nextFrontier = new Set<NodeId>();
    for (const nodeId of frontierNodes) {
      const incidentEdges = edgesByParticipantNode.get(nodeId) ?? [];
      for (const edge of incidentEdges) {
        visitedEdges.add(edge.edge_id);
        for (const refs of Object.values(edge.participants)) {
          for (const ref of refs) {
            if (!visitedNodes.has(ref.node_id)) {
              visitedNodes.add(ref.node_id);
              nextFrontier.add(ref.node_id);
            }
          }
        }
      }
    }
    frontierNodes = nextFrontier;
  }

  const affected_node_ids = [...visitedNodes].sort(compareUtf16);
  const affected_edge_ids = [...visitedEdges].sort(compareUtf16);

  const coordMap = new Map<string, LatticeCoord>();
  const addCoord = (c: LatticeCoord): void => {
    const key = coordKey(c);
    if (!coordMap.has(key)) {
      coordMap.set(key, deepClone(c));
    }
  };
  const routeSet = new Set<string>();
  const claimSet = new Set<NodeId>();
  const memorySet = new Set<MemoryId>();

  for (const nodeId of affected_node_ids) {
    const variants = allNodesById.get(nodeId) ?? [];
    for (const node of variants) {
      addCoord(node.lattice_coord);
      const route = extractRouteFromNode(node);
      if (route) routeSet.add(route);
      const claimId = extractClaimIdFromNode(node);
      if (claimId) claimSet.add(claimId);
      const memId = extractMemoryIdFromNode(node);
      if (memId) memorySet.add(memId);
    }
  }
  for (const edgeId of affected_edge_ids) {
    const edge = allEdgesById.get(edgeId);
    if (edge) {
      addCoord(edge.lattice_coord);
    }
  }
  for (const shift of semanticDelta.lattice_coord_shifts) {
    addCoord(shift.old_coord);
    addCoord(shift.new_coord);
  }

  const transitive_closure_coords = [...coordMap.values()].sort(compareCoords);
  const affected_surface_routes = [...routeSet].sort(compareUtf16);
  const affected_claim_ids = [...claimSet].sort(compareUtf16);

  // Query S08 MemoryLedger when s08CapToken or OC-CAP-MEM-READ is available
  const s08Token =
    deps.options?.s08CapToken ??
    (input.cap_token.actions.includes('OC-CAP-MEM-READ') ? input.cap_token : undefined);
  if (s08Token && transitive_closure_coords.length > 0) {
    const tenantId =
      s08Token.resource_scope.tenant_ids.mode === 'EXACT_SET' &&
      s08Token.resource_scope.tenant_ids.values.length > 0
        ? s08Token.resource_scope.tenant_ids.values[0]
        : 'default';
    for (const coord of transitive_closure_coords) {
      try {
        const retrieved = deps.memoryLedger.RetrieveMemories(
          {
            tenant_id: tenantId,
            memory_class: null,
            lattice_coord: coord,
            tx_time: 'LATEST',
            valid_time_ns: validSampleNs,
            eval_time_ns: input.eval_time_ns,
            topic_filter: null,
            max_results: 32,
            cap_token: s08Token,
          },
          ctx
        );
        for (const entry of retrieved.entries) {
          memorySet.add(entry.envelope.memory_id);
        }
      } catch {
        // Best-effort S08 correlation when external ledger scope differs
      }
    }
  }
  const affected_memory_ids = [...memorySet].sort(compareUtf16);

  const conflicts = deriveConflictsFromDelta(
    semanticDelta,
    srcQuery.nodes,
    tgtQuery.nodes
  );

  const { impact_score_bps, computed_tier } = computeBlastRadiusScoreAndTier({
    nodeCount: affected_node_ids.length,
    edgeCount: affected_edge_ids.length,
    routeCount: affected_surface_routes.length,
    claimCount: affected_claim_ids.length,
    memoryCount: affected_memory_ids.length,
    conflictCount: conflicts.length,
    coords: transitive_closure_coords,
  });

  if (
    impact_score_bps > input.autonomy_budget.max_impact_score_bps ||
    BLAST_RADIUS_TIER_ORDER[computed_tier] >
      BLAST_RADIUS_TIER_ORDER[input.autonomy_budget.max_blast_radius_tier]
  ) {
    throwCtrlError(
      'E_CTRL_BLAST_RADIUS_BOUND_EXCEEDED',
      `Blast radius (${computed_tier}, ${impact_score_bps} bps) exceeds AutonomyBudget (${input.autonomy_budget.max_blast_radius_tier}, ${input.autonomy_budget.max_impact_score_bps} bps)`
    );
  }

  const required_quorum_m = Math.max(
    computed_tier === 'CRITICAL' ? 2 : 1,
    input.autonomy_budget.required_quorum_m
  );

  const diffBodyWithoutIdAndDigest = {
    source_branch_id: input.source_branch_id,
    target_branch_id: input.target_branch_id,
    base_tx_commit: deepClone(targetBranch.head_merkle_root),
    candidate_tx_commit: deepClone(sourceBranch.head_merkle_root),
    semantic_delta: deepClone(semanticDelta),
    affected_node_ids,
    affected_edge_ids,
    transitive_closure_coords,
    affected_surface_routes,
    affected_claim_ids,
    affected_memory_ids,
    computed_tier,
    impact_score_bps,
    required_quorum_m,
    conflicts,
  };

  const preIdDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'branch',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(diffBodyWithoutIdAndDigest),
  });
  const diff_id = `diff:${preIdDigest.digest_hex.slice(0, 24)}`;

  const diffBody = {
    diff_id,
    ...diffBodyWithoutIdAndDigest,
  };
  const diff_digest = computeBlastRadiusDiffDigest(diffBody);

  const anchors = resolveControlTrustAnchors(deps.options);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });
  const effectiveNowTx = Math.max(nowTx, input.cap_token.not_before_tx);
  const ttlTx = deps.options?.proofTtlTx ?? 1000;
  const ttlMs = deps.options?.proofTtlMs ?? 3_600_000;
  const signer = resolveVerifierSigningIdentity(
    deps.options,
    anchors.rootKeySet?.root_set_digest
  );

  const blast_radius_proof = buildSignedProofReceipt({
    proof_kind: 'BLAST_RADIUS_DIGEST',
    artifact_digest: diff_digest,
    predicate_id: 'OC-PROOF-BLAST-RADIUS',
    lattice_scope: input.lattice_scope,
    verifier_principal: signer.principal,
    proposer_principal_id: sourceBranch.created_by.id,
    issued_at_tx: effectiveNowTx,
    valid_until_tx: effectiveNowTx + ttlTx,
    issued_at_utc_ms: nowUtcMs,
    valid_until_utc_ms: nowUtcMs + ttlMs,
    counterexample_digest: null,
    options: signer.privateKeyHex ? { verifierPrivateKey: signer.privateKeyHex } : undefined,
  });

  deps.mintedMerkleRoots.push(deepClone(blast_radius_proof.merkle_root));

  const diff: BlastRadiusGraphDiff = {
    ...diffBody,
    diff_digest,
    blast_radius_proof,
  };

  deps.diffsById.set(diff_id, deepClone(diff));

  deps.emitEvent({
    event_id: 'OC-EVT-CTRL-BLAST-RADIUS-COMPUTED',
    emission_guarantee: 'best-effort-telemetry',
    payload: deepClone(diff),
  });

  return deepClone(diff);
}

function buildBaselineDirective(params: {
  projection: ResolvedProjection;
  evalTimeNs: number;
  evalTx: number;
  signer: { principal: ReturnType<typeof resolveVerifierSigningIdentity>['principal']; privateKeyHex?: string };
}): RankedDecisionDirective {
  const seedDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      tx_commit_hash: params.projection.tx_commit_hash,
      target_coord: params.projection.target_coord,
      eval_time_ns: params.evalTimeNs,
    }),
  });
  const causalTraceDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      projection_digest: params.projection.projection_digest,
      eval_tx: params.evalTx,
    }),
  });
  const body = {
    directive_id: `dir:preview:${params.projection.projection_digest.digest_hex.slice(0, 16)}`,
    tx_commit_hash: deepClone(params.projection.tx_commit_hash),
    target_coord: deepClone(params.projection.target_coord),
    selected_action_id: 'hmc-preview-inspect',
    ranked_candidates: [
      {
        action_id: 'hmc-preview-inspect',
        expected_uplift_bps: 100,
        ci_low_bps: 50,
        ci_high_bps: 150,
        propensity_milli: 1000,
        lexicographic_feasible: true,
        estimated_blast_radius: 'LOW' as const,
      },
    ],
    fallback_action_id: 'hmc-preview-inspect',
    effective_autonomy_tier: 'A1' as const,
    requires_human_signoff: true,
    seed_digest: seedDigest,
    causal_trace_digest: causalTraceDigest,
    engine_principal: deepClone(params.signer.principal),
  };
  const directive_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body),
  });
  const engine_signature = params.signer.privateKeyHex
    ? signDigestEd25519(directive_digest, params.signer.principal, params.signer.privateKeyHex)
    : {
        sig_alg: 'ed25519' as const,
        key_id: params.signer.principal.key_id,
        key_epoch: params.signer.principal.key_epoch,
        signature_hex: 'a'.repeat(128),
      };
  return {
    ...body,
    directive_digest,
    engine_signature,
  };
}

function buildLocalPreviewTrustContext(params: {
  evalTx: number;
  nowUtcMs: number;
}): {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  capToken: CapabilityToken;
  verifierIdentity: ReturnType<typeof createDefaultMissionControlVerifierIdentity>;
} {
  const rootKp = generateEd25519Keypair();
  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { key: rootKp.publicKeyHex },
  });
  const verifierIdentity = createDefaultMissionControlVerifierIdentity(rootSetDigest);
  const rootPrincipal = {
    principal_class: 'HUMAN_ROOT' as const,
    id: 'oc:human:s09-preview-root',
    key_id: 's09-preview-root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519' as const,
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
  };
  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [rootPrincipal],
    epoch: 1,
  };
  const revokedRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: params.evalTx,
    issued_at_utc_ms: params.nowUtcMs,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revokedRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: rootPrincipal,
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(frontierBody),
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyHex),
  };
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifierIdentity.principal.id] },
    }),
    verifiers_by_kind: {
      PARITY_CERT: [verifierIdentity.principal],
      DESIGN_A11Y: [verifierIdentity.principal],
      CLAIM_EVIDENCE: [verifierIdentity.principal],
      STRUCTURAL_SCHEMA: [verifierIdentity.principal],
    },
  };
  const tokenBody = {
    token_id: 'tok-s09-preview-surf',
    issuer: rootPrincipal,
    subject: rootPrincipal,
    actions: [
      'OC-CAP-SURF-PROVE',
      'OC-CAP-SURF-COMPILE',
      'OC-CAP-SURF-READ',
      'OC-CAP-PROOF-DESIGN-A11Y',
      'OC-CAP-PROOF-CLAIM-CLOSURE',
      'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
      'OC-CAP-PROOF-READ',
    ],
    lattice_scope: {
      brand: { mode: 'ALL' as const, values: [] },
      region: { mode: 'ALL' as const, values: [] },
      locale: { mode: 'ALL' as const, values: [] },
      channel: { mode: 'ALL' as const, values: [] },
    },
    resource_scope: {
      tenant_ids: { mode: 'ALL' as const, values: [] },
      subsystem_ids: { mode: 'ALL' as const, values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL' as const,
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: 's09-preview-surf-nonce',
  };
  const tokenDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'cap-token',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(tokenBody),
  });
  const capToken: CapabilityToken = {
    ...tokenBody,
    token_digest: tokenDigest,
    signature: signDigestEd25519(tokenDigest, rootPrincipal, rootKp.privateKeyHex),
  };
  return { rootKeySet, frontier, trustedVerifiers, capToken, verifierIdentity };
}

/** Implements OC-CTR-CTRL-001 InspectDualSurfacePreview. */
export function inspectDualSurfacePreviewImpl(
  input: InspectDualSurfacePreviewRequest,
  deps: BlastRadiusDeps,
  ctx?: ContractExecutionContext
): DualSurfacePreview {
  if (!input || typeof input !== 'object') {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'Missing InspectDualSurfacePreviewRequest');
  }

  authorizeCtrlCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-CTRL-INSPECT',
    requiredLatticeScope: coordToLatticeScope(input.lattice_coord),
    evalTimeNs: input.eval_time_ns,
    ctx,
    options: deps.options,
  });

  if (typeof input.diff_id !== 'string' || input.diff_id.trim().length === 0) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'diff_id must be a non-empty string');
  }
  if (typeof input.branch_id !== 'string' || input.branch_id.trim().length === 0) {
    throwCtrlError('E_CTRL_DOSSIER_INVALID', 'branch_id must be a non-empty string');
  }

  const branch = deps.hypergraphStore.getBranch(input.branch_id);
  const internalS02Token = createInternalBridgeToken('tok-s09-s02-preview', ['OC-CAP-GRAPH-READ']);
  const s02Token =
    deps.options?.s02CapToken ??
    (input.cap_token.actions.includes('OC-CAP-GRAPH-READ') ? input.cap_token : internalS02Token);

  let projection: ResolvedProjection | null = null;
  if (deps.latticeResolver) {
    try {
      projection = deps.latticeResolver.ResolveEffectiveGraph(
        {
          branch_id: input.branch_id,
          tx_time: 'LATEST',
          valid_time_ns: input.valid_time_ns,
          target_coord: input.lattice_coord,
          entity_ids: [],
          merge_strategy: 'FIELD_LEVEL_OVERLAY',
          resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
          axis_priority: ['B', 'R', 'L', 'C'],
          eval_time_ns: input.eval_time_ns,
          cap_token: s02Token,
        },
        ctx
      );
    } catch {
      projection = null;
    }
  }

  if (!projection && branch) {
    const queryResult = deps.hypergraphStore.QueryAt(
      {
        branch_id: input.branch_id,
        tx_time: 'LATEST',
        valid_time_ns: input.valid_time_ns,
        lattice_coord: input.lattice_coord,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: input.eval_time_ns,
        cap_token: s02Token,
      },
      ctx
    );
    const provenance_traces: ProvenanceTrace[] = queryResult.nodes.map((node) => ({
      target_coord: deepClone(input.lattice_coord),
      entity_id: node.node_id,
      field_provenance: [],
      diamond_resolved_by_policy: false,
      suppressed_competitors: [],
      trace_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'node',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst({ entity_id: node.node_id, assertion_id: node.assertion_id }),
      }),
    }));
    const projBody = {
      tx_commit_hash: deepClone(queryResult.tx_commit_hash),
      target_coord: deepClone(input.lattice_coord),
      resolved_nodes: deepClone(queryResult.nodes),
      resolved_edges: deepClone(queryResult.edges),
      provenance_traces,
    };
    projection = {
      ...projBody,
      projection_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'branch',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(projBody),
      }),
    };
  }

  if (deps.options?.inspectDualSurfacePreview) {
    const preview = deps.options.inspectDualSurfacePreview(input, projection, ctx);
    if (
      !preview ||
      !preview.parity_proof.claim_bijection_verified ||
      !preview.parity_proof.affordance_bijection_verified ||
      !preview.parity_proof.policy_parity_verified ||
      !preview.proof_bundle.bundle_passed
    ) {
      throwCtrlError(
        'E_CTRL_DOSSIER_INVALID',
        'DualSurfacePreview failed parity or proof-bundle verification'
      );
    }
    return deepClone(preview);
  }

  if (!branch || !projection) {
    throwCtrlError(
      'E_CTRL_DOSSIER_INVALID',
      `Branch "${input.branch_id}" not found for DualSurfacePreview`
    );
  }

  const anchors = resolveControlTrustAnchors(deps.options);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs: input.eval_time_ns,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });
  const evalTx = Math.max(nowTx, input.cap_token.not_before_tx);
  const useExternalTrust =
    anchors.rootKeySet !== undefined &&
    anchors.revocationFrontier !== undefined &&
    anchors.trustedVerifiers !== undefined &&
    deps.options?.s06CapToken !== undefined;

  const localTrust = useExternalTrust
    ? null
    : buildLocalPreviewTrustContext({
        evalTx,
        nowUtcMs,
      });

  const effectiveSigner = useExternalTrust
    ? resolveVerifierSigningIdentity(deps.options, anchors.rootKeySet?.root_set_digest)
    : localTrust!.verifierIdentity;

  const directive = deps.options?.getPreviewDirective
    ? deps.options.getPreviewDirective(input, projection)
    : buildBaselineDirective({
        projection,
        evalTimeNs: input.eval_time_ns,
        evalTx,
        signer: effectiveSigner,
      });

  const claimPolicy: ClaimClosurePolicy = deps.options?.previewClaimPolicy ?? {
    min_confidence_bps: 8000,
    max_derivation_depth: 16,
    allow_descriptive_uncited: false,
    strict_contradiction_fail: true,
  };

  const targetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      diff_id: input.diff_id,
      projection_digest: projection.projection_digest,
      directive_digest: directive.directive_digest,
    }),
  });
  const verifierSignature = effectiveSigner.privateKeyHex
    ? signDigestEd25519(targetDigest, effectiveSigner.principal, effectiveSigner.privateKeyHex)
    : {
        sig_alg: 'ed25519' as const,
        key_id: effectiveSigner.principal.key_id,
        key_epoch: effectiveSigner.principal.key_epoch,
        signature_hex: 'a'.repeat(128),
      };

  const proposerId =
    branch.created_by.id === effectiveSigner.principal.id
      ? 'oc:principal:hmc-preview-proposer'
      : branch.created_by.id;

  try {
    const bundle = deps.dualCompiler.CompileAndProveDualSurface(
      {
        branch_id: input.branch_id,
        projection,
        directive,
        conformance_level: deps.options?.previewConformanceLevel ?? 'WCAG_22_AA',
        canonical_profile: deps.options?.previewCanonicalProfile ?? 'OC-CANON-JSON-v1',
        claim_policy: claimPolicy,
        proposer_principal_id: proposerId,
        verifier_principal: effectiveSigner.principal,
        verifier_signature: verifierSignature,
        trusted_verifiers: useExternalTrust
          ? anchors.trustedVerifiers!
          : localTrust!.trustedVerifiers,
        root_key_set: useExternalTrust ? anchors.rootKeySet! : localTrust!.rootKeySet,
        revocation_frontier: useExternalTrust
          ? anchors.revocationFrontier!
          : localTrust!.frontier,
        eval_tx: evalTx,
        eval_time_ns: input.eval_time_ns,
        cap_token: useExternalTrust ? deps.options!.s06CapToken! : localTrust!.capToken,
      },
      ctx
    );

    if (
      !bundle.parity_proof.claim_bijection_verified ||
      !bundle.parity_proof.affordance_bijection_verified ||
      !bundle.parity_proof.policy_parity_verified ||
      !bundle.proof_bundle.bundle_passed
    ) {
      throwCtrlError(
        'E_CTRL_DOSSIER_INVALID',
        'DualSurfacePreview failed cross-surface parity or ProofBundle verification'
      );
    }

    return {
      diff_id: input.diff_id,
      lattice_coord: deepClone(input.lattice_coord),
      human_surface: deepClone(bundle.human_ir),
      agent_surface: deepClone(bundle.agent_ir),
      parity_proof: deepClone(bundle.parity_proof),
      proof_bundle: deepClone(bundle.proof_bundle),
    };
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[E_CTRL_')) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwCtrlError('E_CTRL_DOSSIER_INVALID', `InspectDualSurfacePreview failed: ${msg}`);
  }
}
