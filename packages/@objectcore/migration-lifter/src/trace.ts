import { contentDigestEquals } from '@objectcore/crypto-proofs';
import type {
  DedupLedger,
  LiftDisposition,
  LiftTraceForwardEntry,
  LiftTraceMap,
  LiftTraceReverseEntry,
  QuarantinedEffect,
  TraceCompletenessReport,
  VerifyTraceCompletenessInput,
} from '@objectcore/decision-contracts';
import type { BranchId, LatticeCoord, TxCommitHash } from '@objectcore/graph-contracts';
import type {
  IRBundle,
  IRCompositionNode,
  IRDomainKind,
} from '@objectcore/ir-contracts';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import {
  compareUtf16,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  convertIrDigestToContentDigest,
  makeDeterministicId,
} from './canonical.js';
import {
  throwLiftError,
  type PendingEdgeAssertion,
  type PendingNodeAssertion,
} from './types.js';

export interface DroppedRecord {
  readonly ir_node_id: string;
  readonly ir_domain: IRDomainKind;
  readonly source_provenance_digest: ContentDigest;
}

export function collectAllBundleIrNodeIds(bundle: IRBundle): Array<{
  ir_node_id: string;
  ir_domain: IRDomainKind;
}> {
  const out: Array<{ ir_node_id: string; ir_domain: IRDomainKind }> = [];

  for (const s of bundle.schemas) {
    out.push({ ir_node_id: s.schema_id, ir_domain: 'schemas_content' });
  }
  for (const e of bundle.entities) {
    out.push({ ir_node_id: e.entity_id, ir_domain: 'schemas_content' });
  }
  for (const tree of bundle.compositions) {
    out.push({ ir_node_id: tree.tree_id, ir_domain: 'compositions' });
    const visit = (n: IRCompositionNode) => {
      out.push({ ir_node_id: n.node_id, ir_domain: 'compositions' });
      for (const c of n.children) visit(c);
    };
    for (const slotNodes of Object.values(tree.root_slots)) {
      for (const n of slotNodes) visit(n);
    }
  }
  for (const p of bundle.experience_policies) {
    out.push({ ir_node_id: p.policy_id, ir_domain: 'experience_policies' });
  }
  for (const wf of bundle.workflows) {
    out.push({ ir_node_id: wf.workflow_id, ir_domain: 'workflows' });
  }
  if (bundle.routes.table_id) {
    out.push({ ir_node_id: bundle.routes.table_id, ir_domain: 'routes' });
  }
  for (const r of bundle.routes.entries) {
    out.push({ ir_node_id: r.route_id, ir_domain: 'routes' });
  }
  for (const a of bundle.assets) {
    out.push({ ir_node_id: a.asset_id, ir_domain: 'assets' });
  }
  for (const idp of bundle.identity_policies) {
    out.push({ ir_node_id: idp.policy_id, ir_domain: 'identity_policies' });
  }
  for (const se of bundle.side_effects) {
    out.push({ ir_node_id: se.effect_id, ir_domain: 'side_effects' });
  }

  return out;
}

export function computeTraceMapDigest(
  traceMapWithoutDigest: Omit<LiftTraceMap, 'trace_digest' | '_preservedExtensions'>
): ContentDigest {
  return computeLiftDigest(traceMapWithoutDigest, 'proof-node');
}

export function buildLiftTraceMap(params: {
  bundle: IRBundle;
  originalBundleHash: ContentDigest;
  logicalBranchId: BranchId;
  branchCommitHash: TxCommitHash;
  pendingNodes: readonly PendingNodeAssertion[];
  pendingEdges: readonly PendingEdgeAssertion[];
  assertionIdByS02NodeId: ReadonlyMap<string, ContentDigest>;
  dedupLedger: DedupLedger;
  quarantinedEffects: readonly QuarantinedEffect[];
  mergedSecondaryIrIds: ReadonlySet<string>;
  clusterIdByIrNodeId: ReadonlyMap<string, string>;
  canonicalS02ByIrNodeId: ReadonlyMap<string, string>;
  droppedItems: readonly DroppedRecord[];
  extraReverseLinks: ReadonlyMap<
    string,
    {
      irNodeIds: string[];
      relatedEdgeIds: string[];
      loweredMachineIds?: string[];
      loweredPolicyIds?: string[];
    }
  >;
}): LiftTraceMap {
  const {
    bundle,
    originalBundleHash,
    logicalBranchId,
    branchCommitHash,
    pendingNodes,
    pendingEdges,
    assertionIdByS02NodeId,
    dedupLedger,
    quarantinedEffects,
    mergedSecondaryIrIds,
    clusterIdByIrNodeId,
    canonicalS02ByIrNodeId,
    droppedItems,
    extraReverseLinks,
  } = params;

  const droppedMap = new Map<string, DroppedRecord>();
  for (const d of droppedItems) {
    droppedMap.set(d.ir_node_id, d);
  }

  const quarantinedByIrId = new Map<string, QuarantinedEffect>();
  for (const q of quarantinedEffects) {
    if (!quarantinedByIrId.has(q.ir_node_id)) {
      quarantinedByIrId.set(q.ir_node_id, q);
    }
  }

  // Primary S02 node per IR node (preferring non-MigrationArtifact fragment/entity/canonical node if both exist)
  const primaryPendingByIrId = new Map<string, PendingNodeAssertion>();
  for (const pn of pendingNodes) {
    for (const irId of pn.irNodeIds) {
      const existing = primaryPendingByIrId.get(irId);
      if (!existing) {
        primaryPendingByIrId.set(irId, pn);
      } else if (
        existing.node.node_kind === 'MigrationArtifact' &&
        pn.node.node_kind !== 'MigrationArtifact'
      ) {
        primaryPendingByIrId.set(irId, pn);
      }
    }
  }

  const allIrNodes = collectAllBundleIrNodeIds(bundle);
  const seenIrIds = new Set<string>();
  const forwardIndex: LiftTraceForwardEntry[] = [];

  for (const item of allIrNodes) {
    if (seenIrIds.has(item.ir_node_id)) continue;
    seenIrIds.add(item.ir_node_id);

    const dropped = droppedMap.get(item.ir_node_id);
    if (dropped) {
      forwardIndex.push({
        ir_node_id: item.ir_node_id,
        ir_domain: item.ir_domain,
        disposition: 'DROPPED_BY_POLICY',
        target_s02_node_id: null,
        target_assertion_id: null,
        target_coord: null,
        dedup_cluster_id: null,
        quarantine_id: null,
        source_provenance_digest: dropped.source_provenance_digest,
      });
      continue;
    }

    const q = quarantinedByIrId.get(item.ir_node_id);
    const pn = primaryPendingByIrId.get(item.ir_node_id);
    const clusterId = clusterIdByIrNodeId.get(item.ir_node_id) ?? pn?.dedupClusterId ?? null;
    const targetS02NodeId =
      canonicalS02ByIrNodeId.get(item.ir_node_id) ??
      pn?.node.node_id ??
      q?.s02_artifact_node_id ??
      null;
    const targetAssertionId = targetS02NodeId
      ? (assertionIdByS02NodeId.get(targetS02NodeId) ?? null)
      : null;
    const targetCoord: LatticeCoord | null = pn?.coord ?? null;

    let disposition: LiftDisposition;
    if (
      q &&
      (!pn || pn.node.node_kind === 'MigrationArtifact')
    ) {
      disposition = 'QUARANTINED';
    } else if (mergedSecondaryIrIds.has(item.ir_node_id)) {
      disposition = 'DEDUP_MERGED';
    } else {
      disposition = 'LIFTED';
    }

    const provDigest = computeSourceProvenanceDigest(
      bundle.provenance_index[item.ir_node_id],
      { ir_node_id: item.ir_node_id, bundle_hash: bundle.bundle_hash }
    );

    forwardIndex.push({
      ir_node_id: item.ir_node_id,
      ir_domain: item.ir_domain,
      disposition,
      target_s02_node_id: targetS02NodeId,
      target_assertion_id: targetAssertionId,
      target_coord: targetCoord,
      dedup_cluster_id: clusterId,
      quarantine_id: q?.quarantine_id ?? pn?.quarantineId ?? null,
      source_provenance_digest: provDigest,
    });
  }

  forwardIndex.sort((a, b) => compareUtf16(a.ir_node_id, b.ir_node_id));

  // Build reverse index covering 100% of S02 node_ids created in pendingNodes / dedupLedger
  const reverseMap = new Map<
    string,
    {
      irNodeIds: Set<string>;
      dedupClusterId: string | null;
      relatedEdgeIds: Set<string>;
      loweredMachineIds: Set<string>;
      loweredPolicyIds: Set<string>;
    }
  >();

  const ensureReverse = (s02NodeId: string) => {
    let entry = reverseMap.get(s02NodeId);
    if (!entry) {
      entry = {
        irNodeIds: new Set<string>(),
        dedupClusterId: null,
        relatedEdgeIds: new Set<string>(),
        loweredMachineIds: new Set<string>(),
        loweredPolicyIds: new Set<string>(),
      };
      reverseMap.set(s02NodeId, entry);
    }
    return entry;
  };

  for (const pn of pendingNodes) {
    const rev = ensureReverse(pn.node.node_id);
    for (const irId of pn.irNodeIds) rev.irNodeIds.add(irId);
    if (pn.dedupClusterId) rev.dedupClusterId = pn.dedupClusterId;
    if (pn.loweredMachineIds) {
      for (const m of pn.loweredMachineIds) rev.loweredMachineIds.add(m);
    }
    if (pn.loweredPolicyIds) {
      for (const p of pn.loweredPolicyIds) rev.loweredPolicyIds.add(p);
    }
  }

  for (const pe of pendingEdges) {
    for (const s02Id of pe.relatedS02NodeIds) {
      const rev = ensureReverse(s02Id);
      rev.relatedEdgeIds.add(pe.edge.edge_id);
    }
  }

  for (const cluster of dedupLedger.clusters) {
    const rev = ensureReverse(cluster.canonical_node_id);
    rev.dedupClusterId = cluster.cluster_id;
    for (const irId of cluster.merged_ir_node_ids) rev.irNodeIds.add(irId);
    for (const eId of cluster.delta_edge_ids) rev.relatedEdgeIds.add(eId);
  }

  for (const [s02NodeId, extra] of extraReverseLinks.entries()) {
    const rev = ensureReverse(s02NodeId);
    for (const irId of extra.irNodeIds) rev.irNodeIds.add(irId);
    for (const eId of extra.relatedEdgeIds) rev.relatedEdgeIds.add(eId);
    if (extra.loweredMachineIds) {
      for (const m of extra.loweredMachineIds) rev.loweredMachineIds.add(m);
    }
    if (extra.loweredPolicyIds) {
      for (const p of extra.loweredPolicyIds) rev.loweredPolicyIds.add(p);
    }
  }

  for (const fe of forwardIndex) {
    if (fe.target_s02_node_id) {
      const rev = ensureReverse(fe.target_s02_node_id);
      rev.irNodeIds.add(fe.ir_node_id);
      if (fe.dedup_cluster_id && !rev.dedupClusterId) {
        rev.dedupClusterId = fe.dedup_cluster_id;
      }
    }
  }

  const reverseIndex: LiftTraceReverseEntry[] = [...reverseMap.keys()]
    .sort(compareUtf16)
    .map((s02NodeId) => {
      const entry = reverseMap.get(s02NodeId)!;
      return {
        s02_node_id: s02NodeId,
        ir_node_ids: [...entry.irNodeIds].sort(compareUtf16),
        dedup_cluster_id: entry.dedupClusterId,
        related_edge_ids: [...entry.relatedEdgeIds].sort(compareUtf16),
        lowered_machine_ids: [...entry.loweredMachineIds].sort(compareUtf16),
        lowered_policy_ids: [...entry.loweredPolicyIds].sort(compareUtf16),
      };
    });

  const traceMapId = makeDeterministicId('trc-', {
    bundleHash: originalBundleHash,
    branchId: logicalBranchId,
    branchCommitHash,
  });

  const body: Omit<LiftTraceMap, 'trace_digest' | '_preservedExtensions'> = {
    trace_map_id: traceMapId,
    ir_bundle_hash: originalBundleHash,
    branch_id: logicalBranchId,
    branch_commit_hash: branchCommitHash,
    forward_index: forwardIndex,
    reverse_index: reverseIndex,
  };

  return {
    ...body,
    trace_digest: computeTraceMapDigest(body),
  };
}

/**
 * Pure bijective traceability audit (public-pure, INV-LIFT-002).
 * Verifies 100% coverage of expected_ir_node_ids in forward_index and bidirectional
 * resolution between forward_index, DedupLedger, and reverse_index.
 */
export function verifyTraceCompletenessLogic(
  input: VerifyTraceCompletenessInput
): TraceCompletenessReport {
  const { ir_bundle_hash, expected_ir_node_ids, trace_map, dedup_ledger } = input;

  if (!trace_map || typeof trace_map !== 'object' || !Array.isArray(trace_map.forward_index) || !Array.isArray(trace_map.reverse_index)) {
    throwLiftError(
      'E_LIFT_TRACE_COMPLETENESS_FAILED',
      'Malformed LiftTraceMap passed to verifyTraceCompleteness'
    );
  }
  if (!contentDigestEquals(trace_map.ir_bundle_hash, ir_bundle_hash)) {
    throwLiftError(
      'E_LIFT_TRACE_COMPLETENESS_FAILED',
      'LiftTraceMap.ir_bundle_hash does not match expected ir_bundle_hash'
    );
  }

  const expectedDigest = computeTraceMapDigest({
    trace_map_id: trace_map.trace_map_id,
    ir_bundle_hash: trace_map.ir_bundle_hash,
    branch_id: trace_map.branch_id,
    branch_commit_hash: trace_map.branch_commit_hash,
    forward_index: trace_map.forward_index,
    reverse_index: trace_map.reverse_index,
  });
  if (!contentDigestEquals(trace_map.trace_digest, expectedDigest)) {
    throwLiftError(
      'E_LIFT_TRACE_COMPLETENESS_FAILED',
      'LiftTraceMap.trace_digest failed cryptographic integrity check'
    );
  }

  const forwardByIrId = new Map<string, LiftTraceForwardEntry>();
  for (const fe of trace_map.forward_index) {
    forwardByIrId.set(fe.ir_node_id, fe);
  }

  const reverseByS02Id = new Map<string, LiftTraceReverseEntry>();
  for (const re of trace_map.reverse_index) {
    reverseByS02Id.set(re.s02_node_id, re);
  }

  const missingSet = new Set<string>();
  const unmappedS02Set = new Set<string>();

  for (const expectedId of expected_ir_node_ids) {
    if (!forwardByIrId.has(expectedId)) {
      missingSet.add(expectedId);
    }
  }

  for (const fe of trace_map.forward_index) {
    if (fe.disposition === 'DROPPED_BY_POLICY' || fe.disposition === 'SUPERSEDED') {
      continue;
    }
    if (!fe.target_s02_node_id) {
      missingSet.add(fe.ir_node_id);
      continue;
    }
    const rev = reverseByS02Id.get(fe.target_s02_node_id);
    if (!rev || !rev.ir_node_ids.includes(fe.ir_node_id)) {
      unmappedS02Set.add(fe.target_s02_node_id);
    }
  }

  if (dedup_ledger && Array.isArray(dedup_ledger.clusters)) {
    for (const cluster of dedup_ledger.clusters) {
      const canRev = reverseByS02Id.get(cluster.canonical_node_id);
      if (
        !canRev ||
        !cluster.merged_ir_node_ids.every((id) => canRev.ir_node_ids.includes(id))
      ) {
        unmappedS02Set.add(cluster.canonical_node_id);
      }
      for (const deltaNodeId of cluster.delta_node_ids) {
        const dRev = reverseByS02Id.get(deltaNodeId);
        if (!dRev || dRev.ir_node_ids.length === 0) {
          unmappedS02Set.add(deltaNodeId);
        }
      }
      for (const mergedIrId of cluster.merged_ir_node_ids) {
        if (!forwardByIrId.has(mergedIrId)) {
          missingSet.add(mergedIrId);
        }
      }
    }
  }

  for (const re of trace_map.reverse_index) {
    if (re.ir_node_ids.length === 0) {
      unmappedS02Set.add(re.s02_node_id);
      continue;
    }
    for (const irId of re.ir_node_ids) {
      if (!forwardByIrId.has(irId)) {
        unmappedS02Set.add(re.s02_node_id);
      }
    }
  }

  const missingIrNodeIds = [...missingSet].sort(compareUtf16);
  const unmappedS02NodeIds = [...unmappedS02Set].sort(compareUtf16);
  const complete = missingIrNodeIds.length === 0 && unmappedS02NodeIds.length === 0;

  const reportBody = {
    complete,
    missing_ir_node_ids: missingIrNodeIds,
    unmapped_s02_node_ids: unmappedS02NodeIds,
  };

  return {
    ...reportBody,
    report_digest: computeLiftDigest(reportBody, 'proof-node'),
  };
}

export function irBundleHashToContentDigest(bundle: IRBundle): ContentDigest {
  return convertIrDigestToContentDigest(bundle.bundle_hash, 'ir-bundle');
}
