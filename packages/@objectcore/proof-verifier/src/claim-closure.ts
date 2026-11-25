import {
  ClaimPolarity_VARIANTS,
  type AuditClaimDAGInput,
  type ClaimClosureProofResult,
  type ClaimClosureReport,
  type ClaimNode,
  type ClaimPolarity,
  type CounterexampleWitness,
  type EvidenceHyperEdge,
  type EvidenceRecord,
  type VerifyClaimClosureInput,
} from '@objectcore/decision-contracts';
import type {
  ContractExecutionContext,
  EdgeId,
  HyperEdge,
  HyperNode,
  LatticeCoord,
  NodeId,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { CapabilityToken, ContentDigest } from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest, formatContentDigestUrn } from '@objectcore/tcb-kernel';
import { authorizeProofCapability } from './auth.js';
import {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  compareUtf16,
  deepClone,
  sortCounterexampleWitnesses,
  toCanonicalAst,
} from './canonical.js';
import {
  isPlainObject,
  throwProofError,
  type ClaimGraphSnapshot,
  type NegatesEdgeRecord,
  type ProofVerifierEvent,
  type ProofVerifierOptions,
} from './types.js';

const CLAIM_POLARITIES = new Set<string>(ClaimPolarity_VARIANTS);

interface NormalizedClaimGraph {
  claimsById: Map<NodeId, ClaimNode>;
  evidenceById: Map<NodeId, EvidenceRecord>;
  claimEdgesByClaimId: Map<NodeId, EvidenceHyperEdge[]>;
  negatesByClaimId: Map<NodeId, NegatesEdgeRecord[]>;
}

function isWindowActiveAt(win: ValidWindow, evalTimeNs: number): boolean {
  const validTo = win.valid_to_ns ?? Infinity;
  return win.valid_from_ns <= evalTimeNs && evalTimeNs < validTo;
}

function parseLatticeCoord(raw: unknown, fallback: LatticeCoord): LatticeCoord {
  if (
    isPlainObject(raw) &&
    typeof raw.brand === 'string' &&
    typeof raw.region === 'string' &&
    typeof raw.locale === 'string' &&
    typeof raw.channel === 'string'
  ) {
    return {
      brand: raw.brand,
      region: raw.region,
      locale: raw.locale,
      channel: raw.channel,
    };
  }
  return fallback;
}

function parseValidWindow(raw: unknown, fallback: ValidWindow): ValidWindow {
  if (
    isPlainObject(raw) &&
    typeof raw.valid_from_ns === 'number' &&
    (raw.valid_to_ns === null || typeof raw.valid_to_ns === 'number')
  ) {
    return {
      valid_from_ns: raw.valid_from_ns,
      valid_to_ns: raw.valid_to_ns,
    };
  }
  return fallback;
}

function hyperNodeToClaimNode(node: HyperNode): ClaimNode {
  const payload = node.payload ?? {};
  const rawPolarity = payload.polarity;
  const polarity: ClaimPolarity =
    typeof rawPolarity === 'string' && CLAIM_POLARITIES.has(rawPolarity)
      ? (rawPolarity as ClaimPolarity)
      : 'NORMATIVE';
  return {
    claim_id: node.node_id,
    assertion_digest: deepClone(node.assertion_id),
    polarity,
    requires_citation:
      typeof payload.requires_citation === 'boolean' ? payload.requires_citation : true,
    statement_digest: isPlainObject(payload.statement_digest)
      ? (deepClone(payload.statement_digest) as unknown as ContentDigest)
      : deepClone(node.payload_digest),
    lattice_coord: parseLatticeCoord(payload.lattice_coord, node.lattice_coord),
    valid_window: parseValidWindow(payload.valid_window, node.valid_window),
  };
}

function hyperNodeToEvidenceRecord(node: HyperNode): EvidenceRecord {
  const payload = node.payload ?? {};
  return {
    evidence_id: node.node_id,
    assertion_digest: deepClone(node.assertion_id),
    source_digest: isPlainObject(payload.source_digest)
      ? (deepClone(payload.source_digest) as unknown as ContentDigest)
      : deepClone(node.payload_digest),
    lattice_coord: parseLatticeCoord(payload.lattice_coord, node.lattice_coord),
    valid_window: parseValidWindow(payload.valid_window, node.valid_window),
    confidence_bps:
      typeof payload.confidence_bps === 'number' && Number.isFinite(payload.confidence_bps)
        ? payload.confidence_bps
        : 10000,
    revoked: Boolean(payload.revoked ?? false),
  };
}

function hyperEdgeToEvidenceHyperEdge(edge: HyperEdge): EvidenceHyperEdge {
  const attrs = edge.attributes ?? {};
  const participants = edge.participants ?? {};
  const claimId =
    typeof attrs.claim_id === 'string' && attrs.claim_id.length > 0
      ? attrs.claim_id
      : participants.claim?.[0]?.node_id ??
        participants.claims?.[0]?.node_id ??
        participants.subject?.[0]?.node_id ??
        participants.target?.[0]?.node_id ??
        '';
  const evidenceIds: NodeId[] = Array.isArray(attrs.evidence_ids)
    ? attrs.evidence_ids.map(String)
    : (
        participants.evidence ??
        participants.evidences ??
        participants.sources ??
        participants.supports ??
        []
      ).map((ref) => ref.node_id);

  return {
    edge_id: edge.edge_id,
    claim_id: claimId,
    evidence_ids: evidenceIds,
    derivation_depth:
      typeof attrs.derivation_depth === 'number' && Number.isFinite(attrs.derivation_depth)
        ? attrs.derivation_depth
        : 1,
    lattice_coord: parseLatticeCoord(attrs.lattice_coord, edge.lattice_coord),
    valid_window: parseValidWindow(attrs.valid_window, edge.valid_window),
  };
}

function hyperEdgeToNegatesRecords(edge: HyperEdge): NegatesEdgeRecord[] {
  const attrs = edge.attributes ?? {};
  const participants = edge.participants ?? {};
  const claimIds = new Set<string>();
  if (typeof attrs.claim_id === 'string' && attrs.claim_id.length > 0) {
    claimIds.add(attrs.claim_id);
  }
  if (typeof attrs.target_claim_id === 'string' && attrs.target_claim_id.length > 0) {
    claimIds.add(attrs.target_claim_id);
  }
  for (const role of ['claim', 'target', 'negated', 'subject'] as const) {
    for (const ref of participants[role] ?? []) {
      claimIds.add(ref.node_id);
    }
  }
  if (claimIds.size === 0) {
    for (const refs of Object.values(participants)) {
      if (Array.isArray(refs)) {
        for (const ref of refs) {
          claimIds.add(ref.node_id);
        }
      }
    }
  }
  const lattice_coord = parseLatticeCoord(attrs.lattice_coord, edge.lattice_coord);
  const valid_window = parseValidWindow(attrs.valid_window, edge.valid_window);
  return [...claimIds].sort(compareUtf16).map((claim_id) => ({
    edge_id: edge.edge_id,
    claim_id,
    lattice_coord,
    valid_window,
  }));
}

function loadClaimGraphSnapshot(params: {
  branch_id: string;
  tx_time: number | 'LATEST';
  eval_time_ns: number;
  target_coord: LatticeCoord;
  claim_node_ids: readonly NodeId[];
  store: HypergraphStore;
  s02CapToken: CapabilityToken;
  ctx?: ContractExecutionContext;
  options?: ProofVerifierOptions;
}): NormalizedClaimGraph {
  const claimsById = new Map<NodeId, ClaimNode>();
  const evidenceById = new Map<NodeId, EvidenceRecord>();
  const claimEdgesByClaimId = new Map<NodeId, EvidenceHyperEdge[]>();
  const negatesByClaimId = new Map<NodeId, NegatesEdgeRecord[]>();

  const ingestSnapshot = (snap: ClaimGraphSnapshot) => {
    for (const c of snap.claims) {
      claimsById.set(c.claim_id, c);
    }
    for (const e of snap.evidence) {
      evidenceById.set(e.evidence_id, e);
    }
    for (const ce of snap.claimEdges) {
      const list = claimEdgesByClaimId.get(ce.claim_id) ?? [];
      list.push(ce);
      claimEdgesByClaimId.set(ce.claim_id, list);
    }
    for (const ne of snap.negatesEdges ?? []) {
      const list = negatesByClaimId.get(ne.claim_id) ?? [];
      list.push(ne);
      negatesByClaimId.set(ne.claim_id, list);
    }
  };

  if (params.options?.getClaimGraphSnapshot) {
    ingestSnapshot(
      params.options.getClaimGraphSnapshot({
        branch_id: params.branch_id,
        tx_time: params.tx_time,
        eval_time_ns: params.eval_time_ns,
        target_coord: params.target_coord,
        claim_node_ids: params.claim_node_ids,
      })
    );
  } else if (params.options?.claimGraph) {
    ingestSnapshot(params.options.claimGraph);
  }

  const hasExternalClaimSnapshot = Boolean(
    params.options?.getClaimGraphSnapshot || params.options?.claimGraph
  );

  let branchExists = false;
  try {
    branchExists = params.store.getBranch(params.branch_id) !== undefined;
  } catch {
    branchExists = false;
  }

  if (!hasExternalClaimSnapshot || branchExists) {
    if (!hasExternalClaimSnapshot || params.options?.hypergraphStore !== undefined) {
      const queryRes = params.store.QueryAt(
        {
          branch_id: params.branch_id,
          tx_time: params.tx_time,
          valid_time_ns: params.eval_time_ns,
          lattice_coord: params.target_coord,
          pattern: {
            node_kinds: ['ClaimNode', 'EvidenceRecord'],
            edge_kinds: ['ClaimEvidence', 'NegatesEdge'],
            include_inherited_lattice: true,
          },
          eval_time_ns: params.eval_time_ns,
          cap_token: params.s02CapToken,
        },
        params.ctx
      );

      for (const node of queryRes.nodes) {
        if (node.node_kind === 'ClaimNode' && !claimsById.has(node.node_id)) {
          claimsById.set(node.node_id, hyperNodeToClaimNode(node));
        } else if (node.node_kind === 'EvidenceRecord' && !evidenceById.has(node.node_id)) {
          evidenceById.set(node.node_id, hyperNodeToEvidenceRecord(node));
        }
      }
      for (const edge of queryRes.edges) {
        if (edge.edge_kind === 'ClaimEvidence') {
          const converted = hyperEdgeToEvidenceHyperEdge(edge);
          const list = claimEdgesByClaimId.get(converted.claim_id) ?? [];
          if (!list.some((existing) => existing.edge_id === converted.edge_id)) {
            list.push(converted);
            claimEdgesByClaimId.set(converted.claim_id, list);
          }
        } else if (edge.edge_kind === 'NegatesEdge') {
          for (const neg of hyperEdgeToNegatesRecords(edge)) {
            const list = negatesByClaimId.get(neg.claim_id) ?? [];
            if (!list.some((existing) => existing.edge_id === neg.edge_id)) {
              list.push(neg);
              negatesByClaimId.set(neg.claim_id, list);
            }
          }
        }
      }
    }
  }

  // Sort edges deterministically
  for (const [k, list] of claimEdgesByClaimId) {
    list.sort((a, b) => compareUtf16(a.edge_id, b.edge_id));
    claimEdgesByClaimId.set(k, list);
  }
  for (const [k, list] of negatesByClaimId) {
    list.sort((a, b) => compareUtf16(a.edge_id, b.edge_id));
    negatesByClaimId.set(k, list);
  }

  return {
    claimsById,
    evidenceById,
    claimEdgesByClaimId,
    negatesByClaimId,
  };
}

function evaluateClaimClosureCore(params: {
  branch_id: string;
  tx_time: number | 'LATEST';
  eval_time_ns: number;
  target_coord: LatticeCoord;
  claim_node_ids: readonly NodeId[];
  policy: VerifyClaimClosureInput['policy'];
  store: HypergraphStore;
  s02CapToken: CapabilityToken;
  ctx?: ContractExecutionContext;
  options?: ProofVerifierOptions;
}): ClaimClosureReport {
  const graph = loadClaimGraphSnapshot(params);
  const lattice = params.options?.latticeRegistry ?? new ProductLatticeRegistry();
  const sortedClaimIds = [...new Set(params.claim_node_ids)].sort(compareUtf16);

  const witnesses: CounterexampleWitness[] = [];
  const boundEvidenceDigests = new Map<string, ContentDigest>();
  const contradictionEdgeIds = new Set<EdgeId>();
  const finiteValidTos: number[] = [];
  let verifiedClaimCount = 0;

  const isLatticeCompatible = (a: LatticeCoord, b: LatticeCoord): boolean =>
    lattice.isCoordLessOrEqual(a, b) || lattice.isCoordLessOrEqual(b, a);

  // Cache recursive closure evaluation over claim DAG to detect cycles & validate sub-claims
  const visitState = new Map<NodeId, 0 | 1 | 2>(); // 0=unvisited, 1=visiting, 2=visited
  const claimClosedMemo = new Map<NodeId, boolean>();

  function verifySingleClaim(claimId: NodeId, trail: NodeId[]): boolean {
    const state = visitState.get(claimId) ?? 0;
    if (state === 1) {
      const cycleStart = trail.indexOf(claimId);
      const cycle = [...trail.slice(Math.max(0, cycleStart)), claimId];
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_CLAIM_UNCITED',
          invariant_id: 'INV-PROOF-004',
          target_node_id: claimId,
          property_path: `claims[${claimId}].dependency_dag`,
          observed_value: `CYCLE(${cycle.join('->')})`,
          expected_constraint: 'acyclic grounded claim-evidence DAG',
        })
      );
      return false;
    }
    if (state === 2 && claimClosedMemo.has(claimId)) {
      return claimClosedMemo.get(claimId)!;
    }

    visitState.set(claimId, 1);
    const nextTrail = [...trail, claimId];
    let closed = true;

    const claim = graph.claimsById.get(claimId);
    if (!claim) {
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_CLAIM_UNCITED',
          invariant_id: 'INV-PROOF-004',
          target_node_id: claimId,
          property_path: `claims[${claimId}]`,
          observed_value: 'MISSING_CLAIM_NODE',
          expected_constraint: 'ClaimNode present and active at (branch_id, tx_time, eval_time_ns)',
        })
      );
      visitState.set(claimId, 2);
      claimClosedMemo.set(claimId, false);
      return false;
    }

    // Check claim valid_window and lattice_coord
    if (!isWindowActiveAt(claim.valid_window, params.eval_time_ns)) {
      closed = false;
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_EVIDENCE_EXPIRED',
          invariant_id: 'INV-PROOF-005',
          target_node_id: claimId,
          property_path: `claims[${claimId}].valid_window`,
          observed_value: `[${claim.valid_window.valid_from_ns}, ${String(claim.valid_window.valid_to_ns)}) @ ${params.eval_time_ns}`,
          expected_constraint: 'valid_from_ns <= eval_time_ns < valid_to_ns',
        })
      );
    }

    if (!lattice.isCoordLessOrEqual(params.target_coord, claim.lattice_coord)) {
      closed = false;
      witnesses.push(
        buildCounterexampleWitness({
          rule_id: 'E_PROOF_CLAIM_LATTICE_MISMATCH',
          invariant_id: 'INV-PROOF-005',
          target_node_id: claimId,
          property_path: `claims[${claimId}].lattice_coord`,
          observed_value: JSON.stringify(claim.lattice_coord),
          expected_constraint: `target_coord ${JSON.stringify(params.target_coord)} <= claim.lattice_coord`,
        })
      );
    }

    // Check active NegatesEdge contradictions
    const negates = graph.negatesByClaimId.get(claimId) ?? [];
    for (const neg of negates) {
      if (
        isWindowActiveAt(neg.valid_window, params.eval_time_ns) &&
        isLatticeCompatible(params.target_coord, neg.lattice_coord)
      ) {
        contradictionEdgeIds.add(neg.edge_id);
        if (params.policy.strict_contradiction_fail) {
          closed = false;
          witnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_CLAIM_CONTRADICTED',
              invariant_id: 'INV-PROOF-005',
              target_node_id: claimId,
              property_path: `negates_edges[${neg.edge_id}]`,
              observed_value: `CONTRADICTED_BY:${neg.edge_id}`,
              expected_constraint: 'zero active NegatesEdge contradictions',
            })
          );
        }
      }
    }

    const needsCitation =
      claim.polarity === 'NORMATIVE' ||
      claim.requires_citation === true ||
      params.policy.allow_descriptive_uncited === false;

    const claimEdges = graph.claimEdgesByClaimId.get(claimId) ?? [];
    if (claimEdges.length === 0) {
      if (needsCitation) {
        closed = false;
        witnesses.push(
          buildCounterexampleWitness({
            rule_id: 'E_PROOF_CLAIM_UNCITED',
            invariant_id: 'INV-PROOF-004',
            target_node_id: claimId,
            property_path: `claims[${claimId}].evidence_edges`,
            observed_value: '0 supporting ClaimEvidence edges',
            expected_constraint: '>= 1 valid ClaimEvidence edge',
          })
        );
      }
    } else {
      let hasAtLeastOneValidEdge = false;
      const edgeFailureWitnesses: CounterexampleWitness[] = [];

      for (const edge of claimEdges) {
        let edgeValid = true;

        if (!isWindowActiveAt(edge.valid_window, params.eval_time_ns)) {
          edgeValid = false;
          edgeFailureWitnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_EVIDENCE_EXPIRED',
              invariant_id: 'INV-PROOF-005',
              target_node_id: edge.edge_id,
              property_path: `claim_edges[${edge.edge_id}].valid_window`,
              observed_value: `[${edge.valid_window.valid_from_ns}, ${String(edge.valid_window.valid_to_ns)}) @ ${params.eval_time_ns}`,
              expected_constraint: 'valid_from_ns <= eval_time_ns < valid_to_ns',
            })
          );
        }

        if (!lattice.isCoordLessOrEqual(params.target_coord, edge.lattice_coord)) {
          edgeValid = false;
          edgeFailureWitnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_CLAIM_LATTICE_MISMATCH',
              invariant_id: 'INV-PROOF-005',
              target_node_id: edge.edge_id,
              property_path: `claim_edges[${edge.edge_id}].lattice_coord`,
              observed_value: JSON.stringify(edge.lattice_coord),
              expected_constraint: `target_coord <= edge.lattice_coord`,
            })
          );
        }

        if (edge.derivation_depth > params.policy.max_derivation_depth) {
          edgeValid = false;
          edgeFailureWitnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_CLAIM_UNCITED',
              invariant_id: 'INV-PROOF-004',
              target_node_id: edge.edge_id,
              property_path: `claim_edges[${edge.edge_id}].derivation_depth`,
              observed_value: String(edge.derivation_depth),
              expected_constraint: `<= ${params.policy.max_derivation_depth}`,
            })
          );
        }

        if (edge.evidence_ids.length === 0) {
          edgeValid = false;
          edgeFailureWitnesses.push(
            buildCounterexampleWitness({
              rule_id: 'E_PROOF_CLAIM_UNCITED',
              invariant_id: 'INV-PROOF-004',
              target_node_id: edge.edge_id,
              property_path: `claim_edges[${edge.edge_id}].evidence_ids`,
              observed_value: '[]',
              expected_constraint: 'non-empty evidence_ids',
            })
          );
        }

        const edgeBoundEvidence: EvidenceRecord[] = [];
        const sortedEvidenceIds = [...edge.evidence_ids].sort(compareUtf16);
        for (const evId of sortedEvidenceIds) {
          const ev = graph.evidenceById.get(evId);
          if (ev) {
            if (ev.revoked) {
              edgeValid = false;
              edgeFailureWitnesses.push(
                buildCounterexampleWitness({
                  rule_id: 'E_PROOF_EVIDENCE_EXPIRED',
                  invariant_id: 'INV-PROOF-005',
                  target_node_id: ev.evidence_id,
                  property_path: `evidence[${ev.evidence_id}].revoked`,
                  observed_value: 'true',
                  expected_constraint: 'revoked == false',
                })
              );
            }
            if (!isWindowActiveAt(ev.valid_window, params.eval_time_ns)) {
              edgeValid = false;
              edgeFailureWitnesses.push(
                buildCounterexampleWitness({
                  rule_id: 'E_PROOF_EVIDENCE_EXPIRED',
                  invariant_id: 'INV-PROOF-005',
                  target_node_id: ev.evidence_id,
                  property_path: `evidence[${ev.evidence_id}].valid_window`,
                  observed_value: `[${ev.valid_window.valid_from_ns}, ${String(ev.valid_window.valid_to_ns)}) @ ${params.eval_time_ns}`,
                  expected_constraint: 'valid_from_ns <= eval_time_ns < valid_to_ns',
                })
              );
            }
            if (!lattice.isCoordLessOrEqual(params.target_coord, ev.lattice_coord)) {
              edgeValid = false;
              edgeFailureWitnesses.push(
                buildCounterexampleWitness({
                  rule_id: 'E_PROOF_CLAIM_LATTICE_MISMATCH',
                  invariant_id: 'INV-PROOF-005',
                  target_node_id: ev.evidence_id,
                  property_path: `evidence[${ev.evidence_id}].lattice_coord`,
                  observed_value: JSON.stringify(ev.lattice_coord),
                  expected_constraint: `target_coord ${JSON.stringify(params.target_coord)} <= evidence.lattice_coord`,
                })
              );
            }
            if (ev.confidence_bps < params.policy.min_confidence_bps) {
              edgeValid = false;
              edgeFailureWitnesses.push(
                buildCounterexampleWitness({
                  rule_id: 'E_PROOF_CLAIM_UNCITED',
                  invariant_id: 'INV-PROOF-004',
                  target_node_id: ev.evidence_id,
                  property_path: `evidence[${ev.evidence_id}].confidence_bps`,
                  observed_value: String(ev.confidence_bps),
                  expected_constraint: `>= ${params.policy.min_confidence_bps}`,
                })
              );
            }
            edgeBoundEvidence.push(ev);
          } else if (graph.claimsById.has(evId) || evId === claimId) {
            // Sub-claim dependency edge in DAG
            const subOk = verifySingleClaim(evId, nextTrail);
            if (!subOk) {
              edgeValid = false;
            }
          } else {
            edgeValid = false;
            edgeFailureWitnesses.push(
              buildCounterexampleWitness({
                rule_id: 'E_PROOF_CLAIM_UNCITED',
                invariant_id: 'INV-PROOF-004',
                target_node_id: evId,
                property_path: `claim_edges[${edge.edge_id}].evidence_ids[${evId}]`,
                observed_value: 'MISSING_EVIDENCE_RECORD',
                expected_constraint: 'grounded active EvidenceRecord at (branch_id, tx_time, eval_time_ns, target_coord)',
              })
            );
          }
        }

        if (edgeValid) {
          hasAtLeastOneValidEdge = true;
          for (const ev of edgeBoundEvidence) {
            boundEvidenceDigests.set(
              formatContentDigestUrn(ev.assertion_digest),
              deepClone(ev.assertion_digest)
            );
            if (ev.valid_window.valid_to_ns !== null) {
              finiteValidTos.push(ev.valid_window.valid_to_ns);
            }
          }
          if (edge.valid_window.valid_to_ns !== null) {
            finiteValidTos.push(edge.valid_window.valid_to_ns);
          }
        }
      }

      if (!hasAtLeastOneValidEdge) {
        closed = false;
        witnesses.push(...edgeFailureWitnesses);
      }
    }

    visitState.set(claimId, 2);
    claimClosedMemo.set(claimId, closed);
    return closed;
  }

  for (const cid of sortedClaimIds) {
    const ok = verifySingleClaim(cid, []);
    if (ok) {
      verifiedClaimCount++;
    }
  }

  const canonicalWitnesses = sortCounterexampleWitnesses(witnesses);
  const allClosed = canonicalWitnesses.length === 0 && verifiedClaimCount === sortedClaimIds.length;

  const sortedEvidenceDigests = [...boundEvidenceDigests.entries()]
    .sort(([a], [b]) => compareUtf16(a, b))
    .map(([, d]) => d);

  const minEvidenceValidUntilNs =
    finiteValidTos.length > 0 ? Math.min(...finiteValidTos) : null;

  return {
    all_closed: allClosed,
    verified_claim_count: verifiedClaimCount,
    bound_evidence_digests: sortedEvidenceDigests,
    min_evidence_valid_until_ns: minEvidenceValidUntilNs,
    contradiction_edge_ids: [...contradictionEdgeIds].sort(compareUtf16),
    witnesses: canonicalWitnesses,
  };
}

/**
 * OC-CTR-PROOF-002 AuditClaimDependencyDAG:
 * Read-only claim-evidence DAG closure inspection without minting a ProofReceipt.
 */
export function auditClaimDependencyDagImpl(
  input: AuditClaimDAGInput,
  store: HypergraphStore,
  s02CapToken: CapabilityToken,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): ClaimClosureReport {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-READ',
    targetCoord: input.target_coord,
    evalTimeNs: input.eval_time_ns,
    ctx,
    options,
  });

  return evaluateClaimClosureCore({
    branch_id: input.branch_id,
    tx_time: input.tx_time,
    eval_time_ns: input.eval_time_ns,
    target_coord: input.target_coord,
    claim_node_ids: input.claim_node_ids,
    policy: input.policy,
    store,
    s02CapToken,
    ctx,
    options,
  });
}

/**
 * OC-CTR-PROOF-002 VerifyClaimClosure:
 * Verifies full evidence-bound claim closure and issues a signed CLAIM_EVIDENCE
 * (clamped to min_evidence_valid_until_ns / 1_000_000) or COUNTEREXAMPLE_WITNESS ProofReceipt.
 */
export function verifyClaimClosureImpl(
  input: VerifyClaimClosureInput,
  store: HypergraphStore,
  s02CapToken: CapabilityToken,
  emitEvent: (event: ProofVerifierEvent) => void,
  ctx?: ContractExecutionContext,
  options?: ProofVerifierOptions
): ClaimClosureProofResult {
  authorizeProofCapability({
    capToken: input.cap_token,
    requiredAction: 'OC-CAP-PROOF-VERIFY-CLAIM',
    targetCoord: input.target_coord,
    requiredLatticeScope: input.lattice_scope,
    evalTimeNs: input.eval_time_ns,
    evalTx: input.eval_tx,
    inputRootKeySet: input.root_key_set,
    inputFrontier: input.revocation_frontier,
    ctx,
    options,
  });

  if (input.verifier_principal.id === input.proposer_principal_id) {
    throwProofError(
      'E_PROOF_SELF_ATTESTATION_FORBIDDEN',
      `Verifier "${input.verifier_principal.id}" cannot self-attest own claim closure`
    );
  }

  if (
    input.revocation_frontier.revoked_principal_ids.includes(input.verifier_principal.id) ||
    input.revocation_frontier.revoked_key_ids.includes(input.verifier_principal.key_id)
  ) {
    throwProofError(
      'E_PROOF_UNAUTHORIZED_CAPABILITY',
      `Verifier "${input.verifier_principal.id}" or key "${input.verifier_principal.key_id}" is revoked`
    );
  }

  const report = evaluateClaimClosureCore({
    branch_id: input.branch_id,
    tx_time: input.tx_time,
    eval_time_ns: input.eval_time_ns,
    target_coord: input.target_coord,
    claim_node_ids: input.claim_node_ids,
    policy: input.policy,
    store,
    s02CapToken,
    ctx,
    options,
  });

  const issuedAtUtcMs = Math.floor(input.eval_time_ns / 1_000_000);
  const defaultValidUntilTx = Math.max(input.eval_tx, input.cap_token.not_after_tx);
  const clampedValidUntilUtcMs =
    report.min_evidence_valid_until_ns !== null
      ? Math.floor(report.min_evidence_valid_until_ns / 1_000_000)
      : Math.max(issuedAtUtcMs, input.cap_token.not_after_utc_ms);

  if (report.all_closed) {
    const proof_receipt = buildSignedProofReceipt({
      proof_kind: 'CLAIM_EVIDENCE',
      artifact_digest: input.target_artifact_digest,
      predicate_id: 'OC-PROOF-CLAIM-EVIDENCE',
      lattice_scope: input.lattice_scope,
      verifier_principal: input.verifier_principal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: input.eval_tx,
      valid_until_tx: defaultValidUntilTx,
      issued_at_utc_ms: issuedAtUtcMs,
      valid_until_utc_ms: clampedValidUntilUtcMs,
      counterexample_digest: null,
      fallbackSignature: input.verifier_signature,
      options,
    });

    const result: ClaimClosureProofResult = {
      passed: true,
      report,
      proof_receipt,
    };
    emitEvent({
      event_id: 'OC-EVT-PROOF-CLAIM-VERIFIED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });
    return result;
  }

  const witnessDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      target_artifact_digest: input.target_artifact_digest,
      target_coord: input.target_coord,
      witnesses: report.witnesses,
    }),
  });

  const proof_receipt = buildSignedProofReceipt({
    proof_kind: 'COUNTEREXAMPLE_WITNESS',
    artifact_digest: input.target_artifact_digest,
    predicate_id: 'OC-PROOF-COUNTEREXAMPLE',
    lattice_scope: input.lattice_scope,
    verifier_principal: input.verifier_principal,
    proposer_principal_id: input.proposer_principal_id,
    issued_at_tx: input.eval_tx,
    valid_until_tx: defaultValidUntilTx,
    issued_at_utc_ms: issuedAtUtcMs,
    valid_until_utc_ms: Math.max(issuedAtUtcMs, input.cap_token.not_after_utc_ms),
    counterexample_digest: witnessDigest,
    fallbackSignature: input.verifier_signature,
    options,
  });

  const result: ClaimClosureProofResult = {
    passed: false,
    report,
    proof_receipt,
  };
  emitEvent({
    event_id: 'OC-EVT-PROOF-CLAIM-REJECTED',
    emission_guarantee: 'exactly-once-ledger',
    payload: result,
  });
  return result;
}

export { evaluateClaimClosureCore };
