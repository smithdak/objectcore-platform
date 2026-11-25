import type {
  BehavioralParityProof,
  GenerateCertificateInput,
  LiftTraceForwardEntry,
  ParityDiscrepancy,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import { irBundleHashToContentDigest } from '@objectcore/migration-lifter';
import {
  buildSignedProofReceipt,
  computeParityWitnessDigest,
  createProofVerifier,
  type ProofVerifierOptions,
} from '@objectcore/proof-verifier';
import type { BehavioralTraceEntry, IRSideEffect } from '@objectcore/ir-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import {
  buildParityDiscrepancy,
  compareUtf16,
  computeBehavioralProofDigest,
  resolveParitySigningKey,
  sortDiscrepancies,
  toCanonicalAst,
} from './canonical.js';
import type {
  BehaviorCellObservation,
  BehavioralEvaluationResult,
  ParityProverOptions,
} from './types.js';

function normalizePath(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl, 'https://__relative__.local');
    return parsed.pathname.replace(/\/+$/, '') || '/';
  } catch {
    return rawUrl.split('?')[0]?.replace(/\/+$/, '') || '/';
  }
}

function evaluateTraceCell(params: {
  cellKey: string;
  trace?: BehavioralTraceEntry;
  routePath: string;
  locale: string;
  input: GenerateCertificateInput;
  forwardByIrId: ReadonlyMap<string, LiftTraceForwardEntry>;
  sideEffectsById: ReadonlyMap<string, IRSideEffect>;
  options?: ParityProverOptions;
}): Required<
  Pick<
    BehaviorCellObservation,
    | 'dom_structural_score'
    | 'perceptual_diff_ratio'
    | 'form_sink_parity_passed'
    | 'search_topk_overlap'
    | 'agent_surface_parity_passed'
  >
> & {
  severity?: 'INFO' | 'WARNING' | 'HIGH' | 'CRITICAL';
  expected_summary?: string;
  actual_summary?: string;
} {
  const {
    cellKey,
    trace,
    routePath,
    locale,
    input,
    forwardByIrId,
    sideEffectsById,
    options,
  } = params;

  const customObs =
    options?.behaviorCellEvaluator?.({ cellKey, trace, routePath, locale }) ??
    options?.behaviorObservations?.[cellKey] ??
    options?.behaviorObservations?.[routePath];

  // Structural computation from IR + baseline trace
  let computedDomScore = 1.0;
  let computedPerceptualDiff = 0.0;
  let computedFormPassed = true;
  let computedSearchOverlap = 1.0;
  let computedAgentPassed = true;

  if (trace) {
    // Check form & search synthetic probes against IRBundle side_effects
    for (const probe of trace.synthetic_probe_results) {
      const se = sideEffectsById.get(probe.effect_id);
      const fe = forwardByIrId.get(probe.effect_id);
      if (!se || !fe || fe.disposition === 'DROPPED_BY_POLICY') {
        if (probe.probe_kind.includes('form') || se?.kind === 'form_submission') {
          computedFormPassed = false;
        } else if (probe.probe_kind.includes('search') || se?.kind === 'search_index') {
          computedSearchOverlap = 0.0;
        }
        continue;
      }
      if (se.kind === 'form_submission') {
        if (!probe.non_mutating_verified || (!se.form_schema && !se.quarantined_opaque)) {
          computedFormPassed = false;
        }
      }
      if (se.kind === 'search_index') {
        if (!se.search_schema && !se.quarantined_opaque) {
          computedSearchOverlap = 0.0;
        }
      }
    }

    // Check composition trees for opaque UI degradation if baseline has ARIA landmarks
    const matchingComps = input.ir_bundle.compositions.filter(
      (c) => !locale || locale === '*' || c.scope_locale === locale
    );
    if (matchingComps.length > 0) {
      let totalNodes = 0;
      let pureOrHybridNodes = 0;
      for (const tree of matchingComps) {
        for (const slotNodes of Object.values(tree.root_slots)) {
          for (const node of slotNodes) {
            totalNodes++;
            const fe = forwardByIrId.get(node.node_id);
            if (fe && fe.disposition !== 'DROPPED_BY_POLICY') {
              pureOrHybridNodes++;
            }
          }
        }
      }
      if (totalNodes > 0) {
        computedDomScore = Math.min(computedDomScore, pureOrHybridNodes / totalNodes);
      }
    }

    // Check deterministic agent surface parity (StructuredContentDigest + schemas)
    if (trace.semantic_extract.json_ld_blocks.length > 0 && input.ir_bundle.schemas.length === 0) {
      computedAgentPassed = false;
    }
    if (trace.probe_error !== null) {
      computedAgentPassed = false;
    }
  }

  return {
    dom_structural_score: customObs?.dom_structural_score ?? computedDomScore,
    perceptual_diff_ratio: customObs?.perceptual_diff_ratio ?? computedPerceptualDiff,
    form_sink_parity_passed: customObs?.form_sink_parity_passed ?? computedFormPassed,
    search_topk_overlap: customObs?.search_topk_overlap ?? computedSearchOverlap,
    agent_surface_parity_passed: customObs?.agent_surface_parity_passed ?? computedAgentPassed,
    severity: customObs?.severity,
    expected_summary: customObs?.expected_summary,
    actual_summary: customObs?.actual_summary,
  };
}

/**
 * Evaluates Cert_Behavior (BehavioralParityProof) across the (Route x Persona x Locale x Viewport)
 * matrix and verifies S04 OC-CTR-PROOF-003 edge verification probes without importing L3 S06.
 */
export function evaluateBehavioralPlane(
  input: GenerateCertificateInput,
  options?: ParityProverOptions,
  ctx?: ContractExecutionContext
): BehavioralEvaluationResult {
  const { ir_bundle, baseline_bundle, trace_map, policy } = input;
  const alg = ir_bundle.bundle_hash.alg;
  const irBundleHash = irBundleHashToContentDigest(ir_bundle);

  const forwardByIrId = new Map<string, LiftTraceForwardEntry>();
  for (const fe of trace_map.forward_index) {
    forwardByIrId.set(fe.ir_node_id, fe);
  }

  const sideEffectsById = new Map<string, IRSideEffect>();
  for (const se of ir_bundle.side_effects) {
    sideEffectsById.set(se.effect_id, se);
  }

  const discrepancies: ParityDiscrepancy[] = [];

  // Build matrix cells from baseline_bundle.traces (or ir_bundle.routes.entries fallback)
  const sortedTraceKeys = Object.keys(baseline_bundle.traces).sort(compareUtf16);
  const cells: Array<{
    cellKey: string;
    trace?: BehavioralTraceEntry;
    routePath: string;
    locale: string;
  }> = [];

  if (sortedTraceKeys.length > 0) {
    for (const key of sortedTraceKeys) {
      const trace = baseline_bundle.traces[key]!;
      cells.push({
        cellKey: key,
        trace,
        routePath: normalizePath(trace.request.url),
        locale: trace.request.sanitized_headers['accept-language'] ?? '*',
      });
    }
  } else if (ir_bundle.routes.entries.length > 0) {
    for (const route of ir_bundle.routes.entries) {
      const routePath = normalizePath(route.path_pattern);
      cells.push({
        cellKey: `${route.route_id}:desktop_1440`,
        routePath,
        locale: route.locale ?? '*',
      });
    }
  } else {
    cells.push({
      cellKey: 'root:default:desktop_1440',
      routePath: '/',
      locale: '*',
    });
  }

  let domStructuralScoreMin = 1.0;
  let perceptualDiffRatioMax = 0.0;
  let formSinkParityPassed = true;
  let searchTopkOverlapMin = 1.0;
  let agentSurfaceParityPassed = true;

  for (const cell of cells) {
    if (cell.trace?.probe_error) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'BEHAVIOR',
            severity: 'HIGH',
            route_or_entity_ref: cell.cellKey,
            expected_summary: 'probe_error == null',
            actual_summary: `baseline probe_error=${cell.trace.probe_error}`,
          },
          alg
        )
      );
    }

    const metrics = evaluateTraceCell({
      cellKey: cell.cellKey,
      trace: cell.trace,
      routePath: cell.routePath,
      locale: cell.locale,
      input,
      forwardByIrId,
      sideEffectsById,
      options,
    });

    if (metrics.dom_structural_score < domStructuralScoreMin) {
      domStructuralScoreMin = metrics.dom_structural_score;
    }
    if (metrics.perceptual_diff_ratio > perceptualDiffRatioMax) {
      perceptualDiffRatioMax = metrics.perceptual_diff_ratio;
    }
    if (!metrics.form_sink_parity_passed) {
      formSinkParityPassed = false;
    }
    if (metrics.search_topk_overlap < searchTopkOverlapMin) {
      searchTopkOverlapMin = metrics.search_topk_overlap;
    }
    if (!metrics.agent_surface_parity_passed) {
      agentSurfaceParityPassed = false;
    }

    const cellSeverity = metrics.severity ?? 'HIGH';

    if (metrics.dom_structural_score < policy.min_dom_structural_score) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'BEHAVIOR',
            severity: cellSeverity,
            route_or_entity_ref: cell.cellKey,
            expected_summary:
              metrics.expected_summary ??
              `dom_structural_score >= ${policy.min_dom_structural_score}`,
            actual_summary:
              metrics.actual_summary ??
              `dom_structural_score=${metrics.dom_structural_score}`,
          },
          alg
        )
      );
    }

    if (metrics.perceptual_diff_ratio > policy.max_perceptual_diff_ratio) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'BEHAVIOR',
            severity: cellSeverity,
            route_or_entity_ref: cell.cellKey,
            expected_summary: `perceptual_diff_ratio <= ${policy.max_perceptual_diff_ratio}`,
            actual_summary: `perceptual_diff_ratio=${metrics.perceptual_diff_ratio}`,
          },
          alg
        )
      );
    }

    if (!metrics.form_sink_parity_passed) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'BEHAVIOR',
            severity: cellSeverity,
            route_or_entity_ref: cell.cellKey,
            expected_summary: 'form_sink_parity_passed == true',
            actual_summary: 'form_sink_parity_passed == false',
          },
          alg
        )
      );
    }

    if (metrics.search_topk_overlap < policy.min_search_topk_overlap) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'BEHAVIOR',
            severity: cellSeverity,
            route_or_entity_ref: cell.cellKey,
            expected_summary: `search_topk_overlap >= ${policy.min_search_topk_overlap}`,
            actual_summary: `search_topk_overlap=${metrics.search_topk_overlap}`,
          },
          alg
        )
      );
    }

    if (policy.require_agent_surface_parity && !metrics.agent_surface_parity_passed) {
      discrepancies.push(
        buildParityDiscrepancy(
          {
            plane: 'BEHAVIOR',
            severity: cellSeverity,
            route_or_entity_ref: cell.cellKey,
            expected_summary: 'agent_surface_parity_passed == true',
            actual_summary: 'agent_surface_parity_passed == false',
          },
          alg
        )
      );
    }
  }

  // S04 OC-CTR-PROOF-003 Edge Verification Probes & Receipts
  const verifierPrivKey = resolveParitySigningKey(input.verifier_principal, options);
  const proofVerifierOptions: ProofVerifierOptions = {
    hypergraphStore: options?.hypergraphStore,
    verifierPrivateKey: verifierPrivKey,
    verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
    verifierPrincipal: input.verifier_principal,
    rootKeySet: input.root_key_set,
    revocationFrontier: input.revocation_frontier,
  };
  const proofVerifier = options?.proofVerifier ?? createProofVerifier(proofVerifierOptions);

  const edgeRenderReceiptDigests: ContentDigest[] = [];
  const validUntilTx = Math.max(input.now_tx, input.cap_token.not_after_tx);
  const validUntilUtcMs = input.now_utc_ms + Math.max(0, policy.max_certificate_ttl_ms);

  if (options?.edgeRenderProbes && options.edgeRenderProbes.length > 0 && options.s04CapToken) {
    for (const pair of options.edgeRenderProbes) {
      const edgeRes = proofVerifier.VerifyEdgeRenderProbe(
        {
          envelope: pair.envelope,
          probe: pair.probe,
          proposer_principal_id: input.proposer_principal_id,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          cap_token: options.s04CapToken,
        },
        ctx
      );
      edgeRenderReceiptDigests.push(edgeRes.proof_receipt.receipt_digest);
      if (!edgeRes.passed && edgeRes.counterexample) {
        discrepancies.push(
          buildParityDiscrepancy(
            {
              plane: 'BEHAVIOR',
              severity: 'HIGH',
              route_or_entity_ref: pair.envelope.envelope_id,
              expected_summary: edgeRes.counterexample.expected_constraint,
              actual_summary: edgeRes.counterexample.observed_value,
            },
            alg
          )
        );
      }
    }
  } else {
    // Compute deterministic S04 ParityWitness & EDGE_RENDER ProofReceipt over dual surfaces
    const surfaceADigest = ComputeCanonicalDigest({
      alg,
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        baseline_hash: baseline_bundle.bundle_hash,
        cells: cells.map((c) => c.cellKey),
      }),
    });
    const surfaceBDigest = ComputeCanonicalDigest({
      alg,
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        ir_bundle_hash: irBundleHash,
        r1_branch_commit_hash: input.r1_branch_commit_hash,
        dom_structural_score_min: domStructuralScoreMin,
        perceptual_diff_ratio_max: perceptualDiffRatioMax,
        form_sink_parity_passed: formSinkParityPassed,
        search_topk_overlap_min: searchTopkOverlapMin,
        agent_surface_parity_passed: agentSurfaceParityPassed,
      }),
    });
    const parityPassed = discrepancies.length === 0;
    const witnessBody = {
      witness_id: `pw:${irBundleHash.digest_hex.slice(0, 16)}`,
      surface_a_digest: surfaceADigest,
      surface_b_digest: surfaceBDigest,
      claim_set_digest: irBundleHash,
      policy_invariant_digest: ComputeCanonicalDigest({
        alg,
        domain: 'parity-cert',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(policy),
      }),
      semantic_equivalence_passed: parityPassed,
      drift_paths: discrepancies.map((d) => d.route_or_entity_ref).sort(compareUtf16),
    };
    const witnessDigest = computeParityWitnessDigest(witnessBody, alg);

    const edgeReceipt = buildSignedProofReceipt({
      proof_kind: parityPassed ? 'EDGE_RENDER' : 'COUNTEREXAMPLE_WITNESS',
      artifact_digest: irBundleHash,
      predicate_id: 'OC-PROOF-EDGE-RENDER',
      lattice_scope: input.lattice_scope,
      verifier_principal: input.verifier_principal,
      proposer_principal_id: input.proposer_principal_id,
      issued_at_tx: input.now_tx,
      valid_until_tx: validUntilTx,
      issued_at_utc_ms: input.now_utc_ms,
      valid_until_utc_ms: validUntilUtcMs,
      counterexample_digest: parityPassed ? null : witnessDigest,
      options: proofVerifierOptions,
      alg,
    });
    edgeRenderReceiptDigests.push(edgeReceipt.receipt_digest);
  }

  const sortedDiscrepancies = sortDiscrepancies(discrepancies);

  const proofBody: Omit<BehavioralParityProof, 'proof_digest'> = {
    matrix_cells_evaluated: cells.length,
    dom_structural_score_min: domStructuralScoreMin,
    perceptual_diff_ratio_max: perceptualDiffRatioMax,
    form_sink_parity_passed: formSinkParityPassed,
    search_topk_overlap_min: searchTopkOverlapMin,
    agent_surface_parity_passed: agentSurfaceParityPassed,
    s04_edge_render_receipt_digests: edgeRenderReceiptDigests,
    discrepancies: sortedDiscrepancies,
  };

  return {
    proof: {
      ...proofBody,
      proof_digest: computeBehavioralProofDigest(proofBody, alg),
    },
  };
}
