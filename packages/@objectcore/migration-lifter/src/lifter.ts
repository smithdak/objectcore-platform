import {
  compareSemVer,
  createCanonicalIRService,
  irDigestEquals,
  parseCanonicalJsonV1,
} from '@objectcore/canonical-ir';
import { contentDigestEquals } from '@objectcore/crypto-proofs';
import type {
  ApplyDeltaInput,
  ConflictResolutionReceipt,
  ConflictTicket,
  ContractExecutionContext,
  DeltaLiftResult,
  LiftBundleInput,
  LiftResult,
  LiftTraceForwardEntry,
  LiftTraceMap,
  LiftTraceReverseEntry,
  QuarantinedEffect,
  ResolveConflictTicketInput,
  TraceCompletenessReport,
  VerifyTraceCompletenessInput,
} from '@objectcore/decision-contracts';
import { createFsmEngine } from '@objectcore/fsm-engine';
import {
  ContractError,
  type BranchId,
  type CanonicalMap,
  type HyperNodeInput,
  type LatticeCoord,
} from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import type {
  IRBundle,
  IRCompositionNode,
  IRDomainKind,
  IRSideEffect,
} from '@objectcore/ir-contracts';
import { createLatticeResolver } from '@objectcore/lattice-core';
import { createNeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { ContentDigest } from '@objectcore/tcb-contracts';
import {
  ALL_LATTICE_COORD,
  authorizeLiftCapability,
  createInternalBridgeCapToken,
  verifyAttestationSignature,
} from './auth.js';
import {
  compareUtf16,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  deepClone,
  deepFreeze,
  makeDeterministicId,
  makeS02NodeId,
  toCanonicalValue,
} from './canonical.js';
import {
  createQuarantinedEffectArtifact,
  runStage1Decompose,
} from './stage1-decompose.js';
import { runStage2Dedup } from './stage2-dedup.js';
import {
  commitAndResolveBranchAssertions,
  inferAndRegisterBrlcContext,
  joinCoords,
} from './stage3-lattice.js';
import { runStage4Lower } from './stage4-lower.js';
import {
  buildLiftTraceMap,
  irBundleHashToContentDigest,
  verifyTraceCompletenessLogic,
} from './trace.js';
import {
  throwLiftError,
  type BranchLiftState,
  type MigrationLifter,
  type MigrationLifterEvent,
  type MigrationLifterOptions,
  type PendingNodeAssertion,
} from './types.js';

const TRUNK_BRANCH_ID: BranchId = 'trunk';
const DEFAULT_ACTIVE_IR_VERSION = '1.0.0';

function parseFragmentObject(jsonText: string | null): Record<string, unknown> {
  if (typeof jsonText !== 'string' || jsonText.trim().length === 0) {
    throwLiftError(
      'E_LIFT_INVALID_IR_BUNDLE',
      'Non-Delete IRDeltaEvent requires non-empty updated_fragment_json'
    );
  }
  try {
    const parsed = parseCanonicalJsonV1(jsonText);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      throwLiftError(
        'E_LIFT_INVALID_IR_BUNDLE',
        'IRDeltaEvent.updated_fragment_json must decode to a JSON object'
      );
    }
    return parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_LIFT_INVALID_IR_BUNDLE') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwLiftError(
      'E_LIFT_INVALID_IR_BUNDLE',
      `Invalid IRDeltaEvent.updated_fragment_json: ${msg}`
    );
  }
}

/**
 * Instantiates the S12 OC-LIFTER-ENGINE implementing OC-CTR-LIFT-001
 * (`liftBundle`, `applyDelta`, `resolveConflictTicket`, `verifyTraceCompleteness`).
 */
export function createMigrationLifter(options?: MigrationLifterOptions): MigrationLifter {
  const hypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const latticeResolver = options?.latticeResolver ?? createLatticeResolver();
  const fsmEngine = options?.fsmEngine ?? createFsmEngine();
  const neuroSymbolicEngine =
    options?.neuroSymbolicEngine ?? createNeuroSymbolicEngine();
  const canonicalIRService = options?.canonicalIRService ?? createCanonicalIRService();
  const activeIRVersion = options?.activeIRVersion ?? DEFAULT_ACTIVE_IR_VERSION;

  const defaultS02CapToken =
    options?.s02CapToken ??
    createInternalBridgeCapToken('tok-s12-internal-s02-bridge', [
      'OC-CAP-GRAPH-READ',
      'OC-CAP-GRAPH-WRITE',
      'OC-CAP-GRAPH-BRANCH-FORK',
      'OC-CAP-GRAPH-BRANCH-MERGE',
      'OC-CAP-GRAPH-LATTICE-WRITE',
      'OC-CAP-GRAPH-SCHEMA-WRITE',
    ]);
  const defaultS03CapToken =
    options?.s03CapToken ??
    createInternalBridgeCapToken('tok-s12-internal-s03-bridge', [
      'OC-CAP-FSM-SPEC-REGISTER',
      'OC-CAP-FSM-SPEC-READ',
      'OC-CAP-FSM-INSTANCE-CREATE',
      'OC-CAP-FSM-INSTANCE-READ',
    ]);
  const defaultS05CapToken =
    options?.s05CapToken ??
    createInternalBridgeCapToken('tok-s12-internal-s05-bridge', [
      'OC-CAP-DECIDE-POLICY-WRITE',
      'OC-CAP-DECIDE-GATE',
      'OC-CAP-DECIDE-INFER',
    ]);

  const branchStateByLogicalId = new Map<BranchId, BranchLiftState>();
  const events: MigrationLifterEvent[] = [];
  let liftSeq = 0;

  function emitEvent(event: MigrationLifterEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    if (options?.onEvent) {
      options.onEvent(frozen);
    }
  }

  function assertValidWindowBounds(validWindow: {
    valid_from_ns: number;
    valid_to_ns: number | null;
  }): void {
    if (
      !validWindow ||
      typeof validWindow.valid_from_ns !== 'number' ||
      !Number.isFinite(validWindow.valid_from_ns) ||
      (validWindow.valid_to_ns !== null &&
        (typeof validWindow.valid_to_ns !== 'number' ||
          !Number.isFinite(validWindow.valid_to_ns) ||
          validWindow.valid_from_ns >= validWindow.valid_to_ns))
    ) {
      throwLiftError(
        'E_LIFT_INVALID_IR_BUNDLE',
        'Invalid ValidWindow: valid_from_ns must be strictly less than valid_to_ns'
      );
    }
  }

  function ensureSpeculativeBranch(params: {
    logicalBranchId: BranchId;
    evalTimeNs: number;
    nonce: string;
    mustAlreadyExist: boolean;
  }): BranchLiftState {
    const { logicalBranchId, evalTimeNs, nonce, mustAlreadyExist } = params;

    if (logicalBranchId === TRUNK_BRANCH_ID) {
      throwLiftError(
        'E_LIFT_TRUNK_WRITE_FORBIDDEN',
        'Speculative branch isolation violation: target_branch_id cannot be "trunk"'
      );
    }

    const existingState = branchStateByLogicalId.get(logicalBranchId);
    if (existingState) {
      const s02Branch = hypergraphStore.getBranch(existingState.s02BranchId);
      if (!s02Branch || s02Branch.status !== 'OPEN') {
        throwLiftError(
          'E_LIFT_BRANCH_ISOLATION_VIOLATION',
          `Speculative branch "${logicalBranchId}" is closed or unavailable (${s02Branch?.status ?? 'MISSING'})`
        );
      }
      return existingState;
    }

    const directBranch = hypergraphStore.getBranch(logicalBranchId);
    if (directBranch) {
      if (directBranch.status !== 'OPEN') {
        throwLiftError(
          'E_LIFT_BRANCH_ISOLATION_VIOLATION',
          `Speculative branch "${logicalBranchId}" is not OPEN (status=${directBranch.status})`
        );
      }
      try {
        latticeResolver.registerBranch(
          directBranch.branch_id,
          directBranch.parent_branch_id,
          directBranch.base_tx_seq
        );
      } catch {
        // Already registered in caller-supplied LatticeResolver
      }
      const state: BranchLiftState = {
        logicalBranchId,
        s02BranchId: directBranch.branch_id,
        ticketsById: new Map(),
        ticketValidWindowById: new Map(),
        quarantinedById: new Map(),
        assertionIdByS02NodeId: new Map(),
        deltaSeq: 0,
      };
      branchStateByLogicalId.set(logicalBranchId, state);
      return state;
    }

    if (mustAlreadyExist) {
      throwLiftError(
        'E_LIFT_BRANCH_ISOLATION_VIOLATION',
        `Speculative branch "${logicalBranchId}" has not been initialized on S02`
      );
    }

    const forked = hypergraphStore.ForkBranch({
      parent_branch_id: TRUNK_BRANCH_ID,
      base_tx_time: 'LATEST',
      valid_window_scope: {
        valid_from_ns: Number.MIN_SAFE_INTEGER,
        valid_to_ns: null,
      },
      lattice_scope: ALL_LATTICE_COORD,
      request_nonce: nonce,
      eval_time_ns: evalTimeNs,
      cap_token: defaultS02CapToken,
    });

    latticeResolver.registerBranch(
      forked.branch_id,
      forked.parent_branch_id,
      forked.base_tx_seq
    );

    const state: BranchLiftState = {
      logicalBranchId,
      s02BranchId: forked.branch_id,
      ticketsById: new Map(),
      ticketValidWindowById: new Map(),
      quarantinedById: new Map(),
      assertionIdByS02NodeId: new Map(),
      deltaSeq: 0,
    };
    branchStateByLogicalId.set(logicalBranchId, state);
    return state;
  }

  function liftBundle(
    input: LiftBundleInput,
    ctx?: ContractExecutionContext
  ): LiftResult {
    // Pre-Stage 0.1: Trunk Isolation Guard (INV-LIFT-001)
    if (input.target_branch_id === TRUNK_BRANCH_ID) {
      throwLiftError(
        'E_LIFT_TRUNK_WRITE_FORBIDDEN',
        'liftBundle cannot target "trunk"; speculative branch isolation required (INV-LIFT-001)'
      );
    }
    if (!input.target_branch_id || typeof input.target_branch_id !== 'string') {
      throwLiftError(
        'E_LIFT_BRANCH_ISOLATION_VIOLATION',
        'liftBundle requires a non-empty target_branch_id'
      );
    }
    assertValidWindowBounds(input.valid_window);

    // Pre-Stage 0.2: S01 Capability Verification (OC-CAP-LIFT-EXECUTE)
    const defaultCoord: LatticeCoord = {
      brand: input.brlc_policy.default_brand || '*',
      region: input.brlc_policy.default_region || '*',
      locale: input.brlc_policy.default_locale || '*',
      channel: input.brlc_policy.default_channel || '*',
    };
    const authorPrincipal = authorizeLiftCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-LIFT-EXECUTE',
      requiredCoord: defaultCoord,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    // Pre-Stage 0.3: S10 Bundle Digest & Structural Invariant Validation + Upgrade
    if (!input.ir_bundle || typeof input.ir_bundle !== 'object' || !input.ir_bundle.bundle_hash) {
      throwLiftError('E_LIFT_INVALID_IR_BUNDLE', 'Missing or malformed IRBundle');
    }

    let computedHash;
    try {
      computedHash = canonicalIRService.ComputeIRBundleHash({
        alg: input.ir_bundle.bundle_hash.alg,
        bundle: input.ir_bundle,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwLiftError('E_LIFT_INVALID_IR_BUNDLE', `IRBundle canonical encoding failed: ${msg}`);
    }

    if (!irDigestEquals(computedHash, input.ir_bundle.bundle_hash)) {
      throwLiftError(
        'E_LIFT_INVALID_IR_BUNDLE',
        'IRBundle.bundle_hash does not match recomputed S10 canonical digest'
      );
    }

    const validationReport = canonicalIRService.ValidateIRBundle({
      bundle: input.ir_bundle,
      strict_dangling_blocking: false,
    });
    if (!validationReport.valid) {
      const policyViolation = validationReport.violations.find(
        (v) => v.error_code === 'E_IR_POLICY_NOT_TOTAL'
      );
      if (policyViolation) {
        throwLiftError('E_LIFT_POLICY_TOTALITY_VIOLATION', policyViolation.message);
      }
      const summary = validationReport.violations
        .map((v) => `${v.error_code}: ${v.message}`)
        .join('; ');
      throwLiftError(
        'E_LIFT_INVALID_IR_BUNDLE',
        `IRBundle failed S10 validation: ${summary}`
      );
    }

    const originalBundleHash = irBundleHashToContentDigest(input.ir_bundle);
    let workingBundle: IRBundle = input.ir_bundle;
    if (compareSemVer(workingBundle.ir_version, activeIRVersion) < 0) {
      const upgraded = canonicalIRService.UpgradeIRBundle({
        bundle_bytes: JSON.stringify(workingBundle),
        from_version: workingBundle.ir_version,
        to_version: activeIRVersion,
      });
      workingBundle = upgraded.transformed_bundle;
    }

    // Allocate or verify isolated S02 speculative branch
    liftSeq += 1;
    const branchState = ensureSpeculativeBranch({
      logicalBranchId: input.target_branch_id,
      evalTimeNs: input.eval_time_ns,
      nonce: `lift-fork-${liftSeq}-${input.ir_bundle.bundle_hash.digest_hex.slice(0, 12)}`,
      mustAlreadyExist: false,
    });

    // Stage 3a: Infer 4D BRLC posets & coordinates and register on LatticeResolver (cycle check)
    const brlcCtx = inferAndRegisterBrlcContext({
      bundle: workingBundle,
      brlcPolicy: input.brlc_policy,
      latticeResolver,
      s02CapToken: defaultS02CapToken,
      evalTimeNs: input.eval_time_ns,
    });

    // Stage 1: Presentation-to-Intent Decomposition & Quarantine
    const stage1 = runStage1Decompose({
      bundle: workingBundle,
      liftPolicy: input.lift_policy,
      brlcCtx,
    });

    // Stage 2: Schema Consolidation & 3-Tier Content/Media Deduplication
    const stage2 = runStage2Dedup({
      bundle: workingBundle,
      liftPolicy: input.lift_policy,
      brlcCtx,
      latticeResolver,
    });

    const quarantinedIrIds = new Set(stage1.quarantinedEffects.map((q) => q.ir_node_id));

    // Stage 4: Personalization (S05), Workflows (S03), Routes & Identity lowering
    const stage4 = runStage4Lower({
      bundle: workingBundle,
      liftPolicy: input.lift_policy,
      brlcCtx,
      validWindow: input.valid_window,
      canonicalS02ByIrNodeId: stage2.canonicalS02ByIrNodeId,
      quarantinedIrIds,
      fsmEngine,
      neuroSymbolicEngine,
      s03CapToken: defaultS03CapToken,
      s05CapToken: defaultS05CapToken,
      authorPrincipal,
      evalTimeNs: input.eval_time_ns,
    });

    const allPendingNodes = [
      ...stage1.pendingNodes,
      ...stage2.pendingNodes,
      ...stage4.pendingNodes,
    ];
    const allPendingEdges = [
      ...stage1.pendingEdges,
      ...stage2.pendingEdges,
      ...stage4.pendingEdges,
    ];
    const allQuarantinedEffects = [
      ...stage1.quarantinedEffects,
      ...stage4.workflowQuarantinedEffects,
    ].sort((a, b) => compareUtf16(a.quarantine_id, b.quarantine_id));

    // Stage 3b: Commit assertions onto s02BranchId and run ResolveEffectiveGraph (STRICT_FAIL_AMBIGUOUS)
    const commitResult = commitAndResolveBranchAssertions({
      logicalBranchId: input.target_branch_id,
      s02BranchId: branchState.s02BranchId,
      pendingNodes: allPendingNodes,
      pendingEdges: allPendingEdges,
      validWindow: input.valid_window,
      liftPolicy: input.lift_policy,
      brlcPolicy: input.brlc_policy,
      hypergraphStore,
      latticeResolver,
      s02CapToken: defaultS02CapToken,
      evalTimeNs: input.eval_time_ns,
      noncePrefix: `lift-${liftSeq}`,
    });

    for (const [k, v] of commitResult.assertionIdByS02NodeId.entries()) {
      branchState.assertionIdByS02NodeId.set(k, v);
    }
    for (const q of allQuarantinedEffects) {
      branchState.quarantinedById.set(q.quarantine_id, q);
      emitEvent({
        event_id: 'OC-EVT-LIFT-EFFECT-QUARANTINED',
        emission_guarantee: 'exactly-once-ledger',
        payload: q,
      });
    }
    for (const ticket of commitResult.conflictTickets) {
      branchState.ticketsById.set(ticket.ticket_id, ticket);
      branchState.ticketValidWindowById.set(ticket.ticket_id, { ...input.valid_window });
      emitEvent({
        event_id: 'OC-EVT-LIFT-CONFLICT-ESCALATED',
        emission_guarantee: 'exactly-once-ledger',
        payload: ticket,
      });
    }

    // Merge reverse link metadata across stages 1, 2, 4
    const mergedExtraLinks = new Map<
      string,
      {
        irNodeIds: string[];
        relatedEdgeIds: string[];
        loweredMachineIds: string[];
        loweredPolicyIds: string[];
      }
    >();
    const mergeExtra = (
      source: ReadonlyMap<
        string,
        {
          irNodeIds: string[];
          relatedEdgeIds: string[];
          loweredMachineIds?: string[];
          loweredPolicyIds?: string[];
        }
      >
    ) => {
      for (const [s02Id, val] of source.entries()) {
        let target = mergedExtraLinks.get(s02Id);
        if (!target) {
          target = {
            irNodeIds: [],
            relatedEdgeIds: [],
            loweredMachineIds: [],
            loweredPolicyIds: [],
          };
          mergedExtraLinks.set(s02Id, target);
        }
        for (const id of val.irNodeIds) {
          if (!target.irNodeIds.includes(id)) target.irNodeIds.push(id);
        }
        for (const e of val.relatedEdgeIds) {
          if (!target.relatedEdgeIds.includes(e)) target.relatedEdgeIds.push(e);
        }
        for (const m of val.loweredMachineIds ?? []) {
          if (!target.loweredMachineIds.includes(m)) target.loweredMachineIds.push(m);
        }
        for (const p of val.loweredPolicyIds ?? []) {
          if (!target.loweredPolicyIds.includes(p)) target.loweredPolicyIds.push(p);
        }
      }
    };
    mergeExtra(stage1.extraReverseLinks);
    mergeExtra(stage2.extraReverseLinks);
    mergeExtra(stage4.extraReverseLinks);

    const traceMap = buildLiftTraceMap({
      bundle: workingBundle,
      originalBundleHash,
      logicalBranchId: input.target_branch_id,
      branchCommitHash: commitResult.branchCommitHash,
      pendingNodes: allPendingNodes,
      pendingEdges: allPendingEdges,
      assertionIdByS02NodeId: commitResult.assertionIdByS02NodeId,
      dedupLedger: stage2.dedupLedger,
      quarantinedEffects: allQuarantinedEffects,
      mergedSecondaryIrIds: stage2.mergedSecondaryIrIds,
      clusterIdByIrNodeId: stage2.clusterIdByIrNodeId,
      canonicalS02ByIrNodeId: stage2.canonicalS02ByIrNodeId,
      droppedItems: [
        ...stage1.droppedItems,
        ...stage2.droppedItems,
        ...stage4.droppedItems,
      ],
      extraReverseLinks: mergedExtraLinks,
    });

    const resultBody = {
      branch_id: input.target_branch_id,
      branch_commit_hash: commitResult.branchCommitHash,
      trace_map: traceMap,
      dedup_ledger: stage2.dedupLedger,
      schema_merge_report: stage2.schemaMergeReport,
      quarantined_effects: allQuarantinedEffects,
      conflict_tickets: commitResult.conflictTickets,
      lowered_policies: stage4.loweredPolicies,
      lowered_machine_receipts: stage4.loweredMachineReceipts,
    };

    const result: LiftResult = {
      ...resultBody,
      lift_digest: computeLiftDigest(resultBody, 'proof-node'),
    };

    emitEvent({
      event_id: 'OC-EVT-LIFT-BUNDLE-COMPLETED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return result;
  }

  function applyDelta(
    input: ApplyDeltaInput,
    ctx?: ContractExecutionContext
  ): DeltaLiftResult {
    if (input.target_branch_id === TRUNK_BRANCH_ID) {
      throwLiftError(
        'E_LIFT_TRUNK_WRITE_FORBIDDEN',
        'applyDelta cannot target "trunk"; speculative branch isolation required (INV-LIFT-001)'
      );
    }
    if (!input.prior_trace_map || input.prior_trace_map.branch_id !== input.target_branch_id) {
      throwLiftError(
        'E_LIFT_BRANCH_ISOLATION_VIOLATION',
        `prior_trace_map.branch_id ("${String(input.prior_trace_map?.branch_id)}") does not match target_branch_id ("${input.target_branch_id}")`
      );
    }
    assertValidWindowBounds(input.valid_window);

    const defaultCoord: LatticeCoord = {
      brand: input.brlc_policy.default_brand || '*',
      region: input.brlc_policy.default_region || '*',
      locale: input.brlc_policy.default_locale || '*',
      channel: input.brlc_policy.default_channel || '*',
    };

    authorizeLiftCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-LIFT-EXECUTE',
      requiredCoord: defaultCoord,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    const branchState = ensureSpeculativeBranch({
      logicalBranchId: input.target_branch_id,
      evalTimeNs: input.eval_time_ns,
      nonce: `delta-check-${input.delta_event.event_id}`,
      mustAlreadyExist: true,
    });

    const ev = input.delta_event;
    if (
      !ev ||
      typeof ev.event_id !== 'string' ||
      ev.event_id.length === 0 ||
      typeof ev.target_node_id !== 'string' ||
      ev.target_node_id.length === 0 ||
      !Number.isInteger(ev.sequence_num) ||
      ev.sequence_num < 0
    ) {
      throwLiftError('E_LIFT_INVALID_IR_BUNDLE', 'Malformed IRDeltaEvent');
    }

    branchState.deltaSeq += 1;
    const provDigest = computeSourceProvenanceDigest(ev.provenance, {
      ir_node_id: ev.target_node_id,
      bundle_hash: ev.checkpoint_digest,
    });

    const priorForwardMatches = input.prior_trace_map.forward_index.filter(
      (f) => f.ir_node_id === ev.target_node_id
    );
    const updatedForwardEntries: LiftTraceForwardEntry[] = [];
    const updatedReverseEntries: LiftTraceReverseEntry[] = [];
    const newQuarantinedEffects: QuarantinedEffect[] = [];
    const newConflictTickets: ConflictTicket[] = [];

    if (ev.event_kind === 'Delete') {
      // Append-only supersession without physical erasure
      for (const prior of priorForwardMatches) {
        const assertionToClose =
          prior.target_assertion_id ??
          (prior.target_s02_node_id
            ? branchState.assertionIdByS02NodeId.get(prior.target_s02_node_id) ?? null
            : null);

        if (assertionToClose) {
          hypergraphStore.SupersedeAssertion({
            branch_id: branchState.s02BranchId,
            target_assertion_id: assertionToClose,
            replacement_node: null,
            replacement_edge: null,
            reason_code: 'DELTA_DELETE',
            request_nonce: `delta-del-${ev.event_id}-${branchState.deltaSeq}-${assertionToClose.digest_hex.slice(0, 8)}`,
            eval_time_ns: input.eval_time_ns,
            cap_token: defaultS02CapToken,
          });
        }

        updatedForwardEntries.push({
          ir_node_id: ev.target_node_id,
          ir_domain: ev.domain,
          disposition: 'SUPERSEDED',
          target_s02_node_id: prior.target_s02_node_id,
          target_assertion_id: null,
          target_coord: prior.target_coord,
          dedup_cluster_id: prior.dedup_cluster_id,
          quarantine_id: prior.quarantine_id,
          source_provenance_digest: provDigest,
        });

        if (prior.target_s02_node_id) {
          const prevRev = input.prior_trace_map.reverse_index.find(
            (r) => r.s02_node_id === prior.target_s02_node_id
          );
          updatedReverseEntries.push({
            s02_node_id: prior.target_s02_node_id,
            ir_node_ids: prevRev ? [...prevRev.ir_node_ids] : [ev.target_node_id],
            dedup_cluster_id: prior.dedup_cluster_id,
            related_edge_ids: prevRev ? [...prevRev.related_edge_ids] : [],
            lowered_machine_ids: prevRev ? [...prevRev.lowered_machine_ids] : [],
            lowered_policy_ids: prevRev ? [...prevRev.lowered_policy_ids] : [],
          });
        }
      }

      if (priorForwardMatches.length === 0) {
        updatedForwardEntries.push({
          ir_node_id: ev.target_node_id,
          ir_domain: ev.domain,
          disposition: 'SUPERSEDED',
          target_s02_node_id: null,
          target_assertion_id: null,
          target_coord: null,
          dedup_cluster_id: null,
          quarantine_id: null,
          source_provenance_digest: provDigest,
        });
      }
    } else {
      // Upsert / RouteChange / WorkflowTransition / AssetMutation
      const fragmentObj = parseFragmentObject(ev.updated_fragment_json);
      const explicitCoordRaw = fragmentObj.brlc_coord as Record<string, unknown> | undefined;
      const unknownFieldsCoordRaw =
        fragmentObj.unknown_fields &&
        typeof fragmentObj.unknown_fields === 'object' &&
        !Array.isArray(fragmentObj.unknown_fields)
          ? ((fragmentObj.unknown_fields as Record<string, unknown>).brlc_coord as
              | Record<string, unknown>
              | undefined)
          : undefined;
      const coordCandidate = explicitCoordRaw ?? unknownFieldsCoordRaw;

      const targetCoord: LatticeCoord =
        coordCandidate &&
        typeof coordCandidate.brand === 'string' &&
        typeof coordCandidate.region === 'string' &&
        typeof coordCandidate.locale === 'string' &&
        typeof coordCandidate.channel === 'string'
          ? {
              brand: coordCandidate.brand,
              region: coordCandidate.region,
              locale: coordCandidate.locale,
              channel: coordCandidate.channel,
            }
          : typeof fragmentObj.locale === 'string' && fragmentObj.locale.length > 0
            ? { ...defaultCoord, locale: fragmentObj.locale }
            : typeof fragmentObj.scope_locale === 'string' && fragmentObj.scope_locale.length > 0
              ? { ...defaultCoord, locale: fragmentObj.scope_locale }
              : defaultCoord;

      const priorMatch = priorForwardMatches[0];
      let targetS02NodeId =
        priorMatch?.target_s02_node_id ??
        (typeof fragmentObj.s02_target_node_id === 'string'
          ? fragmentObj.s02_target_node_id
          : makeS02NodeId(ev.domain, ev.target_node_id));

      let disposition: LiftTraceForwardEntry['disposition'] = 'LIFTED';
      let quarantineId: string | null = null;
      let pendingNode: HyperNodeInput;

      // Check quarantine requirements for opaque/hybrid composition or side-effect deltas
      const compPurity =
        ev.domain === 'compositions' && typeof fragmentObj.purity === 'string'
          ? (fragmentObj as unknown as IRCompositionNode).purity
          : null;
      const seObj =
        ev.domain === 'side_effects' ? (fragmentObj as unknown as IRSideEffect) : null;

      if (compPurity === 'opaque_imperative') {
        const comp = fragmentObj as unknown as IRCompositionNode;
        const { quarantined, artifactNode } = createQuarantinedEffectArtifact({
          irNodeId: ev.target_node_id,
          reason: 'OPAQUE_IMPERATIVE_NODE',
          fragment: comp.residual_template_ast_or_markup ?? null,
          sourceProvenance: ev.provenance,
          bundleHash: ev.checkpoint_digest,
          coord: targetCoord,
        });
        newQuarantinedEffects.push(quarantined);
        branchState.quarantinedById.set(quarantined.quarantine_id, quarantined);
        quarantineId = quarantined.quarantine_id;
        targetS02NodeId = quarantined.s02_artifact_node_id;
        disposition = 'QUARANTINED';
        pendingNode = artifactNode.node;
      } else if (seObj && seObj.quarantined_opaque) {
        const { quarantined, artifactNode } = createQuarantinedEffectArtifact({
          irNodeId: ev.target_node_id,
          reason: 'UNSUPPORTED_SIDE_EFFECT',
          fragment: seObj.quarantined_opaque,
          sourceProvenance: ev.provenance,
          bundleHash: ev.checkpoint_digest,
          coord: targetCoord,
        });
        newQuarantinedEffects.push(quarantined);
        branchState.quarantinedById.set(quarantined.quarantine_id, quarantined);
        quarantineId = quarantined.quarantine_id;
        targetS02NodeId = quarantined.s02_artifact_node_id;
        disposition = 'QUARANTINED';
        pendingNode = artifactNode.node;
      } else {
        if (compPurity === 'hybrid') {
          const comp = fragmentObj as unknown as IRCompositionNode;
          const { quarantined } = createQuarantinedEffectArtifact({
            irNodeId: ev.target_node_id,
            reason: 'HYBRID_IMPERATIVE_RESIDUAL',
            fragment: comp.residual_template_ast_or_markup ?? null,
            sourceProvenance: ev.provenance,
            bundleHash: ev.checkpoint_digest,
            coord: targetCoord,
          });
          newQuarantinedEffects.push(quarantined);
          branchState.quarantinedById.set(quarantined.quarantine_id, quarantined);
          quarantineId = quarantined.quarantine_id;
        }
        pendingNode = {
          node_id: targetS02NodeId,
          node_kind:
            ev.domain === 'routes'
              ? 'RouteEntry'
              : ev.domain === 'assets'
                ? 'MediaAsset'
                : ev.domain === 'compositions'
                  ? 'ExperienceFragment'
                  : ev.domain === 'workflows'
                    ? 'WorkflowMachine'
                    : ev.domain === 'experience_policies'
                      ? 'LoweredPolicy'
                      : ev.domain === 'identity_policies'
                        ? 'IdentityPolicy'
                        : ev.domain === 'side_effects'
                          ? 'SideEffectContract'
                          : 'ContentEntity',
          payload: toCanonicalValue({
            ir_node_id: ev.target_node_id,
            delta_event_id: ev.event_id,
            event_kind: ev.event_kind,
            sequence_num: ev.sequence_num,
            fragment: fragmentObj,
          }) as CanonicalMap,
        };
      }

      const pendingAssertion: PendingNodeAssertion = {
        node: pendingNode,
        coord: targetCoord,
        irNodeIds: [ev.target_node_id],
        irDomain: ev.domain,
        quarantineId,
      };

      const existingAssertion =
        priorMatch?.target_assertion_id ??
        branchState.assertionIdByS02NodeId.get(targetS02NodeId) ??
        null;

      const sameCoordAsPrior =
        priorMatch?.target_coord !== null &&
        priorMatch?.target_coord !== undefined &&
        priorMatch.target_coord.brand === targetCoord.brand &&
        priorMatch.target_coord.region === targetCoord.region &&
        priorMatch.target_coord.locale === targetCoord.locale &&
        priorMatch.target_coord.channel === targetCoord.channel;

      if (
        existingAssertion &&
        sameCoordAsPrior &&
        input.lift_policy.overlap_policy === 'REPLACE_SLICE'
      ) {
        const receipt = hypergraphStore.SupersedeAssertion({
          branch_id: branchState.s02BranchId,
          target_assertion_id: existingAssertion,
          replacement_node: pendingNode,
          replacement_edge: null,
          reason_code: `DELTA_${ev.event_kind.toUpperCase()}`,
          request_nonce: `delta-sup-${ev.event_id}-${branchState.deltaSeq}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: defaultS02CapToken,
        });
        const newAssertionId = receipt.assertion_ids[0] ?? null;
        if (newAssertionId) {
          branchState.assertionIdByS02NodeId.set(targetS02NodeId, newAssertionId);
        }
        const qr = hypergraphStore.QueryAt({
          branch_id: branchState.s02BranchId,
          tx_time: receipt.tx_seq,
          valid_time_ns: input.valid_window.valid_from_ns,
          lattice_coord: targetCoord,
          pattern: { include_inherited_lattice: false },
          eval_time_ns: input.eval_time_ns,
          cap_token: defaultS02CapToken,
        });
        for (const hn of qr.nodes) {
          if (hn.node_id === targetS02NodeId) {
            latticeResolver.ingestNode(branchState.s02BranchId, hn);
          }
        }
        updatedForwardEntries.push({
          ir_node_id: ev.target_node_id,
          ir_domain: ev.domain,
          disposition,
          target_s02_node_id: targetS02NodeId,
          target_assertion_id: newAssertionId,
          target_coord: targetCoord,
          dedup_cluster_id: priorMatch?.dedup_cluster_id ?? null,
          quarantine_id: quarantineId,
          source_provenance_digest: provDigest,
        });
      } else {
        const commitRes = commitAndResolveBranchAssertions({
          logicalBranchId: input.target_branch_id,
          s02BranchId: branchState.s02BranchId,
          pendingNodes: [pendingAssertion],
          pendingEdges: [],
          validWindow: input.valid_window,
          liftPolicy: input.lift_policy,
          brlcPolicy: input.brlc_policy,
          hypergraphStore,
          latticeResolver,
          s02CapToken: defaultS02CapToken,
          evalTimeNs: input.eval_time_ns,
          noncePrefix: `delta-${ev.event_id}-${branchState.deltaSeq}`,
        });

        for (const t of commitRes.conflictTickets) {
          branchState.ticketsById.set(t.ticket_id, t);
          branchState.ticketValidWindowById.set(t.ticket_id, { ...input.valid_window });
          newConflictTickets.push(t);
          emitEvent({
            event_id: 'OC-EVT-LIFT-CONFLICT-ESCALATED',
            emission_guarantee: 'exactly-once-ledger',
            payload: t,
          });
        }

        // Also check diamond against join of prior coord & new coord if different
        if (priorMatch?.target_coord && !sameCoordAsPrior) {
          const probeCoord = joinCoords([priorMatch.target_coord, targetCoord]);
          try {
            latticeResolver.ResolveEffectiveGraph({
              branch_id: branchState.s02BranchId,
              tx_time: 'LATEST',
              valid_time_ns: input.valid_window.valid_from_ns,
              target_coord: probeCoord,
              entity_ids: [targetS02NodeId],
              merge_strategy: 'FIELD_LEVEL_OVERLAY',
              resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
              axis_priority: input.brlc_policy.axis_priority,
              eval_time_ns: input.eval_time_ns,
              cap_token: defaultS02CapToken,
            });
          } catch (err) {
            if (err instanceof ContractError && err.code === 'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND') {
              const detail = (
                err as ContractError & {
                  detail?: { competing_assertions?: ContentDigest[]; target_coord?: LatticeCoord };
                }
              ).detail;
              const competing = detail?.competing_assertions ?? [];
              const conflictCoord = detail?.target_coord ?? probeCoord;
              const conflictHash = computeLiftDigest(
                {
                  kind: 'CONFLICT_AMBIGUOUS_DIAMOND',
                  entity_id: targetS02NodeId,
                  target_coord: conflictCoord,
                  competing_assertions: competing,
                },
                'proof-node'
              );
              const tkt: ConflictTicket = {
                ticket_id: makeDeterministicId('tkt-', conflictHash),
                conflict_hash: conflictHash,
                conflict_kind: 'CONFLICT_AMBIGUOUS_DIAMOND',
                affected_ir_nodes: [ev.target_node_id],
                lattice_coord: conflictCoord,
                competing_assertions: competing,
                status: 'OPEN',
                resolution_attestation_digest: null,
              };
              if (!branchState.ticketsById.has(tkt.ticket_id)) {
                branchState.ticketsById.set(tkt.ticket_id, tkt);
                branchState.ticketValidWindowById.set(tkt.ticket_id, { ...input.valid_window });
                newConflictTickets.push(tkt);
                emitEvent({
                  event_id: 'OC-EVT-LIFT-CONFLICT-ESCALATED',
                  emission_guarantee: 'exactly-once-ledger',
                  payload: tkt,
                });
              }
            } else {
              throw err;
            }
          }
        }

        const newAssertionId =
          commitRes.assertionIdByS02NodeId.get(targetS02NodeId) ?? null;
        if (newAssertionId) {
          branchState.assertionIdByS02NodeId.set(targetS02NodeId, newAssertionId);
        }
        updatedForwardEntries.push({
          ir_node_id: ev.target_node_id,
          ir_domain: ev.domain,
          disposition,
          target_s02_node_id: targetS02NodeId,
          target_assertion_id: newAssertionId,
          target_coord: targetCoord,
          dedup_cluster_id: priorMatch?.dedup_cluster_id ?? null,
          quarantine_id: quarantineId,
          source_provenance_digest: provDigest,
        });
      }

      const prevRev = input.prior_trace_map.reverse_index.find(
        (r) => r.s02_node_id === targetS02NodeId
      );
      const irIds = new Set<string>(prevRev ? prevRev.ir_node_ids : []);
      irIds.add(ev.target_node_id);
      updatedReverseEntries.push({
        s02_node_id: targetS02NodeId,
        ir_node_ids: [...irIds].sort(compareUtf16),
        dedup_cluster_id: prevRev?.dedup_cluster_id ?? null,
        related_edge_ids: prevRev ? [...prevRev.related_edge_ids] : [],
        lowered_machine_ids: prevRev ? [...prevRev.lowered_machine_ids] : [],
        lowered_policy_ids: prevRev ? [...prevRev.lowered_policy_ids] : [],
      });

      for (const q of newQuarantinedEffects) {
        emitEvent({
          event_id: 'OC-EVT-LIFT-EFFECT-QUARANTINED',
          emission_guarantee: 'exactly-once-ledger',
          payload: q,
        });
      }
    }

    const s02Branch = hypergraphStore.getBranch(branchState.s02BranchId);
    if (!s02Branch) {
      throwLiftError(
        'E_LIFT_BRANCH_ISOLATION_VIOLATION',
        `Speculative branch "${input.target_branch_id}" missing after delta`
      );
    }

    const deltaBody = {
      branch_id: input.target_branch_id,
      branch_commit_hash: s02Branch.head_merkle_root,
      updated_forward_entries: updatedForwardEntries,
      updated_reverse_entries: updatedReverseEntries,
      new_quarantined_effects: newQuarantinedEffects,
      new_conflict_tickets: newConflictTickets,
    };

    const result: DeltaLiftResult = {
      ...deltaBody,
      delta_digest: computeLiftDigest(deltaBody, 'proof-node'),
    };

    emitEvent({
      event_id: 'OC-EVT-LIFT-DELTA-APPLIED',
      emission_guarantee: 'at-least-once',
      payload: result,
    });

    return result;
  }

  function resolveConflictTicket(
    input: ResolveConflictTicketInput,
    ctx?: ContractExecutionContext
  ): ConflictResolutionReceipt {
    if (input.branch_id === TRUNK_BRANCH_ID) {
      throwLiftError(
        'E_LIFT_TRUNK_WRITE_FORBIDDEN',
        'Conflict resolution attempted directly on "trunk" is forbidden'
      );
    }

    const branchState = branchStateByLogicalId.get(input.branch_id);

    // Authorize OC-CAP-LIFT-CONFLICT-RESOLVE first
    const ticketForScope = branchState?.ticketsById.get(input.ticket_id);
    authorizeLiftCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-LIFT-CONFLICT-RESOLVE',
      requiredCoord: ticketForScope?.lattice_coord ?? ALL_LATTICE_COORD,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    if (!branchState) {
      throwLiftError(
        'E_LIFT_CONFLICT_TICKET_NOT_FOUND',
        `No lifted state or tickets found for branch "${input.branch_id}"`
      );
    }

    const ticket = branchState.ticketsById.get(input.ticket_id);
    if (
      !ticket ||
      ticket.status !== 'OPEN' ||
      !contentDigestEquals(ticket.conflict_hash, input.resolution_attestation.conflict_hash)
    ) {
      throwLiftError(
        'E_LIFT_CONFLICT_TICKET_NOT_FOUND',
        `Open ConflictTicket "${input.ticket_id}" with matching conflict_hash not found on branch "${input.branch_id}"`
      );
    }

    // Verify S01 signature on ResolutionAttestation
    verifyAttestationSignature({
      digest: input.resolution_attestation.conflict_hash,
      signature: input.resolution_attestation.signature,
      signer: input.resolution_attestation.signer,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowUtcMs: input.now_utc_ms,
      ctx,
    });

    const s02Branch = hypergraphStore.getBranch(branchState.s02BranchId);
    if (!s02Branch || s02Branch.status !== 'OPEN') {
      throwLiftError(
        'E_LIFT_BRANCH_ISOLATION_VIOLATION',
        `Branch "${input.branch_id}" is not OPEN for conflict resolution`
      );
    }

    const ticketWindow = branchState.ticketValidWindowById.get(ticket.ticket_id) ?? {
      valid_from_ns: 0,
      valid_to_ns: null,
    };

    const strategy = input.resolution_attestation.resolution_strategy;
    if (strategy === 'EXPLICIT_OVERRIDE' && ticket.competing_assertions.length >= 2) {
      const winner = ticket.competing_assertions[0]!;
      for (let i = 1; i < ticket.competing_assertions.length; i++) {
        const loser = ticket.competing_assertions[i]!;
        latticeResolver.AddOverrideEdge({
          branch_id: branchState.s02BranchId,
          winner_assertion_id: winner,
          loser_assertion_id: loser,
          scope_coord: ticket.lattice_coord,
          valid_window: ticketWindow,
          cap_token: defaultS02CapToken,
        });
      }
    } else if (strategy === 'RETRACT_COMPETITOR' && ticket.competing_assertions.length >= 1) {
      const loser =
        ticket.competing_assertions[1] ?? ticket.competing_assertions[0]!;
      try {
        hypergraphStore.SupersedeAssertion({
          branch_id: branchState.s02BranchId,
          target_assertion_id: loser,
          replacement_node: null,
          replacement_edge: null,
          reason_code: 'CONFLICT_RETRACT_COMPETITOR',
          request_nonce: `resolve-retract-${ticket.ticket_id}-${input.now_tx}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: defaultS02CapToken,
        });
      } catch {
        // If loser was a non-committed synthetic competing digest, record resolution node below
      }
    }

    // Record immutable resolution attestation artifact on S02 speculative branch
    branchState.deltaSeq += 1;
    hypergraphStore.AppendAssertion({
      branch_id: branchState.s02BranchId,
      nodes: [
        {
          node_id: makeS02NodeId('conflict-resolution', ticket.ticket_id),
          node_kind: 'ConflictResolutionAttestation',
          payload: toCanonicalValue({
            ticket_id: ticket.ticket_id,
            conflict_hash: ticket.conflict_hash,
            resolution_strategy: strategy,
            signer: input.resolution_attestation.signer,
          }) as CanonicalMap,
        },
      ],
      edges: [],
      valid_window: ticketWindow,
      lattice_coord: ticket.lattice_coord,
      overlap_policy: 'REPLACE_SLICE',
      request_nonce: `resolve-${ticket.ticket_id}-${branchState.deltaSeq}`,
      eval_time_ns: input.eval_time_ns,
      cap_token: defaultS02CapToken,
    });

    const updatedTicket: ConflictTicket = {
      ...ticket,
      status: 'RESOLVED',
      resolution_attestation_digest: computeLiftDigest(
        input.resolution_attestation,
        'proof-node'
      ),
    };
    branchState.ticketsById.set(ticket.ticket_id, updatedTicket);

    const refreshedBranch = hypergraphStore.getBranch(branchState.s02BranchId)!;

    return {
      ticket_id: updatedTicket.ticket_id,
      conflict_hash: updatedTicket.conflict_hash,
      branch_id: input.branch_id,
      new_branch_commit_hash: refreshedBranch.head_merkle_root,
      status: 'RESOLVED',
    };
  }

  function verifyTraceCompleteness(
    input: VerifyTraceCompletenessInput,
    _ctx?: ContractExecutionContext
  ): TraceCompletenessReport {
    return verifyTraceCompletenessLogic(input);
  }

  return {
    liftBundle,
    applyDelta,
    resolveConflictTicket,
    verifyTraceCompleteness,
    getEvents: () => [...events],
    getConflictTickets: (branchId: BranchId) => {
      const st = branchStateByLogicalId.get(branchId);
      return st ? [...st.ticketsById.values()].map((t) => deepClone(t)) : [];
    },
    resolveS02BranchId: (branchId: BranchId) =>
      branchStateByLogicalId.get(branchId)?.s02BranchId,
    getHypergraphStore: () => hypergraphStore,
    getLatticeResolver: () => latticeResolver,
    getFsmEngine: () => fsmEngine,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
  };
}
