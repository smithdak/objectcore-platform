import { createOcapProtocolServer } from '@objectcore/agent-ocap';
import {
  ImprovementTargetDomain_VARIANTS,
  type ApprovalRequest,
  type BoundedPromotionResult,
  type BudgetEvaluationResult,
  type ExecutePromotionInput,
  type ImprovementBranchProposal,
  type ObserveTelemetryInput,
  type OutcomeTelemetryEvent,
  type ProposeImprovementInput,
  type ProveAndReplayInput,
  type SelfImprovementProofBundle,
  type TelemetryObservationBatch,
} from '@objectcore/company-contracts';
import {
  computeOutcomeTelemetryEventDigest,
  createCompanyGovernanceService,
} from '@objectcore/company-primitives';
import {
  assertValidContentDigest,
  ComputeCanonicalDigest,
  contentDigestEquals,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type {
  AutonomyGovernanceDecision,
  ProofBundle,
  RankedDecisionDirective,
  SymbolicGateResult,
} from '@objectcore/decision-contracts';
import { createFsmEngine } from '@objectcore/fsm-engine';
import type {
  ConflictItem,
  ContractExecutionContext,
  MergeResult,
  SemanticDelta,
  SpeculativeBranch,
  TransitionSimulationResult,
} from '@objectcore/graph-contracts';
import { ConflictMergeError, createHypergraphStore } from '@objectcore/hypergraph-core';
import { createMemoryLedger } from '@objectcore/memory-ledger';
import { createNeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import { createProofVerifier } from '@objectcore/proof-verifier';
import type {
  ActVerbResponse,
  RetrievedMemoryEntry,
  SimulateBranchActionRequest,
} from '@objectcore/protocol-contracts';
import type {
  AdmissionDecision,
  AdmissionRejection,
  CapabilityToken,
  ContentDigest,
} from '@objectcore/tcb-contracts';
import { AdmitSelfImprovement } from '@objectcore/tcb-kernel';
import {
  authorizeImprovementCapability,
  expandLatticeCoordToScope,
  GLOBAL_LATTICE_SCOPE,
  resolveEvalTimestamps,
  resolveImprovementTrustAnchors,
} from './auth.js';
import {
  computeBranchProposalDigest,
  computeObservationBatchDigest,
  deepClone,
  toCanonicalAst,
} from './canonical.js';
import {
  classifyProposalBoundaryViolation,
  detectBudgetSelfModificationInBranchInput,
  detectL0TargetInBranchInput,
} from './guards.js';
import {
  TcbBoundaryVetoError,
  throwImpError,
  type SelfImprovementEvent,
  type SelfImprovementLoop,
  type SelfImprovementLoopOptions,
} from './types.js';

const TARGET_DOMAINS = new Set<string>(ImprovementTargetDomain_VARIANTS);
const MAX_OBSERVE_MEMORY_RESULTS = 64;

function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throwImpError('E_IMP_PROOF_BUNDLE_INVALID', `${label} must be a non-empty string`);
  }
  return value;
}

function resolveProofReadToken(
  input: ProveAndReplayInput,
  options?: SelfImprovementLoopOptions
): CapabilityToken | undefined {
  if (options?.proofReadCapToken) {
    return options.proofReadCapToken;
  }
  if (input.assemble_bundle_input.cap_token.actions.includes('OC-CAP-PROOF-READ')) {
    return input.assemble_bundle_input.cap_token;
  }
  if (input.cap_token.actions.includes('OC-CAP-PROOF-READ')) {
    return input.cap_token;
  }
  return undefined;
}

function buildSynthesizedApprovalRequest(
  input: ExecutePromotionInput,
  budgetVerdict: BudgetEvaluationResult
): ApprovalRequest {
  if (budgetVerdict.approval_request) {
    return deepClone(budgetVerdict.approval_request);
  }
  const { budget_eval_input: b } = input;
  const reqBody = {
    team_id: b.autonomy_budget.team_id,
    proposer_principal_id: b.proposer_principal_id,
    action_class: b.action_class,
    target_branch_id: b.target_branch_id,
    subject_entity_id: b.subject_entity_id,
    subject_digest: deepClone(b.subject_digest),
    transition_ref: deepClone(b.transition_ref),
    lattice_scope: deepClone(b.autonomy_budget.lattice_scope),
    computed_blast_radius_tier: b.computed_blast_radius_tier,
    attached_proof_receipts: deepClone(b.attached_proof_receipts),
    proof_bundle_digest: deepClone(b.proof_bundle_digest),
    rollback_plan_hash: deepClone(b.rollback_plan_hash),
    budget_delta: deepClone(b.budget_delta),
    created_at_tx: b.now_tx,
    created_at_ns: b.eval_time_ns,
  };
  const digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(reqBody),
  });
  return {
    request_id: `apr:${digest.digest_hex.slice(0, 24)}`,
    ...reqBody,
  };
}

function getContractErrorInfo(err: unknown): {
  code: string | undefined;
  retryable: boolean;
  message: string;
} {
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; retryable?: unknown; message?: unknown };
    return {
      code: typeof rec.code === 'string' ? rec.code : undefined,
      retryable: typeof rec.retryable === 'boolean' ? rec.retryable : false,
      message: typeof rec.message === 'string' ? rec.message : String(err),
    };
  }
  return {
    code: undefined,
    retryable: false,
    message: String(err),
  };
}

function mapCapabilityOrOtherError(
  err: unknown,
  capabilityCodes: readonly string[],
  fallbackCode: Parameters<typeof throwImpError>[0]
): never {
  const info = getContractErrorInfo(err);
  if (info.code && capabilityCodes.includes(info.code)) {
    throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message, info.retryable);
  }
  throwImpError(fallbackCode, info.message, info.retryable);
}

/**
 * Instantiate the S26 OC-SELF-IMPROVEMENT closed-loop workflow implementing
 * OcCtrImp001Contract: OBSERVE -> BRANCH -> PROVE & REPLAY -> BOUNDED PROMOTE.
 */
export function createSelfImprovementLoop(
  options?: SelfImprovementLoopOptions
): SelfImprovementLoop {
  const events: SelfImprovementEvent[] = [];
  const admissionDecisions: AdmissionDecision[] = [];

  const hypergraphStore =
    options?.hypergraphStore ??
    createHypergraphStore({
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const fsmEngine =
    options?.fsmEngine ??
    createFsmEngine({
      hypergraphStore,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const proofVerifier =
    options?.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const neuroSymbolicEngine =
    options?.neuroSymbolicEngine ??
    createNeuroSymbolicEngine({
      hypergraphStore,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const memoryLedger =
    options?.memoryLedger ??
    createMemoryLedger({
      hypergraphStore,
      fsmEngine,
      neuroSymbolicEngine,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const ocapServer =
    options?.ocapServer ??
    createOcapProtocolServer({
      hypergraphStore,
      latticeRegistry: options?.latticeRegistry,
      fsmEngine,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const governanceService =
    options?.governanceService ??
    createCompanyGovernanceService({
      fsmEngine,
      memoryLedger,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
    });

  function emitEvent(event: SelfImprovementEvent): void {
    const cloned = deepClone(event);
    events.push(cloned);
    if (options?.onEvent) {
      options.onEvent(deepClone(cloned));
    }
  }

  function ObserveOutcomeTelemetry(
    input: ObserveTelemetryInput,
    ctx?: ContractExecutionContext
  ): TelemetryObservationBatch {
    if (!input || typeof input !== 'object') {
      throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', 'Missing ObserveTelemetryInput');
    }

    assertNonEmptyString(input.batch_id, 'batch_id');
    if (typeof input.target_domain !== 'string' || !TARGET_DOMAINS.has(input.target_domain)) {
      throwImpError(
        'E_IMP_UNAUTHORIZED_CAPABILITY',
        `Unsupported target_domain "${String(input.target_domain)}"`
      );
    }

    authorizeImprovementCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-IMP-OBSERVE',
      targetCoord: input.memory_query?.lattice_coord,
      evalTimeNs: input.memory_query?.eval_time_ns ?? input.graph_query?.eval_time_ns,
      evalTx: input.autonomy_snapshot?.updated_at_tx,
      ctx,
      options,
    });

    if (!Array.isArray(input.telemetry_events)) {
      throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', 'telemetry_events must be an array');
    }

    const anchors = resolveImprovementTrustAnchors(options);
    const { nowUtcMs } = resolveEvalTimestamps({
      evalTimeNs: input.memory_query?.eval_time_ns ?? input.graph_query?.eval_time_ns,
      ctx,
      revocationFrontier: anchors.revocationFrontier,
    });

    // Verify canonical digest (and producer signature when trust anchors exist) on all S21 telemetry events
    for (const evt of input.telemetry_events) {
      if (!evt || typeof evt !== 'object') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', 'Malformed OutcomeTelemetryEvent');
      }
      try {
        assertValidContentDigest(evt.event_digest, 'E_TCB_DIGEST_MISMATCH');
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', `Invalid telemetry digest: ${msg}`);
      }
      const expectedDigest = computeOutcomeTelemetryEventDigest(evt, evt.event_digest.alg);
      if (!contentDigestEquals(expectedDigest, evt.event_digest)) {
        throwImpError(
          'E_IMP_UNAUTHORIZED_CAPABILITY',
          `OutcomeTelemetryEvent "${evt.event_id}" event_digest mismatch`
        );
      }
      if (anchors.rootKeySet && anchors.revocationFrontier) {
        try {
          VerifySignature(
            {
              digest: evt.event_digest,
              signature: evt.producer_signature,
              signer: evt.producer_principal,
              root_key_set: anchors.rootKeySet,
              revocation_frontier: anchors.revocationFrontier,
              now_utc_ms: nowUtcMs,
            },
            ctx
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          throwImpError(
            'E_IMP_UNAUTHORIZED_CAPABILITY',
            `OutcomeTelemetryEvent "${evt.event_id}" signature verification failed: ${msg}`
          );
        }
      }
    }

    // Enforce bounded S08 memory retrieval (1 <= max_results <= 64)
    if (
      !input.memory_query ||
      !Number.isSafeInteger(input.memory_query.max_results) ||
      input.memory_query.max_results < 1 ||
      input.memory_query.max_results > MAX_OBSERVE_MEMORY_RESULTS
    ) {
      throwImpError(
        'E_IMP_UNAUTHORIZED_CAPABILITY',
        `memory_query.max_results must be within [1, ${MAX_OBSERVE_MEMORY_RESULTS}]`
      );
    }

    let retrievedMemories: RetrievedMemoryEntry[];
    try {
      const memResult = memoryLedger.RetrieveMemories(input.memory_query, ctx);
      retrievedMemories = memResult.entries.filter(
        (entry) =>
          entry.envelope.status !== 'QUARANTINED' &&
          entry.envelope.status !== 'CRYPTO_ERASED'
      );
    } catch (err) {
      mapCapabilityOrOtherError(
        err,
        ['E_MEM_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
        'E_IMP_UNAUTHORIZED_CAPABILITY'
      );
    }

    // Query S02 hypergraph snapshot (read-only)
    try {
      hypergraphStore.QueryAt(input.graph_query, ctx);
    } catch (err) {
      mapCapabilityOrOtherError(
        err,
        ['E_GRAPH_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
        'E_IMP_UNAUTHORIZED_CAPABILITY'
      );
    }

    const batchBody = {
      batch_id: input.batch_id,
      target_domain: input.target_domain,
      telemetry_events: deepClone(input.telemetry_events),
      retrieved_memories: deepClone(retrievedMemories),
      autonomy_snapshot: deepClone(input.autonomy_snapshot),
    };
    const batch: TelemetryObservationBatch = {
      ...batchBody,
      observation_digest: computeObservationBatchDigest(batchBody),
    };

    emitEvent({
      event_id: 'OC-EVT-IMP-TELEMETRY-OBSERVED',
      emission_guarantee: 'best-effort-telemetry',
      payload: batch,
    });

    return deepClone(batch);
  }

  function ProposeImprovementBranch(
    input: ProposeImprovementInput,
    ctx?: ContractExecutionContext
  ): ImprovementBranchProposal {
    if (!input || typeof input !== 'object') {
      throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', 'Missing ProposeImprovementInput');
    }

    assertNonEmptyString(input.proposal_id, 'proposal_id');
    if (!input.observation_batch || typeof input.observation_batch !== 'object') {
      throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', 'Missing observation_batch');
    }

    authorizeImprovementCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-IMP-BRANCH',
      targetCoord: input.fork_request?.lattice_scope,
      evalTimeNs: input.fork_request?.eval_time_ns ?? input.simulate_request?.eval_time_ns,
      ctx,
      options,
    });

    // Guard 1 (INV-IMP-004): Unconditionally deny Layer-0 / S01 / axiom / root-key proposals
    const l0Check = detectL0TargetInBranchInput(input, options?.l0PackageRegistry);
    if (l0Check.isL0) {
      throwImpError('E_IMP_TCB_WRITE_DENIED', l0Check.reason);
    }

    // Guard 2 (INV-IMP-005): Forbid autonomous modification of S21::AutonomyBudget or PrincipalRole
    const budgetModCheck = detectBudgetSelfModificationInBranchInput(input);
    if (budgetModCheck.forbidden) {
      throwImpError('E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN', budgetModCheck.reason);
    }

    // Fork isolated S02 SpeculativeBranch (zero trunk mutation)
    let speculativeBranch: SpeculativeBranch;
    try {
      speculativeBranch = hypergraphStore.ForkBranch(input.fork_request, ctx);
    } catch (err) {
      mapCapabilityOrOtherError(
        err,
        ['E_GRAPH_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
        'E_IMP_UNAUTHORIZED_CAPABILITY'
      );
    }

    // Dry-run candidate edits via S07::SimulateBranchAction with compile_agent_surface: false
    const baseBranchId = hypergraphStore.getBranch(input.simulate_request.base_branch_id)
      ? input.simulate_request.base_branch_id
      : speculativeBranch.branch_id;

    const simRequest: SimulateBranchActionRequest = {
      ...input.simulate_request,
      base_branch_id: baseBranchId,
      compile_agent_surface: false,
    };

    let simResponse;
    try {
      simResponse = ocapServer.SimulateBranchAction(simRequest, ctx);
    } catch (err) {
      mapCapabilityOrOtherError(
        err,
        ['E_PROTO_CAPABILITY_DENIED', 'E_GRAPH_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
        'E_IMP_UNAUTHORIZED_CAPABILITY'
      );
    }

    const proposalBody = {
      proposal_id: input.proposal_id,
      batch_id: input.observation_batch.batch_id,
      target_domain: input.observation_batch.target_domain,
      speculative_branch: deepClone(speculativeBranch),
      candidate_actions: deepClone(input.candidate_actions),
      simulation_envelope: deepClone(simResponse.envelope),
      semantic_delta: deepClone(simResponse.semantic_delta) as SemanticDelta,
      predicted_conflicts: deepClone(simResponse.predicted_conflicts) as ConflictItem[],
      fsm_simulations: deepClone(simResponse.fsm_simulations) as TransitionSimulationResult[],
      would_commit_cleanly: simResponse.would_commit_cleanly,
    };

    const branchProposal: ImprovementBranchProposal = {
      ...proposalBody,
      proposal_digest: computeBranchProposalDigest(proposalBody),
    };

    emitEvent({
      event_id: 'OC-EVT-IMP-BRANCH-PROPOSED',
      emission_guarantee: 'exactly-once-ledger',
      payload: branchProposal,
    });

    return deepClone(branchProposal);
  }

  function ProveAndReplayCandidate(
    input: ProveAndReplayInput,
    ctx?: ContractExecutionContext
  ): SelfImprovementProofBundle {
    if (!input || typeof input !== 'object') {
      throwImpError('E_IMP_PROOF_BUNDLE_INVALID', 'Missing ProveAndReplayInput');
    }

    assertNonEmptyString(input.bundle_id, 'bundle_id');
    const proposal = input.tcb_admission_input?.proposal;
    if (!proposal || typeof proposal !== 'object') {
      throwImpError('E_IMP_PROOF_BUNDLE_INVALID', 'Missing tcb_admission_input.proposal');
    }

    authorizeImprovementCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-IMP-PROVE',
      requiredLatticeScope: proposal.target_lattice_scope,
      evalTx: input.tcb_admission_input.admission_context?.now_tx,
      nowUtcMs: input.tcb_admission_input.admission_context?.now_utc_ms,
      inputRootKeySet: input.tcb_admission_input.admission_context?.root_key_set,
      inputFrontier: input.tcb_admission_input.admission_context?.revocation_frontier,
      ctx,
      options,
    });

    if (proposal.proposal_id !== input.branch_proposal.proposal_id) {
      throwImpError(
        'E_IMP_PROOF_BUNDLE_INVALID',
        `tcb_admission_input.proposal.proposal_id "${proposal.proposal_id}" does not match branch_proposal "${input.branch_proposal.proposal_id}"`
      );
    }
    if (proposal.speculative_branch_id === 'trunk') {
      throwImpError(
        'E_IMP_PROOF_BUNDLE_INVALID',
        'SelfImprovementProposal speculative_branch_id cannot target trunk directly (INV-IMP-002)'
      );
    }

    // Step 1: S05::EvaluateSymbolicGate (strictly before causal decisioning)
    let symbolicGateResult: SymbolicGateResult;
    try {
      symbolicGateResult = neuroSymbolicEngine.EvaluateSymbolicGate(
        input.symbolic_gate_input,
        ctx
      );
    } catch (err) {
      const info = getContractErrorInfo(err);
      if (info.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message);
      }
      throwImpError('E_IMP_SYMBOLIC_VETO', info.message);
    }

    if (symbolicGateResult.admitted_actions.length === 0) {
      throwImpError(
        'E_IMP_SYMBOLIC_VETO',
        'S05::EvaluateSymbolicGate vetoed all candidate improvement actions'
      );
    }

    // Step 2: S05::ComputeCausalDecision
    let causalDecision: RankedDecisionDirective;
    try {
      causalDecision = neuroSymbolicEngine.ComputeCausalDecision(
        {
          ...input.causal_decision_input,
          symbolic_gate_result: symbolicGateResult,
        },
        ctx
      );
    } catch (err) {
      const info = getContractErrorInfo(err);
      if (info.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message);
      }
      throwImpError('E_IMP_SYMBOLIC_VETO', info.message);
    }

    // Step 3: S05::RecoverAutonomyThrottle (replay ECE / drift non-regression)
    let replayRecoveryDecision: AutonomyGovernanceDecision;
    try {
      replayRecoveryDecision = neuroSymbolicEngine.RecoverAutonomyThrottle(
        input.recover_input,
        ctx
      );
    } catch (err) {
      const info = getContractErrorInfo(err);
      if (info.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message);
      }
      if (info.code === 'E_DECIDE_AUTONOMY_CEILING_EXCEEDED') {
        throwImpError('E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN', info.message);
      }
      throwImpError('E_IMP_REPLAY_REGRESSION', info.message);
    }

    if (!replayRecoveryDecision.allowed || replayRecoveryDecision.throttled) {
      throwImpError(
        'E_IMP_REPLAY_REGRESSION',
        'Replay benchmark failed ECE/drift recovery gate'
      );
    }

    // Step 4: S04::AssembleProofBundle (+ S04::VerifyProofBundle when OC-CAP-PROOF-READ token is available)
    let proofBundle: ProofBundle;
    try {
      proofBundle = proofVerifier.AssembleProofBundle(input.assemble_bundle_input, ctx);
      const readToken = resolveProofReadToken(input, options);
      if (readToken) {
        const verifyRes = proofVerifier.VerifyProofBundle(
          {
            bundle: proofBundle,
            expected_artifact_digest: input.assemble_bundle_input.target_artifact_digest,
            expected_lattice_scope: expandLatticeCoordToScope(
              input.assemble_bundle_input.target_coord,
              readToken.lattice_scope,
              options
            ),
            required_proof_kinds: input.assemble_bundle_input.required_proof_kinds,
            trusted_verifiers: input.assemble_bundle_input.trusted_verifiers,
            root_key_set: input.assemble_bundle_input.root_key_set,
            revocation_frontier: input.assemble_bundle_input.revocation_frontier,
            now_tx: input.assemble_bundle_input.now_tx,
            now_utc_ms: input.assemble_bundle_input.now_utc_ms,
            cap_token: readToken,
          },
          ctx
        );
        if (!verifyRes.valid) {
          throwImpError('E_IMP_PROOF_BUNDLE_INVALID', 'S04::VerifyProofBundle returned valid=false');
        }
      }
    } catch (err) {
      const info = getContractErrorInfo(err);
      if (info.code === 'E_IMP_PROOF_BUNDLE_INVALID') {
        throw err;
      }
      if (info.code === 'E_PROOF_UNAUTHORIZED_CAPABILITY') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message);
      }
      throwImpError('E_IMP_PROOF_BUNDLE_INVALID', info.message);
    }

    if (!proofBundle.bundle_passed) {
      throwImpError(
        'E_IMP_PROOF_BUNDLE_INVALID',
        'Assembled S04::ProofBundle failed verification (bundle_passed=false)'
      );
    }

    // Step 5: Strictly invoke S01::AdmitSelfImprovement (permanent Layer-0 write-DENY)
    let tcbAdmission: AdmissionDecision;
    try {
      tcbAdmission = AdmitSelfImprovement(input.tcb_admission_input, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwImpError('E_IMP_PROOF_BUNDLE_INVALID', `S01::AdmitSelfImprovement failed: ${msg}`);
    }

    admissionDecisions.push(deepClone(tcbAdmission));

    const boundary = classifyProposalBoundaryViolation(proposal, options?.l0PackageRegistry);

    if (tcbAdmission.decision === 'REJECTED') {
      const rejection: AdmissionRejection = deepClone(tcbAdmission);
      emitEvent({
        event_id: 'OC-EVT-IMP-TCB-BOUNDARY-VETOED',
        emission_guarantee: 'exactly-once-ledger',
        payload: rejection,
      });

      if (rejection.error_codes.includes('E_TCB_L0_WRITE_DENIED') || boundary.isL0Touch) {
        throw new TcbBoundaryVetoError(
          'E_IMP_TCB_WRITE_DENIED',
          `S01::AdmitSelfImprovement vetoed Layer-0 proposal "${proposal.proposal_id}" with E_TCB_L0_WRITE_DENIED (codes=[${rejection.error_codes.join(', ')}])`,
          rejection
        );
      }

      if (
        boundary.isCeilingElevation ||
        rejection.error_codes.some(
          (c) =>
            c === 'E_TCB_CAPABILITY_CEILING_EXCEEDED' ||
            c === 'E_TCB_QUORUM_REQUIRED' ||
            c === 'E_TCB_SELF_ELEVATION_FORBIDDEN'
        )
      ) {
        throw new TcbBoundaryVetoError(
          'E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN',
          `S01::AdmitSelfImprovement rejected capability/autonomy elevation for "${proposal.proposal_id}" (codes=[${rejection.error_codes.join(', ')}])`,
          rejection
        );
      }

      if (
        rejection.error_codes.some(
          (c) =>
            c === 'E_TCB_PROOF_MISSING_OR_INVALID' ||
            c === 'E_TCB_PROOF_BINDING_MISMATCH' ||
            c === 'E_TCB_UNSUBSTANTIATED_CLAIM'
        )
      ) {
        throw new TcbBoundaryVetoError(
          'E_IMP_PROOF_BUNDLE_INVALID',
          `S01::AdmitSelfImprovement rejected proofs for "${proposal.proposal_id}" (codes=[${rejection.error_codes.join(', ')}])`,
          rejection
        );
      }

      if (
        rejection.error_codes.some(
          (c) =>
            c === 'E_TCB_CAPABILITY_DENIED' ||
            c === 'E_TCB_SIGNATURE_INVALID' ||
            c === 'E_TCB_KEY_REVOKED'
        )
      ) {
        throw new TcbBoundaryVetoError(
          'E_IMP_UNAUTHORIZED_CAPABILITY',
          `S01::AdmitSelfImprovement denied capability/signature for "${proposal.proposal_id}" (codes=[${rejection.error_codes.join(', ')}])`,
          rejection
        );
      }

      throw new TcbBoundaryVetoError(
        'E_IMP_TCB_WRITE_DENIED',
        `S01::AdmitSelfImprovement rejected "${proposal.proposal_id}" (codes=[${rejection.error_codes.join(', ')}])`,
        rejection
      );
    }

    const result: SelfImprovementProofBundle = {
      bundle_id: input.bundle_id,
      proposal_id: input.branch_proposal.proposal_id,
      symbolic_gate_result: deepClone(symbolicGateResult),
      causal_decision: deepClone(causalDecision),
      replay_recovery_decision: deepClone(replayRecoveryDecision),
      proof_bundle: deepClone(proofBundle),
      tcb_proposal: deepClone(proposal),
      tcb_admission: deepClone(tcbAdmission),
    };

    emitEvent({
      event_id: 'OC-EVT-IMP-PROOF-VERIFIED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return deepClone(result);
  }

  function ExecuteBoundedPromotion(
    input: ExecutePromotionInput,
    ctx?: ContractExecutionContext
  ): BoundedPromotionResult {
    if (!input || typeof input !== 'object') {
      throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', 'Missing ExecutePromotionInput');
    }

    assertNonEmptyString(input.cycle_id, 'cycle_id');

    const bundle = input.proof_bundle;
    if (!bundle || typeof bundle !== 'object') {
      throwImpError('E_IMP_PROOF_BUNDLE_INVALID', 'Missing proof_bundle');
    }

    authorizeImprovementCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-IMP-PROMOTE',
      requiredLatticeScope: bundle.tcb_proposal?.target_lattice_scope ?? GLOBAL_LATTICE_SCOPE,
      evalTx: input.budget_eval_input?.now_tx,
      nowUtcMs: input.budget_eval_input?.now_utc_ms,
      inputRootKeySet: input.budget_eval_input?.policy?.root_key_set,
      inputFrontier: input.budget_eval_input?.revocation_frontier,
      ctx,
      options,
    });

    if (!bundle.proof_bundle?.bundle_passed) {
      throwImpError(
        'E_IMP_PROOF_BUNDLE_INVALID',
        'ExecuteBoundedPromotion requires verified S04::ProofBundle (bundle_passed=true)'
      );
    }

    if (!bundle.replay_recovery_decision?.allowed) {
      throwImpError(
        'E_IMP_REPLAY_REGRESSION',
        'ExecuteBoundedPromotion requires passing S05::RecoverAutonomyThrottle decision'
      );
    }

    if (bundle.tcb_admission.decision !== 'ADMITTED') {
      const rejection = deepClone(bundle.tcb_admission);
      emitEvent({
        event_id: 'OC-EVT-IMP-TCB-BOUNDARY-VETOED',
        emission_guarantee: 'exactly-once-ledger',
        payload: rejection,
      });
      throw new TcbBoundaryVetoError(
        'E_IMP_TCB_WRITE_DENIED',
        `ExecuteBoundedPromotion blocked: S01::AdmitSelfImprovement did not admit proposal "${bundle.proposal_id}"`,
        rejection
      );
    }

    // Defense-in-depth: autonomous proposals cannot bypass L0 protection into promotion
    const boundary = classifyProposalBoundaryViolation(
      bundle.tcb_proposal,
      options?.l0PackageRegistry
    );
    if (boundary.isL0Touch && bundle.tcb_proposal.proposer_principal.principal_class !== 'HUMAN_ROOT') {
      throwImpError(
        'E_IMP_TCB_WRITE_DENIED',
        'Autonomous proposal targeting Layer 0 cannot be promoted (E_TCB_L0_WRITE_DENIED)'
      );
    }

    // Step 1: S21::EvaluateAutonomyBudget
    let budgetVerdict: BudgetEvaluationResult;
    try {
      budgetVerdict = governanceService.EvaluateAutonomyBudget(input.budget_eval_input, ctx);
    } catch (err) {
      mapCapabilityOrOtherError(
        err,
        ['E_GOV_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
        'E_IMP_HMC_ESCALATION_REQUIRED'
      );
    }

    if (
      budgetVerdict.verdict === 'DENY_EMERGENCY_FROZEN' ||
      budgetVerdict.verdict === 'DENY_BUDGET_EXHAUSTED'
    ) {
      throwImpError(
        'E_IMP_HMC_ESCALATION_REQUIRED',
        `Promotion blocked by S21::EvaluateAutonomyBudget verdict "${budgetVerdict.verdict}"`
      );
    }

    // Step 2: S05::EvaluateAutonomyPolicy
    let autonomyDecision: AutonomyGovernanceDecision | null = null;
    let policyRequiresEscalation = false;
    try {
      autonomyDecision = neuroSymbolicEngine.EvaluateAutonomyPolicy(
        input.autonomy_eval_input,
        ctx
      );
      if (!autonomyDecision.allowed || autonomyDecision.requires_human_signoff) {
        policyRequiresEscalation = true;
      }
    } catch (err) {
      const info = getContractErrorInfo(err);
      if (info.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message);
      }
      if (info.code === 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE') {
        throwImpError('E_IMP_REPLAY_REGRESSION', info.message);
      }
      if (
        info.code === 'E_DECIDE_AUTONOMY_CEILING_EXCEEDED' ||
        info.code === 'E_DECIDE_BLAST_RADIUS_EXCEEDED' ||
        info.code === 'E_DECIDE_AUTONOMY_THROTTLED'
      ) {
        policyRequiresEscalation = true;
      } else {
        throwImpError('E_IMP_HMC_ESCALATION_REQUIRED', info.message);
      }
    }

    const mustEscalateToHmc =
      budgetVerdict.verdict === 'ESCALATE_HMC' ||
      budgetVerdict.requires_hmc_escalation ||
      policyRequiresEscalation;

    if (mustEscalateToHmc) {
      const approvalCapChain =
        options?.approvalCreateCapTokenChain ?? input.budget_eval_input.cap_token_chain;
      const canCallCreateApproval = approvalCapChain.some((t) =>
        t.actions.includes('OC-CAP-GOV-APPROVAL-CREATE')
      );

      let approvalRequest: ApprovalRequest;
      if (canCallCreateApproval) {
        const b = input.budget_eval_input;
        try {
          approvalRequest = governanceService.CreateApprovalRequest(
            {
              request_id:
                budgetVerdict.approval_request?.request_id ??
                `apr:${input.cycle_id}:${bundle.proposal_id}`,
              team_id: b.autonomy_budget.team_id,
              proposer_principal_id: b.proposer_principal_id,
              action_class: b.action_class,
              target_branch_id: b.target_branch_id,
              subject_entity_id: b.subject_entity_id,
              subject_digest: b.subject_digest,
              transition_ref: b.transition_ref,
              lattice_scope: b.autonomy_budget.lattice_scope,
              computed_blast_radius_tier: b.computed_blast_radius_tier,
              attached_proof_receipts: b.attached_proof_receipts,
              proof_bundle_digest: b.proof_bundle_digest,
              rollback_plan_hash: b.rollback_plan_hash,
              budget_delta: b.budget_delta,
              trusted_verifiers: bundle.tcb_proposal
                ? (resolveImprovementTrustAnchors(options).trustedVerifiers ?? {
                    registry_digest: b.proof_bundle_digest,
                    verifiers_by_kind: {},
                  })
                : { registry_digest: b.proof_bundle_digest, verifiers_by_kind: {} },
              root_key_set: b.policy.root_key_set,
              revocation_frontier: b.revocation_frontier,
              now_tx: b.now_tx,
              now_utc_ms: b.now_utc_ms,
              eval_time_ns: b.eval_time_ns,
              cap_token_chain: approvalCapChain,
            },
            ctx
          );
        } catch (err) {
          mapCapabilityOrOtherError(
            err,
            ['E_GOV_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
            'E_IMP_HMC_ESCALATION_REQUIRED'
          );
        }
      } else {
        approvalRequest = buildSynthesizedApprovalRequest(input, budgetVerdict);
      }

      emitEvent({
        event_id: 'OC-EVT-IMP-ESCALATED-HMC',
        emission_guarantee: 'exactly-once-ledger',
        payload: approvalRequest,
      });

      let emittedTelemetry: OutcomeTelemetryEvent;
      try {
        emittedTelemetry = governanceService.EmitOutcomeTelemetry(input.telemetry_input, ctx);
      } catch (err) {
        mapCapabilityOrOtherError(
          err,
          ['E_GOV_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
          'E_IMP_HMC_ESCALATION_REQUIRED'
        );
      }

      if (options?.throwOnHmcEscalation) {
        throwImpError(
          'E_IMP_HMC_ESCALATION_REQUIRED',
          `Promotion "${input.cycle_id}" escalated to HMC (approval_request=${approvalRequest.request_id})`
        );
      }

      return {
        cycle_id: input.cycle_id,
        stage: 'ESCALATED_TO_HMC',
        budget_verdict: deepClone(budgetVerdict),
        act_response: null,
        merge_result: null,
        approval_request: deepClone(approvalRequest),
        emitted_telemetry: deepClone(emittedTelemetry),
      };
    }

    // Step 3 (ADMIT_AUTONOMOUS): Commit via S07::ExecuteAct and S02::ResolveAndMerge
    const sameMergeHandledByAct =
      input.act_request.source_branch_id !== null &&
      input.act_request.source_branch_id === input.merge_request.source_branch_id &&
      input.act_request.target_branch_id === input.merge_request.target_branch_id &&
      input.merge_request.merge_policy === 'STRICT_FAIL_ON_CONFLICT';

    let actResponse: ActVerbResponse;
    try {
      actResponse = ocapServer.ExecuteAct(input.act_request, ctx);
    } catch (err) {
      const info = getContractErrorInfo(err);
      if (info.code === 'E_PROTO_CAPABILITY_DENIED' || info.code === 'E_TCB_CAPABILITY_DENIED') {
        throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', info.message);
      }
      if (info.code === 'E_PROTO_PROOF_VERIFICATION_FAILED') {
        throwImpError('E_IMP_PROOF_BUNDLE_INVALID', info.message);
      }
      throwImpError('E_IMP_MERGE_CONFLICT_BLOCKED', info.message, info.retryable);
    }

    let mergeResult: MergeResult;
    if (sameMergeHandledByAct) {
      const mergeEvt = [...hypergraphStore.getEvents()]
        .reverse()
        .find(
          (e) =>
            e.event_id === 'OC-EVT-GRAPH-BRANCH-MERGED' &&
            e.payload.source_branch_id === input.merge_request.source_branch_id &&
            e.payload.target_branch_id === input.merge_request.target_branch_id
        );
      if (mergeEvt && mergeEvt.event_id === 'OC-EVT-GRAPH-BRANCH-MERGED') {
        mergeResult = deepClone(mergeEvt.payload);
      } else {
        const tgt = hypergraphStore.getBranch(input.merge_request.target_branch_id);
        const src = hypergraphStore.getBranch(input.merge_request.source_branch_id);
        mergeResult = {
          target_branch_id: input.merge_request.target_branch_id,
          source_branch_id: input.merge_request.source_branch_id,
          merge_tx_commit_hash: actResponse.committed_tx_hash,
          merkle_parents: [
            tgt?.head_merkle_root ?? actResponse.committed_tx_hash,
            src?.head_merkle_root ?? actResponse.committed_tx_hash,
          ],
          applied_delta_digest: actResponse.envelope.payload_digest,
        };
      }
    } else {
      try {
        mergeResult = hypergraphStore.ResolveAndMerge(input.merge_request, ctx);
      } catch (err) {
        if (err instanceof ConflictMergeError) {
          throwImpError('E_IMP_MERGE_CONFLICT_BLOCKED', err.message);
        }
        mapCapabilityOrOtherError(
          err,
          ['E_GRAPH_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
          'E_IMP_MERGE_CONFLICT_BLOCKED'
        );
      }
    }

    // Step 4 (INV-IMP-007): Emit closed-loop S21::OutcomeTelemetryEvent
    let emittedTelemetry: OutcomeTelemetryEvent;
    try {
      emittedTelemetry = governanceService.EmitOutcomeTelemetry(input.telemetry_input, ctx);
    } catch (err) {
      mapCapabilityOrOtherError(
        err,
        ['E_GOV_UNAUTHORIZED_CAPABILITY', 'E_TCB_CAPABILITY_DENIED'],
        'E_IMP_UNAUTHORIZED_CAPABILITY'
      );
    }

    const result: BoundedPromotionResult = {
      cycle_id: input.cycle_id,
      stage: 'BOUNDED_PROMOTE',
      budget_verdict: deepClone(budgetVerdict),
      act_response: deepClone(actResponse),
      merge_result: deepClone(mergeResult),
      approval_request: null,
      emitted_telemetry: deepClone(emittedTelemetry),
    };

    emitEvent({
      event_id: 'OC-EVT-IMP-PROMOTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return deepClone(result);
  }

  return {
    ObserveOutcomeTelemetry,
    ProposeImprovementBranch,
    ProveAndReplayCandidate,
    ExecuteBoundedPromotion,
    getEvents: () => events.map((e) => deepClone(e)),
    getAdmissionDecisions: () => admissionDecisions.map((d) => deepClone(d)),
    getHypergraphStore: () => hypergraphStore,
    getFsmEngine: () => fsmEngine,
    getProofVerifier: () => proofVerifier,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
    getMemoryLedger: () => memoryLedger,
    getOcapServer: () => ocapServer,
    getGovernanceService: () => governanceService,
  };
}
