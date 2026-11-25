import {
  ContractError,
  type ChainVerificationResult,
  type ContractExecutionContext,
  type CustomGuardReceipt,
  type CustomGuardSpec,
  type FSMInstanceState,
  type GetInstanceStateRequest,
  type GetStateMachineSpecRequest,
  type InstantiateMachineRequest,
  type InstanceId,
  type LatticeCoord,
  type ModelCheckReport,
  type RegisterStateMachineRequest,
  type RequestTransitionInput,
  type StatechartSpec,
  type StateId,
  type TransitionDef,
  type TransitionReceipt,
  type TransitionSimulationResult,
  type ValidWindow,
  type VerifiedSpecReceipt,
  type VerifiedStatechartBundle,
  type VerifyTransitionChainRequest,
} from '@objectcore/graph-contracts';
import {
  createHypergraphStore,
  type HypergraphStore,
} from '@objectcore/hypergraph-core';
import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import { contentDigestEquals } from '@objectcore/crypto-proofs';
import type {
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ProofKind,
  ProofReceipt,
} from '@objectcore/tcb-contracts';
import { formatContentDigestUrn } from '@objectcore/tcb-kernel';
import {
  authorizeFsmCapability,
  resolveEvalTimestamps,
  resolveTrustAnchors,
  verifyGuardProofs,
  verifyGuardQuorum,
} from './auth.js';
import {
  compareUtf16,
  computeCustomGuardDigest,
  computeEventDigest,
  computeGuardEvaluationDigest,
  computeSimulationReceiptDigest,
  computeSpecDigest,
  computeTransitionReceiptHash,
  deepClone,
  deepFreeze,
  GENESIS_HASH,
  toCanonicalAst,
  type TransitionReceiptBody,
} from './canonical.js';
import {
  evaluateGuardAst,
  MAX_CUSTOM_GUARD_STEPS,
  validatePureGuardAst,
  type GuardEvalContext,
} from './guard-ast.js';
import {
  applyTransitionToConfig,
  compileAndValidateStructure,
  computeTransitionExitSet,
  DEFAULT_MAX_STATES_CHECKED,
  expandStateEntry,
  getTransitionRegionKey,
  isTerminalConfig,
  runStaticModelCheck,
  type CompiledStatechart,
} from './model-checker.js';
import {
  throwFsmError,
  type FsmEngine,
  type FsmEngineEvent,
  type FsmEngineOptions,
  type FsmErrorCode,
} from './types.js';

const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const UNBOUNDED_VALID_WINDOW: ValidWindow = {
  valid_from_ns: Number.MIN_SAFE_INTEGER,
  valid_to_ns: null,
};

const S03_SYSTEM_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:fsm-engine-s03',
  key_id: 'fsm-engine-s03-k1',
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

function createInternalS02CapToken(): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: 'tok-s03-internal-s02-bridge',
    issuer: S03_SYSTEM_PRINCIPAL,
    subject: S03_SYSTEM_PRINCIPAL,
    actions: ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE'],
    lattice_scope: {
      brand: { mode: 'ALL', values: [] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'ALL', values: [] },
    },
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: 's03-internal-bridge-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S03_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S03_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

interface StoredSpecRecord {
  bundle: VerifiedStatechartBundle;
  compiled: CompiledStatechart;
}

interface StoredCustomGuard {
  spec: CustomGuardSpec;
  receipt: CustomGuardReceipt;
}

interface InstanceSnapshotEntry {
  seqNum: number;
  s02TxSeq: number;
  state: FSMInstanceState;
}

interface StoredInstanceRecord {
  currentState: FSMInstanceState;
  validWindow: ValidWindow;
  historyByComposite: Map<StateId, StateId[]>;
  retryCounts: Map<string, number>;
  receipts: TransitionReceipt[];
  snapshots: InstanceSnapshotEntry[];
}

function specRegistryKey(machineId: string, specDigest: ContentDigest): string {
  return `${machineId}::${formatContentDigestUrn(specDigest)}`;
}

/**
 * Instantiates the S03 Executable State Machine Engine implementing
 * OC-CTR-FSM-001 (Statechart Registry & Static Model Checker) and
 * OC-CTR-FSM-002 (Proof-Carrying Transition Executor, Ledger & Custom Guard Registry).
 */
export function createFsmEngine(options?: FsmEngineOptions): FsmEngine {
  const store: HypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const internalS02Token = createInternalS02CapToken();

  const specsByKey = new Map<string, StoredSpecRecord>();
  const latestSpecKeyByMachine = new Map<string, string>();
  const customGuards = new Map<string, StoredCustomGuard>();
  const instances = new Map<InstanceId, StoredInstanceRecord>();
  const consumedQuorumNonces: ContentDigest[] = [];
  const events: FsmEngineEvent[] = [];

  let s02NonceCounter = 0;
  let currentS02TxSeq = 0;
  const txSeqByCommitUrn = new Map<string, number>();

  function emitEvent(event: FsmEngineEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    if (options?.onEvent) {
      options.onEvent(frozen);
    }
  }

  function resolveS02WriteToken(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s02CapToken) {
      return options.s02CapToken;
    }
    if (
      callerToken &&
      Array.isArray(callerToken.actions) &&
      callerToken.actions.includes('OC-CAP-GRAPH-WRITE')
    ) {
      return callerToken;
    }
    return internalS02Token;
  }

  function resolveS02ReadToken(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s02CapToken) {
      return options.s02CapToken;
    }
    if (
      callerToken &&
      Array.isArray(callerToken.actions) &&
      callerToken.actions.includes('OC-CAP-GRAPH-READ')
    ) {
      return callerToken;
    }
    return internalS02Token;
  }

  function nextS02Nonce(prefix: string): string {
    s02NonceCounter += 1;
    return `${prefix}:${s02NonceCounter}`;
  }

  function resolveEvalTx(
    pinnedTxCommit: ContentDigest | null | undefined,
    ctx?: ContractExecutionContext
  ): number {
    if (ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))) {
      return Number(ctx.txTime);
    }
    if (pinnedTxCommit) {
      const mapped = txSeqByCommitUrn.get(formatContentDigestUrn(pinnedTxCommit));
      if (mapped !== undefined) {
        return mapped;
      }
    }
    return currentS02TxSeq;
  }

  function VerifyStatechartModel(
    input: StatechartSpec,
    _ctx?: ContractExecutionContext
  ): ModelCheckReport {
    return deepClone(runStaticModelCheck(input, DEFAULT_MAX_STATES_CHECKED));
  }

  function RegisterStateMachine(
    input: RegisterStateMachineRequest,
    ctx?: ContractExecutionContext
  ): VerifiedSpecReceipt {
    if (!input || typeof input !== 'object') {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'Missing RegisterStateMachineRequest');
    }

    authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-FSM-SPEC-REGISTER',
      evalTimeNs: input.eval_time_ns,
      evalTx: currentS02TxSeq,
      ctx,
      options,
    });

    if (!Number.isSafeInteger(input.max_states_checked) || input.max_states_checked < 1) {
      throwFsmError(
        'E_FSM_INVALID_SPEC_STRUCTURE',
        `max_states_checked must be a positive integer, got ${String(input.max_states_checked)}`
      );
    }

    const report = runStaticModelCheck(input.spec, input.max_states_checked);
    if (!report.passed) {
      emitEvent({
        event_id: 'OC-EVT-FSM-MODEL-CHECK-FAILED',
        emission_guarantee: 'at-least-once',
        payload: deepClone(report),
      });
      const first = report.violations[0];
      const code = (first?.error_code ?? 'E_FSM_INVALID_SPEC_STRUCTURE') as FsmErrorCode;
      throwFsmError(code, first?.description ?? 'Statechart static model check failed');
    }

    const compiled = compileAndValidateStructure(input.spec);
    const clonedSpec = deepClone(input.spec);

    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `fsm-spec:${clonedSpec.machine_id}:${report.spec_digest.digest_hex}`,
            node_kind: 'StatechartSpec',
            payload: toCanonicalAst({
              machine_id: clonedSpec.machine_id,
              semver: clonedSpec.semver,
              spec_digest: report.spec_digest,
              checked_configurations_count: report.checked_configurations_count,
              spec: clonedSpec,
            }) as Record<string, unknown>,
            supersedes_assertion: null,
          },
        ],
        edges: [],
        valid_window: UNBOUNDED_VALID_WINDOW,
        lattice_coord: ALL_LATTICE_COORD,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextS02Nonce(`fsm-spec-${clonedSpec.machine_id}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    currentS02TxSeq = appendReceipt.tx_seq;
    txSeqByCommitUrn.set(
      formatContentDigestUrn(appendReceipt.tx_commit_hash),
      appendReceipt.tx_seq
    );

    const receipt: VerifiedSpecReceipt = {
      machine_id: clonedSpec.machine_id,
      spec_digest: deepClone(report.spec_digest),
      checked_configurations_count: report.checked_configurations_count,
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
      verified_at_ns: input.eval_time_ns,
    };

    const key = specRegistryKey(clonedSpec.machine_id, receipt.spec_digest);
    specsByKey.set(key, {
      bundle: {
        spec: clonedSpec,
        receipt,
      },
      compiled,
    });
    latestSpecKeyByMachine.set(clonedSpec.machine_id, key);

    emitEvent({
      event_id: 'OC-EVT-FSM-SPEC-REGISTERED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(receipt),
    });

    return deepClone(receipt);
  }

  function GetStateMachineSpec(
    input: GetStateMachineSpecRequest,
    ctx?: ContractExecutionContext
  ): VerifiedStatechartBundle {
    if (!input || typeof input !== 'object') {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'Missing GetStateMachineSpecRequest');
    }

    authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-FSM-SPEC-READ',
      evalTimeNs: input.eval_time_ns,
      evalTx: currentS02TxSeq,
      ctx,
      options,
    });

    const key = input.spec_digest
      ? specRegistryKey(input.machine_id, input.spec_digest)
      : latestSpecKeyByMachine.get(input.machine_id);

    if (!key) {
      throwFsmError(
        'E_FSM_SPEC_NOT_VERIFIED',
        `StatechartSpec for machine "${input.machine_id}" is not registered/verified`
      );
    }

    const record = specsByKey.get(key);
    if (!record) {
      throwFsmError(
        'E_FSM_SPEC_NOT_VERIFIED',
        `StatechartSpec for machine "${input.machine_id}" with requested digest is not verified`
      );
    }

    const recomputed = computeSpecDigest(record.bundle.spec);
    if (!contentDigestEquals(recomputed, record.bundle.receipt.spec_digest)) {
      throwFsmError(
        'E_FSM_SPEC_NOT_VERIFIED',
        `Stored StatechartSpec "${input.machine_id}" failed canonical digest verification`
      );
    }

    return deepClone(record.bundle);
  }

  function InstantiateMachine(
    input: InstantiateMachineRequest,
    ctx?: ContractExecutionContext
  ): FSMInstanceState {
    if (!input || typeof input !== 'object') {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'Missing InstantiateMachineRequest');
    }
    if (typeof input.instance_id !== 'string' || input.instance_id.length === 0) {
      throwFsmError('E_FSM_INVALID_SPEC_STRUCTURE', 'instance_id must be non-empty');
    }

    authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-FSM-INSTANCE-CREATE',
      targetCoord: input.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentS02TxSeq,
      ctx,
      options,
    });

    if (instances.has(input.instance_id)) {
      throwFsmError(
        'E_FSM_INSTANCE_EXISTS',
        `FSM instance "${input.instance_id}" already exists`
      );
    }

    const specKey = specRegistryKey(input.machine_id, input.spec_digest);
    const specRecord = specsByKey.get(specKey);
    if (!specRecord) {
      throwFsmError(
        'E_FSM_SPEC_NOT_VERIFIED',
        `StatechartSpec "${input.machine_id}" (${formatContentDigestUrn(input.spec_digest)}) is not verified`
      );
    }

    const c0 = expandStateEntry(specRecord.compiled, specRecord.compiled.spec.initial_state);

    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `fsm-inst:${input.instance_id}`,
            node_kind: 'FSMInstance',
            payload: toCanonicalAst({
              instance_id: input.instance_id,
              machine_id: input.machine_id,
              spec_digest: input.spec_digest,
              subject_entity_id: input.subject_entity_id,
              subject_digest: input.subject_digest,
              initial_config: c0,
              required_quorum_m: input.required_quorum_m ?? null,
            }) as Record<string, unknown>,
            supersedes_assertion: null,
          },
        ],
        edges: [],
        valid_window: input.valid_window,
        lattice_coord: input.lattice_coord,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextS02Nonce(`fsm-inst-${input.instance_id}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    currentS02TxSeq = appendReceipt.tx_seq;
    txSeqByCommitUrn.set(
      formatContentDigestUrn(appendReceipt.tx_commit_hash),
      appendReceipt.tx_seq
    );

    const initialState: FSMInstanceState = {
      instance_id: input.instance_id,
      machine_id: input.machine_id,
      spec_digest: deepClone(input.spec_digest),
      subject_entity_id: input.subject_entity_id,
      subject_digest: deepClone(input.subject_digest),
      active_config: c0,
      current_seq_num: 0,
      head_receipt_hash: deepClone(GENESIS_HASH),
      required_quorum_m: input.required_quorum_m ?? null,
      collected_signers: [],
      lattice_coord: deepClone(input.lattice_coord),
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
    };

    instances.set(input.instance_id, {
      currentState: deepClone(initialState),
      validWindow: deepClone(input.valid_window),
      historyByComposite: new Map(),
      retryCounts: new Map(),
      receipts: [],
      snapshots: [
        {
          seqNum: 0,
          s02TxSeq: appendReceipt.tx_seq,
          state: deepClone(initialState),
        },
      ],
    });

    emitEvent({
      event_id: 'OC-EVT-FSM-INSTANCE-CREATED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(initialState),
    });

    return deepClone(initialState);
  }

  interface CandidateEvalResult {
    passed: boolean;
    transition: TransitionDef;
    regionKey: string;
    regionOrderIndex: number;
    exitSet: StateId[];
    verifiedProofs: ProofReceipt[];
    proofHashes: ContentDigest[];
    distinctStepSigners: string[];
    attestationHashes: ContentDigest[];
    consumedNonceDigests: ContentDigest[];
    failureCode: FsmErrorCode | null;
    failureMessage: string | null;
    missingProofKinds: ProofKind[];
  }

  function evaluateCandidateTransition(params: {
    transition: TransitionDef;
    compiled: CompiledStatechart;
    activeConfig: readonly StateId[];
    instanceState: FSMInstanceState;
    input: RequestTransitionInput;
    isDryRun: boolean;
    evalTx: number;
    nowUtcMs: number;
    ctx?: ContractExecutionContext;
  }): CandidateEvalResult {
    const {
      transition,
      compiled,
      activeConfig,
      instanceState,
      input,
      isDryRun,
      evalTx,
      nowUtcMs,
      ctx,
    } = params;
    const guard = compiled.guardMap.get(transition.guard_id)!;
    const region = getTransitionRegionKey(compiled, transition.from_state);
    const { exitSet } = computeTransitionExitSet(compiled, activeConfig, transition);

    // 1. Capability Gate
    const checkGuardCap =
      !isDryRun ||
      (Array.isArray(input.cap_token?.actions) &&
        input.cap_token.actions.includes('OC-CAP-FSM-TRANSITION-EXECUTE'));
    if (checkGuardCap) {
      try {
        authorizeFsmCapability({
          capToken: input.cap_token,
          requiredAction: guard.required_cap_action,
          targetCoord: instanceState.lattice_coord,
          evalTimeNs: input.eval_time_ns,
          evalTx,
          inputFrontier: input.revocation_frontier,
          ctx,
          options,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        return {
          passed: false,
          transition,
          regionKey: region.key,
          regionOrderIndex: region.orderIndex,
          exitSet,
          verifiedProofs: [],
          proofHashes: [],
          distinctStepSigners: [],
          attestationHashes: [],
          consumedNonceDigests: [],
          failureCode: 'E_FSM_UNAUTHORIZED_CAPABILITY',
          failureMessage: msg,
          missingProofKinds: [],
        };
      }
    }

    // 2. Proof Gate
    const proofOutcome = verifyGuardProofs({
      guard,
      proofReceipts: input.proof_receipts,
      subjectDigest: instanceState.subject_digest,
      latticeCoord: instanceState.lattice_coord,
      revocationFrontier: input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      ctx,
      options,
    });
    if (!proofOutcome.ok) {
      return {
        passed: false,
        transition,
        regionKey: region.key,
        regionOrderIndex: region.orderIndex,
        exitSet,
        verifiedProofs: proofOutcome.verifiedProofs,
        proofHashes: proofOutcome.verifiedHashes,
        distinctStepSigners: [],
        attestationHashes: [],
        consumedNonceDigests: [],
        failureCode: proofOutcome.errorCode!,
        failureMessage: proofOutcome.errorMessage!,
        missingProofKinds: proofOutcome.missingProofKinds,
      };
    }

    // 3. Quorum Gate
    const quorumOutcome = verifyGuardQuorum({
      guard,
      quorumAttestations: input.quorum_attestations,
      subjectDigest: instanceState.subject_digest,
      revocationFrontier: input.revocation_frontier,
      consumedQuorumNonces,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      ctx,
      options,
    });
    if (!quorumOutcome.ok) {
      return {
        passed: false,
        transition,
        regionKey: region.key,
        regionOrderIndex: region.orderIndex,
        exitSet,
        verifiedProofs: proofOutcome.verifiedProofs,
        proofHashes: proofOutcome.verifiedHashes,
        distinctStepSigners: quorumOutcome.distinctStepSigners,
        attestationHashes: quorumOutcome.attestationHashes,
        consumedNonceDigests: [],
        failureCode: 'E_FSM_QUORUM_INSUFFICIENT',
        failureMessage: quorumOutcome.errorMessage!,
        missingProofKinds: [],
      };
    }

    // 4. Pure GuardAST Evaluation (+ optional CustomGuardSpec)
    const existingSigners = instanceState.collected_signers ?? [];
    const cumulativeSet = new Set<string>(existingSigners);
    for (const s of quorumOutcome.distinctStepSigners) {
      cumulativeSet.add(s);
    }

    const snapshotAttrs = options?.getSnapshotAttributes
      ? options.getSnapshotAttributes(deepClone(instanceState))
      : {};

    const evalCtx: GuardEvalContext = {
      activeConfig,
      verifiedProofs: proofOutcome.verifiedProofs,
      collectedSigners: existingSigners,
      stepSigners: quorumOutcome.distinctStepSigners,
      cumulativeSigners: [...cumulativeSet].sort(compareUtf16),
      requiredQuorumM: instanceState.required_quorum_m ?? null,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      nowUtcMs,
      eventType: input.event_type,
      eventPayload: input.event_payload,
      snapshotAttrs,
      subjectEntityId: instanceState.subject_entity_id,
      seqNum: instanceState.current_seq_num,
    };

    try {
      const baseOk = evaluateGuardAst(guard.predicate_expr, evalCtx, MAX_CUSTOM_GUARD_STEPS);
      if (!baseOk) {
        return {
          passed: false,
          transition,
          regionKey: region.key,
          regionOrderIndex: region.orderIndex,
          exitSet,
          verifiedProofs: proofOutcome.verifiedProofs,
          proofHashes: proofOutcome.verifiedHashes,
          distinctStepSigners: quorumOutcome.distinctStepSigners,
          attestationHashes: quorumOutcome.attestationHashes,
          consumedNonceDigests: [],
          failureCode: 'E_FSM_GUARD_PREDICATE_FALSE',
          failureMessage: `Guard "${guard.guard_id}" predicate_expr evaluated to false`,
          missingProofKinds: [],
        };
      }

      if (guard.custom_guard_id !== null) {
        const customGuard = customGuards.get(guard.custom_guard_id);
        if (!customGuard) {
          return {
            passed: false,
            transition,
            regionKey: region.key,
            regionOrderIndex: region.orderIndex,
            exitSet,
            verifiedProofs: proofOutcome.verifiedProofs,
            proofHashes: proofOutcome.verifiedHashes,
            distinctStepSigners: quorumOutcome.distinctStepSigners,
            attestationHashes: quorumOutcome.attestationHashes,
            consumedNonceDigests: [],
            failureCode: 'E_FSM_GUARD_PREDICATE_FALSE',
            failureMessage: `Custom guard "${guard.custom_guard_id}" is not registered`,
            missingProofKinds: [],
          };
        }
        const customOk = evaluateGuardAst(
          customGuard.spec.guard_ast,
          evalCtx,
          customGuard.spec.max_eval_steps
        );
        if (!customOk) {
          return {
            passed: false,
            transition,
            regionKey: region.key,
            regionOrderIndex: region.orderIndex,
            exitSet,
            verifiedProofs: proofOutcome.verifiedProofs,
            proofHashes: proofOutcome.verifiedHashes,
            distinctStepSigners: quorumOutcome.distinctStepSigners,
            attestationHashes: quorumOutcome.attestationHashes,
            consumedNonceDigests: [],
            failureCode: 'E_FSM_GUARD_PREDICATE_FALSE',
            failureMessage: `Custom guard "${guard.custom_guard_id}" evaluated to false`,
            missingProofKinds: [],
          };
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return {
        passed: false,
        transition,
        regionKey: region.key,
        regionOrderIndex: region.orderIndex,
        exitSet,
        verifiedProofs: proofOutcome.verifiedProofs,
        proofHashes: proofOutcome.verifiedHashes,
        distinctStepSigners: quorumOutcome.distinctStepSigners,
        attestationHashes: quorumOutcome.attestationHashes,
        consumedNonceDigests: [],
        failureCode: 'E_FSM_GUARD_PREDICATE_FALSE',
        failureMessage: msg,
        missingProofKinds: [],
      };
    }

    return {
      passed: true,
      transition,
      regionKey: region.key,
      regionOrderIndex: region.orderIndex,
      exitSet,
      verifiedProofs: proofOutcome.verifiedProofs,
      proofHashes: proofOutcome.verifiedHashes,
      distinctStepSigners: quorumOutcome.distinctStepSigners,
      attestationHashes: quorumOutcome.attestationHashes,
      consumedNonceDigests: quorumOutcome.consumedNonceDigests,
      failureCode: null,
      failureMessage: null,
      missingProofKinds: [],
    };
  }

  function executeStep(
    input: RequestTransitionInput,
    isDryRun: boolean,
    ctx?: ContractExecutionContext
  ): {
    dryRunResult?: TransitionSimulationResult;
    receipt?: TransitionReceipt;
  } {
    const record = instances.get(input.instance_id);
    if (!record) {
      throwFsmError(
        'E_FSM_INSTANCE_NOT_FOUND',
        `FSM instance "${input.instance_id}" not found`
      );
    }

    const instanceState = record.currentState;
    const specRecord = specsByKey.get(
      specRegistryKey(instanceState.machine_id, instanceState.spec_digest)
    );
    if (!specRecord) {
      throwFsmError(
        'E_FSM_SPEC_NOT_VERIFIED',
        `StatechartSpec for instance "${input.instance_id}" is not verified`
      );
    }

    const compiled = specRecord.compiled;
    const evalTx = resolveEvalTx(input.pinned_tx_commit, ctx);
    const anchors = resolveTrustAnchors(options, input.revocation_frontier);
    const { nowUtcMs } = resolveEvalTimestamps({
      evalTimeNs: input.eval_time_ns,
      evalTx,
      ctx,
      revocationFrontier: anchors.revocationFrontier,
    });

    const actorPrincipal = authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: isDryRun ? 'OC-CAP-FSM-INSTANCE-READ' : 'OC-CAP-FSM-TRANSITION-EXECUTE',
      targetCoord: instanceState.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      inputFrontier: input.revocation_frontier,
      ctx,
      options,
    });

    if (isTerminalConfig(compiled, instanceState.active_config)) {
      if (isDryRun) {
        return {
          dryRunResult: {
            instance_id: input.instance_id,
            would_succeed: false,
            from_config: [...instanceState.active_config],
            predicted_to_config: [...instanceState.active_config],
            missing_proof_kinds: [],
            rejection_code: 'E_FSM_TERMINAL_STATE_LOCKED',
            simulated_receipt_digest: computeSimulationReceiptDigest({
              instance_id: input.instance_id,
              would_succeed: false,
              from_config: instanceState.active_config,
              predicted_to_config: instanceState.active_config,
              missing_proof_kinds: [],
              rejection_code: 'E_FSM_TERMINAL_STATE_LOCKED',
              eval_time_ns: input.eval_time_ns,
            }),
          },
        };
      }
      throwFsmError(
        'E_FSM_TERMINAL_STATE_LOCKED',
        `FSM instance "${input.instance_id}" is in TERMINAL configuration [${instanceState.active_config.join(', ')}]`
      );
    }

    if (input.expected_seq_num !== instanceState.current_seq_num) {
      throwFsmError(
        'E_FSM_CONCURRENT_MODIFICATION',
        `Expected seq_num ${input.expected_seq_num} does not match current_seq_num ${instanceState.current_seq_num}`
      );
    }

    const candidates = compiled.spec.transitions
      .filter(
        (t) =>
          t.event_type === input.event_type &&
          instanceState.active_config.includes(t.from_state)
      )
      .sort((a, b) => {
        if (b.priority !== a.priority) return b.priority - a.priority;
        const regA = getTransitionRegionKey(compiled, a.from_state);
        const regB = getTransitionRegionKey(compiled, b.from_state);
        if (regA.orderIndex !== regB.orderIndex) return regA.orderIndex - regB.orderIndex;
        return compareUtf16(a.transition_id, b.transition_id);
      });

    if (candidates.length === 0) {
      if (isDryRun) {
        return {
          dryRunResult: {
            instance_id: input.instance_id,
            would_succeed: false,
            from_config: [...instanceState.active_config],
            predicted_to_config: [...instanceState.active_config],
            missing_proof_kinds: [],
            rejection_code: 'E_FSM_NO_ENABLED_TRANSITION',
            simulated_receipt_digest: computeSimulationReceiptDigest({
              instance_id: input.instance_id,
              would_succeed: false,
              from_config: instanceState.active_config,
              predicted_to_config: instanceState.active_config,
              missing_proof_kinds: [],
              rejection_code: 'E_FSM_NO_ENABLED_TRANSITION',
              eval_time_ns: input.eval_time_ns,
            }),
          },
        };
      }
      throwFsmError(
        'E_FSM_NO_ENABLED_TRANSITION',
        `No transition enabled for event "${input.event_type}" from [${instanceState.active_config.join(', ')}]`
      );
    }

    const evalResults = candidates.map((transition) =>
      evaluateCandidateTransition({
        transition,
        compiled,
        activeConfig: instanceState.active_config,
        instanceState,
        input,
        isDryRun,
        evalTx,
        nowUtcMs,
        ctx,
      })
    );

    const passedResults = evalResults.filter((r) => r.passed);
    if (passedResults.length === 0) {
      const primaryFail = evalResults[0];
      const code = primaryFail.failureCode ?? 'E_FSM_GUARD_PREDICATE_FALSE';
      if (isDryRun) {
        return {
          dryRunResult: {
            instance_id: input.instance_id,
            would_succeed: false,
            from_config: [...instanceState.active_config],
            predicted_to_config: [...instanceState.active_config],
            missing_proof_kinds: primaryFail.missingProofKinds,
            rejection_code: code,
            simulated_receipt_digest: computeSimulationReceiptDigest({
              instance_id: input.instance_id,
              would_succeed: false,
              from_config: instanceState.active_config,
              predicted_to_config: instanceState.active_config,
              missing_proof_kinds: primaryFail.missingProofKinds,
              rejection_code: code,
              eval_time_ns: input.eval_time_ns,
            }),
          },
        };
      }

      emitEvent({
        event_id: 'OC-EVT-FSM-TRANSITION-REJECTED',
        emission_guarantee: 'at-least-once',
        payload: {
          instance_id: input.instance_id,
          event_type: input.event_type,
          guard_id: primaryFail.transition.guard_id,
          error_code: code,
        },
      });
      throwFsmError(code, primaryFail.failureMessage ?? 'Transition guard rejected');
    }

    // Select primary highest-priority enabled transition + compatible concurrent orthogonal transitions
    const selected: CandidateEvalResult[] = [];
    const occupiedRegions = new Set<string>();
    const claimedExitStates = new Set<StateId>();

    for (const res of passedResults) {
      if (selected.length === 0) {
        selected.push(res);
        occupiedRegions.add(res.regionKey);
        for (const s of res.exitSet) claimedExitStates.add(s);
        continue;
      }
      if (res.regionKey === '__root__' || occupiedRegions.has('__root__')) {
        continue;
      }
      if (occupiedRegions.has(res.regionKey)) {
        continue;
      }
      const exitConflict = res.exitSet.some((s) => claimedExitStates.has(s));
      if (exitConflict) {
        continue;
      }
      selected.push(res);
      occupiedRegions.add(res.regionKey);
      for (const s of res.exitSet) claimedExitStates.add(s);
    }

    // Canonical execution order: (region_index ASC, priority DESC, transition_id ASC)
    selected.sort((a, b) => {
      if (a.regionOrderIndex !== b.regionOrderIndex) return a.regionOrderIndex - b.regionOrderIndex;
      if (b.transition.priority !== a.transition.priority) return b.transition.priority - a.transition.priority;
      return compareUtf16(a.transition.transition_id, b.transition.transition_id);
    });

    const workingHistory = new Map(record.historyByComposite);
    const workingRetries = new Map(record.retryCounts);

    let nextConfig = [...instanceState.active_config];
    for (const sel of selected) {
      const t = sel.transition;
      const beforeKey = nextConfig.join('|');
      nextConfig = applyTransitionToConfig(compiled, nextConfig, t, workingHistory);
      const afterKey = nextConfig.join('|');
      if (t.max_retry_bound !== null && beforeKey === afterKey) {
        const count = (workingRetries.get(t.transition_id) ?? 0) + 1;
        if (count > t.max_retry_bound) {
          throwFsmError(
            'E_FSM_RTC_STEP_OVERFLOW',
            `Transition "${t.transition_id}" exceeded max_retry_bound (${t.max_retry_bound})`
          );
        }
        workingRetries.set(t.transition_id, count);
      } else {
        workingRetries.delete(t.transition_id);
      }
    }

    // Internal RTC completion micro-steps
    let microsteps = 0;
    while (true) {
      const internalCandidates = compiled.spec.transitions
        .filter((t) => {
          const ev = compiled.eventMap.get(t.event_type);
          return ev?.is_internal === true && nextConfig.includes(t.from_state);
        })
        .sort((a, b) => {
          if (b.priority !== a.priority) return b.priority - a.priority;
          return compareUtf16(a.transition_id, b.transition_id);
        });

      let firedInternal: CandidateEvalResult | null = null;
      for (const t of internalCandidates) {
        const evalRes = evaluateCandidateTransition({
          transition: t,
          compiled,
          activeConfig: nextConfig,
          instanceState,
          input,
          isDryRun,
          evalTx,
          nowUtcMs,
          ctx,
        });
        if (evalRes.passed) {
          firedInternal = evalRes;
          break;
        }
      }

      if (!firedInternal) break;
      microsteps += 1;
      if (microsteps > compiled.spec.max_rtc_microsteps) {
        throwFsmError(
          'E_FSM_RTC_STEP_OVERFLOW',
          `RTC internal completion exceeded max_rtc_microsteps (${compiled.spec.max_rtc_microsteps})`
        );
      }
      nextConfig = applyTransitionToConfig(
        compiled,
        nextConfig,
        firedInternal.transition,
        workingHistory
      );
    }

    if (isDryRun) {
      return {
        dryRunResult: {
          instance_id: input.instance_id,
          would_succeed: true,
          from_config: [...instanceState.active_config],
          predicted_to_config: nextConfig,
          missing_proof_kinds: [],
          rejection_code: null,
          simulated_receipt_digest: computeSimulationReceiptDigest({
            instance_id: input.instance_id,
            would_succeed: true,
            from_config: instanceState.active_config,
            predicted_to_config: nextConfig,
            missing_proof_kinds: [],
            rejection_code: null,
            eval_time_ns: input.eval_time_ns,
          }),
        },
      };
    }

    // Commit transition atomically to S02 and advance hash-chained TransitionReceipt ledger
    const primary = selected[0];
    const seqNum = instanceState.current_seq_num;
    const prevReceiptHash = deepClone(instanceState.head_receipt_hash);
    const fromConfig = [...instanceState.active_config];
    const eventDigest = computeEventDigest(input.event_type, input.event_payload);

    const proofHashList: ContentDigest[] = [];
    const seenProofUrns = new Set<string>();
    const attestationHashList: ContentDigest[] = [];
    const seenAttUrns = new Set<string>();
    const nextSigners = new Set<string>(instanceState.collected_signers ?? []);

    for (const sel of selected) {
      for (const h of sel.proofHashes) {
        const urn = formatContentDigestUrn(h);
        if (!seenProofUrns.has(urn)) {
          seenProofUrns.add(urn);
          proofHashList.push(deepClone(h));
        }
      }
      for (const h of sel.attestationHashes) {
        const urn = formatContentDigestUrn(h);
        if (!seenAttUrns.has(urn)) {
          seenAttUrns.add(urn);
          attestationHashList.push(deepClone(h));
        }
      }
      for (const s of sel.distinctStepSigners) {
        nextSigners.add(s);
      }
      for (const nd of sel.consumedNonceDigests) {
        consumedQuorumNonces.push(deepClone(nd));
      }
    }

    const sortedSigners = [...nextSigners].sort(compareUtf16);
    const guardEvalDigest = computeGuardEvaluationDigest({
      guard_id: primary.transition.guard_id,
      passed: true,
      eval_time_ns: input.eval_time_ns,
      proof_receipt_hashes: proofHashList,
      quorum_attestation_hashes: attestationHashList,
      collected_signers: sortedSigners,
    });

    const receiptId = `rcpt-fsm:${input.instance_id}:${seqNum}`;
    const txNodeId = `fsm-tx:${input.instance_id}:${seqNum}`;
    const instNodeId = `fsm-inst:${input.instance_id}`;

    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: txNodeId,
            node_kind: 'TransitionRecord',
            payload: toCanonicalAst({
              receipt_id: receiptId,
              instance_id: input.instance_id,
              machine_id: instanceState.machine_id,
              spec_digest: instanceState.spec_digest,
              seq_num: seqNum,
              prev_receipt_hash: prevReceiptHash,
              from_config: fromConfig,
              to_config: nextConfig,
              event_type: input.event_type,
              event_digest: eventDigest,
              guard_id: primary.transition.guard_id,
              guard_evaluation_digest: guardEvalDigest,
              eval_time_ns: input.eval_time_ns,
            }) as Record<string, unknown>,
            supersedes_assertion: null,
          },
        ],
        edges: [
          {
            edge_id: `fsm-binding:${input.instance_id}:${seqNum}`,
            edge_kind: 'FSMTransitionBinding',
            participants: {
              instance: [{ node_id: instNodeId, pinned_assertion_id: null }],
              transition: [{ node_id: txNodeId, pinned_assertion_id: null }],
            },
            attributes: toCanonicalAst({
              seq_num: seqNum,
              event_type: input.event_type,
              guard_id: primary.transition.guard_id,
            }) as Record<string, unknown>,
            supersedes_assertion: null,
          },
        ],
        valid_window: record.validWindow,
        lattice_coord: instanceState.lattice_coord,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextS02Nonce(`fsm-tx-${input.instance_id}-${seqNum}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    currentS02TxSeq = appendReceipt.tx_seq;
    txSeqByCommitUrn.set(
      formatContentDigestUrn(appendReceipt.tx_commit_hash),
      appendReceipt.tx_seq
    );

    const receiptBody: TransitionReceiptBody = {
      receipt_id: receiptId,
      machine_id: instanceState.machine_id,
      spec_digest: deepClone(instanceState.spec_digest),
      instance_id: input.instance_id,
      seq_num: seqNum,
      prev_receipt_hash: prevReceiptHash,
      from_config: fromConfig,
      to_config: nextConfig,
      event_type: input.event_type,
      event_digest: eventDigest,
      guard_id: primary.transition.guard_id,
      guard_evaluation_digest: guardEvalDigest,
      proof_receipt_hashes: proofHashList,
      quorum_attestation_hashes: attestationHashList,
      actor_principal: deepClone(actorPrincipal),
      cap_token_digest: deepClone(input.cap_token.token_digest),
      lattice_coord: deepClone(instanceState.lattice_coord),
      valid_window: deepClone(record.validWindow),
      eval_time_ns: input.eval_time_ns,
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
    };

    const receiptHash = computeTransitionReceiptHash(receiptBody);
    const fullReceipt: TransitionReceipt = {
      ...receiptBody,
      receipt_hash: receiptHash,
    };

    record.receipts.push(deepClone(fullReceipt));
    record.historyByComposite = workingHistory;
    record.retryCounts = workingRetries;
    record.currentState = {
      ...instanceState,
      active_config: nextConfig,
      current_seq_num: seqNum + 1,
      head_receipt_hash: deepClone(receiptHash),
      collected_signers: sortedSigners,
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
    };
    record.snapshots.push({
      seqNum: seqNum + 1,
      s02TxSeq: appendReceipt.tx_seq,
      state: deepClone(record.currentState),
    });

    emitEvent({
      event_id: 'OC-EVT-FSM-TRANSITION-COMMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(fullReceipt),
    });

    return { receipt: deepClone(fullReceipt) };
  }

  function RequestTransition(
    input: RequestTransitionInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt {
    const res = executeStep(input, false, ctx);
    return res.receipt!;
  }

  function SimulateTransition(
    input: RequestTransitionInput,
    ctx?: ContractExecutionContext
  ): TransitionSimulationResult {
    const res = executeStep(input, true, ctx);
    return res.dryRunResult!;
  }

  function GetInstanceState(
    input: GetInstanceStateRequest,
    ctx?: ContractExecutionContext
  ): FSMInstanceState {
    const record = instances.get(input.instance_id);
    if (!record) {
      throwFsmError(
        'E_FSM_INSTANCE_NOT_FOUND',
        `FSM instance "${input.instance_id}" not found`
      );
    }

    authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-FSM-INSTANCE-READ',
      targetCoord: record.currentState.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentS02TxSeq,
      ctx,
      options,
    });

    if (input.tx_time === 'LATEST') {
      return deepClone(record.currentState);
    }

    if (typeof input.tx_time !== 'number' || !Number.isFinite(input.tx_time) || input.tx_time < 0) {
      throwFsmError(
        'E_FSM_INSTANCE_NOT_FOUND',
        `Invalid historical tx_time "${String(input.tx_time)}"`
      );
    }

    const seqIdx = Math.floor(input.tx_time);
    if (seqIdx < record.snapshots.length) {
      return deepClone(record.snapshots[seqIdx].state);
    }

    // Fallback: match against S02 txSeq if caller passed S02 tx_seq
    let matched: InstanceSnapshotEntry | null = null;
    for (const snap of record.snapshots) {
      if (snap.s02TxSeq <= input.tx_time) {
        matched = snap;
      }
    }
    if (matched) {
      return deepClone(matched.state);
    }

    return deepClone(record.currentState);
  }

  function VerifyTransitionChain(
    input: VerifyTransitionChainRequest,
    ctx?: ContractExecutionContext
  ): ChainVerificationResult {
    const record = instances.get(input.instance_id);
    if (!record) {
      throwFsmError(
        'E_FSM_INSTANCE_NOT_FOUND',
        `FSM instance "${input.instance_id}" not found`
      );
    }

    authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-FSM-INSTANCE-READ',
      targetCoord: record.currentState.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentS02TxSeq,
      ctx,
      options,
    });

    const limit =
      input.tx_time === 'LATEST'
        ? record.receipts.length
        : Math.min(Math.max(0, Math.floor(input.tx_time)), record.receipts.length);

    let expectedPrevHash: ContentDigest = deepClone(GENESIS_HASH);

    for (let i = 0; i < limit; i++) {
      const receipt = record.receipts[i];
      if (!receipt || receipt.seq_num !== i) {
        throwFsmError(
          'E_FSM_LEDGER_CHAIN_BROKEN',
          `TransitionReceipt seq_num mismatch at index ${i} (got ${String(receipt?.seq_num)})`
        );
      }
      if (
        receipt.instance_id !== record.currentState.instance_id ||
        receipt.machine_id !== record.currentState.machine_id ||
        !contentDigestEquals(receipt.spec_digest, record.currentState.spec_digest)
      ) {
        throwFsmError(
          'E_FSM_LEDGER_CHAIN_BROKEN',
          `TransitionReceipt metadata mismatch at seq_num ${i}`
        );
      }
      if (!contentDigestEquals(receipt.prev_receipt_hash, expectedPrevHash)) {
        throwFsmError(
          'E_FSM_LEDGER_CHAIN_BROKEN',
          `TransitionReceipt prev_receipt_hash broken at seq_num ${i}`
        );
      }

      const { receipt_hash: storedHash, ...body } = receipt;
      const recomputedHash = computeTransitionReceiptHash(body);
      if (!contentDigestEquals(recomputedHash, storedHash)) {
        throwFsmError(
          'E_FSM_LEDGER_CHAIN_BROKEN',
          `TransitionReceipt receipt_hash digest verification failed at seq_num ${i}`
        );
      }

      // Cross-verify persisted S02 TransitionRecord node integrity
      try {
        const queryRes = store.QueryAt(
          {
            branch_id: 'trunk',
            tx_time: 'LATEST',
            valid_time_ns: receipt.valid_window.valid_from_ns,
            lattice_coord: receipt.lattice_coord,
            pattern: {
              node_kinds: ['TransitionRecord'],
              entity_ids: [`fsm-tx:${receipt.instance_id}:${i}`],
              include_inherited_lattice: false,
            },
            eval_time_ns: input.eval_time_ns,
            cap_token: resolveS02ReadToken(input.cap_token),
          },
          ctx
        );
        if (queryRes.nodes.length !== 1) {
          throw new Error(`Expected 1 S02 TransitionRecord for seq_num ${i}`);
        }
        const s02Payload = queryRes.nodes[0].payload;
        if (s02Payload.seq_num !== i || s02Payload.receipt_id !== receipt.receipt_id) {
          throw new Error(`S02 TransitionRecord payload mismatch at seq_num ${i}`);
        }
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_FSM_LEDGER_CHAIN_BROKEN') {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwFsmError('E_FSM_LEDGER_CHAIN_BROKEN', msg);
      }

      expectedPrevHash = storedHash;
    }

    if (
      input.tx_time === 'LATEST' &&
      !contentDigestEquals(expectedPrevHash, record.currentState.head_receipt_hash)
    ) {
      throwFsmError(
        'E_FSM_LEDGER_CHAIN_BROKEN',
        'Replayed chain head does not match instance head_receipt_hash'
      );
    }

    return {
      instance_id: input.instance_id,
      valid: true,
      verified_length: limit,
      head_receipt_hash: deepClone(expectedPrevHash),
    };
  }

  function RegisterCustomGuard(
    input: CustomGuardSpec,
    ctx?: ContractExecutionContext
  ): CustomGuardReceipt {
    if (!input || typeof input !== 'object') {
      throwFsmError('E_FSM_IMPURE_CUSTOM_GUARD', 'Missing CustomGuardSpec');
    }
    if (typeof input.custom_guard_id !== 'string' || input.custom_guard_id.length === 0) {
      throwFsmError('E_FSM_IMPURE_CUSTOM_GUARD', 'custom_guard_id must be non-empty');
    }

    authorizeFsmCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-FSM-GUARD-REGISTER',
      evalTx: currentS02TxSeq,
      ctx,
      options,
    });

    validatePureGuardAst(
      input.guard_ast,
      input.max_eval_steps,
      'E_FSM_IMPURE_CUSTOM_GUARD',
      input.declared_read_attributes
    );

    const guardDigest = computeCustomGuardDigest(input);
    const evalTimeNs = (ctx?.utcNowMs ?? 0) * 1_000_000;

    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `fsm-guard:${input.custom_guard_id}:${guardDigest.digest_hex}`,
            node_kind: 'CustomGuardSpec',
            payload: toCanonicalAst({
              custom_guard_id: input.custom_guard_id,
              semver: input.semver,
              guard_digest: guardDigest,
              max_eval_steps: input.max_eval_steps,
              declared_read_attributes: input.declared_read_attributes,
            }) as Record<string, unknown>,
            supersedes_assertion: null,
          },
        ],
        edges: [],
        valid_window: UNBOUNDED_VALID_WINDOW,
        lattice_coord: ALL_LATTICE_COORD,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextS02Nonce(`fsm-guard-${input.custom_guard_id}`),
        eval_time_ns: evalTimeNs,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    currentS02TxSeq = appendReceipt.tx_seq;
    txSeqByCommitUrn.set(
      formatContentDigestUrn(appendReceipt.tx_commit_hash),
      appendReceipt.tx_seq
    );

    const receipt: CustomGuardReceipt = {
      custom_guard_id: input.custom_guard_id,
      guard_digest: guardDigest,
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
    };

    customGuards.set(input.custom_guard_id, {
      spec: deepClone(input),
      receipt,
    });

    return deepClone(receipt);
  }

  return {
    RegisterStateMachine,
    VerifyStatechartModel,
    GetStateMachineSpec,
    InstantiateMachine,
    RequestTransition,
    SimulateTransition,
    GetInstanceState,
    VerifyTransitionChain,
    RegisterCustomGuard,
    getEvents(): readonly FsmEngineEvent[] {
      return [...events];
    },
    getTransitionReceipts(instanceId: InstanceId): readonly TransitionReceipt[] {
      const rec = instances.get(instanceId);
      return rec ? rec.receipts.map((r) => deepFreeze(deepClone(r))) : [];
    },
    getHypergraphStore(): HypergraphStore {
      return store;
    },
  };
}
