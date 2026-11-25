import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import { contentDigestEquals } from '@objectcore/crypto-proofs';
import type {
  AutonomyGovernanceDecision,
  AutonomyStateSnapshot,
  CalibrationTelemetryInput,
  CausalEvalRegistrationReceipt,
  CausalModelCheckReport,
  ComputeCausalDecisionInput,
  EvaluateAutonomyInput,
  RankedDecisionDirective,
  RecoverAutonomyInput,
  RegisterCausalEvalInput,
  RegisterSymbolicInvariantInput,
  StructuralCausalModel,
  SymbolicGateInput,
  SymbolicGateResult,
  SymbolicInvariantReceipt,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext, ValidWindow } from '@objectcore/graph-contracts';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import type { CapabilityToken, ContentDigest, PrincipalId } from '@objectcore/tcb-contracts';
import { ALL_LATTICE_COORD, authorizeDecideCapability } from './auth.js';
import {
  evaluateAutonomyPolicyLogic,
  recoverAutonomyThrottleLogic,
  reportCalibrationTelemetryLogic,
} from './autonomy-governor.js';
import {
  computeCausalEvaluatorDigest,
  computeInvariantDigest,
  deepClone,
  deepFreeze,
  toCanonicalAst,
} from './canonical.js';
import {
  computeCausalDecisionLogic,
  validateCausalEvaluatorSpec,
  validateCausalModelPure,
} from './causal-engine.js';
import { evaluateSymbolicGateLogic, validateSymbolicInvariant } from './symbolic-gate.js';
import {
  throwDecideError,
  type CausalEvaluatorRecord,
  type NeuroSymbolicEngine,
  type NeuroSymbolicEngineEvent,
  type NeuroSymbolicEngineOptions,
  type SymbolicInvariantRecord,
} from './types.js';

const UNBOUNDED_VALID_WINDOW: ValidWindow = {
  valid_from_ns: Number.MIN_SAFE_INTEGER,
  valid_to_ns: null,
};

const S05_SYSTEM_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:neuro-symbolic-engine-s05',
  key_id: 'neuro-symbolic-s05-k1',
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
    token_id: 'tok-s05-internal-s02-bridge',
    issuer: S05_SYSTEM_PRINCIPAL,
    subject: S05_SYSTEM_PRINCIPAL,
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
    nonce: 's05-internal-bridge-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S05_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S05_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

/**
 * Instantiates the S05 Neuro-Symbolic Decision & Autonomy Governor Engine
 * implementing OC-CTR-DECIDE-001, OC-CTR-DECIDE-002, and OC-CTR-DECIDE-003.
 */
export function createNeuroSymbolicEngine(
  options?: NeuroSymbolicEngineOptions
): NeuroSymbolicEngine {
  const store: HypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const internalS02Token = createInternalS02CapToken();

  const invariantsById = new Map<string, SymbolicInvariantRecord>();
  const evaluatorsById = new Map<string, CausalEvaluatorRecord>();
  const autonomyStatesByPolicy = new Map<string, AutonomyStateSnapshot>();
  const consumedQuorumNonces: ContentDigest[] = [];
  const events: NeuroSymbolicEngineEvent[] = [];

  let s02NonceCounter = 0;

  function nextS02Nonce(prefix: string): string {
    s02NonceCounter += 1;
    return `${prefix}-${s02NonceCounter}`;
  }

  function resolveS02WriteToken(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s02CapToken) {
      return options.s02CapToken;
    }
    if (options?.hypergraphStore && callerToken.actions.includes('OC-CAP-GRAPH-WRITE')) {
      return callerToken;
    }
    return internalS02Token;
  }

  function emitEvent(event: NeuroSymbolicEngineEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    if (options?.onEvent) {
      options.onEvent(frozen);
    }
  }

  function EvaluateSymbolicGate(
    input: SymbolicGateInput,
    ctx?: ContractExecutionContext
  ): SymbolicGateResult {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-GATE',
      targetCoord: input.target_coord,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    const result = evaluateSymbolicGateLogic(input, options);

    if (result.vetoed_action_ids.length > 0) {
      emitEvent({
        event_id: 'OC-EVT-DECIDE-SYMBOLIC-VETO',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(result),
      });
    }

    if (input.fail_if_all_vetoed && result.admitted_actions.length === 0) {
      throwDecideError(
        'E_DECIDE_ALL_ACTIONS_VETOED',
        'All candidate actions were vetoed by the symbolic invariant gate'
      );
    }

    return result;
  }

  function RegisterSymbolicInvariant(
    input: RegisterSymbolicInvariantInput,
    ctx?: ContractExecutionContext
  ): SymbolicInvariantReceipt {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-POLICY-WRITE',
      requiredLatticeScope: input.invariant.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    validateSymbolicInvariant(input.invariant);
    const invariantDigest = computeInvariantDigest(input.invariant);

    const existing = invariantsById.get(input.invariant.invariant_id);
    if (existing && contentDigestEquals(existing.receipt.invariant_digest, invariantDigest)) {
      return deepClone(existing.receipt);
    }

    const clonedInvariant = deepClone(input.invariant);
    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `decide-invariant:${clonedInvariant.invariant_id}:${invariantDigest.digest_hex}`,
            node_kind: 'SymbolicVetoInvariant',
            payload: toCanonicalAst({
              invariant_id: clonedInvariant.invariant_id,
              dialect: clonedInvariant.dialect,
              invariant_digest: invariantDigest,
              author_principal_id: input.author_principal.id,
              invariant: clonedInvariant,
            }) as Record<string, unknown>,
            supersedes_assertion: existing?.receipt.invariant_digest ?? null,
          },
        ],
        edges: [],
        valid_window: UNBOUNDED_VALID_WINDOW,
        lattice_coord: ALL_LATTICE_COORD,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextS02Nonce(`decide-inv-${clonedInvariant.invariant_id}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    const receipt: SymbolicInvariantReceipt = {
      invariant_id: clonedInvariant.invariant_id,
      invariant_digest: invariantDigest,
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
    };

    invariantsById.set(clonedInvariant.invariant_id, {
      invariant: clonedInvariant,
      receipt: deepClone(receipt),
    });

    return receipt;
  }

  function ValidateCausalModel(
    input: StructuralCausalModel,
    _ctx?: ContractExecutionContext
  ): CausalModelCheckReport {
    return validateCausalModelPure(input);
  }

  function RegisterCausalEvaluator(
    input: RegisterCausalEvalInput,
    ctx?: ContractExecutionContext
  ): CausalEvalRegistrationReceipt {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-EVAL-REGISTER',
      targetCoord: ALL_LATTICE_COORD,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    validateCausalEvaluatorSpec(input);

    const evaluatorDigest = computeCausalEvaluatorDigest({
      evaluator_id: input.evaluator_id,
      semver: input.semver,
      estimator_kind: input.estimator_kind,
      requires_pii_free_context: input.requires_pii_free_context,
      max_eval_steps: input.max_eval_steps,
      author_principal: input.author_principal,
    });

    const existing = evaluatorsById.get(input.evaluator_id);
    if (existing && contentDigestEquals(existing.evaluator_digest, evaluatorDigest)) {
      return {
        evaluator_id: existing.evaluator_id,
        evaluator_digest: deepClone(existing.evaluator_digest),
        tx_commit_hash: deepClone(existing.tx_commit_hash),
      };
    }

    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `decide-eval:${input.evaluator_id}:${evaluatorDigest.digest_hex}`,
            node_kind: 'CausalEvaluator',
            payload: toCanonicalAst({
              registry_family: 'OC-REG-CAUSAL-EVAL',
              evaluator_id: input.evaluator_id,
              semver: input.semver,
              estimator_kind: input.estimator_kind,
              requires_pii_free_context: input.requires_pii_free_context,
              max_eval_steps: input.max_eval_steps,
              evaluator_digest: evaluatorDigest,
              author_principal_id: input.author_principal.id,
            }) as Record<string, unknown>,
            supersedes_assertion: existing?.evaluator_digest ?? null,
          },
        ],
        edges: [],
        valid_window: UNBOUNDED_VALID_WINDOW,
        lattice_coord: ALL_LATTICE_COORD,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextS02Nonce(`decide-eval-${input.evaluator_id}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    const record: CausalEvaluatorRecord = {
      evaluator_id: input.evaluator_id,
      semver: input.semver,
      estimator_kind: input.estimator_kind,
      requires_pii_free_context: input.requires_pii_free_context,
      max_eval_steps: input.max_eval_steps,
      evaluator_digest: evaluatorDigest,
      tx_commit_hash: deepClone(appendReceipt.tx_commit_hash),
    };
    evaluatorsById.set(input.evaluator_id, record);

    const receipt: CausalEvalRegistrationReceipt = {
      evaluator_id: record.evaluator_id,
      evaluator_digest: deepClone(record.evaluator_digest),
      tx_commit_hash: deepClone(record.tx_commit_hash),
    };

    emitEvent({
      event_id: 'OC-EVT-DECIDE-CAUSAL-EVAL-REGISTERED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(receipt),
    });

    return receipt;
  }

  function ComputeCausalDecision(
    input: ComputeCausalDecisionInput,
    ctx?: ContractExecutionContext
  ): RankedDecisionDirective {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-INFER',
      targetCoord: input.context.target_coord,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    const evaluator = evaluatorsById.get(input.evaluator_id);
    if (!evaluator) {
      throwDecideError(
        'E_DECIDE_EVALUATOR_NOT_FOUND',
        `Causal evaluator "${input.evaluator_id}" is not registered under OC-REG-CAUSAL-EVAL`
      );
    }

    const directive = computeCausalDecisionLogic(input, evaluator);

    emitEvent({
      event_id: 'OC-EVT-DECIDE-DIRECTIVE-EMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(directive),
    });

    return directive;
  }

  function ReportCalibrationTelemetry(
    input: CalibrationTelemetryInput,
    ctx?: ContractExecutionContext
  ): AutonomyStateSnapshot {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-TELEMETRY',
      requiredLatticeScope: input.policy.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      evalTx: input.eval_tx,
      ctx,
      options,
    });

    const { snapshot, throttleNotice } = reportCalibrationTelemetryLogic({
      input,
      priorState: autonomyStatesByPolicy.get(input.policy.policy_id),
    });

    autonomyStatesByPolicy.set(input.policy.policy_id, deepClone(snapshot));

    if (throttleNotice) {
      emitEvent({
        event_id: 'OC-EVT-DECIDE-AUTONOMY-THROTTLED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(throttleNotice),
      });
    }

    return snapshot;
  }

  function EvaluateAutonomyPolicy(
    input: EvaluateAutonomyInput,
    ctx?: ContractExecutionContext
  ): AutonomyGovernanceDecision {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-GOVERN',
      requiredLatticeScope: input.policy.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      evalTx: input.eval_tx,
      inputRootKeySet: input.root_key_set,
      inputFrontier: input.revocation_frontier,
      ctx,
      options,
    });

    const decision = evaluateAutonomyPolicyLogic({
      input,
      consumedQuorumNonces,
      ctx,
      onThrottle: (notice, throttledState) => {
        autonomyStatesByPolicy.set(input.policy.policy_id, deepClone(throttledState));
        emitEvent({
          event_id: 'OC-EVT-DECIDE-AUTONOMY-THROTTLED',
          emission_guarantee: 'exactly-once-ledger',
          payload: deepClone(notice),
        });
      },
    });

    autonomyStatesByPolicy.set(input.policy.policy_id, deepClone(decision.updated_state));
    return decision;
  }

  function RecoverAutonomyThrottle(
    input: RecoverAutonomyInput,
    ctx?: ContractExecutionContext
  ): AutonomyGovernanceDecision {
    authorizeDecideCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-DECIDE-GOVERN',
      requiredLatticeScope: input.policy.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      evalTx: input.eval_tx,
      inputRootKeySet: input.root_key_set,
      inputFrontier: input.revocation_frontier,
      ctx,
      options,
    });

    const decision = recoverAutonomyThrottleLogic({
      input,
      consumedQuorumNonces,
      ctx,
    });

    autonomyStatesByPolicy.set(input.policy.policy_id, deepClone(decision.updated_state));

    emitEvent({
      event_id: 'OC-EVT-DECIDE-AUTONOMY-RECOVERED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(decision),
    });

    return decision;
  }

  return {
    EvaluateSymbolicGate,
    RegisterSymbolicInvariant,
    ComputeCausalDecision,
    ValidateCausalModel,
    RegisterCausalEvaluator,
    EvaluateAutonomyPolicy,
    ReportCalibrationTelemetry,
    RecoverAutonomyThrottle,
    getEvents: () => events.slice(),
    getRegisteredInvariants: () =>
      Array.from(invariantsById.values()).map((r) => deepClone(r)),
    getRegisteredEvaluators: () =>
      Array.from(evaluatorsById.values()).map((r) => deepClone(r)),
    getAutonomyState: (policyId: string) => {
      const s = autonomyStatesByPolicy.get(policyId);
      return s ? deepClone(s) : undefined;
    },
    getHypergraphStore: () => store,
  };
}
