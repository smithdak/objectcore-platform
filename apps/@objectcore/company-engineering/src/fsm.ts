import {
  type ContractExecutionContext,
  type FSMEventSpec,
  type GuardAST,
  type ProofCarryingGuard,
  type StatechartSpec,
  type StateDef,
  type TransitionDef,
  type VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type { CapabilityToken } from '@objectcore/tcb-contracts';
import { getErrorCode, throwEngError } from './types.js';

export const ENGINEERING_FSM_MACHINE_ID = 'OC-FSM-ENGINEERING';
export const ENGINEERING_FSM_SEMVER = '1.0.0';

const TRUE_GUARD_AST: GuardAST = { kind: 'AND', operands: [] };

const STATES: StateDef[] = [
  {
    state_id: 'PROPOSED',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'SPEC_BRANCH',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'PARALLEL_IMPLEMENT',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'PROOF_VERIFY',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'DOGFOOD_SHADOW',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'GATE_CHECK',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'PROMOTED',
    kind: 'TERMINAL',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'ROLLED_BACK',
    kind: 'SAFE_REST',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'ABANDONED',
    kind: 'TERMINAL',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
];

const EVENTS: FSMEventSpec[] = [
  { event_type: 'FORK_SPEC_BRANCH', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'REJECT_PROPOSAL', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'DISPATCH_WORKSTREAMS', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'SUBMIT_FOR_PROOF', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'PROOFS_FAILED', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'PROOFS_PASSED', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'SHADOW_FAILED', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'SUBMIT_GATE_CHECK', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'GATE_REVISE', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'PROMOTE_RELEASE', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'ABORT_ROLLBACK', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'RETRY_FROM_ROLLBACK', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
  { event_type: 'ABANDON_CHANGE', payload_schema_id: 'OC-CTR-ENG-001', is_internal: false },
];

const GUARDS: ProofCarryingGuard[] = [
  {
    guard_id: 'GUARD-ENG-T01',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-ENG-BRANCH',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T02',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-COUNTEREXAMPLE' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-GOVERN',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T03',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-STRUCTURAL-SCHEMA' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-SCHEDULE',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T04',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-ENG-VERIFY',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T05',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-COUNTEREXAMPLE' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-VERIFY',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T06',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-STRUCTURAL-SCHEMA' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'MIGRATION_CODEC', predicate_id: 'OC-PROOF-MIGRATION-CODEC' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'FSM_STATIC', predicate_id: 'OC-PROOF-FSM-STATIC' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'TCB_FORMAL_SPEC', predicate_id: 'OC-PROOF-TCB-FORMAL' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-SHADOW',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T07',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-EDGE-COUNTEREXAMPLE' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-SHADOW',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T08',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'EDGE_RENDER', predicate_id: 'OC-PROOF-EDGE-RENDER' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'PARITY_CERT', predicate_id: 'OC-PROOF-SURFACE-PARITY' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-GATE',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T09',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-REJECTION' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-GOVERN',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T10',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'TCB_FORMAL_SPEC', predicate_id: 'OC-PROOF-TCB-FORMAL' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-PROOF-BUNDLE' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'AUTONOMY_POLICY', predicate_id: 'OC-PROOF-AUTONOMY-POLICY' },
          { proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-SIGNOFF-APPROVED' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-PROMOTE',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T11',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'ROLLBACK_TRIGGER', predicate_id: 'OC-PROOF-ROLLBACK-TRIGGER' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-ROLLBACK',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T12',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'CIRCUIT_BREAKER', predicate_id: 'OC-PROOF-CIRCUIT-BREAKER' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-ENG-ROLLBACK',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T13',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-ENG-BRANCH',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'GUARD-ENG-T14',
    predicate_expr: TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-ENG-GOVERN',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
];

const TRANSITIONS: TransitionDef[] = [
  {
    transition_id: 'ENG-T01',
    from_state: 'PROPOSED',
    event_type: 'FORK_SPEC_BRANCH',
    guard_id: 'GUARD-ENG-T01',
    priority: 10,
    to_state: 'SPEC_BRANCH',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T02',
    from_state: 'PROPOSED',
    event_type: 'REJECT_PROPOSAL',
    guard_id: 'GUARD-ENG-T02',
    priority: 20,
    to_state: 'ABANDONED',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T03',
    from_state: 'SPEC_BRANCH',
    event_type: 'DISPATCH_WORKSTREAMS',
    guard_id: 'GUARD-ENG-T03',
    priority: 10,
    to_state: 'PARALLEL_IMPLEMENT',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T04',
    from_state: 'PARALLEL_IMPLEMENT',
    event_type: 'SUBMIT_FOR_PROOF',
    guard_id: 'GUARD-ENG-T04',
    priority: 10,
    to_state: 'PROOF_VERIFY',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T05',
    from_state: 'PROOF_VERIFY',
    event_type: 'PROOFS_FAILED',
    guard_id: 'GUARD-ENG-T05',
    priority: 10,
    to_state: 'PARALLEL_IMPLEMENT',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: 8,
  },
  {
    transition_id: 'ENG-T06',
    from_state: 'PROOF_VERIFY',
    event_type: 'PROOFS_PASSED',
    guard_id: 'GUARD-ENG-T06',
    priority: 20,
    to_state: 'DOGFOOD_SHADOW',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T07',
    from_state: 'DOGFOOD_SHADOW',
    event_type: 'SHADOW_FAILED',
    guard_id: 'GUARD-ENG-T07',
    priority: 10,
    to_state: 'SPEC_BRANCH',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: 8,
  },
  {
    transition_id: 'ENG-T08',
    from_state: 'DOGFOOD_SHADOW',
    event_type: 'SUBMIT_GATE_CHECK',
    guard_id: 'GUARD-ENG-T08',
    priority: 20,
    to_state: 'GATE_CHECK',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T09',
    from_state: 'GATE_CHECK',
    event_type: 'GATE_REVISE',
    guard_id: 'GUARD-ENG-T09',
    priority: 10,
    to_state: 'SPEC_BRANCH',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: 8,
  },
  {
    transition_id: 'ENG-T10',
    from_state: 'GATE_CHECK',
    event_type: 'PROMOTE_RELEASE',
    guard_id: 'GUARD-ENG-T10',
    priority: 20,
    to_state: 'PROMOTED',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T11',
    from_state: 'DOGFOOD_SHADOW',
    event_type: 'ABORT_ROLLBACK',
    guard_id: 'GUARD-ENG-T11',
    priority: 100,
    to_state: 'ROLLED_BACK',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T12',
    from_state: 'GATE_CHECK',
    event_type: 'ABORT_ROLLBACK',
    guard_id: 'GUARD-ENG-T12',
    priority: 100,
    to_state: 'ROLLED_BACK',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'ENG-T13',
    from_state: 'ROLLED_BACK',
    event_type: 'RETRY_FROM_ROLLBACK',
    guard_id: 'GUARD-ENG-T13',
    priority: 10,
    to_state: 'SPEC_BRANCH',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: 8,
  },
  {
    transition_id: 'ENG-T14',
    from_state: 'ROLLED_BACK',
    event_type: 'ABANDON_CHANGE',
    guard_id: 'GUARD-ENG-T14',
    priority: 20,
    to_state: 'ABANDONED',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
];

/** Canonical EngineeringFSM (OC-FSM-ENGINEERING) statechart matching Spec 11 §4.2. */
export const ENGINEERING_FSM_SPEC: StatechartSpec = {
  machine_id: ENGINEERING_FSM_MACHINE_ID,
  semver: ENGINEERING_FSM_SEMVER,
  initial_state: 'PROPOSED',
  max_rtc_microsteps: 16,
  states: STATES,
  events: EVENTS,
  guards: GUARDS,
  transitions: TRANSITIONS,
};

/**
 * Ensures EngineeringFSM (OC-FSM-ENGINEERING) is statically verified and registered
 * on the given S03 FsmEngine, returning its VerifiedSpecReceipt.
 */
export function ensureEngineeringFsmRegistered(params: {
  fsmEngine: FsmEngine;
  registerCapToken: CapabilityToken;
  readCapToken: CapabilityToken;
  evalTimeNs: number;
  ctx?: ContractExecutionContext;
}): VerifiedSpecReceipt {
  const { fsmEngine, registerCapToken, readCapToken, evalTimeNs, ctx } = params;
  try {
    const existing = fsmEngine.GetStateMachineSpec(
      {
        machine_id: ENGINEERING_FSM_MACHINE_ID,
        spec_digest: null,
        eval_time_ns: evalTimeNs,
        cap_token: readCapToken,
      },
      ctx
    );
    return existing.receipt;
  } catch (err) {
    const code = getErrorCode(err);
    if (code && code !== 'E_FSM_SPEC_NOT_VERIFIED') {
      if (code === 'E_FSM_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', err instanceof Error ? err.message : String(err));
      }
    }
  }

  try {
    return fsmEngine.RegisterStateMachine(
      {
        spec: ENGINEERING_FSM_SPEC,
        max_states_checked: 1024,
        eval_time_ns: evalTimeNs,
        cap_token: registerCapToken,
      },
      ctx
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (getErrorCode(err) === 'E_FSM_UNAUTHORIZED_CAPABILITY') {
      throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
    }
    throwEngError(
      'E_ENG_INVALID_TRANSITION',
      `Failed to register EngineeringFSM (${ENGINEERING_FSM_MACHINE_ID}): ${msg}`
    );
  }
}
