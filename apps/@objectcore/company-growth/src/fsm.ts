import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  ContractExecutionContext,
  FSMEventSpec,
  GuardAST,
  ProofCarryingGuard,
  StatechartSpec,
  StateDef,
  TransitionDef,
  VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import type { CapabilityToken } from '@objectcore/tcb-contracts';
import { EXPERIENCE_FSM_ID, EXPERIENCE_FSM_SEMVER } from './types.js';

const ALWAYS_TRUE_GUARD_AST: GuardAST = {
  kind: 'CMP',
  op: 'EQ',
  left: 1,
  right: 1,
};

const STATES: StateDef[] = [
  {
    state_id: 'EXPERIMENT_DRAFT',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'BRLC_BRANCH_EVAL',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'DUAL_SURFACE_COMPILED',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'CLAIM_AND_EDGE_VERIFIED',
    kind: 'ATOMIC',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'CANARY_EXPERIMENT',
    kind: 'SAFE_REST',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
  {
    state_id: 'PUBLISHED_EXPERIENCE',
    kind: 'SAFE_REST',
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
    state_id: 'ARCHIVED_EXPERIENCE',
    kind: 'TERMINAL',
    parent_id: null,
    region_id: null,
    initial_child_id: null,
    entry_actions: [],
    exit_actions: [],
  },
];

const EVENTS: FSMEventSpec[] = [
  { event_type: 'FORK_EXPERIMENT_BRANCH', payload_schema_id: 'OC-SCHEMA-EXP-FORK@v1.0', is_internal: false },
  { event_type: 'ARCHIVE_DRAFT', payload_schema_id: 'OC-SCHEMA-EXP-ARCHIVE@v1.0', is_internal: false },
  { event_type: 'COMPILE_DUAL_SURFACE', payload_schema_id: 'OC-SCHEMA-EXP-COMPILE@v1.0', is_internal: false },
  { event_type: 'SYMBOLIC_VETO_ABORT', payload_schema_id: 'OC-SCHEMA-EXP-VETO@v1.0', is_internal: false },
  { event_type: 'VERIFY_CLAIMS_AND_EDGE', payload_schema_id: 'OC-SCHEMA-EXP-VERIFY@v1.0', is_internal: false },
  { event_type: 'VERIFICATION_FAILED', payload_schema_id: 'OC-SCHEMA-EXP-VERIFY-FAIL@v1.0', is_internal: false },
  { event_type: 'START_BRLC_CANARY', payload_schema_id: 'OC-SCHEMA-EXP-CANARY@v1.0', is_internal: false },
  { event_type: 'PROMOTE_EXPERIENCE', payload_schema_id: 'OC-SCHEMA-EXP-PROMOTE@v1.0', is_internal: false },
  { event_type: 'ROLLBACK_EXPERIMENT', payload_schema_id: 'OC-SCHEMA-EXP-ROLLBACK@v1.0', is_internal: false },
  { event_type: 'EVIDENCE_EXPIRED_REVERT', payload_schema_id: 'OC-SCHEMA-EXP-EXPIRED@v1.0', is_internal: false },
  { event_type: 'REVISE_EXPERIENCE', payload_schema_id: 'OC-SCHEMA-EXP-REVISE@v1.0', is_internal: false },
  { event_type: 'ARCHIVE_ROLLED_BACK', payload_schema_id: 'OC-SCHEMA-EXP-ARCHIVE@v1.0', is_internal: false },
];

const GUARDS: ProofCarryingGuard[] = [
  {
    guard_id: 'EXP-G01',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-EXP-EXPERIMENT',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G02',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-EXP-ARCHIVE',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G03',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'PARITY_CERT', predicate_id: 'OC-PROOF-SURFACE-PARITY' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-COMPILE',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G04',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-COUNTEREXAMPLE' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-EXPERIMENT',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G05',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-EVIDENCE' },
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-CLOSURE' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'DESIGN_A11Y', predicate_id: 'OC-PROOF-DESIGN-A11Y' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'EDGE_RENDER', predicate_id: 'OC-PROOF-EDGE-RENDER' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-VERIFY',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G06',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-COUNTEREXAMPLE' },
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-EDGE-COUNTEREXAMPLE' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-VERIFY',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G07',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-EVIDENCE' },
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-CLOSURE' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'PARITY_CERT', predicate_id: 'OC-PROOF-SURFACE-PARITY' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'AUTONOMY_POLICY', predicate_id: 'OC-PROOF-AUTONOMY-POLICY' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-PUBLISH',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G08',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-EVIDENCE' },
          { proof_kind: 'CLAIM_EVIDENCE', predicate_id: 'OC-PROOF-CLAIM-CLOSURE' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'CANARY_TELEMETRY', predicate_id: 'OC-PROOF-CANARY-TELEMETRY' },
        ],
      },
      {
        acceptable_proofs: [
          { proof_kind: 'AUTONOMY_POLICY', predicate_id: 'OC-PROOF-AUTONOMY-POLICY' },
          { proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-SIGNOFF-APPROVED' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-PUBLISH',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G09',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'ROLLBACK_TRIGGER', predicate_id: 'OC-PROOF-ROLLBACK-TRIGGER' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-ROLLBACK',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G10',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [
      {
        acceptable_proofs: [
          { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-COUNTEREXAMPLE' },
        ],
      },
    ],
    required_cap_action: 'OC-CAP-EXP-ROLLBACK',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G11',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-EXP-EXPERIMENT',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
  {
    guard_id: 'EXP-G12',
    predicate_expr: ALWAYS_TRUE_GUARD_AST,
    required_proofs: [],
    required_cap_action: 'OC-CAP-EXP-ARCHIVE',
    min_quorum: 0,
    max_proof_age_secs: null,
    custom_guard_id: null,
  },
];

const TRANSITIONS: TransitionDef[] = [
  {
    transition_id: 'EXP-T01',
    from_state: 'EXPERIMENT_DRAFT',
    event_type: 'FORK_EXPERIMENT_BRANCH',
    guard_id: 'EXP-G01',
    priority: 10,
    to_state: 'BRLC_BRANCH_EVAL',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T02',
    from_state: 'EXPERIMENT_DRAFT',
    event_type: 'ARCHIVE_DRAFT',
    guard_id: 'EXP-G02',
    priority: 20,
    to_state: 'ARCHIVED_EXPERIENCE',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T03',
    from_state: 'BRLC_BRANCH_EVAL',
    event_type: 'COMPILE_DUAL_SURFACE',
    guard_id: 'EXP-G03',
    priority: 10,
    to_state: 'DUAL_SURFACE_COMPILED',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T04',
    from_state: 'BRLC_BRANCH_EVAL',
    event_type: 'SYMBOLIC_VETO_ABORT',
    guard_id: 'EXP-G04',
    priority: 50,
    to_state: 'ARCHIVED_EXPERIENCE',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T05',
    from_state: 'DUAL_SURFACE_COMPILED',
    event_type: 'VERIFY_CLAIMS_AND_EDGE',
    guard_id: 'EXP-G05',
    priority: 10,
    to_state: 'CLAIM_AND_EDGE_VERIFIED',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T06',
    from_state: 'DUAL_SURFACE_COMPILED',
    event_type: 'VERIFICATION_FAILED',
    guard_id: 'EXP-G06',
    priority: 20,
    to_state: 'BRLC_BRANCH_EVAL',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: 8,
  },
  {
    transition_id: 'EXP-T07',
    from_state: 'CLAIM_AND_EDGE_VERIFIED',
    event_type: 'START_BRLC_CANARY',
    guard_id: 'EXP-G07',
    priority: 10,
    to_state: 'CANARY_EXPERIMENT',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T08',
    from_state: 'CANARY_EXPERIMENT',
    event_type: 'PROMOTE_EXPERIENCE',
    guard_id: 'EXP-G08',
    priority: 10,
    to_state: 'PUBLISHED_EXPERIENCE',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T09',
    from_state: 'CANARY_EXPERIMENT',
    event_type: 'ROLLBACK_EXPERIMENT',
    guard_id: 'EXP-G09',
    priority: 100,
    to_state: 'ROLLED_BACK',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T10',
    from_state: 'PUBLISHED_EXPERIENCE',
    event_type: 'EVIDENCE_EXPIRED_REVERT',
    guard_id: 'EXP-G10',
    priority: 100,
    to_state: 'ROLLED_BACK',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
  {
    transition_id: 'EXP-T11',
    from_state: 'ROLLED_BACK',
    event_type: 'REVISE_EXPERIENCE',
    guard_id: 'EXP-G11',
    priority: 10,
    to_state: 'BRLC_BRANCH_EVAL',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: 8,
  },
  {
    transition_id: 'EXP-T12',
    from_state: 'ROLLED_BACK',
    event_type: 'ARCHIVE_ROLLED_BACK',
    guard_id: 'EXP-G12',
    priority: 20,
    to_state: 'ARCHIVED_EXPERIENCE',
    kind: 'EXTERNAL',
    transition_actions: [],
    max_retry_bound: null,
  },
];

/** Canonical ExperiencePublishFSM (OC-FSM-EXPERIENCE) StatechartSpec per Spec 11 §5.2. */
export const EXPERIENCE_PUBLISH_FSM_SPEC: StatechartSpec = {
  machine_id: EXPERIENCE_FSM_ID,
  semver: EXPERIENCE_FSM_SEMVER,
  initial_state: 'EXPERIMENT_DRAFT',
  max_rtc_microsteps: 16,
  states: STATES,
  events: EVENTS,
  guards: GUARDS,
  transitions: TRANSITIONS,
};

/** Returns a fresh clone of the OC-FSM-EXPERIENCE StatechartSpec. */
export function createExperiencePublishFsmSpec(): StatechartSpec {
  return structuredClone(EXPERIENCE_PUBLISH_FSM_SPEC);
}

/** Registers and statically verifies OC-FSM-EXPERIENCE in S03 FsmEngine (idempotent if already registered). */
export function ensureExperienceFsmRegistered(
  fsmEngine: FsmEngine,
  capToken: CapabilityToken,
  evalTimeNs: number,
  ctx?: ContractExecutionContext
): VerifiedSpecReceipt {
  try {
    const existing = fsmEngine.GetStateMachineSpec(
      {
        machine_id: EXPERIENCE_FSM_ID,
        spec_digest: null,
        eval_time_ns: evalTimeNs,
        cap_token: capToken,
      },
      ctx
    );
    if (existing?.receipt) {
      return existing.receipt;
    }
  } catch {
    // Not registered yet; proceed with RegisterStateMachine
  }

  return fsmEngine.RegisterStateMachine(
    {
      spec: createExperiencePublishFsmSpec(),
      max_states_checked: 256,
      eval_time_ns: evalTimeNs,
      cap_token: capToken,
    },
    ctx
  );
}
