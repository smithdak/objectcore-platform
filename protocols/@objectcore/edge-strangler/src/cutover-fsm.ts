import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  ContractExecutionContext,
  GuardAST,
  InstanceId,
  LatticeCoord,
  StatechartSpec,
  TransitionReceipt,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  ProofReceipt,
  QuorumAttestation,
  RevocationFrontier,
} from '@objectcore/tcb-contracts';
import { deepClone } from './canonical.js';

export const CUTOVER_FSM_MACHINE_ID = 'OC-FSM-CUTOVER';

const ALWAYS_TRUE_AST: GuardAST = {
  kind: 'CMP',
  op: 'EQ',
  left: 1,
  right: 1,
};

function eventField(field: string): GuardAST {
  return {
    kind: 'SNAPSHOT_ATTR',
    attr: `event_payload.${field}`,
  };
}

/**
 * S03-certified CutoverFSM statechart specification (OC-FSM-CUTOVER, Spec 10 §7.1).
 * Static verification via S03::VerifyStatechartModel confirms zero deadlocks,
 * zero unbounded livelocks (CO-T03 max_retry_bound: 32), and 100% reachability.
 */
export const CUTOVER_FSM_SPEC: StatechartSpec = {
  machine_id: CUTOVER_FSM_MACHINE_ID,
  semver: '1.0.0',
  initial_state: 'PREFLIGHT',
  max_rtc_microsteps: 8,
  states: [
    {
      state_id: 'PREFLIGHT',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [],
      exit_actions: [],
    },
    {
      state_id: 'SHADOW_EVAL',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [
        {
          action_id: 'lock-preflight-parity-cert',
          kind: 'LOCK_SNAPSHOT',
          params: { stage: 'SHADOW_EVAL' },
        },
      ],
      exit_actions: [],
    },
    {
      state_id: 'CANARY_SLICE',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [
        {
          action_id: 'record-canary-proof-binding',
          kind: 'RECORD_PROOF_BINDING',
          params: { stage: 'CANARY_SLICE' },
        },
      ],
      exit_actions: [],
    },
    {
      state_id: 'FULL_CUTOVER',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [
        {
          action_id: 'record-full-cutover-binding',
          kind: 'RECORD_PROOF_BINDING',
          params: { stage: 'FULL_CUTOVER' },
        },
      ],
      exit_actions: [],
    },
    {
      state_id: 'LEGACY_DRAIN_READONLY',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [
        {
          action_id: 'emit-legacy-drain-entered',
          kind: 'EMIT_EVENT',
          params: { stage: 'LEGACY_DRAIN_READONLY' },
        },
      ],
      exit_actions: [],
    },
    {
      state_id: 'DECOMMISSIONED',
      kind: 'TERMINAL',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [
        {
          action_id: 'emit-decommissioned',
          kind: 'EMIT_EVENT',
          params: { stage: 'DECOMMISSIONED' },
        },
      ],
      exit_actions: [],
    },
    {
      state_id: 'ROLLED_BACK',
      kind: 'TERMINAL',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [
        {
          action_id: 'revert-pointer-on-rollback-entry',
          kind: 'POINTER_REVERT',
          params: { active_origin_pointer: 'LEGACY' },
        },
      ],
      exit_actions: [],
    },
  ],
  events: [
    {
      event_type: 'ENTER_SHADOW_EVAL',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-ENTER-SHADOW',
      is_internal: false,
    },
    {
      event_type: 'PROMOTE_TO_CANARY',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-PROMOTE-CANARY',
      is_internal: false,
    },
    {
      event_type: 'STEP_CANARY_COHORT',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-STEP-COHORT',
      is_internal: false,
    },
    {
      event_type: 'PROMOTE_FULL_CUTOVER',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-FULL-CUTOVER',
      is_internal: false,
    },
    {
      event_type: 'ENTER_LEGACY_DRAIN',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-LEGACY-DRAIN',
      is_internal: false,
    },
    {
      event_type: 'COMPLETE_DECOMMISSION',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-DECOMMISSION',
      is_internal: false,
    },
    {
      event_type: 'TRIGGER_ROLLBACK',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-ROLLBACK',
      is_internal: false,
    },
    {
      event_type: 'ABORT_PREFLIGHT',
      payload_schema_id: 'OC-SCHEMA-CUTOVER-ABORT-PREFLIGHT',
      is_internal: false,
    },
  ],
  guards: [
    {
      guard_id: 'guard-co-t01-enter-shadow',
      predicate_expr: {
        kind: 'AND',
        operands: [
          {
            kind: 'CMP',
            op: 'NEQ',
            left: eventField('verdict'),
            right: 'FAIL',
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('dual_origin_ready'),
            right: true,
          },
        ],
      },
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'PARITY_CERT',
              predicate_id: 'OC-PROOF-MIGRATION-PARITY',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t02-promote-canary',
      predicate_expr: {
        kind: 'AND',
        operands: [
          {
            kind: 'CMP',
            op: 'GTE',
            left: eventField('shadow_parity_score'),
            right: eventField('min_shadow_parity_score'),
          },
          {
            kind: 'CMP',
            op: 'LTE',
            left: eventField('cdc_lag_ms'),
            right: eventField('max_cdc_lag_ms'),
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('critical_diff_faults'),
            right: 0,
          },
        ],
      },
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'CANARY_TELEMETRY',
              predicate_id: 'OC-PROOF-CANARY-TELEMETRY',
            },
          ],
        },
        {
          acceptable_proofs: [
            {
              proof_kind: 'EDGE_RENDER',
              predicate_id: 'OC-PROOF-EDGE-RENDER',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t03-step-canary',
      predicate_expr: {
        kind: 'AND',
        operands: [
          {
            kind: 'CMP',
            op: 'LT',
            left: eventField('next_cohort_index'),
            right: eventField('total_cohorts'),
          },
          {
            kind: 'CMP',
            op: 'LTE',
            left: eventField('cohort_5xx_rate'),
            right: eventField('max_5xx_rate'),
          },
          {
            kind: 'CMP',
            op: 'LTE',
            left: eventField('cdc_lag_ms'),
            right: eventField('max_cdc_lag_ms'),
          },
        ],
      },
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'CANARY_TELEMETRY',
              predicate_id: 'OC-PROOF-CANARY-TELEMETRY',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t04-promote-full',
      predicate_expr: {
        kind: 'AND',
        operands: [
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('next_cohort_index'),
            right: eventField('total_cohorts'),
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('all_cohorts_sla_green'),
            right: true,
          },
          {
            kind: 'CMP',
            op: 'LTE',
            left: eventField('cdc_lag_ms'),
            right: eventField('max_cdc_lag_ms'),
          },
        ],
      },
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'CANARY_TELEMETRY',
              predicate_id: 'OC-PROOF-CANARY-TELEMETRY',
            },
          ],
        },
        {
          acceptable_proofs: [
            {
              proof_kind: 'EDGE_RENDER',
              predicate_id: 'OC-PROOF-EDGE-RENDER',
            },
          ],
        },
        {
          acceptable_proofs: [
            {
              proof_kind: 'SIGNOFF_ATTESTATION',
              predicate_id: 'OC-PROOF-SIGNOFF-APPROVED',
            },
            {
              proof_kind: 'AUTONOMY_POLICY',
              predicate_id: 'OC-PROOF-AUTONOMY-POLICY',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t05-enter-drain',
      predicate_expr: {
        kind: 'AND',
        operands: [
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('edge_routing_pct'),
            right: 100,
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('legacy_authoring_frozen'),
            right: true,
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('pending_cdc_events'),
            right: 0,
          },
        ],
      },
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'CANARY_TELEMETRY',
              predicate_id: 'OC-PROOF-CANARY-TELEMETRY',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t06-decommission',
      predicate_expr: {
        kind: 'AND',
        operands: [
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('s08_archive_receipt_verified'),
            right: true,
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('legacy_adapter_tokens_revoked'),
            right: true,
          },
          {
            kind: 'CMP',
            op: 'EQ',
            left: eventField('compensation_queue_empty'),
            right: true,
          },
        ],
      },
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'MIGRATION_CODEC',
              predicate_id: 'OC-PROOF-RETENTION-POLICY',
            },
          ],
        },
        {
          acceptable_proofs: [
            {
              proof_kind: 'SIGNOFF_ATTESTATION',
              predicate_id: 'OC-PROOF-SIGNOFF-APPROVED',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 1,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t07-09-rollback',
      predicate_expr: ALWAYS_TRUE_AST,
      required_proofs: [
        {
          acceptable_proofs: [
            {
              proof_kind: 'ROLLBACK_TRIGGER',
              predicate_id: 'OC-PROOF-ROLLBACK-TRIGGER',
            },
          ],
        },
      ],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-co-t10-abort-preflight',
      predicate_expr: ALWAYS_TRUE_AST,
      required_proofs: [],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
  ],
  transitions: [
    {
      transition_id: 'CO-T01',
      from_state: 'PREFLIGHT',
      event_type: 'ENTER_SHADOW_EVAL',
      guard_id: 'guard-co-t01-enter-shadow',
      priority: 10,
      to_state: 'SHADOW_EVAL',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T02',
      from_state: 'SHADOW_EVAL',
      event_type: 'PROMOTE_TO_CANARY',
      guard_id: 'guard-co-t02-promote-canary',
      priority: 10,
      to_state: 'CANARY_SLICE',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T03',
      from_state: 'CANARY_SLICE',
      event_type: 'STEP_CANARY_COHORT',
      guard_id: 'guard-co-t03-step-canary',
      priority: 10,
      to_state: 'CANARY_SLICE',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: 32,
    },
    {
      transition_id: 'CO-T04',
      from_state: 'CANARY_SLICE',
      event_type: 'PROMOTE_FULL_CUTOVER',
      guard_id: 'guard-co-t04-promote-full',
      priority: 20,
      to_state: 'FULL_CUTOVER',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T05',
      from_state: 'FULL_CUTOVER',
      event_type: 'ENTER_LEGACY_DRAIN',
      guard_id: 'guard-co-t05-enter-drain',
      priority: 10,
      to_state: 'LEGACY_DRAIN_READONLY',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T06',
      from_state: 'LEGACY_DRAIN_READONLY',
      event_type: 'COMPLETE_DECOMMISSION',
      guard_id: 'guard-co-t06-decommission',
      priority: 10,
      to_state: 'DECOMMISSIONED',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T07',
      from_state: 'SHADOW_EVAL',
      event_type: 'TRIGGER_ROLLBACK',
      guard_id: 'guard-co-t07-09-rollback',
      priority: 100,
      to_state: 'ROLLED_BACK',
      kind: 'EXTERNAL',
      transition_actions: [
        {
          action_id: 'co-t07-pointer-revert',
          kind: 'POINTER_REVERT',
          params: { target_origin: 'LEGACY' },
        },
      ],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T08',
      from_state: 'CANARY_SLICE',
      event_type: 'TRIGGER_ROLLBACK',
      guard_id: 'guard-co-t07-09-rollback',
      priority: 100,
      to_state: 'ROLLED_BACK',
      kind: 'EXTERNAL',
      transition_actions: [
        {
          action_id: 'co-t08-pointer-revert',
          kind: 'POINTER_REVERT',
          params: { target_origin: 'LEGACY' },
        },
      ],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T09',
      from_state: 'FULL_CUTOVER',
      event_type: 'TRIGGER_ROLLBACK',
      guard_id: 'guard-co-t07-09-rollback',
      priority: 100,
      to_state: 'ROLLED_BACK',
      kind: 'EXTERNAL',
      transition_actions: [
        {
          action_id: 'co-t09-pointer-revert',
          kind: 'POINTER_REVERT',
          params: { target_origin: 'LEGACY' },
        },
      ],
      max_retry_bound: null,
    },
    {
      transition_id: 'CO-T10',
      from_state: 'PREFLIGHT',
      event_type: 'ABORT_PREFLIGHT',
      guard_id: 'guard-co-t10-abort-preflight',
      priority: 100,
      to_state: 'ROLLED_BACK',
      kind: 'EXTERNAL',
      transition_actions: [
        {
          action_id: 'co-t10-pointer-revert',
          kind: 'POINTER_REVERT',
          params: { target_origin: 'LEGACY' },
        },
      ],
      max_retry_bound: null,
    },
  ],
};

export function ensureCutoverFsmRegistered(params: {
  fsmEngine: FsmEngine;
  capToken: CapabilityToken;
  evalTimeNs: number;
  ctx?: ContractExecutionContext;
}): ContentDigest {
  const { fsmEngine, capToken, evalTimeNs, ctx } = params;
  try {
    const existing = fsmEngine.GetStateMachineSpec(
      {
        machine_id: CUTOVER_FSM_MACHINE_ID,
        spec_digest: null,
        eval_time_ns: evalTimeNs,
        cap_token: capToken,
      },
      ctx
    );
    return existing.receipt.spec_digest;
  } catch {
    const receipt = fsmEngine.RegisterStateMachine(
      {
        spec: deepClone(CUTOVER_FSM_SPEC),
        max_states_checked: 64,
        eval_time_ns: evalTimeNs,
        cap_token: capToken,
      },
      ctx
    );
    return receipt.spec_digest;
  }
}

export function instantiateCutoverFsm(params: {
  fsmEngine: FsmEngine;
  specDigest: ContentDigest;
  sessionId: string;
  parityCertDigest: ContentDigest;
  latticeCoord: LatticeCoord;
  validWindow: ValidWindow;
  evalTimeNs: number;
  capToken: CapabilityToken;
  ctx?: ContractExecutionContext;
}): InstanceId {
  const instanceId = `cutover-fsm:${params.sessionId}`;
  params.fsmEngine.InstantiateMachine(
    {
      instance_id: instanceId,
      machine_id: CUTOVER_FSM_MACHINE_ID,
      spec_digest: params.specDigest,
      subject_entity_id: params.sessionId,
      subject_digest: params.parityCertDigest,
      lattice_coord: params.latticeCoord,
      valid_window: params.validWindow,
      required_quorum_m: null,
      eval_time_ns: params.evalTimeNs,
      cap_token: params.capToken,
    },
    params.ctx
  );
  return instanceId;
}

export function transitionCutoverFsm(params: {
  fsmEngine: FsmEngine;
  instanceId: InstanceId;
  expectedSeqNum: number;
  eventType: string;
  eventPayload: Record<string, unknown>;
  proofReceipts: ProofReceipt[];
  quorumAttestations: QuorumAttestation[];
  revocationFrontier: RevocationFrontier;
  evalTimeNs: number;
  capToken: CapabilityToken;
  ctx?: ContractExecutionContext;
}): TransitionReceipt {
  return params.fsmEngine.RequestTransition(
    {
      instance_id: params.instanceId,
      expected_seq_num: params.expectedSeqNum,
      event_type: params.eventType,
      event_payload: params.eventPayload,
      proof_receipts: params.proofReceipts,
      quorum_attestations: params.quorumAttestations,
      revocation_frontier: params.revocationFrontier,
      pinned_tx_commit: null,
      eval_time_ns: params.evalTimeNs,
      cap_token: params.capToken,
    },
    params.ctx
  );
}
