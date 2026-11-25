import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  ContractExecutionContext,
  InstanceId,
  LatticeCoord,
  StatechartSpec,
  TransitionReceipt,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type { MemoryId } from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  ProofReceipt,
  RevocationFrontier,
} from '@objectcore/tcb-contracts';
import { computeRevocationMerkleRoot, createDefaultKernelIdentity } from '@objectcore/tcb-kernel';

export const MEMORY_LIFECYCLE_MACHINE_ID = 'OC-FSM-MEM-LIFECYCLE';

const ALWAYS_TRUE_AST = {
  kind: 'CMP',
  op: 'EQ',
  left: 1,
  right: 1,
} as const;

export const MEMORY_LIFECYCLE_SPEC: StatechartSpec = {
  machine_id: MEMORY_LIFECYCLE_MACHINE_ID,
  semver: '1.0.0',
  initial_state: 'ACTIVE',
  max_rtc_microsteps: 8,
  states: [
    {
      state_id: 'ACTIVE',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [],
      exit_actions: [],
    },
    {
      state_id: 'QUARANTINED',
      kind: 'ATOMIC',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [],
      exit_actions: [],
    },
    {
      state_id: 'CRYPTO_ERASED',
      kind: 'TERMINAL',
      parent_id: null,
      region_id: null,
      initial_child_id: null,
      entry_actions: [],
      exit_actions: [],
    },
  ],
  events: [
    {
      event_type: 'MEM_QUARANTINE',
      payload_schema_id: 'OC-SCHEMA-MEM-QUARANTINE-EVT',
      is_internal: false,
    },
    {
      event_type: 'MEM_REINSTATE',
      payload_schema_id: 'OC-SCHEMA-MEM-REINSTATE-EVT',
      is_internal: false,
    },
    {
      event_type: 'MEM_CRYPTO_ERASE',
      payload_schema_id: 'OC-SCHEMA-MEM-ERASE-EVT',
      is_internal: false,
    },
  ],
  guards: [
    {
      guard_id: 'guard-mem-quarantine',
      predicate_expr: ALWAYS_TRUE_AST,
      required_proofs: [],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-mem-reinstate',
      predicate_expr: ALWAYS_TRUE_AST,
      required_proofs: [],
      required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
      min_quorum: 0,
      max_proof_age_secs: null,
      custom_guard_id: null,
    },
    {
      guard_id: 'guard-mem-erase',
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
      transition_id: 't-active-to-quarantined',
      from_state: 'ACTIVE',
      event_type: 'MEM_QUARANTINE',
      guard_id: 'guard-mem-quarantine',
      priority: 1,
      to_state: 'QUARANTINED',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 't-active-to-erased',
      from_state: 'ACTIVE',
      event_type: 'MEM_CRYPTO_ERASE',
      guard_id: 'guard-mem-erase',
      priority: 1,
      to_state: 'CRYPTO_ERASED',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 't-quarantined-to-active',
      from_state: 'QUARANTINED',
      event_type: 'MEM_REINSTATE',
      guard_id: 'guard-mem-reinstate',
      priority: 1,
      to_state: 'ACTIVE',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
    {
      transition_id: 't-quarantined-to-erased',
      from_state: 'QUARANTINED',
      event_type: 'MEM_CRYPTO_ERASE',
      guard_id: 'guard-mem-erase',
      priority: 1,
      to_state: 'CRYPTO_ERASED',
      kind: 'EXTERNAL',
      transition_actions: [],
      max_retry_bound: null,
    },
  ],
};

export function createDefaultRevocationFrontier(evalTimeNs: number): RevocationFrontier {
  const kernel = createDefaultKernelIdentity();
  const root = computeRevocationMerkleRoot([], 'blake3-256');
  return {
    frontier_epoch: 1,
    issued_at_tx: 0,
    issued_at_utc_ms: Math.floor(evalTimeNs / 1_000_000),
    max_staleness_ms: Number.MAX_SAFE_INTEGER,
    revoked_token_merkle_root: root,
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    frontier_digest: root,
    signer_principal: kernel.principal,
    signature: {
      sig_alg: 'ed25519',
      key_id: kernel.principal.key_id,
      key_epoch: kernel.principal.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

export function ensureLifecycleSpecRegistered(params: {
  fsmEngine: FsmEngine;
  capToken: CapabilityToken;
  evalTimeNs: number;
  ctx?: ContractExecutionContext;
}): ContentDigest {
  const { fsmEngine, capToken, evalTimeNs, ctx } = params;
  try {
    const existing = fsmEngine.GetStateMachineSpec(
      {
        machine_id: MEMORY_LIFECYCLE_MACHINE_ID,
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
        spec: MEMORY_LIFECYCLE_SPEC,
        max_states_checked: 64,
        eval_time_ns: evalTimeNs,
        cap_token: capToken,
      },
      ctx
    );
    return receipt.spec_digest;
  }
}

export function instantiateMemoryLifecycleFsm(params: {
  fsmEngine: FsmEngine;
  specDigest: ContentDigest;
  memoryId: MemoryId;
  envelopeDigest: ContentDigest;
  latticeCoord: LatticeCoord;
  validWindow: ValidWindow;
  evalTimeNs: number;
  capToken: CapabilityToken;
  ctx?: ContractExecutionContext;
}): InstanceId {
  const instanceId = `mem-fsm:${params.memoryId}`;
  params.fsmEngine.InstantiateMachine(
    {
      instance_id: instanceId,
      machine_id: MEMORY_LIFECYCLE_MACHINE_ID,
      spec_digest: params.specDigest,
      subject_entity_id: params.memoryId,
      subject_digest: params.envelopeDigest,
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

export function transitionMemoryLifecycleFsm(params: {
  fsmEngine: FsmEngine;
  instanceId: InstanceId;
  eventType: 'MEM_QUARANTINE' | 'MEM_REINSTATE' | 'MEM_CRYPTO_ERASE';
  eventPayload: Record<string, unknown>;
  proofReceipts: ProofReceipt[];
  revocationFrontier?: RevocationFrontier;
  evalTimeNs: number;
  capToken: CapabilityToken;
  ctx?: ContractExecutionContext;
}): TransitionReceipt {
  const state = params.fsmEngine.GetInstanceState(
    {
      instance_id: params.instanceId,
      tx_time: 'LATEST',
      eval_time_ns: params.evalTimeNs,
      cap_token: params.capToken,
    },
    params.ctx
  );

  return params.fsmEngine.RequestTransition(
    {
      instance_id: params.instanceId,
      expected_seq_num: state.current_seq_num,
      event_type: params.eventType,
      event_payload: params.eventPayload,
      proof_receipts: params.proofReceipts,
      quorum_attestations: [],
      revocation_frontier:
        params.revocationFrontier ?? createDefaultRevocationFrontier(params.evalTimeNs),
      pinned_tx_commit: null,
      eval_time_ns: params.evalTimeNs,
      cap_token: params.capToken,
    },
    params.ctx
  );
}
