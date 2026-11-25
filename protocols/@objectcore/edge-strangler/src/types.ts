import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  ChainVerificationResult,
  ContractExecutionContext,
  TransitionReceipt,
} from '@objectcore/graph-contracts';
import type { IRRouteTable } from '@objectcore/ir-contracts';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { ParityProver } from '@objectcore/migration-parity';
import {
  ContractError,
  type AdvanceCohortInput,
  type CdcSyncBatchReceipt,
  type CompensationRecord,
  type CutoverCDCBatchSyncedEvent,
  type CutoverCohortPlan,
  type CutoverInitializedEvent,
  type CutoverLegacyDecommissionedEvent,
  type CutoverRolledBackEvent,
  type CutoverSessionState,
  type CutoverStageAdvancedEvent,
  type DecommissionAttestation,
  type DecommissionLegacyInput,
  type EvaluateShadowTrafficInput,
  type InitializeCutoverInput,
  type OcCtrCutover001Contract,
  type OcCtrCutover001ErrorCode,
  type OriginPointer,
  type RollbackAttestation,
  type ShadowEvalWindowReport,
  type SyncCdcDeltaInput,
  type TriggerRollbackInput,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';

export type CutoverErrorCode = OcCtrCutover001ErrorCode;

export type EdgeStranglerEvent =
  | CutoverInitializedEvent
  | CutoverStageAdvancedEvent
  | CutoverCDCBatchSyncedEvent
  | CutoverRolledBackEvent
  | CutoverLegacyDecommissionedEvent;

export const MAX_COHORT_PLAN_SIZE = 33;
export const MAX_ROLLBACK_LATENCY_MS = 1000;

export const CUTOVER_CAPABILITIES = {
  INIT: 'OC-CAP-CUTOVER-INIT',
  SHADOW: 'OC-CAP-CUTOVER-SHADOW',
  CDC_SYNC: 'OC-CAP-CUTOVER-CDC-SYNC',
  ADVANCE: 'OC-CAP-CUTOVER-ADVANCE',
  ROLLBACK: 'OC-CAP-CUTOVER-ROLLBACK',
  DECOMMISSION: 'OC-CAP-CUTOVER-DECOMMISSION',
} as const;

export interface DualOriginRoutingEntry {
  route_id: string;
  path_pattern: string;
  cohort_id: string | null;
  active_origin: OriginPointer;
}

export interface DualOriginRoutingTable {
  session_id: string;
  routing_epoch: number;
  active_origin_pointer: OriginPointer;
  legacy_origin_digest: ContentDigest;
  objectcore_origin_digest: ContentDigest;
  route_table: IRRouteTable;
  entries: DualOriginRoutingEntry[];
}

export interface ShadowTrafficMeasurement {
  samples_evaluated: number;
  shadow_parity_score: number;
  critical_diff_faults: number;
  cdc_lag_ms?: number;
}

export interface CohortSlaMetrics {
  cohort_index: number;
  cohort_id: string;
  p99_ms: number;
  error_5xx_rate: number;
  all_cohorts_sla_green?: boolean;
}

export interface TelemetryVerifierConfig {
  principal: PrincipalId;
  privateKeyPem: string;
  proposerPrincipalId?: string;
}

export interface RecordObjectCoreWriteInput {
  session_id: string;
  compensation_id: string;
  idempotency_key: string;
  cohort_id: string;
  entity_or_sink_ref: string;
  payload_digest: ContentDigest;
  occurred_at_utc_ms: number;
  now_tx: number;
  now_utc_ms: number;
  cap_token: CapabilityToken;
}

export interface CutoverOrchestratorOptions {
  /** Optional S03 FsmEngine managing CutoverFSM (OC-FSM-CUTOVER). */
  fsmEngine?: FsmEngine;
  /** Optional S08 MemoryLedger archiving decommission certificates and FSM receipts. */
  memoryLedger?: MemoryLedger;
  /** Optional S13 ParityProver verifying MigrationParityCertificates. */
  parityProver?: ParityProver;
  /** Optional CapabilityToken used when invoking an external S03 FsmEngine. */
  s03CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when invoking an external S08 MemoryLedger. */
  s08CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when invoking S13 verifyCertificateSignature. */
  s13CapToken?: CapabilityToken;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement for S20 capability checks. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional tenant identifier used when archiving to S08 MemoryLedger. */
  tenantId?: string;
  /** Optional signing identity used to mint signed CANARY_TELEMETRY ProofReceipts. */
  telemetryVerifier?: TelemetryVerifierConfig;
  /** Optional evaluator for live shadow traffic differential parity scoring. */
  evaluateShadow?: (params: {
    session: CutoverSessionState;
    cohortPlan: CutoverCohortPlan;
    routeTable: IRRouteTable;
    input: EvaluateShadowTrafficInput;
  }) => ShadowTrafficMeasurement;
  /** Optional SLA telemetry provider checked during cohort advancement. */
  getCohortSlaMetrics?: (params: {
    session: CutoverSessionState;
    cohortPlan: CutoverCohortPlan;
    targetEvent: string;
    input: AdvanceCohortInput;
  }) => CohortSlaMetrics;
  /** Optional override used in tests to simulate rollback pointer revert latency (ms). */
  measureRollbackLatencyMs?: () => number;
  /** Optional listener invoked synchronously on each emitted OC-EVT-CUTOVER-* event. */
  onEvent?: (event: EdgeStranglerEvent) => void;
  /** Optional RootKeySet fallback if trust anchors are shared externally. */
  rootKeySet?: RootKeySet;
  /** Optional RevocationFrontier fallback. */
  revocationFrontier?: RevocationFrontier;
  /** Optional dynamic provider for committed Merkle roots (e.g., new proof batches committed post-init). */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Optional dynamic provider for active RootKeySet. */
  getRootKeySet?: () => RootKeySet;
}

export interface CutoverOrchestrator extends OcCtrCutover001Contract {
  initializeCutover(
    input: InitializeCutoverInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState;
  evaluateShadowTraffic(
    input: EvaluateShadowTrafficInput,
    ctx?: ContractExecutionContext
  ): ShadowEvalWindowReport;
  syncCdcDelta(
    input: SyncCdcDeltaInput,
    ctx?: ContractExecutionContext
  ): CdcSyncBatchReceipt;
  advanceCohort(
    input: AdvanceCohortInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState;
  triggerRollback(
    input: TriggerRollbackInput,
    ctx?: ContractExecutionContext
  ): RollbackAttestation;
  decommissionLegacy(
    input: DecommissionLegacyInput,
    ctx?: ContractExecutionContext
  ): DecommissionAttestation;

  /** Records a post-cutover ObjectCore mutation into WriteCompensationQueue under split-brain lock enforcement. */
  recordObjectCoreWrite(
    input: RecordObjectCoreWriteInput,
    ctx?: ContractExecutionContext
  ): CompensationRecord;
  /** Marks a preserved compensation record as REPLAYED or ESCALATED_HMC after reconciliation. */
  reconcileCompensationRecord(params: {
    session_id: string;
    idempotency_key: string;
    status: 'REPLAYED' | 'ESCALATED_HMC';
  }): CompensationRecord;
  /** Returns an immutable snapshot of the current CutoverSessionState. */
  getSessionState(sessionId: string): CutoverSessionState;
  /** Returns the current DualOriginRoutingTable snapshot for a cutover session. */
  getRoutingTable(sessionId: string): DualOriginRoutingTable;
  /** Verifies the underlying S03 TransitionReceipt hash chain for a cutover session. */
  verifySessionTransitionChain(
    sessionId: string,
    evalTimeNs: number,
    capToken: CapabilityToken,
    ctx?: ContractExecutionContext
  ): ChainVerificationResult;
  /** Returns all TransitionReceipts committed for a session's CutoverFSM instance. */
  getTransitionReceipts(sessionId: string): readonly TransitionReceipt[];
  /** Returns all emitted OC-EVT-CUTOVER-* events in emission order. */
  getEvents(): readonly EdgeStranglerEvent[];
  /** Exposes the S03 FsmEngine backing CutoverFSM. */
  getFsmEngine(): FsmEngine;
  /** Exposes the S08 MemoryLedger used for decommission archival. */
  getMemoryLedger(): MemoryLedger;
  /** Exposes the S13 ParityProver used for certificate verification. */
  getParityProver(): ParityProver;
}

export function throwCutoverError(
  code: CutoverErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
