export {
  ALL_LATTICE_SCOPE,
  authorizeCutoverCapability,
  buildSignedTelemetryProofReceipt,
  createInternalBridgeAuthority,
  mintSignedCapabilityToken,
  verifyCutoverProofReceipt,
  verifyCutoverQuorumAttestation,
  type InternalBridgeAuthority,
} from './auth.js';

export {
  compareUtf16,
  computeBatchDigest,
  computeDecommissionAttestationDigest,
  computeQueueDigest,
  computeRollbackAttestationDigest,
  deepClone,
  deepFreeze,
  joinLatticeScopes,
  toCanonicalAst,
} from './canonical.js';

export {
  CUTOVER_FSM_MACHINE_ID,
  CUTOVER_FSM_SPEC,
  ensureCutoverFsmRegistered,
  instantiateCutoverFsm,
  transitionCutoverFsm,
} from './cutover-fsm.js';

export { createCutoverOrchestrator } from './orchestrator.js';

export {
  CUTOVER_CAPABILITIES,
  MAX_COHORT_PLAN_SIZE,
  MAX_ROLLBACK_LATENCY_MS,
  throwCutoverError,
  type CohortSlaMetrics,
  type CutoverErrorCode,
  type CutoverOrchestrator,
  type CutoverOrchestratorOptions,
  type DualOriginRoutingEntry,
  type DualOriginRoutingTable,
  type EdgeStranglerEvent,
  type RecordObjectCoreWriteInput,
  type ShadowTrafficMeasurement,
  type TelemetryVerifierConfig,
} from './types.js';
