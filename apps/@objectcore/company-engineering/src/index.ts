export { createEngineeringTeamApp } from './app.js';

export {
  authorizeEngineeringCapability,
  buildEngineeringProofReceipt,
  buildExactLatticeScope,
  createDefaultEngineeringVerifierIdentity,
  createInternalBridgeToken,
  GLOBAL_LATTICE_SCOPE,
  resolveEvalTimestamps,
  resolveTrustAnchors,
  type EngineeringVerifierIdentity,
  type ResolvedEngineeringTrustAnchors,
} from './auth.js';

export {
  parseSemverMajor,
  verifyAndScheduleWorkstreamDag,
  verifySpecAndAdrAcyclicity,
  type DagScheduleResult,
} from './dag.js';

export {
  ENGINEERING_FSM_MACHINE_ID,
  ENGINEERING_FSM_SEMVER,
  ENGINEERING_FSM_SPEC,
  ensureEngineeringFsmRegistered,
} from './fsm.js';

export {
  DEFAULT_S23_RESOURCE_SCOPE,
  REQUIRED_PROMOTION_PROOF_KINDS,
  throwEngError,
  type EngineeringProposalState,
  type EngineeringTeamApp,
  type EngineeringTeamAppOptions,
  type EngineeringTeamErrorCode,
  type EngineeringTeamEvent,
} from './types.js';
