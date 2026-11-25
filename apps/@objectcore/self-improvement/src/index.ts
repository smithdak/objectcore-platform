export {
  authorizeImprovementCapability,
  DEFAULT_S26_RESOURCE_SCOPE,
  expandLatticeCoordToScope,
  GLOBAL_LATTICE_SCOPE,
  resolveEvalTimestamps,
  resolveImprovementTrustAnchors,
  type ResolvedImprovementTrustAnchors,
} from './auth.js';

export {
  computeBranchProposalDigest,
  computeObservationBatchDigest,
  deepClone,
  toCanonicalAst,
  type ImprovementBranchProposalBody,
  type TelemetryObservationBatchBody,
} from './canonical.js';

export {
  classifyProposalBoundaryViolation,
  detectBudgetSelfModificationInBranchInput,
  detectL0TargetInBranchInput,
} from './guards.js';

export { createSelfImprovementLoop } from './loop.js';

export {
  TcbBoundaryVetoError,
  throwImpError,
  type SelfImprovementErrorCode,
  type SelfImprovementEvent,
  type SelfImprovementLoop,
  type SelfImprovementLoopOptions,
} from './types.js';
