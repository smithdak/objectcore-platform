export {
  ALL_LATTICE_COORD,
  authorizeDecideCapability,
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  resolveEvalTimestamps,
  resolveTrustAnchors,
  type ResolvedTrustAnchors,
} from './auth.js';

export {
  BLAST_RADIUS_ORDER,
  createDefaultAutonomySnapshot,
  evaluateAutonomyPolicyLogic,
  recoverAutonomyThrottleLogic,
  reportCalibrationTelemetryLogic,
  TIER_ORDER,
} from './autonomy-governor.js';

export {
  compareUtf16,
  computeAutonomySnapshotDigest,
  computeCausalEvaluatorDigest,
  computeCausalModelDigest,
  computeCausalTraceDigest,
  computeDirectiveDigest,
  computeEvalReceiptDigest,
  computeInvariantDigest,
  computeSymbolicGateDigest,
  deepClone,
  deepFreeze,
  toCanonicalAst,
} from './canonical.js';

export {
  computeCausalDecisionLogic,
  validateCausalEvaluatorSpec,
  validateCausalModelPure,
  validatePiiFreeContext,
  verifySymbolicGateIntegrity,
} from './causal-engine.js';

export { createNeuroSymbolicEngine } from './engine.js';

export {
  compareLexicographicUtility,
  computeLexicographicUtility,
  evaluateSymbolicGateLogic,
  evaluateSymbolicInvariantOnCandidate,
  MAX_SOLVER_STEPS,
  validateSymbolicInvariant,
} from './symbolic-gate.js';

export {
  throwDecideError,
  type CausalEvaluatorRecord,
  type LexicographicUtility,
  type NeuroSymbolicEngine,
  type NeuroSymbolicEngineEvent,
  type NeuroSymbolicEngineOptions,
  type NeuroSymbolicErrorCode,
  type SymbolicInvariantRecord,
} from './types.js';
