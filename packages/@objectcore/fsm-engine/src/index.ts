export {
  authorizeFsmCapability,
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  resolveEvalTimestamps,
  resolveTrustAnchors,
  verifyGuardProofs,
  verifyGuardQuorum,
  type ProofGateOutcome,
  type QuorumGateOutcome,
  type ResolvedTrustAnchors,
} from './auth.js';

export {
  compareUtf16,
  computeCustomGuardDigest,
  computeEventDigest,
  computeGuardEvaluationDigest,
  computeSimulationReceiptDigest,
  computeSpecDigest,
  computeTransitionReceiptHash,
  deepClone,
  deepFreeze,
  GENESIS_HASH,
  toCanonicalAst,
  type TransitionReceiptBody,
} from './canonical.js';

export { createFsmEngine } from './engine.js';

export {
  evaluateGuardAst,
  MAX_CUSTOM_GUARD_STEPS,
  staticEvaluateGuardAstInConfig,
  validatePureGuardAst,
  type GuardEvalContext,
  type StaticTriBool,
} from './guard-ast.js';

export {
  applyTransitionToConfig,
  compileAndValidateStructure,
  computeTransitionExitSet,
  DEFAULT_MAX_STATES_CHECKED,
  expandStateEntry,
  findLca,
  getLeafStates,
  getTransitionRegionKey,
  isRestConfig,
  isTerminalConfig,
  runStaticModelCheck,
  type CompiledStatechart,
} from './model-checker.js';

export {
  throwFsmError,
  type FsmEngine,
  type FsmEngineEvent,
  type FsmEngineOptions,
  type FsmErrorCode,
} from './types.js';
