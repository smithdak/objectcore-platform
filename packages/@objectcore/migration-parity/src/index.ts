export {
  ALL_LATTICE_SCOPE,
  authorizeParityCapability,
  verifyParityWaiver,
  type WaiverVerificationOutcome,
} from './auth.js';

export {
  buildParityDiscrepancy,
  compareUtf16,
  computeBehavioralProofDigest,
  computeCertificateBodyDigest,
  computeDiscrepancyDigest,
  computeParityWaiverDigest,
  computePolicyDigest,
  computeRoutingProofDigest,
  computeSemanticProofDigest,
  createDefaultParityProverIdentity,
  deepClone,
  deepFreeze,
  deriveCertificateId,
  isSeverityWaivable,
  isValidDiscrepancySeverity,
  resolveParitySigningKey,
  SEVERITY_RANK,
  signParityDigest,
  sortDiscrepancies,
  toCanonicalAst,
  type DefaultParityProverIdentity,
} from './canonical.js';

export {
  detectRedirectCyclesTarjan,
  evaluateRoutingPlane,
} from './plane-routing.js';

export { evaluateSemanticPlane } from './plane-semantic.js';

export { evaluateBehavioralPlane } from './plane-behavior.js';

export { createParityProver } from './prover.js';

export {
  throwParityError,
  type BehaviorCellEvaluator,
  type BehaviorCellObservation,
  type BehavioralEvaluationResult,
  type EdgeRenderProbePair,
  type ParityProver,
  type ParityProverEvent,
  type ParityProverOptions,
  type RoutingEvaluationResult,
  type SemanticEvaluationResult,
} from './types.js';
