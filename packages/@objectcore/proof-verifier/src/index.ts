export {
  authorizeProofCapability,
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  resolveProofEvalTimestamps,
  resolveProofTrustAnchors,
  type ResolvedProofTrustAnchors,
} from './auth.js';

export {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  compareUtf16,
  computeCounterexampleBundleDigest,
  computeCounterexampleWitnessDigest,
  computeEdgeAttestationProbeDigest,
  computeEdgeRenderEnvelopeDigest,
  computeParityWitnessDigest,
  computeProofBundleDigest,
  computeProofRuleDigest,
  createDefaultProofVerifierIdentity,
  deepClone,
  signProofDigest,
  sortCounterexampleWitnesses,
  sortProofReceiptsCanonical,
  toCanonicalAst,
  type DefaultProofVerifierIdentity,
} from './canonical.js';

export { evaluateClaimClosureCore } from './claim-closure.js';

export {
  computeContrastRatioMilli,
  computeRelativeLuminance,
  parseSrgbHex,
} from './design-a11y.js';

export { MAX_PROOF_RULE_EVAL_STEPS, validateProofRuleAst } from './proof-rules.js';

export {
  throwProofError,
  type AllowedDesignTokenSet,
  type ClaimGraphQueryParams,
  type ClaimGraphSnapshot,
  type NegatesEdgeRecord,
  type ProofErrorCode,
  type ProofVerifier,
  type ProofVerifierEvent,
  type ProofVerifierOptions,
} from './types.js';

export { createProofVerifier } from './verifier.js';
