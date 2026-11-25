export {
  authorizeSurfaceCapability,
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  resolveSurfaceEvalTimestamps,
  resolveSurfaceTrustAnchors,
  type ResolvedSurfaceTrustAnchors,
} from './auth.js';

export {
  compareUtf16,
  computeAgentSurfaceDigest,
  computeCrossSurfaceParityProofDigest,
  computeHumanExperienceDigest,
  computePluginDigest,
  computeVerifiableArtifactDigest,
  createDefaultDualCompilerIdentity,
  deepClone,
  deepFreeze,
  digestKey,
  signCompilerDigest,
  sortContentDigests,
  toCanonicalAst,
  toCanonicalAstStrict,
  type DefaultDualCompilerIdentity,
} from './canonical.js';

export { createDualCompiler } from './compiler.js';

export {
  assertValidLatticeCoord,
  buildClaimGraphFromProjection,
  buildVerifiableArtifactIR,
  extractSingleSourceModel,
  isClaimNodeKind,
  isEvidenceNodeKind,
  validateProjectionAndDirective,
  type SingleSourceModel,
} from './extract.js';

export {
  throwSurfaceError,
  type AgentPluginEmitter,
  type AgentPluginEmitterResult,
  type DualCompiler,
  type DualCompilerErrorCode,
  type DualCompilerEvent,
  type DualCompilerOptions,
  type HumanPluginEmitter,
  type HumanPluginEmitterResult,
  type SurfacePluginRecord,
} from './types.js';
