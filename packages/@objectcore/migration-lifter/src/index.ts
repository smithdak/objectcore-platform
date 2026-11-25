export {
  ALL_LATTICE_COORD,
  ALL_LATTICE_SCOPE,
  authorizeLiftCapability,
  buildRequiredLatticeScopeFromCoord,
  createInternalBridgeCapToken,
  verifyAttestationSignature,
} from './auth.js';

export {
  compareUtf16,
  computeLiftDigest,
  computeSourceProvenanceDigest,
  convertContentDigestToIrDigest,
  convertIrDigestToContentDigest,
  deepClone,
  deepFreeze,
  makeDeterministicId,
  makeS02EdgeId,
  makeS02NodeId,
  toCanonicalValue,
} from './canonical.js';

export { createMigrationLifter } from './lifter.js';

export {
  createQuarantinedEffectArtifact,
  runStage1Decompose,
  type DroppedIRItem,
  type Stage1DecomposeResult,
} from './stage1-decompose.js';

export {
  runStage2Dedup,
  type DroppedStage2Item,
  type Stage2DedupResult,
} from './stage2-dedup.js';

export {
  commitAndResolveBranchAssertions,
  computeAxisLca,
  computeCoordLca,
  coordKey,
  inferAndRegisterBrlcContext,
  isPolicyDropped,
  joinCoords,
  type CommitAssertionsResult,
  type InferredBrlcContext,
} from './stage3-lattice.js';

export {
  runStage4Lower,
  type DroppedStage4Item,
  type Stage4LowerResult,
} from './stage4-lower.js';

export {
  buildLiftTraceMap,
  collectAllBundleIrNodeIds,
  computeTraceMapDigest,
  irBundleHashToContentDigest,
  verifyTraceCompletenessLogic,
  type DroppedRecord,
} from './trace.js';

export {
  throwLiftError,
  type BranchLiftState,
  type MigrationLifter,
  type MigrationLifterEvent,
  type MigrationLifterOptions,
  type PendingEdgeAssertion,
  type PendingNodeAssertion,
} from './types.js';
