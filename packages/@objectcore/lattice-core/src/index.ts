export { authorizeGraphOperation, type AuthorizeGraphInput, type LatticeTrustContext } from './auth.js';
export {
  canonicalizeMap,
  compareDigests,
  compareUtf16,
  computeGraphDigest,
  dedupAndSortDigests,
  digestKey,
  sortEdgeParticipants,
  sortProvenanceTraces,
  sortResolvedEdges,
  sortResolvedNodes,
  toCanonicalAst,
} from './canonical.js';
export { LatticeError, throwLatticeError, type LatticeErrorCode } from './errors.js';
export {
  decomposeCanonicalMap,
  escapeFieldSegment,
  formatFieldPath,
  isPlainCanonicalMap,
  isStrictSegmentPrefix,
  reconstructCanonicalMap,
  type DecomposedLeaf,
} from './overlay.js';
export {
  AXIS_TO_COORD_KEY,
  compileAxisPoset,
  coordEquals,
  createDefaultAxisPoset,
  ProductLatticeRegistry,
  UNIVERSAL_TOP,
  type CompiledAxisPoset,
} from './poset.js';
export {
  createLatticeResolver,
  type LatticeGraphEvent,
  type LatticeResolver,
  type LatticeResolverOptions,
} from './resolver.js';
