export {
  createVercelEdgeRuntimeAdapter,
  GLOBAL_LATTICE_SCOPE,
  resolveDirectiveLatticeScope,
} from './adapter.js';

export {
  assertEpochNotDrained,
  authorizeEdgeCapability,
  buildLatticeScopeFromCoord,
  DEFAULT_S19_RESOURCE_SCOPE,
  resolveEdgeEvalTimestamps,
  resolveEdgeTrustAnchors,
  validateEdgeDispatchDirective,
  verifyDirectiveParityProof,
} from './auth.js';

export {
  assertEdgeNfcString,
  buildPopAttestationMessage,
  bytesToHex,
  canonicalizeQueryParams,
  compareUtf16,
  createVercelEdgeExtensionManifest,
  deepClone,
  DEFAULT_VERCEL_EDGE_HOST_CONTRACT_ID,
  DEFAULT_VERCEL_EDGE_HOST_CONTRACT_SEMVER,
  hexToBytes,
  inferPreferredMode,
  normalizeEdgePath,
  normalizeHeaders,
  normalizeHttpMethod,
  requireWebCrypto,
  resolveWebCryptoPopKeys,
  serializeAgentSurface,
  serializeHumanSurface,
  sha256HexWebCrypto,
  signPopWebCrypto,
  toCanonicalAst,
  toWebCryptoArrayBuffer,
  VERCEL_EDGE_DEFAULT_CAPABILITIES,
  verifyPopWebCrypto,
} from './canonical.js';

export {
  isPlainObject,
  throwEdgeError,
  type EdgeCrypto,
  type EdgeCryptoKey,
  type EdgeExecutionContext,
  type EdgePassThroughResult,
  type EdgePopAlg,
  type EdgeProtocolBindings,
  type EdgeStreamDispatchBundle,
  type EdgeSubtleCrypto,
  type VercelEdgeErrorCode,
  type VercelEdgeRuntimeAdapter,
  type VercelEdgeRuntimeAdapterOptions,
} from './types.js';
