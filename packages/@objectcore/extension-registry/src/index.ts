export {
  assertValidExtensionFamily,
  authorizeExtensionCapability,
  GLOBAL_LATTICE_SCOPE,
  verifyAdmissionReceiptForHotSwap,
  verifyExtensionManifestAndSignature,
  verifyProofBundleForExtension,
} from './auth.js';

export {
  compareUtf16,
  computeExtensionManifestDigest,
  computeHotSwapStateDigest,
  deepClone,
  isL0ExtensionId,
  isL0Target,
  toCanonicalAst,
} from './canonical.js';

export {
  checkExtensionCompatibilityImpl,
  compareSemver,
  parseSemver,
  validateBidirectionalCodec,
} from './compatibility.js';

export { createExtensionRegistry } from './registry.js';

export {
  throwExtensionError,
  type ExtensionErrorCode,
  type ExtensionRegistry,
  type ExtensionRegistryEvent,
  type ExtensionRegistryOptions,
  type ParsedSemver,
} from './types.js';
