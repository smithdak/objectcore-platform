export {
  OC_CTR_PLAT_003_ERROR_CODES,
  OC_CTR_PLAT_003_EXTENSIBLE_STRUCTS,
  OC_CTR_PLAT_003_FIELD_DEFAULTS,
  OC_CTR_PLAT_003_METADATA,
  elideOcCtrPlat003Defaults,
  type OcCtrPlat003Contract,
  type OcCtrPlat003ErrorCode,
  type PlatformReactHydrationMismatchEvent,
  type ReactClientHydrationRequest,
  type ReactHydrationBindingResult,
  type ReactHydrationIslandSpec,
  type ReactHydrationMismatchEvent,
  type ReactRenderRequest,
  type ReactServerProjectionDescriptor,
  type ReactSlotBindingEntry,
  type ReactSlotBindingMap,
  type ReactSlotRegistryReceipt,
} from '@objectcore/protocol-contracts';

export { createReactUiAdapter } from './adapter.js';
export { authorizeRegisterCapability, OC_CAP_PLAT_UI_REGISTER } from './auth.js';
export {
  computeCanonicalIrBundleDigestHex,
  computeRegistryDigestHex,
  normalizeIrVersion,
  type ParsedIrVersion,
} from './canonical.js';
export {
  projectReactServerTreePure,
  validateAndNormalizeBindingMap,
} from './projection.js';
export {
  throwReactUiError,
  type ProjectedReactServerTree,
  type ReactA11yPreservationSnapshot,
  type ReactNodeRenderMode,
  type ReactProjectedNodeDescriptor,
  type ReactUiAdapter,
  type ReactUiAdapterErrorCode,
  type ReactUiAdapterOptions,
  type ReactUiExecutionContext,
} from './types.js';
