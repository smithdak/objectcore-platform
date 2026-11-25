export {
  createWebComponentsUiAdapter,
  type WebComponentsExecutionContext,
  type WebComponentsUiAdapter,
  type WebComponentsUiAdapterOptions,
} from './adapter.js';
export {
  computeWcagContrastRatio,
  inspectElementInternalsA11y,
  type ElementInternalsA11yReport,
  type ElementInternalsDescriptor,
} from './a11y-internals.js';
export {
  canonicalSerialize,
  computeContentDigest,
  computeSha256Hex,
  containsPotentialPii,
  deriveCustomElementTag,
  escapeHtmlAttr,
  escapeHtmlText,
  validateCustomElementTag,
} from './canonical.js';
export {
  WEB_COMPONENTS_ADAPTER_ID,
  WEB_COMPONENTS_CONTRACT_ID,
  WEB_COMPONENTS_EXTENSION_FAMILY,
  WEB_COMPONENTS_REQUIRED_CAPABILITIES,
  createWebComponentsExtensionManifest,
  registerWebComponentsAdapterWithS14,
  type WebComponentsManifestParams,
} from './s14-registration.js';
export {
  compileDeclarativeShadowSurface,
  type CompiledDeclarativeShadowDocument,
  type RegisteredElementSlot,
} from './shadow-dom-compiler.js';
export type {
  A11yInternalsSnapshot,
  CustomElementRegistryReceipt,
  CustomElementSlotDefinition,
  DeclarativeShadowTree,
  OcCtrPlat004Contract,
  OcCtrPlat004ErrorCode,
  PlatformWebComponentRenderedEvent,
  ShadowRootMode,
  ShadowSurfaceRenderRequest,
  SurfaceTelemetryEnvelope,
  SurfaceTelemetryHookRequest,
} from '@objectcore/protocol-contracts';
