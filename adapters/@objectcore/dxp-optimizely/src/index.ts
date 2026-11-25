export {
  OptimizelyDxpAdapterImpl,
  buildOptimizelyDefaultConfig,
  createOptimizelyDxpAdapter,
} from './adapter.js';
export {
  OPTIMIZELY_DEGRADATION_MODES,
  OptimizelyTransportFault,
  executeWithBoundedDegradation,
} from './degradation.js';
export {
  DEFAULT_OPTIMIZELY_DATASET,
  createBrokenRefOptimizelyDataset,
  createDefaultOptimizelyFixture,
} from './fixtures.js';
export {
  buildCheckpointDigest,
  editionToFidelityTier,
  editionToSourceSystemKind,
  makeBlobDigest,
  makeNodeId,
  partitionOptimizelyDataset,
  translateOptimizelyDatasetToIRBundle,
  translateSliceToIRBundle,
} from './translator.js';
export type {
  OptimizelyAccessControlPolicy,
  OptimizelyAdapterOptions,
  OptimizelyCommerceHook,
  OptimizelyContentAreaBlock,
  OptimizelyContentAreaSlot,
  OptimizelyContentChangeEvent,
  OptimizelyContentItem,
  OptimizelyContentType,
  OptimizelyDegradationPolicy,
  OptimizelyDeltaFetchResult,
  OptimizelyDxpAdapter,
  OptimizelyFindIndex,
  OptimizelyFormContainer,
  OptimizelyLanguageBranch,
  OptimizelyMediaItem,
  OptimizelyPropertyDefinition,
  OptimizelyRouteProbeResponse,
  OptimizelySiteDefinition,
  OptimizelySourceDataset,
  OptimizelySourceTransport,
  OptimizelyVersionStatus,
  OptimizelyVisitorGroup,
  OptimizelyVisitorGroupCriterion,
  PartitionedOptimizelyChunk,
} from './types.js';
