export {
  AdapterSpiError,
  createSpiError,
  toAdapterError,
  type AdapterSpiErrorCode,
} from './errors.js';
export {
  validateConnectionSpec,
  validateScopeFilter,
  validateCaptureBaselineInput,
  validateCheckpoint,
  checkCheckpointMonotonicity,
  validateSnapshotCheckpointTransition,
  validateDeltaMonotonicity,
  type CheckpointMonotonicityResult,
} from './validation.js';
export {
  AuditZeroVendorLeakage,
  assertZeroVendorLeakage,
} from './leakage.js';
export {
  DEFAULT_CONFORMANCE_HARNESS,
  createConformanceHarness,
  RunConformanceSuite,
  runAdapterConformanceSuite,
  type RunAdapterConformanceOptions,
} from './conformance.js';
export {
  buildDeterministicReferenceBundle,
  ReferenceSpiAdapter,
} from './reference-adapter.js';
export {
  SPI_CONTRACT_SEMVER,
  SPI_CAPABILITIES,
  createDXPAdapterContract,
  wrapAdapterWithSpiGuards,
  createAdapterSpiHost,
  type AdapterSpiHostOptions,
  type AdapterSpiHost,
} from './host.js';
