export {
  ALL_LATTICE_COORD,
  ALL_LATTICE_SCOPE,
  authorizeMemoryCapability,
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  resolveEvalTimestamps,
  resolveTrustAnchors,
  verifyMemoryProofReceipt,
  type ResolvedTrustAnchors,
} from './auth.js';

export {
  compareUtf16,
  computeEnvelopeDigest,
  computeErasureAttestationDigest,
  computePolicyDigest,
  computeRetrievalResultDigest,
  deepClone,
  deepFreeze,
  findPiiViolation,
  toCanonicalAst,
} from './canonical.js';

export {
  createSignedErasureAttestation,
  CryptoSlabStore,
  type EncryptedMemorySlab,
} from './crypto-slab.js';

export { createMemoryLedger } from './ledger.js';

export {
  createDefaultRevocationFrontier,
  ensureLifecycleSpecRegistered,
  instantiateMemoryLifecycleFsm,
  MEMORY_LIFECYCLE_MACHINE_ID,
  MEMORY_LIFECYCLE_SPEC,
  transitionMemoryLifecycleFsm,
} from './lifecycle-fsm.js';

export {
  detectMemoryPoisoning,
  extractAssertionValue,
  extractTopicKeys,
} from './poisoning.js';

export {
  computeScoreMicros,
  DEFAULT_DECAY_HALF_LIFE_NS,
  PINNED_SCORE_BONUS_MICROS,
} from './scoring.js';

export {
  throwMemoryError,
  type LatticeMatchContext,
  type MemoryLedger,
  type MemoryLedgerErrorCode,
  type MemoryLedgerEvent,
  type MemoryLedgerOptions,
  type MemoryRecordHistoryEntry,
  type PoisoningDetectionOutcome,
  type StoredMemoryRecord,
} from './types.js';
