import type { FsmEngine } from '@objectcore/fsm-engine';
import type { LatticeCoord } from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import {
  ContractError,
  type AdjudicateQuarantineRequest,
  type CompactionReport,
  type ConfigureMemoryQuotaRequest,
  type ContractExecutionContext,
  type CryptoEraseExpiredRequest,
  type ErasureAttestation,
  type GetQuotaTelemetryRequest,
  type MemoryClass,
  type MemoryCryptoErasedEvent,
  type MemoryEntryQuarantinedEvent,
  type MemoryEntryStatus,
  type MemoryEntryWrittenEvent,
  type MemoryEnvelopeRef,
  type MemoryId,
  type MemoryQuarantineAdjudicatedEvent,
  type MemoryQuotaConfiguredEvent,
  type MemoryQuotaPolicy,
  type MemoryRetrievalResult,
  type MemoryStoreCompactedEvent,
  type OcCtrMem001Contract,
  type OcCtrMem001ErrorCode,
  type OcCtrMem002Contract,
  type OcCtrMem002ErrorCode,
  type QuarantineDossier,
  type QuarantineMemoryRequest,
  type QuarantineReason,
  type QuotaUtilizationReport,
  type RetrieveMemoriesRequest,
  type ScoreAndCompactRequest,
  type WriteMemoryEntryRequest,
  type WriteMemoryEntryResult,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import type { KernelSigningOptions } from '@objectcore/tcb-kernel';

export type MemoryLedgerErrorCode = OcCtrMem001ErrorCode | OcCtrMem002ErrorCode;

export type MemoryLedgerEvent =
  | MemoryQuotaConfiguredEvent
  | MemoryStoreCompactedEvent
  | MemoryCryptoErasedEvent
  | MemoryEntryWrittenEvent
  | MemoryEntryQuarantinedEvent
  | MemoryQuarantineAdjudicatedEvent;

export interface PoisoningDetectionOutcome {
  poisoned: boolean;
  reason?: QuarantineReason;
  contradictingDigests?: ContentDigest[];
}

export interface MemoryLedgerOptions {
  /** Optional S02 HypergraphStore backing persistence of MemoryEnvelopeRef, policies, and attestations. */
  hypergraphStore?: HypergraphStore;
  /** Optional S03 FsmEngine governing per-entry LifecycleFSM transitions. */
  fsmEngine?: FsmEngine;
  /** Optional S05 NeuroSymbolicEngine evaluating symbolic invariants on WriteMemoryEntry. */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional ProductLatticeRegistry for BRLC ancestor expansion & lattice refinement checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Optional CapabilityToken used when writing S02 assertions into an external HypergraphStore. */
  s02CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when invoking S03 FsmEngine operations. */
  s03CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when invoking S05 NeuroSymbolicEngine operations. */
  s05CapToken?: CapabilityToken;
  /** Active RootKeySet used by S01 VerifyCapability & VerifyProofReceipt. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier used by S01 VerifyCapability & VerifyProofReceipt. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which S01 ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Authorized verifier principals per ProofKind for S01 VerifyProofReceipt. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Optional dynamic provider for active RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Optional dynamic provider for fresh RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Optional dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Optional dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement passed to VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional axis specialization predicate (narrow <= wide) for lattice matching. */
  isAxisRefinedBy?: (axis: 'B' | 'R' | 'L' | 'C', narrow: string, wide: string) => boolean;
  /** Enforce full S01 verification even when trust roots were omitted. */
  requireTcbVerification?: boolean;
  /** Optional SYSTEM_KERNEL principal used to sign S01 ErasureAttestations. */
  kernelPrincipal?: PrincipalId;
  /** Optional signing key configuration for S01 ErasureAttestations. */
  kernelSigningOptions?: KernelSigningOptions;
  /** Optional listener invoked for emitted OC-EVT-MEM-* ledger events. */
  onEvent?: (event: MemoryLedgerEvent) => void;
  /** Optional threshold above which causal_utility_bps triggers STATISTICAL_POISON_ANOMALY (default: 50000). */
  poisoningAnomalyThresholdBps?: number;
  /** Optional custom poisoning/contradiction detector invoked on WriteMemoryEntry. */
  detectPoisoning?: (
    entry: WriteMemoryEntryRequest,
    existingActive: readonly MemoryEnvelopeRef[]
  ) => PoisoningDetectionOutcome;
  /** If true, throw E_MEM_POISONING_DETECTED after isolating a poisoned WriteMemoryEntry into QUARANTINED. */
  throwOnPoisoning?: boolean;
}

export interface MemoryRecordHistoryEntry {
  txSeq: number;
  status: MemoryEntryStatus;
}

export interface StoredMemoryRecord {
  envelope: MemoryEnvelopeRef;
  s02AssertionId: ContentDigest;
  createdTxSeq: number;
  requestDigest: ContentDigest;
  quarantineDossier: QuarantineDossier | null;
  quarantineReason: QuarantineReason | null;
  poisonConfirmed: boolean;
  topicKeys: readonly string[];
  claimId: string | null;
  assertionValue: unknown;
  contradictsMemoryId: string | null;
  history: MemoryRecordHistoryEntry[];
  erasureAttestation: ErasureAttestation | null;
}

export interface MemoryLedger extends OcCtrMem001Contract, OcCtrMem002Contract {
  ConfigureMemoryQuota(
    input: ConfigureMemoryQuotaRequest,
    ctx?: ContractExecutionContext
  ): MemoryQuotaPolicy;
  ScoreAndCompact(
    input: ScoreAndCompactRequest,
    ctx?: ContractExecutionContext
  ): CompactionReport;
  CryptoEraseExpired(
    input: CryptoEraseExpiredRequest,
    ctx?: ContractExecutionContext
  ): ErasureAttestation;
  GetQuotaTelemetry(
    input: GetQuotaTelemetryRequest,
    ctx?: ContractExecutionContext
  ): QuotaUtilizationReport;
  WriteMemoryEntry(
    input: WriteMemoryEntryRequest,
    ctx?: ContractExecutionContext
  ): WriteMemoryEntryResult;
  QuarantineMemoryEntry(
    input: QuarantineMemoryRequest,
    ctx?: ContractExecutionContext
  ): QuarantineDossier;
  AdjudicateQuarantine(
    input: AdjudicateQuarantineRequest,
    ctx?: ContractExecutionContext
  ): MemoryEnvelopeRef;
  RetrieveMemories(
    input: RetrieveMemoriesRequest,
    ctx?: ContractExecutionContext
  ): MemoryRetrievalResult;
  /** Returns all emitted OC-EVT-MEM-* events in commit/emission order. */
  getEvents(): readonly MemoryLedgerEvent[];
  /** Returns the current immutable MemoryEnvelopeRef for a memory_id, if present. */
  getEnvelope(memoryId: MemoryId): MemoryEnvelopeRef | undefined;
  /** Returns the governing MemoryQuotaPolicy for (tenantId, memoryClass, latticeScope), if configured. */
  getQuotaPolicy(
    tenantId: string,
    memoryClass: MemoryClass,
    latticeScope: LatticeScopeDescriptor
  ): MemoryQuotaPolicy | undefined;
  /** Returns true iff an active DEK still exists for the given key_slot_id. */
  hasActiveDek(keySlotId: string): boolean;
  /** Returns true iff an encrypted ciphertext slab still exists for the given key_slot_id. */
  hasCiphertextSlab(keySlotId: string): boolean;
  /** Returns all S01-signed ErasureAttestations emitted by this ledger. */
  getErasureAttestations(): readonly ErasureAttestation[];
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
  /** Exposes the underlying S03 FsmEngine instance. */
  getFsmEngine(): FsmEngine;
  /** Exposes the underlying S05 NeuroSymbolicEngine instance. */
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
}

export interface LatticeMatchContext {
  coord: LatticeCoord;
  scope: LatticeScopeDescriptor;
}

/** Throw a typed ContractError with an OC-CTR-MEM-* error code. */
export function throwMemoryError(
  code: MemoryLedgerErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
