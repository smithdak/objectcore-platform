import type { OcapProtocolServer } from '@objectcore/agent-ocap';
import {
  ContractError,
  type BoundedPromotionResult,
  type ImprovementBoundedPromotedEvent,
  type ImprovementBranchProposal,
  type ImprovementBranchProposedEvent,
  type ImprovementEscalatedToHmcEvent,
  type ImprovementProofVerifiedEvent,
  type ImprovementTcbBoundaryVetoedEvent,
  type ImprovementTelemetryObservedEvent,
  type ObserveTelemetryInput,
  type OcCtrImp001Contract,
  type OcCtrImp001ErrorCode,
  type ProposeImprovementInput,
  type ProveAndReplayInput,
  type SelfImprovementProofBundle,
  type TelemetryObservationBatch,
  type ExecutePromotionInput,
} from '@objectcore/company-contracts';
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type {
  AdmissionDecision,
  AdmissionRejection,
  CapabilityToken,
  ContentDigest,
  ContractExecutionContext,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type SelfImprovementErrorCode = OcCtrImp001ErrorCode;

export type SelfImprovementEvent =
  | ImprovementTelemetryObservedEvent
  | ImprovementBranchProposedEvent
  | ImprovementProofVerifiedEvent
  | ImprovementTcbBoundaryVetoedEvent
  | ImprovementBoundedPromotedEvent
  | ImprovementEscalatedToHmcEvent;

/**
 * Typed ContractError thrown when S01::AdmitSelfImprovement or an S26 boundary guard
 * rejects a proposal targeting Layer 0 or attempting budget self-escalation.
 */
export class TcbBoundaryVetoError extends ContractError {
  readonly rejection: AdmissionRejection | null;

  constructor(
    code: SelfImprovementErrorCode,
    message: string,
    rejection: AdmissionRejection | null = null,
    retryable = false
  ) {
    super(code, message, retryable);
    this.name = 'TcbBoundaryVetoError';
    this.rejection = rejection;
  }
}

export interface SelfImprovementLoopOptions {
  /** Shared S02 HypergraphStore instance (created internally if omitted). */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 ProductLatticeRegistry for hierarchical BRLC capability checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Shared S03 FsmEngine instance (created internally if omitted). */
  fsmEngine?: FsmEngine;
  /** Shared S04 ProofVerifier instance (created internally if omitted). */
  proofVerifier?: ProofVerifier;
  /** Shared S05 NeuroSymbolicEngine instance (created internally if omitted). */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Shared S08 MemoryLedger instance (created internally if omitted). */
  memoryLedger?: MemoryLedger;
  /** Shared S07 OcapProtocolServer instance (created internally if omitted). */
  ocapServer?: OcapProtocolServer;
  /** Shared S21 CompanyGovernanceService instance (created internally if omitted). */
  governanceService?: CompanyGovernanceService;
  /** Active RootKeySet used for capability, signature, and proof verification. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier used for capability and signature verification. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Authorized verifier principals per ProofKind. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic provider for active RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Dynamic provider for fresh RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement for S26 operations. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional BRLC axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Additional Layer-0 package names treated as immutable by S26 boundary guards. */
  l0PackageRegistry?: string[];
  /** Optional S04 read capability token used to verify assembled ProofBundles via VerifyProofBundle. */
  proofReadCapToken?: CapabilityToken;
  /** Optional S21 capability chain used when invoking CreateApprovalRequest during HMC escalation. */
  approvalCreateCapTokenChain?: CapabilityToken[];
  /** Enforce full S01 VerifyCapability even when RootKeySet is omitted on options. */
  requireTcbVerification?: boolean;
  /** If true, ExecuteBoundedPromotion throws E_IMP_HMC_ESCALATION_REQUIRED instead of returning ESCALATED_TO_HMC. */
  throwOnHmcEscalation?: boolean;
  /** Optional listener invoked synchronously when S26 emits OC-EVT-IMP-* events. */
  onEvent?: (event: SelfImprovementEvent) => void;
}

export interface SelfImprovementLoop extends OcCtrImp001Contract {
  ObserveOutcomeTelemetry(
    input: ObserveTelemetryInput,
    ctx?: ContractExecutionContext
  ): TelemetryObservationBatch;
  ProposeImprovementBranch(
    input: ProposeImprovementInput,
    ctx?: ContractExecutionContext
  ): ImprovementBranchProposal;
  ProveAndReplayCandidate(
    input: ProveAndReplayInput,
    ctx?: ContractExecutionContext
  ): SelfImprovementProofBundle;
  ExecuteBoundedPromotion(
    input: ExecutePromotionInput,
    ctx?: ContractExecutionContext
  ): BoundedPromotionResult;
  /** Returns all emitted OC-EVT-IMP-* ledger/telemetry events in emission order. */
  getEvents(): readonly SelfImprovementEvent[];
  /** Returns all S01::AdmitSelfImprovement decisions observed by this loop. */
  getAdmissionDecisions(): readonly AdmissionDecision[];
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
  /** Exposes the underlying S03 FsmEngine instance. */
  getFsmEngine(): FsmEngine;
  /** Exposes the underlying S04 ProofVerifier instance. */
  getProofVerifier(): ProofVerifier;
  /** Exposes the underlying S05 NeuroSymbolicEngine instance. */
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
  /** Exposes the underlying S08 MemoryLedger instance. */
  getMemoryLedger(): MemoryLedger;
  /** Exposes the underlying S07 OcapProtocolServer instance. */
  getOcapServer(): OcapProtocolServer;
  /** Exposes the underlying S21 CompanyGovernanceService instance. */
  getGovernanceService(): CompanyGovernanceService;
}

/** Throw a typed ContractError with an OC-CTR-IMP-001 error code. */
export function throwImpError(
  code: SelfImprovementErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
