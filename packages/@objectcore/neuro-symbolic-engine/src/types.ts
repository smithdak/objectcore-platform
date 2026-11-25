import {
  ContractError,
  type AutonomyGovernanceDecision,
  type AutonomyStateSnapshot,
  type CalibrationTelemetryInput,
  type CausalDirectiveEmittedEvent,
  type CausalEvalRegistrationReceipt,
  type CausalEvaluatorRegisteredEvent,
  type CausalModelCheckReport,
  type ComputeCausalDecisionInput,
  type ContractExecutionContext,
  type EvaluateAutonomyInput,
  type OcCtrDecide001Contract,
  type OcCtrDecide001ErrorCode,
  type OcCtrDecide002Contract,
  type OcCtrDecide002ErrorCode,
  type OcCtrDecide003Contract,
  type OcCtrDecide003ErrorCode,
  type RankedDecisionDirective,
  type RecoverAutonomyInput,
  type RegisterCausalEvalInput,
  type RegisterSymbolicInvariantInput,
  type StructuralCausalModel,
  type SymbolicGateInput,
  type SymbolicGateResult,
  type SymbolicInvariantReceipt,
  type SymbolicInvariantVetoedEvent,
  type SymbolicVetoInvariant,
  type AutonomyThrottledEvent,
  type AutonomyRecoveredEvent,
} from '@objectcore/decision-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type {
  CapabilityToken,
  ContentDigest,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type NeuroSymbolicErrorCode =
  | OcCtrDecide001ErrorCode
  | OcCtrDecide002ErrorCode
  | OcCtrDecide003ErrorCode;

export type NeuroSymbolicEngineEvent =
  | SymbolicInvariantVetoedEvent
  | CausalDirectiveEmittedEvent
  | CausalEvaluatorRegisteredEvent
  | AutonomyThrottledEvent
  | AutonomyRecoveredEvent;

export interface SymbolicInvariantRecord {
  invariant: SymbolicVetoInvariant;
  receipt: SymbolicInvariantReceipt;
}

export interface CausalEvaluatorRecord {
  evaluator_id: string;
  semver: string;
  estimator_kind: 'DOUBLY_ROBUST' | 'CATE_UPLIFT' | 'THOMPSON_SEEDED';
  requires_pii_free_context: boolean;
  max_eval_steps: number;
  evaluator_digest: ContentDigest;
  tx_commit_hash: ContentDigest;
}

export interface LexicographicUtility {
  rankFlag: 0 | 1;
  utility: number;
}

export interface NeuroSymbolicEngineOptions {
  /** Optional S02 HypergraphStore backing persistence of invariants and causal evaluators. */
  hypergraphStore?: HypergraphStore;
  /** Optional CapabilityToken used when writing S02 assertions into an external HypergraphStore. */
  s02CapToken?: CapabilityToken;
  /** Optional ProductLatticeRegistry for BRLC ancestor expansion during capability checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Active RootKeySet used by S01 VerifyCapability & VerifyQuorumAttestation. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback used when an operation input does not carry one. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which S01 ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Authorized verifier principals per ProofKind. */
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
  /** Enforce full S01 verification even when trust roots were omitted. */
  requireTcbVerification?: boolean;
  /** Optional listener invoked for emitted OC-EVT-DECIDE-* events. */
  onEvent?: (event: NeuroSymbolicEngineEvent) => void;
}

export interface NeuroSymbolicEngine
  extends OcCtrDecide001Contract,
    OcCtrDecide002Contract,
    OcCtrDecide003Contract {
  EvaluateSymbolicGate(
    input: SymbolicGateInput,
    ctx?: ContractExecutionContext
  ): SymbolicGateResult;
  RegisterSymbolicInvariant(
    input: RegisterSymbolicInvariantInput,
    ctx?: ContractExecutionContext
  ): SymbolicInvariantReceipt;
  ComputeCausalDecision(
    input: ComputeCausalDecisionInput,
    ctx?: ContractExecutionContext
  ): RankedDecisionDirective;
  ValidateCausalModel(
    input: StructuralCausalModel,
    ctx?: ContractExecutionContext
  ): CausalModelCheckReport;
  RegisterCausalEvaluator(
    input: RegisterCausalEvalInput,
    ctx?: ContractExecutionContext
  ): CausalEvalRegistrationReceipt;
  EvaluateAutonomyPolicy(
    input: EvaluateAutonomyInput,
    ctx?: ContractExecutionContext
  ): AutonomyGovernanceDecision;
  ReportCalibrationTelemetry(
    input: CalibrationTelemetryInput,
    ctx?: ContractExecutionContext
  ): AutonomyStateSnapshot;
  RecoverAutonomyThrottle(
    input: RecoverAutonomyInput,
    ctx?: ContractExecutionContext
  ): AutonomyGovernanceDecision;
  /** Returns all emitted OC-EVT-DECIDE-* events in emission order. */
  getEvents(): readonly NeuroSymbolicEngineEvent[];
  /** Returns all registered symbolic invariants. */
  getRegisteredInvariants(): readonly SymbolicInvariantRecord[];
  /** Returns all registered causal evaluators under OC-REG-CAUSAL-EVAL. */
  getRegisteredEvaluators(): readonly CausalEvaluatorRecord[];
  /** Returns the latest autonomy state snapshot for a policy_id, if tracked. */
  getAutonomyState(policyId: string): AutonomyStateSnapshot | undefined;
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
}

/** Throw a typed ContractError with an OC-CTR-DECIDE-* error code. */
export function throwDecideError(
  code: NeuroSymbolicErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
