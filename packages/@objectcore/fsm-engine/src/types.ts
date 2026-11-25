import {
  ContractError,
  type ChainVerificationResult,
  type ContractExecutionContext,
  type CustomGuardReceipt,
  type CustomGuardSpec,
  type FSMInstanceCreatedEvent,
  type FSMInstanceState,
  type FSMTransitionCommittedEvent,
  type FSMTransitionGuardRejectedEvent,
  type GetInstanceStateRequest,
  type GetStateMachineSpecRequest,
  type InstantiateMachineRequest,
  type InstanceId,
  type ModelCheckReport,
  type OcCtrFsm001Contract,
  type OcCtrFsm001ErrorCode,
  type OcCtrFsm002Contract,
  type OcCtrFsm002ErrorCode,
  type RegisterStateMachineRequest,
  type RequestTransitionInput,
  type StatechartSpec,
  type StateMachineModelCheckFailedEvent,
  type StateMachineRegisteredEvent,
  type TransitionReceipt,
  type TransitionSimulationResult,
  type VerifiedSpecReceipt,
  type VerifiedStatechartBundle,
  type VerifyTransitionChainRequest,
} from '@objectcore/graph-contracts';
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

export type FsmErrorCode = OcCtrFsm001ErrorCode | OcCtrFsm002ErrorCode;

export type FsmEngineEvent =
  | StateMachineRegisteredEvent
  | StateMachineModelCheckFailedEvent
  | FSMInstanceCreatedEvent
  | FSMTransitionCommittedEvent
  | FSMTransitionGuardRejectedEvent;

export interface FsmEngineOptions {
  /** Optional S02 HypergraphStore backing persistence of specs, instances, and TransitionReceipts. */
  hypergraphStore?: HypergraphStore;
  /** Optional CapabilityToken used when writing S02 assertions into an anchored external HypergraphStore. */
  s02CapToken?: CapabilityToken;
  /** Optional ProductLatticeRegistry for BRLC ancestor expansion during capability scope checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Active RootKeySet used by S01 VerifyCapability, VerifyProofReceipt, and VerifyQuorumAttestation. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback used when an operation input does not carry one. */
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
  /** Optional static snapshot attribute provider keyed by instance_id or subject_entity_id. */
  getSnapshotAttributes?: (instance: FSMInstanceState) => Record<string, unknown>;
  /** Enforce full S01 verification even when trust roots were omitted. */
  requireTcbVerification?: boolean;
  /** Optional listener invoked for emitted OC-EVT-FSM-* events. */
  onEvent?: (event: FsmEngineEvent) => void;
}

export interface FsmEngine extends OcCtrFsm001Contract, OcCtrFsm002Contract {
  RegisterStateMachine(
    input: RegisterStateMachineRequest,
    ctx?: ContractExecutionContext
  ): VerifiedSpecReceipt;
  VerifyStatechartModel(input: StatechartSpec, ctx?: ContractExecutionContext): ModelCheckReport;
  GetStateMachineSpec(
    input: GetStateMachineSpecRequest,
    ctx?: ContractExecutionContext
  ): VerifiedStatechartBundle;
  InstantiateMachine(
    input: InstantiateMachineRequest,
    ctx?: ContractExecutionContext
  ): FSMInstanceState;
  RequestTransition(
    input: RequestTransitionInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt;
  SimulateTransition(
    input: RequestTransitionInput,
    ctx?: ContractExecutionContext
  ): TransitionSimulationResult;
  GetInstanceState(
    input: GetInstanceStateRequest,
    ctx?: ContractExecutionContext
  ): FSMInstanceState;
  VerifyTransitionChain(
    input: VerifyTransitionChainRequest,
    ctx?: ContractExecutionContext
  ): ChainVerificationResult;
  RegisterCustomGuard(
    input: CustomGuardSpec,
    ctx?: ContractExecutionContext
  ): CustomGuardReceipt;
  /** Returns all emitted OC-EVT-FSM-* events in commit/emission order. */
  getEvents(): readonly FsmEngineEvent[];
  /** Returns a frozen copy of all committed TransitionReceipts for an instance. */
  getTransitionReceipts(instanceId: InstanceId): readonly TransitionReceipt[];
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
}

export function throwFsmError(code: FsmErrorCode, message: string, retryable = false): never {
  throw new ContractError(code, message, retryable);
}
