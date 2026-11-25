import {
  ContractError,
  type ApplyDeltaInput,
  type ConflictResolutionReceipt,
  type ConflictTicket,
  type ContractExecutionContext,
  type DedupLedger,
  type DeltaLiftResult,
  type LiftBundleCompletedEvent,
  type LiftBundleInput,
  type LiftConflictEscalatedEvent,
  type LiftDeltaAppliedEvent,
  type LiftEffectQuarantinedEvent,
  type LiftResult,
  type LiftTraceMap,
  type OcCtrLift001Contract,
  type OcCtrLift001ErrorCode,
  type QuarantinedEffect,
  type ResolveConflictTicketInput,
  type TraceCompletenessReport,
  type VerifyTraceCompletenessInput,
} from '@objectcore/decision-contracts';
import type {
  BranchId,
  HyperEdgeInput,
  HyperNodeInput,
  LatticeCoord,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type { CanonicalIRService } from '@objectcore/canonical-ir';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { SemVer } from '@objectcore/ir-contracts';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type {
  CapabilityToken,
  ContentDigest,
  ResourceScopeDescriptor,
} from '@objectcore/tcb-contracts';

export type MigrationLifterEvent =
  | LiftBundleCompletedEvent
  | LiftDeltaAppliedEvent
  | LiftConflictEscalatedEvent
  | LiftEffectQuarantinedEvent;

export interface MigrationLifterOptions {
  /** Optional S02 HypergraphStore instance; an isolated store is created if omitted. */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver instance; an isolated resolver is created if omitted. */
  latticeResolver?: LatticeResolver;
  /** Optional S03 FsmEngine instance; an isolated engine is created if omitted. */
  fsmEngine?: FsmEngine;
  /** Optional S05 NeuroSymbolicEngine instance; an isolated engine is created if omitted. */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional S10 CanonicalIRService instance; default service is created if omitted. */
  canonicalIRService?: CanonicalIRService;
  /** Active IR schema version expected by S12 (defaults to '1.0.0'). */
  activeIRVersion?: SemVer;
  /** Optional S02 capability token used when writing into an anchored external HypergraphStore/LatticeResolver. */
  s02CapToken?: CapabilityToken;
  /** Optional S03 capability token used when registering/instantiating workflows on an external FsmEngine. */
  s03CapToken?: CapabilityToken;
  /** Optional S05 capability token used when registering symbolic invariants on an external NeuroSymbolicEngine. */
  s05CapToken?: CapabilityToken;
  /** Optional capability token chain resolver for attenuated tokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional required ResourceScopeDescriptor override for S01 VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional listener invoked synchronously for emitted OC-EVT-LIFT-* events. */
  onEvent?: (event: MigrationLifterEvent) => void;
}

export interface MigrationLifter extends OcCtrLift001Contract {
  liftBundle(input: LiftBundleInput, ctx?: ContractExecutionContext): LiftResult;
  applyDelta(input: ApplyDeltaInput, ctx?: ContractExecutionContext): DeltaLiftResult;
  resolveConflictTicket(
    input: ResolveConflictTicketInput,
    ctx?: ContractExecutionContext
  ): ConflictResolutionReceipt;
  verifyTraceCompleteness(
    input: VerifyTraceCompletenessInput,
    ctx?: ContractExecutionContext
  ): TraceCompletenessReport;
  /** Returns all emitted OC-EVT-LIFT-* ledger events in emission order. */
  getEvents(): readonly MigrationLifterEvent[];
  /** Returns all tracked ConflictTickets for a logical branch_id. */
  getConflictTickets(branchId: BranchId): readonly ConflictTicket[];
  /** Returns the resolved S02 HypergraphStore BranchId for a logical branch_id, if allocated. */
  resolveS02BranchId(branchId: BranchId): BranchId | undefined;
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
  /** Exposes the underlying S02 LatticeResolver instance. */
  getLatticeResolver(): LatticeResolver;
  /** Exposes the underlying S03 FsmEngine instance. */
  getFsmEngine(): FsmEngine;
  /** Exposes the underlying S05 NeuroSymbolicEngine instance. */
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
}

export interface PendingNodeAssertion {
  node: HyperNodeInput;
  coord: LatticeCoord;
  irNodeIds: string[];
  irDomain:
    | 'schemas_content'
    | 'compositions'
    | 'experience_policies'
    | 'workflows'
    | 'routes'
    | 'assets'
    | 'identity_policies'
    | 'side_effects';
  dedupClusterId?: string | null;
  quarantineId?: string | null;
  loweredMachineIds?: string[];
  loweredPolicyIds?: string[];
}

export interface PendingEdgeAssertion {
  edge: HyperEdgeInput;
  coord: LatticeCoord;
  relatedS02NodeIds: string[];
}

export interface BranchLiftState {
  readonly logicalBranchId: BranchId;
  readonly s02BranchId: BranchId;
  readonly ticketsById: Map<string, ConflictTicket>;
  readonly ticketValidWindowById: Map<string, ValidWindow>;
  readonly quarantinedById: Map<string, QuarantinedEffect>;
  readonly assertionIdByS02NodeId: Map<string, ContentDigest>;
  readonly lastTraceMap?: LiftTraceMap;
  readonly lastDedupLedger?: DedupLedger;
  deltaSeq: number;
}

/** Throw a typed ContractError with an OC-CTR-LIFT-001 error code. */
export function throwLiftError(
  code: OcCtrLift001ErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
