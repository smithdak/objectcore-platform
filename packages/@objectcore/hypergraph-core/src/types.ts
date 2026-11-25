import {
  ContractError,
  type AbandonBranchRequest,
  type AppendAssertionReceipt,
  type AppendAssertionRequest,
  type BranchId,
  type BranchMergeBlockedWithConflictBundleEvent,
  type BranchMergeCommittedEvent,
  type ConflictBundle,
  type ContractExecutionContext,
  type DiffBranchRequest,
  type ForkBranchRequest,
  type GraphAssertionAppendedEvent,
  type GraphAssertionSupersededEvent,
  type HyperEdge,
  type HyperNode,
  type LatticeCoord,
  type MergeResult,
  type OcCtrGraph001Contract,
  type OcCtrGraph001ErrorCode,
  type OcCtrGraph003Contract,
  type OcCtrGraph003ErrorCode,
  type QueryAtRequest,
  type QueryResult,
  type ResolveAndMergeRequest,
  type RoleCardinality,
  type RoleVocabularySpec,
  type SemanticDelta,
  type SpeculativeBranch,
  type SpeculativeBranchForkedEvent,
  type SupersedeAssertionRequest,
  type TxCommitHash,
} from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';

export type HypergraphErrorCode = OcCtrGraph001ErrorCode | OcCtrGraph003ErrorCode;

export type HypergraphEvent =
  | GraphAssertionAppendedEvent
  | GraphAssertionSupersededEvent
  | SpeculativeBranchForkedEvent
  | BranchMergeCommittedEvent
  | BranchMergeBlockedWithConflictBundleEvent;

export interface HypergraphStoreOptions {
  /** Active RootKeySet used by S01 VerifyCapability & VerifySignature. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier used by S01 VerifyCapability & VerifySignature. */
  revocationFrontier?: RevocationFrontier;
  /** Optional dynamic provider for active RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Optional dynamic provider for fresh RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement passed to VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]) for hierarchical BRLC capability checks. */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional axis specialization predicate (narrow <= wide) for QueryAt inherited lattice matching. */
  isAxisRefinedBy?: (axis: 'B' | 'R' | 'L' | 'C', narrow: string, wide: string) => boolean;
  /** Optional event listener invoked for emitted OC-EVT-GRAPH-* ledger events. */
  onEvent?: (event: HypergraphEvent) => void;
  /** Enforce full S01 VerifyCapability / VerifySignature even if trust roots were omitted (defaults to true when trust roots are supplied). */
  requireTcbVerification?: boolean;
}

/** Error thrown when ResolveAndMerge aborts atomically on unresolved conflicts (INV-GRAPH-008). */
export class ConflictMergeError extends ContractError {
  readonly conflict_bundle: ConflictBundle;

  constructor(bundle: ConflictBundle, message?: string) {
    super(
      'E_GRAPH_UNRESOLVED_CONFLICT',
      message ?? `ResolveAndMerge aborted atomically with ${bundle.conflicts.length} unresolved conflict(s)`,
      false
    );
    this.name = 'ConflictMergeError';
    this.conflict_bundle = bundle;
  }
}

export interface HypergraphStore extends OcCtrGraph001Contract, OcCtrGraph003Contract {
  AppendAssertion(
    input: AppendAssertionRequest,
    ctx?: ContractExecutionContext
  ): AppendAssertionReceipt;
  SupersedeAssertion(
    input: SupersedeAssertionRequest,
    ctx?: ContractExecutionContext
  ): AppendAssertionReceipt;
  QueryAt(input: QueryAtRequest, ctx?: ContractExecutionContext): QueryResult;
  RegisterRoleVocabulary(
    input: RoleVocabularySpec,
    ctx?: ContractExecutionContext
  ): TxCommitHash;
  ForkBranch(input: ForkBranchRequest, ctx?: ContractExecutionContext): SpeculativeBranch;
  DiffBranch(input: DiffBranchRequest, ctx?: ContractExecutionContext): SemanticDelta;
  ResolveAndMerge(
    input: ResolveAndMergeRequest,
    ctx?: ContractExecutionContext
  ): MergeResult;
  AbandonBranch(
    input: AbandonBranchRequest,
    ctx?: ContractExecutionContext
  ): SpeculativeBranch;
  /** Returns an immutable snapshot of a branch header by id, if present. */
  getBranch(branchId: BranchId): SpeculativeBranch | undefined;
  /** Returns an immutable list of all emitted ledger events in commit order. */
  getEvents(): readonly HypergraphEvent[];
}

export interface CommitSnapshot {
  readonly commitHash: TxCommitHash;
  readonly txSeq: number;
  readonly parentCommits: readonly TxCommitHash[];
  readonly branchId: BranchId;
  /** Immutable map of node assertion URN -> HyperNode introduced up to this commit. */
  readonly nodesByUrn: ReadonlyMap<string, HyperNode>;
  /** Immutable map of edge assertion URN -> HyperEdge introduced up to this commit. */
  readonly edgesByUrn: ReadonlyMap<string, HyperEdge>;
  /** Immutable map of closed assertion URN -> closing txSeq on this lineage. */
  readonly closedAtTxByUrn: ReadonlyMap<string, number>;
  /** Immutable map of closed assertion URN -> replacement assertion digest (or null if retracted). */
  readonly closedByReplacement: ReadonlyMap<string, ContentDigest | null>;
  /** Immutable map of edge_kind -> registered RoleCardinality map. */
  readonly roleVocab: ReadonlyMap<string, Readonly<Record<string, RoleCardinality>>>;
}

export interface InternalBranchState {
  branch: SpeculativeBranch;
  txSeq: number;
  commitsBySeq: CommitSnapshot[];
  usedNonces: Map<string, ContentDigest>;
}

export type AxisKey = keyof LatticeCoord;
