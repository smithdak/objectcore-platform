import {
  ContractError,
  type AssembleProofBundleInput,
  type AuditClaimDAGInput,
  type ClaimClosureProofResult,
  type ClaimClosureReport,
  type ClaimClosureRejectedEvent,
  type ClaimClosureVerifiedEvent,
  type ClaimNode,
  type CompileDesignA11yInput,
  type CounterexampleWitnessBundle,
  type DesignA11yCheckReport,
  type DesignA11yProofCompiledEvent,
  type DesignA11yProofFailedEvent,
  type DesignA11yProofResult,
  type EdgeRenderAnomalyDetectedEvent,
  type EdgeRenderAttestedEvent,
  type EdgeVerificationResult,
  type EvaluateProofRuleInput,
  type EvidenceHyperEdge,
  type EvidenceRecord,
  type OcCtrProof001Contract,
  type OcCtrProof001ErrorCode,
  type OcCtrProof002Contract,
  type OcCtrProof002ErrorCode,
  type OcCtrProof003Contract,
  type OcCtrProof003ErrorCode,
  type ProofBundle,
  type ProofBundleCompiledEvent,
  type ProofBundleVerificationResult,
  type ProofRuleEvalResult,
  type ProofRulePluginRegisteredEvent,
  type ProofRuleRegistrationReceipt,
  type RegisterProofRuleInput,
  type VerifiableArtifactIR,
  type VerifyClaimClosureInput,
  type VerifyEdgeRenderInput,
  type VerifyProofBundleInput,
} from '@objectcore/decision-contracts';
import type {
  BranchId,
  ContractExecutionContext,
  EdgeId,
  LatticeCoord,
  NodeId,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type {
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type ProofErrorCode =
  | OcCtrProof001ErrorCode
  | OcCtrProof002ErrorCode
  | OcCtrProof003ErrorCode;

export type ProofVerifierEvent =
  | DesignA11yProofCompiledEvent
  | DesignA11yProofFailedEvent
  | ProofRulePluginRegisteredEvent
  | ClaimClosureVerifiedEvent
  | ClaimClosureRejectedEvent
  | EdgeRenderAttestedEvent
  | EdgeRenderAnomalyDetectedEvent
  | ProofBundleCompiledEvent;

export type AllowedDesignTokenSet =
  | ReadonlyMap<string, string | readonly string[]>
  | Readonly<Record<string, string | readonly string[]>>;

export interface NegatesEdgeRecord {
  edge_id: EdgeId;
  claim_id: NodeId;
  lattice_coord: LatticeCoord;
  valid_window: ValidWindow;
}

export interface ClaimGraphSnapshot {
  claims: readonly ClaimNode[];
  evidence: readonly EvidenceRecord[];
  claimEdges: readonly EvidenceHyperEdge[];
  negatesEdges?: readonly NegatesEdgeRecord[];
}

export interface ClaimGraphQueryParams {
  branch_id: BranchId;
  tx_time: number | 'LATEST';
  eval_time_ns: number;
  target_coord: LatticeCoord;
  claim_node_ids: readonly NodeId[];
}

export interface ProofVerifierOptions {
  /** Optional S02 HypergraphStore backing OC-REG-PROOF-RULE persistence and claim-evidence graph queries. */
  hypergraphStore?: HypergraphStore;
  /** Optional CapabilityToken used when reading/writing S02 assertions on an anchored external HypergraphStore. */
  s02CapToken?: CapabilityToken;
  /** Optional ProductLatticeRegistry for 4D BRLC lattice ordering and ancestor expansion. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Active RootKeySet fallback for operations that do not carry root_key_set on the input. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback for operations that do not carry revocation_frontier on the input. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which ProofReceipts are verified in AssembleProofBundle / VerifyProofBundle. */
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
  /** Optional Ed25519 or P-256 private key (PEM or hex) used to sign issued ProofReceipts / ProofBundles. */
  verifierPrivateKey?: string;
  /** Optional map of key_id -> private key for signing ProofReceipts / ProofBundles with matching PrincipalId. */
  verifierPrivateKeysByKeyId?: Record<string, string>;
  /** Optional PrincipalId used by VerifyEdgeRenderProbe when issuing EDGE_RENDER / COUNTEREXAMPLE_WITNESS receipts. */
  verifierPrincipal?: PrincipalId;
  /** Optional pinned design-token sets keyed by ContentDigest URN or digest_hex. */
  allowedTokenSets?: ReadonlyMap<string, AllowedDesignTokenSet> | Readonly<Record<string, AllowedDesignTokenSet>>;
  /** Optional resolver returning the pinned design-token set for allowed_token_set_digest. */
  resolveAllowedTokenSet?: (digest: ContentDigest) => AllowedDesignTokenSet | undefined;
  /** Require allowed_token_set_digest to resolve to a pinned token set (defaults to false unless a registry/resolver matches). */
  requirePinnedTokenSet?: boolean;
  /** Optional claim-evidence graph snapshot or dynamic query provider supplementing/overriding S02 queries. */
  claimGraph?: ClaimGraphSnapshot;
  /** Optional dynamic claim-evidence graph snapshot resolver for (branch_id, tx_time, eval_time_ns, target_coord). */
  getClaimGraphSnapshot?: (params: ClaimGraphQueryParams) => ClaimGraphSnapshot;
  /** Enforce full S01 VerifyCapability even when RootKeySet is omitted on ops without input.root_key_set. */
  requireTcbVerification?: boolean;
  /** Enforce VerifySignature on ProofBundle.compiler_signature inside VerifyProofBundle. */
  verifyCompilerSignature?: boolean;
  /** Optional listener invoked for emitted OC-EVT-PROOF-* ledger events. */
  onEvent?: (event: ProofVerifierEvent) => void;
}

export interface ProofVerifier
  extends OcCtrProof001Contract,
    OcCtrProof002Contract,
    OcCtrProof003Contract {
  CompileDesignA11yProof(
    input: CompileDesignA11yInput,
    ctx?: ContractExecutionContext
  ): DesignA11yProofResult;
  ValidateDesignA11yPure(
    input: VerifiableArtifactIR,
    ctx?: ContractExecutionContext
  ): DesignA11yCheckReport;
  RegisterProofRulePlugin(
    input: RegisterProofRuleInput,
    ctx?: ContractExecutionContext
  ): ProofRuleRegistrationReceipt;
  EvaluateProofRulePlugin(
    input: EvaluateProofRuleInput,
    ctx?: ContractExecutionContext
  ): ProofRuleEvalResult;
  VerifyClaimClosure(
    input: VerifyClaimClosureInput,
    ctx?: ContractExecutionContext
  ): ClaimClosureProofResult;
  AuditClaimDependencyDAG(
    input: AuditClaimDAGInput,
    ctx?: ContractExecutionContext
  ): ClaimClosureReport;
  VerifyEdgeRenderProbe(
    input: VerifyEdgeRenderInput,
    ctx?: ContractExecutionContext
  ): EdgeVerificationResult;
  AssembleProofBundle(
    input: AssembleProofBundleInput,
    ctx?: ContractExecutionContext
  ): ProofBundle;
  VerifyProofBundle(
    input: VerifyProofBundleInput,
    ctx?: ContractExecutionContext
  ): ProofBundleVerificationResult;
  /** Returns all emitted OC-EVT-PROOF-* events in deterministic emission order. */
  getEvents(): readonly ProofVerifierEvent[];
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
  /** Returns a frozen copy of registered OC-REG-PROOF-RULE receipts. */
  getRegisteredProofRules(): readonly ProofRuleRegistrationReceipt[];
}

export function throwProofError(
  code: ProofErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

export type { CounterexampleWitnessBundle };
