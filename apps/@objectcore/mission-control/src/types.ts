import {
  ContractError,
  type ApprovalDossier,
  type ApprovalDossierAssembledEvent,
  type ApprovalDossierExpiredEvent,
  type AssembleApprovalDossierRequest,
  type AutonomyDialCalibratedEvent,
  type AutonomyDialPolicy,
  type BlastRadiusDiffComputedEvent,
  type BlastRadiusGraphDiff,
  type CalibrateAutonomyDialRequest,
  type ComputeBlastRadiusDiffRequest,
  type ContractExecutionContext,
  type DossierExpirySweepResult,
  type DossierStatusView,
  type DualSurfacePreview,
  type GetDossierStatusRequest,
  type GlobalCircuitBreaker,
  type GlobalCircuitBreakerResetEvent,
  type GlobalCircuitBreakerTrippedEvent,
  type InspectDualSurfacePreviewRequest,
  type OcCtrCtrl001Contract,
  type OcCtrCtrl001ErrorCode,
  type OcCtrCtrl002Contract,
  type OcCtrCtrl002ErrorCode,
  type OcCtrCtrl003Contract,
  type OcCtrCtrl003ErrorCode,
  type QuorumDecisionOutcome,
  type QuorumDecisionRecordedEvent,
  type ResetGlobalCircuitBreakerRequest,
  type SubmitQuorumDecisionRequest,
  type SweepExpiredDossiersRequest,
  type TripGlobalCircuitBreakerRequest,
} from '@objectcore/company-contracts';
import type {
  ClaimClosurePolicy,
  ConformanceLevel,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type { MergeResult, ResolvedProjection } from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver, ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type { CanonicalProfile, CapabilityToken, ContentDigest, LatticeScopeDescriptor, PrincipalId, ResourceScopeDescriptor, RevocationFrontier, RootKeySet, TrustedVerifierRegistry } from '@objectcore/tcb-contracts';
import type { AutonomyTier, BlastRadiusTier } from '@objectcore/tcb-contracts';

export type MissionControlErrorCode =
  | OcCtrCtrl001ErrorCode
  | OcCtrCtrl002ErrorCode
  | OcCtrCtrl003ErrorCode;

export type MissionControlEvent =
  | BlastRadiusDiffComputedEvent
  | ApprovalDossierAssembledEvent
  | QuorumDecisionRecordedEvent
  | ApprovalDossierExpiredEvent
  | AutonomyDialCalibratedEvent
  | GlobalCircuitBreakerTrippedEvent
  | GlobalCircuitBreakerResetEvent;

export const MAX_CLOSURE_HOPS = 32;

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export const DEFAULT_S09_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S09'] },
  node_prefixes: ['/subsystems/s09'],
  max_blast_radius_tier: 'LOW',
};

export const AUTONOMY_TIER_ORDER: Readonly<Record<AutonomyTier, number>> = {
  A0: 0,
  A1: 1,
  A2: 2,
  A3: 3,
  A4: 4,
};

export const BLAST_RADIUS_TIER_ORDER: Readonly<Record<BlastRadiusTier, number>> = {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3,
};

export function throwCtrlError(
  code: MissionControlErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export interface MissionControlAppOptions {
  /** Optional S02 HypergraphStore backing branch diffs, atomic merges, and FSM persistence. */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver for effective graph projection during preview. */
  latticeResolver?: LatticeResolver;
  /** Optional S02 ProductLatticeRegistry for 4D BRLC ancestor expansion. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Optional S03 FsmEngine governing OC-FSM-SIGNOFF and circuit-break halts. */
  fsmEngine?: FsmEngine;
  /** Optional S04 ProofVerifier used to verify ProofBundles. */
  proofVerifier?: ProofVerifier;
  /** Optional S06 DualCompiler used by InspectDualSurfacePreview. */
  dualCompiler?: DualCompiler;
  /** Optional S05 NeuroSymbolicEngine used for autonomy dial calibration and recovery. */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional S08 MemoryLedger queried for affected memories during blast-radius closure. */
  memoryLedger?: MemoryLedger;
  /** Optional delegation chain resolver for CapabilityToken verification. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional CapabilityToken used when calling S02 HypergraphStore operations. */
  s02CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when calling S03 FsmEngine operations. */
  s03CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when calling S04 ProofVerifier operations. */
  s04CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when calling S05 NeuroSymbolicEngine operations. */
  s05CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when calling S06 DualCompiler operations. */
  s06CapToken?: CapabilityToken;
  /** Optional CapabilityToken used when calling S08 MemoryLedger operations. */
  s08CapToken?: CapabilityToken;
  /** Active RootKeySet fallback when operation request omits root_key_set. */
  rootKeySet?: RootKeySet;
  /** Dynamic provider for RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Fresh RevocationFrontier fallback when operation request omits revocation_frontier. */
  revocationFrontier?: RevocationFrontier;
  /** Dynamic provider for RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Committed Merkle roots against which ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Require explicit committedMerkleRoots instead of accepting receipt.merkle_root in structural fallback. */
  requireCommittedMerkleRoots?: boolean;
  /** Authorized verifier principals per ProofKind. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional ResourceScopeDescriptor requirement override for VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Enforce full S01 VerifyCapability even when RootKeySet is omitted. */
  requireTcbVerification?: boolean;
  /** Optional SYSTEM_KERNEL verifier PrincipalId used to mint S09 ProofReceipts. */
  verifierPrincipal?: PrincipalId;
  /** Optional Ed25519/P-256 private key (hex or PEM) for verifierPrincipal. */
  verifierPrivateKey?: string;
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional custom S02 ResolveAndMerge hook called when SignOffFSM reaches Approved. */
  resolveAndMerge?: (
    dossier: ApprovalDossier,
    input: SubmitQuorumDecisionRequest,
    ctx?: ContractExecutionContext
  ) => MergeResult | null;
  /** If true, throw E_CTRL_MERGE_BLOCKED if target/source branches cannot be resolved on approval. */
  requireBranchMerge?: boolean;
  /** Optional custom hook for InspectDualSurfacePreview. */
  inspectDualSurfacePreview?: (
    input: InspectDualSurfacePreviewRequest,
    projection: ResolvedProjection | null,
    ctx?: ContractExecutionContext
  ) => DualSurfacePreview;
  /** Optional directive resolver used by InspectDualSurfacePreview when compiling S06 surfaces. */
  getPreviewDirective?: (
    input: InspectDualSurfacePreviewRequest,
    projection: ResolvedProjection
  ) => RankedDecisionDirective;
  /** Default conformance level for InspectDualSurfacePreview (defaults to "WCAG_22_AA"). */
  previewConformanceLevel?: ConformanceLevel;
  /** Default canonical profile for InspectDualSurfacePreview (defaults to "OC-CANON-JSON-v1"). */
  previewCanonicalProfile?: CanonicalProfile;
  /** Default claim closure policy for InspectDualSurfacePreview. */
  previewClaimPolicy?: ClaimClosurePolicy;
  /** Default proof validity TTL in tx units (defaults to 1000). */
  proofTtlTx?: number;
  /** Default proof validity TTL in ms (defaults to 3_600_000). */
  proofTtlMs?: number;
  /** Optional listener invoked synchronously on every emitted OC-EVT-CTRL-* event. */
  onEvent?: (event: MissionControlEvent) => void;
}

export interface MissionControlApp
  extends OcCtrCtrl001Contract,
    OcCtrCtrl002Contract,
    OcCtrCtrl003Contract {
  ComputeBlastRadiusDiff(
    input: ComputeBlastRadiusDiffRequest,
    ctx?: ContractExecutionContext
  ): BlastRadiusGraphDiff;
  InspectDualSurfacePreview(
    input: InspectDualSurfacePreviewRequest,
    ctx?: ContractExecutionContext
  ): DualSurfacePreview;
  AssembleApprovalDossier(
    input: AssembleApprovalDossierRequest,
    ctx?: ContractExecutionContext
  ): ApprovalDossier;
  SubmitQuorumDecision(
    input: SubmitQuorumDecisionRequest,
    ctx?: ContractExecutionContext
  ): QuorumDecisionOutcome;
  SweepExpiredDossiers(
    input: SweepExpiredDossiersRequest,
    ctx?: ContractExecutionContext
  ): DossierExpirySweepResult;
  GetDossierStatus(
    input: GetDossierStatusRequest,
    ctx?: ContractExecutionContext
  ): DossierStatusView;
  CalibrateAutonomyDial(
    input: CalibrateAutonomyDialRequest,
    ctx?: ContractExecutionContext
  ): AutonomyDialPolicy;
  TripGlobalCircuitBreaker(
    input: TripGlobalCircuitBreakerRequest,
    ctx?: ContractExecutionContext
  ): GlobalCircuitBreaker;
  ResetGlobalCircuitBreaker(
    input: ResetGlobalCircuitBreakerRequest,
    ctx?: ContractExecutionContext
  ): GlobalCircuitBreaker;

  /** Returns all emitted OC-EVT-CTRL-* events in emission order. */
  getEvents(): readonly MissionControlEvent[];
  /** Returns a stored ApprovalDossier by dossier_id, if present. */
  getDossier(dossierId: string): ApprovalDossier | undefined;
  /** Returns a stored BlastRadiusGraphDiff by diff_id, if present. */
  getBlastRadiusDiff(diffId: string): BlastRadiusGraphDiff | undefined;
  /** Returns the latest calibrated AutonomyDialPolicy for policy_id, if present. */
  getAutonomyDialPolicy(policyId: string): AutonomyDialPolicy | undefined;
  /** Returns the latest GlobalCircuitBreaker record for breaker_id, if present. */
  getCircuitBreaker(breakerId: string): GlobalCircuitBreaker | undefined;
  /** Returns the verified OC-FSM-SIGNOFF StatechartSpec digest used by S09. */
  getSignOffSpecDigest(): ContentDigest;
  /** Exposes the underlying S02 HypergraphStore instance. */
  getHypergraphStore(): HypergraphStore;
  /** Exposes the underlying S03 FsmEngine instance. */
  getFsmEngine(): FsmEngine;
  /** Exposes the underlying S04 ProofVerifier instance. */
  getProofVerifier(): ProofVerifier;
  /** Exposes the underlying S06 DualCompiler instance. */
  getDualCompiler(): DualCompiler;
  /** Exposes the underlying S05 NeuroSymbolicEngine instance. */
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
  /** Exposes the underlying S08 MemoryLedger instance. */
  getMemoryLedger(): MemoryLedger;
}
