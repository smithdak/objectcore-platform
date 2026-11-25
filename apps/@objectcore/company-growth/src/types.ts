import type { A2aProtocolAdapter } from '@objectcore/agent-a2a';
import type { McpProtocolAdapter, ProtocolKernelRuntime } from '@objectcore/agent-mcp';
import type { OcapProtocolServer } from '@objectcore/agent-ocap';
import {
  ContractError,
  type BRLCExperimentLaunchedEvent,
  type BRLCExperimentSession,
  type CompileExpDualSurfaceInput,
  type ExperienceClaimsVerifiedEvent,
  type ExperienceDualSurfaceCompiledEvent,
  type ExperiencePublishedEvent,
  type ExperiencePublishReceipt,
  type ExperienceRolledBackEvent,
  type ExperienceTelemetryEmittedEvent,
  type LaunchBRLCExperimentInput,
  type OcCtrExp001Contract,
  type OcCtrExp001ErrorCode,
  type OutcomeTelemetryEvent,
  type PublishExperienceInput,
  type RecordExpTelemetryInput,
  type RollbackExperienceInput,
  type VerifyExpClaimsInput,
} from '@objectcore/company-contracts';
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type {
  ClaimClosureProofResult,
  EdgeAttestationProbe,
  EdgeRenderEnvelope,
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  ContractExecutionContext,
  InstanceId,
  StatechartSpec,
  TransitionReceipt,
  VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver, ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { ClaimGraphSnapshot, ProofVerifier } from '@objectcore/proof-verifier';
import type {
  ActVerbRequest,
  ActVerbResponse,
  DualSurfaceCompilationBundle,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofReceipt,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type GrowthTeamErrorCode = OcCtrExp001ErrorCode;

export type GrowthTeamEvent =
  | BRLCExperimentLaunchedEvent
  | ExperienceDualSurfaceCompiledEvent
  | ExperienceClaimsVerifiedEvent
  | ExperiencePublishedEvent
  | ExperienceRolledBackEvent
  | ExperienceTelemetryEmittedEvent;

export const EXPERIENCE_FSM_ID = 'OC-FSM-EXPERIENCE' as const;
export const EXPERIENCE_FSM_SEMVER = '1.0.0' as const;

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export const DEFAULT_S24_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S24'] },
  node_prefixes: ['/subsystems/s24'],
  max_blast_radius_tier: 'LOW',
};

/** Throws a typed ContractError with an OC-CTR-EXP-001 error code. */
export function throwExpError(
  code: GrowthTeamErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

/** Input for archiving a draft or rolled-back experience via EXP-T02 / EXP-T12. */
export interface ArchiveExperienceInput {
  experiment_id: string;
  fsm_instance_id: InstanceId;
  eval_time_ns: number;
  cap_token: CapabilityToken;
  revocation_frontier?: RevocationFrontier;
}

/** Input for promoting a canary experiment to PUBLISHED_EXPERIENCE via EXP-T08. */
export interface PromoteCanaryExperienceInput {
  experiment_id: string;
  fsm_instance_id: InstanceId;
  claim_result: ClaimClosureProofResult;
  canary_telemetry_receipt: ProofReceipt;
  autonomy_or_signoff_receipt: ProofReceipt;
  eval_time_ns: number;
  cap_token: CapabilityToken;
  revocation_frontier?: RevocationFrontier;
}

/** Input for revising a rolled-back experience back to BRLC_BRANCH_EVAL via EXP-T11. */
export interface ReviseRolledBackExperienceInput {
  experiment_id: string;
  fsm_instance_id: InstanceId;
  eval_time_ns: number;
  cap_token: CapabilityToken;
  revocation_frontier?: RevocationFrontier;
}

/** Input for sweeping expired claim evidence on a published experience and triggering EXP-T10. */
export interface SweepExpiredClaimsInput {
  experiment_id: string;
  fsm_instance_id: InstanceId;
  claim_result: ClaimClosureProofResult;
  eval_time_ns: number;
  cap_token: CapabilityToken;
  verifier_principal: PrincipalId;
  verifier_signature?: SignatureEnvelope;
  revocation_frontier?: RevocationFrontier;
}

export interface GrowthTeamAppOptions {
  /** Optional S02 HypergraphStore instance (created internally if omitted). */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver instance (created internally if omitted). */
  latticeResolver?: LatticeResolver;
  /** Optional S02 ProductLatticeRegistry for 4D BRLC ancestor checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Optional S03 FsmEngine governing ExperiencePublishFSM (created internally if omitted). */
  fsmEngine?: FsmEngine;
  /** Optional S04 ProofVerifier (created internally if omitted). */
  proofVerifier?: ProofVerifier;
  /** Optional S05 NeuroSymbolicEngine (created internally if omitted). */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional S06 DualCompiler (created internally if omitted). */
  dualCompiler?: DualCompiler;
  /** Optional S08 MemoryLedger (created internally if omitted). */
  memoryLedger?: MemoryLedger;
  /** Optional S21 CompanyGovernanceService (created internally if omitted). */
  governanceService?: CompanyGovernanceService;
  /** Optional S07 ProtocolKernelRuntime (created internally if omitted). */
  protocolKernel?: ProtocolKernelRuntime;
  /** Optional S07 OCAP Protocol Server (created internally if omitted). */
  ocapServer?: OcapProtocolServer;
  /** Optional S07 MCP Protocol Adapter (created internally if omitted). */
  mcpAdapter?: McpProtocolAdapter;
  /** Optional S07 A2A Protocol Adapter (created internally if omitted). */
  a2aAdapter?: A2aProtocolAdapter;
  /** Optional custom S07 ExecuteAct hook. */
  executeAct?: (input: ActVerbRequest, ctx?: ContractExecutionContext) => ActVerbResponse;
  /** Optional fallback S02 CapabilityToken for internal hypergraph writes. */
  s02CapToken?: CapabilityToken;
  /** Optional fallback S03 CapabilityToken for ExperiencePublishFSM registration/transitions. */
  s03CapToken?: CapabilityToken;
  /** Optional fallback S04 CapabilityToken for Design/A11y and Edge verification. */
  s04CapToken?: CapabilityToken;
  /** Optional fallback S08 CapabilityToken for S21 quota telemetry checks. */
  s08CapToken?: CapabilityToken;
  /** Optional EdgeAttestationProbe provider used during VerifyExperienceClaimGrounding. */
  getEdgeAttestationProbe?: (envelope: EdgeRenderEnvelope) => EdgeAttestationProbe | undefined;
  /** Optional static ClaimGraphSnapshot supplemented by ClaimEvidenceBindings. */
  claimGraph?: ClaimGraphSnapshot;
  /** Active RootKeySet used for S01 TCB verification. */
  rootKeySet?: RootKeySet;
  /** Dynamic provider for active RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Fresh RevocationFrontier fallback. */
  revocationFrontier?: RevocationFrontier;
  /** Dynamic provider for RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** TrustedVerifierRegistry for S01 VerifyProofReceipt. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Committed Merkle roots for S01 VerifyProofReceipt. */
  committedMerkleRoots?: ContentDigest[];
  /** Dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor override for S24 capability verification. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional signing private key (PEM or hex) for issued S04/S24 ProofReceipts. */
  verifierPrivateKey?: string;
  /** Optional map of key_id -> private key for signing ProofReceipts. */
  verifierPrivateKeysByKeyId?: Record<string, string>;
  /** Optional PrincipalId used when signing synthesized EDGE_RENDER / DESIGN_A11Y receipts. */
  verifierPrincipal?: PrincipalId;
  /** Enforce full S01 TCB verification even when rootKeySet is omitted. */
  requireTcbVerification?: boolean;
  /** If true, VerifyExperienceClaimGrounding throws E_EXP_UNCITED_OR_EXPIRED_CLAIM / E_EXP_LATTICE_CLAIM_MISMATCH on failed claim closure after EXP-T06. */
  throwOnClaimVerificationFailure?: boolean;
  /** Optional synchronous listener for emitted OC-EVT-EXP-* events. */
  onEvent?: (event: GrowthTeamEvent) => void;
}

export interface GrowthTeamApp extends OcCtrExp001Contract {
  LaunchBRLCExperiment(
    input: LaunchBRLCExperimentInput,
    ctx?: ContractExecutionContext
  ): BRLCExperimentSession;
  CompileDualSurfaceExperience(
    input: CompileExpDualSurfaceInput,
    ctx?: ContractExecutionContext
  ): DualSurfaceCompilationBundle;
  VerifyExperienceClaimGrounding(
    input: VerifyExpClaimsInput,
    ctx?: ContractExecutionContext
  ): ClaimClosureProofResult;
  PublishDualSurfaceExperience(
    input: PublishExperienceInput,
    ctx?: ContractExecutionContext
  ): ExperiencePublishReceipt;
  RollbackExperienceRelease(
    input: RollbackExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt;
  RecordExperienceMemoryAndTelemetry(
    input: RecordExpTelemetryInput,
    ctx?: ContractExecutionContext
  ): OutcomeTelemetryEvent;
  /** Archives a draft (EXP-T02) or rolled-back (EXP-T12) experience. */
  archiveExperience(
    input: ArchiveExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt;
  /** Promotes an active CANARY_EXPERIMENT to PUBLISHED_EXPERIENCE via EXP-T08. */
  promoteCanaryExperience(
    input: PromoteCanaryExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt;
  /** Moves a ROLLED_BACK experience back to BRLC_BRANCH_EVAL via EXP-T11. */
  reviseRolledBackExperience(
    input: ReviseRolledBackExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt;
  /** Checks whether claim evidence expired at eval_time_ns and triggers EXP-T10 revert if so. */
  sweepExpiredClaimsAndRollback(
    input: SweepExpiredClaimsInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt | null;
  /** Returns all emitted OC-EVT-EXP-* events in emission order. */
  getEvents(): readonly GrowthTeamEvent[];
  /** Returns the latest BRLCExperimentSession for experimentId, if tracked. */
  getExperimentSession(experimentId: string): BRLCExperimentSession | undefined;
  /** Returns the latest compiled DualSurfaceCompilationBundle for experimentId, if tracked. */
  getCompiledBundle(experimentId: string): DualSurfaceCompilationBundle | undefined;
  /** Returns the OC-FSM-EXPERIENCE StatechartSpec. */
  getExperienceFsmSpec(): StatechartSpec;
  /** Returns the verified spec receipt for OC-FSM-EXPERIENCE. */
  getExperienceFsmSpecReceipt(): VerifiedSpecReceipt;
  /** Exposes the underlying S02 HypergraphStore. */
  getHypergraphStore(): HypergraphStore;
  /** Exposes the underlying S02 LatticeResolver. */
  getLatticeResolver(): LatticeResolver;
  /** Exposes the underlying S02 ProductLatticeRegistry. */
  getLatticeRegistry(): ProductLatticeRegistry;
  /** Exposes the underlying S03 FsmEngine. */
  getFsmEngine(): FsmEngine;
  /** Exposes the underlying S04 ProofVerifier. */
  getProofVerifier(): ProofVerifier;
  /** Exposes the underlying S05 NeuroSymbolicEngine. */
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
  /** Exposes the underlying S06 DualCompiler. */
  getDualCompiler(): DualCompiler;
  /** Exposes the underlying S08 MemoryLedger. */
  getMemoryLedger(): MemoryLedger;
  /** Exposes the underlying S21 CompanyGovernanceService. */
  getGovernanceService(): CompanyGovernanceService;
  /** Exposes the underlying S07 ProtocolKernelRuntime. */
  getProtocolKernel(): ProtocolKernelRuntime;
  /** Exposes the underlying S07 OCAP Server. */
  getOcapServer(): OcapProtocolServer;
  /** Exposes the underlying S07 MCP Adapter. */
  getMcpAdapter(): McpProtocolAdapter;
  /** Exposes the underlying S07 A2A Adapter. */
  getA2aAdapter(): A2aProtocolAdapter;
}
