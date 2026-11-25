import type { A2aProtocolAdapter } from '@objectcore/agent-a2a';
import type { McpProtocolAdapter } from '@objectcore/agent-mcp';
import type { OcapProtocolServer } from '@objectcore/agent-ocap';
import {
  ContractError,
  type ADREdge,
  type ContractExecutionContext,
  type DogfoodShadowInput,
  type DogfoodShadowResult,
  type EngineeringBranchProposedEvent,
  type EngineeringChangePromotedEvent,
  type EngineeringProofResult,
  type EngineeringProofsVerifiedEvent,
  type EngineeringPromotionReceipt,
  type EngineeringProposalResult,
  type EngineeringShadowValidatedEvent,
  type EngineeringTelemetryEmittedEvent,
  type EngineeringWorkstreamsScheduledEvent,
  type OcCtrEng001Contract,
  type OcCtrEng001ErrorCode,
  type OutcomeTelemetryEvent,
  type PromoteEngineeringInput,
  type ProposeSpecInput,
  type RecordEngTelemetryInput,
  type ScheduleWorkstreamsInput,
  type SpecNode,
  type TaskNode,
  type VerifyEngineeringInput,
  type WorkstreamScheduleDirective,
} from '@objectcore/company-contracts';
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type {
  ProofBundle,
  ProofBundleVerificationResult,
} from '@objectcore/decision-contracts';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  BranchId,
  InstanceId,
  LatticeCoord,
  StatechartSpec,
  TransitionReceipt,
  ValidWindow,
  VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type {
  AdmissionDecision,
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import type { TcbKernelService } from '@objectcore/tcb-kernel';

export type EngineeringTeamErrorCode = OcCtrEng001ErrorCode;

export type EngineeringTeamEvent =
  | EngineeringBranchProposedEvent
  | EngineeringWorkstreamsScheduledEvent
  | EngineeringProofsVerifiedEvent
  | EngineeringShadowValidatedEvent
  | EngineeringChangePromotedEvent
  | EngineeringTelemetryEmittedEvent;

export const DEFAULT_S23_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S23'] },
  node_prefixes: ['/subsystems/s23'],
  max_blast_radius_tier: 'LOW',
};

export const REQUIRED_PROMOTION_PROOF_KINDS = [
  'STRUCTURAL_SCHEMA',
  'MIGRATION_CODEC',
  'FSM_STATIC',
  'TCB_FORMAL_SPEC',
] as const;

export function throwEngError(
  code: EngineeringTeamErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export function getErrorCode(err: unknown): string | undefined {
  if (err && typeof err === 'object' && 'code' in err && typeof (err as { code: unknown }).code === 'string') {
    return (err as { code: string }).code;
  }
  return undefined;
}

export interface EngineeringProposalState {
  proposal_id: string;
  branch_id: BranchId;
  fsm_instance_id: InstanceId;
  spec_node: SpecNode;
  adr_edge: ADREdge;
  lattice_coord: LatticeCoord;
  valid_window: ValidWindow;
  proposer_principal_id: string;
  ordered_tasks: TaskNode[];
  proof_bundle: ProofBundle | null;
  bundle_verification: ProofBundleVerificationResult | null;
  tcb_admission: AdmissionDecision | null;
  dogfood_result: DogfoodShadowResult | null;
  promotion_receipt: EngineeringPromotionReceipt | null;
  latest_transition_receipt: TransitionReceipt | null;
}

export interface EngineeringTeamAppOptions {
  /** Optional S02 HypergraphStore (created internally if omitted). */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 ProductLatticeRegistry for BRLC lattice ancestor expansion. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Optional S03 FsmEngine governing EngineeringFSM (created internally if omitted). */
  fsmEngine?: FsmEngine;
  /** Optional S04 ProofVerifier (created internally if omitted). */
  proofVerifier?: ProofVerifier;
  /** Optional S05 NeuroSymbolicEngine (created internally if omitted). */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional S07 OcapProtocolServer (created internally if omitted). */
  ocapServer?: OcapProtocolServer;
  /** Optional S07 MCP adapter for protocol discovery/bridging. */
  mcpAdapter?: McpProtocolAdapter;
  /** Optional S07 A2A adapter for agent delegation/bridging. */
  a2aAdapter?: A2aProtocolAdapter;
  /** Optional S08 MemoryLedger (created internally if omitted). */
  memoryLedger?: MemoryLedger;
  /** Optional S21 CompanyGovernanceService (created internally if omitted). */
  governanceService?: CompanyGovernanceService;
  /** Optional S01 TcbKernelService overriding direct AdmitSelfImprovement. */
  tcbKernelService?: TcbKernelService;
  /** Active RootKeySet used by S01 VerifyCapability and downstream verifications. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback used when input does not carry one. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Authorized verifier principals per ProofKind. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic provider for RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Dynamic provider for RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement passed to S01 VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Enforce full S01 capability verification even if rootKeySet is omitted (default: true when rootKeySet provided). */
  requireTcbVerification?: boolean;
  /** Immutable L0 package registry override (defaults to S01 BUILTIN_L0_PACKAGES). */
  l0PackageRegistry?: readonly string[];
  /** Optional capability tokens used for downstream S02/S03/S04/S05/S07/S08/S21 calls. */
  s02CapToken?: CapabilityToken;
  s03CapToken?: CapabilityToken;
  s04CapToken?: CapabilityToken;
  s05CapToken?: CapabilityToken;
  s07CapToken?: CapabilityToken;
  s08CapToken?: CapabilityToken;
  s21CapToken?: CapabilityToken;
  /** Optional verifier identity used for S23 structural/parity attestations. */
  verifierPrincipal?: PrincipalId;
  verifierPrivateKey?: string;
  /** If true, RunDogfoodShadow throws E_ENG_DOGFOOD_SHADOW_DRIFT after recording drift transition. */
  throwOnShadowDrift?: boolean;
  /** Optional listener invoked synchronously on every emitted OC-EVT-ENG-* event. */
  onEvent?: (event: EngineeringTeamEvent) => void;
}

export interface EngineeringTeamApp extends OcCtrEng001Contract {
  ProposeSpecOrADR(
    input: ProposeSpecInput,
    ctx?: ContractExecutionContext
  ): EngineeringProposalResult;
  ScheduleParallelWorkstreams(
    input: ScheduleWorkstreamsInput,
    ctx?: ContractExecutionContext
  ): WorkstreamScheduleDirective;
  VerifyEngineeringBranch(
    input: VerifyEngineeringInput,
    ctx?: ContractExecutionContext
  ): EngineeringProofResult;
  RunDogfoodShadow(
    input: DogfoodShadowInput,
    ctx?: ContractExecutionContext
  ): DogfoodShadowResult;
  PromoteEngineeringChange(
    input: PromoteEngineeringInput,
    ctx?: ContractExecutionContext
  ): EngineeringPromotionReceipt;
  RecordEngineeringMemoryAndTelemetry(
    input: RecordEngTelemetryInput,
    ctx?: ContractExecutionContext
  ): OutcomeTelemetryEvent;
  /** Returns all emitted OC-EVT-ENG-* events in deterministic emission order. */
  getEvents(): readonly EngineeringTeamEvent[];
  /** Returns tracked proposal state by proposal_id, if present. */
  getProposalState(proposalId: string): EngineeringProposalState | undefined;
  /** Returns the EngineeringFSM (OC-FSM-ENGINEERING) StatechartSpec. */
  getEngineeringFsmSpec(): StatechartSpec;
  /** Returns the VerifiedSpecReceipt once EngineeringFSM is registered with S03. */
  getEngineeringFsmReceipt(): VerifiedSpecReceipt | null;
  getHypergraphStore(): HypergraphStore;
  getFsmEngine(): FsmEngine;
  getProofVerifier(): ProofVerifier;
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
  getOcapServer(): OcapProtocolServer;
  getMcpAdapter(): McpProtocolAdapter | undefined;
  getA2aAdapter(): A2aProtocolAdapter | undefined;
  getMemoryLedger(): MemoryLedger;
  getGovernanceService(): CompanyGovernanceService;
}
