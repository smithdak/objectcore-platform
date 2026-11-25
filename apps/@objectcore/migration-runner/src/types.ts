import {
  ContractError,
  type AdapterAdmissionOutcome,
  type AdmitSourceAdapterInput,
  type ContractExecutionContext,
  type DeliveryAdapterAdmittedEvent,
  type DeliveryConflictEscalatedEvent,
  type DeliveryOutcomePublishedEvent,
  type DeliveryTelemetryOutcome,
  type ExecuteIngestAndLiftInput,
  type LaunchTenantCutoverInput,
  type OcCtrDeliv001Contract,
  type OcCtrDeliv001ErrorCode,
  type ProvisionTenantWorkspaceInput,
  type PublishDeliveryTelemetryInput,
  type TenantCutoverLaunchOutcome,
  type TenantCutoverLaunchedEvent,
  type TenantLiftReport,
  type TenantMigrationWorkspace,
  type TenantMigrationWorkspaceProvisionedEvent,
  type TenantPipelineLiftedEvent,
  type TriageConflictsInput,
  type TriageResolutionReport,
} from '@objectcore/company-contracts';
import type { AdapterSpiHost } from '@objectcore/adapter-spi';
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type { BRLCInferencePolicy, LiftPolicy, LiftTraceMap } from '@objectcore/decision-contracts';
import type { CutoverOrchestrator, CutoverOrchestratorOptions } from '@objectcore/edge-strangler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { OcCtrSpi001Contract } from '@objectcore/ir-contracts';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { MigrationLifter } from '@objectcore/migration-lifter';
import type { ParityProver } from '@objectcore/migration-parity';
import type { NeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type {
  AdvanceCohortInput,
  CdcSyncBatchReceipt,
  CutoverSessionState,
  DecommissionAttestation,
  DecommissionLegacyInput,
  EvaluateShadowTrafficInput,
  RollbackAttestation,
  ShadowEvalWindowReport,
  SyncCdcDeltaInput,
  TriggerRollbackInput,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type DeliveryErrorCode = OcCtrDeliv001ErrorCode;

export type MigrationRunnerEvent =
  | TenantMigrationWorkspaceProvisionedEvent
  | DeliveryAdapterAdmittedEvent
  | TenantPipelineLiftedEvent
  | DeliveryConflictEscalatedEvent
  | TenantCutoverLaunchedEvent
  | DeliveryOutcomePublishedEvent;

/**
 * The 4 mandatory execution/FSM capabilities provisioned on the cutover CapabilityToken
 * in CertifyAndLaunchTenantCutover (M3 Seam b, INV-DELIV-004).
 */
export const CUTOVER_EXECUTION_CAPABILITIES = [
  'OC-CAP-CUTOVER-INIT',
  'OC-CAP-CUTOVER-ADVANCE',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
] as const;

/**
 * Delegated cutover lifecycle capabilities propagated from the attenuated tenant token
 * across S20 edge-strangler operations (Spec 13 §4.3).
 */
export const CUTOVER_DELEGATED_LIFECYCLE_CAPABILITIES = [
  'OC-CAP-CUTOVER-SHADOW',
  'OC-CAP-CUTOVER-CDC-SYNC',
  'OC-CAP-CUTOVER-ROLLBACK',
  'OC-CAP-CUTOVER-DECOMMISSION',
] as const;

export interface RunnerCutoverSessionContext {
  readonly session_id: string;
  readonly engagement_id: string;
  readonly tenant_id: string;
  readonly cutover_cap_token: CapabilityToken;
  readonly lifecycle_cap_token: CapabilityToken;
  readonly cutover_cap_token_digest: ContentDigest;
  readonly orchestrator: CutoverOrchestrator;
  readonly workspace: TenantMigrationWorkspace;
}

export interface MigrationRunnerOptions {
  /** Optional S02 HypergraphStore; an isolated store is created if omitted. */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver; an isolated resolver is created if omitted. */
  latticeResolver?: LatticeResolver;
  /** Optional S03 FsmEngine; an isolated engine is created if omitted. */
  fsmEngine?: FsmEngine;
  /** Optional S04 ProofVerifier; an isolated verifier is created if omitted. */
  proofVerifier?: ProofVerifier;
  /** Optional S05 NeuroSymbolicEngine; an isolated engine is created if omitted. */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional S14 ExtensionRegistry; an isolated registry is created if omitted. */
  extensionRegistry?: ExtensionRegistry;
  /** Optional S11 AdapterSpiHost; an isolated host is created if omitted. */
  adapterSpiHost?: AdapterSpiHost;
  /** Optional S12 MigrationLifter; an isolated lifter is created if omitted. */
  migrationLifter?: MigrationLifter;
  /** Optional S13 ParityProver; an isolated prover is created if omitted. */
  parityProver?: ParityProver;
  /** Optional S08 MemoryLedger; an isolated ledger is created if omitted. */
  memoryLedger?: MemoryLedger;
  /** Optional S21 CompanyGovernanceService; an isolated service is created if omitted. */
  governanceService?: CompanyGovernanceService;
  /** Optional shared S20 CutoverOrchestrator overriding per-tenant orchestrator creation. */
  cutoverOrchestrator?: CutoverOrchestrator;
  /** Optional factory to instantiate a tenant-scoped S20 CutoverOrchestrator. */
  createCutoverOrchestratorForTenant?: (
    defaults: CutoverOrchestratorOptions
  ) => CutoverOrchestrator;
  /** Additional S20 CutoverOrchestratorOptions merged into tenant orchestrators. */
  cutoverOrchestratorOptions?: Partial<CutoverOrchestratorOptions>;
  /** Optional resolver mapping (adapter_extension_id) -> S11 OcCtrSpi001Contract. */
  resolveAdapter?: (extensionId: string) => OcCtrSpi001Contract | undefined;

  /** Active RootKeySet fallback used when operation inputs omit root_key_set. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback used when operation inputs omit revocation_frontier. */
  revocationFrontier?: RevocationFrontier;
  /** Authorized verifier principals fallback. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Committed Merkle roots fallback. */
  committedMerkleRoots?: ContentDigest[];

  /** Optional dynamic provider for RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Optional dynamic provider for RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Optional dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];

  /** Optional custom delegation chain resolver supplementing the runner's internal chain store. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional S02 CapabilityToken for anchored external HypergraphStore operations. */
  s02CapToken?: CapabilityToken;
  /** Optional S04 CapabilityToken for VerifyProofBundle. */
  s04CapToken?: CapabilityToken;
  /** Optional S12 CapabilityToken fallback for liftBundle / resolveConflictTicket. */
  s12CapToken?: CapabilityToken;
  /** Optional S14 CapabilityToken chain for ResolveActiveExtension. */
  s14ReadCapTokenChain?: CapabilityToken[];
  /** Optional CapabilityToken chain for OC-CAP-DELIV-TELEMETRY-PUBLISH. */
  deliveryCapTokenChain?: CapabilityToken[];
  /** Optional private key (hex or PEM) passed to default S13 ParityProver. */
  parityVerifierPrivateKey?: string;
  /** Optional map of key_id -> private key passed to default S13 ParityProver. */
  parityVerifierPrivateKeysByKeyId?: Record<string, string>;
  /**
   * Optional signing hook used to attenuate a dedicated lifecycle CapabilityToken
   * carrying CUTOVER_DELEGATED_LIFECYCLE_CAPABILITIES when launching cutover.
   */
  signCapabilityDigest?: (digest: ContentDigest, signer: PrincipalId) => SignatureEnvelope;
  /** Optional listener invoked synchronously on each emitted OC-EVT-DELIV-* event. */
  onEvent?: (event: MigrationRunnerEvent) => void;
}

export type RunnerEvaluateShadowInput = Omit<EvaluateShadowTrafficInput, 'cap_token'> & {
  cap_token?: CapabilityToken;
};

export type RunnerSyncCdcDeltaInput = Omit<SyncCdcDeltaInput, 'cap_token'> & {
  cap_token?: CapabilityToken;
  apply_to_branch?: {
    lift_policy: LiftPolicy;
    brlc_policy: BRLCInferencePolicy;
    prior_trace_map: LiftTraceMap;
    lift_cap_token?: CapabilityToken;
  };
};

export type RunnerAdvanceCohortInput = Omit<AdvanceCohortInput, 'cap_token'> & {
  cap_token?: CapabilityToken;
};

export type RunnerTriggerRollbackInput = Omit<TriggerRollbackInput, 'cap_token'> & {
  cap_token?: CapabilityToken;
};

export type RunnerDecommissionLegacyInput = Omit<DecommissionLegacyInput, 'cap_token'> & {
  cap_token?: CapabilityToken;
};

export interface MigrationRunner extends OcCtrDeliv001Contract {
  ProvisionTenantMigrationWorkspace(
    input: ProvisionTenantWorkspaceInput,
    ctx?: ContractExecutionContext
  ): TenantMigrationWorkspace;
  AdmitSourceAdapterForDelivery(
    input: AdmitSourceAdapterInput,
    ctx?: ContractExecutionContext
  ): AdapterAdmissionOutcome;
  ExecuteTenantIngestAndLift(
    input: ExecuteIngestAndLiftInput,
    ctx?: ContractExecutionContext
  ): Promise<TenantLiftReport>;
  TriageMigrationConflictsAndQuarantines(
    input: TriageConflictsInput,
    ctx?: ContractExecutionContext
  ): TriageResolutionReport;
  CertifyAndLaunchTenantCutover(
    input: LaunchTenantCutoverInput,
    ctx?: ContractExecutionContext
  ): TenantCutoverLaunchOutcome;
  PublishAnonymizedPatternAndTelemetry(
    input: PublishDeliveryTelemetryInput,
    ctx?: ContractExecutionContext
  ): DeliveryTelemetryOutcome;

  /** Drives S20::evaluateShadowTraffic using the delegated OC-CAP-CUTOVER-SHADOW capability. */
  evaluateShadowTraffic(
    input: RunnerEvaluateShadowInput,
    ctx?: ContractExecutionContext
  ): ShadowEvalWindowReport;
  /** Drives S20::syncCdcDelta (and optional S12::applyDelta) using delegated OC-CAP-CUTOVER-CDC-SYNC. */
  syncCdcDelta(
    input: RunnerSyncCdcDeltaInput,
    ctx?: ContractExecutionContext
  ): CdcSyncBatchReceipt;
  /** Drives S20::advanceCohort using the 4-action cutover CapabilityToken (OC-CAP-CUTOVER-ADVANCE). */
  advanceCohort(
    input: RunnerAdvanceCohortInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState;
  /** Drives S20::triggerRollback using delegated OC-CAP-CUTOVER-ROLLBACK and updates workspace phase. */
  triggerRollback(
    input: RunnerTriggerRollbackInput,
    ctx?: ContractExecutionContext
  ): RollbackAttestation;
  /** Drives S20::decommissionLegacy using delegated OC-CAP-CUTOVER-DECOMMISSION and updates phase. */
  decommissionLegacy(
    input: RunnerDecommissionLegacyInput,
    ctx?: ContractExecutionContext
  ): DecommissionAttestation;

  /** Returns an immutable snapshot of a provisioned TenantMigrationWorkspace by engagement_id. */
  getWorkspace(engagementId: string): TenantMigrationWorkspace | undefined;
  /** Returns the cutover session context (tokens + S20 orchestrator) for a launched session_id. */
  getCutoverSessionContext(sessionId: string): RunnerCutoverSessionContext | undefined;
  /** Returns all emitted OC-EVT-DELIV-* ledger events in emission order. */
  getEvents(): readonly MigrationRunnerEvent[];
  /** Resolves the full CapabilityToken delegation chain for an attenuated token. */
  resolveTokenChain(token: CapabilityToken): CapabilityToken[];
  /** Exposes the underlying S02 HypergraphStore. */
  getHypergraphStore(): HypergraphStore;
  /** Exposes the underlying S03 FsmEngine. */
  getFsmEngine(): FsmEngine;
  /** Exposes the underlying S04 ProofVerifier. */
  getProofVerifier(): ProofVerifier;
  /** Exposes the underlying S05 NeuroSymbolicEngine. */
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
  /** Exposes the underlying S08 MemoryLedger. */
  getMemoryLedger(): MemoryLedger;
  /** Exposes the underlying S11 AdapterSpiHost. */
  getAdapterSpiHost(): AdapterSpiHost;
  /** Exposes the underlying S12 MigrationLifter. */
  getMigrationLifter(): MigrationLifter;
  /** Exposes the underlying S13 ParityProver. */
  getParityProver(): ParityProver;
  /** Exposes the underlying S14 ExtensionRegistry. */
  getExtensionRegistry(): ExtensionRegistry;
  /** Exposes the underlying S21 CompanyGovernanceService. */
  getGovernanceService(): CompanyGovernanceService;
}

/** Throws a typed ContractError with an OC-CTR-DELIV-001 error code. */
export function throwDeliveryError(
  code: DeliveryErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
