import type { AdapterSpiHost } from '@objectcore/adapter-spi';
import type { CanonicalIRService } from '@objectcore/canonical-ir';
import {
  ContractError,
  type AdapterAdmissionOutcome,
  type AdmitSourceAdapterInput,
  type AutonomyBudget,
  type BudgetEvaluationInput,
  type BudgetEvaluationResult,
  type ConstitutionalPolicyContract,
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
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type { DeltaLiftResult } from '@objectcore/decision-contracts';
import type {
  CutoverOrchestrator,
  CutoverOrchestratorOptions,
  TelemetryVerifierConfig,
} from '@objectcore/edge-strangler';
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
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type DeliveryTeamErrorCode = OcCtrDeliv001ErrorCode;

export type DeliveryTeamEvent =
  | TenantMigrationWorkspaceProvisionedEvent
  | DeliveryAdapterAdmittedEvent
  | TenantPipelineLiftedEvent
  | DeliveryConflictEscalatedEvent
  | TenantCutoverLaunchedEvent
  | DeliveryOutcomePublishedEvent;

/** Required 4-action capability vector provisioned for S20 CutoverOrchestrator (INV-DELIV-004). */
export const CUTOVER_PROVISIONED_ACTIONS = [
  'OC-CAP-CUTOVER-INIT',
  'OC-CAP-CUTOVER-ADVANCE',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
] as const;

export const DELIVERY_CAPABILITIES = {
  TENANT_PROVISION: 'OC-CAP-DELIV-TENANT-PROVISION',
  ADAPTER_ADMIT: 'OC-CAP-DELIV-ADAPTER-ADMIT',
  PIPELINE_RUN: 'OC-CAP-DELIV-PIPELINE-RUN',
  TRIAGE: 'OC-CAP-DELIV-TRIAGE',
  CUTOVER_LAUNCH: 'OC-CAP-DELIV-CUTOVER-LAUNCH',
  TELEMETRY_PUBLISH: 'OC-CAP-DELIV-TELEMETRY-PUBLISH',
} as const;

/** Throws a typed S25 ContractError with an OC-CTR-DELIV-001 error code. */
export function throwDeliveryError(
  code: DeliveryTeamErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

/** Input for autonomous customer migration engagement intake combining workspace provisioning and optional budget validation. */
export interface EngagementIntakeInput {
  workspace_input: ProvisionTenantWorkspaceInput;
  budget_evaluation?: BudgetEvaluationInput;
}

/** Result of autonomous customer migration engagement intake. */
export interface EngagementIntakeOutcome {
  workspace: TenantMigrationWorkspace;
  budget_evaluation: BudgetEvaluationResult | null;
}

/** Result of synchronizing CDC deltas through both S20 edge-strangler and S12 migration-lifter. */
export interface SyncedCdcDeltaOutcome {
  cdc_receipt: CdcSyncBatchReceipt;
  delta_lifts: DeltaLiftResult[];
}

/** Tracked state of a customer migration engagement inside S25 DeliveryTeamApp. */
export interface DeliveryEngagementRecord {
  readonly engagement_id: string;
  readonly tenant_id: string;
  workspace: TenantMigrationWorkspace;
  admitted_adapters: AdapterAdmissionOutcome[];
  lift_report: TenantLiftReport | null;
  triage_report: TriageResolutionReport | null;
  cutover_outcome: TenantCutoverLaunchOutcome | null;
  telemetry_outcome: DeliveryTelemetryOutcome | null;
  budget_evaluation: BudgetEvaluationResult | null;
  cutover_session_id: string | null;
}

export interface DeliveryTeamAppOptions {
  /** Optional S02 HypergraphStore instance (isolated store created if omitted). */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver instance. */
  latticeResolver?: LatticeResolver;
  /** Optional S03 FsmEngine instance. */
  fsmEngine?: FsmEngine;
  /** Optional S04 ProofVerifier instance. */
  proofVerifier?: ProofVerifier;
  /** Optional S05 NeuroSymbolicEngine instance. */
  neuroSymbolicEngine?: NeuroSymbolicEngine;
  /** Optional S08 MemoryLedger instance. */
  memoryLedger?: MemoryLedger;
  /** Optional S10 CanonicalIRService instance. */
  canonicalIRService?: CanonicalIRService;
  /** Optional S11 AdapterSpiHost instance. */
  adapterSpiHost?: AdapterSpiHost;
  /** Pre-registered SPI adapters keyed by adapter_id. */
  adapters?: Record<string, OcCtrSpi001Contract>;
  /** When true, unknown adapter_id lookup throws E_SPI_SOURCE_UNREACHABLE. */
  strictAdapterLookup?: boolean;
  /** Optional S12 MigrationLifter instance. */
  migrationLifter?: MigrationLifter;
  /** Optional S13 ParityProver instance. */
  parityProver?: ParityProver;
  /** Optional S14 ExtensionRegistry instance. */
  extensionRegistry?: ExtensionRegistry;
  /** Optional shared S20 CutoverOrchestrator instance (per-tenant orchestrator created if omitted). */
  cutoverOrchestrator?: CutoverOrchestrator;
  /** Optional S21 CompanyGovernanceService instance. */
  governanceService?: CompanyGovernanceService;

  /** Active RootKeySet fallback for operations without an inline root_key_set. */
  rootKeySet?: RootKeySet;
  /** Dynamic provider for RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Fallback RevocationFrontier. */
  revocationFrontier?: RevocationFrontier;
  /** Dynamic provider for RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Fallback TrustedVerifierRegistry. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Fallback committed Merkle roots. */
  committedMerkleRoots?: ContentDigest[];
  /** Dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Enforce full S01 verification even when optional trust anchors are omitted. */
  requireTcbVerification?: boolean;

  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional S02 capability token for anchored external HypergraphStore calls. */
  s02CapToken?: CapabilityToken;
  /** Optional S12 capability token for external MigrationLifter calls. */
  s12CapToken?: CapabilityToken;
  /** Optional S14 capability token chain override for ExtensionRegistry calls. */
  s14CapTokenChain?: CapabilityToken[];

  /** Verifier private key (hex or PEM) forwarded to S13 ParityProver for certificate signing. */
  verifierPrivateKey?: string;
  /** Verifier private keys keyed by key_id forwarded to S13 ParityProver. */
  verifierPrivateKeysByKeyId?: Record<string, string>;
  /** Optional policy verifier principal for S21 EvaluateAutonomyBudget. */
  policyVerifierPrincipal?: PrincipalId;
  /** Optional policy verifier private key for S21 EvaluateAutonomyBudget. */
  policyVerifierPrivateKey?: string;

  /** Optional S20 telemetry verifier config forwarded to CutoverOrchestrator. */
  telemetryVerifier?: TelemetryVerifierConfig;
  /** Optional S20 shadow evaluation hook forwarded to CutoverOrchestrator. */
  evaluateShadow?: CutoverOrchestratorOptions['evaluateShadow'];
  /** Optional S20 cohort SLA metrics hook forwarded to CutoverOrchestrator. */
  getCohortSlaMetrics?: CutoverOrchestratorOptions['getCohortSlaMetrics'];
  /** Optional S20 rollback latency simulator forwarded to CutoverOrchestrator. */
  measureRollbackLatencyMs?: CutoverOrchestratorOptions['measureRollbackLatencyMs'];

  /** Optional default ConstitutionalPolicyContract + AutonomyBudget used for automatic cutover budget gating. */
  constitutionalPolicy?: ConstitutionalPolicyContract;
  autonomyBudget?: AutonomyBudget;

  /** Optional required ResourceScopeDescriptor override for S01 VerifyCapability. */
  requiredProvisionResourceScope?: ResourceScopeDescriptor;

  /** Optional listener invoked synchronously on each emitted OC-EVT-DELIV-* event. */
  onEvent?: (event: DeliveryTeamEvent) => void;
}

export interface DeliveryTeamApp extends OcCtrDeliv001Contract {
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

  /** Intake a customer migration engagement with optional S21 AutonomyBudget validation and workspace isolation. */
  intakeCustomerEngagement(
    input: EngagementIntakeInput,
    ctx?: ContractExecutionContext
  ): EngagementIntakeOutcome;

  /** Validate S21 AutonomyBudget for a DELIVERY team action. */
  evaluateDeliveryAutonomyBudget(
    input: BudgetEvaluationInput,
    ctx?: ContractExecutionContext
  ): BudgetEvaluationResult;

  /** Register a zero-privilege SPI adapter instance with S11 AdapterSpiHost. */
  registerSpiAdapter(adapterId: string, adapter: OcCtrSpi001Contract): void;

  /** Evaluate live shadow traffic for an active cutover engagement via S20. */
  evaluateCutoverShadowTraffic(
    engagementId: string,
    input: EvaluateShadowTrafficInput,
    ctx?: ContractExecutionContext
  ): ShadowEvalWindowReport;

  /** Synchronize incremental CDC deltas via S20::syncCdcDelta and S12::applyDelta. */
  syncCutoverCdcDelta(
    engagementId: string,
    input: SyncCdcDeltaInput,
    ctx?: ContractExecutionContext
  ): SyncedCdcDeltaOutcome;

  /** Advance canary / cutover stage via S20::advanceCohort. */
  advanceCutoverCohort(
    engagementId: string,
    input: AdvanceCohortInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState;

  /** Trigger sub-second atomic rollback via S20::triggerRollback. */
  triggerCutoverRollback(
    engagementId: string,
    input: TriggerRollbackInput,
    ctx?: ContractExecutionContext
  ): RollbackAttestation;

  /** Complete legacy decommissioning and S08 archival via S20::decommissionLegacy. */
  decommissionCutoverLegacy(
    engagementId: string,
    input: DecommissionLegacyInput,
    ctx?: ContractExecutionContext
  ): DecommissionAttestation;

  /** State & event inspection helpers. */
  getWorkspace(engagementId: string): TenantMigrationWorkspace | undefined;
  getEngagement(engagementId: string): DeliveryEngagementRecord | undefined;
  getLiftReport(engagementId: string): TenantLiftReport | undefined;
  getTriageReport(engagementId: string): TriageResolutionReport | undefined;
  getCutoverOutcome(engagementId: string): TenantCutoverLaunchOutcome | undefined;
  getTelemetryOutcome(engagementId: string): DeliveryTelemetryOutcome | undefined;
  getEvents(): readonly DeliveryTeamEvent[];

  /** Underlying subsystem accessors. */
  getHypergraphStore(): HypergraphStore;
  getLatticeResolver(): LatticeResolver;
  getFsmEngine(): FsmEngine;
  getProofVerifier(): ProofVerifier;
  getNeuroSymbolicEngine(): NeuroSymbolicEngine;
  getMemoryLedger(): MemoryLedger;
  getCanonicalIRService(): CanonicalIRService;
  getAdapterSpiHost(): AdapterSpiHost;
  getMigrationLifter(): MigrationLifter;
  getParityProver(): ParityProver;
  getExtensionRegistry(): ExtensionRegistry;
  getCutoverOrchestrator(engagementId?: string): CutoverOrchestrator | undefined;
  getGovernanceService(): CompanyGovernanceService;
}
