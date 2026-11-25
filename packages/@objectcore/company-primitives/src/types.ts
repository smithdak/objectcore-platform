import {
  ContractError,
  type ApprovalRequest,
  type AutonomyBudget,
  type AutonomyBudgetUpdatedEvent,
  type BudgetEvaluationInput,
  type BudgetEvaluationResult,
  type ConstitutionalEmergencyFrozenEvent,
  type ConstitutionalPolicyContract,
  type ContractExecutionContext,
  type CreateApprovalRequestInput,
  type CustodyActionInput,
  type CustodyVerificationReceipt,
  type EmergencyFreezeInput,
  type EmergencyFreezeReceipt,
  type EmitOutcomeTelemetryInput,
  type FSMTransitionRef,
  type GovernanceApprovalRequestedEvent,
  type OcCtrGov001Contract,
  type OcCtrGov001ErrorCode,
  type OutcomeTelemetryEmittedEvent,
  type OutcomeTelemetryEvent,
  type PrincipalRole,
  type RootCustodyVerifiedEvent,
  type TeamId,
  type UpdateAutonomyBudgetInput,
} from '@objectcore/company-contracts';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type { ChainVerificationResult } from '@objectcore/graph-contracts';
import type { MemoryLedger } from '@objectcore/memory-ledger';
import type { QuotaUtilizationReport } from '@objectcore/protocol-contracts';
import type {
  AutonomyTier,
  BlastRadiusTier,
  CapabilityToken,
  CeremonyKind,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type CompanyGovernanceErrorCode = OcCtrGov001ErrorCode;

export type CompanyGovernanceEvent =
  | RootCustodyVerifiedEvent
  | AutonomyBudgetUpdatedEvent
  | GovernanceApprovalRequestedEvent
  | ConstitutionalEmergencyFrozenEvent
  | OutcomeTelemetryEmittedEvent;

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export const DEFAULT_S21_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S21'] },
  node_prefixes: ['/subsystems/s21'],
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

export const CEREMONY_ALLOWED_ROLES: Readonly<Record<CeremonyKind, readonly PrincipalRole[]>> = {
  TCB_MUTATION: ['TCB_CUSTODIAN'],
  ROOT_KEY_ROTATION: ['TCB_CUSTODIAN'],
  GENESIS_BOOT: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER'],
  AUTONOMY_CEILING_ELEVATION: ['CONSTITUTIONAL_SIGNER'],
  EMERGENCY_CIRCUIT_BREAK_RESET: ['EMERGENCY_BREAKER'],
};

export const DEFAULT_POLICY_PROOF_TTL_TX = 100;
export const DEFAULT_POLICY_PROOF_TTL_MS = 60_000;

export function throwGovError(
  code: CompanyGovernanceErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export interface CompanyGovernanceServiceOptions {
  /** Optional S03 FsmEngine used by CreateApprovalRequest to replay transition_ref chains. */
  fsmEngine?: FsmEngine;
  /** Optional CapabilityToken used when invoking S03 VerifyTransitionChain. */
  s03CapToken?: CapabilityToken;
  /** Optional custom transition chain verifier hook overriding S03 FsmEngine lookup. */
  verifyTransitionChain?: (
    transitionRef: FSMTransitionRef,
    input: CreateApprovalRequestInput,
    ctx?: ContractExecutionContext
  ) => ChainVerificationResult;
  /** Require S03 fsmEngine or verifyTransitionChain hook on CreateApprovalRequest. */
  requireS03Verification?: boolean;
  /** Optional S08 MemoryLedger used by EmitOutcomeTelemetry to verify quota headroom. */
  memoryLedger?: MemoryLedger;
  /** Optional CapabilityToken used when invoking S08 GetQuotaTelemetry. */
  s08CapToken?: CapabilityToken;
  /** Optional tenant_id used for S08 GetQuotaTelemetry calls (defaults to token tenant or 'default'). */
  telemetryTenantId?: string;
  /** Optional custom S08 quota telemetry hook. */
  getQuotaTelemetry?: (
    input: EmitOutcomeTelemetryInput,
    ctx?: ContractExecutionContext
  ) => QuotaUtilizationReport;
  /** Require S08 memoryLedger or getQuotaTelemetry hook on EmitOutcomeTelemetry. */
  requireS08TelemetryCheck?: boolean;
  /** Committed Merkle roots against which attached ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Require explicit committedMerkleRoots instead of falling back to receipt.merkle_root. */
  requireCommittedMerkleRoots?: boolean;
  /** Optional fallback TrustedVerifierRegistry. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional fallback RootKeySet. */
  rootKeySet?: RootKeySet;
  /** Dynamic provider for RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Optional fallback RevocationFrontier. */
  revocationFrontier?: RevocationFrontier;
  /** Dynamic provider for RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Optional required ResourceScopeDescriptor override for VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional verifier principal used to sign EvaluateAutonomyBudget policy_proofs. */
  policyVerifierPrincipal?: PrincipalId;
  /** Optional private key (hex or PEM) for policyVerifierPrincipal. */
  policyVerifierPrivateKey?: string;
  /** Optional tx validity window for EvaluateAutonomyBudget policy_proof (default 100). */
  policyProofTtlTx?: number;
  /** Optional UTC ms validity window for EvaluateAutonomyBudget policy_proof (default 60_000). */
  policyProofTtlMs?: number;
  /** If true, EvaluateAutonomyBudget throws E_GOV_EMERGENCY_FROZEN / E_GOV_BUDGET_EXCEEDED on DENY_*. */
  throwOnBudgetDeny?: boolean;
  /** Optional listener invoked synchronously whenever an OC-EVT-GOV-* event is emitted. */
  onEvent?: (event: CompanyGovernanceEvent) => void;
}

export interface CompanyGovernanceService extends OcCtrGov001Contract {
  VerifyRootCustodyAction(
    input: CustodyActionInput,
    ctx?: ContractExecutionContext
  ): CustodyVerificationReceipt;
  UpdateAutonomyBudget(
    input: UpdateAutonomyBudgetInput,
    ctx?: ContractExecutionContext
  ): AutonomyBudget;
  EvaluateAutonomyBudget(
    input: BudgetEvaluationInput,
    ctx?: ContractExecutionContext
  ): BudgetEvaluationResult;
  CreateApprovalRequest(
    input: CreateApprovalRequestInput,
    ctx?: ContractExecutionContext
  ): ApprovalRequest;
  TriggerEmergencyFreeze(
    input: EmergencyFreezeInput,
    ctx?: ContractExecutionContext
  ): EmergencyFreezeReceipt;
  EmitOutcomeTelemetry(
    input: EmitOutcomeTelemetryInput,
    ctx?: ContractExecutionContext
  ): OutcomeTelemetryEvent;
  /** Returns the latest stored AutonomyBudget for a team_id, if updated through this service. */
  getTeamBudget(teamId: TeamId): AutonomyBudget | undefined;
  /** Returns the recorded freeze state for policy_id if TriggerEmergencyFreeze was called on this service. */
  getPolicyFreezeState(policyId: string): boolean | undefined;
  /** Returns all emitted OC-EVT-GOV-* events in emission order. */
  getEvents(): readonly CompanyGovernanceEvent[];
  /** Returns all emitted OutcomeTelemetryEvent records in emission order. */
  getTelemetryEvents(): readonly OutcomeTelemetryEvent[];
  /** Returns a previously persisted ConstitutionalPolicyContract freeze snapshot if tracked. */
  applyFreezeReceipt(
    policy: ConstitutionalPolicyContract,
    receipt: EmergencyFreezeReceipt
  ): ConstitutionalPolicyContract;
}
