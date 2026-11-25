import {
  ContractError,
  type BehavioralParityProof,
  type CertificateVerificationVerdict,
  type ClaimClosurePolicy,
  type EdgeAttestationProbe,
  type EdgeRenderEnvelope,
  type GenerateCertificateInput,
  type MigrationParityCertificate,
  type MigrationParityCertificateFailedEvent,
  type MigrationParityCertificateIssuedEvent,
  type MigrationParityWaiverAppliedEvent,
  type OcCtrParity001Contract,
  type OcCtrParity001ErrorCode,
  type ParityDiscrepancy,
  type ParityRulePluginInput,
  type ParityRulePluginOutput,
  type RoutingParityProof,
  type SemanticParityProof,
  type VerifiableArtifactIR,
  type VerifyCertificateInput,
} from '@objectcore/decision-contracts';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { BehavioralTraceEntry } from '@objectcore/ir-contracts';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type { ClaimGraphSnapshot, ProofVerifier } from '@objectcore/proof-verifier';
import type {
  CapabilityToken,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';

export type ParityProverEvent =
  | MigrationParityCertificateIssuedEvent
  | MigrationParityCertificateFailedEvent
  | MigrationParityWaiverAppliedEvent;

/** Per-cell behavioral parity observation override for Cert_Behavior evaluation. */
export interface BehaviorCellObservation {
  dom_structural_score?: number;
  perceptual_diff_ratio?: number;
  form_sink_parity_passed?: boolean;
  search_topk_overlap?: number;
  agent_surface_parity_passed?: boolean;
  severity?: 'INFO' | 'WARNING' | 'HIGH' | 'CRITICAL';
  expected_summary?: string;
  actual_summary?: string;
}

/** Optional deterministic behavioral cell evaluator hook. */
export type BehaviorCellEvaluator = (params: {
  cellKey: string;
  trace?: BehavioralTraceEntry;
  routePath: string;
  locale: string;
}) => BehaviorCellObservation | undefined;

/** Optional edge render probe pair verified via S04 OC-CTR-PROOF-003. */
export interface EdgeRenderProbePair {
  envelope: EdgeRenderEnvelope;
  probe: EdgeAttestationProbe;
}

/** Configuration options for S13 createParityProver(). */
export interface ParityProverOptions {
  /** Private key (hex or PEM) used to sign MigrationParityCertificate and S01 ProofReceipts. */
  verifierPrivateKey?: string;
  /** Map of key_id -> private key (hex or PEM) for multiple verifier principals. */
  verifierPrivateKeysByKeyId?: Record<string, string>;
  /** Optional default verifier principal fallback. */
  verifierPrincipal?: PrincipalId;
  /** Optional S02 HypergraphStore to inspect lifted branch assertions. */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver for locale/BRLC poset checks. */
  latticeResolver?: LatticeResolver;
  /** Optional S04 ProofVerifier instance. */
  proofVerifier?: ProofVerifier;
  /** Optional S04 capability token when invoking gated S04 operations directly. */
  s04CapToken?: CapabilityToken;
  /** Optional pre-supplied VerifiableArtifactIR inputs for Cert_Semantic design/a11y checks. */
  designA11yArtifacts?: VerifiableArtifactIR[];
  /** Optional S04 ClaimGraphSnapshot for Cert_Semantic claim-evidence checks. */
  claimGraph?: ClaimGraphSnapshot;
  /** Optional ClaimClosurePolicy override for S04 VerifyClaimClosure. */
  claimClosurePolicy?: ClaimClosurePolicy;
  /** Optional target LatticeCoord override for S04 proof checks. */
  targetCoord?: LatticeCoord;
  /** Optional S04 EdgeRenderEnvelope + EdgeAttestationProbe pairs for Cert_Behavior. */
  edgeRenderProbes?: EdgeRenderProbePair[];
  /** Optional per-cell behavioral observations keyed by trace key or route path. */
  behaviorObservations?: Record<string, BehaviorCellObservation>;
  /** Optional custom behavioral cell evaluator hook. */
  behaviorCellEvaluator?: BehaviorCellEvaluator;
  /** Optional RootKeySet used by evaluateParityRulePlugin when verifying tokens. */
  rootKeySet?: RootKeySet;
  /** Optional RevocationFrontier used by evaluateParityRulePlugin when verifying tokens. */
  revocationFrontier?: RevocationFrontier;
  /** Optional capability token chain resolver for attenuated tokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional required ResourceScopeDescriptor override for S01 VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional synchronous event listener for OC-EVT-PARITY-* events. */
  onEvent?: (event: ParityProverEvent) => void;
}

export interface RoutingEvaluationResult {
  proof: RoutingParityProof;
  unexpected404Or5xxRefs: Set<string>;
}

export interface SemanticEvaluationResult {
  proof: SemanticParityProof;
}

export interface BehavioralEvaluationResult {
  proof: BehavioralParityProof;
}

export interface ParityProver extends OcCtrParity001Contract {
  generateCertificate(
    input: GenerateCertificateInput,
    ctx?: ContractExecutionContext
  ): MigrationParityCertificate;
  verifyCertificateSignature(
    input: VerifyCertificateInput,
    ctx?: ContractExecutionContext
  ): CertificateVerificationVerdict;
  evaluateParityRulePlugin(
    input: ParityRulePluginInput,
    ctx?: ContractExecutionContext
  ): ParityRulePluginOutput;
  /** Returns all emitted OC-EVT-PARITY-* ledger events in emission order. */
  getEvents(): readonly ParityProverEvent[];
}

export type { ParityDiscrepancy };

/** Throw a typed ContractError with an OC-CTR-PARITY-001 error code. */
export function throwParityError(
  code: OcCtrParity001ErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
