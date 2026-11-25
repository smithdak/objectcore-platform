import {
  AttenuateCapability,
  VerifyCapability,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type {
  AdmissionDecision,
  AdmitSelfImprovementInput,
  AttenuateCapabilityInput,
  AxiomEvalContext,
  AxiomEvaluationBundle,
  CapabilityToken,
  CapabilityVerificationResult,
  ComputeCanonicalDigestInput,
  ContentDigest,
  ContractExecutionContext,
  EvaluateAxiomsInput,
  OcCtrTcb001Contract,
  OcCtrTcb002Contract,
  ProofVerificationResult,
  QuorumVerificationResult,
  SignatureVerificationResult,
  VerifyCapabilityInput,
  VerifyProofReceiptInput,
  VerifyQuorumInput,
  VerifySignatureInput,
} from '@objectcore/tcb-contracts';
import { admitSelfImprovementInternal } from './admission.js';
import { evaluateConstitutionalAxiomsInternal } from './axioms.js';
import type { KernelSigningOptions } from './digest.js';

/** Configuration options for createTcbKernelService(). */
export type TcbKernelServiceOptions = KernelSigningOptions;

/** Combined Layer-0 TCB Kernel service implementing both OC-CTR-TCB-001 and OC-CTR-TCB-002. */
export interface TcbKernelService extends OcCtrTcb001Contract, OcCtrTcb002Contract {
  ComputeCanonicalDigest(input: ComputeCanonicalDigestInput, ctx?: ContractExecutionContext): ContentDigest;
  VerifySignature(input: VerifySignatureInput, ctx?: ContractExecutionContext): SignatureVerificationResult;
  VerifyCapability(input: VerifyCapabilityInput, ctx?: ContractExecutionContext): CapabilityVerificationResult;
  AttenuateCapability(input: AttenuateCapabilityInput, ctx?: ContractExecutionContext): CapabilityToken;
  VerifyProofReceipt(input: VerifyProofReceiptInput, ctx?: ContractExecutionContext): ProofVerificationResult;
  VerifyQuorumAttestation(input: VerifyQuorumInput, ctx?: ContractExecutionContext): QuorumVerificationResult;
  EvaluateConstitutionalAxioms: {
    (input: EvaluateAxiomsInput, ctx?: ContractExecutionContext): AxiomEvaluationBundle;
    (input: AxiomEvalContext, ctx?: ContractExecutionContext): AxiomEvaluationBundle;
  };
  AdmitSelfImprovement(input: AdmitSelfImprovementInput, ctx?: ContractExecutionContext): AdmissionDecision;
}

/**
 * Instantiate the S01 OC-TCB-KERNEL service implementing both OcCtrTcb001Contract
 * and OcCtrTcb002Contract with pure, deterministic, side-effect-free operations.
 */
export function createTcbKernelService(options?: TcbKernelServiceOptions): TcbKernelService {
  const evaluateConstitutionalAxioms: TcbKernelService['EvaluateConstitutionalAxioms'] = (
    input: EvaluateAxiomsInput | AxiomEvalContext,
    ctx?: ContractExecutionContext
  ): AxiomEvaluationBundle => evaluateConstitutionalAxiomsInternal(input, ctx, options);

  return {
    ComputeCanonicalDigest,
    VerifySignature,
    VerifyCapability,
    AttenuateCapability,
    VerifyProofReceipt,
    VerifyQuorumAttestation,
    EvaluateConstitutionalAxioms: evaluateConstitutionalAxioms,
    AdmitSelfImprovement: (input, ctx) => admitSelfImprovementInternal(input, ctx, options),
  };
}
