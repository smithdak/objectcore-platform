import {
  computeQuorumNonceDigest,
  isExactPrincipalMatch,
  MAX_QUORUM_SIGNERS,
  VerifyCapability,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  assertValidContentDigest,
  contentDigestEquals,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type AdmissionDecision,
  type AdmissionReceipt,
  type AdmissionRejection,
  type AdmitSelfImprovementInput,
  type CapabilityVerificationResult,
  type ContentDigest,
  type ContractExecutionContext,
  type ProofVerificationResult,
  type QuorumVerificationResult,
  type ResourceScopeDescriptor,
} from '@objectcore/tcb-contracts';
import {
  computeRequiredBlastRadiusTier,
  evaluateConstitutionalAxiomsInternal,
  exceedsCapabilityCeiling,
  isL0TouchProposal,
} from './axioms.js';
import { MAX_PROOF_RECEIPTS, REPLAY_BENCHMARK_PROOF_KINDS } from './constants.js';
import {
  computeAdmissionDecisionDigest,
  computeAuditChainDigest,
  computeSelfImprovementProposalDigest,
  signKernelDigest,
  type KernelSigningOptions,
} from './digest.js';

const ZERO_HEX_64 = '0'.repeat(64);

const ZERO_PROPOSAL_DIGEST: ContentDigest = {
  alg: 'blake3-256',
  domain: 'proposal',
  digest_hex: ZERO_HEX_64,
};

const ZERO_CAP_TOKEN_DIGEST: ContentDigest = {
  alg: 'blake3-256',
  domain: 'cap-token',
  digest_hex: ZERO_HEX_64,
};

function recordErrorCode(errorCodes: string[], code: string): void {
  if (!errorCodes.includes(code)) {
    errorCodes.push(code);
  }
}

/**
 * Internal implementation of AdmitSelfImprovement supporting custom kernel signing options.
 */
export function admitSelfImprovementInternal(
  input: AdmitSelfImprovementInput,
  ctx?: ContractExecutionContext,
  signingOptions?: KernelSigningOptions
): AdmissionDecision {
  if (
    !input ||
    typeof input !== 'object' ||
    !input.proposal ||
    typeof input.proposal !== 'object' ||
    !input.admission_context ||
    typeof input.admission_context !== 'object'
  ) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      'AdmitSelfImprovementInput must contain proposal and admission_context'
    );
  }

  const { proposal, proof_receipts, quorum_attestations, admission_context } = input;

  if (
    !admission_context.kernel_principal ||
    admission_context.kernel_principal.principal_class !== 'SYSTEM_KERNEL' ||
    !admission_context.kernel_principal.kernel_measurement_digest
  ) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      'admission_context.kernel_principal must be a valid SYSTEM_KERNEL PrincipalId'
    );
  }

  assertValidContentDigest(admission_context.expected_prev_audit_digest, 'E_TCB_AXIOM_INPUT_INVALID');

  if (
    !Number.isFinite(admission_context.now_tx) ||
    admission_context.now_tx < 0 ||
    !Number.isFinite(admission_context.now_utc_ms) ||
    admission_context.now_utc_ms < 0
  ) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      'admission_context must supply finite non-negative (now_tx, now_utc_ms)'
    );
  }

  const errorCodes: string[] = [];

  // 1. Validate Proposal Digest & Signature
  let safeProposalDigest: ContentDigest = ZERO_PROPOSAL_DIGEST;
  try {
    assertValidContentDigest(proposal.proposal_digest, 'E_TCB_DIGEST_MISMATCH');
    safeProposalDigest = proposal.proposal_digest;

    if (proposal.proposal_digest.domain !== 'proposal') {
      recordErrorCode(errorCodes, 'E_TCB_DIGEST_MISMATCH');
    } else {
      const expectedDigest = computeSelfImprovementProposalDigest(
        proposal,
        proposal.proposal_digest.alg,
        'OC-CANON-JSON-v1'
      );
      if (!contentDigestEquals(expectedDigest, proposal.proposal_digest)) {
        recordErrorCode(errorCodes, 'E_TCB_DIGEST_MISMATCH');
      }
    }
  } catch (err) {
    recordErrorCode(
      errorCodes,
      err instanceof ContractError ? err.code : 'E_TCB_DIGEST_MISMATCH'
    );
  }

  try {
    VerifySignature(
      {
        digest: safeProposalDigest,
        signature: proposal.proposer_signature,
        signer: proposal.proposer_principal,
        root_key_set: admission_context.root_key_set,
        revocation_frontier: admission_context.revocation_frontier,
        now_utc_ms: admission_context.now_utc_ms,
      },
      ctx
    );
  } catch (err) {
    recordErrorCode(
      errorCodes,
      err instanceof ContractError ? err.code : 'E_TCB_SIGNATURE_INVALID'
    );
  }

  // 2. L0 Boundary Check & Required BlastRadiusTier
  const isL0Touch = isL0TouchProposal(proposal, admission_context.l0_package_registry);
  if (isL0Touch && proposal.proposer_principal.principal_class !== 'HUMAN_ROOT') {
    recordErrorCode(errorCodes, 'E_TCB_L0_WRITE_DENIED');
  }

  const requiredBlastRadiusTier = computeRequiredBlastRadiusTier(
    proposal,
    admission_context.l0_package_registry
  );

  // 3. Capability Gate (VerifyCapability against fresh RevocationFrontier & BlastRadiusTier)
  const capChain = Array.isArray(proposal.proposer_cap_token_chain)
    ? proposal.proposer_cap_token_chain
    : [];
  const leafToken = capChain.length > 0 ? capChain[capChain.length - 1] : undefined;

  const requiredAction = isL0Touch ? 'OC-CAP-TCB-ADMIT-L0' : 'OC-CAP-TCB-PROPOSE-UPGRADE';
  const requiredResourceScope: ResourceScopeDescriptor = {
    tenant_ids: leafToken?.resource_scope?.tenant_ids ?? { mode: 'ALL', values: [] },
    subsystem_ids:
      Array.isArray(proposal.target_subsystems) && proposal.target_subsystems.length > 0
        ? { mode: 'EXACT_SET', values: proposal.target_subsystems }
        : (leafToken?.resource_scope?.subsystem_ids ?? { mode: 'ALL', values: [] }),
    node_prefixes:
      leafToken?.resource_scope?.node_prefixes && leafToken.resource_scope.node_prefixes.length > 0
        ? leafToken.resource_scope.node_prefixes
        : ['*'],
    max_blast_radius_tier: requiredBlastRadiusTier,
  };

  let verifiedCapability: CapabilityVerificationResult;
  try {
    verifiedCapability = VerifyCapability(
      {
        token_chain: capChain,
        required_action: requiredAction,
        required_lattice_scope: proposal.target_lattice_scope,
        required_resource_scope: requiredResourceScope,
        root_key_set: admission_context.root_key_set,
        revocation_frontier: admission_context.revocation_frontier,
        now_tx: admission_context.now_tx,
        now_utc_ms: admission_context.now_utc_ms,
      },
      ctx
    );

    if (!isExactPrincipalMatch(verifiedCapability.leaf_subject, proposal.proposer_principal)) {
      recordErrorCode(errorCodes, 'E_TCB_CAPABILITY_DENIED');
      verifiedCapability = {
        ...verifiedCapability,
        authorized: false,
      };
    }
  } catch (err) {
    recordErrorCode(
      errorCodes,
      err instanceof ContractError ? err.code : 'E_TCB_CAPABILITY_DENIED'
    );
    verifiedCapability = {
      authorized: false,
      leaf_subject: proposal.proposer_principal,
      root_issuer: proposal.proposer_principal,
      effective_actions: [],
      chain_depth: Math.max(0, capChain.length - 1),
      leaf_token_digest: leafToken?.token_digest ?? ZERO_CAP_TOKEN_DIGEST,
    };
  }

  // 4. ProofReceipt Verification (bounded to MAX_PROOF_RECEIPTS = 256)
  if (
    Array.isArray(proposal.required_proof_kinds) &&
    proposal.required_proof_kinds.includes('COUNTEREXAMPLE_WITNESS')
  ) {
    recordErrorCode(errorCodes, 'E_TCB_PROOF_BINDING_MISMATCH');
  }

  const receipts = Array.isArray(proof_receipts) ? proof_receipts : [];
  if (receipts.length > MAX_PROOF_RECEIPTS) {
    recordErrorCode(errorCodes, 'E_TCB_AXIOM_BOUND_EXCEEDED');
  }

  const verifiedProofs: ProofVerificationResult[] = [];
  const verifiedProofDigests: ContentDigest[] = [];
  const boundedReceipts = receipts.slice(0, MAX_PROOF_RECEIPTS);

  for (const receipt of boundedReceipts) {
    if (!receipt || typeof receipt !== 'object') {
      recordErrorCode(errorCodes, 'E_TCB_PROOF_BINDING_MISMATCH');
      continue;
    }
    if (receipt.proof_kind === 'COUNTEREXAMPLE_WITNESS' || receipt.counterexample_digest != null) {
      recordErrorCode(errorCodes, 'E_TCB_PROOF_BINDING_MISMATCH');
      continue;
    }

    const expectedArtifactDigest =
      REPLAY_BENCHMARK_PROOF_KINDS.has(receipt.proof_kind) &&
      contentDigestEquals(receipt.artifact_digest, proposal.replay_benchmark_digest)
        ? proposal.replay_benchmark_digest
        : proposal.artifact_digest;

    try {
      const verified = VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: expectedArtifactDigest,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: proposal.target_lattice_scope,
          committed_merkle_roots: admission_context.committed_merkle_roots,
          trusted_verifiers: admission_context.trusted_verifiers,
          root_key_set: admission_context.root_key_set,
          revocation_frontier: admission_context.revocation_frontier,
          now_tx: admission_context.now_tx,
          now_utc_ms: admission_context.now_utc_ms,
        },
        ctx
      );
      verifiedProofs.push(verified);
      verifiedProofDigests.push(verified.receipt_digest);
    } catch (err) {
      recordErrorCode(
        errorCodes,
        err instanceof ContractError ? err.code : 'E_TCB_PROOF_MISSING_OR_INVALID'
      );
    }
  }

  // 5. QuorumAttestation Verification (bounded to MAX_QUORUM_SIGNERS = 64)
  const quorums = Array.isArray(quorum_attestations) ? quorum_attestations : [];
  if (quorums.length > MAX_QUORUM_SIGNERS) {
    recordErrorCode(errorCodes, 'E_TCB_AXIOM_BOUND_EXCEEDED');
  }

  const verifiedQuorums: QuorumVerificationResult[] = [];
  const verifiedQuorumDigests: ContentDigest[] = [];
  const consumedNonces: ContentDigest[] = Array.isArray(admission_context.consumed_quorum_nonces)
    ? [...admission_context.consumed_quorum_nonces]
    : [];
  const boundedQuorums = quorums.slice(0, MAX_QUORUM_SIGNERS);

  for (const attestation of boundedQuorums) {
    if (!attestation || typeof attestation !== 'object') {
      recordErrorCode(errorCodes, 'E_TCB_QUORUM_REQUIRED');
      continue;
    }
    try {
      const verified = VerifyQuorumAttestation(
        {
          attestation,
          expected_ceremony_kind: attestation.ceremony_kind,
          expected_target_digest: safeProposalDigest,
          root_key_set: admission_context.root_key_set,
          consumed_nonces: consumedNonces,
          revocation_frontier: admission_context.revocation_frontier,
          now_tx: admission_context.now_tx,
          now_utc_ms: admission_context.now_utc_ms,
        },
        ctx
      );
      verifiedQuorums.push(verified);
      verifiedQuorumDigests.push(verified.attestation_digest);
      consumedNonces.push(
        computeQuorumNonceDigest(
          attestation.ceremony_kind,
          attestation.target_digest,
          attestation.nonce
        )
      );
    } catch (err) {
      recordErrorCode(
        errorCodes,
        err instanceof ContractError ? err.code : 'E_TCB_QUORUM_REQUIRED'
      );
    }
  }

  // 6. Conjunctive Constitutional Axiom Evaluation (AXIOM-TCB-01..08)
  const axiomBundle = evaluateConstitutionalAxiomsInternal(
    {
      target_digest: safeProposalDigest,
      canonical_inputs: {
        proposal,
        verified_capability: verifiedCapability,
        verified_proofs: verifiedProofs,
        verified_quorums: verifiedQuorums,
        expected_prev_audit_digest: admission_context.expected_prev_audit_digest,
        l0_package_registry: admission_context.l0_package_registry,
      },
      kernel_principal: admission_context.kernel_principal,
      now_tx: admission_context.now_tx,
    },
    ctx,
    signingOptions
  );

  const vetoAxioms = axiomBundle.verdicts.filter((v) => v.status === 'VETO');
  for (const veto of vetoAxioms) {
    recordErrorCode(errorCodes, veto.reason_code);
  }

  if (
    (proposal.elevation_requested || exceedsCapabilityCeiling(proposal)) &&
    vetoAxioms.some((v) => v.axiom_id === 'AXIOM-TCB-04')
  ) {
    recordErrorCode(errorCodes, 'E_TCB_CAPABILITY_CEILING_EXCEEDED');
  }

  // 7. Audit Chain Commit & SYSTEM_KERNEL Signature
  const admitted = axiomBundle.all_passed && errorCodes.length === 0;
  const newAuditDigest = computeAuditChainDigest({
    prevAuditDigest: admission_context.expected_prev_audit_digest,
    proposalDigest: safeProposalDigest,
    decision: admitted ? 'ADMITTED' : 'REJECTED',
    issuedAtTx: admission_context.now_tx,
    verdictWitnessDigests: axiomBundle.verdicts.map((v) => v.witness_digest),
    errorCodes,
  });

  if (admitted) {
    const receiptBody: Omit<AdmissionReceipt, 'kernel_signature'> = {
      admission_id: `adm-${newAuditDigest.digest_hex.slice(0, 24)}`,
      proposal_digest: safeProposalDigest,
      decision: 'ADMITTED',
      admitted_layer: proposal.target_layer,
      axiom_verdicts: axiomBundle.verdicts,
      verified_proof_digests: verifiedProofDigests,
      verified_quorum_digests: verifiedQuorumDigests,
      new_audit_digest: newAuditDigest,
      issued_at_tx: admission_context.now_tx,
      kernel_principal: admission_context.kernel_principal,
    };
    const decisionDigest = computeAdmissionDecisionDigest(receiptBody);
    return {
      ...receiptBody,
      kernel_signature: signKernelDigest(
        decisionDigest,
        admission_context.kernel_principal,
        signingOptions
      ),
    };
  }

  const rejectionBody: Omit<AdmissionRejection, 'kernel_signature'> = {
    rejection_id: `rej-${newAuditDigest.digest_hex.slice(0, 24)}`,
    proposal_digest: safeProposalDigest,
    decision: 'REJECTED',
    veto_axioms: vetoAxioms,
    error_codes: errorCodes,
    new_audit_digest: newAuditDigest,
    issued_at_tx: admission_context.now_tx,
    kernel_principal: admission_context.kernel_principal,
  };
  const decisionDigest = computeAdmissionDecisionDigest(rejectionBody);
  return {
    ...rejectionBody,
    kernel_signature: signKernelDigest(
      decisionDigest,
      admission_context.kernel_principal,
      signingOptions
    ),
  };
}

/**
 * OC-CTR-TCB-002 AdmitSelfImprovement:
 * Non-bypassable SelfImprovementAdmissionGate enforcing L0 immutability, capability semilattice
 * bounds, BlastRadiusTier, proof verification, human quorum validation, all 8 ConstitutionalAxioms,
 * and append-only audit chain commitment.
 */
export function AdmitSelfImprovement(
  input: AdmitSelfImprovementInput,
  ctx?: ContractExecutionContext
): AdmissionDecision {
  return admitSelfImprovementInternal(input, ctx);
}
