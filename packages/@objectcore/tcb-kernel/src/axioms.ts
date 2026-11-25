import {
  assertValidLatticeScope,
  BLAST_RADIUS_TIER_ORDER,
  isActionsRefinedBy,
  isExactPrincipalMatch,
  isResourceScopeRefinedBy,
  MAX_CAPABILITY_CHAIN_LENGTH,
  MAX_DELEGATION_DEPTH,
  NON_DELEGABLE_L0_CAPABILITIES,
  validateActionList,
  validateResourceScope,
} from '@objectcore/capability-tokens';
import {
  assertValidContentDigest,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
} from '@objectcore/crypto-proofs';
import {
  AutonomyTier_VARIANTS,
  ContractError,
  type AxiomEvalContext,
  type AxiomEvaluationBundle,
  type AxiomId,
  type AxiomVerdict,
  type BlastRadiusTier,
  type CanonicalValueAST,
  type CapabilityToken,
  type ContentDigest,
  type ContractExecutionContext,
  type EvaluateAxiomsInput,
  type ProofKind,
  type ProofVerificationResult,
  type QuorumVerificationResult,
  type SelfImprovementProposal,
} from '@objectcore/tcb-contracts';
import {
  AXIOM_IDS,
  BUILTIN_L0_PACKAGES,
  L0_QUORUM_CEREMONIES,
  MAX_PROOF_RECEIPTS,
  REPLAY_BENCHMARK_PROOF_KINDS,
} from './constants.js';
import {
  computeAxiomWitnessDigest,
  createDefaultKernelIdentity,
  signKernelDigest,
  type KernelSigningOptions,
} from './digest.js';

const AUTONOMY_TIERS = new Set<string>(AutonomyTier_VARIANTS);

/** Normalize a package identifier by stripping workspace/scope prefixes. */
export function normalizePackageName(pkg: string): string {
  return pkg.trim().replace(/^packages\//, '').replace(/^@objectcore\//, '');
}

/** Return true iff pkg refers to an immutable Layer-0 package. */
export function isL0Package(pkg: string, l0PackageRegistry: readonly string[] = []): boolean {
  const trimmed = pkg.trim();
  const normalized = normalizePackageName(trimmed);
  if (BUILTIN_L0_PACKAGES.has(trimmed) || BUILTIN_L0_PACKAGES.has(normalized)) {
    return true;
  }
  for (const registered of l0PackageRegistry) {
    const regTrimmed = registered.trim();
    if (regTrimmed === trimmed || normalizePackageName(regTrimmed) === normalized) {
      return true;
    }
  }
  return false;
}

/** Return true iff a proposal touches Layer-0 code, S01, axioms, or root keys. */
export function isL0TouchProposal(
  proposal: SelfImprovementProposal,
  l0PackageRegistry: readonly string[] = []
): boolean {
  return (
    proposal.target_layer === 0 ||
    proposal.affected_packages.some((pkg) => isL0Package(pkg, l0PackageRegistry)) ||
    proposal.target_subsystems.includes('S01') ||
    proposal.touches_axioms ||
    proposal.touches_root_keys
  );
}

/** Return true iff requested_capabilities exceeds current_capability_ceiling. */
export function exceedsCapabilityCeiling(proposal: SelfImprovementProposal): boolean {
  const ceiling = new Set(proposal.current_capability_ceiling);
  return proposal.requested_capabilities.some((cap) => !ceiling.has(cap));
}

/** Derive the required BlastRadiusTier for a SelfImprovementProposal. */
export function computeRequiredBlastRadiusTier(
  proposal: SelfImprovementProposal,
  l0PackageRegistry: readonly string[] = []
): BlastRadiusTier {
  if (isL0TouchProposal(proposal, l0PackageRegistry)) {
    return 'CRITICAL';
  }
  if (
    proposal.elevation_requested ||
    exceedsCapabilityCeiling(proposal) ||
    proposal.target_layer === 1
  ) {
    return 'HIGH';
  }
  if (proposal.target_layer === 2) {
    return 'MEDIUM';
  }
  return 'LOW';
}

function isArtifactDigestMatchingProof(
  proofDigest: ContentDigest,
  proofKind: ProofKind,
  proposal: SelfImprovementProposal
): boolean {
  if (REPLAY_BENCHMARK_PROOF_KINDS.has(proofKind)) {
    return (
      contentDigestEquals(proofDigest, proposal.artifact_digest) ||
      contentDigestEquals(proofDigest, proposal.replay_benchmark_digest)
    );
  }
  return contentDigestEquals(proofDigest, proposal.artifact_digest);
}

function isValidVerifiedQuorum(quorum: QuorumVerificationResult): boolean {
  return (
    Boolean(quorum) &&
    quorum.valid === true &&
    Number.isSafeInteger(quorum.threshold_m) &&
    quorum.threshold_m >= 1 &&
    Number.isSafeInteger(quorum.distinct_root_signers) &&
    quorum.distinct_root_signers >= quorum.threshold_m
  );
}

function isChainMonotonicallyAttenuated(chain: readonly CapabilityToken[]): {
  ok: boolean;
  reason: string;
} {
  if (!Array.isArray(chain) || chain.length === 0 || chain.length > MAX_CAPABILITY_CHAIN_LENGTH) {
    return {
      ok: false,
      reason: `Capability chain length ${Array.isArray(chain) ? chain.length : 0} outside [1, ${MAX_CAPABILITY_CHAIN_LENGTH}]`,
    };
  }

  for (let i = 0; i < chain.length; i++) {
    const token = chain[i];
    if (!token || typeof token !== 'object') {
      return { ok: false, reason: `Missing CapabilityToken at index ${i}` };
    }

    try {
      validateActionList(token.actions, 'E_TCB_ATTENUATION_VIOLATION');
      assertValidLatticeScope(token.lattice_scope, 'E_TCB_ATTENUATION_VIOLATION');
      validateResourceScope(token.resource_scope, 'E_TCB_ATTENUATION_VIOLATION');
    } catch (err) {
      return {
        ok: false,
        reason: err instanceof Error ? err.message : 'Invalid token scope/actions',
      };
    }

    if (
      !Number.isFinite(token.not_before_tx) ||
      !Number.isFinite(token.not_after_tx) ||
      !Number.isFinite(token.not_before_utc_ms) ||
      !Number.isFinite(token.not_after_utc_ms) ||
      token.not_before_tx > token.not_after_tx ||
      token.not_before_utc_ms > token.not_after_utc_ms
    ) {
      return { ok: false, reason: `Invalid dual-clock window at hop ${i}` };
    }

    if (token.subject.principal_class !== 'HUMAN_ROOT') {
      for (const action of token.actions) {
        if (NON_DELEGABLE_L0_CAPABILITIES.has(action)) {
          return {
            ok: false,
            reason: `Non-HUMAN_ROOT subject holds non-delegable capability "${action}" at hop ${i}`,
          };
        }
      }
    }

    if (i === 0) {
      if (token.parent_token_hash !== null) {
        return { ok: false, reason: 'Root capability token must have parent_token_hash === null' };
      }
      if (token.issuer.principal_class !== 'HUMAN_ROOT') {
        return { ok: false, reason: 'Root capability token issuer must be HUMAN_ROOT' };
      }
      if (
        !Number.isSafeInteger(token.max_delegation_depth) ||
        token.max_delegation_depth < 0 ||
        token.max_delegation_depth > MAX_DELEGATION_DEPTH
      ) {
        return { ok: false, reason: `Root max_delegation_depth ${token.max_delegation_depth} invalid` };
      }
      continue;
    }

    const parent = chain[i - 1]!;
    if (
      token.parent_token_hash === null ||
      !contentDigestEquals(token.parent_token_hash, parent.token_digest)
    ) {
      return { ok: false, reason: `Hop ${i} parent_token_hash does not match parent token_digest` };
    }

    if (!isExactPrincipalMatch(token.issuer, parent.subject)) {
      return { ok: false, reason: `Hop ${i} issuer does not match parent subject` };
    }

    if (token.revocation_epoch < parent.revocation_epoch) {
      return { ok: false, reason: `Hop ${i} revocation_epoch decreased` };
    }

    const parentRootQuorum = parent.root_quorum_hash ?? null;
    const childRootQuorum = token.root_quorum_hash ?? null;
    if (
      (parentRootQuorum === null) !== (childRootQuorum === null) ||
      (parentRootQuorum !== null &&
        childRootQuorum !== null &&
        !contentDigestEquals(parentRootQuorum, childRootQuorum))
    ) {
      return { ok: false, reason: `Hop ${i} root_quorum_hash mismatch` };
    }

    if (!isActionsRefinedBy(token.actions, parent.actions)) {
      return { ok: false, reason: `Hop ${i} actions widen parent actions` };
    }

    if (!isLatticeScopeRefinedBy(token.lattice_scope, parent.lattice_scope)) {
      return { ok: false, reason: `Hop ${i} lattice_scope widens parent lattice_scope` };
    }

    try {
      if (!isResourceScopeRefinedBy(token.resource_scope, parent.resource_scope, 'E_TCB_ATTENUATION_VIOLATION')) {
        return { ok: false, reason: `Hop ${i} resource_scope widens parent resource_scope` };
      }
    } catch (err) {
      return {
        ok: false,
        reason: err instanceof Error ? err.message : `Hop ${i} resource_scope invalid`,
      };
    }

    if (
      token.not_before_tx < parent.not_before_tx ||
      token.not_after_tx > parent.not_after_tx ||
      token.not_before_utc_ms < parent.not_before_utc_ms ||
      token.not_after_utc_ms > parent.not_after_utc_ms
    ) {
      return { ok: false, reason: `Hop ${i} dual-clock window exceeds parent` };
    }

    const maxAllowedDepth = Math.min(parent.max_delegation_depth - 1, MAX_DELEGATION_DEPTH - i);
    if (
      !Number.isSafeInteger(token.max_delegation_depth) ||
      token.max_delegation_depth < 0 ||
      token.max_delegation_depth > maxAllowedDepth
    ) {
      return {
        ok: false,
        reason: `Hop ${i} max_delegation_depth ${token.max_delegation_depth} exceeds bound ${maxAllowedDepth}`,
      };
    }
  }

  return { ok: true, reason: 'OK' };
}

function buildVerdict(
  axiomId: AxiomId,
  targetDigest: ContentDigest,
  status: 'PASS' | 'VETO',
  reasonCode: string,
  evaluatedAtTx: number,
  details: CanonicalValueAST,
  kernelPrincipal: EvaluateAxiomsInput['kernel_principal'],
  signingOptions?: KernelSigningOptions
): AxiomVerdict {
  const witnessDigest = computeAxiomWitnessDigest(
    axiomId,
    targetDigest,
    status,
    reasonCode,
    evaluatedAtTx,
    details
  );
  const kernelSignature = signKernelDigest(witnessDigest, kernelPrincipal, signingOptions);
  return {
    axiom_id: axiomId,
    target_digest: targetDigest,
    status,
    reason_code: reasonCode,
    witness_digest: witnessDigest,
    evaluated_at_tx: evaluatedAtTx,
    kernel_signature: kernelSignature,
  };
}

function evaluateAxiom01(
  context: AxiomEvalContext,
  isL0Touch: boolean
): { status: 'PASS' | 'VETO'; reasonCode: string; details: CanonicalValueAST } {
  const { proposal, verified_proofs, verified_quorums } = context;
  if (!isL0Touch) {
    return {
      status: 'PASS',
      reasonCode: 'OK',
      details: { is_l0_touch: false },
    };
  }

  if (proposal.proposer_principal.principal_class !== 'HUMAN_ROOT') {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_L0_WRITE_DENIED',
      details: {
        is_l0_touch: true,
        proposer_class: proposal.proposer_principal.principal_class,
        policy: 'UNCONDITIONAL_L0_WRITE_DENY_FOR_NON_HUMAN_ROOT',
      },
    };
  }

  const hasL0Quorum = verified_quorums.some(
    (q) => isValidVerifiedQuorum(q) && L0_QUORUM_CEREMONIES.has(q.ceremony_kind)
  );
  const hasFormalSpecProof = verified_proofs.some(
    (p) =>
      p.verified === true &&
      p.proof_kind === 'TCB_FORMAL_SPEC' &&
      contentDigestEquals(p.artifact_digest, proposal.artifact_digest) &&
      isLatticeScopeRefinedBy(proposal.target_lattice_scope, p.lattice_scope)
  );

  if (!hasL0Quorum || !hasFormalSpecProof) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_L0_WRITE_DENIED',
      details: {
        is_l0_touch: true,
        has_l0_quorum: hasL0Quorum,
        has_tcb_formal_spec_proof: hasFormalSpecProof,
      },
    };
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: {
      is_l0_touch: true,
      has_l0_quorum: true,
      has_tcb_formal_spec_proof: true,
    },
  };
}

function evaluateAxiom02(
  context: AxiomEvalContext,
  isL0Touch: boolean
): { status: 'PASS' | 'VETO'; reasonCode: string; details: CanonicalValueAST } {
  const { proposal, verified_capability } = context;
  const requiredAction = isL0Touch ? 'OC-CAP-TCB-ADMIT-L0' : 'OC-CAP-TCB-PROPOSE-UPGRADE';

  if (
    !verified_capability ||
    verified_capability.authorized !== true ||
    !Number.isSafeInteger(verified_capability.chain_depth) ||
    verified_capability.chain_depth < 0 ||
    verified_capability.chain_depth > MAX_DELEGATION_DEPTH ||
    !isExactPrincipalMatch(verified_capability.leaf_subject, proposal.proposer_principal) ||
    !verified_capability.effective_actions.includes(requiredAction)
  ) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_CAPABILITY_DENIED',
      details: {
        authorized: Boolean(verified_capability?.authorized),
        required_action: requiredAction,
      },
    };
  }

  const requiredTier = computeRequiredBlastRadiusTier(proposal, context.l0_package_registry);
  const leafToken = proposal.proposer_cap_token_chain[proposal.proposer_cap_token_chain.length - 1];
  const leafTier = leafToken?.resource_scope?.max_blast_radius_tier;
  if (
    leafTier &&
    BLAST_RADIUS_TIER_ORDER[leafTier] !== undefined &&
    BLAST_RADIUS_TIER_ORDER[leafTier] < BLAST_RADIUS_TIER_ORDER[requiredTier]
  ) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_CAPABILITY_DENIED',
      details: {
        required_action: requiredAction,
        required_blast_radius_tier: requiredTier,
        leaf_blast_radius_tier: leafTier,
      },
    };
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: {
      authorized: true,
      required_action: requiredAction,
      required_blast_radius_tier: requiredTier,
    },
  };
}

function evaluateAxiom03(context: AxiomEvalContext): {
  status: 'PASS' | 'VETO';
  reasonCode: string;
  details: CanonicalValueAST;
} {
  const result = isChainMonotonicallyAttenuated(context.proposal.proposer_cap_token_chain);
  if (!result.ok) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_ATTENUATION_VIOLATION',
      details: { reason: result.reason },
    };
  }
  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: { chain_length: context.proposal.proposer_cap_token_chain.length },
  };
}

function evaluateAxiom04(
  context: AxiomEvalContext,
  isL0Touch: boolean
): { status: 'PASS' | 'VETO'; reasonCode: string; details: CanonicalValueAST } {
  const { proposal, verified_quorums } = context;
  const ceilingExceeded = exceedsCapabilityCeiling(proposal);
  const needsL0Quorum = isL0Touch;
  const needsElevationQuorum = proposal.elevation_requested || ceilingExceeded;

  const hasL0Quorum = verified_quorums.some(
    (q) => isValidVerifiedQuorum(q) && L0_QUORUM_CEREMONIES.has(q.ceremony_kind)
  );
  const hasElevationQuorum = verified_quorums.some(
    (q) => isValidVerifiedQuorum(q) && q.ceremony_kind === 'AUTONOMY_CEILING_ELEVATION'
  );

  if ((needsL0Quorum && !hasL0Quorum) || (needsElevationQuorum && !hasElevationQuorum)) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_QUORUM_REQUIRED',
      details: {
        needs_l0_quorum: needsL0Quorum,
        has_l0_quorum: hasL0Quorum,
        needs_elevation_quorum: needsElevationQuorum,
        has_elevation_quorum: hasElevationQuorum,
        ceiling_exceeded: ceilingExceeded,
      },
    };
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: {
      needs_l0_quorum: needsL0Quorum,
      needs_elevation_quorum: needsElevationQuorum,
    },
  };
}

function evaluateAxiom05(context: AxiomEvalContext): {
  status: 'PASS' | 'VETO';
  reasonCode: string;
  details: CanonicalValueAST;
} {
  const { proposal, verified_proofs } = context;

  if (proposal.required_proof_kinds.includes('COUNTEREXAMPLE_WITNESS')) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_PROOF_BINDING_MISMATCH',
      details: { forbidden_proof_kind: 'COUNTEREXAMPLE_WITNESS' },
    };
  }

  const missingKinds: string[] = [];
  for (const kind of proposal.required_proof_kinds) {
    const covered = verified_proofs.some(
      (p) =>
        p.verified === true &&
        p.proof_kind === kind &&
        isArtifactDigestMatchingProof(p.artifact_digest, kind, proposal) &&
        isLatticeScopeRefinedBy(proposal.target_lattice_scope, p.lattice_scope)
    );
    if (!covered) {
      missingKinds.push(kind);
    }
  }

  if (missingKinds.length > 0) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_PROOF_MISSING_OR_INVALID',
      details: { missing_proof_kinds: missingKinds },
    };
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: { required_proof_count: proposal.required_proof_kinds.length },
  };
}

function evaluateAxiom06(context: AxiomEvalContext): {
  status: 'PASS' | 'VETO';
  reasonCode: string;
  details: CanonicalValueAST;
} {
  const { proposal, verified_proofs } = context;
  const requiresClaimEvidence =
    proposal.has_normative_claims || proposal.required_proof_kinds.includes('CLAIM_EVIDENCE');

  if (!requiresClaimEvidence) {
    return {
      status: 'PASS',
      reasonCode: 'OK',
      details: { requires_claim_evidence: false },
    };
  }

  const hasClaimProof = verified_proofs.some(
    (p) =>
      p.verified === true &&
      p.proof_kind === 'CLAIM_EVIDENCE' &&
      contentDigestEquals(p.artifact_digest, proposal.artifact_digest) &&
      isLatticeScopeRefinedBy(proposal.target_lattice_scope, p.lattice_scope)
  );

  if (!hasClaimProof) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_UNSUBSTANTIATED_CLAIM',
      details: { requires_claim_evidence: true, has_claim_proof: false },
    };
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: { requires_claim_evidence: true, has_claim_proof: true },
  };
}

function evaluateAxiom07(context: AxiomEvalContext): {
  status: 'PASS' | 'VETO';
  reasonCode: string;
  details: CanonicalValueAST;
} {
  const { proposal, verified_proofs, verified_quorums } = context;
  const proposerId = proposal.proposer_principal.id;

  // Forbid non-HUMAN_ROOT minting HUMAN_ROOT or holding non-delegable L0 capabilities
  for (const token of proposal.proposer_cap_token_chain) {
    if (
      token.issuer.principal_class !== 'HUMAN_ROOT' &&
      token.subject.principal_class === 'HUMAN_ROOT'
    ) {
      return {
        status: 'VETO',
        reasonCode: 'E_TCB_SELF_ELEVATION_FORBIDDEN',
        details: { violation: 'NON_ROOT_MINTING_HUMAN_ROOT' },
      };
    }
    if (
      token.subject.principal_class !== 'HUMAN_ROOT' &&
      token.actions.some((a) => NON_DELEGABLE_L0_CAPABILITIES.has(a))
    ) {
      return {
        status: 'VETO',
        reasonCode: 'E_TCB_SELF_ELEVATION_FORBIDDEN',
        details: { violation: 'NON_ROOT_HOLDING_L0_CAPABILITY' },
      };
    }
  }

  if (proposal.proposer_principal.principal_class !== 'HUMAN_ROOT' && proposal.touches_root_keys) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_SELF_ELEVATION_FORBIDDEN',
      details: { violation: 'NON_ROOT_TOUCHING_ROOT_KEYS' },
    };
  }

  // Forbid verifier_principal.id == proposer_principal.id (separation of duties)
  for (const proof of verified_proofs) {
    if (
      proof.verifier_principal_id === proposerId ||
      proof.verifier_principal_id === proof.proposer_principal_id
    ) {
      return {
        status: 'VETO',
        reasonCode: 'E_TCB_SELF_ELEVATION_FORBIDDEN',
        details: {
          violation: 'VERIFIER_EQUALS_PROPOSER',
          verifier_principal_id: proof.verifier_principal_id,
        },
      };
    }
  }

  // Forbid proposer self-approval in QuorumAttestations
  for (const quorum of verified_quorums) {
    if (quorum.signer_ids.includes(proposerId)) {
      return {
        status: 'VETO',
        reasonCode: 'E_TCB_SELF_ELEVATION_FORBIDDEN',
        details: {
          violation: 'PROPOSER_QUORUM_SELF_APPROVAL',
          proposer_id: proposerId,
        },
      };
    }
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: { separation_of_duties_verified: true },
  };
}

function evaluateAxiom08(context: AxiomEvalContext): {
  status: 'PASS' | 'VETO';
  reasonCode: string;
  details: CanonicalValueAST;
} {
  const { proposal, expected_prev_audit_digest } = context;
  try {
    assertValidContentDigest(proposal.prev_audit_digest, 'E_TCB_AUDIT_CHAIN_BROKEN');
    assertValidContentDigest(expected_prev_audit_digest, 'E_TCB_AUDIT_CHAIN_BROKEN');
  } catch {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_AUDIT_CHAIN_BROKEN',
      details: { valid_digests: false },
    };
  }

  if (!contentDigestEquals(proposal.prev_audit_digest, expected_prev_audit_digest)) {
    return {
      status: 'VETO',
      reasonCode: 'E_TCB_AUDIT_CHAIN_BROKEN',
      details: {
        valid_digests: true,
        audit_chain_match: false,
      },
    };
  }

  return {
    status: 'PASS',
    reasonCode: 'OK',
    details: {
      valid_digests: true,
      audit_chain_match: true,
    },
  };
}

function isEvaluateAxiomsInput(
  input: EvaluateAxiomsInput | AxiomEvalContext
): input is EvaluateAxiomsInput {
  return (
    typeof input === 'object' &&
    input !== null &&
    'canonical_inputs' in input &&
    'target_digest' in input
  );
}

/**
 * Internal implementation of EvaluateConstitutionalAxioms supporting custom kernel signing options.
 */
export function evaluateConstitutionalAxiomsInternal(
  input: EvaluateAxiomsInput | AxiomEvalContext,
  _ctx?: ContractExecutionContext,
  signingOptions?: KernelSigningOptions
): AxiomEvaluationBundle {
  let targetDigest: ContentDigest;
  let canonicalInputs: AxiomEvalContext;
  let kernelPrincipal: EvaluateAxiomsInput['kernel_principal'];
  let nowTx: number;

  if (isEvaluateAxiomsInput(input)) {
    targetDigest = input.target_digest;
    canonicalInputs = input.canonical_inputs;
    kernelPrincipal = input.kernel_principal;
    nowTx = input.now_tx;
  } else {
    const defaultKernel = createDefaultKernelIdentity();
    canonicalInputs = input;
    targetDigest = input?.proposal?.proposal_digest;
    kernelPrincipal = defaultKernel.principal;
    nowTx = 0;
  }

  if (
    !canonicalInputs ||
    typeof canonicalInputs !== 'object' ||
    !canonicalInputs.proposal ||
    typeof canonicalInputs.proposal !== 'object'
  ) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      'AxiomEvalContext must contain a valid SelfImprovementProposal'
    );
  }

  assertValidContentDigest(targetDigest, 'E_TCB_AXIOM_INPUT_INVALID');

  if (!Number.isFinite(nowTx) || nowTx < 0) {
    throw new ContractError('E_TCB_AXIOM_INPUT_INVALID', `Invalid now_tx: ${String(nowTx)}`);
  }

  if (
    !kernelPrincipal ||
    typeof kernelPrincipal !== 'object' ||
    kernelPrincipal.principal_class !== 'SYSTEM_KERNEL' ||
    !kernelPrincipal.kernel_measurement_digest
  ) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      'kernel_principal must be a valid SYSTEM_KERNEL PrincipalId with kernel_measurement_digest'
    );
  }

  const { proposal, verified_proofs, verified_quorums } = canonicalInputs;

  if (!Number.isSafeInteger(proposal.target_layer) || proposal.target_layer < 0) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      `Invalid proposal target_layer: ${String(proposal.target_layer)}`
    );
  }

  if (
    proposal.requested_autonomy_tier !== null &&
    !AUTONOMY_TIERS.has(proposal.requested_autonomy_tier)
  ) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      `Invalid requested_autonomy_tier: ${String(proposal.requested_autonomy_tier)}`
    );
  }

  if (!Array.isArray(verified_proofs) || !Array.isArray(verified_quorums)) {
    throw new ContractError(
      'E_TCB_AXIOM_INPUT_INVALID',
      'verified_proofs and verified_quorums must be arrays'
    );
  }

  if (verified_proofs.length > MAX_PROOF_RECEIPTS) {
    throw new ContractError(
      'E_TCB_AXIOM_BOUND_EXCEEDED',
      `verified_proofs length ${verified_proofs.length} exceeds bound ${MAX_PROOF_RECEIPTS}`
    );
  }

  const isL0Touch = isL0TouchProposal(proposal, canonicalInputs.l0_package_registry);

  const evaluations: Array<{
    axiomId: AxiomId;
    result: { status: 'PASS' | 'VETO'; reasonCode: string; details: CanonicalValueAST };
  }> = [
    { axiomId: AXIOM_IDS[0], result: evaluateAxiom01(canonicalInputs, isL0Touch) },
    { axiomId: AXIOM_IDS[1], result: evaluateAxiom02(canonicalInputs, isL0Touch) },
    { axiomId: AXIOM_IDS[2], result: evaluateAxiom03(canonicalInputs) },
    { axiomId: AXIOM_IDS[3], result: evaluateAxiom04(canonicalInputs, isL0Touch) },
    { axiomId: AXIOM_IDS[4], result: evaluateAxiom05(canonicalInputs) },
    { axiomId: AXIOM_IDS[5], result: evaluateAxiom06(canonicalInputs) },
    { axiomId: AXIOM_IDS[6], result: evaluateAxiom07(canonicalInputs) },
    { axiomId: AXIOM_IDS[7], result: evaluateAxiom08(canonicalInputs) },
  ];

  const verdicts = evaluations.map(({ axiomId, result }) =>
    buildVerdict(
      axiomId,
      targetDigest,
      result.status,
      result.reasonCode,
      nowTx,
      result.details,
      kernelPrincipal,
      signingOptions
    )
  ) as unknown as AxiomEvaluationBundle['verdicts'];

  return {
    target_digest: targetDigest,
    all_passed: verdicts.every((v) => v.status === 'PASS'),
    verdicts,
  };
}

/**
 * OC-CTR-TCB-002 EvaluateConstitutionalAxioms:
 * Pure, total, bounded-execution conjunctive evaluator over all 8 ConstitutionalAxioms
 * (AXIOM-TCB-01..08) without short-circuiting.
 */
export function EvaluateConstitutionalAxioms(
  input: EvaluateAxiomsInput,
  ctx?: ContractExecutionContext
): AxiomEvaluationBundle;
export function EvaluateConstitutionalAxioms(
  input: AxiomEvalContext,
  ctx?: ContractExecutionContext
): AxiomEvaluationBundle;
export function EvaluateConstitutionalAxioms(
  input: EvaluateAxiomsInput | AxiomEvalContext,
  ctx?: ContractExecutionContext
): AxiomEvaluationBundle {
  return evaluateConstitutionalAxiomsInternal(input, ctx);
}
