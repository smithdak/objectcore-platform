import { createPrivateKey, createPublicKey } from 'node:crypto';
import {
  buildSignatureSigningPayload,
  ComputeCanonicalDigest,
  computeRawDomainHash,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/crypto-proofs';
import type {
  AdmissionReceipt,
  AdmissionRejection,
  AxiomId,
  AxiomVerdict,
  AxisScope,
  CanonicalProfile,
  CanonicalValueAST,
  CapabilityToken,
  ContentDigest,
  HashAlg,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  SelfImprovementProposal,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';

/** Canonical body of a SelfImprovementProposal excluding proposal_digest and proposer_signature. */
export type SelfImprovementProposalBody = Omit<
  SelfImprovementProposal,
  'proposal_digest' | 'proposer_signature'
>;

/** Options for kernel attestation signing in AxiomVerdict and AdmissionDecision. */
export interface KernelSigningOptions {
  /** Optional Ed25519 or P-256 private key (PEM or hex) for signing kernel attestations. */
  kernelPrivateKey?: string;
  /** Optional map of key_id -> private key for multi-epoch kernel signing. */
  kernelPrivateKeysByKeyId?: Record<string, string>;
}

/** Deterministic default SYSTEM_KERNEL principal + Ed25519 keypair for pure/stateless evaluations. */
export interface DefaultKernelIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
}

const DEFAULT_KERNEL_SEED_HEX =
  '4f432d5443422d4b45524e454c2d4c302d53595354454d2d4b45592d30303031';
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function deriveDefaultKernelPublicKeyHex(): string {
  const privDer = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(DEFAULT_KERNEL_SEED_HEX, 'hex')]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_KERNEL_PUBLIC_KEY_HEX = deriveDefaultKernelPublicKeyHex();

const DEFAULT_KERNEL_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    kernel_id: 'oc-tcb-kernel-v1',
    layer: 0,
    subsystem: 'S01',
  },
});

/**
 * Create a deterministic SYSTEM_KERNEL PrincipalId and Ed25519 private keypair.
 * Useful when callers need verifiable kernel_signature envelopes without providing a custom key.
 */
export function createDefaultKernelIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_KERNEL_MEASUREMENT_DIGEST
): DefaultKernelIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:00000000000000000000000000000001',
      key_id: 'oc-kernel-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_KERNEL_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_KERNEL_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_KERNEL_SEED_HEX,
    publicKeyHex: DEFAULT_KERNEL_PUBLIC_KEY_HEX,
  };
}

export function serializeContentDigestAst(digest: ContentDigest): CanonicalValueAST {
  return {
    alg: digest.alg,
    domain: digest.domain,
    digest_hex: digest.digest_hex,
  };
}

export function serializeSignatureEnvelopeAst(sig: SignatureEnvelope): CanonicalValueAST {
  return {
    sig_alg: sig.sig_alg,
    key_id: sig.key_id,
    key_epoch: sig.key_epoch,
    signature_hex: sig.signature_hex,
    ...(sig.webauthn_authenticator_data_b64 !== undefined
      ? { webauthn_authenticator_data_b64: sig.webauthn_authenticator_data_b64 }
      : {}),
    ...(sig.webauthn_client_data_hash_hex !== undefined
      ? { webauthn_client_data_hash_hex: sig.webauthn_client_data_hash_hex }
      : {}),
  };
}

export function serializePrincipalAst(principal: PrincipalId): CanonicalValueAST {
  return {
    principal_class: principal.principal_class,
    id: principal.id,
    key_id: principal.key_id,
    key_epoch: principal.key_epoch,
    public_key_alg: principal.public_key_alg,
    public_key_hex: principal.public_key_hex,
    trust_anchor_digest: serializeContentDigestAst(principal.trust_anchor_digest),
    ...(principal.kernel_measurement_digest != null
      ? {
          kernel_measurement_digest: serializeContentDigestAst(principal.kernel_measurement_digest),
        }
      : {}),
  };
}

function serializeAxisScopeAst(axis: AxisScope): CanonicalValueAST {
  return {
    mode: axis.mode,
    values: [...axis.values],
  };
}

export function serializeLatticeScopeAst(scope: LatticeScopeDescriptor): CanonicalValueAST {
  return {
    brand: serializeAxisScopeAst(scope.brand),
    region: serializeAxisScopeAst(scope.region),
    locale: serializeAxisScopeAst(scope.locale),
    channel: serializeAxisScopeAst(scope.channel),
  };
}

export function serializeResourceScopeAst(scope: ResourceScopeDescriptor): CanonicalValueAST {
  return {
    tenant_ids: serializeAxisScopeAst(scope.tenant_ids),
    subsystem_ids: serializeAxisScopeAst(scope.subsystem_ids),
    node_prefixes: [...scope.node_prefixes],
    max_blast_radius_tier: scope.max_blast_radius_tier,
  };
}

function serializeCapabilityTokenAst(token: CapabilityToken): CanonicalValueAST {
  return {
    token_id: token.token_id,
    issuer: serializePrincipalAst(token.issuer),
    subject: serializePrincipalAst(token.subject),
    actions: [...token.actions],
    lattice_scope: serializeLatticeScopeAst(token.lattice_scope),
    resource_scope: serializeResourceScopeAst(token.resource_scope),
    not_before_tx: token.not_before_tx,
    not_after_tx: token.not_after_tx,
    not_before_utc_ms: token.not_before_utc_ms,
    not_after_utc_ms: token.not_after_utc_ms,
    max_delegation_depth: token.max_delegation_depth,
    parent_token_hash: token.parent_token_hash
      ? serializeContentDigestAst(token.parent_token_hash)
      : null,
    root_quorum_hash: token.root_quorum_hash
      ? serializeContentDigestAst(token.root_quorum_hash)
      : null,
    revocation_epoch: token.revocation_epoch,
    nonce: token.nonce,
    token_digest: serializeContentDigestAst(token.token_digest),
    signature: serializeSignatureEnvelopeAst(token.signature),
  };
}

/**
 * Compute the canonical domain-separated ContentDigest ("proposal") over all
 * SelfImprovementProposal body fields (excluding proposal_digest and proposer_signature).
 */
export function computeSelfImprovementProposalDigest(
  proposal: SelfImprovementProposalBody,
  alg: HashAlg = 'blake3-256',
  profile: CanonicalProfile = 'OC-CANON-JSON-v1'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proposal',
    profile,
    value: {
      proposal_id: proposal.proposal_id,
      proposer_principal: serializePrincipalAst(proposal.proposer_principal),
      proposer_cap_token_chain: proposal.proposer_cap_token_chain.map(serializeCapabilityTokenAst),
      target_layer: proposal.target_layer,
      target_subsystems: [...proposal.target_subsystems],
      affected_packages: [...proposal.affected_packages],
      touches_axioms: proposal.touches_axioms,
      touches_root_keys: proposal.touches_root_keys,
      elevation_requested: proposal.elevation_requested,
      requested_autonomy_tier: proposal.requested_autonomy_tier,
      requested_capabilities: [...proposal.requested_capabilities],
      current_capability_ceiling: [...proposal.current_capability_ceiling],
      target_lattice_scope: serializeLatticeScopeAst(proposal.target_lattice_scope),
      has_normative_claims: proposal.has_normative_claims,
      artifact_digest: serializeContentDigestAst(proposal.artifact_digest),
      replay_benchmark_digest: serializeContentDigestAst(proposal.replay_benchmark_digest),
      required_proof_kinds: [...proposal.required_proof_kinds],
      speculative_branch_id: proposal.speculative_branch_id,
      prev_audit_digest: serializeContentDigestAst(proposal.prev_audit_digest),
    },
  });
}

/**
 * Compute the canonical witness digest ("axiom-eval") for an individual AxiomVerdict.
 */
export function computeAxiomWitnessDigest(
  axiomId: AxiomId,
  targetDigest: ContentDigest,
  status: 'PASS' | 'VETO',
  reasonCode: string,
  evaluatedAtTx: number,
  details: CanonicalValueAST
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: {
      axiom_id: axiomId,
      target_digest: serializeContentDigestAst(targetDigest),
      status,
      reason_code: reasonCode,
      evaluated_at_tx: evaluatedAtTx,
      details,
    },
  });
}

/**
 * Compute the append-only audit chain commitment digest ("admission") linking
 * expected_prev_audit_digest -> new_audit_digest (INV-TCB-010).
 */
export function computeAuditChainDigest(input: {
  prevAuditDigest: ContentDigest;
  proposalDigest: ContentDigest;
  decision: 'ADMITTED' | 'REJECTED';
  issuedAtTx: number;
  verdictWitnessDigests: readonly ContentDigest[];
  errorCodes: readonly string[];
}): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: {
      prev_audit_digest: serializeContentDigestAst(input.prevAuditDigest),
      proposal_digest: serializeContentDigestAst(input.proposalDigest),
      decision: input.decision,
      issued_at_tx: input.issuedAtTx,
      verdict_witness_digests: input.verdictWitnessDigests.map(serializeContentDigestAst),
      error_codes: [...input.errorCodes],
    },
  });
}

function serializeAxiomVerdictAst(verdict: AxiomVerdict): CanonicalValueAST {
  return {
    axiom_id: verdict.axiom_id,
    target_digest: serializeContentDigestAst(verdict.target_digest),
    status: verdict.status,
    reason_code: verdict.reason_code,
    witness_digest: serializeContentDigestAst(verdict.witness_digest),
    evaluated_at_tx: verdict.evaluated_at_tx,
    kernel_signature: serializeSignatureEnvelopeAst(verdict.kernel_signature),
  };
}

/**
 * Compute the canonical digest ("admission") over an AdmissionReceipt or AdmissionRejection
 * body (excluding kernel_signature) for kernel attestation signing.
 */
export function computeAdmissionDecisionDigest(
  decision:
    | Omit<AdmissionReceipt, 'kernel_signature'>
    | Omit<AdmissionRejection, 'kernel_signature'>
): ContentDigest {
  if (decision.decision === 'ADMITTED') {
    return ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'admission',
      profile: 'OC-CANON-JSON-v1',
      value: {
        admission_id: decision.admission_id,
        proposal_digest: serializeContentDigestAst(decision.proposal_digest),
        decision: decision.decision,
        admitted_layer: decision.admitted_layer,
        axiom_verdicts: decision.axiom_verdicts.map(serializeAxiomVerdictAst),
        verified_proof_digests: decision.verified_proof_digests.map(serializeContentDigestAst),
        verified_quorum_digests: decision.verified_quorum_digests.map(serializeContentDigestAst),
        new_audit_digest: serializeContentDigestAst(decision.new_audit_digest),
        issued_at_tx: decision.issued_at_tx,
        kernel_principal: serializePrincipalAst(decision.kernel_principal),
      },
    });
  }

  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: {
      rejection_id: decision.rejection_id,
      proposal_digest: serializeContentDigestAst(decision.proposal_digest),
      decision: decision.decision,
      veto_axioms: decision.veto_axioms.map(serializeAxiomVerdictAst),
      error_codes: [...decision.error_codes],
      new_audit_digest: serializeContentDigestAst(decision.new_audit_digest),
      issued_at_tx: decision.issued_at_tx,
      kernel_principal: serializePrincipalAst(decision.kernel_principal),
    },
  });
}

/**
 * Sign a ContentDigest as SYSTEM_KERNEL. Uses a configured private key (or the deterministic
 * default kernel key when kernelPrincipal matches it), falling back to a deterministic
 * domain-separated attestation envelope if no private key was supplied for a custom principal.
 */
export function signKernelDigest(
  digest: ContentDigest,
  kernelPrincipal: PrincipalId,
  signingOptions?: KernelSigningOptions
): SignatureEnvelope {
  const configuredKey =
    signingOptions?.kernelPrivateKeysByKeyId?.[kernelPrincipal.key_id] ??
    signingOptions?.kernelPrivateKey ??
    (kernelPrincipal.public_key_hex === DEFAULT_KERNEL_PUBLIC_KEY_HEX
      ? DEFAULT_KERNEL_SEED_HEX
      : undefined);

  if (configuredKey) {
    if (kernelPrincipal.public_key_alg === 'ed25519') {
      return signDigestEd25519(digest, kernelPrincipal, configuredKey);
    }
    if (kernelPrincipal.public_key_alg === 'ecdsa-p256-sha256') {
      return signDigestP256(digest, kernelPrincipal, configuredKey, 'ecdsa-p256-sha256');
    }
    return signDigestP256(digest, kernelPrincipal, configuredKey, 'webauthn-es256');
  }

  const signingPayload = buildSignatureSigningPayload(
    digest,
    kernelPrincipal.id,
    kernelPrincipal.key_id,
    kernelPrincipal.key_epoch
  );
  const part1 = computeRawDomainHash('blake3-256', 'admission', signingPayload);
  const part2 = computeRawDomainHash(
    'sha2-256',
    'admission',
    Buffer.concat([Buffer.from(signingPayload), Buffer.from(part1.digest_hex, 'hex')])
  );

  return {
    sig_alg: kernelPrincipal.public_key_alg,
    key_id: kernelPrincipal.key_id,
    key_epoch: kernelPrincipal.key_epoch,
    signature_hex: `${part1.digest_hex}${part2.digest_hex}`,
  };
}
