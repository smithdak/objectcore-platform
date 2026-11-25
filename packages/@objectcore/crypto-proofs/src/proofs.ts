import {
  ContractError,
  type AxisScope,
  type ContentDigest,
  type ContractExecutionContext,
  type LatticeScopeDescriptor,
  type ProofVerificationResult,
  type VerifyProofReceiptInput,
} from '@objectcore/tcb-contracts';
import {
  assertValidContentDigest,
  computeMerkleNodeDigest,
  computeProofReceiptDigest,
  contentDigestEquals,
  isValidHex64,
} from './digest.js';
import { isSamePrincipalIdentity, VerifySignature } from './signatures.js';

const MAX_MERKLE_PATH_LEN = 32;

function isValidAxisScope(axis: AxisScope | null | undefined): axis is AxisScope {
  if (!axis || typeof axis !== 'object') return false;
  if (axis.mode === 'ALL') return Array.isArray(axis.values);
  if (axis.mode === 'EXACT_SET') {
    return Array.isArray(axis.values) && axis.values.length > 0;
  }
  return false;
}

/**
 * Returns true iff narrow ⊑_axis wide (every value permitted by narrow is permitted by wide).
 */
export function isAxisScopeRefinedBy(narrow: AxisScope, wide: AxisScope): boolean {
  if (!isValidAxisScope(narrow) || !isValidAxisScope(wide)) {
    return false;
  }
  if (wide.mode === 'ALL') {
    return true;
  }
  if (narrow.mode !== 'EXACT_SET') {
    return false;
  }
  const wideSet = new Set(wide.values);
  return narrow.values.every((v) => wideSet.has(v));
}

/**
 * Returns true iff narrow ⊑ wide across all 4D BRLC axes (brand, region, locale, channel).
 */
export function isLatticeScopeRefinedBy(
  narrow: LatticeScopeDescriptor,
  wide: LatticeScopeDescriptor
): boolean {
  if (!narrow || !wide || typeof narrow !== 'object' || typeof wide !== 'object') {
    return false;
  }
  return (
    isAxisScopeRefinedBy(narrow.brand, wide.brand) &&
    isAxisScopeRefinedBy(narrow.region, wide.region) &&
    isAxisScopeRefinedBy(narrow.locale, wide.locale) &&
    isAxisScopeRefinedBy(narrow.channel, wide.channel)
  );
}

/**
 * OC-CTR-TCB-001 VerifyProofReceipt:
 * Verifies a ProofReceipt against expected artifact_digest, ProofKind, LatticeScopeDescriptor,
 * canonical leaf digest, verifier trust & separation of duties, signature, Merkle inclusion,
 * committed_merkle_roots membership, and dual-clock freshness.
 */
export function VerifyProofReceipt(
  input: VerifyProofReceiptInput,
  ctx?: ContractExecutionContext
): ProofVerificationResult {
  const { receipt } = input;
  if (!receipt || typeof receipt !== 'object') {
    throw new ContractError('E_TCB_PROOF_BINDING_MISMATCH', 'Missing ProofReceipt');
  }

  // 1. Bounds & Counterexample Rule
  if (!Array.isArray(receipt.merkle_inclusion_path)) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      'ProofReceipt.merkle_inclusion_path must be an array'
    );
  }
  if (receipt.merkle_inclusion_path.length > MAX_MERKLE_PATH_LEN) {
    throw new ContractError(
      'E_TCB_AXIOM_BOUND_EXCEEDED',
      `merkle_inclusion_path length ${receipt.merkle_inclusion_path.length} exceeds bound ${MAX_MERKLE_PATH_LEN}`
    );
  }
  if (!Number.isSafeInteger(receipt.merkle_leaf_index) || receipt.merkle_leaf_index < 0) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      `Invalid merkle_leaf_index: ${String(receipt.merkle_leaf_index)}`
    );
  }
  if (receipt.proof_kind !== 'COUNTEREXAMPLE_WITNESS' && receipt.counterexample_digest != null) {
    throw new ContractError(
      'E_TCB_PROOF_BINDING_MISMATCH',
      `counterexample_digest must be null for proof_kind "${receipt.proof_kind}"`
    );
  }

  // 2. Artifact, Kind & Lattice Binding
  assertValidContentDigest(input.expected_artifact_digest, 'E_TCB_PROOF_BINDING_MISMATCH');
  assertValidContentDigest(receipt.artifact_digest, 'E_TCB_PROOF_BINDING_MISMATCH');

  if (!contentDigestEquals(receipt.artifact_digest, input.expected_artifact_digest)) {
    throw new ContractError(
      'E_TCB_PROOF_BINDING_MISMATCH',
      'ProofReceipt artifact_digest does not match expected_artifact_digest'
    );
  }
  if (receipt.proof_kind !== input.expected_proof_kind) {
    throw new ContractError(
      'E_TCB_PROOF_BINDING_MISMATCH',
      `ProofReceipt proof_kind "${receipt.proof_kind}" does not match expected "${input.expected_proof_kind}"`
    );
  }
  if (!isLatticeScopeRefinedBy(input.expected_lattice_scope, receipt.lattice_scope)) {
    throw new ContractError(
      'E_TCB_PROOF_BINDING_MISMATCH',
      'ProofReceipt lattice_scope does not cover expected_lattice_scope'
    );
  }

  // 3. Canonical Leaf Digest
  assertValidContentDigest(receipt.receipt_digest, 'E_TCB_DIGEST_MISMATCH');
  if (receipt.receipt_digest.domain !== 'proof-leaf') {
    throw new ContractError(
      'E_TCB_DIGEST_MISMATCH',
      `ProofReceipt receipt_digest domain must be "proof-leaf", got "${receipt.receipt_digest.domain}"`
    );
  }
  const expectedReceiptDigest = computeProofReceiptDigest(
    receipt,
    receipt.receipt_digest.alg,
    'OC-CANON-JSON-v1'
  );
  if (!contentDigestEquals(expectedReceiptDigest, receipt.receipt_digest)) {
    throw new ContractError(
      'E_TCB_DIGEST_MISMATCH',
      'ProofReceipt receipt_digest does not match canonical body digest'
    );
  }

  // 4. Separation of Duties, Verifier Trust & Signature Verification
  if (receipt.verifier_principal.id === receipt.proposer_principal_id) {
    throw new ContractError(
      'E_TCB_SELF_ATTESTATION_FORBIDDEN',
      `Verifier "${receipt.verifier_principal.id}" cannot self-attest own proposal`
    );
  }

  const trustedForKind = input.trusted_verifiers?.verifiers_by_kind?.[receipt.proof_kind];
  if (
    !Array.isArray(trustedForKind) ||
    !trustedForKind.some((v) => isSamePrincipalIdentity(v, receipt.verifier_principal))
  ) {
    throw new ContractError(
      'E_TCB_UNTRUSTED_VERIFIER',
      `Verifier "${receipt.verifier_principal.id}" is not authorized for proof_kind "${receipt.proof_kind}"`
    );
  }

  VerifySignature(
    {
      digest: receipt.receipt_digest,
      signature: receipt.signature,
      signer: receipt.verifier_principal,
      root_key_set: input.root_key_set,
      revocation_frontier: input.revocation_frontier,
      now_utc_ms: input.now_utc_ms,
    },
    ctx
  );

  // 5. Merkle Inclusion Fold & Committed Root Membership
  assertValidContentDigest(receipt.merkle_root, 'E_TCB_MERKLE_INCLUSION_FAILED');
  if (receipt.receipt_digest.alg !== receipt.merkle_root.alg) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      `ProofReceipt digest alg "${receipt.receipt_digest.alg}" mismatches merkle_root alg "${receipt.merkle_root.alg}"`
    );
  }

  if (
    !Array.isArray(input.committed_merkle_roots) ||
    !input.committed_merkle_roots.some((root) => contentDigestEquals(root, receipt.merkle_root))
  ) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      'ProofReceipt merkle_root is not in committed_merkle_roots'
    );
  }

  let current: ContentDigest = receipt.receipt_digest;
  for (const step of receipt.merkle_inclusion_path) {
    if (
      !step ||
      typeof step !== 'object' ||
      !isValidHex64(step.sibling_digest_hex) ||
      (step.position !== 'LEFT' && step.position !== 'RIGHT')
    ) {
      throw new ContractError(
        'E_TCB_MERKLE_INCLUSION_FAILED',
        'Invalid MerkleStep in merkle_inclusion_path'
      );
    }
    const sibling: ContentDigest = {
      alg: current.alg,
      domain: 'proof-node',
      digest_hex: step.sibling_digest_hex,
    };
    current =
      step.position === 'LEFT'
        ? computeMerkleNodeDigest(sibling, current)
        : computeMerkleNodeDigest(current, sibling);
  }

  if (current.digest_hex !== receipt.merkle_root.digest_hex) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      'Merkle inclusion proof failed to reconstruct committed merkle_root'
    );
  }

  // 6. Dual-Clock Freshness
  if (
    !Number.isFinite(input.now_tx) ||
    !Number.isFinite(input.now_utc_ms) ||
    receipt.issued_at_tx > input.now_tx ||
    input.now_tx > receipt.valid_until_tx ||
    receipt.issued_at_utc_ms > input.now_utc_ms ||
    input.now_utc_ms > receipt.valid_until_utc_ms
  ) {
    throw new ContractError(
      'E_TCB_PROOF_EXPIRED',
      'ProofReceipt failed dual-clock validity window check'
    );
  }

  return {
    verified: true,
    receipt_digest: receipt.receipt_digest,
    merkle_root: receipt.merkle_root,
    proof_kind: receipt.proof_kind,
    artifact_digest: receipt.artifact_digest,
    lattice_scope: receipt.lattice_scope,
    verifier_principal_id: receipt.verifier_principal.id,
    proposer_principal_id: receipt.proposer_principal_id,
    verified_at_tx: input.now_tx,
  };
}
