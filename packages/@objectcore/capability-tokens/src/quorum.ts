import {
  assertValidContentDigest,
  contentDigestEquals,
  verifyRevocationFrontier,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import {
  CeremonyKind_VARIANTS,
  ContractError,
  type ContractExecutionContext,
  type QuorumVerificationResult,
  type VerifyQuorumInput,
} from '@objectcore/tcb-contracts';
import { MAX_QUORUM_SIGNERS } from './constants.js';
import { computeQuorumChallengeDigest, computeQuorumNonceDigest } from './digest.js';

const CEREMONY_KINDS = new Set<string>(CeremonyKind_VARIANTS);

/**
 * OC-CTR-TCB-002 VerifyQuorumAttestation:
 * Verifies an M-of-N distinct HUMAN_ROOT QuorumAttestation over expected_ceremony_kind
 * and expected_target_digest with RootKeySet anchoring, fail-closed RevocationFrontier,
 * dual-clock validity bounds, and single-use nonce tracking.
 */
export function VerifyQuorumAttestation(
  input: VerifyQuorumInput,
  ctx?: ContractExecutionContext
): QuorumVerificationResult {
  verifyRevocationFrontier(input.revocation_frontier, input.root_key_set, input.now_utc_ms);

  const { attestation } = input;
  if (!attestation || typeof attestation !== 'object') {
    throw new ContractError('E_TCB_QUORUM_REQUIRED', 'Missing QuorumAttestation');
  }

  if (typeof input.expected_ceremony_kind !== 'string' || !CEREMONY_KINDS.has(input.expected_ceremony_kind)) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      `Unsupported expected_ceremony_kind: ${String(input.expected_ceremony_kind)}`
    );
  }
  assertValidContentDigest(input.expected_target_digest, 'E_TCB_SIGNATURE_INVALID');

  if (attestation.ceremony_kind !== input.expected_ceremony_kind) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      `QuorumAttestation ceremony_kind "${attestation.ceremony_kind}" does not match expected "${input.expected_ceremony_kind}"`
    );
  }

  assertValidContentDigest(attestation.target_digest, 'E_TCB_SIGNATURE_INVALID');
  if (!contentDigestEquals(attestation.target_digest, input.expected_target_digest)) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'QuorumAttestation target_digest does not match expected_target_digest'
    );
  }

  assertValidContentDigest(attestation.root_set_digest, 'E_TCB_SIGNATURE_INVALID');
  if (!contentDigestEquals(attestation.root_set_digest, input.root_key_set.root_set_digest)) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'QuorumAttestation root_set_digest does not match active RootKeySet'
    );
  }

  if (typeof attestation.nonce !== 'string' || attestation.nonce.length === 0) {
    throw new ContractError('E_TCB_SIGNATURE_INVALID', 'QuorumAttestation nonce must be a non-empty string');
  }

  if (
    !Number.isSafeInteger(attestation.threshold_m) ||
    !Number.isSafeInteger(attestation.eligible_root_count_n) ||
    attestation.threshold_m < 1 ||
    attestation.threshold_m > attestation.eligible_root_count_n
  ) {
    throw new ContractError(
      'E_TCB_QUORUM_INSUFFICIENT_SIGNERS',
      `Invalid quorum threshold (${attestation.threshold_m}-of-${attestation.eligible_root_count_n})`
    );
  }

  if (!Array.isArray(attestation.signatures)) {
    throw new ContractError(
      'E_TCB_QUORUM_INSUFFICIENT_SIGNERS',
      'QuorumAttestation.signatures must be an array'
    );
  }
  if (attestation.signatures.length > MAX_QUORUM_SIGNERS) {
    throw new ContractError(
      'E_TCB_AXIOM_BOUND_EXCEEDED',
      `QuorumAttestation signatures count ${attestation.signatures.length} exceeds bound ${MAX_QUORUM_SIGNERS}`
    );
  }

  const challengeDigest = computeQuorumChallengeDigest(attestation);

  const seenSignerIds = new Set<string>();
  for (let i = 0; i < attestation.signatures.length; i++) {
    const entry = attestation.signatures[i];
    if (!entry || typeof entry !== 'object' || !entry.principal_id || !entry.signature) {
      throw new ContractError(
        'E_TCB_SIGNATURE_INVALID',
        `Malformed QuorumSignatureEntry at index ${i}`
      );
    }

    if (entry.principal_id.principal_class !== 'HUMAN_ROOT') {
      throw new ContractError(
        'E_TCB_QUORUM_NON_ROOT_SIGNER',
        `Quorum signer "${entry.principal_id.id}" has principal_class "${entry.principal_id.principal_class}", expected HUMAN_ROOT`
      );
    }

    if (entry.key_id !== entry.principal_id.key_id || entry.key_id !== entry.signature.key_id) {
      throw new ContractError(
        'E_TCB_SIGNATURE_INVALID',
        `Quorum signature entry key_id "${entry.key_id}" does not match principal/envelope key_id`
      );
    }

    if (seenSignerIds.has(entry.principal_id.id)) {
      throw new ContractError(
        'E_TCB_QUORUM_DUPLICATE_PRINCIPAL',
        `Duplicate quorum signature from HUMAN_ROOT principal "${entry.principal_id.id}"`
      );
    }

    VerifySignature(
      {
        digest: challengeDigest,
        signature: entry.signature,
        signer: entry.principal_id,
        root_key_set: input.root_key_set,
        revocation_frontier: input.revocation_frontier,
        now_utc_ms: input.now_utc_ms,
      },
      ctx
    );

    if (
      !Number.isFinite(entry.signed_at_tx) ||
      entry.signed_at_tx < 0 ||
      entry.signed_at_tx > attestation.expires_at_tx
    ) {
      throw new ContractError(
        'E_TCB_QUORUM_EXPIRED',
        `Quorum signature from "${entry.principal_id.id}" signed_at_tx (${entry.signed_at_tx}) exceeds expires_at_tx (${attestation.expires_at_tx})`
      );
    }

    seenSignerIds.add(entry.principal_id.id);
  }

  if (seenSignerIds.size < attestation.threshold_m) {
    throw new ContractError(
      'E_TCB_QUORUM_INSUFFICIENT_SIGNERS',
      `Quorum verified ${seenSignerIds.size} distinct HUMAN_ROOT signers, required threshold ${attestation.threshold_m}`
    );
  }

  if (
    !Number.isFinite(input.now_tx) ||
    !Number.isFinite(input.now_utc_ms) ||
    !Number.isFinite(attestation.issued_at_tx) ||
    !Number.isFinite(attestation.expires_at_tx) ||
    !Number.isFinite(attestation.issued_at_utc_ms) ||
    !Number.isFinite(attestation.expires_at_utc_ms) ||
    attestation.issued_at_tx > attestation.expires_at_tx ||
    attestation.issued_at_utc_ms > attestation.expires_at_utc_ms ||
    input.now_tx < attestation.issued_at_tx ||
    input.now_tx > attestation.expires_at_tx ||
    input.now_utc_ms < attestation.issued_at_utc_ms ||
    input.now_utc_ms > attestation.expires_at_utc_ms
  ) {
    throw new ContractError(
      'E_TCB_QUORUM_EXPIRED',
      `QuorumAttestation "${attestation.attestation_id}" is outside dual-clock validity bounds at (${input.now_tx}, ${input.now_utc_ms})`
    );
  }

  const nonceDigest = computeQuorumNonceDigest(
    attestation.ceremony_kind,
    attestation.target_digest,
    attestation.nonce
  );
  if (
    Array.isArray(input.consumed_nonces) &&
    input.consumed_nonces.some(
      (consumed) =>
        contentDigestEquals(consumed, nonceDigest) ||
        contentDigestEquals(consumed, challengeDigest)
    )
  ) {
    throw new ContractError(
      'E_TCB_QUORUM_NONCE_REUSED',
      `QuorumAttestation nonce "${attestation.nonce}" was already consumed`
    );
  }

  return {
    valid: true,
    distinct_root_signers: seenSignerIds.size,
    signer_ids: [...seenSignerIds],
    threshold_m: attestation.threshold_m,
    ceremony_kind: attestation.ceremony_kind,
    attestation_digest: challengeDigest,
  };
}
