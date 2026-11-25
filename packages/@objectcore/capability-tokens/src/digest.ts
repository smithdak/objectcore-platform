import { ComputeCanonicalDigest } from '@objectcore/crypto-proofs';
import type {
  AxisScope,
  CanonicalProfile,
  CanonicalValueAST,
  CapabilityToken,
  CeremonyKind,
  ContentDigest,
  HashAlg,
  LatticeScopeDescriptor,
  PrincipalId,
  QuorumAttestation,
  ResourceScopeDescriptor,
} from '@objectcore/tcb-contracts';

/** Canonical body of a CapabilityToken excluding token_digest and signature. */
export type CapabilityTokenBody = Omit<CapabilityToken, 'token_digest' | 'signature'>;

/** Canonical challenge inputs hashed for QuorumAttestation signatures. */
export type QuorumChallengeInput = Pick<
  QuorumAttestation,
  | 'ceremony_kind'
  | 'target_digest'
  | 'policy_id'
  | 'threshold_m'
  | 'root_set_digest'
  | 'nonce'
  | 'expires_at_tx'
  | 'expires_at_utc_ms'
>;

export function serializeContentDigest(digest: ContentDigest): CanonicalValueAST {
  return {
    alg: digest.alg,
    domain: digest.domain,
    digest_hex: digest.digest_hex,
  };
}

export function serializePrincipalId(principal: PrincipalId): CanonicalValueAST {
  return {
    principal_class: principal.principal_class,
    id: principal.id,
    key_id: principal.key_id,
    key_epoch: principal.key_epoch,
    public_key_alg: principal.public_key_alg,
    public_key_hex: principal.public_key_hex,
    trust_anchor_digest: serializeContentDigest(principal.trust_anchor_digest),
    ...(principal.kernel_measurement_digest != null
      ? {
          kernel_measurement_digest: serializeContentDigest(principal.kernel_measurement_digest),
        }
      : {}),
  };
}

function serializeAxisScope(axis: AxisScope): CanonicalValueAST {
  return {
    mode: axis.mode,
    values: [...axis.values],
  };
}

export function serializeLatticeScope(scope: LatticeScopeDescriptor): CanonicalValueAST {
  return {
    brand: serializeAxisScope(scope.brand),
    region: serializeAxisScope(scope.region),
    locale: serializeAxisScope(scope.locale),
    channel: serializeAxisScope(scope.channel),
  };
}

export function serializeResourceScope(scope: ResourceScopeDescriptor): CanonicalValueAST {
  return {
    tenant_ids: serializeAxisScope(scope.tenant_ids),
    subsystem_ids: serializeAxisScope(scope.subsystem_ids),
    node_prefixes: [...scope.node_prefixes],
    max_blast_radius_tier: scope.max_blast_radius_tier,
  };
}

/**
 * Compute the canonical domain-separated ContentDigest ("cap-token") over all
 * CapabilityToken body fields (excluding token_digest and signature).
 */
export function computeCapabilityTokenDigest(
  tokenBody: CapabilityTokenBody,
  alg: HashAlg = 'blake3-256',
  profile: CanonicalProfile = 'OC-CANON-JSON-v1'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'cap-token',
    profile,
    value: {
      token_id: tokenBody.token_id,
      issuer: serializePrincipalId(tokenBody.issuer),
      subject: serializePrincipalId(tokenBody.subject),
      actions: [...tokenBody.actions],
      lattice_scope: serializeLatticeScope(tokenBody.lattice_scope),
      resource_scope: serializeResourceScope(tokenBody.resource_scope),
      not_before_tx: tokenBody.not_before_tx,
      not_after_tx: tokenBody.not_after_tx,
      not_before_utc_ms: tokenBody.not_before_utc_ms,
      not_after_utc_ms: tokenBody.not_after_utc_ms,
      max_delegation_depth: tokenBody.max_delegation_depth,
      parent_token_hash: tokenBody.parent_token_hash
        ? serializeContentDigest(tokenBody.parent_token_hash)
        : null,
      root_quorum_hash: tokenBody.root_quorum_hash
        ? serializeContentDigest(tokenBody.root_quorum_hash)
        : null,
      revocation_epoch: tokenBody.revocation_epoch,
      nonce: tokenBody.nonce,
    },
  });
}

/**
 * Compute the canonical quorum challenge digest D_Q under blake3-256 / "quorum"
 * as defined in Spec 01 section 3.3.
 */
export function computeQuorumChallengeDigest(challenge: QuorumChallengeInput): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'quorum',
    profile: 'OC-CANON-JSON-v1',
    value: {
      ceremony_kind: challenge.ceremony_kind,
      target_digest: serializeContentDigest(challenge.target_digest),
      policy_id: challenge.policy_id,
      threshold_m: challenge.threshold_m,
      root_set_digest: serializeContentDigest(challenge.root_set_digest),
      nonce: challenge.nonce,
      expires_at_tx: challenge.expires_at_tx,
      expires_at_utc_ms: challenge.expires_at_utc_ms,
    },
  });
}

/**
 * Compute the single-use quorum nonce binding digest over (ceremony_kind, target_digest, nonce).
 */
export function computeQuorumNonceDigest(
  ceremonyKind: CeremonyKind,
  targetDigest: ContentDigest,
  nonce: string
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'quorum',
    profile: 'OC-CANON-JSON-v1',
    value: {
      ceremony_kind: ceremonyKind,
      target_digest: serializeContentDigest(targetDigest),
      nonce,
    },
  });
}
