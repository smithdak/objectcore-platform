import { createHash } from 'node:crypto';
import { blake3 } from '@noble/hashes/blake3';
import { bytesToHex } from '@noble/hashes/utils';
import {
  CanonicalProfile_VARIANTS,
  ContractError,
  DomainKind_VARIANTS,
  HashAlg_VARIANTS,
  type CanonicalProfile,
  type ComputeCanonicalDigestInput,
  type ContentDigest,
  type ContractExecutionContext,
  type DomainKind,
  type HashAlg,
  type MerkleStep,
  type ProofReceipt,
} from '@objectcore/tcb-contracts';
import { canonicalizeCborV1, canonicalizeJsonV1 } from './canonical.js';

const textEncoder = new TextEncoder();
const HEX64_REGEX = /^[0-9a-f]{64}$/;
const HEX_LOWER_OR_UPPER_EVEN = /^[0-9a-fA-F]*$/;

const HASH_ALGS = new Set<string>(HashAlg_VARIANTS);
const DOMAIN_KINDS = new Set<string>(DomainKind_VARIANTS);
const CANONICAL_PROFILES = new Set<string>(CanonicalProfile_VARIANTS);

/** Merkle inclusion proof produced by buildMerkleProof. */
export interface MerkleProof {
  root: ContentDigest;
  leafIndex: number;
  steps: MerkleStep[];
}

/** Validate that a string is exactly 64 lowercase hexadecimal characters. */
export function isValidHex64(value: unknown): value is string {
  return typeof value === 'string' && HEX64_REGEX.test(value);
}

/** Strictly decode a hex string to bytes, rejecting invalid characters or mismatched byte lengths. */
export function hexToBytesStrict(
  hex: string,
  expectedByteLength?: number,
  errorCode = 'E_TCB_DIGEST_MISMATCH',
  label = 'hex value'
): Uint8Array {
  if (
    typeof hex !== 'string' ||
    hex.length % 2 !== 0 ||
    !HEX_LOWER_OR_UPPER_EVEN.test(hex)
  ) {
    throw new ContractError(errorCode, `Invalid hexadecimal encoding for ${label}`);
  }
  const bytes = Uint8Array.from(Buffer.from(hex, 'hex'));
  if (expectedByteLength !== undefined && bytes.length !== expectedByteLength) {
    throw new ContractError(
      errorCode,
      `Expected ${expectedByteLength} bytes for ${label}, got ${bytes.length}`
    );
  }
  return bytes;
}

/** Assert that a hash algorithm is supported by the TCB. */
export function assertValidHashAlg(alg: unknown): asserts alg is HashAlg {
  if (typeof alg !== 'string' || !HASH_ALGS.has(alg)) {
    throw new ContractError(
      'E_TCB_UNSUPPORTED_ALGORITHM',
      `Unsupported hash algorithm: ${String(alg)}`
    );
  }
}

/** Assert that a domain tag is a registered TCB DomainKind. */
export function assertValidDomainKind(domain: unknown): asserts domain is DomainKind {
  if (typeof domain !== 'string' || !DOMAIN_KINDS.has(domain)) {
    throw new ContractError(
      'E_TCB_UNSUPPORTED_ALGORITHM',
      `Unsupported domain tag: ${String(domain)}`
    );
  }
}

/** Assert that a ContentDigest envelope is structurally and syntactically valid. */
export function assertValidContentDigest(
  digest: unknown,
  digestErrorCode = 'E_TCB_DIGEST_MISMATCH'
): asserts digest is ContentDigest {
  if (typeof digest !== 'object' || digest === null) {
    throw new ContractError(digestErrorCode, 'Missing ContentDigest object');
  }
  const candidate = digest as Partial<ContentDigest>;
  assertValidHashAlg(candidate.alg);
  assertValidDomainKind(candidate.domain);
  if (!isValidHex64(candidate.digest_hex)) {
    throw new ContractError(
      digestErrorCode,
      'ContentDigest.digest_hex must be 64 lowercase hexadecimal characters'
    );
  }
}

/** Format a ContentDigest into its canonical URN: oc:digest:v1:<alg>:<domain>:<digest_hex>. */
export function formatContentDigestUrn(digest: ContentDigest): string {
  assertValidContentDigest(digest);
  return `oc:digest:v1:${digest.alg}:${digest.domain}:${digest.digest_hex}`;
}

/** Compare two ContentDigest envelopes for exact structural equality. */
export function contentDigestEquals(a: ContentDigest, b: ContentDigest): boolean {
  return (
    a.alg === b.alg &&
    a.domain === b.domain &&
    a.digest_hex === b.digest_hex
  );
}

/** Encode a non-negative byte length as 8-byte big-endian unsigned integer (u64be). */
export function encodeU64BE(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new ContractError(
      'E_TCB_CANON_NON_DETERMINISTIC',
      `Invalid byte length for u64be: ${length}`
    );
  }
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigUint64(0, BigInt(length), false);
  return buf;
}

/** Hash preimage bytes using blake3-256 or sha2-256. */
export function hashRawBytes(alg: HashAlg, preimage: Uint8Array): string {
  assertValidHashAlg(alg);
  if (alg === 'blake3-256') {
    return bytesToHex(blake3(preimage));
  }
  return createHash('sha256').update(preimage).digest('hex');
}

/**
 * Compute a length-delimited domain-separated ContentDigest over raw canonical bytes:
 * Preimage(domain, B) = UTF8("oc:v1:" || domain || ":") || u64be(|B|) || B
 */
export function computeRawDomainHash(
  alg: HashAlg,
  domain: DomainKind,
  canonicalBytes: Uint8Array
): ContentDigest {
  assertValidHashAlg(alg);
  assertValidDomainKind(domain);

  const prefix = textEncoder.encode(`oc:v1:${domain}:`);
  const lenBytes = encodeU64BE(canonicalBytes.length);
  const preimage = new Uint8Array(prefix.length + lenBytes.length + canonicalBytes.length);
  preimage.set(prefix, 0);
  preimage.set(lenBytes, prefix.length);
  preimage.set(canonicalBytes, prefix.length + lenBytes.length);

  return {
    alg,
    domain,
    digest_hex: hashRawBytes(alg, preimage),
  };
}

/**
 * OC-CTR-TCB-001 ComputeCanonicalDigest:
 * Canonicalizes input.value under OC-CANON-JSON-v1 or OC-CANON-CBOR-v1 and computes
 * a length-delimited, domain-separated ContentDigest.
 */
export function ComputeCanonicalDigest(
  input: ComputeCanonicalDigestInput,
  _ctx?: ContractExecutionContext
): ContentDigest {
  assertValidHashAlg(input.alg);
  assertValidDomainKind(input.domain);

  if (typeof input.profile !== 'string' || !CANONICAL_PROFILES.has(input.profile)) {
    throw new ContractError(
      'E_TCB_UNSUPPORTED_ALGORITHM',
      `Unsupported canonical profile: ${String(input.profile)}`
    );
  }

  const canonicalBytes =
    input.profile === 'OC-CANON-JSON-v1'
      ? canonicalizeJsonV1(input.value)
      : canonicalizeCborV1(input.value);

  return computeRawDomainHash(input.alg, input.domain, canonicalBytes);
}

/**
 * Compute domain-separated Merkle internal node hash:
 * H_node(L, R) = H_alg("oc:v1:proof-node:" || u64be(64) || L_raw32 || R_raw32)
 */
export function computeMerkleNodeDigest(
  left: ContentDigest,
  right: ContentDigest
): ContentDigest {
  assertValidContentDigest(left, 'E_TCB_MERKLE_INCLUSION_FAILED');
  assertValidContentDigest(right, 'E_TCB_MERKLE_INCLUSION_FAILED');
  if (left.alg !== right.alg) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      `Merkle sibling algorithm mismatch: ${left.alg} vs ${right.alg}`
    );
  }
  const leftRaw = hexToBytesStrict(left.digest_hex, 32, 'E_TCB_MERKLE_INCLUSION_FAILED', 'left node');
  const rightRaw = hexToBytesStrict(right.digest_hex, 32, 'E_TCB_MERKLE_INCLUSION_FAILED', 'right node');
  const pair = new Uint8Array(64);
  pair.set(leftRaw, 0);
  pair.set(rightRaw, 32);
  return computeRawDomainHash(left.alg, 'proof-node', pair);
}

function normalizeMerkleLeaves(
  leaves: readonly ContentDigest[],
  alg?: HashAlg
): { resolvedAlg: HashAlg; normalized: ContentDigest[] } {
  const resolvedAlg: HashAlg = alg ?? leaves[0]?.alg ?? 'blake3-256';
  assertValidHashAlg(resolvedAlg);
  const normalized: ContentDigest[] = [];
  for (const leaf of leaves) {
    assertValidContentDigest(leaf, 'E_TCB_MERKLE_INCLUSION_FAILED');
    if (leaf.alg !== resolvedAlg) {
      throw new ContractError(
        'E_TCB_MERKLE_INCLUSION_FAILED',
        `Merkle leaf algorithm mismatch: expected ${resolvedAlg}, got ${leaf.alg}`
      );
    }
    normalized.push(leaf);
  }
  return { resolvedAlg, normalized };
}

/**
 * Compute the domain-separated binary Merkle root over leaf digests.
 * Empty leaf lists yield the all-zero ContentDigest sentinel; odd layers promote the trailing node.
 */
export function computeMerkleRoot(
  leaves: readonly ContentDigest[],
  alg?: HashAlg
): ContentDigest {
  const { resolvedAlg, normalized } = normalizeMerkleLeaves(leaves, alg);
  if (normalized.length === 0) {
    return {
      alg: resolvedAlg,
      domain: 'proof-node',
      digest_hex: '0'.repeat(64),
    };
  }
  if (normalized.length === 1) {
    return {
      alg: resolvedAlg,
      domain: 'proof-node',
      digest_hex: normalized[0].digest_hex,
    };
  }

  let layer: ContentDigest[] = normalized;
  while (layer.length > 1) {
    const nextLayer: ContentDigest[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      if (i + 1 < layer.length) {
        nextLayer.push(computeMerkleNodeDigest(layer[i], layer[i + 1]));
      } else {
        nextLayer.push(layer[i]);
      }
    }
    layer = nextLayer;
  }

  return {
    alg: resolvedAlg,
    domain: 'proof-node',
    digest_hex: layer[0].digest_hex,
  };
}

/**
 * Build a bounded Merkle inclusion proof for the leaf at leafIndex.
 */
export function buildMerkleProof(
  leaves: readonly ContentDigest[],
  leafIndex: number,
  alg?: HashAlg
): MerkleProof {
  const { resolvedAlg, normalized } = normalizeMerkleLeaves(leaves, alg);
  if (normalized.length === 0) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      'Cannot build Merkle proof for empty leaf list'
    );
  }
  if (!Number.isInteger(leafIndex) || leafIndex < 0 || leafIndex >= normalized.length) {
    throw new ContractError(
      'E_TCB_MERKLE_INCLUSION_FAILED',
      `Merkle leafIndex ${leafIndex} out of bounds [0, ${normalized.length - 1}]`
    );
  }

  let layer: ContentDigest[] = normalized;
  let idx = leafIndex;
  const steps: MerkleStep[] = [];

  while (layer.length > 1) {
    const nextLayer: ContentDigest[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      if (i + 1 < layer.length) {
        if (i === idx) {
          steps.push({ sibling_digest_hex: layer[i + 1].digest_hex, position: 'RIGHT' });
        } else if (i + 1 === idx) {
          steps.push({ sibling_digest_hex: layer[i].digest_hex, position: 'LEFT' });
        }
        nextLayer.push(computeMerkleNodeDigest(layer[i], layer[i + 1]));
      } else {
        nextLayer.push(layer[i]);
      }
    }
    idx = Math.floor(idx / 2);
    layer = nextLayer;
  }

  return {
    root: {
      alg: resolvedAlg,
      domain: 'proof-node',
      digest_hex: layer[0].digest_hex,
    },
    leafIndex,
    steps,
  };
}

/**
 * Compute the canonical RevocationFrontier.revoked_token_merkle_root over canonically sorted
 * revoked_token_digests (or all-zero ContentDigest when empty).
 */
export function computeRevocationMerkleRoot(
  revokedTokenDigests: readonly ContentDigest[],
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  assertValidHashAlg(alg);
  if (revokedTokenDigests.length === 0) {
    return {
      alg,
      domain: 'proof-node',
      digest_hex: '0'.repeat(64),
    };
  }
  const sorted = [...revokedTokenDigests].sort((a, b) => {
    const urnA = formatContentDigestUrn(a);
    const urnB = formatContentDigestUrn(b);
    return urnA < urnB ? -1 : urnA > urnB ? 1 : 0;
  });
  const leaves = sorted.map((d) =>
    ComputeCanonicalDigest({
      alg,
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: {
        alg: d.alg,
        domain: d.domain,
        digest_hex: d.digest_hex,
      },
    })
  );
  return computeMerkleRoot(leaves, alg);
}

/**
 * Compute the canonical ProofReceipt.receipt_digest over the canonical attestation body
 * (excluding merkle_root, merkle_leaf_index, merkle_inclusion_path, receipt_digest, and signature)
 * under domain "proof-leaf".
 */
export function computeProofReceiptDigest(
  receiptBody: Omit<
    ProofReceipt,
    'merkle_root' | 'merkle_leaf_index' | 'merkle_inclusion_path' | 'receipt_digest' | 'signature'
  >,
  alg: HashAlg = 'blake3-256',
  profile: CanonicalProfile = 'OC-CANON-JSON-v1'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile,
    value: {
      receipt_id: receiptBody.receipt_id,
      proof_kind: receiptBody.proof_kind,
      artifact_digest: {
        alg: receiptBody.artifact_digest.alg,
        domain: receiptBody.artifact_digest.domain,
        digest_hex: receiptBody.artifact_digest.digest_hex,
      },
      predicate_id: receiptBody.predicate_id,
      lattice_scope: {
        brand: {
          mode: receiptBody.lattice_scope.brand.mode,
          values: [...receiptBody.lattice_scope.brand.values],
        },
        region: {
          mode: receiptBody.lattice_scope.region.mode,
          values: [...receiptBody.lattice_scope.region.values],
        },
        locale: {
          mode: receiptBody.lattice_scope.locale.mode,
          values: [...receiptBody.lattice_scope.locale.values],
        },
        channel: {
          mode: receiptBody.lattice_scope.channel.mode,
          values: [...receiptBody.lattice_scope.channel.values],
        },
      },
      verifier_principal: {
        principal_class: receiptBody.verifier_principal.principal_class,
        id: receiptBody.verifier_principal.id,
        key_id: receiptBody.verifier_principal.key_id,
        key_epoch: receiptBody.verifier_principal.key_epoch,
        public_key_alg: receiptBody.verifier_principal.public_key_alg,
        public_key_hex: receiptBody.verifier_principal.public_key_hex,
        trust_anchor_digest: {
          alg: receiptBody.verifier_principal.trust_anchor_digest.alg,
          domain: receiptBody.verifier_principal.trust_anchor_digest.domain,
          digest_hex: receiptBody.verifier_principal.trust_anchor_digest.digest_hex,
        },
        ...(receiptBody.verifier_principal.kernel_measurement_digest != null
          ? {
              kernel_measurement_digest: {
                alg: receiptBody.verifier_principal.kernel_measurement_digest.alg,
                domain: receiptBody.verifier_principal.kernel_measurement_digest.domain,
                digest_hex: receiptBody.verifier_principal.kernel_measurement_digest.digest_hex,
              },
            }
          : {}),
      },
      proposer_principal_id: receiptBody.proposer_principal_id,
      issued_at_tx: receiptBody.issued_at_tx,
      valid_until_tx: receiptBody.valid_until_tx,
      issued_at_utc_ms: receiptBody.issued_at_utc_ms,
      valid_until_utc_ms: receiptBody.valid_until_utc_ms,
      counterexample_digest: receiptBody.counterexample_digest
        ? {
            alg: receiptBody.counterexample_digest.alg,
            domain: receiptBody.counterexample_digest.domain,
            digest_hex: receiptBody.counterexample_digest.digest_hex,
          }
        : null,
    },
  });
}
