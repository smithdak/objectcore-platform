import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  verify as cryptoVerify,
  type KeyObject,
} from 'node:crypto';
import {
  ContractError,
  SignatureAlg_VARIANTS,
  type ContentDigest,
  type ContractExecutionContext,
  type PrincipalId,
  type RevocationFrontier,
  type RootKeySet,
  type SignatureAlg,
  type SignatureEnvelope,
  type SignatureVerificationResult,
  type VerifySignatureInput,
} from '@objectcore/tcb-contracts';
import { canonicalizeJsonV1 } from './canonical.js';
import {
  assertValidContentDigest,
  computeRevocationMerkleRoot,
  contentDigestEquals,
  formatContentDigestUrn,
  hexToBytesStrict,
} from './digest.js';

const SIGNATURE_ALGS = new Set<string>(SignatureAlg_VARIANTS);

/** Ed25519 SPKI DER prefix for 32-byte raw public keys (RFC 8410). */
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
/** Ed25519 PKCS8 DER prefix for 32-byte raw private seeds (RFC 8410). */
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');
/** P-256 SPKI DER prefix for 65-byte uncompressed SEC1 public keys (RFC 5480). */
const P256_SPKI_PREFIX = Buffer.from(
  '3059301306072a8648ce3d020106082a8648ce3d030107034200',
  'hex'
);

export interface Ed25519Keypair {
  publicKeyHex: string;
  privateKeyHex: string;
  privateKeyPem: string;
}

export interface P256Keypair {
  publicKeyHex: string;
  privateKeyHex: string;
  privateKeyPem: string;
}

export type SignerMetadata = Pick<PrincipalId, 'id' | 'key_id' | 'key_epoch'>;

/** Assert that a signature algorithm is supported by the TCB. */
export function assertValidSignatureAlg(alg: unknown): asserts alg is SignatureAlg {
  if (typeof alg !== 'string' || !SIGNATURE_ALGS.has(alg)) {
    throw new ContractError(
      'E_TCB_UNSUPPORTED_ALGORITHM',
      `Unsupported signature algorithm: ${String(alg)}`
    );
  }
}

/**
 * Construct the canonical signature preimage binding the ContentDigest URN
 * to (signer_principal_id, key_id, key_epoch).
 */
export function buildSignatureSigningPayload(
  digest: ContentDigest,
  signerId: string,
  keyId: string,
  keyEpoch: number
): Uint8Array {
  return canonicalizeJsonV1({
    digest_urn: formatContentDigestUrn(digest),
    key_epoch: keyEpoch,
    key_id: keyId,
    signer_principal_id: signerId,
  });
}

/**
 * Compute the WebAuthn clientDataHash (SHA-256 hex) bound to the canonical signing payload.
 */
export function computeWebAuthnClientDataHash(
  digest: ContentDigest,
  signerId: string,
  keyId: string,
  keyEpoch: number
): string {
  const payload = buildSignatureSigningPayload(digest, signerId, keyId, keyEpoch);
  return createHash('sha256').update(payload).digest('hex');
}

/** Generate a fresh Ed25519 keypair for TCB principals and test fixtures. */
export function generateEd25519Keypair(): Ed25519Keypair {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawPub = spki.subarray(spki.length - 32);
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  return {
    publicKeyHex: rawPub.toString('hex'),
    privateKeyHex: pkcs8.toString('hex'),
    privateKeyPem: pem,
  };
}

/** Generate a fresh ECDSA P-256 keypair for hardware/WebAuthn root principals and tests. */
export function generateP256Keypair(): P256Keypair {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  const rawSec1 = spki.subarray(spki.length - 65);
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const pem = privateKey.export({ format: 'pem', type: 'pkcs8' }).toString();
  return {
    publicKeyHex: rawSec1.toString('hex'),
    privateKeyHex: pkcs8.toString('hex'),
    privateKeyPem: pem,
  };
}

function parseEd25519PrivateKey(privateKey: string): KeyObject {
  if (privateKey.includes('-----BEGIN')) {
    return createPrivateKey(privateKey);
  }
  const bytes = hexToBytesStrict(privateKey, undefined, 'E_TCB_SIGNATURE_INVALID', 'Ed25519 private key');
  const der =
    bytes.length === 32
      ? Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(bytes)])
      : Buffer.from(bytes);
  return createPrivateKey({ key: der, format: 'der', type: 'pkcs8' });
}

function parseP256PrivateKey(privateKey: string): KeyObject {
  if (privateKey.includes('-----BEGIN')) {
    return createPrivateKey(privateKey);
  }
  const bytes = hexToBytesStrict(privateKey, undefined, 'E_TCB_SIGNATURE_INVALID', 'P-256 private key');
  return createPrivateKey({ key: Buffer.from(bytes), format: 'der', type: 'pkcs8' });
}

function parseEd25519PublicKey(publicKeyHex: string): KeyObject {
  const bytes = hexToBytesStrict(
    publicKeyHex,
    undefined,
    'E_TCB_SIGNATURE_INVALID',
    'Ed25519 public key'
  );
  const spkiDer =
    bytes.length === 32
      ? Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(bytes)])
      : Buffer.from(bytes);
  try {
    const keyObj = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    if (keyObj.asymmetricKeyType !== 'ed25519') {
      throw new Error('Not Ed25519');
    }
    return keyObj;
  } catch {
    throw new ContractError('E_TCB_SIGNATURE_INVALID', 'Invalid Ed25519 public key encoding');
  }
}

function parseP256PublicKey(publicKeyHex: string): KeyObject {
  const bytes = hexToBytesStrict(
    publicKeyHex,
    undefined,
    'E_TCB_SIGNATURE_INVALID',
    'P-256 public key'
  );
  const spkiDer =
    bytes.length === 65 && bytes[0] === 0x04
      ? Buffer.concat([P256_SPKI_PREFIX, Buffer.from(bytes)])
      : Buffer.from(bytes);
  try {
    const keyObj = createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    if (
      keyObj.asymmetricKeyType !== 'ec' ||
      keyObj.asymmetricKeyDetails?.namedCurve !== 'prime256v1'
    ) {
      throw new Error('Not P-256');
    }
    return keyObj;
  } catch {
    throw new ContractError('E_TCB_SIGNATURE_INVALID', 'Invalid P-256 public key encoding');
  }
}

/** Sign a ContentDigest with an Ed25519 private key, returning a SignatureEnvelope. */
export function signDigestEd25519(
  digest: ContentDigest,
  signer: SignerMetadata,
  privateKey: string
): SignatureEnvelope {
  const payload = buildSignatureSigningPayload(digest, signer.id, signer.key_id, signer.key_epoch);
  const keyObj = parseEd25519PrivateKey(privateKey);
  const sig = cryptoSign(null, payload, keyObj);
  return {
    sig_alg: 'ed25519',
    key_id: signer.key_id,
    key_epoch: signer.key_epoch,
    signature_hex: sig.toString('hex'),
  };
}

/**
 * Sign a ContentDigest with an ECDSA P-256 private key under either "ecdsa-p256-sha256"
 * or "webauthn-es256", returning a SignatureEnvelope.
 */
export function signDigestP256(
  digest: ContentDigest,
  signer: SignerMetadata,
  privateKey: string,
  alg: 'ecdsa-p256-sha256' | 'webauthn-es256' = 'ecdsa-p256-sha256',
  authenticatorData?: Uint8Array
): SignatureEnvelope {
  const keyObj = parseP256PrivateKey(privateKey);
  if (alg === 'ecdsa-p256-sha256') {
    const payload = buildSignatureSigningPayload(digest, signer.id, signer.key_id, signer.key_epoch);
    const sig = cryptoSign('sha256', payload, keyObj);
    return {
      sig_alg: 'ecdsa-p256-sha256',
      key_id: signer.key_id,
      key_epoch: signer.key_epoch,
      signature_hex: sig.toString('hex'),
    };
  }

  const defaultAuthData = new Uint8Array(37);
  defaultAuthData[32] = 0x01; // User Present (UP) flag
  const authData = authenticatorData ?? defaultAuthData;
  const clientDataHashHex = computeWebAuthnClientDataHash(
    digest,
    signer.id,
    signer.key_id,
    signer.key_epoch
  );
  const clientDataHash = Buffer.from(clientDataHashHex, 'hex');
  const signedData = Buffer.concat([Buffer.from(authData), clientDataHash]);
  const sig = cryptoSign('sha256', signedData, keyObj);

  return {
    sig_alg: 'webauthn-es256',
    key_id: signer.key_id,
    key_epoch: signer.key_epoch,
    signature_hex: sig.toString('hex'),
    webauthn_authenticator_data_b64: Buffer.from(authData).toString('base64'),
    webauthn_client_data_hash_hex: clientDataHashHex,
  };
}

function verifyP256Signature(
  data: Uint8Array,
  publicKey: KeyObject,
  signatureBytes: Uint8Array
): boolean {
  try {
    if (cryptoVerify('sha256', data, publicKey, signatureBytes)) {
      return true;
    }
  } catch {
    // Fall through to IEEE P1363 fallback check if applicable
  }
  if (signatureBytes.length === 64) {
    try {
      return cryptoVerify(
        'sha256',
        data,
        { key: publicKey, dsaEncoding: 'ieee-p1363' },
        signatureBytes
      );
    } catch {
      return false;
    }
  }
  return false;
}

/** Verify cryptographic signature material against signer public key and digest. */
function verifyRawSignature(
  digest: ContentDigest,
  signature: SignatureEnvelope,
  signer: PrincipalId
): void {
  if (!signature || typeof signature !== 'object' || !signer || typeof signer !== 'object') {
    throw new ContractError('E_TCB_SIGNATURE_INVALID', 'Missing signature or signer');
  }
  assertValidSignatureAlg(signature.sig_alg);
  assertValidSignatureAlg(signer.public_key_alg);

  if (
    signature.sig_alg !== signer.public_key_alg ||
    signature.key_id !== signer.key_id ||
    signature.key_epoch !== signer.key_epoch
  ) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'SignatureEnvelope metadata does not match signer PrincipalId'
    );
  }

  const sigBytes = hexToBytesStrict(
    signature.signature_hex,
    signature.sig_alg === 'ed25519' ? 64 : undefined,
    'E_TCB_SIGNATURE_INVALID',
    'signature_hex'
  );
  const signingPayload = buildSignatureSigningPayload(
    digest,
    signer.id,
    signature.key_id,
    signature.key_epoch
  );

  if (signature.sig_alg === 'ed25519') {
    const pubKey = parseEd25519PublicKey(signer.public_key_hex);
    let ok = false;
    try {
      ok = cryptoVerify(null, signingPayload, pubKey, sigBytes);
    } catch {
      ok = false;
    }
    if (!ok) {
      throw new ContractError('E_TCB_SIGNATURE_INVALID', 'Ed25519 signature verification failed');
    }
    return;
  }

  const pubKey = parseP256PublicKey(signer.public_key_hex);
  if (signature.sig_alg === 'ecdsa-p256-sha256') {
    if (!verifyP256Signature(signingPayload, pubKey, sigBytes)) {
      throw new ContractError(
        'E_TCB_SIGNATURE_INVALID',
        'ECDSA P-256 signature verification failed'
      );
    }
    return;
  }

  // webauthn-es256
  if (
    typeof signature.webauthn_authenticator_data_b64 !== 'string' ||
    signature.webauthn_authenticator_data_b64.length === 0 ||
    typeof signature.webauthn_client_data_hash_hex !== 'string'
  ) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'Missing WebAuthn authenticatorData or clientDataHash for webauthn-es256'
    );
  }

  const expectedClientDataHashHex = createHash('sha256').update(signingPayload).digest('hex');
  const clientDataHashBytes = hexToBytesStrict(
    signature.webauthn_client_data_hash_hex,
    32,
    'E_TCB_SIGNATURE_INVALID',
    'webauthn_client_data_hash_hex'
  );
  if (signature.webauthn_client_data_hash_hex.toLowerCase() !== expectedClientDataHashHex) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'WebAuthn clientDataHash does not match canonical signing payload'
    );
  }

  const normalizedB64 = signature.webauthn_authenticator_data_b64.replace(/\s+/g, '');
  const authData = Buffer.from(normalizedB64, 'base64');
  if (
    !/^[A-Za-z0-9+/]+={0,2}$/.test(normalizedB64) ||
    authData.length < 37 ||
    authData.toString('base64').replace(/=+$/, '') !== normalizedB64.replace(/=+$/, '')
  ) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'Invalid WebAuthn authenticatorData encoding or length'
    );
  }

  const signedWebAuthnBytes = Buffer.concat([authData, Buffer.from(clientDataHashBytes)]);
  if (!verifyP256Signature(signedWebAuthnBytes, pubKey, sigBytes)) {
    throw new ContractError(
      'E_TCB_SIGNATURE_INVALID',
      'WebAuthn ES256 signature verification failed'
    );
  }
}

/** Compare two PrincipalId descriptors for exact identity and key binding match. */
export function isSamePrincipalIdentity(a: PrincipalId, b: PrincipalId): boolean {
  return (
    a.principal_class === b.principal_class &&
    a.id === b.id &&
    a.key_id === b.key_id &&
    a.key_epoch === b.key_epoch &&
    a.public_key_alg === b.public_key_alg &&
    a.public_key_hex === b.public_key_hex &&
    contentDigestEquals(a.trust_anchor_digest, b.trust_anchor_digest)
  );
}

function isActiveRootPrincipal(principal: PrincipalId, rootKeySet: RootKeySet): boolean {
  if (principal.principal_class !== 'HUMAN_ROOT') return false;
  if (!contentDigestEquals(principal.trust_anchor_digest, rootKeySet.root_set_digest)) {
    return false;
  }
  return rootKeySet.active_principals.some((active) => isSamePrincipalIdentity(active, principal));
}

/**
 * Fail-closed verification of RevocationFrontier integrity, HUMAN_ROOT signature,
 * Merkle root consistency, and freshness (max_staleness_ms).
 */
export function verifyRevocationFrontier(
  frontier: RevocationFrontier | null | undefined,
  rootKeySet: RootKeySet | null | undefined,
  nowUtcMs: number
): void {
  if (
    !frontier ||
    typeof frontier !== 'object' ||
    !rootKeySet ||
    typeof rootKeySet !== 'object' ||
    !Array.isArray(rootKeySet.active_principals) ||
    !frontier.signer_principal ||
    !frontier.signature ||
    !frontier.frontier_digest ||
    !frontier.revoked_token_merkle_root ||
    !Array.isArray(frontier.revoked_token_digests) ||
    !Array.isArray(frontier.revoked_principal_ids) ||
    !Array.isArray(frontier.revoked_key_ids)
  ) {
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      'RevocationFrontier or RootKeySet is missing or malformed'
    );
  }

  try {
    assertValidContentDigest(rootKeySet.root_set_digest, 'E_TCB_REVOCATION_UNAVAILABLE');
    assertValidContentDigest(frontier.frontier_digest, 'E_TCB_REVOCATION_UNAVAILABLE');
    assertValidContentDigest(frontier.revoked_token_merkle_root, 'E_TCB_REVOCATION_UNAVAILABLE');
  } catch (err) {
    if (err instanceof ContractError) {
      throw new ContractError('E_TCB_REVOCATION_UNAVAILABLE', err.message);
    }
    throw err;
  }

  if (!isActiveRootPrincipal(frontier.signer_principal, rootKeySet)) {
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      'RevocationFrontier signer is not an active HUMAN_ROOT principal in RootKeySet'
    );
  }

  if (
    frontier.revoked_principal_ids.includes(frontier.signer_principal.id) ||
    frontier.revoked_key_ids.includes(frontier.signer_principal.key_id)
  ) {
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      'RevocationFrontier signer is revoked by its own frontier'
    );
  }

  try {
    verifyRawSignature(frontier.frontier_digest, frontier.signature, frontier.signer_principal);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'invalid frontier signature';
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      `RevocationFrontier signature verification failed: ${msg}`
    );
  }

  const merkleAlg = frontier.revoked_token_merkle_root.alg;
  let expectedMerkleRoot: ContentDigest;
  try {
    expectedMerkleRoot = computeRevocationMerkleRoot(frontier.revoked_token_digests, merkleAlg);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'invalid revoked token digest';
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      `RevocationFrontier Merkle root verification failed: ${msg}`
    );
  }

  if (frontier.revoked_token_merkle_root.digest_hex !== expectedMerkleRoot.digest_hex) {
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      'RevocationFrontier revoked_token_merkle_root mismatch'
    );
  }

  if (
    !Number.isFinite(nowUtcMs) ||
    !Number.isFinite(frontier.issued_at_utc_ms) ||
    !Number.isFinite(frontier.max_staleness_ms) ||
    frontier.max_staleness_ms < 0
  ) {
    throw new ContractError(
      'E_TCB_REVOCATION_UNAVAILABLE',
      'Invalid RevocationFrontier timestamp or max_staleness_ms'
    );
  }

  if (nowUtcMs - frontier.issued_at_utc_ms > frontier.max_staleness_ms) {
    throw new ContractError(
      'E_TCB_REVOCATION_STALE',
      `RevocationFrontier is stale: age ${nowUtcMs - frontier.issued_at_utc_ms}ms exceeds max_staleness_ms ${frontier.max_staleness_ms}ms`
    );
  }
}

function assertSignerTrustedByRootSet(signer: PrincipalId, rootKeySet: RootKeySet): void {
  if (
    !rootKeySet ||
    typeof rootKeySet !== 'object' ||
    !Array.isArray(rootKeySet.active_principals)
  ) {
    throw new ContractError('E_TCB_UNTRUSTED_KEY', 'Missing RootKeySet');
  }
  assertValidContentDigest(rootKeySet.root_set_digest, 'E_TCB_UNTRUSTED_KEY');
  assertValidContentDigest(signer.trust_anchor_digest, 'E_TCB_UNTRUSTED_KEY');

  if (!contentDigestEquals(signer.trust_anchor_digest, rootKeySet.root_set_digest)) {
    throw new ContractError(
      'E_TCB_UNTRUSTED_KEY',
      'Signer trust_anchor_digest does not match active RootKeySet'
    );
  }

  if (signer.principal_class === 'HUMAN_ROOT') {
    if (!isActiveRootPrincipal(signer, rootKeySet)) {
      throw new ContractError(
        'E_TCB_UNTRUSTED_KEY',
        `HUMAN_ROOT signer "${signer.id}" is not active in RootKeySet`
      );
    }
    return;
  }

  if (signer.principal_class === 'SYSTEM_KERNEL') {
    if (!signer.kernel_measurement_digest) {
      throw new ContractError(
        'E_TCB_UNTRUSTED_KEY',
        'SYSTEM_KERNEL signer is missing kernel_measurement_digest'
      );
    }
    assertValidContentDigest(signer.kernel_measurement_digest, 'E_TCB_UNTRUSTED_KEY');
    return;
  }

  if (signer.principal_class === 'AUTONOMOUS_AGENT') {
    return;
  }

  throw new ContractError(
    'E_TCB_UNTRUSTED_KEY',
    `Unsupported principal_class: ${String(signer.principal_class)}`
  );
}

/**
 * OC-CTR-TCB-001 VerifySignature:
 * Verifies a SignatureEnvelope over a canonical ContentDigest against an active PrincipalId,
 * RootKeySet trust anchor, and fail-closed fresh RevocationFrontier.
 */
export function VerifySignature(
  input: VerifySignatureInput,
  _ctx?: ContractExecutionContext
): SignatureVerificationResult {
  verifyRevocationFrontier(input.revocation_frontier, input.root_key_set, input.now_utc_ms);
  assertValidContentDigest(input.digest);

  assertValidSignatureAlg(input.signature.sig_alg);
  assertValidSignatureAlg(input.signer.public_key_alg);

  if (
    input.revocation_frontier.revoked_principal_ids.includes(input.signer.id) ||
    input.revocation_frontier.revoked_key_ids.includes(input.signer.key_id) ||
    input.revocation_frontier.revoked_key_ids.includes(input.signature.key_id)
  ) {
    throw new ContractError(
      'E_TCB_KEY_REVOKED',
      `Signer "${input.signer.id}" or key "${input.signer.key_id}" is revoked`
    );
  }

  assertSignerTrustedByRootSet(input.signer, input.root_key_set);
  verifyRawSignature(input.digest, input.signature, input.signer);

  return {
    valid: true,
    signer_id: input.signer.id,
    key_id: input.signature.key_id,
    verified_alg: input.signature.sig_alg,
  };
}
