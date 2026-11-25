import { createPrivateKey, createPublicKey } from 'node:crypto';
import { computeCapabilityTokenDigest, type CapabilityTokenBody } from '@objectcore/capability-tokens';
import {
  assertValidNfcString,
  normalizeCanonicalNumber,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/crypto-proofs';
import type { CanonicalMap } from '@objectcore/graph-contracts';
import {
  elideOcCtrProto002Defaults,
  type DeterministicResponseEnvelope,
  type SessionHandshakeRequest,
  type SessionHandshakeResponse,
} from '@objectcore/protocol-contracts';
import type {
  CanonicalProfile,
  CanonicalValueAST,
  CapabilityToken,
  ContentDigest,
  HashAlg,
  PrincipalId,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';
import { isPlainObject, throwProtoError, type OcapSigningIdentity } from './types.js';

const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

// Deterministic 32-byte seeds for default S07 OCAP server & parity verifier identities
const DEFAULT_SERVER_SEED_HEX =
  '4f432d4147454e542d4f4341502d5330372d5345525645522d4b45592d303031';
const DEFAULT_VERIFIER_SEED_HEX =
  '4f432d4147454e542d4f4341502d5330372d56455249464945522d3030303032';

function deriveEd25519PublicKeyHex(seedHex: string): string {
  const privDer = Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(seedHex, 'hex')]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_SERVER_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    package: '@objectcore/agent-ocap',
    layer: 3,
    subsystem: 'S07',
  },
});

const DEFAULT_SERVER_PUBLIC_KEY_HEX = deriveEd25519PublicKeyHex(DEFAULT_SERVER_SEED_HEX);
const DEFAULT_VERIFIER_PUBLIC_KEY_HEX = deriveEd25519PublicKeyHex(DEFAULT_VERIFIER_SEED_HEX);

/** Creates a deterministic SYSTEM_KERNEL identity for the S07 OCAP protocol server. */
export function createDefaultOcapServerIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_SERVER_MEASUREMENT_DIGEST
): OcapSigningIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:agent-ocap-s07',
      key_id: 'oc-agent-ocap-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_SERVER_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_SERVER_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_SERVER_SEED_HEX,
  };
}

/** Creates a distinct deterministic SYSTEM_KERNEL verifier identity for parity attestation. */
export function createDefaultOcapVerifierIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_SERVER_MEASUREMENT_DIGEST
): OcapSigningIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:agent-ocap-parity-verifier-s07',
      key_id: 'oc-agent-ocap-verifier-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_VERIFIER_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_SERVER_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_VERIFIER_SEED_HEX,
  };
}

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Deep-clones JSON-compatible structures while stripping undefined properties. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(value as Record<string, unknown>)) {
    const v = (value as Record<string, unknown>)[key];
    if (v !== undefined) {
      out[key] = deepClone(v);
    }
  }
  return out as T;
}

/** Recursively freezes plain JSON-compatible structures. */
export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    deepFreeze(record[key]);
  }
  return Object.freeze(value);
}

/** Converts an arbitrary plain structure into a canonically sorted CanonicalValueAST. */
export function toCanonicalAstStrict(value: unknown, path = '$'): CanonicalValueAST {
  if (value === null) return null;
  if (value === undefined) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Non-deterministic undefined value at ${path}`
    );
  }
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') {
    assertValidNfcString(value, path);
    return value;
  }
  if (typeof value === 'number') {
    return normalizeCanonicalNumber(value);
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => toCanonicalAstStrict(item, `${path}[${idx}]`));
  }
  if (isPlainObject(value)) {
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(value).sort(compareUtf16)) {
      const prop = value[key];
      if (prop !== undefined) {
        assertValidNfcString(key, `${path}.${key}`);
        out[key] = toCanonicalAstStrict(prop, `${path}.${key}`);
      }
    }
    return out;
  }
  throwProtoError(
    'E_PROTO_VERSION_INCOMPATIBLE',
    `Unsupported non-canonical value type "${typeof value}" at ${path}`
  );
}

/** Converts an arbitrary plain structure to CanonicalMap. */
export function toCanonicalMap(value: Record<string, unknown>): CanonicalMap {
  return toCanonicalAstStrict(value) as CanonicalMap;
}

/** Signs a ContentDigest using an OcapSigningIdentity (Ed25519 or P-256). */
export function signOcapDigest(
  digest: ContentDigest,
  identity: OcapSigningIdentity
): SignatureEnvelope {
  const { principal, privateKeyHex } = identity;
  if (principal.public_key_alg === 'ed25519') {
    return signDigestEd25519(digest, principal, privateKeyHex);
  }
  return signDigestP256(digest, principal, privateKeyHex, principal.public_key_alg);
}

/** Computes canonical digest of SessionHandshakeRequest (excluding client_signature). */
export function computeSessionHandshakeDigest(
  request: Omit<SessionHandshakeRequest, 'client_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { client_signature: _sig, ...body } = request as SessionHandshakeRequest;
  return ComputeCanonicalDigest({
    alg,
    domain: 'cap-token',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAstStrict(body, 'SessionHandshakeRequest'),
  });
}

/** Computes server_proof_digest for SessionHandshakeResponse. */
export function computeServerProofDigest(
  body: Omit<SessionHandshakeResponse, 'server_proof_digest' | 'server_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-CBOR-v1',
    value: toCanonicalAstStrict(body, 'SessionHandshakeResponse'),
  });
}

/** Computes payload_digest for DeterministicResponseEnvelope using OC-CANON-CBOR-v1. */
export function computeEnvelopePayloadDigest(
  payload: CanonicalMap,
  alg: HashAlg = 'blake3-256',
  profile: CanonicalProfile = 'OC-CANON-CBOR-v1'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile,
    value: toCanonicalAstStrict(payload, 'DeterministicResponseEnvelope.payload'),
  });
}

/** Computes response_digest for DeterministicResponseEnvelope (eliding default _preservedExtensions: {}). */
export function computeResponseEnvelopeDigest(
  envelopeBody: Omit<DeterministicResponseEnvelope, 'response_digest' | 'responder_signature'>,
  alg: HashAlg = 'blake3-256',
  profile: CanonicalProfile = 'OC-CANON-CBOR-v1'
): ContentDigest {
  const elided = elideOcCtrProto002Defaults(
    'DeterministicResponseEnvelope',
    envelopeBody as Record<string, unknown>
  );
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile,
    value: toCanonicalAstStrict(elided, 'DeterministicResponseEnvelope'),
  });
}

/**
 * Deterministically computes the pre-signed child CapabilityToken digest matching
 * S01::AttenuateCapability and Spec 07 §2.2 nanosecond -> utc_ms floor conversion.
 */
export function computeDelegationTokenDigest(params: {
  token_id: string;
  parent_token: CapabilityToken;
  delegate_principal: PrincipalId;
  attenuated_actions: string[];
  attenuated_lattice_scope: CapabilityTokenBody['lattice_scope'];
  attenuated_resource_scope: CapabilityTokenBody['resource_scope'];
  child_not_before_tx: number;
  child_not_after_tx: number;
  child_not_before_ns: number;
  child_not_after_ns: number;
  child_max_delegation_depth: number;
  revocation_epoch: number;
  nonce: string;
}): ContentDigest {
  const childBody: CapabilityTokenBody = {
    token_id: params.token_id,
    issuer: params.parent_token.subject,
    subject: params.delegate_principal,
    actions: [...params.attenuated_actions],
    lattice_scope: deepClone(params.attenuated_lattice_scope),
    resource_scope: deepClone(params.attenuated_resource_scope),
    not_before_tx: params.child_not_before_tx,
    not_after_tx: params.child_not_after_tx,
    not_before_utc_ms: Math.floor(params.child_not_before_ns / 1_000_000),
    not_after_utc_ms: Math.floor(params.child_not_after_ns / 1_000_000),
    max_delegation_depth: params.child_max_delegation_depth,
    parent_token_hash: params.parent_token.token_digest,
    root_quorum_hash: params.parent_token.root_quorum_hash,
    revocation_epoch: params.revocation_epoch,
    nonce: params.nonce,
  };
  return computeCapabilityTokenDigest(
    childBody,
    params.parent_token.token_digest.alg,
    'OC-CANON-JSON-v1'
  );
}

/** Derives a deterministic UUIDv7-formatted SessionId from handshake entropy. */
export function deriveDeterministicSessionId(
  evalTimeNs: number,
  entropyDigest: ContentDigest
): string {
  const ms = Math.max(0, Math.floor(evalTimeNs / 1_000_000));
  const tsHex = ms.toString(16).padStart(12, '0').slice(-12);
  const randHex = entropyDigest.digest_hex;
  const p1 = tsHex.slice(0, 8);
  const p2 = tsHex.slice(8, 12);
  const p3 = `7${randHex.slice(0, 3)}`;
  const variantNibble = (0x8 | (Number.parseInt(randHex.slice(3, 4), 16) & 0x3)).toString(16);
  const p4 = `${variantNibble}${randHex.slice(4, 7)}`;
  const p5 = randHex.slice(7, 19);
  return `${p1}-${p2}-${p3}-${p4}-${p5}`;
}
