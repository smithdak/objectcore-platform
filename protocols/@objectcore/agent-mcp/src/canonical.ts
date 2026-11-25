import { createPrivateKey, createPublicKey } from 'node:crypto';
import {
  ComputeCanonicalDigest,
  contentDigestEquals,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/crypto-proofs';
import type { CanonicalMap, LatticeCoord, TxCommitHash } from '@objectcore/graph-contracts';
import {
  elideOcCtrProto002Defaults,
  type DeterministicResponseEnvelope,
  type ProtocolTransportSpec,
  type ProtocolVerb,
  type SessionHandshakeRequest,
  type SessionHandshakeResponse,
} from '@objectcore/protocol-contracts';
import type {
  CanonicalValueAST,
  ContentDigest,
  PrincipalId,
  ProofReceipt,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { throwProtocolError } from './types.js';

const DEFAULT_MCP_SEED_HEX =
  '4f432d4147454e542d4d43502d5330372d4b45592d3030303030303030303031';
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function deriveDefaultPublicKeyHex(): string {
  const privDer = Buffer.concat([
    ED25519_PKCS8_PREFIX,
    Buffer.from(DEFAULT_MCP_SEED_HEX, 'hex'),
  ]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_MCP_PUBLIC_KEY_HEX = deriveDefaultPublicKeyHex();

const DEFAULT_MCP_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    package: '@objectcore/agent-mcp',
    layer: 3,
    subsystem: 'S07',
  },
});

export interface DefaultMcpIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
}

/** Creates a deterministic SYSTEM_KERNEL identity for S07 MCP server/responder signing. */
export function createDefaultMcpIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_MCP_MEASUREMENT_DIGEST
): DefaultMcpIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:agent-mcp-s07',
      key_id: 'oc-agent-mcp-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_MCP_PUBLIC_KEY_HEX,
      trust_anchor_digest: deepClone(trustAnchorDigest),
      kernel_measurement_digest: deepClone(DEFAULT_MCP_MEASUREMENT_DIGEST),
    },
    privateKeyHex: DEFAULT_MCP_SEED_HEX,
    publicKeyHex: DEFAULT_MCP_PUBLIC_KEY_HEX,
  };
}

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Deep-clones plain JSON-compatible structures while stripping undefined properties. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const k of Object.keys(value as Record<string, unknown>)) {
    const v = (value as Record<string, unknown>)[k];
    if (v !== undefined) {
      out[k] = deepClone(v);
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
  for (const k of Object.keys(record)) {
    deepFreeze(record[k]);
  }
  return Object.freeze(value);
}

/** Converts any JSON-compatible value into a canonically sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown, path = '$'): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') return value.normalize('NFC');
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Non-finite number ${String(value)} encountered at ${path}`
      );
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => toCanonicalAst(item, `${path}[${idx}]`));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const prop = record[key];
      if (prop !== undefined) {
        out[key.normalize('NFC')] = toCanonicalAst(prop, `${path}.${key}`);
      }
    }
    return out;
  }
  throwProtocolError(
    'E_PROTO_VERSION_INCOMPATIBLE',
    `Unsupported value type "${typeof value}" encountered at ${path}`
  );
}

/** Signs a ContentDigest with the configured principal and private key. */
export function signProtocolDigest(
  digest: ContentDigest,
  principal: PrincipalId,
  privateKey: string
): SignatureEnvelope {
  if (principal.public_key_alg === 'ed25519') {
    return signDigestEd25519(digest, principal, privateKey);
  }
  if (
    principal.public_key_alg === 'ecdsa-p256-sha256' ||
    principal.public_key_alg === 'webauthn-es256'
  ) {
    return signDigestP256(digest, principal, privateKey, principal.public_key_alg);
  }
  throwProtocolError(
    'E_PROTO_SIGNATURE_INVALID',
    `Unsupported signer algorithm: ${String(principal.public_key_alg)}`
  );
}

/** Computes canonical digest for ProtocolTransportSpec (excluding author_signature). */
export function computeProtocolTransportSpecDigest(
  spec: Omit<ProtocolTransportSpec, 'author_signature'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      transport_id: spec.transport_id,
      protocol_family: spec.protocol_family,
      semver: spec.semver,
      supported_cap_vec: [...spec.supported_cap_vec].sort(compareUtf16),
      codec_profile: spec.codec_profile,
      max_frame_bytes: spec.max_frame_bytes,
      extension_point_id: spec.extension_point_id,
      manifest_digest: spec.manifest_digest,
    }),
  });
}

/** Computes canonical digest signed by SessionHandshakeRequest.client_signature. */
export function computeSessionHandshakeDigest(
  req: Omit<SessionHandshakeRequest, 'client_signature'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      protocol_family: req.protocol_family,
      transport_id: req.transport_id,
      client_principal: req.client_principal,
      cap_token_digests: req.cap_token_chain.map((t) => t.token_digest),
      requested_lattice_scope: req.requested_lattice_scope,
      requested_resource_scope: req.requested_resource_scope,
      client_version: req.client_version,
      client_cap_vec: [...req.client_cap_vec].sort(compareUtf16),
      nonce: req.nonce,
      eval_time_tx: req.eval_time_tx,
      eval_time_ns: req.eval_time_ns,
    }),
  });
}

/** Computes canonical server_proof_digest pinned in SessionHandshakeResponse. */
export function computeSessionServerProofDigest(
  res: Omit<SessionHandshakeResponse, 'server_proof_digest' | 'server_signature'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      session_id: res.session_id,
      protocol_family: res.protocol_family,
      transport_id: res.transport_id,
      negotiated_version: res.negotiated_version,
      effective_cap_vec: [...res.effective_cap_vec].sort(compareUtf16),
      session_cap_token_digest: res.session_cap_token.token_digest,
      effective_lattice_scope: res.effective_lattice_scope,
      max_autonomy_tier: res.max_autonomy_tier,
      pinned_tx_snapshot: res.pinned_tx_snapshot,
      epoch_id: res.epoch_id,
      expires_at_tx: res.expires_at_tx,
      expires_at_ns: res.expires_at_ns,
    }),
  });
}

/** Derives a deterministic UUIDv7 string from a timestamp (ns) and canonical seed fields. */
export function deriveDeterministicSessionUuidV7(
  evalTimeNs: number,
  seed: unknown
): string {
  const digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({ evalTimeNs, seed }),
  });
  const tsMs = BigInt(Math.max(0, Math.floor(evalTimeNs / 1_000_000)));
  const tsHex = (tsMs & 0xffffffffffffn).toString(16).padStart(12, '0');
  const raw = Buffer.from(digest.digest_hex, 'hex');
  // Set version 7 (0111) in bytes[6] and RFC 4122 variant (10xx) in bytes[8]
  const randA = ((0x70 | (raw[6]! & 0x0f)) << 8) | raw[7]!;
  const randBHigh = ((0x80 | (raw[8]! & 0x3f)) << 8) | raw[9]!;
  const randBLow = raw.subarray(10, 16).toString('hex');
  return `${tsHex.slice(0, 8)}-${tsHex.slice(8, 12)}-${randA.toString(16).padStart(4, '0')}-${randBHigh.toString(16).padStart(4, '0')}-${randBLow}`;
}

/** Builds a signed DeterministicResponseEnvelope (OC-SCHEMA-PROTO-DeterministicResponseEnvelope@v1.0). */
export function buildDeterministicResponseEnvelope(params: {
  sessionId: string;
  verb: ProtocolVerb;
  txSnapshotHash: TxCommitHash;
  validTimeWindow: { valid_from_ns: number; valid_to_ns: number | null };
  latticeCoord: LatticeCoord;
  rawPayload: Record<string, unknown>;
  proofReceipts: readonly ProofReceipt[];
  parityProofDigest: ContentDigest | null;
  preservedExtensions?: CanonicalMap;
  responderPrincipal: PrincipalId;
  responderPrivateKey: string;
}): DeterministicResponseEnvelope {
  const canonicalPayload = toCanonicalAst(params.rawPayload) as CanonicalMap;
  const payloadDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: canonicalPayload as CanonicalValueAST,
  });

  const sortedProofReceipts = [...params.proofReceipts]
    .map((r) => deepClone(r))
    .sort((a, b) => compareUtf16(a.receipt_digest.digest_hex, b.receipt_digest.digest_hex));

  const preservedExtensions = params.preservedExtensions
    ? (toCanonicalAst(params.preservedExtensions) as CanonicalMap)
    : {};

  const envIdDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      session_id: params.sessionId,
      verb: params.verb,
      tx_snapshot_hash: params.txSnapshotHash,
      valid_time_window: params.validTimeWindow,
      lattice_coord: params.latticeCoord,
      payload_digest: payloadDigest,
      parity_proof_digest: params.parityProofDigest,
      preserved_extensions: preservedExtensions,
    }),
  });
  const envelope_id = `env-${envIdDigest.digest_hex.slice(0, 24)}`;

  const bodyForResponseDigest = elideOcCtrProto002Defaults('DeterministicResponseEnvelope', {
    envelope_id,
    session_id: params.sessionId,
    verb: params.verb,
    tx_snapshot_hash: deepClone(params.txSnapshotHash),
    valid_time_window: deepClone(params.validTimeWindow),
    lattice_coord: deepClone(params.latticeCoord),
    payload_digest: payloadDigest,
    payload: canonicalPayload,
    proof_receipts: sortedProofReceipts,
    parity_proof_digest: params.parityProofDigest ? deepClone(params.parityProofDigest) : null,
    _preservedExtensions: preservedExtensions,
  });

  const response_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(bodyForResponseDigest),
  });

  const responder_signature = signProtocolDigest(
    response_digest,
    params.responderPrincipal,
    params.responderPrivateKey
  );

  const envelope: DeterministicResponseEnvelope = {
    envelope_id,
    session_id: params.sessionId,
    verb: params.verb,
    tx_snapshot_hash: deepClone(params.txSnapshotHash),
    valid_time_window: deepClone(params.validTimeWindow),
    lattice_coord: deepClone(params.latticeCoord),
    payload_digest: payloadDigest,
    payload: canonicalPayload,
    proof_receipts: sortedProofReceipts,
    parity_proof_digest: params.parityProofDigest ? deepClone(params.parityProofDigest) : null,
    response_digest,
    responder_signature,
  };

  if (Object.keys(preservedExtensions).length > 0) {
    envelope._preservedExtensions = preservedExtensions;
  }

  return envelope;
}

/** Extracts unknown additive properties beyond a known key set into a CanonicalMap. */
export function extractPreservedExtensions(
  input: Record<string, unknown>,
  knownKeys: ReadonlySet<string>
): CanonicalMap {
  const existingBag =
    input._preservedExtensions &&
    typeof input._preservedExtensions === 'object' &&
    !Array.isArray(input._preservedExtensions)
      ? (input._preservedExtensions as Record<string, unknown>)
      : {};
  const out: Record<string, unknown> = { ...existingBag };
  for (const key of Object.keys(input).sort(compareUtf16)) {
    if (key === '_preservedExtensions' || knownKeys.has(key)) continue;
    const val = input[key];
    if (val !== undefined) {
      out[key] = deepClone(val);
    }
  }
  return toCanonicalAst(out) as CanonicalMap;
}

export function digestsEqual(a: ContentDigest | null | undefined, b: ContentDigest | null | undefined): boolean {
  if (!a || !b) return false;
  return contentDigestEquals(a, b);
}
