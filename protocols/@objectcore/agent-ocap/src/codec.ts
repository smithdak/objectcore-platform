import { canonicalizeCborV1, decodeCanonicalCborV1 } from '@objectcore/crypto-proofs';
import type { CanonicalMap } from '@objectcore/graph-contracts';
import type {
  ProtocolSemver,
  ProtocolTransportSpec,
} from '@objectcore/protocol-contracts';
import type { CanonicalValueAST, ContentDigest } from '@objectcore/tcb-contracts';
import { compareUtf16, deepClone, signOcapDigest, toCanonicalAstStrict } from './canonical.js';
import {
  isPlainObject,
  throwProtoError,
  type OcapSigningIdentity,
  type OcapWireOperation,
  type OcapWireRequestFrame,
  type OcapWireResponseFrame,
} from './types.js';

export const OCAP_PROTOCOL_FAMILY = 'OCAP' as const;
export const OCAP_CODEC_PROFILE = 'OC-CANON-CBOR-v1' as const;
export const OCAP_EXTENSION_POINT_ID = 'OC-REG-PROTOCOL-TRANSPORT' as const;
export const OCAP_DEFAULT_MAX_FRAME_BYTES = 1_048_576;

export const OCAP_CAPABILITY_VOCABULARY = [
  'OC-CAP-PROTO-SESSION-OPEN',
  'OC-CAP-PROTO-DELEGATE',
  'OC-CAP-PROTO-TRANSPORT-REGISTER',
  'OC-CAP-PROTO-SESSION-CLOSE',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
] as const;

const VALID_WIRE_OPERATIONS = new Set<OcapWireOperation>([
  'BindProtocolTransport',
  'NegotiateSession',
  'DelegateSessionCapability',
  'CloseSession',
  'ExecuteQuery',
  'SimulateBranchAction',
  'ExecuteAct',
]);

const KNOWN_REQUEST_KEYS = new Set<string>([
  'protocol_family',
  'version',
  'frame_id',
  'operation',
  'payload',
  'proof_receipts',
  '_preservedExtensions',
]);

const KNOWN_RESPONSE_KEYS = new Set<string>([
  'protocol_family',
  'version',
  'frame_id',
  'operation',
  'ok',
  'payload',
  'error',
  'proof_receipts',
  '_preservedExtensions',
]);

const FORBIDDEN_AMBIENT_KEYS = new Set<string>([
  'cookie',
  'cookies',
  'authorization',
  'x-api-key',
  'ambient_auth',
  'ambient_headers',
]);

function assertNoAmbientCredentials(obj: Record<string, unknown>, path: string): void {
  for (const key of Object.keys(obj)) {
    const lower = key.toLowerCase();
    if (FORBIDDEN_AMBIENT_KEYS.has(lower)) {
      throwProtoError(
        'E_PROTO_CAPABILITY_DENIED',
        `Ambient credential field "${key}" at ${path} is forbidden by INV-PROTO-001`
      );
    }
    const val = obj[key];
    if (lower === 'headers' && isPlainObject(val)) {
      assertNoAmbientCredentials(val, `${path}.${key}`);
    }
  }
}

function assertValidSemverStruct(raw: unknown, label: string): asserts raw is ProtocolSemver {
  if (
    !isPlainObject(raw) ||
    !Number.isInteger(raw.major) ||
    !Number.isInteger(raw.minor) ||
    !Number.isInteger(raw.patch) ||
    (raw.major as number) < 0 ||
    (raw.minor as number) < 0 ||
    (raw.patch as number) < 0
  ) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', `Invalid ${label} ProtocolSemver`);
  }
}

/**
 * Encodes an OCAP request or response frame (including any unknown additive fields)
 * into deterministic OC-CANON-CBOR-v1 bytes.
 */
export function encodeOcapFrame(
  frame: OcapWireRequestFrame | OcapWireResponseFrame | ((OcapWireRequestFrame | OcapWireResponseFrame) & Record<string, unknown>),
  maxFrameBytes = OCAP_DEFAULT_MAX_FRAME_BYTES
): Uint8Array {
  if (!isPlainObject(frame)) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'OCAP wire frame must be a plain object');
  }
  assertNoAmbientCredentials(frame, 'frame');
  if (isPlainObject(frame.payload)) {
    assertNoAmbientCredentials(frame.payload, 'frame.payload');
  }
  if (frame.protocol_family !== OCAP_PROTOCOL_FAMILY) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Invalid OCAP protocol_family "${String(frame.protocol_family)}"`
    );
  }
  assertValidSemverStruct(frame.version, 'frame.version');
  if (typeof frame.frame_id !== 'string' || frame.frame_id.length === 0) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'OCAP frame_id must be a non-empty string');
  }
  if (!VALID_WIRE_OPERATIONS.has(frame.operation as OcapWireOperation)) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Unsupported OCAP operation "${String(frame.operation)}"`
    );
  }

  const ast = toCanonicalAstStrict(frame, 'OcapWireFrame');
  const bytes = canonicalizeCborV1(ast);
  if (bytes.byteLength > maxFrameBytes) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Encoded OCAP frame (${bytes.byteLength} bytes) exceeds max_frame_bytes (${maxFrameBytes})`
    );
  }
  return bytes;
}

/**
 * Decodes an OC-CANON-CBOR-v1 OCAP wire frame, rejecting ambient headers/cookies
 * and preserving unknown additive fields in `_preservedExtensions` (INV-PROTO-007).
 */
export function decodeOcapFrame(
  bytes: Uint8Array,
  maxFrameBytes = OCAP_DEFAULT_MAX_FRAME_BYTES
): OcapWireRequestFrame | OcapWireResponseFrame {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'OCAP frame bytes must be non-empty Uint8Array');
  }
  if (bytes.byteLength > maxFrameBytes) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Inbound OCAP frame (${bytes.byteLength} bytes) exceeds max_frame_bytes (${maxFrameBytes})`
    );
  }

  let decoded: CanonicalValueAST;
  try {
    decoded = decodeCanonicalCborV1(bytes);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', `Invalid OC-CANON-CBOR-v1 frame: ${msg}`);
  }

  if (!isPlainObject(decoded)) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'Decoded OCAP frame must be a CBOR map');
  }

  assertNoAmbientCredentials(decoded, 'frame');

  if (decoded.protocol_family !== OCAP_PROTOCOL_FAMILY) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Expected protocol_family "OCAP", got "${String(decoded.protocol_family)}"`
    );
  }
  assertValidSemverStruct(decoded.version, 'frame.version');
  if (typeof decoded.frame_id !== 'string' || decoded.frame_id.length === 0) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'OCAP frame_id must be a non-empty string');
  }
  if (!VALID_WIRE_OPERATIONS.has(decoded.operation as OcapWireOperation)) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      `Unsupported OCAP operation "${String(decoded.operation)}"`
    );
  }

  const isResponse = typeof decoded.ok === 'boolean';
  const knownKeys = isResponse ? KNOWN_RESPONSE_KEYS : KNOWN_REQUEST_KEYS;

  const preserved: Record<string, CanonicalValueAST> = {};
  if (isPlainObject(decoded._preservedExtensions)) {
    for (const k of Object.keys(decoded._preservedExtensions).sort(compareUtf16)) {
      preserved[k] = decoded._preservedExtensions[k] as CanonicalValueAST;
    }
  }
  for (const k of Object.keys(decoded).sort(compareUtf16)) {
    if (!knownKeys.has(k)) {
      preserved[k] = decoded[k] as CanonicalValueAST;
    }
  }

  if (isResponse) {
    const resp: OcapWireResponseFrame = {
      protocol_family: OCAP_PROTOCOL_FAMILY,
      version: deepClone(decoded.version),
      frame_id: decoded.frame_id,
      operation: decoded.operation as OcapWireOperation,
      ok: decoded.ok as boolean,
      ...(isPlainObject(decoded.payload)
        ? { payload: deepClone(decoded.payload) }
        : {}),
      ...(isPlainObject(decoded.error)
        ? { error: deepClone(decoded.error) as unknown as OcapWireResponseFrame['error'] }
        : {}),
      ...(Array.isArray(decoded.proof_receipts)
        ? { proof_receipts: deepClone(decoded.proof_receipts) as unknown as OcapWireResponseFrame['proof_receipts'] }
        : {}),
      ...(Object.keys(preserved).length > 0
        ? { _preservedExtensions: preserved as CanonicalMap }
        : {}),
    };
    return resp;
  }

  if (!isPlainObject(decoded.payload)) {
    throwProtoError(
      'E_PROTO_VERSION_INCOMPATIBLE',
      'Inbound OCAP request frame must carry a canonical payload map'
    );
  }
  assertNoAmbientCredentials(decoded.payload, 'frame.payload');

  const req: OcapWireRequestFrame = {
    protocol_family: OCAP_PROTOCOL_FAMILY,
    version: deepClone(decoded.version),
    frame_id: decoded.frame_id,
    operation: decoded.operation as OcapWireOperation,
    payload: deepClone(decoded.payload),
    ...(Array.isArray(decoded.proof_receipts)
      ? { proof_receipts: deepClone(decoded.proof_receipts) as unknown as OcapWireRequestFrame['proof_receipts'] }
      : {}),
    ...(Object.keys(preserved).length > 0
      ? { _preservedExtensions: preserved as CanonicalMap }
      : {}),
  };
  return req;
}

/** Encodes a single OCAP frame with a 4-byte uint32 BE length prefix for binary streaming. */
export function encodeOcapStreamFrame(
  frame: OcapWireRequestFrame | OcapWireResponseFrame | ((OcapWireRequestFrame | OcapWireResponseFrame) & Record<string, unknown>),
  maxFrameBytes = OCAP_DEFAULT_MAX_FRAME_BYTES
): Uint8Array {
  const payload = encodeOcapFrame(frame, maxFrameBytes);
  const out = new Uint8Array(4 + payload.byteLength);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint32(0, payload.byteLength, false);
  out.set(payload, 4);
  return out;
}

/** Decodes one or more length-prefixed OC-CANON-CBOR-v1 frames from a multiplexed OCAP stream. */
export function decodeOcapStreamFrames(
  streamBytes: Uint8Array,
  maxFrameBytes = OCAP_DEFAULT_MAX_FRAME_BYTES
): Array<OcapWireRequestFrame | OcapWireResponseFrame> {
  if (!(streamBytes instanceof Uint8Array) || streamBytes.byteLength === 0) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'Empty OCAP stream');
  }
  const frames: Array<OcapWireRequestFrame | OcapWireResponseFrame> = [];
  const dv = new DataView(streamBytes.buffer, streamBytes.byteOffset, streamBytes.byteLength);
  let offset = 0;

  while (offset < streamBytes.byteLength) {
    if (offset + 4 > streamBytes.byteLength) {
      throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'Truncated OCAP stream frame header');
    }
    const len = dv.getUint32(offset, false);
    offset += 4;
    if (len === 0 || len > maxFrameBytes) {
      throwProtoError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Invalid OCAP stream frame length ${len} (max ${maxFrameBytes})`
      );
    }
    if (offset + len > streamBytes.byteLength) {
      throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'Truncated OCAP stream frame body');
    }
    const slice = streamBytes.subarray(offset, offset + len);
    offset += len;
    frames.push(decodeOcapFrame(slice, maxFrameBytes));
  }
  return frames;
}

/** Helper constructing a signed ProtocolTransportSpec for OCAP (OC-CANON-CBOR-v1). */
export function createOcapTransportSpec(params: {
  transport_id: string;
  semver?: ProtocolSemver;
  supported_cap_vec?: string[];
  max_frame_bytes?: number;
  manifest_digest: ContentDigest;
  author_identity: OcapSigningIdentity;
}): ProtocolTransportSpec {
  const semver = params.semver ?? { major: 1, minor: 0, patch: 0 };
  const supportedCapVec = [
    ...(params.supported_cap_vec ?? OCAP_CAPABILITY_VOCABULARY),
  ].sort(compareUtf16);
  const signature = signOcapDigest(params.manifest_digest, params.author_identity);

  return {
    transport_id: params.transport_id,
    protocol_family: OCAP_PROTOCOL_FAMILY,
    semver: { ...semver },
    supported_cap_vec: supportedCapVec,
    codec_profile: OCAP_CODEC_PROFILE,
    max_frame_bytes: params.max_frame_bytes ?? OCAP_DEFAULT_MAX_FRAME_BYTES,
    extension_point_id: OCAP_EXTENSION_POINT_ID,
    manifest_digest: deepClone(params.manifest_digest),
    author_signature: signature,
  };
}
