import { computeCapabilityTokenDigest } from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  contentDigestEquals,
  hexToBytesStrict,
  signDigestEd25519,
  VerifySignature
} from '@objectcore/crypto-proofs';
import type { CanonicalMap, LatticeCoord, TxCommitHash } from '@objectcore/graph-contracts';
import {
  elideOcCtrProto002Defaults,
  type DelegateSessionCapabilityRequest,
  type DeterministicResponseEnvelope,
  type SessionHandshakeRequest,
  type SessionHandshakeResponse,
  type SessionId
} from '@objectcore/protocol-contracts';
import type {
  CanonicalValueAST,
  CapabilityToken,
  ContentDigest,
  HashAlg,
  PrincipalId,
  SignatureEnvelope
} from '@objectcore/tcb-contracts';
import { createDefaultKernelIdentity } from '@objectcore/tcb-kernel';
import type {
  A2aAgentCard,
  A2aAgentCardVerificationResult,
  A2aTaskReceipt,
  EnvelopeVerificationResult,
  VerifyEnvelopeOptions
} from './types.js';

/** UTF-16 code unit lexicographical comparator (RFC 8785 §3.2.3). */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i++) {
    const ca = a.charCodeAt(i);
    const cb = b.charCodeAt(i);
    if (ca !== cb) return ca < cb ? -1 : 1;
  }
  return a.length < b.length ? -1 : 1;
}

/** Recursively converts an arbitrary plain structure into a sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'string') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`Non-finite number encountered during canonicalization: ${String(value)}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const v = record[key];
      if (v === undefined) continue;
      out[key] = toCanonicalAst(v);
    }
    return out;
  }
  throw new Error(`Unsupported value type during canonicalization: ${typeof value}`);
}

/** Canonicalizes a plain map recursively by UTF-16 key order. */
export function canonicalizePlainMap(value: CanonicalMap): CanonicalMap {
  return toCanonicalAst(value) as CanonicalMap;
}

/** Deterministic zero TxCommitHash sentinel for unseeded genesis stores. */
export const GENESIS_TX_SNAPSHOT_HASH: TxCommitHash = {
  alg: 'blake3-256',
  domain: 'node',
  digest_hex: '0'.repeat(64)
};

/** Default responder identity factory using S01 SYSTEM_KERNEL identity helpers. */
export function createDefaultA2aResponderIdentity(trustAnchorDigest?: ContentDigest): {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
} {
  const identity = createDefaultKernelIdentity(trustAnchorDigest);
  return {
    principal: {
      ...identity.principal,
      id: 'oc-agent-a2a-responder'
    },
    privateKeyHex: identity.privateKeyHex,
    publicKeyHex: identity.publicKeyHex
  };
}

/** Signs a ContentDigest with Ed25519 using the responder identity. */
export function signA2aDigest(
  digest: ContentDigest,
  signer: PrincipalId,
  privateKey: string
): SignatureEnvelope {
  return signDigestEd25519(
    digest,
    {
      id: signer.id,
      key_id: signer.key_id,
      key_epoch: signer.key_epoch
    },
    privateKey
  );
}

/**
 * Deterministic nanosecond-to-millisecond floor conversion per Spec 07 §2.2:
 * utc_ms = floor(ns / 1_000_000).
 */
export function nsToUtcMsFloor(ns: number): number {
  return Math.floor(ns / 1_000_000);
}

/**
 * Computes the canonical digest for SessionHandshakeRequest (excluding client_signature)
 * so clients and the A2A adapter agree bit-for-bit on handshake signature verification.
 */
export function computeHandshakeRequestDigest(
  request: Omit<SessionHandshakeRequest, 'client_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(request)
  });
}

/**
 * Computes the canonical pre-signed child CapabilityToken digest for DelegateSessionCapability
 * per Spec 07 §2.2 with deterministic floor(ns / 1_000_000) timestamp conversion.
 */
export function computeDelegatedCapabilityDigest(
  input: Pick<
    DelegateSessionCapabilityRequest,
    | 'token_id'
    | 'parent_chain'
    | 'delegate_principal'
    | 'attenuated_actions'
    | 'attenuated_lattice_scope'
    | 'attenuated_resource_scope'
    | 'child_not_before_tx'
    | 'child_not_after_tx'
    | 'child_not_before_ns'
    | 'child_not_after_ns'
    | 'child_max_delegation_depth'
    | 'revocation_epoch'
    | 'nonce'
  >,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const parent: CapabilityToken | undefined = input.parent_chain[input.parent_chain.length - 1];
  if (!parent) {
    throw new Error('parent_chain must be non-empty when computing delegated capability digest');
  }
  return computeCapabilityTokenDigest(
    {
      token_id: input.token_id,
      issuer: parent.subject,
      subject: input.delegate_principal,
      actions: input.attenuated_actions,
      lattice_scope: input.attenuated_lattice_scope,
      resource_scope: input.attenuated_resource_scope,
      not_before_tx: input.child_not_before_tx,
      not_after_tx: input.child_not_after_tx,
      not_before_utc_ms: nsToUtcMsFloor(input.child_not_before_ns),
      not_after_utc_ms: nsToUtcMsFloor(input.child_not_after_ns),
      max_delegation_depth: input.child_max_delegation_depth,
      parent_token_hash: parent.token_digest,
      root_quorum_hash: parent.root_quorum_hash,
      revocation_epoch: input.revocation_epoch,
      nonce: input.nonce
    },
    alg,
    'OC-CANON-JSON-v1'
  );
}

/** Computes canonical digest for a SessionHandshakeResponse body (excluding server_proof_digest & server_signature). */
export function computeHandshakeResponseDigest(
  body: Omit<SessionHandshakeResponse, 'server_proof_digest' | 'server_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body)
  });
}

/** Computes canonical payload_digest over DeterministicResponseEnvelope.payload. */
export function computeEnvelopePayloadDigest(
  payload: CanonicalMap,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(payload)
  });
}

/**
 * Computes canonical response_digest over DeterministicResponseEnvelope
 * (excluding response_digest and responder_signature) with Spec 12 Rule E2 default elision.
 */
export function computeResponseEnvelopeDigest(
  envelopeBody: Omit<DeterministicResponseEnvelope, 'response_digest' | 'responder_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const elided = elideOcCtrProto002Defaults(
    'DeterministicResponseEnvelope',
    envelopeBody as unknown as Record<string, unknown>
  );
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided)
  });
}

/** Computes canonical digest for an A2A Agent Card (excluding card_digest & card_signature). */
export function computeAgentCardDigest(
  cardBody: Omit<A2aAgentCard, 'card_digest' | 'card_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const raw = { ...cardBody } as Record<string, unknown>;
  if (
    raw._preservedExtensions !== undefined &&
    typeof raw._preservedExtensions === 'object' &&
    raw._preservedExtensions !== null &&
    Object.keys(raw._preservedExtensions).length === 0
  ) {
    delete raw._preservedExtensions;
  }
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(raw)
  });
}

/** Computes canonical digest for an A2A Task Receipt (excluding task_receipt_digest & responder_signature). */
export function computeTaskReceiptDigest(
  receiptBody: Omit<A2aTaskReceipt, 'task_receipt_digest' | 'responder_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(receiptBody)
  });
}

/** Derives a deterministic UUIDv7-formatted SessionId from handshake inputs. */
export function deriveDeterministicSessionId(params: {
  transport_id: string;
  client_principal_id: string;
  nonce: string;
  eval_time_tx: number;
  eval_time_ns: number;
}): SessionId {
  const digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(params)
  });
  const bytes = hexToBytesStrict(digest.digest_hex, 32);
  // Stamp UUID version 7 (0111) and RFC 4122 variant (10xx) deterministically
  bytes[6] = (bytes[6] & 0x0f) | 0x70;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes.slice(0, 16), (b) => b.toString(16).padStart(2, '0')).join('');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/** Builds and signs a DeterministicResponseEnvelope pinning snapshot hash, valid window, coord, and proofs. */
export function buildSignedResponseEnvelope(params: {
  session_id: SessionId;
  verb: DeterministicResponseEnvelope['verb'];
  tx_snapshot_hash: TxCommitHash;
  valid_time_window: DeterministicResponseEnvelope['valid_time_window'];
  lattice_coord: LatticeCoord;
  payload: CanonicalMap;
  proof_receipts: DeterministicResponseEnvelope['proof_receipts'];
  parity_proof_digest: ContentDigest | null;
  responder_principal: PrincipalId;
  responder_private_key: string;
  _preservedExtensions?: CanonicalMap;
}): DeterministicResponseEnvelope {
  const canonicalPayload = canonicalizePlainMap(params.payload);
  const payload_digest = computeEnvelopePayloadDigest(canonicalPayload);
  const idSeed = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      session_id: params.session_id,
      verb: params.verb,
      tx_snapshot_hash: params.tx_snapshot_hash,
      valid_time_window: params.valid_time_window,
      lattice_coord: params.lattice_coord,
      payload_digest,
      parity_proof_digest: params.parity_proof_digest
    })
  });
  const envelope_id = `env-${idSeed.digest_hex.slice(0, 24)}`;

  const body: Omit<DeterministicResponseEnvelope, 'response_digest' | 'responder_signature'> = {
    envelope_id,
    session_id: params.session_id,
    verb: params.verb,
    tx_snapshot_hash: params.tx_snapshot_hash,
    valid_time_window: params.valid_time_window,
    lattice_coord: params.lattice_coord,
    payload_digest,
    payload: canonicalPayload,
    proof_receipts: params.proof_receipts,
    parity_proof_digest: params.parity_proof_digest,
    ...(params._preservedExtensions !== undefined
      ? { _preservedExtensions: canonicalizePlainMap(params._preservedExtensions) }
      : {})
  };

  const response_digest = computeResponseEnvelopeDigest(body);
  const responder_signature = signA2aDigest(
    response_digest,
    params.responder_principal,
    params.responder_private_key
  );

  return {
    ...body,
    response_digest,
    responder_signature
  };
}

/**
 * Verifies a DeterministicResponseEnvelope's payload_digest, canonical response_digest
 * (with Rule E2 default elision), and optional S01 VerifySignature against RootKeySet & RevocationFrontier.
 */
export function verifyDeterministicResponseEnvelope(
  envelope: DeterministicResponseEnvelope,
  options: VerifyEnvelopeOptions = {}
): EnvelopeVerificationResult {
  if (options.expectedSessionId && envelope.session_id !== options.expectedSessionId) {
    return {
      valid: false,
      payload_digest_valid: false,
      response_digest_valid: false,
      signature_valid: false,
      envelope_id: envelope.envelope_id,
      response_digest: envelope.response_digest,
      reason: `Session mismatch: expected ${options.expectedSessionId}, got ${envelope.session_id}`
    };
  }
  if (options.expectedVerb && envelope.verb !== options.expectedVerb) {
    return {
      valid: false,
      payload_digest_valid: false,
      response_digest_valid: false,
      signature_valid: false,
      envelope_id: envelope.envelope_id,
      response_digest: envelope.response_digest,
      reason: `Verb mismatch: expected ${options.expectedVerb}, got ${envelope.verb}`
    };
  }

  let payload_digest_valid = false;
  let response_digest_valid = false;
  let signature_valid = false;
  let reason: string | undefined;

  try {
    const recomputedPayloadDigest = computeEnvelopePayloadDigest(
      envelope.payload,
      envelope.payload_digest.alg
    );
    payload_digest_valid = contentDigestEquals(recomputedPayloadDigest, envelope.payload_digest);
    if (!payload_digest_valid) {
      reason = 'payload_digest mismatch';
    }

    const { response_digest: _rd, responder_signature: _sig, ...body } = envelope;
    const recomputedResponseDigest = computeResponseEnvelopeDigest(
      body,
      envelope.response_digest.alg
    );
    response_digest_valid = contentDigestEquals(recomputedResponseDigest, envelope.response_digest);
    if (!response_digest_valid && !reason) {
      reason = 'response_digest mismatch';
    }

    if (options.responderPrincipal && options.rootKeySet && options.revocationFrontier) {
      const nowUtcMs =
        options.nowUtcMs ?? options.revocationFrontier.issued_at_utc_ms;
      const sigRes = VerifySignature({
        digest: envelope.response_digest,
        signature: envelope.responder_signature,
        signer: options.responderPrincipal,
        root_key_set: options.rootKeySet,
        revocation_frontier: options.revocationFrontier,
        now_utc_ms: nowUtcMs
      });
      signature_valid = sigRes.valid;
      if (!signature_valid && !reason) {
        reason = 'responder_signature verification returned invalid';
      }
    } else if (options.responderPrincipal) {
      signature_valid =
        envelope.responder_signature.key_id === options.responderPrincipal.key_id &&
        envelope.responder_signature.key_epoch === options.responderPrincipal.key_epoch &&
        envelope.responder_signature.sig_alg === options.responderPrincipal.public_key_alg &&
        /^[0-9a-f]{128,}$/.test(envelope.responder_signature.signature_hex);
      if (!signature_valid && !reason) {
        reason = 'responder_signature metadata mismatch';
      }
    } else {
      signature_valid = /^[0-9a-f]{128,}$/.test(envelope.responder_signature.signature_hex);
      if (!signature_valid && !reason) {
        reason = 'responder_signature malformed';
      }
    }
  } catch (err) {
    reason = err instanceof Error ? err.message : String(err);
  }

  return {
    valid: payload_digest_valid && response_digest_valid && signature_valid,
    payload_digest_valid,
    response_digest_valid,
    signature_valid,
    envelope_id: envelope.envelope_id,
    response_digest: envelope.response_digest,
    ...(reason ? { reason } : {})
  };
}

/** Verifies an A2A Agent Card's canonical digest and responder signature. */
export function verifyAgentCard(
  card: A2aAgentCard,
  options?: {
    rootKeySet?: VerifyEnvelopeOptions['rootKeySet'];
    revocationFrontier?: VerifyEnvelopeOptions['revocationFrontier'];
    nowUtcMs?: number;
  }
): A2aAgentCardVerificationResult {
  let card_digest_valid = false;
  let signature_valid = false;
  let reason: string | undefined;

  try {
    const { card_digest: _cd, card_signature: _cs, ...body } = card;
    const recomputed = computeAgentCardDigest(body, card.card_digest.alg);
    card_digest_valid = contentDigestEquals(recomputed, card.card_digest);
    if (!card_digest_valid) {
      reason = 'card_digest mismatch';
    }

    if (options?.rootKeySet && options?.revocationFrontier) {
      const nowUtcMs = options.nowUtcMs ?? options.revocationFrontier.issued_at_utc_ms;
      const sigRes = VerifySignature({
        digest: card.card_digest,
        signature: card.card_signature,
        signer: card.responder_principal,
        root_key_set: options.rootKeySet,
        revocation_frontier: options.revocationFrontier,
        now_utc_ms: nowUtcMs
      });
      signature_valid = sigRes.valid;
      if (!signature_valid && !reason) {
        reason = 'card_signature invalid';
      }
    } else {
      signature_valid =
        card.card_signature.key_id === card.responder_principal.key_id &&
        card.card_signature.key_epoch === card.responder_principal.key_epoch &&
        card.card_signature.sig_alg === card.responder_principal.public_key_alg &&
        /^[0-9a-f]{128,}$/.test(card.card_signature.signature_hex);
      if (!signature_valid && !reason) {
        reason = 'card_signature metadata mismatch';
      }
    }
  } catch (err) {
    reason = err instanceof Error ? err.message : String(err);
  }

  return {
    valid: card_digest_valid && signature_valid,
    card_digest_valid,
    signature_valid,
    card_digest: card.card_digest,
    signer_id: card.responder_principal.id,
    ...(reason ? { reason } : {})
  };
}
