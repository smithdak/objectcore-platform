import type { ExtensionManifest } from '@objectcore/decision-contracts';
import {
  computeExtensionManifestDigest,
  GLOBAL_LATTICE_SCOPE,
} from '@objectcore/extension-registry';
import {
  elideOcCtrSurf002Defaults,
  type AgentSurfaceIR,
  type EdgeDispatchMode,
  type HumanExperienceIR,
} from '@objectcore/protocol-contracts';
import type {
  CanonicalValueAST,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
} from '@objectcore/tcb-contracts';
import {
  assertValidNfcString,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/tcb-kernel';
import {
  isPlainObject,
  throwEdgeError,
  type EdgeCrypto,
  type EdgeCryptoKey,
  type EdgePopAlg,
  type EdgeSubtleCrypto,
} from './types.js';

const TEXT_ENCODER = new TextEncoder();

const ALLOWED_HTTP_METHODS: ReadonlySet<string> = new Set([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
]);

export const VERCEL_EDGE_DEFAULT_CAPABILITIES = [
  'OC-CAP-PLAT-EDGE-DISPATCH',
  'OC-CAP-PLAT-EDGE-STREAM',
] as const;

export const DEFAULT_VERCEL_EDGE_HOST_CONTRACT_ID = 'OC-CTR-PLAT-001' as const;
export const DEFAULT_VERCEL_EDGE_HOST_CONTRACT_SEMVER = '1.0.0' as const;

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Deep-clones plain JSON-compatible structures while stripping undefined keys. */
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

/** Converts a plain object/value into a deterministically sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'boolean') return value;
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throwEdgeError(
        'E_PLAT_EDGE_MALFORMED_REQUEST',
        `Non-finite number ${String(value)} cannot be canonicalized`
      );
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (typeof value === 'string') return value.normalize('NFC');
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const v = record[key];
      if (v !== undefined) {
        out[key.normalize('NFC')] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

/** Validates NFC UTF-8 string and rejects non-NFC or empty strings when required. */
export function assertEdgeNfcString(
  value: unknown,
  fieldName: string,
  allowEmpty = false
): string {
  if (typeof value !== 'string') {
    throwEdgeError(
      'E_PLAT_EDGE_MALFORMED_REQUEST',
      `${fieldName} must be a string, got ${typeof value}`
    );
  }
  try {
    assertValidNfcString(value, fieldName);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwEdgeError('E_PLAT_EDGE_MALFORMED_REQUEST', msg);
  }
  if (!allowEmpty && value.trim().length === 0) {
    throwEdgeError('E_PLAT_EDGE_MALFORMED_REQUEST', `${fieldName} must be non-empty`);
  }
  return value;
}

/** Normalizes and validates HTTP method against standard Web Fetch methods. */
export function normalizeHttpMethod(method: unknown): string {
  const raw = assertEdgeNfcString(method, 'method').trim().toUpperCase();
  if (!ALLOWED_HTTP_METHODS.has(raw)) {
    throwEdgeError(
      'E_PLAT_EDGE_MALFORMED_REQUEST',
      `Unsupported or malformed HTTP method "${String(method)}"`
    );
  }
  return raw;
}

/** Validates and normalizes request headers into lowercase-keyed NFC map. */
export function normalizeHeaders(headers: unknown): Record<string, string> {
  if (!isPlainObject(headers)) {
    throwEdgeError('E_PLAT_EDGE_MALFORMED_REQUEST', 'headers must be a plain key/value map');
  }
  const out: Record<string, string> = {};
  const keys = Object.keys(headers).sort(compareUtf16);
  for (const key of keys) {
    const val = headers[key];
    const cleanKey = assertEdgeNfcString(key, `headers[${key}]`).trim().toLowerCase();
    const cleanVal = assertEdgeNfcString(val, `headers.${cleanKey}`, true);
    out[cleanKey] = cleanVal;
  }
  return out;
}

/** Normalizes URL pathname cleanly without business routing logic. */
export function normalizeEdgePath(rawPath: string): string {
  const nfc = rawPath.normalize('NFC');
  const collapsed = nfc.replace(/\/{2,}/g, '/');
  if (collapsed === '' || collapsed === '/') return '/';
  const withLeading = collapsed.startsWith('/') ? collapsed : `/${collapsed}`;
  return withLeading.length > 1 && withLeading.endsWith('/')
    ? withLeading.slice(0, -1)
    : withLeading;
}

/** Produces a deterministic UTF-16 sorted canonical query string without leading '?'. */
export function canonicalizeQueryParams(searchParams: URLSearchParams): string {
  const entries: Array<[string, string]> = [];
  searchParams.forEach((v, k) => {
    entries.push([k.normalize('NFC'), v.normalize('NFC')]);
  });
  entries.sort((a, b) => {
    const kCmp = compareUtf16(a[0], b[0]);
    return kCmp !== 0 ? kCmp : compareUtf16(a[1], b[1]);
  });
  return entries
    .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`)
    .join('&');
}

/**
 * Purely derives preferred surface mode from standardized transport/accept headers
 * without executing routing, personalization, or hypergraph decisioning (INV-PLAT-002).
 */
export function inferPreferredMode(
  _method: string,
  normalizedHeaders: Record<string, string>
): EdgeDispatchMode {
  const explicitMode =
    normalizedHeaders['x-objectcore-surface-mode'] ??
    normalizedHeaders['x-objectcore-mode'];
  if (explicitMode) {
    const upper = explicitMode.trim().toUpperCase();
    if (
      upper === 'HUMAN_EXPERIENCE' ||
      upper === 'AGENT_SURFACE' ||
      upper === 'STRANGLER_PASS_THROUGH'
    ) {
      return upper;
    }
  }

  const stranglerHeader = normalizedHeaders['x-objectcore-strangler'];
  if (stranglerHeader && stranglerHeader.trim().toLowerCase() === 'pass-through') {
    return 'STRANGLER_PASS_THROUGH';
  }

  if (
    normalizedHeaders['x-objectcore-protocol'] ||
    normalizedHeaders['x-ocap-session'] ||
    normalizedHeaders['mcp-protocol-version'] ||
    normalizedHeaders['mcp-session-id'] ||
    normalizedHeaders['x-a2a-task']
  ) {
    return 'AGENT_SURFACE';
  }

  const accept = (normalizedHeaders['accept'] ?? '').toLowerCase();
  const wantsHtml =
    accept.includes('text/html') || accept.includes('application/xhtml+xml');
  const wantsAgentFormat =
    accept.includes('application/vnd.objectcore.agent+json') ||
    accept.includes('application/cbor') ||
    accept.includes('application/json');

  if (wantsAgentFormat && !wantsHtml) {
    return 'AGENT_SURFACE';
  }
  return 'HUMAN_EXPERIENCE';
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/**
 * Deterministically serializes S06::HumanExperienceIR into semantic HTML5 bytes
 * preserving ARIA attributes, focus indices, and claim disclosures.
 */
export function serializeHumanSurface(surface: HumanExperienceIR): Uint8Array {
  const sortedNodes = [...surface.layout_tree].sort((a, b) =>
    compareUtf16(a.component_id, b.component_id)
  );
  const sortedAffordances = [...surface.interactive_affordances].sort((a, b) =>
    compareUtf16(a.affordance_id, b.affordance_id)
  );
  const sortedClaims = [...surface.claim_disclosures].sort((a, b) =>
    compareUtf16(a.claim_id, b.claim_id)
  );

  const nodeMarkup = sortedNodes
    .map((node) => {
      const propsJson = escapeHtml(JSON.stringify(toCanonicalAst(node.props)));
      return `<section data-oc-component-id="${escapeHtml(node.component_id)}" data-oc-kind="${escapeHtml(node.component_kind)}" data-oc-source-node="${escapeHtml(node.source_node_id)}" data-oc-props="${propsJson}"></section>`;
    })
    .join('');

  const affordanceMarkup = sortedAffordances
    .map(
      (aff) =>
        `<button type="button" data-oc-affordance-id="${escapeHtml(aff.affordance_id)}" data-oc-action-id="${escapeHtml(aff.action_id)}" role="${escapeHtml(aff.aria_role)}" aria-label="${escapeHtml(aff.accessible_label)}" tabindex="${String(aff.focus_tab_index)}">${escapeHtml(aff.accessible_label)}</button>`
    )
    .join('');

  const claimMarkup = sortedClaims
    .map(
      (claim) =>
        `<aside data-oc-claim-id="${escapeHtml(claim.claim_id)}" data-oc-claim-digest="${escapeHtml(claim.claim_digest.digest_hex)}" data-oc-display-component="${escapeHtml(claim.display_component_id)}"></aside>`
    )
    .join('');

  const doc =
    `<!doctype html><html lang="${escapeHtml(surface.target_coord.locale === '*' ? 'en' : surface.target_coord.locale)}">` +
    `<head><meta charset="utf-8"><meta name="oc-experience-id" content="${escapeHtml(surface.experience_id)}">` +
    `<meta name="oc-human-ir-digest" content="${escapeHtml(surface.human_ir_digest.digest_hex)}"></head>` +
    `<body><main data-oc-experience-id="${escapeHtml(surface.experience_id)}" data-oc-tx-commit="${escapeHtml(surface.tx_commit_hash.digest_hex)}">` +
    `${nodeMarkup}${affordanceMarkup}${claimMarkup}</main></body></html>`;

  return TEXT_ENCODER.encode(doc);
}

/**
 * Deterministically serializes S06::AgentSurfaceIR into canonical JSON bytes
 * using default elision and sorted keys.
 */
export function serializeAgentSurface(surface: AgentSurfaceIR): Uint8Array {
  const elided = elideOcCtrSurf002Defaults(
    'AgentSurfaceIR',
    surface as unknown as Record<string, unknown>
  );
  return TEXT_ENCODER.encode(JSON.stringify(toCanonicalAst(elided)));
}

/** Converts Uint8Array into an ArrayBuffer-backed view suitable for Web Crypto BufferSource. */
export function toWebCryptoArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

/** Converts bytes to lowercase hex string. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0');
  }
  return out;
}

/** Converts hex string to Uint8Array; returns null if malformed. */
export function hexToBytes(hex: string): Uint8Array | null {
  if (typeof hex !== 'string' || hex.length === 0 || hex.length % 2 !== 0) {
    return null;
  }
  if (!/^[0-9a-f]+$/i.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/** Verifies Web Crypto availability in the current isolate, failing closed if missing. */
export function requireWebCrypto(webCrypto?: EdgeCrypto | null): EdgeCrypto {
  const candidate =
    webCrypto === undefined
      ? (globalThis.crypto as unknown as EdgeCrypto | undefined)
      : webCrypto;
  if (
    !candidate ||
    typeof candidate.subtle !== 'object' ||
    candidate.subtle === null ||
    typeof candidate.subtle.digest !== 'function' ||
    typeof candidate.subtle.sign !== 'function' ||
    typeof candidate.subtle.verify !== 'function'
  ) {
    throwEdgeError(
      'E_PLAT_EDGE_WEBCRYPTO_UNAVAILABLE',
      'Edge isolate Web Crypto subtle primitive is unavailable.',
      true
    );
  }
  return candidate;
}

/** Computes lowercase SHA-256 hex digest using Web Crypto subtle.digest. */
export async function sha256HexWebCrypto(
  subtle: EdgeSubtleCrypto,
  bytes: Uint8Array
): Promise<string> {
  const digestBuf = await subtle.digest('SHA-256', toWebCryptoArrayBuffer(bytes));
  return bytesToHex(new Uint8Array(digestBuf));
}

/** Builds the canonical PoP attestation message bound to request, mode, epoch, surface, parity, and body digests. */
export function buildPopAttestationMessage(params: {
  request_id: string;
  mode: EdgeDispatchMode;
  epoch_id: number;
  surface_digest_hex: string;
  parity_proof_digest_hex: string;
  body_digest_hex: string;
}): Uint8Array {
  const canonical = [
    'OC-EDGE-POP-v1',
    params.request_id.normalize('NFC'),
    params.mode,
    String(params.epoch_id),
    params.surface_digest_hex.toLowerCase(),
    params.parity_proof_digest_hex.toLowerCase(),
    params.body_digest_hex.toLowerCase(),
  ].join('\n');
  return TEXT_ENCODER.encode(canonical);
}

/** Imports or resolves the Web Crypto PoP signing/verification keys. */
export async function resolveWebCryptoPopKeys(params: {
  subtle: EdgeSubtleCrypto;
  popAlg: EdgePopAlg;
  popHmacSecret?: string | Uint8Array;
  popSigningKey?: EdgeCryptoKey;
  popVerifyKey?: EdgeCryptoKey;
  defaultSecretSeed: string;
}): Promise<{ signingKey: EdgeCryptoKey; verifyKey: EdgeCryptoKey; alg: EdgePopAlg }> {
  if (params.popSigningKey) {
    const verifyKey = params.popVerifyKey ?? params.popSigningKey;
    return { signingKey: params.popSigningKey, verifyKey, alg: params.popAlg };
  }

  const secretBytes =
    params.popHmacSecret instanceof Uint8Array
      ? params.popHmacSecret
      : TEXT_ENCODER.encode(params.popHmacSecret ?? params.defaultSecretSeed);

  const hmacKey = await params.subtle.importKey(
    'raw',
    toWebCryptoArrayBuffer(secretBytes),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );

  return { signingKey: hmacKey, verifyKey: hmacKey, alg: 'HMAC-SHA256' };
}

/** Signs canonical PoP attestation payload via Web Crypto subtle.sign. */
export async function signPopWebCrypto(params: {
  subtle: EdgeSubtleCrypto;
  alg: EdgePopAlg;
  signingKey: EdgeCryptoKey;
  payload: Uint8Array;
}): Promise<string> {
  const algorithm =
    params.alg === 'ECDSA-P256-SHA256'
      ? { name: 'ECDSA', hash: 'SHA-256' }
      : 'HMAC';
  const sigBuf = await params.subtle.sign(
    algorithm,
    params.signingKey,
    toWebCryptoArrayBuffer(params.payload)
  );
  return bytesToHex(new Uint8Array(sigBuf));
}

/** Verifies canonical PoP attestation signature via Web Crypto subtle.verify. */
export async function verifyPopWebCrypto(params: {
  subtle: EdgeSubtleCrypto;
  alg: EdgePopAlg;
  verifyKey: EdgeCryptoKey;
  payload: Uint8Array;
  signatureHex: string;
}): Promise<boolean> {
  const sigBytes = hexToBytes(params.signatureHex);
  if (!sigBytes) return false;
  const algorithm =
    params.alg === 'ECDSA-P256-SHA256'
      ? { name: 'ECDSA', hash: 'SHA-256' }
      : 'HMAC';
  return params.subtle.verify(
    algorithm,
    params.verifyKey,
    toWebCryptoArrayBuffer(sigBytes),
    toWebCryptoArrayBuffer(params.payload)
  );
}

/** Constructs a signed S14 ExtensionManifest for @objectcore/runtime-vercel-edge. */
export function createVercelEdgeExtensionManifest(params: {
  extension_id: string;
  semver: string;
  artifact_digest: ContentDigest;
  author_principal: PrincipalId;
  author_private_key_hex: string;
  lattice_scope?: LatticeScopeDescriptor;
  declared_capabilities?: string[];
}): ExtensionManifest {
  const body: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: params.extension_id,
    family: 'OC-REG-PROTOCOL-TRANSPORT',
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: params.semver,
    host_contract_id: DEFAULT_VERCEL_EDGE_HOST_CONTRACT_ID,
    min_host_contract_semver: DEFAULT_VERCEL_EDGE_HOST_CONTRACT_SEMVER,
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: params.declared_capabilities ?? [
      ...VERCEL_EDGE_DEFAULT_CAPABILITIES,
    ],
    lattice_scope: params.lattice_scope ?? deepClone(GLOBAL_LATTICE_SCOPE),
    artifact_digest: deepClone(params.artifact_digest),
    author_principal: deepClone(params.author_principal),
    _preservedExtensions: {
      adapter_package: '@objectcore/runtime-vercel-edge',
      subsystem: 'S19',
    },
  };

  const manifestDigest = computeExtensionManifestDigest(body);
  const authorSignature =
    params.author_principal.public_key_alg === 'ed25519'
      ? signDigestEd25519(
          manifestDigest,
          params.author_principal,
          params.author_private_key_hex
        )
      : signDigestP256(
          manifestDigest,
          params.author_principal,
          params.author_private_key_hex,
          params.author_principal.public_key_alg
        );

  return {
    ...body,
    manifest_digest: manifestDigest,
    author_signature: authorSignature,
  };
}
