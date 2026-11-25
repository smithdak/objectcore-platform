import { createPrivateKey, createPublicKey } from 'node:crypto';
import type {
  VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import {
  elideOcCtrSurf001Defaults,
  elideOcCtrSurf002Defaults,
  type AgentSurfaceIR,
  type CrossSurfaceParityProof,
  type HumanExperienceIR,
  type RegisterSurfaceCompilerInput,
} from '@objectcore/protocol-contracts';
import type {
  CanonicalProfile,
  CanonicalValueAST,
  ContentDigest,
  HashAlg,
  PrincipalId,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/tcb-kernel';
import { throwSurfaceError, type DualCompilerOptions } from './types.js';

const DEFAULT_COMPILER_SEED_HEX =
  '4f432d4455414c2d434f4d50494c45522d5330362d4b45592d30303030303031';
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function deriveDefaultCompilerPublicKeyHex(): string {
  const privDer = Buffer.concat([
    ED25519_PKCS8_PREFIX,
    Buffer.from(DEFAULT_COMPILER_SEED_HEX, 'hex'),
  ]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_COMPILER_PUBLIC_KEY_HEX = deriveDefaultCompilerPublicKeyHex();

const DEFAULT_COMPILER_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    package: '@objectcore/dual-compiler',
    layer: 3,
    subsystem: 'S06',
  },
});

export interface DefaultDualCompilerIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
}

/** Creates a deterministic SYSTEM_KERNEL identity for S06 Dual-Surface Compiler bundle signing. */
export function createDefaultDualCompilerIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_COMPILER_MEASUREMENT_DIGEST
): DefaultDualCompilerIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:dual-compiler-s06',
      key_id: 'oc-dual-compiler-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_COMPILER_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_COMPILER_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_COMPILER_SEED_HEX,
    publicKeyHex: DEFAULT_COMPILER_PUBLIC_KEY_HEX,
  };
}

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Deep-clones plain JSON-compatible structures. */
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

/**
 * Converts a plain structure into a canonically sorted CanonicalValueAST,
 * failing closed with E_SURF_AGENT_NONDETERMINISTIC on non-finite numbers or unsupported types.
 */
export function toCanonicalAstStrict(value: unknown, path = '$'): CanonicalValueAST {
  if (value === null) return null;
  if (value === undefined) {
    throwSurfaceError(
      'E_SURF_AGENT_NONDETERMINISTIC',
      `Non-deterministic undefined value at ${path}`
    );
  }
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') return value.normalize('NFC');
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        `Non-finite number ${String(value)} at ${path}`
      );
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (Array.isArray(value)) {
    return value.map((item, idx) => toCanonicalAstStrict(item, `${path}[${idx}]`));
  }
  if (typeof value === 'object') {
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        `Non-plain object prototype encountered at ${path}`
      );
    }
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const prop = record[key];
      if (prop !== undefined) {
        out[key.normalize('NFC')] = toCanonicalAstStrict(prop, `${path}.${key}`);
      }
    }
    return out;
  }
  throwSurfaceError(
    'E_SURF_AGENT_NONDETERMINISTIC',
    `Unsupported non-canonical value type "${typeof value}" at ${path}`
  );
}

/** Non-throwing canonical AST conversion for general JSON structures. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'string') return value.normalize('NFC');
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        `Non-finite number ${String(value)} cannot be canonicalized`
      );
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
      if (v !== undefined) {
        out[key.normalize('NFC')] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

/** Canonical sorting comparator and deduplicator for ContentDigests. */
export function digestKey(d: ContentDigest): string {
  return `${d.alg}:${d.domain}:${d.digest_hex}`;
}

export function sortContentDigests(digests: readonly ContentDigest[]): ContentDigest[] {
  const dedup = new Map<string, ContentDigest>();
  for (const d of digests) {
    dedup.set(digestKey(d), deepClone(d));
  }
  return [...dedup.entries()]
    .sort(([ka], [kb]) => compareUtf16(ka, kb))
    .map(([, d]) => d);
}

/** Computes canonical digest of VerifiableArtifactIR (excluding artifact_digest). */
export function computeVerifiableArtifactDigest(
  body: Omit<VerifiableArtifactIR, 'artifact_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body),
  });
}

/** Computes canonical digest of HumanExperienceIR (excluding human_ir_digest). */
export function computeHumanExperienceDigest(
  body: Omit<HumanExperienceIR, 'human_ir_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { human_ir_digest: _ignored, ...rest } = body as HumanExperienceIR;
  const elided = elideOcCtrSurf001Defaults('HumanExperienceIR', rest as Record<string, unknown>);
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical digest of AgentSurfaceIR (excluding agent_ir_digest) under canonical_profile. */
export function computeAgentSurfaceDigest(
  body: Omit<AgentSurfaceIR, 'agent_ir_digest'>,
  profile: CanonicalProfile,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { agent_ir_digest: _ignored, ...rest } = body as AgentSurfaceIR;
  const elided = elideOcCtrSurf002Defaults('AgentSurfaceIR', rest as Record<string, unknown>);
  return ComputeCanonicalDigest({
    alg,
    domain: 'ir-bundle',
    profile,
    value: toCanonicalAstStrict(elided),
  });
}

/** Computes canonical digest of CrossSurfaceParityProof (excluding proof_digest). */
export function computeCrossSurfaceParityProofDigest(
  body: Omit<CrossSurfaceParityProof, 'proof_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { proof_digest: _ignored, ...rest } = body as CrossSurfaceParityProof;
  return ComputeCanonicalDigest({
    alg,
    domain: 'parity-cert',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(rest),
  });
}

/** Computes canonical digest of an OC-REG-SURFACE-COMPILER plugin registration. */
export function computePluginDigest(
  input: Pick<
    RegisterSurfaceCompilerInput,
    'plugin_id' | 'target_kind' | 'semver' | 'pure_emitter_digest' | 'author_principal'
  >,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(input),
  });
}

/** Signs a ContentDigest with compiler or verifier private key if available. */
export function signCompilerDigest(
  digest: ContentDigest,
  signer: PrincipalId,
  options?: DualCompilerOptions,
  fallbackSignature?: SignatureEnvelope
): SignatureEnvelope {
  const key =
    options?.compilerPrivateKey ??
    options?.verifierPrivateKeysByKeyId?.[signer.key_id] ??
    options?.verifierPrivateKey;
  if (key) {
    if (signer.public_key_alg === 'ed25519') {
      return signDigestEd25519(digest, signer, key);
    }
    return signDigestP256(digest, signer, key, signer.public_key_alg);
  }
  if (fallbackSignature) {
    return deepClone(fallbackSignature);
  }
  const def = createDefaultDualCompilerIdentity();
  return signDigestEd25519(digest, signer, def.privateKeyHex);
}
