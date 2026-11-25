import { createPrivateKey, createPublicKey } from 'node:crypto';
import {
  DiscrepancySeverity_VARIANTS,
  elideOcCtrParity001Defaults,
  type BehavioralParityProof,
  type DiscrepancySeverity,
  type MigrationParityCertificate,
  type ParityDiscrepancy,
  type ParityPlane,
  type ParityThresholdPolicy,
  type ParityWaiver,
  type RoutingParityProof,
  type SemanticParityProof,
} from '@objectcore/decision-contracts';
import {
  ComputeCanonicalDigest,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/tcb-kernel';
import type {
  CanonicalValueAST,
  ContentDigest,
  HashAlg,
  PrincipalId,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import type { ParityProverOptions } from './types.js';

const DEFAULT_PARITY_VERIFIER_SEED_HEX =
  '4f432d5041524954592d50524f5645522d5331332d4b45592d30303030303031';
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function deriveDefaultParityPublicKeyHex(): string {
  const privDer = Buffer.concat([
    ED25519_PKCS8_PREFIX,
    Buffer.from(DEFAULT_PARITY_VERIFIER_SEED_HEX, 'hex'),
  ]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_PARITY_PUBLIC_KEY_HEX = deriveDefaultParityPublicKeyHex();

const DEFAULT_PARITY_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    package: '@objectcore/migration-parity',
    layer: 2,
    subsystem: 'S13',
  },
});

export interface DefaultParityProverIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
}

/** Creates a deterministic SYSTEM_KERNEL identity for S13 migration-parity proving. */
export function createDefaultParityProverIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_PARITY_MEASUREMENT_DIGEST
): DefaultParityProverIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:migration-parity-s13',
      key_id: 'oc-migration-parity-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_PARITY_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_PARITY_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_PARITY_VERIFIER_SEED_HEX,
    publicKeyHex: DEFAULT_PARITY_PUBLIC_KEY_HEX,
  };
}

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Ordered severity rank (`INFO < WARNING < HIGH < CRITICAL`). */
export const SEVERITY_RANK: Record<DiscrepancySeverity, number> = {
  INFO: 0,
  WARNING: 1,
  HIGH: 2,
  CRITICAL: 3,
};

export function isValidDiscrepancySeverity(value: unknown): value is DiscrepancySeverity {
  return (
    typeof value === 'string' &&
    (DiscrepancySeverity_VARIANTS as readonly string[]).includes(value)
  );
}

/** Returns true iff `severity <= maxWaivableSeverity` and respects `forbidCriticalWaivers`. */
export function isSeverityWaivable(
  severity: DiscrepancySeverity,
  policy: ParityThresholdPolicy
): boolean {
  if (severity === 'CRITICAL' && policy.forbid_critical_waivers) {
    return false;
  }
  return SEVERITY_RANK[severity] <= SEVERITY_RANK[policy.max_waivable_severity];
}

/** Converts an arbitrary JSON-compatible value into a canonically sorted CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return value;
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
        out[key] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

/** Deep-clones plain JSON-compatible structures. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (v !== undefined) {
      out[k] = deepClone(v);
    }
  }
  return out as T;
}

/** Deep-freezes plain structures for immutable ledger events. */
export function deepFreeze<T>(value: T): T {
  if (value !== null && typeof value === 'object') {
    if (Array.isArray(value)) {
      for (const item of value) deepFreeze(item);
    } else {
      for (const v of Object.values(value as Record<string, unknown>)) {
        deepFreeze(v);
      }
    }
    Object.freeze(value);
  }
  return value;
}

/** Computes canonical ContentDigest for a ParityDiscrepancy body. */
export function computeDiscrepancyDigest(
  body: {
    plane: ParityPlane;
    severity: DiscrepancySeverity;
    route_or_entity_ref: string;
    expected_summary: string;
    actual_summary: string;
  },
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      plane: body.plane,
      severity: body.severity,
      route_or_entity_ref: body.route_or_entity_ref,
      expected_summary: body.expected_summary,
      actual_summary: body.actual_summary,
    }),
  });
}

/** Builds a content-addressed ParityDiscrepancy record. */
export function buildParityDiscrepancy(
  body: {
    plane: ParityPlane;
    severity: DiscrepancySeverity;
    route_or_entity_ref: string;
    expected_summary: string;
    actual_summary: string;
  },
  alg: HashAlg = 'blake3-256'
): ParityDiscrepancy {
  return {
    discrepancy_digest: computeDiscrepancyDigest(body, alg),
    plane: body.plane,
    severity: body.severity,
    route_or_entity_ref: body.route_or_entity_ref,
    expected_summary: body.expected_summary,
    actual_summary: body.actual_summary,
  };
}

/** Deterministically sorts and deduplicates ParityDiscrepancy[] by digest and reference. */
export function sortDiscrepancies(
  discrepancies: readonly ParityDiscrepancy[]
): ParityDiscrepancy[] {
  const seen = new Set<string>();
  const unique: ParityDiscrepancy[] = [];
  for (const d of discrepancies) {
    const key = `${d.discrepancy_digest.alg}:${d.discrepancy_digest.digest_hex}`;
    if (!seen.has(key)) {
      seen.add(key);
      unique.push(deepClone(d));
    }
  }
  return unique.sort((a, b) => {
    const c1 = compareUtf16(a.plane, b.plane);
    if (c1 !== 0) return c1;
    const c2 = compareUtf16(a.route_or_entity_ref, b.route_or_entity_ref);
    if (c2 !== 0) return c2;
    return compareUtf16(a.discrepancy_digest.digest_hex, b.discrepancy_digest.digest_hex);
  });
}

/** Computes canonical ContentDigest for a ParityWaiver body (excluding signature and quorum_attestation). */
export function computeParityWaiverDigest(
  waiver: Pick<
    ParityWaiver,
    'waiver_id' | 'discrepancy_digest' | 'justification' | 'signer' | 'issued_at_utc_ms' | 'expires_at_utc_ms'
  >,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      waiver_id: waiver.waiver_id,
      discrepancy_digest: waiver.discrepancy_digest,
      justification: waiver.justification,
      signer_id: waiver.signer.id,
      issued_at_utc_ms: waiver.issued_at_utc_ms,
      expires_at_utc_ms: waiver.expires_at_utc_ms,
    }),
  });
}

/** Computes canonical ContentDigest for a ParityThresholdPolicy. */
export function computePolicyDigest(
  policy: ParityThresholdPolicy,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'parity-cert',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(policy),
  });
}

/** Computes canonical proof_digest for RoutingParityProof. */
export function computeRoutingProofDigest(
  proof: Omit<RoutingParityProof, 'proof_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { proof_digest: _ignored, ...rest } = proof as RoutingParityProof;
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      ...rest,
      discrepancies: sortDiscrepancies(rest.discrepancies),
    }),
  });
}

/** Computes canonical proof_digest for SemanticParityProof. */
export function computeSemanticProofDigest(
  proof: Omit<SemanticParityProof, 'proof_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { proof_digest: _ignored, ...rest } = proof as SemanticParityProof;
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      ...rest,
      discrepancies: sortDiscrepancies(rest.discrepancies),
    }),
  });
}

/** Computes canonical proof_digest for BehavioralParityProof. */
export function computeBehavioralProofDigest(
  proof: Omit<BehavioralParityProof, 'proof_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const { proof_digest: _ignored, ...rest } = proof as BehavioralParityProof;
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      ...rest,
      discrepancies: sortDiscrepancies(rest.discrepancies),
    }),
  });
}

/**
 * Computes canonical cert_digest under S01 DomainKind "parity-cert",
 * binding (ir_bundle_hash, baseline_hash, r1_branch_commit_hash), all 3 proofs,
 * policy_digest, signed_waivers, verdict, counterexamples, and validity bounds.
 */
export function computeCertificateBodyDigest(
  cert: Omit<MigrationParityCertificate, 'cert_digest' | 'parity_proof_receipt' | 'signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const raw = {
    cert_id: cert.cert_id,
    ir_bundle_hash: cert.ir_bundle_hash,
    baseline_hash: cert.baseline_hash,
    r1_branch_id: cert.r1_branch_id,
    r1_branch_commit_hash: cert.r1_branch_commit_hash,
    lattice_scope: cert.lattice_scope,
    policy_digest: cert.policy_digest,
    cert_routing: cert.cert_routing,
    cert_semantic: cert.cert_semantic,
    cert_behavior: cert.cert_behavior,
    signed_waivers: [...cert.signed_waivers].sort((a, b) =>
      compareUtf16(a.waiver_id, b.waiver_id)
    ),
    verdict: cert.verdict,
    counterexample_witness_digests: [...cert.counterexample_witness_digests],
    issued_at_tx: cert.issued_at_tx,
    valid_until_tx: cert.valid_until_tx,
    issued_at_utc_ms: cert.issued_at_utc_ms,
    expires_at_utc_ms: cert.expires_at_utc_ms,
    verifier_principal: cert.verifier_principal,
    ...(cert._preservedExtensions !== undefined
      ? { _preservedExtensions: cert._preservedExtensions }
      : {}),
  };
  const elided = elideOcCtrParity001Defaults('MigrationParityCertificate', raw);
  return ComputeCanonicalDigest({
    alg,
    domain: 'parity-cert',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Derives a deterministic certificate identifier from the immutable triple binding and tx. */
export function deriveCertificateId(params: {
  ir_bundle_hash: ContentDigest;
  baseline_hash: { alg: string; domain: string; digest_hex: string };
  r1_branch_id: string;
  r1_branch_commit_hash: ContentDigest;
  issued_at_tx: number;
  issued_at_utc_ms: number;
}): string {
  const seedDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'parity-cert',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(params),
  });
  return `pcert:${seedDigest.digest_hex.slice(0, 24)}`;
}

/** Resolves a signing private key for the given PrincipalId from ParityProverOptions. */
export function resolveParitySigningKey(
  principal: PrincipalId,
  options?: ParityProverOptions
): string | undefined {
  if (options?.verifierPrivateKeysByKeyId?.[principal.key_id]) {
    return options.verifierPrivateKeysByKeyId[principal.key_id];
  }
  if (options?.verifierPrivateKey) {
    return options.verifierPrivateKey;
  }
  const def = createDefaultParityProverIdentity();
  if (
    principal.id === def.principal.id &&
    principal.key_id === def.principal.key_id &&
    principal.public_key_hex === def.publicKeyHex
  ) {
    return def.privateKeyHex;
  }
  return undefined;
}

/** Signs a ContentDigest using the verifier principal's configured private key. */
export function signParityDigest(
  digest: ContentDigest,
  signer: PrincipalId,
  options?: ParityProverOptions
): SignatureEnvelope {
  const privateKey = resolveParitySigningKey(signer, options);
  if (privateKey) {
    if (signer.public_key_alg === 'ed25519') {
      return signDigestEd25519(digest, signer, privateKey);
    }
    return signDigestP256(digest, signer, privateKey, signer.public_key_alg);
  }
  const def = createDefaultParityProverIdentity();
  return signDigestEd25519(digest, signer, def.privateKeyHex);
}
