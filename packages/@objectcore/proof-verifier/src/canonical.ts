import { createPrivateKey, createPublicKey } from 'node:crypto';
import {
  elideOcCtrProof003Defaults,
  type CounterexampleWitness,
  type EdgeAttestationProbe,
  type EdgeRenderEnvelope,
  type ParityWitness,
  type ProofBundle,
  type ProofRuleAst,
  type ProofRuleSeverity,
} from '@objectcore/decision-contracts';
import type { LatticeCoord, TxCommitHash } from '@objectcore/graph-contracts';
import {
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/tcb-kernel';
import type {
  CanonicalValueAST,
  ContentDigest,
  DomainKind,
  HashAlg,
  LatticeScopeDescriptor,
  MerkleStep,
  PrincipalId,
  ProofKind,
  SignatureEnvelope,
  ProofReceipt,
} from '@objectcore/tcb-contracts';
import type { ProofVerifierOptions } from './types.js';

const DEFAULT_VERIFIER_SEED_HEX =
  '4f432d50524f4f462d56455249464945522d5330342d4b45592d303030303031';
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function deriveDefaultVerifierPublicKeyHex(): string {
  const privDer = Buffer.concat([
    ED25519_PKCS8_PREFIX,
    Buffer.from(DEFAULT_VERIFIER_SEED_HEX, 'hex'),
  ]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_VERIFIER_PUBLIC_KEY_HEX = deriveDefaultVerifierPublicKeyHex();

const DEFAULT_VERIFIER_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    package: '@objectcore/proof-verifier',
    layer: 2,
    subsystem: 'S04',
  },
});

export interface DefaultProofVerifierIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
}

/**
 * Creates a deterministic SYSTEM_KERNEL PrincipalId + Ed25519 keypair for S04 proof-verifier signing.
 */
export function createDefaultProofVerifierIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_VERIFIER_MEASUREMENT_DIGEST
): DefaultProofVerifierIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:proof-verifier-s04',
      key_id: 'oc-proof-verifier-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_VERIFIER_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_VERIFIER_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_VERIFIER_SEED_HEX,
    publicKeyHex: DEFAULT_VERIFIER_PUBLIC_KEY_HEX,
  };
}

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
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

/** Computes the canonical ContentDigest of a CounterexampleWitness body (excluding witness_id and witness_digest). */
export function computeCounterexampleWitnessDigest(
  body: Omit<CounterexampleWitness, 'witness_id' | 'witness_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      rule_id: body.rule_id,
      invariant_id: body.invariant_id,
      target_node_id: body.target_node_id,
      property_path: body.property_path,
      observed_value: body.observed_value,
      expected_constraint: body.expected_constraint,
    }),
  });
}

/** Constructs a deterministic, content-addressed CounterexampleWitness. */
export function buildCounterexampleWitness(
  body: Omit<CounterexampleWitness, 'witness_id' | 'witness_digest'>,
  alg: HashAlg = 'blake3-256'
): CounterexampleWitness {
  const witness_digest = computeCounterexampleWitnessDigest(body, alg);
  return {
    witness_id: `wit:${witness_digest.digest_hex.slice(0, 24)}`,
    rule_id: body.rule_id,
    invariant_id: body.invariant_id,
    target_node_id: body.target_node_id,
    property_path: body.property_path,
    observed_value: body.observed_value,
    expected_constraint: body.expected_constraint,
    witness_digest,
  };
}

/** Deterministically sorts CounterexampleWitnesses. */
export function sortCounterexampleWitnesses(
  witnesses: readonly CounterexampleWitness[]
): CounterexampleWitness[] {
  return [...witnesses].sort((a, b) => {
    const c1 = compareUtf16(a.rule_id, b.rule_id);
    if (c1 !== 0) return c1;
    const c2 = compareUtf16(a.target_node_id, b.target_node_id);
    if (c2 !== 0) return c2;
    const c3 = compareUtf16(a.property_path, b.property_path);
    if (c3 !== 0) return c3;
    const c4 = compareUtf16(a.witness_digest.digest_hex, b.witness_digest.digest_hex);
    if (c4 !== 0) return c4;
    return compareUtf16(a.witness_id, b.witness_id);
  });
}

/** Computes canonical digest for a CounterexampleWitnessBundle body. */
export function computeCounterexampleBundleDigest(
  params: {
    artifact_digest: ContentDigest;
    target_coord: LatticeCoord;
    witnesses: readonly CounterexampleWitness[];
  },
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      artifact_digest: params.artifact_digest,
      target_coord: params.target_coord,
      witnesses: sortCounterexampleWitnesses(params.witnesses),
    }),
  });
}

/** Computes canonical digest for a ParityWitness body (excluding witness_digest). */
export function computeParityWitnessDigest(
  body: Omit<ParityWitness, 'witness_digest'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'parity-cert',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      witness_id: body.witness_id,
      surface_a_digest: body.surface_a_digest,
      surface_b_digest: body.surface_b_digest,
      claim_set_digest: body.claim_set_digest,
      policy_invariant_digest: body.policy_invariant_digest,
      semantic_equivalence_passed: body.semantic_equivalence_passed,
      drift_paths: [...body.drift_paths],
    }),
  });
}

/** Computes canonical digest for an EdgeRenderEnvelope body (excluding edge_signature). */
export function computeEdgeRenderEnvelopeDigest(
  envelope: Omit<EdgeRenderEnvelope, 'edge_signature'>,
  alg: HashAlg = 'blake3-256',
  domain: DomainKind = 'proof-leaf'
): ContentDigest {
  const { edge_signature: _ignored, ...rest } = envelope as EdgeRenderEnvelope;
  const elided = elideOcCtrProof003Defaults('EdgeRenderEnvelope', rest as Record<string, unknown>);
  return ComputeCanonicalDigest({
    alg,
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical digest for an EdgeAttestationProbe body (excluding probe_signature). */
export function computeEdgeAttestationProbeDigest(
  probe: Omit<EdgeAttestationProbe, 'probe_signature'>,
  alg: HashAlg = 'blake3-256',
  domain: DomainKind = 'proof-leaf'
): ContentDigest {
  const { probe_signature: _ignored, ...rest } = probe as EdgeAttestationProbe;
  return ComputeCanonicalDigest({
    alg,
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(rest),
  });
}

/** Deterministically sorts ProofReceipts by (proof_kind ASC, receipt_id ASC). */
export function sortProofReceiptsCanonical(receipts: readonly ProofReceipt[]): ProofReceipt[] {
  return [...receipts].sort((a, b) => {
    const kc = compareUtf16(a.proof_kind, b.proof_kind);
    if (kc !== 0) return kc;
    return compareUtf16(a.receipt_id, b.receipt_id);
  });
}

/** Computes canonical digest for a ProofBundle body (excluding bundle_digest and compiler_signature). */
export function computeProofBundleDigest(
  bundle: Omit<ProofBundle, 'bundle_digest' | 'compiler_signature'>,
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  const {
    bundle_digest: _bd,
    compiler_signature: _cs,
    ...rest
  } = bundle as ProofBundle;
  const normalized: Record<string, unknown> = {
    ...rest,
    receipts: sortProofReceiptsCanonical(bundle.receipts),
    parity_witnesses: [...bundle.parity_witnesses].sort((a, b) =>
      compareUtf16(a.witness_id, b.witness_id)
    ),
    counterexamples: sortCounterexampleWitnesses(bundle.counterexamples),
  };
  const elided = elideOcCtrProof003Defaults('ProofBundle', normalized);
  return ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical digest for an OC-REG-PROOF-RULE plugin descriptor. */
export function computeProofRuleDigest(
  params: {
    rule_id: string;
    semver: string;
    rule_domain: string;
    rule_ast: ProofRuleAst;
    max_eval_steps: number;
    severity: ProofRuleSeverity;
    author_principal: PrincipalId;
  },
  alg: HashAlg = 'blake3-256'
): ContentDigest {
  return ComputeCanonicalDigest({
    alg,
    domain: 'axiom-eval',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(params),
  });
}

/** Resolves a signing private key for the given PrincipalId from options, if configured. */
export function resolveSigningKeyForPrincipal(
  principal: PrincipalId,
  options?: ProofVerifierOptions
): string | undefined {
  if (options?.verifierPrivateKeysByKeyId?.[principal.key_id]) {
    return options.verifierPrivateKeysByKeyId[principal.key_id];
  }
  if (options?.verifierPrivateKey) {
    return options.verifierPrivateKey;
  }
  const def = createDefaultProofVerifierIdentity();
  if (
    principal.id === def.principal.id &&
    principal.key_id === def.principal.key_id &&
    principal.public_key_hex === def.publicKeyHex
  ) {
    return def.privateKeyHex;
  }
  return undefined;
}

/** Signs a ContentDigest using a configured private key, or returns fallbackSignature if none is configured. */
export function signProofDigest(
  digest: ContentDigest,
  signer: PrincipalId,
  options?: ProofVerifierOptions,
  fallbackSignature?: SignatureEnvelope
): SignatureEnvelope {
  const privateKey = resolveSigningKeyForPrincipal(signer, options);
  if (privateKey) {
    if (signer.public_key_alg === 'ed25519') {
      return signDigestEd25519(digest, signer, privateKey);
    }
    return signDigestP256(digest, signer, privateKey, signer.public_key_alg);
  }
  if (fallbackSignature) {
    return deepClone(fallbackSignature);
  }
  const def = createDefaultProofVerifierIdentity();
  return signDigestEd25519(digest, signer, def.privateKeyHex);
}

/** Builds and signs a canonical S01::ProofReceipt. */
export function buildSignedProofReceipt(params: {
  proof_kind: ProofKind;
  artifact_digest: ContentDigest;
  predicate_id: string;
  lattice_scope: LatticeScopeDescriptor;
  verifier_principal: PrincipalId;
  proposer_principal_id: string;
  issued_at_tx: number;
  valid_until_tx: number;
  issued_at_utc_ms: number;
  valid_until_utc_ms: number;
  counterexample_digest: ContentDigest | null;
  merkle_root?: ContentDigest;
  merkle_leaf_index?: number;
  merkle_inclusion_path?: MerkleStep[];
  fallbackSignature?: SignatureEnvelope;
  options?: ProofVerifierOptions;
  alg?: HashAlg;
}): ProofReceipt {
  const alg = params.alg ?? 'blake3-256';
  const bodyWithoutId = {
    proof_kind: params.proof_kind,
    artifact_digest: deepClone(params.artifact_digest),
    predicate_id: params.predicate_id,
    lattice_scope: deepClone(params.lattice_scope),
    verifier_principal: deepClone(params.verifier_principal),
    proposer_principal_id: params.proposer_principal_id,
    issued_at_tx: params.issued_at_tx,
    valid_until_tx: params.valid_until_tx,
    issued_at_utc_ms: params.issued_at_utc_ms,
    valid_until_utc_ms: params.valid_until_utc_ms,
    counterexample_digest: params.counterexample_digest
      ? deepClone(params.counterexample_digest)
      : null,
  };

  const preIdDigest = ComputeCanonicalDigest({
    alg,
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(bodyWithoutId),
  });
  const receipt_id = `rcpt:${params.proof_kind.toLowerCase()}:${preIdDigest.digest_hex.slice(0, 24)}`;

  const receiptBody = {
    receipt_id,
    ...bodyWithoutId,
  };
  const receipt_digest = computeProofReceiptDigest(receiptBody, alg, 'OC-CANON-JSON-v1');

  const hasExplicitPath =
    Array.isArray(params.merkle_inclusion_path) && params.merkle_inclusion_path.length > 0;
  const merkle_inclusion_path = hasExplicitPath
    ? deepClone(params.merkle_inclusion_path!)
    : [];
  const merkle_leaf_index = hasExplicitPath ? (params.merkle_leaf_index ?? 0) : 0;
  const merkle_root =
    hasExplicitPath && params.merkle_root
      ? deepClone(params.merkle_root)
      : computeMerkleRoot([receipt_digest], alg);

  const signature = signProofDigest(
    receipt_digest,
    params.verifier_principal,
    params.options,
    params.fallbackSignature
  );

  return {
    ...receiptBody,
    merkle_root,
    merkle_leaf_index,
    merkle_inclusion_path,
    receipt_digest,
    signature,
  };
}

/** Deterministic commit hash helper when no external tx_commit_hash is applicable. */
export function zeroTxCommitHash(alg: HashAlg = 'blake3-256'): TxCommitHash {
  return {
    alg,
    domain: 'branch',
    digest_hex: '0'.repeat(64),
  };
}
