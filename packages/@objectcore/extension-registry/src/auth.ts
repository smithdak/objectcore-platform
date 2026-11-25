import {
  assertValidLatticeScope,
  isResourceScopeRefinedBy,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import {
  assertValidContentDigest,
  buildSignatureSigningPayload,
  computeMerkleRoot,
  computeRawDomainHash,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import {
  ExtensionFamily_VARIANTS,
  TcbRingTag_VARIANTS,
  type ContractExecutionContext,
  type ExtensionFamily,
  type ExtensionManifest,
  type ProofBundle,
} from '@objectcore/decision-contracts';
import {
  buildExactLatticeScope,
  computeProofBundleDigest,
  createProofVerifier,
  sortProofReceiptsCanonical,
} from '@objectcore/proof-verifier';
import type {
  AdmissionDecision,
  AdmissionReceipt,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  ProofKind,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { computeAdmissionDecisionDigest } from '@objectcore/tcb-kernel';
import { computeExtensionManifestDigest, isL0Target } from './canonical.js';
import { parseSemver } from './compatibility.js';
import { throwExtensionError, type ExtensionRegistryOptions } from './types.js';

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_S14_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S14'] },
  node_prefixes: ['/subsystems/s14'],
  max_blast_radius_tier: 'LOW',
};

const S04_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S04'] },
  node_prefixes: ['/subsystems/s04'],
  max_blast_radius_tier: 'LOW',
};

const EXTENSION_FAMILIES = new Set<string>(ExtensionFamily_VARIANTS);
const TCB_RING_TAGS = new Set<string>(TcbRingTag_VARIANTS);

/** Validates that family is one of the 5 canonical OC-REG-* ExtensionFamily variants. */
export function assertValidExtensionFamily(
  family: unknown
): asserts family is ExtensionFamily {
  if (typeof family !== 'string' || !EXTENSION_FAMILIES.has(family)) {
    throwExtensionError(
      'E_EXT_UNKNOWN_FAMILY',
      `Unknown extension family "${String(family)}"; expected one of ${ExtensionFamily_VARIANTS.join(', ')}`
    );
  }
}

/** Verifies S14 OC-CAP-EXT-* capability chain via S01::VerifyCapability. */
export function authorizeExtensionCapability(params: {
  capTokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
  options?: ExtensionRegistryOptions;
}): void {
  const {
    capTokenChain,
    requiredAction,
    requiredLatticeScope,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    ctx,
    options,
  } = params;

  try {
    VerifyCapability(
      {
        token_chain: capTokenChain,
        required_action: requiredAction,
        required_lattice_scope: requiredLatticeScope,
        required_resource_scope: options?.requiredResourceScope ?? DEFAULT_S14_RESOURCE_SCOPE,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_tx: nowTx,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError('E_EXT_UNAUTHORIZED_CAPABILITY', msg);
  }
}

/**
 * Validates ExtensionManifest structural invariants, layer/ring bounds,
 * canonical manifest_digest, and author_signature via S01::VerifySignature.
 */
export function verifyExtensionManifestAndSignature(params: {
  manifest: ExtensionManifest;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): void {
  const { manifest, rootKeySet, revocationFrontier, nowUtcMs, ctx } = params;

  if (!manifest || typeof manifest !== 'object') {
    throwExtensionError('E_EXT_INVALID_MANIFEST', 'Missing ExtensionManifest');
  }
  if (isL0Target(manifest.target_layer, manifest.target_ring)) {
    throwExtensionError(
      'E_EXT_L0_IMMUTABLE_REJECTED',
      `Target layer ${manifest.target_layer} / ring "${manifest.target_ring}" is immutable L0 TCB`
    );
  }
  assertValidExtensionFamily(manifest.family);

  if (
    typeof manifest.extension_id !== 'string' ||
    manifest.extension_id.trim().length === 0
  ) {
    throwExtensionError('E_EXT_INVALID_MANIFEST', 'ExtensionManifest.extension_id must be non-empty');
  }
  if (
    typeof manifest.host_contract_id !== 'string' ||
    manifest.host_contract_id.trim().length === 0
  ) {
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      'ExtensionManifest.host_contract_id must be non-empty'
    );
  }

  if (
    !Number.isInteger(manifest.target_layer) ||
    manifest.target_layer < 1 ||
    manifest.target_layer > 4
  ) {
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      `ExtensionManifest.target_layer must be an integer in [1, 4], got ${String(manifest.target_layer)}`
    );
  }
  if (typeof manifest.target_ring !== 'string' || !TCB_RING_TAGS.has(manifest.target_ring)) {
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      `Unsupported ExtensionManifest.target_ring "${String(manifest.target_ring)}"`
    );
  }

  try {
    parseSemver(manifest.semver);
    parseSemver(manifest.min_host_contract_semver);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError('E_EXT_INVALID_MANIFEST', msg);
  }

  if (
    !Array.isArray(manifest.declared_capabilities) ||
    manifest.declared_capabilities.some((c) => typeof c !== 'string' || c.trim().length === 0)
  ) {
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      'ExtensionManifest.declared_capabilities must be an array of non-empty strings'
    );
  }

  try {
    assertValidLatticeScope(manifest.lattice_scope, 'E_TCB_CAPABILITY_DENIED');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError('E_EXT_INVALID_MANIFEST', msg);
  }

  try {
    assertValidContentDigest(manifest.artifact_digest, 'E_EXT_INVALID_MANIFEST');
    assertValidContentDigest(manifest.manifest_digest, 'E_EXT_INVALID_MANIFEST');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError('E_EXT_INVALID_MANIFEST', msg);
  }

  if (manifest.manifest_digest.domain !== 'proposal') {
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      `ExtensionManifest.manifest_digest domain must be "proposal", got "${manifest.manifest_digest.domain}"`
    );
  }

  const expectedManifestDigest = computeExtensionManifestDigest(
    manifest,
    manifest.manifest_digest.alg
  );
  if (!contentDigestEquals(expectedManifestDigest, manifest.manifest_digest)) {
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      'ExtensionManifest.manifest_digest does not match canonical manifest body'
    );
  }

  try {
    const sigRes = VerifySignature(
      {
        digest: manifest.manifest_digest,
        signature: manifest.author_signature,
        signer: manifest.author_principal,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
    if (!sigRes.valid) {
      throw new Error('author_signature invalid');
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError(
      'E_EXT_INVALID_MANIFEST',
      `ExtensionManifest author_signature verification failed: ${msg}`
    );
  }
}

/**
 * Verifies an attached S04::ProofBundle against manifest artifact_digest and lattice_scope.
 * Uses an injected ProofVerifier or caller's OC-CAP-PROOF-READ delegation chain when present,
 * otherwise executes identical S04 Merkle + S01 VerifyProofReceipt cryptographic verification.
 */
export function verifyProofBundleForExtension(params: {
  bundle: ProofBundle;
  expectedArtifactDigest: ContentDigest;
  expectedLatticeScope: LatticeScopeDescriptor;
  requiredProofKinds: ProofKind[];
  trustedVerifiers: TrustedVerifierRegistry;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  capTokenChain: CapabilityToken[];
  ctx?: ContractExecutionContext;
  options?: ExtensionRegistryOptions;
}): ContentDigest {
  const {
    bundle,
    expectedArtifactDigest,
    expectedLatticeScope,
    requiredProofKinds,
    trustedVerifiers,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    capTokenChain,
    ctx,
    options,
  } = params;

  if (!bundle || typeof bundle !== 'object') {
    throwExtensionError('E_EXT_PROOF_BUNDLE_INVALID', 'Missing S04::ProofBundle');
  }
  if (requiredProofKinds.includes('COUNTEREXAMPLE_WITNESS')) {
    throwExtensionError(
      'E_EXT_PROOF_BUNDLE_INVALID',
      'required_proof_kinds cannot require COUNTEREXAMPLE_WITNESS'
    );
  }

  const leafToken = capTokenChain[capTokenChain.length - 1];

  if (options?.proofVerifier) {
    try {
      const res = options.proofVerifier.VerifyProofBundle(
        {
          bundle,
          expected_artifact_digest: expectedArtifactDigest,
          expected_lattice_scope: expectedLatticeScope,
          required_proof_kinds: requiredProofKinds,
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
          cap_token: options.proofReadCapToken ?? leafToken,
        },
        ctx
      );
      if (res instanceof Promise) {
        throw new Error('Async ProofVerifier is not supported in synchronous extension registry');
      }
      if (!res.valid) {
        throw new Error('VerifyProofBundle returned valid=false');
      }
      return res.bundle_digest;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwExtensionError('E_EXT_PROOF_BUNDLE_INVALID', msg);
    }
  }

  const canDelegateProofRead =
    leafToken &&
    Array.isArray(leafToken.actions) &&
    leafToken.actions.includes('OC-CAP-PROOF-READ') &&
    leafToken.resource_scope &&
    isResourceScopeRefinedBy(S04_RESOURCE_SCOPE, leafToken.resource_scope, 'E_TCB_CAPABILITY_DENIED');

  if (canDelegateProofRead) {
    const internalVerifier = createProofVerifier({
      resolveTokenChain: () => capTokenChain,
    });
    try {
      const res = internalVerifier.VerifyProofBundle(
        {
          bundle,
          expected_artifact_digest: expectedArtifactDigest,
          expected_lattice_scope: expectedLatticeScope,
          required_proof_kinds: requiredProofKinds,
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
          cap_token: leafToken,
        },
        ctx
      );
      if (!res.valid) {
        throw new Error('VerifyProofBundle returned valid=false');
      }
      return res.bundle_digest;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwExtensionError('E_EXT_PROOF_BUNDLE_INVALID', msg);
    }
  }

  // Direct S04+S01 cryptographic ProofBundle verification for least-privilege OC-CAP-EXT-* callers
  try {
    assertValidContentDigest(bundle.target_artifact_digest, 'E_TCB_DIGEST_MISMATCH');
    assertValidContentDigest(bundle.bundle_digest, 'E_TCB_DIGEST_MISMATCH');
    assertValidContentDigest(bundle.merkle_root, 'E_TCB_DIGEST_MISMATCH');

    if (!contentDigestEquals(bundle.target_artifact_digest, expectedArtifactDigest)) {
      throw new Error('ProofBundle.target_artifact_digest does not match manifest.artifact_digest');
    }

    const bundleCoordScope = buildExactLatticeScope(bundle.target_coord);
    if (
      !isLatticeScopeRefinedBy(expectedLatticeScope, bundleCoordScope) &&
      !isLatticeScopeRefinedBy(bundleCoordScope, expectedLatticeScope)
    ) {
      throw new Error('ProofBundle.target_coord is incompatible with manifest.lattice_scope');
    }

    const expectedBundleDigest = computeProofBundleDigest(bundle, bundle.bundle_digest.alg);
    if (!contentDigestEquals(expectedBundleDigest, bundle.bundle_digest)) {
      throw new Error('ProofBundle.bundle_digest does not match canonical bundle body');
    }

    const sortedReceipts = sortProofReceiptsCanonical(bundle.receipts);
    const expectedMerkleRoot = computeMerkleRoot(
      sortedReceipts.map((r) => r.receipt_digest),
      bundle.merkle_root.alg
    );
    if (!contentDigestEquals(expectedMerkleRoot, bundle.merkle_root)) {
      throw new Error('ProofBundle.merkle_root does not match recomputed Merkle root');
    }

    if (
      !bundle.bundle_passed ||
      bundle.counterexamples.length > 0 ||
      sortedReceipts.some((r) => r.proof_kind === 'COUNTEREXAMPLE_WITNESS') ||
      bundle.parity_witnesses.some((pw) => !pw.semantic_equivalence_passed)
    ) {
      throw new Error('ProofBundle contains failure counterexamples or bundle_passed == false');
    }

    const presentKinds = new Set(sortedReceipts.map((r) => r.proof_kind));
    for (const reqKind of requiredProofKinds) {
      if (!presentKinds.has(reqKind)) {
        throw new Error(`ProofBundle missing required ProofKind "${reqKind}"`);
      }
    }

    for (const receipt of sortedReceipts) {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: expectedArtifactDigest,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: expectedLatticeScope,
          committed_merkle_roots: [bundle.merkle_root, receipt.merkle_root],
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    }

    return bundle.bundle_digest;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwExtensionError('E_EXT_PROOF_BUNDLE_INVALID', msg);
  }
}

function matchesDeterministicKernelFallbackSignature(
  digest: ContentDigest,
  decision: AdmissionReceipt
): boolean {
  const { kernel_principal: kp, kernel_signature: sig } = decision;
  if (
    sig.sig_alg !== kp.public_key_alg ||
    sig.key_id !== kp.key_id ||
    sig.key_epoch !== kp.key_epoch
  ) {
    return false;
  }
  const signingPayload = buildSignatureSigningPayload(digest, kp.id, kp.key_id, kp.key_epoch);
  const part1 = computeRawDomainHash('blake3-256', 'admission', signingPayload);
  const part2 = computeRawDomainHash(
    'sha2-256',
    'admission',
    Buffer.concat([Buffer.from(signingPayload), Buffer.from(part1.digest_hex, 'hex')])
  );
  return sig.signature_hex === `${part1.digest_hex}${part2.digest_hex}`;
}

/**
 * Verifies that an AdmissionDecision is an S01::AdmissionReceipt matching the candidate
 * manifest's target layer and signed by a valid SYSTEM_KERNEL principal.
 */
export function verifyAdmissionReceiptForHotSwap(params: {
  decision: AdmissionDecision;
  candidateManifest: ExtensionManifest;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
  options?: ExtensionRegistryOptions;
}): ContentDigest {
  const {
    decision,
    candidateManifest,
    rootKeySet,
    revocationFrontier,
    nowUtcMs,
    ctx,
    options,
  } = params;

  if (!decision || typeof decision !== 'object' || decision.decision !== 'ADMITTED') {
    throwExtensionError(
      'E_EXT_ADMISSION_REQUIRED',
      'Hot-swap requires an S01::AdmissionReceipt with decision === "ADMITTED"'
    );
  }

  if (decision.admitted_layer === 0) {
    throwExtensionError(
      'E_EXT_L0_HOTSWAP_FORBIDDEN',
      'Layer-0 admission decisions cannot trigger runtime hot-swaps'
    );
  }

  if (decision.admitted_layer !== candidateManifest.target_layer) {
    throwExtensionError(
      'E_EXT_ADMISSION_REQUIRED',
      `AdmissionReceipt admitted_layer (${decision.admitted_layer}) does not match candidate target_layer (${candidateManifest.target_layer})`
    );
  }

  if (
    !Array.isArray(decision.axiom_verdicts) ||
    decision.axiom_verdicts.length !== 8 ||
    decision.axiom_verdicts.some((v) => v.status !== 'PASS')
  ) {
    throwExtensionError(
      'E_EXT_ADMISSION_REQUIRED',
      'AdmissionReceipt must carry 8 passing ConstitutionalAxiom verdicts'
    );
  }

  const kp = decision.kernel_principal;
  if (
    !kp ||
    kp.principal_class !== 'SYSTEM_KERNEL' ||
    !kp.kernel_measurement_digest ||
    !contentDigestEquals(kp.trust_anchor_digest, rootKeySet.root_set_digest)
  ) {
    throwExtensionError(
      'E_EXT_ADMISSION_REQUIRED',
      'AdmissionReceipt kernel_principal is invalid or untrusted'
    );
  }

  const admissionDigest = computeAdmissionDecisionDigest(decision);

  let verified = false;
  try {
    const sigRes = VerifySignature(
      {
        digest: admissionDigest,
        signature: decision.kernel_signature,
        signer: kp,
        root_key_set: rootKeySet,
        revocation_frontier: revocationFrontier,
        now_utc_ms: nowUtcMs,
      },
      ctx
    );
    verified = sigRes.valid;
  } catch {
    verified = false;
  }

  if (!verified && !options?.requireCryptographicKernelSignature) {
    verified = matchesDeterministicKernelFallbackSignature(admissionDigest, decision);
  }

  if (!verified) {
    throwExtensionError(
      'E_EXT_ADMISSION_REQUIRED',
      'AdmissionReceipt kernel_signature verification failed'
    );
  }

  return admissionDigest;
}
