import {
  isActionsRefinedBy,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import {
  computeProofReceiptDigest,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type {
  AxisScope,
  CapabilityToken,
  CapabilityVerificationResult,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  DEFAULT_S24_RESOURCE_SCOPE,
  GLOBAL_LATTICE_SCOPE,
  throwExpError,
  type GrowthTeamAppOptions,
  type GrowthTeamErrorCode,
} from './types.js';

export interface ResolvedGrowthTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

/** Resolves S01 trust anchors from options and dynamic providers. */
export function resolveGrowthTrustAnchors(
  options?: GrowthTeamAppOptions,
  mintedMerkleRoots?: readonly ContentDigest[],
  inputRootKeySet?: RootKeySet,
  inputFrontier?: RevocationFrontier,
  inputTrustedVerifiers?: TrustedVerifierRegistry
): ResolvedGrowthTrustAnchors {
  const baseCommitted = options?.getCommittedMerkleRoots
    ? options.getCommittedMerkleRoots()
    : options?.committedMerkleRoots;

  let committedMerkleRoots: ContentDigest[] | undefined;
  if (baseCommitted || (mintedMerkleRoots && mintedMerkleRoots.length > 0)) {
    committedMerkleRoots = [
      ...(baseCommitted ?? []),
      ...(mintedMerkleRoots ?? []),
    ];
  }

  return {
    rootKeySet:
      inputRootKeySet ??
      (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet),
    revocationFrontier:
      inputFrontier ??
      (options?.getRevocationFrontier
        ? options.getRevocationFrontier()
        : options?.revocationFrontier),
    committedMerkleRoots,
    trustedVerifiers:
      inputTrustedVerifiers ??
      (options?.getTrustedVerifiers
        ? options.getTrustedVerifiers()
        : options?.trustedVerifiers),
  };
}

function buildRequiredAxisScope(
  axisKind: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxis: AxisScope | undefined,
  options?: GrowthTeamAppOptions
): AxisScope {
  if (value === '*') {
    return { mode: 'ALL', values: [] };
  }
  if (options?.latticeRegistry && tokenAxis) {
    if (tokenAxis.mode === 'ALL') {
      return { mode: 'EXACT_SET', values: [value] };
    }
    for (const candidate of tokenAxis.values) {
      if (options.latticeRegistry.isAxisLessOrEqual(axisKind, value, candidate)) {
        return { mode: 'EXACT_SET', values: [candidate] };
      }
    }
  }
  if (options?.getAxisAncestors && tokenAxis) {
    if (tokenAxis.mode === 'ALL') {
      return { mode: 'EXACT_SET', values: [value] };
    }
    const ancestors = options.getAxisAncestors(axisKind, value);
    for (const anc of ancestors) {
      if (tokenAxis.values.includes(anc)) {
        return { mode: 'EXACT_SET', values: [anc] };
      }
    }
  }
  return { mode: 'EXACT_SET', values: [value] };
}

/** Expands a 4D BRLC LatticeCoord to a LatticeScopeDescriptor for capability verification. */
export function expandCoordToLatticeScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: GrowthTeamAppOptions
): LatticeScopeDescriptor {
  if (options?.latticeRegistry && capToken?.lattice_scope) {
    return options.latticeRegistry.expandRequiredLatticeScope(coord, capToken.lattice_scope);
  }
  return {
    brand: buildRequiredAxisScope('B', coord.brand, capToken?.lattice_scope?.brand, options),
    region: buildRequiredAxisScope('R', coord.region, capToken?.lattice_scope?.region, options),
    locale: buildRequiredAxisScope('L', coord.locale, capToken?.lattice_scope?.locale, options),
    channel: buildRequiredAxisScope('C', coord.channel, capToken?.lattice_scope?.channel, options),
  };
}

/** Builds an exact LatticeScopeDescriptor matching a 4D BRLC LatticeCoord. */
export function buildExactLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  return {
    brand: coord.brand === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.brand] },
    region: coord.region === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.region] },
    locale: coord.locale === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.locale] },
    channel: coord.channel === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.channel] },
  };
}

/** Authorizes an S24 OC-CAP-EXP-* capability token against target LatticeCoord and dual-clock windows. */
export function authorizeExperienceCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord?: LatticeCoord;
  evalTimeNs: number;
  evalTx?: number;
  inputFrontier?: RevocationFrontier;
  inputRootKeySet?: RootKeySet;
  ctx?: ContractExecutionContext;
  options?: GrowthTeamAppOptions;
  mintedMerkleRoots?: readonly ContentDigest[];
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    targetCoord,
    evalTimeNs,
    evalTx,
    inputFrontier,
    inputRootKeySet,
    ctx,
    options,
    mintedMerkleRoots,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throwExpError(
      'E_EXP_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  if (!Number.isFinite(evalTimeNs) || evalTimeNs < 0) {
    throwExpError(
      'E_EXP_UNAUTHORIZED_CAPABILITY',
      `Invalid eval_time_ns (${String(evalTimeNs)}) for action "${requiredAction}"`
    );
  }

  const nowUtcMs = Math.floor(evalTimeNs / 1_000_000);
  const anchors = resolveGrowthTrustAnchors(
    options,
    mintedMerkleRoots,
    inputRootKeySet,
    inputFrontier
  );
  const nowTx =
    evalTx ??
    anchors.revocationFrontier?.issued_at_tx ??
    Math.max(0, capToken.not_before_tx);

  const requiredLatticeScope = targetCoord
    ? expandCoordToLatticeScope(targetCoord, capToken, options)
    : GLOBAL_LATTICE_SCOPE;

  const requiredResourceScope: ResourceScopeDescriptor =
    options?.requiredResourceScope ?? DEFAULT_S24_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true || anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwExpError(
        'E_EXP_UNAUTHORIZED_CAPABILITY',
        'Both RootKeySet and RevocationFrontier are required for TCB capability verification'
      );
    }
    const tokenChain = options?.resolveTokenChain
      ? options.resolveTokenChain(capToken)
      : [capToken];
    try {
      const result: CapabilityVerificationResult = VerifyCapability(
        {
          token_chain: tokenChain,
          required_action: requiredAction,
          required_lattice_scope: requiredLatticeScope,
          required_resource_scope: requiredResourceScope,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return result.leaf_subject;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Structural verification when RootKeySet is not configured
  if (!isActionsRefinedBy([requiredAction], capToken.actions ?? [])) {
    throwExpError(
      'E_EXP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" lacks required action "${requiredAction}"`
    );
  }
  if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
    throwExpError(
      'E_EXP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" lattice_scope does not cover target coordinate`
    );
  }
  if (
    nowTx < capToken.not_before_tx ||
    nowTx > capToken.not_after_tx ||
    nowUtcMs < capToken.not_before_utc_ms ||
    nowUtcMs > capToken.not_after_utc_ms
  ) {
    throwExpError(
      'E_EXP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" outside dual-clock validity window at (${nowTx}, ${nowUtcMs})`
    );
  }
  if (anchors.revocationFrontier) {
    const f = anchors.revocationFrontier;
    if (
      f.revoked_token_digests.some((d) => contentDigestEquals(d, capToken.token_digest)) ||
      f.revoked_principal_ids.includes(capToken.subject.id) ||
      f.revoked_principal_ids.includes(capToken.issuer.id) ||
      f.revoked_key_ids.includes(capToken.subject.key_id) ||
      f.revoked_key_ids.includes(capToken.issuer.key_id)
    ) {
      throwExpError(
        'E_EXP_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is revoked in RevocationFrontier`
      );
    }
  }

  return capToken.subject;
}

/** Verifies an S01 ProofReceipt (full S01 VerifyProofReceipt when trust anchors exist, structural otherwise). */
export function verifyExperienceProofReceipt(params: {
  receipt: ProofReceipt;
  expectedArtifactDigest: ContentDigest;
  expectedProofKind: ProofKind;
  expectedLatticeScope: LatticeScopeDescriptor;
  evalTx: number;
  evalUtcMs: number;
  errorCode: GrowthTeamErrorCode;
  inputRootKeySet?: RootKeySet;
  inputFrontier?: RevocationFrontier;
  inputTrustedVerifiers?: TrustedVerifierRegistry;
  ctx?: ContractExecutionContext;
  options?: GrowthTeamAppOptions;
  mintedMerkleRoots?: readonly ContentDigest[];
}): void {
  const {
    receipt,
    expectedArtifactDigest,
    expectedProofKind,
    expectedLatticeScope,
    evalTx,
    evalUtcMs,
    errorCode,
    inputRootKeySet,
    inputFrontier,
    inputTrustedVerifiers,
    ctx,
    options,
    mintedMerkleRoots,
  } = params;

  if (!receipt || typeof receipt !== 'object') {
    throwExpError(errorCode, `Missing ProofReceipt for kind "${expectedProofKind}"`);
  }

  if (receipt.proof_kind !== expectedProofKind) {
    throwExpError(
      errorCode,
      `Expected ProofReceipt proof_kind "${expectedProofKind}", got "${receipt.proof_kind}"`
    );
  }
  if (!contentDigestEquals(receipt.artifact_digest, expectedArtifactDigest)) {
    throwExpError(
      errorCode,
      `ProofReceipt "${receipt.receipt_id}" artifact_digest mismatch`
    );
  }
  if (!isLatticeScopeRefinedBy(expectedLatticeScope, receipt.lattice_scope)) {
    throwExpError(
      errorCode,
      `ProofReceipt "${receipt.receipt_id}" lattice_scope does not cover target`
    );
  }
  if (receipt.verifier_principal.id === receipt.proposer_principal_id) {
    throwExpError(
      errorCode,
      `ProofReceipt "${receipt.receipt_id}" violates Separation of Duties (self-attestation)`
    );
  }
  if (
    evalTx < receipt.issued_at_tx ||
    evalTx > receipt.valid_until_tx ||
    evalUtcMs < receipt.issued_at_utc_ms ||
    evalUtcMs > receipt.valid_until_utc_ms
  ) {
    throwExpError(
      errorCode,
      `ProofReceipt "${receipt.receipt_id}" expired or not yet valid at (${evalTx}, ${evalUtcMs})`
    );
  }

  const expectedDigest = computeProofReceiptDigest(
    receipt,
    receipt.receipt_digest.alg,
    'OC-CANON-JSON-v1'
  );
  if (!contentDigestEquals(expectedDigest, receipt.receipt_digest)) {
    throwExpError(
      errorCode,
      `ProofReceipt "${receipt.receipt_id}" receipt_digest mismatch`
    );
  }

  const anchors = resolveGrowthTrustAnchors(
    options,
    mintedMerkleRoots,
    inputRootKeySet,
    inputFrontier,
    inputTrustedVerifiers
  );

  if (
    anchors.rootKeySet &&
    anchors.revocationFrontier &&
    anchors.trustedVerifiers &&
    anchors.committedMerkleRoots &&
    anchors.committedMerkleRoots.length > 0
  ) {
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: expectedArtifactDigest,
          expected_proof_kind: expectedProofKind,
          expected_lattice_scope: expectedLatticeScope,
          committed_merkle_roots: anchors.committedMerkleRoots,
          trusted_verifiers: anchors.trustedVerifiers,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: evalTx,
          now_utc_ms: evalUtcMs,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError(errorCode, `S01 VerifyProofReceipt failed for "${receipt.receipt_id}": ${msg}`);
    }
  }
}
