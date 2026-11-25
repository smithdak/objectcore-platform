import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import {
  computeProofReceiptDigest,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import { ContractError } from '@objectcore/protocol-contracts';
import type {
  AxisScope,
  CapabilityToken,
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
import { throwMemoryError, type MemoryLedgerOptions } from './types.js';

export const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

export const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const AXIS_PAIRS: ReadonlyArray<{
  coordKey: keyof LatticeCoord;
  axisKind: 'B' | 'R' | 'L' | 'C';
}> = [
  { coordKey: 'brand', axisKind: 'B' },
  { coordKey: 'region', axisKind: 'R' },
  { coordKey: 'locale', axisKind: 'L' },
  { coordKey: 'channel', axisKind: 'C' },
];

export interface ResolvedTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

/** Resolve trust anchors from explicit options or dynamic providers. */
export function resolveTrustAnchors(options?: MemoryLedgerOptions): ResolvedTrustAnchors {
  return {
    rootKeySet: options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet,
    revocationFrontier: options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier,
    committedMerkleRoots: options?.getCommittedMerkleRoots
      ? options.getCommittedMerkleRoots()
      : options?.committedMerkleRoots,
    trustedVerifiers: options?.getTrustedVerifiers
      ? options.getTrustedVerifiers()
      : options?.trustedVerifiers,
  };
}

/** Resolve dual-clock evaluation timestamps (tx, utcMs). */
export function resolveEvalTimestamps(params: {
  evalTimeNs?: number;
  evalTx?: number;
  ctx?: ContractExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
      ? Number(params.ctx.txTime)
      : (params.evalTx ?? 0);

  const nowUtcMs =
    params.ctx?.utcNowMs !== undefined
      ? params.ctx.utcNowMs
      : params.evalTimeNs !== undefined && Number.isFinite(params.evalTimeNs)
        ? Math.floor(params.evalTimeNs / 1_000_000)
        : (params.revocationFrontier?.issued_at_utc_ms ?? 0);

  return { nowTx, nowUtcMs };
}

function buildRequiredAxisScope(
  axisKind: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxisScope: AxisScope | undefined,
  options?: MemoryLedgerOptions
): AxisScope {
  if (options?.latticeRegistry) {
    const expanded = options.latticeRegistry.expandRequiredLatticeScope(
      { brand: value, region: value, locale: value, channel: value },
      {
        brand: tokenAxisScope ?? { mode: 'ALL', values: [] },
        region: tokenAxisScope ?? { mode: 'ALL', values: [] },
        locale: tokenAxisScope ?? { mode: 'ALL', values: [] },
        channel: tokenAxisScope ?? { mode: 'ALL', values: [] },
      }
    );
    return expanded[
      axisKind === 'B'
        ? 'brand'
        : axisKind === 'R'
          ? 'region'
          : axisKind === 'L'
            ? 'locale'
            : 'channel'
    ];
  }

  const ancestors = options?.getAxisAncestors
    ? [...options.getAxisAncestors(axisKind, value)]
    : value === '*'
      ? ['*']
      : [value, '*'];

  if (tokenAxisScope && tokenAxisScope.mode === 'EXACT_SET') {
    for (const ancestor of ancestors) {
      if (tokenAxisScope.values.includes(ancestor)) {
        return { mode: 'EXACT_SET', values: [ancestor] };
      }
    }
  }

  return value === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [value] };
}

/** Expand a LatticeCoord into a required LatticeScopeDescriptor relative to token & registry. */
export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: MemoryLedgerOptions
): LatticeScopeDescriptor {
  if (options?.latticeRegistry && capToken?.lattice_scope) {
    return options.latticeRegistry.expandRequiredLatticeScope(coord, capToken.lattice_scope);
  }
  const out: Partial<LatticeScopeDescriptor> = {};
  for (const { coordKey, axisKind } of AXIS_PAIRS) {
    out[coordKey] = buildRequiredAxisScope(
      axisKind,
      coord[coordKey],
      capToken?.lattice_scope?.[coordKey],
      options
    );
  }
  return out as LatticeScopeDescriptor;
}

/** Build an exact LatticeScopeDescriptor for a concrete LatticeCoord. */
export function buildExactLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  return {
    brand:
      coord.brand === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.brand] },
    region:
      coord.region === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.region] },
    locale:
      coord.locale === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.locale] },
    channel:
      coord.channel === '*'
        ? { mode: 'ALL', values: [] }
        : { mode: 'EXACT_SET', values: [coord.channel] },
  };
}

function buildRequiredResourceScope(
  tenantId?: string,
  options?: MemoryLedgerOptions
): ResourceScopeDescriptor {
  if (options?.requiredResourceScope) {
    return options.requiredResourceScope;
  }
  return {
    tenant_ids:
      tenantId && tenantId.length > 0
        ? { mode: 'EXACT_SET', values: [tenantId] }
        : { mode: 'ALL', values: [] },
    subsystem_ids: { mode: 'EXACT_SET', values: ['S08'] },
    node_prefixes: ['/subsystems/s08'],
    max_blast_radius_tier: 'LOW',
  };
}

/**
 * Authorize an S08 capability token for a required OC-CAP-MEM-* action,
 * target LatticeCoord or LatticeScopeDescriptor, and optional tenant_id.
 */
export function authorizeMemoryCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord?: LatticeCoord;
  requiredLatticeScope?: LatticeScopeDescriptor;
  tenantId?: string;
  evalTimeNs?: number;
  evalTx?: number;
  ctx?: ContractExecutionContext;
  options?: MemoryLedgerOptions;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    targetCoord = ALL_LATTICE_COORD,
    requiredLatticeScope: explicitScope,
    tenantId,
    evalTimeNs,
    evalTx,
    ctx,
    options,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throwMemoryError(
      'E_MEM_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveTrustAnchors(options);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredLatticeScope =
    explicitScope ?? expandLatticeCoordToScope(targetCoord, capToken, options);
  const requiredResourceScope = buildRequiredResourceScope(tenantId, options);

  const mustVerifyTcb =
    options?.requireTcbVerification === true || anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        'Both RootKeySet and RevocationFrontier are required for TCB capability verification'
      );
    }

    const tokenChain = options?.resolveTokenChain
      ? options.resolveTokenChain(capToken)
      : [capToken];

    try {
      const result = VerifyCapability(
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
      throwMemoryError('E_MEM_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Structural fallback verification when instantiated without RootKeySet
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwMemoryError('E_MEM_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwMemoryError('E_MEM_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken lacks required action "${requiredAction}"`
      );
    }
    if (
      !Number.isFinite(capToken.not_before_tx) ||
      !Number.isFinite(capToken.not_after_tx) ||
      nowTx < capToken.not_before_tx ||
      nowTx > capToken.not_after_tx ||
      !Number.isFinite(capToken.not_before_utc_ms) ||
      !Number.isFinite(capToken.not_after_utc_ms) ||
      nowUtcMs < capToken.not_before_utc_ms ||
      nowUtcMs > capToken.not_after_utc_ms
    ) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover target LatticeScope'
      );
    }
    if (
      !capToken.resource_scope ||
      !isResourceScopeRefinedBy(
        requiredResourceScope,
        capToken.resource_scope,
        'E_TCB_CAPABILITY_DENIED'
      )
    ) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S08 / tenant scope'
      );
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_MEM_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwMemoryError('E_MEM_UNAUTHORIZED_CAPABILITY', msg);
  }

  return capToken.subject;
}

/**
 * Verify a ProofReceipt via S01 VerifyProofReceipt when TCB trust anchors are present,
 * or via strict structural & canonical digest checks otherwise.
 */
export function verifyMemoryProofReceipt(params: {
  receipt: ProofReceipt;
  expectedLatticeScope: LatticeScopeDescriptor;
  expectedProofKind?: ProofKind;
  expectedArtifactDigest?: ContentDigest;
  evalTimeNs: number;
  evalTx: number;
  ctx?: ContractExecutionContext;
  options?: MemoryLedgerOptions;
  failureCode: 'E_MEM_MISSING_PROVENANCE' | 'E_MEM_ENTRY_QUARANTINED';
}): void {
  const {
    receipt,
    expectedLatticeScope,
    expectedProofKind,
    expectedArtifactDigest,
    evalTimeNs,
    evalTx,
    ctx,
    options,
    failureCode,
  } = params;

  if (!receipt || typeof receipt !== 'object' || !receipt.receipt_digest || !receipt.artifact_digest) {
    throwMemoryError(failureCode, 'Missing or malformed ProofReceipt');
  }

  const anchors = resolveTrustAnchors(options);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const mustVerifyTcb =
    options?.requireTcbVerification === true || anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (
      !anchors.rootKeySet ||
      !anchors.revocationFrontier ||
      !anchors.trustedVerifiers ||
      !anchors.committedMerkleRoots
    ) {
      throwMemoryError(
        failureCode,
        'Missing RootKeySet, RevocationFrontier, TrustedVerifierRegistry, or committedMerkleRoots for S01 VerifyProofReceipt'
      );
    }
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: expectedArtifactDigest ?? receipt.artifact_digest,
          expected_proof_kind: expectedProofKind ?? receipt.proof_kind,
          expected_lattice_scope: expectedLatticeScope,
          committed_merkle_roots: anchors.committedMerkleRoots,
          trusted_verifiers: anchors.trustedVerifiers,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwMemoryError(failureCode, msg);
    }
  }

  // Structural fallback verification when trust anchors are omitted
  try {
    if (expectedProofKind && receipt.proof_kind !== expectedProofKind) {
      throw new Error(
        `ProofReceipt proof_kind "${receipt.proof_kind}" does not match expected "${expectedProofKind}"`
      );
    }
    if (
      expectedArtifactDigest &&
      !contentDigestEquals(receipt.artifact_digest, expectedArtifactDigest)
    ) {
      throw new Error('ProofReceipt artifact_digest mismatch');
    }
    if (!isLatticeScopeRefinedBy(expectedLatticeScope, receipt.lattice_scope)) {
      throw new Error('ProofReceipt lattice_scope does not cover target lattice scope');
    }
    if (!receipt.verifier_principal || receipt.verifier_principal.id === receipt.proposer_principal_id) {
      throw new Error('ProofReceipt verifier_principal cannot self-attest own proposal');
    }
    if (!receipt.signature || !receipt.signature.signature_hex) {
      throw new Error('ProofReceipt missing verifier signature');
    }
    const expectedDigest = computeProofReceiptDigest(
      receipt,
      receipt.receipt_digest.alg,
      'OC-CANON-JSON-v1'
    );
    if (!contentDigestEquals(expectedDigest, receipt.receipt_digest)) {
      throw new Error('ProofReceipt receipt_digest mismatch');
    }
    if (
      !Number.isFinite(nowTx) ||
      !Number.isFinite(nowUtcMs) ||
      receipt.issued_at_tx > nowTx ||
      nowTx > receipt.valid_until_tx ||
      receipt.issued_at_utc_ms > nowUtcMs ||
      nowUtcMs > receipt.valid_until_utc_ms
    ) {
      throw new Error('ProofReceipt outside dual-clock validity window');
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwMemoryError(failureCode, msg);
  }
}
