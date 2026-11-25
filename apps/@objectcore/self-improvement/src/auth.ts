import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import { compareUtf16 } from '@objectcore/company-primitives';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type {
  AxisScope,
  CapabilityToken,
  CapabilityVerificationResult,
  ContentDigest,
  LatticeScopeDescriptor,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { throwImpError, type SelfImprovementLoopOptions } from './types.js';

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export const DEFAULT_S26_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S26'] },
  node_prefixes: ['/subsystems/s26'],
  max_blast_radius_tier: 'LOW',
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

export interface ResolvedImprovementTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

/** Resolves trust anchors from service options or dynamic providers. */
export function resolveImprovementTrustAnchors(
  options?: SelfImprovementLoopOptions,
  inputRootKeySet?: RootKeySet,
  inputFrontier?: RevocationFrontier,
  inputTrustedVerifiers?: TrustedVerifierRegistry
): ResolvedImprovementTrustAnchors {
  return {
    rootKeySet:
      inputRootKeySet ??
      (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet),
    revocationFrontier:
      inputFrontier ??
      (options?.getRevocationFrontier
        ? options.getRevocationFrontier()
        : options?.revocationFrontier),
    committedMerkleRoots: options?.getCommittedMerkleRoots
      ? options.getCommittedMerkleRoots()
      : options?.committedMerkleRoots,
    trustedVerifiers:
      inputTrustedVerifiers ??
      (options?.getTrustedVerifiers
        ? options.getTrustedVerifiers()
        : options?.trustedVerifiers),
  };
}

/** Resolves dual-clock evaluation timestamps (tx, utcMs). */
export function resolveEvalTimestamps(params: {
  evalTimeNs?: number;
  evalTx?: number;
  nowUtcMs?: number;
  ctx?: ContractExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    params.evalTx !== undefined && Number.isFinite(params.evalTx)
      ? params.evalTx
      : params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
        ? Number(params.ctx.txTime)
        : 0;

  const nowUtcMs =
    params.nowUtcMs !== undefined && Number.isFinite(params.nowUtcMs)
      ? params.nowUtcMs
      : params.evalTimeNs !== undefined && Number.isFinite(params.evalTimeNs)
        ? Math.floor(params.evalTimeNs / 1_000_000)
        : params.ctx?.utcNowMs !== undefined
          ? params.ctx.utcNowMs
          : (params.revocationFrontier?.issued_at_utc_ms ?? 0);

  return { nowTx, nowUtcMs };
}

function buildRequiredAxisScope(
  axisKind: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxisScope: AxisScope | undefined,
  options?: SelfImprovementLoopOptions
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
    const key =
      axisKind === 'B'
        ? 'brand'
        : axisKind === 'R'
          ? 'region'
          : axisKind === 'L'
            ? 'locale'
            : 'channel';
    return expanded[key];
  }

  const ancestors = options?.getAxisAncestors
    ? [...options.getAxisAncestors(axisKind, value)].sort(compareUtf16)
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

  return value === '*'
    ? { mode: 'ALL', values: [] }
    : { mode: 'EXACT_SET', values: [value] };
}

/** Expands a 4D LatticeCoord into a LatticeScopeDescriptor for S01 capability verification. */
export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  tokenScope?: LatticeScopeDescriptor,
  options?: SelfImprovementLoopOptions
): LatticeScopeDescriptor {
  const out: Partial<LatticeScopeDescriptor> = {};
  for (const { coordKey, axisKind } of AXIS_PAIRS) {
    out[coordKey] = buildRequiredAxisScope(
      axisKind,
      coord[coordKey],
      tokenScope?.[coordKey],
      options
    );
  }
  return out as LatticeScopeDescriptor;
}

/**
 * Authorizes an S26 operation capability token against S01::VerifyCapability
 * (or offline capability structural/scope checks when trust anchors are omitted
 * and requireTcbVerification is false), throwing E_IMP_UNAUTHORIZED_CAPABILITY on denial.
 */
export function authorizeImprovementCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord?: LatticeCoord;
  requiredLatticeScope?: LatticeScopeDescriptor;
  evalTx?: number;
  evalTimeNs?: number;
  nowUtcMs?: number;
  inputRootKeySet?: RootKeySet;
  inputFrontier?: RevocationFrontier;
  ctx?: ContractExecutionContext;
  options?: SelfImprovementLoopOptions;
}): CapabilityVerificationResult {
  const {
    capToken,
    requiredAction,
    targetCoord,
    requiredLatticeScope: explicitScope,
    evalTx,
    evalTimeNs,
    nowUtcMs: explicitUtcMs,
    inputRootKeySet,
    inputFrontier,
    ctx,
    options,
  } = params;

  if (!capToken || typeof capToken !== 'object') {
    throwImpError(
      'E_IMP_UNAUTHORIZED_CAPABILITY',
      `Missing CapabilityToken for required action "${requiredAction}"`
    );
  }

  const anchors = resolveImprovementTrustAnchors(options, inputRootKeySet, inputFrontier);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    nowUtcMs: explicitUtcMs,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredLatticeScope =
    explicitScope ??
    (targetCoord
      ? expandLatticeCoordToScope(targetCoord, capToken.lattice_scope, options)
      : GLOBAL_LATTICE_SCOPE);

  const requiredResourceScope: ResourceScopeDescriptor =
    options?.requiredResourceScope ?? DEFAULT_S26_RESOURCE_SCOPE;

  const tokenChain = options?.resolveTokenChain
    ? options.resolveTokenChain(capToken)
    : [capToken];

  if (anchors.rootKeySet || options?.requireTcbVerification) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwImpError(
        'E_IMP_UNAUTHORIZED_CAPABILITY',
        'S01 VerifyCapability requires both rootKeySet and revocationFrontier'
      );
    }
    try {
      return VerifyCapability(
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
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  try {
    validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwImpError('E_IMP_UNAUTHORIZED_CAPABILITY', msg);
  }

  if (!capToken.actions.includes(requiredAction)) {
    throwImpError(
      'E_IMP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" lacks required action "${requiredAction}"`
    );
  }

  if (nowTx < capToken.not_before_tx || nowTx > capToken.not_after_tx) {
    throwImpError(
      'E_IMP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" tx window [${capToken.not_before_tx}, ${capToken.not_after_tx}] excludes tx=${nowTx}`
    );
  }

  if (nowUtcMs < capToken.not_before_utc_ms || nowUtcMs > capToken.not_after_utc_ms) {
    throwImpError(
      'E_IMP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" UTC window [${capToken.not_before_utc_ms}, ${capToken.not_after_utc_ms}] excludes utcMs=${nowUtcMs}`
    );
  }

  if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
    throwImpError(
      'E_IMP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" lattice_scope does not cover target scope`
    );
  }

  if (
    !isResourceScopeRefinedBy(
      requiredResourceScope,
      capToken.resource_scope,
      'E_TCB_CAPABILITY_DENIED'
    )
  ) {
    throwImpError(
      'E_IMP_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" resource_scope does not cover S26`
    );
  }

  return {
    authorized: true,
    leaf_subject: capToken.subject,
    root_issuer: tokenChain[0]?.issuer ?? capToken.issuer,
    effective_actions: [...capToken.actions],
    chain_depth: Math.max(0, tokenChain.length - 1),
    leaf_token_digest: capToken.token_digest,
  };
}
