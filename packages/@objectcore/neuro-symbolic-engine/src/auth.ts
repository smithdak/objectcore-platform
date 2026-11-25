import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import {
  ContractError,
  type ContractExecutionContext,
  type LatticeCoord,
} from '@objectcore/graph-contracts';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import type {
  AxisScope,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { throwDecideError, type NeuroSymbolicEngineOptions } from './types.js';

const DEFAULT_REQUIRED_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S05'] },
  node_prefixes: ['/subsystems/s05'],
  max_blast_radius_tier: 'LOW',
};

export const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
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

/** Resolve trust anchors from explicit overrides or NeuroSymbolicEngineOptions. */
export function resolveTrustAnchors(
  options?: NeuroSymbolicEngineOptions,
  overrides?: {
    rootKeySet?: RootKeySet;
    revocationFrontier?: RevocationFrontier;
  }
): ResolvedTrustAnchors {
  return {
    rootKeySet:
      overrides?.rootKeySet ??
      (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet),
    revocationFrontier:
      overrides?.revocationFrontier ??
      (options?.getRevocationFrontier
        ? options.getRevocationFrontier()
        : options?.revocationFrontier),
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
  options?: NeuroSymbolicEngineOptions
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

/** Expand a LatticeCoord to a required LatticeScopeDescriptor relative to token & registry. */
export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: NeuroSymbolicEngineOptions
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

/**
 * Authorize an S05 capability token for a required OC-CAP-DECIDE-* action
 * and target LatticeCoord or LatticeScopeDescriptor.
 */
export function authorizeDecideCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord?: LatticeCoord;
  requiredLatticeScope?: LatticeScopeDescriptor;
  evalTimeNs?: number;
  evalTx?: number;
  inputRootKeySet?: RootKeySet;
  inputFrontier?: RevocationFrontier;
  ctx?: ContractExecutionContext;
  options?: NeuroSymbolicEngineOptions;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    targetCoord = ALL_LATTICE_COORD,
    requiredLatticeScope: explicitLatticeScope,
    evalTimeNs,
    evalTx,
    inputRootKeySet,
    inputFrontier,
    ctx,
    options,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throwDecideError(
      'E_DECIDE_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveTrustAnchors(options, {
    rootKeySet: inputRootKeySet,
    revocationFrontier: inputFrontier,
  });
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredLatticeScope =
    explicitLatticeScope ?? expandLatticeCoordToScope(targetCoord, capToken, options);
  const requiredResourceScope = options?.requiredResourceScope ?? DEFAULT_REQUIRED_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true || anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwDecideError(
        'E_DECIDE_UNAUTHORIZED_CAPABILITY',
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
      throwDecideError('E_DECIDE_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Structural fallback verification when instantiated without RootKeySet
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwDecideError('E_DECIDE_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwDecideError('E_DECIDE_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwDecideError(
        'E_DECIDE_UNAUTHORIZED_CAPABILITY',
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
      throwDecideError(
        'E_DECIDE_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwDecideError(
        'E_DECIDE_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover target LatticeScope'
      );
    }
    if (
      !capToken.resource_scope ||
      !isResourceScopeRefinedBy(requiredResourceScope, capToken.resource_scope, 'E_TCB_CAPABILITY_DENIED')
    ) {
      throwDecideError(
        'E_DECIDE_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S05'
      );
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwDecideError('E_DECIDE_UNAUTHORIZED_CAPABILITY', msg);
  }

  return capToken.subject;
}
