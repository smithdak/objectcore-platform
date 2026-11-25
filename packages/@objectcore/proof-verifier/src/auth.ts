import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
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
import { compareUtf16 } from './canonical.js';
import { throwProofError, type ProofVerifierOptions } from './types.js';

const DEFAULT_REQUIRED_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S04'] },
  node_prefixes: ['/subsystems/s04'],
  max_blast_radius_tier: 'LOW',
};

const ALL_LATTICE_COORD: LatticeCoord = {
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

export interface ResolvedProofTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

export function resolveProofTrustAnchors(
  options?: ProofVerifierOptions,
  inputRootKeySet?: RootKeySet,
  inputFrontier?: RevocationFrontier,
  inputTrustedVerifiers?: TrustedVerifierRegistry
): ResolvedProofTrustAnchors {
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

export function resolveProofEvalTimestamps(params: {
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
  options?: ProofVerifierOptions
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
  return { mode: 'EXACT_SET', values: [value] };
}

export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: ProofVerifierOptions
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

export function authorizeProofCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord?: LatticeCoord;
  requiredLatticeScope?: LatticeScopeDescriptor;
  evalTimeNs?: number;
  evalTx?: number;
  nowUtcMs?: number;
  inputRootKeySet?: RootKeySet;
  inputFrontier?: RevocationFrontier;
  ctx?: ContractExecutionContext;
  options?: ProofVerifierOptions;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    targetCoord = ALL_LATTICE_COORD,
    requiredLatticeScope: explicitScope,
    evalTimeNs,
    evalTx,
    nowUtcMs: explicitNowUtcMs,
    inputRootKeySet,
    inputFrontier,
    ctx,
    options,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throwProofError(
      'E_PROOF_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveProofTrustAnchors(options, inputRootKeySet, inputFrontier);
  const { nowTx, nowUtcMs } = resolveProofEvalTimestamps({
    evalTimeNs,
    evalTx,
    nowUtcMs: explicitNowUtcMs,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredLatticeScope =
    explicitScope ?? expandLatticeCoordToScope(targetCoord, capToken, options);
  const requiredResourceScope =
    options?.requiredResourceScope ?? DEFAULT_REQUIRED_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    inputRootKeySet !== undefined ||
    anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwProofError(
        'E_PROOF_UNAUTHORIZED_CAPABILITY',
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
      throwProofError('E_PROOF_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Fallback structural verification when RootKeySet is omitted on ops without input.root_key_set
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwProofError('E_PROOF_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwProofError('E_PROOF_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwProofError(
        'E_PROOF_UNAUTHORIZED_CAPABILITY',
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
      throwProofError(
        'E_PROOF_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwProofError(
        'E_PROOF_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover target LatticeCoord'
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
      throwProofError(
        'E_PROOF_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S04'
      );
    }
    return capToken.subject;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[E_PROOF_UNAUTHORIZED_CAPABILITY]')) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwProofError('E_PROOF_UNAUTHORIZED_CAPABILITY', msg);
  }
}
