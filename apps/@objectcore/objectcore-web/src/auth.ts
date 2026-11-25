import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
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
import {
  DEFAULT_S22_RESOURCE_SCOPE,
  isPlainObject,
  throwBootError,
  type ObjectCoreWebOptions,
} from './types.js';

export interface ResolvedWebTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  trustedVerifiers?: TrustedVerifierRegistry;
  committedMerkleRoots?: ContentDigest[];
}

export function resolveWebTrustAnchors(
  options?: ObjectCoreWebOptions
): ResolvedWebTrustAnchors {
  return {
    rootKeySet: options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet,
    revocationFrontier: options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier,
    trustedVerifiers: options?.getTrustedVerifiers
      ? options.getTrustedVerifiers()
      : options?.trustedVerifiers,
    committedMerkleRoots: options?.committedMerkleRoots,
  };
}

export function resolveWebEvalTimestamps(params: {
  evalTimeNs: number;
  ctx?: ContractExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
      ? Number(params.ctx.txTime)
      : (params.revocationFrontier?.issued_at_tx ?? 0);
  const nowUtcMs = Math.floor(params.evalTimeNs / 1_000_000);
  return { nowTx, nowUtcMs };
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

export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  latticeRegistry?: ProductLatticeRegistry
): LatticeScopeDescriptor {
  if (latticeRegistry && capToken?.lattice_scope) {
    return latticeRegistry.expandRequiredLatticeScope(coord, capToken.lattice_scope);
  }
  const makeScope = (val: string, tokenAxis?: AxisScope): AxisScope => {
    if (val === '*') {
      return { mode: 'ALL', values: [] };
    }
    if (tokenAxis?.mode === 'EXACT_SET') {
      if (tokenAxis.values.includes(val)) {
        return { mode: 'EXACT_SET', values: [val] };
      }
      if (tokenAxis.values.includes('*')) {
        return { mode: 'EXACT_SET', values: ['*'] };
      }
    }
    return { mode: 'EXACT_SET', values: [val] };
  };
  return {
    brand: makeScope(coord.brand, capToken?.lattice_scope?.brand),
    region: makeScope(coord.region, capToken?.lattice_scope?.region),
    locale: makeScope(coord.locale, capToken?.lattice_scope?.locale),
    channel: makeScope(coord.channel, capToken?.lattice_scope?.channel),
  };
}

export function authorizeBootServeCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord: LatticeCoord;
  evalTimeNs: number;
  ctx?: ContractExecutionContext;
  options?: ObjectCoreWebOptions;
  latticeRegistry?: ProductLatticeRegistry;
}): PrincipalId {
  const { capToken, requiredAction, targetCoord, evalTimeNs, ctx, options, latticeRegistry } =
    params;

  if (
    !isPlainObject(capToken) ||
    !isPlainObject(capToken.subject) ||
    !isPlainObject(capToken.token_digest)
  ) {
    throwBootError(
      'E_BOOT_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveWebTrustAnchors(options);
  const { nowTx, nowUtcMs } = resolveWebEvalTimestamps({
    evalTimeNs,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredLatticeScope = expandLatticeCoordToScope(
    targetCoord,
    capToken,
    latticeRegistry
  );
  const requiredResourceScope: ResourceScopeDescriptor =
    options?.requiredResourceScope ?? DEFAULT_S22_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true || anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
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
      throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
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
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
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
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S22'
      );
    }
    return capToken.subject;
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('[E_BOOT_UNAUTHORIZED_CAPABILITY]')) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', msg);
  }
}

export function resolveSubToken(
  callerToken: CapabilityToken,
  requiredActions: readonly string[],
  explicitOptionToken: CapabilityToken | undefined,
  fallbackToken: CapabilityToken
): CapabilityToken {
  if (requiredActions.every((act) => callerToken.actions.includes(act))) {
    return callerToken;
  }
  if (
    explicitOptionToken &&
    requiredActions.every((act) => explicitOptionToken.actions.includes(act))
  ) {
    return explicitOptionToken;
  }
  return fallbackToken;
}
