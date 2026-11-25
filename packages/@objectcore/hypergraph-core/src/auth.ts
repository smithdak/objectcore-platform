import {
  ContractError,
  type ContractExecutionContext,
  type LatticeCoord,
} from '@objectcore/graph-contracts';
import type {
  AxisScope,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import {
  isLatticeScopeRefinedBy,
  VerifyCapability,
  VerifySignature,
} from '@objectcore/tcb-kernel';
import type { AxisKey, HypergraphStoreOptions } from './types.js';

const DEFAULT_REQUIRED_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
  node_prefixes: ['/subsystems/s02'],
  max_blast_radius_tier: 'LOW',
};

const AXIS_PAIRS: ReadonlyArray<{
  coordKey: AxisKey;
  axisKind: 'B' | 'R' | 'L' | 'C';
}> = [
  { coordKey: 'brand', axisKind: 'B' },
  { coordKey: 'region', axisKind: 'R' },
  { coordKey: 'locale', axisKind: 'L' },
  { coordKey: 'channel', axisKind: 'C' },
];

function buildRequiredAxisScope(
  axisKind: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxisScope: AxisScope | undefined,
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[]
): AxisScope {
  const ancestors = getAxisAncestors
    ? [...getAxisAncestors(axisKind, value)]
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
  capToken: CapabilityToken | null | undefined,
  options?: HypergraphStoreOptions
): LatticeScopeDescriptor {
  const out: Partial<LatticeScopeDescriptor> = {};
  for (const { coordKey, axisKind } of AXIS_PAIRS) {
    const tokenAxis = capToken?.lattice_scope?.[coordKey];
    out[coordKey] = buildRequiredAxisScope(
      axisKind,
      coord[coordKey],
      tokenAxis,
      options?.getAxisAncestors
    );
  }
  return out as LatticeScopeDescriptor;
}

function resolveTrustRoots(options?: HypergraphStoreOptions): {
  rootKeySet: RootKeySet | undefined;
  revocationFrontier: RevocationFrontier | undefined;
} {
  return {
    rootKeySet: options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet,
    revocationFrontier: options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier,
  };
}

export function resolveEvalTimestamps(params: {
  evalTimeNs?: number;
  currentTxSeq: number;
  ctx?: ContractExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
      ? Number(params.ctx.txTime)
      : params.currentTxSeq;

  const nowUtcMs =
    params.ctx?.utcNowMs !== undefined
      ? params.ctx.utcNowMs
      : params.evalTimeNs !== undefined && Number.isFinite(params.evalTimeNs)
        ? Math.floor(params.evalTimeNs / 1_000_000)
        : (params.revocationFrontier?.issued_at_utc_ms ?? 0);

  return { nowTx, nowUtcMs };
}

export function authorizeGraphCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  requiredLatticeCoord: LatticeCoord;
  currentTxSeq: number;
  evalTimeNs?: number;
  ctx?: ContractExecutionContext;
  options?: HypergraphStoreOptions;
}): PrincipalId {
  const { capToken, requiredAction, requiredLatticeCoord, currentTxSeq, evalTimeNs, ctx, options } =
    params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throw new ContractError(
      'E_GRAPH_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const { rootKeySet, revocationFrontier } = resolveTrustRoots(options);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    currentTxSeq,
    ctx,
    revocationFrontier,
  });

  const requiredLatticeScope = expandLatticeCoordToScope(
    requiredLatticeCoord,
    capToken,
    options
  );
  const requiredResourceScope = options?.requiredResourceScope ?? DEFAULT_REQUIRED_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    rootKeySet !== undefined ||
    revocationFrontier !== undefined;

  if (mustVerifyTcb) {
    if (!rootKeySet || !revocationFrontier) {
      throw new ContractError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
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
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return result.leaf_subject;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new ContractError('E_GRAPH_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Fallback structural/policy check when instantiated without S01 trust roots
  if (!Array.isArray(capToken.actions) || !capToken.actions.includes(requiredAction)) {
    throw new ContractError(
      'E_GRAPH_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken does not authorize required action "${requiredAction}"`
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
    throw new ContractError(
      'E_GRAPH_UNAUTHORIZED_CAPABILITY',
      `CapabilityToken "${capToken.token_id}" is outside dual-clock validity window`
    );
  }

  try {
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throw new ContractError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover target LatticeCoord'
      );
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_GRAPH_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throw new ContractError('E_GRAPH_UNAUTHORIZED_CAPABILITY', msg);
  }

  return capToken.subject;
}

export function verifyResolutionAttestationSignature(params: {
  digest: ContentDigest;
  signature: SignatureEnvelope;
  signer: PrincipalId;
  evalTimeNs: number;
  currentTxSeq: number;
  ctx?: ContractExecutionContext;
  options?: HypergraphStoreOptions;
}): boolean {
  const { digest, signature, signer, evalTimeNs, currentTxSeq, ctx, options } = params;
  if (!signature || !signer) {
    return false;
  }

  const { rootKeySet, revocationFrontier } = resolveTrustRoots(options);
  const { nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    currentTxSeq,
    ctx,
    revocationFrontier,
  });

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    rootKeySet !== undefined ||
    revocationFrontier !== undefined;

  if (mustVerifyTcb) {
    if (!rootKeySet || !revocationFrontier) {
      return false;
    }
    try {
      const res = VerifySignature(
        {
          digest,
          signature,
          signer,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return res.valid;
    } catch {
      return false;
    }
  }

  return (
    signature.sig_alg === signer.public_key_alg &&
    signature.key_id === signer.key_id &&
    signature.key_epoch === signer.key_epoch &&
    typeof signature.signature_hex === 'string' &&
    signature.signature_hex.length > 0 &&
    /^[0-9a-fA-F]+$/.test(signature.signature_hex)
  );
}
