import {
  isActionsRefinedBy,
  isResourceScopeRefinedBy,
  VerifyCapability
} from '@objectcore/capability-tokens';
import { isLatticeScopeRefinedBy, VerifySignature } from '@objectcore/crypto-proofs';
import type { LatticeCoord } from '@objectcore/graph-contracts';
import { ContractError } from '@objectcore/protocol-contracts';
import type {
  AxisScope,
  BlastRadiusTier,
  CapabilityToken,
  CapabilityVerificationResult,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry
} from '@objectcore/tcb-contracts';
import type { A2aProtocolErrorCode, A2aProtocolAdapterOptions } from './types.js';

const BLAST_RADIUS_ORDER: Record<BlastRadiusTier, number> = {
  LOW: 0,
  MEDIUM: 1,
  HIGH: 2,
  CRITICAL: 3
};

export function throwProtoError(
  code: A2aProtocolErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export interface ResolvedProtocolTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

export function resolveProtocolTrustAnchors(
  options?: A2aProtocolAdapterOptions,
  inputFrontier?: RevocationFrontier
): ResolvedProtocolTrustAnchors {
  return {
    rootKeySet: options?.getRootKeySet?.() ?? options?.rootKeySet,
    revocationFrontier:
      inputFrontier ?? options?.getRevocationFrontier?.() ?? options?.revocationFrontier,
    committedMerkleRoots:
      options?.getCommittedMerkleRoots?.() ?? options?.committedMerkleRoots,
    trustedVerifiers: options?.getTrustedVerifiers?.() ?? options?.trustedVerifiers
  };
}

export function getErrorCode(err: unknown): string | undefined {
  if (err && typeof err === 'object' && 'code' in err) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === 'string') return code;
  }
  return undefined;
}

/** Maps Layer-0 S01 TCB error codes onto normative S07 E_PROTO_* error codes. */
export function mapTcbErrorToProto(
  err: unknown,
  context: 'capability' | 'signature' | 'delegation' = 'capability'
): A2aProtocolErrorCode {
  const code = getErrorCode(err);
  if (code !== undefined) {
    switch (code) {
      case 'E_TCB_REVOCATION_STALE':
      case 'E_TCB_REVOCATION_UNAVAILABLE':
      case 'E_TCB_TOKEN_REVOKED':
      case 'E_TCB_PRINCIPAL_REVOKED':
      case 'E_TCB_KEY_REVOKED':
        return 'E_PROTO_REVOCATION_STALE';
      case 'E_TCB_SIGNATURE_INVALID':
        return 'E_PROTO_SIGNATURE_INVALID';
      case 'E_TCB_ATTENUATION_VIOLATION':
      case 'E_TCB_DELEGATION_DEPTH_EXCEEDED':
      case 'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN':
        return context === 'delegation'
          ? 'E_PROTO_DELEGATION_VIOLATION'
          : 'E_PROTO_CAPABILITY_DENIED';
      default:
        return context === 'delegation'
          ? 'E_PROTO_DELEGATION_VIOLATION'
          : context === 'signature'
            ? 'E_PROTO_SIGNATURE_INVALID'
            : 'E_PROTO_CAPABILITY_DENIED';
    }
  }
  return context === 'delegation'
    ? 'E_PROTO_DELEGATION_VIOLATION'
    : context === 'signature'
      ? 'E_PROTO_SIGNATURE_INVALID'
      : 'E_PROTO_CAPABILITY_DENIED';
}

export function buildExactLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  return {
    brand: { mode: 'EXACT_SET', values: [coord.brand] },
    region: { mode: 'EXACT_SET', values: [coord.region] },
    locale: { mode: 'EXACT_SET', values: [coord.locale] },
    channel: { mode: 'EXACT_SET', values: [coord.channel] }
  };
}

function resolveAxisScopeForCoord(
  axis: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxisScope: AxisScope | undefined,
  options?: A2aProtocolAdapterOptions
): AxisScope {
  if (!tokenAxisScope || tokenAxisScope.mode === 'ALL' || !options?.getAxisAncestors) {
    return { mode: 'EXACT_SET', values: [value] };
  }
  if (tokenAxisScope.values.includes(value)) {
    return { mode: 'EXACT_SET', values: [value] };
  }
  const ancestors = options.getAxisAncestors(axis, value);
  const matched = ancestors.find((a) => tokenAxisScope.values.includes(a));
  return { mode: 'EXACT_SET', values: [matched ?? value] };
}

export function expandCoordToLatticeScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: A2aProtocolAdapterOptions
): LatticeScopeDescriptor {
  return {
    brand: resolveAxisScopeForCoord('B', coord.brand, capToken?.lattice_scope.brand, options),
    region: resolveAxisScopeForCoord('R', coord.region, capToken?.lattice_scope.region, options),
    locale: resolveAxisScopeForCoord('L', coord.locale, capToken?.lattice_scope.locale, options),
    channel: resolveAxisScopeForCoord('C', coord.channel, capToken?.lattice_scope.channel, options)
  };
}

export function intersectAxisScopes(a: AxisScope, b: AxisScope): AxisScope {
  if (a.mode === 'ALL') {
    return { mode: b.mode, values: [...b.values] };
  }
  if (b.mode === 'ALL') {
    return { mode: a.mode, values: [...a.values] };
  }
  const setB = new Set(b.values);
  const values = Array.from(new Set(a.values.filter((v) => setB.has(v)))).sort();
  return { mode: 'EXACT_SET', values };
}

export function meetLatticeScopes(
  a: LatticeScopeDescriptor,
  b: LatticeScopeDescriptor
): LatticeScopeDescriptor {
  return {
    brand: intersectAxisScopes(a.brand, b.brand),
    region: intersectAxisScopes(a.region, b.region),
    locale: intersectAxisScopes(a.locale, b.locale),
    channel: intersectAxisScopes(a.channel, b.channel)
  };
}

export function minBlastRadiusTier(a: BlastRadiusTier, b: BlastRadiusTier): BlastRadiusTier {
  return BLAST_RADIUS_ORDER[a] <= BLAST_RADIUS_ORDER[b] ? a : b;
}

export function intersectStringArraysSorted(
  a: readonly string[],
  b: readonly string[]
): string[] {
  const setB = new Set(b);
  return Array.from(new Set(a.filter((x) => setB.has(x)))).sort();
}

export function resolveCapChain(
  capToken: CapabilityToken,
  explicitChain?: readonly CapabilityToken[],
  options?: A2aProtocolAdapterOptions
): CapabilityToken[] {
  if (explicitChain && explicitChain.length > 0) {
    return [...explicitChain];
  }
  if (options?.resolveTokenChain) {
    const resolved = options.resolveTokenChain(capToken);
    if (resolved.length > 0) return [...resolved];
  }
  return [capToken];
}

export function verifyProtocolSignature(params: {
  digest: ContentDigest;
  signature: SignatureEnvelope;
  signer: PrincipalId;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowUtcMs: number;
  options?: A2aProtocolAdapterOptions;
}): void {
  const anchors = resolveProtocolTrustAnchors(params.options, params.revocationFrontier);
  const rootKeySet = params.rootKeySet ?? anchors.rootKeySet;
  const revocationFrontier = params.revocationFrontier ?? anchors.revocationFrontier;

  if (!rootKeySet || !revocationFrontier) {
    if (params.options?.requireTcbVerification !== false) {
      throwProtoError(
        'E_PROTO_SIGNATURE_INVALID',
        'Missing RootKeySet or RevocationFrontier for protocol signature verification'
      );
    }
    return;
  }

  try {
    const res = VerifySignature({
      digest: params.digest,
      signature: params.signature,
      signer: params.signer,
      root_key_set: rootKeySet,
      revocation_frontier: revocationFrontier,
      now_utc_ms: params.nowUtcMs
    });
    if (!res.valid) {
      throwProtoError('E_PROTO_SIGNATURE_INVALID', 'Protocol signature verification returned invalid');
    }
  } catch (err) {
    const code = getErrorCode(err);
    if (code?.startsWith('E_PROTO_')) {
      throw err;
    }
    throwProtoError(
      mapTcbErrorToProto(err, 'signature'),
      err instanceof Error ? err.message : String(err)
    );
  }
}

export function authorizeProtocolCapability(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  requiredResourceScope?: ResourceScopeDescriptor;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  options?: A2aProtocolAdapterOptions;
}): CapabilityVerificationResult {
  if (params.tokenChain.length === 0) {
    throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Empty capability token chain');
  }
  const leafToken = params.tokenChain[params.tokenChain.length - 1];
  const anchors = resolveProtocolTrustAnchors(params.options, params.revocationFrontier);
  const rootKeySet = params.rootKeySet ?? anchors.rootKeySet;
  const revocationFrontier = params.revocationFrontier ?? anchors.revocationFrontier;

  const requiredResourceScope: ResourceScopeDescriptor =
    params.requiredResourceScope ??
    params.options?.requiredResourceScope ?? {
      tenant_ids: leafToken.resource_scope.tenant_ids,
      subsystem_ids: leafToken.resource_scope.subsystem_ids,
      node_prefixes: leafToken.resource_scope.node_prefixes,
      max_blast_radius_tier: 'LOW'
    };

  if (!rootKeySet || !revocationFrontier) {
    if (params.options?.requireTcbVerification !== false) {
      throwProtoError(
        'E_PROTO_CAPABILITY_DENIED',
        'Missing RootKeySet or RevocationFrontier for S01 VerifyCapability'
      );
    }
    if (!isActionsRefinedBy([params.requiredAction], leafToken.actions)) {
      throwProtoError(
        'E_PROTO_CAPABILITY_DENIED',
        `Capability token missing required action ${params.requiredAction}`
      );
    }
    if (!isLatticeScopeRefinedBy(params.requiredLatticeScope, leafToken.lattice_scope)) {
      throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Capability token lattice scope insufficient');
    }
    if (!isResourceScopeRefinedBy(requiredResourceScope, leafToken.resource_scope)) {
      throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Capability token resource scope insufficient');
    }
    return {
      authorized: true,
      leaf_subject: leafToken.subject,
      root_issuer: params.tokenChain[0].issuer,
      effective_actions: [...leafToken.actions],
      chain_depth: params.tokenChain.length,
      leaf_token_digest: leafToken.token_digest
    };
  }

  try {
    const res = VerifyCapability({
      token_chain: params.tokenChain,
      required_action: params.requiredAction,
      required_lattice_scope: params.requiredLatticeScope,
      required_resource_scope: requiredResourceScope,
      root_key_set: rootKeySet,
      revocation_frontier: revocationFrontier,
      now_tx: params.nowTx,
      now_utc_ms: params.nowUtcMs
    });
    if (!res.authorized) {
      throwProtoError(
        'E_PROTO_CAPABILITY_DENIED',
        `Capability authorization denied for ${params.requiredAction}`
      );
    }
    return res;
  } catch (err) {
    const code = getErrorCode(err);
    if (code?.startsWith('E_PROTO_')) {
      throw err;
    }
    throwProtoError(
      mapTcbErrorToProto(err, 'capability'),
      err instanceof Error ? err.message : String(err)
    );
  }
}
