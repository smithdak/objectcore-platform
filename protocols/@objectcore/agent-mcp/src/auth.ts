import {
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import { ContractError, type ContractExecutionContext, type LatticeCoord } from '@objectcore/graph-contracts';
import type {
  AutonomyTier,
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
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { compareUtf16, deepClone } from './canonical.js';
import { throwProtocolError, type McpProtocolAdapterOptions, type ProtocolSessionRecord } from './types.js';

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export const DEFAULT_S07_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S07'] },
  node_prefixes: ['/subsystems/s07'],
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

const BLAST_TO_AUTONOMY: Record<BlastRadiusTier, AutonomyTier> = {
  LOW: 'A1',
  MEDIUM: 'A2',
  HIGH: 'A3',
  CRITICAL: 'A4',
};

const AUTONOMY_RANK: Record<AutonomyTier, number> = {
  A0: 0,
  A1: 1,
  A2: 2,
  A3: 3,
  A4: 4,
};

export interface ResolvedTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

export function resolveTrustAnchors(
  options?: McpProtocolAdapterOptions,
  inputFrontier?: RevocationFrontier,
  inputRootKeySet?: RootKeySet
): ResolvedTrustAnchors {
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
    trustedVerifiers: options?.getTrustedVerifiers
      ? options.getTrustedVerifiers()
      : options?.trustedVerifiers,
  };
}

export function resolveEvalTimestamps(params: {
  evalTimeNs?: number;
  evalTx?: number;
  ctx?: ContractExecutionContext;
  fallbackTx?: number;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  if (params.evalTimeNs !== undefined && (!Number.isFinite(params.evalTimeNs) || params.evalTimeNs < 0)) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Invalid negative or non-finite eval_time_ns: ${String(params.evalTimeNs)}`
    );
  }
  const nowTx =
    params.evalTx !== undefined && Number.isFinite(params.evalTx)
      ? params.evalTx
      : params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
        ? Number(params.ctx.txTime)
        : (params.fallbackTx ?? 0);

  const nowUtcMs =
    params.evalTimeNs !== undefined && Number.isFinite(params.evalTimeNs)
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
  options?: McpProtocolAdapterOptions
): AxisScope {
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
  return value === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [value] };
}

export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: McpProtocolAdapterOptions
): LatticeScopeDescriptor {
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

export function getContractErrorMeta(err: unknown): {
  code?: string;
  retryable: boolean;
  message: string;
} {
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; retryable?: unknown; message?: unknown };
    return {
      code: typeof rec.code === 'string' ? rec.code : undefined,
      retryable: Boolean(rec.retryable),
      message: typeof rec.message === 'string' ? rec.message : String(err),
    };
  }
  return {
    retryable: false,
    message: String(err),
  };
}

export function mapTcbErrorToProtocol(
  err: unknown,
  defaultCode: 'E_PROTO_CAPABILITY_DENIED' | 'E_PROTO_SIGNATURE_INVALID' | 'E_PROTO_DELEGATION_VIOLATION' | 'E_PROTO_PROOF_VERIFICATION_FAILED' = 'E_PROTO_CAPABILITY_DENIED'
): never {
  const { code, retryable, message } = getContractErrorMeta(err);
  if (code) {
    if (
      code === 'E_TCB_REVOCATION_STALE' ||
      code === 'E_TCB_REVOCATION_UNAVAILABLE'
    ) {
      throwProtocolError('E_PROTO_REVOCATION_STALE', message, true);
    }
    if (
      code === 'E_TCB_ATTENUATION_VIOLATION' ||
      code === 'E_TCB_DELEGATION_DEPTH_EXCEEDED' ||
      code === 'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN'
    ) {
      if (defaultCode === 'E_PROTO_DELEGATION_VIOLATION') {
        throwProtocolError('E_PROTO_DELEGATION_VIOLATION', message, false);
      }
    }
    if (
      code === 'E_TCB_SIGNATURE_INVALID' ||
      code === 'E_TCB_UNTRUSTED_KEY' ||
      code === 'E_TCB_KEY_REVOKED'
    ) {
      if (defaultCode === 'E_PROTO_SIGNATURE_INVALID') {
        throwProtocolError('E_PROTO_SIGNATURE_INVALID', message, false);
      }
    }
    if (code.startsWith('E_PROTO_')) {
      throw err instanceof Error ? err : new ContractError(code, message, retryable);
    }
    throwProtocolError(defaultCode, message, retryable);
  }
  throwProtocolError(defaultCode, message, false);
}

export function verifyProtocolSignature(params: {
  digest: ContentDigest;
  signature: SignatureEnvelope;
  signer: PrincipalId;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): void {
  try {
    VerifySignature(
      {
        digest: params.digest,
        signature: params.signature,
        signer: params.signer,
        root_key_set: params.rootKeySet,
        revocation_frontier: params.revocationFrontier,
        now_utc_ms: params.nowUtcMs,
      },
      params.ctx
    );
  } catch (err) {
    mapTcbErrorToProtocol(err, 'E_PROTO_SIGNATURE_INVALID');
  }
}

export function resolveTokenChainForCall(params: {
  capToken: CapabilityToken;
  explicitChain?: CapabilityToken[];
  session?: ProtocolSessionRecord;
  delegatedChains: ReadonlyMap<string, CapabilityToken[]>;
  options?: McpProtocolAdapterOptions;
}): CapabilityToken[] {
  const { capToken, explicitChain, session, delegatedChains, options } = params;

  if (explicitChain && explicitChain.length > 0) {
    const last = explicitChain[explicitChain.length - 1]!;
    if (contentDigestEquals(last.token_digest, capToken.token_digest)) {
      return explicitChain;
    }
    if (
      capToken.parent_token_hash &&
      contentDigestEquals(last.token_digest, capToken.parent_token_hash)
    ) {
      return [...explicitChain, capToken];
    }
    return explicitChain;
  }

  const stored = delegatedChains.get(capToken.token_digest.digest_hex);
  if (stored && stored.length > 0) {
    return stored;
  }

  if (options?.resolveTokenChain) {
    const resolved = options.resolveTokenChain(capToken);
    if (
      resolved.length > 0 &&
      contentDigestEquals(resolved[resolved.length - 1]!.token_digest, capToken.token_digest)
    ) {
      return resolved;
    }
  }

  if (capToken.parent_token_hash === null) {
    return [capToken];
  }

  if (session) {
    if (contentDigestEquals(session.session_cap_token.token_digest, capToken.token_digest)) {
      return session.cap_token_chain;
    }
    const sessionLeaf = session.cap_token_chain[session.cap_token_chain.length - 1];
    if (sessionLeaf && contentDigestEquals(sessionLeaf.token_digest, capToken.parent_token_hash)) {
      return [...session.cap_token_chain, capToken];
    }
  }

  return [capToken];
}

export function verifyProtocolCapability(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  requiredResourceScope: ResourceScopeDescriptor;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  requireTcbVerification: boolean;
  ctx?: ContractExecutionContext;
}): CapabilityVerificationResult {
  const {
    tokenChain,
    requiredAction,
    requiredLatticeScope,
    requiredResourceScope,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    requireTcbVerification,
    ctx,
  } = params;

  if (!Array.isArray(tokenChain) || tokenChain.length === 0) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Missing CapabilityToken chain for "${requiredAction}"`
    );
  }

  const leaf = tokenChain[tokenChain.length - 1]!;
  if (!leaf || typeof leaf !== 'object' || !leaf.subject || !leaf.token_digest) {
    throwProtocolError(
      'E_PROTO_CAPABILITY_DENIED',
      `Malformed CapabilityToken for "${requiredAction}"`
    );
  }

  if (requireTcbVerification || rootKeySet !== undefined) {
    if (!rootKeySet || !revocationFrontier) {
      throwProtocolError(
        'E_PROTO_REVOCATION_STALE',
        'Both RootKeySet and fresh RevocationFrontier are required for capability verification',
        true
      );
    }
    try {
      return VerifyCapability(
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
    } catch (err) {
      mapTcbErrorToProtocol(err, 'E_PROTO_CAPABILITY_DENIED');
    }
  }

  // Structural verification when instantiated without TCB trust roots
  try {
    const actions = validateActionList(leaf.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `CapabilityToken "${leaf.token_id}" lacks required action "${requiredAction}"`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, leaf.lattice_scope)) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `CapabilityToken "${leaf.token_id}" lattice_scope does not cover required scope`
      );
    }
    if (!isResourceScopeRefinedBy(requiredResourceScope, leaf.resource_scope)) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `CapabilityToken "${leaf.token_id}" resource_scope does not cover required scope`
      );
    }
    if (
      nowTx < leaf.not_before_tx ||
      nowTx > leaf.not_after_tx ||
      nowUtcMs < leaf.not_before_utc_ms ||
      nowUtcMs > leaf.not_after_utc_ms
    ) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `CapabilityToken "${leaf.token_id}" is outside its dual-clock validity window`
      );
    }
    return {
      authorized: true,
      leaf_subject: deepClone(leaf.subject),
      root_issuer: deepClone(tokenChain[0]!.issuer),
      effective_actions: [...actions],
      chain_depth: tokenChain.length - 1,
      leaf_token_digest: deepClone(leaf.token_digest),
    };
  } catch (err) {
    mapTcbErrorToProtocol(err, 'E_PROTO_CAPABILITY_DENIED');
  }
}

export function deriveMaxAutonomyTier(
  token: CapabilityToken,
  configuredCeiling?: AutonomyTier
): AutonomyTier {
  const fromBlast = BLAST_TO_AUTONOMY[token.resource_scope.max_blast_radius_tier] ?? 'A1';
  if (!configuredCeiling) {
    return fromBlast;
  }
  return AUTONOMY_RANK[fromBlast] <= AUTONOMY_RANK[configuredCeiling]
    ? fromBlast
    : configuredCeiling;
}

export function assertActiveSession(
  sessions: ReadonlyMap<string, ProtocolSessionRecord>,
  sessionId: string,
  nowTx: number,
  evalTimeNs: number
): ProtocolSessionRecord {
  const session = sessions.get(sessionId);
  if (!session || session.closed) {
    throwProtocolError(
      'E_PROTO_SESSION_NOT_FOUND',
      `Session "${sessionId}" does not exist or has been closed`
    );
  }
  if (nowTx > session.expires_at_tx || evalTimeNs > session.expires_at_ns) {
    throwProtocolError(
      'E_PROTO_SESSION_EXPIRED',
      `Session "${sessionId}" dual-clock lease expired (tx=${nowTx} > ${session.expires_at_tx} or ns=${evalTimeNs} > ${session.expires_at_ns})`
    );
  }
  return session;
}

export function computeInternalBridgeDigest(label: string): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { bridge: label },
  });
}
