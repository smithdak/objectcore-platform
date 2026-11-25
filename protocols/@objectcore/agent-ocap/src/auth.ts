import {
  isExactPrincipalMatch,
  VerifyCapability,
  VerifyQuorumAttestation,
} from '@objectcore/capability-tokens';
import {
  VerifyProofReceipt,
  verifyRevocationFrontier,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type ContractExecutionContext,
  type LatticeCoord,
} from '@objectcore/graph-contracts';
import type {
  AxisScope,
  CapabilityToken,
  CapabilityVerificationResult,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofReceipt,
  QuorumAttestation,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { compareUtf16 } from './canonical.js';
import {
  throwProtoError,
  type OcapErrorCode,
  type OcapProtocolServerOptions,
} from './types.js';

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

export interface ResolvedOcapTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

export function resolveOcapTrustAnchors(
  options?: OcapProtocolServerOptions,
  fallbackRootKeySet?: RootKeySet,
  inputFrontier?: RevocationFrontier
): ResolvedOcapTrustAnchors {
  return {
    rootKeySet:
      (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet) ??
      fallbackRootKeySet,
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

export function nsToUtcMsFloor(evalTimeNs: number, errorCode: OcapErrorCode): number {
  if (typeof evalTimeNs !== 'number' || !Number.isFinite(evalTimeNs) || evalTimeNs < 0) {
    throwProtoError(errorCode, `Invalid non-negative eval_time_ns: ${String(evalTimeNs)}`);
  }
  return Math.floor(evalTimeNs / 1_000_000);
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

function buildRequiredAxisScope(
  axisKind: 'B' | 'R' | 'L' | 'C',
  value: string,
  tokenAxisScope: AxisScope | undefined,
  options?: OcapProtocolServerOptions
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
  return value === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [value] };
}

export function expandLatticeCoordToScope(
  coord: LatticeCoord,
  capToken?: CapabilityToken | null,
  options?: OcapProtocolServerOptions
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

export function mapTcbErrorToProto(
  err: unknown,
  defaultCode: OcapErrorCode,
  mapKeyRevokedToStale = false
): never {
  if (err instanceof ContractError) {
    if (
      err.code === 'E_TCB_REVOCATION_STALE' ||
      err.code === 'E_TCB_REVOCATION_UNAVAILABLE' ||
      (mapKeyRevokedToStale && err.code === 'E_TCB_KEY_REVOKED')
    ) {
      throwProtoError('E_PROTO_REVOCATION_STALE', err.message, true);
    }
    throwProtoError(defaultCode, err.message, err.retryable);
  }
  const msg = err instanceof Error ? err.message : String(err);
  throwProtoError(defaultCode, msg, false);
}

export function verifyFreshRevocationFrontier(
  frontier: RevocationFrontier,
  rootKeySet: RootKeySet,
  nowUtcMs: number
): void {
  if (!frontier || typeof frontier !== 'object') {
    throwProtoError('E_PROTO_REVOCATION_STALE', 'Missing RevocationFrontier', true);
  }
  try {
    verifyRevocationFrontier(frontier, rootKeySet, nowUtcMs);
  } catch (err) {
    mapTcbErrorToProto(err, 'E_PROTO_REVOCATION_STALE', true);
  }
}

export function verifyProtoSignature(params: {
  digest: ContentDigest;
  signature: SignatureEnvelope;
  signer: PrincipalId;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): void {
  try {
    const res = VerifySignature(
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
    if (!res.valid) {
      throwProtoError('E_PROTO_SIGNATURE_INVALID', 'Signature verification returned valid=false');
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_PROTO_SIGNATURE_INVALID') {
      throw err;
    }
    mapTcbErrorToProto(err, 'E_PROTO_SIGNATURE_INVALID', false);
  }
}

export function verifyProtoCapability(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  requiredResourceScope?: ResourceScopeDescriptor;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  expectedSubject?: PrincipalId;
  ctx?: ContractExecutionContext;
  options?: OcapProtocolServerOptions;
}): CapabilityVerificationResult {
  const {
    tokenChain,
    requiredAction,
    requiredLatticeScope,
    requiredResourceScope = params.options?.requiredResourceScope ?? DEFAULT_S07_RESOURCE_SCOPE,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    expectedSubject,
    ctx,
  } = params;

  verifyFreshRevocationFrontier(revocationFrontier, rootKeySet, nowUtcMs);

  let result: CapabilityVerificationResult;
  try {
    result = VerifyCapability(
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
    mapTcbErrorToProto(err, 'E_PROTO_CAPABILITY_DENIED', false);
  }

  if (expectedSubject && !isExactPrincipalMatch(result.leaf_subject, expectedSubject)) {
    throwProtoError(
      'E_PROTO_CAPABILITY_DENIED',
      `CapabilityToken leaf_subject "${result.leaf_subject.id}" does not match principal "${expectedSubject.id}"`
    );
  }

  return result;
}

export function verifyActProofsAndQuorums(params: {
  proofReceipts: readonly ProofReceipt[];
  quorumAttestations: readonly QuorumAttestation[];
  expectedLatticeScope: LatticeScopeDescriptor;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
  nowTx: number;
  nowUtcMs: number;
  ctx?: ContractExecutionContext;
}): void {
  const {
    proofReceipts,
    quorumAttestations,
    expectedLatticeScope,
    rootKeySet,
    revocationFrontier,
    committedMerkleRoots,
    trustedVerifiers,
    nowTx,
    nowUtcMs,
    ctx,
  } = params;

  if (proofReceipts.length > 0 && (!committedMerkleRoots || !trustedVerifiers)) {
    throwProtoError(
      'E_PROTO_PROOF_VERIFICATION_FAILED',
      'committedMerkleRoots and trustedVerifiers are required to verify ExecuteAct ProofReceipts'
    );
  }

  for (const receipt of proofReceipts) {
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: receipt.artifact_digest,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: expectedLatticeScope,
          committed_merkle_roots: committedMerkleRoots!,
          trusted_verifiers: trustedVerifiers!,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwProtoError('E_PROTO_PROOF_VERIFICATION_FAILED', msg);
    }
  }

  for (const quorum of quorumAttestations) {
    try {
      VerifyQuorumAttestation(
        {
          attestation: quorum,
          expected_ceremony_kind: quorum.ceremony_kind,
          expected_target_digest: quorum.target_digest,
          root_key_set: rootKeySet,
          consumed_nonces: [],
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwProtoError('E_PROTO_PROOF_VERIFICATION_FAILED', msg);
    }
  }
}
