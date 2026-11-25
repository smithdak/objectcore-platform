import {
  computeCapabilityTokenDigest,
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  generateEd25519Keypair,
  isLatticeScopeRefinedBy,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import {
  type ContractExecutionContext,
  type LatticeCoord,
} from '@objectcore/graph-contracts';
import { buildSignedProofReceipt } from '@objectcore/proof-verifier';
import type {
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
  DEFAULT_S23_RESOURCE_SCOPE,
  getErrorCode,
  throwEngError,
  type EngineeringTeamAppOptions,
} from './types.js';

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export interface ResolvedEngineeringTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

export interface EngineeringVerifierIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
}

export function resolveTrustAnchors(
  options?: EngineeringTeamAppOptions,
  inputFrontier?: RevocationFrontier
): ResolvedEngineeringTrustAnchors {
  return {
    rootKeySet: options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet,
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

export function buildExactLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  return {
    brand: coord.brand === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.brand] },
    region: coord.region === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.region] },
    locale: coord.locale === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.locale] },
    channel: coord.channel === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [coord.channel] },
  };
}

export function resolveEvalTimestamps(params: {
  evalTimeNs?: number;
  evalTx?: number;
  ctx?: ContractExecutionContext;
  revocationFrontier?: RevocationFrontier;
}): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    params.ctx?.txTime !== undefined && Number.isFinite(Number(params.ctx.txTime))
      ? Number(params.ctx.txTime)
      : (params.evalTx ?? params.revocationFrontier?.issued_at_tx ?? 0);

  const nowUtcMs =
    params.ctx?.utcNowMs !== undefined
      ? params.ctx.utcNowMs
      : params.evalTimeNs !== undefined && Number.isFinite(params.evalTimeNs)
        ? Math.floor(params.evalTimeNs / 1_000_000)
        : (params.revocationFrontier?.issued_at_utc_ms ?? 0);

  return { nowTx, nowUtcMs };
}

/**
 * Authorizes an S23 engineering capability against S01 VerifyCapability (when trust anchors
 * are configured) or deterministic structural checks when operating standalone.
 */
export function authorizeEngineeringCapability(params: {
  tokenChain: CapabilityToken[];
  requiredAction: string;
  requiredLatticeScope: LatticeScopeDescriptor;
  evalTimeNs?: number;
  evalTx?: number;
  inputFrontier?: RevocationFrontier;
  ctx?: ContractExecutionContext;
  options?: EngineeringTeamAppOptions;
}): CapabilityVerificationResult {
  const {
    tokenChain,
    requiredAction,
    requiredLatticeScope,
    evalTimeNs,
    evalTx,
    inputFrontier,
    ctx,
    options,
  } = params;

  if (!Array.isArray(tokenChain) || tokenChain.length === 0) {
    throwEngError(
      'E_ENG_UNAUTHORIZED_CAPABILITY',
      `Missing CapabilityToken for action "${requiredAction}"`
    );
  }

  const leafToken = tokenChain[tokenChain.length - 1];
  if (!leafToken || typeof leafToken !== 'object' || !leafToken.subject || !leafToken.token_digest) {
    throwEngError(
      'E_ENG_UNAUTHORIZED_CAPABILITY',
      `Malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveTrustAnchors(options, inputFrontier);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });

  const requiredResourceScope: ResourceScopeDescriptor =
    options?.requiredResourceScope ?? DEFAULT_S23_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true || anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwEngError(
        'E_ENG_UNAUTHORIZED_CAPABILITY',
        'Both RootKeySet and RevocationFrontier are required for TCB capability verification'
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
      throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Structural fallback verification when initialized standalone without RootKeySet
  try {
    if (!leafToken.token_id || typeof leafToken.token_id !== 'string') {
      throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!leafToken.signature || !leafToken.signature.signature_hex) {
      throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(leafToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction) && !actions.includes('*')) {
      throwEngError(
        'E_ENG_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken lacks required action "${requiredAction}"`
      );
    }
    if (
      !Number.isFinite(leafToken.not_before_tx) ||
      !Number.isFinite(leafToken.not_after_tx) ||
      nowTx < leafToken.not_before_tx ||
      nowTx > leafToken.not_after_tx ||
      !Number.isFinite(leafToken.not_before_utc_ms) ||
      !Number.isFinite(leafToken.not_after_utc_ms) ||
      nowUtcMs < leafToken.not_before_utc_ms ||
      nowUtcMs > leafToken.not_after_utc_ms
    ) {
      throwEngError(
        'E_ENG_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${leafToken.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, leafToken.lattice_scope)) {
      throwEngError(
        'E_ENG_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover required LatticeScopeDescriptor'
      );
    }
    if (
      !leafToken.resource_scope ||
      !isResourceScopeRefinedBy(requiredResourceScope, leafToken.resource_scope, 'E_TCB_CAPABILITY_DENIED')
    ) {
      throwEngError(
        'E_ENG_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S23'
      );
    }
  } catch (err) {
    if (getErrorCode(err) === 'E_ENG_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
  }

  return {
    authorized: true,
    leaf_subject: leafToken.subject,
    root_issuer: tokenChain[0].issuer,
    effective_actions: [...leafToken.actions],
    chain_depth: Math.max(0, tokenChain.length - 1),
    leaf_token_digest: leafToken.token_digest,
  };
}

let cachedDefaultIdentity: { kp: Ed25519Keypair; principal: PrincipalId } | null = null;

export function createDefaultEngineeringVerifierIdentity(
  trustAnchorDigest?: ContentDigest
): EngineeringVerifierIdentity {
  if (!cachedDefaultIdentity) {
    const kp = generateEd25519Keypair();
    const anchor =
      trustAnchorDigest ??
      ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'root-set',
        profile: 'OC-CANON-JSON-v1',
        value: { key: kp.publicKeyHex, subsystem: 'S23' },
      });
    cachedDefaultIdentity = {
      kp,
      principal: {
        principal_class: 'SYSTEM_KERNEL',
        id: 'oc:principal:system-kernel:company-engineering-s23-verifier',
        key_id: 'company-engineering-s23-ver-k1',
        key_epoch: 1,
        public_key_alg: 'ed25519',
        public_key_hex: kp.publicKeyHex,
        trust_anchor_digest: anchor,
        kernel_measurement_digest: anchor,
      },
    };
  }
  return {
    principal: trustAnchorDigest
      ? {
          ...cachedDefaultIdentity.principal,
          trust_anchor_digest: trustAnchorDigest,
          kernel_measurement_digest: trustAnchorDigest,
        }
      : cachedDefaultIdentity.principal,
    privateKeyHex: cachedDefaultIdentity.kp.privateKeyHex,
  };
}

export function createInternalBridgeToken(params: {
  tokenId: string;
  actions: string[];
  identity?: EngineeringVerifierIdentity;
}): CapabilityToken {
  const id = params.identity ?? createDefaultEngineeringVerifierIdentity();
  const body: CapabilityTokenBody = {
    token_id: params.tokenId,
    issuer: id.principal,
    subject: id.principal,
    actions: [...params.actions],
    lattice_scope: GLOBAL_LATTICE_SCOPE,
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 2,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `${params.tokenId}-nonce`,
  };
  const token_digest = computeCapabilityTokenDigest(body);
  const signature = signDigestEd25519(
    token_digest,
    id.principal,
    id.privateKeyHex
  );
  return {
    ...body,
    token_digest,
    signature,
  };
}

export function buildEngineeringProofReceipt(params: {
  proofKind: ProofKind;
  predicateId: string;
  artifactDigest: ContentDigest;
  latticeScope: LatticeScopeDescriptor;
  proposerPrincipalId: string;
  issuedAtTx: number;
  issuedAtUtcMs: number;
  counterexampleDigest?: ContentDigest | null;
  verifierPrincipal?: PrincipalId;
  verifierPrivateKey?: string;
  trustAnchorDigest?: ContentDigest;
}): ProofReceipt {
  const defaultId = createDefaultEngineeringVerifierIdentity(params.trustAnchorDigest);
  const verifierPrincipal = params.verifierPrincipal ?? defaultId.principal;
  const verifierKey =
    params.verifierPrivateKey ??
    (params.verifierPrincipal ? undefined : defaultId.privateKeyHex);

  return buildSignedProofReceipt({
    proof_kind: params.proofKind,
    artifact_digest: params.artifactDigest,
    predicate_id: params.predicateId,
    lattice_scope: params.latticeScope,
    verifier_principal: verifierPrincipal,
    proposer_principal_id: params.proposerPrincipalId,
    issued_at_tx: params.issuedAtTx,
    valid_until_tx: params.issuedAtTx + 1000,
    issued_at_utc_ms: params.issuedAtUtcMs,
    valid_until_utc_ms: params.issuedAtUtcMs + 3_600_000,
    counterexample_digest: params.counterexampleDigest ?? null,
    options: verifierKey ? { verifierPrivateKey: verifierKey } : undefined,
  });
}
