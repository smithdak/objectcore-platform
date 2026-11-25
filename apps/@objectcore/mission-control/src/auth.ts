import {
  computeCapabilityTokenDigest,
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import { ContractError, type ContractExecutionContext } from '@objectcore/company-contracts';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { signDigestEd25519 } from '@objectcore/tcb-kernel';
import {
  createDefaultMissionControlVerifierIdentity,
  deepClone,
} from './canonical.js';
import {
  DEFAULT_S09_RESOURCE_SCOPE,
  GLOBAL_LATTICE_SCOPE,
  throwCtrlError,
  type MissionControlAppOptions,
} from './types.js';

export interface ResolvedControlTrustAnchors {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  committedMerkleRoots?: ContentDigest[];
  trustedVerifiers?: TrustedVerifierRegistry;
}

/** Resolves trust anchors from explicit operation inputs or MissionControlAppOptions. */
export function resolveControlTrustAnchors(
  options?: MissionControlAppOptions,
  inputRootKeySet?: RootKeySet,
  inputFrontier?: RevocationFrontier,
  inputTrustedVerifiers?: TrustedVerifierRegistry
): ResolvedControlTrustAnchors {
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

/** Deterministically resolves dual-clock evaluation timestamps (nowTx, nowUtcMs). */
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

/** Verifies S01 capability token chain for an S09 Mission Control operation. */
export function authorizeCtrlCapability(params: {
  capToken: CapabilityToken;
  requiredAction: string;
  requiredLatticeScope?: LatticeScopeDescriptor;
  evalTimeNs?: number;
  evalTx?: number;
  inputRootKeySet?: RootKeySet;
  inputFrontier?: RevocationFrontier;
  ctx?: ContractExecutionContext;
  options?: MissionControlAppOptions;
}): PrincipalId {
  const {
    capToken,
    requiredAction,
    requiredLatticeScope = GLOBAL_LATTICE_SCOPE,
    evalTimeNs,
    evalTx,
    inputRootKeySet,
    inputFrontier,
    ctx,
    options,
  } = params;

  if (!capToken || typeof capToken !== 'object' || !capToken.subject || !capToken.token_digest) {
    throwCtrlError(
      'E_CTRL_UNAUTHORIZED_CAPABILITY',
      `Missing or malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  const anchors = resolveControlTrustAnchors(options, inputRootKeySet, inputFrontier);
  const { nowTx, nowUtcMs } = resolveEvalTimestamps({
    evalTimeNs,
    evalTx,
    ctx,
    revocationFrontier: anchors.revocationFrontier,
  });
  const requiredResourceScope: ResourceScopeDescriptor =
    options?.requiredResourceScope ?? DEFAULT_S09_RESOURCE_SCOPE;

  const mustVerifyTcb =
    options?.requireTcbVerification === true ||
    anchors.rootKeySet !== undefined;

  if (mustVerifyTcb) {
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        'Both RootKeySet and RevocationFrontier are required for TCB capability verification'
      );
    }

    const tokenChain = options?.resolveTokenChain
      ? options.resolveTokenChain(capToken)
      : [capToken];

    const effectiveNowTx =
      evalTx !== undefined
        ? nowTx
        : Math.max(capToken.not_before_tx, anchors.revocationFrontier.issued_at_tx);

    try {
      const result = VerifyCapability(
        {
          token_chain: tokenChain,
          required_action: requiredAction,
          required_lattice_scope: requiredLatticeScope,
          required_resource_scope: requiredResourceScope,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: effectiveNowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return result.leaf_subject;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Structural fallback when trust roots were not supplied on read/sweep operations
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }
    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken lacks required action "${requiredAction}"`
      );
    }
    if (
      !Number.isFinite(capToken.not_before_utc_ms) ||
      !Number.isFinite(capToken.not_after_utc_ms) ||
      nowUtcMs < capToken.not_before_utc_ms ||
      nowUtcMs > capToken.not_after_utc_ms
    ) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside UTC validity window`
      );
    }
    if (
      evalTx !== undefined &&
      (!Number.isFinite(capToken.not_before_tx) ||
        !Number.isFinite(capToken.not_after_tx) ||
        nowTx < capToken.not_before_tx ||
        nowTx > capToken.not_after_tx)
    ) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${capToken.token_id}" is outside TX validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken lattice_scope does not cover target scope'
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
      throwCtrlError(
        'E_CTRL_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S09'
      );
    }
  } catch (err) {
    if (err instanceof ContractError && err.code === 'E_CTRL_UNAUTHORIZED_CAPABILITY') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwCtrlError('E_CTRL_UNAUTHORIZED_CAPABILITY', msg);
  }

  return capToken.subject;
}

/** Resolves S09 SYSTEM_KERNEL signing principal and private key for minting ProofReceipts. */
export function resolveVerifierSigningIdentity(
  options?: MissionControlAppOptions,
  trustAnchorDigest?: ContentDigest
): { principal: PrincipalId; privateKeyHex?: string } {
  const def = createDefaultMissionControlVerifierIdentity(trustAnchorDigest);
  if (options?.verifierPrincipal) {
    return {
      principal: deepClone(options.verifierPrincipal),
      privateKeyHex: options.verifierPrivateKey,
    };
  }
  return {
    principal: def.principal,
    privateKeyHex: options?.verifierPrivateKey ?? def.privateKeyHex,
  };
}

/** Builds an internal signed CapabilityToken for S02/S03/S04/S05/S06 internal orchestration. */
export function createInternalBridgeToken(
  tokenId: string,
  actions: string[],
  trustAnchorDigest?: ContentDigest
): CapabilityToken {
  const def = createDefaultMissionControlVerifierIdentity(trustAnchorDigest);
  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: def.principal,
    subject: def.principal,
    actions,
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
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `${tokenId}-nonce`,
  };
  const tokenDigest = computeCapabilityTokenDigest(body);
  return {
    ...body,
    token_digest: tokenDigest,
    signature: signDigestEd25519(tokenDigest, def.principal, def.privateKeyHex),
  };
}
