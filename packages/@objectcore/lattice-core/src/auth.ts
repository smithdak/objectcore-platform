import {
  assertValidLatticeScope,
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/capability-tokens';
import { isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, LatticeCoord } from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  LatticeScopeDescriptor,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import { throwLatticeError } from './errors.js';
import type { ProductLatticeRegistry } from './poset.js';

export interface LatticeTrustContext {
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  tokenChain?: CapabilityToken[];
  nowTx?: number;
  nowUtcMs?: number;
  tenantId?: string;
  subsystemId?: string;
  nodePrefix?: string;
  requireVerifiedTrustContext?: boolean;
}

export interface AuthorizeGraphInput {
  capToken: CapabilityToken;
  requiredAction: string;
  targetCoord: LatticeCoord;
  registry: ProductLatticeRegistry;
  branchTxSeq: number;
  evalTimeNs?: number;
  trustContext?: LatticeTrustContext;
  ctx?: ContractExecutionContext;
}

/**
 * Authorizes an S02 lattice operation against OC-CAP-GRAPH-* using poset ancestor closure
 * expansion (Spec 02 §2.2 step 6) and S01::VerifyCapability when a trust anchor is configured.
 */
export function authorizeGraphOperation(params: AuthorizeGraphInput): void {
  const {
    capToken,
    requiredAction,
    targetCoord,
    registry,
    branchTxSeq,
    evalTimeNs,
    trustContext,
    ctx,
  } = params;

  if (!capToken || typeof capToken !== 'object') {
    throwLatticeError('E_GRAPH_UNAUTHORIZED_CAPABILITY', 'Missing capability token');
  }

  let requiredLatticeScope: LatticeScopeDescriptor;
  try {
    assertValidLatticeScope(capToken.lattice_scope, 'E_TCB_CAPABILITY_DENIED');
    requiredLatticeScope = registry.expandRequiredLatticeScope(
      targetCoord,
      capToken.lattice_scope
    );
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwLatticeError('E_GRAPH_UNAUTHORIZED_CAPABILITY', `Invalid capability lattice_scope: ${msg}`);
  }

  const requiredResourceScope: ResourceScopeDescriptor = {
    tenant_ids: trustContext?.tenantId
      ? { mode: 'EXACT_SET', values: [trustContext.tenantId] }
      : (capToken.resource_scope?.tenant_ids ?? { mode: 'ALL', values: [] }),
    subsystem_ids: {
      mode: 'EXACT_SET',
      values: [trustContext?.subsystemId ?? 'S02'],
    },
    node_prefixes: trustContext?.nodePrefix
      ? [trustContext.nodePrefix]
      : (capToken.resource_scope?.node_prefixes ?? ['*']),
    max_blast_radius_tier: 'LOW',
  };

  const nowTx = trustContext?.nowTx ?? branchTxSeq;
  const nowUtcMs =
    ctx?.utcNowMs ??
    (evalTimeNs !== undefined
      ? Math.floor(evalTimeNs / 1_000_000)
      : (trustContext?.nowUtcMs ?? capToken.not_before_utc_ms));

  const hasTrustAnchor = Boolean(trustContext?.rootKeySet && trustContext?.revocationFrontier);
  if (trustContext?.requireVerifiedTrustContext && !hasTrustAnchor) {
    throwLatticeError(
      'E_GRAPH_UNAUTHORIZED_CAPABILITY',
      'Verified trust context (RootKeySet and RevocationFrontier) is required'
    );
  }

  if (hasTrustAnchor && trustContext?.rootKeySet && trustContext?.revocationFrontier) {
    const tokenChain =
      trustContext.tokenChain && trustContext.tokenChain.length > 0
        ? trustContext.tokenChain
        : [capToken];
    try {
      VerifyCapability(
        {
          token_chain: tokenChain,
          required_action: requiredAction,
          required_lattice_scope: requiredLatticeScope,
          required_resource_scope: requiredResourceScope,
          root_key_set: trustContext.rootKeySet,
          revocation_frontier: trustContext.revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
      return;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwLatticeError('E_GRAPH_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Unanchored structural capability verification (fail-closed on action, scope, resource, and clocks)
  try {
    if (!capToken.token_id || typeof capToken.token_id !== 'string') {
      throwLatticeError('E_GRAPH_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing token_id');
    }
    if (!capToken.signature || !capToken.signature.signature_hex) {
      throwLatticeError('E_GRAPH_UNAUTHORIZED_CAPABILITY', 'CapabilityToken missing signature');
    }

    const actions = validateActionList(capToken.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwLatticeError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken lacks required action "${requiredAction}"`
      );
    }

    if (!isLatticeScopeRefinedBy(requiredLatticeScope, capToken.lattice_scope)) {
      throwLatticeError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken lattice_scope does not authorize target_coord (${targetCoord.brand}, ${targetCoord.region}, ${targetCoord.locale}, ${targetCoord.channel})`
      );
    }

    if (
      !capToken.resource_scope ||
      !isResourceScopeRefinedBy(requiredResourceScope, capToken.resource_scope, 'E_TCB_CAPABILITY_DENIED')
    ) {
      throwLatticeError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken resource_scope does not cover S02'
      );
    }

    if (nowTx < capToken.not_before_tx || nowTx > capToken.not_after_tx) {
      throwLatticeError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken tx lease expired/not-yet-valid at tx=${nowTx}`
      );
    }
    if (nowUtcMs < capToken.not_before_utc_ms || nowUtcMs > capToken.not_after_utc_ms) {
      throwLatticeError(
        'E_GRAPH_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken UTC lease expired/not-yet-valid at utc_ms=${nowUtcMs}`
      );
    }
  } catch (err) {
    if (err instanceof Error && err.name === 'LatticeError') {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwLatticeError('E_GRAPH_UNAUTHORIZED_CAPABILITY', msg);
  }
}
