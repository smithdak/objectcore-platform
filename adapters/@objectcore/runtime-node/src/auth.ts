import {
  assertValidExtensionFamily,
  checkExtensionCompatibilityImpl,
  GLOBAL_LATTICE_SCOPE,
  parseSemver,
  type ExtensionRegistry,
} from '@objectcore/extension-registry';
import type {
  ExtensionBindingRecord,
  ExtensionFamily,
} from '@objectcore/decision-contracts';
import {
  isLatticeScopeRefinedBy,
  isResourceScopeRefinedBy,
  validateActionList,
  VerifyCapability,
} from '@objectcore/tcb-kernel';
import type {
  CapabilityToken,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import {
  NODE_RUNTIME_CONTRACT_SEMVER,
  throwNodeRuntimeError,
  type NodeContractExecutionContext,
  type NodeRuntimeAdapterOptions,
  type NodeRuntimeCapabilityAction,
} from './types.js';

export const DEFAULT_S19_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S19'] },
  node_prefixes: ['/subsystems/s19'],
  max_blast_radius_tier: 'LOW',
};

function resolveTimestamps(
  ctx: NodeContractExecutionContext | undefined,
  frontier: RevocationFrontier | undefined,
  options: NodeRuntimeAdapterOptions | undefined
): { nowTx: number; nowUtcMs: number } {
  const parsedTx =
    ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))
      ? Number(ctx.txTime)
      : undefined;
  const nowTx = parsedTx ?? frontier?.issued_at_tx ?? 0;
  const nowUtcMs =
    ctx?.utcNowMs !== undefined && Number.isFinite(ctx.utcNowMs)
      ? ctx.utcNowMs
      : frontier?.issued_at_utc_ms ?? options?.nowMs?.() ?? 0;
  return { nowTx, nowUtcMs };
}

function extractPreservedCapChain(
  preservedExtensions: unknown
): CapabilityToken[] | undefined {
  if (!preservedExtensions || typeof preservedExtensions !== 'object') {
    return undefined;
  }
  const bag = preservedExtensions as Record<string, unknown>;
  if (Array.isArray(bag.cap_token_chain)) {
    return bag.cap_token_chain as unknown as CapabilityToken[];
  }
  return undefined;
}

/**
 * Verifies OC-CAP-PLAT-NODE-* capability authorization via S01::VerifyCapability
 * when trust anchors or capability tokens are supplied or enforcement is enabled.
 */
export function authorizeNodeRuntimeCapability(params: {
  requiredAction: NodeRuntimeCapabilityAction;
  ctx?: NodeContractExecutionContext;
  preservedExtensions?: unknown;
  options?: NodeRuntimeAdapterOptions;
}): PrincipalId | null {
  const { requiredAction, ctx, preservedExtensions, options } = params;

  const capTokenChain =
    ctx?.cap_token_chain ??
    extractPreservedCapChain(preservedExtensions) ??
    options?.capTokenChain;

  const rootKeySet: RootKeySet | undefined =
    ctx?.root_key_set ??
    (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet);

  const revocationFrontier: RevocationFrontier | undefined =
    ctx?.revocation_frontier ??
    (options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier);

  const mustVerify =
    options?.requireCapabilityVerification === true ||
    capTokenChain !== undefined ||
    rootKeySet !== undefined;

  if (!mustVerify) {
    return null;
  }

  if (!Array.isArray(capTokenChain) || capTokenChain.length === 0) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
      `Missing CapabilityToken chain for required action "${requiredAction}"`
    );
  }

  const requiredLatticeScope: LatticeScopeDescriptor =
    ctx?.required_lattice_scope ??
    options?.requiredLatticeScope ??
    GLOBAL_LATTICE_SCOPE;

  const requiredResourceScope: ResourceScopeDescriptor =
    ctx?.required_resource_scope ??
    options?.requiredResourceScope ??
    DEFAULT_S19_RESOURCE_SCOPE;

  const { nowTx, nowUtcMs } = resolveTimestamps(ctx, revocationFrontier, options);

  if (rootKeySet !== undefined || options?.requireCapabilityVerification === true) {
    if (!rootKeySet || !revocationFrontier) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
        'Both RootKeySet and RevocationFrontier are required for S01 VerifyCapability'
      );
    }

    try {
      const result = VerifyCapability(
        {
          token_chain: capTokenChain,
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
      throwNodeRuntimeError('E_PLAT_NODE_UNAUTHORIZED_CAPABILITY', msg);
    }
  }

  // Structural + dual-clock + scope fallback when a token chain was supplied without RootKeySet
  const leaf = capTokenChain[capTokenChain.length - 1];
  if (!leaf || typeof leaf !== 'object' || !leaf.token_id || !leaf.subject) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
      `Malformed CapabilityToken for action "${requiredAction}"`
    );
  }

  try {
    const actions = validateActionList(leaf.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!actions.includes(requiredAction)) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${leaf.token_id}" lacks required action "${requiredAction}"`
      );
    }
    if (
      !Number.isFinite(leaf.not_before_tx) ||
      !Number.isFinite(leaf.not_after_tx) ||
      nowTx < leaf.not_before_tx ||
      nowTx > leaf.not_after_tx ||
      !Number.isFinite(leaf.not_before_utc_ms) ||
      !Number.isFinite(leaf.not_after_utc_ms) ||
      nowUtcMs < leaf.not_before_utc_ms ||
      nowUtcMs > leaf.not_after_utc_ms
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${leaf.token_id}" is outside dual-clock validity window`
      );
    }
    if (!isLatticeScopeRefinedBy(requiredLatticeScope, leaf.lattice_scope)) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${leaf.token_id}" lattice_scope does not cover required scope`
      );
    }
    if (
      !leaf.resource_scope ||
      !isResourceScopeRefinedBy(
        requiredResourceScope,
        leaf.resource_scope,
        'E_TCB_CAPABILITY_DENIED'
      )
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${leaf.token_id}" resource_scope does not cover S19`
      );
    }
    return leaf.subject;
  } catch (err) {
    if (
      err instanceof Error &&
      err.message.startsWith('[E_PLAT_NODE_UNAUTHORIZED_CAPABILITY]')
    ) {
      throw err;
    }
    const msg = err instanceof Error ? err.message : String(err);
    throwNodeRuntimeError('E_PLAT_NODE_UNAUTHORIZED_CAPABILITY', msg);
  }
}

/**
 * Resolves and validates S14 ExtensionRegistry bindings for all extension IDs
 * configured on a Node worker host boot request.
 */
export function resolveAndVerifyS14Extensions(params: {
  extensionRegistry: ExtensionRegistry;
  extensionIds: readonly string[];
  epochId: number;
  ctx?: NodeContractExecutionContext;
  options?: NodeRuntimeAdapterOptions;
}): ExtensionBindingRecord[] {
  const { extensionRegistry, extensionIds, epochId, ctx, options } = params;
  const resolved: ExtensionBindingRecord[] = [];

  if (extensionIds.length === 0) {
    return resolved;
  }

  const rootKeySet =
    ctx?.root_key_set ??
    (options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet);
  const revocationFrontier =
    ctx?.revocation_frontier ??
    (options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier);
  const s14Chain = options?.s14CapTokenChain ?? ctx?.cap_token_chain ?? options?.capTokenChain;

  if (!rootKeySet || !revocationFrontier || !s14Chain || s14Chain.length === 0) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      'S14 extensionRegistry binding requires rootKeySet, revocationFrontier, and s14CapTokenChain'
    );
  }

  const { nowTx, nowUtcMs } = resolveTimestamps(ctx, revocationFrontier, options);
  const hostSemver = options?.hostContractSemver ?? NODE_RUNTIME_CONTRACT_SEMVER;
  const defaultFamily: ExtensionFamily =
    options?.defaultExtensionFamily ?? 'OC-REG-PROTOCOL-TRANSPORT';

  for (const extId of extensionIds) {
    const family: ExtensionFamily =
      options?.extensionFamiliesById?.[extId] ?? defaultFamily;

    try {
      assertValidExtensionFamily(family);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwNodeRuntimeError('E_PLAT_NODE_WORKER_BOOT_FAILED', msg);
    }

    let binding: ExtensionBindingRecord;
    try {
      binding = extensionRegistry.ResolveActiveExtension(
        {
          family,
          extension_id: extId,
          requested_epoch: epochId,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          cap_token_chain: s14Chain,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        `S14 extension resolution failed for "${extId}" (epoch ${epochId}): ${msg}`
      );
    }

    if (binding.status === 'DRAINING') {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `S14 extension "${extId}" epoch ${binding.active_epoch} is currently DRAINING`
      );
    }
    if (binding.status !== 'ACTIVE') {
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        `S14 extension "${extId}" epoch ${binding.active_epoch} is "${binding.status}", expected "ACTIVE"`
      );
    }
    if (binding.active_epoch !== epochId) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `Requested epoch ${epochId} conflicts with S14 resolved epoch ${binding.active_epoch} for "${extId}"`
      );
    }

    try {
      const parsed = parseSemver(binding.manifest.semver);
      const compat = checkExtensionCompatibilityImpl({
        manifest: binding.manifest,
        host_contract_semver: hostSemver,
        previous_major_version: parsed.major,
        capability_ceiling: [...binding.manifest.declared_capabilities],
      });
      if (!compat.compatible) {
        throwNodeRuntimeError(
          'E_PLAT_NODE_WORKER_BOOT_FAILED',
          `S14 compatibility check failed for "${extId}": ${compat.reason_code ?? 'incompatible'}`
        );
      }
    } catch (err) {
      if (
        err instanceof Error &&
        err.message.startsWith('[E_PLAT_NODE_WORKER_BOOT_FAILED]')
      ) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwNodeRuntimeError('E_PLAT_NODE_WORKER_BOOT_FAILED', msg);
    }

    resolved.push(binding);
  }

  return resolved;
}
