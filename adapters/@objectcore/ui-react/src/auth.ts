import type {
  ContractExecutionContext,
  ReactSlotBindingMap,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  LatticeScopeDescriptor,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import { validateActionList, VerifyCapability } from '@objectcore/tcb-kernel';
import { isPlainObject } from './canonical.js';
import {
  throwReactUiError,
  type ReactUiAdapterOptions,
  type ReactUiExecutionContext,
} from './types.js';

export const OC_CAP_PLAT_UI_REGISTER = 'OC-CAP-PLAT-UI-REGISTER';

const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const DEFAULT_S19_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S19'] },
  node_prefixes: ['/subsystems/s19'],
  max_blast_radius_tier: 'LOW',
};

function resolveTokenChain(
  ctx?: ReactUiExecutionContext,
  options?: ReactUiAdapterOptions
): CapabilityToken[] | undefined {
  if (ctx?.capTokenChain !== undefined) {
    return [...ctx.capTokenChain];
  }
  if (ctx?.capToken !== undefined) {
    return [ctx.capToken];
  }
  if (options?.capTokenChain !== undefined) {
    return [...options.capTokenChain];
  }
  if (options?.capToken !== undefined) {
    return [options.capToken];
  }
  return undefined;
}

function resolveGrantedCapabilities(
  ctx?: ReactUiExecutionContext,
  options?: ReactUiAdapterOptions
): readonly string[] | undefined {
  if (ctx?.capabilities !== undefined) {
    return ctx.capabilities;
  }
  if (ctx?.grantedCapabilities !== undefined) {
    return ctx.grantedCapabilities;
  }
  if (options?.grantedCapabilities !== undefined) {
    return options.grantedCapabilities;
  }
  return undefined;
}

function resolveEvalTimes(
  ctx?: ContractExecutionContext,
  frontier?: RevocationFrontier
): { nowTx: number; nowUtcMs: number } {
  const nowTx =
    ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))
      ? Number(ctx.txTime)
      : (frontier?.issued_at_tx ?? 0);
  const nowUtcMs =
    ctx?.utcNowMs !== undefined && Number.isFinite(ctx.utcNowMs)
      ? ctx.utcNowMs
      : (frontier?.issued_at_utc_ms ?? 0);
  return { nowTx, nowUtcMs };
}

function assertTokenChainHasAction(
  chain: readonly CapabilityToken[],
  requiredAction: string,
  ctx?: ContractExecutionContext
): void {
  if (chain.length === 0) {
    throwReactUiError(
      'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
      `Empty capability token chain; ${requiredAction} is required.`
    );
  }
  const hasCtxTx =
    ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime));
  const ctxTx = hasCtxTx ? Number(ctx?.txTime) : 0;
  const hasCtxUtc =
    ctx?.utcNowMs !== undefined && Number.isFinite(ctx.utcNowMs);
  const ctxUtc = hasCtxUtc ? (ctx?.utcNowMs ?? 0) : 0;

  for (const token of chain) {
    if (!isPlainObject(token)) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        'Malformed CapabilityToken in token chain.'
      );
    }
    if (typeof token.token_id !== 'string' || token.token_id.length === 0) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken missing non-empty token_id.'
      );
    }
    if (
      !isPlainObject(token.signature) ||
      typeof token.signature.signature_hex !== 'string' ||
      token.signature.signature_hex.length === 0
    ) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        'CapabilityToken missing signature envelope.'
      );
    }
    let actions: string[];
    try {
      actions = validateActionList(token.actions, 'E_TCB_CAPABILITY_DENIED');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `Invalid capability action list: ${msg}`
      );
    }
    if (!actions.includes(requiredAction)) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${token.token_id}" lacks required action ${requiredAction}.`
      );
    }
    if (
      hasCtxTx &&
      (ctxTx < token.not_before_tx || ctxTx > token.not_after_tx)
    ) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${token.token_id}" is outside valid transaction window.`
      );
    }
    if (
      hasCtxUtc &&
      (ctxUtc < token.not_before_utc_ms || ctxUtc > token.not_after_utc_ms)
    ) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${token.token_id}" is outside valid UTC time window.`
      );
    }
  }
}

/**
 * Verifies OC-CAP-PLAT-UI-REGISTER authorization for BindReactSurfaceRegistry.
 * Supports full S01 VerifyCapability cryptographic verification when RootKeySet +
 * RevocationFrontier are provided, action-list checks when standalone tokens or
 * capability lists are provided, and fail-closed requireCapability mode.
 */
export function authorizeRegisterCapability(
  input: ReactSlotBindingMap,
  ctx?: ContractExecutionContext,
  options?: ReactUiAdapterOptions
): void {
  const extCtx = ctx as ReactUiExecutionContext | undefined;

  if (options?.authorizeRegister) {
    let allowed = false;
    try {
      allowed = options.authorizeRegister(input, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `Authorization hook rejected ${OC_CAP_PLAT_UI_REGISTER}: ${msg}`
      );
    }
    if (!allowed) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `Caller lacks ${OC_CAP_PLAT_UI_REGISTER} capability.`
      );
    }
  }

  const tokenChain = resolveTokenChain(extCtx, options);
  const rootKeySet: RootKeySet | undefined =
    extCtx?.rootKeySet ?? options?.rootKeySet;
  const revocationFrontier: RevocationFrontier | undefined =
    extCtx?.revocationFrontier ?? options?.revocationFrontier;

  if (tokenChain !== undefined) {
    if (rootKeySet !== undefined && revocationFrontier !== undefined) {
      const { nowTx, nowUtcMs } = resolveEvalTimes(ctx, revocationFrontier);
      try {
        const result = VerifyCapability(
          {
            token_chain: tokenChain,
            required_action: OC_CAP_PLAT_UI_REGISTER,
            required_lattice_scope:
              extCtx?.requiredLatticeScope ??
              options?.requiredLatticeScope ??
              GLOBAL_LATTICE_SCOPE,
            required_resource_scope:
              extCtx?.requiredResourceScope ??
              options?.requiredResourceScope ??
              DEFAULT_S19_RESOURCE_SCOPE,
            root_key_set: rootKeySet,
            revocation_frontier: revocationFrontier,
            now_tx: nowTx,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
        if (!result.authorized) {
          throwReactUiError(
            'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
            `Caller lacks ${OC_CAP_PLAT_UI_REGISTER} capability.`
          );
        }
      } catch (err) {
        if (
          err instanceof Error &&
          err.message.startsWith('[E_PLAT_REACT_UNAUTHORIZED_CAPABILITY]')
        ) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwReactUiError(
          'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
          `Capability verification failed for ${OC_CAP_PLAT_UI_REGISTER}: ${msg}`
        );
      }
      return;
    }

    assertTokenChainHasAction(tokenChain, OC_CAP_PLAT_UI_REGISTER, ctx);
    return;
  }

  const grantedCaps = resolveGrantedCapabilities(extCtx, options);
  if (grantedCaps !== undefined) {
    if (!Array.isArray(grantedCaps) || !grantedCaps.includes(OC_CAP_PLAT_UI_REGISTER)) {
      throwReactUiError(
        'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
        `Caller lacks ${OC_CAP_PLAT_UI_REGISTER} capability.`
      );
    }
    return;
  }

  if (options?.requireCapability === true && !options?.authorizeRegister) {
    throwReactUiError(
      'E_PLAT_REACT_UNAUTHORIZED_CAPABILITY',
      `Caller lacks ${OC_CAP_PLAT_UI_REGISTER} capability (no capability proof supplied).`
    );
  }
}
