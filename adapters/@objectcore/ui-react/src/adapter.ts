import { compareUtf16, deepClone } from '@objectcore/extension-registry';
import type {
  ContractExecutionContext,
  PlatformReactHydrationMismatchEvent,
  ReactClientHydrationRequest,
  ReactHydrationBindingResult,
  ReactRenderRequest,
  ReactServerProjectionDescriptor,
  ReactSlotBindingMap,
  ReactSlotRegistryReceipt,
} from '@objectcore/protocol-contracts';
import { isValidHex64 } from '@objectcore/tcb-kernel';
import { authorizeRegisterCapability } from './auth.js';
import { cloneAndFreeze, isPlainObject } from './canonical.js';
import {
  projectReactServerTreePure,
  validateAndNormalizeBindingMap,
} from './projection.js';
import {
  throwReactUiError,
  type ProjectedReactServerTree,
  type ReactUiAdapter,
  type ReactUiAdapterOptions,
  type StoredReactRegistry,
} from './types.js';

/**
 * Instantiates the S19 React UI Micro-Adapter implementing OC-CTR-PLAT-003.
 * Pure projection mapping compiled S06::HumanExperienceIR into declarative
 * React Server Component and selective client hydration island descriptors
 * without mutating core state (INV-PLAT-001, INV-PLAT-002, INV-PLAT-005, INV-PLAT-006).
 */
export function createReactUiAdapter(
  options?: ReactUiAdapterOptions
): ReactUiAdapter {
  const registries = new Map<string, StoredReactRegistry>();
  const events: PlatformReactHydrationMismatchEvent[] = [];

  if (options?.initialRegistries) {
    for (const initialMap of options.initialRegistries) {
      const normalized = validateAndNormalizeBindingMap(initialMap);
      registries.set(normalized.bindingMap.registry_id, normalized);
    }
  }

  function emitMismatchEvent(
    islandId: string,
    expectedDigestHex: string,
    actualDigestHex: string
  ): void {
    const evt: PlatformReactHydrationMismatchEvent = cloneAndFreeze({
      event_id: 'OC-EVT-PLAT-REACT-HYDRATION-MISMATCH',
      emission_guarantee: 'best-effort-telemetry',
      payload: {
        island_id: islandId,
        expected_digest_hex: expectedDigestHex,
        actual_digest_hex: actualDigestHex,
      },
    });
    events.push(evt);
    if (options?.onEvent) {
      try {
        options.onEvent(evt);
      } catch {
        // emission_guarantee is best-effort-telemetry
      }
    }
  }

  function resolveRegistryOrThrow(registryId: unknown): StoredReactRegistry {
    if (typeof registryId !== 'string' || registryId.trim().length === 0) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        'ReactRenderRequest.registry_id must be a non-empty string.'
      );
    }
    const stored = registries.get(registryId.trim());
    if (!stored) {
      throwReactUiError(
        'E_PLAT_REACT_UNREGISTERED_SLOT',
        `React slot registry "${registryId.trim()}" is not registered.`
      );
    }
    return stored;
  }

  function BindReactSurfaceRegistry(
    input: ReactSlotBindingMap,
    ctx?: ContractExecutionContext
  ): ReactSlotRegistryReceipt {
    authorizeRegisterCapability(input, ctx, options);
    const stored = validateAndNormalizeBindingMap(input);
    registries.set(stored.bindingMap.registry_id, stored);

    return {
      registry_id: stored.bindingMap.registry_id,
      bound_count: stored.bindingMap.bindings.length,
      registry_digest_hex: stored.digestHex,
    };
  }

  function projectServerTree(
    input: ReactRenderRequest
  ): ProjectedReactServerTree {
    if (!isPlainObject(input)) {
      throwReactUiError(
        'E_PLAT_REACT_IR_VERSION_UNSUPPORTED',
        'ReactRenderRequest must be a plain object.'
      );
    }
    const stored = resolveRegistryOrThrow(input.registry_id);
    return projectReactServerTreePure(input, stored, {
      supportedMajorVersions: options?.supportedMajorVersions,
      verifyHumanIrDigest: options?.verifyHumanIrDigest,
    });
  }

  function RenderReactServerTree(
    input: ReactRenderRequest,
    _ctx?: ContractExecutionContext
  ): ReactServerProjectionDescriptor {
    return projectServerTree(input).descriptor;
  }

  function HydrateReactClientSlot(
    input: ReactClientHydrationRequest,
    _ctx?: ContractExecutionContext
  ): ReactHydrationBindingResult {
    if (!isPlainObject(input)) {
      throwReactUiError(
        'E_PLAT_REACT_HYDRATION_DIGEST_MISMATCH',
        'ReactClientHydrationRequest must be a plain object.'
      );
    }
    if (typeof input.island_id !== 'string' || input.island_id.trim().length === 0) {
      throwReactUiError(
        'E_PLAT_REACT_HYDRATION_DIGEST_MISMATCH',
        'ReactClientHydrationRequest.island_id must be a non-empty string.'
      );
    }
    const islandId = input.island_id.trim();

    if (!isValidHex64(input.ssr_tree_digest_hex)) {
      throwReactUiError(
        'E_PLAT_REACT_HYDRATION_DIGEST_MISMATCH',
        `Invalid ssr_tree_digest_hex for island "${islandId}": expected 64-char lowercase hex.`
      );
    }

    if (
      !isValidHex64(input.client_tree_digest_hex) ||
      input.client_tree_digest_hex !== input.ssr_tree_digest_hex
    ) {
      const actualHex =
        typeof input.client_tree_digest_hex === 'string'
          ? input.client_tree_digest_hex
          : String(input.client_tree_digest_hex);
      emitMismatchEvent(islandId, input.ssr_tree_digest_hex, actualHex);
      throwReactUiError(
        'E_PLAT_REACT_HYDRATION_DIGEST_MISMATCH',
        `Hydration digest mismatch for island "${islandId}": expected ${input.ssr_tree_digest_hex}, got ${actualHex}.`
      );
    }

    return {
      island_id: islandId,
      hydrated: true,
      digest_matched: true,
    };
  }

  function getBoundRegistry(registryId: string): ReactSlotBindingMap | undefined {
    const stored = registries.get(registryId);
    return stored ? deepClone(stored.bindingMap) : undefined;
  }

  function listRegistryIds(): readonly string[] {
    return Object.freeze([...registries.keys()].sort(compareUtf16));
  }

  function getEvents(): readonly PlatformReactHydrationMismatchEvent[] {
    return deepClone(events);
  }

  return {
    BindReactSurfaceRegistry,
    RenderReactServerTree,
    HydrateReactClientSlot,
    projectServerTree,
    getBoundRegistry,
    listRegistryIds,
    getEvents,
  };
}
