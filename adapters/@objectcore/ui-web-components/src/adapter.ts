import {
  ContractError,
  elideOcCtrPlat004Defaults,
  type ContractExecutionContext,
  type CustomElementRegistryReceipt,
  type CustomElementSlotDefinition,
  type DeclarativeShadowTree,
  type OcCtrPlat004Contract,
  type PlatformWebComponentRenderedEvent,
  type ShadowSurfaceRenderRequest,
  type SurfaceTelemetryEnvelope,
  type SurfaceTelemetryHookRequest,
} from '@objectcore/protocol-contracts';
import type { CapabilityToken } from '@objectcore/tcb-contracts';
import {
  computeSha256Hex,
  containsPotentialPii,
  validateCustomElementTag,
} from './canonical.js';
import {
  compileDeclarativeShadowSurface,
  type CompiledDeclarativeShadowDocument,
  type RegisteredElementSlot,
} from './shadow-dom-compiler.js';

/**
 * Extended execution context optionally carrying capability proof metadata.
 */
export interface WebComponentsExecutionContext extends ContractExecutionContext {
  readonly capToken?: CapabilityToken;
  readonly grantedCapabilities?: readonly string[];
}

/**
 * Configuration options for creating the S19 Web Components UI adapter.
 */
export interface WebComponentsUiAdapterOptions {
  readonly authorizedCapabilities?: readonly string[] | ReadonlySet<string>;
  readonly capabilityVerifier?: (
    requiredAction: string,
    ctx?: WebComponentsExecutionContext
  ) => boolean;
  readonly onRenderedEvent?: (event: PlatformWebComponentRenderedEvent) => void;
  readonly initialSlots?: readonly CustomElementSlotDefinition[];
}

/**
 * S19 Web Components UI Micro-Adapter interface implementing OC-CTR-PLAT-004
 * plus Declarative Shadow DOM document compilation and slot inspection helpers.
 */
export interface WebComponentsUiAdapter extends OcCtrPlat004Contract {
  DefineCustomElementSlot(
    input: CustomElementSlotDefinition,
    ctx?: WebComponentsExecutionContext
  ): CustomElementRegistryReceipt;
  RenderDeclarativeShadowSurface(
    input: ShadowSurfaceRenderRequest,
    ctx?: WebComponentsExecutionContext
  ): DeclarativeShadowTree;
  EmitWebComponentTelemetryHook(
    input: SurfaceTelemetryHookRequest,
    ctx?: WebComponentsExecutionContext
  ): SurfaceTelemetryEnvelope;
  compileDeclarativeShadowDocument(
    input: ShadowSurfaceRenderRequest
  ): CompiledDeclarativeShadowDocument;
  getRegisteredSlot(tagOrIntent: string): RegisteredElementSlot | undefined;
  listRegisteredSlots(): RegisteredElementSlot[];
}

function assertCapability(
  requiredAction: string,
  options: WebComponentsUiAdapterOptions | undefined,
  ctx: WebComponentsExecutionContext | undefined
): void {
  if (options?.capabilityVerifier) {
    const ok = options.capabilityVerifier(requiredAction, ctx);
    if (!ok) {
      throw new ContractError(
        'E_PLAT_WC_UNAUTHORIZED_CAPABILITY',
        `Capability verifier denied required capability "${requiredAction}".`
      );
    }
  }
  if (ctx?.capToken) {
    const token = ctx.capToken;
    if (!Array.isArray(token.actions) || !token.actions.includes(requiredAction)) {
      throw new ContractError(
        'E_PLAT_WC_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${token.token_id}" lacks required action "${requiredAction}".`
      );
    }
    if (
      ctx.utcNowMs !== undefined &&
      (ctx.utcNowMs < token.not_before_utc_ms || ctx.utcNowMs > token.not_after_utc_ms)
    ) {
      throw new ContractError(
        'E_PLAT_WC_UNAUTHORIZED_CAPABILITY',
        `CapabilityToken "${token.token_id}" is outside its valid UTC time window.`
      );
    }
  }
  if (ctx?.grantedCapabilities && !ctx.grantedCapabilities.includes(requiredAction)) {
    throw new ContractError(
      'E_PLAT_WC_UNAUTHORIZED_CAPABILITY',
      `Execution context grantedCapabilities lacks "${requiredAction}".`
    );
  }
  if (options?.authorizedCapabilities) {
    const allowed =
      options.authorizedCapabilities instanceof Set
        ? options.authorizedCapabilities
        : new Set(options.authorizedCapabilities);
    if (!allowed.has(requiredAction)) {
      throw new ContractError(
        'E_PLAT_WC_UNAUTHORIZED_CAPABILITY',
        `Adapter authorizedCapabilities lacks "${requiredAction}".`
      );
    }
  }
}

function registerSlotInternal(
  input: CustomElementSlotDefinition,
  slotsByIntent: Map<string, RegisteredElementSlot>,
  slotsByTag: Map<string, RegisteredElementSlot>
): CustomElementRegistryReceipt {
  const tagName = validateCustomElementTag(input.tag_name);
  if (typeof input.component_intent !== 'string' || input.component_intent.trim().length === 0) {
    throw new ContractError(
      'E_PLAT_WC_INVALID_ELEMENT_TAG',
      'CustomElementSlotDefinition.component_intent must be a non-empty string.'
    );
  }
  if (input.shadow_mode !== 'OPEN' && input.shadow_mode !== 'CLOSED') {
    throw new ContractError(
      'E_PLAT_WC_SHADOW_TREE_INVALID',
      `Invalid shadow_mode "${String(input.shadow_mode)}". Expected "OPEN" or "CLOSED".`
    );
  }
  if (typeof input.form_associated !== 'boolean') {
    throw new ContractError(
      'E_PLAT_WC_SHADOW_TREE_INVALID',
      'CustomElementSlotDefinition.form_associated must be a boolean.'
    );
  }

  const canonicalSlot = elideOcCtrPlat004Defaults(
    'CustomElementSlotDefinition',
    input as unknown as Record<string, unknown>
  );
  const registryDigestHex = computeSha256Hex(canonicalSlot);

  const entry: RegisteredElementSlot = {
    tag_name: tagName,
    component_intent: input.component_intent.trim(),
    shadow_mode: input.shadow_mode,
    form_associated: input.form_associated,
    registry_digest_hex: registryDigestHex,
  };

  slotsByIntent.set(entry.component_intent, entry);
  slotsByTag.set(entry.tag_name, entry);

  return {
    tag_name: tagName,
    registry_digest_hex: registryDigestHex,
  };
}

/**
 * Creates an OC-CTR-PLAT-004 Web Components UI micro-adapter instance.
 */
export function createWebComponentsUiAdapter(
  options?: WebComponentsUiAdapterOptions
): WebComponentsUiAdapter {
  const slotsByIntent = new Map<string, RegisteredElementSlot>();
  const slotsByTag = new Map<string, RegisteredElementSlot>();

  if (options?.initialSlots) {
    for (const slot of options.initialSlots) {
      registerSlotInternal(slot, slotsByIntent, slotsByTag);
    }
  }

  return {
    DefineCustomElementSlot(
      input: CustomElementSlotDefinition,
      ctx?: WebComponentsExecutionContext
    ): CustomElementRegistryReceipt {
      assertCapability('OC-CAP-PLAT-WC-REGISTER', options, ctx);
      return registerSlotInternal(input, slotsByIntent, slotsByTag);
    },

    RenderDeclarativeShadowSurface(
      input: ShadowSurfaceRenderRequest,
      _ctx?: WebComponentsExecutionContext
    ): DeclarativeShadowTree {
      const compiled = compileDeclarativeShadowSurface(input, slotsByIntent);
      if (options?.onRenderedEvent) {
        try {
          options.onRenderedEvent({
            event_id: 'OC-EVT-PLAT-WC-RENDERED',
            emission_guarantee: 'best-effort-telemetry',
            payload: compiled.tree,
          });
        } catch {
          // best-effort-telemetry must never fail surface rendering
        }
      }
      return compiled.tree;
    },

    EmitWebComponentTelemetryHook(
      input: SurfaceTelemetryHookRequest,
      ctx?: WebComponentsExecutionContext
    ): SurfaceTelemetryEnvelope {
      assertCapability('OC-CAP-PLAT-WC-TELEMETRY', options, ctx);

      if (input.pii_scrubbed !== true) {
        throw new ContractError(
          'E_PLAT_WC_TELEMETRY_PII_REJECTED',
          'Web Component telemetry rejected: pii_scrubbed must be strictly true.'
        );
      }

      const tagName = validateCustomElementTag(input.tag_name);
      if (typeof input.event_kind !== 'string' || input.event_kind.trim().length === 0) {
        throw new ContractError(
          'E_PLAT_WC_SHADOW_TREE_INVALID',
          'SurfaceTelemetryHookRequest.event_kind must be a non-empty string.'
        );
      }
      if (containsPotentialPii(tagName) || containsPotentialPii(input.event_kind)) {
        throw new ContractError(
          'E_PLAT_WC_TELEMETRY_PII_REJECTED',
          'Web Component telemetry rejected: potential PII detected in telemetry fields.'
        );
      }
      if (typeof input.duration_ms !== 'number' || !Number.isFinite(input.duration_ms) || input.duration_ms < 0) {
        throw new ContractError(
          'E_PLAT_WC_SHADOW_TREE_INVALID',
          `SurfaceTelemetryHookRequest.duration_ms must be a finite non-negative number, got ${String(input.duration_ms)}.`
        );
      }

      const eventKind = input.event_kind.trim();
      const digestHex = computeSha256Hex({
        tag_name: tagName,
        event_kind: eventKind,
        duration_ms: input.duration_ms,
        pii_scrubbed: true,
        tx_time: ctx?.txTime ?? null,
      });

      return {
        envelope_id: `env-${digestHex.slice(0, 24)}`,
        tag_name: tagName,
        event_kind: eventKind,
        duration_ms: input.duration_ms,
      };
    },

    compileDeclarativeShadowDocument(
      input: ShadowSurfaceRenderRequest
    ): CompiledDeclarativeShadowDocument {
      return compileDeclarativeShadowSurface(input, slotsByIntent);
    },

    getRegisteredSlot(tagOrIntent: string): RegisteredElementSlot | undefined {
      return slotsByTag.get(tagOrIntent) ?? slotsByIntent.get(tagOrIntent);
    },

    listRegisteredSlots(): RegisteredElementSlot[] {
      return [...slotsByTag.values()].sort((a, b) => a.tag_name.localeCompare(b.tag_name));
    },
  };
}
