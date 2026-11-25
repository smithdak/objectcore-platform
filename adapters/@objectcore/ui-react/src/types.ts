import type {
  DesignTokenBinding,
  SemanticLandmarkNode,
  VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import {
  ContractError,
  type ClaimDisclosureNode,
  type ContractExecutionContext,
  type HumanAffordanceSpec,
  type HumanExperienceIR,
  type OcCtrPlat003Contract,
  type OcCtrPlat003ErrorCode,
  type PlatformReactHydrationMismatchEvent,
  type ReactClientHydrationRequest,
  type ReactHydrationBindingResult,
  type ReactHydrationIslandSpec,
  type ReactRenderRequest,
  type ReactServerProjectionDescriptor,
  type ReactSlotBindingEntry,
  type ReactSlotBindingMap,
  type ReactSlotRegistryReceipt,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';

export type ReactUiAdapterErrorCode = OcCtrPlat003ErrorCode;

/** Throws a typed S19 OC-CTR-PLAT-003 ContractError (non-retryable by default). */
export function throwReactUiError(
  code: ReactUiAdapterErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

/**
 * Optional capability-carrying execution context for BindReactSurfaceRegistry.
 * Extends ContractExecutionContext without altering wire DTO shapes.
 */
export interface ReactUiExecutionContext extends ContractExecutionContext {
  readonly capToken?: CapabilityToken;
  readonly capTokenChain?: readonly CapabilityToken[];
  readonly capabilities?: readonly string[];
  readonly grantedCapabilities?: readonly string[];
  readonly rootKeySet?: RootKeySet;
  readonly revocationFrontier?: RevocationFrontier;
  readonly requiredLatticeScope?: LatticeScopeDescriptor;
  readonly requiredResourceScope?: ResourceScopeDescriptor;
}

/** Configuration options for createReactUiAdapter(). */
export interface ReactUiAdapterOptions {
  /** Default capability token checked on BindReactSurfaceRegistry (OC-CAP-PLAT-UI-REGISTER). */
  readonly capToken?: CapabilityToken;
  /** Default capability token chain checked on BindReactSurfaceRegistry. */
  readonly capTokenChain?: readonly CapabilityToken[];
  /** Optional explicit capability action list used when no S01 CapabilityToken is supplied. */
  readonly grantedCapabilities?: readonly string[];
  /** When true, BindReactSurfaceRegistry fails closed unless explicit capability proof is supplied. */
  readonly requireCapability?: boolean;
  /** S01 RootKeySet used when verifying CapabilityToken chains via VerifyCapability. */
  readonly rootKeySet?: RootKeySet;
  /** S01 RevocationFrontier used when verifying CapabilityToken chains via VerifyCapability. */
  readonly revocationFrontier?: RevocationFrontier;
  /** Optional lattice scope override for capability verification (defaults to ALL). */
  readonly requiredLatticeScope?: LatticeScopeDescriptor;
  /** Optional resource scope override for capability verification (defaults to S19 LOW). */
  readonly requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional custom authorization predicate evaluated on BindReactSurfaceRegistry. */
  readonly authorizeRegister?: (
    input: ReactSlotBindingMap,
    ctx?: ContractExecutionContext
  ) => boolean;
  /** When true, recomputes and verifies human_ir.human_ir_digest using S06 canonical digest rules. */
  readonly verifyHumanIrDigest?: boolean;
  /** Supported HumanExperienceIR major schema versions (defaults to [1]). */
  readonly supportedMajorVersions?: readonly number[];
  /** Optional pre-bound slot registries validated & stored on adapter instantiation. */
  readonly initialRegistries?: readonly ReactSlotBindingMap[];
  /** Optional listener invoked synchronously (best-effort) on hydration mismatch telemetry events. */
  readonly onEvent?: (event: PlatformReactHydrationMismatchEvent) => void;
}

export type ReactNodeRenderMode = 'RSC' | 'CLIENT_ISLAND';

/** Pure declarative React Server Component / client island node descriptor. */
export interface ReactProjectedNodeDescriptor {
  readonly component_id: string;
  readonly component_intent: string;
  readonly react_module_ref: string;
  readonly render_mode: ReactNodeRenderMode;
  readonly a11y_role: string;
  readonly aria_attributes: Readonly<Record<string, string | number | boolean>>;
  readonly props: Readonly<Record<string, unknown>>;
  readonly slot_children: readonly string[];
  readonly token_bindings: readonly DesignTokenBinding[];
  readonly affordances: readonly HumanAffordanceSpec[];
  readonly claim_disclosures: readonly ClaimDisclosureNode[];
  readonly island_spec: ReactHydrationIslandSpec | null;
}

/** Verification summary confirming 100% WCAG/ARIA attribute preservation (INV-PLAT-005). */
export interface ReactA11yPreservationSnapshot {
  readonly conformance_level: VerifiableArtifactIR['conformance_level'];
  readonly landmark_count: number;
  readonly affordance_count: number;
  readonly preserved_aria_attribute_count: number;
  readonly landmarks: readonly SemanticLandmarkNode[];
  readonly all_attributes_preserved: boolean;
}

/** Complete pure RSC + selective client hydration projection produced from HumanExperienceIR. */
export interface ProjectedReactServerTree {
  readonly descriptor: ReactServerProjectionDescriptor;
  readonly registry_id: string;
  readonly registry_digest_hex: string;
  readonly ir_version: string;
  readonly locale: string;
  readonly experience_id: string;
  readonly tx_commit_hash: HumanExperienceIR['tx_commit_hash'];
  readonly target_coord: HumanExperienceIR['target_coord'];
  readonly human_ir_digest: ContentDigest;
  readonly root_nodes: readonly ReactProjectedNodeDescriptor[];
  readonly unmatched_affordances: readonly HumanAffordanceSpec[];
  readonly a11y_snapshot: ReactA11yPreservationSnapshot;
}

export interface StoredReactRegistry {
  readonly bindingMap: ReactSlotBindingMap;
  readonly byIntent: ReadonlyMap<string, ReactSlotBindingEntry>;
  readonly digestHex: string;
  readonly parsedVersion: {
    readonly raw: string;
    readonly major: number;
    readonly minor: number;
    readonly patch: number;
  };
}

/** Public contract surface exposed by createReactUiAdapter(). */
export interface ReactUiAdapter extends OcCtrPlat003Contract {
  BindReactSurfaceRegistry(
    input: ReactSlotBindingMap,
    ctx?: ContractExecutionContext
  ): ReactSlotRegistryReceipt;
  RenderReactServerTree(
    input: ReactRenderRequest,
    ctx?: ContractExecutionContext
  ): ReactServerProjectionDescriptor;
  HydrateReactClientSlot(
    input: ReactClientHydrationRequest,
    ctx?: ContractExecutionContext
  ): ReactHydrationBindingResult;
  /** Projects full declarative RSC tree + hydration island descriptors without mutating core state. */
  projectServerTree(input: ReactRenderRequest): ProjectedReactServerTree;
  /** Returns an immutable snapshot of a bound ReactSlotBindingMap if registered. */
  getBoundRegistry(registryId: string): ReactSlotBindingMap | undefined;
  /** Lists all bound registry IDs in deterministic UTF-16 order. */
  listRegistryIds(): readonly string[];
  /** Returns all best-effort telemetry events emitted by this adapter instance. */
  getEvents(): readonly PlatformReactHydrationMismatchEvent[];
}
