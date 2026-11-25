import {
  ContractError,
  type AdvanceHotSwapInput,
  type BeginHotSwapInput,
  type CheckCompatibilityInput,
  type CompatibilityMeetResult,
  type ContractExecutionContext,
  type DeprecateExtensionInput,
  type ExtensionBindingRecord,
  type ExtensionDeprecatedEvent,
  type ExtensionFamily,
  type ExtensionLifecycleReceipt,
  type ExtensionRegisteredEvent,
  type ExtensionRegistrationReceipt,
  type GetHotSwapStateInput,
  type HotSwapPhaseAdvancedEvent,
  type HotSwapRolledBackEvent,
  type HotSwapStartedEvent,
  type HotSwapState,
  type OcCtrExt001Contract,
  type OcCtrExt001ErrorCode,
  type OcCtrExt002Contract,
  type OcCtrExt002ErrorCode,
  type RegisterExtensionInput,
  type ResolveExtensionInput,
  type RollbackHotSwapInput,
} from '@objectcore/decision-contracts';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type { CapabilityToken, ResourceScopeDescriptor } from '@objectcore/tcb-contracts';

export type ExtensionErrorCode = OcCtrExt001ErrorCode | OcCtrExt002ErrorCode;

export type ExtensionRegistryEvent =
  | ExtensionRegisteredEvent
  | ExtensionDeprecatedEvent
  | HotSwapStartedEvent
  | HotSwapPhaseAdvancedEvent
  | HotSwapRolledBackEvent;

export interface ParsedSemver {
  readonly major: number;
  readonly minor: number;
  readonly patch: number;
  readonly prerelease: string | null;
  readonly build: string | null;
}

export interface ExtensionRegistryOptions {
  /** Optional S04 ProofVerifier used to verify ProofBundles during registration and hot-swap. */
  proofVerifier?: ProofVerifier;
  /** Optional CapabilityToken supplied to an external ProofVerifier for OC-CAP-PROOF-READ. */
  proofReadCapToken?: CapabilityToken;
  /** Optional ResourceScopeDescriptor required by S14 capability verification (defaults to S14 LOW). */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional host contract semvers keyed by host_contract_id for registration compatibility checks. */
  hostContractSemvers?: Readonly<Record<string, string>>;
  /** Optional default capability ceiling enforced during RegisterExtension when configured. */
  capabilityCeiling?: readonly string[];
  /** Require cryptographic VerifySignature pass on AdmissionReceipt.kernel_signature (allow deterministic fallback if false). */
  requireCryptographicKernelSignature?: boolean;
  /** Optional listener invoked synchronously for emitted OC-EVT-EXT-* ledger events. */
  onEvent?: (event: ExtensionRegistryEvent) => void;
}

export interface ExtensionRegistry extends OcCtrExt001Contract, OcCtrExt002Contract {
  RegisterExtension(
    input: RegisterExtensionInput,
    ctx?: ContractExecutionContext
  ): ExtensionRegistrationReceipt;
  CheckExtensionCompatibility(
    input: CheckCompatibilityInput,
    ctx?: ContractExecutionContext
  ): CompatibilityMeetResult;
  ResolveActiveExtension(
    input: ResolveExtensionInput,
    ctx?: ContractExecutionContext
  ): ExtensionBindingRecord;
  DeprecateExtension(
    input: DeprecateExtensionInput,
    ctx?: ContractExecutionContext
  ): ExtensionLifecycleReceipt;
  BeginEpochHotSwap(
    input: BeginHotSwapInput,
    ctx?: ContractExecutionContext
  ): HotSwapState;
  AdvanceHotSwapPhase(
    input: AdvanceHotSwapInput,
    ctx?: ContractExecutionContext
  ): HotSwapState;
  RollbackHotSwap(
    input: RollbackHotSwapInput,
    ctx?: ContractExecutionContext
  ): HotSwapState;
  GetHotSwapState(
    input: GetHotSwapStateInput,
    ctx?: ContractExecutionContext
  ): HotSwapState;
  /** Alias for GetHotSwapState for callers referencing GetHotSwapStatus. */
  GetHotSwapStatus(
    input: GetHotSwapStateInput,
    ctx?: ContractExecutionContext
  ): HotSwapState;
  /** Returns all emitted OC-EVT-EXT-* ledger events in deterministic emission order. */
  getEvents(): readonly ExtensionRegistryEvent[];
  /** Lists active/latest ExtensionBindingRecords registered under the specified OC-REG-* family. */
  listFamilyExtensions(family: ExtensionFamily): readonly ExtensionBindingRecord[];
  /** Lists all ExtensionBindingRecords partitioned across all five OC-REG-* families. */
  listAllExtensions(): Record<ExtensionFamily, readonly ExtensionBindingRecord[]>;
}

/** Throws a typed S14 ContractError with the given OC-CTR-EXT-* error code. */
export function throwExtensionError(
  code: ExtensionErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
