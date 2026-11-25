import type { A2aProtocolAdapter } from '@objectcore/agent-a2a';
import type { McpProtocolAdapter } from '@objectcore/agent-mcp';
import type { OcapProtocolServer } from '@objectcore/agent-ocap';
import type {
  ExtensionFamily,
  HotSwapPhase,
  HotSwapState,
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import {
  ContractError,
  type BackpressureWatermarkPolicy,
  type ContractExecutionContext,
  type NodeWorkerHostConfig,
  type NodeWorkerHostHandle,
  type OcCtrPlat002Contract,
  type OcCtrPlat002ErrorCode,
  type PlatformNodeWorkerDrainedEvent,
  type StreamBatchCheckpoint,
  type StreamBatchPumpRequest,
  type WorkerDrainReceipt,
  type WorkerDrainRequest,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';

export const NODE_RUNTIME_ADAPTER_ID = 'oc-adapter-runtime-node' as const;
export const NODE_RUNTIME_CONTRACT_ID = 'OC-CTR-PLAT-002' as const;
export const NODE_RUNTIME_CONTRACT_SEMVER = '1.0.0' as const;

export const NODE_RUNTIME_CAPABILITIES = {
  HOST: 'OC-CAP-PLAT-NODE-HOST',
  STREAM: 'OC-CAP-PLAT-NODE-STREAM',
  DRAIN: 'OC-CAP-PLAT-NODE-DRAIN',
} as const;

export type NodeRuntimeCapabilityAction =
  (typeof NODE_RUNTIME_CAPABILITIES)[keyof typeof NODE_RUNTIME_CAPABILITIES];

export type NodeHostStatus =
  | 'ACTIVE'
  | 'DRAINING'
  | 'QUIESCED'
  | 'TIMED_OUT_FAIL_CLOSED';

export type NodeDrainPhase = HotSwapPhase;

export interface NodeContractExecutionContext extends ContractExecutionContext {
  readonly cap_token_chain?: CapabilityToken[];
  readonly root_key_set?: RootKeySet;
  readonly revocation_frontier?: RevocationFrontier;
  readonly required_lattice_scope?: LatticeScopeDescriptor;
  readonly required_resource_scope?: ResourceScopeDescriptor;
}

export interface NodeWorkerHostSnapshot {
  readonly host_id: string;
  readonly epoch_id: number;
  readonly pid: number;
  readonly status: NodeHostStatus;
  readonly max_concurrency: number;
  readonly active_tasks: number;
  readonly registered_extension_ids: readonly string[];
  readonly backpressure_policy: BackpressureWatermarkPolicy;
  readonly in_flight_bytes: number;
  readonly in_flight_frames: number;
  readonly available_byte_credits: number;
  readonly backpressure_paused: boolean;
  readonly config_digest: ContentDigest;
  readonly drain_phases: readonly NodeDrainPhase[];
  readonly last_drain_receipt: WorkerDrainReceipt | null;
}

export interface StreamCreditSnapshot {
  readonly host_id: string;
  readonly stream_id: string;
  readonly committed_offset: number;
  readonly last_batch_offset: number | null;
  readonly frames_processed: number;
  readonly in_flight_bytes: number;
  readonly in_flight_frames: number;
  readonly available_byte_credits: number;
  readonly backpressure_paused: boolean;
}

export interface S14HostHotSwapCoordinationInput {
  readonly host_id: string;
  readonly swap_id: string;
  readonly next_config: NodeWorkerHostConfig;
  readonly drain_timeout_ms: number;
  readonly reason: string;
  readonly now_tx: number;
  readonly now_utc_ms: number;
  readonly root_key_set: RootKeySet;
  readonly revocation_frontier: RevocationFrontier;
  readonly cap_token_chain: CapabilityToken[];
}

export interface S14HostHotSwapCoordinationResult {
  readonly drain_receipt: WorkerDrainReceipt;
  readonly hot_swap_state: HotSwapState;
  readonly new_host_handle: NodeWorkerHostHandle | null;
}

export interface SigtermHookOptions {
  readonly drain_timeout_ms?: number;
  readonly reason?: string;
  readonly signalTarget?: Pick<NodeJS.EventEmitter, 'once' | 'removeListener'>;
  readonly ctx?: NodeContractExecutionContext;
  readonly onDrained?: (receipt: WorkerDrainReceipt) => void;
  readonly onError?: (err: unknown) => void;
}

export interface NodeRuntimeAdapterOptions {
  /** Process ID advertised in NodeWorkerHostHandle (defaults to process.pid). */
  readonly pid?: number;
  /** Clock provider used for deterministic elapsed_ms measurement (defaults to Date.now). */
  readonly nowMs?: () => number;
  /** Optional S14 ExtensionRegistry bound to Node worker host epochs. */
  readonly extensionRegistry?: ExtensionRegistry;
  /** Default S14 ExtensionFamily used when resolving registered_extension_ids. */
  readonly defaultExtensionFamily?: ExtensionFamily;
  /** Per-extension S14 ExtensionFamily overrides keyed by extension_id. */
  readonly extensionFamiliesById?: Readonly<Record<string, ExtensionFamily>>;
  /** Host contract semver used for S14 compatibility meet checks (defaults to "1.0.0"). */
  readonly hostContractSemver?: string;
  /** Capability chain used when resolving S14 extensions. */
  readonly s14CapTokenChain?: CapabilityToken[];
  /** Default capability token chain authorizing OC-CAP-PLAT-NODE-* calls. */
  readonly capTokenChain?: CapabilityToken[];
  /** Active RootKeySet used for S01 VerifyCapability checks. */
  readonly rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier used for S01 VerifyCapability checks. */
  readonly revocationFrontier?: RevocationFrontier;
  /** Dynamic RootKeySet provider. */
  readonly getRootKeySet?: () => RootKeySet;
  /** Dynamic RevocationFrontier provider. */
  readonly getRevocationFrontier?: () => RevocationFrontier;
  /** Required 4D BRLC LatticeScopeDescriptor for capability verification. */
  readonly requiredLatticeScope?: LatticeScopeDescriptor;
  /** Required ResourceScopeDescriptor for capability verification (defaults to S19). */
  readonly requiredResourceScope?: ResourceScopeDescriptor;
  /** Enforce full S01 VerifyCapability even when RootKeySet/capTokenChain are omitted. */
  readonly requireCapabilityVerification?: boolean;
  /** If true, DrainNodeWorkerGracefully throws E_PLAT_NODE_DRAIN_TIMEOUT on timeout instead of returning TIMED_OUT_FAIL_CLOSED receipt. */
  readonly throwOnDrainTimeout?: boolean;
  /** Optional stream batch handler invoked under bounded concurrency & watermarks. */
  readonly onStreamBatch?: (
    request: StreamBatchPumpRequest,
    host: NodeWorkerHostSnapshot
  ) => Promise<void> | void;
  /** Optional listener invoked when OC-EVT-PLAT-NODE-DRAINED is emitted. */
  readonly onEvent?: (event: PlatformNodeWorkerDrainedEvent) => void;
  /** Optional S07 OCAP protocol server binding for thin Node worker frame dispatch. */
  readonly ocapServer?: OcapProtocolServer;
  /** Optional S07 MCP protocol adapter binding. */
  readonly mcpAdapter?: McpProtocolAdapter;
  /** Optional S07 A2A protocol adapter binding. */
  readonly a2aAdapter?: A2aProtocolAdapter;
  /** Optional S06 DualCompiler binding for thin worker task execution. */
  readonly dualCompiler?: DualCompiler;
}

export interface NodeRuntimeAdapter extends OcCtrPlat002Contract {
  StartNodeWorkerHost(
    input: NodeWorkerHostConfig,
    ctx?: NodeContractExecutionContext
  ): Promise<NodeWorkerHostHandle>;
  PumpBackpressuredStream(
    input: StreamBatchPumpRequest,
    ctx?: NodeContractExecutionContext
  ): Promise<StreamBatchCheckpoint>;
  DrainNodeWorkerGracefully(
    input: WorkerDrainRequest,
    ctx?: NodeContractExecutionContext
  ): Promise<WorkerDrainReceipt>;

  /** Executes an arbitrary bounded worker task inside an active host's concurrency budget. */
  executeWorkerTask<T>(
    hostId: string,
    task: () => Promise<T> | T
  ): Promise<T>;

  /** Dispatches a raw OC-CANON-CBOR-v1 OCAP wire frame inside a bounded worker slot (zero core logic). */
  dispatchOcapWireFrame(
    hostId: string,
    frameBytes: Uint8Array,
    maxFrameBytes?: number
  ): {
    readonly decoded: ReturnType<typeof import('@objectcore/agent-ocap').decodeOcapFrame>;
    readonly reencoded: Uint8Array;
  };

  /** Releases acknowledged stream bytes/frames, clearing backpressure once <= low_watermark_bytes. */
  releaseStreamCredits(
    hostId: string,
    streamId: string,
    releasedBytes: number,
    releasedFrames?: number
  ): StreamCreditSnapshot;

  /** Installs a SIGTERM listener that triggers 4-phase graceful epoch draining and returns an uninstall hook. */
  installSigtermDrainHook(
    hostId: string,
    hookOptions?: SigtermHookOptions
  ): () => void;

  /** Coordinates an S14 4-phase hot-swap with Node worker graceful draining and atomic cutover/rollback. */
  coordinateS14EpochHotSwap(
    input: S14HostHotSwapCoordinationInput,
    ctx?: NodeContractExecutionContext
  ): Promise<S14HostHotSwapCoordinationResult>;

  /** Returns a read-only snapshot of the current host state or null if unknown. */
  getHostSnapshot(hostId: string): NodeWorkerHostSnapshot | null;

  /** Returns a read-only snapshot of stream credits & offsets or null if unknown. */
  getStreamSnapshot(hostId: string, streamId: string): StreamCreditSnapshot | null;

  /** Returns the ordered 4-phase drain transition history observed for a host. */
  getDrainPhaseHistory(hostId: string): readonly NodeDrainPhase[];

  /** Returns all emitted OC-EVT-PLAT-NODE-DRAINED events in deterministic order. */
  getEvents(): readonly PlatformNodeWorkerDrainedEvent[];

  /** Returns the last authorized caller PrincipalId when capability verification was performed. */
  getLastAuthorizedPrincipal(hostId?: string): PrincipalId | null;
}

const RETRYABLE_BY_CODE: Record<OcCtrPlat002ErrorCode, boolean> = {
  E_PLAT_NODE_UNAUTHORIZED_CAPABILITY: false,
  E_PLAT_NODE_WORKER_BOOT_FAILED: true,
  E_PLAT_NODE_BACKPRESSURE_OVERFLOW: true,
  E_PLAT_NODE_DRAIN_TIMEOUT: true,
  E_PLAT_NODE_EPOCH_CONFLICT: true,
  E_PLAT_NODE_CHECKPOINT_FAILED: true,
};

/** Throws a typed OC-CTR-PLAT-002 ContractError. */
export function throwNodeRuntimeError(
  code: OcCtrPlat002ErrorCode,
  message: string,
  retryable = RETRYABLE_BY_CODE[code]
): never {
  throw new ContractError(code, message, retryable);
}

/** Checks if a value is a non-null plain record object. */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
