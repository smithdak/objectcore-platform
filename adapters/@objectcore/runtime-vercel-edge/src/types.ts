import type { webcrypto } from 'node:crypto';
import type { A2aProtocolAdapter } from '@objectcore/agent-a2a';
import type { McpProtocolAdapter } from '@objectcore/agent-mcp';
import type { OcapProtocolServer } from '@objectcore/agent-ocap';
import type {
  ExtensionBindingRecord,
  ExtensionFamily,
  ExtensionRegistrationReceipt,
  RegisterExtensionInput,
  ResolveExtensionInput,
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import {
  ContractError,
  type ContractExecutionContext,
  type EdgeDispatchDirective,
  type EdgeDispatchMode,
  type EdgeDispatchResponse,
  type EdgeHttpRequestEnvelope,
  type EdgeRenderAttachment,
  type EdgeStreamResult,
  type NormalizedEdgeDispatchContext,
  type OcCtrPlat001Contract,
  type OcCtrPlat001ErrorCode,
  type PlatformEdgeDispatchedEvent,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type EdgeCrypto = webcrypto.Crypto;
export type EdgeSubtleCrypto = webcrypto.SubtleCrypto;
export type EdgeCryptoKey = webcrypto.CryptoKey;

export type VercelEdgeErrorCode = OcCtrPlat001ErrorCode;

export type EdgePopAlg = 'HMAC-SHA256' | 'ECDSA-P256-SHA256';

/** Extended execution context accepted by the Vercel Edge runtime micro-adapter. */
export interface EdgeExecutionContext extends ContractExecutionContext {
  readonly capToken?: CapabilityToken;
  readonly capTokenChain?: CapabilityToken[];
  readonly rootKeySet?: RootKeySet;
  readonly revocationFrontier?: RevocationFrontier;
  readonly trustedVerifiers?: TrustedVerifierRegistry;
  readonly nowTx?: number;
  readonly evalTimeNs?: number;
  readonly abortSignal?: AbortSignal;
  readonly onStreamChunk?: (chunk: Uint8Array) => Promise<void> | void;
}

/** Optional S07 native agent protocol server/adapter bindings routed over Edge Web Fetch. */
export interface EdgeProtocolBindings {
  readonly ocapServer?: OcapProtocolServer;
  readonly mcpAdapter?: McpProtocolAdapter;
  readonly a2aAdapter?: A2aProtocolAdapter;
}

/** Strangler pass-through fetcher result returned by custom origin fetch hooks. */
export interface EdgePassThroughResult {
  readonly status: number;
  readonly headers?: Record<string, string>;
  readonly body?: Uint8Array | string;
}

/** Configuration options for createVercelEdgeRuntimeAdapter(). */
export interface VercelEdgeRuntimeAdapterOptions {
  /** Adapter identifier (defaults to "oc-runtime-vercel-edge"). */
  adapterId?: string;
  /** S14 ExtensionRegistry instance (auto-created if omitted). */
  extensionRegistry?: ExtensionRegistry;
  /** S14 ExtensionFamily used for registration/epoch tracking (defaults to "OC-REG-PROTOCOL-TRANSPORT"). */
  extensionFamily?: ExtensionFamily;
  /** S14 ExtensionManifest.extension_id tracked by this adapter (defaults to adapterId). */
  extensionId?: string;
  /** Active S14 epoch bound to this edge isolate (defaults to 1). */
  activeEpoch?: number;
  /** Optional pre-drained epoch ids that fail closed with E_PLAT_EDGE_EPOCH_DRAINED. */
  drainedEpochs?: Iterable<number>;
  /** Optional S06 DualCompiler reference for surface introspection/verification. */
  dualCompiler?: DualCompiler;
  /** Optional S07 protocol bindings (OCAP, MCP, A2A) for Edge HTTP transport routing. */
  protocolBindings?: EdgeProtocolBindings;
  /** Trust anchors for S01 capability and proof verification. */
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  trustedVerifiers?: TrustedVerifierRegistry;
  getRootKeySet?: () => RootKeySet;
  getRevocationFrontier?: () => RevocationFrontier;
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Default capability token chain used when ctx does not supply one. */
  capTokenChain?: CapabilityToken[];
  getCapTokenChain?: () => CapabilityToken[];
  /** Capability token chain used for S14 ResolveActiveExtension lookups. */
  s14CapTokenChain?: CapabilityToken[];
  /** Optional custom ResourceScopeDescriptor required for S19 capabilities. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Force S01 VerifyCapability even when no token/rootKeySet is supplied. */
  requireCapabilityVerification?: boolean;
  /** Verify CrossSurfaceParityProof.parity_receipt via S01 VerifyProofReceipt when anchors are present. */
  verifyParityReceipt?: boolean;
  /** Override Web Crypto implementation (pass null to simulate unavailable Web Crypto isolate). */
  webCrypto?: EdgeCrypto | null;
  /** PoP key identifier emitted in x-objectcore-pop-key-id. */
  popKeyId?: string;
  /** PoP signing algorithm (defaults to "HMAC-SHA256"). */
  popAlg?: EdgePopAlg;
  /** Optional HMAC-SHA256 raw secret for deterministic Web Crypto PoP attestation. */
  popHmacSecret?: string | Uint8Array;
  /** Optional pre-imported Web Crypto signing key (HMAC or ECDSA P-256). */
  popSigningKey?: EdgeCryptoKey;
  /** Optional pre-imported Web Crypto verification key (required if popSigningKey is asymmetric). */
  popVerifyKey?: EdgeCryptoKey;
  /** Chunk size in bytes for StreamEdgeSurface (defaults to 16384). */
  streamChunkSizeBytes?: number;
  /** Optional strangler pass-through origin fetcher hook. */
  passThroughFetcher?: (
    originUrl: string,
    context: NormalizedEdgeDispatchContext
  ) => Promise<EdgePassThroughResult> | EdgePassThroughResult;
  /** Optional listener invoked on every emitted OC-EVT-PLAT-EDGE-DISPATCHED event. */
  onEvent?: (event: PlatformEdgeDispatchedEvent) => void;
}

/** Streamable edge dispatch artifact for constructing Web Fetch Response objects. */
export interface EdgeStreamDispatchBundle {
  readonly stream: ReadableStream<Uint8Array>;
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly attachment: EdgeRenderAttachment;
  readonly body_digest_hex: string;
}

/** Complete Layer-3 Vercel Edge runtime micro-adapter interface. */
export interface VercelEdgeRuntimeAdapter extends OcCtrPlat001Contract {
  NormalizeEdgeRequest(
    input: EdgeHttpRequestEnvelope,
    ctx?: EdgeExecutionContext
  ): NormalizedEdgeDispatchContext;
  DispatchEdgeEnvelope(
    input: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<EdgeDispatchResponse>;
  StreamEdgeSurface(
    input: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<EdgeStreamResult>;

  /** Converts a Web Fetch Request into an EdgeHttpRequestEnvelope (pure extraction). */
  normalizeWebFetchRequest(request: Request, requestId?: string): EdgeHttpRequestEnvelope;
  /** Dispatches an EdgeDispatchDirective and returns a Web Fetch Response with PoP attestation headers. */
  dispatchToWebResponse(
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<Response>;
  /** Streams an EdgeDispatchDirective as a chunked Web Fetch Response with PoP attestation headers. */
  streamToWebResponse(
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<Response>;
  /** Creates a chunked ReadableStream and attested headers without consuming the stream. */
  createEdgeSurfaceStream(
    directive: EdgeDispatchDirective,
    ctx?: EdgeExecutionContext
  ): Promise<EdgeStreamDispatchBundle>;
  /** Verifies Web Crypto PoP attestation headers against an edge response descriptor. */
  verifyPopHeaders(
    headers: Headers | Record<string, string>,
    descriptor: {
      request_id: string;
      mode: EdgeDispatchMode;
      epoch_id: number;
      surface_digest_hex: string;
      parity_proof_digest_hex: string;
      body_digest_hex: string;
    }
  ): Promise<boolean>;
  /** Routes incoming Web Fetch requests onto bound S07 OCAP, MCP, or A2A protocol handlers. */
  handleProtocolWebFetch(request: Request, ctx?: EdgeExecutionContext): Promise<Response>;

  /** Registers an edge runtime manifest into S14 ExtensionRegistry and updates active epoch. */
  registerInExtensionRegistry(
    input: RegisterExtensionInput,
    ctx?: ContractExecutionContext
  ): ExtensionRegistrationReceipt;
  /** Resolves the active S14 extension binding record for this adapter. */
  resolveActiveExtension(
    input?: Partial<ResolveExtensionInput>,
    ctx?: EdgeExecutionContext
  ): ExtensionBindingRecord;
  /** Marks an epoch as drained so dispatches pinned to it fail closed with E_PLAT_EDGE_EPOCH_DRAINED. */
  markEpochDrained(epochId: number): void;
  /** Updates the adapter's active bound epoch. */
  setActiveEpoch(epochId: number): void;
  /** Returns whether epochId is currently drained or retired. */
  isEpochDrained(epochId: number): boolean;
  /** Returns the current active epoch id bound to this adapter. */
  getActiveEpoch(): number;
  /** Returns all emitted OC-EVT-PLAT-EDGE-DISPATCHED telemetry events. */
  getEvents(): readonly PlatformEdgeDispatchedEvent[];
  /** Returns the underlying S14 ExtensionRegistry instance. */
  getExtensionRegistry(): ExtensionRegistry;
  /** Returns the optional S06 DualCompiler instance, if configured. */
  getDualCompiler(): DualCompiler | undefined;
}

export function throwEdgeError(
  code: VercelEdgeErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return false;
  }
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}
