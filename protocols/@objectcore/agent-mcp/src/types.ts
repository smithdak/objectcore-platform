import type { RankedDecisionDirective } from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import type { FsmEngine } from '@objectcore/fsm-engine';
import {
  ContractError,
  type BranchId,
  type CanonicalMap,
  type ContractExecutionContext,
  type LatticeCoord,
  type ResolvedProjection,
  type TxCommitHash,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type {
  ActVerbRequest,
  ActVerbResponse,
  AgentSurfaceIR,
  BindProtocolTransportRequest,
  CloseSessionRequest,
  CrossSurfaceParityProof,
  DelegateSessionCapabilityRequest,
  DeterministicResponseEnvelope,
  OcCtrProto001Contract,
  OcCtrProto001ErrorCode,
  OcCtrProto002Contract,
  OcCtrProto002ErrorCode,
  ProtocolActCommittedEvent,
  ProtocolActRejectedEvent,
  ProtocolFamily,
  ProtocolSemver,
  ProtocolSessionClosedEvent,
  ProtocolSessionOpenedEvent,
  ProtocolSimulationExecutedEvent,
  ProtocolTransportBoundEvent,
  ProtocolTransportSpec,
  QueryVerbRequest,
  QueryVerbResponse,
  SessionCloseReceipt,
  SessionHandshakeRequest,
  SessionHandshakeResponse,
  SessionId,
  SimulateBranchActionRequest,
  SimulateBranchActionResponse,
  TransportBindingReceipt,
} from '@objectcore/protocol-contracts';
import type {
  AutonomyTier,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import type { ExtensionBindingRecord } from '@objectcore/decision-contracts';

export type McpProtocolErrorCode = OcCtrProto001ErrorCode | OcCtrProto002ErrorCode;

export type McpProtocolEvent =
  | ProtocolSessionOpenedEvent
  | ProtocolSessionClosedEvent
  | ProtocolTransportBoundEvent
  | ProtocolSimulationExecutedEvent
  | ProtocolActCommittedEvent
  | ProtocolActRejectedEvent;

export type McpToolName = 'oc.query' | 'oc.simulate_branch_action' | 'oc.act';

export interface McpToolDefinition {
  readonly name: McpToolName;
  readonly description: string;
  readonly requiredCapability: string;
  readonly inputSchema: Record<string, unknown>;
}

export interface McpToolCallResult {
  readonly content: ReadonlyArray<{ readonly type: 'text'; readonly text: string }>;
  readonly structuredContent: QueryVerbResponse | SimulateBranchActionResponse | ActVerbResponse;
  readonly isError: boolean;
}

export interface McpResourceDescriptor {
  readonly uri: string;
  readonly name: string;
  readonly description: string;
  readonly mimeType: 'application/json';
}

export interface McpResourceTemplate {
  readonly uriTemplate: string;
  readonly name: string;
  readonly description: string;
  readonly mimeType: 'application/json';
}

export interface McpResourceReadResult {
  readonly contents: ReadonlyArray<{
    readonly uri: string;
    readonly mimeType: 'application/json';
    readonly text: string;
  }>;
  readonly structuredContent: QueryVerbResponse;
  readonly envelope: DeterministicResponseEnvelope;
}

export interface ParsedMcpSurfaceUri {
  readonly txAlg: ContentDigest['alg'];
  readonly txHex: string;
  readonly coord: LatticeCoord;
  readonly entityId: string;
}

export type JsonRpcId = string | number | null;

export interface JsonRpcRequest {
  readonly jsonrpc: '2.0';
  readonly id?: JsonRpcId;
  readonly method: string;
  readonly params?: Record<string, unknown>;
  readonly [key: string]: unknown;
}

export interface JsonRpcSuccessResponse {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly result: unknown;
}

export interface JsonRpcErrorObject {
  readonly code: number;
  readonly message: string;
  readonly data?: Record<string, unknown>;
}

export interface JsonRpcErrorResponse {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly error: JsonRpcErrorObject;
}

export type JsonRpcResponse = JsonRpcSuccessResponse | JsonRpcErrorResponse;

export interface ProtocolSessionRecord {
  readonly session_id: SessionId;
  readonly protocol_family: ProtocolFamily;
  readonly transport_id: string;
  readonly epoch_id: number;
  readonly negotiated_version: ProtocolSemver;
  readonly effective_cap_vec: string[];
  readonly client_principal: PrincipalId;
  readonly session_cap_token: CapabilityToken;
  readonly cap_token_chain: CapabilityToken[];
  readonly effective_lattice_scope: LatticeScopeDescriptor;
  readonly requested_resource_scope: ResourceScopeDescriptor;
  readonly max_autonomy_tier: AutonomyTier;
  readonly pinned_tx_snapshot: TxCommitHash;
  readonly expires_at_tx: number;
  readonly expires_at_ns: number;
  readonly opened_at_tx: number;
  readonly opened_at_ns: number;
  closed: boolean;
  close_receipt: SessionCloseReceipt | null;
}

export interface BoundTransportEpoch {
  readonly epoch_id: number;
  readonly spec: ProtocolTransportSpec;
  readonly receipt: TransportBindingReceipt;
  readonly binding: ExtensionBindingRecord;
}

export interface BoundTransportRecord {
  readonly transport_id: string;
  active_epoch: number;
  readonly epochs: Map<number, BoundTransportEpoch>;
}

export interface McpProtocolAdapterOptions {
  /** Optional S02 HypergraphStore instance; created internally if omitted. */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver instance; created internally if omitted. */
  latticeResolver?: LatticeResolver;
  /** Optional S03 FsmEngine instance; created internally if omitted. */
  fsmEngine?: FsmEngine;
  /** Optional S06 DualCompiler instance; created internally if omitted. */
  dualCompiler?: DualCompiler;
  /** Optional S14 ExtensionRegistry instance; created internally if omitted. */
  extensionRegistry?: ExtensionRegistry;
  /** Active RootKeySet used by S01 VerifyCapability, VerifySignature, and VerifyProofReceipt. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback when an input omits or defers to adapter frontier. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots used by S01 VerifyProofReceipt. */
  committedMerkleRoots?: ContentDigest[];
  /** Trusted verifiers per ProofKind used by S01 VerifyProofReceipt. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic RootKeySet provider. */
  getRootKeySet?: () => RootKeySet;
  /** Dynamic RevocationFrontier provider. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Dynamic committed Merkle roots provider. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Dynamic TrustedVerifierRegistry provider. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional CapabilityToken chain resolver for delegated child tokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional required ResourceScopeDescriptor override for S07 checks. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional CapabilityToken for S02 sub-calls when caller token lacks S02 actions. */
  s02CapToken?: CapabilityToken;
  /** Optional CapabilityToken for S03 sub-calls when caller token lacks S03 actions. */
  s03CapToken?: CapabilityToken;
  /** Optional CapabilityToken for S06 sub-calls when caller token lacks S06 actions. */
  s06CapToken?: CapabilityToken;
  /** Optional CapabilityToken chain for S14 ResolveActiveExtension / GetHotSwapState calls. */
  s14CapTokenChain?: CapabilityToken[];
  /** Optional server identity signing SessionHandshakeResponse. */
  serverPrincipal?: PrincipalId;
  /** Optional server private key (hex or PEM) signing SessionHandshakeResponse. */
  serverPrivateKey?: string;
  /** Optional responder identity signing DeterministicResponseEnvelope. */
  responderPrincipal?: PrincipalId;
  /** Optional responder private key (hex or PEM) signing DeterministicResponseEnvelope. */
  responderPrivateKey?: string;
  /** Optional verifier principal used when ExecuteQuery mints CrossSurfaceParityProof. */
  verifierPrincipal?: PrincipalId;
  /** Optional verifier private key used when ExecuteQuery mints CrossSurfaceParityProof. */
  verifierPrivateKey?: string;
  /** Optional proposer principal ID for CrossSurfaceParityProof separation of duties. */
  proposerPrincipalId?: string;
  /** Server protocol semver used in algebraic compatibility meet (defaults to 1.0.0). */
  serverVersion?: ProtocolSemver;
  /** Optional autonomy tier ceiling for negotiated sessions (defaults to A4). */
  maxAutonomyTier?: AutonomyTier;
  /** Optional max JSON-RPC frame size in bytes (defaults to bound transport max_frame_bytes or 1 MiB). */
  maxFrameBytes?: number;
  /** Enforce S01 TCB verification even if rootKeySet was omitted (defaults to true when rootKeySet is present). */
  requireTcbVerification?: boolean;
  /** Optional active S14 hot-swap IDs to inspect during NegotiateSession (INV-PROTO-008). */
  activeHotSwapIds?: readonly string[];
  /** Optional RankedDecisionDirective provider for S06 AgentSurfaceIR compilation. */
  getDirective?: (params: {
    projection: ResolvedProjection;
    surfaceRoute: string | null;
    branchId: BranchId;
    evalTimeNs: number;
  }) => RankedDecisionDirective;
  /** Optional CrossSurfaceParityProof resolver/override for ExecuteQuery. */
  getParityProof?: (params: {
    agentIr: AgentSurfaceIR;
    surfaceRoute: string | null;
    evalTimeNs: number;
  }) => CrossSurfaceParityProof;
  /** Optional synchronous listener for emitted OC-EVT-PROTO-* events. */
  onEvent?: (event: McpProtocolEvent) => void;
}

export interface McpProtocolAdapter extends OcCtrProto001Contract, OcCtrProto002Contract {
  BindProtocolTransport(
    input: BindProtocolTransportRequest,
    ctx?: ContractExecutionContext
  ): TransportBindingReceipt;
  NegotiateSession(
    input: SessionHandshakeRequest,
    ctx?: ContractExecutionContext
  ): SessionHandshakeResponse;
  DelegateSessionCapability(
    input: DelegateSessionCapabilityRequest,
    ctx?: ContractExecutionContext
  ): CapabilityToken;
  CloseSession(
    input: CloseSessionRequest,
    ctx?: ContractExecutionContext
  ): SessionCloseReceipt;
  ExecuteQuery(
    input: QueryVerbRequest,
    ctx?: ContractExecutionContext
  ): QueryVerbResponse;
  SimulateBranchAction(
    input: SimulateBranchActionRequest,
    ctx?: ContractExecutionContext
  ): SimulateBranchActionResponse;
  ExecuteAct(
    input: ActVerbRequest,
    ctx?: ContractExecutionContext
  ): ActVerbResponse;

  /** Handles a structured MCP JSON-RPC 2.0 request object (returns null only for valid notifications). */
  handleJsonRpc(
    request: JsonRpcRequest,
    ctx?: ContractExecutionContext
  ): JsonRpcResponse | null;
  /** Parses raw JSON-RPC 2.0 wire text (single object or batch) and returns serialized JSON-RPC 2.0 response text (or null for notification-only). */
  handleJsonRpcText(rawJson: string, ctx?: ContractExecutionContext): string | null;

  /** Lists typed MCP tools (`oc.query`, `oc.simulate_branch_action`, `oc.act`), optionally attenuated by session_id / cap_token. */
  listTools(params?: {
    session_id?: SessionId;
    cap_token?: CapabilityToken;
  }): McpToolDefinition[];
  /** Invokes a typed MCP tool through the OC-CTR-PROTO-002 kernel. */
  callTool(
    params: {
      name: string;
      arguments: Record<string, unknown>;
      _preservedExtensions?: CanonicalMap;
    },
    ctx?: ContractExecutionContext
  ): McpToolCallResult;
  /** Lists deterministic MCP `oc://surface/<tx_hash>/<coord>/<entity_id>` resources for a query coordinate. */
  listResources(
    params: {
      session_id: SessionId;
      branch_id: BranchId;
      tx_time: number | 'LATEST';
      valid_time_ns: number;
      lattice_coord: LatticeCoord;
      entity_ids?: string[];
      surface_route?: string | null;
      eval_time_ns: number;
      cap_token: CapabilityToken;
      revocation_frontier: RevocationFrontier;
    },
    ctx?: ContractExecutionContext
  ): { resources: McpResourceDescriptor[]; envelope: DeterministicResponseEnvelope };
  /** Reads a deterministic MCP `oc://surface/<tx_hash>/<coord>/<entity_id>` resource via ExecuteQuery. */
  readResource(
    params: {
      uri: string;
      session_id: SessionId;
      branch_id?: BranchId;
      valid_time_ns: number;
      surface_route?: string | null;
      include_parity_proof?: boolean;
      eval_time_ns: number;
      cap_token: CapabilityToken;
      revocation_frontier: RevocationFrontier;
    },
    ctx?: ContractExecutionContext
  ): McpResourceReadResult;
  /** Returns the MCP URI template for S06 AgentSurfaceIR resources. */
  listResourceTemplates(): McpResourceTemplate[];

  /** Returns a frozen snapshot of a session record by session_id, if present. */
  getSession(sessionId: SessionId): ProtocolSessionRecord | undefined;
  /** Returns bound transport metadata for a transport_id, if bound. */
  getBoundTransport(transportId: string): BoundTransportRecord | undefined;
  /** Returns all emitted OC-EVT-PROTO-* events in deterministic emission order. */
  getEvents(): readonly McpProtocolEvent[];
  /** Returns the underlying S02 HypergraphStore. */
  getHypergraphStore(): HypergraphStore;
  /** Returns the underlying S02 LatticeResolver. */
  getLatticeResolver(): LatticeResolver;
  /** Returns the underlying S03 FsmEngine. */
  getFsmEngine(): FsmEngine;
  /** Returns the underlying S06 DualCompiler. */
  getDualCompiler(): DualCompiler;
  /** Returns the underlying S14 ExtensionRegistry. */
  getExtensionRegistry(): ExtensionRegistry;
}

export function throwProtocolError(
  code: McpProtocolErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
