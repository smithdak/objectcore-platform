import type {
  ExtensionManifest,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import type { FsmEngine } from '@objectcore/fsm-engine';
import {
  ContractError,
  type BranchId,
  type CanonicalMap,
  type ConflictBundle,
  type ContractExecutionContext,
  type LatticeCoord,
  type ResolvedProjection,
  type TxCommitHash,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver, ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type {
  ActVerbRequest,
  ActVerbResponse,
  AgentSurfaceIR,
  BindProtocolTransportRequest,
  CloseSessionRequest,
  CrossSurfaceParityProof,
  DelegateSessionCapabilityRequest,
  OcCtrProto001Contract,
  OcCtrProto001ErrorCode,
  OcCtrProto002Contract,
  OcCtrProto002ErrorCode,
  ProtocolActCommittedEvent,
  ProtocolActRejectedEvent,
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
  ProofReceipt,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type OcapErrorCode = OcCtrProto001ErrorCode | OcCtrProto002ErrorCode;

export type OcapProtocolEvent =
  | ProtocolTransportBoundEvent
  | ProtocolSessionOpenedEvent
  | ProtocolSessionClosedEvent
  | ProtocolSimulationExecutedEvent
  | ProtocolActCommittedEvent
  | ProtocolActRejectedEvent;

export type OcapWireOperation =
  | 'BindProtocolTransport'
  | 'NegotiateSession'
  | 'DelegateSessionCapability'
  | 'CloseSession'
  | 'ExecuteQuery'
  | 'SimulateBranchAction'
  | 'ExecuteAct';

export interface OcapWireRequestFrame {
  protocol_family: 'OCAP';
  version: ProtocolSemver;
  frame_id: string;
  operation: OcapWireOperation;
  payload: Record<string, unknown>;
  proof_receipts?: ProofReceipt[];
  _preservedExtensions?: CanonicalMap;
}

export interface OcapWireErrorBody {
  code: string;
  message: string;
  retryable: boolean;
  conflict_bundle?: ConflictBundle | null;
}

export interface OcapWireResponseFrame {
  protocol_family: 'OCAP';
  version: ProtocolSemver;
  frame_id: string;
  operation: OcapWireOperation;
  ok: boolean;
  payload?: Record<string, unknown>;
  error?: OcapWireErrorBody;
  proof_receipts?: ProofReceipt[];
  _preservedExtensions?: CanonicalMap;
}

export interface BoundTransportState {
  spec: ProtocolTransportSpec;
  manifest: ExtensionManifest;
  epoch_id: number;
  receipt: TransportBindingReceipt;
}

export interface OcapSessionRecord {
  session_id: SessionId;
  protocol_family: 'OCAP';
  transport_id: string;
  epoch_id: number;
  client_principal: PrincipalId;
  cap_token_chain: CapabilityToken[];
  session_cap_token: CapabilityToken;
  negotiated_version: ProtocolSemver;
  effective_cap_vec: string[];
  effective_lattice_scope: LatticeScopeDescriptor;
  max_autonomy_tier: AutonomyTier;
  pinned_tx_snapshot: TxCommitHash;
  opened_at_tx: number;
  opened_at_ns: number;
  expires_at_tx: number;
  expires_at_ns: number;
  closed: boolean;
  close_receipt: SessionCloseReceipt | null;
  handshake_response: SessionHandshakeResponse;
}

export interface OcapSigningIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
}

export interface OcapProtocolServerOptions {
  /** S02 HypergraphStore instance (created internally if omitted). */
  hypergraphStore?: HypergraphStore;
  /** S02 LatticeResolver instance used for ResolveEffectiveGraph (optional). */
  latticeResolver?: LatticeResolver;
  /** S02 ProductLatticeRegistry for BRLC ancestor expansion during capability checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** S03 FsmEngine instance (created internally if omitted). */
  fsmEngine?: FsmEngine;
  /** S06 DualCompiler instance (created internally if omitted). */
  dualCompiler?: DualCompiler;
  /** S14 ExtensionRegistry instance (created internally if omitted). */
  extensionRegistry?: ExtensionRegistry;
  /** Active RootKeySet fallback for operations that do not carry root_key_set on input. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which ExecuteAct ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** TrustedVerifierRegistry against which ExecuteAct ProofReceipts are verified. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic RootKeySet provider. */
  getRootKeySet?: () => RootKeySet;
  /** Dynamic RevocationFrontier provider. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Dynamic committed Merkle roots provider. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Dynamic TrustedVerifierRegistry provider. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement for S07 operations. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional BRLC axis ancestor closure resolver. */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional S02 CapabilityToken used when calling S02 store operations. */
  s02CapToken?: CapabilityToken;
  /** Optional S03 CapabilityToken used when calling S03 FSM operations. */
  s03CapToken?: CapabilityToken;
  /** Optional S06 CapabilityToken used when calling S06 DualCompiler operations. */
  s06CapToken?: CapabilityToken;
  /** Optional S14 CapabilityToken chain used when resolving S14 extensions. */
  s14CapTokenChain?: CapabilityToken[];
  /** Server identity used to sign SessionHandshakeResponse & DeterministicResponseEnvelope. */
  serverIdentity?: OcapSigningIdentity;
  /** Distinct parity verifier identity used when compiling CrossSurfaceParityProof. */
  verifierIdentity?: OcapSigningIdentity;
  /** Optional RankedDecisionDirective provider for ExecuteQuery / SimulateBranchAction. */
  resolveDirective?: (params: {
    branchId: BranchId;
    projection: ResolvedProjection;
    surfaceRoute: string | null;
    evalTimeNs: number;
  }) => RankedDecisionDirective;
  /** Optional CrossSurfaceParityProof provider when include_parity_proof is true. */
  resolveParityProof?: (params: {
    projection: ResolvedProjection;
    agentSurface: AgentSurfaceIR;
    directive: RankedDecisionDirective;
    evalTimeNs: number;
  }) => CrossSurfaceParityProof;
  /** Optional OC-REG-SURFACE-COMPILER plugin id passed to S06 CompileAgentSurface. */
  agentSurfaceCompilerPluginId?: string | null;
  /** Host contract semver string used in S14 compatibility checks (defaults to "1.0.0"). */
  hostContractSemver?: string;
  /** Optional default max_autonomy_tier cap for negotiated sessions. */
  maxAutonomyTier?: AutonomyTier;
  /** Optional session TTL cap in tx units. */
  sessionTtlTx?: number;
  /** Optional session TTL cap in nanoseconds. */
  sessionTtlNs?: number;
  /** Enforce full S01 TCB verification even if trust roots were omitted (defaults to true). */
  requireTcbVerification?: boolean;
  /** Optional listener invoked synchronously on every emitted OC-EVT-PROTO-* event. */
  onEvent?: (event: OcapProtocolEvent) => void;
}

export interface OcapProtocolServer extends OcCtrProto001Contract, OcCtrProto002Contract {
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
  /** Decodes an inbound OC-CANON-CBOR-v1 OCAP frame, dispatches it, and returns an encoded response frame. */
  dispatchOcapWireBytes(bytes: Uint8Array, ctx?: ContractExecutionContext): Uint8Array;
  /** Returns all emitted OC-EVT-PROTO-* events in emission order. */
  getEvents(): readonly OcapProtocolEvent[];
  /** Returns an immutable snapshot of a session record by SessionId, if present. */
  getSession(sessionId: SessionId): OcapSessionRecord | undefined;
  /** Returns the currently bound transport state for transport_id (or specific epoch), if bound. */
  getBoundTransport(transportId: string, epochId?: number): BoundTransportState | undefined;
  /** Counts active (non-closed) sessions pinned to a specific transport and epoch (INV-PROTO-008). */
  getActiveSessionCountForEpoch(transportId: string, epochId: number): number;
  getHypergraphStore(): HypergraphStore;
  getLatticeResolver(): LatticeResolver | undefined;
  getFsmEngine(): FsmEngine;
  getExtensionRegistry(): ExtensionRegistry;
  getDualCompiler(): DualCompiler;
}

export function throwProtoError(
  code: OcapErrorCode,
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
