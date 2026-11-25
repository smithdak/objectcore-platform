import type {
  ClaimClosurePolicy,
  ConformanceLevel,
  ExtensionRegistrationReceipt,
  RankedDecisionDirective
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import type { FsmEngine } from '@objectcore/fsm-engine';
import type {
  BranchId,
  CanonicalMap,
  LatticeCoord,
  ResolvedProjection,
  TxCommitHash
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type {
  ActVerbRequest,
  ActVerbResponse,
  AgentAffordanceContract,
  AgentClaimBinding,
  AgentPolicyGuard,
  AgentSurfaceIR,
  BindProtocolTransportRequest,
  CloseSessionRequest,
  ContractExecutionContext,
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
  ProtocolRejectionPayload,
  ProtocolSemver,
  ProtocolSessionClosedEvent,
  ProtocolSessionOpenedEvent,
  ProtocolSimulationExecutedEvent,
  ProtocolTransportBoundEvent,
  ProtocolTransportSpec,
  ProtocolVerb,
  QueryVerbRequest,
  QueryVerbResponse,
  SessionCloseReceipt,
  SessionHandshakeRequest,
  SessionHandshakeResponse,
  SessionId,
  SimulateBranchActionRequest,
  SimulateBranchActionResponse,
  TransportBindingReceipt
} from '@objectcore/protocol-contracts';
import type {
  AutonomyTier,
  BlastRadiusTier,
  CanonicalProfile,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry
} from '@objectcore/tcb-contracts';
import type { TcbKernelService } from '@objectcore/tcb-kernel';

export type A2aProtocolErrorCode = OcCtrProto001ErrorCode | OcCtrProto002ErrorCode;

export type A2aProtocolEvent =
  | ProtocolSessionOpenedEvent
  | ProtocolSessionClosedEvent
  | ProtocolTransportBoundEvent
  | ProtocolSimulationExecutedEvent
  | ProtocolActCommittedEvent
  | ProtocolActRejectedEvent;

/** Typed skill descriptor projected from S06::AgentAffordanceContract onto an A2A Agent Card. */
export interface A2aAgentSkill {
  skill_id: string;
  affordance_id: string;
  action_id: string;
  required_cap_action: string;
  input_schema_digest: ContentDigest;
  output_schema_digest: ContentDigest;
  supports_dry_run: boolean;
  blast_radius_tier: BlastRadiusTier;
  human_root_only: boolean;
}

/** Signed A2A Agent Card projected deterministically from S06::AgentSurfaceIR. */
export interface A2aAgentCard {
  card_id: string;
  agent_id: string;
  name: string;
  description: string;
  protocol_family: 'A2A';
  transport_id: string;
  protocol_version: ProtocolSemver;
  tx_commit_hash: TxCommitHash;
  target_coord: LatticeCoord;
  agent_ir_digest: ContentDigest;
  skills: A2aAgentSkill[];
  policy_constraints: AgentPolicyGuard[];
  claim_bindings: AgentClaimBinding[];
  required_capabilities: string[];
  supported_verbs: ProtocolVerb[];
  responder_principal: PrincipalId;
  card_digest: ContentDigest;
  card_signature: SignatureEnvelope;
  _preservedExtensions?: CanonicalMap;
}

/** Input payload for projecting a signed A2A Agent Card from S06::AgentSurfaceIR. */
export interface ProjectAgentCardInput {
  agent_id: string;
  name: string;
  description?: string;
  transport_id: string;
  protocol_version?: ProtocolSemver;
  surface_ir: AgentSurfaceIR;
  responder_principal?: PrincipalId;
  responder_private_key?: string;
  _preservedExtensions?: CanonicalMap;
}

/** Verification outcome for a signed A2A Agent Card. */
export interface A2aAgentCardVerificationResult {
  valid: boolean;
  card_digest_valid: boolean;
  signature_valid: boolean;
  card_digest: ContentDigest;
  signer_id: string;
  reason?: string;
}

/** Verification options for verifyDeterministicResponseEnvelope. */
export interface VerifyEnvelopeOptions {
  responderPrincipal?: PrincipalId;
  rootKeySet?: RootKeySet;
  revocationFrontier?: RevocationFrontier;
  nowUtcMs?: number;
  expectedSessionId?: SessionId;
  expectedVerb?: ProtocolVerb;
}

/** Result of verifying a DeterministicResponseEnvelope. */
export interface EnvelopeVerificationResult {
  valid: boolean;
  payload_digest_valid: boolean;
  response_digest_valid: boolean;
  signature_valid: boolean;
  envelope_id: string;
  response_digest: ContentDigest;
  reason?: string;
}

/** Request payload for A2A task delegation across sub-agent hops. */
export interface A2aTaskDelegationRequest {
  task_id: string;
  session_id: SessionId;
  verb: ProtocolVerb;
  /** Optional capability attenuation step executed before running the delegated task verb. */
  delegation?: DelegateSessionCapabilityRequest;
  query?: Omit<QueryVerbRequest, 'session_id' | 'cap_token'> & { cap_token?: CapabilityToken };
  simulate?: Omit<SimulateBranchActionRequest, 'session_id' | 'cap_token'> & {
    cap_token?: CapabilityToken;
  };
  act?: Omit<ActVerbRequest, 'session_id' | 'cap_token'> & { cap_token?: CapabilityToken };
  /** When true on ACT, runs a pre-flight SimulateBranchAction dry-run check first and aborts if unsafe. */
  require_dry_run_before_act?: boolean;
  /** Optional speculative simulation request used when require_dry_run_before_act is true. */
  preflight_simulation?: Omit<SimulateBranchActionRequest, 'session_id' | 'cap_token'> & {
    cap_token?: CapabilityToken;
  };
  metadata?: CanonicalMap;
}

/** Cryptographic receipt returned for an A2A delegated task execution. */
export interface A2aTaskReceipt {
  task_id: string;
  session_id: SessionId;
  delegate_principal: PrincipalId;
  delegated_token_digest: ContentDigest;
  delegation_depth: number;
  verb: ProtocolVerb;
  status: 'COMPLETED' | 'SIMULATED' | 'REJECTED';
  envelope: DeterministicResponseEnvelope;
  query_response?: QueryVerbResponse;
  simulation_response?: SimulateBranchActionResponse;
  act_response?: ActVerbResponse;
  rejection?: ProtocolRejectionPayload;
  task_receipt_digest: ContentDigest;
  responder_signature: SignatureEnvelope;
}

/** Internal/inspectable state of a bound protocol transport epoch. */
export interface BoundTransportRecord {
  transport_id: string;
  epoch_id: number;
  spec: ProtocolTransportSpec;
  registration_receipt: ExtensionRegistrationReceipt;
  author_principal: PrincipalId;
  extension_digest: ContentDigest;
  bound_at_tx: number;
}

/** Internal/inspectable state of a capability-negotiated A2A protocol session. */
export interface A2aSessionRecord {
  session_id: SessionId;
  protocol_family: ProtocolFamily;
  transport_id: string;
  epoch_id: number;
  client_principal: PrincipalId;
  negotiated_version: ProtocolSemver;
  effective_cap_vec: string[];
  session_cap_token: CapabilityToken;
  effective_lattice_scope: LatticeScopeDescriptor;
  effective_resource_scope: ResourceScopeDescriptor;
  max_autonomy_tier: AutonomyTier;
  pinned_tx_snapshot: TxCommitHash;
  expires_at_tx: number;
  expires_at_ns: number;
  closed: boolean;
  closed_at_tx: number | null;
  closed_at_ns: number | null;
  delegated_tokens: CapabilityToken[];
}

export interface DirectiveResolverParams {
  branch_id: BranchId;
  lattice_coord: LatticeCoord;
  projection: ResolvedProjection;
  surface_route: string | null;
  eval_time_ns: number;
}

/** Configuration options for createA2aProtocolAdapter(). */
export interface A2aProtocolAdapterOptions {
  /** S01 TCB kernel service (optional; instantiated if omitted). */
  tcbKernel?: TcbKernelService;
  /** S02 Hypergraph store (optional; instantiated if omitted). */
  hypergraphStore?: HypergraphStore;
  /** S02 4D BRLC Lattice resolver (optional; instantiated if omitted). */
  latticeResolver?: LatticeResolver;
  /** S03 Executable FSM engine (optional; instantiated if omitted). */
  fsmEngine?: FsmEngine;
  /** S14 Extension registry (optional; instantiated if omitted). */
  extensionRegistry?: ExtensionRegistry;
  /** S06 Dual-Surface compiler (optional; instantiated if omitted). */
  dualCompiler?: DualCompiler;
  /** Active RootKeySet used for S01 signature, capability, and proof verification. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback when an input omits one. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots for S01 VerifyProofReceipt. */
  committedMerkleRoots?: ContentDigest[];
  /** Authorized verifier principals per ProofKind for S01 VerifyProofReceipt. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic trust anchor providers. */
  getRootKeySet?: () => RootKeySet;
  getRevocationFrontier?: () => RevocationFrontier;
  getCommittedMerkleRoots?: () => ContentDigest[];
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional delegation chain resolver for single CapabilityToken verb inputs. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional default ResourceScopeDescriptor requirement for protocol operations. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional service-level CapabilityTokens passed when calling internal S02/S03/S06/S14 dependencies. */
  s02CapToken?: CapabilityToken;
  s03CapToken?: CapabilityToken;
  s06CapToken?: CapabilityToken;
  s14CapTokenChain?: CapabilityToken[];
  /** Optional RankedDecisionDirective provider for S06 CompileAgentSurface. */
  getDirective?: (params: DirectiveResolverParams) => RankedDecisionDirective;
  /** Optional S06 canonical profile (defaults to "OC-CANON-JSON-v1"). */
  canonicalProfile?: CanonicalProfile;
  /** Optional compiler plugin id passed to S06 CompileAgentSurface. */
  compilerPluginId?: string | null;
  /** Optional conformance level & claim policy for include_parity_proof in ExecuteQuery. */
  conformanceLevel?: ConformanceLevel;
  claimPolicy?: ClaimClosurePolicy;
  /** Responder identity & signing key for DeterministicResponseEnvelope, AgentCard, and A2aTaskReceipt. */
  responderPrincipal?: PrincipalId;
  responderPrivateKey?: string;
  /** Optional active hot-swap id map keyed by transport_id for PHASE_2_DUAL_EPOCH_DRAIN awareness. */
  getHotSwapIdForTransport?: (transportId: string) => string | undefined;
  /** Optional max autonomy tier cap (defaults to "A2" for autonomous agents, "A3" for human roots). */
  maxAutonomyTier?: AutonomyTier;
  /** Optional pre-bound transport specs registered during adapter construction (testing/bootstrap convenience). */
  initialTransports?: BoundTransportRecord[];
  /** Optional initial TxCommitHash when hypergraphStore has no commits yet. */
  initialTxSnapshotHash?: TxCommitHash;
  /** Enforce full S01 verification (defaults to true). */
  requireTcbVerification?: boolean;
  /** Optional event listener for OC-EVT-PROTO-* events. */
  onEvent?: (event: A2aProtocolEvent) => void;
}

/** Complete A2A Protocol Adapter implementing OC-CTR-PROTO-001, OC-CTR-PROTO-002, and A2A AgentCard/Task transport. */
export interface A2aProtocolAdapter extends OcCtrProto001Contract, OcCtrProto002Contract {
  NegotiateSession(
    input: SessionHandshakeRequest,
    ctx?: ContractExecutionContext
  ): SessionHandshakeResponse;
  DelegateSessionCapability(
    input: DelegateSessionCapabilityRequest,
    ctx?: ContractExecutionContext
  ): CapabilityToken;
  BindProtocolTransport(
    input: BindProtocolTransportRequest,
    ctx?: ContractExecutionContext
  ): TransportBindingReceipt;
  CloseSession(input: CloseSessionRequest, ctx?: ContractExecutionContext): SessionCloseReceipt;
  ExecuteQuery(input: QueryVerbRequest, ctx?: ContractExecutionContext): QueryVerbResponse;
  SimulateBranchAction(
    input: SimulateBranchActionRequest,
    ctx?: ContractExecutionContext
  ): SimulateBranchActionResponse;
  ExecuteAct(input: ActVerbRequest, ctx?: ContractExecutionContext): ActVerbResponse;

  /** Projects S06::AgentSurfaceIR.typed_capabilities into a signed A2A Agent Card. */
  projectAgentCard(input: ProjectAgentCardInput): A2aAgentCard;
  /** Verifies an A2A Agent Card's canonical digest and responder signature. */
  verifyAgentCard(
    card: A2aAgentCard,
    options?: {
      rootKeySet?: RootKeySet;
      revocationFrontier?: RevocationFrontier;
      nowUtcMs?: number;
    }
  ): A2aAgentCardVerificationResult;
  /** Executes an A2A task delegation with optional monotonic capability attenuation and verified response envelope. */
  delegateTask(request: A2aTaskDelegationRequest, ctx?: ContractExecutionContext): A2aTaskReceipt;
  /** Verifies a DeterministicResponseEnvelope's payload_digest, response_digest, and responder_signature. */
  verifyResponseEnvelope(
    envelope: DeterministicResponseEnvelope,
    options?: VerifyEnvelopeOptions
  ): EnvelopeVerificationResult;

  /** Inspection helpers for telemetry, draining, and audit. */
  getEvents(): readonly A2aProtocolEvent[];
  getSession(sessionId: SessionId): A2aSessionRecord | undefined;
  getBoundTransport(transportId: string, epochId?: number): BoundTransportRecord | undefined;
  getAgentCards(): readonly A2aAgentCard[];
  getTaskReceipts(): readonly A2aTaskReceipt[];
  getResponderPrincipal(): PrincipalId;
}

export type { AgentAffordanceContract, ContractExecutionContext };
