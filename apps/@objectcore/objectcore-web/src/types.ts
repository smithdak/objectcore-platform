import type { A2aAgentCard, A2aProtocolAdapter } from '@objectcore/agent-a2a';
import type { McpProtocolAdapter, McpResourceDescriptor } from '@objectcore/agent-mcp';
import type { OcapProtocolServer, OcapWireResponseFrame } from '@objectcore/agent-ocap';
import {
  ContractError,
  type ConstitutionalPolicyContract,
  type ContractExecutionContext,
  type DogfoodRouteProjection,
  type DogfoodRouteRequest,
  type OcCtrBoot001Contract,
  type OcCtrBoot001ErrorCode,
} from '@objectcore/company-contracts';
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type {
  ClaimClosurePolicy,
  ConformanceLevel,
  ProofBundle,
  ProofBundleVerificationResult,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import type {
  BranchId,
  CanonicalMap,
  HyperEdgeInput,
  HyperNodeInput,
  LatticeCoord,
  ResolvedProjection,
  TxCommitHash,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver, ProductLatticeRegistry } from '@objectcore/lattice-core';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type {
  AgentSurfaceIR,
  CrossSurfaceParityProof,
  HumanExperienceIR,
  ProtocolSemver,
  ProtocolTransportSpec,
} from '@objectcore/protocol-contracts';
import type {
  AutonomyTier,
  CanonicalProfile,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type ObjectCoreWebErrorCode = OcCtrBoot001ErrorCode;

export const DEFAULT_OBJECTCORE_BRAND = 'objectcore.ai' as const;

export const DEFAULT_OBJECTCORE_CHANNELS = [
  'human_web',
  'agent_mcp',
  'api_protocol',
] as const;

export const DEFAULT_S22_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S22'] },
  node_prefixes: ['/subsystems/s22'],
  max_blast_radius_tier: 'LOW',
};

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export function throwBootError(
  code: ObjectCoreWebErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === 'object' &&
    value !== null &&
    !Array.isArray(value) &&
    Object.getPrototypeOf(value) === Object.prototype
  );
}

export interface ObjectCoreWebSurfaceProjectedEvent {
  readonly event_id: 'OC-EVT-WEB-SURFACE-PROJECTED';
  readonly emission_guarantee: 'best-effort-telemetry';
  readonly payload: DogfoodRouteProjection;
}

export interface ObjectCoreWebDriftDetectedEvent {
  readonly event_id: 'OC-EVT-WEB-SURFACE-DRIFT';
  readonly emission_guarantee: 'exactly-once-ledger';
  readonly payload: {
    route_path: string;
    reason: string;
    tx_commit_hash: TxCommitHash;
    lattice_coord: LatticeCoord;
  };
}

export type ObjectCoreWebEvent =
  | ObjectCoreWebSurfaceProjectedEvent
  | ObjectCoreWebDriftDetectedEvent;

export interface ObjectCoreWebRouteDefinition {
  route_path: string;
  title: string;
  entity_ids: string[];
  conformance_level?: ConformanceLevel;
  canonical_profile?: CanonicalProfile;
  claim_policy?: ClaimClosurePolicy;
  directive?: RankedDecisionDirective;
  directive_builder?: (params: {
    route_path: string;
    projection: ResolvedProjection;
    eval_time_ns: number;
  }) => RankedDecisionDirective;
  autonomy_tier?: AutonomyTier;
  requires_human_signoff?: boolean;
  pinned_tx_commit_hash?: TxCommitHash;
  pinned_human_ir_digest?: ContentDigest;
  pinned_agent_ir_digest?: ContentDigest;
  allow_empty_projection?: boolean;
}

export interface ObjectCoreWebOptions {
  /** S02 HypergraphStore backing objectcore.ai routes and company nodes. */
  hypergraphStore?: HypergraphStore;
  /** S02 LatticeResolver for 4D BRLC coordinate resolution. */
  latticeResolver?: LatticeResolver;
  /** Optional ProductLatticeRegistry for BRLC axis specialization checks. */
  latticeRegistry?: ProductLatticeRegistry;
  /** S04 ProofVerifier for ProofBundle verification. */
  proofVerifier?: ProofVerifier;
  /** S06 DualCompiler for atomic HumanExperienceIR / AgentSurfaceIR compilation. */
  dualCompiler?: DualCompiler;
  /** Optional S07 MCP adapter for live protocol query execution. */
  mcpAdapter?: McpProtocolAdapter;
  /** Optional S07 OCAP server for live protocol query execution. */
  ocapServer?: OcapProtocolServer;
  /** Optional S07 A2A adapter for live protocol query execution. */
  a2aAdapter?: A2aProtocolAdapter;
  /** Optional S14 ExtensionRegistry for resolving active transport specs. */
  extensionRegistry?: ExtensionRegistry;
  /** Optional S21 CompanyGovernanceService for policy/freeze inspection. */
  governanceService?: CompanyGovernanceService;
  /** Optional ConstitutionalPolicyContract associated with objectcore.ai. */
  policyContract?: ConstitutionalPolicyContract;
  /** Fail closed if an attached governanceService or policyContract is emergency-frozen. */
  enforceFreezeOnRead?: boolean;
  /** Require active S07 session verification via attached protocol adapter. */
  requireActiveProtocolSession?: boolean;
  /** Initial route definitions for objectcore.ai. */
  routes?: readonly ObjectCoreWebRouteDefinition[];
  /** Active RootKeySet used for S01/S04/S06 verification. */
  rootKeySet?: RootKeySet;
  /** Dynamic RootKeySet provider. */
  getRootKeySet?: () => RootKeySet;
  /** Fresh RevocationFrontier used for S01/S04/S06 verification. */
  revocationFrontier?: RevocationFrontier;
  /** Dynamic RevocationFrontier provider. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** TrustedVerifierRegistry for S04 ProofBundle verification. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Dynamic TrustedVerifierRegistry provider. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Committed Merkle roots for ProofReceipt validation. */
  committedMerkleRoots?: ContentDigest[];
  /** Enforce full S01 VerifyCapability even when rootKeySet is omitted. */
  requireTcbVerification?: boolean;
  /** Optional resolver for delegated CapabilityToken chains. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor override for OC-CAP-BOOT-SERVE checks. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Internal S02 read capability token for HypergraphStore / LatticeResolver. */
  s02CapToken?: CapabilityToken;
  /** Internal S04 proof verification capability token. */
  s04CapToken?: CapabilityToken;
  /** Internal S06 dual-surface compilation/proof capability token. */
  s06CapToken?: CapabilityToken;
  /** Proposer principal ID used during S06 CompileAndProveDualSurface (must differ from verifierPrincipal). */
  proposerPrincipalId?: string;
  /** Verifier principal used to attest parity/design/claim receipts. */
  verifierPrincipal?: PrincipalId;
  /** Private key hex for verifierPrincipal. */
  verifierPrivateKey?: string;
  /** Responder principal used to sign S07 DeterministicResponseEnvelope. */
  responderPrincipal?: PrincipalId;
  /** Private key hex for responderPrincipal. */
  responderPrivateKey?: string;
  /** Optional default ConformanceLevel (defaults to WCAG_22_AA). */
  defaultConformanceLevel?: ConformanceLevel;
  /** Optional default CanonicalProfile (defaults to OC-CANON-JSON-v1). */
  defaultCanonicalProfile?: CanonicalProfile;
  /** Optional default ClaimClosurePolicy. */
  defaultClaimPolicy?: ClaimClosurePolicy;
  /** Optional listener invoked on emitted OC-EVT-WEB-* events. */
  onEvent?: (event: ObjectCoreWebEvent) => void;
}

export interface HtmlRenderOptions {
  title?: string;
  lang?: string;
  route_path?: string;
  agent_ir_digest?: ContentDigest;
  parity_proof_digest?: ContentDigest;
  proof_bundle_digest?: ContentDigest;
  canonical_url?: string;
  csp_header?: string;
}

export type WebResponseFormat = 'auto' | 'html' | 'json' | 'agent-json';

export interface RenderRouteHttpRequest {
  route_request: DogfoodRouteRequest;
  format?: WebResponseFormat;
  accept_header?: string;
  html_options?: HtmlRenderOptions;
  include_proof_bundle_in_json?: boolean;
}

export interface DualSurfaceRouteResult {
  projection: DogfoodRouteProjection;
  resolved_projection: ResolvedProjection;
  human_ir: HumanExperienceIR;
  agent_ir: AgentSurfaceIR;
  parity_proof: CrossSurfaceParityProof;
  proof_bundle: ProofBundle;
  proof_verification: ProofBundleVerificationResult;
  rendered_html: string;
  rendered_agent_json: string;
}

export interface RenderedWebResponse {
  status: 200;
  format: 'html' | 'json';
  content_type: string;
  body: string;
  headers: Record<string, string>;
  dom_digest: ContentDigest;
  csp_digest: ContentDigest;
  projection: DogfoodRouteProjection;
  human_ir: HumanExperienceIR;
  agent_ir: AgentSurfaceIR;
  parity_proof: CrossSurfaceParityProof;
  proof_bundle: ProofBundle;
  proof_verification: ProofBundleVerificationResult;
}

export interface VerifyRouteBundleParams {
  expected_lattice_scope?: LatticeScopeDescriptor;
  required_proof_kinds?: readonly ('PARITY_CERT' | 'DESIGN_A11Y' | 'CLAIM_EVIDENCE')[];
  trusted_verifiers?: TrustedVerifierRegistry;
  root_key_set?: RootKeySet;
  revocation_frontier?: RevocationFrontier;
  now_tx?: number;
  now_utc_ms?: number;
  cap_token?: CapabilityToken;
}

export interface SeedObjectCoreRouteSpec {
  route_path: string;
  title: string;
  nodes: HyperNodeInput[];
  edges?: HyperEdgeInput[];
  lattice_coord?: LatticeCoord;
  valid_window?: ValidWindow;
  conformance_level?: ConformanceLevel;
  claim_policy?: ClaimClosurePolicy;
}

export interface SeedObjectCoreRoutesInput {
  branch_id?: BranchId;
  valid_window: ValidWindow;
  eval_time_ns: number;
  cap_token: CapabilityToken;
  custom_routes?: readonly SeedObjectCoreRouteSpec[];
}

export interface SeedObjectCoreRoutesResult {
  branch_id: BranchId;
  tx_commit_hash: TxCommitHash;
  registered_routes: string[];
  registered_transports: ProtocolTransportSpec['protocol_family'][];
  node_count: number;
  edge_count: number;
}

export interface McpSurfaceResourceProjection {
  route_path: string;
  tx_commit_hash: TxCommitHash;
  lattice_coord: LatticeCoord;
  resources: Array<McpResourceDescriptor & { text: string }>;
  agent_surface: AgentSurfaceIR;
  parity_proof: CrossSurfaceParityProof;
}

export interface OcapSurfaceFrameProjection {
  route_path: string;
  frame: OcapWireResponseFrame;
  encoded_bytes: Uint8Array;
  projection: DogfoodRouteProjection;
}

export interface ProjectA2aCardParams {
  agent_id: string;
  name: string;
  description?: string;
  transport_id?: string;
  protocol_version?: ProtocolSemver;
  _preservedExtensions?: CanonicalMap;
}

export interface ObjectCoreWebSurface
  extends Pick<OcCtrBoot001Contract, 'ServeDogfoodSurface'> {
  ServeDogfoodSurface(
    input: DogfoodRouteRequest,
    ctx?: ContractExecutionContext
  ): DogfoodRouteProjection;

  projectDualSurfaceRoute(
    input: DogfoodRouteRequest,
    ctx?: ContractExecutionContext
  ): DualSurfaceRouteResult;

  renderRouteResponse(
    input: RenderRouteHttpRequest,
    ctx?: ContractExecutionContext
  ): RenderedWebResponse;

  renderHumanHtml(humanIr: HumanExperienceIR, options?: HtmlRenderOptions): string;

  renderAgentJson(
    projection: DogfoodRouteProjection,
    extras?: {
      parity_proof?: CrossSurfaceParityProof;
      proof_bundle?: ProofBundle;
      human_ir?: HumanExperienceIR;
    }
  ): string;

  verifyProjectedRouteBundle(
    bundle: ProofBundle,
    humanIr: HumanExperienceIR,
    agentIr: AgentSurfaceIR,
    params?: VerifyRouteBundleParams,
    ctx?: ContractExecutionContext
  ): ProofBundleVerificationResult;

  registerRoute(route: ObjectCoreWebRouteDefinition): void;
  getRoute(routePath: string): ObjectCoreWebRouteDefinition | undefined;
  listRoutes(): readonly ObjectCoreWebRouteDefinition[];
  pinRouteSnapshot(
    routePath: string,
    expectedTxCommitHash: TxCommitHash,
    expectedHumanIrDigest?: ContentDigest,
    expectedAgentIrDigest?: ContentDigest
  ): void;
  clearRoutePin(routePath: string): void;

  seedDefaultObjectCoreRoutes(
    input: SeedObjectCoreRoutesInput,
    ctx?: ContractExecutionContext
  ): SeedObjectCoreRoutesResult;

  projectMcpSurfaceResource(
    input: DogfoodRouteRequest,
    ctx?: ContractExecutionContext
  ): McpSurfaceResourceProjection;

  projectA2aAgentCard(
    input: DogfoodRouteRequest,
    params: ProjectA2aCardParams,
    ctx?: ContractExecutionContext
  ): A2aAgentCard;

  encodeOcapSurfaceFrame(
    input: DogfoodRouteRequest,
    frameParams?: { frame_id?: string; version?: ProtocolSemver },
    ctx?: ContractExecutionContext
  ): OcapSurfaceFrameProjection;

  getHypergraphStore(): HypergraphStore;
  getLatticeResolver(): LatticeResolver;
  getProofVerifier(): ProofVerifier;
  getDualCompiler(): DualCompiler;
  getEvents(): readonly ObjectCoreWebEvent[];
}

export type { SignatureEnvelope };
