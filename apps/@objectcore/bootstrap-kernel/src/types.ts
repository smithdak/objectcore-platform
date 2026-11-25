import type { A2aProtocolAdapter } from '@objectcore/agent-a2a';
import type { McpProtocolAdapter } from '@objectcore/agent-mcp';
import type { OcapProtocolServer } from '@objectcore/agent-ocap';
import {
  ContractError,
  type AgentActionEnvelope,
  type AgentActionEnvelopeAdmittedEvent,
  type BootstrapCompanyRole,
  type DogfoodRouteProjection,
  type DogfoodRouteRequest,
  type GenesisBootCompletedEvent,
  type GenesisBootRequest,
  type GenesisBootSequence,
  type MintRoleCapabilityRequest,
  type OcCtrBoot001Contract,
  type OcCtrBoot001ErrorCode,
  type ScopedRoleCapabilityMintedEvent,
  type SubstrateBypassBlockedEvent,
  type SubstrateEnforcementResult,
} from '@objectcore/company-contracts';
import type { CompanyGovernanceService } from '@objectcore/company-primitives';
import type { DualCompiler } from '@objectcore/dual-compiler';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import type { ContractExecutionContext } from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { LatticeResolver } from '@objectcore/lattice-core';
import type { ProofVerifier } from '@objectcore/proof-verifier';
import type {
  ProtocolFamily,
  ProtocolVerb,
  SessionHandshakeResponse,
  SessionId,
  TransportBindingReceipt,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type BootstrapErrorCode = OcCtrBoot001ErrorCode;

export type BootstrapKernelEvent =
  | GenesisBootCompletedEvent
  | ScopedRoleCapabilityMintedEvent
  | AgentActionEnvelopeAdmittedEvent
  | SubstrateBypassBlockedEvent;

export const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

export const DEFAULT_S22_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S22'] },
  node_prefixes: ['/subsystems/s22'],
  max_blast_radius_tier: 'LOW',
};

/** Unconditionally forbidden L0 capabilities for any BootstrapCompanyRole (INV-BOOT-003). */
export const FORBIDDEN_ROLE_CAPABILITIES: ReadonlySet<string> = new Set([
  'OC-CAP-TCB-ADMIT-L0',
  'OC-CAP-TCB-ROTATE-ROOT',
]);

/** Required built-in transport protocol families pre-seeded at Stage 2 GENESIS_GRAPH. */
export const REQUIRED_GENESIS_PROTOCOL_FAMILIES: readonly ProtocolFamily[] = [
  'OCAP',
  'MCP',
  'A2A',
];

/** Canonical company hypergraph schemas registered during Stage 2 GENESIS_GRAPH. */
export const GENESIS_COMPANY_SCHEMAS: readonly string[] = [
  'SpecNode',
  'ADREdge',
  'TaskNode',
  'ClaimNode',
  'EngagementNode',
];

/** Maps S07 ProtocolVerb to its mandatory S01 capability action. */
export const PROTOCOL_VERB_CAP_ACTIONS: Readonly<Record<ProtocolVerb, string>> = {
  QUERY: 'OC-CAP-PROTO-QUERY',
  SIMULATE_BRANCH_ACTION: 'OC-CAP-PROTO-SIMULATE',
  ACT: 'OC-CAP-PROTO-ACT',
};

/** Default least-privilege capability actions provisioned per BootstrapCompanyRole at Stage 3. */
export const DEFAULT_ROLE_CAPABILITY_ACTIONS: Readonly<
  Record<BootstrapCompanyRole, readonly string[]>
> = {
  ENG_AGENT_ROLE: [
    'OC-CAP-PROTO-SESSION-OPEN',
    'OC-CAP-PROTO-QUERY',
    'OC-CAP-PROTO-SIMULATE',
    'OC-CAP-PROTO-ACT',
    'OC-CAP-GRAPH-READ',
    'OC-CAP-GRAPH-WRITE',
    'OC-CAP-GRAPH-BRANCH-FORK',
  ],
  EXP_AGENT_ROLE: [
    'OC-CAP-PROTO-SESSION-OPEN',
    'OC-CAP-PROTO-QUERY',
    'OC-CAP-PROTO-SIMULATE',
    'OC-CAP-PROTO-ACT',
    'OC-CAP-SURF-COMPILE',
    'OC-CAP-SURF-READ',
  ],
  DELIVERY_AGENT_ROLE: [
    'OC-CAP-PROTO-SESSION-OPEN',
    'OC-CAP-PROTO-QUERY',
    'OC-CAP-PROTO-SIMULATE',
    'OC-CAP-PROTO-ACT',
    'OC-CAP-GRAPH-READ',
  ],
  SELF_IMPROVEMENT_ROLE: [
    'OC-CAP-PROTO-SESSION-OPEN',
    'OC-CAP-PROTO-QUERY',
    'OC-CAP-PROTO-SIMULATE',
    'OC-CAP-GRAPH-READ',
  ],
};

export interface BootstrapSigningIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
}

export interface BootstrapKernelOptions {
  /** Optional S02 HypergraphStore instance (created internally if omitted). */
  hypergraphStore?: HypergraphStore;
  /** Optional S02 LatticeResolver instance (created internally if omitted). */
  latticeResolver?: LatticeResolver;
  /** Optional S04 ProofVerifier instance (created internally if omitted). */
  proofVerifier?: ProofVerifier;
  /** Optional S06 DualCompiler instance (created internally if omitted). */
  dualCompiler?: DualCompiler;
  /** Optional S14 ExtensionRegistry instance (created internally if omitted). */
  extensionRegistry?: ExtensionRegistry;
  /** Optional S21 CompanyGovernanceService instance (created internally if omitted). */
  governanceService?: CompanyGovernanceService;
  /** Optional S07 OCAP protocol server (created internally if omitted). */
  ocapServer?: OcapProtocolServer;
  /** Optional S07 MCP protocol adapter (created internally if omitted). */
  mcpAdapter?: McpProtocolAdapter;
  /** Optional S07 A2A protocol adapter (created internally if omitted). */
  a2aAdapter?: A2aProtocolAdapter;
  /** Optional fallback RootKeySet before ExecuteGenesisBoot runs. */
  rootKeySet?: RootKeySet;
  /** Optional fallback RevocationFrontier before ExecuteGenesisBoot runs. */
  revocationFrontier?: RevocationFrontier;
  /** Optional fallback TrustedVerifierRegistry. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Optional committed Merkle roots forwarded to S04 ProofVerifier. */
  committedMerkleRoots?: ContentDigest[];
  /** Optional required ResourceScopeDescriptor override for S22 capability checks. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional S02 CapabilityToken override for graph writes/queries. */
  s02CapToken?: CapabilityToken;
  /** Optional S04 CapabilityToken override for VerifyProofBundle. */
  s04CapToken?: CapabilityToken;
  /** Optional S06 CapabilityToken override for DualCompiler calls. */
  s06CapToken?: CapabilityToken;
  /** Optional S07 CapabilityToken chain override for BindProtocolTransport. */
  s07CapTokenChain?: CapabilityToken[];
  /** Optional S14 CapabilityToken chain override for RegisterExtension / ResolveActiveExtension. */
  s14CapTokenChain?: CapabilityToken[];
  /** Optional S21 CapabilityToken chain override for VerifyRootCustodyAction. */
  s21CapTokenChain?: CapabilityToken[];
  /** Optional caller CapabilityToken chain checked for OC-CAP-BOOT-ENFORCE. */
  enforceCapTokenChain?: CapabilityToken[];
  /** Optional CapabilityToken chain resolver for single-token ServeDogfoodSurface calls. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional pre-configured MintRoleCapabilityRequests used during Stage 3 MINT_SCOPED_CAPABILITIES. */
  initialRoleMintRequests?: Partial<Record<BootstrapCompanyRole, MintRoleCapabilityRequest>>;
  /** Optional HUMAN_ROOT signing identity matching GenesisBootRequest cap_token_chain leaf for live Stage 3 MintScopedRoleCapability attenuation. */
  genesisRootSigner?: BootstrapSigningIdentity;
  /** Optional SYSTEM_KERNEL identity used by the kernel for boot receipts and directives. */
  kernelIdentity?: BootstrapSigningIdentity;
  /** Optional distinct SYSTEM_KERNEL verifier identity for CrossSurfaceParityProof and boot receipts. */
  verifierIdentity?: BootstrapSigningIdentity;
  /** Optional custom proof receipt digest validator invoked by EnforceAgentActionEnvelope. */
  verifyProofReceiptDigest?: (digest: ContentDigest, envelope: AgentActionEnvelope) => boolean;
  /** Optional synchronous listener invoked whenever an OC-EVT-BOOT-* event is emitted. */
  onEvent?: (event: BootstrapKernelEvent) => void;
}

export interface MintedSessionRecord {
  readonly session_id: SessionId;
  readonly protocol_family: ProtocolFamily;
  readonly transport_id: string;
  readonly role: BootstrapCompanyRole | null;
  readonly principal_id: string;
  readonly token: CapabilityToken;
  readonly handshake_response: SessionHandshakeResponse;
}

export interface BootstrapKernel extends OcCtrBoot001Contract {
  ExecuteGenesisBoot(
    input: GenesisBootRequest,
    ctx?: ContractExecutionContext
  ): GenesisBootSequence;
  MintScopedRoleCapability(
    input: MintRoleCapabilityRequest,
    ctx?: ContractExecutionContext
  ): CapabilityToken;
  EnforceAgentActionEnvelope(
    input: AgentActionEnvelope,
    ctx?: ContractExecutionContext
  ): SubstrateEnforcementResult;
  ServeDogfoodSurface(
    input: DogfoodRouteRequest,
    ctx?: ContractExecutionContext
  ): DogfoodRouteProjection;
  getGenesisSequence(genesisId?: string): GenesisBootSequence | undefined;
  getRoleCapability(role: BootstrapCompanyRole): CapabilityToken | undefined;
  getRoleSession(role: BootstrapCompanyRole): SessionHandshakeResponse | undefined;
  getMintedSession(sessionId: SessionId): MintedSessionRecord | undefined;
  getBoundTransport(transportId: string): TransportBindingReceipt | undefined;
  getEvents(): readonly BootstrapKernelEvent[];
  getHypergraphStore(): HypergraphStore;
  getLatticeResolver(): LatticeResolver;
  getExtensionRegistry(): ExtensionRegistry;
  getDualCompiler(): DualCompiler;
  getProofVerifier(): ProofVerifier;
  getGovernanceService(): CompanyGovernanceService;
  getOcapServer(): OcapProtocolServer;
  getMcpAdapter(): McpProtocolAdapter;
  getA2aAdapter(): A2aProtocolAdapter;
}

export function throwBootError(
  code: BootstrapErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}
