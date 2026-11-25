import type {
  ConformanceLevel,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import type { ExtensionRegistry } from '@objectcore/extension-registry';
import {
  ContractError,
  type ContractExecutionContext,
  type ResolvedProjection,
} from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type { ProductLatticeRegistry } from '@objectcore/lattice-core';
import type {
  ClaimGraphQueryParams,
  ClaimGraphSnapshot,
  ProofVerifier,
  ProofVerifierOptions,
} from '@objectcore/proof-verifier';
import type {
  AgentAffordanceContract,
  AgentPolicyGuard,
  AgentSurfaceCompiledEvent,
  AgentSurfaceIR,
  CompileAgentSurfaceInput,
  CompileDualSurfaceInput,
  CompileHumanSurfaceInput,
  CrossSurfaceParityDriftDetectedEvent,
  CrossSurfaceParityProof,
  CrossSurfaceParityProvenEvent,
  DualSurfaceCompilationBundle,
  ExperienceComponentNode,
  HumanAffordanceSpec,
  HumanExperienceIR,
  HumanSurfaceCompiledEvent,
  OcCtrSurf001Contract,
  OcCtrSurf001ErrorCode,
  OcCtrSurf002Contract,
  OcCtrSurf002ErrorCode,
  OcCtrSurf003Contract,
  OcCtrSurf003ErrorCode,
  RegisterSurfaceCompilerInput,
  SurfaceCompilerRegistrationReceipt,
  SurfaceTargetKind,
  VerifyParityInput,
} from '@objectcore/protocol-contracts';
import type {
  CanonicalProfile,
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';

export type DualCompilerErrorCode =
  | OcCtrSurf001ErrorCode
  | OcCtrSurf002ErrorCode
  | OcCtrSurf003ErrorCode;

export type DualCompilerEvent =
  | HumanSurfaceCompiledEvent
  | AgentSurfaceCompiledEvent
  | CrossSurfaceParityProvenEvent
  | CrossSurfaceParityDriftDetectedEvent;

export interface SurfacePluginRecord {
  plugin_id: string;
  target_kind: SurfaceTargetKind;
  semver: string;
  pure_emitter_digest: ContentDigest;
  author_principal: PrincipalId;
  plugin_digest: ContentDigest;
  registered_at_tx: number;
}

export interface HumanPluginEmitterResult {
  layout_tree?: ExperienceComponentNode[];
  interactive_affordances?: HumanAffordanceSpec[];
}

export interface AgentPluginEmitterResult {
  typed_capabilities?: AgentAffordanceContract[];
  policy_constraints?: AgentPolicyGuard[];
}

/** Pure emitter callback for OC-REG-SURFACE-COMPILER HUMAN_EXPERIENCE plugins (INV-SURF-007). */
export type HumanPluginEmitter = (params: {
  projection: ResolvedProjection;
  directive: RankedDecisionDirective;
  conformance_level: ConformanceLevel;
  eval_time_ns: number;
}) => HumanPluginEmitterResult;

/** Pure emitter callback for OC-REG-SURFACE-COMPILER AGENT_SURFACE plugins (INV-SURF-007). */
export type AgentPluginEmitter = (params: {
  projection: ResolvedProjection;
  directive: RankedDecisionDirective;
  canonical_profile: CanonicalProfile;
  eval_time_ns: number;
}) => AgentPluginEmitterResult;

export interface DualCompilerOptions {
  /** Optional S02 HypergraphStore used for claim closure verification and plugin persistence. */
  hypergraphStore?: HypergraphStore;
  /** Optional CapabilityToken used when reading/writing S02 assertions. */
  s02CapToken?: CapabilityToken;
  /** Optional ProductLatticeRegistry for 4D BRLC ordering & ancestor expansion. */
  latticeRegistry?: ProductLatticeRegistry;
  /** Optional S04 ProofVerifier instance; if omitted, an internal verifier is created. */
  proofVerifier?: ProofVerifier;
  /** Optional S14 ExtensionRegistry for resolving OC-REG-SURFACE-COMPILER plugins. */
  extensionRegistry?: ExtensionRegistry;
  /** Optional CapabilityToken used when calling S04 operations during CompileAndProveDualSurface. */
  s04CapToken?: CapabilityToken;
  /** Optional CapabilityToken chain used when resolving S14 extensions. */
  s14CapTokenChain?: CapabilityToken[];
  /** Active RootKeySet fallback for operations without input.root_key_set. */
  rootKeySet?: RootKeySet;
  /** Fresh RevocationFrontier fallback for operations without input.revocation_frontier. */
  revocationFrontier?: RevocationFrontier;
  /** Committed Merkle roots against which ProofReceipts are verified. */
  committedMerkleRoots?: ContentDigest[];
  /** Authorized verifier principals per ProofKind. */
  trustedVerifiers?: TrustedVerifierRegistry;
  /** Optional dynamic provider for active RootKeySet. */
  getRootKeySet?: () => RootKeySet;
  /** Optional dynamic provider for fresh RevocationFrontier. */
  getRevocationFrontier?: () => RevocationFrontier;
  /** Optional dynamic provider for committed Merkle roots. */
  getCommittedMerkleRoots?: () => ContentDigest[];
  /** Optional dynamic provider for TrustedVerifierRegistry. */
  getTrustedVerifiers?: () => TrustedVerifierRegistry;
  /** Optional delegation chain resolver for attenuated CapabilityTokens. */
  resolveTokenChain?: (token: CapabilityToken) => CapabilityToken[];
  /** Optional ResourceScopeDescriptor requirement passed to VerifyCapability. */
  requiredResourceScope?: ResourceScopeDescriptor;
  /** Optional axis ancestor closure resolver (x -> [x, ..., "*"]). */
  getAxisAncestors?: (axis: 'B' | 'R' | 'L' | 'C', value: string) => readonly string[];
  /** Optional Ed25519/P-256 private key used to sign issued PARITY_CERT / S04 ProofReceipts. */
  verifierPrivateKey?: string;
  /** Optional map of key_id -> private key for signing ProofReceipts. */
  verifierPrivateKeysByKeyId?: Record<string, string>;
  /** Optional PrincipalId used as ProofBundle.compiler_principal. */
  compilerPrincipal?: PrincipalId;
  /** Optional private key used to sign ProofBundle.compiler_signature. */
  compilerPrivateKey?: string;
  /** Optional fallback SignatureEnvelope for ProofBundle.compiler_signature. */
  compilerSignature?: SignatureEnvelope;
  /** Optional pinned design-token sets forwarded to S04 DesignA11y verifier. */
  allowedTokenSets?: ProofVerifierOptions['allowedTokenSets'];
  /** Optional pinned design-token resolver forwarded to S04 DesignA11y verifier. */
  resolveAllowedTokenSet?: ProofVerifierOptions['resolveAllowedTokenSet'];
  /** Require allowed_token_set_digest to resolve to a pinned S02 token set. */
  requirePinnedTokenSet?: boolean;
  /** Optional external ClaimGraphSnapshot forwarded to S04 VerifyClaimClosure. */
  claimGraph?: ClaimGraphSnapshot;
  /** Optional dynamic ClaimGraphSnapshot resolver forwarded to S04 VerifyClaimClosure. */
  getClaimGraphSnapshot?: (params: ClaimGraphQueryParams) => ClaimGraphSnapshot;
  /** Enforce full S01 VerifyCapability even when RootKeySet is omitted. */
  requireTcbVerification?: boolean;
  /** Host contract semver used for plugin compatibility checks (defaults to "1.0.0"). */
  hostContractSemver?: string;
  /** Optional pure HUMAN_EXPERIENCE plugin emitters keyed by plugin_id. */
  humanPluginEmitters?: Record<string, HumanPluginEmitter>;
  /** Optional pure AGENT_SURFACE plugin emitters keyed by plugin_id. */
  agentPluginEmitters?: Record<string, AgentPluginEmitter>;
  /** Optional listener invoked for emitted OC-EVT-SURF-* events. */
  onEvent?: (event: DualCompilerEvent) => void;
}

export interface DualCompiler
  extends OcCtrSurf001Contract,
    OcCtrSurf002Contract,
    OcCtrSurf003Contract {
  CompileHumanSurface(
    input: CompileHumanSurfaceInput,
    ctx?: ContractExecutionContext
  ): HumanExperienceIR;
  RegisterSurfaceCompilerPlugin(
    input: RegisterSurfaceCompilerInput,
    ctx?: ContractExecutionContext
  ): SurfaceCompilerRegistrationReceipt;
  CompileAgentSurface(
    input: CompileAgentSurfaceInput,
    ctx?: ContractExecutionContext
  ): AgentSurfaceIR;
  CompileAndProveDualSurface(
    input: CompileDualSurfaceInput,
    ctx?: ContractExecutionContext
  ): DualSurfaceCompilationBundle;
  VerifyCrossSurfaceParity(
    input: VerifyParityInput,
    ctx?: ContractExecutionContext
  ): CrossSurfaceParityProof;
  /** Returns all emitted OC-EVT-SURF-* events in deterministic emission order. */
  getEvents(): readonly DualCompilerEvent[];
  /** Returns registered OC-REG-SURFACE-COMPILER plugin receipts. */
  getRegisteredPlugins(): readonly SurfaceCompilerRegistrationReceipt[];
  /** Exposes the underlying S04 ProofVerifier instance. */
  getProofVerifier(): ProofVerifier;
}

export function throwSurfaceError(
  code: DualCompilerErrorCode,
  message: string,
  retryable = false
): never {
  throw new ContractError(code, message, retryable);
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
