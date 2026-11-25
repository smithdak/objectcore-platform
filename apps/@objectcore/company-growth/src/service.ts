import { createA2aProtocolAdapter, type A2aProtocolAdapter } from '@objectcore/agent-a2a';
import {
  createMcpProtocolAdapter,
  createProtocolKernel,
  type McpProtocolAdapter,
  type ProtocolKernelRuntime,
} from '@objectcore/agent-mcp';
import { createOcapProtocolServer, type OcapProtocolServer } from '@objectcore/agent-ocap';
import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ContractError,
  type BRLCExperimentSession,
  type ClaimEvidenceBinding,
  type CompileExpDualSurfaceInput,
  type ExperiencePublishReceipt,
  type ExperiencePublishState,
  type LaunchBRLCExperimentInput,
  type OutcomeTelemetryEvent,
  type PublishExperienceInput,
  type RecordExpTelemetryInput,
  type RollbackExperienceInput,
  type VerifyExpClaimsInput,
} from '@objectcore/company-contracts';
import {
  createCompanyGovernanceService,
  type CompanyGovernanceService,
} from '@objectcore/company-primitives';
import {
  assertValidContentDigest,
  ComputeCanonicalDigest,
  contentDigestEquals,
} from '@objectcore/crypto-proofs';
import type {
  CandidateAction,
  ClaimClosureProofResult,
  ClaimNode,
  CounterexampleWitness,
  EdgeRenderEnvelope,
  EvidenceHyperEdge,
  EvidenceRecord,
  SymbolicGateResult,
  SymbolicVetoInvariant,
  VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import { createDualCompiler, type DualCompiler } from '@objectcore/dual-compiler';
import { createFsmEngine, type FsmEngine } from '@objectcore/fsm-engine';
import type {
  CanonicalMap,
  ContractExecutionContext,
  FSMInstanceState,
  InstanceId,
  LatticeCoord,
  RequestTransitionInput,
  TransitionReceipt,
  ValidWindow,
  VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import { createLatticeResolver, ProductLatticeRegistry, type LatticeResolver } from '@objectcore/lattice-core';
import {
  createMemoryLedger,
  findPiiViolation,
  type MemoryLedger,
} from '@objectcore/memory-ledger';
import {
  createNeuroSymbolicEngine,
  validatePiiFreeContext,
  type NeuroSymbolicEngine,
} from '@objectcore/neuro-symbolic-engine';
import {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  createDefaultProofVerifierIdentity,
  signProofDigest,
  toCanonicalAst,
  type ClaimGraphQueryParams,
  type ClaimGraphSnapshot,
  type ProofVerifier,
} from '@objectcore/proof-verifier';
import type {
  ActVerbRequest,
  ActVerbResponse,
  DualSurfaceCompilationBundle,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ProofReceipt,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import { formatContentDigestUrn } from '@objectcore/tcb-kernel';
import {
  authorizeExperienceCapability,
  buildExactLatticeScope,
  resolveGrowthTrustAnchors,
  verifyExperienceProofReceipt,
} from './auth.js';
import {
  createExperiencePublishFsmSpec,
  ensureExperienceFsmRegistered,
} from './fsm.js';
import {
  EXPERIENCE_FSM_ID,
  GLOBAL_LATTICE_SCOPE,
  throwExpError,
  type ArchiveExperienceInput,
  type GrowthTeamApp,
  type GrowthTeamAppOptions,
  type GrowthTeamEvent,
  type PromoteCanaryExperienceInput,
  type ReviseRolledBackExperienceInput,
  type SweepExpiredClaimsInput,
} from './types.js';

const UNBOUNDED_VALID_WINDOW: ValidWindow = {
  valid_from_ns: Number.MIN_SAFE_INTEGER,
  valid_to_ns: null,
};

const ALL_BRIDGE_ACTIONS = [
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-DIFF',
  'OC-CAP-GRAPH-BRANCH-MERGE',
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-SPEC-READ',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-FSM-TRANSITION-SIMULATE',
  'OC-CAP-PROOF-READ',
  'OC-CAP-PROOF-DESIGN-A11Y',
  'OC-CAP-PROOF-VERIFY-CLAIM',
  'OC-CAP-PROOF-EDGE-VERIFY',
  'OC-CAP-DECIDE-GATE',
  'OC-CAP-DECIDE-INFER',
  'OC-CAP-DECIDE-GOVERN',
  'OC-CAP-MEM-READ',
  'OC-CAP-MEM-WRITE',
  'OC-CAP-GOV-BUDGET-EVAL',
  'OC-CAP-GOV-APPROVAL-CREATE',
  'OC-CAP-GOV-TELEMETRY-WRITE',
  'OC-CAP-EXP-EXPERIMENT',
  'OC-CAP-EXP-ARCHIVE',
  'OC-CAP-EXP-COMPILE',
  'OC-CAP-EXP-VERIFY',
  'OC-CAP-EXP-PUBLISH',
  'OC-CAP-EXP-ROLLBACK',
  'OC-CAP-EXP-TELEMETRY',
];

const S24_SYSTEM_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:company-growth-s24',
  key_id: 'company-growth-s24-k1',
  key_epoch: 1,
  public_key_alg: 'ed25519',
  public_key_hex: '0'.repeat(64),
  trust_anchor_digest: ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { service: 'company-growth-s24-anchor' },
  }),
  kernel_measurement_digest: ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { service: 'company-growth-s24-measurement' },
  }),
};

function createInternalBridgeToken(actions: readonly string[] = ALL_BRIDGE_ACTIONS): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: 'tok-s24-internal-bridge',
    issuer: S24_SYSTEM_PRINCIPAL,
    subject: S24_SYSTEM_PRINCIPAL,
    actions: [...actions],
    lattice_scope: structuredClone(GLOBAL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 2,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: 's24-internal-bridge-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S24_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S24_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

function createEmptyRevocationFrontier(evalTx: number, evalUtcMs: number): RevocationFrontier {
  const body = {
    frontier_epoch: 1,
    issued_at_tx: evalTx,
    issued_at_utc_ms: evalUtcMs,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'revocation',
      profile: 'OC-CANON-JSON-v1',
      value: [],
    }),
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
  };
  return {
    ...body,
    frontier_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'revocation',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(body),
    }),
    signer_principal: S24_SYSTEM_PRINCIPAL,
    signature: {
      sig_alg: 'ed25519',
      key_id: S24_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S24_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'b'.repeat(128),
    },
  };
}

function isValidContentDigestShape(val: unknown): val is ContentDigest {
  if (!val || typeof val !== 'object') return false;
  try {
    assertValidContentDigest(val as ContentDigest, 'E_TCB_DIGEST_MISMATCH');
    return true;
  } catch {
    return false;
  }
}

function mergeUniqueInvariants(
  specInvariants: readonly SymbolicVetoInvariant[],
  gateInvariants: readonly SymbolicVetoInvariant[]
): SymbolicVetoInvariant[] {
  const byId = new Map<string, SymbolicVetoInvariant>();
  for (const inv of specInvariants) {
    byId.set(inv.invariant_id, inv);
  }
  for (const inv of gateInvariants) {
    if (!byId.has(inv.invariant_id)) {
      byId.set(inv.invariant_id, inv);
    }
  }
  return [...byId.values()];
}

function toExperienceState(state: FSMInstanceState): ExperiencePublishState {
  return (state.active_config[0] ?? 'EXPERIMENT_DRAFT') as ExperiencePublishState;
}

/**
 * Instantiates the S24 Autonomous Experience & Growth Team App (`apps/@objectcore/company-growth`)
 * implementing OC-CTR-EXP-001 (`OcCtrExp001Contract`) over ExperiencePublishFSM (`OC-FSM-EXPERIENCE`).
 */
export function createGrowthTeamApp(options?: GrowthTeamAppOptions): GrowthTeamApp {
  const events: GrowthTeamEvent[] = [];
  const sessionsByExpId = new Map<string, BRLCExperimentSession>();
  const compiledBundlesByExpId = new Map<string, DualSurfaceCompilationBundle>();
  const verifiedClaimsByExpId = new Map<string, ClaimClosureProofResult>();
  const verificationReceiptsByExpId = new Map<string, ProofReceipt[]>();
  const claimOverlayByBranch = new Map<string, ClaimGraphSnapshot>();

  const mintedMerkleRoots: ContentDigest[] = [];
  const mintedMerkleUrns = new Set<string>();
  const internalBridgeToken = createInternalBridgeToken();
  const defaultVerifierIdentity = createDefaultProofVerifierIdentity();

  let fsmBootstrapped = false;

  function recordMintedReceiptRoot(receipt: ProofReceipt | null | undefined): void {
    if (!receipt?.merkle_root) return;
    try {
      const urn = formatContentDigestUrn(receipt.merkle_root);
      if (!mintedMerkleUrns.has(urn)) {
        mintedMerkleUrns.add(urn);
        mintedMerkleRoots.push(structuredClone(receipt.merkle_root));
      }
    } catch {
      // Ignore malformed digest
    }
  }

  function recordMintedBundleRoots(bundle: DualSurfaceCompilationBundle): void {
    recordMintedReceiptRoot(bundle.parity_proof?.parity_receipt);
    for (const r of bundle.proof_bundle?.receipts ?? []) {
      recordMintedReceiptRoot(r);
    }
    if (bundle.proof_bundle?.merkle_root) {
      try {
        const urn = formatContentDigestUrn(bundle.proof_bundle.merkle_root);
        if (!mintedMerkleUrns.has(urn)) {
          mintedMerkleUrns.add(urn);
          mintedMerkleRoots.push(structuredClone(bundle.proof_bundle.merkle_root));
        }
      } catch {
        // Ignore
      }
    }
  }

  const hasDynamicOrStaticRootKeySet = Boolean(options?.rootKeySet || options?.getRootKeySet);

  function resolveEffectiveRootKeySet(): RootKeySet | undefined {
    return options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet;
  }

  function resolveEffectiveFrontier(evalTx = 0, evalUtcMs = 0): RevocationFrontier {
    const provided = options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier;
    return provided ?? createEmptyRevocationFrontier(evalTx, evalUtcMs);
  }

  function resolveCommittedMerkleRoots(): ContentDigest[] | undefined {
    return resolveGrowthTrustAnchors(options, mintedMerkleRoots).committedMerkleRoots;
  }

  function resolveTrustedVerifiers() {
    return options?.getTrustedVerifiers
      ? options.getTrustedVerifiers()
      : options?.trustedVerifiers;
  }

  function pickCapToken(
    callerToken: CapabilityToken,
    requiredAction: string,
    overrideToken?: CapabilityToken,
    requiredSubsystem?: string
  ): CapabilityToken {
    if (overrideToken) {
      return overrideToken;
    }
    if (callerToken?.actions?.includes(requiredAction)) {
      if (!requiredSubsystem) {
        return callerToken;
      }
      const subIds = callerToken.resource_scope?.subsystem_ids;
      if (subIds?.mode === 'ALL' || subIds?.values?.includes(requiredSubsystem)) {
        return callerToken;
      }
    }
    return internalBridgeToken;
  }

  function emitEvent(event: GrowthTeamEvent): void {
    const frozen = Object.freeze(structuredClone(event));
    events.push(frozen);
    options?.onEvent?.(frozen);
  }

  function getMergedClaimGraphSnapshot(params: ClaimGraphQueryParams): ClaimGraphSnapshot {
    const externalSnap = options?.claimGraph;
    const overlay = claimOverlayByBranch.get(params.branch_id);

    if (!externalSnap && !overlay) {
      return { claims: [], evidence: [], claimEdges: [], negatesEdges: [] };
    }
    if (!overlay) {
      return externalSnap!;
    }
    if (!externalSnap) {
      return overlay;
    }

    const claims = new Map<string, ClaimNode>(externalSnap.claims.map((c) => [c.claim_id, c]));
    for (const c of overlay.claims) claims.set(c.claim_id, c);

    const evidence = new Map<string, EvidenceRecord>(
      externalSnap.evidence.map((e) => [e.evidence_id, e])
    );
    for (const e of overlay.evidence) evidence.set(e.evidence_id, e);

    const claimEdges = new Map<string, EvidenceHyperEdge>(
      externalSnap.claimEdges.map((e) => [e.edge_id, e])
    );
    for (const e of overlay.claimEdges) claimEdges.set(e.edge_id, e);

    return {
      claims: [...claims.values()],
      evidence: [...evidence.values()],
      claimEdges: [...claimEdges.values()],
      negatesEdges: [...(externalSnap.negatesEdges ?? []), ...(overlay.negatesEdges ?? [])],
    };
  }

  const latticeRegistry: ProductLatticeRegistry =
    options?.latticeRegistry ?? new ProductLatticeRegistry();

  const hypergraphStore: HypergraphStore =
    options?.hypergraphStore ??
    createHypergraphStore({
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      isAxisRefinedBy: (axis, narrow, wide) =>
        latticeRegistry.isAxisLessOrEqual(axis, narrow, wide),
      requireTcbVerification: options?.requireTcbVerification,
    });

  const latticeResolver: LatticeResolver = options?.latticeResolver ?? createLatticeResolver();

  const fsmEngine: FsmEngine =
    options?.fsmEngine ??
    createFsmEngine({
      hypergraphStore,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      latticeRegistry,
      getRootKeySet: hasDynamicOrStaticRootKeySet
        ? () => {
            if (!fsmBootstrapped && !options?.s03CapToken) {
              return undefined as unknown as RootKeySet;
            }
            return resolveEffectiveRootKeySet() as RootKeySet;
          }
        : undefined,
      getRevocationFrontier:
        options?.revocationFrontier || options?.getRevocationFrontier
          ? () => resolveEffectiveFrontier()
          : undefined,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const neuroSymbolicEngine: NeuroSymbolicEngine =
    options?.neuroSymbolicEngine ??
    createNeuroSymbolicEngine({
      hypergraphStore,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      latticeRegistry,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const dualCompiler: DualCompiler =
    options?.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      s04CapToken: options?.s04CapToken,
      latticeRegistry,
      proofVerifier: options?.proofVerifier,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      verifierPrivateKey: options?.verifierPrivateKey,
      verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
      getClaimGraphSnapshot: getMergedClaimGraphSnapshot,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const proofVerifier: ProofVerifier =
    options?.proofVerifier ?? dualCompiler.getProofVerifier();

  const memoryLedger: MemoryLedger =
    options?.memoryLedger ??
    createMemoryLedger({
      hypergraphStore,
      fsmEngine,
      neuroSymbolicEngine,
      latticeRegistry,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      s03CapToken: options?.s03CapToken ?? internalBridgeToken,
      s05CapToken: options?.s02CapToken ?? internalBridgeToken,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const governanceService: CompanyGovernanceService =
    options?.governanceService ??
    createCompanyGovernanceService({
      fsmEngine,
      s03CapToken: options?.s03CapToken ?? internalBridgeToken,
      memoryLedger,
      s08CapToken: options?.s08CapToken ?? internalBridgeToken,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      policyVerifierPrivateKey: options?.verifierPrivateKey,
      policyVerifierPrincipal: options?.verifierPrincipal,
    });

  const protocolKernel: ProtocolKernelRuntime =
    options?.protocolKernel ??
    createProtocolKernel({
      hypergraphStore,
      latticeResolver,
      fsmEngine,
      dualCompiler,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      s03CapToken: options?.s03CapToken ?? internalBridgeToken,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const ocapServer: OcapProtocolServer =
    options?.ocapServer ??
    createOcapProtocolServer({
      hypergraphStore,
      latticeResolver,
      latticeRegistry,
      fsmEngine,
      dualCompiler,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      s03CapToken: options?.s03CapToken ?? internalBridgeToken,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const mcpAdapter: McpProtocolAdapter =
    options?.mcpAdapter ??
    createMcpProtocolAdapter({
      hypergraphStore,
      latticeResolver,
      fsmEngine,
      dualCompiler,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      s03CapToken: options?.s03CapToken ?? internalBridgeToken,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const a2aAdapter: A2aProtocolAdapter =
    options?.a2aAdapter ??
    createA2aProtocolAdapter({
      hypergraphStore,
      latticeResolver,
      fsmEngine,
      dualCompiler,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: () => resolveCommittedMerkleRoots() ?? [],
      getTrustedVerifiers:
        options?.trustedVerifiers || options?.getTrustedVerifiers
          ? () => resolveTrustedVerifiers()!
          : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      s02CapToken: options?.s02CapToken ?? internalBridgeToken,
      s03CapToken: options?.s03CapToken ?? internalBridgeToken,
      requireTcbVerification: options?.requireTcbVerification,
    });

  // Register and statically model-check OC-FSM-EXPERIENCE at startup
  const bootEvalTimeNs = options?.revocationFrontier
    ? options.revocationFrontier.issued_at_utc_ms * 1_000_000
    : 0;
  const experienceFsmSpecReceipt = ensureExperienceFsmRegistered(
    fsmEngine,
    options?.s03CapToken ?? internalBridgeToken,
    bootEvalTimeNs
  );
  fsmBootstrapped = true;

  function buildCounterexampleProofReceipt(params: {
    artifactDigest: ContentDigest;
    coord: LatticeCoord;
    verifierPrincipal: PrincipalId;
    proposerPrincipalId: string;
    fallbackSignature?: SignatureEnvelope;
    witnesses: CounterexampleWitness[];
    evalTx: number;
    evalTimeNs: number;
    validUntilTx: number;
    validUntilUtcMs: number;
    predicateId?: string;
  }): ProofReceipt {
    const witnessDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(params.witnesses),
    });
    const receipt = buildSignedProofReceipt({
      proof_kind: 'COUNTEREXAMPLE_WITNESS',
      artifact_digest: params.artifactDigest,
      predicate_id: params.predicateId ?? 'OC-PROOF-COUNTEREXAMPLE',
      lattice_scope: buildExactLatticeScope(params.coord),
      verifier_principal: params.verifierPrincipal,
      proposer_principal_id: params.proposerPrincipalId,
      issued_at_tx: params.evalTx,
      valid_until_tx: Math.max(params.evalTx, params.validUntilTx),
      issued_at_utc_ms: Math.floor(params.evalTimeNs / 1_000_000),
      valid_until_utc_ms: Math.max(
        Math.floor(params.evalTimeNs / 1_000_000),
        params.validUntilUtcMs
      ),
      counterexample_digest: witnessDigest,
      fallbackSignature:
        params.fallbackSignature ?? {
          sig_alg: 'ed25519',
          key_id: params.verifierPrincipal.key_id,
          key_epoch: params.verifierPrincipal.key_epoch,
          signature_hex: 'c'.repeat(128),
        },
      options: {
        verifierPrivateKey: options?.verifierPrivateKey,
        verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
      },
    });
    recordMintedReceiptRoot(receipt);
    return receipt;
  }

  function resolveDistinctVerifier(proposerPrincipalId: string): PrincipalId {
    if (options?.verifierPrincipal && options.verifierPrincipal.id !== proposerPrincipalId) {
      return options.verifierPrincipal;
    }
    if (defaultVerifierIdentity.principal.id !== proposerPrincipalId) {
      return defaultVerifierIdentity.principal;
    }
    return S24_SYSTEM_PRINCIPAL;
  }

  function transitionExperienceFsm(params: {
    instanceId: InstanceId;
    expectedSeqNum: number;
    eventType: string;
    eventPayload: CanonicalMap;
    proofReceipts: ProofReceipt[];
    callerCapToken: CapabilityToken;
    requiredCapAction: string;
    evalTimeNs: number;
    evalTx?: number;
    frontier: RevocationFrontier;
    ctx?: ContractExecutionContext;
  }): TransitionReceipt {
    const fsmToken = pickCapToken(
      params.callerCapToken,
      'OC-CAP-FSM-TRANSITION-EXECUTE',
      options?.s03CapToken,
      'S03'
    );
    const effectiveCtx: ContractExecutionContext | undefined =
      params.ctx?.txTime !== undefined || params.evalTx === undefined
        ? params.ctx
        : { ...params.ctx, txTime: String(params.evalTx) };
    try {
      return fsmEngine.RequestTransition(
        {
          instance_id: params.instanceId,
          expected_seq_num: params.expectedSeqNum,
          event_type: params.eventType,
          event_payload: params.eventPayload,
          proof_receipts: params.proofReceipts,
          quorum_attestations: [],
          revocation_frontier: params.frontier,
          eval_time_ns: params.evalTimeNs,
          cap_token: fsmToken,
        },
        effectiveCtx
      );
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_FSM_UNAUTHORIZED_CAPABILITY') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_INVALID_TRANSITION', msg);
    }
  }

  function getFsmStateSafe(
    instanceId: InstanceId,
    callerCapToken: CapabilityToken,
    evalTimeNs: number,
    ctx?: ContractExecutionContext
  ): FSMInstanceState {
    try {
      return fsmEngine.GetInstanceState(
        {
          instance_id: instanceId,
          tx_time: 'LATEST',
          eval_time_ns: evalTimeNs,
          cap_token: pickCapToken(
            callerCapToken,
            'OC-CAP-FSM-INSTANCE-READ',
            options?.s03CapToken,
            'S03'
          ),
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_INVALID_TRANSITION', msg);
    }
  }

  function LaunchBRLCExperiment(
    input: LaunchBRLCExperimentInput,
    ctx?: ContractExecutionContext
  ): BRLCExperimentSession {
    if (!input || typeof input !== 'object' || !input.spec) {
      throwExpError('E_EXP_INVALID_TRANSITION', 'Missing LaunchBRLCExperimentInput.spec');
    }
    if (typeof input.spec.experiment_id !== 'string' || input.spec.experiment_id.trim().length === 0) {
      throwExpError('E_EXP_INVALID_TRANSITION', 'BRLCExperimentSpec.experiment_id must be non-empty');
    }
    if (
      !Number.isSafeInteger(input.spec.traffic_allocation_bps) ||
      input.spec.traffic_allocation_bps < 0 ||
      input.spec.traffic_allocation_bps > 10_000
    ) {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `traffic_allocation_bps must be in [0, 10000], got ${String(input.spec.traffic_allocation_bps)}`
      );
    }

    const frontier = resolveEffectiveFrontier(
      input.cap_token?.not_before_tx ?? 0,
      Math.floor(input.eval_time_ns / 1_000_000)
    );

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-EXPERIMENT',
      targetCoord: input.spec.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    // Validate causal model acyclicity & variable roles before branching
    const modelReport = neuroSymbolicEngine.ValidateCausalModel(input.spec.causal_model, ctx);
    if (!modelReport.acyclic) {
      throwExpError('E_EXP_INVALID_TRANSITION', 'Causal model contains a cycle');
    }

    // Fork isolated S02::SpeculativeBranch pinned to 4D BRLC LatticeCoord (INV-EXP-006)
    const s02ForkToken = pickCapToken(
      input.cap_token,
      'OC-CAP-GRAPH-BRANCH-FORK',
      options?.s02CapToken,
      'S02'
    );

    const existingSessionForExp = sessionsByExpId.get(input.spec.experiment_id);
    let existingBranch = existingSessionForExp
      ? hypergraphStore.getBranch(existingSessionForExp.branch_id)
      : undefined;
    if (!existingBranch) {
      const trunk = hypergraphStore.getBranch('trunk');
      if (!trunk) {
        throwExpError('E_EXP_INVALID_TRANSITION', 'Missing base trunk branch in HypergraphStore');
      }
      existingBranch = hypergraphStore.ForkBranch(
        {
          parent_branch_id: 'trunk',
          base_tx_time: 'LATEST',
          valid_window_scope: UNBOUNDED_VALID_WINDOW,
          lattice_scope: structuredClone(input.spec.lattice_coord),
          request_nonce: `exp-fork-${input.spec.experiment_id}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02ForkToken,
        },
        ctx
      );
    }

    // Instantiate ExperiencePublishFSM in EXPERIMENT_DRAFT and execute EXP-T01 -> BRLC_BRANCH_EVAL
    const fsmInstanceId = `fsm-exp-${input.spec.experiment_id}`;
    const candidatePayloadArtifact = input.symbolic_gate_input?.candidates?.[0]?.payload?.target_artifact_digest;
    const subjectDigest = isValidContentDigestShape(candidatePayloadArtifact)
      ? candidatePayloadArtifact
      : input.spec.seed_digest;

    const s03CreateToken = pickCapToken(
      input.cap_token,
      'OC-CAP-FSM-INSTANCE-CREATE',
      options?.s03CapToken,
      'S03'
    );

    const initialFsmState = fsmEngine.InstantiateMachine(
      {
        instance_id: fsmInstanceId,
        machine_id: EXPERIENCE_FSM_ID,
        spec_digest: experienceFsmSpecReceipt.spec_digest,
        subject_entity_id: input.spec.experiment_id,
        subject_digest: subjectDigest,
        lattice_coord: input.spec.lattice_coord,
        valid_window: UNBOUNDED_VALID_WINDOW,
        eval_time_ns: input.eval_time_ns,
        cap_token: s03CreateToken,
      },
      ctx
    );

    const expT01Receipt = transitionExperienceFsm({
      instanceId: fsmInstanceId,
      expectedSeqNum: initialFsmState.current_seq_num,
      eventType: 'FORK_EXPERIMENT_BRANCH',
      eventPayload: {
        experiment_id: input.spec.experiment_id,
        branch_id: existingBranch.branch_id,
        traffic_allocation_bps: input.spec.traffic_allocation_bps,
      },
      proofReceipts: [],
      callerCapToken: input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-EXPERIMENT',
      evalTimeNs: input.eval_time_ns,
      frontier,
      ctx,
    });

    // Helper to abort via EXP-T04 on symbolic veto (INV-EXP-005)
    const abortWithSymbolicVeto = (reason: string, witnesses: CounterexampleWitness[]): never => {
      const verifierPrincipal = resolveDistinctVerifier(input.cap_token.subject.id);
      const ceReceipt = buildCounterexampleProofReceipt({
        artifactDigest: subjectDigest,
        coord: input.spec.lattice_coord,
        verifierPrincipal,
        proposerPrincipalId: input.cap_token.subject.id,
        witnesses,
        evalTx: expT01Receipt.seq_num + 1,
        evalTimeNs: input.eval_time_ns,
        validUntilTx: Math.max(expT01Receipt.seq_num + 100, input.cap_token.not_after_tx),
        validUntilUtcMs: Math.max(
          Math.floor(input.eval_time_ns / 1_000_000) + 60_000,
          input.cap_token.not_after_utc_ms
        ),
      });

      transitionExperienceFsm({
        instanceId: fsmInstanceId,
        expectedSeqNum: expT01Receipt.seq_num + 1,
        eventType: 'SYMBOLIC_VETO_ABORT',
        eventPayload: {
          experiment_id: input.spec.experiment_id,
          reason,
        },
        proofReceipts: [ceReceipt],
        callerCapToken: input.cap_token,
        requiredCapAction: 'OC-CAP-EXP-EXPERIMENT',
        evalTimeNs: input.eval_time_ns,
        frontier,
        ctx,
      });

      throwExpError('E_EXP_SYMBOLIC_VETO', reason);
    };

    // Pre-check WCAG 2.2 AA/AAA on any candidate carrying an inline VerifiableArtifactIR
    const a11yVetoIds = new Set<string>();
    const a11yWitnesses: CounterexampleWitness[] = [];
    for (const candidate of input.symbolic_gate_input.candidates ?? []) {
      const rawArtifact = candidate.payload?.verifiable_artifact_ir;
      if (rawArtifact && typeof rawArtifact === 'object') {
        const report = proofVerifier.ValidateDesignA11yPure(
          rawArtifact as unknown as VerifiableArtifactIR,
          ctx
        );
        if (!report.passed) {
          a11yVetoIds.add(candidate.action_id);
          a11yWitnesses.push(...report.witnesses);
        }
      }
    }

    const filteredCandidates: CandidateAction[] = (input.symbolic_gate_input.candidates ?? []).filter(
      (c) => !a11yVetoIds.has(c.action_id)
    );

    if (
      (input.symbolic_gate_input.candidates ?? []).length > 0 &&
      filteredCandidates.length === 0
    ) {
      abortWithSymbolicVeto(
        `All candidate variants failed WCAG 2.2 design/a11y symbolic checks`,
        a11yWitnesses
      );
    }

    // Step 1 (Lexicographic Dominance): S05::EvaluateSymbolicGate STRICTLY BEFORE ComputeCausalDecision
    const mergedInvariants = mergeUniqueInvariants(
      input.spec.symbolic_invariants ?? [],
      input.symbolic_gate_input.invariants ?? []
    );

    let symbolicGateResult: SymbolicGateResult;
    try {
      symbolicGateResult = neuroSymbolicEngine.EvaluateSymbolicGate(
        {
          ...input.symbolic_gate_input,
          invariants: mergedInvariants,
          candidates: filteredCandidates,
        },
        ctx
      );
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      const witness = buildCounterexampleWitness({
        rule_id: 'E_EXP_SYMBOLIC_VETO',
        invariant_id: 'INV-EXP-005',
        target_node_id: input.spec.experiment_id,
        property_path: 'symbolic_gate',
        observed_value: msg,
        expected_constraint: 'at least one candidate satisfies all symbolic veto invariants',
      });
      return abortWithSymbolicVeto(msg, [witness, ...a11yWitnesses]);
    }

    if (a11yVetoIds.size > 0) {
      symbolicGateResult = {
        ...symbolicGateResult,
        vetoed_action_ids: [...new Set([...symbolicGateResult.vetoed_action_ids, ...a11yVetoIds])],
      };
    }

    if (symbolicGateResult.admitted_actions.length === 0) {
      const witness = buildCounterexampleWitness({
        rule_id: 'E_EXP_SYMBOLIC_VETO',
        invariant_id: 'INV-EXP-005',
        target_node_id: input.spec.experiment_id,
        property_path: 'admitted_actions',
        observed_value: `vetoed=[${symbolicGateResult.vetoed_action_ids.join(',')}]`,
        expected_constraint: 'at least one candidate must survive symbolic gate',
      });
      return abortWithSymbolicVeto(
        `All candidate actions vetoed by symbolic gate: ${symbolicGateResult.vetoed_action_ids.join(', ')}`,
        [witness, ...a11yWitnesses]
      );
    }

    // Step 2: S05::ComputeCausalDecision strictly after EvaluateSymbolicGate
    let causalDirective;
    try {
      causalDirective = neuroSymbolicEngine.ComputeCausalDecision(
        {
          ...input.causal_decision_input,
          causal_model: input.causal_decision_input.causal_model ?? input.spec.causal_model,
          seed_digest: input.causal_decision_input.seed_digest ?? input.spec.seed_digest,
          symbolic_gate_result: symbolicGateResult,
        },
        ctx
      );
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_SYMBOLIC_VETO', msg);
    }

    const session: BRLCExperimentSession = {
      experiment_id: input.spec.experiment_id,
      branch_id: existingBranch.branch_id,
      fsm_instance_id: fsmInstanceId,
      state: 'BRLC_BRANCH_EVAL',
      symbolic_gate_result: symbolicGateResult,
      causal_directive: causalDirective,
    };

    sessionsByExpId.set(input.spec.experiment_id, structuredClone(session));
    emitEvent({
      event_id: 'OC-EVT-EXP-EXPERIMENT-LAUNCHED',
      emission_guarantee: 'exactly-once-ledger',
      payload: structuredClone(session),
    });

    return session;
  }

  function CompileDualSurfaceExperience(
    input: CompileExpDualSurfaceInput,
    ctx?: ContractExecutionContext
  ): DualSurfaceCompilationBundle {
    if (!input || typeof input !== 'object' || !input.compile_input) {
      throwExpError('E_EXP_INVALID_TRANSITION', 'Missing CompileExpDualSurfaceInput');
    }

    const frontier =
      input.compile_input.revocation_frontier ??
      resolveEffectiveFrontier(
        input.compile_input.eval_tx,
        Math.floor(input.eval_time_ns / 1_000_000)
      );

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-COMPILE',
      targetCoord: input.compile_input.projection.target_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: input.compile_input.eval_tx,
      inputFrontier: frontier,
      inputRootKeySet: input.compile_input.root_key_set,
      ctx,
      options,
      mintedMerkleRoots,
    });

    const fsmState = getFsmStateSafe(
      input.fsm_instance_id,
      input.cap_token,
      input.eval_time_ns,
      ctx
    );
    const currentState = toExperienceState(fsmState);
    if (currentState !== 'BRLC_BRANCH_EVAL') {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `CompileDualSurfaceExperience requires state BRLC_BRANCH_EVAL, got "${currentState}"`
      );
    }

    let bundle: DualSurfaceCompilationBundle;
    try {
      bundle = dualCompiler.CompileAndProveDualSurface(input.compile_input, ctx) as DualSurfaceCompilationBundle;
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_SURF_UNAUTHORIZED_CAPABILITY') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_SURFACE_PARITY_FAILED', msg);
    }

    if (
      !bundle.parity_proof.claim_bijection_verified ||
      !bundle.parity_proof.affordance_bijection_verified ||
      !bundle.parity_proof.policy_parity_verified ||
      !bundle.proof_bundle.bundle_passed
    ) {
      throwExpError(
        'E_EXP_SURFACE_PARITY_FAILED',
        'DualSurfaceCompilationBundle failed parity bijection or ProofBundle verification'
      );
    }

    recordMintedBundleRoots(bundle);

    transitionExperienceFsm({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: fsmState.current_seq_num,
      eventType: 'COMPILE_DUAL_SURFACE',
      eventPayload: {
        experiment_id: input.experiment_id,
        human_ir_digest: bundle.human_ir.human_ir_digest,
        agent_ir_digest: bundle.agent_ir.agent_ir_digest,
        parity_proof_digest: bundle.parity_proof.proof_digest,
      },
      proofReceipts: [bundle.parity_proof.parity_receipt],
      callerCapToken: input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-COMPILE',
      evalTimeNs: input.eval_time_ns,
      evalTx: input.compile_input.eval_tx,
      frontier,
      ctx,
    });

    compiledBundlesByExpId.set(input.experiment_id, structuredClone(bundle));
    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: 'DUAL_SURFACE_COMPILED',
      });
    }

    emitEvent({
      event_id: 'OC-EVT-EXP-DUAL-SURFACE-COMPILED',
      emission_guarantee: 'exactly-once-ledger',
      payload: structuredClone(bundle),
    });

    return bundle;
  }

  function validateClaimBindingsStructure(bindings: readonly ClaimEvidenceBinding[]): void {
    for (const binding of bindings) {
      if (!binding || !binding.claim || !binding.evidence_edge || !binding.disclosure_node || !binding.agent_claim_binding) {
        throwExpError(
          'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
          'ClaimEvidenceBinding missing required claim, evidence_edge, disclosure_node, or agent_claim_binding'
        );
      }
      if (binding.evidence_edge.claim_id !== binding.claim.claim_id) {
        throwExpError(
          'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
          `EvidenceHyperEdge "${binding.evidence_edge.edge_id}" claim_id "${binding.evidence_edge.claim_id}" does not match "${binding.claim.claim_id}"`
        );
      }
      if (
        binding.disclosure_node.claim_id !== binding.claim.claim_id ||
        binding.agent_claim_binding.claim_id !== binding.claim.claim_id ||
        !contentDigestEquals(binding.disclosure_node.claim_digest, binding.claim.assertion_digest) ||
        !contentDigestEquals(binding.agent_claim_binding.claim_digest, binding.claim.assertion_digest)
      ) {
        throwExpError(
          'E_EXP_SURFACE_PARITY_FAILED',
          `Claim "${binding.claim.claim_id}" dual-surface disclosure/agent binding parity mismatch`
        );
      }
    }
  }

  function VerifyExperienceClaimGrounding(
    input: VerifyExpClaimsInput,
    ctx?: ContractExecutionContext
  ): ClaimClosureProofResult {
    if (!input || typeof input !== 'object' || !input.verify_claim_input) {
      throwExpError('E_EXP_UNCITED_OR_EXPIRED_CLAIM', 'Missing VerifyExpClaimsInput');
    }

    const frontier =
      input.verify_claim_input.revocation_frontier ??
      resolveEffectiveFrontier(
        input.verify_claim_input.eval_tx,
        Math.floor(input.eval_time_ns / 1_000_000)
      );

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-VERIFY',
      targetCoord: input.verify_claim_input.target_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: input.verify_claim_input.eval_tx,
      inputFrontier: frontier,
      inputRootKeySet: input.verify_claim_input.root_key_set,
      ctx,
      options,
      mintedMerkleRoots,
    });

    const fsmState = getFsmStateSafe(
      input.fsm_instance_id,
      input.cap_token,
      input.eval_time_ns,
      ctx
    );
    const currentState = toExperienceState(fsmState);
    if (currentState !== 'DUAL_SURFACE_COMPILED') {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `VerifyExperienceClaimGrounding requires state DUAL_SURFACE_COMPILED, got "${currentState}"`
      );
    }

    validateClaimBindingsStructure(input.claim_bindings ?? []);

    // Ingest ClaimEvidenceBindings into branch overlay for S04 VerifyClaimClosure & AuditClaimDependencyDAG
    if ((input.claim_bindings ?? []).length > 0) {
      const existingOverlay = claimOverlayByBranch.get(input.verify_claim_input.branch_id) ?? {
        claims: [],
        evidence: [],
        claimEdges: [],
        negatesEdges: [],
      };
      const claimMap = new Map(existingOverlay.claims.map((c) => [c.claim_id, c]));
      const evMap = new Map(existingOverlay.evidence.map((e) => [e.evidence_id, e]));
      const edgeMap = new Map(existingOverlay.claimEdges.map((e) => [e.edge_id, e]));

      for (const b of input.claim_bindings) {
        claimMap.set(b.claim.claim_id, b.claim);
        edgeMap.set(b.evidence_edge.edge_id, b.evidence_edge);
        for (const ev of b.evidence_records ?? []) {
          evMap.set(ev.evidence_id, ev);
        }
      }

      claimOverlayByBranch.set(input.verify_claim_input.branch_id, {
        claims: [...claimMap.values()],
        evidence: [...evMap.values()],
        claimEdges: [...edgeMap.values()],
        negatesEdges: existingOverlay.negatesEdges ?? [],
      });
    }

    // 1. Audit claim dependency DAG & verify claim closure via S04
    let claimResult: ClaimClosureProofResult;
    try {
      proofVerifier.AuditClaimDependencyDAG(
        {
          branch_id: input.verify_claim_input.branch_id,
          tx_time: input.verify_claim_input.tx_time,
          eval_time_ns: input.eval_time_ns,
          target_coord: input.verify_claim_input.target_coord,
          claim_node_ids: input.verify_claim_input.claim_node_ids,
          policy: input.verify_claim_input.policy,
          cap_token: pickCapToken(
            input.verify_claim_input.cap_token,
            'OC-CAP-PROOF-READ',
            options?.s04CapToken
          ),
        },
        ctx
      );

      claimResult = proofVerifier.VerifyClaimClosure(
        {
          ...input.verify_claim_input,
          eval_time_ns: input.eval_time_ns,
        },
        ctx
      ) as ClaimClosureProofResult;
    } catch (err) {
      if (err instanceof ContractError) {
        if (err.code === 'E_PROOF_UNAUTHORIZED_CAPABILITY') {
          throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
        }
        if (err.code === 'E_PROOF_CLAIM_LATTICE_MISMATCH') {
          throwExpError('E_EXP_LATTICE_CLAIM_MISMATCH', err.message);
        }
        if (
          err.code === 'E_PROOF_CLAIM_UNCITED' ||
          err.code === 'E_PROOF_EVIDENCE_EXPIRED' ||
          err.code === 'E_PROOF_CLAIM_CONTRADICTED'
        ) {
          throwExpError('E_EXP_UNCITED_OR_EXPIRED_CLAIM', err.message);
        }
      }
      throw err;
    }

    recordMintedReceiptRoot(claimResult.proof_receipt);

    const driveExpT06Retry = (counterexampleReceipt: ProofReceipt): void => {
      transitionExperienceFsm({
        instanceId: input.fsm_instance_id,
        expectedSeqNum: fsmState.current_seq_num,
        eventType: 'VERIFICATION_FAILED',
        eventPayload: {
          experiment_id: input.experiment_id,
          witness_count: claimResult.report.witnesses.length,
        },
        proofReceipts: [counterexampleReceipt],
        callerCapToken: input.cap_token,
        requiredCapAction: 'OC-CAP-EXP-VERIFY',
        evalTimeNs: input.eval_time_ns,
        evalTx: input.verify_claim_input.eval_tx,
        frontier,
        ctx,
      });

      const existingSession = sessionsByExpId.get(input.experiment_id);
      if (existingSession) {
        sessionsByExpId.set(input.experiment_id, {
          ...existingSession,
          state: 'BRLC_BRANCH_EVAL',
        });
      }
    };

    if (!claimResult.passed || !claimResult.report.all_closed) {
      driveExpT06Retry(claimResult.proof_receipt);
      if (options?.throwOnClaimVerificationFailure) {
        const hasLatticeMismatch = claimResult.report.witnesses.some(
          (w) => w.rule_id === 'E_PROOF_CLAIM_LATTICE_MISMATCH'
        );
        throwExpError(
          hasLatticeMismatch ? 'E_EXP_LATTICE_CLAIM_MISMATCH' : 'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
          `Claim closure failed with ${claimResult.report.witnesses.length} counterexample(s)`
        );
      }
      return claimResult;
    }

    // Enforce INV-EXP-003 bi-temporal evidence expiry clamp
    if (claimResult.report.min_evidence_valid_until_ns !== null) {
      const clampedMs = Math.floor(claimResult.report.min_evidence_valid_until_ns / 1_000_000);
      if (claimResult.proof_receipt.valid_until_utc_ms > clampedMs) {
        throwExpError(
          'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
          `CLAIM_EVIDENCE valid_until_utc_ms (${claimResult.proof_receipt.valid_until_utc_ms}) exceeds clamped evidence horizon (${clampedMs})`
        );
      }
    }

    // 2. Verify DESIGN_A11Y (WCAG 2.2 AA/AAA)
    const compiledBundle = compiledBundlesByExpId.get(input.experiment_id);
    const a11yReport = proofVerifier.ValidateDesignA11yPure(input.artifact_ir, ctx);
    if (!a11yReport.passed) {
      const ceReceipt = buildCounterexampleProofReceipt({
        artifactDigest: input.artifact_ir.artifact_digest,
        coord: input.verify_claim_input.target_coord,
        verifierPrincipal: input.verify_claim_input.verifier_principal,
        proposerPrincipalId: input.verify_claim_input.proposer_principal_id,
        fallbackSignature: input.verify_claim_input.verifier_signature,
        witnesses: a11yReport.witnesses,
        evalTx: input.verify_claim_input.eval_tx,
        evalTimeNs: input.eval_time_ns,
        validUntilTx: Math.max(input.verify_claim_input.eval_tx + 100, input.cap_token.not_after_tx),
        validUntilUtcMs: Math.max(
          Math.floor(input.eval_time_ns / 1_000_000) + 60_000,
          input.cap_token.not_after_utc_ms
        ),
      });
      driveExpT06Retry(ceReceipt);
      throwExpError(
        'E_EXP_SYMBOLIC_VETO',
        `Design/A11y verification failed with ${a11yReport.witnesses.length} violation(s)`
      );
    }

    let designA11yReceipt: ProofReceipt | undefined = compiledBundle?.proof_bundle.receipts.find(
      (r) =>
        r.proof_kind === 'DESIGN_A11Y' &&
        contentDigestEquals(r.artifact_digest, input.artifact_ir.artifact_digest)
    );

    if (!designA11yReceipt) {
      designA11yReceipt = buildSignedProofReceipt({
        proof_kind: 'DESIGN_A11Y',
        artifact_digest: input.artifact_ir.artifact_digest,
        predicate_id: 'OC-PROOF-DESIGN-A11Y',
        lattice_scope: buildExactLatticeScope(input.artifact_ir.target_coord),
        verifier_principal: input.verify_claim_input.verifier_principal,
        proposer_principal_id: input.verify_claim_input.proposer_principal_id,
        issued_at_tx: input.verify_claim_input.eval_tx,
        valid_until_tx: Math.max(input.verify_claim_input.eval_tx + 100, input.cap_token.not_after_tx),
        issued_at_utc_ms: Math.floor(input.eval_time_ns / 1_000_000),
        valid_until_utc_ms: Math.max(
          Math.floor(input.eval_time_ns / 1_000_000) + 60_000,
          input.cap_token.not_after_utc_ms
        ),
        counterexample_digest: null,
        fallbackSignature: input.verify_claim_input.verifier_signature,
        options: {
          verifierPrivateKey: options?.verifierPrivateKey,
          verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
        },
      });
      recordMintedReceiptRoot(designA11yReceipt);
    }

    // 3. Verify EDGE_RENDER via EdgeRenderEnvelope (+ S04 VerifyEdgeRenderProbe when probe is available)
    const edgeEnvelope: EdgeRenderEnvelope = input.edge_envelope;
    const probe = options?.getEdgeAttestationProbe?.(edgeEnvelope);
    let edgeRenderReceipt: ProofReceipt;

    if (probe) {
      try {
        const edgeRes = proofVerifier.VerifyEdgeRenderProbe(
          {
            envelope: edgeEnvelope,
            probe,
            proposer_principal_id: input.verify_claim_input.proposer_principal_id,
            root_key_set: input.verify_claim_input.root_key_set,
            revocation_frontier: frontier,
            now_tx: input.verify_claim_input.eval_tx,
            now_utc_ms: Math.floor(input.eval_time_ns / 1_000_000),
            cap_token: pickCapToken(
              input.verify_claim_input.cap_token,
              'OC-CAP-PROOF-EDGE-VERIFY',
              options?.s04CapToken
            ),
          },
          ctx
        );
        if (!edgeRes.passed) {
          recordMintedReceiptRoot(edgeRes.proof_receipt);
          driveExpT06Retry(edgeRes.proof_receipt);
          throwExpError(
            'E_EXP_EDGE_DRIFT_DETECTED',
            `Rendered edge drift detected on PoP "${edgeEnvelope.pop_region_id}"`
          );
        }
        edgeRenderReceipt = edgeRes.proof_receipt;
        recordMintedReceiptRoot(edgeRenderReceipt);
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_EXP_EDGE_DRIFT_DETECTED') {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwExpError('E_EXP_EDGE_DRIFT_DETECTED', msg);
      }
    } else {
      const driftFields: string[] = [];
      if (!contentDigestEquals(edgeEnvelope.rendered_dom_digest, edgeEnvelope.expected_dom_digest)) {
        driftFields.push('rendered_dom_digest');
      }
      if (!contentDigestEquals(edgeEnvelope.rendered_headers_digest, edgeEnvelope.expected_csp_digest)) {
        driftFields.push('rendered_headers_digest');
      }
      const expDisc = edgeEnvelope.expected_claim_disclosure_digests ?? [];
      const renDisc = edgeEnvelope.rendered_claim_disclosure_digests ?? [];
      if (
        expDisc.length !== renDisc.length ||
        !expDisc.every((d, idx) => contentDigestEquals(d, renDisc[idx]))
      ) {
        driftFields.push('rendered_claim_disclosure_digests');
      }
      if (edgeEnvelope.observed_contrast_violations !== 0) {
        driftFields.push('observed_contrast_violations');
      }

      if (driftFields.length > 0) {
        const edgeWitness = buildCounterexampleWitness({
          rule_id: 'E_EXP_EDGE_DRIFT_DETECTED',
          invariant_id: 'INV-PROOF-006',
          target_node_id: edgeEnvelope.envelope_id,
          property_path: driftFields.join(','),
          observed_value: `drift_fields=[${driftFields.join(',')}]`,
          expected_constraint: 'zero DOM, CSP, disclosure, or contrast drift',
        });
        const ceReceipt = buildCounterexampleProofReceipt({
          artifactDigest: edgeEnvelope.artifact_digest,
          coord: edgeEnvelope.target_coord,
          verifierPrincipal: input.verify_claim_input.verifier_principal,
          proposerPrincipalId: input.verify_claim_input.proposer_principal_id,
          fallbackSignature: input.verify_claim_input.verifier_signature,
          witnesses: [edgeWitness],
          evalTx: input.verify_claim_input.eval_tx,
          evalTimeNs: input.eval_time_ns,
          validUntilTx: Math.max(input.verify_claim_input.eval_tx + 100, input.cap_token.not_after_tx),
          validUntilUtcMs: Math.max(
            Math.floor(input.eval_time_ns / 1_000_000) + 60_000,
            input.cap_token.not_after_utc_ms
          ),
          predicateId: 'OC-PROOF-EDGE-COUNTEREXAMPLE',
        });
        driveExpT06Retry(ceReceipt);
        throwExpError(
          'E_EXP_EDGE_DRIFT_DETECTED',
          `EdgeRenderEnvelope drift detected: ${driftFields.join(', ')}`
        );
      }

      edgeRenderReceipt = buildSignedProofReceipt({
        proof_kind: 'EDGE_RENDER',
        artifact_digest: edgeEnvelope.artifact_digest,
        predicate_id: 'OC-PROOF-EDGE-RENDER',
        lattice_scope: buildExactLatticeScope(edgeEnvelope.target_coord),
        verifier_principal: input.verify_claim_input.verifier_principal,
        proposer_principal_id: input.verify_claim_input.proposer_principal_id,
        issued_at_tx: input.verify_claim_input.eval_tx,
        valid_until_tx: Math.max(input.verify_claim_input.eval_tx + 100, input.cap_token.not_after_tx),
        issued_at_utc_ms: Math.floor(input.eval_time_ns / 1_000_000),
        valid_until_utc_ms: Math.max(
          Math.floor(input.eval_time_ns / 1_000_000) + 60_000,
          input.cap_token.not_after_utc_ms
        ),
        counterexample_digest: null,
        fallbackSignature: input.verify_claim_input.verifier_signature,
        options: {
          verifierPrivateKey: options?.verifierPrivateKey,
          verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
        },
      });
      recordMintedReceiptRoot(edgeRenderReceipt);
    }

    // 4. Advance ExperiencePublishFSM via EXP-T05 -> CLAIM_AND_EDGE_VERIFIED
    transitionExperienceFsm({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: fsmState.current_seq_num,
      eventType: 'VERIFY_CLAIMS_AND_EDGE',
      eventPayload: {
        experiment_id: input.experiment_id,
        verified_claim_count: claimResult.report.verified_claim_count,
        pop_region_id: edgeEnvelope.pop_region_id,
      },
      proofReceipts: [claimResult.proof_receipt, designA11yReceipt, edgeRenderReceipt],
      callerCapToken: input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-VERIFY',
      evalTimeNs: input.eval_time_ns,
      evalTx: input.verify_claim_input.eval_tx,
      frontier,
      ctx,
    });

    verifiedClaimsByExpId.set(input.experiment_id, structuredClone(claimResult));
    verificationReceiptsByExpId.set(input.experiment_id, [
      structuredClone(claimResult.proof_receipt),
      structuredClone(designA11yReceipt),
      structuredClone(edgeRenderReceipt),
    ]);

    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: 'CLAIM_AND_EDGE_VERIFIED',
      });
    }

    emitEvent({
      event_id: 'OC-EVT-EXP-CLAIMS-VERIFIED',
      emission_guarantee: 'exactly-once-ledger',
      payload: structuredClone(claimResult),
    });

    return claimResult;
  }

  function executeS07Act(input: ActVerbRequest, ctx?: ContractExecutionContext): ActVerbResponse {
    if (options?.executeAct) {
      return options.executeAct(input, ctx);
    }
    if (options?.ocapServer?.getSession(input.session_id)) {
      return options.ocapServer.ExecuteAct(input, ctx) as ActVerbResponse;
    }
    if (options?.a2aAdapter?.getSession(input.session_id)) {
      return options.a2aAdapter.ExecuteAct(input, ctx) as ActVerbResponse;
    }
    if (options?.mcpAdapter?.getSession(input.session_id)) {
      return options.mcpAdapter.ExecuteAct(input, ctx) as ActVerbResponse;
    }
    if (ocapServer.getSession(input.session_id)) {
      return ocapServer.ExecuteAct(input, ctx) as ActVerbResponse;
    }
    if (mcpAdapter.getSession(input.session_id)) {
      return mcpAdapter.ExecuteAct(input, ctx) as ActVerbResponse;
    }
    if (a2aAdapter.getSession(input.session_id)) {
      return a2aAdapter.ExecuteAct(input, ctx) as ActVerbResponse;
    }
    return protocolKernel.ExecuteAct(input, ctx);
  }

  function PublishDualSurfaceExperience(
    input: PublishExperienceInput,
    ctx?: ContractExecutionContext
  ): ExperiencePublishReceipt {
    if (!input || typeof input !== 'object' || !input.bundle || !input.claim_result) {
      throwExpError('E_EXP_PUBLISH_GUARD_FAILED', 'Missing PublishExperienceInput payload');
    }

    const evalTimeNs = input.autonomy_eval_input.eval_time_ns;
    const evalTx = input.autonomy_eval_input.eval_tx;
    const evalUtcMs = Math.floor(evalTimeNs / 1_000_000);
    const frontier =
      input.autonomy_eval_input.revocation_frontier ??
      input.budget_eval_input.revocation_frontier ??
      resolveEffectiveFrontier(evalTx, evalUtcMs);

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-PUBLISH',
      targetCoord: input.bundle.human_ir.target_coord,
      evalTimeNs,
      evalTx,
      inputFrontier: frontier,
      inputRootKeySet: input.autonomy_eval_input.root_key_set,
      ctx,
      options,
      mintedMerkleRoots,
    });

    const fsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, evalTimeNs, ctx);
    const currentState = toExperienceState(fsmState);
    if (currentState !== 'CLAIM_AND_EDGE_VERIFIED' && currentState !== 'CANARY_EXPERIMENT') {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `PublishDualSurfaceExperience requires CLAIM_AND_EDGE_VERIFIED or CANARY_EXPERIMENT, got "${currentState}"`
      );
    }

    // Physical publish guard: verify non-expired CLAIM_EVIDENCE, DESIGN_A11Y, PARITY_CERT (and EDGE_RENDER if stored)
    if (!input.claim_result.passed || !input.claim_result.report.all_closed) {
      throwExpError(
        'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
        'Cannot publish experience: ClaimClosureProofResult did not pass'
      );
    }
    if (input.claim_result.report.min_evidence_valid_until_ns !== null) {
      if (evalTimeNs > input.claim_result.report.min_evidence_valid_until_ns) {
        throwExpError(
          'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
          `Claim evidence expired at eval_time_ns (${evalTimeNs} > ${input.claim_result.report.min_evidence_valid_until_ns})`
        );
      }
      const clampedMs = Math.floor(input.claim_result.report.min_evidence_valid_until_ns / 1_000_000);
      if (input.claim_result.proof_receipt.valid_until_utc_ms > clampedMs) {
        throwExpError(
          'E_EXP_PUBLISH_GUARD_FAILED',
          'CLAIM_EVIDENCE receipt valid_until_utc_ms violates bi-temporal evidence expiry clamp'
        );
      }
    }

    if (
      !input.bundle.parity_proof.claim_bijection_verified ||
      !input.bundle.parity_proof.affordance_bijection_verified ||
      !input.bundle.parity_proof.policy_parity_verified ||
      !input.bundle.proof_bundle.bundle_passed
    ) {
      throwExpError(
        'E_EXP_PUBLISH_GUARD_FAILED',
        'DualSurfaceCompilationBundle failed parity or ProofBundle verification'
      );
    }

    const targetLatticeScope = buildExactLatticeScope(input.bundle.human_ir.target_coord);
    const expectedArtifactDigest = input.bundle.human_ir.verifiable_ir.artifact_digest;

    verifyExperienceProofReceipt({
      receipt: input.claim_result.proof_receipt,
      expectedArtifactDigest,
      expectedProofKind: 'CLAIM_EVIDENCE',
      expectedLatticeScope: targetLatticeScope,
      evalTx,
      evalUtcMs,
      errorCode: 'E_EXP_PUBLISH_GUARD_FAILED',
      inputRootKeySet: input.autonomy_eval_input.root_key_set,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    verifyExperienceProofReceipt({
      receipt: input.bundle.parity_proof.parity_receipt,
      expectedArtifactDigest,
      expectedProofKind: 'PARITY_CERT',
      expectedLatticeScope: targetLatticeScope,
      evalTx,
      evalUtcMs,
      errorCode: 'E_EXP_PUBLISH_GUARD_FAILED',
      inputRootKeySet: input.autonomy_eval_input.root_key_set,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    const a11yReceipt =
      input.bundle.proof_bundle.receipts.find((r) => r.proof_kind === 'DESIGN_A11Y') ??
      verificationReceiptsByExpId
        .get(input.experiment_id)
        ?.find((r) => r.proof_kind === 'DESIGN_A11Y');
    if (!a11yReceipt) {
      throwExpError('E_EXP_PUBLISH_GUARD_FAILED', 'Missing DESIGN_A11Y receipt for publish gate');
    }
    verifyExperienceProofReceipt({
      receipt: a11yReceipt,
      expectedArtifactDigest,
      expectedProofKind: 'DESIGN_A11Y',
      expectedLatticeScope: targetLatticeScope,
      evalTx,
      evalUtcMs,
      errorCode: 'E_EXP_PUBLISH_GUARD_FAILED',
      inputRootKeySet: input.autonomy_eval_input.root_key_set,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    const edgeReceipt =
      input.bundle.proof_bundle.receipts.find((r) => r.proof_kind === 'EDGE_RENDER') ??
      verificationReceiptsByExpId
        .get(input.experiment_id)
        ?.find((r) => r.proof_kind === 'EDGE_RENDER');
    if (edgeReceipt) {
      verifyExperienceProofReceipt({
        receipt: edgeReceipt,
        expectedArtifactDigest,
        expectedProofKind: 'EDGE_RENDER',
        expectedLatticeScope: targetLatticeScope,
        evalTx,
        evalUtcMs,
        errorCode: 'E_EXP_PUBLISH_GUARD_FAILED',
        inputRootKeySet: input.autonomy_eval_input.root_key_set,
        inputFrontier: frontier,
        ctx,
        options,
        mintedMerkleRoots,
      });
    }

    // Check S21::EvaluateAutonomyBudget
    let budgetVerdict;
    try {
      budgetVerdict = governanceService.EvaluateAutonomyBudget(input.budget_eval_input, ctx);
    } catch (err) {
      if (err instanceof ContractError) {
        if (err.code === 'E_GOV_EMERGENCY_FROZEN' || err.code === 'E_GOV_BUDGET_EXCEEDED') {
          throwExpError('E_EXP_BUDGET_EXCEEDED', err.message);
        }
        if (err.code === 'E_GOV_UNAUTHORIZED_CAPABILITY') {
          throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
        }
      }
      throw err;
    }

    if (
      budgetVerdict.verdict === 'DENY_EMERGENCY_FROZEN' ||
      budgetVerdict.verdict === 'DENY_BUDGET_EXHAUSTED'
    ) {
      throwExpError(
        'E_EXP_BUDGET_EXCEEDED',
        `Publish blocked by S21 AutonomyBudget verdict: ${budgetVerdict.verdict}`
      );
    }

    // Check S05::EvaluateAutonomyPolicy
    let autonomyDecision;
    try {
      autonomyDecision = neuroSymbolicEngine.EvaluateAutonomyPolicy(
        input.autonomy_eval_input,
        ctx
      );
    } catch (err) {
      if (err instanceof ContractError) {
        if (err.code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
          throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
        }
        if (
          err.code === 'E_DECIDE_AUTONOMY_CEILING_EXCEEDED' ||
          err.code === 'E_DECIDE_AUTONOMY_THROTTLED' ||
          err.code === 'E_DECIDE_BLAST_RADIUS_EXCEEDED' ||
          err.code === 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE'
        ) {
          throwExpError('E_EXP_BUDGET_EXCEEDED', err.message);
        }
      }
      throw err;
    }

    autonomyDecision = {
      ...autonomyDecision,
      proof_receipt: {
        ...autonomyDecision.proof_receipt,
        signature: signProofDigest(
          autonomyDecision.proof_receipt.receipt_digest,
          autonomyDecision.proof_receipt.verifier_principal,
          {
            verifierPrivateKey: options?.verifierPrivateKey,
            verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
          },
          autonomyDecision.proof_receipt.signature
        ),
      },
    };
    recordMintedReceiptRoot(autonomyDecision.proof_receipt);

    if (!autonomyDecision.allowed && !autonomyDecision.requires_human_signoff) {
      throwExpError(
        'E_EXP_BUDGET_EXCEEDED',
        `Autonomy policy denied publish transition (effective_tier=${autonomyDecision.effective_tier})`
      );
    }

    // Escalate to HMC if budget or autonomy policy requires human sign-off
    if (
      budgetVerdict.verdict === 'ESCALATE_HMC' ||
      budgetVerdict.requires_hmc_escalation ||
      autonomyDecision.requires_human_signoff ||
      !autonomyDecision.allowed
    ) {
      return {
        experiment_id: input.experiment_id,
        final_state: currentState,
        budget_verdict: budgetVerdict,
        autonomy_decision: autonomyDecision,
        act_response: null,
        approval_request: budgetVerdict.approval_request,
      };
    }

    // Commit via S07::ExecuteAct
    const enrichedActRequest: ActVerbRequest = {
      ...input.act_request,
      proof_receipts:
        input.act_request.proof_receipts.length > 0
          ? input.act_request.proof_receipts
          : [
              input.claim_result.proof_receipt,
              input.bundle.parity_proof.parity_receipt,
              autonomyDecision.proof_receipt,
            ],
    };

    const s07Ctx: ContractExecutionContext | undefined =
      ctx?.txTime !== undefined ? ctx : { ...ctx, txTime: String(evalTx) };
    let actResponse: ActVerbResponse;
    try {
      actResponse = executeS07Act(enrichedActRequest, s07Ctx);
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_PROTO_CAPABILITY_DENIED') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_PUBLISH_GUARD_FAILED', `S07 ExecuteAct failed: ${msg}`);
    }

    // Advance ExperiencePublishFSM via EXP-T07 if ExecuteAct did not already advance it
    let afterFsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, evalTimeNs, ctx);
    let finalState = toExperienceState(afterFsmState);

    if (finalState === 'CLAIM_AND_EDGE_VERIFIED') {
      transitionExperienceFsm({
        instanceId: input.fsm_instance_id,
        expectedSeqNum: afterFsmState.current_seq_num,
        eventType: 'START_BRLC_CANARY',
        eventPayload: {
          experiment_id: input.experiment_id,
          committed_tx_hash: actResponse.committed_tx_hash,
        },
        proofReceipts: [
          input.claim_result.proof_receipt,
          input.bundle.parity_proof.parity_receipt,
          autonomyDecision.proof_receipt,
        ],
        callerCapToken: input.cap_token,
        requiredCapAction: 'OC-CAP-EXP-PUBLISH',
        evalTimeNs,
        evalTx,
        frontier,
        ctx,
      });
      afterFsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, evalTimeNs, ctx);
      finalState = toExperienceState(afterFsmState);
    }

    const publishReceipt: ExperiencePublishReceipt = {
      experiment_id: input.experiment_id,
      final_state: finalState,
      budget_verdict: budgetVerdict,
      autonomy_decision: autonomyDecision,
      act_response: actResponse,
      approval_request: budgetVerdict.approval_request,
    };

    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: finalState,
      });
    }

    emitEvent({
      event_id: 'OC-EVT-EXP-PUBLISHED',
      emission_guarantee: 'exactly-once-ledger',
      payload: structuredClone(publishReceipt),
    });

    return publishReceipt;
  }

  function RollbackExperienceRelease(
    input: RollbackExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt {
    if (!input || typeof input !== 'object' || !input.transition_input || !input.rollback_proof) {
      throwExpError('E_EXP_INVALID_TRANSITION', 'Missing RollbackExperienceInput');
    }

    const evalTimeNs = input.transition_input.eval_time_ns;
    const evalUtcMs = Math.floor(evalTimeNs / 1_000_000);
    const frontier =
      input.transition_input.revocation_frontier ??
      resolveEffectiveFrontier(input.transition_input.expected_seq_num, evalUtcMs);

    const fsmState = getFsmStateSafe(
      input.fsm_instance_id,
      input.transition_input.cap_token,
      evalTimeNs,
      ctx
    );
    const currentState = toExperienceState(fsmState);

    authorizeExperienceCapability({
      capToken: input.transition_input.cap_token,
      requiredAction: 'OC-CAP-EXP-ROLLBACK',
      targetCoord: fsmState.lattice_coord,
      evalTimeNs,
      evalTx: fsmState.current_seq_num,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    let expectedEventType: string;
    if (currentState === 'CANARY_EXPERIMENT') {
      expectedEventType = 'ROLLBACK_EXPERIMENT';
    } else if (currentState === 'PUBLISHED_EXPERIENCE') {
      expectedEventType = 'EVIDENCE_EXPIRED_REVERT';
    } else {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `RollbackExperienceRelease requires CANARY_EXPERIMENT or PUBLISHED_EXPERIENCE, got "${currentState}"`
      );
    }

    const targetEventType =
      input.transition_input.event_type === 'ROLLBACK_EXPERIMENT' ||
      input.transition_input.event_type === 'EVIDENCE_EXPIRED_REVERT'
        ? input.transition_input.event_type
        : expectedEventType;

    const mergedReceipts = [
      input.rollback_proof,
      ...(input.transition_input.proof_receipts ?? []).filter(
        (r) => r.receipt_id !== input.rollback_proof.receipt_id
      ),
    ];

    const receipt = transitionExperienceFsm({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: input.transition_input.expected_seq_num,
      eventType: targetEventType,
      eventPayload: {
        ...input.transition_input.event_payload,
        experiment_id: input.experiment_id,
        reason_code: input.reason_code,
      },
      proofReceipts: mergedReceipts,
      callerCapToken: input.transition_input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-ROLLBACK',
      evalTimeNs,
      evalTx: Math.max(fsmState.current_seq_num, input.rollback_proof.issued_at_tx),
      frontier,
      ctx,
    });

    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: 'ROLLED_BACK',
      });
    }

    emitEvent({
      event_id: 'OC-EVT-EXP-ROLLED-BACK',
      emission_guarantee: 'exactly-once-ledger',
      payload: structuredClone(receipt),
    });

    return receipt;
  }

  function RecordExperienceMemoryAndTelemetry(
    input: RecordExpTelemetryInput,
    ctx?: ContractExecutionContext
  ): OutcomeTelemetryEvent {
    if (!input || typeof input !== 'object' || !input.memory_write || !input.telemetry_input) {
      throwExpError('E_EXP_INVALID_TRANSITION', 'Missing RecordExpTelemetryInput');
    }

    const expCapToken =
      input.telemetry_input.cap_token_chain?.find((t) =>
        t.actions?.includes('OC-CAP-EXP-TELEMETRY')
      ) ?? input.memory_write.cap_token;

    authorizeExperienceCapability({
      capToken: expCapToken,
      requiredAction: 'OC-CAP-EXP-TELEMETRY',
      targetCoord: input.memory_write.lattice_coord,
      evalTimeNs: input.memory_write.eval_time_ns,
      evalTx: input.telemetry_input.now_tx,
      inputFrontier: input.telemetry_input.revocation_frontier,
      inputRootKeySet: input.telemetry_input.root_key_set,
      ctx,
      options,
      mintedMerkleRoots,
    });

    // Enforce PII-free ContextVector and payload prior to S08 memory write (INV-EXP-007)
    try {
      validatePiiFreeContext(input.memory_write.context_vector);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwExpError('E_EXP_SYMBOLIC_VETO', `PII violation in experiment context_vector: ${msg}`);
    }
    const piiViolation = findPiiViolation(input.memory_write.payload, 'memory_write.payload');
    if (piiViolation) {
      throwExpError('E_EXP_SYMBOLIC_VETO', `PII violation in experiment memory payload: ${piiViolation}`);
    }

    // Archive bounded lesson in S08 MemoryLedger
    const memCtx: ContractExecutionContext | undefined =
      ctx?.txTime !== undefined ? ctx : { ...ctx, txTime: String(input.telemetry_input.now_tx) };
    try {
      memoryLedger.WriteMemoryEntry(input.memory_write, memCtx);
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_MEM_UNAUTHORIZED_CAPABILITY') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      throw err;
    }

    // Emit canonical OutcomeTelemetryEvent through L3 S21
    let telemetryEvent: OutcomeTelemetryEvent;
    try {
      telemetryEvent = governanceService.EmitOutcomeTelemetry(input.telemetry_input, ctx);
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_GOV_UNAUTHORIZED_CAPABILITY') {
        throwExpError('E_EXP_UNAUTHORIZED_CAPABILITY', err.message);
      }
      throw err;
    }

    emitEvent({
      event_id: 'OC-EVT-EXP-TELEMETRY-EMITTED',
      emission_guarantee: 'at-least-once',
      payload: structuredClone(telemetryEvent),
    });

    return telemetryEvent;
  }

  function archiveExperience(
    input: ArchiveExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt {
    const frontier =
      input.revocation_frontier ??
      resolveEffectiveFrontier(0, Math.floor(input.eval_time_ns / 1_000_000));
    const fsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, input.eval_time_ns, ctx);
    const currentState = toExperienceState(fsmState);

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-ARCHIVE',
      targetCoord: fsmState.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: fsmState.current_seq_num,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    const eventType =
      currentState === 'EXPERIMENT_DRAFT'
        ? 'ARCHIVE_DRAFT'
        : currentState === 'ROLLED_BACK'
          ? 'ARCHIVE_ROLLED_BACK'
          : throwExpError(
              'E_EXP_INVALID_TRANSITION',
              `archiveExperience requires EXPERIMENT_DRAFT or ROLLED_BACK, got "${currentState}"`
            );

    const receipt = transitionExperienceFsm({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: fsmState.current_seq_num,
      eventType,
      eventPayload: { experiment_id: input.experiment_id },
      proofReceipts: [],
      callerCapToken: input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-ARCHIVE',
      evalTimeNs: input.eval_time_ns,
      frontier,
      ctx,
    });

    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: 'ARCHIVED_EXPERIENCE',
      });
    }

    return receipt;
  }

  function promoteCanaryExperience(
    input: PromoteCanaryExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt {
    const evalUtcMs = Math.floor(input.eval_time_ns / 1_000_000);
    const frontier =
      input.revocation_frontier ?? resolveEffectiveFrontier(0, evalUtcMs);
    const fsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, input.eval_time_ns, ctx);
    const currentState = toExperienceState(fsmState);

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-PUBLISH',
      targetCoord: fsmState.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: fsmState.current_seq_num,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    if (currentState !== 'CANARY_EXPERIMENT') {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `promoteCanaryExperience requires CANARY_EXPERIMENT, got "${currentState}"`
      );
    }

    if (
      input.claim_result.report.min_evidence_valid_until_ns !== null &&
      input.eval_time_ns > input.claim_result.report.min_evidence_valid_until_ns
    ) {
      throwExpError(
        'E_EXP_UNCITED_OR_EXPIRED_CLAIM',
        'Claim evidence expired before canary promotion'
      );
    }

    const receipt = transitionExperienceFsm({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: fsmState.current_seq_num,
      eventType: 'PROMOTE_EXPERIENCE',
      eventPayload: { experiment_id: input.experiment_id },
      proofReceipts: [
        input.claim_result.proof_receipt,
        input.canary_telemetry_receipt,
        input.autonomy_or_signoff_receipt,
      ],
      callerCapToken: input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-PUBLISH',
      evalTimeNs: input.eval_time_ns,
      evalTx: Math.max(
        fsmState.current_seq_num,
        input.claim_result.proof_receipt.issued_at_tx,
        input.canary_telemetry_receipt.issued_at_tx
      ),
      frontier,
      ctx,
    });

    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: 'PUBLISHED_EXPERIENCE',
      });
    }

    return receipt;
  }

  function reviseRolledBackExperience(
    input: ReviseRolledBackExperienceInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt {
    const frontier =
      input.revocation_frontier ??
      resolveEffectiveFrontier(0, Math.floor(input.eval_time_ns / 1_000_000));
    const fsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, input.eval_time_ns, ctx);
    const currentState = toExperienceState(fsmState);

    authorizeExperienceCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-EXP-EXPERIMENT',
      targetCoord: fsmState.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx: fsmState.current_seq_num,
      inputFrontier: frontier,
      ctx,
      options,
      mintedMerkleRoots,
    });

    if (currentState !== 'ROLLED_BACK') {
      throwExpError(
        'E_EXP_INVALID_TRANSITION',
        `reviseRolledBackExperience requires ROLLED_BACK, got "${currentState}"`
      );
    }

    const receipt = transitionExperienceFsm({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: fsmState.current_seq_num,
      eventType: 'REVISE_EXPERIENCE',
      eventPayload: { experiment_id: input.experiment_id },
      proofReceipts: [],
      callerCapToken: input.cap_token,
      requiredCapAction: 'OC-CAP-EXP-EXPERIMENT',
      evalTimeNs: input.eval_time_ns,
      frontier,
      ctx,
    });

    const existingSession = sessionsByExpId.get(input.experiment_id);
    if (existingSession) {
      sessionsByExpId.set(input.experiment_id, {
        ...existingSession,
        state: 'BRLC_BRANCH_EVAL',
      });
    }

    return receipt;
  }

  function sweepExpiredClaimsAndRollback(
    input: SweepExpiredClaimsInput,
    ctx?: ContractExecutionContext
  ): TransitionReceipt | null {
    const evalUtcMs = Math.floor(input.eval_time_ns / 1_000_000);
    const minValidUntilNs = input.claim_result.report.min_evidence_valid_until_ns;
    const isExpired =
      (minValidUntilNs !== null && input.eval_time_ns > minValidUntilNs) ||
      evalUtcMs > input.claim_result.proof_receipt.valid_until_utc_ms;

    if (!isExpired) {
      return null;
    }

    const fsmState = getFsmStateSafe(input.fsm_instance_id, input.cap_token, input.eval_time_ns, ctx);
    const witness = buildCounterexampleWitness({
      rule_id: 'E_PROOF_EVIDENCE_EXPIRED',
      invariant_id: 'INV-EXP-003',
      target_node_id: input.experiment_id,
      property_path: 'claim_result.proof_receipt.valid_until_utc_ms',
      observed_value: String(evalUtcMs),
      expected_constraint: `<= ${input.claim_result.proof_receipt.valid_until_utc_ms}`,
    });

    const ceReceipt = buildCounterexampleProofReceipt({
      artifactDigest: fsmState.subject_digest,
      coord: fsmState.lattice_coord,
      verifierPrincipal: input.verifier_principal,
      proposerPrincipalId: input.claim_result.proof_receipt.proposer_principal_id,
      fallbackSignature: input.verifier_signature,
      witnesses: [witness],
      evalTx: fsmState.current_seq_num,
      evalTimeNs: input.eval_time_ns,
      validUntilTx: Math.max(fsmState.current_seq_num + 100, input.cap_token.not_after_tx),
      validUntilUtcMs: Math.max(evalUtcMs + 60_000, input.cap_token.not_after_utc_ms),
    });

    const frontier =
      input.revocation_frontier ?? resolveEffectiveFrontier(fsmState.current_seq_num, evalUtcMs);

    return RollbackExperienceRelease(
      {
        experiment_id: input.experiment_id,
        fsm_instance_id: input.fsm_instance_id,
        reason_code: 'EVIDENCE_EXPIRED',
        rollback_proof: ceReceipt,
        transition_input: {
          instance_id: input.fsm_instance_id,
          expected_seq_num: fsmState.current_seq_num,
          event_type: 'EVIDENCE_EXPIRED_REVERT',
          event_payload: { experiment_id: input.experiment_id, reason_code: 'EVIDENCE_EXPIRED' },
          proof_receipts: [ceReceipt],
          quorum_attestations: [],
          revocation_frontier: frontier,
          eval_time_ns: input.eval_time_ns,
          cap_token: input.cap_token,
        },
      },
      ctx
    );
  }

  return {
    LaunchBRLCExperiment,
    CompileDualSurfaceExperience,
    VerifyExperienceClaimGrounding,
    PublishDualSurfaceExperience,
    RollbackExperienceRelease,
    RecordExperienceMemoryAndTelemetry,
    archiveExperience,
    promoteCanaryExperience,
    reviseRolledBackExperience,
    sweepExpiredClaimsAndRollback,
    getEvents: () => [...events],
    getExperimentSession: (experimentId) => {
      const s = sessionsByExpId.get(experimentId);
      return s ? structuredClone(s) : undefined;
    },
    getCompiledBundle: (experimentId) => {
      const b = compiledBundlesByExpId.get(experimentId);
      return b ? structuredClone(b) : undefined;
    },
    getExperienceFsmSpec: () => createExperiencePublishFsmSpec(),
    getExperienceFsmSpecReceipt: () => structuredClone(experienceFsmSpecReceipt),
    getHypergraphStore: () => hypergraphStore,
    getLatticeResolver: () => latticeResolver,
    getLatticeRegistry: () => latticeRegistry,
    getFsmEngine: () => fsmEngine,
    getProofVerifier: () => proofVerifier,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
    getDualCompiler: () => dualCompiler,
    getMemoryLedger: () => memoryLedger,
    getGovernanceService: () => governanceService,
    getProtocolKernel: () => protocolKernel,
    getOcapServer: () => ocapServer,
    getMcpAdapter: () => mcpAdapter,
    getA2aAdapter: () => a2aAdapter,
  };
}
