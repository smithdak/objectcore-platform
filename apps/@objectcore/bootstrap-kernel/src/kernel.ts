import {
  computeHandshakeRequestDigest as computeA2aHandshakeDigest,
  createA2aProtocolAdapter,
  type A2aProtocolAdapter,
} from '@objectcore/agent-a2a';
import {
  computeSessionHandshakeDigest as computeMcpHandshakeDigest,
  createMcpProtocolAdapter,
  type McpProtocolAdapter,
} from '@objectcore/agent-mcp';
import {
  computeSessionHandshakeDigest as computeOcapHandshakeDigest,
  createOcapProtocolServer,
  type OcapProtocolServer,
} from '@objectcore/agent-ocap';
import {
  AttenuateCapability,
  computeCapabilityTokenDigest,
  isExactPrincipalMatch,
  isNormalizedNodePrefixCoveredBy,
  VerifyCapability,
  VerifyQuorumAttestation,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  BootstrapCompanyRole_VARIANTS,
  ContractError,
  type AgentActionEnvelope,
  type BootstrapCompanyRole,
  type DogfoodRouteProjection,
  type DogfoodRouteRequest,
  type GenesisBootRequest,
  type GenesisBootSequence,
  type MintRoleCapabilityRequest,
  type OcCtrBoot001Contract,
  type OcCtrBoot001ErrorCode,
  type SubstrateEnforcementResult,
} from '@objectcore/company-contracts';
import {
  assertEligibleHumanRole,
  createCompanyGovernanceService,
  getAllowedRolesForCeremony,
  type CompanyGovernanceService,
} from '@objectcore/company-primitives';
import {
  assertValidContentDigest,
  computeMerkleRoot,
  contentDigestEquals,
  generateEd25519Keypair,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type {
  ProofBundle,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import {
  createDualCompiler,
  type DualCompiler,
} from '@objectcore/dual-compiler';
import {
  createExtensionRegistry,
  type ExtensionRegistry,
} from '@objectcore/extension-registry';
import {
  type AxisKind,
  type BranchId,
  type ContractExecutionContext,
  type LatticeCoord,
  type ResolvedProjection,
  type TxCommitHash,
} from '@objectcore/graph-contracts';
import {
  createHypergraphStore,
  type HypergraphStore,
} from '@objectcore/hypergraph-core';
import {
  coordEquals,
  createLatticeResolver,
  type LatticeResolver,
} from '@objectcore/lattice-core';
import {
  buildSignedProofReceipt,
  computeProofBundleDigest,
  createProofVerifier,
  sortProofReceiptsCanonical,
  type ProofVerifier,
} from '@objectcore/proof-verifier';
import {
  ProtocolVerb_VARIANTS,
  type AgentSurfaceIR,
  type HumanExperienceIR,
  type ProtocolFamily,
  type ProtocolTransportSpec,
  type SessionHandshakeRequest,
  type SessionHandshakeResponse,
  type SessionId,
  type TransportBindingReceipt,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  CapabilityVerificationResult,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofReceipt,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  buildCoveringLatticeScope,
  buildExactLatticeScope,
  createBootstrapKernelIdentity,
  createBootstrapVerifierIdentity,
  createInternalBridgeToken,
  deepClone,
  signBootstrapDigest,
  synthesizeDogfoodDirective,
} from './canonical.js';
import {
  DEFAULT_ROLE_CAPABILITY_ACTIONS,
  DEFAULT_S22_RESOURCE_SCOPE,
  FORBIDDEN_ROLE_CAPABILITIES,
  GENESIS_COMPANY_SCHEMAS,
  GLOBAL_LATTICE_SCOPE,
  PROTOCOL_VERB_CAP_ACTIONS,
  REQUIRED_GENESIS_PROTOCOL_FAMILIES,
  throwBootError,
  type BootstrapKernel,
  type BootstrapKernelEvent,
  type BootstrapKernelOptions,
  type BootstrapSigningIdentity,
  type MintedSessionRecord,
} from './types.js';

const BOOTSTRAP_ROLES = new Set<string>(BootstrapCompanyRole_VARIANTS);
const PROTOCOL_VERBS = new Set<string>(ProtocolVerb_VARIANTS);

function getContractErrorCode(err: unknown): string | undefined {
  if (err && typeof err === 'object' && 'code' in err && typeof err.code === 'string') {
    return err.code;
  }
  return undefined;
}

function getErrorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertNonEmptyString(
  value: unknown,
  label: string,
  errorCode: OcCtrBoot001ErrorCode
): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throwBootError(errorCode, `${label} must be a non-empty string`);
  }
  return value;
}

function buildProtocolHandshakeDigest(
  req: SessionHandshakeRequest
): ContentDigest {
  switch (req.protocol_family) {
    case 'OCAP':
      return computeOcapHandshakeDigest(req);
    case 'MCP':
      return computeMcpHandshakeDigest(req);
    case 'A2A':
      return computeA2aHandshakeDigest(req);
  }
}

function verifyProofBundleDirectly(params: {
  bundle: ProofBundle;
  expectedArtifactDigest: ContentDigest;
  expectedLatticeScope: LatticeScopeDescriptor;
  requiredProofKinds: readonly string[];
  trustedVerifiers: TrustedVerifierRegistry;
  rootKeySet: RootKeySet;
  revocationFrontier: RevocationFrontier;
  nowTx: number;
  nowUtcMs: number;
  committedMerkleRoots?: ContentDigest[];
  ctx?: ContractExecutionContext;
}): void {
  const {
    bundle,
    expectedArtifactDigest,
    expectedLatticeScope,
    requiredProofKinds,
    trustedVerifiers,
    rootKeySet,
    revocationFrontier,
    nowTx,
    nowUtcMs,
    committedMerkleRoots,
    ctx,
  } = params;

  if (!bundle || typeof bundle !== 'object') {
    throwBootError('E_BOOT_GENESIS_PROOF_INVALID', 'Missing ProofBundle');
  }
  if (!contentDigestEquals(bundle.target_artifact_digest, expectedArtifactDigest)) {
    throwBootError(
      'E_BOOT_GENESIS_PROOF_INVALID',
      'ProofBundle.target_artifact_digest does not match manifest.artifact_digest'
    );
  }

  const bundleCoordScope = buildExactLatticeScope(bundle.target_coord);
  if (
    !isLatticeScopeRefinedBy(expectedLatticeScope, bundleCoordScope) &&
    !isLatticeScopeRefinedBy(bundleCoordScope, expectedLatticeScope)
  ) {
    throwBootError(
      'E_BOOT_GENESIS_PROOF_INVALID',
      'ProofBundle.target_coord is incompatible with manifest.lattice_scope'
    );
  }

  const expectedBundleDigest = computeProofBundleDigest(bundle, bundle.bundle_digest.alg);
  if (!contentDigestEquals(expectedBundleDigest, bundle.bundle_digest)) {
    throwBootError(
      'E_BOOT_GENESIS_PROOF_INVALID',
      'ProofBundle.bundle_digest does not match canonical bundle body'
    );
  }

  const sortedReceipts = sortProofReceiptsCanonical(bundle.receipts);
  const expectedMerkleRoot = computeMerkleRoot(
    sortedReceipts.map((r) => r.receipt_digest),
    bundle.merkle_root.alg
  );
  if (!contentDigestEquals(expectedMerkleRoot, bundle.merkle_root)) {
    throwBootError(
      'E_BOOT_GENESIS_PROOF_INVALID',
      'ProofBundle.merkle_root does not match recomputed Merkle root'
    );
  }

  if (
    !bundle.bundle_passed ||
    bundle.counterexamples.length > 0 ||
    sortedReceipts.some((r) => r.proof_kind === 'COUNTEREXAMPLE_WITNESS') ||
    bundle.parity_witnesses.some((pw) => !pw.semantic_equivalence_passed)
  ) {
    throwBootError(
      'E_BOOT_GENESIS_PROOF_INVALID',
      'ProofBundle contains failure counterexamples or bundle_passed == false'
    );
  }

  const presentKinds = new Set<string>(sortedReceipts.map((r) => r.proof_kind));
  for (const reqKind of requiredProofKinds) {
    if (!presentKinds.has(reqKind)) {
      throwBootError(
        'E_BOOT_GENESIS_PROOF_INVALID',
        `ProofBundle missing required ProofKind "${reqKind}"`
      );
    }
  }

  for (const receipt of sortedReceipts) {
    try {
      VerifyProofReceipt(
        {
          receipt,
          expected_artifact_digest: expectedArtifactDigest,
          expected_proof_kind: receipt.proof_kind,
          expected_lattice_scope: expectedLatticeScope,
          committed_merkle_roots: committedMerkleRoots ?? [
            bundle.merkle_root,
            receipt.merkle_root,
          ],
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
        },
        ctx
      );
    } catch (err) {
      throwBootError(
        'E_BOOT_GENESIS_PROOF_INVALID',
        `ProofReceipt verification failed: ${getErrorMessage(err)}`
      );
    }
  }
}

/**
 * Instantiates the S22 Day-1 Bootstrapping & Single-Substrate Dogfood Kernel
 * implementing OC-CTR-BOOT-001 (ExecuteGenesisBoot, MintScopedRoleCapability,
 * EnforceAgentActionEnvelope, ServeDogfoodSurface).
 */
export function createBootstrapKernel(
  options: BootstrapKernelOptions = {}
): BootstrapKernel {
  const events: BootstrapKernelEvent[] = [];
  const genesisById = new Map<string, GenesisBootSequence>();
  const initializedRootSets = new Set<string>();
  const roleCapabilities = new Map<BootstrapCompanyRole, CapabilityToken>();
  const roleSessions = new Map<BootstrapCompanyRole, SessionHandshakeResponse>();
  const mintedSessions = new Map<SessionId, MintedSessionRecord>();
  const boundTransports = new Map<string, TransportBindingReceipt>();
  const pinnedSurfaceByTxAndRoute = new Map<
    string,
    { humanIrDigest: ContentDigest; agentIrDigest: ContentDigest }
  >();

  let currentRootKeySet: RootKeySet | undefined = options.rootKeySet;
  let currentRevocationFrontier: RevocationFrontier | undefined =
    options.revocationFrontier;
  let currentTrustedVerifiers: TrustedVerifierRegistry | undefined =
    options.trustedVerifiers;
  let lastGenesisSequence: GenesisBootSequence | undefined;
  let lastBootTx: number | undefined;

  let activeKernelIdentity: BootstrapSigningIdentity =
    options.kernelIdentity ??
    createBootstrapKernelIdentity(currentRootKeySet?.root_set_digest);
  let activeVerifierIdentity: BootstrapSigningIdentity =
    options.verifierIdentity ??
    createBootstrapVerifierIdentity(currentRootKeySet?.root_set_digest);

  const emitEvent = (event: BootstrapKernelEvent): void => {
    const cloned = deepClone(event);
    events.push(cloned);
    options.onEvent?.(cloned);
  };

  const hypergraphStore: HypergraphStore =
    options.hypergraphStore ??
    createHypergraphStore({
      requireTcbVerification: false,
    });

  const latticeResolver: LatticeResolver =
    options.latticeResolver ?? createLatticeResolver();

  const proofVerifier: ProofVerifier =
    options.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      committedMerkleRoots: options.committedMerkleRoots,
      getRootKeySet: () => currentRootKeySet as RootKeySet,
      getRevocationFrontier: () => currentRevocationFrontier as RevocationFrontier,
      getTrustedVerifiers: () => currentTrustedVerifiers as TrustedVerifierRegistry,
      verifierPrivateKey: activeVerifierIdentity.privateKeyHex,
      verifierPrincipal: activeVerifierIdentity.principal,
    });

  const extensionRegistry: ExtensionRegistry =
    options.extensionRegistry ??
    createExtensionRegistry({
      proofVerifier,
      proofReadCapToken: options.s04CapToken,
    });

  const dualCompiler: DualCompiler =
    options.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      extensionRegistry,
      proofVerifier,
      verifierPrivateKey: activeVerifierIdentity.privateKeyHex,
      requireTcbVerification: false,
    });

  const governanceService: CompanyGovernanceService =
    options.governanceService ??
    createCompanyGovernanceService({
      getRootKeySet: () => currentRootKeySet as RootKeySet,
      getRevocationFrontier: () => currentRevocationFrontier as RevocationFrontier,
      getTrustedVerifiers: () => currentTrustedVerifiers as TrustedVerifierRegistry,
    });

  const synthesizeForAdapter = (params: {
    branchId: BranchId;
    projection: ResolvedProjection;
    surfaceRoute: string | null;
    evalTimeNs: number;
  }): RankedDecisionDirective =>
    synthesizeDogfoodDirective({
      projection: params.projection,
      surfaceRoute: params.surfaceRoute,
      identity: activeKernelIdentity,
    });

  const createInternalS14Chain = (
    identity: BootstrapSigningIdentity
  ): CapabilityToken[] => [
    createInternalBridgeToken({
      identity,
      actions: ['OC-CAP-EXT-READ', 'OC-CAP-EXT-REGISTER'],
      tokenId: `tok:s22:s14-bridge:${identity.principal.key_id}`,
    }),
  ];

  const createInternalS02Bridge = (
    identity: BootstrapSigningIdentity
  ): CapabilityToken =>
    createInternalBridgeToken({
      identity,
      actions: [
        'OC-CAP-GRAPH-READ',
        'OC-CAP-GRAPH-WRITE',
        'OC-CAP-GRAPH-SCHEMA-WRITE',
        'OC-CAP-GRAPH-BRANCH-FORK',
        'OC-CAP-GRAPH-BRANCH-MERGE',
        'OC-CAP-GRAPH-LATTICE-WRITE',
      ],
      tokenId: `tok:s22:s02-bridge:${identity.principal.key_id}`,
    });

  const createInternalS06Bridge = (
    identity: BootstrapSigningIdentity
  ): CapabilityToken =>
    createInternalBridgeToken({
      identity,
      actions: ['OC-CAP-SURF-COMPILE', 'OC-CAP-SURF-READ'],
      tokenId: `tok:s22:s06-bridge:${identity.principal.key_id}`,
    });

  const buildInternalAdapters = (
    identity: BootstrapSigningIdentity,
    s14ChainOverride?: CapabilityToken[]
  ): {
    ocap: OcapProtocolServer;
    mcp: McpProtocolAdapter;
    a2a: A2aProtocolAdapter;
  } => {
    const s14BridgeChain = s14ChainOverride ?? options.s14CapTokenChain;
    const s02Bridge = options.s02CapToken ?? createInternalS02Bridge(identity);
    const s06Bridge = options.s06CapToken ?? createInternalS06Bridge(identity);

    const ocap =
      options.ocapServer ??
      createOcapProtocolServer({
        hypergraphStore,
        latticeResolver,
        dualCompiler,
        extensionRegistry,
        s02CapToken: s02Bridge,
        s06CapToken: s06Bridge,
        s14CapTokenChain: s14BridgeChain,
        getRootKeySet: () => currentRootKeySet as RootKeySet,
        getRevocationFrontier: () => currentRevocationFrontier as RevocationFrontier,
        getCommittedMerkleRoots: () => options.committedMerkleRoots ?? [],
        getTrustedVerifiers: () => currentTrustedVerifiers as TrustedVerifierRegistry,
        resolveDirective: ({ branchId, projection, surfaceRoute, evalTimeNs }) =>
          synthesizeForAdapter({ branchId, projection, surfaceRoute, evalTimeNs }),
      });

    const mcp =
      options.mcpAdapter ??
      createMcpProtocolAdapter({
        hypergraphStore,
        latticeResolver,
        dualCompiler,
        extensionRegistry,
        s02CapToken: s02Bridge,
        s06CapToken: s06Bridge,
        s14CapTokenChain: s14BridgeChain,
        getRootKeySet: () => currentRootKeySet as RootKeySet,
        getRevocationFrontier: () => currentRevocationFrontier as RevocationFrontier,
        getCommittedMerkleRoots: () => options.committedMerkleRoots ?? [],
        getTrustedVerifiers: () => currentTrustedVerifiers as TrustedVerifierRegistry,
        getDirective: ({ branchId, projection, surfaceRoute, evalTimeNs }) =>
          synthesizeForAdapter({ branchId, projection, surfaceRoute, evalTimeNs }),
      });

    const a2a =
      options.a2aAdapter ??
      createA2aProtocolAdapter({
        hypergraphStore,
        latticeResolver,
        dualCompiler,
        extensionRegistry,
        s02CapToken: s02Bridge,
        s06CapToken: s06Bridge,
        s14CapTokenChain: s14BridgeChain,
        getRootKeySet: () => currentRootKeySet as RootKeySet,
        getRevocationFrontier: () => currentRevocationFrontier as RevocationFrontier,
        getCommittedMerkleRoots: () => options.committedMerkleRoots ?? [],
        getTrustedVerifiers: () => currentTrustedVerifiers as TrustedVerifierRegistry,
        getDirective: ({ branch_id, projection, surface_route, eval_time_ns }) =>
          synthesizeForAdapter({
            branchId: branch_id,
            projection,
            surfaceRoute: surface_route,
            evalTimeNs: eval_time_ns,
          }),
      });

    return { ocap, mcp, a2a };
  };

  let adapters = buildInternalAdapters(activeKernelIdentity);

  const resolveS02Token = (
    callerLeaf: CapabilityToken | undefined,
    requiredAction: string
  ): CapabilityToken => {
    if (options.s02CapToken) return options.s02CapToken;
    if (callerLeaf && callerLeaf.actions.includes(requiredAction)) {
      return callerLeaf;
    }
    return createInternalS02Bridge(activeKernelIdentity);
  };

  const resolveS06Token = (
    callerLeaf: CapabilityToken | undefined,
    requiredAction: string
  ): CapabilityToken => {
    if (options.s06CapToken) return options.s06CapToken;
    if (callerLeaf && callerLeaf.actions.includes(requiredAction)) {
      return callerLeaf;
    }
    return createInternalS06Bridge(activeKernelIdentity);
  };

  const resolveEffectiveProjectionOnBranch = (params: {
    branchId: BranchId;
    txTime: number | 'LATEST';
    validTimeNs: number;
    targetCoord: LatticeCoord;
    entityIds: string[];
    evalTimeNs: number;
    capToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): { projection: ResolvedProjection; txCommitHash: TxCommitHash } => {
    const queryResult = hypergraphStore.QueryAt(
      {
        branch_id: params.branchId,
        tx_time: params.txTime,
        valid_time_ns: params.validTimeNs,
        lattice_coord: params.targetCoord,
        pattern: {
          entity_ids: params.entityIds,
          include_inherited_lattice: true,
        },
        eval_time_ns: params.evalTimeNs,
        cap_token: params.capToken,
      },
      params.ctx
    );

    const ephemeralResolver = createLatticeResolver({
      initialPosets: {
        B: latticeResolver.getPoset('B'),
        R: latticeResolver.getPoset('R'),
        L: latticeResolver.getPoset('L'),
        C: latticeResolver.getPoset('C'),
      },
      initialNodes: queryResult.nodes,
      initialEdges: queryResult.edges,
    });

    const maxTxFrom = Math.max(
      0,
      ...queryResult.nodes.map((n) => n.tx_window.tx_from),
      ...queryResult.edges.map((e) => e.tx_window.tx_from)
    );

    const resolved = ephemeralResolver.ResolveEffectiveGraph(
      {
        branch_id: 'trunk',
        tx_time: maxTxFrom,
        valid_time_ns: params.validTimeNs,
        target_coord: params.targetCoord,
        entity_ids: params.entityIds,
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: params.evalTimeNs,
        cap_token: params.capToken,
      },
      params.ctx
    );

    const projection: ResolvedProjection = {
      ...resolved,
      tx_commit_hash: deepClone(queryResult.tx_commit_hash),
    };

    return {
      projection,
      txCommitHash: deepClone(queryResult.tx_commit_hash),
    };
  };

  const findActiveS07Session = (
    sessionId: SessionId
  ):
    | {
        protocol_family: ProtocolFamily;
        session_id: SessionId;
        client_principal: PrincipalId;
        effective_cap_vec: string[];
        effective_lattice_scope: LatticeScopeDescriptor;
        expires_at_tx: number;
        expires_at_ns: number;
        closed: boolean;
        pinned_tx_snapshot: TxCommitHash;
      }
    | undefined => {
    const ocapSess = adapters.ocap.getSession(sessionId);
    if (ocapSess) return ocapSess;
    const mcpSess = adapters.mcp.getSession(sessionId);
    if (mcpSess) return mcpSess;
    const a2aSess = adapters.a2a.getSession(sessionId);
    if (a2aSess) return a2aSess;
    const minted = mintedSessions.get(sessionId);
    if (minted) {
      return {
        protocol_family: minted.protocol_family,
        session_id: minted.session_id,
        client_principal: minted.token.subject,
        effective_cap_vec: minted.handshake_response.effective_cap_vec,
        effective_lattice_scope: minted.handshake_response.effective_lattice_scope,
        expires_at_tx: minted.handshake_response.expires_at_tx,
        expires_at_ns: minted.handshake_response.expires_at_ns,
        closed: false,
        pinned_tx_snapshot: minted.handshake_response.pinned_tx_snapshot,
      };
    }
    return undefined;
  };

  const negotiateSessionOnAdapter = (
    handshake: SessionHandshakeRequest,
    ctx?: ContractExecutionContext
  ): SessionHandshakeResponse => {
    switch (handshake.protocol_family) {
      case 'OCAP':
        return adapters.ocap.NegotiateSession(handshake, ctx) as SessionHandshakeResponse;
      case 'MCP':
        return adapters.mcp.NegotiateSession(handshake, ctx) as SessionHandshakeResponse;
      case 'A2A':
        return adapters.a2a.NegotiateSession(handshake, ctx) as SessionHandshakeResponse;
    }
  };

  function ExecuteGenesisBoot(
    input: GenesisBootRequest,
    ctx?: ContractExecutionContext
  ): GenesisBootSequence {
    if (!isPlainObject(input)) {
      throwBootError('E_BOOT_GENESIS_QUORUM_FAILED', 'Missing GenesisBootRequest');
    }
    assertNonEmptyString(input.genesis_id, 'genesis_id', 'E_BOOT_GENESIS_QUORUM_FAILED');

    if (
      !input.root_key_set ||
      !isPlainObject(input.root_key_set) ||
      !input.root_key_set.root_set_digest
    ) {
      throwBootError('E_BOOT_GENESIS_QUORUM_FAILED', 'Missing root_key_set');
    }
    try {
      assertValidContentDigest(input.root_key_set.root_set_digest, 'E_TCB_DIGEST_MISMATCH');
    } catch (err) {
      throwBootError(
        'E_BOOT_GENESIS_QUORUM_FAILED',
        `Invalid root_key_set.root_set_digest: ${getErrorMessage(err)}`
      );
    }

    // Idempotency / single-genesis-per-root-set guard
    if (
      initializedRootSets.has(input.root_key_set.root_set_digest.digest_hex) ||
      genesisById.has(input.genesis_id)
    ) {
      throwBootError(
        'E_BOOT_ALREADY_INITIALIZED',
        `GenesisBootSequence already reached SELF_HOST_LOOP_ACTIVE for root_set_digest "${input.root_key_set.root_set_digest.digest_hex}" / genesis_id "${input.genesis_id}"`
      );
    }

    // Verify caller capability OC-CAP-BOOT-GENESIS
    const requiredGenesisScope = buildCoveringLatticeScope(
      input.initial_lattice_coords ?? []
    );
    const requiredResourceScope =
      options.requiredResourceScope ?? DEFAULT_S22_RESOURCE_SCOPE;
    try {
      VerifyCapability(
        {
          token_chain: input.cap_token_chain,
          required_action: 'OC-CAP-BOOT-GENESIS',
          required_lattice_scope: requiredGenesisScope,
          required_resource_scope: requiredResourceScope,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
        `Caller lacks OC-CAP-BOOT-GENESIS capability: ${getErrorMessage(err)}`
      );
    }

    const leafCallerToken = input.cap_token_chain[input.cap_token_chain.length - 1];

    // =========================================================================
    // STAGE 1: TCB_INIT (M-of-N HUMAN_ROOT GENESIS_BOOT quorum verification)
    // =========================================================================
    if (!input.policy || !isPlainObject(input.policy)) {
      throwBootError('E_BOOT_GENESIS_QUORUM_FAILED', 'Missing ConstitutionalPolicyContract');
    }
    if (
      !input.policy.root_key_set ||
      !contentDigestEquals(
        input.policy.root_key_set.root_set_digest,
        input.root_key_set.root_set_digest
      )
    ) {
      throwBootError(
        'E_BOOT_GENESIS_QUORUM_FAILED',
        'ConstitutionalPolicyContract.root_key_set does not match GenesisBootRequest.root_key_set'
      );
    }
    if (!input.genesis_quorum || !isPlainObject(input.genesis_quorum)) {
      throwBootError(
        'E_BOOT_GENESIS_QUORUM_FAILED',
        'Missing genesis_quorum QuorumAttestation'
      );
    }
    if (input.genesis_quorum.ceremony_kind !== 'GENESIS_BOOT') {
      throwBootError(
        'E_BOOT_GENESIS_QUORUM_FAILED',
        `Expected genesis_quorum.ceremony_kind == "GENESIS_BOOT", got "${String(input.genesis_quorum.ceremony_kind)}"`
      );
    }
    if (
      input.genesis_quorum.threshold_m < input.policy.m_of_n_threshold ||
      input.genesis_quorum.eligible_root_count_n !== input.policy.eligible_root_count_n
    ) {
      throwBootError(
        'E_BOOT_GENESIS_QUORUM_FAILED',
        `genesis_quorum (${input.genesis_quorum.threshold_m}-of-${input.genesis_quorum.eligible_root_count_n}) below policy requirement (${input.policy.m_of_n_threshold}-of-${input.policy.eligible_root_count_n})`
      );
    }

    const allowedGenesisRoles = getAllowedRolesForCeremony('GENESIS_BOOT');
    if (!Array.isArray(input.genesis_quorum.signatures)) {
      throwBootError(
        'E_BOOT_GENESIS_QUORUM_FAILED',
        'genesis_quorum.signatures must be an array'
      );
    }
    for (const sigEntry of input.genesis_quorum.signatures) {
      try {
        assertEligibleHumanRole({
          policy: input.policy,
          principal: sigEntry.principal_id,
          allowedRoles: allowedGenesisRoles,
          contextLabel: 'GENESIS_BOOT quorum signer',
          rejectAgentAsSelfEscalation: true,
        });
      } catch (err) {
        throwBootError(
          'E_BOOT_GENESIS_QUORUM_FAILED',
          `GENESIS_BOOT role custody check failed: ${getErrorMessage(err)}`
        );
      }
    }

    const prevRootKeySet = currentRootKeySet;
    const prevFrontier = currentRevocationFrontier;
    const prevTrustedVerifiers = currentTrustedVerifiers;

    currentRootKeySet = deepClone(input.root_key_set);
    currentRevocationFrontier = deepClone(input.revocation_frontier);
    currentTrustedVerifiers = deepClone(input.trusted_verifiers);

    const restoreTrustAnchorsOnFailure = (): void => {
      currentRootKeySet = prevRootKeySet;
      currentRevocationFrontier = prevFrontier;
      currentTrustedVerifiers = prevTrustedVerifiers;
    };

    try {
      const s21Chain =
        options.s21CapTokenChain ??
        (leafCallerToken?.actions.includes('OC-CAP-GOV-CUSTODY')
          ? input.cap_token_chain
          : undefined);

      if (s21Chain) {
        try {
          governanceService.VerifyRootCustodyAction(
            {
              policy: input.policy,
              ceremony_kind: 'GENESIS_BOOT',
              quorum_attestation: input.genesis_quorum,
              consumed_nonces: [],
              revocation_frontier: input.revocation_frontier,
              now_tx: input.now_tx,
              now_utc_ms: input.now_utc_ms,
              cap_token_chain: s21Chain,
            },
            ctx
          );
        } catch (err) {
          throwBootError(
            'E_BOOT_GENESIS_QUORUM_FAILED',
            `S21 VerifyRootCustodyAction failed: ${getErrorMessage(err)}`
          );
        }
      } else {
        try {
          VerifyQuorumAttestation(
            {
              attestation: input.genesis_quorum,
              expected_ceremony_kind: 'GENESIS_BOOT',
              expected_target_digest: input.genesis_quorum.target_digest,
              root_key_set: input.root_key_set,
              consumed_nonces: [],
              revocation_frontier: input.revocation_frontier,
              now_tx: input.now_tx,
              now_utc_ms: input.now_utc_ms,
            },
            ctx
          );
        } catch (err) {
          throwBootError(
            'E_BOOT_GENESIS_QUORUM_FAILED',
            `S01 VerifyQuorumAttestation failed: ${getErrorMessage(err)}`
          );
        }
      }

      const tcbRootDigest = deepClone(input.root_key_set.root_set_digest);

      // Anchor kernel/verifier identities to this RootKeySet and rebuild un-injected S07 adapters
      if (!options.kernelIdentity) {
        activeKernelIdentity = createBootstrapKernelIdentity(tcbRootDigest);
      }
      if (!options.verifierIdentity) {
        activeVerifierIdentity = createBootstrapVerifierIdentity(tcbRootDigest);
      }
      const rootAnchoredS14Chain =
        options.s14CapTokenChain ??
        (leafCallerToken?.actions.includes('OC-CAP-EXT-READ')
          ? input.cap_token_chain
          : undefined);
      if (!options.ocapServer && !options.mcpAdapter && !options.a2aAdapter) {
        adapters = buildInternalAdapters(activeKernelIdentity, rootAnchoredS14Chain);
      }

      // =======================================================================
      // STAGE 2: GENESIS_GRAPH
      // 2a. Pre-validate 1:1 alignment & S04::VerifyProofBundle for OCAP/MCP/A2A
      //     before mutating S14 / S07
      // =======================================================================
      const proofBundles = input.transport_proof_bundles;
      const manifests = input.initial_transport_manifests;
      const specs = input.initial_transport_specs;

      if (
        !Array.isArray(proofBundles) ||
        !Array.isArray(manifests) ||
        !Array.isArray(specs) ||
        specs.length === 0 ||
        proofBundles.length !== manifests.length ||
        manifests.length !== specs.length
      ) {
        throwBootError(
          'E_BOOT_GENESIS_PROOF_INVALID',
          'transport_proof_bundles, initial_transport_manifests, and initial_transport_specs must be non-empty arrays of identical length'
        );
      }

      const coveredFamilies = new Set<ProtocolFamily>();
      for (let i = 0; i < specs.length; i++) {
        const bundle = proofBundles[i];
        const manifest = manifests[i];
        const spec = specs[i];

        if (!bundle || !manifest || !spec) {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Missing transport entry at index ${i}`
          );
        }
        if (spec.transport_id !== manifest.extension_id) {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Index ${i} transport_id "${spec.transport_id}" does not match manifest.extension_id "${manifest.extension_id}"`
          );
        }
        if (manifest.family !== 'OC-REG-PROTOCOL-TRANSPORT') {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Index ${i} manifest.family "${manifest.family}" must be "OC-REG-PROTOCOL-TRANSPORT"`
          );
        }
        if (spec.extension_point_id !== 'OC-REG-PROTOCOL-TRANSPORT') {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Index ${i} spec.extension_point_id "${spec.extension_point_id}" must be "OC-REG-PROTOCOL-TRANSPORT"`
          );
        }
        if (!contentDigestEquals(spec.manifest_digest, manifest.manifest_digest)) {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Index ${i} spec.manifest_digest does not match manifest.manifest_digest`
          );
        }
        if (!contentDigestEquals(manifest.artifact_digest, bundle.target_artifact_digest)) {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Index ${i} manifest.artifact_digest does not match transport_proof_bundles[${i}].target_artifact_digest`
          );
        }

        const bundleCoordScope = buildExactLatticeScope(bundle.target_coord);
        if (
          !isLatticeScopeRefinedBy(bundleCoordScope, manifest.lattice_scope) &&
          !isLatticeScopeRefinedBy(manifest.lattice_scope, bundleCoordScope)
        ) {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Index ${i} transport_proof_bundles[${i}].target_coord is incompatible with manifest.lattice_scope`
          );
        }

        coveredFamilies.add(spec.protocol_family);

        const s04Cap =
          options.s04CapToken ??
          (leafCallerToken?.actions.includes('OC-CAP-PROOF-READ')
            ? leafCallerToken
            : undefined);

        if (s04Cap) {
          try {
            const proofRes = proofVerifier.VerifyProofBundle(
              {
                bundle,
                expected_artifact_digest: manifest.artifact_digest,
                expected_lattice_scope: manifest.lattice_scope,
                required_proof_kinds: input.required_transport_proof_kinds,
                trusted_verifiers: input.trusted_verifiers,
                root_key_set: input.root_key_set,
                revocation_frontier: input.revocation_frontier,
                now_tx: input.now_tx,
                now_utc_ms: input.now_utc_ms,
                cap_token: s04Cap,
              },
              ctx
            );
            if (proofRes instanceof Promise) {
              throw new Error('Async ProofVerifier is not supported in ExecuteGenesisBoot');
            }
            if (!proofRes.valid) {
              throw new Error('VerifyProofBundle returned valid=false');
            }
          } catch (err) {
            throwBootError(
              'E_BOOT_GENESIS_PROOF_INVALID',
              `S04 VerifyProofBundle failed at index ${i}: ${getErrorMessage(err)}`
            );
          }
        } else {
          verifyProofBundleDirectly({
            bundle,
            expectedArtifactDigest: manifest.artifact_digest,
            expectedLatticeScope: manifest.lattice_scope,
            requiredProofKinds: input.required_transport_proof_kinds,
            trustedVerifiers: input.trusted_verifiers,
            rootKeySet: input.root_key_set,
            revocationFrontier: input.revocation_frontier,
            nowTx: input.now_tx,
            nowUtcMs: input.now_utc_ms,
            committedMerkleRoots: options.committedMerkleRoots,
            ctx,
          });
        }
      }

      for (const reqFam of REQUIRED_GENESIS_PROTOCOL_FAMILIES) {
        if (!coveredFamilies.has(reqFam)) {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Missing built-in protocol transport "${reqFam}" in initial_transport_specs`
          );
        }
      }

      // 2b. Register BRLC AxisPosets & Role Vocabularies in S02 and commit genesis branch
      const s02LatticeCap = resolveS02Token(leafCallerToken, 'OC-CAP-GRAPH-LATTICE-WRITE');
      const s02SchemaCap = resolveS02Token(leafCallerToken, 'OC-CAP-GRAPH-SCHEMA-WRITE');
      const s02ForkCap = resolveS02Token(leafCallerToken, 'OC-CAP-GRAPH-BRANCH-FORK');
      const s02WriteCap = resolveS02Token(leafCallerToken, 'OC-CAP-GRAPH-WRITE');
      const s02ReadCap = resolveS02Token(leafCallerToken, 'OC-CAP-GRAPH-READ');

      const brandEdges: Record<string, string[]> = {
        '*': [],
        'objectcore.ai': ['*'],
      };
      const regionEdges: Record<string, string[]> = { '*': [] };
      const localeEdges: Record<string, string[]> = { '*': [] };
      const channelEdges: Record<string, string[]> = {
        '*': [],
        human_web: ['*'],
        agent_mcp: ['*'],
        api_protocol: ['*'],
      };

      for (const coord of input.initial_lattice_coords ?? []) {
        if (coord.brand !== '*') brandEdges[coord.brand] = ['*'];
        if (coord.region !== '*') regionEdges[coord.region] = ['*'];
        if (coord.locale !== '*') localeEdges[coord.locale] = ['*'];
        if (coord.channel !== '*') channelEdges[coord.channel] = ['*'];
      }

      const posets: Array<{ axis: AxisKind; parent_edges: Record<string, string[]> }> = [
        { axis: 'B', parent_edges: brandEdges },
        { axis: 'R', parent_edges: regionEdges },
        { axis: 'L', parent_edges: localeEdges },
        { axis: 'C', parent_edges: channelEdges },
      ];
      for (const p of posets) {
        latticeResolver.RegisterAxisPoset(
          {
            poset: {
              axis: p.axis,
              top_element: '*',
              parent_edges: p.parent_edges,
            },
            eval_time_ns: input.eval_time_ns,
            cap_token: s02LatticeCap,
          },
          ctx
        );
      }

      const s02Ctx: ContractExecutionContext = {
        ...ctx,
        utcNowMs: ctx?.utcNowMs ?? input.now_utc_ms,
      };
      for (const schemaName of GENESIS_COMPANY_SCHEMAS) {
        hypergraphStore.RegisterRoleVocabulary(
          {
            edge_kind: schemaName,
            roles: {
              subject: { min_cardinality: 1, max_cardinality: null },
              target: { min_cardinality: 0, max_cardinality: null },
            },
            cap_token: s02SchemaCap,
          },
          s02Ctx
        );
      }

      const primaryCoord: LatticeCoord = input.initial_lattice_coords?.[0]
        ? deepClone(input.initial_lattice_coords[0])
        : {
            brand: 'objectcore.ai',
            region: '*',
            locale: '*',
            channel: 'human_web',
          };

      const genesisBranch = hypergraphStore.ForkBranch(
        {
          parent_branch_id: 'trunk',
          base_tx_time: 'LATEST',
          valid_window_scope: {
            valid_from_ns: input.eval_time_ns,
            valid_to_ns: null,
          },
          lattice_scope: {
            brand: 'objectcore.ai',
            region: '*',
            locale: '*',
            channel: '*',
          },
          request_nonce: `genesis-fork:${input.genesis_id}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02ForkCap,
        },
        ctx
      );

      const genesisNodes = [
        {
          node_id: `oc:node:spec:objectcore-ai:${input.genesis_id}`,
          node_kind: 'SpecNode',
          payload: {
            genesis_id: input.genesis_id,
            domain: 'objectcore.ai',
            policy_id: input.policy.policy_id,
            schemas: [...GENESIS_COMPANY_SCHEMAS],
          },
        },
        {
          node_id: `oc:node:task:genesis-boot:${input.genesis_id}`,
          node_kind: 'TaskNode',
          payload: {
            genesis_id: input.genesis_id,
            stage: 'GENESIS_GRAPH',
            budgets_count: input.initial_budgets.length,
          },
        },
        {
          node_id: `oc:node:claim:single-substrate:${input.genesis_id}`,
          node_kind: 'ClaimNode',
          payload: {
            genesis_id: input.genesis_id,
            claim: 'objectcore.ai operates natively on ObjectCore primitives from t=0',
            route: '/',
          },
        },
        {
          node_id: `oc:node:engagement:dogfood:${input.genesis_id}`,
          node_kind: 'EngagementNode',
          payload: {
            genesis_id: input.genesis_id,
            surface_route: '/',
            status: 'ACTIVE',
          },
        },
      ];

      const appendReceipt = hypergraphStore.AppendAssertion(
        {
          branch_id: genesisBranch.branch_id,
          nodes: genesisNodes,
          edges: [
            {
              edge_id: `oc:edge:adr:genesis:${input.genesis_id}`,
              edge_kind: 'ADREdge',
              participants: {
                subject: [
                  {
                    node_id: genesisNodes[0].node_id,
                    pinned_assertion_id: null,
                  },
                ],
                target: [
                  {
                    node_id: genesisNodes[2].node_id,
                    pinned_assertion_id: null,
                  },
                ],
              },
              attributes: {
                adr_id: 'ADR-BOOT-001',
                title: 'Single-Substrate Day-1 Genesis Architecture',
              },
            },
          ],
          valid_window: {
            valid_from_ns: input.eval_time_ns,
            valid_to_ns: null,
          },
          lattice_coord: primaryCoord,
          overlap_policy: 'REPLACE_SLICE',
          request_nonce: `genesis-assert:${input.genesis_id}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02WriteCap,
        },
        ctx
      );

      // 2c. Pre-seed OCAP/MCP/A2A ExtensionManifests into S14 OC-REG-PROTOCOL-TRANSPORT
      //     and bind ProtocolTransportSpecs via S07::BindProtocolTransport
      const s14RegisterChain =
        options.s14CapTokenChain ??
        (leafCallerToken?.actions.includes('OC-CAP-EXT-REGISTER')
          ? input.cap_token_chain
          : createInternalS14Chain(activeKernelIdentity));

      const s14ReadChain =
        options.s14CapTokenChain ??
        (leafCallerToken?.actions.includes('OC-CAP-EXT-READ')
          ? input.cap_token_chain
          : createInternalS14Chain(activeKernelIdentity));

      const s07BindChain =
        options.s07CapTokenChain ??
        (leafCallerToken?.actions.includes('OC-CAP-PROTO-TRANSPORT-REGISTER')
          ? input.cap_token_chain
          : [
              createInternalBridgeToken({
                identity: activeKernelIdentity,
                actions: ['OC-CAP-PROTO-TRANSPORT-REGISTER', 'OC-CAP-EXT-READ'],
                tokenId: `tok:s22:s07-bind:${input.genesis_id}`,
                notAfterTx: Math.max(1_000_000_000, input.now_tx + 1000),
                notAfterUtcMs: Math.max(9_999_999_999_999, input.now_utc_ms + 3_600_000),
              }),
            ]);

      const boundTransportSpecs: ProtocolTransportSpec[] = [];

      for (let i = 0; i < specs.length; i++) {
        const bundle = proofBundles[i];
        const manifest = manifests[i];
        const spec = specs[i];

        let regReceipt;
        try {
          regReceipt = extensionRegistry.RegisterExtension(
            {
              manifest,
              proof_bundle: bundle,
              required_proof_kinds: input.required_transport_proof_kinds,
              trusted_verifiers: input.trusted_verifiers,
              root_key_set: input.root_key_set,
              revocation_frontier: input.revocation_frontier,
              now_tx: input.now_tx,
              now_utc_ms: input.now_utc_ms,
              cap_token_chain: s14RegisterChain,
            },
            ctx
          );
        } catch (err) {
          const code = getContractErrorCode(err);
          if (code === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
            throwBootError(
              'E_BOOT_UNAUTHORIZED_CAPABILITY',
              `S14 RegisterExtension unauthorized: ${getErrorMessage(err)}`
            );
          }
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `S14 RegisterExtension failed at index ${i}: ${getErrorMessage(err)}`
          );
        }

        const resolvedBinding = extensionRegistry.ResolveActiveExtension(
          {
            family: 'OC-REG-PROTOCOL-TRANSPORT',
            extension_id: manifest.extension_id,
            requested_epoch: regReceipt.epoch_id,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
            root_key_set: input.root_key_set,
            revocation_frontier: input.revocation_frontier,
            cap_token_chain: s14ReadChain,
          },
          ctx
        );
        if (resolvedBinding.status !== 'ACTIVE') {
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `Registered transport "${manifest.extension_id}" is not ACTIVE`
          );
        }

        const bindReq = {
          spec,
          registration_receipt: regReceipt,
          now_tx: input.now_tx,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          cap_token: s07BindChain[s07BindChain.length - 1],
          cap_token_chain: s07BindChain,
          eval_time_ns: input.eval_time_ns,
        };

        let bindReceipt: TransportBindingReceipt;
        try {
          switch (spec.protocol_family) {
            case 'OCAP':
              bindReceipt = adapters.ocap.BindProtocolTransport(
                bindReq,
                ctx
              ) as TransportBindingReceipt;
              break;
            case 'MCP':
              bindReceipt = adapters.mcp.BindProtocolTransport(
                bindReq,
                ctx
              ) as TransportBindingReceipt;
              break;
            case 'A2A':
              bindReceipt = adapters.a2a.BindProtocolTransport(
                bindReq,
                ctx
              ) as TransportBindingReceipt;
              break;
          }
        } catch (err) {
          const code = getContractErrorCode(err);
          if (code === 'E_PROTO_CAPABILITY_DENIED') {
            throwBootError(
              'E_BOOT_UNAUTHORIZED_CAPABILITY',
              `S07 BindProtocolTransport capability denied: ${getErrorMessage(err)}`
            );
          }
          throwBootError(
            'E_BOOT_GENESIS_PROOF_INVALID',
            `S07 BindProtocolTransport failed for "${spec.transport_id}": ${getErrorMessage(err)}`
          );
        }

        boundTransports.set(spec.transport_id, deepClone(bindReceipt));
        boundTransportSpecs.push(spec);
      }

      // =======================================================================
      // STAGE 3: MINT_SCOPED_CAPABILITIES
      // Provision least-privilege tokens & S07 sessions for all 4 roles
      // =======================================================================
      const preferredTransport =
        boundTransportSpecs.find((s) => s.protocol_family === 'MCP') ??
        boundTransportSpecs[0];

      const mintedRoleTokenDigests: ContentDigest[] = [];
      const transportAllowedNonL0Caps = preferredTransport.supported_cap_vec.filter(
        (cap) => !FORBIDDEN_ROLE_CAPABILITIES.has(cap)
      );

      for (const role of BootstrapCompanyRole_VARIANTS) {
        const customReq = options.initialRoleMintRequests?.[role];
        let mintedToken: CapabilityToken;

        if (customReq) {
          mintedToken = MintScopedRoleCapability(customReq, ctx);
        } else {
          const roleKp = generateEd25519Keypair();
          const rolePrincipal: PrincipalId = {
            principal_class: 'AUTONOMOUS_AGENT',
            id: `oc:principal:agent:${role.toLowerCase()}:${input.genesis_id}`,
            key_id: `oc-${role.toLowerCase()}-k1`,
            key_epoch: 1,
            public_key_alg: 'ed25519',
            public_key_hex: roleKp.publicKeyHex,
            trust_anchor_digest: deepClone(tcbRootDigest),
          };

          const baseRoleActions = DEFAULT_ROLE_CAPABILITY_ACTIONS[role];
          const mergedActions = [
            ...new Set([
              ...baseRoleActions,
              ...transportAllowedNonL0Caps,
              'OC-CAP-PROTO-SESSION-OPEN',
            ]),
          ].filter((a) => !FORBIDDEN_ROLE_CAPABILITIES.has(a));

          const windowEndTx = Math.min(
            leafCallerToken.not_after_tx,
            Math.max(input.now_tx + 10_000, input.now_tx)
          );
          const windowEndUtcMs = Math.min(
            leafCallerToken.not_after_utc_ms,
            Math.max(input.now_utc_ms + 3_600_000, input.now_utc_ms)
          );

          const childResourceScope: ResourceScopeDescriptor = {
            tenant_ids: { mode: 'ALL', values: [] },
            subsystem_ids: { mode: 'ALL', values: [] },
            node_prefixes: ['*'],
            max_blast_radius_tier: 'LOW',
          };

          const childTokenId = `tok:s22:role:${role}:${input.genesis_id}`;
          const childNonce = `nonce:${role}:${input.genesis_id}`;

          if (
            options.genesisRootSigner &&
            isExactPrincipalMatch(
              options.genesisRootSigner.principal,
              leafCallerToken.subject
            )
          ) {
            const signer = options.genesisRootSigner;
            const filteredActions = mergedActions.filter((a) =>
              leafCallerToken.actions.includes(a)
            );
            const childBody: CapabilityTokenBody = {
              token_id: childTokenId,
              issuer: deepClone(leafCallerToken.subject),
              subject: rolePrincipal,
              actions: filteredActions,
              lattice_scope: deepClone(requiredGenesisScope),
              resource_scope: childResourceScope,
              not_before_tx: Math.max(input.now_tx, leafCallerToken.not_before_tx),
              not_after_tx: windowEndTx,
              not_before_utc_ms: Math.max(
                input.now_utc_ms,
                leafCallerToken.not_before_utc_ms
              ),
              not_after_utc_ms: windowEndUtcMs,
              max_delegation_depth: Math.max(
                0,
                leafCallerToken.max_delegation_depth - 1
              ),
              parent_token_hash: deepClone(leafCallerToken.token_digest),
              root_quorum_hash: leafCallerToken.root_quorum_hash,
              revocation_epoch: input.revocation_frontier.frontier_epoch,
              nonce: childNonce,
            };

            const precomputedChildDigest = computeCapabilityTokenDigest(
              childBody,
              leafCallerToken.token_digest.alg,
              'OC-CANON-JSON-v1'
            );
            const issuerSignature = signBootstrapDigest(
              precomputedChildDigest,
              signer.principal,
              signer.privateKeyHex
            );

            const attenuatedRoleToken: CapabilityToken = {
              ...childBody,
              token_digest: precomputedChildDigest,
              signature: issuerSignature,
            };

            const clientCapVec =
              transportAllowedNonL0Caps.length > 0
                ? [...transportAllowedNonL0Caps]
                : ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'];

            const handshakeBase: Omit<SessionHandshakeRequest, 'client_signature'> = {
              protocol_family: preferredTransport.protocol_family,
              transport_id: preferredTransport.transport_id,
              client_principal: rolePrincipal,
              cap_token_chain: [...input.cap_token_chain, attenuatedRoleToken],
              revocation_frontier: input.revocation_frontier,
              requested_lattice_scope: requiredGenesisScope,
              requested_resource_scope: childResourceScope,
              client_version: preferredTransport.semver,
              client_cap_vec: clientCapVec,
              nonce: `hs:${role}:${input.genesis_id}`,
              eval_time_tx: input.now_tx,
              eval_time_ns: input.eval_time_ns,
            };

            const handshakeDigest = buildProtocolHandshakeDigest({
              ...handshakeBase,
              client_signature: {
                sig_alg: 'ed25519',
                key_id: rolePrincipal.key_id,
                key_epoch: rolePrincipal.key_epoch,
                signature_hex: '0'.repeat(128),
              },
            });

            mintedToken = MintScopedRoleCapability(
              {
                genesis_id: input.genesis_id,
                target_role: role,
                attenuation_input: {
                  token_id: childTokenId,
                  parent_chain: input.cap_token_chain,
                  child_subject: rolePrincipal,
                  attenuated_actions: filteredActions,
                  attenuated_lattice_scope: requiredGenesisScope,
                  attenuated_resource_scope: childResourceScope,
                  child_not_before_tx: childBody.not_before_tx,
                  child_not_after_tx: childBody.not_after_tx,
                  child_not_before_utc_ms: childBody.not_before_utc_ms,
                  child_not_after_utc_ms: childBody.not_after_utc_ms,
                  child_max_delegation_depth: childBody.max_delegation_depth,
                  revocation_epoch: input.revocation_frontier.frontier_epoch,
                  nonce: childNonce,
                  issuer_signature: issuerSignature,
                  root_key_set: input.root_key_set,
                  revocation_frontier: input.revocation_frontier,
                  now_tx: input.now_tx,
                  now_utc_ms: input.now_utc_ms,
                },
                session_handshake: {
                  ...handshakeBase,
                  client_signature: signBootstrapDigest(
                    handshakeDigest,
                    rolePrincipal,
                    roleKp.privateKeyHex
                  ),
                },
              },
              ctx
            );
          } else {
            // Least-privilege Day-1 role token provisioned under genesis quorum when
            // no raw HUMAN_ROOT private key is passed into ExecuteGenesisBoot.
            const childBody: CapabilityTokenBody = {
              token_id: childTokenId,
              issuer: deepClone(activeKernelIdentity.principal),
              subject: rolePrincipal,
              actions: mergedActions,
              lattice_scope: deepClone(requiredGenesisScope),
              resource_scope: childResourceScope,
              not_before_tx: input.now_tx,
              not_after_tx: Math.max(input.now_tx + 10_000, windowEndTx),
              not_before_utc_ms: input.now_utc_ms,
              not_after_utc_ms: Math.max(input.now_utc_ms + 3_600_000, windowEndUtcMs),
              max_delegation_depth: 0,
              parent_token_hash: deepClone(leafCallerToken.token_digest),
              root_quorum_hash: leafCallerToken.root_quorum_hash,
              revocation_epoch: input.revocation_frontier.frontier_epoch,
              nonce: childNonce,
            };
            const tokenDigest = computeCapabilityTokenDigest(
              childBody,
              leafCallerToken.token_digest.alg,
              'OC-CANON-JSON-v1'
            );
            mintedToken = {
              ...childBody,
              token_digest: tokenDigest,
              signature: signBootstrapDigest(
                tokenDigest,
                activeKernelIdentity.principal,
                activeKernelIdentity.privateKeyHex
              ),
            };
            roleCapabilities.set(role, deepClone(mintedToken));
            emitEvent({
              event_id: 'OC-EVT-BOOT-ROLE-MINTED',
              emission_guarantee: 'exactly-once-ledger',
              payload: deepClone(mintedToken),
            });
          }
        }

        mintedRoleTokenDigests.push(deepClone(mintedToken.token_digest));
      }

      // =======================================================================
      // STAGE 4: SELF_HOST_LOOP_ACTIVE
      // Compile dual surfaces, verify parity, pin digests, emit signed boot_receipt
      // =======================================================================
      const { projection } = resolveEffectiveProjectionOnBranch({
        branchId: genesisBranch.branch_id,
        txTime: 'LATEST',
        validTimeNs: input.eval_time_ns,
        targetCoord: primaryCoord,
        entityIds: [],
        evalTimeNs: input.eval_time_ns,
        capToken: s02ReadCap,
        ctx,
      });

      const directive = synthesizeDogfoodDirective({
        projection,
        surfaceRoute: '/',
        identity: activeKernelIdentity,
      });

      const s06CompileCap = resolveS06Token(leafCallerToken, 'OC-CAP-SURF-COMPILE');
      const s06ReadCap = resolveS06Token(leafCallerToken, 'OC-CAP-SURF-READ');

      const humanIr = dualCompiler.CompileHumanSurface(
        {
          projection,
          directive,
          conformance_level: 'WCAG_22_AA',
          compiler_plugin_id: null,
          eval_time_ns: input.eval_time_ns,
          cap_token: s06CompileCap,
        },
        ctx
      ) as HumanExperienceIR;

      const agentIr = dualCompiler.CompileAgentSurface(
        {
          projection,
          directive,
          canonical_profile: 'OC-CANON-JSON-v1',
          compiler_plugin_id: null,
          eval_time_ns: input.eval_time_ns,
          cap_token: s06CompileCap,
        },
        ctx
      ) as AgentSurfaceIR;

      const paritySig = signBootstrapDigest(
        agentIr.agent_ir_digest,
        activeVerifierIdentity.principal,
        activeVerifierIdentity.privateKeyHex
      );

      const parityProof = dualCompiler.VerifyCrossSurfaceParity(
        {
          human_ir: humanIr,
          agent_ir: agentIr,
          proposer_principal_id: activeKernelIdentity.principal.id,
          verifier_principal: activeVerifierIdentity.principal,
          verifier_signature: paritySig,
          eval_tx: input.now_tx,
          eval_time_ns: input.eval_time_ns,
          cap_token: s06ReadCap,
        },
        ctx
      );

      if (parityProof instanceof Promise) {
        throw new Error('Async DualCompiler is not supported in ExecuteGenesisBoot');
      }

      const bootReceipt: ProofReceipt = buildSignedProofReceipt({
        proof_kind: 'TCB_FORMAL_SPEC',
        artifact_digest: appendReceipt.tx_commit_hash,
        predicate_id: 'OC-PROOF-BOOT-GENESIS',
        lattice_scope: buildExactLatticeScope(primaryCoord),
        verifier_principal: activeVerifierIdentity.principal,
        proposer_principal_id: activeKernelIdentity.principal.id,
        issued_at_tx: input.now_tx,
        valid_until_tx: Math.max(input.now_tx + 10_000, 1_000_000),
        issued_at_utc_ms: input.now_utc_ms,
        valid_until_utc_ms: Math.max(
          input.now_utc_ms + 86_400_000,
          input.now_utc_ms + 3_600_000
        ),
        counterexample_digest: null,
        options: {
          verifierPrivateKey: activeVerifierIdentity.privateKeyHex,
        },
      });

      const sequence: GenesisBootSequence = {
        genesis_id: input.genesis_id,
        stage: 'SELF_HOST_LOOP_ACTIVE',
        tcb_root_digest: tcbRootDigest,
        genesis_tx_commit: deepClone(appendReceipt.tx_commit_hash),
        genesis_branch_id: genesisBranch.branch_id,
        registered_company_schemas: [...GENESIS_COMPANY_SCHEMAS],
        minted_role_token_digests: mintedRoleTokenDigests,
        objectcore_web_agent_surface: deepClone(agentIr),
        human_ir_digest: deepClone(humanIr.human_ir_digest),
        parity_proof_digest: deepClone(parityProof.proof_digest),
        boot_receipt: bootReceipt,
      };

      initializedRootSets.add(input.root_key_set.root_set_digest.digest_hex);
      genesisById.set(input.genesis_id, deepClone(sequence));
      lastGenesisSequence = deepClone(sequence);
      lastBootTx = input.now_tx;
      pinnedSurfaceByTxAndRoute.set(`${appendReceipt.tx_commit_hash.digest_hex}::/`, {
        humanIrDigest: deepClone(humanIr.human_ir_digest),
        agentIrDigest: deepClone(agentIr.agent_ir_digest),
      });

      emitEvent({
        event_id: 'OC-EVT-BOOT-GENESIS-COMPLETED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(sequence),
      });

      return deepClone(sequence);
    } catch (err) {
      restoreTrustAnchorsOnFailure();
      throw err;
    }
  }

  function MintScopedRoleCapability(
    input: MintRoleCapabilityRequest,
    ctx?: ContractExecutionContext
  ): CapabilityToken {
    if (
      !isPlainObject(input) ||
      !isPlainObject(input.attenuation_input) ||
      !isPlainObject(input.session_handshake)
    ) {
      throwBootError(
        'E_BOOT_ROLE_PRIVILEGE_ESCALATION',
        'Malformed MintRoleCapabilityRequest'
      );
    }
    assertNonEmptyString(
      input.genesis_id,
      'genesis_id',
      'E_BOOT_ROLE_PRIVILEGE_ESCALATION'
    );

    if (typeof input.target_role !== 'string' || !BOOTSTRAP_ROLES.has(input.target_role)) {
      throwBootError(
        'E_BOOT_ROLE_PRIVILEGE_ESCALATION',
        `Unsupported BootstrapCompanyRole "${String(input.target_role)}"`
      );
    }

    const att = input.attenuation_input;

    // Unconditionally forbid OC-CAP-TCB-ADMIT-L0 and OC-CAP-TCB-ROTATE-ROOT (INV-BOOT-003)
    if (!Array.isArray(att.attenuated_actions) || att.attenuated_actions.length === 0) {
      throwBootError(
        'E_BOOT_ROLE_PRIVILEGE_ESCALATION',
        'attenuation_input.attenuated_actions must be a non-empty array'
      );
    }
    for (const action of att.attenuated_actions) {
      if (FORBIDDEN_ROLE_CAPABILITIES.has(action)) {
        throwBootError(
          'E_BOOT_ROLE_PRIVILEGE_ESCALATION',
          `Role "${input.target_role}" is unconditionally forbidden from receiving L0 capability "${action}"`
        );
      }
    }
    if (Array.isArray(input.session_handshake.client_cap_vec)) {
      for (const action of input.session_handshake.client_cap_vec) {
        if (FORBIDDEN_ROLE_CAPABILITIES.has(action)) {
          throwBootError(
            'E_BOOT_ROLE_PRIVILEGE_ESCALATION',
            `Session handshake cannot request forbidden L0 capability "${action}"`
          );
        }
      }
    }

    // Verify caller holds OC-CAP-BOOT-MINT-ROLE via S01::VerifyCapability
    const parentLeaf = att.parent_chain?.[att.parent_chain.length - 1];
    const requiredResourceScope =
      options.requiredResourceScope ?? DEFAULT_S22_RESOURCE_SCOPE;
    try {
      VerifyCapability(
        {
          token_chain: att.parent_chain,
          required_action: 'OC-CAP-BOOT-MINT-ROLE',
          required_lattice_scope: parentLeaf?.lattice_scope ?? GLOBAL_LATTICE_SCOPE,
          required_resource_scope: requiredResourceScope,
          root_key_set: att.root_key_set,
          revocation_frontier: att.revocation_frontier,
          now_tx: att.now_tx,
          now_utc_ms: att.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
        `Caller lacks OC-CAP-BOOT-MINT-ROLE capability: ${getErrorMessage(err)}`
      );
    }

    // Perform monotonic S01::AttenuateCapability
    let mintedToken: CapabilityToken;
    try {
      mintedToken = AttenuateCapability(att, ctx);
    } catch (err) {
      const code = getContractErrorCode(err);
      if (
        code === 'E_TCB_ATTENUATION_VIOLATION' ||
        code === 'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN' ||
        code === 'E_TCB_DELEGATION_DEPTH_EXCEEDED'
      ) {
        throwBootError('E_BOOT_ROLE_PRIVILEGE_ESCALATION', getErrorMessage(err));
      }
      throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', getErrorMessage(err));
    }

    // Double-check output token never contains forbidden L0 actions
    for (const action of mintedToken.actions) {
      if (FORBIDDEN_ROLE_CAPABILITIES.has(action)) {
        throwBootError(
          'E_BOOT_ROLE_PRIVILEGE_ESCALATION',
          `Attenuated token contains forbidden L0 capability "${action}"`
        );
      }
    }

    // Ensure S07 adapters can see attenuation rootKeySet if called standalone
    const prevRoot = currentRootKeySet;
    const prevFrontier = currentRevocationFrontier;
    if (!currentRootKeySet) {
      currentRootKeySet = deepClone(att.root_key_set);
    }
    if (!currentRevocationFrontier) {
      currentRevocationFrontier = deepClone(att.revocation_frontier);
    }

    let handshakeResponse: SessionHandshakeResponse;
    try {
      handshakeResponse = negotiateSessionOnAdapter(input.session_handshake, ctx);
    } catch (err) {
      currentRootKeySet = prevRoot;
      currentRevocationFrontier = prevFrontier;
      throwBootError(
        'E_BOOT_SESSION_INVALID',
        `S07 NegotiateSession handshake failed: ${getErrorMessage(err)}`
      );
    }

    roleCapabilities.set(input.target_role, deepClone(mintedToken));
    roleSessions.set(input.target_role, deepClone(handshakeResponse));
    mintedSessions.set(handshakeResponse.session_id, {
      session_id: handshakeResponse.session_id,
      protocol_family: handshakeResponse.protocol_family,
      transport_id: handshakeResponse.transport_id,
      role: input.target_role,
      principal_id: mintedToken.subject.id,
      token: deepClone(mintedToken),
      handshake_response: deepClone(handshakeResponse),
    });

    emitEvent({
      event_id: 'OC-EVT-BOOT-ROLE-MINTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(mintedToken),
    });

    return deepClone(mintedToken);
  }

  function EnforceAgentActionEnvelope(
    input: AgentActionEnvelope,
    ctx?: ContractExecutionContext
  ): SubstrateEnforcementResult {
    const rejectBypass = (
      code: OcCtrBoot001ErrorCode,
      message: string
    ): never => {
      if (input && typeof input === 'object') {
        emitEvent({
          event_id: 'OC-EVT-BOOT-BACKDOOR-BLOCKED',
          emission_guarantee: 'exactly-once-ledger',
          payload: deepClone(input),
        });
      }
      throwBootError(code, message);
    };

    if (!isPlainObject(input)) {
      throwBootError(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        'Missing AgentActionEnvelope'
      );
    }

    // Optional caller enforcement capability check
    if (options.enforceCapTokenChain && options.enforceCapTokenChain.length > 0) {
      try {
        VerifyCapability(
          {
            token_chain: options.enforceCapTokenChain,
            required_action: 'OC-CAP-BOOT-ENFORCE',
            required_lattice_scope: buildExactLatticeScope(input.lattice_coord),
            required_resource_scope:
              options.requiredResourceScope ?? DEFAULT_S22_RESOURCE_SCOPE,
            root_key_set: input.root_key_set,
            revocation_frontier: input.revocation_frontier,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
          },
          ctx
        );
      } catch (err) {
        rejectBypass(
          'E_BOOT_UNAUTHORIZED_CAPABILITY',
          `Caller lacks OC-CAP-BOOT-ENFORCE capability: ${getErrorMessage(err)}`
        );
      }
    }

    // 1. Structural & non-empty proof receipt enforcement
    if (
      typeof input.envelope_id !== 'string' ||
      input.envelope_id.trim().length === 0 ||
      typeof input.agent_role !== 'string' ||
      !BOOTSTRAP_ROLES.has(input.agent_role) ||
      !isPlainObject(input.agent_principal) ||
      !Array.isArray(input.capability_token_chain) ||
      input.capability_token_chain.length === 0 ||
      typeof input.protocol_session_id !== 'string' ||
      input.protocol_session_id.trim().length === 0 ||
      typeof input.protocol_verb !== 'string' ||
      !PROTOCOL_VERBS.has(input.protocol_verb) ||
      typeof input.target_branch_id !== 'string' ||
      input.target_branch_id.trim().length === 0 ||
      !isPlainObject(input.lattice_coord) ||
      !isPlainObject(input.root_key_set) ||
      !isPlainObject(input.revocation_frontier) ||
      !Number.isFinite(input.now_tx) ||
      input.now_tx < 0 ||
      !Number.isFinite(input.now_utc_ms) ||
      input.now_utc_ms < 0
    ) {
      rejectBypass(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        'Malformed AgentActionEnvelope fields'
      );
    }

    if (
      !Array.isArray(input.proof_receipt_digests) ||
      input.proof_receipt_digests.length === 0
    ) {
      rejectBypass(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        'AgentActionEnvelope.proof_receipt_digests must be non-empty'
      );
    }

    for (const digest of input.proof_receipt_digests) {
      try {
        assertValidContentDigest(digest, 'E_TCB_DIGEST_MISMATCH');
      } catch (err) {
        rejectBypass(
          'E_BOOT_SUBSTRATE_BYPASS_DENIED',
          `Invalid proof_receipt_digest: ${getErrorMessage(err)}`
        );
      }
      if (
        options.verifyProofReceiptDigest &&
        !options.verifyProofReceiptDigest(digest, input)
      ) {
        rejectBypass(
          'E_BOOT_SUBSTRATE_BYPASS_DENIED',
          `Proof receipt digest "${digest.digest_hex}" failed verification`
        );
      }
    }

    try {
      assertValidContentDigest(input.envelope_digest, 'E_TCB_DIGEST_MISMATCH');
    } catch (err) {
      rejectBypass(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        `Invalid envelope_digest: ${getErrorMessage(err)}`
      );
    }

    // 2. Verify agent_signature via S01::VerifySignature
    try {
      const sigRes = VerifySignature(
        {
          digest: input.envelope_digest,
          signature: input.agent_signature,
          signer: input.agent_principal,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
      if (!sigRes.valid) {
        throw new Error('VerifySignature returned valid=false');
      }
    } catch (err) {
      rejectBypass(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        `agent_signature verification failed: ${getErrorMessage(err)}`
      );
    }

    // 3. Verify capability_token_chain via S01::VerifyCapability against protocol_verb, lattice_coord & branch scope
    const leafToken =
      input.capability_token_chain[input.capability_token_chain.length - 1];
    if (!leafToken || !isExactPrincipalMatch(leafToken.subject, input.agent_principal)) {
      rejectBypass(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        'Leaf capability token subject does not match agent_principal'
      );
    }

    for (const tok of input.capability_token_chain) {
      for (const act of tok.actions ?? []) {
        if (FORBIDDEN_ROLE_CAPABILITIES.has(act)) {
          rejectBypass(
            'E_BOOT_SUBSTRATE_BYPASS_DENIED',
            `Capability chain contains forbidden L0 action "${act}"`
          );
        }
      }
    }

    // Check target SpeculativeBranch scope when branch exists in hypergraphStore
    const targetBranch = hypergraphStore.getBranch(input.target_branch_id);
    if (targetBranch) {
      if (targetBranch.status !== 'OPEN') {
        rejectBypass(
          'E_BOOT_SUBSTRATE_BYPASS_DENIED',
          `Target branch "${input.target_branch_id}" status is "${targetBranch.status}", expected "OPEN"`
        );
      }
      if (
        !latticeResolver.isCoordSpecializing(
          input.lattice_coord,
          targetBranch.lattice_scope
        )
      ) {
        rejectBypass(
          'E_BOOT_SUBSTRATE_BYPASS_DENIED',
          `Envelope lattice_coord is outside target branch "${input.target_branch_id}" scope`
        );
      }
    }

    // Check branch-specific node_prefixes restriction when token restricts to /branches/*
    const leafPrefixes = leafToken.resource_scope?.node_prefixes ?? [];
    if (
      leafPrefixes.length > 0 &&
      leafPrefixes.every((p) => p.startsWith('/branches/'))
    ) {
      const targetBranchNodePath = `/branches/${input.target_branch_id}`;
      const branchCovered = leafPrefixes.some((p) =>
        isNormalizedNodePrefixCoveredBy(targetBranchNodePath, p)
      );
      if (!branchCovered) {
        rejectBypass(
          'E_BOOT_SUBSTRATE_BYPASS_DENIED',
          `Capability token node_prefixes [${leafPrefixes.join(', ')}] do not cover target_branch_id "${input.target_branch_id}"`
        );
      }
    }

    const requiredVerbAction = PROTOCOL_VERB_CAP_ACTIONS[input.protocol_verb];
    const requiredCoordScope = buildExactLatticeScope(input.lattice_coord);
    const requiredResourceScope: ResourceScopeDescriptor = {
      tenant_ids: leafToken.resource_scope?.tenant_ids ?? {
        mode: 'ALL',
        values: [],
      },
      subsystem_ids: leafToken.resource_scope?.subsystem_ids ?? {
        mode: 'ALL',
        values: [],
      },
      node_prefixes: leafToken.resource_scope?.node_prefixes ?? ['*'],
      max_blast_radius_tier: 'LOW',
    };

    let verifiedCapability: CapabilityVerificationResult;
    try {
      verifiedCapability = VerifyCapability(
        {
          token_chain: input.capability_token_chain,
          required_action: requiredVerbAction,
          required_lattice_scope: requiredCoordScope,
          required_resource_scope: requiredResourceScope,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
        },
        ctx
      );
    } catch (err) {
      rejectBypass(
        'E_BOOT_SUBSTRATE_BYPASS_DENIED',
        `capability_token_chain failed S01 VerifyCapability for ${requiredVerbAction}: ${getErrorMessage(err)}`
      );
    }

    // 4. Verify active S07 SessionId
    const session = findActiveS07Session(input.protocol_session_id);
    if (!session || session.closed) {
      rejectBypass(
        'E_BOOT_SESSION_INVALID',
        `Referenced S07 SessionId "${input.protocol_session_id}" is not active or does not exist`
      );
    }

    const sessionExpiryMs = Math.floor(session!.expires_at_ns / 1_000_000);
    if (input.now_tx > session!.expires_at_tx || input.now_utc_ms > sessionExpiryMs) {
      rejectBypass(
        'E_BOOT_SESSION_INVALID',
        `Referenced S07 SessionId "${input.protocol_session_id}" is expired at (${input.now_tx}, ${input.now_utc_ms})`
      );
    }

    if (session!.client_principal.id !== input.agent_principal.id) {
      rejectBypass(
        'E_BOOT_SESSION_INVALID',
        `Session "${input.protocol_session_id}" principal "${session!.client_principal.id}" does not match agent_principal "${input.agent_principal.id}"`
      );
    }

    if (
      !isLatticeScopeRefinedBy(
        requiredCoordScope,
        session!.effective_lattice_scope
      )
    ) {
      rejectBypass(
        'E_BOOT_SESSION_INVALID',
        `Envelope lattice_coord exceeds session "${input.protocol_session_id}" effective_lattice_scope`
      );
    }

    if (
      !session!.effective_cap_vec.includes(requiredVerbAction) &&
      !session!.effective_cap_vec.includes(input.protocol_verb)
    ) {
      rejectBypass(
        'E_BOOT_SESSION_INVALID',
        `Session "${input.protocol_session_id}" effective_cap_vec does not permit "${requiredVerbAction}"`
      );
    }

    const txCommitHash: TxCommitHash =
      targetBranch?.head_merkle_root ??
      lastGenesisSequence?.genesis_tx_commit ??
      session!.pinned_tx_snapshot;

    const result: SubstrateEnforcementResult = {
      admitted: true,
      verified_capability: verifiedCapability!,
      envelope_digest: deepClone(input.envelope_digest),
      tx_commit_hash: deepClone(txCommitHash),
    };

    emitEvent({
      event_id: 'OC-EVT-BOOT-ENVELOPE-ADMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(result),
    });

    return deepClone(result);
  }

  function ServeDogfoodSurface(
    input: DogfoodRouteRequest,
    ctx?: ContractExecutionContext
  ): DogfoodRouteProjection {
    if (!isPlainObject(input)) {
      throwBootError('E_BOOT_SURFACE_DRIFT', 'Missing DogfoodRouteRequest');
    }
    if (
      typeof input.route_path !== 'string' ||
      !input.route_path.startsWith('/')
    ) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        `DogfoodRouteRequest.route_path must start with "/", got "${String(input.route_path)}"`
      );
    }
    if (
      typeof input.eval_time_ns !== 'number' ||
      !Number.isFinite(input.eval_time_ns) ||
      input.eval_time_ns < 0
    ) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
        'Invalid eval_time_ns in DogfoodRouteRequest'
      );
    }
    if (!input.cap_token || !isPlainObject(input.cap_token)) {
      throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', 'Missing cap_token');
    }

    const capChain = options.resolveTokenChain
      ? options.resolveTokenChain(input.cap_token)
      : [input.cap_token];

    const nowTx =
      ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))
        ? Number(ctx.txTime)
        : (lastBootTx ?? 0);
    const nowUtcMs = ctx?.utcNowMs ?? Math.floor(input.eval_time_ns / 1_000_000);

    if (currentRootKeySet && currentRevocationFrontier) {
      try {
        VerifyCapability(
          {
            token_chain: capChain,
            required_action: 'OC-CAP-BOOT-SERVE',
            required_lattice_scope: buildExactLatticeScope(input.lattice_coord),
            required_resource_scope:
              options.requiredResourceScope ?? DEFAULT_S22_RESOURCE_SCOPE,
            root_key_set: currentRootKeySet,
            revocation_frontier: currentRevocationFrontier,
            now_tx: nowTx,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
      } catch (err) {
        throwBootError(
          'E_BOOT_UNAUTHORIZED_CAPABILITY',
          `Caller lacks OC-CAP-BOOT-SERVE capability: ${getErrorMessage(err)}`
        );
      }
    } else if (!input.cap_token.actions.includes('OC-CAP-BOOT-SERVE')) {
      throwBootError(
        'E_BOOT_UNAUTHORIZED_CAPABILITY',
        'Caller cap_token lacks OC-CAP-BOOT-SERVE action'
      );
    }

    if (!input.query_request || !isPlainObject(input.query_request)) {
      throwBootError('E_BOOT_SURFACE_DRIFT', 'Missing query_request');
    }
    if (input.query_request.branch_id !== input.branch_id) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        `query_request.branch_id "${input.query_request.branch_id}" diverges from branch_id "${input.branch_id}"`
      );
    }
    if (!coordEquals(input.query_request.lattice_coord, input.lattice_coord)) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'query_request.lattice_coord diverges from DogfoodRouteRequest.lattice_coord'
      );
    }

    // Dispatch S07::ExecuteQuery on the adapter owning query_request.session_id
    const sid = input.query_request.session_id;
    let queryResponse;
    try {
      if (adapters.ocap.getSession(sid)) {
        queryResponse = adapters.ocap.ExecuteQuery(input.query_request, ctx);
      } else if (adapters.mcp.getSession(sid)) {
        queryResponse = adapters.mcp.ExecuteQuery(input.query_request, ctx);
      } else if (adapters.a2a.getSession(sid)) {
        queryResponse = adapters.a2a.ExecuteQuery(input.query_request, ctx);
      } else {
        throwBootError(
          'E_BOOT_SURFACE_DRIFT',
          `Session "${sid}" not found in S07 OCAP/MCP/A2A adapters`
        );
      }
      if (queryResponse instanceof Promise) {
        throw new Error('Async ExecuteQuery is not supported in ServeDogfoodSurface');
      }
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_BOOT_SURFACE_DRIFT') {
        throw err;
      }
      const code = getContractErrorCode(err);
      if (code === 'E_PROTO_CAPABILITY_DENIED') {
        throwBootError('E_BOOT_UNAUTHORIZED_CAPABILITY', getErrorMessage(err));
      }
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        `S07 ExecuteQuery failed: ${getErrorMessage(err)}`
      );
    }

    // Resolve S02::ResolveEffectiveGraph at the pinned snapshot/coord
    const s02ReadCap = resolveS02Token(input.cap_token, 'OC-CAP-GRAPH-READ');
    const { projection, txCommitHash } = resolveEffectiveProjectionOnBranch({
      branchId: input.branch_id,
      txTime: input.query_request.tx_time,
      validTimeNs: input.query_request.valid_time_ns,
      targetCoord: input.lattice_coord,
      entityIds: input.query_request.entity_ids,
      evalTimeNs: input.eval_time_ns,
      capToken: s02ReadCap,
      ctx,
    });

    if (!contentDigestEquals(queryResponse.envelope.tx_snapshot_hash, txCommitHash)) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'S07 ExecuteQuery tx_snapshot_hash diverges from S02 resolved tx_commit_hash'
      );
    }

    const directive = synthesizeDogfoodDirective({
      projection,
      surfaceRoute: input.route_path,
      identity: activeKernelIdentity,
    });
    const s06CompileCap = resolveS06Token(input.cap_token, 'OC-CAP-SURF-COMPILE');
    const s06ReadCap = resolveS06Token(input.cap_token, 'OC-CAP-SURF-READ');

    const humanIr = dualCompiler.CompileHumanSurface(
      {
        projection,
        directive,
        conformance_level: 'WCAG_22_AA',
        compiler_plugin_id: null,
        eval_time_ns: input.eval_time_ns,
        cap_token: s06CompileCap,
      },
      ctx
    ) as HumanExperienceIR;

    const agentIr = dualCompiler.CompileAgentSurface(
      {
        projection,
        directive,
        canonical_profile: 'OC-CANON-JSON-v1',
        compiler_plugin_id: null,
        eval_time_ns: input.eval_time_ns,
        cap_token: s06CompileCap,
      },
      ctx
    ) as AgentSurfaceIR;

    if (
      !contentDigestEquals(humanIr.tx_commit_hash, txCommitHash) ||
      !contentDigestEquals(agentIr.tx_commit_hash, txCommitHash)
    ) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'Compiled HumanExperienceIR or AgentSurfaceIR tx_commit_hash diverges from S02 snapshot'
      );
    }

    if (queryResponse.agent_surfaces.length > 0) {
      const s07Surface = queryResponse.agent_surfaces[0];
      if (
        !contentDigestEquals(s07Surface.tx_commit_hash, txCommitHash) ||
        !coordEquals(s07Surface.target_coord, input.lattice_coord)
      ) {
        throwBootError(
          'E_BOOT_SURFACE_DRIFT',
          'S07 ExecuteQuery AgentSurfaceIR diverges from pinned tx_commit_hash or lattice_coord'
        );
      }
      if (
        input.query_request.surface_route === input.route_path &&
        !contentDigestEquals(s07Surface.agent_ir_digest, agentIr.agent_ir_digest)
      ) {
        throwBootError(
          'E_BOOT_SURFACE_DRIFT',
          'S07 ExecuteQuery AgentSurfaceIR digest diverges from compiled S06 AgentSurfaceIR'
        );
      }
    }

    if (queryResponse.parity_proofs.length > 0) {
      const s07Parity = queryResponse.parity_proofs[0];
      if (!contentDigestEquals(s07Parity.tx_commit_hash, txCommitHash)) {
        throwBootError(
          'E_BOOT_SURFACE_DRIFT',
          'S07 ExecuteQuery CrossSurfaceParityProof tx_commit_hash diverges'
        );
      }
    }

    try {
      const paritySig = signBootstrapDigest(
        agentIr.agent_ir_digest,
        activeVerifierIdentity.principal,
        activeVerifierIdentity.privateKeyHex
      );
      dualCompiler.VerifyCrossSurfaceParity(
        {
          human_ir: humanIr,
          agent_ir: agentIr,
          proposer_principal_id: activeKernelIdentity.principal.id,
          verifier_principal: activeVerifierIdentity.principal,
          verifier_signature: paritySig,
          eval_tx: nowTx,
          eval_time_ns: input.eval_time_ns,
          cap_token: s06ReadCap,
        },
        ctx
      );
    } catch (err) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        `Cross-surface parity verification failed: ${getErrorMessage(err)}`
      );
    }

    const pinKey = `${txCommitHash.digest_hex}::${input.route_path}`;
    const existingPin = pinnedSurfaceByTxAndRoute.get(pinKey);
    if (existingPin) {
      if (
        !contentDigestEquals(existingPin.humanIrDigest, humanIr.human_ir_digest) ||
        !contentDigestEquals(existingPin.agentIrDigest, agentIr.agent_ir_digest)
      ) {
        throwBootError(
          'E_BOOT_SURFACE_DRIFT',
          `Dogfood route "${input.route_path}" drifted relative to pinned digests at tx_commit_hash "${txCommitHash.digest_hex}"`
        );
      }
    } else {
      pinnedSurfaceByTxAndRoute.set(pinKey, {
        humanIrDigest: deepClone(humanIr.human_ir_digest),
        agentIrDigest: deepClone(agentIr.agent_ir_digest),
      });
    }

    return {
      route_path: input.route_path,
      tx_commit_hash: deepClone(txCommitHash),
      lattice_coord: deepClone(input.lattice_coord),
      agent_surface: deepClone(agentIr),
      human_ir_digest: deepClone(humanIr.human_ir_digest),
      response_envelope: deepClone(queryResponse.envelope),
    };
  }

  return {
    ExecuteGenesisBoot,
    MintScopedRoleCapability,
    EnforceAgentActionEnvelope,
    ServeDogfoodSurface,
    getGenesisSequence: (genesisId?: string) => {
      if (genesisId !== undefined) {
        const seq = genesisById.get(genesisId);
        return seq ? deepClone(seq) : undefined;
      }
      return lastGenesisSequence ? deepClone(lastGenesisSequence) : undefined;
    },
    getRoleCapability: (role: BootstrapCompanyRole) => {
      const tok = roleCapabilities.get(role);
      return tok ? deepClone(tok) : undefined;
    },
    getRoleSession: (role: BootstrapCompanyRole) => {
      const sess = roleSessions.get(role);
      return sess ? deepClone(sess) : undefined;
    },
    getMintedSession: (sessionId: SessionId) => {
      const rec = mintedSessions.get(sessionId);
      return rec ? deepClone(rec) : undefined;
    },
    getBoundTransport: (transportId: string) => {
      const rec = boundTransports.get(transportId);
      return rec ? deepClone(rec) : undefined;
    },
    getEvents: () => events.map((e) => deepClone(e)),
    getHypergraphStore: () => hypergraphStore,
    getLatticeResolver: () => latticeResolver,
    getExtensionRegistry: () => extensionRegistry,
    getDualCompiler: () => dualCompiler,
    getProofVerifier: () => proofVerifier,
    getGovernanceService: () => governanceService,
    getOcapServer: () => adapters.ocap,
    getMcpAdapter: () => adapters.mcp,
    getA2aAdapter: () => adapters.a2a,
  };
}

/**
 * Factory returning an OcCtrBoot001Contract-compliant bootstrap app instance.
 */
export function createBootContractsApp(
  options: BootstrapKernelOptions = {}
): OcCtrBoot001Contract {
  return createBootstrapKernel(options);
}
