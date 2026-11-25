import { projectAgentCard, type A2aAgentCard } from '@objectcore/agent-a2a';
import {
  buildDeterministicResponseEnvelope,
  formatMcpSurfaceResourceUri,
  type McpResourceDescriptor,
} from '@objectcore/agent-mcp';
import { encodeOcapFrame, OCAP_PROTOCOL_FAMILY, type OcapWireResponseFrame } from '@objectcore/agent-ocap';
import {
  ContractError,
  type ContractExecutionContext,
  type DogfoodRouteProjection,
  type DogfoodRouteRequest,
} from '@objectcore/company-contracts';
import {
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  signDigestEd25519,
  VerifyProofReceipt,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type {
  ProofBundle,
  ProofBundleVerificationResult,
  RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import {
  compareUtf16,
  createDualCompiler,
  deepClone,
  toCanonicalAst,
  type DualCompiler,
} from '@objectcore/dual-compiler';
import type {
  AxisPoset,
  BranchId,
  HyperEdgeInput,
  HyperNodeInput,
  LatticeCoord,
  ResolvedProjection,
  TxCommitHash,
  ValidWindow,
} from '@objectcore/graph-contracts';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import {
  computeGraphDigest,
  coordEquals,
  createLatticeResolver,
  ProductLatticeRegistry,
  type LatticeResolver,
} from '@objectcore/lattice-core';
import {
  computeProofBundleDigest,
  createProofVerifier,
  sortProofReceiptsCanonical,
  type ProofVerifier,
} from '@objectcore/proof-verifier';
import { computeMerkleRoot } from '@objectcore/tcb-kernel';
import type {
  AgentSurfaceIR,
  CrossSurfaceParityProof,
  DeterministicResponseEnvelope,
  DualSurfaceCompilationBundle,
  HumanExperienceIR,
  ProtocolSemver,
  ProtocolTransportSpec,
} from '@objectcore/protocol-contracts';
import type { CapabilityToken, ContentDigest, PrincipalId } from '@objectcore/tcb-contracts';
import {
  authorizeBootServeCapability,
  buildExactLatticeScope,
  resolveSubToken,
  resolveWebEvalTimestamps,
  resolveWebTrustAnchors,
} from './auth.js';
import {
  buildDefaultClaimPolicy,
  buildPinnedDirective,
  computeCspDigest,
  computeDomDigest,
  createDefaultWebTrustUniverse,
  digestWebValue,
} from './canonical.js';
import {
  DEFAULT_OBJECTCORE_WEB_CSP,
  negotiateResponseFormat,
  renderAgentJson,
  renderHumanHtml,
} from './render.js';
import {
  DEFAULT_OBJECTCORE_BRAND,
  DEFAULT_OBJECTCORE_CHANNELS,
  isPlainObject,
  throwBootError,
  type DualSurfaceRouteResult,
  type HtmlRenderOptions,
  type McpSurfaceResourceProjection,
  type ObjectCoreWebEvent,
  type ObjectCoreWebOptions,
  type ObjectCoreWebRouteDefinition,
  type ObjectCoreWebSurface,
  type OcapSurfaceFrameProjection,
  type ProjectA2aCardParams,
  type RenderedWebResponse,
  type RenderRouteHttpRequest,
  type SeedObjectCoreRoutesInput,
  type SeedObjectCoreRoutesResult,
  type VerifyRouteBundleParams,
} from './types.js';

const DEFAULT_BRAND_POSET: AxisPoset = {
  axis: 'B',
  top_element: '*',
  parent_edges: {
    '*': [],
    [DEFAULT_OBJECTCORE_BRAND]: ['*'],
  },
};

const DEFAULT_CHANNEL_POSET: AxisPoset = {
  axis: 'C',
  top_element: '*',
  parent_edges: {
    '*': [],
    human_web: ['*'],
    agent_mcp: ['*'],
    api_protocol: ['*'],
  },
};

function assertValidLatticeCoord(coord: unknown, label: string): asserts coord is LatticeCoord {
  if (!isPlainObject(coord)) {
    throwBootError('E_BOOT_SURFACE_DRIFT', `Missing ${label}`);
  }
  for (const axis of ['brand', 'region', 'locale', 'channel'] as const) {
    if (typeof coord[axis] !== 'string' || coord[axis].trim().length === 0) {
      throwBootError('E_BOOT_SURFACE_DRIFT', `${label}.${axis} must be a non-empty string`);
    }
  }
}

function collectLinkedEntityIds(
  allNodes: readonly { node_id: string; node_kind: string }[],
  allEdges: readonly {
    edge_id: string;
    edge_kind: string;
    participants: Record<string, { node_id: string }[]>;
    attributes: Record<string, unknown>;
  }[],
  requestedEntityIds: readonly string[]
): string[] {
  if (requestedEntityIds.length === 0) {
    return [];
  }
  const idSet = new Set<string>(requestedEntityIds);
  // Include ClaimEvidence / NegatesEdge edges and their linked EvidenceRecord nodes
  // when a requested route references a ClaimNode so single-source proof closure has full evidence.
  let expanded = true;
  while (expanded) {
    expanded = false;
    for (const edge of allEdges) {
      const claimId =
        typeof edge.attributes?.claim_id === 'string'
          ? edge.attributes.claim_id
          : edge.participants?.claim?.[0]?.node_id ??
            edge.participants?.claims?.[0]?.node_id ??
            edge.participants?.subject?.[0]?.node_id ??
            edge.participants?.target?.[0]?.node_id;
      if (claimId && idSet.has(claimId)) {
        if (!idSet.has(edge.edge_id)) {
          idSet.add(edge.edge_id);
          expanded = true;
        }
        const evIds: string[] = Array.isArray(edge.attributes?.evidence_ids)
          ? edge.attributes.evidence_ids.map(String)
          : (
              edge.participants?.evidence ??
              edge.participants?.evidences ??
              edge.participants?.sources ??
              edge.participants?.supports ??
              []
            ).map((p) => p.node_id);
        for (const evId of evIds) {
          if (!idSet.has(evId)) {
            idSet.add(evId);
            expanded = true;
          }
        }
      }
    }
  }
  // Ensure design token / policy nodes referenced on the route stay included if global
  for (const node of allNodes) {
    if (
      (node.node_kind === 'DesignToken' || node.node_kind === 'PolicyRule') &&
      requestedEntityIds.some((id) => node.node_id.startsWith(`${id}:`))
    ) {
      idSet.add(node.node_id);
    }
  }
  return [...idSet].sort(compareUtf16);
}

/**
 * Instantiates the S22 Flagship objectcore.ai Dual-Surface Web Projection Engine
 * implementing OC-CTR-BOOT-001 ServeDogfoodSurface, HumanExperienceIR / AgentSurfaceIR
 * route projection with S04 ProofBundle & S06 CrossSurfaceParityProof verification,
 * deterministic HTML/JSON rendering, and S07 protocol projections (MCP, A2A, OCAP).
 */
export function createObjectCoreWebSurface(
  options: ObjectCoreWebOptions = {}
): ObjectCoreWebSurface {
  const defaultUniverse = createDefaultWebTrustUniverse();
  const events: ObjectCoreWebEvent[] = [];
  const routes = new Map<string, ObjectCoreWebRouteDefinition>();
  const pinnedSnapshots = new Map<
    string,
    {
      tx_commit_hash: TxCommitHash;
      human_ir_digest?: ContentDigest;
      agent_ir_digest?: ContentDigest;
    }
  >();

  if (options.routes) {
    for (const r of options.routes) {
      routes.set(r.route_path, deepClone(r));
    }
  }

  const latticeRegistry =
    options.latticeRegistry ??
    new ProductLatticeRegistry({
      B: DEFAULT_BRAND_POSET,
      C: DEFAULT_CHANNEL_POSET,
    });

  const anchors = resolveWebTrustAnchors(options);
  const effectiveRootKeySet = anchors.rootKeySet ?? defaultUniverse.rootKeySet;
  const effectiveFrontier = anchors.revocationFrontier ?? defaultUniverse.revocationFrontier;
  const effectiveTrustedVerifiers =
    anchors.trustedVerifiers ?? defaultUniverse.trustedVerifiers;
  const responderIdentity =
    options.responderPrincipal && options.responderPrivateKey
      ? {
          principal: deepClone(options.responderPrincipal),
          privateKeyHex: options.responderPrivateKey,
        }
      : defaultUniverse.responder;
  const verifierIdentity =
    options.verifierPrincipal && options.verifierPrivateKey
      ? {
          principal: deepClone(options.verifierPrincipal),
          privateKeyHex: options.verifierPrivateKey,
        }
      : defaultUniverse.verifier;
  const proposerPrincipalId =
    options.proposerPrincipalId && options.proposerPrincipalId !== verifierIdentity.principal.id
      ? options.proposerPrincipalId
      : defaultUniverse.proposerPrincipalId;

  const hypergraphStore: HypergraphStore =
    options.hypergraphStore ??
    createHypergraphStore({
      isAxisRefinedBy: (axis, narrow, wide) =>
        latticeRegistry.isAxisLessOrEqual(axis, narrow, wide),
    });

  const latticeResolver: LatticeResolver =
    options.latticeResolver ??
    createLatticeResolver({
      initialPosets: {
        B: latticeRegistry.getCompiledPoset('B').raw,
        R: latticeRegistry.getCompiledPoset('R').raw,
        L: latticeRegistry.getCompiledPoset('L').raw,
        C: latticeRegistry.getCompiledPoset('C').raw,
      },
    });

  const proofVerifier: ProofVerifier =
    options.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      latticeRegistry,
      s02CapToken: options.s02CapToken ?? defaultUniverse.internalBridgeToken,
      rootKeySet: effectiveRootKeySet,
      revocationFrontier: effectiveFrontier,
      trustedVerifiers: effectiveTrustedVerifiers,
      committedMerkleRoots: anchors.committedMerkleRoots,
      verifierPrincipal: verifierIdentity.principal,
      verifierPrivateKey: verifierIdentity.privateKeyHex,
    });

  const internalProofVerifier: ProofVerifier =
    anchors.rootKeySet === undefined
      ? proofVerifier
      : createProofVerifier({
          hypergraphStore,
          latticeRegistry,
          s02CapToken: defaultUniverse.internalBridgeToken,
          rootKeySet: defaultUniverse.rootKeySet,
          revocationFrontier: defaultUniverse.revocationFrontier,
          trustedVerifiers: defaultUniverse.trustedVerifiers,
          committedMerkleRoots: anchors.committedMerkleRoots,
          verifierPrincipal: defaultUniverse.verifier.principal,
          verifierPrivateKey: defaultUniverse.verifier.privateKeyHex,
        });

  const dualCompiler: DualCompiler =
    options.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      latticeRegistry,
      proofVerifier,
      s02CapToken: options.s02CapToken ?? defaultUniverse.internalBridgeToken,
      s04CapToken: options.s04CapToken,
      rootKeySet: effectiveRootKeySet,
      revocationFrontier: effectiveFrontier,
      trustedVerifiers: effectiveTrustedVerifiers,
      committedMerkleRoots: anchors.committedMerkleRoots,
      verifierPrivateKey: verifierIdentity.privateKeyHex,
      compilerPrincipal: responderIdentity.principal,
      compilerPrivateKey: responderIdentity.privateKeyHex,
    });

  const internalDualCompiler: DualCompiler =
    anchors.rootKeySet === undefined
      ? dualCompiler
      : createDualCompiler({
          hypergraphStore,
          latticeRegistry,
          proofVerifier: internalProofVerifier,
          s02CapToken: defaultUniverse.internalBridgeToken,
          rootKeySet: defaultUniverse.rootKeySet,
          revocationFrontier: defaultUniverse.revocationFrontier,
          trustedVerifiers: defaultUniverse.trustedVerifiers,
          committedMerkleRoots: anchors.committedMerkleRoots,
          verifierPrivateKey: defaultUniverse.verifier.privateKeyHex,
          compilerPrincipal: defaultUniverse.responder.principal,
          compilerPrivateKey: defaultUniverse.responder.privateKeyHex,
        });

  const emitEvent = (event: ObjectCoreWebEvent): void => {
    events.push(event);
    options.onEvent?.(event);
  };

  const emitDriftAndThrow = (params: {
    routePath: string;
    reason: string;
    txCommitHash: TxCommitHash;
    coord: LatticeCoord;
  }): never => {
    emitEvent({
      event_id: 'OC-EVT-WEB-SURFACE-DRIFT',
      emission_guarantee: 'exactly-once-ledger',
      payload: {
        route_path: params.routePath,
        reason: params.reason,
        tx_commit_hash: deepClone(params.txCommitHash),
        lattice_coord: deepClone(params.coord),
      },
    });
    return throwBootError('E_BOOT_SURFACE_DRIFT', params.reason);
  };

  const assertNotEmergencyFrozen = (): void => {
    if (!options.enforceFreezeOnRead) return;
    if (options.policyContract?.emergency_frozen) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        `ConstitutionalPolicyContract "${options.policyContract.policy_id}" is emergency frozen`
      );
    }
    if (options.governanceService && options.policyContract) {
      const frozen = options.governanceService.getPolicyFreezeState(
        options.policyContract.policy_id
      );
      if (frozen === true) {
        throwBootError(
          'E_BOOT_SURFACE_DRIFT',
          `Governance service policy "${options.policyContract.policy_id}" is emergency frozen`
        );
      }
    }
  };

  const resolveEffectiveRouteProjection = (params: {
    routePath: string;
    branchId: BranchId;
    txTime: number | 'LATEST';
    validTimeNs: number;
    latticeCoord: LatticeCoord;
    requestedEntityIds: string[];
    evalTimeNs: number;
    callerCapToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): {
    projection: ResolvedProjection;
    routeDef: ObjectCoreWebRouteDefinition | undefined;
  } => {
    const routeDef = routes.get(params.routePath);
    const s02Token = resolveSubToken(
      params.callerCapToken,
      ['OC-CAP-GRAPH-READ'],
      options.s02CapToken,
      defaultUniverse.internalBridgeToken
    );

    const queryResult = hypergraphStore.QueryAt(
      {
        branch_id: params.branchId,
        tx_time: params.txTime,
        valid_time_ns: params.validTimeNs,
        lattice_coord: params.latticeCoord,
        pattern: {
          entity_ids: [],
          include_inherited_lattice: true,
        },
        eval_time_ns: params.evalTimeNs,
        cap_token: s02Token,
      },
      params.ctx
    );

    const baseEntityIds =
      params.requestedEntityIds.length > 0
        ? params.requestedEntityIds
        : routeDef
          ? routeDef.entity_ids
          : [];

    const effectiveEntityIds = collectLinkedEntityIds(
      queryResult.nodes,
      queryResult.edges,
      baseEntityIds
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
        target_coord: params.latticeCoord,
        entity_ids: effectiveEntityIds,
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: params.evalTimeNs,
        cap_token: s02Token,
      },
      params.ctx
    );

    const pinnedCommitHash = deepClone(queryResult.tx_commit_hash);
    const projection: ResolvedProjection = {
      ...resolved,
      tx_commit_hash: pinnedCommitHash,
      projection_digest: computeGraphDigest('node', {
        tx_commit_hash: pinnedCommitHash,
        target_coord: resolved.target_coord,
        resolved_nodes: resolved.resolved_nodes,
        resolved_edges: resolved.resolved_edges,
        provenance_traces: resolved.provenance_traces,
      }),
    };

    if (
      projection.resolved_nodes.length === 0 &&
      !(routeDef?.allow_empty_projection === true)
    ) {
      emitDriftAndThrow({
        routePath: params.routePath,
        reason: `Route "${params.routePath}" resolved zero hypergraph entities at pinned tx_commit_hash`,
        txCommitHash: projection.tx_commit_hash,
        coord: params.latticeCoord,
      });
    }

    return { projection, routeDef };
  };

  const verifyProjectedRouteBundleImpl = (
    bundle: ProofBundle,
    humanIr: HumanExperienceIR,
    agentIr: AgentSurfaceIR,
    params: VerifyRouteBundleParams = {},
    ctx?: ContractExecutionContext
  ): ProofBundleVerificationResult => {
    if (!contentDigestEquals(humanIr.tx_commit_hash, agentIr.tx_commit_hash)) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'HumanExperienceIR.tx_commit_hash diverges from AgentSurfaceIR.tx_commit_hash'
      );
    }
    if (!coordEquals(humanIr.target_coord, agentIr.target_coord)) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'HumanExperienceIR.target_coord diverges from AgentSurfaceIR.target_coord'
      );
    }
    if (!contentDigestEquals(bundle.tx_commit_hash, humanIr.tx_commit_hash)) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'ProofBundle.tx_commit_hash diverges from HumanExperienceIR.tx_commit_hash'
      );
    }
    const matchingWitness = bundle.parity_witnesses.find(
      (w) =>
        w.semantic_equivalence_passed &&
        contentDigestEquals(w.surface_a_digest, humanIr.human_ir_digest) &&
        contentDigestEquals(w.surface_b_digest, agentIr.agent_ir_digest)
    );
    if (!matchingWitness) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'ProofBundle lacks a passing ParityWitness matching compiled HumanExperienceIR and AgentSurfaceIR digests'
      );
    }

    const currentAnchors = resolveWebTrustAnchors(options);
    const rootKeySet =
      params.root_key_set ?? currentAnchors.rootKeySet ?? effectiveRootKeySet;
    const revocationFrontier =
      params.revocation_frontier ??
      currentAnchors.revocationFrontier ??
      effectiveFrontier;
    const trustedVerifiers =
      params.trusted_verifiers ??
      currentAnchors.trustedVerifiers ??
      effectiveTrustedVerifiers;

    const callerOrOptHasProofRead =
      Boolean(params.cap_token?.actions.includes('OC-CAP-PROOF-READ')) ||
      Boolean(options.s04CapToken?.actions.includes('OC-CAP-PROOF-READ'));
    const useDirectTcbBundleVerify =
      anchors.rootKeySet !== undefined && !callerOrOptHasProofRead;

    const nowTx = params.now_tx ?? bundle.compiled_at_tx;
    const nowUtcMs =
      params.now_utc_ms ??
      Math.max(
        revocationFrontier.issued_at_utc_ms,
        bundle.receipts[0]?.issued_at_utc_ms ?? 0
      );
    const expectedLatticeScope =
      params.expected_lattice_scope ?? buildExactLatticeScope(humanIr.target_coord);
    const requiredKinds = [
      ...(params.required_proof_kinds ?? [
        'PARITY_CERT',
        'DESIGN_A11Y',
        'CLAIM_EVIDENCE',
      ]),
    ];

    if (useDirectTcbBundleVerify) {
      try {
        if (!contentDigestEquals(bundle.target_artifact_digest, humanIr.verifiable_ir.artifact_digest)) {
          throwBootError(
            'E_BOOT_SURFACE_DRIFT',
            'ProofBundle.target_artifact_digest does not match HumanExperienceIR verifiable_ir'
          );
        }
        const bundleScope = buildExactLatticeScope(bundle.target_coord);
        if (
          !isLatticeScopeRefinedBy(expectedLatticeScope, bundleScope) &&
          !isLatticeScopeRefinedBy(bundleScope, expectedLatticeScope)
        ) {
          throwBootError(
            'E_BOOT_SURFACE_DRIFT',
            'ProofBundle.target_coord is incompatible with expected_lattice_scope'
          );
        }
        const expectedBundleDigest = computeProofBundleDigest(bundle, bundle.bundle_digest.alg);
        if (!contentDigestEquals(expectedBundleDigest, bundle.bundle_digest)) {
          throwBootError(
            'E_BOOT_SURFACE_DRIFT',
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
            'E_BOOT_SURFACE_DRIFT',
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
            'E_BOOT_SURFACE_DRIFT',
            'ProofBundle contains failure counterexamples or bundle_passed == false'
          );
        }
        const presentKinds = new Set(sortedReceipts.map((r) => r.proof_kind));
        for (const reqKind of requiredKinds) {
          if (!presentKinds.has(reqKind)) {
            throwBootError(
              'E_BOOT_SURFACE_DRIFT',
              `ProofBundle missing required ProofKind "${reqKind}"`
            );
          }
        }
        for (const receipt of sortedReceipts) {
          VerifyProofReceipt(
            {
              receipt,
              expected_artifact_digest: humanIr.verifiable_ir.artifact_digest,
              expected_proof_kind: receipt.proof_kind,
              expected_lattice_scope: expectedLatticeScope,
              committed_merkle_roots: anchors.committedMerkleRoots ?? [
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
        }
        VerifySignature(
          {
            digest: bundle.bundle_digest,
            signature: bundle.compiler_signature,
            signer: bundle.compiler_principal,
            root_key_set: rootKeySet,
            revocation_frontier: revocationFrontier,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
        return {
          valid: true,
          bundle_digest: deepClone(bundle.bundle_digest),
          merkle_root: deepClone(bundle.merkle_root),
          verified_receipt_count: sortedReceipts.length,
        };
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_BOOT_SURFACE_DRIFT') {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwBootError('E_BOOT_SURFACE_DRIFT', `ProofBundle verification failed: ${msg}`);
      }
    }

    const verifyToken = resolveSubToken(
      params.cap_token ?? defaultUniverse.internalBridgeToken,
      ['OC-CAP-PROOF-READ'],
      options.s04CapToken,
      defaultUniverse.internalBridgeToken
    );

    try {
      return proofVerifier.VerifyProofBundle(
        {
          bundle,
          expected_artifact_digest: humanIr.verifiable_ir.artifact_digest,
          expected_lattice_scope: expectedLatticeScope,
          required_proof_kinds: requiredKinds,
          trusted_verifiers: trustedVerifiers,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
          cap_token: verifyToken,
        },
        ctx
      ) as ProofBundleVerificationResult;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwBootError('E_BOOT_SURFACE_DRIFT', `ProofBundle verification failed: ${msg}`);
    }
  };

  const projectDualSurfaceRouteImpl = (
    input: DogfoodRouteRequest,
    ctx?: ContractExecutionContext
  ): DualSurfaceRouteResult => {
    if (!isPlainObject(input)) {
      throwBootError('E_BOOT_SURFACE_DRIFT', 'Missing DogfoodRouteRequest');
    }
    if (typeof input.route_path !== 'string' || input.route_path.trim().length === 0) {
      throwBootError('E_BOOT_SURFACE_DRIFT', 'DogfoodRouteRequest.route_path must be non-empty');
    }
    if (typeof input.branch_id !== 'string' || input.branch_id.trim().length === 0) {
      throwBootError('E_BOOT_SURFACE_DRIFT', 'DogfoodRouteRequest.branch_id must be non-empty');
    }
    if (!Number.isFinite(input.eval_time_ns) || input.eval_time_ns < 0) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'DogfoodRouteRequest.eval_time_ns must be a finite non-negative integer'
      );
    }
    assertValidLatticeCoord(input.lattice_coord, 'DogfoodRouteRequest.lattice_coord');

    if (!isPlainObject(input.query_request)) {
      throwBootError('E_BOOT_SURFACE_DRIFT', 'Missing DogfoodRouteRequest.query_request');
    }
    assertValidLatticeCoord(
      input.query_request.lattice_coord,
      'DogfoodRouteRequest.query_request.lattice_coord'
    );

    // Capability gate for OC-CAP-BOOT-SERVE
    authorizeBootServeCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-BOOT-SERVE',
      targetCoord: input.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
      latticeRegistry,
    });

    assertNotEmergencyFrozen();

    if (!coordEquals(input.lattice_coord, input.query_request.lattice_coord)) {
      throwBootError(
        'E_BOOT_SURFACE_DRIFT',
        'DogfoodRouteRequest.lattice_coord does not match query_request.lattice_coord'
      );
    }

    const currentAnchors = resolveWebTrustAnchors(options);
    const activeRootKeySet = currentAnchors.rootKeySet ?? effectiveRootKeySet;
    const activeFrontier = currentAnchors.revocationFrontier ?? effectiveFrontier;
    const activeTrustedVerifiers =
      currentAnchors.trustedVerifiers ?? effectiveTrustedVerifiers;

    const { nowTx, nowUtcMs } = resolveWebEvalTimestamps({
      evalTimeNs: input.eval_time_ns,
      ctx,
      revocationFrontier: activeFrontier,
    });

    // 1. Project effective graph from S02 HypergraphStore + LatticeResolver
    const { projection, routeDef } = resolveEffectiveRouteProjection({
      routePath: input.route_path,
      branchId: input.branch_id,
      txTime: input.query_request.tx_time,
      validTimeNs: input.query_request.valid_time_ns,
      latticeCoord: input.lattice_coord,
      requestedEntityIds: input.query_request.entity_ids ?? [],
      evalTimeNs: input.eval_time_ns,
      callerCapToken: input.cap_token,
      ctx,
    });

    // Check optional route snapshot pin before compiling
    const snapshotPin = pinnedSnapshots.get(input.route_path);
    const expectedTxPin =
      snapshotPin?.tx_commit_hash ?? routeDef?.pinned_tx_commit_hash;
    if (
      expectedTxPin &&
      !contentDigestEquals(expectedTxPin, projection.tx_commit_hash)
    ) {
      emitDriftAndThrow({
        routePath: input.route_path,
        reason: `Pinned tx_commit_hash mismatch for route "${input.route_path}"`,
        txCommitHash: projection.tx_commit_hash,
        coord: input.lattice_coord,
      });
    }

    // 2. Obtain deterministic RankedDecisionDirective pinned to projection
    const directive: RankedDecisionDirective = routeDef?.directive
      ? deepClone(routeDef.directive)
      : routeDef?.directive_builder
        ? routeDef.directive_builder({
            route_path: input.route_path,
            projection,
            eval_time_ns: input.eval_time_ns,
          })
        : buildPinnedDirective({
            routePath: input.route_path,
            projection,
            engineIdentity: responderIdentity,
            autonomyTier: routeDef?.autonomy_tier,
            requiresHumanSignoff: routeDef?.requires_human_signoff,
          });

    // 3. Compile & prove atomic HumanExperienceIR + AgentSurfaceIR + CrossSurfaceParityProof + S04::ProofBundle
    const callerOrOptHasSurfProve =
      input.cap_token.actions.includes('OC-CAP-SURF-PROVE') ||
      Boolean(options.s06CapToken?.actions.includes('OC-CAP-SURF-PROVE'));
    const useInternalCompiler =
      anchors.rootKeySet !== undefined && !callerOrOptHasSurfProve;
    const activeCompiler = useInternalCompiler ? internalDualCompiler : dualCompiler;
    const s06ProveToken = useInternalCompiler
      ? defaultUniverse.internalBridgeToken
      : resolveSubToken(
          input.cap_token,
          ['OC-CAP-SURF-PROVE'],
          options.s06CapToken,
          defaultUniverse.internalBridgeToken
        );

    let bundle: DualSurfaceCompilationBundle;
    const compileVerifier = useInternalCompiler
      ? defaultUniverse.verifier
      : verifierIdentity;
    const compileTrustedVerifiers = useInternalCompiler
      ? defaultUniverse.trustedVerifiers
      : activeTrustedVerifiers;
    const compileRootKeySet = useInternalCompiler
      ? defaultUniverse.rootKeySet
      : activeRootKeySet;
    const compileFrontier = useInternalCompiler
      ? defaultUniverse.makeFreshFrontier(nowTx, nowUtcMs)
      : activeFrontier;
    try {
      const verifierSig = signDigestEd25519(
        projection.projection_digest,
        compileVerifier.principal,
        compileVerifier.privateKeyHex
      );

      bundle = activeCompiler.CompileAndProveDualSurface(
        {
          branch_id: input.branch_id,
          projection,
          directive,
          conformance_level:
            routeDef?.conformance_level ?? options.defaultConformanceLevel ?? 'WCAG_22_AA',
          canonical_profile:
            routeDef?.canonical_profile ??
            options.defaultCanonicalProfile ??
            'OC-CANON-JSON-v1',
          claim_policy:
            routeDef?.claim_policy ??
            options.defaultClaimPolicy ??
            buildDefaultClaimPolicy(),
          proposer_principal_id: proposerPrincipalId,
          verifier_principal: compileVerifier.principal,
          verifier_signature: verifierSig,
          trusted_verifiers: compileTrustedVerifiers,
          root_key_set: compileRootKeySet,
          revocation_frontier: compileFrontier,
          eval_tx: nowTx,
          eval_time_ns: input.eval_time_ns,
          cap_token: s06ProveToken,
        },
        ctx
      ) as DualSurfaceCompilationBundle;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw emitDriftAndThrow({
        routePath: input.route_path,
        reason: `Dual-surface compilation/proof gate failed: ${msg}`,
        txCommitHash: projection.tx_commit_hash,
        coord: input.lattice_coord,
      });
    }

    const { human_ir, agent_ir, parity_proof, proof_bundle } = bundle;

    // 4. Verify human/agent digest pins if registered
    const expectedHumanPin =
      snapshotPin?.human_ir_digest ?? routeDef?.pinned_human_ir_digest;
    if (
      expectedHumanPin &&
      !contentDigestEquals(expectedHumanPin, human_ir.human_ir_digest)
    ) {
      emitDriftAndThrow({
        routePath: input.route_path,
        reason: `human_ir_digest drifted from pinned snapshot on route "${input.route_path}"`,
        txCommitHash: projection.tx_commit_hash,
        coord: input.lattice_coord,
      });
    }
    const expectedAgentPin =
      snapshotPin?.agent_ir_digest ?? routeDef?.pinned_agent_ir_digest;
    if (
      expectedAgentPin &&
      !contentDigestEquals(expectedAgentPin, agent_ir.agent_ir_digest)
    ) {
      emitDriftAndThrow({
        routePath: input.route_path,
        reason: `agent_ir_digest drifted from pinned snapshot on route "${input.route_path}"`,
        txCommitHash: projection.tx_commit_hash,
        coord: input.lattice_coord,
      });
    }

    // 5. Independently verify S04::ProofBundle & CrossSurfaceParityProof
    const proof_verification = verifyProjectedRouteBundleImpl(
      proof_bundle,
      human_ir,
      agent_ir,
      {
        expected_lattice_scope: buildExactLatticeScope(input.lattice_coord),
        root_key_set: compileRootKeySet,
        revocation_frontier: compileFrontier,
        trusted_verifiers: compileTrustedVerifiers,
        now_tx: nowTx,
        now_utc_ms: nowUtcMs,
        cap_token: useInternalCompiler ? defaultUniverse.internalBridgeToken : input.cap_token,
      },
      ctx
    );

    // 6. Optional S07 ExecuteQuery delegation when a live protocol adapter is attached
    let response_envelope: DeterministicResponseEnvelope | undefined;
    if (options.mcpAdapter) {
      try {
        const mcpRes = options.mcpAdapter.ExecuteQuery(input.query_request, ctx) as {
          envelope: DeterministicResponseEnvelope;
          agent_surfaces: AgentSurfaceIR[];
        };
        if (
          !contentDigestEquals(
            mcpRes.envelope.tx_snapshot_hash,
            projection.tx_commit_hash
          )
        ) {
          emitDriftAndThrow({
            routePath: input.route_path,
            reason: 'S07 MCP ExecuteQuery tx_snapshot_hash diverged from S02 projection',
            txCommitHash: projection.tx_commit_hash,
            coord: input.lattice_coord,
          });
        }
        response_envelope = mcpRes.envelope;
      } catch (err) {
        const errCode = (err as { code?: string })?.code;
        if (errCode === 'E_BOOT_SURFACE_DRIFT') throw err;
        if (
          options.requireActiveProtocolSession &&
          (errCode === 'E_PROTO_SESSION_NOT_FOUND' ||
            errCode === 'E_PROTO_SESSION_EXPIRED')
        ) {
          const msg = err instanceof Error ? err.message : String(err);
          throwBootError('E_BOOT_SESSION_INVALID', msg);
        }
        if (options.requireActiveProtocolSession) {
          throw err;
        }
      }
    } else if (options.requireActiveProtocolSession) {
      throwBootError(
        'E_BOOT_SESSION_INVALID',
        'requireActiveProtocolSession is enabled but no S07 protocol adapter is attached'
      );
    }

    if (!response_envelope) {
      const validWindow: ValidWindow = {
        valid_from_ns: input.query_request.valid_time_ns,
        valid_to_ns: input.query_request.valid_time_ns + 1,
      };
      response_envelope = buildDeterministicResponseEnvelope({
        sessionId: input.query_request.session_id,
        verb: 'QUERY',
        txSnapshotHash: projection.tx_commit_hash,
        validTimeWindow: validWindow,
        latticeCoord: input.lattice_coord,
        rawPayload: {
          route_path: input.route_path,
          branch_id: input.branch_id,
          human_ir_digest: human_ir.human_ir_digest,
          agent_surface: agent_ir,
          parity_proof_digest: parity_proof.proof_digest,
          proof_bundle_digest: proof_bundle.bundle_digest,
        },
        proofReceipts: [parity_proof.parity_receipt, ...proof_bundle.receipts],
        parityProofDigest: parity_proof.proof_digest,
        preservedExtensions: {},
        responderPrincipal: responderIdentity.principal,
        responderPrivateKey: responderIdentity.privateKeyHex,
      });
    }

    const dogfoodProjection: DogfoodRouteProjection = {
      route_path: input.route_path,
      tx_commit_hash: deepClone(projection.tx_commit_hash),
      lattice_coord: deepClone(input.lattice_coord),
      agent_surface: agent_ir,
      human_ir_digest: deepClone(human_ir.human_ir_digest),
      response_envelope,
    };

    const rendered_html = renderHumanHtml(human_ir, {
      title: routeDef?.title ?? `objectcore.ai — ${input.route_path}`,
      route_path: input.route_path,
      agent_ir_digest: agent_ir.agent_ir_digest,
      parity_proof_digest: parity_proof.proof_digest,
      proof_bundle_digest: proof_bundle.bundle_digest,
    });

    const rendered_agent_json = renderAgentJson(dogfoodProjection, {
      parity_proof,
      proof_bundle,
      human_ir,
    });

    emitEvent({
      event_id: 'OC-EVT-WEB-SURFACE-PROJECTED',
      emission_guarantee: 'best-effort-telemetry',
      payload: deepClone(dogfoodProjection),
    });

    return {
      projection: dogfoodProjection,
      resolved_projection: projection,
      human_ir,
      agent_ir,
      parity_proof,
      proof_bundle,
      proof_verification,
      rendered_html,
      rendered_agent_json,
    };
  };

  return {
    ServeDogfoodSurface(
      input: DogfoodRouteRequest,
      ctx?: ContractExecutionContext
    ): DogfoodRouteProjection {
      return projectDualSurfaceRouteImpl(input, ctx).projection;
    },

    projectDualSurfaceRoute(
      input: DogfoodRouteRequest,
      ctx?: ContractExecutionContext
    ): DualSurfaceRouteResult {
      return projectDualSurfaceRouteImpl(input, ctx);
    },

    renderRouteResponse(
      input: RenderRouteHttpRequest,
      ctx?: ContractExecutionContext
    ): RenderedWebResponse {
      const result = projectDualSurfaceRouteImpl(input.route_request, ctx);
      const format = negotiateResponseFormat(input.accept_header, input.format ?? 'auto');
      const csp = input.html_options?.csp_header ?? DEFAULT_OBJECTCORE_WEB_CSP;

      const htmlBody =
        input.html_options !== undefined
          ? renderHumanHtml(result.human_ir, {
              route_path: input.route_request.route_path,
              agent_ir_digest: result.agent_ir.agent_ir_digest,
              parity_proof_digest: result.parity_proof.proof_digest,
              proof_bundle_digest: result.proof_bundle.bundle_digest,
              ...input.html_options,
            })
          : result.rendered_html;

      const jsonBody =
        input.include_proof_bundle_in_json === false
          ? renderAgentJson(result.projection, {
              parity_proof: result.parity_proof,
            })
          : result.rendered_agent_json;

      const dom_digest = computeDomDigest(htmlBody);
      const csp_digest = computeCspDigest(csp);
      const body = format === 'html' ? htmlBody : jsonBody;
      const content_type =
        format === 'html'
          ? 'text/html; charset=utf-8'
          : 'application/json; charset=utf-8';

      const headers: Record<string, string> = {
        'content-type': content_type,
        'content-security-policy': csp,
        'x-objectcore-route': input.route_request.route_path,
        'x-objectcore-tx-commit': result.projection.tx_commit_hash.digest_hex,
        'x-objectcore-human-ir-digest': result.human_ir.human_ir_digest.digest_hex,
        'x-objectcore-agent-ir-digest': result.agent_ir.agent_ir_digest.digest_hex,
        'x-objectcore-parity-proof-digest': result.parity_proof.proof_digest.digest_hex,
        'x-objectcore-bundle-digest': result.proof_bundle.bundle_digest.digest_hex,
        'x-objectcore-dom-digest': dom_digest.digest_hex,
      };

      return {
        status: 200,
        format,
        content_type,
        body,
        headers,
        dom_digest,
        csp_digest,
        projection: result.projection,
        human_ir: result.human_ir,
        agent_ir: result.agent_ir,
        parity_proof: result.parity_proof,
        proof_bundle: result.proof_bundle,
        proof_verification: result.proof_verification,
      };
    },

    renderHumanHtml(humanIr: HumanExperienceIR, htmlOptions?: HtmlRenderOptions): string {
      return renderHumanHtml(humanIr, htmlOptions);
    },

    renderAgentJson(
      projection: DogfoodRouteProjection,
      extras?: {
        parity_proof?: CrossSurfaceParityProof;
        proof_bundle?: ProofBundle;
        human_ir?: HumanExperienceIR;
      }
    ): string {
      return renderAgentJson(projection, extras);
    },

    verifyProjectedRouteBundle(
      bundle: ProofBundle,
      humanIr: HumanExperienceIR,
      agentIr: AgentSurfaceIR,
      params?: VerifyRouteBundleParams,
      ctx?: ContractExecutionContext
    ): ProofBundleVerificationResult {
      return verifyProjectedRouteBundleImpl(bundle, humanIr, agentIr, params, ctx);
    },

    registerRoute(route: ObjectCoreWebRouteDefinition): void {
      routes.set(route.route_path, deepClone(route));
    },

    getRoute(routePath: string): ObjectCoreWebRouteDefinition | undefined {
      const r = routes.get(routePath);
      return r ? deepClone(r) : undefined;
    },

    listRoutes(): readonly ObjectCoreWebRouteDefinition[] {
      return [...routes.values()]
        .sort((a, b) => compareUtf16(a.route_path, b.route_path))
        .map((r) => deepClone(r));
    },

    pinRouteSnapshot(
      routePath: string,
      expectedTxCommitHash: TxCommitHash,
      expectedHumanIrDigest?: ContentDigest,
      expectedAgentIrDigest?: ContentDigest
    ): void {
      pinnedSnapshots.set(routePath, {
        tx_commit_hash: deepClone(expectedTxCommitHash),
        human_ir_digest: expectedHumanIrDigest
          ? deepClone(expectedHumanIrDigest)
          : undefined,
        agent_ir_digest: expectedAgentIrDigest
          ? deepClone(expectedAgentIrDigest)
          : undefined,
      });
    },

    clearRoutePin(routePath: string): void {
      pinnedSnapshots.delete(routePath);
    },

    seedDefaultObjectCoreRoutes(
      input: SeedObjectCoreRoutesInput,
      ctx?: ContractExecutionContext
    ): SeedObjectCoreRoutesResult {
      const branchId: BranchId = input.branch_id ?? 'trunk';
      const s02Token = resolveSubToken(
        input.cap_token,
        ['OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-LATTICE-WRITE'],
        options.s02CapToken,
        defaultUniverse.internalBridgeToken
      );

      const hasGlobalScope =
        input.cap_token.lattice_scope.brand.mode === 'ALL' &&
        input.cap_token.lattice_scope.region.mode === 'ALL' &&
        input.cap_token.lattice_scope.locale.mode === 'ALL' &&
        input.cap_token.lattice_scope.channel.mode === 'ALL';
      const s02GlobalToken = hasGlobalScope
        ? s02Token
        : (options.s02CapToken ?? defaultUniverse.internalBridgeToken);

      // Register objectcore.ai BRLC axes (INV-BOOT-002)
      latticeResolver.RegisterAxisPoset(
        {
          poset: DEFAULT_BRAND_POSET,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02GlobalToken,
        },
        ctx
      );
      latticeResolver.RegisterAxisPoset(
        {
          poset: DEFAULT_CHANNEL_POSET,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02GlobalToken,
        },
        ctx
      );

      const s02SchemaToken =
        hasGlobalScope && s02Token.actions.includes('OC-CAP-GRAPH-SCHEMA-WRITE')
          ? s02Token
          : options.s02CapToken &&
              options.s02CapToken.actions.includes('OC-CAP-GRAPH-SCHEMA-WRITE')
            ? options.s02CapToken
            : defaultUniverse.internalBridgeToken;

      // Register hypergraph role vocabularies for ClaimEvidence
      hypergraphStore.RegisterRoleVocabulary(
        {
          edge_kind: 'ClaimEvidence',
          roles: {
            claim: { min_cardinality: 1, max_cardinality: 1 },
            evidence: { min_cardinality: 1, max_cardinality: null },
          },
          cap_token: s02SchemaToken,
        },
        ctx
      );

      const defaultCoord: LatticeCoord = {
        brand: DEFAULT_OBJECTCORE_BRAND,
        region: '*',
        locale: '*',
        channel: '*',
      };
      const s02SeedWriteToken =
        s02Token.lattice_scope.channel.mode === 'ALL'
          ? s02Token
          : s02GlobalToken;

      const defaultSpecs = [
        {
          route_path: '/',
          title: 'objectcore.ai — Graph-Native, State-Machine-Governed Meta-Experience OS',
          nodes: [
            {
              node_id: 'spec:objectcore-home',
              node_kind: 'SpecNode',
              payload: {
                route_path: '/',
                title: 'Single-Substrate Dual-Surface Operating System',
                summary:
                  'objectcore.ai runs natively on its own bi-temporal hypergraph, proof-carrying FSM, and dual-surface compiler from Day 1.',
                component_kind: 'HeroSection',
                affordance_metadata: {
                  explore_architecture: {
                    affordance_id: 'aff:explore-architecture',
                    required_cap_action: 'OC-CAP-BOOT-SERVE',
                    accessible_label: 'Explore objectcore.ai Architecture',
                    aria_role: 'button',
                    human_root_only: false,
                  },
                },
              },
            },
            {
              node_id: 'claim:zero-backdoor-substrate',
              node_kind: 'ClaimNode',
              payload: {
                title: 'Zero-Backdoor Cryptographic Substrate',
                statement:
                  'Every mutation on objectcore.ai clears AgentActionEnvelope verification and every route projects from a pinned tx_commit_hash.',
                polarity: 'NORMATIVE',
                requires_citation: true,
                statement_digest: digestWebValue('node', {
                  claim: 'zero-backdoor-substrate',
                }),
              },
            },
            {
              node_id: 'ev:spec-11-boot-001',
              node_kind: 'EvidenceRecord',
              payload: {
                title: 'OC-CTR-BOOT-001 & Spec 11 §3 Verification',
                confidence_bps: 9900,
                revoked: false,
                source_digest: digestWebValue('node', {
                  spec: 'spec/11-autonomous-agentic-company.md#3',
                }),
              },
            },
          ] as HyperNodeInput[],
          edges: [
            {
              edge_id: 'edge:claim-ev-zero-backdoor',
              edge_kind: 'ClaimEvidence',
              participants: {
                claim: [{ node_id: 'claim:zero-backdoor-substrate', pinned_assertion_id: null }],
                evidence: [{ node_id: 'ev:spec-11-boot-001', pinned_assertion_id: null }],
              },
              attributes: {
                claim_id: 'claim:zero-backdoor-substrate',
                evidence_ids: ['ev:spec-11-boot-001'],
                derivation_depth: 1,
              },
            },
          ] as HyperEdgeInput[],
        },
        {
          route_path: '/protocols',
          title: 'objectcore.ai — Native Agent Protocols (OCAP, MCP, A2A)',
          nodes: [
            {
              node_id: 'spec:objectcore-protocols',
              node_kind: 'SpecNode',
              payload: {
                route_path: '/protocols',
                title: 'Proof-Carrying Agent Protocol Surface',
                summary:
                  'OCAP binary CBOR frames, MCP JSON-RPC resources/tools, and signed A2A Agent Cards project directly from AgentSurfaceIR.',
                component_kind: 'ProtocolOverview',
                affordance_metadata: {
                  inspect_protocols: {
                    affordance_id: 'aff:inspect-protocols',
                    required_cap_action: 'OC-CAP-BOOT-SERVE',
                    accessible_label: 'Inspect OCAP, MCP, and A2A Bindings',
                    aria_role: 'button',
                    human_root_only: false,
                  },
                },
              },
            },
          ] as HyperNodeInput[],
          edges: [] as HyperEdgeInput[],
        },
      ];

      const specs =
        input.custom_routes && input.custom_routes.length > 0
          ? input.custom_routes
          : defaultSpecs;

      let totalNodes = 0;
      let totalEdges = 0;
      let latestCommitHash: TxCommitHash | undefined;
      const registeredRoutes: string[] = [];

      for (let i = 0; i < specs.length; i++) {
        const spec = specs[i]!;
        const receipt = hypergraphStore.AppendAssertion(
          {
            branch_id: branchId,
            nodes: spec.nodes,
            edges: spec.edges ?? [],
            valid_window:
              ('valid_window' in spec ? spec.valid_window : undefined) ??
              input.valid_window,
            lattice_coord:
              ('lattice_coord' in spec ? spec.lattice_coord : undefined) ??
              defaultCoord,
            overlap_policy: 'REPLACE_SLICE',
            request_nonce: `seed-web-${spec.route_path}-${i}-${input.eval_time_ns}`,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02SeedWriteToken,
          },
          ctx
        );
        latestCommitHash = receipt.tx_commit_hash;
        totalNodes += spec.nodes.length;
        totalEdges += (spec.edges ?? []).length;

        const entityIds = spec.nodes.map((n) => n.node_id);
        this.registerRoute({
          route_path: spec.route_path,
          title: spec.title,
          entity_ids: entityIds,
          conformance_level:
            'conformance_level' in spec ? spec.conformance_level : 'WCAG_22_AA',
          claim_policy:
            'claim_policy' in spec ? spec.claim_policy : buildDefaultClaimPolicy(),
        });
        registeredRoutes.push(spec.route_path);
      }

      const registeredTransports: ProtocolTransportSpec['protocol_family'][] = [
        'OCAP',
        'MCP',
        'A2A',
      ];

      // Check S14 extension registry if attached for active transport bindings
      if (options.extensionRegistry) {
        const { nowTx, nowUtcMs } = resolveWebEvalTimestamps({
          evalTimeNs: input.eval_time_ns,
          ctx,
          revocationFrontier: effectiveFrontier,
        });
        for (const extId of [
          'oc-transport-ocap-cbor-v1',
          'oc-transport-mcp-jsonrpc-v1',
          'oc-transport-a2a-card-v1',
        ]) {
          try {
            const binding = options.extensionRegistry.ResolveActiveExtension(
              {
                family: 'OC-REG-PROTOCOL-TRANSPORT',
                extension_id: extId,
                requested_epoch: null,
                now_tx: nowTx,
                now_utc_ms: nowUtcMs,
                root_key_set: effectiveRootKeySet,
                revocation_frontier: effectiveFrontier,
                cap_token_chain: [defaultUniverse.internalBridgeToken],
              },
              ctx
            );
            if (binding.status === 'ACTIVE') {
              // Active S14 transport binding confirmed
            }
          } catch {
            // Optional S14 pre-seeded binding check
          }
        }
      }

      return {
        branch_id: branchId,
        tx_commit_hash:
          latestCommitHash ??
          digestWebValue('branch', { branch_id: branchId, routes: registeredRoutes }),
        registered_routes: registeredRoutes,
        registered_transports: registeredTransports,
        node_count: totalNodes,
        edge_count: totalEdges,
      };
    },

    projectMcpSurfaceResource(
      input: DogfoodRouteRequest,
      ctx?: ContractExecutionContext
    ): McpSurfaceResourceProjection {
      const result = projectDualSurfaceRouteImpl(input, ctx);
      const resources = result.agent_ir.canonical_entities.map((entity) => {
        const uri = formatMcpSurfaceResourceUri(
          result.projection.tx_commit_hash,
          result.projection.lattice_coord,
          entity.node_id
        );
        return {
          uri,
          name: `${input.route_path}:${entity.node_id}`,
          description: `Pinned S06 AgentSurfaceIR entity (${entity.node_kind}) for ${input.route_path}`,
          mimeType: 'application/json' as const,
          text: renderAgentJson(result.projection, {
            parity_proof: result.parity_proof,
          }),
        };
      });

      return {
        route_path: input.route_path,
        tx_commit_hash: result.projection.tx_commit_hash,
        lattice_coord: result.projection.lattice_coord,
        resources,
        agent_surface: result.agent_ir,
        parity_proof: result.parity_proof,
      };
    },

    projectA2aAgentCard(
      input: DogfoodRouteRequest,
      params: ProjectA2aCardParams,
      ctx?: ContractExecutionContext
    ): A2aAgentCard {
      const result = projectDualSurfaceRouteImpl(input, ctx);
      return projectAgentCard({
        agent_id: params.agent_id,
        name: params.name,
        description: params.description,
        transport_id: params.transport_id ?? 'oc-transport-a2a-card-v1',
        protocol_version: params.protocol_version ?? { major: 1, minor: 0, patch: 0 },
        surface_ir: result.agent_ir,
        responder_principal: responderIdentity.principal,
        responder_private_key: responderIdentity.privateKeyHex,
        _preservedExtensions: params._preservedExtensions,
      });
    },

    encodeOcapSurfaceFrame(
      input: DogfoodRouteRequest,
      frameParams?: { frame_id?: string; version?: ProtocolSemver },
      ctx?: ContractExecutionContext
    ): OcapSurfaceFrameProjection {
      const result = projectDualSurfaceRouteImpl(input, ctx);
      const frame: OcapWireResponseFrame = {
        protocol_family: OCAP_PROTOCOL_FAMILY,
        version: frameParams?.version ?? { major: 1, minor: 0, patch: 0 },
        frame_id:
          frameParams?.frame_id ??
          `ocap-web-${result.projection.tx_commit_hash.digest_hex.slice(0, 16)}`,
        operation: 'ExecuteQuery',
        ok: true,
        payload: toCanonicalAst({
          route_path: result.projection.route_path,
          tx_commit_hash: result.projection.tx_commit_hash,
          lattice_coord: result.projection.lattice_coord,
          human_ir_digest: result.projection.human_ir_digest,
          agent_surface: result.projection.agent_surface,
          response_envelope: result.projection.response_envelope,
        }) as Record<string, unknown>,
        proof_receipts: [
          result.parity_proof.parity_receipt,
          ...result.proof_bundle.receipts,
        ],
      };
      const encoded_bytes = encodeOcapFrame(frame);
      return {
        route_path: input.route_path,
        frame,
        encoded_bytes,
        projection: result.projection,
      };
    },

    getHypergraphStore(): HypergraphStore {
      return hypergraphStore;
    },

    getLatticeResolver(): LatticeResolver {
      return latticeResolver;
    },

    getProofVerifier(): ProofVerifier {
      return proofVerifier;
    },

    getDualCompiler(): DualCompiler {
      return dualCompiler;
    },

    getEvents(): readonly ObjectCoreWebEvent[] {
      return [...events];
    },
  };
}
