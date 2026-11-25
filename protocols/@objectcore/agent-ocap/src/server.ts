import {
  AttenuateCapability,
  computeCapabilityTokenDigest,
  isResourceScopeRefinedBy,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  contentDigestEquals,
  isLatticeScopeRefinedBy,
} from '@objectcore/crypto-proofs';
import type { RankedDecisionDirective } from '@objectcore/decision-contracts';
import { createDualCompiler } from '@objectcore/dual-compiler';
import { createExtensionRegistry, parseSemver } from '@objectcore/extension-registry';
import { createFsmEngine } from '@objectcore/fsm-engine';
import {
  ContractError,
  type BranchId,
  type CanonicalMap,
  type ConflictBundle,
  type ConflictItem,
  type ContractExecutionContext,
  type LatticeCoord,
  type ResolvedProjection,
  type TransitionReceipt,
  type TransitionSimulationResult,
} from '@objectcore/graph-contracts';
import { ConflictMergeError, createHypergraphStore } from '@objectcore/hypergraph-core';
import { createLatticeResolver } from '@objectcore/lattice-core';
import type {
  ActVerbRequest,
  ActVerbResponse,
  AgentSurfaceIR,
  BindProtocolTransportRequest,
  CloseSessionRequest,
  CrossSurfaceParityProof,
  DelegateSessionCapabilityRequest,
  DeterministicResponseEnvelope,
  ProtocolSemver,
  ProtocolVerb,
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
  ProofReceipt,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';
import {
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  GLOBAL_LATTICE_SCOPE,
  nsToUtcMsFloor,
  resolveOcapTrustAnchors,
  verifyActProofsAndQuorums,
  verifyFreshRevocationFrontier,
  verifyProtoCapability,
  verifyProtoSignature,
} from './auth.js';
import {
  compareUtf16,
  computeEnvelopePayloadDigest,
  computeResponseEnvelopeDigest,
  computeServerProofDigest,
  computeSessionHandshakeDigest,
  createDefaultOcapServerIdentity,
  createDefaultOcapVerifierIdentity,
  deepClone,
  deepFreeze,
  deriveDeterministicSessionId,
  signOcapDigest,
  toCanonicalAstStrict,
  toCanonicalMap,
} from './canonical.js';
import {
  decodeOcapFrame,
  encodeOcapFrame,
  OCAP_CODEC_PROFILE,
  OCAP_DEFAULT_MAX_FRAME_BYTES,
  OCAP_EXTENSION_POINT_ID,
  OCAP_PROTOCOL_FAMILY,
} from './codec.js';
import {
  isPlainObject,
  throwProtoError,
  type BoundTransportState,
  type OcapErrorCode,
  type OcapProtocolEvent,
  type OcapProtocolServer,
  type OcapProtocolServerOptions,
  type OcapSessionRecord,
  type OcapSigningIdentity,
  type OcapWireResponseFrame,
} from './types.js';

const KERNEL_SEMVER: ProtocolSemver = { major: 1, minor: 0, patch: 0 };

function createInternalBridgeToken(
  identity: OcapSigningIdentity,
  actions: string[],
  tokenId: string
): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: identity.principal,
    subject: identity.principal,
    actions,
    lattice_scope: deepClone(GLOBAL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['/'],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: 0,
    not_after_tx: 1_000_000_000,
    not_before_utc_ms: 0,
    not_after_utc_ms: 9_999_999_999_999,
    max_delegation_depth: 0,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `nonce-${tokenId}`,
  };
  const token_digest = computeCapabilityTokenDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
  const signature = signOcapDigest(token_digest, identity);
  return {
    ...body,
    token_digest,
    signature,
  };
}

function validatePositiveSemver(semver: unknown, label: string): asserts semver is ProtocolSemver {
  if (
    !isPlainObject(semver) ||
    !Number.isInteger(semver.major) ||
    !Number.isInteger(semver.minor) ||
    !Number.isInteger(semver.patch) ||
    (semver.major as number) < 0 ||
    (semver.minor as number) < 0 ||
    (semver.patch as number) < 0
  ) {
    throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', `Malformed ${label} ProtocolSemver`);
  }
}

function transportEpochKey(transportId: string, epochId: number): string {
  return `${transportId}:${epochId}`;
}

/**
 * Instantiates the S07 Native OCAP Protocol Server implementing
 * OC-CTR-PROTO-001 (BindProtocolTransport, NegotiateSession, DelegateSessionCapability, CloseSession),
 * OC-CTR-PROTO-002 (ExecuteQuery, SimulateBranchAction, ExecuteAct),
 * and binary OC-CANON-CBOR-v1 wire dispatch.
 */
export function createOcapProtocolServer(
  options?: OcapProtocolServerOptions
): OcapProtocolServer {
  const hypergraphStore =
    options?.hypergraphStore ??
    createHypergraphStore({
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: false,
    });

  const extensionRegistry =
    options?.extensionRegistry ?? createExtensionRegistry();

  const fsmEngine =
    options?.fsmEngine ??
    createFsmEngine({
      hypergraphStore,
      s02CapToken: options?.s02CapToken,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: options?.rootKeySet,
      revocationFrontier: options?.revocationFrontier,
      committedMerkleRoots: options?.committedMerkleRoots,
      trustedVerifiers: options?.trustedVerifiers,
      getRootKeySet: options?.getRootKeySet,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: options?.getCommittedMerkleRoots,
      getTrustedVerifiers: options?.getTrustedVerifiers,
      resolveTokenChain: options?.resolveTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: options?.rootKeySet !== undefined,
    });

  const dualCompiler =
    options?.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      s02CapToken: options?.s02CapToken,
      latticeRegistry: options?.latticeRegistry,
      extensionRegistry,
      s14CapTokenChain: options?.s14CapTokenChain,
      getAxisAncestors: options?.getAxisAncestors,
      requireTcbVerification: false,
    });

  const serverIdentity = options?.serverIdentity ?? createDefaultOcapServerIdentity();
  const verifierIdentity = options?.verifierIdentity ?? createDefaultOcapVerifierIdentity();

  const internalS02Token = createInternalBridgeToken(
    serverIdentity,
    [
      'OC-CAP-GRAPH-READ',
      'OC-CAP-GRAPH-WRITE',
      'OC-CAP-GRAPH-BRANCH-FORK',
      'OC-CAP-GRAPH-BRANCH-MERGE',
    ],
    'tok-s07-internal-s02'
  );
  const internalS06Token = createInternalBridgeToken(
    serverIdentity,
    ['OC-CAP-SURF-COMPILE', 'OC-CAP-SURF-READ'],
    'tok-s07-internal-s06'
  );

  const boundTransports = new Map<string, BoundTransportState>();
  const latestBoundEpochByTransportId = new Map<string, number>();
  const sessions = new Map<SessionId, OcapSessionRecord>();
  const handshakeByKey = new Map<string, { reqDigest: ContentDigest; sessionId: SessionId }>();
  const simulationByKey = new Map<
    string,
    { reqDigest: ContentDigest; response: SimulateBranchActionResponse }
  >();
  const actByKey = new Map<string, { reqDigest: ContentDigest; response: ActVerbResponse }>();
  const events: OcapProtocolEvent[] = [];

  let fallbackRootKeySet: RootKeySet | undefined;
  let fallbackFrontier: RevocationFrontier | undefined;

  const emitEvent = (event: OcapProtocolEvent): void => {
    events.push(event);
    options?.onEvent?.(event);
  };

  const resolveRootKeySetOrThrow = (errorCode: OcapErrorCode): RootKeySet => {
    const anchors = resolveOcapTrustAnchors(options, fallbackRootKeySet);
    if (!anchors.rootKeySet) {
      throwProtoError(
        errorCode,
        'Active RootKeySet is required for S07 TCB capability/signature verification'
      );
    }
    return anchors.rootKeySet;
  };

  const resolveS02CapToken = (callerToken: CapabilityToken, requiredAction: string): CapabilityToken => {
    if (options?.s02CapToken) return options.s02CapToken;
    if (callerToken.actions.includes(requiredAction)) return callerToken;
    return internalS02Token;
  };

  const resolveS06CapToken = (callerToken: CapabilityToken, requiredAction: string): CapabilityToken => {
    if (options?.s06CapToken) return options.s06CapToken;
    if (callerToken.actions.includes(requiredAction)) return callerToken;
    return internalS06Token;
  };

  const resolveTokenChainForSession = (
    capToken: CapabilityToken,
    session?: OcapSessionRecord
  ): CapabilityToken[] => {
    if (options?.resolveTokenChain) {
      return options.resolveTokenChain(capToken);
    }
    if (
      session &&
      capToken.parent_token_hash &&
      contentDigestEquals(capToken.parent_token_hash, session.session_cap_token.token_digest)
    ) {
      return [...session.cap_token_chain, capToken];
    }
    if (
      session &&
      contentDigestEquals(capToken.token_digest, session.session_cap_token.token_digest)
    ) {
      return session.cap_token_chain;
    }
    return [capToken];
  };

  const getActiveSessionOrThrow = (
    sessionId: SessionId,
    evalTimeNs: number,
    evalTx?: number
  ): OcapSessionRecord => {
    const session = sessions.get(sessionId);
    if (!session || session.closed) {
      throwProtoError(
        'E_PROTO_SESSION_NOT_FOUND',
        `Session "${sessionId}" does not exist or is closed`
      );
    }
    if (
      evalTimeNs > session.expires_at_ns ||
      (evalTx !== undefined && evalTx > session.expires_at_tx)
    ) {
      throwProtoError(
        'E_PROTO_SESSION_EXPIRED',
        `Session "${sessionId}" lease expired at (${session.expires_at_tx}, ${session.expires_at_ns})`
      );
    }
    return session;
  };

  const resolveEvalTxForSession = (
    session: OcapSessionRecord,
    txTime: number | 'LATEST' | undefined,
    ctx?: ContractExecutionContext
  ): number => {
    if (typeof txTime === 'number' && Number.isFinite(txTime)) {
      return txTime;
    }
    if (ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))) {
      return Number(ctx.txTime);
    }
    return session.opened_at_tx;
  };

  const authorizeVerb = (params: {
    session: OcapSessionRecord;
    requiredAction: 'OC-CAP-PROTO-QUERY' | 'OC-CAP-PROTO-SIMULATE' | 'OC-CAP-PROTO-ACT';
    capToken: CapabilityToken;
    revocationFrontier: RevocationFrontier;
    latticeCoord?: LatticeCoord;
    evalTimeNs: number;
    evalTx: number;
    ctx?: ContractExecutionContext;
  }): void => {
    const {
      session,
      requiredAction,
      capToken,
      revocationFrontier,
      latticeCoord,
      evalTimeNs,
      evalTx,
      ctx,
    } = params;

    if (!session.effective_cap_vec.includes(requiredAction)) {
      throwProtoError(
        'E_PROTO_CAPABILITY_DENIED',
        `Session "${session.session_id}" did not negotiate "${requiredAction}"`
      );
    }

    const nowUtcMs = nsToUtcMsFloor(evalTimeNs, 'E_PROTO_CAPABILITY_DENIED');
    const rootKeySet = resolveRootKeySetOrThrow('E_PROTO_CAPABILITY_DENIED');
    const tokenChain = resolveTokenChainForSession(capToken, session);

    const requiredLatticeScope = latticeCoord
      ? expandLatticeCoordToScope(latticeCoord, capToken, options)
      : session.effective_lattice_scope;

    if (!isLatticeScopeRefinedBy(requiredLatticeScope, session.effective_lattice_scope)) {
      throwProtoError(
        'E_PROTO_CAPABILITY_DENIED',
        'Requested lattice coordinate exceeds session effective_lattice_scope'
      );
    }

    verifyProtoCapability({
      tokenChain,
      requiredAction,
      requiredLatticeScope,
      rootKeySet,
      revocationFrontier,
      nowTx: evalTx,
      nowUtcMs,
      ctx,
      options,
    });
  };

  const buildDirectiveForProjection = (params: {
    branchId: BranchId;
    projection: ResolvedProjection;
    surfaceRoute: string | null;
    evalTimeNs: number;
    maxAutonomyTier: AutonomyTier;
  }): RankedDecisionDirective => {
    if (options?.resolveDirective) {
      return options.resolveDirective({
        branchId: params.branchId,
        projection: params.projection,
        surfaceRoute: params.surfaceRoute,
        evalTimeNs: params.evalTimeNs,
      });
    }

    const firstNode = params.projection.resolved_nodes[0];
    const selectedAction = firstNode ? `act:${firstNode.node_id}` : 'act:observe';
    const seedDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proposal',
      profile: 'OC-CANON-CBOR-v1',
      value: toCanonicalAstStrict(
        {
          branch_id: params.branchId,
          projection_digest: params.projection.projection_digest,
          surface_route: params.surfaceRoute,
        },
        'DirectiveSeed'
      ),
    });
    const causalTraceDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'axiom-eval',
      profile: 'OC-CANON-CBOR-v1',
      value: toCanonicalAstStrict(
        {
          tx_commit_hash: params.projection.tx_commit_hash,
          target_coord: params.projection.target_coord,
        },
        'CausalTraceSeed'
      ),
    });
    const body = {
      directive_id: `dir-${params.projection.projection_digest.digest_hex.slice(0, 16)}`,
      tx_commit_hash: deepClone(params.projection.tx_commit_hash),
      target_coord: deepClone(params.projection.target_coord),
      selected_action_id: selectedAction,
      ranked_candidates: [
        {
          action_id: selectedAction,
          expected_uplift_bps: 100,
          ci_low_bps: 50,
          ci_high_bps: 150,
          propensity_milli: 1000,
          lexicographic_feasible: true,
          estimated_blast_radius: 'LOW' as const,
        },
      ],
      fallback_action_id: selectedAction,
      effective_autonomy_tier: params.maxAutonomyTier,
      requires_human_signoff: false,
      seed_digest: seedDigest,
      causal_trace_digest: causalTraceDigest,
      engine_principal: deepClone(serverIdentity.principal),
    };
    const directive_digest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proposal',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAstStrict(body, 'RankedDecisionDirective'),
    });
    const engine_signature = signOcapDigest(directive_digest, serverIdentity);

    return {
      ...body,
      directive_digest,
      engine_signature,
    };
  };

  const resolveProjectionFromStore = (params: {
    branchId: BranchId;
    txTime: number | 'LATEST';
    validTimeNs: number;
    latticeCoord: LatticeCoord;
    entityIds: string[];
    evalTimeNs: number;
    capToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): ResolvedProjection => {
    const s02ReadToken = resolveS02CapToken(params.capToken, 'OC-CAP-GRAPH-READ');
    const queryResult = hypergraphStore.QueryAt(
      {
        branch_id: params.branchId,
        tx_time: params.txTime,
        valid_time_ns: params.validTimeNs,
        lattice_coord: params.latticeCoord,
        pattern: {
          ...(params.entityIds.length > 0 ? { entity_ids: params.entityIds } : {}),
          include_inherited_lattice: true,
        },
        eval_time_ns: params.evalTimeNs,
        cap_token: s02ReadToken,
      },
      params.ctx
    );

    const resolver = createLatticeResolver({
      branches: [{ branchId: params.branchId, parentBranchId: null, baseTxSeq: 0 }],
    });
    resolver.ingestNodes(params.branchId, queryResult.nodes);
    resolver.ingestEdges(params.branchId, queryResult.edges);

    const resolved = resolver.ResolveEffectiveGraph(
      {
        branch_id: params.branchId,
        tx_time: 'LATEST',
        valid_time_ns: params.validTimeNs,
        target_coord: params.latticeCoord,
        entity_ids: params.entityIds,
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: params.evalTimeNs,
        cap_token: s02ReadToken,
      },
      params.ctx
    );

    const projectionDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-CBOR-v1',
      value: toCanonicalAstStrict(
        {
          tx_commit_hash: queryResult.tx_commit_hash,
          target_coord: resolved.target_coord,
          resolved_nodes: resolved.resolved_nodes,
          resolved_edges: resolved.resolved_edges,
          provenance_traces: resolved.provenance_traces,
        },
        'ResolvedProjection'
      ),
    });

    return {
      ...resolved,
      tx_commit_hash: deepClone(queryResult.tx_commit_hash),
      projection_digest: projectionDigest,
    };
  };

  const buildEnvelope = (params: {
    sessionId: SessionId;
    verb: ProtocolVerb;
    txSnapshotHash: ContentDigest;
    validTimeWindow: { valid_from_ns: number; valid_to_ns: number | null };
    latticeCoord: LatticeCoord;
    payload: CanonicalMap;
    proofReceipts: ProofReceipt[];
    parityProofDigest: ContentDigest | null;
    preservedExtensions?: CanonicalMap;
  }): DeterministicResponseEnvelope => {
    const payloadDigest = computeEnvelopePayloadDigest(
      params.payload,
      'blake3-256',
      OCAP_CODEC_PROFILE
    );
    const envelopeId = `env-${payloadDigest.digest_hex.slice(0, 24)}`;
    const preserved = params.preservedExtensions
      ? deepClone(params.preservedExtensions)
      : {};

    const body: Omit<DeterministicResponseEnvelope, 'response_digest' | 'responder_signature'> = {
      envelope_id: envelopeId,
      session_id: params.sessionId,
      verb: params.verb,
      tx_snapshot_hash: deepClone(params.txSnapshotHash),
      valid_time_window: { ...params.validTimeWindow },
      lattice_coord: { ...params.latticeCoord },
      payload_digest: payloadDigest,
      payload: deepClone(params.payload),
      proof_receipts: deepClone(params.proofReceipts),
      parity_proof_digest: params.parityProofDigest ? deepClone(params.parityProofDigest) : null,
      _preservedExtensions: preserved,
    };

    const responseDigest = computeResponseEnvelopeDigest(
      body,
      'blake3-256',
      OCAP_CODEC_PROFILE
    );
    const responderSignature = signOcapDigest(responseDigest, serverIdentity);

    return {
      ...body,
      response_digest: responseDigest,
      responder_signature: responderSignature,
    };
  };

  const executeQueryInternal = (
    input: QueryVerbRequest,
    ctx?: ContractExecutionContext,
    preservedExtensions?: CanonicalMap
  ): QueryVerbResponse => {
    if (!isPlainObject(input)) {
      throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Missing QueryVerbRequest');
    }

    const session = getActiveSessionOrThrow(
      input.session_id,
      input.eval_time_ns,
      typeof input.tx_time === 'number' ? input.tx_time : undefined
    );
    const evalTx = resolveEvalTxForSession(session, input.tx_time, ctx);

    authorizeVerb({
      session,
      requiredAction: 'OC-CAP-PROTO-QUERY',
      capToken: input.cap_token,
      revocationFrontier: input.revocation_frontier,
      latticeCoord: input.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      ctx,
    });

    const projection = resolveProjectionFromStore({
      branchId: input.branch_id,
      txTime: input.tx_time,
      validTimeNs: input.valid_time_ns,
      latticeCoord: input.lattice_coord,
      entityIds: input.entity_ids,
      evalTimeNs: input.eval_time_ns,
      capToken: input.cap_token,
      ctx,
    });

    const directive = buildDirectiveForProjection({
      branchId: input.branch_id,
      projection,
      surfaceRoute: input.surface_route,
      evalTimeNs: input.eval_time_ns,
      maxAutonomyTier: session.max_autonomy_tier,
    });

    const s06CompileToken = resolveS06CapToken(input.cap_token, 'OC-CAP-SURF-COMPILE');
    const agentSurface = dualCompiler.CompileAgentSurface(
      {
        projection,
        directive,
        canonical_profile: OCAP_CODEC_PROFILE,
        compiler_plugin_id: options?.agentSurfaceCompilerPluginId ?? null,
        eval_time_ns: input.eval_time_ns,
        cap_token: s06CompileToken,
      },
      ctx
    );

    const agentSurfaces: AgentSurfaceIR[] = [agentSurface];
    const parityProofs: CrossSurfaceParityProof[] = [];
    const proofReceipts: ProofReceipt[] = [];

    if (input.include_parity_proof) {
      let parityProof: CrossSurfaceParityProof;
      if (options?.resolveParityProof) {
        parityProof = options.resolveParityProof({
          projection,
          agentSurface,
          directive,
          evalTimeNs: input.eval_time_ns,
        });
      } else {
        try {
          const humanIr = dualCompiler.CompileHumanSurface(
            {
              projection,
              directive,
              conformance_level: 'WCAG_22_AA',
              compiler_plugin_id: null,
              eval_time_ns: input.eval_time_ns,
              cap_token: s06CompileToken,
            },
            ctx
          );
          const parityBodyDigest = ComputeCanonicalDigest({
            alg: 'blake3-256',
            domain: 'parity-cert',
            profile: 'OC-CANON-JSON-v1',
            value: toCanonicalAstStrict(
              {
                human_ir_digest: humanIr.human_ir_digest,
                agent_ir_digest: agentSurface.agent_ir_digest,
              },
              'ParityBody'
            ),
          });
          const verifierSig = signOcapDigest(parityBodyDigest, verifierIdentity);
          const s06ReadToken = resolveS06CapToken(input.cap_token, 'OC-CAP-SURF-READ');
          parityProof = dualCompiler.VerifyCrossSurfaceParity(
            {
              human_ir: humanIr,
              agent_ir: agentSurface,
              proposer_principal_id: serverIdentity.principal.id,
              verifier_principal: deepClone(verifierIdentity.principal),
              verifier_signature: verifierSig,
              eval_tx: evalTx,
              eval_time_ns: input.eval_time_ns,
              cap_token: s06ReadToken,
            },
            ctx
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          throwProtoError('E_PROTO_SURFACE_PARITY_FAILED', msg);
        }
      }

      if (
        !parityProof.claim_bijection_verified ||
        !parityProof.affordance_bijection_verified ||
        !parityProof.policy_parity_verified
      ) {
        throwProtoError(
          'E_PROTO_SURFACE_PARITY_FAILED',
          'CrossSurfaceParityProof bijection verification failed'
        );
      }

      parityProofs.push(parityProof);
      proofReceipts.push(parityProof.parity_receipt);
    }

    const payload = toCanonicalMap({
      agent_surfaces: agentSurfaces,
      parity_proofs: parityProofs,
    });

    const envelope = buildEnvelope({
      sessionId: session.session_id,
      verb: 'QUERY',
      txSnapshotHash: projection.tx_commit_hash,
      validTimeWindow: { valid_from_ns: input.valid_time_ns, valid_to_ns: null },
      latticeCoord: input.lattice_coord,
      payload,
      proofReceipts,
      parityProofDigest: parityProofs.length > 0 ? parityProofs[0].proof_digest : null,
      preservedExtensions,
    });

    return {
      envelope,
      agent_surfaces: agentSurfaces,
      parity_proofs: parityProofs,
    };
  };

  const simulateBranchActionInternal = (
    input: SimulateBranchActionRequest,
    ctx?: ContractExecutionContext,
    preservedExtensions?: CanonicalMap
  ): SimulateBranchActionResponse => {
    if (!isPlainObject(input)) {
      throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Missing SimulateBranchActionRequest');
    }

    const session = getActiveSessionOrThrow(input.session_id, input.eval_time_ns);
    const evalTx = resolveEvalTxForSession(session, undefined, ctx);

    authorizeVerb({
      session,
      requiredAction: 'OC-CAP-PROTO-SIMULATE',
      capToken: input.cap_token,
      revocationFrontier: input.revocation_frontier,
      latticeCoord: input.lattice_coord,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      ctx,
    });

    const simIdemKey = `${input.session_id}:${input.request_nonce}`;
    const simReqDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'branch',
      profile: 'OC-CANON-CBOR-v1',
      value: toCanonicalAstStrict(
        {
          session_id: input.session_id,
          base_branch_id: input.base_branch_id,
          target_branch_id: input.target_branch_id,
          valid_window_scope: input.valid_window_scope,
          lattice_coord: input.lattice_coord,
          proposed_nodes: input.proposed_nodes,
          proposed_edges: input.proposed_edges,
          fsm_transitions: input.fsm_transitions,
          compile_agent_surface: input.compile_agent_surface,
          request_nonce: input.request_nonce,
          eval_time_ns: input.eval_time_ns,
        },
        'SimulateBranchActionRequest'
      ),
    });

    const existingSim = simulationByKey.get(simIdemKey);
    if (existingSim && contentDigestEquals(existingSim.reqDigest, simReqDigest)) {
      return deepClone(existingSim.response);
    }

    const s02ForkToken = resolveS02CapToken(input.cap_token, 'OC-CAP-GRAPH-BRANCH-FORK');
    const s02WriteToken = resolveS02CapToken(input.cap_token, 'OC-CAP-GRAPH-WRITE');
    const s02ReadToken = resolveS02CapToken(input.cap_token, 'OC-CAP-GRAPH-READ');
    const s02MergeToken = resolveS02CapToken(input.cap_token, 'OC-CAP-GRAPH-BRANCH-MERGE');

    // Step 1: Fork isolated CoW SpeculativeBranch (trunk untouched)
    const forkedBranch = hypergraphStore.ForkBranch(
      {
        parent_branch_id: input.base_branch_id,
        base_tx_time: 'LATEST',
        valid_window_scope: input.valid_window_scope,
        lattice_scope: input.lattice_coord,
        request_nonce: `sim-fork:${input.session_id}:${input.request_nonce}`,
        eval_time_ns: input.eval_time_ns,
        cap_token: s02ForkToken,
      },
      ctx
    );

    const predictedConflicts: ConflictItem[] = [];

    // Step 2: Apply candidate hypergraph edits inside speculative branch scope
    if (input.proposed_nodes.length > 0 || input.proposed_edges.length > 0) {
      try {
        hypergraphStore.AppendAssertion(
          {
            branch_id: forkedBranch.branch_id,
            nodes: input.proposed_nodes,
            edges: input.proposed_edges,
            valid_window: input.valid_window_scope,
            lattice_coord: input.lattice_coord,
            overlap_policy: 'STRICT_REJECT',
            request_nonce: `sim-append:${input.session_id}:${input.request_nonce}`,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02WriteToken,
          },
          ctx
        );
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_GRAPH_TEMPORAL_OVERLAP') {
          const conflictHash = ComputeCanonicalDigest({
            alg: 'blake3-256',
            domain: 'branch',
            profile: 'OC-CANON-CBOR-v1',
            value: {
              kind: 'CONFLICT_TEMPORAL_OVERLAP',
              branch_id: forkedBranch.branch_id,
              message: err.message,
            },
          });
          predictedConflicts.push({
            conflict_hash: conflictHash,
            kind: 'CONFLICT_TEMPORAL_OVERLAP',
            entity_id: input.proposed_nodes[0]?.node_id ?? input.proposed_edges[0]?.edge_id ?? '*',
            lattice_coord: { ...input.lattice_coord },
            valid_window: { ...input.valid_window_scope },
            source_assertion_id: null,
            target_assertion_id: null,
            auto_resolvable: false,
            description: err.message,
          });
        } else {
          throw err;
        }
      }
    }

    // Step 3: Dry-run candidate FSM transitions via S03::SimulateTransition (zero ledger mutation)
    const fsmSimulations: TransitionSimulationResult[] = [];
    for (const txInput of input.fsm_transitions) {
      try {
        fsmSimulations.push(fsmEngine.SimulateTransition(txInput, ctx));
      } catch (err) {
        const rejectionCode =
          err instanceof ContractError ? err.code : 'E_PROTO_FSM_TRANSITION_REJECTED';
        const simDigest = ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'fsm-tx',
          profile: 'OC-CANON-JSON-v1',
          value: {
            instance_id: txInput.instance_id,
            rejection_code: rejectionCode,
            eval_time_ns: txInput.eval_time_ns,
          },
        });
        fsmSimulations.push({
          instance_id: txInput.instance_id,
          would_succeed: false,
          from_config: [],
          predicted_to_config: [],
          missing_proof_kinds: [],
          rejection_code: rejectionCode,
          simulated_receipt_digest: simDigest,
        });
      }
    }

    // Step 4: Compute SemanticDelta & check prospective merge conflicts without mutating target/forkedBranch
    const compareTarget = input.target_branch_id ?? input.base_branch_id;
    const semanticDelta = hypergraphStore.DiffBranch(
      {
        branch_a: forkedBranch.branch_id,
        branch_b: compareTarget,
        valid_window: input.valid_window_scope,
        lattice_scope: input.lattice_coord,
        eval_time_ns: input.eval_time_ns,
        cap_token: s02ReadToken,
      },
      ctx
    );

    if (input.target_branch_id !== null && predictedConflicts.length === 0) {
      const probeSrc = hypergraphStore.ForkBranch(
        {
          parent_branch_id: forkedBranch.branch_id,
          base_tx_time: 'LATEST',
          valid_window_scope: input.valid_window_scope,
          lattice_scope: input.lattice_coord,
          request_nonce: `sim-probe-src:${input.session_id}:${input.request_nonce}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02ForkToken,
        },
        ctx
      );
      const probeTgt = hypergraphStore.ForkBranch(
        {
          parent_branch_id: compareTarget,
          base_tx_time: 'LATEST',
          valid_window_scope: input.valid_window_scope,
          lattice_scope: input.lattice_coord,
          request_nonce: `sim-probe-tgt:${input.session_id}:${input.request_nonce}`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02ForkToken,
        },
        ctx
      );
      try {
        hypergraphStore.ResolveAndMerge(
          {
            source_branch_id: probeSrc.branch_id,
            target_branch_id: probeTgt.branch_id,
            merge_policy: 'STRICT_FAIL_ON_CONFLICT',
            resolution_attestations: [],
            request_nonce: `sim-probe-merge:${input.session_id}:${input.request_nonce}`,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02MergeToken,
          },
          ctx
        );
      } catch (err) {
        if (err instanceof ConflictMergeError) {
          for (const item of err.conflict_bundle.conflicts) {
            predictedConflicts.push(deepClone(item));
          }
        } else {
          throw err;
        }
      }
    }

    // Step 5: Optionally compile simulated S06::AgentSurfaceIR
    const simulatedSurfaces: AgentSurfaceIR[] = [];
    if (input.compile_agent_surface) {
      const simProjection = resolveProjectionFromStore({
        branchId: forkedBranch.branch_id,
        txTime: 'LATEST',
        validTimeNs: input.valid_window_scope.valid_from_ns,
        latticeCoord: input.lattice_coord,
        entityIds: [],
        evalTimeNs: input.eval_time_ns,
        capToken: input.cap_token,
        ctx,
      });
      const simDirective = buildDirectiveForProjection({
        branchId: forkedBranch.branch_id,
        projection: simProjection,
        surfaceRoute: null,
        evalTimeNs: input.eval_time_ns,
        maxAutonomyTier: session.max_autonomy_tier,
      });
      const s06CompileToken = resolveS06CapToken(input.cap_token, 'OC-CAP-SURF-COMPILE');
      simulatedSurfaces.push(
        dualCompiler.CompileAgentSurface(
          {
            projection: simProjection,
            directive: simDirective,
            canonical_profile: OCAP_CODEC_PROFILE,
            compiler_plugin_id: options?.agentSurfaceCompilerPluginId ?? null,
            eval_time_ns: input.eval_time_ns,
            cap_token: s06CompileToken,
          },
          ctx
        )
      );
    }

    const wouldCommitCleanly =
      predictedConflicts.length === 0 && fsmSimulations.every((s) => s.would_succeed);

    const specHead =
      hypergraphStore.getBranch(forkedBranch.branch_id)?.head_merkle_root ??
      forkedBranch.head_merkle_root;

    const payload = toCanonicalMap({
      speculative_branch_id: forkedBranch.branch_id,
      semantic_delta: semanticDelta,
      predicted_conflicts: predictedConflicts,
      fsm_simulations: fsmSimulations,
      simulated_surfaces: simulatedSurfaces,
      would_commit_cleanly: wouldCommitCleanly,
    });

    const envelope = buildEnvelope({
      sessionId: session.session_id,
      verb: 'SIMULATE_BRANCH_ACTION',
      txSnapshotHash: specHead,
      validTimeWindow: input.valid_window_scope,
      latticeCoord: input.lattice_coord,
      payload,
      proofReceipts: [],
      parityProofDigest: null,
      preservedExtensions,
    });

    const response: SimulateBranchActionResponse = {
      envelope,
      speculative_branch_id: forkedBranch.branch_id,
      semantic_delta: semanticDelta,
      predicted_conflicts: predictedConflicts,
      fsm_simulations: fsmSimulations,
      simulated_surfaces: simulatedSurfaces,
      would_commit_cleanly: wouldCommitCleanly,
    };

    simulationByKey.set(simIdemKey, {
      reqDigest: simReqDigest,
      response: deepClone(response),
    });

    emitEvent({
      event_id: 'OC-EVT-PROTO-SIMULATE-EXECUTED',
      emission_guarantee: 'best-effort-telemetry',
      payload: deepClone(response),
    });

    return response;
  };

  const executeActInternal = (
    input: ActVerbRequest,
    ctx?: ContractExecutionContext,
    preservedExtensions?: CanonicalMap
  ): ActVerbResponse => {
    if (!isPlainObject(input)) {
      throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Missing ActVerbRequest');
    }

    const session = getActiveSessionOrThrow(input.session_id, input.eval_time_ns);
    const evalTx = resolveEvalTxForSession(session, undefined, ctx);

    authorizeVerb({
      session,
      requiredAction: 'OC-CAP-PROTO-ACT',
      capToken: input.cap_token,
      revocationFrontier: input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      evalTx,
      ctx,
    });

    const actIdemKey = `${input.session_id}:${input.request_nonce}`;
    const actReqDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'branch',
      profile: 'OC-CANON-CBOR-v1',
      value: toCanonicalAstStrict(
        {
          session_id: input.session_id,
          expected_tx_snapshot_hash: input.expected_tx_snapshot_hash,
          target_branch_id: input.target_branch_id,
          source_branch_id: input.source_branch_id,
          fsm_transitions: input.fsm_transitions,
          proof_receipts: input.proof_receipts,
          quorum_attestations: input.quorum_attestations,
          request_nonce: input.request_nonce,
          eval_time_ns: input.eval_time_ns,
        },
        'ActVerbRequest'
      ),
    });

    const existingAct = actByKey.get(actIdemKey);
    if (existingAct) {
      if (contentDigestEquals(existingAct.reqDigest, actReqDigest)) {
        return deepClone(existingAct.response);
      }
      throwProtoError(
        'E_PROTO_SNAPSHOT_MISMATCH',
        `Duplicate ExecuteAct request_nonce "${input.request_nonce}" with differing payload`
      );
    }

    function rejectAct(
      errorCode: OcapErrorCode,
      message: string,
      conflictBundle: ConflictBundle | null = null,
      retryable = false
    ): never {
      emitEvent({
        event_id: 'OC-EVT-PROTO-ACT-REJECTED',
        emission_guarantee: 'exactly-once-ledger',
        payload: {
          session_id: input.session_id,
          error_code: errorCode,
          expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
          conflict_bundle: conflictBundle ? deepClone(conflictBundle) : null,
        },
      });
      throwProtoError(errorCode, message, retryable);
    }

    // Gate 1: Optimistic Snapshot Check
    const targetBranch = hypergraphStore.getBranch(input.target_branch_id);
    if (!targetBranch) {
      return rejectAct(
        'E_PROTO_SNAPSHOT_MISMATCH',
        `Target branch "${input.target_branch_id}" not found`,
        null,
        true
      );
    }
    if (
      !contentDigestEquals(targetBranch.head_merkle_root, input.expected_tx_snapshot_hash)
    ) {
      return rejectAct(
        'E_PROTO_SNAPSHOT_MISMATCH',
        `Target branch "${input.target_branch_id}" head snapshot does not match expected_tx_snapshot_hash`,
        null,
        true
      );
    }

    // Gate 2: Proof Verification via S01::VerifyProofReceipt & VerifyQuorumAttestation
    const anchors = resolveOcapTrustAnchors(options, fallbackRootKeySet, input.revocation_frontier);
    const rootKeySet = resolveRootKeySetOrThrow('E_PROTO_PROOF_VERIFICATION_FAILED');
    const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns, 'E_PROTO_PROOF_VERIFICATION_FAILED');

    try {
      verifyActProofsAndQuorums({
        proofReceipts: input.proof_receipts,
        quorumAttestations: input.quorum_attestations,
        expectedLatticeScope: session.effective_lattice_scope,
        rootKeySet,
        revocationFrontier: input.revocation_frontier,
        committedMerkleRoots: anchors.committedMerkleRoots,
        trustedVerifiers: anchors.trustedVerifiers,
        nowTx: evalTx,
        nowUtcMs,
        ctx,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return rejectAct('E_PROTO_PROOF_VERIFICATION_FAILED', msg);
    }

    // Gate 3 Pre-Flight: Validate FSM transition guards before any mutation
    for (const txInput of input.fsm_transitions) {
      try {
        const sim = fsmEngine.SimulateTransition(txInput, ctx);
        if (!sim.would_succeed) {
          return rejectAct(
            'E_PROTO_FSM_TRANSITION_REJECTED',
            `FSM transition "${txInput.event_type}" rejected: ${sim.rejection_code ?? 'guard failed'}`
          );
        }
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_PROTO_FSM_TRANSITION_REJECTED') {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        return rejectAct('E_PROTO_FSM_TRANSITION_REJECTED', msg);
      }
    }

    // Gate 4: Conflict-Free Branch Merge via S02::ResolveAndMerge (atomic abort on ConflictBundle)
    let mergeCommitted = false;
    if (input.source_branch_id !== null) {
      const s02MergeToken = resolveS02CapToken(input.cap_token, 'OC-CAP-GRAPH-BRANCH-MERGE');
      try {
        hypergraphStore.ResolveAndMerge(
          {
            source_branch_id: input.source_branch_id,
            target_branch_id: input.target_branch_id,
            merge_policy: 'STRICT_FAIL_ON_CONFLICT',
            resolution_attestations: [],
            request_nonce: `act-merge:${input.session_id}:${input.request_nonce}`,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02MergeToken,
          },
          ctx
        );
        mergeCommitted = true;
      } catch (err) {
        if (err instanceof ConflictMergeError) {
          rejectAct(
            'E_PROTO_MERGE_CONFLICT_BLOCKED',
            err.message,
            err.conflict_bundle
          );
        }
        const msg = err instanceof Error ? err.message : String(err);
        rejectAct('E_PROTO_MERGE_CONFLICT_BLOCKED', msg);
      }
    }

    // Gate 3 Commit: Execute hash-chained FSM transitions via S03::RequestTransition
    const transitionReceipts: TransitionReceipt[] = [];
    for (const txInput of input.fsm_transitions) {
      try {
        transitionReceipts.push(fsmEngine.RequestTransition(txInput, ctx));
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        rejectAct('E_PROTO_FSM_TRANSITION_REJECTED', msg);
      }
    }

    const committedTxHash =
      hypergraphStore.getBranch(input.target_branch_id)?.head_merkle_root ??
      targetBranch.head_merkle_root;

    const envelopeLatticeCoord: LatticeCoord =
      transitionReceipts[0]?.lattice_coord ?? targetBranch.lattice_scope;
    const envelopeValidWindow = transitionReceipts[0]?.valid_window ?? {
      valid_from_ns: input.eval_time_ns,
      valid_to_ns: null,
    };

    const payload = toCanonicalMap({
      committed_tx_hash: committedTxHash,
      transition_receipts: transitionReceipts,
      merge_committed: mergeCommitted,
    });

    const envelope = buildEnvelope({
      sessionId: session.session_id,
      verb: 'ACT',
      txSnapshotHash: committedTxHash,
      validTimeWindow: envelopeValidWindow,
      latticeCoord: envelopeLatticeCoord,
      payload,
      proofReceipts: input.proof_receipts,
      parityProofDigest: null,
      preservedExtensions,
    });

    const response: ActVerbResponse = {
      envelope,
      committed_tx_hash: committedTxHash,
      transition_receipts: transitionReceipts,
      merge_committed: mergeCommitted,
    };

    actByKey.set(actIdemKey, {
      reqDigest: actReqDigest,
      response: deepClone(response),
    });

    emitEvent({
      event_id: 'OC-EVT-PROTO-ACT-COMMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(response),
    });

    return response;
  };

  const server: OcapProtocolServer = {
    BindProtocolTransport(
      input: BindProtocolTransportRequest,
      ctx?: ContractExecutionContext
    ): TransportBindingReceipt {
      if (!isPlainObject(input) || !isPlainObject(input.spec) || !isPlainObject(input.registration_receipt)) {
        throwProtoError('E_PROTO_TRANSPORT_NOT_FOUND', 'Malformed BindProtocolTransportRequest');
      }

      const { spec, registration_receipt } = input;
      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns, 'E_PROTO_CAPABILITY_DENIED');

      const tokenChain =
        Array.isArray(input.cap_token_chain) && input.cap_token_chain.length > 0
          ? input.cap_token_chain
          : [input.cap_token];

      verifyProtoCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-TRANSPORT-REGISTER',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs,
        ctx,
        options,
      });

      if (spec.extension_point_id !== OCAP_EXTENSION_POINT_ID) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Invalid extension_point_id "${spec.extension_point_id}", expected "${OCAP_EXTENSION_POINT_ID}"`
        );
      }
      if (
        registration_receipt.family !== OCAP_EXTENSION_POINT_ID ||
        registration_receipt.extension_id !== spec.transport_id ||
        !contentDigestEquals(registration_receipt.manifest_digest, spec.manifest_digest)
      ) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Registration receipt does not match ProtocolTransportSpec "${spec.transport_id}"`
        );
      }

      if (spec.protocol_family !== OCAP_PROTOCOL_FAMILY) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `agent-ocap only binds protocol_family "${OCAP_PROTOCOL_FAMILY}", got "${spec.protocol_family}"`
        );
      }
      if (spec.codec_profile !== OCAP_CODEC_PROFILE) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Incompatible OCAP codec_profile "${spec.codec_profile}", expected "${OCAP_CODEC_PROFILE}"`
        );
      }
      validatePositiveSemver(spec.semver, 'ProtocolTransportSpec.semver');
      if (spec.semver.major < 1) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Transport semver major ${spec.semver.major} is below minimum 1`
        );
      }
      if (!Number.isSafeInteger(spec.max_frame_bytes) || spec.max_frame_bytes <= 0) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Invalid max_frame_bytes: ${String(spec.max_frame_bytes)}`
        );
      }

      const leafToken = tokenChain[tokenChain.length - 1];
      const s14Chain = leafToken?.actions.includes('OC-CAP-EXT-READ')
        ? tokenChain
        : options?.s14CapTokenChain && options.s14CapTokenChain.length > 0
          ? options.s14CapTokenChain
          : tokenChain;

      let binding;
      try {
        binding = extensionRegistry.ResolveActiveExtension(
          {
            family: OCAP_EXTENSION_POINT_ID,
            extension_id: spec.transport_id,
            requested_epoch: registration_receipt.epoch_id,
            now_tx: input.now_tx,
            now_utc_ms: nowUtcMs,
            root_key_set: input.root_key_set,
            revocation_frontier: input.revocation_frontier,
            cap_token_chain: s14Chain,
          },
          ctx
        );
      } catch (err) {
        const code = (err as { code?: string })?.code;
        if (code === 'E_EXT_EXTENSION_NOT_FOUND') {
          throwProtoError(
            'E_PROTO_TRANSPORT_NOT_FOUND',
            err instanceof Error ? err.message : String(err)
          );
        }
        if (code === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
          throwProtoError(
            'E_PROTO_CAPABILITY_DENIED',
            err instanceof Error ? err.message : String(err)
          );
        }
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          err instanceof Error ? err.message : String(err)
        );
      }

      if (
        binding.status !== 'ACTIVE' ||
        binding.active_epoch !== registration_receipt.epoch_id ||
        !contentDigestEquals(binding.manifest_digest, spec.manifest_digest)
      ) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `S14 binding for "${spec.transport_id}" epoch ${registration_receipt.epoch_id} is not ACTIVE or manifest_digest mismatches`
        );
      }

      verifyProtoSignature({
        digest: spec.manifest_digest,
        signature: spec.author_signature,
        signer: binding.manifest.author_principal,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowUtcMs,
        ctx,
      });

      const hostSemver = options?.hostContractSemver ?? `${KERNEL_SEMVER.major}.${KERNEL_SEMVER.minor}.${KERNEL_SEMVER.patch}`;
      try {
        const compat = extensionRegistry.CheckExtensionCompatibility(
          {
            manifest: binding.manifest,
            host_contract_semver: hostSemver,
            previous_major_version: parseSemver(binding.manifest.semver).major,
            capability_ceiling: [
              ...new Set([
                ...spec.supported_cap_vec,
                ...binding.manifest.declared_capabilities,
              ]),
            ],
          },
          ctx
        );
        if (!compat.compatible) {
          throwProtoError(
            'E_PROTO_VERSION_INCOMPATIBLE',
            `Transport compatibility check failed: ${compat.reason_code ?? 'incompatible'}`
          );
        }
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_PROTO_VERSION_INCOMPATIBLE') {
          throw err;
        }
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          err instanceof Error ? err.message : String(err)
        );
      }

      fallbackRootKeySet = deepClone(input.root_key_set);
      fallbackFrontier = deepClone(input.revocation_frontier);

      const key = transportEpochKey(spec.transport_id, binding.active_epoch);
      const existing = boundTransports.get(key);
      if (
        existing &&
        contentDigestEquals(existing.spec.manifest_digest, spec.manifest_digest)
      ) {
        return deepClone(existing.receipt);
      }

      const receipt: TransportBindingReceipt = {
        transport_id: spec.transport_id,
        epoch_id: binding.active_epoch,
        extension_digest: deepClone(binding.manifest_digest),
        bound_at_tx: input.now_tx,
      };

      boundTransports.set(key, {
        spec: deepClone(spec),
        manifest: deepClone(binding.manifest),
        epoch_id: binding.active_epoch,
        receipt,
      });
      latestBoundEpochByTransportId.set(spec.transport_id, binding.active_epoch);

      emitEvent({
        event_id: 'OC-EVT-PROTO-TRANSPORT-BOUND',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(receipt),
      });

      return deepClone(receipt);
    },

    NegotiateSession(
      input: SessionHandshakeRequest,
      ctx?: ContractExecutionContext
    ): SessionHandshakeResponse {
      if (!isPlainObject(input)) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Missing SessionHandshakeRequest');
      }

      if (input.protocol_family !== OCAP_PROTOCOL_FAMILY) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Expected protocol_family "${OCAP_PROTOCOL_FAMILY}", got "${String(input.protocol_family)}"`
        );
      }
      validatePositiveSemver(input.client_version, 'client_version');

      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns, 'E_PROTO_CAPABILITY_DENIED');
      const rootKeySet = resolveRootKeySetOrThrow('E_PROTO_CAPABILITY_DENIED');

      verifyFreshRevocationFrontier(input.revocation_frontier, rootKeySet, nowUtcMs);

      const handshakeDigest = computeSessionHandshakeDigest(input);
      verifyProtoSignature({
        digest: handshakeDigest,
        signature: input.client_signature,
        signer: input.client_principal,
        rootKeySet,
        revocationFrontier: input.revocation_frontier,
        nowUtcMs,
        ctx,
      });

      verifyProtoCapability({
        tokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-PROTO-SESSION-OPEN',
        requiredLatticeScope: input.requested_lattice_scope,
        requiredResourceScope: input.requested_resource_scope,
        rootKeySet,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.eval_time_tx,
        nowUtcMs,
        expectedSubject: input.client_principal,
        ctx,
        options,
      });

      const idemKey = `${input.client_principal.id}:${input.transport_id}:${input.nonce}`;
      const existingIdem = handshakeByKey.get(idemKey);
      if (existingIdem && contentDigestEquals(existingIdem.reqDigest, handshakeDigest)) {
        const existingSession = sessions.get(existingIdem.sessionId);
        if (existingSession && !existingSession.closed) {
          return deepClone(existingSession.handshake_response);
        }
      }

      // Resolve active transport binding from S14 & boundTransports (INV-PROTO-008)
      const leafToken = input.cap_token_chain[input.cap_token_chain.length - 1];
      let activeEpoch: number | undefined;
      let activeManifest = undefined as BoundTransportState['manifest'] | undefined;

      const s14ResourceScope = {
        tenant_ids: { mode: 'ALL' as const, values: [] },
        subsystem_ids: { mode: 'EXACT_SET' as const, values: ['S14'] },
        node_prefixes: ['/subsystems/s14'],
        max_blast_radius_tier: 'LOW' as const,
      };
      const callerCanReadS14 =
        leafToken.actions.includes('OC-CAP-EXT-READ') &&
        isResourceScopeRefinedBy(s14ResourceScope, leafToken.resource_scope, 'E_TCB_CAPABILITY_DENIED');

      const s14Chain =
        options?.s14CapTokenChain && options.s14CapTokenChain.length > 0
          ? options.s14CapTokenChain
          : callerCanReadS14
            ? input.cap_token_chain
            : null;

      if (s14Chain) {
        try {
          const binding = extensionRegistry.ResolveActiveExtension(
            {
              family: OCAP_EXTENSION_POINT_ID,
              extension_id: input.transport_id,
              requested_epoch: null,
              now_tx: input.eval_time_tx,
              now_utc_ms: nowUtcMs,
              root_key_set: rootKeySet,
              revocation_frontier: input.revocation_frontier,
              cap_token_chain: s14Chain,
            },
            ctx
          );
          if (binding.status !== 'ACTIVE') {
            throwProtoError(
              'E_PROTO_TRANSPORT_NOT_FOUND',
              `Transport "${input.transport_id}" status is "${binding.status}", expected "ACTIVE"`
            );
          }
          activeEpoch = binding.active_epoch;
          activeManifest = binding.manifest;
        } catch (err) {
          if (err instanceof ContractError && err.code === 'E_PROTO_TRANSPORT_NOT_FOUND') {
            throw err;
          }
          throwProtoError(
            'E_PROTO_TRANSPORT_NOT_FOUND',
            err instanceof Error ? err.message : String(err)
          );
        }
      } else {
        const activeRecords = extensionRegistry.listFamilyExtensions(OCAP_EXTENSION_POINT_ID);
        const match = activeRecords.find(
          (rec) => rec.extension_id === input.transport_id && rec.status === 'ACTIVE'
        );
        if (match) {
          activeEpoch = match.active_epoch;
          activeManifest = match.manifest;
        }
      }

      if (activeEpoch === undefined || !activeManifest) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Transport "${input.transport_id}" is not ACTIVE in S14 ${OCAP_EXTENSION_POINT_ID}`
        );
      }

      const boundTransport = boundTransports.get(
        transportEpochKey(input.transport_id, activeEpoch)
      );
      if (!boundTransport) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Transport "${input.transport_id}" epoch ${activeEpoch} is not bound in S07`
        );
      }

      // Algebraic (major, minor, cap_vec) meet via S14::CheckExtensionCompatibility
      const clientSemverStr = `${input.client_version.major}.${input.client_version.minor}.${input.client_version.patch}`;
      const extSemver = parseSemver(boundTransport.manifest.semver);
      let compat;
      try {
        compat = extensionRegistry.CheckExtensionCompatibility(
          {
            manifest: boundTransport.manifest,
            host_contract_semver: clientSemverStr,
            previous_major_version: extSemver.major,
            capability_ceiling: [
              ...new Set([
                ...boundTransport.spec.supported_cap_vec,
                ...boundTransport.manifest.declared_capabilities,
              ]),
            ],
          },
          ctx
        );
      } catch (err) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          err instanceof Error ? err.message : String(err)
        );
      }

      if (!compat.compatible) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Algebraic version meet failed: ${compat.reason_code ?? 'incompatible'}`
        );
      }
      if (
        input.client_version.major !== boundTransport.spec.semver.major &&
        (!compat.requires_codec || boundTransport.manifest.codec_descriptor === null)
      ) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Major version mismatch (${input.client_version.major} vs ${boundTransport.spec.semver.major}) without CodecDescriptor`
        );
      }

      const transportCapSet = new Set(boundTransport.spec.supported_cap_vec);
      const effectiveCapSet = new Set<string>();
      for (const cap of input.client_cap_vec) {
        if (transportCapSet.has(cap)) {
          effectiveCapSet.add(cap);
        }
      }
      const effectiveCapVec = [...effectiveCapSet].sort(compareUtf16);
      if (effectiveCapVec.length === 0) {
        throwProtoError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          'Capability vector meet (client_cap_vec ∩ transport.supported_cap_vec) is empty'
        );
      }

      const negotiatedVersion: ProtocolSemver = {
        major: boundTransport.spec.semver.major,
        minor:
          input.client_version.major === boundTransport.spec.semver.major
            ? Math.min(input.client_version.minor, boundTransport.spec.semver.minor)
            : boundTransport.spec.semver.minor,
        patch:
          input.client_version.major === boundTransport.spec.semver.major
            ? Math.min(input.client_version.patch, boundTransport.spec.semver.patch)
            : boundTransport.spec.semver.patch,
      };

      const trunkBranch = hypergraphStore.getBranch('trunk');
      if (!trunkBranch) {
        throwProtoError('E_PROTO_SNAPSHOT_MISMATCH', 'Missing trunk branch in HypergraphStore');
      }
      const pinnedTxSnapshot = deepClone(trunkBranch.head_merkle_root);

      const maxAutonomyTier: AutonomyTier =
        options?.maxAutonomyTier ??
        (leafToken.actions.includes('OC-CAP-PROTO-ACT') ? 'A3' : 'A1');

      const rawExpiresTx =
        options?.sessionTtlTx !== undefined
          ? Math.min(leafToken.not_after_tx, input.eval_time_tx + options.sessionTtlTx)
          : leafToken.not_after_tx;
      const tokenMaxNs = leafToken.not_after_utc_ms * 1_000_000 + 999_999;
      const rawExpiresNs =
        options?.sessionTtlNs !== undefined
          ? Math.min(tokenMaxNs, input.eval_time_ns + options.sessionTtlNs)
          : tokenMaxNs;

      const sessionEntropy = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'cap-token',
        profile: 'OC-CANON-CBOR-v1',
        value: toCanonicalAstStrict(
          {
            client_principal_id: input.client_principal.id,
            transport_id: input.transport_id,
            epoch_id: activeEpoch,
            nonce: input.nonce,
            eval_time_tx: input.eval_time_tx,
            eval_time_ns: input.eval_time_ns,
            pinned_tx_snapshot: pinnedTxSnapshot,
          },
          'SessionEntropy'
        ),
      });
      const sessionId = deriveDeterministicSessionId(input.eval_time_ns, sessionEntropy);

      const responseBody: Omit<
        SessionHandshakeResponse,
        'server_proof_digest' | 'server_signature'
      > = {
        session_id: sessionId,
        protocol_family: OCAP_PROTOCOL_FAMILY,
        transport_id: input.transport_id,
        negotiated_version: negotiatedVersion,
        effective_cap_vec: effectiveCapVec,
        session_cap_token: deepClone(leafToken),
        effective_lattice_scope: deepClone(input.requested_lattice_scope),
        max_autonomy_tier: maxAutonomyTier,
        pinned_tx_snapshot: pinnedTxSnapshot,
        epoch_id: activeEpoch,
        expires_at_tx: rawExpiresTx,
        expires_at_ns: rawExpiresNs,
      };
      const serverProofDigest = computeServerProofDigest(responseBody);
      const serverSignature = signOcapDigest(serverProofDigest, serverIdentity);

      const handshakeResponse: SessionHandshakeResponse = {
        ...responseBody,
        server_proof_digest: serverProofDigest,
        server_signature: serverSignature,
      };

      const sessionRecord: OcapSessionRecord = {
        session_id: sessionId,
        protocol_family: OCAP_PROTOCOL_FAMILY,
        transport_id: input.transport_id,
        epoch_id: activeEpoch,
        client_principal: deepClone(input.client_principal),
        cap_token_chain: deepClone(input.cap_token_chain),
        session_cap_token: deepClone(leafToken),
        negotiated_version: negotiatedVersion,
        effective_cap_vec: effectiveCapVec,
        effective_lattice_scope: deepClone(input.requested_lattice_scope),
        max_autonomy_tier: maxAutonomyTier,
        pinned_tx_snapshot: pinnedTxSnapshot,
        opened_at_tx: input.eval_time_tx,
        opened_at_ns: input.eval_time_ns,
        expires_at_tx: rawExpiresTx,
        expires_at_ns: rawExpiresNs,
        closed: false,
        close_receipt: null,
        handshake_response: deepClone(handshakeResponse),
      };

      sessions.set(sessionId, sessionRecord);
      handshakeByKey.set(idemKey, {
        reqDigest: handshakeDigest,
        sessionId,
      });
      fallbackFrontier = deepClone(input.revocation_frontier);

      emitEvent({
        event_id: 'OC-EVT-PROTO-SESSION-OPENED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(handshakeResponse),
      });

      return handshakeResponse;
    },

    DelegateSessionCapability(
      input: DelegateSessionCapabilityRequest,
      ctx?: ContractExecutionContext
    ): CapabilityToken {
      if (!isPlainObject(input)) {
        throwProtoError('E_PROTO_DELEGATION_VIOLATION', 'Missing DelegateSessionCapabilityRequest');
      }

      const session = getActiveSessionOrThrow(
        input.session_id,
        input.eval_time_ns,
        input.eval_time_tx
      );

      if (
        !Number.isFinite(input.child_not_before_ns) ||
        !Number.isFinite(input.child_not_after_ns) ||
        !Number.isFinite(input.eval_time_ns) ||
        input.child_not_before_ns < 0 ||
        input.child_not_after_ns < input.child_not_before_ns ||
        input.eval_time_ns < 0
      ) {
        throwProtoError(
          'E_PROTO_DELEGATION_VIOLATION',
          'DelegateSessionCapability nanosecond bounds violate child_not_before_ns >= 0, child_not_after_ns >= child_not_before_ns, eval_time_ns >= 0'
        );
      }

      if (!Array.isArray(input.parent_chain) || input.parent_chain.length === 0) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', 'parent_chain must be non-empty');
      }

      const childNotBeforeUtcMs = Math.floor(input.child_not_before_ns / 1_000_000);
      const childNotAfterUtcMs = Math.floor(input.child_not_after_ns / 1_000_000);
      const nowUtcMs = Math.floor(input.eval_time_ns / 1_000_000);
      const rootKeySet = resolveRootKeySetOrThrow('E_PROTO_CAPABILITY_DENIED');

      const parentLeaf = input.parent_chain[input.parent_chain.length - 1];
      verifyProtoCapability({
        tokenChain: input.parent_chain,
        requiredAction: 'OC-CAP-PROTO-DELEGATE',
        requiredLatticeScope: parentLeaf.lattice_scope,
        requiredResourceScope: parentLeaf.resource_scope,
        rootKeySet,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.eval_time_tx,
        nowUtcMs,
        ctx,
        options,
      });

      if (!isLatticeScopeRefinedBy(input.attenuated_lattice_scope, session.effective_lattice_scope)) {
        throwProtoError(
          'E_PROTO_DELEGATION_VIOLATION',
          'attenuated_lattice_scope exceeds session effective_lattice_scope'
        );
      }

      try {
        return AttenuateCapability(
          {
            token_id: input.token_id,
            parent_chain: input.parent_chain,
            child_subject: input.delegate_principal,
            attenuated_actions: input.attenuated_actions,
            attenuated_lattice_scope: input.attenuated_lattice_scope,
            attenuated_resource_scope: input.attenuated_resource_scope,
            child_not_before_tx: input.child_not_before_tx,
            child_not_after_tx: input.child_not_after_tx,
            child_not_before_utc_ms: childNotBeforeUtcMs,
            child_not_after_utc_ms: childNotAfterUtcMs,
            child_max_delegation_depth: input.child_max_delegation_depth,
            revocation_epoch: input.revocation_epoch,
            nonce: input.nonce,
            issuer_signature: input.issuer_signature,
            root_key_set: rootKeySet,
            revocation_frontier: input.revocation_frontier,
            now_tx: input.eval_time_tx,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
      } catch (err) {
        if (err instanceof ContractError) {
          if (
            err.code === 'E_TCB_REVOCATION_STALE' ||
            err.code === 'E_TCB_REVOCATION_UNAVAILABLE'
          ) {
            throwProtoError('E_PROTO_REVOCATION_STALE', err.message, true);
          }
          throwProtoError('E_PROTO_DELEGATION_VIOLATION', err.message);
        }
        throwProtoError(
          'E_PROTO_DELEGATION_VIOLATION',
          err instanceof Error ? err.message : String(err)
        );
      }
    },

    CloseSession(
      input: CloseSessionRequest,
      ctx?: ContractExecutionContext
    ): SessionCloseReceipt {
      if (!isPlainObject(input)) {
        throwProtoError('E_PROTO_SESSION_NOT_FOUND', 'Missing CloseSessionRequest');
      }

      const session = sessions.get(input.session_id);
      if (!session) {
        throwProtoError(
          'E_PROTO_SESSION_NOT_FOUND',
          `Session "${input.session_id}" not found`
        );
      }

      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns, 'E_PROTO_CAPABILITY_DENIED');
      const evalTx = resolveEvalTxForSession(session, undefined, ctx);
      const anchors = resolveOcapTrustAnchors(options, fallbackRootKeySet, fallbackFrontier);
      const rootKeySet = resolveRootKeySetOrThrow('E_PROTO_CAPABILITY_DENIED');
      if (!anchors.revocationFrontier) {
        throwProtoError(
          'E_PROTO_REVOCATION_STALE',
          'RevocationFrontier required for CloseSession verification',
          true
        );
      }

      const tokenChain = resolveTokenChainForSession(input.cap_token, session);
      verifyProtoCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-SESSION-CLOSE',
        requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
        rootKeySet,
        revocationFrontier: anchors.revocationFrontier,
        nowTx: evalTx,
        nowUtcMs,
        ctx,
        options,
      });

      if (session.closed && session.close_receipt) {
        return deepClone(session.close_receipt);
      }

      const receipt: SessionCloseReceipt = {
        session_id: session.session_id,
        closed_at_tx: evalTx,
        closed_at_ns: input.eval_time_ns,
      };
      session.closed = true;
      session.close_receipt = deepClone(receipt);

      emitEvent({
        event_id: 'OC-EVT-PROTO-SESSION-CLOSED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(receipt),
      });

      return receipt;
    },

    ExecuteQuery(
      input: QueryVerbRequest,
      ctx?: ContractExecutionContext
    ): QueryVerbResponse {
      return executeQueryInternal(input, ctx);
    },

    SimulateBranchAction(
      input: SimulateBranchActionRequest,
      ctx?: ContractExecutionContext
    ): SimulateBranchActionResponse {
      return simulateBranchActionInternal(input, ctx);
    },

    ExecuteAct(
      input: ActVerbRequest,
      ctx?: ContractExecutionContext
    ): ActVerbResponse {
      return executeActInternal(input, ctx);
    },

    dispatchOcapWireBytes(bytes: Uint8Array, ctx?: ContractExecutionContext): Uint8Array {
      const req = decodeOcapFrame(bytes, OCAP_DEFAULT_MAX_FRAME_BYTES);
      if ('ok' in req) {
        throwProtoError('E_PROTO_VERSION_INCOMPATIBLE', 'Expected OCAP request frame');
      }

      let maxFrameBytes = OCAP_DEFAULT_MAX_FRAME_BYTES;
      const payloadSessionId =
        typeof req.payload.session_id === 'string' ? req.payload.session_id : null;
      if (payloadSessionId) {
        const s = sessions.get(payloadSessionId);
        if (s) {
          const bt = boundTransports.get(transportEpochKey(s.transport_id, s.epoch_id));
          if (bt) {
            maxFrameBytes = bt.spec.max_frame_bytes;
            if (bytes.byteLength > maxFrameBytes) {
              throwProtoError(
                'E_PROTO_VERSION_INCOMPATIBLE',
                `Inbound frame (${bytes.byteLength} bytes) exceeds transport max_frame_bytes (${maxFrameBytes})`
              );
            }
          }
        }
      }

      try {
        let resultPayload: Record<string, unknown>;
        let responseProofReceipts: ProofReceipt[] | undefined;

        switch (req.operation) {
          case 'BindProtocolTransport': {
            resultPayload = server.BindProtocolTransport(
              req.payload as unknown as BindProtocolTransportRequest,
              ctx
            ) as unknown as Record<string, unknown>;
            break;
          }
          case 'NegotiateSession': {
            resultPayload = server.NegotiateSession(
              req.payload as unknown as SessionHandshakeRequest,
              ctx
            ) as unknown as Record<string, unknown>;
            break;
          }
          case 'DelegateSessionCapability': {
            resultPayload = server.DelegateSessionCapability(
              req.payload as unknown as DelegateSessionCapabilityRequest,
              ctx
            ) as unknown as Record<string, unknown>;
            break;
          }
          case 'CloseSession': {
            resultPayload = server.CloseSession(
              req.payload as unknown as CloseSessionRequest,
              ctx
            ) as unknown as Record<string, unknown>;
            break;
          }
          case 'ExecuteQuery': {
            const qRes = executeQueryInternal(
              req.payload as unknown as QueryVerbRequest,
              ctx,
              req._preservedExtensions
            );
            resultPayload = qRes as unknown as Record<string, unknown>;
            responseProofReceipts = qRes.envelope.proof_receipts;
            break;
          }
          case 'SimulateBranchAction': {
            const sRes = simulateBranchActionInternal(
              req.payload as unknown as SimulateBranchActionRequest,
              ctx,
              req._preservedExtensions
            );
            resultPayload = sRes as unknown as Record<string, unknown>;
            responseProofReceipts = sRes.envelope.proof_receipts;
            break;
          }
          case 'ExecuteAct': {
            const aRes = executeActInternal(
              req.payload as unknown as ActVerbRequest,
              ctx,
              req._preservedExtensions
            );
            resultPayload = aRes as unknown as Record<string, unknown>;
            responseProofReceipts = aRes.envelope.proof_receipts;
            break;
          }
        }

        const respFrame: OcapWireResponseFrame = {
          protocol_family: OCAP_PROTOCOL_FAMILY,
          version: req.version,
          frame_id: req.frame_id,
          operation: req.operation,
          ok: true,
          payload: resultPayload,
          ...(responseProofReceipts && responseProofReceipts.length > 0
            ? { proof_receipts: responseProofReceipts }
            : {}),
          ...(req._preservedExtensions
            ? { _preservedExtensions: req._preservedExtensions }
            : {}),
        };
        return encodeOcapFrame(respFrame as OcapWireResponseFrame & Record<string, unknown>, maxFrameBytes);
      } catch (err) {
        const errCode = err instanceof ContractError ? err.code : 'E_PROTO_CAPABILITY_DENIED';
        const retryable = err instanceof ContractError ? err.retryable : false;
        const conflictBundle =
          err instanceof ConflictMergeError ? err.conflict_bundle : undefined;

        const errFrame: OcapWireResponseFrame = {
          protocol_family: OCAP_PROTOCOL_FAMILY,
          version: req.version,
          frame_id: req.frame_id,
          operation: req.operation,
          ok: false,
          error: {
            code: errCode,
            message: err instanceof Error ? err.message : String(err),
            retryable,
            ...(conflictBundle ? { conflict_bundle: conflictBundle } : {}),
          },
          ...(req._preservedExtensions
            ? { _preservedExtensions: req._preservedExtensions }
            : {}),
        };
        return encodeOcapFrame(errFrame as OcapWireResponseFrame & Record<string, unknown>, maxFrameBytes);
      }
    },

    getEvents(): readonly OcapProtocolEvent[] {
      return deepClone(events);
    },

    getSession(sessionId: SessionId): OcapSessionRecord | undefined {
      const s = sessions.get(sessionId);
      return s ? deepFreeze(deepClone(s)) : undefined;
    },

    getBoundTransport(transportId: string, epochId?: number): BoundTransportState | undefined {
      const targetEpoch = epochId ?? latestBoundEpochByTransportId.get(transportId);
      if (targetEpoch === undefined) return undefined;
      const bt = boundTransports.get(transportEpochKey(transportId, targetEpoch));
      return bt ? deepFreeze(deepClone(bt)) : undefined;
    },

    getActiveSessionCountForEpoch(transportId: string, epochId: number): number {
      let count = 0;
      for (const session of sessions.values()) {
        if (
          !session.closed &&
          session.transport_id === transportId &&
          session.epoch_id === epochId
        ) {
          count += 1;
        }
      }
      return count;
    },

    getHypergraphStore() {
      return hypergraphStore;
    },

    getLatticeResolver() {
      return options?.latticeResolver;
    },

    getFsmEngine() {
      return fsmEngine;
    },

    getExtensionRegistry() {
      return extensionRegistry;
    },

    getDualCompiler() {
      return dualCompiler;
    },
  };

  return server;
}
