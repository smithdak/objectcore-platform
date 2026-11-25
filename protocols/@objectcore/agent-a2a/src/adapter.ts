import {
  ComputeCanonicalDigest,
  contentDigestEquals
} from '@objectcore/crypto-proofs';
import type { RankedDecisionDirective } from '@objectcore/decision-contracts';
import { createDualCompiler, type DualCompiler } from '@objectcore/dual-compiler';
import { createExtensionRegistry, type ExtensionRegistry } from '@objectcore/extension-registry';
import { createFsmEngine, type FsmEngine } from '@objectcore/fsm-engine';
import type {
  BranchId,
  ConflictBundle,
  ConflictItem,
  LatticeCoord,
  ResolvedProjection,
  TransitionReceipt,
  TransitionSimulationResult,
  TxCommitHash,
  ValidWindow
} from '@objectcore/graph-contracts';
import {
  ConflictMergeError,
  createHypergraphStore,
  type HypergraphStore
} from '@objectcore/hypergraph-core';
import { createLatticeResolver, type LatticeResolver } from '@objectcore/lattice-core';
import {
  ContractError,
  type ActVerbRequest,
  type ActVerbResponse,
  type AgentSurfaceIR,
  type BindProtocolTransportRequest,
  type CloseSessionRequest,
  type ContractExecutionContext,
  type CrossSurfaceParityProof,
  type DelegateSessionCapabilityRequest,
  type DeterministicResponseEnvelope,
  type ProtocolRejectionPayload,
  type ProtocolSemver,
  type QueryVerbRequest,
  type QueryVerbResponse,
  type SessionCloseReceipt,
  type SessionHandshakeRequest,
  type SessionHandshakeResponse,
  type SessionId,
  type SimulateBranchActionRequest,
  type SimulateBranchActionResponse,
  type TransportBindingReceipt
} from '@objectcore/protocol-contracts';
import type {
  AutonomyTier,
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  RevocationFrontier,
  RootKeySet
} from '@objectcore/tcb-contracts';
import { createTcbKernelService, type TcbKernelService } from '@objectcore/tcb-kernel';
import { projectAgentCard } from './agent-card.js';
import {
  authorizeProtocolCapability,
  expandCoordToLatticeScope,
  getErrorCode,
  intersectStringArraysSorted,
  mapTcbErrorToProto,
  meetLatticeScopes,
  resolveCapChain,
  resolveProtocolTrustAnchors,
  throwProtoError,
  verifyProtocolSignature
} from './auth.js';
import {
  buildSignedResponseEnvelope,
  compareUtf16,
  computeHandshakeRequestDigest,
  computeHandshakeResponseDigest,
  computeTaskReceiptDigest,
  createDefaultA2aResponderIdentity,
  deriveDeterministicSessionId,
  GENESIS_TX_SNAPSHOT_HASH,
  nsToUtcMsFloor,
  signA2aDigest,
  toCanonicalAst,
  verifyAgentCard,
  verifyDeterministicResponseEnvelope
} from './canonical.js';
import type {
  A2aAgentCard,
  A2aAgentCardVerificationResult,
  A2aProtocolAdapter,
  A2aProtocolAdapterOptions,
  A2aProtocolErrorCode,
  A2aProtocolEvent,
  A2aSessionRecord,
  A2aTaskDelegationRequest,
  A2aTaskReceipt,
  BoundTransportRecord,
  EnvelopeVerificationResult,
  ProjectAgentCardInput,
  VerifyEnvelopeOptions
} from './types.js';

const AUTONOMY_ORDER: Record<AutonomyTier, number> = {
  A0: 0,
  A1: 1,
  A2: 2,
  A3: 3,
  A4: 4
};

function minAutonomyTier(a: AutonomyTier, b: AutonomyTier): AutonomyTier {
  return AUTONOMY_ORDER[a] <= AUTONOMY_ORDER[b] ? a : b;
}

function getDefaultMaxAutonomyTier(principal: PrincipalId, cap?: AutonomyTier): AutonomyTier {
  const base: AutonomyTier =
    principal.principal_class === 'HUMAN_ROOT'
      ? 'A3'
      : principal.principal_class === 'SYSTEM_KERNEL'
        ? 'A2'
        : 'A2';
  return cap ? minAutonomyTier(base, cap) : base;
}

function makeDefaultDirective(params: {
  projection: ResolvedProjection;
  responderPrincipal: PrincipalId;
  responderPrivateKey: string;
}): RankedDecisionDirective {
  const directiveBody = {
    directive_id: `dir-${params.projection.tx_commit_hash.digest_hex.slice(0, 16)}`,
    tx_commit_hash: params.projection.tx_commit_hash,
    target_coord: params.projection.target_coord,
    selected_action_id: 'a2a.observe',
    ranked_candidates: [],
    fallback_action_id: 'a2a.observe',
    effective_autonomy_tier: 'A2' as AutonomyTier,
    requires_human_signoff: false,
    seed_digest: params.projection.projection_digest,
    causal_trace_digest: params.projection.projection_digest,
    engine_principal: params.responderPrincipal
  };
  const directive_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(directiveBody)
  });
  const engine_signature = signA2aDigest(
    directive_digest,
    params.responderPrincipal,
    params.responderPrivateKey
  );
  return {
    ...directiveBody,
    directive_digest,
    engine_signature
  };
}

/**
 * Instantiates the S07 Agent-to-Agent (A2A) protocol adapter implementing
 * OC-CTR-PROTO-001, OC-CTR-PROTO-002, signed Agent Card projection, and
 * proof-carrying multi-hop task delegation.
 */
export function createA2aProtocolAdapter(
  options: A2aProtocolAdapterOptions = {}
): A2aProtocolAdapter {
  const defaultIdentity =
    options.responderPrincipal && options.responderPrivateKey
      ? undefined
      : createDefaultA2aResponderIdentity();

  const responderPrincipal = options.responderPrincipal ?? defaultIdentity!.principal;
  const responderPrivateKey = options.responderPrivateKey ?? defaultIdentity!.privateKeyHex;

  const tcbKernel: TcbKernelService = options.tcbKernel ?? createTcbKernelService();
  const hypergraphStore: HypergraphStore =
    options.hypergraphStore ??
    createHypergraphStore({
      rootKeySet: options.rootKeySet,
      revocationFrontier: options.revocationFrontier,
      getRootKeySet: options.getRootKeySet,
      getRevocationFrontier: options.getRevocationFrontier,
      resolveTokenChain: options.resolveTokenChain,
      getAxisAncestors: options.getAxisAncestors,
      requireTcbVerification: false
    });
  const externalLatticeResolver = options.latticeResolver;
  const fsmEngine: FsmEngine =
    options.fsmEngine ??
    createFsmEngine({
      hypergraphStore,
      requireTcbVerification: false
    });
  const extensionRegistry: ExtensionRegistry =
    options.extensionRegistry ?? createExtensionRegistry();
  const dualCompiler: DualCompiler =
    options.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      extensionRegistry,
      verifierPrivateKey: responderPrivateKey,
      compilerPrincipal: responderPrincipal,
      compilerPrivateKey: responderPrivateKey,
      requireTcbVerification: false
    });

  const events: A2aProtocolEvent[] = [];
  const transportsById = new Map<string, Map<number, BoundTransportRecord>>();
  const latestTransportEpoch = new Map<string, number>();
  const sessions = new Map<SessionId, A2aSessionRecord>();
  const delegatedChainByDigest = new Map<string, CapabilityToken[]>();
  const usedHandshakeNonces = new Set<string>();
  const consumedQuorumNonces: ContentDigest[] = [];
  const emittedAgentCards: A2aAgentCard[] = [];
  const emittedTaskReceipts: A2aTaskReceipt[] = [];

  if (options.initialTransports) {
    for (const rec of options.initialTransports) {
      let epochMap = transportsById.get(rec.transport_id);
      if (!epochMap) {
        epochMap = new Map();
        transportsById.set(rec.transport_id, epochMap);
      }
      epochMap.set(rec.epoch_id, rec);
      latestTransportEpoch.set(rec.transport_id, rec.epoch_id);
    }
  }

  function resolveProtocolCapChain(capToken: CapabilityToken): CapabilityToken[] {
    if (options.resolveTokenChain) {
      const resolved = options.resolveTokenChain(capToken);
      if (resolved.length > 0) return [...resolved];
    }
    const cached = delegatedChainByDigest.get(capToken.token_digest.digest_hex);
    if (cached && cached.length > 0) {
      return [...cached];
    }
    return [capToken];
  }

  function emit(event: A2aProtocolEvent): void {
    events.push(event);
    options.onEvent?.(event);
  }

  function getBranchHeadHash(branchId: BranchId): TxCommitHash {
    const branch = hypergraphStore.getBranch(branchId);
    if (branch) {
      return branch.head_merkle_root;
    }
    return options.initialTxSnapshotHash ?? GENESIS_TX_SNAPSHOT_HASH;
  }

  function getActiveSessionOrThrow(
    sessionId: SessionId,
    evalTimeNs: number,
    evalTimeTx?: number
  ): A2aSessionRecord {
    const session = sessions.get(sessionId);
    if (!session || session.closed) {
      throwProtoError('E_PROTO_SESSION_NOT_FOUND', `Session ${sessionId} not found or closed`);
    }
    if (!Number.isFinite(evalTimeNs) || evalTimeNs < 0) {
      throwProtoError('E_PROTO_SESSION_EXPIRED', 'Invalid negative or non-finite eval_time_ns');
    }
    if (evalTimeNs > session.expires_at_ns) {
      throwProtoError(
        'E_PROTO_SESSION_EXPIRED',
        `Session ${sessionId} expired at ns=${session.expires_at_ns}, eval_time_ns=${evalTimeNs}`
      );
    }
    if (evalTimeTx !== undefined && evalTimeTx > session.expires_at_tx) {
      throwProtoError(
        'E_PROTO_SESSION_EXPIRED',
        `Session ${sessionId} expired at tx=${session.expires_at_tx}, eval_time_tx=${evalTimeTx}`
      );
    }
    return session;
  }

  function resolveEffectiveProjectionForBranch(params: {
    branchId: BranchId;
    txTime: number | 'LATEST';
    validTimeNs: number;
    targetCoord: LatticeCoord;
    entityIds: string[];
    evalTimeNs: number;
    capToken: CapabilityToken;
  }): { projection: ResolvedProjection; graphTxHash: TxCommitHash } {
    const s02Cap = options.s02CapToken ?? params.capToken;
    const queryResult = hypergraphStore.QueryAt({
      branch_id: params.branchId,
      tx_time: params.txTime,
      valid_time_ns: params.validTimeNs,
      lattice_coord: params.targetCoord,
      pattern: {
        entity_ids: params.entityIds,
        include_inherited_lattice: true
      },
      eval_time_ns: params.evalTimeNs,
      cap_token: s02Cap
    });

    let resolver: LatticeResolver;
    if (externalLatticeResolver) {
      resolver = externalLatticeResolver;
      resolver.registerBranch(params.branchId, null, 0);
      if (queryResult.nodes.length > 0) {
        resolver.ingestNodes(params.branchId, queryResult.nodes);
      }
      if (queryResult.edges.length > 0) {
        resolver.ingestEdges(params.branchId, queryResult.edges);
      }
    } else {
      resolver = createLatticeResolver({
        initialNodes: queryResult.nodes,
        initialEdges: queryResult.edges,
        branches: [{ branchId: params.branchId, parentBranchId: null, baseTxSeq: 0 }]
      });
    }

    const resolved = resolver.ResolveEffectiveGraph({
      branch_id: params.branchId,
      tx_time: params.txTime,
      valid_time_ns: params.validTimeNs,
      target_coord: params.targetCoord,
      entity_ids: params.entityIds,
      merge_strategy: 'FIELD_LEVEL_OVERLAY',
      resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
      axis_priority: ['B', 'R', 'L', 'C'],
      eval_time_ns: params.evalTimeNs,
      cap_token: s02Cap
    });

    const projection: ResolvedProjection = {
      ...resolved,
      tx_commit_hash: queryResult.tx_commit_hash
    };

    return { projection, graphTxHash: queryResult.tx_commit_hash };
  }

  function compileSurfaceForBranch(params: {
    branchId: BranchId;
    txTime: number | 'LATEST';
    validTimeNs: number;
    targetCoord: LatticeCoord;
    entityIds: string[];
    surfaceRoute: string | null;
    evalTimeNs: number;
    capToken: CapabilityToken;
  }): {
    projection: ResolvedProjection;
    agentSurface: AgentSurfaceIR;
    directive: RankedDecisionDirective;
  } {
    const { projection } = resolveEffectiveProjectionForBranch(params);
    const directive = options.getDirective
      ? options.getDirective({
          branch_id: params.branchId,
          lattice_coord: params.targetCoord,
          projection,
          surface_route: params.surfaceRoute,
          eval_time_ns: params.evalTimeNs
        })
      : makeDefaultDirective({
          projection,
          responderPrincipal,
          responderPrivateKey
        });

    const s06Cap = options.s06CapToken ?? params.capToken;
    const agentSurface = dualCompiler.CompileAgentSurface({
      projection,
      directive,
      canonical_profile: options.canonicalProfile ?? 'OC-CANON-JSON-v1',
      compiler_plugin_id: options.compilerPluginId ?? null,
      eval_time_ns: params.evalTimeNs,
      cap_token: s06Cap
    });

    return { projection, agentSurface, directive };
  }

  function emitActRejection(
    sessionId: SessionId,
    errorCode: A2aProtocolErrorCode,
    expectedTxSnapshotHash: TxCommitHash,
    conflictBundle: ConflictBundle | null,
    message: string
  ): never {
    const payload: ProtocolRejectionPayload = {
      session_id: sessionId,
      error_code: errorCode,
      expected_tx_snapshot_hash: expectedTxSnapshotHash,
      conflict_bundle: conflictBundle
    };
    emit({
      event_id: 'OC-EVT-PROTO-ACT-REJECTED',
      emission_guarantee: 'exactly-once-ledger',
      payload
    });
    throw new ContractError(errorCode, message);
  }

  const adapter: A2aProtocolAdapter = {
    BindProtocolTransport(
      input: BindProtocolTransportRequest,
      _ctx?: ContractExecutionContext
    ): TransportBindingReceipt {
      if (!Number.isFinite(input.eval_time_ns) || input.eval_time_ns < 0) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Invalid eval_time_ns in BindProtocolTransport');
      }
      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);
      const tokenChain = resolveCapChain(input.cap_token, input.cap_token_chain, options);

      authorizeProtocolCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-TRANSPORT-REGISTER',
        requiredLatticeScope: input.cap_token.lattice_scope,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs,
        options
      });

      if (input.spec.extension_point_id !== 'OC-REG-PROTOCOL-TRANSPORT') {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Invalid extension_point_id ${input.spec.extension_point_id}; expected OC-REG-PROTOCOL-TRANSPORT`
        );
      }

      if (
        input.registration_receipt.family !== 'OC-REG-PROTOCOL-TRANSPORT' ||
        input.registration_receipt.extension_id !== input.spec.transport_id ||
        !contentDigestEquals(input.registration_receipt.manifest_digest, input.spec.manifest_digest)
      ) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Registration receipt mismatch for transport ${input.spec.transport_id}`
        );
      }

      let resolvedRecord;
      try {
        const s14Chain = options.s14CapTokenChain ?? tokenChain;
        resolvedRecord = extensionRegistry.ResolveActiveExtension({
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          extension_id: input.spec.transport_id,
          requested_epoch: input.registration_receipt.epoch_id,
          now_tx: input.now_tx,
          now_utc_ms: nowUtcMs,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          cap_token_chain: s14Chain
        });
      } catch (err) {
        if (getErrorCode(err) === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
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
        resolvedRecord.status !== 'ACTIVE' ||
        !contentDigestEquals(resolvedRecord.manifest_digest, input.spec.manifest_digest)
      ) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Transport ${input.spec.transport_id} epoch ${input.registration_receipt.epoch_id} is not ACTIVE or manifest_digest mismatches`
        );
      }

      verifyProtocolSignature({
        digest: input.spec.manifest_digest,
        signature: input.spec.author_signature,
        signer: resolvedRecord.manifest.author_principal,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowUtcMs,
        options
      });

      const receipt: TransportBindingReceipt = {
        transport_id: input.spec.transport_id,
        epoch_id: resolvedRecord.active_epoch,
        extension_digest: resolvedRecord.manifest_digest,
        bound_at_tx: input.now_tx
      };

      let epochMap = transportsById.get(input.spec.transport_id);
      if (!epochMap) {
        epochMap = new Map();
        transportsById.set(input.spec.transport_id, epochMap);
      }
      epochMap.set(resolvedRecord.active_epoch, {
        transport_id: input.spec.transport_id,
        epoch_id: resolvedRecord.active_epoch,
        spec: input.spec,
        registration_receipt: input.registration_receipt,
        author_principal: resolvedRecord.manifest.author_principal,
        extension_digest: resolvedRecord.manifest_digest,
        bound_at_tx: input.now_tx
      });
      latestTransportEpoch.set(input.spec.transport_id, resolvedRecord.active_epoch);

      emit({
        event_id: 'OC-EVT-PROTO-TRANSPORT-BOUND',
        emission_guarantee: 'exactly-once-ledger',
        payload: receipt
      });

      return receipt;
    },

    NegotiateSession(
      input: SessionHandshakeRequest,
      _ctx?: ContractExecutionContext
    ): SessionHandshakeResponse {
      if (!Number.isFinite(input.eval_time_ns) || input.eval_time_ns < 0) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Invalid eval_time_ns in NegotiateSession');
      }
      if (!Number.isFinite(input.eval_time_tx) || input.eval_time_tx < 0) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Invalid eval_time_tx in NegotiateSession');
      }
      if (!input.nonce || usedHandshakeNonces.has(input.nonce)) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', `Invalid or replayed handshake nonce ${input.nonce}`);
      }
      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);

      // 1. Verify client signature over canonical handshake request body
      const { client_signature: _sig, ...requestBody } = input;
      const requestDigest = computeHandshakeRequestDigest(requestBody);
      verifyProtocolSignature({
        digest: requestDigest,
        signature: input.client_signature,
        signer: input.client_principal,
        revocationFrontier: input.revocation_frontier,
        nowUtcMs,
        options
      });

      // 2. Verify CapabilityToken chain & fresh RevocationFrontier
      const capRes = authorizeProtocolCapability({
        tokenChain: input.cap_token_chain,
        requiredAction: 'OC-CAP-PROTO-SESSION-OPEN',
        requiredLatticeScope: input.requested_lattice_scope,
        requiredResourceScope: input.requested_resource_scope,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.eval_time_tx,
        nowUtcMs,
        options
      });

      const leafToken = input.cap_token_chain[input.cap_token_chain.length - 1];
      if (leafToken.subject.id !== input.client_principal.id) {
        throwProtoError(
          'E_PROTO_SIGNATURE_INVALID',
          `Handshake client_principal ${input.client_principal.id} does not match leaf token subject ${leafToken.subject.id}`
        );
      }

      // 3. Resolve bound transport & check S14 active / PHASE_2_DUAL_EPOCH_DRAIN epoch
      const epochMap = transportsById.get(input.transport_id);
      const latestEpoch = latestTransportEpoch.get(input.transport_id);
      if (!epochMap || latestEpoch === undefined) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Protocol transport ${input.transport_id} is not bound`
        );
      }

      let activeEpoch = latestEpoch;
      let activeRecord = epochMap.get(activeEpoch);
      if (!activeRecord) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Bound transport ${input.transport_id} missing epoch ${activeEpoch}`
        );
      }

      // Check S14 hot-swap state if active (INV-PROTO-008: new sessions pin new_epoch during PHASE_2_DUAL_EPOCH_DRAIN)
      const anchors = resolveProtocolTrustAnchors(options, input.revocation_frontier);
      const swapId = options.getHotSwapIdForTransport?.(input.transport_id);
      if (swapId && anchors.rootKeySet) {
        try {
          const s14Chain = options.s14CapTokenChain ?? input.cap_token_chain;
          const swapState = extensionRegistry.GetHotSwapState({
            swap_id: swapId,
            now_tx: input.eval_time_tx,
            now_utc_ms: nowUtcMs,
            root_key_set: anchors.rootKeySet,
            revocation_frontier: input.revocation_frontier,
            cap_token_chain: s14Chain
          });
          if (swapState.phase === 'PHASE_2_DUAL_EPOCH_DRAIN') {
            const candidateBound = epochMap.get(swapState.new_epoch);
            if (candidateBound) {
              activeEpoch = swapState.new_epoch;
              activeRecord = candidateBound;
            }
          }
        } catch {
          // If hot-swap state cannot be read with provided tokens, check active extension below
        }
      }

      if (activeRecord.spec.protocol_family !== input.protocol_family) {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Transport ${input.transport_id} is bound to ${activeRecord.spec.protocol_family}, not ${input.protocol_family}`
        );
      }

      // Verify S14 extension status if registered in extensionRegistry
      let codecDescriptor = null;
      if (anchors.rootKeySet) {
        try {
          const s14Chain = options.s14CapTokenChain ?? input.cap_token_chain;
          const ext = extensionRegistry.ResolveActiveExtension({
            family: 'OC-REG-PROTOCOL-TRANSPORT',
            extension_id: input.transport_id,
            requested_epoch: activeEpoch,
            now_tx: input.eval_time_tx,
            now_utc_ms: nowUtcMs,
            root_key_set: anchors.rootKeySet,
            revocation_frontier: input.revocation_frontier,
            cap_token_chain: s14Chain
          });
          if (ext.status !== 'ACTIVE' && ext.status !== 'DRAINING') {
            throwProtoError(
              'E_PROTO_TRANSPORT_NOT_FOUND',
              `Transport ${input.transport_id} status is ${ext.status}`
            );
          }
          codecDescriptor = ext.manifest.codec_descriptor;
        } catch (err) {
          if (getErrorCode(err)?.startsWith('E_PROTO_')) {
            throw err;
          }
          // Allow pre-seeded initialTransports when extensionRegistry has no entry
          if (!options.initialTransports?.some((t) => t.transport_id === input.transport_id)) {
            throwProtoError(
              'E_PROTO_TRANSPORT_NOT_FOUND',
              err instanceof Error ? err.message : String(err)
            );
          }
        }
      }

      // 4. Algebraic (major, minor, cap_vec) meet
      const serverVersion = activeRecord.spec.semver;
      if (input.client_version.major !== serverVersion.major) {
        const canBridge =
          codecDescriptor !== null &&
          codecDescriptor.bidirectional &&
          ((codecDescriptor.from_major === input.client_version.major &&
            codecDescriptor.to_major === serverVersion.major) ||
            (codecDescriptor.to_major === input.client_version.major &&
              codecDescriptor.from_major === serverVersion.major));
        if (!canBridge) {
          throwProtoError(
            'E_PROTO_VERSION_INCOMPATIBLE',
            `Major version mismatch: client=${input.client_version.major}, server=${serverVersion.major}`
          );
        }
      }

      const negotiatedVersion: ProtocolSemver = {
        major: serverVersion.major,
        minor: Math.min(input.client_version.minor, serverVersion.minor),
        patch: Math.min(input.client_version.patch, serverVersion.patch)
      };

      const transportCapIntersection = intersectStringArraysSorted(
        input.client_cap_vec,
        activeRecord.spec.supported_cap_vec
      );
      const effectiveCapVec = intersectStringArraysSorted(
        transportCapIntersection,
        capRes.effective_actions
      );

      // 5. Snapshot, lattice scope, autonomy tier & dual-clock expiry pinning
      const effectiveLatticeScope = meetLatticeScopes(
        input.requested_lattice_scope,
        leafToken.lattice_scope
      );
      const maxAutonomyTier = getDefaultMaxAutonomyTier(
        capRes.leaf_subject,
        options.maxAutonomyTier
      );
      const pinnedTxSnapshot = getBranchHeadHash('trunk');
      const expiresAtTx = Math.min(...input.cap_token_chain.map((t) => t.not_after_tx));
      const expiresAtNs =
        Math.min(...input.cap_token_chain.map((t) => t.not_after_utc_ms)) * 1_000_000;

      const sessionId = deriveDeterministicSessionId({
        transport_id: input.transport_id,
        client_principal_id: input.client_principal.id,
        nonce: input.nonce,
        eval_time_tx: input.eval_time_tx,
        eval_time_ns: input.eval_time_ns
      });

      const responseBody: Omit<
        SessionHandshakeResponse,
        'server_proof_digest' | 'server_signature'
      > = {
        session_id: sessionId,
        protocol_family: input.protocol_family,
        transport_id: input.transport_id,
        negotiated_version: negotiatedVersion,
        effective_cap_vec: effectiveCapVec,
        session_cap_token: leafToken,
        effective_lattice_scope: effectiveLatticeScope,
        max_autonomy_tier: maxAutonomyTier,
        pinned_tx_snapshot: pinnedTxSnapshot,
        epoch_id: activeEpoch,
        expires_at_tx: expiresAtTx,
        expires_at_ns: expiresAtNs
      };

      const serverProofDigest = computeHandshakeResponseDigest(responseBody);
      const serverSignature = signA2aDigest(
        serverProofDigest,
        responderPrincipal,
        responderPrivateKey
      );

      const response: SessionHandshakeResponse = {
        ...responseBody,
        server_proof_digest: serverProofDigest,
        server_signature: serverSignature
      };

      usedHandshakeNonces.add(input.nonce);
      sessions.set(sessionId, {
        session_id: sessionId,
        protocol_family: input.protocol_family,
        transport_id: input.transport_id,
        epoch_id: activeEpoch,
        client_principal: input.client_principal,
        negotiated_version: negotiatedVersion,
        effective_cap_vec: effectiveCapVec,
        session_cap_token: leafToken,
        effective_lattice_scope: effectiveLatticeScope,
        effective_resource_scope: input.requested_resource_scope,
        max_autonomy_tier: maxAutonomyTier,
        pinned_tx_snapshot: pinnedTxSnapshot,
        expires_at_tx: expiresAtTx,
        expires_at_ns: expiresAtNs,
        closed: false,
        closed_at_tx: null,
        closed_at_ns: null,
        delegated_tokens: []
      });

      emit({
        event_id: 'OC-EVT-PROTO-SESSION-OPENED',
        emission_guarantee: 'exactly-once-ledger',
        payload: response
      });

      return response;
    },

    DelegateSessionCapability(
      input: DelegateSessionCapabilityRequest,
      ctx?: ContractExecutionContext
    ): CapabilityToken {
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
          'Invalid nanosecond delegation bounds in DelegateSessionCapabilityRequest'
        );
      }

      if (input.parent_chain.length === 0) {
        throwProtoError('E_PROTO_DELEGATION_VIOLATION', 'parent_chain must be non-empty');
      }

      const childNotBeforeUtcMs = nsToUtcMsFloor(input.child_not_before_ns);
      const childNotAfterUtcMs = nsToUtcMsFloor(input.child_not_after_ns);
      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);
      const parentLeaf = input.parent_chain[input.parent_chain.length - 1];

      // Verify caller holds OC-CAP-PROTO-DELEGATE on parent_chain
      authorizeProtocolCapability({
        tokenChain: input.parent_chain,
        requiredAction: 'OC-CAP-PROTO-DELEGATE',
        requiredLatticeScope: parentLeaf.lattice_scope,
        requiredResourceScope: parentLeaf.resource_scope,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.eval_time_tx,
        nowUtcMs,
        options
      });

      const anchors = resolveProtocolTrustAnchors(options, input.revocation_frontier);
      if (!anchors.rootKeySet) {
        throwProtoError(
          'E_PROTO_DELEGATION_VIOLATION',
          'Missing RootKeySet for S01 AttenuateCapability'
        );
      }

      try {
        const childToken = tcbKernel.AttenuateCapability(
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
            root_key_set: anchors.rootKeySet,
            revocation_frontier: input.revocation_frontier,
            now_tx: input.eval_time_tx,
            now_utc_ms: nowUtcMs
          },
          ctx
        );

        session.delegated_tokens.push(childToken);
        delegatedChainByDigest.set(childToken.token_digest.digest_hex, [
          ...input.parent_chain,
          childToken
        ]);
        return childToken;
      } catch (err) {
        if (getErrorCode(err)?.startsWith('E_PROTO_')) {
          throw err;
        }
        throwProtoError(
          mapTcbErrorToProto(err, 'delegation'),
          err instanceof Error ? err.message : String(err)
        );
      }
    },

    CloseSession(
      input: CloseSessionRequest,
      _ctx?: ContractExecutionContext
    ): SessionCloseReceipt {
      const session = sessions.get(input.session_id);
      if (!session || session.closed) {
        throwProtoError(
          'E_PROTO_SESSION_NOT_FOUND',
          `Session ${input.session_id} not found or already closed`
        );
      }
      if (!Number.isFinite(input.eval_time_ns) || input.eval_time_ns < 0) {
        throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Invalid eval_time_ns in CloseSession');
      }

      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);
      const tokenChain = resolveProtocolCapChain(input.cap_token);
      const anchors = resolveProtocolTrustAnchors(options);
      const evalTx = anchors.revocationFrontier?.issued_at_tx ?? input.cap_token.not_before_tx;

      authorizeProtocolCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-SESSION-CLOSE',
        requiredLatticeScope: input.cap_token.lattice_scope,
        requiredResourceScope: input.cap_token.resource_scope,
        nowTx: evalTx,
        nowUtcMs,
        options
      });

      session.closed = true;
      session.closed_at_tx = evalTx;
      session.closed_at_ns = input.eval_time_ns;

      const receipt: SessionCloseReceipt = {
        session_id: input.session_id,
        closed_at_tx: evalTx,
        closed_at_ns: input.eval_time_ns
      };

      emit({
        event_id: 'OC-EVT-PROTO-SESSION-CLOSED',
        emission_guarantee: 'exactly-once-ledger',
        payload: receipt
      });

      return receipt;
    },

    ExecuteQuery(
      input: QueryVerbRequest,
      _ctx?: ContractExecutionContext
    ): QueryVerbResponse {
      const evalTx =
        typeof input.tx_time === 'number'
          ? input.tx_time
          : input.revocation_frontier.issued_at_tx;
      const session = getActiveSessionOrThrow(input.session_id, input.eval_time_ns, evalTx);

      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);
      const tokenChain = resolveProtocolCapChain(input.cap_token);

      authorizeProtocolCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-QUERY',
        requiredLatticeScope: expandCoordToLatticeScope(input.lattice_coord, input.cap_token, options),
        revocationFrontier: input.revocation_frontier,
        nowTx: evalTx,
        nowUtcMs,
        options
      });

      if (!session.effective_cap_vec.includes('OC-CAP-PROTO-QUERY')) {
        throwProtoError(
          'E_PROTO_CAPABILITY_DENIED',
          `Session ${input.session_id} negotiated cap_vec does not include OC-CAP-PROTO-QUERY`
        );
      }

      const { projection, agentSurface, directive } = compileSurfaceForBranch({
        branchId: input.branch_id,
        txTime: input.tx_time,
        validTimeNs: input.valid_time_ns,
        targetCoord: input.lattice_coord,
        entityIds: input.entity_ids,
        surfaceRoute: input.surface_route,
        evalTimeNs: input.eval_time_ns,
        capToken: input.cap_token
      });

      const agentSurfaces: AgentSurfaceIR[] = [agentSurface];
      const parityProofs: CrossSurfaceParityProof[] = [];
      const proofReceipts = [];

      if (input.include_parity_proof) {
        const s06Cap = options.s06CapToken ?? input.cap_token;
        try {
          const humanIr = dualCompiler.CompileHumanSurface({
            projection,
            directive,
            conformance_level: options.conformanceLevel ?? 'WCAG_22_AA',
            compiler_plugin_id: null,
            eval_time_ns: input.eval_time_ns,
            cap_token: s06Cap
          });
          const paritySig = signA2aDigest(
            agentSurface.agent_ir_digest,
            responderPrincipal,
            responderPrivateKey
          );
          const parityProof = dualCompiler.VerifyCrossSurfaceParity({
            human_ir: humanIr,
            agent_ir: agentSurface,
            proposer_principal_id: session.client_principal.id,
            verifier_principal: responderPrincipal,
            verifier_signature: paritySig,
            eval_tx: evalTx,
            eval_time_ns: input.eval_time_ns,
            cap_token: s06Cap
          });
          if (
            !parityProof.claim_bijection_verified ||
            !parityProof.affordance_bijection_verified ||
            !parityProof.policy_parity_verified
          ) {
            throwProtoError(
              'E_PROTO_SURFACE_PARITY_FAILED',
              'Cross-surface parity bijection check returned false'
            );
          }
          parityProofs.push(parityProof);
          proofReceipts.push(parityProof.parity_receipt);
        } catch (err) {
          if (getErrorCode(err)?.startsWith('E_PROTO_')) {
            throw err;
          }
          throwProtoError(
            'E_PROTO_SURFACE_PARITY_FAILED',
            err instanceof Error ? err.message : String(err)
          );
        }
      }

      const validWindow: ValidWindow = {
        valid_from_ns: input.valid_time_ns,
        valid_to_ns: input.valid_time_ns + 1
      };

      const envelope = buildSignedResponseEnvelope({
        session_id: input.session_id,
        verb: 'QUERY',
        tx_snapshot_hash: projection.tx_commit_hash,
        valid_time_window: validWindow,
        lattice_coord: input.lattice_coord,
        payload: {
          agent_surfaces: agentSurfaces,
          parity_proofs: parityProofs,
          surface_route: input.surface_route
        },
        proof_receipts: proofReceipts,
        parity_proof_digest: parityProofs[0]?.proof_digest ?? null,
        responder_principal: responderPrincipal,
        responder_private_key: responderPrivateKey
      });

      return {
        envelope,
        agent_surfaces: agentSurfaces,
        parity_proofs: parityProofs
      };
    },

    SimulateBranchAction(
      input: SimulateBranchActionRequest,
      ctx?: ContractExecutionContext
    ): SimulateBranchActionResponse {
      const evalTx = input.revocation_frontier.issued_at_tx;
      const session = getActiveSessionOrThrow(input.session_id, input.eval_time_ns, evalTx);

      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);
      const tokenChain = resolveProtocolCapChain(input.cap_token);

      authorizeProtocolCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-SIMULATE',
        requiredLatticeScope: expandCoordToLatticeScope(input.lattice_coord, input.cap_token, options),
        revocationFrontier: input.revocation_frontier,
        nowTx: evalTx,
        nowUtcMs,
        options
      });

      if (!session.effective_cap_vec.includes('OC-CAP-PROTO-SIMULATE')) {
        throwProtoError(
          'E_PROTO_CAPABILITY_DENIED',
          `Session ${input.session_id} negotiated cap_vec does not include OC-CAP-PROTO-SIMULATE`
        );
      }

      const s02Cap = options.s02CapToken ?? input.cap_token;
      const speculativeBranch = hypergraphStore.ForkBranch({
        parent_branch_id: input.base_branch_id,
        base_tx_time: 'LATEST',
        valid_window_scope: input.valid_window_scope,
        lattice_scope: input.lattice_coord,
        request_nonce: input.request_nonce,
        eval_time_ns: input.eval_time_ns,
        cap_token: s02Cap
      });

      const predictedConflicts: ConflictItem[] = [];
      let appendFailedOverlap = false;

      if (input.proposed_nodes.length > 0 || input.proposed_edges.length > 0) {
        try {
          hypergraphStore.AppendAssertion({
            branch_id: speculativeBranch.branch_id,
            nodes: input.proposed_nodes,
            edges: input.proposed_edges,
            valid_window: input.valid_window_scope,
            lattice_coord: input.lattice_coord,
            overlap_policy: 'STRICT_REJECT',
            request_nonce: `${input.request_nonce}:append`,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02Cap
          });
        } catch (err) {
          if (getErrorCode(err) === 'E_GRAPH_TEMPORAL_OVERLAP') {
            appendFailedOverlap = true;
            const entityId =
              input.proposed_nodes[0]?.node_id ??
              input.proposed_edges[0]?.edge_id ??
              'unknown-entity';
            const conflictHash = ComputeCanonicalDigest({
              alg: 'blake3-256',
              domain: 'branch',
              profile: 'OC-CANON-JSON-v1',
              value: toCanonicalAst({
                kind: 'CONFLICT_TEMPORAL_OVERLAP',
                entityId,
                valid_window_scope: input.valid_window_scope,
                lattice_coord: input.lattice_coord
              })
            });
            predictedConflicts.push({
              conflict_hash: conflictHash,
              kind: 'CONFLICT_TEMPORAL_OVERLAP',
              entity_id: entityId,
              lattice_coord: input.lattice_coord,
              valid_window: input.valid_window_scope,
              source_assertion_id: null,
              target_assertion_id: null,
              auto_resolvable: false,
              description: err instanceof Error ? err.message : String(err)
            });
          } else {
            throw err;
          }
        }
      }

      const fsmSimulations: TransitionSimulationResult[] = input.fsm_transitions.map((txReq) =>
        fsmEngine.SimulateTransition(txReq, ctx)
      );

      const diffTarget = input.target_branch_id ?? input.base_branch_id;
      const semanticDelta = hypergraphStore.DiffBranch({
        branch_a: speculativeBranch.branch_id,
        branch_b: diffTarget,
        valid_window: input.valid_window_scope,
        lattice_scope: input.lattice_coord,
        eval_time_ns: input.eval_time_ns,
        cap_token: s02Cap
      });

      // Dry-run merge conflict probe using CoW throwaway clones so neither trunk/target nor speculative_branch_id is mutated/closed
      if (!appendFailedOverlap) {
        const drySource = hypergraphStore.ForkBranch({
          parent_branch_id: speculativeBranch.branch_id,
          base_tx_time: 'LATEST',
          valid_window_scope: input.valid_window_scope,
          lattice_scope: input.lattice_coord,
          request_nonce: `${input.request_nonce}:dry-src`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02Cap
        });
        const dryTarget = hypergraphStore.ForkBranch({
          parent_branch_id: diffTarget,
          base_tx_time: 'LATEST',
          valid_window_scope: input.valid_window_scope,
          lattice_scope: input.lattice_coord,
          request_nonce: `${input.request_nonce}:dry-tgt`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02Cap
        });

        try {
          hypergraphStore.ResolveAndMerge({
            source_branch_id: drySource.branch_id,
            target_branch_id: dryTarget.branch_id,
            merge_policy: 'STRICT_FAIL_ON_CONFLICT',
            resolution_attestations: [],
            request_nonce: `${input.request_nonce}:dry-merge`,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02Cap
          });
        } catch (err) {
          if (err instanceof ConflictMergeError || getErrorCode(err) === 'E_GRAPH_UNRESOLVED_CONFLICT') {
            const bundle =
              err instanceof ConflictMergeError
                ? err.conflict_bundle
                : (err as { conflict_bundle?: ConflictBundle }).conflict_bundle;
            if (bundle) {
              predictedConflicts.push(...bundle.conflicts);
            } else {
              throw err;
            }
          } else {
            throw err;
          }
        } finally {
          for (const cleanupId of [drySource.branch_id, dryTarget.branch_id]) {
            const b = hypergraphStore.getBranch(cleanupId);
            if (b && b.status === 'OPEN') {
              try {
                hypergraphStore.AbandonBranch({
                  branch_id: cleanupId,
                  reason: 'Dry-run simulation conflict probe cleanup',
                  eval_time_ns: input.eval_time_ns,
                  cap_token: s02Cap
                });
              } catch {
                // ignore cleanup error
              }
            }
          }
        }
      }

      const simulatedSurfaces: AgentSurfaceIR[] = [];
      let snapshotHash = getBranchHeadHash(speculativeBranch.branch_id);
      if (input.compile_agent_surface) {
        const entityIds = Array.from(
          new Set([
            ...input.proposed_nodes.map((n) => n.node_id),
            ...semanticDelta.added_nodes.map((n) => n.node_id)
          ])
        ).sort(compareUtf16);

        const compiled = compileSurfaceForBranch({
          branchId: speculativeBranch.branch_id,
          txTime: 'LATEST',
          validTimeNs: input.valid_window_scope.valid_from_ns,
          targetCoord: input.lattice_coord,
          entityIds,
          surfaceRoute: null,
          evalTimeNs: input.eval_time_ns,
          capToken: input.cap_token
        });
        simulatedSurfaces.push(compiled.agentSurface);
        snapshotHash = compiled.projection.tx_commit_hash;
      }

      const wouldCommitCleanly =
        predictedConflicts.length === 0 && fsmSimulations.every((s) => s.would_succeed);

      const envelope = buildSignedResponseEnvelope({
        session_id: input.session_id,
        verb: 'SIMULATE_BRANCH_ACTION',
        tx_snapshot_hash: snapshotHash,
        valid_time_window: input.valid_window_scope,
        lattice_coord: input.lattice_coord,
        payload: {
          speculative_branch_id: speculativeBranch.branch_id,
          semantic_delta: semanticDelta,
          predicted_conflicts: predictedConflicts,
          fsm_simulations: fsmSimulations,
          simulated_surfaces: simulatedSurfaces,
          would_commit_cleanly: wouldCommitCleanly
        },
        proof_receipts: [],
        parity_proof_digest: null,
        responder_principal: responderPrincipal,
        responder_private_key: responderPrivateKey
      });

      const response: SimulateBranchActionResponse = {
        envelope,
        speculative_branch_id: speculativeBranch.branch_id,
        semantic_delta: semanticDelta,
        predicted_conflicts: predictedConflicts,
        fsm_simulations: fsmSimulations,
        simulated_surfaces: simulatedSurfaces,
        would_commit_cleanly: wouldCommitCleanly
      };

      emit({
        event_id: 'OC-EVT-PROTO-SIMULATE-EXECUTED',
        emission_guarantee: 'best-effort-telemetry',
        payload: response
      });

      return response;
    },

    ExecuteAct(input: ActVerbRequest, ctx?: ContractExecutionContext): ActVerbResponse {
      const evalTx = input.revocation_frontier.issued_at_tx;
      const session = getActiveSessionOrThrow(input.session_id, input.eval_time_ns, evalTx);

      const nowUtcMs = nsToUtcMsFloor(input.eval_time_ns);
      const tokenChain = resolveProtocolCapChain(input.cap_token);

      authorizeProtocolCapability({
        tokenChain,
        requiredAction: 'OC-CAP-PROTO-ACT',
        requiredLatticeScope: session.effective_lattice_scope,
        revocationFrontier: input.revocation_frontier,
        nowTx: evalTx,
        nowUtcMs,
        options
      });

      if (!session.effective_cap_vec.includes('OC-CAP-PROTO-ACT')) {
        throwProtoError(
          'E_PROTO_CAPABILITY_DENIED',
          `Session ${input.session_id} negotiated cap_vec does not include OC-CAP-PROTO-ACT`
        );
      }

      // Gate 1: Optimistic Snapshot Check
      const currentTargetHead = getBranchHeadHash(input.target_branch_id);
      if (!contentDigestEquals(currentTargetHead, input.expected_tx_snapshot_hash)) {
        emitActRejection(
          input.session_id,
          'E_PROTO_SNAPSHOT_MISMATCH',
          input.expected_tx_snapshot_hash,
          null,
          `Target branch ${input.target_branch_id} head ${currentTargetHead.digest_hex} != expected ${input.expected_tx_snapshot_hash.digest_hex}`
        );
      }

      // Gate 2: Cryptographic ProofReceipt & QuorumAttestation Verification
      const anchors = resolveProtocolTrustAnchors(options, input.revocation_frontier);
      for (const receipt of input.proof_receipts) {
        if (
          !anchors.rootKeySet ||
          !anchors.trustedVerifiers ||
          !anchors.committedMerkleRoots
        ) {
          emitActRejection(
            input.session_id,
            'E_PROTO_PROOF_VERIFICATION_FAILED',
            input.expected_tx_snapshot_hash,
            null,
            'Missing RootKeySet, TrustedVerifierRegistry, or committedMerkleRoots for ProofReceipt verification'
          );
        }
        try {
          const proofRes = tcbKernel.VerifyProofReceipt(
            {
              receipt,
              expected_artifact_digest: receipt.artifact_digest,
              expected_proof_kind: receipt.proof_kind,
              expected_lattice_scope: receipt.lattice_scope,
              committed_merkle_roots: anchors.committedMerkleRoots,
              trusted_verifiers: anchors.trustedVerifiers,
              root_key_set: anchors.rootKeySet,
              revocation_frontier: input.revocation_frontier,
              now_tx: evalTx,
              now_utc_ms: nowUtcMs
            },
            ctx
          );
          if (!proofRes.verified) {
            emitActRejection(
              input.session_id,
              'E_PROTO_PROOF_VERIFICATION_FAILED',
              input.expected_tx_snapshot_hash,
              null,
              `ProofReceipt ${receipt.receipt_id} verification failed`
            );
          }
        } catch (err) {
          emitActRejection(
            input.session_id,
            'E_PROTO_PROOF_VERIFICATION_FAILED',
            input.expected_tx_snapshot_hash,
            null,
            err instanceof Error ? err.message : String(err)
          );
        }
      }

      for (const quorum of input.quorum_attestations) {
        if (!anchors.rootKeySet) {
          emitActRejection(
            input.session_id,
            'E_PROTO_PROOF_VERIFICATION_FAILED',
            input.expected_tx_snapshot_hash,
            null,
            'Missing RootKeySet for QuorumAttestation verification'
          );
        }
        try {
          const qRes = tcbKernel.VerifyQuorumAttestation(
            {
              attestation: quorum,
              expected_target_digest: quorum.target_digest,
              expected_ceremony_kind: quorum.ceremony_kind,
              root_key_set: anchors.rootKeySet,
              consumed_nonces: [...consumedQuorumNonces],
              revocation_frontier: input.revocation_frontier,
              now_tx: evalTx,
              now_utc_ms: nowUtcMs
            },
            ctx
          );
          if (!qRes.valid) {
            emitActRejection(
              input.session_id,
              'E_PROTO_PROOF_VERIFICATION_FAILED',
              input.expected_tx_snapshot_hash,
              null,
              `QuorumAttestation ${quorum.attestation_id} verification failed`
            );
          }
        } catch (err) {
          emitActRejection(
            input.session_id,
            'E_PROTO_PROOF_VERIFICATION_FAILED',
            input.expected_tx_snapshot_hash,
            null,
            err instanceof Error ? err.message : String(err)
          );
        }
      }

      // Gate 3 Pre-flight: Simulate all FSM transitions before mutating hypergraph or FSM ledger
      for (const txReq of input.fsm_transitions) {
        let simRes: TransitionSimulationResult;
        try {
          simRes = fsmEngine.SimulateTransition(txReq, ctx);
        } catch (err) {
          emitActRejection(
            input.session_id,
            'E_PROTO_FSM_TRANSITION_REJECTED',
            input.expected_tx_snapshot_hash,
            null,
            err instanceof Error ? err.message : String(err)
          );
        }
        if (!simRes.would_succeed) {
          emitActRejection(
            input.session_id,
            'E_PROTO_FSM_TRANSITION_REJECTED',
            input.expected_tx_snapshot_hash,
            null,
            `FSM transition ${txReq.event_type} rejected in pre-flight: ${simRes.rejection_code ?? 'GUARD_REJECTED'}`
          );
        }
      }

      // Gate 4: Conflict-free Branch Merge (when source_branch_id !== null)
      let mergeCommitted = false;
      let committedTxHash = currentTargetHead;
      if (input.source_branch_id !== null) {
        const s02Cap = options.s02CapToken ?? input.cap_token;
        try {
          const mergeResult = hypergraphStore.ResolveAndMerge({
            source_branch_id: input.source_branch_id,
            target_branch_id: input.target_branch_id,
            merge_policy: 'STRICT_FAIL_ON_CONFLICT',
            resolution_attestations: [],
            request_nonce: input.request_nonce,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02Cap
          });
          mergeCommitted = true;
          committedTxHash = mergeResult.merge_tx_commit_hash;
        } catch (err) {
          if (err instanceof ConflictMergeError || getErrorCode(err) === 'E_GRAPH_UNRESOLVED_CONFLICT') {
            const bundle =
              err instanceof ConflictMergeError
                ? err.conflict_bundle
                : (err as { conflict_bundle?: ConflictBundle }).conflict_bundle ?? null;
            emitActRejection(
              input.session_id,
              'E_PROTO_MERGE_CONFLICT_BLOCKED',
              input.expected_tx_snapshot_hash,
              bundle,
              err instanceof Error ? err.message : String(err)
            );
          }
          emitActRejection(
            input.session_id,
            'E_PROTO_MERGE_CONFLICT_BLOCKED',
            input.expected_tx_snapshot_hash,
            null,
            err instanceof Error ? err.message : String(err)
          );
        }
      }

      // Gate 3 Commit: Execute verified FSM transitions
      const transitionReceipts: TransitionReceipt[] = [];
      for (const txReq of input.fsm_transitions) {
        try {
          const receipt = fsmEngine.RequestTransition(txReq, ctx);
          transitionReceipts.push(receipt);
        } catch (err) {
          emitActRejection(
            input.session_id,
            'E_PROTO_FSM_TRANSITION_REJECTED',
            input.expected_tx_snapshot_hash,
            null,
            err instanceof Error ? err.message : String(err)
          );
        }
      }

      if (!mergeCommitted && transitionReceipts.length > 0) {
        committedTxHash = getBranchHeadHash(input.target_branch_id);
      }

      const targetBranch = hypergraphStore.getBranch(input.target_branch_id);
      const latticeCoord: LatticeCoord =
        transitionReceipts[0]?.lattice_coord ??
        targetBranch?.lattice_scope ?? {
          brand: '*',
          region: '*',
          locale: '*',
          channel: '*'
        };
      const validWindow: ValidWindow =
        transitionReceipts[0]?.valid_window ??
        targetBranch?.valid_window_scope ?? {
          valid_from_ns: input.eval_time_ns,
          valid_to_ns: null
        };

      const envelope = buildSignedResponseEnvelope({
        session_id: input.session_id,
        verb: 'ACT',
        tx_snapshot_hash: committedTxHash,
        valid_time_window: validWindow,
        lattice_coord: latticeCoord,
        payload: {
          committed_tx_hash: committedTxHash,
          transition_receipts: transitionReceipts,
          merge_committed: mergeCommitted
        },
        proof_receipts: input.proof_receipts,
        parity_proof_digest: null,
        responder_principal: responderPrincipal,
        responder_private_key: responderPrivateKey
      });

      const response: ActVerbResponse = {
        envelope,
        committed_tx_hash: committedTxHash,
        transition_receipts: transitionReceipts,
        merge_committed: mergeCommitted
      };

      emit({
        event_id: 'OC-EVT-PROTO-ACT-COMMITTED',
        emission_guarantee: 'exactly-once-ledger',
        payload: response
      });

      return response;
    },

    projectAgentCard(input: ProjectAgentCardInput): A2aAgentCard {
      const card = projectAgentCard({
        ...input,
        responder_principal: input.responder_principal ?? responderPrincipal,
        responder_private_key: input.responder_private_key ?? responderPrivateKey
      });
      emittedAgentCards.push(card);
      return card;
    },

    verifyAgentCard(
      card: A2aAgentCard,
      verifyOpts?: {
        rootKeySet?: RootKeySet;
        revocationFrontier?: RevocationFrontier;
        nowUtcMs?: number;
      }
    ): A2aAgentCardVerificationResult {
      const anchors = resolveProtocolTrustAnchors(options, verifyOpts?.revocationFrontier);
      return verifyAgentCard(card, {
        rootKeySet: verifyOpts?.rootKeySet ?? anchors.rootKeySet,
        revocationFrontier: verifyOpts?.revocationFrontier ?? anchors.revocationFrontier,
        nowUtcMs: verifyOpts?.nowUtcMs
      });
    },

    delegateTask(
      request: A2aTaskDelegationRequest,
      ctx?: ContractExecutionContext
    ): A2aTaskReceipt {
      const session = sessions.get(request.session_id);
      if (!session || session.closed) {
        throwProtoError(
          'E_PROTO_SESSION_NOT_FOUND',
          `Session ${request.session_id} not found or closed`
        );
      }
      if (session.protocol_family !== 'A2A') {
        throwProtoError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Session ${request.session_id} is ${session.protocol_family}, expected A2A`
        );
      }

      const activeToken = request.delegation
        ? adapter.DelegateSessionCapability(request.delegation, ctx)
        : request.verb === 'QUERY'
          ? request.query?.cap_token
          : request.verb === 'SIMULATE_BRANCH_ACTION'
            ? request.simulate?.cap_token
            : request.act?.cap_token;

      if (!activeToken) {
        throwProtoError(
          'E_PROTO_CAPABILITY_DENIED',
          'delegateTask requires either a delegation request or an explicit verb cap_token'
        );
      }

      const delegatePrincipal = activeToken.subject;
      const delegationDepth = request.delegation
        ? request.delegation.parent_chain.length
        : session.delegated_tokens.length;

      let queryResponse: QueryVerbResponse | undefined;
      let simulationResponse: SimulateBranchActionResponse | undefined;
      let actResponse: ActVerbResponse | undefined;
      let envelope: DeterministicResponseEnvelope;
      let status: A2aTaskReceipt['status'];

      if (request.verb === 'QUERY') {
        if (!request.query) {
          throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Missing query payload for QUERY task');
        }
        queryResponse = adapter.ExecuteQuery(
          {
            ...request.query,
            session_id: request.session_id,
            cap_token: request.query.cap_token ?? activeToken
          },
          ctx
        );
        envelope = queryResponse.envelope;
        status = 'COMPLETED';
      } else if (request.verb === 'SIMULATE_BRANCH_ACTION') {
        if (!request.simulate) {
          throwProtoError(
            'E_PROTO_CAPABILITY_DENIED',
            'Missing simulate payload for SIMULATE_BRANCH_ACTION task'
          );
        }
        simulationResponse = adapter.SimulateBranchAction(
          {
            ...request.simulate,
            session_id: request.session_id,
            cap_token: request.simulate.cap_token ?? activeToken
          },
          ctx
        );
        envelope = simulationResponse.envelope;
        status = 'SIMULATED';
      } else {
        if (!request.act) {
          throwProtoError('E_PROTO_CAPABILITY_DENIED', 'Missing act payload for ACT task');
        }
        if (request.require_dry_run_before_act) {
          if (!request.preflight_simulation) {
            throwProtoError(
              'E_PROTO_MERGE_CONFLICT_BLOCKED',
              'require_dry_run_before_act is true but no preflight_simulation payload was supplied'
            );
          }
          const sim = adapter.SimulateBranchAction(
            {
              ...request.preflight_simulation,
              session_id: request.session_id,
              cap_token: request.preflight_simulation.cap_token ?? activeToken
            },
            ctx
          );
          if (!sim.would_commit_cleanly) {
            throwProtoError(
              'E_PROTO_MERGE_CONFLICT_BLOCKED',
              'Pre-flight dry-run simulation indicated unsafe commit (conflicts or FSM rejection)'
            );
          }
        }
        actResponse = adapter.ExecuteAct(
          {
            ...request.act,
            session_id: request.session_id,
            cap_token: request.act.cap_token ?? activeToken
          },
          ctx
        );
        envelope = actResponse.envelope;
        status = 'COMPLETED';
      }

      const verification = adapter.verifyResponseEnvelope(envelope, {
        expectedSessionId: request.session_id,
        expectedVerb: request.verb
      });
      if (!verification.valid) {
        throwProtoError(
          'E_PROTO_SIGNATURE_INVALID',
          `Response envelope verification failed: ${verification.reason ?? 'unknown'}`
        );
      }

      const receiptBody: Omit<A2aTaskReceipt, 'task_receipt_digest' | 'responder_signature'> = {
        task_id: request.task_id,
        session_id: request.session_id,
        delegate_principal: delegatePrincipal,
        delegated_token_digest: activeToken.token_digest,
        delegation_depth: delegationDepth,
        verb: request.verb,
        status,
        envelope,
        ...(queryResponse ? { query_response: queryResponse } : {}),
        ...(simulationResponse ? { simulation_response: simulationResponse } : {}),
        ...(actResponse ? { act_response: actResponse } : {})
      };

      const task_receipt_digest = computeTaskReceiptDigest(receiptBody);
      const responder_signature = signA2aDigest(
        task_receipt_digest,
        responderPrincipal,
        responderPrivateKey
      );

      const receipt: A2aTaskReceipt = {
        ...receiptBody,
        task_receipt_digest,
        responder_signature
      };
      emittedTaskReceipts.push(receipt);
      return receipt;
    },

    verifyResponseEnvelope(
      envelope: DeterministicResponseEnvelope,
      verifyOpts?: VerifyEnvelopeOptions
    ): EnvelopeVerificationResult {
      const anchors = resolveProtocolTrustAnchors(options, verifyOpts?.revocationFrontier);
      return verifyDeterministicResponseEnvelope(envelope, {
        responderPrincipal: verifyOpts?.responderPrincipal ?? responderPrincipal,
        rootKeySet: verifyOpts?.rootKeySet ?? anchors.rootKeySet,
        revocationFrontier: verifyOpts?.revocationFrontier ?? anchors.revocationFrontier,
        nowUtcMs: verifyOpts?.nowUtcMs,
        expectedSessionId: verifyOpts?.expectedSessionId,
        expectedVerb: verifyOpts?.expectedVerb
      });
    },

    getEvents(): readonly A2aProtocolEvent[] {
      return [...events];
    },

    getSession(sessionId: SessionId): A2aSessionRecord | undefined {
      return sessions.get(sessionId);
    },

    getBoundTransport(transportId: string, epochId?: number): BoundTransportRecord | undefined {
      const epochMap = transportsById.get(transportId);
      if (!epochMap) return undefined;
      const targetEpoch = epochId ?? latestTransportEpoch.get(transportId);
      return targetEpoch !== undefined ? epochMap.get(targetEpoch) : undefined;
    },

    getAgentCards(): readonly A2aAgentCard[] {
      return [...emittedAgentCards];
    },

    getTaskReceipts(): readonly A2aTaskReceipt[] {
      return [...emittedTaskReceipts];
    },

    getResponderPrincipal(): PrincipalId {
      return responderPrincipal;
    }
  };

  return adapter;
}
