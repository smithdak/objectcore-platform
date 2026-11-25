import {
  AttenuateCapability,
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  contentDigestEquals,
  isLatticeScopeRefinedBy,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import {
  type RankedDecisionDirective,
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
  createFsmEngine,
  type FsmEngine,
} from '@objectcore/fsm-engine';
import {
  ContractError,
  type BranchId,
  type ConflictItem,
  type ContractExecutionContext,
  type LatticeCoord,
  type ResolvedProjection,
  type TransitionReceipt,
  type TransitionSimulationResult,
  type TxCommitHash,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import {
  ConflictMergeError,
  createHypergraphStore,
  type HypergraphStore,
} from '@objectcore/hypergraph-core';
import {
  computeGraphDigest,
  createLatticeResolver,
  type LatticeResolver,
} from '@objectcore/lattice-core';
import {
  ProtocolFamily_VARIANTS,
  type ActVerbRequest,
  type ActVerbResponse,
  type AgentSurfaceIR,
  type BindProtocolTransportRequest,
  type CloseSessionRequest,
  type CrossSurfaceParityProof,
  type DelegateSessionCapabilityRequest,
  type ProtocolRejectionPayload,
  type ProtocolSemver,
  type ProtocolTransportSpec,
  type QueryVerbRequest,
  type QueryVerbResponse,
  type SessionCloseReceipt,
  type SessionHandshakeRequest,
  type SessionHandshakeResponse,
  type SessionId,
  type SimulateBranchActionRequest,
  type SimulateBranchActionResponse,
  type TransportBindingReceipt,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  PrincipalId,
  RevocationFrontier,
} from '@objectcore/tcb-contracts';
import {
  assertActiveSession,
  DEFAULT_S07_RESOURCE_SCOPE,
  deriveMaxAutonomyTier,
  expandLatticeCoordToScope,
  getContractErrorMeta,
  GLOBAL_LATTICE_SCOPE,
  mapTcbErrorToProtocol,
  resolveEvalTimestamps,
  resolveTokenChainForCall,
  resolveTrustAnchors,
  verifyProtocolCapability,
  verifyProtocolSignature,
} from './auth.js';
import {
  buildDeterministicResponseEnvelope,
  compareUtf16,
  computeProtocolTransportSpecDigest,
  computeSessionHandshakeDigest,
  computeSessionServerProofDigest,
  createDefaultMcpIdentity,
  deepClone,
  deepFreeze,
  deriveDeterministicSessionUuidV7,
  extractPreservedExtensions,
  signProtocolDigest,
  toCanonicalAst,
} from './canonical.js';
import {
  isPlainObject,
  throwProtocolError,
  type BoundTransportEpoch,
  type BoundTransportRecord,
  type McpProtocolAdapterOptions,
  type McpProtocolEvent,
  type ProtocolSessionRecord,
} from './types.js';

const PROTOCOL_FAMILIES = new Set<string>(ProtocolFamily_VARIANTS);
const DEFAULT_SERVER_VERSION: ProtocolSemver = { major: 1, minor: 0, patch: 0 };

const S07_KERNEL_BRIDGE_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:agent-mcp-bridge-s07',
  key_id: 'agent-mcp-bridge-s07-k1',
  key_epoch: 1,
  public_key_alg: 'ed25519',
  public_key_hex: '0'.repeat(64),
  trust_anchor_digest: ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { bridge: 's07-anchor' },
  }),
  kernel_measurement_digest: ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { bridge: 's07-measurement' },
  }),
};

function createInternalBridgeToken(actions: readonly string[]): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: 'tok-s07-internal-bridge',
    issuer: S07_KERNEL_BRIDGE_PRINCIPAL,
    subject: S07_KERNEL_BRIDGE_PRINCIPAL,
    actions: [...actions],
    lattice_scope: deepClone(GLOBAL_LATTICE_SCOPE),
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
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: 's07-internal-bridge-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S07_KERNEL_BRIDGE_PRINCIPAL.key_id,
      key_epoch: S07_KERNEL_BRIDGE_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

const INTERNAL_BRIDGE_TOKEN = createInternalBridgeToken([
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-MERGE',
  'OC-CAP-GRAPH-LATTICE-WRITE',
  'OC-CAP-FSM-SIMULATE',
  'OC-CAP-FSM-TRANSITION',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-SURF-COMPILE',
  'OC-CAP-SURF-READ',
  'OC-CAP-EXT-READ',
]);

const QUERY_REQUEST_KNOWN_KEYS = new Set<string>([
  'session_id',
  'branch_id',
  'tx_time',
  'valid_time_ns',
  'lattice_coord',
  'entity_ids',
  'surface_route',
  'include_parity_proof',
  'eval_time_ns',
  'cap_token',
  'revocation_frontier',
]);

const SIMULATE_REQUEST_KNOWN_KEYS = new Set<string>([
  'session_id',
  'base_branch_id',
  'target_branch_id',
  'valid_window_scope',
  'lattice_coord',
  'proposed_nodes',
  'proposed_edges',
  'fsm_transitions',
  'compile_agent_surface',
  'request_nonce',
  'eval_time_ns',
  'cap_token',
  'revocation_frontier',
]);

const ACT_REQUEST_KNOWN_KEYS = new Set<string>([
  'session_id',
  'expected_tx_snapshot_hash',
  'target_branch_id',
  'source_branch_id',
  'fsm_transitions',
  'proof_receipts',
  'quorum_attestations',
  'request_nonce',
  'eval_time_ns',
  'cap_token',
  'revocation_frontier',
]);

export interface ProtocolKernelRuntime {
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
  getSession(sessionId: SessionId): ProtocolSessionRecord | undefined;
  getBoundTransport(transportId: string): BoundTransportRecord | undefined;
  getEvents(): readonly McpProtocolEvent[];
  getHypergraphStore(): HypergraphStore;
  getLatticeResolver(): LatticeResolver;
  getFsmEngine(): FsmEngine;
  getDualCompiler(): DualCompiler;
  getExtensionRegistry(): ExtensionRegistry;
  getResponderIdentity(): { principal: PrincipalId; privateKey: string };
}

export function createProtocolKernel(
  options: McpProtocolAdapterOptions = {}
): ProtocolKernelRuntime {
  const defaultIdentity = createDefaultMcpIdentity(
    options.rootKeySet?.root_set_digest
  );
  const serverPrincipal = options.serverPrincipal ?? defaultIdentity.principal;
  const serverPrivateKey = options.serverPrivateKey ?? defaultIdentity.privateKeyHex;
  const responderPrincipal = options.responderPrincipal ?? serverPrincipal;
  const responderPrivateKey = options.responderPrivateKey ?? serverPrivateKey;
  const serverVersion = options.serverVersion ?? DEFAULT_SERVER_VERSION;

  const hypergraphStore =
    options.hypergraphStore ??
    createHypergraphStore({
      requireTcbVerification: false,
    });
  const latticeResolver =
    options.latticeResolver ?? createLatticeResolver();
  const extensionRegistry =
    options.extensionRegistry ??
    createExtensionRegistry({
      requireCryptographicKernelSignature: false,
    });
  const sessions = new Map<SessionId, ProtocolSessionRecord>();
  const boundTransports = new Map<string, BoundTransportRecord>();
  const delegatedChains = new Map<string, CapabilityToken[]>();
  const events: McpProtocolEvent[] = [];

  const resolveChainCombined = (token: CapabilityToken): CapabilityToken[] => {
    if (options.resolveTokenChain) {
      const resolved = options.resolveTokenChain(token);
      if (resolved.length > 0) return resolved;
    }
    const stored = delegatedChains.get(token.token_digest.digest_hex);
    if (stored && stored.length > 0) return stored;
    for (const s of sessions.values()) {
      if (contentDigestEquals(s.session_cap_token.token_digest, token.token_digest)) {
        return s.cap_token_chain;
      }
    }
    return [token];
  };

  const fsmEngine =
    options.fsmEngine ??
    createFsmEngine({
      hypergraphStore,
      s02CapToken: options.s02CapToken ?? INTERNAL_BRIDGE_TOKEN,
      rootKeySet: options.rootKeySet,
      revocationFrontier: options.revocationFrontier,
      committedMerkleRoots: options.committedMerkleRoots,
      trustedVerifiers: options.trustedVerifiers,
      getRootKeySet: options.getRootKeySet,
      getRevocationFrontier: options.getRevocationFrontier,
      getCommittedMerkleRoots: options.getCommittedMerkleRoots,
      getTrustedVerifiers: options.getTrustedVerifiers,
      resolveTokenChain: resolveChainCombined,
      getAxisAncestors: options.getAxisAncestors,
      requireTcbVerification: false,
    });
  const dualCompiler =
    options.dualCompiler ??
    createDualCompiler({
      hypergraphStore,
      s02CapToken: options.s02CapToken ?? INTERNAL_BRIDGE_TOKEN,
      extensionRegistry,
      s14CapTokenChain: options.s14CapTokenChain ?? [INTERNAL_BRIDGE_TOKEN],
      verifierPrivateKey: options.verifierPrivateKey,
      requireTcbVerification: false,
    });

  const emitEvent = (event: McpProtocolEvent): void => {
    events.push(event);
    options.onEvent?.(event);
  };

  const getCurrentTrunkTxSeq = (): number => {
    const trunk = hypergraphStore.getBranch('trunk');
    return trunk ? trunk.base_tx_seq : 0;
  };

  const resolveSubToken = (
    callerToken: CapabilityToken,
    requiredAction: string,
    explicitOptionToken?: CapabilityToken
  ): CapabilityToken => {
    if (callerToken.actions.includes(requiredAction)) {
      return callerToken;
    }
    if (explicitOptionToken && explicitOptionToken.actions.includes(requiredAction)) {
      return explicitOptionToken;
    }
    return INTERNAL_BRIDGE_TOKEN;
  };

  const resolveS14Chain = (fallbackChain?: CapabilityToken[]): CapabilityToken[] => {
    if (
      fallbackChain &&
      fallbackChain.length > 0 &&
      fallbackChain[fallbackChain.length - 1]!.actions.includes('OC-CAP-EXT-READ')
    ) {
      return fallbackChain;
    }
    if (options.s14CapTokenChain && options.s14CapTokenChain.length > 0) {
      return options.s14CapTokenChain;
    }
    return [INTERNAL_BRIDGE_TOKEN];
  };

  const resolveEffectiveProjectionForBranch = (params: {
    branchId: BranchId;
    txTime: number | 'LATEST';
    validTimeNs: number;
    latticeCoord: LatticeCoord;
    entityIds: string[];
    evalTimeNs: number;
    capToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): {
    projection: ResolvedProjection;
    txCommitHash: TxCommitHash;
  } => {
    const s02Token = resolveSubToken(
      params.capToken,
      'OC-CAP-GRAPH-READ',
      options.s02CapToken
    );
    const queryResult = hypergraphStore.QueryAt(
      {
        branch_id: params.branchId,
        tx_time: params.txTime,
        valid_time_ns: params.validTimeNs,
        lattice_coord: params.latticeCoord,
        pattern: {
          entity_ids: params.entityIds,
          include_inherited_lattice: true,
        },
        eval_time_ns: params.evalTimeNs,
        cap_token: s02Token,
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
        target_coord: params.latticeCoord,
        entity_ids: params.entityIds,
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

    return {
      projection,
      txCommitHash: pinnedCommitHash,
    };
  };

  const synthesizeDirective = (params: {
    projection: ResolvedProjection;
    surfaceRoute: string | null;
    branchId: BranchId;
    evalTimeNs: number;
    autonomyTier: ProtocolSessionRecord['max_autonomy_tier'];
  }): RankedDecisionDirective => {
    if (options.getDirective) {
      return options.getDirective({
        projection: params.projection,
        surfaceRoute: params.surfaceRoute,
        branchId: params.branchId,
        evalTimeNs: params.evalTimeNs,
      });
    }

    const seed_digest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        projection_digest: params.projection.projection_digest,
        surface_route: params.surfaceRoute,
        branch_id: params.branchId,
      }),
    });
    const causal_trace_digest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        tx_commit_hash: params.projection.tx_commit_hash,
        target_coord: params.projection.target_coord,
      }),
    });
    const directiveBody = {
      directive_id: `dir-mcp-${seed_digest.digest_hex.slice(0, 16)}`,
      tx_commit_hash: deepClone(params.projection.tx_commit_hash),
      target_coord: deepClone(params.projection.target_coord),
      selected_action_id: 'oc.query',
      ranked_candidates: [
        {
          action_id: 'oc.query',
          expected_uplift_bps: 100,
          ci_low_bps: 50,
          ci_high_bps: 150,
          propensity_milli: 500,
          lexicographic_feasible: true,
          estimated_blast_radius: 'LOW' as const,
        },
      ],
      fallback_action_id: 'oc.query',
      effective_autonomy_tier: params.autonomyTier,
      requires_human_signoff: false,
      seed_digest,
      causal_trace_digest,
    };
    const directive_digest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(directiveBody),
    });
    return {
      ...directiveBody,
      directive_digest,
      engine_principal: deepClone(responderPrincipal),
      engine_signature: signProtocolDigest(
        directive_digest,
        responderPrincipal,
        responderPrivateKey
      ),
    };
  };

  const buildMcpParityProof = (params: {
    projection: ResolvedProjection;
    directive: RankedDecisionDirective;
    agentIr: AgentSurfaceIR;
    surfaceRoute: string | null;
    session: ProtocolSessionRecord;
    evalTx: number;
    evalTimeNs: number;
    callerCapToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): CrossSurfaceParityProof => {
    if (options.getParityProof) {
      const proof = options.getParityProof({
        agentIr: params.agentIr,
        surfaceRoute: params.surfaceRoute,
        evalTimeNs: params.evalTimeNs,
      });
      if (
        !proof.claim_bijection_verified ||
        !proof.affordance_bijection_verified ||
        !proof.policy_parity_verified
      ) {
        throwProtocolError(
          'E_PROTO_SURFACE_PARITY_FAILED',
          `CrossSurfaceParityProof "${proof.parity_id}" failed bijection or policy parity`
        );
      }
      return proof;
    }

    const s06CompileToken = resolveSubToken(
      params.callerCapToken,
      'OC-CAP-SURF-COMPILE',
      options.s06CapToken
    );
    const s06ReadToken = resolveSubToken(
      params.callerCapToken,
      'OC-CAP-SURF-READ',
      options.s06CapToken
    );

    try {
      const humanIr = dualCompiler.CompileHumanSurface(
        {
          projection: params.projection,
          directive: params.directive,
          conformance_level: 'WCAG_22_AA',
          compiler_plugin_id: null,
          eval_time_ns: params.evalTimeNs,
          cap_token: s06CompileToken,
        },
        params.ctx
      );

      const proposerPrincipalId =
        options.proposerPrincipalId ?? params.session.client_principal.id;
      const baseVerifierPrincipal =
        options.verifierPrincipal ?? responderPrincipal;
      const verifierPrincipal: PrincipalId =
        baseVerifierPrincipal.id === proposerPrincipalId
          ? {
              ...deepClone(baseVerifierPrincipal),
              id: `${baseVerifierPrincipal.id}:parity-verifier`,
            }
          : deepClone(baseVerifierPrincipal);
      const verifierKey = options.verifierPrivateKey ?? responderPrivateKey;
      const verifierSig = signProtocolDigest(
        params.agentIr.agent_ir_digest,
        verifierPrincipal,
        verifierKey
      );

      const parityProof = dualCompiler.VerifyCrossSurfaceParity(
        {
          human_ir: humanIr,
          agent_ir: params.agentIr,
          proposer_principal_id: proposerPrincipalId,
          verifier_principal: verifierPrincipal,
          verifier_signature: verifierSig,
          eval_tx: params.evalTx,
          eval_time_ns: params.evalTimeNs,
          cap_token: s06ReadToken,
        },
        params.ctx
      );

      if (
        !parityProof.claim_bijection_verified ||
        !parityProof.affordance_bijection_verified ||
        !parityProof.policy_parity_verified
      ) {
        throwProtocolError(
          'E_PROTO_SURFACE_PARITY_FAILED',
          `CrossSurfaceParityProof "${parityProof.parity_id}" failed parity verification`
        );
      }

      return parityProof;
    } catch (err) {
      if (err instanceof ContractError && err.code === 'E_PROTO_SURFACE_PARITY_FAILED') {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwProtocolError('E_PROTO_SURFACE_PARITY_FAILED', msg);
    }
  };

  function emitActRejection(
    payload: ProtocolRejectionPayload,
    errorCode: 'E_PROTO_SNAPSHOT_MISMATCH' | 'E_PROTO_PROOF_VERIFICATION_FAILED' | 'E_PROTO_MERGE_CONFLICT_BLOCKED' | 'E_PROTO_FSM_TRANSITION_REJECTED',
    message: string,
    retryable = false
  ): never {
    emitEvent({
      event_id: 'OC-EVT-PROTO-ACT-REJECTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(payload),
    });
    throwProtocolError(errorCode, message, retryable);
  }

  const validateAndVerifyTransportSpec = (spec: ProtocolTransportSpec): void => {
    if (!isPlainObject(spec)) {
      throwProtocolError('E_PROTO_TRANSPORT_NOT_FOUND', 'Missing ProtocolTransportSpec');
    }
    if (!PROTOCOL_FAMILIES.has(spec.protocol_family)) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Unsupported protocol_family "${String(spec.protocol_family)}"`
      );
    }
    if (spec.extension_point_id !== 'OC-REG-PROTOCOL-TRANSPORT') {
      throwProtocolError(
        'E_PROTO_TRANSPORT_NOT_FOUND',
        `Invalid extension_point_id "${spec.extension_point_id}"; expected "OC-REG-PROTOCOL-TRANSPORT"`
      );
    }
    if (
      !spec.semver ||
      !Number.isInteger(spec.semver.major) ||
      !Number.isInteger(spec.semver.minor) ||
      !Number.isInteger(spec.semver.patch) ||
      spec.semver.major < 1
    ) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        'Invalid ProtocolTransportSpec.semver'
      );
    }
    if (typeof spec.codec_profile !== 'string' || spec.codec_profile.trim().length === 0) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        'ProtocolTransportSpec.codec_profile must be non-empty'
      );
    }
    if (!Number.isSafeInteger(spec.max_frame_bytes) || spec.max_frame_bytes <= 0) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Invalid max_frame_bytes: ${String(spec.max_frame_bytes)}`
      );
    }
  };

  const BindProtocolTransport = (
    input: BindProtocolTransportRequest,
    ctx?: ContractExecutionContext
  ): TransportBindingReceipt => {
    if (!isPlainObject(input) || !input.spec || !input.registration_receipt) {
      throwProtocolError(
        'E_PROTO_TRANSPORT_NOT_FOUND',
        'Malformed BindProtocolTransportRequest'
      );
    }

    const { spec, registration_receipt } = input;
    validateAndVerifyTransportSpec(spec);

    if (
      registration_receipt.family !== 'OC-REG-PROTOCOL-TRANSPORT' ||
      registration_receipt.extension_id !== spec.transport_id ||
      !contentDigestEquals(registration_receipt.manifest_digest, spec.manifest_digest)
    ) {
      throwProtocolError(
        'E_PROTO_TRANSPORT_NOT_FOUND',
        `registration_receipt does not match transport "${spec.transport_id}" under OC-REG-PROTOCOL-TRANSPORT`
      );
    }

    const { nowTx, nowUtcMs } = resolveEvalTimestamps({
      evalTimeNs: input.eval_time_ns,
      evalTx: input.now_tx,
      ctx,
      revocationFrontier: input.revocation_frontier,
    });

    const tokenChain = resolveTokenChainForCall({
      capToken: input.cap_token,
      explicitChain: input.cap_token_chain,
      delegatedChains,
      options,
    });

    verifyProtocolCapability({
      tokenChain,
      requiredAction: 'OC-CAP-PROTO-TRANSPORT-REGISTER',
      requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
      requiredResourceScope: options.requiredResourceScope ?? DEFAULT_S07_RESOURCE_SCOPE,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx,
      nowUtcMs,
      requireTcbVerification: true,
      ctx,
    });

    let binding;
    try {
      binding = extensionRegistry.ResolveActiveExtension(
        {
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          extension_id: spec.transport_id,
          requested_epoch: registration_receipt.epoch_id,
          now_tx: nowTx,
          now_utc_ms: nowUtcMs,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          cap_token_chain: resolveS14Chain(input.cap_token_chain),
        },
        ctx
      );
    } catch (err) {
      if (getContractErrorMeta(err).code === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
        throwProtocolError('E_PROTO_CAPABILITY_DENIED', getContractErrorMeta(err).message);
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwProtocolError('E_PROTO_TRANSPORT_NOT_FOUND', msg);
    }

    if (
      binding.status !== 'ACTIVE' ||
      !contentDigestEquals(binding.manifest_digest, spec.manifest_digest)
    ) {
      throwProtocolError(
        'E_PROTO_TRANSPORT_NOT_FOUND',
        `Transport "${spec.transport_id}" epoch ${registration_receipt.epoch_id} is not ACTIVE or manifest_digest mismatches`
      );
    }

    // Verify author_signature against manifest_digest or spec digest
    const specDigest = computeProtocolTransportSpecDigest(spec);
    let sigVerified = false;
    let lastSigErr: unknown = null;
    for (const candidateDigest of [spec.manifest_digest, specDigest]) {
      try {
        verifyProtocolSignature({
          digest: candidateDigest,
          signature: spec.author_signature,
          signer: binding.manifest.author_principal,
          rootKeySet: input.root_key_set,
          revocationFrontier: input.revocation_frontier,
          nowUtcMs,
          ctx,
        });
        sigVerified = true;
        break;
      } catch (err) {
        if (getContractErrorMeta(err).code === 'E_PROTO_REVOCATION_STALE') {
          throw err;
        }
        lastSigErr = err;
      }
    }
    if (!sigVerified) {
      mapTcbErrorToProtocol(lastSigErr, 'E_PROTO_SIGNATURE_INVALID');
    }

    if (spec.semver.major !== serverVersion.major) {
      const codec = binding.manifest.codec_descriptor;
      const bridged =
        codec &&
        codec.bidirectional &&
        Math.min(codec.from_major, codec.to_major) <=
          Math.min(spec.semver.major, serverVersion.major) &&
        Math.max(codec.from_major, codec.to_major) >=
          Math.max(spec.semver.major, serverVersion.major);
      if (!bridged) {
        throwProtocolError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Transport "${spec.transport_id}" major version ${spec.semver.major} incompatible with server major ${serverVersion.major}`
        );
      }
    }

    const receipt: TransportBindingReceipt = {
      transport_id: spec.transport_id,
      epoch_id: registration_receipt.epoch_id,
      extension_digest: deepClone(binding.manifest_digest),
      bound_at_tx: input.now_tx,
    };

    const epochEntry: BoundTransportEpoch = {
      epoch_id: registration_receipt.epoch_id,
      spec: deepClone(spec),
      receipt: deepClone(receipt),
      binding: deepClone(binding),
    };

    const existing = boundTransports.get(spec.transport_id);
    if (existing) {
      existing.epochs.set(epochEntry.epoch_id, epochEntry);
      existing.active_epoch = epochEntry.epoch_id;
    } else {
      boundTransports.set(spec.transport_id, {
        transport_id: spec.transport_id,
        active_epoch: epochEntry.epoch_id,
        epochs: new Map([[epochEntry.epoch_id, epochEntry]]),
      });
    }

    emitEvent({
      event_id: 'OC-EVT-PROTO-TRANSPORT-BOUND',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(receipt),
    });

    return receipt;
  };

  const NegotiateSession = (
    input: SessionHandshakeRequest,
    ctx?: ContractExecutionContext
  ): SessionHandshakeResponse => {
    if (!isPlainObject(input)) {
      throwProtocolError('E_PROTO_CAPABILITY_DENIED', 'Missing SessionHandshakeRequest');
    }
    if (!PROTOCOL_FAMILIES.has(input.protocol_family)) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Unsupported protocol_family "${String(input.protocol_family)}"`
      );
    }
    if (typeof input.nonce !== 'string' || input.nonce.length === 0) {
      throwProtocolError('E_PROTO_SIGNATURE_INVALID', 'SessionHandshakeRequest.nonce must be non-empty');
    }

    const anchors = resolveTrustAnchors(options, input.revocation_frontier);
    const { nowTx, nowUtcMs } = resolveEvalTimestamps({
      evalTimeNs: input.eval_time_ns,
      evalTx: input.eval_time_tx,
      ctx,
      revocationFrontier: anchors.revocationFrontier,
    });

    const requireTcb =
      options.requireTcbVerification ?? anchors.rootKeySet !== undefined;
    if (requireTcb && (!anchors.rootKeySet || !anchors.revocationFrontier)) {
      throwProtocolError(
        'E_PROTO_REVOCATION_STALE',
        'Active RootKeySet and fresh RevocationFrontier are required for NegotiateSession',
        true
      );
    }

    // 1. Identity & Signature Gate
    const handshakeDigest = computeSessionHandshakeDigest(input);
    if (requireTcb && anchors.rootKeySet && anchors.revocationFrontier) {
      verifyProtocolSignature({
        digest: handshakeDigest,
        signature: input.client_signature,
        signer: input.client_principal,
        rootKeySet: anchors.rootKeySet,
        revocationFrontier: anchors.revocationFrontier,
        nowUtcMs,
        ctx,
      });
    }

    // 2. CapabilityToken Chain Gate
    const capResult = verifyProtocolCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-PROTO-SESSION-OPEN',
      requiredLatticeScope: input.requested_lattice_scope,
      requiredResourceScope: input.requested_resource_scope,
      rootKeySet: anchors.rootKeySet,
      revocationFrontier: anchors.revocationFrontier,
      nowTx,
      nowUtcMs,
      requireTcbVerification: requireTcb,
      ctx,
    });

    if (capResult.leaf_subject.id !== input.client_principal.id) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `client_principal "${input.client_principal.id}" does not match leaf token subject "${capResult.leaf_subject.id}"`
      );
    }

    // 3. Transport Resolution & Hot-Swap Epoch Pinning (INV-PROTO-008)
    const bound = boundTransports.get(input.transport_id);
    if (!bound) {
      throwProtocolError(
        'E_PROTO_TRANSPORT_NOT_FOUND',
        `Transport "${input.transport_id}" is not bound in S07`
      );
    }

    let pinnedEpochId = bound.active_epoch;
    if (
      requireTcb &&
      anchors.rootKeySet &&
      anchors.revocationFrontier
    ) {
      let s14Binding;
      try {
        s14Binding = extensionRegistry.ResolveActiveExtension(
          {
            family: 'OC-REG-PROTOCOL-TRANSPORT',
            extension_id: input.transport_id,
            requested_epoch: null,
            now_tx: nowTx,
            now_utc_ms: nowUtcMs,
            root_key_set: anchors.rootKeySet,
            revocation_frontier: anchors.revocationFrontier,
            cap_token_chain: resolveS14Chain(input.cap_token_chain),
          },
          ctx
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwProtocolError('E_PROTO_TRANSPORT_NOT_FOUND', msg);
      }
      if (s14Binding.status !== 'ACTIVE') {
        throwProtocolError(
          'E_PROTO_TRANSPORT_NOT_FOUND',
          `Transport "${input.transport_id}" status is "${s14Binding.status}", expected "ACTIVE"`
        );
      }
      if (bound.epochs.has(s14Binding.active_epoch)) {
        pinnedEpochId = s14Binding.active_epoch;
      }

      // Check active hot-swaps: during PHASE_2_DUAL_EPOCH_DRAIN, new sessions pin new_epoch
      if (options.activeHotSwapIds) {
        for (const swapId of options.activeHotSwapIds) {
          try {
            const swap = extensionRegistry.GetHotSwapState(
              {
                swap_id: swapId,
                now_tx: nowTx,
                now_utc_ms: nowUtcMs,
                root_key_set: anchors.rootKeySet,
                revocation_frontier: anchors.revocationFrontier,
                cap_token_chain: resolveS14Chain(input.cap_token_chain),
              },
              ctx
            );
            if (
              swap.family === 'OC-REG-PROTOCOL-TRANSPORT' &&
              swap.extension_id === input.transport_id &&
              (swap.phase === 'PHASE_2_DUAL_EPOCH_DRAIN' ||
                swap.phase === 'PHASE_3_ATOMIC_CUTOVER') &&
              bound.epochs.has(swap.new_epoch)
            ) {
              pinnedEpochId = swap.new_epoch;
            }
          } catch {
            // Ignore unrelated or unknown hot-swap IDs
          }
        }
      }
    }

    const transportEpoch = bound.epochs.get(pinnedEpochId);
    if (!transportEpoch) {
      throwProtocolError(
        'E_PROTO_TRANSPORT_NOT_FOUND',
        `Bound epoch ${pinnedEpochId} missing for transport "${input.transport_id}"`
      );
    }

    if (transportEpoch.spec.protocol_family !== input.protocol_family) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        `Transport "${input.transport_id}" belongs to "${transportEpoch.spec.protocol_family}", requested "${input.protocol_family}"`
      );
    }

    // 4. Algebraic (major, minor, cap_vec) Meet (INV-PROTO-007)
    const transportSemver = transportEpoch.spec.semver;
    const clientSemver = input.client_version;
    if (clientSemver.major !== transportSemver.major) {
      const codec = transportEpoch.binding.manifest.codec_descriptor;
      const bridged =
        codec &&
        codec.bidirectional &&
        Math.min(codec.from_major, codec.to_major) <=
          Math.min(clientSemver.major, transportSemver.major) &&
        Math.max(codec.from_major, codec.to_major) >=
          Math.max(clientSemver.major, transportSemver.major);
      if (!bridged) {
        throwProtocolError(
          'E_PROTO_VERSION_INCOMPATIBLE',
          `Client major version ${clientSemver.major} incompatible with transport major ${transportSemver.major}`
        );
      }
    }

    const negotiated_version: ProtocolSemver = {
      major: transportSemver.major,
      minor: Math.min(clientSemver.minor, transportSemver.minor),
      patch: Math.min(clientSemver.patch, transportSemver.patch),
    };

    const transportCapSet = new Set(transportEpoch.spec.supported_cap_vec);
    const effectiveCapSet = new Set<string>();
    for (const cap of input.client_cap_vec) {
      if (transportCapSet.has(cap)) {
        effectiveCapSet.add(cap);
      }
    }
    const effective_cap_vec = [...effectiveCapSet].sort(compareUtf16);
    if (input.client_cap_vec.length > 0 && effective_cap_vec.length === 0) {
      throwProtocolError(
        'E_PROTO_VERSION_INCOMPATIBLE',
        'Empty algebraic capability vector intersection between client and transport'
      );
    }

    // 5. Snapshot, Autonomy & Dual-Clock Pinning
    const leafToken = input.cap_token_chain[input.cap_token_chain.length - 1]!;
    const trunkBranch = hypergraphStore.getBranch('trunk');
    const pinned_tx_snapshot: TxCommitHash = trunkBranch
      ? deepClone(trunkBranch.head_merkle_root)
      : ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'branch',
          profile: 'OC-CANON-JSON-v1',
          value: { branch_id: 'trunk', tx_seq: 0 },
        });

    const max_autonomy_tier = deriveMaxAutonomyTier(
      leafToken,
      options.maxAutonomyTier
    );
    const expires_at_tx = leafToken.not_after_tx;
    const expires_at_ns = leafToken.not_after_utc_ms * 1_000_000;

    const session_id = deriveDeterministicSessionUuidV7(input.eval_time_ns, {
      protocol_family: input.protocol_family,
      transport_id: input.transport_id,
      client_principal_id: input.client_principal.id,
      nonce: input.nonce,
      eval_time_tx: input.eval_time_tx,
    });

    const responseBody: Omit<
      SessionHandshakeResponse,
      'server_proof_digest' | 'server_signature'
    > = {
      session_id,
      protocol_family: input.protocol_family,
      transport_id: input.transport_id,
      negotiated_version,
      effective_cap_vec,
      session_cap_token: deepClone(leafToken),
      effective_lattice_scope: deepClone(input.requested_lattice_scope),
      max_autonomy_tier,
      pinned_tx_snapshot,
      epoch_id: pinnedEpochId,
      expires_at_tx,
      expires_at_ns,
    };

    const server_proof_digest = computeSessionServerProofDigest(responseBody);
    const server_signature = signProtocolDigest(
      server_proof_digest,
      serverPrincipal,
      serverPrivateKey
    );

    const response: SessionHandshakeResponse = {
      ...responseBody,
      server_proof_digest,
      server_signature,
    };

    const sessionRecord: ProtocolSessionRecord = {
      session_id,
      protocol_family: input.protocol_family,
      transport_id: input.transport_id,
      epoch_id: pinnedEpochId,
      negotiated_version,
      effective_cap_vec,
      client_principal: deepClone(input.client_principal),
      session_cap_token: deepClone(leafToken),
      cap_token_chain: deepClone(input.cap_token_chain),
      effective_lattice_scope: deepClone(input.requested_lattice_scope),
      requested_resource_scope: deepClone(input.requested_resource_scope),
      max_autonomy_tier,
      pinned_tx_snapshot: deepClone(pinned_tx_snapshot),
      expires_at_tx,
      expires_at_ns,
      opened_at_tx: input.eval_time_tx,
      opened_at_ns: input.eval_time_ns,
      closed: false,
      close_receipt: null,
    };
    sessions.set(session_id, sessionRecord);

    emitEvent({
      event_id: 'OC-EVT-PROTO-SESSION-OPENED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(response),
    });

    return response;
  };

  const DelegateSessionCapability = (
    input: DelegateSessionCapabilityRequest,
    ctx?: ContractExecutionContext
  ): CapabilityToken => {
    if (!isPlainObject(input)) {
      throwProtocolError(
        'E_PROTO_DELEGATION_VIOLATION',
        'Missing DelegateSessionCapabilityRequest'
      );
    }

    if (
      !Number.isFinite(input.child_not_before_ns) ||
      !Number.isFinite(input.child_not_after_ns) ||
      !Number.isFinite(input.eval_time_ns) ||
      input.child_not_before_ns < 0 ||
      input.child_not_after_ns < input.child_not_before_ns ||
      input.eval_time_ns < 0
    ) {
      throwProtocolError(
        'E_PROTO_DELEGATION_VIOLATION',
        'Invalid nanosecond bounds in DelegateSessionCapabilityRequest'
      );
    }

    const session = assertActiveSession(
      sessions,
      input.session_id,
      input.eval_time_tx,
      input.eval_time_ns
    );

    const anchors = resolveTrustAnchors(options, input.revocation_frontier);
    if (!anchors.rootKeySet || !anchors.revocationFrontier) {
      throwProtocolError(
        'E_PROTO_REVOCATION_STALE',
        'Active RootKeySet and fresh RevocationFrontier are required for DelegateSessionCapability',
        true
      );
    }

    const child_not_before_utc_ms = Math.floor(input.child_not_before_ns / 1_000_000);
    const child_not_after_utc_ms = Math.floor(input.child_not_after_ns / 1_000_000);
    const now_utc_ms = Math.floor(input.eval_time_ns / 1_000_000);

    // Ensure session scope & lease monotonicity (INV-PROTO-006)
    if (!isLatticeScopeRefinedBy(input.attenuated_lattice_scope, session.effective_lattice_scope)) {
      throwProtocolError(
        'E_PROTO_DELEGATION_VIOLATION',
        'attenuated_lattice_scope widens session effective_lattice_scope'
      );
    }
    if (
      input.child_not_after_tx > session.expires_at_tx ||
      input.child_not_after_ns > session.expires_at_ns
    ) {
      throwProtocolError(
        'E_PROTO_DELEGATION_VIOLATION',
        'Child delegation lease exceeds active session expiry'
      );
    }

    verifyProtocolCapability({
      tokenChain: input.parent_chain,
      requiredAction: 'OC-CAP-PROTO-DELEGATE',
      requiredLatticeScope: input.attenuated_lattice_scope,
      requiredResourceScope: input.attenuated_resource_scope,
      rootKeySet: anchors.rootKeySet,
      revocationFrontier: anchors.revocationFrontier,
      nowTx: input.eval_time_tx,
      nowUtcMs: now_utc_ms,
      requireTcbVerification: true,
      ctx,
    });

    try {
      const childToken = AttenuateCapability(
        {
          token_id: input.token_id,
          parent_chain: input.parent_chain,
          child_subject: input.delegate_principal,
          attenuated_actions: input.attenuated_actions,
          attenuated_lattice_scope: input.attenuated_lattice_scope,
          attenuated_resource_scope: input.attenuated_resource_scope,
          child_not_before_tx: input.child_not_before_tx,
          child_not_after_tx: input.child_not_after_tx,
          child_not_before_utc_ms,
          child_not_after_utc_ms,
          child_max_delegation_depth: input.child_max_delegation_depth,
          revocation_epoch: input.revocation_epoch,
          nonce: input.nonce,
          issuer_signature: input.issuer_signature,
          root_key_set: anchors.rootKeySet,
          revocation_frontier: anchors.revocationFrontier,
          now_tx: input.eval_time_tx,
          now_utc_ms,
        },
        ctx
      );

      delegatedChains.set(childToken.token_digest.digest_hex, [
        ...deepClone(input.parent_chain),
        deepClone(childToken),
      ]);

      return childToken;
    } catch (err) {
      mapTcbErrorToProtocol(err, 'E_PROTO_DELEGATION_VIOLATION');
    }
  };

  const CloseSession = (
    input: CloseSessionRequest,
    ctx?: ContractExecutionContext
  ): SessionCloseReceipt => {
    if (!isPlainObject(input)) {
      throwProtocolError('E_PROTO_SESSION_NOT_FOUND', 'Missing CloseSessionRequest');
    }

    const session = sessions.get(input.session_id);
    if (!session) {
      throwProtocolError(
        'E_PROTO_SESSION_NOT_FOUND',
        `Session "${input.session_id}" not found`
      );
    }

    const anchors = resolveTrustAnchors(options);
    const { nowTx, nowUtcMs } = resolveEvalTimestamps({
      evalTimeNs: input.eval_time_ns,
      ctx,
      fallbackTx: session.opened_at_tx,
      revocationFrontier: anchors.revocationFrontier,
    });
    const requireTcb =
      options.requireTcbVerification ?? anchors.rootKeySet !== undefined;

    const tokenChain = resolveTokenChainForCall({
      capToken: input.cap_token,
      session,
      delegatedChains,
      options,
    });

    verifyProtocolCapability({
      tokenChain,
      requiredAction: 'OC-CAP-PROTO-SESSION-CLOSE',
      requiredLatticeScope: GLOBAL_LATTICE_SCOPE,
      requiredResourceScope: options.requiredResourceScope ?? DEFAULT_S07_RESOURCE_SCOPE,
      rootKeySet: anchors.rootKeySet,
      revocationFrontier: anchors.revocationFrontier,
      nowTx,
      nowUtcMs,
      requireTcbVerification: requireTcb,
      ctx,
    });

    if (session.closed && session.close_receipt) {
      return deepClone(session.close_receipt);
    }

    const receipt: SessionCloseReceipt = {
      session_id: session.session_id,
      closed_at_tx: nowTx,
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
  };

  const authorizeVerbSessionAndCapability = (params: {
    sessionId: SessionId;
    requiredAction: 'OC-CAP-PROTO-QUERY' | 'OC-CAP-PROTO-SIMULATE' | 'OC-CAP-PROTO-ACT';
    capToken: CapabilityToken;
    revocationFrontier: RevocationFrontier;
    evalTimeNs: number;
    targetCoord?: LatticeCoord;
    ctx?: ContractExecutionContext;
  }): {
    session: ProtocolSessionRecord;
    nowTx: number;
    nowUtcMs: number;
  } => {
    const existingSession = sessions.get(params.sessionId);
    const anchors = resolveTrustAnchors(options, params.revocationFrontier);
    const { nowTx, nowUtcMs } = resolveEvalTimestamps({
      evalTimeNs: params.evalTimeNs,
      ctx: params.ctx,
      fallbackTx: existingSession?.opened_at_tx ?? getCurrentTrunkTxSeq(),
      revocationFrontier: anchors.revocationFrontier,
    });

    const session = assertActiveSession(
      sessions,
      params.sessionId,
      nowTx,
      params.evalTimeNs
    );

    const requiredLatticeScope = params.targetCoord
      ? expandLatticeCoordToScope(params.targetCoord, params.capToken, options)
      : session.effective_lattice_scope;

    if (
      params.targetCoord &&
      !isLatticeScopeRefinedBy(
        expandLatticeCoordToScope(params.targetCoord, null, options),
        session.effective_lattice_scope
      )
    ) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        `Requested coordinate falls outside session "${session.session_id}" effective_lattice_scope`
      );
    }

    const requireTcb =
      options.requireTcbVerification ?? anchors.rootKeySet !== undefined;
    const tokenChain = resolveTokenChainForCall({
      capToken: params.capToken,
      session,
      delegatedChains,
      options,
    });

    verifyProtocolCapability({
      tokenChain,
      requiredAction: params.requiredAction,
      requiredLatticeScope,
      requiredResourceScope: session.requested_resource_scope,
      rootKeySet: anchors.rootKeySet,
      revocationFrontier: anchors.revocationFrontier,
      nowTx,
      nowUtcMs,
      requireTcbVerification: requireTcb,
      ctx: params.ctx,
    });

    return { session, nowTx, nowUtcMs };
  };

  const ExecuteQuery = (
    input: QueryVerbRequest,
    ctx?: ContractExecutionContext
  ): QueryVerbResponse => {
    if (!isPlainObject(input)) {
      throwProtocolError('E_PROTO_CAPABILITY_DENIED', 'Missing QueryVerbRequest');
    }

    const preservedExtensions = extractPreservedExtensions(
      input as unknown as Record<string, unknown>,
      QUERY_REQUEST_KNOWN_KEYS
    );

    const { session, nowTx } = authorizeVerbSessionAndCapability({
      sessionId: input.session_id,
      requiredAction: 'OC-CAP-PROTO-QUERY',
      capToken: input.cap_token,
      revocationFrontier: input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      targetCoord: input.lattice_coord,
      ctx,
    });

    const { projection, txCommitHash } = resolveEffectiveProjectionForBranch({
      branchId: input.branch_id,
      txTime: input.tx_time,
      validTimeNs: input.valid_time_ns,
      latticeCoord: input.lattice_coord,
      entityIds: input.entity_ids,
      evalTimeNs: input.eval_time_ns,
      capToken: input.cap_token,
      ctx,
    });

    const directive = synthesizeDirective({
      projection,
      surfaceRoute: input.surface_route,
      branchId: input.branch_id,
      evalTimeNs: input.eval_time_ns,
      autonomyTier: session.max_autonomy_tier,
    });

    const s06CompileToken = resolveSubToken(
      input.cap_token,
      'OC-CAP-SURF-COMPILE',
      options.s06CapToken
    );

    const agentIr = dualCompiler.CompileAgentSurface(
      {
        projection,
        directive,
        canonical_profile: 'OC-CANON-JSON-v1',
        compiler_plugin_id: null,
        eval_time_ns: input.eval_time_ns,
        cap_token: s06CompileToken,
      },
      ctx
    );

    const agent_surfaces: AgentSurfaceIR[] = [agentIr];
    const parity_proofs: CrossSurfaceParityProof[] = [];

    if (input.include_parity_proof) {
      const parityProof = buildMcpParityProof({
        projection,
        directive,
        agentIr,
        surfaceRoute: input.surface_route,
        session,
        evalTx: nowTx,
        evalTimeNs: input.eval_time_ns,
        callerCapToken: input.cap_token,
        ctx,
      });
      parity_proofs.push(parityProof);
    }

    const validWindow: ValidWindow = {
      valid_from_ns: input.valid_time_ns,
      valid_to_ns: input.valid_time_ns + 1,
    };

    const envelope = buildDeterministicResponseEnvelope({
      sessionId: session.session_id,
      verb: 'QUERY',
      txSnapshotHash: txCommitHash,
      validTimeWindow: validWindow,
      latticeCoord: input.lattice_coord,
      rawPayload: {
        branch_id: input.branch_id,
        surface_route: input.surface_route,
        agent_surfaces,
        parity_proofs,
      },
      proofReceipts: parity_proofs.map((p) => p.parity_receipt),
      parityProofDigest:
        parity_proofs.length > 0 ? parity_proofs[0]!.proof_digest : null,
      preservedExtensions,
      responderPrincipal,
      responderPrivateKey,
    });

    return {
      envelope,
      agent_surfaces,
      parity_proofs,
    };
  };

  const predictMergeConflictsNonMutating = (params: {
    sourceBranchId: BranchId;
    targetBranchId: BranchId;
    requestNonce: string;
    evalTimeNs: number;
    s02CapToken: CapabilityToken;
    ctx?: ContractExecutionContext;
  }): ConflictItem[] => {
    const srcHeader = hypergraphStore.getBranch(params.sourceBranchId);
    const tgtHeader = hypergraphStore.getBranch(params.targetBranchId);
    if (!srcHeader || !tgtHeader) {
      throwProtocolError(
        'E_PROTO_SNAPSHOT_MISMATCH',
        `Branch "${!srcHeader ? params.sourceBranchId : params.targetBranchId}" not found`
      );
    }

    // Fork two ephemeral shadow branches so neither sourceBranchId nor targetBranchId is mutated!
    const shadowSrc = hypergraphStore.ForkBranch(
      {
        parent_branch_id: params.sourceBranchId,
        base_tx_time: 'LATEST',
        valid_window_scope: deepClone(srcHeader.valid_window_scope),
        lattice_scope: deepClone(srcHeader.lattice_scope),
        request_nonce: `${params.requestNonce}:shadow-src`,
        eval_time_ns: params.evalTimeNs,
        cap_token: params.s02CapToken,
      },
      params.ctx
    );
    const shadowTgt = hypergraphStore.ForkBranch(
      {
        parent_branch_id: params.targetBranchId,
        base_tx_time: 'LATEST',
        valid_window_scope: deepClone(tgtHeader.valid_window_scope),
        lattice_scope: deepClone(tgtHeader.lattice_scope),
        request_nonce: `${params.requestNonce}:shadow-tgt`,
        eval_time_ns: params.evalTimeNs,
        cap_token: params.s02CapToken,
      },
      params.ctx
    );

    try {
      hypergraphStore.ResolveAndMerge(
        {
          source_branch_id: shadowSrc.branch_id,
          target_branch_id: shadowTgt.branch_id,
          merge_policy: 'STRICT_FAIL_ON_CONFLICT',
          resolution_attestations: [],
          request_nonce: `${params.requestNonce}:shadow-merge`,
          eval_time_ns: params.evalTimeNs,
          cap_token: params.s02CapToken,
        },
        params.ctx
      );
      return [];
    } catch (err) {
      if (err instanceof ConflictMergeError) {
        return deepClone(err.conflict_bundle.conflicts);
      }
      throw err;
    }
  };

  const SimulateBranchAction = (
    input: SimulateBranchActionRequest,
    ctx?: ContractExecutionContext
  ): SimulateBranchActionResponse => {
    if (!isPlainObject(input)) {
      throwProtocolError(
        'E_PROTO_CAPABILITY_DENIED',
        'Missing SimulateBranchActionRequest'
      );
    }

    const preservedExtensions = extractPreservedExtensions(
      input as unknown as Record<string, unknown>,
      SIMULATE_REQUEST_KNOWN_KEYS
    );

    const { session } = authorizeVerbSessionAndCapability({
      sessionId: input.session_id,
      requiredAction: 'OC-CAP-PROTO-SIMULATE',
      capToken: input.cap_token,
      revocationFrontier: input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      targetCoord: input.lattice_coord,
      ctx,
    });

    const s02ForkToken = resolveSubToken(
      input.cap_token,
      'OC-CAP-GRAPH-BRANCH-FORK',
      options.s02CapToken
    );
    const s02WriteToken = resolveSubToken(
      input.cap_token,
      'OC-CAP-GRAPH-WRITE',
      options.s02CapToken
    );
    const s02ReadToken = resolveSubToken(
      input.cap_token,
      'OC-CAP-GRAPH-READ',
      options.s02CapToken
    );
    const s02MergeToken = resolveSubToken(
      input.cap_token,
      'OC-CAP-GRAPH-BRANCH-MERGE',
      options.s02CapToken
    );

    // 1. Fork isolated CoW SpeculativeBranch (trunk untouched)
    const speculativeBranch = hypergraphStore.ForkBranch(
      {
        parent_branch_id: input.base_branch_id,
        base_tx_time: 'LATEST',
        valid_window_scope: deepClone(input.valid_window_scope),
        lattice_scope: deepClone(input.lattice_coord),
        request_nonce: `${input.request_nonce}:fork`,
        eval_time_ns: input.eval_time_ns,
        cap_token: s02ForkToken,
      },
      ctx
    );

    let specHeadHash = deepClone(speculativeBranch.head_merkle_root);

    // 2. Apply candidate hypergraph edits inside speculativeBranch
    if (input.proposed_nodes.length > 0 || input.proposed_edges.length > 0) {
      const appendReceipt = hypergraphStore.AppendAssertion(
        {
          branch_id: speculativeBranch.branch_id,
          nodes: deepClone(input.proposed_nodes),
          edges: deepClone(input.proposed_edges),
          valid_window: deepClone(input.valid_window_scope),
          lattice_coord: deepClone(input.lattice_coord),
          overlap_policy: 'STRICT_REJECT',
          request_nonce: `${input.request_nonce}:append`,
          eval_time_ns: input.eval_time_ns,
          cap_token: s02WriteToken,
        },
        ctx
      );
      specHeadHash = deepClone(appendReceipt.tx_commit_hash);
    }

    // 3. Dry-run candidate FSM transitions via S03::SimulateTransition
    const fsm_simulations: TransitionSimulationResult[] = [];
    for (const txReq of input.fsm_transitions) {
      const simToken = resolveSubToken(
        txReq.cap_token,
        'OC-CAP-FSM-INSTANCE-READ',
        options.s03CapToken
      );
      const simRes = fsmEngine.SimulateTransition(
        {
          ...txReq,
          cap_token: simToken,
        },
        ctx
      );
      fsm_simulations.push(simRes);
    }

    // 4. Compute SemanticDelta & check prospective merge conflicts without mutating target
    const semantic_delta = hypergraphStore.DiffBranch(
      {
        branch_a: input.base_branch_id,
        branch_b: speculativeBranch.branch_id,
        valid_window: deepClone(input.valid_window_scope),
        lattice_scope: deepClone(input.lattice_coord),
        eval_time_ns: input.eval_time_ns,
        cap_token: s02ReadToken,
      },
      ctx
    );

    const compareTargetBranchId = input.target_branch_id ?? input.base_branch_id;
    const predicted_conflicts = predictMergeConflictsNonMutating({
      sourceBranchId: speculativeBranch.branch_id,
      targetBranchId: compareTargetBranchId,
      requestNonce: `${input.request_nonce}:predict`,
      evalTimeNs: input.eval_time_ns,
      s02CapToken: createInternalBridgeToken([
        'OC-CAP-GRAPH-BRANCH-FORK',
        'OC-CAP-GRAPH-BRANCH-MERGE',
      ]),
      ctx,
    });
    void s02MergeToken;

    // 5. Optionally compile simulated AgentSurfaceIR via S06
    const simulated_surfaces: AgentSurfaceIR[] = [];
    if (input.compile_agent_surface) {
      const { projection } = resolveEffectiveProjectionForBranch({
        branchId: speculativeBranch.branch_id,
        txTime: 'LATEST',
        validTimeNs: input.valid_window_scope.valid_from_ns,
        latticeCoord: input.lattice_coord,
        entityIds: [],
        evalTimeNs: input.eval_time_ns,
        capToken: input.cap_token,
        ctx,
      });
      const directive = synthesizeDirective({
        projection,
        surfaceRoute: null,
        branchId: speculativeBranch.branch_id,
        evalTimeNs: input.eval_time_ns,
        autonomyTier: session.max_autonomy_tier,
      });
      const s06CompileToken = resolveSubToken(
        input.cap_token,
        'OC-CAP-SURF-COMPILE',
        options.s06CapToken
      );
      const simSurface = dualCompiler.CompileAgentSurface(
        {
          projection,
          directive,
          canonical_profile: 'OC-CANON-JSON-v1',
          compiler_plugin_id: null,
          eval_time_ns: input.eval_time_ns,
          cap_token: s06CompileToken,
        },
        ctx
      );
      simulated_surfaces.push(simSurface);
    }

    const would_commit_cleanly =
      predicted_conflicts.length === 0 &&
      fsm_simulations.every((sim) => sim.would_succeed);

    const envelope = buildDeterministicResponseEnvelope({
      sessionId: session.session_id,
      verb: 'SIMULATE_BRANCH_ACTION',
      txSnapshotHash: specHeadHash,
      validTimeWindow: input.valid_window_scope,
      latticeCoord: input.lattice_coord,
      rawPayload: {
        speculative_branch_id: speculativeBranch.branch_id,
        semantic_delta,
        predicted_conflicts,
        fsm_simulations,
        simulated_surfaces,
        would_commit_cleanly,
      },
      proofReceipts: [],
      parityProofDigest: null,
      preservedExtensions,
      responderPrincipal,
      responderPrivateKey,
    });

    const response: SimulateBranchActionResponse = {
      envelope,
      speculative_branch_id: speculativeBranch.branch_id,
      semantic_delta,
      predicted_conflicts,
      fsm_simulations,
      simulated_surfaces,
      would_commit_cleanly,
    };

    emitEvent({
      event_id: 'OC-EVT-PROTO-SIMULATE-EXECUTED',
      emission_guarantee: 'best-effort-telemetry',
      payload: deepClone(response),
    });

    return response;
  };

  const ExecuteAct = (
    input: ActVerbRequest,
    ctx?: ContractExecutionContext
  ): ActVerbResponse => {
    if (!isPlainObject(input)) {
      throwProtocolError('E_PROTO_CAPABILITY_DENIED', 'Missing ActVerbRequest');
    }

    const preservedExtensions = extractPreservedExtensions(
      input as unknown as Record<string, unknown>,
      ACT_REQUEST_KNOWN_KEYS
    );

    const { session, nowTx, nowUtcMs } = authorizeVerbSessionAndCapability({
      sessionId: input.session_id,
      requiredAction: 'OC-CAP-PROTO-ACT',
      capToken: input.cap_token,
      revocationFrontier: input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      ctx,
    });

    // Gate 1: Optimistic Snapshot Check
    const targetBranch = hypergraphStore.getBranch(input.target_branch_id);
    if (
      !targetBranch ||
      !contentDigestEquals(
        targetBranch.head_merkle_root,
        input.expected_tx_snapshot_hash
      )
    ) {
      return emitActRejection(
        {
          session_id: session.session_id,
          error_code: 'E_PROTO_SNAPSHOT_MISMATCH',
          expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
          conflict_bundle: null,
        },
        'E_PROTO_SNAPSHOT_MISMATCH',
        `Target branch "${input.target_branch_id}" head snapshot does not match expected_tx_snapshot_hash`,
        true
      );
    }

    // Gate 2: ProofReceipt Verification via S01::VerifyProofReceipt
    if (input.proof_receipts.length > 0) {
      const anchors = resolveTrustAnchors(options, input.revocation_frontier);
      const {
        rootKeySet,
        revocationFrontier,
        trustedVerifiers,
        committedMerkleRoots,
      } = anchors;
      if (
        !rootKeySet ||
        !revocationFrontier ||
        !trustedVerifiers ||
        !committedMerkleRoots
      ) {
        return emitActRejection(
          {
            session_id: session.session_id,
            error_code: 'E_PROTO_PROOF_VERIFICATION_FAILED',
            expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
            conflict_bundle: null,
          },
          'E_PROTO_PROOF_VERIFICATION_FAILED',
          'RootKeySet, RevocationFrontier, TrustedVerifierRegistry, and committedMerkleRoots are required to verify ExecuteAct ProofReceipts'
        );
      }

      for (const receipt of input.proof_receipts) {
        try {
          VerifyProofReceipt(
            {
              receipt,
              expected_artifact_digest: receipt.artifact_digest,
              expected_proof_kind: receipt.proof_kind,
              expected_lattice_scope: receipt.lattice_scope,
              committed_merkle_roots: committedMerkleRoots,
              trusted_verifiers: trustedVerifiers,
              root_key_set: rootKeySet,
              revocation_frontier: revocationFrontier,
              now_tx: nowTx,
              now_utc_ms: nowUtcMs,
            },
            ctx
          );
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          return emitActRejection(
            {
              session_id: session.session_id,
              error_code: 'E_PROTO_PROOF_VERIFICATION_FAILED',
              expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
              conflict_bundle: null,
            },
            'E_PROTO_PROOF_VERIFICATION_FAILED',
            msg
          );
        }
      }
    }

    // Gate 3 Pre-Flight: Simulate initial FSM transition per instance so we fail closed before mutating anything
    const seenInstances = new Set<string>();
    for (const txReq of input.fsm_transitions) {
      if (seenInstances.has(txReq.instance_id)) continue;
      seenInstances.add(txReq.instance_id);
      const simToken = resolveSubToken(
        txReq.cap_token,
        'OC-CAP-FSM-INSTANCE-READ',
        options.s03CapToken
      );
      try {
        const mergedProofs =
          txReq.proof_receipts.length > 0
            ? txReq.proof_receipts
            : input.proof_receipts;
        const mergedQuorums =
          txReq.quorum_attestations.length > 0
            ? txReq.quorum_attestations
            : input.quorum_attestations;
        const sim = fsmEngine.SimulateTransition(
          {
            ...txReq,
            proof_receipts: mergedProofs,
            quorum_attestations: mergedQuorums,
            cap_token: simToken,
          },
          ctx
        );
        if (!sim.would_succeed) {
          emitActRejection(
            {
              session_id: session.session_id,
              error_code: 'E_PROTO_FSM_TRANSITION_REJECTED',
              expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
              conflict_bundle: null,
            },
            'E_PROTO_FSM_TRANSITION_REJECTED',
            `FSM transition dry-run rejected for instance "${txReq.instance_id}" (${sim.rejection_code ?? 'E_FSM_GUARD_PREDICATE_FALSE'})`
          );
        }
      } catch (err) {
        if (err instanceof ContractError && err.code.startsWith('E_PROTO_')) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        emitActRejection(
          {
            session_id: session.session_id,
            error_code: 'E_PROTO_FSM_TRANSITION_REJECTED',
            expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
            conflict_bundle: null,
          },
          'E_PROTO_FSM_TRANSITION_REJECTED',
          msg
        );
      }
    }

    // Gate 4: Conflict-Free Branch Merge via S02::ResolveAndMerge
    let merge_committed = false;
    let committed_tx_hash: TxCommitHash = deepClone(targetBranch.head_merkle_root);

    if (input.source_branch_id !== null) {
      const s02MergeToken = resolveSubToken(
        input.cap_token,
        'OC-CAP-GRAPH-BRANCH-MERGE',
        options.s02CapToken
      );
      try {
        const mergeResult = hypergraphStore.ResolveAndMerge(
          {
            source_branch_id: input.source_branch_id,
            target_branch_id: input.target_branch_id,
            merge_policy: 'STRICT_FAIL_ON_CONFLICT',
            resolution_attestations: [],
            request_nonce: input.request_nonce,
            eval_time_ns: input.eval_time_ns,
            cap_token: s02MergeToken,
          },
          ctx
        );
        merge_committed = true;
        committed_tx_hash = deepClone(mergeResult.merge_tx_commit_hash);
      } catch (err) {
        if (err instanceof ConflictMergeError) {
          emitActRejection(
            {
              session_id: session.session_id,
              error_code: 'E_PROTO_MERGE_CONFLICT_BLOCKED',
              expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
              conflict_bundle: deepClone(err.conflict_bundle),
            },
            'E_PROTO_MERGE_CONFLICT_BLOCKED',
            err.message
          );
        }
        const msg = err instanceof Error ? err.message : String(err);
        emitActRejection(
          {
            session_id: session.session_id,
            error_code: 'E_PROTO_MERGE_CONFLICT_BLOCKED',
            expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
            conflict_bundle: null,
          },
          'E_PROTO_MERGE_CONFLICT_BLOCKED',
          msg
        );
      }
    }

    // Gate 3 Commit: Execute S03::RequestTransition for every transition
    const transition_receipts: TransitionReceipt[] = [];
    for (const txReq of input.fsm_transitions) {
      const fsmToken = resolveSubToken(
        txReq.cap_token,
        'OC-CAP-FSM-TRANSITION-EXECUTE',
        options.s03CapToken
      );
      try {
        const mergedProofs =
          txReq.proof_receipts.length > 0
            ? txReq.proof_receipts
            : input.proof_receipts;
        const mergedQuorums =
          txReq.quorum_attestations.length > 0
            ? txReq.quorum_attestations
            : input.quorum_attestations;
        const receipt = fsmEngine.RequestTransition(
          {
            ...txReq,
            proof_receipts: mergedProofs,
            quorum_attestations: mergedQuorums,
            cap_token: fsmToken,
          },
          ctx
        );
        transition_receipts.push(receipt);
        if (!merge_committed) {
          committed_tx_hash = deepClone(receipt.tx_commit_hash);
        }
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        emitActRejection(
          {
            session_id: session.session_id,
            error_code: 'E_PROTO_FSM_TRANSITION_REJECTED',
            expected_tx_snapshot_hash: deepClone(input.expected_tx_snapshot_hash),
            conflict_bundle: null,
          },
          'E_PROTO_FSM_TRANSITION_REJECTED',
          msg
        );
      }
    }

    const updatedTarget = hypergraphStore.getBranch(input.target_branch_id);
    if (updatedTarget && !merge_committed && transition_receipts.length === 0) {
      committed_tx_hash = deepClone(updatedTarget.head_merkle_root);
    }

    const latticeCoord: LatticeCoord =
      transition_receipts.length > 0
        ? deepClone(transition_receipts[0]!.lattice_coord)
        : {
            brand:
              session.effective_lattice_scope.brand.mode === 'EXACT_SET'
                ? (session.effective_lattice_scope.brand.values[0] ?? '*')
                : '*',
            region:
              session.effective_lattice_scope.region.mode === 'EXACT_SET'
                ? (session.effective_lattice_scope.region.values[0] ?? '*')
                : '*',
            locale:
              session.effective_lattice_scope.locale.mode === 'EXACT_SET'
                ? (session.effective_lattice_scope.locale.values[0] ?? '*')
                : '*',
            channel:
              session.effective_lattice_scope.channel.mode === 'EXACT_SET'
                ? (session.effective_lattice_scope.channel.values[0] ?? '*')
                : '*',
          };

    const validWindow: ValidWindow =
      transition_receipts.length > 0
        ? deepClone(transition_receipts[0]!.valid_window)
        : {
            valid_from_ns: input.eval_time_ns,
            valid_to_ns: input.eval_time_ns + 1,
          };

    const envelope = buildDeterministicResponseEnvelope({
      sessionId: session.session_id,
      verb: 'ACT',
      txSnapshotHash: committed_tx_hash,
      validTimeWindow: validWindow,
      latticeCoord,
      rawPayload: {
        committed_tx_hash,
        transition_receipts,
        merge_committed,
      },
      proofReceipts: input.proof_receipts,
      parityProofDigest: null,
      preservedExtensions,
      responderPrincipal,
      responderPrivateKey,
    });

    const response: ActVerbResponse = {
      envelope,
      committed_tx_hash,
      transition_receipts,
      merge_committed,
    };

    emitEvent({
      event_id: 'OC-EVT-PROTO-ACT-COMMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(response),
    });

    return response;
  };

  return {
    BindProtocolTransport,
    NegotiateSession,
    DelegateSessionCapability,
    CloseSession,
    ExecuteQuery,
    SimulateBranchAction,
    ExecuteAct,
    getSession(sessionId) {
      const s = sessions.get(sessionId);
      return s ? deepFreeze(deepClone(s)) : undefined;
    },
    getBoundTransport(transportId) {
      const t = boundTransports.get(transportId);
      return t
        ? {
            transport_id: t.transport_id,
            active_epoch: t.active_epoch,
            epochs: new Map(t.epochs),
          }
        : undefined;
    },
    getEvents() {
      return [...events];
    },
    getHypergraphStore() {
      return hypergraphStore;
    },
    getLatticeResolver() {
      return latticeResolver;
    },
    getFsmEngine() {
      return fsmEngine;
    },
    getDualCompiler() {
      return dualCompiler;
    },
    getExtensionRegistry() {
      return extensionRegistry;
    },
    getResponderIdentity() {
      return {
        principal: deepClone(responderPrincipal),
        privateKey: responderPrivateKey,
      };
    },
  };
}
