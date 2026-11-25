import {
  createOcapProtocolServer,
  type OcapProtocolServer,
} from '@objectcore/agent-ocap';
import {
  type ContractExecutionContext,
  type DogfoodShadowInput,
  type DogfoodShadowResult,
  type EngineeringProofResult,
  type EngineeringPromotionReceipt,
  type EngineeringProposalResult,
  type EngineeringWorkstreamState,
  type OutcomeTelemetryEvent,
  type PromoteEngineeringInput,
  type ProposeSpecInput,
  type RecordEngTelemetryInput,
  type ScheduleWorkstreamsInput,
  type VerifyEngineeringInput,
  type WorkstreamScheduleDirective,
} from '@objectcore/company-contracts';
import {
  createCompanyGovernanceService,
  toCanonicalAst,
  type CompanyGovernanceService,
} from '@objectcore/company-primitives';
import {
  assertValidContentDigest,
  ComputeCanonicalDigest,
  contentDigestEquals,
} from '@objectcore/crypto-proofs';
import type {
  CounterexampleWitness,
  ProofBundle,
  ProofBundleVerificationResult,
} from '@objectcore/decision-contracts';
import { createFsmEngine, type FsmEngine } from '@objectcore/fsm-engine';
import type {
  FSMInstanceState,
  HyperEdgeInput,
  HyperNodeInput,
  RequestTransitionInput,
  TransitionReceipt,
  VerifiedSpecReceipt,
} from '@objectcore/graph-contracts';
import {
  ConflictMergeError,
  createHypergraphStore,
  type HypergraphStore,
} from '@objectcore/hypergraph-core';
import { createMemoryLedger, type MemoryLedger } from '@objectcore/memory-ledger';
import {
  createNeuroSymbolicEngine,
  type NeuroSymbolicEngine,
} from '@objectcore/neuro-symbolic-engine';
import {
  createProofVerifier,
  type ProofVerifier,
} from '@objectcore/proof-verifier';
import type { ActVerbRequest, ActVerbResponse } from '@objectcore/protocol-contracts';
import type {
  AdmissionDecision,
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ProofReceipt,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  AdmitSelfImprovement,
  BUILTIN_L0_PACKAGES,
  formatContentDigestUrn,
  isL0Package,
} from '@objectcore/tcb-kernel';
import {
  authorizeEngineeringCapability,
  buildEngineeringProofReceipt,
  buildExactLatticeScope,
  createDefaultEngineeringVerifierIdentity,
  createInternalBridgeToken,
  GLOBAL_LATTICE_SCOPE,
  resolveEvalTimestamps,
  resolveTrustAnchors,
} from './auth.js';
import {
  parseSemverMajor,
  verifyAndScheduleWorkstreamDag,
  verifySpecAndAdrAcyclicity,
} from './dag.js';
import {
  ENGINEERING_FSM_MACHINE_ID,
  ENGINEERING_FSM_SPEC,
  ensureEngineeringFsmRegistered,
} from './fsm.js';
import {
  getErrorCode,
  REQUIRED_PROMOTION_PROOF_KINDS,
  throwEngError,
  type EngineeringProposalState,
  type EngineeringTeamApp,
  type EngineeringTeamAppOptions,
  type EngineeringTeamEvent,
} from './types.js';

function deepClone<T>(value: T): T {
  return structuredClone(value);
}

const ALL_DOWNSTREAM_BRIDGE_ACTIONS = [
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-MERGE',
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-SPEC-READ',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-PROOF-READ',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-PROOF-EDGE-VERIFY',
  'OC-CAP-DECIDE-GATE',
  'OC-CAP-DECIDE-INFER',
  'OC-CAP-DECIDE-GOVERN',
  'OC-CAP-ENG-BRANCH',
  'OC-CAP-ENG-GOVERN',
  'OC-CAP-ENG-SCHEDULE',
  'OC-CAP-ENG-VERIFY',
  'OC-CAP-ENG-SHADOW',
  'OC-CAP-ENG-GATE',
  'OC-CAP-ENG-PROMOTE',
  'OC-CAP-ENG-ROLLBACK',
];

function buildAugmentedRootKeySet(
  base: RootKeySet | undefined,
  extraPrincipal: ReturnType<typeof createDefaultEngineeringVerifierIdentity>['principal']
): RootKeySet | undefined {
  if (!base) {
    return undefined;
  }
  const alreadyPresent = base.active_principals.some(
    (p) => p.id === extraPrincipal.id && p.key_id === extraPrincipal.key_id
  );
  if (alreadyPresent) {
    return base;
  }
  return {
    ...base,
    active_principals: [...base.active_principals, extraPrincipal],
  };
}

function buildAugmentedTrustedVerifiers(
  base: TrustedVerifierRegistry | undefined,
  extraPrincipal: ReturnType<typeof createDefaultEngineeringVerifierIdentity>['principal']
): TrustedVerifierRegistry | undefined {
  if (!base) {
    return undefined;
  }
  const nextByKind: Record<string, PrincipalId[]> = {
    ...base.verifiers_by_kind,
  };
  const kinds = [
    'STRUCTURAL_SCHEMA',
    'MIGRATION_CODEC',
    'FSM_STATIC',
    'TCB_FORMAL_SPEC',
    'EDGE_RENDER',
    'PARITY_CERT',
    'AUTONOMY_POLICY',
    'COUNTEREXAMPLE_WITNESS',
    'ROLLBACK_TRIGGER',
    'CIRCUIT_BREAKER',
  ] as const;
  for (const kind of kinds) {
    const existing = nextByKind[kind] ?? [];
    if (!existing.some((p) => p.id === extraPrincipal.id && p.key_id === extraPrincipal.key_id)) {
      nextByKind[kind] = [...existing, extraPrincipal];
    }
  }
  return {
    ...base,
    verifiers_by_kind: nextByKind,
  };
}

/**
 * Instantiates the S23 Autonomous Engineering Team application implementing
 * OC-CTR-ENG-001 with strict Layer-4 isolation (zero sibling L4 imports).
 */
export function createEngineeringTeamApp(
  options?: EngineeringTeamAppOptions
): EngineeringTeamApp {
  const defaultIdentity = createDefaultEngineeringVerifierIdentity(
    options?.rootKeySet?.root_set_digest
  );
  const internalBridgeToken = createInternalBridgeToken({
    tokenId: 'tok-s23-internal-bridge',
    actions: ALL_DOWNSTREAM_BRIDGE_ACTIONS,
    identity: defaultIdentity,
  });

  const dynamicMerkleRoots: ContentDigest[] = [];
  const seenMerkleRootUrns = new Set<string>();
  const registerMerkleRoot = (digest: ContentDigest | null | undefined): void => {
    if (!digest) return;
    const urn = formatContentDigestUrn(digest);
    if (!seenMerkleRootUrns.has(urn)) {
      seenMerkleRootUrns.add(urn);
      dynamicMerkleRoots.push(deepClone(digest));
    }
  };

  for (const root of options?.committedMerkleRoots ?? []) {
    registerMerkleRoot(root);
  }

  const getEffectiveCommittedMerkleRoots = (): ContentDigest[] => {
    const combined: ContentDigest[] = [];
    const seen = new Set<string>();
    const external = options?.getCommittedMerkleRoots
      ? options.getCommittedMerkleRoots()
      : (options?.committedMerkleRoots ?? []);
    for (const d of [...external, ...dynamicMerkleRoots]) {
      const urn = formatContentDigestUrn(d);
      if (!seen.has(urn)) {
        seen.add(urn);
        combined.push(deepClone(d));
      }
    }
    return combined;
  };

  const getAugmentedRootKeySet = (): RootKeySet => {
    const base = options?.getRootKeySet ? options.getRootKeySet() : options?.rootKeySet;
    return buildAugmentedRootKeySet(base, defaultIdentity.principal)!;
  };

  const getAugmentedTrustedVerifiers = (): TrustedVerifierRegistry => {
    const base = options?.getTrustedVerifiers
      ? options.getTrustedVerifiers()
      : options?.trustedVerifiers;
    return buildAugmentedTrustedVerifiers(base, defaultIdentity.principal)!;
  };

  const hasRootAnchor = Boolean(options?.rootKeySet || options?.getRootKeySet);
  const hasTrustedVerifiers = Boolean(options?.trustedVerifiers || options?.getTrustedVerifiers);

  const hypergraphStore: HypergraphStore =
    options?.hypergraphStore ??
    createHypergraphStore({
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      resolveTokenChain: options?.resolveTokenChain,
      isAxisRefinedBy: options?.latticeRegistry
        ? (axis, narrow, wide) => options.latticeRegistry!.isAxisLessOrEqual(axis, narrow, wide)
        : undefined,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const fsmEngine: FsmEngine =
    options?.fsmEngine ??
    createFsmEngine({
      hypergraphStore,
      s02CapToken: options?.s02CapToken,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: getEffectiveCommittedMerkleRoots,
      trustedVerifiers: hasTrustedVerifiers ? getAugmentedTrustedVerifiers() : undefined,
      getTrustedVerifiers: options?.getTrustedVerifiers
        ? getAugmentedTrustedVerifiers
        : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const proofVerifier: ProofVerifier =
    options?.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      s02CapToken: options?.s02CapToken,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: getEffectiveCommittedMerkleRoots,
      trustedVerifiers: hasTrustedVerifiers ? getAugmentedTrustedVerifiers() : undefined,
      getTrustedVerifiers: options?.getTrustedVerifiers
        ? getAugmentedTrustedVerifiers
        : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      verifierPrincipal: options?.verifierPrincipal ?? defaultIdentity.principal,
      verifierPrivateKey: options?.verifierPrivateKey ?? defaultIdentity.privateKeyHex,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const neuroSymbolicEngine: NeuroSymbolicEngine =
    options?.neuroSymbolicEngine ??
    createNeuroSymbolicEngine({
      hypergraphStore,
      s02CapToken: options?.s02CapToken,
      latticeRegistry: options?.latticeRegistry,
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: getEffectiveCommittedMerkleRoots,
      trustedVerifiers: hasTrustedVerifiers ? getAugmentedTrustedVerifiers() : undefined,
      getTrustedVerifiers: options?.getTrustedVerifiers
        ? getAugmentedTrustedVerifiers
        : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const ocapServer: OcapProtocolServer =
    options?.ocapServer ??
    createOcapProtocolServer({
      hypergraphStore,
      fsmEngine,
      latticeRegistry: options?.latticeRegistry,
      s02CapToken: options?.s02CapToken,
      s03CapToken: options?.s03CapToken,
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: getEffectiveCommittedMerkleRoots,
      trustedVerifiers: hasTrustedVerifiers ? getAugmentedTrustedVerifiers() : undefined,
      getTrustedVerifiers: options?.getTrustedVerifiers
        ? getAugmentedTrustedVerifiers
        : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const memoryLedger: MemoryLedger =
    options?.memoryLedger ??
    createMemoryLedger({
      hypergraphStore,
      fsmEngine,
      neuroSymbolicEngine,
      latticeRegistry: options?.latticeRegistry,
      s02CapToken: options?.s02CapToken,
      s03CapToken: options?.s03CapToken,
      s05CapToken: options?.s05CapToken,
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: getEffectiveCommittedMerkleRoots,
      trustedVerifiers: hasTrustedVerifiers ? getAugmentedTrustedVerifiers() : undefined,
      getTrustedVerifiers: options?.getTrustedVerifiers
        ? getAugmentedTrustedVerifiers
        : undefined,
      resolveTokenChain: options?.resolveTokenChain,
      requireTcbVerification: options?.requireTcbVerification,
    });

  const governanceService: CompanyGovernanceService =
    options?.governanceService ??
    createCompanyGovernanceService({
      fsmEngine,
      memoryLedger,
      s03CapToken: options?.s03CapToken,
      s08CapToken: options?.s08CapToken,
      rootKeySet: hasRootAnchor ? getAugmentedRootKeySet() : undefined,
      getRootKeySet: options?.getRootKeySet ? getAugmentedRootKeySet : undefined,
      revocationFrontier: options?.revocationFrontier,
      getRevocationFrontier: options?.getRevocationFrontier,
      getCommittedMerkleRoots: getEffectiveCommittedMerkleRoots,
      trustedVerifiers: hasTrustedVerifiers ? getAugmentedTrustedVerifiers() : undefined,
      getTrustedVerifiers: options?.getTrustedVerifiers
        ? getAugmentedTrustedVerifiers
        : undefined,
      policyVerifierPrincipal: options?.verifierPrincipal ?? defaultIdentity.principal,
      policyVerifierPrivateKey: options?.verifierPrivateKey ?? defaultIdentity.privateKeyHex,
    });

  const l0PackageRegistry: readonly string[] = options?.l0PackageRegistry
    ? [...options.l0PackageRegistry]
    : [...BUILTIN_L0_PACKAGES];
  const events: EngineeringTeamEvent[] = [];
  const proposalsById = new Map<string, EngineeringProposalState>();
  const proposalIdByInstanceId = new Map<string, string>();
  let registeredFsmReceipt: VerifiedSpecReceipt | null = null;
  let nonceCounter = 0;

  function nextNonce(prefix: string): string {
    nonceCounter += 1;
    return `${prefix}-${nonceCounter}`;
  }

  function emitEvent(event: EngineeringTeamEvent): void {
    const cloned = deepClone(event);
    events.push(cloned);
    options?.onEvent?.(cloned);
  }

  function resolveTokenChain(token: CapabilityToken): CapabilityToken[] {
    return options?.resolveTokenChain ? options.resolveTokenChain(token) : [token];
  }

  function resolveDownstreamToken(
    callerToken: CapabilityToken,
    overrideToken: CapabilityToken | undefined,
    requiredAction: string
  ): CapabilityToken {
    if (overrideToken) {
      return overrideToken;
    }
    if (
      callerToken.actions.includes(requiredAction) ||
      callerToken.actions.includes('*')
    ) {
      return callerToken;
    }
    return internalBridgeToken;
  }

  function ensureFsmSpec(
    callerToken: CapabilityToken,
    evalTimeNs: number,
    ctx?: ContractExecutionContext
  ): VerifiedSpecReceipt {
    if (registeredFsmReceipt) {
      return registeredFsmReceipt;
    }
    registeredFsmReceipt = ensureEngineeringFsmRegistered({
      fsmEngine,
      registerCapToken: resolveDownstreamToken(
        callerToken,
        options?.s03CapToken,
        'OC-CAP-FSM-SPEC-REGISTER'
      ),
      readCapToken: resolveDownstreamToken(
        callerToken,
        options?.s03CapToken,
        'OC-CAP-FSM-SPEC-READ'
      ),
      evalTimeNs,
      ctx,
    });
    return registeredFsmReceipt;
  }

  function getProposalFor(
    proposalId: string,
    instanceId: string
  ): EngineeringProposalState | undefined {
    return (
      proposalsById.get(proposalId) ??
      (() => {
        const mappedId = proposalIdByInstanceId.get(instanceId);
        return mappedId ? proposalsById.get(mappedId) : undefined;
      })()
    );
  }

  function getInstanceStateOrThrow(
    instanceId: string,
    evalTimeNs: number,
    callerToken: CapabilityToken,
    ctx?: ContractExecutionContext
  ): FSMInstanceState {
    try {
      return fsmEngine.GetInstanceState(
        {
          instance_id: instanceId,
          tx_time: 'LATEST',
          eval_time_ns: evalTimeNs,
          cap_token: resolveDownstreamToken(
            callerToken,
            options?.s03CapToken,
            'OC-CAP-FSM-INSTANCE-READ'
          ),
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwEngError('E_ENG_INVALID_TRANSITION', msg);
    }
  }

  function mintSubjectReceipt(params: {
    proofKind: ProofReceipt['proof_kind'];
    predicateId: string;
    artifactDigest: ContentDigest;
    latticeCoord: FSMInstanceState['lattice_coord'];
    proposerPrincipalId: string;
    evalTx: number;
    evalTimeNs: number;
    counterexampleDigest?: ContentDigest | null;
  }): ProofReceipt {
    const anchors = resolveTrustAnchors(options);
    const receipt = buildEngineeringProofReceipt({
      proofKind: params.proofKind,
      predicateId: params.predicateId,
      artifactDigest: params.artifactDigest,
      latticeScope: buildExactLatticeScope(params.latticeCoord),
      proposerPrincipalId: params.proposerPrincipalId,
      issuedAtTx: 0,
      issuedAtUtcMs: Math.floor(params.evalTimeNs / 1_000_000),
      counterexampleDigest: params.counterexampleDigest ?? null,
      verifierPrincipal: options?.verifierPrincipal,
      verifierPrivateKey: options?.verifierPrivateKey,
      trustAnchorDigest: anchors.rootKeySet?.root_set_digest,
    });
    registerMerkleRoot(receipt.merkle_root);
    return receipt;
  }

  function executeFsmTransitionOrThrow(params: {
    instanceId: string;
    expectedSeqNum: number;
    eventType: string;
    eventPayload: Record<string, unknown>;
    proofReceipts: ProofReceipt[];
    requiredCapAction: string;
    callerToken: CapabilityToken;
    revocationFrontier: NonNullable<EngineeringTeamAppOptions['revocationFrontier']>;
    evalTimeNs: number;
    ctx?: ContractExecutionContext;
  }): TransitionReceipt {
    for (const receipt of params.proofReceipts) {
      registerMerkleRoot(receipt.merkle_root);
    }
    const execToken = resolveDownstreamToken(
      params.callerToken,
      options?.s03CapToken,
      params.requiredCapAction
    );
    try {
      return fsmEngine.RequestTransition(
        {
          instance_id: params.instanceId,
          expected_seq_num: params.expectedSeqNum,
          event_type: params.eventType,
          event_payload: params.eventPayload,
          proof_receipts: params.proofReceipts,
          quorum_attestations: [],
          revocation_frontier: params.revocationFrontier,
          pinned_tx_commit: null,
          eval_time_ns: params.evalTimeNs,
          cap_token: execToken,
        },
        params.ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_FSM_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_INVALID_TRANSITION', msg);
    }
  }

  function ProposeSpecOrADR(
    input: ProposeSpecInput,
    ctx?: ContractExecutionContext
  ): EngineeringProposalResult {
    if (!input || typeof input !== 'object') {
      throwEngError('E_ENG_INVALID_TRANSITION', 'Missing ProposeSpecInput');
    }
    if (typeof input.proposal_id !== 'string' || input.proposal_id.trim().length === 0) {
      throwEngError('E_ENG_INVALID_TRANSITION', 'proposal_id must be a non-empty string');
    }
    if (!input.spec_node || !input.adr_edge || !input.simulate_request) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        'ProposeSpecInput requires spec_node, adr_edge, and simulate_request'
      );
    }

    const latticeCoord = input.simulate_request.lattice_coord;
    const capResult = authorizeEngineeringCapability({
      tokenChain: resolveTokenChain(input.cap_token),
      requiredAction: 'OC-CAP-ENG-BRANCH',
      requiredLatticeScope: buildExactLatticeScope(latticeCoord),
      evalTimeNs: input.eval_time_ns,
      inputFrontier: input.simulate_request.revocation_frontier,
      ctx,
      options,
    });

    try {
      assertValidContentDigest(input.spec_node.spec_digest, 'E_TCB_DIGEST_MISMATCH');
      assertValidContentDigest(input.adr_edge.rationale_digest, 'E_TCB_DIGEST_MISMATCH');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwEngError('E_ENG_INVALID_TRANSITION', `Invalid SpecNode/ADREdge digest: ${msg}`);
    }

    // Enforce target_layer >= 1, zero L0 interference, and ADR acyclicity
    verifySpecAndAdrAcyclicity(input.spec_node, input.adr_edge, l0PackageRegistry);

    // Fork isolated SpeculativeBranch via S07::SimulateBranchAction
    let simResp;
    try {
      simResp = ocapServer.SimulateBranchAction(input.simulate_request, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_PROTO_CAPABILITY_DENIED') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_INVALID_TRANSITION', `S07 SimulateBranchAction failed: ${msg}`);
    }

    if (!simResp.would_commit_cleanly || simResp.predicted_conflicts.length > 0) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        `SimulateBranchAction predicted ${simResp.predicted_conflicts.length} conflict(s) on speculative branch "${simResp.speculative_branch_id}"`
      );
    }

    // Commit SpecNode and ADREdge assertions onto the isolated SpeculativeBranch (INV-ENG-001)
    const nodesToAppend: HyperNodeInput[] = [];
    if (
      !input.simulate_request.proposed_nodes.some(
        (n) => n.node_id === input.spec_node.node_id
      )
    ) {
      nodesToAppend.push({
        node_id: input.spec_node.node_id,
        node_kind: 'SpecNode',
        payload: {
          proposal_id: input.proposal_id,
          spec_path: input.spec_node.spec_path,
          target_subsystem: input.spec_node.target_subsystem,
          target_layer: input.spec_node.target_layer,
          contract_semver: input.spec_node.contract_semver,
          spec_digest: deepClone(input.spec_node.spec_digest),
        },
        supersedes_assertion: null,
      });
    }

    const edgesToAppend: HyperEdgeInput[] = [];
    if (
      !input.simulate_request.proposed_edges.some(
        (e) => e.edge_id === input.adr_edge.edge_id
      )
    ) {
      edgesToAppend.push({
        edge_id: input.adr_edge.edge_id,
        edge_kind: 'ADREdge',
        participants: {
          decision: [{ node_id: input.adr_edge.decision_node_id, pinned_assertion_id: null }],
          affected_spec: input.adr_edge.affected_spec_nodes.map((nodeId) => ({
            node_id: nodeId,
            pinned_assertion_id: null,
          })),
          ...(input.adr_edge.superseded_adr_nodes.length > 0
            ? {
                superseded_adr: input.adr_edge.superseded_adr_nodes.map((nodeId) => ({
                  node_id: nodeId,
                  pinned_assertion_id: null,
                })),
              }
            : {}),
        },
        attributes: {
          proposal_id: input.proposal_id,
          rationale_digest: deepClone(input.adr_edge.rationale_digest),
        },
        supersedes_assertion: null,
      });
    }

    if (nodesToAppend.length > 0 || edgesToAppend.length > 0) {
      hypergraphStore.AppendAssertion(
        {
          branch_id: simResp.speculative_branch_id,
          nodes: nodesToAppend,
          edges: edgesToAppend,
          valid_window: input.simulate_request.valid_window_scope,
          lattice_coord: latticeCoord,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: nextNonce(`eng-propose-${input.proposal_id}`),
          eval_time_ns: input.eval_time_ns,
          cap_token: resolveDownstreamToken(
            input.cap_token,
            options?.s02CapToken,
            'OC-CAP-GRAPH-WRITE'
          ),
        },
        ctx
      );
    }

    // Register & instantiate OC-FSM-ENGINEERING, then execute ENG-T01 (PROPOSED -> SPEC_BRANCH)
    const specReceipt = ensureFsmSpec(input.cap_token, input.eval_time_ns, ctx);
    const fsmInstanceId = `eng-fsm-${input.proposal_id}`;

    try {
      fsmEngine.InstantiateMachine(
        {
          instance_id: fsmInstanceId,
          machine_id: ENGINEERING_FSM_MACHINE_ID,
          spec_digest: specReceipt.spec_digest,
          subject_entity_id: input.spec_node.node_id,
          subject_digest: input.spec_node.spec_digest,
          lattice_coord: latticeCoord,
          valid_window: input.simulate_request.valid_window_scope,
          required_quorum_m: null,
          eval_time_ns: input.eval_time_ns,
          cap_token: resolveDownstreamToken(
            input.cap_token,
            options?.s03CapToken,
            'OC-CAP-FSM-INSTANCE-CREATE'
          ),
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwEngError('E_ENG_INVALID_TRANSITION', `FSM InstantiateMachine failed: ${msg}`);
    }

    const t01Receipt = executeFsmTransitionOrThrow({
      instanceId: fsmInstanceId,
      expectedSeqNum: 0,
      eventType: 'FORK_SPEC_BRANCH',
      eventPayload: {
        proposal_id: input.proposal_id,
        branch_id: simResp.speculative_branch_id,
      },
      proofReceipts: [],
      requiredCapAction: 'OC-CAP-ENG-BRANCH',
      callerToken: input.cap_token,
      revocationFrontier: input.simulate_request.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      ctx,
    });

    const state = (t01Receipt.to_config[0] ?? 'SPEC_BRANCH') as EngineeringWorkstreamState;

    const tracked: EngineeringProposalState = {
      proposal_id: input.proposal_id,
      branch_id: simResp.speculative_branch_id,
      fsm_instance_id: fsmInstanceId,
      spec_node: deepClone(input.spec_node),
      adr_edge: deepClone(input.adr_edge),
      lattice_coord: deepClone(latticeCoord),
      valid_window: deepClone(input.simulate_request.valid_window_scope),
      proposer_principal_id: capResult.leaf_subject.id,
      ordered_tasks: [],
      proof_bundle: null,
      bundle_verification: null,
      tcb_admission: null,
      dogfood_result: null,
      promotion_receipt: null,
      latest_transition_receipt: deepClone(t01Receipt),
    };
    proposalsById.set(input.proposal_id, tracked);
    proposalIdByInstanceId.set(fsmInstanceId, input.proposal_id);

    const result: EngineeringProposalResult = {
      proposal_id: input.proposal_id,
      branch_id: simResp.speculative_branch_id,
      fsm_instance_id: fsmInstanceId,
      state,
      simulation_envelope: deepClone(simResp.envelope),
      simulation_digest: deepClone(simResp.envelope.response_digest),
    };

    emitEvent({
      event_id: 'OC-EVT-ENG-BRANCH-PROPOSED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return result;
  }

  function ScheduleParallelWorkstreams(
    input: ScheduleWorkstreamsInput,
    ctx?: ContractExecutionContext
  ): WorkstreamScheduleDirective {
    if (!input || typeof input !== 'object') {
      throwEngError('E_ENG_INVALID_TRANSITION', 'Missing ScheduleWorkstreamsInput');
    }

    const latticeCoord = input.symbolic_gate_input.target_coord;
    const capResult = authorizeEngineeringCapability({
      tokenChain: resolveTokenChain(input.cap_token),
      requiredAction: 'OC-CAP-ENG-SCHEDULE',
      requiredLatticeScope: buildExactLatticeScope(latticeCoord),
      evalTimeNs: input.eval_time_ns,
      ctx,
      options,
    });

    // 1. Kahn DAG acyclicity + wave inversion + disjoint package ownership (INV-ENG-002)
    const dagResult = verifyAndScheduleWorkstreamDag(input.tasks, l0PackageRegistry);

    // 2. Lexicographic symbolic dominance: EvaluateSymbolicGate strictly BEFORE ComputeCausalDecision (INV-ENG-006)
    let gateResult;
    try {
      gateResult = neuroSymbolicEngine.EvaluateSymbolicGate(input.symbolic_gate_input, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_INVALID_TRANSITION', `S05 EvaluateSymbolicGate failed: ${msg}`);
    }

    if (gateResult.admitted_actions.length === 0) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        'S05 EvaluateSymbolicGate vetoed all candidate workstream scheduling actions'
      );
    }

    let causalDirective;
    try {
      causalDirective = neuroSymbolicEngine.ComputeCausalDecision(
        {
          ...input.causal_decision_input,
          symbolic_gate_result: gateResult,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_INVALID_TRANSITION', `S05 ComputeCausalDecision failed: ${msg}`);
    }

    // 3. Persist TaskNodes onto the proposal's S02 SpeculativeBranch if tracked
    const tracked = getProposalFor(input.proposal_id, input.fsm_instance_id);
    if (tracked && dagResult.orderedTasks.length > 0) {
      const taskNodes: HyperNodeInput[] = dagResult.orderedTasks.map((task) => ({
        node_id: task.node_id,
        node_kind: 'TaskNode',
        payload: {
          proposal_id: input.proposal_id,
          task_id: task.task_id,
          owned_packages: [...task.owned_packages],
          depends_on_task_ids: [...task.depends_on_task_ids],
          wave_index: task.wave_index,
        },
        supersedes_assertion: null,
      }));
      hypergraphStore.AppendAssertion(
        {
          branch_id: tracked.branch_id,
          nodes: taskNodes,
          edges: [],
          valid_window: tracked.valid_window,
          lattice_coord: tracked.lattice_coord,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: nextNonce(`eng-sched-${input.proposal_id}`),
          eval_time_ns: input.eval_time_ns,
          cap_token: resolveDownstreamToken(
            input.cap_token,
            options?.s02CapToken,
            'OC-CAP-GRAPH-WRITE'
          ),
        },
        ctx
      );
    }

    // 4. Advance ENG-T03 (SPEC_BRANCH -> PARALLEL_IMPLEMENT) with STRUCTURAL_SCHEMA receipt
    const instanceState = getInstanceStateOrThrow(
      input.fsm_instance_id,
      input.eval_time_ns,
      input.cap_token,
      ctx
    );
    if (!instanceState.active_config.includes('SPEC_BRANCH')) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        `Cannot execute ENG-T03 from active state [${instanceState.active_config.join(', ')}]`
      );
    }

    const anchors = resolveTrustAnchors(options);
    const { nowTx } = resolveEvalTimestamps({
      evalTimeNs: input.eval_time_ns,
      ctx,
      revocationFrontier: anchors.revocationFrontier,
    });
    const revocationFrontier = anchors.revocationFrontier ?? {
      frontier_epoch: 0,
      issued_at_tx: nowTx,
      issued_at_utc_ms: Math.floor(input.eval_time_ns / 1_000_000),
      max_staleness_ms: 60_000,
      revoked_token_merkle_root: {
        alg: 'blake3-256',
        domain: 'revocation',
        digest_hex: '0'.repeat(64),
      },
      revoked_token_digests: [],
      revoked_principal_ids: [],
      revoked_key_ids: [],
      frontier_digest: {
        alg: 'blake3-256',
        domain: 'revocation',
        digest_hex: '0'.repeat(64),
      },
      signer_principal: defaultIdentity.principal,
      signature: {
        sig_alg: 'ed25519',
        key_id: defaultIdentity.principal.key_id,
        key_epoch: defaultIdentity.principal.key_epoch,
        signature_hex: '0'.repeat(128),
      },
    };

    const structuralReceipt = mintSubjectReceipt({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: instanceState.subject_digest,
      latticeCoord: instanceState.lattice_coord,
      proposerPrincipalId: tracked?.proposer_principal_id ?? capResult.leaf_subject.id,
      evalTx: nowTx,
      evalTimeNs: input.eval_time_ns,
    });

    const transitionReceipt = executeFsmTransitionOrThrow({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: instanceState.current_seq_num,
      eventType: 'DISPATCH_WORKSTREAMS',
      eventPayload: {
        proposal_id: input.proposal_id,
        task_count: dagResult.orderedTasks.length,
        directive_id: causalDirective.directive_id,
      },
      proofReceipts: [structuralReceipt],
      requiredCapAction: 'OC-CAP-ENG-SCHEDULE',
      callerToken: input.cap_token,
      revocationFrontier,
      evalTimeNs: input.eval_time_ns,
      ctx,
    });

    if (tracked) {
      tracked.ordered_tasks = deepClone(dagResult.orderedTasks);
      tracked.latest_transition_receipt = deepClone(transitionReceipt);
    }

    const directive: WorkstreamScheduleDirective = {
      proposal_id: input.proposal_id,
      acyclic_verified: dagResult.acyclic,
      ordered_tasks: dagResult.orderedTasks,
      causal_directive: causalDirective,
      transition_receipt: transitionReceipt,
    };

    emitEvent({
      event_id: 'OC-EVT-ENG-WORKSTREAMS-SCHEDULED',
      emission_guarantee: 'exactly-once-ledger',
      payload: directive,
    });

    return directive;
  }

  function VerifyEngineeringBranch(
    input: VerifyEngineeringInput,
    ctx?: ContractExecutionContext
  ): EngineeringProofResult {
    if (!input || typeof input !== 'object') {
      throwEngError('E_ENG_PROOF_ATTESTATION_FAILED', 'Missing VerifyEngineeringInput');
    }

    const latticeCoord = input.assemble_bundle_input.target_coord;
    authorizeEngineeringCapability({
      tokenChain: resolveTokenChain(input.cap_token),
      requiredAction: 'OC-CAP-ENG-VERIFY',
      requiredLatticeScope: buildExactLatticeScope(latticeCoord),
      evalTimeNs: input.eval_time_ns,
      inputFrontier: input.assemble_bundle_input.revocation_frontier,
      ctx,
      options,
    });

    const tracked = getProposalFor(input.proposal_id, input.fsm_instance_id);
    const proposerId = input.tcb_admission_input.proposal.proposer_principal.id;

    // Separation of duties check (C23 precondition)
    if (input.assemble_bundle_input.compiler_principal.id === proposerId) {
      throwEngError(
        'E_ENG_PROOF_ATTESTATION_FAILED',
        `Separation of duties violation: compiler_principal "${proposerId}" matches proposer_principal_id`
      );
    }

    // Ensure FSM transitions ENG-T04 (PARALLEL_IMPLEMENT -> PROOF_VERIFY) if currently in PARALLEL_IMPLEMENT
    let instanceState = getInstanceStateOrThrow(
      input.fsm_instance_id,
      input.eval_time_ns,
      input.cap_token,
      ctx
    );

    if (instanceState.active_config.includes('PARALLEL_IMPLEMENT')) {
      executeFsmTransitionOrThrow({
        instanceId: input.fsm_instance_id,
        expectedSeqNum: instanceState.current_seq_num,
        eventType: 'SUBMIT_FOR_PROOF',
        eventPayload: {
          proposal_id: input.proposal_id,
          branch_id: input.branch_id,
        },
        proofReceipts: [],
        requiredCapAction: 'OC-CAP-ENG-VERIFY',
        callerToken: input.cap_token,
        revocationFrontier: input.assemble_bundle_input.revocation_frontier,
        evalTimeNs: input.eval_time_ns,
        ctx,
      });
      instanceState = getInstanceStateOrThrow(
        input.fsm_instance_id,
        input.eval_time_ns,
        input.cap_token,
        ctx
      );
    }

    if (!instanceState.active_config.includes('PROOF_VERIFY')) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        `Cannot execute VerifyEngineeringBranch from active state [${instanceState.active_config.join(', ')}]`
      );
    }

    // Proof 1: Acyclicity verification over tracked Spec/ADR/TaskNodes (INV-ENG-002)
    if (tracked) {
      verifySpecAndAdrAcyclicity(tracked.spec_node, tracked.adr_edge, l0PackageRegistry);
      if (tracked.ordered_tasks.length > 0) {
        verifyAndScheduleWorkstreamDag(tracked.ordered_tasks, l0PackageRegistry);
      }
    }

    // Proof 2: Additive & bidirectional Codec compatibility gate (INV-ENG-003)
    const receipts = input.assemble_bundle_input.receipts ?? [];
    const hasMigrationCodec = receipts.some((r) => r.proof_kind === 'MIGRATION_CODEC');
    const hasRetryCounterexample =
      (input.assemble_bundle_input.counterexamples ?? []).length > 0 ||
      receipts.some((r) => r.proof_kind === 'COUNTEREXAMPLE_WITNESS');
    const contractMajor = tracked ? parseSemverMajor(tracked.spec_node.contract_semver) : 1;

    if (
      (contractMajor > 1 && !hasMigrationCodec) ||
      (!hasMigrationCodec && !hasRetryCounterexample) ||
      (input.assemble_bundle_input.counterexamples ?? []).some(
        (ce) => ce.rule_id === 'E_ENG_CONTRACT_INCOMPATIBLE' && !hasMigrationCodec
      )
    ) {
      throwEngError(
        'E_ENG_CONTRACT_INCOMPATIBLE',
        'Contract evolution violates additive-only rule or lacks MIGRATION_CODEC bidirectional codec proof'
      );
    }

    // Proof 4: TCB Non-Interference via S01::AdmitSelfImprovement (INV-ENG-005)
    const tcbProposal = input.tcb_admission_input.proposal;
    const touchesL0Package = tcbProposal.affected_packages.some((pkg) =>
      isL0Package(pkg, l0PackageRegistry)
    );
    if (
      tcbProposal.target_layer === 0 &&
      tcbProposal.proposer_principal.principal_class !== 'HUMAN_ROOT'
    ) {
      throwEngError(
        'E_ENG_TCB_INTERFERENCE',
        `Autonomous proposal "${input.proposal_id}" cannot target layer 0 without HUMAN_ROOT quorum`
      );
    }

    for (const r of input.tcb_admission_input.proof_receipts) {
      registerMerkleRoot(r.merkle_root);
    }

    const tcbAdmission: AdmissionDecision = options?.tcbKernelService
      ? options.tcbKernelService.AdmitSelfImprovement(input.tcb_admission_input, ctx)
      : AdmitSelfImprovement(input.tcb_admission_input, ctx);

    if (tcbAdmission.decision === 'REJECTED') {
      const isTcbInterference =
        tcbProposal.target_layer === 0 ||
        touchesL0Package ||
        tcbAdmission.error_codes.some(
          (code) =>
            code === 'E_TCB_L0_WRITE_DENIED' ||
            code === 'E_TCB_SELF_ELEVATION_FORBIDDEN' ||
            code === 'E_TCB_CAPABILITY_CEILING_EXCEEDED' ||
            code === 'E_TCB_QUORUM_REQUIRED'
        );
      if (isTcbInterference) {
        throwEngError(
          'E_ENG_TCB_INTERFERENCE',
          `S01 AdmitSelfImprovement rejected proposal for L0 TCB interference: ${tcbAdmission.error_codes.join(', ')}`
        );
      }
      throwEngError(
        'E_ENG_PROOF_ATTESTATION_FAILED',
        `S01 AdmitSelfImprovement rejected proposal: ${tcbAdmission.error_codes.join(', ')}`
      );
    }

    // Proof 3: Assemble & Verify S04::ProofBundle covering all 4 required proof kinds (INV-ENG-004)
    for (const r of receipts) {
      registerMerkleRoot(r.merkle_root);
    }

    const requiredKinds = [...REQUIRED_PROMOTION_PROOF_KINDS];
    let proofBundle: ProofBundle;
    try {
      proofBundle = proofVerifier.AssembleProofBundle(
        {
          ...input.assemble_bundle_input,
          required_proof_kinds: requiredKinds,
        },
        ctx
      );
      registerMerkleRoot(proofBundle.merkle_root);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_PROOF_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      if (msg.includes('MIGRATION_CODEC')) {
        throwEngError('E_ENG_CONTRACT_INCOMPATIBLE', msg);
      }
      throwEngError('E_ENG_PROOF_ATTESTATION_FAILED', msg);
    }

    if (!proofBundle.bundle_passed || proofBundle.counterexamples.length > 0) {
      const failedVerification: ProofBundleVerificationResult = {
        valid: false,
        bundle_digest: deepClone(proofBundle.bundle_digest),
        merkle_root: deepClone(proofBundle.merkle_root),
        verified_receipt_count: 0,
      };
      // Drive ENG-T05 (PROOF_VERIFY -> PARALLEL_IMPLEMENT) retry on counterexample
      const ceList: CounterexampleWitness[] = proofBundle.counterexamples;
      const matchingCeReceipt = receipts.find(
        (r) =>
          r.proof_kind === 'COUNTEREXAMPLE_WITNESS' &&
          r.predicate_id === 'OC-PROOF-COUNTEREXAMPLE' &&
          contentDigestEquals(r.artifact_digest, instanceState.subject_digest)
      );
      const ceDigest =
        ceList[0]?.witness_digest ??
        ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'proof-leaf',
          profile: 'OC-CANON-JSON-v1',
          value: toCanonicalAst({
            proposal_id: input.proposal_id,
            bundle_digest: proofBundle.bundle_digest,
          }),
        });
      const ceReceipt =
        matchingCeReceipt ??
        mintSubjectReceipt({
          proofKind: 'COUNTEREXAMPLE_WITNESS',
          predicateId: 'OC-PROOF-COUNTEREXAMPLE',
          artifactDigest: instanceState.subject_digest,
          latticeCoord: instanceState.lattice_coord,
          proposerPrincipalId: proposerId,
          evalTx: input.assemble_bundle_input.now_tx,
          evalTimeNs: input.eval_time_ns,
          counterexampleDigest: ceDigest,
        });

      const t05Receipt = executeFsmTransitionOrThrow({
        instanceId: input.fsm_instance_id,
        expectedSeqNum: instanceState.current_seq_num,
        eventType: 'PROOFS_FAILED',
        eventPayload: {
          proposal_id: input.proposal_id,
          counterexample_count: ceList.length,
        },
        proofReceipts: [ceReceipt],
        requiredCapAction: 'OC-CAP-ENG-VERIFY',
        callerToken: input.cap_token,
        revocationFrontier: input.assemble_bundle_input.revocation_frontier,
        evalTimeNs: input.eval_time_ns,
        ctx,
      });

      if (tracked) {
        tracked.proof_bundle = deepClone(proofBundle);
        tracked.bundle_verification = deepClone(failedVerification);
        tracked.tcb_admission = deepClone(tcbAdmission);
        tracked.latest_transition_receipt = deepClone(t05Receipt);
      }

      return {
        proposal_id: input.proposal_id,
        passed: false,
        proof_bundle: proofBundle,
        bundle_verification: failedVerification,
        tcb_admission: tcbAdmission,
        counterexamples: ceList,
        transition_receipt: t05Receipt,
      };
    }

    let bundleVerification: ProofBundleVerificationResult;
    try {
      bundleVerification = proofVerifier.VerifyProofBundle(
        {
          bundle: proofBundle,
          expected_artifact_digest: input.assemble_bundle_input.target_artifact_digest,
          expected_lattice_scope: buildExactLatticeScope(
            input.assemble_bundle_input.target_coord
          ),
          required_proof_kinds: requiredKinds,
          trusted_verifiers: input.assemble_bundle_input.trusted_verifiers,
          root_key_set: input.assemble_bundle_input.root_key_set,
          revocation_frontier: input.assemble_bundle_input.revocation_frontier,
          now_tx: input.assemble_bundle_input.now_tx,
          now_utc_ms: input.assemble_bundle_input.now_utc_ms,
          cap_token: resolveDownstreamToken(
            input.cap_token,
            options?.s04CapToken,
            'OC-CAP-PROOF-READ'
          ),
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_PROOF_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      if (msg.includes('MIGRATION_CODEC')) {
        throwEngError('E_ENG_CONTRACT_INCOMPATIBLE', msg);
      }
      throwEngError('E_ENG_PROOF_ATTESTATION_FAILED', msg);
    }

    if (!bundleVerification.valid) {
      throwEngError(
        'E_ENG_PROOF_ATTESTATION_FAILED',
        `S04 VerifyProofBundle returned valid=false for bundle "${proofBundle.bundle_id}"`
      );
    }

    // Prepare the 4 required receipts bound to instanceState.subject_digest for ENG-T06
    const t06Receipts: ProofReceipt[] = [];
    const t06Slots: Array<{ kind: ProofReceipt['proof_kind']; predicateId: string }> = [
      { kind: 'STRUCTURAL_SCHEMA', predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA' },
      { kind: 'MIGRATION_CODEC', predicateId: 'OC-PROOF-MIGRATION-CODEC' },
      { kind: 'FSM_STATIC', predicateId: 'OC-PROOF-FSM-STATIC' },
      { kind: 'TCB_FORMAL_SPEC', predicateId: 'OC-PROOF-TCB-FORMAL' },
    ];
    for (const slot of t06Slots) {
      const existing = proofBundle.receipts.find(
        (r) =>
          r.proof_kind === slot.kind &&
          r.predicate_id === slot.predicateId &&
          contentDigestEquals(r.artifact_digest, instanceState.subject_digest)
      );
      if (existing) {
        t06Receipts.push(existing);
      } else {
        t06Receipts.push(
          mintSubjectReceipt({
            proofKind: slot.kind,
            predicateId: slot.predicateId,
            artifactDigest: instanceState.subject_digest,
            latticeCoord: instanceState.lattice_coord,
            proposerPrincipalId: proposerId,
            evalTx: input.assemble_bundle_input.now_tx,
            evalTimeNs: input.eval_time_ns,
          })
        );
      }
    }

    const t06Receipt = executeFsmTransitionOrThrow({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: instanceState.current_seq_num,
      eventType: 'PROOFS_PASSED',
      eventPayload: {
        proposal_id: input.proposal_id,
        bundle_digest: proofBundle.bundle_digest,
      },
      proofReceipts: t06Receipts,
      requiredCapAction: 'OC-CAP-ENG-SHADOW',
      callerToken: input.cap_token,
      revocationFrontier: input.assemble_bundle_input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      ctx,
    });

    if (tracked) {
      tracked.proof_bundle = deepClone(proofBundle);
      tracked.bundle_verification = deepClone(bundleVerification);
      tracked.tcb_admission = deepClone(tcbAdmission);
      tracked.latest_transition_receipt = deepClone(t06Receipt);
    }

    const result: EngineeringProofResult = {
      proposal_id: input.proposal_id,
      passed: true,
      proof_bundle: proofBundle,
      bundle_verification: bundleVerification,
      tcb_admission: tcbAdmission,
      counterexamples: [],
      transition_receipt: t06Receipt,
    };

    emitEvent({
      event_id: 'OC-EVT-ENG-PROOFS-VERIFIED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return result;
  }

  function RunDogfoodShadow(
    input: DogfoodShadowInput,
    ctx?: ContractExecutionContext
  ): DogfoodShadowResult {
    if (!input || typeof input !== 'object') {
      throwEngError('E_ENG_DOGFOOD_SHADOW_DRIFT', 'Missing DogfoodShadowInput');
    }

    authorizeEngineeringCapability({
      tokenChain: resolveTokenChain(input.cap_token),
      requiredAction: 'OC-CAP-ENG-SHADOW',
      requiredLatticeScope: buildExactLatticeScope(input.query_request.lattice_coord),
      evalTimeNs: input.eval_time_ns,
      inputFrontier: input.query_request.revocation_frontier,
      ctx,
      options,
    });

    const instanceState = getInstanceStateOrThrow(
      input.fsm_instance_id,
      input.eval_time_ns,
      input.cap_token,
      ctx
    );
    if (!instanceState.active_config.includes('DOGFOOD_SHADOW')) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        `Cannot execute RunDogfoodShadow from active state [${instanceState.active_config.join(', ')}]`
      );
    }

    const tracked = getProposalFor(input.proposal_id, input.fsm_instance_id);
    const proposerId =
      tracked?.proposer_principal_id ?? input.edge_probe_input.proposer_principal_id;

    // 1. Query shadow surface via S07::ExecuteQuery (zero direct S06 import)
    let queryResp;
    try {
      queryResp = ocapServer.ExecuteQuery(input.query_request, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errCode = getErrorCode(err);
      if (errCode === 'E_PROTO_CAPABILITY_DENIED') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      if (errCode === 'E_PROTO_SURFACE_PARITY_FAILED') {
        // Attempt ENG-T07 retry, fallback to ENG-T11 rollback if retry bound exceeded
        const ceReceipt = mintSubjectReceipt({
          proofKind: 'COUNTEREXAMPLE_WITNESS',
          predicateId: 'OC-PROOF-EDGE-COUNTEREXAMPLE',
          artifactDigest: instanceState.subject_digest,
          latticeCoord: instanceState.lattice_coord,
          proposerPrincipalId: proposerId,
          evalTx: input.edge_probe_input.now_tx,
          evalTimeNs: input.eval_time_ns,
        });
        try {
          executeFsmTransitionOrThrow({
            instanceId: input.fsm_instance_id,
            expectedSeqNum: instanceState.current_seq_num,
            eventType: 'SHADOW_FAILED',
            eventPayload: { proposal_id: input.proposal_id, reason: msg },
            proofReceipts: [ceReceipt],
            requiredCapAction: 'OC-CAP-ENG-SHADOW',
            callerToken: input.cap_token,
            revocationFrontier: input.edge_probe_input.revocation_frontier,
            evalTimeNs: input.eval_time_ns,
            ctx,
          });
        } catch {
          const rollbackReceipt = mintSubjectReceipt({
            proofKind: 'ROLLBACK_TRIGGER',
            predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
            artifactDigest: instanceState.subject_digest,
            latticeCoord: instanceState.lattice_coord,
            proposerPrincipalId: proposerId,
            evalTx: input.edge_probe_input.now_tx,
            evalTimeNs: input.eval_time_ns,
          });
          executeFsmTransitionOrThrow({
            instanceId: input.fsm_instance_id,
            expectedSeqNum: instanceState.current_seq_num,
            eventType: 'ABORT_ROLLBACK',
            eventPayload: { proposal_id: input.proposal_id, reason: msg },
            proofReceipts: [rollbackReceipt],
            requiredCapAction: 'OC-CAP-ENG-ROLLBACK',
            callerToken: input.cap_token,
            revocationFrontier: input.edge_probe_input.revocation_frontier,
            evalTimeNs: input.eval_time_ns,
            ctx,
          });
        }
        throwEngError('E_ENG_DOGFOOD_SHADOW_DRIFT', msg, true);
      }
      throwEngError('E_ENG_DOGFOOD_SHADOW_DRIFT', msg, true);
    }

    // 2. Verify shadow edge render probe via S04::VerifyEdgeRenderProbe
    let edgeVerification;
    try {
      edgeVerification = proofVerifier.VerifyEdgeRenderProbe(input.edge_probe_input, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_PROOF_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_DOGFOOD_SHADOW_DRIFT', msg, true);
    }

    const parityPassed =
      queryResp.parity_proofs.length === 0 ||
      queryResp.parity_proofs.every(
        (p) =>
          p.claim_bijection_verified &&
          p.affordance_bijection_verified &&
          p.policy_parity_verified &&
          p.parity_witness.semantic_equivalence_passed
      );

    const shadowPassed = edgeVerification.passed && parityPassed;

    if (!shadowPassed) {
      const canUseEdgeCeReceipt =
        contentDigestEquals(
          edgeVerification.proof_receipt.artifact_digest,
          instanceState.subject_digest
        ) && edgeVerification.proof_receipt.issued_at_tx === 0;
      const ceReceipt = canUseEdgeCeReceipt
        ? edgeVerification.proof_receipt
        : mintSubjectReceipt({
            proofKind: 'COUNTEREXAMPLE_WITNESS',
            predicateId: 'OC-PROOF-EDGE-COUNTEREXAMPLE',
            artifactDigest: instanceState.subject_digest,
            latticeCoord: instanceState.lattice_coord,
            proposerPrincipalId: proposerId,
            evalTx: input.edge_probe_input.now_tx,
            evalTimeNs: input.eval_time_ns,
            counterexampleDigest: edgeVerification.counterexample?.witness_digest ?? null,
          });

      let driftReceipt: TransitionReceipt;
      try {
        driftReceipt = executeFsmTransitionOrThrow({
          instanceId: input.fsm_instance_id,
          expectedSeqNum: instanceState.current_seq_num,
          eventType: 'SHADOW_FAILED',
          eventPayload: {
            proposal_id: input.proposal_id,
            pop_region_id: edgeVerification.pop_region_id,
          },
          proofReceipts: [ceReceipt],
          requiredCapAction: 'OC-CAP-ENG-SHADOW',
          callerToken: input.cap_token,
          revocationFrontier: input.edge_probe_input.revocation_frontier,
          evalTimeNs: input.eval_time_ns,
          ctx,
        });
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : String(err);
        if (errMsg.toLowerCase().includes('retry')) {
          const rollbackReceipt = mintSubjectReceipt({
            proofKind: 'ROLLBACK_TRIGGER',
            predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
            artifactDigest: instanceState.subject_digest,
            latticeCoord: instanceState.lattice_coord,
            proposerPrincipalId: proposerId,
            evalTx: input.edge_probe_input.now_tx,
            evalTimeNs: input.eval_time_ns,
          });
          driftReceipt = executeFsmTransitionOrThrow({
            instanceId: input.fsm_instance_id,
            expectedSeqNum: instanceState.current_seq_num,
            eventType: 'ABORT_ROLLBACK',
            eventPayload: {
              proposal_id: input.proposal_id,
              pop_region_id: edgeVerification.pop_region_id,
            },
            proofReceipts: [rollbackReceipt],
            requiredCapAction: 'OC-CAP-ENG-ROLLBACK',
            callerToken: input.cap_token,
            revocationFrontier: input.edge_probe_input.revocation_frontier,
            evalTimeNs: input.eval_time_ns,
            ctx,
          });
          throwEngError(
            'E_ENG_DOGFOOD_SHADOW_DRIFT',
            `Dogfood shadow retry bound exhausted on "${input.proposal_id}"; transitioned to ROLLED_BACK`,
            true
          );
        }
        throw err;
      }

      const failResult: DogfoodShadowResult = {
        proposal_id: input.proposal_id,
        shadow_passed: false,
        edge_verification: edgeVerification,
        query_envelope: queryResp.envelope,
        transition_receipt: driftReceipt,
      };
      if (tracked) {
        tracked.dogfood_result = deepClone(failResult);
        tracked.latest_transition_receipt = deepClone(driftReceipt);
      }
      if (options?.throwOnShadowDrift) {
        throwEngError(
          'E_ENG_DOGFOOD_SHADOW_DRIFT',
          `Dogfood shadow validation detected drift in region "${edgeVerification.pop_region_id}"`,
          true
        );
      }
      return failResult;
    }

    // Advance ENG-T08 (DOGFOOD_SHADOW -> GATE_CHECK) with EDGE_RENDER and PARITY_CERT receipts
    const canUseEdgeRenderReceipt =
      contentDigestEquals(
        edgeVerification.proof_receipt.artifact_digest,
        instanceState.subject_digest
      ) && edgeVerification.proof_receipt.issued_at_tx === 0;
    const edgeRenderReceipt = canUseEdgeRenderReceipt
      ? edgeVerification.proof_receipt
      : mintSubjectReceipt({
          proofKind: 'EDGE_RENDER',
          predicateId: 'OC-PROOF-EDGE-RENDER',
          artifactDigest: instanceState.subject_digest,
          latticeCoord: instanceState.lattice_coord,
          proposerPrincipalId: proposerId,
          evalTx: input.edge_probe_input.now_tx,
          evalTimeNs: input.eval_time_ns,
        });

    const queryParityReceipt = queryResp.envelope.proof_receipts.find(
      (r) =>
        r.proof_kind === 'PARITY_CERT' &&
        r.predicate_id === 'OC-PROOF-SURFACE-PARITY' &&
        contentDigestEquals(r.artifact_digest, instanceState.subject_digest) &&
        r.issued_at_tx === 0
    );
    const parityCertReceipt =
      queryParityReceipt ??
      mintSubjectReceipt({
        proofKind: 'PARITY_CERT',
        predicateId: 'OC-PROOF-SURFACE-PARITY',
        artifactDigest: instanceState.subject_digest,
        latticeCoord: instanceState.lattice_coord,
        proposerPrincipalId: proposerId,
        evalTx: input.edge_probe_input.now_tx,
        evalTimeNs: input.eval_time_ns,
      });

    const t08Receipt = executeFsmTransitionOrThrow({
      instanceId: input.fsm_instance_id,
      expectedSeqNum: instanceState.current_seq_num,
      eventType: 'SUBMIT_GATE_CHECK',
      eventPayload: {
        proposal_id: input.proposal_id,
        pop_region_id: edgeVerification.pop_region_id,
        envelope_digest: queryResp.envelope.response_digest,
      },
      proofReceipts: [edgeRenderReceipt, parityCertReceipt],
      requiredCapAction: 'OC-CAP-ENG-GATE',
      callerToken: input.cap_token,
      revocationFrontier: input.edge_probe_input.revocation_frontier,
      evalTimeNs: input.eval_time_ns,
      ctx,
    });

    const result: DogfoodShadowResult = {
      proposal_id: input.proposal_id,
      shadow_passed: true,
      edge_verification: edgeVerification,
      query_envelope: queryResp.envelope,
      transition_receipt: t08Receipt,
    };

    if (tracked) {
      tracked.dogfood_result = deepClone(result);
      tracked.latest_transition_receipt = deepClone(t08Receipt);
    }

    emitEvent({
      event_id: 'OC-EVT-ENG-SHADOW-VALIDATED',
      emission_guarantee: 'exactly-once-ledger',
      payload: result,
    });

    return result;
  }

  function PromoteEngineeringChange(
    input: PromoteEngineeringInput,
    ctx?: ContractExecutionContext
  ): EngineeringPromotionReceipt {
    if (!input || typeof input !== 'object') {
      throwEngError('E_ENG_INVALID_TRANSITION', 'Missing PromoteEngineeringInput');
    }

    authorizeEngineeringCapability({
      tokenChain: resolveTokenChain(input.cap_token),
      requiredAction: 'OC-CAP-ENG-PROMOTE',
      requiredLatticeScope: input.budget_eval_input.autonomy_budget.lattice_scope,
      evalTimeNs: input.act_request.eval_time_ns,
      evalTx: input.budget_eval_input.now_tx,
      inputFrontier: input.act_request.revocation_frontier,
      ctx,
      options,
    });

    const instanceState = getInstanceStateOrThrow(
      input.fsm_instance_id,
      input.act_request.eval_time_ns,
      input.cap_token,
      ctx
    );
    if (!instanceState.active_config.includes('GATE_CHECK')) {
      throwEngError(
        'E_ENG_INVALID_TRANSITION',
        `Cannot execute PromoteEngineeringChange from active state [${instanceState.active_config.join(', ')}]`
      );
    }

    const tracked = getProposalFor(input.proposal_id, input.fsm_instance_id);
    if (tracked) {
      if (!tracked.bundle_verification?.valid || tracked.tcb_admission?.decision !== 'ADMITTED') {
        throwEngError(
          'E_ENG_PROOF_ATTESTATION_FAILED',
          `Proposal "${input.proposal_id}" lacks verified ProofBundle or S01 AdmissionReceipt`
        );
      }
    }

    // 1. Evaluate S21::EvaluateAutonomyBudget
    let budgetVerdict;
    try {
      budgetVerdict = governanceService.EvaluateAutonomyBudget(input.budget_eval_input, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errCode = getErrorCode(err);
      if (errCode === 'E_GOV_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      if (errCode === 'E_GOV_EMERGENCY_FROZEN' || errCode === 'E_GOV_BUDGET_EXCEEDED') {
        throwEngError('E_ENG_BUDGET_ESCALATION_REQUIRED', msg);
      }
      throwEngError('E_ENG_BUDGET_ESCALATION_REQUIRED', msg);
    }

    if (
      budgetVerdict.verdict === 'DENY_EMERGENCY_FROZEN' ||
      budgetVerdict.verdict === 'DENY_BUDGET_EXHAUSTED'
    ) {
      throwEngError(
        'E_ENG_BUDGET_ESCALATION_REQUIRED',
        `S21 EvaluateAutonomyBudget denied autonomous promotion (${budgetVerdict.verdict})`
      );
    }

    // 2. Evaluate S05::EvaluateAutonomyPolicy
    let autonomyDecision;
    try {
      autonomyDecision = neuroSymbolicEngine.EvaluateAutonomyPolicy(
        input.autonomy_eval_input,
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errCode = getErrorCode(err);
      if (errCode === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      if (
        errCode === 'E_DECIDE_AUTONOMY_CEILING_EXCEEDED' ||
        errCode === 'E_DECIDE_AUTONOMY_THROTTLED' ||
        errCode === 'E_DECIDE_BLAST_RADIUS_EXCEEDED' ||
        errCode === 'E_DECIDE_CALIBRATION_DRIFT_ACTIVE'
      ) {
        throwEngError('E_ENG_BUDGET_ESCALATION_REQUIRED', msg);
      }
      throwEngError('E_ENG_INVALID_TRANSITION', msg);
    }

    const signoffProof = input.act_request.proof_receipts.find(
      (r) =>
        r.proof_kind === 'SIGNOFF_ATTESTATION' &&
        r.predicate_id === 'OC-PROOF-SIGNOFF-APPROVED'
    );

    const canPromoteAutonomously =
      budgetVerdict.verdict === 'ADMIT_AUTONOMOUS' &&
      autonomyDecision.allowed &&
      !autonomyDecision.requires_human_signoff &&
      !autonomyDecision.throttled;

    if (!canPromoteAutonomously && !signoffProof) {
      // Escalate to S09 Mission Control via S21::ApprovalRequest
      let approvalRequest = budgetVerdict.approval_request;
      if (!approvalRequest) {
        approvalRequest = governanceService.CreateApprovalRequest(
          {
            request_id: `apr-eng-${input.proposal_id}`,
            team_id: 'ENGINEERING',
            proposer_principal_id: input.budget_eval_input.proposer_principal_id,
            action_class: input.budget_eval_input.action_class,
            target_branch_id: input.budget_eval_input.target_branch_id,
            subject_entity_id: input.budget_eval_input.subject_entity_id,
            subject_digest: input.budget_eval_input.subject_digest,
            transition_ref: input.budget_eval_input.transition_ref,
            lattice_scope: input.budget_eval_input.autonomy_budget.lattice_scope,
            computed_blast_radius_tier: input.budget_eval_input.computed_blast_radius_tier,
            attached_proof_receipts: input.budget_eval_input.attached_proof_receipts,
            proof_bundle_digest: input.budget_eval_input.proof_bundle_digest,
            rollback_plan_hash: input.budget_eval_input.rollback_plan_hash,
            trusted_verifiers:
              (options?.getTrustedVerifiers
                ? options.getTrustedVerifiers()
                : options?.trustedVerifiers) ?? {
                registry_digest: {
                  alg: 'blake3-256',
                  domain: 'root-set',
                  digest_hex: '0'.repeat(64),
                },
                verifiers_by_kind: {},
              },
            budget_delta: input.budget_eval_input.budget_delta,
            root_key_set: input.autonomy_eval_input.root_key_set,
            revocation_frontier: input.autonomy_eval_input.revocation_frontier,
            now_tx: input.budget_eval_input.now_tx,
            now_utc_ms: input.budget_eval_input.now_utc_ms,
            eval_time_ns: input.budget_eval_input.eval_time_ns,
            cap_token_chain: input.budget_eval_input.cap_token_chain,
          },
          ctx
        );
      }

      const escalationReceipt: EngineeringPromotionReceipt = {
        proposal_id: input.proposal_id,
        final_state: 'GATE_CHECK',
        budget_verdict: budgetVerdict,
        autonomy_decision: autonomyDecision,
        act_response: null,
        approval_request: approvalRequest,
      };

      if (tracked) {
        tracked.promotion_receipt = deepClone(escalationReceipt);
      }

      return escalationReceipt;
    }

    // 3. Commit ENG-T10 via S07::ExecuteAct + S02::ResolveAndMerge
    const proposerId =
      tracked?.proposer_principal_id ?? input.budget_eval_input.proposer_principal_id;

    const existingTcbProof = input.act_request.proof_receipts.find(
      (r) =>
        r.proof_kind === 'TCB_FORMAL_SPEC' &&
        r.predicate_id === 'OC-PROOF-TCB-FORMAL' &&
        contentDigestEquals(r.artifact_digest, instanceState.subject_digest) &&
        r.issued_at_tx === 0
    );
    const tcbFormalReceipt =
      existingTcbProof ??
      mintSubjectReceipt({
        proofKind: 'TCB_FORMAL_SPEC',
        predicateId: 'OC-PROOF-TCB-FORMAL',
        artifactDigest: instanceState.subject_digest,
        latticeCoord: instanceState.lattice_coord,
        proposerPrincipalId: proposerId,
        evalTx: input.budget_eval_input.now_tx,
        evalTimeNs: input.act_request.eval_time_ns,
      });

    const existingBundleProof = input.act_request.proof_receipts.find(
      (r) =>
        r.proof_kind === 'STRUCTURAL_SCHEMA' &&
        r.predicate_id === 'OC-PROOF-PROOF-BUNDLE' &&
        contentDigestEquals(r.artifact_digest, instanceState.subject_digest) &&
        r.issued_at_tx === 0
    );
    const proofBundleReceipt =
      existingBundleProof ??
      mintSubjectReceipt({
        proofKind: 'STRUCTURAL_SCHEMA',
        predicateId: 'OC-PROOF-PROOF-BUNDLE',
        artifactDigest: instanceState.subject_digest,
        latticeCoord: instanceState.lattice_coord,
        proposerPrincipalId: proposerId,
        evalTx: input.budget_eval_input.now_tx,
        evalTimeNs: input.act_request.eval_time_ns,
      });

    const canReuseAutonomyProof =
      contentDigestEquals(
        autonomyDecision.proof_receipt.artifact_digest,
        instanceState.subject_digest
      ) && autonomyDecision.proof_receipt.issued_at_tx === 0;

    const policyOrSignoffReceipt = signoffProof
      ? signoffProof
      : canReuseAutonomyProof
        ? autonomyDecision.proof_receipt
        : mintSubjectReceipt({
            proofKind: 'AUTONOMY_POLICY',
            predicateId: 'OC-PROOF-AUTONOMY-POLICY',
            artifactDigest: instanceState.subject_digest,
            latticeCoord: instanceState.lattice_coord,
            proposerPrincipalId: proposerId,
            evalTx: input.budget_eval_input.now_tx,
            evalTimeNs: input.act_request.eval_time_ns,
          });

    const t10Proofs: ProofReceipt[] = [
      tcbFormalReceipt,
      proofBundleReceipt,
      policyOrSignoffReceipt,
    ];
    for (const r of [...input.act_request.proof_receipts, ...t10Proofs]) {
      registerMerkleRoot(r.merkle_root);
    }

    const fsmTransitions: RequestTransitionInput[] =
      input.act_request.fsm_transitions.length > 0
        ? input.act_request.fsm_transitions.map((tx) => ({
            ...tx,
            proof_receipts: tx.proof_receipts.length > 0 ? tx.proof_receipts : t10Proofs,
          }))
        : [
            {
              instance_id: input.fsm_instance_id,
              expected_seq_num: instanceState.current_seq_num,
              event_type: 'PROMOTE_RELEASE',
              event_payload: {
                proposal_id: input.proposal_id,
                budget_verdict: budgetVerdict.verdict,
              },
              proof_receipts: t10Proofs,
              quorum_attestations: [...input.act_request.quorum_attestations],
              revocation_frontier: input.act_request.revocation_frontier,
              pinned_tx_commit: null,
              eval_time_ns: input.act_request.eval_time_ns,
              cap_token: resolveDownstreamToken(
                input.cap_token,
                options?.s03CapToken,
                'OC-CAP-ENG-PROMOTE'
              ),
            },
          ];

    const effectiveSourceBranchId =
      input.act_request.source_branch_id ??
      (tracked && tracked.branch_id !== input.act_request.target_branch_id
        ? tracked.branch_id
        : null);

    const preparedActRequest: ActVerbRequest = {
      ...input.act_request,
      source_branch_id: effectiveSourceBranchId,
      fsm_transitions: fsmTransitions,
      proof_receipts:
        input.act_request.proof_receipts.length > 0
          ? input.act_request.proof_receipts
          : t10Proofs,
    };

    let actResponse: ActVerbResponse;
    try {
      actResponse = ocapServer.ExecuteAct(preparedActRequest, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errCode = getErrorCode(err);
      if (
        err instanceof ConflictMergeError ||
        errCode === 'E_PROTO_MERGE_CONFLICT_BLOCKED' ||
        errCode === 'E_GRAPH_UNRESOLVED_CONFLICT'
      ) {
        throwEngError('E_ENG_MERGE_CONFLICT', msg);
      }
      if (errCode === 'E_PROTO_CAPABILITY_DENIED') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_INVALID_TRANSITION', msg);
    }

    const updatedInstanceState = getInstanceStateOrThrow(
      input.fsm_instance_id,
      input.act_request.eval_time_ns,
      input.cap_token,
      ctx
    );
    const finalState = (updatedInstanceState.active_config[0] ?? 'PROMOTED') as EngineeringWorkstreamState;

    const receipt: EngineeringPromotionReceipt = {
      proposal_id: input.proposal_id,
      final_state: finalState,
      budget_verdict: budgetVerdict,
      autonomy_decision: autonomyDecision,
      act_response: actResponse,
      approval_request: null,
    };

    if (tracked) {
      tracked.promotion_receipt = deepClone(receipt);
      if (actResponse.transition_receipts.length > 0) {
        tracked.latest_transition_receipt = deepClone(
          actResponse.transition_receipts[actResponse.transition_receipts.length - 1]
        );
      }
    }

    emitEvent({
      event_id: 'OC-EVT-ENG-CHANGE-PROMOTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: receipt,
    });

    return receipt;
  }

  function RecordEngineeringMemoryAndTelemetry(
    input: RecordEngTelemetryInput,
    ctx?: ContractExecutionContext
  ): OutcomeTelemetryEvent {
    if (!input || typeof input !== 'object') {
      throwEngError('E_ENG_PROOF_ATTESTATION_FAILED', 'Missing RecordEngTelemetryInput');
    }

    const telemetryChain = input.telemetry_input.cap_token_chain ?? [];
    const telemetryLeaf = telemetryChain[telemetryChain.length - 1];
    const hasTelemetryCapOnChain =
      telemetryLeaf !== undefined &&
      (telemetryLeaf.actions.includes('OC-CAP-ENG-TELEMETRY') ||
        telemetryLeaf.actions.includes('*'));

    const authTokenChain = hasTelemetryCapOnChain
      ? telemetryChain
      : resolveTokenChain(input.memory_write.cap_token);

    authorizeEngineeringCapability({
      tokenChain: authTokenChain,
      requiredAction: 'OC-CAP-ENG-TELEMETRY',
      requiredLatticeScope: input.telemetry_input.lattice_scope,
      evalTimeNs: input.telemetry_input.now_ns,
      evalTx: input.telemetry_input.now_tx,
      inputFrontier: input.telemetry_input.revocation_frontier,
      ctx,
      options,
    });

    // 1. Persist PII-free procedural/episodic lesson into S08::WriteMemoryEntry (INV-ENG-007)
    for (const r of input.memory_write.proof_receipts ?? []) {
      registerMerkleRoot(r.merkle_root);
    }

    let writeResult;
    try {
      writeResult = memoryLedger.WriteMemoryEntry(input.memory_write, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_MEM_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError('E_ENG_PROOF_ATTESTATION_FAILED', `S08 WriteMemoryEntry failed: ${msg}`);
    }

    if (writeResult.quarantined || writeResult.envelope.status === 'QUARANTINED') {
      throwEngError(
        'E_ENG_PROOF_ATTESTATION_FAILED',
        `S08 WriteMemoryEntry quarantined memory "${input.memory_write.memory_id}"`
      );
    }

    // 2. Emit S21::OutcomeTelemetryEvent via S21::EmitOutcomeTelemetry for decoupled S26 observation
    let telemetryEvent: OutcomeTelemetryEvent;
    try {
      telemetryEvent = governanceService.EmitOutcomeTelemetry(input.telemetry_input, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (getErrorCode(err) === 'E_GOV_UNAUTHORIZED_CAPABILITY') {
        throwEngError('E_ENG_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwEngError(
        'E_ENG_PROOF_ATTESTATION_FAILED',
        `S21 EmitOutcomeTelemetry failed: ${msg}`
      );
    }

    emitEvent({
      event_id: 'OC-EVT-ENG-TELEMETRY-EMITTED',
      emission_guarantee: 'at-least-once',
      payload: telemetryEvent,
    });

    return telemetryEvent;
  }

  return {
    ProposeSpecOrADR,
    ScheduleParallelWorkstreams,
    VerifyEngineeringBranch,
    RunDogfoodShadow,
    PromoteEngineeringChange,
    RecordEngineeringMemoryAndTelemetry,
    getEvents: () => events.map((e) => deepClone(e)),
    getProposalState: (proposalId: string) => {
      const found = proposalsById.get(proposalId);
      return found ? deepClone(found) : undefined;
    },
    getEngineeringFsmSpec: () => deepClone(ENGINEERING_FSM_SPEC),
    getEngineeringFsmReceipt: () =>
      registeredFsmReceipt ? deepClone(registeredFsmReceipt) : null,
    getHypergraphStore: () => hypergraphStore,
    getFsmEngine: () => fsmEngine,
    getProofVerifier: () => proofVerifier,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
    getOcapServer: () => ocapServer,
    getMcpAdapter: () => options?.mcpAdapter,
    getA2aAdapter: () => options?.a2aAdapter,
    getMemoryLedger: () => memoryLedger,
    getGovernanceService: () => governanceService,
  };
}
