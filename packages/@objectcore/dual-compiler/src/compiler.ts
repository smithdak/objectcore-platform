import {
  isResourceScopeRefinedBy,
  validateActionList,
} from '@objectcore/capability-tokens';
import {
  assertValidContentDigest,
  contentDigestEquals,
} from '@objectcore/crypto-proofs';
import {
  ConformanceLevel_VARIANTS,
  type ClaimClosureProofResult,
  type ClaimClosureReport,
  type ConformanceLevel,
  type DesignA11yProofResult,
  type ParityWitness,
  type ProofBundle,
  type RankedDecisionDirective,
} from '@objectcore/decision-contracts';
import { parseSemver } from '@objectcore/extension-registry';
import type {
  ContractExecutionContext,
  ResolvedProjection,
} from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import { coordEquals } from '@objectcore/lattice-core';
import {
  buildExactLatticeScope,
  buildSignedProofReceipt,
  computeParityWitnessDigest,
  computeProofBundleDigest,
  createProofVerifier,
  evaluateClaimClosureCore,
  sortProofReceiptsCanonical,
  type ClaimGraphQueryParams,
  type ClaimGraphSnapshot,
  type ProofVerifier,
} from '@objectcore/proof-verifier';
import {
  SurfaceTargetKind_VARIANTS,
  type AgentAffordanceContract,
  type AgentPolicyGuard,
  type AgentSurfaceIR,
  type CompileAgentSurfaceInput,
  type CompileDualSurfaceInput,
  type CompileHumanSurfaceInput,
  type CrossSurfaceParityProof,
  type DualSurfaceCompilationBundle,
  type ExperienceComponentNode,
  type HumanAffordanceSpec,
  type HumanExperienceIR,
  type RegisterSurfaceCompilerInput,
  type SurfaceCompilerRegistrationReceipt,
  type SurfaceTargetKind,
  type VerifyParityInput,
} from '@objectcore/protocol-contracts';
import {
  CanonicalProfile_VARIANTS,
  type CanonicalProfile,
  type CapabilityToken,
  type ContentDigest,
  type PrincipalId,
  type ProofKind,
  type ProofReceipt,
  type ResourceScopeDescriptor,
  type RevocationFrontier,
  type RootKeySet,
  type SignatureEnvelope,
  type TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  VerifyProofReceipt,
  type CapabilityTokenBody,
} from '@objectcore/tcb-kernel';
import {
  authorizeSurfaceCapability,
  resolveSurfaceEvalTimestamps,
  resolveSurfaceTrustAnchors,
} from './auth.js';
import {
  compareUtf16,
  computeAgentSurfaceDigest,
  computeCrossSurfaceParityProofDigest,
  computeHumanExperienceDigest,
  computePluginDigest,
  createDefaultDualCompilerIdentity,
  deepClone,
  digestKey,
  signCompilerDigest,
  sortContentDigests,
  toCanonicalAstStrict,
} from './canonical.js';
import {
  buildClaimGraphFromProjection,
  buildVerifiableArtifactIR,
  extractSingleSourceModel,
  validateProjectionAndDirective,
} from './extract.js';
import {
  isPlainObject,
  throwSurfaceError,
  type DualCompiler,
  type DualCompilerEvent,
  type DualCompilerOptions,
  type SurfacePluginRecord,
} from './types.js';

const CONFORMANCE_LEVELS = new Set<string>(ConformanceLevel_VARIANTS);
const CANONICAL_PROFILES = new Set<string>(CanonicalProfile_VARIANTS);
const SURFACE_TARGET_KINDS = new Set<string>(SurfaceTargetKind_VARIANTS);

const S04_REQUIRED_ACTIONS = [
  'OC-CAP-PROOF-COMPILE',
  'OC-CAP-PROOF-VERIFY-CLAIM',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
] as const;

const S04_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S04'] },
  node_prefixes: ['/subsystems/s04'],
  max_blast_radius_tier: 'LOW',
};

const S06_BRIDGE_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:dual-compiler-s02-bridge',
  key_id: 'dual-compiler-s02-k1',
  key_epoch: 1,
  public_key_alg: 'ed25519',
  public_key_hex: '0'.repeat(64),
  trust_anchor_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
  kernel_measurement_digest: {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  },
};

function createInternalS02CapToken(): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: 'tok-s06-internal-s02-bridge',
    issuer: S06_BRIDGE_PRINCIPAL,
    subject: S06_BRIDGE_PRINCIPAL,
    actions: ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE'],
    lattice_scope: {
      brand: { mode: 'ALL', values: [] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'ALL', values: [] },
    },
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
    nonce: 's06-internal-s02-nonce',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S06_BRIDGE_PRINCIPAL.key_id,
      key_epoch: S06_BRIDGE_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

function tokenHasS04Capabilities(token: CapabilityToken): boolean {
  try {
    const actions = validateActionList(token.actions, 'E_TCB_CAPABILITY_DENIED');
    if (!S04_REQUIRED_ACTIONS.every((a) => actions.includes(a))) {
      return false;
    }
    return isResourceScopeRefinedBy(
      S04_RESOURCE_SCOPE,
      token.resource_scope,
      'E_TCB_CAPABILITY_DENIED'
    );
  } catch {
    return false;
  }
}

function isHumanSortedEntitiesValid(entities: readonly AgentSurfaceIR['canonical_entities'][number][]): boolean {
  for (let i = 1; i < entities.length; i++) {
    if (compareUtf16(entities[i - 1].node_id, entities[i].node_id) > 0) {
      return false;
    }
  }
  return true;
}

function isAgentCapabilitiesSorted(caps: readonly AgentAffordanceContract[]): boolean {
  for (let i = 1; i < caps.length; i++) {
    const prev = caps[i - 1];
    const curr = caps[i];
    const c1 = compareUtf16(prev.affordance_id, curr.affordance_id);
    if (c1 > 0) return false;
    if (c1 === 0 && compareUtf16(prev.action_id, curr.action_id) > 0) {
      return false;
    }
  }
  return true;
}

function isAgentClaimsSorted(claims: readonly AgentSurfaceIR['claim_evidence_graph'][number][]): boolean {
  for (let i = 1; i < claims.length; i++) {
    if (compareUtf16(claims[i - 1].claim_id, claims[i].claim_id) > 0) {
      return false;
    }
  }
  return true;
}

function isAgentGuardsSorted(guards: readonly AgentPolicyGuard[]): boolean {
  for (let i = 1; i < guards.length; i++) {
    if (compareUtf16(guards[i - 1].guard_id, guards[i].guard_id) > 0) {
      return false;
    }
  }
  return true;
}

/**
 * Instantiates the S06 Single-Source Dual-Surface Compiler implementing
 * OC-CTR-SURF-001, OC-CTR-SURF-002, OC-CTR-SURF-003, and OC-REG-SURFACE-COMPILER.
 */
export function createDualCompiler(options?: DualCompilerOptions): DualCompiler {
  const events: DualCompilerEvent[] = [];
  const pluginRegistry = new Map<string, SurfacePluginRecord>();
  const s02CapToken = options?.s02CapToken ?? createInternalS02CapToken();
  const hostSemverStr = options?.hostContractSemver ?? '1.0.0';

  const hypergraphStore =
    options?.hypergraphStore ??
    createHypergraphStore({
      isAxisRefinedBy: options?.latticeRegistry
        ? (axis, narrow, wide) =>
            options.latticeRegistry!.isAxisLessOrEqual(axis, narrow, wide)
        : undefined,
    });

  // Track active projection ClaimGraphSnapshot during CompileAndProveDualSurface
  let activeProjectionSnapshot: ClaimGraphSnapshot | null = null;

  const internalProofVerifier: ProofVerifier =
    options?.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      s02CapToken,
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
      verifierPrivateKey: options?.verifierPrivateKey,
      verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
      allowedTokenSets: options?.allowedTokenSets,
      resolveAllowedTokenSet: options?.resolveAllowedTokenSet,
      requirePinnedTokenSet: options?.requirePinnedTokenSet,
      getClaimGraphSnapshot: (params: ClaimGraphQueryParams): ClaimGraphSnapshot => {
        const externalSnap = options?.getClaimGraphSnapshot
          ? options.getClaimGraphSnapshot(params)
          : options?.claimGraph;

        if (!activeProjectionSnapshot) {
          return (
            externalSnap ?? {
              claims: [],
              evidence: [],
              claimEdges: [],
              negatesEdges: [],
            }
          );
        }

        if (!externalSnap) {
          return activeProjectionSnapshot;
        }

        const claimMap = new Map(externalSnap.claims.map((c) => [c.claim_id, c]));
        for (const c of activeProjectionSnapshot.claims) {
          if (!claimMap.has(c.claim_id)) claimMap.set(c.claim_id, c);
        }
        const evMap = new Map(externalSnap.evidence.map((e) => [e.evidence_id, e]));
        for (const e of activeProjectionSnapshot.evidence) {
          if (!evMap.has(e.evidence_id)) evMap.set(e.evidence_id, e);
        }
        const edgeMap = new Map(externalSnap.claimEdges.map((e) => [e.edge_id, e]));
        for (const e of activeProjectionSnapshot.claimEdges) {
          if (!edgeMap.has(e.edge_id)) edgeMap.set(e.edge_id, e);
        }
        const negMap = new Map(
          (externalSnap.negatesEdges ?? []).map((e) => [e.edge_id, e])
        );
        for (const e of activeProjectionSnapshot.negatesEdges ?? []) {
          if (!negMap.has(e.edge_id)) negMap.set(e.edge_id, e);
        }

        return {
          claims: [...claimMap.values()],
          evidence: [...evMap.values()],
          claimEdges: [...edgeMap.values()],
          negatesEdges: [...negMap.values()],
        };
      },
    });

  const emitEvent = (event: DualCompilerEvent): void => {
    events.push(event);
    options?.onEvent?.(event);
  };

  function resolveSurfacePlugin(params: {
    pluginId: string;
    expectedTargetKind: SurfaceTargetKind;
    evalTimeNs: number;
    ctx?: ContractExecutionContext;
  }): void {
    const { pluginId, expectedTargetKind, evalTimeNs, ctx } = params;
    const incompatibleErrCode =
      expectedTargetKind === 'HUMAN_EXPERIENCE'
        ? 'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE'
        : 'E_SURF_COMPILER_PLUGIN_NOT_FOUND';

    if (typeof pluginId !== 'string' || pluginId.trim().length === 0) {
      throwSurfaceError(
        'E_SURF_COMPILER_PLUGIN_NOT_FOUND',
        'compiler_plugin_id must be a non-empty string when provided'
      );
    }

    const hostSemver = parseSemver(hostSemverStr);

    // 1. Try S14 ExtensionRegistry if configured with cap tokens and trust anchors
    if (options?.extensionRegistry) {
      const anchors = resolveSurfaceTrustAnchors(options);
      const { nowTx, nowUtcMs } = resolveSurfaceEvalTimestamps({
        evalTimeNs,
        ctx,
        revocationFrontier: anchors.revocationFrontier,
      });
      if (
        anchors.rootKeySet &&
        anchors.revocationFrontier &&
        options.s14CapTokenChain &&
        options.s14CapTokenChain.length > 0
      ) {
        try {
          const binding = options.extensionRegistry.ResolveActiveExtension(
            {
              family: 'OC-REG-SURFACE-COMPILER',
              extension_id: pluginId,
              requested_epoch: null,
              now_tx: nowTx,
              now_utc_ms: nowUtcMs,
              root_key_set: anchors.rootKeySet,
              revocation_frontier: anchors.revocationFrontier,
              cap_token_chain: options.s14CapTokenChain,
            },
            ctx
          );
          if (binding.status !== 'ACTIVE') {
            throwSurfaceError(
              incompatibleErrCode,
              `Surface compiler plugin "${pluginId}" status is "${binding.status}", expected "ACTIVE"`
            );
          }
          const manifestTarget = binding.manifest._preservedExtensions?.target_kind;
          if (
            typeof manifestTarget === 'string' &&
            manifestTarget !== expectedTargetKind
          ) {
            throwSurfaceError(
              incompatibleErrCode,
              `Surface compiler plugin "${pluginId}" targets "${manifestTarget}", expected "${expectedTargetKind}"`
            );
          }
          const compat = options.extensionRegistry.CheckExtensionCompatibility(
            {
              manifest: binding.manifest,
              host_contract_semver: hostSemverStr,
              previous_major_version: hostSemver.major,
              capability_ceiling: binding.manifest.declared_capabilities,
            },
            ctx
          );
          if (!compat.compatible) {
            throwSurfaceError(
              incompatibleErrCode,
              `Surface compiler plugin "${pluginId}" is incompatible: ${compat.reason_code ?? 'version mismatch'}`
            );
          }
          return;
        } catch (err) {
          const code = (err as { code?: string })?.code;
          if (code && code !== 'E_EXT_EXTENSION_NOT_FOUND') {
            if (
              code === 'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE' ||
              code === 'E_SURF_COMPILER_PLUGIN_NOT_FOUND'
            ) {
              throw err;
            }
            throwSurfaceError(
              incompatibleErrCode,
              err instanceof Error ? err.message : String(err)
            );
          }
        }
      }
    }

    // 2. Check local OC-REG-SURFACE-COMPILER registry
    const record = pluginRegistry.get(pluginId);
    if (record) {
      if (record.target_kind !== expectedTargetKind) {
        throwSurfaceError(
          incompatibleErrCode,
          `Surface compiler plugin "${pluginId}" targets "${record.target_kind}", incompatible with "${expectedTargetKind}"`
        );
      }
      const pluginSemver = parseSemver(record.semver);
      if (pluginSemver.major !== hostSemver.major) {
        throwSurfaceError(
          incompatibleErrCode,
          `Surface compiler plugin "${pluginId}" major version ${pluginSemver.major} incompatible with host ${hostSemverStr}`
        );
      }
      return;
    }

    // 3. Check custom emitter callbacks registered via options
    if (
      (expectedTargetKind === 'HUMAN_EXPERIENCE' &&
        options?.humanPluginEmitters?.[pluginId]) ||
      (expectedTargetKind === 'AGENT_SURFACE' && options?.agentPluginEmitters?.[pluginId])
    ) {
      return;
    }

    throwSurfaceError(
      'E_SURF_COMPILER_PLUGIN_NOT_FOUND',
      `Surface compiler plugin "${pluginId}" is not registered under OC-REG-SURFACE-COMPILER`
    );
  }

  function compileHumanSurfaceCore(params: {
    projection: ResolvedProjection;
    directive: RankedDecisionDirective;
    conformance_level: ConformanceLevel;
    compiler_plugin_id: string | null;
    eval_time_ns: number;
    ctx?: ContractExecutionContext;
  }): HumanExperienceIR {
    const {
      projection,
      directive,
      conformance_level,
      compiler_plugin_id,
      eval_time_ns,
      ctx,
    } = params;

    if (typeof conformance_level !== 'string' || !CONFORMANCE_LEVELS.has(conformance_level)) {
      throwSurfaceError(
        'E_SURF_INVALID_PROJECTION_INPUT',
        `Unsupported conformance_level: ${String(conformance_level)}`
      );
    }

    validateProjectionAndDirective(projection, directive, false);

    if (compiler_plugin_id !== null) {
      resolveSurfacePlugin({
        pluginId: compiler_plugin_id,
        expectedTargetKind: 'HUMAN_EXPERIENCE',
        evalTimeNs: eval_time_ns,
        ctx,
      });
    }

    const model = extractSingleSourceModel(projection, directive);
    let layoutTree: ExperienceComponentNode[] = model.layoutTree;
    let humanAffordances: HumanAffordanceSpec[] = model.humanAffordances;

    if (compiler_plugin_id !== null && options?.humanPluginEmitters?.[compiler_plugin_id]) {
      const custom = options.humanPluginEmitters[compiler_plugin_id]({
        projection: deepClone(projection),
        directive: deepClone(directive),
        conformance_level,
        eval_time_ns,
      });
      if (Array.isArray(custom.layout_tree)) {
        layoutTree = deepClone(custom.layout_tree);
      }
      if (Array.isArray(custom.interactive_affordances)) {
        humanAffordances = deepClone(custom.interactive_affordances);
      }
    }

    const verifiable_ir = buildVerifiableArtifactIR({
      projection,
      model,
      conformance_level,
      humanAffordances,
      layoutTree,
    });

    const preservedExtensions: Record<string, unknown> = {
      effective_autonomy_tier: directive.effective_autonomy_tier,
      requires_human_signoff: directive.requires_human_signoff,
      policy_constraints: deepClone(model.policyConstraints),
    };
    if (compiler_plugin_id !== null) {
      preservedExtensions.compiler_plugin_id = compiler_plugin_id;
    }

    const bodyWithoutIdAndDigest = {
      tx_commit_hash: deepClone(projection.tx_commit_hash),
      target_coord: deepClone(projection.target_coord),
      directive_digest: deepClone(directive.directive_digest),
      layout_tree: deepClone(layoutTree),
      interactive_affordances: deepClone(humanAffordances),
      claim_disclosures: deepClone(model.claimDisclosures),
      verifiable_ir,
      provenance_summary: deepClone(model.provenanceTraces),
      _preservedExtensions: preservedExtensions,
    };

    const preIdDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: bodyWithoutIdAndDigest as never,
    });
    const experience_id = `human-exp:${preIdDigest.digest_hex.slice(0, 24)}`;

    const irWithoutDigest: Omit<HumanExperienceIR, 'human_ir_digest'> = {
      experience_id,
      ...bodyWithoutIdAndDigest,
    };
    const human_ir_digest = computeHumanExperienceDigest(irWithoutDigest);

    const humanIr: HumanExperienceIR = {
      ...irWithoutDigest,
      human_ir_digest,
    };

    emitEvent({
      event_id: 'OC-EVT-SURF-HUMAN-COMPILED',
      emission_guarantee: 'best-effort-telemetry',
      payload: deepClone(humanIr),
    });

    return humanIr;
  }

  function compileAgentSurfaceCore(params: {
    projection: ResolvedProjection;
    directive: RankedDecisionDirective;
    canonical_profile: CanonicalProfile;
    compiler_plugin_id: string | null;
    eval_time_ns: number;
    ctx?: ContractExecutionContext;
  }): AgentSurfaceIR {
    const {
      projection,
      directive,
      canonical_profile,
      compiler_plugin_id,
      eval_time_ns,
      ctx,
    } = params;

    if (typeof canonical_profile !== 'string' || !CANONICAL_PROFILES.has(canonical_profile)) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        `Unsupported canonical_profile: ${String(canonical_profile)}`
      );
    }

    validateProjectionAndDirective(projection, directive, true);

    if (compiler_plugin_id !== null) {
      resolveSurfacePlugin({
        pluginId: compiler_plugin_id,
        expectedTargetKind: 'AGENT_SURFACE',
        evalTimeNs: eval_time_ns,
        ctx,
      });
    }

    const model = extractSingleSourceModel(projection, directive);
    let typedCapabilities: AgentAffordanceContract[] = model.agentCapabilities;
    let policyConstraints: AgentPolicyGuard[] = model.policyConstraints;

    if (compiler_plugin_id !== null && options?.agentPluginEmitters?.[compiler_plugin_id]) {
      const custom = options.agentPluginEmitters[compiler_plugin_id]({
        projection: deepClone(projection),
        directive: deepClone(directive),
        canonical_profile,
        eval_time_ns,
      });
      if (Array.isArray(custom.typed_capabilities)) {
        typedCapabilities = deepClone(custom.typed_capabilities).sort((a, b) => {
          const c1 = compareUtf16(a.affordance_id, b.affordance_id);
          return c1 !== 0 ? c1 : compareUtf16(a.action_id, b.action_id);
        });
      }
      if (Array.isArray(custom.policy_constraints)) {
        policyConstraints = deepClone(custom.policy_constraints).sort((a, b) =>
          compareUtf16(a.guard_id, b.guard_id)
        );
      }
    }

    const sortedEntities = [...model.canonicalEntities].sort((a, b) =>
      compareUtf16(a.node_id, b.node_id)
    );
    const sortedCapabilities = [...typedCapabilities].sort((a, b) => {
      const c1 = compareUtf16(a.affordance_id, b.affordance_id);
      return c1 !== 0 ? c1 : compareUtf16(a.action_id, b.action_id);
    });
    const sortedClaims = [...model.agentClaims]
      .map((c) => ({
        ...c,
        evidence_digests: sortContentDigests(c.evidence_digests),
      }))
      .sort((a, b) => compareUtf16(a.claim_id, b.claim_id));
    const sortedGuards = [...policyConstraints].sort((a, b) =>
      compareUtf16(a.guard_id, b.guard_id)
    );

    const preservedExtensions: Record<string, unknown> = {};
    if (compiler_plugin_id !== null) {
      preservedExtensions.compiler_plugin_id = compiler_plugin_id;
    }

    const bodyWithoutIdAndDigest = {
      tx_commit_hash: deepClone(projection.tx_commit_hash),
      target_coord: deepClone(projection.target_coord),
      directive_digest: deepClone(directive.directive_digest),
      canonical_profile,
      canonical_entities: deepClone(sortedEntities),
      typed_capabilities: deepClone(sortedCapabilities),
      claim_evidence_graph: deepClone(sortedClaims),
      policy_constraints: deepClone(sortedGuards),
      _preservedExtensions: preservedExtensions,
    };

    const preIdDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: canonical_profile,
      value: toCanonicalAstStrict(bodyWithoutIdAndDigest),
    });
    const surface_id = `agent-surf:${preIdDigest.digest_hex.slice(0, 24)}`;

    const irWithoutDigest: Omit<AgentSurfaceIR, 'agent_ir_digest'> = {
      surface_id,
      ...bodyWithoutIdAndDigest,
    };
    const agent_ir_digest = computeAgentSurfaceDigest(irWithoutDigest, canonical_profile);

    const agentIr: AgentSurfaceIR = {
      ...irWithoutDigest,
      agent_ir_digest,
    };

    emitEvent({
      event_id: 'OC-EVT-SURF-AGENT-COMPILED',
      emission_guarantee: 'best-effort-telemetry',
      payload: deepClone(agentIr),
    });

    return agentIr;
  }

  function verifyCrossSurfaceParityCore(params: {
    human_ir: HumanExperienceIR;
    agent_ir: AgentSurfaceIR;
    proposer_principal_id: string;
    verifier_principal: PrincipalId;
    verifier_signature: SignatureEnvelope;
    eval_tx: number;
    eval_time_ns: number;
    cap_token: CapabilityToken;
    revocationFrontier?: RevocationFrontier;
  }): CrossSurfaceParityProof {
    const {
      human_ir,
      agent_ir,
      proposer_principal_id,
      verifier_principal,
      verifier_signature,
      eval_tx,
      eval_time_ns,
      cap_token,
      revocationFrontier,
    } = params;

    if (
      !isPlainObject(human_ir) ||
      !isPlainObject(agent_ir) ||
      !isPlainObject(human_ir.verifiable_ir) ||
      !Array.isArray(human_ir.claim_disclosures) ||
      !Array.isArray(human_ir.interactive_affordances) ||
      !Array.isArray(agent_ir.canonical_entities) ||
      !Array.isArray(agent_ir.typed_capabilities) ||
      !Array.isArray(agent_ir.claim_evidence_graph) ||
      !Array.isArray(agent_ir.policy_constraints)
    ) {
      throwSurfaceError(
        'E_SURF_INVALID_PROJECTION_INPUT',
        'Malformed HumanExperienceIR or AgentSurfaceIR in VerifyCrossSurfaceParity'
      );
    }

    try {
      assertValidContentDigest(human_ir.tx_commit_hash, 'E_SURF_INVALID_PROJECTION_INPUT');
      assertValidContentDigest(human_ir.directive_digest, 'E_SURF_INVALID_PROJECTION_INPUT');
      assertValidContentDigest(human_ir.human_ir_digest, 'E_SURF_INVALID_PROJECTION_INPUT');
      assertValidContentDigest(
        human_ir.verifiable_ir.artifact_digest,
        'E_SURF_INVALID_PROJECTION_INPUT'
      );
      assertValidContentDigest(agent_ir.tx_commit_hash, 'E_SURF_INVALID_PROJECTION_INPUT');
      assertValidContentDigest(agent_ir.directive_digest, 'E_SURF_INVALID_PROJECTION_INPUT');
      assertValidContentDigest(agent_ir.agent_ir_digest, 'E_SURF_INVALID_PROJECTION_INPUT');
    } catch (err) {
      if (err instanceof Error && err.message.startsWith('[E_SURF_')) throw err;
      throwSurfaceError(
        'E_SURF_INVALID_PROJECTION_INPUT',
        err instanceof Error ? err.message : String(err)
      );
    }

    if (typeof proposer_principal_id !== 'string' || proposer_principal_id.length === 0) {
      throwSurfaceError(
        'E_SURF_PROOF_GATE_FAILED',
        'VerifyCrossSurfaceParity requires non-empty proposer_principal_id'
      );
    }

    // Separation of duties (Spec 06 §4)
    if (verifier_principal.id === proposer_principal_id) {
      throwSurfaceError(
        'E_SURF_PROOF_GATE_FAILED',
        `Verifier "${verifier_principal.id}" cannot self-attest own surface parity`
      );
    }

    if (
      revocationFrontier &&
      (revocationFrontier.revoked_principal_ids.includes(verifier_principal.id) ||
        revocationFrontier.revoked_key_ids.includes(verifier_principal.key_id))
    ) {
      throwSurfaceError(
        'E_SURF_UNAUTHORIZED_CAPABILITY',
        `Verifier "${verifier_principal.id}" or key "${verifier_principal.key_id}" is revoked`
      );
    }

    // Verify AgentSurfaceIR canonical profile, ordering, and digest determinism (INV-SURF-003)
    if (!CANONICAL_PROFILES.has(agent_ir.canonical_profile)) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        `Unsupported AgentSurfaceIR.canonical_profile: ${String(agent_ir.canonical_profile)}`
      );
    }
    if (
      !isHumanSortedEntitiesValid(agent_ir.canonical_entities) ||
      !isAgentCapabilitiesSorted(agent_ir.typed_capabilities) ||
      !isAgentClaimsSorted(agent_ir.claim_evidence_graph) ||
      !isAgentGuardsSorted(agent_ir.policy_constraints)
    ) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        'AgentSurfaceIR arrays violate strict canonical sort ordering'
      );
    }
    const recomputedAgentDigest = computeAgentSurfaceDigest(
      agent_ir,
      agent_ir.canonical_profile,
      agent_ir.agent_ir_digest.alg
    );
    if (!contentDigestEquals(recomputedAgentDigest, agent_ir.agent_ir_digest)) {
      throwSurfaceError(
        'E_SURF_AGENT_NONDETERMINISTIC',
        'AgentSurfaceIR.agent_ir_digest does not match recomputed canonical digest'
      );
    }

    // Snapshot, Coordinate, and Directive Lock (INV-SURF-001)
    const coordMismatchPaths: string[] = [];
    if (!contentDigestEquals(human_ir.tx_commit_hash, agent_ir.tx_commit_hash)) {
      coordMismatchPaths.push('tx_commit_hash');
    }
    if (!coordEquals(human_ir.target_coord, agent_ir.target_coord)) {
      coordMismatchPaths.push('target_coord');
    }
    if (!contentDigestEquals(human_ir.directive_digest, agent_ir.directive_digest)) {
      coordMismatchPaths.push('directive_digest');
    }

    const humanClaimSetDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'parity-cert',
      profile: 'OC-CANON-JSON-v1',
      value: human_ir.claim_disclosures.map((c) => ({
        claim_id: c.claim_id,
        claim_digest: c.claim_digest,
        evidence_digests: sortContentDigests(c.evidence_digests),
        valid_window: c.valid_window,
      })) as never,
    });
    const policyInvariantDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'parity-cert',
      profile: 'OC-CANON-JSON-v1',
      value: {
        directive_digest: human_ir.directive_digest,
        human_root_only: human_ir.interactive_affordances.map((a) => ({
          affordance_id: a.affordance_id,
          action_id: a.action_id,
          human_root_only: a.human_root_only,
        })),
        policy_constraints: agent_ir.policy_constraints,
      } as never,
    });

    if (coordMismatchPaths.length > 0) {
      const witnessBody: Omit<ParityWitness, 'witness_digest'> = {
        witness_id: `pw:drift:${human_ir.human_ir_digest.digest_hex.slice(0, 12)}:${agent_ir.agent_ir_digest.digest_hex.slice(0, 12)}`,
        surface_a_digest: deepClone(human_ir.human_ir_digest),
        surface_b_digest: deepClone(agent_ir.agent_ir_digest),
        claim_set_digest: humanClaimSetDigest,
        policy_invariant_digest: policyInvariantDigest,
        semantic_equivalence_passed: false,
        drift_paths: coordMismatchPaths.sort(compareUtf16),
      };
      const driftWitness: ParityWitness = {
        ...witnessBody,
        witness_digest: computeParityWitnessDigest(witnessBody),
      };
      emitEvent({
        event_id: 'OC-EVT-SURF-PARITY-DRIFT',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(driftWitness),
      });
      throwSurfaceError(
        'E_SURF_DIRECTIVE_COORD_MISMATCH',
        `Cross-surface snapshot/coord/directive mismatch on: ${coordMismatchPaths.join(', ')}`
      );
    }

    // 1. Claim Bijection Verification (INV-SURF-004)
    const claimDriftPaths: string[] = [];
    const humanClaimsById = new Map<string, (typeof human_ir.claim_disclosures)[number]>();
    for (const hc of human_ir.claim_disclosures) {
      if (humanClaimsById.has(hc.claim_id)) {
        claimDriftPaths.push(`claims.duplicate_human.${hc.claim_id}`);
      }
      humanClaimsById.set(hc.claim_id, hc);
    }
    const agentClaimsById = new Map<string, (typeof agent_ir.claim_evidence_graph)[number]>();
    for (const ac of agent_ir.claim_evidence_graph) {
      if (agentClaimsById.has(ac.claim_id)) {
        claimDriftPaths.push(`claims.duplicate_agent.${ac.claim_id}`);
      }
      agentClaimsById.set(ac.claim_id, ac);
    }

    for (const [cid, hc] of humanClaimsById.entries()) {
      const ac = agentClaimsById.get(cid);
      if (!ac) {
        claimDriftPaths.push(`claims.missing_in_agent.${cid}`);
        continue;
      }
      if (!contentDigestEquals(hc.claim_digest, ac.claim_digest)) {
        claimDriftPaths.push(`claims.claim_digest.${cid}`);
      }
      const hEv = sortContentDigests(hc.evidence_digests);
      const aEv = sortContentDigests(ac.evidence_digests);
      if (
        hEv.length !== aEv.length ||
        !hEv.every((d, idx) => contentDigestEquals(d, aEv[idx]))
      ) {
        claimDriftPaths.push(`claims.evidence_digests.${cid}`);
      }
      if (
        hc.valid_window.valid_from_ns !== ac.valid_window.valid_from_ns ||
        hc.valid_window.valid_to_ns !== ac.valid_window.valid_to_ns
      ) {
        claimDriftPaths.push(`claims.valid_window.${cid}`);
      }
    }
    for (const cid of agentClaimsById.keys()) {
      if (!humanClaimsById.has(cid)) {
        claimDriftPaths.push(`claims.missing_in_human.${cid}`);
      }
    }
    const claim_bijection_verified = claimDriftPaths.length === 0;

    // 2. Affordance Bijection Verification (INV-SURF-005)
    const affordanceDriftPaths: string[] = [];
    const policyDriftPaths: string[] = [];

    const humanAffByKey = new Map<string, HumanAffordanceSpec>();
    for (const ha of human_ir.interactive_affordances) {
      const key = `${ha.affordance_id}::${ha.action_id}`;
      if (humanAffByKey.has(key)) {
        affordanceDriftPaths.push(`affordances.duplicate_human.${ha.action_id}`);
      }
      humanAffByKey.set(key, ha);
    }
    const agentAffByKey = new Map<string, AgentAffordanceContract>();
    for (const aa of agent_ir.typed_capabilities) {
      const key = `${aa.affordance_id}::${aa.action_id}`;
      if (agentAffByKey.has(key)) {
        affordanceDriftPaths.push(`affordances.duplicate_agent.${aa.action_id}`);
      }
      agentAffByKey.set(key, aa);
    }

    for (const [key, ha] of humanAffByKey.entries()) {
      const aa = agentAffByKey.get(key);
      if (!aa) {
        affordanceDriftPaths.push(`affordances.missing_in_agent.${ha.action_id}`);
        continue;
      }
      if (ha.required_cap_action !== aa.required_cap_action) {
        affordanceDriftPaths.push(`affordances.required_cap_action.${ha.action_id}`);
      }
      if (ha.human_root_only !== aa.human_root_only) {
        affordanceDriftPaths.push(`affordances.human_root_only.${ha.action_id}`);
        policyDriftPaths.push(`policy.human_root_only.${ha.action_id}`);
      }
    }
    for (const [key, aa] of agentAffByKey.entries()) {
      if (!humanAffByKey.has(key)) {
        affordanceDriftPaths.push(`affordances.missing_in_human.${aa.action_id}`);
      }
    }
    const affordance_bijection_verified = affordanceDriftPaths.length === 0;

    // 3. Policy Parity Verification (INV-SURF-005, INV-SYS-007)
    const humanPreservedPolicy = human_ir._preservedExtensions?.policy_constraints;
    if (Array.isArray(humanPreservedPolicy)) {
      const sortedHumanGuards = [...(humanPreservedPolicy as AgentPolicyGuard[])].sort((a, b) =>
        compareUtf16(a.guard_id, b.guard_id)
      );
      const sortedAgentGuards = [...agent_ir.policy_constraints].sort((a, b) =>
        compareUtf16(a.guard_id, b.guard_id)
      );
      if (sortedHumanGuards.length !== sortedAgentGuards.length) {
        policyDriftPaths.push('policy.policy_constraints.length');
      } else {
        for (let i = 0; i < sortedHumanGuards.length; i++) {
          const hg = sortedHumanGuards[i];
          const ag = sortedAgentGuards[i];
          if (
            hg.guard_id !== ag.guard_id ||
            hg.autonomy_tier !== ag.autonomy_tier ||
            hg.requires_human_signoff !== ag.requires_human_signoff ||
            !contentDigestEquals(hg.policy_digest, ag.policy_digest)
          ) {
            policyDriftPaths.push(`policy.guard.${ag.guard_id}`);
          }
        }
      }
    } else if (agent_ir.policy_constraints.length > 0) {
      // Fallback policy parity check when HumanExperienceIR omits _preservedExtensions
      const anySignoffRequired = agent_ir.policy_constraints.some(
        (g) =>
          g.requires_human_signoff ||
          g.autonomy_tier === 'A0' ||
          g.autonomy_tier === 'A1'
      );
      if (
        anySignoffRequired &&
        human_ir.interactive_affordances.some((a) => !a.human_root_only)
      ) {
        policyDriftPaths.push('policy.requires_human_signoff_mismatch');
      }
    }

    const policy_parity_verified = policyDriftPaths.length === 0;

    const allDriftPaths = [
      ...new Set([...claimDriftPaths, ...affordanceDriftPaths, ...policyDriftPaths]),
    ].sort(compareUtf16);

    const semantic_equivalence_passed =
      claim_bijection_verified &&
      affordance_bijection_verified &&
      policy_parity_verified;

    const witnessIdSeed = `${human_ir.human_ir_digest.digest_hex.slice(0, 12)}:${agent_ir.agent_ir_digest.digest_hex.slice(0, 12)}`;
    const witnessBody: Omit<ParityWitness, 'witness_digest'> = {
      witness_id: semantic_equivalence_passed
        ? `pw:ok:${witnessIdSeed}`
        : `pw:drift:${witnessIdSeed}`,
      surface_a_digest: deepClone(human_ir.human_ir_digest),
      surface_b_digest: deepClone(agent_ir.agent_ir_digest),
      claim_set_digest: humanClaimSetDigest,
      policy_invariant_digest: policyInvariantDigest,
      semantic_equivalence_passed,
      drift_paths: allDriftPaths,
    };
    const parity_witness: ParityWitness = {
      ...witnessBody,
      witness_digest: computeParityWitnessDigest(witnessBody),
    };

    if (!semantic_equivalence_passed) {
      emitEvent({
        event_id: 'OC-EVT-SURF-PARITY-DRIFT',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(parity_witness),
      });

      if (!claim_bijection_verified) {
        throwSurfaceError(
          'E_SURF_CLAIM_PARITY_DRIFT',
          `Claim bijection drift detected: ${claimDriftPaths.join(', ')}`
        );
      }
      if (!affordance_bijection_verified) {
        throwSurfaceError(
          'E_SURF_AFFORDANCE_DRIFT',
          `Affordance bijection drift detected: ${affordanceDriftPaths.join(', ')}`
        );
      }
      throwSurfaceError(
        'E_SURF_POLICY_PARITY_DRIFT',
        `Policy parity drift detected: ${policyDriftPaths.join(', ')}`
      );
    }

    const issuedAtUtcMs = Math.floor(eval_time_ns / 1_000_000);
    const validUntilTx = Math.max(eval_tx, cap_token.not_after_tx);
    const validUntilUtcMs = Math.max(issuedAtUtcMs, cap_token.not_after_utc_ms);

    const parity_receipt = buildSignedProofReceipt({
      proof_kind: 'PARITY_CERT',
      artifact_digest: deepClone(human_ir.verifiable_ir.artifact_digest),
      predicate_id: 'OC-PROOF-SURFACE-PARITY',
      lattice_scope: buildExactLatticeScope(human_ir.target_coord),
      verifier_principal,
      proposer_principal_id,
      issued_at_tx: eval_tx,
      valid_until_tx: validUntilTx,
      issued_at_utc_ms: issuedAtUtcMs,
      valid_until_utc_ms: validUntilUtcMs,
      counterexample_digest: null,
      fallbackSignature: verifier_signature,
      options: {
        verifierPrivateKey: options?.verifierPrivateKey,
        verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
      },
    });

    const proofBodyWithoutIdAndDigest = {
      tx_commit_hash: deepClone(human_ir.tx_commit_hash),
      target_coord: deepClone(human_ir.target_coord),
      human_ir_digest: deepClone(human_ir.human_ir_digest),
      agent_ir_digest: deepClone(agent_ir.agent_ir_digest),
      claim_bijection_verified: true,
      affordance_bijection_verified: true,
      policy_parity_verified: true,
      parity_witness,
      parity_receipt,
    };

    const preProofDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'parity-cert',
      profile: 'OC-CANON-JSON-v1',
      value: proofBodyWithoutIdAndDigest as never,
    });
    const parity_id = `parity:${preProofDigest.digest_hex.slice(0, 24)}`;

    const proofWithoutDigest: Omit<CrossSurfaceParityProof, 'proof_digest'> = {
      parity_id,
      ...proofBodyWithoutIdAndDigest,
    };
    const proof_digest = computeCrossSurfaceParityProofDigest(proofWithoutDigest);

    const parityProof: CrossSurfaceParityProof = {
      ...proofWithoutDigest,
      proof_digest,
    };

    emitEvent({
      event_id: 'OC-EVT-SURF-PARITY-PROVEN',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(parityProof),
    });

    return parityProof;
  }

  return {
    CompileHumanSurface(
      input: CompileHumanSurfaceInput,
      ctx?: ContractExecutionContext
    ): HumanExperienceIR {
      if (!input || !isPlainObject(input)) {
        throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Missing CompileHumanSurfaceInput');
      }

      authorizeSurfaceCapability({
        capToken: input.cap_token,
        requiredAction: 'OC-CAP-SURF-COMPILE',
        targetCoord: isPlainObject(input.projection)
          ? (input.projection.target_coord as never)
          : undefined,
        evalTimeNs: input.eval_time_ns,
        ctx,
        options,
      });

      return compileHumanSurfaceCore({
        projection: input.projection,
        directive: input.directive,
        conformance_level: input.conformance_level,
        compiler_plugin_id: input.compiler_plugin_id,
        eval_time_ns: input.eval_time_ns,
        ctx,
      });
    },

    RegisterSurfaceCompilerPlugin(
      input: RegisterSurfaceCompilerInput,
      ctx?: ContractExecutionContext
    ): SurfaceCompilerRegistrationReceipt {
      if (!input || !isPlainObject(input)) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          'Missing RegisterSurfaceCompilerInput'
        );
      }

      authorizeSurfaceCapability({
        capToken: input.cap_token,
        requiredAction: 'OC-CAP-SURF-COMPILER-REGISTER',
        evalTimeNs: input.eval_time_ns,
        ctx,
        options,
      });

      if (typeof input.plugin_id !== 'string' || input.plugin_id.trim().length === 0) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          'plugin_id must be a non-empty string'
        );
      }
      if (
        typeof input.target_kind !== 'string' ||
        !SURFACE_TARGET_KINDS.has(input.target_kind)
      ) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          `Invalid target_kind: ${String(input.target_kind)}`
        );
      }

      try {
        assertValidContentDigest(
          input.pure_emitter_digest,
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE'
        );
      } catch (err) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          err instanceof Error ? err.message : String(err)
        );
      }

      if (
        !isPlainObject(input.author_principal) ||
        typeof input.author_principal.id !== 'string' ||
        input.author_principal.id.length === 0
      ) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          'RegisterSurfaceCompilerInput.author_principal must be valid'
        );
      }

      let parsedSemver: ReturnType<typeof parseSemver>;
      let hostSemver: ReturnType<typeof parseSemver>;
      try {
        parsedSemver = parseSemver(input.semver);
        hostSemver = parseSemver(hostSemverStr);
      } catch (err) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          err instanceof Error ? err.message : String(err)
        );
      }

      if (parsedSemver.major !== hostSemver.major) {
        throwSurfaceError(
          'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
          `Plugin "${input.plugin_id}" major version ${parsedSemver.major} incompatible with host ${hostSemverStr}`
        );
      }

      const existing = pluginRegistry.get(input.plugin_id);
      const plugin_digest = computePluginDigest({
        plugin_id: input.plugin_id,
        target_kind: input.target_kind,
        semver: input.semver,
        pure_emitter_digest: input.pure_emitter_digest,
        author_principal: input.author_principal,
      });

      if (existing) {
        if (contentDigestEquals(existing.plugin_digest, plugin_digest)) {
          return {
            plugin_id: existing.plugin_id,
            target_kind: existing.target_kind,
            plugin_digest: deepClone(existing.plugin_digest),
            registered_at_tx: existing.registered_at_tx,
          };
        }
        const prevSemver = parseSemver(existing.semver);
        if (
          parsedSemver.major < prevSemver.major ||
          (parsedSemver.major === prevSemver.major && parsedSemver.minor < prevSemver.minor) ||
          (parsedSemver.major === prevSemver.major &&
            parsedSemver.minor === prevSemver.minor &&
            parsedSemver.patch < prevSemver.patch)
        ) {
          throwSurfaceError(
            'E_SURF_COMPILER_PLUGIN_INCOMPATIBLE',
            `Plugin "${input.plugin_id}" semver "${input.semver}" regresses below "${existing.semver}"`
          );
        }
      }

      const { nowTx } = resolveSurfaceEvalTimestamps({
        evalTimeNs: input.eval_time_ns,
        ctx,
      });

      const record: SurfacePluginRecord = {
        plugin_id: input.plugin_id,
        target_kind: input.target_kind,
        semver: input.semver,
        pure_emitter_digest: deepClone(input.pure_emitter_digest),
        author_principal: deepClone(input.author_principal),
        plugin_digest,
        registered_at_tx: nowTx,
      };
      pluginRegistry.set(input.plugin_id, record);

      return {
        plugin_id: record.plugin_id,
        target_kind: record.target_kind,
        plugin_digest: deepClone(record.plugin_digest),
        registered_at_tx: record.registered_at_tx,
      };
    },

    CompileAgentSurface(
      input: CompileAgentSurfaceInput,
      ctx?: ContractExecutionContext
    ): AgentSurfaceIR {
      if (!input || !isPlainObject(input)) {
        throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Missing CompileAgentSurfaceInput');
      }

      authorizeSurfaceCapability({
        capToken: input.cap_token,
        requiredAction: 'OC-CAP-SURF-COMPILE',
        targetCoord: isPlainObject(input.projection)
          ? (input.projection.target_coord as never)
          : undefined,
        evalTimeNs: input.eval_time_ns,
        ctx,
        options,
      });

      return compileAgentSurfaceCore({
        projection: input.projection,
        directive: input.directive,
        canonical_profile: input.canonical_profile,
        compiler_plugin_id: input.compiler_plugin_id,
        eval_time_ns: input.eval_time_ns,
        ctx,
      });
    },

    VerifyCrossSurfaceParity(
      input: VerifyParityInput,
      ctx?: ContractExecutionContext
    ): CrossSurfaceParityProof {
      if (!input || !isPlainObject(input)) {
        throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Missing VerifyParityInput');
      }

      const anchors = resolveSurfaceTrustAnchors(options);

      authorizeSurfaceCapability({
        capToken: input.cap_token,
        requiredAction: 'OC-CAP-SURF-READ',
        targetCoord: isPlainObject(input.human_ir)
          ? (input.human_ir.target_coord as never)
          : undefined,
        evalTimeNs: input.eval_time_ns,
        evalTx: input.eval_tx,
        ctx,
        options,
      });

      return verifyCrossSurfaceParityCore({
        human_ir: input.human_ir,
        agent_ir: input.agent_ir,
        proposer_principal_id: input.proposer_principal_id,
        verifier_principal: input.verifier_principal,
        verifier_signature: input.verifier_signature,
        eval_tx: input.eval_tx,
        eval_time_ns: input.eval_time_ns,
        cap_token: input.cap_token,
        revocationFrontier: anchors.revocationFrontier,
      });
    },

    CompileAndProveDualSurface(
      input: CompileDualSurfaceInput,
      ctx?: ContractExecutionContext
    ): DualSurfaceCompilationBundle {
      if (!input || !isPlainObject(input)) {
        throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'Missing CompileDualSurfaceInput');
      }
      if (typeof input.branch_id !== 'string' || input.branch_id.trim().length === 0) {
        throwSurfaceError('E_SURF_INVALID_PROJECTION_INPUT', 'branch_id must be non-empty');
      }

      authorizeSurfaceCapability({
        capToken: input.cap_token,
        requiredAction: 'OC-CAP-SURF-PROVE',
        targetCoord: isPlainObject(input.projection)
          ? (input.projection.target_coord as never)
          : undefined,
        evalTimeNs: input.eval_time_ns,
        evalTx: input.eval_tx,
        inputRootKeySet: input.root_key_set,
        inputFrontier: input.revocation_frontier,
        ctx,
        options,
      });

      if (
        typeof input.proposer_principal_id !== 'string' ||
        input.proposer_principal_id.length === 0 ||
        !isPlainObject(input.verifier_principal) ||
        typeof input.verifier_principal.id !== 'string'
      ) {
        throwSurfaceError(
          'E_SURF_PROOF_GATE_FAILED',
          'Missing proposer_principal_id or verifier_principal'
        );
      }

      if (input.verifier_principal.id === input.proposer_principal_id) {
        throwSurfaceError(
          'E_SURF_PROOF_GATE_FAILED',
          `Verifier "${input.verifier_principal.id}" cannot self-attest own dual-surface bundle`
        );
      }

      if (
        input.revocation_frontier.revoked_principal_ids.includes(input.verifier_principal.id) ||
        input.revocation_frontier.revoked_key_ids.includes(input.verifier_principal.key_id)
      ) {
        throwSurfaceError(
          'E_SURF_UNAUTHORIZED_CAPABILITY',
          `Verifier "${input.verifier_principal.id}" or key "${input.verifier_principal.key_id}" is revoked`
        );
      }

      // Validate projection + directive + snapshot lock + determinism before compiling
      validateProjectionAndDirective(input.projection, input.directive, true);

      // 1. Compile HumanExperienceIR & AgentSurfaceIR from identical single source
      const human_ir = compileHumanSurfaceCore({
        projection: input.projection,
        directive: input.directive,
        conformance_level: input.conformance_level,
        compiler_plugin_id: null,
        eval_time_ns: input.eval_time_ns,
        ctx,
      });

      const agent_ir = compileAgentSurfaceCore({
        projection: input.projection,
        directive: input.directive,
        canonical_profile: input.canonical_profile,
        compiler_plugin_id: null,
        eval_time_ns: input.eval_time_ns,
        ctx,
      });

      // 2. Prove 3-way Cross-Surface Parity & mint PARITY_CERT
      const parity_proof = verifyCrossSurfaceParityCore({
        human_ir,
        agent_ir,
        proposer_principal_id: input.proposer_principal_id,
        verifier_principal: input.verifier_principal,
        verifier_signature: input.verifier_signature,
        eval_tx: input.eval_tx,
        eval_time_ns: input.eval_time_ns,
        cap_token: input.cap_token,
        revocationFrontier: input.revocation_frontier,
      });

      const targetArtifactDigest = human_ir.verifiable_ir.artifact_digest;
      const targetLatticeScope = buildExactLatticeScope(input.projection.target_coord);
      const issuedAtUtcMs = Math.floor(input.eval_time_ns / 1_000_000);
      const validUntilTx = Math.max(input.eval_tx, input.cap_token.not_after_tx);
      const validUntilUtcMs = Math.max(issuedAtUtcMs, input.cap_token.not_after_utc_ms);

      const s04CapToken =
        options?.s04CapToken ??
        (tokenHasS04Capabilities(input.cap_token) ? input.cap_token : null);

      const model = extractSingleSourceModel(input.projection, input.directive);
      activeProjectionSnapshot = buildClaimGraphFromProjection(input.projection);

      try {
        // 3. Invoke S04::CompileDesignA11yProof (INV-SYS-005, INV-SURF-006)
        let designA11yResult: DesignA11yProofResult;
        try {
          if (s04CapToken) {
            designA11yResult = internalProofVerifier.CompileDesignA11yProof(
              {
                artifact: human_ir.verifiable_ir,
                proposer_principal_id: input.proposer_principal_id,
                verifier_principal: input.verifier_principal,
                verifier_signature: input.verifier_signature,
                merkle_root: targetArtifactDigest,
                merkle_leaf_index: 0,
                merkle_inclusion_path: [],
                lattice_scope: targetLatticeScope,
                valid_until_tx: validUntilTx,
                valid_until_utc_ms: validUntilUtcMs,
                eval_tx: input.eval_tx,
                eval_time_ns: input.eval_time_ns,
                revocation_frontier: input.revocation_frontier,
                root_key_set: input.root_key_set,
                cap_token: s04CapToken,
              },
              ctx
            ) as DesignA11yProofResult;
          } else {
            const report = internalProofVerifier.ValidateDesignA11yPure(
              human_ir.verifiable_ir,
              ctx
            );
            if (!report.passed) {
              throwSurfaceError(
                'E_SURF_PROOF_GATE_FAILED',
                `Design/A11y proof gate failed with ${report.witnesses.length} counterexample(s): ${report.witnesses.map((w) => w.rule_id).join(', ')}`
              );
            }
            const receipt = buildSignedProofReceipt({
              proof_kind: 'DESIGN_A11Y',
              artifact_digest: targetArtifactDigest,
              predicate_id: 'OC-PROOF-DESIGN-A11Y',
              lattice_scope: targetLatticeScope,
              verifier_principal: input.verifier_principal,
              proposer_principal_id: input.proposer_principal_id,
              issued_at_tx: input.eval_tx,
              valid_until_tx: validUntilTx,
              issued_at_utc_ms: issuedAtUtcMs,
              valid_until_utc_ms: validUntilUtcMs,
              counterexample_digest: null,
              fallbackSignature: input.verifier_signature,
              options: {
                verifierPrivateKey: options?.verifierPrivateKey,
                verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
              },
            });
            designA11yResult = {
              passed: true,
              report,
              proof_receipt: receipt,
              counterexamples: [],
            };
          }
        } catch (err) {
          if (err instanceof Error && err.message.startsWith('[E_SURF_')) throw err;
          throwSurfaceError(
            'E_SURF_PROOF_GATE_FAILED',
            `Design/A11y proof failed: ${err instanceof Error ? err.message : String(err)}`
          );
        }

        if (!designA11yResult.passed) {
          throwSurfaceError(
            'E_SURF_PROOF_GATE_FAILED',
            `Design/A11y proof gate failed with ${designA11yResult.counterexamples.length} counterexample(s): ${designA11yResult.counterexamples.map((w) => w.rule_id).join(', ')}`
          );
        }

        // 4. Invoke S04::VerifyClaimClosure (INV-SYS-007, INV-SYS-005)
        let claimClosureResult: ClaimClosureProofResult;
        try {
          if (s04CapToken) {
            claimClosureResult = internalProofVerifier.VerifyClaimClosure(
              {
                branch_id: input.branch_id,
                tx_time: 'LATEST',
                eval_time_ns: input.eval_time_ns,
                eval_tx: input.eval_tx,
                target_coord: input.projection.target_coord,
                target_artifact_digest: targetArtifactDigest,
                claim_node_ids: model.claimIds,
                policy: input.claim_policy,
                proposer_principal_id: input.proposer_principal_id,
                verifier_principal: input.verifier_principal,
                verifier_signature: input.verifier_signature,
                lattice_scope: targetLatticeScope,
                revocation_frontier: input.revocation_frontier,
                root_key_set: input.root_key_set,
                cap_token: s04CapToken,
              },
              ctx
            ) as ClaimClosureProofResult;
          } else {
            const report: ClaimClosureReport = evaluateClaimClosureCore({
              branch_id: input.branch_id,
              tx_time: 'LATEST',
              eval_time_ns: input.eval_time_ns,
              target_coord: input.projection.target_coord,
              claim_node_ids: model.claimIds,
              policy: input.claim_policy,
              store: hypergraphStore,
              s02CapToken,
              ctx,
              options: {
                latticeRegistry: options?.latticeRegistry,
                getClaimGraphSnapshot: () => {
                  const externalSnap = options?.getClaimGraphSnapshot
                    ? options.getClaimGraphSnapshot({
                        branch_id: input.branch_id,
                        tx_time: 'LATEST',
                        eval_time_ns: input.eval_time_ns,
                        target_coord: input.projection.target_coord,
                        claim_node_ids: model.claimIds,
                      })
                    : options?.claimGraph;
                  if (!externalSnap) {
                    return activeProjectionSnapshot!;
                  }
                  const claimMap = new Map(externalSnap.claims.map((c) => [c.claim_id, c]));
                  for (const c of activeProjectionSnapshot!.claims) {
                    if (!claimMap.has(c.claim_id)) claimMap.set(c.claim_id, c);
                  }
                  const evMap = new Map(externalSnap.evidence.map((e) => [e.evidence_id, e]));
                  for (const e of activeProjectionSnapshot!.evidence) {
                    if (!evMap.has(e.evidence_id)) evMap.set(e.evidence_id, e);
                  }
                  const edgeMap = new Map(externalSnap.claimEdges.map((e) => [e.edge_id, e]));
                  for (const e of activeProjectionSnapshot!.claimEdges) {
                    if (!edgeMap.has(e.edge_id)) edgeMap.set(e.edge_id, e);
                  }
                  const negMap = new Map(
                    (externalSnap.negatesEdges ?? []).map((e) => [e.edge_id, e])
                  );
                  for (const e of activeProjectionSnapshot!.negatesEdges ?? []) {
                    if (!negMap.has(e.edge_id)) negMap.set(e.edge_id, e);
                  }
                  return {
                    claims: [...claimMap.values()],
                    evidence: [...evMap.values()],
                    claimEdges: [...edgeMap.values()],
                    negatesEdges: [...negMap.values()],
                  };
                },
              },
            });

            if (!report.all_closed) {
              throwSurfaceError(
                'E_SURF_PROOF_GATE_FAILED',
                `Claim closure gate failed with ${report.witnesses.length} counterexample(s): ${report.witnesses.map((w) => w.rule_id).join(', ')}`
              );
            }

            const clampedValidUntilUtcMs =
              report.min_evidence_valid_until_ns !== null
                ? Math.floor(report.min_evidence_valid_until_ns / 1_000_000)
                : validUntilUtcMs;

            const receipt = buildSignedProofReceipt({
              proof_kind: 'CLAIM_EVIDENCE',
              artifact_digest: targetArtifactDigest,
              predicate_id: 'OC-PROOF-CLAIM-EVIDENCE',
              lattice_scope: targetLatticeScope,
              verifier_principal: input.verifier_principal,
              proposer_principal_id: input.proposer_principal_id,
              issued_at_tx: input.eval_tx,
              valid_until_tx: validUntilTx,
              issued_at_utc_ms: issuedAtUtcMs,
              valid_until_utc_ms: clampedValidUntilUtcMs,
              counterexample_digest: null,
              fallbackSignature: input.verifier_signature,
              options: {
                verifierPrivateKey: options?.verifierPrivateKey,
                verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
              },
            });
            claimClosureResult = {
              passed: true,
              report,
              proof_receipt: receipt,
            };
          }
        } catch (err) {
          if (err instanceof Error && err.message.startsWith('[E_SURF_')) throw err;
          throwSurfaceError(
            'E_SURF_PROOF_GATE_FAILED',
            `Claim closure verification failed: ${err instanceof Error ? err.message : String(err)}`
          );
        }

        if (!claimClosureResult.passed) {
          throwSurfaceError(
            'E_SURF_PROOF_GATE_FAILED',
            `Claim closure gate failed with ${claimClosureResult.report.witnesses.length} counterexample(s): ${claimClosureResult.report.witnesses.map((w) => w.rule_id).join(', ')}`
          );
        }

        // 5. Assemble Merkle-committed S04::ProofBundle (INV-SURF-006, INV-SYS-005)
        const compilerPrincipal =
          options?.compilerPrincipal ?? createDefaultDualCompilerIdentity().principal;
        const bundleId = `bundle:dual:${human_ir.human_ir_digest.digest_hex.slice(0, 12)}:${agent_ir.agent_ir_digest.digest_hex.slice(0, 12)}`;
        const requiredKinds: ProofKind[] = ['PARITY_CERT', 'DESIGN_A11Y', 'CLAIM_EVIDENCE'];
        const receipts: ProofReceipt[] = [
          parity_proof.parity_receipt,
          designA11yResult.proof_receipt,
          claimClosureResult.proof_receipt,
        ];

        const provisionalBody: Omit<ProofBundle, 'bundle_digest' | 'compiler_signature'> = {
          bundle_id: bundleId,
          target_artifact_digest: targetArtifactDigest,
          target_coord: deepClone(input.projection.target_coord),
          tx_commit_hash: deepClone(input.projection.tx_commit_hash),
          merkle_root: computeMerkleRoot(
            sortProofReceiptsCanonical(receipts).map((r) => r.receipt_digest),
            'blake3-256'
          ),
          receipts: sortProofReceiptsCanonical(receipts),
          parity_witnesses: [parity_proof.parity_witness],
          counterexamples: [],
          bundle_passed: true,
          compiled_at_tx: input.eval_tx,
          compiler_principal: deepClone(compilerPrincipal),
        };
        const provisionalDigest = computeProofBundleDigest(provisionalBody, 'blake3-256');
        const compilerSig = signCompilerDigest(
          provisionalDigest,
          compilerPrincipal,
          options,
          options?.compilerSignature
        );

        let proof_bundle: ProofBundle;
        try {
          if (s04CapToken) {
            proof_bundle = internalProofVerifier.AssembleProofBundle(
              {
                bundle_id: bundleId,
                target_artifact_digest: targetArtifactDigest,
                target_coord: input.projection.target_coord,
                tx_commit_hash: input.projection.tx_commit_hash,
                receipts,
                parity_witnesses: [parity_proof.parity_witness],
                counterexamples: [],
                required_proof_kinds: requiredKinds,
                trusted_verifiers: input.trusted_verifiers,
                root_key_set: input.root_key_set,
                revocation_frontier: input.revocation_frontier,
                compiler_principal: compilerPrincipal,
                compiler_signature: compilerSig,
                now_tx: input.eval_tx,
                now_utc_ms: issuedAtUtcMs,
                cap_token: s04CapToken,
              },
              ctx
            ) as ProofBundle;
          } else {
            const sortedReceipts = sortProofReceiptsCanonical(receipts);
            const configuredRoots = options?.getCommittedMerkleRoots
              ? options.getCommittedMerkleRoots()
              : options?.committedMerkleRoots;

            for (const receipt of sortedReceipts) {
              VerifyProofReceipt(
                {
                  receipt,
                  expected_artifact_digest: targetArtifactDigest,
                  expected_proof_kind: receipt.proof_kind,
                  expected_lattice_scope: targetLatticeScope,
                  committed_merkle_roots: configuredRoots ?? [receipt.merkle_root],
                  trusted_verifiers: input.trusted_verifiers,
                  root_key_set: input.root_key_set,
                  revocation_frontier: input.revocation_frontier,
                  now_tx: input.eval_tx,
                  now_utc_ms: issuedAtUtcMs,
                },
                ctx
              );
            }

            proof_bundle = {
              ...provisionalBody,
              bundle_digest: provisionalDigest,
              compiler_signature: compilerSig,
            };
          }
        } catch (err) {
          throwSurfaceError(
            'E_SURF_PROOF_GATE_FAILED',
            `ProofBundle assembly failed: ${err instanceof Error ? err.message : String(err)}`
          );
        }

        if (!proof_bundle.bundle_passed) {
          throwSurfaceError(
            'E_SURF_PROOF_GATE_FAILED',
            'Assembled ProofBundle failed proof gate (bundle_passed == false)'
          );
        }

        return {
          human_ir,
          agent_ir,
          parity_proof,
          proof_bundle,
        };
      } finally {
        activeProjectionSnapshot = null;
      }
    },

    getEvents(): readonly DualCompilerEvent[] {
      return [...events];
    },

    getRegisteredPlugins(): readonly SurfaceCompilerRegistrationReceipt[] {
      return [...pluginRegistry.values()]
        .sort((a, b) => compareUtf16(a.plugin_id, b.plugin_id))
        .map((r) => ({
          plugin_id: r.plugin_id,
          target_kind: r.target_kind,
          plugin_digest: deepClone(r.plugin_digest),
          registered_at_tx: r.registered_at_tx,
        }));
    },

    getProofVerifier(): ProofVerifier {
      return internalProofVerifier;
    },
  };
}
