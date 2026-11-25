import { describe, expect, it } from 'vitest';
import {
  computeSessionHandshakeDigest,
  createDefaultOcapServerIdentity,
  createOcapTransportSpec,
  OCAP_CAPABILITY_VOCABULARY,
  OCAP_EXTENSION_POINT_ID,
  OCAP_PROTOCOL_FAMILY,
  type OcapProtocolServer,
} from '@objectcore/agent-ocap';
import {
  ContractError,
  OC_CTR_ENG_001_METADATA,
  type ADREdge,
  type AutonomyBudget,
  type ConstitutionalPolicyContract,
  type SpecNode,
  type TaskNode,
} from '@objectcore/company-contracts';
import {
  computeAutonomyBudgetDigest,
  computeOutcomeTelemetryEventDigest,
  computePolicyContractDigest,
  toCanonicalAst,
} from '@objectcore/company-primitives';
import {
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import {
  elideOcCtrExt001Defaults,
  type AutonomyPolicyEnvelope,
  type AutonomyStateSnapshot,
  type CandidateAction,
  type EdgeAttestationProbe,
  type EdgeRenderEnvelope,
  type ExtensionManifest,
  type ProofBundle,
  type StructuralCausalModel,
  type SymbolicVetoInvariant,
} from '@objectcore/decision-contracts';
import type {
  BranchId,
  LatticeCoord,
  ResolvedProjection,
  ValidWindow,
} from '@objectcore/graph-contracts';
import {
  computeAutonomySnapshotDigest,
  computeCausalModelDigest,
} from '@objectcore/neuro-symbolic-engine';
import {
  buildCounterexampleWitness,
  buildSignedProofReceipt,
  computeEdgeAttestationProbeDigest,
  computeEdgeRenderEnvelopeDigest,
  computeProofBundleDigest,
} from '@objectcore/proof-verifier';
import type { MemoryQuotaPolicy } from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
  QuorumAttestation,
  RevocationFrontier,
  RootKeySet,
  SelfImprovementProposal,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  computeCapabilityTokenDigest,
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeSelfImprovementProposalDigest,
  createDefaultKernelIdentity,
  type CapabilityTokenBody,
} from '@objectcore/tcb-kernel';
import {
  createEngineeringTeamApp,
  ENGINEERING_FSM_MACHINE_ID,
  type EngineeringTeamApp,
  type EngineeringTeamEvent,
} from '../src/index.js';

const NOW_TX = 20;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: EVAL_TIME_NS - 1_000_000_000,
  valid_to_ns: null,
};

const GLOBAL_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const ENG_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'US',
  locale: 'en-US',
  channel: 'agent_mcp',
};

const ENG_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
  region: { mode: 'EXACT_SET', values: ['US'] },
  locale: { mode: 'EXACT_SET', values: ['en-US'] },
  channel: { mode: 'EXACT_SET', values: ['agent_mcp'] },
};

const ALL_ENG_AND_SUBSTRATE_CAPS = [
  'OC-CAP-ENG-BRANCH',
  'OC-CAP-ENG-GOVERN',
  'OC-CAP-ENG-SCHEDULE',
  'OC-CAP-ENG-VERIFY',
  'OC-CAP-ENG-SHADOW',
  'OC-CAP-ENG-GATE',
  'OC-CAP-ENG-PROMOTE',
  'OC-CAP-ENG-ROLLBACK',
  'OC-CAP-ENG-TELEMETRY',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
  'OC-CAP-PROTO-DELEGATE',
  'OC-CAP-PROTO-SESSION-OPEN',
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
  'OC-CAP-DECIDE-POLICY-WRITE',
  'OC-CAP-DECIDE-EVAL-REGISTER',
  'OC-CAP-MEM-QUOTA-WRITE',
  'OC-CAP-MEM-WRITE',
  'OC-CAP-MEM-READ',
  'OC-CAP-MEM-TELEMETRY',
  'OC-CAP-GOV-BUDGET-EVAL',
  'OC-CAP-GOV-APPROVAL-CREATE',
  'OC-CAP-GOV-TELEMETRY-WRITE',
  'OC-CAP-TCB-PROPOSE-UPGRADE',
];

interface EngTestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  committedMerkleRoots: ContentDigest[];
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  kernelIdentity: ReturnType<typeof createDefaultKernelIdentity>;
  policy: ConstitutionalPolicyContract;
  budget: AutonomyBudget;
  makeToken: (params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    issuer?: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    nonce?: string;
    notAfterTx?: number;
    notAfterUtcMs?: number;
  }) => CapabilityToken;
  makeDigest: (label: string, domain?: ContentDigest['domain']) => ContentDigest;
  makeProof: (params: {
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    proposerId: string;
    latticeScope?: LatticeScopeDescriptor;
    counterexampleDigest?: ContentDigest | null;
  }) => ProofReceipt;
}

function makeUniverse(): EngTestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: {
      keys: [root1Kp.publicKeyHex, root2Kp.publicKeyHex],
    },
  });

  const kernelIdentity = createDefaultKernelIdentity(rootSetDigest);

  const makePrincipal = (
    principalClass: PrincipalId['principal_class'],
    id: string,
    keyId: string,
    kp: Ed25519Keypair
  ): PrincipalId => ({
    principal_class: principalClass,
    id,
    key_id: keyId,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: kp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    ...(principalClass === 'SYSTEM_KERNEL'
      ? { kernel_measurement_digest: kernelIdentity.principal.kernel_measurement_digest }
      : {}),
  });

  const root1 = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:root-1', 'k-root-1', root1Kp),
    kp: root1Kp,
  };
  const root2 = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:root-2', 'k-root-2', root2Kp),
    kp: root2Kp,
  };
  const agent = {
    principal: makePrincipal('AUTONOMOUS_AGENT', 'oc:agent:eng-1', 'k-agent-1', agentKp),
    kp: agentKp,
  };
  const verifier = {
    principal: makePrincipal('SYSTEM_KERNEL', 'oc:kernel:verifier-1', 'k-ver-1', verifierKp),
    kp: verifierKp,
  };
  const compiler = {
    principal: makePrincipal('SYSTEM_KERNEL', 'oc:kernel:compiler-1', 'k-comp-1', compilerKp),
    kp: compilerKp,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [root1.principal, root2.principal],
    epoch: 1,
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifier.principal.id] },
    }),
    verifiers_by_kind: {
      STRUCTURAL_SCHEMA: [verifier.principal],
      MIGRATION_CODEC: [verifier.principal],
      FSM_STATIC: [verifier.principal],
      TCB_FORMAL_SPEC: [verifier.principal],
      EDGE_RENDER: [verifier.principal],
      PARITY_CERT: [verifier.principal],
      AUTONOMY_POLICY: [verifier.principal],
      COUNTEREXAMPLE_WITNESS: [verifier.principal],
      SIGNOFF_ATTESTATION: [verifier.principal],
      ROLLBACK_TRIGGER: [verifier.principal],
      CIRCUIT_BREAKER: [verifier.principal],
    },
  };

  const revRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 120_000,
    revoked_token_merkle_root: revRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(frontierBody),
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signer_principal: root1.principal,
    signature: signDigestEd25519(
      frontierDigest,
      root1.principal,
      root1.kp.privateKeyHex
    ),
  };

  const makeToken: EngTestUniverse['makeToken'] = ({
    subject,
    issuer = root1,
    actions,
    latticeScope = GLOBAL_SCOPE,
    nonce = `tok-${Math.random().toString(16).slice(2)}`,
    notAfterTx = NOW_TX + 500,
    notAfterUtcMs = NOW_UTC_MS + 600_000,
  }) => {
    const body: CapabilityTokenBody = {
      token_id: `tok:${nonce}`,
      issuer: issuer.principal,
      subject: subject.principal,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'ALL', values: [] },
        node_prefixes: ['*'],
        max_blast_radius_tier: 'CRITICAL',
      },
      not_before_tx: 0,
      not_after_tx: notAfterTx,
      not_before_utc_ms: 0,
      not_after_utc_ms: notAfterUtcMs,
      max_delegation_depth: 3,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 0,
      nonce,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    const signature = signDigestEd25519(
      token_digest,
      issuer.principal,
      issuer.kp.privateKeyHex
    );
    return { ...body, token_digest, signature };
  };

  const makeDigest: EngTestUniverse['makeDigest'] = (label, domain = 'proposal') =>
    ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain,
      profile: 'OC-CANON-JSON-v1',
      value: { label },
    });

  const committedMerkleRoots: ContentDigest[] = [];

  const makeProof: EngTestUniverse['makeProof'] = ({
    proofKind,
    predicateId,
    artifactDigest,
    proposerId,
    latticeScope = ENG_SCOPE,
    counterexampleDigest = null,
  }) => {
    const receipt = buildSignedProofReceipt({
      proof_kind: proofKind,
      artifact_digest: artifactDigest,
      predicate_id: predicateId,
      lattice_scope: latticeScope,
      verifier_principal: verifier.principal,
      proposer_principal_id: proposerId,
      issued_at_tx: 0,
      valid_until_tx: NOW_TX + 200,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 120_000,
      counterexample_digest: counterexampleDigest,
      options: { verifierPrivateKey: verifier.kp.privateKeyHex },
    });
    committedMerkleRoots.push(receipt.merkle_root);
    return receipt;
  };

  const policyDigest = makeDigest('constitutional-policy-v1', 'proposal');
  const policyBody: Omit<ConstitutionalPolicyContract, 'policy_digest' | 'quorum_attestation'> = {
    policy_id: 'oc-policy-main',
    m_of_n_threshold: 2,
    eligible_root_count_n: 2,
    root_key_set: rootKeySet,
    role_bindings: [
      {
        principal: root1.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER', 'EMERGENCY_BREAKER'],
      },
      {
        principal: root2.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER'],
      },
    ],
    immutable_l0_packages: [
      'packages/@objectcore/crypto-proofs',
      'packages/@objectcore/capability-tokens',
      'packages/@objectcore/tcb-kernel',
    ],
    emergency_frozen: false,
  };
  const computedPolicyDigest = computePolicyContractDigest(policyBody);
  const policyQuorumChallenge = computeQuorumChallengeDigest({
    ceremony_kind: 'GENESIS_BOOT',
    target_digest: computedPolicyDigest,
    policy_id: 'oc-policy-main',
    threshold_m: 2,
    root_set_digest: rootSetDigest,
    nonce: 'policy-init-nonce',
    expires_at_tx: NOW_TX + 200,
    expires_at_utc_ms: NOW_UTC_MS + 120_000,
  });
  const policyQuorum: QuorumAttestation = {
    attestation_id: 'qa-policy-init',
    ceremony_kind: 'GENESIS_BOOT',
    target_digest: computedPolicyDigest,
    policy_id: 'oc-policy-main',
    threshold_m: 2,
    eligible_root_count_n: 2,
    root_set_digest: rootSetDigest,
    nonce: 'policy-init-nonce',
    issued_at_tx: NOW_TX,
    expires_at_tx: NOW_TX + 200,
    issued_at_utc_ms: NOW_UTC_MS,
    expires_at_utc_ms: NOW_UTC_MS + 120_000,
    signatures: [
      {
        principal_id: root1.principal,
        key_id: root1.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(
          policyQuorumChallenge,
          root1.principal,
          root1.kp.privateKeyHex
        ),
      },
      {
        principal_id: root2.principal,
        key_id: root2.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(
          policyQuorumChallenge,
          root2.principal,
          root2.kp.privateKeyHex
        ),
      },
    ],
  };
  const policy: ConstitutionalPolicyContract = {
    ...policyBody,
    policy_digest: computedPolicyDigest,
    quorum_attestation: policyQuorum,
  };
  void policyDigest;

  const budgetBody: Omit<AutonomyBudget, 'budget_digest'> = {
    budget_id: 'budget-eng-01',
    team_id: 'ENGINEERING',
    lattice_scope: GLOBAL_SCOPE,
    max_autonomy_tier: 'A3',
    max_blast_radius_tier: 'MEDIUM',
    max_impact_score_bps: 2500,
    max_daily_compute_usd_cents: 50_000,
    max_daily_external_spend_usd_cents: 10_000,
    max_concurrent_speculative_branches: 10,
    min_neurosymbolic_confidence_bps: 7500,
    required_quorum_m: 2,
    mandatory_hmc_actions: ['TCB_AMEND', 'SCHEMA_BREAKING'],
    effective_tx: NOW_TX,
  };
  const budget: AutonomyBudget = {
    ...budgetBody,
    budget_digest: computeAutonomyBudgetDigest(budgetBody),
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    committedMerkleRoots,
    root1,
    root2,
    agent,
    verifier,
    compiler,
    kernelIdentity,
    policy,
    budget,
    makeToken,
    makeDigest,
    makeProof,
  };
}

function setupOcapSession(params: {
  u: EngTestUniverse;
  ocapServer: OcapProtocolServer;
  rootAdminToken: CapabilityToken;
  agentToken: CapabilityToken;
}) {
  const { u, ocapServer, rootAdminToken, agentToken } = params;
  const transportId = 'ocap-cbor-v1';
  const semverStr = '1.2.0';
  const supportedCaps = [...OCAP_CAPABILITY_VOCABULARY];

  const artifactDigest = u.makeDigest('ocap-transport-ext', 'proposal');
  const manifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: transportId,
    family: OCAP_EXTENSION_POINT_ID,
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: semverStr,
    host_contract_id: 'OC-CTR-PROTO-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: supportedCaps,
    lattice_scope: GLOBAL_SCOPE,
    artifact_digest: artifactDigest,
    author_principal: u.agent.principal,
  };
  const elided = elideOcCtrExt001Defaults('ExtensionManifest', manifestBody);
  const manifest_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
  const manifest: ExtensionManifest = {
    ...manifestBody,
    manifest_digest,
    author_signature: signDigestEd25519(
      manifest_digest,
      u.agent.principal,
      u.agent.kp.privateKeyHex
    ),
  };

  const extReceipt = u.makeProof({
    proofKind: 'STRUCTURAL_SCHEMA',
    predicateId: 'OC-PROOF-EXT-SCHEMA',
    artifactDigest,
    proposerId: u.agent.principal.id,
    latticeScope: GLOBAL_SCOPE,
  });

  const bundleBody: Omit<ProofBundle, 'bundle_digest' | 'compiler_signature'> = {
    bundle_id: 'bundle-ocap-transport',
    target_artifact_digest: artifactDigest,
    target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
    tx_commit_hash: u.makeDigest('tx-ext', 'branch'),
    merkle_root: extReceipt.merkle_root,
    receipts: [extReceipt],
    parity_witnesses: [],
    counterexamples: [],
    bundle_passed: true,
    compiled_at_tx: NOW_TX,
    compiler_principal: u.compiler.principal,
  };
  const bundle_digest = computeProofBundleDigest(bundleBody);
  const proofBundle: ProofBundle = {
    ...bundleBody,
    bundle_digest,
    compiler_signature: signDigestEd25519(
      bundle_digest,
      u.compiler.principal,
      u.compiler.kp.privateKeyHex
    ),
  };

  const regReceipt = ocapServer.getExtensionRegistry().RegisterExtension({
    manifest,
    proof_bundle: proofBundle,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token_chain: [rootAdminToken],
  });

  const serverId = createDefaultOcapServerIdentity(u.rootKeySet.root_set_digest);
  const spec = createOcapTransportSpec({
    transport_id: transportId,
    semver: { major: 1, minor: 2, patch: 0 },
    supported_cap_vec: supportedCaps,
    manifest_digest,
    author_identity: {
      principal: u.agent.principal,
      privateKeyHex: u.agent.kp.privateKeyHex,
    },
  });

  ocapServer.BindProtocolTransport({
    spec,
    registration_receipt: regReceipt,
    now_tx: NOW_TX,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    cap_token: rootAdminToken,
    cap_token_chain: [rootAdminToken],
    eval_time_ns: EVAL_TIME_NS,
  });

  const hsUnsigned = {
    protocol_family: OCAP_PROTOCOL_FAMILY,
    transport_id: transportId,
    client_principal: u.agent.principal,
    cap_token_chain: [agentToken],
    revocation_frontier: u.frontier,
    requested_lattice_scope: ENG_SCOPE,
    requested_resource_scope: {
      tenant_ids: { mode: 'ALL' as const, values: [] },
      subsystem_ids: { mode: 'ALL' as const, values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL' as const,
    },
    client_version: { major: 1, minor: 1, patch: 0 },
    client_cap_vec: [
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT',
      'OC-CAP-PROTO-DELEGATE',
    ],
    nonce: 'eng-hs-nonce-1',
    eval_time_tx: NOW_TX,
    eval_time_ns: EVAL_TIME_NS,
  };
  const hsDigest = computeSessionHandshakeDigest(hsUnsigned);
  const hsResp = ocapServer.NegotiateSession({
    ...hsUnsigned,
    client_signature: signDigestEd25519(
      hsDigest,
      u.agent.principal,
      u.agent.kp.privateKeyHex
    ),
  });

  void serverId;
  return hsResp.session_id;
}

function setupApp(u: EngTestUniverse, events: EngineeringTeamEvent[] = []): {
  app: EngineeringTeamApp;
  agentToken: CapabilityToken;
  rootAdminToken: CapabilityToken;
  sessionId: string;
} {
  const app = createEngineeringTeamApp({
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    getCommittedMerkleRoots: () => u.committedMerkleRoots,
    onEvent: (evt) => events.push(evt),
  });

  const rootAdminToken = u.makeToken({
    subject: u.root1,
    issuer: u.root1,
    actions: [
      ...ALL_ENG_AND_SUBSTRATE_CAPS,
      'OC-CAP-EXT-REGISTER',
      'OC-CAP-EXT-READ',
      'OC-CAP-PROTO-BIND',
      'OC-CAP-PROTO-TRANSPORT-REGISTER',
    ],
    nonce: 'root-admin-1',
  });
  const agentToken = u.makeToken({
    subject: u.agent,
    issuer: u.root1,
    actions: ALL_ENG_AND_SUBSTRATE_CAPS,
    nonce: 'agent-all-1',
  });

  const sessionId = setupOcapSession({
    u,
    ocapServer: app.getOcapServer(),
    rootAdminToken,
    agentToken,
  });

  // Register causal evaluator and memory quota policy
  app.getNeuroSymbolicEngine().RegisterCausalEvaluator({
    evaluator_id: 'eval-dr-v1',
    semver: '1.0.0',
    estimator_kind: 'DOUBLY_ROBUST',
    requires_pii_free_context: true,
    max_eval_steps: 256,
    author_principal: u.agent.principal,
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
  });

  const quotaPolicy: MemoryQuotaPolicy = {
    policy_id: 'quota-eng-proc-1',
    tenant_id: 'default',
    memory_class: 'PROCEDURAL',
    lattice_scope: GLOBAL_SCOPE,
    max_entries: 100,
    max_bytes: 1_000_000,
    max_ttl_ns: 600_000_000_000,
    decay_half_life_ns: 86_400_000_000_000,
    target_watermark_bps: 8000,
    policy_digest: u.makeDigest('mem-quota-policy', 'memory-trace'),
  };
  app.getMemoryLedger().ConfigureMemoryQuota({
    policy: quotaPolicy,
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
  });

  return { app, agentToken, rootAdminToken, sessionId };
}

function makeCausalSetup(u: EngTestUniverse, agentToken: CapabilityToken) {
  const modelBody: Omit<StructuralCausalModel, 'model_digest'> = {
    model_id: 'scm-eng-workstreams',
    semver: '1.0.0',
    variables: [
      { var_name: 'treatment', role: 'TREATMENT', domain_kind: 'CATEGORICAL', parent_vars: [] },
      { var_name: 'outcome', role: 'OUTCOME', domain_kind: 'CONTINUOUS_MILLI', parent_vars: ['treatment'] },
    ],
    treatment_var: 'treatment',
    outcome_var: 'outcome',
    min_propensity_milli: 100,
  };
  const causalModel: StructuralCausalModel = {
    ...modelBody,
    model_digest: computeCausalModelDigest(modelBody),
  };

  const snapBody: Omit<AutonomyStateSnapshot, 'snapshot_digest'> = {
    policy_id: 'oc-policy-eng',
    effective_tier: 'A2',
    throttled: false,
    observed_ece_milli: 20,
    observed_drift_milli: 15,
    throttle_reason_code: null,
    updated_at_tx: NOW_TX,
  };
  const autonomySnapshot: AutonomyStateSnapshot = {
    ...snapBody,
    snapshot_digest: computeAutonomySnapshotDigest(snapBody),
  };

  const projection: ResolvedProjection = {
    tx_commit_hash: u.makeDigest('tx-proj', 'branch'),
    target_coord: ENG_COORD,
    resolved_nodes: [],
    resolved_edges: [],
    provenance_traces: [],
    projection_digest: u.makeDigest('proj-digest', 'ir-bundle'),
  };

  const candidates: CandidateAction[] = [
    {
      action_id: 'act-wave-safe',
      action_kind: 'SCHEDULE_WAVE',
      target_entity_id: 'wave-0',
      target_coord: ENG_COORD,
      payload: { wave_count: 2, touches_l0: false },
      estimated_blast_radius: 'LOW',
      required_claim_ids: [],
    },
    {
      action_id: 'act-wave-forbidden',
      action_kind: 'SCHEDULE_WAVE',
      target_entity_id: 'wave-forbidden',
      target_coord: ENG_COORD,
      payload: { wave_count: 2, touches_l0: true },
      estimated_blast_radius: 'CRITICAL',
      required_claim_ids: [],
    },
  ];

  const vetoInvariant: SymbolicVetoInvariant = {
    invariant_id: 'inv-no-l0-wave',
    dialect: 'CONJUNCTIVE_PREDICATE',
    rule_ast: {
      kind: 'CMP',
      op: '==',
      left: '$payload.touches_l0',
      right: false,
    },
    lattice_scope: ENG_SCOPE,
    hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
    max_solver_steps: 64,
  };

  const symbolicGateInput = {
    tx_commit_hash: projection.tx_commit_hash,
    target_coord: ENG_COORD,
    invariants: [vetoInvariant],
    candidates,
    projection,
    fail_if_all_vetoed: true,
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
  };

  // Intentionally pass an empty/dummy symbolic_gate_result to prove S23 overwrites it with live EvaluateSymbolicGate output (INV-ENG-006)
  const staleGateResult = {
    admitted_actions: candidates,
    vetoed_action_ids: [],
    verdicts: [],
    gate_digest: u.makeDigest('stale-gate', 'proposal'),
  };

  const contextVector = {
    context_id: 'ctx-eng-01',
    target_coord: ENG_COORD,
    pii_free_features: {
      wave_parallelism: 2,
      baseline_uplift_bps: 350,
    },
    pii_scrubbed_attestation_digest: u.makeDigest('pii-scrubbed', 'memory-trace'),
    bucket_cohort_id: 'cohort-eng-wave',
  };

  const seedDigest = u.makeDigest('causal-seed', 'proposal');

  return {
    causalModel,
    autonomySnapshot,
    symbolicGateInput,
    causalDecisionInput: {
      symbolic_gate_result: staleGateResult,
      causal_model: causalModel,
      context: contextVector,
      evaluator_id: 'eval-dr-v1',
      autonomy_snapshot: autonomySnapshot,
      seed_digest: seedDigest,
      engine_principal: u.agent.principal,
      engine_signature: signDigestEd25519(
        seedDigest,
        u.agent.principal,
        u.agent.kp.privateKeyHex
      ),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    },
  };
}

function makeProposalFixtures(u: EngTestUniverse, agentToken: CapabilityToken, sessionId: string, proposalId = 'prop-eng-001', semver = '1.0.0') {
  const specDigest = u.makeDigest(`spec-${proposalId}`, 'proposal');
  const specNode: SpecNode = {
    node_id: `spec:${proposalId}`,
    spec_path: 'spec/12-parallel-build-and-evolution.md',
    target_subsystem: 'S23',
    target_layer: 4,
    contract_semver: semver,
    spec_digest: specDigest,
  };
  const adrEdge: ADREdge = {
    edge_id: `adr:${proposalId}`,
    decision_node_id: `decision:${proposalId}`,
    affected_spec_nodes: [specNode.node_id],
    superseded_adr_nodes: [],
    rationale_digest: u.makeDigest(`rationale-${proposalId}`, 'proposal'),
  };
  const simulateRequest = {
    session_id: sessionId,
    base_branch_id: 'trunk' as BranchId,
    target_branch_id: null,
    valid_window_scope: VALID_WINDOW,
    lattice_coord: ENG_COORD,
    proposed_nodes: [
      {
        node_id: adrEdge.decision_node_id,
        node_kind: 'ADRDecision',
        payload: { title: 'Adopt parallel Kahn DAG scheduling' },
        supersedes_assertion: null,
      },
    ],
    proposed_edges: [],
    fsm_transitions: [],
    compile_agent_surface: false,
    request_nonce: `sim-req-${proposalId}`,
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
    revocation_frontier: u.frontier,
  };
  return { specNode, adrEdge, simulateRequest, specDigest };
}

function makeVerifyInput(params: {
  u: EngTestUniverse;
  agentToken: CapabilityToken;
  proposalId: string;
  fsmInstanceId: string;
  branchId: BranchId;
  specDigest: ContentDigest;
  includeMigrationCodec?: boolean;
  counterexamples?: ReturnType<typeof buildCounterexampleWitness>[];
  tcbTargetLayer?: number;
  tcbAffectedPackages?: string[];
}) {
  const {
    u,
    agentToken,
    proposalId,
    fsmInstanceId,
    branchId,
    specDigest,
    includeMigrationCodec = true,
    counterexamples = [],
    tcbTargetLayer = 4,
    tcbAffectedPackages = ['apps/@objectcore/company-engineering'],
  } = params;

  const receipts: ProofReceipt[] = [
    u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
    u.makeProof({
      proofKind: 'FSM_STATIC',
      predicateId: 'OC-PROOF-FSM-STATIC',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
    u.makeProof({
      proofKind: 'TCB_FORMAL_SPEC',
      predicateId: 'OC-PROOF-TCB-FORMAL',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
  ];
  if (includeMigrationCodec) {
    receipts.push(
      u.makeProof({
        proofKind: 'MIGRATION_CODEC',
        predicateId: 'OC-PROOF-MIGRATION-CODEC',
        artifactDigest: specDigest,
        proposerId: u.agent.principal.id,
      })
    );
  }
  if (counterexamples.length > 0) {
    receipts.push(
      u.makeProof({
        proofKind: 'COUNTEREXAMPLE_WITNESS',
        predicateId: 'OC-PROOF-COUNTEREXAMPLE',
        artifactDigest: specDigest,
        proposerId: u.agent.principal.id,
        counterexampleDigest: counterexamples[0].witness_digest,
      })
    );
  }

  const prevAuditDigest = u.makeDigest('prev-audit-0', 'admission');
  const replayBenchmarkDigest = u.makeDigest(`replay-${proposalId}`, 'proposal');
  const proposalBody: Omit<SelfImprovementProposal, 'proposal_digest' | 'proposer_signature'> = {
    proposal_id: proposalId,
    proposer_principal: u.agent.principal,
    proposer_cap_token_chain: [agentToken],
    target_layer: tcbTargetLayer,
    target_subsystems: ['S23'],
    affected_packages: tcbAffectedPackages,
    touches_axioms: false,
    touches_root_keys: false,
    elevation_requested: false,
    requested_autonomy_tier: null,
    requested_capabilities: ['OC-CAP-ENG-PROMOTE'],
    current_capability_ceiling: ALL_ENG_AND_SUBSTRATE_CAPS,
    target_lattice_scope: ENG_SCOPE,
    has_normative_claims: false,
    artifact_digest: specDigest,
    replay_benchmark_digest: replayBenchmarkDigest,
    required_proof_kinds: ['STRUCTURAL_SCHEMA', 'MIGRATION_CODEC', 'FSM_STATIC', 'TCB_FORMAL_SPEC'],
    speculative_branch_id: branchId,
    prev_audit_digest: prevAuditDigest,
  };
  const proposalDigest = computeSelfImprovementProposalDigest(proposalBody);
  const tcbProposal: SelfImprovementProposal = {
    ...proposalBody,
    proposal_digest: proposalDigest,
    proposer_signature: signDigestEd25519(
      proposalDigest,
      u.agent.principal,
      u.agent.kp.privateKeyHex
    ),
  };

  const tcbReceipts = [
    u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
    u.makeProof({
      proofKind: 'MIGRATION_CODEC',
      predicateId: 'OC-PROOF-MIGRATION-CODEC',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
    u.makeProof({
      proofKind: 'FSM_STATIC',
      predicateId: 'OC-PROOF-FSM-STATIC',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
    u.makeProof({
      proofKind: 'TCB_FORMAL_SPEC',
      predicateId: 'OC-PROOF-TCB-FORMAL',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    }),
  ];

  const bundleSigDigest = u.makeDigest(`bundle-sig-${proposalId}`, 'proof-leaf');

  return {
    proposal_id: proposalId,
    fsm_instance_id: fsmInstanceId,
    branch_id: branchId,
    assemble_bundle_input: {
      bundle_id: `bundle-${proposalId}`,
      target_artifact_digest: specDigest,
      target_coord: ENG_COORD,
      tx_commit_hash: u.makeDigest(`tx-${proposalId}`, 'branch'),
      receipts,
      parity_witnesses: [],
      counterexamples,
      required_proof_kinds: ['STRUCTURAL_SCHEMA', 'MIGRATION_CODEC', 'FSM_STATIC', 'TCB_FORMAL_SPEC'] as ProofKind[],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      compiler_principal: u.compiler.principal,
      compiler_signature: signDigestEd25519(
        bundleSigDigest,
        u.compiler.principal,
        u.compiler.kp.privateKeyHex
      ),
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: agentToken,
    },
    tcb_admission_input: {
      proposal: tcbProposal,
      proof_receipts: tcbReceipts,
      quorum_attestations: [],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: u.committedMerkleRoots,
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: prevAuditDigest,
        l0_package_registry: [
          'packages/@objectcore/crypto-proofs',
          'packages/@objectcore/capability-tokens',
          'packages/@objectcore/tcb-kernel',
        ],
        kernel_principal: u.kernelIdentity.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    },
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
  };
}

function makeShadowProbeInput(params: {
  u: EngTestUniverse;
  agentToken: CapabilityToken;
  sessionId: string;
  proposalId: string;
  fsmInstanceId: string;
  branchId: BranchId;
  specDigest: ContentDigest;
  probePassed?: boolean;
}) {
  const {
    u,
    agentToken,
    sessionId,
    proposalId,
    fsmInstanceId,
    branchId,
    specDigest,
    probePassed = true,
  } = params;

  const domDigest = u.makeDigest(`dom-${proposalId}`, 'ir-bundle');
  const cspDigest = u.makeDigest(`csp-${proposalId}`, 'ir-bundle');
  const claimDigest = u.makeDigest(`claim-${proposalId}`, 'ir-bundle');

  const envBody: Omit<EdgeRenderEnvelope, 'edge_signature'> = {
    envelope_id: `edge-env-${proposalId}`,
    artifact_digest: specDigest,
    expected_dom_digest: domDigest,
    expected_csp_digest: cspDigest,
    expected_claim_disclosure_digests: [claimDigest],
    target_coord: ENG_COORD,
    pop_region_id: 'iad-us-east',
    rendered_dom_digest: probePassed ? domDigest : u.makeDigest('drifted-dom', 'ir-bundle'),
    rendered_headers_digest: cspDigest,
    rendered_claim_disclosure_digests: [claimDigest],
    observed_contrast_violations: 0,
    observed_lcp_ms: 850,
    observed_cls_milli: 15,
    rendered_at_utc_ms: NOW_UTC_MS,
    edge_runtime_principal: u.verifier.principal,
  };
  const envDigest = computeEdgeRenderEnvelopeDigest(envBody);
  const envelope: EdgeRenderEnvelope = {
    ...envBody,
    edge_signature: signDigestEd25519(
      envDigest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    ),
  };

  const probeBody: Omit<EdgeAttestationProbe, 'probe_signature'> = {
    probe_id: `probe-${proposalId}`,
    pop_region_id: 'iad-us-east',
    probe_nonce: `probe-nonce-${proposalId}`,
    expected_envelope_digest: envDigest,
    probe_timestamp_utc_ms: NOW_UTC_MS,
    probe_passed: probePassed,
    drift_fields: probePassed ? [] : ['rendered_dom_digest'],
    probe_principal: u.verifier.principal,
  };
  const probeDigest = computeEdgeAttestationProbeDigest(probeBody);
  const probe: EdgeAttestationProbe = {
    ...probeBody,
    probe_signature: signDigestEd25519(
      probeDigest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    ),
  };

  return {
    proposal_id: proposalId,
    fsm_instance_id: fsmInstanceId,
    query_request: {
      session_id: sessionId,
      branch_id: branchId,
      tx_time: 'LATEST' as const,
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: ENG_COORD,
      entity_ids: [],
      surface_route: '/engineering/preview',
      include_parity_proof: false,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
      revocation_frontier: u.frontier,
    },
    edge_probe_input: {
      envelope,
      probe,
      proposer_principal_id: u.agent.principal.id,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: agentToken,
    },
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
  };
}

function makePromoteInput(params: {
  u: EngTestUniverse;
  app: EngineeringTeamApp;
  agentToken: CapabilityToken;
  sessionId: string;
  proposalId: string;
  fsmInstanceId: string;
  branchId: BranchId;
  specDigest: ContentDigest;
  proofBundleDigest: ContentDigest;
  actionClass?: 'POLICY_PROMOTE' | 'SCHEMA_BREAKING';
  policyOverride?: ConstitutionalPolicyContract;
}) {
  const {
    u,
    app,
    agentToken,
    sessionId,
    proposalId,
    fsmInstanceId,
    branchId,
    specDigest,
    proofBundleDigest,
    actionClass = 'POLICY_PROMOTE',
    policyOverride,
  } = params;

  const trunkBranch = app.getHypergraphStore().getBranch('trunk')!;
  const fsmState = app.getFsmEngine().GetInstanceState({
    instance_id: fsmInstanceId,
    tx_time: 'LATEST',
    eval_time_ns: EVAL_TIME_NS,
    cap_token: agentToken,
  });

  const attachedProof = u.makeProof({
    proofKind: 'TCB_FORMAL_SPEC',
    predicateId: 'OC-PROOF-TCB-FORMAL',
    artifactDigest: specDigest,
    proposerId: u.agent.principal.id,
  });

  const policyEnv: AutonomyPolicyEnvelope = {
    policy_id: 'oc-policy-eng',
    configured_tier: 'A2',
    ceiling_tier: 'A3',
    max_ece_milli: 100,
    max_drift_milli: 100,
    max_blast_radius: 'MEDIUM',
    lattice_scope: ENG_SCOPE,
  };

  const snapBody: Omit<AutonomyStateSnapshot, 'snapshot_digest'> = {
    policy_id: 'oc-policy-eng',
    effective_tier: 'A2',
    throttled: false,
    observed_ece_milli: 20,
    observed_drift_milli: 10,
    throttle_reason_code: null,
    updated_at_tx: NOW_TX,
  };
  const snap: AutonomyStateSnapshot = {
    ...snapBody,
    snapshot_digest: computeAutonomySnapshotDigest(snapBody),
  };

  const policyEvalDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      policy_id: policyEnv.policy_id,
      artifact: specDigest,
      requested_tier: 'A2',
    }),
  });

  return {
    proposal_id: proposalId,
    fsm_instance_id: fsmInstanceId,
    budget_eval_input: {
      policy: policyOverride ?? u.policy,
      autonomy_budget: u.budget,
      proposer_principal_id: u.agent.principal.id,
      action_class: actionClass,
      requested_autonomy_tier: 'A2' as const,
      computed_blast_radius_tier: 'LOW' as const,
      neurosymbolic_confidence_bps: 9200,
      daily_compute_used_usd_cents: 100,
      daily_external_spend_used_usd_cents: 0,
      current_speculative_branches: 1,
      budget_delta: {
        compute_usd_cents: 50,
        external_spend_usd_cents: 0,
        active_speculative_branches: 1,
        impact_score_bps: 300,
      },
      target_branch_id: branchId,
      subject_entity_id: `spec:${proposalId}`,
      subject_digest: specDigest,
      transition_ref: {
        machine_id: ENGINEERING_FSM_MACHINE_ID,
        instance_id: fsmInstanceId,
        event_type: 'PROMOTE_RELEASE',
        expected_seq_num: fsmState.current_seq_num,
      },
      attached_proof_receipts: [attachedProof],
      proof_bundle_digest: proofBundleDigest,
      rollback_plan_hash: u.makeDigest(`rollback-${proposalId}`, 'proposal'),
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [agentToken],
    },
    autonomy_eval_input: {
      policy: policyEnv,
      state: snap,
      requested_tier: 'A2' as const,
      action_blast_radius: 'LOW' as const,
      target_artifact_digest: specDigest,
      quorum_attestation: null,
      proposer_principal_id: u.agent.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: signDigestEd25519(
        policyEvalDigest,
        u.verifier.principal,
        u.verifier.kp.privateKeyHex
      ),
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    },
    act_request: {
      session_id: sessionId,
      expected_tx_snapshot_hash: trunkBranch.head_merkle_root,
      target_branch_id: 'trunk' as BranchId,
      source_branch_id: branchId,
      fsm_transitions: [],
      proof_receipts: [attachedProof],
      quorum_attestations: [],
      request_nonce: `act-promote-${proposalId}`,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
      revocation_frontier: u.frontier,
    },
    cap_token: agentToken,
  };
}

describe('@objectcore/company-engineering (S23 Autonomous Engineering Team)', () => {
  it('registers and statically verifies EngineeringFSM (OC-FSM-ENGINEERING) with 9 states and 14 transitions', () => {
    const u = makeUniverse();
    const { app } = setupApp(u);

    const spec = app.getEngineeringFsmSpec();
    expect(spec.machine_id).toBe(ENGINEERING_FSM_MACHINE_ID);
    expect(spec.states).toHaveLength(9);
    expect(spec.transitions).toHaveLength(14);

    const report = app.getFsmEngine().VerifyStatechartModel(spec);
    expect(report.passed).toBe(true);
    expect(report.violations).toEqual([]);
    expect(report.reachable_states_count).toBe(9);
    expect(OC_CTR_ENG_001_METADATA.contract_id).toBe('OC-CTR-ENG-001');
  });

  it('executes full proof-gated workflow: Propose -> Schedule -> Verify -> DogfoodShadow -> Promote -> Telemetry', () => {
    const u = makeUniverse();
    const events: EngineeringTeamEvent[] = [];
    const { app, agentToken, sessionId } = setupApp(u, events);

    const { specNode, adrEdge, simulateRequest, specDigest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId
    );
    const proposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-eng-001',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    expect(proposal.state).toBe('SPEC_BRANCH');
    expect(proposal.branch_id).not.toBe('trunk');

    // Trunk remains clean before promotion (INV-ENG-001)
    const trunkBefore = app.getHypergraphStore().QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: ENG_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    expect(trunkBefore.nodes.some((n) => n.node_id === specNode.node_id)).toBe(false);

    // Schedule parallel workstreams (Kahn DAG + symbolic gate before causal decision)
    const tasks: TaskNode[] = [
      {
        task_id: 'task-wave-1',
        node_id: 'task:wave1',
        owned_packages: ['apps/@objectcore/company-engineering'],
        depends_on_task_ids: ['task-wave-0a', 'task-wave-0b'],
        wave_index: 1,
      },
      {
        task_id: 'task-wave-0b',
        node_id: 'task:wave0b',
        owned_packages: ['packages/@objectcore/proof-verifier'],
        depends_on_task_ids: [],
        wave_index: 0,
      },
      {
        task_id: 'task-wave-0a',
        node_id: 'task:wave0a',
        owned_packages: ['packages/@objectcore/fsm-engine'],
        depends_on_task_ids: [],
        wave_index: 0,
      },
    ];
    const causal = makeCausalSetup(u, agentToken);
    const schedule = app.ScheduleParallelWorkstreams({
      proposal_id: proposal.proposal_id,
      fsm_instance_id: proposal.fsm_instance_id,
      tasks,
      symbolic_gate_input: causal.symbolicGateInput,
      causal_decision_input: causal.causalDecisionInput,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    expect(schedule.acyclic_verified).toBe(true);
    expect(schedule.ordered_tasks.map((t) => t.task_id)).toEqual([
      'task-wave-0a',
      'task-wave-0b',
      'task-wave-1',
    ]);
    expect(schedule.causal_directive.selected_action_id).toBe('act-wave-safe');
    expect(schedule.transition_receipt.to_config).toEqual(['PARALLEL_IMPLEMENT']);

    // Verify engineering branch (4 proof classes + S01 AdmitSelfImprovement)
    const verifyInput = makeVerifyInput({
      u,
      agentToken,
      proposalId: proposal.proposal_id,
      fsmInstanceId: proposal.fsm_instance_id,
      branchId: proposal.branch_id,
      specDigest,
    });
    const proofResult = app.VerifyEngineeringBranch(verifyInput);
    expect(proofResult.passed).toBe(true);
    expect(proofResult.bundle_verification.valid).toBe(true);
    expect(proofResult.tcb_admission.decision).toBe('ADMITTED');
    expect(proofResult.transition_receipt.to_config).toEqual(['DOGFOOD_SHADOW']);

    // Run dogfood shadow validation
    const shadowInput = makeShadowProbeInput({
      u,
      agentToken,
      sessionId,
      proposalId: proposal.proposal_id,
      fsmInstanceId: proposal.fsm_instance_id,
      branchId: proposal.branch_id,
      specDigest,
    });
    const shadowResult = app.RunDogfoodShadow(shadowInput);
    expect(shadowResult.shadow_passed).toBe(true);
    expect(shadowResult.transition_receipt.to_config).toEqual(['GATE_CHECK']);

    // Promote engineering change (S21 budget + S05 policy + S07 ExecuteAct + S02 ResolveAndMerge)
    const promoteInput = makePromoteInput({
      u,
      app,
      agentToken,
      sessionId,
      proposalId: proposal.proposal_id,
      fsmInstanceId: proposal.fsm_instance_id,
      branchId: proposal.branch_id,
      specDigest,
      proofBundleDigest: proofResult.proof_bundle.bundle_digest,
    });
    const promotion = app.PromoteEngineeringChange(promoteInput);
    expect(promotion.final_state).toBe('PROMOTED');
    expect(promotion.approval_request).toBeNull();
    expect(promotion.act_response?.merge_committed).toBe(true);

    // Trunk now contains the merged SpecNode
    const trunkAfter = app.getHypergraphStore().QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: ENG_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    expect(trunkAfter.nodes.some((n) => n.node_id === specNode.node_id)).toBe(true);

    // Record memory and emit OutcomeTelemetryEvent
    const memProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: specDigest,
      proposerId: u.agent.principal.id,
    });
    const metricsDigest = u.makeDigest('eng-metrics-001', 'memory-trace');
    const telemetryBody = {
      event_id: 'evt-eng-telemetry-001',
      team_id: 'ENGINEERING' as const,
      outcome_kind: 'BUILD_VERIFIED' as const,
      target_branch_id: proposal.branch_id,
      lattice_scope: ENG_SCOPE,
      autonomy_tier: 'A2' as const,
      blast_radius_tier: 'LOW' as const,
      proof_bundle_verification: proofResult.bundle_verification,
      memory_class: 'PROCEDURAL' as const,
      memory_id: 'mem-eng-lesson-001',
      metrics_map_digest: metricsDigest,
      success: true,
      recorded_at_tx: NOW_TX,
      recorded_at_ns: EVAL_TIME_NS,
      producer_principal: u.agent.principal,
    };
    const telemetryDigest = computeOutcomeTelemetryEventDigest(telemetryBody, 'blake3-256');
    const telemetryEvent = app.RecordEngineeringMemoryAndTelemetry({
      proposal_id: proposal.proposal_id,
      memory_write: {
        memory_id: 'mem-eng-lesson-001',
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: ENG_COORD,
        valid_window: VALID_WINDOW,
        ttl_expires_at_ns: EVAL_TIME_NS + 60_000_000_000,
        source_tx_commit: promotion.act_response!.committed_tx_hash,
        context_vector: causal.causalDecisionInput.context,
        symbolic_invariants: [],
        payload: {
          lesson: 'Kahn DAG verified parallel wave scheduling cleanly',
          claim_id: specNode.node_id,
        },
        causal_utility_bps: 1500,
        pinned: true,
        author_principal: u.agent.principal,
        proof_receipts: [memProof],
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      },
      telemetry_input: {
        event_id: telemetryBody.event_id,
        team_id: telemetryBody.team_id,
        outcome_kind: telemetryBody.outcome_kind,
        target_branch_id: telemetryBody.target_branch_id,
        lattice_scope: telemetryBody.lattice_scope,
        autonomy_tier: telemetryBody.autonomy_tier,
        blast_radius_tier: telemetryBody.blast_radius_tier,
        proof_bundle_verification: telemetryBody.proof_bundle_verification,
        memory_class: telemetryBody.memory_class,
        memory_id: telemetryBody.memory_id,
        metrics_map_digest: telemetryBody.metrics_map_digest,
        success: telemetryBody.success,
        producer_principal: u.agent.principal,
        producer_signature: signDigestEd25519(
          telemetryDigest,
          u.agent.principal,
          u.agent.kp.privateKeyHex
        ),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        now_ns: EVAL_TIME_NS,
        cap_token_chain: [agentToken],
      },
    });
    expect(telemetryEvent.team_id).toBe('ENGINEERING');
    expect(telemetryEvent.success).toBe(true);
    expect(events.map((e) => e.event_id)).toEqual([
      'OC-EVT-ENG-BRANCH-PROPOSED',
      'OC-EVT-ENG-WORKSTREAMS-SCHEDULED',
      'OC-EVT-ENG-PROOFS-VERIFIED',
      'OC-EVT-ENG-SHADOW-VALIDATED',
      'OC-EVT-ENG-CHANGE-PROMOTED',
      'OC-EVT-ENG-TELEMETRY-EMITTED',
    ]);
  });

  it('rejects unauthorized capabilities with E_ENG_UNAUTHORIZED_CAPABILITY', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const limitedToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-ENG-READ'],
      nonce: 'limited-1',
    });
    const { specNode, adrEdge, simulateRequest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId
    );

    expect(() =>
      app.ProposeSpecOrADR({
        proposal_id: 'prop-unauth',
        spec_node: specNode,
        adr_edge: adrEdge,
        simulate_request: simulateRequest,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: limitedToken,
      })
    ).toThrowError(ContractError);

    try {
      app.ProposeSpecOrADR({
        proposal_id: 'prop-unauth',
        spec_node: specNode,
        adr_edge: adrEdge,
        simulate_request: simulateRequest,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: limitedToken,
      });
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_UNAUTHORIZED_CAPABILITY');
    }
  });

  it('rejects target_layer 0 / S01 L0 interference with E_ENG_TCB_INTERFERENCE (INV-ENG-005)', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const { specNode, adrEdge, simulateRequest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId,
      'prop-l0'
    );

    expect(() =>
      app.ProposeSpecOrADR({
        proposal_id: 'prop-l0',
        spec_node: { ...specNode, target_layer: 0, target_subsystem: 'S01' },
        adr_edge: adrEdge,
        simulate_request: simulateRequest,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      })
    ).toThrowError(/target_layer|L0/i);

    try {
      app.ProposeSpecOrADR({
        proposal_id: 'prop-l0',
        spec_node: { ...specNode, target_layer: 0, target_subsystem: 'S01' },
        adr_edge: adrEdge,
        simulate_request: simulateRequest,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      });
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_TCB_INTERFERENCE');
    }

    // Also verify VerifyEngineeringBranch blocks L0 package touch via S01::AdmitSelfImprovement
    const validProposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-l0-verify',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const causal = makeCausalSetup(u, agentToken);
    app.ScheduleParallelWorkstreams({
      proposal_id: validProposal.proposal_id,
      fsm_instance_id: validProposal.fsm_instance_id,
      tasks: [
        {
          task_id: 't1',
          node_id: 'task:t1',
          owned_packages: ['apps/@objectcore/company-engineering'],
          depends_on_task_ids: [],
          wave_index: 0,
        },
      ],
      symbolic_gate_input: causal.symbolicGateInput,
      causal_decision_input: causal.causalDecisionInput,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });

    const l0VerifyInput = makeVerifyInput({
      u,
      agentToken,
      proposalId: validProposal.proposal_id,
      fsmInstanceId: validProposal.fsm_instance_id,
      branchId: validProposal.branch_id,
      specDigest: specNode.spec_digest,
      tcbTargetLayer: 0,
      tcbAffectedPackages: ['packages/@objectcore/tcb-kernel'],
    });
    try {
      app.VerifyEngineeringBranch(l0VerifyInput);
      expect.fail('Expected E_ENG_TCB_INTERFERENCE');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_TCB_INTERFERENCE');
    }
  });

  it('detects dependency cycles, wave inversions, and overlapping packages in ScheduleParallelWorkstreams (INV-ENG-002)', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const { specNode, adrEdge, simulateRequest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId,
      'prop-dag'
    );
    const proposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-dag',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const causal = makeCausalSetup(u, agentToken);

    // Directed cycle: t1 <-> t2
    try {
      app.ScheduleParallelWorkstreams({
        proposal_id: proposal.proposal_id,
        fsm_instance_id: proposal.fsm_instance_id,
        tasks: [
          {
            task_id: 't1',
            node_id: 'task:t1',
            owned_packages: ['packages/@objectcore/fsm-engine'],
            depends_on_task_ids: ['t2'],
            wave_index: 0,
          },
          {
            task_id: 't2',
            node_id: 'task:t2',
            owned_packages: ['packages/@objectcore/proof-verifier'],
            depends_on_task_ids: ['t1'],
            wave_index: 0,
          },
        ],
        symbolic_gate_input: causal.symbolicGateInput,
        causal_decision_input: causal.causalDecisionInput,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      });
      expect.fail('Expected cycle detection');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_DEPENDENCY_CYCLE_DETECTED');
    }

    // Wave inversion: wave 0 task depends on wave 1 task
    try {
      app.ScheduleParallelWorkstreams({
        proposal_id: proposal.proposal_id,
        fsm_instance_id: proposal.fsm_instance_id,
        tasks: [
          {
            task_id: 't1',
            node_id: 'task:t1',
            owned_packages: ['packages/@objectcore/fsm-engine'],
            depends_on_task_ids: ['t2'],
            wave_index: 0,
          },
          {
            task_id: 't2',
            node_id: 'task:t2',
            owned_packages: ['packages/@objectcore/proof-verifier'],
            depends_on_task_ids: [],
            wave_index: 1,
          },
        ],
        symbolic_gate_input: causal.symbolicGateInput,
        causal_decision_input: causal.causalDecisionInput,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      });
      expect.fail('Expected wave inversion');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_DEPENDENCY_CYCLE_DETECTED');
    }

    // Overlapping package ownership
    try {
      app.ScheduleParallelWorkstreams({
        proposal_id: proposal.proposal_id,
        fsm_instance_id: proposal.fsm_instance_id,
        tasks: [
          {
            task_id: 't1',
            node_id: 'task:t1',
            owned_packages: ['packages/@objectcore/fsm-engine'],
            depends_on_task_ids: [],
            wave_index: 0,
          },
          {
            task_id: 't2',
            node_id: 'task:t2',
            owned_packages: ['packages/@objectcore/fsm-engine'],
            depends_on_task_ids: [],
            wave_index: 0,
          },
        ],
        symbolic_gate_input: causal.symbolicGateInput,
        causal_decision_input: causal.causalDecisionInput,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      });
      expect.fail('Expected package conflict');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_INVALID_TRANSITION');
    }
  });

  it('rejects incompatible major contract change without MIGRATION_CODEC (INV-ENG-003) and retries on counterexample (ENG-T05)', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const { specNode, adrEdge, simulateRequest, specDigest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId,
      'prop-compat',
      '2.0.0'
    );
    const proposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-compat',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const causal = makeCausalSetup(u, agentToken);
    app.ScheduleParallelWorkstreams({
      proposal_id: proposal.proposal_id,
      fsm_instance_id: proposal.fsm_instance_id,
      tasks: [
        {
          task_id: 't1',
          node_id: 'task:t1',
          owned_packages: ['apps/@objectcore/company-engineering'],
          depends_on_task_ids: [],
          wave_index: 0,
        },
      ],
      symbolic_gate_input: causal.symbolicGateInput,
      causal_decision_input: causal.causalDecisionInput,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });

    // Missing MIGRATION_CODEC on major 2.0.0 throws E_ENG_CONTRACT_INCOMPATIBLE
    try {
      app.VerifyEngineeringBranch(
        makeVerifyInput({
          u,
          agentToken,
          proposalId: proposal.proposal_id,
          fsmInstanceId: proposal.fsm_instance_id,
          branchId: proposal.branch_id,
          specDigest,
          includeMigrationCodec: false,
        })
      );
      expect.fail('Expected E_ENG_CONTRACT_INCOMPATIBLE');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_CONTRACT_INCOMPATIBLE');
    }

    // Counterexample witness triggers ENG-T05 retry (PROOF_VERIFY -> PARALLEL_IMPLEMENT)
    const ce = buildCounterexampleWitness({
      rule_id: 'OC-RULE-A11Y',
      invariant_id: 'INV-ENG-004',
      target_node_id: specNode.node_id,
      property_path: 'verification.suite',
      observed_value: 'failed',
      expected_constraint: 'passed',
    });
    const retryResult = app.VerifyEngineeringBranch(
      makeVerifyInput({
        u,
        agentToken,
        proposalId: proposal.proposal_id,
        fsmInstanceId: proposal.fsm_instance_id,
        branchId: proposal.branch_id,
        specDigest,
        includeMigrationCodec: true,
        counterexamples: [ce],
      })
    );
    expect(retryResult.passed).toBe(false);
    expect(retryResult.counterexamples).toHaveLength(1);
    expect(retryResult.transition_receipt.to_config).toEqual(['PARALLEL_IMPLEMENT']);
  });

  it('transitions ENG-T07 (DOGFOOD_SHADOW -> SPEC_BRANCH) when shadow edge probe detects drift', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const { specNode, adrEdge, simulateRequest, specDigest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId,
      'prop-drift'
    );
    const proposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-drift',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const causal = makeCausalSetup(u, agentToken);
    app.ScheduleParallelWorkstreams({
      proposal_id: proposal.proposal_id,
      fsm_instance_id: proposal.fsm_instance_id,
      tasks: [],
      symbolic_gate_input: causal.symbolicGateInput,
      causal_decision_input: causal.causalDecisionInput,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    app.VerifyEngineeringBranch(
      makeVerifyInput({
        u,
        agentToken,
        proposalId: proposal.proposal_id,
        fsmInstanceId: proposal.fsm_instance_id,
        branchId: proposal.branch_id,
        specDigest,
      })
    );

    const driftResult = app.RunDogfoodShadow(
      makeShadowProbeInput({
        u,
        agentToken,
        sessionId,
        proposalId: proposal.proposal_id,
        fsmInstanceId: proposal.fsm_instance_id,
        branchId: proposal.branch_id,
        specDigest,
        probePassed: false,
      })
    );
    expect(driftResult.shadow_passed).toBe(false);
    expect(driftResult.edge_verification.counterexample).not.toBeNull();
    expect(driftResult.transition_receipt.to_config).toEqual(['SPEC_BRANCH']);
  });

  it('escalates mandatory HMC action to ApprovalRequest and fails closed on emergency freeze or merge conflict', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const { specNode, adrEdge, simulateRequest, specDigest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId,
      'prop-hmc'
    );
    const proposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-hmc',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const causal = makeCausalSetup(u, agentToken);
    app.ScheduleParallelWorkstreams({
      proposal_id: proposal.proposal_id,
      fsm_instance_id: proposal.fsm_instance_id,
      tasks: [],
      symbolic_gate_input: causal.symbolicGateInput,
      causal_decision_input: causal.causalDecisionInput,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const verifyRes = app.VerifyEngineeringBranch(
      makeVerifyInput({
        u,
        agentToken,
        proposalId: proposal.proposal_id,
        fsmInstanceId: proposal.fsm_instance_id,
        branchId: proposal.branch_id,
        specDigest,
      })
    );
    app.RunDogfoodShadow(
      makeShadowProbeInput({
        u,
        agentToken,
        sessionId,
        proposalId: proposal.proposal_id,
        fsmInstanceId: proposal.fsm_instance_id,
        branchId: proposal.branch_id,
        specDigest,
      })
    );

    // 1. SCHEMA_BREAKING escalates to HMC ApprovalRequest
    const escalation = app.PromoteEngineeringChange(
      makePromoteInput({
        u,
        app,
        agentToken,
        sessionId,
        proposalId: proposal.proposal_id,
        fsmInstanceId: proposal.fsm_instance_id,
        branchId: proposal.branch_id,
        specDigest,
        proofBundleDigest: verifyRes.proof_bundle.bundle_digest,
        actionClass: 'SCHEMA_BREAKING',
      })
    );
    expect(escalation.final_state).toBe('GATE_CHECK');
    expect(escalation.act_response).toBeNull();
    expect(escalation.approval_request).not.toBeNull();
    expect(escalation.approval_request?.action_class).toBe('SCHEMA_BREAKING');

    // 2. Emergency freeze blocks promotion with E_ENG_BUDGET_ESCALATION_REQUIRED
    try {
      app.PromoteEngineeringChange(
        makePromoteInput({
          u,
          app,
          agentToken,
          sessionId,
          proposalId: proposal.proposal_id,
          fsmInstanceId: proposal.fsm_instance_id,
          branchId: proposal.branch_id,
          specDigest,
          proofBundleDigest: verifyRes.proof_bundle.bundle_digest,
          policyOverride: { ...u.policy, emergency_frozen: true },
        })
      );
      expect.fail('Expected E_ENG_BUDGET_ESCALATION_REQUIRED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_BUDGET_ESCALATION_REQUIRED');
    }

    // 3. Conflicting trunk assertion blocks promotion with E_ENG_MERGE_CONFLICT
    app.getHypergraphStore().AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: specNode.node_id,
          node_kind: 'SpecNode',
          payload: { conflicting: true },
          supersedes_assertion: null,
        },
      ],
      edges: [],
      valid_window: VALID_WINDOW,
      lattice_coord: ENG_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'trunk-conflict-nonce',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });

    try {
      app.PromoteEngineeringChange(
        makePromoteInput({
          u,
          app,
          agentToken,
          sessionId,
          proposalId: proposal.proposal_id,
          fsmInstanceId: proposal.fsm_instance_id,
          branchId: proposal.branch_id,
          specDigest,
          proofBundleDigest: verifyRes.proof_bundle.bundle_digest,
        })
      );
      expect.fail('Expected E_ENG_MERGE_CONFLICT');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_MERGE_CONFLICT');
    }
  });

  it('enforces symbolic dominance before causal decision (INV-ENG-006) when all candidates are vetoed', () => {
    const u = makeUniverse();
    const { app, agentToken, sessionId } = setupApp(u);
    const { specNode, adrEdge, simulateRequest } = makeProposalFixtures(
      u,
      agentToken,
      sessionId,
      'prop-sym-veto'
    );
    const proposal = app.ProposeSpecOrADR({
      proposal_id: 'prop-sym-veto',
      spec_node: specNode,
      adr_edge: adrEdge,
      simulate_request: simulateRequest,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: agentToken,
    });
    const causal = makeCausalSetup(u, agentToken);
    // Keep only the L0-touching candidate while causalDecisionInput still has stale admitted_actions
    const vetoOnlyGateInput = {
      ...causal.symbolicGateInput,
      candidates: [causal.symbolicGateInput.candidates[1]],
    };

    try {
      app.ScheduleParallelWorkstreams({
        proposal_id: proposal.proposal_id,
        fsm_instance_id: proposal.fsm_instance_id,
        tasks: [],
        symbolic_gate_input: vetoOnlyGateInput,
        causal_decision_input: causal.causalDecisionInput,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: agentToken,
      });
      expect.fail('Expected symbolic gate veto before causal decision');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_INVALID_TRANSITION');
    }
  });

  it('blocks PII-contaminated memory entries in RecordEngineeringMemoryAndTelemetry (INV-ENG-007)', () => {
    const u = makeUniverse();
    const events: EngineeringTeamEvent[] = [];
    const { app, agentToken } = setupApp(u, events);
    const causal = makeCausalSetup(u, agentToken);

    const artifactDigest = u.makeDigest('pii-test-spec', 'proposal');
    const memProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
      proposerId: u.agent.principal.id,
    });
    const metricsDigest = u.makeDigest('eng-metrics-pii', 'memory-trace');
    const telemetryBody = {
      event_id: 'evt-eng-pii-001',
      team_id: 'ENGINEERING' as const,
      outcome_kind: 'BUILD_VERIFIED' as const,
      target_branch_id: 'branch-pii',
      lattice_scope: ENG_SCOPE,
      autonomy_tier: 'A2' as const,
      blast_radius_tier: 'LOW' as const,
      proof_bundle_verification: null,
      memory_class: 'PROCEDURAL' as const,
      memory_id: 'mem-eng-pii-001',
      metrics_map_digest: metricsDigest,
      success: true,
      recorded_at_tx: NOW_TX,
      recorded_at_ns: EVAL_TIME_NS,
      producer_principal: u.agent.principal,
    };
    const telemetryDigest = computeOutcomeTelemetryEventDigest(telemetryBody, 'blake3-256');

    try {
      app.RecordEngineeringMemoryAndTelemetry({
        proposal_id: 'prop-pii',
        memory_write: {
          memory_id: 'mem-eng-pii-001',
          tenant_id: 'default',
          memory_class: 'PROCEDURAL',
          lattice_coord: ENG_COORD,
          valid_window: VALID_WINDOW,
          ttl_expires_at_ns: EVAL_TIME_NS + 60_000_000_000,
          source_tx_commit: u.makeDigest('tx-pii', 'branch'),
          context_vector: {
            ...causal.causalDecisionInput.context,
            pii_free_features: { email: 'alice@example.com' },
          },
          symbolic_invariants: [],
          payload: { lesson: 'should be rejected' },
          causal_utility_bps: 500,
          pinned: false,
          author_principal: u.agent.principal,
          proof_receipts: [memProof],
          eval_time_ns: EVAL_TIME_NS,
          cap_token: agentToken,
        },
        telemetry_input: {
          event_id: telemetryBody.event_id,
          team_id: telemetryBody.team_id,
          outcome_kind: telemetryBody.outcome_kind,
          target_branch_id: telemetryBody.target_branch_id,
          lattice_scope: telemetryBody.lattice_scope,
          autonomy_tier: telemetryBody.autonomy_tier,
          blast_radius_tier: telemetryBody.blast_radius_tier,
          proof_bundle_verification: telemetryBody.proof_bundle_verification,
          memory_class: telemetryBody.memory_class,
          memory_id: telemetryBody.memory_id,
          metrics_map_digest: telemetryBody.metrics_map_digest,
          success: telemetryBody.success,
          producer_principal: u.agent.principal,
          producer_signature: signDigestEd25519(
            telemetryDigest,
            u.agent.principal,
            u.agent.kp.privateKeyHex
          ),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          now_ns: EVAL_TIME_NS,
          cap_token_chain: [agentToken],
        },
      });
      expect.fail('Expected PII rejection');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_ENG_PROOF_ATTESTATION_FAILED');
    }
    expect(events.some((e) => e.event_id === 'OC-EVT-ENG-TELEMETRY-EMITTED')).toBe(false);
  });
});
