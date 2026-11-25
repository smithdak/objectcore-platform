import { describe, expect, it } from 'vitest';
import {
  createDefaultMcpTransportSpec,
  computeSessionHandshakeDigest,
  type McpProtocolAdapter,
} from '@objectcore/agent-mcp';
import {
  OC_CTR_EXP_001_METADATA,
  type AutonomyBudget,
  type BRLCExperimentSpec,
  type ClaimEvidenceBinding,
  type ConstitutionalPolicyContract,
} from '@objectcore/company-contracts';
import {
  computeAutonomyBudgetDigest,
  computePolicyContractDigest,
} from '@objectcore/company-primitives';
import {
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import {
  computeCapabilityTokenDigest,
  computeQuorumChallengeDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import type {
  AutonomyPolicyEnvelope,
  AutonomyStateSnapshot,
  ClaimClosurePolicy,
  ClaimNode,
  EdgeRenderEnvelope,
  EvidenceHyperEdge,
  EvidenceRecord,
  ExtensionManifest,
  ProofBundle,
  StructuralCausalModel,
} from '@objectcore/decision-contracts';
import {
  computeEdgeRenderEnvelopeDigest,
  computeProofBundleDigest,
  toCanonicalAst,
} from '@objectcore/proof-verifier';
import { computeAutonomySnapshotDigest } from '@objectcore/neuro-symbolic-engine';
import type {
  HyperEdge,
  HyperNode,
  LatticeCoord,
  ResolvedProjection,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type {
  AgentClaimBinding,
  ClaimDisclosureNode,
  SessionHandshakeRequest,
} from '@objectcore/protocol-contracts';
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
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import { createGrowthTeamApp, EXPERIENCE_FSM_ID } from '../src/index.js';

const NOW_TX = 20;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const GLOBAL_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const EU_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'EU',
  locale: 'en-GB',
  channel: 'human_web',
};

const US_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'US',
  locale: 'en-US',
  channel: 'human_web',
};

const EU_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
  region: { mode: 'EXACT_SET', values: ['EU'] },
  locale: { mode: 'EXACT_SET', values: ['en-GB'] },
  channel: { mode: 'EXACT_SET', values: ['human_web'] },
};

function makeDigest(label: string, domain: ContentDigest['domain'] = 'proof-leaf'): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: { label },
  });
}

function makePrincipal(
  principalClass: PrincipalId['principal_class'],
  id: string,
  keyId: string,
  kp: Ed25519Keypair
): PrincipalId {
  return {
    principal_class: principalClass,
    id,
    key_id: keyId,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: kp.publicKeyHex,
    trust_anchor_digest: makeDigest(`anchor-${id}`, 'root-set'),
    kernel_measurement_digest:
      principalClass === 'SYSTEM_KERNEL' ? makeDigest(`kernel-${id}`, 'root-set') : null,
  };
}

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  edgeRuntime: { principal: PrincipalId; kp: Ed25519Keypair };
  probePrincipal: { principal: PrincipalId; kp: Ed25519Keypair };
  verifierKeysByKeyId: Record<string, string>;
  policy: ConstitutionalPolicyContract;
  budget: AutonomyBudget;
  makeToken: (params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystemIds?: string[];
    nodePrefixes?: string[];
    nonce?: string;
    notAfterTx?: number;
    notAfterUtcMs?: number;
  }) => CapabilityToken;
  makeProof: (params: {
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    proposerId: string;
    latticeScope?: LatticeScopeDescriptor;
    validUntilTx?: number;
    validUntilUtcMs?: number;
    counterexampleDigest?: ContentDigest | null;
  }) => ProofReceipt;
}

function createTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const edgeKp = generateEd25519Keypair();
  const probeKp = generateEd25519Keypair();

  const tempPrincipals = [
    makePrincipal('HUMAN_ROOT', 'oc:root:1', 'root-k1', root1Kp),
    makePrincipal('HUMAN_ROOT', 'oc:root:2', 'root-k2', root2Kp),
    makePrincipal('AUTONOMOUS_AGENT', 'oc:agent:growth-1', 'agent-k1', agentKp),
    makePrincipal('SYSTEM_KERNEL', 'oc:verifier:s24-1', 'verifier-k1', verifierKp),
    makePrincipal('SYSTEM_KERNEL', 'oc:edge:eu-1', 'edge-k1', edgeKp),
    makePrincipal('SYSTEM_KERNEL', 'oc:probe:eu-1', 'probe-k1', probeKp),
  ];

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: tempPrincipals.map((p) => p.id),
  });

  const activePrincipals = tempPrincipals.map((p) => ({
    ...p,
    trust_anchor_digest: rootSetDigest,
  }));

  const root1 = { principal: activePrincipals[0]!, kp: root1Kp };
  const root2 = { principal: activePrincipals[1]!, kp: root2Kp };
  const agent = { principal: activePrincipals[2]!, kp: agentKp };
  const verifier = { principal: activePrincipals[3]!, kp: verifierKp };
  const edgeRuntime = { principal: activePrincipals[4]!, kp: edgeKp };
  const probePrincipal = { principal: activePrincipals[5]!, kp: probeKp };

  const rootKeySet: RootKeySet = {
    epoch: 1,
    active_principals: activePrincipals,
    root_set_digest: rootSetDigest,
  };

  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot([], 'blake3-256'),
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
    signature: signDigestEd25519(frontierDigest, root1.principal, root1.kp.privateKeyPem),
  };

  const allProofKinds: ProofKind[] = [
    'DESIGN_A11Y',
    'CLAIM_EVIDENCE',
    'EDGE_RENDER',
    'PARITY_CERT',
    'STRUCTURAL_SCHEMA',
    'AUTONOMY_POLICY',
    'CANARY_TELEMETRY',
    'ROLLBACK_TRIGGER',
    'COUNTEREXAMPLE_WITNESS',
  ];
  const verifiers_by_kind = Object.fromEntries(
    allProofKinds.map((k) => [
      k,
      k === 'EDGE_RENDER' || k === 'COUNTEREXAMPLE_WITNESS'
        ? [verifier.principal, probePrincipal.principal]
        : [verifier.principal],
    ])
  ) as TrustedVerifierRegistry['verifiers_by_kind'];

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(verifiers_by_kind),
    }),
    verifiers_by_kind,
  };

  const policyBody: Omit<ConstitutionalPolicyContract, 'policy_digest' | 'quorum_attestation'> = {
    policy_id: 'pol-growth-001',
    m_of_n_threshold: 2,
    eligible_root_count_n: 2,
    root_key_set: rootKeySet,
    role_bindings: [
      { principal: root1.principal, roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER', 'EMERGENCY_BREAKER'] },
      { principal: root2.principal, roles: ['CONSTITUTIONAL_SIGNER'] },
    ],
    immutable_l0_packages: ['@objectcore/tcb-kernel', '@objectcore/crypto-proofs', '@objectcore/capability-tokens'],
    emergency_frozen: false,
  };
  const policyDigest = computePolicyContractDigest(policyBody);
  const quorumChallenge = computeQuorumChallengeDigest({
    ceremony_kind: 'GENESIS_BOOT',
    target_digest: policyDigest,
    policy_id: policyBody.policy_id,
    root_set_digest: rootSetDigest,
    threshold_m: 2,
    nonce: 'genesis-pol-1',
    expires_at_tx: NOW_TX + 1000,
    expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
  });
  const quorumAttestation: QuorumAttestation = {
    attestation_id: 'att-genesis-pol-1',
    ceremony_kind: 'GENESIS_BOOT',
    target_digest: policyDigest,
    policy_id: policyBody.policy_id,
    threshold_m: 2,
    eligible_root_count_n: 2,
    root_set_digest: rootSetDigest,
    nonce: 'genesis-pol-1',
    issued_at_tx: NOW_TX,
    expires_at_tx: NOW_TX + 1000,
    issued_at_utc_ms: NOW_UTC_MS,
    expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
    signatures: [
      {
        principal_id: root1.principal,
        key_id: root1.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(quorumChallenge, root1.principal, root1.kp.privateKeyPem),
      },
      {
        principal_id: root2.principal,
        key_id: root2.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(quorumChallenge, root2.principal, root2.kp.privateKeyPem),
      },
    ],
  };
  const policy: ConstitutionalPolicyContract = {
    ...policyBody,
    policy_digest: policyDigest,
    quorum_attestation: quorumAttestation,
  };

  const budgetBody: Omit<AutonomyBudget, 'budget_digest'> = {
    budget_id: 'budget-exp-001',
    team_id: 'EXPERIENCE',
    lattice_scope: GLOBAL_SCOPE,
    max_autonomy_tier: 'A3',
    max_blast_radius_tier: 'MEDIUM',
    max_impact_score_bps: 5000,
    max_daily_compute_usd_cents: 50_000,
    max_daily_external_spend_usd_cents: 100_000,
    max_concurrent_speculative_branches: 10,
    min_neurosymbolic_confidence_bps: 7500,
    required_quorum_m: 2,
    mandatory_hmc_actions: ['NORMATIVE_CLAIM_PUBLISH', 'TRAFFIC_SHIFT_OVER_10PCT'],
    effective_tx: NOW_TX,
  };
  const budget: AutonomyBudget = {
    ...budgetBody,
    budget_digest: computeAutonomyBudgetDigest(budgetBody),
  };

  const makeToken: TestUniverse['makeToken'] = (params) => {
    const body: CapabilityTokenBody = {
      token_id: `tok-${params.nonce ?? '1'}`,
      issuer: root1.principal,
      subject: params.subject.principal,
      actions: params.actions,
      lattice_scope: params.latticeScope ?? GLOBAL_SCOPE,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: params.subsystemIds ?? ['S24'] },
        node_prefixes: params.nodePrefixes ?? ['/subsystems/s24'],
        max_blast_radius_tier: 'HIGH',
      },
      not_before_tx: 0,
      not_after_tx: params.notAfterTx ?? NOW_TX + 1000,
      not_before_utc_ms: 0,
      not_after_utc_ms: params.notAfterUtcMs ?? NOW_UTC_MS + 86_400_000,
      max_delegation_depth: 3,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: params.nonce ?? 'nonce-1',
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, root1.principal, root1.kp.privateKeyPem),
    };
  };

  const makeProof: TestUniverse['makeProof'] = (params) => {
    const receiptBody = {
      receipt_id: `rcpt-${params.proofKind.toLowerCase()}-${params.predicateId.toLowerCase()}`,
      proof_kind: params.proofKind,
      artifact_digest: params.artifactDigest,
      predicate_id: params.predicateId,
      lattice_scope: params.latticeScope ?? GLOBAL_SCOPE,
      verifier_principal: verifier.principal,
      proposer_principal_id: params.proposerId,
      issued_at_tx: NOW_TX,
      valid_until_tx: params.validUntilTx ?? NOW_TX + 500,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: params.validUntilUtcMs ?? NOW_UTC_MS + 3_600_000,
      counterexample_digest: params.counterexampleDigest ?? null,
    };
    const receiptDigest = computeProofReceiptDigest(receiptBody, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
    const proof = buildMerkleProof([receiptDigest], 0, 'blake3-256');
    return {
      ...receiptBody,
      merkle_root: merkleRoot,
      merkle_leaf_index: proof.leafIndex,
      merkle_inclusion_path: proof.steps,
      receipt_digest: receiptDigest,
      signature: signDigestEd25519(receiptDigest, verifier.principal, verifier.kp.privateKeyPem),
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1,
    root2,
    agent,
    verifier,
    edgeRuntime,
    probePrincipal,
    verifierKeysByKeyId: {
      [verifier.principal.key_id]: verifier.kp.privateKeyPem,
      [probePrincipal.principal.key_id]: probeKp.privateKeyPem,
    },
    policy,
    budget,
    makeToken,
    makeProof,
  };
}

function bindMcpTransportAndOpenSession(params: {
  mcpAdapter: McpProtocolAdapter;
  u: TestUniverse;
  token: CapabilityToken;
  transportId?: string;
  nonce?: string;
}) {
  const { mcpAdapter, u, token } = params;
  const transportId = params.transportId ?? 'oc-transport-mcp-growth-v1';
  const artifactDigest = makeDigest(`transport-${transportId}`, 'ir-bundle');
  const manifestBase = {
    extension_id: transportId,
    family: 'OC-REG-PROTOCOL-TRANSPORT' as const,
    target_layer: 2,
    target_ring: 'L2-engine-ring' as const,
    semver: '1.0.0',
    host_contract_id: 'OC-CTR-PROTO-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    lattice_scope: GLOBAL_SCOPE,
    declared_capabilities: ['OC-CAP-PROTO-SESSION-OPEN', 'OC-CAP-PROTO-ACT'],
    artifact_digest: artifactDigest,
    author_principal: u.agent.principal,
  };
  const manifestDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(manifestBase),
  });
  const manifest: ExtensionManifest = {
    ...manifestBase,
    manifest_digest: manifestDigest,
    author_signature: signDigestEd25519(manifestDigest, u.agent.principal, u.agent.kp.privateKeyPem),
  };

  const proofReceipt = u.makeProof({
    proofKind: 'STRUCTURAL_SCHEMA',
    predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
    artifactDigest,
    proposerId: u.agent.principal.id,
  });

  const bundleBody = {
    bundle_id: `bundle-${transportId}`,
    target_artifact_digest: artifactDigest,
    target_coord: EU_COORD,
    tx_commit_hash: makeDigest('tx-bind', 'branch'),
    merkle_root: proofReceipt.merkle_root,
    receipts: [proofReceipt],
    parity_witnesses: [],
    counterexamples: [],
    bundle_passed: true,
    compiled_at_tx: NOW_TX,
    compiler_principal: u.verifier.principal,
  };
  const bundleDigest = computeProofBundleDigest(bundleBody);
  const proofBundle: ProofBundle = {
    ...bundleBody,
    bundle_digest: bundleDigest,
    compiler_signature: signDigestEd25519(bundleDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
  };

  const regReceipt = mcpAdapter.getExtensionRegistry().RegisterExtension({
    manifest,
    proof_bundle: proofBundle,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token_chain: [token],
  });

  const spec = createDefaultMcpTransportSpec({
    transportId,
    semver: { major: 1, minor: 0, patch: 0 },
    supportedCapVec: ['QUERY', 'SIMULATE_BRANCH_ACTION', 'ACT'],
    manifestDigest: manifest.manifest_digest,
    authorPrincipal: u.agent.principal,
    authorPrivateKey: u.agent.kp.privateKeyPem,
  });

  mcpAdapter.BindProtocolTransport({
    spec,
    registration_receipt: regReceipt,
    now_tx: NOW_TX,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    cap_token: token,
    cap_token_chain: [token],
    eval_time_ns: EVAL_TIME_NS,
  });

  const reqBase: Omit<SessionHandshakeRequest, 'client_signature'> = {
    protocol_family: 'MCP',
    transport_id: transportId,
    client_principal: u.agent.principal,
    cap_token_chain: [token],
    revocation_frontier: u.frontier,
    requested_lattice_scope: GLOBAL_SCOPE,
    requested_resource_scope: token.resource_scope,
    client_version: { major: 1, minor: 0, patch: 0 },
    client_cap_vec: ['QUERY', 'SIMULATE_BRANCH_ACTION', 'ACT'],
    nonce: params.nonce ?? 'sess-1',
    eval_time_tx: NOW_TX,
    eval_time_ns: EVAL_TIME_NS,
  };
  const hsDigest = computeSessionHandshakeDigest(reqBase);
  return mcpAdapter.NegotiateSession({
    ...reqBase,
    client_signature: signDigestEd25519(hsDigest, u.agent.principal, u.agent.kp.privateKeyPem),
  });
}

function buildExperienceProjection(
  u: TestUniverse,
  coord: LatticeCoord,
  validWindow: ValidWindow
): {
  projection: ResolvedProjection;
  claimNode: ClaimNode;
  evidenceRecord: EvidenceRecord;
  evidenceEdge: EvidenceHyperEdge;
} {
  const claimId = 'claim:hero-latency';
  const evidenceId = 'evidence:bench-2026';
  const stmtDigest = makeDigest('stmt:sub-second-rollback', 'node');
  const sourceDigest = makeDigest('src:bench-report-2026', 'node');
  const merkleCommit = makeDigest('commit-0', 'branch');
  const capDigest = makeDigest('cap-0', 'cap-token');

  const claimHyperNode: HyperNode = {
    node_id: claimId,
    assertion_id: makeDigest('assert-claim-1', 'node'),
    node_kind: 'ClaimNode',
    lattice_coord: coord,
    payload: {
      polarity: 'STATISTICAL_METRIC',
      requires_citation: true,
      statement_digest: stmtDigest,
      text: 'Deterministic rollback completes under 1000ms',
    },
    payload_digest: makeDigest('claim-payload-1', 'node'),
    tx_window: { tx_from: 1, tx_to: null },
    valid_window: validWindow,
    supersedes_assertion: null,
    merkle_commit: merkleCommit,
    author_principal: u.agent.principal,
    cap_token_digest: capDigest,
  };

  const evidenceHyperNode: HyperNode = {
    node_id: evidenceId,
    assertion_id: makeDigest('assert-ev-1', 'node'),
    node_kind: 'EvidenceRecord',
    lattice_coord: coord,
    payload: {
      source_digest: sourceDigest,
      confidence_bps: 9600,
      revoked: false,
    },
    payload_digest: makeDigest('ev-payload-1', 'node'),
    tx_window: { tx_from: 1, tx_to: null },
    valid_window: validWindow,
    supersedes_assertion: null,
    merkle_commit: merkleCommit,
    author_principal: u.agent.principal,
    cap_token_digest: capDigest,
  };

  const heroSectionNode: HyperNode = {
    node_id: 'comp:hero-banner',
    assertion_id: makeDigest('assert-hero-1', 'node'),
    node_kind: 'ExperienceSection',
    lattice_coord: coord,
    payload: {
      component_kind: 'HeroSection',
      title: 'ObjectCore Verified Experience',
      cta_id: 'cta:start-trial',
      cta_label: 'Start Verified Trial',
    },
    payload_digest: makeDigest('hero-payload-1', 'node'),
    tx_window: { tx_from: 1, tx_to: null },
    valid_window: validWindow,
    supersedes_assertion: null,
    merkle_commit: merkleCommit,
    author_principal: u.agent.principal,
    cap_token_digest: capDigest,
  };

  const claimHyperEdge: HyperEdge = {
    edge_id: 'edge:claim-ev-1',
    assertion_id: makeDigest('assert-edge-1', 'edge'),
    edge_kind: 'ClaimEvidence',
    participants: {
      claim: [{ node_id: claimId, pinned_assertion_id: claimHyperNode.assertion_id }],
      evidence: [{ node_id: evidenceId, pinned_assertion_id: evidenceHyperNode.assertion_id }],
    },
    attributes: {
      claim_id: claimId,
      evidence_ids: [evidenceId],
      derivation_depth: 1,
    },
    attributes_digest: makeDigest('edge-attrs-1', 'edge'),
    lattice_coord: coord,
    tx_window: { tx_from: 1, tx_to: null },
    valid_window: validWindow,
    supersedes_assertion: null,
    merkle_commit: merkleCommit,
    author_principal: u.agent.principal,
    cap_token_digest: capDigest,
  };

  const projection: ResolvedProjection = {
    tx_commit_hash: merkleCommit,
    target_coord: coord,
    resolved_nodes: [claimHyperNode, evidenceHyperNode, heroSectionNode],
    resolved_edges: [claimHyperEdge],
    provenance_traces: [],
    projection_digest: makeDigest('projection-eu-1', 'node'),
  };

  const claimNode: ClaimNode = {
    claim_id: claimId,
    assertion_digest: claimHyperNode.assertion_id,
    polarity: 'STATISTICAL_METRIC',
    requires_citation: true,
    statement_digest: stmtDigest,
    lattice_coord: coord,
    valid_window: validWindow,
  };

  const evidenceRecord: EvidenceRecord = {
    evidence_id: evidenceId,
    assertion_digest: evidenceHyperNode.assertion_id,
    source_digest: sourceDigest,
    lattice_coord: coord,
    valid_window: validWindow,
    confidence_bps: 9600,
    revoked: false,
  };

  const evidenceEdge: EvidenceHyperEdge = {
    edge_id: claimHyperEdge.edge_id,
    claim_id: claimId,
    evidence_ids: [evidenceId],
    derivation_depth: 1,
    lattice_coord: coord,
    valid_window: validWindow,
  };

  return { projection, claimNode, evidenceRecord, evidenceEdge };
}

function buildCausalModel(): StructuralCausalModel {
  return {
    model_id: 'scm-growth-hero-v1',
    semver: '1.0.0',
    variables: [
      { var_name: 'region_eu', role: 'CONFOUNDER', domain_kind: 'BOOLEAN', parent_vars: [] },
      { var_name: 'hero_variant', role: 'TREATMENT', domain_kind: 'CATEGORICAL', parent_vars: ['region_eu'] },
      { var_name: 'trial_conversion', role: 'OUTCOME', domain_kind: 'CONTINUOUS_MILLI', parent_vars: ['region_eu', 'hero_variant'] },
    ],
    treatment_var: 'hero_variant',
    outcome_var: 'trial_conversion',
    min_propensity_milli: 100,
    model_digest: makeDigest('scm-growth-hero-v1', 'node'),
  };
}

function buildExactScope(coord: LatticeCoord): LatticeScopeDescriptor {
  return {
    brand: { mode: 'EXACT_SET', values: [coord.brand] },
    region: { mode: 'EXACT_SET', values: [coord.region] },
    locale: { mode: 'EXACT_SET', values: [coord.locale] },
    channel: { mode: 'EXACT_SET', values: [coord.channel] },
  };
}

function buildAutonomyEnvelopeAndState(coord: LatticeCoord): {
  envelope: AutonomyPolicyEnvelope;
  snapshot: AutonomyStateSnapshot;
} {
  const envelope: AutonomyPolicyEnvelope = {
    policy_id: 'autonomy-growth-eu',
    configured_tier: 'A3',
    ceiling_tier: 'A3',
    max_ece_milli: 50,
    max_drift_milli: 80,
    max_blast_radius: 'MEDIUM',
    lattice_scope: buildExactScope(coord),
  };
  const snapBody = {
    policy_id: envelope.policy_id,
    effective_tier: 'A3' as const,
    throttled: false,
    observed_ece_milli: 15,
    observed_drift_milli: 20,
    throttle_reason_code: null,
    updated_at_tx: NOW_TX,
  };
  return {
    envelope,
    snapshot: {
      ...snapBody,
      snapshot_digest: computeAutonomySnapshotDigest(snapBody),
    },
  };
}

const ALL_CAPS = [
  'OC-CAP-EXP-EXPERIMENT',
  'OC-CAP-EXP-ARCHIVE',
  'OC-CAP-EXP-COMPILE',
  'OC-CAP-EXP-VERIFY',
  'OC-CAP-EXP-PUBLISH',
  'OC-CAP-EXP-ROLLBACK',
  'OC-CAP-EXP-TELEMETRY',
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
  'OC-CAP-PROOF-COMPILE',
  'OC-CAP-PROOF-DESIGN-A11Y',
  'OC-CAP-PROOF-VERIFY-CLAIM',
  'OC-CAP-PROOF-EDGE-VERIFY',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-DECIDE-GATE',
  'OC-CAP-DECIDE-INFER',
  'OC-CAP-DECIDE-GOVERN',
  'OC-CAP-DECIDE-EVAL-REGISTER',
  'OC-CAP-SURF-COMPILE',
  'OC-CAP-SURF-PROVE',
  'OC-CAP-SURF-READ',
  'OC-CAP-PROTO-BIND',
  'OC-CAP-PROTO-TRANSPORT-REGISTER',
  'OC-CAP-PROTO-SESSION-OPEN',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
  'OC-CAP-MEM-READ',
  'OC-CAP-MEM-WRITE',
  'OC-CAP-GOV-BUDGET-EVAL',
  'OC-CAP-GOV-APPROVAL-CREATE',
  'OC-CAP-GOV-TELEMETRY-WRITE',
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
  'OC-CAP-EXT-RESOLVE',
];

describe('@objectcore/company-growth (S24 OC-CTR-EXP-001)', () => {
  it('registers and statically model-checks ExperiencePublishFSM (OC-FSM-EXPERIENCE) with 8 states and 12 transitions', () => {
    const app = createGrowthTeamApp();
    const spec = app.getExperienceFsmSpec();
    const receipt = app.getExperienceFsmSpecReceipt();

    expect(spec.machine_id).toBe(EXPERIENCE_FSM_ID);
    expect(spec.states).toHaveLength(8);
    expect(spec.transitions).toHaveLength(12);
    expect(receipt.machine_id).toBe(EXPERIENCE_FSM_ID);

    const modelCheck = app.getFsmEngine().VerifyStatechartModel(spec);
    expect(modelCheck.passed).toBe(true);
    expect(modelCheck.violations).toEqual([]);
    expect(modelCheck.reachable_states_count).toBe(8);

    for (const op of OC_CTR_EXP_001_METADATA.operations) {
      expect(typeof (app as unknown as Record<string, unknown>)[op.name]).toBe('function');
    }
  });

  it('executes full end-to-end BRLC experiment, dual-surface compile, claim/edge proof, publish, canary promotion, and telemetry', () => {
    const u = createTestUniverse();
    const evidenceValidUntilNs = EVAL_TIME_NS + 1_200_000_000_000;
    const validWin: ValidWindow = {
      valid_from_ns: EVAL_TIME_NS - 60_000_000_000,
      valid_to_ns: evidenceValidUntilNs,
    };

    const { projection, claimNode, evidenceRecord, evidenceEdge } = buildExperienceProjection(
      u,
      EU_COORD,
      validWin
    );
    const causalModel = buildCausalModel();
    const { envelope: autonomyEnvelope, snapshot: autonomySnapshot } =
      buildAutonomyEnvelopeAndState(EU_COORD);

    const token = u.makeToken({
      subject: u.agent,
      actions: ALL_CAPS,
      latticeScope: GLOBAL_SCOPE,
      subsystemIds: ['S02', 'S03', 'S04', 'S05', 'S06', 'S07', 'S08', 'S14', 'S21', 'S24'],
      nodePrefixes: ['*'],
      nonce: 'full-pipeline',
    });

    const extraCommittedRoots: ContentDigest[] = [];
    const app = createGrowthTeamApp({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      getCommittedMerkleRoots: () => extraCommittedRoots,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      verifierPrincipal: u.verifier.principal,
      s02CapToken: token,
      s03CapToken: token,
      s04CapToken: token,
      s08CapToken: token,
    });

    app.getNeuroSymbolicEngine().RegisterCausalEvaluator({
      evaluator_id: 'eval-doubly-robust-v1',
      semver: '1.0.0',
      estimator_kind: 'DOUBLY_ROBUST',
      requires_pii_free_context: true,
      max_eval_steps: 1000,
      author_principal: u.root1.principal,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const expInvariants = [
      {
        invariant_id: 'inv-brand-safe',
        dialect: 'CONJUNCTIVE_PREDICATE' as const,
        rule_ast: { kind: 'CMP', op: 'EQ', left: '$payload.brand_safe', right: true },
        lattice_scope: EU_SCOPE,
        hard_veto_error_code: 'E_EXP_SYMBOLIC_VETO',
        max_solver_steps: 64,
      },
    ];
    const expCandidates = [
      {
        action_id: 'variant-unsafe',
        action_kind: 'EXPERIENCE_VARIANT',
        target_entity_id: 'exp-eu-hero-1',
        target_coord: EU_COORD,
        payload: { brand_safe: false, uplift_prior_bps: 9900 },
        estimated_blast_radius: 'LOW' as const,
        required_claim_ids: [claimNode.claim_id],
      },
      {
        action_id: 'variant-a',
        action_kind: 'EXPERIENCE_VARIANT',
        target_entity_id: 'exp-eu-hero-1',
        target_coord: EU_COORD,
        payload: { brand_safe: true, uplift_prior_bps: 420 },
        estimated_blast_radius: 'LOW' as const,
        required_claim_ids: [claimNode.claim_id],
      },
    ];

    const preDecision = app.getNeuroSymbolicEngine().ComputeCausalDecision({
      symbolic_gate_result: app.getNeuroSymbolicEngine().EvaluateSymbolicGate({
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: EU_COORD,
        invariants: expInvariants,
        candidates: expCandidates,
        projection,
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      }),
      causal_model: causalModel,
      context: {
        context_id: 'ctx-eu-1',
        target_coord: EU_COORD,
        pii_free_features: { cohort: 'enterprise_eval', device_bucket: 'desktop' },
        pii_scrubbed_attestation_digest: makeDigest('pii-ok-1', 'memory-trace'),
        bucket_cohort_id: 'cohort-eu-desktop',
      },
      evaluator_id: 'eval-doubly-robust-v1',
      autonomy_snapshot: autonomySnapshot,
      seed_digest: makeDigest('seed-42', 'branch'),
      engine_principal: u.verifier.principal,
      engine_signature: signDigestEd25519(
        makeDigest('seed-42', 'branch'),
        u.verifier.principal,
        u.verifier.kp.privateKeyPem
      ),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const preHumanIr = app.getDualCompiler().CompileHumanSurface({
      projection: { ...projection, tx_commit_hash: preDecision.tx_commit_hash },
      directive: preDecision,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });
    const targetArtifactDigest = preHumanIr.verifiable_ir.artifact_digest;

    const expSpec: BRLCExperimentSpec = {
      experiment_id: 'exp-eu-hero-1',
      lattice_coord: EU_COORD,
      causal_model: causalModel,
      symbolic_invariants: expInvariants,
      traffic_allocation_bps: 500,
      seed_digest: targetArtifactDigest,
    };

    const session = app.LaunchBRLCExperiment({
      spec: expSpec,
      symbolic_gate_input: {
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: EU_COORD,
        invariants: [],
        candidates: expCandidates,
        projection,
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      causal_decision_input: {
        symbolic_gate_result: preDecision as unknown as never,
        causal_model: causalModel,
        context: {
          context_id: 'ctx-eu-1',
          target_coord: EU_COORD,
          pii_free_features: { cohort: 'enterprise_eval', device_bucket: 'desktop' },
          pii_scrubbed_attestation_digest: makeDigest('pii-ok-1', 'memory-trace'),
          bucket_cohort_id: 'cohort-eu-desktop',
        },
        evaluator_id: 'eval-doubly-robust-v1',
        autonomy_snapshot: autonomySnapshot,
        seed_digest: makeDigest('seed-42', 'branch'),
        engine_principal: u.verifier.principal,
        engine_signature: signDigestEd25519(
          makeDigest('seed-42', 'branch'),
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(session.state).toBe('BRLC_BRANCH_EVAL');
    expect(session.symbolic_gate_result.vetoed_action_ids).toContain('variant-unsafe');
    expect(session.causal_directive.selected_action_id).toBe('variant-a');
    expect(app.getHypergraphStore().getBranch(session.branch_id)).toBeDefined();

    const claimPolicy: ClaimClosurePolicy = {
      min_confidence_bps: 8000,
      max_derivation_depth: 3,
      allow_descriptive_uncited: false,
      strict_contradiction_fail: true,
    };

    const bundle = app.CompileDualSurfaceExperience({
      experiment_id: 'exp-eu-hero-1',
      fsm_instance_id: session.fsm_instance_id,
      compile_input: {
        branch_id: 'trunk',
        projection: { ...projection, tx_commit_hash: session.causal_directive.tx_commit_hash },
        directive: session.causal_directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: claimPolicy,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          targetArtifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(bundle.parity_proof.claim_bijection_verified).toBe(true);
    expect(bundle.parity_proof.affordance_bijection_verified).toBe(true);
    expect(bundle.parity_proof.policy_parity_verified).toBe(true);
    expect(app.getExperimentSession('exp-eu-hero-1')?.state).toBe('DUAL_SURFACE_COMPILED');

    const disclosureNode: ClaimDisclosureNode = bundle.human_ir.claim_disclosures[0]!;
    const agentClaimBinding: AgentClaimBinding = bundle.agent_ir.claim_evidence_graph[0]!;
    const claimBinding: ClaimEvidenceBinding = {
      claim: claimNode,
      evidence_edge: evidenceEdge,
      evidence_records: [evidenceRecord],
      disclosure_node: disclosureNode,
      agent_claim_binding: agentClaimBinding,
    };

    const expectedDomDigest = makeDigest('dom-eu-hero-1', 'proof-leaf');
    const expectedCspDigest = makeDigest('csp-eu-hero-1', 'proof-leaf');
    const tempEnv: EdgeRenderEnvelope = {
      envelope_id: 'env-eu-1',
      artifact_digest: targetArtifactDigest,
      expected_dom_digest: expectedDomDigest,
      expected_csp_digest: expectedCspDigest,
      expected_claim_disclosure_digests: [disclosureNode.claim_digest],
      target_coord: EU_COORD,
      pop_region_id: 'fra-1',
      rendered_dom_digest: expectedDomDigest,
      rendered_headers_digest: expectedCspDigest,
      rendered_claim_disclosure_digests: [disclosureNode.claim_digest],
      observed_contrast_violations: 0,
      observed_lcp_ms: 850,
      observed_cls_milli: 12,
      rendered_at_utc_ms: NOW_UTC_MS,
      edge_runtime_principal: u.edgeRuntime.principal,
      edge_signature: {
        sig_alg: 'ed25519',
        key_id: u.edgeRuntime.principal.key_id,
        key_epoch: 1,
        signature_hex: '0'.repeat(128),
      },
    };
    const envDigest = computeEdgeRenderEnvelopeDigest(tempEnv, 'blake3-256', 'proof-leaf');
    const edgeEnvelope: EdgeRenderEnvelope = {
      ...tempEnv,
      edge_signature: signDigestEd25519(
        envDigest,
        u.edgeRuntime.principal,
        u.edgeRuntime.kp.privateKeyPem
      ),
    };

    const claimResult = app.VerifyExperienceClaimGrounding({
      experiment_id: 'exp-eu-hero-1',
      fsm_instance_id: session.fsm_instance_id,
      claim_bindings: [claimBinding],
      verify_claim_input: {
        branch_id: session.branch_id,
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: EU_COORD,
        target_artifact_digest: targetArtifactDigest,
        claim_node_ids: [claimNode.claim_id],
        policy: claimPolicy,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          targetArtifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        lattice_scope: GLOBAL_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: token,
      },
      artifact_ir: bundle.human_ir.verifiable_ir,
      edge_envelope: edgeEnvelope,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(claimResult.passed).toBe(true);
    expect(claimResult.report.all_closed).toBe(true);
    expect(claimResult.proof_receipt.proof_kind).toBe('CLAIM_EVIDENCE');
    expect(claimResult.proof_receipt.valid_until_utc_ms).toBe(
      Math.floor(evidenceValidUntilNs / 1_000_000)
    );
    expect(app.getExperimentSession('exp-eu-hero-1')?.state).toBe('CLAIM_AND_EDGE_VERIFIED');

    const trunk = app.getHypergraphStore().getBranch('trunk')!;
    const handshake = bindMcpTransportAndOpenSession({
      mcpAdapter: app.getMcpAdapter(),
      u,
      token,
      nonce: 'growth-sess-1',
    });

    const fsmStateBeforePublish = app.getFsmEngine().GetInstanceState({
      instance_id: session.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const publishReceipt = app.PublishDualSurfaceExperience({
      experiment_id: 'exp-eu-hero-1',
      fsm_instance_id: session.fsm_instance_id,
      bundle,
      claim_result: claimResult,
      budget_eval_input: {
        policy: u.policy,
        autonomy_budget: u.budget,
        proposer_principal_id: u.agent.principal.id,
        action_class: 'POLICY_PROMOTE',
        requested_autonomy_tier: 'A3',
        computed_blast_radius_tier: 'LOW',
        neurosymbolic_confidence_bps: 9200,
        daily_compute_used_usd_cents: 1000,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 200,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 400,
        },
        target_branch_id: session.branch_id,
        subject_entity_id: 'exp-eu-hero-1',
        subject_digest: targetArtifactDigest,
        transition_ref: {
          machine_id: EXPERIENCE_FSM_ID,
          instance_id: session.fsm_instance_id,
          event_type: 'START_BRLC_CANARY',
          expected_seq_num: fsmStateBeforePublish.current_seq_num,
        },
        attached_proof_receipts: [claimResult.proof_receipt],
        proof_bundle_digest: bundle.proof_bundle.bundle_digest,
        rollback_plan_hash: makeDigest('rollback-plan-eu-1', 'proof-leaf'),
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [token],
      },
      autonomy_eval_input: {
        policy: autonomyEnvelope,
        state: autonomySnapshot,
        requested_tier: 'A3',
        action_blast_radius: 'LOW',
        target_artifact_digest: targetArtifactDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          targetArtifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      act_request: {
        session_id: handshake.session_id,
        expected_tx_snapshot_hash: trunk.head_merkle_root,
        target_branch_id: 'trunk',
        source_branch_id: session.branch_id,
        fsm_transitions: [],
        proof_receipts: [claimResult.proof_receipt, bundle.parity_proof.parity_receipt],
        quorum_attestations: [],
        request_nonce: 'act-publish-eu-1',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
        revocation_frontier: u.frontier,
      },
      cap_token: token,
    });

    expect(publishReceipt.final_state).toBe('CANARY_EXPERIMENT');
    expect(publishReceipt.budget_verdict.verdict).toBe('ADMIT_AUTONOMOUS');
    expect(publishReceipt.autonomy_decision.allowed).toBe(true);
    expect(publishReceipt.act_response?.merge_committed).toBe(true);

    const canaryTelemetryProof = u.makeProof({
      proofKind: 'CANARY_TELEMETRY',
      predicateId: 'OC-PROOF-CANARY-TELEMETRY',
      artifactDigest: targetArtifactDigest,
      proposerId: u.agent.principal.id,
    });
    extraCommittedRoots.push(canaryTelemetryProof.merkle_root);
    const promoteReceipt = app.promoteCanaryExperience({
      experiment_id: 'exp-eu-hero-1',
      fsm_instance_id: session.fsm_instance_id,
      claim_result: claimResult,
      canary_telemetry_receipt: canaryTelemetryProof,
      autonomy_or_signoff_receipt: publishReceipt.autonomy_decision.proof_receipt,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
      revocation_frontier: u.frontier,
    });
    expect(promoteReceipt.to_config).toEqual(['PUBLISHED_EXPERIENCE']);
    expect(app.getExperimentSession('exp-eu-hero-1')?.state).toBe('PUBLISHED_EXPERIENCE');

    const metricsDigest = makeDigest('uplift-metrics-eu-1', 'memory-trace');
    const telemetryPayload = {
      event_id: 'evt-telemetry-eu-1',
      team_id: 'EXPERIENCE' as const,
      outcome_kind: 'SURFACE_PUBLISHED' as const,
      target_branch_id: session.branch_id,
      lattice_scope: EU_SCOPE,
      autonomy_tier: 'A3' as const,
      blast_radius_tier: 'LOW' as const,
      proof_bundle_verification: null,
      memory_class: 'PROCEDURAL' as const,
      memory_id: 'mem-exp-eu-1',
      metrics_map_digest: metricsDigest,
      success: true,
      producer_principal: u.agent.principal,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      now_ns: EVAL_TIME_NS,
      cap_token_chain: [token],
    };
    const telemetryDigestToSign = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        event_id: telemetryPayload.event_id,
        team_id: telemetryPayload.team_id,
        outcome_kind: telemetryPayload.outcome_kind,
        target_branch_id: telemetryPayload.target_branch_id,
        lattice_scope: telemetryPayload.lattice_scope,
        autonomy_tier: telemetryPayload.autonomy_tier,
        blast_radius_tier: telemetryPayload.blast_radius_tier,
        proof_bundle_verification: telemetryPayload.proof_bundle_verification,
        memory_class: telemetryPayload.memory_class,
        memory_id: telemetryPayload.memory_id,
        metrics_map_digest: telemetryPayload.metrics_map_digest,
        success: telemetryPayload.success,
        recorded_at_tx: telemetryPayload.now_tx,
        recorded_at_ns: telemetryPayload.now_ns,
        producer_principal: telemetryPayload.producer_principal,
      }),
    });
    const telemetryEvent = app.RecordExperienceMemoryAndTelemetry({
      experiment_id: 'exp-eu-hero-1',
      memory_write: {
        memory_id: 'mem-exp-eu-1',
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: EU_COORD,
        valid_window: validWin,
        ttl_expires_at_ns: EVAL_TIME_NS + 3_600_000_000_000,
        source_tx_commit: publishReceipt.act_response!.committed_tx_hash,
        author_principal: u.agent.principal,
        context_vector: {
          context_id: 'ctx-eu-1',
          target_coord: EU_COORD,
          pii_free_features: { cohort: 'enterprise_eval', uplift_bps: 420 },
          pii_scrubbed_attestation_digest: makeDigest('pii-ok-1', 'memory-trace'),
          bucket_cohort_id: 'cohort-eu-desktop',
        },
        symbolic_invariants: [],
        proof_receipts: [claimResult.proof_receipt],
        payload: {
          topic: 'hero-variant-uplift',
          claim_id: claimNode.claim_id,
          uplift_bps: 420,
        },
        causal_utility_bps: 420,
        pinned: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      telemetry_input: {
        ...telemetryPayload,
        producer_signature: signDigestEd25519(
          telemetryDigestToSign,
          u.agent.principal,
          u.agent.kp.privateKeyPem
        ),
      },
    });

    expect(telemetryEvent.team_id).toBe('EXPERIENCE');
    expect(telemetryEvent.outcome_kind).toBe('SURFACE_PUBLISHED');
    expect(app.getEvents().map((e) => e.event_id)).toEqual([
      'OC-EVT-EXP-EXPERIMENT-LAUNCHED',
      'OC-EVT-EXP-DUAL-SURFACE-COMPILED',
      'OC-EVT-EXP-CLAIMS-VERIFIED',
      'OC-EVT-EXP-PUBLISHED',
      'OC-EVT-EXP-TELEMETRY-EMITTED',
    ]);
  });

  it('aborts with E_EXP_SYMBOLIC_VETO and transitions EXP-T04 to ARCHIVED_EXPERIENCE when all candidates violate invariants', () => {
    const u = createTestUniverse();
    const validWin: ValidWindow = { valid_from_ns: EVAL_TIME_NS - 10_000_000, valid_to_ns: null };
    const { projection } = buildExperienceProjection(u, EU_COORD, validWin);
    const causalModel = buildCausalModel();
    const { snapshot: autonomySnapshot } = buildAutonomyEnvelopeAndState(EU_COORD);
    const token = u.makeToken({
      subject: u.agent,
      actions: ALL_CAPS,
      nodePrefixes: ['*'],
      subsystemIds: ['S02', 'S03', 'S04', 'S05', 'S06', 'S07', 'S08', 'S14', 'S21', 'S24'],
    });

    const app = createGrowthTeamApp();
    const seedDigest = makeDigest('vetoed-exp-seed', 'branch');

    expect(() =>
      app.LaunchBRLCExperiment({
        spec: {
          experiment_id: 'exp-vetoed-1',
          lattice_coord: EU_COORD,
          causal_model: causalModel,
          symbolic_invariants: [
            {
              invariant_id: 'inv-legal-disclosure',
              dialect: 'CONJUNCTIVE_PREDICATE',
              rule_ast: { kind: 'CMP', op: 'EQ', left: '$payload.legal_ok', right: true },
              lattice_scope: EU_SCOPE,
              hard_veto_error_code: 'E_EXP_SYMBOLIC_VETO',
              max_solver_steps: 64,
            },
          ],
          traffic_allocation_bps: 500,
          seed_digest: seedDigest,
        },
        symbolic_gate_input: {
          tx_commit_hash: makeDigest('tx-veto', 'branch'),
          target_coord: EU_COORD,
          invariants: [],
          candidates: [
            {
              action_id: 'bad-variant',
              action_kind: 'EXPERIENCE_VARIANT',
              target_entity_id: 'exp-vetoed-1',
              target_coord: EU_COORD,
              payload: { legal_ok: false },
              estimated_blast_radius: 'LOW',
              required_claim_ids: [],
            },
          ],
          projection,
          fail_if_all_vetoed: true,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: token,
        },
        causal_decision_input: {
          symbolic_gate_result: {
            admitted_actions: [],
            vetoed_action_ids: [],
            verdicts: [],
            gate_digest: seedDigest,
          },
          causal_model: causalModel,
          context: {
            context_id: 'ctx-veto',
            target_coord: EU_COORD,
            pii_free_features: { cohort: 'a' },
            pii_scrubbed_attestation_digest: seedDigest,
            bucket_cohort_id: 'c-1',
          },
          evaluator_id: 'eval-1',
          autonomy_snapshot: autonomySnapshot,
          seed_digest: seedDigest,
          engine_principal: u.verifier.principal,
          engine_signature: signDigestEd25519(seedDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
          eval_time_ns: EVAL_TIME_NS,
          cap_token: token,
        },
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      })
    ).toThrowError(/E_EXP_SYMBOLIC_VETO/);

    const fsmState = app.getFsmEngine().GetInstanceState({
      instance_id: 'fsm-exp-exp-vetoed-1',
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });
    expect(fsmState.active_config).toEqual(['ARCHIVED_EXPERIENCE']);
  });

  it('drives EXP-T06 retry on lattice-mismatched claim evidence and detects edge drift (E_EXP_EDGE_DRIFT_DETECTED)', () => {
    const u = createTestUniverse();
    const validWin: ValidWindow = {
      valid_from_ns: EVAL_TIME_NS - 10_000_000,
      valid_to_ns: EVAL_TIME_NS + 60_000_000_000,
    };
    const { projection, claimNode, evidenceRecord, evidenceEdge } = buildExperienceProjection(
      u,
      EU_COORD,
      validWin
    );
    const causalModel = buildCausalModel();
    const { snapshot: autonomySnapshot } = buildAutonomyEnvelopeAndState(EU_COORD);
    const token = u.makeToken({
      subject: u.agent,
      actions: ALL_CAPS,
      nodePrefixes: ['*'],
      subsystemIds: ['S02', 'S03', 'S04', 'S05', 'S06', 'S07', 'S08', 'S14', 'S21', 'S24'],
    });

    const extraCommittedRoots: ContentDigest[] = [];
    const app = createGrowthTeamApp({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      getCommittedMerkleRoots: () => extraCommittedRoots,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      verifierPrincipal: u.verifier.principal,
      s02CapToken: token,
      s03CapToken: token,
      s04CapToken: token,
      s08CapToken: token,
    });
    app.getNeuroSymbolicEngine().RegisterCausalEvaluator({
      evaluator_id: 'eval-dr',
      semver: '1.0.0',
      estimator_kind: 'DOUBLY_ROBUST',
      requires_pii_free_context: true,
      max_eval_steps: 500,
      author_principal: u.root1.principal,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const gateRes = app.getNeuroSymbolicEngine().EvaluateSymbolicGate({
      tx_commit_hash: projection.tx_commit_hash,
      target_coord: EU_COORD,
      invariants: [],
      candidates: [
        {
          action_id: 'v1',
          action_kind: 'EXPERIENCE_VARIANT',
          target_entity_id: 'exp-retry-1',
          target_coord: EU_COORD,
          payload: {},
          estimated_blast_radius: 'LOW',
          required_claim_ids: [claimNode.claim_id],
        },
      ],
      projection,
      fail_if_all_vetoed: true,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const preDirective = app.getNeuroSymbolicEngine().ComputeCausalDecision({
      symbolic_gate_result: gateRes,
      causal_model: causalModel,
      context: {
        context_id: 'ctx-r1',
        target_coord: EU_COORD,
        pii_free_features: { cohort: 'b' },
        pii_scrubbed_attestation_digest: makeDigest('pii-r1', 'memory-trace'),
        bucket_cohort_id: 'c-b',
      },
      evaluator_id: 'eval-dr',
      autonomy_snapshot: autonomySnapshot,
      seed_digest: makeDigest('seed-r1', 'branch'),
      engine_principal: u.verifier.principal,
      engine_signature: signDigestEd25519(
        makeDigest('seed-r1', 'branch'),
        u.verifier.principal,
        u.verifier.kp.privateKeyPem
      ),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const humanIr = app.getDualCompiler().CompileHumanSurface({
      projection: { ...projection, tx_commit_hash: preDirective.tx_commit_hash },
      directive: preDirective,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const session = app.LaunchBRLCExperiment({
      spec: {
        experiment_id: 'exp-retry-1',
        lattice_coord: EU_COORD,
        causal_model: causalModel,
        symbolic_invariants: [],
        traffic_allocation_bps: 400,
        seed_digest: humanIr.verifiable_ir.artifact_digest,
      },
      symbolic_gate_input: {
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: EU_COORD,
        invariants: [],
        candidates: gateRes.admitted_actions,
        projection,
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      causal_decision_input: {
        symbolic_gate_result: gateRes,
        causal_model: causalModel,
        context: {
          context_id: 'ctx-r1',
          target_coord: EU_COORD,
          pii_free_features: { cohort: 'b' },
          pii_scrubbed_attestation_digest: makeDigest('pii-r1', 'memory-trace'),
          bucket_cohort_id: 'c-b',
        },
        evaluator_id: 'eval-dr',
        autonomy_snapshot: autonomySnapshot,
        seed_digest: makeDigest('seed-r1', 'branch'),
        engine_principal: u.verifier.principal,
        engine_signature: signDigestEd25519(
          makeDigest('seed-r1', 'branch'),
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const bundle = app.CompileDualSurfaceExperience({
      experiment_id: 'exp-retry-1',
      fsm_instance_id: session.fsm_instance_id,
      compile_input: {
        branch_id: 'trunk',
        projection: { ...projection, tx_commit_hash: session.causal_directive.tx_commit_hash },
        directive: session.causal_directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          humanIr.verifiable_ir.artifact_digest,
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const usOnlyEvidence: EvidenceRecord = {
      ...evidenceRecord,
      lattice_coord: US_COORD,
    };

    const domDigest = makeDigest('dom-r1', 'proof-leaf');
    const cspDigest = makeDigest('csp-r1', 'proof-leaf');
    const env: EdgeRenderEnvelope = {
      envelope_id: 'env-r1',
      artifact_digest: humanIr.verifiable_ir.artifact_digest,
      expected_dom_digest: domDigest,
      expected_csp_digest: cspDigest,
      expected_claim_disclosure_digests: [bundle.human_ir.claim_disclosures[0]!.claim_digest],
      target_coord: EU_COORD,
      pop_region_id: 'fra-1',
      rendered_dom_digest: domDigest,
      rendered_headers_digest: cspDigest,
      rendered_claim_disclosure_digests: [bundle.human_ir.claim_disclosures[0]!.claim_digest],
      observed_contrast_violations: 0,
      observed_lcp_ms: 900,
      observed_cls_milli: 10,
      rendered_at_utc_ms: NOW_UTC_MS,
      edge_runtime_principal: u.edgeRuntime.principal,
      edge_signature: signDigestEd25519(domDigest, u.edgeRuntime.principal, u.edgeRuntime.kp.privateKeyPem),
    };

    const failRes = app.VerifyExperienceClaimGrounding({
      experiment_id: 'exp-retry-1',
      fsm_instance_id: session.fsm_instance_id,
      claim_bindings: [
        {
          claim: claimNode,
          evidence_edge: evidenceEdge,
          evidence_records: [usOnlyEvidence],
          disclosure_node: bundle.human_ir.claim_disclosures[0]!,
          agent_claim_binding: bundle.agent_ir.claim_evidence_graph[0]!,
        },
      ],
      verify_claim_input: {
        branch_id: session.branch_id,
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: EU_COORD,
        target_artifact_digest: humanIr.verifiable_ir.artifact_digest,
        claim_node_ids: [claimNode.claim_id],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          humanIr.verifiable_ir.artifact_digest,
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        lattice_scope: GLOBAL_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: token,
      },
      artifact_ir: bundle.human_ir.verifiable_ir,
      edge_envelope: env,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(failRes.passed).toBe(false);
    expect(failRes.proof_receipt.proof_kind).toBe('COUNTEREXAMPLE_WITNESS');
    expect(failRes.report.witnesses.some((w) => w.rule_id === 'E_PROOF_CLAIM_LATTICE_MISMATCH')).toBe(true);
    expect(app.getExperimentSession('exp-retry-1')?.state).toBe('BRLC_BRANCH_EVAL');

    app.CompileDualSurfaceExperience({
      experiment_id: 'exp-retry-1',
      fsm_instance_id: session.fsm_instance_id,
      compile_input: {
        branch_id: 'trunk',
        projection: { ...projection, tx_commit_hash: session.causal_directive.tx_commit_hash },
        directive: session.causal_directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          humanIr.verifiable_ir.artifact_digest,
          u.verifier.principal,
          u.verifier.kp.privateKeyPem
        ),
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    expect(() =>
      app.VerifyExperienceClaimGrounding({
        experiment_id: 'exp-retry-1',
        fsm_instance_id: session.fsm_instance_id,
        claim_bindings: [
          {
            claim: claimNode,
            evidence_edge: evidenceEdge,
            evidence_records: [evidenceRecord],
            disclosure_node: bundle.human_ir.claim_disclosures[0]!,
            agent_claim_binding: bundle.agent_ir.claim_evidence_graph[0]!,
          },
        ],
        verify_claim_input: {
          branch_id: session.branch_id,
          tx_time: 'LATEST',
          eval_time_ns: EVAL_TIME_NS,
          eval_tx: NOW_TX,
          target_coord: EU_COORD,
          target_artifact_digest: humanIr.verifiable_ir.artifact_digest,
          claim_node_ids: [claimNode.claim_id],
          policy: {
            min_confidence_bps: 8000,
            max_derivation_depth: 3,
            allow_descriptive_uncited: false,
            strict_contradiction_fail: true,
          },
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: signDigestEd25519(
            humanIr.verifiable_ir.artifact_digest,
            u.verifier.principal,
            u.verifier.kp.privateKeyPem
          ),
          lattice_scope: GLOBAL_SCOPE,
          revocation_frontier: u.frontier,
          root_key_set: u.rootKeySet,
          cap_token: token,
        },
        artifact_ir: bundle.human_ir.verifiable_ir,
        edge_envelope: {
          ...env,
          rendered_dom_digest: makeDigest('drifted-dom', 'proof-leaf'),
        },
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      })
    ).toThrowError(/E_EXP_EDGE_DRIFT_DETECTED/);
    expect(app.getExperimentSession('exp-retry-1')?.state).toBe('BRLC_BRANCH_EVAL');
  });

  it('handles HMC escalation, rollback (EXP-T09/T10), revise (EXP-T11), archive (EXP-T02/T12), and unauthorized capabilities', () => {
    const u = createTestUniverse();
    const shortValidUntilNs = EVAL_TIME_NS + 500_000_000_000;
    const validWin: ValidWindow = {
      valid_from_ns: EVAL_TIME_NS - 10_000_000,
      valid_to_ns: shortValidUntilNs,
    };
    const { projection, claimNode, evidenceRecord, evidenceEdge } = buildExperienceProjection(
      u,
      EU_COORD,
      validWin
    );
    const causalModel = buildCausalModel();
    const { envelope: autonomyEnvelope, snapshot: autonomySnapshot } =
      buildAutonomyEnvelopeAndState(EU_COORD);
    const token = u.makeToken({
      subject: u.agent,
      actions: ALL_CAPS,
      nodePrefixes: ['*'],
      subsystemIds: ['S02', 'S03', 'S04', 'S05', 'S06', 'S07', 'S08', 'S14', 'S21', 'S24'],
    });

    const extraCommittedRoots: ContentDigest[] = [];
    const app = createGrowthTeamApp({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      getCommittedMerkleRoots: () => extraCommittedRoots,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      verifierPrincipal: u.verifier.principal,
      s02CapToken: token,
      s03CapToken: token,
      s04CapToken: token,
      s08CapToken: token,
    });
    const readOnlyToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-EXP-ARCHIVE'],
      nodePrefixes: ['*'],
      subsystemIds: ['S24'],
    });
    expect(() =>
      app.LaunchBRLCExperiment({
        spec: {
          experiment_id: 'exp-unauth',
          lattice_coord: EU_COORD,
          causal_model: causalModel,
          symbolic_invariants: [],
          traffic_allocation_bps: 100,
          seed_digest: makeDigest('unauth', 'branch'),
        },
        symbolic_gate_input: {
          tx_commit_hash: makeDigest('tx-u', 'branch'),
          target_coord: EU_COORD,
          invariants: [],
          candidates: [],
          projection,
          fail_if_all_vetoed: false,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: readOnlyToken,
        },
        causal_decision_input: {
          symbolic_gate_result: {
            admitted_actions: [],
            vetoed_action_ids: [],
            verdicts: [],
            gate_digest: makeDigest('g', 'node'),
          },
          causal_model: causalModel,
          context: {
            context_id: 'c',
            target_coord: EU_COORD,
            pii_free_features: {},
            pii_scrubbed_attestation_digest: makeDigest('p', 'memory-trace'),
            bucket_cohort_id: 'c',
          },
          evaluator_id: 'eval-1',
          autonomy_snapshot: autonomySnapshot,
          seed_digest: makeDigest('s', 'branch'),
          engine_principal: u.verifier.principal,
          engine_signature: signDigestEd25519(makeDigest('s', 'branch'), u.verifier.principal, u.verifier.kp.privateKeyPem),
          eval_time_ns: EVAL_TIME_NS,
          cap_token: readOnlyToken,
        },
        eval_time_ns: EVAL_TIME_NS,
        cap_token: readOnlyToken,
      })
    ).toThrowError(/E_EXP_UNAUTHORIZED_CAPABILITY/);

    app.getNeuroSymbolicEngine().RegisterCausalEvaluator({
      evaluator_id: 'eval-dr2',
      semver: '1.0.0',
      estimator_kind: 'DOUBLY_ROBUST',
      requires_pii_free_context: true,
      max_eval_steps: 500,
      author_principal: u.root1.principal,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const gateRes = app.getNeuroSymbolicEngine().EvaluateSymbolicGate({
      tx_commit_hash: projection.tx_commit_hash,
      target_coord: EU_COORD,
      invariants: [],
      candidates: [
        {
          action_id: 'v2',
          action_kind: 'EXPERIENCE_VARIANT',
          target_entity_id: 'exp-rb-1',
          target_coord: EU_COORD,
          payload: {},
          estimated_blast_radius: 'LOW',
          required_claim_ids: [claimNode.claim_id],
        },
      ],
      projection,
      fail_if_all_vetoed: true,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const preDirective = app.getNeuroSymbolicEngine().ComputeCausalDecision({
      symbolic_gate_result: gateRes,
      causal_model: causalModel,
      context: {
        context_id: 'ctx-rb1',
        target_coord: EU_COORD,
        pii_free_features: { cohort: 'c' },
        pii_scrubbed_attestation_digest: makeDigest('pii-rb1', 'memory-trace'),
        bucket_cohort_id: 'c-1',
      },
      evaluator_id: 'eval-dr2',
      autonomy_snapshot: autonomySnapshot,
      seed_digest: makeDigest('seed-rb1', 'branch'),
      engine_principal: u.verifier.principal,
      engine_signature: signDigestEd25519(makeDigest('seed-rb1', 'branch'), u.verifier.principal, u.verifier.kp.privateKeyPem),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const humanIr = app.getDualCompiler().CompileHumanSurface({
      projection: { ...projection, tx_commit_hash: preDirective.tx_commit_hash },
      directive: preDirective,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });
    const artDigest = humanIr.verifiable_ir.artifact_digest;

    const session = app.LaunchBRLCExperiment({
      spec: {
        experiment_id: 'exp-rb-1',
        lattice_coord: EU_COORD,
        causal_model: causalModel,
        symbolic_invariants: [],
        traffic_allocation_bps: 2000,
        seed_digest: artDigest,
      },
      symbolic_gate_input: {
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: EU_COORD,
        invariants: [],
        candidates: gateRes.admitted_actions,
        projection,
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      causal_decision_input: {
        symbolic_gate_result: gateRes,
        causal_model: causalModel,
        context: {
          context_id: 'ctx-rb1',
          target_coord: EU_COORD,
          pii_free_features: { cohort: 'c' },
          pii_scrubbed_attestation_digest: makeDigest('pii-rb1', 'memory-trace'),
          bucket_cohort_id: 'c-1',
        },
        evaluator_id: 'eval-dr2',
        autonomy_snapshot: autonomySnapshot,
        seed_digest: makeDigest('seed-rb1', 'branch'),
        engine_principal: u.verifier.principal,
        engine_signature: signDigestEd25519(makeDigest('seed-rb1', 'branch'), u.verifier.principal, u.verifier.kp.privateKeyPem),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const bundle = app.CompileDualSurfaceExperience({
      experiment_id: 'exp-rb-1',
      fsm_instance_id: session.fsm_instance_id,
      compile_input: {
        branch_id: 'trunk',
        projection: { ...projection, tx_commit_hash: session.causal_directive.tx_commit_hash },
        directive: session.causal_directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const domDigest = makeDigest('dom-rb', 'proof-leaf');
    const cspDigest = makeDigest('csp-rb', 'proof-leaf');
    const claimResult = app.VerifyExperienceClaimGrounding({
      experiment_id: 'exp-rb-1',
      fsm_instance_id: session.fsm_instance_id,
      claim_bindings: [
        {
          claim: claimNode,
          evidence_edge: evidenceEdge,
          evidence_records: [evidenceRecord],
          disclosure_node: bundle.human_ir.claim_disclosures[0]!,
          agent_claim_binding: bundle.agent_ir.claim_evidence_graph[0]!,
        },
      ],
      verify_claim_input: {
        branch_id: session.branch_id,
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: EU_COORD,
        target_artifact_digest: artDigest,
        claim_node_ids: [claimNode.claim_id],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        lattice_scope: GLOBAL_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: token,
      },
      artifact_ir: bundle.human_ir.verifiable_ir,
      edge_envelope: {
        envelope_id: 'env-rb',
        artifact_digest: artDigest,
        expected_dom_digest: domDigest,
        expected_csp_digest: cspDigest,
        expected_claim_disclosure_digests: [bundle.human_ir.claim_disclosures[0]!.claim_digest],
        target_coord: EU_COORD,
        pop_region_id: 'fra-1',
        rendered_dom_digest: domDigest,
        rendered_headers_digest: cspDigest,
        rendered_claim_disclosure_digests: [bundle.human_ir.claim_disclosures[0]!.claim_digest],
        observed_contrast_violations: 0,
        observed_lcp_ms: 800,
        observed_cls_milli: 5,
        rendered_at_utc_ms: NOW_UTC_MS,
        edge_runtime_principal: u.edgeRuntime.principal,
        edge_signature: signDigestEd25519(domDigest, u.edgeRuntime.principal, u.edgeRuntime.kp.privateKeyPem),
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const trunk = app.getHypergraphStore().getBranch('trunk')!;
    const sess = bindMcpTransportAndOpenSession({
      mcpAdapter: app.getMcpAdapter(),
      u,
      token,
      transportId: 'oc-transport-mcp-rb-v1',
      nonce: 'rb-sess-1',
    });

    const fsmBefore = app.getFsmEngine().GetInstanceState({
      instance_id: session.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const hmcReceipt = app.PublishDualSurfaceExperience({
      experiment_id: 'exp-rb-1',
      fsm_instance_id: session.fsm_instance_id,
      bundle,
      claim_result: claimResult,
      budget_eval_input: {
        policy: u.policy,
        autonomy_budget: u.budget,
        proposer_principal_id: u.agent.principal.id,
        action_class: 'TRAFFIC_SHIFT_OVER_10PCT',
        requested_autonomy_tier: 'A3',
        computed_blast_radius_tier: 'LOW',
        neurosymbolic_confidence_bps: 9000,
        daily_compute_used_usd_cents: 0,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 100,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 300,
        },
        target_branch_id: session.branch_id,
        subject_entity_id: 'exp-rb-1',
        subject_digest: artDigest,
        transition_ref: {
          machine_id: EXPERIENCE_FSM_ID,
          instance_id: session.fsm_instance_id,
          event_type: 'START_BRLC_CANARY',
          expected_seq_num: fsmBefore.current_seq_num,
        },
        attached_proof_receipts: [claimResult.proof_receipt],
        proof_bundle_digest: bundle.proof_bundle.bundle_digest,
        rollback_plan_hash: makeDigest('rb-plan', 'proof-leaf'),
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [token],
      },
      autonomy_eval_input: {
        policy: autonomyEnvelope,
        state: autonomySnapshot,
        requested_tier: 'A3',
        action_blast_radius: 'LOW',
        target_artifact_digest: artDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      act_request: {
        session_id: sess.session_id,
        expected_tx_snapshot_hash: trunk.head_merkle_root,
        target_branch_id: 'trunk',
        source_branch_id: session.branch_id,
        fsm_transitions: [],
        proof_receipts: [],
        quorum_attestations: [],
        request_nonce: 'act-hmc-1',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
        revocation_frontier: u.frontier,
      },
      cap_token: token,
    });

    expect(hmcReceipt.budget_verdict.verdict).toBe('ESCALATE_HMC');
    expect(hmcReceipt.act_response).toBeNull();
    expect(hmcReceipt.approval_request?.action_class).toBe('TRAFFIC_SHIFT_OVER_10PCT');
    expect(hmcReceipt.final_state).toBe('CLAIM_AND_EDGE_VERIFIED');

    const canaryReceipt = app.PublishDualSurfaceExperience({
      experiment_id: 'exp-rb-1',
      fsm_instance_id: session.fsm_instance_id,
      bundle,
      claim_result: claimResult,
      budget_eval_input: {
        policy: u.policy,
        autonomy_budget: u.budget,
        proposer_principal_id: u.agent.principal.id,
        action_class: 'POLICY_PROMOTE',
        requested_autonomy_tier: 'A3',
        computed_blast_radius_tier: 'LOW',
        neurosymbolic_confidence_bps: 9000,
        daily_compute_used_usd_cents: 0,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 100,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 300,
        },
        target_branch_id: session.branch_id,
        subject_entity_id: 'exp-rb-1',
        subject_digest: artDigest,
        transition_ref: {
          machine_id: EXPERIENCE_FSM_ID,
          instance_id: session.fsm_instance_id,
          event_type: 'START_BRLC_CANARY',
          expected_seq_num: fsmBefore.current_seq_num,
        },
        attached_proof_receipts: [claimResult.proof_receipt],
        proof_bundle_digest: bundle.proof_bundle.bundle_digest,
        rollback_plan_hash: makeDigest('rb-plan', 'proof-leaf'),
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [token],
      },
      autonomy_eval_input: {
        policy: autonomyEnvelope,
        state: autonomySnapshot,
        requested_tier: 'A3',
        action_blast_radius: 'LOW',
        target_artifact_digest: artDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      act_request: {
        session_id: sess.session_id,
        expected_tx_snapshot_hash: trunk.head_merkle_root,
        target_branch_id: 'trunk',
        source_branch_id: session.branch_id,
        fsm_transitions: [],
        proof_receipts: [claimResult.proof_receipt, bundle.parity_proof.parity_receipt],
        quorum_attestations: [],
        request_nonce: 'act-canary-rb-1',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
        revocation_frontier: u.frontier,
      },
      cap_token: token,
    });
    expect(canaryReceipt.final_state).toBe('CANARY_EXPERIMENT');

    const fsmAtCanary = app.getFsmEngine().GetInstanceState({
      instance_id: session.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });
    const rollbackProof = u.makeProof({
      proofKind: 'ROLLBACK_TRIGGER',
      predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
      artifactDigest: artDigest,
      proposerId: u.agent.principal.id,
    });
    extraCommittedRoots.push(rollbackProof.merkle_root);
    const rbReceipt = app.RollbackExperienceRelease({
      experiment_id: 'exp-rb-1',
      fsm_instance_id: session.fsm_instance_id,
      reason_code: 'CWV_LCP_REGRESSION',
      rollback_proof: rollbackProof,
      transition_input: {
        instance_id: session.fsm_instance_id,
        expected_seq_num: fsmAtCanary.current_seq_num,
        event_type: 'ROLLBACK_EXPERIMENT',
        event_payload: { reason: 'CWV_LCP_REGRESSION' },
        proof_receipts: [rollbackProof],
        quorum_attestations: [],
        revocation_frontier: u.frontier,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
    });
    expect(rbReceipt.to_config).toEqual(['ROLLED_BACK']);

    const revReceipt = app.reviseRolledBackExperience({
      experiment_id: 'exp-rb-1',
      fsm_instance_id: session.fsm_instance_id,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
      revocation_frontier: u.frontier,
    });
    expect(revReceipt.to_config).toEqual(['BRLC_BRANCH_EVAL']);

    const draftInst = app.getFsmEngine().InstantiateMachine({
      instance_id: 'fsm-exp-draft-arch',
      machine_id: EXPERIENCE_FSM_ID,
      spec_digest: app.getExperienceFsmSpecReceipt().spec_digest,
      subject_entity_id: 'exp-draft-arch',
      subject_digest: artDigest,
      lattice_coord: EU_COORD,
      valid_window: validWin,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });
    expect(draftInst.active_config).toEqual(['EXPERIMENT_DRAFT']);

    const archivedReceipt = app.archiveExperience({
      experiment_id: 'exp-draft-arch',
      fsm_instance_id: 'fsm-exp-draft-arch',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
      revocation_frontier: u.frontier,
    });
    expect(archivedReceipt.to_config).toEqual(['ARCHIVED_EXPERIENCE']);
  });

  it('enforces evidence expiry revert (EXP-T10), archive from rollback (EXP-T12), emergency freeze (E_EXP_BUDGET_EXCEEDED), expired publish rejection, and PII rejection', () => {
    const u = createTestUniverse();
    const shortValidUntilNs = EVAL_TIME_NS + 500_000_000_000;
    const validWin: ValidWindow = {
      valid_from_ns: EVAL_TIME_NS - 10_000_000,
      valid_to_ns: shortValidUntilNs,
    };
    const { projection, claimNode, evidenceRecord, evidenceEdge } = buildExperienceProjection(
      u,
      EU_COORD,
      validWin
    );
    const causalModel = buildCausalModel();
    const { envelope: autonomyEnvelope, snapshot: autonomySnapshot } =
      buildAutonomyEnvelopeAndState(EU_COORD);
    const token = u.makeToken({
      subject: u.agent,
      actions: ALL_CAPS,
      nodePrefixes: ['*'],
      subsystemIds: ['S02', 'S03', 'S04', 'S05', 'S06', 'S07', 'S08', 'S14', 'S21', 'S24'],
      notAfterUtcMs: NOW_UTC_MS + 100_000_000,
    });

    const extraCommittedRoots: ContentDigest[] = [];
    const app = createGrowthTeamApp({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      getCommittedMerkleRoots: () => extraCommittedRoots,
      verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      verifierPrincipal: u.verifier.principal,
      s02CapToken: token,
      s03CapToken: token,
      s04CapToken: token,
      s08CapToken: token,
    });

    app.getNeuroSymbolicEngine().RegisterCausalEvaluator({
      evaluator_id: 'eval-exp-3',
      semver: '1.0.0',
      estimator_kind: 'DOUBLY_ROBUST',
      requires_pii_free_context: true,
      max_eval_steps: 500,
      author_principal: u.root1.principal,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const gateRes = app.getNeuroSymbolicEngine().EvaluateSymbolicGate({
      tx_commit_hash: projection.tx_commit_hash,
      target_coord: EU_COORD,
      invariants: [],
      candidates: [
        {
          action_id: 'v-exp3',
          action_kind: 'EXPERIENCE_VARIANT',
          target_entity_id: 'exp-exp-3',
          target_coord: EU_COORD,
          payload: {},
          estimated_blast_radius: 'LOW',
          required_claim_ids: [claimNode.claim_id],
        },
      ],
      projection,
      fail_if_all_vetoed: true,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const preDirective = app.getNeuroSymbolicEngine().ComputeCausalDecision({
      symbolic_gate_result: gateRes,
      causal_model: causalModel,
      context: {
        context_id: 'ctx-exp3',
        target_coord: EU_COORD,
        pii_free_features: { cohort: 'd' },
        pii_scrubbed_attestation_digest: makeDigest('pii-exp3', 'memory-trace'),
        bucket_cohort_id: 'c-d',
      },
      evaluator_id: 'eval-exp-3',
      autonomy_snapshot: autonomySnapshot,
      seed_digest: makeDigest('seed-exp3', 'branch'),
      engine_principal: u.verifier.principal,
      engine_signature: signDigestEd25519(makeDigest('seed-exp3', 'branch'), u.verifier.principal, u.verifier.kp.privateKeyPem),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const humanIr = app.getDualCompiler().CompileHumanSurface({
      projection: { ...projection, tx_commit_hash: preDirective.tx_commit_hash },
      directive: preDirective,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });
    const artDigest = humanIr.verifiable_ir.artifact_digest;

    const session = app.LaunchBRLCExperiment({
      spec: {
        experiment_id: 'exp-exp-3',
        lattice_coord: EU_COORD,
        causal_model: causalModel,
        symbolic_invariants: [],
        traffic_allocation_bps: 400,
        seed_digest: artDigest,
      },
      symbolic_gate_input: {
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: EU_COORD,
        invariants: [],
        candidates: gateRes.admitted_actions,
        projection,
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      causal_decision_input: {
        symbolic_gate_result: gateRes,
        causal_model: causalModel,
        context: {
          context_id: 'ctx-exp3',
          target_coord: EU_COORD,
          pii_free_features: { cohort: 'd' },
          pii_scrubbed_attestation_digest: makeDigest('pii-exp3', 'memory-trace'),
          bucket_cohort_id: 'c-d',
        },
        evaluator_id: 'eval-exp-3',
        autonomy_snapshot: autonomySnapshot,
        seed_digest: makeDigest('seed-exp3', 'branch'),
        engine_principal: u.verifier.principal,
        engine_signature: signDigestEd25519(makeDigest('seed-exp3', 'branch'), u.verifier.principal, u.verifier.kp.privateKeyPem),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const bundle = app.CompileDualSurfaceExperience({
      experiment_id: 'exp-exp-3',
      fsm_instance_id: session.fsm_instance_id,
      compile_input: {
        branch_id: 'trunk',
        projection: { ...projection, tx_commit_hash: session.causal_directive.tx_commit_hash },
        directive: session.causal_directive,
        conformance_level: 'WCAG_22_AA',
        canonical_profile: 'OC-CANON-JSON-v1',
        claim_policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const domDigest = makeDigest('dom-e3', 'proof-leaf');
    const cspDigest = makeDigest('csp-e3', 'proof-leaf');
    const claimResult = app.VerifyExperienceClaimGrounding({
      experiment_id: 'exp-exp-3',
      fsm_instance_id: session.fsm_instance_id,
      claim_bindings: [
        {
          claim: claimNode,
          evidence_edge: evidenceEdge,
          evidence_records: [evidenceRecord],
          disclosure_node: bundle.human_ir.claim_disclosures[0]!,
          agent_claim_binding: bundle.agent_ir.claim_evidence_graph[0]!,
        },
      ],
      verify_claim_input: {
        branch_id: session.branch_id,
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: EU_COORD,
        target_artifact_digest: artDigest,
        claim_node_ids: [claimNode.claim_id],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        lattice_scope: GLOBAL_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: token,
      },
      artifact_ir: bundle.human_ir.verifiable_ir,
      edge_envelope: {
        envelope_id: 'env-e3',
        artifact_digest: artDigest,
        expected_dom_digest: domDigest,
        expected_csp_digest: cspDigest,
        expected_claim_disclosure_digests: [bundle.human_ir.claim_disclosures[0]!.claim_digest],
        target_coord: EU_COORD,
        pop_region_id: 'fra-1',
        rendered_dom_digest: domDigest,
        rendered_headers_digest: cspDigest,
        rendered_claim_disclosure_digests: [bundle.human_ir.claim_disclosures[0]!.claim_digest],
        observed_contrast_violations: 0,
        observed_lcp_ms: 800,
        observed_cls_milli: 5,
        rendered_at_utc_ms: NOW_UTC_MS,
        edge_runtime_principal: u.edgeRuntime.principal,
        edge_signature: signDigestEd25519(domDigest, u.edgeRuntime.principal, u.edgeRuntime.kp.privateKeyPem),
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    const trunk = app.getHypergraphStore().getBranch('trunk')!;
    const sess = bindMcpTransportAndOpenSession({
      mcpAdapter: app.getMcpAdapter(),
      u,
      token,
      transportId: 'oc-transport-mcp-e3-v1',
      nonce: 'e3-sess-1',
    });

    const fsmBefore = app.getFsmEngine().GetInstanceState({
      instance_id: session.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
    });

    // Reject expired claim at publish time (E_EXP_UNCITED_OR_EXPIRED_CLAIM)
    const afterExpiryNs = shortValidUntilNs + 10_000_000;
    expect(() =>
      app.PublishDualSurfaceExperience({
        experiment_id: 'exp-exp-3',
        fsm_instance_id: session.fsm_instance_id,
        bundle,
        claim_result: claimResult,
        budget_eval_input: {
          policy: u.policy,
          autonomy_budget: u.budget,
          proposer_principal_id: u.agent.principal.id,
          action_class: 'POLICY_PROMOTE',
          requested_autonomy_tier: 'A3',
          computed_blast_radius_tier: 'LOW',
          neurosymbolic_confidence_bps: 9000,
          daily_compute_used_usd_cents: 0,
          daily_external_spend_used_usd_cents: 0,
          current_speculative_branches: 1,
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: 200,
          },
          target_branch_id: session.branch_id,
          subject_entity_id: 'exp-exp-3',
          subject_digest: artDigest,
          transition_ref: {
            machine_id: EXPERIENCE_FSM_ID,
            instance_id: session.fsm_instance_id,
            event_type: 'START_BRLC_CANARY',
            expected_seq_num: fsmBefore.current_seq_num,
          },
          attached_proof_receipts: [claimResult.proof_receipt],
          proof_bundle_digest: bundle.proof_bundle.bundle_digest,
          rollback_plan_hash: makeDigest('rb-e3', 'proof-leaf'),
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: Math.floor(afterExpiryNs / 1_000_000),
          eval_time_ns: afterExpiryNs,
          cap_token_chain: [token],
        },
        autonomy_eval_input: {
          policy: autonomyEnvelope,
          state: autonomySnapshot,
          requested_tier: 'A3',
          action_blast_radius: 'LOW',
          target_artifact_digest: artDigest,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: afterExpiryNs,
          cap_token: token,
        },
        act_request: {
          session_id: sess.session_id,
          expected_tx_snapshot_hash: trunk.head_merkle_root,
          target_branch_id: 'trunk',
          source_branch_id: session.branch_id,
          fsm_transitions: [],
          proof_receipts: [],
          quorum_attestations: [],
          request_nonce: 'act-exp3-expired',
          eval_time_ns: afterExpiryNs,
          cap_token: token,
          revocation_frontier: u.frontier,
        },
        cap_token: token,
      })
    ).toThrowError(/E_EXP_UNCITED_OR_EXPIRED_CLAIM/);

    // Reject emergency frozen policy (E_EXP_BUDGET_EXCEEDED)
    expect(() =>
      app.PublishDualSurfaceExperience({
        experiment_id: 'exp-exp-3',
        fsm_instance_id: session.fsm_instance_id,
        bundle,
        claim_result: claimResult,
        budget_eval_input: {
          policy: { ...u.policy, emergency_frozen: true },
          autonomy_budget: u.budget,
          proposer_principal_id: u.agent.principal.id,
          action_class: 'POLICY_PROMOTE',
          requested_autonomy_tier: 'A3',
          computed_blast_radius_tier: 'LOW',
          neurosymbolic_confidence_bps: 9000,
          daily_compute_used_usd_cents: 0,
          daily_external_spend_used_usd_cents: 0,
          current_speculative_branches: 1,
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: 200,
          },
          target_branch_id: session.branch_id,
          subject_entity_id: 'exp-exp-3',
          subject_digest: artDigest,
          transition_ref: {
            machine_id: EXPERIENCE_FSM_ID,
            instance_id: session.fsm_instance_id,
            event_type: 'START_BRLC_CANARY',
            expected_seq_num: fsmBefore.current_seq_num,
          },
          attached_proof_receipts: [claimResult.proof_receipt],
          proof_bundle_digest: bundle.proof_bundle.bundle_digest,
          rollback_plan_hash: makeDigest('rb-e3', 'proof-leaf'),
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          eval_time_ns: EVAL_TIME_NS,
          cap_token_chain: [token],
        },
        autonomy_eval_input: {
          policy: autonomyEnvelope,
          state: autonomySnapshot,
          requested_tier: 'A3',
          action_blast_radius: 'LOW',
          target_artifact_digest: artDigest,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: token,
        },
        act_request: {
          session_id: sess.session_id,
          expected_tx_snapshot_hash: trunk.head_merkle_root,
          target_branch_id: 'trunk',
          source_branch_id: session.branch_id,
          fsm_transitions: [],
          proof_receipts: [],
          quorum_attestations: [],
          request_nonce: 'act-exp3-frozen',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: token,
          revocation_frontier: u.frontier,
        },
        cap_token: token,
      })
    ).toThrowError(/E_EXP_BUDGET_EXCEEDED/);

    // Publish -> Promote -> sweepExpiredClaimsAndRollback (EXP-T10) -> archiveExperience (EXP-T12)
    app.PublishDualSurfaceExperience({
      experiment_id: 'exp-exp-3',
      fsm_instance_id: session.fsm_instance_id,
      bundle,
      claim_result: claimResult,
      budget_eval_input: {
        policy: u.policy,
        autonomy_budget: u.budget,
        proposer_principal_id: u.agent.principal.id,
        action_class: 'POLICY_PROMOTE',
        requested_autonomy_tier: 'A3',
        computed_blast_radius_tier: 'LOW',
        neurosymbolic_confidence_bps: 9000,
        daily_compute_used_usd_cents: 0,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 100,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 200,
        },
        target_branch_id: session.branch_id,
        subject_entity_id: 'exp-exp-3',
        subject_digest: artDigest,
        transition_ref: {
          machine_id: EXPERIENCE_FSM_ID,
          instance_id: session.fsm_instance_id,
          event_type: 'START_BRLC_CANARY',
          expected_seq_num: fsmBefore.current_seq_num,
        },
        attached_proof_receipts: [claimResult.proof_receipt],
        proof_bundle_digest: bundle.proof_bundle.bundle_digest,
        rollback_plan_hash: makeDigest('rb-e3', 'proof-leaf'),
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [token],
      },
      autonomy_eval_input: {
        policy: autonomyEnvelope,
        state: autonomySnapshot,
        requested_tier: 'A3',
        action_blast_radius: 'LOW',
        target_artifact_digest: artDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      act_request: {
        session_id: sess.session_id,
        expected_tx_snapshot_hash: trunk.head_merkle_root,
        target_branch_id: 'trunk',
        source_branch_id: session.branch_id,
        fsm_transitions: [],
        proof_receipts: [claimResult.proof_receipt, bundle.parity_proof.parity_receipt],
        quorum_attestations: [],
        request_nonce: 'act-exp3-ok',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
        revocation_frontier: u.frontier,
      },
      cap_token: token,
    });

    const canaryProof = u.makeProof({
      proofKind: 'CANARY_TELEMETRY',
      predicateId: 'OC-PROOF-CANARY-TELEMETRY',
      artifactDigest: artDigest,
      proposerId: u.agent.principal.id,
    });
    extraCommittedRoots.push(canaryProof.merkle_root);

    app.promoteCanaryExperience({
      experiment_id: 'exp-exp-3',
      fsm_instance_id: session.fsm_instance_id,
      claim_result: claimResult,
      canary_telemetry_receipt: canaryProof,
      autonomy_or_signoff_receipt: bundle.parity_proof.parity_receipt.proof_kind === 'AUTONOMY_POLICY'
        ? bundle.parity_proof.parity_receipt
        : (() => {
            const p = u.makeProof({
              proofKind: 'AUTONOMY_POLICY',
              predicateId: 'OC-PROOF-AUTONOMY-POLICY',
              artifactDigest: artDigest,
              proposerId: u.agent.principal.id,
            });
            extraCommittedRoots.push(p.merkle_root);
            return p;
          })(),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: token,
      revocation_frontier: u.frontier,
    });

    // Not expired yet -> returns null
    expect(
      app.sweepExpiredClaimsAndRollback({
        experiment_id: 'exp-exp-3',
        fsm_instance_id: session.fsm_instance_id,
        claim_result: claimResult,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
        verifier_principal: u.verifier.principal,
        revocation_frontier: u.frontier,
      })
    ).toBeNull();

    // Expired -> triggers EXP-T10 EVIDENCE_EXPIRED_REVERT -> ROLLED_BACK
    const expRevertReceipt = app.sweepExpiredClaimsAndRollback({
      experiment_id: 'exp-exp-3',
      fsm_instance_id: session.fsm_instance_id,
      claim_result: claimResult,
      eval_time_ns: afterExpiryNs,
      cap_token: token,
      verifier_principal: u.verifier.principal,
      revocation_frontier: u.frontier,
    });
    expect(expRevertReceipt?.to_config).toEqual(['ROLLED_BACK']);

    // EXP-T12 archive from ROLLED_BACK
    const archRb = app.archiveExperience({
      experiment_id: 'exp-exp-3',
      fsm_instance_id: session.fsm_instance_id,
      eval_time_ns: afterExpiryNs,
      cap_token: token,
      revocation_frontier: u.frontier,
    });
    expect(archRb.to_config).toEqual(['ARCHIVED_EXPERIENCE']);

    // Reject PII in RecordExperienceMemoryAndTelemetry
    expect(() =>
      app.RecordExperienceMemoryAndTelemetry({
        experiment_id: 'exp-exp-3',
        memory_write: {
          memory_id: 'mem-pii-1',
          tenant_id: 'default',
          memory_class: 'PROCEDURAL',
          lattice_coord: EU_COORD,
          valid_window: validWin,
          ttl_expires_at_ns: EVAL_TIME_NS + 1_000_000_000,
          source_tx_commit: trunk.head_merkle_root,
          author_principal: u.agent.principal,
          context_vector: {
            context_id: 'ctx-pii',
            target_coord: EU_COORD,
            pii_free_features: { email: 'alice@example.com' },
            pii_scrubbed_attestation_digest: makeDigest('pii-bad', 'memory-trace'),
            bucket_cohort_id: 'c-bad',
          },
          symbolic_invariants: [],
          proof_receipts: [],
          payload: { topic: 'bad' },
          causal_utility_bps: 100,
          pinned: false,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: token,
        },
        telemetry_input: {
          event_id: 'evt-pii-1',
          team_id: 'EXPERIENCE',
          outcome_kind: 'ROLLBACK_EXECUTED',
          target_branch_id: session.branch_id,
          lattice_scope: EU_SCOPE,
          autonomy_tier: 'A3',
          blast_radius_tier: 'LOW',
          proof_bundle_verification: null,
          memory_class: 'PROCEDURAL',
          memory_id: 'mem-pii-1',
          metrics_map_digest: makeDigest('m-pii', 'memory-trace'),
          success: false,
          producer_principal: u.agent.principal,
          producer_signature: signDigestEd25519(makeDigest('m-pii', 'memory-trace'), u.agent.principal, u.agent.kp.privateKeyPem),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          now_ns: EVAL_TIME_NS,
          cap_token_chain: [token],
        },
      })
    ).toThrowError(/E_EXP_SYMBOLIC_VETO/);
  });
});
