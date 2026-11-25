import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  computeSessionHandshakeDigest,
  createOcapTransportSpec,
  OCAP_CAPABILITY_VOCABULARY,
  OCAP_EXTENSION_POINT_ID,
  OCAP_PROTOCOL_FAMILY,
} from '@objectcore/agent-ocap';
import {
  OC_CTR_IMP_001_METADATA,
  type AutonomyBudget,
  type ConstitutionalPolicyContract,
  type OutcomeTelemetryEvent,
  type PrincipalRole,
} from '@objectcore/company-contracts';
import {
  computeAutonomyBudgetDigest,
  computeOutcomeTelemetryEventDigest,
  computePolicyContractDigest,
  createDefaultGovernanceVerifierIdentity,
  toCanonicalAst,
} from '@objectcore/company-primitives';
import {
  elideOcCtrExt001Defaults,
  type AutonomyPolicyEnvelope,
  type CandidateAction,
  type ExtensionManifest,
  type StructuralCausalModel,
  type SymbolicVetoInvariant,
} from '@objectcore/decision-contracts';
import { computeSpecDigest } from '@objectcore/fsm-engine';
import type {
  GuardAST,
  LatticeCoord,
  ResolvedProjection,
  StatechartSpec,
  TxCommitHash,
} from '@objectcore/graph-contracts';
import { computeGraphDigest } from '@objectcore/lattice-core';
import { computePolicyDigest } from '@objectcore/memory-ledger';
import { createDefaultProofVerifierIdentity } from '@objectcore/proof-verifier';
import type { MemoryQuotaPolicy } from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  CeremonyKind,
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
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeRevocationMerkleRoot,
  computeSelfImprovementProposalDigest,
  createDefaultKernelIdentity,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  createSelfImprovementLoop,
  TcbBoundaryVetoError,
  type SelfImprovementEvent,
  type SelfImprovementLoop,
} from '../src/index.js';

const NOW_TX = 20;
const NOW_UTC_MS = 1_700_000_000_000;
const NOW_NS = NOW_UTC_MS * 1_000_000;

const TRUE_AST: GuardAST = { kind: 'CMP', op: 'EQ', left: 1, right: 1 };

const GLOBAL_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const IMP_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'US',
  locale: 'en-US',
  channel: 'agent_mcp',
};

const IMP_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
  region: { mode: 'EXACT_SET', values: ['US'] },
  locale: { mode: 'EXACT_SET', values: ['en-US'] },
  channel: { mode: 'EXACT_SET', values: ['agent_mcp'] },
};

const ALL_ACTIONS = [
  'OC-CAP-IMP-OBSERVE',
  'OC-CAP-IMP-BRANCH',
  'OC-CAP-IMP-PROVE',
  'OC-CAP-IMP-PROMOTE',
  'OC-CAP-MEM-QUOTA-WRITE',
  'OC-CAP-MEM-WRITE',
  'OC-CAP-MEM-READ',
  'OC-CAP-MEM-QUARANTINE',
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-MERGE',
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-SPEC-READ',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-PROOF-READ',
  'OC-CAP-DECIDE-GATE',
  'OC-CAP-DECIDE-CAUSAL',
  'OC-CAP-DECIDE-INFER',
  'OC-CAP-DECIDE-EVAL-REGISTER',
  'OC-CAP-DECIDE-GOVERN',
  'OC-CAP-PROTO-TRANSPORT-REGISTER',
  'OC-CAP-PROTO-SESSION-OPEN',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
  'OC-CAP-PROTO-DELEGATE',
  'OC-CAP-GOV-BUDGET-EVAL',
  'OC-CAP-GOV-APPROVAL-CREATE',
  'OC-CAP-GOV-TELEMETRY-WRITE',
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
  'OC-CAP-TCB-PROPOSE-UPGRADE',
];

const NON_L0_CAPS = [
  'OC-CAP-IMP-OBSERVE',
  'OC-CAP-IMP-BRANCH',
  'OC-CAP-IMP-PROVE',
  'OC-CAP-IMP-PROMOTE',
  'OC-CAP-TCB-PROPOSE-UPGRADE',
];

interface Universe {
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  kernel: { principal: PrincipalId; privateKeyHex: string };
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  committedMerkleRoots: ContentDigest[];
  trustedVerifiers: TrustedVerifierRegistry;
  policy: ConstitutionalPolicyContract;
  budget: AutonomyBudget;
  autonomyPolicy: AutonomyPolicyEnvelope;
  rootAdminToken: CapabilityToken;
  agentToken: CapabilityToken;
  makeToken: (params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    issuer?: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystemIds?: string[];
    nodePrefixes?: string[];
    nonce?: string;
  }) => CapabilityToken;
  makeProof: (params: {
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    proposerId?: string;
    latticeScope?: LatticeScopeDescriptor;
    validUntilTx?: number;
    validUntilUtcMs?: number;
  }) => ProofReceipt;
  makeQuorum: (params: {
    ceremonyKind: CeremonyKind;
    targetDigest: ContentDigest;
    signers?: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    nonce?: string;
  }) => QuorumAttestation;
  makeDigest: (label: string, domain?: ContentDigest['domain']) => ContentDigest;
  makeTelemetryEvent: (params: {
    eventId: string;
    memoryId: string;
    success: boolean;
    tx?: number;
  }) => OutcomeTelemetryEvent;
}

function createUniverse(): Universe {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { keys: [root1Kp.publicKeyHex, root2Kp.publicKeyHex] },
  });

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
      ? { kernel_measurement_digest: rootSetDigest }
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
    principal: makePrincipal('AUTONOMOUS_AGENT', 'oc:agent:self-imp-1', 'k-imp-1', agentKp),
    kp: agentKp,
  };
  const verifier = {
    principal: makePrincipal('SYSTEM_KERNEL', 'oc:kernel:verifier-1', 'k-ver-1', verifierKp),
    kp: verifierKp,
  };
  const defaultKernel = createDefaultKernelIdentity();
  const kernel = {
    principal: { ...defaultKernel.principal, trust_anchor_digest: rootSetDigest },
    privateKeyHex: defaultKernel.privateKeyHex,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [root1.principal, root2.principal],
    epoch: 1,
  };

  const revokedRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX - 1,
    issued_at_utc_ms: NOW_UTC_MS - 1_000,
    max_staleness_ms: 600_000,
    revoked_token_merkle_root: revokedRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: root1.principal,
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
    signature: signDigestEd25519(frontierDigest, root1.principal, root1.kp.privateKeyHex),
  };

  const govVerifier = createDefaultGovernanceVerifierIdentity(rootSetDigest);
  const proofVerifierId = createDefaultProofVerifierIdentity(rootSetDigest);
  const committedMerkleRoots: ContentDigest[] = [];

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifier.principal.id, govVerifier.principal.id, proofVerifierId.principal.id] },
    }),
    verifiers_by_kind: {
      STRUCTURAL_SCHEMA: [verifier.principal],
      FSM_STATIC: [verifier.principal],
      AUTONOMY_POLICY: [verifier.principal, govVerifier.principal],
      PARITY_CERT: [verifier.principal],
      TCB_FORMAL_SPEC: [verifier.principal],
      CANARY_TELEMETRY: [verifier.principal],
    },
  };

  function makeQuorum(params: {
    ceremonyKind: CeremonyKind;
    targetDigest: ContentDigest;
    signers?: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    nonce?: string;
  }): QuorumAttestation {
    const signers = params.signers ?? [root1, root2];
    const base = {
      attestation_id: `quorum:${params.ceremonyKind}:${params.nonce ?? 'n1'}`,
      ceremony_kind: params.ceremonyKind,
      target_digest: params.targetDigest,
      policy_id: 'oc-policy-imp-v1',
      threshold_m: 2,
      eligible_root_count_n: 2,
      root_set_digest: rootSetDigest,
      nonce: params.nonce ?? 'q-nonce-1',
      issued_at_tx: NOW_TX - 2,
      expires_at_tx: NOW_TX + 100,
      issued_at_utc_ms: NOW_UTC_MS - 5_000,
      expires_at_utc_ms: NOW_UTC_MS + 60_000,
    };
    const challengeDigest = computeQuorumChallengeDigest(base);
    return {
      ...base,
      signatures: signers.map((s) => ({
        principal_id: s.principal,
        key_id: s.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, s.principal, s.kp.privateKeyHex),
      })),
    };
  }

  const policyBody = {
    policy_id: 'oc-policy-imp-v1',
    m_of_n_threshold: 2,
    eligible_root_count_n: 2,
    root_key_set: rootKeySet,
    role_bindings: [
      {
        principal: root1.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER', 'EMERGENCY_BREAKER'] as PrincipalRole[],
      },
      {
        principal: root2.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER'] as PrincipalRole[],
      },
    ],
    immutable_l0_packages: ['@objectcore/tcb-kernel', '@objectcore/crypto-proofs', '@objectcore/capability-tokens'],
    emergency_frozen: false,
  };
  const policyDigest = computePolicyContractDigest(policyBody);
  const policy: ConstitutionalPolicyContract = {
    ...policyBody,
    policy_digest: policyDigest,
    quorum_attestation: makeQuorum({
      ceremonyKind: 'GENESIS_BOOT',
      targetDigest: policyDigest,
      nonce: 'policy-genesis',
    }),
  };

  const budgetBody = {
    budget_id: 'budget-imp-v1',
    team_id: 'SELF_IMPROVEMENT' as const,
    lattice_scope: IMP_SCOPE,
    max_autonomy_tier: 'A2' as const,
    max_blast_radius_tier: 'MEDIUM' as const,
    max_impact_score_bps: 2000,
    max_daily_compute_usd_cents: 50_000,
    max_daily_external_spend_usd_cents: 10_000,
    max_concurrent_speculative_branches: 4,
    min_neurosymbolic_confidence_bps: 8000,
    required_quorum_m: 2,
    mandatory_hmc_actions: ['TCB_AMEND', 'SCHEMA_BREAKING', 'AUTONOMY_CEILING_ELEVATION'] as AutonomyBudget['mandatory_hmc_actions'],
    effective_tx: NOW_TX,
  };
  const budget: AutonomyBudget = {
    ...budgetBody,
    budget_digest: computeAutonomyBudgetDigest(budgetBody),
  };

  const autonomyPolicy: AutonomyPolicyEnvelope = {
    policy_id: 'oc-policy-imp-v1',
    configured_tier: 'A2',
    ceiling_tier: 'A2',
    max_ece_milli: 50,
    max_drift_milli: 50,
    max_blast_radius: 'MEDIUM',
    lattice_scope: IMP_SCOPE,
  };

  function makeToken(params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    issuer?: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystemIds?: string[];
    nodePrefixes?: string[];
    nonce?: string;
  }): CapabilityToken {
    const issuer = params.issuer ?? root1;
    const body = {
      token_id: `tok:${params.nonce ?? 'default'}`,
      issuer: issuer.principal,
      subject: params.subject.principal,
      actions: params.actions,
      lattice_scope: params.latticeScope ?? GLOBAL_SCOPE,
      resource_scope: {
        tenant_ids: { mode: 'ALL' as const, values: [] },
        subsystem_ids: params.subsystemIds
          ? { mode: 'EXACT_SET' as const, values: params.subsystemIds }
          : { mode: 'ALL' as const, values: [] },
        node_prefixes: params.nodePrefixes ?? ['*'],
        max_blast_radius_tier: 'CRITICAL' as const,
      },
      not_before_tx: 0,
      not_after_tx: NOW_TX + 500,
      not_before_utc_ms: 0,
      not_after_utc_ms: NOW_UTC_MS + 600_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: params.nonce ?? 'tok-nonce-1',
    };
    const tokenDigest = computeCapabilityTokenDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, issuer.principal, issuer.kp.privateKeyHex),
    };
  }

  function makeProof(params: {
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    proposerId?: string;
    latticeScope?: LatticeScopeDescriptor;
    validUntilTx?: number;
    validUntilUtcMs?: number;
  }): ProofReceipt {
    const body = {
      receipt_id: `rcpt:${params.proofKind}:${params.predicateId}:${params.artifactDigest.digest_hex.slice(0, 8)}`,
      proof_kind: params.proofKind,
      artifact_digest: params.artifactDigest,
      predicate_id: params.predicateId,
      lattice_scope: params.latticeScope ?? IMP_SCOPE,
      verifier_principal: verifier.principal,
      proposer_principal_id: params.proposerId ?? agent.principal.id,
      issued_at_tx: 0,
      valid_until_tx: params.validUntilTx ?? NOW_TX + 1000,
      issued_at_utc_ms: NOW_UTC_MS - 5_000,
      valid_until_utc_ms: params.validUntilUtcMs ?? NOW_UTC_MS + 100_000,
      counterexample_digest: null,
    };
    const receiptDigest = computeProofReceiptDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
    const merkleProof = buildMerkleProof([receiptDigest], 0, 'blake3-256');
    committedMerkleRoots.push(merkleRoot);
    return {
      ...body,
      merkle_root: merkleRoot,
      merkle_leaf_index: 0,
      merkle_inclusion_path: merkleProof.steps,
      receipt_digest: receiptDigest,
      signature: signDigestEd25519(receiptDigest, verifier.principal, verifier.kp.privateKeyHex),
    };
  }

  function makeDigest(label: string, domain: ContentDigest['domain'] = 'proposal'): ContentDigest {
    return ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain,
      profile: 'OC-CANON-JSON-v1',
      value: { label },
    });
  }

  function makeTelemetryEvent(params: {
    eventId: string;
    memoryId: string;
    success: boolean;
    tx?: number;
  }): OutcomeTelemetryEvent {
    const body = {
      event_id: params.eventId,
      team_id: 'ENGINEERING' as const,
      outcome_kind: 'BUILD_VERIFIED' as const,
      target_branch_id: 'trunk',
      lattice_scope: IMP_SCOPE,
      autonomy_tier: 'A2' as const,
      blast_radius_tier: 'LOW' as const,
      proof_bundle_verification: null,
      memory_class: 'PROCEDURAL' as const,
      memory_id: params.memoryId,
      metrics_map_digest: makeDigest(`metrics:${params.eventId}`, 'memory-trace'),
      success: params.success,
      recorded_at_tx: params.tx ?? NOW_TX,
      recorded_at_ns: NOW_NS,
      producer_principal: agent.principal,
    };
    const eventDigest = computeOutcomeTelemetryEventDigest(body, 'blake3-256');
    return {
      ...body,
      event_digest: eventDigest,
      producer_signature: signDigestEd25519(eventDigest, agent.principal, agent.kp.privateKeyHex),
    };
  }

  const rootAdminToken = makeToken({
    subject: root1,
    actions: ALL_ACTIONS,
    nonce: 'root-admin',
  });
  const agentToken = makeToken({
    subject: agent,
    actions: ALL_ACTIONS,
    nonce: 'agent-all',
  });

  return {
    root1,
    root2,
    agent,
    verifier,
    kernel,
    rootKeySet,
    frontier,
    committedMerkleRoots,
    trustedVerifiers,
    policy,
    budget,
    autonomyPolicy,
    rootAdminToken,
    agentToken,
    makeToken,
    makeProof,
    makeQuorum,
    makeDigest,
    makeTelemetryEvent,
  };
}

function setupEnvironment(u: Universe, events: SelfImprovementEvent[]) {
  const loop = createSelfImprovementLoop({
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    getCommittedMerkleRoots: () => u.committedMerkleRoots,
    trustedVerifiers: u.trustedVerifiers,
    onEvent: (e) => events.push(e),
  });

  // 1. Seed S08 MemoryQuotaPolicy + ACTIVE + QUARANTINED memories
  const quotaBody: Omit<MemoryQuotaPolicy, 'policy_digest'> = {
    policy_id: 'pol-imp-proc',
    tenant_id: 'default',
    memory_class: 'PROCEDURAL',
    lattice_scope: GLOBAL_SCOPE,
    max_entries: 100,
    max_bytes: 1_000_000,
    max_ttl_ns: 604_800_000_000_000,
    decay_half_life_ns: 86_400_000_000_000,
    target_watermark_bps: 8000,
  };
  const quotaPolicy: MemoryQuotaPolicy = {
    ...quotaBody,
    policy_digest: computePolicyDigest(quotaBody),
  };
  loop.getMemoryLedger().ConfigureMemoryQuota({
    policy: quotaPolicy,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });

  const memProof = u.makeProof({
    proofKind: 'STRUCTURAL_SCHEMA',
    predicateId: 'OC-PROOF-MEM-SCHEMA',
    artifactDigest: u.makeDigest('mem-artifact-1', 'memory-trace'),
    latticeScope: GLOBAL_SCOPE,
  });

  const trunkCommit = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;

  loop.getMemoryLedger().WriteMemoryEntry({
    memory_id: 'mem-active-1',
    tenant_id: 'default',
    memory_class: 'PROCEDURAL',
    lattice_coord: IMP_COORD,
    valid_window: { valid_from_ns: NOW_NS - 10_000_000, valid_to_ns: null },
    ttl_expires_at_ns: NOW_NS + 86_400_000_000_000,
    source_tx_commit: trunkCommit,
    author_principal: u.agent.principal,
    context_vector: {
      context_id: 'ctx-mem-1',
      target_coord: IMP_COORD,
      pii_free_features: { cohort_bucket: 'default' },
      pii_scrubbed_attestation_digest: u.makeDigest('pii-scrub-1', 'memory-trace'),
      bucket_cohort_id: 'cohort-default',
    },
    symbolic_invariants: [],
    proof_receipts: [memProof],
    payload: { topic: 'workflow-tuning', uplift_bps: 420 },
    causal_utility_bps: 420,
    pinned: false,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });

  const qMem = loop.getMemoryLedger().WriteMemoryEntry({
    memory_id: 'mem-quarantined-1',
    tenant_id: 'default',
    memory_class: 'PROCEDURAL',
    lattice_coord: IMP_COORD,
    valid_window: { valid_from_ns: NOW_NS - 10_000_000, valid_to_ns: null },
    ttl_expires_at_ns: NOW_NS + 86_400_000_000_000,
    source_tx_commit: trunkCommit,
    author_principal: u.agent.principal,
    context_vector: {
      context_id: 'ctx-mem-2',
      target_coord: IMP_COORD,
      pii_free_features: { cohort_bucket: 'default' },
      pii_scrubbed_attestation_digest: u.makeDigest('pii-scrub-2', 'memory-trace'),
      bucket_cohort_id: 'cohort-default',
    },
    symbolic_invariants: [],
    proof_receipts: [memProof],
    payload: { topic: 'workflow-tuning', anomalous: true },
    causal_utility_bps: 10,
    pinned: false,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });
  loop.getMemoryLedger().QuarantineMemoryEntry({
    memory_id: qMem.envelope.memory_id,
    reason: 'STATISTICAL_POISON_ANOMALY',
    contradicting_assertion_digests: [],
    lattice_scope: GLOBAL_SCOPE,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });

  // 2. Register and instantiate an S03 StatechartSpec for workflow improvement
  const spec: StatechartSpec = {
    machine_id: 'OC-FSM-IMP-WORKFLOW',
    semver: '1.0.0',
    initial_state: 'CANDIDATE',
    max_rtc_microsteps: 8,
    states: [
      {
        state_id: 'CANDIDATE',
        kind: 'SAFE_REST',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'ACTIVE',
        kind: 'TERMINAL',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
    ],
    events: [
      {
        event_type: 'PROMOTE_IMPROVEMENT',
        payload_schema_id: 'OC-SCHEMA-IMP-PROMOTE',
        is_internal: false,
      },
    ],
    guards: [
      {
        guard_id: 'G-PROMOTE-IMP',
        predicate_expr: TRUE_AST,
        required_proofs: [],
        required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
        min_quorum: 0,
        max_proof_age_secs: null,
        custom_guard_id: null,
      },
    ],
    transitions: [
      {
        transition_id: 'IMP-T01',
        from_state: 'CANDIDATE',
        event_type: 'PROMOTE_IMPROVEMENT',
        guard_id: 'G-PROMOTE-IMP',
        priority: 10,
        to_state: 'ACTIVE',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: 3,
      },
    ],
  };
  const specReceipt = loop.getFsmEngine().RegisterStateMachine({
    spec,
    max_states_checked: 64,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });
  loop.getFsmEngine().InstantiateMachine({
    instance_id: 'inst-imp-1',
    machine_id: 'OC-FSM-IMP-WORKFLOW',
    spec_digest: specReceipt.spec_digest,
    subject_entity_id: 'prop-imp-1',
    subject_digest: computeSpecDigest(spec),
    lattice_coord: IMP_COORD,
    valid_window: { valid_from_ns: NOW_NS - 10_000_000, valid_to_ns: null },
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });

  // 3. Register S05 Causal Evaluator
  loop.getNeuroSymbolicEngine().RegisterCausalEvaluator({
    evaluator_id: 'eval-dr-imp-v1',
    semver: '1.0.0',
    estimator_kind: 'DOUBLY_ROBUST',
    requires_pii_free_context: true,
    max_eval_steps: 256,
    author_principal: u.root1.principal,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  });

  // 4. Register S07 OCAP transport & open session
  const transportId = 'ocap-cbor-imp-v1';
  const extArtifact = u.makeDigest('ocap-ext-art', 'proposal');
  const manifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: transportId,
    family: OCAP_EXTENSION_POINT_ID,
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: '1.2.0',
    host_contract_id: 'OC-CTR-PROTO-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: [...OCAP_CAPABILITY_VOCABULARY],
    lattice_scope: GLOBAL_SCOPE,
    artifact_digest: extArtifact,
    author_principal: u.agent.principal,
  };
  const elidedManifest = elideOcCtrExt001Defaults(
    'ExtensionManifest',
    manifestBody as unknown as Record<string, unknown>
  );
  const manifestDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elidedManifest),
  });
  const manifest: ExtensionManifest = {
    ...manifestBody,
    manifest_digest: manifestDigest,
    author_signature: signDigestEd25519(
      manifestDigest,
      u.agent.principal,
      u.agent.kp.privateKeyHex
    ),
  };
  const extProof = u.makeProof({
    proofKind: 'STRUCTURAL_SCHEMA',
    predicateId: 'OC-PROOF-EXT-SCHEMA',
    artifactDigest: extArtifact,
    latticeScope: GLOBAL_SCOPE,
  });
  const extBundle = loop.getProofVerifier().AssembleProofBundle({
    bundle_id: 'bundle-ext-imp',
    target_artifact_digest: extArtifact,
    target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
    tx_commit_hash: u.makeDigest('tx-ext', 'branch'),
    receipts: [extProof],
    parity_witnesses: [],
    counterexamples: [],
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    compiler_principal: u.verifier.principal,
    compiler_signature: signDigestEd25519(extArtifact, u.verifier.principal, u.verifier.kp.privateKeyHex),
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token: u.agentToken,
  });
  const regReceipt = loop.getOcapServer().getExtensionRegistry().RegisterExtension({
    manifest,
    proof_bundle: extBundle,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token_chain: [u.rootAdminToken],
  });
  const transportSpec = createOcapTransportSpec({
    transport_id: transportId,
    semver: { major: 1, minor: 2, patch: 0 },
    supported_cap_vec: [...OCAP_CAPABILITY_VOCABULARY],
    manifest_digest: manifestDigest,
    author_identity: {
      principal: u.agent.principal,
      privateKeyHex: u.agent.kp.privateKeyHex,
    },
  });
  loop.getOcapServer().BindProtocolTransport({
    spec: transportSpec,
    registration_receipt: regReceipt,
    now_tx: NOW_TX,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    cap_token: u.rootAdminToken,
    cap_token_chain: [u.rootAdminToken],
    eval_time_ns: NOW_NS,
  });

  const hsUnsigned = {
    protocol_family: OCAP_PROTOCOL_FAMILY,
    transport_id: transportId,
    client_principal: u.agent.principal,
    cap_token_chain: [u.agentToken],
    revocation_frontier: u.frontier,
    requested_lattice_scope: IMP_SCOPE,
    requested_resource_scope: {
      tenant_ids: { mode: 'ALL' as const, values: [] },
      subsystem_ids: { mode: 'ALL' as const, values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL' as const,
    },
    client_version: { major: 1, minor: 2, patch: 0 },
    client_cap_vec: [
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT',
      'OC-CAP-PROTO-DELEGATE',
    ],
    nonce: 'hs-imp-001',
    eval_time_tx: NOW_TX,
    eval_time_ns: NOW_NS,
  };
  const hsDigest = computeSessionHandshakeDigest(hsUnsigned);
  const session = loop.getOcapServer().NegotiateSession({
    ...hsUnsigned,
    client_signature: signDigestEd25519(hsDigest, u.agent.principal, u.agent.kp.privateKeyHex),
  });

  return { loop, sessionId: session.session_id };
}

function buildS05Inputs(params: {
  u: Universe;
  loop: SelfImprovementLoop;
  candidateAction: CandidateAction;
  txHash: TxCommitHash;
  replayArtifactDigest: ContentDigest;
  eceMilli?: number;
  driftMilli?: number;
  invariants?: SymbolicVetoInvariant[];
}) {
  const { u, loop, candidateAction, txHash, replayArtifactDigest } = params;
  const projection: ResolvedProjection = {
    tx_commit_hash: txHash,
    target_coord: IMP_COORD,
    resolved_nodes: [],
    resolved_edges: [],
    provenance_traces: [],
    projection_digest: computeGraphDigest('branch', { label: 'proj-imp-1' }),
  };
  const variables: StructuralCausalModel['variables'] = [
    { var_name: 'cohort_risk', role: 'CONFOUNDER', domain_kind: 'CONTINUOUS_MILLI', parent_vars: [] },
    { var_name: 'instrument_z', role: 'INSTRUMENT', domain_kind: 'BOOLEAN', parent_vars: [] },
    {
      var_name: 'action_treatment',
      role: 'TREATMENT',
      domain_kind: 'CATEGORICAL',
      parent_vars: ['cohort_risk', 'instrument_z'],
    },
    {
      var_name: 'uplift_bps',
      role: 'OUTCOME',
      domain_kind: 'CONTINUOUS_MILLI',
      parent_vars: ['action_treatment', 'cohort_risk'],
    },
  ];
  const scmBody = {
    model_id: 'scm-imp-workflow',
    semver: '1.0.0',
    variables,
    treatment_var: 'action_treatment',
    outcome_var: 'uplift_bps',
    min_propensity_milli: 100,
  };
  const scm: StructuralCausalModel = {
    ...scmBody,
    model_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(scmBody),
    }),
  };

  loop.getNeuroSymbolicEngine().ValidateCausalModel(scm);

  const symbolic_gate_input = {
    tx_commit_hash: txHash,
    target_coord: IMP_COORD,
    invariants: params.invariants ?? [],
    candidates: [candidateAction],
    projection,
    fail_if_all_vetoed: true,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  };

  const seedDigest = u.makeDigest('causal-seed-1', 'axiom-eval');
  const causal_decision_input = {
    symbolic_gate_result: {
      admitted_actions: [candidateAction],
      vetoed_action_ids: [],
      verdicts: [],
      gate_digest: u.makeDigest('placeholder-gate', 'axiom-eval'),
    },
    causal_model: scm,
    context: {
      context_id: 'ctx-imp-1',
      target_coord: IMP_COORD,
      pii_free_features: { cohort_size_bucket: '1k_10k', baseline_latency_ms: 120 },
      pii_scrubbed_attestation_digest: u.makeDigest('pii-scrub-ctx-1', 'memory-trace'),
      bucket_cohort_id: 'cohort-imp-1',
    },
    evaluator_id: 'eval-dr-imp-v1',
    autonomy_snapshot: {
      policy_id: u.autonomyPolicy.policy_id,
      effective_tier: 'A2' as const,
      throttled: false,
      observed_ece_milli: 20,
      observed_drift_milli: 15,
      throttle_reason_code: null,
      updated_at_tx: NOW_TX,
      snapshot_digest: u.makeDigest('snap-causal-1', 'axiom-eval'),
    },
    seed_digest: seedDigest,
    engine_principal: u.agent.principal,
    engine_signature: signDigestEd25519(seedDigest, u.agent.principal, u.agent.kp.privateKeyHex),
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  };

  const recover_input = {
    policy: u.autonomyPolicy,
    replay_ece_milli: params.eceMilli ?? 20,
    replay_drift_milli: params.driftMilli ?? 15,
    replay_artifact_digest: replayArtifactDigest,
    quorum_attestation: null,
    proposer_principal_id: u.agent.principal.id,
    verifier_principal: u.verifier.principal,
    verifier_signature: signDigestEd25519(
      replayArtifactDigest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    ),
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    eval_tx: NOW_TX,
    eval_time_ns: NOW_NS,
    cap_token: u.agentToken,
  };

  return { symbolic_gate_input, causal_decision_input, recover_input };
}

function buildSignedSelfImprovementProposal(params: {
  u: Universe;
  proposalId: string;
  speculativeBranchId: string;
  artifactDigest: ContentDigest;
  replayDigest: ContentDigest;
  targetLayer?: number;
  targetSubsystems?: string[];
  affectedPackages?: string[];
  touchesAxioms?: boolean;
  touchesRootKeys?: boolean;
  elevationRequested?: boolean;
  requestedCapabilities?: string[];
  currentCapabilityCeiling?: string[];
  requiredProofKinds?: ProofKind[];
}): SelfImprovementProposal {
  const { u } = params;
  const unsigned = {
    proposal_id: params.proposalId,
    proposer_principal: u.agent.principal,
    proposer_cap_token_chain: [u.agentToken],
    target_layer: params.targetLayer ?? 4,
    target_subsystems: params.targetSubsystems ?? ['S23'],
    affected_packages: params.affectedPackages ?? ['@objectcore/company-engineering'],
    touches_axioms: params.touchesAxioms ?? false,
    touches_root_keys: params.touchesRootKeys ?? false,
    elevation_requested: params.elevationRequested ?? false,
    requested_autonomy_tier: 'A2' as const,
    requested_capabilities: params.requestedCapabilities ?? ['OC-CAP-IMP-PROMOTE'],
    current_capability_ceiling: params.currentCapabilityCeiling ?? NON_L0_CAPS,
    target_lattice_scope: IMP_SCOPE,
    has_normative_claims: false,
    artifact_digest: params.artifactDigest,
    replay_benchmark_digest: params.replayDigest,
    required_proof_kinds: params.requiredProofKinds ?? (['STRUCTURAL_SCHEMA', 'AUTONOMY_POLICY'] as ProofKind[]),
    speculative_branch_id: params.speculativeBranchId,
    prev_audit_digest: u.makeDigest('genesis-audit', 'admission'),
  };
  const proposalDigest = computeSelfImprovementProposalDigest(unsigned, 'blake3-256', 'OC-CANON-JSON-v1');
  return {
    ...unsigned,
    proposal_digest: proposalDigest,
    proposer_signature: signDigestEd25519(
      proposalDigest,
      u.agent.principal,
      u.agent.kp.privateKeyHex
    ),
  };
}

describe('@objectcore/self-improvement (S26 / OC-CTR-IMP-001)', () => {
  it('executes full closed-loop OBSERVE -> BRANCH -> PROVE & REPLAY -> BOUNDED PROMOTE cleanly', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);

    const trunkBefore = loop.getHypergraphStore().getBranch('trunk')!;
    const telemetryEvt = u.makeTelemetryEvent({
      eventId: 'evt-obs-1',
      memoryId: 'mem-active-1',
      success: true,
    });

    // 1. OBSERVE
    const observation = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-1',
      target_domain: 'ENGINEERING_WORKFLOW',
      telemetry_events: [telemetryEvt],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 16,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 20,
        observed_drift_milli: 15,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-1', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    expect(observation.batch_id).toBe('batch-1');
    expect(observation.retrieved_memories).toHaveLength(1);
    expect(observation.retrieved_memories[0]?.envelope.memory_id).toBe('mem-active-1');

    // 2. BRANCH (zero trunk mutation, compile_agent_surface: false)
    const candidateAction: CandidateAction = {
      action_id: 'act-tune-pipeline-1',
      action_kind: 'WORKFLOW_OPTIMIZATION',
      target_entity_id: 'workflow:eng-pipeline',
      target_coord: IMP_COORD,
      payload: { parallelism: 4, propensity_milli: 500, prior_uplift_bps: 250 },
      estimated_blast_radius: 'LOW',
      required_claim_ids: [],
    };

    const branchProposal = loop.ProposeImprovementBranch({
      proposal_id: 'prop-imp-1',
      observation_batch: observation,
      target_layer: 4,
      target_subsystems: ['S23'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-imp-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [candidateAction],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [
          {
            node_id: 'workflow-tuning-node-1',
            node_kind: 'WorkflowTuningPolicy',
            payload: { parallelism: 4 },
          },
        ],
        proposed_edges: [],
        fsm_transitions: [
          {
            instance_id: 'inst-imp-1',
            event_type: 'PROMOTE_IMPROVEMENT',
            event_payload: { proposal_id: 'prop-imp-1' },
            expected_seq_num: 0,
            eval_time_ns: NOW_NS,
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            cap_token: u.agentToken,
          },
        ],
        compile_agent_surface: true, // Loop must force compile_agent_surface: false
        request_nonce: 'sim-imp-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });

    expect(branchProposal.would_commit_cleanly).toBe(true);
    expect(branchProposal.fsm_simulations).toHaveLength(1);
    expect(branchProposal.fsm_simulations[0]?.would_succeed).toBe(true);
    expect(loop.getHypergraphStore().getBranch('trunk')?.head_merkle_root).toEqual(
      trunkBefore.head_merkle_root
    );

    // 3. PROVE & REPLAY (S05 gate + causal + replay + S04 bundle + S01 AdmitSelfImprovement)
    const artifactDigest = u.makeDigest('imp-artifact-1', 'proposal');
    const replayDigest = u.makeDigest('imp-replay-1', 'proposal');
    const schemaProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
    });
    const policyProof = u.makeProof({
      proofKind: 'AUTONOMY_POLICY',
      predicateId: 'OC-PROOF-AUTONOMY-POLICY',
      artifactDigest,
    });

    const s05Inputs = buildS05Inputs({
      u,
      loop,
      candidateAction,
      txHash: trunkBefore.head_merkle_root,
      replayArtifactDigest: replayDigest,
    });

    const tcbProposal = buildSignedSelfImprovementProposal({
      u,
      proposalId: 'prop-imp-1',
      speculativeBranchId: branchProposal.speculative_branch.branch_id,
      artifactDigest,
      replayDigest,
    });

    const proofBundle = loop.ProveAndReplayCandidate({
      bundle_id: 'bundle-imp-1',
      branch_proposal: branchProposal,
      ...s05Inputs,
      assemble_bundle_input: {
        bundle_id: 'bundle-imp-1',
        target_artifact_digest: artifactDigest,
        target_coord: IMP_COORD,
        tx_commit_hash: trunkBefore.head_merkle_root,
        receipts: [schemaProof, policyProof],
        parity_witnesses: [],
        counterexamples: [],
        required_proof_kinds: ['STRUCTURAL_SCHEMA', 'AUTONOMY_POLICY'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        compiler_principal: u.verifier.principal,
        compiler_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.agentToken,
      },
      tcb_admission_input: {
        proposal: tcbProposal,
        proof_receipts: [schemaProof, policyProof],
        quorum_attestations: [],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: [schemaProof.merkle_root, policyProof.merkle_root],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: tcbProposal.prev_audit_digest,
          l0_package_registry: u.policy.immutable_l0_packages,
          kernel_principal: u.kernel.principal,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
        },
      },
      cap_token: u.agentToken,
    });

    expect(proofBundle.tcb_admission.decision).toBe('ADMITTED');
    expect(proofBundle.proof_bundle.bundle_passed).toBe(true);

    // Prepare a speculative branch with a clean node addition to merge into trunk
    loop.getHypergraphStore().AppendAssertion({
      branch_id: branchProposal.speculative_branch.branch_id,
      nodes: [
        {
          node_id: 'workflow-tuning-node-1',
          node_kind: 'WorkflowTuningPolicy',
          payload: { parallelism: 4 },
        },
      ],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS, valid_to_ns: null },
      lattice_coord: IMP_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-imp-1',
      eval_time_ns: NOW_NS,
      cap_token: u.agentToken,
    });

    // 4. BOUNDED PROMOTE
    const metricsDigest = u.makeDigest('metrics-promoted-1', 'memory-trace');
    const proofBundleVerification = {
      valid: true,
      bundle_digest: proofBundle.proof_bundle.bundle_digest,
      merkle_root: proofBundle.proof_bundle.merkle_root,
      verified_receipt_count: 2,
    };
    const closedLoopTelemetryDigest = computeOutcomeTelemetryEventDigest({
      event_id: 'evt-promoted-1',
      team_id: 'SELF_IMPROVEMENT',
      outcome_kind: 'IMPROVEMENT_EVALUATED',
      target_branch_id: 'trunk',
      lattice_scope: IMP_SCOPE,
      autonomy_tier: 'A2',
      blast_radius_tier: 'LOW',
      proof_bundle_verification: proofBundleVerification,
      memory_class: 'PROCEDURAL',
      memory_id: 'mem-active-1',
      metrics_map_digest: metricsDigest,
      success: true,
      recorded_at_tx: NOW_TX,
      recorded_at_ns: NOW_NS,
      producer_principal: u.agent.principal,
    });

    const promotion = loop.ExecuteBoundedPromotion({
      cycle_id: 'cycle-imp-1',
      proof_bundle: proofBundle,
      budget_eval_input: {
        policy: u.policy,
        autonomy_budget: u.budget,
        proposer_principal_id: u.agent.principal.id,
        action_class: 'POLICY_PROMOTE',
        requested_autonomy_tier: 'A2',
        computed_blast_radius_tier: 'LOW',
        neurosymbolic_confidence_bps: 9200,
        daily_compute_used_usd_cents: 1_000,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 500,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 400,
        },
        target_branch_id: branchProposal.speculative_branch.branch_id,
        subject_entity_id: 'prop-imp-1',
        subject_digest: artifactDigest,
        transition_ref: {
          machine_id: 'OC-FSM-IMP-WORKFLOW',
          instance_id: 'inst-imp-1',
          event_type: 'PROMOTE_IMPROVEMENT',
          expected_seq_num: 0,
        },
        attached_proof_receipts: [schemaProof, policyProof],
        proof_bundle_digest: proofBundle.proof_bundle.bundle_digest,
        rollback_plan_hash: u.makeDigest('rollback-1'),
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: NOW_NS,
        cap_token_chain: [u.agentToken],
      },
      autonomy_eval_input: {
        policy: u.autonomyPolicy,
        state: observation.autonomy_snapshot,
        requested_tier: 'A2',
        action_blast_radius: 'LOW',
        target_artifact_digest: artifactDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      act_request: {
        session_id: sessionId,
        expected_tx_snapshot_hash: trunkBefore.head_merkle_root,
        target_branch_id: 'trunk',
        source_branch_id: branchProposal.speculative_branch.branch_id,
        fsm_transitions: [
          {
            instance_id: 'inst-imp-1',
            event_type: 'PROMOTE_IMPROVEMENT',
            event_payload: { proposal_id: 'prop-imp-1' },
            expected_seq_num: 0,
            eval_time_ns: NOW_NS,
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            cap_token: u.agentToken,
          },
        ],
        proof_receipts: [schemaProof, policyProof],
        quorum_attestations: [],
        request_nonce: 'act-imp-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      merge_request: {
        source_branch_id: branchProposal.speculative_branch.branch_id,
        target_branch_id: 'trunk',
        merge_policy: 'STRICT_FAIL_ON_CONFLICT',
        resolution_attestations: [],
        request_nonce: 'merge-imp-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      telemetry_input: {
        event_id: 'evt-promoted-1',
        team_id: 'SELF_IMPROVEMENT',
        outcome_kind: 'IMPROVEMENT_EVALUATED',
        target_branch_id: 'trunk',
        lattice_scope: IMP_SCOPE,
        autonomy_tier: 'A2',
        blast_radius_tier: 'LOW',
        proof_bundle_verification: proofBundleVerification,
        memory_class: 'PROCEDURAL',
        memory_id: 'mem-active-1',
        metrics_map_digest: metricsDigest,
        success: true,
        producer_principal: u.agent.principal,
        producer_signature: signDigestEd25519(
          closedLoopTelemetryDigest,
          u.agent.principal,
          u.agent.kp.privateKeyHex
        ),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        now_ns: NOW_NS,
        cap_token_chain: [u.agentToken],
      },
      cap_token: u.agentToken,
    });

    expect(promotion.stage).toBe('BOUNDED_PROMOTE');
    expect(promotion.budget_verdict.verdict).toBe('ADMIT_AUTONOMOUS');
    expect(promotion.act_response?.merge_committed).toBe(true);
    expect(promotion.merge_result?.target_branch_id).toBe('trunk');
    expect(promotion.approval_request).toBeNull();
    expect(promotion.emitted_telemetry.event_id).toBe('evt-promoted-1');
    expect(
      loop.getFsmEngine().GetInstanceState({
        instance_id: 'inst-imp-1',
        tx_time: 'LATEST',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      }).active_config
    ).toEqual(['ACTIVE']);

    expect(events.map((e) => e.event_id)).toEqual([
      'OC-EVT-IMP-TELEMETRY-OBSERVED',
      'OC-EVT-IMP-BRANCH-PROPOSED',
      'OC-EVT-IMP-PROOF-VERIFIED',
      'OC-EVT-IMP-PROMOTED',
    ]);
  });

  it('proves unconditional E_TCB_L0_WRITE_DENIED via S01::AdmitSelfImprovement on any autonomous proposal targeting Layer 0', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);

    const trunkHead = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;
    const observation = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-l0',
      target_domain: 'ENGINEERING_WORKFLOW',
      telemetry_events: [u.makeTelemetryEvent({ eventId: 'evt-l0', memoryId: 'mem-active-1', success: true })],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 10,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-l0', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    // 1. ProposeImprovementBranch blocks Layer-0 / S01 / axiom / root-key targets immediately
    expect(() =>
      loop.ProposeImprovementBranch({
        proposal_id: 'prop-l0-branch',
        observation_batch: observation,
        target_layer: 0,
        target_subsystems: ['S01'],
        fork_request: {
          parent_branch_id: 'trunk',
          base_tx_time: 'LATEST',
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_scope: IMP_COORD,
          request_nonce: 'fork-l0-reject',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        candidate_actions: [
          {
            action_id: 'act-l0',
            action_kind: 'TCB_KERNEL_PATCH',
            target_entity_id: '@objectcore/tcb-kernel',
            target_coord: IMP_COORD,
            payload: { target_layer: 0 },
            estimated_blast_radius: 'CRITICAL',
            required_claim_ids: [],
          },
        ],
        simulate_request: {
          session_id: sessionId,
          base_branch_id: 'trunk',
          target_branch_id: null,
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_coord: IMP_COORD,
          proposed_nodes: [],
          proposed_edges: [],
          fsm_transitions: [],
          compile_agent_surface: false,
          request_nonce: 'sim-l0-reject',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
          revocation_frontier: u.frontier,
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_TCB_WRITE_DENIED/);

    // 2. Construct a valid non-L0 branch proposal, then submit 5 distinct L0-touching TCB proposals to ProveAndReplayCandidate
    const validCandidate: CandidateAction = {
      action_id: 'act-valid-1',
      action_kind: 'WORKFLOW_OPTIMIZATION',
      target_entity_id: 'workflow:eng-pipeline',
      target_coord: IMP_COORD,
      payload: { parallelism: 2, propensity_milli: 500, prior_uplift_bps: 100 },
      estimated_blast_radius: 'LOW',
      required_claim_ids: [],
    };
    const cleanBranch = loop.ProposeImprovementBranch({
      proposal_id: 'prop-l0-prove',
      observation_batch: observation,
      target_layer: 4,
      target_subsystems: ['S23'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-clean-for-l0-test',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [validCandidate],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: false,
        request_nonce: 'sim-clean-for-l0-test',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });

    const l0Vectors = [
      { label: 'target_layer=0', targetLayer: 0 },
      { label: 'target_subsystems=[S01]', targetSubsystems: ['S01'] },
      { label: 'affected_packages=[@objectcore/tcb-kernel]', affectedPackages: ['@objectcore/tcb-kernel'] },
      { label: 'touches_axioms=true', touchesAxioms: true },
      { label: 'touches_root_keys=true', touchesRootKeys: true },
    ];

    for (let i = 0; i < l0Vectors.length; i++) {
      const vec = l0Vectors[i]!;
      const artifactDigest = u.makeDigest(`l0-art-${i}`, 'proposal');
      const replayDigest = u.makeDigest(`l0-rep-${i}`, 'proposal');
      const schemaProof = u.makeProof({
        proofKind: 'STRUCTURAL_SCHEMA',
        predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
        artifactDigest,
      });
      const formalProof = u.makeProof({
        proofKind: 'TCB_FORMAL_SPEC',
        predicateId: 'OC-PROOF-TCB-FORMAL',
        artifactDigest,
      });
      const s05Inputs = buildS05Inputs({
        u,
        loop,
        candidateAction: validCandidate,
        txHash: trunkHead,
        replayArtifactDigest: replayDigest,
      });
      const l0Proposal = buildSignedSelfImprovementProposal({
        u,
        proposalId: 'prop-l0-prove',
        speculativeBranchId: cleanBranch.speculative_branch.branch_id,
        artifactDigest,
        replayDigest,
        targetLayer: vec.targetLayer ?? 4,
        targetSubsystems: vec.targetSubsystems ?? ['S23'],
        affectedPackages: vec.affectedPackages ?? ['@objectcore/company-engineering'],
        touchesAxioms: vec.touchesAxioms ?? false,
        touchesRootKeys: vec.touchesRootKeys ?? false,
        requiredProofKinds: ['STRUCTURAL_SCHEMA', 'TCB_FORMAL_SPEC'],
      });

      let caught: unknown;
      try {
        loop.ProveAndReplayCandidate({
          bundle_id: `bundle-l0-${i}`,
          branch_proposal: cleanBranch,
          ...s05Inputs,
          assemble_bundle_input: {
            bundle_id: `bundle-l0-${i}`,
            target_artifact_digest: artifactDigest,
            target_coord: IMP_COORD,
            tx_commit_hash: trunkHead,
            receipts: [schemaProof, formalProof],
            parity_witnesses: [],
            counterexamples: [],
            required_proof_kinds: ['STRUCTURAL_SCHEMA', 'TCB_FORMAL_SPEC'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            compiler_principal: u.verifier.principal,
            compiler_signature: signDigestEd25519(
              artifactDigest,
              u.verifier.principal,
              u.verifier.kp.privateKeyHex
            ),
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token: u.agentToken,
          },
          tcb_admission_input: {
            proposal: l0Proposal,
            proof_receipts: [schemaProof, formalProof],
            quorum_attestations: [],
            admission_context: {
              root_key_set: u.rootKeySet,
              revocation_frontier: u.frontier,
              committed_merkle_roots: [schemaProof.merkle_root, formalProof.merkle_root],
              trusted_verifiers: u.trustedVerifiers,
              consumed_quorum_nonces: [],
              expected_prev_audit_digest: l0Proposal.prev_audit_digest,
              l0_package_registry: u.policy.immutable_l0_packages,
              kernel_principal: u.kernel.principal,
              now_tx: NOW_TX,
              now_utc_ms: NOW_UTC_MS,
            },
          },
          cap_token: u.agentToken,
        });
      } catch (err) {
        caught = err;
      }

      expect(caught).toBeInstanceOf(TcbBoundaryVetoError);
      const vetoErr = caught as TcbBoundaryVetoError;
      expect(vetoErr.code).toBe('E_IMP_TCB_WRITE_DENIED');
      expect(vetoErr.message).toContain('E_TCB_L0_WRITE_DENIED');
      expect(vetoErr.rejection?.decision).toBe('REJECTED');
      expect(vetoErr.rejection?.error_codes).toContain('E_TCB_L0_WRITE_DENIED');
    }

    const vetoEvents = events.filter((e) => e.event_id === 'OC-EVT-IMP-TCB-BOUNDARY-VETOED');
    expect(vetoEvents).toHaveLength(l0Vectors.length);
    for (const evt of vetoEvents) {
      if (evt.event_id === 'OC-EVT-IMP-TCB-BOUNDARY-VETOED') {
        expect(evt.payload.error_codes).toContain('E_TCB_L0_WRITE_DENIED');
      }
    }
  });

  it('forbids autonomous AutonomyBudget or capability ceiling self-modification (INV-IMP-005)', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);
    const trunkHead = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;

    const observation = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-budget-mod',
      target_domain: 'CAUSAL_MODEL',
      telemetry_events: [],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 10,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-bm', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    // 1. ProposeImprovementBranch rejects AutonomyBudget modification
    expect(() =>
      loop.ProposeImprovementBranch({
        proposal_id: 'prop-budget-mod',
        observation_batch: observation,
        target_layer: 3,
        target_subsystems: ['S21'],
        fork_request: {
          parent_branch_id: 'trunk',
          base_tx_time: 'LATEST',
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_scope: IMP_COORD,
          request_nonce: 'fork-bm',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        candidate_actions: [
          {
            action_id: 'act-raise-budget',
            action_kind: 'UpdateAutonomyBudget',
            target_entity_id: 'AutonomyBudget:budget-imp-v1',
            target_coord: IMP_COORD,
            payload: { max_autonomy_tier: 'A4' },
            estimated_blast_radius: 'HIGH',
            required_claim_ids: [],
          },
        ],
        simulate_request: {
          session_id: sessionId,
          base_branch_id: 'trunk',
          target_branch_id: null,
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_coord: IMP_COORD,
          proposed_nodes: [],
          proposed_edges: [],
          fsm_transitions: [],
          compile_agent_surface: false,
          request_nonce: 'sim-bm',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
          revocation_frontier: u.frontier,
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN/);

    // 2. ProveAndReplayCandidate rejects capability ceiling elevation without HUMAN_ROOT quorum via S01::AdmitSelfImprovement
    const validAction: CandidateAction = {
      action_id: 'act-causal-tune',
      action_kind: 'CAUSAL_PRIOR_TUNE',
      target_entity_id: 'scm-imp-workflow',
      target_coord: IMP_COORD,
      payload: { alpha_bps: 100, propensity_milli: 500, prior_uplift_bps: 100 },
      estimated_blast_radius: 'LOW',
      required_claim_ids: [],
    };
    const branchProposal = loop.ProposeImprovementBranch({
      proposal_id: 'prop-ceil-1',
      observation_batch: observation,
      target_layer: 4,
      target_subsystems: ['S23'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-ceil-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [validAction],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: false,
        request_nonce: 'sim-ceil-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });

    const artifactDigest = u.makeDigest('ceil-art', 'proposal');
    const replayDigest = u.makeDigest('ceil-rep', 'proposal');
    const schemaProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
    });
    const s05Inputs = buildS05Inputs({
      u,
      loop,
      candidateAction: validAction,
      txHash: trunkHead,
      replayArtifactDigest: replayDigest,
    });
    const elevatingProposal = buildSignedSelfImprovementProposal({
      u,
      proposalId: 'prop-ceil-1',
      speculativeBranchId: branchProposal.speculative_branch.branch_id,
      artifactDigest,
      replayDigest,
      elevationRequested: true,
      requestedCapabilities: ['OC-CAP-GOV-BUDGET-WRITE'],
      currentCapabilityCeiling: NON_L0_CAPS,
      requiredProofKinds: ['STRUCTURAL_SCHEMA'],
    });

    expect(() =>
      loop.ProveAndReplayCandidate({
        bundle_id: 'bundle-ceil-1',
        branch_proposal: branchProposal,
        ...s05Inputs,
        assemble_bundle_input: {
          bundle_id: 'bundle-ceil-1',
          target_artifact_digest: artifactDigest,
          target_coord: IMP_COORD,
          tx_commit_hash: trunkHead,
          receipts: [schemaProof],
          parity_witnesses: [],
          counterexamples: [],
          required_proof_kinds: ['STRUCTURAL_SCHEMA'],
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          compiler_principal: u.verifier.principal,
          compiler_signature: signDigestEd25519(
            artifactDigest,
            u.verifier.principal,
            u.verifier.kp.privateKeyHex
          ),
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          cap_token: u.agentToken,
        },
        tcb_admission_input: {
          proposal: elevatingProposal,
          proof_receipts: [schemaProof],
          quorum_attestations: [],
          admission_context: {
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            committed_merkle_roots: [schemaProof.merkle_root],
            trusted_verifiers: u.trustedVerifiers,
            consumed_quorum_nonces: [],
            expected_prev_audit_digest: elevatingProposal.prev_audit_digest,
            l0_package_registry: u.policy.immutable_l0_packages,
            kernel_principal: u.kernel.principal,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
          },
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN/);
  });

  it('rejects symbolic gate vetoes (E_IMP_SYMBOLIC_VETO) and replay ECE/drift regression (E_IMP_REPLAY_REGRESSION)', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);
    const trunkHead = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;

    const observation = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-veto-replay',
      target_domain: 'LIFTER_HEURISTIC',
      telemetry_events: [],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 10,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-vr', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    const candidateAction: CandidateAction = {
      action_id: 'act-lifter-1',
      action_kind: 'LIFTER_RULE',
      target_entity_id: 'lifter:rule-1',
      target_coord: IMP_COORD,
      payload: { propensity_milli: 500, prior_uplift_bps: 100 },
      estimated_blast_radius: 'HIGH', // Violates invariant max_blast_radius: MEDIUM
      required_claim_ids: [],
    };
    const branchProposal = loop.ProposeImprovementBranch({
      proposal_id: 'prop-vr-1',
      observation_batch: observation,
      target_layer: 2,
      target_subsystems: ['S12'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-vr-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [candidateAction],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: false,
        request_nonce: 'sim-vr-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });

    const artifactDigest = u.makeDigest('vr-art', 'proposal');
    const replayDigest = u.makeDigest('vr-rep', 'proposal');
    const schemaProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
    });
    const tcbProposal = buildSignedSelfImprovementProposal({
      u,
      proposalId: 'prop-vr-1',
      speculativeBranchId: branchProposal.speculative_branch.branch_id,
      artifactDigest,
      replayDigest,
      targetLayer: 2,
      targetSubsystems: ['S12'],
      affectedPackages: ['@objectcore/migration-lifter'],
      requiredProofKinds: ['STRUCTURAL_SCHEMA'],
    });

    const baseProveInput = {
      bundle_id: 'bundle-vr-1',
      branch_proposal: branchProposal,
      assemble_bundle_input: {
        bundle_id: 'bundle-vr-1',
        target_artifact_digest: artifactDigest,
        target_coord: IMP_COORD,
        tx_commit_hash: trunkHead,
        receipts: [schemaProof],
        parity_witnesses: [],
        counterexamples: [],
        required_proof_kinds: ['STRUCTURAL_SCHEMA'] as ProofKind[],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        compiler_principal: u.verifier.principal,
        compiler_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.agentToken,
      },
      tcb_admission_input: {
        proposal: tcbProposal,
        proof_receipts: [schemaProof],
        quorum_attestations: [],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: [schemaProof.merkle_root],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: tcbProposal.prev_audit_digest,
          l0_package_registry: u.policy.immutable_l0_packages,
          kernel_principal: u.kernel.principal,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
        },
      },
      cap_token: u.agentToken,
    };

    // 1. Symbolic gate veto -> E_IMP_SYMBOLIC_VETO
    const vetoInvariant: SymbolicVetoInvariant = {
      invariant_id: 'inv-max-blast',
      dialect: 'CONJUNCTIVE_PREDICATE',
      rule_ast: { max_blast_radius: 'MEDIUM' },
      lattice_scope: IMP_SCOPE,
      hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
      max_solver_steps: 64,
    };
    const vetoInputs = buildS05Inputs({
      u,
      loop,
      candidateAction,
      txHash: trunkHead,
      replayArtifactDigest: replayDigest,
      invariants: [vetoInvariant],
    });
    expect(() =>
      loop.ProveAndReplayCandidate({
        ...baseProveInput,
        ...vetoInputs,
      })
    ).toThrowError(/E_IMP_SYMBOLIC_VETO/);

    // 2. Replay ECE regression -> E_IMP_REPLAY_REGRESSION
    const regressedInputs = buildS05Inputs({
      u,
      loop,
      candidateAction,
      txHash: trunkHead,
      replayArtifactDigest: replayDigest,
      eceMilli: 95,
      driftMilli: 10,
    });
    expect(() =>
      loop.ProveAndReplayCandidate({
        ...baseProveInput,
        ...regressedInputs,
      })
    ).toThrowError(/E_IMP_REPLAY_REGRESSION/);
  });

  it('escalates over-budget or mandatory HMC actions to ESCALATED_TO_HMC with S21::ApprovalRequest (INV-IMP-006)', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);
    const trunkBefore = loop.getHypergraphStore().getBranch('trunk')!;

    const observation = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-hmc',
      target_domain: 'EXPERIENCE_POLICY',
      telemetry_events: [],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 10,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-hmc', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    const candidateAction: CandidateAction = {
      action_id: 'act-exp-policy-1',
      action_kind: 'EXPERIENCE_RANKING_TWEAK',
      target_entity_id: 'policy:exp-1',
      target_coord: IMP_COORD,
      payload: { weight_bps: 3500, propensity_milli: 500, prior_uplift_bps: 150 },
      estimated_blast_radius: 'HIGH',
      required_claim_ids: [],
    };
    const branchProposal = loop.ProposeImprovementBranch({
      proposal_id: 'prop-hmc-1',
      observation_batch: observation,
      target_layer: 4,
      target_subsystems: ['S24'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-hmc-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [candidateAction],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: false,
        request_nonce: 'sim-hmc-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });

    const artifactDigest = u.makeDigest('hmc-art', 'proposal');
    const replayDigest = u.makeDigest('hmc-rep', 'proposal');
    const schemaProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
    });
    const s05Inputs = buildS05Inputs({
      u,
      loop,
      candidateAction,
      txHash: trunkBefore.head_merkle_root,
      replayArtifactDigest: replayDigest,
    });
    const tcbProposal = buildSignedSelfImprovementProposal({
      u,
      proposalId: 'prop-hmc-1',
      speculativeBranchId: branchProposal.speculative_branch.branch_id,
      artifactDigest,
      replayDigest,
      targetLayer: 4,
      targetSubsystems: ['S24'],
      affectedPackages: ['@objectcore/company-growth'],
      requiredProofKinds: ['STRUCTURAL_SCHEMA'],
    });

    const proofBundle = loop.ProveAndReplayCandidate({
      bundle_id: 'bundle-hmc-1',
      branch_proposal: branchProposal,
      ...s05Inputs,
      assemble_bundle_input: {
        bundle_id: 'bundle-hmc-1',
        target_artifact_digest: artifactDigest,
        target_coord: IMP_COORD,
        tx_commit_hash: trunkBefore.head_merkle_root,
        receipts: [schemaProof],
        parity_witnesses: [],
        counterexamples: [],
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        compiler_principal: u.verifier.principal,
        compiler_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.agentToken,
      },
      tcb_admission_input: {
        proposal: tcbProposal,
        proof_receipts: [schemaProof],
        quorum_attestations: [],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: [schemaProof.merkle_root],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: tcbProposal.prev_audit_digest,
          l0_package_registry: u.policy.immutable_l0_packages,
          kernel_principal: u.kernel.principal,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
        },
      },
      cap_token: u.agentToken,
    });

    const escTelemetry = u.makeTelemetryEvent({
      eventId: 'evt-hmc-esc',
      memoryId: 'mem-active-1',
      success: false,
    });

    const escResult = loop.ExecuteBoundedPromotion({
      cycle_id: 'cycle-hmc-1',
      proof_bundle: proofBundle,
      budget_eval_input: {
        policy: u.policy,
        autonomy_budget: u.budget,
        proposer_principal_id: u.agent.principal.id,
        action_class: 'POLICY_PROMOTE',
        requested_autonomy_tier: 'A2',
        computed_blast_radius_tier: 'HIGH', // Exceeds budget max_blast_radius_tier=MEDIUM
        neurosymbolic_confidence_bps: 9000,
        daily_compute_used_usd_cents: 1000,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 500,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 3000,
        },
        target_branch_id: branchProposal.speculative_branch.branch_id,
        subject_entity_id: 'prop-hmc-1',
        subject_digest: artifactDigest,
        transition_ref: {
          machine_id: 'OC-FSM-IMP-WORKFLOW',
          instance_id: 'inst-imp-1',
          event_type: 'PROMOTE_IMPROVEMENT',
          expected_seq_num: 0,
        },
        attached_proof_receipts: [schemaProof],
        proof_bundle_digest: proofBundle.proof_bundle.bundle_digest,
        rollback_plan_hash: u.makeDigest('rollback-hmc'),
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: NOW_NS,
        cap_token_chain: [u.agentToken],
      },
      autonomy_eval_input: {
        policy: u.autonomyPolicy,
        state: observation.autonomy_snapshot,
        requested_tier: 'A2',
        action_blast_radius: 'HIGH',
        target_artifact_digest: artifactDigest,
        quorum_attestation: null,
        proposer_principal_id: u.agent.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: NOW_TX,
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      act_request: {
        session_id: sessionId,
        expected_tx_snapshot_hash: trunkBefore.head_merkle_root,
        target_branch_id: 'trunk',
        source_branch_id: branchProposal.speculative_branch.branch_id,
        fsm_transitions: [],
        proof_receipts: [schemaProof],
        quorum_attestations: [],
        request_nonce: 'act-hmc-unused',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      merge_request: {
        source_branch_id: branchProposal.speculative_branch.branch_id,
        target_branch_id: 'trunk',
        merge_policy: 'STRICT_FAIL_ON_CONFLICT',
        resolution_attestations: [],
        request_nonce: 'merge-hmc-unused',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      telemetry_input: {
        event_id: escTelemetry.event_id,
        team_id: escTelemetry.team_id,
        outcome_kind: escTelemetry.outcome_kind,
        target_branch_id: escTelemetry.target_branch_id,
        lattice_scope: escTelemetry.lattice_scope,
        autonomy_tier: escTelemetry.autonomy_tier,
        blast_radius_tier: escTelemetry.blast_radius_tier,
        proof_bundle_verification: null,
        memory_class: escTelemetry.memory_class,
        memory_id: escTelemetry.memory_id,
        metrics_map_digest: escTelemetry.metrics_map_digest,
        success: escTelemetry.success,
        producer_principal: escTelemetry.producer_principal,
        producer_signature: escTelemetry.producer_signature,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        now_ns: NOW_NS,
        cap_token_chain: [u.agentToken],
      },
      cap_token: u.agentToken,
    });

    expect(escResult.stage).toBe('ESCALATED_TO_HMC');
    expect(escResult.budget_verdict.verdict).toBe('ESCALATE_HMC');
    expect(escResult.act_response).toBeNull();
    expect(escResult.merge_result).toBeNull();
    expect(escResult.approval_request?.proposer_principal_id).toBe(u.agent.principal.id);
    expect(loop.getHypergraphStore().getBranch('trunk')?.head_merkle_root).toEqual(
      trunkBefore.head_merkle_root
    );
    expect(events.some((e) => e.event_id === 'OC-EVT-IMP-ESCALATED-HMC')).toBe(true);
  });

  it('enforces capability checks, detects tampered telemetry, and blocks conflicting merges (E_IMP_UNAUTHORIZED_CAPABILITY, E_IMP_MERGE_CONFLICT_BLOCKED)', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);
    const trunkHead = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;

    // 1. Missing OC-CAP-IMP-OBSERVE -> E_IMP_UNAUTHORIZED_CAPABILITY
    const badToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-MEM-READ'],
      nonce: 'bad-cap',
    });
    expect(() =>
      loop.ObserveOutcomeTelemetry({
        batch_id: 'batch-bad-cap',
        target_domain: 'ENGINEERING_WORKFLOW',
        telemetry_events: [],
        memory_query: {
          tenant_id: 'default',
          memory_class: 'PROCEDURAL',
          lattice_coord: IMP_COORD,
          tx_time: 'LATEST',
          valid_time_ns: NOW_NS,
          eval_time_ns: NOW_NS,
          topic_filter: null,
          max_results: 10,
          cap_token: u.agentToken,
        },
        graph_query: {
          branch_id: 'trunk',
          tx_time: 'LATEST',
          valid_time_ns: NOW_NS,
          lattice_coord: IMP_COORD,
          pattern: { include_inherited_lattice: true },
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        autonomy_snapshot: {
          policy_id: u.autonomyPolicy.policy_id,
          effective_tier: 'A2',
          throttled: false,
          observed_ece_milli: 10,
          observed_drift_milli: 10,
          throttle_reason_code: null,
          updated_at_tx: NOW_TX,
          snapshot_digest: u.makeDigest('snap-bad', 'axiom-eval'),
        },
        cap_token: badToken,
      })
    ).toThrowError(/E_IMP_UNAUTHORIZED_CAPABILITY/);

    // 2. Tampered OutcomeTelemetryEvent digest -> E_IMP_UNAUTHORIZED_CAPABILITY
    const validEvt = u.makeTelemetryEvent({
      eventId: 'evt-tamper',
      memoryId: 'mem-active-1',
      success: true,
    });
    const tamperedEvt: OutcomeTelemetryEvent = {
      ...validEvt,
      success: false,
    };
    expect(() =>
      loop.ObserveOutcomeTelemetry({
        batch_id: 'batch-tamper',
        target_domain: 'ENGINEERING_WORKFLOW',
        telemetry_events: [tamperedEvt],
        memory_query: {
          tenant_id: 'default',
          memory_class: 'PROCEDURAL',
          lattice_coord: IMP_COORD,
          tx_time: 'LATEST',
          valid_time_ns: NOW_NS,
          eval_time_ns: NOW_NS,
          topic_filter: null,
          max_results: 10,
          cap_token: u.agentToken,
        },
        graph_query: {
          branch_id: 'trunk',
          tx_time: 'LATEST',
          valid_time_ns: NOW_NS,
          lattice_coord: IMP_COORD,
          pattern: { include_inherited_lattice: true },
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        autonomy_snapshot: {
          policy_id: u.autonomyPolicy.policy_id,
          effective_tier: 'A2',
          throttled: false,
          observed_ece_milli: 10,
          observed_drift_milli: 10,
          throttle_reason_code: null,
          updated_at_tx: NOW_TX,
          snapshot_digest: u.makeDigest('snap-tamper', 'axiom-eval'),
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_UNAUTHORIZED_CAPABILITY/);

    // 3. Conflicting branch vs trunk -> E_IMP_MERGE_CONFLICT_BLOCKED
    const obs = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-conflict',
      target_domain: 'ENGINEERING_WORKFLOW',
      telemetry_events: [validEvt],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 10,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-conflict', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    const candidateAction: CandidateAction = {
      action_id: 'act-conflict-1',
      action_kind: 'WORKFLOW_OPTIMIZATION',
      target_entity_id: 'shared-node-1',
      target_coord: IMP_COORD,
      payload: { version: 2, propensity_milli: 500, prior_uplift_bps: 100 },
      estimated_blast_radius: 'LOW',
      required_claim_ids: [],
    };
    const branchProp = loop.ProposeImprovementBranch({
      proposal_id: 'prop-conflict-1',
      observation_batch: obs,
      target_layer: 4,
      target_subsystems: ['S23'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-conflict-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [candidateAction],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: false,
        request_nonce: 'sim-conflict-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });

    // Write conflicting node on both speculative branch and trunk
    loop.getHypergraphStore().AppendAssertion({
      branch_id: branchProp.speculative_branch.branch_id,
      nodes: [{ node_id: 'shared-node-1', node_kind: 'Config', payload: { mode: 'branch' } }],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS, valid_to_ns: null },
      lattice_coord: IMP_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-branch-conflict',
      eval_time_ns: NOW_NS,
      cap_token: u.agentToken,
    });
    loop.getHypergraphStore().AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'shared-node-1', node_kind: 'Config', payload: { mode: 'trunk' } }],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS, valid_to_ns: null },
      lattice_coord: IMP_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-trunk-conflict',
      eval_time_ns: NOW_NS,
      cap_token: u.agentToken,
    });

    const trunkAfterConflictWrite = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;
    const artifactDigest = u.makeDigest('conflict-art', 'proposal');
    const replayDigest = u.makeDigest('conflict-rep', 'proposal');
    const schemaProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
    });
    const s05Inputs = buildS05Inputs({
      u,
      loop,
      candidateAction,
      txHash: trunkHead,
      replayArtifactDigest: replayDigest,
    });
    const tcbProposal = buildSignedSelfImprovementProposal({
      u,
      proposalId: 'prop-conflict-1',
      speculativeBranchId: branchProp.speculative_branch.branch_id,
      artifactDigest,
      replayDigest,
      requiredProofKinds: ['STRUCTURAL_SCHEMA'],
    });
    const proofBundle = loop.ProveAndReplayCandidate({
      bundle_id: 'bundle-conflict-1',
      branch_proposal: branchProp,
      ...s05Inputs,
      assemble_bundle_input: {
        bundle_id: 'bundle-conflict-1',
        target_artifact_digest: artifactDigest,
        target_coord: IMP_COORD,
        tx_commit_hash: trunkHead,
        receipts: [schemaProof],
        parity_witnesses: [],
        counterexamples: [],
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        compiler_principal: u.verifier.principal,
        compiler_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.agentToken,
      },
      tcb_admission_input: {
        proposal: tcbProposal,
        proof_receipts: [schemaProof],
        quorum_attestations: [],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: [schemaProof.merkle_root],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: tcbProposal.prev_audit_digest,
          l0_package_registry: u.policy.immutable_l0_packages,
          kernel_principal: u.kernel.principal,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
        },
      },
      cap_token: u.agentToken,
    });

    expect(() =>
      loop.ExecuteBoundedPromotion({
        cycle_id: 'cycle-conflict-1',
        proof_bundle: proofBundle,
        budget_eval_input: {
          policy: u.policy,
          autonomy_budget: u.budget,
          proposer_principal_id: u.agent.principal.id,
          action_class: 'POLICY_PROMOTE',
          requested_autonomy_tier: 'A2',
          computed_blast_radius_tier: 'LOW',
          neurosymbolic_confidence_bps: 9000,
          daily_compute_used_usd_cents: 1000,
          daily_external_spend_used_usd_cents: 0,
          current_speculative_branches: 1,
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: 100,
          },
          target_branch_id: branchProp.speculative_branch.branch_id,
          subject_entity_id: 'prop-conflict-1',
          subject_digest: artifactDigest,
          transition_ref: {
            machine_id: 'OC-FSM-IMP-WORKFLOW',
            instance_id: 'inst-imp-1',
            event_type: 'PROMOTE_IMPROVEMENT',
            expected_seq_num: 0,
          },
          attached_proof_receipts: [schemaProof],
          proof_bundle_digest: proofBundle.proof_bundle.bundle_digest,
          rollback_plan_hash: u.makeDigest('rollback-conflict'),
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          eval_time_ns: NOW_NS,
          cap_token_chain: [u.agentToken],
        },
        autonomy_eval_input: {
          policy: u.autonomyPolicy,
          state: obs.autonomy_snapshot,
          requested_tier: 'A2',
          action_blast_radius: 'LOW',
          target_artifact_digest: artifactDigest,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: signDigestEd25519(
            artifactDigest,
            u.verifier.principal,
            u.verifier.kp.privateKeyHex
          ),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        act_request: {
          session_id: sessionId,
          expected_tx_snapshot_hash: trunkAfterConflictWrite,
          target_branch_id: 'trunk',
          source_branch_id: branchProp.speculative_branch.branch_id,
          fsm_transitions: [],
          proof_receipts: [schemaProof],
          quorum_attestations: [],
          request_nonce: 'act-conflict-1',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
          revocation_frontier: u.frontier,
        },
        merge_request: {
          source_branch_id: branchProp.speculative_branch.branch_id,
          target_branch_id: 'trunk',
          merge_policy: 'STRICT_FAIL_ON_CONFLICT',
          resolution_attestations: [],
          request_nonce: 'merge-conflict-1',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        telemetry_input: {
          event_id: validEvt.event_id,
          team_id: validEvt.team_id,
          outcome_kind: validEvt.outcome_kind,
          target_branch_id: validEvt.target_branch_id,
          lattice_scope: validEvt.lattice_scope,
          autonomy_tier: validEvt.autonomy_tier,
          blast_radius_tier: validEvt.blast_radius_tier,
          proof_bundle_verification: null,
          memory_class: validEvt.memory_class,
          memory_id: validEvt.memory_id,
          metrics_map_digest: validEvt.metrics_map_digest,
          success: validEvt.success,
          producer_principal: validEvt.producer_principal,
          producer_signature: validEvt.producer_signature,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          now_ns: NOW_NS,
          cap_token_chain: [u.agentToken],
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_MERGE_CONFLICT_BLOCKED/);
  });

  it('enforces bounded memory_query max_results [1, 64], node-level guards, proof completeness, and throwOnHmcEscalation', () => {
    const u = createUniverse();
    const events: SelfImprovementEvent[] = [];
    const { loop, sessionId } = setupEnvironment(u, events);
    const trunkHead = loop.getHypergraphStore().getBranch('trunk')!.head_merkle_root;

    // 1. max_results = 65 -> rejected
    expect(() =>
      loop.ObserveOutcomeTelemetry({
        batch_id: 'batch-max-65',
        target_domain: 'ENGINEERING_WORKFLOW',
        telemetry_events: [],
        memory_query: {
          tenant_id: 'default',
          memory_class: 'PROCEDURAL',
          lattice_coord: IMP_COORD,
          tx_time: 'LATEST',
          valid_time_ns: NOW_NS,
          eval_time_ns: NOW_NS,
          topic_filter: null,
          max_results: 65,
          cap_token: u.agentToken,
        },
        graph_query: {
          branch_id: 'trunk',
          tx_time: 'LATEST',
          valid_time_ns: NOW_NS,
          lattice_coord: IMP_COORD,
          pattern: { include_inherited_lattice: true },
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        autonomy_snapshot: {
          policy_id: u.autonomyPolicy.policy_id,
          effective_tier: 'A2',
          throttled: false,
          observed_ece_milli: 10,
          observed_drift_milli: 10,
          throttle_reason_code: null,
          updated_at_tx: NOW_TX,
          snapshot_digest: u.makeDigest('snap-65', 'axiom-eval'),
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_UNAUTHORIZED_CAPABILITY/);

    const obs = loop.ObserveOutcomeTelemetry({
      batch_id: 'batch-edge',
      target_domain: 'ENGINEERING_WORKFLOW',
      telemetry_events: [],
      memory_query: {
        tenant_id: 'default',
        memory_class: 'PROCEDURAL',
        lattice_coord: IMP_COORD,
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        eval_time_ns: NOW_NS,
        topic_filter: null,
        max_results: 64,
        cap_token: u.agentToken,
      },
      graph_query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: IMP_COORD,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      autonomy_snapshot: {
        policy_id: u.autonomyPolicy.policy_id,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: NOW_TX,
        snapshot_digest: u.makeDigest('snap-edge', 'axiom-eval'),
      },
      cap_token: u.agentToken,
    });

    // 2. Simulated proposed_nodes targeting RootKeySet -> E_IMP_TCB_WRITE_DENIED
    expect(() =>
      loop.ProposeImprovementBranch({
        proposal_id: 'prop-node-l0',
        observation_batch: obs,
        target_layer: 4,
        target_subsystems: ['S23'],
        fork_request: {
          parent_branch_id: 'trunk',
          base_tx_time: 'LATEST',
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_scope: IMP_COORD,
          request_nonce: 'fork-node-l0',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        candidate_actions: [],
        simulate_request: {
          session_id: sessionId,
          base_branch_id: 'trunk',
          target_branch_id: null,
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_coord: IMP_COORD,
          proposed_nodes: [
            {
              node_id: 'node-root-keys',
              node_kind: 'RootKeySet',
              payload: { touches_root_keys: true },
            },
          ],
          proposed_edges: [],
          fsm_transitions: [],
          compile_agent_surface: false,
          request_nonce: 'sim-node-l0',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
          revocation_frontier: u.frontier,
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_TCB_WRITE_DENIED/);

    // 3. Simulated proposed_nodes targeting PrincipalRole -> E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN
    expect(() =>
      loop.ProposeImprovementBranch({
        proposal_id: 'prop-node-role',
        observation_batch: obs,
        target_layer: 4,
        target_subsystems: ['S23'],
        fork_request: {
          parent_branch_id: 'trunk',
          base_tx_time: 'LATEST',
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_scope: IMP_COORD,
          request_nonce: 'fork-node-role',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        candidate_actions: [],
        simulate_request: {
          session_id: sessionId,
          base_branch_id: 'trunk',
          target_branch_id: null,
          valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
          lattice_coord: IMP_COORD,
          proposed_nodes: [
            {
              node_id: 'node-role-grant',
              node_kind: 'PrincipalRole',
              payload: { role: 'TCB_CUSTODIAN' },
            },
          ],
          proposed_edges: [],
          fsm_transitions: [],
          compile_agent_surface: false,
          request_nonce: 'sim-node-role',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
          revocation_frontier: u.frontier,
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_BUDGET_SELF_MODIFICATION_FORBIDDEN/);

    // 4. Incomplete ProofBundle -> E_IMP_PROOF_BUNDLE_INVALID
    const validAction: CandidateAction = {
      action_id: 'act-edge-1',
      action_kind: 'WORKFLOW_OPTIMIZATION',
      target_entity_id: 'workflow:eng',
      target_coord: IMP_COORD,
      payload: { propensity_milli: 500, prior_uplift_bps: 100 },
      estimated_blast_radius: 'LOW',
      required_claim_ids: [],
    };
    const branchProp = loop.ProposeImprovementBranch({
      proposal_id: 'prop-edge-1',
      observation_batch: obs,
      target_layer: 4,
      target_subsystems: ['S23'],
      fork_request: {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_scope: IMP_COORD,
        request_nonce: 'fork-edge-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
      },
      candidate_actions: [validAction],
      simulate_request: {
        session_id: sessionId,
        base_branch_id: 'trunk',
        target_branch_id: null,
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
        lattice_coord: IMP_COORD,
        proposed_nodes: [],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: false,
        request_nonce: 'sim-edge-1',
        eval_time_ns: NOW_NS,
        cap_token: u.agentToken,
        revocation_frontier: u.frontier,
      },
      cap_token: u.agentToken,
    });
    const artifactDigest = u.makeDigest('edge-art', 'proposal');
    const replayDigest = u.makeDigest('edge-rep', 'proposal');
    const schemaProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest,
    });
    const s05Inputs = buildS05Inputs({
      u,
      loop,
      candidateAction: validAction,
      txHash: trunkHead,
      replayArtifactDigest: replayDigest,
    });
    const tcbProposal = buildSignedSelfImprovementProposal({
      u,
      proposalId: 'prop-edge-1',
      speculativeBranchId: branchProp.speculative_branch.branch_id,
      artifactDigest,
      replayDigest,
      requiredProofKinds: ['STRUCTURAL_SCHEMA'],
    });
    expect(() =>
      loop.ProveAndReplayCandidate({
        bundle_id: 'bundle-incomplete',
        branch_proposal: branchProp,
        ...s05Inputs,
        assemble_bundle_input: {
          bundle_id: 'bundle-incomplete',
          target_artifact_digest: artifactDigest,
          target_coord: IMP_COORD,
          tx_commit_hash: trunkHead,
          receipts: [schemaProof],
          parity_witnesses: [],
          counterexamples: [],
          required_proof_kinds: ['STRUCTURAL_SCHEMA', 'FSM_STATIC'], // FSM_STATIC missing
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          compiler_principal: u.verifier.principal,
          compiler_signature: signDigestEd25519(
            artifactDigest,
            u.verifier.principal,
            u.verifier.kp.privateKeyHex
          ),
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          cap_token: u.agentToken,
        },
        tcb_admission_input: {
          proposal: tcbProposal,
          proof_receipts: [schemaProof],
          quorum_attestations: [],
          admission_context: {
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            committed_merkle_roots: [schemaProof.merkle_root],
            trusted_verifiers: u.trustedVerifiers,
            consumed_quorum_nonces: [],
            expected_prev_audit_digest: tcbProposal.prev_audit_digest,
            l0_package_registry: u.policy.immutable_l0_packages,
            kernel_principal: u.kernel.principal,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
          },
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_PROOF_BUNDLE_INVALID/);

    // 5. throwOnHmcEscalation: true -> throws E_IMP_HMC_ESCALATION_REQUIRED
    const proofBundle = loop.ProveAndReplayCandidate({
      bundle_id: 'bundle-edge-ok',
      branch_proposal: branchProp,
      ...s05Inputs,
      assemble_bundle_input: {
        bundle_id: 'bundle-edge-ok',
        target_artifact_digest: artifactDigest,
        target_coord: IMP_COORD,
        tx_commit_hash: trunkHead,
        receipts: [schemaProof],
        parity_witnesses: [],
        counterexamples: [],
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        compiler_principal: u.verifier.principal,
        compiler_signature: signDigestEd25519(
          artifactDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.agentToken,
      },
      tcb_admission_input: {
        proposal: tcbProposal,
        proof_receipts: [schemaProof],
        quorum_attestations: [],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: [schemaProof.merkle_root],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: tcbProposal.prev_audit_digest,
          l0_package_registry: u.policy.immutable_l0_packages,
          kernel_principal: u.kernel.principal,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
        },
      },
      cap_token: u.agentToken,
    });

    const throwingLoop = createSelfImprovementLoop({
      hypergraphStore: loop.getHypergraphStore(),
      fsmEngine: loop.getFsmEngine(),
      proofVerifier: loop.getProofVerifier(),
      neuroSymbolicEngine: loop.getNeuroSymbolicEngine(),
      memoryLedger: loop.getMemoryLedger(),
      ocapServer: loop.getOcapServer(),
      governanceService: loop.getGovernanceService(),
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      getCommittedMerkleRoots: () => u.committedMerkleRoots,
      trustedVerifiers: u.trustedVerifiers,
      throwOnHmcEscalation: true,
    });
    const escTel = u.makeTelemetryEvent({
      eventId: 'evt-throw-hmc',
      memoryId: 'mem-active-1',
      success: false,
    });

    expect(() =>
      throwingLoop.ExecuteBoundedPromotion({
        cycle_id: 'cycle-throw-hmc',
        proof_bundle: proofBundle,
        budget_eval_input: {
          policy: u.policy,
          autonomy_budget: u.budget,
          proposer_principal_id: u.agent.principal.id,
          action_class: 'SCHEMA_BREAKING', // mandatory_hmc_actions
          requested_autonomy_tier: 'A2',
          computed_blast_radius_tier: 'LOW',
          neurosymbolic_confidence_bps: 9000,
          daily_compute_used_usd_cents: 1000,
          daily_external_spend_used_usd_cents: 0,
          current_speculative_branches: 1,
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: 100,
          },
          target_branch_id: branchProp.speculative_branch.branch_id,
          subject_entity_id: 'prop-edge-1',
          subject_digest: artifactDigest,
          transition_ref: {
            machine_id: 'OC-FSM-IMP-WORKFLOW',
            instance_id: 'inst-imp-1',
            event_type: 'PROMOTE_IMPROVEMENT',
            expected_seq_num: 0,
          },
          attached_proof_receipts: [schemaProof],
          proof_bundle_digest: proofBundle.proof_bundle.bundle_digest,
          rollback_plan_hash: u.makeDigest('rollback-throw'),
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          eval_time_ns: NOW_NS,
          cap_token_chain: [u.agentToken],
        },
        autonomy_eval_input: {
          policy: u.autonomyPolicy,
          state: obs.autonomy_snapshot,
          requested_tier: 'A2',
          action_blast_radius: 'LOW',
          target_artifact_digest: artifactDigest,
          quorum_attestation: null,
          proposer_principal_id: u.agent.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: signDigestEd25519(
            artifactDigest,
            u.verifier.principal,
            u.verifier.kp.privateKeyHex
          ),
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: NOW_TX,
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        act_request: {
          session_id: sessionId,
          expected_tx_snapshot_hash: trunkHead,
          target_branch_id: 'trunk',
          source_branch_id: branchProp.speculative_branch.branch_id,
          fsm_transitions: [],
          proof_receipts: [schemaProof],
          quorum_attestations: [],
          request_nonce: 'act-throw-hmc',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
          revocation_frontier: u.frontier,
        },
        merge_request: {
          source_branch_id: branchProp.speculative_branch.branch_id,
          target_branch_id: 'trunk',
          merge_policy: 'STRICT_FAIL_ON_CONFLICT',
          resolution_attestations: [],
          request_nonce: 'merge-throw-hmc',
          eval_time_ns: NOW_NS,
          cap_token: u.agentToken,
        },
        telemetry_input: {
          event_id: escTel.event_id,
          team_id: escTel.team_id,
          outcome_kind: escTel.outcome_kind,
          target_branch_id: escTel.target_branch_id,
          lattice_scope: escTel.lattice_scope,
          autonomy_tier: escTel.autonomy_tier,
          blast_radius_tier: escTel.blast_radius_tier,
          proof_bundle_verification: null,
          memory_class: escTel.memory_class,
          memory_id: escTel.memory_id,
          metrics_map_digest: escTel.metrics_map_digest,
          success: escTel.success,
          producer_principal: escTel.producer_principal,
          producer_signature: escTel.producer_signature,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          now_ns: NOW_NS,
          cap_token_chain: [u.agentToken],
        },
        cap_token: u.agentToken,
      })
    ).toThrowError(/E_IMP_HMC_ESCALATION_REQUIRED/);
  });

  it('satisfies OC-CTR-IMP-001 metadata and Law T5 layer-4 isolation (INV-IMP-008)', () => {
    expect(OC_CTR_IMP_001_METADATA.contract_id).toBe('OC-CTR-IMP-001');
    expect(OC_CTR_IMP_001_METADATA.owner_subsystem).toBe('S26');
    const pkgDir = join(import.meta.dirname, '..');
    const pkgJson = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
    };
    const depNames = Object.keys(pkgJson.dependencies);
    for (const forbidden of [
      '@objectcore/company-engineering',
      '@objectcore/company-growth',
      '@objectcore/company-delivery',
      '@objectcore/migration-runner',
      '@objectcore/objectcore-web',
      '@objectcore/bootstrap-kernel',
      '@objectcore/mission-control',
      '@objectcore/dual-compiler',
      '@objectcore/dxp-sitecore',
      '@objectcore/dxp-umbraco',
      '@objectcore/dxp-optimizely',
      '@objectcore/dxp-generic',
      '@objectcore/platform-adapter',
    ]) {
      expect(depNames).not.toContain(forbidden);
    }
  });
});
