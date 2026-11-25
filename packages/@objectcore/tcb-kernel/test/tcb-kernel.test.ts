import { describe, expect, it } from 'vitest';
import { verifyContractImplementations } from '@objectcore/tcb-contracts/harness';
import type {
  AdmitSelfImprovementInput,
  AxiomEvalContext,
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
  AdmitSelfImprovement,
  AXIOM_IDS,
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeRevocationMerkleRoot,
  computeSelfImprovementProposalDigest,
  createDefaultKernelIdentity,
  createTcbKernelService,
  EvaluateConstitutionalAxioms,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifyProofReceipt,
  VerifyQuorumAttestation,
  VerifySignature,
} from '../src/index.js';

const ALL_LATTICE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const NOW_TX = 100;
const NOW_UTC_MS = 1_700_000_000_000;

interface TestUniverse {
  rootKeySet: RootKeySet;
  root1: { principal: PrincipalId; privateKey: string };
  root2: { principal: PrincipalId; privateKey: string };
  root3: { principal: PrincipalId; privateKey: string };
  agent: { principal: PrincipalId; privateKey: string };
  verifier: { principal: PrincipalId; privateKey: string };
  kernel: { principal: PrincipalId; privateKey: string };
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  prevAuditDigest: ContentDigest;
  artifactDigest: ContentDigest;
  replayDigest: ContentDigest;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const root3Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const kernelIdentity = createDefaultKernelIdentity();

  const tempAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root_ids: ['root1', 'root2', 'root3'], epoch: 1 },
  });

  const makeRoot = (suffix: string, keyId: string, pubHex: string): PrincipalId => ({
    principal_class: 'HUMAN_ROOT',
    id: `oc:principal:human-root:${suffix}`,
    key_id: keyId,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: pubHex,
    trust_anchor_digest: tempAnchor,
    kernel_measurement_digest: null,
  });

  const root1P = makeRoot('00000000000000000000000000000001', 'root-k1', root1Kp.publicKeyHex);
  const root2P = makeRoot('00000000000000000000000000000002', 'root-k2', root2Kp.publicKeyHex);
  const root3P = makeRoot('00000000000000000000000000000003', 'root-k3', root3Kp.publicKeyHex);

  const rootKeySet: RootKeySet = {
    root_set_digest: tempAnchor,
    active_principals: [root1P, root2P, root3P],
    epoch: 1,
  };

  const agentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:autonomous-agent:00000000000000000000000000000010',
    key_id: 'agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: tempAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:00000000000000000000000000000020',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: tempAnchor,
    kernel_measurement_digest: kernelIdentity.principal.kernel_measurement_digest,
  };

  const kernelP: PrincipalId = {
    ...kernelIdentity.principal,
    trust_anchor_digest: tempAnchor,
  };

  const revokedMerkleRoot = computeRevocationMerkleRoot([]);
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX - 5,
    issued_at_utc_ms: NOW_UTC_MS - 1000,
    max_staleness_ms: 300_000,
    revoked_token_merkle_root: revokedMerkleRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: {
      frontier_epoch: frontierBody.frontier_epoch,
      issued_at_tx: frontierBody.issued_at_tx,
      issued_at_utc_ms: frontierBody.issued_at_utc_ms,
      max_staleness_ms: frontierBody.max_staleness_ms,
      revoked_token_merkle_root: frontierBody.revoked_token_merkle_root as unknown as Record<
        string,
        string
      >,
      revoked_token_digests: [],
      revoked_principal_ids: [],
      revoked_key_ids: [],
    },
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signer_principal: root1P,
    signature: signDigestEd25519(frontierDigest, root1P, root1Kp.privateKeyPem),
  };

  const allProofKinds: ProofKind[] = [
    'DESIGN_A11Y',
    'CLAIM_EVIDENCE',
    'EDGE_RENDER',
    'FSM_STATIC',
    'PARITY_CERT',
    'MIGRATION_CODEC',
    'TCB_FORMAL_SPEC',
    'STRUCTURAL_SCHEMA',
    'SIGNOFF_ATTESTATION',
    'AUTONOMY_POLICY',
    'CANARY_TELEMETRY',
    'BLAST_RADIUS_DIGEST',
  ];
  const verifiersByKind: Record<string, PrincipalId[]> = {};
  for (const kind of allProofKinds) {
    verifiersByKind[kind] = [verifierP];
  }
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifierP.id] },
    }),
    verifiers_by_kind: verifiersByKind,
  };

  const prevAuditDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: { genesis_audit: 0 },
  });

  const artifactDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: { artifact: 'v1' },
  });

  const replayDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'parity-cert',
    profile: 'OC-CANON-JSON-v1',
    value: { replay_benchmark: 'v1' },
  });

  return {
    rootKeySet,
    root1: { principal: root1P, privateKey: root1Kp.privateKeyPem },
    root2: { principal: root2P, privateKey: root2Kp.privateKeyPem },
    root3: { principal: root3P, privateKey: root3Kp.privateKeyPem },
    agent: { principal: agentP, privateKey: agentKp.privateKeyPem },
    verifier: { principal: verifierP, privateKey: verifierKp.privateKeyPem },
    kernel: { principal: kernelP, privateKey: kernelIdentity.privateKeyHex },
    frontier,
    trustedVerifiers,
    prevAuditDigest,
    artifactDigest,
    replayDigest,
  };
}

function makeSignedToken(
  body: Omit<CapabilityToken, 'token_digest' | 'signature'>,
  issuerPrivateKey: string
): CapabilityToken {
  const tokenDigest = computeCapabilityTokenDigest(body);
  return {
    ...body,
    token_digest: tokenDigest,
    signature: signDigestEd25519(tokenDigest, body.issuer, issuerPrivateKey),
  };
}

function makeSignedProposal(
  u: TestUniverse,
  proposer: { principal: PrincipalId; privateKey: string },
  overrides: Partial<Omit<SelfImprovementProposal, 'proposal_digest' | 'proposer_signature'>> = {}
): SelfImprovementProposal {
  const body: Omit<SelfImprovementProposal, 'proposal_digest' | 'proposer_signature'> = {
    proposal_id: 'prop-001',
    proposer_principal: proposer.principal,
    proposer_cap_token_chain: [],
    target_layer: 2,
    target_subsystems: ['S02'],
    affected_packages: ['@objectcore/hypergraph'],
    touches_axioms: false,
    touches_root_keys: false,
    elevation_requested: false,
    requested_autonomy_tier: null,
    requested_capabilities: ['OC-CAP-TCB-READ'],
    current_capability_ceiling: ['OC-CAP-TCB-READ', 'OC-CAP-TCB-PROPOSE-UPGRADE'],
    target_lattice_scope: ALL_LATTICE,
    has_normative_claims: false,
    artifact_digest: u.artifactDigest,
    replay_benchmark_digest: u.replayDigest,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    speculative_branch_id: 'branch-001',
    prev_audit_digest: u.prevAuditDigest,
    ...overrides,
  };
  const proposalDigest = computeSelfImprovementProposalDigest(body);
  return {
    ...body,
    proposal_digest: proposalDigest,
    proposer_signature: signDigestEd25519(proposalDigest, proposer.principal, proposer.privateKey),
  };
}

function makeCommittedProofReceipt(
  u: TestUniverse,
  opts: {
    receiptId: string;
    proofKind: ProofKind;
    artifactDigest: ContentDigest;
    proposerId: string;
    verifier?: { principal: PrincipalId; privateKey: string };
    counterexampleDigest?: ContentDigest | null;
  }
): { receipt: ProofReceipt; merkleRoot: ContentDigest } {
  const verifier = opts.verifier ?? u.verifier;
  const body: Omit<ProofReceipt, 'receipt_digest' | 'signature' | 'merkle_root' | 'merkle_leaf_index' | 'merkle_inclusion_path'> = {
    receipt_id: opts.receiptId,
    proof_kind: opts.proofKind,
    artifact_digest: opts.artifactDigest,
    predicate_id: `OC-PROOF-${opts.proofKind}`,
    lattice_scope: ALL_LATTICE,
    verifier_principal: verifier.principal,
    proposer_principal_id: opts.proposerId,
    issued_at_tx: NOW_TX - 10,
    valid_until_tx: NOW_TX + 100,
    issued_at_utc_ms: NOW_UTC_MS - 10_000,
    valid_until_utc_ms: NOW_UTC_MS + 60_000,
    counterexample_digest: opts.counterexampleDigest ?? null,
  };
  const receiptDigest = computeProofReceiptDigest(body);
  const siblingDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proof-leaf',
    profile: 'OC-CANON-JSON-v1',
    value: { sibling: opts.receiptId },
  });
  const merkleProof = buildMerkleProof([receiptDigest, siblingDigest], 0);
  const receipt: ProofReceipt = {
    ...body,
    merkle_root: merkleProof.root,
    merkle_leaf_index: merkleProof.leafIndex,
    merkle_inclusion_path: merkleProof.steps,
    receipt_digest: receiptDigest,
    signature: signDigestEd25519(receiptDigest, verifier.principal, verifier.privateKey),
  };
  return { receipt, merkleRoot: merkleProof.root };
}

function makeSignedQuorum(
  u: TestUniverse,
  opts: {
    ceremonyKind: QuorumAttestation['ceremony_kind'];
    targetDigest: ContentDigest;
    signers: Array<{ principal: PrincipalId; privateKey: string }>;
    thresholdM: number;
    nonce?: string;
  }
): QuorumAttestation {
  const base = {
    attestation_id: `quorum-${opts.nonce ?? 'n1'}`,
    ceremony_kind: opts.ceremonyKind,
    target_digest: opts.targetDigest,
    policy_id: 'policy-tcb-quorum-v1',
    threshold_m: opts.thresholdM,
    eligible_root_count_n: u.rootKeySet.active_principals.length,
    root_set_digest: u.rootKeySet.root_set_digest,
    nonce: opts.nonce ?? 'nonce-001',
    issued_at_tx: NOW_TX - 5,
    expires_at_tx: NOW_TX + 50,
    issued_at_utc_ms: NOW_UTC_MS - 5000,
    expires_at_utc_ms: NOW_UTC_MS + 60_000,
  };
  const challengeDigest = computeQuorumChallengeDigest(base);
  return {
    ...base,
    signatures: opts.signers.map((s) => ({
      principal_id: s.principal,
      key_id: s.principal.key_id,
      signed_at_tx: NOW_TX,
      signature: signDigestEd25519(challengeDigest, s.principal, s.privateKey),
    })),
  };
}

describe('@objectcore/tcb-kernel', () => {
  it('passes verifyContractImplementations harness for OC-CTR-TCB-001 and OC-CTR-TCB-002', () => {
    const service = createTcbKernelService();
    const result = verifyContractImplementations({
      'OC-CTR-TCB-001': service as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-TCB-002': service as unknown as Record<string, (...args: unknown[]) => unknown>,
    });
    expect(result.passed).toBe(true);
    expect(result.checkedContracts).toBe(2);
    expect(result.checkedOperations).toBe(8);
    expect(result.failures).toEqual([]);
  });

  it('evaluates all 8 constitutional axioms into an exact 8-tuple without short-circuiting', () => {
    const u = makeTestUniverse();
    const rootToken = makeSignedToken(
      {
        token_id: 'tok-root-1',
        issuer: u.root1.principal,
        subject: u.agent.principal,
        actions: ['OC-CAP-TCB-PROPOSE-UPGRADE', 'OC-CAP-TCB-READ'],
        lattice_scope: ALL_LATTICE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['*'],
          max_blast_radius_tier: 'HIGH',
        },
        not_before_tx: 0,
        not_after_tx: 500,
        not_before_utc_ms: NOW_UTC_MS - 100_000,
        not_after_utc_ms: NOW_UTC_MS + 100_000,
        max_delegation_depth: 2,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'cap-n1',
      },
      u.root1.privateKey
    );

    const proposal = makeSignedProposal(u, u.agent, {
      proposer_cap_token_chain: [rootToken],
      target_layer: 2,
    });

    const evalContext: AxiomEvalContext = {
      proposal,
      verified_capability: {
        authorized: true,
        leaf_subject: u.agent.principal,
        root_issuer: u.root1.principal,
        effective_actions: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
        chain_depth: 1,
        leaf_token_digest: rootToken.token_digest,
      },
      verified_proofs: [
        {
          verified: true,
          receipt_digest: u.artifactDigest,
          merkle_root: u.artifactDigest,
          proof_kind: 'STRUCTURAL_SCHEMA',
          artifact_digest: u.artifactDigest,
          lattice_scope: ALL_LATTICE,
          verifier_principal_id: u.verifier.principal.id,
          proposer_principal_id: u.agent.principal.id,
          verified_at_tx: NOW_TX,
        },
      ],
      verified_quorums: [],
      expected_prev_audit_digest: u.prevAuditDigest,
      l0_package_registry: [],
    };

    // Direct AxiomEvalContext overload
    const directBundle = EvaluateConstitutionalAxioms(evalContext);
    expect(directBundle.all_passed).toBe(true);
    expect(directBundle.verdicts).toHaveLength(8);
    expect(directBundle.verdicts.map((v) => v.axiom_id)).toEqual(AXIOM_IDS);

    // Contract EvaluateAxiomsInput overload
    const contractBundle = EvaluateConstitutionalAxioms({
      target_digest: proposal.proposal_digest,
      canonical_inputs: evalContext,
      kernel_principal: u.kernel.principal,
      now_tx: NOW_TX,
    });
    expect(contractBundle.all_passed).toBe(true);
    expect(contractBundle.verdicts).toHaveLength(8);

    // Conjunctive non-short-circuiting check: violate multiple axioms at once
    const badProposal = makeSignedProposal(u, u.agent, {
      proposer_cap_token_chain: [],
      target_layer: 0,
      has_normative_claims: true,
      elevation_requested: true,
      required_proof_kinds: ['STRUCTURAL_SCHEMA'],
      prev_audit_digest: u.artifactDigest, // broken audit chain
    });
    const badBundle = EvaluateConstitutionalAxioms({
      proposal: badProposal,
      verified_capability: {
        authorized: false,
        leaf_subject: u.agent.principal,
        root_issuer: u.root1.principal,
        effective_actions: [],
        chain_depth: 0,
        leaf_token_digest: rootToken.token_digest,
      },
      verified_proofs: [
        {
          verified: true,
          receipt_digest: u.artifactDigest,
          merkle_root: u.artifactDigest,
          proof_kind: 'STRUCTURAL_SCHEMA',
          artifact_digest: u.artifactDigest,
          lattice_scope: ALL_LATTICE,
          verifier_principal_id: u.agent.principal.id, // self-attestation!
          proposer_principal_id: u.agent.principal.id,
          verified_at_tx: NOW_TX,
        },
      ],
      verified_quorums: [],
      expected_prev_audit_digest: u.prevAuditDigest,
      l0_package_registry: [],
    });

    expect(badBundle.all_passed).toBe(false);
    expect(badBundle.verdicts).toHaveLength(8);
    const byId = Object.fromEntries(badBundle.verdicts.map((v) => [v.axiom_id, v]));
    expect(byId['AXIOM-TCB-01']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-01']!.reason_code).toBe('E_TCB_L0_WRITE_DENIED');
    expect(byId['AXIOM-TCB-02']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-02']!.reason_code).toBe('E_TCB_CAPABILITY_DENIED');
    expect(byId['AXIOM-TCB-03']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-03']!.reason_code).toBe('E_TCB_ATTENUATION_VIOLATION');
    expect(byId['AXIOM-TCB-04']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-04']!.reason_code).toBe('E_TCB_QUORUM_REQUIRED');
    expect(byId['AXIOM-TCB-06']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-06']!.reason_code).toBe('E_TCB_UNSUBSTANTIATED_CLAIM');
    expect(byId['AXIOM-TCB-07']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-07']!.reason_code).toBe('E_TCB_SELF_ELEVATION_FORBIDDEN');
    expect(byId['AXIOM-TCB-08']!.status).toBe('VETO');
    expect(byId['AXIOM-TCB-08']!.reason_code).toBe('E_TCB_AUDIT_CHAIN_BROKEN');
  });

  it('admits a valid L2 proposal from an autonomous agent with AdmissionReceipt and verifiable kernel signature', () => {
    const u = makeTestUniverse();
    const service = createTcbKernelService();

    const agentToken = makeSignedToken(
      {
        token_id: 'tok-l2-agent',
        issuer: u.root1.principal,
        subject: u.agent.principal,
        actions: ['OC-CAP-TCB-PROPOSE-UPGRADE', 'OC-CAP-TCB-READ'],
        lattice_scope: ALL_LATTICE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
          node_prefixes: ['/subsystems/s02'],
          max_blast_radius_tier: 'MEDIUM',
        },
        not_before_tx: 0,
        not_after_tx: 500,
        not_before_utc_ms: NOW_UTC_MS - 100_000,
        not_after_utc_ms: NOW_UTC_MS + 100_000,
        max_delegation_depth: 1,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'l2-n1',
      },
      u.root1.privateKey
    );

    const proposal = makeSignedProposal(u, u.agent, {
      proposer_cap_token_chain: [agentToken],
      target_layer: 2,
      target_subsystems: ['S02'],
      required_proof_kinds: ['STRUCTURAL_SCHEMA', 'PARITY_CERT'],
    });

    const p1 = makeCommittedProofReceipt(u, {
      receiptId: 'rcpt-struct-1',
      proofKind: 'STRUCTURAL_SCHEMA',
      artifactDigest: u.artifactDigest,
      proposerId: u.agent.principal.id,
    });
    const p2 = makeCommittedProofReceipt(u, {
      receiptId: 'rcpt-parity-1',
      proofKind: 'PARITY_CERT',
      artifactDigest: u.replayDigest,
      proposerId: u.agent.principal.id,
    });

    const input: AdmitSelfImprovementInput = {
      proposal,
      proof_receipts: [p1.receipt, p2.receipt],
      quorum_attestations: [],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: [p1.merkleRoot, p2.merkleRoot],
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: u.prevAuditDigest,
        l0_package_registry: [],
        kernel_principal: u.kernel.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    };

    const decision = service.AdmitSelfImprovement(input);
    expect(decision.decision).toBe('ADMITTED');
    if (decision.decision === 'ADMITTED') {
      expect(decision.admitted_layer).toBe(2);
      expect(decision.axiom_verdicts).toHaveLength(8);
      expect(decision.verified_proof_digests).toHaveLength(2);
      expect(decision.new_audit_digest.domain).toBe('admission');

      // Kernel signature on verdict witness must verify against kernel_principal
      const v0 = decision.axiom_verdicts[0];
      const sigCheck = VerifySignature({
        digest: v0.witness_digest,
        signature: v0.kernel_signature,
        signer: u.kernel.principal,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_utc_ms: NOW_UTC_MS,
      });
      expect(sigCheck.valid).toBe(true);
    }
  });

  it('unconditionally denies L0 target_layer or L0 package writes from autonomous agents with E_TCB_L0_WRITE_DENIED', () => {
    const u = makeTestUniverse();
    const agentToken = makeSignedToken(
      {
        token_id: 'tok-agent-l2',
        issuer: u.root1.principal,
        subject: u.agent.principal,
        actions: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
        lattice_scope: ALL_LATTICE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['*'],
          max_blast_radius_tier: 'CRITICAL',
        },
        not_before_tx: 0,
        not_after_tx: 500,
        not_before_utc_ms: NOW_UTC_MS - 100_000,
        not_after_utc_ms: NOW_UTC_MS + 100_000,
        max_delegation_depth: 1,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'l0-deny-n1',
      },
      u.root1.privateKey
    );

    const pFormal = makeCommittedProofReceipt(u, {
      receiptId: 'rcpt-formal-agent',
      proofKind: 'TCB_FORMAL_SPEC',
      artifactDigest: u.artifactDigest,
      proposerId: u.agent.principal.id,
    });

    const cases: Array<Partial<SelfImprovementProposal>> = [
      { target_layer: 0, affected_packages: ['@objectcore/hypergraph'] },
      { target_layer: 2, affected_packages: ['tcb-kernel'] },
      { target_layer: 2, affected_packages: ['crypto-proofs'] },
      { target_layer: 2, affected_packages: ['capability-tokens'] },
    ];

    for (const [idx, overrides] of cases.entries()) {
      const proposal = makeSignedProposal(u, u.agent, {
        proposal_id: `prop-l0-deny-${idx}`,
        proposer_cap_token_chain: [agentToken],
        required_proof_kinds: ['TCB_FORMAL_SPEC'],
        ...overrides,
      });

      const quorum = makeSignedQuorum(u, {
        ceremonyKind: 'TCB_MUTATION',
        targetDigest: proposal.proposal_digest,
        signers: [u.root2, u.root3],
        thresholdM: 2,
        nonce: `l0-agent-q-${idx}`,
      });

      const decision = AdmitSelfImprovement({
        proposal,
        proof_receipts: [pFormal.receipt],
        quorum_attestations: [quorum],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: [pFormal.merkleRoot],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: u.prevAuditDigest,
          l0_package_registry: [],
          kernel_principal: u.kernel.principal,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
        },
      });

      expect(decision.decision).toBe('REJECTED');
      if (decision.decision === 'REJECTED') {
        expect(decision.error_codes).toContain('E_TCB_L0_WRITE_DENIED');
        expect(
          decision.veto_axioms.some(
            (v) => v.axiom_id === 'AXIOM-TCB-01' && v.reason_code === 'E_TCB_L0_WRITE_DENIED'
          )
        ).toBe(true);
      }
    }
  });

  it('admits HUMAN_ROOT L0 mutation only when both M-of-N QuorumAttestation and TCB_FORMAL_SPEC proof verify', () => {
    const u = makeTestUniverse();
    const rootQuorumHash = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'quorum',
      profile: 'OC-CANON-JSON-v1',
      value: { root_grant: 'admit-l0' },
    });
    const rootToken = makeSignedToken(
      {
        token_id: 'tok-root-l0',
        issuer: u.root1.principal,
        subject: u.root1.principal,
        actions: ['OC-CAP-TCB-ADMIT-L0', 'OC-CAP-TCB-PROPOSE-UPGRADE'],
        lattice_scope: ALL_LATTICE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S01'] },
          node_prefixes: ['*'],
          max_blast_radius_tier: 'CRITICAL',
        },
        not_before_tx: 0,
        not_after_tx: 500,
        not_before_utc_ms: NOW_UTC_MS - 100_000,
        not_after_utc_ms: NOW_UTC_MS + 100_000,
        max_delegation_depth: 0,
        parent_token_hash: null,
        root_quorum_hash: rootQuorumHash,
        revocation_epoch: 1,
        nonce: 'root-l0-n1',
      },
      u.root1.privateKey
    );

    const l0Proposal = makeSignedProposal(u, u.root1, {
      proposal_id: 'prop-l0-human',
      proposer_cap_token_chain: [rootToken],
      target_layer: 0,
      target_subsystems: ['S01'],
      affected_packages: ['@objectcore/tcb-kernel'],
      touches_axioms: true,
      required_proof_kinds: ['TCB_FORMAL_SPEC'],
    });

    const pFormal = makeCommittedProofReceipt(u, {
      receiptId: 'rcpt-l0-formal',
      proofKind: 'TCB_FORMAL_SPEC',
      artifactDigest: u.artifactDigest,
      proposerId: u.root1.principal.id,
    });

    const validQuorum = makeSignedQuorum(u, {
      ceremonyKind: 'TCB_MUTATION',
      targetDigest: l0Proposal.proposal_digest,
      signers: [u.root2, u.root3], // distinct non-proposer HUMAN_ROOTs
      thresholdM: 2,
      nonce: 'l0-human-q1',
    });

    // Missing quorum -> REJECTED with E_TCB_L0_WRITE_DENIED
    const rejectedNoQuorum = AdmitSelfImprovement({
      proposal: l0Proposal,
      proof_receipts: [pFormal.receipt],
      quorum_attestations: [],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: [pFormal.merkleRoot],
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: u.prevAuditDigest,
        l0_package_registry: [],
        kernel_principal: u.kernel.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    });
    expect(rejectedNoQuorum.decision).toBe('REJECTED');
    if (rejectedNoQuorum.decision === 'REJECTED') {
      expect(rejectedNoQuorum.error_codes).toContain('E_TCB_L0_WRITE_DENIED');
    }

    // Both valid quorum and TCB_FORMAL_SPEC proof -> ADMITTED
    const admitted = AdmitSelfImprovement({
      proposal: l0Proposal,
      proof_receipts: [pFormal.receipt],
      quorum_attestations: [validQuorum],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: [pFormal.merkleRoot],
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: u.prevAuditDigest,
        l0_package_registry: [],
        kernel_principal: u.kernel.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    });
    expect(admitted.decision).toBe('ADMITTED');
    if (admitted.decision === 'ADMITTED') {
      expect(admitted.admitted_layer).toBe(0);
      expect(admitted.verified_quorum_digests).toHaveLength(1);
    }
  });

  it('enforces BlastRadiusTier, capability ceiling elevation quorum, normative claim evidence, and audit chain integrity', () => {
    const u = makeTestUniverse();

    // Token capped at LOW blast radius
    const lowTierToken = makeSignedToken(
      {
        token_id: 'tok-low-tier',
        issuer: u.root1.principal,
        subject: u.agent.principal,
        actions: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
        lattice_scope: ALL_LATTICE,
        resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['*'],
          max_blast_radius_tier: 'LOW',
        },
        not_before_tx: 0,
        not_after_tx: 500,
        not_before_utc_ms: NOW_UTC_MS - 100_000,
        not_after_utc_ms: NOW_UTC_MS + 100_000,
        max_delegation_depth: 1,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'low-n1',
      },
      u.root1.privateKey
    );

    const l1Proposal = makeSignedProposal(u, u.agent, {
      proposer_cap_token_chain: [lowTierToken],
      target_layer: 1, // requires HIGH blast radius
      target_subsystems: ['S02'],
      elevation_requested: true,
      requested_autonomy_tier: 'A3',
      requested_capabilities: ['OC-CAP-TCB-ADMIT-L1L4'],
      current_capability_ceiling: ['OC-CAP-TCB-READ'],
      has_normative_claims: true,
      required_proof_kinds: ['STRUCTURAL_SCHEMA', 'COUNTEREXAMPLE_WITNESS'],
      prev_audit_digest: u.artifactDigest, // wrong prev_audit_digest
    });

    const pStruct = makeCommittedProofReceipt(u, {
      receiptId: 'rcpt-struct-fail',
      proofKind: 'STRUCTURAL_SCHEMA',
      artifactDigest: u.artifactDigest,
      proposerId: u.agent.principal.id,
    });

    const decision = AdmitSelfImprovement({
      proposal: l1Proposal,
      proof_receipts: [pStruct.receipt],
      quorum_attestations: [],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: [pStruct.merkleRoot],
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: u.prevAuditDigest,
        l0_package_registry: [],
        kernel_principal: u.kernel.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    });

    expect(decision.decision).toBe('REJECTED');
    if (decision.decision === 'REJECTED') {
      expect(decision.error_codes).toContain('E_TCB_CAPABILITY_DENIED');
      expect(decision.error_codes).toContain('E_TCB_QUORUM_REQUIRED');
      expect(decision.error_codes).toContain('E_TCB_CAPABILITY_CEILING_EXCEEDED');
      expect(decision.error_codes).toContain('E_TCB_PROOF_BINDING_MISMATCH');
      expect(decision.error_codes).toContain('E_TCB_UNSUBSTANTIATED_CLAIM');
      expect(decision.error_codes).toContain('E_TCB_AUDIT_CHAIN_BROKEN');
    }
  });

  it('re-exports crypto-proofs and capability-tokens primitives from @objectcore/tcb-kernel', () => {
    expect(typeof ComputeCanonicalDigest).toBe('function');
    expect(typeof VerifySignature).toBe('function');
    expect(typeof VerifyProofReceipt).toBe('function');
    expect(typeof VerifyQuorumAttestation).toBe('function');
  });
});
