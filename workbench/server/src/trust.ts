import type { ObjectCoreModules } from './loader.js';

export const NOW_TX = 100;
export const NOW_UTC_MS = 1_760_000_000_000;
export const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

/* eslint-disable @typescript-eslint/no-explicit-any */
export interface KeyedPrincipal {
  principal: any;
  kp: { publicKeyHex: string; privateKeyHex: string; privateKeyPem: string };
}

export interface TrustUniverse {
  nowTx: number;
  nowUtcMs: number;
  evalTimeNs: number;
  ctx: { txTime: string; utcNowMs: number };
  globalScope: any;
  rootAnchor: any;
  rootKeySet: any;
  frontier: any;
  trustedVerifiers: any;
  committedMerkleRoots: any[];
  verifierKeysByKeyId: Record<string, string>;
  custodian1: KeyedPrincipal;
  signer2: KeyedPrincipal;
  breaker1: KeyedPrincipal;
  proposerRoot: KeyedPrincipal;
  proposer: KeyedPrincipal;
  verifier: KeyedPrincipal;
  compiler: KeyedPrincipal;
  author: KeyedPrincipal;
  kernelIdentity: any;
  policy: any;
  budgets: any[];
  rootBootToken: any;
  makeDigest: (label: string, domain?: string) => any;
  makeRootToken: (params: {
    subject?: KeyedPrincipal;
    issuer?: KeyedPrincipal;
    actions: string[];
    latticeScope?: any;
    subsystemIds?: string[];
    nodePrefixes?: string[];
    maxBlastRadiusTier?: string;
    tokenId?: string;
    nonce?: string;
  }) => any;
  makeQuorum: (params: {
    ceremonyKind: string;
    targetDigest: any;
    signers: KeyedPrincipal[];
    thresholdM?: number;
    policyId?: string;
    nonce?: string;
    tx?: number;
    utcMs?: number;
  }) => any;
  makeCommittedProofReceipt: (params: {
    receiptId: string;
    proofKind: string;
    predicateId: string;
    artifactDigest: any;
    proposerId: string;
    latticeScope?: any;
    verifierOverride?: KeyedPrincipal;
    tx?: number;
    utcMs?: number;
  }) => { receipt: any; merkleRoot: any };
  makeProofBundle: (params: {
    bundleId: string;
    artifactDigest: any;
    coord: { brand: string; region: string; locale: string; channel: string };
    kinds?: string[];
    latticeScope?: any;
  }) => any;
}

export function createTrustUniverse(m: ObjectCoreModules): TrustUniverse {
  const { cryptoProofs, capabilityTokens, companyPrimitives, proofVerifier, tcbKernel } = m;
  const {
    ComputeCanonicalDigest,
    buildMerkleProof,
    computeMerkleRoot,
    computeProofReceiptDigest,
    computeRevocationMerkleRoot,
    generateEd25519Keypair,
    signDigestEd25519,
  } = cryptoProofs;
  const { computeCapabilityTokenDigest, computeQuorumChallengeDigest } = capabilityTokens;
  const { computeAutonomyBudgetDigest, computePolicyContractDigest } = companyPrimitives;

  const custodian1Kp = generateEd25519Keypair();
  const signer2Kp = generateEd25519Keypair();
  const breaker1Kp = generateEd25519Keypair();
  const proposerRootKp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();
  const authorKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { universe: 'objectcore.ai:workbench:v1', epoch: 1 },
  });

  const kernelIdentity = tcbKernel.createDefaultKernelIdentity(rootAnchor);
  const proofDefaultId = proofVerifier.createDefaultProofVerifierIdentity(rootAnchor);
  const govDefaultId = companyPrimitives.createDefaultGovernanceVerifierIdentity(rootAnchor);

  const makePrincipal = (
    principalClass: string,
    id: string,
    keyId: string,
    kp: { publicKeyHex: string },
    kernelMeas: any = null
  ) => ({
    principal_class: principalClass,
    id,
    key_id: keyId,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelMeas,
  });

  const custodian1: KeyedPrincipal = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:principal:human-root:custodian-1', 'k-custodian-1', custodian1Kp),
    kp: custodian1Kp,
  };
  const signer2: KeyedPrincipal = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:principal:human-root:signer-2', 'k-signer-2', signer2Kp),
    kp: signer2Kp,
  };
  const breaker1: KeyedPrincipal = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:principal:human-root:breaker-1', 'k-breaker-1', breaker1Kp),
    kp: breaker1Kp,
  };
  const proposerRoot: KeyedPrincipal = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:principal:human-root:proposer-root', 'k-proposer-root', proposerRootKp),
    kp: proposerRootKp,
  };
  const proposer: KeyedPrincipal = {
    principal: makePrincipal('AUTONOMOUS_AGENT', 'oc:principal:agent:proposer', 'k-proposer-agent', proposerKp),
    kp: proposerKp,
  };
  const verifier: KeyedPrincipal = {
    principal: makePrincipal(
      'SYSTEM_KERNEL',
      'oc:principal:system-kernel:verifier-1',
      'k-verifier-1',
      verifierKp,
      kernelIdentity.principal.kernel_measurement_digest
    ),
    kp: verifierKp,
  };
  const compiler: KeyedPrincipal = {
    principal: makePrincipal(
      'SYSTEM_KERNEL',
      'oc:principal:system-kernel:compiler-1',
      'k-compiler-1',
      compilerKp,
      kernelIdentity.principal.kernel_measurement_digest
    ),
    kp: compilerKp,
  };
  const author: KeyedPrincipal = {
    principal: makePrincipal('AUTONOMOUS_AGENT', 'oc:principal:agent:ext-author', 'k-author-1', authorKp),
    kp: authorKp,
  };

  const rootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [
      custodian1.principal,
      signer2.principal,
      breaker1.principal,
      proposerRoot.principal,
    ],
    epoch: 1,
  };

  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: { epoch: 1, revoked: [] },
  });

  const frontier = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot([]),
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    frontier_digest: frontierDigest,
    signer_principal: custodian1.principal,
    signature: signDigestEd25519(frontierDigest, custodian1.principal, custodian1.kp.privateKeyHex),
  };

  const allVerifierPrincipals = [
    verifier.principal,
    compiler.principal,
    proofDefaultId.principal,
    govDefaultId.principal,
    kernelIdentity.principal,
  ];
  const proofKinds = [
    'STRUCTURAL_SCHEMA',
    'TCB_FORMAL_SPEC',
    'BLAST_RADIUS_DIGEST',
    'SIGNOFF_ATTESTATION',
    'CIRCUIT_BREAKER',
    'AUTONOMY_POLICY',
    'DESIGN_A11Y',
    'CLAIM_EVIDENCE',
    'PARITY_CERT',
    'MIGRATION_CODEC',
    'FSM_STATIC',
    'EDGE_RENDER',
    'CANARY_TELEMETRY',
    'ROLLBACK_TRIGGER',
    'COUNTEREXAMPLE_WITNESS',
    'CAUSAL_EVIDENCE',
    'NEUROSYMBOLIC_VETO',
  ];
  const verifiersByKind: Record<string, any[]> = {};
  for (const kind of proofKinds) {
    verifiersByKind[kind] = allVerifierPrincipals;
  }

  const trustedVerifiers = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: allVerifierPrincipals.map((v) => v.id) },
    }),
    verifiers_by_kind: verifiersByKind,
  };

  const verifierKeysByKeyId: Record<string, string> = {
    [verifier.principal.key_id]: verifier.kp.privateKeyHex,
    [compiler.principal.key_id]: compiler.kp.privateKeyHex,
    [proofDefaultId.principal.key_id]: proofDefaultId.privateKeyHex,
    [govDefaultId.principal.key_id]: govDefaultId.privateKeyHex,
    [kernelIdentity.principal.key_id]: kernelIdentity.privateKeyHex,
  };

  const globalScope = {
    brand: { mode: 'ALL', values: [] },
    region: { mode: 'ALL', values: [] },
    locale: { mode: 'ALL', values: [] },
    channel: { mode: 'ALL', values: [] },
  };

  const committedMerkleRoots: any[] = [];

  const makeDigest = (label: string, domain = 'proposal') =>
    ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain,
      profile: 'OC-CANON-JSON-v1',
      value: { label },
    });

  let seq = 1;
  const makeRootToken: TrustUniverse['makeRootToken'] = ({
    subject = custodian1,
    issuer = custodian1,
    actions,
    latticeScope = globalScope,
    subsystemIds,
    nodePrefixes = ['*'],
    maxBlastRadiusTier = 'CRITICAL',
    tokenId,
    nonce,
  }) => {
    const n = nonce ?? `nonce-wb-tok-${seq++}`;
    const body = {
      token_id: tokenId ?? `tok:wb:${seq++}`,
      issuer: issuer.principal,
      subject: subject.principal,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: subsystemIds
          ? { mode: 'EXACT_SET', values: subsystemIds }
          : { mode: 'ALL', values: [] },
        node_prefixes: nodePrefixes,
        max_blast_radius_tier: maxBlastRadiusTier,
      },
      not_before_tx: 0,
      not_after_tx: 100_000,
      not_before_utc_ms: NOW_UTC_MS - 3_600_000,
      not_after_utc_ms: NOW_UTC_MS + 86_400_000,
      max_delegation_depth: 3,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: n,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, issuer.principal, issuer.kp.privateKeyHex),
    };
  };

  const makeQuorum: TrustUniverse['makeQuorum'] = ({
    ceremonyKind,
    targetDigest,
    signers,
    thresholdM = signers.length,
    policyId = 'pol:objectcore.ai:genesis-v1',
    nonce,
    tx = NOW_TX,
    utcMs = NOW_UTC_MS,
  }) => {
    const qNonce = nonce ?? `q-nonce-wb-${seq++}`;
    const body = {
      attestation_id: `att:wb:${seq++}`,
      ceremony_kind: ceremonyKind,
      target_digest: targetDigest,
      policy_id: policyId,
      threshold_m: thresholdM,
      eligible_root_count_n: 3,
      root_set_digest: rootAnchor,
      nonce: qNonce,
      issued_at_tx: tx - 1,
      expires_at_tx: tx + 10_000,
      issued_at_utc_ms: utcMs - 1_000,
      expires_at_utc_ms: utcMs + 3_600_000,
    };
    const challengeDigest = computeQuorumChallengeDigest(body);
    return {
      ...body,
      signatures: signers.map((s) => ({
        principal_id: s.principal,
        key_id: s.principal.key_id,
        signed_at_tx: tx,
        signature: signDigestEd25519(challengeDigest, s.principal, s.kp.privateKeyHex),
      })),
    };
  };

  const makeCommittedProofReceipt: TrustUniverse['makeCommittedProofReceipt'] = ({
    receiptId,
    proofKind,
    predicateId,
    artifactDigest,
    proposerId,
    latticeScope = globalScope,
    verifierOverride = verifier,
    tx = NOW_TX,
    utcMs = NOW_UTC_MS,
  }) => {
    const body = {
      receipt_id: receiptId,
      proof_kind: proofKind,
      artifact_digest: artifactDigest,
      predicate_id: predicateId,
      lattice_scope: latticeScope,
      verifier_principal: verifierOverride.principal,
      proposer_principal_id: proposerId,
      issued_at_tx: tx - 1,
      valid_until_tx: tx + 50_000,
      issued_at_utc_ms: utcMs - 1_000,
      valid_until_utc_ms: utcMs + 86_400_000,
      counterexample_digest: null,
    };
    const leafDigest = computeProofReceiptDigest(body);
    const merkleRoot = computeMerkleRoot([leafDigest]);
    const proof = buildMerkleProof([leafDigest], 0);
    const withMerkle = {
      ...body,
      merkle_root: merkleRoot,
      merkle_leaf_index: 0,
      merkle_inclusion_path: proof.steps,
    };
    const receipt_digest = computeProofReceiptDigest(withMerkle);
    committedMerkleRoots.push(merkleRoot);
    return {
      merkleRoot,
      receipt: {
        ...withMerkle,
        receipt_digest,
        signature: signDigestEd25519(
          receipt_digest,
          verifierOverride.principal,
          verifierOverride.kp.privateKeyHex
        ),
      },
    };
  };

  const makeProofBundle: TrustUniverse['makeProofBundle'] = ({
    bundleId,
    artifactDigest,
    coord,
    kinds = ['STRUCTURAL_SCHEMA'],
    latticeScope = globalScope,
  }) => {
    const unsignedReceipts = kinds.map((kind, idx) => ({
      receipt_id: `rcpt:${bundleId}:${idx}`,
      proof_kind: kind,
      artifact_digest: artifactDigest,
      predicate_id: `OC-PROOF-${kind}`,
      lattice_scope: latticeScope,
      verifier_principal: verifier.principal,
      proposer_principal_id: author.principal.id,
      issued_at_tx: NOW_TX,
      valid_until_tx: NOW_TX + 50_000,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 86_400_000,
      counterexample_digest: null,
    }));
    const preLeafDigests = unsignedReceipts.map((r) => computeProofReceiptDigest(r));
    const merkleRoot = computeMerkleRoot(preLeafDigests);
    committedMerkleRoots.push(merkleRoot);

    const receipts = unsignedReceipts.map((r, idx) => {
      const withMerkle = {
        ...r,
        merkle_root: merkleRoot,
        merkle_leaf_index: idx,
        merkle_inclusion_path: buildMerkleProof(preLeafDigests, idx).steps,
      };
      const receipt_digest = computeProofReceiptDigest(withMerkle);
      return {
        ...withMerkle,
        receipt_digest,
        signature: signDigestEd25519(receipt_digest, verifier.principal, verifier.kp.privateKeyHex),
      };
    });

    const sortedReceipts = proofVerifier.sortProofReceiptsCanonical(receipts);
    const txCommitHash = makeDigest(`branch:${bundleId}`, 'branch');
    const bundleBody = {
      bundle_id: bundleId,
      target_artifact_digest: artifactDigest,
      target_coord: coord,
      tx_commit_hash: txCommitHash,
      merkle_root: merkleRoot,
      receipts: sortedReceipts,
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: NOW_TX,
      compiler_principal: compiler.principal,
    };
    const bundle_digest = proofVerifier.computeProofBundleDigest(bundleBody);
    return {
      ...bundleBody,
      bundle_digest,
      compiler_signature: signDigestEd25519(bundle_digest, compiler.principal, compiler.kp.privateKeyHex),
    };
  };

  const policyBodyBase = {
    policy_id: 'pol:objectcore.ai:genesis-v1',
    root_key_set: rootKeySet,
    m_of_n_threshold: 2,
    eligible_root_count_n: 3,
    role_bindings: [
      { principal: custodian1.principal, roles: ['TCB_CUSTODIAN'] },
      { principal: signer2.principal, roles: ['CONSTITUTIONAL_SIGNER', 'TCB_CUSTODIAN'] },
      { principal: breaker1.principal, roles: ['EMERGENCY_BREAKER'] },
      { principal: proposerRoot.principal, roles: ['CONSTITUTIONAL_SIGNER'] },
    ],
    immutable_l0_packages: [
      '@objectcore/tcb-kernel',
      '@objectcore/crypto-proofs',
      '@objectcore/capability-tokens',
    ],
    emergency_frozen: false,
  };
  const policyDigest = computePolicyContractDigest(policyBodyBase);
  const genesisQuorum = makeQuorum({
    ceremonyKind: 'GENESIS_BOOT',
    targetDigest: policyDigest,
    signers: [custodian1, signer2],
    thresholdM: 2,
    policyId: policyBodyBase.policy_id,
    nonce: 'nonce-genesis-quorum-1',
  });
  const policy = {
    ...policyBodyBase,
    policy_digest: policyDigest,
    quorum_attestation: genesisQuorum,
  };

  const makeBudget = (teamId: string, maxTier: string, maxBlast: string) => {
    const b = {
      budget_id: `budget:${teamId.toLowerCase()}:v1`,
      team_id: teamId,
      lattice_scope: globalScope,
      max_autonomy_tier: maxTier,
      max_blast_radius_tier: maxBlast,
      max_impact_score_bps: 7000,
      max_daily_compute_usd_cents: 100_000,
      max_daily_external_spend_usd_cents: 25_000,
      max_concurrent_speculative_branches: 16,
      min_neurosymbolic_confidence_bps: 8000,
      required_quorum_m: 2,
      mandatory_hmc_actions: ['TCB_AMEND', 'SCHEMA_BREAKING', 'AUTONOMY_CEILING_ELEVATION'],
      effective_tx: NOW_TX,
    };
    return {
      ...b,
      budget_digest: computeAutonomyBudgetDigest(b),
    };
  };

  const budgets = [
    makeBudget('ENGINEERING', 'A2', 'HIGH'),
    makeBudget('EXPERIENCE', 'A2', 'MEDIUM'),
    makeBudget('DELIVERY', 'A2', 'HIGH'),
    makeBudget('SELF_IMPROVEMENT', 'A2', 'MEDIUM'),
  ];

  const allBootAndSubsystemCaps = [
    'OC-CAP-BOOT-GENESIS',
    'OC-CAP-BOOT-MINT-ROLE',
    'OC-CAP-BOOT-ENFORCE',
    'OC-CAP-BOOT-SERVE',
    'OC-CAP-GOV-CUSTODY',
    'OC-CAP-GOV-BUDGET-EVAL',
    'OC-CAP-GOV-APPROVAL-CREATE',
    'OC-CAP-GOV-TELEMETRY-WRITE',
    'OC-CAP-GRAPH-READ',
    'OC-CAP-GRAPH-WRITE',
    'OC-CAP-GRAPH-SCHEMA-WRITE',
    'OC-CAP-GRAPH-BRANCH-FORK',
    'OC-CAP-GRAPH-BRANCH-DIFF',
    'OC-CAP-GRAPH-BRANCH-MERGE',
    'OC-CAP-GRAPH-LATTICE-WRITE',
    'OC-CAP-PROOF-READ',
    'OC-CAP-PROOF-COMPILE',
    'OC-CAP-PROOF-DESIGN-A11Y',
    'OC-CAP-PROOF-VERIFY-CLAIM',
    'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
    'OC-CAP-PROOF-EDGE-VERIFY',
    'OC-CAP-EXT-REGISTER',
    'OC-CAP-EXT-READ',
    'OC-CAP-EXT-RESOLVE',
    'OC-CAP-EXT-GOVERN',
    'OC-CAP-EXT-HOTSWAP',
    'OC-CAP-PROTO-TRANSPORT-REGISTER',
    'OC-CAP-PROTO-BIND',
    'OC-CAP-PROTO-SESSION-OPEN',
    'OC-CAP-PROTO-QUERY',
    'OC-CAP-PROTO-SIMULATE',
    'OC-CAP-PROTO-ACT',
    'OC-CAP-PROTO-DELEGATE',
    'OC-CAP-SURF-COMPILE',
    'OC-CAP-SURF-READ',
    'OC-CAP-SURF-PROVE',
    'OC-CAP-CTRL-INSPECT',
    'OC-CAP-CTRL-DOSSIER-CREATE',
    'OC-CAP-CTRL-QUORUM-SIGN',
    'OC-CAP-CTRL-SYSTEM-SWEEP',
    'OC-CAP-CTRL-AUTONOMY-CALIBRATE',
    'OC-CAP-CTRL-CIRCUIT-TRIP',
    'OC-CAP-CTRL-CIRCUIT-RESET',
    'OC-CAP-FSM-SPEC-REGISTER',
    'OC-CAP-FSM-SPEC-READ',
    'OC-CAP-FSM-INSTANCE-CREATE',
    'OC-CAP-FSM-INSTANCE-READ',
    'OC-CAP-FSM-TRANSITION-EXECUTE',
    'OC-CAP-FSM-TRANSITION-SIMULATE',
    'OC-CAP-DECIDE-GATE',
    'OC-CAP-DECIDE-CAUSAL',
    'OC-CAP-DECIDE-EVAL-REGISTER',
    'OC-CAP-DECIDE-INFER',
    'OC-CAP-DECIDE-GOVERN',
    'OC-CAP-MEM-READ',
    'OC-CAP-MEM-WRITE',
    'OC-CAP-MEM-QUOTA-WRITE',
    'OC-CAP-LIFT-EXECUTE',
    'OC-CAP-LIFT-CONFLICT-RESOLVE',
    'OC-CAP-PARITY-CERTIFY',
    'OC-CAP-PARITY-VERIFY',
    'OC-CAP-CUTOVER-INIT',
    'OC-CAP-CUTOVER-SHADOW',
    'OC-CAP-CUTOVER-CDC-SYNC',
    'OC-CAP-CUTOVER-ADVANCE',
    'OC-CAP-CUTOVER-ROLLBACK',
    'OC-CAP-CUTOVER-DECOMMISSION',
    'OC-CAP-ENG-BRANCH',
    'OC-CAP-ENG-GOVERN',
    'OC-CAP-ENG-SCHEDULE',
    'OC-CAP-ENG-VERIFY',
    'OC-CAP-ENG-SHADOW',
    'OC-CAP-ENG-GATE',
    'OC-CAP-ENG-PROMOTE',
    'OC-CAP-ENG-ROLLBACK',
    'OC-CAP-ENG-TELEMETRY',
    'OC-CAP-EXP-EXPERIMENT',
    'OC-CAP-EXP-ARCHIVE',
    'OC-CAP-EXP-BRANCH',
    'OC-CAP-EXP-COMPILE',
    'OC-CAP-EXP-VERIFY',
    'OC-CAP-EXP-CLAIM-VERIFY',
    'OC-CAP-EXP-PUBLISH',
    'OC-CAP-EXP-ROLLBACK',
    'OC-CAP-EXP-TELEMETRY',
    'OC-CAP-DELIV-TENANT-PROVISION',
    'OC-CAP-DELIV-ADAPTER-ADMIT',
    'OC-CAP-DELIV-PIPELINE-RUN',
    'OC-CAP-DELIV-TRIAGE',
    'OC-CAP-DELIV-CUTOVER-LAUNCH',
    'OC-CAP-DELIV-TELEMETRY-PUBLISH',
    'OC-CAP-IMP-OBSERVE',
    'OC-CAP-IMP-BRANCH',
    'OC-CAP-IMP-PROVE',
    'OC-CAP-IMP-PROMOTE',
    'OC-CAP-TCB-VERIFY',
    'OC-CAP-TCB-PROPOSE-UPGRADE',
  ];

  const rootBootToken = makeRootToken({
    subject: custodian1,
    issuer: custodian1,
    actions: allBootAndSubsystemCaps,
    tokenId: 'tok:wb:root-boot',
    nonce: 'nonce-root-boot-1',
  });

  return {
    nowTx: NOW_TX,
    nowUtcMs: NOW_UTC_MS,
    evalTimeNs: EVAL_TIME_NS,
    ctx: { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS },
    globalScope,
    rootAnchor,
    rootKeySet,
    frontier,
    trustedVerifiers,
    committedMerkleRoots,
    verifierKeysByKeyId,
    custodian1,
    signer2,
    breaker1,
    proposerRoot,
    proposer,
    verifier,
    compiler,
    author,
    kernelIdentity,
    policy,
    budgets,
    rootBootToken,
    makeDigest,
    makeRootToken,
    makeQuorum,
    makeCommittedProofReceipt,
    makeProofBundle,
  };
}
/* eslint-enable @typescript-eslint/no-explicit-any */
