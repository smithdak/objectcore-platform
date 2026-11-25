import { describe, expect, it } from 'vitest';
import { computeHandshakeRequestDigest as computeA2aHandshakeDigest } from '@objectcore/agent-a2a';
import {
  computeSessionHandshakeDigest as computeMcpHandshakeDigest,
  createDefaultMcpTransportSpec,
} from '@objectcore/agent-mcp';
import {
  computeSessionHandshakeDigest as computeOcapHandshakeDigest,
  createOcapTransportSpec,
} from '@objectcore/agent-ocap';
import {
  computeCapabilityTokenDigest,
  computeQuorumChallengeDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  BootstrapCompanyRole_VARIANTS,
  ContractError,
  OC_CTR_BOOT_001_METADATA,
  type AgentActionEnvelope,
  type AutonomyBudget,
  type BootstrapCompanyRole,
  type ConstitutionalPolicyContract,
  type GenesisBootRequest,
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
  contentDigestEquals,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import type {
  ExtensionManifest,
  ProofBundle,
} from '@objectcore/decision-contracts';
import { computeExtensionManifestDigest } from '@objectcore/extension-registry';
import type { LatticeCoord } from '@objectcore/graph-contracts';
import {
  computeProofBundleDigest,
  sortProofReceiptsCanonical,
} from '@objectcore/proof-verifier';
import type {
  ProtocolFamily,
  ProtocolTransportSpec,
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
import { createDefaultKernelIdentity } from '@objectcore/tcb-kernel';
import {
  computeAgentActionEnvelopeDigest,
  createBootContractsApp,
  createBootstrapKernel,
  GENESIS_COMPANY_SCHEMAS,
  GLOBAL_LATTICE_SCOPE,
  type BootstrapKernelEvent,
} from '../src/index.js';

const NOW_TX = 100;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const OBJECTCORE_WEB_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: '*',
  locale: '*',
  channel: 'human_web',
};

const OBJECTCORE_MCP_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: '*',
  locale: '*',
  channel: 'agent_mcp',
};

const ALL_BOOT_AND_SUBSYSTEM_CAPS = [
  'OC-CAP-BOOT-GENESIS',
  'OC-CAP-BOOT-MINT-ROLE',
  'OC-CAP-BOOT-ENFORCE',
  'OC-CAP-BOOT-SERVE',
  'OC-CAP-GOV-CUSTODY',
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-SCHEMA-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-LATTICE-WRITE',
  'OC-CAP-PROOF-READ',
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
  'OC-CAP-PROTO-TRANSPORT-REGISTER',
  'OC-CAP-PROTO-SESSION-OPEN',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
  'OC-CAP-SURF-COMPILE',
  'OC-CAP-SURF-READ',
];

interface BootUniverse {
  rootAnchor: ContentDigest;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  author: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  policy: ConstitutionalPolicyContract;
  genesisQuorum: QuorumAttestation;
  budgets: AutonomyBudget[];
  rootBootToken: CapabilityToken;
  makeRootToken: (actions: string[], scope?: LatticeScopeDescriptor) => CapabilityToken;
  makeProofBundle: (
    artifactDigest: ContentDigest,
    coord?: LatticeCoord,
    overrideKinds?: ProofKind[]
  ) => ProofBundle;
  makeTransportSuite: (
    families?: ProtocolFamily[]
  ) => {
    bundles: ProofBundle[];
    manifests: ExtensionManifest[];
    specs: ProtocolTransportSpec[];
  };
  makeGenesisRequest: (overrides?: Partial<GenesisBootRequest>) => GenesisBootRequest;
}

function createBootUniverse(): BootUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const authorKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { universe: 's22-bootstrap-kernel-test', epoch: 1 },
  });

  const kernelId = createDefaultKernelIdentity(rootAnchor);

  const root1P: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:custodian-1',
    key_id: 'root1-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const root2P: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:signer-2',
    key_id: 'root2-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root2Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const authorP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:transport-author',
    key_id: 'author-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: authorKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:s04-verifier',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelId.principal.kernel_measurement_digest,
  };

  const compilerP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:s04-compiler',
    key_id: 'compiler-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: compilerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelId.principal.kernel_measurement_digest,
  };

  const agentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:eng-worker-1',
    key_id: 'eng-worker-1-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1P, root2P],
    epoch: 1,
  };

  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: { epoch: 1, revoked: [] },
  });

  const frontier: RevocationFrontier = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 120_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot([]),
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    frontier_digest: frontierDigest,
    signer_principal: root1P,
    signature: signDigestEd25519(frontierDigest, root1P, root1Kp.privateKeyPem),
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifierP.id] },
    }),
    verifiers_by_kind: {
      STRUCTURAL_SCHEMA: [verifierP],
      TCB_FORMAL_SPEC: [verifierP],
    },
  };

  const policyBodyBase = {
    policy_id: 'pol:objectcore-ai:genesis-v1',
    root_key_set: rootKeySet,
    m_of_n_threshold: 2,
    eligible_root_count_n: 2,
    role_bindings: [
      { principal: root1P, roles: ['TCB_CUSTODIAN' as const] },
      { principal: root2P, roles: ['CONSTITUTIONAL_SIGNER' as const] },
    ],
    immutable_l0_packages: ['@objectcore/tcb-kernel'],
    emergency_frozen: false,
  };
  const policyDigest = computePolicyContractDigest(policyBodyBase);

  const challengeDigest = computeQuorumChallengeDigest({
    ceremony_kind: 'GENESIS_BOOT',
    target_digest: policyDigest,
    policy_id: policyBodyBase.policy_id,
    threshold_m: 2,
    root_set_digest: rootAnchor,
    nonce: 'nonce-genesis-quorum-1',
    expires_at_tx: NOW_TX + 500,
    expires_at_utc_ms: NOW_UTC_MS + 600_000,
  });

  const genesisQuorum: QuorumAttestation = {
    attestation_id: 'att:genesis:1',
    ceremony_kind: 'GENESIS_BOOT',
    target_digest: policyDigest,
    policy_id: policyBodyBase.policy_id,
    threshold_m: 2,
    eligible_root_count_n: 2,
    root_set_digest: rootAnchor,
    nonce: 'nonce-genesis-quorum-1',
    issued_at_tx: NOW_TX,
    expires_at_tx: NOW_TX + 500,
    issued_at_utc_ms: NOW_UTC_MS,
    expires_at_utc_ms: NOW_UTC_MS + 600_000,
    signatures: [
      {
        principal_id: root1P,
        key_id: root1P.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, root1P, root1Kp.privateKeyPem),
      },
      {
        principal_id: root2P,
        key_id: root2P.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, root2P, root2Kp.privateKeyPem),
      },
    ],
  };

  const policy: ConstitutionalPolicyContract = {
    ...policyBodyBase,
    policy_digest: policyDigest,
    quorum_attestation: genesisQuorum,
  };

  const budgetBody: Omit<AutonomyBudget, 'budget_digest'> = {
    budget_id: 'budget:eng:genesis',
    team_id: 'ENGINEERING',
    lattice_scope: GLOBAL_LATTICE_SCOPE,
    max_autonomy_tier: 'A2',
    max_blast_radius_tier: 'MEDIUM',
    max_impact_score_bps: 3000,
    max_daily_compute_usd_cents: 100_000,
    max_daily_external_spend_usd_cents: 10_000,
    max_concurrent_speculative_branches: 16,
    min_neurosymbolic_confidence_bps: 8500,
    required_quorum_m: 2,
    mandatory_hmc_actions: ['TCB_AMEND', 'SCHEMA_BREAKING'],
    effective_tx: NOW_TX,
  };
  const budgets: AutonomyBudget[] = [
    {
      ...budgetBody,
      budget_digest: computeAutonomyBudgetDigest(budgetBody),
    },
  ];

  let tokSeq = 1;
  const makeRootToken = (
    actions: string[],
    scope: LatticeScopeDescriptor = GLOBAL_LATTICE_SCOPE
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok:boot:root:${tokSeq++}`,
      issuer: root1P,
      subject: root1P,
      actions,
      lattice_scope: scope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'ALL', values: [] },
        node_prefixes: ['*'],
        max_blast_radius_tier: 'CRITICAL',
      },
      not_before_tx: 0,
      not_after_tx: 10_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      max_delegation_depth: 3,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-tok-${tokSeq}`,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, root1P, root1Kp.privateKeyPem),
    };
  };

  const rootBootToken = makeRootToken(ALL_BOOT_AND_SUBSYSTEM_CAPS);

  let bundleSeq = 1;
  const makeProofBundle = (
    artifactDigest: ContentDigest,
    coord: LatticeCoord = OBJECTCORE_WEB_COORD,
    overrideKinds: ProofKind[] = ['STRUCTURAL_SCHEMA'],
    receiptScope: LatticeScopeDescriptor = GLOBAL_LATTICE_SCOPE
  ): ProofBundle => {
    const latticeScope: LatticeScopeDescriptor = receiptScope;

    const unsignedReceipts: Omit<
      ProofReceipt,
      'merkle_root' | 'merkle_leaf_index' | 'merkle_inclusion_path' | 'receipt_digest' | 'signature'
    >[] = overrideKinds.map((kind, idx) => ({
      receipt_id: `rcpt:boot:${bundleSeq}:${idx}`,
      proof_kind: kind,
      artifact_digest: artifactDigest,
      predicate_id: `OC-PROOF-${kind}`,
      lattice_scope: latticeScope,
      verifier_principal: verifierP,
      proposer_principal_id: authorP.id,
      issued_at_tx: NOW_TX,
      valid_until_tx: NOW_TX + 1000,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 3_600_000,
      counterexample_digest: null,
    }));

    const preLeafDigests = unsignedReceipts.map((r) =>
      computeProofReceiptDigest(r)
    );
    const merkleRoot = computeMerkleRoot(preLeafDigests);

    const receipts: ProofReceipt[] = unsignedReceipts.map((r, idx) => {
      const receiptWithMerkle: Omit<ProofReceipt, 'receipt_digest' | 'signature'> = {
        ...r,
        merkle_root: merkleRoot,
        merkle_leaf_index: idx,
        merkle_inclusion_path: buildMerkleProof(preLeafDigests, idx).steps,
      };
      const receipt_digest = computeProofReceiptDigest(receiptWithMerkle);
      return {
        ...receiptWithMerkle,
        receipt_digest,
        signature: signDigestEd25519(
          receipt_digest,
          verifierP,
          verifierKp.privateKeyPem
        ),
      };
    });

    const sortedReceipts = sortProofReceiptsCanonical(receipts);
    const txCommitHash = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'branch',
      profile: 'OC-CANON-JSON-v1',
      value: { bundleSeq },
    });

    const bundleBody: Omit<ProofBundle, 'bundle_digest' | 'compiler_signature'> = {
      bundle_id: `bundle:boot-transport:${bundleSeq++}`,
      target_artifact_digest: artifactDigest,
      target_coord: coord,
      tx_commit_hash: txCommitHash,
      merkle_root: merkleRoot,
      receipts: sortedReceipts,
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: NOW_TX,
      compiler_principal: compilerP,
    };

    const bundle_digest = computeProofBundleDigest(bundleBody);
    return {
      ...bundleBody,
      bundle_digest,
      compiler_signature: signDigestEd25519(
        bundle_digest,
        compilerP,
        compilerKp.privateKeyPem
      ),
    };
  };

  const makeTransportSuite = (
    families: ProtocolFamily[] = ['OCAP', 'MCP', 'A2A']
  ) => {
    const bundles: ProofBundle[] = [];
    const manifests: ExtensionManifest[] = [];
    const specs: ProtocolTransportSpec[] = [];

    for (const fam of families) {
      const transportId = `oc-transport-${fam.toLowerCase()}-genesis-v1`;
      const artifactDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: { transportId, fam, version: '1.0.0' },
      });

      const manifestBody: Omit<
        ExtensionManifest,
        'manifest_digest' | 'author_signature'
      > = {
        extension_id: transportId,
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        host_contract_id: 'OC-CTR-PROTO-001',
        min_host_contract_semver: '1.0.0',
        additive_only_verified: true,
        unknown_preservation: true,
        codec_descriptor: null,
        declared_capabilities: [
          'OC-CAP-PROTO-QUERY',
          'OC-CAP-PROTO-SIMULATE',
          'OC-CAP-PROTO-ACT',
        ],
        lattice_scope: GLOBAL_LATTICE_SCOPE,
        artifact_digest: artifactDigest,
        author_principal: authorP,
      };

      const manifest_digest = computeExtensionManifestDigest(manifestBody);
      const manifest: ExtensionManifest = {
        ...manifestBody,
        manifest_digest,
        author_signature: signDigestEd25519(
          manifest_digest,
          authorP,
          authorKp.privateKeyPem
        ),
      };

      let spec: ProtocolTransportSpec;
      if (fam === 'OCAP') {
        spec = createOcapTransportSpec({
          transport_id: transportId,
          manifest_digest,
          author_identity: {
            principal: authorP,
            privateKeyHex: authorKp.privateKeyHex,
          },
        });
      } else if (fam === 'MCP') {
        spec = createDefaultMcpTransportSpec({
          transportId,
          manifestDigest: manifest_digest,
          authorPrincipal: authorP,
          authorPrivateKey: authorKp.privateKeyHex,
        });
      } else {
        spec = {
          transport_id: transportId,
          protocol_family: 'A2A',
          semver: { major: 1, minor: 0, patch: 0 },
          supported_cap_vec: [
            'OC-CAP-PROTO-QUERY',
            'OC-CAP-PROTO-SIMULATE',
            'OC-CAP-PROTO-ACT',
          ],
          codec_profile: 'OC-CANON-JSON-v1',
          max_frame_bytes: 1_048_576,
          extension_point_id: 'OC-REG-PROTOCOL-TRANSPORT',
          manifest_digest,
          author_signature: signDigestEd25519(
            manifest_digest,
            authorP,
            authorKp.privateKeyPem
          ),
        };
      }

      bundles.push(makeProofBundle(artifactDigest, OBJECTCORE_WEB_COORD));
      manifests.push(manifest);
      specs.push(spec);
    }

    return { bundles, manifests, specs };
  };

  const makeGenesisRequest = (
    overrides: Partial<GenesisBootRequest> = {}
  ): GenesisBootRequest => {
    const suite = makeTransportSuite(['OCAP', 'MCP', 'A2A']);
    return {
      genesis_id: 'genesis:objectcore.ai:day1',
      policy,
      root_key_set: rootKeySet,
      genesis_quorum: genesisQuorum,
      initial_budgets: budgets,
      initial_lattice_coords: [OBJECTCORE_WEB_COORD, OBJECTCORE_MCP_COORD],
      revocation_frontier: frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [rootBootToken],
      trusted_verifiers: trustedVerifiers,
      transport_proof_bundles: suite.bundles,
      required_transport_proof_kinds: ['STRUCTURAL_SCHEMA'],
      initial_transport_manifests: suite.manifests,
      initial_transport_specs: suite.specs,
      ...overrides,
    };
  };

  return {
    rootAnchor,
    root1: { principal: root1P, kp: root1Kp },
    root2: { principal: root2P, kp: root2Kp },
    author: { principal: authorP, kp: authorKp },
    verifier: { principal: verifierP, kp: verifierKp },
    compiler: { principal: compilerP, kp: compilerKp },
    agent: { principal: agentP, kp: agentKp },
    rootKeySet,
    frontier,
    trustedVerifiers,
    policy,
    genesisQuorum,
    budgets,
    rootBootToken,
    makeRootToken,
    makeProofBundle,
    makeTransportSuite,
    makeGenesisRequest,
  };
}

function buildRoleMintPayload(params: {
  u: BootUniverse;
  role: BootstrapCompanyRole;
  actions: string[];
  parentToken?: CapabilityToken;
  childSubject?: PrincipalId;
  childKeypair?: Ed25519Keypair;
  childLatticeScope?: LatticeScopeDescriptor;
  transportFamily?: ProtocolFamily;
  transportId?: string;
  handshakeCapVec?: string[];
  nonceSuffix?: string;
}) {
  const {
    u,
    role,
    actions,
    parentToken = u.rootBootToken,
    childSubject = u.agent.principal,
    childKeypair = u.agent.kp,
    childLatticeScope = GLOBAL_LATTICE_SCOPE,
    transportFamily = 'MCP',
    transportId = 'oc-transport-mcp-genesis-v1',
    handshakeCapVec = ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'],
    nonceSuffix = '1',
  } = params;

  const resourceScope = {
    tenant_ids: { mode: 'ALL' as const, values: [] },
    subsystem_ids: { mode: 'ALL' as const, values: [] },
    node_prefixes: ['*'],
    max_blast_radius_tier: 'LOW' as const,
  };

  const tokenId = `tok:role:${role}:${nonceSuffix}`;
  const nonce = `nonce-role-${nonceSuffix}`;
  const childBody: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: parentToken.subject,
    subject: childSubject,
    actions,
    lattice_scope: childLatticeScope,
    resource_scope: resourceScope,
    not_before_tx: NOW_TX,
    not_after_tx: NOW_TX + 500,
    not_before_utc_ms: NOW_UTC_MS,
    not_after_utc_ms: NOW_UTC_MS + 600_000,
    max_delegation_depth: 1,
    parent_token_hash: parentToken.token_digest,
    root_quorum_hash: parentToken.root_quorum_hash,
    revocation_epoch: u.frontier.frontier_epoch,
    nonce,
  };

  const childDigest = computeCapabilityTokenDigest(childBody);
  const issuerSignature = signDigestEd25519(
    childDigest,
    u.root1.principal,
    u.root1.kp.privateKeyPem
  );

  const childToken: CapabilityToken = {
    ...childBody,
    token_digest: childDigest,
    signature: issuerSignature,
  };

  const handshakeBase: Omit<SessionHandshakeRequest, 'client_signature'> = {
    protocol_family: transportFamily,
    transport_id: transportId,
    client_principal: childSubject,
    cap_token_chain: [parentToken, childToken],
    revocation_frontier: u.frontier,
    requested_lattice_scope: childLatticeScope,
    requested_resource_scope: resourceScope,
    client_version: { major: 1, minor: 0, patch: 0 },
    client_cap_vec: handshakeCapVec,
    nonce: `hs-${role}-${nonceSuffix}`,
    eval_time_tx: NOW_TX,
    eval_time_ns: EVAL_TIME_NS,
  };

  const hsInputForDigest: SessionHandshakeRequest = {
    ...handshakeBase,
    client_signature: {
      sig_alg: 'ed25519',
      key_id: childSubject.key_id,
      key_epoch: childSubject.key_epoch,
      signature_hex: '0'.repeat(128),
    },
  };
  const hsDigest =
    transportFamily === 'OCAP'
      ? computeOcapHandshakeDigest(hsInputForDigest)
      : transportFamily === 'A2A'
        ? computeA2aHandshakeDigest(hsInputForDigest)
        : computeMcpHandshakeDigest(hsInputForDigest);

  return {
    genesis_id: 'genesis:objectcore.ai:day1',
    target_role: role,
    attenuation_input: {
      token_id: tokenId,
      parent_chain: [parentToken],
      child_subject: childSubject,
      attenuated_actions: actions,
      attenuated_lattice_scope: childLatticeScope,
      attenuated_resource_scope: resourceScope,
      child_not_before_tx: NOW_TX,
      child_not_after_tx: NOW_TX + 500,
      child_not_before_utc_ms: NOW_UTC_MS,
      child_not_after_utc_ms: NOW_UTC_MS + 600_000,
      child_max_delegation_depth: 1,
      revocation_epoch: u.frontier.frontier_epoch,
      nonce,
      issuer_signature: issuerSignature,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    },
    session_handshake: {
      ...handshakeBase,
      client_signature: signDigestEd25519(
        hsDigest,
        childSubject,
        childKeypair.privateKeyPem
      ),
    },
    mintedChildToken: childToken,
  };
}

describe('OC-CTR-BOOT-001 @objectcore/bootstrap-kernel', () => {
  it('createBootContractsApp exposes all 4 OC-CTR-BOOT-001 contract operations', () => {
    const app = createBootContractsApp();
    for (const op of OC_CTR_BOOT_001_METADATA.operations) {
      expect(typeof (app as unknown as Record<string, unknown>)[op.name]).toBe(
        'function'
      );
    }
  });

  it('ExecuteGenesisBoot executes all 4 stages, pre-seeds OCAP/MCP/A2A into S14 & S07, and mints 4 least-privilege roles', () => {
    const u = createBootUniverse();
    const events: BootstrapKernelEvent[] = [];
    const kernel = createBootstrapKernel({
      genesisRootSigner: {
        principal: u.root1.principal,
        privateKeyHex: u.root1.kp.privateKeyHex,
      },
      onEvent: (e) => events.push(e),
    });

    const req = u.makeGenesisRequest();
    const seq = kernel.ExecuteGenesisBoot(req);

    expect(seq.genesis_id).toBe(req.genesis_id);
    expect(seq.stage).toBe('SELF_HOST_LOOP_ACTIVE');
    expect(contentDigestEquals(seq.tcb_root_digest, u.rootKeySet.root_set_digest)).toBe(
      true
    );
    expect(seq.registered_company_schemas).toEqual([...GENESIS_COMPANY_SCHEMAS]);
    expect(seq.minted_role_token_digests).toHaveLength(4);
    expect(seq.objectcore_web_agent_surface.tx_commit_hash).toEqual(
      seq.genesis_tx_commit
    );
    expect(seq.human_ir_digest.digest_hex).toHaveLength(64);
    expect(seq.parity_proof_digest.digest_hex).toHaveLength(64);
    expect(seq.boot_receipt.proof_kind).toBe('TCB_FORMAL_SPEC');

    // Verify S14 OC-REG-PROTOCOL-TRANSPORT has ACTIVE bindings for OCAP, MCP, and A2A
    const extRegistry = kernel.getExtensionRegistry();
    const activeTransportBindings = extRegistry.listFamilyExtensions(
      'OC-REG-PROTOCOL-TRANSPORT'
    );
    expect(activeTransportBindings).toHaveLength(3);
    expect(activeTransportBindings.every((b) => b.status === 'ACTIVE')).toBe(true);

    // Verify S07 adapters received their bound transports
    expect(
      kernel.getOcapServer().getBoundTransport('oc-transport-ocap-genesis-v1')
    ).toBeDefined();
    expect(
      kernel.getMcpAdapter().getBoundTransport('oc-transport-mcp-genesis-v1')
    ).toBeDefined();
    expect(
      kernel.getA2aAdapter().getBoundTransport('oc-transport-a2a-genesis-v1')
    ).toBeDefined();

    // Verify all 4 BootstrapCompanyRoles got attenuated tokens without L0 caps & active S07 sessions
    for (const role of BootstrapCompanyRole_VARIANTS) {
      const tok = kernel.getRoleCapability(role);
      expect(tok).toBeDefined();
      expect(tok!.actions).not.toContain('OC-CAP-TCB-ADMIT-L0');
      expect(tok!.actions).not.toContain('OC-CAP-TCB-ROTATE-ROOT');
      const sess = kernel.getRoleSession(role);
      expect(sess).toBeDefined();
      expect(sess!.session_id.length).toBeGreaterThan(0);
    }

    // Verify ledger events emitted (4 role mints + 1 genesis completed)
    const roleEvents = events.filter((e) => e.event_id === 'OC-EVT-BOOT-ROLE-MINTED');
    const genesisEvents = events.filter(
      (e) => e.event_id === 'OC-EVT-BOOT-GENESIS-COMPLETED'
    );
    expect(roleEvents).toHaveLength(4);
    expect(genesisEvents).toHaveLength(1);
  });

  it('ExecuteGenesisBoot succeeds without genesisRootSigner option using default kernel role provisioning', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();
    const seq = kernel.ExecuteGenesisBoot(u.makeGenesisRequest());

    expect(seq.stage).toBe('SELF_HOST_LOOP_ACTIVE');
    expect(seq.minted_role_token_digests).toHaveLength(4);
    for (const role of BootstrapCompanyRole_VARIANTS) {
      const tok = kernel.getRoleCapability(role);
      expect(tok).toBeDefined();
      expect(tok!.actions).not.toContain('OC-CAP-TCB-ADMIT-L0');
      expect(tok!.actions).not.toContain('OC-CAP-TCB-ROTATE-ROOT');
    }
  });

  it('ExecuteGenesisBoot rejects duplicate initialization with E_BOOT_ALREADY_INITIALIZED', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();
    const req = u.makeGenesisRequest();

    kernel.ExecuteGenesisBoot(req);
    expect(() => kernel.ExecuteGenesisBoot(req)).toThrowError(ContractError);
    try {
      kernel.ExecuteGenesisBoot(req);
    } catch (err) {
      expect((err as ContractError).code).toBe('E_BOOT_ALREADY_INITIALIZED');
    }
  });

  it('ExecuteGenesisBoot rejects missing OC-CAP-BOOT-GENESIS with E_BOOT_UNAUTHORIZED_CAPABILITY', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();
    const badToken = u.makeRootToken(['OC-CAP-BOOT-SERVE']);
    const req = u.makeGenesisRequest({ cap_token_chain: [badToken] });

    expect(() => kernel.ExecuteGenesisBoot(req)).toThrowError(
      /\[E_BOOT_UNAUTHORIZED_CAPABILITY\]/
    );
  });

  it('ExecuteGenesisBoot rejects invalid GENESIS_BOOT quorum with E_BOOT_GENESIS_QUORUM_FAILED', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();

    // Wrong ceremony kind
    const wrongCeremonyReq = u.makeGenesisRequest({
      genesis_quorum: {
        ...u.genesisQuorum,
        ceremony_kind: 'TCB_MUTATION',
      },
    });
    expect(() => kernel.ExecuteGenesisBoot(wrongCeremonyReq)).toThrowError(
      /\[E_BOOT_GENESIS_QUORUM_FAILED\]/
    );

    // Insufficient M-of-N threshold (1-of-2 when policy requires 2-of-2)
    const lowThresholdReq = u.makeGenesisRequest({
      genesis_quorum: {
        ...u.genesisQuorum,
        threshold_m: 1,
        signatures: [u.genesisQuorum.signatures[0]],
      },
    });
    expect(() => kernel.ExecuteGenesisBoot(lowThresholdReq)).toThrowError(
      /\[E_BOOT_GENESIS_QUORUM_FAILED\]/
    );
  });

  it('ExecuteGenesisBoot fails closed with E_BOOT_GENESIS_PROOF_INVALID on transport alignment or ProofBundle failure', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();

    // 1. Missing A2A transport family
    const incompleteSuite = u.makeTransportSuite(['OCAP', 'MCP']);
    expect(() =>
      kernel.ExecuteGenesisBoot(
        u.makeGenesisRequest({
          transport_proof_bundles: incompleteSuite.bundles,
          initial_transport_manifests: incompleteSuite.manifests,
          initial_transport_specs: incompleteSuite.specs,
        })
      )
    ).toThrowError(/\[E_BOOT_GENESIS_PROOF_INVALID\]/);

    // 2. Mismatched array length
    const fullSuite = u.makeTransportSuite(['OCAP', 'MCP', 'A2A']);
    expect(() =>
      kernel.ExecuteGenesisBoot(
        u.makeGenesisRequest({
          transport_proof_bundles: fullSuite.bundles.slice(0, 2),
          initial_transport_manifests: fullSuite.manifests,
          initial_transport_specs: fullSuite.specs,
        })
      )
    ).toThrowError(/\[E_BOOT_GENESIS_PROOF_INVALID\]/);

    // 3. Tampered artifact_digest mismatch between manifest and bundle
    const tamperedBundleSuite = u.makeTransportSuite(['OCAP', 'MCP', 'A2A']);
    tamperedBundleSuite.bundles[1] = {
      ...tamperedBundleSuite.bundles[1],
      target_artifact_digest: tamperedBundleSuite.bundles[0].target_artifact_digest,
    };
    expect(() =>
      kernel.ExecuteGenesisBoot(
        u.makeGenesisRequest({
          transport_proof_bundles: tamperedBundleSuite.bundles,
          initial_transport_manifests: tamperedBundleSuite.manifests,
          initial_transport_specs: tamperedBundleSuite.specs,
        })
      )
    ).toThrowError(/\[E_BOOT_GENESIS_PROOF_INVALID\]/);

    // 4. Bundle with bundle_passed == false fails S04::VerifyProofBundle
    const failedProofSuite = u.makeTransportSuite(['OCAP', 'MCP', 'A2A']);
    failedProofSuite.bundles[0] = {
      ...failedProofSuite.bundles[0],
      bundle_passed: false,
    };
    expect(() =>
      kernel.ExecuteGenesisBoot(
        u.makeGenesisRequest({
          transport_proof_bundles: failedProofSuite.bundles,
          initial_transport_manifests: failedProofSuite.manifests,
          initial_transport_specs: failedProofSuite.specs,
        })
      )
    ).toThrowError(/\[E_BOOT_GENESIS_PROOF_INVALID\]/);
  });

  it('MintScopedRoleCapability unconditionally rejects OC-CAP-TCB-ADMIT-L0 and OC-CAP-TCB-ROTATE-ROOT', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();
    kernel.ExecuteGenesisBoot(u.makeGenesisRequest());

    // Even a HUMAN_ROOT subject cannot be minted OC-CAP-TCB-ADMIT-L0 or OC-CAP-TCB-ROTATE-ROOT
    const rootWithL0 = u.makeRootToken([
      'OC-CAP-BOOT-MINT-ROLE',
      'OC-CAP-TCB-ADMIT-L0',
      'OC-CAP-TCB-ROTATE-ROOT',
      'OC-CAP-PROTO-SESSION-OPEN',
      'OC-CAP-PROTO-QUERY',
    ]);

    const admitL0Payload = buildRoleMintPayload({
      u,
      role: 'ENG_AGENT_ROLE',
      actions: ['OC-CAP-PROTO-QUERY', 'OC-CAP-TCB-ADMIT-L0'],
      parentToken: rootWithL0,
      childSubject: u.root2.principal,
      childKeypair: u.root2.kp,
      nonceSuffix: 'l0-admit',
    });

    expect(() => kernel.MintScopedRoleCapability(admitL0Payload)).toThrowError(
      /\[E_BOOT_ROLE_PRIVILEGE_ESCALATION\]/
    );

    const rotateRootPayload = buildRoleMintPayload({
      u,
      role: 'SELF_IMPROVEMENT_ROLE',
      actions: ['OC-CAP-PROTO-QUERY', 'OC-CAP-TCB-ROTATE-ROOT'],
      parentToken: rootWithL0,
      nonceSuffix: 'l0-rotate',
    });

    expect(() => kernel.MintScopedRoleCapability(rotateRootPayload)).toThrowError(
      /\[E_BOOT_ROLE_PRIVILEGE_ESCALATION\]/
    );

    // Also reject when smuggled in session_handshake.client_cap_vec
    const smuggledHandshakePayload = buildRoleMintPayload({
      u,
      role: 'EXP_AGENT_ROLE',
      actions: ['OC-CAP-PROTO-QUERY'],
      parentToken: rootWithL0,
      handshakeCapVec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-TCB-ROTATE-ROOT'],
      nonceSuffix: 'l0-hs',
    });

    expect(() =>
      kernel.MintScopedRoleCapability(smuggledHandshakePayload)
    ).toThrowError(/\[E_BOOT_ROLE_PRIVILEGE_ESCALATION\]/);
  });

  it('MintScopedRoleCapability rejects non-monotonic scope widening and opens valid S07 sessions across OCAP/MCP/A2A', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();
    kernel.ExecuteGenesisBoot(u.makeGenesisRequest());

    // Valid mint on OCAP transport
    const validOcapMint = buildRoleMintPayload({
      u,
      role: 'DELIVERY_AGENT_ROLE',
      actions: [
        'OC-CAP-PROTO-SESSION-OPEN',
        'OC-CAP-PROTO-QUERY',
        'OC-CAP-PROTO-ACT',
      ],
      transportFamily: 'OCAP',
      transportId: 'oc-transport-ocap-genesis-v1',
      nonceSuffix: 'valid-ocap',
    });

    const mintedTok = kernel.MintScopedRoleCapability(validOcapMint);
    expect(mintedTok.subject.id).toBe(u.agent.principal.id);
    expect(mintedTok.actions).toEqual([
      'OC-CAP-PROTO-SESSION-OPEN',
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-ACT',
    ]);
    const session = kernel.getRoleSession('DELIVERY_AGENT_ROLE');
    expect(session?.protocol_family).toBe('OCAP');

    // Non-monotonic widening: child requests GLOBAL_LATTICE_SCOPE when parent is scoped to objectcore.ai
    const narrowParent = u.makeRootToken(ALL_BOOT_AND_SUBSYSTEM_CAPS, {
      brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'ALL', values: [] },
    });
    const widenedReq = buildRoleMintPayload({
      u,
      role: 'ENG_AGENT_ROLE',
      actions: ['OC-CAP-PROTO-QUERY'],
      parentToken: narrowParent,
      childLatticeScope: GLOBAL_LATTICE_SCOPE,
      nonceSuffix: 'widened',
    });
    expect(() => kernel.MintScopedRoleCapability(widenedReq)).toThrowError(
      /\[E_BOOT_ROLE_PRIVILEGE_ESCALATION\]/
    );

    // Caller missing OC-CAP-BOOT-MINT-ROLE
    const noMintCapParent = u.makeRootToken(['OC-CAP-PROTO-QUERY']);
    const unauthReq = buildRoleMintPayload({
      u,
      role: 'ENG_AGENT_ROLE',
      actions: ['OC-CAP-PROTO-QUERY'],
      parentToken: noMintCapParent,
      nonceSuffix: 'unauth',
    });
    expect(() => kernel.MintScopedRoleCapability(unauthReq)).toThrowError(
      /\[E_BOOT_UNAUTHORIZED_CAPABILITY\]/
    );

    // Unknown transport fails S07::NegotiateSession with E_BOOT_SESSION_INVALID
    const badTransportReq = buildRoleMintPayload({
      u,
      role: 'ENG_AGENT_ROLE',
      actions: ['OC-CAP-PROTO-QUERY'],
      transportFamily: 'A2A',
      transportId: 'oc-transport-nonexistent',
      nonceSuffix: 'bad-transport',
    });
    expect(() => kernel.MintScopedRoleCapability(badTransportReq)).toThrowError(
      /\[E_BOOT_SESSION_INVALID\]/
    );
  });

  it('EnforceAgentActionEnvelope admits valid signed envelopes and blocks any bypass with E_BOOT_SUBSTRATE_BYPASS_DENIED / E_BOOT_SESSION_INVALID', () => {
    const u = createBootUniverse();
    const events: BootstrapKernelEvent[] = [];
    const kernel = createBootstrapKernel({
      onEvent: (e) => events.push(e),
    });
    const seq = kernel.ExecuteGenesisBoot(u.makeGenesisRequest());

    const mintPayload = buildRoleMintPayload({
      u,
      role: 'ENG_AGENT_ROLE',
      actions: [
        'OC-CAP-PROTO-SESSION-OPEN',
        'OC-CAP-PROTO-QUERY',
        'OC-CAP-PROTO-SIMULATE',
        'OC-CAP-PROTO-ACT',
      ],
      transportFamily: 'MCP',
      transportId: 'oc-transport-mcp-genesis-v1',
      nonceSuffix: 'enforce-test',
    });
    const roleToken = kernel.MintScopedRoleCapability(mintPayload);
    const session = kernel.getRoleSession('ENG_AGENT_ROLE')!;
    const receiptDigest = seq.boot_receipt.receipt_digest;

    const makeValidEnvelope = (): AgentActionEnvelope => {
      const body: Omit<AgentActionEnvelope, 'envelope_digest' | 'agent_signature'> = {
        envelope_id: 'env:eng:mutation:1',
        agent_role: 'ENG_AGENT_ROLE',
        agent_principal: u.agent.principal,
        capability_token_chain: [u.rootBootToken, roleToken],
        protocol_session_id: session.session_id,
        protocol_verb: 'ACT',
        target_branch_id: seq.genesis_branch_id,
        lattice_coord: OBJECTCORE_WEB_COORD,
        proof_receipt_digests: [receiptDigest],
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      };
      const envelope_digest = computeAgentActionEnvelopeDigest(body);
      return {
        ...body,
        envelope_digest,
        agent_signature: signDigestEd25519(
          envelope_digest,
          u.agent.principal,
          u.agent.kp.privateKeyPem
        ),
      };
    };

    const validEnvelope = makeValidEnvelope();
    const admitted = kernel.EnforceAgentActionEnvelope(validEnvelope);
    expect(admitted.admitted).toBe(true);
    expect(admitted.verified_capability.authorized).toBe(true);
    expect(
      events.some((e) => e.event_id === 'OC-EVT-BOOT-ENVELOPE-ADMITTED')
    ).toBe(true);

    // 1. Forged signature -> E_BOOT_SUBSTRATE_BYPASS_DENIED + OC-EVT-BOOT-BACKDOOR-BLOCKED
    const forgedSigEnvelope: AgentActionEnvelope = {
      ...validEnvelope,
      agent_signature: signDigestEd25519(
        validEnvelope.envelope_digest,
        u.agent.principal,
        u.root1.kp.privateKeyPem // wrong key!
      ),
    };
    expect(() => kernel.EnforceAgentActionEnvelope(forgedSigEnvelope)).toThrowError(
      /\[E_BOOT_SUBSTRATE_BYPASS_DENIED\]/
    );
    expect(
      events.some((e) => e.event_id === 'OC-EVT-BOOT-BACKDOOR-BLOCKED')
    ).toBe(true);

    // 2. Empty proof_receipt_digests -> E_BOOT_SUBSTRATE_BYPASS_DENIED
    const noProofsBody = { ...validEnvelope, proof_receipt_digests: [] };
    const noProofsDigest = computeAgentActionEnvelopeDigest(noProofsBody);
    expect(() =>
      kernel.EnforceAgentActionEnvelope({
        ...noProofsBody,
        envelope_digest: noProofsDigest,
        agent_signature: signDigestEd25519(
          noProofsDigest,
          u.agent.principal,
          u.agent.kp.privateKeyPem
        ),
      })
    ).toThrowError(/\[E_BOOT_SUBSTRATE_BYPASS_DENIED\]/);

    // 3. Capability token lacking OC-CAP-PROTO-ACT -> E_BOOT_SUBSTRATE_BYPASS_DENIED
    const queryOnlyMint = buildRoleMintPayload({
      u,
      role: 'SELF_IMPROVEMENT_ROLE',
      actions: ['OC-CAP-PROTO-SESSION-OPEN', 'OC-CAP-PROTO-QUERY'],
      handshakeCapVec: ['OC-CAP-PROTO-QUERY'],
      nonceSuffix: 'query-only',
    });
    const queryOnlyToken = kernel.MintScopedRoleCapability(queryOnlyMint);
    const queryOnlySession = kernel.getRoleSession('SELF_IMPROVEMENT_ROLE')!;
    const actWithoutCapBody: Omit<
      AgentActionEnvelope,
      'envelope_digest' | 'agent_signature'
    > = {
      envelope_id: 'env:bypass:act-no-cap',
      agent_role: 'SELF_IMPROVEMENT_ROLE',
      agent_principal: u.agent.principal,
      capability_token_chain: [u.rootBootToken, queryOnlyToken],
      protocol_session_id: queryOnlySession.session_id,
      protocol_verb: 'ACT',
      target_branch_id: seq.genesis_branch_id,
      lattice_coord: OBJECTCORE_WEB_COORD,
      proof_receipt_digests: [receiptDigest],
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    };
    const actWithoutCapDigest = computeAgentActionEnvelopeDigest(actWithoutCapBody);
    expect(() =>
      kernel.EnforceAgentActionEnvelope({
        ...actWithoutCapBody,
        envelope_digest: actWithoutCapDigest,
        agent_signature: signDigestEd25519(
          actWithoutCapDigest,
          u.agent.principal,
          u.agent.kp.privateKeyPem
        ),
      })
    ).toThrowError(/\[E_BOOT_SUBSTRATE_BYPASS_DENIED\]/);

    // 4. Unknown or expired SessionId -> E_BOOT_SESSION_INVALID
    const badSessionBody = {
      ...validEnvelope,
      protocol_session_id: '01900000-0000-7000-8000-deadbeef0000',
    };
    const badSessionDigest = computeAgentActionEnvelopeDigest(badSessionBody);
    expect(() =>
      kernel.EnforceAgentActionEnvelope({
        ...badSessionBody,
        envelope_digest: badSessionDigest,
        agent_signature: signDigestEd25519(
          badSessionDigest,
          u.agent.principal,
          u.agent.kp.privateKeyPem
        ),
      })
    ).toThrowError(/\[E_BOOT_SESSION_INVALID\]/);
  });

  it('ServeDogfoodSurface projects live objectcore.ai dual surfaces from S02, S06, and S07 and detects drift', () => {
    const u = createBootUniverse();
    const kernel = createBootstrapKernel();
    const seq = kernel.ExecuteGenesisBoot(u.makeGenesisRequest());

    const mintPayload = buildRoleMintPayload({
      u,
      role: 'EXP_AGENT_ROLE',
      actions: [
        'OC-CAP-BOOT-SERVE',
        'OC-CAP-PROTO-SESSION-OPEN',
        'OC-CAP-PROTO-QUERY',
      ],
      handshakeCapVec: ['OC-CAP-PROTO-QUERY'],
      nonceSuffix: 'dogfood-serve',
    });
    const serveToken = kernel.MintScopedRoleCapability(mintPayload);
    const session = kernel.getRoleSession('EXP_AGENT_ROLE')!;

    // Note: ServeDogfoodSurface resolves single-token cap chain if resolveTokenChain is omitted only for root tokens,
    // or with a root token carrying OC-CAP-BOOT-SERVE:
    const projection = kernel.ServeDogfoodSurface({
      route_path: '/',
      branch_id: seq.genesis_branch_id,
      lattice_coord: OBJECTCORE_WEB_COORD,
      query_request: {
        session_id: session.session_id,
        branch_id: seq.genesis_branch_id,
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        lattice_coord: OBJECTCORE_WEB_COORD,
        entity_ids: [],
        surface_route: '/',
        include_parity_proof: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: serveToken,
        revocation_frontier: u.frontier,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.rootBootToken,
    });

    expect(projection.route_path).toBe('/');
    expect(contentDigestEquals(projection.tx_commit_hash, seq.genesis_tx_commit)).toBe(
      true
    );
    expect(
      contentDigestEquals(projection.human_ir_digest, seq.human_ir_digest)
    ).toBe(true);
    expect(
      contentDigestEquals(
        projection.agent_surface.agent_ir_digest,
        seq.objectcore_web_agent_surface.agent_ir_digest
      )
    ).toBe(true);
    expect(projection.response_envelope.verb).toBe('QUERY');

    // Missing OC-CAP-BOOT-SERVE -> E_BOOT_UNAUTHORIZED_CAPABILITY
    const noServeToken = u.makeRootToken(['OC-CAP-PROTO-QUERY']);
    expect(() =>
      kernel.ServeDogfoodSurface({
        route_path: '/',
        branch_id: seq.genesis_branch_id,
        lattice_coord: OBJECTCORE_WEB_COORD,
        query_request: {
          session_id: session.session_id,
          branch_id: seq.genesis_branch_id,
          tx_time: 'LATEST',
          valid_time_ns: EVAL_TIME_NS,
          lattice_coord: OBJECTCORE_WEB_COORD,
          entity_ids: [],
          surface_route: '/',
          include_parity_proof: false,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: serveToken,
          revocation_frontier: u.frontier,
        },
        eval_time_ns: EVAL_TIME_NS,
        cap_token: noServeToken,
      })
    ).toThrowError(/\[E_BOOT_UNAUTHORIZED_CAPABILITY\]/);

    // Branch / coordinate divergence -> E_BOOT_SURFACE_DRIFT
    expect(() =>
      kernel.ServeDogfoodSurface({
        route_path: '/',
        branch_id: seq.genesis_branch_id,
        lattice_coord: OBJECTCORE_WEB_COORD,
        query_request: {
          session_id: session.session_id,
          branch_id: 'trunk', // mismatch!
          tx_time: 'LATEST',
          valid_time_ns: EVAL_TIME_NS,
          lattice_coord: OBJECTCORE_WEB_COORD,
          entity_ids: [],
          surface_route: '/',
          include_parity_proof: false,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: serveToken,
          revocation_frontier: u.frontier,
        },
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.rootBootToken,
      })
    ).toThrowError(/\[E_BOOT_SURFACE_DRIFT\]/);
  });
});
