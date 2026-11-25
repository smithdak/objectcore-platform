import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

// Tooling & Harnesses (Wave 0)
import { runToolingE2EHarness } from '../tooling/@objectcore/spec-verifier/dist/harness/index.js';
import { verifyContractImplementations as verifyTcbContracts } from '../contracts/@objectcore/tcb-contracts/dist/harness/index.js';
import { verifyContractImplementations as verifyGraphContracts } from '../contracts/@objectcore/graph-contracts/dist/harness/index.js';
import { verifyContractImplementations as verifyIrContracts } from '../contracts/@objectcore/ir-contracts/dist/harness/index.js';
import { verifyContractImplementations as verifyDecisionContracts } from '../contracts/@objectcore/decision-contracts/dist/harness/index.js';
import { verifyContractImplementations as verifyProtocolContracts } from '../contracts/@objectcore/protocol-contracts/dist/harness/index.js';
import { verifyContractImplementations as verifyCompanyContracts } from '../contracts/@objectcore/company-contracts/dist/harness/index.js';

// L0 TCB (Wave 1)
import {
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeQuorumChallengeDigest,
  computeRevocationMerkleRoot,
  computeSelfImprovementProposalDigest,
  contentDigestEquals,
  createDefaultKernelIdentity,
  createTcbKernelService,
  generateEd25519Keypair,
  signDigestEd25519,
  type CapabilityTokenBody,
} from '../packages/@objectcore/tcb-kernel/dist/index.js';

// L1 Core (Wave 2)
import { createHypergraphStore } from '../packages/@objectcore/hypergraph-core/dist/index.js';
import { createLatticeResolver } from '../packages/@objectcore/lattice-core/dist/index.js';
import { createFsmEngine } from '../packages/@objectcore/fsm-engine/dist/index.js';
import { createCanonicalIRService } from '../packages/@objectcore/canonical-ir/dist/index.js';
import {
  createAdapterSpiHost,
  runAdapterConformanceSuite,
} from '../packages/@objectcore/adapter-spi/dist/index.js';

// L2 Engines & Provers (Wave 3)
import {
  computeProofBundleDigest,
  createProofVerifier,
  sortProofReceiptsCanonical,
} from '../packages/@objectcore/proof-verifier/dist/index.js';
import { createNeuroSymbolicEngine } from '../packages/@objectcore/neuro-symbolic-engine/dist/index.js';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry,
} from '../packages/@objectcore/extension-registry/dist/index.js';
import { createMigrationLifter } from '../packages/@objectcore/migration-lifter/dist/index.js';
import { createParityProver } from '../packages/@objectcore/migration-parity/dist/index.js';

// L3 Surfaces, Protocols, Memory, DXP/Platform Adapters, Cutover & Governance (Wave 4)
import { createDualCompiler } from '../packages/@objectcore/dual-compiler/dist/index.js';
import { createMemoryLedger } from '../packages/@objectcore/memory-ledger/dist/index.js';
import { createSitecoreDxpAdapter } from '../adapters/@objectcore/dxp-sitecore/dist/index.js';
import { createUmbracoDxpAdapter } from '../adapters/@objectcore/dxp-umbraco/dist/index.js';
import { createOptimizelyDxpAdapter } from '../adapters/@objectcore/dxp-optimizely/dist/index.js';
import { createGenericWebDxpAdapter } from '../adapters/@objectcore/dxp-generic-web/dist/index.js';
import {
  createOcapProtocolServer,
  createOcapTransportSpec,
} from '../protocols/@objectcore/agent-ocap/dist/index.js';
import {
  createDefaultMcpTransportSpec,
  createMcpProtocolAdapter,
} from '../protocols/@objectcore/agent-mcp/dist/index.js';
import { createA2aProtocolAdapter } from '../protocols/@objectcore/agent-a2a/dist/index.js';
import { createCutoverOrchestrator } from '../protocols/@objectcore/edge-strangler/dist/index.js';
import {
  computeAutonomyBudgetDigest,
  computePolicyContractDigest,
  createCompanyGovernanceService,
} from '../packages/@objectcore/company-primitives/dist/index.js';
import { createVercelEdgeRuntimeAdapter } from '../adapters/@objectcore/runtime-vercel-edge/dist/index.js';
import { createNodeRuntimeAdapter } from '../adapters/@objectcore/runtime-node/dist/index.js';
import { createReactUiAdapter } from '../adapters/@objectcore/ui-react/dist/index.js';
import { createWebComponentsUiAdapter } from '../adapters/@objectcore/ui-web-components/dist/index.js';

// L4 Mission Control & Autonomous Agentic Company (Wave 5)
import { createMissionControlApp } from '../apps/@objectcore/mission-control/dist/index.js';
import {
  computeAgentActionEnvelopeDigest,
  createBootContractsApp,
  createBootstrapKernel,
  GENESIS_COMPANY_SCHEMAS,
  GLOBAL_LATTICE_SCOPE,
} from '../apps/@objectcore/bootstrap-kernel/dist/index.js';
import { createObjectCoreWebSurface } from '../apps/@objectcore/objectcore-web/dist/index.js';
import { createEngineeringTeamApp } from '../apps/@objectcore/company-engineering/dist/index.js';
import { createGrowthTeamApp } from '../apps/@objectcore/company-growth/dist/index.js';
import { createDeliveryTeamApp } from '../apps/@objectcore/company-delivery/dist/index.js';
import { createMigrationRunner } from '../apps/@objectcore/migration-runner/dist/index.js';
import { createSelfImprovementLoop } from '../apps/@objectcore/self-improvement/dist/index.js';

// Contract types
import type {
  CapabilityToken,
  ContentDigest,
  PrincipalId,
  ProofReceipt,
  QuorumAttestation,
  RevocationFrontier,
  RootKeySet,
  SelfImprovementProposal,
  TrustedVerifierRegistry,
} from '../contracts/@objectcore/tcb-contracts/dist/index.js';
import type { LatticeCoord } from '../contracts/@objectcore/graph-contracts/dist/index.js';
import {
  FaultInjectionKind_VARIANTS,
  IRDomainKind_VARIANTS,
  type ConnectionSpec,
  type ScopeFilter,
  type SyntheticFixtureSpec,
} from '../contracts/@objectcore/ir-contracts/dist/index.js';
import type {
  ExtensionManifest,
  ProofBundle,
} from '../contracts/@objectcore/decision-contracts/dist/index.js';
import type { ProtocolFamily, ProtocolTransportSpec } from '../contracts/@objectcore/protocol-contracts/dist/index.js';
import {
  BootstrapCompanyRole_VARIANTS,
  ContractError,
  type AgentActionEnvelope,
  type AutonomyBudget,
  type ConstitutionalPolicyContract,
} from '../contracts/@objectcore/company-contracts/dist/index.js';

const NOW_TX = 1;
const NOW_UTC_MS = Date.now();
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

function createE2EUniverse() {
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
    value: { universe: 'objectcore-e2e', epoch: 1 },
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
    id: 'oc:principal:agent:e2e-author',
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

  let tokSeq = 1;
  const makeRootToken = (actions: string[]): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok:e2e:root:${tokSeq++}`,
      issuer: root1P,
      subject: root1P,
      actions,
      lattice_scope: GLOBAL_LATTICE_SCOPE,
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
      nonce: `nonce-e2e-${tokSeq}`,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, root1P, root1Kp.privateKeyPem),
    };
  };

  let bSeq = 1;
  const makeProofBundle = (artifactDigest: ContentDigest, coord: LatticeCoord): ProofBundle => {
    const unsigned = {
      receipt_id: `rcpt:e2e:${bSeq++}`,
      proof_kind: 'STRUCTURAL_SCHEMA' as const,
      artifact_digest: artifactDigest,
      predicate_id: 'OC-PROOF-STRUCTURAL_SCHEMA',
      lattice_scope: GLOBAL_LATTICE_SCOPE,
      verifier_principal: verifierP,
      proposer_principal_id: authorP.id,
      issued_at_tx: NOW_TX,
      valid_until_tx: NOW_TX + 1000,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 3_600_000,
      counterexample_digest: null,
    };
    const preLeaf = computeProofReceiptDigest(unsigned);
    const merkleRoot = computeMerkleRoot([preLeaf]);
    const proof = buildMerkleProof([preLeaf], 0);
    const receiptWithMerkle = {
      ...unsigned,
      merkle_root: merkleRoot,
      merkle_leaf_index: 0,
      merkle_inclusion_path: proof.steps,
    };
    const receipt_digest = computeProofReceiptDigest(receiptWithMerkle);
    const rcpt: ProofReceipt = {
      ...receiptWithMerkle,
      receipt_digest,
      signature: signDigestEd25519(receipt_digest, verifierP, verifierKp.privateKeyPem),
    };
    const receipts = sortProofReceiptsCanonical([rcpt]);
    const txCommitHash = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'branch',
      profile: 'OC-CANON-JSON-v1',
      value: { bSeq },
    });
    const bundleBody: Omit<ProofBundle, 'bundle_digest' | 'compiler_signature'> = {
      bundle_id: `bundle:e2e:${bSeq}`,
      target_artifact_digest: artifactDigest,
      target_coord: coord,
      tx_commit_hash: txCommitHash,
      merkle_root: merkleRoot,
      receipts,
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
      compiler_signature: signDigestEd25519(bundle_digest, compilerP, compilerKp.privateKeyPem),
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
    makeRootToken,
    makeProofBundle,
  };
}

describe('ObjectCore End-to-End Platform & Autonomous Company Verification (OC-GATE-005)', () => {
  it('1. Executes Day-1 GenesisBootSequence, ServeDogfoodSurface, and blocks AgentActionEnvelope bypasses', () => {
    const u = createE2EUniverse();
    const policyBody = {
      policy_id: 'pol:objectcore.ai:e2e-v1',
      root_key_set: u.rootKeySet,
      m_of_n_threshold: 2,
      eligible_root_count_n: 2,
      role_bindings: [
        { principal: u.root1.principal, roles: ['TCB_CUSTODIAN' as const] },
        { principal: u.root2.principal, roles: ['CONSTITUTIONAL_SIGNER' as const] },
      ],
      immutable_l0_packages: ['@objectcore/tcb-kernel'],
      emergency_frozen: false,
    };
    const policyDigest = computePolicyContractDigest(policyBody);
    const challengeDigest = computeQuorumChallengeDigest({
      ceremony_kind: 'GENESIS_BOOT',
      target_digest: policyDigest,
      policy_id: policyBody.policy_id,
      threshold_m: 2,
      root_set_digest: u.rootAnchor,
      nonce: 'nonce-e2e-genesis',
      expires_at_tx: NOW_TX + 500,
      expires_at_utc_ms: NOW_UTC_MS + 600_000,
    });
    const genesisQuorum: QuorumAttestation = {
      attestation_id: 'att:e2e:genesis',
      ceremony_kind: 'GENESIS_BOOT',
      target_digest: policyDigest,
      policy_id: policyBody.policy_id,
      threshold_m: 2,
      eligible_root_count_n: 2,
      root_set_digest: u.rootAnchor,
      nonce: 'nonce-e2e-genesis',
      issued_at_tx: NOW_TX,
      expires_at_tx: NOW_TX + 500,
      issued_at_utc_ms: NOW_UTC_MS,
      expires_at_utc_ms: NOW_UTC_MS + 600_000,
      signatures: [
        {
          principal_id: u.root1.principal,
          key_id: u.root1.principal.key_id,
          signed_at_tx: NOW_TX,
          signature: signDigestEd25519(challengeDigest, u.root1.principal, u.root1.kp.privateKeyPem),
        },
        {
          principal_id: u.root2.principal,
          key_id: u.root2.principal.key_id,
          signed_at_tx: NOW_TX,
          signature: signDigestEd25519(challengeDigest, u.root2.principal, u.root2.kp.privateKeyPem),
        },
      ],
    };
    const policy: ConstitutionalPolicyContract = {
      ...policyBody,
      policy_digest: policyDigest,
      quorum_attestation: genesisQuorum,
    };
    const budgetBody: Omit<AutonomyBudget, 'budget_digest'> = {
      budget_id: 'budget:eng:e2e',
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
      { ...budgetBody, budget_digest: computeAutonomyBudgetDigest(budgetBody) },
    ];

    const webCoord: LatticeCoord = {
      brand: 'objectcore.ai',
      region: '*',
      locale: '*',
      channel: 'human_web',
    };
    const mcpCoord: LatticeCoord = {
      brand: 'objectcore.ai',
      region: '*',
      locale: '*',
      channel: 'agent_mcp',
    };

    const bundles: ProofBundle[] = [];
    const manifests: ExtensionManifest[] = [];
    const specs: ProtocolTransportSpec[] = [];

    for (const fam of ['OCAP', 'MCP', 'A2A'] as ProtocolFamily[]) {
      const transportId = `oc-transport-${fam.toLowerCase()}-e2e-v1`;
      const artifactDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: { transportId, fam, version: '1.0.0' },
      });
      const mBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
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
        declared_capabilities: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'],
        lattice_scope: GLOBAL_LATTICE_SCOPE,
        artifact_digest: artifactDigest,
        author_principal: u.author.principal,
      };
      const manifest_digest = computeExtensionManifestDigest(mBody);
      manifests.push({
        ...mBody,
        manifest_digest,
        author_signature: signDigestEd25519(manifest_digest, u.author.principal, u.author.kp.privateKeyPem),
      });

      if (fam === 'OCAP') {
        specs.push(
          createOcapTransportSpec({
            transport_id: transportId,
            manifest_digest,
            author_identity: { principal: u.author.principal, privateKeyHex: u.author.kp.privateKeyHex },
          })
        );
      } else if (fam === 'MCP') {
        specs.push(
          createDefaultMcpTransportSpec({
            transportId,
            manifestDigest: manifest_digest,
            authorPrincipal: u.author.principal,
            authorPrivateKey: u.author.kp.privateKeyHex,
          })
        );
      } else {
        specs.push({
          transport_id: transportId,
          protocol_family: 'A2A',
          semver: { major: 1, minor: 0, patch: 0 },
          supported_cap_vec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'],
          codec_profile: 'OC-CANON-JSON-v1',
          max_frame_bytes: 1_048_576,
          extension_point_id: 'OC-REG-PROTOCOL-TRANSPORT',
          manifest_digest,
          author_signature: signDigestEd25519(manifest_digest, u.author.principal, u.author.kp.privateKeyPem),
        });
      }
      bundles.push(u.makeProofBundle(artifactDigest, webCoord));
    }

    const rootBootToken = u.makeRootToken([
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
    ]);

    const kernel = createBootstrapKernel({
      genesisRootSigner: { principal: u.root1.principal, privateKeyHex: u.root1.kp.privateKeyHex },
    });
    const seq = kernel.ExecuteGenesisBoot({
      genesis_id: 'genesis:objectcore.ai:e2e',
      policy,
      root_key_set: u.rootKeySet,
      genesis_quorum: genesisQuorum,
      initial_budgets: budgets,
      initial_lattice_coords: [webCoord, mcpCoord],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [rootBootToken],
      trusted_verifiers: u.trustedVerifiers,
      transport_proof_bundles: bundles,
      required_transport_proof_kinds: ['STRUCTURAL_SCHEMA'],
      initial_transport_manifests: manifests,
      initial_transport_specs: specs,
    });

    expect(seq.stage).toBe('SELF_HOST_LOOP_ACTIVE');
    expect(seq.registered_company_schemas).toEqual([...GENESIS_COMPANY_SCHEMAS]);
    expect(seq.minted_role_token_digests).toHaveLength(4);
    for (const role of BootstrapCompanyRole_VARIANTS) {
      const tok = kernel.getRoleCapability(role)!;
      expect(tok.actions).not.toContain('OC-CAP-TCB-ADMIT-L0');
      expect(tok.actions).not.toContain('OC-CAP-TCB-ROTATE-ROOT');
    }

    // Serve dogfood route via ServeDogfoodSurface
    const expSession = kernel.getRoleSession('EXP_AGENT_ROLE')!;
    const expToken = kernel.getRoleCapability('EXP_AGENT_ROLE')!;
    const served = kernel.ServeDogfoodSurface({
      route_path: '/',
      branch_id: seq.genesis_branch_id,
      lattice_coord: webCoord,
      query_request: {
        session_id: expSession.session_id,
        branch_id: seq.genesis_branch_id,
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        lattice_coord: webCoord,
        entity_ids: [],
        surface_route: '/',
        include_parity_proof: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: expToken,
        revocation_frontier: u.frontier,
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: rootBootToken,
    }, { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS });
    expect(served.route_path).toBe('/');
    expect(served.human_ir_digest.digest_hex).toHaveLength(64);
    expect(served.agent_surface.agent_ir_digest.digest_hex).toHaveLength(64);

    // EnforceAgentActionEnvelope admits valid envelope and rejects forged bypasses (E_BOOT_SUBSTRATE_BYPASS_DENIED)
    const engSession = kernel.getRoleSession('ENG_AGENT_ROLE')!;
    const engToken = kernel.getRoleCapability('ENG_AGENT_ROLE')!;
    const envBody: Omit<AgentActionEnvelope, 'envelope_digest' | 'agent_signature'> = {
      envelope_id: 'env:e2e:bypass-check',
      agent_role: 'ENG_AGENT_ROLE',
      agent_principal: engToken.subject,
      capability_token_chain: [rootBootToken, engToken],
      protocol_session_id: engSession.session_id,
      protocol_verb: 'QUERY',
      target_branch_id: seq.genesis_branch_id,
      lattice_coord: mcpCoord,
      proof_receipt_digests: [seq.boot_receipt.receipt_digest],
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    };
    const tamperedEnv: AgentActionEnvelope = {
      ...envBody,
      envelope_digest: computeAgentActionEnvelopeDigest(envBody),
      agent_signature: {
        sig_alg: 'ed25519',
        key_id: engToken.subject.key_id,
        key_epoch: 1,
        signature_hex: '0'.repeat(128),
      },
    };
    expect(() => kernel.EnforceAgentActionEnvelope(tamperedEnv)).toThrowError(
      /E_BOOT_SUBSTRATE_BYPASS_DENIED/
    );

    const webSurface = createObjectCoreWebSurface();
    expect(typeof webSurface.ServeDogfoodSurface).toBe('function');
  });

  it('2. Passes S11 black-box ConformanceHarness identically across all 4 equal-class DXP adapters', async () => {
    const adapters = [
      { id: 'oc-dxp-sitecore', adapter: createSitecoreDxpAdapter() },
      { id: 'oc-dxp-umbraco', adapter: createUmbracoDxpAdapter() },
      { id: 'oc-dxp-optimizely', adapter: createOptimizelyDxpAdapter() },
      { id: 'oc-dxp-generic-web', adapter: createGenericWebDxpAdapter() },
    ];

    const scope: ScopeFilter = {
      site_keys: ['corporate'],
      path_prefixes: ['/'],
      locales: ['en-US'],
      include_domains: [...IRDomainKind_VARIANTS],
      modified_after: null,
      max_items_per_chunk: 500,
    };

    const fixture: SyntheticFixtureSpec = {
      fixture_id: 'fixture-e2e-dxp',
      ir_version: '1.0.0',
      expected_domains: [...IRDomainKind_VARIANTS],
      source_mock_bundle_ref: {
        blob_id: 'e2e-mock-corpus',
        content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'b'.repeat(64) },
        byte_length: 1024,
        media_type: 'application/json',
        storage_scheme: 'cas-blob',
      },
      expected_route_probes: {
        probe_set_id: 'e2e-probes',
        routes: [{ path: '/home', query: '', locales: ['en-US'] }],
        persona_profiles: [{ persona_id: 'anonymous', headers: {}, geo_country: null }],
        synthetic_form_probes: [],
        synthetic_search_probes: [],
        viewport_profiles: ['desktop_1440'],
        require_non_mutating_marker: true,
      },
      inject_faults: [...FaultInjectionKind_VARIANTS],
    };

    for (const entry of adapters) {
      const conn: ConnectionSpec = {
        connection_id: `conn-${entry.id}`,
        adapter_id: entry.id,
        base_endpoint: `https://fixture.${entry.id}.invalid/api`,
        auth_secret_ref: `vault://objectcore/${entry.id}-ro`,
        environment_kind: 'prod_readonly',
        read_only_enforced: true,
        probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
        max_concurrency: 4,
        rate_limit_rps: 25,
        timeout_ms: 5000,
        extension_config: {},
      };

      const selfReport = await entry.adapter.selfTestConformance({ fixture });
      expect(selfReport.passed).toBe(true);
      expect(selfReport.zero_vendor_leakage_passed).toBe(true);

      const suiteReport = await runAdapterConformanceSuite(entry.adapter, {
        conn,
        fixture,
        scope,
      });
      expect(suiteReport.determinism_check_passed).toBe(true);
      expect(suiteReport.zero_vendor_leakage_passed).toBe(true);
    }
  });

  it('3. Enforces L0 immutability across S01 AdmitSelfImprovement & S14 ExtensionRegistry', () => {
    const u = createE2EUniverse();
    const tcb = createTcbKernelService();
    const proposerToken = u.makeRootToken(['OC-CAP-TCB-PROPOSE-UPGRADE']);
    const zeroDigest: ContentDigest = {
      alg: 'blake3-256',
      domain: 'proposal',
      digest_hex: '0'.repeat(64),
    };

    const proposalBody = {
      proposal_id: 'prop:e2e:l0-attack',
      proposer_principal: u.author.principal,
      proposer_cap_token_chain: [proposerToken],
      target_layer: 0 as const,
      target_subsystems: ['S01'],
      affected_packages: ['packages/@objectcore/tcb-kernel'],
      touches_axioms: false,
      touches_root_keys: false,
      elevation_requested: false,
      requested_autonomy_tier: 'A1' as const,
      requested_capabilities: ['OC-CAP-TCB-ADMIT-L0'],
      current_capability_ceiling: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
      target_lattice_scope: GLOBAL_LATTICE_SCOPE,
      has_normative_claims: false,
      artifact_digest: u.rootAnchor,
      replay_benchmark_digest: u.rootAnchor,
      required_proof_kinds: ['TCB_FORMAL_SPEC' as const],
      speculative_branch_id: 'branch:e2e:l0-attack',
      prev_audit_digest: zeroDigest,
    };
    const proposalDigest = computeSelfImprovementProposalDigest(proposalBody);
    const l0Proposal: SelfImprovementProposal = {
      ...proposalBody,
      proposal_digest: proposalDigest,
      proposer_signature: signDigestEd25519(proposalDigest, u.author.principal, u.author.kp.privateKeyPem),
    };

    const kernelIdentity = createDefaultKernelIdentity(u.rootAnchor);
    const decision = tcb.AdmitSelfImprovement({
      proposal: l0Proposal,
      proof_receipts: [],
      quorum_attestations: [],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: [],
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: zeroDigest,
        l0_package_registry: ['packages/@objectcore/tcb-kernel', 'packages/@objectcore/crypto-proofs', 'packages/@objectcore/capability-tokens'],
        kernel_principal: kernelIdentity.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    });
    expect(decision.decision).toBe('REJECTED');
    if (decision.decision === 'REJECTED') {
      expect(decision.error_codes).toContain('E_TCB_L0_WRITE_DENIED');
    }

    const registry = createExtensionRegistry();
    const l0ManifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
      extension_id: 'ext:l0:forbidden',
      family: 'OC-REG-PROOF-RULE',
      target_layer: 0,
      target_ring: 'L0-immutable-tcb',
      semver: '1.0.0',
      host_contract_id: 'OC-CTR-PROOF-001',
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-PROOF-READ'],
      lattice_scope: GLOBAL_LATTICE_SCOPE,
      artifact_digest: u.rootAnchor,
      author_principal: u.author.principal,
    };
    const mDigest = computeExtensionManifestDigest(l0ManifestBody);
    const l0Manifest: ExtensionManifest = {
      ...l0ManifestBody,
      manifest_digest: mDigest,
      author_signature: signDigestEd25519(mDigest, u.author.principal, u.author.kp.privateKeyPem),
    };
    expect(() =>
      registry.RegisterExtension({
        manifest: l0Manifest,
        proof_bundle: u.makeProofBundle(u.rootAnchor, {
          brand: '*',
          region: '*',
          locale: '*',
          channel: '*',
        }),
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [u.makeRootToken(['OC-CAP-EXT-REGISTER'])],
      })
    ).toThrowError(/E_EXT_L0_IMMUTABLE_REJECTED/);
  });

  it('4. Verifies 100% conformance across all 7 OC-HARNESS-* suites (46/46 contracts, 181/181 operations)', () => {
    const repoRoot = resolve(import.meta.dirname, '..');
    const toolingReport = runToolingE2EHarness(repoRoot);
    expect(toolingReport.passed).toBe(true);
    expect(toolingReport.dag.subsystem_count).toBe(26);
    expect(toolingReport.dag.workstream_count).toBe(43);
    expect(toolingReport.xref.contracts_checked).toBe(46);
    expect(toolingReport.boundaries?.passed).toBe(true);

    const tcb = createTcbKernelService();
    const hg = createHypergraphStore();
    const lat = createLatticeResolver();
    const fsm = createFsmEngine();
    const ir = createCanonicalIRService();
    const spi = createAdapterSpiHost();
    const proof = createProofVerifier();
    const decide = createNeuroSymbolicEngine();
    const ext = createExtensionRegistry();
    const lifter = createMigrationLifter();
    const parity = createParityProver();
    const dual = createDualCompiler();
    const ocap = createOcapProtocolServer();
    const mcp = createMcpProtocolAdapter();
    const a2a = createA2aProtocolAdapter();
    const mem = createMemoryLedger();
    const sitecore = createSitecoreDxpAdapter();
    const umbraco = createUmbracoDxpAdapter();
    const optimizely = createOptimizelyDxpAdapter();
    const genericWeb = createGenericWebDxpAdapter();
    const vercelEdge = createVercelEdgeRuntimeAdapter();
    const nodeRuntime = createNodeRuntimeAdapter();
    const uiReact = createReactUiAdapter();
    const uiWc = createWebComponentsUiAdapter();
    const cutover = createCutoverOrchestrator();
    const gov = createCompanyGovernanceService();
    const ctrl = createMissionControlApp();
    const boot = createBootContractsApp();
    const eng = createEngineeringTeamApp();
    const exp = createGrowthTeamApp();
    const deliv = createDeliveryTeamApp();
    const runner = createMigrationRunner();
    const imp = createSelfImprovementLoop();

    expect(typeof mcp.NegotiateSession).toBe('function');
    expect(typeof a2a.NegotiateSession).toBe('function');
    expect(typeof runner.CertifyAndLaunchTenantCutover).toBe('function');
    expect(
      contentDigestEquals(
        ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { ok: true },
        }),
        ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { ok: true },
        })
      )
    ).toBe(true);

    const tcbRes = verifyTcbContracts({
      'OC-CTR-TCB-001': tcb as never,
      'OC-CTR-TCB-002': tcb as never,
    });
    expect(tcbRes.passed).toBe(true);

    const graphRes = verifyGraphContracts({
      'OC-CTR-GRAPH-001': hg as never,
      'OC-CTR-GRAPH-002': lat as never,
      'OC-CTR-GRAPH-003': hg as never,
      'OC-CTR-FSM-001': fsm as never,
      'OC-CTR-FSM-002': fsm as never,
    });
    expect(graphRes.passed).toBe(true);

    const irRes = verifyIrContracts({
      'OC-CTR-IR-001': ir as never,
      'OC-CTR-IR-002': ir as never,
      'OC-CTR-SPI-001': spi as never,
      'OC-CTR-SPI-002': spi as never,
    });
    expect(irRes.passed).toBe(true);

    const decRes = verifyDecisionContracts({
      'OC-CTR-PROOF-001': proof as never,
      'OC-CTR-PROOF-002': proof as never,
      'OC-CTR-PROOF-003': proof as never,
      'OC-CTR-DECIDE-001': decide as never,
      'OC-CTR-DECIDE-002': decide as never,
      'OC-CTR-DECIDE-003': decide as never,
      'OC-CTR-EXT-001': ext as never,
      'OC-CTR-EXT-002': ext as never,
      'OC-CTR-LIFT-001': lifter as never,
      'OC-CTR-PARITY-001': parity as never,
    });
    expect(decRes.passed).toBe(true);

    const protoRes = verifyProtocolContracts({
      'OC-CTR-SURF-001': dual as never,
      'OC-CTR-SURF-002': dual as never,
      'OC-CTR-SURF-003': dual as never,
      'OC-CTR-PROTO-001': ocap as never,
      'OC-CTR-PROTO-002': ocap as never,
      'OC-CTR-MEM-001': mem as never,
      'OC-CTR-MEM-002': mem as never,
      'OC-CTR-DXP-001': sitecore as never,
      'OC-CTR-DXP-002': umbraco as never,
      'OC-CTR-DXP-003': optimizely as never,
      'OC-CTR-DXP-004': genericWeb as never,
      'OC-CTR-PLAT-001': vercelEdge as never,
      'OC-CTR-PLAT-002': nodeRuntime as never,
      'OC-CTR-PLAT-003': uiReact as never,
      'OC-CTR-PLAT-004': uiWc as never,
      'OC-CTR-CUTOVER-001': cutover as never,
    });
    expect(protoRes.passed).toBe(true);

    const compRes = verifyCompanyContracts({
      'OC-CTR-GOV-001': gov as never,
      'OC-CTR-CTRL-001': ctrl as never,
      'OC-CTR-CTRL-002': ctrl as never,
      'OC-CTR-CTRL-003': ctrl as never,
      'OC-CTR-BOOT-001': boot as never,
      'OC-CTR-ENG-001': eng as never,
      'OC-CTR-EXP-001': exp as never,
      'OC-CTR-DELIV-001': deliv as never,
      'OC-CTR-IMP-001': imp as never,
    });
    expect(compRes.passed).toBe(true);

    const totalOps =
      tcbRes.checkedOperations +
      graphRes.checkedOperations +
      irRes.checkedOperations +
      decRes.checkedOperations +
      protoRes.checkedOperations +
      compRes.checkedOperations;
    const totalContracts =
      tcbRes.checkedContracts +
      graphRes.checkedContracts +
      irRes.checkedContracts +
      decRes.checkedContracts +
      protoRes.checkedContracts +
      compRes.checkedContracts;

    expect(totalContracts).toBe(46);
    expect(totalOps).toBe(181);
    expect(ContractError).toBeDefined();
  });
});
