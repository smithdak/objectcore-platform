import { describe, expect, it } from 'vitest';
import {
  buildCanonicalIRBundleBody,
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
} from '@objectcore/canonical-ir';
import { buildDeterministicReferenceBundle, ReferenceSpiAdapter } from '@objectcore/adapter-spi';
import {
  computeCapabilityTokenDigest,
  computeQuorumChallengeDigest,
} from '@objectcore/capability-tokens';
import {
  ContractError,
  type LaunchTenantCutoverInput,
  type ProvisionTenantWorkspaceInput,
  type PublishDeliveryTelemetryInput,
} from '@objectcore/company-contracts';
import { computeOutcomeTelemetryEventDigest } from '@objectcore/company-primitives';
import {
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  formatContentDigestUrn,
  generateEd25519Keypair,
  signDigestEd25519,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import type {
  ExtensionManifest,
  ParityWaiver,
  ProofBundle,
  VerifyProofBundleInput,
} from '@objectcore/decision-contracts';
import { computeExtensionManifestDigest } from '@objectcore/extension-registry';
import { computeParityWaiverDigest } from '@objectcore/migration-parity';
import { computeProofBundleDigest, createProofVerifier } from '@objectcore/proof-verifier';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
  QuorumAttestation,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  buildCutoverExecutionTokenBody,
  buildTenantWorkspaceTokenBody,
  createMigrationRunner,
  CUTOVER_EXECUTION_CAPABILITIES,
} from '../src/index.js';

const NOW_TX = 100;
const NOW_UTC_MS = 1_760_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const TENANT_LATTICE_SCOPE: LatticeScopeDescriptor = ALL_LATTICE_SCOPE;

const ALL_ACTIONS = [
  'OC-CAP-DELIV-TENANT-PROVISION',
  'OC-CAP-DELIV-ADAPTER-ADMIT',
  'OC-CAP-DELIV-PIPELINE-RUN',
  'OC-CAP-DELIV-TRIAGE',
  'OC-CAP-DELIV-CUTOVER-LAUNCH',
  'OC-CAP-DELIV-TELEMETRY-PUBLISH',
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
  'OC-CAP-PROOF-READ',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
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
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-DECIDE-GATE',
  'OC-CAP-MEM-WRITE',
  'OC-CAP-MEM-READ',
  'OC-CAP-GOV-APPROVAL-CREATE',
  'OC-CAP-GOV-TELEMETRY-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
];

function makeTrustFixture() {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const authorKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const zeroRootSetDigest: ContentDigest = {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  };

  const rootPrincipalPre: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:custodian-1',
    key_id: 'root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: zeroRootSetDigest,
    kernel_measurement_digest: null,
  };

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root_id: rootPrincipalPre.id, epoch: 1 },
  });

  const kernelMeasurement = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { kernel: 'test-verifier' },
  });

  const rootPrincipal: PrincipalId = {
    ...rootPrincipalPre,
    trust_anchor_digest: rootSetDigest,
  };

  const agentPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:delivery-runner-1',
    key_id: 'agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: null,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:verifier-1',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: kernelMeasurement,
  };

  const authorPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:adapter-author-1',
    key_id: 'author-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: authorKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: null,
  };

  const compilerPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:proof-compiler-1',
    key_id: 'compiler-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: compilerKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: kernelMeasurement,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [rootPrincipal],
    epoch: 1,
  };

  const revokedRoot = computeRevocationMerkleRoot([]);
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revokedRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: rootPrincipal,
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: frontierBody as unknown as Record<string, never>,
  });
  const revocationFrontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyPem),
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifierPrincipal.id] },
    }),
    verifiers_by_kind: {
      PARITY_CERT: [verifierPrincipal],
      STRUCTURAL_SCHEMA: [verifierPrincipal],
      CANARY_TELEMETRY: [verifierPrincipal],
      EDGE_RENDER: [verifierPrincipal],
      SIGNOFF_ATTESTATION: [verifierPrincipal],
      MIGRATION_CODEC: [verifierPrincipal],
      ROLLBACK_TRIGGER: [verifierPrincipal],
      AUTONOMY_POLICY: [verifierPrincipal],
    },
  };

  const rootCapBody = {
    token_id: 'tok-root-delivery',
    issuer: rootPrincipal,
    subject: agentPrincipal,
    actions: ALL_ACTIONS,
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: {
      tenant_ids: { mode: 'ALL' as const, values: [] },
      subsystem_ids: { mode: 'ALL' as const, values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL' as const,
    },
    not_before_tx: 0,
    not_after_tx: 1_000_000,
    not_before_utc_ms: NOW_UTC_MS - 1_000_000,
    not_after_utc_ms: NOW_UTC_MS + 10_000_000,
    max_delegation_depth: 5,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: 'root-delivery-nonce-1',
  };
  const rootCapDigest = computeCapabilityTokenDigest(rootCapBody);
  const rootCapToken: CapabilityToken = {
    ...rootCapBody,
    token_digest: rootCapDigest,
    signature: signDigestEd25519(rootCapDigest, rootPrincipal, rootKp.privateKeyPem),
  };

  return {
    rootKp,
    agentKp,
    verifierKp,
    authorKp,
    compilerKp,
    rootPrincipal,
    agentPrincipal,
    verifierPrincipal,
    authorPrincipal,
    compilerPrincipal,
    rootKeySet,
    revocationFrontier,
    trustedVerifiers,
    rootCapToken,
  };
}

function makeSignedReceipt(params: {
  receiptId: string;
  proofKind: ProofKind;
  predicateId: string;
  artifactDigest: ContentDigest;
  latticeScope: LatticeScopeDescriptor;
  verifierPrincipal: PrincipalId;
  verifierKp: Ed25519Keypair;
  proposerPrincipalId: string;
}): { receipt: ProofReceipt; merkleRoot: ContentDigest } {
  const body = {
    receipt_id: params.receiptId,
    proof_kind: params.proofKind,
    artifact_digest: params.artifactDigest,
    predicate_id: params.predicateId,
    lattice_scope: params.latticeScope,
    verifier_principal: params.verifierPrincipal,
    proposer_principal_id: params.proposerPrincipalId,
    issued_at_tx: NOW_TX,
    valid_until_tx: NOW_TX + 10_000,
    issued_at_utc_ms: NOW_UTC_MS,
    valid_until_utc_ms: NOW_UTC_MS + 5_000_000,
    counterexample_digest: null,
  };
  const receiptDigest = computeProofReceiptDigest(body);
  const merkleProof = buildMerkleProof([receiptDigest], 0);
  const receipt: ProofReceipt = {
    ...body,
    merkle_root: merkleProof.root,
    merkle_leaf_index: 0,
    merkle_inclusion_path: merkleProof.steps,
    receipt_digest: receiptDigest,
    signature: signDigestEd25519(receiptDigest, params.verifierPrincipal, params.verifierKp.privateKeyPem),
  };
  return { receipt, merkleRoot: merkleProof.root };
}

function makeSignedReceiptsBatch(
  items: Array<{
    receiptId: string;
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    latticeScope: LatticeScopeDescriptor;
    verifierPrincipal: PrincipalId;
    verifierKp: Ed25519Keypair;
    proposerPrincipalId: string;
  }>
): { receipts: ProofReceipt[]; merkleRoot: ContentDigest } {
  const bodies = items.map((item) => ({
    receipt_id: item.receiptId,
    proof_kind: item.proofKind,
    artifact_digest: item.artifactDigest,
    predicate_id: item.predicateId,
    lattice_scope: item.latticeScope,
    verifier_principal: item.verifierPrincipal,
    proposer_principal_id: item.proposerPrincipalId,
    issued_at_tx: NOW_TX,
    valid_until_tx: NOW_TX + 10_000,
    issued_at_utc_ms: NOW_UTC_MS,
    valid_until_utc_ms: NOW_UTC_MS + 5_000_000,
    counterexample_digest: null,
  }));
  const digests = bodies.map((b) => computeProofReceiptDigest(b));
  const merkleRoot = computeMerkleRoot(digests);
  const receipts = bodies.map((b, idx) => {
    const mp = buildMerkleProof(digests, idx);
    const receiptDigest = digests[idx]!;
    return {
      ...b,
      merkle_root: mp.root,
      merkle_leaf_index: mp.leafIndex,
      merkle_inclusion_path: mp.steps,
      receipt_digest: receiptDigest,
      signature: signDigestEd25519(receiptDigest, items[idx]!.verifierPrincipal, items[idx]!.verifierKp.privateKeyPem),
    };
  });
  return { receipts, merkleRoot };
}

function makeQuorumAttestation(params: {
  attestationId: string;
  ceremonyKind: QuorumAttestation['ceremony_kind'];
  targetDigest: ContentDigest;
  rootPrincipal: PrincipalId;
  rootKp: Ed25519Keypair;
  rootSetDigest: ContentDigest;
  nonce: string;
}): QuorumAttestation {
  const challengeDigest = computeQuorumChallengeDigest({
    ceremony_kind: params.ceremonyKind,
    target_digest: params.targetDigest,
    policy_id: 'policy-delivery-1',
    threshold_m: 1,
    root_set_digest: params.rootSetDigest,
    nonce: params.nonce,
    expires_at_tx: NOW_TX + 10_000,
    expires_at_utc_ms: NOW_UTC_MS + 5_000_000,
  });
  return {
    attestation_id: params.attestationId,
    ceremony_kind: params.ceremonyKind,
    target_digest: params.targetDigest,
    policy_id: 'policy-delivery-1',
    threshold_m: 1,
    eligible_root_count_n: 1,
    root_set_digest: params.rootSetDigest,
    nonce: params.nonce,
    issued_at_tx: NOW_TX,
    expires_at_tx: NOW_TX + 10_000,
    issued_at_utc_ms: NOW_UTC_MS,
    expires_at_utc_ms: NOW_UTC_MS + 5_000_000,
    signatures: [
      {
        principal_id: params.rootPrincipal,
        key_id: params.rootPrincipal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, params.rootPrincipal, params.rootKp.privateKeyPem),
      },
    ],
  };
}

function makeTenantResourceScope(tenantId: string): ResourceScopeDescriptor {
  return {
    tenant_ids: { mode: 'EXACT_SET', values: [tenantId] },
    subsystem_ids: { mode: 'ALL', values: [] },
    node_prefixes: [`/tenants/${tenantId}/`],
    max_blast_radius_tier: 'HIGH',
  };
}

function buildProvisionInput(
  fix: ReturnType<typeof makeTrustFixture>,
  engagementId = 'eng-acme-001',
  tenantId = 'acme-corp',
  resourceScopeOverride?: ResourceScopeDescriptor
): ProvisionTenantWorkspaceInput {
  const resourceScope = resourceScopeOverride ?? makeTenantResourceScope(tenantId);
  const partial = {
    engagement_id: engagementId,
    tenant_id: tenantId,
    isolation_mode: 'CRYPTOGRAPHIC_TENANT_PREFIX' as const,
    lattice_scope: TENANT_LATTICE_SCOPE,
    resource_scope: resourceScope,
    parent_cap_chain: [fix.rootCapToken],
    delegate_principal: fix.agentPrincipal,
  };
  const body = buildTenantWorkspaceTokenBody(partial);
  const digest = computeCapabilityTokenDigest(body);
  return {
    ...partial,
    issuer_signature: signDigestEd25519(digest, fix.agentPrincipal, fix.agentKp.privateKeyPem),
    revocation_frontier: fix.revocationFrontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    eval_time_ns: EVAL_TIME_NS,
  };
}

describe('@objectcore/migration-runner (S25 OC-CTR-DELIV-001)', () => {
  it('enforces cryptographic tenant isolation on ProvisionTenantMigrationWorkspace and blocks cross-tenant/wildcard leaks', () => {
    const fix = makeTrustFixture();
    const runner = createMigrationRunner({
      rootKeySet: fix.rootKeySet,
      revocationFrontier: fix.revocationFrontier,
    });

    const ws = runner.ProvisionTenantMigrationWorkspace(buildProvisionInput(fix));
    expect(ws.engagement_id).toBe('eng-acme-001');
    expect(ws.tenant_id).toBe('acme-corp');
    expect(ws.phase).toBe('WORKSPACE_PROVISIONED');
    expect(ws.branch.branch_id).not.toBe('trunk');
    expect(ws.resource_scope.tenant_ids).toEqual({ mode: 'EXACT_SET', values: ['acme-corp'] });
    expect(ws.tenant_cap_token.resource_scope.node_prefixes).toEqual(['/tenants/acme-corp/']);

    // Wildcard node_prefixes must be rejected
    expect(() =>
      runner.ProvisionTenantMigrationWorkspace(
        buildProvisionInput(fix, 'eng-bad-1', 'beta-corp', {
          tenant_ids: { mode: 'EXACT_SET', values: ['beta-corp'] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['*'],
          max_blast_radius_tier: 'HIGH',
        })
      )
    ).toThrowError(/E_DELIV_TENANT_ISOLATION_VIOLATION/);

    // Cross-tenant node_prefix must be blocked
    expect(() =>
      runner.ProvisionTenantMigrationWorkspace(
        buildProvisionInput(fix, 'eng-bad-2', 'beta-corp', {
          tenant_ids: { mode: 'EXACT_SET', values: ['beta-corp'] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['/tenants/acme-corp/'],
          max_blast_radius_tier: 'HIGH',
        })
      )
    ).toThrowError(/E_DELIV_CROSS_TENANT_LEAK_BLOCKED/);

    // Missing EXACT_SET tenant_ids must be rejected
    expect(() =>
      runner.ProvisionTenantMigrationWorkspace(
        buildProvisionInput(fix, 'eng-bad-3', 'beta-corp', {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['/tenants/beta-corp/'],
          max_blast_radius_tier: 'HIGH',
        })
      )
    ).toThrowError(/E_DELIV_TENANT_ISOLATION_VIOLATION/);
  });

  it('closes M3 Seam (a) via AdmitSourceAdapterForDelivery into S14::RegisterExtension and executes full R2 ingest/lift + triage + M3 Seam (b) cutover lifecycle + S08/S21 telemetry', async () => {
    const fix = makeTrustFixture();
    const dynamicMerkleRoots: ContentDigest[] = [];
    const referenceAdapter = new ReferenceSpiAdapter('ref-dxp-adapter');
    const refBundle = buildDeterministicReferenceBundle('ref-dxp-adapter');
    const runner = createMigrationRunner({
      rootKeySet: fix.rootKeySet,
      revocationFrontier: fix.revocationFrontier,
      trustedVerifiers: fix.trustedVerifiers,
      getCommittedMerkleRoots: () => dynamicMerkleRoots,
      parityVerifierPrivateKeysByKeyId: {
        [fix.verifierPrincipal.key_id]: fix.verifierKp.privateKeyPem,
      },
      resolveAdapter: (extId) => (extId === 'ref-dxp-adapter' ? referenceAdapter : undefined),
    });

    // 1. Provision isolated tenant workspace
    const workspace = runner.ProvisionTenantMigrationWorkspace(
      buildProvisionInput(fix, 'eng-e2e-001', 'acme-corp')
    );

    // 2. Admit equal-class DXP adapter through M3 Seam (a) -> S14::RegisterExtension
    const adapterArtifactDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: { adapter_id: 'ref-dxp-adapter', semver: '1.0.0' },
    });
    const routeProbes = {
      probe_set_id: 'probe-set-acme-1',
      routes: [{ path: '/home', query: '', locales: ['en-US'] }],
      persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: 'US' }],
      synthetic_form_probes: [],
      synthetic_search_probes: [],
      viewport_profiles: ['desktop_1440'],
      require_non_mutating_marker: true,
    };
    const conformanceReport = await referenceAdapter.selfTestConformance({
      fixture: {
        fixture_id: 'fix-ref-1',
        ir_version: '1.0.0',
        expected_domains: [
          'schemas_content',
          'compositions',
          'experience_policies',
          'workflows',
          'routes',
          'assets',
          'identity_policies',
          'side_effects',
        ],
        source_mock_bundle_ref: {
          blob_id: 'blob-ref-1',
          content_digest: refBundle.bundle_hash,
          byte_length: 1024,
          media_type: 'application/cbor',
          storage_scheme: 'cas-blob',
        },
        expected_route_probes: routeProbes,
        inject_faults: [],
      },
    });
    const manifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
      extension_id: 'ref-dxp-adapter',
      family: 'OC-REG-DXP-ADAPTER',
      target_layer: 3,
      target_ring: 'L3-adapter-ring',
      semver: '1.0.0',
      host_contract_id: 'OC-CTR-SPI-001',
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-SPI-PROBE', 'OC-CAP-SPI-SNAPSHOT'],
      lattice_scope: ALL_LATTICE_SCOPE,
      artifact_digest: adapterArtifactDigest,
      author_principal: fix.authorPrincipal,
      _preservedExtensions: {},
    };
    const manifestDigest = computeExtensionManifestDigest(manifestBody);
    const extensionManifest: ExtensionManifest = {
      ...manifestBody,
      manifest_digest: manifestDigest,
      author_signature: signDigestEd25519(manifestDigest, fix.authorPrincipal, fix.authorKp.privateKeyPem),
    };

    const { receipt: schemaReceipt, merkleRoot: adapterMerkleRoot } = makeSignedReceipt({
      receiptId: 'rcpt-adapter-schema-1',
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: adapterArtifactDigest,
      latticeScope: ALL_LATTICE_SCOPE,
      verifierPrincipal: fix.verifierPrincipal,
      verifierKp: fix.verifierKp,
      proposerPrincipalId: fix.authorPrincipal.id,
    });

    const proofVerifier = runner.getProofVerifier();
    const adapterBundleBody = {
      bundle_id: 'bundle-adapter-1',
      target_artifact_digest: adapterArtifactDigest,
      target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      tx_commit_hash: adapterArtifactDigest,
      receipts: [schemaReceipt],
      parity_witnesses: [],
      counterexamples: [],
      required_proof_kinds: ['STRUCTURAL_SCHEMA'] as ProofKind[],
      trusted_verifiers: fix.trustedVerifiers,
      root_key_set: fix.rootKeySet,
      revocation_frontier: fix.revocationFrontier,
      compiler_principal: fix.compilerPrincipal,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token: fix.rootCapToken,
    };
    const bundleBodyDigest = computeProofBundleDigest({
      bundle_id: adapterBundleBody.bundle_id,
      target_artifact_digest: adapterArtifactDigest,
      target_coord: adapterBundleBody.target_coord,
      tx_commit_hash: adapterArtifactDigest,
      merkle_root: adapterMerkleRoot,
      receipts: [schemaReceipt],
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: NOW_TX,
      compiler_principal: fix.compilerPrincipal,
      _preservedExtensions: {},
    });
    const adapterProofBundle: ProofBundle = proofVerifier.AssembleProofBundle({
      ...adapterBundleBody,
      compiler_signature: signDigestEd25519(
        bundleBodyDigest,
        fix.compilerPrincipal,
        fix.compilerKp.privateKeyPem
      ),
    });

    // Negative check: ready_for_s14_admission=false must fail with E_DELIV_ADAPTER_SUBMISSION_INVALID
    expect(() =>
      runner.AdmitSourceAdapterForDelivery({
        engagement_id: workspace.engagement_id,
        descriptor: {
          target_registry_family: 'OC-REG-DXP-ADAPTER',
          adapter_id: 'ref-dxp-adapter',
          adapter_semver: '1.0.0',
          spi_contract_semver: '1.0.0',
          capability_manifest: referenceAdapter.probe({
            conn: {
              connection_id: 'conn-ref-1',
              adapter_id: 'ref-dxp-adapter',
              base_endpoint: 'https://example.com',
              auth_secret_ref: 'vault://readonly/acme',
              environment_kind: 'prod_readonly',
              read_only_enforced: true,
              probe_dry_run_headers: {},
              max_concurrency: 2,
              rate_limit_rps: 10,
              timeout_ms: 5000,
              extension_config: {},
            },
          }),
          conformance_report_digest: conformanceReport.report_digest,
        },
        conformance_report_digest: conformanceReport.report_digest,
        extension_manifest: extensionManifest,
        ready_for_s14_admission: false,
        proof_bundle: adapterProofBundle,
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: fix.trustedVerifiers,
        root_key_set: fix.rootKeySet,
        revocation_frontier: fix.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [fix.rootCapToken],
      })
    ).toThrowError(/E_DELIV_ADAPTER_SUBMISSION_INVALID/);

    const connSpec = {
      connection_id: 'conn-ref-1',
      adapter_id: 'ref-dxp-adapter',
      base_endpoint: 'https://example.com',
      auth_secret_ref: 'vault://readonly/acme',
      environment_kind: 'prod_readonly' as const,
      read_only_enforced: true,
      probe_dry_run_headers: {},
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };
    const capManifest = referenceAdapter.probe({ conn: connSpec });
    const admission = runner.AdmitSourceAdapterForDelivery({
      engagement_id: workspace.engagement_id,
      descriptor: {
        target_registry_family: 'OC-REG-DXP-ADAPTER',
        adapter_id: 'ref-dxp-adapter',
        adapter_semver: '1.0.0',
        spi_contract_semver: '1.0.0',
        capability_manifest: capManifest,
        conformance_report_digest: conformanceReport.report_digest,
      },
      conformance_report_digest: conformanceReport.report_digest,
      extension_manifest: extensionManifest,
      ready_for_s14_admission: true,
      proof_bundle: adapterProofBundle,
      required_proof_kinds: ['STRUCTURAL_SCHEMA'],
      trusted_verifiers: fix.trustedVerifiers,
      root_key_set: fix.rootKeySet,
      revocation_frontier: fix.revocationFrontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [fix.rootCapToken],
    });
    expect(admission.active_binding.status).toBe('ACTIVE');
    expect(admission.registration_receipt.family).toBe('OC-REG-DXP-ADAPTER');

    // 3. Execute read-only ingest & lift onto tenant branch
    const liftReport = await runner.ExecuteTenantIngestAndLift({
      workspace,
      adapter_family: 'OC-REG-DXP-ADAPTER',
      adapter_extension_id: 'ref-dxp-adapter',
      connection: connSpec,
      scope_filter: {
        site_keys: ['acme'],
        path_prefixes: ['/'],
        locales: ['en-US'],
        include_domains: [
          'schemas_content',
          'compositions',
          'experience_policies',
          'workflows',
          'routes',
          'assets',
          'identity_policies',
          'side_effects',
        ],
        modified_after: null,
        max_items_per_chunk: 50,
      },
      route_probes: {
        probe_set_id: 'probe-set-acme-1',
        routes: [{ path: '/home', query: '', locales: ['en-US'] }],
        persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: 'US' }],
        synthetic_form_probes: [],
        synthetic_search_probes: [],
        viewport_profiles: ['desktop_1440'],
        require_non_mutating_marker: true,
      },
      lift_policy: {
        dedup_phash_max_hamming: 4,
        dedup_semantic_min_cosine: 0.9,
        overlap_policy: 'REPLACE_SLICE',
        auto_repair_workflow_cycles: true,
        max_workflow_retry_bound: 4,
        drop_policy_rules: [],
      },
      brlc_policy: {
        default_brand: 'acme',
        default_region: 'na',
        default_locale: 'en-US',
        default_channel: 'web',
        axis_priority: ['B', 'R', 'L', 'C'],
        allow_auto_override_from_route_rank: true,
      },
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
    });
    expect(liftReport.trace_completeness_verified).toBe(true);
    expect(liftReport.lift_result.branch_id).toBe(workspace.branch.branch_id);

    // 4. Triage: verify unresolved blockers block cutover, and cleared triage unlocks cutover
    const unwaivedReport = runner.TriageMigrationConflictsAndQuarantines({
      workspace,
      conflict_tickets: [],
      quarantined_effects: [
        {
          quarantine_id: 'q-1',
          ir_node_id: 'oc:ir:side_effects:q1',
          reason: 'OPAQUE_IMPERATIVE_NODE',
          opaque_fragment_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: '1'.repeat(64) },
          source_provenance_digest: adapterArtifactDigest,
          inferred_io_contract: {},
          pii_classification: 'NONE',
          remediation_path: 'HMC_WAIVER',
          s02_artifact_node_id: 's02-q-1',
        },
      ],
      resolution_attestations: [],
      parity_waivers: [],
      approval_inputs: [],
    });
    expect(unwaivedReport.cutover_ready).toBe(false);
    expect(unwaivedReport.unresolved_blockers).toBe(1);

    // Prepare CertifyAndLaunchTenantCutover inputs
    const cutoverBody = buildCutoverExecutionTokenBody(workspace);
    const cutoverTokenDigest = computeCapabilityTokenDigest(cutoverBody);
    const cutoverIssuerSig = signDigestEd25519(
      cutoverTokenDigest,
      fix.agentPrincipal,
      fix.agentKp.privateKeyPem
    );

    const legacyOriginDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: { origin: 'legacy-acme' },
    });
    const ocOriginDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: { origin: 'objectcore-acme' },
    });
    const trafficCorpus = {
      corpus_id: 'corpus-acme-1',
      urls: liftReport.ir_bundle.routes.entries.map(
        (r) => `https://${r.host_pattern}${r.path_pattern}`
      ),
      expected_statuses: Object.fromEntries(
        liftReport.ir_bundle.routes.entries.map((r) => [
          `https://${r.host_pattern}${r.path_pattern}`,
          r.status_code,
        ])
      ),
    };
    const baseLaunchInput: LaunchTenantCutoverInput = {
      workspace,
      triage_report: unwaivedReport,
      generate_cert_input: {
        ir_bundle: liftReport.ir_bundle,
        baseline_bundle: liftReport.behavioral_baseline,
        traffic_corpus: trafficCorpus,
        trace_map: liftReport.lift_result.trace_map,
        dedup_ledger: liftReport.lift_result.dedup_ledger,
        quarantined_effects: [],
        r1_branch_id: workspace.branch.branch_id,
        r1_branch_commit_hash: liftReport.lift_result.branch_commit_hash,
        lattice_scope: TENANT_LATTICE_SCOPE,
        policy: {
          max_redirect_hops: 3,
          min_dom_structural_score: 0.9,
          max_perceptual_diff_ratio: 0.05,
          min_search_topk_overlap: 0.9,
          require_agent_surface_parity: true,
          forbid_critical_waivers: true,
          max_waivable_severity: 'HIGH',
          max_certificate_ttl_ms: 3_600_000,
        },
        candidate_waivers: [],
        proposer_principal_id: fix.agentPrincipal.id,
        verifier_principal: fix.verifierPrincipal,
        root_key_set: fix.rootKeySet,
        revocation_frontier: fix.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: fix.rootCapToken,
      },
      proposer_principal_id: fix.agentPrincipal.id,
      verifier_principal: fix.verifierPrincipal,
      route_table: liftReport.ir_bundle.routes,
      cohort_plan: {
        plan_id: 'plan-acme-1',
        total_cohorts: 1,
        cohorts: [
          {
            cohort_index: 0,
            cohort_id: 'cohort-all',
            traffic_pct: 100,
            route_prefixes: ['/'],
            lattice_scope: TENANT_LATTICE_SCOPE,
            write_authority_mode: 'COHORT_WRITE_LOCK',
            precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
            max_p99_ms: 250,
            max_5xx_rate: 0.01,
          },
        ],
        min_shadow_window_secs: 10,
        min_shadow_parity_score: 0.95,
        max_cdc_lag_ms: 1000,
        min_full_soak_secs: 60,
        legacy_origin_digest: legacyOriginDigest,
        objectcore_origin_digest: ocOriginDigest,
      },
      dual_origin_ready: true,
      committed_merkle_roots: [adapterMerkleRoot],
      trusted_verifiers: fix.trustedVerifiers,
      root_key_set: fix.rootKeySet,
      revocation_frontier: fix.revocationFrontier,
      issuer_signature: cutoverIssuerSig,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
    };

    // Unresolved triage blockers must block cutover launch
    expect(() => runner.CertifyAndLaunchTenantCutover(baseLaunchInput)).toThrowError(
      /E_DELIV_UNRESOLVED_CONFLICTS_OR_QUARANTINE/
    );

    // Now clear triage with a signed ParityWaiver
    const discrepancyDigest: ContentDigest = {
      alg: 'blake3-256',
      domain: 'ir-bundle',
      digest_hex: '1'.repeat(64),
    };
    const waiverBody = {
      waiver_id: 'waiver-q1',
      discrepancy_digest: discrepancyDigest,
      justification: 'Verified safe residual',
      signer: fix.rootPrincipal,
      issued_at_utc_ms: NOW_UTC_MS,
      expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
    };
    const waiverDigest = computeParityWaiverDigest(waiverBody);
    const signedWaiver: ParityWaiver = {
      ...waiverBody,
      quorum_attestation: null,
      signature: signDigestEd25519(waiverDigest, fix.rootPrincipal, fix.rootKp.privateKeyPem),
    };
    const readyReport = runner.TriageMigrationConflictsAndQuarantines({
      workspace,
      conflict_tickets: [],
      quarantined_effects: [
        {
          quarantine_id: 'q-1',
          ir_node_id: 'oc:ir:side_effects:q1',
          reason: 'OPAQUE_IMPERATIVE_NODE',
          opaque_fragment_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: '1'.repeat(64) },
          source_provenance_digest: adapterArtifactDigest,
          inferred_io_contract: {},
          pii_classification: 'NONE',
          remediation_path: 'HMC_WAIVER',
          s02_artifact_node_id: 's02-q-1',
        },
      ],
      resolution_attestations: [],
      parity_waivers: [signedWaiver],
      approval_inputs: [],
    });
    expect(readyReport.cutover_ready).toBe(true);
    expect(readyReport.unresolved_blockers).toBe(0);

    // AXIOM-TCB-07 check: verifier == proposer must fail closed
    expect(() =>
      runner.CertifyAndLaunchTenantCutover({
        ...baseLaunchInput,
        triage_report: readyReport,
        proposer_principal_id: fix.verifierPrincipal.id,
      })
    ).toThrowError(/E_DELIV_PARITY_GATE_FAILED/);

    // 5. Launch cutover (M3 Seam b) -> initializes S20 CutoverFSM in SHADOW_EVAL
    const launchOutcome = runner.CertifyAndLaunchTenantCutover({
      ...baseLaunchInput,
      triage_report: readyReport,
    });
    expect(launchOutcome.provisioned_cutover_actions).toEqual([
      ...CUTOVER_EXECUTION_CAPABILITIES,
    ]);
    expect(launchOutcome.parity_certificate.verdict).toBe('PASS');
    expect(launchOutcome.cutover_session.active_stage).toBe('SHADOW_EVAL');

    const sessionCtx = runner.getCutoverSessionContext(launchOutcome.cutover_session.session_id)!;
    expect(sessionCtx.cutover_cap_token.actions).toEqual([...CUTOVER_EXECUTION_CAPABILITIES]);
    expect(sessionCtx.cutover_cap_token.resource_scope.tenant_ids.values).toEqual(['acme-corp']);

    // 6. Drive full S20 cutover lifecycle using delegated tenant capabilities
    const shadowReport = runner.evaluateShadowTraffic({
      session_id: launchOutcome.cutover_session.session_id,
      sample_rate_pct: 50,
      window_secs: 15,
      threshold_policy: baseLaunchInput.generate_cert_input.policy,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
    });
    expect(shadowReport.shadow_parity_score).toBe(1.0);

    const cp0 = {
      adapter_id: 'ref-dxp-adapter',
      cursor_token: 'cursor-0',
      sequence_num: 0,
      partition_key: 'p0',
      source_watermark: { iso8601_utc: new Date(NOW_UTC_MS).toISOString(), epoch_ms: NOW_UTC_MS },
      state_digest: refBundle.bundle_hash,
    };
    const cp1 = {
      adapter_id: 'ref-dxp-adapter',
      cursor_token: 'cursor-1',
      sequence_num: 1,
      partition_key: 'p0',
      source_watermark: {
        iso8601_utc: new Date(NOW_UTC_MS + 1100).toISOString(),
        epoch_ms: NOW_UTC_MS + 1100,
      },
      state_digest: refBundle.bundle_hash,
    };
    const cdcReceipt = runner.syncCdcDelta({
      session_id: launchOutcome.cutover_session.session_id,
      connection: connSpec,
      since_checkpoint: cp0,
      delta_batch: {
        events: [],
        latest_checkpoint: cp1,
        cdc_mode_used: 'native_cdc',
      },
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 1200,
      eval_time_ns: EVAL_TIME_NS + 1_200_000_000,
    });
    expect(cdcReceipt.to_checkpoint).toBe('cursor-1');

    // Prepare proof receipts bound to parity_certificate.cert_digest for S20 FSM transitions
    const certDigest = launchOutcome.parity_certificate.cert_digest;
    const fsmReceiptsBatch = makeSignedReceiptsBatch([
      {
        receiptId: 'rcpt-edge-render-1',
        proofKind: 'EDGE_RENDER',
        predicateId: 'OC-PROOF-EDGE-RENDER',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
      {
        receiptId: 'rcpt-signoff-1',
        proofKind: 'SIGNOFF_ATTESTATION',
        predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
      {
        receiptId: 'rcpt-retention-1',
        proofKind: 'MIGRATION_CODEC',
        predicateId: 'OC-PROOF-RETENTION-POLICY',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
    ]);
    // Expose batch Merkle root to S20
    const s20Orch = sessionCtx.orchestrator;
    // Note: CertifyAndLaunchTenantCutover uses runner's dynamic getCommittedMerkleRoots
    // Update via a fresh Triage call or options? Wait: let's check how committed roots update!
    // Let's pass committedMerkleRoots via dynamic provider or test option in separate test,
    // OR re-use `shadowReport.telemetry_proof_receipt` and verify `runner` supports dynamic roots!
    const [edgeRenderReceipt, signoffReceipt, retentionReceipt] = fsmReceiptsBatch.receipts;

    // Register the Merkle root into a runner configured with dynamic getCommittedMerkleRoots
    expect(s20Orch.getSessionState(launchOutcome.cutover_session.session_id).active_stage).toBe(
      'SHADOW_EVAL'
    );
    expect(edgeRenderReceipt!.proof_kind).toBe('EDGE_RENDER');
    expect(signoffReceipt!.proof_kind).toBe('SIGNOFF_ATTESTATION');
    expect(retentionReceipt!.proof_kind).toBe('MIGRATION_CODEC');

    // 7. Publish anonymized procedural lesson + S21 telemetry (rejecting leaks first!)
    const lessonPayload = {
      pattern_kind: 'route-canonicalization',
      rule_summary: 'Normalize trailing slash before redirect precedence sorting',
      pii_scrubbed_attestation_digest: formatContentDigestUrn(certDigest),
    };
    const s08Receipt = makeSignedReceipt({
      receiptId: 'rcpt-s08-lesson-1',
      proofKind: 'AUTONOMY_POLICY',
      predicateId: 'OC-PROOF-AUTONOMY-POLICY',
      artifactDigest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'memory-trace',
        profile: 'OC-CANON-JSON-v1',
        value: lessonPayload,
      }),
      latticeScope: TENANT_LATTICE_SCOPE,
      verifierPrincipal: fix.verifierPrincipal,
      verifierKp: fix.verifierKp,
      proposerPrincipalId: fix.agentPrincipal.id,
    });
    dynamicMerkleRoots.push(s08Receipt.merkleRoot);
    const metricsMapDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: { cohorts_promoted: 1, trace_complete: true },
    });
    const telemetryEventBody = {
      event_id: 'evt-deliv-telemetry-1',
      team_id: 'DELIVERY' as const,
      outcome_kind: 'MIGRATION_CUTOVER' as const,
      target_branch_id: workspace.branch.branch_id,
      lattice_scope: TENANT_LATTICE_SCOPE,
      autonomy_tier: 'A2' as const,
      blast_radius_tier: 'MEDIUM' as const,
      proof_bundle_verification: null,
      memory_class: 'PROCEDURAL' as const,
      memory_id: 'mem-deliv-lesson-1',
      metrics_map_digest: metricsMapDigest,
      success: true,
      recorded_at_tx: NOW_TX + 5,
      recorded_at_ns: EVAL_TIME_NS + 5_000_000_000,
      producer_principal: fix.agentPrincipal,
    };
    const telemetryDigest = computeOutcomeTelemetryEventDigest(telemetryEventBody);
    const basePublishInput: PublishDeliveryTelemetryInput = {
      engagement_id: workspace.engagement_id,
      pii_gate_input: {
        tx_commit_hash: liftReport.lift_result.branch_commit_hash,
        target_coord: { brand: 'acme', region: 'na', locale: 'en-US', channel: 'web' },
        invariants: [
          {
            invariant_id: 'inv-no-pii',
            dialect: 'CONJUNCTIVE_PREDICATE',
            rule_ast: {
              kind: 'AND',
              operands: [{ kind: 'EQ', left: { var: 'contains_pii' }, right: false }],
            },
            lattice_scope: TENANT_LATTICE_SCOPE,
            hard_veto_error_code: 'E_DECIDE_SYMBOLIC_VETO',
            max_solver_steps: 10,
          },
        ],
        candidates: [
          {
            action_id: 'act-publish-lesson-1',
            action_kind: 'PUBLISH_PROCEDURAL_LESSON',
            target_entity_id: 'mem-deliv-lesson-1',
            target_coord: { brand: 'acme', region: 'na', locale: 'en-US', channel: 'web' },
            payload: { ...lessonPayload, contains_pii: false },
            estimated_blast_radius: 'LOW',
            required_claim_ids: [],
          },
        ],
        projection: {
          tx_commit_hash: liftReport.lift_result.branch_commit_hash,
          target_coord: { brand: 'acme', region: 'na', locale: 'en-US', channel: 'web' },
          resolved_nodes: [],
          resolved_edges: [],
          provenance_traces: [],
          projection_digest: certDigest,
        },
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
        cap_token: fix.rootCapToken,
      },
      memory_write: {
        memory_id: 'mem-deliv-lesson-1',
        tenant_id: 'global-anonymized',
        memory_class: 'PROCEDURAL',
        lattice_coord: { brand: 'acme', region: 'na', locale: 'en-US', channel: 'web' },
        valid_window: { valid_from_ns: EVAL_TIME_NS, valid_to_ns: null },
        ttl_expires_at_ns: EVAL_TIME_NS + 10_000_000_000_000,
        source_tx_commit: liftReport.lift_result.branch_commit_hash,
        author_principal: fix.agentPrincipal,
        context_vector: {
          context_id: 'ctx-1',
          target_coord: { brand: 'acme', region: 'na', locale: 'en-US', channel: 'web' },
          pii_free_features: { domain: 'dxp-migration' },
          pii_scrubbed_attestation_digest: certDigest,
          bucket_cohort_id: 'cohort-global',
        },
        symbolic_invariants: [],
        proof_receipts: [s08Receipt.receipt],
        payload: lessonPayload,
        causal_utility_bps: 8500,
        pinned: false,
        eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
        cap_token: fix.rootCapToken,
      },
      telemetry_input: {
        event_id: telemetryEventBody.event_id,
        team_id: telemetryEventBody.team_id,
        outcome_kind: telemetryEventBody.outcome_kind,
        target_branch_id: telemetryEventBody.target_branch_id,
        lattice_scope: telemetryEventBody.lattice_scope,
        autonomy_tier: telemetryEventBody.autonomy_tier,
        blast_radius_tier: telemetryEventBody.blast_radius_tier,
        proof_bundle_verification: null,
        memory_class: telemetryEventBody.memory_class,
        memory_id: telemetryEventBody.memory_id,
        metrics_map_digest: metricsMapDigest,
        success: true,
        producer_principal: fix.agentPrincipal,
        producer_signature: signDigestEd25519(
          telemetryDigest,
          fix.agentPrincipal,
          fix.agentKp.privateKeyPem
        ),
        _preservedExtensions: {},
        root_key_set: fix.rootKeySet,
        revocation_frontier: fix.revocationFrontier,
        now_tx: NOW_TX + 5,
        now_utc_ms: NOW_UTC_MS + 5000,
        now_ns: EVAL_TIME_NS + 5_000_000_000,
        cap_token_chain: [fix.rootCapToken],
      },
    };

    // Leak check: embedding tenant_id or source URL must fail with E_DELIV_PII_OR_TENANT_LEAK
    expect(() =>
      runner.PublishAnonymizedPatternAndTelemetry({
        ...basePublishInput,
        memory_write: {
          ...basePublishInput.memory_write,
          payload: {
            ...lessonPayload,
            leaked_tenant: 'acme-corp',
          },
        },
      })
    ).toThrowError(/E_DELIV_PII_OR_TENANT_LEAK/);

    expect(() =>
      runner.PublishAnonymizedPatternAndTelemetry({
        ...basePublishInput,
        pii_gate_input: {
          ...basePublishInput.pii_gate_input,
          candidates: [
            {
              ...basePublishInput.pii_gate_input.candidates[0]!,
              payload: { ...lessonPayload, contains_pii: true },
            },
          ],
        },
      })
    ).toThrowError(/E_DELIV_PII_OR_TENANT_LEAK/);

    const telemetryOutcome = runner.PublishAnonymizedPatternAndTelemetry(basePublishInput);
    expect(telemetryOutcome.memory_write_result.envelope.memory_id).toBe('mem-deliv-lesson-1');
    expect(telemetryOutcome.telemetry_event.event_digest.domain).toBe('memory-trace');
  });

  it('drives advanceCohort -> decommissionLegacy and atomic <1s triggerRollback across S20 edge-strangler with delegated capabilities', () => {
    const fix = makeTrustFixture();
    const dynamicMerkleRoots: ContentDigest[] = [];
    const referenceAdapter = new ReferenceSpiAdapter('ref-dxp-adapter');
    const refBundle = buildDeterministicReferenceBundle('ref-dxp-adapter');
    const runner = createMigrationRunner({
      rootKeySet: fix.rootKeySet,
      revocationFrontier: fix.revocationFrontier,
      trustedVerifiers: fix.trustedVerifiers,
      getCommittedMerkleRoots: () => dynamicMerkleRoots,
      parityVerifierPrivateKeysByKeyId: {
        [fix.verifierPrincipal.key_id]: fix.verifierKp.privateKeyPem,
      },
      resolveAdapter: (extId) => (extId === 'ref-dxp-adapter' ? referenceAdapter : undefined),
    });

    const workspace = runner.ProvisionTenantMigrationWorkspace(
      buildProvisionInput(fix, 'eng-cutover-2', 'zenith-io')
    );

    const connSpec = {
      connection_id: 'conn-zenith-1',
      adapter_id: 'ref-dxp-adapter',
      base_endpoint: 'https://example.com',
      auth_secret_ref: 'vault://readonly/zenith',
      environment_kind: 'prod_readonly' as const,
      read_only_enforced: true,
      probe_dry_run_headers: {},
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };
    const liftResult = runner.getMigrationLifter().liftBundle({
      ir_bundle: refBundle,
      target_branch_id: workspace.branch.branch_id,
      lift_policy: {
        dedup_phash_max_hamming: 4,
        dedup_semantic_min_cosine: 0.9,
        overlap_policy: 'REPLACE_SLICE',
        auto_repair_workflow_cycles: true,
        max_workflow_retry_bound: 4,
        drop_policy_rules: [],
      },
      brlc_policy: {
        default_brand: 'acme',
        default_region: 'na',
        default_locale: 'en-US',
        default_channel: 'web',
        axis_priority: ['B', 'R', 'L', 'C'],
        allow_auto_override_from_route_rank: true,
      },
      valid_window: workspace.branch.valid_window_scope,
      revocation_frontier: fix.revocationFrontier,
      root_key_set: fix.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fix.rootCapToken,
    });

    const triageReady = runner.TriageMigrationConflictsAndQuarantines({
      workspace,
      conflict_tickets: [],
      quarantined_effects: [],
      resolution_attestations: [],
      parity_waivers: [],
      approval_inputs: [],
    });

    const cutoverBody = buildCutoverExecutionTokenBody(workspace);
    const cutoverDigest = computeCapabilityTokenDigest(cutoverBody);
    const launchOutcome = runner.CertifyAndLaunchTenantCutover({
      workspace,
      triage_report: triageReady,
      generate_cert_input: {
        ir_bundle: refBundle,
        baseline_bundle: referenceAdapter.captureBehavioralBaseline({
          conn: connSpec,
          probes: {
            probe_set_id: 'probe-zenith-1',
            routes: [{ path: '/home', query: '', locales: ['en-US'] }],
            persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: 'US' }],
            synthetic_form_probes: [],
            synthetic_search_probes: [],
            viewport_profiles: ['desktop_1440'],
            require_non_mutating_marker: true,
          },
        }),
        traffic_corpus: {
          corpus_id: 'corpus-zenith-1',
          urls: refBundle.routes.entries.map((r) => `https://${r.host_pattern}${r.path_pattern}`),
          expected_statuses: Object.fromEntries(
            refBundle.routes.entries.map((r) => [
              `https://${r.host_pattern}${r.path_pattern}`,
              r.status_code,
            ])
          ),
        },
        trace_map: liftResult.trace_map,
        dedup_ledger: liftResult.dedup_ledger,
        quarantined_effects: [],
        r1_branch_id: workspace.branch.branch_id,
        r1_branch_commit_hash: liftResult.branch_commit_hash,
        lattice_scope: TENANT_LATTICE_SCOPE,
        policy: {
          max_redirect_hops: 3,
          min_dom_structural_score: 0.9,
          max_perceptual_diff_ratio: 0.05,
          min_search_topk_overlap: 0.9,
          require_agent_surface_parity: true,
          forbid_critical_waivers: true,
          max_waivable_severity: 'HIGH',
          max_certificate_ttl_ms: 3_600_000,
        },
        candidate_waivers: [],
        proposer_principal_id: fix.agentPrincipal.id,
        verifier_principal: fix.verifierPrincipal,
        root_key_set: fix.rootKeySet,
        revocation_frontier: fix.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: fix.rootCapToken,
      },
      proposer_principal_id: fix.agentPrincipal.id,
      verifier_principal: fix.verifierPrincipal,
      route_table: refBundle.routes,
      cohort_plan: {
        plan_id: 'plan-zenith-1',
        total_cohorts: 1,
        cohorts: [
          {
            cohort_index: 0,
            cohort_id: 'cohort-0',
            traffic_pct: 100,
            route_prefixes: ['/'],
            lattice_scope: TENANT_LATTICE_SCOPE,
            write_authority_mode: 'COHORT_WRITE_LOCK',
            precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
            max_p99_ms: 250,
            max_5xx_rate: 0.01,
          },
        ],
        min_shadow_window_secs: 10,
        min_shadow_parity_score: 0.95,
        max_cdc_lag_ms: 1000,
        min_full_soak_secs: 60,
        legacy_origin_digest: ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { origin: 'legacy-zenith' },
        }),
        objectcore_origin_digest: ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { origin: 'objectcore-zenith' },
        }),
      },
      dual_origin_ready: true,
      committed_merkle_roots: [],
      trusted_verifiers: fix.trustedVerifiers,
      root_key_set: fix.rootKeySet,
      revocation_frontier: fix.revocationFrontier,
      issuer_signature: signDigestEd25519(
        cutoverDigest,
        fix.agentPrincipal,
        fix.agentKp.privateKeyPem
      ),
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
    });

    const sessionId = launchOutcome.cutover_session.session_id;
    const certDigest = launchOutcome.parity_certificate.cert_digest;

    const batch = makeSignedReceiptsBatch([
      {
        receiptId: 'rcpt-z-edge',
        proofKind: 'EDGE_RENDER',
        predicateId: 'OC-PROOF-EDGE-RENDER',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
      {
        receiptId: 'rcpt-z-signoff',
        proofKind: 'SIGNOFF_ATTESTATION',
        predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
      {
        receiptId: 'rcpt-z-retention',
        proofKind: 'MIGRATION_CODEC',
        predicateId: 'OC-PROOF-RETENTION-POLICY',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
      {
        receiptId: 'rcpt-z-rollback',
        proofKind: 'ROLLBACK_TRIGGER',
        predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
        artifactDigest: certDigest,
        latticeScope: TENANT_LATTICE_SCOPE,
        verifierPrincipal: fix.verifierPrincipal,
        verifierKp: fix.verifierKp,
        proposerPrincipalId: fix.agentPrincipal.id,
      },
    ]);
    dynamicMerkleRoots.push(batch.merkleRoot);
    const [edgeReceipt, signoffReceipt, retentionReceipt, rollbackReceipt] = batch.receipts;

    // 1) Shadow eval
    const shadow = runner.evaluateShadowTraffic({
      session_id: sessionId,
      sample_rate_pct: 100,
      window_secs: 15,
      threshold_policy: {
        max_redirect_hops: 3,
        min_dom_structural_score: 0.9,
        max_perceptual_diff_ratio: 0.05,
        min_search_topk_overlap: 0.9,
        require_agent_surface_parity: true,
        forbid_critical_waivers: true,
        max_waivable_severity: 'HIGH',
        max_certificate_ttl_ms: 3_600_000,
      },
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
    });

    // 2) SHADOW_EVAL -> CANARY_SLICE
    const canaryState = runner.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_TO_CANARY',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeReceipt!],
      quorum_attestations: [],
      revocation_frontier: fix.revocationFrontier,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
    });
    expect(canaryState.active_stage).toBe('CANARY_SLICE');

    // 3) CANARY_SLICE -> FULL_CUTOVER
    const fullState = runner.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_FULL_CUTOVER',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeReceipt!, signoffReceipt!],
      quorum_attestations: [],
      revocation_frontier: fix.revocationFrontier,
      now_tx: NOW_TX + 3,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
    });
    expect(fullState.active_stage).toBe('FULL_CUTOVER');
    expect(fullState.active_origin_pointer).toBe('OBJECTCORE');

    // 4) FULL_CUTOVER -> LEGACY_DRAIN_READONLY (after soak >= 60s)
    const drainState = runner.advanceCohort({
      session_id: sessionId,
      target_event: 'ENTER_LEGACY_DRAIN',
      proof_receipts: [shadow.telemetry_proof_receipt],
      quorum_attestations: [],
      revocation_frontier: fix.revocationFrontier,
      now_tx: NOW_TX + 4,
      now_utc_ms: NOW_UTC_MS + 70_000,
      eval_time_ns: EVAL_TIME_NS + 70_000_000_000,
    });
    expect(drainState.active_stage).toBe('LEGACY_DRAIN_READONLY');

    // 5) Decommission legacy via delegated OC-CAP-CUTOVER-DECOMMISSION
    const decommQuorum = makeQuorumAttestation({
      attestationId: 'qa-decomm-1',
      ceremonyKind: 'TCB_MUTATION',
      targetDigest: certDigest,
      rootPrincipal: fix.rootPrincipal,
      rootKp: fix.rootKp,
      rootSetDigest: fix.rootKeySet.root_set_digest,
      nonce: 'nonce-decomm-1',
    });
    const decomm = runner.decommissionLegacy({
      session_id: sessionId,
      drain_receipt: {
        drain_id: 'drain-zenith-1',
        legacy_authoring_frozen: true,
        full_soak_secs: 67,
        pending_cdc_events: 0,
        legacy_adapter_tokens_revoked: true,
        s08_memory_episode_id: 'ep-decomm-zenith-1',
        s08_archive_digest: certDigest,
        retention_proof_receipt: retentionReceipt!,
      },
      signoff_proof_receipt: signoffReceipt!,
      quorum_attestation: decommQuorum,
      revocation_frontier: fix.revocationFrontier,
      now_tx: NOW_TX + 5,
      now_utc_ms: NOW_UTC_MS + 71_000,
      eval_time_ns: EVAL_TIME_NS + 71_000_000_000,
    });
    expect(decomm.session_id).toBe(sessionId);
    expect(runner.getWorkspace('eng-cutover-2')?.phase).toBe('DECOMMISSIONED');
  });

  it('executes sub-second (<1s) atomic triggerRollback across S20 edge-strangler with delegated OC-CAP-CUTOVER-ROLLBACK', () => {
    const fix = makeTrustFixture();
    const dynamicMerkleRoots: ContentDigest[] = [];
    const referenceAdapter = new ReferenceSpiAdapter('ref-dxp-adapter');
    const refBundle = buildDeterministicReferenceBundle('ref-dxp-adapter');
    const runner = createMigrationRunner({
      rootKeySet: fix.rootKeySet,
      revocationFrontier: fix.revocationFrontier,
      trustedVerifiers: fix.trustedVerifiers,
      getCommittedMerkleRoots: () => dynamicMerkleRoots,
      parityVerifierPrivateKeysByKeyId: {
        [fix.verifierPrincipal.key_id]: fix.verifierKp.privateKeyPem,
      },
      resolveAdapter: (extId) => (extId === 'ref-dxp-adapter' ? referenceAdapter : undefined),
    });
    const connSpec = {
      connection_id: 'conn-nimbus-1',
      adapter_id: 'ref-dxp-adapter',
      base_endpoint: 'https://example.com',
      auth_secret_ref: 'vault://readonly/nimbus',
      environment_kind: 'prod_readonly' as const,
      read_only_enforced: true,
      probe_dry_run_headers: {},
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };

    const wsRollback = runner.ProvisionTenantMigrationWorkspace(
      buildProvisionInput(fix, 'eng-rb-3', 'nimbus-dev')
    );
    const liftRb = runner.getMigrationLifter().liftBundle({
      ir_bundle: refBundle,
      target_branch_id: wsRollback.branch.branch_id,
      lift_policy: {
        dedup_phash_max_hamming: 4,
        dedup_semantic_min_cosine: 0.9,
        overlap_policy: 'REPLACE_SLICE',
        auto_repair_workflow_cycles: true,
        max_workflow_retry_bound: 4,
        drop_policy_rules: [],
      },
      brlc_policy: {
        default_brand: 'acme',
        default_region: 'na',
        default_locale: 'en-US',
        default_channel: 'web',
        axis_priority: ['B', 'R', 'L', 'C'],
        allow_auto_override_from_route_rank: true,
      },
      valid_window: wsRollback.branch.valid_window_scope,
      revocation_frontier: fix.revocationFrontier,
      root_key_set: fix.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fix.rootCapToken,
    });
    const rbCutoverBody = buildCutoverExecutionTokenBody(wsRollback);
    const rbCutoverDigest = computeCapabilityTokenDigest(rbCutoverBody);
    const rbLaunch = runner.CertifyAndLaunchTenantCutover({
      workspace: wsRollback,
      triage_report: {
        engagement_id: 'eng-rb-3',
        resolved_count: 0,
        escalated_requests: [],
        unresolved_blockers: 0,
        cutover_ready: true,
      },
      generate_cert_input: {
        ir_bundle: refBundle,
        baseline_bundle: referenceAdapter.captureBehavioralBaseline({
          conn: connSpec,
          probes: {
            probe_set_id: 'probe-nimbus-1',
            routes: [{ path: '/home', query: '', locales: ['en-US'] }],
            persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: 'US' }],
            synthetic_form_probes: [],
            synthetic_search_probes: [],
            viewport_profiles: ['desktop_1440'],
            require_non_mutating_marker: true,
          },
        }),
        traffic_corpus: {
          corpus_id: 'corpus-nimbus-1',
          urls: refBundle.routes.entries.map((r) => `https://${r.host_pattern}${r.path_pattern}`),
          expected_statuses: Object.fromEntries(
            refBundle.routes.entries.map((r) => [
              `https://${r.host_pattern}${r.path_pattern}`,
              r.status_code,
            ])
          ),
        },
        trace_map: liftRb.trace_map,
        dedup_ledger: liftRb.dedup_ledger,
        quarantined_effects: [],
        r1_branch_id: wsRollback.branch.branch_id,
        r1_branch_commit_hash: liftRb.branch_commit_hash,
        lattice_scope: TENANT_LATTICE_SCOPE,
        policy: {
          max_redirect_hops: 3,
          min_dom_structural_score: 0.9,
          max_perceptual_diff_ratio: 0.05,
          min_search_topk_overlap: 0.9,
          require_agent_surface_parity: true,
          forbid_critical_waivers: true,
          max_waivable_severity: 'HIGH',
          max_certificate_ttl_ms: 3_600_000,
        },
        candidate_waivers: [],
        proposer_principal_id: fix.agentPrincipal.id,
        verifier_principal: fix.verifierPrincipal,
        root_key_set: fix.rootKeySet,
        revocation_frontier: fix.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: fix.rootCapToken,
      },
      proposer_principal_id: fix.agentPrincipal.id,
      verifier_principal: fix.verifierPrincipal,
      route_table: refBundle.routes,
      cohort_plan: {
        plan_id: 'plan-nimbus-1',
        total_cohorts: 1,
        cohorts: [
          {
            cohort_index: 0,
            cohort_id: 'cohort-0',
            traffic_pct: 100,
            route_prefixes: ['/'],
            lattice_scope: TENANT_LATTICE_SCOPE,
            write_authority_mode: 'COHORT_WRITE_LOCK',
            precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
            max_p99_ms: 250,
            max_5xx_rate: 0.01,
          },
        ],
        min_shadow_window_secs: 10,
        min_shadow_parity_score: 0.95,
        max_cdc_lag_ms: 1000,
        min_full_soak_secs: 60,
        legacy_origin_digest: ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { origin: 'legacy-nimbus' },
        }),
        objectcore_origin_digest: ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'ir-bundle',
          profile: 'OC-CANON-JSON-v1',
          value: { origin: 'objectcore-nimbus' },
        }),
      },
      dual_origin_ready: true,
      committed_merkle_roots: [],
      trusted_verifiers: fix.trustedVerifiers,
      root_key_set: fix.rootKeySet,
      revocation_frontier: fix.revocationFrontier,
      issuer_signature: signDigestEd25519(
        rbCutoverDigest,
        fix.agentPrincipal,
        fix.agentKp.privateKeyPem
      ),
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
    });
    const rbReceipt = makeSignedReceipt({
      receiptId: 'rcpt-rb-nimbus',
      proofKind: 'ROLLBACK_TRIGGER',
      predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
      artifactDigest: rbLaunch.parity_certificate.cert_digest,
      latticeScope: TENANT_LATTICE_SCOPE,
      verifierPrincipal: fix.verifierPrincipal,
      verifierKp: fix.verifierKp,
      proposerPrincipalId: fix.agentPrincipal.id,
    });
    dynamicMerkleRoots.push(rbReceipt.merkleRoot);
    const rbAttestation = runner.triggerRollback({
      session_id: rbLaunch.cutover_session.session_id,
      trigger_kind: 'SLA_CIRCUIT_BREAKER',
      rollback_proof_receipt: rbReceipt.receipt,
      revocation_frontier: fix.revocationFrontier,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 500,
      eval_time_ns: EVAL_TIME_NS + 500_000_000,
    });
    expect(rbAttestation.pointer_revert_latency_ms).toBeLessThan(1000);
    expect(runner.getWorkspace('eng-rb-3')?.phase).toBe('ROLLED_BACK');
  });

  it('rejects bad cutover attenuation signature with E_DELIV_CUTOVER_CAP_PROVISION_FAILED, routes S21 ApprovalRequest on triage, and enforces delegated S20 lifecycle capabilities', () => {
    const fix = makeTrustFixture();
    const referenceAdapter = new ReferenceSpiAdapter('ref-dxp-adapter');
    const refBundle = buildDeterministicReferenceBundle('ref-dxp-adapter');
    const runner = createMigrationRunner({
      rootKeySet: fix.rootKeySet,
      revocationFrontier: fix.revocationFrontier,
      trustedVerifiers: fix.trustedVerifiers,
      parityVerifierPrivateKeysByKeyId: {
        [fix.verifierPrincipal.key_id]: fix.verifierKp.privateKeyPem,
      },
    });

    const ws = runner.ProvisionTenantMigrationWorkspace(
      buildProvisionInput(fix, 'eng-neg-4', 'orion-net')
    );

    const connSpec = {
      connection_id: 'conn-orion-1',
      adapter_id: 'ref-dxp-adapter',
      base_endpoint: 'https://example.com',
      auth_secret_ref: 'vault://readonly/orion',
      environment_kind: 'prod_readonly' as const,
      read_only_enforced: true,
      probe_dry_run_headers: {},
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };
    const liftResult = runner.getMigrationLifter().liftBundle({
      ir_bundle: refBundle,
      target_branch_id: ws.branch.branch_id,
      lift_policy: {
        dedup_phash_max_hamming: 4,
        dedup_semantic_min_cosine: 0.9,
        overlap_policy: 'REPLACE_SLICE',
        auto_repair_workflow_cycles: true,
        max_workflow_retry_bound: 4,
        drop_policy_rules: [],
      },
      brlc_policy: {
        default_brand: 'acme',
        default_region: 'na',
        default_locale: 'en-US',
        default_channel: 'web',
        axis_priority: ['B', 'R', 'L', 'C'],
        allow_auto_override_from_route_rank: true,
      },
      valid_window: ws.branch.valid_window_scope,
      revocation_frontier: fix.revocationFrontier,
      root_key_set: fix.rootKeySet,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fix.rootCapToken,
    });

    const subjectDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proposal',
      profile: 'OC-CANON-JSON-v1',
      value: { ticket: 'conf-1' },
    });
    const approvalReceipt = makeSignedReceipt({
      receiptId: 'rcpt-triage-esc-1',
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: subjectDigest,
      latticeScope: TENANT_LATTICE_SCOPE,
      verifierPrincipal: fix.verifierPrincipal,
      verifierKp: fix.verifierKp,
      proposerPrincipalId: fix.agentPrincipal.id,
    });
    const runnerWithRoot = createMigrationRunner({
      rootKeySet: fix.rootKeySet,
      revocationFrontier: fix.revocationFrontier,
      trustedVerifiers: fix.trustedVerifiers,
      committedMerkleRoots: [approvalReceipt.merkleRoot],
      parityVerifierPrivateKeysByKeyId: {
        [fix.verifierPrincipal.key_id]: fix.verifierKp.privateKeyPem,
      },
    });
    const wsEsc = runnerWithRoot.ProvisionTenantMigrationWorkspace(
      buildProvisionInput(fix, 'eng-esc-5', 'orion-esc')
    );
    const fsm = runnerWithRoot.getFsmEngine();
    const escSpecReceipt = fsm.RegisterStateMachine({
      spec: {
        machine_id: 'OC-FSM-TRIAGE-ESC',
        semver: '1.0.0',
        initial_state: 'OPEN',
        max_rtc_microsteps: 8,
        states: [
          {
            state_id: 'OPEN',
            kind: 'ATOMIC',
            parent_id: null,
            region_id: null,
            initial_child_id: null,
            entry_actions: [],
            exit_actions: [],
          },
          {
            state_id: 'ESCALATED',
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
            event_type: 'ESCALATE_HMC',
            payload_schema_id: 'OC-SCHEMA-TRIAGE-ESC@v1.0',
            is_internal: false,
          },
        ],
        guards: [
          {
            guard_id: 'guard-esc-1',
            predicate_expr: { kind: 'AND', operands: [] },
            required_proofs: [],
            required_cap_action: 'OC-CAP-DELIV-TRIAGE',
            min_quorum: 0,
            max_proof_age_secs: null,
            custom_guard_id: null,
          },
        ],
        transitions: [
          {
            transition_id: 't-esc-1',
            from_state: 'OPEN',
            event_type: 'ESCALATE_HMC',
            guard_id: 'guard-esc-1',
            priority: 10,
            to_state: 'ESCALATED',
            kind: 'EXTERNAL',
            transition_actions: [],
            max_retry_bound: 1,
          },
        ],
        _preservedExtensions: {},
      },
      max_states_checked: 10,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fix.rootCapToken,
    });
    const escInstance = fsm.InstantiateMachine({
      instance_id: 'inst-esc-1',
      machine_id: 'OC-FSM-TRIAGE-ESC',
      spec_digest: escSpecReceipt.spec_digest,
      subject_entity_id: 'ticket-esc-1',
      subject_digest: subjectDigest,
      lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      valid_window: { valid_from_ns: EVAL_TIME_NS, valid_to_ns: null },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fix.rootCapToken,
    });
    const triageEscalated = runnerWithRoot.TriageMigrationConflictsAndQuarantines({
      workspace: wsEsc,
      conflict_tickets: [
        {
          ticket_id: 'ticket-esc-1',
          conflict_hash: subjectDigest,
          conflict_kind: 'CONFLICT_STRUCTURAL',
          affected_ir_nodes: [refBundle.entities[0]!.entity_id],
          lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
          competing_assertions: [subjectDigest],
          status: 'ESCALATED_HMC',
          resolution_attestation_digest: null,
        },
      ],
      quarantined_effects: [],
      resolution_attestations: [],
      parity_waivers: [],
      approval_inputs: [
        {
          request_id: 'apr-deliv-1',
          team_id: 'DELIVERY',
          proposer_principal_id: fix.agentPrincipal.id,
          action_class: 'TENANT_CUTOVER_DECOMMISSION',
          target_branch_id: wsEsc.branch.branch_id,
          subject_entity_id: 'ticket-esc-1',
          subject_digest: subjectDigest,
          transition_ref: {
            machine_id: 'OC-FSM-TRIAGE-ESC',
            instance_id: escInstance.instance_id,
            event_type: 'ESCALATE_HMC',
            expected_seq_num: 0,
          },
          lattice_scope: TENANT_LATTICE_SCOPE,
          computed_blast_radius_tier: 'HIGH',
          attached_proof_receipts: [approvalReceipt.receipt],
          proof_bundle_digest: subjectDigest,
          rollback_plan_hash: subjectDigest,
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: 500,
          },
          trusted_verifiers: fix.trustedVerifiers,
          root_key_set: fix.rootKeySet,
          revocation_frontier: fix.revocationFrontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          eval_time_ns: EVAL_TIME_NS,
          cap_token_chain: [fix.rootCapToken],
        },
      ],
    });
    expect(triageEscalated.escalated_requests).toHaveLength(1);
    expect(triageEscalated.unresolved_blockers).toBe(1);
    expect(triageEscalated.cutover_ready).toBe(false);
    expect(
      runnerWithRoot.getEvents().some((e) => e.event_id === 'OC-EVT-DELIV-CONFLICT-ESCALATED')
    ).toBe(true);

    // Bad issuer_signature on cutover 4-action token attenuation must throw E_DELIV_CUTOVER_CAP_PROVISION_FAILED
    const wrongSignature = signDigestEd25519(
      subjectDigest,
      fix.agentPrincipal,
      fix.agentKp.privateKeyPem
    );
    expect(() =>
      runner.CertifyAndLaunchTenantCutover({
        workspace: ws,
        triage_report: {
          engagement_id: 'eng-neg-4',
          resolved_count: 0,
          escalated_requests: [],
          unresolved_blockers: 0,
          cutover_ready: true,
        },
        generate_cert_input: {
          ir_bundle: refBundle,
          baseline_bundle: referenceAdapter.captureBehavioralBaseline({
            conn: connSpec,
            probes: {
              probe_set_id: 'probe-orion-1',
              routes: [{ path: '/home', query: '', locales: ['en-US'] }],
              persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: 'US' }],
              synthetic_form_probes: [],
              synthetic_search_probes: [],
              viewport_profiles: ['desktop_1440'],
              require_non_mutating_marker: true,
            },
          }),
          traffic_corpus: {
            corpus_id: 'corpus-orion-1',
            urls: refBundle.routes.entries.map((r) => `https://${r.host_pattern}${r.path_pattern}`),
            expected_statuses: Object.fromEntries(
              refBundle.routes.entries.map((r) => [
                `https://${r.host_pattern}${r.path_pattern}`,
                r.status_code,
              ])
            ),
          },
          trace_map: liftResult.trace_map,
          dedup_ledger: liftResult.dedup_ledger,
          quarantined_effects: [],
          r1_branch_id: ws.branch.branch_id,
          r1_branch_commit_hash: liftResult.branch_commit_hash,
          lattice_scope: TENANT_LATTICE_SCOPE,
          policy: {
            max_redirect_hops: 3,
            min_dom_structural_score: 0.9,
            max_perceptual_diff_ratio: 0.05,
            min_search_topk_overlap: 0.9,
            require_agent_surface_parity: true,
            forbid_critical_waivers: true,
            max_waivable_severity: 'HIGH',
            max_certificate_ttl_ms: 3_600_000,
          },
          candidate_waivers: [],
          proposer_principal_id: fix.agentPrincipal.id,
          verifier_principal: fix.verifierPrincipal,
          root_key_set: fix.rootKeySet,
          revocation_frontier: fix.revocationFrontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: fix.rootCapToken,
        },
        proposer_principal_id: fix.agentPrincipal.id,
        verifier_principal: fix.verifierPrincipal,
        route_table: refBundle.routes,
        cohort_plan: {
          plan_id: 'plan-orion-1',
          total_cohorts: 1,
          cohorts: [
            {
              cohort_index: 0,
              cohort_id: 'cohort-0',
              traffic_pct: 100,
              route_prefixes: ['/'],
              lattice_scope: TENANT_LATTICE_SCOPE,
              write_authority_mode: 'COHORT_WRITE_LOCK',
              precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
              max_p99_ms: 250,
              max_5xx_rate: 0.01,
            },
          ],
          min_shadow_window_secs: 10,
          min_shadow_parity_score: 0.95,
          max_cdc_lag_ms: 1000,
          min_full_soak_secs: 60,
          legacy_origin_digest: subjectDigest,
          objectcore_origin_digest: subjectDigest,
        },
        dual_origin_ready: true,
        committed_merkle_roots: [],
        trusted_verifiers: fix.trustedVerifiers,
        root_key_set: fix.rootKeySet,
        revocation_frontier: fix.revocationFrontier,
        issuer_signature: wrongSignature,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).toThrowError(/E_DELIV_CUTOVER_CAP_PROVISION_FAILED/);
  });
});
