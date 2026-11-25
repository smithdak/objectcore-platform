import { readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  computeCapabilityTokenDigest,
  computeQuorumChallengeDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifyProofReceipt,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import type {
  MigrationParityCertificate,
  ParityThresholdPolicy,
  ParityVerdict,
} from '@objectcore/decision-contracts';
import { createFsmEngine } from '@objectcore/fsm-engine';
import type { IRDigest, IRRouteTable } from '@objectcore/ir-contracts';
import type {
  Checkpoint,
  ConnectionSpec,
  DeltaBatchResult,
} from '@objectcore/ir-contracts';
import {
  computeBehavioralProofDigest,
  computeCertificateBodyDigest,
  computePolicyDigest,
  computeRoutingProofDigest,
  computeSemanticProofDigest,
  deriveCertificateId,
  signParityDigest,
} from '@objectcore/migration-parity';
import {
  ContractError,
  type AdvanceCohortInput,
  type CutoverCohortPlan,
  type DecommissionLegacyInput,
  type DrainReceipt,
  type InitializeCutoverInput,
  type SyncCdcDeltaInput,
  type TriggerRollbackInput,
} from '@objectcore/protocol-contracts';
import { verifyContractImplementations } from '@objectcore/protocol-contracts/harness';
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
import {
  ALL_LATTICE_SCOPE,
  CUTOVER_CAPABILITIES,
  CUTOVER_FSM_SPEC,
  createCutoverOrchestrator,
  toCanonicalAst,
  type EdgeStranglerEvent,
} from '../src/index.js';

const NOW_TX = 50;
const NOW_UTC_MS = 1_750_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const DEFAULT_POLICY: ParityThresholdPolicy = {
  max_redirect_hops: 2,
  min_dom_structural_score: 0.9,
  max_perceptual_diff_ratio: 0.05,
  min_search_topk_overlap: 0.85,
  require_agent_surface_parity: true,
  forbid_critical_waivers: true,
  max_waivable_severity: 'HIGH',
  max_certificate_ttl_ms: 86_400_000,
};

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  committedMerkleRoots: ContentDigest[];
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  untrustedVerifier: { principal: PrincipalId; kp: Ed25519Keypair };
  makeToken: (actions: string[], overrides?: Partial<CapabilityTokenBody>) => CapabilityToken;
  makeProofReceipt: (params: {
    receiptId: string;
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    latticeScope?: LatticeScopeDescriptor;
    issuedAtTx?: number;
    validUntilTx?: number;
    issuedAtUtcMs?: number;
    validUntilUtcMs?: number;
    counterexampleDigest?: ContentDigest | null;
    signer?: { principal: PrincipalId; kp: Ed25519Keypair };
  }) => ProofReceipt;
  makeQuorumAttestation: (targetDigest: ContentDigest, nonce?: string) => QuorumAttestation;
  makeParityCertificate: (options?: {
    verdict?: ParityVerdict;
    irBundleHash?: ContentDigest;
    baselineHash?: IRDigest;
    r1BranchCommitHash?: ContentDigest;
    issuedAtTx?: number;
    validUntilTx?: number;
    issuedAtUtcMs?: number;
    expiresAtUtcMs?: number;
    tamperSignature?: boolean;
  }) => {
    certificate: MigrationParityCertificate;
    expectedIrBundleHash: ContentDigest;
    expectedBaselineHash: IRDigest;
    expectedR1BranchCommitHash: ContentDigest;
  };
}

function makeDigest(domain: ContentDigest['domain'], label: string): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: { label },
  });
}

function makeIrDigest(domain: IRDigest['domain'], label: string): IRDigest {
  const cd = makeDigest('ir-bundle', label);
  return {
    alg: 'blake3-256',
    domain,
    digest_hex: cd.digest_hex,
  };
}

function makeTestUniverse(): TestUniverse {
  const rootKp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const untrustedKp = generateEd25519Keypair();

  const rootAnchor = makeDigest('root-set', 's20-cutover-test-root-epoch-1');
  const kernelMeasurement = makeDigest('root-set', 's20-cutover-verifier-kernel');

  const rootPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000020',
    key_id: 'root-s20-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const proposerPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:migration-runner-s25',
    key_id: 'runner-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: proposerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:cutover-verifier-0001',
    key_id: 'verifier-s20-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelMeasurement,
  };

  const untrustedPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:untrusted-9999',
    key_id: 'untrusted-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: untrustedKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelMeasurement,
  };

  const rootKeySet: RootKeySet = {
    epoch: 1,
    active_principals: [rootPrincipal],
    root_set_digest: rootAnchor,
  };

  const revRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revRoot,
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    signer_principal: rootPrincipal,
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
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyPem),
  };

  const verifiersByKind: Record<string, PrincipalId[]> = {
    PARITY_CERT: [verifierPrincipal],
    COUNTEREXAMPLE_WITNESS: [verifierPrincipal],
    CANARY_TELEMETRY: [verifierPrincipal],
    EDGE_RENDER: [verifierPrincipal],
    SIGNOFF_ATTESTATION: [verifierPrincipal],
    AUTONOMY_POLICY: [verifierPrincipal],
    MIGRATION_CODEC: [verifierPrincipal],
    ROLLBACK_TRIGGER: [verifierPrincipal],
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(verifiersByKind),
    }),
    verifiers_by_kind: verifiersByKind,
  };

  const committedMerkleRoots: ContentDigest[] = [];
  let tokSeq = 0;

  const makeToken = (
    actions: string[],
    overrides?: Partial<CapabilityTokenBody>
  ): CapabilityToken => {
    tokSeq += 1;
    const body: CapabilityTokenBody = {
      token_id: `tok-s20-${tokSeq}`,
      issuer: rootPrincipal,
      subject: proposerPrincipal,
      actions,
      lattice_scope: ALL_LATTICE_SCOPE,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S20'] },
        node_prefixes: ['/subsystems/s20'],
        max_blast_radius_tier: 'HIGH',
      },
      not_before_tx: 0,
      not_after_tx: 10_000,
      not_before_utc_ms: NOW_UTC_MS - 3600_000,
      not_after_utc_ms: NOW_UTC_MS + 86_400_000,
      max_delegation_depth: 1,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `s20-nonce-${tokSeq}`,
      ...overrides,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, rootPrincipal, rootKp.privateKeyPem),
    };
  };

  const makeProofReceipt: TestUniverse['makeProofReceipt'] = (params) => {
    const signer = params.signer ?? { principal: verifierPrincipal, kp: verifierKp };
    const body = {
      receipt_id: params.receiptId,
      proof_kind: params.proofKind,
      artifact_digest: params.artifactDigest,
      predicate_id: params.predicateId,
      lattice_scope: params.latticeScope ?? ALL_LATTICE_SCOPE,
      verifier_principal: signer.principal,
      proposer_principal_id: proposerPrincipal.id,
      issued_at_tx: params.issuedAtTx ?? NOW_TX - 5,
      valid_until_tx: params.validUntilTx ?? NOW_TX + 500,
      issued_at_utc_ms: params.issuedAtUtcMs ?? NOW_UTC_MS - 10_000,
      valid_until_utc_ms: params.validUntilUtcMs ?? NOW_UTC_MS + 3_600_000,
      counterexample_digest: params.counterexampleDigest ?? null,
    };
    const receiptDigest = computeProofReceiptDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
    committedMerkleRoots.push(merkleRoot);
    return {
      ...body,
      merkle_root: merkleRoot,
      merkle_leaf_index: 0,
      merkle_inclusion_path: [],
      receipt_digest: receiptDigest,
      signature: signDigestEd25519(receiptDigest, signer.principal, signer.kp.privateKeyPem),
    };
  };

  const makeQuorumAttestation = (
    targetDigest: ContentDigest,
    nonce = 'quorum-nonce-s20-1'
  ): QuorumAttestation => {
    const base = {
      attestation_id: `qatt-${nonce}`,
      ceremony_kind: 'AUTONOMY_CEILING_ELEVATION' as const,
      target_digest: targetDigest,
      policy_id: 'oc:policy:cutover-decommission',
      threshold_m: 1,
      eligible_root_count_n: 1,
      root_set_digest: rootKeySet.root_set_digest,
      nonce,
      issued_at_tx: NOW_TX - 5,
      expires_at_tx: NOW_TX + 500,
      issued_at_utc_ms: NOW_UTC_MS - 10_000,
      expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
    };
    const challengeDigest = computeQuorumChallengeDigest(base);
    return {
      ...base,
      signatures: [
        {
          principal_id: rootPrincipal,
          key_id: rootPrincipal.key_id,
          signed_at_tx: NOW_TX,
          signature: signDigestEd25519(challengeDigest, rootPrincipal, rootKp.privateKeyPem),
        },
      ],
    };
  };

  const makeParityCertificate: TestUniverse['makeParityCertificate'] = (opts) => {
    const expectedIrBundleHash = opts?.irBundleHash ?? makeDigest('ir-bundle', 'acme-ir-v1');
    const expectedBaselineHash = opts?.baselineHash ?? makeIrDigest('ir-trace', 'acme-baseline-v1');
    const expectedR1BranchCommitHash =
      opts?.r1BranchCommitHash ?? makeDigest('branch', 'acme-r1-commit-v1');

    const verdict: ParityVerdict = opts?.verdict ?? 'PASS';

    const routingBody = {
      total_routes_checked: 2,
      ir_route_coverage_pct: 100,
      corpus_coverage_pct: 100,
      status_equivalence_passed: true,
      canonical_hreflang_symmetric: true,
      redirect_cycles_detected: 0,
      unwaived_404_5xx_count: 0,
      discrepancies: [],
    };
    const cert_routing = {
      ...routingBody,
      proof_digest: computeRoutingProofDigest(routingBody, 'blake3-256'),
    };

    const semanticBody = {
      ir_entities_expected: 2,
      ir_entities_accounted: 2,
      injective_reverse_verified: true,
      broken_internal_links_count: 0,
      s04_design_a11y_receipt_digests: [makeDigest('proof-leaf', 'a11y-1')],
      s04_claim_evidence_receipt_digests: [makeDigest('proof-leaf', 'claim-1')],
      discrepancies: [],
    };
    const cert_semantic = {
      ...semanticBody,
      proof_digest: computeSemanticProofDigest(semanticBody, 'blake3-256'),
    };

    const behaviorBody = {
      matrix_cells_evaluated: 4,
      dom_structural_score_min: 1.0,
      perceptual_diff_ratio_max: 0.0,
      form_sink_parity_passed: true,
      search_topk_overlap_min: 1.0,
      agent_surface_parity_passed: true,
      s04_edge_render_receipt_digests: [makeDigest('proof-leaf', 'edge-1')],
      discrepancies: [],
    };
    const cert_behavior = {
      ...behaviorBody,
      proof_digest: computeBehavioralProofDigest(behaviorBody, 'blake3-256'),
    };

    const issuedAtTx = opts?.issuedAtTx ?? NOW_TX - 10;
    const validUntilTx = opts?.validUntilTx ?? NOW_TX + 500;
    const issuedAtUtcMs = opts?.issuedAtUtcMs ?? NOW_UTC_MS - 10_000;
    const expiresAtUtcMs = opts?.expiresAtUtcMs ?? NOW_UTC_MS + 3_600_000;

    const unsignedCert = {
      cert_id: deriveCertificateId({
        ir_bundle_hash: expectedIrBundleHash,
        baseline_hash: expectedBaselineHash,
        r1_branch_commit_hash: expectedR1BranchCommitHash,
        r1_branch_id: 'r1-acme-migration',
        issued_at_tx: issuedAtTx,
        issued_at_utc_ms: issuedAtUtcMs,
      }),
      ir_bundle_hash: expectedIrBundleHash,
      baseline_hash: expectedBaselineHash,
      r1_branch_id: 'r1-acme-migration',
      r1_branch_commit_hash: expectedR1BranchCommitHash,
      lattice_scope: ALL_LATTICE_SCOPE,
      policy_digest: computePolicyDigest(DEFAULT_POLICY),
      cert_routing,
      cert_semantic,
      cert_behavior,
      signed_waivers: [],
      verdict,
      counterexample_witness_digests:
        verdict === 'FAIL' ? [makeDigest('proof-leaf', 'counterexample-1')] : [],
      issued_at_tx: issuedAtTx,
      valid_until_tx: validUntilTx,
      issued_at_utc_ms: issuedAtUtcMs,
      expires_at_utc_ms: expiresAtUtcMs,
      verifier_principal: verifierPrincipal,
    };

    const certDigest = computeCertificateBodyDigest(unsignedCert, 'blake3-256');
    const parityProofReceipt = makeProofReceipt({
      receiptId: `rcpt-parity-${unsignedCert.cert_id}`,
      proofKind: verdict === 'FAIL' ? 'COUNTEREXAMPLE_WITNESS' : 'PARITY_CERT',
      predicateId: 'OC-PROOF-MIGRATION-PARITY',
      artifactDigest: certDigest,
      issuedAtTx,
      validUntilTx,
      issuedAtUtcMs,
      validUntilUtcMs: expiresAtUtcMs,
      counterexampleDigest:
        verdict === 'FAIL' ? makeDigest('proof-leaf', 'counterexample-1') : null,
    });

    const sig = signParityDigest(certDigest, verifierPrincipal, {
      verifierPrivateKey: verifierKp.privateKeyPem,
    });
    if (opts?.tamperSignature) {
      sig.signature_hex = 'f'.repeat(128);
    }

    const certificate: MigrationParityCertificate = {
      ...unsignedCert,
      parity_proof_receipt: parityProofReceipt,
      cert_digest: certDigest,
      signature: sig,
      _preservedExtensions: {},
    };

    return {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    committedMerkleRoots,
    root1: { principal: rootPrincipal, kp: rootKp },
    proposer: { principal: proposerPrincipal, kp: proposerKp },
    verifier: { principal: verifierPrincipal, kp: verifierKp },
    untrustedVerifier: { principal: untrustedPrincipal, kp: untrustedKp },
    makeToken,
    makeProofReceipt,
    makeQuorumAttestation,
    makeParityCertificate,
  };
}

function makeRouteTable(): IRRouteTable {
  return {
    table_id: 'rt-acme-1',
    host_bindings: [
      {
        host_pattern: 'acme.example.com',
        scheme: 'https',
        port: 443,
        default_locale: 'en-US',
        root_entity_id: 'oc:ir:entity:home_en',
        site_key: 'acme',
      },
    ],
    entries: [
      {
        route_id: 'route-en-home',
        host_pattern: 'acme.example.com',
        path_pattern: '/en-us/home',
        query_matchers: {},
        locale: 'en-US',
        precedence_rank: 10,
        specificity_tuple: { exact_literal_segs: 2, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Serve200',
        target_entity_id: 'oc:ir:entity:home_en',
        redirect_target_url: null,
        status_code: 200,
        canonical_url: 'https://acme.example.com/en-us/home',
        hreflang_alternates: {},
        preserve_query_string: true,
      },
      {
        route_id: 'route-fr-home',
        host_pattern: 'acme.example.com',
        path_pattern: '/fr-fr/accueil',
        query_matchers: {},
        locale: 'fr-FR',
        precedence_rank: 10,
        specificity_tuple: { exact_literal_segs: 2, param_segs: 0, wildcard_segs: 0 },
        disposition: 'Serve200',
        target_entity_id: 'oc:ir:entity:home_fr',
        redirect_target_url: null,
        status_code: 200,
        canonical_url: 'https://acme.example.com/fr-fr/accueil',
        hreflang_alternates: {},
        preserve_query_string: true,
      },
    ],
    unknown_fields: {},
  };
}

function makeCohortPlan(overrides?: Partial<CutoverCohortPlan>): CutoverCohortPlan {
  return {
    plan_id: 'plan-acme-cutover-v1',
    total_cohorts: 2,
    cohorts: [
      {
        cohort_index: 0,
        cohort_id: 'cohort-en-canary',
        traffic_pct: 25,
        route_prefixes: ['/en-us'],
        lattice_scope: ALL_LATTICE_SCOPE,
        write_authority_mode: 'COHORT_WRITE_LOCK',
        precedence_rule: 'FAIL_ON_DIVERGENT_WRITE',
        max_p99_ms: 250,
        max_5xx_rate: 0.01,
      },
      {
        cohort_index: 1,
        cohort_id: 'cohort-fr-canary',
        traffic_pct: 100,
        route_prefixes: ['/fr-fr'],
        lattice_scope: ALL_LATTICE_SCOPE,
        write_authority_mode: 'DETERMINISTIC_PRECEDENCE',
        precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
        max_p99_ms: 250,
        max_5xx_rate: 0.01,
      },
    ],
    min_shadow_window_secs: 60,
    min_shadow_parity_score: 0.99,
    max_cdc_lag_ms: 5000,
    min_full_soak_secs: 120,
    legacy_origin_digest: makeDigest('ir-bundle', 'legacy-origin-v1'),
    objectcore_origin_digest: makeDigest('branch', 'objectcore-origin-v1'),
    ...overrides,
  };
}

function makeConnectionSpec(): ConnectionSpec {
  return {
    connection_id: 'conn-sitecore-ro-1',
    adapter_id: 'sitecore-xm',
    base_endpoint: 'https://cms-readonly.acme.internal',
    auth_secret_ref: 'vault://secrets/dxp/sitecore-ro',
    environment_kind: 'prod_readonly',
    read_only_enforced: true,
    probe_dry_run_headers: { 'x-oc-probe': 'dry-run' },
    max_concurrency: 4,
    rate_limit_rps: 50,
    timeout_ms: 5000,
    extension_config: {},
  };
}

function makeCheckpoint(seq: number, cursor: string, epochMs: number): Checkpoint {
  return {
    adapter_id: 'sitecore-xm',
    cursor_token: cursor,
    sequence_num: seq,
    partition_key: 'default',
    source_watermark: {
      iso8601_utc: new Date(epochMs).toISOString(),
      epoch_ms: epochMs,
    },
    state_digest: makeIrDigest('ir-blob', `cp-${seq}-${cursor}`),
  };
}

function expectCutoverError(fn: () => unknown, expectedCode: string): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(ContractError);
  expect((caught as ContractError).code).toBe(expectedCode);
}

describe('@objectcore/edge-strangler (S20: OC-CTR-CUTOVER-001)', () => {
  it('passes protocol-contracts harness conformance and S03 static statechart model verification', () => {
    const orchestrator = createCutoverOrchestrator();
    const harnessRes = verifyContractImplementations({
      'OC-CTR-CUTOVER-001': orchestrator as unknown as Record<string, (input: unknown) => unknown>,
    });
    expect(harnessRes.failures.filter((f) => f.includes('OC-CTR-CUTOVER-001'))).toEqual([]);

    const fsmEngine = createFsmEngine();
    const modelCheck = fsmEngine.VerifyStatechartModel(CUTOVER_FSM_SPEC);
    expect(modelCheck.passed).toBe(true);
    expect(modelCheck.violations).toEqual([]);
    expect(modelCheck.reachable_states_count).toBe(7);

    const coT03 = CUTOVER_FSM_SPEC.transitions.find((t) => t.transition_id === 'CO-T03');
    expect(coT03?.max_retry_bound).toBe(32);
  });

  it('enforces INV-CUTOVER-004 zero-S02 non-leakage boundary (no hypergraph-core or lattice-core)', () => {
    const testDir = dirname(fileURLToPath(import.meta.url));
    const pkgRoot = join(testDir, '..');
    const pkgJson = JSON.parse(readFileSync(join(pkgRoot, 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
      devDependencies: Record<string, string>;
    };

    expect(pkgJson.dependencies['@objectcore/hypergraph-core']).toBeUndefined();
    expect(pkgJson.dependencies['@objectcore/lattice-core']).toBeUndefined();
    expect(pkgJson.devDependencies['@objectcore/hypergraph-core']).toBeUndefined();
    expect(pkgJson.devDependencies['@objectcore/lattice-core']).toBeUndefined();

    const srcDir = join(pkgRoot, 'src');
    for (const file of readdirSync(srcDir)) {
      if (!file.endsWith('.ts')) continue;
      const content = readFileSync(join(srcDir, file), 'utf8');
      expect(content).not.toContain('@objectcore/hypergraph-core');
      expect(content).not.toContain('@objectcore/lattice-core');
    }
  });

  it('gates initializeCutover on S13/S01 parity certificate verification, triple hash binding, TTL, and capability', () => {
    const u = makeTestUniverse();
    const orchestrator = createCutoverOrchestrator();
    const {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    } = u.makeParityCertificate();

    const initCap = u.makeToken([CUTOVER_CAPABILITIES.INIT]);
    const baseInput: InitializeCutoverInput = {
      session_id: 'sess-gate-1',
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: initCap,
    };

    // Unauthorized capability
    const wrongCap = u.makeToken([CUTOVER_CAPABILITIES.SHADOW]);
    expectCutoverError(
      () => orchestrator.initializeCutover({ ...baseInput, cap_token: wrongCap }),
      'E_CUTOVER_UNAUTHORIZED_CAPABILITY'
    );

    // FAIL certificate verdict rejected
    const failCert = u.makeParityCertificate({ verdict: 'FAIL' });
    expectCutoverError(
      () =>
        orchestrator.initializeCutover({
          ...baseInput,
          session_id: 'sess-fail-verdict',
          parity_certificate: failCert.certificate,
          expected_ir_bundle_hash: failCert.expectedIrBundleHash,
          expected_baseline_hash: failCert.expectedBaselineHash,
          expected_r1_branch_commit_hash: failCert.expectedR1BranchCommitHash,
        }),
      'E_CUTOVER_INVALID_PARITY_CERT'
    );

    // Triple hash binding mismatch rejected (never echoes cert fields)
    expectCutoverError(
      () =>
        orchestrator.initializeCutover({
          ...baseInput,
          session_id: 'sess-binding-mismatch',
          expected_r1_branch_commit_hash: makeDigest('branch', 'other-branch-commit'),
        }),
      'E_CUTOVER_INVALID_PARITY_CERT'
    );

    // Tampered certificate signature rejected
    const tampered = u.makeParityCertificate({ tamperSignature: true });
    expectCutoverError(
      () =>
        orchestrator.initializeCutover({
          ...baseInput,
          session_id: 'sess-tampered',
          parity_certificate: tampered.certificate,
          expected_ir_bundle_hash: tampered.expectedIrBundleHash,
          expected_baseline_hash: tampered.expectedBaselineHash,
          expected_r1_branch_commit_hash: tampered.expectedR1BranchCommitHash,
        }),
      'E_CUTOVER_INVALID_PARITY_CERT'
    );

    // Expired certificate rejected with E_CUTOVER_CERT_EXPIRED
    const expiredCert = u.makeParityCertificate({
      issuedAtTx: 1,
      validUntilTx: 10,
      issuedAtUtcMs: NOW_UTC_MS - 100_000,
      expiresAtUtcMs: NOW_UTC_MS - 1_000,
    });
    expectCutoverError(
      () =>
        orchestrator.initializeCutover({
          ...baseInput,
          session_id: 'sess-expired',
          parity_certificate: expiredCert.certificate,
          expected_ir_bundle_hash: expiredCert.expectedIrBundleHash,
          expected_baseline_hash: expiredCert.expectedBaselineHash,
          expected_r1_branch_commit_hash: expiredCert.expectedR1BranchCommitHash,
        }),
      'E_CUTOVER_CERT_EXPIRED'
    );

    // dual_origin_ready=false or total_cohorts > 33 rejected
    expectCutoverError(
      () =>
        orchestrator.initializeCutover({
          ...baseInput,
          session_id: 'sess-not-ready',
          dual_origin_ready: false,
        }),
      'E_CUTOVER_FSM_GUARD_REJECTED'
    );
    expectCutoverError(
      () =>
        orchestrator.initializeCutover({
          ...baseInput,
          session_id: 'sess-too-many-cohorts',
          cohort_plan: makeCohortPlan({ total_cohorts: 34 }),
        }),
      'E_CUTOVER_FSM_GUARD_REJECTED'
    );

    // Valid admission -> SHADOW_EVAL + idempotent replay
    const state = orchestrator.initializeCutover(baseInput);
    expect(state.active_stage).toBe('SHADOW_EVAL');
    expect(state.active_origin_pointer).toBe('LEGACY');
    expect(state.routing_epoch).toBe(1);

    const replayed = orchestrator.initializeCutover(baseInput);
    expect(replayed).toEqual(state);

    // PASS_WITH_WAIVERS also admitted
    const waivedCert = u.makeParityCertificate({ verdict: 'PASS_WITH_WAIVERS' });
    const waivedState = orchestrator.initializeCutover({
      ...baseInput,
      session_id: 'sess-waived',
      parity_certificate: waivedCert.certificate,
      expected_ir_bundle_hash: waivedCert.expectedIrBundleHash,
      expected_baseline_hash: waivedCert.expectedBaselineHash,
      expected_r1_branch_commit_hash: waivedCert.expectedR1BranchCommitHash,
    });
    expect(waivedState.active_stage).toBe('SHADOW_EVAL');
  });

  it('executes full end-to-end cutover lifecycle: SHADOW_EVAL -> CANARY_SLICE -> FULL_CUTOVER -> LEGACY_DRAIN_READONLY -> DECOMMISSIONED', () => {
    const u = makeTestUniverse();
    const emitted: EdgeStranglerEvent[] = [];
    const orchestrator = createCutoverOrchestrator({
      onEvent: (evt) => emitted.push(evt),
      getCommittedMerkleRoots: () => u.committedMerkleRoots,
    });

    const {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    } = u.makeParityCertificate();

    const fullCutoverToken = u.makeToken([
      CUTOVER_CAPABILITIES.INIT,
      CUTOVER_CAPABILITIES.SHADOW,
      CUTOVER_CAPABILITIES.CDC_SYNC,
      CUTOVER_CAPABILITIES.ADVANCE,
      CUTOVER_CAPABILITIES.ROLLBACK,
      CUTOVER_CAPABILITIES.DECOMMISSION,
    ]);

    const sessionId = 'sess-e2e-1';
    const initState = orchestrator.initializeCutover({
      session_id: sessionId,
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fullCutoverToken,
    });
    expect(initState.active_stage).toBe('SHADOW_EVAL');

    // 1. Live shadow traffic evaluation
    const shadowReport = orchestrator.evaluateShadowTraffic({
      session_id: sessionId,
      sample_rate_pct: 25,
      window_secs: 60,
      threshold_policy: DEFAULT_POLICY,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
      cap_token: fullCutoverToken,
    });
    expect(shadowReport.shadow_parity_score).toBe(1.0);
    expect(shadowReport.telemetry_proof_receipt.proof_kind).toBe('CANARY_TELEMETRY');

    // 2. Sync CDC delta monotonically
    const cp0 = makeCheckpoint(0, 'cursor-0', NOW_UTC_MS);
    const cp1 = makeCheckpoint(1, 'cursor-1', NOW_UTC_MS + 1500);
    const cdcReceipt = orchestrator.syncCdcDelta({
      session_id: sessionId,
      connection: makeConnectionSpec(),
      since_checkpoint: cp0,
      delta_batch: {
        events: [
          {
            event_id: 'evt-cdc-1',
            sequence_num: 1,
            event_kind: 'Upsert',
            occurred_at: { iso8601_utc: new Date(NOW_UTC_MS + 1200).toISOString(), epoch_ms: NOW_UTC_MS + 1200 },
            domain: 'schemas_content',
            target_node_id: 'oc:ir:entity:home_en',
            updated_fragment_json: '{"title":"Updated"}',
            provenance: {
              source_system_kind: 'sitecore',
              source_locator: '/sitecore/content/home',
              source_revision: 'r2',
              source_hash: makeIrDigest('ir-blob', 'src-2'),
              extracted_at: { iso8601_utc: new Date(NOW_UTC_MS + 1200).toISOString(), epoch_ms: NOW_UTC_MS + 1200 },
              fidelity_tier: 'full_ast',
              confidence_score: 1.0,
              extraction_notes: [],
            },
            checkpoint_cursor: 'cursor-1',
            checkpoint_digest: makeIrDigest('ir-blob', 'cp-1'),
          },
        ],
        latest_checkpoint: cp1,
        cdc_mode_used: 'native_cdc',
      },
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: fullCutoverToken,
    });
    expect(cdcReceipt.events_applied).toBe(1);
    expect(cdcReceipt.cdc_lag_ms).toBe(500);

    // 3. CO-T02: Promote SHADOW_EVAL -> CANARY_SLICE (cohort 0)
    const edgeRenderReceipt = u.makeProofReceipt({
      receiptId: 'rcpt-edge-render-1',
      proofKind: 'EDGE_RENDER',
      predicateId: 'OC-PROOF-EDGE-RENDER',
      artifactDigest: certificate.cert_digest,
    });

    const canary0 = orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_TO_CANARY',
      proof_receipts: [shadowReport.telemetry_proof_receipt, edgeRenderReceipt],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 3,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
      cap_token: fullCutoverToken,
    });
    expect(canary0.active_stage).toBe('CANARY_SLICE');
    expect(canary0.current_cohort_index).toBe(0);
    expect(canary0.active_origin_pointer).toBe('DUAL_SPLIT');
    expect(canary0.write_lock_active).toBe(true);

    const routingDuringCanary0 = orchestrator.getRoutingTable(sessionId);
    expect(routingDuringCanary0.entries.find((e) => e.route_id === 'route-en-home')?.active_origin).toBe('OBJECTCORE');
    expect(routingDuringCanary0.entries.find((e) => e.route_id === 'route-fr-home')?.active_origin).toBe('LEGACY');

    // 4. CO-T03: Step CANARY_SLICE -> CANARY_SLICE (cohort 1)
    const canary1 = orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'STEP_CANARY_COHORT',
      proof_receipts: [shadowReport.telemetry_proof_receipt],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 4,
      now_utc_ms: NOW_UTC_MS + 4000,
      eval_time_ns: EVAL_TIME_NS + 4_000_000_000,
      cap_token: fullCutoverToken,
    });
    expect(canary1.active_stage).toBe('CANARY_SLICE');
    expect(canary1.current_cohort_index).toBe(1);

    // 5. CO-T04: Promote CANARY_SLICE -> FULL_CUTOVER
    const signoffReceipt = u.makeProofReceipt({
      receiptId: 'rcpt-signoff-1',
      proofKind: 'SIGNOFF_ATTESTATION',
      predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
      artifactDigest: certificate.cert_digest,
    });

    const fullState = orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_FULL_CUTOVER',
      proof_receipts: [shadowReport.telemetry_proof_receipt, edgeRenderReceipt, signoffReceipt],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 5,
      now_utc_ms: NOW_UTC_MS + 5000,
      eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
      cap_token: fullCutoverToken,
    });
    expect(fullState.active_stage).toBe('FULL_CUTOVER');
    expect(fullState.active_origin_pointer).toBe('OBJECTCORE');

    // 6. CO-T05: Enter LEGACY_DRAIN_READONLY after soak (min_full_soak_secs = 120s)
    const afterSoakMs = NOW_UTC_MS + 5000 + 130_000;
    const drainState = orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'ENTER_LEGACY_DRAIN',
      proof_receipts: [shadowReport.telemetry_proof_receipt],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 6,
      now_utc_ms: afterSoakMs,
      eval_time_ns: afterSoakMs * 1_000_000,
      cap_token: fullCutoverToken,
    });
    expect(drainState.active_stage).toBe('LEGACY_DRAIN_READONLY');

    // 7. CO-T06: Decommission legacy & archive into S08
    const retentionReceipt = u.makeProofReceipt({
      receiptId: 'rcpt-retention-1',
      proofKind: 'MIGRATION_CODEC',
      predicateId: 'OC-PROOF-RETENTION-POLICY',
      artifactDigest: certificate.cert_digest,
      issuedAtUtcMs: afterSoakMs - 5000,
      validUntilUtcMs: afterSoakMs + 3_600_000,
    });
    const freshSignoff = u.makeProofReceipt({
      receiptId: 'rcpt-signoff-decomm-1',
      proofKind: 'SIGNOFF_ATTESTATION',
      predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
      artifactDigest: certificate.cert_digest,
      issuedAtUtcMs: afterSoakMs - 5000,
      validUntilUtcMs: afterSoakMs + 3_600_000,
    });
    const quorum = u.makeQuorumAttestation(certificate.cert_digest, 'quorum-decomm-1');

    const drainReceipt: DrainReceipt = {
      drain_id: 'drain-acme-1',
      legacy_authoring_frozen: true,
      full_soak_secs: 130,
      pending_cdc_events: 0,
      legacy_adapter_tokens_revoked: true,
      s08_memory_episode_id: 'ep-cutover-acme-1',
      s08_archive_digest: makeDigest('memory-trace', 'archive-pre'),
      retention_proof_receipt: retentionReceipt,
    };

    const decommInput: DecommissionLegacyInput = {
      session_id: sessionId,
      drain_receipt: drainReceipt,
      signoff_proof_receipt: freshSignoff,
      quorum_attestation: quorum,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 7,
      now_utc_ms: afterSoakMs + 1000,
      eval_time_ns: (afterSoakMs + 1000) * 1_000_000,
      cap_token: fullCutoverToken,
    };

    const decomm = orchestrator.decommissionLegacy(decommInput);
    expect(decomm.session_id).toBe(sessionId);
    expect(decomm.cert_digest).toEqual(certificate.cert_digest);
    expect(orchestrator.getSessionState(sessionId).active_stage).toBe('DECOMMISSIONED');

    // Verify S03 hash-chained TransitionReceipt chain across all 6 transitions
    const chain = orchestrator.verifySessionTransitionChain(
      sessionId,
      (afterSoakMs + 1000) * 1_000_000,
      fullCutoverToken
    );
    expect(chain.valid).toBe(true);
    expect(chain.verified_length).toBe(6);

    // Verify emitted events include initialization, CDC sync, stage advances, and decommission
    expect(emitted.some((e) => e.event_id === 'OC-EVT-CUTOVER-INITIALIZED')).toBe(true);
    expect(emitted.some((e) => e.event_id === 'OC-EVT-CUTOVER-CDC-BATCH-SYNCED')).toBe(true);
    expect(emitted.some((e) => e.event_id === 'OC-EVT-CUTOVER-STAGE-ADVANCED')).toBe(true);
    expect(emitted.some((e) => e.event_id === 'OC-EVT-CUTOVER-DECOMMISSIONED')).toBe(true);
  });

  it('enforces shadow threshold rejection, CDC lag bounds, and split-brain write locks (INV-CUTOVER-002)', () => {
    const u = makeTestUniverse();
    const orchestrator = createCutoverOrchestrator({
      evaluateShadow: () => ({
        samples_evaluated: 100,
        shadow_parity_score: 0.85,
        critical_diff_faults: 1,
      }),
    });

    const {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    } = u.makeParityCertificate();

    const cap = u.makeToken([
      CUTOVER_CAPABILITIES.INIT,
      CUTOVER_CAPABILITIES.SHADOW,
      CUTOVER_CAPABILITIES.CDC_SYNC,
      CUTOVER_CAPABILITIES.ADVANCE,
    ]);

    const sessionId = 'sess-split-brain';
    orchestrator.initializeCutover({
      session_id: sessionId,
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: cap,
    });

    // Shadow eval below threshold fails with E_CUTOVER_SHADOW_PARITY_BELOW_THRESHOLD
    expectCutoverError(
      () =>
        orchestrator.evaluateShadowTraffic({
          session_id: sessionId,
          sample_rate_pct: 50,
          window_secs: 60,
          threshold_policy: DEFAULT_POLICY,
          now_tx: NOW_TX + 1,
          now_utc_ms: NOW_UTC_MS + 1000,
          eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_SHADOW_PARITY_BELOW_THRESHOLD'
    );

    // CDC lag breach throws E_CUTOVER_CDC_LAG_EXCEEDED
    const cp0 = makeCheckpoint(0, 'c0', NOW_UTC_MS - 10_000);
    const staleCp = makeCheckpoint(1, 'c1', NOW_UTC_MS - 8_000);
    const staleBatch: DeltaBatchResult = {
      events: [],
      latest_checkpoint: staleCp,
      cdc_mode_used: 'native_cdc',
    };
    const cdcInput: SyncCdcDeltaInput = {
      session_id: sessionId,
      connection: makeConnectionSpec(),
      since_checkpoint: cp0,
      delta_batch: staleBatch,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: cap,
    };
    expectCutoverError(() => orchestrator.syncCdcDelta(cdcInput), 'E_CUTOVER_CDC_LAG_EXCEEDED');

    // Now test split-brain lock in CANARY_SLICE on a fresh orchestrator with passing shadow eval
    const orch2 = createCutoverOrchestrator({
      getCommittedMerkleRoots: () => u.committedMerkleRoots,
    });
    orch2.initializeCutover({
      session_id: 'sess-sb-2',
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: cap,
    });

    const shadow2 = orch2.evaluateShadowTraffic({
      session_id: 'sess-sb-2',
      sample_rate_pct: 50,
      window_secs: 60,
      threshold_policy: DEFAULT_POLICY,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
      cap_token: cap,
    });
    const edgeRender = u.makeProofReceipt({
      receiptId: 'rcpt-edge-sb-2',
      proofKind: 'EDGE_RENDER',
      predicateId: 'OC-PROOF-EDGE-RENDER',
      artifactDigest: certificate.cert_digest,
    });

    const advanceInput: AdvanceCohortInput = {
      session_id: 'sess-sb-2',
      target_event: 'PROMOTE_TO_CANARY',
      proof_receipts: [shadow2.telemetry_proof_receipt, edgeRender],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: cap,
    };
    orch2.advanceCohort(advanceInput);

    // Cohort 0 has COHORT_WRITE_LOCK -> CDC mutation targeting cohort 0 node throws E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT
    expectCutoverError(
      () =>
        orch2.syncCdcDelta({
          session_id: 'sess-sb-2',
          connection: makeConnectionSpec(),
          since_checkpoint: makeCheckpoint(0, 'sb-0', NOW_UTC_MS + 2000),
          delta_batch: {
            events: [
              {
                event_id: 'evt-conflict-c0',
                sequence_num: 1,
                event_kind: 'Upsert',
                occurred_at: { iso8601_utc: new Date(NOW_UTC_MS + 2500).toISOString(), epoch_ms: NOW_UTC_MS + 2500 },
                domain: 'schemas_content',
                target_node_id: 'oc:ir:entity:home_en',
                updated_fragment_json: '{"title":"Conflicting Legacy Write"}',
                provenance: {
                  source_system_kind: 'sitecore',
                  source_locator: '/en-us/home',
                  source_revision: 'r3',
                  source_hash: makeIrDigest('ir-blob', 'src-3'),
                  extracted_at: { iso8601_utc: new Date(NOW_UTC_MS + 2500).toISOString(), epoch_ms: NOW_UTC_MS + 2500 },
                  fidelity_tier: 'full_ast',
                  confidence_score: 1.0,
                  extraction_notes: [],
                },
                checkpoint_cursor: 'sb-1',
                checkpoint_digest: makeIrDigest('ir-blob', 'cp-sb-1'),
              },
            ],
            latest_checkpoint: makeCheckpoint(1, 'sb-1', NOW_UTC_MS + 2500),
            cdc_mode_used: 'native_cdc',
          },
          now_tx: NOW_TX + 3,
          now_utc_ms: NOW_UTC_MS + 3000,
          eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT'
    );

    // Unpromoted cohort 1 node still accepts CDC replication!
    const okUnpromoted = orch2.syncCdcDelta({
      session_id: 'sess-sb-2',
      connection: makeConnectionSpec(),
      since_checkpoint: makeCheckpoint(0, 'sb-0', NOW_UTC_MS + 2000),
      delta_batch: {
        events: [
          {
            event_id: 'evt-ok-c1',
            sequence_num: 1,
            event_kind: 'Upsert',
            occurred_at: { iso8601_utc: new Date(NOW_UTC_MS + 2500).toISOString(), epoch_ms: NOW_UTC_MS + 2500 },
            domain: 'schemas_content',
            target_node_id: 'oc:ir:entity:home_fr',
            updated_fragment_json: '{"title":"Accueil FR"}',
            provenance: {
              source_system_kind: 'sitecore',
              source_locator: '/fr-fr/accueil',
              source_revision: 'r4',
              source_hash: makeIrDigest('ir-blob', 'src-4'),
              extracted_at: { iso8601_utc: new Date(NOW_UTC_MS + 2500).toISOString(), epoch_ms: NOW_UTC_MS + 2500 },
              fidelity_tier: 'full_ast',
              confidence_score: 1.0,
              extraction_notes: [],
            },
            checkpoint_cursor: 'sb-1-fr',
            checkpoint_digest: makeIrDigest('ir-blob', 'cp-sb-1-fr'),
          },
        ],
        latest_checkpoint: makeCheckpoint(1, 'sb-1-fr', NOW_UTC_MS + 2500),
        cdc_mode_used: 'native_cdc',
      },
      now_tx: NOW_TX + 3,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
      cap_token: cap,
    });
    expect(okUnpromoted.events_applied).toBe(1);
  });

  it('executes sub-second (<1000ms) atomic rollback preserving WriteCompensationQueue and detects SLA breach (INV-CUTOVER-003)', () => {
    const u = makeTestUniverse();
    const orchestrator = createCutoverOrchestrator({
      getCommittedMerkleRoots: () => u.committedMerkleRoots,
    });

    const {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    } = u.makeParityCertificate();

    const cap = u.makeToken([
      CUTOVER_CAPABILITIES.INIT,
      CUTOVER_CAPABILITIES.SHADOW,
      CUTOVER_CAPABILITIES.ADVANCE,
      CUTOVER_CAPABILITIES.ROLLBACK,
    ]);

    const sessionId = 'sess-rollback-1';
    orchestrator.initializeCutover({
      session_id: sessionId,
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: cap,
    });

    const shadow = orchestrator.evaluateShadowTraffic({
      session_id: sessionId,
      sample_rate_pct: 20,
      window_secs: 60,
      threshold_policy: DEFAULT_POLICY,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
      cap_token: cap,
    });

    const edgeRender = u.makeProofReceipt({
      receiptId: 'rcpt-edge-rb-1',
      proofKind: 'EDGE_RENDER',
      predicateId: 'OC-PROOF-EDGE-RENDER',
      artifactDigest: certificate.cert_digest,
    });

    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_TO_CANARY',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeRender],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: cap,
    });

    // Capture post-cutover ObjectCore writes into WriteCompensationQueue
    const write1 = orchestrator.recordObjectCoreWrite({
      session_id: sessionId,
      compensation_id: 'comp-1',
      idempotency_key: 'idem-order-101',
      cohort_id: 'cohort-en-canary',
      entity_or_sink_ref: 'oc:ir:entity:home_en',
      payload_digest: makeDigest('node', 'order-101'),
      occurred_at_utc_ms: NOW_UTC_MS + 2500,
      now_tx: NOW_TX + 3,
      now_utc_ms: NOW_UTC_MS + 2500,
      cap_token: cap,
    });
    expect(write1.status).toBe('PENDING');

    // Forged rollback proof receipt rejected
    const forgedRollbackReceipt = u.makeProofReceipt({
      receiptId: 'rcpt-forged-rb',
      proofKind: 'ROLLBACK_TRIGGER',
      predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
      artifactDigest: certificate.cert_digest,
      signer: u.untrustedVerifier,
    });
    expectCutoverError(
      () =>
        orchestrator.triggerRollback({
          session_id: sessionId,
          trigger_kind: 'SLA_CIRCUIT_BREAKER',
          rollback_proof_receipt: forgedRollbackReceipt,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX + 4,
          now_utc_ms: NOW_UTC_MS + 3000,
          eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_FSM_GUARD_REJECTED'
    );

    // Legitimate sub-second atomic rollback
    const rollbackReceipt = u.makeProofReceipt({
      receiptId: 'rcpt-rb-1',
      proofKind: 'ROLLBACK_TRIGGER',
      predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
      artifactDigest: certificate.cert_digest,
    });

    const rbInput: TriggerRollbackInput = {
      session_id: sessionId,
      trigger_kind: 'SLA_CIRCUIT_BREAKER',
      rollback_proof_receipt: rollbackReceipt,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 4,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
      cap_token: cap,
    };

    const rbAttestation = orchestrator.triggerRollback(rbInput);
    expect(rbAttestation.pointer_revert_latency_ms).toBeLessThan(1000);
    expect(rbAttestation.routing_epoch_after).toBe(rbAttestation.routing_epoch_before + 1);
    expect(rbAttestation.preserved_compensation_records).toBe(1);
    expect(rbAttestation.from_stage).toBe('CANARY_SLICE');

    const postRbState = orchestrator.getSessionState(sessionId);
    expect(postRbState.active_stage).toBe('ROLLED_BACK');
    expect(postRbState.active_origin_pointer).toBe('LEGACY');
    expect(postRbState.compensation_queue.pending_count).toBe(1);
    expect(postRbState.compensation_queue.records[0]?.idempotency_key).toBe('idem-order-101');

    // Simulated rollback latency >= 1000ms triggers E_CUTOVER_ROLLBACK_LATENCY_SLA_BREACH
    const slowOrchestrator = createCutoverOrchestrator({
      measureRollbackLatencyMs: () => 1250,
    });
    slowOrchestrator.initializeCutover({
      session_id: 'sess-slow-rb',
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: cap,
    });

    expectCutoverError(
      () =>
        slowOrchestrator.triggerRollback({
          session_id: 'sess-slow-rb',
          trigger_kind: 'MANUAL_OPERATOR',
          rollback_proof_receipt: rollbackReceipt,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX + 1,
          now_utc_ms: NOW_UTC_MS + 1000,
          eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_ROLLBACK_LATENCY_SLA_BREACH'
    );
  });

  it('blocks decommissionLegacy until drain is complete and compensation queue is empty (INV-CUTOVER-005)', () => {
    const u = makeTestUniverse();
    const orchestrator = createCutoverOrchestrator({
      getCommittedMerkleRoots: () => u.committedMerkleRoots,
    });
    const {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    } = u.makeParityCertificate();

    const cap = u.makeToken([
      CUTOVER_CAPABILITIES.INIT,
      CUTOVER_CAPABILITIES.SHADOW,
      CUTOVER_CAPABILITIES.ADVANCE,
      CUTOVER_CAPABILITIES.DECOMMISSION,
    ]);

    const singleCohortPlan = makeCohortPlan({
      total_cohorts: 1,
      cohorts: [makeCohortPlan().cohorts[0]!],
      min_full_soak_secs: 0,
    });

    const sessionId = 'sess-drain-gate';
    orchestrator.initializeCutover({
      session_id: sessionId,
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: singleCohortPlan,
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: cap,
    });

    const shadow = orchestrator.evaluateShadowTraffic({
      session_id: sessionId,
      sample_rate_pct: 50,
      window_secs: 60,
      threshold_policy: DEFAULT_POLICY,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
      cap_token: cap,
    });
    const edgeRender = u.makeProofReceipt({
      receiptId: 'rcpt-edge-drain',
      proofKind: 'EDGE_RENDER',
      predicateId: 'OC-PROOF-EDGE-RENDER',
      artifactDigest: certificate.cert_digest,
    });
    const signoff = u.makeProofReceipt({
      receiptId: 'rcpt-signoff-drain',
      proofKind: 'SIGNOFF_ATTESTATION',
      predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
      artifactDigest: certificate.cert_digest,
    });
    const retention = u.makeProofReceipt({
      receiptId: 'rcpt-retention-drain',
      proofKind: 'MIGRATION_CODEC',
      predicateId: 'OC-PROOF-RETENTION-POLICY',
      artifactDigest: certificate.cert_digest,
    });

    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_TO_CANARY',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeRender],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: cap,
    });

    // Record a pending compensation write during CANARY_SLICE
    orchestrator.recordObjectCoreWrite({
      session_id: sessionId,
      compensation_id: 'comp-drain-1',
      idempotency_key: 'idem-drain-1',
      cohort_id: 'cohort-en-canary',
      entity_or_sink_ref: 'oc:ir:entity:home_en',
      payload_digest: makeDigest('node', 'payload-drain-1'),
      occurred_at_utc_ms: NOW_UTC_MS + 2200,
      now_tx: NOW_TX + 3,
      now_utc_ms: NOW_UTC_MS + 2200,
      cap_token: cap,
    });

    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_FULL_CUTOVER',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeRender, signoff],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 4,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
      cap_token: cap,
    });
    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'ENTER_LEGACY_DRAIN',
      proof_receipts: [shadow.telemetry_proof_receipt],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 5,
      now_utc_ms: NOW_UTC_MS + 4000,
      eval_time_ns: EVAL_TIME_NS + 4_000_000_000,
      cap_token: cap,
    });

    const quorum = u.makeQuorumAttestation(certificate.cert_digest, 'quorum-drain-gate');

    // Pending compensation record blocks decommission
    expectCutoverError(
      () =>
        orchestrator.decommissionLegacy({
          session_id: sessionId,
          drain_receipt: {
            drain_id: 'drain-gate-1',
            legacy_authoring_frozen: true,
            full_soak_secs: 10,
            pending_cdc_events: 0,
            legacy_adapter_tokens_revoked: true,
            s08_memory_episode_id: 'ep-drain-gate-1',
            s08_archive_digest: makeDigest('memory-trace', 'archive-gate-1'),
            retention_proof_receipt: retention,
          },
          signoff_proof_receipt: signoff,
          quorum_attestation: quorum,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX + 6,
          now_utc_ms: NOW_UTC_MS + 5000,
          eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_DRAIN_INCOMPLETE'
    );

    // Reconcile pending compensation record -> REPLAYED
    orchestrator.reconcileCompensationRecord({
      session_id: sessionId,
      idempotency_key: 'idem-drain-1',
      status: 'REPLAYED',
    });

    // Unrevoked adapter tokens still block decommission
    expectCutoverError(
      () =>
        orchestrator.decommissionLegacy({
          session_id: sessionId,
          drain_receipt: {
            drain_id: 'drain-gate-1',
            legacy_authoring_frozen: true,
            full_soak_secs: 10,
            pending_cdc_events: 0,
            legacy_adapter_tokens_revoked: false,
            s08_memory_episode_id: 'ep-drain-gate-1',
            s08_archive_digest: makeDigest('memory-trace', 'archive-gate-1'),
            retention_proof_receipt: retention,
          },
          signoff_proof_receipt: signoff,
          quorum_attestation: quorum,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX + 6,
          now_utc_ms: NOW_UTC_MS + 5000,
          eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_DRAIN_INCOMPLETE'
    );

    // Once drained and reconciled, decommissionLegacy succeeds and archives in S08
    const att = orchestrator.decommissionLegacy({
      session_id: sessionId,
      drain_receipt: {
        drain_id: 'drain-gate-1',
        legacy_authoring_frozen: true,
        full_soak_secs: 10,
        pending_cdc_events: 0,
        legacy_adapter_tokens_revoked: true,
        s08_memory_episode_id: 'ep-drain-gate-1',
        s08_archive_digest: makeDigest('memory-trace', 'archive-gate-1'),
        retention_proof_receipt: retention,
      },
      signoff_proof_receipt: signoff,
      quorum_attestation: quorum,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 6,
      now_utc_ms: NOW_UTC_MS + 5000,
      eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
      cap_token: cap,
    });
    expect(att.session_id).toBe(sessionId);
    expect(orchestrator.getSessionState(sessionId).active_stage).toBe('DECOMMISSIONED');

    // Confirm archived entry exists in S08 MemoryLedger
    const memReadToken = u.makeToken(['OC-CAP-MEM-READ'], {
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S08'] },
        node_prefixes: ['/subsystems/s08'],
        max_blast_radius_tier: 'HIGH',
      },
      not_after_tx: NOW_TX + 10_000,
      not_after_utc_ms: NOW_UTC_MS + 86_400_000,
    });
    const retrieved = orchestrator.getMemoryLedger().RetrieveMemories({
      tenant_id: singleCohortPlan.plan_id,
      memory_class: 'EPISODIC',
      lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS + 5_000_000_000,
      eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
      topic_filter: null,
      max_results: 10,
      cap_token: memReadToken,
    });
    expect(retrieved.entries.length).toBe(1);
    expect(retrieved.entries[0]?.envelope.memory_id).toBe('ep-drain-gate-1');
  });

  it('verifies custom telemetryVerifier via S01::VerifyProofReceipt, enforces cohort SLA bounds, and supports rollback from FULL_CUTOVER', () => {
    const u = makeTestUniverse();
    let simulateSlaBreach = true;
    const orchestrator = createCutoverOrchestrator({
      telemetryVerifier: {
        principal: u.verifier.principal,
        privateKeyPem: u.verifier.kp.privateKeyPem,
        proposerPrincipalId: u.proposer.principal.id,
      },
      getCommittedMerkleRoots: () => u.committedMerkleRoots,
      getCohortSlaMetrics: ({ session }) => ({
        cohort_index: session.current_cohort_index,
        cohort_id: 'cohort-en-canary',
        p99_ms: 100,
        error_5xx_rate: simulateSlaBreach ? 0.05 : 0.0,
        all_cohorts_sla_green: !simulateSlaBreach,
      }),
    });

    const {
      certificate,
      expectedIrBundleHash,
      expectedBaselineHash,
      expectedR1BranchCommitHash,
    } = u.makeParityCertificate();

    const cap = u.makeToken([
      CUTOVER_CAPABILITIES.INIT,
      CUTOVER_CAPABILITIES.SHADOW,
      CUTOVER_CAPABILITIES.ADVANCE,
      CUTOVER_CAPABILITIES.ROLLBACK,
    ]);

    const sessionId = 'sess-sla-full-rb';
    orchestrator.initializeCutover({
      session_id: sessionId,
      parity_certificate: certificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: makeRouteTable(),
      cohort_plan: makeCohortPlan(),
      dual_origin_ready: true,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: cap,
    });

    const shadow = orchestrator.evaluateShadowTraffic({
      session_id: sessionId,
      sample_rate_pct: 25,
      window_secs: 60,
      threshold_policy: DEFAULT_POLICY,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      eval_time_ns: EVAL_TIME_NS + 1_000_000_000,
      cap_token: cap,
    });

    // Commit emitted telemetry receipt merkle root and verify directly via S01::VerifyProofReceipt
    u.committedMerkleRoots.push(shadow.telemetry_proof_receipt.merkle_root);
    const proofCheck = VerifyProofReceipt({
      receipt: shadow.telemetry_proof_receipt,
      expected_artifact_digest: certificate.cert_digest,
      expected_proof_kind: 'CANARY_TELEMETRY',
      expected_lattice_scope: ALL_LATTICE_SCOPE,
      committed_merkle_roots: u.committedMerkleRoots,
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
    });
    expect(proofCheck.verified).toBe(true);

    const edgeRender = u.makeProofReceipt({
      receiptId: 'rcpt-edge-sla',
      proofKind: 'EDGE_RENDER',
      predicateId: 'OC-PROOF-EDGE-RENDER',
      artifactDigest: certificate.cert_digest,
    });
    const signoff = u.makeProofReceipt({
      receiptId: 'rcpt-signoff-sla',
      proofKind: 'SIGNOFF_ATTESTATION',
      predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
      artifactDigest: certificate.cert_digest,
    });

    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_TO_CANARY',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeRender],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS + 2000,
      eval_time_ns: EVAL_TIME_NS + 2_000_000_000,
      cap_token: cap,
    });

    // SLA breach blocks STEP_CANARY_COHORT
    expectCutoverError(
      () =>
        orchestrator.advanceCohort({
          session_id: sessionId,
          target_event: 'STEP_CANARY_COHORT',
          proof_receipts: [shadow.telemetry_proof_receipt],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          now_tx: NOW_TX + 3,
          now_utc_ms: NOW_UTC_MS + 3000,
          eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
          cap_token: cap,
        }),
      'E_CUTOVER_FSM_GUARD_REJECTED'
    );

    simulateSlaBreach = false;
    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'STEP_CANARY_COHORT',
      proof_receipts: [shadow.telemetry_proof_receipt],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 3,
      now_utc_ms: NOW_UTC_MS + 3000,
      eval_time_ns: EVAL_TIME_NS + 3_000_000_000,
      cap_token: cap,
    });
    orchestrator.advanceCohort({
      session_id: sessionId,
      target_event: 'PROMOTE_FULL_CUTOVER',
      proof_receipts: [shadow.telemetry_proof_receipt, edgeRender, signoff],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 4,
      now_utc_ms: NOW_UTC_MS + 4000,
      eval_time_ns: EVAL_TIME_NS + 4_000_000_000,
      cap_token: cap,
    });

    const rbProof = u.makeProofReceipt({
      receiptId: 'rcpt-rb-full',
      proofKind: 'ROLLBACK_TRIGGER',
      predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
      artifactDigest: certificate.cert_digest,
    });
    const fullRb = orchestrator.triggerRollback({
      session_id: sessionId,
      trigger_kind: 'HMC_HUMAN_VETO',
      rollback_proof_receipt: rbProof,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 5,
      now_utc_ms: NOW_UTC_MS + 5000,
      eval_time_ns: EVAL_TIME_NS + 5_000_000_000,
      cap_token: cap,
    });
    expect(fullRb.from_stage).toBe('FULL_CUTOVER');
    expect(fullRb.pointer_revert_latency_ms).toBeLessThan(1000);
    expect(orchestrator.getSessionState(sessionId).active_origin_pointer).toBe('LEGACY');
  });
});
