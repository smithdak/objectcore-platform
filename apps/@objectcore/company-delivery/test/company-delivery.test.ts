import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ReferenceSpiAdapter } from '@objectcore/adapter-spi';
import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  type AutonomyBudget,
  type ConstitutionalPolicyContract,
  type CreateApprovalRequestInput,
  type EmitOutcomeTelemetryInput,
  type LaunchTenantCutoverInput,
  type ProvisionTenantWorkspaceInput,
  type PublishDeliveryTelemetryInput,
  type TriageResolutionReport,
} from '@objectcore/company-contracts';
import {
  computeAutonomyBudgetDigest,
  computeOutcomeTelemetryEventDigest,
  computePolicyContractDigest,
} from '@objectcore/company-primitives';
import {
  ComputeCanonicalDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  generateEd25519Keypair,
  signDigestEd25519,
} from '@objectcore/crypto-proofs';
import type {
  BRLCInferencePolicy,
  ConflictTicket,
  ExtensionManifest,
  LiftPolicy,
  ParityThresholdPolicy,
  ParityWaiver,
  ProofBundle,
  QuarantinedEffect,
  SymbolicVetoInvariant,
} from '@objectcore/decision-contracts';
import {
  computeExtensionManifestDigest,
} from '@objectcore/extension-registry';
import type {
  LatticeCoord,
  ResolutionAttestation,
  ResolvedProjection,
  StatechartSpec,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type {
  ConnectionSpec,
  RouteProbeSet,
  ScopeFilter,
} from '@objectcore/ir-contracts';
import {
  computeProofBundleDigest,
  createProofVerifier,
} from '@objectcore/proof-verifier';
import { computeParityWaiverDigest } from '@objectcore/migration-parity';
import type { CutoverCohortPlan } from '@objectcore/protocol-contracts';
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
  buildCutoverTokenSpec,
  buildTenantWorkspaceTokenSpec,
  createDeliveryTeamApp,
  CUTOVER_PROVISIONED_ACTIONS,
  toCanonicalAst,
} from '../src/index.js';

const NOW_TX = 100;
const NOW_UTC_MS = 1_767_225_600_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

function makeZeroDigest(domain: ContentDigest['domain']): ContentDigest {
  return {
    alg: 'blake3-256',
    domain,
    digest_hex: '0'.repeat(64),
  };
}

function createTestAuthority() {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const telemetryVerifierKp = generateEd25519Keypair();

  const preliminaryDigest = makeZeroDigest('root-set');

  const rootBase: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:custodian-1',
    key_id: 'root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: preliminaryDigest,
    kernel_measurement_digest: null,
  };

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({ active_principals: [rootBase.id], epoch: 1 }),
  });

  const rootPrincipal: PrincipalId = {
    ...rootBase,
    trust_anchor_digest: rootSetDigest,
  };

  const agentPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:delivery-bot-1',
    key_id: 'agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: null,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:verifier-1',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: null,
  };

  const telemetryVerifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:s20-telemetry',
    key_id: 'telemetry-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: telemetryVerifierKp.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
    kernel_measurement_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { kernel: 's20-telemetry' },
    }),
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [rootPrincipal, verifierPrincipal],
    epoch: 1,
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifierPrincipal.id, rootPrincipal.id, telemetryVerifierPrincipal.id] },
    }),
    verifiers_by_kind: {
      PARITY_CERT: [verifierPrincipal],
      STRUCTURAL_SCHEMA: [verifierPrincipal],
      CANARY_TELEMETRY: [telemetryVerifierPrincipal],
      EDGE_RENDER: [verifierPrincipal],
      SIGNOFF_ATTESTATION: [rootPrincipal, verifierPrincipal],
      ROLLBACK_TRIGGER: [verifierPrincipal],
      MIGRATION_CODEC: [verifierPrincipal],
      AUTONOMY_POLICY: [verifierPrincipal],
    },
  };

  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: makeZeroDigest('revocation'),
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: rootPrincipal,
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(frontierBody),
  });
  const revocationFrontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyPem),
  };

  return {
    rootKp,
    agentKp,
    verifierKp,
    telemetryVerifierKp,
    rootPrincipal,
    agentPrincipal,
    verifierPrincipal,
    telemetryVerifierPrincipal,
    rootKeySet,
    trustedVerifiers,
    revocationFrontier,
  };
}

function mintRootToken(params: {
  auth: ReturnType<typeof createTestAuthority>;
  tokenId: string;
  subject: PrincipalId;
  actions: string[];
  resourceScope: ResourceScopeDescriptor;
  latticeScope?: LatticeScopeDescriptor;
  maxDelegationDepth?: number;
}): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: params.tokenId,
    issuer: params.auth.rootPrincipal,
    subject: params.subject,
    actions: params.actions,
    lattice_scope: params.latticeScope ?? ALL_LATTICE_SCOPE,
    resource_scope: params.resourceScope,
    not_before_tx: 0,
    not_after_tx: 100_000,
    not_before_utc_ms: NOW_UTC_MS - 60_000,
    not_after_utc_ms: NOW_UTC_MS + 86_400_000,
    max_delegation_depth: params.maxDelegationDepth ?? 4,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: `nonce-${params.tokenId}`,
  };
  const tokenDigest = computeCapabilityTokenDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
  return {
    ...body,
    token_digest: tokenDigest,
    signature: signDigestEd25519(tokenDigest, params.auth.rootPrincipal, params.auth.rootKp.privateKeyPem),
  };
}

function buildSignedReceipt(params: {
  receiptId: string;
  proofKind: ProofKind;
  artifactDigest: ContentDigest;
  predicateId: string;
  verifierPrincipal: PrincipalId;
  verifierPrivateKeyPem: string;
  proposerPrincipalId: string;
  latticeScope?: LatticeScopeDescriptor;
}): ProofReceipt {
  const body = {
    receipt_id: params.receiptId,
    proof_kind: params.proofKind,
    artifact_digest: params.artifactDigest,
    predicate_id: params.predicateId,
    lattice_scope: params.latticeScope ?? ALL_LATTICE_SCOPE,
    merkle_root: makeZeroDigest('proof-node'),
    merkle_leaf_index: 0,
    merkle_inclusion_path: [],
    verifier_principal: params.verifierPrincipal,
    proposer_principal_id: params.proposerPrincipalId,
    issued_at_tx: NOW_TX,
    valid_until_tx: NOW_TX + 500,
    issued_at_utc_ms: NOW_UTC_MS,
    valid_until_utc_ms: NOW_UTC_MS + 600_000,
    counterexample_digest: null,
  };
  const receiptDigestPreliminary = computeProofReceiptDigest(body, 'blake3-256');
  const merkleRoot = computeMerkleRoot([receiptDigestPreliminary]);
  const fullBody = {
    ...body,
    merkle_root: merkleRoot,
  };
  const receiptDigest = computeProofReceiptDigest(fullBody, 'blake3-256');
  return {
    ...fullBody,
    receipt_digest: receiptDigest,
    signature: signDigestEd25519(
      receiptDigest,
      params.verifierPrincipal,
      params.verifierPrivateKeyPem
    ),
  };
}

function buildAdapterProofBundle(params: {
  auth: ReturnType<typeof createTestAuthority>;
  artifactDigest: ContentDigest;
  bundleId: string;
}): ProofBundle {
  const receipt = buildSignedReceipt({
    receiptId: `rcpt-${params.bundleId}`,
    proofKind: 'STRUCTURAL_SCHEMA',
    artifactDigest: params.artifactDigest,
    predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
    verifierPrincipal: params.auth.verifierPrincipal,
    verifierPrivateKeyPem: params.auth.verifierKp.privateKeyPem,
    proposerPrincipalId: params.auth.agentPrincipal.id,
  });

  const verifier = createProofVerifier({
    verifierPrivateKey: params.auth.verifierKp.privateKeyPem,
    verifierPrincipal: params.auth.verifierPrincipal,
    rootKeySet: params.auth.rootKeySet,
    revocationFrontier: params.auth.revocationFrontier,
    trustedVerifiers: params.auth.trustedVerifiers,
    committedMerkleRoots: [receipt.merkle_root],
  });

  const capToken = mintRootToken({
    auth: params.auth,
    tokenId: `tok-s04-assemble-${params.bundleId}`,
    subject: params.auth.verifierPrincipal,
    actions: ['OC-CAP-PROOF-BUNDLE-ASSEMBLE'],
    resourceScope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: ['S04'] },
      node_prefixes: ['/subsystems/s04'],
      max_blast_radius_tier: 'LOW',
    },
  });

  const txCommitHash = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'branch',
    profile: 'OC-CANON-JSON-v1',
    value: { branch: 'adapter-admission', tx: NOW_TX },
  });

  const baseUnsigned = {
    bundle_id: params.bundleId,
    target_artifact_digest: params.artifactDigest,
    target_coord: ALL_LATTICE_COORD,
    tx_commit_hash: txCommitHash,
    merkle_root: computeMerkleRoot([receipt.receipt_digest]),
    receipts: [receipt],
    parity_witnesses: [],
    counterexamples: [],
    bundle_passed: true,
    compiled_at_tx: NOW_TX,
    compiler_principal: params.auth.verifierPrincipal,
  };
  const bundleDigest = computeProofBundleDigest(baseUnsigned, 'blake3-256');
  const compilerSig = signDigestEd25519(
    bundleDigest,
    params.auth.verifierPrincipal,
    params.auth.verifierKp.privateKeyPem
  );

  return verifier.AssembleProofBundle({
    bundle_id: params.bundleId,
    target_artifact_digest: params.artifactDigest,
    target_coord: ALL_LATTICE_COORD,
    tx_commit_hash: txCommitHash,
    receipts: [receipt],
    parity_witnesses: [],
    counterexamples: [],
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: params.auth.trustedVerifiers,
    root_key_set: params.auth.rootKeySet,
    revocation_frontier: params.auth.revocationFrontier,
    compiler_principal: params.auth.verifierPrincipal,
    compiler_signature: compilerSig,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token: capToken,
  });
}

function buildTenantResourceScope(tenantId: string): ResourceScopeDescriptor {
  return {
    tenant_ids: { mode: 'EXACT_SET', values: [tenantId] },
    subsystem_ids: { mode: 'ALL', values: [] },
    node_prefixes: [`/tenants/${tenantId}/`],
    max_blast_radius_tier: 'HIGH',
  };
}

function buildProvisionInput(params: {
  auth: ReturnType<typeof createTestAuthority>;
  engagementId: string;
  tenantId: string;
  resourceScope?: ResourceScopeDescriptor;
  parentActions?: string[];
  parentResourceScope?: ResourceScopeDescriptor;
}): ProvisionTenantWorkspaceInput {
  const resourceScope = params.resourceScope ?? buildTenantResourceScope(params.tenantId);
  const parentResourceScope = params.parentResourceScope ?? {
    tenant_ids: { mode: 'ALL', values: [] },
    subsystem_ids: { mode: 'ALL', values: [] },
    node_prefixes: ['*'],
    max_blast_radius_tier: 'HIGH',
  };
  const parentToken = mintRootToken({
    auth: params.auth,
    tokenId: `tok-parent-${params.engagementId}`,
    subject: params.auth.agentPrincipal,
    actions: params.parentActions ?? [
      'OC-CAP-DELIV-TENANT-PROVISION',
      'OC-CAP-DELIV-PIPELINE-RUN',
      'OC-CAP-DELIV-TRIAGE',
      'OC-CAP-DELIV-CUTOVER-LAUNCH',
      'OC-CAP-DELIV-TELEMETRY-PUBLISH',
      'OC-CAP-CUTOVER-INIT',
      'OC-CAP-CUTOVER-ADVANCE',
      'OC-CAP-FSM-INSTANCE-CREATE',
      'OC-CAP-FSM-TRANSITION-EXECUTE',
    ],
    resourceScope: parentResourceScope,
  });

  const baseInput: ProvisionTenantWorkspaceInput = {
    engagement_id: params.engagementId,
    tenant_id: params.tenantId,
    isolation_mode: 'CRYPTOGRAPHIC_TENANT_PREFIX',
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: resourceScope,
    parent_cap_chain: [parentToken],
    delegate_principal: params.auth.agentPrincipal,
    issuer_signature: {
      sig_alg: 'ed25519',
      key_id: params.auth.agentPrincipal.key_id,
      key_epoch: params.auth.agentPrincipal.key_epoch,
      signature_hex: '00',
    },
    revocation_frontier: params.auth.revocationFrontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    eval_time_ns: EVAL_TIME_NS,
  };

  const spec = buildTenantWorkspaceTokenSpec(baseInput);
  baseInput.issuer_signature = signDigestEd25519(
    spec.tokenDigest,
    params.auth.agentPrincipal,
    params.auth.agentKp.privateKeyPem
  );

  return baseInput;
}

describe('@objectcore/company-delivery (S25 OC-CTR-DELIV-001)', () => {
  it('enforces INV-DELIV-001 cryptographic tenant isolation and rejects cross-tenant / wildcard scopes', () => {
    const auth = createTestAuthority();
    const app = createDeliveryTeamApp({
      rootKeySet: auth.rootKeySet,
      revocationFrontier: auth.revocationFrontier,
    });

    const validInput = buildProvisionInput({
      auth,
      engagementId: 'eng-acme-1',
      tenantId: 'acme',
    });

    const workspace = app.ProvisionTenantMigrationWorkspace(validInput);
    expect(workspace.engagement_id).toBe('eng-acme-1');
    expect(workspace.tenant_id).toBe('acme');
    expect(workspace.phase).toBe('WORKSPACE_PROVISIONED');
    expect(workspace.branch.branch_id).not.toBe('trunk');
    expect(workspace.tenant_cap_token.resource_scope.tenant_ids).toEqual({
      mode: 'EXACT_SET',
      values: ['acme'],
    });
    expect(workspace.tenant_cap_token.resource_scope.node_prefixes).toEqual(['/tenants/acme/']);
    expect(app.getEvents().map((e) => e.event_id)).toContain(
      'OC-EVT-DELIV-WORKSPACE-PROVISIONED'
    );

    // Reject ALL tenant_ids
    expect(() =>
      app.ProvisionTenantMigrationWorkspace(
        buildProvisionInput({
          auth,
          engagementId: 'eng-bad-all',
          tenantId: 'acme',
          resourceScope: {
            tenant_ids: { mode: 'ALL', values: [] },
            subsystem_ids: { mode: 'ALL', values: [] },
            node_prefixes: ['/tenants/acme/'],
            max_blast_radius_tier: 'LOW',
          },
        })
      )
    ).toThrowError(/E_DELIV_CROSS_TENANT_LEAK_BLOCKED/);

    // Reject cross-tenant tenant_ids
    expect(() =>
      app.ProvisionTenantMigrationWorkspace(
        buildProvisionInput({
          auth,
          engagementId: 'eng-bad-cross',
          tenantId: 'acme',
          resourceScope: {
            tenant_ids: { mode: 'EXACT_SET', values: ['acme', 'globex'] },
            subsystem_ids: { mode: 'ALL', values: [] },
            node_prefixes: ['/tenants/acme/'],
            max_blast_radius_tier: 'LOW',
          },
        })
      )
    ).toThrowError(/E_DELIV_CROSS_TENANT_LEAK_BLOCKED/);

    // Reject delimiter-unsafe prefix (/tenants/acme_2/ for tenant acme)
    expect(() =>
      app.ProvisionTenantMigrationWorkspace(
        buildProvisionInput({
          auth,
          engagementId: 'eng-bad-prefix',
          tenantId: 'acme',
          resourceScope: {
            tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
            subsystem_ids: { mode: 'ALL', values: [] },
            node_prefixes: ['/tenants/acme_2/'],
            max_blast_radius_tier: 'LOW',
          },
        })
      )
    ).toThrowError(/E_DELIV_CROSS_TENANT_LEAK_BLOCKED/);

    // Reject non-tenant root prefix
    expect(() =>
      app.ProvisionTenantMigrationWorkspace(
        buildProvisionInput({
          auth,
          engagementId: 'eng-bad-root',
          tenantId: 'acme',
          resourceScope: {
            tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
            subsystem_ids: { mode: 'ALL', values: [] },
            node_prefixes: ['/shared/'],
            max_blast_radius_tier: 'LOW',
          },
        })
      )
    ).toThrowError(/E_DELIV_TENANT_ISOLATION_VIOLATION/);
  });

  it('executes full end-to-end migration delivery pipeline: intake -> M3 Seam (a) -> ingest/lift -> triage -> M3 Seam (b) -> telemetry', async () => {
    const auth = createTestAuthority();
    const adapterId = 'ref-dxp';
    const spiAdapter = new ReferenceSpiAdapter(adapterId);

    const app = createDeliveryTeamApp({
      rootKeySet: auth.rootKeySet,
      revocationFrontier: auth.revocationFrontier,
      trustedVerifiers: auth.trustedVerifiers,
      adapters: { [adapterId]: spiAdapter },
      strictAdapterLookup: true,
      verifierPrivateKey: auth.verifierKp.privateKeyPem,
      verifierPrivateKeysByKeyId: {
        [auth.verifierPrincipal.key_id]: auth.verifierKp.privateKeyPem,
        [auth.telemetryVerifierPrincipal.key_id]: auth.telemetryVerifierKp.privateKeyPem,
      },
      telemetryVerifier: {
        principal: auth.telemetryVerifierPrincipal,
        privateKeyPem: auth.telemetryVerifierKp.privateKeyPem,
        proposerPrincipalId: auth.agentPrincipal.id,
      },
      evaluateShadow: () => ({
        samples_evaluated: 200,
        shadow_parity_score: 0.99,
        critical_diff_faults: 0,
        cdc_lag_ms: 25,
      }),
      getCohortSlaMetrics: ({ cohortPlan }) => ({
        cohort_index: 0,
        cohort_id: cohortPlan.cohorts[0].cohort_id,
        p99_ms: 45,
        error_5xx_rate: 0.0001,
        all_cohorts_sla_green: true,
      }),
    });

    // 1. Autonomous Engagement Intake with S21 AutonomyBudget validation
    const policyBody = {
      policy_id: 'pol-deliv-1',
      m_of_n_threshold: 1,
      eligible_root_count_n: 2,
      root_key_set: auth.rootKeySet,
      role_bindings: [
        { principal: auth.rootPrincipal, roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER'] as const },
      ],
      immutable_l0_packages: ['@objectcore/tcb-kernel'],
      emergency_frozen: false,
    };
    const policyDigest = computePolicyContractDigest(policyBody as unknown as ConstitutionalPolicyContract, 'blake3-256');
    const policy: ConstitutionalPolicyContract = {
      ...policyBody,
      role_bindings: policyBody.role_bindings.map((r) => ({
        principal: r.principal,
        roles: [...r.roles],
      })),
      policy_digest: policyDigest,
      quorum_attestation: {
        attestation_id: 'q-pol-1',
        ceremony_kind: 'GENESIS_BOOT',
        target_digest: policyDigest,
        policy_id: 'pol-deliv-1',
        threshold_m: 1,
        eligible_root_count_n: 2,
        root_set_digest: auth.rootKeySet.root_set_digest,
        nonce: 'nonce-pol-1',
        issued_at_tx: NOW_TX,
        expires_at_tx: NOW_TX + 1000,
        issued_at_utc_ms: NOW_UTC_MS,
        expires_at_utc_ms: NOW_UTC_MS + 86_400_000,
        signatures: [],
      },
    };

    const budgetBody = {
      budget_id: 'budget-deliv-1',
      team_id: 'DELIVERY' as const,
      lattice_scope: ALL_LATTICE_SCOPE,
      max_autonomy_tier: 'A3' as const,
      max_blast_radius_tier: 'HIGH' as const,
      max_impact_score_bps: 5000,
      max_daily_compute_usd_cents: 100_000,
      max_daily_external_spend_usd_cents: 50_000,
      max_concurrent_speculative_branches: 10,
      min_neurosymbolic_confidence_bps: 8000,
      required_quorum_m: 1,
      mandatory_hmc_actions: ['TENANT_CUTOVER_DECOMMISSION' as const],
      effective_tx: NOW_TX,
    };
    const autonomyBudget: AutonomyBudget = {
      ...budgetBody,
      budget_digest: computeAutonomyBudgetDigest(budgetBody, 'blake3-256'),
    };

    const budgetEvalToken = mintRootToken({
      auth,
      tokenId: 'tok-budget-eval-intake',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-GOV-BUDGET-EVAL'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S21'] },
        node_prefixes: ['/subsystems/s21'],
        max_blast_radius_tier: 'HIGH',
      },
    });

    const intake = app.intakeCustomerEngagement({
      workspace_input: buildProvisionInput({
        auth,
        engagementId: 'eng-full-1',
        tenantId: 'tenant-alpha',
      }),
      budget_evaluation: {
        policy,
        autonomy_budget: autonomyBudget,
        proposer_principal_id: auth.agentPrincipal.id,
        action_class: 'POLICY_PROMOTE',
        requested_autonomy_tier: 'A2',
        computed_blast_radius_tier: 'MEDIUM',
        neurosymbolic_confidence_bps: 9200,
        daily_compute_used_usd_cents: 1000,
        daily_external_spend_used_usd_cents: 0,
        current_speculative_branches: 1,
        budget_delta: {
          compute_usd_cents: 500,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 1000,
        },
        target_branch_id: 'br-intake-preview',
        subject_entity_id: 'eng-full-1',
        subject_digest: makeZeroDigest('proposal'),
        transition_ref: {
          machine_id: 'OC-FSM-DELIVERY',
          instance_id: 'inst-1',
          event_type: 'INTAKE',
          expected_seq_num: 0,
        },
        attached_proof_receipts: [],
        proof_bundle_digest: makeZeroDigest('proof-node'),
        rollback_plan_hash: makeZeroDigest('proposal'),
        revocation_frontier: auth.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [budgetEvalToken],
      },
    });

    expect(intake.budget_evaluation?.verdict).toBe('ADMIT_AUTONOMOUS');
    const workspace = intake.workspace;

    // 2. AdmitSourceAdapterForDelivery (Closing M3 Seam (a))
    const conn: ConnectionSpec = {
      connection_id: 'conn-ref-1',
      adapter_id: adapterId,
      base_endpoint: 'https://example.com',
      auth_secret_ref: 'vault://secrets/tenant-alpha/ro',
      environment_kind: 'prod_readonly',
      read_only_enforced: true,
      probe_dry_run_headers: { 'x-oc-dry-run': 'true' },
      max_concurrency: 2,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: {},
    };

    const routeProbes: RouteProbeSet = {
      probe_set_id: 'probes-1',
      routes: [{ path: '/home', query: '', locales: ['en-US'] }],
      persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: null }],
      synthetic_form_probes: [],
      synthetic_search_probes: [],
      viewport_profiles: ['desktop_1440'],
      require_non_mutating_marker: true,
    };

    const capManifest = await spiAdapter.probe({ conn });
    const conformanceReport = await spiAdapter.selfTestConformance({
      fixture: {
        fixture_id: 'fix-1',
        ir_version: '1.0.0',
        expected_domains: ['schemas_content'],
        source_mock_bundle_ref: {
          blob_id: 'mock-bundle-1',
          content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: '0'.repeat(64) },
          byte_length: 0,
          media_type: 'application/json',
          storage_scheme: 'inline-b64',
        },
        expected_route_probes: routeProbes,
        inject_faults: [],
      },
    });

    const artifactDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { adapter_id: adapterId, version: '1.0.0' },
    });

    const manifestWithoutDigest = {
      extension_id: adapterId,
      family: 'OC-REG-DXP-ADAPTER' as const,
      target_layer: 3,
      target_ring: 'L3-adapter-ring' as const,
      semver: '1.0.0',
      host_contract_id: 'OC-CTR-SPI-001',
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-SPI-PROBE', 'OC-CAP-SPI-SNAPSHOT'],
      lattice_scope: ALL_LATTICE_SCOPE,
      artifact_digest: artifactDigest,
      author_principal: auth.verifierPrincipal,
    };
    const manifestDigest = computeExtensionManifestDigest(manifestWithoutDigest);
    const extensionManifest: ExtensionManifest = {
      ...manifestWithoutDigest,
      manifest_digest: manifestDigest,
      author_signature: signDigestEd25519(
        manifestDigest,
        auth.verifierPrincipal,
        auth.verifierKp.privateKeyPem
      ),
    };

    const adapterProofBundle = buildAdapterProofBundle({
      auth,
      artifactDigest,
      bundleId: 'bundle-adapter-ref-1',
    });

    const admitCapToken = mintRootToken({
      auth,
      tokenId: 'tok-admit-adapter-1',
      subject: auth.agentPrincipal,
      actions: [
        'OC-CAP-DELIV-ADAPTER-ADMIT',
        'OC-CAP-EXT-REGISTER',
        'OC-CAP-EXT-READ',
        'OC-CAP-PROOF-READ',
      ],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S04', 'S14', 'S25'] },
        node_prefixes: ['/subsystems/s04', '/subsystems/s14', '/subsystems/s25'],
        max_blast_radius_tier: 'LOW',
      },
    });

    const admission = app.AdmitSourceAdapterForDelivery({
      engagement_id: workspace.engagement_id,
      descriptor: {
        target_registry_family: 'OC-REG-DXP-ADAPTER',
        adapter_id: adapterId,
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
      trusted_verifiers: auth.trustedVerifiers,
      root_key_set: auth.rootKeySet,
      revocation_frontier: auth.revocationFrontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [admitCapToken],
    });

    expect(admission.active_binding.status).toBe('ACTIVE');
    expect(admission.registration_receipt.family).toBe('OC-REG-DXP-ADAPTER');

    // 3. ExecuteTenantIngestAndLift
    const scopeFilter: ScopeFilter = {
      site_keys: ['default'],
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
      max_items_per_chunk: 500,
    };
    const liftPolicy: LiftPolicy = {
      dedup_phash_max_hamming: 4,
      dedup_semantic_min_cosine: 0.9,
      overlap_policy: 'REPLACE_SLICE',
      auto_repair_workflow_cycles: false,
      max_workflow_retry_bound: 8,
      drop_policy_rules: [],
    };
    const brlcPolicy: BRLCInferencePolicy = {
      default_brand: '*',
      default_region: '*',
      default_locale: 'en-US',
      default_channel: '*',
      axis_priority: ['B', 'R', 'L', 'C'],
      allow_auto_override_from_route_rank: true,
    };

    const liftReport = await app.ExecuteTenantIngestAndLift({
      workspace,
      adapter_family: 'OC-REG-DXP-ADAPTER',
      adapter_extension_id: adapterId,
      connection: conn,
      scope_filter: scopeFilter,
      route_probes: routeProbes,
      lift_policy: liftPolicy,
      brlc_policy: brlcPolicy,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
    });

    expect(liftReport.trace_completeness_verified).toBe(true);
    expect(liftReport.lift_result.branch_id).toBe(workspace.branch.branch_id);

    // 4. TriageMigrationConflictsAndQuarantines (resolved via attestations/waivers)
    const triageReport: TriageResolutionReport =
      app.TriageMigrationConflictsAndQuarantines({
        workspace,
        conflict_tickets: [],
        quarantined_effects: [],
        resolution_attestations: [],
        parity_waivers: [],
        approval_inputs: [],
      });

    expect(triageReport.cutover_ready).toBe(true);
    expect(triageReport.unresolved_blockers).toBe(0);

    // 5. CertifyAndLaunchTenantCutover (Closing M3 Seam (b))
    const parityCertifyToken = mintRootToken({
      auth,
      tokenId: 'tok-parity-certify-1',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-PARITY-CERTIFY', 'OC-CAP-PARITY-VERIFY'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S13'] },
        node_prefixes: ['/subsystems/s13'],
        max_blast_radius_tier: 'HIGH',
      },
    });

    const parityPolicy: ParityThresholdPolicy = {
      max_redirect_hops: 5,
      min_dom_structural_score: 0.85,
      max_perceptual_diff_ratio: 0.1,
      min_search_topk_overlap: 0.8,
      require_agent_surface_parity: false,
      forbid_critical_waivers: true,
      max_waivable_severity: 'HIGH',
      max_certificate_ttl_ms: 86_400_000,
    };

    const cohortPlan: CutoverCohortPlan = {
      plan_id: 'plan-alpha-1',
      total_cohorts: 1,
      cohorts: [
        {
          cohort_index: 0,
          cohort_id: 'cohort-all',
          traffic_pct: 100,
          route_prefixes: ['/'],
          lattice_scope: ALL_LATTICE_SCOPE,
          write_authority_mode: 'COHORT_WRITE_LOCK',
          precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
          max_p99_ms: 250,
          max_5xx_rate: 0.01,
        },
      ],
      min_shadow_window_secs: 60,
      min_shadow_parity_score: 0.95,
      max_cdc_lag_ms: 500,
      min_full_soak_secs: 60,
      legacy_origin_digest: makeZeroDigest('ir-bundle'),
      objectcore_origin_digest: makeZeroDigest('branch'),
    };

    const baseCutoverInput: LaunchTenantCutoverInput = {
      workspace,
      triage_report: triageReport,
      generate_cert_input: {
        ir_bundle: liftReport.ir_bundle,
        baseline_bundle: liftReport.behavioral_baseline,
        traffic_corpus: {
          corpus_id: 'corpus-1',
          urls: ['https://example.com/home'],
          expected_statuses: { 'https://example.com/home': 200 },
        },
        trace_map: liftReport.lift_result.trace_map,
        dedup_ledger: liftReport.lift_result.dedup_ledger,
        quarantined_effects: [],
        r1_branch_id: workspace.branch.branch_id,
        r1_branch_commit_hash: liftReport.lift_result.branch_commit_hash,
        lattice_scope: ALL_LATTICE_SCOPE,
        policy: parityPolicy,
        candidate_waivers: [],
        proposer_principal_id: auth.agentPrincipal.id,
        verifier_principal: auth.verifierPrincipal,
        root_key_set: auth.rootKeySet,
        revocation_frontier: auth.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: parityCertifyToken,
      },
      proposer_principal_id: auth.agentPrincipal.id,
      verifier_principal: auth.verifierPrincipal,
      route_table: liftReport.ir_bundle.routes,
      cohort_plan: cohortPlan,
      dual_origin_ready: true,
      committed_merkle_roots: [],
      trusted_verifiers: auth.trustedVerifiers,
      root_key_set: auth.rootKeySet,
      revocation_frontier: auth.revocationFrontier,
      issuer_signature: {
        sig_alg: 'ed25519',
        key_id: auth.agentPrincipal.key_id,
        key_epoch: auth.agentPrincipal.key_epoch,
        signature_hex: '00',
      },
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
    };

    const parentChain = [workspace.tenant_cap_token];
    const cutoverSpec = buildCutoverTokenSpec(baseCutoverInput, parentChain);
    baseCutoverInput.issuer_signature = signDigestEd25519(
      cutoverSpec.tokenDigest,
      auth.agentPrincipal,
      auth.agentKp.privateKeyPem
    );

    const launchOutcome = app.CertifyAndLaunchTenantCutover(baseCutoverInput);
    expect(launchOutcome.provisioned_cutover_actions).toEqual([...CUTOVER_PROVISIONED_ACTIONS]);
    expect(launchOutcome.parity_certificate.verdict).toBe('PASS');
    expect(launchOutcome.cutover_session.active_stage).toBe('SHADOW_EVAL');

    // 6. PublishAnonymizedPatternAndTelemetry (INV-DELIV-006, INV-DELIV-007)
    const gateToken = mintRootToken({
      auth,
      tokenId: 'tok-decide-gate-1',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-DECIDE-GATE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S05'] },
        node_prefixes: ['/subsystems/s05'],
        max_blast_radius_tier: 'LOW',
      },
    });

    const memWriteToken = mintRootToken({
      auth,
      tokenId: 'tok-mem-write-1',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-MEM-WRITE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S08'] },
        node_prefixes: ['/subsystems/s08'],
        max_blast_radius_tier: 'LOW',
      },
    });

    const telemetryCapToken = mintRootToken({
      auth,
      tokenId: 'tok-telemetry-pub-1',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-DELIV-TELEMETRY-PUBLISH', 'OC-CAP-GOV-TELEMETRY-WRITE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S21', 'S25'] },
        node_prefixes: ['/subsystems/s21', '/subsystems/s25'],
        max_blast_radius_tier: 'LOW',
      },
    });

    const piiInvariant: SymbolicVetoInvariant = {
      invariant_id: 'inv-no-pii-pattern',
      dialect: 'CONJUNCTIVE_PREDICATE',
      rule_ast: {
        allowed_action_kinds: ['PUBLISH_ANONYMIZED_PATTERN'],
        required_payload_keys: ['pattern_kind', 'pii_scrubbed_attestation_digest'],
      },
      lattice_scope: ALL_LATTICE_SCOPE,
      hard_veto_error_code: 'E_DELIV_PII_OR_TENANT_LEAK',
      max_solver_steps: 256,
    };

    const scrubDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: { scrubbed: true, pattern: 'article_composition_lca' },
    });

    const emptyProjection: ResolvedProjection = {
      tx_commit_hash: makeZeroDigest('branch'),
      target_coord: ALL_LATTICE_COORD,
      resolved_nodes: [],
      resolved_edges: [],
      provenance_traces: [],
      projection_digest: makeZeroDigest('branch'),
    };

    const metricsDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: { lifted_entities: 1, trace_complete: true },
    });

    const telemetryBody = {
      event_id: 'evt-deliv-outcome-1',
      team_id: 'DELIVERY' as const,
      outcome_kind: 'MIGRATION_CUTOVER' as const,
      target_branch_id: workspace.branch.branch_id,
      lattice_scope: ALL_LATTICE_SCOPE,
      autonomy_tier: 'A2' as const,
      blast_radius_tier: 'LOW' as const,
      proof_bundle_verification: null,
      memory_class: 'PROCEDURAL' as const,
      memory_id: 'mem-pattern-1',
      metrics_map_digest: metricsDigest,
      success: true,
      recorded_at_tx: NOW_TX,
      recorded_at_ns: EVAL_TIME_NS,
      producer_principal: auth.agentPrincipal,
    };
    const telemetryEventDigest = computeOutcomeTelemetryEventDigest(telemetryBody, 'blake3-256');
    const telemetrySig = signDigestEd25519(
      telemetryEventDigest,
      auth.agentPrincipal,
      auth.agentKp.privateKeyPem
    );

    const validWindow: ValidWindow = {
      valid_from_ns: EVAL_TIME_NS,
      valid_to_ns: null,
    };

    const telemetryInput: EmitOutcomeTelemetryInput = {
      event_id: telemetryBody.event_id,
      team_id: 'DELIVERY',
      outcome_kind: 'MIGRATION_CUTOVER',
      target_branch_id: workspace.branch.branch_id,
      lattice_scope: ALL_LATTICE_SCOPE,
      autonomy_tier: 'A2',
      blast_radius_tier: 'LOW',
      proof_bundle_verification: null,
      memory_class: 'PROCEDURAL',
      memory_id: 'mem-pattern-1',
      metrics_map_digest: metricsDigest,
      success: true,
      producer_principal: auth.agentPrincipal,
      producer_signature: telemetrySig,
      root_key_set: auth.rootKeySet,
      revocation_frontier: auth.revocationFrontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      now_ns: EVAL_TIME_NS,
      cap_token_chain: [telemetryCapToken],
    };

    const publishInput: PublishDeliveryTelemetryInput = {
      engagement_id: workspace.engagement_id,
      pii_gate_input: {
        tx_commit_hash: workspace.branch.head_merkle_root,
        target_coord: ALL_LATTICE_COORD,
        invariants: [piiInvariant],
        candidates: [
          {
            action_id: 'cand-pattern-1',
            action_kind: 'PUBLISH_ANONYMIZED_PATTERN',
            target_entity_id: 'pattern-article-lca',
            target_coord: ALL_LATTICE_COORD,
            payload: {
              pattern_kind: 'layout_composition_lca',
              pii_scrubbed_attestation_digest: scrubDigest.digest_hex,
            },
            estimated_blast_radius: 'LOW',
            required_claim_ids: [],
          },
        ],
        projection: emptyProjection,
        fail_if_all_vetoed: true,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: gateToken,
      },
      memory_write: {
        memory_id: 'mem-pattern-1',
        tenant_id: 'delivery-anonymized',
        memory_class: 'PROCEDURAL',
        lattice_coord: ALL_LATTICE_COORD,
        valid_window: validWindow,
        ttl_expires_at_ns: EVAL_TIME_NS + 86_400_000 * 1_000_000,
        source_tx_commit: workspace.branch.head_merkle_root,
        author_principal: auth.agentPrincipal,
        context_vector: {
          context_id: 'ctx-pattern-1',
          target_coord: ALL_LATTICE_COORD,
          pii_free_features: { compression_ratio: 1 },
          pii_scrubbed_attestation_digest: scrubDigest,
          bucket_cohort_id: 'cohort-anonymous',
        },
        symbolic_invariants: [],
        proof_receipts: [launchOutcome.parity_certificate.parity_proof_receipt],
        payload: {
          pattern_kind: 'layout_composition_lca',
          pii_scrubbed_attestation_digest: scrubDigest.digest_hex,
        },
        causal_utility_bps: 2500,
        pinned: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: memWriteToken,
      },
      telemetry_input: telemetryInput,
    };

    const telemetryOutcome = app.PublishAnonymizedPatternAndTelemetry(publishInput);
    expect(telemetryOutcome.memory_write_result.quarantined).toBe(false);
    expect(telemetryOutcome.telemetry_event.team_id).toBe('DELIVERY');
    expect(telemetryOutcome.telemetry_event.memory_class).toBe('PROCEDURAL');

    const eventIds = app.getEvents().map((e) => e.event_id);
    expect(eventIds).toEqual([
      'OC-EVT-DELIV-WORKSPACE-PROVISIONED',
      'OC-EVT-DELIV-ADAPTER-ADMITTED',
      'OC-EVT-DELIV-PIPELINE-LIFTED',
      'OC-EVT-DELIV-CUTOVER-LAUNCHED',
      'OC-EVT-DELIV-OUTCOME-PUBLISHED',
    ]);
  });

  it('rejects M3 Seam (a) invalid adapter submissions (ready_for_s14_admission=false, digest mismatch, L0 target)', async () => {
    const auth = createTestAuthority();
    const adapterId = 'ref-dxp-bad';
    const spiAdapter = new ReferenceSpiAdapter(adapterId);
    const app = createDeliveryTeamApp({
      rootKeySet: auth.rootKeySet,
      revocationFrontier: auth.revocationFrontier,
      trustedVerifiers: auth.trustedVerifiers,
    });

    const conn: ConnectionSpec = {
      connection_id: 'conn-1',
      adapter_id: adapterId,
      base_endpoint: 'https://legacy.example.com',
      auth_secret_ref: 'vault://sec/ro',
      environment_kind: 'prod_readonly',
      read_only_enforced: true,
      probe_dry_run_headers: {},
      max_concurrency: 1,
      rate_limit_rps: 5,
      timeout_ms: 5000,
      extension_config: {},
    };
    const capManifest = await spiAdapter.probe({ conn });
    const conformance = await spiAdapter.selfTestConformance({
      fixture: {
        fixture_id: 'f1',
        ir_version: '1.0.0',
        expected_domains: ['schemas_content'],
        source_mock_bundle_ref: {
          blob_id: 'mock-bad-1',
          content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: '0'.repeat(64) },
          byte_length: 0,
          media_type: 'application/json',
          storage_scheme: 'inline-b64',
        },
        expected_route_probes: {
          probe_set_id: 'probes-bad-1',
          routes: [{ path: '/home', query: '', locales: ['en-US'] }],
          persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: null }],
          synthetic_form_probes: [],
          synthetic_search_probes: [],
          viewport_profiles: ['desktop_1440'],
          require_non_mutating_marker: true,
        },
        inject_faults: [],
      },
    });

    const artifactDigest = makeZeroDigest('node');
    const manifestBody = {
      extension_id: adapterId,
      family: 'OC-REG-DXP-ADAPTER' as const,
      target_layer: 3,
      target_ring: 'L3-adapter-ring' as const,
      semver: '1.0.0',
      host_contract_id: 'OC-CTR-SPI-001',
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-SPI-PROBE'],
      lattice_scope: ALL_LATTICE_SCOPE,
      artifact_digest: artifactDigest,
      author_principal: auth.verifierPrincipal,
    };
    const manifestDigest = computeExtensionManifestDigest(manifestBody);
    const manifest: ExtensionManifest = {
      ...manifestBody,
      manifest_digest: manifestDigest,
      author_signature: signDigestEd25519(
        manifestDigest,
        auth.verifierPrincipal,
        auth.verifierKp.privateKeyPem
      ),
    };
    const proofBundle = buildAdapterProofBundle({
      auth,
      artifactDigest,
      bundleId: 'bundle-bad-1',
    });

    const admitCap = mintRootToken({
      auth,
      tokenId: 'tok-admit-bad',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-DELIV-ADAPTER-ADMIT', 'OC-CAP-EXT-REGISTER'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S14', 'S25'] },
        node_prefixes: ['/subsystems/s14', '/subsystems/s25'],
        max_blast_radius_tier: 'LOW',
      },
    });

    expect(() =>
      app.AdmitSourceAdapterForDelivery({
        engagement_id: 'eng-bad-admit',
        descriptor: {
          target_registry_family: 'OC-REG-DXP-ADAPTER',
          adapter_id: adapterId,
          adapter_semver: '1.0.0',
          spi_contract_semver: '1.0.0',
          capability_manifest: capManifest,
          conformance_report_digest: conformance.report_digest,
        },
        conformance_report_digest: conformance.report_digest,
        extension_manifest: manifest,
        ready_for_s14_admission: false,
        proof_bundle: proofBundle,
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: auth.trustedVerifiers,
        root_key_set: auth.rootKeySet,
        revocation_frontier: auth.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [admitCap],
      })
    ).toThrowError(/E_DELIV_ADAPTER_SUBMISSION_INVALID/);

    // L0 target manifest must fail with E_DELIV_S14_ADMISSION_REJECTED
    expect(() =>
      app.AdmitSourceAdapterForDelivery({
        engagement_id: 'eng-bad-l0',
        descriptor: {
          target_registry_family: 'OC-REG-DXP-ADAPTER',
          adapter_id: adapterId,
          adapter_semver: '1.0.0',
          spi_contract_semver: '1.0.0',
          capability_manifest: capManifest,
          conformance_report_digest: conformance.report_digest,
        },
        conformance_report_digest: conformance.report_digest,
        extension_manifest: {
          ...manifest,
          target_layer: 0,
          target_ring: 'L0-immutable-tcb',
        },
        ready_for_s14_admission: true,
        proof_bundle: proofBundle,
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: auth.trustedVerifiers,
        root_key_set: auth.rootKeySet,
        revocation_frontier: auth.revocationFrontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [admitCap],
      })
    ).toThrowError(/E_DELIV_S14_ADMISSION_REJECTED/);
  });

  it('enforces INV-DELIV-003 fail-closed triage, AXIOM-TCB-07, and 4-action cutover cap provisioning', () => {
    const auth = createTestAuthority();
    const app = createDeliveryTeamApp({
      rootKeySet: auth.rootKeySet,
      revocationFrontier: auth.revocationFrontier,
      trustedVerifiers: auth.trustedVerifiers,
    });

    const workspace = app.ProvisionTenantMigrationWorkspace(
      buildProvisionInput({
        auth,
        engagementId: 'eng-triage-1',
        tenantId: 'tenant-beta',
        // Deliberately omit OC-CAP-FSM-TRANSITION-EXECUTE to test E_DELIV_CUTOVER_CAP_PROVISION_FAILED later
        parentActions: [
          'OC-CAP-DELIV-TENANT-PROVISION',
          'OC-CAP-DELIV-TRIAGE',
          'OC-CAP-DELIV-CUTOVER-LAUNCH',
          'OC-CAP-CUTOVER-INIT',
          'OC-CAP-CUTOVER-ADVANCE',
          'OC-CAP-FSM-INSTANCE-CREATE',
        ],
      })
    );

    const conflictHash = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { conflict: 'c1' },
    });
    const attestationBody = {
      conflict_hash: conflictHash,
      resolution_strategy: 'EXPLICIT_OVERRIDE' as const,
    };
    const attDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(attestationBody),
    });
    const resolvedTicket: ConflictTicket = {
      ticket_id: 'tkt-resolved-1',
      conflict_hash: conflictHash,
      conflict_kind: 'CONFLICT_TEMPORAL_OVERLAP',
      affected_ir_nodes: ['oc:ir:schemas_content:1234'],
      lattice_coord: ALL_LATTICE_COORD,
      competing_assertions: [makeZeroDigest('node')],
      status: 'OPEN',
      resolution_attestation_digest: null,
    };
    const resolutionAttestation: ResolutionAttestation = {
      conflict_hash: conflictHash,
      resolution_strategy: 'EXPLICIT_OVERRIDE',
      signer: auth.verifierPrincipal,
      signature: signDigestEd25519(
        attDigest,
        auth.verifierPrincipal,
        auth.verifierKp.privateKeyPem
      ),
    };

    const unwaivedQuarantine: QuarantinedEffect = {
      quarantine_id: 'q-unwaived-1',
      ir_node_id: 'oc:ir:compositions:opaque-1',
      reason: 'OPAQUE_IMPERATIVE_NODE',
      opaque_fragment_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'a'.repeat(64) },
      source_provenance_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'proof-node',
        profile: 'OC-CANON-JSON-v1',
        value: { q: 'unwaived' },
      }),
      inferred_io_contract: { reads: [], writes: [] },
      pii_classification: 'NONE',
      remediation_path: 'HMC_WAIVER',
      s02_artifact_node_id: 's02:node:q-1',
    };

    const approvalCap = mintRootToken({
      auth,
      tokenId: 'tok-gov-approval-1',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-GOV-APPROVAL-CREATE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S21'] },
        node_prefixes: ['/subsystems/s21'],
        max_blast_radius_tier: 'HIGH',
      },
    });

    const signoffReceipt = buildSignedReceipt({
      receiptId: 'rcpt-signoff-1',
      proofKind: 'SIGNOFF_ATTESTATION',
      artifactDigest: unwaivedQuarantine.source_provenance_digest,
      predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
      verifierPrincipal: auth.verifierPrincipal,
      verifierPrivateKeyPem: auth.verifierKp.privateKeyPem,
      proposerPrincipalId: auth.agentPrincipal.id,
    });

    const fsmSpec: StatechartSpec = {
      machine_id: 'OC-FSM-TRIAGE',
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
          payload_schema_id: 'OC-SCHEMA-TRIAGE-ESCALATE',
          is_internal: false,
        },
      ],
      guards: [
        {
          guard_id: 'g-escalate',
          predicate_expr: { kind: 'AND', operands: [] },
          required_proofs: [],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null,
        },
      ],
      transitions: [
        {
          transition_id: 'tr-escalate',
          from_state: 'OPEN',
          event_type: 'ESCALATE_HMC',
          guard_id: 'g-escalate',
          priority: 10,
          to_state: 'ESCALATED',
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
      ],
    };
    const fsmCapToken = mintRootToken({
      auth,
      tokenId: 'tok-fsm-triage-1',
      subject: auth.agentPrincipal,
      actions: [
        'OC-CAP-FSM-SPEC-REGISTER',
        'OC-CAP-FSM-INSTANCE-CREATE',
        'OC-CAP-FSM-TRANSITION-EXECUTE',
      ],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S03'] },
        node_prefixes: ['/subsystems/s03'],
        max_blast_radius_tier: 'LOW',
      },
    });
    const specReceipt = app.getFsmEngine().RegisterStateMachine({
      spec: fsmSpec,
      max_states_checked: 64,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fsmCapToken,
    });
    app.getFsmEngine().InstantiateMachine({
      instance_id: 'inst-q-1',
      machine_id: 'OC-FSM-TRIAGE',
      spec_digest: specReceipt.spec_digest,
      subject_entity_id: unwaivedQuarantine.quarantine_id,
      subject_digest: unwaivedQuarantine.source_provenance_digest,
      lattice_coord: ALL_LATTICE_COORD,
      valid_window: { valid_from_ns: EVAL_TIME_NS, valid_to_ns: null },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fsmCapToken,
    });

    const approvalInput: CreateApprovalRequestInput = {
      request_id: 'apr-q-1',
      team_id: 'DELIVERY',
      proposer_principal_id: auth.agentPrincipal.id,
      action_class: 'POLICY_PROMOTE',
      target_branch_id: workspace.branch.branch_id,
      subject_entity_id: unwaivedQuarantine.quarantine_id,
      subject_digest: unwaivedQuarantine.source_provenance_digest,
      transition_ref: {
        machine_id: 'OC-FSM-TRIAGE',
        instance_id: 'inst-q-1',
        event_type: 'ESCALATE_HMC',
        expected_seq_num: 0,
      },
      lattice_scope: ALL_LATTICE_SCOPE,
      computed_blast_radius_tier: 'MEDIUM',
      attached_proof_receipts: [signoffReceipt],
      proof_bundle_digest: makeZeroDigest('proof-node'),
      rollback_plan_hash: makeZeroDigest('proposal'),
      budget_delta: {
        compute_usd_cents: 100,
        external_spend_usd_cents: 0,
        active_speculative_branches: 0,
        impact_score_bps: 100,
      },
      trusted_verifiers: auth.trustedVerifiers,
      root_key_set: auth.rootKeySet,
      revocation_frontier: auth.revocationFrontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [approvalCap],
    };

    const triage = app.TriageMigrationConflictsAndQuarantines({
      workspace,
      conflict_tickets: [resolvedTicket],
      quarantined_effects: [unwaivedQuarantine],
      resolution_attestations: [resolutionAttestation],
      parity_waivers: [],
      approval_inputs: [approvalInput],
    });

    expect(triage.resolved_count).toBe(1);
    expect(triage.unresolved_blockers).toBe(1);
    expect(triage.cutover_ready).toBe(false);
    expect(triage.escalated_requests).toHaveLength(1);
    expect(app.getEvents().some((e) => e.event_id === 'OC-EVT-DELIV-CONFLICT-ESCALATED')).toBe(
      true
    );

    // Cutover must block while unresolved_blockers > 0
    expect(() =>
      app.CertifyAndLaunchTenantCutover({
        workspace,
        triage_report: triage,
        generate_cert_input: {} as LaunchTenantCutoverInput['generate_cert_input'],
        proposer_principal_id: auth.agentPrincipal.id,
        verifier_principal: auth.verifierPrincipal,
        route_table: {} as LaunchTenantCutoverInput['route_table'],
        cohort_plan: {} as LaunchTenantCutoverInput['cohort_plan'],
        dual_origin_ready: true,
        committed_merkle_roots: [],
        trusted_verifiers: auth.trustedVerifiers,
        root_key_set: auth.rootKeySet,
        revocation_frontier: auth.revocationFrontier,
        issuer_signature: {
          sig_alg: 'ed25519',
          key_id: auth.agentPrincipal.key_id,
          key_epoch: auth.agentPrincipal.key_epoch,
          signature_hex: '00',
        },
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).toThrowError(/E_DELIV_UNRESOLVED_CONFLICTS_OR_QUARANTINE/);

    // Now waive the quarantine with a signed ParityWaiver
    const waiverBody = {
      waiver_id: 'waiver-q-1',
      discrepancy_digest: unwaivedQuarantine.source_provenance_digest,
      justification: 'Approved HMC waiver for opaque residual',
      signer: auth.verifierPrincipal,
      quorum_attestation: null,
      issued_at_utc_ms: NOW_UTC_MS,
      expires_at_utc_ms: NOW_UTC_MS + 3_600_000,
    };
    const waiverDigest = computeParityWaiverDigest(waiverBody, 'blake3-256');
    const waiver: ParityWaiver = {
      ...waiverBody,
      signature: signDigestEd25519(
        waiverDigest,
        auth.verifierPrincipal,
        auth.verifierKp.privateKeyPem
      ),
    };

    const clearedTriage = app.TriageMigrationConflictsAndQuarantines({
      workspace,
      conflict_tickets: [resolvedTicket],
      quarantined_effects: [unwaivedQuarantine],
      resolution_attestations: [resolutionAttestation],
      parity_waivers: [waiver],
      approval_inputs: [],
    });
    expect(clearedTriage.cutover_ready).toBe(true);
    expect(clearedTriage.unresolved_blockers).toBe(0);

    // Self-attestation (verifier_principal.id === proposer_principal_id) must fail AXIOM-TCB-07
    expect(() =>
      app.CertifyAndLaunchTenantCutover({
        workspace,
        triage_report: clearedTriage,
        generate_cert_input: {} as LaunchTenantCutoverInput['generate_cert_input'],
        proposer_principal_id: auth.verifierPrincipal.id,
        verifier_principal: auth.verifierPrincipal,
        route_table: {} as LaunchTenantCutoverInput['route_table'],
        cohort_plan: {} as LaunchTenantCutoverInput['cohort_plan'],
        dual_origin_ready: true,
        committed_merkle_roots: [],
        trusted_verifiers: auth.trustedVerifiers,
        root_key_set: auth.rootKeySet,
        revocation_frontier: auth.revocationFrontier,
        issuer_signature: {
          sig_alg: 'ed25519',
          key_id: auth.agentPrincipal.key_id,
          key_epoch: auth.agentPrincipal.key_epoch,
          signature_hex: '00',
        },
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).toThrowError(/E_DELIV_PARITY_GATE_FAILED/);
  });

  it('blocks emergency-frozen engagement intake, cross-tenant workspace reuse, and incomplete cutover actions', async () => {
    const auth = createTestAuthority();
    const adapterId = 'ref-dxp-2';
    const spiAdapter = new ReferenceSpiAdapter(adapterId);
    const app = createDeliveryTeamApp({
      rootKeySet: auth.rootKeySet,
      revocationFrontier: auth.revocationFrontier,
      trustedVerifiers: auth.trustedVerifiers,
      adapters: { [adapterId]: spiAdapter },
      verifierPrivateKey: auth.verifierKp.privateKeyPem,
      verifierPrivateKeysByKeyId: {
        [auth.verifierPrincipal.key_id]: auth.verifierKp.privateKeyPem,
      },
    });

    // 1. Emergency-frozen ConstitutionalPolicyContract blocks intakeCustomerEngagement
    const frozenPolicyBody = {
      policy_id: 'pol-frozen-1',
      m_of_n_threshold: 1,
      eligible_root_count_n: 1,
      root_key_set: auth.rootKeySet,
      role_bindings: [
        { principal: auth.rootPrincipal, roles: ['EMERGENCY_BREAKER'] as const },
      ],
      immutable_l0_packages: ['@objectcore/tcb-kernel'],
      emergency_frozen: true,
    };
    const frozenPolicyDigest = computePolicyContractDigest(
      frozenPolicyBody as unknown as ConstitutionalPolicyContract,
      'blake3-256'
    );
    const frozenPolicy: ConstitutionalPolicyContract = {
      ...frozenPolicyBody,
      role_bindings: frozenPolicyBody.role_bindings.map((r) => ({
        principal: r.principal,
        roles: [...r.roles],
      })),
      policy_digest: frozenPolicyDigest,
      quorum_attestation: {
        attestation_id: 'q-frozen-1',
        ceremony_kind: 'GENESIS_BOOT',
        target_digest: frozenPolicyDigest,
        policy_id: 'pol-frozen-1',
        threshold_m: 1,
        eligible_root_count_n: 1,
        root_set_digest: auth.rootKeySet.root_set_digest,
        nonce: 'nonce-frozen-1',
        issued_at_tx: NOW_TX,
        expires_at_tx: NOW_TX + 1000,
        issued_at_utc_ms: NOW_UTC_MS,
        expires_at_utc_ms: NOW_UTC_MS + 86_400_000,
        signatures: [],
      },
    };
    const budgetBody = {
      budget_id: 'budget-frozen-1',
      team_id: 'DELIVERY' as const,
      lattice_scope: ALL_LATTICE_SCOPE,
      max_autonomy_tier: 'A3' as const,
      max_blast_radius_tier: 'HIGH' as const,
      max_impact_score_bps: 5000,
      max_daily_compute_usd_cents: 100_000,
      max_daily_external_spend_usd_cents: 50_000,
      max_concurrent_speculative_branches: 10,
      min_neurosymbolic_confidence_bps: 8000,
      required_quorum_m: 1,
      mandatory_hmc_actions: [],
      effective_tx: NOW_TX,
    };
    const budget: AutonomyBudget = {
      ...budgetBody,
      budget_digest: computeAutonomyBudgetDigest(budgetBody, 'blake3-256'),
    };
    const evalToken = mintRootToken({
      auth,
      tokenId: 'tok-eval-frozen',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-GOV-BUDGET-EVAL'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S21'] },
        node_prefixes: ['/subsystems/s21'],
        max_blast_radius_tier: 'HIGH',
      },
    });

    expect(() =>
      app.intakeCustomerEngagement({
        workspace_input: buildProvisionInput({
          auth,
          engagementId: 'eng-frozen-1',
          tenantId: 'tenant-frozen',
        }),
        budget_evaluation: {
          policy: frozenPolicy,
          autonomy_budget: budget,
          proposer_principal_id: auth.agentPrincipal.id,
          action_class: 'POLICY_PROMOTE',
          requested_autonomy_tier: 'A2',
          computed_blast_radius_tier: 'LOW',
          neurosymbolic_confidence_bps: 9500,
          daily_compute_used_usd_cents: 0,
          daily_external_spend_used_usd_cents: 0,
          current_speculative_branches: 0,
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: 100,
          },
          target_branch_id: 'br-frozen',
          subject_entity_id: 'eng-frozen-1',
          subject_digest: makeZeroDigest('proposal'),
          transition_ref: {
            machine_id: 'OC-FSM-DELIVERY',
            instance_id: 'inst-frozen',
            event_type: 'INTAKE',
            expected_seq_num: 0,
          },
          attached_proof_receipts: [],
          proof_bundle_digest: makeZeroDigest('proof-node'),
          rollback_plan_hash: makeZeroDigest('proposal'),
          revocation_frontier: auth.revocationFrontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          eval_time_ns: EVAL_TIME_NS,
          cap_token_chain: [evalToken],
        },
      })
    ).toThrowError(/E_DELIV_UNAUTHORIZED_CAPABILITY/);

    // 2. Cross-tenant workspace spoofing & trunk rejection
    const wsA = app.ProvisionTenantMigrationWorkspace(
      buildProvisionInput({
        auth,
        engagementId: 'eng-iso-a',
        tenantId: 'tenant-iso-a',
      })
    );
    const spoofedWs = {
      ...wsA,
      tenant_id: 'tenant-iso-b',
      resource_scope: buildTenantResourceScope('tenant-iso-b'),
    };
    await expect(
      app.ExecuteTenantIngestAndLift({
        workspace: spoofedWs,
        adapter_family: 'OC-REG-DXP-ADAPTER',
        adapter_extension_id: adapterId,
        connection: {
          connection_id: 'conn-iso',
          adapter_id: adapterId,
          base_endpoint: 'https://example.com',
          auth_secret_ref: 'vault://sec/ro',
          environment_kind: 'prod_readonly',
          read_only_enforced: true,
          probe_dry_run_headers: {},
          max_concurrency: 1,
          rate_limit_rps: 5,
          timeout_ms: 5000,
          extension_config: {},
        },
        scope_filter: {
          site_keys: ['default'],
          path_prefixes: ['/'],
          locales: ['en-US'],
          include_domains: ['schemas_content'],
          modified_after: null,
          max_items_per_chunk: 100,
        },
        route_probes: {
          probe_set_id: 'p-iso',
          routes: [{ path: '/home', query: '', locales: ['en-US'] }],
          persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: null }],
          synthetic_form_probes: [],
          synthetic_search_probes: [],
          viewport_profiles: ['desktop_1440'],
          require_non_mutating_marker: true,
        },
        lift_policy: {
          dedup_phash_max_hamming: 4,
          dedup_semantic_min_cosine: 0.9,
          overlap_policy: 'REPLACE_SLICE',
          auto_repair_workflow_cycles: false,
          max_workflow_retry_bound: 8,
          drop_policy_rules: [],
        },
        brlc_policy: {
          default_brand: '*',
          default_region: '*',
          default_locale: 'en-US',
          default_channel: '*',
          axis_priority: ['B', 'R', 'L', 'C'],
          allow_auto_override_from_route_rank: true,
        },
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).rejects.toThrowError(/E_DELIV_CROSS_TENANT_LEAK_BLOCKED/);

    await expect(
      app.ExecuteTenantIngestAndLift({
        workspace: {
          ...wsA,
          branch: { ...wsA.branch, branch_id: 'trunk' },
        },
        adapter_family: 'OC-REG-DXP-ADAPTER',
        adapter_extension_id: adapterId,
        connection: {
          connection_id: 'conn-iso',
          adapter_id: adapterId,
          base_endpoint: 'https://example.com',
          auth_secret_ref: 'vault://sec/ro',
          environment_kind: 'prod_readonly',
          read_only_enforced: true,
          probe_dry_run_headers: {},
          max_concurrency: 1,
          rate_limit_rps: 5,
          timeout_ms: 5000,
          extension_config: {},
        },
        scope_filter: {
          site_keys: ['default'],
          path_prefixes: ['/'],
          locales: ['en-US'],
          include_domains: ['schemas_content'],
          modified_after: null,
          max_items_per_chunk: 100,
        },
        route_probes: {
          probe_set_id: 'p-iso',
          routes: [{ path: '/home', query: '', locales: ['en-US'] }],
          persona_profiles: [{ persona_id: 'anon', headers: {}, geo_country: null }],
          synthetic_form_probes: [],
          synthetic_search_probes: [],
          viewport_profiles: ['desktop_1440'],
          require_non_mutating_marker: true,
        },
        lift_policy: {
          dedup_phash_max_hamming: 4,
          dedup_semantic_min_cosine: 0.9,
          overlap_policy: 'REPLACE_SLICE',
          auto_repair_workflow_cycles: false,
          max_workflow_retry_bound: 8,
          drop_policy_rules: [],
        },
        brlc_policy: {
          default_brand: '*',
          default_region: '*',
          default_locale: 'en-US',
          default_channel: '*',
          axis_priority: ['B', 'R', 'L', 'C'],
          allow_auto_override_from_route_rank: true,
        },
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).rejects.toThrowError(/E_DELIV_TENANT_ISOLATION_VIOLATION/);
  });

  it('rejects PII, tenant IDs, source URLs, and credentials in PublishAnonymizedPatternAndTelemetry (INV-DELIV-006)', () => {
    const auth = createTestAuthority();
    const app = createDeliveryTeamApp({
      rootKeySet: auth.rootKeySet,
      revocationFrontier: auth.revocationFrontier,
    });

    const workspace = app.ProvisionTenantMigrationWorkspace(
      buildProvisionInput({
        auth,
        engagementId: 'eng-pii-1',
        tenantId: 'tenant-secret-corp',
      })
    );

    const gateToken = mintRootToken({
      auth,
      tokenId: 'tok-gate-pii',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-DECIDE-GATE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S05'] },
        node_prefixes: ['/subsystems/s05'],
        max_blast_radius_tier: 'LOW',
      },
    });
    const memToken = mintRootToken({
      auth,
      tokenId: 'tok-mem-pii',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-MEM-WRITE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S08'] },
        node_prefixes: ['/subsystems/s08'],
        max_blast_radius_tier: 'LOW',
      },
    });
    const telToken = mintRootToken({
      auth,
      tokenId: 'tok-tel-pii',
      subject: auth.agentPrincipal,
      actions: ['OC-CAP-DELIV-TELEMETRY-PUBLISH', 'OC-CAP-GOV-TELEMETRY-WRITE'],
      resourceScope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S21', 'S25'] },
        node_prefixes: ['/subsystems/s21', '/subsystems/s25'],
        max_blast_radius_tier: 'LOW',
      },
    });

    const emptyProjection: ResolvedProjection = {
      tx_commit_hash: makeZeroDigest('branch'),
      target_coord: ALL_LATTICE_COORD,
      resolved_nodes: [],
      resolved_edges: [],
      provenance_traces: [],
      projection_digest: makeZeroDigest('branch'),
    };

    const makePublishPayload = (payload: Record<string, string>): PublishDeliveryTelemetryInput => {
      const metricsDigest = makeZeroDigest('memory-trace');
      const body = {
        event_id: 'evt-pii-test',
        team_id: 'DELIVERY' as const,
        outcome_kind: 'MIGRATION_CUTOVER' as const,
        target_branch_id: workspace.branch.branch_id,
        lattice_scope: ALL_LATTICE_SCOPE,
        autonomy_tier: 'A2' as const,
        blast_radius_tier: 'LOW' as const,
        proof_bundle_verification: null,
        memory_class: 'PROCEDURAL' as const,
        memory_id: 'mem-pii-1',
        metrics_map_digest: metricsDigest,
        success: true,
        recorded_at_tx: NOW_TX,
        recorded_at_ns: EVAL_TIME_NS,
        producer_principal: auth.agentPrincipal,
      };
      const digest = computeOutcomeTelemetryEventDigest(body, 'blake3-256');
      return {
        engagement_id: workspace.engagement_id,
        pii_gate_input: {
          tx_commit_hash: workspace.branch.head_merkle_root,
          target_coord: ALL_LATTICE_COORD,
          invariants: [],
          candidates: [
            {
              action_id: 'cand-1',
              action_kind: 'PUBLISH_ANONYMIZED_PATTERN',
              target_entity_id: 'pattern-1',
              target_coord: ALL_LATTICE_COORD,
              payload,
              estimated_blast_radius: 'LOW',
              required_claim_ids: [],
            },
          ],
          projection: emptyProjection,
          fail_if_all_vetoed: true,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: gateToken,
        },
        memory_write: {
          memory_id: 'mem-pii-1',
          tenant_id: 'delivery-anonymized',
          memory_class: 'PROCEDURAL',
          lattice_coord: ALL_LATTICE_COORD,
          valid_window: { valid_from_ns: EVAL_TIME_NS, valid_to_ns: null },
          ttl_expires_at_ns: EVAL_TIME_NS + 60_000_000_000,
          source_tx_commit: workspace.branch.head_merkle_root,
          author_principal: auth.agentPrincipal,
          context_vector: {
            context_id: 'ctx-pii-1',
            target_coord: ALL_LATTICE_COORD,
            pii_free_features: { score: 1 },
            pii_scrubbed_attestation_digest: makeZeroDigest('memory-trace'),
            bucket_cohort_id: 'cohort-anonymous',
          },
          symbolic_invariants: [],
          proof_receipts: [],
          payload,
          causal_utility_bps: 1000,
          pinned: false,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: memToken,
        },
        telemetry_input: {
          event_id: 'evt-pii-test',
          team_id: 'DELIVERY',
          outcome_kind: 'MIGRATION_CUTOVER',
          target_branch_id: workspace.branch.branch_id,
          lattice_scope: ALL_LATTICE_SCOPE,
          autonomy_tier: 'A2',
          blast_radius_tier: 'LOW',
          proof_bundle_verification: null,
          memory_class: 'PROCEDURAL',
          memory_id: 'mem-pii-1',
          metrics_map_digest: metricsDigest,
          success: true,
          producer_principal: auth.agentPrincipal,
          producer_signature: signDigestEd25519(
            digest,
            auth.agentPrincipal,
            auth.agentKp.privateKeyPem
          ),
          root_key_set: auth.rootKeySet,
          revocation_frontier: auth.revocationFrontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          now_ns: EVAL_TIME_NS,
          cap_token_chain: [telToken],
        },
      };
    };

    // Email PII leak
    expect(() =>
      app.PublishAnonymizedPatternAndTelemetry(
        makePublishPayload({ contact: 'alice@tenant-secret-corp.com' })
      )
    ).toThrowError(/E_DELIV_PII_OR_TENANT_LEAK/);

    // Tenant ID leak
    expect(() =>
      app.PublishAnonymizedPatternAndTelemetry(
        makePublishPayload({ note: '/tenants/tenant-secret-corp/home' })
      )
    ).toThrowError(/E_DELIV_PII_OR_TENANT_LEAK/);

    // Source URL leak
    expect(() =>
      app.PublishAnonymizedPatternAndTelemetry(
        makePublishPayload({ origin: 'https://cms.internal.example.com/admin' })
      )
    ).toThrowError(/E_DELIV_PII_OR_TENANT_LEAK/);

    // Credential leak
    expect(() =>
      app.PublishAnonymizedPatternAndTelemetry(
        makePublishPayload({ token: 'Bearer secret_live_token_123456' })
      )
    ).toThrowError(/E_DELIV_PII_OR_TENANT_LEAK/);
  });

  it('enforces Law T5 Layer-4 isolation (zero sibling apps/* or adapters/* imports)', () => {
    const pkgDir = join(import.meta.dirname, '..');
    const pkgJson = JSON.parse(readFileSync(join(pkgDir, 'package.json'), 'utf8')) as {
      dependencies: Record<string, string>;
    };
    const depNames = Object.keys(pkgJson.dependencies);
    const forbidden = [
      '@objectcore/migration-runner',
      '@objectcore/mission-control',
      '@objectcore/bootstrap-kernel',
      '@objectcore/objectcore-web',
      '@objectcore/company-engineering',
      '@objectcore/company-growth',
      '@objectcore/self-improvement',
      '@objectcore/dxp-sitecore',
      '@objectcore/dxp-umbraco',
      '@objectcore/dxp-optimizely',
      '@objectcore/dxp-generic-web',
      '@objectcore/runtime-vercel-edge',
      '@objectcore/runtime-node',
      '@objectcore/ui-react',
      '@objectcore/ui-web-components',
    ];
    for (const f of forbidden) {
      expect(depNames).not.toContain(f);
    }

    const turboJson = JSON.parse(readFileSync(join(pkgDir, 'turbo.json'), 'utf8')) as {
      tags: string[];
    };
    expect(turboJson.tags).toEqual(['layer-4']);
  });
});
