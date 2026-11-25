import { describe, expect, it } from 'vitest';
import {
  ContractError,
  OC_CTR_GOV_001_METADATA,
  type AutonomyBudget,
  type ConstitutionalPolicyContract,
  type EmergencyFreezeReceipt,
  type PrincipalRole,
} from '@objectcore/company-contracts';
import { createFsmEngine } from '@objectcore/fsm-engine';
import type { LatticeCoord, StatechartSpec } from '@objectcore/graph-contracts';
import { createMemoryLedger } from '@objectcore/memory-ledger';
import { buildSignedProofReceipt } from '@objectcore/proof-verifier';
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
  generateEd25519Keypair,
  signDigestEd25519,
  VerifyProofReceipt,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeAutonomyBudgetDigest,
  computeEmergencyFreezeActionDigest,
  computeOutcomeTelemetryEventDigest,
  computePolicyContractDigest,
  createCompanyGovernanceService,
  createDefaultGovernanceVerifierIdentity,
  toCanonicalAst,
  type CompanyGovernanceEvent,
} from '../src/index.js';

const NOW_TX = 20;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const GLOBAL_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const ENG_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
  region: { mode: 'EXACT_SET', values: ['US'] },
  locale: { mode: 'EXACT_SET', values: ['en-US'] },
  channel: { mode: 'EXACT_SET', values: ['agent_mcp'] },
};

const ENG_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'US',
  locale: 'en-US',
  channel: 'agent_mcp',
};

const ALL_GOV_CAPS = [
  'OC-CAP-GOV-CUSTODY',
  'OC-CAP-GOV-BUDGET-WRITE',
  'OC-CAP-GOV-BUDGET-EVAL',
  'OC-CAP-GOV-APPROVAL-CREATE',
  'OC-CAP-GOV-FREEZE',
  'OC-CAP-GOV-TELEMETRY-WRITE',
];

interface GovTestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  root2: { principal: PrincipalId; kp: Ed25519Keypair };
  root3: { principal: PrincipalId; kp: Ed25519Keypair };
  breakerOnly: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  policy: ConstitutionalPolicyContract;
  budget: AutonomyBudget;
  makeToken: (params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    issuer?: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystemIds?: string[];
    nodePrefixes?: string[];
    nonce?: string;
    notAfterTx?: number;
    notAfterUtcMs?: number;
  }) => CapabilityToken;
  makeQuorum: (params: {
    ceremonyKind: CeremonyKind;
    targetDigest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    thresholdM?: number;
    nonce?: string;
  }) => QuorumAttestation;
  makeProof: (params: {
    proofKind: ProofKind;
    predicateId: string;
    artifactDigest: ContentDigest;
    proposerId: string;
    latticeScope?: LatticeScopeDescriptor;
    verifierOverride?: { principal: PrincipalId; kp: Ed25519Keypair };
    validUntilTx?: number;
    validUntilUtcMs?: number;
  }) => ProofReceipt;
  makeDigest: (label: string, domain?: ContentDigest['domain']) => ContentDigest;
}

function makeUniverse(): GovTestUniverse {
  const root1Kp = generateEd25519Keypair();
  const root2Kp = generateEd25519Keypair();
  const root3Kp = generateEd25519Keypair();
  const breakerKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: {
      keys: [
        root1Kp.publicKeyHex,
        root2Kp.publicKeyHex,
        root3Kp.publicKeyHex,
        breakerKp.publicKeyHex,
      ],
    },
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
  const root3 = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:root-3', 'k-root-3', root3Kp),
    kp: root3Kp,
  };
  const breakerOnly = {
    principal: makePrincipal('HUMAN_ROOT', 'oc:human:breaker-4', 'k-breaker-4', breakerKp),
    kp: breakerKp,
  };
  const agent = {
    principal: makePrincipal('AUTONOMOUS_AGENT', 'oc:agent:eng-1', 'k-agent-1', agentKp),
    kp: agentKp,
  };
  const verifier = {
    principal: makePrincipal('SYSTEM_KERNEL', 'oc:kernel:verifier-1', 'k-ver-1', verifierKp),
    kp: verifierKp,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [
      root1.principal,
      root2.principal,
      root3.principal,
      breakerOnly.principal,
    ],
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

  const govVerifierIdentity = createDefaultGovernanceVerifierIdentity(rootSetDigest);
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifier.principal.id, govVerifierIdentity.principal.id] },
    }),
    verifiers_by_kind: {
      STRUCTURAL_SCHEMA: [verifier.principal],
      TCB_FORMAL_SPEC: [verifier.principal],
      AUTONOMY_POLICY: [verifier.principal, govVerifierIdentity.principal],
      FSM_STATIC: [verifier.principal],
    },
  };

  function makeQuorum(params: {
    ceremonyKind: CeremonyKind;
    targetDigest: ContentDigest;
    signers: Array<{ principal: PrincipalId; kp: Ed25519Keypair }>;
    thresholdM?: number;
    nonce?: string;
  }): QuorumAttestation {
    const base = {
      attestation_id: `quorum:${params.ceremonyKind}:${params.nonce ?? 'n1'}`,
      ceremony_kind: params.ceremonyKind,
      target_digest: params.targetDigest,
      policy_id: 'oc-policy-const-v1',
      threshold_m: params.thresholdM ?? 2,
      eligible_root_count_n: 3,
      root_set_digest: rootSetDigest,
      nonce: params.nonce ?? 'nonce-1',
      issued_at_tx: NOW_TX - 5,
      expires_at_tx: NOW_TX + 50,
      issued_at_utc_ms: NOW_UTC_MS - 10_000,
      expires_at_utc_ms: NOW_UTC_MS + 60_000,
    };
    const challengeDigest = computeQuorumChallengeDigest(base);
    return {
      ...base,
      signatures: params.signers.map((s) => ({
        principal_id: s.principal,
        key_id: s.principal.key_id,
        signed_at_tx: NOW_TX,
        signature: signDigestEd25519(challengeDigest, s.principal, s.kp.privateKeyHex),
      })),
    };
  }

  const policyBody = {
    policy_id: 'oc-policy-const-v1',
    m_of_n_threshold: 2,
    eligible_root_count_n: 3,
    root_key_set: rootKeySet,
    role_bindings: [
      {
        principal: root1.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER', 'EMERGENCY_BREAKER'] as PrincipalRole[],
      },
      {
        principal: root2.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER', 'EMERGENCY_BREAKER'] as PrincipalRole[],
      },
      {
        principal: root3.principal,
        roles: ['TCB_CUSTODIAN', 'CONSTITUTIONAL_SIGNER'] as PrincipalRole[],
      },
      {
        principal: breakerOnly.principal,
        roles: ['EMERGENCY_BREAKER'] as PrincipalRole[],
      },
    ],
    immutable_l0_packages: ['@objectcore/tcb-kernel', '@objectcore/crypto-proofs'],
    emergency_frozen: false,
  };
  const policyDigest = computePolicyContractDigest(policyBody);
  const policy: ConstitutionalPolicyContract = {
    ...policyBody,
    policy_digest: policyDigest,
    quorum_attestation: makeQuorum({
      ceremonyKind: 'GENESIS_BOOT',
      targetDigest: policyDigest,
      signers: [root1, root2],
      nonce: 'genesis-policy',
    }),
  };

  const budgetBody = {
    budget_id: 'budget-eng-v1',
    team_id: 'ENGINEERING' as const,
    lattice_scope: ENG_SCOPE,
    max_autonomy_tier: 'A2' as const,
    max_blast_radius_tier: 'MEDIUM' as const,
    max_impact_score_bps: 2500,
    max_daily_compute_usd_cents: 50_000,
    max_daily_external_spend_usd_cents: 10_000,
    max_concurrent_speculative_branches: 4,
    min_neurosymbolic_confidence_bps: 8000,
    required_quorum_m: 2,
    mandatory_hmc_actions: ['TCB_AMEND', 'SCHEMA_BREAKING'] as AutonomyBudget['mandatory_hmc_actions'],
    effective_tx: NOW_TX,
  };
  const budget: AutonomyBudget = {
    ...budgetBody,
    budget_digest: computeAutonomyBudgetDigest(budgetBody),
  };

  function makeToken(params: {
    subject: { principal: PrincipalId; kp: Ed25519Keypair };
    issuer?: { principal: PrincipalId; kp: Ed25519Keypair };
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystemIds?: string[];
    nodePrefixes?: string[];
    nonce?: string;
    notAfterTx?: number;
    notAfterUtcMs?: number;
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
      not_after_tx: params.notAfterTx ?? NOW_TX + 100,
      not_before_utc_ms: 0,
      not_after_utc_ms: params.notAfterUtcMs ?? NOW_UTC_MS + 100_000,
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
    proposerId: string;
    latticeScope?: LatticeScopeDescriptor;
    verifierOverride?: { principal: PrincipalId; kp: Ed25519Keypair };
    validUntilTx?: number;
    validUntilUtcMs?: number;
  }): ProofReceipt {
    const v = params.verifierOverride ?? verifier;
    const body = {
      receipt_id: `rcpt:${params.proofKind}:${params.predicateId}`,
      proof_kind: params.proofKind,
      artifact_digest: params.artifactDigest,
      predicate_id: params.predicateId,
      lattice_scope: params.latticeScope ?? ENG_SCOPE,
      verifier_principal: v.principal,
      proposer_principal_id: params.proposerId,
      issued_at_tx: NOW_TX - 2,
      valid_until_tx: params.validUntilTx ?? NOW_TX + 50,
      issued_at_utc_ms: NOW_UTC_MS - 5_000,
      valid_until_utc_ms: params.validUntilUtcMs ?? NOW_UTC_MS + 50_000,
      counterexample_digest: null,
    };
    const receiptDigest = computeProofReceiptDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
    const merkleProof = buildMerkleProof([receiptDigest], 0, 'blake3-256');
    return {
      ...body,
      merkle_root: merkleRoot,
      merkle_leaf_index: 0,
      merkle_inclusion_path: merkleProof.steps,
      receipt_digest: receiptDigest,
      signature: signDigestEd25519(receiptDigest, v.principal, v.kp.privateKeyHex),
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

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1,
    root2,
    root3,
    breakerOnly,
    agent,
    verifier,
    policy,
    budget,
    makeToken,
    makeQuorum,
    makeProof,
    makeDigest,
  };
}

describe('@objectcore/company-primitives (S21 / OC-CTR-GOV-001)', () => {
  it('VerifyRootCustodyAction validates M-of-N HUMAN_ROOT quorum and emits OC-EVT-GOV-CUSTODY-VERIFIED', () => {
    const u = makeUniverse();
    const emitted: CompanyGovernanceEvent[] = [];
    const gov = createCompanyGovernanceService({ onEvent: (e) => emitted.push(e) });

    const targetDigest = u.makeDigest('tcb-mutation-artifact', 'proposal');
    const custodyToken = u.makeToken({
      subject: u.root1,
      actions: ['OC-CAP-GOV-CUSTODY'],
    });
    const quorum = u.makeQuorum({
      ceremonyKind: 'TCB_MUTATION',
      targetDigest,
      signers: [u.root1, u.root2],
      nonce: 'custody-n1',
    });

    const receipt = gov.VerifyRootCustodyAction({
      policy: u.policy,
      ceremony_kind: 'TCB_MUTATION',
      quorum_attestation: quorum,
      consumed_nonces: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [custodyToken],
    });

    expect(receipt.policy_id).toBe(u.policy.policy_id);
    expect(receipt.ceremony_kind).toBe('TCB_MUTATION');
    expect(receipt.quorum_result.valid).toBe(true);
    expect(receipt.quorum_result.distinct_root_signers).toBe(2);
    expect(receipt.verified_at_tx).toBe(NOW_TX);
    expect(emitted).toHaveLength(1);
    expect(emitted[0].event_id).toBe('OC-EVT-GOV-CUSTODY-VERIFIED');
  });

  it('VerifyRootCustodyAction rejects AUTONOMOUS_AGENT with E_GOV_SELF_ESCALATION_FORBIDDEN and wrong role with E_GOV_INELIGIBLE_ROLE', () => {
    const u = makeUniverse();
    const gov = createCompanyGovernanceService();
    const targetDigest = u.makeDigest('tcb-mutation', 'proposal');

    const agentToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-GOV-CUSTODY'],
    });
    const validQuorum = u.makeQuorum({
      ceremonyKind: 'TCB_MUTATION',
      targetDigest,
      signers: [u.root1, u.root2],
      nonce: 'custody-n2',
    });

    expect(() =>
      gov.VerifyRootCustodyAction({
        policy: u.policy,
        ceremony_kind: 'TCB_MUTATION',
        quorum_attestation: validQuorum,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [agentToken],
      })
    ).toThrowError(/E_GOV_SELF_ESCALATION_FORBIDDEN/);

    // EMERGENCY_BREAKER-only root principal cannot execute TCB_MUTATION
    const breakerToken = u.makeToken({
      subject: u.breakerOnly,
      actions: ['OC-CAP-GOV-CUSTODY'],
    });
    expect(() =>
      gov.VerifyRootCustodyAction({
        policy: u.policy,
        ceremony_kind: 'TCB_MUTATION',
        quorum_attestation: validQuorum,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [breakerToken],
      })
    ).toThrowError(/E_GOV_INELIGIBLE_ROLE/);

    // Insufficient quorum signers -> E_GOV_QUORUM_REQUIRED
    const rootToken = u.makeToken({
      subject: u.root1,
      actions: ['OC-CAP-GOV-CUSTODY'],
    });
    const singleSignerQuorum = u.makeQuorum({
      ceremonyKind: 'TCB_MUTATION',
      targetDigest,
      signers: [u.root1],
      nonce: 'custody-n3',
    });
    expect(() =>
      gov.VerifyRootCustodyAction({
        policy: u.policy,
        ceremony_kind: 'TCB_MUTATION',
        quorum_attestation: singleSignerQuorum,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [rootToken],
      })
    ).toThrowError(/E_GOV_QUORUM_REQUIRED/);
  });

  it('UpdateAutonomyBudget permits single CONSTITUTIONAL_SIGNER downgrade fast-path and enforces M-of-N quorum on elevation', () => {
    const u = makeUniverse();
    const gov = createCompanyGovernanceService();
    const writeToken = u.makeToken({
      subject: u.root1,
      actions: ['OC-CAP-GOV-BUDGET-WRITE'],
    });

    // 1. Asymmetric downgrade (lower tier & spend, raise min confidence & quorum, add HMC action) -> fast-path without quorum
    const downgradedBody = {
      ...u.budget,
      max_autonomy_tier: 'A1' as const,
      max_daily_compute_usd_cents: 25_000,
      min_neurosymbolic_confidence_bps: 9000,
      mandatory_hmc_actions: [...u.budget.mandatory_hmc_actions, 'POLICY_PROMOTE' as const],
      effective_tx: NOW_TX + 1,
    };
    const { budget_digest: _ignored1, ...downgradeWithoutDigest } = downgradedBody;
    const downgradeDigest = computeAutonomyBudgetDigest(downgradeWithoutDigest);
    const downgradedBudget: AutonomyBudget = {
      ...downgradeWithoutDigest,
      budget_digest: downgradeDigest,
    };

    const updatedDowngrade = gov.UpdateAutonomyBudget({
      policy: u.policy,
      current_budget: u.budget,
      proposed_budget: downgradedBudget,
      caller_principal: u.root1.principal,
      caller_signature: signDigestEd25519(
        downgradeDigest,
        u.root1.principal,
        u.root1.kp.privateKeyHex
      ),
      quorum_attestation: null,
      consumed_nonces: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [writeToken],
    });
    expect(updatedDowngrade.max_autonomy_tier).toBe('A1');
    expect(updatedDowngrade.effective_tx).toBe(NOW_TX + 1);
    expect(gov.getTeamBudget('ENGINEERING')?.max_autonomy_tier).toBe('A1');

    // 2. Ceiling elevation without quorum -> E_GOV_QUORUM_REQUIRED
    const elevatedBody = {
      ...u.budget,
      max_autonomy_tier: 'A3' as const,
      effective_tx: NOW_TX + 2,
    };
    const { budget_digest: _ignored2, ...elevatedWithoutDigest } = elevatedBody;
    const elevatedDigest = computeAutonomyBudgetDigest(elevatedWithoutDigest);
    const elevatedBudget: AutonomyBudget = {
      ...elevatedWithoutDigest,
      budget_digest: elevatedDigest,
    };

    expect(() =>
      gov.UpdateAutonomyBudget({
        policy: u.policy,
        current_budget: u.budget,
        proposed_budget: elevatedBudget,
        caller_principal: u.root1.principal,
        caller_signature: signDigestEd25519(
          elevatedDigest,
          u.root1.principal,
          u.root1.kp.privateKeyHex
        ),
        quorum_attestation: null,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [writeToken],
      })
    ).toThrowError(/E_GOV_QUORUM_REQUIRED/);

    // 3. Lowering min_neurosymbolic_confidence_bps is also an elevation -> requires quorum
    const relaxedConfWithoutDigest = {
      ...downgradeWithoutDigest,
      min_neurosymbolic_confidence_bps: 7000,
      effective_tx: NOW_TX + 2,
    };
    const relaxedConfDigest = computeAutonomyBudgetDigest(relaxedConfWithoutDigest);
    expect(() =>
      gov.UpdateAutonomyBudget({
        policy: u.policy,
        current_budget: u.budget,
        proposed_budget: {
          ...relaxedConfWithoutDigest,
          budget_digest: relaxedConfDigest,
        },
        caller_principal: u.root1.principal,
        caller_signature: signDigestEd25519(
          relaxedConfDigest,
          u.root1.principal,
          u.root1.kp.privateKeyHex
        ),
        quorum_attestation: null,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [writeToken],
      })
    ).toThrowError(/E_GOV_QUORUM_REQUIRED/);

    // 4. Ceiling elevation with M-of-N AUTONOMY_CEILING_ELEVATION quorum succeeds
    const elevationQuorum = u.makeQuorum({
      ceremonyKind: 'AUTONOMY_CEILING_ELEVATION',
      targetDigest: elevatedDigest,
      signers: [u.root1, u.root3],
      nonce: 'elev-1',
    });
    const elevatedResult = gov.UpdateAutonomyBudget({
      policy: u.policy,
      current_budget: u.budget,
      proposed_budget: elevatedBudget,
      caller_principal: u.root1.principal,
      caller_signature: signDigestEd25519(
        elevatedDigest,
        u.root1.principal,
        u.root1.kp.privateKeyHex
      ),
      quorum_attestation: elevationQuorum,
      consumed_nonces: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 2,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [writeToken],
    });
    expect(elevatedResult.max_autonomy_tier).toBe('A3');

    // 5. AUTONOMOUS_AGENT attempting budget modification -> E_GOV_SELF_ESCALATION_FORBIDDEN
    const agentWriteToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-GOV-BUDGET-WRITE'],
    });
    expect(() =>
      gov.UpdateAutonomyBudget({
        policy: u.policy,
        current_budget: u.budget,
        proposed_budget: downgradedBudget,
        caller_principal: u.agent.principal,
        caller_signature: signDigestEd25519(
          downgradeDigest,
          u.agent.principal,
          u.agent.kp.privateKeyHex
        ),
        quorum_attestation: null,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [agentWriteToken],
      })
    ).toThrowError(/E_GOV_SELF_ESCALATION_FORBIDDEN/);
  });

  it('EvaluateAutonomyBudget deterministically returns ADMIT_AUTONOMOUS, ESCALATE_HMC, DENY_BUDGET_EXHAUSTED, and DENY_EMERGENCY_FROZEN with verifiable policy_proof', () => {
    const u = makeUniverse();
    const gov = createCompanyGovernanceService();
    const evalToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-GOV-BUDGET-EVAL'],
      latticeScope: ENG_SCOPE,
    });

    const baseEvalInput = {
      policy: u.policy,
      autonomy_budget: u.budget,
      proposer_principal_id: u.agent.principal.id,
      action_class: 'POLICY_PROMOTE' as const,
      requested_autonomy_tier: 'A2' as const,
      computed_blast_radius_tier: 'MEDIUM' as const,
      neurosymbolic_confidence_bps: 8500,
      daily_compute_used_usd_cents: 10_000,
      daily_external_spend_used_usd_cents: 2_000,
      current_speculative_branches: 1,
      budget_delta: {
        compute_usd_cents: 5_000,
        external_spend_usd_cents: 1_000,
        active_speculative_branches: 1,
        impact_score_bps: 1000,
      },
      target_branch_id: 'branch:eng-1',
      subject_entity_id: 'spec:s23-1',
      subject_digest: u.makeDigest('spec-s23-1'),
      transition_ref: {
        machine_id: 'OC-FSM-ENGINEERING',
        instance_id: 'inst-1',
        event_type: 'PROMOTE_RELEASE',
        expected_seq_num: 1,
      },
      attached_proof_receipts: [],
      proof_bundle_digest: u.makeDigest('bundle-1'),
      rollback_plan_hash: u.makeDigest('rollback-1'),
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [evalToken],
    };

    // 1. ADMIT_AUTONOMOUS + verify policy_proof via S01 VerifyProofReceipt
    const admit = gov.EvaluateAutonomyBudget(baseEvalInput);
    expect(admit.verdict).toBe('ADMIT_AUTONOMOUS');
    expect(admit.requires_hmc_escalation).toBe(false);
    expect(admit.approval_request).toBeNull();
    expect(admit.policy_proof.proof_kind).toBe('AUTONOMY_POLICY');

    const proofCheck = VerifyProofReceipt({
      receipt: admit.policy_proof,
      expected_artifact_digest: admit.policy_proof.artifact_digest,
      expected_proof_kind: 'AUTONOMY_POLICY',
      expected_lattice_scope: ENG_SCOPE,
      committed_merkle_roots: [admit.policy_proof.merkle_root],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    });
    expect(proofCheck.verified).toBe(true);

    // 2. ESCALATE_HMC on mandatory_hmc_actions, blast_radius, impact_score, tier, or low confidence
    const escAction = gov.EvaluateAutonomyBudget({
      ...baseEvalInput,
      action_class: 'SCHEMA_BREAKING',
    });
    expect(escAction.verdict).toBe('ESCALATE_HMC');
    expect(escAction.requires_hmc_escalation).toBe(true);
    expect(escAction.approval_request?.proposer_principal_id).toBe(u.agent.principal.id);

    const escBlast = gov.EvaluateAutonomyBudget({
      ...baseEvalInput,
      computed_blast_radius_tier: 'HIGH',
    });
    expect(escBlast.verdict).toBe('ESCALATE_HMC');

    const escConfidence = gov.EvaluateAutonomyBudget({
      ...baseEvalInput,
      neurosymbolic_confidence_bps: 7500,
    });
    expect(escConfidence.verdict).toBe('ESCALATE_HMC');

    // 3. DENY_BUDGET_EXHAUSTED
    const exhausted = gov.EvaluateAutonomyBudget({
      ...baseEvalInput,
      daily_compute_used_usd_cents: 48_000,
    });
    expect(exhausted.verdict).toBe('DENY_BUDGET_EXHAUSTED');
    expect(exhausted.approval_request).toBeNull();

    // 4. DENY_EMERGENCY_FROZEN (takes precedence over everything)
    const frozen = gov.EvaluateAutonomyBudget({
      ...baseEvalInput,
      policy: { ...u.policy, emergency_frozen: true },
    });
    expect(frozen.verdict).toBe('DENY_EMERGENCY_FROZEN');
    expect(frozen.approval_request).toBeNull();

    // 5. Missing capability -> E_GOV_UNAUTHORIZED_CAPABILITY
    const badToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-GOV-TELEMETRY-WRITE'],
      latticeScope: ENG_SCOPE,
    });
    expect(() =>
      gov.EvaluateAutonomyBudget({
        ...baseEvalInput,
        cap_token_chain: [badToken],
      })
    ).toThrowError(/E_GOV_UNAUTHORIZED_CAPABILITY/);
  });

  it('CreateApprovalRequest verifies proposer_principal_id, attached ProofReceipts, and S03 FsmEngine VerifyTransitionChain', () => {
    const u = makeUniverse();

    // Wire real S03 FsmEngine (creates internal S02 HypergraphStore)
    const fsm = createFsmEngine({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: [],
    });

    const spec: StatechartSpec = {
      machine_id: 'OC-FSM-TEST-GOV',
      semver: '1.0.0',
      initial_state: 'PROPOSED',
      max_rtc_microsteps: 8,
      states: [
        {
          state_id: 'PROPOSED',
          kind: 'ATOMIC',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'READY',
          kind: 'ATOMIC',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'PROMOTED',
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
          event_type: 'PREPARE',
          payload_schema_id: 'oc:schema:prepare',
          is_internal: false,
        },
        {
          event_type: 'PROMOTE_RELEASE',
          payload_schema_id: 'oc:schema:promote',
          is_internal: false,
        },
      ],
      guards: [
        {
          guard_id: 'G1',
          predicate_expr: { kind: 'CMP', op: 'EQ', left: 1, right: 1 },
          required_proofs: [],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null,
        },
      ],
      transitions: [
        {
          transition_id: 'T1',
          from_state: 'PROPOSED',
          event_type: 'PREPARE',
          guard_id: 'G1',
          priority: 10,
          to_state: 'READY',
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
        {
          transition_id: 'T2',
          from_state: 'READY',
          event_type: 'PROMOTE_RELEASE',
          guard_id: 'G1',
          priority: 10,
          to_state: 'PROMOTED',
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
      ],
    };

    const fsmAdminToken = u.makeToken({
      subject: u.agent,
      actions: [
        'OC-CAP-FSM-SPEC-REGISTER',
        'OC-CAP-FSM-INSTANCE-CREATE',
        'OC-CAP-FSM-INSTANCE-READ',
        'OC-CAP-FSM-TRANSITION-EXECUTE',
      ],
      subsystemIds: ['S03'],
    });
    const specReceipt = fsm.RegisterStateMachine({
      spec,
      max_states_checked: 16,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fsmAdminToken,
    });

    const subjectDigest = u.makeDigest('eng-change-1', 'proposal');
    const bundleDigest = u.makeDigest('eng-bundle-1', 'parity-cert');

    fsm.InstantiateMachine({
      instance_id: 'fsm-inst-001',
      machine_id: 'OC-FSM-TEST-GOV',
      spec_digest: specReceipt.spec_digest,
      subject_entity_id: 'eng-change-1',
      subject_digest: subjectDigest,
      lattice_coord: ENG_COORD,
      valid_window: { valid_from_ns: EVAL_TIME_NS - 10_000, valid_to_ns: EVAL_TIME_NS + 10_000_000_000 },
      required_quorum_m: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fsmAdminToken,
    });

    fsm.RequestTransition({
      instance_id: 'fsm-inst-001',
      expected_seq_num: 0,
      event_type: 'PREPARE',
      event_payload: {},
      proof_receipts: [],
      quorum_attestations: [],
      revocation_frontier: u.frontier,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: fsmAdminToken,
    });

    const proof1 = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: subjectDigest,
      proposerId: u.agent.principal.id,
    });
    const proof2 = u.makeProof({
      proofKind: 'TCB_FORMAL_SPEC',
      predicateId: 'OC-PROOF-TCB-FORMAL',
      artifactDigest: bundleDigest,
      proposerId: u.agent.principal.id,
    });

    const gov = createCompanyGovernanceService({
      fsmEngine: fsm,
      s03CapToken: fsmAdminToken,
      committedMerkleRoots: [proof1.merkle_root, proof2.merkle_root],
    });

    const approvalToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-GOV-APPROVAL-CREATE'],
      latticeScope: ENG_SCOPE,
    });

    const req = gov.CreateApprovalRequest({
      request_id: 'apr-001',
      team_id: 'ENGINEERING',
      proposer_principal_id: u.agent.principal.id,
      action_class: 'SCHEMA_BREAKING',
      target_branch_id: 'branch:eng-1',
      subject_entity_id: 'eng-change-1',
      subject_digest: subjectDigest,
      transition_ref: {
        machine_id: 'OC-FSM-TEST-GOV',
        instance_id: 'fsm-inst-001',
        event_type: 'PROMOTE_RELEASE',
        expected_seq_num: 1,
      },
      lattice_scope: ENG_SCOPE,
      computed_blast_radius_tier: 'HIGH',
      attached_proof_receipts: [proof1, proof2],
      proof_bundle_digest: bundleDigest,
      rollback_plan_hash: u.makeDigest('rollback-plan'),
      budget_delta: {
        compute_usd_cents: 1000,
        external_spend_usd_cents: 0,
        active_speculative_branches: 1,
        impact_score_bps: 3000,
      },
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [approvalToken],
    });

    expect(req.request_id).toBe('apr-001');
    expect(req.proposer_principal_id).toBe(u.agent.principal.id);
    expect(req.attached_proof_receipts).toHaveLength(2);
    expect(gov.getEvents().some((e) => e.event_id === 'OC-EVT-GOV-APPROVAL-REQUESTED')).toBe(true);

    // Rejects empty or mismatched proposer_principal_id
    expect(() =>
      gov.CreateApprovalRequest({
        request_id: 'apr-002',
        team_id: 'ENGINEERING',
        proposer_principal_id: '',
        action_class: 'SCHEMA_BREAKING',
        target_branch_id: 'branch:eng-1',
        subject_entity_id: 'eng-change-1',
        subject_digest: subjectDigest,
        transition_ref: {
          machine_id: 'OC-FSM-TEST-GOV',
          instance_id: 'fsm-inst-001',
          event_type: 'PROMOTE_RELEASE',
          expected_seq_num: 1,
        },
        lattice_scope: ENG_SCOPE,
        computed_blast_radius_tier: 'HIGH',
        attached_proof_receipts: [proof1],
        proof_bundle_digest: bundleDigest,
        rollback_plan_hash: u.makeDigest('rollback-plan'),
        budget_delta: {
          compute_usd_cents: 1000,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 3000,
        },
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [approvalToken],
      })
    ).toThrowError(/E_GOV_INVALID_APPROVAL_REQUEST/);

    // Rejects unknown FSM instance -> E_GOV_INVALID_APPROVAL_REQUEST
    expect(() =>
      gov.CreateApprovalRequest({
        request_id: 'apr-003',
        team_id: 'ENGINEERING',
        proposer_principal_id: u.agent.principal.id,
        action_class: 'SCHEMA_BREAKING',
        target_branch_id: 'branch:eng-1',
        subject_entity_id: 'eng-change-1',
        subject_digest: subjectDigest,
        transition_ref: {
          machine_id: 'OC-FSM-TEST-GOV',
          instance_id: 'fsm-nonexistent',
          event_type: 'PROMOTE_RELEASE',
          expected_seq_num: 1,
        },
        lattice_scope: ENG_SCOPE,
        computed_blast_radius_tier: 'HIGH',
        attached_proof_receipts: [proof1],
        proof_bundle_digest: bundleDigest,
        rollback_plan_hash: u.makeDigest('rollback-plan'),
        budget_delta: {
          compute_usd_cents: 1000,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 3000,
        },
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [approvalToken],
      })
    ).toThrowError(/E_GOV_INVALID_APPROVAL_REQUEST/);

    // Rejects untrusted / invalid ProofReceipt
    const rogueProof = u.makeProof({
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      artifactDigest: subjectDigest,
      proposerId: u.agent.principal.id,
      verifierOverride: u.root3,
    });
    expect(() =>
      gov.CreateApprovalRequest({
        request_id: 'apr-004',
        team_id: 'ENGINEERING',
        proposer_principal_id: u.agent.principal.id,
        action_class: 'SCHEMA_BREAKING',
        target_branch_id: 'branch:eng-1',
        subject_entity_id: 'eng-change-1',
        subject_digest: subjectDigest,
        transition_ref: {
          machine_id: 'OC-FSM-TEST-GOV',
          instance_id: 'fsm-inst-001',
          event_type: 'PROMOTE_RELEASE',
          expected_seq_num: 1,
        },
        lattice_scope: ENG_SCOPE,
        computed_blast_radius_tier: 'HIGH',
        attached_proof_receipts: [rogueProof],
        proof_bundle_digest: bundleDigest,
        rollback_plan_hash: u.makeDigest('rollback-plan'),
        budget_delta: {
          compute_usd_cents: 1000,
          external_spend_usd_cents: 0,
          active_speculative_branches: 1,
          impact_score_bps: 3000,
        },
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token_chain: [approvalToken],
      })
    ).toThrowError(/E_GOV_INVALID_APPROVAL_REQUEST/);
  });

  it('TriggerEmergencyFreeze permits single EMERGENCY_BREAKER freeze and enforces M-of-N quorum to unfreeze', () => {
    const u = makeUniverse();
    const gov = createCompanyGovernanceService();
    const freezeToken = u.makeToken({
      subject: u.breakerOnly,
      actions: ['OC-CAP-GOV-FREEZE'],
    });

    const freezeDigest = computeEmergencyFreezeActionDigest({
      policy_id: u.policy.policy_id,
      target_frozen_state: true,
      reason_code: 'ANOMALY_SPIKE',
      now_tx: NOW_TX,
    });

    // Single EMERGENCY_BREAKER freezes immediately
    const freezeReceipt: EmergencyFreezeReceipt = gov.TriggerEmergencyFreeze({
      policy: u.policy,
      target_frozen_state: true,
      reason_code: 'ANOMALY_SPIKE',
      caller_principal: u.breakerOnly.principal,
      caller_signature: signDigestEd25519(
        freezeDigest,
        u.breakerOnly.principal,
        u.breakerOnly.kp.privateKeyHex
      ),
      quorum_attestation: null,
      consumed_nonces: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [freezeToken],
    });
    expect(freezeReceipt.emergency_frozen).toBe(true);
    expect(gov.getPolicyFreezeState(u.policy.policy_id)).toBe(true);

    const frozenPolicy = gov.applyFreezeReceipt(u.policy, freezeReceipt);
    expect(frozenPolicy.emergency_frozen).toBe(true);

    // Non-EMERGENCY_BREAKER principal (root3 only has TCB_CUSTODIAN + CONSTITUTIONAL_SIGNER) -> E_GOV_INELIGIBLE_ROLE
    const root3Token = u.makeToken({
      subject: u.root3,
      actions: ['OC-CAP-GOV-FREEZE'],
    });
    expect(() =>
      gov.TriggerEmergencyFreeze({
        policy: u.policy,
        target_frozen_state: true,
        reason_code: 'UNAUTHORIZED_FREEZE',
        caller_principal: u.root3.principal,
        caller_signature: signDigestEd25519(
          freezeDigest,
          u.root3.principal,
          u.root3.kp.privateKeyHex
        ),
        quorum_attestation: null,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [root3Token],
      })
    ).toThrowError(/E_GOV_INELIGIBLE_ROLE/);

    // Unfreeze without quorum -> E_GOV_QUORUM_REQUIRED
    const unfreezeDigest = computeEmergencyFreezeActionDigest({
      policy_id: frozenPolicy.policy_id,
      target_frozen_state: false,
      reason_code: 'INCIDENT_CLEARED',
      now_tx: NOW_TX + 5,
    });
    expect(() =>
      gov.TriggerEmergencyFreeze({
        policy: frozenPolicy,
        target_frozen_state: false,
        reason_code: 'INCIDENT_CLEARED',
        caller_principal: u.breakerOnly.principal,
        caller_signature: signDigestEd25519(
          unfreezeDigest,
          u.breakerOnly.principal,
          u.breakerOnly.kp.privateKeyHex
        ),
        quorum_attestation: null,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 5,
        now_utc_ms: NOW_UTC_MS + 5_000,
        cap_token_chain: [freezeToken],
      })
    ).toThrowError(/E_GOV_QUORUM_REQUIRED/);

    // Unfreeze with M-of-N EMERGENCY_CIRCUIT_BREAK_RESET quorum (root1 + breakerOnly) succeeds
    const resetQuorum = u.makeQuorum({
      ceremonyKind: 'EMERGENCY_CIRCUIT_BREAK_RESET',
      targetDigest: unfreezeDigest,
      signers: [u.root1, u.breakerOnly],
      nonce: 'reset-1',
    });
    const unfreezeReceipt = gov.TriggerEmergencyFreeze({
      policy: frozenPolicy,
      target_frozen_state: false,
      reason_code: 'INCIDENT_CLEARED',
      caller_principal: u.breakerOnly.principal,
      caller_signature: signDigestEd25519(
        unfreezeDigest,
        u.breakerOnly.principal,
        u.breakerOnly.kp.privateKeyHex
      ),
      quorum_attestation: resetQuorum,
      consumed_nonces: [],
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 5,
      now_utc_ms: NOW_UTC_MS + 5_000,
      cap_token_chain: [freezeToken],
    });
    expect(unfreezeReceipt.emergency_frozen).toBe(false);
    expect(gov.getPolicyFreezeState(u.policy.policy_id)).toBe(false);
  });

  it('EmitOutcomeTelemetry canonicalizes domain memory-trace digest, verifies producer_signature, and checks S08 GetQuotaTelemetry headroom', () => {
    const u = makeUniverse();

    const memoryLedger = createMemoryLedger({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: [],
    });

    const memToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-MEM-QUOTA-WRITE', 'OC-CAP-MEM-READ', 'OC-CAP-GOV-TELEMETRY-WRITE'],
      latticeScope: ENG_SCOPE,
      subsystemIds: ['S08', 'S21'],
    });

    const quotaPolicyBody = {
      policy_id: 'quota-eng-episodic',
      tenant_id: 'default',
      memory_class: 'EPISODIC' as const,
      lattice_scope: ENG_SCOPE,
      max_entries: 100,
      max_bytes: 1_000_000,
      max_ttl_ns: 86_400_000_000_000,
      decay_half_life_ns: 3_600_000_000_000,
      target_watermark_bps: 8000,
    };
    const quotaPolicy: MemoryQuotaPolicy = {
      ...quotaPolicyBody,
      policy_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'memory-trace',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(quotaPolicyBody),
      }),
    };
    memoryLedger.ConfigureMemoryQuota({
      policy: quotaPolicy,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: memToken,
    });

    const gov = createCompanyGovernanceService({
      memoryLedger,
      s08CapToken: memToken,
      telemetryTenantId: 'default',
    });

    const metricsDigest = u.makeDigest('metrics-eng-build-1', 'memory-trace');
    const telemetryBody = {
      event_id: 'evt-tel-001',
      team_id: 'ENGINEERING' as const,
      outcome_kind: 'BUILD_VERIFIED' as const,
      target_branch_id: 'branch:eng-1',
      lattice_scope: ENG_SCOPE,
      autonomy_tier: 'A2' as const,
      blast_radius_tier: 'LOW' as const,
      proof_bundle_verification: null,
      memory_class: 'EPISODIC' as const,
      memory_id: 'mem-eng-001',
      metrics_map_digest: metricsDigest,
      success: true,
      recorded_at_tx: NOW_TX,
      recorded_at_ns: EVAL_TIME_NS,
      producer_principal: u.agent.principal,
    };
    const expectedDigest = computeOutcomeTelemetryEventDigest(telemetryBody, 'blake3-256');
    expect(expectedDigest.domain).toBe('memory-trace');

    const producerSig = signDigestEd25519(
      expectedDigest,
      u.agent.principal,
      u.agent.kp.privateKeyHex
    );

    const emitted = gov.EmitOutcomeTelemetry({
      event_id: 'evt-tel-001',
      team_id: 'ENGINEERING',
      outcome_kind: 'BUILD_VERIFIED',
      target_branch_id: 'branch:eng-1',
      lattice_scope: ENG_SCOPE,
      autonomy_tier: 'A2',
      blast_radius_tier: 'LOW',
      proof_bundle_verification: null,
      memory_class: 'EPISODIC',
      memory_id: 'mem-eng-001',
      metrics_map_digest: metricsDigest,
      success: true,
      producer_principal: u.agent.principal,
      producer_signature: producerSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      now_ns: EVAL_TIME_NS,
      cap_token_chain: [memToken],
    });

    expect(emitted.event_digest).toEqual(expectedDigest);
    expect(emitted.recorded_at_tx).toBe(NOW_TX);
    expect(gov.getTelemetryEvents()).toHaveLength(1);
    expect(gov.getEvents().some((e) => e.event_id === 'OC-EVT-GOV-TELEMETRY-EMITTED')).toBe(true);

    // Tampered payload fails signature / digest check -> E_GOV_TELEMETRY_DIGEST_MISMATCH
    expect(() =>
      gov.EmitOutcomeTelemetry({
        event_id: 'evt-tel-001',
        team_id: 'ENGINEERING',
        outcome_kind: 'BUILD_VERIFIED',
        target_branch_id: 'branch:eng-1',
        lattice_scope: ENG_SCOPE,
        autonomy_tier: 'A2',
        blast_radius_tier: 'LOW',
        proof_bundle_verification: null,
        memory_class: 'EPISODIC',
        memory_id: 'mem-eng-001',
        metrics_map_digest: metricsDigest,
        success: false, // tampered
        producer_principal: u.agent.principal,
        producer_signature: producerSig,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        now_ns: EVAL_TIME_NS,
        cap_token_chain: [memToken],
      })
    ).toThrowError(/E_GOV_TELEMETRY_DIGEST_MISMATCH/);

    // Exhausted S08 quota blocks telemetry emission -> E_GOV_BUDGET_EXCEEDED
    const exhaustedGov = createCompanyGovernanceService({
      getQuotaTelemetry: () => ({
        tenant_id: 'default',
        memory_class: 'EPISODIC',
        active_entries: 100,
        quarantined_entries: 0,
        active_bytes: 500,
        quarantined_bytes: 0,
        max_entries: 100,
        max_bytes: 1_000_000,
      }),
    });
    expect(() =>
      exhaustedGov.EmitOutcomeTelemetry({
        event_id: 'evt-tel-001',
        team_id: 'ENGINEERING',
        outcome_kind: 'BUILD_VERIFIED',
        target_branch_id: 'branch:eng-1',
        lattice_scope: ENG_SCOPE,
        autonomy_tier: 'A2',
        blast_radius_tier: 'LOW',
        proof_bundle_verification: null,
        memory_class: 'EPISODIC',
        memory_id: 'mem-eng-001',
        metrics_map_digest: metricsDigest,
        success: true,
        producer_principal: u.agent.principal,
        producer_signature: producerSig,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        now_ns: EVAL_TIME_NS,
        cap_token_chain: [memToken],
      })
    ).toThrowError(/E_GOV_BUDGET_EXCEEDED/);
  });

  it('enforces ContractError instances across all governance failure modes', () => {
    const u = makeUniverse();
    const gov = createCompanyGovernanceService();
    const emptyToken = u.makeToken({
      subject: u.root1,
      actions: ALL_GOV_CAPS.filter((c) => c !== 'OC-CAP-GOV-CUSTODY'),
    });

    try {
      gov.VerifyRootCustodyAction({
        policy: u.policy,
        ceremony_kind: 'GENESIS_BOOT',
        quorum_attestation: u.policy.quorum_attestation,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [emptyToken],
      });
      expect.unreachable('should have thrown');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_GOV_UNAUTHORIZED_CAPABILITY');
    }
  });

  it('implements all OC-CTR-GOV-001 operations, detects budget tampering, and supports throwOnBudgetDeny', () => {
    const u = makeUniverse();
    const gov = createCompanyGovernanceService({ throwOnBudgetDeny: true });

    // Contract operation conformance
    for (const op of OC_CTR_GOV_001_METADATA.operations) {
      expect(typeof (gov as unknown as Record<string, unknown>)[op.name]).toBe('function');
    }

    // Tampered proposed_budget whose digest no longer matches body -> E_GOV_QUORUM_REQUIRED
    const writeToken = u.makeToken({
      subject: u.root1,
      actions: ['OC-CAP-GOV-BUDGET-WRITE'],
    });
    const tamperedBudget: AutonomyBudget = {
      ...u.budget,
      max_daily_compute_usd_cents: 999_999, // mutated without updating budget_digest
    };
    expect(() =>
      gov.UpdateAutonomyBudget({
        policy: u.policy,
        current_budget: u.budget,
        proposed_budget: tamperedBudget,
        caller_principal: u.root1.principal,
        caller_signature: signDigestEd25519(
          tamperedBudget.budget_digest,
          u.root1.principal,
          u.root1.kp.privateKeyHex
        ),
        quorum_attestation: null,
        consumed_nonces: [],
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: [writeToken],
      })
    ).toThrowError(/E_GOV_QUORUM_REQUIRED/);

    // throwOnBudgetDeny throws E_GOV_EMERGENCY_FROZEN and E_GOV_BUDGET_EXCEEDED
    const evalToken = u.makeToken({
      subject: u.agent,
      actions: ['OC-CAP-GOV-BUDGET-EVAL'],
      latticeScope: ENG_SCOPE,
    });
    const evalBase = {
      policy: u.policy,
      autonomy_budget: u.budget,
      proposer_principal_id: u.agent.principal.id,
      action_class: 'POLICY_PROMOTE' as const,
      requested_autonomy_tier: 'A1' as const,
      computed_blast_radius_tier: 'LOW' as const,
      neurosymbolic_confidence_bps: 9000,
      daily_compute_used_usd_cents: 0,
      daily_external_spend_used_usd_cents: 0,
      current_speculative_branches: 0,
      budget_delta: {
        compute_usd_cents: 100,
        external_spend_usd_cents: 0,
        active_speculative_branches: 0,
        impact_score_bps: 100,
      },
      target_branch_id: 'branch:eng-1',
      subject_entity_id: 'spec:1',
      subject_digest: u.makeDigest('spec-1'),
      transition_ref: {
        machine_id: 'OC-FSM-TEST-GOV',
        instance_id: 'inst-1',
        event_type: 'PREPARE',
        expected_seq_num: 0,
      },
      attached_proof_receipts: [],
      proof_bundle_digest: u.makeDigest('bundle-1'),
      rollback_plan_hash: u.makeDigest('rb-1'),
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      eval_time_ns: EVAL_TIME_NS,
      cap_token_chain: [evalToken],
    };

    expect(() =>
      gov.EvaluateAutonomyBudget({
        ...evalBase,
        policy: { ...u.policy, emergency_frozen: true },
      })
    ).toThrowError(/E_GOV_EMERGENCY_FROZEN/);

    expect(() =>
      gov.EvaluateAutonomyBudget({
        ...evalBase,
        daily_external_spend_used_usd_cents: 10_000,
        budget_delta: {
          ...evalBase.budget_delta,
          external_spend_usd_cents: 1,
        },
      })
    ).toThrowError(/E_GOV_BUDGET_EXCEEDED/);
  });
});
