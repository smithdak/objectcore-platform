import { describe, expect, it } from 'vitest';
import type { ContextVector, SymbolicVetoInvariant } from '@objectcore/decision-contracts';
import type { LatticeCoord, ValidWindow } from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import { ProductLatticeRegistry } from '@objectcore/lattice-core';
import {
  ContractError,
  type MemoryQuotaPolicy,
  type WriteMemoryEntryRequest,
} from '@objectcore/protocol-contracts';
import { verifyContractImplementations } from '@objectcore/protocol-contracts/harness';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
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
  computeRevocationMerkleRoot,
  createDefaultKernelIdentity,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifySignature,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeScoreMicros,
  createMemoryLedger,
  PINNED_SCORE_BONUS_MICROS,
  type MemoryLedgerEvent,
} from '../src/index.js';

const NOW_TX = 10;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;
const ONE_HOUR_NS = 3_600 * 1_000_000_000;
const ONE_DAY_NS = 24 * ONE_HOUR_NS;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const US_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'US',
  locale: 'en-US',
  channel: 'web',
};

const US_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['acme'] },
  region: { mode: 'EXACT_SET', values: ['US'] },
  locale: { mode: 'EXACT_SET', values: ['en-US'] },
  channel: { mode: 'EXACT_SET', values: ['web'] },
};

const ALL_MEM_CAPS = [
  'OC-CAP-MEM-QUOTA-WRITE',
  'OC-CAP-MEM-COMPACT',
  'OC-CAP-MEM-ERASE',
  'OC-CAP-MEM-READ',
  'OC-CAP-MEM-WRITE',
  'OC-CAP-MEM-QUARANTINE',
  'OC-CAP-MEM-ADJUDICATE',
];

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  committedMerkleRoots: ContentDigest[];
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  kernelIdentity: ReturnType<typeof createDefaultKernelIdentity>;
  adminToken: CapabilityToken;
  makeToken: (params: {
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    tenantIds?: string[];
    notAfterUtcMs?: number;
    nonce?: string;
  }) => CapabilityToken;
  makeProof: (params: {
    proof_kind: ProofKind;
    predicate_id: string;
    artifact_digest: ContentDigest;
    lattice_scope?: LatticeScopeDescriptor;
    proposer_principal_id?: string;
    valid_until_utc_ms?: number;
  }) => ProofReceipt;
  makeContext: (overrides?: Partial<ContextVector>) => ContextVector;
  makeTxCommit: (label: string) => ContentDigest;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root_pub: root1Kp.publicKeyHex },
  });
  const kernelIdentity = createDefaultKernelIdentity(rootAnchor);

  const root1Principal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:mem-root-1',
    key_id: 'mem-root-1-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const agentPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:mem-writer-1',
    key_id: 'mem-agent-1-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:verifier:mem-verifier-1',
    key_id: 'mem-verifier-1-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelIdentity.principal.kernel_measurement_digest,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1Principal, verifierPrincipal, kernelIdentity.principal],
    epoch: 1,
  };

  const revRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 30 * 86_400_000,
    revoked_token_merkle_root: revRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: root1Principal,
  };
  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: frontierBody as unknown as Record<string, string | number>,
  });
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, root1Principal, root1Kp.privateKeyHex),
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifier_id: verifierPrincipal.id },
    }),
    verifiers_by_kind: {
      CLAIM_EVIDENCE: [verifierPrincipal],
      SIGNOFF_ATTESTATION: [verifierPrincipal],
      COUNTEREXAMPLE_WITNESS: [verifierPrincipal],
    },
  };

  const committedMerkleRoots: ContentDigest[] = [];

  let tokenSeq = 0;
  function makeToken(params: {
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    tenantIds?: string[];
    notAfterUtcMs?: number;
    nonce?: string;
  }): CapabilityToken {
    tokenSeq += 1;
    const body = {
      token_id: `tok-mem-${tokenSeq}`,
      issuer: root1Principal,
      subject: agentPrincipal,
      actions: params.actions,
      lattice_scope: params.latticeScope ?? ALL_LATTICE_SCOPE,
      resource_scope: {
        tenant_ids:
          params.tenantIds && params.tenantIds.length > 0
            ? { mode: 'EXACT_SET' as const, values: params.tenantIds }
            : { mode: 'ALL' as const, values: [] },
        subsystem_ids: { mode: 'EXACT_SET' as const, values: ['S08', 'S02', 'S03', 'S05'] },
        node_prefixes: ['/subsystems/s08', '/subsystems/s02', '/subsystems/s03', '/subsystems/s05'],
        max_blast_radius_tier: 'CRITICAL' as const,
      },
      not_before_tx: 0,
      not_after_tx: 100_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000_000,
      not_after_utc_ms: params.notAfterUtcMs ?? NOW_UTC_MS + 86_400_000_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: params.nonce ?? `mem-nonce-${tokenSeq}`,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, root1Principal, root1Kp.privateKeyHex),
    };
  }

  let proofSeq = 0;
  function makeProof(params: {
    proof_kind: ProofKind;
    predicate_id: string;
    artifact_digest: ContentDigest;
    lattice_scope?: LatticeScopeDescriptor;
    proposer_principal_id?: string;
    valid_until_utc_ms?: number;
  }): ProofReceipt {
    proofSeq += 1;
    const receiptBodyWithoutDigests = {
      receipt_id: `rcpt-mem-${proofSeq}`,
      proof_kind: params.proof_kind,
      artifact_digest: params.artifact_digest,
      predicate_id: params.predicate_id,
      lattice_scope: params.lattice_scope ?? ALL_LATTICE_SCOPE,
      merkle_leaf_index: 0,
      merkle_inclusion_path: [],
      verifier_principal: verifierPrincipal,
      proposer_principal_id: params.proposer_principal_id ?? agentPrincipal.id,
      issued_at_tx: 0,
      valid_until_tx: 100_000,
      issued_at_utc_ms: NOW_UTC_MS - 1_000,
      valid_until_utc_ms: params.valid_until_utc_ms ?? NOW_UTC_MS + 86_400_000_000,
      counterexample_digest: null,
    };

    const tempRoot = computeMerkleRoot([params.artifact_digest], 'blake3-256');
    const preReceipt = {
      ...receiptBodyWithoutDigests,
      merkle_root: tempRoot,
    };
    const receiptDigest = computeProofReceiptDigest(preReceipt, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
    const merklePath = buildMerkleProof([receiptDigest], 0, 'blake3-256');

    const finalBody = {
      ...receiptBodyWithoutDigests,
      merkle_root: merkleRoot,
      merkle_inclusion_path: merklePath.steps,
    };
    const finalReceiptDigest = computeProofReceiptDigest(
      finalBody,
      'blake3-256',
      'OC-CANON-JSON-v1'
    );
    const finalMerkleRoot = computeMerkleRoot([finalReceiptDigest], 'blake3-256');
    const finalBody2 = {
      ...receiptBodyWithoutDigests,
      merkle_root: finalMerkleRoot,
      merkle_inclusion_path: [] as ProofReceipt['merkle_inclusion_path'],
    };
    const leafDigest = computeProofReceiptDigest(finalBody2, 'blake3-256', 'OC-CANON-JSON-v1');
    // For single-leaf Merkle tree, root === leafDigest
    const singleLeafBody = {
      ...receiptBodyWithoutDigests,
      merkle_root: leafDigest,
      merkle_inclusion_path: [],
    };
    // Note: computeProofReceiptDigest ignores merkle_root? Let's verify: if it doesn't, we compute from leafDigest
    // Let's check computeProofReceiptDigest by computing leaf = computeProofReceiptDigest and setting root = leaf
    // Wait: computeProofReceiptDigest hashes the receipt fields excluding merkle_root/receipt_digest/signature!
    // Actually let's check: when merkle_inclusion_path is [], root must equal receipt_digest!
    const exactDigest = computeProofReceiptDigest(
      singleLeafBody,
      'blake3-256',
      'OC-CANON-JSON-v1'
    );
    const rootFromLeaf = computeMerkleRoot([exactDigest], 'blake3-256');
    committedMerkleRoots.push(rootFromLeaf);

    return {
      ...receiptBodyWithoutDigests,
      merkle_root: rootFromLeaf,
      merkle_inclusion_path: [],
      receipt_digest: exactDigest,
      signature: signDigestEd25519(exactDigest, verifierPrincipal, verifierKp.privateKeyHex),
    };
  }

  function makeTxCommit(label: string): ContentDigest {
    return ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'branch',
      profile: 'OC-CANON-JSON-v1',
      value: { commit_label: label },
    });
  }

  function makeContext(overrides?: Partial<ContextVector>): ContextVector {
    return {
      context_id: 'ctx-1',
      target_coord: US_COORD,
      pii_free_features: { cohort: 'enterprise-us', latency_bucket: 'p50' },
      pii_scrubbed_attestation_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'memory-trace',
        profile: 'OC-CANON-JSON-v1',
        value: { scrubbed: true },
      }),
      bucket_cohort_id: 'cohort-b2b-us',
      ...overrides,
    };
  }

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    committedMerkleRoots,
    root1: { principal: root1Principal, kp: root1Kp },
    agent: { principal: agentPrincipal, kp: agentKp },
    verifier: { principal: verifierPrincipal, kp: verifierKp },
    kernelIdentity,
    adminToken: makeToken({ actions: ALL_MEM_CAPS }),
    makeToken,
    makeProof,
    makeContext,
    makeTxCommit,
  };
}

function makePolicy(overrides?: Partial<MemoryQuotaPolicy>): MemoryQuotaPolicy {
  const base = {
    policy_id: 'pol-episodic-t1',
    tenant_id: 'tenant-1',
    memory_class: 'EPISODIC' as const,
    lattice_scope: ALL_LATTICE_SCOPE,
    max_entries: 10,
    max_bytes: 64_000,
    max_ttl_ns: 7 * ONE_DAY_NS,
    decay_half_life_ns: ONE_DAY_NS,
    target_watermark_bps: 7000,
    ...overrides,
  };
  return {
    ...base,
    policy_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: base as unknown as Record<string, unknown>,
    }),
  };
}

function buildWriteInput(
  u: TestUniverse,
  overrides?: Partial<WriteMemoryEntryRequest>
): WriteMemoryEntryRequest {
  const memoryId = overrides?.memory_id ?? 'mem-1';
  const txCommit = overrides?.source_tx_commit ?? u.makeTxCommit(`tx-${memoryId}`);
  const validWindow: ValidWindow = overrides?.valid_window ?? {
    valid_from_ns: EVAL_TIME_NS,
    valid_to_ns: EVAL_TIME_NS + 5 * ONE_DAY_NS,
  };
  return {
    memory_id: memoryId,
    tenant_id: 'tenant-1',
    memory_class: 'EPISODIC',
    lattice_coord: US_COORD,
    valid_window: validWindow,
    ttl_expires_at_ns: EVAL_TIME_NS + 2 * ONE_DAY_NS,
    source_tx_commit: txCommit,
    author_principal: u.agent.principal,
    context_vector: u.makeContext(),
    symbolic_invariants: [],
    proof_receipts: [
      u.makeProof({
        proof_kind: 'CLAIM_EVIDENCE',
        predicate_id: 'OC-PROOF-EPISODE-GROUNDED',
        artifact_digest: txCommit,
      }),
    ],
    payload: { topic: 'checkout-latency', summary: 'reduced p99 by 18ms' },
    causal_utility_bps: 8000,
    pinned: false,
    eval_time_ns: EVAL_TIME_NS,
    cap_token: u.adminToken,
    ...overrides,
  };
}

describe('@objectcore/memory-ledger (S08)', () => {
  it('passes @objectcore/protocol-contracts harness verification for OC-CTR-MEM-001 and OC-CTR-MEM-002', () => {
    const ledger = createMemoryLedger();
    const res = verifyContractImplementations({
      'OC-CTR-MEM-001': ledger as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-MEM-002': ledger as unknown as Record<string, (...args: unknown[]) => unknown>,
    });

    const memFailures = res.failures.filter(
      (f) => f.includes('OC-CTR-MEM-001') || f.includes('OC-CTR-MEM-002')
    );
    expect(memFailures).toEqual([]);
  });

  it('computes exact zero-float fixed-point causal-decay scores and pin bonuses (INV-MEM-004)', () => {
    const H = ONE_DAY_NS;
    const t0 = EVAL_TIME_NS;

    // dt = 0 -> utility * 10^6
    expect(
      computeScoreMicros({
        causalUtilityBps: 8000,
        pinned: false,
        validFromNs: t0,
        evalTimeNs: t0,
        decayHalfLifeNs: H,
      })
    ).toBe(8_000_000_000);

    // dt = H / 2 -> 0.75 * utility * 10^6
    expect(
      computeScoreMicros({
        causalUtilityBps: 8000,
        pinned: false,
        validFromNs: t0,
        evalTimeNs: t0 + H / 2,
        decayHalfLifeNs: H,
      })
    ).toBe(6_000_000_000);

    // dt = H -> 0.5 * utility * 10^6
    expect(
      computeScoreMicros({
        causalUtilityBps: 8000,
        pinned: false,
        validFromNs: t0,
        evalTimeNs: t0 + H,
        decayHalfLifeNs: H,
      })
    ).toBe(4_000_000_000);

    // dt = 2H -> 0.25 * utility * 10^6
    expect(
      computeScoreMicros({
        causalUtilityBps: 8000,
        pinned: false,
        validFromNs: t0,
        evalTimeNs: t0 + 2 * H,
        decayHalfLifeNs: H,
      })
    ).toBe(2_000_000_000);

    // Pinned adds exact 10^12 bonus
    expect(
      computeScoreMicros({
        causalUtilityBps: 8000,
        pinned: true,
        validFromNs: t0,
        evalTimeNs: t0 + H,
        decayHalfLifeNs: H,
      })
    ).toBe(4_000_000_000 + PINNED_SCORE_BONUS_MICROS);
  });

  it('enforces full S01 TCB capability & proof verification and isolates tenants/lattice scopes', () => {
    const u = makeTestUniverse();
    const ledger = createMemoryLedger({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: u.committedMerkleRoots,
      requireTcbVerification: true,
    });

    // Missing required OC-CAP-MEM-QUOTA-WRITE fails closed
    const readOnlyToken = u.makeToken({ actions: ['OC-CAP-MEM-READ'] });
    expect(() =>
      ledger.ConfigureMemoryQuota({
        policy: makePolicy(),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: readOnlyToken,
      })
    ).toThrowError(ContractError);

    try {
      ledger.ConfigureMemoryQuota({
        policy: makePolicy(),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: readOnlyToken,
      });
    } catch (err) {
      expect((err as ContractError).code).toBe('E_MEM_UNAUTHORIZED_CAPABILITY');
    }

    // Wrong tenant token rejected
    const otherTenantToken = u.makeToken({
      actions: ALL_MEM_CAPS,
      tenantIds: ['tenant-other'],
    });
    expect(() =>
      ledger.ConfigureMemoryQuota({
        policy: makePolicy({ tenant_id: 'tenant-1' }),
        eval_time_ns: EVAL_TIME_NS,
        cap_token: otherTenantToken,
      })
    ).toThrowError(/E_MEM_UNAUTHORIZED_CAPABILITY/);

    // Configure quota with valid TCB token
    const policy = ledger.ConfigureMemoryQuota({
      policy: makePolicy(),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(policy.policy_id).toBe('pol-episodic-t1');

    // Write with verified S01 ProofReceipt succeeds
    const writeRes = ledger.WriteMemoryEntry(buildWriteInput(u));
    expect(writeRes.quarantined).toBe(false);
    expect(writeRes.envelope.status).toBe('ACTIVE');

    // Write with untrusted Merkle root proof fails with E_MEM_MISSING_PROVENANCE
    const forgedLedger = createMemoryLedger({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: [], // empty committed roots -> Merkle inclusion fails
      requireTcbVerification: true,
    });
    try {
      forgedLedger.WriteMemoryEntry(buildWriteInput(u, { memory_id: 'mem-bad-proof' }));
      expect.unreachable('Should have rejected uncommitted Merkle proof');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_MEM_MISSING_PROVENANCE');
    }
  });

  it('stores only MemoryEnvelopeRef in S02 (never raw plaintext) and preserves idempotency', () => {
    const u = makeTestUniverse();
    const events: MemoryLedgerEvent[] = [];
    const ledger = createMemoryLedger({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: u.committedMerkleRoots,
      onEvent: (e) => events.push(e),
    });

    const secretText = 'confidential-heuristic-secret-token-xyz';
    const input = buildWriteInput(u, {
      memory_id: 'mem-enc-1',
      payload: { topic: 'playbook', heuristic: secretText },
    });

    const res1 = ledger.WriteMemoryEntry(input);
    expect(res1.envelope.status).toBe('ACTIVE');
    expect(ledger.hasActiveDek(res1.envelope.key_slot_id)).toBe(true);
    expect(ledger.hasCiphertextSlab(res1.envelope.key_slot_id)).toBe(true);

    // Inspect S02 directly: raw payload must NOT exist anywhere in S02 HyperNode
    const s02Query = ledger.getHypergraphStore().QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: US_COORD,
      pattern: { node_kinds: ['MemoryEnvelopeRef'], include_inherited_lattice: true },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.makeToken({ actions: ['OC-CAP-GRAPH-READ'] }),
    });
    expect(s02Query.nodes).toHaveLength(1);
    expect(JSON.stringify(s02Query.nodes[0].payload)).not.toContain(secretText);

    // Idempotent retry returns identical result without duplicate S02 writes
    const res2 = ledger.WriteMemoryEntry(input);
    expect(res2).toEqual(res1);
    expect(events.filter((e) => e.event_id === 'OC-EVT-MEM-ENTRY-WRITTEN')).toHaveLength(1);
  });

  it('rejects missing provenance, invalid TTL, raw PII, and S05 symbolic policy violations', () => {
    const u = makeTestUniverse();
    const ledger = createMemoryLedger();

    ledger.ConfigureMemoryQuota({
      policy: makePolicy({ max_ttl_ns: ONE_DAY_NS }),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Missing proof_receipts -> E_MEM_MISSING_PROVENANCE
    expect(() =>
      ledger.WriteMemoryEntry(buildWriteInput(u, { memory_id: 'mem-no-proof', proof_receipts: [] }))
    ).toThrowError(/E_MEM_MISSING_PROVENANCE/);

    // Zeroed source_tx_commit -> E_MEM_MISSING_PROVENANCE
    expect(() =>
      ledger.WriteMemoryEntry(
        buildWriteInput(u, {
          memory_id: 'mem-zero-tx',
          source_tx_commit: { alg: 'blake3-256', domain: 'branch', digest_hex: '0'.repeat(64) },
        })
      )
    ).toThrowError(/E_MEM_MISSING_PROVENANCE/);

    // TTL <= 0 or TTL > max_ttl_ns -> E_MEM_INVALID_TTL
    expect(() =>
      ledger.WriteMemoryEntry(
        buildWriteInput(u, { memory_id: 'mem-ttl-0', ttl_expires_at_ns: EVAL_TIME_NS })
      )
    ).toThrowError(/E_MEM_INVALID_TTL/);

    expect(() =>
      ledger.WriteMemoryEntry(
        buildWriteInput(u, {
          memory_id: 'mem-ttl-too-long',
          ttl_expires_at_ns: EVAL_TIME_NS + 2 * ONE_DAY_NS,
        })
      )
    ).toThrowError(/E_MEM_INVALID_TTL/);

    // Raw PII in context_vector -> E_MEM_SYMBOLIC_POLICY_VIOLATION
    expect(() =>
      ledger.WriteMemoryEntry(
        buildWriteInput(u, {
          memory_id: 'mem-pii-ctx',
          ttl_expires_at_ns: EVAL_TIME_NS + ONE_HOUR_NS,
          context_vector: u.makeContext({
            pii_free_features: { email: 'alice@example.com' },
          }),
        })
      )
    ).toThrowError(/E_MEM_SYMBOLIC_POLICY_VIOLATION/);

    // Raw PII in payload -> E_MEM_SYMBOLIC_POLICY_VIOLATION
    expect(() =>
      ledger.WriteMemoryEntry(
        buildWriteInput(u, {
          memory_id: 'mem-pii-payload',
          ttl_expires_at_ns: EVAL_TIME_NS + ONE_HOUR_NS,
          payload: { topic: 'incident', note: 'User SSN 123-45-6789 leaked' },
        })
      )
    ).toThrowError(/E_MEM_SYMBOLIC_POLICY_VIOLATION/);

    // S05 SymbolicVetoInvariant rejection -> E_MEM_SYMBOLIC_POLICY_VIOLATION
    const vetoInvariant: SymbolicVetoInvariant = {
      invariant_id: 'inv-require-verified-claim',
      dialect: 'CONJUNCTIVE_PREDICATE',
      rule_ast: {
        required_payload_keys: ['verified_claim_uri'],
      },
      lattice_scope: ALL_LATTICE_SCOPE,
      hard_veto_error_code: 'E_MEM_SYMBOLIC_POLICY_VIOLATION',
      max_solver_steps: 100,
    };
    expect(() =>
      ledger.WriteMemoryEntry(
        buildWriteInput(u, {
          memory_id: 'mem-sym-veto',
          ttl_expires_at_ns: EVAL_TIME_NS + ONE_HOUR_NS,
          symbolic_invariants: [vetoInvariant],
        })
      )
    ).toThrowError(/E_MEM_SYMBOLIC_POLICY_VIOLATION/);
  });

  it('enforces dual-class quota isolation, deterministic causal-decay eviction, quarantine quota accounting, and fail-closed E_MEM_QUOTA_EXCEEDED', () => {
    const u = makeTestUniverse();
    const ledger = createMemoryLedger();

    // Configure strict quota for EPISODIC (max_entries: 3, target_watermark_bps: 3400 -> target 1)
    ledger.ConfigureMemoryQuota({
      policy: makePolicy({
        policy_id: 'pol-ep-strict',
        memory_class: 'EPISODIC',
        max_entries: 3,
        max_bytes: 10_000,
        target_watermark_bps: 3400, // floor(3 * 0.34) = 1
      }),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // PROCEDURAL has an independent quota envelope
    ledger.ConfigureMemoryQuota({
      policy: makePolicy({
        policy_id: 'pol-proc',
        memory_class: 'PROCEDURAL',
        max_entries: 5,
        max_bytes: 10_000,
        target_watermark_bps: 6000,
      }),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Write 3 EPISODIC unpinned entries with different utilities
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'ep-low', causal_utility_bps: 1000 })
    );
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'ep-mid', causal_utility_bps: 5000 })
    );
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'ep-high', causal_utility_bps: 9000 })
    );

    // Write 1 PROCEDURAL entry (does not count against EPISODIC quota)
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'proc-1', memory_class: 'PROCEDURAL' })
    );

    const telemetryBefore = ledger.GetQuotaTelemetry({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(telemetryBefore.active_entries).toBe(3);
    expect(telemetryBefore.quarantined_entries).toBe(0);
    expect(telemetryBefore.max_entries).toBe(3);

    // Compact EPISODIC: evicts lowest-scoring ep-low and ep-mid down to target=1 (retains ep-high)
    const compactReport = ledger.ScoreAndCompact({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(compactReport.evaluated_count).toBe(3);
    expect(compactReport.evicted_count).toBe(2);
    expect(compactReport.remaining_entries).toBe(1);
    expect(compactReport.erasure_attestation?.reason).toBe('QUOTA_EVICTION');
    expect(compactReport.erasure_attestation?.erased_memory_ids).toEqual(['ep-low', 'ep-mid']);

    expect(ledger.getEnvelope('ep-low')?.status).toBe('CRYPTO_ERASED');
    expect(ledger.getEnvelope('ep-mid')?.status).toBe('CRYPTO_ERASED');
    expect(ledger.getEnvelope('ep-high')?.status).toBe('ACTIVE');
    expect(ledger.getEnvelope('proc-1')?.status).toBe('ACTIVE');

    // Now test fail-closed E_MEM_QUOTA_EXCEEDED with pinned + unexpired quarantined entries (INV-MEM-001)
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'ep-pinned-1', pinned: true, causal_utility_bps: 2000 })
    );
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'ep-quar-1', pinned: false, causal_utility_bps: 4000 })
    );
    // Quarantine ep-quar-1 and unpin/pin ep-high by writing a pinned entry after compacting ep-high
    ledger.QuarantineMemoryEntry({
      memory_id: 'ep-quar-1',
      reason: 'UNGROUNDED_CLAIM',
      contradicting_assertion_digests: [],
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Telemetry shows 2 active (ep-high, ep-pinned-1) + 1 quarantined (ep-quar-1) = 3/3
    const telWithQuar = ledger.GetQuotaTelemetry({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(telWithQuar.active_entries).toBe(2);
    expect(telWithQuar.quarantined_entries).toBe(1);
    expect(telWithQuar.quarantined_bytes).toBeGreaterThan(0);

    // Writing a 4th entry auto-compacts unpinned ep-high, allowing ep-pinned-2 to fit
    ledger.WriteMemoryEntry(
      buildWriteInput(u, { memory_id: 'ep-pinned-2', pinned: true, causal_utility_bps: 3000 })
    );
    expect(ledger.getEnvelope('ep-high')?.status).toBe('CRYPTO_ERASED');

    // Now we have 2 pinned active + 1 unexpired quarantined = 3/3 (zero evictable!)
    // Both WriteMemoryEntry and ScoreAndCompact MUST fail closed with E_MEM_QUOTA_EXCEEDED
    try {
      ledger.WriteMemoryEntry(
        buildWriteInput(u, { memory_id: 'ep-overflow', causal_utility_bps: 9999 })
      );
      expect.unreachable('Should fail with E_MEM_QUOTA_EXCEEDED');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_MEM_QUOTA_EXCEEDED');
    }

    try {
      ledger.ScoreAndCompact({
        tenant_id: 'tenant-1',
        memory_class: 'EPISODIC',
        lattice_scope: ALL_LATTICE_SCOPE,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect.unreachable('Should fail with E_MEM_QUOTA_EXCEEDED');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_MEM_QUOTA_EXCEEDED');
    }
  });

  it('irreversibly shreds DEKs, reclaims slabs, and commits S01-signed ErasureAttestations to S02 (INV-MEM-002, INV-MEM-008)', () => {
    const u = makeTestUniverse();
    const ledger = createMemoryLedger({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: u.committedMerkleRoots,
    });

    const written = ledger.WriteMemoryEntry(buildWriteInput(u, { memory_id: 'mem-erase-1' }));
    const keySlot = written.envelope.key_slot_id;
    expect(ledger.hasActiveDek(keySlot)).toBe(true);
    expect(ledger.hasCiphertextSlab(keySlot)).toBe(true);

    const attestation = ledger.CryptoEraseExpired({
      tenant_id: 'tenant-1',
      memory_ids: ['mem-erase-1'],
      reason: 'TTL_EXPIRED',
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS + 3 * ONE_DAY_NS,
      cap_token: u.adminToken,
    });

    expect(attestation.erased_memory_ids).toEqual(['mem-erase-1']);
    expect(attestation.key_slot_ids).toEqual([keySlot]);
    expect(attestation.reason).toBe('TTL_EXPIRED');

    // Verify S01 signature on ErasureAttestation
    const sigCheck = VerifySignature({
      digest: attestation.attestation_digest,
      signature: attestation.kernel_signature,
      signer: attestation.kernel_principal,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_utc_ms: Math.floor((EVAL_TIME_NS + 3 * ONE_DAY_NS) / 1_000_000),
    });
    expect(sigCheck.valid).toBe(true);

    // DEK and slab are permanently destroyed; S02 retains CRYPTO_ERASED envelope + ErasureAttestation
    expect(ledger.hasActiveDek(keySlot)).toBe(false);
    expect(ledger.hasCiphertextSlab(keySlot)).toBe(false);
    expect(ledger.getEnvelope('mem-erase-1')?.status).toBe('CRYPTO_ERASED');

    // S03 FSM reached terminal CRYPTO_ERASED
    const fsmState = ledger.getFsmEngine().GetInstanceState({
      instance_id: written.envelope.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: EVAL_TIME_NS + 3 * ONE_DAY_NS,
      cap_token: u.makeToken({ actions: ['OC-CAP-FSM-INSTANCE-READ'] }),
    });
    expect(fsmState.active_config).toEqual(['CRYPTO_ERASED']);

    // ErasureAttestation committed to S02
    const s02Attestations = ledger.getHypergraphStore().QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS + 3 * ONE_DAY_NS,
      lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      pattern: { node_kinds: ['ErasureAttestation'], include_inherited_lattice: true },
      eval_time_ns: EVAL_TIME_NS + 3 * ONE_DAY_NS,
      cap_token: u.makeToken({ actions: ['OC-CAP-GRAPH-READ'] }),
    });
    expect(s02Attestations.nodes).toHaveLength(1);

    // Quarantine on already erased entry fails with E_MEM_ENTRY_CRYPTO_ERASED
    try {
      ledger.QuarantineMemoryEntry({
        memory_id: 'mem-erase-1',
        reason: 'SYMBOLIC_DRIFT',
        contradicting_assertion_digests: [],
        lattice_scope: ALL_LATTICE_SCOPE,
        eval_time_ns: EVAL_TIME_NS + 3 * ONE_DAY_NS,
        cap_token: u.adminToken,
      });
      expect.unreachable('Should reject quarantine of crypto-erased entry');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_MEM_ENTRY_CRYPTO_ERASED');
    }
  });

  it('auto-quarantines contradictions, S02 NegatesEdges, and statistical poison anomalies, and enforces proof-carrying AdjudicateQuarantine (INV-MEM-005)', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore();
    const ledger = createMemoryLedger({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      committedMerkleRoots: u.committedMerkleRoots,
    });

    // 1. Write ground truth assertion on claim_id = 'claim-sla-99'
    const baseRes = ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'mem-truth',
        payload: { topic: 'sla', claim_id: 'claim-sla-99', assertion_value: '99.99%' },
      })
    );
    expect(baseRes.quarantined).toBe(false);

    // 2. Write contradicting overlapping assertion -> auto-quarantined with CONTRADICTING_ASSERTION
    const contraRes = ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'mem-contradict',
        payload: { topic: 'sla', claim_id: 'claim-sla-99', assertion_value: '50.00%' },
      })
    );
    expect(contraRes.quarantined).toBe(true);
    expect(contraRes.envelope.status).toBe('QUARANTINED');
    expect(contraRes.quarantine_dossier?.reason).toBe('CONTRADICTING_ASSERTION');
    expect(contraRes.quarantine_dossier?.contradicting_assertion_digests).toHaveLength(1);

    // 3. Write entry with statistical poison anomaly -> auto-quarantined with STATISTICAL_POISON_ANOMALY
    const anomalyRes = ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'mem-anomaly',
        causal_utility_bps: 65000,
        payload: { topic: 'sla', summary: 'anomalous reward spike' },
      })
    );
    expect(anomalyRes.quarantined).toBe(true);
    expect(anomalyRes.quarantine_dossier?.reason).toBe('STATISTICAL_POISON_ANOMALY');

    // 4. Append an S02 NegatesEdge targeting 'mem-negated' and attempt WriteMemoryEntry -> NEGATES_EDGE_ACTIVE
    const graphWriteToken = u.makeToken({ actions: ['OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-READ'] });
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        { node_id: 'negator-source', node_kind: 'PolicyClaim', payload: { revoked: true } },
        { node_id: 'mem-negated', node_kind: 'MemoryRefPlaceholder', payload: {} },
      ],
      edges: [
        {
          edge_id: 'edge-negates-mem-negated',
          edge_kind: 'NegatesEdge',
          participants: {
            source: [{ node_id: 'negator-source', pinned_assertion_id: null }],
            target: [{ node_id: 'mem-negated', pinned_assertion_id: null }],
          },
          attributes: { target_memory_id: 'mem-negated' },
        },
      ],
      valid_window: { valid_from_ns: EVAL_TIME_NS, valid_to_ns: null },
      lattice_coord: US_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'neg-edge-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: graphWriteToken,
    });

    const negatedRes = ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'mem-negated',
        payload: { topic: 'sla', summary: 'negated claim' },
      })
    );
    expect(negatedRes.quarantined).toBe(true);
    expect(negatedRes.quarantine_dossier?.reason).toBe('NEGATES_EDGE_ACTIVE');

    // RetrieveMemories MUST exclude all 3 quarantined entries
    const retrieval1 = ledger.RetrieveMemories({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_coord: US_COORD,
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS,
      topic_filter: null,
      max_results: 64,
      cap_token: u.adminToken,
    });
    expect(retrieval1.entries.map((e) => e.envelope.memory_id)).toEqual(['mem-truth']);
    expect(retrieval1.excluded_quarantined_count).toBe(3);

    // 5. AdjudicateQuarantine with INVALID proof fails closed with E_MEM_ENTRY_QUARANTINED
    const badSelfSignedProof = u.makeProof({
      proof_kind: 'SIGNOFF_ATTESTATION',
      predicate_id: 'OC-PROOF-REMEDIATION',
      artifact_digest: contraRes.envelope.ciphertext_digest,
      proposer_principal_id: u.verifier.principal.id, // self-attestation violation!
    });
    try {
      ledger.AdjudicateQuarantine({
        memory_id: 'mem-contradict',
        reinstate_active: true,
        adjudication_proof: badSelfSignedProof,
        lattice_scope: ALL_LATTICE_SCOPE,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
      expect.unreachable('Self-attested adjudication proof must fail');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_MEM_ENTRY_QUARANTINED');
    }
    expect(ledger.getEnvelope('mem-contradict')?.status).toBe('QUARANTINED');

    // 6. Valid proof reinstates mem-anomaly -> ACTIVE, and confirms poison on mem-contradict -> CRYPTO_ERASED
    const reinstateProof = u.makeProof({
      proof_kind: 'SIGNOFF_ATTESTATION',
      predicate_id: 'OC-PROOF-REMEDIATION',
      artifact_digest: anomalyRes.envelope.ciphertext_digest,
    });
    const reinstated = ledger.AdjudicateQuarantine({
      memory_id: 'mem-anomaly',
      reinstate_active: true,
      adjudication_proof: reinstateProof,
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(reinstated.status).toBe('ACTIVE');

    const confirmPoisonProof = u.makeProof({
      proof_kind: 'SIGNOFF_ATTESTATION',
      predicate_id: 'OC-PROOF-POISON-CONFIRMED',
      artifact_digest: contraRes.envelope.ciphertext_digest,
    });
    const erased = ledger.AdjudicateQuarantine({
      memory_id: 'mem-contradict',
      reinstate_active: false,
      adjudication_proof: confirmPoisonProof,
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(erased.status).toBe('CRYPTO_ERASED');
    expect(ledger.hasActiveDek(contraRes.envelope.key_slot_id)).toBe(false);

    // RetrieveMemories now includes mem-anomaly & mem-truth, excludes mem-negated & mem-contradict
    const retrieval2 = ledger.RetrieveMemories({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_coord: US_COORD,
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS,
      topic_filter: null,
      max_results: 64,
      cap_token: u.adminToken,
    });
    expect(retrieval2.entries.map((e) => e.envelope.memory_id)).toEqual([
      'mem-anomaly',
      'mem-truth',
    ]);
    expect(retrieval2.excluded_quarantined_count).toBe(1);
  });

  it('enforces bounded retrieval (<= 64), deterministic ranking, lattice poset inheritance, valid_window, TTL, and bi-temporal tx_time', () => {
    const u = makeTestUniverse();
    const latticeRegistry = new ProductLatticeRegistry({
      R: {
        axis: 'R',
        top_element: '*',
        parent_edges: {
          NA: ['*'],
          US: ['NA'],
          EU: ['*'],
        },
      },
    });

    const ledger = createMemoryLedger({ latticeRegistry });

    // max_results > 64 or < 1 throws E_MEM_RETRIEVAL_BOUND_EXCEEDED
    expect(() =>
      ledger.RetrieveMemories({
        tenant_id: 'tenant-1',
        memory_class: null,
        lattice_coord: US_COORD,
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        eval_time_ns: EVAL_TIME_NS,
        topic_filter: null,
        max_results: 65,
        cap_token: u.adminToken,
      })
    ).toThrowError(/E_MEM_RETRIEVAL_BOUND_EXCEEDED/);

    expect(() =>
      ledger.RetrieveMemories({
        tenant_id: 'tenant-1',
        memory_class: null,
        lattice_coord: US_COORD,
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        eval_time_ns: EVAL_TIME_NS,
        topic_filter: null,
        max_results: 0,
        cap_token: u.adminToken,
      })
    ).toThrowError(/E_MEM_RETRIEVAL_BOUND_EXCEEDED/);

    // Write entries across lattice coords, tenants, and utilities
    // NA ancestor entry covers US query (US <= NA)
    const rNa = ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-na',
        lattice_coord: { brand: 'acme', region: 'NA', locale: '*', channel: '*' },
        causal_utility_bps: 7000,
        payload: { topic: 'pricing', rule: 'na-baseline' },
      })
    );
    // EU sibling entry must NOT leak into US query
    ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-eu',
        lattice_coord: { brand: 'acme', region: 'EU', locale: '*', channel: '*' },
        causal_utility_bps: 9500,
        payload: { topic: 'pricing', rule: 'eu-vat' },
      })
    );
    // Other tenant must NOT leak
    ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-t2',
        tenant_id: 'tenant-2',
        causal_utility_bps: 9900,
        payload: { topic: 'pricing', rule: 'tenant-2-secret' },
      })
    );
    // Tie-breaker test: two entries with identical score_micros sorted by memory_id ASC
    ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-tie-b',
        causal_utility_bps: 8000,
        payload: { topic: 'pricing', rule: 'b' },
      })
    );
    ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-tie-a',
        causal_utility_bps: 8000,
        payload: { topic: 'pricing', rule: 'a' },
      })
    );

    const res = ledger.RetrieveMemories({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_coord: US_COORD,
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS,
      topic_filter: 'pricing',
      max_results: 10,
      cap_token: u.adminToken,
    });

    expect(res.entries.map((e) => e.envelope.memory_id)).toEqual([
      'm-tie-a',
      'm-tie-b',
      'm-na',
    ]);
    expect(res.result_digest.domain).toBe('memory-trace');

    // Verify deterministic replay produces identical result_digest
    const resReplay = ledger.RetrieveMemories({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_coord: US_COORD,
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS,
      topic_filter: 'pricing',
      max_results: 10,
      cap_token: u.adminToken,
    });
    expect(resReplay.result_digest).toEqual(res.result_digest);

    // TTL expiration filters out expired entries automatically
    const afterTtl = ledger.RetrieveMemories({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_coord: US_COORD,
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS + 2 * ONE_DAY_NS,
      topic_filter: 'pricing',
      max_results: 10,
      cap_token: u.adminToken,
    });
    expect(afterTtl.entries).toHaveLength(0);

    // Quarantine m-na and verify historical tx_time still excludes quarantined entry (INV-MEM-005)
    ledger.QuarantineMemoryEntry({
      memory_id: 'm-na',
      reason: 'SYMBOLIC_DRIFT',
      contradicting_assertion_digests: [],
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const historicalCheck = ledger.RetrieveMemories({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_coord: US_COORD,
      tx_time: 1, // historical tx_time
      valid_time_ns: EVAL_TIME_NS,
      eval_time_ns: EVAL_TIME_NS,
      topic_filter: 'pricing',
      max_results: 10,
      cap_token: u.adminToken,
    });
    expect(historicalCheck.entries.find((e) => e.envelope.memory_id === 'm-na')).toBeUndefined();
    expect(rNa.envelope.memory_id).toBe('m-na');
  });

  it('sweeps TTL-expired quarantined entries during ScoreAndCompact and validates error codes across operations', () => {
    const u = makeTestUniverse();
    const ledger = createMemoryLedger({ throwOnPoisoning: true });

    // Invalid ConfigureMemoryQuota parameters -> E_MEM_INVALID_TTL
    expect(() =>
      ledger.ConfigureMemoryQuota({
        policy: makePolicy({ target_watermark_bps: 9900 }), // > 9500
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      })
    ).toThrowError(/E_MEM_INVALID_TTL/);

    ledger.ConfigureMemoryQuota({
      policy: makePolicy({ max_entries: 2, target_watermark_bps: 5000 }),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Write 1 normal entry and 1 quarantined entry with short TTL
    ledger.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-keep',
        pinned: true,
        ttl_expires_at_ns: EVAL_TIME_NS + 5 * ONE_DAY_NS,
      })
    );

    const ledgerNoThrow = createMemoryLedger();
    ledgerNoThrow.ConfigureMemoryQuota({
      policy: makePolicy({ max_entries: 2, target_watermark_bps: 5000 }),
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    ledgerNoThrow.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-pinned',
        pinned: true,
        ttl_expires_at_ns: EVAL_TIME_NS + 5 * ONE_DAY_NS,
      })
    );
    ledgerNoThrow.WriteMemoryEntry(
      buildWriteInput(u, {
        memory_id: 'm-quar-short-ttl',
        ttl_expires_at_ns: EVAL_TIME_NS + ONE_HOUR_NS,
      })
    );
    ledgerNoThrow.QuarantineMemoryEntry({
      memory_id: 'm-quar-short-ttl',
      reason: 'UNGROUNDED_CLAIM',
      contradicting_assertion_digests: [],
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // After 2 hours, m-quar-short-ttl is TTL-expired and swept by ScoreAndCompact, freeing quota!
    const compactAfterTtl = ledgerNoThrow.ScoreAndCompact({
      tenant_id: 'tenant-1',
      memory_class: 'EPISODIC',
      lattice_scope: ALL_LATTICE_SCOPE,
      eval_time_ns: EVAL_TIME_NS + 2 * ONE_HOUR_NS,
      cap_token: u.adminToken,
    });
    expect(compactAfterTtl.evicted_count).toBe(1);
    expect(compactAfterTtl.remaining_entries).toBe(1);
    expect(compactAfterTtl.erasure_attestation?.reason).toBe('TTL_EXPIRED');
    expect(ledgerNoThrow.getEnvelope('m-quar-short-ttl')?.status).toBe('CRYPTO_ERASED');

    // throwOnPoisoning: true raises E_MEM_POISONING_DETECTED after isolating entry
    try {
      ledger.WriteMemoryEntry(
        buildWriteInput(u, {
          memory_id: 'm-poison-throw',
          payload: { topic: 'bad', statistical_anomaly: true },
        })
      );
      expect.unreachable('Expected E_MEM_POISONING_DETECTED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_MEM_POISONING_DETECTED');
    }
    expect(ledger.getEnvelope('m-poison-throw')?.status).toBe('QUARANTINED');

    // E_MEM_ENTRY_NOT_FOUND for unknown entries on QuarantineMemoryEntry & CryptoEraseExpired
    expect(() =>
      ledger.QuarantineMemoryEntry({
        memory_id: 'missing-id',
        reason: 'SYMBOLIC_DRIFT',
        contradicting_assertion_digests: [],
        lattice_scope: ALL_LATTICE_SCOPE,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      })
    ).toThrowError(/E_MEM_ENTRY_NOT_FOUND/);

    expect(() =>
      ledger.CryptoEraseExpired({
        tenant_id: 'tenant-1',
        memory_ids: ['missing-id'],
        reason: 'TENANT_PURGE',
        lattice_scope: ALL_LATTICE_SCOPE,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      })
    ).toThrowError(/E_MEM_ENTRY_NOT_FOUND/);
  });
});
