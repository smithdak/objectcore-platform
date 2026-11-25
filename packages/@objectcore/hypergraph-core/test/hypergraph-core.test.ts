import { describe, expect, it } from 'vitest';
import { ContractError, type LatticeCoord, type ValidWindow } from '@objectcore/graph-contracts';
import { verifyContractImplementations } from '@objectcore/graph-contracts/harness';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import {
  AttenuateCapability,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
} from '@objectcore/tcb-kernel';
import {
  ConflictMergeError,
  createHypergraphStore,
  type HypergraphEvent,
} from '../src/index.js';

const NOW_TX = 10;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const ALL_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const ALL_GRAPH_ACTIONS = [
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-SCHEMA-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-MERGE',
];

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  root: { principal: PrincipalId; privateKey: string };
  agent: { principal: PrincipalId; privateKey: string };
  adminToken: CapabilityToken;
  readOnlyToken: CapabilityToken;
  makeRootToken: (
    actions: string[],
    latticeScope?: LatticeScopeDescriptor,
    overrides?: Partial<Omit<CapabilityToken, 'token_digest' | 'signature'>>
  ) => CapabilityToken;
}

function makeTestUniverse(): TestUniverse {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root: 'hypergraph-test-root', epoch: 1 },
  });

  const rootP: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const agentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:autonomous-agent:00000000000000000000000000000010',
    key_id: 'agent-ed25519-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [rootP],
    epoch: 1,
  };

  const revokedMerkleRoot = computeRevocationMerkleRoot([]);
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX - 2,
    issued_at_utc_ms: NOW_UTC_MS - 1_000,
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
    signer_principal: rootP,
    signature: signDigestEd25519(frontierDigest, rootP, rootKp.privateKeyPem),
  };

  let tokenSeq = 0;
  const makeRootToken = (
    actions: string[],
    latticeScope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE,
    overrides: Partial<Omit<CapabilityToken, 'token_digest' | 'signature'>> = {}
  ): CapabilityToken => {
    tokenSeq += 1;
    const body: Omit<CapabilityToken, 'token_digest' | 'signature'> = {
      token_id: `tok-hg-${tokenSeq}`,
      issuer: rootP,
      subject: agentP,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
        node_prefixes: ['/subsystems/s02'],
        max_blast_radius_tier: 'MEDIUM',
      },
      not_before_tx: 0,
      not_after_tx: 1_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 60_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-tok-${tokenSeq}`,
      ...overrides,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, rootP, rootKp.privateKeyPem),
    };
  };

  return {
    rootKeySet,
    frontier,
    root: { principal: rootP, privateKey: rootKp.privateKeyPem },
    agent: { principal: agentP, privateKey: agentKp.privateKeyPem },
    adminToken: makeRootToken(ALL_GRAPH_ACTIONS),
    readOnlyToken: makeRootToken(['OC-CAP-GRAPH-READ']),
    makeRootToken,
  };
}

function expectContractErrorCode(fn: () => unknown, expectedCode: string): ContractError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(ContractError);
    expect((err as ContractError).code).toBe(expectedCode);
    return err as ContractError;
  }
  throw new Error(`Expected ContractError with code ${expectedCode}, but no error was thrown`);
}

describe('@objectcore/hypergraph-core', () => {
  it('satisfies OC-CTR-GRAPH-001 and OC-CTR-GRAPH-003 contract harness shapes', () => {
    const store = createHypergraphStore();
    const res = verifyContractImplementations({
      'OC-CTR-GRAPH-001': store as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-GRAPH-003': store as unknown as Record<string, (...args: unknown[]) => unknown>,
    });
    // Note: harness checks all 5 graph/fsm contracts; verify 001 & 003 had zero failures
    const relevantFailures = res.failures.filter(
      (f) => f.includes('OC-CTR-GRAPH-001') || f.includes('OC-CTR-GRAPH-003')
    );
    expect(relevantFailures).toEqual([]);
  });

  it('enforces S01 VerifyCapability for actions, attenuated chains, lattice scopes, and expiration', () => {
    const u = makeTestUniverse();
    const chains = new Map<string, CapabilityToken[]>();
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      resolveTokenChain: (tok) => chains.get(tok.token_id) ?? [tok],
    });

    // Reject write with read-only capability
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'n1', node_kind: 'Concept', payload: { label: 'A' } }],
          edges: [],
          valid_window: { valid_from_ns: 100, valid_to_ns: 200 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'req-unauth-1',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.readOnlyToken,
        }),
      'E_GRAPH_UNAUTHORIZED_CAPABILITY'
    );

    // Reject expired capability
    const expiredToken = u.makeRootToken(ALL_GRAPH_ACTIONS, ALL_LATTICE_SCOPE, {
      not_after_utc_ms: NOW_UTC_MS - 1,
      not_before_utc_ms: NOW_UTC_MS - 10_000,
    });
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'n1', node_kind: 'Concept', payload: { label: 'A' } }],
          edges: [],
          valid_window: { valid_from_ns: 100, valid_to_ns: 200 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'req-expired-1',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: expiredToken,
        }),
      'E_GRAPH_UNAUTHORIZED_CAPABILITY'
    );

    // Attenuated brand-scoped child token succeeds inside acme, fails outside acme
    const acmeScope: LatticeScopeDescriptor = {
      brand: { mode: 'EXACT_SET', values: ['acme'] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'ALL', values: [] },
    };
    const childBody = {
      token_id: 'tok-child-acme',
      issuer: u.agent.principal,
      subject: u.agent.principal,
      actions: ['OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-READ'],
      lattice_scope: acmeScope,
      resource_scope: u.adminToken.resource_scope,
      not_before_tx: 0,
      not_after_tx: 500,
      not_before_utc_ms: NOW_UTC_MS - 30_000,
      not_after_utc_ms: NOW_UTC_MS + 30_000,
      max_delegation_depth: 0,
      parent_token_hash: u.adminToken.token_digest,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: 'child-nonce-1',
    };
    const childDigest = computeCapabilityTokenDigest(childBody);
    const childSig = signDigestEd25519(childDigest, u.agent.principal, u.agent.privateKey);
    const attenuatedToken = AttenuateCapability({
      token_id: childBody.token_id,
      parent_chain: [u.adminToken],
      child_subject: childBody.subject,
      attenuated_actions: childBody.actions,
      attenuated_lattice_scope: childBody.lattice_scope,
      attenuated_resource_scope: childBody.resource_scope,
      child_not_before_tx: childBody.not_before_tx,
      child_not_after_tx: childBody.not_after_tx,
      child_not_before_utc_ms: childBody.not_before_utc_ms,
      child_not_after_utc_ms: childBody.not_after_utc_ms,
      child_max_delegation_depth: childBody.max_delegation_depth,
      revocation_epoch: childBody.revocation_epoch,
      nonce: childBody.nonce,
      issuer_signature: childSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: 0,
      now_utc_ms: NOW_UTC_MS,
    });
    chains.set(attenuatedToken.token_id, [u.adminToken, attenuatedToken]);

    const receipt = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'n-acme', node_kind: 'Concept', payload: { title: 'Acme' } }],
      edges: [],
      valid_window: { valid_from_ns: 100, valid_to_ns: 200 },
      lattice_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'req-acme-ok',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: attenuatedToken,
    });
    expect(receipt.tx_seq).toBe(1);

    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'n-other', node_kind: 'Concept', payload: { title: 'Other' } }],
          edges: [],
          valid_window: { valid_from_ns: 100, valid_to_ns: 200 },
          lattice_coord: { brand: 'globex', region: 'us', locale: 'en', channel: 'web' },
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'req-globex-fail',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: attenuatedToken,
        }),
      'E_GRAPH_UNAUTHORIZED_CAPABILITY'
    );
  });

  it('supports deterministic bi-temporal QueryAt, Allen interval splitting, and append-only immutability', () => {
    const u = makeTestUniverse();
    const events: HypergraphEvent[] = [];
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      onEvent: (e) => events.push(e),
    });

    // tx=1: Append n1 on valid [100, 500)
    const r1 = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'n1', node_kind: 'Concept', payload: { v: 1, nested: { b: 2, a: 1 } } }],
      edges: [],
      valid_window: { valid_from_ns: 100, valid_to_ns: 500 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'n-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r1.tx_seq).toBe(1);

    const q1 = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 1,
      valid_time_ns: 250,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(q1.nodes).toHaveLength(1);
    expect(q1.nodes[0].payload).toEqual({ v: 1, nested: { b: 2, a: 1 } });
    expect(Object.isFrozen(q1.nodes[0])).toBe(true);
    expect(Object.isFrozen(q1.nodes[0].payload)).toBe(true);

    // Half-open valid_window check: valid_from_ns inclusive, valid_to_ns exclusive
    const qBoundaryOut = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 1,
      valid_time_ns: 500,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(qBoundaryOut.nodes).toHaveLength(0);

    // STRICT_REJECT on overlapping valid_window [200, 400)
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'n1', node_kind: 'Concept', payload: { v: 2 } }],
          edges: [],
          valid_window: { valid_from_ns: 200, valid_to_ns: 400 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'n-overlap-reject',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_TEMPORAL_OVERLAP'
    );

    // tx=2: REPLACE_SLICE splits [100, 500) with [200, 350) -> [100, 200), [200, 350), [350, 500)
    const r2 = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'n1', node_kind: 'Concept', payload: { v: 2 } }],
      edges: [],
      valid_window: { valid_from_ns: 200, valid_to_ns: 350 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'REPLACE_SLICE',
      request_nonce: 'n-2-split',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(r2.tx_seq).toBe(2);
    expect(r2.closed_assertion_ids).toEqual([r1.assertion_ids[0]]);
    expect(r2.assertion_ids).toHaveLength(3);

    // Verify all 3 valid slices at tx=2
    const qLeft = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 2,
      valid_time_ns: 150,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    const qMid = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 2,
      valid_time_ns: 250,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    const qRight = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 2,
      valid_time_ns: 400,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect((qLeft.nodes[0].payload as { v: number }).v).toBe(1);
    expect(qLeft.nodes[0].valid_window).toEqual({ valid_from_ns: 100, valid_to_ns: 200 });
    expect((qMid.nodes[0].payload as { v: number }).v).toBe(2);
    expect(qMid.nodes[0].valid_window).toEqual({ valid_from_ns: 200, valid_to_ns: 350 });
    expect((qRight.nodes[0].payload as { v: number }).v).toBe(1);
    expect(qRight.nodes[0].valid_window).toEqual({ valid_from_ns: 350, valid_to_ns: 500 });

    // Time travel determinism: querying tx=1 AFTER tx=2 produces bit-identical result_digest
    const q1Again = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 1,
      valid_time_ns: 250,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(q1Again.result_digest).toEqual(q1.result_digest);
    expect(q1Again.nodes[0].valid_window).toEqual({ valid_from_ns: 100, valid_to_ns: 500 });

    // Immutability violations: duplicate nonce & double supersession
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'n2', node_kind: 'Concept', payload: { v: 99 } }],
          edges: [],
          valid_window: { valid_from_ns: 100, valid_to_ns: 200 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'n-1',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_IMMUTABILITY_VIOLATION'
    );

    expectContractErrorCode(
      () =>
        store.SupersedeAssertion({
          branch_id: 'trunk',
          target_assertion_id: r1.assertion_ids[0],
          reason_code: 'DOUBLE_SUPERSEDE',
          request_nonce: 'sup-already',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_ALREADY_SUPERSEDED'
    );

    expect(events.some((e) => e.event_id === 'OC-EVT-GRAPH-ASSERTION-APPENDED')).toBe(true);
  });

  it('enforces RoleVocabulary cardinality, append-only schema immutability, and pinned NodeRef integrity', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    store.RegisterRoleVocabulary({
      edge_kind: 'ClaimEvidence',
      roles: {
        claim: { min_cardinality: 1, max_cardinality: 1 },
        evidence: { min_cardinality: 1, max_cardinality: null },
      },
      cap_token: u.adminToken,
    });

    // Mutating registered schema fails with E_GRAPH_IMMUTABILITY_VIOLATION
    expectContractErrorCode(
      () =>
        store.RegisterRoleVocabulary({
          edge_kind: 'ClaimEvidence',
          roles: {
            claim: { min_cardinality: 2, max_cardinality: 3 },
          },
          cap_token: u.adminToken,
        }),
      'E_GRAPH_IMMUTABILITY_VIOLATION'
    );

    const rNodes = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        { node_id: 'c1', node_kind: 'Claim', payload: { text: 'Sky is blue' } },
        { node_id: 'ev1', node_kind: 'Evidence', payload: { url: 'https://example.test' } },
      ],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'nodes-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    const claimAssertionId = rNodes.assertion_ids[0];

    // Missing required 'evidence' role -> E_GRAPH_ROLE_INTEGRITY_VIOLATION
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [],
          edges: [
            {
              edge_id: 'ce1',
              edge_kind: 'ClaimEvidence',
              participants: {
                claim: [{ node_id: 'c1', pinned_assertion_id: claimAssertionId }],
              },
              attributes: {},
            },
          ],
          valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'edge-bad-role',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_ROLE_INTEGRITY_VIOLATION'
    );

    // Valid pinned ClaimEvidence edge
    const rEdge = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [],
      edges: [
        {
          edge_id: 'ce1',
          edge_kind: 'ClaimEvidence',
          participants: {
            claim: [{ node_id: 'c1', pinned_assertion_id: claimAssertionId }],
            evidence: [{ node_id: 'ev1', pinned_assertion_id: null }],
          },
          attributes: { weight: 1 },
        },
      ],
      valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'edge-ok',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Attempting to REPLACE_SLICE c1 while ce1 pins claimAssertionId fails with E_GRAPH_ROLE_INTEGRITY_VIOLATION
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'c1', node_kind: 'Claim', payload: { text: 'Updated' } }],
          edges: [],
          valid_window: { valid_from_ns: 100, valid_to_ns: 500 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'REPLACE_SLICE',
          request_nonce: 'split-pinned-fail',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_ROLE_INTEGRITY_VIOLATION'
    );

    // Atomically updating c1 and ce1 across [0, 1000) in the same transaction succeeds
    const rAtomic = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'c1', node_kind: 'Claim', payload: { text: 'Updated' } }],
      edges: [
        {
          edge_id: 'ce1',
          edge_kind: 'ClaimEvidence',
          participants: {
            claim: [{ node_id: 'c1', pinned_assertion_id: null }],
            evidence: [{ node_id: 'ev1', pinned_assertion_id: null }],
          },
          attributes: { weight: 2 },
          supersedes_assertion: rEdge.assertion_ids[0],
        },
      ],
      valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'REPLACE_SLICE',
      request_nonce: 'split-pinned-atomic-ok',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(rAtomic.tx_seq).toBe(3);

    // Now that ce1 no longer pins a single assertion_id, REPLACE_SLICE on c1 succeeds cleanly
    const rSplitAfterUnpin = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'c1', node_kind: 'Claim', payload: { text: 'Slice' } }],
      edges: [],
      valid_window: { valid_from_ns: 100, valid_to_ns: 500 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'REPLACE_SLICE',
      request_nonce: 'split-after-unpin-ok',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(rSplitAfterUnpin.tx_seq).toBe(4);
  });

  it('isolates CoW SpeculativeBranch mutations, enforces branch scope, and supports DiffBranch & AbandonBranch', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    const baseReceipt = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'doc-1',
          node_kind: 'ExperienceFragment',
          payload: { title: 'Home', meta: { lang: 'en' } },
        },
      ],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 10_000 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'trunk-init',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const trunkBefore = store.getBranch('trunk')!;
    const branchScope: ValidWindow = { valid_from_ns: 100, valid_to_ns: 5_000 };
    const acmeCoord: LatticeCoord = { brand: 'acme', region: '*', locale: '*', channel: '*' };

    const br = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: branchScope,
      lattice_scope: acmeCoord,
      request_nonce: 'fork-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(br.branch_id.startsWith('br-')).toBe(true);
    expect(br.base_merkle_root).toEqual(trunkBefore.head_merkle_root);
    expect(br.status).toBe('OPEN');

    // Out-of-scope valid_window -> E_GRAPH_OUT_OF_BRANCH_SCOPE
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: br.branch_id,
          nodes: [{ node_id: 'n-x', node_kind: 'Concept', payload: { x: 1 } }],
          edges: [],
          valid_window: { valid_from_ns: 0, valid_to_ns: 500 },
          lattice_coord: acmeCoord,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'br-oob-window',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_OUT_OF_BRANCH_SCOPE'
    );

    // Out-of-scope lattice_coord -> E_GRAPH_OUT_OF_BRANCH_SCOPE
    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: br.branch_id,
          nodes: [{ node_id: 'n-x', node_kind: 'Concept', payload: { x: 1 } }],
          edges: [],
          valid_window: { valid_from_ns: 200, valid_to_ns: 500 },
          lattice_coord: { brand: 'globex', region: '*', locale: '*', channel: '*' },
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'br-oob-coord',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_OUT_OF_BRANCH_SCOPE'
    );

    // Valid branch mutation leaves trunk untouched (INV-GRAPH-006)
    const brAppend = store.AppendAssertion({
      branch_id: br.branch_id,
      nodes: [
        {
          node_id: 'doc-1',
          node_kind: 'ExperienceFragment',
          payload: { title: 'Acme Home', meta: { lang: 'en' } },
        },
      ],
      edges: [],
      valid_window: { valid_from_ns: 200, valid_to_ns: 1_000 },
      lattice_coord: acmeCoord,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'br-write-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const trunkAfter = store.getBranch('trunk')!;
    expect(trunkAfter.head_merkle_root).toEqual(trunkBefore.head_merkle_root);
    const trunkQuery = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 300,
      lattice_coord: acmeCoord,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(trunkQuery.nodes).toHaveLength(0);

    // Cross-branch isolation: trunk cannot supersede br's assertion
    expectContractErrorCode(
      () =>
        store.SupersedeAssertion({
          branch_id: 'trunk',
          target_assertion_id: brAppend.assertion_ids[0],
          reason_code: 'CROSS_BRANCH',
          request_nonce: 'trunk-steal',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_BRANCH_ISOLATION_BREACH'
    );

    // DiffBranch reports narrowed lattice shift relative to LCA
    const delta = store.DiffBranch({
      branch_a: br.branch_id,
      branch_b: 'trunk',
      valid_window: { valid_from_ns: 0, valid_to_ns: 10_000 },
      lattice_scope: ALL_COORD,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(delta.lca_merkle_root).toEqual(baseReceipt.tx_commit_hash);
    expect(delta.added_nodes).toHaveLength(1);
    expect(delta.lattice_coord_shifts).toHaveLength(1);
    expect(delta.lattice_coord_shifts[0].direction).toBe('NARROWED');

    // AbandonBranch transitions OPEN -> ABANDONED, preserves history, blocks further writes & merges
    const abandoned = store.AbandonBranch({
      branch_id: br.branch_id,
      reason: 'Experiment discarded',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(abandoned.status).toBe('ABANDONED');

    const brHistory = store.QueryAt({
      branch_id: br.branch_id,
      tx_time: 'LATEST',
      valid_time_ns: 300,
      lattice_coord: acmeCoord,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(brHistory.nodes).toHaveLength(1);

    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: br.branch_id,
          nodes: [{ node_id: 'after-abandon', node_kind: 'Concept', payload: {} }],
          edges: [],
          valid_window: { valid_from_ns: 200, valid_to_ns: 300 },
          lattice_coord: acmeCoord,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'br-after-abandon',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_IMMUTABILITY_VIOLATION'
    );

    expectContractErrorCode(
      () =>
        store.ResolveAndMerge({
          source_branch_id: br.branch_id,
          target_branch_id: 'trunk',
          merge_policy: 'STRICT_FAIL_ON_CONFLICT',
          resolution_attestations: [],
          request_nonce: 'merge-abandoned',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_BRANCH_ALREADY_CLOSED'
    );
  });

  it('merges conflict-free branches atomically with two Merkle parents', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'shared', node_kind: 'Concept', payload: { v: 1 } }],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 100 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 't-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const br = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_scope: ALL_COORD,
      request_nonce: 'fork-clean',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Trunk adds [100, 200), branch adds disjoint [200, 300)
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'shared', node_kind: 'Concept', payload: { v: 2 } }],
      edges: [],
      valid_window: { valid_from_ns: 100, valid_to_ns: 200 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 't-2',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    store.AppendAssertion({
      branch_id: br.branch_id,
      nodes: [{ node_id: 'shared', node_kind: 'Concept', payload: { v: 3 } }],
      edges: [],
      valid_window: { valid_from_ns: 200, valid_to_ns: 300 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'b-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const trunkPreMerge = store.getBranch('trunk')!;
    const brPreMerge = store.getBranch(br.branch_id)!;

    const mergeRes = store.ResolveAndMerge({
      source_branch_id: br.branch_id,
      target_branch_id: 'trunk',
      merge_policy: 'STRICT_FAIL_ON_CONFLICT',
      resolution_attestations: [],
      request_nonce: 'merge-clean-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    expect(mergeRes.merkle_parents).toEqual([
      trunkPreMerge.head_merkle_root,
      brPreMerge.head_merkle_root,
    ]);
    expect(store.getBranch(br.branch_id)!.status).toBe('MERGED');

    const qPost = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 250,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(qPost.nodes).toHaveLength(1);
    expect((qPost.nodes[0].payload as { v: number }).v).toBe(3);
  });

  it('fails closed with ConflictBundle on conflicts and allows attested retry from CONFLICT_BLOCKED', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    const br = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_scope: ALL_COORD,
      request_nonce: 'fork-conflict',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // Trunk adds [100, 500), branch adds overlapping [200, 350) with different payload
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'policy-1', node_kind: 'PolicyRule', payload: { limit: 10 } }],
      edges: [],
      valid_window: { valid_from_ns: 100, valid_to_ns: 500 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 't-conf-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    const trunkHeadBefore = store.getBranch('trunk')!.head_merkle_root;

    store.AppendAssertion({
      branch_id: br.branch_id,
      nodes: [{ node_id: 'policy-1', node_kind: 'PolicyRule', payload: { limit: 25 } }],
      edges: [],
      valid_window: { valid_from_ns: 200, valid_to_ns: 350 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'b-conf-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // STRICT_FAIL_ON_CONFLICT aborts atomically with ConflictBundle
    let blockedErr: ConflictMergeError | undefined;
    try {
      store.ResolveAndMerge({
        source_branch_id: br.branch_id,
        target_branch_id: 'trunk',
        merge_policy: 'STRICT_FAIL_ON_CONFLICT',
        resolution_attestations: [],
        request_nonce: 'merge-fail-1',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
    } catch (err) {
      blockedErr = err as ConflictMergeError;
    }

    expect(blockedErr).toBeInstanceOf(ConflictMergeError);
    expect(blockedErr!.code).toBe('E_GRAPH_UNRESOLVED_CONFLICT');
    expect(blockedErr!.conflict_bundle.conflicts).toHaveLength(1);
    expect(blockedErr!.conflict_bundle.conflicts[0].kind).toBe('CONFLICT_TEMPORAL_OVERLAP');
    expect(blockedErr!.conflict_bundle.escalation_targets).toEqual(['S05', 'S09']);
    expect(store.getBranch(br.branch_id)!.status).toBe('CONFLICT_BLOCKED');
    expect(store.getBranch('trunk')!.head_merkle_root).toEqual(trunkHeadBefore);

    const conflictHash = blockedErr!.conflict_bundle.conflicts[0].conflict_hash;

    // Invalid signature attestation must still fail closed
    const badSig = signDigestEd25519(
      ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'branch',
        profile: 'OC-CANON-JSON-v1',
        value: { wrong: true },
      }),
      u.root.principal,
      u.root.privateKey
    );
    expectContractErrorCode(
      () =>
        store.ResolveAndMerge({
          source_branch_id: br.branch_id,
          target_branch_id: 'trunk',
          merge_policy: 'ATTESTED_RESOLUTION',
          resolution_attestations: [
            {
              conflict_hash: conflictHash,
              resolution_strategy: 'SPLIT_INTERVAL',
              signer: u.root.principal,
              signature: badSig,
            },
          ],
          request_nonce: 'merge-bad-sig',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_UNRESOLVED_CONFLICT'
    );

    // Valid signed SPLIT_INTERVAL attestation from CONFLICT_BLOCKED succeeds
    const validSig = signDigestEd25519(conflictHash, u.root.principal, u.root.privateKey);
    const merged = store.ResolveAndMerge({
      source_branch_id: br.branch_id,
      target_branch_id: 'trunk',
      merge_policy: 'ATTESTED_RESOLUTION',
      resolution_attestations: [
        {
          conflict_hash: conflictHash,
          resolution_strategy: 'SPLIT_INTERVAL',
          signer: u.root.principal,
          signature: validSig,
        },
      ],
      request_nonce: 'merge-attested-ok',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(merged.target_branch_id).toBe('trunk');
    expect(store.getBranch(br.branch_id)!.status).toBe('MERGED');

    // Verify trunk now has split intervals [100,200)=10, [200,350)=25, [350,500)=10
    const q150 = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 150,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    const q250 = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 250,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    const q400 = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 400,
      lattice_coord: ALL_COORD,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect((q150.nodes[0].payload as { limit: number }).limit).toBe(10);
    expect((q250.nodes[0].payload as { limit: number }).limit).toBe(25);
    expect((q400.nodes[0].payload as { limit: number }).limit).toBe(10);
  });

  it('detects CONFLICT_STRUCTURAL, CONFLICT_AMBIGUOUS_DIAMOND, and non-overridable CONFLICT_SEMANTIC_INVARIANT', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });

    // Base Claim node on trunk
    const baseClaim = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'claim-1', node_kind: 'Claim', payload: { stmt: 'P' } }],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'base-claim',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    // 1. CONFLICT_AMBIGUOUS_DIAMOND: branch adds (*,*,en,*), trunk adds (*,*,*,web)
    const brDiamond = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_scope: ALL_COORD,
      request_nonce: 'fork-diamond',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [{ node_id: 'hero', node_kind: 'ExperienceFragment', payload: { text: 'Web' } }],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 500 },
      lattice_coord: { brand: '*', region: '*', locale: '*', channel: 'web' },
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 't-web',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    store.AppendAssertion({
      branch_id: brDiamond.branch_id,
      nodes: [{ node_id: 'hero', node_kind: 'ExperienceFragment', payload: { text: 'English' } }],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 500 },
      lattice_coord: { brand: '*', region: '*', locale: 'en', channel: '*' },
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'b-en',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    let diamondErr: ConflictMergeError | undefined;
    try {
      store.ResolveAndMerge({
        source_branch_id: brDiamond.branch_id,
        target_branch_id: 'trunk',
        merge_policy: 'STRICT_FAIL_ON_CONFLICT',
        resolution_attestations: [],
        request_nonce: 'merge-diamond-fail',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
    } catch (err) {
      diamondErr = err as ConflictMergeError;
    }
    expect(diamondErr).toBeInstanceOf(ConflictMergeError);
    expect(diamondErr!.conflict_bundle.conflicts.some((c) => c.kind === 'CONFLICT_AMBIGUOUS_DIAMOND')).toBe(
      true
    );

    // 2. CONFLICT_SEMANTIC_INVARIANT: active Claim + NegatesEdge cannot be bypassed via EXPLICIT_OVERRIDE
    const brNeg = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 1,
      valid_window_scope: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_scope: ALL_COORD,
      request_nonce: 'fork-negate',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    store.AppendAssertion({
      branch_id: brNeg.branch_id,
      nodes: [],
      edges: [
        {
          edge_id: 'neg-1',
          edge_kind: 'NegatesEdge',
          participants: {
            target: [{ node_id: 'claim-1', pinned_assertion_id: baseClaim.assertion_ids[0] }],
          },
          attributes: { reason: 'contradiction' },
        },
      ],
      valid_window: { valid_from_ns: 0, valid_to_ns: 500 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'b-neg',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    let semErr: ConflictMergeError | undefined;
    try {
      store.ResolveAndMerge({
        source_branch_id: brNeg.branch_id,
        target_branch_id: 'trunk',
        merge_policy: 'STRICT_FAIL_ON_CONFLICT',
        resolution_attestations: [],
        request_nonce: 'merge-sem-fail',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
    } catch (err) {
      semErr = err as ConflictMergeError;
    }
    expect(semErr).toBeInstanceOf(ConflictMergeError);
    const semConflict = semErr!.conflict_bundle.conflicts.find(
      (c) => c.kind === 'CONFLICT_SEMANTIC_INVARIANT'
    )!;
    expect(semConflict).toBeDefined();
    expect(semConflict.auto_resolvable).toBe(false);

    // EXPLICIT_OVERRIDE is forbidden for CONFLICT_SEMANTIC_INVARIANT
    expectContractErrorCode(
      () =>
        store.ResolveAndMerge({
          source_branch_id: brNeg.branch_id,
          target_branch_id: 'trunk',
          merge_policy: 'ATTESTED_RESOLUTION',
          resolution_attestations: [
            {
              conflict_hash: semConflict.conflict_hash,
              resolution_strategy: 'EXPLICIT_OVERRIDE',
              signer: u.root.principal,
              signature: signDigestEd25519(
                semConflict.conflict_hash,
                u.root.principal,
                u.root.privateKey
              ),
            },
          ],
          request_nonce: 'merge-sem-override-rejected',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.adminToken,
        }),
      'E_GRAPH_UNRESOLVED_CONFLICT'
    );

    // 3. CONFLICT_STRUCTURAL: Divergent supersession of claim-1 on two branches
    const brSupA = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 1,
      valid_window_scope: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_scope: ALL_COORD,
      request_nonce: 'fork-sup-a',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    const brSupB = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 1,
      valid_window_scope: { valid_from_ns: 0, valid_to_ns: 1_000 },
      lattice_scope: ALL_COORD,
      request_nonce: 'fork-sup-b',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    store.SupersedeAssertion({
      branch_id: brSupA.branch_id,
      target_assertion_id: baseClaim.assertion_ids[0],
      replacement_node: { node_id: 'claim-1', node_kind: 'Claim', payload: { stmt: 'P1' } },
      reason_code: 'EDIT_A',
      request_nonce: 'sup-a',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    store.SupersedeAssertion({
      branch_id: brSupB.branch_id,
      target_assertion_id: baseClaim.assertion_ids[0],
      replacement_node: { node_id: 'claim-1', node_kind: 'Claim', payload: { stmt: 'P2' } },
      reason_code: 'EDIT_B',
      request_nonce: 'sup-b',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    let structErr: ConflictMergeError | undefined;
    try {
      store.ResolveAndMerge({
        source_branch_id: brSupA.branch_id,
        target_branch_id: brSupB.branch_id,
        merge_policy: 'STRICT_FAIL_ON_CONFLICT',
        resolution_attestations: [],
        request_nonce: 'merge-struct-fail',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.adminToken,
      });
    } catch (err) {
      structErr = err as ConflictMergeError;
    }
    expect(structErr).toBeInstanceOf(ConflictMergeError);
    expect(structErr!.conflict_bundle.conflicts.some((c) => c.kind === 'CONFLICT_STRUCTURAL')).toBe(
      true
    );

    // RETRACT_COMPETITOR resolves CONFLICT_SEMANTIC_INVARIANT by retracting the contradicting NegatesEdge
    const mergedNegRetracted = store.ResolveAndMerge({
      source_branch_id: brNeg.branch_id,
      target_branch_id: 'trunk',
      merge_policy: 'ATTESTED_RESOLUTION',
      resolution_attestations: [
        {
          conflict_hash: semConflict.conflict_hash,
          resolution_strategy: 'RETRACT_COMPETITOR',
          signer: u.root.principal,
          signature: signDigestEd25519(
            semConflict.conflict_hash,
            u.root.principal,
            u.root.privateKey
          ),
        },
      ],
      request_nonce: 'merge-sem-retract-ok',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });
    expect(store.getBranch(brNeg.branch_id)!.status).toBe('MERGED');
    expect(mergedNegRetracted.target_branch_id).toBe('trunk');
  });

  it('supports QueryAt pattern filters, inherited lattice matching, and zero-arg createHypergraphStore()', () => {
    const u = makeTestUniverse();
    const store = createHypergraphStore();

    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        { node_id: 'global-doc', node_kind: 'Concept', payload: { scope: 'global' } },
        { node_id: 'other-item', node_kind: 'PolicyRule', payload: { rule: 1 } },
      ],
      edges: [],
      valid_window: { valid_from_ns: 0, valid_to_ns: 500 },
      lattice_coord: ALL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'z-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.adminToken,
    });

    const specificCoord: LatticeCoord = {
      brand: 'acme',
      region: 'us',
      locale: 'en',
      channel: 'web',
    };

    const exactOnly = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 100,
      lattice_coord: specificCoord,
      pattern: { include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(exactOnly.nodes).toHaveLength(0);

    const inheritedFiltered = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: 100,
      lattice_coord: specificCoord,
      pattern: {
        include_inherited_lattice: true,
        node_kinds: ['Concept'],
        entity_ids: ['global-doc'],
      },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.readOnlyToken,
    });
    expect(inheritedFiltered.nodes).toHaveLength(1);
    expect(inheritedFiltered.nodes[0].node_id).toBe('global-doc');

    expectContractErrorCode(
      () =>
        store.AppendAssertion({
          branch_id: 'trunk',
          nodes: [{ node_id: 'denied', node_kind: 'Concept', payload: {} }],
          edges: [],
          valid_window: { valid_from_ns: 0, valid_to_ns: 100 },
          lattice_coord: ALL_COORD,
          overlap_policy: 'STRICT_REJECT',
          request_nonce: 'z-denied',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.readOnlyToken,
        }),
      'E_GRAPH_UNAUTHORIZED_CAPABILITY'
    );
  });
});
