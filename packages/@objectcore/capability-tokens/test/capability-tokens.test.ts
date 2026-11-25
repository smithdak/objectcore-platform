import { describe, expect, it } from 'vitest';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  generateP256Keypair,
  signDigestEd25519,
  signDigestP256,
} from '@objectcore/crypto-proofs';
import {
  ContractError,
  type CapabilityToken,
  type CeremonyKind,
  type ContentDigest,
  type LatticeScopeDescriptor,
  type PrincipalId,
  type QuorumAttestation,
  type QuorumSignatureEntry,
  type ResourceScopeDescriptor,
  type RevocationFrontier,
  type RootKeySet,
  type SignatureEnvelope,
} from '@objectcore/tcb-contracts';
import {
  AttenuateCapability,
  computeCapabilityTokenDigest,
  computeQuorumChallengeDigest,
  computeQuorumNonceDigest,
  MAX_DELEGATION_DEPTH,
  VerifyCapability,
  VerifyQuorumAttestation,
  type CapabilityTokenBody,
} from '../src/index.js';

function expectContractError(fn: () => unknown, expectedCode: string): void {
  let caught: unknown;
  try {
    fn();
  } catch (err) {
    caught = err;
  }
  expect(caught).toBeInstanceOf(ContractError);
  expect((caught as ContractError).code).toBe(expectedCode);
}

const ZERO_ROOT_DIGEST: ContentDigest = {
  alg: 'blake3-256',
  domain: 'root-set',
  digest_hex: '0'.repeat(64),
};

const ALL_LATTICE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const ALL_RESOURCE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'ALL', values: [] },
  node_prefixes: ['*'],
  max_blast_radius_tier: 'CRITICAL',
};

function createTrustFixture(nowTx = 100, nowUtcMs = 1_700_000_000_000) {
  const root1Keys = generateEd25519Keypair();
  const root2Keys = generateP256Keypair();
  const root3Keys = generateP256Keypair();

  const root1Id = 'oc:principal:human-root:00000000000000000000000000000001';
  const root2Id = 'oc:principal:human-root:00000000000000000000000000000002';
  const root3Id = 'oc:principal:human-root:00000000000000000000000000000003';

  const rootSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: {
      epoch: 1,
      principals: [root1Id, root2Id, root3Id],
    },
  });

  const root1: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: root1Id,
    key_id: 'root-key-1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Keys.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
  };

  const root2: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: root2Id,
    key_id: 'root-key-2',
    key_epoch: 1,
    public_key_alg: 'ecdsa-p256-sha256',
    public_key_hex: root2Keys.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
  };

  const root3: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: root3Id,
    key_id: 'root-key-3',
    key_epoch: 1,
    public_key_alg: 'webauthn-es256',
    public_key_hex: root3Keys.publicKeyHex,
    trust_anchor_digest: rootSetDigest,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootSetDigest,
    active_principals: [root1, root2, root3],
    epoch: 1,
  };

  const createAgent = (suffix: string) => {
    const keys = generateEd25519Keypair();
    const principal: PrincipalId = {
      principal_class: 'AUTONOMOUS_AGENT',
      id: `oc:principal:autonomous-agent:${suffix.padStart(32, '0')}`,
      key_id: `agent-key-${suffix}`,
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: keys.publicKeyHex,
      trust_anchor_digest: rootSetDigest,
    };
    return { principal, keys };
  };

  const createKernel = (suffix: string) => {
    const keys = generateEd25519Keypair();
    const measurementDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'admission',
      profile: 'OC-CANON-JSON-v1',
      value: { image: `kernel-${suffix}` },
    });
    const principal: PrincipalId = {
      principal_class: 'SYSTEM_KERNEL',
      id: `oc:principal:system-kernel:${suffix.padStart(32, '0')}`,
      key_id: `kernel-key-${suffix}`,
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: keys.publicKeyHex,
      trust_anchor_digest: rootSetDigest,
      kernel_measurement_digest: measurementDigest,
    };
    return { principal, keys };
  };

  const buildFrontier = (overrides?: Partial<RevocationFrontier>): RevocationFrontier => {
    const revokedTokenDigests = overrides?.revoked_token_digests ?? [];
    const revokedMerkleRoot =
      overrides?.revoked_token_merkle_root ??
      computeRevocationMerkleRoot(revokedTokenDigests, 'blake3-256');
    const issuedAtTx = overrides?.issued_at_tx ?? nowTx;
    const issuedAtUtcMs = overrides?.issued_at_utc_ms ?? nowUtcMs;
    const maxStalenessMs = overrides?.max_staleness_ms ?? 300_000;
    const frontierEpoch = overrides?.frontier_epoch ?? 10;
    const revokedPrincipalIds = overrides?.revoked_principal_ids ?? [];
    const revokedKeyIds = overrides?.revoked_key_ids ?? [];
    const signerPrincipal = overrides?.signer_principal ?? root1;

    const frontierDigest =
      overrides?.frontier_digest ??
      ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'revocation',
        profile: 'OC-CANON-JSON-v1',
        value: {
          frontier_epoch: frontierEpoch,
          issued_at_tx: issuedAtTx,
          issued_at_utc_ms: issuedAtUtcMs,
          max_staleness_ms: maxStalenessMs,
          revoked_key_ids: revokedKeyIds,
          revoked_principal_ids: revokedPrincipalIds,
          revoked_token_merkle_root: {
            alg: revokedMerkleRoot.alg,
            domain: revokedMerkleRoot.domain,
            digest_hex: revokedMerkleRoot.digest_hex,
          },
        },
      });

    const signature =
      overrides?.signature ?? signDigestEd25519(frontierDigest, signerPrincipal, root1Keys.privateKeyHex);

    return {
      frontier_epoch: frontierEpoch,
      issued_at_tx: issuedAtTx,
      issued_at_utc_ms: issuedAtUtcMs,
      max_staleness_ms: maxStalenessMs,
      revoked_token_merkle_root: revokedMerkleRoot,
      revoked_token_digests: revokedTokenDigests,
      revoked_principal_ids: revokedPrincipalIds,
      revoked_key_ids: revokedKeyIds,
      frontier_digest: frontierDigest,
      signer_principal: signerPrincipal,
      signature,
    };
  };

  const signTokenBody = (
    body: CapabilityTokenBody,
    issuerPrivateKey: string,
    alg: 'blake3-256' | 'sha2-256' = 'blake3-256'
  ): CapabilityToken => {
    const tokenDigest = computeCapabilityTokenDigest(body, alg, 'OC-CANON-JSON-v1');
    const signature: SignatureEnvelope =
      body.issuer.public_key_alg === 'ed25519'
        ? signDigestEd25519(tokenDigest, body.issuer, issuerPrivateKey)
        : signDigestP256(tokenDigest, body.issuer, issuerPrivateKey, body.issuer.public_key_alg);
    return {
      ...body,
      token_digest: tokenDigest,
      signature,
    };
  };

  const createRootToken = (
    subject: PrincipalId,
    overrides?: Partial<CapabilityTokenBody>,
    alg: 'blake3-256' | 'sha2-256' = 'blake3-256'
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: overrides?.token_id ?? 'tok-root-1',
      issuer: overrides?.issuer ?? root1,
      subject,
      actions: overrides?.actions ?? ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE', 'OC-CAP-TCB-VERIFY'],
      lattice_scope: overrides?.lattice_scope ?? ALL_LATTICE,
      resource_scope: overrides?.resource_scope ?? ALL_RESOURCE,
      not_before_tx: overrides?.not_before_tx ?? nowTx - 10,
      not_after_tx: overrides?.not_after_tx ?? nowTx + 100,
      not_before_utc_ms: overrides?.not_before_utc_ms ?? nowUtcMs - 60_000,
      not_after_utc_ms: overrides?.not_after_utc_ms ?? nowUtcMs + 600_000,
      max_delegation_depth: overrides?.max_delegation_depth ?? MAX_DELEGATION_DEPTH,
      parent_token_hash: overrides?.parent_token_hash ?? null,
      root_quorum_hash: overrides?.root_quorum_hash ?? null,
      revocation_epoch: overrides?.revocation_epoch ?? 1,
      nonce: overrides?.nonce ?? 'root-nonce-1',
    };
    return signTokenBody(body, root1Keys.privateKeyHex, alg);
  };

  return {
    nowTx,
    nowUtcMs,
    root1,
    root1Keys,
    root2,
    root2Keys,
    root3,
    root3Keys,
    rootKeySet,
    rootSetDigest,
    createAgent,
    createKernel,
    buildFrontier,
    signTokenBody,
    createRootToken,
  };
}

describe('@objectcore/capability-tokens', () => {
  describe('AttenuateCapability & VerifyCapability', () => {
    it('attenuates and verifies a multi-hop delegation chain with monotonic narrowing', () => {
      const fx = createTrustFixture();
      const agent1 = fx.createAgent('1');
      const agent2 = fx.createAgent('2');
      const kernel = fx.createKernel('1');
      const frontier = fx.buildFrontier();

      const rootToken = fx.createRootToken(agent1.principal, {
        actions: ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE', 'OC-CAP-TCB-VERIFY'],
        lattice_scope: {
          brand: { mode: 'ALL', values: [] },
          region: { mode: 'EXACT_SET', values: ['us-east', 'eu-west'] },
          locale: { mode: 'ALL', values: [] },
          channel: { mode: 'EXACT_SET', values: ['web', 'mobile'] },
        },
        resource_scope: {
          tenant_ids: { mode: 'EXACT_SET', values: ['acme', 'globex'] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['/tenants/acme/', '/tenants/globex'],
          max_blast_radius_tier: 'HIGH',
        },
        max_delegation_depth: 5,
      });

      const hop1Scope: LatticeScopeDescriptor = {
        brand: { mode: 'EXACT_SET', values: ['brand-a', 'brand-b'] },
        region: { mode: 'EXACT_SET', values: ['us-east'] },
        locale: { mode: 'EXACT_SET', values: ['en-US'] },
        channel: { mode: 'EXACT_SET', values: ['web'] },
      };
      const hop1Res: ResourceScopeDescriptor = {
        tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S02', 'S03'] },
        node_prefixes: ['/tenants/acme/nodes'],
        max_blast_radius_tier: 'MEDIUM',
      };

      const hop1Body: CapabilityTokenBody = {
        token_id: 'tok-hop-1',
        issuer: agent1.principal,
        subject: agent2.principal,
        actions: ['OC-CAP-GRAPH-READ', 'OC-CAP-TCB-VERIFY'],
        lattice_scope: hop1Scope,
        resource_scope: hop1Res,
        not_before_tx: fx.nowTx - 5,
        not_after_tx: fx.nowTx + 50,
        not_before_utc_ms: fx.nowUtcMs - 30_000,
        not_after_utc_ms: fx.nowUtcMs + 300_000,
        max_delegation_depth: 3,
        parent_token_hash: rootToken.token_digest,
        root_quorum_hash: rootToken.root_quorum_hash,
        revocation_epoch: 2,
        nonce: 'hop-1-nonce',
      };
      const hop1Sig = signDigestEd25519(
        computeCapabilityTokenDigest(hop1Body),
        agent1.principal,
        agent1.keys.privateKeyHex
      );

      const hop1 = AttenuateCapability({
        token_id: hop1Body.token_id,
        parent_chain: [rootToken],
        child_subject: agent2.principal,
        attenuated_actions: hop1Body.actions,
        attenuated_lattice_scope: hop1Body.lattice_scope,
        attenuated_resource_scope: hop1Body.resource_scope,
        child_not_before_tx: hop1Body.not_before_tx,
        child_not_after_tx: hop1Body.not_after_tx,
        child_not_before_utc_ms: hop1Body.not_before_utc_ms,
        child_not_after_utc_ms: hop1Body.not_after_utc_ms,
        child_max_delegation_depth: hop1Body.max_delegation_depth,
        revocation_epoch: hop1Body.revocation_epoch,
        nonce: hop1Body.nonce,
        issuer_signature: hop1Sig,
        root_key_set: fx.rootKeySet,
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });

      const hop2Body: CapabilityTokenBody = {
        token_id: 'tok-hop-2',
        issuer: agent2.principal,
        subject: kernel.principal,
        actions: ['OC-CAP-GRAPH-READ'],
        lattice_scope: {
          ...hop1Scope,
          brand: { mode: 'EXACT_SET', values: ['brand-a'] },
        },
        resource_scope: {
          tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
          node_prefixes: ['/tenants/acme/nodes/sub'],
          max_blast_radius_tier: 'LOW',
        },
        not_before_tx: fx.nowTx,
        not_after_tx: fx.nowTx + 20,
        not_before_utc_ms: fx.nowUtcMs - 10_000,
        not_after_utc_ms: fx.nowUtcMs + 60_000,
        max_delegation_depth: 1,
        parent_token_hash: hop1.token_digest,
        root_quorum_hash: hop1.root_quorum_hash,
        revocation_epoch: 3,
        nonce: 'hop-2-nonce',
      };
      const hop2Sig = signDigestEd25519(
        computeCapabilityTokenDigest(hop2Body),
        agent2.principal,
        agent2.keys.privateKeyHex
      );

      const hop2 = AttenuateCapability({
        token_id: hop2Body.token_id,
        parent_chain: [rootToken, hop1],
        child_subject: kernel.principal,
        attenuated_actions: hop2Body.actions,
        attenuated_lattice_scope: hop2Body.lattice_scope,
        attenuated_resource_scope: hop2Body.resource_scope,
        child_not_before_tx: hop2Body.not_before_tx,
        child_not_after_tx: hop2Body.not_after_tx,
        child_not_before_utc_ms: hop2Body.not_before_utc_ms,
        child_not_after_utc_ms: hop2Body.not_after_utc_ms,
        child_max_delegation_depth: hop2Body.max_delegation_depth,
        revocation_epoch: hop2Body.revocation_epoch,
        nonce: hop2Body.nonce,
        issuer_signature: hop2Sig,
        root_key_set: fx.rootKeySet,
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });

      const result = VerifyCapability({
        token_chain: [rootToken, hop1, hop2],
        required_action: 'OC-CAP-GRAPH-READ',
        required_lattice_scope: {
          brand: { mode: 'EXACT_SET', values: ['brand-a'] },
          region: { mode: 'EXACT_SET', values: ['us-east'] },
          locale: { mode: 'EXACT_SET', values: ['en-US'] },
          channel: { mode: 'EXACT_SET', values: ['web'] },
        },
        required_resource_scope: {
          tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
          node_prefixes: ['/tenants/acme/nodes/sub/leaf'],
          max_blast_radius_tier: 'LOW',
        },
        root_key_set: fx.rootKeySet,
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });

      expect(result.authorized).toBe(true);
      expect(result.chain_depth).toBe(2);
      expect(result.leaf_subject.id).toBe(kernel.principal.id);
      expect(result.root_issuer.id).toBe(fx.root1.id);
      expect(result.effective_actions).toEqual(['OC-CAP-GRAPH-READ']);
      expect(result.leaf_token_digest).toEqual(hop2.token_digest);
    });

    it('supports MAX_DELEGATION_DEPTH = 8 (9 tokens) and rejects depth > 8', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const agents = Array.from({ length: 10 }, (_, idx) => fx.createAgent(String(idx + 1)));

      const chain: CapabilityToken[] = [
        fx.createRootToken(agents[0].principal, {
          max_delegation_depth: MAX_DELEGATION_DEPTH,
          actions: ['OC-CAP-GRAPH-READ'],
        }),
      ];

      for (let hop = 1; hop <= MAX_DELEGATION_DEPTH; hop++) {
        const parent = chain[hop - 1];
        const issuer = agents[hop - 1];
        const subject = agents[hop];
        const remaining = MAX_DELEGATION_DEPTH - hop;
        const body: CapabilityTokenBody = {
          token_id: `tok-${hop}`,
          issuer: issuer.principal,
          subject: subject.principal,
          actions: ['OC-CAP-GRAPH-READ'],
          lattice_scope: ALL_LATTICE,
          resource_scope: ALL_RESOURCE,
          not_before_tx: parent.not_before_tx,
          not_after_tx: parent.not_after_tx,
          not_before_utc_ms: parent.not_before_utc_ms,
          not_after_utc_ms: parent.not_after_utc_ms,
          max_delegation_depth: remaining,
          parent_token_hash: parent.token_digest,
          root_quorum_hash: null,
          revocation_epoch: 1,
          nonce: `nonce-${hop}`,
        };
        const sig = signDigestEd25519(
          computeCapabilityTokenDigest(body),
          issuer.principal,
          issuer.keys.privateKeyHex
        );
        const next = AttenuateCapability({
          token_id: body.token_id,
          parent_chain: chain,
          child_subject: subject.principal,
          attenuated_actions: body.actions,
          attenuated_lattice_scope: body.lattice_scope,
          attenuated_resource_scope: body.resource_scope,
          child_not_before_tx: body.not_before_tx,
          child_not_after_tx: body.not_after_tx,
          child_not_before_utc_ms: body.not_before_utc_ms,
          child_not_after_utc_ms: body.not_after_utc_ms,
          child_max_delegation_depth: remaining,
          revocation_epoch: 1,
          nonce: body.nonce,
          issuer_signature: sig,
          root_key_set: fx.rootKeySet,
          revocation_frontier: frontier,
          now_tx: fx.nowTx,
          now_utc_ms: fx.nowUtcMs,
        });
        chain.push(next);
      }

      expect(chain).toHaveLength(9);
      const verified = VerifyCapability({
        token_chain: chain,
        required_action: 'OC-CAP-GRAPH-READ',
        required_lattice_scope: ALL_LATTICE,
        required_resource_scope: ALL_RESOURCE,
        root_key_set: fx.rootKeySet,
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });
      expect(verified.chain_depth).toBe(8);

      // Attempting a 9th delegation (10th token) fails with E_TCB_DELEGATION_DEPTH_EXCEEDED
      const lastIssuer = agents[8];
      const extraSubject = agents[9];
      const lastParent = chain[chain.length - 1];
      const extraBody: CapabilityTokenBody = {
        token_id: 'tok-9',
        issuer: lastIssuer.principal,
        subject: extraSubject.principal,
        actions: ['OC-CAP-GRAPH-READ'],
        lattice_scope: ALL_LATTICE,
        resource_scope: ALL_RESOURCE,
        not_before_tx: lastParent.not_before_tx,
        not_after_tx: lastParent.not_after_tx,
        not_before_utc_ms: lastParent.not_before_utc_ms,
        not_after_utc_ms: lastParent.not_after_utc_ms,
        max_delegation_depth: 0,
        parent_token_hash: lastParent.token_digest,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'nonce-9',
      };
      const extraSig = signDigestEd25519(
        computeCapabilityTokenDigest(extraBody),
        lastIssuer.principal,
        lastIssuer.keys.privateKeyHex
      );

      expectContractError(
        () =>
          AttenuateCapability({
            token_id: extraBody.token_id,
            parent_chain: chain,
            child_subject: extraSubject.principal,
            attenuated_actions: extraBody.actions,
            attenuated_lattice_scope: extraBody.lattice_scope,
            attenuated_resource_scope: extraBody.resource_scope,
            child_not_before_tx: extraBody.not_before_tx,
            child_not_after_tx: extraBody.not_after_tx,
            child_not_before_utc_ms: extraBody.not_before_utc_ms,
            child_not_after_utc_ms: extraBody.not_after_utc_ms,
            child_max_delegation_depth: 0,
            revocation_epoch: 1,
            nonce: extraBody.nonce,
            issuer_signature: extraSig,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_DELEGATION_DEPTH_EXCEEDED'
      );

      const forgedChain = [...chain, { ...extraBody, token_digest: computeCapabilityTokenDigest(extraBody), signature: extraSig }];
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: forgedChain,
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_DELEGATION_DEPTH_EXCEEDED'
      );
    });

    it('rejects depth monotonic violations and root depth > 8', () => {
      const fx = createTrustFixture();
      const agent1 = fx.createAgent('1');
      const agent2 = fx.createAgent('2');
      const frontier = fx.buildFrontier();

      const badRoot = fx.createRootToken(agent1.principal, { max_delegation_depth: 9 });
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [badRoot],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_DELEGATION_DEPTH_EXCEEDED'
      );

      const root = fx.createRootToken(agent1.principal, { max_delegation_depth: 2 });
      const badChildBody: CapabilityTokenBody = {
        token_id: 'tok-bad-depth',
        issuer: agent1.principal,
        subject: agent2.principal,
        actions: ['OC-CAP-GRAPH-READ'],
        lattice_scope: ALL_LATTICE,
        resource_scope: ALL_RESOURCE,
        not_before_tx: root.not_before_tx,
        not_after_tx: root.not_after_tx,
        not_before_utc_ms: root.not_before_utc_ms,
        not_after_utc_ms: root.not_after_utc_ms,
        max_delegation_depth: 2, // not strictly < parent (2)
        parent_token_hash: root.token_digest,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'nonce-bad-depth',
      };
      const sig = signDigestEd25519(
        computeCapabilityTokenDigest(badChildBody),
        agent1.principal,
        agent1.keys.privateKeyHex
      );

      expectContractError(
        () =>
          AttenuateCapability({
            token_id: badChildBody.token_id,
            parent_chain: [root],
            child_subject: agent2.principal,
            attenuated_actions: badChildBody.actions,
            attenuated_lattice_scope: badChildBody.lattice_scope,
            attenuated_resource_scope: badChildBody.resource_scope,
            child_not_before_tx: badChildBody.not_before_tx,
            child_not_after_tx: badChildBody.not_after_tx,
            child_not_before_utc_ms: badChildBody.not_before_utc_ms,
            child_not_after_utc_ms: badChildBody.not_after_utc_ms,
            child_max_delegation_depth: 2,
            revocation_epoch: 1,
            nonce: badChildBody.nonce,
            issuer_signature: sig,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_DELEGATION_DEPTH_EXCEEDED'
      );
    });

    it('blocks non-delegable L0 capabilities for non-HUMAN_ROOT subjects', () => {
      const fx = createTrustFixture();
      const agent = fx.createAgent('1');
      const frontier = fx.buildFrontier();

      // Root token issued to AUTONOMOUS_AGENT with OC-CAP-TCB-ADMIT-L0 must fail
      const agentWithL0 = fx.createRootToken(agent.principal, {
        actions: ['OC-CAP-TCB-ADMIT-L0'],
      });

      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [agentWithL0],
            required_action: 'OC-CAP-TCB-ADMIT-L0',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN'
      );

      // HUMAN_ROOT holding OC-CAP-TCB-ROTATE-ROOT is permitted, but delegating to agent fails
      const rootToRoot = fx.createRootToken(fx.root2, {
        actions: ['OC-CAP-TCB-ROTATE-ROOT', 'OC-CAP-TCB-READ'],
      });
      const okRoot = VerifyCapability({
        token_chain: [rootToRoot],
        required_action: 'OC-CAP-TCB-ROTATE-ROOT',
        required_lattice_scope: ALL_LATTICE,
        required_resource_scope: ALL_RESOURCE,
        root_key_set: fx.rootKeySet,
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });
      expect(okRoot.authorized).toBe(true);

      const escalateBody: CapabilityTokenBody = {
        token_id: 'tok-escalate',
        issuer: fx.root2,
        subject: agent.principal,
        actions: ['OC-CAP-TCB-ROTATE-ROOT'],
        lattice_scope: ALL_LATTICE,
        resource_scope: ALL_RESOURCE,
        not_before_tx: rootToRoot.not_before_tx,
        not_after_tx: rootToRoot.not_after_tx,
        not_before_utc_ms: rootToRoot.not_before_utc_ms,
        not_after_utc_ms: rootToRoot.not_after_utc_ms,
        max_delegation_depth: 1,
        parent_token_hash: rootToRoot.token_digest,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'escalate-nonce',
      };
      const root2Sig = signDigestP256(
        computeCapabilityTokenDigest(escalateBody),
        fx.root2,
        fx.root2Keys.privateKeyHex,
        'ecdsa-p256-sha256'
      );

      expectContractError(
        () =>
          AttenuateCapability({
            token_id: escalateBody.token_id,
            parent_chain: [rootToRoot],
            child_subject: agent.principal,
            attenuated_actions: ['OC-CAP-TCB-ROTATE-ROOT'],
            attenuated_lattice_scope: ALL_LATTICE,
            attenuated_resource_scope: ALL_RESOURCE,
            child_not_before_tx: escalateBody.not_before_tx,
            child_not_after_tx: escalateBody.not_after_tx,
            child_not_before_utc_ms: escalateBody.not_before_utc_ms,
            child_not_after_utc_ms: escalateBody.not_after_utc_ms,
            child_max_delegation_depth: 1,
            revocation_epoch: 1,
            nonce: escalateBody.nonce,
            issuer_signature: root2Sig,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN'
      );
    });

    it('enforces path-segment boundary matching and blocks prefix collisions and dot traversals', () => {
      const fx = createTrustFixture();
      const agent1 = fx.createAgent('1');
      const agent2 = fx.createAgent('2');
      const frontier = fx.buildFrontier();

      const acmeRoot = fx.createRootToken(agent1.principal, {
        actions: ['OC-CAP-GRAPH-READ'],
        resource_scope: {
          tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['/tenants/acme'],
          max_blast_radius_tier: 'MEDIUM',
        },
      });

      // Cross-tenant prefix collision: /tenants/acme_corp/secret MUST fail
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [acmeRoot],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: {
              tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
              subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
              node_prefixes: ['/tenants/acme_corp/secret'],
              max_blast_radius_tier: 'LOW',
            },
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_CAPABILITY_DENIED'
      );

      // Dot-traversal prefix MUST fail sanitization
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [acmeRoot],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: {
              tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
              subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
              node_prefixes: ['/tenants/acme/../acme_corp/secret'],
              max_blast_radius_tier: 'LOW',
            },
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_CAPABILITY_DENIED'
      );

      // Attenuation with malformed or widening prefix fails with E_TCB_ATTENUATION_VIOLATION
      for (const badPrefix of ['', 'tenants/acme', '/tenants/acme//sub', '/tenants/./acme', '/tenants/acme_corp']) {
        const badBody: CapabilityTokenBody = {
          token_id: 'tok-bad-prefix',
          issuer: agent1.principal,
          subject: agent2.principal,
          actions: ['OC-CAP-GRAPH-READ'],
          lattice_scope: ALL_LATTICE,
          resource_scope: {
            tenant_ids: { mode: 'EXACT_SET', values: ['acme'] },
            subsystem_ids: { mode: 'ALL', values: [] },
            node_prefixes: [badPrefix],
            max_blast_radius_tier: 'LOW',
          },
          not_before_tx: acmeRoot.not_before_tx,
          not_after_tx: acmeRoot.not_after_tx,
          not_before_utc_ms: acmeRoot.not_before_utc_ms,
          not_after_utc_ms: acmeRoot.not_after_utc_ms,
          max_delegation_depth: 1,
          parent_token_hash: acmeRoot.token_digest,
          root_quorum_hash: null,
          revocation_epoch: 1,
          nonce: 'bad-prefix-nonce',
        };
        const sig = signDigestEd25519(
          computeCapabilityTokenDigest(badBody),
          agent1.principal,
          agent1.keys.privateKeyHex
        );
        expectContractError(
          () =>
            AttenuateCapability({
              token_id: badBody.token_id,
              parent_chain: [acmeRoot],
              child_subject: agent2.principal,
              attenuated_actions: badBody.actions,
              attenuated_lattice_scope: badBody.lattice_scope,
              attenuated_resource_scope: badBody.resource_scope,
              child_not_before_tx: badBody.not_before_tx,
              child_not_after_tx: badBody.not_after_tx,
              child_not_before_utc_ms: badBody.not_before_utc_ms,
              child_not_after_utc_ms: badBody.not_after_utc_ms,
              child_max_delegation_depth: 1,
              revocation_epoch: 1,
              nonce: badBody.nonce,
              issuer_signature: sig,
              root_key_set: fx.rootKeySet,
              revocation_frontier: frontier,
              now_tx: fx.nowTx,
              now_utc_ms: fx.nowUtcMs,
            }),
          'E_TCB_ATTENUATION_VIOLATION'
        );
      }
    });

    it('rejects widening across actions, lattice scope, blast radius, and dual-clock window', () => {
      const fx = createTrustFixture();
      const agent1 = fx.createAgent('1');
      const agent2 = fx.createAgent('2');
      const frontier = fx.buildFrontier();

      const parent = fx.createRootToken(agent1.principal, {
        actions: ['OC-CAP-GRAPH-READ'],
        lattice_scope: {
          brand: { mode: 'EXACT_SET', values: ['b1'] },
          region: { mode: 'EXACT_SET', values: ['us'] },
          locale: { mode: 'EXACT_SET', values: ['en-US'] },
          channel: { mode: 'EXACT_SET', values: ['web'] },
        },
        resource_scope: {
          tenant_ids: { mode: 'EXACT_SET', values: ['t1'] },
          subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
          node_prefixes: ['/tenants/t1'],
          max_blast_radius_tier: 'MEDIUM',
        },
      });

      const attemptAttenuate = (overrides: Partial<CapabilityTokenBody>) => {
        const body: CapabilityTokenBody = {
          token_id: 'tok-widen',
          issuer: agent1.principal,
          subject: agent2.principal,
          actions: parent.actions,
          lattice_scope: parent.lattice_scope,
          resource_scope: parent.resource_scope,
          not_before_tx: parent.not_before_tx,
          not_after_tx: parent.not_after_tx,
          not_before_utc_ms: parent.not_before_utc_ms,
          not_after_utc_ms: parent.not_after_utc_ms,
          max_delegation_depth: 1,
          parent_token_hash: parent.token_digest,
          root_quorum_hash: null,
          revocation_epoch: 1,
          nonce: 'widen-nonce',
          ...overrides,
        };
        const sig = signDigestEd25519(
          computeCapabilityTokenDigest(body),
          agent1.principal,
          agent1.keys.privateKeyHex
        );
        return AttenuateCapability({
          token_id: body.token_id,
          parent_chain: [parent],
          child_subject: body.subject,
          attenuated_actions: body.actions,
          attenuated_lattice_scope: body.lattice_scope,
          attenuated_resource_scope: body.resource_scope,
          child_not_before_tx: body.not_before_tx,
          child_not_after_tx: body.not_after_tx,
          child_not_before_utc_ms: body.not_before_utc_ms,
          child_not_after_utc_ms: body.not_after_utc_ms,
          child_max_delegation_depth: body.max_delegation_depth,
          revocation_epoch: body.revocation_epoch,
          nonce: body.nonce,
          issuer_signature: sig,
          root_key_set: fx.rootKeySet,
          revocation_frontier: frontier,
          now_tx: fx.nowTx,
          now_utc_ms: fx.nowUtcMs,
        });
      };

      // 1. Widened actions
      expectContractError(
        () => attemptAttenuate({ actions: ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE'] }),
        'E_TCB_ATTENUATION_VIOLATION'
      );
      // 2. Widened lattice scope
      expectContractError(
        () =>
          attemptAttenuate({
            lattice_scope: {
              ...parent.lattice_scope,
              brand: { mode: 'EXACT_SET', values: ['b1', 'b2'] },
            },
          }),
        'E_TCB_ATTENUATION_VIOLATION'
      );
      // 3. Widened blast radius tier
      expectContractError(
        () =>
          attemptAttenuate({
            resource_scope: {
              ...parent.resource_scope,
              max_blast_radius_tier: 'HIGH',
            },
          }),
        'E_TCB_ATTENUATION_VIOLATION'
      );
      // 4. Widened tx window
      expectContractError(
        () => attemptAttenuate({ not_after_tx: parent.not_after_tx + 1 }),
        'E_TCB_ATTENUATION_VIOLATION'
      );
      // 5. Widened utc_ms window
      expectContractError(
        () => attemptAttenuate({ not_before_utc_ms: parent.not_before_utc_ms - 1 }),
        'E_TCB_ATTENUATION_VIOLATION'
      );
      // 6. Regressing revocation_epoch
      const rootEpoch3 = fx.createRootToken(agent1.principal, { revocation_epoch: 3 });
      const childEpoch2Body: CapabilityTokenBody = {
        token_id: 'tok-epoch-regress',
        issuer: agent1.principal,
        subject: agent2.principal,
        actions: rootEpoch3.actions,
        lattice_scope: rootEpoch3.lattice_scope,
        resource_scope: rootEpoch3.resource_scope,
        not_before_tx: rootEpoch3.not_before_tx,
        not_after_tx: rootEpoch3.not_after_tx,
        not_before_utc_ms: rootEpoch3.not_before_utc_ms,
        not_after_utc_ms: rootEpoch3.not_after_utc_ms,
        max_delegation_depth: 1,
        parent_token_hash: rootEpoch3.token_digest,
        root_quorum_hash: null,
        revocation_epoch: 2,
        nonce: 'epoch-regress',
      };
      const childEpoch2Sig = signDigestEd25519(
        computeCapabilityTokenDigest(childEpoch2Body),
        agent1.principal,
        agent1.keys.privateKeyHex
      );
      expectContractError(
        () =>
          AttenuateCapability({
            token_id: childEpoch2Body.token_id,
            parent_chain: [rootEpoch3],
            child_subject: agent2.principal,
            attenuated_actions: childEpoch2Body.actions,
            attenuated_lattice_scope: childEpoch2Body.lattice_scope,
            attenuated_resource_scope: childEpoch2Body.resource_scope,
            child_not_before_tx: childEpoch2Body.not_before_tx,
            child_not_after_tx: childEpoch2Body.not_after_tx,
            child_not_before_utc_ms: childEpoch2Body.not_before_utc_ms,
            child_not_after_utc_ms: childEpoch2Body.not_after_utc_ms,
            child_max_delegation_depth: 1,
            revocation_epoch: 2,
            nonce: childEpoch2Body.nonce,
            issuer_signature: childEpoch2Sig,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_ATTENUATION_VIOLATION'
      );
    });

    it('enforces dual-clock expiry and fail-closed RevocationFrontier checks', () => {
      const fx = createTrustFixture();
      const agent = fx.createAgent('1');
      const root = fx.createRootToken(agent.principal, { revocation_epoch: 5 });
      const freshFrontier = fx.buildFrontier({ frontier_epoch: 10 });

      // Expired tx
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: freshFrontier,
            now_tx: root.not_after_tx + 1,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_TOKEN_EXPIRED'
      );

      // Expired utc_ms (with fresh frontier at that later utc_ms)
      const laterFrontier = fx.buildFrontier({
        frontier_epoch: 10,
        issued_at_utc_ms: root.not_after_utc_ms,
      });
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: laterFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: root.not_after_utc_ms + 1,
          }),
        'E_TCB_TOKEN_EXPIRED'
      );

      // Revoked by token_digest
      const revokedTokenFrontier = fx.buildFrontier({
        revoked_token_digests: [root.token_digest],
      });
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: revokedTokenFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_TOKEN_REVOKED'
      );

      // Revoked by subject principal_id
      const revokedSubjectFrontier = fx.buildFrontier({
        revoked_principal_ids: [agent.principal.id],
      });
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: revokedSubjectFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_TOKEN_REVOKED'
      );

      // Stale frontier by max_staleness_ms
      const staleTimeFrontier = fx.buildFrontier({
        issued_at_utc_ms: fx.nowUtcMs - 400_000,
        max_staleness_ms: 300_000,
      });
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: staleTimeFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_REVOCATION_STALE'
      );

      // Stale frontier by frontier_epoch < token.revocation_epoch
      const staleEpochFrontier = fx.buildFrontier({ frontier_epoch: 4 });
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: staleEpochFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_REVOCATION_STALE'
      );

      // Unavailable / tampered frontier Merkle root
      const badFrontier = {
        ...freshFrontier,
        revoked_token_merkle_root: {
          ...freshFrontier.revoked_token_merkle_root,
          digest_hex: 'f'.repeat(64),
        },
      };
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: badFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_REVOCATION_UNAVAILABLE'
      );
    });

    it('rejects tampered token digests, invalid signatures, and sha2-256 support works', () => {
      const fx = createTrustFixture();
      const agent = fx.createAgent('1');
      const frontier = fx.buildFrontier();

      const shaRoot = fx.createRootToken(agent.principal, { actions: ['OC-CAP-TCB-READ'] }, 'sha2-256');
      const res = VerifyCapability({
        token_chain: [shaRoot],
        required_action: 'OC-CAP-TCB-READ',
        required_lattice_scope: ALL_LATTICE,
        required_resource_scope: ALL_RESOURCE,
        root_key_set: fx.rootKeySet,
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });
      expect(res.authorized).toBe(true);
      expect(res.leaf_token_digest.alg).toBe('sha2-256');

      const tamperedBody: CapabilityToken = {
        ...shaRoot,
        actions: ['OC-CAP-TCB-READ', 'OC-CAP-TCB-REVOKE'],
      };
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [tamperedBody],
            required_action: 'OC-CAP-TCB-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_DIGEST_MISMATCH'
      );

      const badSig: CapabilityToken = {
        ...shaRoot,
        signature: {
          ...shaRoot.signature,
          signature_hex: '00'.repeat(64),
        },
      };
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [badSig],
            required_action: 'OC-CAP-TCB-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_SIGNATURE_INVALID'
      );
    });
  });

  describe('VerifyQuorumAttestation', () => {
    function buildQuorum(
      fx: ReturnType<typeof createTrustFixture>,
      options?: {
        ceremonyKind?: CeremonyKind;
        targetDigest?: ContentDigest;
        thresholdM?: number;
        eligibleN?: number;
        nonce?: string;
        issuedAtTx?: number;
        expiresAtTx?: number;
        issuedAtUtcMs?: number;
        expiresAtUtcMs?: number;
        signatures?: QuorumSignatureEntry[];
      }
    ): QuorumAttestation {
      const targetDigest =
        options?.targetDigest ??
        ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain: 'proposal',
          profile: 'OC-CANON-JSON-v1',
          value: { proposal_id: 'prop-1' },
        });
      const ceremonyKind = options?.ceremonyKind ?? 'TCB_MUTATION';
      const thresholdM = options?.thresholdM ?? 2;
      const eligibleN = options?.eligibleN ?? 3;
      const nonce = options?.nonce ?? 'quorum-nonce-1';
      const issuedAtTx = options?.issuedAtTx ?? fx.nowTx - 5;
      const expiresAtTx = options?.expiresAtTx ?? fx.nowTx + 50;
      const issuedAtUtcMs = options?.issuedAtUtcMs ?? fx.nowUtcMs - 10_000;
      const expiresAtUtcMs = options?.expiresAtUtcMs ?? fx.nowUtcMs + 60_000;

      const base: Omit<QuorumAttestation, 'signatures'> = {
        attestation_id: 'qa-1',
        ceremony_kind: ceremonyKind,
        target_digest: targetDigest,
        policy_id: 'policy-tcb-default',
        threshold_m: thresholdM,
        eligible_root_count_n: eligibleN,
        root_set_digest: fx.rootSetDigest,
        nonce,
        issued_at_tx: issuedAtTx,
        expires_at_tx: expiresAtTx,
        issued_at_utc_ms: issuedAtUtcMs,
        expires_at_utc_ms: expiresAtUtcMs,
      };

      const challengeDigest = computeQuorumChallengeDigest(base);
      const defaultSignatures: QuorumSignatureEntry[] = [
        {
          principal_id: fx.root1,
          key_id: fx.root1.key_id,
          signed_at_tx: fx.nowTx,
          signature: signDigestEd25519(challengeDigest, fx.root1, fx.root1Keys.privateKeyHex),
        },
        {
          principal_id: fx.root3,
          key_id: fx.root3.key_id,
          signed_at_tx: fx.nowTx,
          signature: signDigestP256(
            challengeDigest,
            fx.root3,
            fx.root3Keys.privateKeyHex,
            'webauthn-es256'
          ),
        },
      ];

      return {
        ...base,
        signatures: options?.signatures ?? defaultSignatures,
      };
    }

    it('verifies M-of-N distinct HUMAN_ROOT principals across ed25519 and webauthn-es256', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const attestation = buildQuorum(fx);

      const res = VerifyQuorumAttestation({
        attestation,
        expected_ceremony_kind: 'TCB_MUTATION',
        expected_target_digest: attestation.target_digest,
        root_key_set: fx.rootKeySet,
        consumed_nonces: [],
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });

      expect(res.valid).toBe(true);
      expect(res.distinct_root_signers).toBe(2);
      expect(res.threshold_m).toBe(2);
      expect(res.ceremony_kind).toBe('TCB_MUTATION');
      expect(res.signer_ids).toEqual([fx.root1.id, fx.root3.id]);
    });

    it('rejects duplicate HUMAN_ROOT signers with E_TCB_QUORUM_DUPLICATE_PRINCIPAL', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const base = buildQuorum(fx);
      const challengeDigest = computeQuorumChallengeDigest(base);
      const root1Sig = signDigestEd25519(challengeDigest, fx.root1, fx.root1Keys.privateKeyHex);

      const duplicateAttestation: QuorumAttestation = {
        ...base,
        signatures: [
          {
            principal_id: fx.root1,
            key_id: fx.root1.key_id,
            signed_at_tx: fx.nowTx,
            signature: root1Sig,
          },
          {
            principal_id: fx.root1,
            key_id: fx.root1.key_id,
            signed_at_tx: fx.nowTx,
            signature: root1Sig,
          },
        ],
      };

      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation: duplicateAttestation,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: duplicateAttestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_QUORUM_DUPLICATE_PRINCIPAL'
      );
    });

    it('rejects insufficient distinct signers with E_TCB_QUORUM_INSUFFICIENT_SIGNERS', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const base = buildQuorum(fx, { thresholdM: 3 });

      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation: base,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: base.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_QUORUM_INSUFFICIENT_SIGNERS'
      );
    });

    it('rejects non-HUMAN_ROOT signers with E_TCB_QUORUM_NON_ROOT_SIGNER', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const agent = fx.createAgent('1');
      const base = buildQuorum(fx);
      const challengeDigest = computeQuorumChallengeDigest(base);

      const attestationWithAgent: QuorumAttestation = {
        ...base,
        signatures: [
          base.signatures[0],
          {
            principal_id: agent.principal,
            key_id: agent.principal.key_id,
            signed_at_tx: fx.nowTx,
            signature: signDigestEd25519(
              challengeDigest,
              agent.principal,
              agent.keys.privateKeyHex
            ),
          },
        ],
      };

      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation: attestationWithAgent,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: attestationWithAgent.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_QUORUM_NON_ROOT_SIGNER'
      );
    });

    it('rejects invalid signatures, target/ceremony mismatch, and untrusted root signers', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const attestation = buildQuorum(fx);

      // Invalid signature bytes
      const forged: QuorumAttestation = {
        ...attestation,
        signatures: [
          {
            ...attestation.signatures[0],
            signature: {
              ...attestation.signatures[0].signature,
              signature_hex: 'ab'.repeat(64),
            },
          },
          attestation.signatures[1],
        ],
      };
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation: forged,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: attestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_SIGNATURE_INVALID'
      );

      // Mismatched expected_ceremony_kind
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation,
            expected_ceremony_kind: 'ROOT_KEY_ROTATION',
            expected_target_digest: attestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_SIGNATURE_INVALID'
      );

      // Mismatched expected_target_digest
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: ZERO_ROOT_DIGEST,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_SIGNATURE_INVALID'
      );
    });

    it('rejects expired quorums, revoked root keys, and replayed nonces', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const attestation = buildQuorum(fx);

      // Expired by tx
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: attestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: attestation.expires_at_tx + 1,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_QUORUM_EXPIRED'
      );

      // Revoked signing root key
      const revokedRootFrontier = fx.buildFrontier({
        revoked_key_ids: [fx.root3.key_id],
      });
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: attestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: revokedRootFrontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_KEY_REVOKED'
      );

      // Reused nonce via computeQuorumNonceDigest
      const nonceDigest = computeQuorumNonceDigest(
        attestation.ceremony_kind,
        attestation.target_digest,
        attestation.nonce
      );
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: attestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [nonceDigest],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_QUORUM_NONCE_REUSED'
      );

      // Reused nonce via attestation_digest
      const verified = VerifyQuorumAttestation({
        attestation,
        expected_ceremony_kind: 'TCB_MUTATION',
        expected_target_digest: attestation.target_digest,
        root_key_set: fx.rootKeySet,
        consumed_nonces: [],
        revocation_frontier: frontier,
        now_tx: fx.nowTx,
        now_utc_ms: fx.nowUtcMs,
      });
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation,
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: attestation.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [verified.attestation_digest],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_QUORUM_NONCE_REUSED'
      );
    });

    it('rejects >64 quorum signers and untrusted HUMAN_ROOT signers', () => {
      const fx = createTrustFixture();
      const frontier = fx.buildFrontier();
      const base = buildQuorum(fx);
      const challengeDigest = computeQuorumChallengeDigest(base);

      const tooManySignatures: QuorumSignatureEntry[] = Array.from({ length: 65 }, () => base.signatures[0]);
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation: { ...base, signatures: tooManySignatures },
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: base.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_AXIOM_BOUND_EXCEEDED'
      );

      const rogueKeys = generateEd25519Keypair();
      const rogueRoot: PrincipalId = {
        principal_class: 'HUMAN_ROOT',
        id: 'oc:principal:human-root:99999999999999999999999999999999',
        key_id: 'rogue-root-key',
        key_epoch: 1,
        public_key_alg: 'ed25519',
        public_key_hex: rogueKeys.publicKeyHex,
        trust_anchor_digest: fx.rootSetDigest,
      };
      expectContractError(
        () =>
          VerifyQuorumAttestation({
            attestation: {
              ...base,
              signatures: [
                base.signatures[0],
                {
                  principal_id: rogueRoot,
                  key_id: rogueRoot.key_id,
                  signed_at_tx: fx.nowTx,
                  signature: signDigestEd25519(
                    challengeDigest,
                    rogueRoot,
                    rogueKeys.privateKeyHex
                  ),
                },
              ],
            },
            expected_ceremony_kind: 'TCB_MUTATION',
            expected_target_digest: base.target_digest,
            root_key_set: fx.rootKeySet,
            consumed_nonces: [],
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_UNTRUSTED_KEY'
      );
    });
  });

  describe('Additional hop linkage and chain edge cases', () => {
    it('rejects empty chain, non-HUMAN_ROOT root issuer, and hop linkage mismatches', () => {
      const fx = createTrustFixture();
      const agent1 = fx.createAgent('1');
      const agent2 = fx.createAgent('2');
      const frontier = fx.buildFrontier();

      // Empty chain
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_CAPABILITY_DENIED'
      );

      // Non-HUMAN_ROOT root issuer
      const agentRootBody: CapabilityTokenBody = {
        token_id: 'tok-agent-root',
        issuer: agent1.principal,
        subject: agent2.principal,
        actions: ['OC-CAP-GRAPH-READ'],
        lattice_scope: ALL_LATTICE,
        resource_scope: ALL_RESOURCE,
        not_before_tx: fx.nowTx - 5,
        not_after_tx: fx.nowTx + 50,
        not_before_utc_ms: fx.nowUtcMs - 10_000,
        not_after_utc_ms: fx.nowUtcMs + 60_000,
        max_delegation_depth: 1,
        parent_token_hash: null,
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'agent-root-nonce',
      };
      const agentRoot = fx.signTokenBody(agentRootBody, agent1.keys.privateKeyHex);
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [agentRoot],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_PRINCIPAL_ESCALATION_FORBIDDEN'
      );

      // Hop parent_token_hash mismatch
      const root = fx.createRootToken(agent1.principal, { actions: ['OC-CAP-GRAPH-READ'] });
      const wrongParentHashBody: CapabilityTokenBody = {
        token_id: 'tok-wrong-parent',
        issuer: agent1.principal,
        subject: agent2.principal,
        actions: ['OC-CAP-GRAPH-READ'],
        lattice_scope: ALL_LATTICE,
        resource_scope: ALL_RESOURCE,
        not_before_tx: root.not_before_tx,
        not_after_tx: root.not_after_tx,
        not_before_utc_ms: root.not_before_utc_ms,
        not_after_utc_ms: root.not_after_utc_ms,
        max_delegation_depth: 1,
        parent_token_hash: { ...root.token_digest, digest_hex: '1'.repeat(64) },
        root_quorum_hash: null,
        revocation_epoch: 1,
        nonce: 'wrong-parent',
      };
      const wrongParentChild = fx.signTokenBody(wrongParentHashBody, agent1.keys.privateKeyHex);
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root, wrongParentChild],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_ATTENUATION_VIOLATION'
      );

      // Hop issuer != parent.subject
      const wrongIssuerBody: CapabilityTokenBody = {
        ...wrongParentHashBody,
        token_id: 'tok-wrong-issuer',
        issuer: fx.root2,
        parent_token_hash: root.token_digest,
      };
      const wrongIssuerChild = fx.signTokenBody(wrongIssuerBody, fx.root2Keys.privateKeyHex);
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root, wrongIssuerChild],
            required_action: 'OC-CAP-GRAPH-READ',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_ATTENUATION_VIOLATION'
      );

      // Missing required_action on leaf
      expectContractError(
        () =>
          VerifyCapability({
            token_chain: [root],
            required_action: 'OC-CAP-TCB-REVOKE',
            required_lattice_scope: ALL_LATTICE,
            required_resource_scope: ALL_RESOURCE,
            root_key_set: fx.rootKeySet,
            revocation_frontier: frontier,
            now_tx: fx.nowTx,
            now_utc_ms: fx.nowUtcMs,
          }),
        'E_TCB_CAPABILITY_DENIED'
      );
    });
  });
});
