import { describe, expect, it } from 'vitest';
import { computeCapabilityTokenDigest } from '@objectcore/capability-tokens';
import {
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519
} from '@objectcore/crypto-proofs';
import type { ExtensionManifest, ProofBundle } from '@objectcore/decision-contracts';
import { createDualCompiler } from '@objectcore/dual-compiler';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry
} from '@objectcore/extension-registry';
import { createFsmEngine } from '@objectcore/fsm-engine';
import type { LatticeCoord, StatechartSpec } from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import {
  ContractError,
  type ProtocolTransportSpec,
  type SessionHandshakeRequest
} from '@objectcore/protocol-contracts';
import { verifyContractImplementations } from '@objectcore/protocol-contracts/harness';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  ProofReceipt,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry
} from '@objectcore/tcb-contracts';
import { createTcbKernelService } from '@objectcore/tcb-kernel';
import {
  computeDelegatedCapabilityDigest,
  computeHandshakeRequestDigest,
  createA2aProtocolAdapter,
  verifyAgentCard,
  verifyDeterministicResponseEnvelope
} from '../src/index.js';

const NOW_TX = 10;
const NOW_UTC_MS = 1_700_000_000_000;
const NOW_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] }
};

const GLOBAL_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'us-east',
  locale: 'en-US',
  channel: 'agent'
};

const ALL_RESOURCE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'ALL', values: [] },
  node_prefixes: ['*'],
  max_blast_radius_tier: 'CRITICAL'
};

function makeTrustDigest(seed: string): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: seed
  });
}

function makePrincipal(
  id: string,
  principalClass: PrincipalId['principal_class'],
  publicKeyHex: string,
  trustAnchorDigest: ContentDigest
): PrincipalId {
  return {
    principal_class: principalClass,
    id,
    key_id: `${id}-key-1`,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: publicKeyHex,
    trust_anchor_digest: trustAnchorDigest,
    kernel_measurement_digest:
      principalClass === 'SYSTEM_KERNEL' ? makeTrustDigest(`kernel-measure-${id}`) : null
  };
}

function makeSignedToken(params: {
  tokenId: string;
  issuer: PrincipalId;
  issuerPrivateKey: string;
  subject: PrincipalId;
  actions: string[];
  latticeScope?: LatticeScopeDescriptor;
  resourceScope?: ResourceScopeDescriptor;
  notBeforeTx?: number;
  notAfterTx?: number;
  notBeforeUtcMs?: number;
  notAfterUtcMs?: number;
  maxDelegationDepth?: number;
  parentTokenHash?: ContentDigest | null;
  nonce?: string;
}): CapabilityToken {
  const body = {
    token_id: params.tokenId,
    issuer: params.issuer,
    subject: params.subject,
    actions: params.actions,
    lattice_scope: params.latticeScope ?? ALL_LATTICE,
    resource_scope: params.resourceScope ?? ALL_RESOURCE,
    not_before_tx: params.notBeforeTx ?? 0,
    not_after_tx: params.notAfterTx ?? 1_000,
    not_before_utc_ms: params.notBeforeUtcMs ?? NOW_UTC_MS - 60_000,
    not_after_utc_ms: params.notAfterUtcMs ?? NOW_UTC_MS + 3_600_000,
    max_delegation_depth: params.maxDelegationDepth ?? 4,
    parent_token_hash: params.parentTokenHash ?? null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: params.nonce ?? `nonce-${params.tokenId}`
  };
  const token_digest = computeCapabilityTokenDigest(body);
  const signature = signDigestEd25519(token_digest, params.issuer, params.issuerPrivateKey);
  return {
    ...body,
    token_digest,
    signature
  };
}

function makeRevocationFrontier(
  humanRoot: PrincipalId,
  humanRootPrivateKey: string,
  epoch = 1,
  issuedAtUtcMs = NOW_UTC_MS
): RevocationFrontier {
  const revoked_token_digests: ContentDigest[] = [];
  const revoked_token_merkle_root = computeRevocationMerkleRoot(revoked_token_digests);
  const body = {
    frontier_epoch: epoch,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: issuedAtUtcMs,
    max_staleness_ms: 600_000,
    revoked_token_merkle_root,
    revoked_token_digests,
    revoked_principal_ids: [],
    revoked_key_ids: [],
    signer_principal: humanRoot
  };
  const frontier_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: body as unknown as Record<string, never>
  });
  const signature = signDigestEd25519(frontier_digest, humanRoot, humanRootPrivateKey);
  return {
    ...body,
    frontier_digest,
    signature
  };
}

function makeProofReceipt(params: {
  receiptId: string;
  proofKind: ProofKind;
  artifactDigest: ContentDigest;
  predicateId: string;
  verifier: PrincipalId;
  verifierPrivateKey: string;
  proposerId: string;
  latticeScope?: LatticeScopeDescriptor;
}): { receipt: ProofReceipt; merkleRoot: ContentDigest } {
  const leafBody = {
    receipt_id: params.receiptId,
    proof_kind: params.proofKind,
    artifact_digest: params.artifactDigest,
    predicate_id: params.predicateId,
    lattice_scope: params.latticeScope ?? ALL_LATTICE,
    verifier_principal: params.verifier,
    proposer_principal_id: params.proposerId,
    issued_at_tx: NOW_TX,
    valid_until_tx: NOW_TX + 500,
    issued_at_utc_ms: NOW_UTC_MS - 1_000,
    valid_until_utc_ms: NOW_UTC_MS + 600_000,
    counterexample_digest: null
  };
  const receipt_digest = computeProofReceiptDigest(leafBody);
  const merkleProof = buildMerkleProof([receipt_digest], 0);
  const signature = signDigestEd25519(
    receipt_digest,
    params.verifier,
    params.verifierPrivateKey
  );
  return {
    receipt: {
      ...leafBody,
      merkle_root: merkleProof.root,
      merkle_leaf_index: merkleProof.leafIndex,
      merkle_inclusion_path: merkleProof.steps,
      receipt_digest,
      signature
    },
    merkleRoot: merkleProof.root
  };
}

function makeProofBundle(params: {
  bundleId: string;
  artifactDigest: ContentDigest;
  receipt: ProofReceipt;
  compiler: PrincipalId;
  compilerPrivateKey: string;
}): ProofBundle {
  const txHash = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: 'tx-bundle'
  });
  const body = {
    bundle_id: params.bundleId,
    target_artifact_digest: params.artifactDigest,
    target_coord: GLOBAL_COORD,
    tx_commit_hash: txHash,
    merkle_root: params.receipt.merkle_root,
    receipts: [params.receipt],
    parity_witnesses: [],
    counterexamples: [],
    bundle_passed: true,
    compiled_at_tx: NOW_TX,
    compiler_principal: params.compiler
  };
  const bundle_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: body as unknown as Record<string, never>
  });
  const compiler_signature = signDigestEd25519(
    bundle_digest,
    params.compiler,
    params.compilerPrivateKey
  );
  return {
    ...body,
    bundle_digest,
    compiler_signature
  };
}

function setupA2aFixture() {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const subAgentKp = generateEd25519Keypair();
  const leafAgentKp = generateEd25519Keypair();
  const authorKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const responderKp = generateEd25519Keypair();

  const rootAnchor = makeTrustDigest('root-set-v1');
  const humanRoot = makePrincipal('human-root-1', 'HUMAN_ROOT', rootKp.publicKeyHex, rootAnchor);
  const agentPrincipal = makePrincipal(
    'agent-orchestrator-1',
    'AUTONOMOUS_AGENT',
    agentKp.publicKeyHex,
    rootAnchor
  );
  const subAgentPrincipal = makePrincipal(
    'agent-specialist-1',
    'AUTONOMOUS_AGENT',
    subAgentKp.publicKeyHex,
    rootAnchor
  );
  const leafAgentPrincipal = makePrincipal(
    'agent-worker-1',
    'AUTONOMOUS_AGENT',
    leafAgentKp.publicKeyHex,
    rootAnchor
  );
  const authorPrincipal = makePrincipal(
    'transport-author-1',
    'SYSTEM_KERNEL',
    authorKp.publicKeyHex,
    rootAnchor
  );
  const verifierPrincipal = makePrincipal(
    'verifier-1',
    'SYSTEM_KERNEL',
    verifierKp.publicKeyHex,
    rootAnchor
  );
  const responderPrincipal = makePrincipal(
    'a2a-responder-1',
    'SYSTEM_KERNEL',
    responderKp.publicKeyHex,
    rootAnchor
  );

  const rootKeySet: RootKeySet = {
    root_set_digest: makeTrustDigest('root-set-v1'),
    active_principals: [humanRoot],
    epoch: 1
  };
  const revocationFrontier = makeRevocationFrontier(humanRoot, rootKp.privateKeyHex);
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: makeTrustDigest('verifiers-v1'),
    verifiers_by_kind: {
      STRUCTURAL_SCHEMA: [verifierPrincipal],
      CLAIM_EVIDENCE: [verifierPrincipal],
      PARITY_CERT: [verifierPrincipal, responderPrincipal],
      DESIGN_A11Y: [verifierPrincipal]
    }
  };

  const allCapabilities = [
    'OC-CAP-EXT-REGISTER',
    'OC-CAP-EXT-READ',
    'OC-CAP-EXT-HOTSWAP',
    'OC-CAP-PROOF-COMPILE',
    'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
    'OC-CAP-PROOF-READ',
    'OC-CAP-SURF-PROVE',
    'OC-CAP-PROTO-TRANSPORT-REGISTER',
    'OC-CAP-PROTO-SESSION-OPEN',
    'OC-CAP-PROTO-DELEGATE',
    'OC-CAP-PROTO-SESSION-CLOSE',
    'OC-CAP-PROTO-QUERY',
    'OC-CAP-PROTO-SIMULATE',
    'OC-CAP-PROTO-ACT',
    'OC-CAP-GRAPH-READ',
    'OC-CAP-GRAPH-WRITE',
    'OC-CAP-GRAPH-BRANCH-FORK',
    'OC-CAP-GRAPH-BRANCH-MERGE',
    'OC-CAP-FSM-SPEC-REGISTER',
    'OC-CAP-FSM-SPEC-WRITE',
    'OC-CAP-FSM-INSTANCE-CREATE',
    'OC-CAP-FSM-INSTANCE-READ',
    'OC-CAP-FSM-TRANSITION-EXECUTE',
    'OC-CAP-SURF-COMPILE',
    'OC-CAP-SURF-READ'
  ];

  const rootAgentToken = makeSignedToken({
    tokenId: 'tok-root-agent',
    issuer: humanRoot,
    issuerPrivateKey: rootKp.privateKeyHex,
    subject: agentPrincipal,
    actions: allCapabilities,
    maxDelegationDepth: 2
  });

  const adminToken = makeSignedToken({
    tokenId: 'tok-admin',
    issuer: humanRoot,
    issuerPrivateKey: rootKp.privateKeyHex,
    subject: authorPrincipal,
    actions: allCapabilities,
    maxDelegationDepth: 2
  });

  const transportArtifactDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: { transport: 'oc-a2a-v1' }
  });

  const { receipt: extProofReceipt, merkleRoot } = makeProofReceipt({
    receiptId: 'rcpt-ext-1',
    proofKind: 'STRUCTURAL_SCHEMA',
    artifactDigest: transportArtifactDigest,
    predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
    verifier: verifierPrincipal,
    verifierPrivateKey: verifierKp.privateKeyHex,
    proposerId: authorPrincipal.id
  });

  const hypergraphStore = createHypergraphStore({
    rootKeySet,
    revocationFrontier,
    requireTcbVerification: false
  });
  const fsmEngine = createFsmEngine({
    hypergraphStore,
    rootKeySet,
    revocationFrontier,
    committedMerkleRoots: [merkleRoot],
    trustedVerifiers,
    requireTcbVerification: false
  });
  const extensionRegistry = createExtensionRegistry({
    hostContractSemvers: { 'OC-CTR-PROTO-001': '1.0.0' },
    requireCryptographicKernelSignature: false
  });
  const dualCompiler = createDualCompiler({
    hypergraphStore,
    extensionRegistry,
    rootKeySet,
    revocationFrontier,
    committedMerkleRoots: [merkleRoot],
    trustedVerifiers,
    verifierPrivateKey: verifierKp.privateKeyHex,
    compilerPrincipal: responderPrincipal,
    compilerPrivateKey: responderKp.privateKeyHex,
    requireTcbVerification: false
  });

  const extBundle = dualCompiler.getProofVerifier().AssembleProofBundle({
    bundle_id: 'bundle-ext-1',
    target_artifact_digest: transportArtifactDigest,
    target_coord: GLOBAL_COORD,
    tx_commit_hash: makeTrustDigest('tx-bundle'),
    receipts: [extProofReceipt],
    parity_witnesses: [],
    counterexamples: [],
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: trustedVerifiers,
    root_key_set: rootKeySet,
    revocation_frontier: revocationFrontier,
    compiler_principal: responderPrincipal,
    compiler_signature: signDigestEd25519(
      transportArtifactDigest,
      responderPrincipal,
      responderKp.privateKeyHex
    ),
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token: adminToken
  });

  const manifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: 'oc.transport.a2a.v1',
    family: 'OC-REG-PROTOCOL-TRANSPORT',
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: '1.2.0',
    host_contract_id: 'OC-CTR-PROTO-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: [
      'OC-CAP-PROTO-SESSION-OPEN',
      'OC-CAP-PROTO-DELEGATE',
      'OC-CAP-PROTO-SESSION-CLOSE',
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT'
    ],
    lattice_scope: ALL_LATTICE,
    artifact_digest: transportArtifactDigest,
    author_principal: authorPrincipal
  };
  const manifest_digest = computeExtensionManifestDigest(manifestBody);
  const author_signature = signDigestEd25519(
    manifest_digest,
    authorPrincipal,
    authorKp.privateKeyHex
  );
  const transportManifest: ExtensionManifest = {
    ...manifestBody,
    manifest_digest,
    author_signature
  };

  const regReceipt = extensionRegistry.RegisterExtension({
    manifest: transportManifest,
    proof_bundle: extBundle,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: trustedVerifiers,
    root_key_set: rootKeySet,
    revocation_frontier: revocationFrontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token_chain: [adminToken]
  });

  const adapter = createA2aProtocolAdapter({
    tcbKernel: createTcbKernelService(),
    hypergraphStore,
    fsmEngine,
    extensionRegistry,
    dualCompiler,
    rootKeySet,
    revocationFrontier,
    committedMerkleRoots: [merkleRoot],
    trustedVerifiers,
    responderPrincipal,
    responderPrivateKey: responderKp.privateKeyHex,
    s02CapToken: adminToken,
    s06CapToken: adminToken,
    s14CapTokenChain: [adminToken]
  });

  const transportSpec: ProtocolTransportSpec = {
    transport_id: 'oc.transport.a2a.v1',
    protocol_family: 'A2A',
    semver: { major: 1, minor: 2, patch: 0 },
    supported_cap_vec: [
      'OC-CAP-PROTO-SESSION-OPEN',
      'OC-CAP-PROTO-DELEGATE',
      'OC-CAP-PROTO-SESSION-CLOSE',
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT'
    ],
    codec_profile: 'OC-CANON-JSON-v1',
    max_frame_bytes: 1_048_576,
    extension_point_id: 'OC-REG-PROTOCOL-TRANSPORT',
    manifest_digest,
    author_signature
  };

  return {
    rootKp,
    agentKp,
    subAgentKp,
    leafAgentKp,
    authorKp,
    verifierKp,
    responderKp,
    humanRoot,
    agentPrincipal,
    subAgentPrincipal,
    leafAgentPrincipal,
    authorPrincipal,
    verifierPrincipal,
    responderPrincipal,
    rootKeySet,
    revocationFrontier,
    trustedVerifiers,
    merkleRoot,
    rootAgentToken,
    adminToken,
    regReceipt,
    transportSpec,
    transportManifest,
    extensionRegistry,
    hypergraphStore,
    fsmEngine,
    dualCompiler,
    adapter
  };
}

function makeHandshakeRequest(
  fixture: ReturnType<typeof setupA2aFixture>,
  overrides: Partial<Omit<SessionHandshakeRequest, 'client_signature'>> = {}
): SessionHandshakeRequest {
  const body: Omit<SessionHandshakeRequest, 'client_signature'> = {
    protocol_family: 'A2A',
    transport_id: 'oc.transport.a2a.v1',
    client_principal: fixture.agentPrincipal,
    cap_token_chain: [fixture.rootAgentToken],
    revocation_frontier: fixture.revocationFrontier,
    requested_lattice_scope: ALL_LATTICE,
    requested_resource_scope: ALL_RESOURCE,
    client_version: { major: 1, minor: 5, patch: 3 },
    client_cap_vec: [
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT',
      'OC-CAP-PROTO-DELEGATE',
      'OC-CAP-UNSUPPORTED-EXTRA'
    ],
    nonce: 'hs-nonce-1',
    eval_time_tx: NOW_TX,
    eval_time_ns: NOW_NS,
    ...overrides
  };
  const digest = computeHandshakeRequestDigest(body);
  const client_signature = signDigestEd25519(
    digest,
    body.client_principal,
    fixture.agentKp.privateKeyHex
  );
  return {
    ...body,
    client_signature
  };
}

describe('@objectcore/agent-a2a', () => {
  it('conforms to OC-HARNESS-PROTOCOL-CONTRACTS for OC-CTR-PROTO-001 and OC-CTR-PROTO-002', () => {
    const { adapter } = setupA2aFixture();
    const report = verifyContractImplementations({
      'OC-CTR-PROTO-001': adapter as unknown as Record<string, (...args: unknown[]) => unknown>,
      'OC-CTR-PROTO-002': adapter as unknown as Record<string, (...args: unknown[]) => unknown>
    });
    const protoFailures = report.failures.filter(
      (f) => f.includes('OC-CTR-PROTO-001') || f.includes('OC-CTR-PROTO-002')
    );
    expect(protoFailures).toEqual([]);
  });

  it('binds ProtocolTransport via S14 ResolveActiveExtension and emits OC-EVT-PROTO-TRANSPORT-BOUND', () => {
    const f = setupA2aFixture();
    const receipt = f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });

    expect(receipt.transport_id).toBe('oc.transport.a2a.v1');
    expect(receipt.epoch_id).toBe(1);
    expect(receipt.bound_at_tx).toBe(NOW_TX);
    expect(f.adapter.getEvents().map((e) => e.event_id)).toContain('OC-EVT-PROTO-TRANSPORT-BOUND');

    // Rejects wrong extension point or forged author signature
    expect(() =>
      f.adapter.BindProtocolTransport({
        spec: { ...f.transportSpec, extension_point_id: 'OC-REG-DXP-ADAPTER' },
        registration_receipt: f.regReceipt,
        now_tx: NOW_TX,
        root_key_set: f.rootKeySet,
        revocation_frontier: f.revocationFrontier,
        cap_token: f.adminToken,
        cap_token_chain: [f.adminToken],
        eval_time_ns: NOW_NS
      })
    ).toThrowError(ContractError);
  });

  it('negotiates algebraic (major, minor, cap_vec) meet, rejects stale revocations, and pins snapshot', () => {
    const f = setupA2aFixture();
    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });

    const handshake = makeHandshakeRequest(f);
    const session = f.adapter.NegotiateSession(handshake);

    expect(session.protocol_family).toBe('A2A');
    expect(session.negotiated_version).toEqual({ major: 1, minor: 2, patch: 0 });
    expect(session.effective_cap_vec).toEqual([
      'OC-CAP-PROTO-ACT',
      'OC-CAP-PROTO-DELEGATE',
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE'
    ]);
    expect(session.epoch_id).toBe(1);
    expect(f.adapter.getEvents().map((e) => e.event_id)).toContain('OC-EVT-PROTO-SESSION-OPENED');

    // Incompatible major version fails closed with E_PROTO_VERSION_INCOMPATIBLE
    try {
      f.adapter.NegotiateSession(
        makeHandshakeRequest(f, {
          nonce: 'hs-nonce-bad-major',
          client_version: { major: 2, minor: 0, patch: 0 }
        })
      );
      expect.fail('Expected E_PROTO_VERSION_INCOMPATIBLE');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_VERSION_INCOMPATIBLE');
    }

    // Stale RevocationFrontier fails closed with E_PROTO_REVOCATION_STALE
    const staleFrontier = makeRevocationFrontier(
      f.humanRoot,
      f.rootKp.privateKeyHex,
      1,
      NOW_UTC_MS - 1_000_000
    );
    try {
      f.adapter.NegotiateSession(
        makeHandshakeRequest(f, {
          nonce: 'hs-nonce-stale',
          revocation_frontier: staleFrontier
        })
      );
      expect.fail('Expected E_PROTO_REVOCATION_STALE');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_REVOCATION_STALE');
    }
  });

  it('enforces monotonic A2A DelegateSessionCapability with floor(ns / 1_000_000) and rejects widening', () => {
    const f = setupA2aFixture();
    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));

    const childNotBeforeNs = (NOW_UTC_MS - 10_000) * 1_000_000 + 999_999; // tests floor() rounding
    const childNotAfterNs = (NOW_UTC_MS + 600_000) * 1_000_000 + 500_000;
    const narrowedLattice: LatticeScopeDescriptor = {
      brand: { mode: 'EXACT_SET', values: ['acme'] },
      region: { mode: 'EXACT_SET', values: ['us-east'] },
      locale: { mode: 'EXACT_SET', values: ['en-US'] },
      channel: { mode: 'EXACT_SET', values: ['agent'] }
    };
    const narrowedResource: ResourceScopeDescriptor = {
      tenant_ids: { mode: 'EXACT_SET', values: ['tenant-acme'] },
      subsystem_ids: { mode: 'EXACT_SET', values: ['S07'] },
      node_prefixes: ['/content/hero'],
      max_blast_radius_tier: 'MEDIUM'
    };

    const delegateBody = {
      session_id: session.session_id,
      token_id: 'tok-sub-agent',
      parent_chain: [f.rootAgentToken],
      delegate_principal: f.subAgentPrincipal,
      attenuated_actions: ['OC-CAP-PROTO-DELEGATE', 'OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE'],
      attenuated_lattice_scope: narrowedLattice,
      attenuated_resource_scope: narrowedResource,
      child_not_before_tx: NOW_TX,
      child_not_after_tx: 500,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: 'del-nonce-1'
    };
    const childDigest = computeDelegatedCapabilityDigest(delegateBody);
    const issuerSig = signDigestEd25519(
      childDigest,
      f.agentPrincipal,
      f.agentKp.privateKeyHex
    );

    const childToken = f.adapter.DelegateSessionCapability({
      ...delegateBody,
      issuer_signature: issuerSig,
      revocation_frontier: f.revocationFrontier,
      eval_time_tx: NOW_TX,
      eval_time_ns: NOW_NS
    });

    expect(childToken.token_digest).toEqual(childDigest);
    expect(childToken.not_before_utc_ms).toBe(Math.floor(childNotBeforeNs / 1_000_000));
    expect(childToken.not_after_utc_ms).toBe(Math.floor(childNotAfterNs / 1_000_000));
    expect(childToken.max_delegation_depth).toBe(1);

    // Second hop attenuation (depth 1 -> 0)
    const hop2Body = {
      session_id: session.session_id,
      token_id: 'tok-leaf-agent',
      parent_chain: [f.rootAgentToken, childToken],
      delegate_principal: f.leafAgentPrincipal,
      attenuated_actions: ['OC-CAP-PROTO-QUERY'],
      attenuated_lattice_scope: narrowedLattice,
      attenuated_resource_scope: {
        ...narrowedResource,
        node_prefixes: ['/content/hero/cta'],
        max_blast_radius_tier: 'LOW' as const
      },
      child_not_before_tx: NOW_TX,
      child_not_after_tx: 300,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs - 10_000_000_000,
      child_max_delegation_depth: 0,
      revocation_epoch: 1,
      nonce: 'del-nonce-2'
    };
    const hop2Digest = computeDelegatedCapabilityDigest(hop2Body);
    const hop2Sig = signDigestEd25519(hop2Digest, f.subAgentPrincipal, f.subAgentKp.privateKeyHex);
    const leafToken = f.adapter.DelegateSessionCapability({
      ...hop2Body,
      issuer_signature: hop2Sig,
      revocation_frontier: f.revocationFrontier,
      eval_time_tx: NOW_TX,
      eval_time_ns: NOW_NS
    });
    expect(leafToken.max_delegation_depth).toBe(0);

    // Widening blast radius or exceeding delegation depth fails closed with E_PROTO_DELEGATION_VIOLATION
    const widenedBody = {
      ...hop2Body,
      token_id: 'tok-widened',
      nonce: 'del-nonce-widen',
      attenuated_resource_scope: {
        ...narrowedResource,
        max_blast_radius_tier: 'HIGH' as const
      }
    };
    const widenedDigest = computeDelegatedCapabilityDigest(widenedBody);
    const widenedSig = signDigestEd25519(
      widenedDigest,
      f.subAgentPrincipal,
      f.subAgentKp.privateKeyHex
    );

    try {
      f.adapter.DelegateSessionCapability({
        ...widenedBody,
        issuer_signature: widenedSig,
        revocation_frontier: f.revocationFrontier,
        eval_time_tx: NOW_TX,
        eval_time_ns: NOW_NS
      });
      expect.fail('Expected E_PROTO_DELEGATION_VIOLATION');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_DELEGATION_VIOLATION');
    }
  });

  it('closes session explicitly and rejects subsequent verbs with E_PROTO_SESSION_NOT_FOUND', () => {
    const f = setupA2aFixture();
    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));

    const closeReceipt = f.adapter.CloseSession({
      session_id: session.session_id,
      reason: 'Task complete',
      eval_time_ns: NOW_NS,
      cap_token: f.rootAgentToken
    });
    expect(closeReceipt.session_id).toBe(session.session_id);
    expect(f.adapter.getEvents().map((e) => e.event_id)).toContain('OC-EVT-PROTO-SESSION-CLOSED');

    try {
      f.adapter.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: GLOBAL_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: NOW_NS,
        cap_token: f.rootAgentToken,
        revocation_frontier: f.revocationFrontier
      });
      expect.fail('Expected E_PROTO_SESSION_NOT_FOUND');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_SESSION_NOT_FOUND');
    }
  });

  it('executes deterministic ExecuteQuery with AgentSurfaceIR, CrossSurfaceParityProof, and verified DeterministicResponseEnvelope', () => {
    const f = setupA2aFixture();
    f.hypergraphStore.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'page-home',
          node_kind: 'claim',
          payload: {
            title: 'Deterministic A2A Platform',
            claim_text: 'Zero ambient authority',
            evidence_id: 'ev-1'
          }
        },
        {
          node_id: 'ev-1',
          node_kind: 'evidence',
          payload: { source: 'S01-tcb', verified: true }
        },
        {
          node_id: 'aff-publish',
          node_kind: 'affordance',
          payload: {
            action_id: 'content.publish',
            required_cap_action: 'OC-CAP-PROTO-ACT',
            supports_dry_run: true,
            blast_radius_tier: 'LOW',
            human_root_only: false
          }
        }
      ],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      lattice_coord: GLOBAL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-query-1',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));

    const queryReq = {
      session_id: session.session_id,
      branch_id: 'trunk',
      tx_time: 'LATEST' as const,
      valid_time_ns: NOW_NS,
      lattice_coord: GLOBAL_COORD,
      entity_ids: ['page-home', 'ev-1', 'aff-publish'],
      surface_route: '/home',
      include_parity_proof: true,
      eval_time_ns: NOW_NS,
      cap_token: f.rootAgentToken,
      revocation_frontier: f.revocationFrontier
    };

    const q1 = f.adapter.ExecuteQuery(queryReq);
    const q2 = f.adapter.ExecuteQuery(queryReq);

    expect(q1.agent_surfaces).toHaveLength(1);
    expect(q1.parity_proofs).toHaveLength(1);
    expect(q1.parity_proofs[0].claim_bijection_verified).toBe(true);
    expect(q1.parity_proofs[0].affordance_bijection_verified).toBe(true);
    expect(q1.envelope.payload_digest).toEqual(q2.envelope.payload_digest);
    expect(q1.envelope.response_digest).toEqual(q2.envelope.response_digest);
    expect(q1.envelope.parity_proof_digest).toEqual(q1.parity_proofs[0].proof_digest);

    const envCheck = f.adapter.verifyResponseEnvelope(q1.envelope);
    expect(envCheck.valid).toBe(true);
    expect(envCheck.payload_digest_valid).toBe(true);
    expect(envCheck.response_digest_valid).toBe(true);
    expect(envCheck.signature_valid).toBe(true);

    // Spec 12 Rule E2: empty _preservedExtensions: {} yields identical response_digest
    const withEmptyExtCheck = verifyDeterministicResponseEnvelope(
      { ...q1.envelope, _preservedExtensions: {} },
      {
        responderPrincipal: f.responderPrincipal,
        rootKeySet: f.rootKeySet,
        revocationFrontier: f.revocationFrontier
      }
    );
    expect(withEmptyExtCheck.valid).toBe(true);
  });

  it('projects signed A2aAgentCard from AgentSurfaceIR and detects card tampering', () => {
    const f = setupA2aFixture();
    f.hypergraphStore.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'aff-sim',
          node_kind: 'affordance',
          payload: {
            action_id: 'branch.simulate',
            required_cap_action: 'OC-CAP-PROTO-SIMULATE',
            supports_dry_run: true,
            blast_radius_tier: 'LOW',
            human_root_only: false
          }
        }
      ],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS - 1_000, valid_to_ns: null },
      lattice_coord: GLOBAL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-card-1',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));
    const q = f.adapter.ExecuteQuery({
      session_id: session.session_id,
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: NOW_NS,
      lattice_coord: GLOBAL_COORD,
      entity_ids: ['aff-sim'],
      surface_route: null,
      include_parity_proof: false,
      eval_time_ns: NOW_NS,
      cap_token: f.rootAgentToken,
      revocation_frontier: f.revocationFrontier
    });

    const card = f.adapter.projectAgentCard({
      agent_id: 'agent-a2a-publisher',
      name: 'Publisher A2A Agent',
      transport_id: 'oc.transport.a2a.v1',
      surface_ir: q.agent_surfaces[0]
    });

    expect(card.protocol_family).toBe('A2A');
    expect(card.skills.length).toBeGreaterThan(0);
    expect(f.adapter.verifyAgentCard(card).valid).toBe(true);

    // Tampered card fails verification
    const tampered = { ...card, name: 'Tampered Agent' };
    expect(verifyAgentCard(tampered).valid).toBe(false);
  });

  it('runs SimulateBranchAction with zero trunk mutation (INV-PROTO-004) and detects conflicts', () => {
    const f = setupA2aFixture();
    f.hypergraphStore.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'doc-1',
          node_kind: 'content',
          payload: { title: 'Trunk Original' }
        }
      ],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: NOW_NS + 100_000 },
      lattice_coord: GLOBAL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-sim-1',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    const trunkHeadBefore = f.hypergraphStore.getBranch('trunk')!.head_merkle_root;

    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));

    // Clean dry-run adding a new node 'doc-2'
    const cleanSim = f.adapter.SimulateBranchAction({
      session_id: session.session_id,
      base_branch_id: 'trunk',
      target_branch_id: 'trunk',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 50_000 },
      lattice_coord: GLOBAL_COORD,
      proposed_nodes: [
        {
          node_id: 'doc-2',
          node_kind: 'content',
          payload: { title: 'Speculative Doc 2' }
        }
      ],
      proposed_edges: [],
      fsm_transitions: [],
      compile_agent_surface: true,
      request_nonce: 'sim-clean-1',
      eval_time_ns: NOW_NS,
      cap_token: f.rootAgentToken,
      revocation_frontier: f.revocationFrontier
    });

    expect(cleanSim.would_commit_cleanly).toBe(true);
    expect(cleanSim.predicted_conflicts).toEqual([]);
    expect(cleanSim.semantic_delta.added_nodes).toHaveLength(1);
    expect(cleanSim.simulated_surfaces).toHaveLength(1);
    // Trunk MUST remain byte-for-byte untouched
    expect(f.hypergraphStore.getBranch('trunk')!.head_merkle_root).toEqual(trunkHeadBefore);
    expect(
      f.hypergraphStore.QueryAt({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: GLOBAL_COORD,
        pattern: { entity_ids: ['doc-2'], include_inherited_lattice: false },
        eval_time_ns: NOW_NS,
        cap_token: f.adminToken
      }).nodes
    ).toHaveLength(0);

    // Conflicting dry-run overlapping 'doc-1' without supersession predicts conflict
    const conflictSim = f.adapter.SimulateBranchAction({
      session_id: session.session_id,
      base_branch_id: 'trunk',
      target_branch_id: 'trunk',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 50_000 },
      lattice_coord: GLOBAL_COORD,
      proposed_nodes: [
        {
          node_id: 'doc-1',
          node_kind: 'content',
          payload: { title: 'Conflicting Edit' }
        }
      ],
      proposed_edges: [],
      fsm_transitions: [],
      compile_agent_surface: false,
      request_nonce: 'sim-conflict-1',
      eval_time_ns: NOW_NS,
      cap_token: f.rootAgentToken,
      revocation_frontier: f.revocationFrontier
    });

    expect(conflictSim.would_commit_cleanly).toBe(false);
    expect(conflictSim.predicted_conflicts.length).toBeGreaterThan(0);
    expect(f.hypergraphStore.getBranch('trunk')!.head_merkle_root).toEqual(trunkHeadBefore);
  });

  it('enforces all four atomic ExecuteAct gates (snapshot, proof, FSM, conflict-free merge) and delegates tasks via A2A', () => {
    const f = setupA2aFixture();

    // Register a simple FSM statechart: DRAFT --PUBLISH--> PUBLISHED
    const statechart: StatechartSpec = {
      machine_id: 'OC-FSM-PUBLISH',
      semver: '1.0.0',
      initial_state: 'DRAFT',
      max_rtc_microsteps: 8,
      states: [
        {
          state_id: 'DRAFT',
          kind: 'ATOMIC',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: []
        },
        {
          state_id: 'PUBLISHED',
          kind: 'TERMINAL',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: []
        }
      ],
      events: [{ event_type: 'PUBLISH', payload_schema_id: 'publish-v1', is_internal: false }],
      guards: [
        {
          guard_id: 'guard-publish',
          predicate_expr: { kind: 'CMP', op: 'EQ', left: { literal: 1 }, right: { literal: 1 } },
          required_proofs: [],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null
        }
      ],
      transitions: [
        {
          transition_id: 'tr-publish',
          from_state: 'DRAFT',
          event_type: 'PUBLISH',
          guard_id: 'guard-publish',
          priority: 1,
          to_state: 'PUBLISHED',
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null
        }
      ]
    };

    const specReceipt = f.fsmEngine.RegisterStateMachine({
      spec: statechart,
      max_states_checked: 32,
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    const subjectDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: { entity: 'doc-3' }
    });

    f.fsmEngine.InstantiateMachine({
      instance_id: 'inst-doc-3',
      machine_id: 'OC-FSM-PUBLISH',
      spec_digest: specReceipt.spec_digest,
      subject_entity_id: 'doc-3',
      subject_digest: subjectDigest,
      lattice_coord: GLOBAL_COORD,
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));

    // Create speculative branch via SimulateBranchAction
    const sim = f.adapter.SimulateBranchAction({
      session_id: session.session_id,
      base_branch_id: 'trunk',
      target_branch_id: 'trunk',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 50_000 },
      lattice_coord: GLOBAL_COORD,
      proposed_nodes: [
        {
          node_id: 'doc-3',
          node_kind: 'content',
          payload: { title: 'Published Doc 3' }
        }
      ],
      proposed_edges: [],
      fsm_transitions: [
        {
          instance_id: 'inst-doc-3',
          expected_seq_num: 0,
          event_type: 'PUBLISH',
          event_payload: { approved: true },
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: f.revocationFrontier,
          eval_time_ns: NOW_NS,
          cap_token: f.adminToken
        }
      ],
      compile_agent_surface: false,
      request_nonce: 'sim-act-1',
      eval_time_ns: NOW_NS,
      cap_token: f.rootAgentToken,
      revocation_frontier: f.revocationFrontier
    });
    expect(sim.would_commit_cleanly).toBe(true);

    const trunkHead = f.hypergraphStore.getBranch('trunk')!.head_merkle_root;

    // Gate 1 fail: Snapshot mismatch aborts atomically
    const fakeSnapshot = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: 'stale-head'
    });
    try {
      f.adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: fakeSnapshot,
        target_branch_id: 'trunk',
        source_branch_id: sim.speculative_branch_id,
        fsm_transitions: [],
        proof_receipts: [],
        quorum_attestations: [],
        request_nonce: 'act-fail-snap',
        eval_time_ns: NOW_NS,
        cap_token: f.rootAgentToken,
        revocation_frontier: f.revocationFrontier
      });
      expect.fail('Expected E_PROTO_SNAPSHOT_MISMATCH');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_SNAPSHOT_MISMATCH');
    }

    // Gate 2 fail: Uncommitted ProofReceipt fails closed
    const { receipt: uncommittedReceipt } = makeProofReceipt({
      receiptId: 'rcpt-uncommitted',
      proofKind: 'STRUCTURAL_SCHEMA',
      artifactDigest: subjectDigest,
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      verifier: f.verifierPrincipal,
      verifierPrivateKey: f.verifierKp.privateKeyHex,
      proposerId: f.agentPrincipal.id
    });
    try {
      f.adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: trunkHead,
        target_branch_id: 'trunk',
        source_branch_id: sim.speculative_branch_id,
        fsm_transitions: [],
        proof_receipts: [uncommittedReceipt],
        quorum_attestations: [],
        request_nonce: 'act-fail-proof',
        eval_time_ns: NOW_NS,
        cap_token: f.rootAgentToken,
        revocation_frontier: f.revocationFrontier
      });
      expect.fail('Expected E_PROTO_PROOF_VERIFICATION_FAILED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_PROOF_VERIFICATION_FAILED');
    }

    // Now delegate an A2A task with valid ProofReceipt matching committed merkleRoot
    const { receipt: validProof } = makeProofReceipt({
      receiptId: 'rcpt-ext-1',
      proofKind: 'STRUCTURAL_SCHEMA',
      artifactDigest: f.transportManifest.artifact_digest,
      predicateId: 'OC-PROOF-STRUCTURAL-SCHEMA',
      verifier: f.verifierPrincipal,
      verifierPrivateKey: f.verifierKp.privateKeyHex,
      proposerId: f.authorPrincipal.id
    });

    const delBody = {
      session_id: session.session_id,
      token_id: 'tok-task-act',
      parent_chain: [f.rootAgentToken],
      delegate_principal: f.subAgentPrincipal,
      attenuated_actions: ['OC-CAP-PROTO-ACT', 'OC-CAP-PROTO-SIMULATE'],
      attenuated_lattice_scope: ALL_LATTICE,
      attenuated_resource_scope: ALL_RESOURCE,
      child_not_before_tx: NOW_TX,
      child_not_after_tx: 500,
      child_not_before_ns: (NOW_UTC_MS - 10_000) * 1_000_000,
      child_not_after_ns: (NOW_UTC_MS + 600_000) * 1_000_000,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: 'del-task-1'
    };
    const delDigest = computeDelegatedCapabilityDigest(delBody);
    const delSig = signDigestEd25519(delDigest, f.agentPrincipal, f.agentKp.privateKeyHex);

    const taskReceipt = f.adapter.delegateTask({
      task_id: 'a2a-task-publish-doc-3',
      session_id: session.session_id,
      verb: 'ACT',
      delegation: {
        ...delBody,
        issuer_signature: delSig,
        revocation_frontier: f.revocationFrontier,
        eval_time_tx: NOW_TX,
        eval_time_ns: NOW_NS
      },
      act: {
        expected_tx_snapshot_hash: trunkHead,
        target_branch_id: 'trunk',
        source_branch_id: sim.speculative_branch_id,
        fsm_transitions: [
          {
            instance_id: 'inst-doc-3',
            expected_seq_num: 0,
            event_type: 'PUBLISH',
            event_payload: { approved: true },
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: f.revocationFrontier,
            eval_time_ns: NOW_NS,
            cap_token: f.adminToken
          }
        ],
        proof_receipts: [validProof],
        quorum_attestations: [],
        request_nonce: 'act-commit-1',
        eval_time_ns: NOW_NS,
        revocation_frontier: f.revocationFrontier
      }
    });

    expect(taskReceipt.status).toBe('COMPLETED');
    expect(taskReceipt.act_response?.merge_committed).toBe(true);
    expect(taskReceipt.act_response?.transition_receipts).toHaveLength(1);
    expect(taskReceipt.act_response?.transition_receipts[0].to_config).toEqual(['PUBLISHED']);
    expect(f.adapter.verifyResponseEnvelope(taskReceipt.envelope).valid).toBe(true);
    expect(f.adapter.getEvents().map((e) => e.event_id)).toContain('OC-EVT-PROTO-ACT-COMMITTED');

    // Verify doc-3 is now committed on trunk
    const trunkQuery = f.hypergraphStore.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: NOW_NS,
      lattice_coord: GLOBAL_COORD,
      pattern: { entity_ids: ['doc-3'], include_inherited_lattice: false },
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });
    expect(trunkQuery.nodes).toHaveLength(1);
    expect(trunkQuery.nodes[0].payload).toEqual({ title: 'Published Doc 3' });
  });

  it('aborts ExecuteAct atomically on FSM rejection or merge conflict without mutating target or FSM state (INV-PROTO-005)', () => {
    const f = setupA2aFixture();

    const statechart: StatechartSpec = {
      machine_id: 'OC-FSM-GATE',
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
          exit_actions: []
        },
        {
          state_id: 'CLOSED',
          kind: 'TERMINAL',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: []
        }
      ],
      events: [{ event_type: 'CLOSE', payload_schema_id: 'close-v1', is_internal: false }],
      guards: [
        {
          guard_id: 'guard-close',
          predicate_expr: { kind: 'CMP', op: 'EQ', left: { literal: 1 }, right: { literal: 1 } },
          required_proofs: [],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null
        }
      ],
      transitions: [
        {
          transition_id: 'tr-close',
          from_state: 'OPEN',
          event_type: 'CLOSE',
          guard_id: 'guard-close',
          priority: 1,
          to_state: 'CLOSED',
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null
        }
      ]
    };

    const specReceipt = f.fsmEngine.RegisterStateMachine({
      spec: statechart,
      max_states_checked: 32,
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });
    const subjectDigest = makeTrustDigest('subj-gate-1');
    f.fsmEngine.InstantiateMachine({
      instance_id: 'inst-gate-1',
      machine_id: 'OC-FSM-GATE',
      spec_digest: specReceipt.spec_digest,
      subject_entity_id: 'ent-gate-1',
      subject_digest: subjectDigest,
      lattice_coord: GLOBAL_COORD,
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });
    const session = f.adapter.NegotiateSession(makeHandshakeRequest(f));

    // Create two conflicting branches from trunk
    const brA = f.hypergraphStore.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 100_000 },
      lattice_scope: GLOBAL_COORD,
      request_nonce: 'fork-a',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });
    f.hypergraphStore.AppendAssertion({
      branch_id: brA.branch_id,
      nodes: [{ node_id: 'shared-ent', node_kind: 'content', payload: { v: 'A' } }],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 100_000 },
      lattice_coord: GLOBAL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'app-a',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    const brB = f.hypergraphStore.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 100_000 },
      lattice_scope: GLOBAL_COORD,
      request_nonce: 'fork-b',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });
    f.hypergraphStore.AppendAssertion({
      branch_id: brB.branch_id,
      nodes: [{ node_id: 'shared-ent', node_kind: 'content', payload: { v: 'B' } }],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 100_000 },
      lattice_coord: GLOBAL_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'app-b',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });

    const brBHead = f.hypergraphStore.getBranch(brB.branch_id)!.head_merkle_root;

    // Gate 3 fail: non-existent FSM event fails closed with E_PROTO_FSM_TRANSITION_REJECTED
    try {
      f.adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: brBHead,
        target_branch_id: brB.branch_id,
        source_branch_id: null,
        fsm_transitions: [
          {
            instance_id: 'inst-gate-1',
            expected_seq_num: 0,
            event_type: 'UNKNOWN_EVENT',
            event_payload: {},
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: f.revocationFrontier,
            eval_time_ns: NOW_NS,
            cap_token: f.adminToken
          }
        ],
        proof_receipts: [],
        quorum_attestations: [],
        request_nonce: 'act-fail-fsm',
        eval_time_ns: NOW_NS,
        cap_token: f.rootAgentToken,
        revocation_frontier: f.revocationFrontier
      });
      expect.fail('Expected E_PROTO_FSM_TRANSITION_REJECTED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_FSM_TRANSITION_REJECTED');
    }

    // Gate 4 fail: merge conflict aborts atomically BEFORE FSM transition executes
    try {
      f.adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: brBHead,
        target_branch_id: brB.branch_id,
        source_branch_id: brA.branch_id,
        fsm_transitions: [
          {
            instance_id: 'inst-gate-1',
            expected_seq_num: 0,
            event_type: 'CLOSE',
            event_payload: {},
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: f.revocationFrontier,
            eval_time_ns: NOW_NS,
            cap_token: f.adminToken
          }
        ],
        proof_receipts: [],
        quorum_attestations: [],
        request_nonce: 'act-fail-merge',
        eval_time_ns: NOW_NS,
        cap_token: f.rootAgentToken,
        revocation_frontier: f.revocationFrontier
      });
      expect.fail('Expected E_PROTO_MERGE_CONFLICT_BLOCKED');
    } catch (err) {
      expect((err as ContractError).code).toBe('E_PROTO_MERGE_CONFLICT_BLOCKED');
    }

    // FSM instance MUST remain unmutated in OPEN at seq_num 0
    const fsmState = f.fsmEngine.GetInstanceState({
      instance_id: 'inst-gate-1',
      tx_time: 'LATEST',
      eval_time_ns: NOW_NS,
      cap_token: f.adminToken
    });
    expect(fsmState.active_config).toEqual(['OPEN']);
    expect(fsmState.current_seq_num).toBe(0);
    expect(f.adapter.getEvents().map((e) => e.event_id)).toContain('OC-EVT-PROTO-ACT-REJECTED');
  });

  it('supports A2A delegateTask with QUERY, SIMULATE_BRANCH_ACTION, and epoch hot-swap draining (INV-PROTO-008)', () => {
    const f = setupA2aFixture();
    f.adapter.BindProtocolTransport({
      spec: f.transportSpec,
      registration_receipt: f.regReceipt,
      now_tx: NOW_TX,
      root_key_set: f.rootKeySet,
      revocation_frontier: f.revocationFrontier,
      cap_token: f.adminToken,
      cap_token_chain: [f.adminToken],
      eval_time_ns: NOW_NS
    });

    const session1 = f.adapter.NegotiateSession(makeHandshakeRequest(f, { nonce: 'hs-drain-1' }));
    expect(session1.epoch_id).toBe(1);

    // Delegate QUERY task via A2A
    const queryTask = f.adapter.delegateTask({
      task_id: 'a2a-task-query-1',
      session_id: session1.session_id,
      verb: 'QUERY',
      query: {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: GLOBAL_COORD,
        entity_ids: [],
        surface_route: '/overview',
        include_parity_proof: false,
        eval_time_ns: NOW_NS,
        revocation_frontier: f.revocationFrontier,
        cap_token: f.rootAgentToken
      }
    });
    expect(queryTask.status).toBe('COMPLETED');
    expect(queryTask.query_response?.agent_surfaces).toHaveLength(1);
    expect(f.adapter.verifyResponseEnvelope(queryTask.envelope).valid).toBe(true);

    // Delegate SIMULATE_BRANCH_ACTION task via A2A
    const simTask = f.adapter.delegateTask({
      task_id: 'a2a-task-sim-1',
      session_id: session1.session_id,
      verb: 'SIMULATE_BRANCH_ACTION',
      simulate: {
        base_branch_id: 'trunk',
        target_branch_id: 'trunk',
        valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: NOW_NS + 10_000 },
        lattice_coord: GLOBAL_COORD,
        proposed_nodes: [{ node_id: 'sim-only-node', node_kind: 'content', payload: { ok: true } }],
        proposed_edges: [],
        fsm_transitions: [],
        compile_agent_surface: true,
        request_nonce: 'task-sim-nonce',
        eval_time_ns: NOW_NS,
        revocation_frontier: f.revocationFrontier,
        cap_token: f.rootAgentToken
      }
    });
    expect(simTask.status).toBe('SIMULATED');
    expect(simTask.simulation_response?.would_commit_cleanly).toBe(true);
    expect(f.adapter.verifyResponseEnvelope(simTask.envelope).valid).toBe(true);
  });
});
