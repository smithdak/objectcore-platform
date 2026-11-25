import { describe, expect, it } from 'vitest';
import {
  elideOcCtrProof003Defaults,
  type CodecDescriptor,
  type ExtensionManifest,
  type ProofBundle,
} from '@objectcore/decision-contracts';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry,
} from '@objectcore/extension-registry';
import { createFsmEngine } from '@objectcore/fsm-engine';
import {
  ContractError,
  type StatechartSpec,
} from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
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
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  buildMerkleProof,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  contentDigestEquals,
  createDefaultKernelIdentity,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifySignature,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeDelegationTokenDigest,
  computeSessionHandshakeDigest,
  createDefaultOcapServerIdentity,
  createOcapProtocolServer,
  createOcapTransportSpec,
  decodeOcapFrame,
  decodeOcapStreamFrames,
  encodeOcapFrame,
  encodeOcapStreamFrame,
  OCAP_CAPABILITY_VOCABULARY,
    OCAP_CODEC_PROFILE,
  OCAP_EXTENSION_POINT_ID,
  OCAP_PROTOCOL_FAMILY,
  toCanonicalAstStrict,
  type OcapProtocolEvent,
  type OcapWireRequestFrame,
  type OcapWireResponseFrame,
} from '../src/index.js';

const NOW_TX = 100;
const NOW_UTC_MS = 1_700_000_000_000;
const NOW_NS = NOW_UTC_MS * 1_000_000 + 500_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const EU_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['acme'] },
  region: { mode: 'EXACT_SET', values: ['eu'] },
  locale: { mode: 'EXACT_SET', values: ['en-GB'] },
  channel: { mode: 'EXACT_SET', values: ['web'] },
};

const EU_COORD = {
  brand: 'acme',
  region: 'eu',
  locale: 'en-GB',
  channel: 'web',
} as const;

const ALL_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'ALL', values: [] },
  node_prefixes: ['/'],
  max_blast_radius_tier: 'HIGH',
};

const S07_RESOURCE_SCOPE: ResourceScopeDescriptor = {
  tenant_ids: { mode: 'ALL', values: [] },
  subsystem_ids: { mode: 'EXACT_SET', values: ['S07'] },
  node_prefixes: ['/subsystems/s07'],
  max_blast_radius_tier: 'MEDIUM',
};

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  delegate: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  serverIdentity: ReturnType<typeof createDefaultOcapServerIdentity>;
  rootAdminToken: CapabilityToken;
  agentCapChain: CapabilityToken[];
  makeFrontier: (opts?: {
    epoch?: number;
    issuedAtTx?: number;
    issuedAtUtcMs?: number;
    maxStalenessMs?: number;
    revokedTokens?: ContentDigest[];
  }) => RevocationFrontier;
  makeSignedReceipt: (params: {
    receiptId: string;
    proofKind: ProofKind;
    artifactDigest: ContentDigest;
    predicateId: string;
    latticeScope?: LatticeScopeDescriptor;
    proposerId: string;
  }) => ProofReceipt;
  makeProofBundle: (params: {
    bundleId: string;
    artifactDigest: ContentDigest;
    receipts: ProofReceipt[];
  }) => ProofBundle;
}

function createTestUniverse(): TestUniverse {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const delegateKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { universe: 'agent-ocap-test', epoch: 1 },
  });

  const kernelIdentity = createDefaultKernelIdentity(rootAnchor);
  const serverIdentity = createDefaultOcapServerIdentity(rootAnchor);

  const rootP: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:ocap-test-0001',
    key_id: 'root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const agentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:orchestrator-0001',
    key_id: 'agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const delegateP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:specialist-0002',
    key_id: 'delegate-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: delegateKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:verifier-0001',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelIdentity.principal.kernel_measurement_digest,
  };

  const compilerP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:compiler-0001',
    key_id: 'compiler-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: compilerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelIdentity.principal.kernel_measurement_digest,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [rootP],
    epoch: 1,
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
      FSM_STATIC: [verifierP],
      CLAIM_EVIDENCE: [verifierP],
      SIGNOFF_ATTESTATION: [verifierP],
    },
  };

  const makeFrontier = (opts?: {
    epoch?: number;
    issuedAtTx?: number;
    issuedAtUtcMs?: number;
    maxStalenessMs?: number;
    revokedTokens?: ContentDigest[];
  }): RevocationFrontier => {
    const revokedTokens = opts?.revokedTokens ?? [];
    const frontierEpoch = opts?.epoch ?? 1;
    const issuedAtTx = opts?.issuedAtTx ?? NOW_TX;
    const issuedAtUtcMs = opts?.issuedAtUtcMs ?? NOW_UTC_MS;
    const maxStalenessMs = opts?.maxStalenessMs ?? 60_000;
    const merkleRoot = computeRevocationMerkleRoot(revokedTokens, 'blake3-256');
    const body = {
      frontier_epoch: frontierEpoch,
      issued_at_tx: issuedAtTx,
      issued_at_utc_ms: issuedAtUtcMs,
      max_staleness_ms: maxStalenessMs,
      revoked_token_merkle_root: merkleRoot,
      revoked_token_digests: revokedTokens,
      revoked_principal_ids: [] as string[],
      revoked_key_ids: [] as string[],
    };
    const frontier_digest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'revocation',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAstStrict(body, 'RevocationFrontier'),
    });
    const signature = signDigestEd25519(frontier_digest, rootP, rootKp.privateKeyHex);
    return {
      ...body,
      frontier_digest,
      signer_principal: rootP,
      signature,
    };
  };

  const frontier = makeFrontier();

  const rootBody: CapabilityTokenBody = {
    token_id: 'tok-root-admin-001',
    issuer: rootP,
    subject: rootP,
    actions: [
      ...OCAP_CAPABILITY_VOCABULARY,
      'OC-CAP-EXT-REGISTER',
      'OC-CAP-EXT-READ',
      'OC-CAP-EXT-GOVERN',
      'OC-CAP-EXT-HOTSWAP',
      'OC-CAP-GRAPH-READ',
      'OC-CAP-GRAPH-WRITE',
      'OC-CAP-GRAPH-BRANCH-FORK',
      'OC-CAP-GRAPH-BRANCH-MERGE',
      'OC-CAP-FSM-SPEC-REGISTER',
      'OC-CAP-FSM-INSTANCE-CREATE',
      'OC-CAP-FSM-INSTANCE-READ',
      'OC-CAP-FSM-TRANSITION-EXECUTE',
      'OC-CAP-SURF-COMPILE',
      'OC-CAP-SURF-READ',
    ],
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: ALL_RESOURCE_SCOPE,
    not_before_tx: 0,
    not_after_tx: 10_000,
    not_before_utc_ms: NOW_UTC_MS - 60_000,
    not_after_utc_ms: NOW_UTC_MS + 3_600_000,
    max_delegation_depth: 4,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: 'root-nonce-001',
  };
  const rootTokenDigest = computeCapabilityTokenDigest(rootBody, 'blake3-256', 'OC-CANON-JSON-v1');
  const rootAdminToken: CapabilityToken = {
    ...rootBody,
    token_digest: rootTokenDigest,
    signature: signDigestEd25519(rootTokenDigest, rootP, rootKp.privateKeyHex),
  };

  const agentBody: CapabilityTokenBody = {
    token_id: 'tok-agent-session-001',
    issuer: rootP,
    subject: agentP,
    actions: [...OCAP_CAPABILITY_VOCABULARY, 'OC-CAP-EXT-READ'],
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: S07_RESOURCE_SCOPE,
    not_before_tx: 0,
    not_after_tx: 5_000,
    not_before_utc_ms: NOW_UTC_MS - 30_000,
    not_after_utc_ms: NOW_UTC_MS + 1_800_000,
    max_delegation_depth: 2,
    parent_token_hash: rootAdminToken.token_digest,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: 'agent-nonce-001',
  };
  const agentTokenDigest = computeCapabilityTokenDigest(agentBody, 'blake3-256', 'OC-CANON-JSON-v1');
  const agentToken: CapabilityToken = {
    ...agentBody,
    token_digest: agentTokenDigest,
    signature: signDigestEd25519(agentTokenDigest, rootP, rootKp.privateKeyHex),
  };

  const makeSignedReceipt = (params: {
    receiptId: string;
    proofKind: ProofKind;
    artifactDigest: ContentDigest;
    predicateId: string;
    latticeScope?: LatticeScopeDescriptor;
    proposerId: string;
  }): ProofReceipt => {
    const scope = params.latticeScope ?? ALL_LATTICE_SCOPE;
    const baseBody = {
      receipt_id: params.receiptId,
      proof_kind: params.proofKind,
      artifact_digest: params.artifactDigest,
      predicate_id: params.predicateId,
      lattice_scope: scope,
      merkle_leaf_index: 0,
      merkle_inclusion_path: [] as ProofReceipt['merkle_inclusion_path'],
      verifier_principal: verifierP,
      proposer_principal_id: params.proposerId,
      issued_at_tx: NOW_TX - 10,
      valid_until_tx: NOW_TX + 1000,
      issued_at_utc_ms: NOW_UTC_MS - 10_000,
      valid_until_utc_ms: NOW_UTC_MS + 600_000,
      counterexample_digest: null,
    };
    const receipt_digest = computeProofReceiptDigest(baseBody, 'blake3-256', 'OC-CANON-JSON-v1');
    const merkle_root = computeMerkleRoot([receipt_digest], 'blake3-256');
    const signature = signDigestEd25519(receipt_digest, verifierP, verifierKp.privateKeyHex);
    return {
      ...baseBody,
      merkle_root,
      receipt_digest,
      signature,
    };
  };

  const makeProofBundle = (params: {
    bundleId: string;
    artifactDigest: ContentDigest;
    receipts: ProofReceipt[];
  }): ProofBundle => {
    const sorted = [...params.receipts].sort((a, b) =>
      a.receipt_digest.digest_hex < b.receipt_digest.digest_hex ? -1 : 1
    );
    const leaves = sorted.map((r) => r.receipt_digest);
    const merkleRoot = computeMerkleRoot(leaves, 'blake3-256');
    const finalizedReceipts = sorted.map((r, idx) => {
      const proof = buildMerkleProof(leaves, idx, 'blake3-256');
      const updated = {
        ...r,
        merkle_root: merkleRoot,
        merkle_leaf_index: idx,
        merkle_inclusion_path: proof.steps,
      };
      return updated;
    });
    const body = {
      bundle_id: params.bundleId,
      target_artifact_digest: params.artifactDigest,
      target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      tx_commit_hash: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'branch',
        profile: 'OC-CANON-JSON-v1',
        value: { tx: NOW_TX },
      }),
      merkle_root: merkleRoot,
      receipts: finalizedReceipts,
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: NOW_TX,
      compiler_principal: compilerP,
    };
    const elided = elideOcCtrProof003Defaults('ProofBundle', body as unknown as Record<string, unknown>);
    const bundle_digest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: elided as never,
    });
    const compiler_signature = signDigestEd25519(
      bundle_digest,
      compilerP,
      compilerKp.privateKeyHex
    );
    return {
      ...body,
      bundle_digest,
      compiler_signature,
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root: { principal: rootP, kp: rootKp },
    agent: { principal: agentP, kp: agentKp },
    delegate: { principal: delegateP, kp: delegateKp },
    verifier: { principal: verifierP, kp: verifierKp },
    compiler: { principal: compilerP, kp: compilerKp },
    serverIdentity,
    rootAdminToken,
    agentCapChain: [rootAdminToken, agentToken],
    makeFrontier,
    makeSignedReceipt,
    makeProofBundle,
  };
}

function registerAndBindOcapTransport(params: {
  u: TestUniverse;
  server: ReturnType<typeof createOcapProtocolServer>;
  transportId?: string;
  semver?: string;
  codecDescriptor?: CodecDescriptor | null;
  supportedCapVec?: string[];
  maxFrameBytes?: number;
}) {
  const { u, server } = params;
  const transportId = params.transportId ?? 'ocap-cbor-v1';
  const semverStr = params.semver ?? '1.2.0';
  const [maj, min, pat] = semverStr.split('.').map(Number);
  const supportedCaps = params.supportedCapVec ?? [...OCAP_CAPABILITY_VOCABULARY];

  const artifactDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: { transport_id: transportId, semver: semverStr },
  });

  const manifestBody: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: transportId,
    family: OCAP_EXTENSION_POINT_ID,
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: semverStr,
    host_contract_id: 'OC-CTR-PROTO-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: params.codecDescriptor ?? null,
    declared_capabilities: supportedCaps,
    lattice_scope: ALL_LATTICE_SCOPE,
    artifact_digest: artifactDigest,
    author_principal: u.agent.principal,
  };
  const manifest_digest = computeExtensionManifestDigest(manifestBody);
  const author_signature = signDigestEd25519(
    manifest_digest,
    u.agent.principal,
    u.agent.kp.privateKeyHex
  );
  const manifest: ExtensionManifest = {
    ...manifestBody,
    manifest_digest,
    author_signature,
  };

  const receipt = u.makeSignedReceipt({
    receiptId: `rcpt-ext-${transportId}-${semverStr}`,
    proofKind: 'STRUCTURAL_SCHEMA',
    artifactDigest,
    predicateId: 'OC-PROOF-EXT-SCHEMA',
    proposerId: u.agent.principal.id,
  });
  const proofBundle = u.makeProofBundle({
    bundleId: `bundle-${transportId}-${semverStr}`,
    artifactDigest,
    receipts: [receipt],
  });

  const regReceipt = server.getExtensionRegistry().RegisterExtension({
    manifest,
    proof_bundle: proofBundle,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token_chain: [u.rootAdminToken],
  });

  const spec = createOcapTransportSpec({
    transport_id: transportId,
    semver: { major: maj, minor: min, patch: pat },
    supported_cap_vec: supportedCaps,
    max_frame_bytes: params.maxFrameBytes,
    manifest_digest,
    author_identity: {
      principal: u.agent.principal,
      privateKeyHex: u.agent.kp.privateKeyHex,
    },
  });

  const bindReceipt = server.BindProtocolTransport({
    spec,
    registration_receipt: regReceipt,
    now_tx: NOW_TX,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    cap_token: u.rootAdminToken,
    cap_token_chain: [u.rootAdminToken],
    eval_time_ns: NOW_NS,
  });

  return { manifest, regReceipt, spec, bindReceipt, proofBundle };
}

function makeSignedHandshake(params: {
  u: TestUniverse;
  transportId?: string;
  clientVersion?: { major: number; minor: number; patch: number };
  clientCapVec?: string[];
  requestedLatticeScope?: LatticeScopeDescriptor;
  requestedResourceScope?: ResourceScopeDescriptor;
  nonce?: string;
  frontier?: RevocationFrontier;
}) {
  const { u } = params;
  const unsigned = {
    protocol_family: OCAP_PROTOCOL_FAMILY,
    transport_id: params.transportId ?? 'ocap-cbor-v1',
    client_principal: u.agent.principal,
    cap_token_chain: u.agentCapChain,
    revocation_frontier: params.frontier ?? u.frontier,
    requested_lattice_scope: params.requestedLatticeScope ?? EU_LATTICE_SCOPE,
    requested_resource_scope: params.requestedResourceScope ?? S07_RESOURCE_SCOPE,
    client_version: params.clientVersion ?? { major: 1, minor: 1, patch: 0 },
    client_cap_vec: params.clientCapVec ?? [
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT',
      'OC-CAP-PROTO-DELEGATE',
    ],
    nonce: params.nonce ?? 'hs-nonce-001',
    eval_time_tx: NOW_TX,
    eval_time_ns: NOW_NS,
  };
  const digest = computeSessionHandshakeDigest(unsigned);
  const client_signature = signDigestEd25519(digest, u.agent.principal, u.agent.kp.privateKeyHex);
  return { ...unsigned, client_signature };
}

describe('@objectcore/agent-ocap (S07 Native OCAP Protocol)', () => {
  it('binds OCAP ProtocolTransportSpec via S14::ResolveActiveExtension and emits OC-EVT-PROTO-TRANSPORT-BOUND', () => {
    const u = createTestUniverse();
    const events: OcapProtocolEvent[] = [];
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      serverIdentity: u.serverIdentity,
      onEvent: (evt) => events.push(evt),
    });

    const { regReceipt, bindReceipt, spec } = registerAndBindOcapTransport({ u, server });
    expect(bindReceipt.transport_id).toBe('ocap-cbor-v1');
    expect(bindReceipt.epoch_id).toBe(regReceipt.epoch_id);
    expect(contentDigestEquals(bindReceipt.extension_digest, spec.manifest_digest)).toBe(true);
    expect(events.some((e) => e.event_id === 'OC-EVT-PROTO-TRANSPORT-BOUND')).toBe(true);

    // Idempotent re-bind returns same receipt without duplicate ledger event
    const bindReceipt2 = server.BindProtocolTransport({
      spec,
      registration_receipt: regReceipt,
      now_tx: NOW_TX,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      cap_token: u.rootAdminToken,
      cap_token_chain: [u.rootAdminToken],
      eval_time_ns: NOW_NS,
    });
    expect(bindReceipt2).toEqual(bindReceipt);
    expect(events.filter((e) => e.event_id === 'OC-EVT-PROTO-TRANSPORT-BOUND')).toHaveLength(1);
  });

  it('rejects BindProtocolTransport on unregistered transport, bad signature, and stale frontier', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    const { spec, regReceipt } = registerAndBindOcapTransport({ u, server });

    // Unregistered transport_id -> E_PROTO_TRANSPORT_NOT_FOUND
    expect(() =>
      server.BindProtocolTransport({
        spec: { ...spec, transport_id: 'unknown-transport' },
        registration_receipt: { ...regReceipt, extension_id: 'unknown-transport' },
        now_tx: NOW_TX,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token: u.rootAdminToken,
        cap_token_chain: [u.rootAdminToken],
        eval_time_ns: NOW_NS,
      })
    ).toThrowError(/E_PROTO_TRANSPORT_NOT_FOUND/);

    // Tampered author signature -> E_PROTO_SIGNATURE_INVALID
    expect(() =>
      server.BindProtocolTransport({
        spec: {
          ...spec,
          author_signature: { ...spec.author_signature, signature_hex: '00'.repeat(64) },
        },
        registration_receipt: regReceipt,
        now_tx: NOW_TX,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token: u.rootAdminToken,
        cap_token_chain: [u.rootAdminToken],
        eval_time_ns: NOW_NS,
      })
    ).toThrowError(/E_PROTO_SIGNATURE_INVALID/);

    // Stale frontier -> E_PROTO_REVOCATION_STALE
    const staleFrontier = u.makeFrontier({
      issuedAtUtcMs: NOW_UTC_MS - 120_000,
      maxStalenessMs: 10_000,
    });
    expect(() =>
      server.BindProtocolTransport({
        spec,
        registration_receipt: regReceipt,
        now_tx: NOW_TX,
        root_key_set: u.rootKeySet,
        revocation_frontier: staleFrontier,
        cap_token: u.rootAdminToken,
        cap_token_chain: [u.rootAdminToken],
        eval_time_ns: NOW_NS,
      })
    ).toThrowError(/E_PROTO_REVOCATION_STALE/);
  });

  it('negotiates session with S01::VerifyCapability, S14::CheckExtensionCompatibility meet, and server signature', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      serverIdentity: u.serverIdentity,
    });
    registerAndBindOcapTransport({
      u,
      server,
      semver: '1.3.2',
      supportedCapVec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE'],
    });

    const hs = makeSignedHandshake({
      u,
      clientVersion: { major: 1, minor: 1, patch: 9 },
      clientCapVec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-ACT'],
    });
    const res = server.NegotiateSession(hs);

    expect(res.protocol_family).toBe('OCAP');
    expect(res.negotiated_version).toEqual({ major: 1, minor: 1, patch: 2 });
    expect(res.effective_cap_vec).toEqual(['OC-CAP-PROTO-QUERY']);
    expect(res.effective_lattice_scope).toEqual(EU_LATTICE_SCOPE);
    expect(res.session_id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);

    // Verify server signature over server_proof_digest
    const rootWithServer: RootKeySet = {
      ...u.rootKeySet,
      active_principals: [...u.rootKeySet.active_principals, u.serverIdentity.principal],
    };
    const sigCheck = VerifySignature({
      digest: res.server_proof_digest,
      signature: res.server_signature,
      signer: u.serverIdentity.principal,
      root_key_set: rootWithServer,
      revocation_frontier: u.frontier,
      now_utc_ms: NOW_UTC_MS,
    });
    expect(sigCheck.valid).toBe(true);

    // Idempotent replay with same nonce returns identical response
    const res2 = server.NegotiateSession(hs);
    expect(res2).toEqual(res);
  });

  it('enforces major version compatibility and supports CodecDescriptor bridging across majors', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server, transportId: 'ocap-no-codec', semver: '1.0.0' });

    const incompatibleHs = makeSignedHandshake({
      u,
      transportId: 'ocap-no-codec',
      clientVersion: { major: 2, minor: 0, patch: 0 },
      nonce: 'hs-major-mismatch',
    });
    expect(() => server.NegotiateSession(incompatibleHs)).toThrowError(/E_PROTO_VERSION_INCOMPATIBLE/);

    const codecDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proposal',
      profile: 'OC-CANON-JSON-v1',
      value: { codec: 'ocap-v1-v2-roundtrip' },
    });
    registerAndBindOcapTransport({
      u,
      server,
      transportId: 'ocap-with-codec',
      semver: '1.2.0',
      codecDescriptor: {
        codec_id: 'ocap-v1-v2',
        from_major: 1,
        to_major: 2,
        bidirectional: true,
        roundtrip_proof_digest: codecDigest,
      },
    });

    const bridgedHs = makeSignedHandshake({
      u,
      transportId: 'ocap-with-codec',
      clientVersion: { major: 2, minor: 0, patch: 0 },
      nonce: 'hs-major-bridged',
    });
    const bridgedRes = server.NegotiateSession(bridgedHs);
    expect(bridgedRes.negotiated_version.major).toBe(1);
  });

  it('supports S14 epoch hot-swap draining old sessions on old_epoch while new sessions pin new_epoch (INV-PROTO-008)', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server, transportId: 'ocap-hotswap', semver: '1.0.0' });

    const hsOld = makeSignedHandshake({
      u,
      transportId: 'ocap-hotswap',
      nonce: 'hs-epoch-1',
    });
    const sessionOld = server.NegotiateSession(hsOld);
    expect(sessionOld.epoch_id).toBe(1);
    expect(server.getActiveSessionCountForEpoch('ocap-hotswap', 1)).toBe(1);

    // Register and bind epoch 2 transport
    registerAndBindOcapTransport({ u, server, transportId: 'ocap-hotswap', semver: '1.1.0' });

    const hsNew = makeSignedHandshake({
      u,
      transportId: 'ocap-hotswap',
      nonce: 'hs-epoch-2',
    });
    const sessionNew = server.NegotiateSession(hsNew);
    expect(sessionNew.epoch_id).toBe(2);
    expect(server.getActiveSessionCountForEpoch('ocap-hotswap', 1)).toBe(1);
    expect(server.getActiveSessionCountForEpoch('ocap-hotswap', 2)).toBe(1);

    // Old session continues executing deterministic queries while draining
    const qOld = server.ExecuteQuery({
      session_id: sessionOld.session_id,
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: NOW_NS,
      lattice_coord: EU_COORD,
      entity_ids: [],
      surface_route: null,
      include_parity_proof: false,
      eval_time_ns: NOW_NS,
      cap_token: u.agentCapChain[1],
      revocation_frontier: u.frontier,
    });
    expect(qOld.envelope.session_id).toBe(sessionOld.session_id);
  });

  it('enforces monotonic A2A DelegateSessionCapability with floor(ns / 1_000_000) and rejects widening (INV-PROTO-006)', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    const parentLeaf = u.agentCapChain[1];
    const childNotBeforeNs = (NOW_UTC_MS - 1_000) * 1_000_000 + 750_000;
    const childNotAfterNs = (NOW_UTC_MS + 60_000) * 1_000_000 + 999_000;
    const childDigest = computeDelegationTokenDigest({
      token_id: 'tok-delegate-child-001',
      parent_token: parentLeaf,
      delegate_principal: u.delegate.principal,
      attenuated_actions: ['OC-CAP-PROTO-QUERY'],
      attenuated_lattice_scope: EU_LATTICE_SCOPE,
      attenuated_resource_scope: S07_RESOURCE_SCOPE,
      child_not_before_tx: 10,
      child_not_after_tx: 1_000,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: 'del-nonce-001',
    });
    const issuerSig = signDigestEd25519(childDigest, u.agent.principal, u.agent.kp.privateKeyHex);

    const childToken = server.DelegateSessionCapability({
      session_id: session.session_id,
      token_id: 'tok-delegate-child-001',
      parent_chain: u.agentCapChain,
      delegate_principal: u.delegate.principal,
      attenuated_actions: ['OC-CAP-PROTO-QUERY'],
      attenuated_lattice_scope: EU_LATTICE_SCOPE,
      attenuated_resource_scope: S07_RESOURCE_SCOPE,
      child_not_before_tx: 10,
      child_not_after_tx: 1_000,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: 'del-nonce-001',
      issuer_signature: issuerSig,
      revocation_frontier: u.frontier,
      eval_time_tx: NOW_TX,
      eval_time_ns: NOW_NS,
    });

    expect(childToken.not_before_utc_ms).toBe(Math.floor(childNotBeforeNs / 1_000_000));
    expect(childToken.not_after_utc_ms).toBe(Math.floor(childNotAfterNs / 1_000_000));
    expect(childToken.subject.id).toBe(u.delegate.principal.id);

    // Delegate can invoke ExecuteQuery using attenuated childToken
    const qChild = server.ExecuteQuery({
      session_id: session.session_id,
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: NOW_NS,
      lattice_coord: EU_COORD,
      entity_ids: [],
      surface_route: null,
      include_parity_proof: false,
      eval_time_ns: NOW_NS,
      cap_token: childToken,
      revocation_frontier: u.frontier,
    });
    expect(qChild.envelope.verb).toBe('QUERY');

    // Attempted widening (depth > parent.max_delegation_depth - 1) -> E_PROTO_DELEGATION_VIOLATION
    const widenedDigest = computeDelegationTokenDigest({
      token_id: 'tok-delegate-widen-002',
      parent_token: parentLeaf,
      delegate_principal: u.delegate.principal,
      attenuated_actions: ['OC-CAP-PROTO-QUERY'],
      attenuated_lattice_scope: EU_LATTICE_SCOPE,
      attenuated_resource_scope: S07_RESOURCE_SCOPE,
      child_not_before_tx: 10,
      child_not_after_tx: 1_000,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs,
      child_max_delegation_depth: 2,
      revocation_epoch: 1,
      nonce: 'del-nonce-002',
    });
    expect(() =>
      server.DelegateSessionCapability({
        session_id: session.session_id,
        token_id: 'tok-delegate-widen-002',
        parent_chain: u.agentCapChain,
        delegate_principal: u.delegate.principal,
        attenuated_actions: ['OC-CAP-PROTO-QUERY'],
        attenuated_lattice_scope: EU_LATTICE_SCOPE,
        attenuated_resource_scope: S07_RESOURCE_SCOPE,
        child_not_before_tx: 10,
        child_not_after_tx: 1_000,
        child_not_before_ns: childNotBeforeNs,
        child_not_after_ns: childNotAfterNs,
        child_max_delegation_depth: 2,
        revocation_epoch: 1,
        nonce: 'del-nonce-002',
        issuer_signature: signDigestEd25519(
          widenedDigest,
          u.agent.principal,
          u.agent.kp.privateKeyHex
        ),
        revocation_frontier: u.frontier,
        eval_time_tx: NOW_TX,
        eval_time_ns: NOW_NS,
      })
    ).toThrowError(/E_PROTO_DELEGATION_VIOLATION/);
  });

  it('closes sessions cleanly and rejects expired or closed sessions', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      sessionTtlNs: 5_000_000_000,
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    // Expired eval_time_ns -> E_PROTO_SESSION_EXPIRED
    expect(() =>
      server.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: EU_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: NOW_NS + 10_000_000_000,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_SESSION_EXPIRED/);

    const closeReceipt = server.CloseSession({
      session_id: session.session_id,
      reason: 'work-complete',
      eval_time_ns: NOW_NS,
      cap_token: u.agentCapChain[1],
    });
    expect(closeReceipt.session_id).toBe(session.session_id);

    // Subsequent verb call -> E_PROTO_SESSION_NOT_FOUND
    expect(() =>
      server.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: EU_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_SESSION_NOT_FOUND/);
  });

  it('executes deterministic ExecuteQuery with S06 AgentSurfaceIR + CrossSurfaceParityProof and byte-identical digests', () => {
    const u = createTestUniverse();
    const store = createHypergraphStore();
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'claim:hero-offer',
          node_kind: 'ClaimNode',
          payload: {
            claim_text: 'Zero ambient headers required',
            polarity: 'SUPPORTS',
          },
        },
        {
          node_id: 'ev:spec-07',
          node_kind: 'EvidenceRecord',
          payload: { source: 'spec/07-native-agent-protocols.md' },
        },
      ],
      edges: [
        {
          edge_id: 'edge:claim-ev-1',
          edge_kind: 'EvidenceHyperEdge',
          participants: {
            claim: [{ node_id: 'claim:hero-offer', pinned_assertion_id: null }],
            evidence: [{ node_id: 'ev:spec-07', pinned_assertion_id: null }],
          },
          attributes: {},
        },
      ],
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      lattice_coord: EU_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-trunk-1',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });

    const server = createOcapProtocolServer({
      hypergraphStore: store,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    const queryReq = {
      session_id: session.session_id,
      branch_id: 'trunk',
      tx_time: 'LATEST' as const,
      valid_time_ns: NOW_NS,
      lattice_coord: EU_COORD,
      entity_ids: [],
      surface_route: '/offers/eu',
      include_parity_proof: true,
      eval_time_ns: NOW_NS,
      cap_token: u.agentCapChain[1],
      revocation_frontier: u.frontier,
    };

    const res1 = server.ExecuteQuery(queryReq);
    const res2 = server.ExecuteQuery(queryReq);

    expect(res1.agent_surfaces).toHaveLength(1);
    expect(res1.agent_surfaces[0].canonical_profile).toBe(OCAP_CODEC_PROFILE);
    expect(res1.parity_proofs).toHaveLength(1);
    expect(res1.parity_proofs[0].claim_bijection_verified).toBe(true);
    expect(res1.envelope.parity_proof_digest).not.toBeNull();
    expect(contentDigestEquals(res1.envelope.payload_digest, res2.envelope.payload_digest)).toBe(true);
    expect(contentDigestEquals(res1.envelope.response_digest, res2.envelope.response_digest)).toBe(true);
  });

  it('executes SimulateBranchAction inside SpeculativeBranch with zero trunk or FSM ledger mutation (INV-PROTO-004)', () => {
    const u = createTestUniverse();
    const store = createHypergraphStore();
    const fsm = createFsmEngine({ hypergraphStore: store });

    const fsmSpec: StatechartSpec = {
      machine_id: 'ocap-order-fsm',
      semver: '1.0.0',
      initial_state: 'DRAFT',
      max_rtc_microsteps: 10,
      states: [
        {
          state_id: 'DRAFT',
          kind: 'ATOMIC',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'PUBLISHED',
          kind: 'TERMINAL',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
      ],
      events: [{ event_type: 'PUBLISH', payload_schema_id: 'oc:schema:publish', is_internal: false }],
      guards: [
        {
          guard_id: 'g-always',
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
          transition_id: 'tr-publish',
          from_state: 'DRAFT',
          to_state: 'PUBLISHED',
          event_type: 'PUBLISH',
          guard_id: 'g-always',
          priority: 1,
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
      ],
    };
    const specReceipt = fsm.RegisterStateMachine({
      spec: fsmSpec,
      max_states_checked: 64,
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    const inst = fsm.InstantiateMachine({
      instance_id: 'inst-order-1',
      machine_id: 'ocap-order-fsm',
      spec_digest: specReceipt.spec_digest,
      subject_entity_id: 'order:1',
      subject_digest: ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'node',
        profile: 'OC-CANON-JSON-v1',
        value: { order: 1 },
      }),
      lattice_coord: EU_COORD,
      valid_window: { valid_from_ns: NOW_NS - 1000, valid_to_ns: null },
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });

    const trunkHeadBefore = store.getBranch('trunk')!.head_merkle_root;

    const server = createOcapProtocolServer({
      hypergraphStore: store,
      fsmEngine: fsm,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    const simRes = server.SimulateBranchAction({
      session_id: session.session_id,
      base_branch_id: 'trunk',
      target_branch_id: 'trunk',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
      lattice_coord: EU_COORD,
      proposed_nodes: [
        {
          node_id: 'offer:speculative-1',
          node_kind: 'ContentEntity',
          payload: { title: 'Speculative Offer' },
        },
      ],
      proposed_edges: [],
      fsm_transitions: [
        {
          instance_id: inst.instance_id,
          expected_seq_num: 0,
          event_type: 'PUBLISH',
          event_payload: {},
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: NOW_NS,
          cap_token: u.rootAdminToken,
        },
      ],
      compile_agent_surface: true,
      request_nonce: 'sim-001',
      eval_time_ns: NOW_NS,
      cap_token: u.agentCapChain[1],
      revocation_frontier: u.frontier,
    });

    expect(simRes.would_commit_cleanly).toBe(true);
    expect(simRes.predicted_conflicts).toEqual([]);
    expect(simRes.fsm_simulations).toHaveLength(1);
    expect(simRes.fsm_simulations[0].would_succeed).toBe(true);
    expect(simRes.fsm_simulations[0].predicted_to_config).toEqual(['PUBLISHED']);
    expect(simRes.simulated_surfaces).toHaveLength(1);
    expect(simRes.semantic_delta.added_nodes.some((n) => n.node_id === 'offer:speculative-1')).toBe(true);

    // Trunk & FSM ledger must remain completely untouched
    expect(contentDigestEquals(store.getBranch('trunk')!.head_merkle_root, trunkHeadBefore)).toBe(true);
    expect(
      fsm.GetInstanceState({
        instance_id: inst.instance_id,
        tx_time: 'LATEST',
        eval_time_ns: NOW_NS,
        cap_token: u.rootAdminToken,
      }).active_config
    ).toEqual(['DRAFT']);
  });

  it('enforces all four atomic gates on ExecuteAct and fails closed on mismatch, bad proof, FSM rejection, and ConflictBundle (INV-PROTO-005)', () => {
    const u = createTestUniverse();
    const store = createHypergraphStore();
    const fsm = createFsmEngine({ hypergraphStore: store });

    // Seed an entity on trunk at tx=1 so we can test merge conflict too
    const baseSeed = store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'entity:shared-banner',
          node_kind: 'ContentEntity',
          payload: { headline: 'v1' },
        },
      ],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      lattice_coord: EU_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-shared-1',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    const baseNodeId = baseSeed.assertion_ids[0];

    const fsmSpec: StatechartSpec = {
      machine_id: 'act-fsm',
      semver: '1.0.0',
      initial_state: 'PENDING',
      max_rtc_microsteps: 10,
      states: [
        {
          state_id: 'PENDING',
          kind: 'ATOMIC',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'COMMITTED',
          kind: 'TERMINAL',
          parent_id: null,
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
      ],
      events: [{ event_type: 'COMMIT', payload_schema_id: 'oc:schema:commit', is_internal: false }],
      guards: [
        {
          guard_id: 'g-eq',
          predicate_expr: { kind: 'CMP', op: 'EQ', left: { kind: 'SNAPSHOT_ATTR', path: 'approved' }, right: true },
          required_proofs: [],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null,
        },
      ],
      transitions: [
        {
          transition_id: 'tr-commit',
          from_state: 'PENDING',
          to_state: 'COMMITTED',
          event_type: 'COMMIT',
          guard_id: 'g-eq',
          priority: 1,
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
      ],
    };
    const specRec = fsm.RegisterStateMachine({
      spec: fsmSpec,
      max_states_checked: 64,
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    const inst = fsm.InstantiateMachine({
      instance_id: 'inst-act-1',
      machine_id: 'act-fsm',
      spec_digest: specRec.spec_digest,
      subject_entity_id: 'entity:shared-banner',
      subject_digest: baseNodeId,
      lattice_coord: EU_COORD,
      valid_window: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });

    const actProof = u.makeSignedReceipt({
      receiptId: 'rcpt-act-001',
      proofKind: 'STRUCTURAL_SCHEMA',
      artifactDigest: baseNodeId,
      predicateId: 'OC-PRED-ACT',
      proposerId: u.agent.principal.id,
    });

    const events: OcapProtocolEvent[] = [];
    const server = createOcapProtocolServer({
      hypergraphStore: store,
      fsmEngine: fsm,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      committedMerkleRoots: [actProof.merkle_root],
      trustedVerifiers: u.trustedVerifiers,
      onEvent: (e) => events.push(e),
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    // Fork branch A & B superseding the same LCA node differently -> CONFLICT_STRUCTURAL
    const brA = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      lattice_scope: EU_COORD,
      request_nonce: 'fork-a',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    const brB = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: NOW_NS - 10_000, valid_to_ns: null },
      lattice_scope: EU_COORD,
      request_nonce: 'fork-b',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    store.SupersedeAssertion({
      branch_id: brA.branch_id,
      target_assertion_id: baseNodeId,
      replacement_node: {
        node_id: 'entity:shared-banner',
        node_kind: 'ContentEntity',
        payload: { headline: 'v2-branch-a' },
      },
      reason_code: 'UPDATE_A',
      request_nonce: 'sup-a',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    store.SupersedeAssertion({
      branch_id: brB.branch_id,
      target_assertion_id: baseNodeId,
      replacement_node: {
        node_id: 'entity:shared-banner',
        node_kind: 'ContentEntity',
        payload: { headline: 'v2-branch-b' },
      },
      reason_code: 'UPDATE_B',
      request_nonce: 'sup-b',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });

    // Merge brA into trunk cleanly first
    store.ResolveAndMerge({
      source_branch_id: brA.branch_id,
      target_branch_id: 'trunk',
      merge_policy: 'STRICT_FAIL_ON_CONFLICT',
      resolution_attestations: [],
      request_nonce: 'merge-a-trunk',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });

    const currentTrunkHead = store.getBranch('trunk')!.head_merkle_root;

    // 1. Snapshot mismatch -> E_PROTO_SNAPSHOT_MISMATCH
    expect(() =>
      server.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: { alg: 'blake3-256', domain: 'branch', digest_hex: 'f'.repeat(64) },
        target_branch_id: 'trunk',
        source_branch_id: null,
        fsm_transitions: [],
        proof_receipts: [actProof],
        quorum_attestations: [],
        request_nonce: 'act-bad-snap',
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_SNAPSHOT_MISMATCH/);

    // 2. Invalid ProofReceipt -> E_PROTO_PROOF_VERIFICATION_FAILED
    expect(() =>
      server.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: currentTrunkHead,
        target_branch_id: 'trunk',
        source_branch_id: null,
        fsm_transitions: [],
        proof_receipts: [{ ...actProof, merkle_root: { ...actProof.merkle_root, digest_hex: 'e'.repeat(64) } }],
        quorum_attestations: [],
        request_nonce: 'act-bad-proof',
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_PROOF_VERIFICATION_FAILED/);

    // 3. FSM guard rejection -> E_PROTO_FSM_TRANSITION_REJECTED
    expect(() =>
      server.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: currentTrunkHead,
        target_branch_id: 'trunk',
        source_branch_id: null,
        fsm_transitions: [
          {
            instance_id: inst.instance_id,
            expected_seq_num: 0,
            event_type: 'COMMIT',
            event_payload: { approved: false },
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            eval_time_ns: NOW_NS,
            cap_token: u.rootAdminToken,
          },
        ],
        proof_receipts: [actProof],
        quorum_attestations: [],
        request_nonce: 'act-bad-fsm',
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_FSM_TRANSITION_REJECTED/);

    // 4. Conflicting branch merge (brB into trunk) -> E_PROTO_MERGE_CONFLICT_BLOCKED + zero FSM mutation!
    expect(() =>
      server.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: currentTrunkHead,
        target_branch_id: 'trunk',
        source_branch_id: brB.branch_id,
        fsm_transitions: [
          {
            instance_id: inst.instance_id,
            expected_seq_num: 0,
            event_type: 'COMMIT',
            event_payload: { approved: true },
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            eval_time_ns: NOW_NS,
            cap_token: u.rootAdminToken,
          },
        ],
        proof_receipts: [actProof],
        quorum_attestations: [],
        request_nonce: 'act-conflict',
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_MERGE_CONFLICT_BLOCKED/);

    // Verify FSM is still in PENDING (zero partial commit!) and OC-EVT-PROTO-ACT-REJECTED emitted
    expect(
      fsm.GetInstanceState({
        instance_id: inst.instance_id,
        tx_time: 'LATEST',
        eval_time_ns: NOW_NS,
        cap_token: u.rootAdminToken,
      }).active_config
    ).toEqual(['PENDING']);
    const rejectedEvents = events.filter((e) => e.event_id === 'OC-EVT-PROTO-ACT-REJECTED');
    expect(rejectedEvents).toHaveLength(4);
    expect(rejectedEvents[3].payload.conflict_bundle?.conflicts.length).toBeGreaterThan(0);

    // 5. Clean atomic ExecuteAct with clean branch brClean + valid FSM transition + valid ProofReceipt -> commits!
    const brClean = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: { valid_from_ns: NOW_NS, valid_to_ns: null },
      lattice_scope: EU_COORD,
      request_nonce: 'fork-clean',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });
    store.AppendAssertion({
      branch_id: brClean.branch_id,
      nodes: [
        {
          node_id: 'entity:new-clean',
          node_kind: 'ContentEntity',
          payload: { headline: 'clean-new' },
        },
      ],
      edges: [],
      valid_window: { valid_from_ns: NOW_NS, valid_to_ns: null },
      lattice_coord: EU_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-clean',
      eval_time_ns: NOW_NS,
      cap_token: u.rootAdminToken,
    });

    const actRes = server.ExecuteAct({
      session_id: session.session_id,
      expected_tx_snapshot_hash: currentTrunkHead,
      target_branch_id: 'trunk',
      source_branch_id: brClean.branch_id,
      fsm_transitions: [
        {
          instance_id: inst.instance_id,
          expected_seq_num: 0,
          event_type: 'COMMIT',
          event_payload: { approved: true },
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: NOW_NS,
          cap_token: u.rootAdminToken,
        },
      ],
      proof_receipts: [actProof],
      quorum_attestations: [],
      request_nonce: 'act-clean-commit',
      eval_time_ns: NOW_NS,
      cap_token: u.agentCapChain[1],
      revocation_frontier: u.frontier,
    });

    expect(actRes.merge_committed).toBe(true);
    expect(actRes.transition_receipts).toHaveLength(1);
    expect(actRes.transition_receipts[0].to_config).toEqual(['COMMITTED']);
    expect(actRes.envelope.verb).toBe('ACT');
    expect(events.some((e) => e.event_id === 'OC-EVT-PROTO-ACT-COMMITTED')).toBe(true);

    // 6. Idempotent replay of ExecuteAct with same request_nonce returns identical response
    const actResReplay = server.ExecuteAct({
      session_id: session.session_id,
      expected_tx_snapshot_hash: currentTrunkHead,
      target_branch_id: 'trunk',
      source_branch_id: brClean.branch_id,
      fsm_transitions: [
        {
          instance_id: inst.instance_id,
          expected_seq_num: 0,
          event_type: 'COMMIT',
          event_payload: { approved: true },
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: NOW_NS,
          cap_token: u.rootAdminToken,
        },
      ],
      proof_receipts: [actProof],
      quorum_attestations: [],
      request_nonce: 'act-clean-commit',
      eval_time_ns: NOW_NS,
      cap_token: u.agentCapChain[1],
      revocation_frontier: u.frontier,
    });
    expect(actResReplay).toEqual(actRes);
  });

  it('rejects stale RevocationFrontier on ExecuteQuery and action/lattice widening on DelegateSessionCapability', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    const staleFrontier = u.makeFrontier({
      issuedAtUtcMs: NOW_UTC_MS - 120_000,
      maxStalenessMs: 5_000,
    });
    expect(() =>
      server.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: EU_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: staleFrontier,
      })
    ).toThrowError(/E_PROTO_REVOCATION_STALE/);

    // Attempted lattice scope widening beyond session effective_lattice_scope -> E_PROTO_DELEGATION_VIOLATION
    const parentLeaf = u.agentCapChain[1];
    const childNotBeforeNs = (NOW_UTC_MS - 1_000) * 1_000_000;
    const childNotAfterNs = (NOW_UTC_MS + 60_000) * 1_000_000;
    const widenedLatticeDigest = computeDelegationTokenDigest({
      token_id: 'tok-delegate-widen-lattice',
      parent_token: parentLeaf,
      delegate_principal: u.delegate.principal,
      attenuated_actions: ['OC-CAP-PROTO-QUERY'],
      attenuated_lattice_scope: ALL_LATTICE_SCOPE,
      attenuated_resource_scope: S07_RESOURCE_SCOPE,
      child_not_before_tx: 10,
      child_not_after_tx: 1_000,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: 'del-nonce-widen-lattice',
    });

    expect(() =>
      server.DelegateSessionCapability({
        session_id: session.session_id,
        token_id: 'tok-delegate-widen-lattice',
        parent_chain: u.agentCapChain,
        delegate_principal: u.delegate.principal,
        attenuated_actions: ['OC-CAP-PROTO-QUERY'],
        attenuated_lattice_scope: ALL_LATTICE_SCOPE,
        attenuated_resource_scope: S07_RESOURCE_SCOPE,
        child_not_before_tx: 10,
        child_not_after_tx: 1_000,
        child_not_before_ns: childNotBeforeNs,
        child_not_after_ns: childNotAfterNs,
        child_max_delegation_depth: 1,
        revocation_epoch: 1,
        nonce: 'del-nonce-widen-lattice',
        issuer_signature: signDigestEd25519(
          widenedLatticeDigest,
          u.agent.principal,
          u.agent.kp.privateKeyHex
        ),
        revocation_frontier: u.frontier,
        eval_time_tx: NOW_TX,
        eval_time_ns: NOW_NS,
      })
    ).toThrowError(/E_PROTO_DELEGATION_VIOLATION/);
  });

  it('encodes/decodes OC-CANON-CBOR-v1 frames, preserves unknown additive fields, rejects ambient cookies, and dispatches over wire bytes', () => {
    const u = createTestUniverse();
    const server = createOcapProtocolServer({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
    });
    registerAndBindOcapTransport({ u, server });
    const session = server.NegotiateSession(makeSignedHandshake({ u }));

    // Ambient credential rejection (INV-PROTO-001)
    expect(() =>
      encodeOcapFrame({
        protocol_family: OCAP_PROTOCOL_FAMILY,
        version: { major: 1, minor: 0, patch: 0 },
        frame_id: 'frame-ambient-bad',
        operation: 'ExecuteQuery',
        payload: { cookies: 'session=secret' },
      })
    ).toThrowError(/E_PROTO_CAPABILITY_DENIED/);

    // Unknown additive field preservation across wire dispatch (INV-PROTO-007)
    const inboundReq: OcapWireRequestFrame & Record<string, unknown> = {
      protocol_family: OCAP_PROTOCOL_FAMILY,
      version: { major: 1, minor: 0, patch: 0 },
      frame_id: 'frame-query-001',
      operation: 'ExecuteQuery',
      payload: {
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: NOW_NS,
        lattice_coord: EU_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: NOW_NS,
        cap_token: u.agentCapChain[1],
        revocation_frontier: u.frontier,
      },
      x_trace_extension: { trace_id: 'tr-999' },
    };

    const reqBytes = encodeOcapFrame(inboundReq);
    const decodedReq = decodeOcapFrame(reqBytes);
    expect(decodedReq._preservedExtensions).toEqual({
      x_trace_extension: { trace_id: 'tr-999' },
    });

    const respBytes = server.dispatchOcapWireBytes(reqBytes);
    const decodedResp = decodeOcapFrame(respBytes) as OcapWireResponseFrame;
    expect(decodedResp.ok).toBe(true);
    expect(decodedResp.frame_id).toBe('frame-query-001');
    expect(decodedResp._preservedExtensions).toEqual({
      x_trace_extension: { trace_id: 'tr-999' },
    });
    const env = (decodedResp.payload as { envelope: { _preservedExtensions?: unknown } }).envelope;
    expect(env._preservedExtensions).toEqual({
      x_trace_extension: { trace_id: 'tr-999' },
    });

    // Multiplexed length-prefixed binary stream framing roundtrip
    const s1 = encodeOcapStreamFrame(inboundReq);
    const s2 = encodeOcapStreamFrame(decodedResp);
    const combined = new Uint8Array(s1.byteLength + s2.byteLength);
    combined.set(s1, 0);
    combined.set(s2, s1.byteLength);

    const streamFrames = decodeOcapStreamFrames(combined);
    expect(streamFrames).toHaveLength(2);
    expect(streamFrames[0].frame_id).toBe('frame-query-001');
    expect((streamFrames[1] as OcapWireResponseFrame).ok).toBe(true);
  });
});
