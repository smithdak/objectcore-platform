import { describe, expect, it } from 'vitest';
import {
  elideOcCtrProof003Defaults,
  type ExtensionManifest,
  type ProofBundle,
} from '@objectcore/decision-contracts';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry,
} from '@objectcore/extension-registry';
import {
  ContractError,
  type GuardAST,
  type LatticeCoord,
  type StatechartSpec,
  type ValidWindow,
} from '@objectcore/graph-contracts';
import {
  OC_CTR_PROTO_001_METADATA,
  OC_CTR_PROTO_002_METADATA,
  type ActVerbRequest,
  type ProtocolTransportSpec,
  type QueryVerbRequest,
  type SessionHandshakeRequest,
  type SimulateBranchActionRequest,
} from '@objectcore/protocol-contracts';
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
  createDefaultKernelIdentity,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifySignature,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeSessionHandshakeDigest,
  createDefaultMcpTransportSpec,
  createMcpProtocolAdapter,
  formatMcpSurfaceResourceUri,
  MCP_TOOL_DEFINITIONS,
  parseMcpSurfaceResourceUri,
  toCanonicalAst,
  type McpProtocolEvent,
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

const EU_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'EXACT_SET', values: ['acme'] },
  region: { mode: 'EXACT_SET', values: ['eu'] },
  locale: { mode: 'EXACT_SET', values: ['en-GB'] },
  channel: { mode: 'EXACT_SET', values: ['agent-mcp'] },
};

const EU_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'eu',
  locale: 'en-GB',
  channel: 'agent-mcp',
};

const US_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'us',
  locale: 'en-US',
  channel: 'agent-mcp',
};

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: EVAL_TIME_NS - 60_000_000_000,
  valid_to_ns: EVAL_TIME_NS + 3_600_000_000_000,
};

const ALL_PROTO_AND_EXT_CAPS = [
  'OC-CAP-PROTO-SESSION-OPEN',
  'OC-CAP-PROTO-SESSION-CLOSE',
  'OC-CAP-PROTO-DELEGATE',
  'OC-CAP-PROTO-TRANSPORT-REGISTER',
  'OC-CAP-PROTO-QUERY',
  'OC-CAP-PROTO-SIMULATE',
  'OC-CAP-PROTO-ACT',
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
  'OC-CAP-EXT-HOTSWAP',
  'OC-CAP-PROOF-READ',
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
  'OC-CAP-GRAPH-BRANCH-FORK',
  'OC-CAP-GRAPH-BRANCH-MERGE',
  'OC-CAP-FSM-SPEC-REGISTER',
  'OC-CAP-FSM-SPEC-READ',
  'OC-CAP-FSM-INSTANCE-CREATE',
  'OC-CAP-FSM-INSTANCE-READ',
  'OC-CAP-FSM-TRANSITION-EXECUTE',
  'OC-CAP-SURF-COMPILE',
  'OC-CAP-SURF-READ',
];

const TRUE_AST: GuardAST = { kind: 'CMP', op: 'EQ', left: 1, right: 1 };

function digestOf(domain: ContentDigest['domain'], value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(value),
  });
}

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  staleFrontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root: { principal: PrincipalId; kp: Ed25519Keypair };
  agent: { principal: PrincipalId; kp: Ed25519Keypair };
  subAgent: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  kernel: PrincipalId;
  rootAllToken: CapabilityToken;
  agentTokenChain: CapabilityToken[];
  makeRootToken: (
    actions: string[],
    scope?: LatticeScopeDescriptor,
    resourceScope?: ResourceScopeDescriptor
  ) => CapabilityToken;
  makeProofReceipt: (params: {
    proofKind: ProofKind;
    artifactDigest: ContentDigest;
    latticeScope?: LatticeScopeDescriptor;
    proposerId?: string;
  }) => { receipt: ProofReceipt; merkleRoot: ContentDigest };
  makeProofBundle: (params: {
    artifactDigest: ContentDigest;
    proofKinds: ProofKind[];
    coord?: LatticeCoord;
    latticeScope?: LatticeScopeDescriptor;
  }) => ProofBundle;
}

function makeTestUniverse(): TestUniverse {
  const rootKp = generateEd25519Keypair();
  const agentKp = generateEd25519Keypair();
  const subAgentKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const trustAnchor = digestOf('root-set', { universe: 's07-mcp-test', epoch: 1 });
  const kernelIdentity = createDefaultKernelIdentity(trustAnchor);

  const rootP: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: trustAnchor,
    kernel_measurement_digest: null,
  };

  const agentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:mcp-orchestrator-0001',
    key_id: 'agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: agentKp.publicKeyHex,
    trust_anchor_digest: trustAnchor,
    kernel_measurement_digest: null,
  };

  const subAgentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:mcp-specialist-0002',
    key_id: 'sub-agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: subAgentKp.publicKeyHex,
    trust_anchor_digest: trustAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:verifier-0001',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: trustAnchor,
    kernel_measurement_digest: digestOf('root-set', { role: 'verifier' }),
  };

  const compilerP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:compiler-0001',
    key_id: 'compiler-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: compilerKp.publicKeyHex,
    trust_anchor_digest: trustAnchor,
    kernel_measurement_digest: digestOf('root-set', { role: 'compiler' }),
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: trustAnchor,
    active_principals: [rootP],
    epoch: 1,
  };

  const revokedMerkleRoot = computeRevocationMerkleRoot([]);
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 300_000,
    revoked_token_merkle_root: revokedMerkleRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
  };
  const frontierDigest = digestOf('revocation', frontierBody);
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signer_principal: rootP,
    signature: signDigestEd25519(frontierDigest, rootP, rootKp.privateKeyPem),
  };

  const staleFrontierBody = {
    frontier_epoch: 0,
    issued_at_tx: 0,
    issued_at_utc_ms: NOW_UTC_MS - 1_000_000,
    max_staleness_ms: 300_000,
    revoked_token_merkle_root: revokedMerkleRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
  };
  const staleDigest = digestOf('revocation', staleFrontierBody);
  const staleFrontier: RevocationFrontier = {
    ...staleFrontierBody,
    frontier_digest: staleDigest,
    signer_principal: rootP,
    signature: signDigestEd25519(staleDigest, rootP, rootKp.privateKeyPem),
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: digestOf('root-set', { verifiers: [verifierP.id] }),
    verifiers_by_kind: {
      STRUCTURAL_SCHEMA: [verifierP],
      DESIGN_A11Y: [verifierP],
      CLAIM_EVIDENCE: [verifierP],
      PARITY_CERT: [verifierP],
    },
  };

  let seq = 1;
  const makeRootToken = (
    actions: string[],
    scope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE,
    resourceScope: ResourceScopeDescriptor = {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'HIGH',
    }
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok-mcp-root-${seq++}`,
      issuer: rootP,
      subject: rootP,
      actions,
      lattice_scope: scope,
      resource_scope: resourceScope,
      not_before_tx: 0,
      not_after_tx: 10_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      max_delegation_depth: 4,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-root-${seq}`,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, rootP, rootKp.privateKeyPem),
    };
  };

  const rootAllToken = makeRootToken(ALL_PROTO_AND_EXT_CAPS);

  const agentTokenBody: CapabilityTokenBody = {
    token_id: `tok-mcp-agent-${seq++}`,
    issuer: rootP,
    subject: agentP,
    actions: [...ALL_PROTO_AND_EXT_CAPS],
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'MEDIUM',
    },
    not_before_tx: 0,
    not_after_tx: 5_000,
    not_before_utc_ms: NOW_UTC_MS - 60_000,
    not_after_utc_ms: NOW_UTC_MS + 1_800_000,
    max_delegation_depth: 3,
    parent_token_hash: rootAllToken.token_digest,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: 'nonce-agent-1',
  };
  const agentTokenDigest = computeCapabilityTokenDigest(agentTokenBody);
  const agentToken: CapabilityToken = {
    ...agentTokenBody,
    token_digest: agentTokenDigest,
    signature: signDigestEd25519(agentTokenDigest, rootP, rootKp.privateKeyPem),
  };

  let receiptSeq = 1;
  const makeProofReceipt = (params: {
    proofKind: ProofKind;
    artifactDigest: ContentDigest;
    latticeScope?: LatticeScopeDescriptor;
    proposerId?: string;
  }): { receipt: ProofReceipt; merkleRoot: ContentDigest } => {
    const receiptBody = {
      receipt_id: `rcpt-mcp-${receiptSeq++}`,
      proof_kind: params.proofKind,
      artifact_digest: params.artifactDigest,
      predicate_id: `OC-PROOF-${params.proofKind}`,
      lattice_scope: params.latticeScope ?? ALL_LATTICE_SCOPE,
      verifier_principal: verifierP,
      proposer_principal_id: params.proposerId ?? agentP.id,
      issued_at_tx: 0,
      valid_until_tx: NOW_TX + 1000,
      issued_at_utc_ms: NOW_UTC_MS - 60_000,
      valid_until_utc_ms: NOW_UTC_MS + 3_600_000,
      counterexample_digest: null,
    };
    const receiptDigest = computeProofReceiptDigest(
      receiptBody as Omit<
        ProofReceipt,
        'receipt_digest' | 'merkle_leaf_index' | 'merkle_inclusion_path' | 'merkle_root' | 'signature'
      >
    );
    const merkleProof = buildMerkleProof([receiptDigest], 0, 'blake3-256');
    const receipt: ProofReceipt = {
      ...receiptBody,
      receipt_digest: receiptDigest,
      merkle_leaf_index: merkleProof.leafIndex,
      merkle_inclusion_path: merkleProof.steps,
      merkle_root: merkleProof.root,
      signature: signDigestEd25519(
        receiptDigest,
        verifierP,
        verifierKp.privateKeyPem
      ),
    };
    return { receipt, merkleRoot: merkleProof.root };
  };

  const makeProofBundle = (params: {
    artifactDigest: ContentDigest;
    proofKinds: ProofKind[];
    coord?: LatticeCoord;
    latticeScope?: LatticeScopeDescriptor;
  }): ProofBundle => {
    const receipts = params.proofKinds.map(
      (pk) =>
        makeProofReceipt({
          proofKind: pk,
          artifactDigest: params.artifactDigest,
          latticeScope: params.latticeScope,
        }).receipt
    );
    const sorted = [...receipts].sort((a, b) => {
      if (a.proof_kind !== b.proof_kind) {
        return a.proof_kind < b.proof_kind ? -1 : 1;
      }
      return a.receipt_id < b.receipt_id ? -1 : a.receipt_id > b.receipt_id ? 1 : 0;
    });
    const merkle_root = computeMerkleRoot(
      sorted.map((r) => r.receipt_digest),
      'blake3-256'
    );
    const receiptsWithRoot = sorted.map((r, idx) => {
      const mp = buildMerkleProof(
        sorted.map((x) => x.receipt_digest),
        idx,
        'blake3-256'
      );
      return {
        ...r,
        merkle_leaf_index: mp.leafIndex,
        merkle_inclusion_path: mp.steps,
        merkle_root,
      };
    });

    const bundleBase = {
      bundle_id: `bundle-${params.artifactDigest.digest_hex.slice(0, 12)}`,
      target_artifact_digest: params.artifactDigest,
      target_coord: params.coord ?? {
        brand: '*',
        region: '*',
        locale: '*',
        channel: '*',
      },
      tx_commit_hash: {
        alg: 'blake3-256' as const,
        domain: 'branch' as const,
        digest_hex: '0'.repeat(64),
      },
      compiled_at_tx: NOW_TX,
      receipts: receiptsWithRoot,
      merkle_root,
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiler_principal: compilerP,
    };
    const elided = elideOcCtrProof003Defaults('ProofBundle', bundleBase);
    const bundle_digest = digestOf('proof-leaf', elided);
    return {
      ...bundleBase,
      bundle_digest,
      compiler_signature: signDigestEd25519(
        bundle_digest,
        compilerP,
        compilerKp.privateKeyPem
      ),
    };
  };

  return {
    rootKeySet,
    frontier,
    staleFrontier,
    trustedVerifiers,
    root: { principal: rootP, kp: rootKp },
    agent: { principal: agentP, kp: agentKp },
    subAgent: { principal: subAgentP, kp: subAgentKp },
    verifier: { principal: verifierP, kp: verifierKp },
    compiler: { principal: compilerP, kp: compilerKp },
    kernel: kernelIdentity.principal,
    rootAllToken,
    agentTokenChain: [rootAllToken, agentToken],
    makeRootToken,
    makeProofReceipt,
    makeProofBundle,
  };
}

function registerAndBindMcpTransport(params: {
  u: TestUniverse;
  adapter: ReturnType<typeof createMcpProtocolAdapter>;
  transportId?: string;
  semver?: { major: number; minor: number; patch: number };
  supportedCapVec?: readonly string[];
}): {
  spec: ProtocolTransportSpec;
  manifest: ExtensionManifest;
} {
  const { u, adapter } = params;
  const transportId = params.transportId ?? 'oc-transport-mcp-jsonrpc-v1';
  const semver = params.semver ?? { major: 1, minor: 2, patch: 0 };
  const semverStr = `${semver.major}.${semver.minor}.${semver.patch}`;
  const artifactDigest = digestOf('ir-bundle', { transportId, semverStr });

  const manifestBase: Omit<
    ExtensionManifest,
    'manifest_digest' | 'author_signature'
  > = {
    extension_id: transportId,
    family: 'OC-REG-PROTOCOL-TRANSPORT',
    target_layer: 3,
    target_ring: 'L3-adapter-ring',
    semver: semverStr,
    host_contract_id: 'OC-CTR-PROTO-001',
    min_host_contract_semver: '1.0.0',
    additive_only_verified: true,
    unknown_preservation: true,
    codec_descriptor: null,
    declared_capabilities: [
      ...(params.supportedCapVec ?? [
        'OC-CAP-PROTO-SESSION-OPEN',
        'OC-CAP-PROTO-SESSION-CLOSE',
        'OC-CAP-PROTO-DELEGATE',
        'OC-CAP-PROTO-QUERY',
        'OC-CAP-PROTO-SIMULATE',
        'OC-CAP-PROTO-ACT',
      ]),
    ],
    lattice_scope: ALL_LATTICE_SCOPE,
    artifact_digest: artifactDigest,
    author_principal: u.agent.principal,
  };
  const manifest_digest = computeExtensionManifestDigest(manifestBase);
  const manifest: ExtensionManifest = {
    ...manifestBase,
    manifest_digest,
    author_signature: signDigestEd25519(
      manifest_digest,
      u.agent.principal,
      u.agent.kp.privateKeyPem
    ),
  };

  const proofBundle = u.makeProofBundle({
    artifactDigest,
    proofKinds: ['STRUCTURAL_SCHEMA'],
  });

  const regReceipt = adapter.getExtensionRegistry().RegisterExtension({
    manifest,
    proof_bundle: proofBundle,
    required_proof_kinds: ['STRUCTURAL_SCHEMA'],
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token_chain: u.agentTokenChain,
  });

  const spec = createDefaultMcpTransportSpec({
    transportId,
    semver,
    supportedCapVec: params.supportedCapVec,
    manifestDigest: manifest.manifest_digest,
    authorPrincipal: u.agent.principal,
    authorPrivateKey: u.agent.kp.privateKeyPem,
  });

  adapter.BindProtocolTransport({
    spec,
    registration_receipt: regReceipt,
    now_tx: NOW_TX,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    cap_token: u.agentTokenChain[1]!,
    cap_token_chain: u.agentTokenChain,
    eval_time_ns: EVAL_TIME_NS,
  });

  return { spec, manifest };
}

function makeSignedHandshake(params: {
  u: TestUniverse;
  transportId?: string;
  clientVersion?: { major: number; minor: number; patch: number };
  clientCapVec?: string[];
  requestedLatticeScope?: LatticeScopeDescriptor;
  frontier?: RevocationFrontier;
  capTokenChain?: CapabilityToken[];
  nonce?: string;
  evalTimeTx?: number;
  evalTimeNs?: number;
}): SessionHandshakeRequest {
  const { u } = params;
  const reqBase: Omit<SessionHandshakeRequest, 'client_signature'> = {
    protocol_family: 'MCP',
    transport_id: params.transportId ?? 'oc-transport-mcp-jsonrpc-v1',
    client_principal: u.agent.principal,
    cap_token_chain: params.capTokenChain ?? u.agentTokenChain,
    revocation_frontier: params.frontier ?? u.frontier,
    requested_lattice_scope: params.requestedLatticeScope ?? EU_LATTICE_SCOPE,
    requested_resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: ['S07'] },
      node_prefixes: ['/subsystems/s07'],
      max_blast_radius_tier: 'LOW',
    },
    client_version: params.clientVersion ?? { major: 1, minor: 5, patch: 0 },
    client_cap_vec: params.clientCapVec ?? [
      'OC-CAP-PROTO-SESSION-OPEN',
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SIMULATE',
      'OC-CAP-PROTO-ACT',
      'OC-CAP-PROTO-DELEGATE',
      'OC-CAP-PROTO-SESSION-CLOSE',
    ],
    nonce: params.nonce ?? 'hs-nonce-1',
    eval_time_tx: params.evalTimeTx ?? NOW_TX,
    eval_time_ns: params.evalTimeNs ?? EVAL_TIME_NS,
  };
  const digest = computeSessionHandshakeDigest(reqBase);
  return {
    ...reqBase,
    client_signature: signDigestEd25519(
      digest,
      u.agent.principal,
      u.agent.kp.privateKeyPem
    ),
  };
}

describe('@objectcore/agent-mcp (S07 MCP Protocol Adapter)', () => {
  it('exposes contract metadata for OC-CTR-PROTO-001 and OC-CTR-PROTO-002', () => {
    expect(OC_CTR_PROTO_001_METADATA.contract_id).toBe('OC-CTR-PROTO-001');
    expect(OC_CTR_PROTO_002_METADATA.contract_id).toBe('OC-CTR-PROTO-002');
    expect(MCP_TOOL_DEFINITIONS.map((t) => t.name)).toEqual([
      'oc.query',
      'oc.simulate_branch_action',
      'oc.act',
    ]);
  });

  it('binds MCP ProtocolTransportSpec via S14 ResolveActiveExtension and rejects tampered signatures', () => {
    const u = makeTestUniverse();
    const events: McpProtocolEvent[] = [];
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      onEvent: (e) => events.push(e),
    });

    const { spec } = registerAndBindMcpTransport({ u, adapter });
    const bound = adapter.getBoundTransport(spec.transport_id);
    expect(bound?.active_epoch).toBe(1);
    expect(events.some((e) => e.event_id === 'OC-EVT-PROTO-TRANSPORT-BOUND')).toBe(
      true
    );

    // Tampered author_signature must fail closed with E_PROTO_SIGNATURE_INVALID
    expect(() =>
      adapter.BindProtocolTransport({
        spec: {
          ...spec,
          author_signature: {
            ...spec.author_signature,
            signature_hex: '0'.repeat(128),
          },
        },
        registration_receipt: {
          extension_id: spec.transport_id,
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          semver: '1.2.0',
          epoch_id: 1,
          manifest_digest: spec.manifest_digest,
          proof_bundle_digest: spec.manifest_digest,
          registered_at_tx: NOW_TX,
        },
        now_tx: NOW_TX,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token: u.agentTokenChain[1]!,
        cap_token_chain: u.agentTokenChain,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).toThrowError(/E_PROTO_SIGNATURE_INVALID/);
  });

  it('negotiates MCP session via JSON-RPC initialize with algebraic version meet & server signature', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      serverVersion: { major: 1, minor: 2, patch: 0 },
      serverPrincipal: u.compiler.principal,
      serverPrivateKey: u.compiler.kp.privateKeyPem,
    });
    registerAndBindMcpTransport({
      u,
      adapter,
      semver: { major: 1, minor: 2, patch: 0 },
      supportedCapVec: [
        'OC-CAP-PROTO-SESSION-OPEN',
        'OC-CAP-PROTO-QUERY',
        'OC-CAP-PROTO-SIMULATE',
      ],
    });

    const handshake = makeSignedHandshake({
      u,
      clientVersion: { major: 1, minor: 5, patch: 9 },
      clientCapVec: [
        'OC-CAP-PROTO-SESSION-OPEN',
        'OC-CAP-PROTO-QUERY',
        'OC-CAP-PROTO-ACT', // not supported by transport -> pruned by meet
      ],
    });

    const rpcRes = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: handshake as unknown as Record<string, unknown>,
    });

    expect(rpcRes).not.toBeNull();
    expect('result' in rpcRes!).toBe(true);
    const result = (rpcRes as { result: { session: ReturnType<typeof adapter.NegotiateSession> } })
      .result;
    const session = result.session;

    // Algebraic meet: minor = min(5, 2) = 2; effective_cap_vec = intersection
    expect(session.negotiated_version).toEqual({ major: 1, minor: 2, patch: 0 });
    expect(session.effective_cap_vec).toEqual([
      'OC-CAP-PROTO-QUERY',
      'OC-CAP-PROTO-SESSION-OPEN',
    ]);
    expect(session.protocol_family).toBe('MCP');
    expect(session.epoch_id).toBe(1);

    const sigCheck = VerifySignature({
      digest: session.server_proof_digest,
      signature: session.server_signature,
      signer: u.compiler.principal,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_utc_ms: NOW_UTC_MS,
    });
    expect(sigCheck.valid).toBe(true);
  });

  it('rejects incompatible major version, stale revocation frontier, and bad handshake signature', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      serverPrincipal: u.compiler.principal,
      serverPrivateKey: u.compiler.kp.privateKeyPem,
    });
    registerAndBindMcpTransport({ u, adapter });

    // 1. Incompatible major version
    const badVersion = makeSignedHandshake({
      u,
      clientVersion: { major: 2, minor: 0, patch: 0 },
    });
    expect(() => adapter.NegotiateSession(badVersion)).toThrowError(
      /E_PROTO_VERSION_INCOMPATIBLE/
    );

    // 2. Stale revocation frontier
    const staleHs = makeSignedHandshake({
      u,
      frontier: u.staleFrontier,
    });
    expect(() => adapter.NegotiateSession(staleHs)).toThrowError(
      /E_PROTO_REVOCATION_STALE/
    );

    // 3. Invalid client signature
    const badSig = makeSignedHandshake({ u });
    badSig.client_signature.signature_hex = 'f'.repeat(128);
    expect(() => adapter.NegotiateSession(badSig)).toThrowError(
      /E_PROTO_SIGNATURE_INVALID/
    );

    // 4. Valid handshake verifies server_signature with explicit serverPrincipal
    const goodHs = makeSignedHandshake({ u });
    const sessionRes = adapter.NegotiateSession(goodHs);
    const verified = VerifySignature({
      digest: sessionRes.server_proof_digest,
      signature: sessionRes.server_signature,
      signer: u.compiler.principal,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_utc_ms: NOW_UTC_MS,
    });
    expect(verified.valid).toBe(true);
  });

  it('supports MCP tools/list attenuation & DelegateSessionCapability monotonic narrowing', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      resolveTokenChain: (tok) =>
        tok.parent_token_hash ? u.agentTokenChain : [tok],
    });
    registerAndBindMcpTransport({ u, adapter });

    const session = adapter.NegotiateSession(makeSignedHandshake({ u }));

    // Full session sees all 3 MCP tools
    const allTools = adapter.listTools({ session_id: session.session_id });
    expect(allTools.map((t) => t.name)).toEqual([
      'oc.query',
      'oc.simulate_branch_action',
      'oc.act',
    ]);

    // Attenuate capability down to read-only OC-CAP-PROTO-QUERY on EU scope
    const childNotBeforeNs = (NOW_UTC_MS - 30_000) * 1_000_000;
    const childNotAfterNs = (NOW_UTC_MS + 600_000) * 1_000_000;
    const childNotBeforeMs = Math.floor(childNotBeforeNs / 1_000_000);
    const childNotAfterMs = Math.floor(childNotAfterNs / 1_000_000);

    const attenuatedResourceScope: ResourceScopeDescriptor = {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: ['S07'] },
      node_prefixes: ['/subsystems/s07'],
      max_blast_radius_tier: 'LOW',
    };

    const childBody: CapabilityTokenBody = {
      token_id: 'tok-mcp-sub-query-only',
      issuer: u.agent.principal,
      subject: u.subAgent.principal,
      actions: ['OC-CAP-PROTO-QUERY'],
      lattice_scope: EU_LATTICE_SCOPE,
      resource_scope: attenuatedResourceScope,
      not_before_tx: 0,
      not_after_tx: 4_000,
      not_before_utc_ms: childNotBeforeMs,
      not_after_utc_ms: childNotAfterMs,
      max_delegation_depth: 1,
      parent_token_hash: u.agentTokenChain[1]!.token_digest,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: 'sub-delegate-nonce-1',
    };
    const childDigest = computeCapabilityTokenDigest(childBody);
    const issuerSig = signDigestEd25519(
      childDigest,
      u.agent.principal,
      u.agent.kp.privateKeyPem
    );

    const childToken = adapter.DelegateSessionCapability({
      session_id: session.session_id,
      token_id: childBody.token_id,
      parent_chain: u.agentTokenChain,
      delegate_principal: u.subAgent.principal,
      attenuated_actions: ['OC-CAP-PROTO-QUERY'],
      attenuated_lattice_scope: EU_LATTICE_SCOPE,
      attenuated_resource_scope: attenuatedResourceScope,
      child_not_before_tx: 0,
      child_not_after_tx: 4_000,
      child_not_before_ns: childNotBeforeNs,
      child_not_after_ns: childNotAfterNs,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: childBody.nonce,
      issuer_signature: issuerSig,
      revocation_frontier: u.frontier,
      eval_time_tx: NOW_TX,
      eval_time_ns: EVAL_TIME_NS,
    });

    expect(childToken.token_digest).toEqual(childDigest);

    // Attenuated token only lists `oc.query` in MCP tools/list!
    const attenuatedTools = adapter.listTools({
      session_id: session.session_id,
      cap_token: childToken,
    });
    expect(attenuatedTools.map((t) => t.name)).toEqual(['oc.query']);

    // Invocation of oc.query with attenuated child token succeeds
    const queryRpc = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 'q-1',
      method: 'tools/call',
      params: {
        name: 'oc.query',
        arguments: {
          session_id: session.session_id,
          branch_id: 'trunk',
          tx_time: 'LATEST',
          valid_time_ns: EVAL_TIME_NS,
          lattice_coord: EU_COORD,
          entity_ids: [],
          surface_route: '/eu/home',
          include_parity_proof: false,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: childToken,
          revocation_frontier: u.frontier,
        } satisfies QueryVerbRequest,
      },
    });
    expect('result' in queryRpc!).toBe(true);

    // Invocation of oc.act with read-only child token is rejected with E_PROTO_CAPABILITY_DENIED
    const actRpc = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 'act-denied',
      method: 'tools/call',
      params: {
        name: 'oc.act',
        arguments: {
          session_id: session.session_id,
          expected_tx_snapshot_hash: session.pinned_tx_snapshot,
          target_branch_id: 'trunk',
          source_branch_id: null,
          fsm_transitions: [],
          proof_receipts: [],
          quorum_attestations: [],
          request_nonce: 'act-denied-1',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: childToken,
          revocation_frontier: u.frontier,
        } satisfies ActVerbRequest,
      },
    });
    expect('error' in actRpc!).toBe(true);
    expect(
      (actRpc as unknown as { error: { data: { code: string } } }).error.data.code
    ).toBe('E_PROTO_CAPABILITY_DENIED');

    // Scope widening attempt fails with E_PROTO_DELEGATION_VIOLATION
    expect(() =>
      adapter.DelegateSessionCapability({
        session_id: session.session_id,
        token_id: 'tok-widen',
        parent_chain: u.agentTokenChain,
        delegate_principal: u.subAgent.principal,
        attenuated_actions: ['OC-CAP-PROTO-QUERY'],
        attenuated_lattice_scope: ALL_LATTICE_SCOPE, // widens session EU_LATTICE_SCOPE!
        attenuated_resource_scope: attenuatedResourceScope,
        child_not_before_tx: 0,
        child_not_after_tx: 4_000,
        child_not_before_ns: childNotBeforeNs,
        child_not_after_ns: childNotAfterNs,
        child_max_delegation_depth: 1,
        revocation_epoch: 1,
        nonce: 'widen-nonce',
        issuer_signature: issuerSig,
        revocation_frontier: u.frontier,
        eval_time_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
      })
    ).toThrowError(/E_PROTO_DELEGATION_VIOLATION/);
  });

  it('serves deterministic ExecuteQuery with AgentSurfaceIR, CrossSurfaceParityProof, _preservedExtensions, and MCP oc://surface/... resources', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      resolveTokenChain: (tok) =>
        tok.parent_token_hash ? u.agentTokenChain : [tok],
    });
    registerAndBindMcpTransport({ u, adapter });

    // Seed hypergraph trunk with ClaimNode + EvidenceRecord + HeroContent
    const store = adapter.getHypergraphStore();
    store.AppendAssertion({
      branch_id: 'trunk',
      nodes: [
        {
          node_id: 'claim-eu-gdpr',
          node_kind: 'ClaimNode',
          payload: {
            statement: 'EU data residency enforced',
            polarity: 'POSITIVE',
          },
          supersedes_assertion: null,
        },
        {
          node_id: 'ev-eu-audit',
          node_kind: 'EvidenceRecord',
          payload: {
            source_uri: 'oc://evidence/eu-audit-2026',
            summary: 'Signed audit attestation',
          },
          supersedes_assertion: null,
        },
      ],
      edges: [
        {
          edge_id: 'edge-claim-ev-1',
          edge_kind: 'ClaimSupports',
          participants: {
            claim: [{ node_id: 'claim-eu-gdpr', pinned_assertion_id: null }],
            evidence: [{ node_id: 'ev-eu-audit', pinned_assertion_id: null }],
          },
          attributes: { weight: 100 },
          supersedes_assertion: null,
        },
      ],
      valid_window: VALID_WINDOW,
      lattice_coord: EU_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'seed-eu-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });

    const session = adapter.NegotiateSession(makeSignedHandshake({ u }));

    const queryInput: QueryVerbRequest & { custom_trace_tag?: string } = {
      session_id: session.session_id,
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: EU_COORD,
      entity_ids: ['claim-eu-gdpr', 'ev-eu-audit'],
      surface_route: '/eu/compliance',
      include_parity_proof: true,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: session.session_cap_token,
      revocation_frontier: u.frontier,
      custom_trace_tag: 'mcp-v2-additive',
    };

    const res1 = adapter.ExecuteQuery(queryInput);
    const res2 = adapter.ExecuteQuery(queryInput);

    // Byte-identical deterministic digests (INV-PROTO-003)
    expect(res1.envelope.payload_digest).toEqual(res2.envelope.payload_digest);
    expect(res1.envelope.response_digest).toEqual(res2.envelope.response_digest);
    expect(res1.envelope._preservedExtensions).toEqual({
      custom_trace_tag: 'mcp-v2-additive',
    });

    expect(res1.agent_surfaces).toHaveLength(1);
    expect(res1.agent_surfaces[0]!.canonical_entities.length).toBe(2);
    expect(res1.parity_proofs).toHaveLength(1);
    expect(res1.parity_proofs[0]!.claim_bijection_verified).toBe(true);
    expect(res1.parity_proofs[0]!.affordance_bijection_verified).toBe(true);
    expect(res1.parity_proofs[0]!.policy_parity_verified).toBe(true);
    expect(res1.envelope.parity_proof_digest).toEqual(
      res1.parity_proofs[0]!.proof_digest
    );

    // MCP resources/list and resources/read via JSON-RPC 2.0
    const listResRpc = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 'res-list',
      method: 'resources/list',
      params: {
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        lattice_coord: EU_COORD,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      },
    });
    expect('result' in listResRpc!).toBe(true);
    const listed = (listResRpc as { result: { resources: Array<{ uri: string; name: string }> } })
      .result.resources;
    expect(listed.length).toBe(2);

    const claimResource = listed.find((r) => r.name === 'claim-eu-gdpr')!;
    const expectedUri = formatMcpSurfaceResourceUri(
      res1.agent_surfaces[0]!.tx_commit_hash,
      EU_COORD,
      'claim-eu-gdpr'
    );
    expect(claimResource.uri).toBe(expectedUri);

    const parsedUri = parseMcpSurfaceResourceUri(claimResource.uri);
    expect(parsedUri.coord).toEqual(EU_COORD);
    expect(parsedUri.entityId).toBe('claim-eu-gdpr');

    const readResRpc = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 'res-read',
      method: 'resources/read',
      params: {
        uri: claimResource.uri,
        session_id: session.session_id,
        branch_id: 'trunk',
        valid_time_ns: EVAL_TIME_NS,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      },
    });
    expect('result' in readResRpc!).toBe(true);
    const readContent = (
      readResRpc as {
        result: {
          contents: Array<{ uri: string; text: string }>;
          structuredContent: ReturnType<typeof adapter.ExecuteQuery>;
        };
      }
    ).result;
    expect(readContent.contents[0]!.uri).toBe(claimResource.uri);
    expect(
      readContent.structuredContent.agent_surfaces[0]!.canonical_entities.map(
        (e) => e.node_id
      )
    ).toEqual(['claim-eu-gdpr']);
  });

  it('executes SimulateBranchAction in isolated CoW SpeculativeBranch with zero trunk mutation (INV-PROTO-004)', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      resolveTokenChain: (tok) =>
        tok.parent_token_hash ? u.agentTokenChain : [tok],
    });
    registerAndBindMcpTransport({ u, adapter });

    const store = adapter.getHypergraphStore();
    const fsm = adapter.getFsmEngine();

    // Register & instantiate a simple state machine
    const spec: StatechartSpec = {
      machine_id: 'OC-FSM-ORDER-APPROVAL',
      semver: '1.0.0',
      initial_state: 'draft',
      max_rtc_microsteps: 4,
      states: [
        {
          state_id: 'root',
          kind: 'COMPOSITE',
          parent_id: null,
          region_id: null,
          initial_child_id: 'draft',
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'draft',
          kind: 'ATOMIC',
          parent_id: 'root',
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'approved',
          kind: 'TERMINAL',
          parent_id: 'root',
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
      ],
      events: [
        {
          event_type: 'APPROVE',
          payload_schema_id: 'oc:schema:approve:v1',
          is_internal: false,
        },
      ],
      transitions: [
        {
          transition_id: 't-approve',
          from_state: 'draft',
          to_state: 'approved',
          event_type: 'APPROVE',
          guard_id: 'guard-always-true',
          priority: 1,
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
      ],
      guards: [
        {
          guard_id: 'guard-always-true',
          predicate_expr: TRUE_AST,
          required_proofs: [],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null,
        },
      ],
    };

    const regSpec = fsm.RegisterStateMachine({
      spec,
      max_states_checked: 64,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });
    fsm.InstantiateMachine({
      machine_id: 'OC-FSM-ORDER-APPROVAL',
      spec_digest: regSpec.spec_digest,
      instance_id: 'inst-order-1',
      subject_entity_id: 'order-1',
      subject_digest: digestOf('node', { id: 'order-1' }),
      lattice_coord: EU_COORD,
      valid_window: VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });

    const trunkHeadBefore = store.getBranch('trunk')!.head_merkle_root;
    const session = adapter.NegotiateSession(makeSignedHandshake({ u }));

    const simReq: SimulateBranchActionRequest = {
      session_id: session.session_id,
      base_branch_id: 'trunk',
      target_branch_id: 'trunk',
      valid_window_scope: VALID_WINDOW,
      lattice_coord: EU_COORD,
      proposed_nodes: [
        {
          node_id: 'order-1',
          node_kind: 'OrderEntity',
          payload: { status: 'approved', total_eur: 250 },
          supersedes_assertion: null,
        },
      ],
      proposed_edges: [],
      fsm_transitions: [
        {
          instance_id: 'inst-order-1',
          expected_seq_num: 0,
          event_type: 'APPROVE',
          event_payload: { approved_by: 'agent' },
          proof_receipts: [],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          eval_time_ns: EVAL_TIME_NS,
          cap_token: u.agentTokenChain[1]!,
        },
      ],
      compile_agent_surface: true,
      request_nonce: 'sim-order-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: session.session_cap_token,
      revocation_frontier: u.frontier,
    };

    const simRes = adapter.SimulateBranchAction(simReq);
    expect(simRes.would_commit_cleanly).toBe(true);
    expect(simRes.predicted_conflicts).toEqual([]);
    expect(simRes.semantic_delta.added_nodes.length).toBe(1);
    expect(simRes.fsm_simulations[0]!.would_succeed).toBe(true);
    expect(simRes.fsm_simulations[0]!.predicted_to_config).toEqual([
      'approved',
      'root',
    ]);
    expect(simRes.simulated_surfaces.length).toBe(1);
    expect(simRes.envelope.verb).toBe('SIMULATE_BRANCH_ACTION');

    // Trunk & FSM instance MUST remain byte-for-byte untouched!
    expect(store.getBranch('trunk')!.head_merkle_root).toEqual(trunkHeadBefore);
    expect(
      fsm.GetInstanceState({
        instance_id: 'inst-order-1',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.agentTokenChain[1]!,
      }).active_config
    ).toEqual(['draft', 'root']);

    // Verify trunk does not contain proposed node 'order-1'
    const trunkQuery = store.QueryAt({
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: EU_COORD,
      pattern: { entity_ids: ['order-1'], include_inherited_lattice: false },
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });
    expect(trunkQuery.nodes).toEqual([]);
  });

  it('commits ExecuteAct atomically when all 4 gates pass and fails closed on snapshot/proof/FSM/conflict gates (INV-PROTO-005)', () => {
    const u = makeTestUniverse();
    const merkleRoots: ContentDigest[] = [];
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      getCommittedMerkleRoots: () => merkleRoots,
      resolveTokenChain: (tok) =>
        tok.parent_token_hash ? u.agentTokenChain : [tok],
    });
    registerAndBindMcpTransport({ u, adapter });

    const store = adapter.getHypergraphStore();
    const fsm = adapter.getFsmEngine();

    // Register FSM requiring CLAIM_EVIDENCE proof receipt
    const spec: StatechartSpec = {
      machine_id: 'OC-FSM-PUBLISH',
      semver: '1.0.0',
      initial_state: 'pending',
      max_rtc_microsteps: 4,
      states: [
        {
          state_id: 'root',
          kind: 'COMPOSITE',
          parent_id: null,
          region_id: null,
          initial_child_id: 'pending',
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'pending',
          kind: 'ATOMIC',
          parent_id: 'root',
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
        {
          state_id: 'published',
          kind: 'TERMINAL',
          parent_id: 'root',
          region_id: null,
          initial_child_id: null,
          entry_actions: [],
          exit_actions: [],
        },
      ],
      events: [
        {
          event_type: 'PUBLISH',
          payload_schema_id: 'oc:schema:publish:v1',
          is_internal: false,
        },
      ],
      transitions: [
        {
          transition_id: 't-publish',
          from_state: 'pending',
          to_state: 'published',
          event_type: 'PUBLISH',
          guard_id: 'guard-requires-proof',
          priority: 1,
          kind: 'EXTERNAL',
          transition_actions: [],
          max_retry_bound: null,
        },
      ],
      guards: [
        {
          guard_id: 'guard-requires-proof',
          predicate_expr: TRUE_AST,
          required_proofs: [
            {
              acceptable_proofs: [
                {
                  proof_kind: 'CLAIM_EVIDENCE',
                  predicate_id: 'OC-PROOF-CLAIM_EVIDENCE',
                },
              ],
            },
          ],
          required_cap_action: 'OC-CAP-FSM-TRANSITION-EXECUTE',
          min_quorum: 0,
          max_proof_age_secs: null,
          custom_guard_id: null,
        },
      ],
    };

    const regSpec = fsm.RegisterStateMachine({
      spec,
      max_states_checked: 64,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });
    fsm.InstantiateMachine({
      machine_id: 'OC-FSM-PUBLISH',
      spec_digest: regSpec.spec_digest,
      instance_id: 'inst-pub-1',
      subject_entity_id: 'article-1',
      subject_digest: digestOf('node', { id: 'article-1' }),
      lattice_coord: EU_COORD,
      valid_window: VALID_WINDOW,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });

    const session = adapter.NegotiateSession(makeSignedHandshake({ u }));

    // Simulate candidate branch with new node
    const sim = adapter.SimulateBranchAction({
      session_id: session.session_id,
      base_branch_id: 'trunk',
      target_branch_id: 'trunk',
      valid_window_scope: VALID_WINDOW,
      lattice_coord: EU_COORD,
      proposed_nodes: [
        {
          node_id: 'article-1',
          node_kind: 'Article',
          payload: { title: 'Deterministic MCP' },
          supersedes_assertion: null,
        },
      ],
      proposed_edges: [],
      fsm_transitions: [],
      compile_agent_surface: false,
      request_nonce: 'sim-pub-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: session.session_cap_token,
      revocation_frontier: u.frontier,
    });

    const trunkHead = store.getBranch('trunk')!.head_merkle_root;
    const artifactDigest = digestOf('node', { id: 'article-1' });
    const { receipt: validProof, merkleRoot } = u.makeProofReceipt({
      proofKind: 'CLAIM_EVIDENCE',
      artifactDigest,
      latticeScope: EU_LATTICE_SCOPE,
    });
    merkleRoots.push(merkleRoot);

    // Gate 1 failure: wrong expected_tx_snapshot_hash -> E_PROTO_SNAPSHOT_MISMATCH
    expect(() =>
      adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: digestOf('branch', { stale: true }),
        target_branch_id: 'trunk',
        source_branch_id: sim.speculative_branch_id,
        fsm_transitions: [],
        proof_receipts: [validProof],
        quorum_attestations: [],
        request_nonce: 'act-fail-snap',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_SNAPSHOT_MISMATCH/);

    // Gate 2 failure: invalid proof signature -> E_PROTO_PROOF_VERIFICATION_FAILED
    expect(() =>
      adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: trunkHead,
        target_branch_id: 'trunk',
        source_branch_id: sim.speculative_branch_id,
        fsm_transitions: [],
        proof_receipts: [
          {
            ...validProof,
            signature: {
              ...validProof.signature,
              signature_hex: '0'.repeat(128),
            },
          },
        ],
        quorum_attestations: [],
        request_nonce: 'act-fail-proof',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_PROOF_VERIFICATION_FAILED/);

    // Gate 3 failure: missing required proof on FSM transition -> E_PROTO_FSM_TRANSITION_REJECTED (and NO branch merge!)
    expect(() =>
      adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: trunkHead,
        target_branch_id: 'trunk',
        source_branch_id: sim.speculative_branch_id,
        fsm_transitions: [
          {
            instance_id: 'inst-pub-1',
            expected_seq_num: 0,
            event_type: 'PUBLISH',
            event_payload: {},
            proof_receipts: [],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            eval_time_ns: EVAL_TIME_NS,
            cap_token: u.agentTokenChain[1]!,
          },
        ],
        proof_receipts: [],
        quorum_attestations: [],
        request_nonce: 'act-fail-fsm',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_FSM_TRANSITION_REJECTED/);
    expect(store.getBranch('trunk')!.head_merkle_root).toEqual(trunkHead);

    // Gate 4 failure: conflicting branch -> E_PROTO_MERGE_CONFLICT_BLOCKED + ConflictBundle event
    const conflictBranch = store.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: VALID_WINDOW,
      lattice_scope: EU_COORD,
      request_nonce: 'fork-conflict-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });
    store.AppendAssertion({
      branch_id: conflictBranch.branch_id,
      nodes: [
        {
          node_id: 'claim-contradicted',
          node_kind: 'Claim',
          payload: { text: 'Contradicted claim' },
          supersedes_assertion: null,
        },
      ],
      edges: [
        {
          edge_id: 'neg-claim-1',
          edge_kind: 'NegatesEdge',
          participants: {
            claim: [{ node_id: 'claim-contradicted', pinned_assertion_id: null }],
          },
          attributes: {},
          supersedes_assertion: null,
        },
      ],
      valid_window: VALID_WINDOW,
      lattice_coord: EU_COORD,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: 'append-conflict-1',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.agentTokenChain[1]!,
    });

    expect(() =>
      adapter.ExecuteAct({
        session_id: session.session_id,
        expected_tx_snapshot_hash: trunkHead,
        target_branch_id: 'trunk',
        source_branch_id: conflictBranch.branch_id,
        fsm_transitions: [
          {
            instance_id: 'inst-pub-1',
            expected_seq_num: 0,
            event_type: 'PUBLISH',
            event_payload: {},
            proof_receipts: [validProof],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            eval_time_ns: EVAL_TIME_NS,
            cap_token: u.agentTokenChain[1]!,
          },
        ],
        proof_receipts: [validProof],
        quorum_attestations: [],
        request_nonce: 'act-fail-merge',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_MERGE_CONFLICT_BLOCKED/);
    // FSM must NOT have transitioned when merge failed!
    expect(
      fsm.GetInstanceState({
        instance_id: 'inst-pub-1',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.agentTokenChain[1]!,
      }).active_config
    ).toEqual(['pending', 'root']);
    const lastRejectEvt = adapter
      .getEvents()
      .filter((e) => e.event_id === 'OC-EVT-PROTO-ACT-REJECTED')
      .at(-1);
    expect(lastRejectEvt?.payload).toMatchObject({
      error_code: 'E_PROTO_MERGE_CONFLICT_BLOCKED',
    });
    expect((lastRejectEvt?.payload as { conflict_bundle: unknown }).conflict_bundle).not.toBeNull();

    // Success path via MCP JSON-RPC tools/call `oc.act`
    const actRpc = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 'act-ok',
      method: 'tools/call',
      params: {
        name: 'oc.act',
        arguments: {
          session_id: session.session_id,
          expected_tx_snapshot_hash: trunkHead,
          target_branch_id: 'trunk',
          source_branch_id: sim.speculative_branch_id,
          fsm_transitions: [
            {
              instance_id: 'inst-pub-1',
              expected_seq_num: 0,
              event_type: 'PUBLISH',
              event_payload: { reviewer: 'verifier-k1' },
              proof_receipts: [validProof],
              quorum_attestations: [],
              revocation_frontier: u.frontier,
              eval_time_ns: EVAL_TIME_NS,
              cap_token: u.agentTokenChain[1]!,
            },
          ],
          proof_receipts: [validProof],
          quorum_attestations: [],
          request_nonce: 'act-commit-1',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: session.session_cap_token,
          revocation_frontier: u.frontier,
        } satisfies ActVerbRequest,
      },
    });
    expect('result' in actRpc!).toBe(true);
    const actRes = (
      actRpc as { result: { structuredContent: ReturnType<typeof adapter.ExecuteAct> } }
    ).result.structuredContent;
    expect(actRes.merge_committed).toBe(true);
    expect(actRes.transition_receipts).toHaveLength(1);
    expect(actRes.transition_receipts[0]!.to_config).toEqual([
      'published',
      'root',
    ]);
    expect(actRes.envelope.verb).toBe('ACT');
    expect(
      fsm.GetInstanceState({
        instance_id: 'inst-pub-1',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.agentTokenChain[1]!,
      }).active_config
    ).toEqual(['published', 'root']);
  });

  it('closes session via CloseSession and rejects subsequent verb calls with E_PROTO_SESSION_NOT_FOUND', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      resolveTokenChain: (tok) =>
        tok.parent_token_hash ? u.agentTokenChain : [tok],
    });
    registerAndBindMcpTransport({ u, adapter });

    const session = adapter.NegotiateSession(makeSignedHandshake({ u }));
    const closeReceipt = adapter.CloseSession({
      session_id: session.session_id,
      reason: 'completed',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: session.session_cap_token,
    });
    expect(closeReceipt.session_id).toBe(session.session_id);

    // Idempotent repeat close
    const repeatClose = adapter.CloseSession({
      session_id: session.session_id,
      reason: 'completed',
      eval_time_ns: EVAL_TIME_NS,
      cap_token: session.session_cap_token,
    });
    expect(repeatClose).toEqual(closeReceipt);

    expect(() =>
      adapter.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        lattice_coord: EU_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_SESSION_NOT_FOUND/);
  });

  it('rejects out-of-scope lattice queries and oversized JSON-RPC frames', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      maxFrameBytes: 512,
    });
    registerAndBindMcpTransport({ u, adapter });

    const session = adapter.NegotiateSession(
      makeSignedHandshake({
        u,
        requestedLatticeScope: EU_LATTICE_SCOPE,
      })
    );

    // Querying US_COORD inside an EU_LATTICE_SCOPE session fails closed
    try {
      adapter.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: EVAL_TIME_NS,
        lattice_coord: US_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      });
      throw new Error('Expected ExecuteQuery to fail');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_PROTO_CAPABILITY_DENIED');
    }

    // Oversized JSON-RPC frame fails cleanly
    const huge = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      method: 'ping',
      pad: 'x'.repeat(1024),
    });
    const resText = adapter.handleJsonRpcText(huge);
    const parsed = JSON.parse(resText!);
    expect(parsed.error.code).toBe(-32600);
  });

  it('predicts merge conflicts via JSON-RPC oc.simulate_branch_action and handles ping, templates, expiry, and JSON-RPC errors', () => {
    const u = makeTestUniverse();
    const adapter = createMcpProtocolAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      resolveTokenChain: (tok) =>
        tok.parent_token_hash ? u.agentTokenChain : [tok],
    });
    registerAndBindMcpTransport({ u, adapter });

    // 1. JSON-RPC ping, resources/templates/list, parse error, method not found
    const pingRes = JSON.parse(
      adapter.handleJsonRpcText(
        JSON.stringify({ jsonrpc: '2.0', id: 'p1', method: 'ping' })
      )!
    );
    expect(pingRes.result).toEqual({});

    const tplRes = JSON.parse(
      adapter.handleJsonRpcText(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 't1',
          method: 'resources/templates/list',
        })
      )!
    );
    expect(tplRes.result.resourceTemplates[0].uriTemplate).toBe(
      'oc://surface/{tx_hash}/{coord}/{entity_id}'
    );

    const parseErr = JSON.parse(adapter.handleJsonRpcText('{bad json')!);
    expect(parseErr.error.code).toBe(-32700);

    const methodErr = JSON.parse(
      adapter.handleJsonRpcText(
        JSON.stringify({ jsonrpc: '2.0', id: 'm1', method: 'unknown/method' })
      )!
    );
    expect(methodErr.error.code).toBe(-32601);

    // 2. SimulateBranchAction predicting conflict (Claim + NegatesEdge) via JSON-RPC tools/call
    const session = adapter.NegotiateSession(makeSignedHandshake({ u }));
    const simRpc = adapter.handleJsonRpc({
      jsonrpc: '2.0',
      id: 'sim-conflict',
      method: 'tools/call',
      params: {
        name: 'oc.simulate_branch_action',
        arguments: {
          session_id: session.session_id,
          base_branch_id: 'trunk',
          target_branch_id: 'trunk',
          valid_window_scope: VALID_WINDOW,
          lattice_coord: EU_COORD,
          proposed_nodes: [
            {
              node_id: 'claim-sim-x',
              node_kind: 'Claim',
              payload: { statement: 'Self-contradicting simulation' },
              supersedes_assertion: null,
            },
          ],
          proposed_edges: [
            {
              edge_id: 'neg-sim-x',
              edge_kind: 'NegatesEdge',
              participants: {
                claim: [{ node_id: 'claim-sim-x', pinned_assertion_id: null }],
              },
              attributes: {},
              supersedes_assertion: null,
            },
          ],
          fsm_transitions: [],
          compile_agent_surface: false,
          request_nonce: 'sim-conflict-1',
          eval_time_ns: EVAL_TIME_NS,
          cap_token: session.session_cap_token,
          revocation_frontier: u.frontier,
        } satisfies SimulateBranchActionRequest,
      },
    });
    expect('result' in simRpc!).toBe(true);
    const simPayload = (
      simRpc as {
        result: {
          structuredContent: ReturnType<typeof adapter.SimulateBranchAction>;
        };
      }
    ).result.structuredContent;
    expect(simPayload.would_commit_cleanly).toBe(false);
    expect(simPayload.predicted_conflicts.length).toBeGreaterThan(0);
    expect(simPayload.predicted_conflicts[0]!.kind).toBe(
      'CONFLICT_SEMANTIC_INVARIANT'
    );

    // 3. Expired session lease fails with E_PROTO_SESSION_EXPIRED
    expect(() =>
      adapter.ExecuteQuery({
        session_id: session.session_id,
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: session.expires_at_ns + 1_000_000,
        lattice_coord: EU_COORD,
        entity_ids: [],
        surface_route: null,
        include_parity_proof: false,
        eval_time_ns: session.expires_at_ns + 1_000_000,
        cap_token: session.session_cap_token,
        revocation_frontier: u.frontier,
      })
    ).toThrowError(/E_PROTO_SESSION_EXPIRED/);
  });
});
