import { describe, expect, it } from 'vitest';
import { createA2aProtocolAdapter } from '@objectcore/agent-a2a';
import { createMcpProtocolAdapter } from '@objectcore/agent-mcp';
import { createOcapProtocolServer, encodeOcapFrame } from '@objectcore/agent-ocap';
import type { ProofBundle, VerifiableArtifactIR } from '@objectcore/decision-contracts';
import {
  computeAgentSurfaceDigest,
  computeCrossSurfaceParityProofDigest,
  computeHumanExperienceDigest,
  computeVerifiableArtifactDigest,
} from '@objectcore/dual-compiler';
import {
  createExtensionRegistry,
  GLOBAL_LATTICE_SCOPE,
} from '@objectcore/extension-registry';
import {
  ContractError,
  OC_CTR_PLAT_001_METADATA,
  type AgentSurfaceIR,
  type CrossSurfaceParityProof,
  type EdgeDispatchDirective,
  type HumanExperienceIR,
  type PlatformEdgeDispatchedEvent,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofReceipt,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeMerkleRoot,
  computeProofReceiptDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  createVercelEdgeExtensionManifest,
  createVercelEdgeRuntimeAdapter,
  DEFAULT_S19_RESOURCE_SCOPE,
} from '../src/index.js';

const NOW_TX = 42;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

function digestOf(domain: ContentDigest['domain'], value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: value as never,
  });
}

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  allCapsToken: CapabilityToken;
  makeToken: (
    actions: string[],
    latticeScope?: LatticeScopeDescriptor,
    subsystemIds?: string[],
    notAfterUtcMs?: number
  ) => CapabilityToken;
  makeSignedReceipt: (
    proofKind: ProofReceipt['proof_kind'],
    artifactDigest: ContentDigest,
    latticeScope?: LatticeScopeDescriptor
  ) => ProofReceipt;
  makeProofBundle: (artifactDigest: ContentDigest, receipt: ProofReceipt) => ProofBundle;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const rootAnchor = digestOf('root-set', { root: 'vercel-edge-test', epoch: 1 });

  const root1Principal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:edge-admin',
    key_id: 'edge-admin-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
  };

  const proposerPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:edge-deployer',
    key_id: 'edge-deployer-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: proposerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:edge-verifier',
    key_id: 'edge-verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: digestOf('root-set', { kernel: 's04-verifier' }),
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1Principal],
    epoch: 1,
  };

  const revokedRoot = computeRevocationMerkleRoot([], 'blake3-256');
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: revokedRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: root1Principal,
  };
  const frontierDigest = digestOf('revocation', frontierBody);
  const frontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, root1Principal, root1Kp.privateKeyHex),
  };

  const verifiersByKind: Record<string, PrincipalId[]> = {
    PARITY_CERT: [verifierPrincipal],
    TCB_FORMAL_SPEC: [verifierPrincipal],
    DESIGN_A11Y: [verifierPrincipal],
  };
  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: digestOf('root-set', verifiersByKind),
    verifiers_by_kind: verifiersByKind,
  };

  const makeToken = (
    actions: string[],
    latticeScope: LatticeScopeDescriptor = GLOBAL_LATTICE_SCOPE,
    subsystemIds: string[] = ['S19', 'S14'],
    notAfterUtcMs = NOW_UTC_MS + 3_600_000
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok-${actions.join('-')}-${notAfterUtcMs}`,
      issuer: root1Principal,
      subject: proposerPrincipal,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: subsystemIds },
        node_prefixes: ['/subsystems'],
        max_blast_radius_tier: 'LOW',
      },
      not_before_tx: 0,
      not_after_tx: 10_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: notAfterUtcMs,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-${actions.length}-${notAfterUtcMs}`,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, root1Principal, root1Kp.privateKeyHex),
    };
  };

  const makeSignedReceipt = (
    proofKind: ProofReceipt['proof_kind'],
    artifactDigest: ContentDigest,
    latticeScope: LatticeScopeDescriptor = GLOBAL_LATTICE_SCOPE
  ): ProofReceipt => {
    const bodyWithoutLeaf = {
      receipt_id: `rcpt-${proofKind}-${artifactDigest.digest_hex.slice(0, 8)}`,
      proof_kind: proofKind,
      artifact_digest: artifactDigest,
      predicate_id: `OC-PRED-${proofKind}`,
      lattice_scope: latticeScope,
      verifier_principal: verifierPrincipal,
      proposer_principal_id: proposerPrincipal.id,
      issued_at_tx: NOW_TX,
      valid_until_tx: 10_000,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 3_600_000,
      counterexample_digest: null,
    };
    const receiptDigest = computeProofReceiptDigest(bodyWithoutLeaf);
    const merkleRoot = computeMerkleRoot([receiptDigest], 'blake3-256');
    return {
      ...bodyWithoutLeaf,
      merkle_root: merkleRoot,
      merkle_leaf_index: 0,
      merkle_inclusion_path: [],
      receipt_digest: receiptDigest,
      signature: signDigestEd25519(
        receiptDigest,
        verifierPrincipal,
        verifierKp.privateKeyHex
      ),
    };
  };

  const makeProofBundle = (
    artifactDigest: ContentDigest,
    receipt: ProofReceipt
  ): ProofBundle => {
    const merkleRoot = computeMerkleRoot([receipt.receipt_digest], 'blake3-256');
    const txHash = digestOf('fsm-tx', { tx: NOW_TX });
    const bundleBody = {
      bundle_id: `bundle-${artifactDigest.digest_hex.slice(0, 8)}`,
      target_artifact_digest: artifactDigest,
      target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      tx_commit_hash: txHash,
      merkle_root: merkleRoot,
      receipts: [receipt],
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: NOW_TX,
      compiler_principal: verifierPrincipal,
    };
    const bundleDigest = digestOf('proof-leaf', bundleBody);
    return {
      ...bundleBody,
      bundle_digest: bundleDigest,
      compiler_signature: signDigestEd25519(
        bundleDigest,
        verifierPrincipal,
        verifierKp.privateKeyHex
      ),
    };
  };

  const allCapsToken = makeToken([
    'OC-CAP-PLAT-EDGE-DISPATCH',
    'OC-CAP-PLAT-EDGE-STREAM',
    'OC-CAP-EXT-REGISTER',
    'OC-CAP-EXT-READ',
  ]);

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1: { principal: root1Principal, kp: root1Kp },
    proposer: { principal: proposerPrincipal, kp: proposerKp },
    verifier: { principal: verifierPrincipal, kp: verifierKp },
    allCapsToken,
    makeToken,
    makeSignedReceipt,
    makeProofBundle,
  };
}

function makeDualSurfaceFixture(u: TestUniverse): {
  humanSurface: HumanExperienceIR;
  agentSurface: AgentSurfaceIR;
  parityProof: CrossSurfaceParityProof;
} {
  const txHash = digestOf('fsm-tx', { tx: NOW_TX });
  const directiveDigest = digestOf('ir-bundle', { directive: 'hero-cta-v1' });
  const coord = { brand: 'acme', region: 'us', locale: 'en-US', channel: 'web' };
  const validWindow = {
    valid_from_ns: EVAL_TIME_NS - 10_000_000,
    valid_to_ns: EVAL_TIME_NS + 60_000_000_000,
  };

  const verifiableBody: Omit<VerifiableArtifactIR, 'artifact_digest'> = {
    artifact_id: 'art-acme-hero-1',
    target_coord: coord,
    conformance_level: 'WCAG_22_AA',
    design_tokens: [],
    style_nodes: [],
    initial_focus_node_id: 'aff-1',
    focus_edges: [],
    landmarks: [
      {
        node_id: 'node-hero-1',
        landmark_role: 'MAIN',
        heading_level: null,
        accessible_name: 'Hero Content',
        parent_landmark_id: null,
      },
    ],
    viewport_checks: [],
  };
  const verifiableIr: VerifiableArtifactIR = {
    ...verifiableBody,
    artifact_digest: computeVerifiableArtifactDigest(verifiableBody),
  };

  const humanBody: Omit<HumanExperienceIR, 'human_ir_digest'> = {
    experience_id: 'exp-acme-hero-1',
    tx_commit_hash: txHash,
    target_coord: coord,
    directive_digest: directiveDigest,
    layout_tree: [
      {
        component_id: 'comp-hero-1',
        component_kind: 'HeroBanner',
        source_node_id: 'node-hero-1',
        props: { headline: 'Ship Proof-Carrying Surfaces' },
        slot_children: [],
        token_bindings: [],
      },
    ],
    interactive_affordances: [
      {
        affordance_id: 'aff-1',
        action_id: 'act-get-started',
        aria_role: 'button',
        accessible_label: 'Get Started',
        required_cap_action: 'OC-CAP-PROTO-ACT',
        human_root_only: false,
        focus_tab_index: 0,
      },
    ],
    claim_disclosures: [
      {
        claim_id: 'claim-1',
        claim_digest: digestOf('node', { claim: 'wcag-aa' }),
        evidence_digests: [digestOf('proof-leaf', { evidence: 'audit-1' })],
        valid_window: validWindow,
        display_component_id: 'comp-hero-1',
      },
    ],
    verifiable_ir: verifiableIr,
    provenance_summary: [],
  };
  const humanSurface: HumanExperienceIR = {
    ...humanBody,
    human_ir_digest: computeHumanExperienceDigest(humanBody),
  };

  const agentBody: Omit<AgentSurfaceIR, 'agent_ir_digest'> = {
    surface_id: 'surf-acme-hero-1',
    tx_commit_hash: txHash,
    target_coord: coord,
    directive_digest: directiveDigest,
    canonical_profile: 'OC-CANON-JSON-v1',
    canonical_entities: [
      {
        node_id: 'node-hero-1',
        assertion_digest: digestOf('node', { headline: 'Ship Proof-Carrying Surfaces' }),
        node_kind: 'HeroBanner',
        structured_payload: { headline: 'Ship Proof-Carrying Surfaces' },
        valid_window: validWindow,
      },
    ],
    typed_capabilities: [
      {
        affordance_id: 'aff-1',
        action_id: 'act-get-started',
        required_cap_action: 'OC-CAP-PROTO-ACT',
        input_schema_digest: digestOf('node', { input: 'empty' }),
        output_schema_digest: digestOf('node', { output: 'ok' }),
        supports_dry_run: true,
        blast_radius_tier: 'LOW',
        human_root_only: false,
      },
    ],
    claim_evidence_graph: [
      {
        claim_id: 'claim-1',
        claim_digest: digestOf('node', { claim: 'wcag-aa' }),
        evidence_digests: [digestOf('proof-leaf', { evidence: 'audit-1' })],
        valid_window: validWindow,
      },
    ],
    policy_constraints: [
      {
        guard_id: 'guard-default',
        autonomy_tier: 'A2',
        policy_digest: digestOf('axiom-eval', { policy: 'low-blast' }),
        requires_human_signoff: false,
      },
    ],
  };
  const agentSurface: AgentSurfaceIR = {
    ...agentBody,
    agent_ir_digest: computeAgentSurfaceDigest(agentBody, 'OC-CANON-JSON-v1'),
  };

  const parityReceipt = u.makeSignedReceipt('PARITY_CERT', verifiableIr.artifact_digest, {
    brand: { mode: 'EXACT_SET', values: ['acme'] },
    region: { mode: 'EXACT_SET', values: ['us'] },
    locale: { mode: 'EXACT_SET', values: ['en-US'] },
    channel: { mode: 'EXACT_SET', values: ['web'] },
  });

  const parityBody: Omit<CrossSurfaceParityProof, 'proof_digest'> = {
    parity_id: 'parity-acme-hero-1',
    tx_commit_hash: txHash,
    target_coord: coord,
    human_ir_digest: humanSurface.human_ir_digest,
    agent_ir_digest: agentSurface.agent_ir_digest,
    claim_bijection_verified: true,
    affordance_bijection_verified: true,
    policy_parity_verified: true,
    parity_witness: {
      witness_id: 'wit-acme-1',
      surface_a_digest: humanSurface.human_ir_digest,
      surface_b_digest: agentSurface.agent_ir_digest,
      claim_set_digest: digestOf('node', { claim: 'wcag-aa' }),
      policy_invariant_digest: digestOf('parity-cert', { policy: 'equal' }),
      semantic_equivalence_passed: true,
      drift_paths: [],
      witness_digest: digestOf('parity-cert', { witness: 'acme-1' }),
    },
    parity_receipt: parityReceipt,
  };

  const parityProof: CrossSurfaceParityProof = {
    ...parityBody,
    proof_digest: computeCrossSurfaceParityProofDigest(parityBody),
  };

  return { humanSurface, agentSurface, parityProof };
}

describe('OC-CTR-PLAT-001 @objectcore/runtime-vercel-edge', () => {
  it('exposes metadata aligned with OC-CTR-PLAT-001 and S19 invariants', () => {
    expect(OC_CTR_PLAT_001_METADATA.contract_id).toBe('OC-CTR-PLAT-001');
    expect(OC_CTR_PLAT_001_METADATA.owner_subsystem).toBe('S19');
    expect(DEFAULT_S19_RESOURCE_SCOPE.subsystem_ids.values).toEqual(['S19']);
  });

  it('normalizes Web Fetch EdgeHttpRequestEnvelope deterministically without business logic (NormalizeEdgeRequest)', () => {
    const adapter = createVercelEdgeRuntimeAdapter();

    const humanCtx = adapter.NormalizeEdgeRequest({
      request_id: 'req-human-1',
      method: 'get',
      url: 'https://Example.COM//products//widget/?z=2&a=1&a=0',
      headers: {
        Accept: 'text/html,application/xhtml+xml',
        'X-Custom-Edge': 'vercel-iad1',
      },
      geo_region: 'iad1',
      accept_language: 'en-US',
      _preservedExtensions: { trace_tag: 'edge-canary' },
    });

    expect(humanCtx).toEqual({
      request_id: 'req-human-1',
      normalized_host: 'example.com',
      normalized_path: '/products/widget',
      query_canonical: 'a=0&a=1&z=2',
      preferred_mode: 'HUMAN_EXPERIENCE',
    });

    const agentCtx = adapter.NormalizeEdgeRequest({
      request_id: 'req-agent-1',
      method: 'POST',
      url: 'https://api.example.com/',
      headers: {
        Accept: 'application/json',
        'X-ObjectCore-Protocol': 'MCP',
      },
      geo_region: null,
      accept_language: null,
    });
    expect(agentCtx.normalized_path).toBe('/');
    expect(agentCtx.preferred_mode).toBe('AGENT_SURFACE');

    const stranglerCtx = adapter.NormalizeEdgeRequest({
      request_id: 'req-strangler-1',
      method: 'GET',
      url: 'https://legacy.example.com/old-page/',
      headers: {
        'X-ObjectCore-Strangler': 'pass-through',
      },
      geo_region: null,
      accept_language: null,
    });
    expect(stranglerCtx.preferred_mode).toBe('STRANGLER_PASS_THROUGH');

    const webReq = new Request('https://edge.objectcore.ai/docs/?b=2&a=1', {
      method: 'GET',
      headers: {
        accept: 'text/html',
        'x-vercel-ip-country-region': 'US-VA',
        'accept-language': 'en-US',
        'x-request-id': 'req-fetch-42',
      },
    });
    const converted = adapter.normalizeWebFetchRequest(webReq);
    expect(converted.request_id).toBe('req-fetch-42');
    expect(converted.geo_region).toBe('US-VA');
    expect(adapter.NormalizeEdgeRequest(converted).query_canonical).toBe('a=1&b=2');
  });

  it('rejects malformed requests with E_PLAT_EDGE_MALFORMED_REQUEST', () => {
    const adapter = createVercelEdgeRuntimeAdapter();

    expect(() =>
      adapter.NormalizeEdgeRequest({
        request_id: '   ',
        method: 'GET',
        url: 'https://example.com/',
        headers: {},
        geo_region: null,
        accept_language: null,
      })
    ).toThrowError(/E_PLAT_EDGE_MALFORMED_REQUEST/);

    expect(() =>
      adapter.NormalizeEdgeRequest({
        request_id: 'req-bad-method',
        method: 'BREW',
        url: 'https://example.com/',
        headers: {},
        geo_region: null,
        accept_language: null,
      })
    ).toThrowError(/E_PLAT_EDGE_MALFORMED_REQUEST/);

    expect(() =>
      adapter.NormalizeEdgeRequest({
        request_id: 'req-bad-url',
        method: 'GET',
        url: 'ftp://example.com/file',
        headers: {},
        geo_region: null,
        accept_language: null,
      })
    ).toThrowError(/E_PLAT_EDGE_MALFORMED_REQUEST/);

    expect(() =>
      adapter.NormalizeEdgeRequest({
        request_id: 'req-non-nfc',
        method: 'GET',
        url: `https://example.com/${'e\u0301'}`,
        headers: {},
        geo_region: null,
        accept_language: null,
      })
    ).toThrowError(/E_PLAT_EDGE_MALFORMED_REQUEST/);
  });

  it('dispatches dual-surface HumanExperienceIR & AgentSurfaceIR with Web Crypto PoP attestation headers (INV-PLAT-003)', async () => {
    const u = makeTestUniverse();
    const { humanSurface, agentSurface, parityProof } = makeDualSurfaceFixture(u);
    const emitted: PlatformEdgeDispatchedEvent[] = [];

    const adapter = createVercelEdgeRuntimeAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      capTokenChain: [u.allCapsToken],
      requireCapabilityVerification: true,
      verifyParityReceipt: true,
      popHmacSecret: 'test-pop-secret-key-material',
      onEvent: (evt) => emitted.push(evt),
    });

    const humanContext = adapter.NormalizeEdgeRequest({
      request_id: 'req-dispatch-human-1',
      method: 'GET',
      url: 'https://acme.example.com/hero',
      headers: { accept: 'text/html' },
      geo_region: 'iad1',
      accept_language: 'en-US',
    });

    const humanDirective: EdgeDispatchDirective = {
      context: humanContext,
      mode: 'HUMAN_EXPERIENCE',
      epoch_id: 1,
      human_surface: humanSurface,
      agent_surface: null,
      parity_proof: parityProof,
      pass_through_origin_url: null,
    };

    const humanResp = await adapter.DispatchEdgeEnvelope(humanDirective, {
      nowTx: NOW_TX,
      utcNowMs: NOW_UTC_MS,
    });

    expect(humanResp.status).toBe(200);
    expect(humanResp.headers['content-type']).toBe('text/html; charset=utf-8');
    expect(humanResp.attachment.surface_digest_hex).toBe(
      humanSurface.human_ir_digest.digest_hex
    );
    expect(humanResp.attachment.parity_proof_digest_hex).toBe(
      parityProof.proof_digest.digest_hex
    );
    expect(humanResp.attachment.epoch_id).toBe(1);
    expect(humanResp.headers['x-objectcore-pop-alg']).toBe('HMAC-SHA256');

    const popValid = await adapter.verifyPopHeaders(humanResp.headers, {
      request_id: 'req-dispatch-human-1',
      mode: 'HUMAN_EXPERIENCE',
      epoch_id: 1,
      surface_digest_hex: humanResp.attachment.surface_digest_hex,
      parity_proof_digest_hex: humanResp.attachment.parity_proof_digest_hex,
      body_digest_hex: humanResp.body_digest_hex,
    });
    expect(popValid).toBe(true);

    // Tampered header fails PoP verification
    const tamperedHeaders = {
      ...humanResp.headers,
      'x-objectcore-body-digest': 'f'.repeat(64),
    };
    expect(
      await adapter.verifyPopHeaders(tamperedHeaders, {
        request_id: 'req-dispatch-human-1',
        mode: 'HUMAN_EXPERIENCE',
        epoch_id: 1,
        surface_digest_hex: humanResp.attachment.surface_digest_hex,
        parity_proof_digest_hex: humanResp.attachment.parity_proof_digest_hex,
        body_digest_hex: humanResp.body_digest_hex,
      })
    ).toBe(false);

    // Web Fetch Response integration for AGENT_SURFACE
    const agentWebResp = await adapter.dispatchToWebResponse(
      {
        context: {
          ...humanContext,
          request_id: 'req-dispatch-agent-1',
          preferred_mode: 'AGENT_SURFACE',
        },
        mode: 'AGENT_SURFACE',
        epoch_id: 1,
        human_surface: null,
        agent_surface: agentSurface,
        parity_proof: parityProof,
        pass_through_origin_url: null,
      },
      { nowTx: NOW_TX, utcNowMs: NOW_UTC_MS }
    );

    expect(agentWebResp.status).toBe(200);
    expect(agentWebResp.headers.get('content-type')).toBe(
      'application/json; charset=utf-8'
    );
    const agentJson = (await agentWebResp.json()) as AgentSurfaceIR;
    expect(agentJson.surface_id).toBe('surf-acme-hero-1');
    expect(agentWebResp.headers.get('x-objectcore-surface-digest')).toBe(
      agentSurface.agent_ir_digest.digest_hex
    );

    expect(emitted).toHaveLength(2);
    expect(emitted[0]!.event_id).toBe('OC-EVT-PLAT-EDGE-DISPATCHED');
    expect(emitted[0]!.payload.mode).toBe('HUMAN_EXPERIENCE');
    expect(emitted[1]!.payload.mode).toBe('AGENT_SURFACE');
  });

  it('supports STRANGLER_PASS_THROUGH without parity proof via custom origin fetcher', async () => {
    const adapter = createVercelEdgeRuntimeAdapter({
      passThroughFetcher: async (originUrl) => ({
        status: 200,
        headers: { 'Content-Type': 'text/plain; charset=utf-8', 'X-Legacy': 'sitecore-xm' },
        body: `legacy-from:${originUrl}`,
      }),
    });

    const ctx = adapter.NormalizeEdgeRequest({
      request_id: 'req-pass-1',
      method: 'GET',
      url: 'https://acme.example.com/legacy-route',
      headers: { 'x-objectcore-strangler': 'pass-through' },
      geo_region: null,
      accept_language: null,
    });

    const webRes = await adapter.dispatchToWebResponse({
      context: ctx,
      mode: 'STRANGLER_PASS_THROUGH',
      epoch_id: 1,
      human_surface: null,
      agent_surface: null,
      parity_proof: null,
      pass_through_origin_url: 'https://legacy-origin.internal/legacy-route',
    });

    expect(webRes.status).toBe(200);
    expect(webRes.headers.get('x-objectcore-pass-through-origin')).toBe(
      'https://legacy-origin.internal/legacy-route'
    );
    expect(await webRes.text()).toBe(
      'legacy-from:https://legacy-origin.internal/legacy-route'
    );
  });

  it('fails closed on missing/mismatched parity proof, unavailable Web Crypto, and unauthorized capabilities', async () => {
    const u = makeTestUniverse();
    const { humanSurface, parityProof } = makeDualSurfaceFixture(u);

    const adapter = createVercelEdgeRuntimeAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      capTokenChain: [u.allCapsToken],
      requireCapabilityVerification: true,
    });

    const context = adapter.NormalizeEdgeRequest({
      request_id: 'req-fail-1',
      method: 'GET',
      url: 'https://acme.example.com/hero',
      headers: {},
      geo_region: null,
      accept_language: null,
    });

    // Missing parity proof -> E_PLAT_EDGE_PROOF_HEADER_MISSING
    await expect(
      adapter.DispatchEdgeEnvelope(
        {
          context,
          mode: 'HUMAN_EXPERIENCE',
          epoch_id: 1,
          human_surface: humanSurface,
          agent_surface: null,
          parity_proof: null,
          pass_through_origin_url: null,
        },
        { nowTx: NOW_TX, utcNowMs: NOW_UTC_MS }
      )
    ).rejects.toThrowError(/E_PLAT_EDGE_PROOF_HEADER_MISSING/);

    // Mismatched parity proof digest -> E_PLAT_EDGE_PROOF_HEADER_MISSING
    await expect(
      adapter.DispatchEdgeEnvelope(
        {
          context,
          mode: 'HUMAN_EXPERIENCE',
          epoch_id: 1,
          human_surface: humanSurface,
          agent_surface: null,
          parity_proof: {
            ...parityProof,
            human_ir_digest: digestOf('ir-bundle', { wrong: true }),
          },
          pass_through_origin_url: null,
        },
        { nowTx: NOW_TX, utcNowMs: NOW_UTC_MS }
      )
    ).rejects.toThrowError(/E_PLAT_EDGE_PROOF_HEADER_MISSING/);

    // Unauthorized capability -> E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY
    const streamOnlyToken = u.makeToken(['OC-CAP-PLAT-EDGE-STREAM']);
    await expect(
      adapter.DispatchEdgeEnvelope(
        {
          context,
          mode: 'HUMAN_EXPERIENCE',
          epoch_id: 1,
          human_surface: humanSurface,
          agent_surface: null,
          parity_proof: parityProof,
          pass_through_origin_url: null,
        },
        { capTokenChain: [streamOnlyToken], nowTx: NOW_TX, utcNowMs: NOW_UTC_MS }
      )
    ).rejects.toThrowError(/E_PLAT_EDGE_UNAUTHORIZED_CAPABILITY/);

    // Unavailable Web Crypto -> E_PLAT_EDGE_WEBCRYPTO_UNAVAILABLE (retryable: true)
    const noCryptoAdapter = createVercelEdgeRuntimeAdapter({ webCrypto: null });
    try {
      await noCryptoAdapter.DispatchEdgeEnvelope({
        context,
        mode: 'HUMAN_EXPERIENCE',
        epoch_id: 1,
        human_surface: humanSurface,
        agent_surface: null,
        parity_proof: parityProof,
        pass_through_origin_url: null,
      });
      expect.unreachable('Expected E_PLAT_EDGE_WEBCRYPTO_UNAVAILABLE');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_PLAT_EDGE_WEBCRYPTO_UNAVAILABLE');
      expect((err as ContractError).retryable).toBe(true);
    }
  });

  it('streams chunked dual-surface responses and fails cleanly on abort (StreamEdgeSurface)', async () => {
    const u = makeTestUniverse();
    const { humanSurface, parityProof } = makeDualSurfaceFixture(u);
    const observedChunks: number[] = [];

    const adapter = createVercelEdgeRuntimeAdapter({
      streamChunkSizeBytes: 64,
    });

    const context = adapter.NormalizeEdgeRequest({
      request_id: 'req-stream-1',
      method: 'GET',
      url: 'https://acme.example.com/hero',
      headers: { accept: 'text/html' },
      geo_region: null,
      accept_language: null,
    });

    const directive: EdgeDispatchDirective = {
      context,
      mode: 'HUMAN_EXPERIENCE',
      epoch_id: 1,
      human_surface: humanSurface,
      agent_surface: null,
      parity_proof: parityProof,
      pass_through_origin_url: null,
    };

    const streamRes = await adapter.StreamEdgeSurface(directive, {
      onStreamChunk: (chunk) => {
        observedChunks.push(chunk.byteLength);
      },
    });

    expect(streamRes.completed).toBe(true);
    expect(streamRes.status).toBe(200);
    expect(streamRes.bytes_streamed).toBeGreaterThan(64);
    expect(observedChunks.length).toBeGreaterThan(1);
    expect(observedChunks.reduce((acc, n) => acc + n, 0)).toBe(
      streamRes.bytes_streamed
    );

    const webStreamResp = await adapter.streamToWebResponse(directive);
    const streamedHtml = await webStreamResp.text();
    expect(streamedHtml).toContain('aria-label="Get Started"');
    expect(streamedHtml).toContain('role="button"');

    // Aborted mid-stream -> E_PLAT_EDGE_STREAM_ABORTED
    const abortController = new AbortController();
    let seen = 0;
    await expect(
      adapter.StreamEdgeSurface(directive, {
        abortSignal: abortController.signal,
        onStreamChunk: () => {
          seen += 1;
          if (seen === 2) abortController.abort();
        },
      })
    ).rejects.toThrowError(/E_PLAT_EDGE_STREAM_ABORTED/);
  });

  it('registers into S14 ExtensionRegistry and fails closed on drained epochs (E_PLAT_EDGE_EPOCH_DRAINED)', async () => {
    const u = makeTestUniverse();
    const { humanSurface, parityProof } = makeDualSurfaceFixture(u);
    const registry = createExtensionRegistry();

    const adapter = createVercelEdgeRuntimeAdapter({
      adapterId: 'oc-runtime-vercel-edge',
      extensionRegistry: registry,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      capTokenChain: [u.allCapsToken],
      s14CapTokenChain: [u.allCapsToken],
      requireCapabilityVerification: true,
    });

    const artifactDigestV1 = digestOf('ir-bundle', {
      adapter: '@objectcore/runtime-vercel-edge',
      version: '1.0.0',
    });
    const manifestV1 = createVercelEdgeExtensionManifest({
      extension_id: 'oc-runtime-vercel-edge',
      semver: '1.0.0',
      artifact_digest: artifactDigestV1,
      author_principal: u.proposer.principal,
      author_private_key_hex: u.proposer.kp.privateKeyHex,
    });
    const proofReceiptV1 = u.makeSignedReceipt('TCB_FORMAL_SPEC', artifactDigestV1);
    const proofBundleV1 = u.makeProofBundle(artifactDigestV1, proofReceiptV1);

    const regReceiptV1 = adapter.registerInExtensionRegistry({
      manifest: manifestV1,
      proof_bundle: proofBundleV1,
      required_proof_kinds: ['TCB_FORMAL_SPEC'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: [u.allCapsToken],
    });
    expect(regReceiptV1.epoch_id).toBe(1);
    expect(adapter.getActiveEpoch()).toBe(1);

    const activeBinding = adapter.resolveActiveExtension({}, {
      nowTx: NOW_TX,
      utcNowMs: NOW_UTC_MS,
    });
    expect(activeBinding.active_epoch).toBe(1);
    expect(activeBinding.status).toBe('ACTIVE');

    // Upgrade to epoch 2 in S14 -> epoch 1 becomes DEPRECATED/drained
    const artifactDigestV2 = digestOf('ir-bundle', {
      adapter: '@objectcore/runtime-vercel-edge',
      version: '1.1.0',
    });
    const manifestV2 = createVercelEdgeExtensionManifest({
      extension_id: 'oc-runtime-vercel-edge',
      semver: '1.1.0',
      artifact_digest: artifactDigestV2,
      author_principal: u.proposer.principal,
      author_private_key_hex: u.proposer.kp.privateKeyHex,
    });
    const proofReceiptV2 = u.makeSignedReceipt('TCB_FORMAL_SPEC', artifactDigestV2);
    const proofBundleV2 = u.makeProofBundle(artifactDigestV2, proofReceiptV2);

    const regReceiptV2 = adapter.registerInExtensionRegistry({
      manifest: manifestV2,
      proof_bundle: proofBundleV2,
      required_proof_kinds: ['TCB_FORMAL_SPEC'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: NOW_TX + 1,
      now_utc_ms: NOW_UTC_MS + 1000,
      cap_token_chain: [u.allCapsToken],
    });
    expect(regReceiptV2.epoch_id).toBe(2);
    expect(adapter.getActiveEpoch()).toBe(2);
    expect(adapter.isEpochDrained(1)).toBe(true);

    const context = adapter.NormalizeEdgeRequest({
      request_id: 'req-epoch-check',
      method: 'GET',
      url: 'https://acme.example.com/hero',
      headers: {},
      geo_region: null,
      accept_language: null,
    });

    // Old epoch 1 fails closed with E_PLAT_EDGE_EPOCH_DRAINED
    await expect(
      adapter.DispatchEdgeEnvelope(
        {
          context,
          mode: 'HUMAN_EXPERIENCE',
          epoch_id: 1,
          human_surface: humanSurface,
          agent_surface: null,
          parity_proof: parityProof,
          pass_through_origin_url: null,
        },
        { nowTx: NOW_TX + 1, utcNowMs: NOW_UTC_MS + 1000 }
      )
    ).rejects.toThrowError(/E_PLAT_EDGE_EPOCH_DRAINED/);

    // New epoch 2 dispatches cleanly
    const epoch2Resp = await adapter.DispatchEdgeEnvelope(
      {
        context,
        mode: 'HUMAN_EXPERIENCE',
        epoch_id: 2,
        human_surface: humanSurface,
        agent_surface: null,
        parity_proof: parityProof,
        pass_through_origin_url: null,
      },
      { nowTx: NOW_TX + 1, utcNowMs: NOW_UTC_MS + 1000 }
    );
    expect(epoch2Resp.attachment.epoch_id).toBe(2);
  });

  it('routes Web Fetch S07 OCAP, MCP, and A2A protocol requests cleanly', async () => {
    const u = makeTestUniverse();
    const { agentSurface } = makeDualSurfaceFixture(u);
    const mcpAdapter = createMcpProtocolAdapter({ requireTcbVerification: false });
    const ocapServer = createOcapProtocolServer({ requireTcbVerification: false });
    const a2aAdapter = createA2aProtocolAdapter({ requireTcbVerification: false });

    a2aAdapter.projectAgentCard({
      surface_ir: agentSurface,
      agent_id: 'agent-edge-1',
      name: 'Edge Hero Agent',
      description: 'Agent card served from Vercel Edge',
      transport_id: 'tr-a2a-edge',
    });

    const adapter = createVercelEdgeRuntimeAdapter({
      protocolBindings: {
        mcpAdapter,
        ocapServer,
        a2aAdapter,
      },
    });

    // MCP tools/list over Web Fetch
    const mcpRes = await adapter.handleProtocolWebFetch(
      new Request('https://edge.objectcore.ai/mcp', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'mcp-protocol-version': '2024-11-05',
        },
        body: JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          method: 'tools/list',
          params: {},
        }),
      })
    );
    expect(mcpRes.status).toBe(200);
    expect(mcpRes.headers.get('x-objectcore-protocol')).toBe('MCP');
    const mcpBody = (await mcpRes.json()) as { result: { tools: Array<{ name: string }> } };
    expect(mcpBody.result.tools.map((t) => t.name)).toContain('oc.query');

    // A2A Agent Card over Web Fetch
    const a2aRes = await adapter.handleProtocolWebFetch(
      new Request('https://edge.objectcore.ai/.well-known/agent.json', {
        method: 'GET',
      })
    );
    expect(a2aRes.status).toBe(200);
    expect(a2aRes.headers.get('x-objectcore-protocol')).toBe('A2A');
    const cardJson = (await a2aRes.json()) as { agent_id: string };
    expect(cardJson.agent_id).toBe('agent-edge-1');

    // OCAP wire frame over Web Fetch (returns valid CBOR error frame for unknown session)
    const ocapFrameBytes = encodeOcapFrame({
      protocol_family: 'OCAP',
      version: { major: 1, minor: 0, patch: 0 },
      frame_id: 'frame-1',
      operation: 'CloseSession',
      payload: { session_id: 'missing', reason: 'test', eval_time_ns: EVAL_TIME_NS },
    });
    const ocapRes = await adapter.handleProtocolWebFetch(
      new Request('https://edge.objectcore.ai/ocap', {
        method: 'POST',
        headers: { 'content-type': 'application/cbor' },
        body: Buffer.from(ocapFrameBytes),
      })
    );
    expect(ocapRes.status).toBe(200);
    expect(ocapRes.headers.get('x-objectcore-protocol')).toBe('OCAP');
    expect((await ocapRes.arrayBuffer()).byteLength).toBeGreaterThan(0);
  });
});
