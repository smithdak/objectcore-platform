import { describe, expect, it } from 'vitest';
import { verifyAgentCard } from '@objectcore/agent-a2a';
import { createMcpProtocolAdapter, parseMcpSurfaceResourceUri } from '@objectcore/agent-mcp';
import { decodeOcapFrame } from '@objectcore/agent-ocap';
import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ContractError,
  OC_CTR_BOOT_001_METADATA,
  type DogfoodRouteRequest,
} from '@objectcore/company-contracts';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  contentDigestEquals,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifySignature,
  type Ed25519Keypair,
} from '@objectcore/crypto-proofs';
import { createExtensionRegistry } from '@objectcore/extension-registry';
import type { LatticeCoord, ValidWindow } from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  createObjectCoreWebSurface,
  escapeHtml,
  negotiateResponseFormat,
  type ObjectCoreWebEvent,
} from '../src/index.js';

const NOW_TX = 5;
const NOW_UTC_MS = 1_735_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const VALID_WINDOW: ValidWindow = {
  valid_from_ns: EVAL_TIME_NS - 60_000_000_000,
  valid_to_ns: EVAL_TIME_NS + 3_600_000_000_000,
};

const OBJECTCORE_WEB_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'us',
  locale: 'en-US',
  channel: 'human_web',
};

const OBJECTCORE_MCP_COORD: LatticeCoord = {
  brand: 'objectcore.ai',
  region: 'us',
  locale: 'en-US',
  channel: 'agent_mcp',
};

function digestOf(domain: ContentDigest['domain'], value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: value as never,
  });
}

interface WebTestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  responder: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  makeToken: (params: {
    id: string;
    actions: string[];
    latticeScope?: LatticeScopeDescriptor;
    subsystems?: string[];
    notAfterUtcMs?: number;
    notAfterTx?: number;
  }) => CapabilityToken;
  makeFrontierWithRevoked: (revokedTokens: ContentDigest[]) => RevocationFrontier;
}

function makeWebTestUniverse(): WebTestUniverse {
  const rootKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const responderKp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();

  const rootAnchor = digestOf('root-set', { test: 'objectcore-web', epoch: 1 });

  const rootPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:custodian-1',
    key_id: 'custodian-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
  };

  const verifierPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:web-verifier-1',
    key_id: 'web-verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: digestOf('root-set', { component: 'verifier' }),
  };

  const responderPrincipal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:web-responder-1',
    key_id: 'web-responder-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: responderKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: digestOf('root-set', { component: 'responder' }),
  };

  const proposerPrincipal: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:autonomous:web-agent-1',
    key_id: 'web-agent-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: proposerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [rootPrincipal, verifierPrincipal, responderPrincipal],
    epoch: 1,
  };

  const makeFrontierWithRevoked = (revokedTokens: ContentDigest[]): RevocationFrontier => {
    const body = {
      frontier_epoch: 1,
      issued_at_tx: NOW_TX,
      issued_at_utc_ms: NOW_UTC_MS,
      max_staleness_ms: 120_000,
      revoked_token_merkle_root: computeRevocationMerkleRoot(revokedTokens),
      revoked_token_digests: revokedTokens,
      revoked_principal_ids: [] as string[],
      revoked_key_ids: [] as string[],
      signer_principal: rootPrincipal,
    };
    const frontier_digest = digestOf('revocation', body);
    return {
      ...body,
      frontier_digest,
      signature: signDigestEd25519(frontier_digest, rootPrincipal, rootKp.privateKeyHex),
    };
  };

  const frontier = makeFrontierWithRevoked([]);

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: digestOf('root-set', {
      verifiers: [verifierPrincipal.id, responderPrincipal.id],
    }),
    verifiers_by_kind: {
      PARITY_CERT: [verifierPrincipal, responderPrincipal],
      DESIGN_A11Y: [verifierPrincipal, responderPrincipal],
      CLAIM_EVIDENCE: [verifierPrincipal, responderPrincipal],
      EDGE_RENDER: [verifierPrincipal, responderPrincipal],
    },
  };

  const makeToken: WebTestUniverse['makeToken'] = ({
    id,
    actions,
    latticeScope = {
      brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
      region: { mode: 'ALL', values: [] },
      locale: { mode: 'ALL', values: [] },
      channel: { mode: 'EXACT_SET', values: ['human_web', 'agent_mcp', 'api_protocol'] },
    },
    subsystems = ['S02', 'S04', 'S06', 'S07', 'S22'],
    notAfterUtcMs = NOW_UTC_MS + 600_000,
    notAfterTx = NOW_TX + 100,
  }) => {
    const body: CapabilityTokenBody = {
      token_id: id,
      issuer: rootPrincipal,
      subject: proposerPrincipal,
      actions,
      lattice_scope: latticeScope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: subsystems },
        node_prefixes: ['/'],
        max_blast_radius_tier: 'LOW',
      },
      not_before_tx: 0,
      not_after_tx: notAfterTx,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: notAfterUtcMs,
      max_delegation_depth: 1,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-${id}`,
    };
    const token_digest = computeCapabilityTokenDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, rootPrincipal, rootKp.privateKeyHex),
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root: { principal: rootPrincipal, kp: rootKp },
    verifier: { principal: verifierPrincipal, kp: verifierKp },
    responder: { principal: responderPrincipal, kp: responderKp },
    proposer: { principal: proposerPrincipal, kp: proposerKp },
    makeToken,
    makeFrontierWithRevoked,
  };
}

function makeDogfoodRequest(params: {
  routePath: string;
  coord?: LatticeCoord;
  entityIds?: string[];
  capToken: CapabilityToken;
  frontier: RevocationFrontier;
  sessionId?: string;
}): DogfoodRouteRequest {
  const coord = params.coord ?? OBJECTCORE_WEB_COORD;
  return {
    route_path: params.routePath,
    branch_id: 'trunk',
    lattice_coord: coord,
    eval_time_ns: EVAL_TIME_NS,
    cap_token: params.capToken,
    query_request: {
      session_id: params.sessionId ?? 'sess-web-dogfood-001',
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: EVAL_TIME_NS,
      lattice_coord: coord,
      entity_ids: params.entityIds ?? [],
      surface_route: params.routePath,
      include_parity_proof: true,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: params.capToken,
      revocation_frontier: params.frontier,
    },
  };
}

describe('@objectcore/objectcore-web (S22 OC-CTR-BOOT-001)', () => {
  it('aligns with OC-CTR-BOOT-001 metadata and seeds Day-1 objectcore.ai routes into S02', () => {
    expect(OC_CTR_BOOT_001_METADATA.owner_subsystem).toBe('S22');
    expect(
      OC_CTR_BOOT_001_METADATA.operations.some((op) => op.name === 'ServeDogfoodSurface')
    ).toBe(true);

    const u = makeWebTestUniverse();
    const surface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });

    const seedToken = u.makeToken({
      id: 'tok-seed-01',
      actions: ['OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-LATTICE-WRITE', 'OC-CAP-BOOT-SERVE'],
    });
    const seeded = surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: seedToken,
      },
      { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS }
    );

    expect(seeded.branch_id).toBe('trunk');
    expect(seeded.registered_routes).toEqual(['/', '/protocols']);
    expect(seeded.registered_transports).toEqual(['OCAP', 'MCP', 'A2A']);
    expect(seeded.node_count).toBe(4);
    expect(seeded.edge_count).toBe(1);
    expect(surface.listRoutes().map((r) => r.route_path)).toEqual(['/', '/protocols']);
  });

  it('serves deterministic ServeDogfoodSurface projections with verified ProofBundle and parity', () => {
    const u = makeWebTestUniverse();
    const emitted: ObjectCoreWebEvent[] = [];
    const surface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
      onEvent: (ev) => emitted.push(ev),
    });

    const allToken = u.makeToken({
      id: 'tok-serve-full',
      actions: [
        'OC-CAP-BOOT-SERVE',
        'OC-CAP-GRAPH-READ',
        'OC-CAP-GRAPH-WRITE',
        'OC-CAP-GRAPH-LATTICE-WRITE',
        'OC-CAP-SURF-COMPILE',
        'OC-CAP-SURF-PROVE',
        'OC-CAP-SURF-READ',
        'OC-CAP-PROOF-COMPILE',
        'OC-CAP-PROOF-VERIFY-CLAIM',
        'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
        'OC-CAP-PROOF-READ',
        'OC-CAP-PROTO-QUERY',
      ],
    });

    const ctx = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS };
    surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: allToken,
      },
      ctx
    );

    const req = makeDogfoodRequest({
      routePath: '/',
      capToken: allToken,
      frontier: u.frontier,
    });

    const proj1 = surface.ServeDogfoodSurface(req, ctx);
    const proj2 = surface.ServeDogfoodSurface(req, ctx);

    expect(proj1.route_path).toBe('/');
    expect(contentDigestEquals(proj1.human_ir_digest, proj2.human_ir_digest)).toBe(true);
    expect(
      contentDigestEquals(proj1.agent_surface.agent_ir_digest, proj2.agent_surface.agent_ir_digest)
    ).toBe(true);
    expect(
      contentDigestEquals(proj1.response_envelope.response_digest, proj2.response_envelope.response_digest)
    ).toBe(true);
    expect(proj1.agent_surface.claim_evidence_graph.length).toBe(1);
    expect(proj1.agent_surface.claim_evidence_graph[0]!.claim_id).toBe(
      'claim:zero-backdoor-substrate'
    );
    expect(proj1.response_envelope.proof_receipts.length).toBeGreaterThanOrEqual(3);
    expect(proj1.response_envelope.parity_proof_digest).not.toBeNull();

    // Verify S01 signature on DeterministicResponseEnvelope
    const sigCheck = VerifySignature({
      digest: proj1.response_envelope.response_digest,
      signature: proj1.response_envelope.responder_signature,
      signer: u.responder.principal,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_utc_ms: NOW_UTC_MS,
    });
    expect(sigCheck.valid).toBe(true);

    // Check dual-surface bundle & parity proof details
    const full = surface.projectDualSurfaceRoute(req, ctx);
    expect(full.parity_proof.claim_bijection_verified).toBe(true);
    expect(full.parity_proof.affordance_bijection_verified).toBe(true);
    expect(full.parity_proof.policy_parity_verified).toBe(true);
    expect(full.proof_verification.valid).toBe(true);
    expect(full.proof_verification.verified_receipt_count).toBe(3);

    // Independent bundle verification
    const bundleCheck = surface.verifyProjectedRouteBundle(
      full.proof_bundle,
      full.human_ir,
      full.agent_ir,
      { now_tx: NOW_TX, now_utc_ms: NOW_UTC_MS, cap_token: allToken },
      ctx
    );
    expect(bundleCheck.valid).toBe(true);

    expect(emitted.some((e) => e.event_id === 'OC-EVT-WEB-SURFACE-PROJECTED')).toBe(true);
  });

  it('renders semantic HTML5 and canonical OC-CANON-JSON-v1 via content negotiation with XSS escaping', () => {
    const u = makeWebTestUniverse();
    const surface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });

    const token = u.makeToken({
      id: 'tok-render-01',
      actions: [
        'OC-CAP-BOOT-SERVE',
        'OC-CAP-GRAPH-READ',
        'OC-CAP-GRAPH-WRITE',
        'OC-CAP-GRAPH-LATTICE-WRITE',
        'OC-CAP-SURF-PROVE',
        'OC-CAP-PROOF-READ',
      ],
    });
    const ctx = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS };

    surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
        custom_routes: [
          {
            route_path: '/xss-test',
            title: 'Docs <script>alert(1)</script>',
            nodes: [
              {
                node_id: 'spec:xss-node',
                node_kind: 'SpecNode',
                payload: {
                  route_path: '/xss-test',
                  title: 'Heading <img src=x onerror=alert(1)>',
                  summary: 'Body with "quotes" & <tags>',
                  component_kind: 'ArticleSection',
                },
              },
            ],
          },
        ],
      },
      ctx
    );

    expect(negotiateResponseFormat('text/html,application/json', 'auto')).toBe('html');
    expect(negotiateResponseFormat('application/json, text/html', 'auto')).toBe('json');
    expect(negotiateResponseFormat('text/html', 'agent-json')).toBe('json');
    expect(escapeHtml('<script>"test\'&')).toBe('&lt;script&gt;&quot;test&#39;&amp;');

    const req = makeDogfoodRequest({
      routePath: '/xss-test',
      capToken: token,
      frontier: u.frontier,
    });

    const htmlResp = surface.renderRouteResponse(
      {
        route_request: req,
        format: 'auto',
        accept_header: 'text/html',
      },
      ctx
    );
    expect(htmlResp.status).toBe(200);
    expect(htmlResp.format).toBe('html');
    expect(htmlResp.content_type).toBe('text/html; charset=utf-8');
    expect(htmlResp.body).toContain('<!DOCTYPE html>');
    expect(htmlResp.body).toContain('<main id="landmark-main" role="main">');
    expect(htmlResp.body).toContain('objectcore:tx-commit-hash');
    expect(htmlResp.body).toContain('objectcore:human-ir-digest');
    expect(htmlResp.body).toContain('objectcore:agent-ir-digest');
    expect(htmlResp.body).not.toContain('<script>');
    expect(htmlResp.body).not.toContain('<img src=x');
    expect(htmlResp.body).toContain('&lt;script&gt;alert(1)&lt;/script&gt;');
    expect(htmlResp.headers['x-objectcore-dom-digest']).toBe(htmlResp.dom_digest.digest_hex);

    const jsonResp = surface.renderRouteResponse(
      {
        route_request: req,
        format: 'auto',
        accept_header: 'application/json',
      },
      ctx
    );
    expect(jsonResp.status).toBe(200);
    expect(jsonResp.format).toBe('json');
    expect(jsonResp.content_type).toBe('application/json; charset=utf-8');
    const parsed = JSON.parse(jsonResp.body) as Record<string, unknown>;
    expect(parsed.schema).toBe('OC-SCHEMA-BOOT-DogfoodRouteProjection@v1.0');
    expect(parsed.route_path).toBe('/xss-test');
    expect(parsed.agent_surface).toBeDefined();
    expect(parsed.parity_proof).toBeDefined();
    expect(parsed.proof_bundle).toBeDefined();
  });

  it('fails closed on unauthorized capabilities, revoked tokens, lattice mismatches, and surface drift', () => {
    const u = makeWebTestUniverse();
    const events: ObjectCoreWebEvent[] = [];
    const surface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
      onEvent: (e) => events.push(e),
    });

    const validToken = u.makeToken({
      id: 'tok-valid',
      actions: ['OC-CAP-BOOT-SERVE', 'OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-LATTICE-WRITE'],
    });
    const ctx = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS };
    surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: validToken,
      },
      ctx
    );

    // 1. Missing OC-CAP-BOOT-SERVE action
    const wrongActionToken = u.makeToken({
      id: 'tok-wrong-action',
      actions: ['OC-CAP-GRAPH-READ'],
    });
    expect(() =>
      surface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/',
          capToken: wrongActionToken,
          frontier: u.frontier,
        }),
        ctx
      )
    ).toThrow(/E_BOOT_UNAUTHORIZED_CAPABILITY/);

    // 2. Wrong brand scope
    const wrongScopeToken = u.makeToken({
      id: 'tok-wrong-scope',
      actions: ['OC-CAP-BOOT-SERVE'],
      latticeScope: {
        brand: { mode: 'EXACT_SET', values: ['other-brand.example'] },
        region: { mode: 'ALL', values: [] },
        locale: { mode: 'ALL', values: [] },
        channel: { mode: 'ALL', values: [] },
      },
    });
    expect(() =>
      surface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/',
          capToken: wrongScopeToken,
          frontier: u.frontier,
        }),
        ctx
      )
    ).toThrow(/E_BOOT_UNAUTHORIZED_CAPABILITY/);

    // 3. Expired token
    const expiredToken = u.makeToken({
      id: 'tok-expired',
      actions: ['OC-CAP-BOOT-SERVE'],
      notAfterUtcMs: NOW_UTC_MS - 1,
    });
    expect(() =>
      surface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/',
          capToken: expiredToken,
          frontier: u.frontier,
        }),
        ctx
      )
    ).toThrow(/E_BOOT_UNAUTHORIZED_CAPABILITY/);

    // 4. Revoked token via RevocationFrontier
    const frontierRevokingValid = u.makeFrontierWithRevoked([validToken.token_digest]);
    const revokedSurface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: frontierRevokingValid,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });
    expect(() =>
      revokedSurface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/',
          capToken: validToken,
          frontier: frontierRevokingValid,
        }),
        ctx
      )
    ).toThrow(/E_BOOT_UNAUTHORIZED_CAPABILITY/);

    // 5. Coordinate mismatch between request and query_request
    const mismatchedReq = makeDogfoodRequest({
      routePath: '/',
      capToken: validToken,
      frontier: u.frontier,
    });
    mismatchedReq.query_request.lattice_coord = OBJECTCORE_MCP_COORD;
    expect(() => surface.ServeDogfoodSurface(mismatchedReq, ctx)).toThrow(/E_BOOT_SURFACE_DRIFT/);

    // 6. Pinned snapshot drift detection
    const staleTxHash = digestOf('branch', { stale: true });
    surface.pinRouteSnapshot('/', staleTxHash);
    expect(() =>
      surface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/',
          capToken: validToken,
          frontier: u.frontier,
        }),
        ctx
      )
    ).toThrow(/E_BOOT_SURFACE_DRIFT/);
    expect(events.some((e) => e.event_id === 'OC-EVT-WEB-SURFACE-DRIFT')).toBe(true);
    surface.clearRoutePin('/');

    // 7. Tampered ProofBundle parity witness fails verification
    const full = surface.projectDualSurfaceRoute(
      makeDogfoodRequest({ routePath: '/', capToken: validToken, frontier: u.frontier }),
      ctx
    );
    const tamperedBundle = {
      ...full.proof_bundle,
      parity_witnesses: [
        {
          ...full.proof_bundle.parity_witnesses[0]!,
          semantic_equivalence_passed: false,
        },
      ],
    };
    expect(() =>
      surface.verifyProjectedRouteBundle(tamperedBundle, full.human_ir, full.agent_ir, {}, ctx)
    ).toThrow(/E_BOOT_SURFACE_DRIFT/);

    // 8. Ungrounded normative ClaimNode fails proof gate with E_BOOT_SURFACE_DRIFT
    surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS + 1_000_000,
        cap_token: validToken,
        custom_routes: [
          {
            route_path: '/ungrounded-claim',
            title: 'Ungrounded Claim Route',
            nodes: [
              {
                node_id: 'claim:missing-evidence',
                node_kind: 'ClaimNode',
                payload: {
                  title: 'Unsupported Claim',
                  polarity: 'NORMATIVE',
                  requires_citation: true,
                },
              },
            ],
          },
        ],
      },
      ctx
    );
    expect(() =>
      surface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/ungrounded-claim',
          capToken: validToken,
          frontier: u.frontier,
        }),
        ctx
      )
    ).toThrow(/E_BOOT_SURFACE_DRIFT/);
  });

  it('projects MCP resources, signed A2A Agent Cards, OCAP CBOR frames, and enforces S07 session checks', () => {
    const u = makeWebTestUniverse();
    const extRegistry = createExtensionRegistry();
    const mcpAdapter = createMcpProtocolAdapter({
      extensionRegistry: extRegistry,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      requireTcbVerification: false,
    });

    const surface = createObjectCoreWebSurface({
      mcpAdapter,
      extensionRegistry: extRegistry,
      requireActiveProtocolSession: true,
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });

    const token = u.makeToken({
      id: 'tok-proto-01',
      actions: [
        'OC-CAP-BOOT-SERVE',
        'OC-CAP-GRAPH-READ',
        'OC-CAP-GRAPH-WRITE',
        'OC-CAP-GRAPH-LATTICE-WRITE',
        'OC-CAP-PROTO-QUERY',
        'OC-CAP-SURF-COMPILE',
        'OC-CAP-SURF-PROVE',
        'OC-CAP-SURF-READ',
      ],
    });
    const ctx = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS };
    surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      ctx
    );

    // Without active S07 MCP session, requireActiveProtocolSession fails closed with E_BOOT_SESSION_INVALID
    try {
      surface.ServeDogfoodSurface(
        makeDogfoodRequest({
          routePath: '/',
          coord: OBJECTCORE_MCP_COORD,
          capToken: token,
          frontier: u.frontier,
          sessionId: 'nonexistent-session',
        }),
        ctx
      );
      expect.unreachable('Expected E_BOOT_SESSION_INVALID');
    } catch (err) {
      expect(err).toBeInstanceOf(ContractError);
      expect((err as ContractError).code).toBe('E_BOOT_SESSION_INVALID');
    }

    // Without requireActiveProtocolSession, MCP/A2A/OCAP surface projections work directly
    const standaloneSurface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });
    standaloneSurface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: token,
      },
      ctx
    );

    const mcpReq = makeDogfoodRequest({
      routePath: '/',
      coord: OBJECTCORE_MCP_COORD,
      capToken: token,
      frontier: u.frontier,
    });

    // 1. MCP resource projection
    const mcpProjection = standaloneSurface.projectMcpSurfaceResource(mcpReq, ctx);
    expect(mcpProjection.resources.length).toBeGreaterThan(0);
    const parsedUri = parseMcpSurfaceResourceUri(mcpProjection.resources[0]!.uri);
    expect(parsedUri.coord).toEqual(OBJECTCORE_MCP_COORD);
    expect(parsedUri.txHex).toBe(mcpProjection.tx_commit_hash.digest_hex);

    // 2. Signed A2A Agent Card projection
    const card = standaloneSurface.projectA2aAgentCard(
      mcpReq,
      {
        agent_id: 'oc:agent:objectcore-web',
        name: 'objectcore.ai Public Surface Agent',
      },
      ctx
    );
    const cardCheck = verifyAgentCard(card, {
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      nowUtcMs: NOW_UTC_MS,
    });
    expect(cardCheck.valid).toBe(true);
    expect(card.skills.length).toBeGreaterThan(0);

    // 3. OCAP CBOR frame projection
    const ocapFrame = standaloneSurface.encodeOcapSurfaceFrame(mcpReq, undefined, ctx);
    expect(ocapFrame.encoded_bytes.byteLength).toBeGreaterThan(0);
    const decoded = decodeOcapFrame(ocapFrame.encoded_bytes);
    expect(decoded.protocol_family).toBe('OCAP');
    expect(decoded.operation).toBe('ExecuteQuery');
  });

  it('supports least-privilege OC-CAP-BOOT-SERVE tokens, pinRouteSnapshot digest drift, and emergency freeze enforcement', () => {
    const u = makeWebTestUniverse();
    const seedToken = u.makeToken({
      id: 'tok-seed-lp',
      actions: ['OC-CAP-GRAPH-WRITE', 'OC-CAP-GRAPH-LATTICE-WRITE'],
      latticeScope: {
        brand: { mode: 'ALL', values: [] },
        region: { mode: 'ALL', values: [] },
        locale: { mode: 'ALL', values: [] },
        channel: { mode: 'ALL', values: [] },
      },
    });
    const bootServeOnlyToken = u.makeToken({
      id: 'tok-boot-serve-only',
      actions: ['OC-CAP-BOOT-SERVE'],
      subsystems: ['S22'],
    });

    const surface = createObjectCoreWebSurface({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });
    const ctx = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS };
    const seeded = surface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: seedToken,
      },
      ctx
    );

    const req = makeDogfoodRequest({
      routePath: '/',
      capToken: bootServeOnlyToken,
      frontier: u.frontier,
    });
    const proj = surface.ServeDogfoodSurface(req, ctx);
    expect(proj.route_path).toBe('/');
    expect(contentDigestEquals(proj.tx_commit_hash, seeded.tx_commit_hash)).toBe(true);

    // Pin human_ir_digest and verify drift detection on wrong human/agent digest
    surface.pinRouteSnapshot(
      '/',
      proj.tx_commit_hash,
      digestOf('ir-bundle', { wrong_human: true })
    );
    expect(() => surface.ServeDogfoodSurface(req, ctx)).toThrow(/E_BOOT_SURFACE_DRIFT/);
    surface.clearRoutePin('/');

    surface.pinRouteSnapshot(
      '/',
      proj.tx_commit_hash,
      proj.human_ir_digest,
      digestOf('ir-bundle', { wrong_agent: true })
    );
    expect(() => surface.ServeDogfoodSurface(req, ctx)).toThrow(/E_BOOT_SURFACE_DRIFT/);
    surface.clearRoutePin('/');

    // Emergency freeze fails closed when enforceFreezeOnRead is true
    const frozenSurface = createObjectCoreWebSurface({
      enforceFreezeOnRead: true,
      policyContract: {
        policy_id: 'pol:objectcore.ai',
        m_of_n_threshold: 1,
        eligible_root_count_n: 1,
        root_key_set: u.rootKeySet,
        role_bindings: [],
        immutable_l0_packages: ['@objectcore/tcb-kernel'],
        emergency_frozen: true,
        policy_digest: digestOf('root-set', { pol: 'frozen' }),
        quorum_attestation: {
          attestation_id: 'att-pol-frozen',
          ceremony_kind: 'GENESIS_BOOT',
          target_digest: digestOf('root-set', { pol: 'frozen' }),
          policy_id: 'pol:objectcore.ai',
          threshold_m: 1,
          eligible_root_count_n: 1,
          root_set_digest: u.rootKeySet.root_set_digest,
          nonce: 'nonce-pol-frozen',
          issued_at_tx: NOW_TX,
          expires_at_tx: NOW_TX + 100,
          issued_at_utc_ms: NOW_UTC_MS,
          expires_at_utc_ms: NOW_UTC_MS + 60_000,
          signatures: [],
        },
      },
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.frontier,
      trustedVerifiers: u.trustedVerifiers,
      verifierPrincipal: u.verifier.principal,
      verifierPrivateKey: u.verifier.kp.privateKeyHex,
      responderPrincipal: u.responder.principal,
      responderPrivateKey: u.responder.kp.privateKeyHex,
      proposerPrincipalId: u.proposer.principal.id,
    });
    frozenSurface.seedDefaultObjectCoreRoutes(
      {
        valid_window: VALID_WINDOW,
        eval_time_ns: EVAL_TIME_NS,
        cap_token: seedToken,
      },
      ctx
    );
    expect(() => frozenSurface.ServeDogfoodSurface(req, ctx)).toThrow(/E_BOOT_SURFACE_DRIFT/);
  });
});
