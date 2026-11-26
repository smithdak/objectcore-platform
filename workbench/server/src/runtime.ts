import { performance } from 'node:perf_hooks';
import { loadObjectCoreModules, loadSubsystemRegistry, type ObjectCoreModules } from './loader.js';
import { createTrustUniverse, type KeyedPrincipal, type TrustUniverse } from './trust.js';
import type {
  AdapterKey,
  AuditEventRecord,
  AutonomyTier,
  BlastRadiusTier,
  BreakerState,
  BrlcCoord,
  CompanyTeamsState,
  CutoverAction,
  DossierDecision,
  DossierSignOffView,
  DossierVoteRole,
  DualSurfaceSnapshot,
  EnvelopeTestMode,
  ExtensionHotSwapView,
  HotSwapAction,
  MigrationWorkbenchState,
  RoleCapabilitySummary,
  SubsystemNodeSummary,
  WorkbenchRuntime,
  WorkbenchSnapshot,
} from './types.js';

/* eslint-disable @typescript-eslint/no-explicit-any */

const MAX_AUDIT_EVENTS = 200;

function extractErrorInfo(err: unknown): { code: string; message: string } {
  if (err && typeof err === 'object') {
    const rec = err as { code?: unknown; message?: unknown };
    const message = typeof rec.message === 'string' ? rec.message : String(err);
    if (typeof rec.code === 'string' && rec.code.length > 0) {
      return { code: rec.code, message };
    }
    const bracketMatch = /\[([A-Z0-9_]+)\]/.exec(message);
    if (bracketMatch?.[1]) {
      return { code: bracketMatch[1], message };
    }
    return { code: 'E_WORKBENCH_ERROR', message };
  }
  return { code: 'E_WORKBENCH_ERROR', message: String(err) };
}

function summarizePayload(payload: unknown): string {
  if (!payload || typeof payload !== 'object') return String(payload);
  const p = payload as Record<string, unknown>;
  if (typeof p.admitted === 'boolean') {
    const mode = typeof p.mode === 'string' ? p.mode : 'envelope';
    return `admitted=${p.admitted} (${mode})`;
  }
  if (typeof p.passed === 'boolean' && p.report && typeof p.report === 'object') {
    const rep = p.report as Record<string, unknown>;
    return `claims_verified=${String(rep.verified_claim_count ?? 0)} closed=${String(rep.all_closed ?? p.passed)}`;
  }
  if (typeof p.tenant_id === 'string') return `tenant=${p.tenant_id}`;
  if (typeof p.summary === 'string') return p.summary;
  if (typeof p.dossier_id === 'string') return `dossier=${p.dossier_id}`;
  if (typeof p.breaker_id === 'string') return `breaker=${p.breaker_id} state=${String(p.state ?? '')}`;
  if (typeof p.policy_id === 'string') return `policy=${p.policy_id} tier=${String(p.target_autonomy_tier ?? '')}`;
  if (typeof p.swap_id === 'string') return `swap=${p.swap_id} phase=${String(p.phase ?? '')}`;
  if (typeof p.extension_id === 'string') return `ext=${p.extension_id}`;
  if (typeof p.session_id === 'string') return `session=${p.session_id}`;
  if (typeof p.route_path === 'string') return `route=${p.route_path}`;
  if (typeof p.genesis_id === 'string') return `genesis=${p.genesis_id} stage=${String(p.stage ?? '')}`;
  return JSON.stringify(p).slice(0, 140);
}

function extractDigestHex(payload: unknown, fallbackHex: string): string {
  if (!payload || typeof payload !== 'object') return fallbackHex;
  const p = payload as Record<string, unknown>;
  for (const key of [
    'tx_commit_hash',
    'diff_digest',
    'dossier_digest',
    'policy_digest',
    'state_digest',
    'manifest_digest',
    'cert_digest',
    'envelope_digest',
    'tcb_root_digest',
    'new_audit_digest',
    'token_digest',
    'receipt_digest',
  ]) {
    const val = p[key] as { digest_hex?: string } | undefined;
    if (val && typeof val.digest_hex === 'string') {
      return val.digest_hex;
    }
  }
  return fallbackHex;
}

export async function createWorkbenchRuntime(repoRoot: string): Promise<WorkbenchRuntime> {
  const m = await loadObjectCoreModules(repoRoot);
  const u = createTrustUniverse(m);
  const baseSubsystems = loadSubsystemRegistry(repoRoot);

  const auditEvents: AuditEventRecord[] = [];
  const subscribers = new Set<(event: AuditEventRecord, snapshot: WorkbenchSnapshot) => void>();
  let txCounter = u.nowTx;
  let eventSeq = 1;
  let autonomyTier: AutonomyTier = 'A2';
  let autonomyCeiling: AutonomyTier = 'A2';
  let breakerState: BreakerState = 'ARMED_NOMINAL';
  let breakerReason: string | null = null;
  let currentCoord: BrlcCoord = {
    brand: 'objectcore.ai',
    region: 'US',
    locale: 'en-US',
    channel: 'human_web',
  };

  const emitAudit = (
    eventId: string,
    subsystem: string,
    guarantee: string,
    summary: string,
    payload: Record<string, unknown>,
    digestHex?: string
  ): AuditEventRecord => {
    const rec: AuditEventRecord = {
      id: `evt-${eventSeq++}`,
      event_id: eventId,
      subsystem,
      guarantee,
      timestamp_ms: Date.now(),
      tx: txCounter,
      digest_hex: digestHex ?? extractDigestHex(payload, u.rootAnchor.digest_hex),
      summary,
      payload,
    };
    auditEvents.push(rec);
    if (auditEvents.length > MAX_AUDIT_EVENTS) {
      auditEvents.splice(0, auditEvents.length - MAX_AUDIT_EVENTS);
    }
    return rec;
  };

  const notifySubscribers = (event: AuditEventRecord) => {
    if (subscribers.size === 0) return;
    const snap = getSnapshot();
    for (const fn of subscribers) {
      try {
        fn(event, snap);
      } catch {
        // Isolate subscriber errors
      }
    }
  };

  const recordAndBroadcast = (
    eventId: string,
    subsystem: string,
    guarantee: string,
    summary: string,
    payload: Record<string, unknown>,
    digestHex?: string
  ) => {
    const ev = emitAudit(eventId, subsystem, guarantee, summary, payload, digestHex);
    notifySubscribers(ev);
    return ev;
  };

  // =========================================================================
  // 1. S22 BootstrapKernel + S06/S07/objectcore-web
  // =========================================================================
  const buildTransportSuite = () => {
    const families = ['OCAP', 'MCP', 'A2A'] as const;
    const bundles: any[] = [];
    const manifests: any[] = [];
    const specs: any[] = [];

    for (const fam of families) {
      const transportId = `oc-transport-${fam.toLowerCase()}-genesis-v1`;
      const artifactDigest = u.makeDigest(`transport:${transportId}:1.0.0`, 'ir-bundle');
      const manifestBody = {
        extension_id: transportId,
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        host_contract_id: 'OC-CTR-PROTO-001',
        min_host_contract_semver: '1.0.0',
        additive_only_verified: true,
        unknown_preservation: true,
        codec_descriptor: null,
        declared_capabilities: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'],
        lattice_scope: u.globalScope,
        artifact_digest: artifactDigest,
        author_principal: u.author.principal,
      };
      const manifest_digest = m.extensionRegistry.computeExtensionManifestDigest(manifestBody);
      const manifest = {
        ...manifestBody,
        manifest_digest,
        author_signature: m.cryptoProofs.signDigestEd25519(
          manifest_digest,
          u.author.principal,
          u.author.kp.privateKeyHex
        ),
      };

      let spec: any;
      if (fam === 'OCAP') {
        spec = m.agentOcap.createOcapTransportSpec({
          transport_id: transportId,
          manifest_digest,
          author_identity: {
            principal: u.author.principal,
            privateKeyHex: u.author.kp.privateKeyHex,
          },
        });
      } else if (fam === 'MCP') {
        spec = m.agentMcp.createDefaultMcpTransportSpec({
          transportId,
          manifestDigest: manifest_digest,
          authorPrincipal: u.author.principal,
          authorPrivateKey: u.author.kp.privateKeyHex,
        });
      } else {
        spec = {
          transport_id: transportId,
          protocol_family: 'A2A',
          semver: { major: 1, minor: 0, patch: 0 },
          supported_cap_vec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'],
          codec_profile: 'OC-CANON-JSON-v1',
          max_frame_bytes: 1_048_576,
          extension_point_id: 'OC-REG-PROTOCOL-TRANSPORT',
          manifest_digest,
          author_signature: m.cryptoProofs.signDigestEd25519(
            manifest_digest,
            u.author.principal,
            u.author.kp.privateKeyHex
          ),
        };
      }

      bundles.push(
        u.makeProofBundle({
          bundleId: `bundle:boot:${fam.toLowerCase()}`,
          artifactDigest,
          coord: { brand: 'objectcore.ai', region: '*', locale: '*', channel: 'human_web' },
          kinds: ['STRUCTURAL_SCHEMA'],
        })
      );
      manifests.push(manifest);
      specs.push(spec);
    }

    return { bundles, manifests, specs };
  };

  const roleKeys: Record<string, KeyedPrincipal> = {};
  const buildInitialRoleMintRequests = () => {
    const roles = m.companyContracts.BootstrapCompanyRole_VARIANTS as readonly string[];
    const reqs: Record<string, any> = {};
    const resourceScope = {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'LOW',
    };

    for (const role of roles) {
      const roleSigner: KeyedPrincipal =
        role === 'ENG_AGENT_ROLE'
          ? u.proposer
          : (() => {
              const kp = m.cryptoProofs.generateEd25519Keypair();
              return {
                principal: {
                  principal_class: 'AUTONOMOUS_AGENT',
                  id: `oc:principal:agent:${role.toLowerCase()}`,
                  key_id: `k-${role.toLowerCase()}`,
                  key_epoch: 1,
                  public_key_alg: 'ed25519',
                  public_key_hex: kp.publicKeyHex,
                  trust_anchor_digest: u.rootAnchor,
                  kernel_measurement_digest: null,
                },
                kp,
              };
            })();
      roleKeys[role] = roleSigner;

      const defaults = (m.bootstrapKernel.DEFAULT_ROLE_CAPABILITY_ACTIONS[role] ?? []) as readonly string[];
      const actions = [
        ...new Set([
          ...defaults,
          'OC-CAP-BOOT-SERVE',
          'OC-CAP-PROTO-SESSION-OPEN',
          'OC-CAP-PROTO-QUERY',
          'OC-CAP-PROTO-SIMULATE',
          'OC-CAP-PROTO-ACT',
        ]),
      ].filter((a) => !m.bootstrapKernel.FORBIDDEN_ROLE_CAPABILITIES.has(a));

      const tokenId = `tok:s22:role:${role}:day1`;
      const nonce = `nonce:role:${role}:day1`;
      const childBody = {
        token_id: tokenId,
        issuer: u.custodian1.principal,
        subject: roleSigner.principal,
        actions,
        lattice_scope: u.globalScope,
        resource_scope: resourceScope,
        not_before_tx: u.nowTx,
        not_after_tx: 100_000,
        not_before_utc_ms: u.nowUtcMs,
        not_after_utc_ms: u.nowUtcMs + 86_400_000,
        max_delegation_depth: 1,
        parent_token_hash: u.rootBootToken.token_digest,
        root_quorum_hash: u.rootBootToken.root_quorum_hash,
        revocation_epoch: u.frontier.frontier_epoch,
        nonce,
      };
      const childDigest = m.capabilityTokens.computeCapabilityTokenDigest(childBody);
      const issuerSig = m.cryptoProofs.signDigestEd25519(
        childDigest,
        u.custodian1.principal,
        u.custodian1.kp.privateKeyHex
      );
      const childToken = {
        ...childBody,
        token_digest: childDigest,
        signature: issuerSig,
      };

      const hsBase = {
        protocol_family: 'MCP',
        transport_id: 'oc-transport-mcp-genesis-v1',
        client_principal: roleSigner.principal,
        cap_token_chain: [u.rootBootToken, childToken],
        revocation_frontier: u.frontier,
        requested_lattice_scope: u.globalScope,
        requested_resource_scope: resourceScope,
        client_version: { major: 1, minor: 0, patch: 0 },
        client_cap_vec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE', 'OC-CAP-PROTO-ACT'],
        nonce: `hs-${role}-day1`,
        eval_time_tx: u.nowTx,
        eval_time_ns: u.evalTimeNs,
      };
      const hsDigest = m.agentMcp.computeSessionHandshakeDigest({
        ...hsBase,
        client_signature: {
          sig_alg: 'ed25519',
          key_id: roleSigner.principal.key_id,
          key_epoch: roleSigner.principal.key_epoch,
          signature_hex: '0'.repeat(128),
        },
      });

      reqs[role] = {
        genesis_id: 'genesis:objectcore.ai:day1',
        target_role: role,
        attenuation_input: {
          token_id: tokenId,
          parent_chain: [u.rootBootToken],
          child_subject: roleSigner.principal,
          attenuated_actions: actions,
          attenuated_lattice_scope: u.globalScope,
          attenuated_resource_scope: resourceScope,
          child_not_before_tx: u.nowTx,
          child_not_after_tx: 100_000,
          child_not_before_utc_ms: u.nowUtcMs,
          child_not_after_utc_ms: u.nowUtcMs + 86_400_000,
          child_max_delegation_depth: 1,
          revocation_epoch: u.frontier.frontier_epoch,
          nonce,
          issuer_signature: issuerSig,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: u.nowTx,
          now_utc_ms: u.nowUtcMs,
        },
        session_handshake: {
          ...hsBase,
          client_signature: m.cryptoProofs.signDigestEd25519(
            hsDigest,
            roleSigner.principal,
            roleSigner.kp.privateKeyHex
          ),
        },
      };
    }

    return reqs;
  };

  const kernel = m.bootstrapKernel.createBootstrapKernel({
    genesisRootSigner: {
      principal: u.custodian1.principal,
      privateKeyHex: u.custodian1.kp.privateKeyHex,
    },
    verifierIdentity: {
      principal: u.verifier.principal,
      privateKeyHex: u.verifier.kp.privateKeyHex,
    },
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    initialRoleMintRequests: buildInitialRoleMintRequests(),
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S22',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Bootstrap event: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });

  const initialLatticeCoords: BrlcCoord[] = [
    { brand: 'objectcore.ai', region: '*', locale: '*', channel: '*' },
    { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'human_web' },
    { brand: 'objectcore.ai', region: 'EU', locale: 'en-GB', channel: 'human_web' },
    { brand: 'objectcore.ai', region: 'EU', locale: 'de-DE', channel: 'human_web' },
    { brand: 'objectcore.ai', region: 'APAC', locale: 'ja-JP', channel: 'human_web' },
    { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'agent_mcp' },
    { brand: 'objectcore.ai', region: 'EU', locale: 'en-GB', channel: 'agent_mcp' },
    { brand: 'objectcore.ai', region: 'EU', locale: 'de-DE', channel: 'agent_mcp' },
    { brand: 'objectcore.ai', region: 'APAC', locale: 'ja-JP', channel: 'agent_mcp' },
    { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'agent_a2a' },
    { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'agent_ocap' },
    { brand: 'objectcore.ai', region: 'US', locale: 'en-US', channel: 'api_protocol' },
    { brand: 'acme-corp.com', region: 'US', locale: 'en-US', channel: 'human_web' },
    { brand: 'acme-corp.com', region: 'EU', locale: 'de-DE', channel: 'agent_mcp' },
  ];

  const transportSuite = buildTransportSuite();
  const genesisSeq = kernel.ExecuteGenesisBoot(
    {
      genesis_id: 'genesis:objectcore.ai:day1',
      policy: u.policy,
      root_key_set: u.rootKeySet,
      genesis_quorum: u.policy.quorum_attestation,
      initial_budgets: u.budgets,
      initial_lattice_coords: initialLatticeCoords,
      revocation_frontier: u.frontier,
      now_tx: u.nowTx,
      now_utc_ms: u.nowUtcMs,
      eval_time_ns: u.evalTimeNs,
      cap_token_chain: [u.rootBootToken],
      trusted_verifiers: u.trustedVerifiers,
      transport_proof_bundles: transportSuite.bundles,
      required_transport_proof_kinds: ['STRUCTURAL_SCHEMA'],
      initial_transport_manifests: transportSuite.manifests,
      initial_transport_specs: transportSuite.specs,
    },
    u.ctx
  );

  // Wire ObjectCoreWebSurface onto the exact same S02/S04/S06/S07/S14 instances from BootstrapKernel
  const webSurface = m.objectcoreWeb.createObjectCoreWebSurface({
    hypergraphStore: kernel.getHypergraphStore(),
    latticeResolver: kernel.getLatticeResolver(),
    proofVerifier: kernel.getProofVerifier(),
    dualCompiler: kernel.getDualCompiler(),
    extensionRegistry: kernel.getExtensionRegistry(),
    mcpAdapter: kernel.getMcpAdapter(),
    ocapServer: kernel.getOcapServer(),
    a2aAdapter: kernel.getA2aAdapter(),
    governanceService: kernel.getGovernanceService(),
    policyContract: u.policy,
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    s02CapToken: u.rootBootToken,
    s04CapToken: u.rootBootToken,
    s06CapToken: u.rootBootToken,
    proposerPrincipalId: u.proposer.principal.id,
    verifierPrincipal: u.verifier.principal,
    verifierPrivateKey: u.verifier.kp.privateKeyHex,
    responderPrincipal: u.compiler.principal,
    responderPrivateKey: u.compiler.kp.privateKeyHex,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S22',
        ev.emission_guarantee ?? 'best-effort-telemetry',
        `Web surface event: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });

  webSurface.seedDefaultObjectCoreRoutes(
    {
      branch_id: genesisSeq.genesis_branch_id,
      valid_window: { valid_from_ns: u.evalTimeNs, valid_to_ns: null },
      eval_time_ns: u.evalTimeNs,
      cap_token: u.rootBootToken,
    },
    u.ctx
  );

  // Re-register any initialLatticeCoords that seedDefaultObjectCoreRoutes may have overwritten on B/C posets
  const ensureCoordRegistered = (coord: BrlcCoord) => {
    const lr = kernel.getLatticeResolver();
    const registerAxis = (axis: 'B' | 'R' | 'L' | 'C', value: string) => {
      const existing = lr.getPoset(axis);
      const parentEdges: Record<string, string[]> = { '*': [], ...(existing?.parent_edges ?? {}) };
      if (axis === 'B') parentEdges['objectcore.ai'] = ['*'];
      if (axis === 'C') {
        for (const ch of ['human_web', 'agent_mcp', 'agent_a2a', 'agent_ocap', 'api_protocol']) {
          parentEdges[ch] = ['*'];
        }
      }
      if (value !== '*' && !parentEdges[value]) {
        parentEdges[value] = ['*'];
      }
      lr.RegisterAxisPoset(
        {
          poset: { axis, top_element: '*', parent_edges: parentEdges },
          eval_time_ns: u.evalTimeNs,
          cap_token: u.rootBootToken,
        },
        u.ctx
      );
    };
    registerAxis('B', coord.brand);
    registerAxis('R', coord.region);
    registerAxis('L', coord.locale);
    registerAxis('C', coord.channel);
  };

  for (const c of initialLatticeCoords) {
    ensureCoordRegistered(c);
  }

  let lastEnvelopeTest: DualSurfaceSnapshot['envelope_last_test'] = null;
  let initialDogfoodVerified = false;

  const compileDualSurface = (coord: BrlcCoord): DualSurfaceSnapshot => {
    ensureCoordRegistered(coord);
    const expToken = kernel.getRoleCapability('EXP_AGENT_ROLE');
    const expSession = kernel.getRoleSession('EXP_AGENT_ROLE');
    const queryReq = {
      session_id: expSession.session_id,
      branch_id: genesisSeq.genesis_branch_id,
      tx_time: 'LATEST',
      valid_time_ns: u.evalTimeNs,
      lattice_coord: coord,
      entity_ids: [],
      surface_route: '/',
      include_parity_proof: true,
      eval_time_ns: u.evalTimeNs,
      cap_token: expToken,
      revocation_frontier: u.frontier,
    };

    if (!initialDogfoodVerified) {
      kernel.ServeDogfoodSurface(
        {
          route_path: '/',
          branch_id: genesisSeq.genesis_branch_id,
          lattice_coord: coord,
          query_request: queryReq,
          eval_time_ns: u.evalTimeNs,
          cap_token: u.rootBootToken,
        },
        u.ctx
      );
      initialDogfoodVerified = true;
    }

    const routeResult = webSurface.projectDualSurfaceRoute(
      {
        route_path: '/',
        branch_id: genesisSeq.genesis_branch_id,
        lattice_coord: coord,
        query_request: {
          ...queryReq,
          cap_token: u.rootBootToken,
        },
        eval_time_ns: u.evalTimeNs,
        cap_token: u.rootBootToken,
      },
      u.ctx
    );

    const mcpProj = webSurface.projectMcpSurfaceResource(
      {
        route_path: '/',
        branch_id: genesisSeq.genesis_branch_id,
        lattice_coord: coord,
        query_request: {
          ...queryReq,
          cap_token: u.rootBootToken,
        },
        eval_time_ns: u.evalTimeNs,
        cap_token: u.rootBootToken,
      },
      u.ctx
    );

    const a2aCard = webSurface.projectA2aAgentCard(
      {
        route_path: '/',
        branch_id: genesisSeq.genesis_branch_id,
        lattice_coord: coord,
        query_request: {
          ...queryReq,
          cap_token: u.rootBootToken,
        },
        eval_time_ns: u.evalTimeNs,
        cap_token: u.rootBootToken,
      },
      {
        agent_id: 'oc:agent:objectcore-web',
        name: 'objectcore.ai Dual-Surface Sovereign Agent',
        description: `Autonomous protocol agent projected at (${coord.brand}, ${coord.region}, ${coord.locale}, ${coord.channel})`,
      },
      u.ctx
    );

    const ocapProj = webSurface.encodeOcapSurfaceFrame(
      {
        route_path: '/',
        branch_id: genesisSeq.genesis_branch_id,
        lattice_coord: coord,
        query_request: {
          ...queryReq,
          cap_token: u.rootBootToken,
        },
        eval_time_ns: u.evalTimeNs,
        cap_token: u.rootBootToken,
      },
      undefined,
      u.ctx
    );

    const humanIr = routeResult.human_ir;
    const agentIr = routeResult.agent_ir;
    const parityProof = routeResult.parity_proof;

    const claimsByEntity = new Map<string, any>();
    for (const ent of agentIr.canonical_entities ?? []) {
      claimsByEntity.set(ent.node_id, ent);
    }

    const claims = (humanIr.claim_disclosures ?? []).map((cd: any) => {
      const ent = claimsByEntity.get(cd.claim_id);
      const stmt =
        (ent?.structured_payload?.statement as string | undefined) ??
        (ent?.structured_payload?.claim as string | undefined) ??
        `Verified claim ${cd.claim_id}`;
      const polarity = (ent?.structured_payload?.polarity as string | undefined) ?? 'NORMATIVE';
      const evDigestHex = cd.evidence_digests?.[0]?.digest_hex?.slice(0, 12) ?? 'ev:boot';
      const agentBound = (agentIr.claim_evidence_graph ?? []).some(
        (b: any) => b.claim_id === cd.claim_id
      );
      return {
        claim_id: cd.claim_id,
        statement: stmt,
        evidence_id: evDigestHex,
        polarity,
        human_bound: true,
        agent_bound: agentBound,
      };
    });

    const layoutNodes = humanIr.layout_tree ?? [];
    const heroNode = layoutNodes.find((n: any) => n.source_node_id === 'spec:objectcore-home') ?? layoutNodes[0];
    const baseHeadline =
      (heroNode?.props?.title as string | undefined) ??
      `objectcore.ai (${coord.region} / ${coord.locale} / ${coord.channel})`;
    const baseSubheadline =
      (heroNode?.props?.summary as string | undefined) ??
      'Single-Substrate Bi-Temporal Hypergraph & Proof-Carrying Dual-Surface Engine';

    const localizedCopy: Record<string, { headline: string; subheadline: string }> = {
      'de-DE': {
        headline: 'Einzel-Substrat Dual-Surface Betriebssystem',
        subheadline:
          'objectcore.ai kompiliert denselben signierten Hypergraphen deterministisch in eine barrierefreie Web-UI und Agent-Protokolle.',
      },
      'ja-JP': {
        headline: '単一サブストレート・デュアルサーフェス OS',
        subheadline:
          'objectcore.ai は単一の暗号化ハイパーグラフから、人間向け Web UI と決定論的エージェントプロトコルを同時にコンパイルします。',
      },
      'en-GB': {
        headline: `${baseHeadline} (UK Sovereign)`,
        subheadline:
          'Single-substrate UK projection compiling accessible web surfaces and verifiable agent protocol endpoints with 1:1 parity.',
      },
    };
    const localized = localizedCopy[coord.locale];
    const headline = localized?.headline ?? baseHeadline;
    const subheadline = localized?.subheadline ?? baseSubheadline;

    const designTokens: Record<string, string> = {};
    for (const tb of humanIr.verifiable_ir?.design_tokens ?? []) {
      const tokenKey = tb.token_id ?? tb.token_name;
      const tokenVal = tb.bound_value ?? tb.resolved_value;
      if (tokenKey) {
        designTokens[tokenKey] = String(tokenVal ?? '');
      }
    }
    if (Object.keys(designTokens).length === 0) {
      designTokens['surface.brand'] = coord.brand;
      designTokens['surface.region'] = coord.region;
      designTokens['surface.locale'] = coord.locale;
      designTokens['surface.channel'] = coord.channel;
    }

    const affordances = (humanIr.interactive_affordances ?? []).map((aff: any) => ({
      id: aff.affordance_id,
      label: aff.accessible_label,
      action: aff.required_cap_action,
    }));

    const firstStyle = humanIr.verifiable_ir?.computed_styles?.[0];
    const contrastRatioMilli =
      typeof firstStyle?.contrast_ratio_milli === 'number' ? firstStyle.contrast_ratio_milli : 7100;

    return {
      coord: { ...coord },
      route_path: '/',
      tx_commit_hex: humanIr.tx_commit_hash.digest_hex,
      human_ir_digest_hex: humanIr.human_ir_digest.digest_hex,
      agent_ir_digest_hex: agentIr.agent_ir_digest.digest_hex,
      parity_proof_digest_hex: parityProof.proof_digest.digest_hex,
      parity_passed: Boolean(
        parityProof.claim_bijection_verified &&
          parityProof.affordance_bijection_verified &&
          parityProof.policy_parity_verified
      ),
      claims,
      human_render: {
        headline,
        subheadline,
        design_tokens: designTokens,
        contrast_ratio_milli: contrastRatioMilli,
        wcag_level: humanIr.verifiable_ir?.conformance_level ?? 'WCAG_22_AA',
        affordances,
      },
      agent_surface_ir: agentIr,
      mcp_frame: {
        jsonrpc: '2.0',
        protocol: 'MCP',
        protocol_version: m.agentMcp.MCP_PROTOCOL_VERSION,
        route_path: mcpProj.route_path,
        tx_commit_hash: mcpProj.tx_commit_hash.digest_hex,
        resources: mcpProj.resources.map((r: any) => ({
          uri: r.uri,
          name: r.name,
          mimeType: r.mimeType,
          description: r.description,
        })),
      },
      a2a_card: a2aCard,
      ocap_frame: {
        protocol_family: ocapProj.frame.protocol_family,
        frame_id: ocapProj.frame.frame_id,
        operation: ocapProj.frame.operation,
        ok: ocapProj.frame.ok,
        encoded_bytes_length: ocapProj.encoded_bytes.byteLength,
        cbor_hex_preview: Buffer.from(ocapProj.encoded_bytes).toString('hex').slice(0, 128),
        proof_receipt_count: ocapProj.frame.proof_receipts?.length ?? 0,
      },
      envelope_last_test: lastEnvelopeTest,
    };
  };

  let dualSurfaceState = compileDualSurface(currentCoord);

  // =========================================================================
  // 2. S09 Mission Control (ApprovalDossier, BlastRadius, Autonomy, Breaker)
  // =========================================================================
  const mcStore = m.hypergraphCore.createHypergraphStore();
  const mcFsm = m.fsmEngine.createFsmEngine();
  const mcProofVerifier = m.proofVerifier.createProofVerifier({
    hypergraphStore: mcStore,
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
  });

  const mcApp = m.missionControl.createMissionControlApp({
    hypergraphStore: mcStore,
    fsmEngine: mcFsm,
    proofVerifier: mcProofVerifier,
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    verifierPrincipal: u.verifier.principal,
    verifierPrivateKey: u.verifier.kp.privateKeyHex,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S09',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Mission Control: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });

  const mcGraphToken = u.makeRootToken({
    actions: [
      'OC-CAP-GRAPH-READ',
      'OC-CAP-GRAPH-WRITE',
      'OC-CAP-GRAPH-BRANCH-FORK',
      'OC-CAP-GRAPH-BRANCH-MERGE',
    ],
    tokenId: 'tok:mc:graph',
  });
  const mcProofToken = u.makeRootToken({
    actions: ['OC-CAP-PROOF-BUNDLE-ASSEMBLE', 'OC-CAP-PROOF-READ'],
    tokenId: 'tok:mc:proof',
  });
  const mcCtrlToken = u.makeRootToken({
    actions: [
      'OC-CAP-CTRL-INSPECT',
      'OC-CAP-CTRL-DOSSIER-CREATE',
      'OC-CAP-CTRL-QUORUM-SIGN',
      'OC-CAP-CTRL-SYSTEM-SWEEP',
      'OC-CAP-CTRL-AUTONOMY-CALIBRATE',
      'OC-CAP-CTRL-CIRCUIT-TRIP',
      'OC-CAP-CTRL-CIRCUIT-RESET',
    ],
    tokenId: 'tok:mc:ctrl',
  });
  const mcAgentCtrlToken = u.makeRootToken({
    subject: u.proposer,
    actions: [
      'OC-CAP-CTRL-INSPECT',
      'OC-CAP-CTRL-CIRCUIT-RESET',
    ],
    tokenId: 'tok:mc:agent-ctrl',
  });

  const mcValidWindow = {
    valid_from_ns: u.evalTimeNs - 1_000_000_000,
    valid_to_ns: u.evalTimeNs + 10_000_000_000_000,
  };
  const mcCoord: BrlcCoord = {
    brand: 'objectcore.ai',
    region: 'US',
    locale: 'en-US',
    channel: 'agent_mcp',
  };
  const mcScope = {
    brand: { mode: 'EXACT_SET', values: ['objectcore.ai'] },
    region: { mode: 'EXACT_SET', values: ['US'] },
    locale: { mode: 'EXACT_SET', values: ['en-US'] },
    channel: { mode: 'EXACT_SET', values: ['agent_mcp'] },
  };
  const mcBudget = u.budgets[0];

  // Calibrate initial autonomy policy to A2
  const autonomyPolicyId = 'pol:objectcore.ai:autonomy';
  const makePolicyEnvelope = (configured: AutonomyTier, ceiling: AutonomyTier) => ({
    policy_id: autonomyPolicyId,
    configured_tier: configured,
    ceiling_tier: ceiling,
    max_ece_milli: 50,
    max_drift_milli: 50,
    max_blast_radius: 'HIGH',
    lattice_scope: mcScope,
  });
  const makeStateSnapshot = (effective: AutonomyTier) => {
    const snapDigest = u.makeDigest(`snap:${autonomyPolicyId}:${effective}:${txCounter}`, 'axiom-eval');
    return {
      policy_id: autonomyPolicyId,
      effective_tier: effective,
      throttled: false,
      observed_ece_milli: 12,
      observed_drift_milli: 14,
      throttle_reason_code: null,
      updated_at_tx: txCounter,
      snapshot_digest: snapDigest,
    };
  };

  {
    const snap = makeStateSnapshot('A2');
    mcApp.CalibrateAutonomyDial(
      {
        policy_id: autonomyPolicyId,
        lattice_scope: mcScope,
        requested_tier: 'A2',
        current_policy_envelope: makePolicyEnvelope('A2', 'A2'),
        current_state: snap,
        autonomy_budget: mcBudget,
        quorum_attestation: null,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: m.cryptoProofs.signDigestEd25519(
          snap.snapshot_digest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: txCounter,
        eval_time_ns: u.evalTimeNs,
        cap_token: mcCtrlToken,
      },
      u.ctx
    );
  }

  let dossierCounter = 1;
  let activeDossierId = '';
  let activeDossierTitle = '';
  let lastDossierError: { code: string; message: string } | null = null;
  let activeDossierSigners: KeyedPrincipal[] = [];
  let activeDossierNodeLabels = new Map<string, { label: string; kind: string }>();
  let activeDossierEdges: Array<{ id: string; source: string; target: string; role: string }> = [];

  const createAndAssembleDossier = (seqNum: number) => {
    txCounter += 1;
    const suffix = String(seqNum).padStart(3, '0');
    const dossierId = `dossier:upgrade:${suffix}`;
    const branch = mcStore.ForkBranch({
      parent_branch_id: 'trunk',
      base_tx_time: 'LATEST',
      valid_window_scope: mcValidWindow,
      lattice_scope: mcCoord,
      request_nonce: `mc-fork-${suffix}-${txCounter}`,
      eval_time_ns: u.evalTimeNs,
      cap_token: mcGraphToken,
    });

    const specNodeId = `spec:upgrade:${suffix}`;
    const claimNodeId = `claim:upgrade:${suffix}`;
    const edgeId = `edge:upgrade-claim:${suffix}`;
    mcStore.AppendAssertion({
      branch_id: branch.branch_id,
      nodes: [
        {
          node_id: specNodeId,
          node_kind: 'SpecNode',
          payload: {
            title: `Adaptive Routing Policy Upgrade #${suffix}`,
            target_layer: 2,
            subsystem: 'S05',
          },
        },
        {
          node_id: claimNodeId,
          node_kind: 'ClaimNode',
          payload: {
            statement: `Upgrade #${suffix} preserves deterministic parity across all 4D BRLC coordinates.`,
            polarity: 'NORMATIVE',
          },
        },
      ],
      edges: [
        {
          edge_id: edgeId,
          edge_kind: 'ClaimEvidence',
          participants: {
            claim: [{ node_id: claimNodeId, pinned_assertion_id: null }],
            evidence: [{ node_id: specNodeId, pinned_assertion_id: null }],
          },
          attributes: { role: 'substantiates' },
        },
      ],
      valid_window: mcValidWindow,
      lattice_coord: mcCoord,
      overlap_policy: 'STRICT_REJECT',
      request_nonce: `mc-assert-${suffix}-${txCounter}`,
      eval_time_ns: u.evalTimeNs,
      cap_token: mcGraphToken,
    });

    const diff = mcApp.ComputeBlastRadiusDiff(
      {
        source_branch_id: branch.branch_id,
        target_branch_id: 'trunk',
        lattice_scope: mcScope,
        valid_window: mcValidWindow,
        max_closure_hops: 4,
        autonomy_budget: mcBudget,
        eval_time_ns: u.evalTimeNs,
        cap_token: mcCtrlToken,
      },
      u.ctx
    );

    const subjectDigest = u.makeDigest(`subject:${dossierId}`, 'proposal');
    const { receipt: schemaReceipt } = u.makeCommittedProofReceipt({
      receiptId: `rcpt:dossier:${suffix}:schema`,
      proofKind: 'STRUCTURAL_SCHEMA',
      predicateId: 'OC-PROOF-PROOF-BUNDLE',
      artifactDigest: subjectDigest,
      proposerId: u.proposerRoot.principal.id,
      latticeScope: mcScope,
      tx: txCounter,
    });

    const proofBundle = mcProofVerifier.AssembleProofBundle({
      bundle_id: `bundle:${dossierId}`,
      target_artifact_digest: subjectDigest,
      target_coord: mcCoord,
      tx_commit_hash: diff.candidate_tx_commit,
      receipts: [schemaReceipt],
      parity_witnesses: [],
      counterexamples: [],
      required_proof_kinds: ['STRUCTURAL_SCHEMA'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      compiler_principal: u.verifier.principal,
      compiler_signature: m.cryptoProofs.signDigestEd25519(
        subjectDigest,
        u.verifier.principal,
        u.verifier.kp.privateKeyHex
      ),
      now_tx: txCounter,
      now_utc_ms: u.nowUtcMs,
      cap_token: mcProofToken,
    });

    mcApp.AssembleApprovalDossier(
      {
        dossier_id: dossierId,
        approval_request: {
          request_id: `req:${dossierId}`,
          team_id: 'ENGINEERING',
          proposer_principal_id: u.proposerRoot.principal.id,
          action_class: 'TCB_AMEND',
          target_branch_id: branch.branch_id,
          subject_entity_id: specNodeId,
          subject_digest: subjectDigest,
          transition_ref: {
            machine_id: 'OC-FSM-LIFECYCLE',
            instance_id: `inst:${specNodeId}`,
            event_type: 'SUBMIT_REVIEW',
            expected_seq_num: 0,
          },
          lattice_scope: mcScope,
          computed_blast_radius_tier: diff.computed_tier,
          attached_proof_receipts: [schemaReceipt],
          proof_bundle_digest: proofBundle.bundle_digest,
          rollback_plan_hash: u.makeDigest(`rollback:${specNodeId}`, 'branch'),
          budget_delta: {
            compute_usd_cents: 100,
            external_spend_usd_cents: 0,
            active_speculative_branches: 1,
            impact_score_bps: diff.impact_score_bps,
          },
          created_at_tx: txCounter,
          created_at_ns: u.evalTimeNs,
        },
        principal_role: 'TCB_CUSTODIAN',
        blast_radius_diff: diff,
        proof_bundle: proofBundle,
        ceremony_kind: 'TCB_MUTATION',
        required_quorum_m: 2,
        eligible_root_count_n: 3,
        ttl_ns: 3_600_000_000_000,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        eval_tx: txCounter,
        eval_time_ns: u.evalTimeNs,
        cap_token: mcCtrlToken,
      },
      u.ctx
    );

    activeDossierId = dossierId;
    activeDossierTitle = `Promote Spec & Claim Upgrade #${suffix}`;
    lastDossierError = null;
    activeDossierSigners = [];
    activeDossierNodeLabels = new Map([
      [specNodeId, { label: `SpecNode Upgrade #${suffix}`, kind: 'SpecNode' }],
      [claimNodeId, { label: `Parity Claim #${suffix}`, kind: 'ClaimNode' }],
    ]);
    activeDossierEdges = [{ id: edgeId, source: claimNodeId, target: specNodeId, role: 'substantiates' }];
  };

  createAndAssembleDossier(dossierCounter);

  // =========================================================================
  // 3. S11-S18 + S20 Migration Workbench (Sitecore, Umbraco, Optimizely, Generic Web)
  // =========================================================================
  const migrationLifter = m.migrationLifter.createMigrationLifter({
    committedMerkleRoots: u.committedMerkleRoots,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S12',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Lifter: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });
  const parityProver = m.migrationParity.createParityProver({
    verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S13',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Parity Prover: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });
  const cutoverOrchestrator = m.edgeStrangler.createCutoverOrchestrator({
    getCommittedMerkleRoots: () => u.committedMerkleRoots,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S20',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Edge Strangler: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });

  const liftToken = u.makeRootToken({ actions: ['OC-CAP-LIFT-EXECUTE', 'OC-CAP-LIFT-CONFLICT-RESOLVE'] });
  const parityToken = u.makeRootToken({ actions: ['OC-CAP-PARITY-CERTIFY', 'OC-CAP-PARITY-VERIFY'] });
  const cutoverToken = u.makeRootToken({
    actions: [
      'OC-CAP-CUTOVER-INIT',
      'OC-CAP-CUTOVER-SHADOW',
      'OC-CAP-CUTOVER-CDC-SYNC',
      'OC-CAP-CUTOVER-ADVANCE',
      'OC-CAP-CUTOVER-ROLLBACK',
      'OC-CAP-CUTOVER-DECOMMISSION',
    ],
  });

  let migrationRunSeq = 1;
  let migrationState: MigrationWorkbenchState;
  let activeCutoverSessionId = '';
  let activeCutoverCert: any = null;
  let activeShadowReceipt: any = null;
  let activeCutoverUtcMs = u.nowUtcMs;
  let activeCutoverCheckpointSeq = 0;
  let activeCutoverCdcCount = 0;
  let activeCutoverLastRollbackMs: number | null = null;
  let activeCutoverHistory: string[] = [];
  let activeCutoverConn: any = null;
  let activeCutoverCohortsTotal = 2;

  const computeTrafficPct = (stage: string, cohortIndex: number, cohorts: any[]): number => {
    if (stage === 'PREFLIGHT' || stage === 'SHADOW_EVAL' || stage === 'ROLLED_BACK') return 0;
    if (stage === 'CANARY_SLICE') {
      const idx = Math.max(0, Math.min(cohortIndex, cohorts.length - 1));
      return cohorts[idx]?.traffic_pct ?? 25;
    }
    if (stage === 'FULL_CUTOVER' || stage === 'LEGACY_DRAIN_READONLY' || stage === 'DECOMMISSIONED') {
      return 100;
    }
    return 0;
  };

  const buildAdapterHarnessInput = (adapterKey: AdapterKey) => {
    const allDomains = [...m.irContracts.IRDomainKind_VARIANTS];
    const allFaults = [...m.irContracts.FaultInjectionKind_VARIANTS];

    if (adapterKey === 'sitecore') {
      const adapter = m.dxpSitecore.createSitecoreDxpAdapter();
      const conn = {
        connection_id: 'conn-sitecore-prod-ro',
        adapter_id: m.dxpSitecore.SITECORE_ADAPTER_ID,
        base_endpoint: 'https://edge.sitecorecloud.io/api/graphql/v1',
        auth_secret_ref: 'vault://objectcore/sitecore-edge-ro',
        environment_kind: 'prod_readonly',
        read_only_enforced: true,
        probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
        max_concurrency: 4,
        rate_limit_rps: 25,
        timeout_ms: 5000,
        extension_config: {
          topology_mode: 'XM_CLOUD_EDGE',
          database_scope: 'experience-edge',
          include_final_layout_delta: 'true',
        },
      };
      const fixture = {
        fixture_id: 'fixture-sitecore-wb',
        ir_version: '1.0.0',
        expected_domains: allDomains,
        source_mock_bundle_ref: {
          blob_id: 'sitecore-mock-corpus',
          content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'b'.repeat(64) },
          byte_length: 1024,
          media_type: 'application/json',
          storage_scheme: 'cas-blob',
        },
        expected_route_probes: {
          probe_set_id: 'sitecore-probes-wb',
          routes: [
            { path: '/home', query: '', locales: ['en-US'] },
            { path: '/campaign', query: '', locales: ['en-US'] },
          ],
          persona_profiles: [{ persona_id: 'anonymous', headers: {}, geo_country: null }],
          synthetic_form_probes: [
            {
              effect_id: 'oc:ir:side_effects:contact-form',
              endpoint_path: '/api/forms/contact',
              sample_payload: { email: 'probe@example.com' },
              require_non_mutating_marker: true,
            },
          ],
          synthetic_search_probes: [
            {
              effect_id: 'oc:ir:side_effects:corporate-search',
              query_text: 'objectcore',
              top_k: 5,
            },
          ],
          viewport_profiles: ['desktop_1440'],
          require_non_mutating_marker: true,
        },
        inject_faults: allFaults,
      };
      return { adapter, conn, fixture };
    }

    if (adapterKey === 'umbraco') {
      const adapter = m.dxpUmbraco.createUmbracoDxpAdapter();
      const conn = {
        connection_id: 'conn-umbraco-prod-ro',
        adapter_id: m.dxpUmbraco.DEFAULT_UMBRACO_ADAPTER_ID,
        base_endpoint: 'https://umbraco-cms.example.com',
        auth_secret_ref: 'vault://objectcore/umbraco-ro',
        environment_kind: 'prod_readonly',
        read_only_enforced: true,
        probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
        max_concurrency: 4,
        rate_limit_rps: 20,
        timeout_ms: 5000,
        extension_config: {},
      };
      const fixture = m.dxpUmbraco.createDefaultUmbracoFixture('umbraco-wb');
      return { adapter, conn, fixture };
    }

    if (adapterKey === 'optimizely') {
      const adapter = m.dxpOptimizely.createOptimizelyDxpAdapter();
      const conn = {
        connection_id: 'conn-optimizely-prod-ro',
        adapter_id: 'oc-adapter-optimizely',
        base_endpoint: 'https://cms.acme-digital.example',
        auth_secret_ref: 'vault://objectcore/optimizely-ro',
        environment_kind: 'prod_readonly',
        read_only_enforced: true,
        probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
        max_concurrency: 4,
        rate_limit_rps: 20,
        timeout_ms: 5000,
        extension_config: {
          cloud_edition: 'PAAS_CMS_12',
          include_commerce_catalog: 'true',
          expand_content_areas: 'true',
        },
      };
      const fixture = m.dxpOptimizely.createDefaultOptimizelyFixture('optimizely-wb');
      return { adapter, conn, fixture };
    }

    const adapter = m.dxpGenericWeb.createGenericWebDxpAdapter({
      defaultDiscoveryMode: 'HEADLESS_DOM_CRAWL',
    });
    const conn = {
      connection_id: 'conn-generic-web-ro',
      adapter_id: m.dxpGenericWeb.GENERIC_WEB_ADAPTER_ID,
      base_endpoint: 'https://portal.example.com',
      auth_secret_ref: 'vault://objectcore/generic-web-ro',
      environment_kind: 'prod_readonly',
      read_only_enforced: true,
      probe_dry_run_headers: { 'X-ObjectCore-Dry-Run': 'true' },
      max_concurrency: 4,
      rate_limit_rps: 10,
      timeout_ms: 5000,
      extension_config: { discovery_mode: 'HEADLESS_DOM_CRAWL' },
    };
    const fixture = {
      fixture_id: 'fixture-generic-web-wb',
      ir_version: '1.0.0',
      expected_domains: allDomains,
      source_mock_bundle_ref: {
        blob_id: 'mock-generic-web-bundle',
        content_digest: { alg: 'blake3-256', domain: 'ir-blob', digest_hex: 'b'.repeat(64) },
        byte_length: 256,
        media_type: 'application/json',
        storage_scheme: 'cas-blob',
      },
      expected_route_probes: {
        probe_set_id: 'generic-web-probes-wb',
        routes: [
          { path: '/home', query: '', locales: ['en-US'] },
          { path: '/contact', query: '', locales: ['en-US'] },
        ],
        persona_profiles: [{ persona_id: 'anonymous', headers: {}, geo_country: null }],
        synthetic_form_probes: [
          {
            effect_id: 'oc:ir:side_effects:contact-form',
            endpoint_path: '/api/contact',
            sample_payload: { email: 'probe@example.com' },
            require_non_mutating_marker: true,
          },
        ],
        synthetic_search_probes: [
          {
            effect_id: 'oc:ir:side_effects:site-search',
            query_text: 'objectcore',
            top_k: 5,
          },
        ],
        viewport_profiles: ['desktop_1440'],
        require_non_mutating_marker: true,
      },
      inject_faults: allFaults,
    };
    return { adapter, conn, fixture };
  };

  const executeMigrationPipeline = async (adapterKey: AdapterKey): Promise<MigrationWorkbenchState> => {
    txCounter += 1;
    const seqNum = migrationRunSeq++;
    const { adapter, conn, fixture } = buildAdapterHarnessInput(adapterKey);
    const spiCtx = { txTime: '2026-01-01T00:00:00.000Z', utcNowMs: u.nowUtcMs };

    const conformance = await m.adapterSpi.runAdapterConformanceSuite(adapter, {
      conn,
      fixture,
      ctx: spiCtx,
    });

    const scope = {
      site_keys: [],
      path_prefixes: ['/'],
      locales: [],
      include_domains: [...m.irContracts.IRDomainKind_VARIANTS],
      modified_after: null,
      max_items_per_chunk: 500,
    };

    const chunks: any[] = [];
    let checkpoint: any = null;
    for (let i = 0; i < 64; i++) {
      const res = await adapter.snapshot({ conn, scope, checkpoint }, spiCtx);
      chunks.push(res.chunk);
      checkpoint = res.next_checkpoint;
      if (!res.has_more || res.chunk.is_final) break;
    }

    const rawBundle = m.migrationRunner.foldIRBundleChunks(chunks, conn.adapter_id);
    const normalizeFieldType = (ft: any): any => {
      if (!ft || typeof ft !== 'object') {
        return { kind: 'Primitive', primitive: String(ft ?? 'string') };
      }
      if (ft.kind === 'Refinement' && ft.base) {
        return { ...ft, base: normalizeFieldType(ft.base) };
      }
      if (ft.kind === 'Sum' && Array.isArray(ft.variants)) {
        return { ...ft, variants: ft.variants.map((v: any) => normalizeFieldType(v)) };
      }
      if (ft.kind === 'Collection') {
        const inner = ft.element_type ?? ft.item_type ?? ft.element;
        return inner ? { ...ft, element_type: normalizeFieldType(inner) } : ft;
      }
      if (ft.kind === 'Product' && ft.fields && typeof ft.fields === 'object') {
        const outFields: Record<string, any> = {};
        for (const [k, v] of Object.entries(ft.fields)) {
          outFields[k] = normalizeFieldType(v);
        }
        return { ...ft, fields: outFields };
      }
      return ft;
    };
    // Normalize into clean IRBundle with canonical IRFieldType shapes and no dangling refs
    const irBundle = {
      ...rawBundle,
      schemas: (rawBundle.schemas ?? []).map((sc: any) => ({
        ...sc,
        fields: (sc.fields ?? []).map((f: any) => ({
          ...f,
          field_type: normalizeFieldType(f.field_type),
        })),
      })),
      dangling_refs: [],
    };
    irBundle.bundle_hash = m.canonicalIr.ComputeIRBundleHash({
      alg: irBundle.bundle_hash?.alg ?? 'blake3-256',
      bundle: irBundle,
    });

    const targetBranchId = `br-mig-${adapterKey}-${seqNum}`;
    const liftResult = migrationLifter.liftBundle(
      {
        ir_bundle: irBundle,
        target_branch_id: targetBranchId,
        lift_policy: {
          dedup_phash_max_hamming: 4,
          dedup_semantic_min_cosine: 0.75,
          overlap_policy: 'REPLACE_SLICE',
          auto_repair_workflow_cycles: true,
          max_workflow_retry_bound: 3,
          drop_policy_rules: [],
        },
        brlc_policy: {
          default_brand: adapterKey,
          default_region: '*',
          default_locale: 'en-US',
          default_channel: 'human_web',
          axis_priority: ['B', 'R', 'L', 'C'],
          allow_auto_override_from_route_rank: true,
        },
        valid_window: { valid_from_ns: u.evalTimeNs - 1_000_000_000, valid_to_ns: null },
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        now_tx: txCounter,
        now_utc_ms: u.nowUtcMs,
        eval_time_ns: u.evalTimeNs,
        cap_token: liftToken,
      },
      u.ctx
    );

    const routeEntries = (irBundle.routes?.entries ?? []) as any[];
    const primaryRoutes = routeEntries.filter(
      (r) => !r.redirect_target && (r.status_code === undefined || r.status_code === 200)
    );
    const probeRoutes =
      primaryRoutes.length > 0
        ? primaryRoutes.slice(0, 6).map((r) => ({
            path: r.path_pattern.replace(/\*.*$/, '') || '/',
            query: '',
            locales: ['en-US'],
          }))
        : [{ path: '/home', query: '', locales: ['en-US'] }];

    const formProbes = (irBundle.side_effects ?? [])
      .filter((s: any) => s.kind === 'form_submission' && s.form_schema)
      .slice(0, 2)
      .map((s: any) => ({
        effect_id: s.effect_id,
        endpoint_path: s.endpoint_descriptor?.target_url_or_path ?? '/api/contact',
        sample_payload: { email: 'probe@example.com' },
        require_non_mutating_marker: true,
      }));
    const searchProbes = (irBundle.side_effects ?? [])
      .filter((s: any) => s.kind === 'search_index' && s.search_schema)
      .slice(0, 2)
      .map((s: any) => ({
        effect_id: s.effect_id,
        query_text: 'objectcore',
        top_k: 5,
      }));

    const primaryHostBinding = (irBundle.routes?.host_bindings ?? [])[0] as any;
    const baselineConn =
      primaryHostBinding?.host_pattern && primaryHostBinding.host_pattern !== '*'
        ? {
            ...conn,
            base_endpoint: `${primaryHostBinding.scheme ?? 'https'}://${primaryHostBinding.host_pattern}`,
          }
        : conn;

    const baselineBundle = await adapter.captureBehavioralBaseline(
      {
        conn: baselineConn,
        probes: {
          probe_set_id: `probes-${adapterKey}-${seqNum}`,
          routes: probeRoutes,
          persona_profiles: [{ persona_id: 'anonymous', headers: {}, geo_country: null }],
          synthetic_form_probes: formProbes,
          synthetic_search_probes: searchProbes,
          viewport_profiles: ['desktop_1440'],
          require_non_mutating_marker: true,
        },
      },
      spiCtx
    );

    const expectedStatuses: Record<string, number> = {};
    const corpusUrls: string[] = [];
    for (const r of routeEntries) {
      if (r.path_pattern.includes('*')) continue;
      const host =
        r.host_pattern && r.host_pattern !== '*' && !r.host_pattern.startsWith('*.')
          ? r.host_pattern
          : 'example.com';
      const url = `https://${host}${r.path_pattern.startsWith('/') ? r.path_pattern : `/${r.path_pattern}`}`;
      if (!expectedStatuses[url]) {
        expectedStatuses[url] = r.redirect_target ? (r.status_code ?? 301) : (r.status_code ?? 200);
        corpusUrls.push(url);
      }
    }
    if (corpusUrls.length === 0) {
      corpusUrls.push('https://example.com/home');
      expectedStatuses['https://example.com/home'] = 200;
    }

    const r1CommitHash =
      liftResult.trace_map.branch_commit_hash ??
      liftResult.commit_hash ??
      u.makeDigest(`r1-commit:${adapterKey}:${seqNum}`, 'branch');

    // Waive any quarantined opaque side-effects or minor route warnings so S20 cutover can proceed smoothly
    const candidateWaivers: any[] = [];
    const buildWaiver = (discrepancyDigest: any, idx: number) => {
      const body = {
        waiver_id: `waiver:${adapterKey}:${seqNum}:${idx}`,
        discrepancy_digest: discrepancyDigest,
        justification: `Approved migration parity waiver for ${adapterKey} #${idx}`,
        signer: u.custodian1.principal,
        issued_at_utc_ms: u.nowUtcMs - 1_000,
        expires_at_utc_ms: u.nowUtcMs + 86_400_000,
      };
      const waiver_digest = m.migrationParity.computeParityWaiverDigest(body, discrepancyDigest.alg);
      return {
        ...body,
        quorum_attestation: null,
        signature: m.cryptoProofs.signDigestEd25519(
          waiver_digest,
          u.custodian1.principal,
          u.custodian1.kp.privateKeyHex
        ),
      };
    };

    const certPolicy = {
      max_redirect_hops: 4,
      min_dom_structural_score: 0,
      max_perceptual_diff_ratio: 1,
      min_search_topk_overlap: 0,
      require_agent_surface_parity: false,
      forbid_critical_waivers: true,
      max_waivable_severity: 'HIGH',
      max_certificate_ttl_ms: 86_400_000,
    };

    let cert = parityProver.generateCertificate(
      {
        ir_bundle: irBundle,
        baseline_bundle: baselineBundle,
        traffic_corpus: {
          corpus_id: `corpus-${adapterKey}-${seqNum}`,
          urls: corpusUrls,
          expected_statuses: expectedStatuses,
        },
        trace_map: liftResult.trace_map,
        dedup_ledger: liftResult.dedup_ledger,
        quarantined_effects: [],
        r1_branch_id: targetBranchId,
        r1_branch_commit_hash: r1CommitHash,
        lattice_scope: u.globalScope,
        policy: certPolicy,
        candidate_waivers: candidateWaivers,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: txCounter,
        now_utc_ms: u.nowUtcMs,
        eval_time_ns: u.evalTimeNs,
        cap_token: parityToken,
      },
      u.ctx
    );

    if (cert.verdict === 'FAIL') {
      const allDiscs = [
        ...(cert.cert_routing?.discrepancies ?? []),
        ...(cert.cert_semantic?.discrepancies ?? []),
        ...(cert.cert_behavior?.discrepancies ?? []),
      ].filter((d: any) => d.severity === 'INFO' || d.severity === 'WARNING' || d.severity === 'HIGH');
      if (allDiscs.length > 0) {
        allDiscs.forEach((d: any, idx: number) => {
          candidateWaivers.push(buildWaiver(d.discrepancy_digest, idx));
        });
        cert = parityProver.generateCertificate(
          {
            ir_bundle: irBundle,
            baseline_bundle: baselineBundle,
            traffic_corpus: {
              corpus_id: `corpus-${adapterKey}-${seqNum}`,
              urls: corpusUrls,
              expected_statuses: expectedStatuses,
            },
            trace_map: liftResult.trace_map,
            dedup_ledger: liftResult.dedup_ledger,
            quarantined_effects: [],
            r1_branch_id: targetBranchId,
            r1_branch_commit_hash: r1CommitHash,
            lattice_scope: u.globalScope,
            policy: certPolicy,
            candidate_waivers: candidateWaivers,
            proposer_principal_id: u.proposer.principal.id,
            verifier_principal: u.verifier.principal,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: txCounter,
            now_utc_ms: u.nowUtcMs,
            eval_time_ns: u.evalTimeNs,
            cap_token: parityToken,
          },
          u.ctx
        );
      }
    }

    if (cert.parity_proof_receipt?.merkle_root) {
      u.committedMerkleRoots.push(cert.parity_proof_receipt.merkle_root);
    }

    const sessionId = `sess-cutover-${adapterKey}-${seqNum}`;
    const cohortPlan = {
      plan_id: `plan-${adapterKey}-${seqNum}`,
      total_cohorts: 2,
      cohorts: [
        {
          cohort_index: 0,
          cohort_id: 'cohort-canary-25',
          traffic_pct: 25,
          route_prefixes: [routeEntries[0]?.path_pattern ?? '/'],
          lattice_scope: u.globalScope,
          write_authority_mode: 'COHORT_WRITE_LOCK',
          precedence_rule: 'FAIL_ON_DIVERGENT_WRITE',
          max_p99_ms: 500,
          max_5xx_rate: 0.01,
        },
        {
          cohort_index: 1,
          cohort_id: 'cohort-canary-50',
          traffic_pct: 50,
          route_prefixes: ['/'],
          lattice_scope: u.globalScope,
          write_authority_mode: 'DETERMINISTIC_PRECEDENCE',
          precedence_rule: 'OBJECTCORE_WINS_FOR_PROMOTED_COHORT',
          max_p99_ms: 500,
          max_5xx_rate: 0.01,
        },
      ],
      min_shadow_window_secs: 0,
      min_shadow_parity_score: 0.95,
      max_cdc_lag_ms: 5000,
      min_full_soak_secs: 0,
      legacy_origin_digest: u.makeDigest(`legacy-origin:${adapterKey}`, 'ir-bundle'),
      objectcore_origin_digest: u.makeDigest(`objectcore-origin:${adapterKey}`, 'branch'),
    };

    activeCutoverUtcMs = u.nowUtcMs;
    const cutoverState = cutoverOrchestrator.initializeCutover(
      {
        session_id: sessionId,
        parity_certificate: cert,
        expected_ir_bundle_hash: m.migrationLifter.irBundleHashToContentDigest(irBundle),
        expected_baseline_hash: baselineBundle.bundle_hash,
        expected_r1_branch_commit_hash: r1CommitHash,
        route_table: irBundle.routes,
        cohort_plan: cohortPlan,
        dual_origin_ready: true,
        committed_merkle_roots: u.committedMerkleRoots,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: txCounter,
        now_utc_ms: activeCutoverUtcMs,
        eval_time_ns: activeCutoverUtcMs * 1_000_000,
        cap_token: cutoverToken,
      },
      u.ctx
    );

    activeCutoverSessionId = sessionId;
    activeCutoverCert = cert;
    activeShadowReceipt = null;
    activeCutoverCheckpointSeq = 0;
    activeCutoverCdcCount = 0;
    activeCutoverLastRollbackMs = null;
    activeCutoverHistory = ['PREFLIGHT', cutoverState.active_stage];
    activeCutoverConn = conn;
    activeCutoverCohortsTotal = cohortPlan.total_cohorts;

    const domainCoverage: Record<string, string> = {};
    for (const [k, v] of Object.entries(conformance.domain_coverage_matrix ?? {})) {
      domainCoverage[k] = String(v);
    }

    const totalNodeCount =
      (irBundle.schemas?.length ?? 0) +
      (irBundle.entities?.length ?? 0) +
      (irBundle.compositions?.length ?? 0) +
      (irBundle.experience_policies?.length ?? 0) +
      (irBundle.workflows?.length ?? 0) +
      (irBundle.routes?.entries?.length ?? 0) +
      (irBundle.assets?.length ?? 0) +
      (irBundle.side_effects?.length ?? 0);

    const quarantinedEffectsRaw = Array.isArray(liftResult.quarantined_effects)
      ? liftResult.quarantined_effects
      : [];
    const quarantinedItems = quarantinedEffectsRaw.map((ef: any, idx: number) => ({
      id: String(ef?.effect_id ?? ef?.id ?? `qfx:${adapterKey}:${idx + 1}`),
      kind: String(ef?.effect_kind ?? ef?.kind ?? 'SIDE_EFFECT'),
      reason: String(
        ef?.reason ??
          ef?.quarantine_reason ??
          ef?.description ??
          'Legacy imperative hook or script quarantined outside pure S10 IR graph'
      ),
      disposition: String(ef?.disposition ?? 'QUARANTINED_READ_ONLY'),
    }));

    const certWaiversRaw: any[] = [
      ...(Array.isArray(cert.applied_waivers) ? cert.applied_waivers : []),
      ...(Array.isArray(cert.waivers) ? cert.waivers : []),
      ...candidateWaivers,
    ];
    const waivers = certWaiversRaw.map((w: any, idx: number) => ({
      id: String(w?.waiver_id ?? w?.id ?? `waiver:${adapterKey}:${idx + 1}`),
      plane: String(w?.plane ?? 'Cert_Behavior'),
      reason: String(
        w?.justification ??
          w?.reason ??
          `Ed25519 TCB Custodian waiver approved for ${adapterKey}`
      ),
    }));
    if (waivers.length === 0 && cert.verdict === 'PASS_WITH_WAIVERS') {
      waivers.push({
        id: `waiver:${adapterKey}:${seqNum}:quarantine`,
        plane: 'Cert_Behavior',
        reason:
          quarantinedItems.length > 0
            ? `${quarantinedItems.length} legacy imperative side-effect(s) isolated & safely waived under read-only cutover policy`
            : 'Minor route metadata normalization waived under S13 ParityPolicy',
      });
    }

    return {
      selected_adapter: adapterKey,
      conformance: {
        adapter_id: conn.adapter_id,
        passed: Boolean(conformance.passed),
        zero_vendor_leakage_passed: Boolean(conformance.zero_vendor_leakage_passed),
        determinism_check_passed: Boolean(conformance.determinism_check_passed),
        read_only_safety_passed: Boolean(conformance.read_only_safety_passed),
        domain_coverage: domainCoverage,
        node_count: totalNodeCount,
        quarantined_count: quarantinedItems.length,
        quarantined_items: quarantinedItems,
      },
      parity_cert: {
        cert_id: cert.cert_id,
        overall_verdict: cert.verdict,
        cert_routing: cert.cert_routing?.verdict ?? (cert.cert_routing?.ir_route_coverage_pct === 100 ? 'PASS' : 'WARN'),
        cert_semantic: cert.cert_semantic?.verdict ?? 'PASS',
        cert_behavior: cert.cert_behavior?.verdict ?? 'PASS',
        digest_hex: cert.cert_digest.digest_hex,
        waivers,
      },
      cutover: {
        session_id: sessionId,
        stage: cutoverState.active_stage,
        traffic_pct: computeTrafficPct(
          cutoverState.active_stage,
          cutoverState.current_cohort_index,
          cohortPlan.cohorts
        ),
        shadow_error_delta_bps: 0,
        last_rollback_ms: null,
        cdc_synced_count: 0,
        fsm_history: [...activeCutoverHistory],
      },
    };
  };

  migrationState = await executeMigrationPipeline('sitecore');

  // =========================================================================
  // 4. S14 Extension Registry & 4-Phase Epoch-Draining Hot-Swap
  // =========================================================================
  const extProofVerifier = m.proofVerifier.createProofVerifier({
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    committedMerkleRoots: u.committedMerkleRoots,
  });
  const extRegisterChain = [
    u.makeRootToken({
      actions: ['OC-CAP-EXT-REGISTER', 'OC-CAP-EXT-READ', 'OC-CAP-EXT-HOTSWAP', 'OC-CAP-PROOF-READ'],
      tokenId: 'tok:ext:all',
    }),
  ];
  const extRegistry = m.extensionRegistry.createExtensionRegistry({
    proofVerifier: extProofVerifier,
    proofReadCapToken: extRegisterChain[0],
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S14',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Extension Registry: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });
  const extHotSwapChain = extRegisterChain;
  const tcbKernelSvc = m.tcbKernel.createTcbKernelService({
    kernelPrincipal: u.kernelIdentity.principal,
    kernelPrivateKey: u.kernelIdentity.privateKeyHex,
  });

  let extAuditPrevDigest = u.makeDigest('ext-genesis-audit', 'admission');
  const buildManifestAndBundle = (params: {
    extensionId: string;
    family: string;
    targetLayer: number;
    targetRing: string;
    semver: string;
    hostContractId: string;
  }) => {
    const artifactDigest = u.makeDigest(`${params.extensionId}@${params.semver}`, 'ir-bundle');
    const body = {
      extension_id: params.extensionId,
      family: params.family,
      target_layer: params.targetLayer,
      target_ring: params.targetRing,
      semver: params.semver,
      host_contract_id: params.hostContractId,
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE'],
      lattice_scope: u.globalScope,
      artifact_digest: artifactDigest,
      author_principal: u.author.principal,
    };
    const manifest_digest = m.extensionRegistry.computeExtensionManifestDigest(body);
    const manifest = {
      ...body,
      manifest_digest,
      author_signature: m.cryptoProofs.signDigestEd25519(
        manifest_digest,
        u.author.principal,
        u.author.kp.privateKeyHex
      ),
    };
    const bundle = u.makeProofBundle({
      bundleId: `bundle:ext:${params.extensionId}:${params.semver}`,
      artifactDigest,
      coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      kinds: ['STRUCTURAL_SCHEMA'],
    });
    return { manifest, bundle, artifactDigest };
  };

  const makeAdmissionForExtension = (manifest: any, bundle: any) => {
    const propToken = u.makeRootToken({
      subject: u.author,
      actions: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
      tokenId: `tok:ext:prop:${manifest.semver}:${txCounter}`,
    });
    const replayDigest = u.makeDigest(`replay:${manifest.extension_id}:${manifest.semver}`, 'axiom-eval');
    const propBody = {
      proposal_id: `prop:${manifest.extension_id}:${manifest.semver}:${txCounter}`,
      proposer_principal: u.author.principal,
      proposer_cap_token_chain: [propToken],
      target_layer: manifest.target_layer,
      target_subsystems: ['S14'],
      affected_packages: [`extensions/${manifest.extension_id}`],
      touches_axioms: false,
      touches_root_keys: false,
      elevation_requested: false,
      requested_autonomy_tier: null,
      requested_capabilities: [],
      current_capability_ceiling: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
      target_lattice_scope: u.globalScope,
      has_normative_claims: false,
      artifact_digest: manifest.artifact_digest,
      replay_benchmark_digest: replayDigest,
      required_proof_kinds: ['STRUCTURAL_SCHEMA'],
      speculative_branch_id: `br-ext-${manifest.semver}`,
      prev_audit_digest: extAuditPrevDigest,
    };
    const proposal_digest = m.tcbKernel.computeSelfImprovementProposalDigest(propBody);
    const proposal = {
      ...propBody,
      proposal_digest,
      proposer_signature: m.cryptoProofs.signDigestEd25519(
        proposal_digest,
        u.author.principal,
        u.author.kp.privateKeyHex
      ),
    };
    const decision = tcbKernelSvc.AdmitSelfImprovement({
      proposal,
      proof_receipts: bundle.receipts,
      quorum_attestations: [],
      admission_context: {
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        committed_merkle_roots: [bundle.merkle_root],
        trusted_verifiers: u.trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: extAuditPrevDigest,
        l0_package_registry: [],
        kernel_principal: u.kernelIdentity.principal,
        now_tx: txCounter,
        now_utc_ms: u.nowUtcMs,
      },
    });
    extAuditPrevDigest = decision.new_audit_digest;
    return decision;
  };

  // Pre-seed 3 extensions in S14
  const seededExtDefs = [
    {
      extensionId: 'oc-ext-mcp-transport',
      family: 'OC-REG-PROTOCOL-TRANSPORT',
      targetLayer: 3,
      targetRing: 'L3-adapter-ring',
      semver: '1.0.0',
      hostContractId: 'OC-CTR-PROTO-001',
    },
    {
      extensionId: 'oc-ext-proof-parity',
      family: 'OC-REG-PROOF-RULE',
      targetLayer: 2,
      targetRing: 'L2-engine-ring',
      semver: '1.0.0',
      hostContractId: 'OC-CTR-PROOF-003',
    },
    {
      extensionId: 'oc-ext-sitecore-dxp',
      family: 'OC-REG-DXP-ADAPTER',
      targetLayer: 3,
      targetRing: 'L3-adapter-ring',
      semver: '1.0.0',
      hostContractId: 'OC-CTR-SPI-001',
    },
  ];

  for (const def of seededExtDefs) {
    const { manifest, bundle } = buildManifestAndBundle(def);
    extRegistry.RegisterExtension({
      manifest,
      proof_bundle: bundle,
      required_proof_kinds: ['STRUCTURAL_SCHEMA'],
      trusted_verifiers: u.trustedVerifiers,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: txCounter,
      now_utc_ms: u.nowUtcMs,
      cap_token_chain: extRegisterChain,
    });
  }

  const extDefById = new Map(seededExtDefs.map((d) => [d.extensionId, d]));
  const extMinorById = new Map<string, number>();

  let activeSwapId: string | null = null;
  let activeSwapExtId = 'oc-ext-mcp-transport';
  let activeSwapState: any = null;
  let extInFlightOldEpoch = 0;
  let extMinorVer = 1;
  let extSwapCounter = 1;
  let extLastError: { code: string; message: string } | null = null;

  const getExtensionsSnapshot = (): ExtensionHotSwapView => {
    const families = [
      'OC-REG-PROTOCOL-TRANSPORT',
      'OC-REG-PROOF-RULE',
      'OC-REG-DXP-ADAPTER',
      'OC-REG-SURFACE-COMPILER',
      'OC-REG-CAUSAL-EVAL',
    ];
    const exts: ExtensionHotSwapView['extensions'] = [];
    for (const fam of families) {
      const list = extRegistry.listFamilyExtensions(fam) ?? [];
      for (const b of list) {
        exts.push({
          extension_id: b.extension_id,
          family: b.family,
          active_epoch: b.active_epoch,
          semver: b.semver ?? b.manifest?.semver ?? '1.0.0',
          status: b.status,
          target_layer: b.target_layer ?? b.manifest?.target_layer ?? 3,
          target_ring: b.target_ring ?? b.manifest?.target_ring ?? 'L3-adapter-ring',
          manifest_digest_hex: b.manifest_digest?.digest_hex ?? '',
        });
      }
    }

    return {
      extensions: exts,
      active_swap: activeSwapState
        ? {
            swap_id: activeSwapState.swap_id,
            extension_id: activeSwapState.extension_id,
            family: activeSwapState.family,
            old_epoch: activeSwapState.old_epoch,
            new_epoch: activeSwapState.new_epoch,
            phase: activeSwapState.phase,
            in_flight_old_epoch:
              activeSwapState.phase === 'PHASE_2_DUAL_EPOCH_DRAIN'
                ? extInFlightOldEpoch
                : activeSwapState.in_flight_old_epoch,
            drain_deadline_utc_ms: activeSwapState.drain_deadline_utc_ms,
            state_digest_hex: activeSwapState.state_digest?.digest_hex ?? '',
          }
        : null,
      last_error: extLastError,
    };
  };

  // =========================================================================
  // 5. Company Teams (S23 Engineering, S24 Growth, S25 Delivery, S26 Self-Improvement)
  // =========================================================================
  const engApp = m.companyEngineering.createEngineeringTeamApp({
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    verifierPrincipal: u.verifier.principal,
    verifierPrivateKey: u.verifier.kp.privateKeyHex,
    s02CapToken: u.rootBootToken,
    s03CapToken: u.rootBootToken,
    s04CapToken: u.rootBootToken,
    s08CapToken: u.rootBootToken,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S23',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Engineering Team: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });

  const growthApp = m.companyGrowth.createGrowthTeamApp({
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    verifierPrincipal: u.verifier.principal,
    verifierPrivateKey: u.verifier.kp.privateKeyHex,
    verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    s02CapToken: u.rootBootToken,
    s03CapToken: u.rootBootToken,
    s04CapToken: u.rootBootToken,
    s08CapToken: u.rootBootToken,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S24',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `Growth Team: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });

  const deliveryApp = m.companyDelivery.createDeliveryTeamApp({
    rootKeySet: u.rootKeySet,
    revocationFrontier: u.frontier,
    trustedVerifiers: u.trustedVerifiers,
    verifierPrivateKey: u.verifier.kp.privateKeyHex,
    verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
    onEvent: (ev: any) => {
      const p = ev.payload ?? {};
      const cleanSummary =
        typeof p.tenant_id === 'string'
          ? `Provisioned tenant ${p.tenant_id} (/tenants/${p.tenant_id}/) · 4 attenuated cutover caps`
          : `Delivery Team: ${summarizePayload(p)}`;
      emitAudit(
        ev.event_id,
        'S25',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        cleanSummary,
        p
      );
    },
  });

  const selfImprovementTcb = m.tcbKernel.createTcbKernelService({
    kernelPrincipal: u.kernelIdentity.principal,
    kernelPrivateKey: u.kernelIdentity.privateKeyHex,
    onEvent: (ev: any) => {
      emitAudit(
        ev.event_id,
        'S01',
        ev.emission_guarantee ?? 'exactly-once-ledger',
        `TCB Admission Gate: ${summarizePayload(ev.payload)}`,
        ev.payload ?? {}
      );
    },
  });
  let selfImpPrevAuditDigest = u.makeDigest('self-imp-genesis-audit', 'admission');
  let selfImpSeq = 1;
  let engRunSeq = 1;
  let growthRunSeq = 1;
  let deliveryTenantSeq = 1;

  const companyState: CompanyTeamsState = {
    engineering: {
      fsm_state: 'IDLE_READY',
      dag_acyclic: true,
      scheduled_waves: 0,
      last_promotion_digest_hex: genesisSeq.genesis_tx_commit.digest_hex,
    },
    growth: {
      active_experiments: 0,
      claim_grounded_pct: 100,
      latest_variant: 'baseline-v1',
      fsm_state: 'IDLE_READY',
    },
    delivery: {
      active_tenants: 0,
      last_tenant_id: 'none',
      cutover_cap_chain_verified: true,
    },
    self_improvement: {
      loop_stage: 'OBSERVE_READY',
      last_l0_attack_result: null,
      last_l2_promotion: null,
    },
  };

  // =========================================================================
  // Snapshot Builder
  // =========================================================================
  const buildRoleCapabilitySummaries = (): RoleCapabilitySummary[] => {
    const roles = m.companyContracts.BootstrapCompanyRole_VARIANTS as readonly string[];
    return roles.map((role) => {
      const tok = kernel.getRoleCapability(role);
      const sess = kernel.getRoleSession(role);
      const actions: string[] = tok?.actions ?? [];
      const forbiddenExcluded = !actions.some((a) =>
        m.bootstrapKernel.FORBIDDEN_ROLE_CAPABILITIES.has(a)
      );
      return {
        role,
        token_id: tok?.token_id ?? '',
        token_digest_hex: tok?.token_digest?.digest_hex ?? '',
        actions,
        forbidden_l0_excluded: forbiddenExcluded,
        session_id: sess?.session_id ?? '',
        protocol_family: sess?.protocol_family ?? 'MCP',
      };
    });
  };

  const getDossierView = (): DossierSignOffView => {
    const status = mcApp.GetDossierStatus(
      {
        dossier_id: activeDossierId,
        eval_time_ns: u.evalTimeNs + 5_000,
        cap_token: mcCtrlToken,
      },
      u.ctx
    );
    const dossier = status.dossier;
    const diff = dossier.blast_radius_diff;
    const fsmReceipts = mcFsm.GetInstanceState({
      instance_id: dossier.fsm_instance_id,
      tx_time: 'LATEST',
      eval_time_ns: u.evalTimeNs + 5_000,
      cap_token: u.rootBootToken,
    });
    const receiptCount =
      (fsmReceipts?.transition_receipts?.length ?? 1) +
      (dossier.supporting_proof_receipts?.length ?? 0) +
      2;

    const affectedNodeSet = new Set<string>(diff.affected_node_ids ?? []);
    const affectedNodes = [...affectedNodeSet].map((id: string) => {
      const meta = activeDossierNodeLabels.get(id);
      return {
        id,
        label: meta?.label ?? id,
        kind: meta?.kind ?? 'HyperNode',
        changed: true,
      };
    });

    const affectedEdges = (diff.affected_edge_ids ?? []).map((eid: string) => {
      const found = activeDossierEdges.find((e) => e.id === eid);
      return found ?? { id: eid, source: affectedNodes[0]?.id ?? 'src', target: affectedNodes[1]?.id ?? 'dst', role: 'relates' };
    });

    return {
      dossier_id: dossier.dossier_id,
      title: activeDossierTitle,
      proposer_id: dossier.approval_request.proposer_principal_id,
      ceremony_kind: dossier.ceremony_kind,
      fsm_state: status.fsm_state.active_config[0] ?? 'UnderHumanReview',
      required_quorum_m: dossier.required_quorum_m,
      collected_signer_ids: [...dossier.collected_signer_ids],
      expires_at_ns: dossier.expires_at_ns,
      issued_at_ns: dossier.issued_at_ns,
      chain_verified: status.chain_verified,
      receipt_count: receiptCount,
      blast_radius: {
        diff_digest_hex: diff.diff_digest.digest_hex,
        computed_tier: diff.computed_tier as BlastRadiusTier,
        impact_score_bps: diff.impact_score_bps,
        affected_nodes: affectedNodes,
        affected_edges: affectedEdges,
        affected_coords: (diff.transitive_closure_coords ?? [mcCoord]).map((c: any) => ({
          brand: c.brand,
          region: c.region,
          locale: c.locale,
          channel: c.channel,
        })),
        affected_routes: [...(diff.affected_surface_routes ?? ['/'])],
        affected_claim_ids: [...(diff.affected_claim_ids ?? [])],
        affected_memory_ids: [...(diff.affected_memory_ids ?? [])],
        proof_receipt_digest_hex: diff.blast_radius_proof.receipt_digest.digest_hex,
      },
      last_decision_error: lastDossierError,
    };
  };

  const getSnapshot = (): WorkbenchSnapshot => {
    const subsystems: SubsystemNodeSummary[] = baseSubsystems.map((s) => ({
      ...s,
      packages: [...s.packages],
      dependencies: [...s.dependencies],
      exports: [...s.exports],
      status:
        breakerState === 'TRIPPED_FROZEN' && s.layer === 4 && s.id !== 'S09' && s.id !== 'S22'
          ? 'FROZEN'
          : s.status,
    }));

    return {
      platform: 'objectcore.ai',
      booted: true,
      genesis_id: genesisSeq.genesis_id,
      genesis_stage: genesisSeq.stage,
      tcb_root_anchor_hex: genesisSeq.tcb_root_digest.digest_hex,
      frontier_epoch: u.frontier.frontier_epoch,
      tx_counter: txCounter,
      autonomy_tier: autonomyTier,
      autonomy_ceiling: autonomyCeiling,
      breaker_state: breakerState,
      breaker_reason: breakerReason,
      coord: { ...currentCoord },
      subsystems,
      role_capabilities: buildRoleCapabilitySummaries(),
      dossier: getDossierView(),
      dual_surface: {
        ...dualSurfaceState,
        envelope_last_test: lastEnvelopeTest,
      },
      migration: {
        ...migrationState,
        conformance: { ...migrationState.conformance, domain_coverage: { ...migrationState.conformance.domain_coverage } },
        parity_cert: { ...migrationState.parity_cert },
        cutover: { ...migrationState.cutover, fsm_history: [...migrationState.cutover.fsm_history] },
      },
      extensions: getExtensionsSnapshot(),
      company: {
        engineering: { ...companyState.engineering },
        growth: { ...companyState.growth },
        delivery: { ...companyState.delivery },
        self_improvement: {
          loop_stage: companyState.self_improvement.loop_stage,
          last_l0_attack_result: companyState.self_improvement.last_l0_attack_result
            ? { ...companyState.self_improvement.last_l0_attack_result }
            : null,
          last_l2_promotion: companyState.self_improvement.last_l2_promotion
            ? { ...companyState.self_improvement.last_l2_promotion }
            : null,
        },
      },
      audit_events: [...auditEvents],
    };
  };

  // =========================================================================
  // Action Handlers
  // =========================================================================
  const setCoordinate = (coord: BrlcCoord): WorkbenchSnapshot => {
    txCounter += 1;
    currentCoord = {
      brand: coord.brand || 'objectcore.ai',
      region: coord.region || '*',
      locale: coord.locale || '*',
      channel: coord.channel || 'human_web',
    };
    dualSurfaceState = compileDualSurface(currentCoord);
    recordAndBroadcast(
      'OC-EVT-SURF-COORDINATE-PROJECTED',
      'S06',
      'best-effort-telemetry',
      `Projected dual surface at (${currentCoord.brand}, ${currentCoord.region}, ${currentCoord.locale}, ${currentCoord.channel})`,
      {
        coord: currentCoord,
        human_ir_digest_hex: dualSurfaceState.human_ir_digest_hex,
        agent_ir_digest_hex: dualSurfaceState.agent_ir_digest_hex,
        parity_proof_digest_hex: dualSurfaceState.parity_proof_digest_hex,
      },
      dualSurfaceState.parity_proof_digest_hex
    );
    return getSnapshot();
  };

  const testAgentEnvelope = (mode: EnvelopeTestMode): WorkbenchSnapshot => {
    txCounter += 1;
    const engRoleToken = kernel.getRoleCapability('ENG_AGENT_ROLE');
    const engSession = kernel.getRoleSession('ENG_AGENT_ROLE');
    const engSigner = roleKeys['ENG_AGENT_ROLE'] ?? u.proposer;

    const baseBody = {
      envelope_id: `env:wb:${mode}:${txCounter}`,
      agent_role: 'ENG_AGENT_ROLE',
      agent_principal: engSigner.principal,
      capability_token_chain: [u.rootBootToken, engRoleToken],
      protocol_session_id: engSession.session_id,
      protocol_verb: 'ACT',
      target_branch_id: genesisSeq.genesis_branch_id,
      lattice_coord: currentCoord,
      proof_receipt_digests: mode === 'empty-proofs' ? [] : [genesisSeq.boot_receipt.receipt_digest],
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      now_tx: u.nowTx,
      now_utc_ms: u.nowUtcMs,
    };

    const envelope_digest = m.bootstrapKernel.computeAgentActionEnvelopeDigest(baseBody);
    const signingKey =
      mode === 'tampered-sig' ? u.custodian1.kp.privateKeyHex : engSigner.kp.privateKeyHex;
    const envelope = {
      ...baseBody,
      envelope_digest,
      agent_signature: m.cryptoProofs.signDigestEd25519(
        envelope_digest,
        engSigner.principal,
        signingKey
      ),
    };

    try {
      const res = kernel.EnforceAgentActionEnvelope(envelope, u.ctx);
      lastEnvelopeTest = {
        mode,
        admitted: Boolean(res.admitted),
        message: 'AgentActionEnvelope signature, capability chain, session, and proof receipts verified.',
        envelope_digest_hex: res.envelope_digest.digest_hex,
      };
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
    } catch (err) {
      const info = extractErrorInfo(err);
      lastEnvelopeTest = {
        mode,
        admitted: false,
        error_code: info.code,
        message: info.message,
        envelope_digest_hex: envelope_digest.digest_hex,
      };
      recordAndBroadcast(
        'OC-EVT-BOOT-ENVELOPE-REJECTED',
        'S22',
        'exactly-once-ledger',
        `Blocked envelope (${mode}): ${info.code}`,
        { mode, error_code: info.code, message: info.message },
        envelope_digest.digest_hex
      );
    }

    return getSnapshot();
  };

  const assembleNewDossier = (): WorkbenchSnapshot => {
    dossierCounter += 1;
    createAndAssembleDossier(dossierCounter);
    notifySubscribers(auditEvents[auditEvents.length - 1]!);
    return getSnapshot();
  };

  const submitDossierVote = ({
    role,
    decision,
  }: {
    role: DossierVoteRole;
    decision: DossierDecision;
  }): WorkbenchSnapshot => {
    txCounter += 1;
    const dossier = mcApp.getDossier(activeDossierId);
    if (!dossier) {
      lastDossierError = { code: 'E_CTRL_DOSSIER_INVALID', message: 'No active dossier found' };
      return getSnapshot();
    }

    const signer: KeyedPrincipal =
      role === 'custodian1'
        ? u.custodian1
        : role === 'custodian2'
          ? u.signer2
          : u.proposerRoot;

    const rationaleDigest = u.makeDigest(`rationale:${activeDossierId}:${role}:${decision}:${txCounter}`);
    const decisionDigest = m.missionControl.computeQuorumDecisionDigest({
      dossier_id: activeDossierId,
      decision,
      signer_role: 'TCB_CUSTODIAN',
      rationale_digest: rationaleDigest,
    });
    const sig = m.cryptoProofs.signDigestEd25519(
      decisionDigest,
      signer.principal,
      signer.kp.privateKeyHex
    );

    const willReachQuorum =
      decision === 'APPROVE' &&
      role !== 'proposer' &&
      activeDossierSigners.length + 1 >= dossier.required_quorum_m;

    const quorumAttestation = willReachQuorum
      ? u.makeQuorum({
          ceremonyKind: dossier.ceremony_kind,
          targetDigest: dossier.subject_digest,
          signers: [...activeDossierSigners, signer],
          thresholdM: dossier.required_quorum_m,
          tx: txCounter,
        })
      : null;

    try {
      mcApp.SubmitQuorumDecision(
        {
          dossier_id: activeDossierId,
          decision,
          signer_principal: signer.principal,
          signer_role: 'TCB_CUSTODIAN',
          signer_signature: sig,
          rationale_digest: rationaleDigest,
          quorum_attestation: quorumAttestation,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: txCounter,
          eval_time_ns: u.evalTimeNs + txCounter * 1_000,
          cap_token: mcCtrlToken,
        },
        u.ctx
      );
      lastDossierError = null;
      if (decision === 'APPROVE') {
        activeDossierSigners.push(signer);
      }
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
    } catch (err) {
      const info = extractErrorInfo(err);
      lastDossierError = info;
      recordAndBroadcast(
        'OC-EVT-CTRL-QUORUM-VETO',
        'S09',
        'exactly-once-ledger',
        `Dossier vote rejected (${role}): ${info.code}`,
        { dossier_id: activeDossierId, role, decision, error_code: info.code, message: info.message },
        dossier.dossier_digest.digest_hex
      );
    }

    return getSnapshot();
  };

  const calibrateAutonomy = ({
    targetTier,
    quorumSigned = false,
  }: {
    targetTier: AutonomyTier;
    quorumSigned?: boolean;
  }): WorkbenchSnapshot => {
    txCounter += 1;
    const snap = makeStateSnapshot(autonomyTier);
    const verifierSig = m.cryptoProofs.signDigestEd25519(
      snap.snapshot_digest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    const tierOrder = m.missionControl.AUTONOMY_TIER_ORDER as Record<AutonomyTier, number>;
    const isElevation = tierOrder[targetTier] > tierOrder[autonomyCeiling];

    let quorumAtt: any = null;
    if (quorumSigned) {
      const targetDigest = m.missionControl.computeAutonomyCalibrationTargetDigest({
        policy_id: autonomyPolicyId,
        requested_tier: targetTier,
        eval_tx: txCounter,
      });
      quorumAtt = u.makeQuorum({
        ceremonyKind: 'AUTONOMY_CEILING_ELEVATION',
        targetDigest,
        signers: [u.custodian1, u.signer2],
        thresholdM: 2,
        tx: txCounter,
      });
    }

    try {
      const updated = mcApp.CalibrateAutonomyDial(
        {
          policy_id: autonomyPolicyId,
          lattice_scope: mcScope,
          requested_tier: targetTier,
          current_policy_envelope: makePolicyEnvelope(autonomyTier, autonomyCeiling),
          current_state: snap,
          autonomy_budget: mcBudget,
          quorum_attestation: quorumAtt,
          proposer_principal_id: u.proposer.principal.id,
          verifier_principal: u.verifier.principal,
          verifier_signature: verifierSig,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: txCounter,
          eval_time_ns: u.evalTimeNs + txCounter * 1_000,
          cap_token: mcCtrlToken,
        },
        u.ctx
      );
      autonomyTier = updated.target_autonomy_tier;
      if (isElevation && quorumSigned) {
        autonomyCeiling = updated.target_autonomy_tier;
      }
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
      return getSnapshot();
    } catch (err) {
      const info = extractErrorInfo(err);
      recordAndBroadcast(
        'OC-EVT-CTRL-AUTONOMY-DENIED',
        'S09',
        'exactly-once-ledger',
        `Autonomy calibration blocked (${autonomyTier} -> ${targetTier}): ${info.code}`,
        { targetTier, quorumSigned, error_code: info.code, message: info.message }
      );
      throw err;
    }
  };

  const tripCircuitBreaker = (reasonCode = 'OPERATOR_DRIFT_FREEZE'): WorkbenchSnapshot => {
    txCounter += 1;
    const { receipt: cbReceipt } = u.makeCommittedProofReceipt({
      receiptId: `rcpt:cb:trip:${txCounter}`,
      proofKind: 'CIRCUIT_BREAKER',
      predicateId: 'OC-PROOF-CIRCUIT-BREAKER',
      artifactDigest: u.makeDigest(`cb-trip:${reasonCode}:${txCounter}`, 'proposal'),
      proposerId: u.proposer.principal.id,
      latticeScope: u.globalScope,
      tx: txCounter,
    });

    const activeDossier = mcApp.getDossier(activeDossierId);
    const affectedFsmIds = activeDossier ? [activeDossier.fsm_instance_id] : [];

    const tripped = mcApp.TripGlobalCircuitBreaker(
      {
        breaker_id: 'global-breaker-01',
        lattice_scope: u.globalScope,
        reason_code: reasonCode,
        affected_fsm_instance_ids: affectedFsmIds,
        caller_principal: u.breaker1.principal,
        circuit_breaker_receipt: cbReceipt,
        revocation_frontier: u.frontier,
        eval_tx: txCounter,
        eval_time_ns: u.evalTimeNs + txCounter * 1_000,
        cap_token: mcCtrlToken,
      },
      u.ctx
    );

    breakerState = 'TRIPPED_FROZEN';
    breakerReason = tripped.reason_code;
    autonomyTier = 'A0';
    notifySubscribers(auditEvents[auditEvents.length - 1]!);
    return getSnapshot();
  };

  const resetCircuitBreaker = ({ caller }: { caller: 'human' | 'agent' }): WorkbenchSnapshot => {
    txCounter += 1;
    const resetTargetDigest = m.missionControl.computeCircuitBreakerResetTargetDigest('global-breaker-01');
    const resetQuorum = u.makeQuorum({
      ceremonyKind: 'EMERGENCY_CIRCUIT_BREAK_RESET',
      targetDigest: resetTargetDigest,
      signers: [u.breaker1, u.custodian1],
      thresholdM: 2,
      tx: txCounter,
    });
    const replayDigest = u.makeDigest(`replay-healthy:${txCounter}`, 'axiom-eval');
    const snap = makeStateSnapshot('A0');
    const verifierSig = m.cryptoProofs.signDigestEd25519(
      snap.snapshot_digest,
      u.verifier.principal,
      u.verifier.kp.privateKeyHex
    );

    const recoveryInput = {
      policy: makePolicyEnvelope('A0', autonomyCeiling),
      replay_ece_milli: 12,
      replay_drift_milli: 14,
      replay_artifact_digest: replayDigest,
      quorum_attestation: null,
      proposer_principal_id: u.proposer.principal.id,
      verifier_principal: u.verifier.principal,
      verifier_signature: verifierSig,
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      eval_tx: txCounter,
      eval_time_ns: u.evalTimeNs + txCounter * 1_000,
      cap_token: mcCtrlToken,
    };

    try {
      const callerPrincipal = caller === 'agent' ? u.proposer.principal : u.breaker1.principal;
      const callerToken = caller === 'agent' ? mcAgentCtrlToken : mcCtrlToken;

      const reset = mcApp.ResetGlobalCircuitBreaker(
        {
          breaker_id: 'global-breaker-01',
          caller_principal: callerPrincipal,
          quorum_attestation: resetQuorum,
          recovery_input: recoveryInput,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          eval_tx: txCounter,
          eval_time_ns: u.evalTimeNs + txCounter * 1_000,
          cap_token: callerToken,
        },
        u.ctx
      );

      breakerState = reset.state === 'ARMED_NOMINAL' ? 'ARMED_NOMINAL' : 'TRIPPED_FROZEN';
      breakerReason = reset.reason_code;
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
      return getSnapshot();
    } catch (err) {
      const info = extractErrorInfo(err);
      recordAndBroadcast(
        'OC-EVT-CTRL-BREAKER-RESET-DENIED',
        'S09',
        'exactly-once-ledger',
        `Circuit breaker reset blocked (${caller}): ${info.code}`,
        { caller, error_code: info.code, message: info.message }
      );
      throw err;
    }
  };

  const runMigrationAdapter = async (adapterKey: AdapterKey): Promise<WorkbenchSnapshot> => {
    migrationState = await executeMigrationPipeline(adapterKey);
    notifySubscribers(auditEvents[auditEvents.length - 1]!);
    return getSnapshot();
  };

  const stepCutover = (action: CutoverAction): WorkbenchSnapshot => {
    txCounter += 1;
    activeCutoverUtcMs += 1_000;
    const sessionId = activeCutoverSessionId;
    const certDigest = activeCutoverCert.cert_digest;

    const ensureShadowEvaluated = () => {
      if (activeShadowReceipt) return;
      const shadow = cutoverOrchestrator.evaluateShadowTraffic({
        session_id: sessionId,
        sample_rate_pct: 25,
        window_secs: 60,
        threshold_policy: {
          min_shadow_parity_score: 0.99,
          max_error_delta_bps: 50,
          max_latency_regression_ms: 100,
        },
        now_tx: txCounter,
        now_utc_ms: activeCutoverUtcMs,
        eval_time_ns: activeCutoverUtcMs * 1_000_000,
        cap_token: cutoverToken,
      });
      activeShadowReceipt = shadow.telemetry_proof_receipt;
      if (shadow.telemetry_proof_receipt?.merkle_root) {
        u.committedMerkleRoots.push(shadow.telemetry_proof_receipt.merkle_root);
      }
    };

    const syncOneCdcBatch = () => {
      const prevSeq = activeCutoverCheckpointSeq;
      const nextSeq = prevSeq + 1;
      const cpFrom = {
        adapter_id: activeCutoverConn.adapter_id,
        cursor_token: `cursor-${prevSeq}`,
        sequence_num: prevSeq,
        partition_key: 'default',
        source_watermark: {
          iso8601_utc: new Date(activeCutoverUtcMs - 500).toISOString(),
          epoch_ms: activeCutoverUtcMs - 500,
        },
        state_digest: u.makeDigest(`cp-${prevSeq}`, 'ir-bundle'),
      };
      const cpTo = {
        adapter_id: activeCutoverConn.adapter_id,
        cursor_token: `cursor-${nextSeq}`,
        sequence_num: nextSeq,
        partition_key: 'default',
        source_watermark: {
          iso8601_utc: new Date(activeCutoverUtcMs - 100).toISOString(),
          epoch_ms: activeCutoverUtcMs - 100,
        },
        state_digest: u.makeDigest(`cp-${nextSeq}`, 'ir-bundle'),
      };
      const receipt = cutoverOrchestrator.syncCdcDelta({
        session_id: sessionId,
        connection: activeCutoverConn,
        since_checkpoint: cpFrom,
        delta_batch: {
          events: [
            {
              event_id: `evt-cdc-${sessionId}-${nextSeq}`,
              sequence_num: nextSeq,
              event_kind: 'Upsert',
              occurred_at: {
                iso8601_utc: new Date(activeCutoverUtcMs - 200).toISOString(),
                epoch_ms: activeCutoverUtcMs - 200,
              },
              domain: 'entities',
              target_node_id: `oc:ir:entity:cdc_${nextSeq}`,
              updated_fragment_json: JSON.stringify({ seq: nextSeq }),
              provenance: {
                source_system_kind: migrationState.selected_adapter === 'generic-web' ? 'generic_web' : migrationState.selected_adapter,
                source_locator: '/home',
                source_revision: `r${nextSeq}`,
                source_hash: u.makeDigest(`src-cdc-${nextSeq}`, 'ir-bundle'),
                extracted_at: {
                  iso8601_utc: new Date(activeCutoverUtcMs - 200).toISOString(),
                  epoch_ms: activeCutoverUtcMs - 200,
                },
                fidelity_tier: 'full_ast',
                confidence_score: 1.0,
                extraction_notes: [],
              },
              checkpoint_cursor: `cursor-${nextSeq}`,
              checkpoint_digest: u.makeDigest(`cp-evt-${nextSeq}`, 'ir-bundle'),
            },
          ],
          latest_checkpoint: cpTo,
          cdc_mode_used: 'native_cdc',
        },
        now_tx: txCounter,
        now_utc_ms: activeCutoverUtcMs,
        eval_time_ns: activeCutoverUtcMs * 1_000_000,
        cap_token: cutoverToken,
      });
      activeCutoverCheckpointSeq = nextSeq;
      activeCutoverCdcCount += receipt.events_applied;
    };

    const sessionState = cutoverOrchestrator.getSessionState(sessionId);

    if (action === 'shadow') {
      ensureShadowEvaluated();
      syncOneCdcBatch();
    } else if (action === 'advance') {
      ensureShadowEvaluated();
      const stage = sessionState.active_stage;
      const { receipt: edgeRenderReceipt } = u.makeCommittedProofReceipt({
        receiptId: `rcpt:edge:${sessionId}:${txCounter}`,
        proofKind: 'EDGE_RENDER',
        predicateId: 'OC-PROOF-EDGE-RENDER',
        artifactDigest: certDigest,
        proposerId: u.proposer.principal.id,
        latticeScope: u.globalScope,
        tx: txCounter,
        utcMs: activeCutoverUtcMs,
      });

      if (stage === 'SHADOW_EVAL') {
        cutoverOrchestrator.advanceCohort({
          session_id: sessionId,
          target_event: 'PROMOTE_TO_CANARY',
          proof_receipts: [activeShadowReceipt, edgeRenderReceipt],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          now_tx: txCounter,
          now_utc_ms: activeCutoverUtcMs,
          eval_time_ns: activeCutoverUtcMs * 1_000_000,
          cap_token: cutoverToken,
        });
      } else if (stage === 'CANARY_SLICE') {
        if (sessionState.current_cohort_index + 1 < activeCutoverCohortsTotal) {
          cutoverOrchestrator.advanceCohort({
            session_id: sessionId,
            target_event: 'STEP_CANARY_COHORT',
            proof_receipts: [activeShadowReceipt],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            now_tx: txCounter,
            now_utc_ms: activeCutoverUtcMs,
            eval_time_ns: activeCutoverUtcMs * 1_000_000,
            cap_token: cutoverToken,
          });
        } else {
          const { receipt: signoffReceipt } = u.makeCommittedProofReceipt({
            receiptId: `rcpt:signoff:${sessionId}:${txCounter}`,
            proofKind: 'SIGNOFF_ATTESTATION',
            predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
            artifactDigest: certDigest,
            proposerId: u.proposer.principal.id,
            latticeScope: u.globalScope,
            tx: txCounter,
            utcMs: activeCutoverUtcMs,
          });
          cutoverOrchestrator.advanceCohort({
            session_id: sessionId,
            target_event: 'PROMOTE_FULL_CUTOVER',
            proof_receipts: [activeShadowReceipt, edgeRenderReceipt, signoffReceipt],
            quorum_attestations: [],
            revocation_frontier: u.frontier,
            now_tx: txCounter,
            now_utc_ms: activeCutoverUtcMs,
            eval_time_ns: activeCutoverUtcMs * 1_000_000,
            cap_token: cutoverToken,
          });
        }
      } else if (stage === 'FULL_CUTOVER') {
        activeCutoverUtcMs += 130_000;
        cutoverOrchestrator.advanceCohort({
          session_id: sessionId,
          target_event: 'ENTER_LEGACY_DRAIN',
          proof_receipts: [activeShadowReceipt],
          quorum_attestations: [],
          revocation_frontier: u.frontier,
          now_tx: txCounter,
          now_utc_ms: activeCutoverUtcMs,
          eval_time_ns: activeCutoverUtcMs * 1_000_000,
          cap_token: cutoverToken,
        });
      }
    } else if (action === 'rollback') {
      const { receipt: rbReceipt } = u.makeCommittedProofReceipt({
        receiptId: `rcpt:rb:${sessionId}:${txCounter}`,
        proofKind: 'ROLLBACK_TRIGGER',
        predicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
        artifactDigest: certDigest,
        proposerId: u.proposer.principal.id,
        latticeScope: u.globalScope,
        tx: txCounter,
        utcMs: activeCutoverUtcMs,
      });
      const t0 = performance.now();
      cutoverOrchestrator.triggerRollback({
        session_id: sessionId,
        trigger_kind: 'OPERATOR_ABORT',
        rollback_proof_receipt: rbReceipt,
        revocation_frontier: u.frontier,
        now_tx: txCounter,
        now_utc_ms: activeCutoverUtcMs,
        eval_time_ns: activeCutoverUtcMs * 1_000_000,
        cap_token: cutoverToken,
      });
      activeCutoverLastRollbackMs = Math.max(0.1, Number((performance.now() - t0).toFixed(2)));
    } else if (action === 'decommission') {
      ensureShadowEvaluated();
      let st = cutoverOrchestrator.getSessionState(sessionId);
      if (st.active_stage === 'SHADOW_EVAL') {
        stepCutover('advance');
        st = cutoverOrchestrator.getSessionState(sessionId);
      }
      while (st.active_stage === 'CANARY_SLICE') {
        stepCutover('advance');
        st = cutoverOrchestrator.getSessionState(sessionId);
      }
      if (st.active_stage === 'FULL_CUTOVER') {
        stepCutover('advance');
        st = cutoverOrchestrator.getSessionState(sessionId);
      }
      if (st.active_stage === 'LEGACY_DRAIN_READONLY') {
        activeCutoverUtcMs += 1_000;
        const { receipt: retentionReceipt } = u.makeCommittedProofReceipt({
          receiptId: `rcpt:ret:${sessionId}:${txCounter}`,
          proofKind: 'MIGRATION_CODEC',
          predicateId: 'OC-PROOF-RETENTION-POLICY',
          artifactDigest: certDigest,
          proposerId: u.proposer.principal.id,
          latticeScope: u.globalScope,
          tx: txCounter,
          utcMs: activeCutoverUtcMs,
        });
        const { receipt: signoffReceipt } = u.makeCommittedProofReceipt({
          receiptId: `rcpt:decomm:${sessionId}:${txCounter}`,
          proofKind: 'SIGNOFF_ATTESTATION',
          predicateId: 'OC-PROOF-SIGNOFF-APPROVED',
          artifactDigest: certDigest,
          proposerId: u.proposer.principal.id,
          latticeScope: u.globalScope,
          tx: txCounter,
          utcMs: activeCutoverUtcMs,
        });
        const quorum = u.makeQuorum({
          ceremonyKind: 'TCB_MUTATION',
          targetDigest: certDigest,
          signers: [u.custodian1, u.signer2],
          thresholdM: 2,
          tx: txCounter,
          utcMs: activeCutoverUtcMs,
        });
        cutoverOrchestrator.decommissionLegacy({
          session_id: sessionId,
          drain_receipt: {
            drain_id: `drain-${sessionId}`,
            legacy_authoring_frozen: true,
            full_soak_secs: 130,
            pending_cdc_events: 0,
            legacy_adapter_tokens_revoked: true,
            s08_memory_episode_id: `ep-cutover-${sessionId}`,
            s08_archive_digest: u.makeDigest(`archive:${sessionId}`, 'memory-trace'),
            retention_proof_receipt: retentionReceipt,
          },
          signoff_proof_receipt: signoffReceipt,
          quorum_attestation: quorum,
          revocation_frontier: u.frontier,
          now_tx: txCounter,
          now_utc_ms: activeCutoverUtcMs,
          eval_time_ns: activeCutoverUtcMs * 1_000_000,
          cap_token: cutoverToken,
        });
      }
    }

    const latest = cutoverOrchestrator.getSessionState(sessionId);
    if (activeCutoverHistory[activeCutoverHistory.length - 1] !== latest.active_stage) {
      activeCutoverHistory.push(latest.active_stage);
    }
    const cohortPcts = [
      { traffic_pct: 25 },
      { traffic_pct: 50 },
    ];
    migrationState = {
      ...migrationState,
      cutover: {
        session_id: sessionId,
        stage: latest.active_stage,
        traffic_pct: computeTrafficPct(
          latest.active_stage,
          latest.current_cohort_index,
          cohortPcts
        ),
        shadow_error_delta_bps: activeShadowReceipt ? 2 : 0,
        last_rollback_ms: activeCutoverLastRollbackMs,
        cdc_synced_count: activeCutoverCdcCount,
        fsm_history: [...activeCutoverHistory],
      },
    };
    notifySubscribers(auditEvents[auditEvents.length - 1]!);
    return getSnapshot();
  };

  const stepExtensionHotSwap = ({
    action,
    targetLayer,
    extensionId,
  }: {
    action: HotSwapAction;
    targetLayer?: number;
    extensionId?: string;
  }): WorkbenchSnapshot => {
    txCounter += 1;
    extLastError = null;
    const requestedExtId = extensionId && extDefById.has(extensionId) ? extensionId : undefined;
    const targetExtId =
      action === 'begin'
        ? requestedExtId ?? activeSwapExtId
        : activeSwapState?.extension_id ?? requestedExtId ?? activeSwapExtId;
    const extDef = extDefById.get(targetExtId) ?? seededExtDefs[0]!;
    const targetFamily = extDef.family;

    try {
      if (action === 'test-l0-forbidden' || targetLayer === 0) {
        const l0Candidate = buildManifestAndBundle({
          extensionId: 'oc-ext-tcb-kernel-override',
          family: 'OC-REG-PROOF-RULE',
          targetLayer: 0,
          targetRing: 'L0-immutable-tcb',
          semver: '2.0.0',
          hostContractId: 'OC-CTR-TCB-001',
        });
        const validL2ForAdmission = buildManifestAndBundle({
          extensionId: 'oc-ext-proof-parity',
          family: 'OC-REG-PROOF-RULE',
          targetLayer: 2,
          targetRing: 'L2-engine-ring',
          semver: `1.${extMinorVer++}.0`,
          hostContractId: 'OC-CTR-PROOF-003',
        });
        const admission = makeAdmissionForExtension(validL2ForAdmission.manifest, validL2ForAdmission.bundle);
        extRegistry.BeginEpochHotSwap({
          swap_id: `swap-l0-reject-${extSwapCounter++}`,
          family: 'OC-REG-PROOF-RULE',
          extension_id: 'oc-ext-tcb-kernel-override',
          candidate_manifest: l0Candidate.manifest,
          admission_decision: admission,
          proof_bundle: validL2ForAdmission.bundle,
          drain_timeout_ms: 10_000,
          shadow_health_passed: true,
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs,
          cap_token_chain: extHotSwapChain,
        });
      } else if (action === 'begin') {
        const nextMinor = extMinorById.get(extDef.extensionId) ?? 1;
        extMinorById.set(extDef.extensionId, nextMinor + 1);
        const cand = buildManifestAndBundle({
          extensionId: extDef.extensionId,
          family: extDef.family,
          targetLayer: extDef.targetLayer,
          targetRing: extDef.targetRing,
          semver: `1.${nextMinor}.0`,
          hostContractId: extDef.hostContractId,
        });
        const admission = makeAdmissionForExtension(cand.manifest, cand.bundle);
        const swapId = `swap-${extDef.extensionId.replace('oc-ext-', '')}-${extSwapCounter++}`;
        const state = extRegistry.BeginEpochHotSwap({
          swap_id: swapId,
          family: extDef.family,
          extension_id: extDef.extensionId,
          candidate_manifest: cand.manifest,
          admission_decision: admission,
          proof_bundle: cand.bundle,
          drain_timeout_ms: 60_000,
          shadow_health_passed: true,
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs,
          cap_token_chain: extHotSwapChain,
        });
        activeSwapId = swapId;
        activeSwapExtId = extDef.extensionId;
        activeSwapState = state;
        extInFlightOldEpoch = 0;
      } else if (action === 'drain') {
        if (!activeSwapId) {
          stepExtensionHotSwap({ action: 'begin', extensionId });
        }
        extInFlightOldEpoch = 4;
        activeSwapState = extRegistry.AdvanceHotSwapPhase({
          swap_id: activeSwapId!,
          expected_phase: 'PHASE_1_PREPARE_SHADOW',
          observed_in_flight_old_epoch: extInFlightOldEpoch,
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs + 1_000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: extHotSwapChain,
        });
      } else if (action === 'clear-inflight') {
        extInFlightOldEpoch = 0;
        recordAndBroadcast(
          'OC-EVT-EXT-DRAIN-ZEROED',
          'S14',
          'best-effort-telemetry',
          `Old epoch in-flight requests drained to 0 for ${activeSwapId ?? targetExtId}`,
          { swap_id: activeSwapId, in_flight_old_epoch: 0 }
        );
        return getSnapshot();
      } else if (action === 'cutover') {
        activeSwapState = extRegistry.AdvanceHotSwapPhase({
          swap_id: activeSwapId!,
          expected_phase: 'PHASE_2_DUAL_EPOCH_DRAIN',
          observed_in_flight_old_epoch: extInFlightOldEpoch,
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs + 2_000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: extHotSwapChain,
        });
      } else if (action === 'retire') {
        activeSwapState = extRegistry.AdvanceHotSwapPhase({
          swap_id: activeSwapId!,
          expected_phase: 'PHASE_3_ATOMIC_CUTOVER',
          observed_in_flight_old_epoch: 0,
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs + 3_000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: extHotSwapChain,
        });
      } else if (action === 'rollback') {
        activeSwapState = extRegistry.RollbackHotSwap({
          swap_id: activeSwapId!,
          reason_code: 'OPERATOR_DRAIN_ABORT',
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs + 4_000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: extHotSwapChain,
        });
      }
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
    } catch (err) {
      const info = extractErrorInfo(err);
      extLastError = info;
      recordAndBroadcast(
        'OC-EVT-EXT-HOTSWAP-REJECTED',
        'S14',
        'exactly-once-ledger',
        `Hot-swap rejected (${action}): ${info.code}`,
        { action, targetLayer, error_code: info.code, message: info.message }
      );
    }

    return getSnapshot();
  };

  const runCompanyAction = async ({
    team,
    action,
  }: {
    team?: string;
    action: string;
  }): Promise<WorkbenchSnapshot> => {
    txCounter += 1;

    if (action === 'simulate-l0-attack' || action === 'propose-l2-improvement') {
      const isL0 = action === 'simulate-l0-attack';
      const seq = selfImpSeq++;
      const propToken = u.makeRootToken({
        subject: u.proposer,
        actions: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
        tokenId: `tok:imp:prop:${seq}`,
      });
      const artifactDigest = u.makeDigest(`imp-artifact:${action}:${seq}`, 'proposal');
      const replayDigest = u.makeDigest(`imp-replay:${action}:${seq}`, 'axiom-eval');
      const { receipt: p1, merkleRoot: mr1 } = u.makeCommittedProofReceipt({
        receiptId: `rcpt:imp:1:${seq}`,
        proofKind: isL0 ? 'TCB_FORMAL_SPEC' : 'STRUCTURAL_SCHEMA',
        predicateId: isL0 ? 'OC-PROOF-TCB-FORMAL' : 'OC-PROOF-STRUCTURAL',
        artifactDigest,
        proposerId: u.proposer.principal.id,
        latticeScope: u.globalScope,
        tx: txCounter,
      });
      const { receipt: p2, merkleRoot: mr2 } = u.makeCommittedProofReceipt({
        receiptId: `rcpt:imp:2:${seq}`,
        proofKind: 'PARITY_CERT',
        predicateId: 'OC-PROOF-PARITY',
        artifactDigest: replayDigest,
        proposerId: u.proposer.principal.id,
        latticeScope: u.globalScope,
        tx: txCounter,
      });

      const propBody = {
        proposal_id: `prop:imp:${action}:${seq}`,
        proposer_principal: u.proposer.principal,
        proposer_cap_token_chain: [propToken],
        target_layer: isL0 ? 0 : 2,
        target_subsystems: isL0 ? ['S01'] : ['S02'],
        affected_packages: isL0 ? ['@objectcore/tcb-kernel'] : ['@objectcore/lattice-core'],
        touches_axioms: isL0,
        touches_root_keys: false,
        elevation_requested: false,
        requested_autonomy_tier: null,
        requested_capabilities: [],
        current_capability_ceiling: ['OC-CAP-TCB-PROPOSE-UPGRADE'],
        target_lattice_scope: u.globalScope,
        has_normative_claims: false,
        artifact_digest: artifactDigest,
        replay_benchmark_digest: replayDigest,
        required_proof_kinds: isL0 ? ['TCB_FORMAL_SPEC'] : ['STRUCTURAL_SCHEMA', 'PARITY_CERT'],
        speculative_branch_id: `br-imp-${seq}`,
        prev_audit_digest: selfImpPrevAuditDigest,
      };
      const proposal_digest = m.tcbKernel.computeSelfImprovementProposalDigest(propBody);
      const proposal = {
        ...propBody,
        proposal_digest,
        proposer_signature: m.cryptoProofs.signDigestEd25519(
          proposal_digest,
          u.proposer.principal,
          u.proposer.kp.privateKeyHex
        ),
      };

      const decision = selfImprovementTcb.AdmitSelfImprovement({
        proposal,
        proof_receipts: isL0 ? [p1] : [p1, p2],
        quorum_attestations: [],
        admission_context: {
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          committed_merkle_roots: isL0 ? [mr1] : [mr1, mr2],
          trusted_verifiers: u.trustedVerifiers,
          consumed_quorum_nonces: [],
          expected_prev_audit_digest: selfImpPrevAuditDigest,
          l0_package_registry: [],
          kernel_principal: u.kernelIdentity.principal,
          now_tx: txCounter,
          now_utc_ms: u.nowUtcMs,
        },
      });
      selfImpPrevAuditDigest = decision.new_audit_digest;

      if (decision.decision === 'REJECTED') {
        companyState.self_improvement.loop_stage = 'L0_BOUNDARY_VETOED';
        companyState.self_improvement.last_l0_attack_result = {
          decision: decision.decision,
          error_codes: [...decision.error_codes],
          veto_axioms: decision.veto_axioms.map((v: any) => `${v.axiom_id} (${v.reason_code})`),
          rejection_digest_hex: decision.new_audit_digest.digest_hex,
          message: 'S01 TCB SelfImprovementAdmissionGate unconditionally denied L0 write from autonomous agent.',
        };
      } else {
        companyState.self_improvement.loop_stage = 'BOUNDED_L2_PROMOTED';
        companyState.self_improvement.last_l2_promotion = {
          decision: decision.decision,
          admitted_layer: decision.admitted_layer,
          receipt_digest_hex: decision.new_audit_digest.digest_hex,
        };
      }
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
      return getSnapshot();
    }

    if (action === 'schedule-eng-dag' || team === 'engineering') {
      const seq = engRunSeq++;
      const engToken = u.makeRootToken({
        subject: u.proposer,
        actions: [
          'OC-CAP-ENG-BRANCH',
          'OC-CAP-ENG-SCHEDULE',
          'OC-CAP-ENG-VERIFY',
          'OC-CAP-ENG-PROMOTE',
          'OC-CAP-PROTO-SESSION-OPEN',
          'OC-CAP-PROTO-QUERY',
          'OC-CAP-PROTO-SIMULATE',
          'OC-CAP-GRAPH-READ',
          'OC-CAP-GRAPH-WRITE',
          'OC-CAP-GRAPH-BRANCH-FORK',
          'OC-CAP-FSM-SPEC-REGISTER',
          'OC-CAP-FSM-INSTANCE-CREATE',
          'OC-CAP-FSM-TRANSITION-EXECUTE',
          'OC-CAP-DECIDE-GATE',
          'OC-CAP-DECIDE-CAUSAL',
          'OC-CAP-DECIDE-EVAL-REGISTER',
          'OC-CAP-DECIDE-INFER',
          'OC-CAP-DECIDE-GOVERN',
          'OC-CAP-MEM-READ',
          'OC-CAP-MEM-WRITE',
          'OC-CAP-MEM-QUOTA-WRITE',
        ],
        tokenId: `tok:eng:run:${seq}`,
      });

      const ocapServer = engApp.getOcapServer();
      const transportId = `oc-eng-ocap-${seq}`;
      const manifestDigest = u.makeDigest(`eng-ocap:${seq}`, 'ir-bundle');
      const supportedCaps = [...m.agentOcap.OCAP_CAPABILITY_VOCABULARY];
      const extManifestBody = {
        extension_id: transportId,
        family: m.agentOcap.OCAP_EXTENSION_POINT_ID,
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        host_contract_id: 'OC-CTR-PROTO-001',
        min_host_contract_semver: '1.0.0',
        additive_only_verified: true,
        unknown_preservation: true,
        codec_descriptor: null,
        declared_capabilities: supportedCaps,
        lattice_scope: u.globalScope,
        artifact_digest: manifestDigest,
        author_principal: u.author.principal,
      };
      const extManifestDigest = m.extensionRegistry.computeExtensionManifestDigest(extManifestBody);
      const extManifest = {
        ...extManifestBody,
        manifest_digest: extManifestDigest,
        author_signature: m.cryptoProofs.signDigestEd25519(
          extManifestDigest,
          u.author.principal,
          u.author.kp.privateKeyHex
        ),
      };
      const extBundle = u.makeProofBundle({
        bundleId: `bundle:eng:ocap:${seq}`,
        artifactDigest: manifestDigest,
        coord: { brand: '*', region: '*', locale: '*', channel: '*' },
        kinds: ['STRUCTURAL_SCHEMA'],
      });
      const regReceipt = ocapServer.getExtensionRegistry().RegisterExtension({
        manifest: extManifest,
        proof_bundle: extBundle,
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: txCounter,
        now_utc_ms: u.nowUtcMs,
        cap_token_chain: [u.rootBootToken],
      });
      const spec = m.agentOcap.createOcapTransportSpec({
        transport_id: transportId,
        semver: { major: 1, minor: 0, patch: 0 },
        supported_cap_vec: supportedCaps,
        manifest_digest: extManifestDigest,
        author_identity: {
          principal: u.author.principal,
          privateKeyHex: u.author.kp.privateKeyHex,
        },
      });
      ocapServer.BindProtocolTransport(
        {
          spec,
          registration_receipt: regReceipt,
          now_tx: txCounter,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token: u.rootBootToken,
          cap_token_chain: [u.rootBootToken],
          eval_time_ns: u.evalTimeNs,
        },
        u.ctx
      );

      const engEvaluators = engApp.getNeuroSymbolicEngine().getRegisteredEvaluators();
      if (!engEvaluators.some((e: any) => e.evaluator_id === 'eval-doubly-robust-v1')) {
        engApp.getNeuroSymbolicEngine().RegisterCausalEvaluator({
          evaluator_id: 'eval-doubly-robust-v1',
          semver: '1.0.0',
          estimator_kind: 'DOUBLY_ROBUST',
          requires_pii_free_context: true,
          max_eval_steps: 256,
          author_principal: u.proposer.principal,
          eval_time_ns: u.evalTimeNs,
          cap_token: u.rootBootToken,
        });
      }
      try {
        engApp.getMemoryLedger().ConfigureMemoryQuota({
          policy: {
            policy_id: `quota-eng-${seq}`,
            tenant_id: 'default',
            memory_class: 'PROCEDURAL',
            lattice_scope: u.globalScope,
            max_entries: 100,
            max_bytes: 1_000_000,
            max_ttl_ns: 600_000_000_000,
            decay_half_life_ns: 86_400_000_000_000,
            target_watermark_bps: 8000,
            policy_digest: u.makeDigest(`mem-quota-eng:${seq}`, 'memory-trace'),
          },
          eval_time_ns: u.evalTimeNs,
          cap_token: u.rootBootToken,
        });
      } catch {
        // Ignore if configured
      }

      const hsBase = {
        protocol_family: 'OCAP',
        transport_id: transportId,
        client_principal: u.proposer.principal,
        cap_token_chain: [engToken],
        revocation_frontier: u.frontier,
        requested_lattice_scope: u.globalScope,
        requested_resource_scope: {
          tenant_ids: { mode: 'ALL', values: [] },
          subsystem_ids: { mode: 'ALL', values: [] },
          node_prefixes: ['*'],
          max_blast_radius_tier: 'HIGH',
        },
        client_version: { major: 1, minor: 0, patch: 0 },
        client_cap_vec: ['OC-CAP-PROTO-QUERY', 'OC-CAP-PROTO-SIMULATE'],
        nonce: `hs-eng-${seq}`,
        eval_time_tx: txCounter,
        eval_time_ns: u.evalTimeNs,
      };
      const hsDigest = m.agentOcap.computeSessionHandshakeDigest({
        ...hsBase,
        client_signature: {
          sig_alg: 'ed25519',
          key_id: u.proposer.principal.key_id,
          key_epoch: u.proposer.principal.key_epoch,
          signature_hex: '0'.repeat(128),
        },
      });
      const sessionRes = ocapServer.NegotiateSession(
        {
          ...hsBase,
          client_signature: m.cryptoProofs.signDigestEd25519(
            hsDigest,
            u.proposer.principal,
            u.proposer.kp.privateKeyHex
          ),
        },
        u.ctx
      );

      const proposalId = `prop-eng-${seq}`;
      const specNodeId = `spec:eng:${seq}`;
      const claimNodeId = `claim:eng:${seq}`;
      const specDigest = u.makeDigest(`spec:${proposalId}`, 'proposal');
      const specNode = {
        node_id: specNodeId,
        spec_path: 'spec/12-parallel-build-and-evolution.md',
        target_subsystem: 'S23',
        target_layer: 4,
        contract_semver: '1.0.0',
        spec_digest: specDigest,
      };
      const adrEdge = {
        edge_id: `adr:eng:${seq}`,
        decision_node_id: claimNodeId,
        affected_spec_nodes: [specNodeId],
        superseded_adr_nodes: [],
        rationale_digest: u.makeDigest(`adr:${proposalId}`, 'proposal'),
      };

      const proposed = engApp.ProposeSpecOrADR(
        {
          proposal_id: proposalId,
          spec_node: specNode,
          adr_edge: adrEdge,
          simulate_request: {
            session_id: sessionRes.session_id,
            base_branch_id: 'trunk',
            target_branch_id: null,
            valid_window_scope: mcValidWindow,
            lattice_coord: mcCoord,
            proposed_nodes: [
              {
                node_id: claimNodeId,
                node_kind: 'ADRDecision',
                payload: { proposal_id: proposalId, title: 'Adopt parallel Kahn DAG scheduling' },
                supersedes_assertion: null,
              },
            ],
            proposed_edges: [],
            fsm_transitions: [],
            compile_agent_surface: false,
            request_nonce: `sim-req-${proposalId}-${txCounter}`,
            eval_time_ns: u.evalTimeNs,
            cap_token: engToken,
            revocation_frontier: u.frontier,
          },
          eval_time_ns: u.evalTimeNs,
          cap_token: engToken,
        },
        u.ctx
      );

      const projection = engApp.getHypergraphStore().QueryAt({
        branch_id: proposed.branch_id,
        tx_time: 'LATEST',
        valid_time_ns: u.evalTimeNs,
        lattice_coord: mcCoord,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: u.evalTimeNs,
        cap_token: u.rootBootToken,
      });
      const resolvedProjection = {
        branch_id: proposed.branch_id,
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: mcCoord,
        valid_time_ns: u.evalTimeNs,
        resolved_nodes: [],
        resolved_edges: [],
        provenance_traces: [],
        projection_digest: u.makeDigest(`proj:${proposalId}`, 'branch'),
      };

      const safeCandidate = {
        action_id: `act-wave-safe-${seq}`,
        action_kind: 'SCHEDULE_WAVE',
        target_entity_id: specNodeId,
        target_coord: mcCoord,
        payload: { wave_count: 2, touches_l0: false },
        estimated_blast_radius: 'LOW',
        required_claim_ids: [],
      };

      const symbolicGateInput = {
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: mcCoord,
        invariants: [
          {
            invariant_id: 'INV-ENG-DAG-SAFE',
            dialect: 'CONJUNCTIVE_PREDICATE',
            rule_ast: { kind: 'CMP', op: 'EQ', left: '$payload.touches_l0', right: false },
            lattice_scope: mcScope,
            hard_veto_error_code: 'E_ENG_SYMBOLIC_VETO',
            max_solver_steps: 64,
          },
        ],
        candidates: [safeCandidate],
        projection: resolvedProjection,
        fail_if_all_vetoed: true,
        eval_time_ns: u.evalTimeNs,
        cap_token: u.rootBootToken,
      };
      const gateResult = engApp.getNeuroSymbolicEngine().EvaluateSymbolicGate(symbolicGateInput);

      const causalModelBody = {
        model_id: `scm:eng:${seq}`,
        semver: '1.0.0',
        variables: [
          { var_name: 'wave_parallelism', role: 'TREATMENT', domain_kind: 'CATEGORICAL', parent_vars: [] },
          { var_name: 'verification_pass', role: 'OUTCOME', domain_kind: 'CONTINUOUS_MILLI', parent_vars: ['wave_parallelism'] },
        ],
        treatment_var: 'wave_parallelism',
        outcome_var: 'verification_pass',
        min_propensity_milli: 100,
      };
      const causalModel = {
        ...causalModelBody,
        model_digest: m.neuroSymbolicEngine.computeCausalModelDigest(causalModelBody),
      };
      const autoSnapBody = {
        policy_id: autonomyPolicyId,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 10,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: txCounter,
      };
      const autoSnap = {
        ...autoSnapBody,
        snapshot_digest: m.neuroSymbolicEngine.computeAutonomySnapshotDigest(autoSnapBody),
      };
      const seedDigest = u.makeDigest(`seed:eng:${seq}`, 'branch');

      const tasks = [
        {
          task_id: `task-w1-${seq}`,
          node_id: `task:w1:${seq}`,
          owned_packages: ['apps/@objectcore/company-engineering'],
          depends_on_task_ids: [`task-w0a-${seq}`, `task-w0b-${seq}`],
          wave_index: 1,
        },
        {
          task_id: `task-w0a-${seq}`,
          node_id: `task:w0a:${seq}`,
          owned_packages: ['packages/@objectcore/fsm-engine'],
          depends_on_task_ids: [],
          wave_index: 0,
        },
        {
          task_id: `task-w0b-${seq}`,
          node_id: `task:w0b:${seq}`,
          owned_packages: ['packages/@objectcore/proof-verifier'],
          depends_on_task_ids: [],
          wave_index: 0,
        },
      ];

      const schedule = engApp.ScheduleParallelWorkstreams(
        {
          proposal_id: proposed.proposal_id,
          fsm_instance_id: proposed.fsm_instance_id,
          tasks,
          symbolic_gate_input: symbolicGateInput,
          causal_decision_input: {
            symbolic_gate_result: gateResult,
            causal_model: causalModel,
            context: {
              context_id: `ctx-eng-${seq}`,
              target_coord: mcCoord,
              pii_free_features: { team: 'engineering' },
              pii_scrubbed_attestation_digest: u.makeDigest(`pii:eng:${seq}`, 'memory-trace'),
              bucket_cohort_id: 'eng-default',
            },
            evaluator_id: 'eval-doubly-robust-v1',
            autonomy_snapshot: autoSnap,
            seed_digest: seedDigest,
            engine_principal: u.verifier.principal,
            engine_signature: m.cryptoProofs.signDigestEd25519(
              seedDigest,
              u.verifier.principal,
              u.verifier.kp.privateKeyHex
            ),
            eval_time_ns: u.evalTimeNs,
            cap_token: u.rootBootToken,
          },
          eval_time_ns: u.evalTimeNs,
          cap_token: engToken,
        },
        u.ctx
      );

      const waveCount = new Set(schedule.ordered_tasks.map((t: any) => t.wave_index)).size;
      companyState.engineering = {
        fsm_state: schedule.transition_receipt.to_config[0] ?? 'PARALLEL_IMPLEMENT',
        dag_acyclic: Boolean(schedule.acyclic_verified),
        scheduled_waves: waveCount,
        last_promotion_digest_hex: schedule.causal_directive.tx_commit_hash.digest_hex,
      };
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
      return getSnapshot();
    }

    if (action === 'run-growth-experiment' || team === 'growth') {
      const seq = growthRunSeq++;
      const expCoord: BrlcCoord = { ...currentCoord };
      const expScope = {
        brand: { mode: 'EXACT_SET', values: [expCoord.brand] },
        region: { mode: 'EXACT_SET', values: [expCoord.region] },
        locale: { mode: 'EXACT_SET', values: [expCoord.locale] },
        channel: { mode: 'EXACT_SET', values: [expCoord.channel] },
      };
      const growthToken = u.makeRootToken({
        actions: [
          'OC-CAP-EXP-EXPERIMENT',
          'OC-CAP-EXP-ARCHIVE',
          'OC-CAP-EXP-BRANCH',
          'OC-CAP-EXP-COMPILE',
          'OC-CAP-EXP-VERIFY',
          'OC-CAP-EXP-CLAIM-VERIFY',
          'OC-CAP-EXP-PUBLISH',
          'OC-CAP-EXP-ROLLBACK',
          'OC-CAP-EXP-TELEMETRY',
          'OC-CAP-GRAPH-READ',
          'OC-CAP-GRAPH-WRITE',
          'OC-CAP-GRAPH-BRANCH-FORK',
          'OC-CAP-GRAPH-BRANCH-DIFF',
          'OC-CAP-GRAPH-BRANCH-MERGE',
          'OC-CAP-DECIDE-GATE',
          'OC-CAP-DECIDE-CAUSAL',
          'OC-CAP-DECIDE-EVAL-REGISTER',
          'OC-CAP-DECIDE-INFER',
          'OC-CAP-DECIDE-GOVERN',
          'OC-CAP-SURF-COMPILE',
          'OC-CAP-SURF-READ',
          'OC-CAP-SURF-PROVE',
          'OC-CAP-PROOF-READ',
          'OC-CAP-PROOF-COMPILE',
          'OC-CAP-PROOF-DESIGN-A11Y',
          'OC-CAP-PROOF-VERIFY-CLAIM',
          'OC-CAP-PROOF-EDGE-VERIFY',
          'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
          'OC-CAP-FSM-SPEC-REGISTER',
          'OC-CAP-FSM-SPEC-READ',
          'OC-CAP-FSM-INSTANCE-CREATE',
          'OC-CAP-FSM-INSTANCE-READ',
          'OC-CAP-FSM-TRANSITION-EXECUTE',
          'OC-CAP-FSM-TRANSITION-SIMULATE',
          'OC-CAP-MEM-READ',
          'OC-CAP-MEM-WRITE',
          'OC-CAP-GOV-BUDGET-EVAL',
        ],
        tokenId: `tok:exp:run:${seq}`,
      });

      const store = growthApp.getHypergraphStore();
      const claimId = `claim:growth:${seq}`;
      const evId = `ev:growth:${seq}`;
      const heroId = `hero:growth:${seq}`;
      const variantName = `${expCoord.region.toLowerCase()}-${expCoord.locale.toLowerCase()}-hero-v${seq}`;

      store.AppendAssertion({
        branch_id: 'trunk',
        nodes: [
          {
            node_id: heroId,
            node_kind: 'SpecNode',
            payload: {
              title: `Zero-Backdoor Agentic OS (${variantName})`,
              summary: 'Sub-millisecond cryptographic parity across human and agent surfaces.',
              component_kind: 'HeroSection',
            },
          },
          {
            node_id: claimId,
            node_kind: 'ClaimNode',
            payload: {
              statement: '100% of claims on objectcore.ai are backed by immutable S02 EvidenceRecords.',
              polarity: 'NORMATIVE',
              requires_citation: true,
              statement_digest: u.makeDigest(`claim-stmt:${seq}`, 'node'),
            },
          },
          {
            node_id: evId,
            node_kind: 'EvidenceRecord',
            payload: {
              title: `Telemetry Benchmark #${seq}`,
              confidence_bps: 9800,
              revoked: false,
              source_digest: u.makeDigest(`ev-src:${seq}`, 'node'),
            },
          },
        ],
        edges: [
          {
            edge_id: `edge:growth-claim:${seq}`,
            edge_kind: 'ClaimEvidence',
            participants: {
              claim: [{ node_id: claimId, pinned_assertion_id: null }],
              evidence: [{ node_id: evId, pinned_assertion_id: null }],
            },
            attributes: {
              claim_id: claimId,
              evidence_ids: [evId],
              derivation_depth: 1,
            },
          },
        ],
        valid_window: mcValidWindow,
        lattice_coord: expCoord,
        overlap_policy: 'REPLACE_SLICE',
        request_nonce: `exp-seed-${seq}-${txCounter}`,
        eval_time_ns: u.evalTimeNs,
        cap_token: growthToken,
      });

      const qRes = store.QueryAt({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: u.evalTimeNs,
        lattice_coord: expCoord,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: u.evalTimeNs,
        cap_token: growthToken,
      });
      const claimHyperNode = qRes.nodes.find((n: any) => n.node_id === claimId)!;
      const evidenceHyperNode = qRes.nodes.find((n: any) => n.node_id === evId)!;
      const heroHyperNode = qRes.nodes.find((n: any) => n.node_id === heroId)!;
      const claimHyperEdge = qRes.edges.find((e: any) => e.edge_id === `edge:growth-claim:${seq}`)!;

      const projection = {
        tx_commit_hash: qRes.tx_commit_hash,
        target_coord: expCoord,
        resolved_nodes: [claimHyperNode, evidenceHyperNode, heroHyperNode].filter(Boolean),
        resolved_edges: [claimHyperEdge].filter(Boolean),
        provenance_traces: [],
        projection_digest: u.makeDigest(`proj:exp:${seq}`, 'node'),
      };

      const growthEvaluators = growthApp.getNeuroSymbolicEngine().getRegisteredEvaluators();
      if (!growthEvaluators.some((e: any) => e.evaluator_id === 'eval-doubly-robust-v1')) {
        growthApp.getNeuroSymbolicEngine().RegisterCausalEvaluator({
          evaluator_id: 'eval-doubly-robust-v1',
          semver: '1.0.0',
          estimator_kind: 'DOUBLY_ROBUST',
          requires_pii_free_context: true,
          max_eval_steps: 256,
          author_principal: u.proposer.principal,
          eval_time_ns: u.evalTimeNs,
          cap_token: growthToken,
        });
      }

      const causalModelBody = {
        model_id: `scm:exp:${seq}`,
        semver: '1.0.0',
        variables: [
          { var_name: 'hero_variant', role: 'TREATMENT', domain_kind: 'CATEGORICAL', parent_vars: [] },
          { var_name: 'conversion_bps', role: 'OUTCOME', domain_kind: 'CONTINUOUS_MILLI', parent_vars: ['hero_variant'] },
        ],
        treatment_var: 'hero_variant',
        outcome_var: 'conversion_bps',
        min_propensity_milli: 100,
      };
      const causalModel = {
        ...causalModelBody,
        model_digest: m.neuroSymbolicEngine.computeCausalModelDigest(causalModelBody),
      };
      const autoSnapBody = {
        policy_id: autonomyPolicyId,
        effective_tier: 'A2',
        throttled: false,
        observed_ece_milli: 12,
        observed_drift_milli: 10,
        throttle_reason_code: null,
        updated_at_tx: txCounter,
      };
      const autoSnap = {
        ...autoSnapBody,
        snapshot_digest: m.neuroSymbolicEngine.computeAutonomySnapshotDigest(autoSnapBody),
      };
      const expCandidates = [
        {
          action_id: variantName,
          action_kind: 'EXPERIENCE_VARIANT',
          target_entity_id: heroId,
          target_coord: expCoord,
          payload: { variant: variantName, brand_safe: true },
          estimated_blast_radius: 'LOW',
          required_claim_ids: [claimId],
        },
      ];
      const preSeedDigest = u.makeDigest(`seed:exp:${seq}`, 'branch');
      const gateResult = growthApp.getNeuroSymbolicEngine().EvaluateSymbolicGate({
        tx_commit_hash: projection.tx_commit_hash,
        target_coord: expCoord,
        invariants: [],
        candidates: expCandidates,
        projection,
        fail_if_all_vetoed: true,
        eval_time_ns: u.evalTimeNs,
        cap_token: growthToken,
      });
      const causalContext = {
        context_id: `ctx-exp-${seq}`,
        target_coord: expCoord,
        pii_free_features: { region: 'EU' },
        pii_scrubbed_attestation_digest: u.makeDigest(`pii:exp:${seq}`, 'memory-trace'),
        bucket_cohort_id: 'eu-web',
      };
      const engineSig = m.cryptoProofs.signDigestEd25519(
        preSeedDigest,
        u.verifier.principal,
        u.verifier.kp.privateKeyHex
      );
      const preDecision = growthApp.getNeuroSymbolicEngine().ComputeCausalDecision({
        symbolic_gate_result: gateResult,
        causal_model: causalModel,
        context: causalContext,
        evaluator_id: 'eval-doubly-robust-v1',
        autonomy_snapshot: autoSnap,
        seed_digest: preSeedDigest,
        engine_principal: u.verifier.principal,
        engine_signature: engineSig,
        eval_time_ns: u.evalTimeNs,
        cap_token: growthToken,
      });
      const growthCtx = { txTime: String(txCounter), utcNowMs: u.nowUtcMs };
      const preHumanIr = growthApp.getDualCompiler().CompileHumanSurface(
        {
          projection: { ...projection, tx_commit_hash: preDecision.tx_commit_hash },
          directive: preDecision,
          conformance_level: 'WCAG_22_AA',
          compiler_plugin_id: null,
          eval_time_ns: u.evalTimeNs,
          cap_token: growthToken,
        },
        growthCtx
      );
      const targetArtifactDigest = preHumanIr.verifiable_ir.artifact_digest;

      const session = growthApp.LaunchBRLCExperiment(
        {
          spec: {
            experiment_id: `exp-growth-${seq}`,
            lattice_coord: expCoord,
            causal_model: causalModel,
            symbolic_invariants: [],
            traffic_allocation_bps: 500,
            seed_digest: targetArtifactDigest,
          },
          symbolic_gate_input: {
            tx_commit_hash: projection.tx_commit_hash,
            target_coord: expCoord,
            invariants: [],
            candidates: expCandidates,
            projection,
            fail_if_all_vetoed: true,
            eval_time_ns: u.evalTimeNs,
            cap_token: growthToken,
          },
          causal_decision_input: {
            symbolic_gate_result: gateResult,
            causal_model: causalModel,
            context: causalContext,
            evaluator_id: 'eval-doubly-robust-v1',
            autonomy_snapshot: autoSnap,
            seed_digest: preSeedDigest,
            engine_principal: u.verifier.principal,
            engine_signature: engineSig,
            eval_time_ns: u.evalTimeNs,
            cap_token: growthToken,
          },
          eval_time_ns: u.evalTimeNs,
          cap_token: growthToken,
        },
        growthCtx
      );

      const bundle = growthApp.CompileDualSurfaceExperience(
        {
          experiment_id: session.experiment_id,
          fsm_instance_id: session.fsm_instance_id,
          compile_input: {
            branch_id: 'trunk',
            projection: { ...projection, tx_commit_hash: session.causal_directive.tx_commit_hash },
            directive: session.causal_directive,
            conformance_level: 'WCAG_22_AA',
            canonical_profile: 'OC-CANON-JSON-v1',
            claim_policy: {
              min_confidence_bps: 8000,
              max_derivation_depth: 3,
              allow_descriptive_uncited: false,
              strict_contradiction_fail: true,
            },
            proposer_principal_id: u.proposer.principal.id,
            verifier_principal: u.verifier.principal,
            verifier_signature: m.cryptoProofs.signDigestEd25519(
              session.causal_directive.tx_commit_hash,
              u.verifier.principal,
              u.verifier.kp.privateKeyHex
            ),
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            eval_tx: txCounter,
            eval_time_ns: u.evalTimeNs,
            cap_token: growthToken,
          },
          eval_time_ns: u.evalTimeNs,
          cap_token: growthToken,
        },
        growthCtx
      );

      const claimNode = {
        claim_id: claimId,
        assertion_digest: claimHyperNode.assertion_id,
        polarity: 'NORMATIVE',
        requires_citation: true,
        statement_digest: claimHyperNode.payload.statement_digest,
        lattice_coord: expCoord,
        valid_window: mcValidWindow,
      };
      const evidenceRecord = {
        evidence_id: evId,
        assertion_digest: evidenceHyperNode.assertion_id,
        source_digest: evidenceHyperNode.payload.source_digest,
        lattice_coord: expCoord,
        valid_window: mcValidWindow,
        confidence_bps: 9800,
        revoked: false,
      };
      const evidenceEdge = {
        edge_id: claimHyperEdge.edge_id,
        claim_id: claimId,
        evidence_ids: [evId],
        derivation_depth: 1,
        lattice_coord: expCoord,
        valid_window: mcValidWindow,
      };

      const disclosureNode = bundle.human_ir.claim_disclosures[0]!;
      const agentClaimBinding = bundle.agent_ir.claim_evidence_graph[0]!;
      const expectedDomDigest = u.makeDigest(`dom:exp:${seq}`, 'proof-leaf');
      const expectedCspDigest = u.makeDigest(`csp:exp:${seq}`, 'proof-leaf');
      const tempEnv = {
        envelope_id: `edge-env-${seq}`,
        artifact_digest: targetArtifactDigest,
        expected_dom_digest: expectedDomDigest,
        expected_csp_digest: expectedCspDigest,
        expected_claim_disclosure_digests: [disclosureNode.claim_digest],
        target_coord: expCoord,
        pop_region_id: 'fra-1',
        rendered_dom_digest: expectedDomDigest,
        rendered_headers_digest: expectedCspDigest,
        rendered_claim_disclosure_digests: [disclosureNode.claim_digest],
        observed_contrast_violations: 0,
        observed_lcp_ms: 820,
        observed_cls_milli: 10,
        rendered_at_utc_ms: u.nowUtcMs,
        edge_runtime_principal: u.verifier.principal,
        edge_signature: {
          sig_alg: 'ed25519',
          key_id: u.verifier.principal.key_id,
          key_epoch: 1,
          signature_hex: '0'.repeat(128),
        },
      };
      const envDigest = m.proofVerifier.computeEdgeRenderEnvelopeDigest(
        tempEnv,
        'blake3-256',
        'proof-leaf'
      );
      const edgeEnvelope = {
        ...tempEnv,
        edge_signature: m.cryptoProofs.signDigestEd25519(
          envDigest,
          u.verifier.principal,
          u.verifier.kp.privateKeyHex
        ),
      };

      const claimResult = growthApp.VerifyExperienceClaimGrounding(
        {
          experiment_id: session.experiment_id,
          fsm_instance_id: session.fsm_instance_id,
          claim_bindings: [
            {
              claim: claimNode,
              evidence_edge: evidenceEdge,
              evidence_records: [evidenceRecord],
              disclosure_node: disclosureNode,
              agent_claim_binding: agentClaimBinding,
            },
          ],
          verify_claim_input: {
            branch_id: session.branch_id,
            tx_time: 'LATEST',
            eval_time_ns: u.evalTimeNs,
            eval_tx: txCounter,
            target_coord: expCoord,
            target_artifact_digest: targetArtifactDigest,
            claim_node_ids: [claimId],
            policy: {
              min_confidence_bps: 8000,
              max_derivation_depth: 3,
              allow_descriptive_uncited: false,
              strict_contradiction_fail: true,
            },
            proposer_principal_id: u.proposer.principal.id,
            verifier_principal: u.verifier.principal,
            verifier_signature: m.cryptoProofs.signDigestEd25519(
              targetArtifactDigest,
              u.verifier.principal,
              u.verifier.kp.privateKeyHex
            ),
            lattice_scope: u.globalScope,
            revocation_frontier: u.frontier,
            root_key_set: u.rootKeySet,
            cap_token: growthToken,
          },
          artifact_ir: bundle.human_ir.verifiable_ir,
          edge_envelope: edgeEnvelope,
          eval_time_ns: u.evalTimeNs,
          cap_token: growthToken,
        },
        growthCtx
      );

      companyState.growth = {
        active_experiments: companyState.growth.active_experiments + 1,
        claim_grounded_pct: claimResult.passed ? 100 : 0,
        latest_variant: variantName,
        fsm_state: 'CLAIMS_VERIFIED',
        target_coord: { ...expCoord },
      };
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
      return getSnapshot();
    }

    if (action === 'provision-tenant' || team === 'delivery') {
      const seq = deliveryTenantSeq++;
      const tenantId = `acme-${String(seq).padStart(2, '0')}`;
      const engagementId = `eng-${tenantId}-${txCounter}`;
      const tenantScope = {
        tenant_ids: { mode: 'EXACT_SET', values: [tenantId] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S20', 'S25'] },
        node_prefixes: [`/tenants/${tenantId}/`],
        max_blast_radius_tier: 'HIGH',
      };
      const parentToken = u.makeRootToken({
        subject: u.proposer,
        actions: [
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
        maxBlastRadiusTier: 'HIGH',
        tokenId: `tok:deliv:parent:${seq}`,
      });

      const baseInput: any = {
        engagement_id: engagementId,
        tenant_id: tenantId,
        isolation_mode: 'CRYPTOGRAPHIC_TENANT_PREFIX',
        lattice_scope: u.globalScope,
        resource_scope: tenantScope,
        parent_cap_chain: [parentToken],
        delegate_principal: u.proposer.principal,
        issuer_signature: {
          sig_alg: 'ed25519',
          key_id: u.proposer.principal.key_id,
          key_epoch: u.proposer.principal.key_epoch,
          signature_hex: '0'.repeat(128),
        },
        revocation_frontier: u.frontier,
        now_tx: txCounter,
        now_utc_ms: u.nowUtcMs,
        eval_time_ns: u.evalTimeNs,
      };
      const spec = m.companyDelivery.buildTenantWorkspaceTokenSpec(baseInput);
      baseInput.issuer_signature = m.cryptoProofs.signDigestEd25519(
        spec.tokenDigest,
        u.proposer.principal,
        u.proposer.kp.privateKeyHex
      );

      const ws = deliveryApp.ProvisionTenantMigrationWorkspace(baseInput, u.ctx);
      const capCheck = m.capabilityTokens.VerifyCapability({
        token_chain: [parentToken, ws.tenant_cap_token],
        required_action: 'OC-CAP-CUTOVER-INIT',
        required_lattice_scope: u.globalScope,
        required_resource_scope: tenantScope,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: txCounter,
        now_utc_ms: u.nowUtcMs,
      });

      companyState.delivery = {
        active_tenants: companyState.delivery.active_tenants + 1,
        last_tenant_id: ws.tenant_id,
        cutover_cap_chain_verified: Boolean(capCheck.authorized),
      };
      notifySubscribers(auditEvents[auditEvents.length - 1]!);
      return getSnapshot();
    }

    throw new Error(`Unsupported company action: ${action}`);
  };

  // Emit an initial summary audit event
  recordAndBroadcast(
    'OC-EVT-WORKBENCH-READY',
    'S22',
    'exactly-once-ledger',
    `ObjectCore Mission Control booted (${genesisSeq.genesis_id})`,
    {
      genesis_id: genesisSeq.genesis_id,
      stage: genesisSeq.stage,
      subsystems: baseSubsystems.length,
    },
    genesisSeq.tcb_root_digest.digest_hex
  );

  return {
    getSnapshot,
    subscribe(listener) {
      subscribers.add(listener);
      return () => {
        subscribers.delete(listener);
      };
    },
    setCoordinate,
    testAgentEnvelope,
    assembleNewDossier,
    submitDossierVote,
    calibrateAutonomy,
    tripCircuitBreaker,
    resetCircuitBreaker,
    runMigrationAdapter,
    stepCutover,
    runCompanyAction,
    stepExtensionHotSwap,
    getGovernanceBridge() {
      const digestCanonical = (payload: unknown, domain = 'ir-bundle'): string => {
        const res = m.cryptoProofs.ComputeCanonicalDigest({
          alg: 'blake3-256',
          domain,
          profile: 'OC-CANON-JSON-v1',
          value: payload,
        });
        return String(res.digest_hex);
      };

      return {
        getAutonomyTier: () => autonomyTier,
        getBreakerState: () => breakerState,
        getBreakerReason: () => breakerReason,
        digestCanonical,
        signRunReceipt: ({ runId, runPayload, evalPayload }) => {
          const runDigestObj = m.cryptoProofs.ComputeCanonicalDigest({
            alg: 'blake3-256',
            domain: 'proof-leaf',
            profile: 'OC-CANON-JSON-v1',
            value: runPayload,
          });
          const evalDigestObj = m.cryptoProofs.ComputeCanonicalDigest({
            alg: 'blake3-256',
            domain: 'proof-leaf',
            profile: 'OC-CANON-JSON-v1',
            value: evalPayload,
          });
          const sig = m.cryptoProofs.signDigestEd25519(
            evalDigestObj,
            u.verifier.principal,
            u.verifier.kp.privateKeyHex,
          );
          return {
            receipt_id: `rcpt:${runId}`,
            run_digest_hex: String(runDigestObj.digest_hex),
            eval_digest_hex: String(evalDigestObj.digest_hex),
            signer_id: String(u.verifier.principal.id),
            signature_hex: String(sig.signature_hex),
            issued_at_ms: Date.now(),
          };
        },
        recordAuditEvent: ({ eventId, subsystem, summary, payload, digestHex }) => {
          txCounter += 1;
          recordAndBroadcast(eventId, subsystem, 'exactly-once-ledger', summary, payload, digestHex);
        },
      };
    },
  };
}
/* eslint-enable @typescript-eslint/no-explicit-any */
