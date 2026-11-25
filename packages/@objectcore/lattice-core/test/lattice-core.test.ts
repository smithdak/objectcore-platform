import { describe, expect, it } from 'vitest';
import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  ComputeCanonicalDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
} from '@objectcore/crypto-proofs';
import type {
  CanonicalMap,
  HyperEdge,
  HyperNode,
  LatticeCoord,
  OcCtrGraph002Contract,
  ResolveEffectiveGraphRequest,
} from '@objectcore/graph-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import {
  createLatticeResolver,
  LatticeError,
} from '../src/index.js';

function makeZeroDigest(domain: ContentDigest['domain'] = 'node'): ContentDigest {
  return {
    alg: 'blake3-256',
    domain,
    digest_hex: '0'.repeat(64),
  };
}

function makePrincipal(id = 'oc:principal:root:00000000000000000000000000000001'): PrincipalId {
  const kp = generateEd25519Keypair();
  return {
    principal_class: 'HUMAN_ROOT',
    id,
    key_id: 'key-1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: kp.publicKeyHex,
    trust_anchor_digest: makeZeroDigest('root-set'),
    kernel_measurement_digest: null,
  };
}

const TEST_PRINCIPAL = makePrincipal();

function makeUnanchoredCapToken(
  actions: string[] = ['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-LATTICE-WRITE'],
  latticeScope?: Partial<LatticeScopeDescriptor>,
  overrides?: Partial<CapabilityToken>
): CapabilityToken {
  const scope: LatticeScopeDescriptor = {
    brand: latticeScope?.brand ?? { mode: 'ALL', values: [] },
    region: latticeScope?.region ?? { mode: 'ALL', values: [] },
    locale: latticeScope?.locale ?? { mode: 'ALL', values: [] },
    channel: latticeScope?.channel ?? { mode: 'ALL', values: [] },
  };
  const body: CapabilityTokenBody = {
    token_id: 'tok-test-1',
    issuer: TEST_PRINCIPAL,
    subject: TEST_PRINCIPAL,
    actions,
    lattice_scope: scope,
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'HIGH',
    },
    not_before_tx: 0,
    not_after_tx: 1000,
    not_before_utc_ms: 0,
    not_after_utc_ms: 9_999_999_999_999,
    max_delegation_depth: 4,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: 'nonce-1',
  };
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: TEST_PRINCIPAL.key_id,
      key_epoch: TEST_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
    ...overrides,
  };
}

function makeHyperNode(params: {
  node_id: string;
  payload: CanonicalMap;
  lattice_coord: LatticeCoord;
  tx_from?: number;
  tx_to?: number | null;
  valid_from_ns?: number;
  valid_to_ns?: number | null;
  node_kind?: string;
}): HyperNode {
  const payload_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: params.payload as never,
  });
  const tx_window = {
    tx_from: params.tx_from ?? 1,
    tx_to: params.tx_to ?? null,
  };
  const valid_window = {
    valid_from_ns: params.valid_from_ns ?? 0,
    valid_to_ns: params.valid_to_ns ?? null,
  };
  const assertion_id = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: {
      node_id: params.node_id,
      node_kind: params.node_kind ?? 'ExperienceFragment',
      payload_digest,
      lattice_coord: params.lattice_coord,
      valid_window,
      tx_from: tx_window.tx_from,
      author_principal: TEST_PRINCIPAL.id,
    } as never,
  });

  return {
    node_id: params.node_id,
    assertion_id,
    node_kind: params.node_kind ?? 'ExperienceFragment',
    payload: params.payload,
    payload_digest,
    lattice_coord: params.lattice_coord,
    tx_window,
    valid_window,
    supersedes_assertion: null,
    merkle_commit: makeZeroDigest('branch'),
    author_principal: TEST_PRINCIPAL,
    cap_token_digest: makeZeroDigest('cap-token'),
  };
}

function makeHyperEdge(params: {
  edge_id: string;
  attributes: CanonicalMap;
  participants: HyperEdge['participants'];
  lattice_coord: LatticeCoord;
  tx_from?: number;
  valid_from_ns?: number;
  valid_to_ns?: number | null;
}): HyperEdge {
  const attributes_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'edge',
    profile: 'OC-CANON-JSON-v1',
    value: params.attributes as never,
  });
  const tx_window = { tx_from: params.tx_from ?? 1, tx_to: null };
  const valid_window = {
    valid_from_ns: params.valid_from_ns ?? 0,
    valid_to_ns: params.valid_to_ns ?? null,
  };
  const assertion_id = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'edge',
    profile: 'OC-CANON-JSON-v1',
    value: {
      edge_id: params.edge_id,
      edge_kind: 'CompositionEdge',
      participants: params.participants,
      attributes_digest,
      lattice_coord: params.lattice_coord,
      valid_window,
      tx_from: tx_window.tx_from,
    } as never,
  });
  return {
    edge_id: params.edge_id,
    assertion_id,
    edge_kind: 'CompositionEdge',
    participants: params.participants,
    attributes: params.attributes,
    attributes_digest,
    lattice_coord: params.lattice_coord,
    tx_window,
    valid_window,
    supersedes_assertion: null,
    merkle_commit: makeZeroDigest('branch'),
    author_principal: TEST_PRINCIPAL,
    cap_token_digest: makeZeroDigest('cap-token'),
  };
}

function expectLatticeErrorCode(fn: () => unknown, expectedCode: string): LatticeError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(LatticeError);
    const lErr = err as LatticeError;
    expect(lErr.code).toBe(expectedCode);
    return lErr;
  }
  throw new Error(`Expected LatticeError(${expectedCode}) to be thrown`);
}

describe('@objectcore/lattice-core (OC-CTR-GRAPH-002)', () => {
  it('implements OcCtrGraph002Contract via createLatticeResolver()', () => {
    const resolver: OcCtrGraph002Contract = createLatticeResolver();
    expect(typeof resolver.RegisterAxisPoset).toBe('function');
    expect(typeof resolver.AddOverrideEdge).toBe('function');
    expect(typeof resolver.ResolveEffectiveGraph).toBe('function');
  });

  describe('RegisterAxisPoset & INV-GRAPH-004', () => {
    it('registers DAG axis poset, computes longest-path depths, and emits AxisPosetUpdatedEvent', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken(['OC-CAP-GRAPH-LATTICE-WRITE']);

      const commitHash = resolver.RegisterAxisPoset({
        poset: {
          axis: 'R',
          top_element: '*',
          parent_edges: {
            '*': [],
            amer: ['*'],
            'west-coast': ['*'],
            us: ['amer'],
            'us-ca': ['us', 'west-coast'],
          },
        },
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });

      expect(commitHash.alg).toBe('blake3-256');
      expect(commitHash.digest_hex).toMatch(/^[0-9a-f]{64}$/);
      expect(resolver.getAxisDepth('R', '*')).toBe(0);
      expect(resolver.getAxisDepth('R', 'amer')).toBe(1);
      expect(resolver.getAxisDepth('R', 'west-coast')).toBe(1);
      expect(resolver.getAxisDepth('R', 'us')).toBe(2);
      // Longest-path depth: max(depth(us)=2, depth(west-coast)=1) + 1 = 3
      expect(resolver.getAxisDepth('R', 'us-ca')).toBe(3);

      const events = resolver.getEmittedEvents();
      expect(events).toHaveLength(1);
      expect(events[0]!.event_id).toBe('OC-EVT-GRAPH-AXIS-POSET-UPDATED');
    });

    it('rejects direct, 2-node, and 3-node cycles with E_GRAPH_AXIS_CYCLE', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken(['OC-CAP-GRAPH-LATTICE-WRITE']);

      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: {
              axis: 'R',
              top_element: '*',
              parent_edges: { '*': [], us: ['us', '*'] },
            },
            eval_time_ns: 1000,
            cap_token: cap,
          }),
        'E_GRAPH_AXIS_CYCLE'
      );

      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: {
              axis: 'B',
              top_element: '*',
              parent_edges: { '*': [], a: ['b', '*'], b: ['a'] },
            },
            eval_time_ns: 1000,
            cap_token: cap,
          }),
        'E_GRAPH_AXIS_CYCLE'
      );

      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: {
              axis: 'C',
              top_element: '*',
              parent_edges: { '*': [], a: ['b'], b: ['c'], c: ['a'] },
            },
            eval_time_ns: 1000,
            cap_token: cap,
          }),
        'E_GRAPH_AXIS_CYCLE'
      );
    });

    it('rejects non-"*" top_element and unreachable orphan elements with E_GRAPH_INVALID_TOP_ELEMENT', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken(['OC-CAP-GRAPH-LATTICE-WRITE']);

      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: {
              axis: 'R',
              top_element: 'GLOBAL',
              parent_edges: { GLOBAL: [], us: ['GLOBAL'] },
            },
            eval_time_ns: 1000,
            cap_token: cap,
          }),
        'E_GRAPH_INVALID_TOP_ELEMENT'
      );

      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: {
              axis: 'R',
              top_element: '*',
              parent_edges: { '*': [], us: ['*'], orphan: [] },
            },
            eval_time_ns: 1000,
            cap_token: cap,
          }),
        'E_GRAPH_INVALID_TOP_ELEMENT'
      );

      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: {
              axis: 'R',
              top_element: '*',
              parent_edges: { '*': ['other'], other: [] },
            },
            eval_time_ns: 1000,
            cap_token: cap,
          }),
        'E_GRAPH_INVALID_TOP_ELEMENT'
      );
    });
  });

  describe('AddOverrideEdge & Override Dominance', () => {
    it('validates existence, branch, and acyclicity, and enforces EXPLICIT_OVERRIDE_EDGE dominance', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken(['OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-LATTICE-WRITE']);

      const nGlobal = makeHyperNode({
        node_id: 'hero-1',
        payload: { headline: 'Global Hero' },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      });
      const nExact = makeHyperNode({
        node_id: 'hero-1',
        payload: { headline: 'Exact US Web Hero' },
        lattice_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
      });
      const nMid = makeHyperNode({
        node_id: 'hero-1',
        payload: { headline: 'Mid Acme Hero' },
        lattice_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
      });

      resolver.ingestNodes('trunk', [nGlobal, nExact, nMid]);

      // Unknown branch
      expectLatticeErrorCode(
        () =>
          resolver.AddOverrideEdge({
            branch_id: 'br-missing',
            winner_assertion_id: nGlobal.assertion_id,
            loser_assertion_id: nExact.assertion_id,
            scope_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
            valid_window: { valid_from_ns: 0, valid_to_ns: null },
            cap_token: cap,
          }),
        'E_GRAPH_BRANCH_NOT_FOUND'
      );

      // Missing assertion
      expectLatticeErrorCode(
        () =>
          resolver.AddOverrideEdge({
            branch_id: 'trunk',
            winner_assertion_id: makeZeroDigest('node'),
            loser_assertion_id: nExact.assertion_id,
            scope_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
            valid_window: { valid_from_ns: 0, valid_to_ns: null },
            cap_token: cap,
          }),
        'E_GRAPH_ASSERTION_NOT_FOUND'
      );

      // Self-cycle
      expectLatticeErrorCode(
        () =>
          resolver.AddOverrideEdge({
            branch_id: 'trunk',
            winner_assertion_id: nGlobal.assertion_id,
            loser_assertion_id: nGlobal.assertion_id,
            scope_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
            valid_window: { valid_from_ns: 0, valid_to_ns: null },
            cap_token: cap,
          }),
        'E_GRAPH_OVERRIDE_CYCLE'
      );

      // Add transitive override chain: nGlobal -> nMid -> nExact
      const receipt1 = resolver.AddOverrideEdge({
        branch_id: 'trunk',
        winner_assertion_id: nGlobal.assertion_id,
        loser_assertion_id: nMid.assertion_id,
        scope_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
        cap_token: cap,
      });
      expect(receipt1.tx_seq).toBe(2);

      resolver.AddOverrideEdge({
        branch_id: 'trunk',
        winner_assertion_id: nMid.assertion_id,
        loser_assertion_id: nExact.assertion_id,
        scope_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
        cap_token: cap,
      });

      // Transitive cycle nExact -> nGlobal must reject
      expectLatticeErrorCode(
        () =>
          resolver.AddOverrideEdge({
            branch_id: 'trunk',
            winner_assertion_id: nExact.assertion_id,
            loser_assertion_id: nGlobal.assertion_id,
            scope_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
            valid_window: { valid_from_ns: 0, valid_to_ns: 1000 },
            cap_token: cap,
          }),
        'E_GRAPH_OVERRIDE_CYCLE'
      );

      // Disjoint valid_window does NOT cycle
      const disjointReceipt = resolver.AddOverrideEdge({
        branch_id: 'trunk',
        winner_assertion_id: nExact.assertion_id,
        loser_assertion_id: nGlobal.assertion_id,
        scope_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        valid_window: { valid_from_ns: 1000, valid_to_ns: 2000 },
        cap_token: cap,
      });
      expect(disjointReceipt.assertion_ids).toHaveLength(1);

      // At valid_time_ns=500, nGlobal wins over exact coord via EXPLICIT_OVERRIDE_EDGE
      const projection = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 500,
        target_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
        entity_ids: ['hero-1'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });

      expect(projection.resolved_nodes).toHaveLength(1);
      expect(projection.resolved_nodes[0]!.payload).toEqual({ headline: 'Global Hero' });
      expect(projection.provenance_traces[0]!.field_provenance[0]!.resolution_rule).toBe(
        'EXPLICIT_OVERRIDE_EDGE'
      );
      expect(projection.provenance_traces[0]!.suppressed_competitors).toHaveLength(2);

      // Time-travel before OverrideEdge was committed (tx_time=1): exact coord wins!
      const historical = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 1,
        valid_time_ns: 500,
        target_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
        entity_ids: ['hero-1'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });
      expect(historical.resolved_nodes[0]!.payload).toEqual({ headline: 'Exact US Web Hero' });
      expect(historical.provenance_traces[0]!.field_provenance[0]!.resolution_rule).toBe(
        'EXACT_COORD'
      );
    });
  });

  describe('Specificity Ranking, Inheritance & Diamond Policies', () => {
    it('ranks deepest poset specialization higher than shallower multi-axis coordinates', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken();

      resolver.RegisterAxisPoset({
        poset: {
          axis: 'R',
          top_element: '*',
          parent_edges: {
            '*': [],
            amer: ['*'],
            us: ['amer'],
            'us-ca': ['us'],
          },
        },
        eval_time_ns: 1000,
        cap_token: cap,
      });

      const deepRegion = makeHyperNode({
        node_id: 'pricing',
        payload: { tax: 'CA' },
        lattice_coord: { brand: '*', region: 'us-ca', locale: '*', channel: '*' }, // total_spec = 3
      });
      const twoShallowAxes = makeHyperNode({
        node_id: 'pricing',
        payload: { tax: 'AcmeWeb' },
        lattice_coord: { brand: 'acme', region: '*', locale: '*', channel: 'web' }, // total_spec = 2
      });

      resolver.ingestNodes('trunk', [twoShallowAxes, deepRegion]);

      const proj = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: 'us-ca', locale: 'en', channel: 'web' },
        entity_ids: ['pricing'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });

      expect(proj.resolved_nodes[0]!.payload).toEqual({ tax: 'CA' });
      const fp = proj.provenance_traces[0]!.field_provenance[0]!;
      expect(fp.resolution_rule).toBe('INHERITED_SPECIFICITY');
      expect(fp.inherited_axes).toEqual(['B', 'L', 'C']);
      expect(fp.overridden_axes).toEqual(['R']);
    });

    it('fails closed on incomparable equal-rank diamonds under STRICT_FAIL_AMBIGUOUS and breaks ties under DETERMINISTIC_AXIS_PRIORITY', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken();

      const byLocale = makeHyperNode({
        node_id: 'banner',
        payload: { text: 'English Banner' },
        lattice_coord: { brand: '*', region: '*', locale: 'en', channel: '*' },
      });
      const byChannel = makeHyperNode({
        node_id: 'banner',
        payload: { text: 'Web Banner' },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: 'web' },
      });
      resolver.ingestNodes('trunk', [byLocale, byChannel]);

      const baseReq: ResolveEffectiveGraphRequest = {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
        entity_ids: ['banner'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['L', 'C', 'B', 'R'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      };

      const err = expectLatticeErrorCode(
        () => resolver.ResolveEffectiveGraph(baseReq),
        'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND'
      );
      expect(err.detail?.entity_id).toBe('banner');
      expect(err.detail?.field_path).toBeNull();
      expect(err.detail?.competing_assertions).toHaveLength(2);

      // Now resolve with DETERMINISTIC_AXIS_PRIORITY: L > C
      const winLocale = resolver.ResolveEffectiveGraph({
        ...baseReq,
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['L', 'C', 'B', 'R'],
      });
      expect(winLocale.resolved_nodes[0]!.payload).toEqual({ text: 'English Banner' });
      expect(winLocale.provenance_traces[0]!.diamond_resolved_by_policy).toBe(true);
      expect(winLocale.provenance_traces[0]!.field_provenance[0]!.resolution_rule).toBe(
        'AXIS_PRIORITY_TIEBREAK'
      );

      // Flip axis_priority to C > L
      const winChannel = resolver.ResolveEffectiveGraph({
        ...baseReq,
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['C', 'L', 'B', 'R'],
      });
      expect(winChannel.resolved_nodes[0]!.payload).toEqual({ text: 'Web Banner' });
      expect(winChannel.provenance_traces[0]!.suppressed_competitors).toEqual([
        byLocale.assertion_id,
      ]);
    });
  });

  describe('FIELD_LEVEL_OVERLAY, Escaped Paths & (p, p.*) Prefix-Dominance', () => {
    it('merges disjoint nested fields and detects secondary-rank collisions reporting smallest field_path', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken();

      // Dominant assertion at exact coord defines only seo.title
      const a1 = makeHyperNode({
        node_id: 'page-home',
        payload: {
          seo: { title: 'Exact Title' },
        },
        lattice_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
      });
      // Equal-rank incomparable secondary assertions both define alpha & seo.subtitle
      const a2 = makeHyperNode({
        node_id: 'page-home',
        payload: {
          alpha: 'from-locale',
          seo: { subtitle: 'Locale Subtitle', title: 'Old' },
          'a.b': 'dot-key-locale',
        },
        lattice_coord: { brand: '*', region: '*', locale: 'en', channel: '*' },
      });
      const a3 = makeHyperNode({
        node_id: 'page-home',
        payload: {
          alpha: 'from-channel',
          seo: { subtitle: 'Web Subtitle' },
          'a\\b': 'slash-key-channel',
        },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: 'web' },
      });

      resolver.ingestNodes('trunk', [a1, a2, a3]);

      // STRICT_FAIL_AMBIGUOUS must detect secondary collisions and report smallest field_path ("alpha" < "seo.subtitle")
      const err = expectLatticeErrorCode(
        () =>
          resolver.ResolveEffectiveGraph({
            branch_id: 'trunk',
            tx_time: 'LATEST',
            valid_time_ns: 10,
            target_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
            entity_ids: ['page-home'],
            merge_strategy: 'FIELD_LEVEL_OVERLAY',
            resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
            axis_priority: ['C', 'L', 'R', 'B'],
            eval_time_ns: 1_000_000,
            cap_token: cap,
          }),
        'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND'
      );
      expect(err.detail?.field_path).toBe('alpha');
      expect(err.detail?.competing_assertions).toHaveLength(2);

      // Under DETERMINISTIC_AXIS_PRIORITY (C > L), channel wins alpha & seo.subtitle, exact wins seo.title, and escaped keys survive!
      const merged = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
        entity_ids: ['page-home'],
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['C', 'L', 'R', 'B'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });

      expect(merged.resolved_nodes[0]!.payload).toEqual({
        'a.b': 'dot-key-locale',
        'a\\b': 'slash-key-channel',
        alpha: 'from-channel',
        seo: {
          subtitle: 'Web Subtitle',
          title: 'Exact Title',
        },
      });
      const trace = merged.provenance_traces[0]!;
      expect(trace.diamond_resolved_by_policy).toBe(true);
      const paths = trace.field_provenance.map((fp) => fp.field_path);
      expect(paths).toEqual(['a\\.b', 'a\\\\b', 'alpha', 'seo.subtitle', 'seo.title']);
    });

    it('resolves (p, p.*) prefix dominance deterministically in both directions and rejects incomparable overlap in STRICT_FAIL_AMBIGUOUS', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken();

      // Case 1: Higher-rank atomic empty map p="seo"={} beats lower-rank p.*="seo.title"
      const highEmpty = makeHyperNode({
        node_id: 'doc-1',
        payload: { seo: {} },
        lattice_coord: { brand: 'acme', region: 'us', locale: '*', channel: '*' }, // total_spec = 2
      });
      const lowNested = makeHyperNode({
        node_id: 'doc-1',
        payload: { seo: { title: 'Base Title', desc: 'Base Desc' } },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' }, // total_spec = 0
      });

      // Case 2: Higher-rank nested p.*="meta.author" beats lower-rank atomic p="meta"={}
      const lowEmptyMeta = makeHyperNode({
        node_id: 'doc-2',
        payload: { meta: {} },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' }, // total_spec = 0
      });
      const highNestedMeta = makeHyperNode({
        node_id: 'doc-2',
        payload: { meta: { author: 'Alice' } },
        lattice_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' }, // total_spec = 1
      });

      // Case 3: Incomparable equal-rank (p="cfg"={}, p.*="cfg.enabled"=true)
      const incompParent = makeHyperNode({
        node_id: 'doc-3',
        payload: { cfg: {} },
        lattice_coord: { brand: '*', region: '*', locale: 'en', channel: '*' }, // spec = 1 (L)
      });
      const incompChild = makeHyperNode({
        node_id: 'doc-3',
        payload: { cfg: { enabled: true } },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: 'web' }, // spec = 1 (C)
      });

      resolver.ingestNodes('trunk', [
        highEmpty,
        lowNested,
        lowEmptyMeta,
        highNestedMeta,
        incompParent,
        incompChild,
      ]);

      const target: LatticeCoord = { brand: 'acme', region: 'us', locale: 'en', channel: 'web' };

      const res12 = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: target,
        entity_ids: ['doc-1', 'doc-2'],
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });

      expect(res12.resolved_nodes[0]!.payload).toEqual({ seo: {} });
      expect(res12.resolved_nodes[1]!.payload).toEqual({ meta: { author: 'Alice' } });
      expect(res12.provenance_traces[0]!.field_provenance.map((f) => f.field_path)).toEqual([
        'seo',
      ]);
      expect(res12.provenance_traces[1]!.field_provenance.map((f) => f.field_path)).toEqual([
        'meta.author',
      ]);

      // Incomparable (p, p.*) fails under STRICT_FAIL_AMBIGUOUS at field_path = "cfg"
      const err3 = expectLatticeErrorCode(
        () =>
          resolver.ResolveEffectiveGraph({
            branch_id: 'trunk',
            tx_time: 'LATEST',
            valid_time_ns: 10,
            target_coord: target,
            entity_ids: ['doc-3'],
            merge_strategy: 'FIELD_LEVEL_OVERLAY',
            resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
            axis_priority: ['C', 'L', 'R', 'B'],
            eval_time_ns: 1_000_000,
            cap_token: cap,
          }),
        'E_GRAPH_CONFLICT_AMBIGUOUS_DIAMOND'
      );
      expect(err3.detail?.field_path).toBe('cfg');

      // Under DETERMINISTIC_AXIS_PRIORITY with C > L, child wins
      const res3 = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: target,
        entity_ids: ['doc-3'],
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['C', 'L', 'R', 'B'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });
      expect(res3.resolved_nodes[0]!.payload).toEqual({ cfg: { enabled: true } });
      expect(res3.provenance_traces[0]!.diamond_resolved_by_policy).toBe(true);
    });
  });

  describe('Cryptographic S01::VerifyCapability + Hierarchical Poset Scope Integration', () => {
    it('authorizes child coordinate via poset ancestor closure in CapabilityToken and rejects out-of-scope tokens', () => {
      const kp = generateEd25519Keypair();
      const rootSetDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'root-set',
        profile: 'OC-CANON-JSON-v1',
        value: { epoch: 1, key_id: 'root-k1' } as never,
      });
      const rootPrincipal: PrincipalId = {
        principal_class: 'HUMAN_ROOT',
        id: 'oc:principal:root:00000000000000000000000000000099',
        key_id: 'root-k1',
        key_epoch: 1,
        public_key_alg: 'ed25519',
        public_key_hex: kp.publicKeyHex,
        trust_anchor_digest: rootSetDigest,
        kernel_measurement_digest: null,
      };
      const rootKeySet: RootKeySet = {
        root_set_digest: rootSetDigest,
        active_principals: [rootPrincipal],
        epoch: 1,
      };

      const revokedRoot = computeRevocationMerkleRoot([]);
      const frontierBody = {
        frontier_epoch: 1,
        issued_at_tx: 0,
        issued_at_utc_ms: 1_000,
        max_staleness_ms: 300_000,
        revoked_token_merkle_root: revokedRoot,
        revoked_token_digests: [],
        revoked_principal_ids: [],
        revoked_key_ids: [],
      };
      const frontierDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'revocation',
        profile: 'OC-CANON-JSON-v1',
        value: frontierBody as never,
      });
      const revocationFrontier: RevocationFrontier = {
        ...frontierBody,
        frontier_digest: frontierDigest,
        signer_principal: rootPrincipal,
        signature: signDigestEd25519(frontierDigest, rootPrincipal, kp.privateKeyPem),
      };

      const signCapToken = (
        id: string,
        actions: string[],
        regionValues: string[]
      ): CapabilityToken => {
        const body: CapabilityTokenBody = {
          token_id: id,
          issuer: rootPrincipal,
          subject: rootPrincipal,
          actions,
          lattice_scope: {
            brand: { mode: 'ALL', values: [] },
            region: { mode: 'EXACT_SET', values: regionValues },
            locale: { mode: 'ALL', values: [] },
            channel: { mode: 'ALL', values: [] },
          },
          resource_scope: {
            tenant_ids: { mode: 'ALL', values: [] },
            subsystem_ids: { mode: 'EXACT_SET', values: ['S02'] },
            node_prefixes: ['*'],
            max_blast_radius_tier: 'HIGH',
          },
          not_before_tx: 0,
          not_after_tx: 1000,
          not_before_utc_ms: 0,
          not_after_utc_ms: 10_000_000,
          max_delegation_depth: 4,
          parent_token_hash: null,
          root_quorum_hash: null,
          revocation_epoch: 1,
          nonce: `nonce-${id}`,
        };
        const token_digest = computeCapabilityTokenDigest(body);
        return {
          ...body,
          token_digest,
          signature: signDigestEd25519(token_digest, rootPrincipal, kp.privateKeyPem),
        };
      };

      const adminToken = signCapToken('tok-admin', ['OC-CAP-GRAPH-LATTICE-WRITE'], ['*']);
      const amerReadToken = signCapToken('tok-amer-read', ['OC-CAP-GRAPH-READ'], ['amer']);
      const euReadToken = signCapToken('tok-eu-read', ['OC-CAP-GRAPH-READ'], ['eu']);

      const resolver = createLatticeResolver({
        trustContext: {
          rootKeySet,
          revocationFrontier,
        },
      });

      resolver.RegisterAxisPoset({
        poset: {
          axis: 'R',
          top_element: '*',
          parent_edges: {
            '*': [],
            amer: ['*'],
            eu: ['*'],
            us: ['amer'],
            'us-ca': ['us'],
          },
        },
        eval_time_ns: 2_000_000_000,
        cap_token: adminToken,
      });

      const node = makeHyperNode({
        node_id: 'n1',
        payload: { label: 'CA Store' },
        lattice_coord: { brand: 'acme', region: 'us-ca', locale: 'en', channel: 'web' },
      });
      resolver.ingestNode('trunk', node);

      // Token scoped to EXACT_SET(["amer"]) validly authorizes "us-ca" because us-ca <=_R amer!
      const ok = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: 'us-ca', locale: 'en', channel: 'web' },
        entity_ids: ['n1'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 2_000_000_000,
        cap_token: amerReadToken,
      });
      expect(ok.resolved_nodes[0]!.payload).toEqual({ label: 'CA Store' });

      // Token scoped to EXACT_SET(["eu"]) fails closed with E_GRAPH_UNAUTHORIZED_CAPABILITY
      expectLatticeErrorCode(
        () =>
          resolver.ResolveEffectiveGraph({
            branch_id: 'trunk',
            tx_time: 'LATEST',
            valid_time_ns: 10,
            target_coord: { brand: 'acme', region: 'us-ca', locale: 'en', channel: 'web' },
            entity_ids: ['n1'],
            merge_strategy: 'WHOLE_ENTITY_REPLACE',
            resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
            axis_priority: ['B', 'R', 'L', 'C'],
            eval_time_ns: 2_000_000_000,
            cap_token: euReadToken,
          }),
        'E_GRAPH_UNAUTHORIZED_CAPABILITY'
      );
    });
  });

  describe('HyperEdges & Bit-Deterministic Projection Digests', () => {
    it('resolves HyperEdges with field-level overlay and yields identical projection_digest regardless of ingestion order', () => {
      const cap = makeUnanchoredCapToken();
      const eGlobal = makeHyperEdge({
        edge_id: 'edge-1',
        attributes: { weight: 1, meta: { source: 'global' } },
        participants: {
          target: [{ node_id: 'n-b', pinned_assertion_id: null }],
          source: [{ node_id: 'n-a', pinned_assertion_id: null }],
        },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      });
      const eChannel = makeHyperEdge({
        edge_id: 'edge-1',
        attributes: { meta: { channelTag: 'web-only' } },
        participants: {
          target: [{ node_id: 'n-b', pinned_assertion_id: null }],
          source: [{ node_id: 'n-a', pinned_assertion_id: null }],
        },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: 'web' },
      });

      const r1 = createLatticeResolver();
      r1.ingestEdges('trunk', [eGlobal, eChannel]);

      const r2 = createLatticeResolver();
      r2.ingestEdges('trunk', [eChannel, eGlobal]);

      const req: ResolveEffectiveGraphRequest = {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: 'us', locale: 'en', channel: 'web' },
        entity_ids: [],
        merge_strategy: 'FIELD_LEVEL_OVERLAY',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      };

      const p1 = r1.ResolveEffectiveGraph(req);
      const p2 = r2.ResolveEffectiveGraph(req);

      expect(p1.resolved_edges).toHaveLength(1);
      expect(p1.resolved_edges[0]!.attributes).toEqual({
        meta: { channelTag: 'web-only', source: 'global' },
        weight: 1,
      });
      expect(Object.keys(p1.resolved_edges[0]!.participants)).toEqual(['source', 'target']);
      expect(p1.projection_digest).toEqual(p2.projection_digest);
    });
  });

  describe('Edge Cases: Tiebreak Fallback, Half-Open Windows, Branch Isolation & Capability Guards', () => {
    it('falls back to assertion_id ASC when all 4 axis depths are equal', () => {
      const resolver = createLatticeResolver();
      const cap = makeUnanchoredCapToken();

      resolver.RegisterAxisPoset({
        poset: {
          axis: 'R',
          top_element: '*',
          parent_edges: {
            '*': [],
            'us-west': ['*'],
            'us-east': ['*'],
            'us-hyb': ['us-west', 'us-east'],
          },
        },
        eval_time_ns: 1000,
        cap_token: cap,
      });

      const nWest = makeHyperNode({
        node_id: 'hyb-node',
        payload: { hub: 'west' },
        lattice_coord: { brand: '*', region: 'us-west', locale: '*', channel: '*' },
      });
      const nEast = makeHyperNode({
        node_id: 'hyb-node',
        payload: { hub: 'east' },
        lattice_coord: { brand: '*', region: 'us-east', locale: '*', channel: '*' },
      });

      resolver.ingestNodes('trunk', [nWest, nEast]);

      const proj = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 0,
        target_coord: { brand: '*', region: 'us-hyb', locale: '*', channel: '*' },
        entity_ids: ['hyb-node'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'DETERMINISTIC_AXIS_PRIORITY',
        axis_priority: ['R', 'B', 'L', 'C'],
        eval_time_ns: 1_000_000,
        cap_token: cap,
      });

      const expectedWinner =
        nWest.assertion_id.digest_hex < nEast.assertion_id.digest_hex ? nWest : nEast;
      expect(proj.resolved_nodes[0]!.assertion_id).toEqual(expectedWinner.assertion_id);
      expect(proj.provenance_traces[0]!.diamond_resolved_by_policy).toBe(true);
    });

    it('enforces half-open [tx_from, tx_to) & [valid_from_ns, valid_to_ns) bounds, branch CoW isolation, and capability rejection', () => {
      const resolver = createLatticeResolver();
      const writeCap = makeUnanchoredCapToken(['OC-CAP-GRAPH-LATTICE-WRITE']);
      const readCap = makeUnanchoredCapToken(['OC-CAP-GRAPH-READ']);
      const expiredCap = makeUnanchoredCapToken(['OC-CAP-GRAPH-READ'], undefined, {
        not_after_utc_ms: 500,
      });

      // Missing action rejected
      expectLatticeErrorCode(
        () =>
          resolver.RegisterAxisPoset({
            poset: { axis: 'B', top_element: '*', parent_edges: { '*': [] } },
            eval_time_ns: 1000,
            cap_token: readCap,
          }),
        'E_GRAPH_UNAUTHORIZED_CAPABILITY'
      );

      // Expired UTC lease rejected (eval_time_ns = 1_000_000_000 ns => 1000 ms > 500 ms)
      expectLatticeErrorCode(
        () =>
          resolver.ResolveEffectiveGraph({
            branch_id: 'trunk',
            tx_time: 'LATEST',
            valid_time_ns: 15,
            target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
            entity_ids: [],
            merge_strategy: 'WHOLE_ENTITY_REPLACE',
            resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
            axis_priority: ['B', 'R', 'L', 'C'],
            eval_time_ns: 1_000_000_000,
            cap_token: expiredCap,
          }),
        'E_GRAPH_UNAUTHORIZED_CAPABILITY'
      );

      // Unknown branch rejected
      expectLatticeErrorCode(
        () =>
          resolver.ResolveEffectiveGraph({
            branch_id: 'br-unknown',
            tx_time: 'LATEST',
            valid_time_ns: 15,
            target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
            entity_ids: [],
            merge_strategy: 'WHOLE_ENTITY_REPLACE',
            resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
            axis_priority: ['B', 'R', 'L', 'C'],
            eval_time_ns: 1000,
            cap_token: readCap,
          }),
        'E_GRAPH_BRANCH_NOT_FOUND'
      );

      const nBase = makeHyperNode({
        node_id: 'scoped',
        payload: { v: 'base' },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
        tx_from: 1,
        valid_from_ns: 10,
        valid_to_ns: 20,
      });
      const nBrand = makeHyperNode({
        node_id: 'scoped',
        payload: { v: 'brand' },
        lattice_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        tx_from: 1,
        valid_from_ns: 10,
        valid_to_ns: 20,
      });

      resolver.ingestNodes('trunk', [nBase, nBrand]);
      resolver.registerBranch('br-exp', 'trunk', 1);

      // Override on speculative branch does not affect trunk
      resolver.AddOverrideEdge({
        branch_id: 'br-exp',
        winner_assertion_id: nBase.assertion_id,
        loser_assertion_id: nBrand.assertion_id,
        scope_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        valid_window: { valid_from_ns: 10, valid_to_ns: 20 },
        cap_token: writeCap,
      });

      const trunkProj = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        entity_ids: ['scoped'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1000,
        cap_token: readCap,
      });
      expect(trunkProj.resolved_nodes[0]!.payload).toEqual({ v: 'brand' });

      const branchProj = resolver.ResolveEffectiveGraph({
        branch_id: 'br-exp',
        tx_time: 'LATEST',
        valid_time_ns: 10,
        target_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        entity_ids: ['scoped'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1000,
        cap_token: readCap,
      });
      expect(branchProj.resolved_nodes[0]!.payload).toEqual({ v: 'base' });

      // Half-open valid_to_ns=20 is NOT visible at valid_time_ns=20
      const atEnd = resolver.ResolveEffectiveGraph({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: 20,
        target_coord: { brand: 'acme', region: '*', locale: '*', channel: '*' },
        entity_ids: ['scoped'],
        merge_strategy: 'WHOLE_ENTITY_REPLACE',
        resolution_mode: 'STRICT_FAIL_AMBIGUOUS',
        axis_priority: ['B', 'R', 'L', 'C'],
        eval_time_ns: 1000,
        cap_token: readCap,
      });
      expect(atEnd.resolved_nodes).toEqual([]);
      expect(atEnd.provenance_traces).toEqual([]);
    });
  });
});
