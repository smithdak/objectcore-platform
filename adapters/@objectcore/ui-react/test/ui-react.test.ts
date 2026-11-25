import { describe, expect, it } from 'vitest';
import type { RankedDecisionDirective } from '@objectcore/decision-contracts';
import {
  computeHumanExperienceDigest,
  createDualCompiler,
  deepFreeze,
} from '@objectcore/dual-compiler';
import { deepClone } from '@objectcore/extension-registry';
import {
  ContractError,
  OC_CTR_PLAT_003_METADATA,
  type HumanExperienceIR,
  type PlatformReactHydrationMismatchEvent,
  type ReactSlotBindingMap,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  type CapabilityTokenBody,
} from '@objectcore/tcb-kernel';
import {
  createReactUiAdapter,
  OC_CAP_PLAT_UI_REGISTER,
  type ReactUiExecutionContext,
} from '../src/index.js';

const NOW_TX = 12;
const NOW_UTC_MS = 1_700_000_000_000;
const EVAL_TIME_NS = NOW_UTC_MS * 1_000_000;

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

function makeDigest(domain: ContentDigest['domain'], value: unknown): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain,
    profile: 'OC-CANON-JSON-v1',
    value: value as never,
  });
}

function makeCapabilityUniverse() {
  const rootKp = generateEd25519Keypair();
  const rootTrustDigest = makeDigest('root-set', { root: 'ui-react-test' });
  const rootPrincipal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human:root-ui-react',
    key_id: 'root-ui-react-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootTrustDigest,
    kernel_measurement_digest: null,
  };

  const rootKeySet: RootKeySet = {
    epoch: 1,
    active_principals: [rootPrincipal],
    root_set_digest: rootTrustDigest,
  };

  const revokedDigests: ContentDigest[] = [];
  const frontierBody = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 60_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot(revokedDigests),
    revoked_token_digests: revokedDigests,
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: rootPrincipal,
  };
  const frontierDigest = makeDigest('revocation', frontierBody);
  const revocationFrontier: RevocationFrontier = {
    ...frontierBody,
    frontier_digest: frontierDigest,
    signature: signDigestEd25519(frontierDigest, rootPrincipal, rootKp.privateKeyHex),
  };

  const makeToken = (actions: string[], nonce: string): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok-${nonce}`,
      issuer: rootPrincipal,
      subject: rootPrincipal,
      actions,
      lattice_scope: ALL_LATTICE_SCOPE,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S19', 'S06'] },
        node_prefixes: ['/subsystems/s19', '/subsystems/s06'],
        max_blast_radius_tier: 'MEDIUM',
      },
      not_before_tx: 0,
      not_after_tx: 1_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: rootKeySet.root_set_digest,
      revocation_epoch: 0,
      nonce,
    };
    const tokenDigest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest: tokenDigest,
      signature: signDigestEd25519(tokenDigest, rootPrincipal, rootKp.privateKeyHex),
    };
  };

  return {
    rootKp,
    rootKeySet,
    revocationFrontier,
    registerToken: makeToken([OC_CAP_PLAT_UI_REGISTER, 'OC-CAP-SURF-COMPILE'], 'register-ok'),
    otherCapToken: makeToken(['OC-CAP-SURF-COMPILE'], 'no-ui-register'),
  };
}

function makeDefaultBindings(overrides?: Partial<ReactSlotBindingMap>): ReactSlotBindingMap {
  return {
    registry_id: 'reg-react-v1',
    ir_version: '1.0.0',
    bindings: [
      {
        component_intent: 'HeroBanner',
        react_module_ref: '@acme/ui/rsc/HeroBanner',
        is_client_island: false,
        a11y_role: 'region',
      },
      {
        component_intent: 'ActionButton',
        react_module_ref: '@acme/ui/client/ActionButton',
        is_client_island: true,
        a11y_role: 'button',
      },
      {
        component_intent: 'ClaimBadge',
        react_module_ref: '@acme/ui/rsc/ClaimBadge',
        is_client_island: false,
        a11y_role: 'status',
      },
    ],
    ...overrides,
  };
}

function makeSampleHumanIr(overrides?: Partial<HumanExperienceIR>): HumanExperienceIR {
  const targetCoord = {
    brand: 'acme',
    region: 'us',
    locale: 'en-US',
    channel: 'web',
  };
  const txCommitHash = makeDigest('fsm-tx', { tx: NOW_TX });
  const directiveDigest = makeDigest('ir-bundle', { directive: 'dir-1' });
  const artifactDigest = makeDigest('ir-bundle', { artifact: 'art-1' });
  const tokenSetDigest = makeDigest('node', { token_set: 'baseline-v1' });

  const body: Omit<HumanExperienceIR, 'human_ir_digest'> = {
    experience_id: 'exp-landing-001',
    tx_commit_hash: txCommitHash,
    target_coord: targetCoord,
    directive_digest: directiveDigest,
    layout_tree: [
      {
        component_id: 'comp:hero-1',
        component_kind: 'HeroBanner',
        source_node_id: 'node:hero-1',
        props: {
          headline: 'Verified Performance',
          'aria-label': 'Hero overview',
          'aria-live': 'polite',
        },
        slot_children: ['comp:cta-1'],
        token_bindings: [
          {
            token_id: 'tok:bg-surface',
            token_category: 'COLOR',
            bound_value: '#FFFFFF',
            allowed_token_set_digest: tokenSetDigest,
            is_raw_literal_override: false,
          },
        ],
      },
      {
        component_id: 'comp:cta-1',
        component_kind: 'ActionButton',
        source_node_id: 'node:cta-1',
        props: {
          affordance_id: 'aff:request-demo',
          action_id: 'act:request-demo',
          variant: 'primary',
        },
        slot_children: [],
        token_bindings: [],
      },
      {
        component_id: 'comp:claim-1',
        component_kind: 'ClaimBadge',
        source_node_id: 'node:claim-1',
        props: {
          'aria-describedby': 'claim-evidence-1',
        },
        slot_children: [],
        token_bindings: [],
      },
    ],
    interactive_affordances: [
      {
        affordance_id: 'aff:request-demo',
        action_id: 'act:request-demo',
        aria_role: 'button',
        accessible_label: 'Request a verified demo',
        required_cap_action: 'OC-CAP-ACT-REQUEST-DEMO',
        human_root_only: false,
        focus_tab_index: 0,
      },
    ],
    claim_disclosures: [
      {
        claim_id: 'claim:uptime-99',
        claim_digest: makeDigest('node', { claim: '99.99% uptime' }),
        evidence_digests: [makeDigest('node', { ev: 'audit-2026' })],
        valid_window: {
          valid_from_ns: EVAL_TIME_NS - 1_000_000_000,
          valid_to_ns: EVAL_TIME_NS + 86_400_000_000_000,
        },
        display_component_id: 'comp:claim-1',
      },
    ],
    verifiable_ir: {
      artifact_id: 'art-landing-001',
      artifact_digest: artifactDigest,
      target_coord: targetCoord,
      conformance_level: 'WCAG_22_AA',
      design_tokens: [],
      style_nodes: [],
      initial_focus_node_id: 'aff:request-demo',
      focus_edges: [],
      landmarks: [
        {
          node_id: 'landmark:main',
          landmark_role: 'MAIN',
          heading_level: 1,
          accessible_name: 'Primary Content',
          parent_landmark_id: null,
        },
        {
          node_id: 'comp:hero-1',
          landmark_role: 'REGION',
          heading_level: null,
          accessible_name: 'Hero Section',
          parent_landmark_id: 'landmark:main',
        },
      ],
      viewport_checks: [],
    },
    provenance_summary: [],
    ...overrides,
  };

  return {
    ...body,
    human_ir_digest: computeHumanExperienceDigest(body),
  };
}

describe('@objectcore/ui-react (OC-CTR-PLAT-003)', () => {
  it('implements OcCtrPlat003Contract and computes deterministic digests with Rule E2 default elision', () => {
    expect(OC_CTR_PLAT_003_METADATA.contract_id).toBe('OC-CTR-PLAT-003');

    const adapter = createReactUiAdapter();
    const mapWithoutDefaults = makeDefaultBindings();
    const mapWithEmptyExt = makeDefaultBindings({
      bindings: [...mapWithoutDefaults.bindings].reverse(),
      _preservedExtensions: {},
    });

    const r1 = adapter.BindReactSurfaceRegistry(mapWithoutDefaults);
    const r2 = adapter.BindReactSurfaceRegistry(mapWithEmptyExt);

    expect(r1.registry_id).toBe('reg-react-v1');
    expect(r1.bound_count).toBe(3);
    expect(r1.registry_digest_hex).toMatch(/^[0-9a-f]{64}$/);
    // Rule E2 + canonical sorting: order-independent & empty _preservedExtensions elided
    expect(r2.registry_digest_hex).toBe(r1.registry_digest_hex);

    const mapWithCustomExt = makeDefaultBindings({
      _preservedExtensions: { react_rsc_streaming: true },
    });
    const r3 = adapter.BindReactSurfaceRegistry(mapWithCustomExt);
    expect(r3.registry_digest_hex).not.toBe(r1.registry_digest_hex);
    expect(adapter.getBoundRegistry('reg-react-v1')?._preservedExtensions).toEqual({
      react_rsc_streaming: true,
    });
  });

  it('enforces OC-CAP-PLAT-UI-REGISTER via S01 VerifyCapability and rejects unauthorized callers', () => {
    const u = makeCapabilityUniverse();
    const adapter = createReactUiAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.revocationFrontier,
      requireCapability: true,
    });

    // Missing token -> fail closed
    expect(() => adapter.BindReactSurfaceRegistry(makeDefaultBindings())).toThrowError(
      /E_PLAT_REACT_UNAUTHORIZED_CAPABILITY/
    );

    // Token lacking OC-CAP-PLAT-UI-REGISTER -> fail closed
    const badCtx: ReactUiExecutionContext = {
      txTime: String(NOW_TX),
      utcNowMs: NOW_UTC_MS,
      capToken: u.otherCapToken,
    };
    expect(() =>
      adapter.BindReactSurfaceRegistry(makeDefaultBindings(), badCtx)
    ).toThrowError(/E_PLAT_REACT_UNAUTHORIZED_CAPABILITY/);

    // Authorized token with OC-CAP-PLAT-UI-REGISTER -> succeeds
    const goodCtx: ReactUiExecutionContext = {
      txTime: String(NOW_TX),
      utcNowMs: NOW_UTC_MS,
      capToken: u.registerToken,
    };
    const receipt = adapter.BindReactSurfaceRegistry(makeDefaultBindings(), goodCtx);
    expect(receipt.bound_count).toBe(3);

    // Explicit grantedCapabilities denial also fails closed
    const capListAdapter = createReactUiAdapter({
      grantedCapabilities: ['OC-CAP-OTHER'],
    });
    expect(() =>
      capListAdapter.BindReactSurfaceRegistry(makeDefaultBindings())
    ).toThrowError(/E_PLAT_REACT_UNAUTHORIZED_CAPABILITY/);
  });

  it('rejects invalid or empty slot binding entries with E_PLAT_REACT_UNREGISTERED_SLOT', () => {
    const adapter = createReactUiAdapter();

    expect(() =>
      adapter.BindReactSurfaceRegistry(
        makeDefaultBindings({
          bindings: [
            {
              component_intent: '   ',
              react_module_ref: '@acme/ui/Empty',
              is_client_island: false,
              a11y_role: 'region',
            },
          ],
        })
      )
    ).toThrowError(/E_PLAT_REACT_UNREGISTERED_SLOT/);

    expect(() =>
      adapter.BindReactSurfaceRegistry(
        makeDefaultBindings({
          bindings: [
            {
              component_intent: 'HeroBanner',
              react_module_ref: '@acme/ui/Hero1',
              is_client_island: false,
              a11y_role: 'region',
            },
            {
              component_intent: 'HeroBanner',
              react_module_ref: '@acme/ui/Hero2',
              is_client_island: false,
              a11y_role: 'region',
            },
          ],
        })
      )
    ).toThrowError(/E_PLAT_REACT_UNREGISTERED_SLOT/);
  });

  it('projects HumanExperienceIR into RSC + selective client hydration islands without mutating input (INV-PLAT-002, INV-PLAT-005)', () => {
    const adapter = createReactUiAdapter({ verifyHumanIrDigest: true });
    const bindings = deepFreeze(makeDefaultBindings());
    const humanIr = deepFreeze(makeSampleHumanIr());

    adapter.BindReactSurfaceRegistry(bindings);

    const request = deepFreeze({
      human_ir: humanIr,
      registry_id: 'reg-react-v1',
      locale: 'en-US',
    });

    const desc1 = adapter.RenderReactServerTree(request);
    const desc2 = adapter.RenderReactServerTree(request);

    expect(desc1).toEqual(desc2);
    expect(desc1.a11y_preserved).toBe(true);
    expect(desc1.ssr_tree_digest_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(desc1.projection_id).toContain('exp-landing-001');

    // Only ActionButton has is_client_island: true; HeroBanner & ClaimBadge stay pure RSC
    expect(desc1.islands).toHaveLength(1);
    expect(desc1.islands[0].island_id).toBe('comp:cta-1');
    expect(desc1.islands[0].slot_name).toBe('ActionButton');
    expect(desc1.islands[0].props_digest_hex).toMatch(/^[0-9a-f]{64}$/);

    // Detailed projection preserves RSC vs CLIENT_ISLAND separation and 100% ARIA attributes
    const fullTree = adapter.projectServerTree(request);
    expect(fullTree.root_nodes).toHaveLength(3);
    expect(fullTree.root_nodes[0].render_mode).toBe('RSC');
    expect(fullTree.root_nodes[0].aria_attributes).toEqual({
      'aria-label': 'Hero overview',
      'aria-live': 'polite',
      role: 'region',
    });
    expect(fullTree.root_nodes[1].render_mode).toBe('CLIENT_ISLAND');
    expect(fullTree.root_nodes[1].aria_attributes).toEqual({
      'aria-label': 'Request a verified demo',
      role: 'button',
      tabIndex: 0,
    });
    expect(fullTree.root_nodes[2].claim_disclosures).toHaveLength(1);
    expect(fullTree.a11y_snapshot.all_attributes_preserved).toBe(true);
    expect(fullTree.a11y_snapshot.landmark_count).toBe(2);
    expect(fullTree.a11y_snapshot.affordance_count).toBe(1);
  });

  it('throws E_PLAT_REACT_UNREGISTERED_SLOT when HumanExperienceIR references an unbound component intent or registry', () => {
    const adapter = createReactUiAdapter();
    adapter.BindReactSurfaceRegistry(makeDefaultBindings());

    const humanIr = makeSampleHumanIr();
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: humanIr,
        registry_id: 'unknown-registry',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_UNREGISTERED_SLOT/);

    const irWithUnknownNode = makeSampleHumanIr({
      layout_tree: [
        ...humanIr.layout_tree,
        {
          component_id: 'comp:unknown-1',
          component_kind: 'UnboundCarousel',
          source_node_id: 'node:unknown-1',
          props: {},
          slot_children: [],
          token_bindings: [],
        },
      ],
    });
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: irWithUnknownNode,
        registry_id: 'reg-react-v1',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_UNREGISTERED_SLOT/);
  });

  it('throws E_PLAT_REACT_A11Y_ATTR_DROPPED when mandatory ARIA or WCAG attributes are dropped (INV-PLAT-005)', () => {
    const adapter = createReactUiAdapter();
    adapter.BindReactSurfaceRegistry(makeDefaultBindings());

    // 1. Empty aria-label in component props
    const irEmptyAria = makeSampleHumanIr();
    const mutatedHero = deepClone(irEmptyAria.layout_tree);
    mutatedHero[0].props['aria-label'] = '   ';
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: makeSampleHumanIr({ layout_tree: mutatedHero }),
        registry_id: 'reg-react-v1',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_A11Y_ATTR_DROPPED/);

    // 2. Dropped accessible_label on interactive affordance
    const badAffordances = deepClone(irEmptyAria.interactive_affordances);
    badAffordances[0].accessible_label = '';
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: makeSampleHumanIr({ interactive_affordances: badAffordances }),
        registry_id: 'reg-react-v1',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_A11Y_ATTR_DROPPED/);

    // 3. Binding maps an interactive component to presentation/none
    adapter.BindReactSurfaceRegistry(
      makeDefaultBindings({
        registry_id: 'reg-drops-role',
        bindings: [
          {
            component_intent: 'HeroBanner',
            react_module_ref: '@acme/ui/rsc/HeroBanner',
            is_client_island: false,
            a11y_role: 'region',
          },
          {
            component_intent: 'ActionButton',
            react_module_ref: '@acme/ui/client/ActionButton',
            is_client_island: true,
            a11y_role: 'presentation',
          },
          {
            component_intent: 'ClaimBadge',
            react_module_ref: '@acme/ui/rsc/ClaimBadge',
            is_client_island: false,
            a11y_role: 'status',
          },
        ],
      })
    );
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: irEmptyAria,
        registry_id: 'reg-drops-role',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_A11Y_ATTR_DROPPED/);
  });

  it('throws E_PLAT_REACT_IR_VERSION_UNSUPPORTED for unsupported IR versions or tampered IR digests', () => {
    const adapter = createReactUiAdapter({ verifyHumanIrDigest: true });
    adapter.BindReactSurfaceRegistry(
      makeDefaultBindings({
        registry_id: 'reg-v2',
        ir_version: '2.0.0',
      })
    );

    const humanIr = makeSampleHumanIr();
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: humanIr,
        registry_id: 'reg-v2',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_IR_VERSION_UNSUPPORTED/);

    adapter.BindReactSurfaceRegistry(makeDefaultBindings());
    const v2TaggedIr = makeSampleHumanIr({
      _preservedExtensions: { schema_urn: 'OC-SCHEMA-SURF-HumanExperienceIR@v2.0' },
    });
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: v2TaggedIr,
        registry_id: 'reg-react-v1',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_IR_VERSION_UNSUPPORTED/);

    // Tampered human_ir_digest fails when verifyHumanIrDigest is true
    const tampered = {
      ...humanIr,
      human_ir_digest: {
        ...humanIr.human_ir_digest,
        digest_hex: 'f'.repeat(64),
      },
    };
    expect(() =>
      adapter.RenderReactServerTree({
        human_ir: tampered,
        registry_id: 'reg-react-v1',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_REACT_IR_VERSION_UNSUPPORTED/);
  });

  it('verifies SSR/client hydration digest equality and emits OC-EVT-PLAT-REACT-HYDRATION-MISMATCH on drift (INV-PLAT-006)', () => {
    const emitted: PlatformReactHydrationMismatchEvent[] = [];
    const adapter = createReactUiAdapter({
      onEvent: (evt) => emitted.push(evt),
    });

    adapter.BindReactSurfaceRegistry(makeDefaultBindings());
    const descriptor = adapter.RenderReactServerTree({
      human_ir: makeSampleHumanIr(),
      registry_id: 'reg-react-v1',
      locale: 'en-US',
    });

    const island = descriptor.islands[0];
    const ok = adapter.HydrateReactClientSlot({
      island_id: island.island_id,
      ssr_tree_digest_hex: descriptor.ssr_tree_digest_hex,
      client_tree_digest_hex: descriptor.ssr_tree_digest_hex,
    });
    expect(ok).toEqual({
      island_id: 'comp:cta-1',
      hydrated: true,
      digest_matched: true,
    });
    expect(emitted).toHaveLength(0);

    const driftedDigest = '0'.repeat(64);
    let caught: unknown;
    try {
      adapter.HydrateReactClientSlot({
        island_id: island.island_id,
        ssr_tree_digest_hex: descriptor.ssr_tree_digest_hex,
        client_tree_digest_hex: driftedDigest,
      });
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(ContractError);
    expect((caught as ContractError).code).toBe('E_PLAT_REACT_HYDRATION_DIGEST_MISMATCH');
    expect(emitted).toHaveLength(1);
    expect(emitted[0]).toEqual({
      event_id: 'OC-EVT-PLAT-REACT-HYDRATION-MISMATCH',
      emission_guarantee: 'best-effort-telemetry',
      payload: {
        island_id: 'comp:cta-1',
        expected_digest_hex: descriptor.ssr_tree_digest_hex,
        actual_digest_hex: driftedDigest,
      },
    });
    expect(adapter.getEvents()).toEqual(emitted);
  });

  it('integrates end-to-end with S06 createDualCompiler().CompileHumanSurface()', () => {
    const u = makeCapabilityUniverse();
    const compiler = createDualCompiler({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.revocationFrontier,
    });

    const coord = { brand: 'acme', region: 'us', locale: 'en-US', channel: 'web' };
    const validWindow = {
      valid_from_ns: EVAL_TIME_NS - 60_000_000_000,
      valid_to_ns: EVAL_TIME_NS + 3_600_000_000_000,
    };

    const claimNodeId = 'claim:c1';
    const evidenceNodeId = 'ev:e1';
    const claimDigest = makeDigest('node', { claim: 'verified-react-projection' });
    const evidenceDigest = makeDigest('node', { evidence: 'spec-proof' });

    const rootPrincipal = u.rootKeySet.active_principals[0];
    const txCommitHash = makeDigest('fsm-tx', { tx: NOW_TX, e2e: true });
    const heroPayload = {
      component_kind: 'HeroBanner',
      'aria-label': 'Compiled Hero',
      title: 'ObjectCore Dual Surface',
    };
    const claimPayload = {
      polarity: 'NORMATIVE',
      requires_citation: true,
      statement_digest: makeDigest('node', { statement: 'Zero state mutation' }),
    };
    const evidencePayload = {
      confidence_bps: 9800,
      revoked: false,
      source_digest: makeDigest('node', { doc: 'spec-proof' }),
    };
    const edgeAttrs = {
      claim_id: claimNodeId,
      evidence_ids: [evidenceNodeId],
      derivation_depth: 1,
    };
    const edgeParticipants = {
      claim: [{ node_id: claimNodeId, pinned_assertion_id: null }],
      evidence: [{ node_id: evidenceNodeId, pinned_assertion_id: null }],
    };

    const heroAssertion = makeDigest('node', { id: 'hero-1' });
    const claimAssertion = makeDigest('node', { id: claimNodeId });
    const evidenceAssertion = makeDigest('node', { id: evidenceNodeId });
    const edgeAssertion = makeDigest('edge', { id: 'edge-claim-ev-1' });

    const resolvedNodes = [
      {
        node_id: 'hero-1',
        assertion_id: heroAssertion,
        node_kind: 'HeroBanner',
        payload: heroPayload,
        payload_digest: makeDigest('node', heroPayload),
        lattice_coord: coord,
        tx_window: { tx_from: 1, tx_to: null },
        valid_window: validWindow,
        supersedes_assertion: null,
        merkle_commit: txCommitHash,
        author_principal: rootPrincipal,
        cap_token_digest: u.registerToken.token_digest,
      },
      {
        node_id: claimNodeId,
        assertion_id: claimAssertion,
        node_kind: 'ClaimNode',
        payload: claimPayload,
        payload_digest: makeDigest('node', claimPayload),
        lattice_coord: coord,
        tx_window: { tx_from: 1, tx_to: null },
        valid_window: validWindow,
        supersedes_assertion: null,
        merkle_commit: txCommitHash,
        author_principal: rootPrincipal,
        cap_token_digest: u.registerToken.token_digest,
      },
      {
        node_id: evidenceNodeId,
        assertion_id: evidenceAssertion,
        node_kind: 'EvidenceRecord',
        payload: evidencePayload,
        payload_digest: makeDigest('node', evidencePayload),
        lattice_coord: coord,
        tx_window: { tx_from: 1, tx_to: null },
        valid_window: validWindow,
        supersedes_assertion: null,
        merkle_commit: txCommitHash,
        author_principal: rootPrincipal,
        cap_token_digest: u.registerToken.token_digest,
      },
    ];
    const resolvedEdges = [
      {
        edge_id: 'edge:sup-1',
        assertion_id: edgeAssertion,
        edge_kind: 'ClaimEvidence',
        participants: edgeParticipants,
        attributes: edgeAttrs,
        attributes_digest: makeDigest('edge', edgeAttrs),
        lattice_coord: coord,
        tx_window: { tx_from: 1, tx_to: null },
        valid_window: validWindow,
        supersedes_assertion: null,
        merkle_commit: txCommitHash,
        author_principal: rootPrincipal,
        cap_token_digest: u.registerToken.token_digest,
      },
    ];

    const projection = {
      tx_commit_hash: txCommitHash,
      target_coord: coord,
      resolved_nodes: resolvedNodes,
      resolved_edges: resolvedEdges,
      provenance_traces: [
        {
          target_coord: coord,
          entity_id: 'hero-1',
          field_provenance: [
            {
              field_path: 'title',
              source_assertion_id: heroAssertion,
              source_coord: coord,
              inherited_axes: [],
              overridden_axes: [],
              resolution_rule: 'EXACT_COORD' as const,
            },
          ],
          diamond_resolved_by_policy: false,
          suppressed_competitors: [],
          trace_digest: makeDigest('node', { trace: 'hero-1' }),
        },
      ],
      projection_digest: makeDigest('branch', {
        nodes: resolvedNodes.map((n) => n.assertion_id),
        edges: resolvedEdges.map((e) => e.assertion_id),
      }),
    };

    const seedDigest = makeDigest('node', { seed: 1 });
    const causalTraceDigest = makeDigest('node', { trace: 'dir-e2e-1' });
    const directiveBody: Omit<RankedDecisionDirective, 'directive_digest'> = {
      directive_id: 'dir-e2e-1',
      target_coord: coord,
      selected_action_id: 'act:checkout',
      ranked_candidates: [
        {
          action_id: 'act:checkout',
          expected_uplift_bps: 120,
          ci_low_bps: 80,
          ci_high_bps: 160,
          propensity_milli: 1000,
          lexicographic_feasible: true,
          estimated_blast_radius: 'LOW',
        },
      ],
      fallback_action_id: 'act:checkout',
      effective_autonomy_tier: 'A2',
      requires_human_signoff: false,
      seed_digest: seedDigest,
      causal_trace_digest: causalTraceDigest,
      tx_commit_hash: txCommitHash,
      engine_principal: rootPrincipal,
      engine_signature: signDigestEd25519(
        causalTraceDigest,
        rootPrincipal,
        u.rootKp.privateKeyHex
      ),
    };
    const directive: RankedDecisionDirective = {
      ...directiveBody,
      directive_digest: makeDigest('ir-bundle', directiveBody),
    };

    const compiledHumanIr = compiler.CompileHumanSurface({
      projection: projection as never,
      directive,
      conformance_level: 'WCAG_22_AA',
      compiler_plugin_id: null,
      eval_time_ns: EVAL_TIME_NS,
      cap_token: u.registerToken,
    });

    const adapter = createReactUiAdapter({
      rootKeySet: u.rootKeySet,
      revocationFrontier: u.revocationFrontier,
      requireCapability: true,
      verifyHumanIrDigest: true,
    });

    adapter.BindReactSurfaceRegistry(
      {
        registry_id: 'reg-e2e',
        ir_version: 'OC-SCHEMA-SURF-HumanExperienceIR@v1.0',
        bindings: [
          {
            component_intent: 'HeroBanner',
            react_module_ref: '@acme/ui/client/HeroBanner',
            is_client_island: true,
            a11y_role: 'region',
          },
          {
            component_intent: 'ClaimNode',
            react_module_ref: '@acme/ui/rsc/ClaimNode',
            is_client_island: false,
            a11y_role: 'note',
          },
          {
            component_intent: 'EvidenceRecord',
            react_module_ref: '@acme/ui/rsc/EvidenceRecord',
            is_client_island: false,
            a11y_role: 'article',
          },
        ],
      },
      {
        txTime: String(NOW_TX),
        utcNowMs: NOW_UTC_MS,
        capToken: u.registerToken,
      } as ReactUiExecutionContext
    );

    const ssrProjection = adapter.RenderReactServerTree({
      human_ir: compiledHumanIr,
      registry_id: 'reg-e2e',
      locale: 'en-US',
    });

    expect(ssrProjection.a11y_preserved).toBe(true);
    expect(ssrProjection.islands).toHaveLength(1);
    expect(ssrProjection.islands[0].slot_name).toBe('HeroBanner');

    const hydrationResult = adapter.HydrateReactClientSlot({
      island_id: ssrProjection.islands[0].island_id,
      ssr_tree_digest_hex: ssrProjection.ssr_tree_digest_hex,
      client_tree_digest_hex: ssrProjection.ssr_tree_digest_hex,
    });
    expect(hydrationResult.hydrated).toBe(true);
    expect(hydrationResult.digest_matched).toBe(true);
  });
});
