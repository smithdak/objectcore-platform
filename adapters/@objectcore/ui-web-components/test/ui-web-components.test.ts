import { describe, expect, it } from 'vitest';
import {
  type ExtensionRegistrationReceipt,
  type OcCtrExt001Contract,
  type ProofBundle,
  type RegisterExtensionInput,
} from '@objectcore/decision-contracts';
import { createContractHarnessRegistry as createDecisionHarnessRegistry } from '@objectcore/decision-contracts/harness';
import {
  ContractError,
  type HumanExperienceIR,
  type PlatformWebComponentRenderedEvent,
} from '@objectcore/protocol-contracts';
import {
  createContractHarnessRegistry as createProtocolHarnessRegistry,
  verifyContractImplementations,
} from '@objectcore/protocol-contracts/harness';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  RevocationFrontier,
  RootKeySet,
  SignatureEnvelope,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  WEB_COMPONENTS_ADAPTER_ID,
  WEB_COMPONENTS_CONTRACT_ID,
  WEB_COMPONENTS_EXTENSION_FAMILY,
  createWebComponentsExtensionManifest,
  createWebComponentsUiAdapter,
  inspectElementInternalsA11y,
  registerWebComponentsAdapterWithS14,
} from '../src/index.js';

function makeDigest(hexChar: string, domain: ContentDigest['domain'] = 'ir-bundle'): ContentDigest {
  return {
    alg: 'sha2-256',
    domain,
    digest_hex: hexChar.repeat(64),
  };
}

function makeSig(keyId = 'key-root-1'): SignatureEnvelope {
  return {
    sig_alg: 'ed25519',
    key_id: keyId,
    key_epoch: 1,
    signature_hex: 'ab'.repeat(64),
    webauthn_authenticator_data_b64: null,
    webauthn_client_data_hash_hex: null,
  };
}

function makePrincipal(
  id: string,
  principalClass: PrincipalId['principal_class'] = 'SYSTEM_KERNEL'
): PrincipalId {
  return {
    principal_class: principalClass,
    id,
    key_id: `${id}-k1`,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: 'cd'.repeat(32),
    trust_anchor_digest: makeDigest('1', 'root-set'),
    kernel_measurement_digest: null,
  };
}

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

function makeCapToken(actions: string[], notAfterUtcMs = 2_000_000_000_000): CapabilityToken {
  const issuer = makePrincipal('root-issuer', 'HUMAN_ROOT');
  const subject = makePrincipal('wc-adapter-subj', 'SYSTEM_KERNEL');
  return {
    token_id: 'tok-wc-1',
    issuer,
    subject,
    actions,
    lattice_scope: ALL_LATTICE_SCOPE,
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: ['S19'] },
      node_prefixes: ['oc-'],
      max_blast_radius_tier: 'MEDIUM',
    },
    not_before_tx: 1,
    not_after_tx: 10_000,
    not_before_utc_ms: 1_000,
    not_after_utc_ms: notAfterUtcMs,
    max_delegation_depth: 2,
    parent_token_hash: null,
    root_quorum_hash: makeDigest('2', 'quorum'),
    revocation_epoch: 1,
    nonce: 'nonce-1',
    token_digest: makeDigest('3', 'cap-token'),
    signature: makeSig(),
  };
}

function makeValidHumanIr(overrides?: Partial<HumanExperienceIR>): HumanExperienceIR {
  const coord = {
    brand: 'objectcore',
    region: 'us',
    locale: 'en-US',
    channel: 'web',
  };
  const base: HumanExperienceIR = {
    experience_id: 'exp-hero-001',
    tx_commit_hash: makeDigest('1', 'node'),
    target_coord: coord,
    directive_digest: makeDigest('a', 'proposal'),
    layout_tree: [
      {
        component_id: 'comp-hero',
        component_kind: 'HeroBanner',
        source_node_id: 'node-hero-1',
        props: { heading: 'Deterministic Web Components', variant: 'primary' },
        slot_children: ['comp-cta'],
        token_bindings: [
          {
            token_id: 'color.surface.primary',
            token_category: 'COLOR',
            bound_value: '#ffffff',
            allowed_token_set_digest: makeDigest('b', 'node'),
            is_raw_literal_override: false,
          },
        ],
      },
      {
        component_id: 'comp-cta',
        component_kind: 'ActionButton',
        source_node_id: 'node-cta-1',
        props: { label: 'Launch <Now>' },
        slot_children: [],
        token_bindings: [],
      },
    ],
    interactive_affordances: [
      {
        affordance_id: 'aff-launch',
        action_id: 'ActionButton',
        aria_role: 'button',
        accessible_label: 'Launch experience',
        required_cap_action: 'OC-CAP-SURF-READ',
        human_root_only: false,
        focus_tab_index: 0,
      },
    ],
    claim_disclosures: [
      {
        claim_id: 'claim-wcag-01',
        claim_digest: makeDigest('c', 'proof-leaf'),
        evidence_digests: [makeDigest('d', 'memory-trace')],
        valid_window: { valid_from_ns: 0, valid_to_ns: 9_000_000_000_000 },
        display_component_id: 'comp-hero',
      },
    ],
    verifiable_ir: {
      artifact_id: 'art-hero-001',
      artifact_digest: makeDigest('e', 'ir-bundle'),
      target_coord: coord,
      conformance_level: 'WCAG_22_AA',
      design_tokens: [
        {
          token_id: 'color.text.primary',
          token_category: 'COLOR',
          bound_value: '#111111',
          allowed_token_set_digest: makeDigest('b', 'node'),
          is_raw_literal_override: false,
        },
      ],
      style_nodes: [
        {
          node_id: 'comp-cta',
          fg_srgb_hex: '#111111',
          bg_srgb_hex: '#ffffff',
          font_size_px_milli: 16000,
          font_weight: 600,
          is_ui_component: true,
          bounding_width_px_milli: 48000,
          bounding_height_px_milli: 32000,
        },
      ],
      initial_focus_node_id: 'comp-cta',
      focus_edges: [
        {
          from_node_id: 'comp-cta',
          to_node_id: 'comp-cta-secondary',
          tab_index: 0,
          is_keyboard_trap_exit: false,
        },
        {
          from_node_id: 'comp-cta-secondary',
          to_node_id: 'comp-cta',
          tab_index: 1,
          is_keyboard_trap_exit: false,
        },
        {
          from_node_id: 'comp-cta-secondary',
          to_node_id: 'comp-hero',
          tab_index: 2,
          is_keyboard_trap_exit: true,
        },
      ],
      landmarks: [
        {
          node_id: 'lm-main',
          landmark_role: 'MAIN',
          heading_level: 1,
          accessible_name: 'Primary experience',
          parent_landmark_id: null,
        },
        {
          node_id: 'comp-cta',
          landmark_role: 'INTERACTIVE',
          heading_level: null,
          accessible_name: 'Launch experience',
          parent_landmark_id: 'lm-main',
        },
      ],
      viewport_checks: [
        {
          viewport_width_px: 375,
          viewport_height_px: 812,
          scroll_width_px: 375,
          clipped_node_ids: [],
          overlapping_pairs: [],
        },
      ],
    },
    provenance_summary: [],
    human_ir_digest: makeDigest('f', 'ir-bundle'),
  };

  return { ...base, ...overrides };
}

describe('@objectcore/ui-web-components (OC-CTR-PLAT-004)', () => {
  it('passes OC-HARNESS-PROTOCOL-CONTRACTS conformance for OC-CTR-PLAT-004', () => {
    const harnessRegistry = createProtocolHarnessRegistry();
    const adapter = createWebComponentsUiAdapter();
    harnessRegistry['OC-CTR-PLAT-004'] = {
      DefineCustomElementSlot: (input: unknown) =>
        adapter.DefineCustomElementSlot(input as Parameters<typeof adapter.DefineCustomElementSlot>[0]) as unknown as Record<string, unknown>,
      RenderDeclarativeShadowSurface: (input: unknown) =>
        adapter.RenderDeclarativeShadowSurface(input as Parameters<typeof adapter.RenderDeclarativeShadowSurface>[0]) as unknown as Record<string, unknown>,
      EmitWebComponentTelemetryHook: (input: unknown) =>
        adapter.EmitWebComponentTelemetryHook(input as Parameters<typeof adapter.EmitWebComponentTelemetryHook>[0]) as unknown as Record<string, unknown>,
    };

    const result = verifyContractImplementations(harnessRegistry);
    expect(result.passed).toBe(true);
    expect(result.failures).toEqual([]);
  });

  it('registers oc-* custom element slots with canonical _preservedExtensions handling', () => {
    const adapter = createWebComponentsUiAdapter();

    const receiptDefault = adapter.DefineCustomElementSlot({
      tag_name: 'oc-hero-banner',
      component_intent: 'HeroBanner',
      shadow_mode: 'OPEN',
      form_associated: false,
    });

    const receiptEmptyExt = adapter.DefineCustomElementSlot({
      tag_name: 'oc-hero-banner',
      component_intent: 'HeroBanner',
      shadow_mode: 'OPEN',
      form_associated: false,
      _preservedExtensions: {},
    });

    expect(receiptDefault.tag_name).toBe('oc-hero-banner');
    expect(receiptDefault.registry_digest_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(receiptEmptyExt.registry_digest_hex).toBe(receiptDefault.registry_digest_hex);

    const receiptWithExt = adapter.DefineCustomElementSlot({
      tag_name: 'oc-action-button',
      component_intent: 'ActionButton',
      shadow_mode: 'CLOSED',
      form_associated: true,
      _preservedExtensions: { experimental_part: 'cta' },
    });
    expect(receiptWithExt.tag_name).toBe('oc-action-button');
    expect(receiptWithExt.registry_digest_hex).not.toBe(receiptDefault.registry_digest_hex);

    expect(adapter.listRegisteredSlots().map((s) => s.tag_name)).toEqual([
      'oc-action-button',
      'oc-hero-banner',
    ]);
  });

  it('rejects invalid custom element tags and unauthorized capabilities', () => {
    const adapter = createWebComponentsUiAdapter({
      authorizedCapabilities: ['OC-CAP-PLAT-WC-REGISTER'],
    });

    for (const badTag of ['div', 'MyCard', 'oc-', 'custom-card', 'oc-Bad_Tag', '']) {
      expect(() =>
        adapter.DefineCustomElementSlot({
          tag_name: badTag,
          component_intent: 'Bad',
          shadow_mode: 'OPEN',
          form_associated: false,
        })
      ).toThrowError(ContractError);
      try {
        adapter.DefineCustomElementSlot({
          tag_name: badTag,
          component_intent: 'Bad',
          shadow_mode: 'OPEN',
          form_associated: false,
        });
      } catch (err) {
        expect((err as ContractError).code).toBe('E_PLAT_WC_INVALID_ELEMENT_TAG');
      }
    }

    const restricted = createWebComponentsUiAdapter({
      authorizedCapabilities: [],
    });
    expect(() =>
      restricted.DefineCustomElementSlot({
        tag_name: 'oc-card',
        component_intent: 'Card',
        shadow_mode: 'OPEN',
        form_associated: false,
      })
    ).toThrowError(/E_PLAT_WC_UNAUTHORIZED_CAPABILITY/);

    const openAdapter = createWebComponentsUiAdapter();
    expect(() =>
      openAdapter.DefineCustomElementSlot(
        {
          tag_name: 'oc-card',
          component_intent: 'Card',
          shadow_mode: 'OPEN',
          form_associated: false,
        },
        {
          capToken: makeCapToken(['OC-CAP-PLAT-WC-TELEMETRY']),
          utcNowMs: 5_000,
        }
      )
    ).toThrowError(/E_PLAT_WC_UNAUTHORIZED_CAPABILITY/);

    expect(() =>
      openAdapter.DefineCustomElementSlot(
        {
          tag_name: 'oc-card',
          component_intent: 'Card',
          shadow_mode: 'OPEN',
          form_associated: false,
        },
        {
          capToken: makeCapToken(['OC-CAP-PLAT-WC-REGISTER'], 4_000),
          utcNowMs: 5_000,
        }
      )
    ).toThrowError(/E_PLAT_WC_UNAUTHORIZED_CAPABILITY/);
  });

  it('compiles Declarative Shadow DOM HTML, slots, CSS tokens, and emits rendered event', () => {
    const emitted: PlatformWebComponentRenderedEvent[] = [];
    const adapter = createWebComponentsUiAdapter({
      onRenderedEvent: (evt) => emitted.push(evt),
    });

    adapter.DefineCustomElementSlot({
      tag_name: 'oc-hero-stage',
      component_intent: 'HeroBanner',
      shadow_mode: 'OPEN',
      form_associated: false,
    });
    adapter.DefineCustomElementSlot({
      tag_name: 'oc-submit-cta',
      component_intent: 'ActionButton',
      shadow_mode: 'OPEN',
      form_associated: true,
    });

    const ir = makeValidHumanIr();
    const doc = adapter.compileDeclarativeShadowDocument({
      human_ir: ir,
      shadow_mode: 'OPEN',
      locale: 'en-US',
    });

    expect(doc.tree.root_tag_name).toBe('oc-hero-stage');
    expect(doc.tree.tree_digest_hex).toMatch(/^[0-9a-f]{64}$/);
    expect(doc.tree.slot_names).toEqual([
      'affordance-aff-launch',
      'claim-claim-wcag-01',
      'slot-comp-cta',
      'slot-comp-hero',
    ]);
    expect(doc.tree.a11y_internals).toEqual({
      aria_roles_verified: 3,
      focus_delegates_valid: true,
      wcag_compliant: true,
    });

    expect(doc.html).toContain('<oc-hero-stage ');
    expect(doc.html).toContain('<template shadowrootmode="open" shadowrootdelegatesfocus>');
    expect(doc.html).toContain('--oc-color-surface-primary: #ffffff;');
    expect(doc.html).toContain('--oc-color-text-primary: #111111;');
    expect(doc.html).toContain('<oc-submit-cta ');
    expect(doc.html).toContain('data-form-associated="true"');
    expect(doc.html).toContain('Launch &lt;Now&gt;');
    expect(doc.html).toContain('<slot name="affordance-aff-launch"></slot>');
    expect(doc.html).toContain('<slot name="claim-claim-wcag-01"></slot>');

    expect(doc.internals).toHaveLength(3);
    expect(doc.internals[0]).toMatchObject({
      element_id: 'aff-launch',
      tag_name: 'oc-submit-cta',
      role: 'button',
      aria_label: 'Launch experience',
      form_associated: true,
      delegates_focus: true,
    });

    const renderedA = adapter.RenderDeclarativeShadowSurface({
      human_ir: ir,
      shadow_mode: 'OPEN',
      locale: 'en-US',
    });
    const renderedB = adapter.RenderDeclarativeShadowSurface({
      human_ir: ir,
      shadow_mode: 'OPEN',
      locale: 'en-US',
    });
    expect(renderedA).toEqual(renderedB);
    expect(emitted).toHaveLength(2);
    expect(emitted[0]?.event_id).toBe('OC-EVT-PLAT-WC-RENDERED');
    expect(emitted[0]?.emission_guarantee).toBe('best-effort-telemetry');

    const closedDoc = adapter.compileDeclarativeShadowDocument({
      human_ir: ir,
      shadow_mode: 'CLOSED',
      locale: 'fr-FR',
    });
    expect(closedDoc.html).toContain('<template shadowrootmode="closed" shadowrootdelegatesfocus>');
    expect(closedDoc.tree.tree_digest_hex).not.toBe(renderedA.tree_digest_hex);
  });

  it('rejects invalid layout trees (empty, duplicate ids, cycles) with E_PLAT_WC_SHADOW_TREE_INVALID', () => {
    const adapter = createWebComponentsUiAdapter();
    const base = makeValidHumanIr();

    expect(() =>
      adapter.RenderDeclarativeShadowSurface({
        human_ir: { ...base, layout_tree: [] },
        shadow_mode: 'OPEN',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_WC_SHADOW_TREE_INVALID/);

    expect(() =>
      adapter.RenderDeclarativeShadowSurface({
        human_ir: {
          ...base,
          layout_tree: [base.layout_tree[0]!, base.layout_tree[0]!],
        },
        shadow_mode: 'OPEN',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_WC_SHADOW_TREE_INVALID/);

    expect(() =>
      adapter.RenderDeclarativeShadowSurface({
        human_ir: {
          ...base,
          layout_tree: [
            { ...base.layout_tree[0]!, slot_children: ['comp-cta'] },
            { ...base.layout_tree[1]!, slot_children: ['comp-hero'] },
          ],
        },
        shadow_mode: 'OPEN',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_WC_SHADOW_TREE_INVALID/);
  });

  it('verifies ElementInternals ARIA, WCAG contrast/target-size, and focus trap freedom', () => {
    const adapter = createWebComponentsUiAdapter();
    const valid = makeValidHumanIr();

    // 1. Low contrast violation
    const lowContrastIr = makeValidHumanIr({
      verifiable_ir: {
        ...valid.verifiable_ir,
        style_nodes: [
          {
            ...valid.verifiable_ir.style_nodes[0]!,
            fg_srgb_hex: '#777777',
            bg_srgb_hex: '#888888',
          },
        ],
      },
    });
    const lowContrastReport = inspectElementInternalsA11y(lowContrastIr);
    expect(lowContrastReport.snapshot.wcag_compliant).toBe(false);
    expect(() =>
      adapter.RenderDeclarativeShadowSurface({
        human_ir: lowContrastIr,
        shadow_mode: 'OPEN',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_WC_A11Y_INTERNALS_VIOLATION/);

    // 2. Keyboard trap (SCC without is_keyboard_trap_exit)
    const focusTrapIr = makeValidHumanIr({
      verifiable_ir: {
        ...valid.verifiable_ir,
        focus_edges: [
          {
            from_node_id: 'comp-cta',
            to_node_id: 'comp-cta-secondary',
            tab_index: 0,
            is_keyboard_trap_exit: false,
          },
          {
            from_node_id: 'comp-cta-secondary',
            to_node_id: 'comp-cta',
            tab_index: 1,
            is_keyboard_trap_exit: false,
          },
        ],
      },
    });
    const trapReport = inspectElementInternalsA11y(focusTrapIr);
    expect(trapReport.snapshot.focus_delegates_valid).toBe(false);
    expect(() =>
      adapter.RenderDeclarativeShadowSurface({
        human_ir: focusTrapIr,
        shadow_mode: 'OPEN',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_WC_A11Y_INTERNALS_VIOLATION/);

    // 3. Invalid ARIA role & empty accessible_label
    const badAriaIr = makeValidHumanIr({
      interactive_affordances: [
        {
          ...valid.interactive_affordances[0]!,
          aria_role: 'invented-widget',
          accessible_label: '  ',
        },
      ],
    });
    const badAriaReport = inspectElementInternalsA11y(badAriaIr);
    expect(badAriaReport.snapshot.aria_roles_verified).toBe(2);
    expect(badAriaReport.snapshot.wcag_compliant).toBe(false);
    expect(() =>
      adapter.RenderDeclarativeShadowSurface({
        human_ir: badAriaIr,
        shadow_mode: 'OPEN',
        locale: 'en-US',
      })
    ).toThrowError(/E_PLAT_WC_A11Y_INTERNALS_VIOLATION/);

    // 4. Raw literal token override & small target size under WCAG_22_AAA
    const aaaIr = makeValidHumanIr({
      verifiable_ir: {
        ...valid.verifiable_ir,
        conformance_level: 'WCAG_22_AAA',
        style_nodes: [
          {
            ...valid.verifiable_ir.style_nodes[0]!,
            bounding_width_px_milli: 24000,
            bounding_height_px_milli: 24000,
          },
        ],
      },
    });
    expect(inspectElementInternalsA11y(aaaIr).snapshot.wcag_compliant).toBe(false);
  });

  it('enforces PII scrubbing and capability gating on EmitWebComponentTelemetryHook', () => {
    const adapter = createWebComponentsUiAdapter({
      authorizedCapabilities: ['OC-CAP-PLAT-WC-TELEMETRY'],
    });

    const envelope = adapter.EmitWebComponentTelemetryHook({
      tag_name: 'oc-hero-stage',
      event_kind: 'shadow_hydrate',
      duration_ms: 4.25,
      pii_scrubbed: true,
    });
    expect(envelope.envelope_id).toMatch(/^env-[0-9a-f]{24}$/);
    expect(envelope.tag_name).toBe('oc-hero-stage');
    expect(envelope.event_kind).toBe('shadow_hydrate');
    expect(envelope.duration_ms).toBe(4.25);

    expect(() =>
      adapter.EmitWebComponentTelemetryHook({
        tag_name: 'oc-hero-stage',
        event_kind: 'shadow_hydrate',
        duration_ms: 1.5,
        pii_scrubbed: false,
      })
    ).toThrowError(/E_PLAT_WC_TELEMETRY_PII_REJECTED/);

    expect(() =>
      adapter.EmitWebComponentTelemetryHook({
        tag_name: 'oc-hero-stage',
        event_kind: 'click:user@example.com',
        duration_ms: 1.5,
        pii_scrubbed: true,
      })
    ).toThrowError(/E_PLAT_WC_TELEMETRY_PII_REJECTED/);

    const noTelemetryCapAdapter = createWebComponentsUiAdapter({
      authorizedCapabilities: ['OC-CAP-PLAT-WC-REGISTER'],
    });
    expect(() =>
      noTelemetryCapAdapter.EmitWebComponentTelemetryHook({
        tag_name: 'oc-hero-stage',
        event_kind: 'shadow_hydrate',
        duration_ms: 1.0,
        pii_scrubbed: true,
      })
    ).toThrowError(/E_PLAT_WC_UNAUTHORIZED_CAPABILITY/);
  });

  it('registers ui-web-components adapter with S14 (OC-CTR-EXT-001) using ONLY S01/S06/S07/S14 dependencies', async () => {
    const author = makePrincipal('s19-wc-author', 'HUMAN_ROOT');
    const manifest = createWebComponentsExtensionManifest({
      lattice_scope: ALL_LATTICE_SCOPE,
      artifact_digest: makeDigest('7', 'ir-bundle'),
      author_principal: author,
      author_signature: makeSig('author-k1'),
    });

    expect(manifest.extension_id).toBe(WEB_COMPONENTS_ADAPTER_ID);
    expect(manifest.family).toBe(WEB_COMPONENTS_EXTENSION_FAMILY);
    expect(manifest.target_layer).toBe(3);
    expect(manifest.target_ring).toBe('L3-adapter-ring');
    expect(manifest.host_contract_id).toBe(WEB_COMPONENTS_CONTRACT_ID);
    expect(manifest.manifest_digest.digest_hex).toMatch(/^[0-9a-f]{64}$/);

    const proofBundle: ProofBundle = {
      bundle_id: 'pb-wc-001',
      target_artifact_digest: manifest.artifact_digest,
      target_coord: { brand: 'objectcore', region: 'us', locale: 'en-US', channel: 'web' },
      tx_commit_hash: makeDigest('2', 'node'),
      merkle_root: makeDigest('8', 'proof-node'),
      receipts: [],
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiled_at_tx: 10,
      compiler_principal: makePrincipal('s04-compiler', 'SYSTEM_KERNEL'),
      bundle_digest: makeDigest('9', 'proof-node'),
      compiler_signature: makeSig('compiler-k1'),
    };

    const trustedVerifiers: TrustedVerifierRegistry = {
      registry_digest: makeDigest('a', 'root-set'),
      verifiers_by_kind: { DESIGN_A11Y: [makePrincipal('v1', 'SYSTEM_KERNEL')] },
    };
    const rootKeySet: RootKeySet = {
      root_set_digest: makeDigest('b', 'root-set'),
      active_principals: [author],
      epoch: 1,
    };
    const revocationFrontier: RevocationFrontier = {
      frontier_epoch: 1,
      issued_at_tx: 10,
      issued_at_utc_ms: 1000,
      max_staleness_ms: 60_000,
      revoked_token_merkle_root: makeDigest('c', 'revocation'),
      revoked_token_digests: [],
      revoked_principal_ids: [],
      revoked_key_ids: [],
      frontier_digest: makeDigest('d', 'revocation'),
      signer_principal: author,
      signature: makeSig(),
    };

    const regInput: RegisterExtensionInput = {
      manifest,
      proof_bundle: proofBundle,
      required_proof_kinds: ['DESIGN_A11Y'],
      trusted_verifiers: trustedVerifiers,
      root_key_set: rootKeySet,
      revocation_frontier: revocationFrontier,
      now_tx: 10,
      now_utc_ms: 1000,
      cap_token_chain: [makeCapToken(['OC-CAP-EXT-REGISTER'])],
    };

    // 1. Register via OC-HARNESS-DECISION-CONTRACTS (OC-CTR-EXT-001)
    const decisionHarness = createDecisionHarnessRegistry();
    const s14HarnessRegistry: Pick<OcCtrExt001Contract, 'RegisterExtension'> = {
      RegisterExtension: (input) =>
        decisionHarness['OC-CTR-EXT-001']!.RegisterExtension(input) as unknown as ExtensionRegistrationReceipt,
    };
    const harnessResp = await registerWebComponentsAdapterWithS14(
      s14HarnessRegistry,
      regInput
    );
    expect((harnessResp as unknown as Record<string, unknown>).status).toBe('ACTIVE');

    // 2. Register via deterministic typed S14 contract implementation
    const typedS14Registry: Pick<OcCtrExt001Contract, 'RegisterExtension'> = {
      RegisterExtension: (input) => ({
        extension_id: input.manifest.extension_id,
        family: input.manifest.family,
        semver: input.manifest.semver,
        epoch_id: 1,
        manifest_digest: input.manifest.manifest_digest,
        proof_bundle_digest: input.proof_bundle.bundle_digest,
        registered_at_tx: input.now_tx,
      }),
    };
    const receipt = await registerWebComponentsAdapterWithS14(typedS14Registry, regInput);
    expect(receipt.extension_id).toBe('oc-plat-ui-web-components');
    expect(receipt.family).toBe('OC-REG-SURFACE-COMPILER');
    expect(receipt.epoch_id).toBe(1);

    // 3. Reject L0 target mutation unconditionally
    await expect(
      registerWebComponentsAdapterWithS14(typedS14Registry, {
        ...regInput,
        manifest: {
          ...manifest,
          target_layer: 0,
          target_ring: 'L0-immutable-tcb',
        },
      })
    ).rejects.toThrowError(/E_EXT_L0_IMMUTABLE_REJECTED/);
  });
});
