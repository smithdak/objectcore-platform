import { describe, expect, it } from 'vitest';
import {
  ContractError,
  OC_CTR_PROOF_001_METADATA,
  OC_CTR_PROOF_002_METADATA,
  OC_CTR_PROOF_003_METADATA,
  type ClaimNode,
  type EdgeAttestationProbe,
  type EdgeRenderEnvelope,
  type EvidenceHyperEdge,
  type EvidenceRecord,
  type ParityWitness,
  type VerifiableArtifactIR,
} from '@objectcore/decision-contracts';
import type { LatticeCoord, ValidWindow } from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import { ProductLatticeRegistry } from '@objectcore/lattice-core';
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
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeRevocationMerkleRoot,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifyProofReceipt,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeContrastRatioMilli,
  computeEdgeAttestationProbeDigest,
  computeEdgeRenderEnvelopeDigest,
  computeParityWitnessDigest,
  createProofVerifier,
  toCanonicalAst,
  type ProofVerifierEvent,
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

const ALL_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const EU_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'eu',
  locale: 'en-GB',
  channel: 'web',
};

const US_COORD: LatticeCoord = {
  brand: 'acme',
  region: 'us',
  locale: 'en-US',
  channel: 'web',
};

const ALL_PROOF_CAPS = [
  'OC-CAP-PROOF-COMPILE',
  'OC-CAP-PROOF-READ',
  'OC-CAP-PROOF-VERIFY-CLAIM',
  'OC-CAP-PROOF-EDGE-VERIFY',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-PROOF-RULE-REGISTER',
  'OC-CAP-GRAPH-READ',
  'OC-CAP-GRAPH-WRITE',
];

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root1: { principal: PrincipalId; kp: Ed25519Keypair };
  proposer: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  edgeRuntime: { principal: PrincipalId; kp: Ed25519Keypair };
  probeAgent: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  allCapsToken: CapabilityToken;
  readOnlyToken: CapabilityToken;
  verifierKeysByKeyId: Record<string, string>;
  makeToken: (actions: string[], scope?: LatticeScopeDescriptor) => CapabilityToken;
}

function makeTestUniverse(): TestUniverse {
  const root1Kp = generateEd25519Keypair();
  const proposerKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const edgeKp = generateEd25519Keypair();
  const probeKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { root: 'proof-verifier-test-universe', epoch: 1 },
  });

  const root1P: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root1-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: root1Kp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const proposerP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:proposer-0001',
    key_id: 'proposer-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: proposerKp.publicKeyHex,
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
    kernel_measurement_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { kernel: 's04-verifier' },
    }),
  };

  const edgeRuntimeP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:edge-pop-iad',
    key_id: 'edge-pop-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: edgeKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: verifierP.kernel_measurement_digest,
  };

  const probeAgentP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:pop-probe-0001',
    key_id: 'probe-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: probeKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const compilerP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:bundle-compiler-0001',
    key_id: 'compiler-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: compilerKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: verifierP.kernel_measurement_digest,
  };

  const rootKeySet: RootKeySet = {
    root_set_digest: rootAnchor,
    active_principals: [root1P],
    epoch: 1,
  };

  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: { frontier_epoch: 1, revoked: [] },
  });

  const frontier: RevocationFrontier = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 60_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot([]),
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    frontier_digest: frontierDigest,
    signer_principal: root1P,
    signature: signDigestEd25519(frontierDigest, root1P, root1Kp.privateKeyPem),
  };

  const trustedVerifiers: TrustedVerifierRegistry = {
    registry_digest: ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'root-set',
      profile: 'OC-CANON-JSON-v1',
      value: { verifiers: [verifierP.id, probeAgentP.id] },
    }),
    verifiers_by_kind: {
      DESIGN_A11Y: [verifierP],
      CLAIM_EVIDENCE: [verifierP],
      EDGE_RENDER: [verifierP, probeAgentP],
      COUNTEREXAMPLE_WITNESS: [verifierP, probeAgentP],
    },
  };

  let tokenSeq = 1;
  const makeToken = (
    actions: string[],
    scope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok-proof-test-${tokenSeq++}`,
      issuer: root1P,
      subject: root1P,
      actions,
      lattice_scope: scope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'ALL', values: [] },
        node_prefixes: ['*'],
        max_blast_radius_tier: 'CRITICAL',
      },
      not_before_tx: 0,
      not_after_tx: 1000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      max_delegation_depth: 2,
      parent_token_hash: null,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-${tokenSeq}`,
    };
    const token_digest = computeCapabilityTokenDigest(body);
    return {
      ...body,
      token_digest,
      signature: signDigestEd25519(token_digest, root1P, root1Kp.privateKeyPem),
    };
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root1: { principal: root1P, kp: root1Kp },
    proposer: { principal: proposerP, kp: proposerKp },
    verifier: { principal: verifierP, kp: verifierKp },
    edgeRuntime: { principal: edgeKp ? edgeRuntimeP : edgeRuntimeP, kp: edgeKp },
    probeAgent: { principal: probeAgentP, kp: probeKp },
    compiler: { principal: compilerP, kp: compilerKp },
    allCapsToken: makeToken(ALL_PROOF_CAPS),
    readOnlyToken: makeToken(['OC-CAP-PROOF-READ']),
    verifierKeysByKeyId: {
      [verifierP.key_id]: verifierKp.privateKeyPem,
      [probeAgentP.key_id]: probeKp.privateKeyPem,
      [compilerP.key_id]: compilerKp.privateKeyPem,
    },
    makeToken,
  };
}

function makeArtifactDigest(seed: string): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'ir-bundle',
    profile: 'OC-CANON-JSON-v1',
    value: { artifact: seed },
  });
}

function makeValidArtifactIR(overrides: Partial<VerifiableArtifactIR> = {}): VerifiableArtifactIR {
  const tokenSetDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'node',
    profile: 'OC-CANON-JSON-v1',
    value: { token_set: 'brand-acme-v1' },
  });
  return {
    artifact_id: 'art-home-hero-001',
    artifact_digest: makeArtifactDigest('art-home-hero-001'),
    target_coord: ALL_COORD,
    conformance_level: 'WCAG_22_AA',
    design_tokens: [
      {
        token_id: 'color.text.primary',
        token_category: 'COLOR',
        bound_value: '#111111',
        allowed_token_set_digest: tokenSetDigest,
        is_raw_literal_override: false,
      },
      {
        token_id: 'color.bg.surface',
        token_category: 'COLOR',
        bound_value: '#ffffff',
        allowed_token_set_digest: tokenSetDigest,
        is_raw_literal_override: false,
      },
    ],
    style_nodes: [
      {
        node_id: 'hero-title',
        fg_srgb_hex: '#111111',
        bg_srgb_hex: '#ffffff',
        font_size_px_milli: 16000,
        font_weight: 400,
        is_ui_component: false,
        bounding_width_px_milli: 200000,
        bounding_height_px_milli: 32000,
      },
      {
        node_id: 'cta-button',
        fg_srgb_hex: '#767676',
        bg_srgb_hex: '#ffffff',
        font_size_px_milli: 16000,
        font_weight: 400,
        is_ui_component: false,
        bounding_width_px_milli: 120000,
        bounding_height_px_milli: 44000,
      },
    ],
    initial_focus_node_id: 'nav-home',
    focus_edges: [
      {
        from_node_id: 'nav-home',
        to_node_id: 'cta-button',
        tab_index: 0,
        is_keyboard_trap_exit: false,
      },
    ],
    landmarks: [
      {
        node_id: 'header-banner',
        landmark_role: 'BANNER',
        heading_level: null,
        accessible_name: 'Site header',
        parent_landmark_id: null,
      },
      {
        node_id: 'nav-home',
        landmark_role: 'INTERACTIVE',
        heading_level: null,
        accessible_name: 'Home',
        parent_landmark_id: 'header-banner',
      },
      {
        node_id: 'main-region',
        landmark_role: 'MAIN',
        heading_level: 1,
        accessible_name: 'Main Content',
        parent_landmark_id: null,
      },
      {
        node_id: 'hero-title',
        landmark_role: 'REGION',
        heading_level: 2,
        accessible_name: 'Welcome',
        parent_landmark_id: 'main-region',
      },
      {
        node_id: 'cta-button',
        landmark_role: 'INTERACTIVE',
        heading_level: null,
        accessible_name: 'Get Started',
        parent_landmark_id: 'main-region',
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
      {
        viewport_width_px: 1280,
        viewport_height_px: 720,
        scroll_width_px: 1280,
        clipped_node_ids: [],
        overlapping_pairs: [],
      },
    ],
    ...overrides,
  };
}

function expectContractError(fn: () => unknown, expectedCode: string): ContractError {
  try {
    fn();
  } catch (err) {
    expect(err).toBeInstanceOf(ContractError);
    expect((err as ContractError).code).toBe(expectedCode);
    return err as ContractError;
  }
  throw new Error(`Expected ContractError(${expectedCode}) but call succeeded`);
}

describe('@objectcore/proof-verifier (S04)', () => {
  describe('OC-CTR-PROOF-001: Design & Accessibility Proof Compiler', () => {
    it('computes exact WCAG 2.2 sRGB luminance contrast ratios', () => {
      expect(computeContrastRatioMilli('#000000', '#ffffff')).toBe(21000);
      expect(computeContrastRatioMilli('#767676', '#ffffff')).toBeGreaterThanOrEqual(4500);
      expect(computeContrastRatioMilli('#777777', '#ffffff')).toBeLessThan(4500);
      expect(computeContrastRatioMilli('#595959', '#ffffff')).toBeGreaterThanOrEqual(7000);
      expect(computeContrastRatioMilli('#5a5a5a', '#ffffff')).toBeLessThan(7000);
    });

    it('ValidateDesignA11yPure passes deterministically on valid AA artifact', () => {
      const verifier = createProofVerifier();
      const ir = makeValidArtifactIR();
      const r1 = verifier.ValidateDesignA11yPure(ir);
      const r2 = verifier.ValidateDesignA11yPure(ir);

      expect(r1.passed).toBe(true);
      expect(r1.witnesses).toEqual([]);
      expect(r1.contrast_checks_count).toBe(2);
      expect(r1.token_checks_count).toBe(2);
      expect(r1.focus_reachable_count).toBe(2);
      expect(r1).toEqual(r2);
    });

    it('detects design token raw literal override and pinned token set mismatches', () => {
      const ir = makeValidArtifactIR();
      const digestUrn = `oc:digest:v1:${ir.design_tokens[0].allowed_token_set_digest.alg}:${ir.design_tokens[0].allowed_token_set_digest.domain}:${ir.design_tokens[0].allowed_token_set_digest.digest_hex}`;

      const verifierWithRegistry = createProofVerifier({
        allowedTokenSets: {
          [digestUrn]: {
            'color.text.primary': '#111111',
            'color.bg.surface': '#000000', // mismatch with #ffffff in IR
          },
        },
        requirePinnedTokenSet: true,
      });

      const reportMismatch = verifierWithRegistry.ValidateDesignA11yPure(ir);
      expect(reportMismatch.passed).toBe(false);
      expect(
        reportMismatch.witnesses.some((w) => w.rule_id === 'E_PROOF_DESIGN_TOKEN_VIOLATION')
      ).toBe(true);

      const irOverride = makeValidArtifactIR({
        design_tokens: [
          {
            ...ir.design_tokens[0],
            is_raw_literal_override: true,
          },
        ],
      });
      const reportOverride = createProofVerifier().ValidateDesignA11yPure(irOverride);
      expect(reportOverride.passed).toBe(false);
      expect(reportOverride.witnesses[0]?.rule_id).toBe('E_PROOF_DESIGN_TOKEN_VIOLATION');
      expect(reportOverride.witnesses[0]?.invariant_id).toBe('INV-PROOF-002');
    });

    it('enforces WCAG 2.2 AA & AAA contrast and target-size bounds', () => {
      const verifier = createProofVerifier();

      // Normal text #777777 on #ffffff fails AA 4.5:1
      const failContrastAA = makeValidArtifactIR({
        style_nodes: [
          {
            node_id: 'hero-title',
            fg_srgb_hex: '#777777',
            bg_srgb_hex: '#ffffff',
            font_size_px_milli: 16000,
            font_weight: 400,
            is_ui_component: false,
            bounding_width_px_milli: 200000,
            bounding_height_px_milli: 32000,
          },
        ],
      });
      const rep1 = verifier.ValidateDesignA11yPure(failContrastAA);
      expect(rep1.passed).toBe(false);
      expect(rep1.witnesses.map((w) => w.rule_id)).toContain('E_PROOF_WCAG_CONTRAST_FAILED');

      // Large bold text (19px, weight 700) #949494 on #ffffff (3.03:1) passes AA (3.0:1)
      const largeBoldAA = makeValidArtifactIR({
        style_nodes: [
          {
            node_id: 'hero-title',
            fg_srgb_hex: '#949494',
            bg_srgb_hex: '#ffffff',
            font_size_px_milli: 19000,
            font_weight: 700,
            is_ui_component: false,
            bounding_width_px_milli: 200000,
            bounding_height_px_milli: 32000,
          },
        ],
      });
      expect(verifier.ValidateDesignA11yPure(largeBoldAA).passed).toBe(true);

      // Interactive target < 44x44px fails AAA target size even with 21:1 contrast
      const failTargetAAA = makeValidArtifactIR({
        conformance_level: 'WCAG_22_AAA',
        style_nodes: [
          {
            node_id: 'cta-button',
            fg_srgb_hex: '#000000',
            bg_srgb_hex: '#ffffff',
            font_size_px_milli: 16000,
            font_weight: 400,
            is_ui_component: true,
            bounding_width_px_milli: 32000,
            bounding_height_px_milli: 32000,
          },
        ],
      });
      const repAAA = verifier.ValidateDesignA11yPure(failTargetAAA);
      expect(repAAA.passed).toBe(false);
      expect(repAAA.witnesses[0]?.rule_id).toBe('E_PROOF_WCAG_CONTRAST_FAILED');
      expect(repAAA.witnesses[0]?.property_path).toContain('bounding_box_px_milli');
    });

    it('detects unreachable focus nodes and unexited keyboard trap SCCs via BFS + Tarjan SCC', () => {
      const verifier = createProofVerifier();

      // Unexited cycle between modal-a <-> modal-b without trap exit
      const trapIR = makeValidArtifactIR({
        initial_focus_node_id: 'nav-home',
        focus_edges: [
          { from_node_id: 'nav-home', to_node_id: 'modal-a', tab_index: 0, is_keyboard_trap_exit: false },
          { from_node_id: 'modal-a', to_node_id: 'modal-b', tab_index: 1, is_keyboard_trap_exit: false },
          { from_node_id: 'modal-b', to_node_id: 'modal-a', tab_index: 2, is_keyboard_trap_exit: false },
          // cta-button is also unreachable
        ],
      });
      const trapReport = verifier.ValidateDesignA11yPure(trapIR);
      expect(trapReport.passed).toBe(false);
      const focusWitnesses = trapReport.witnesses.filter(
        (w) => w.rule_id === 'E_PROOF_FOCUS_GRAPH_CYCLE_OR_UNREACHABLE'
      );
      expect(focusWitnesses.length).toBeGreaterThanOrEqual(2);
      expect(focusWitnesses.some((w) => w.observed_value.startsWith('TRAP_SCC('))).toBe(true);
      expect(focusWitnesses.some((w) => w.observed_value === 'UNREACHABLE')).toBe(true);

      // Adding an explicit keyboard trap exit edge modal-b -> cta-button resolves both
      const escapedIR = makeValidArtifactIR({
        initial_focus_node_id: 'nav-home',
        focus_edges: [
          { from_node_id: 'nav-home', to_node_id: 'modal-a', tab_index: 0, is_keyboard_trap_exit: false },
          { from_node_id: 'modal-a', to_node_id: 'modal-b', tab_index: 1, is_keyboard_trap_exit: false },
          { from_node_id: 'modal-b', to_node_id: 'modal-a', tab_index: 2, is_keyboard_trap_exit: false },
          { from_node_id: 'modal-b', to_node_id: 'cta-button', tab_index: 3, is_keyboard_trap_exit: true },
        ],
      });
      expect(verifier.ValidateDesignA11yPure(escapedIR).passed).toBe(true);
    });

    it('detects landmark violations, skipped headings, and viewport reflow failures', () => {
      const verifier = createProofVerifier();
      const brokenIR = makeValidArtifactIR({
        landmarks: [
          {
            node_id: 'nav-home',
            landmark_role: 'INTERACTIVE',
            heading_level: 1,
            accessible_name: '   ', // empty accessible_name
            parent_landmark_id: null,
          },
          {
            node_id: 'cta-button',
            landmark_role: 'INTERACTIVE',
            heading_level: 3, // skipped h2
            accessible_name: 'Go',
            parent_landmark_id: null,
          },
          // missing MAIN landmark
        ],
        viewport_checks: [
          {
            viewport_width_px: 375,
            viewport_height_px: 812,
            scroll_width_px: 420,
            clipped_node_ids: ['hero-title'],
            overlapping_pairs: ['nav-home|cta-button'],
          },
        ],
      });

      const rep = verifier.ValidateDesignA11yPure(brokenIR);
      expect(rep.passed).toBe(false);
      const rules = new Set(rep.witnesses.map((w) => w.rule_id));
      expect(rules.has('E_PROOF_LANDMARK_VIOLATION')).toBe(true);
      expect(rules.has('E_PROOF_VIEWPORT_REFLOW_FAILED')).toBe(true);
    });

    it('CompileDesignA11yProof issues signed DESIGN_A11Y and COUNTEREXAMPLE_WITNESS ProofReceipts verified by S01', () => {
      const u = makeTestUniverse();
      const events: ProofVerifierEvent[] = [];
      const verifier = createProofVerifier({
        verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
        onEvent: (e) => events.push(e),
      });

      const validIR = makeValidArtifactIR();
      const dummySig = signDigestEd25519(validIR.artifact_digest, u.verifier.principal, u.verifier.kp.privateKeyPem);

      const passRes = verifier.CompileDesignA11yProof({
        artifact: validIR,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: dummySig,
        merkle_root: validIR.artifact_digest,
        merkle_leaf_index: 0,
        merkle_inclusion_path: [],
        lattice_scope: ALL_LATTICE_SCOPE,
        valid_until_tx: NOW_TX + 100,
        valid_until_utc_ms: NOW_UTC_MS + 60_000,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: u.allCapsToken,
      });

      expect(passRes.passed).toBe(true);
      expect(passRes.proof_receipt.proof_kind).toBe('DESIGN_A11Y');
      expect(passRes.proof_receipt.predicate_id).toBe('OC-PROOF-DESIGN-A11Y');
      expect(passRes.counterexamples).toEqual([]);
      expect(events.at(-1)?.event_id).toBe('OC-EVT-PROOF-DESIGN-A11Y-COMPILED');

      const tcbVerified = VerifyProofReceipt({
        receipt: passRes.proof_receipt,
        expected_artifact_digest: validIR.artifact_digest,
        expected_proof_kind: 'DESIGN_A11Y',
        expected_lattice_scope: ALL_LATTICE_SCOPE,
        committed_merkle_roots: [passRes.proof_receipt.merkle_root],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      });
      expect(tcbVerified.verified).toBe(true);

      // Failure path issues COUNTEREXAMPLE_WITNESS receipt
      const failingIR = makeValidArtifactIR({
        style_nodes: [
          {
            node_id: 'hero-title',
            fg_srgb_hex: '#999999',
            bg_srgb_hex: '#ffffff',
            font_size_px_milli: 14000,
            font_weight: 400,
            is_ui_component: false,
            bounding_width_px_milli: 200000,
            bounding_height_px_milli: 32000,
          },
        ],
      });
      const failRes = verifier.CompileDesignA11yProof({
        artifact: failingIR,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: dummySig,
        merkle_root: failingIR.artifact_digest,
        merkle_leaf_index: 0,
        merkle_inclusion_path: [],
        lattice_scope: ALL_LATTICE_SCOPE,
        valid_until_tx: NOW_TX + 100,
        valid_until_utc_ms: NOW_UTC_MS + 60_000,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: u.allCapsToken,
      });
      expect(failRes.passed).toBe(false);
      expect(failRes.proof_receipt.proof_kind).toBe('COUNTEREXAMPLE_WITNESS');
      expect(failRes.proof_receipt.counterexample_digest).not.toBeNull();
      expect(failRes.counterexamples.length).toBeGreaterThan(0);
      expect(events.at(-1)?.event_id).toBe('OC-EVT-PROOF-DESIGN-A11Y-FAILED');

      // Self-attestation & unauthorized capability checks
      expectContractError(
        () =>
          verifier.CompileDesignA11yProof({
            artifact: validIR,
            proposer_principal_id: u.verifier.principal.id,
            verifier_principal: u.verifier.principal,
            verifier_signature: dummySig,
            merkle_root: validIR.artifact_digest,
            merkle_leaf_index: 0,
            merkle_inclusion_path: [],
            lattice_scope: ALL_LATTICE_SCOPE,
            valid_until_tx: NOW_TX + 100,
            valid_until_utc_ms: NOW_UTC_MS + 60_000,
            eval_tx: NOW_TX,
            eval_time_ns: EVAL_TIME_NS,
            revocation_frontier: u.frontier,
            root_key_set: u.rootKeySet,
            cap_token: u.allCapsToken,
          }),
        'E_PROOF_SELF_ATTESTATION_FORBIDDEN'
      );

      expectContractError(
        () =>
          verifier.CompileDesignA11yProof({
            artifact: validIR,
            proposer_principal_id: u.proposer.principal.id,
            verifier_principal: u.verifier.principal,
            verifier_signature: dummySig,
            merkle_root: validIR.artifact_digest,
            merkle_leaf_index: 0,
            merkle_inclusion_path: [],
            lattice_scope: ALL_LATTICE_SCOPE,
            valid_until_tx: NOW_TX + 100,
            valid_until_utc_ms: NOW_UTC_MS + 60_000,
            eval_tx: NOW_TX,
            eval_time_ns: EVAL_TIME_NS,
            revocation_frontier: u.frontier,
            root_key_set: u.rootKeySet,
            cap_token: u.readOnlyToken,
          }),
        'E_PROOF_UNAUTHORIZED_CAPABILITY'
      );

      // Invalid hex rejects with E_PROOF_INVALID_ARTIFACT_IR
      expectContractError(
        () =>
          verifier.ValidateDesignA11yPure(
            makeValidArtifactIR({
              style_nodes: [
                {
                  node_id: 'bad',
                  fg_srgb_hex: 'not-a-hex',
                  bg_srgb_hex: '#ffffff',
                  font_size_px_milli: 16000,
                  font_weight: 400,
                  is_ui_component: false,
                  bounding_width_px_milli: 100000,
                  bounding_height_px_milli: 30000,
                },
              ],
            })
          ),
        'E_PROOF_INVALID_ARTIFACT_IR'
      );
    });
  });

  describe('OC-REG-PROOF-RULE: Bounded Pure Proof-Rule Plugin Port', () => {
    it('registers and evaluates all 6 bounded pure ProofRuleAst kinds and enforces step/purity bounds', () => {
      const u = makeTestUniverse();
      const verifier = createProofVerifier({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      const receipt = verifier.RegisterProofRulePlugin({
        rule_id: 'rule-parity-numeric-01',
        semver: '1.0.0',
        rule_domain: 'migration-parity',
        rule_ast: {
          kind: 'SCHEMA_PREDICATE',
          required_fields: ['version', 'edges'],
          all: [
            { kind: 'NUMERIC_BOUND', field: 'score', min: 80, max: 100 },
            { kind: 'GRAPH_ACYCLIC', edges_field: 'edges', from_key: 'from', to_key: 'to' },
          ],
        },
        max_eval_steps: 64,
        severity: 'HARD_VETO',
        author_principal: u.proposer.principal,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });
      expect(receipt.rule_id).toBe('rule-parity-numeric-01');
      expect(verifier.getRegisteredProofRules()).toHaveLength(1);
      expect(verifier.getEvents().some((e) => e.event_id === 'OC-EVT-PROOF-RULE-REGISTERED')).toBe(
        true
      );

      const passingPayload = {
        version: '1.0',
        score: 95,
        edges: [
          { from: 'a', to: 'b' },
          { from: 'b', to: 'c' },
        ],
      };
      const passingDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(passingPayload),
      });

      const passEval = verifier.EvaluateProofRulePlugin({
        rule_id: 'rule-parity-numeric-01',
        target_digest: passingDigest,
        target_coord: ALL_COORD,
        canonical_payload: passingPayload,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });
      expect(passEval.verdict.passed).toBe(true);
      expect(passEval.verdict.steps_used).toBeLessThanOrEqual(64);
      expect(passEval.verdict.witnesses).toEqual([]);

      const failingPayload = {
        version: '1.0',
        score: 50,
        edges: [
          { from: 'a', to: 'b' },
          { from: 'b', to: 'a' },
        ],
      };
      const failingDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(failingPayload),
      });
      const failEval = verifier.EvaluateProofRulePlugin({
        rule_id: 'rule-parity-numeric-01',
        target_digest: failingDigest,
        target_coord: ALL_COORD,
        canonical_payload: failingPayload,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });
      expect(failEval.verdict.passed).toBe(false);
      expect(failEval.verdict.witnesses.length).toBeGreaterThanOrEqual(2);

      // Impure AST & >4096 step budget rejection
      expectContractError(
        () =>
          verifier.RegisterProofRulePlugin({
            rule_id: 'rule-bad-steps',
            semver: '1.0.0',
            rule_domain: 'test',
            rule_ast: { kind: 'NUMERIC_BOUND', field: 'x', min: 1 },
            max_eval_steps: 4097,
            severity: 'HARD_VETO',
            author_principal: u.proposer.principal,
            cap_token: u.allCapsToken,
            eval_time_ns: EVAL_TIME_NS,
          }),
        'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED'
      );

      expectContractError(
        () =>
          verifier.RegisterProofRulePlugin({
            rule_id: 'rule-impure',
            semver: '1.0.0',
            rule_domain: 'test',
            rule_ast: { kind: 'SCHEMA_PREDICATE', required_fields: ['Date.now'] },
            max_eval_steps: 10,
            severity: 'HARD_VETO',
            author_principal: u.proposer.principal,
            cap_token: u.allCapsToken,
            eval_time_ns: EVAL_TIME_NS,
          }),
        'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED'
      );

      expectContractError(
        () =>
          verifier.EvaluateProofRulePlugin({
            rule_id: 'missing-rule',
            target_digest: passingDigest,
            target_coord: ALL_COORD,
            canonical_payload: passingPayload,
            cap_token: u.allCapsToken,
            eval_time_ns: EVAL_TIME_NS,
          }),
        'E_PROOF_RULE_NOT_FOUND'
      );

      // Runtime step budget exceeded
      verifier.RegisterProofRulePlugin({
        rule_id: 'rule-tiny-budget',
        semver: '1.0.0',
        rule_domain: 'test',
        rule_ast: { kind: 'TOKEN_SET_CHECK', field: 'tokens', allowed_values: ['a', 'b'] },
        max_eval_steps: 2,
        severity: 'HARD_VETO',
        author_principal: u.proposer.principal,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });
      const bigPayload = { tokens: ['a', 'b', 'a', 'b'] };
      const bigDigest = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(bigPayload),
      });
      expectContractError(
        () =>
          verifier.EvaluateProofRulePlugin({
            rule_id: 'rule-tiny-budget',
            target_digest: bigDigest,
            target_coord: ALL_COORD,
            canonical_payload: bigPayload,
            cap_token: u.allCapsToken,
            eval_time_ns: EVAL_TIME_NS,
          }),
        'E_PROOF_RULE_IMPURE_OR_BOUND_EXCEEDED'
      );
    });
  });

  describe('OC-CTR-PROOF-002: Evidence-Bound Claim Closure Verifier', () => {
    it('verifies grounded S02 claim closure and clamps ProofReceipt valid_until_utc_ms to min evidence expiry horizon', () => {
      const u = makeTestUniverse();
      const store = createHypergraphStore();
      const validWindowLong: ValidWindow = {
        valid_from_ns: EVAL_TIME_NS - 10_000_000,
        valid_to_ns: EVAL_TIME_NS + 500_000_000_000,
      };
      const evidenceValidUntilNs = EVAL_TIME_NS + 120_000_000_000; // +120s
      const validWindowShort: ValidWindow = {
        valid_from_ns: EVAL_TIME_NS - 10_000_000,
        valid_to_ns: evidenceValidUntilNs,
      };

      const stmtDigest = makeArtifactDigest('claim-1-stmt');
      const srcDigest = makeArtifactDigest('ev-1-src');

      store.AppendAssertion({
        branch_id: 'trunk',
        nodes: [
          {
            node_id: 'claim-1',
            node_kind: 'ClaimNode',
            payload: {
              polarity: 'NORMATIVE',
              requires_citation: true,
              statement_digest: stmtDigest,
            },
          },
          {
            node_id: 'ev-1',
            node_kind: 'EvidenceRecord',
            payload: {
              source_digest: srcDigest,
              confidence_bps: 9200,
              revoked: false,
              valid_window: validWindowShort,
            },
          },
        ],
        edges: [
          {
            edge_id: 'edge-ce-1',
            edge_kind: 'ClaimEvidence',
            participants: {
              claim: [{ node_id: 'claim-1', pinned_assertion_id: null }],
              evidence: [{ node_id: 'ev-1', pinned_assertion_id: null }],
            },
            attributes: {
              claim_id: 'claim-1',
              evidence_ids: ['ev-1'],
              derivation_depth: 1,
            },
          },
        ],
        valid_window: validWindowLong,
        lattice_coord: ALL_COORD,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: 'claim-setup-1',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      });

      const verifier = createProofVerifier({
        hypergraphStore: store,
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
        verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      });

      const auditReport = verifier.AuditClaimDependencyDAG({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        target_coord: EU_COORD,
        claim_node_ids: ['claim-1'],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        cap_token: u.readOnlyToken,
      });

      expect(auditReport.all_closed).toBe(true);
      expect(auditReport.verified_claim_count).toBe(1);
      expect(auditReport.bound_evidence_digests).toHaveLength(1);
      expect(auditReport.min_evidence_valid_until_ns).toBe(evidenceValidUntilNs);
      expect(auditReport.contradiction_edge_ids).toEqual([]);

      const targetArtDigest = makeArtifactDigest('page-claims-bundle');
      const sig = signDigestEd25519(targetArtDigest, u.verifier.principal, u.verifier.kp.privateKeyPem);

      const closureRes = verifier.VerifyClaimClosure({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: EU_COORD,
        target_artifact_digest: targetArtDigest,
        claim_node_ids: ['claim-1'],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 3,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        lattice_scope: ALL_LATTICE_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: u.allCapsToken,
      });

      expect(closureRes.passed).toBe(true);
      expect(closureRes.proof_receipt.proof_kind).toBe('CLAIM_EVIDENCE');
      expect(closureRes.proof_receipt.valid_until_utc_ms).toBe(
        Math.floor(evidenceValidUntilNs / 1_000_000)
      );
      expect(verifier.getEvents().at(-1)?.event_id).toBe('OC-EVT-PROOF-CLAIM-VERIFIED');

      const tcbCheck = VerifyProofReceipt({
        receipt: closureRes.proof_receipt,
        expected_artifact_digest: targetArtDigest,
        expected_proof_kind: 'CLAIM_EVIDENCE',
        expected_lattice_scope: ALL_LATTICE_SCOPE,
        committed_merkle_roots: [closureRes.proof_receipt.merkle_root],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      });
      expect(tcbCheck.verified).toBe(true);
    });

    it('detects uncited claims, expired/revoked evidence, lattice mismatch, DAG cycles, and NegatesEdge contradictions', () => {
      const u = makeTestUniverse();
      const lattice = new ProductLatticeRegistry();
      const win: ValidWindow = {
        valid_from_ns: EVAL_TIME_NS - 10_000_000,
        valid_to_ns: EVAL_TIME_NS + 100_000_000_000,
      };
      const expiredWin: ValidWindow = {
        valid_from_ns: EVAL_TIME_NS - 100_000_000,
        valid_to_ns: EVAL_TIME_NS - 1_000_000,
      };

      const claims: ClaimNode[] = [
        {
          claim_id: 'claim-uncited',
          assertion_digest: makeArtifactDigest('claim-uncited'),
          polarity: 'NORMATIVE',
          requires_citation: true,
          statement_digest: makeArtifactDigest('stmt-uncited'),
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          claim_id: 'claim-expired',
          assertion_digest: makeArtifactDigest('claim-expired'),
          polarity: 'NORMATIVE',
          requires_citation: true,
          statement_digest: makeArtifactDigest('stmt-expired'),
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          claim_id: 'claim-lattice-bad',
          assertion_digest: makeArtifactDigest('claim-lattice-bad'),
          polarity: 'NORMATIVE',
          requires_citation: true,
          statement_digest: makeArtifactDigest('stmt-lattice-bad'),
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          claim_id: 'claim-contradicted',
          assertion_digest: makeArtifactDigest('claim-contradicted'),
          polarity: 'DESCRIPTIVE_BOUND',
          requires_citation: false,
          statement_digest: makeArtifactDigest('stmt-contradicted'),
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          claim_id: 'claim-cycle-a',
          assertion_digest: makeArtifactDigest('claim-cycle-a'),
          polarity: 'NORMATIVE',
          requires_citation: true,
          statement_digest: makeArtifactDigest('stmt-cycle-a'),
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          claim_id: 'claim-cycle-b',
          assertion_digest: makeArtifactDigest('claim-cycle-b'),
          polarity: 'NORMATIVE',
          requires_citation: true,
          statement_digest: makeArtifactDigest('stmt-cycle-b'),
          lattice_coord: EU_COORD,
          valid_window: win,
        },
      ];

      const evidence: EvidenceRecord[] = [
        {
          evidence_id: 'ev-expired',
          assertion_digest: makeArtifactDigest('ev-expired'),
          source_digest: makeArtifactDigest('src-expired'),
          lattice_coord: EU_COORD,
          valid_window: expiredWin,
          confidence_bps: 9500,
          revoked: false,
        },
        {
          evidence_id: 'ev-us-only',
          assertion_digest: makeArtifactDigest('ev-us-only'),
          source_digest: makeArtifactDigest('src-us-only'),
          lattice_coord: US_COORD,
          valid_window: win,
          confidence_bps: 9500,
          revoked: false,
        },
      ];

      const claimEdges: EvidenceHyperEdge[] = [
        {
          edge_id: 'ce-expired',
          claim_id: 'claim-expired',
          evidence_ids: ['ev-expired'],
          derivation_depth: 1,
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          edge_id: 'ce-us-only',
          claim_id: 'claim-lattice-bad',
          evidence_ids: ['ev-us-only'],
          derivation_depth: 1,
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          edge_id: 'ce-cycle-ab',
          claim_id: 'claim-cycle-a',
          evidence_ids: ['claim-cycle-b'],
          derivation_depth: 1,
          lattice_coord: EU_COORD,
          valid_window: win,
        },
        {
          edge_id: 'ce-cycle-ba',
          claim_id: 'claim-cycle-b',
          evidence_ids: ['claim-cycle-a'],
          derivation_depth: 1,
          lattice_coord: EU_COORD,
          valid_window: win,
        },
      ];

      const verifier = createProofVerifier({
        latticeRegistry: lattice,
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
        verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
        claimGraph: {
          claims,
          evidence,
          claimEdges,
          negatesEdges: [
            {
              edge_id: 'neg-1',
              claim_id: 'claim-contradicted',
              lattice_coord: ALL_COORD,
              valid_window: win,
            },
          ],
        },
      });

      const targetArt = makeArtifactDigest('bad-claims-art');
      const sig = signDigestEd25519(targetArt, u.verifier.principal, u.verifier.kp.privateKeyPem);

      const res = verifier.VerifyClaimClosure({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: EU_COORD,
        target_artifact_digest: targetArt,
        claim_node_ids: [
          'claim-uncited',
          'claim-expired',
          'claim-lattice-bad',
          'claim-contradicted',
          'claim-cycle-a',
        ],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 2,
          allow_descriptive_uncited: true,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        lattice_scope: ALL_LATTICE_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: u.allCapsToken,
      });

      expect(res.passed).toBe(false);
      expect(res.report.all_closed).toBe(false);
      expect(res.proof_receipt.proof_kind).toBe('COUNTEREXAMPLE_WITNESS');
      expect(res.report.contradiction_edge_ids).toEqual(['neg-1']);
      expect(verifier.getEvents().at(-1)?.event_id).toBe('OC-EVT-PROOF-CLAIM-REJECTED');

      const ruleIds = new Set(res.report.witnesses.map((w) => w.rule_id));
      expect(ruleIds.has('E_PROOF_CLAIM_UNCITED')).toBe(true);
      expect(ruleIds.has('E_PROOF_EVIDENCE_EXPIRED')).toBe(true);
      expect(ruleIds.has('E_PROOF_CLAIM_LATTICE_MISMATCH')).toBe(true);
      expect(ruleIds.has('E_PROOF_CLAIM_CONTRADICTED')).toBe(true);
      expect(res.report.witnesses.some((w) => w.observed_value.includes('CYCLE('))).toBe(true);
    });
  });

  describe('OC-CTR-PROOF-003: Edge Render Probe & ProofBundle Compiler', () => {
    function makeSignedEdgeProbe(
      u: TestUniverse,
      overrides: Partial<Omit<EdgeRenderEnvelope, 'edge_signature'>> = {},
      probeOverrides: Partial<Omit<EdgeAttestationProbe, 'probe_signature'>> = {}
    ): { envelope: EdgeRenderEnvelope; probe: EdgeAttestationProbe } {
      const domDigest = makeArtifactDigest('expected-dom');
      const cspDigest = makeArtifactDigest('expected-csp');
      const claimDiscDigest = makeArtifactDigest('expected-claim-disc');

      const envBody: Omit<EdgeRenderEnvelope, 'edge_signature'> = {
        envelope_id: 'env-iad-001',
        artifact_digest: makeArtifactDigest('art-home-hero-001'),
        expected_dom_digest: domDigest,
        expected_csp_digest: cspDigest,
        expected_claim_disclosure_digests: [claimDiscDigest],
        target_coord: ALL_COORD,
        pop_region_id: 'iad',
        rendered_dom_digest: domDigest,
        rendered_headers_digest: cspDigest,
        rendered_claim_disclosure_digests: [claimDiscDigest],
        observed_contrast_violations: 0,
        observed_lcp_ms: 850,
        observed_cls_milli: 12,
        rendered_at_utc_ms: NOW_UTC_MS,
        edge_runtime_principal: u.edgeRuntime.principal,
        ...overrides,
      };
      const envDigest = computeEdgeRenderEnvelopeDigest(envBody);
      const envelope: EdgeRenderEnvelope = {
        ...envBody,
        edge_signature: signDigestEd25519(
          envDigest,
          u.edgeRuntime.principal,
          u.edgeRuntime.kp.privateKeyPem
        ),
      };

      const probeBody: Omit<EdgeAttestationProbe, 'probe_signature'> = {
        probe_id: 'probe-iad-001',
        pop_region_id: 'iad',
        probe_nonce: 'nonce-pop-1234',
        expected_envelope_digest: envDigest,
        probe_timestamp_utc_ms: NOW_UTC_MS,
        probe_passed: true,
        drift_fields: [],
        probe_principal: u.probeAgent.principal,
        ...probeOverrides,
      };
      const probeDigest = computeEdgeAttestationProbeDigest(probeBody);
      const probe: EdgeAttestationProbe = {
        ...probeBody,
        probe_signature: signDigestEd25519(
          probeDigest,
          u.probeAgent.principal,
          u.probeAgent.kp.privateKeyPem
        ),
      };

      return { envelope, probe };
    }

    it('VerifyEdgeRenderProbe attests zero-drift edge render and detects drift anomalies', () => {
      const u = makeTestUniverse();
      const verifier = createProofVerifier({
        verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
        verifierPrincipal: u.verifier.principal,
      });

      const { envelope, probe } = makeSignedEdgeProbe(u);
      const passRes = verifier.VerifyEdgeRenderProbe({
        envelope,
        probe,
        proposer_principal_id: u.proposer.principal.id,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.allCapsToken,
      });

      expect(passRes.passed).toBe(true);
      expect(passRes.proof_receipt.proof_kind).toBe('EDGE_RENDER');
      expect(passRes.proof_receipt.predicate_id).toBe('OC-PROOF-EDGE-RENDER');
      expect(passRes.anomaly_receipt).toBeNull();
      expect(passRes.counterexample).toBeNull();
      expect(verifier.getEvents().at(-1)?.event_id).toBe('OC-EVT-PROOF-EDGE-ATTESTED');

      // Drift case: DOM mismatch + contrast violation
      const { envelope: driftEnv, probe: driftProbe } = makeSignedEdgeProbe(
        u,
        {
          rendered_dom_digest: makeArtifactDigest('tampered-dom'),
          observed_contrast_violations: 2,
        },
        {
          probe_passed: false,
          drift_fields: ['rendered_dom_digest', 'observed_contrast_violations'],
        }
      );

      const driftRes = verifier.VerifyEdgeRenderProbe({
        envelope: driftEnv,
        probe: driftProbe,
        proposer_principal_id: u.proposer.principal.id,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.allCapsToken,
      });

      expect(driftRes.passed).toBe(false);
      expect(driftRes.proof_receipt.proof_kind).toBe('COUNTEREXAMPLE_WITNESS');
      expect(driftRes.proof_receipt.predicate_id).toBe('OC-PROOF-EDGE-COUNTEREXAMPLE');
      expect(driftRes.anomaly_receipt?.proof_kind).toBe('EDGE_RENDER');
      expect(driftRes.anomaly_receipt?.predicate_id).toBe('OC-PROOF-EDGE-ANOMALY');
      expect(driftRes.counterexample?.rule_id).toBe('E_PROOF_EDGE_DRIFT_DETECTED');
      expect(driftRes.counterexample?.property_path).toContain('rendered_dom_digest');
      expect(driftRes.counterexample?.property_path).toContain('observed_contrast_violations');
      expect(verifier.getEvents().at(-1)?.event_id).toBe('OC-EVT-PROOF-EDGE-ANOMALY');

      // Tampered probe signature fails attestation
      const tamperedProbe: EdgeAttestationProbe = {
        ...probe,
        probe_nonce: 'tampered-nonce',
      };
      expectContractError(
        () =>
          verifier.VerifyEdgeRenderProbe({
            envelope,
            probe: tamperedProbe,
            proposer_principal_id: u.proposer.principal.id,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token: u.allCapsToken,
          }),
        'E_PROOF_EDGE_ATTESTATION_INVALID'
      );
    });

    it('AssembleProofBundle and VerifyProofBundle verify multi-proof Merkle bundle end-to-end', () => {
      const u = makeTestUniverse();
      const store = createHypergraphStore();
      const validWindow: ValidWindow = {
        valid_from_ns: EVAL_TIME_NS - 10_000_000,
        valid_to_ns: EVAL_TIME_NS + 120_000_000_000,
      };

      const ir = makeValidArtifactIR();
      const artDigest = ir.artifact_digest;

      store.AppendAssertion({
        branch_id: 'trunk',
        nodes: [
          {
            node_id: 'claim-hero',
            node_kind: 'ClaimNode',
            payload: { polarity: 'NORMATIVE', requires_citation: true },
          },
          {
            node_id: 'ev-hero',
            node_kind: 'EvidenceRecord',
            payload: { confidence_bps: 9900, revoked: false },
          },
        ],
        edges: [
          {
            edge_id: 'ce-hero',
            edge_kind: 'ClaimEvidence',
            participants: {
              claim: [{ node_id: 'claim-hero', pinned_assertion_id: null }],
              evidence: [{ node_id: 'ev-hero', pinned_assertion_id: null }],
            },
            attributes: {
              claim_id: 'claim-hero',
              evidence_ids: ['ev-hero'],
              derivation_depth: 1,
            },
          },
        ],
        valid_window: validWindow,
        lattice_coord: ALL_COORD,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: 'bundle-claim-1',
        eval_time_ns: EVAL_TIME_NS,
        cap_token: u.allCapsToken,
      });

      const verifier = createProofVerifier({
        hypergraphStore: store,
        verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
        verifierPrincipal: u.verifier.principal,
        verifyCompilerSignature: true,
      });

      const sig = signDigestEd25519(artDigest, u.verifier.principal, u.verifier.kp.privateKeyPem);

      const a11yRes = verifier.CompileDesignA11yProof({
        artifact: ir,
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        merkle_root: artDigest,
        merkle_leaf_index: 0,
        merkle_inclusion_path: [],
        lattice_scope: ALL_LATTICE_SCOPE,
        valid_until_tx: NOW_TX + 100,
        valid_until_utc_ms: NOW_UTC_MS + 60_000,
        eval_tx: NOW_TX,
        eval_time_ns: EVAL_TIME_NS,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: u.allCapsToken,
      });

      const claimRes = verifier.VerifyClaimClosure({
        branch_id: 'trunk',
        tx_time: 'LATEST',
        eval_time_ns: EVAL_TIME_NS,
        eval_tx: NOW_TX,
        target_coord: ALL_COORD,
        target_artifact_digest: artDigest,
        claim_node_ids: ['claim-hero'],
        policy: {
          min_confidence_bps: 8000,
          max_derivation_depth: 2,
          allow_descriptive_uncited: false,
          strict_contradiction_fail: true,
        },
        proposer_principal_id: u.proposer.principal.id,
        verifier_principal: u.verifier.principal,
        verifier_signature: sig,
        lattice_scope: ALL_LATTICE_SCOPE,
        revocation_frontier: u.frontier,
        root_key_set: u.rootKeySet,
        cap_token: u.allCapsToken,
      });

      const { envelope, probe } = makeSignedEdgeProbe(u, { artifact_digest: artDigest });
      const edgeRes = verifier.VerifyEdgeRenderProbe({
        envelope,
        probe,
        proposer_principal_id: u.proposer.principal.id,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.allCapsToken,
      });

      const parityBody: Omit<ParityWitness, 'witness_digest'> = {
        witness_id: 'pw-001',
        surface_a_digest: makeArtifactDigest('human-surface'),
        surface_b_digest: makeArtifactDigest('agent-surface'),
        claim_set_digest: makeArtifactDigest('claim-set'),
        policy_invariant_digest: makeArtifactDigest('policy-set'),
        semantic_equivalence_passed: true,
        drift_paths: [],
      };
      const parityWitness: ParityWitness = {
        ...parityBody,
        witness_digest: computeParityWitnessDigest(parityBody),
      };

      const txCommitHash = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'branch',
        profile: 'OC-CANON-JSON-v1',
        value: { tx: NOW_TX },
      });

      const bundle = verifier.AssembleProofBundle({
        bundle_id: 'bundle-home-001',
        target_artifact_digest: artDigest,
        target_coord: ALL_COORD,
        tx_commit_hash: txCommitHash,
        receipts: [a11yRes.proof_receipt, claimRes.proof_receipt, edgeRes.proof_receipt],
        parity_witnesses: [parityWitness],
        counterexamples: [],
        required_proof_kinds: ['DESIGN_A11Y', 'CLAIM_EVIDENCE', 'EDGE_RENDER'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        compiler_principal: u.compiler.principal,
        compiler_signature: sig,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.allCapsToken,
      });

      expect(bundle.bundle_passed).toBe(true);
      expect(bundle.receipts).toHaveLength(3);
      expect(verifier.getEvents().at(-1)?.event_id).toBe('OC-EVT-PROOF-BUNDLE-COMPILED');

      const verifyRes = verifier.VerifyProofBundle({
        bundle,
        expected_artifact_digest: artDigest,
        expected_lattice_scope: ALL_LATTICE_SCOPE,
        required_proof_kinds: ['DESIGN_A11Y', 'CLAIM_EVIDENCE', 'EDGE_RENDER'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token: u.readOnlyToken,
      });

      expect(verifyRes.valid).toBe(true);
      expect(verifyRes.verified_receipt_count).toBe(3);

      // Missing required proof kind fails with E_PROOF_BUNDLE_INCOMPLETE
      expectContractError(
        () =>
          verifier.AssembleProofBundle({
            bundle_id: 'bundle-incomplete',
            target_artifact_digest: artDigest,
            target_coord: ALL_COORD,
            tx_commit_hash: txCommitHash,
            receipts: [a11yRes.proof_receipt],
            parity_witnesses: [],
            counterexamples: [],
            required_proof_kinds: ['DESIGN_A11Y', 'CLAIM_EVIDENCE'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            compiler_principal: u.compiler.principal,
            compiler_signature: sig,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token: u.allCapsToken,
          }),
        'E_PROOF_BUNDLE_INCOMPLETE'
      );

      // Tampering with bundle merkle_root fails VerifyProofBundle with E_PROOF_MERKLE_COMMIT_FAILED
      const tamperedBundle = {
        ...bundle,
        merkle_root: makeArtifactDigest('wrong-root'),
      };
      expectContractError(
        () =>
          verifier.VerifyProofBundle({
            bundle: tamperedBundle,
            expected_artifact_digest: artDigest,
            expected_lattice_scope: ALL_LATTICE_SCOPE,
            required_proof_kinds: ['DESIGN_A11Y', 'CLAIM_EVIDENCE', 'EDGE_RENDER'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token: u.readOnlyToken,
          }),
        'E_PROOF_MERKLE_COMMIT_FAILED'
      );

      // Unauthorized capability on VerifyProofBundle
      expectContractError(
        () =>
          verifier.VerifyProofBundle({
            bundle,
            expected_artifact_digest: artDigest,
            expected_lattice_scope: ALL_LATTICE_SCOPE,
            required_proof_kinds: ['DESIGN_A11Y', 'CLAIM_EVIDENCE', 'EDGE_RENDER'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token: u.makeToken(['OC-CAP-PROOF-COMPILE']),
          }),
        'E_PROOF_UNAUTHORIZED_CAPABILITY'
      );
    });

    it('supports CONTRAST_RATIO_CHECK and GRAPH_REACHABLE plugin rules and implements all C04 contract operations', () => {
      const u = makeTestUniverse();
      const verifier = createProofVerifier({
        rootKeySet: u.rootKeySet,
        revocationFrontier: u.frontier,
      });

      for (const meta of [
        OC_CTR_PROOF_001_METADATA,
        OC_CTR_PROOF_002_METADATA,
        OC_CTR_PROOF_003_METADATA,
      ]) {
        for (const op of meta.operations) {
          expect(typeof (verifier as unknown as Record<string, unknown>)[op.name]).toBe('function');
        }
      }

      verifier.RegisterProofRulePlugin({
        rule_id: 'rule-contrast-and-reach',
        semver: '1.0.0',
        rule_domain: 'design-parity',
        rule_ast: {
          kind: 'SCHEMA_PREDICATE',
          all: [
            { kind: 'CONTRAST_RATIO_CHECK', field: 'pairs', min_ratio_milli: 4500 },
            {
              kind: 'GRAPH_REACHABLE',
              nodes_field: 'nodes',
              edges_field: 'edges',
              start_node: 'root',
            },
          ],
        },
        max_eval_steps: 128,
        severity: 'HARD_VETO',
        author_principal: u.proposer.principal,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });

      const payloadOk = {
        pairs: [{ node_id: 'p1', fg_srgb_hex: '#000', bg_srgb_hex: '#fff' }],
        nodes: ['root', 'leaf'],
        edges: [{ from_node_id: 'root', to_node_id: 'leaf' }],
      };
      const digestOk = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(payloadOk),
      });

      const evalOk = verifier.EvaluateProofRulePlugin({
        rule_id: 'rule-contrast-and-reach',
        target_digest: digestOk,
        target_coord: ALL_COORD,
        canonical_payload: payloadOk,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });
      expect(evalOk.verdict.passed).toBe(true);

      const payloadBad = {
        pairs: [{ node_id: 'p1', fg_srgb_hex: '#888888', bg_srgb_hex: '#ffffff' }],
        nodes: ['root', 'orphan'],
        edges: [],
      };
      const digestBad = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'ir-bundle',
        profile: 'OC-CANON-JSON-v1',
        value: toCanonicalAst(payloadBad),
      });
      const evalBad = verifier.EvaluateProofRulePlugin({
        rule_id: 'rule-contrast-and-reach',
        target_digest: digestBad,
        target_coord: ALL_COORD,
        canonical_payload: payloadBad,
        cap_token: u.allCapsToken,
        eval_time_ns: EVAL_TIME_NS,
      });
      expect(evalBad.verdict.passed).toBe(false);
      expect(evalBad.verdict.witnesses).toHaveLength(2);
    });
  });
});
