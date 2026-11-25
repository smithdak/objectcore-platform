import { describe, expect, it } from 'vitest';
import {
  ContractError,
  ExtensionFamily_VARIANTS,
  OC_CTR_EXT_001_METADATA,
  OC_CTR_EXT_002_METADATA,
  type CodecDescriptor,
  type ExtensionFamily,
  type ExtensionManifest,
  type ProofBundle,
  type TcbRingTag,
} from '@objectcore/decision-contracts';
import {
  buildSignedProofReceipt,
  createProofVerifier,
} from '@objectcore/proof-verifier';
import type {
  AdmissionDecision,
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
  RevocationFrontier,
  RootKeySet,
  SelfImprovementProposal,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  AdmitSelfImprovement,
  AttenuateCapability,
  ComputeCanonicalDigest,
  computeCapabilityTokenDigest,
  computeRevocationMerkleRoot,
  computeSelfImprovementProposalDigest,
  createDefaultKernelIdentity,
  generateEd25519Keypair,
  signDigestEd25519,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry,
  type ExtensionRegistryEvent,
} from '../src/index.js';

const NOW_TX = 100;
const NOW_UTC_MS = 1_700_000_000_000;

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

const ALL_COORD: ProofBundle['target_coord'] = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

const EU_COORD: ProofBundle['target_coord'] = {
  brand: 'acme',
  region: 'eu',
  locale: 'en-GB',
  channel: 'web',
};

const ALL_EXT_AND_TCB_CAPS = [
  'OC-CAP-EXT-REGISTER',
  'OC-CAP-EXT-READ',
  'OC-CAP-EXT-GOVERN',
  'OC-CAP-EXT-HOTSWAP',
  'OC-CAP-PROOF-READ',
  'OC-CAP-PROOF-BUNDLE-ASSEMBLE',
  'OC-CAP-TCB-PROPOSE-UPGRADE',
];

interface TestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root: { principal: PrincipalId; kp: Ed25519Keypair };
  author: { principal: PrincipalId; kp: Ed25519Keypair };
  verifier: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  kernel: PrincipalId;
  rootAllToken: CapabilityToken;
  extRegisterOnlyChain: CapabilityToken[];
  extReadOnlyChain: CapabilityToken[];
  extGovernOnlyChain: CapabilityToken[];
  extHotSwapOnlyChain: CapabilityToken[];
  verifierKeysByKeyId: Record<string, string>;
  makeRootToken: (actions: string[], scope?: LatticeScopeDescriptor) => CapabilityToken;
}

function makeTestUniverse(): TestUniverse {
  const rootKp = generateEd25519Keypair();
  const authorKp = generateEd25519Keypair();
  const verifierKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { universe: 's14-extension-registry-test', epoch: 1 },
  });

  const kernelIdentity = createDefaultKernelIdentity(rootAnchor);

  const rootP: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:00000000000000000000000000000001',
    key_id: 'root-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: rootKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const authorP: PrincipalId = {
    principal_class: 'AUTONOMOUS_AGENT',
    id: 'oc:principal:agent:ext-author-0001',
    key_id: 'author-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: authorKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
  };

  const verifierP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:s04-verifier-0001',
    key_id: 'verifier-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: verifierKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: kernelIdentity.principal.kernel_measurement_digest,
  };

  const compilerP: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: 'oc:principal:system-kernel:s04-compiler-0001',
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

  const frontierDigest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: { epoch: 1, revoked: [] },
  });

  const frontier: RevocationFrontier = {
    frontier_epoch: 1,
    issued_at_tx: NOW_TX,
    issued_at_utc_ms: NOW_UTC_MS,
    max_staleness_ms: 120_000,
    revoked_token_merkle_root: computeRevocationMerkleRoot([]),
    revoked_token_digests: [],
    revoked_principal_ids: [],
    revoked_key_ids: [],
    frontier_digest: frontierDigest,
    signer_principal: rootP,
    signature: signDigestEd25519(frontierDigest, rootP, rootKp.privateKeyPem),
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
      MIGRATION_CODEC: [verifierP],
      CLAIM_EVIDENCE: [verifierP],
      DESIGN_A11Y: [verifierP],
    },
  };

  let seq = 1;
  const makeRootToken = (
    actions: string[],
    scope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE
  ): CapabilityToken => {
    const body: CapabilityTokenBody = {
      token_id: `tok-ext-root-${seq++}`,
      issuer: rootP,
      subject: rootP,
      actions,
      lattice_scope: scope,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'ALL', values: [] },
        node_prefixes: ['*'],
        max_blast_radius_tier: 'CRITICAL',
      },
      not_before_tx: 0,
      not_after_tx: 10_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      max_delegation_depth: 3,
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

  const rootAllToken = makeRootToken(ALL_EXT_AND_TCB_CAPS);

  const attenuate = (action: string): CapabilityToken[] => {
    const childDraft: CapabilityTokenBody = {
      token_id: `tok-ext-child-${seq++}`,
      issuer: rootP,
      subject: authorP,
      actions: [action],
      lattice_scope: ALL_LATTICE_SCOPE,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S14'] },
        node_prefixes: ['/subsystems/s14'],
        max_blast_radius_tier: 'HIGH',
      },
      not_before_tx: 0,
      not_after_tx: 10_000,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      max_delegation_depth: 1,
      parent_token_hash: rootAllToken.token_digest,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce: `nonce-child-${seq}`,
    };
    const childDigest = computeCapabilityTokenDigest(childDraft);
    const child = AttenuateCapability({
      token_id: childDraft.token_id,
      parent_chain: [rootAllToken],
      child_subject: authorP,
      attenuated_actions: [action],
      attenuated_lattice_scope: ALL_LATTICE_SCOPE,
      attenuated_resource_scope: childDraft.resource_scope,
      child_not_before_tx: 0,
      child_not_after_tx: 10_000,
      child_not_before_utc_ms: NOW_UTC_MS - 60_000,
      child_not_after_utc_ms: NOW_UTC_MS + 3_600_000,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce: childDraft.nonce,
      issuer_signature: signDigestEd25519(childDigest, rootP, rootKp.privateKeyPem),
      root_key_set: rootKeySet,
      revocation_frontier: frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    });
    return [rootAllToken, child];
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root: { principal: rootP, kp: rootKp },
    author: { principal: authorP, kp: authorKp },
    verifier: { principal: verifierP, kp: verifierKp },
    compiler: { principal: compilerP, kp: compilerKp },
    kernel: kernelIdentity.principal,
    rootAllToken,
    extRegisterOnlyChain: attenuate('OC-CAP-EXT-REGISTER'),
    extReadOnlyChain: attenuate('OC-CAP-EXT-READ'),
    extGovernOnlyChain: attenuate('OC-CAP-EXT-GOVERN'),
    extHotSwapOnlyChain: attenuate('OC-CAP-EXT-HOTSWAP'),
    verifierKeysByKeyId: {
      [verifierP.key_id]: verifierKp.privateKeyPem,
      [compilerP.key_id]: compilerKp.privateKeyPem,
    },
    makeRootToken,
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

function makeSignedManifest(
  u: TestUniverse,
  overrides: Partial<ExtensionManifest> = {}
): ExtensionManifest {
  const base: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
    extension_id: overrides.extension_id ?? 'ext-sitecore-dxp',
    family: overrides.family ?? 'OC-REG-DXP-ADAPTER',
    target_layer: overrides.target_layer ?? 3,
    target_ring: overrides.target_ring ?? 'L3-adapter-ring',
    semver: overrides.semver ?? '1.0.0',
    host_contract_id: overrides.host_contract_id ?? 'OC-CTR-SPI-001',
    min_host_contract_semver: overrides.min_host_contract_semver ?? '1.0.0',
    additive_only_verified: overrides.additive_only_verified ?? true,
    unknown_preservation: overrides.unknown_preservation ?? true,
    codec_descriptor: overrides.codec_descriptor !== undefined ? overrides.codec_descriptor : null,
    declared_capabilities: overrides.declared_capabilities ?? ['dxp:read', 'dxp:sync'],
    lattice_scope: overrides.lattice_scope ?? ALL_LATTICE_SCOPE,
    artifact_digest: overrides.artifact_digest ?? makeArtifactDigest('ext-sitecore-dxp@1.0.0'),
    author_principal: overrides.author_principal ?? u.author.principal,
    ...(overrides._preservedExtensions !== undefined
      ? { _preservedExtensions: overrides._preservedExtensions }
      : {}),
  };

  const manifest_digest =
    overrides.manifest_digest ?? computeExtensionManifestDigest(base);
  const author_signature =
    overrides.author_signature ??
    signDigestEd25519(manifest_digest, u.author.principal, u.author.kp.privateKeyPem);

  return {
    ...base,
    manifest_digest,
    author_signature,
  };
}

function makeSignedProofBundle(
  u: TestUniverse,
  artifactDigest: ContentDigest,
  proofKinds: ProofKind[] = ['STRUCTURAL_SCHEMA'],
  coord: ProofBundle['target_coord'] = ALL_COORD,
  latticeScope: LatticeScopeDescriptor = ALL_LATTICE_SCOPE
): ProofBundle {
  const verifier = createProofVerifier({
    verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
  });

  const receipts = proofKinds.map((kind) =>
    buildSignedProofReceipt({
      proof_kind: kind,
      artifact_digest: artifactDigest,
      predicate_id:
        kind === 'MIGRATION_CODEC' ? 'OC-PROOF-MIGRATION-CODEC' : `OC-PROOF-${kind}`,
      lattice_scope: latticeScope,
      verifier_principal: u.verifier.principal,
      proposer_principal_id: u.author.principal.id,
      issued_at_tx: NOW_TX,
      valid_until_tx: NOW_TX + 1000,
      issued_at_utc_ms: NOW_UTC_MS,
      valid_until_utc_ms: NOW_UTC_MS + 3_600_000,
      counterexample_digest: null,
      options: { verifierPrivateKeysByKeyId: u.verifierKeysByKeyId },
    })
  );

  const dummySig = signDigestEd25519(
    artifactDigest,
    u.compiler.principal,
    u.compiler.kp.privateKeyPem
  );

  return verifier.AssembleProofBundle({
    bundle_id: `bundle-${artifactDigest.digest_hex.slice(0, 12)}`,
    target_artifact_digest: artifactDigest,
    target_coord: coord,
    tx_commit_hash: { alg: 'blake3-256', domain: 'branch', digest_hex: '0'.repeat(64) },
    receipts,
    parity_witnesses: [],
    counterexamples: [],
    required_proof_kinds: proofKinds,
    trusted_verifiers: u.trustedVerifiers,
    root_key_set: u.rootKeySet,
    revocation_frontier: u.frontier,
    compiler_principal: u.compiler.principal,
    compiler_signature: dummySig,
    now_tx: NOW_TX,
    now_utc_ms: NOW_UTC_MS,
    cap_token: u.rootAllToken,
  });
}

function makeAdmissionDecision(
  u: TestUniverse,
  manifest: ExtensionManifest,
  bundle: ProofBundle,
  overrides: Partial<SelfImprovementProposal> = {}
): AdmissionDecision {
  const proposerCapChain = [
    u.makeRootToken(['OC-CAP-TCB-PROPOSE-UPGRADE'], manifest.lattice_scope),
  ];
  const prevAudit = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'admission',
    profile: 'OC-CANON-JSON-v1',
    value: { genesis: true },
  });

  const body = {
    proposal_id: `prop-${manifest.extension_id}-${manifest.semver}`,
    proposer_principal: u.root.principal,
    proposer_cap_token_chain: proposerCapChain,
    target_layer: manifest.target_layer,
    target_subsystems: ['S14'],
    affected_packages: [`@objectcore/${manifest.extension_id}`],
    touches_axioms: false,
    touches_root_keys: false,
    elevation_requested: false,
    requested_autonomy_tier: null,
    requested_capabilities: ['OC-CAP-EXT-READ'],
    current_capability_ceiling: ['OC-CAP-EXT-READ', 'OC-CAP-EXT-HOTSWAP'],
    target_lattice_scope: manifest.lattice_scope,
    has_normative_claims: false,
    artifact_digest: manifest.artifact_digest,
    replay_benchmark_digest: manifest.artifact_digest,
    required_proof_kinds: bundle.receipts.map((r) => r.proof_kind),
    speculative_branch_id: 'spec-ext-upgrade-1',
    prev_audit_digest: prevAudit,
    ...overrides,
  };

  const proposal_digest = computeSelfImprovementProposalDigest(body);
  const proposer_signature = signDigestEd25519(
    proposal_digest,
    u.root.principal,
    u.root.kp.privateKeyPem
  );

  const proposal: SelfImprovementProposal = {
    ...body,
    proposal_digest,
    proposer_signature,
  };

  return AdmitSelfImprovement({
    proposal,
    proof_receipts: bundle.receipts,
    quorum_attestations: [],
    admission_context: {
      root_key_set: u.rootKeySet,
      revocation_frontier: u.frontier,
      committed_merkle_roots: bundle.receipts.map((r) => r.merkle_root),
      trusted_verifiers: u.trustedVerifiers,
      consumed_quorum_nonces: [],
      expected_prev_audit_digest: prevAudit,
      l0_package_registry: [],
      kernel_principal: u.kernel,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    },
  });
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

describe('@objectcore/extension-registry (S14)', () => {
  it('implements all operations from OC-CTR-EXT-001 and OC-CTR-EXT-002', () => {
    const registry = createExtensionRegistry();
    for (const meta of [OC_CTR_EXT_001_METADATA, OC_CTR_EXT_002_METADATA]) {
      for (const op of meta.operations) {
        expect(typeof (registry as unknown as Record<string, unknown>)[op.name]).toBe('function');
      }
    }
    expect(typeof registry.GetHotSwapStatus).toBe('function');
  });

  describe('OC-CTR-EXT-001: 5 OC-REG-* Families, Registration, Resolution & Deprecation', () => {
    it('registers, resolves, and isolates extensions across all 5 OC-REG-* families with least-privilege capabilities', () => {
      const u = makeTestUniverse();
      const events: ExtensionRegistryEvent[] = [];
      const registry = createExtensionRegistry({
        onEvent: (ev) => events.push(ev),
      });

      const familySpecs: Array<{
        family: ExtensionFamily;
        layer: number;
        ring: TcbRingTag;
        hostContract: string;
      }> = [
        {
          family: 'OC-REG-DXP-ADAPTER',
          layer: 3,
          ring: 'L3-adapter-ring',
          hostContract: 'OC-CTR-SPI-001',
        },
        {
          family: 'OC-REG-SURFACE-COMPILER',
          layer: 3,
          ring: 'L3-adapter-ring',
          hostContract: 'OC-CTR-SURF-001',
        },
        {
          family: 'OC-REG-PROOF-RULE',
          layer: 2,
          ring: 'L2-engine-ring',
          hostContract: 'OC-CTR-PROOF-001',
        },
        {
          family: 'OC-REG-CAUSAL-EVAL',
          layer: 2,
          ring: 'L2-engine-ring',
          hostContract: 'OC-CTR-DECIDE-002',
        },
        {
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          layer: 3,
          ring: 'L3-adapter-ring',
          hostContract: 'OC-CTR-PROTO-001',
        },
      ];

      expect(familySpecs.map((s) => s.family)).toEqual([...ExtensionFamily_VARIANTS]);

      // Use the same extension_id across all 5 families to verify INV-EXT-008 family isolation
      for (const spec of familySpecs) {
        const manifest = makeSignedManifest(u, {
          extension_id: 'shared-plugin-id',
          family: spec.family,
          target_layer: spec.layer,
          target_ring: spec.ring,
          host_contract_id: spec.hostContract,
          artifact_digest: makeArtifactDigest(`art-${spec.family}`),
        });
        const bundle = makeSignedProofBundle(u, manifest.artifact_digest);

        const receipt = registry.RegisterExtension({
          manifest,
          proof_bundle: bundle,
          required_proof_kinds: ['STRUCTURAL_SCHEMA'],
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          cap_token_chain: u.extRegisterOnlyChain,
        });

        expect(receipt.family).toBe(spec.family);
        expect(receipt.extension_id).toBe('shared-plugin-id');
        expect(receipt.epoch_id).toBe(1);
        expect(receipt.registered_at_tx).toBe(NOW_TX);

        // Idempotent re-registration with identical manifest_digest returns same epoch without duplicate event
        const eventCountBefore = events.length;
        const idempotentReceipt = registry.RegisterExtension({
          manifest,
          proof_bundle: bundle,
          required_proof_kinds: ['STRUCTURAL_SCHEMA'],
          trusted_verifiers: u.trustedVerifiers,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          now_tx: NOW_TX + 1,
          now_utc_ms: NOW_UTC_MS + 1000,
          cap_token_chain: u.extRegisterOnlyChain,
        });
        expect(idempotentReceipt.epoch_id).toBe(1);
        expect(events.length).toBe(eventCountBefore);

        const resolved = registry.ResolveActiveExtension({
          family: spec.family,
          extension_id: 'shared-plugin-id',
          requested_epoch: null,
          now_tx: NOW_TX,
          now_utc_ms: NOW_UTC_MS,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: u.extReadOnlyChain,
        });
        expect(resolved.active_epoch).toBe(1);
        expect(resolved.status).toBe('ACTIVE');
        expect(resolved.manifest.host_contract_id).toBe(spec.hostContract);
      }

      const all = registry.listAllExtensions();
      for (const fam of ExtensionFamily_VARIANTS) {
        expect(all[fam]).toHaveLength(1);
      }
      expect(events.filter((e) => e.event_id === 'OC-EVT-EXT-REGISTERED')).toHaveLength(5);
    });

    it('enforces Rule E2 default-elision on _preservedExtensions and preserves non-empty extensions', () => {
      const u = makeTestUniverse();
      const baseFields: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
        extension_id: 'ext-elision-check',
        family: 'OC-REG-SURFACE-COMPILER',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        host_contract_id: 'OC-CTR-SURF-001',
        min_host_contract_semver: '1.0.0',
        additive_only_verified: true,
        unknown_preservation: true,
        codec_descriptor: null,
        declared_capabilities: ['surface:emit'],
        lattice_scope: ALL_LATTICE_SCOPE,
        artifact_digest: makeArtifactDigest('ext-elision-check'),
        author_principal: u.author.principal,
      };

      const dWithoutExt = computeExtensionManifestDigest(baseFields);
      const dWithEmptyExt = computeExtensionManifestDigest({
        ...baseFields,
        _preservedExtensions: {},
      });
      const dWithNonEmptyExt = computeExtensionManifestDigest({
        ...baseFields,
        _preservedExtensions: { future_flag: 'enabled' },
      });

      expect(dWithoutExt).toEqual(dWithEmptyExt);
      expect(dWithoutExt).not.toEqual(dWithNonEmptyExt);
    });

    it('rejects unknown families, tampered manifests, invalid ProofBundles, and unauthorized capabilities', () => {
      const u = makeTestUniverse();
      const registry = createExtensionRegistry();

      const manifest = makeSignedManifest(u, {
        family: 'OC-REG-DXP-ADAPTER',
        lattice_scope: EU_LATTICE_SCOPE,
      });
      const bundle = makeSignedProofBundle(
        u,
        manifest.artifact_digest,
        ['STRUCTURAL_SCHEMA'],
        EU_COORD,
        EU_LATTICE_SCOPE
      );

      // Unknown family
      expectContractError(
        () =>
          registry.RegisterExtension({
            manifest: {
              ...manifest,
              family: 'OC-REG-NONEXISTENT' as ExtensionFamily,
            },
            proof_bundle: bundle,
            required_proof_kinds: ['STRUCTURAL_SCHEMA'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extRegisterOnlyChain,
          }),
        'E_EXT_UNKNOWN_FAMILY'
      );

      // Unauthorized capability (read-only token cannot register)
      expectContractError(
        () =>
          registry.RegisterExtension({
            manifest,
            proof_bundle: bundle,
            required_proof_kinds: ['STRUCTURAL_SCHEMA'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extReadOnlyChain,
          }),
        'E_EXT_UNAUTHORIZED_CAPABILITY'
      );

      // Tampered manifest field fails digest / signature validation
      expectContractError(
        () =>
          registry.RegisterExtension({
            manifest: {
              ...manifest,
              semver: '1.9.9',
            },
            proof_bundle: bundle,
            required_proof_kinds: ['STRUCTURAL_SCHEMA'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extRegisterOnlyChain,
          }),
        'E_EXT_INVALID_MANIFEST'
      );

      // Tampered ProofBundle merkle_root fails with E_EXT_PROOF_BUNDLE_INVALID
      expectContractError(
        () =>
          registry.RegisterExtension({
            manifest,
            proof_bundle: {
              ...bundle,
              merkle_root: makeArtifactDigest('wrong-merkle-root'),
            },
            required_proof_kinds: ['STRUCTURAL_SCHEMA'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extRegisterOnlyChain,
          }),
        'E_EXT_PROOF_BUNDLE_INVALID'
      );

      // Missing required proof kind fails with E_EXT_PROOF_BUNDLE_INVALID
      expectContractError(
        () =>
          registry.RegisterExtension({
            manifest,
            proof_bundle: bundle,
            required_proof_kinds: ['STRUCTURAL_SCHEMA', 'MIGRATION_CODEC'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extRegisterOnlyChain,
          }),
        'E_EXT_PROOF_BUNDLE_INVALID'
      );

      // Register validly, then test pinned epoch lookup & DeprecateExtension (DEPRECATED + REVOKED)
      registry.RegisterExtension({
        manifest,
        proof_bundle: bundle,
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: u.extRegisterOnlyChain,
      });

      expectContractError(
        () =>
          registry.ResolveActiveExtension({
            family: 'OC-REG-DXP-ADAPTER',
            extension_id: manifest.extension_id,
            requested_epoch: 99,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extReadOnlyChain,
          }),
        'E_EXT_EXTENSION_NOT_FOUND'
      );

      // Deprecate requires OC-CAP-EXT-GOVERN
      expectContractError(
        () =>
          registry.DeprecateExtension({
            family: 'OC-REG-DXP-ADAPTER',
            extension_id: manifest.extension_id,
            epoch_id: 1,
            reason_code: 'END_OF_LIFE',
            now_tx: NOW_TX + 1,
            now_utc_ms: NOW_UTC_MS + 1000,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extRegisterOnlyChain,
          }),
        'E_EXT_UNAUTHORIZED_CAPABILITY'
      );

      const depReceipt = registry.DeprecateExtension({
        family: 'OC-REG-DXP-ADAPTER',
        extension_id: manifest.extension_id,
        epoch_id: 1,
        reason_code: 'SUPERSEDED_BY_V2',
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extGovernOnlyChain,
      });
      expect(depReceipt.new_status).toBe('DEPRECATED');

      const revReceipt = registry.DeprecateExtension({
        family: 'OC-REG-DXP-ADAPTER',
        extension_id: manifest.extension_id,
        epoch_id: 1,
        reason_code: 'SECURITY_REVOKE',
        now_tx: NOW_TX + 3,
        now_utc_ms: NOW_UTC_MS + 3000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extGovernOnlyChain,
      });
      expect(revReceipt.new_status).toBe('REVOKED');

      const resolvedRevoked = registry.ResolveActiveExtension({
        family: 'OC-REG-DXP-ADAPTER',
        extension_id: manifest.extension_id,
        requested_epoch: 1,
        now_tx: NOW_TX + 3,
        now_utc_ms: NOW_UTC_MS + 3000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extReadOnlyChain,
      });
      expect(resolvedRevoked.status).toBe('REVOKED');
    });
  });

  describe('Algebraic (major, minor, cap_vec) Compatibility Meet & Bidirectional Codecs', () => {
    it('evaluates CheckExtensionCompatibility meet, requires_codec, and capability ceiling', () => {
      const u = makeTestUniverse();
      const registry = createExtensionRegistry();

      const minorManifest = makeSignedManifest(u, {
        semver: '1.4.0',
        min_host_contract_semver: '1.2.0',
        declared_capabilities: ['cap:b', 'cap:a'],
      });

      const okMinor = registry.CheckExtensionCompatibility({
        manifest: minorManifest,
        host_contract_semver: '1.5.0',
        previous_major_version: 1,
        capability_ceiling: ['cap:a', 'cap:b', 'cap:c'],
      });
      expect(okMinor).toEqual({
        compatible: true,
        effective_capabilities: ['cap:a', 'cap:b'],
        requires_codec: false,
        reason_code: null,
      });

      // Exceeding capability_ceiling fails with E_EXT_COMPATIBILITY_INCOMPATIBLE
      expectContractError(
        () =>
          registry.CheckExtensionCompatibility({
            manifest: minorManifest,
            host_contract_semver: '1.5.0',
            previous_major_version: 1,
            capability_ceiling: ['cap:a'],
          }),
        'E_EXT_COMPATIBILITY_INCOMPATIBLE'
      );

      // Host contract below min_host_contract_semver fails
      expectContractError(
        () =>
          registry.CheckExtensionCompatibility({
            manifest: minorManifest,
            host_contract_semver: '1.1.0',
            previous_major_version: 1,
            capability_ceiling: ['cap:a', 'cap:b'],
          }),
        'E_EXT_COMPATIBILITY_INCOMPATIBLE'
      );

      // Missing additive_only_verified or unknown_preservation fails
      expectContractError(
        () =>
          registry.CheckExtensionCompatibility({
            manifest: makeSignedManifest(u, { additive_only_verified: false }),
            host_contract_semver: '1.5.0',
            previous_major_version: 1,
            capability_ceiling: ['dxp:read', 'dxp:sync'],
          }),
        'E_EXT_COMPATIBILITY_INCOMPATIBLE'
      );
      expectContractError(
        () =>
          registry.CheckExtensionCompatibility({
            manifest: makeSignedManifest(u, { unknown_preservation: false }),
            host_contract_semver: '1.5.0',
            previous_major_version: 1,
            capability_ceiling: ['dxp:read', 'dxp:sync'],
          }),
        'E_EXT_COMPATIBILITY_INCOMPATIBLE'
      );

      // Major version bump without codec fails with E_EXT_CODEC_REQUIRED_ON_MAJOR
      const majorNoCodec = makeSignedManifest(u, {
        semver: '2.0.0',
        min_host_contract_semver: '1.0.0',
        codec_descriptor: null,
      });
      expectContractError(
        () =>
          registry.CheckExtensionCompatibility({
            manifest: majorNoCodec,
            host_contract_semver: '2.0.0',
            previous_major_version: 1,
            capability_ceiling: ['dxp:read', 'dxp:sync'],
          }),
        'E_EXT_CODEC_REQUIRED_ON_MAJOR'
      );

      // One-way (non-bidirectional) codec fails with E_EXT_CODEC_REQUIRED_ON_MAJOR
      const oneWayCodec: CodecDescriptor = {
        codec_id: 'codec-v1-v2',
        from_major: 1,
        to_major: 2,
        bidirectional: false,
        roundtrip_proof_digest: makeArtifactDigest('codec-roundtrip'),
      };
      expectContractError(
        () =>
          registry.CheckExtensionCompatibility({
            manifest: makeSignedManifest(u, {
              semver: '2.0.0',
              codec_descriptor: oneWayCodec,
            }),
            host_contract_semver: '2.0.0',
            previous_major_version: 1,
            capability_ceiling: ['dxp:read', 'dxp:sync'],
          }),
        'E_EXT_CODEC_REQUIRED_ON_MAJOR'
      );

      // Bidirectional roundtrip-proven codec passes with requires_codec: true
      const validCodec: CodecDescriptor = {
        codec_id: 'codec-v1-v2-bidir',
        from_major: 1,
        to_major: 2,
        bidirectional: true,
        roundtrip_proof_digest: makeArtifactDigest('codec-roundtrip-v1-v2'),
      };
      const okMajor = registry.CheckExtensionCompatibility({
        manifest: makeSignedManifest(u, {
          semver: '2.0.0',
          codec_descriptor: validCodec,
          declared_capabilities: ['dxp:read'],
        }),
        host_contract_semver: '1.5.0',
        previous_major_version: 1,
        capability_ceiling: ['dxp:read', 'dxp:sync'],
      });
      expect(okMajor).toEqual({
        compatible: true,
        effective_capabilities: ['dxp:read'],
        requires_codec: true,
        reason_code: null,
      });
    });

    it('enforces codec_required_on_major across RegisterExtension epoch upgrades', () => {
      const u = makeTestUniverse();
      const registry = createExtensionRegistry();

      const m1 = makeSignedManifest(u, {
        extension_id: 'ext-causal-uplift',
        family: 'OC-REG-CAUSAL-EVAL',
        target_layer: 2,
        target_ring: 'L2-engine-ring',
        semver: '1.0.0',
      });
      registry.RegisterExtension({
        manifest: m1,
        proof_bundle: makeSignedProofBundle(u, m1.artifact_digest),
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: u.extRegisterOnlyChain,
      });

      // Upgrading 1.0.0 -> 2.0.0 without codec fails with E_EXT_CODEC_REQUIRED_ON_MAJOR
      const m2NoCodec = makeSignedManifest(u, {
        extension_id: 'ext-causal-uplift',
        family: 'OC-REG-CAUSAL-EVAL',
        target_layer: 2,
        target_ring: 'L2-engine-ring',
        semver: '2.0.0',
        artifact_digest: makeArtifactDigest('ext-causal-uplift@2.0.0'),
        codec_descriptor: null,
      });
      expectContractError(
        () =>
          registry.RegisterExtension({
            manifest: m2NoCodec,
            proof_bundle: makeSignedProofBundle(u, m2NoCodec.artifact_digest),
            required_proof_kinds: ['STRUCTURAL_SCHEMA'],
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX + 1,
            now_utc_ms: NOW_UTC_MS + 1000,
            cap_token_chain: u.extRegisterOnlyChain,
          }),
        'E_EXT_CODEC_REQUIRED_ON_MAJOR'
      );

      // Upgrading 1.0.0 -> 2.0.0 with bidirectional codec + MIGRATION_CODEC proof succeeds at epoch 2
      const m2WithCodec = makeSignedManifest(u, {
        extension_id: 'ext-causal-uplift',
        family: 'OC-REG-CAUSAL-EVAL',
        target_layer: 2,
        target_ring: 'L2-engine-ring',
        semver: '2.0.0',
        artifact_digest: makeArtifactDigest('ext-causal-uplift@2.0.0'),
        codec_descriptor: {
          codec_id: 'causal-codec-1-2',
          from_major: 1,
          to_major: 2,
          bidirectional: true,
          roundtrip_proof_digest: makeArtifactDigest('causal-codec-1-2-proof'),
        },
      });
      const r2 = registry.RegisterExtension({
        manifest: m2WithCodec,
        proof_bundle: makeSignedProofBundle(u, m2WithCodec.artifact_digest, [
          'STRUCTURAL_SCHEMA',
          'MIGRATION_CODEC',
        ]),
        required_proof_kinds: ['STRUCTURAL_SCHEMA', 'MIGRATION_CODEC'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        cap_token_chain: u.extRegisterOnlyChain,
      });
      expect(r2.epoch_id).toBe(2);

      const epoch1 = registry.ResolveActiveExtension({
        family: 'OC-REG-CAUSAL-EVAL',
        extension_id: 'ext-causal-uplift',
        requested_epoch: 1,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extReadOnlyChain,
      });
      expect(epoch1.status).toBe('DEPRECATED');

      const active = registry.ResolveActiveExtension({
        family: 'OC-REG-CAUSAL-EVAL',
        extension_id: 'ext-causal-uplift',
        requested_epoch: null,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extReadOnlyChain,
      });
      expect(active.active_epoch).toBe(2);
      expect(active.status).toBe('ACTIVE');
    });
  });

  describe('Unconditional Layer-0 Immutability & Hot-Swap Exclusion (INV-EXT-001)', () => {
    it('rejects L0 targets unconditionally across RegisterExtension, DeprecateExtension, and BeginEpochHotSwap', () => {
      const u = makeTestUniverse();
      const registry = createExtensionRegistry();

      const l0LayerManifest = makeSignedManifest(u, {
        extension_id: 'custom-l0-patch',
        target_layer: 0,
        target_ring: 'L1-core-ring',
      });
      const l0RingManifest = makeSignedManifest(u, {
        extension_id: 'custom-l0-ring-patch',
        target_layer: 1,
        target_ring: 'L0-immutable-tcb',
      });
      const l0PkgManifest = makeSignedManifest(u, {
        extension_id: '@objectcore/tcb-kernel',
        target_layer: 1,
        target_ring: 'L1-core-ring',
      });

      const dummyBundle = makeSignedProofBundle(u, l0LayerManifest.artifact_digest);

      for (const bad of [l0LayerManifest, l0RingManifest, l0PkgManifest]) {
        expectContractError(
          () =>
            registry.RegisterExtension({
              manifest: bad,
              proof_bundle: dummyBundle,
              required_proof_kinds: ['STRUCTURAL_SCHEMA'],
              trusted_verifiers: u.trustedVerifiers,
              root_key_set: u.rootKeySet,
              revocation_frontier: u.frontier,
              now_tx: NOW_TX,
              now_utc_ms: NOW_UTC_MS,
              cap_token_chain: u.extRegisterOnlyChain,
            }),
          'E_EXT_L0_IMMUTABLE_REJECTED'
        );
      }

      for (const l0Id of ['@objectcore/tcb-kernel', 'crypto-proofs', 'S01']) {
        expectContractError(
          () =>
            registry.DeprecateExtension({
              family: 'OC-REG-PROOF-RULE',
              extension_id: l0Id,
              epoch_id: 1,
              reason_code: 'TEST',
              now_tx: NOW_TX,
              now_utc_ms: NOW_UTC_MS,
              root_key_set: u.rootKeySet,
              revocation_frontier: u.frontier,
              cap_token_chain: u.extGovernOnlyChain,
            }),
          'E_EXT_L0_IMMUTABLE_REJECTED'
        );
      }

      const validL2 = makeSignedManifest(u, {
        extension_id: 'ext-l2-proof-rule',
        family: 'OC-REG-PROOF-RULE',
        target_layer: 2,
        target_ring: 'L2-engine-ring',
      });
      const validBundle = makeSignedProofBundle(u, validL2.artifact_digest);
      const admission = makeAdmissionDecision(u, validL2, validBundle);

      for (const badCandidate of [l0LayerManifest, l0RingManifest, l0PkgManifest]) {
        expectContractError(
          () =>
            registry.BeginEpochHotSwap({
              swap_id: `swap-l0-${badCandidate.extension_id}`,
              family: 'OC-REG-PROOF-RULE',
              extension_id: badCandidate.extension_id,
              candidate_manifest: badCandidate,
              admission_decision: admission,
              proof_bundle: validBundle,
              drain_timeout_ms: 10_000,
              shadow_health_passed: true,
              trusted_verifiers: u.trustedVerifiers,
              root_key_set: u.rootKeySet,
              revocation_frontier: u.frontier,
              now_tx: NOW_TX,
              now_utc_ms: NOW_UTC_MS,
              cap_token_chain: u.extHotSwapOnlyChain,
            }),
          'E_EXT_L0_HOTSWAP_FORBIDDEN'
        );
      }
    });
  });

  describe('OC-CTR-EXT-002: 4-Phase Epoch-Draining Hot-Swap Coordinator', () => {
    it('executes full 4-phase drain, zero-tearing barrier, atomic cutover, and retirement', () => {
      const u = makeTestUniverse();
      const events: ExtensionRegistryEvent[] = [];
      const registry = createExtensionRegistry({
        onEvent: (ev) => events.push(ev),
      });

      const v1 = makeSignedManifest(u, {
        extension_id: 'ext-protocol-mcp',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        artifact_digest: makeArtifactDigest('ext-protocol-mcp@1.0.0'),
      });
      registry.RegisterExtension({
        manifest: v1,
        proof_bundle: makeSignedProofBundle(u, v1.artifact_digest),
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: u.extRegisterOnlyChain,
      });

      const v2 = makeSignedManifest(u, {
        extension_id: 'ext-protocol-mcp',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.1.0',
        artifact_digest: makeArtifactDigest('ext-protocol-mcp@1.1.0'),
      });
      const v2Bundle = makeSignedProofBundle(u, v2.artifact_digest);
      const admission = makeAdmissionDecision(u, v2, v2Bundle);
      expect(admission.decision).toBe('ADMITTED');

      // Phase 1: BeginEpochHotSwap -> PHASE_1_PREPARE_SHADOW (active_epoch stays 1)
      const s1 = registry.BeginEpochHotSwap({
        swap_id: 'swap-mcp-1',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        extension_id: 'ext-protocol-mcp',
        candidate_manifest: v2,
        admission_decision: admission,
        proof_bundle: v2Bundle,
        drain_timeout_ms: 10_000,
        shadow_health_passed: true,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 1,
        now_utc_ms: NOW_UTC_MS + 1000,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      expect(s1.phase).toBe('PHASE_1_PREPARE_SHADOW');
      expect(s1.old_epoch).toBe(1);
      expect(s1.new_epoch).toBe(2);
      expect(s1.drain_deadline_utc_ms).toBe(NOW_UTC_MS + 11_000);
      expect(events.at(-1)?.event_id).toBe('OC-EVT-EXT-HOTSWAP-STARTED');

      expect(
        registry.ResolveActiveExtension({
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          extension_id: 'ext-protocol-mcp',
          requested_epoch: null,
          now_tx: NOW_TX + 1,
          now_utc_ms: NOW_UTC_MS + 1000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: u.extReadOnlyChain,
        }).active_epoch
      ).toBe(1);

      // Phase 2: PHASE_1_PREPARE_SHADOW -> PHASE_2_DUAL_EPOCH_DRAIN
      const s2 = registry.AdvanceHotSwapPhase({
        swap_id: 'swap-mcp-1',
        expected_phase: 'PHASE_1_PREPARE_SHADOW',
        observed_in_flight_old_epoch: 5,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      expect(s2.phase).toBe('PHASE_2_DUAL_EPOCH_DRAIN');
      expect(s2.in_flight_old_epoch).toBe(5);

      // Zero-tearing drain barrier blocks Phase 3 while observed_in_flight_old_epoch > 0
      expectContractError(
        () =>
          registry.AdvanceHotSwapPhase({
            swap_id: 'swap-mcp-1',
            expected_phase: 'PHASE_2_DUAL_EPOCH_DRAIN',
            observed_in_flight_old_epoch: 2,
            now_tx: NOW_TX + 3,
            now_utc_ms: NOW_UTC_MS + 3000,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_INVALID_PHASE_TRANSITION'
      );

      // Mismatched expected_phase is also rejected
      expectContractError(
        () =>
          registry.AdvanceHotSwapPhase({
            swap_id: 'swap-mcp-1',
            expected_phase: 'PHASE_1_PREPARE_SHADOW',
            observed_in_flight_old_epoch: 0,
            now_tx: NOW_TX + 3,
            now_utc_ms: NOW_UTC_MS + 3000,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_INVALID_PHASE_TRANSITION'
      );

      // Phase 3: observed_in_flight_old_epoch == 0 before deadline -> PHASE_3_ATOMIC_CUTOVER
      const s3 = registry.AdvanceHotSwapPhase({
        swap_id: 'swap-mcp-1',
        expected_phase: 'PHASE_2_DUAL_EPOCH_DRAIN',
        observed_in_flight_old_epoch: 0,
        now_tx: NOW_TX + 4,
        now_utc_ms: NOW_UTC_MS + 4000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      expect(s3.phase).toBe('PHASE_3_ATOMIC_CUTOVER');
      expect(
        registry.ResolveActiveExtension({
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          extension_id: 'ext-protocol-mcp',
          requested_epoch: null,
          now_tx: NOW_TX + 4,
          now_utc_ms: NOW_UTC_MS + 4000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: u.extReadOnlyChain,
        }).active_epoch
      ).toBe(2);

      // Phase 4: PHASE_3_ATOMIC_CUTOVER -> PHASE_4_RETIRE_OLD
      const s4 = registry.AdvanceHotSwapPhase({
        swap_id: 'swap-mcp-1',
        expected_phase: 'PHASE_3_ATOMIC_CUTOVER',
        observed_in_flight_old_epoch: 0,
        now_tx: NOW_TX + 5,
        now_utc_ms: NOW_UTC_MS + 5000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      expect(s4.phase).toBe('PHASE_4_RETIRE_OLD');

      const oldEpochAfterRetire = registry.ResolveActiveExtension({
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        extension_id: 'ext-protocol-mcp',
        requested_epoch: 1,
        now_tx: NOW_TX + 5,
        now_utc_ms: NOW_UTC_MS + 5000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extReadOnlyChain,
      });
      expect(oldEpochAfterRetire.status).toBe('DEPRECATED');

      // Inspect state via GetHotSwapState & GetHotSwapStatus
      const inspected = registry.GetHotSwapState({
        swap_id: 'swap-mcp-1',
        now_tx: NOW_TX + 5,
        now_utc_ms: NOW_UTC_MS + 5000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extReadOnlyChain,
      });
      expect(inspected).toEqual(s4);
      expect(
        registry.GetHotSwapStatus({
          swap_id: 'swap-mcp-1',
          now_tx: NOW_TX + 5,
          now_utc_ms: NOW_UTC_MS + 5000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: u.extReadOnlyChain,
        })
      ).toEqual(s4);

      // Rollback after PHASE_4_RETIRE_OLD is forbidden with E_EXT_SWAP_ROLLBACK_FAILED
      expectContractError(
        () =>
          registry.RollbackHotSwap({
            swap_id: 'swap-mcp-1',
            reason_code: 'TOO_LATE',
            now_tx: NOW_TX + 6,
            now_utc_ms: NOW_UTC_MS + 6000,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_SWAP_ROLLBACK_FAILED'
      );
    });

    it('rejects BeginEpochHotSwap without valid AdmissionReceipt or shadow health and handles drain timeout & rollback', () => {
      const u = makeTestUniverse();
      const registry = createExtensionRegistry();

      const v1 = makeSignedManifest(u, {
        extension_id: 'ext-a2a-transport',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        artifact_digest: makeArtifactDigest('ext-a2a@1.0.0'),
      });
      registry.RegisterExtension({
        manifest: v1,
        proof_bundle: makeSignedProofBundle(u, v1.artifact_digest),
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: u.extRegisterOnlyChain,
      });

      const v2 = makeSignedManifest(u, {
        extension_id: 'ext-a2a-transport',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.1.0',
        artifact_digest: makeArtifactDigest('ext-a2a@1.1.0'),
      });
      const v2Bundle = makeSignedProofBundle(u, v2.artifact_digest);

      // Rejected AdmissionDecision fails with E_EXT_ADMISSION_REQUIRED
      const rejectedAdmission = makeAdmissionDecision(u, v2, v2Bundle, {
        target_layer: 0, // triggers AXIOM-TCB-01 veto -> AdmissionRejection
      });
      expect(rejectedAdmission.decision).toBe('REJECTED');

      expectContractError(
        () =>
          registry.BeginEpochHotSwap({
            swap_id: 'swap-bad-admission',
            family: 'OC-REG-PROTOCOL-TRANSPORT',
            extension_id: 'ext-a2a-transport',
            candidate_manifest: v2,
            admission_decision: rejectedAdmission,
            proof_bundle: v2Bundle,
            drain_timeout_ms: 5000,
            shadow_health_passed: true,
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_ADMISSION_REQUIRED'
      );

      const validAdmission = makeAdmissionDecision(u, v2, v2Bundle);
      expect(validAdmission.decision).toBe('ADMITTED');

      // Failed shadow warmup throws E_EXT_SHADOW_WARMUP_FAILED
      expectContractError(
        () =>
          registry.BeginEpochHotSwap({
            swap_id: 'swap-bad-shadow',
            family: 'OC-REG-PROTOCOL-TRANSPORT',
            extension_id: 'ext-a2a-transport',
            candidate_manifest: v2,
            admission_decision: validAdmission,
            proof_bundle: v2Bundle,
            drain_timeout_ms: 5000,
            shadow_health_passed: false,
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX,
            now_utc_ms: NOW_UTC_MS,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_SHADOW_WARMUP_FAILED'
      );

      // Atomic rollback during PHASE_3_ATOMIC_CUTOVER restores old_epoch = 1
      registry.BeginEpochHotSwap({
        swap_id: 'swap-rollback-phase3',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        extension_id: 'ext-a2a-transport',
        candidate_manifest: v2,
        admission_decision: validAdmission,
        proof_bundle: v2Bundle,
        drain_timeout_ms: 5000,
        shadow_health_passed: true,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      registry.AdvanceHotSwapPhase({
        swap_id: 'swap-rollback-phase3',
        expected_phase: 'PHASE_1_PREPARE_SHADOW',
        observed_in_flight_old_epoch: 1,
        now_tx: NOW_TX + 1,
        now_utc_ms: NOW_UTC_MS + 1000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      registry.AdvanceHotSwapPhase({
        swap_id: 'swap-rollback-phase3',
        expected_phase: 'PHASE_2_DUAL_EPOCH_DRAIN',
        observed_in_flight_old_epoch: 0,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });

      const rolledBack = registry.RollbackHotSwap({
        swap_id: 'swap-rollback-phase3',
        reason_code: 'CANARY_REGRESSION',
        now_tx: NOW_TX + 3,
        now_utc_ms: NOW_UTC_MS + 3000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      expect(rolledBack.phase).toBe('ROLLED_BACK');
      expect(
        registry.ResolveActiveExtension({
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          extension_id: 'ext-a2a-transport',
          requested_epoch: null,
          now_tx: NOW_TX + 3,
          now_utc_ms: NOW_UTC_MS + 3000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: u.extReadOnlyChain,
        }).active_epoch
      ).toBe(1);

      // Drain timeout in PHASE_2_DUAL_EPOCH_DRAIN throws E_EXT_DRAIN_TIMEOUT and rolls back to epoch 1
      registry.BeginEpochHotSwap({
        swap_id: 'swap-timeout',
        family: 'OC-REG-PROTOCOL-TRANSPORT',
        extension_id: 'ext-a2a-transport',
        candidate_manifest: v2,
        admission_decision: validAdmission,
        proof_bundle: v2Bundle,
        drain_timeout_ms: 5000,
        shadow_health_passed: true,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 4,
        now_utc_ms: NOW_UTC_MS + 4000,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      registry.AdvanceHotSwapPhase({
        swap_id: 'swap-timeout',
        expected_phase: 'PHASE_1_PREPARE_SHADOW',
        observed_in_flight_old_epoch: 3,
        now_tx: NOW_TX + 5,
        now_utc_ms: NOW_UTC_MS + 5000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });

      expectContractError(
        () =>
          registry.AdvanceHotSwapPhase({
            swap_id: 'swap-timeout',
            expected_phase: 'PHASE_2_DUAL_EPOCH_DRAIN',
            observed_in_flight_old_epoch: 0,
            now_tx: NOW_TX + 6,
            now_utc_ms: NOW_UTC_MS + 10_000, // exceeds drain_deadline_utc_ms = NOW_UTC_MS + 9000
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_DRAIN_TIMEOUT'
      );

      const timeoutState = registry.GetHotSwapState({
        swap_id: 'swap-timeout',
        now_tx: NOW_TX + 6,
        now_utc_ms: NOW_UTC_MS + 10_000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extReadOnlyChain,
      });
      expect(timeoutState.phase).toBe('ROLLED_BACK');
      expect(
        registry.ResolveActiveExtension({
          family: 'OC-REG-PROTOCOL-TRANSPORT',
          extension_id: 'ext-a2a-transport',
          requested_epoch: null,
          now_tx: NOW_TX + 6,
          now_utc_ms: NOW_UTC_MS + 10_000,
          root_key_set: u.rootKeySet,
          revocation_frontier: u.frontier,
          cap_token_chain: u.extReadOnlyChain,
        }).active_epoch
      ).toBe(1);
    });

    it('supports injected ProofVerifier, rollback from Phase 1/2, and rejects missing swaps or unauthorized tokens', () => {
      const u = makeTestUniverse();
      const verifier = createProofVerifier({
        verifierPrivateKeysByKeyId: u.verifierKeysByKeyId,
      });
      const events: ExtensionRegistryEvent[] = [];
      const registry = createExtensionRegistry({
        proofVerifier: verifier,
        proofReadCapToken: u.rootAllToken,
        hostContractSemvers: { 'OC-CTR-SPI-001': '1.2.0' },
        capabilityCeiling: ['dxp:read', 'dxp:sync'],
        onEvent: (ev) => events.push(ev),
      });

      const v1 = makeSignedManifest(u, {
        extension_id: 'ext-umbraco-dxp',
        family: 'OC-REG-DXP-ADAPTER',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.0.0',
        host_contract_id: 'OC-CTR-SPI-001',
        min_host_contract_semver: '1.0.0',
        declared_capabilities: ['dxp:read'],
        artifact_digest: makeArtifactDigest('ext-umbraco@1.0.0'),
      });
      const b1 = makeSignedProofBundle(u, v1.artifact_digest);

      registry.RegisterExtension({
        manifest: v1,
        proof_bundle: b1,
        required_proof_kinds: ['STRUCTURAL_SCHEMA'],
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        cap_token_chain: u.extRegisterOnlyChain,
      });

      const v2 = makeSignedManifest(u, {
        extension_id: 'ext-umbraco-dxp',
        family: 'OC-REG-DXP-ADAPTER',
        target_layer: 3,
        target_ring: 'L3-adapter-ring',
        semver: '1.1.0',
        host_contract_id: 'OC-CTR-SPI-001',
        min_host_contract_semver: '1.0.0',
        declared_capabilities: ['dxp:read', 'dxp:sync'],
        artifact_digest: makeArtifactDigest('ext-umbraco@1.1.0'),
      });
      const b2 = makeSignedProofBundle(u, v2.artifact_digest);
      const adm2 = makeAdmissionDecision(u, v2, b2);

      // Tampered ProofBundle fails BeginEpochHotSwap with E_EXT_PROOF_BUNDLE_INVALID
      expectContractError(
        () =>
          registry.BeginEpochHotSwap({
            swap_id: 'swap-bad-proof',
            family: 'OC-REG-DXP-ADAPTER',
            extension_id: 'ext-umbraco-dxp',
            candidate_manifest: v2,
            admission_decision: adm2,
            proof_bundle: { ...b2, bundle_passed: false },
            drain_timeout_ms: 5000,
            shadow_health_passed: true,
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX + 1,
            now_utc_ms: NOW_UTC_MS + 1000,
            cap_token_chain: u.extHotSwapOnlyChain,
          }),
        'E_EXT_PROOF_BUNDLE_INVALID'
      );

      // Unauthorized capabilities on Begin/Advance/Rollback/GetHotSwapState
      expectContractError(
        () =>
          registry.BeginEpochHotSwap({
            swap_id: 'swap-unauth',
            family: 'OC-REG-DXP-ADAPTER',
            extension_id: 'ext-umbraco-dxp',
            candidate_manifest: v2,
            admission_decision: adm2,
            proof_bundle: b2,
            drain_timeout_ms: 5000,
            shadow_health_passed: true,
            trusted_verifiers: u.trustedVerifiers,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            now_tx: NOW_TX + 1,
            now_utc_ms: NOW_UTC_MS + 1000,
            cap_token_chain: u.extReadOnlyChain,
          }),
        'E_EXT_UNAUTHORIZED_CAPABILITY'
      );

      expectContractError(
        () =>
          registry.GetHotSwapState({
            swap_id: 'swap-does-not-exist',
            now_tx: NOW_TX + 1,
            now_utc_ms: NOW_UTC_MS + 1000,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extReadOnlyChain,
          }),
        'E_EXT_EXTENSION_NOT_FOUND'
      );

      // Rollback from PHASE_1_PREPARE_SHADOW restores epoch 1 cleanly
      registry.BeginEpochHotSwap({
        swap_id: 'swap-p1-rollback',
        family: 'OC-REG-DXP-ADAPTER',
        extension_id: 'ext-umbraco-dxp',
        candidate_manifest: v2,
        admission_decision: adm2,
        proof_bundle: b2,
        drain_timeout_ms: 5000,
        shadow_health_passed: true,
        trusted_verifiers: u.trustedVerifiers,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        now_tx: NOW_TX + 2,
        now_utc_ms: NOW_UTC_MS + 2000,
        cap_token_chain: u.extHotSwapOnlyChain,
      });

      expectContractError(
        () =>
          registry.GetHotSwapState({
            swap_id: 'swap-p1-rollback',
            now_tx: NOW_TX + 2,
            now_utc_ms: NOW_UTC_MS + 2000,
            root_key_set: u.rootKeySet,
            revocation_frontier: u.frontier,
            cap_token_chain: u.extHotSwapOnlyChain, // missing OC-CAP-EXT-READ
          }),
        'E_EXT_UNAUTHORIZED_CAPABILITY'
      );

      const rb = registry.RollbackHotSwap({
        swap_id: 'swap-p1-rollback',
        reason_code: 'OPERATOR_ABORT',
        now_tx: NOW_TX + 3,
        now_utc_ms: NOW_UTC_MS + 3000,
        root_key_set: u.rootKeySet,
        revocation_frontier: u.frontier,
        cap_token_chain: u.extHotSwapOnlyChain,
      });
      expect(rb.phase).toBe('ROLLED_BACK');
      expect(events.map((e) => e.event_id)).toEqual([
        'OC-EVT-EXT-REGISTERED',
        'OC-EVT-EXT-HOTSWAP-STARTED',
        'OC-EVT-EXT-HOTSWAP-ROLLED-BACK',
      ]);
      expect(registry.getEvents()).toHaveLength(3);
    });
  });
});
