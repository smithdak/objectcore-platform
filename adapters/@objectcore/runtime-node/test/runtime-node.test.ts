import { EventEmitter } from 'node:events';
import { describe, expect, it } from 'vitest';
import {
  createDefaultOcapServerIdentity,
  encodeOcapFrame,
  OCAP_CODEC_PROFILE,
  OCAP_PROTOCOL_FAMILY,
} from '@objectcore/agent-ocap';
import {
  elideOcCtrProof003Defaults,
  type ExtensionManifest,
  type ProofBundle,
} from '@objectcore/decision-contracts';
import {
  computeExtensionManifestDigest,
  createExtensionRegistry,
  GLOBAL_LATTICE_SCOPE,
} from '@objectcore/extension-registry';
import {
  ContractError,
  elideOcCtrPlat002Defaults,
  OC_CTR_PLAT_002_METADATA,
  type BackpressureWatermarkPolicy,
  type NodeWorkerHostConfig,
  type PlatformNodeWorkerDrainedEvent,
} from '@objectcore/protocol-contracts';
import type {
  AdmissionDecision,
  CanonicalValueAST,
  CapabilityToken,
  ContentDigest,
  PrincipalId,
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
  computeMerkleRoot,
  computeRevocationMerkleRoot,
  computeSelfImprovementProposalDigest,
  createDefaultKernelIdentity,
  generateEd25519Keypair,
  signDigestEd25519,
  type CapabilityTokenBody,
  type Ed25519Keypair,
} from '@objectcore/tcb-kernel';
import {
  createNodeRuntimeAdapter,
  NODE_RUNTIME_CAPABILITIES,
  NODE_RUNTIME_CONTRACT_ID,
} from '../src/index.js';

const NOW_TX = 100;
const NOW_UTC_MS = 1_700_000_000_000;

function makePolicy(
  overrides: Partial<BackpressureWatermarkPolicy> = {}
): BackpressureWatermarkPolicy {
  return {
    low_watermark_bytes: 256,
    high_watermark_bytes: 1024,
    max_in_flight_frames: 10,
    max_frame_bytes: 512,
    ...overrides,
  };
}

function makeHostConfig(
  overrides: Partial<NodeWorkerHostConfig> = {}
): NodeWorkerHostConfig {
  return {
    host_id: 'node-worker-host-01',
    epoch_id: 1,
    registered_extension_ids: ['ext-runtime-transport-v1'],
    max_concurrency: 4,
    backpressure_policy: makePolicy(),
    ...overrides,
  };
}

interface SecurityTestUniverse {
  rootKeySet: RootKeySet;
  frontier: RevocationFrontier;
  trustedVerifiers: TrustedVerifierRegistry;
  root: { principal: PrincipalId; kp: Ed25519Keypair };
  author: { principal: PrincipalId; kp: Ed25519Keypair };
  compiler: { principal: PrincipalId; kp: Ed25519Keypair };
  kernel: PrincipalId;
  rootAllToken: CapabilityToken;
  makeAttenuatedChain: (
    actions: string[],
    subsystemIds: string[],
    nodePrefixes: string[],
    overrides?: { notAfterTx?: number; notAfterUtcMs?: number; revoked?: boolean }
  ) => CapabilityToken[];
  makeExtensionManifest: (
    extensionId: string,
    semver: string
  ) => ExtensionManifest;
  makeProofBundle: (manifest: ExtensionManifest) => ProofBundle;
  makeAdmissionDecision: (
    manifest: ExtensionManifest,
    bundle: ProofBundle
  ) => AdmissionDecision;
}

function createSecurityTestUniverse(): SecurityTestUniverse {
  const rootKp = generateEd25519Keypair();
  const authorKp = generateEd25519Keypair();
  const compilerKp = generateEd25519Keypair();

  const rootAnchor = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'root-set',
    profile: 'OC-CANON-JSON-v1',
    value: { universe: 's19-runtime-node-test', epoch: 1 },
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
    id: 'oc:principal:agent:node-worker-0001',
    key_id: 'author-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: authorKp.publicKeyHex,
    trust_anchor_digest: rootAnchor,
    kernel_measurement_digest: null,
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
      value: { verifiers: [compilerP.id] },
    }),
    verifiers_by_kind: {},
  };

  let seq = 1;
  const allActions = [
    NODE_RUNTIME_CAPABILITIES.HOST,
    NODE_RUNTIME_CAPABILITIES.STREAM,
    NODE_RUNTIME_CAPABILITIES.DRAIN,
    'OC-CAP-EXT-REGISTER',
    'OC-CAP-EXT-READ',
    'OC-CAP-EXT-HOTSWAP',
    'OC-CAP-TCB-PROPOSE-UPGRADE',
  ];

  const rootBody: CapabilityTokenBody = {
    token_id: `tok-root-${seq++}`,
    issuer: rootP,
    subject: rootP,
    actions: allActions,
    lattice_scope: GLOBAL_LATTICE_SCOPE,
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
  const rootDigest = computeCapabilityTokenDigest(rootBody);
  const rootAllToken: CapabilityToken = {
    ...rootBody,
    token_digest: rootDigest,
    signature: signDigestEd25519(rootDigest, rootP, rootKp.privateKeyPem),
  };

  const makeAttenuatedChain = (
    actions: string[],
    subsystemIds: string[],
    nodePrefixes: string[],
    overrides?: { notAfterTx?: number; notAfterUtcMs?: number; revoked?: boolean }
  ): CapabilityToken[] => {
    const notAfterTx = overrides?.notAfterTx ?? 10_000;
    const notAfterUtcMs = overrides?.notAfterUtcMs ?? NOW_UTC_MS + 3_600_000;
    const childId = `tok-child-${seq++}`;
    const nonce = `nonce-child-${seq}`;
    const childBody: CapabilityTokenBody = {
      token_id: childId,
      issuer: rootP,
      subject: authorP,
      actions,
      lattice_scope: GLOBAL_LATTICE_SCOPE,
      resource_scope: {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: subsystemIds },
        node_prefixes: nodePrefixes,
        max_blast_radius_tier: 'HIGH',
      },
      not_before_tx: 0,
      not_after_tx: notAfterTx,
      not_before_utc_ms: NOW_UTC_MS - 60_000,
      not_after_utc_ms: notAfterUtcMs,
      max_delegation_depth: 1,
      parent_token_hash: rootAllToken.token_digest,
      root_quorum_hash: null,
      revocation_epoch: 1,
      nonce,
    };
    const childDigest = computeCapabilityTokenDigest(childBody);
    const child = AttenuateCapability({
      token_id: childId,
      parent_chain: [rootAllToken],
      child_subject: authorP,
      attenuated_actions: actions,
      attenuated_lattice_scope: GLOBAL_LATTICE_SCOPE,
      attenuated_resource_scope: childBody.resource_scope,
      child_not_before_tx: 0,
      child_not_after_tx: notAfterTx,
      child_not_before_utc_ms: NOW_UTC_MS - 60_000,
      child_not_after_utc_ms: notAfterUtcMs,
      child_max_delegation_depth: 1,
      revocation_epoch: 1,
      nonce,
      issuer_signature: signDigestEd25519(childDigest, rootP, rootKp.privateKeyPem),
      root_key_set: rootKeySet,
      revocation_frontier: frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
    });
    return [rootAllToken, child];
  };

  const makeExtensionManifest = (
    extensionId: string,
    semver: string
  ): ExtensionManifest => {
    const artifactDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: { extensionId, semver },
    });
    const baseManifest: Omit<ExtensionManifest, 'manifest_digest' | 'author_signature'> = {
      extension_id: extensionId,
      family: 'OC-REG-PROTOCOL-TRANSPORT',
      target_layer: 3,
      target_ring: 'L3-adapter-ring',
      semver,
      host_contract_id: NODE_RUNTIME_CONTRACT_ID,
      min_host_contract_semver: '1.0.0',
      additive_only_verified: true,
      unknown_preservation: true,
      codec_descriptor: null,
      declared_capabilities: ['OC-CAP-PLAT-NODE-HOST', 'OC-CAP-PLAT-NODE-STREAM'],
      lattice_scope: GLOBAL_LATTICE_SCOPE,
      artifact_digest: artifactDigest,
      author_principal: authorP,
    };
    const manifestDigest = computeExtensionManifestDigest(baseManifest);
    return {
      ...baseManifest,
      manifest_digest: manifestDigest,
      author_signature: signDigestEd25519(manifestDigest, authorP, authorKp.privateKeyPem),
    };
  };

  const makeProofBundle = (manifest: ExtensionManifest): ProofBundle => {
    const merkleRoot = computeMerkleRoot([], 'blake3-256');
    const body = {
      bundle_id: `bundle-${manifest.extension_id}-${manifest.semver}`,
      target_artifact_digest: manifest.artifact_digest,
      target_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
      tx_commit_hash: { alg: 'blake3-256' as const, domain: 'branch' as const, digest_hex: '0'.repeat(64) },
      receipts: [],
      merkle_root: merkleRoot,
      parity_witnesses: [],
      counterexamples: [],
      bundle_passed: true,
      compiler_principal: compilerP,
      compiled_at_tx: NOW_TX,
      compiled_at_utc_ms: NOW_UTC_MS,
    };
    const elided = elideOcCtrProof003Defaults(
      'ProofBundle',
      body as unknown as Record<string, unknown>
    );
    const bundleDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'proof-leaf',
      profile: 'OC-CANON-JSON-v1',
      value: elided as CanonicalValueAST,
    });
    return {
      ...body,
      bundle_digest: bundleDigest,
      compiler_signature: signDigestEd25519(bundleDigest, compilerP, compilerKp.privateKeyPem),
    };
  };

  const makeAdmissionDecision = (
    manifest: ExtensionManifest,
    bundle: ProofBundle
  ): AdmissionDecision => {
    const prevAudit = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'admission',
      profile: 'OC-CANON-JSON-v1',
      value: { genesis: true },
    });
    const proposalBody = {
      proposal_id: `prop-${manifest.extension_id}-${manifest.semver}`,
      proposer_principal: rootP,
      proposer_cap_token_chain: [rootAllToken],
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
      required_proof_kinds: [],
      speculative_branch_id: 'spec-ext-upgrade-1',
      prev_audit_digest: prevAudit,
    };
    const proposalDigest = computeSelfImprovementProposalDigest(proposalBody);
    const proposal: SelfImprovementProposal = {
      ...proposalBody,
      proposal_digest: proposalDigest,
      proposer_signature: signDigestEd25519(proposalDigest, rootP, rootKp.privateKeyPem),
    };
    return AdmitSelfImprovement({
      proposal,
      proof_receipts: bundle.receipts,
      quorum_attestations: [],
      admission_context: {
        root_key_set: rootKeySet,
        revocation_frontier: frontier,
        committed_merkle_roots: [bundle.merkle_root],
        trusted_verifiers: trustedVerifiers,
        consumed_quorum_nonces: [],
        expected_prev_audit_digest: prevAudit,
        l0_package_registry: [],
        kernel_principal: kernelIdentity.principal,
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
      },
    });
  };

  return {
    rootKeySet,
    frontier,
    trustedVerifiers,
    root: { principal: rootP, kp: rootKp },
    author: { principal: authorP, kp: authorKp },
    compiler: { principal: compilerP, kp: compilerKp },
    kernel: kernelIdentity.principal,
    rootAllToken,
    makeAttenuatedChain,
    makeExtensionManifest,
    makeProofBundle,
    makeAdmissionDecision,
  };
}

describe('@objectcore/runtime-node (OC-CTR-PLAT-002)', () => {
  it('exposes OC-CTR-PLAT-002 metadata and boots an active NodeWorkerHostHandle idempotently', async () => {
    expect(OC_CTR_PLAT_002_METADATA.contract_id).toBe('OC-CTR-PLAT-002');
    expect(OC_CTR_PLAT_002_METADATA.owner_subsystem).toBe('S19');

    const adapter = createNodeRuntimeAdapter({ pid: 4242 });
    const config = makeHostConfig({
      _preservedExtensions: { future_runtime_hint: 'cgroup-v2', priority: 10 },
    });

    const handle1 = await adapter.StartNodeWorkerHost(config);
    expect(handle1).toEqual({
      host_id: 'node-worker-host-01',
      epoch_id: 1,
      pid: 4242,
      status: 'ACTIVE',
    });

    // Idempotent-with-key re-invocation returns identical handle
    const handle2 = await adapter.StartNodeWorkerHost(config);
    expect(handle2).toEqual(handle1);

    // Canonical default elision strips empty _preservedExtensions but retains additive keys
    const elidedWithExt = elideOcCtrPlat002Defaults(
      'NodeWorkerHostConfig',
      config as unknown as Record<string, unknown>
    );
    expect(elidedWithExt._preservedExtensions).toEqual({
      future_runtime_hint: 'cgroup-v2',
      priority: 10,
    });

    const elidedEmpty = elideOcCtrPlat002Defaults('NodeWorkerHostConfig', {
      ...makeHostConfig(),
      _preservedExtensions: {},
    });
    expect(elidedEmpty._preservedExtensions).toBeUndefined();
  });

  it('rejects malformed boot configs and epoch conflicts cleanly', async () => {
    const adapter = createNodeRuntimeAdapter();

    await expect(
      adapter.StartNodeWorkerHost(
        makeHostConfig({
          backpressure_policy: makePolicy({
            low_watermark_bytes: 2048,
            high_watermark_bytes: 1024,
          }),
        })
      )
    ).rejects.toThrow(/E_PLAT_NODE_WORKER_BOOT_FAILED/);

    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig({ max_concurrency: 0 }))
    ).rejects.toThrow(/E_PLAT_NODE_WORKER_BOOT_FAILED/);

    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig({ host_id: '   ' }))
    ).rejects.toThrow(/E_PLAT_NODE_WORKER_BOOT_FAILED/);

    await adapter.StartNodeWorkerHost(makeHostConfig({ host_id: 'h-conflict', epoch_id: 1 }));

    // Conflicting config on same epoch
    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig({ host_id: 'h-conflict', epoch_id: 1, max_concurrency: 8 }))
    ).rejects.toThrow(/E_PLAT_NODE_EPOCH_CONFLICT/);

    // Booting epoch 2 while epoch 1 is still ACTIVE
    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig({ host_id: 'h-conflict', epoch_id: 2 }))
    ).rejects.toThrow(/E_PLAT_NODE_EPOCH_CONFLICT/);
  });

  it('enforces bounded backpressure watermarks, low-watermark hysteresis, monotonic offsets, and idempotency', async () => {
    const adapter = createNodeRuntimeAdapter();
    await adapter.StartNodeWorkerHost(
      makeHostConfig({
        host_id: 'stream-host',
        epoch_id: 1,
        backpressure_policy: makePolicy({
          low_watermark_bytes: 256,
          high_watermark_bytes: 1024,
          max_in_flight_frames: 6,
          max_frame_bytes: 600,
        }),
      })
    );

    const digest1 = 'a'.repeat(64);
    const digest2 = 'b'.repeat(64);
    const digest3 = 'c'.repeat(64);

    // Batch exceeding max_frame_bytes fails precondition with backpressure overflow
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'stream-host',
        stream_id: 'stream-a',
        batch_offset: 0,
        frame_count: 1,
        batch_byte_size: 700,
        payload_digest_hex: digest1,
      })
    ).rejects.toThrow(/E_PLAT_NODE_BACKPRESSURE_OVERFLOW/);

    // Invalid hex digest fails with E_PLAT_NODE_CHECKPOINT_FAILED
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'stream-host',
        stream_id: 'stream-a',
        batch_offset: 0,
        frame_count: 1,
        batch_byte_size: 100,
        payload_digest_hex: 'not-hex',
      })
    ).rejects.toThrow(/E_PLAT_NODE_CHECKPOINT_FAILED/);

    // Batch 1: 500 bytes, 2 frames -> 524 byte credits remaining
    const cp1 = await adapter.PumpBackpressuredStream({
      host_id: 'stream-host',
      stream_id: 'stream-a',
      batch_offset: 0,
      frame_count: 2,
      batch_byte_size: 500,
      payload_digest_hex: digest1,
    });
    expect(cp1).toEqual({
      stream_id: 'stream-a',
      committed_offset: 2,
      frames_processed: 2,
      available_byte_credits: 524,
    });

    // Idempotent replay returns exact checkpoint without double-counting credits
    const cp1Replay = await adapter.PumpBackpressuredStream({
      host_id: 'stream-host',
      stream_id: 'stream-a',
      batch_offset: 0,
      frame_count: 2,
      batch_byte_size: 500,
      payload_digest_hex: digest1,
    });
    expect(cp1Replay).toEqual(cp1);

    // Conflicting batch at same offset fails
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'stream-host',
        stream_id: 'stream-a',
        batch_offset: 0,
        frame_count: 2,
        batch_byte_size: 500,
        payload_digest_hex: digest2,
      })
    ).rejects.toThrow(/E_PLAT_NODE_CHECKPOINT_FAILED/);

    // Batch 2 hits high_watermark_bytes exactly (500 + 524 = 1024), pausing stream via hysteresis
    const cp2 = await adapter.PumpBackpressuredStream({
      host_id: 'stream-host',
      stream_id: 'stream-a',
      batch_offset: 2,
      frame_count: 2,
      batch_byte_size: 524,
      payload_digest_hex: digest2,
    });
    expect(cp2).toEqual({
      stream_id: 'stream-a',
      committed_offset: 4,
      frames_processed: 4,
      available_byte_credits: 0,
    });

    // Partial release leaves 524 bytes > low_watermark_bytes (256), so hysteresis keeps stream paused
    const partialCredit = adapter.releaseStreamCredits('stream-host', 'stream-a', 500, 2);
    expect(partialCredit.backpressure_paused).toBe(true);
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'stream-host',
        stream_id: 'stream-a',
        batch_offset: 4,
        frame_count: 1,
        batch_byte_size: 100,
        payload_digest_hex: digest3,
      })
    ).rejects.toThrow(/E_PLAT_NODE_BACKPRESSURE_OVERFLOW/);

    // Draining below low_watermark_bytes (524 - 300 = 224 <= 256) clears backpressure
    const recoveredCredit = adapter.releaseStreamCredits('stream-host', 'stream-a', 300, 1);
    expect(recoveredCredit.backpressure_paused).toBe(false);
    expect(recoveredCredit.available_byte_credits).toBe(800);

    // Non-monotonic offset regression fails
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'stream-host',
        stream_id: 'stream-a',
        batch_offset: 1,
        frame_count: 1,
        batch_byte_size: 100,
        payload_digest_hex: digest3,
      })
    ).rejects.toThrow(/E_PLAT_NODE_CHECKPOINT_FAILED/);

    // Frame count limit check (currently 1 in flight, max 6 -> 6 frames overflows)
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'stream-host',
        stream_id: 'stream-a',
        batch_offset: 4,
        frame_count: 6,
        batch_byte_size: 100,
        payload_digest_hex: digest3,
      })
    ).rejects.toThrow(/E_PLAT_NODE_BACKPRESSURE_OVERFLOW/);

    // Valid batch 3 succeeds
    const cp3 = await adapter.PumpBackpressuredStream({
      host_id: 'stream-host',
      stream_id: 'stream-a',
      batch_offset: 4,
      frame_count: 2,
      batch_byte_size: 200,
      payload_digest_hex: digest3,
    });
    expect(cp3.committed_offset).toBe(6);
    expect(cp3.frames_processed).toBe(6);
    expect(cp3.available_byte_credits).toBe(600);
  });

  it('executes 4-phase graceful epoch draining, emits OC-EVT-PLAT-NODE-DRAINED, and handles SIGTERM', async () => {
    let clock = 10_000;
    const emitted: PlatformNodeWorkerDrainedEvent[] = [];
    const adapter = createNodeRuntimeAdapter({
      nowMs: () => clock,
      onEvent: (evt) => emitted.push(evt),
    });

    await adapter.StartNodeWorkerHost(
      makeHostConfig({ host_id: 'drain-host', epoch_id: 1, max_concurrency: 2 })
    );

    await adapter.PumpBackpressuredStream({
      host_id: 'drain-host',
      stream_id: 's1',
      batch_offset: 0,
      frame_count: 1,
      batch_byte_size: 128,
      payload_digest_hex: 'd'.repeat(64),
    });

    let resolveTask!: (value: string) => void;
    const taskPromise = adapter.executeWorkerTask('drain-host', () => {
      return new Promise<string>((res) => {
        resolveTask = res;
      });
    });

    // Concurrency limit check while task + another task are active
    const task2 = adapter.executeWorkerTask('drain-host', async () => 'done-2');
    await expect(
      adapter.executeWorkerTask('drain-host', () => 'overflow')
    ).rejects.toThrow(/E_PLAT_NODE_BACKPRESSURE_OVERFLOW/);
    await task2;

    const drainPromise = adapter.DrainNodeWorkerGracefully({
      host_id: 'drain-host',
      epoch_id: 1,
      drain_timeout_ms: 500,
      reason: 'S14_HOT_SWAP',
    });

    // While DRAINING, new leases/batches are rejected immediately
    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'drain-host',
        stream_id: 's1',
        batch_offset: 1,
        frame_count: 1,
        batch_byte_size: 64,
        payload_digest_hex: 'e'.repeat(64),
      })
    ).rejects.toThrow(/E_PLAT_NODE_EPOCH_CONFLICT/);

    clock += 25;
    resolveTask('done-1');
    expect(await taskPromise).toBe('done-1');

    const receipt = await drainPromise;
    expect(receipt).toEqual({
      host_id: 'drain-host',
      epoch_id: 1,
      status: 'QUIESCED',
      drained_tasks_count: 2, // 1 active task + 1 buffered batch
      elapsed_ms: 25,
    });

    expect(adapter.getDrainPhaseHistory('drain-host')).toEqual([
      'PHASE_1_PREPARE_SHADOW',
      'PHASE_2_DUAL_EPOCH_DRAIN',
      'PHASE_3_ATOMIC_CUTOVER',
      'PHASE_4_RETIRE_OLD',
    ]);
    expect(emitted).toHaveLength(1);
    expect(emitted[0].event_id).toBe('OC-EVT-PLAT-NODE-DRAINED');
    expect(emitted[0].emission_guarantee).toBe('at-least-once');
    expect(emitted[0].payload).toEqual(receipt);

    // Idempotent drain returns same receipt without emitting duplicate failure
    const reDrain = await adapter.DrainNodeWorkerGracefully({
      host_id: 'drain-host',
      epoch_id: 1,
      drain_timeout_ms: 500,
      reason: 'S14_HOT_SWAP',
    });
    expect(reDrain).toEqual(receipt);

    // After QUIESCED, booting epoch 2 succeeds and SIGTERM hook drains it
    await adapter.StartNodeWorkerHost(
      makeHostConfig({ host_id: 'drain-host', epoch_id: 2 })
    );
    const signalEmitter = new EventEmitter();
    let sigtermReceipt: unknown = null;
    const uninstall = adapter.installSigtermDrainHook('drain-host', {
      signalTarget: signalEmitter,
      drain_timeout_ms: 200,
      onDrained: (r) => {
        sigtermReceipt = r;
      },
    });
    signalEmitter.emit('SIGTERM');
    await new Promise((r) => setTimeout(r, 15));
    uninstall();
    expect(sigtermReceipt).toMatchObject({
      host_id: 'drain-host',
      epoch_id: 2,
      status: 'QUIESCED',
    });
  });

  it('fails closed on drain timeout with TIMED_OUT_FAIL_CLOSED and optional E_PLAT_NODE_DRAIN_TIMEOUT', async () => {
    const adapterReturnTimeout = createNodeRuntimeAdapter();
    await adapterReturnTimeout.StartNodeWorkerHost(
      makeHostConfig({ host_id: 'timeout-host', epoch_id: 1 })
    );

    let releaseHung!: () => void;
    const hung = adapterReturnTimeout.executeWorkerTask(
      'timeout-host',
      () => new Promise<void>((res) => { releaseHung = res; })
    );

    const receipt = await adapterReturnTimeout.DrainNodeWorkerGracefully({
      host_id: 'timeout-host',
      epoch_id: 1,
      drain_timeout_ms: 15,
      reason: 'SIGTERM',
    });
    expect(receipt.status).toBe('TIMED_OUT_FAIL_CLOSED');
    expect(adapterReturnTimeout.getDrainPhaseHistory('timeout-host')).toEqual([
      'PHASE_1_PREPARE_SHADOW',
      'PHASE_2_DUAL_EPOCH_DRAIN',
      'ROLLED_BACK',
    ]);
    releaseHung();
    await hung;

    // Precondition drain_timeout_ms <= 0 throws E_PLAT_NODE_DRAIN_TIMEOUT
    await expect(
      adapterReturnTimeout.DrainNodeWorkerGracefully({
        host_id: 'timeout-host',
        epoch_id: 1,
        drain_timeout_ms: 0,
        reason: 'INVALID',
      })
    ).rejects.toThrow(/E_PLAT_NODE_DRAIN_TIMEOUT/);

    // throwOnDrainTimeout: true throws E_PLAT_NODE_DRAIN_TIMEOUT on timeout
    const adapterThrowTimeout = createNodeRuntimeAdapter({ throwOnDrainTimeout: true });
    await adapterThrowTimeout.StartNodeWorkerHost(
      makeHostConfig({ host_id: 'throw-host', epoch_id: 1 })
    );
    let releaseHung2!: () => void;
    const hung2 = adapterThrowTimeout.executeWorkerTask(
      'throw-host',
      () => new Promise<void>((res) => { releaseHung2 = res; })
    );
    await expect(
      adapterThrowTimeout.DrainNodeWorkerGracefully({
        host_id: 'throw-host',
        epoch_id: 1,
        drain_timeout_ms: 15,
        reason: 'SIGTERM',
      })
    ).rejects.toThrow(/E_PLAT_NODE_DRAIN_TIMEOUT/);
    releaseHung2();
    await hung2;
  });

  it('enforces S01 VerifyCapability for OC-CAP-PLAT-NODE-* operations', async () => {
    const universe = createSecurityTestUniverse();
    const adapter = createNodeRuntimeAdapter({
      rootKeySet: universe.rootKeySet,
      revocationFrontier: universe.frontier,
      requireCapabilityVerification: true,
    });

    const hostChain = universe.makeAttenuatedChain(
      [NODE_RUNTIME_CAPABILITIES.HOST],
      ['S19'],
      ['/subsystems/s19']
    );
    const streamChain = universe.makeAttenuatedChain(
      [NODE_RUNTIME_CAPABILITIES.STREAM],
      ['S19'],
      ['/subsystems/s19']
    );
    const drainChain = universe.makeAttenuatedChain(
      [NODE_RUNTIME_CAPABILITIES.DRAIN],
      ['S19'],
      ['/subsystems/s19']
    );
    const wrongScopeChain = universe.makeAttenuatedChain(
      [NODE_RUNTIME_CAPABILITIES.HOST],
      ['S14'],
      ['/subsystems/s14']
    );

    const ctxBase = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS };

    // Missing token fails closed
    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig(), ctxBase)
    ).rejects.toThrow(/E_PLAT_NODE_UNAUTHORIZED_CAPABILITY/);

    // Wrong resource scope fails closed
    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig(), {
        ...ctxBase,
        cap_token_chain: wrongScopeChain,
      })
    ).rejects.toThrow(/E_PLAT_NODE_UNAUTHORIZED_CAPABILITY/);

    // Wrong action fails closed
    await expect(
      adapter.StartNodeWorkerHost(makeHostConfig(), {
        ...ctxBase,
        cap_token_chain: streamChain,
      })
    ).rejects.toThrow(/E_PLAT_NODE_UNAUTHORIZED_CAPABILITY/);

    // Valid attenuated tokens authorize each operation
    const handle = await adapter.StartNodeWorkerHost(makeHostConfig(), {
      ...ctxBase,
      cap_token_chain: hostChain,
    });
    expect(handle.status).toBe('ACTIVE');
    expect(adapter.getLastAuthorizedPrincipal(handle.host_id)?.id).toBe(
      universe.author.principal.id
    );

    const cp = await adapter.PumpBackpressuredStream(
      {
        host_id: handle.host_id,
        stream_id: 'auth-stream',
        batch_offset: 0,
        frame_count: 1,
        batch_byte_size: 128,
        payload_digest_hex: 'f'.repeat(64),
      },
      { ...ctxBase, cap_token_chain: streamChain }
    );
    expect(cp.committed_offset).toBe(1);

    // Expired token rejected
    const expiredDrainChain = universe.makeAttenuatedChain(
      [NODE_RUNTIME_CAPABILITIES.DRAIN],
      ['S19'],
      ['/subsystems/s19'],
      { notAfterTx: NOW_TX - 1, notAfterUtcMs: NOW_UTC_MS - 1 }
    );
    await expect(
      adapter.DrainNodeWorkerGracefully(
        {
          host_id: handle.host_id,
          epoch_id: 1,
          drain_timeout_ms: 100,
          reason: 'AUTH_TEST',
        },
        { ...ctxBase, cap_token_chain: expiredDrainChain }
      )
    ).rejects.toThrow(/E_PLAT_NODE_UNAUTHORIZED_CAPABILITY/);

    const drainReceipt = await adapter.DrainNodeWorkerGracefully(
      {
        host_id: handle.host_id,
        epoch_id: 1,
        drain_timeout_ms: 100,
        reason: 'AUTH_TEST',
      },
      { ...ctxBase, cap_token_chain: drainChain }
    );
    expect(drainReceipt.status).toBe('QUIESCED');
  });

  it('binds to S14 ExtensionRegistry and coordinates 4-phase epoch hot-swap and rollback', async () => {
    const universe = createSecurityTestUniverse();
    const registry = createExtensionRegistry();

    const s14RegisterChain = universe.makeAttenuatedChain(
      ['OC-CAP-EXT-REGISTER'],
      ['S14'],
      ['/subsystems/s14']
    );
    const s14ReadHotSwapChain = universe.makeAttenuatedChain(
      ['OC-CAP-EXT-READ', 'OC-CAP-EXT-HOTSWAP'],
      ['S14'],
      ['/subsystems/s14']
    );

    const extId = 'oc-ext-node-transport';
    const manifestV1 = universe.makeExtensionManifest(extId, '1.0.0');
    const bundleV1 = universe.makeProofBundle(manifestV1);

    const regReceipt = registry.RegisterExtension({
      manifest: manifestV1,
      proof_bundle: bundleV1,
      required_proof_kinds: [],
      trusted_verifiers: universe.trustedVerifiers,
      root_key_set: universe.rootKeySet,
      revocation_frontier: universe.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: s14RegisterChain,
    });
    expect(regReceipt.epoch_id).toBe(1);

    const s19HostChain = universe.makeAttenuatedChain(
      [
        NODE_RUNTIME_CAPABILITIES.HOST,
        NODE_RUNTIME_CAPABILITIES.STREAM,
        NODE_RUNTIME_CAPABILITIES.DRAIN,
        'OC-CAP-EXT-READ',
        'OC-CAP-EXT-HOTSWAP',
      ],
      ['S19', 'S14'],
      ['/subsystems/s19', '/subsystems/s14']
    );

    const adapter = createNodeRuntimeAdapter({
      extensionRegistry: registry,
      defaultExtensionFamily: 'OC-REG-PROTOCOL-TRANSPORT',
      rootKeySet: universe.rootKeySet,
      revocationFrontier: universe.frontier,
      s14CapTokenChain: s14ReadHotSwapChain,
    });

    const ctx = { txTime: String(NOW_TX), utcNowMs: NOW_UTC_MS, cap_token_chain: s19HostChain };

    // Booting with an unregistered extension fails with E_PLAT_NODE_WORKER_BOOT_FAILED
    await expect(
      adapter.StartNodeWorkerHost(
        makeHostConfig({
          host_id: 's14-host',
          epoch_id: 1,
          registered_extension_ids: ['non-existent-ext'],
        }),
        ctx
      )
    ).rejects.toThrow(/E_PLAT_NODE_WORKER_BOOT_FAILED/);

    // Valid S14-bound boot at epoch 1
    const h1 = await adapter.StartNodeWorkerHost(
      makeHostConfig({
        host_id: 's14-host',
        epoch_id: 1,
        registered_extension_ids: [extId],
      }),
      ctx
    );
    expect(h1.epoch_id).toBe(1);
    expect(h1.status).toBe('ACTIVE');

    // Prepare S14 v1.1.0 hot-swap (epoch 1 -> epoch 2)
    const manifestV2 = universe.makeExtensionManifest(extId, '1.1.0');
    const bundleV2 = universe.makeProofBundle(manifestV2);
    const admissionV2 = universe.makeAdmissionDecision(manifestV2, bundleV2);

    const swapStart = registry.BeginEpochHotSwap({
      swap_id: 'swap-node-01',
      family: 'OC-REG-PROTOCOL-TRANSPORT',
      extension_id: extId,
      candidate_manifest: manifestV2,
      admission_decision: admissionV2,
      proof_bundle: bundleV2,
      drain_timeout_ms: 1000,
      shadow_health_passed: true,
      trusted_verifiers: universe.trustedVerifiers,
      root_key_set: universe.rootKeySet,
      revocation_frontier: universe.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: s14ReadHotSwapChain,
    });
    expect(swapStart.phase).toBe('PHASE_1_PREPARE_SHADOW');
    expect(swapStart.new_epoch).toBe(2);

    const coord = await adapter.coordinateS14EpochHotSwap(
      {
        host_id: 's14-host',
        swap_id: 'swap-node-01',
        next_config: makeHostConfig({
          host_id: 's14-host',
          epoch_id: 2,
          registered_extension_ids: [extId],
        }),
        drain_timeout_ms: 500,
        reason: 'S14_HOT_SWAP',
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        root_key_set: universe.rootKeySet,
        revocation_frontier: universe.frontier,
        cap_token_chain: s14ReadHotSwapChain,
      },
      ctx
    );

    expect(coord.drain_receipt.status).toBe('QUIESCED');
    expect(coord.hot_swap_state.phase).toBe('PHASE_4_RETIRE_OLD');
    expect(coord.new_host_handle?.epoch_id).toBe(2);
    expect(coord.new_host_handle?.status).toBe('ACTIVE');

    // Verify S14 hot-swap rolls back atomically when worker drain times out
    const manifestV3 = universe.makeExtensionManifest(extId, '1.2.0');
    const bundleV3 = universe.makeProofBundle(manifestV3);
    const admissionV3 = universe.makeAdmissionDecision(manifestV3, bundleV3);
    registry.BeginEpochHotSwap({
      swap_id: 'swap-node-rollback',
      family: 'OC-REG-PROTOCOL-TRANSPORT',
      extension_id: extId,
      candidate_manifest: manifestV3,
      admission_decision: admissionV3,
      proof_bundle: bundleV3,
      drain_timeout_ms: 1000,
      shadow_health_passed: true,
      trusted_verifiers: universe.trustedVerifiers,
      root_key_set: universe.rootKeySet,
      revocation_frontier: universe.frontier,
      now_tx: NOW_TX,
      now_utc_ms: NOW_UTC_MS,
      cap_token_chain: s14ReadHotSwapChain,
    });

    let releaseHungTask!: () => void;
    const hungTask = adapter.executeWorkerTask(
      's14-host',
      () => new Promise<void>((res) => { releaseHungTask = res; })
    );

    const rollbackCoord = await adapter.coordinateS14EpochHotSwap(
      {
        host_id: 's14-host',
        swap_id: 'swap-node-rollback',
        next_config: makeHostConfig({
          host_id: 's14-host',
          epoch_id: 3,
          registered_extension_ids: [extId],
        }),
        drain_timeout_ms: 15,
        reason: 'S14_HOT_SWAP_TIMEOUT',
        now_tx: NOW_TX,
        now_utc_ms: NOW_UTC_MS,
        root_key_set: universe.rootKeySet,
        revocation_frontier: universe.frontier,
        cap_token_chain: s14ReadHotSwapChain,
      },
      ctx
    );
    expect(rollbackCoord.drain_receipt.status).toBe('TIMED_OUT_FAIL_CLOSED');
    expect(rollbackCoord.hot_swap_state.phase).toBe('ROLLED_BACK');
    expect(rollbackCoord.new_host_handle).toBeNull();
    releaseHungTask();
    await hungTask;
  });

  it('rolls back reserved stream credits when onStreamBatch handler rejects', async () => {
    let failNext = true;
    const adapter = createNodeRuntimeAdapter({
      onStreamBatch: async () => {
        if (failNext) {
          throw new Error('downstream sink error');
        }
      },
    });

    await adapter.StartNodeWorkerHost(
      makeHostConfig({
        host_id: 'handler-host',
        epoch_id: 1,
        backpressure_policy: makePolicy({ high_watermark_bytes: 512, max_frame_bytes: 512 }),
      })
    );

    await expect(
      adapter.PumpBackpressuredStream({
        host_id: 'handler-host',
        stream_id: 's-fail',
        batch_offset: 0,
        frame_count: 2,
        batch_byte_size: 256,
        payload_digest_hex: '1'.repeat(64),
      })
    ).rejects.toThrow(/E_PLAT_NODE_CHECKPOINT_FAILED/);

    // Credits and offset must remain untouched after rollback
    const snapAfterFail = adapter.getHostSnapshot('handler-host');
    expect(snapAfterFail?.in_flight_bytes).toBe(0);
    expect(snapAfterFail?.in_flight_frames).toBe(0);

    failNext = false;
    const cp = await adapter.PumpBackpressuredStream({
      host_id: 'handler-host',
      stream_id: 's-fail',
      batch_offset: 0,
      frame_count: 2,
      batch_byte_size: 256,
      payload_digest_hex: '1'.repeat(64),
    });
    expect(cp.committed_offset).toBe(2);
    expect(cp.available_byte_credits).toBe(256);
  });

  it('dispatches S07 OCAP wire frames through bounded worker host limits', async () => {
    const adapter = createNodeRuntimeAdapter();
    await adapter.StartNodeWorkerHost(
      makeHostConfig({
        host_id: 'ocap-host',
        epoch_id: 1,
        backpressure_policy: makePolicy({ max_frame_bytes: 4096 }),
      })
    );

    const frameBytes = encodeOcapFrame({
      protocol_family: OCAP_PROTOCOL_FAMILY,
      version: { major: 1, minor: 0, patch: 0 },
      frame_id: 'frame-001',
      operation: 'ExecuteQuery',
      payload: { route: '/home', codec: OCAP_CODEC_PROFILE },
      _preservedExtensions: { trace_hint: 'node-worker' },
    });

    const dispatched = adapter.dispatchOcapWireFrame('ocap-host', frameBytes);
    expect(dispatched.decoded.frame_id).toBe('frame-001');
    expect(dispatched.decoded._preservedExtensions).toEqual({ trace_hint: 'node-worker' });
    expect(dispatched.reencoded.byteLength).toBeGreaterThan(0);

    // Frame exceeding host max_frame_bytes fails with E_PLAT_NODE_BACKPRESSURE_OVERFLOW
    expect(() =>
      adapter.dispatchOcapWireFrame('ocap-host', frameBytes, 16)
    ).toThrow(/E_PLAT_NODE_BACKPRESSURE_OVERFLOW/);

    // Verify S07 identity helper is reachable without circularity
    const ocapId = createDefaultOcapServerIdentity();
    expect(ocapId.principal.principal_class).toBe('SYSTEM_KERNEL');
  });
});
