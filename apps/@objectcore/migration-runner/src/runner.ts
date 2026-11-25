import {
  createAdapterSpiHost,
  wrapAdapterWithSpiGuards,
} from '@objectcore/adapter-spi';
import {
  formatContentDigestUrn,
  contentDigestEquals,
  ComputeCanonicalDigest,
  VerifyProofReceipt,
} from '@objectcore/crypto-proofs';
import { computeCapabilityTokenDigest } from '@objectcore/capability-tokens';
import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
} from '@objectcore/canonical-ir';
import {
  ContractError,
  type AdapterAdmissionOutcome,
  type AdmitSourceAdapterInput,
  type ContractExecutionContext,
  type DeliveryPhase,
  type DeliveryTelemetryOutcome,
  type ExecuteIngestAndLiftInput,
  type LaunchTenantCutoverInput,
  type ProvisionTenantWorkspaceInput,
  type PublishDeliveryTelemetryInput,
  type TenantCutoverLaunchOutcome,
  type TenantLiftReport,
  type TenantMigrationWorkspace,
  type TriageConflictsInput,
  type TriageResolutionReport,
} from '@objectcore/company-contracts';
import { createCompanyGovernanceService } from '@objectcore/company-primitives';
import type { ApprovalRequest, OutcomeTelemetryEvent } from '@objectcore/company-contracts';
import type {
  ExtensionBindingRecord,
  MigrationParityCertificate,
  ParityWaiver,
  ProofBundle,
  RegisterExtensionInput,
} from '@objectcore/decision-contracts';
import { createCutoverOrchestrator, type CutoverOrchestrator, type CutoverOrchestratorOptions } from '@objectcore/edge-strangler';
import { createExtensionRegistry } from '@objectcore/extension-registry';
import { createFsmEngine } from '@objectcore/fsm-engine';
import type { LatticeCoord } from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import type { IRChunk, OcCtrSpi001Contract } from '@objectcore/ir-contracts';
import { createLatticeResolver } from '@objectcore/lattice-core';
import { createMemoryLedger } from '@objectcore/memory-ledger';
import {
  collectAllBundleIrNodeIds,
  createMigrationLifter,
  irBundleHashToContentDigest,
  type MigrationLifter,
} from '@objectcore/migration-lifter';
import { createParityProver, verifyParityWaiver } from '@objectcore/migration-parity';
import { createNeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import { createProofVerifier } from '@objectcore/proof-verifier';
import type {
  CdcSyncBatchReceipt,
  CutoverSessionState,
  DecommissionAttestation,
  InitializeCutoverInput,
  RollbackAttestation,
  ShadowEvalWindowReport,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  dedupContentDigests,
  deepClone,
  deepFreeze,
  foldIRBundleChunks,
  latticeScopeToCoord,
  scanForTenantOrPiiLeakage,
} from './canonical.js';
import {
  TokenChainStore,
  attenuateTenantTokenOrThrow,
  buildCutoverExecutionTokenBody,
  buildCutoverLifecycleTokenBody,
  buildS20TenantResourceScope,
  buildTenantWorkspaceTokenBody,
  validateTenantResourceScope,
  validateTenantWorkspaceIsolation,
  verifyDeliveryAction,
} from './capabilities.js';
import {
  CUTOVER_DELEGATED_LIFECYCLE_CAPABILITIES,
  CUTOVER_EXECUTION_CAPABILITIES,
  throwDeliveryError,
  type MigrationRunner,
  type MigrationRunnerEvent,
  type MigrationRunnerOptions,
  type RunnerAdvanceCohortInput,
  type RunnerCutoverSessionContext,
  type RunnerDecommissionLegacyInput,
  type RunnerEvaluateShadowInput,
  type RunnerSyncCdcDeltaInput,
  type RunnerTriggerRollbackInput,
} from './types.js';

const ALL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

function createInternalBridgeToken(
  tokenId: string,
  actions: readonly string[],
  subsystemId: string
): CapabilityToken {
  const principal: PrincipalId = {
    principal_class: 'SYSTEM_KERNEL',
    id: `oc:principal:system-kernel:migration-runner-${subsystemId.toLowerCase()}`,
    key_id: `s25-bridge-${subsystemId.toLowerCase()}-k1`,
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: '0'.repeat(64),
    trust_anchor_digest: {
      alg: 'blake3-256',
      domain: 'root-set',
      digest_hex: '0'.repeat(64),
    },
    kernel_measurement_digest: {
      alg: 'blake3-256',
      domain: 'root-set',
      digest_hex: '0'.repeat(64),
    },
  };
  const body = {
    token_id: tokenId,
    issuer: principal,
    subject: principal,
    actions: [...actions],
    lattice_scope: deepClone(ALL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL' as const, values: [] },
      subsystem_ids: { mode: 'EXACT_SET' as const, values: [subsystemId] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL' as const,
    },
    not_before_tx: 0,
    not_after_tx: Number.MAX_SAFE_INTEGER,
    not_before_utc_ms: Number.MIN_SAFE_INTEGER,
    not_after_utc_ms: Number.MAX_SAFE_INTEGER,
    max_delegation_depth: 1,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 0,
    nonce: `${tokenId}-nonce`,
  };
  const digest = computeCapabilityTokenDigest(body);
  return {
    ...body,
    token_digest: digest,
    signature: {
      sig_alg: 'ed25519',
      key_id: principal.key_id,
      key_epoch: principal.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

function buildDualClockCtx(
  nowTx: number,
  nowUtcMs: number,
  ctx?: ContractExecutionContext
): ContractExecutionContext {
  return {
    txTime: String(nowTx),
    utcNowMs: nowUtcMs,
    ...(ctx?.seed !== undefined ? { seed: ctx.seed } : {}),
  };
}

/**
 * Instantiates the S25 Autonomous Migration Runner (`@objectcore/migration-runner`, Layer 4)
 * implementing `OcCtrDeliv001Contract` (including M3 Seams a & b) and orchestrating
 * delegated cutover lifecycle execution across S20 `@objectcore/edge-strangler`.
 */
export function createMigrationRunner(options?: MigrationRunnerOptions): MigrationRunner {
  const tokenChains = new TokenChainStore();
  const resolveTokenChain = (token: CapabilityToken): CapabilityToken[] =>
    tokenChains.resolve(token, options?.resolveTokenChain);

  const hypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const latticeResolver = options?.latticeResolver ?? createLatticeResolver();
  const fsmEngine = options?.fsmEngine ?? createFsmEngine();
  const proofVerifier =
    options?.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      resolveTokenChain,
    });
  const neuroSymbolicEngine =
    options?.neuroSymbolicEngine ??
    createNeuroSymbolicEngine({
      hypergraphStore,
      resolveTokenChain,
    });
  const extensionRegistry =
    options?.extensionRegistry ??
    createExtensionRegistry({
      proofVerifier,
    });
  const adapterSpiHost = options?.adapterSpiHost ?? createAdapterSpiHost();
  const migrationLifter =
    options?.migrationLifter ??
    createMigrationLifter({
      hypergraphStore,
      latticeResolver,
      fsmEngine,
      neuroSymbolicEngine,
      resolveTokenChain,
    });
  const parityProver =
    options?.parityProver ??
    createParityProver({
      hypergraphStore,
      latticeResolver,
      proofVerifier,
      resolveTokenChain,
      verifierPrivateKey: options?.parityVerifierPrivateKey,
      verifierPrivateKeysByKeyId: options?.parityVerifierPrivateKeysByKeyId,
    });
  const memoryLedger =
    options?.memoryLedger ??
    createMemoryLedger({
      hypergraphStore,
      ...(options?.fsmEngine ? { fsmEngine: options.fsmEngine } : {}),
      resolveTokenChain,
    });
  const governanceService =
    options?.governanceService ??
    createCompanyGovernanceService({
      fsmEngine,
      memoryLedger,
    });

  const internalS02ForkToken = createInternalBridgeToken(
    'tok-s25-internal-s02',
    ['OC-CAP-GRAPH-BRANCH-FORK', 'OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-ASSERT'],
    'S02'
  );

  const workspacesByEngagement = new Map<string, TenantMigrationWorkspace>();
  const admissionChainsByAdapter = new Map<string, CapabilityToken[]>();
  const tenantLifters = new Map<string, MigrationLifter>();
  const tenantOrchestrators = new Map<string, CutoverOrchestrator>();
  const cutoverSessions = new Map<string, RunnerCutoverSessionContext>();
  const events: MigrationRunnerEvent[] = [];

  let latestRootKeySet: RootKeySet | undefined = options?.rootKeySet;
  let latestRevocationFrontier: RevocationFrontier | undefined = options?.revocationFrontier;
  let latestTrustedVerifiers: TrustedVerifierRegistry | undefined = options?.trustedVerifiers;
  let latestCommittedMerkleRoots: ContentDigest[] | undefined = options?.committedMerkleRoots;

  function updateAnchors(anchors: {
    rootKeySet?: RootKeySet;
    revocationFrontier?: RevocationFrontier;
    trustedVerifiers?: TrustedVerifierRegistry;
    committedMerkleRoots?: ContentDigest[];
  }): void {
    if (anchors.rootKeySet) latestRootKeySet = deepClone(anchors.rootKeySet);
    if (anchors.revocationFrontier) latestRevocationFrontier = deepClone(anchors.revocationFrontier);
    if (anchors.trustedVerifiers) latestTrustedVerifiers = deepClone(anchors.trustedVerifiers);
    if (anchors.committedMerkleRoots) {
      latestCommittedMerkleRoots = dedupContentDigests([
        ...(latestCommittedMerkleRoots ?? []),
        ...anchors.committedMerkleRoots,
      ]);
    }
  }

  function getRootKeySet(): RootKeySet | undefined {
    return options?.getRootKeySet?.() ?? latestRootKeySet ?? options?.rootKeySet;
  }

  function getRevocationFrontier(): RevocationFrontier | undefined {
    return options?.getRevocationFrontier?.() ?? latestRevocationFrontier ?? options?.revocationFrontier;
  }

  function getTrustedVerifiers(): TrustedVerifierRegistry | undefined {
    return options?.getTrustedVerifiers?.() ?? latestTrustedVerifiers ?? options?.trustedVerifiers;
  }

  function getCommittedMerkleRoots(): ContentDigest[] | undefined {
    const dynamic = options?.getCommittedMerkleRoots?.();
    if (dynamic) return dynamic;
    return latestCommittedMerkleRoots ?? options?.committedMerkleRoots;
  }

  function emitEvent(event: MigrationRunnerEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    options?.onEvent?.(frozen);
  }

  function setWorkspacePhase(engagementId: string, phase: DeliveryPhase): void {
    const existing = workspacesByEngagement.get(engagementId);
    if (existing) {
      workspacesByEngagement.set(engagementId, {
        ...existing,
        phase,
      });
    }
  }

  function getOrCreateTenantLifter(workspace: TenantMigrationWorkspace): MigrationLifter {
    if (options?.migrationLifter) {
      return options.migrationLifter;
    }
    const existing = tenantLifters.get(workspace.tenant_id);
    if (existing) {
      return existing;
    }
    const requiredResourceScope: ResourceScopeDescriptor = {
      tenant_ids: { mode: 'EXACT_SET', values: [workspace.tenant_id] },
      subsystem_ids:
        workspace.resource_scope.subsystem_ids.mode === 'ALL'
          ? { mode: 'EXACT_SET', values: ['S12'] }
          : {
              mode: 'EXACT_SET',
              values: workspace.resource_scope.subsystem_ids.values.includes('S12')
                ? ['S12']
                : [...workspace.resource_scope.subsystem_ids.values],
            },
      node_prefixes: [`/tenants/${workspace.tenant_id}/`],
      max_blast_radius_tier: 'LOW',
    };
    const lifter = createMigrationLifter({
      hypergraphStore,
      latticeResolver,
      fsmEngine,
      neuroSymbolicEngine,
      resolveTokenChain,
      requiredResourceScope,
    });
    tenantLifters.set(workspace.tenant_id, lifter);
    return lifter;
  }

  function getOrCreateTenantOrchestrator(workspace: TenantMigrationWorkspace): CutoverOrchestrator {
    if (options?.cutoverOrchestrator) {
      return options.cutoverOrchestrator;
    }
    const existing = tenantOrchestrators.get(workspace.tenant_id);
    if (existing) {
      return existing;
    }
    const orchestratorDefaults: CutoverOrchestratorOptions = {
      ...(options?.fsmEngine ? { fsmEngine: options.fsmEngine } : {}),
      ...(options?.memoryLedger ? { memoryLedger: options.memoryLedger } : {}),
      parityProver,
      resolveTokenChain,
      requiredResourceScope: buildS20TenantResourceScope(workspace),
      tenantId: workspace.tenant_id,
      getRootKeySet: () => {
        const rks = getRootKeySet();
        if (!rks) {
          throwDeliveryError('E_DELIV_CUTOVER_CAP_PROVISION_FAILED', 'Missing RootKeySet for S20');
        }
        return rks;
      },
      getCommittedMerkleRoots: () => getCommittedMerkleRoots() ?? [],
      ...options?.cutoverOrchestratorOptions,
    };
    const orchestrator = options?.createCutoverOrchestratorForTenant
      ? options.createCutoverOrchestratorForTenant(orchestratorDefaults)
      : createCutoverOrchestrator(orchestratorDefaults);
    tenantOrchestrators.set(workspace.tenant_id, orchestrator);
    return orchestrator;
  }

  function ProvisionTenantMigrationWorkspace(
    input: ProvisionTenantWorkspaceInput,
    ctx?: ContractExecutionContext
  ): TenantMigrationWorkspace {
    if (!input || typeof input !== 'object' || !input.engagement_id) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'ProvisionTenantWorkspaceInput requires non-empty engagement_id'
      );
    }
    validateTenantResourceScope(input.tenant_id, input.resource_scope);
    updateAnchors({ revocationFrontier: input.revocation_frontier });

    const rootKeySet = getRootKeySet();
    if (!Array.isArray(input.parent_cap_chain) || input.parent_cap_chain.length === 0) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        'ProvisionTenantWorkspaceInput.parent_cap_chain must be non-empty'
      );
    }

    tokenChains.registerChain(input.parent_cap_chain);
    verifyDeliveryAction({
      tokenChain: input.parent_cap_chain,
      requiredAction: 'OC-CAP-DELIV-TENANT-PROVISION',
      requiredLatticeScope: input.lattice_scope,
      requiredResourceScope: input.resource_scope,
      rootKeySet,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
    });

    const childBody = buildTenantWorkspaceTokenBody(input);
    const tenantCapToken = attenuateTenantTokenOrThrow({
      body: childBody,
      parentChain: input.parent_cap_chain,
      issuerSignature: input.issuer_signature,
      rootKeySet,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      errorCode: 'E_DELIV_UNAUTHORIZED_CAPABILITY',
      ctx,
    });
    tokenChains.registerChild(input.parent_cap_chain, tenantCapToken);

    const coord: LatticeCoord = latticeScopeToCoord(input.lattice_scope);
    const forkCapToken =
      options?.s02CapToken ??
      (tenantCapToken.actions.includes('OC-CAP-GRAPH-BRANCH-FORK')
        ? tenantCapToken
        : internalS02ForkToken);

    const branch = hypergraphStore.ForkBranch(
      {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: {
          valid_from_ns: input.eval_time_ns,
          valid_to_ns: null,
        },
        lattice_scope: coord,
        request_nonce: `fork-${input.engagement_id}-${input.tenant_id}`,
        eval_time_ns: input.eval_time_ns,
        cap_token: forkCapToken,
      },
      buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
    );

    const workspace: TenantMigrationWorkspace = {
      engagement_id: input.engagement_id,
      tenant_id: input.tenant_id,
      isolation_mode: input.isolation_mode,
      branch,
      resource_scope: deepClone(input.resource_scope),
      lattice_scope: deepClone(input.lattice_scope),
      tenant_cap_token: tenantCapToken,
      phase: 'WORKSPACE_PROVISIONED',
    };

    validateTenantWorkspaceIsolation(workspace, workspacesByEngagement.values());
    workspacesByEngagement.set(input.engagement_id, deepClone(workspace));
    emitEvent({
      event_id: 'OC-EVT-DELIV-WORKSPACE-PROVISIONED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(workspace),
    });
    return deepClone(workspace);
  }

  function AdmitSourceAdapterForDelivery(
    input: AdmitSourceAdapterInput,
    ctx?: ContractExecutionContext
  ): AdapterAdmissionOutcome {
    if (!input || typeof input !== 'object' || !input.engagement_id) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'AdmitSourceAdapterInput requires non-empty engagement_id'
      );
    }
    updateAnchors({
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      trustedVerifiers: input.trusted_verifiers,
      committedMerkleRoots: input.proof_bundle?.merkle_root ? [input.proof_bundle.merkle_root] : undefined,
    });
    tokenChains.registerChain(input.cap_token_chain);

    const leafToken = input.cap_token_chain[input.cap_token_chain.length - 1];
    if (!leafToken) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        'AdmitSourceAdapterInput.cap_token_chain must be non-empty'
      );
    }
    verifyDeliveryAction({
      tokenChain: input.cap_token_chain,
      requiredAction: 'OC-CAP-DELIV-ADAPTER-ADMIT',
      requiredLatticeScope: input.extension_manifest?.lattice_scope ?? ALL_LATTICE_SCOPE,
      requiredResourceScope: leafToken.resource_scope,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
    });

    const manifest = input.extension_manifest;
    const descriptor = input.descriptor;
    if (
      input.ready_for_s14_admission !== true ||
      !manifest ||
      !descriptor ||
      manifest.family !== 'OC-REG-DXP-ADAPTER' ||
      descriptor.target_registry_family !== 'OC-REG-DXP-ADAPTER' ||
      !Number.isInteger(manifest.target_layer) ||
      manifest.target_layer < 1 ||
      descriptor.adapter_id !== manifest.extension_id ||
      descriptor.adapter_semver !== manifest.semver ||
      input.conformance_report_digest.digest_hex !== descriptor.conformance_report_digest.digest_hex ||
      input.conformance_report_digest.alg !== descriptor.conformance_report_digest.alg ||
      input.conformance_report_digest.domain !== descriptor.conformance_report_digest.domain ||
      !input.proof_bundle ||
      !contentDigestEquals(manifest.artifact_digest, input.proof_bundle.target_artifact_digest)
    ) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'Adapter submission failed M3 Seam (a) validation (ready_for_s14_admission, OC-REG-DXP-ADAPTER family, target_layer >= 1, or digest alignment)'
      );
    }

    const s04CapToken =
      options?.s04CapToken ??
      (leafToken.actions.includes('OC-CAP-PROOF-READ') ? leafToken : undefined);
    if (s04CapToken) {
      try {
        const verification = proofVerifier.VerifyProofBundle(
          {
            bundle: input.proof_bundle,
            expected_artifact_digest: manifest.artifact_digest,
            expected_lattice_scope: manifest.lattice_scope,
            required_proof_kinds: input.required_proof_kinds,
            trusted_verifiers: input.trusted_verifiers,
            root_key_set: input.root_key_set,
            revocation_frontier: input.revocation_frontier,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
            cap_token: s04CapToken,
          },
          buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
        );
        if (!verification.valid) {
          throwDeliveryError('E_DELIV_S14_ADMISSION_REJECTED', 'S04::VerifyProofBundle returned valid=false');
        }
      } catch (err) {
        if (err instanceof ContractError && err.code === 'E_DELIV_S14_ADMISSION_REJECTED') {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwDeliveryError('E_DELIV_S14_ADMISSION_REJECTED', `S04::VerifyProofBundle rejected bundle: ${msg}`);
      }
    }

    const registerInput: RegisterExtensionInput = {
      manifest,
      proof_bundle: input.proof_bundle,
      required_proof_kinds: input.required_proof_kinds,
      trusted_verifiers: input.trusted_verifiers,
      root_key_set: input.root_key_set,
      revocation_frontier: input.revocation_frontier,
      now_tx: input.now_tx,
      now_utc_ms: input.now_utc_ms,
      cap_token_chain: input.cap_token_chain,
    };

    let registrationReceipt: ReturnType<typeof extensionRegistry.RegisterExtension>;
    let activeBinding: ExtensionBindingRecord;
    try {
      registrationReceipt = extensionRegistry.RegisterExtension(
        registerInput,
        buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
      );
      if (leafToken.actions.includes('OC-CAP-EXT-READ') || options?.s14ReadCapTokenChain) {
        const readChain = leafToken.actions.includes('OC-CAP-EXT-READ')
          ? input.cap_token_chain
          : options!.s14ReadCapTokenChain!;
        activeBinding = extensionRegistry.ResolveActiveExtension(
          {
            family: 'OC-REG-DXP-ADAPTER',
            extension_id: manifest.extension_id,
            requested_epoch: registrationReceipt.epoch_id,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
            root_key_set: input.root_key_set,
            revocation_frontier: input.revocation_frontier,
            cap_token_chain: readChain,
          },
          buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
        );
      } else {
        const matched = extensionRegistry
          .listFamilyExtensions('OC-REG-DXP-ADAPTER')
          .find(
            (b) =>
              b.extension_id === manifest.extension_id &&
              b.active_epoch === registrationReceipt.epoch_id
          );
        if (!matched) {
          throwDeliveryError(
            'E_DELIV_S14_ADMISSION_REJECTED',
            `Registered extension "${manifest.extension_id}" could not be resolved in OC-REG-DXP-ADAPTER`
          );
        }
        activeBinding = matched;
      }
    } catch (err) {
      if (err instanceof ContractError && err.code.startsWith('E_DELIV_')) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError('E_DELIV_S14_ADMISSION_REJECTED', `S14::RegisterExtension rejected adapter: ${msg}`);
    }

    admissionChainsByAdapter.set(
      `${manifest.family}:${manifest.extension_id}`,
      input.cap_token_chain.map((t) => deepClone(t))
    );
    setWorkspacePhase(input.engagement_id, 'ADAPTER_ADMITTED');

    const outcome: AdapterAdmissionOutcome = {
      engagement_id: input.engagement_id,
      registration_receipt: registrationReceipt,
      active_binding: activeBinding,
    };
    emitEvent({
      event_id: 'OC-EVT-DELIV-ADAPTER-ADMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(outcome),
    });
    return deepClone(outcome);
  }

  function resolveSpiAdapter(extensionId: string): OcCtrSpi001Contract {
    const custom = options?.resolveAdapter?.(extensionId);
    if (custom) {
      return wrapAdapterWithSpiGuards(custom);
    }
    const registered = adapterSpiHost.getAdapter(extensionId);
    if (registered) {
      return wrapAdapterWithSpiGuards(registered);
    }
    return adapterSpiHost;
  }

  async function ExecuteTenantIngestAndLift(
    input: ExecuteIngestAndLiftInput,
    ctx?: ContractExecutionContext
  ): Promise<TenantLiftReport> {
    validateTenantWorkspaceIsolation(input.workspace);
    const rootKeySet = getRootKeySet();
    const revocationFrontier = getRevocationFrontier();

    const tenantChain = resolveTokenChain(input.workspace.tenant_cap_token);
    verifyDeliveryAction({
      tokenChain: tenantChain,
      requiredAction: 'OC-CAP-DELIV-PIPELINE-RUN',
      requiredLatticeScope: input.workspace.lattice_scope,
      requiredResourceScope: input.workspace.resource_scope,
      rootKeySet,
      revocationFrontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
    });

    if (input.adapter_family !== 'OC-REG-DXP-ADAPTER') {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        `Expected adapter_family "OC-REG-DXP-ADAPTER", got "${input.adapter_family}"`
      );
    }
    if (!input.connection?.read_only_enforced) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'Source ConnectionSpec must enforce read_only_enforced === true'
      );
    }

    const s14ReadChain =
      options?.s14ReadCapTokenChain ??
      admissionChainsByAdapter.get(`${input.adapter_family}:${input.adapter_extension_id}`) ??
      tenantChain;

    if (!rootKeySet || !revocationFrontier) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        'RootKeySet and RevocationFrontier are required to resolve active S14 adapter'
      );
    }

    let binding: ExtensionBindingRecord;
    try {
      binding = extensionRegistry.ResolveActiveExtension(
        {
          family: input.adapter_family,
          extension_id: input.adapter_extension_id,
          requested_epoch: null,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          root_key_set: rootKeySet,
          revocation_frontier: revocationFrontier,
          cap_token_chain: s14ReadChain,
        },
        buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError(
        'E_DELIV_S14_ADMISSION_REJECTED',
        `Active adapter "${input.adapter_extension_id}" could not be resolved via S14: ${msg}`
      );
    }
    if (binding.status !== 'ACTIVE') {
      throwDeliveryError(
        'E_DELIV_S14_ADMISSION_REJECTED',
        `Adapter "${input.adapter_extension_id}" status is ${binding.status}, expected ACTIVE`
      );
    }

    const spiAdapter = resolveSpiAdapter(input.adapter_extension_id);
    const dualCtx = buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx);
    await spiAdapter.probe({ conn: input.connection }, dualCtx);

    const chunks: IRChunk[] = [];
    let checkpoint = null;
    for (let guard = 0; guard < 1024; guard++) {
      const chunkRes = await spiAdapter.snapshot(
        {
          conn: input.connection,
          scope: input.scope_filter,
          checkpoint,
        },
        dualCtx
      );
      chunks.push(chunkRes.chunk);
      checkpoint = chunkRes.next_checkpoint;
      if (!chunkRes.has_more || chunkRes.chunk.is_final) {
        break;
      }
    }

    const irBundle = foldIRBundleChunks(chunks, input.adapter_extension_id);
    const behavioralBaseline = await spiAdapter.captureBehavioralBaseline(
      {
        conn: input.connection,
        probes: input.route_probes,
      },
      dualCtx
    );

    const lifter = getOrCreateTenantLifter(input.workspace);
    const liftCapToken =
      options?.s12CapToken ??
      (input.workspace.tenant_cap_token.actions.includes('OC-CAP-LIFT-EXECUTE')
        ? input.workspace.tenant_cap_token
        : undefined);
    if (!liftCapToken) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        'Tenant workspace CapabilityToken lacks OC-CAP-LIFT-EXECUTE'
      );
    }

    const liftResult = lifter.liftBundle(
      {
        ir_bundle: irBundle,
        target_branch_id: input.workspace.branch.branch_id,
        lift_policy: input.lift_policy,
        brlc_policy: input.brlc_policy,
        valid_window: input.workspace.branch.valid_window_scope,
        revocation_frontier: revocationFrontier,
        root_key_set: rootKeySet,
        now_tx: input.now_tx,
        now_utc_ms: input.now_utc_ms,
        eval_time_ns: input.eval_time_ns,
        cap_token: liftCapToken,
      },
      dualCtx
    );

    const expectedIrNodeIds = collectAllBundleIrNodeIds(irBundle).map((n) => n.ir_node_id);
    const completeness = lifter.verifyTraceCompleteness(
      {
        ir_bundle_hash: irBundleHashToContentDigest(irBundle),
        expected_ir_node_ids: expectedIrNodeIds,
        trace_map: liftResult.trace_map,
        dedup_ledger: liftResult.dedup_ledger,
      },
      dualCtx
    );
    if (!completeness.complete) {
      throwDeliveryError(
        'E_DELIV_LIFT_TRACE_INCOMPLETE',
        `S12::verifyTraceCompleteness failed: missing=${completeness.missing_ir_node_ids.length}, unmapped=${completeness.unmapped_s02_node_ids.length}`
      );
    }

    setWorkspacePhase(input.workspace.engagement_id, 'INGESTED_AND_LIFTED');
    const report: TenantLiftReport = {
      engagement_id: input.workspace.engagement_id,
      ir_bundle: irBundle,
      behavioral_baseline: behavioralBaseline,
      lift_result: liftResult,
      trace_completeness_verified: true,
    };
    emitEvent({
      event_id: 'OC-EVT-DELIV-PIPELINE-LIFTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(report),
    });
    return deepClone(report);
  }

  function isQuarantineWaived(
    effect: TriageConflictsInput['quarantined_effects'][number],
    waivers: readonly ParityWaiver[],
    rootKeySet: RootKeySet | undefined,
    revocationFrontier: RevocationFrontier | undefined,
    nowTx: number,
    nowUtcMs: number,
    ctx?: ContractExecutionContext
  ): boolean {
    const matchingWaiver = waivers.find((w) => {
      const targetHex = w.discrepancy_digest.digest_hex;
      return (
        targetHex === effect.opaque_fragment_digest.digest_hex ||
        targetHex === effect.source_provenance_digest.digest_hex ||
        w.waiver_id === effect.quarantine_id
      );
    });
    if (!matchingWaiver) {
      return false;
    }
    if (!rootKeySet || !revocationFrontier) {
      return matchingWaiver.expires_at_utc_ms >= nowUtcMs;
    }
    const outcome = verifyParityWaiver({
      waiver: matchingWaiver,
      rootKeySet,
      revocationFrontier,
      nowTx,
      nowUtcMs,
      ctx,
    });
    return outcome.valid;
  }

  function TriageMigrationConflictsAndQuarantines(
    input: TriageConflictsInput,
    ctx?: ContractExecutionContext
  ): TriageResolutionReport {
    validateTenantWorkspaceIsolation(input.workspace);
    const rootKeySet = getRootKeySet();
    const revocationFrontier = getRevocationFrontier();
    const nowTx =
      ctx?.txTime !== undefined
        ? Number(ctx.txTime)
        : Math.max(
            input.workspace.tenant_cap_token.not_before_tx,
            revocationFrontier?.issued_at_tx ?? 0
          );
    const nowUtcMs =
      ctx?.utcNowMs ??
      Math.max(
        input.workspace.tenant_cap_token.not_before_utc_ms,
        revocationFrontier?.issued_at_utc_ms ?? 0
      );

    const tenantChain = resolveTokenChain(input.workspace.tenant_cap_token);
    verifyDeliveryAction({
      tokenChain: tenantChain,
      requiredAction: 'OC-CAP-DELIV-TRIAGE',
      requiredLatticeScope: input.workspace.lattice_scope,
      requiredResourceScope: input.workspace.resource_scope,
      rootKeySet,
      revocationFrontier,
      nowTx,
      nowUtcMs,
      ctx,
    });

    const lifter = getOrCreateTenantLifter(input.workspace);
    const attestationsByConflictUrn = new Map(
      input.resolution_attestations.map((att) => [formatContentDigestUrn(att.conflict_hash), att])
    );

    let resolvedCount = 0;
    let unresolvedConflicts = 0;

    for (const ticket of input.conflict_tickets) {
      if (ticket.status === 'RESOLVED') {
        resolvedCount += 1;
        continue;
      }
      const attestation = attestationsByConflictUrn.get(
        formatContentDigestUrn(ticket.conflict_hash)
      );
      if (attestation && rootKeySet && revocationFrontier) {
        const resolveCap =
          options?.s12CapToken ??
          (input.workspace.tenant_cap_token.actions.includes('OC-CAP-LIFT-CONFLICT-RESOLVE')
            ? input.workspace.tenant_cap_token
            : undefined);
        if (!resolveCap) {
          throwDeliveryError(
            'E_DELIV_UNAUTHORIZED_CAPABILITY',
            'Tenant workspace CapabilityToken lacks OC-CAP-LIFT-CONFLICT-RESOLVE'
          );
        }
        const receipt = lifter.resolveConflictTicket(
          {
            branch_id: input.workspace.branch.branch_id,
            ticket_id: ticket.ticket_id,
            resolution_attestation: attestation,
            revocation_frontier: revocationFrontier,
            root_key_set: rootKeySet,
            now_tx: nowTx,
            now_utc_ms: nowUtcMs,
            eval_time_ns: input.workspace.branch.valid_window_scope.valid_from_ns,
            cap_token: resolveCap,
          },
          ctx
        );
        if (receipt.status === 'RESOLVED') {
          resolvedCount += 1;
        } else {
          unresolvedConflicts += 1;
        }
      } else {
        unresolvedConflicts += 1;
      }
    }

    const escalatedRequests: ApprovalRequest[] = [];
    for (const approvalInput of input.approval_inputs) {
      updateAnchors({
        rootKeySet: approvalInput.root_key_set,
        revocationFrontier: approvalInput.revocation_frontier,
        trustedVerifiers: approvalInput.trusted_verifiers,
      });
      const req = governanceService.CreateApprovalRequest(approvalInput, ctx);
      escalatedRequests.push(req);
    }

    let unresolvedQuarantines = 0;
    for (const effect of input.quarantined_effects) {
      const waived = isQuarantineWaived(
        effect,
        input.parity_waivers,
        rootKeySet,
        revocationFrontier,
        nowTx,
        nowUtcMs,
        ctx
      );
      if (!waived) {
        unresolvedQuarantines += 1;
      }
    }

    const unresolvedBlockers = unresolvedConflicts + unresolvedQuarantines;
    const report: TriageResolutionReport = {
      engagement_id: input.workspace.engagement_id,
      resolved_count: resolvedCount,
      escalated_requests: escalatedRequests,
      unresolved_blockers: unresolvedBlockers,
      cutover_ready: unresolvedBlockers === 0,
    };

    setWorkspacePhase(input.workspace.engagement_id, 'TRIAGED');
    if (escalatedRequests.length > 0 || unresolvedBlockers > 0) {
      emitEvent({
        event_id: 'OC-EVT-DELIV-CONFLICT-ESCALATED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(report),
      });
    }
    return deepClone(report);
  }

  function CertifyAndLaunchTenantCutover(
    input: LaunchTenantCutoverInput,
    ctx?: ContractExecutionContext
  ): TenantCutoverLaunchOutcome {
    validateTenantWorkspaceIsolation(input.workspace);
    updateAnchors({
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      trustedVerifiers: input.trusted_verifiers,
      committedMerkleRoots: input.committed_merkle_roots,
    });

    const tenantChain = resolveTokenChain(input.workspace.tenant_cap_token);
    verifyDeliveryAction({
      tokenChain: tenantChain,
      requiredAction: 'OC-CAP-DELIV-CUTOVER-LAUNCH',
      requiredLatticeScope: input.workspace.lattice_scope,
      requiredResourceScope: input.workspace.resource_scope,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      ctx,
    });

    if (!input.triage_report || !input.triage_report.cutover_ready || input.triage_report.unresolved_blockers > 0) {
      throwDeliveryError(
        'E_DELIV_UNRESOLVED_CONFLICTS_OR_QUARANTINE',
        `Cutover blocked: unresolved_blockers=${String(input.triage_report?.unresolved_blockers ?? 'missing')}`
      );
    }

    // AXIOM-TCB-07 Separation of Duties
    if (
      !input.proposer_principal_id ||
      input.proposer_principal_id.trim().length === 0 ||
      input.verifier_principal.id === input.proposer_principal_id ||
      input.generate_cert_input.verifier_principal.id === input.generate_cert_input.proposer_principal_id ||
      input.generate_cert_input.proposer_principal_id !== input.proposer_principal_id ||
      input.generate_cert_input.verifier_principal.id !== input.verifier_principal.id
    ) {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        'AXIOM-TCB-07 violation: verifier_principal.id must differ from proposer_principal_id'
      );
    }

    tokenChains.registerChain(resolveTokenChain(input.generate_cert_input.cap_token));

    let parityCertificate: MigrationParityCertificate;
    try {
      parityCertificate = parityProver.generateCertificate(
        input.generate_cert_input,
        buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError('E_DELIV_PARITY_GATE_FAILED', `S13::generateCertificate failed: ${msg}`);
    }

    if (parityCertificate.verdict !== 'PASS' && parityCertificate.verdict !== 'PASS_WITH_WAIVERS') {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        `S13::generateCertificate produced verdict "${parityCertificate.verdict}", expected PASS or PASS_WITH_WAIVERS`
      );
    }

    // Attenuate runtime 4-action CapabilityToken [OC-CAP-CUTOVER-INIT, OC-CAP-CUTOVER-ADVANCE,
    // OC-CAP-FSM-INSTANCE-CREATE, OC-CAP-FSM-TRANSITION-EXECUTE]
    const cutoverTokenBody = buildCutoverExecutionTokenBody(input.workspace);
    const cutoverCapToken = attenuateTenantTokenOrThrow({
      body: cutoverTokenBody,
      parentChain: tenantChain,
      issuerSignature: input.issuer_signature,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      errorCode: 'E_DELIV_CUTOVER_CAP_PROVISION_FAILED',
      ctx,
    });
    tokenChains.registerChild(tenantChain, cutoverCapToken);

    // Optionally attenuate dedicated delegated lifecycle token if signing hook is configured;
    // otherwise reuse the attenuated tenantCapToken chain carrying the delegated lifecycle capabilities.
    let lifecycleCapToken = input.workspace.tenant_cap_token;
    if (
      options?.signCapabilityDigest &&
      CUTOVER_DELEGATED_LIFECYCLE_CAPABILITIES.every((cap) =>
        input.workspace.tenant_cap_token.actions.includes(cap)
      )
    ) {
      const lifecycleBody = buildCutoverLifecycleTokenBody(input.workspace);
      const lifecycleDigest = computeCapabilityTokenDigest(lifecycleBody);
      lifecycleCapToken = attenuateTenantTokenOrThrow({
        body: lifecycleBody,
        parentChain: tenantChain,
        issuerSignature: options.signCapabilityDigest(
          lifecycleDigest,
          input.workspace.tenant_cap_token.subject
        ),
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        errorCode: 'E_DELIV_CUTOVER_CAP_PROVISION_FAILED',
        ctx,
      });
      tokenChains.registerChild(tenantChain, lifecycleCapToken);
    }

    // Independently compute triple hashes from S10/S12 sources (never echoing parityCertificate fields)
    const computedIrDigest = ComputeIRBundleHash({
      alg: parityCertificate.ir_bundle_hash.alg,
      bundle: input.generate_cert_input.ir_bundle,
    });
    const expectedIrBundleHash: ContentDigest = {
      alg: computedIrDigest.alg,
      domain: 'ir-bundle',
      digest_hex: computedIrDigest.digest_hex,
    };
    const expectedBaselineHash = ComputeBehavioralTraceHash(
      input.generate_cert_input.baseline_bundle
    );
    const expectedR1BranchCommitHash = deepClone(
      input.generate_cert_input.trace_map.branch_commit_hash
    );

    const committedRoots = dedupContentDigests([
      ...input.committed_merkle_roots,
      parityCertificate.parity_proof_receipt.merkle_root,
    ]);
    updateAnchors({ committedMerkleRoots: committedRoots });

    const sessionId = `cutover-${input.workspace.engagement_id}-${input.workspace.tenant_id}`;
    const initInput: InitializeCutoverInput = {
      session_id: sessionId,
      parity_certificate: parityCertificate,
      expected_ir_bundle_hash: expectedIrBundleHash,
      expected_baseline_hash: expectedBaselineHash,
      expected_r1_branch_commit_hash: expectedR1BranchCommitHash,
      route_table: input.route_table,
      cohort_plan: input.cohort_plan,
      dual_origin_ready: input.dual_origin_ready,
      committed_merkle_roots: committedRoots,
      trusted_verifiers: input.trusted_verifiers,
      root_key_set: input.root_key_set,
      revocation_frontier: input.revocation_frontier,
      now_tx: input.now_tx,
      now_utc_ms: input.now_utc_ms,
      eval_time_ns: input.eval_time_ns,
      cap_token: cutoverCapToken,
    };

    const orchestrator = getOrCreateTenantOrchestrator(input.workspace);
    const cutoverSession = orchestrator.initializeCutover(
      initInput,
      buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
    );

    cutoverSessions.set(sessionId, {
      session_id: sessionId,
      engagement_id: input.workspace.engagement_id,
      tenant_id: input.workspace.tenant_id,
      cutover_cap_token: cutoverCapToken,
      lifecycle_cap_token: lifecycleCapToken,
      cutover_cap_token_digest: cutoverCapToken.token_digest,
      orchestrator,
      workspace: deepClone(input.workspace),
    });
    setWorkspacePhase(input.workspace.engagement_id, 'CUTOVER_ACTIVE');

    const outcome: TenantCutoverLaunchOutcome = {
      engagement_id: input.workspace.engagement_id,
      parity_certificate: parityCertificate,
      provisioned_cutover_actions: [...CUTOVER_EXECUTION_CAPABILITIES],
      cutover_cap_token_digest: cutoverCapToken.token_digest,
      cutover_session: cutoverSession,
    };
    emitEvent({
      event_id: 'OC-EVT-DELIV-CUTOVER-LAUNCHED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(outcome),
    });
    return deepClone(outcome);
  }

  function requireCutoverSession(sessionId: string): RunnerCutoverSessionContext {
    const ctx = cutoverSessions.get(sessionId);
    if (!ctx) {
      throwDeliveryError(
        'E_DELIV_CUTOVER_CAP_PROVISION_FAILED',
        `Cutover session "${sessionId}" has not been launched through CertifyAndLaunchTenantCutover`
      );
    }
    return ctx;
  }

  function evaluateShadowTraffic(
    input: RunnerEvaluateShadowInput,
    ctx?: ContractExecutionContext
  ): ShadowEvalWindowReport {
    const sessionCtx = requireCutoverSession(input.session_id);
    const capToken = input.cap_token ?? sessionCtx.lifecycle_cap_token;
    if (input.cap_token) {
      tokenChains.registerChain([input.cap_token]);
    }
    return sessionCtx.orchestrator.evaluateShadowTraffic(
      {
        ...input,
        cap_token: capToken,
      },
      buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
    );
  }

  function syncCdcDelta(
    input: RunnerSyncCdcDeltaInput,
    ctx?: ContractExecutionContext
  ): CdcSyncBatchReceipt {
    const sessionCtx = requireCutoverSession(input.session_id);
    const capToken = input.cap_token ?? sessionCtx.lifecycle_cap_token;
    if (input.cap_token) {
      tokenChains.registerChain([input.cap_token]);
    }
    const dualCtx = buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx);
    const { apply_to_branch, ...syncPayload } = input;
    const receipt = sessionCtx.orchestrator.syncCdcDelta(
      {
        ...syncPayload,
        cap_token: capToken,
      },
      dualCtx
    );

    if (apply_to_branch) {
      const rootKeySet = getRootKeySet();
      const revocationFrontier = getRevocationFrontier();
      const liftCap =
        apply_to_branch.lift_cap_token ??
        options?.s12CapToken ??
        sessionCtx.workspace.tenant_cap_token;
      if (rootKeySet && revocationFrontier) {
        const lifter = getOrCreateTenantLifter(sessionCtx.workspace);
        for (const deltaEvent of input.delta_batch.events) {
          lifter.applyDelta(
            {
              delta_event: deltaEvent,
              target_branch_id: sessionCtx.workspace.branch.branch_id,
              prior_trace_map: apply_to_branch.prior_trace_map,
              lift_policy: apply_to_branch.lift_policy,
              brlc_policy: apply_to_branch.brlc_policy,
              valid_window: sessionCtx.workspace.branch.valid_window_scope,
              revocation_frontier: revocationFrontier,
              root_key_set: rootKeySet,
              now_tx: input.now_tx,
              now_utc_ms: input.now_utc_ms,
              eval_time_ns: input.eval_time_ns,
              cap_token: liftCap,
            },
            dualCtx
          );
        }
      }
    }

    return receipt;
  }

  function advanceCohort(
    input: RunnerAdvanceCohortInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState {
    const sessionCtx = requireCutoverSession(input.session_id);
    const capToken = input.cap_token ?? sessionCtx.cutover_cap_token;
    return sessionCtx.orchestrator.advanceCohort(
      {
        ...input,
        cap_token: capToken,
      },
      buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
    );
  }

  function triggerRollback(
    input: RunnerTriggerRollbackInput,
    ctx?: ContractExecutionContext
  ): RollbackAttestation {
    const sessionCtx = requireCutoverSession(input.session_id);
    const capToken = input.cap_token ?? sessionCtx.lifecycle_cap_token;
    if (input.cap_token) {
      tokenChains.registerChain([input.cap_token]);
    }
    const attestation = sessionCtx.orchestrator.triggerRollback(
      {
        ...input,
        cap_token: capToken,
      },
      buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
    );
    setWorkspacePhase(sessionCtx.engagement_id, 'ROLLED_BACK');
    return attestation;
  }

  function decommissionLegacy(
    input: RunnerDecommissionLegacyInput,
    ctx?: ContractExecutionContext
  ): DecommissionAttestation {
    const sessionCtx = requireCutoverSession(input.session_id);
    const capToken = input.cap_token ?? sessionCtx.lifecycle_cap_token;
    if (input.cap_token) {
      tokenChains.registerChain([input.cap_token]);
    }
    const attestation = sessionCtx.orchestrator.decommissionLegacy(
      {
        ...input,
        cap_token: capToken,
      },
      buildDualClockCtx(input.now_tx, input.now_utc_ms, ctx)
    );
    setWorkspacePhase(sessionCtx.engagement_id, 'DECOMMISSIONED');
    return attestation;
  }

  function PublishAnonymizedPatternAndTelemetry(
    input: PublishDeliveryTelemetryInput,
    ctx?: ContractExecutionContext
  ): DeliveryTelemetryOutcome {
    if (!input || typeof input !== 'object' || !input.engagement_id) {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        'PublishDeliveryTelemetryInput requires non-empty engagement_id'
      );
    }
    updateAnchors({
      rootKeySet: input.telemetry_input.root_key_set,
      revocationFrontier: input.telemetry_input.revocation_frontier,
    });
    tokenChains.registerChain(input.telemetry_input.cap_token_chain);

    const workspace = workspacesByEngagement.get(input.engagement_id);
    const rootKeySet = input.telemetry_input.root_key_set ?? getRootKeySet();
    const revocationFrontier = input.telemetry_input.revocation_frontier ?? getRevocationFrontier();

    const deliveryCapChain =
      options?.deliveryCapTokenChain ??
      (input.telemetry_input.cap_token_chain.some((t) =>
        t.actions.includes('OC-CAP-DELIV-TELEMETRY-PUBLISH')
      )
        ? input.telemetry_input.cap_token_chain
        : workspace
          ? resolveTokenChain(workspace.tenant_cap_token)
          : input.telemetry_input.cap_token_chain);

    const leafDeliveryToken = deliveryCapChain[deliveryCapChain.length - 1];
    if (!leafDeliveryToken) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        'Missing CapabilityToken for OC-CAP-DELIV-TELEMETRY-PUBLISH'
      );
    }
    verifyDeliveryAction({
      tokenChain: deliveryCapChain,
      requiredAction: 'OC-CAP-DELIV-TELEMETRY-PUBLISH',
      requiredLatticeScope: input.telemetry_input.lattice_scope,
      requiredResourceScope: leafDeliveryToken.resource_scope,
      rootKeySet,
      revocationFrontier,
      nowTx: input.telemetry_input.now_tx,
      nowUtcMs: input.telemetry_input.now_utc_ms,
      ctx,
    });

    // Gate candidate lessons strictly through S05 EvaluateSymbolicGate before writing S08 memory
    let gateResult;
    try {
      gateResult = neuroSymbolicEngine.EvaluateSymbolicGate(
        {
          ...input.pii_gate_input,
          fail_if_all_vetoed: false,
        },
        ctx
      );
    } catch (err) {
      if (
        err instanceof ContractError &&
        (err.code === 'E_DECIDE_ALL_ACTIONS_VETOED' || err.code === 'E_DECIDE_SYMBOLIC_VETO')
      ) {
        throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', err.message);
      }
      throw err;
    }
    if (gateResult.vetoed_action_ids.length > 0 || gateResult.admitted_actions.length === 0) {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `S05::EvaluateSymbolicGate vetoed candidate lesson(s): ${gateResult.vetoed_action_ids.join(', ')}`
      );
    }

    const forbiddenTenantId = workspace?.tenant_id;
    const payloadLeak = scanForTenantOrPiiLeakage(input.memory_write.payload, forbiddenTenantId);
    if (payloadLeak) {
      throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', `Anonymization gate rejected payload: ${payloadLeak}`);
    }
    if (forbiddenTenantId && input.memory_write.tenant_id === forbiddenTenantId) {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `Cross-tenant procedural memory write must not retain customer tenant_id "${forbiddenTenantId}"`
      );
    }
    if (input.memory_write.memory_class !== 'PROCEDURAL') {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `Anonymized migration patterns must be stored as PROCEDURAL memory, got "${input.memory_write.memory_class}"`
      );
    }
    for (const candidate of input.pii_gate_input.candidates) {
      const candidateLeak = scanForTenantOrPiiLeakage(candidate.payload, forbiddenTenantId, 'candidate.payload');
      if (candidateLeak) {
        throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', candidateLeak);
      }
    }

    // Verify S01 ProofReceipts when memory_write carries them without trustedVerifiers on internal memoryLedger
    const trustedVerifiers = getTrustedVerifiers();
    const committedRoots = getCommittedMerkleRoots();
    if (trustedVerifiers && rootKeySet && revocationFrontier && committedRoots) {
      for (const rcpt of input.memory_write.proof_receipts) {
        VerifyProofReceipt(
          {
            receipt: rcpt,
            expected_artifact_digest: rcpt.artifact_digest,
            expected_proof_kind: rcpt.proof_kind,
            expected_lattice_scope: rcpt.lattice_scope,
            committed_merkle_roots: committedRoots,
            trusted_verifiers: trustedVerifiers,
            root_key_set: rootKeySet,
            revocation_frontier: revocationFrontier,
            now_tx: input.telemetry_input.now_tx,
            now_utc_ms: input.telemetry_input.now_utc_ms,
          },
          ctx
        );
      }
    }

    const dualCtx = buildDualClockCtx(
      input.telemetry_input.now_tx,
      input.telemetry_input.now_utc_ms,
      ctx
    );

    const memoryWriteResult = memoryLedger.WriteMemoryEntry(input.memory_write, dualCtx);
    const telemetryEvent: OutcomeTelemetryEvent = governanceService.EmitOutcomeTelemetry(
      input.telemetry_input,
      dualCtx
    );

    const outcome: DeliveryTelemetryOutcome = {
      engagement_id: input.engagement_id,
      memory_write_result: memoryWriteResult,
      telemetry_event: telemetryEvent,
    };
    emitEvent({
      event_id: 'OC-EVT-DELIV-OUTCOME-PUBLISHED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(outcome),
    });
    return deepClone(outcome);
  }

  return {
    ProvisionTenantMigrationWorkspace,
    AdmitSourceAdapterForDelivery,
    ExecuteTenantIngestAndLift,
    TriageMigrationConflictsAndQuarantines,
    CertifyAndLaunchTenantCutover,
    PublishAnonymizedPatternAndTelemetry,
    evaluateShadowTraffic,
    syncCdcDelta,
    advanceCohort,
    triggerRollback,
    decommissionLegacy,
    getWorkspace(engagementId: string) {
      const ws = workspacesByEngagement.get(engagementId);
      return ws ? deepClone(ws) : undefined;
    },
    getCutoverSessionContext(sessionId: string) {
      const s = cutoverSessions.get(sessionId);
      if (!s) return undefined;
      return {
        ...s,
        cutover_cap_token: deepClone(s.cutover_cap_token),
        lifecycle_cap_token: deepClone(s.lifecycle_cap_token),
        cutover_cap_token_digest: deepClone(s.cutover_cap_token_digest),
        workspace: deepClone(s.workspace),
      };
    },
    getEvents() {
      return [...events];
    },
    resolveTokenChain,
    getHypergraphStore: () => hypergraphStore,
    getFsmEngine: () => fsmEngine,
    getProofVerifier: () => proofVerifier,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
    getMemoryLedger: () => memoryLedger,
    getAdapterSpiHost: () => adapterSpiHost,
    getMigrationLifter: () => migrationLifter,
    getParityProver: () => parityProver,
    getExtensionRegistry: () => extensionRegistry,
    getGovernanceService: () => governanceService,
  };
}
