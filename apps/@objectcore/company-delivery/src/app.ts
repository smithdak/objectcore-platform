import { createAdapterSpiHost } from '@objectcore/adapter-spi';
import {
  createCanonicalIRService,
  irDigestEquals,
} from '@objectcore/canonical-ir';
import {
  AttenuateCapability,
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import {
  type AdapterAdmissionOutcome,
  type AdmitSourceAdapterInput,
  type ApprovalRequest,
  type BudgetEvaluationInput,
  type BudgetEvaluationResult,
  type ContractExecutionContext,
  type DeliveryTelemetryOutcome,
  type ExecuteIngestAndLiftInput,
  type LaunchTenantCutoverInput,
  type OutcomeTelemetryEvent,
  type ProvisionTenantWorkspaceInput,
  type PublishDeliveryTelemetryInput,
  type TenantCutoverLaunchOutcome,
  type TenantLiftReport,
  type TenantMigrationWorkspace,
  type TriageConflictsInput,
  type TriageResolutionReport,
} from '@objectcore/company-contracts';
import { createCompanyGovernanceService } from '@objectcore/company-primitives';
import {
  ComputeCanonicalDigest,
  contentDigestEquals,
  generateEd25519Keypair,
  signDigestEd25519,
  VerifySignature,
} from '@objectcore/crypto-proofs';
import type {
  ConflictTicket,
  DeltaLiftResult,
  ExtensionBindingRecord,
  ExtensionRegistrationReceipt,
  MigrationParityCertificate,
  ParityWaiver,
  QuarantinedEffect,
  RegisterExtensionInput,
  SymbolicGateResult,
} from '@objectcore/decision-contracts';
import {
  createCutoverOrchestrator,
  type CutoverOrchestrator,
} from '@objectcore/edge-strangler';
import { createExtensionRegistry } from '@objectcore/extension-registry';
import { createFsmEngine } from '@objectcore/fsm-engine';
import type { ResolutionAttestation } from '@objectcore/graph-contracts';
import { createHypergraphStore } from '@objectcore/hypergraph-core';
import type { Checkpoint, IRBundle } from '@objectcore/ir-contracts';
import {
  createLatticeResolver,
} from '@objectcore/lattice-core';
import { createMemoryLedger } from '@objectcore/memory-ledger';
import {
  collectAllBundleIrNodeIds,
  createMigrationLifter,
} from '@objectcore/migration-lifter';
import {
  createParityProver,
  verifyParityWaiver,
} from '@objectcore/migration-parity';
import { createNeuroSymbolicEngine } from '@objectcore/neuro-symbolic-engine';
import { createProofVerifier } from '@objectcore/proof-verifier';
import type {
  AdvanceCohortInput,
  CutoverSessionState,
  DecommissionAttestation,
  DecommissionLegacyInput,
  EvaluateShadowTrafficInput,
  RollbackAttestation,
  ShadowEvalWindowReport,
  SyncCdcDeltaInput,
  TriggerRollbackInput,
  WriteMemoryEntryResult,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ResourceScopeDescriptor,
  RevocationFrontier,
  RootKeySet,
} from '@objectcore/tcb-contracts';
import {
  buildCutoverTokenSpec,
  buildTenantWorkspaceTokenSpec,
  computeIndependentTripleHashes,
  deepClone,
  deepFreeze,
  digestKey,
  latticeScopeToCoord,
  mergeSnapshotBundles,
  toCanonicalAst,
} from './canonical.js';
import {
  authorizeDeliveryCapability,
  enforceWorkspaceIsolation,
  enforceTenantResourceScopeIsolation,
  resolveTrustAnchors,
  scanForPiiOrTenantLeak,
} from './isolation.js';
import {
  CUTOVER_PROVISIONED_ACTIONS,
  DELIVERY_CAPABILITIES,
  throwDeliveryError,
  type DeliveryEngagementRecord,
  type DeliveryTeamApp,
  type DeliveryTeamAppOptions,
  type DeliveryTeamEvent,
  type EngagementIntakeInput,
  type EngagementIntakeOutcome,
  type SyncedCdcDeltaOutcome,
} from './types.js';

const GLOBAL_LATTICE_SCOPE: LatticeScopeDescriptor = {
  brand: { mode: 'ALL', values: [] },
  region: { mode: 'ALL', values: [] },
  locale: { mode: 'ALL', values: [] },
  channel: { mode: 'ALL', values: [] },
};

const MAX_SNAPSHOT_CHUNKS = 1024;

function createInternalSigningAuthority(): {
  principal: PrincipalId;
  privateKeyPem: string;
} {
  const kp = generateEd25519Keypair();
  const zeroDigest: ContentDigest = {
    alg: 'blake3-256',
    domain: 'root-set',
    digest_hex: '0'.repeat(64),
  };
  const principal: PrincipalId = {
    principal_class: 'HUMAN_ROOT',
    id: 'oc:principal:human-root:s25-delivery-internal',
    key_id: 's25-delivery-internal-k1',
    key_epoch: 1,
    public_key_alg: 'ed25519',
    public_key_hex: kp.publicKeyHex,
    trust_anchor_digest: zeroDigest,
    kernel_measurement_digest: null,
  };
  return { principal, privateKeyPem: kp.privateKeyPem };
}

function mintInternalToken(params: {
  authority: { principal: PrincipalId; privateKeyPem: string };
  tokenId: string;
  actions: string[];
  subsystemIds: string[];
  nodePrefixes: string[];
  latticeScope: LatticeScopeDescriptor;
  tenantIds?: ResourceScopeDescriptor['tenant_ids'];
  nowTx: number;
  nowUtcMs: number;
}): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: params.tokenId,
    issuer: deepClone(params.authority.principal),
    subject: deepClone(params.authority.principal),
    actions: [...params.actions],
    lattice_scope: deepClone(params.latticeScope),
    resource_scope: {
      tenant_ids: params.tenantIds ? deepClone(params.tenantIds) : { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'EXACT_SET', values: [...params.subsystemIds] },
      node_prefixes: [...params.nodePrefixes],
      max_blast_radius_tier: 'CRITICAL',
    },
    not_before_tx: Math.min(0, params.nowTx),
    not_after_tx: Math.max(params.nowTx + 100_000, 1_000_000_000),
    not_before_utc_ms: Math.min(0, params.nowUtcMs),
    not_after_utc_ms: Math.max(params.nowUtcMs + 86_400_000 * 365, 4_102_444_800_000),
    max_delegation_depth: 2,
    parent_token_hash: null,
    root_quorum_hash: null,
    revocation_epoch: 1,
    nonce: `nonce-${params.tokenId}`,
  };
  const digest = computeCapabilityTokenDigest(body, 'blake3-256', 'OC-CANON-JSON-v1');
  const signature = signDigestEd25519(
    digest,
    params.authority.principal,
    params.authority.privateKeyPem
  );
  return {
    ...body,
    token_digest: digest,
    signature,
  };
}

function createDefaultRevocationFrontier(
  authority: { principal: PrincipalId; privateKeyPem: string },
  nowTx: number,
  nowUtcMs: number
): RevocationFrontier {
  const zeroRoot: ContentDigest = {
    alg: 'blake3-256',
    domain: 'revocation',
    digest_hex: '0'.repeat(64),
  };
  const body = {
    frontier_epoch: 1,
    issued_at_tx: nowTx,
    issued_at_utc_ms: nowUtcMs,
    max_staleness_ms: 86_400_000,
    revoked_token_merkle_root: zeroRoot,
    revoked_token_digests: [] as ContentDigest[],
    revoked_principal_ids: [] as string[],
    revoked_key_ids: [] as string[],
    signer_principal: authority.principal,
  };
  const frontier_digest = ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'revocation',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(body),
  });
  const signature = signDigestEd25519(
    frontier_digest,
    authority.principal,
    authority.privateKeyPem
  );
  return {
    ...body,
    frontier_digest,
    signature,
  };
}

/**
 * Instantiates the S25 OC-TEAM-DELIVERY Layer-4 application implementing OC-CTR-DELIV-001
 * (`ProvisionTenantMigrationWorkspace`, `AdmitSourceAdapterForDelivery`,
 * `ExecuteTenantIngestAndLift`, `TriageMigrationConflictsAndQuarantines`,
 * `CertifyAndLaunchTenantCutover`, `PublishAnonymizedPatternAndTelemetry`).
 */
export function createDeliveryTeamApp(options?: DeliveryTeamAppOptions): DeliveryTeamApp {
  const internalAuthority = createInternalSigningAuthority();
  const canonicalIRService = options?.canonicalIRService ?? createCanonicalIRService();
  const hypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const latticeResolver = options?.latticeResolver ?? createLatticeResolver();
  const fsmEngine = options?.fsmEngine ?? createFsmEngine();
  const proofVerifier =
    options?.proofVerifier ??
    createProofVerifier({
      hypergraphStore,
      verifierPrivateKey: options?.verifierPrivateKey,
      verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
    });
  const neuroSymbolicEngine =
    options?.neuroSymbolicEngine ?? createNeuroSymbolicEngine({ hypergraphStore });
  const memoryLedger =
    options?.memoryLedger ??
    createMemoryLedger({
      hypergraphStore,
      fsmEngine,
      neuroSymbolicEngine,
    });
  const adapterSpiHost =
    options?.adapterSpiHost ??
    createAdapterSpiHost({
      adapters: options?.adapters,
      strictAdapterLookup: options?.strictAdapterLookup,
    });
  if (options?.adapterSpiHost && options?.adapters) {
    for (const [adapterId, adapter] of Object.entries(options.adapters)) {
      adapterSpiHost.registerAdapter(adapterId, adapter);
    }
  }

  const migrationLifter =
    options?.migrationLifter ??
    createMigrationLifter({
      hypergraphStore,
      latticeResolver,
      fsmEngine,
      neuroSymbolicEngine: createNeuroSymbolicEngine({ hypergraphStore }),
      canonicalIRService,
    });
  const parityProver =
    options?.parityProver ??
    createParityProver({
      hypergraphStore,
      latticeResolver,
      proofVerifier,
      verifierPrivateKey: options?.verifierPrivateKey,
      verifierPrivateKeysByKeyId: options?.verifierPrivateKeysByKeyId,
    });
  const extensionRegistry =
    options?.extensionRegistry ?? createExtensionRegistry({ proofVerifier });

  const governanceService =
    options?.governanceService ??
    createCompanyGovernanceService({
      fsmEngine,
      s03CapToken: mintInternalToken({
        authority: internalAuthority,
        tokenId: 'tok-s25-s03-gov-read',
        actions: ['OC-CAP-FSM-INSTANCE-READ'],
        subsystemIds: ['S03'],
        nodePrefixes: ['/subsystems/s03'],
        latticeScope: GLOBAL_LATTICE_SCOPE,
        nowTx: 0,
        nowUtcMs: 0,
      }),
      memoryLedger,
      policyVerifierPrincipal: options?.policyVerifierPrincipal,
      policyVerifierPrivateKey: options?.policyVerifierPrivateKey,
      getQuotaTelemetry: (telemetryInput, ctx) => {
        const s08Token = mintInternalToken({
          authority: internalAuthority,
          tokenId: `tok-s25-s08-quota-${telemetryInput.event_id}`,
          actions: ['OC-CAP-MEM-READ'],
          subsystemIds: ['S08'],
          nodePrefixes: ['/subsystems/s08'],
          latticeScope: telemetryInput.lattice_scope,
          nowTx: telemetryInput.now_tx,
          nowUtcMs: telemetryInput.now_utc_ms,
        });
        return memoryLedger.GetQuotaTelemetry(
          {
            tenant_id: 'delivery-anonymized',
            memory_class: telemetryInput.memory_class,
            lattice_scope: telemetryInput.lattice_scope,
            eval_time_ns: telemetryInput.now_ns,
            cap_token: s08Token,
          },
          ctx
        );
      },
    });

  const engagements = new Map<string, DeliveryEngagementRecord>();
  const admittedAdapterIdsByExt = new Map<string, string>();
  const tokenChainsByDigest = new Map<string, CapabilityToken[]>();
  const cutoverOrchestratorsByEngagement = new Map<string, CutoverOrchestrator>();
  const events: DeliveryTeamEvent[] = [];

  function emitEvent(event: DeliveryTeamEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    options?.onEvent?.(frozen);
  }

  function buildAnchoredS12TrustContext(params: {
    baseRootKeySet?: RootKeySet;
    baseFrontier?: RevocationFrontier;
    tokenId: string;
    actions: string[];
    latticeScope: LatticeScopeDescriptor;
    nowTx: number;
    nowUtcMs: number;
  }): {
    rootKeySet: RootKeySet;
    revocationFrontier: RevocationFrontier;
    capToken: CapabilityToken;
  } {
    const targetTrustAnchor = params.baseRootKeySet
      ? deepClone(params.baseRootKeySet.root_set_digest)
      : deepClone(internalAuthority.principal.trust_anchor_digest);

    const anchoredAuthority = {
      principal: {
        ...deepClone(internalAuthority.principal),
        trust_anchor_digest: targetTrustAnchor,
      },
      privateKeyPem: internalAuthority.privateKeyPem,
    };

    const rootKeySet: RootKeySet = params.baseRootKeySet
      ? {
          ...deepClone(params.baseRootKeySet),
          active_principals: [
            ...params.baseRootKeySet.active_principals.map((p) => deepClone(p)),
            anchoredAuthority.principal,
          ],
        }
      : {
          root_set_digest: targetTrustAnchor,
          active_principals: [anchoredAuthority.principal],
          epoch: 1,
        };

    const revocationFrontier: RevocationFrontier =
      params.baseFrontier ??
      createDefaultRevocationFrontier(anchoredAuthority, params.nowTx, params.nowUtcMs);

    const capToken = mintInternalToken({
      authority: anchoredAuthority,
      tokenId: params.tokenId,
      actions: params.actions,
      subsystemIds: ['S12'],
      nodePrefixes: ['/subsystems/s12'],
      latticeScope: params.latticeScope,
      nowTx: params.nowTx,
      nowUtcMs: params.nowUtcMs,
    });

    return { rootKeySet, revocationFrontier, capToken };
  }

  function resolveAnyTokenChain(token: CapabilityToken): CapabilityToken[] {
    if (token?.token_digest) {
      const stored = tokenChainsByDigest.get(digestKey(token.token_digest));
      if (stored) {
        return stored;
      }
    }
    if (options?.resolveTokenChain) {
      return options.resolveTokenChain(token);
    }
    return [token];
  }

  function getOrCreateEngagement(
    workspace: TenantMigrationWorkspace
  ): DeliveryEngagementRecord {
    const existing = engagements.get(workspace.engagement_id);
    if (existing) {
      return existing;
    }
    const created: DeliveryEngagementRecord = {
      engagement_id: workspace.engagement_id,
      tenant_id: workspace.tenant_id,
      workspace: deepClone(workspace),
      admitted_adapters: [],
      lift_report: null,
      triage_report: null,
      cutover_outcome: null,
      telemetry_outcome: null,
      budget_evaluation: null,
      cutover_session_id: null,
    };
    engagements.set(workspace.engagement_id, created);
    return created;
  }

  function ProvisionTenantMigrationWorkspace(
    input: ProvisionTenantWorkspaceInput,
    ctx?: ContractExecutionContext
  ): TenantMigrationWorkspace {
    if (!input || typeof input !== 'object') {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'Missing ProvisionTenantWorkspaceInput'
      );
    }
    if (typeof input.engagement_id !== 'string' || input.engagement_id.length === 0) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'ProvisionTenantWorkspaceInput.engagement_id must be non-empty'
      );
    }
    if (
      input.isolation_mode !== 'CRYPTOGRAPHIC_TENANT_PREFIX' &&
      input.isolation_mode !== 'DEDICATED_LATTICE_SUBTREE'
    ) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        `Unsupported TenantIsolationMode "${String(input.isolation_mode)}"`
      );
    }

    enforceTenantResourceScopeIsolation(input.tenant_id, input.resource_scope);

    const existing = engagements.get(input.engagement_id);
    if (existing && existing.tenant_id !== input.tenant_id) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `Engagement "${input.engagement_id}" is already bound to tenant "${existing.tenant_id}"`
      );
    }

    authorizeDeliveryCapability({
      tokenChain: input.parent_cap_chain,
      requiredAction: DELIVERY_CAPABILITIES.TENANT_PROVISION,
      requiredLatticeScope: input.lattice_scope,
      requiredResourceScope: options?.requiredProvisionResourceScope ?? input.resource_scope,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    const { rootKeySet } = resolveTrustAnchors(
      options,
      undefined,
      input.revocation_frontier,
      input.parent_cap_chain
    );
    if (!rootKeySet) {
      throwDeliveryError(
        'E_DELIV_UNAUTHORIZED_CAPABILITY',
        'RootKeySet is required for S01::AttenuateCapability'
      );
    }

    const tokenSpec = buildTenantWorkspaceTokenSpec(input);
    let tenantCapToken: CapabilityToken;
    try {
      tenantCapToken = AttenuateCapability(
        {
          ...tokenSpec.attenuateInput,
          root_key_set: rootKeySet,
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
    }

    const fullTenantChain = [...input.parent_cap_chain.map((t) => deepClone(t)), deepClone(tenantCapToken)];
    tokenChainsByDigest.set(digestKey(tenantCapToken.token_digest), fullTenantChain);

    const s02CapToken =
      options?.s02CapToken ??
      (options?.hypergraphStore
        ? tenantCapToken
        : mintInternalToken({
            authority: internalAuthority,
            tokenId: `tok-s25-s02-fork-${input.engagement_id}`,
            actions: ['OC-CAP-GRAPH-BRANCH-FORK', 'OC-CAP-GRAPH-READ', 'OC-CAP-GRAPH-WRITE'],
            subsystemIds: ['S02'],
            nodePrefixes: ['/subsystems/s02'],
            latticeScope: input.lattice_scope,
            nowTx: input.now_tx,
            nowUtcMs: input.now_utc_ms,
          }));

    const branch = hypergraphStore.ForkBranch(
      {
        parent_branch_id: 'trunk',
        base_tx_time: 'LATEST',
        valid_window_scope: {
          valid_from_ns: input.eval_time_ns,
          valid_to_ns: null,
        },
        lattice_scope: latticeScopeToCoord(input.lattice_scope),
        request_nonce: `deliv-fork-${input.engagement_id}-${input.tenant_id}-${input.now_tx}`,
        eval_time_ns: input.eval_time_ns,
        cap_token: s02CapToken,
      },
      ctx
    );

    if (branch.branch_id === 'trunk') {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'ForkBranch returned non-isolated trunk branch'
      );
    }

    const workspace: TenantMigrationWorkspace = {
      engagement_id: input.engagement_id,
      tenant_id: input.tenant_id,
      isolation_mode: input.isolation_mode,
      branch: deepClone(branch),
      resource_scope: deepClone(input.resource_scope),
      lattice_scope: deepClone(input.lattice_scope),
      tenant_cap_token: deepClone(tenantCapToken),
      phase: 'WORKSPACE_PROVISIONED',
    };

    const record = getOrCreateEngagement(workspace);
    record.workspace = deepClone(workspace);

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
    if (!input || typeof input !== 'object') {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'Missing AdmitSourceAdapterInput'
      );
    }
    if (typeof input.engagement_id !== 'string' || input.engagement_id.length === 0) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'AdmitSourceAdapterInput.engagement_id must be non-empty'
      );
    }

    const leafCap = input.cap_token_chain?.[input.cap_token_chain.length - 1];
    authorizeDeliveryCapability({
      tokenChain: input.cap_token_chain,
      requiredAction: DELIVERY_CAPABILITIES.ADAPTER_ADMIT,
      requiredLatticeScope: input.extension_manifest?.lattice_scope ?? GLOBAL_LATTICE_SCOPE,
      requiredResourceScope: leafCap?.resource_scope ?? {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S25'] },
        node_prefixes: ['/subsystems/s25'],
        max_blast_radius_tier: 'LOW',
      },
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    if (input.ready_for_s14_admission !== true) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'DXP adapter submission has ready_for_s14_admission != true'
      );
    }

    const desc = input.descriptor;
    if (
      !desc ||
      desc.target_registry_family !== 'OC-REG-DXP-ADAPTER' ||
      typeof desc.adapter_id !== 'string' ||
      desc.adapter_id.length === 0 ||
      typeof desc.adapter_semver !== 'string' ||
      desc.adapter_semver.length === 0 ||
      typeof desc.spi_contract_semver !== 'string' ||
      desc.spi_contract_semver.length === 0 ||
      !desc.capability_manifest ||
      desc.capability_manifest.adapter_id !== desc.adapter_id
    ) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'Invalid S11::DXPAdapterRegistrationDescriptor for OC-REG-DXP-ADAPTER admission'
      );
    }

    if (!input.conformance_report_digest || !irDigestEquals(desc.conformance_report_digest, input.conformance_report_digest)) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        'conformance_report_digest mismatch between AdmitSourceAdapterInput and DXPAdapterRegistrationDescriptor'
      );
    }

    const manifest = input.extension_manifest;
    if (!manifest || manifest.family !== 'OC-REG-DXP-ADAPTER') {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        `ExtensionManifest.family must be "OC-REG-DXP-ADAPTER" (got "${String(manifest?.family)}")`
      );
    }
    if (manifest.target_layer < 1 || manifest.target_ring === 'L0-immutable-tcb') {
      throwDeliveryError(
        'E_DELIV_S14_ADMISSION_REJECTED',
        `DXP adapter manifest cannot target Layer 0 (${manifest.target_ring})`
      );
    }

    const s14Chain = options?.s14CapTokenChain ?? input.cap_token_chain;
    const registerInput: RegisterExtensionInput = {
      manifest,
      proof_bundle: input.proof_bundle,
      required_proof_kinds: input.required_proof_kinds,
      trusted_verifiers: input.trusted_verifiers,
      root_key_set: input.root_key_set,
      revocation_frontier: input.revocation_frontier,
      now_tx: input.now_tx,
      now_utc_ms: input.now_utc_ms,
      cap_token_chain: s14Chain,
    };

    let registrationReceipt: ExtensionRegistrationReceipt;
    try {
      registrationReceipt = extensionRegistry.RegisterExtension(registerInput, ctx);
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
        throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwDeliveryError('E_DELIV_S14_ADMISSION_REJECTED', msg);
    }

    let activeBinding: ExtensionBindingRecord | undefined;
    try {
      activeBinding = extensionRegistry.ResolveActiveExtension(
        {
          family: 'OC-REG-DXP-ADAPTER',
          extension_id: manifest.extension_id,
          requested_epoch: registrationReceipt.epoch_id,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          cap_token_chain: s14Chain,
        },
        ctx
      );
    } catch (err) {
      const code = (err as { code?: string })?.code;
      if (code === 'E_EXT_UNAUTHORIZED_CAPABILITY') {
        activeBinding = extensionRegistry
          .listFamilyExtensions('OC-REG-DXP-ADAPTER')
          .find(
            (b) =>
              b.extension_id === manifest.extension_id &&
              b.active_epoch === registrationReceipt.epoch_id
          );
      } else {
        const msg = err instanceof Error ? err.message : String(err);
        throwDeliveryError('E_DELIV_S14_ADMISSION_REJECTED', msg);
      }
    }

    if (!activeBinding || activeBinding.status !== 'ACTIVE') {
      throwDeliveryError(
        'E_DELIV_S14_ADMISSION_REJECTED',
        `Admitted adapter "${manifest.extension_id}" did not resolve to ACTIVE binding`
      );
    }

    admittedAdapterIdsByExt.set(`${manifest.family}:${manifest.extension_id}`, desc.adapter_id);

    const outcome: AdapterAdmissionOutcome = {
      engagement_id: input.engagement_id,
      registration_receipt: deepClone(registrationReceipt),
      active_binding: deepClone(activeBinding),
    };

    const existing = engagements.get(input.engagement_id);
    if (existing) {
      existing.workspace.phase = 'ADAPTER_ADMITTED';
      existing.admitted_adapters.push(deepClone(outcome));
    }

    emitEvent({
      event_id: 'OC-EVT-DELIV-ADAPTER-ADMITTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(outcome),
    });

    return deepClone(outcome);
  }

  async function ExecuteTenantIngestAndLift(
    input: ExecuteIngestAndLiftInput,
    ctx?: ContractExecutionContext
  ): Promise<TenantLiftReport> {
    if (!input || typeof input !== 'object') {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'Missing ExecuteIngestAndLiftInput'
      );
    }

    const existing = engagements.get(input.workspace?.engagement_id ?? '');
    enforceWorkspaceIsolation(input.workspace, existing);

    const workspace = input.workspace;
    const tenantTokenChain = resolveAnyTokenChain(workspace.tenant_cap_token);

    authorizeDeliveryCapability({
      tokenChain: tenantTokenChain,
      requiredAction: DELIVERY_CAPABILITIES.PIPELINE_RUN,
      requiredLatticeScope: workspace.lattice_scope,
      requiredResourceScope: workspace.resource_scope,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    if (input.adapter_family !== 'OC-REG-DXP-ADAPTER') {
      throwDeliveryError(
        'E_DELIV_S14_ADMISSION_REJECTED',
        `Adapter family must be "OC-REG-DXP-ADAPTER" (got "${String(input.adapter_family)}")`
      );
    }

    const admittedBinding = extensionRegistry
      .listFamilyExtensions('OC-REG-DXP-ADAPTER')
      .find((b) => b.extension_id === input.adapter_extension_id);

    if (!admittedBinding || admittedBinding.status !== 'ACTIVE') {
      throwDeliveryError(
        'E_DELIV_S14_ADMISSION_REJECTED',
        `Adapter "${input.adapter_extension_id}" is not ACTIVE in S14 OC-REG-DXP-ADAPTER`
      );
    }

    const expectedAdapterId =
      admittedAdapterIdsByExt.get(`${input.adapter_family}:${input.adapter_extension_id}`) ??
      input.connection.adapter_id;
    if (input.connection.adapter_id !== expectedAdapterId && input.adapter_extension_id !== input.connection.adapter_id) {
      throwDeliveryError(
        'E_DELIV_ADAPTER_SUBMISSION_INVALID',
        `ConnectionSpec.adapter_id "${input.connection.adapter_id}" does not match admitted adapter "${expectedAdapterId}"`
      );
    }

    await adapterSpiHost.probe({ conn: input.connection }, ctx);

    const snapshotBundles: IRBundle[] = [];
    let checkpoint: Checkpoint | null = null;
    let hasMore = true;
    let chunkCount = 0;

    while (hasMore) {
      if (chunkCount >= MAX_SNAPSHOT_CHUNKS) {
        throwDeliveryError(
          'E_DELIV_LIFT_TRACE_INCOMPLETE',
          `Snapshot pagination exceeded bound of ${MAX_SNAPSHOT_CHUNKS} chunks`
        );
      }
      const chunkResult = await adapterSpiHost.snapshot(
        {
          conn: input.connection,
          scope: input.scope_filter,
          checkpoint,
        },
        ctx
      );
      snapshotBundles.push(chunkResult.chunk.partial_bundle);
      checkpoint = chunkResult.next_checkpoint;
      hasMore = chunkResult.has_more;
      chunkCount += 1;
    }

    const irBundle = mergeSnapshotBundles(snapshotBundles, ctx);
    const behavioralBaseline = await adapterSpiHost.captureBehavioralBaseline(
      {
        conn: input.connection,
        probes: input.route_probes,
      },
      ctx
    );

    const { rootKeySet, revocationFrontier } = resolveTrustAnchors(
      options,
      undefined,
      undefined,
      tenantTokenChain
    );

    const s12Context = buildAnchoredS12TrustContext({
      baseRootKeySet: rootKeySet,
      baseFrontier: revocationFrontier,
      tokenId: `tok-s25-s12-lift-${workspace.engagement_id}`,
      actions: ['OC-CAP-LIFT-EXECUTE', 'OC-CAP-LIFT-CONFLICT-RESOLVE'],
      latticeScope: workspace.lattice_scope,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
    });

    const s12CapToken =
      options?.s12CapToken ??
      (options?.migrationLifter ? workspace.tenant_cap_token : s12Context.capToken);

    const liftResult = migrationLifter.liftBundle(
      {
        ir_bundle: irBundle,
        target_branch_id: workspace.branch.branch_id,
        lift_policy: input.lift_policy,
        brlc_policy: input.brlc_policy,
        valid_window: workspace.branch.valid_window_scope,
        revocation_frontier: s12Context.revocationFrontier,
        root_key_set: s12Context.rootKeySet,
        now_tx: input.now_tx,
        now_utc_ms: input.now_utc_ms,
        eval_time_ns: input.eval_time_ns,
        cap_token: s12CapToken,
      },
      ctx
    );

    const expectedIrNodeIds = collectAllBundleIrNodeIds(irBundle).map(
      (entry) => entry.ir_node_id
    );
    const completenessReport = migrationLifter.verifyTraceCompleteness(
      {
        ir_bundle_hash: liftResult.trace_map.ir_bundle_hash,
        expected_ir_node_ids: expectedIrNodeIds,
        trace_map: liftResult.trace_map,
        dedup_ledger: liftResult.dedup_ledger,
      },
      ctx
    );

    if (!completenessReport.complete) {
      throwDeliveryError(
        'E_DELIV_LIFT_TRACE_INCOMPLETE',
        `Trace completeness check failed: missing=[${completenessReport.missing_ir_node_ids.join(', ')}], unmapped=[${completenessReport.unmapped_s02_node_ids.join(', ')}]`
      );
    }

    const report: TenantLiftReport = {
      engagement_id: workspace.engagement_id,
      ir_bundle: deepClone(irBundle),
      behavioral_baseline: deepClone(behavioralBaseline),
      lift_result: deepClone(liftResult),
      trace_completeness_verified: true,
    };

    const record = getOrCreateEngagement(workspace);
    record.workspace.phase = 'INGESTED_AND_LIFTED';
    record.lift_report = deepClone(report);

    emitEvent({
      event_id: 'OC-EVT-DELIV-PIPELINE-LIFTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(report),
    });

    return deepClone(report);
  }

  function verifyAttestationStandalone(
    attestation: ResolutionAttestation,
    nowUtcMs: number,
    ctx?: ContractExecutionContext
  ): boolean {
    const { rootKeySet, revocationFrontier } = resolveTrustAnchors(options);
    const conflictBodyDigest = ComputeCanonicalDigest({
      alg: attestation.conflict_hash.alg,
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        conflict_hash: attestation.conflict_hash,
        resolution_strategy: attestation.resolution_strategy,
      }),
    });

    if (rootKeySet && revocationFrontier) {
      try {
        const res = VerifySignature(
          {
            digest: conflictBodyDigest,
            signature: attestation.signature,
            signer: attestation.signer,
            root_key_set: rootKeySet,
            revocation_frontier: revocationFrontier,
            now_utc_ms: nowUtcMs,
          },
          ctx
        );
        return res.valid;
      } catch {
        return false;
      }
    }

    return (
      attestation.signature.sig_alg === attestation.signer.public_key_alg &&
      attestation.signature.key_id === attestation.signer.key_id &&
      attestation.signature.key_epoch === attestation.signer.key_epoch &&
      typeof attestation.signature.signature_hex === 'string' &&
      attestation.signature.signature_hex.length > 0
    );
  }

  function isWaiverValidForQuarantine(
    waiver: ParityWaiver,
    effect: QuarantinedEffect,
    nowTx: number,
    nowUtcMs: number
  ): boolean {
    const matchesArtifact =
      contentDigestEquals(waiver.discrepancy_digest, effect.source_provenance_digest) ||
      (waiver.discrepancy_digest.digest_hex === effect.opaque_fragment_digest.digest_hex &&
        waiver.discrepancy_digest.alg === effect.opaque_fragment_digest.alg);

    if (!matchesArtifact) {
      return false;
    }

    const { rootKeySet, revocationFrontier } = resolveTrustAnchors(options);
    if (rootKeySet && revocationFrontier) {
      const outcome = verifyParityWaiver({
        waiver,
        rootKeySet,
        revocationFrontier,
        nowTx,
        nowUtcMs,
      });
      return outcome.valid;
    }

    return (
      waiver.expires_at_utc_ms > nowUtcMs &&
      waiver.signature.key_id === waiver.signer.key_id &&
      typeof waiver.signature.signature_hex === 'string' &&
      waiver.signature.signature_hex.length > 0
    );
  }

  function TriageMigrationConflictsAndQuarantines(
    input: TriageConflictsInput,
    ctx?: ContractExecutionContext
  ): TriageResolutionReport {
    if (!input || typeof input !== 'object') {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        'Missing TriageConflictsInput'
      );
    }

    const existing = engagements.get(input.workspace?.engagement_id ?? '');
    enforceWorkspaceIsolation(input.workspace, existing);
    const workspace = input.workspace;
    const tenantTokenChain = resolveAnyTokenChain(workspace.tenant_cap_token);

    const fallbackFrontier = options?.getRevocationFrontier
      ? options.getRevocationFrontier()
      : options?.revocationFrontier;
    const nowTx =
      ctx?.txTime !== undefined && Number.isFinite(Number(ctx.txTime))
        ? Number(ctx.txTime)
        : (fallbackFrontier?.issued_at_tx ?? workspace.tenant_cap_token.not_before_tx);
    const nowUtcMs =
      ctx?.utcNowMs !== undefined && Number.isFinite(ctx.utcNowMs)
        ? ctx.utcNowMs
        : (fallbackFrontier?.issued_at_utc_ms ?? workspace.tenant_cap_token.not_before_utc_ms);

    authorizeDeliveryCapability({
      tokenChain: tenantTokenChain,
      requiredAction: DELIVERY_CAPABILITIES.TRIAGE,
      requiredLatticeScope: workspace.lattice_scope,
      requiredResourceScope: workspace.resource_scope,
      nowTx,
      nowUtcMs,
      options,
      ctx,
    });

    const attestationsByConflict = new Map<string, ResolutionAttestation>();
    for (const att of input.resolution_attestations ?? []) {
      attestationsByConflict.set(digestKey(att.conflict_hash), att);
    }

    const trackedTickets = migrationLifter.getConflictTickets(workspace.branch.branch_id);
    const trackedTicketIds = new Set(trackedTickets.map((t) => t.ticket_id));

    const remainingApprovals = [...(input.approval_inputs ?? [])];
    const takeMatchingApproval = (
      candidateIds: readonly string[],
      candidateDigests: readonly ContentDigest[]
    ) => {
      const idx = remainingApprovals.findIndex(
        (a) =>
          candidateIds.includes(a.subject_entity_id) ||
          candidateDigests.some((d) => contentDigestEquals(a.subject_digest, d))
      );
      if (idx >= 0) {
        return remainingApprovals.splice(idx, 1)[0];
      }
      return undefined;
    };

    let resolvedCount = 0;
    let unresolvedBlockers = 0;
    const escalatedRequests: ApprovalRequest[] = [];

    const { rootKeySet, revocationFrontier } = resolveTrustAnchors(
      options,
      undefined,
      undefined,
      tenantTokenChain
    );
    const s12ResolveCtx = buildAnchoredS12TrustContext({
      baseRootKeySet: rootKeySet,
      baseFrontier: revocationFrontier,
      tokenId: `tok-s25-s12-resolve-${workspace.engagement_id}`,
      actions: ['OC-CAP-LIFT-CONFLICT-RESOLVE'],
      latticeScope: workspace.lattice_scope,
      nowTx,
      nowUtcMs,
    });

    const s12ResolveToken =
      options?.s12CapToken ??
      (options?.migrationLifter ? workspace.tenant_cap_token : s12ResolveCtx.capToken);

    for (const ticket of input.conflict_tickets ?? []) {
      if (ticket.status === 'RESOLVED') {
        resolvedCount += 1;
        continue;
      }

      const attestation = attestationsByConflict.get(digestKey(ticket.conflict_hash));
      if (attestation) {
        if (trackedTicketIds.has(ticket.ticket_id)) {
          const receipt = migrationLifter.resolveConflictTicket(
            {
              branch_id: workspace.branch.branch_id,
              ticket_id: ticket.ticket_id,
              resolution_attestation: attestation,
              revocation_frontier: s12ResolveCtx.revocationFrontier,
              root_key_set: s12ResolveCtx.rootKeySet,
              now_tx: nowTx,
              now_utc_ms: nowUtcMs,
              eval_time_ns: nowUtcMs * 1_000_000,
              cap_token: s12ResolveToken,
            },
            ctx
          );
          if (receipt.status === 'RESOLVED') {
            resolvedCount += 1;
            continue;
          }
        } else if (verifyAttestationStandalone(attestation, nowUtcMs, ctx)) {
          resolvedCount += 1;
          continue;
        }
      }

      unresolvedBlockers += 1;
      const approvalInput = takeMatchingApproval(
        [ticket.ticket_id, ...ticket.affected_ir_nodes],
        [ticket.conflict_hash]
      );
      if (approvalInput) {
        const req = governanceService.CreateApprovalRequest(approvalInput, ctx);
        escalatedRequests.push(req);
      }
    }

    for (const effect of input.quarantined_effects ?? []) {
      const waived = (input.parity_waivers ?? []).some((w) =>
        isWaiverValidForQuarantine(w, effect, nowTx, nowUtcMs)
      );
      if (waived) {
        resolvedCount += 1;
        continue;
      }

      unresolvedBlockers += 1;
      const approvalInput = takeMatchingApproval(
        [effect.quarantine_id, effect.ir_node_id, effect.s02_artifact_node_id],
        [effect.source_provenance_digest]
      );
      if (approvalInput) {
        const req = governanceService.CreateApprovalRequest(approvalInput, ctx);
        escalatedRequests.push(req);
      }
    }

    for (const leftoverApproval of remainingApprovals) {
      const req = governanceService.CreateApprovalRequest(leftoverApproval, ctx);
      escalatedRequests.push(req);
    }

    const report: TriageResolutionReport = {
      engagement_id: workspace.engagement_id,
      resolved_count: resolvedCount,
      escalated_requests: escalatedRequests,
      unresolved_blockers: unresolvedBlockers,
      cutover_ready: unresolvedBlockers === 0,
    };

    const record = getOrCreateEngagement(workspace);
    record.triage_report = deepClone(report);
    if (report.cutover_ready) {
      record.workspace.phase = 'TRIAGED';
    }

    if (report.unresolved_blockers > 0 || report.escalated_requests.length > 0) {
      emitEvent({
        event_id: 'OC-EVT-DELIV-CONFLICT-ESCALATED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(report),
      });
    }

    return deepClone(report);
  }

  function getOrCreateCutoverOrchestratorForEngagement(
    workspace: TenantMigrationWorkspace
  ): CutoverOrchestrator {
    if (options?.cutoverOrchestrator) {
      return options.cutoverOrchestrator;
    }
    const existing = cutoverOrchestratorsByEngagement.get(workspace.engagement_id);
    if (existing) {
      return existing;
    }
    const s03CutoverToken = mintInternalToken({
      authority: internalAuthority,
      tokenId: `tok-s25-s03-cutover-${workspace.engagement_id}`,
      actions: [
        'OC-CAP-FSM-SPEC-REGISTER',
        'OC-CAP-FSM-SPEC-READ',
        'OC-CAP-FSM-INSTANCE-CREATE',
        'OC-CAP-FSM-INSTANCE-READ',
        'OC-CAP-FSM-TRANSITION-EXECUTE',
      ],
      subsystemIds: ['S03'],
      nodePrefixes: ['/subsystems/s03'],
      latticeScope: GLOBAL_LATTICE_SCOPE,
      nowTx: 0,
      nowUtcMs: 0,
    });
    const orchestrator = createCutoverOrchestrator({
      fsmEngine,
      s03CapToken: s03CutoverToken,
      memoryLedger,
      parityProver,
      resolveTokenChain: resolveAnyTokenChain,
      requiredResourceScope: workspace.resource_scope,
      tenantId: workspace.tenant_id,
      telemetryVerifier: options?.telemetryVerifier,
      evaluateShadow: options?.evaluateShadow,
      getCohortSlaMetrics: options?.getCohortSlaMetrics,
      measureRollbackLatencyMs: options?.measureRollbackLatencyMs,
    });
    cutoverOrchestratorsByEngagement.set(workspace.engagement_id, orchestrator);
    return orchestrator;
  }

  function CertifyAndLaunchTenantCutover(
    input: LaunchTenantCutoverInput,
    ctx?: ContractExecutionContext
  ): TenantCutoverLaunchOutcome {
    if (!input || typeof input !== 'object') {
      throwDeliveryError('E_DELIV_PARITY_GATE_FAILED', 'Missing LaunchTenantCutoverInput');
    }

    const existing = engagements.get(input.workspace?.engagement_id ?? '');
    enforceWorkspaceIsolation(input.workspace, existing);
    const workspace = input.workspace;

    if (!input.triage_report || input.triage_report.engagement_id !== workspace.engagement_id) {
      throwDeliveryError(
        'E_DELIV_CROSS_TENANT_LEAK_BLOCKED',
        `TriageResolutionReport engagement_id "${String(input.triage_report?.engagement_id)}" does not match workspace "${workspace.engagement_id}"`
      );
    }

    if (!input.triage_report.cutover_ready || input.triage_report.unresolved_blockers > 0) {
      throwDeliveryError(
        'E_DELIV_UNRESOLVED_CONFLICTS_OR_QUARANTINE',
        `Cutover blocked: ${input.triage_report.unresolved_blockers} unresolved conflict(s) or quarantine(s)`
      );
    }

    const tenantTokenChain = resolveAnyTokenChain(workspace.tenant_cap_token);
    authorizeDeliveryCapability({
      tokenChain: tenantTokenChain,
      requiredAction: DELIVERY_CAPABILITIES.CUTOVER_LAUNCH,
      requiredLatticeScope: workspace.lattice_scope,
      requiredResourceScope: workspace.resource_scope,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    // AXIOM-TCB-07 Separation of Duties (INV-DELIV-005)
    if (
      typeof input.proposer_principal_id !== 'string' ||
      input.proposer_principal_id.length === 0 ||
      !input.verifier_principal ||
      input.verifier_principal.id === input.proposer_principal_id
    ) {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        `AXIOM-TCB-07 violation: verifier_principal.id ("${String(input.verifier_principal?.id)}") must differ from proposer_principal_id ("${String(input.proposer_principal_id)}")`
      );
    }

    // Optional AutonomyBudget gating when policy & budget are configured on app options
    if (options?.constitutionalPolicy && options?.autonomyBudget) {
      const budgetEvalToken = mintInternalToken({
        authority: internalAuthority,
        tokenId: `tok-s25-gov-eval-${workspace.engagement_id}`,
        actions: ['OC-CAP-GOV-BUDGET-EVAL'],
        subsystemIds: ['S21'],
        nodePrefixes: ['/subsystems/s21'],
        latticeScope: options.autonomyBudget.lattice_scope,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
      });
      const budgetResult = governanceService.EvaluateAutonomyBudget(
        {
          policy: options.constitutionalPolicy,
          autonomy_budget: options.autonomyBudget,
          proposer_principal_id: input.proposer_principal_id,
          action_class: 'TRAFFIC_SHIFT_OVER_10PCT',
          requested_autonomy_tier: options.autonomyBudget.max_autonomy_tier,
          computed_blast_radius_tier: workspace.resource_scope.max_blast_radius_tier,
          neurosymbolic_confidence_bps: options.autonomyBudget.min_neurosymbolic_confidence_bps,
          daily_compute_used_usd_cents: 0,
          daily_external_spend_used_usd_cents: 0,
          current_speculative_branches: 1,
          budget_delta: {
            compute_usd_cents: 0,
            external_spend_usd_cents: 0,
            active_speculative_branches: 0,
            impact_score_bps: 0,
          },
          target_branch_id: workspace.branch.branch_id,
          subject_entity_id: workspace.engagement_id,
          subject_digest: workspace.branch.head_merkle_root,
          transition_ref: {
            machine_id: 'OC-FSM-CUTOVER',
            instance_id: `cutover-${workspace.engagement_id}`,
            event_type: 'ENTER_SHADOW_EVAL',
            expected_seq_num: 0,
          },
          attached_proof_receipts: [],
          proof_bundle_digest: workspace.branch.head_merkle_root,
          rollback_plan_hash: input.cohort_plan.legacy_origin_digest,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          eval_time_ns: input.eval_time_ns,
          cap_token_chain: [budgetEvalToken],
        },
        ctx
      );
      if (budgetResult.verdict === 'DENY_EMERGENCY_FROZEN' || budgetResult.verdict === 'DENY_BUDGET_EXHAUSTED') {
        throwDeliveryError(
          'E_DELIV_PARITY_GATE_FAILED',
          `AutonomyBudget rejected cutover launch with verdict ${budgetResult.verdict}`
        );
      }
    }

    // Generate S13::MigrationParityCertificate
    let parityCertificate: MigrationParityCertificate;
    try {
      parityCertificate = parityProver.generateCertificate(
        {
          ...input.generate_cert_input,
          proposer_principal_id: input.proposer_principal_id,
          verifier_principal: input.verifier_principal,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          eval_time_ns: input.eval_time_ns,
        },
        ctx
      );
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_PARITY_UNAUTHORIZED_CAPABILITY') {
        throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwDeliveryError('E_DELIV_PARITY_GATE_FAILED', msg);
    }

    if (parityCertificate.verdict !== 'PASS' && parityCertificate.verdict !== 'PASS_WITH_WAIVERS') {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        `MigrationParityCertificate verdict is "${parityCertificate.verdict}"; cutover requires PASS or PASS_WITH_WAIVERS`
      );
    }

    // Attenuate 4-action Cutover CapabilityToken (INV-DELIV-004)
    const missingCutoverActions = CUTOVER_PROVISIONED_ACTIONS.filter(
      (action) => !workspace.tenant_cap_token.actions.includes(action)
    );
    if (missingCutoverActions.length > 0) {
      throwDeliveryError(
        'E_DELIV_CUTOVER_CAP_PROVISION_FAILED',
        `Workspace tenant_cap_token lacks required cutover actions: ${missingCutoverActions.join(', ')}`
      );
    }

    const cutoverTokenSpec = buildCutoverTokenSpec(input, tenantTokenChain);
    let cutoverCapToken: CapabilityToken;
    try {
      cutoverCapToken = AttenuateCapability(cutoverTokenSpec.attenuateInput, ctx);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwDeliveryError('E_DELIV_CUTOVER_CAP_PROVISION_FAILED', msg);
    }

    const cutoverChain = [...tenantTokenChain.map((t) => deepClone(t)), deepClone(cutoverCapToken)];
    tokenChainsByDigest.set(digestKey(cutoverCapToken.token_digest), cutoverChain);

    // Independently compute triple hashes from S10 / S12 (INV-DELIV-004)
    const tripleHashes = computeIndependentTripleHashes(input, ctx);
    if (
      existing?.lift_report &&
      !contentDigestEquals(
        tripleHashes.expected_r1_branch_commit_hash,
        existing.lift_report.lift_result.branch_commit_hash
      )
    ) {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        'Independent S12 trace_map.branch_commit_hash does not match lifted engagement commit hash'
      );
    }

    const committedRoots =
      input.committed_merkle_roots.length > 0
        ? input.committed_merkle_roots
        : [parityCertificate.parity_proof_receipt.merkle_root];

    const sessionId = `cutover-${workspace.engagement_id}-${workspace.tenant_id}`;
    const orchestrator = getOrCreateCutoverOrchestratorForEngagement(workspace);

    let cutoverSession: CutoverSessionState;
    try {
      cutoverSession = orchestrator.initializeCutover(
        {
          session_id: sessionId,
          parity_certificate: parityCertificate,
          expected_ir_bundle_hash: tripleHashes.expected_ir_bundle_hash,
          expected_baseline_hash: tripleHashes.expected_baseline_hash,
          expected_r1_branch_commit_hash: tripleHashes.expected_r1_branch_commit_hash,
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
        },
        ctx
      );
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_CUTOVER_UNAUTHORIZED_CAPABILITY') {
        throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwDeliveryError('E_DELIV_PARITY_GATE_FAILED', msg);
    }

    const outcome: TenantCutoverLaunchOutcome = {
      engagement_id: workspace.engagement_id,
      parity_certificate: deepClone(parityCertificate),
      provisioned_cutover_actions: [...CUTOVER_PROVISIONED_ACTIONS],
      cutover_cap_token_digest: deepClone(cutoverCapToken.token_digest),
      cutover_session: deepClone(cutoverSession),
    };

    const record = getOrCreateEngagement(workspace);
    record.workspace.phase = 'CUTOVER_ACTIVE';
    record.cutover_outcome = deepClone(outcome);
    record.cutover_session_id = cutoverSession.session_id;

    emitEvent({
      event_id: 'OC-EVT-DELIV-CUTOVER-LAUNCHED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(outcome),
    });

    return deepClone(outcome);
  }

  function PublishAnonymizedPatternAndTelemetry(
    input: PublishDeliveryTelemetryInput,
    ctx?: ContractExecutionContext
  ): DeliveryTelemetryOutcome {
    if (!input || typeof input !== 'object') {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        'Missing PublishDeliveryTelemetryInput'
      );
    }
    if (typeof input.engagement_id !== 'string' || input.engagement_id.length === 0) {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        'PublishDeliveryTelemetryInput.engagement_id must be non-empty'
      );
    }

    const existing = engagements.get(input.engagement_id);
    const telemetryChain = input.telemetry_input?.cap_token_chain ?? [];
    const workspaceChain = existing
      ? resolveAnyTokenChain(existing.workspace.tenant_cap_token)
      : [];

    const telemetryLeaf = telemetryChain[telemetryChain.length - 1];
    const hasPublishOnTelemetryChain = Boolean(
      telemetryLeaf?.actions?.includes(DELIVERY_CAPABILITIES.TELEMETRY_PUBLISH)
    );

    const publishChain = hasPublishOnTelemetryChain || workspaceChain.length === 0
      ? telemetryChain
      : workspaceChain;
    const publishLeaf = publishChain[publishChain.length - 1];

    authorizeDeliveryCapability({
      tokenChain: publishChain,
      requiredAction: DELIVERY_CAPABILITIES.TELEMETRY_PUBLISH,
      requiredLatticeScope: input.telemetry_input.lattice_scope,
      requiredResourceScope: publishLeaf?.resource_scope ?? {
        tenant_ids: { mode: 'ALL', values: [] },
        subsystem_ids: { mode: 'EXACT_SET', values: ['S25'] },
        node_prefixes: ['/subsystems/s25'],
        max_blast_radius_tier: 'LOW',
      },
      rootKeySet: input.telemetry_input.root_key_set,
      revocationFrontier: input.telemetry_input.revocation_frontier,
      nowTx: input.telemetry_input.now_tx,
      nowUtcMs: input.telemetry_input.now_utc_ms,
      options,
      ctx,
    });

    if (input.memory_write.memory_class !== 'PROCEDURAL') {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `Anonymized pattern memory_class must be "PROCEDURAL" (got "${String(input.memory_write.memory_class)}")`
      );
    }

    // 1. Evaluate S05 SymbolicGate (INV-DELIV-006)
    let gateResult: SymbolicGateResult;
    try {
      gateResult = neuroSymbolicEngine.EvaluateSymbolicGate(input.pii_gate_input, ctx);
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_DECIDE_UNAUTHORIZED_CAPABILITY') {
        throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', msg);
    }

    if (
      gateResult.vetoed_action_ids.length > 0 ||
      (input.pii_gate_input.candidates.length > 0 && gateResult.admitted_actions.length === 0)
    ) {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `S05::EvaluateSymbolicGate vetoed pattern payload: [${gateResult.vetoed_action_ids.join(', ')}]`
      );
    }

    // 2. Deterministic PII / tenant ID / source URL / credential leak scan (INV-DELIV-006)
    const knownTenantIds: string[] = [];
    if (existing) {
      knownTenantIds.push(existing.tenant_id);
    } else {
      for (const rec of engagements.values()) {
        knownTenantIds.push(rec.tenant_id);
      }
    }

    const memoryLeak = scanForPiiOrTenantLeak(
      input.memory_write.payload,
      knownTenantIds,
      'memory_write.payload'
    );
    if (memoryLeak) {
      throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', memoryLeak);
    }
    for (const candidate of input.pii_gate_input.candidates) {
      const candLeak = scanForPiiOrTenantLeak(
        candidate.payload,
        knownTenantIds,
        `pii_gate_input.candidates[${candidate.action_id}].payload`
      );
      if (candLeak) {
        throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', candLeak);
      }
    }

    // 3. Persist anonymized PROCEDURAL pattern via S08::WriteMemoryEntry
    const memoryCtx: ContractExecutionContext = {
      ...ctx,
      txTime: ctx?.txTime ?? String(input.telemetry_input.now_tx),
      utcNowMs: ctx?.utcNowMs ?? input.telemetry_input.now_utc_ms,
    };
    let writeResult: WriteMemoryEntryResult;
    try {
      writeResult = memoryLedger.WriteMemoryEntry(input.memory_write, memoryCtx);
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_MEM_UNAUTHORIZED_CAPABILITY') {
        throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', msg);
    }

    if (writeResult.quarantined) {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `S08::WriteMemoryEntry quarantined pattern "${input.memory_write.memory_id}"`
      );
    }

    // 4. Emit S21::OutcomeTelemetryEvent (INV-DELIV-007)
    if (input.telemetry_input.team_id !== 'DELIVERY') {
      throwDeliveryError(
        'E_DELIV_PII_OR_TENANT_LEAK',
        `Delivery telemetry team_id must be "DELIVERY" (got "${String(input.telemetry_input.team_id)}")`
      );
    }

    let telemetryEvent: OutcomeTelemetryEvent;
    try {
      telemetryEvent = governanceService.EmitOutcomeTelemetry(input.telemetry_input, ctx);
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_GOV_UNAUTHORIZED_CAPABILITY') {
        throwDeliveryError('E_DELIV_UNAUTHORIZED_CAPABILITY', msg);
      }
      throwDeliveryError('E_DELIV_PII_OR_TENANT_LEAK', msg);
    }

    const outcome: DeliveryTelemetryOutcome = {
      engagement_id: input.engagement_id,
      memory_write_result: deepClone(writeResult),
      telemetry_event: deepClone(telemetryEvent),
    };

    if (existing) {
      existing.telemetry_outcome = deepClone(outcome);
    }

    emitEvent({
      event_id: 'OC-EVT-DELIV-OUTCOME-PUBLISHED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(outcome),
    });

    return deepClone(outcome);
  }

  function evaluateDeliveryAutonomyBudget(
    input: BudgetEvaluationInput,
    ctx?: ContractExecutionContext
  ): BudgetEvaluationResult {
    if (input.autonomy_budget.team_id !== 'DELIVERY') {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        `Delivery autonomy budget team_id must be "DELIVERY" (got "${String(input.autonomy_budget.team_id)}")`
      );
    }
    return governanceService.EvaluateAutonomyBudget(input, ctx);
  }

  function intakeCustomerEngagement(
    input: EngagementIntakeInput,
    ctx?: ContractExecutionContext
  ): EngagementIntakeOutcome {
    let budgetEval: BudgetEvaluationResult | null = null;
    if (input.budget_evaluation) {
      budgetEval = evaluateDeliveryAutonomyBudget(input.budget_evaluation, ctx);
      if (
        budgetEval.verdict === 'DENY_EMERGENCY_FROZEN' ||
        budgetEval.verdict === 'DENY_BUDGET_EXHAUSTED'
      ) {
        throwDeliveryError(
          'E_DELIV_UNAUTHORIZED_CAPABILITY',
          `Engagement intake blocked by S21 AutonomyBudget verdict ${budgetEval.verdict}`
        );
      }
    }
    const workspace = ProvisionTenantMigrationWorkspace(input.workspace_input, ctx);
    const record = engagements.get(workspace.engagement_id);
    if (record) {
      record.budget_evaluation = budgetEval ? deepClone(budgetEval) : null;
    }
    return {
      workspace,
      budget_evaluation: budgetEval ? deepClone(budgetEval) : null,
    };
  }

  function requireCutoverOrchestrator(engagementId: string): {
    record: DeliveryEngagementRecord;
    orchestrator: CutoverOrchestrator;
  } {
    const record = engagements.get(engagementId);
    if (!record) {
      throwDeliveryError(
        'E_DELIV_TENANT_ISOLATION_VIOLATION',
        `Unknown engagement "${engagementId}"`
      );
    }
    const orchestrator =
      options?.cutoverOrchestrator ?? cutoverOrchestratorsByEngagement.get(engagementId);
    if (!orchestrator) {
      throwDeliveryError(
        'E_DELIV_PARITY_GATE_FAILED',
        `Cutover has not been launched for engagement "${engagementId}"`
      );
    }
    return { record, orchestrator };
  }

  function evaluateCutoverShadowTraffic(
    engagementId: string,
    input: EvaluateShadowTrafficInput,
    ctx?: ContractExecutionContext
  ): ShadowEvalWindowReport {
    const { orchestrator } = requireCutoverOrchestrator(engagementId);
    return orchestrator.evaluateShadowTraffic(input, ctx);
  }

  function syncCutoverCdcDelta(
    engagementId: string,
    input: SyncCdcDeltaInput,
    ctx?: ContractExecutionContext
  ): SyncedCdcDeltaOutcome {
    const { record, orchestrator } = requireCutoverOrchestrator(engagementId);
    const cdcReceipt = orchestrator.syncCdcDelta(input, ctx);
    const deltaLifts: DeltaLiftResult[] = [];

    if (record.lift_report && input.delta_batch.events.length > 0) {
      let currentTraceMap = record.lift_report.lift_result.trace_map;
      const tenantChain = resolveAnyTokenChain(record.workspace.tenant_cap_token);
      const { rootKeySet, revocationFrontier } = resolveTrustAnchors(
        options,
        undefined,
        undefined,
        tenantChain
      );
      const s12DeltaCtx = buildAnchoredS12TrustContext({
        baseRootKeySet: rootKeySet,
        baseFrontier: revocationFrontier,
        tokenId: `tok-s25-s12-delta-${record.engagement_id}-${input.now_tx}`,
        actions: ['OC-CAP-LIFT-EXECUTE'],
        latticeScope: record.workspace.lattice_scope,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
      });

      const s12Token =
        options?.s12CapToken ??
        (options?.migrationLifter ? record.workspace.tenant_cap_token : s12DeltaCtx.capToken);

      for (const deltaEvent of input.delta_batch.events) {
        const deltaResult = migrationLifter.applyDelta(
          {
            delta_event: deltaEvent,
            target_branch_id: record.workspace.branch.branch_id,
            prior_trace_map: currentTraceMap,
            lift_policy: {
              dedup_phash_max_hamming: 4,
              dedup_semantic_min_cosine: 0.9,
              overlap_policy: 'REPLACE_SLICE',
              auto_repair_workflow_cycles: false,
              max_workflow_retry_bound: 8,
              drop_policy_rules: [],
            },
            brlc_policy: {
              default_brand: latticeScopeToCoord(record.workspace.lattice_scope).brand,
              default_region: latticeScopeToCoord(record.workspace.lattice_scope).region,
              default_locale: latticeScopeToCoord(record.workspace.lattice_scope).locale,
              default_channel: latticeScopeToCoord(record.workspace.lattice_scope).channel,
              axis_priority: ['B', 'R', 'L', 'C'],
              allow_auto_override_from_route_rank: true,
            },
            valid_window: record.workspace.branch.valid_window_scope,
            revocation_frontier: s12DeltaCtx.revocationFrontier,
            root_key_set: s12DeltaCtx.rootKeySet,
            now_tx: input.now_tx,
            now_utc_ms: input.now_utc_ms,
            eval_time_ns: input.eval_time_ns,
            cap_token: s12Token,
          },
          ctx
        );
        deltaLifts.push(deltaResult);
        currentTraceMap = {
          ...currentTraceMap,
          branch_commit_hash: deltaResult.branch_commit_hash,
        };
      }
    }

    return {
      cdc_receipt: cdcReceipt,
      delta_lifts: deltaLifts,
    };
  }

  function advanceCutoverCohort(
    engagementId: string,
    input: AdvanceCohortInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState {
    const { orchestrator } = requireCutoverOrchestrator(engagementId);
    return orchestrator.advanceCohort(input, ctx);
  }

  function triggerCutoverRollback(
    engagementId: string,
    input: TriggerRollbackInput,
    ctx?: ContractExecutionContext
  ): RollbackAttestation {
    const { record, orchestrator } = requireCutoverOrchestrator(engagementId);
    const attestation = orchestrator.triggerRollback(input, ctx);
    record.workspace.phase = 'ROLLED_BACK';
    return attestation;
  }

  function decommissionCutoverLegacy(
    engagementId: string,
    input: DecommissionLegacyInput,
    ctx?: ContractExecutionContext
  ): DecommissionAttestation {
    const { record, orchestrator } = requireCutoverOrchestrator(engagementId);
    const attestation = orchestrator.decommissionLegacy(input, ctx);
    record.workspace.phase = 'DECOMMISSIONED';
    return attestation;
  }

  return {
    ProvisionTenantMigrationWorkspace,
    AdmitSourceAdapterForDelivery,
    ExecuteTenantIngestAndLift,
    TriageMigrationConflictsAndQuarantines,
    CertifyAndLaunchTenantCutover,
    PublishAnonymizedPatternAndTelemetry,
    intakeCustomerEngagement,
    evaluateDeliveryAutonomyBudget,
    registerSpiAdapter: (adapterId, adapter) => {
      adapterSpiHost.registerAdapter(adapterId, adapter);
    },
    evaluateCutoverShadowTraffic,
    syncCutoverCdcDelta,
    advanceCutoverCohort,
    triggerCutoverRollback,
    decommissionCutoverLegacy,
    getWorkspace: (engagementId) => {
      const rec = engagements.get(engagementId);
      return rec ? deepClone(rec.workspace) : undefined;
    },
    getEngagement: (engagementId) => {
      const rec = engagements.get(engagementId);
      return rec ? deepClone(rec) : undefined;
    },
    getLiftReport: (engagementId) => {
      const rec = engagements.get(engagementId);
      return rec?.lift_report ? deepClone(rec.lift_report) : undefined;
    },
    getTriageReport: (engagementId) => {
      const rec = engagements.get(engagementId);
      return rec?.triage_report ? deepClone(rec.triage_report) : undefined;
    },
    getCutoverOutcome: (engagementId) => {
      const rec = engagements.get(engagementId);
      return rec?.cutover_outcome ? deepClone(rec.cutover_outcome) : undefined;
    },
    getTelemetryOutcome: (engagementId) => {
      const rec = engagements.get(engagementId);
      return rec?.telemetry_outcome ? deepClone(rec.telemetry_outcome) : undefined;
    },
    getEvents: () => events.map((e) => deepClone(e)),
    getHypergraphStore: () => hypergraphStore,
    getLatticeResolver: () => latticeResolver,
    getFsmEngine: () => fsmEngine,
    getProofVerifier: () => proofVerifier,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
    getMemoryLedger: () => memoryLedger,
    getCanonicalIRService: () => canonicalIRService,
    getAdapterSpiHost: () => adapterSpiHost,
    getMigrationLifter: () => migrationLifter,
    getParityProver: () => parityProver,
    getExtensionRegistry: () => extensionRegistry,
    getCutoverOrchestrator: (engagementId) =>
      engagementId
        ? options?.cutoverOrchestrator ?? cutoverOrchestratorsByEngagement.get(engagementId)
        : options?.cutoverOrchestrator,
    getGovernanceService: () => governanceService,
  };
}
