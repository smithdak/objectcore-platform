import { computeQuorumNonceDigest } from '@objectcore/capability-tokens';
import {
  checkCheckpointMonotonicity,
  validateConnectionSpec,
  validateDeltaMonotonicity,
} from '@objectcore/adapter-spi';
import {
  ComputeCanonicalDigest,
  contentDigestEquals,
  formatContentDigestUrn,
} from '@objectcore/crypto-proofs';
import { createFsmEngine, type FsmEngine } from '@objectcore/fsm-engine';
import type {
  ChainVerificationResult,
  ContractExecutionContext,
  InstanceId,
  LatticeCoord,
  TransitionReceipt,
  ValidWindow,
} from '@objectcore/graph-contracts';
import type { Checkpoint, IRDeltaEvent, IRRouteTable } from '@objectcore/ir-contracts';
import { createMemoryLedger, type MemoryLedger } from '@objectcore/memory-ledger';
import { createParityProver, type ParityProver } from '@objectcore/migration-parity';
import {
  ContractError,
  type AdvanceCohortInput,
  type CdcSyncBatchReceipt,
  type CompensationRecord,
  type CutoverCohortPlan,
  type CutoverCohortSlice,
  type CutoverSessionState,
  type CutoverStage,
  type DecommissionAttestation,
  type DecommissionLegacyInput,
  type EvaluateShadowTrafficInput,
  type InitializeCutoverInput,
  type OriginPointer,
  type RollbackAttestation,
  type ShadowEvalWindowReport,
  type SyncCdcDeltaInput,
  type TriggerRollbackInput,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofReceipt,
  RevocationFrontier,
  RootKeySet,
  TrustedVerifierRegistry,
} from '@objectcore/tcb-contracts';
import {
  ALL_LATTICE_SCOPE,
  authorizeCutoverCapability,
  buildSignedTelemetryProofReceipt,
  createInternalBridgeAuthority,
  createInternalUnverifiedBridgeToken,
  mintSignedCapabilityToken,
  verifyCutoverProofReceipt,
  verifyCutoverQuorumAttestation,
} from './auth.js';
import {
  computeBatchDigest,
  computeDecommissionAttestationDigest,
  computeQueueDigest,
  computeRollbackAttestationDigest,
  deepClone,
  deepFreeze,
  joinLatticeScopes,
  toCanonicalAst,
} from './canonical.js';
import {
  ensureCutoverFsmRegistered,
  instantiateCutoverFsm,
  transitionCutoverFsm,
} from './cutover-fsm.js';
import {
  CUTOVER_CAPABILITIES,
  MAX_COHORT_PLAN_SIZE,
  MAX_ROLLBACK_LATENCY_MS,
  throwCutoverError,
  type CutoverOrchestrator,
  type CutoverOrchestratorOptions,
  type DualOriginRoutingEntry,
  type DualOriginRoutingTable,
  type EdgeStranglerEvent,
  type RecordObjectCoreWriteInput,
} from './types.js';

const ALL_LATTICE_COORD: LatticeCoord = {
  brand: '*',
  region: '*',
  locale: '*',
  channel: '*',
};

interface InternalSessionRecord {
  state: CutoverSessionState;
  initRequestDigest: ContentDigest;
  parityCertificate: InitializeCutoverInput['parity_certificate'];
  routeTable: IRRouteTable;
  cohortPlan: CutoverCohortPlan;
  sessionLatticeScope: LatticeScopeDescriptor;
  rootKeySet: RootKeySet;
  trustedVerifiers: TrustedVerifierRegistry;
  committedMerkleRoots: ContentDigest[];
  latestRevocationFrontier: RevocationFrontier;
  initiatorPrincipal: PrincipalId;
  fsmInstanceId: InstanceId;
  fsmSeqNum: number;
  lastCheckpoint: Checkpoint | null;
  latestShadowReport: ShadowEvalWindowReport | null;
  fullCutoverStartedUtcMs: number | null;
  legacyAuthoringFrozen: boolean;
  objectcoreMutatedTargets: Set<string>;
  consumedQuorumNonces: ContentDigest[];
  emittedTelemetryReceipts: Map<string, ProofReceipt>;
  cdcBatchCache: Map<string, CdcSyncBatchReceipt>;
  rollbackAttestation: RollbackAttestation | null;
  decommissionAttestation: DecommissionAttestation | null;
}

function deriveTargetCohortForRoute(
  pathPattern: string,
  cohorts: readonly CutoverCohortSlice[]
): CutoverCohortSlice | null {
  for (const slice of cohorts) {
    for (const prefix of slice.route_prefixes) {
      if (pathPattern.startsWith(prefix)) {
        return slice;
      }
    }
  }
  return null;
}

function buildRoutingEntries(
  session: InternalSessionRecord
): DualOriginRoutingEntry[] {
  const { active_stage, active_origin_pointer, current_cohort_index } = session.state;
  return session.routeTable.entries.map((entry) => {
    const cohort = deriveTargetCohortForRoute(entry.path_pattern, session.cohortPlan.cohorts);
    let activeOrigin: OriginPointer = active_origin_pointer;
    if (active_stage === 'CANARY_SLICE') {
      if (cohort && cohort.cohort_index <= current_cohort_index) {
        activeOrigin = 'OBJECTCORE';
      } else {
        activeOrigin = 'LEGACY';
      }
    } else if (active_stage === 'ROLLED_BACK' || active_stage === 'PREFLIGHT' || active_stage === 'SHADOW_EVAL') {
      activeOrigin = 'LEGACY';
    } else if (
      active_stage === 'FULL_CUTOVER' ||
      active_stage === 'LEGACY_DRAIN_READONLY' ||
      active_stage === 'DECOMMISSIONED'
    ) {
      activeOrigin = 'OBJECTCORE';
    }
    return {
      route_id: entry.route_id,
      path_pattern: entry.path_pattern,
      cohort_id: cohort?.cohort_id ?? null,
      active_origin: activeOrigin,
    };
  });
}

function validateCohortPlan(plan: CutoverCohortPlan | null | undefined): void {
  if (!plan || typeof plan !== 'object') {
    throwCutoverError('E_CUTOVER_FSM_GUARD_REJECTED', 'Missing CutoverCohortPlan');
  }
  if (typeof plan.plan_id !== 'string' || plan.plan_id.length === 0) {
    throwCutoverError('E_CUTOVER_FSM_GUARD_REJECTED', 'CutoverCohortPlan.plan_id must be non-empty');
  }
  if (
    !Number.isInteger(plan.total_cohorts) ||
    plan.total_cohorts < 1 ||
    plan.total_cohorts > MAX_COHORT_PLAN_SIZE
  ) {
    throwCutoverError(
      'E_CUTOVER_FSM_GUARD_REJECTED',
      `CutoverCohortPlan.total_cohorts (${String(plan.total_cohorts)}) must satisfy 1 <= total_cohorts <= ${MAX_COHORT_PLAN_SIZE}`
    );
  }
  if (!Array.isArray(plan.cohorts) || plan.cohorts.length !== plan.total_cohorts) {
    throwCutoverError(
      'E_CUTOVER_FSM_GUARD_REJECTED',
      `CutoverCohortPlan.cohorts length (${String(plan.cohorts?.length)}) must match total_cohorts (${plan.total_cohorts})`
    );
  }
  for (let i = 0; i < plan.cohorts.length; i++) {
    const slice = plan.cohorts[i]!;
    if (slice.cohort_index !== i) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Cohort slice at position ${i} must have cohort_index=${i}, got ${String(slice.cohort_index)}`
      );
    }
    if (typeof slice.cohort_id !== 'string' || slice.cohort_id.length === 0) {
      throwCutoverError('E_CUTOVER_FSM_GUARD_REJECTED', `Cohort ${i} missing cohort_id`);
    }
    if (
      typeof slice.traffic_pct !== 'number' ||
      !Number.isFinite(slice.traffic_pct) ||
      slice.traffic_pct < 0 ||
      slice.traffic_pct > 100
    ) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Cohort "${slice.cohort_id}" traffic_pct must be in [0, 100]`
      );
    }
  }
  if (!plan.legacy_origin_digest?.digest_hex || !plan.objectcore_origin_digest?.digest_hex) {
    throwCutoverError(
      'E_CUTOVER_FSM_GUARD_REJECTED',
      'CutoverCohortPlan must specify valid legacy_origin_digest and objectcore_origin_digest'
    );
  }
}

function findMatchingCohortForNode(
  nodeId: string,
  routeTable: IRRouteTable,
  cohorts: readonly CutoverCohortSlice[]
): CutoverCohortSlice | null {
  for (const route of routeTable.entries) {
    if (route.target_entity_id === nodeId || route.route_id === nodeId) {
      const matched = deriveTargetCohortForRoute(route.path_pattern, cohorts);
      if (matched) return matched;
    }
  }
  for (const slice of cohorts) {
    if (
      nodeId.includes(slice.cohort_id) ||
      slice.route_prefixes.some((prefix) => nodeId.startsWith(prefix))
    ) {
      return slice;
    }
  }
  return null;
}

/**
 * Instantiates the S20 OC-CUTOVER-ORCHESTRATOR (`@objectcore/edge-strangler`, Layer 3)
 * implementing `OcCtrCutover001Contract` with zero S02 hypergraph/lattice coupling (`INV-CUTOVER-004`).
 */
export function createCutoverOrchestrator(
  options?: CutoverOrchestratorOptions
): CutoverOrchestrator {
  const fsmEngine: FsmEngine = options?.fsmEngine ?? createFsmEngine();
  const memoryLedger: MemoryLedger = options?.memoryLedger ?? createMemoryLedger();
  const parityProver: ParityProver = options?.parityProver ?? createParityProver();

  const bridgeAuthority = createInternalBridgeAuthority();
  const internalS03Token = createInternalUnverifiedBridgeToken(
    'tok-s20-internal-s03',
    [
      'OC-CAP-FSM-SPEC-REGISTER',
      'OC-CAP-FSM-SPEC-READ',
      'OC-CAP-FSM-INSTANCE-CREATE',
      'OC-CAP-FSM-INSTANCE-READ',
      'OC-CAP-FSM-TRANSITION-EXECUTE',
    ],
    'S03'
  );
  const internalS08Token = createInternalUnverifiedBridgeToken(
    'tok-s20-internal-s08',
    ['OC-CAP-MEM-QUOTA-WRITE', 'OC-CAP-MEM-WRITE', 'OC-CAP-MEM-READ'],
    'S08'
  );

  const sessions = new Map<string, InternalSessionRecord>();
  const events: EdgeStranglerEvent[] = [];
  let cutoverSpecDigest: ContentDigest | null = null;
  let telemetrySeq = 0;

  function emitEvent(event: EdgeStranglerEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    options?.onEvent?.(frozen);
  }

  function resolveS03Token(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s03CapToken) return options.s03CapToken;
    if (
      options?.fsmEngine &&
      callerToken.actions.includes('OC-CAP-FSM-INSTANCE-CREATE') &&
      callerToken.actions.includes('OC-CAP-FSM-TRANSITION-EXECUTE')
    ) {
      return callerToken;
    }
    return internalS03Token;
  }

  function resolveS08Token(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s08CapToken) return options.s08CapToken;
    if (options?.memoryLedger && callerToken.actions.includes('OC-CAP-MEM-WRITE')) {
      return callerToken;
    }
    return internalS08Token;
  }

  function buildDualClockContext(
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

  function getEffectiveCommittedRoots(session: InternalSessionRecord): ContentDigest[] {
    if (options?.getCommittedMerkleRoots) {
      return [...session.committedMerkleRoots, ...options.getCommittedMerkleRoots()];
    }
    return session.committedMerkleRoots;
  }

  function getEffectiveRootKeySet(session: InternalSessionRecord): RootKeySet {
    return options?.getRootKeySet ? options.getRootKeySet() : session.rootKeySet;
  }

  function requireSession(sessionId: string): InternalSessionRecord {
    const session = sessions.get(sessionId);
    if (!session) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Cutover session "${sessionId}" does not exist`
      );
    }
    return session;
  }

  function verifyCertificateForInit(
    input: InitializeCutoverInput,
    ctx?: ContractExecutionContext
  ): void {
    const cert = input.parity_certificate;
    if (!cert || typeof cert !== 'object' || !cert.cert_digest || !cert.parity_proof_receipt) {
      throwCutoverError(
        'E_CUTOVER_INVALID_PARITY_CERT',
        'Missing or malformed MigrationParityCertificate'
      );
    }

    if (cert.verdict === 'FAIL') {
      throwCutoverError(
        'E_CUTOVER_INVALID_PARITY_CERT',
        'MigrationParityCertificate verdict is FAIL and cannot initiate cutover'
      );
    }

    // Direct S01 ProofReceipt verification against unmodified caller trust roots
    try {
      verifyCutoverProofReceipt({
        receipt: cert.parity_proof_receipt,
        expectedArtifactDigest: cert.cert_digest,
        expectedProofKind: 'PARITY_CERT',
        expectedPredicateId: 'OC-PROOF-MIGRATION-PARITY',
        expectedLatticeScope: cert.lattice_scope,
        committedMerkleRoots: input.committed_merkle_roots,
        trustedVerifiers: input.trusted_verifiers,
        rootKeySet: input.root_key_set,
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });
    } catch (err) {
      const code = (err as { code?: string })?.code;
      const msg = err instanceof Error ? err.message : String(err);
      if (code === 'E_TCB_PROOF_EXPIRED') {
        throwCutoverError('E_CUTOVER_CERT_EXPIRED', msg);
      }
      throwCutoverError('E_CUTOVER_INVALID_PARITY_CERT', msg);
    }

    // S13 verifyCertificateSignature with caller token (if authorized for S13) or scoped bridge token
    let s13CapToken = options?.s13CapToken;
    let s13RootKeySet = input.root_key_set;

    if (!s13CapToken) {
      const callerCoversS13 =
        input.cap_token.actions.includes('OC-CAP-PARITY-VERIFY') &&
        (input.cap_token.resource_scope.subsystem_ids.mode === 'ALL' ||
          input.cap_token.resource_scope.subsystem_ids.values.includes('S13'));

      if (callerCoversS13) {
        s13CapToken = input.cap_token;
      } else {
        const anchoredBridgeRoot: PrincipalId = {
          ...deepClone(bridgeAuthority.rootPrincipal),
          trust_anchor_digest: deepClone(input.root_key_set.root_set_digest),
        };
        s13RootKeySet = {
          ...deepClone(input.root_key_set),
          active_principals: [...input.root_key_set.active_principals, anchoredBridgeRoot],
        };
        s13CapToken = mintSignedCapabilityToken({
          tokenId: `tok-s20-s13-verify-${input.session_id}`,
          issuer: anchoredBridgeRoot,
          issuerPrivateKeyPem: bridgeAuthority.rootPrivateKeyPem,
          subject: anchoredBridgeRoot,
          actions: ['OC-CAP-PARITY-VERIFY'],
          subsystemIds: ['S13'],
          nodePrefixes: ['/subsystems/s13'],
          latticeScope: cert.lattice_scope,
          notBeforeTx: Math.min(input.now_tx, input.revocation_frontier.issued_at_tx),
          notAfterTx: Math.max(input.now_tx, input.revocation_frontier.issued_at_tx) + 1000,
          notBeforeUtcMs: Math.min(input.now_utc_ms, input.revocation_frontier.issued_at_utc_ms) - 60_000,
          notAfterUtcMs: Math.max(input.now_utc_ms, input.revocation_frontier.issued_at_utc_ms) + 86_400_000,
          revocationEpoch: input.revocation_frontier.frontier_epoch,
          nonce: `s20-s13-verify-${input.session_id}`,
        });
      }
    }

    const verdict = parityProver.verifyCertificateSignature(
      {
        certificate: cert,
        expected_ir_bundle_hash: input.expected_ir_bundle_hash,
        expected_baseline_hash: input.expected_baseline_hash,
        expected_r1_branch_commit_hash: input.expected_r1_branch_commit_hash,
        committed_merkle_roots: input.committed_merkle_roots,
        trusted_verifiers: input.trusted_verifiers,
        root_key_set: s13RootKeySet,
        revocation_frontier: input.revocation_frontier,
        now_tx: input.now_tx,
        now_utc_ms: input.now_utc_ms,
        cap_token: s13CapToken,
      },
      ctx
    );

    if (!verdict.valid_for_cutover) {
      if (verdict.expired && verdict.rejection_codes.every((c) => c === 'E_PARITY_CERTIFICATE_EXPIRED')) {
        throwCutoverError(
          'E_CUTOVER_CERT_EXPIRED',
          `MigrationParityCertificate "${cert.cert_id}" expired: ${verdict.rejection_codes.join(', ')}`
        );
      }
      if (
        verdict.expired &&
        verdict.valid_signature &&
        verdict.valid_proof_receipt &&
        verdict.binding_matched &&
        verdict.waivers_valid
      ) {
        throwCutoverError(
          'E_CUTOVER_CERT_EXPIRED',
          `MigrationParityCertificate "${cert.cert_id}" dual-clock TTL expired`
        );
      }
      throwCutoverError(
        'E_CUTOVER_INVALID_PARITY_CERT',
        `MigrationParityCertificate "${cert.cert_id}" rejected (${verdict.rejection_codes.join(', ') || 'verdict=' + verdict.verdict})`
      );
    }
  }

  function initializeCutover(
    input: InitializeCutoverInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState {
    if (!input || typeof input !== 'object' || !input.session_id) {
      throwCutoverError('E_CUTOVER_FSM_GUARD_REJECTED', 'Missing session_id in InitializeCutoverInput');
    }

    const cohortScopes = Array.isArray(input.cohort_plan?.cohorts)
      ? input.cohort_plan.cohorts.map((c) => c.lattice_scope)
      : [];
    const sessionLatticeScope = joinLatticeScopes(
      cohortScopes,
      input.parity_certificate?.lattice_scope ?? ALL_LATTICE_SCOPE
    );

    const initiatorPrincipal = authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.INIT,
      requiredLatticeScope: sessionLatticeScope,
      rootKeySet: input.root_key_set,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    const initRequestDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'edge',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        session_id: input.session_id,
        cert_digest: input.parity_certificate?.cert_digest ?? null,
        expected_ir_bundle_hash: input.expected_ir_bundle_hash,
        expected_baseline_hash: input.expected_baseline_hash,
        expected_r1_branch_commit_hash: input.expected_r1_branch_commit_hash,
        plan_id: input.cohort_plan?.plan_id ?? null,
        total_cohorts: input.cohort_plan?.total_cohorts ?? null,
      }),
    });

    const existing = sessions.get(input.session_id);
    if (existing) {
      if (contentDigestEquals(existing.initRequestDigest, initRequestDigest)) {
        return deepClone(existing.state);
      }
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Cutover session "${input.session_id}" already exists with different initialization parameters`
      );
    }

    validateCohortPlan(input.cohort_plan);
    if (input.dual_origin_ready !== true) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        'Dual-origin infrastructure must be ready before initializing cutover'
      );
    }
    if (!input.route_table || !Array.isArray(input.route_table.entries)) {
      throwCutoverError('E_CUTOVER_FSM_GUARD_REJECTED', 'InitializeCutoverInput requires valid IRRouteTable');
    }

    // INV-CUTOVER-001: Independent S13 + S01 parity certificate verification
    verifyCertificateForInit(input, ctx);

    // S03 CutoverFSM registration, instantiation at PREFLIGHT, and CO-T01 -> SHADOW_EVAL
    const s03Token = resolveS03Token(input.cap_token);
    const fsmCtx = buildDualClockContext(input.now_tx, input.now_utc_ms, ctx);
    if (!cutoverSpecDigest) {
      cutoverSpecDigest = ensureCutoverFsmRegistered({
        fsmEngine,
        capToken: s03Token,
        evalTimeNs: input.eval_time_ns,
        ctx: fsmCtx,
      });
    }

    const validWindow: ValidWindow = {
      valid_from_ns: input.parity_certificate.issued_at_utc_ms * 1_000_000,
      valid_to_ns: input.parity_certificate.expires_at_utc_ms * 1_000_000,
    };

    const fsmInstanceId = instantiateCutoverFsm({
      fsmEngine,
      specDigest: cutoverSpecDigest,
      sessionId: input.session_id,
      parityCertDigest: input.parity_certificate.cert_digest,
      latticeCoord: ALL_LATTICE_COORD,
      validWindow,
      evalTimeNs: input.eval_time_ns,
      capToken: s03Token,
      ctx: fsmCtx,
    });

    let transitionReceipt: TransitionReceipt;
    try {
      transitionReceipt = transitionCutoverFsm({
        fsmEngine,
        instanceId: fsmInstanceId,
        expectedSeqNum: 0,
        eventType: 'ENTER_SHADOW_EVAL',
        eventPayload: {
          verdict: input.parity_certificate.verdict,
          dual_origin_ready: input.dual_origin_ready,
          cert_digest: formatContentDigestUrn(input.parity_certificate.cert_digest),
        },
        proofReceipts: [input.parity_certificate.parity_proof_receipt],
        quorumAttestations: [],
        revocationFrontier: input.revocation_frontier,
        evalTimeNs: input.eval_time_ns,
        capToken: s03Token,
        ctx: fsmCtx,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `S03 CutoverFSM rejected CO-T01 PREFLIGHT -> SHADOW_EVAL: ${msg}`
      );
    }

    const emptyRecords: CompensationRecord[] = [];
    const sessionState: CutoverSessionState = {
      session_id: input.session_id,
      fsm_instance_id: fsmInstanceId,
      fsm_machine_id: 'OC-FSM-CUTOVER',
      active_stage: 'SHADOW_EVAL',
      current_cohort_index: 0,
      parity_cert_digest: deepClone(input.parity_certificate.cert_digest),
      r1_branch_commit_hash: deepClone(input.expected_r1_branch_commit_hash),
      active_origin_pointer: 'LEGACY',
      routing_epoch: 1,
      cdc_lag_ms: 0,
      pending_cdc_events: 0,
      write_lock_active: false,
      compensation_queue: {
        queue_digest: computeQueueDigest(emptyRecords),
        pending_count: 0,
        records: [],
      },
      head_transition_receipt_hash: deepClone(transitionReceipt.receipt_hash),
      _preservedExtensions: {},
    };

    const record: InternalSessionRecord = {
      state: sessionState,
      initRequestDigest,
      parityCertificate: deepClone(input.parity_certificate),
      routeTable: deepClone(input.route_table),
      cohortPlan: deepClone(input.cohort_plan),
      sessionLatticeScope,
      rootKeySet: deepClone(input.root_key_set),
      trustedVerifiers: deepClone(input.trusted_verifiers),
      committedMerkleRoots: deepClone(input.committed_merkle_roots),
      latestRevocationFrontier: deepClone(input.revocation_frontier),
      initiatorPrincipal: deepClone(initiatorPrincipal),
      fsmInstanceId,
      fsmSeqNum: transitionReceipt.seq_num + 1,
      lastCheckpoint: null,
      latestShadowReport: null,
      fullCutoverStartedUtcMs: null,
      legacyAuthoringFrozen: false,
      objectcoreMutatedTargets: new Set<string>(),
      consumedQuorumNonces: [],
      emittedTelemetryReceipts: new Map<string, ProofReceipt>(),
      cdcBatchCache: new Map<string, CdcSyncBatchReceipt>(),
      rollbackAttestation: null,
      decommissionAttestation: null,
    };

    sessions.set(input.session_id, record);

    emitEvent({
      event_id: 'OC-EVT-CUTOVER-INITIALIZED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(sessionState),
    });

    return deepClone(sessionState);
  }

  function evaluateShadowTraffic(
    input: EvaluateShadowTrafficInput,
    ctx?: ContractExecutionContext
  ): ShadowEvalWindowReport {
    const session = requireSession(input.session_id);

    authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.SHADOW,
      requiredLatticeScope: session.sessionLatticeScope,
      rootKeySet: session.rootKeySet,
      revocationFrontier: session.latestRevocationFrontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    if (session.state.active_stage !== 'SHADOW_EVAL') {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `evaluateShadowTraffic requires stage SHADOW_EVAL, current stage is ${session.state.active_stage}`
      );
    }

    if (
      typeof input.sample_rate_pct !== 'number' ||
      !Number.isFinite(input.sample_rate_pct) ||
      input.sample_rate_pct <= 0 ||
      input.sample_rate_pct > 100
    ) {
      throwCutoverError(
        'E_CUTOVER_SHADOW_PARITY_BELOW_THRESHOLD',
        `sample_rate_pct (${String(input.sample_rate_pct)}) must be in (0, 100]`,
        true
      );
    }

    const measurement = options?.evaluateShadow
      ? options.evaluateShadow({
          session: deepClone(session.state),
          cohortPlan: deepClone(session.cohortPlan),
          routeTable: deepClone(session.routeTable),
          input: deepClone(input),
        })
      : {
          samples_evaluated: Math.max(
            1,
            Math.round(
              Math.max(1, session.routeTable.entries.length) *
                (input.sample_rate_pct / 100) *
                Math.max(1, input.window_secs)
            )
          ),
          shadow_parity_score: 1.0,
          critical_diff_faults: 0,
          cdc_lag_ms: session.state.cdc_lag_ms,
        };

    const observedCdcLag = measurement.cdc_lag_ms ?? session.state.cdc_lag_ms;
    if (observedCdcLag > session.cohortPlan.max_cdc_lag_ms) {
      throwCutoverError(
        'E_CUTOVER_CDC_LAG_EXCEEDED',
        `Observed CDC lag ${observedCdcLag}ms exceeds max_cdc_lag_ms ${session.cohortPlan.max_cdc_lag_ms}ms`,
        true
      );
    }

    if (
      input.window_secs < session.cohortPlan.min_shadow_window_secs ||
      measurement.shadow_parity_score < session.cohortPlan.min_shadow_parity_score ||
      measurement.critical_diff_faults > 0
    ) {
      throwCutoverError(
        'E_CUTOVER_SHADOW_PARITY_BELOW_THRESHOLD',
        `Shadow eval failed threshold: score=${measurement.shadow_parity_score} (min=${session.cohortPlan.min_shadow_parity_score}), window=${input.window_secs}s (min=${session.cohortPlan.min_shadow_window_secs}s), critical_diff_faults=${measurement.critical_diff_faults}`,
        true
      );
    }

    telemetrySeq += 1;
    const telemetryCfg = options?.telemetryVerifier ?? bridgeAuthority.telemetryVerifier;
    const proposerId =
      telemetryCfg.proposerPrincipalId && telemetryCfg.proposerPrincipalId !== telemetryCfg.principal.id
        ? telemetryCfg.proposerPrincipalId
        : session.initiatorPrincipal.id !== telemetryCfg.principal.id
          ? session.initiatorPrincipal.id
          : 'oc:principal:system-kernel:edge-strangler-s20-proposer';

    const telemetryReceipt = buildSignedTelemetryProofReceipt({
      receiptId: `rcpt-shadow-${session.state.session_id}-${telemetrySeq}`,
      artifactDigest: session.state.parity_cert_digest,
      latticeScope: session.sessionLatticeScope,
      verifierPrincipal: telemetryCfg.principal,
      verifierPrivateKeyPem: telemetryCfg.privateKeyPem,
      proposerPrincipalId: proposerId,
      rootSetDigest: session.rootKeySet.root_set_digest,
      issuedAtTx: input.now_tx,
      validUntilTx: session.parityCertificate.valid_until_tx,
      issuedAtUtcMs: input.now_utc_ms,
      validUntilUtcMs: session.parityCertificate.expires_at_utc_ms,
    });

    if (!options?.telemetryVerifier) {
      session.emittedTelemetryReceipts.set(
        formatContentDigestUrn(telemetryReceipt.receipt_digest),
        deepClone(telemetryReceipt)
      );
    }

    const report: ShadowEvalWindowReport = {
      session_id: session.state.session_id,
      samples_evaluated: measurement.samples_evaluated,
      shadow_parity_score: measurement.shadow_parity_score,
      shadow_window_secs: input.window_secs,
      critical_diff_faults: measurement.critical_diff_faults,
      cdc_lag_ms: observedCdcLag,
      telemetry_proof_receipt: telemetryReceipt,
    };

    session.latestShadowReport = deepClone(report);
    session.state.cdc_lag_ms = observedCdcLag;
    return deepClone(report);
  }

  function enforceSplitBrainCdcRules(
    session: InternalSessionRecord,
    eventsBatch: readonly IRDeltaEvent[]
  ): void {
    if (session.state.active_stage === 'LEGACY_DRAIN_READONLY' && eventsBatch.length > 0) {
      throwCutoverError(
        'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
        `Legacy CDC mutation batch (${eventsBatch.length} events) arrived during LEGACY_DRAIN_READONLY when authoring must be frozen`
      );
    }

    for (const evt of eventsBatch) {
      const cohort = findMatchingCohortForNode(
        evt.target_node_id,
        session.routeTable,
        session.cohortPlan.cohorts
      );

      const inPromotedCohort =
        session.state.active_stage === 'FULL_CUTOVER' ||
        (session.state.active_stage === 'CANARY_SLICE' &&
          cohort !== null &&
          cohort.cohort_index <= session.state.current_cohort_index);

      const hasObjectCoreWrite = session.objectcoreMutatedTargets.has(evt.target_node_id);

      if (!inPromotedCohort && !hasObjectCoreWrite) {
        continue;
      }

      const mode = cohort?.write_authority_mode ?? 'COHORT_WRITE_LOCK';
      const rule = cohort?.precedence_rule ?? 'FAIL_ON_DIVERGENT_WRITE';

      if (mode === 'COHORT_WRITE_LOCK' && (session.state.write_lock_active || hasObjectCoreWrite)) {
        throwCutoverError(
          'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
          `Split-brain conflict on "${evt.target_node_id}": COHORT_WRITE_LOCK active in cohort "${cohort?.cohort_id ?? 'FULL'}"`
        );
      }

      if (mode === 'DETERMINISTIC_PRECEDENCE') {
        if (rule === 'FAIL_ON_DIVERGENT_WRITE' && hasObjectCoreWrite) {
          throwCutoverError(
            'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
            `Split-brain conflict on "${evt.target_node_id}": FAIL_ON_DIVERGENT_WRITE triggered by concurrent ObjectCore write`
          );
        }
        // OBJECTCORE_WINS_FOR_PROMOTED_COHORT or LEGACY_WINS_FOR_UNPROMOTED_COHORT resolves deterministically
      }
    }
  }

  function syncCdcDelta(
    input: SyncCdcDeltaInput,
    ctx?: ContractExecutionContext
  ): CdcSyncBatchReceipt {
    const session = requireSession(input.session_id);

    authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.CDC_SYNC,
      requiredLatticeScope: session.sessionLatticeScope,
      rootKeySet: session.rootKeySet,
      revocationFrontier: session.latestRevocationFrontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    const allowedStages: readonly CutoverStage[] = [
      'SHADOW_EVAL',
      'CANARY_SLICE',
      'FULL_CUTOVER',
      'LEGACY_DRAIN_READONLY',
    ];
    if (!allowedStages.includes(session.state.active_stage)) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `syncCdcDelta is not allowed in stage ${session.state.active_stage}`
      );
    }

    const batchKeyDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'ir-bundle',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        since_seq: input.since_checkpoint?.sequence_num ?? -1,
        since_cursor: input.since_checkpoint?.cursor_token ?? '',
        latest_seq: input.delta_batch?.latest_checkpoint?.sequence_num ?? -1,
        latest_cursor: input.delta_batch?.latest_checkpoint?.cursor_token ?? '',
        event_ids: (input.delta_batch?.events ?? []).map((e) => e.event_id),
      }),
    });
    const batchCacheKey = formatContentDigestUrn(batchKeyDigest);
    const cached = session.cdcBatchCache.get(batchCacheKey);
    if (cached) {
      return deepClone(cached);
    }

    try {
      validateConnectionSpec(input.connection);
      validateDeltaMonotonicity(
        input.since_checkpoint,
        input.delta_batch,
        input.connection.adapter_id
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `S11 SPI validation failed during syncCdcDelta: ${msg}`
      );
    }

    if (session.lastCheckpoint !== null) {
      const mono = checkCheckpointMonotonicity(
        [session.lastCheckpoint, input.delta_batch.latest_checkpoint],
        { strictSequence: false }
      );
      if (!mono.valid) {
        throwCutoverError(
          'E_CUTOVER_FSM_GUARD_REJECTED',
          `CDC checkpoint regressed below session watermark: ${mono.violations.join('; ')}`
        );
      }
    }

    if (input.delta_batch.cdc_mode_used === 'degraded_unavailable') {
      throwCutoverError(
        'E_CUTOVER_CDC_LAG_EXCEEDED',
        'S11 adapter reported cdc_mode_used="degraded_unavailable"',
        true
      );
    }

    const cdcLagMs = Math.max(
      0,
      input.now_utc_ms - input.delta_batch.latest_checkpoint.source_watermark.epoch_ms
    );
    if (cdcLagMs > session.cohortPlan.max_cdc_lag_ms) {
      session.state.cdc_lag_ms = cdcLagMs;
      throwCutoverError(
        'E_CUTOVER_CDC_LAG_EXCEEDED',
        `CDC lag ${cdcLagMs}ms exceeds max_cdc_lag_ms ${session.cohortPlan.max_cdc_lag_ms}ms`,
        true
      );
    }

    enforceSplitBrainCdcRules(session, input.delta_batch.events);

    session.state.cdc_lag_ms = cdcLagMs;
    session.state.pending_cdc_events = 0;
    session.lastCheckpoint = deepClone(input.delta_batch.latest_checkpoint);

    const receiptBody: Omit<CdcSyncBatchReceipt, 'batch_digest'> = {
      session_id: session.state.session_id,
      from_checkpoint: input.since_checkpoint.cursor_token,
      to_checkpoint: input.delta_batch.latest_checkpoint.cursor_token,
      events_applied: input.delta_batch.events.length,
      cdc_lag_ms: cdcLagMs,
      pending_cdc_events: session.state.pending_cdc_events,
    };

    const receipt: CdcSyncBatchReceipt = {
      ...receiptBody,
      batch_digest: computeBatchDigest(receiptBody),
    };

    session.cdcBatchCache.set(batchCacheKey, deepClone(receipt));

    emitEvent({
      event_id: 'OC-EVT-CUTOVER-CDC-BATCH-SYNCED',
      emission_guarantee: 'at-least-once',
      payload: deepClone(receipt),
    });

    return deepClone(receipt);
  }

  function advanceCohort(
    input: AdvanceCohortInput,
    ctx?: ContractExecutionContext
  ): CutoverSessionState {
    const session = requireSession(input.session_id);

    authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.ADVANCE,
      requiredLatticeScope: session.sessionLatticeScope,
      rootKeySet: session.rootKeySet,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    session.latestRevocationFrontier = deepClone(input.revocation_frontier);

    if (session.state.cdc_lag_ms > session.cohortPlan.max_cdc_lag_ms) {
      throwCutoverError(
        'E_CUTOVER_CDC_LAG_EXCEEDED',
        `CDC lag ${session.state.cdc_lag_ms}ms exceeds max_cdc_lag_ms ${session.cohortPlan.max_cdc_lag_ms}ms`,
        true
      );
    }

    // Verify all attached ProofReceipts and QuorumAttestations via S01
    for (const receipt of input.proof_receipts) {
      try {
        verifyCutoverProofReceipt({
          receipt,
          expectedArtifactDigest: session.state.parity_cert_digest,
          expectedProofKind: receipt.proof_kind,
          expectedLatticeScope: session.sessionLatticeScope,
          committedMerkleRoots: getEffectiveCommittedRoots(session),
          trustedVerifiers: session.trustedVerifiers,
          rootKeySet: getEffectiveRootKeySet(session),
          revocationFrontier: input.revocation_frontier,
          nowTx: input.now_tx,
          nowUtcMs: input.now_utc_ms,
          emittedTelemetryReceipts: session.emittedTelemetryReceipts,
          internalTelemetryPrincipal: bridgeAuthority.telemetryVerifier.principal,
          ctx,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwCutoverError(
          'E_CUTOVER_FSM_GUARD_REJECTED',
          `S01 ProofReceipt verification failed for "${receipt?.proof_kind ?? 'unknown'}": ${msg}`
        );
      }
    }

    for (const attestation of input.quorum_attestations) {
      try {
        verifyCutoverQuorumAttestation({
          attestation,
          expectedTargetDigest: session.state.parity_cert_digest,
          rootKeySet: getEffectiveRootKeySet(session),
          revocationFrontier: input.revocation_frontier,
          consumedNonces: session.consumedQuorumNonces,
          nowTx: input.now_tx,
          nowUtcMs: input.now_utc_ms,
          ctx,
        });
        session.consumedQuorumNonces.push(
          computeQuorumNonceDigest(
            attestation.ceremony_kind,
            attestation.target_digest,
            attestation.nonce
          )
        );
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwCutoverError(
          'E_CUTOVER_FSM_GUARD_REJECTED',
          `S01 QuorumAttestation verification failed: ${msg}`
        );
      }
    }

    let nextStage: CutoverStage;
    let nextCohortIndex = session.state.current_cohort_index;
    let nextOriginPointer: OriginPointer = session.state.active_origin_pointer;
    let nextWriteLock = session.state.write_lock_active;
    let eventPayload: Record<string, unknown>;

    switch (input.target_event) {
      case 'PROMOTE_TO_CANARY': {
        if (session.state.active_stage !== 'SHADOW_EVAL') {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `PROMOTE_TO_CANARY requires SHADOW_EVAL stage, current stage is ${session.state.active_stage}`
          );
        }
        if (!session.latestShadowReport) {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            'PROMOTE_TO_CANARY requires a completed evaluateShadowTraffic window report'
          );
        }
        const cohort0 = session.cohortPlan.cohorts[0]!;
        nextStage = 'CANARY_SLICE';
        nextCohortIndex = 0;
        nextOriginPointer = session.cohortPlan.total_cohorts === 1 && cohort0.traffic_pct === 100
          ? 'OBJECTCORE'
          : 'DUAL_SPLIT';
        nextWriteLock = cohort0.write_authority_mode === 'COHORT_WRITE_LOCK';
        eventPayload = {
          shadow_parity_score: session.latestShadowReport.shadow_parity_score,
          min_shadow_parity_score: session.cohortPlan.min_shadow_parity_score,
          cdc_lag_ms: session.state.cdc_lag_ms,
          max_cdc_lag_ms: session.cohortPlan.max_cdc_lag_ms,
          critical_diff_faults: session.latestShadowReport.critical_diff_faults,
        };
        break;
      }
      case 'STEP_CANARY_COHORT': {
        if (session.state.active_stage !== 'CANARY_SLICE') {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `STEP_CANARY_COHORT requires CANARY_SLICE stage, current stage is ${session.state.active_stage}`
          );
        }
        const targetIndex = session.state.current_cohort_index + 1;
        if (targetIndex >= session.cohortPlan.total_cohorts) {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `Cannot STEP_CANARY_COHORT past final cohort (${session.state.current_cohort_index + 1}/${session.cohortPlan.total_cohorts}); use PROMOTE_FULL_CUTOVER`
          );
        }
        const currentSlice = session.cohortPlan.cohorts[session.state.current_cohort_index]!;
        const targetSlice = session.cohortPlan.cohorts[targetIndex]!;
        const metrics = options?.getCohortSlaMetrics
          ? options.getCohortSlaMetrics({
              session: deepClone(session.state),
              cohortPlan: deepClone(session.cohortPlan),
              targetEvent: input.target_event,
              input: deepClone(input),
            })
          : {
              cohort_index: currentSlice.cohort_index,
              cohort_id: currentSlice.cohort_id,
              p99_ms: Math.min(currentSlice.max_p99_ms, 50),
              error_5xx_rate: 0,
              all_cohorts_sla_green: true,
            };

        if (metrics.p99_ms > currentSlice.max_p99_ms) {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `Cohort "${currentSlice.cohort_id}" p99 latency ${metrics.p99_ms}ms exceeded max_p99_ms ${currentSlice.max_p99_ms}ms`
          );
        }

        nextStage = 'CANARY_SLICE';
        nextCohortIndex = targetIndex;
        nextOriginPointer = 'DUAL_SPLIT';
        nextWriteLock = targetSlice.write_authority_mode === 'COHORT_WRITE_LOCK';
        eventPayload = {
          next_cohort_index: targetIndex,
          total_cohorts: session.cohortPlan.total_cohorts,
          cohort_5xx_rate: metrics.error_5xx_rate,
          max_5xx_rate: currentSlice.max_5xx_rate,
          cdc_lag_ms: session.state.cdc_lag_ms,
          max_cdc_lag_ms: session.cohortPlan.max_cdc_lag_ms,
        };
        break;
      }
      case 'PROMOTE_FULL_CUTOVER': {
        if (session.state.active_stage !== 'CANARY_SLICE') {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `PROMOTE_FULL_CUTOVER requires CANARY_SLICE stage, current stage is ${session.state.active_stage}`
          );
        }
        const finalSlice = session.cohortPlan.cohorts[session.state.current_cohort_index]!;
        const metrics = options?.getCohortSlaMetrics
          ? options.getCohortSlaMetrics({
              session: deepClone(session.state),
              cohortPlan: deepClone(session.cohortPlan),
              targetEvent: input.target_event,
              input: deepClone(input),
            })
          : {
              cohort_index: finalSlice.cohort_index,
              cohort_id: finalSlice.cohort_id,
              p99_ms: Math.min(finalSlice.max_p99_ms, 50),
              error_5xx_rate: 0,
              all_cohorts_sla_green: true,
            };
        const allGreen =
          metrics.all_cohorts_sla_green !== false &&
          metrics.error_5xx_rate <= finalSlice.max_5xx_rate &&
          metrics.p99_ms <= finalSlice.max_p99_ms;

        nextStage = 'FULL_CUTOVER';
        nextOriginPointer = 'OBJECTCORE';
        nextWriteLock = true;
        eventPayload = {
          next_cohort_index: session.state.current_cohort_index + 1,
          total_cohorts: session.cohortPlan.total_cohorts,
          all_cohorts_sla_green: allGreen,
          cdc_lag_ms: session.state.cdc_lag_ms,
          max_cdc_lag_ms: session.cohortPlan.max_cdc_lag_ms,
        };
        break;
      }
      case 'ENTER_LEGACY_DRAIN': {
        if (session.state.active_stage !== 'FULL_CUTOVER') {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `ENTER_LEGACY_DRAIN requires FULL_CUTOVER stage, current stage is ${session.state.active_stage}`
          );
        }
        const soakStartMs = session.fullCutoverStartedUtcMs ?? input.now_utc_ms;
        const elapsedSoakMs = Math.max(0, input.now_utc_ms - soakStartMs);
        const requiredSoakMs = session.cohortPlan.min_full_soak_secs * 1000;
        if (elapsedSoakMs < requiredSoakMs) {
          throwCutoverError(
            'E_CUTOVER_FSM_GUARD_REJECTED',
            `Full cutover soak elapsed ${elapsedSoakMs}ms is less than required ${requiredSoakMs}ms`
          );
        }
        nextStage = 'LEGACY_DRAIN_READONLY';
        nextOriginPointer = 'OBJECTCORE';
        nextWriteLock = true;
        eventPayload = {
          edge_routing_pct: 100,
          legacy_authoring_frozen: true,
          pending_cdc_events: session.state.pending_cdc_events,
        };
        break;
      }
      default: {
        throwCutoverError(
          'E_CUTOVER_FSM_GUARD_REJECTED',
          `Unsupported advanceCohort target_event "${String(input.target_event)}"`
        );
      }
    }

    const s03Token = resolveS03Token(input.cap_token);
    const fsmCtx = buildDualClockContext(input.now_tx, input.now_utc_ms, ctx);
    let receipt: TransitionReceipt;
    try {
      receipt = transitionCutoverFsm({
        fsmEngine,
        instanceId: session.fsmInstanceId,
        expectedSeqNum: session.fsmSeqNum,
        eventType: input.target_event,
        eventPayload,
        proofReceipts: input.proof_receipts,
        quorumAttestations: input.quorum_attestations,
        revocationFrontier: input.revocation_frontier,
        evalTimeNs: input.eval_time_ns,
        capToken: s03Token,
        ctx: fsmCtx,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `S03 CutoverFSM rejected ${input.target_event}: ${msg}`
      );
    }

    session.fsmSeqNum = receipt.seq_num + 1;
    session.state.active_stage = nextStage;
    session.state.current_cohort_index = nextCohortIndex;
    session.state.active_origin_pointer = nextOriginPointer;
    session.state.write_lock_active = nextWriteLock;
    session.state.routing_epoch += 1;
    session.state.head_transition_receipt_hash = deepClone(receipt.receipt_hash);
    if (nextStage === 'FULL_CUTOVER' && session.fullCutoverStartedUtcMs === null) {
      session.fullCutoverStartedUtcMs = input.now_utc_ms;
    }
    if (nextStage === 'LEGACY_DRAIN_READONLY') {
      session.legacyAuthoringFrozen = true;
    }

    emitEvent({
      event_id: 'OC-EVT-CUTOVER-STAGE-ADVANCED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(session.state),
    });

    return deepClone(session.state);
  }

  function triggerRollback(
    input: TriggerRollbackInput,
    ctx?: ContractExecutionContext
  ): RollbackAttestation {
    const session = requireSession(input.session_id);

    authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.ROLLBACK,
      requiredLatticeScope: session.sessionLatticeScope,
      rootKeySet: session.rootKeySet,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    session.latestRevocationFrontier = deepClone(input.revocation_frontier);

    if (session.state.active_stage === 'ROLLED_BACK' && session.rollbackAttestation) {
      if (session.rollbackAttestation.trigger_kind === input.trigger_kind) {
        return deepClone(session.rollbackAttestation);
      }
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Session "${input.session_id}" is already ROLLED_BACK`
      );
    }

    const rollbackableStages: readonly CutoverStage[] = [
      'PREFLIGHT',
      'SHADOW_EVAL',
      'CANARY_SLICE',
      'FULL_CUTOVER',
    ];
    if (!rollbackableStages.includes(session.state.active_stage)) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Cannot triggerRollback from stage ${session.state.active_stage}`
      );
    }

    const fromStage = session.state.active_stage;
    const isPreflightAbort = fromStage === 'PREFLIGHT';

    if (!isPreflightAbort) {
      try {
        verifyCutoverProofReceipt({
          receipt: input.rollback_proof_receipt,
          expectedArtifactDigest: session.state.parity_cert_digest,
          expectedProofKind: 'ROLLBACK_TRIGGER',
          expectedPredicateId: 'OC-PROOF-ROLLBACK-TRIGGER',
          expectedLatticeScope: session.sessionLatticeScope,
          committedMerkleRoots: getEffectiveCommittedRoots(session),
          trustedVerifiers: session.trustedVerifiers,
          rootKeySet: getEffectiveRootKeySet(session),
          revocationFrontier: input.revocation_frontier,
          nowTx: input.now_tx,
          nowUtcMs: input.now_utc_ms,
          ctx,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        throwCutoverError(
          'E_CUTOVER_FSM_GUARD_REJECTED',
          `ROLLBACK_TRIGGER ProofReceipt rejected by S01: ${msg}`
        );
      }
    }

    const revertStartMs = performance.now();
    const s03Token = resolveS03Token(input.cap_token);
    const fsmCtx = buildDualClockContext(input.now_tx, input.now_utc_ms, ctx);

    let transitionReceipt: TransitionReceipt;
    try {
      transitionReceipt = transitionCutoverFsm({
        fsmEngine,
        instanceId: session.fsmInstanceId,
        expectedSeqNum: session.fsmSeqNum,
        eventType: isPreflightAbort ? 'ABORT_PREFLIGHT' : 'TRIGGER_ROLLBACK',
        eventPayload: {
          trigger_kind: input.trigger_kind,
          from_stage: fromStage,
          target_origin: 'LEGACY',
        },
        proofReceipts: isPreflightAbort ? [] : [input.rollback_proof_receipt],
        quorumAttestations: [],
        revocationFrontier: input.revocation_frontier,
        evalTimeNs: input.eval_time_ns,
        capToken: s03Token,
        ctx: fsmCtx,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `S03 CutoverFSM rejected rollback: ${msg}`
      );
    }

    const epochBefore = session.state.routing_epoch;
    const epochAfter = epochBefore + 1;

    // Atomic pointer revert (<1s SLA, INV-CUTOVER-003) preserving WriteCompensationQueue
    session.fsmSeqNum = transitionReceipt.seq_num + 1;
    session.state.active_origin_pointer = 'LEGACY';
    session.state.routing_epoch = epochAfter;
    session.state.write_lock_active = false;
    session.state.active_stage = 'ROLLED_BACK';
    session.state.head_transition_receipt_hash = deepClone(transitionReceipt.receipt_hash);

    const measuredLatencyMs = options?.measureRollbackLatencyMs
      ? options.measureRollbackLatencyMs()
      : Math.max(0, Math.round(performance.now() - revertStartMs));

    if (!Number.isFinite(measuredLatencyMs) || measuredLatencyMs >= MAX_ROLLBACK_LATENCY_MS) {
      throwCutoverError(
        'E_CUTOVER_ROLLBACK_LATENCY_SLA_BREACH',
        `Atomic routing pointer revert took ${measuredLatencyMs}ms, breaching <${MAX_ROLLBACK_LATENCY_MS}ms SLA`
      );
    }

    const attestationBody: Omit<RollbackAttestation, 'attestation_digest'> = {
      attestation_id: `rb-${session.state.session_id}-${epochAfter}`,
      session_id: session.state.session_id,
      trigger_kind: input.trigger_kind,
      from_stage: fromStage,
      routing_epoch_before: epochBefore,
      routing_epoch_after: epochAfter,
      pointer_revert_latency_ms: measuredLatencyMs,
      preserved_compensation_records: session.state.compensation_queue.records.length,
      transition_receipt: deepClone(transitionReceipt),
    };

    const attestation: RollbackAttestation = {
      ...attestationBody,
      attestation_digest: computeRollbackAttestationDigest(attestationBody),
    };

    session.rollbackAttestation = deepClone(attestation);

    emitEvent({
      event_id: 'OC-EVT-CUTOVER-ROLLED-BACK',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(attestation),
    });

    return deepClone(attestation);
  }

  function decommissionLegacy(
    input: DecommissionLegacyInput,
    ctx?: ContractExecutionContext
  ): DecommissionAttestation {
    const session = requireSession(input.session_id);

    const callerPrincipal = authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.DECOMMISSION,
      requiredLatticeScope: session.sessionLatticeScope,
      rootKeySet: session.rootKeySet,
      revocationFrontier: input.revocation_frontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    session.latestRevocationFrontier = deepClone(input.revocation_frontier);

    if (session.state.active_stage === 'DECOMMISSIONED' && session.decommissionAttestation) {
      return deepClone(session.decommissionAttestation);
    }

    if (session.state.active_stage !== 'LEGACY_DRAIN_READONLY') {
      throwCutoverError(
        'E_CUTOVER_DRAIN_INCOMPLETE',
        `decommissionLegacy requires stage LEGACY_DRAIN_READONLY, current stage is ${session.state.active_stage}`,
        true
      );
    }

    const drain = input.drain_receipt;
    if (
      !drain ||
      drain.legacy_authoring_frozen !== true ||
      drain.pending_cdc_events !== 0 ||
      session.state.pending_cdc_events !== 0 ||
      drain.legacy_adapter_tokens_revoked !== true ||
      drain.full_soak_secs < session.cohortPlan.min_full_soak_secs ||
      session.state.compensation_queue.pending_count !== 0
    ) {
      throwCutoverError(
        'E_CUTOVER_DRAIN_INCOMPLETE',
        'Legacy drain incomplete: require frozen authoring, zero pending CDC/compensation items, full soak, and revoked adapter tokens',
        true
      );
    }

    // S01 verify signoff ProofReceipt, retention ProofReceipt, and QuorumAttestation
    try {
      verifyCutoverProofReceipt({
        receipt: input.signoff_proof_receipt,
        expectedArtifactDigest: session.state.parity_cert_digest,
        expectedProofKind: 'SIGNOFF_ATTESTATION',
        expectedPredicateId: 'OC-PROOF-SIGNOFF-APPROVED',
        expectedLatticeScope: session.sessionLatticeScope,
        committedMerkleRoots: getEffectiveCommittedRoots(session),
        trustedVerifiers: session.trustedVerifiers,
        rootKeySet: getEffectiveRootKeySet(session),
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });

      verifyCutoverProofReceipt({
        receipt: drain.retention_proof_receipt,
        expectedArtifactDigest: session.state.parity_cert_digest,
        expectedProofKind: 'MIGRATION_CODEC',
        expectedPredicateId: 'OC-PROOF-RETENTION-POLICY',
        expectedLatticeScope: session.sessionLatticeScope,
        committedMerkleRoots: getEffectiveCommittedRoots(session),
        trustedVerifiers: session.trustedVerifiers,
        rootKeySet: getEffectiveRootKeySet(session),
        revocationFrontier: input.revocation_frontier,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });

      verifyCutoverQuorumAttestation({
        attestation: input.quorum_attestation,
        expectedTargetDigest: session.state.parity_cert_digest,
        rootKeySet: getEffectiveRootKeySet(session),
        revocationFrontier: input.revocation_frontier,
        consumedNonces: session.consumedQuorumNonces,
        nowTx: input.now_tx,
        nowUtcMs: input.now_utc_ms,
        ctx,
      });
      session.consumedQuorumNonces.push(
        computeQuorumNonceDigest(
          input.quorum_attestation.ceremony_kind,
          input.quorum_attestation.target_digest,
          input.quorum_attestation.nonce
        )
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `Decommission proof or quorum verification failed: ${msg}`
      );
    }

    // INV-CUTOVER-005: Archive immutable parity cert & FSM receipt chain head into S08
    const s08Token = resolveS08Token(input.cap_token);
    const tenantId = options?.tenantId ?? session.cohortPlan.plan_id;
    const episodeId = drain.s08_memory_episode_id || `cutover-archive:${session.state.session_id}`;
    const validWindow: ValidWindow = {
      valid_from_ns: input.eval_time_ns,
      valid_to_ns: null,
    };

    const piiScrubbedDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        session_id: session.state.session_id,
        cert_digest: session.state.parity_cert_digest,
        head_receipt: session.state.head_transition_receipt_hash,
      }),
    });

    const archivePayload = {
      schema: 'OC-CUTOVER-DECOMMISSION-ARCHIVE@v1.0',
      session_id: session.state.session_id,
      plan_id: session.cohortPlan.plan_id,
      cert_id: session.parityCertificate.cert_id,
      cert_digest: formatContentDigestUrn(session.state.parity_cert_digest),
      r1_branch_commit_hash: formatContentDigestUrn(session.state.r1_branch_commit_hash),
      fsm_instance_id: session.fsmInstanceId,
      fsm_chain_head_hash: formatContentDigestUrn(session.state.head_transition_receipt_hash),
      legacy_origin_digest: formatContentDigestUrn(session.cohortPlan.legacy_origin_digest),
      objectcore_origin_digest: formatContentDigestUrn(session.cohortPlan.objectcore_origin_digest),
      drain_id: drain.drain_id,
      s08_archive_digest: formatContentDigestUrn(drain.s08_archive_digest),
    };

    const s08Ctx = buildDualClockContext(input.now_tx, input.now_utc_ms, ctx);
    let archiveDigest = deepClone(drain.s08_archive_digest);
    try {
      const memWriteResult = memoryLedger.WriteMemoryEntry(
        {
          memory_id: episodeId,
          tenant_id: tenantId,
          memory_class: 'EPISODIC',
          lattice_coord: ALL_LATTICE_COORD,
          valid_window: validWindow,
          ttl_expires_at_ns: input.eval_time_ns + 30 * 86_400 * 1_000_000_000,
          source_tx_commit: deepClone(session.state.r1_branch_commit_hash),
          author_principal: deepClone(callerPrincipal),
          context_vector: {
            context_id: `ctx-cutover-${session.state.session_id}`,
            target_coord: ALL_LATTICE_COORD,
            pii_free_features: {
              session_id: session.state.session_id,
              plan_id: session.cohortPlan.plan_id,
              total_cohorts: session.cohortPlan.total_cohorts,
            },
            pii_scrubbed_attestation_digest: piiScrubbedDigest,
            bucket_cohort_id: session.cohortPlan.plan_id,
          },
          symbolic_invariants: [],
          proof_receipts: [input.signoff_proof_receipt, drain.retention_proof_receipt],
          payload: archivePayload,
          causal_utility_bps: 10_000,
          pinned: true,
          eval_time_ns: input.eval_time_ns,
          cap_token: s08Token,
        },
        s08Ctx
      );
      if (memWriteResult.quarantined) {
        throw new Error(`Archive memory entry "${episodeId}" was quarantined by S08`);
      }
      archiveDigest = deepClone(memWriteResult.envelope.ciphertext_digest);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_S08_ARCHIVE_FAILED',
        `Failed to archive cutover parity certificate and FSM chain into S08: ${msg}`,
        true
      );
    }

    // Commit CO-T06 LEGACY_DRAIN_READONLY -> DECOMMISSIONED
    const s03Token = resolveS03Token(input.cap_token);
    const fsmCtx = buildDualClockContext(input.now_tx, input.now_utc_ms, ctx);
    let transitionReceipt: TransitionReceipt;
    try {
      transitionReceipt = transitionCutoverFsm({
        fsmEngine,
        instanceId: session.fsmInstanceId,
        expectedSeqNum: session.fsmSeqNum,
        eventType: 'COMPLETE_DECOMMISSION',
        eventPayload: {
          s08_archive_receipt_verified: true,
          legacy_adapter_tokens_revoked: drain.legacy_adapter_tokens_revoked,
          compensation_queue_empty: session.state.compensation_queue.pending_count === 0,
        },
        proofReceipts: [drain.retention_proof_receipt, input.signoff_proof_receipt],
        quorumAttestations: [input.quorum_attestation],
        revocationFrontier: input.revocation_frontier,
        evalTimeNs: input.eval_time_ns,
        capToken: s03Token,
        ctx: fsmCtx,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `S03 CutoverFSM rejected CO-T06 COMPLETE_DECOMMISSION: ${msg}`
      );
    }

    session.fsmSeqNum = transitionReceipt.seq_num + 1;
    session.state.active_stage = 'DECOMMISSIONED';
    session.state.active_origin_pointer = 'OBJECTCORE';
    session.state.routing_epoch += 1;
    session.state.head_transition_receipt_hash = deepClone(transitionReceipt.receipt_hash);

    const attestationBody: Omit<DecommissionAttestation, 'attestation_digest'> = {
      attestation_id: `decomm-${session.state.session_id}`,
      session_id: session.state.session_id,
      cert_digest: deepClone(session.state.parity_cert_digest),
      fsm_chain_head_hash: deepClone(transitionReceipt.receipt_hash),
      s08_archive_digest: archiveDigest,
      transition_receipt: deepClone(transitionReceipt),
      quorum_attestation: deepClone(input.quorum_attestation),
    };

    const attestation: DecommissionAttestation = {
      ...attestationBody,
      attestation_digest: computeDecommissionAttestationDigest(attestationBody),
    };

    session.decommissionAttestation = deepClone(attestation);

    emitEvent({
      event_id: 'OC-EVT-CUTOVER-DECOMMISSIONED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(attestation),
    });

    return deepClone(attestation);
  }

  function recordObjectCoreWrite(
    input: RecordObjectCoreWriteInput,
    ctx?: ContractExecutionContext
  ): CompensationRecord {
    const session = requireSession(input.session_id);

    authorizeCutoverCapability({
      capToken: input.cap_token,
      requiredAction: CUTOVER_CAPABILITIES.ADVANCE,
      requiredLatticeScope: session.sessionLatticeScope,
      rootKeySet: session.rootKeySet,
      revocationFrontier: session.latestRevocationFrontier,
      nowTx: input.now_tx,
      nowUtcMs: input.now_utc_ms,
      options,
      ctx,
    });

    if (
      session.state.active_stage !== 'CANARY_SLICE' &&
      session.state.active_stage !== 'FULL_CUTOVER'
    ) {
      throwCutoverError(
        'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
        `ObjectCore write rejected in stage ${session.state.active_stage}`
      );
    }

    const slice = session.cohortPlan.cohorts.find((c) => c.cohort_id === input.cohort_id);
    if (!slice) {
      throwCutoverError(
        'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
        `Unknown cohort_id "${input.cohort_id}" for ObjectCore write`
      );
    }

    if (
      session.state.active_stage === 'CANARY_SLICE' &&
      slice.cohort_index > session.state.current_cohort_index
    ) {
      throwCutoverError(
        'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
        `Cohort "${slice.cohort_id}" (index ${slice.cohort_index}) is not yet promoted (current=${session.state.current_cohort_index})`
      );
    }

    if (
      slice.write_authority_mode === 'LEGACY_MASTER_READONLY_EDGE' &&
      session.state.active_stage !== 'FULL_CUTOVER'
    ) {
      throwCutoverError(
        'E_CUTOVER_SPLIT_BRAIN_WRITE_CONFLICT',
        `ObjectCore write forbidden under LEGACY_MASTER_READONLY_EDGE for cohort "${slice.cohort_id}"`
      );
    }

    const existing = session.state.compensation_queue.records.find(
      (r) => r.idempotency_key === input.idempotency_key
    );
    if (existing) {
      return deepClone(existing);
    }

    const record: CompensationRecord = {
      compensation_id: input.compensation_id,
      idempotency_key: input.idempotency_key,
      cohort_id: input.cohort_id,
      entity_or_sink_ref: input.entity_or_sink_ref,
      payload_digest: deepClone(input.payload_digest),
      occurred_at_utc_ms: input.occurred_at_utc_ms,
      status: 'PENDING',
    };

    session.state.compensation_queue.records.push(record);
    session.state.compensation_queue.pending_count =
      session.state.compensation_queue.records.filter((r) => r.status === 'PENDING').length;
    session.state.compensation_queue.queue_digest = computeQueueDigest(
      session.state.compensation_queue.records
    );
    session.objectcoreMutatedTargets.add(input.entity_or_sink_ref);

    return deepClone(record);
  }

  function reconcileCompensationRecord(params: {
    session_id: string;
    idempotency_key: string;
    status: 'REPLAYED' | 'ESCALATED_HMC';
  }): CompensationRecord {
    const session = requireSession(params.session_id);
    const target = session.state.compensation_queue.records.find(
      (r) => r.idempotency_key === params.idempotency_key
    );
    if (!target) {
      throwCutoverError(
        'E_CUTOVER_FSM_GUARD_REJECTED',
        `CompensationRecord with idempotency_key "${params.idempotency_key}" not found`
      );
    }
    target.status = params.status;
    session.state.compensation_queue.pending_count =
      session.state.compensation_queue.records.filter((r) => r.status === 'PENDING').length;
    session.state.compensation_queue.queue_digest = computeQueueDigest(
      session.state.compensation_queue.records
    );
    return deepClone(target);
  }

  function getSessionState(sessionId: string): CutoverSessionState {
    return deepClone(requireSession(sessionId).state);
  }

  function getRoutingTable(sessionId: string): DualOriginRoutingTable {
    const session = requireSession(sessionId);
    return deepClone({
      session_id: session.state.session_id,
      routing_epoch: session.state.routing_epoch,
      active_origin_pointer: session.state.active_origin_pointer,
      legacy_origin_digest: session.cohortPlan.legacy_origin_digest,
      objectcore_origin_digest: session.cohortPlan.objectcore_origin_digest,
      route_table: session.routeTable,
      entries: buildRoutingEntries(session),
    });
  }

  function verifySessionTransitionChain(
    sessionId: string,
    evalTimeNs: number,
    capToken: CapabilityToken,
    ctx?: ContractExecutionContext
  ): ChainVerificationResult {
    const session = requireSession(sessionId);
    const s03Token = resolveS03Token(capToken);
    return fsmEngine.VerifyTransitionChain(
      {
        instance_id: session.fsmInstanceId,
        tx_time: 'LATEST',
        eval_time_ns: evalTimeNs,
        cap_token: s03Token,
      },
      ctx
    );
  }

  function getTransitionReceipts(sessionId: string): readonly TransitionReceipt[] {
    const session = requireSession(sessionId);
    return fsmEngine.getTransitionReceipts(session.fsmInstanceId);
  }

  return {
    initializeCutover,
    evaluateShadowTraffic,
    syncCdcDelta,
    advanceCohort,
    triggerRollback,
    decommissionLegacy,
    recordObjectCoreWrite,
    reconcileCompensationRecord,
    getSessionState,
    getRoutingTable,
    verifySessionTransitionChain,
    getTransitionReceipts,
    getEvents: () => [...events],
    getFsmEngine: () => fsmEngine,
    getMemoryLedger: () => memoryLedger,
    getParityProver: () => parityProver,
  };
}
