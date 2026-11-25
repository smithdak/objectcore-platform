import {
  computeCapabilityTokenDigest,
  type CapabilityTokenBody,
} from '@objectcore/capability-tokens';
import { contentDigestEquals, isLatticeScopeRefinedBy } from '@objectcore/crypto-proofs';
import { createFsmEngine, type FsmEngine } from '@objectcore/fsm-engine';
import type {
  ContractExecutionContext,
  LatticeCoord,
  ResolvedProjection,
} from '@objectcore/graph-contracts';
import { createHypergraphStore, type HypergraphStore } from '@objectcore/hypergraph-core';
import {
  createNeuroSymbolicEngine,
  validatePiiFreeContext,
  type NeuroSymbolicEngine,
} from '@objectcore/neuro-symbolic-engine';
import type {
  AdjudicateQuarantineRequest,
  CompactionReport,
  ConfigureMemoryQuotaRequest,
  CryptoEraseExpiredRequest,
  ErasureAttestation,
  ErasureReason,
  GetQuotaTelemetryRequest,
  MemoryClass,
  MemoryEnvelopeRef,
  MemoryId,
  MemoryQuotaPolicy,
  MemoryRetrievalResult,
  QuarantineDossier,
  QuarantineMemoryRequest,
  QuotaUtilizationReport,
  RetrievedMemoryEntry,
  RetrieveMemoriesRequest,
  ScoreAndCompactRequest,
  WriteMemoryEntryRequest,
  WriteMemoryEntryResult,
} from '@objectcore/protocol-contracts';
import type {
  CapabilityToken,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
} from '@objectcore/tcb-contracts';
import {
  ComputeCanonicalDigest,
  createDefaultKernelIdentity,
} from '@objectcore/tcb-kernel';
import {
  ALL_LATTICE_SCOPE,
  authorizeMemoryCapability,
  buildExactLatticeScope,
  expandLatticeCoordToScope,
  resolveEvalTimestamps,
  resolveTrustAnchors,
  verifyMemoryProofReceipt,
} from './auth.js';
import {
  compareUtf16,
  computeEnvelopeDigest,
  computePolicyDigest,
  computeRetrievalResultDigest,
  deepClone,
  deepFreeze,
  findPiiViolation,
  toCanonicalAst,
} from './canonical.js';
import { createSignedErasureAttestation, CryptoSlabStore } from './crypto-slab.js';
import {
  ensureLifecycleSpecRegistered,
  instantiateMemoryLifecycleFsm,
  transitionMemoryLifecycleFsm,
} from './lifecycle-fsm.js';
import {
  detectMemoryPoisoning,
  extractAssertionValue,
  extractTopicKeys,
} from './poisoning.js';
import { computeScoreMicros, DEFAULT_DECAY_HALF_LIFE_NS } from './scoring.js';
import {
  throwMemoryError,
  type MemoryLedger,
  type MemoryLedgerEvent,
  type MemoryLedgerOptions,
  type StoredMemoryRecord,
} from './types.js';

const MAX_RETRIEVAL_RESULTS = 64;

const DEFAULT_MAX_ENTRIES = 1024;
const DEFAULT_MAX_BYTES = 16 * 1024 * 1024;
const DEFAULT_MAX_TTL_NS = 30 * 86_400 * 1_000_000_000;
const DEFAULT_TARGET_WATERMARK_BPS = 8000;

const S08_SYSTEM_PRINCIPAL: PrincipalId = {
  principal_class: 'SYSTEM_KERNEL',
  id: 'oc:principal:system-kernel:memory-ledger-s08',
  key_id: 'memory-ledger-s08-k1',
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

function createInternalBridgeToken(tokenId: string, actions: string[]): CapabilityToken {
  const body: CapabilityTokenBody = {
    token_id: tokenId,
    issuer: S08_SYSTEM_PRINCIPAL,
    subject: S08_SYSTEM_PRINCIPAL,
    actions,
    lattice_scope: deepClone(ALL_LATTICE_SCOPE),
    resource_scope: {
      tenant_ids: { mode: 'ALL', values: [] },
      subsystem_ids: { mode: 'ALL', values: [] },
      node_prefixes: ['*'],
      max_blast_radius_tier: 'CRITICAL',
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
  return {
    ...body,
    token_digest: computeCapabilityTokenDigest(body),
    signature: {
      sig_alg: 'ed25519',
      key_id: S08_SYSTEM_PRINCIPAL.key_id,
      key_epoch: S08_SYSTEM_PRINCIPAL.key_epoch,
      signature_hex: 'a'.repeat(128),
    },
  };
}

function isValidNonZeroDigest(digest: ContentDigest | null | undefined): boolean {
  if (!digest || typeof digest !== 'object') return false;
  if (digest.alg !== 'blake3-256' && digest.alg !== 'sha2-256') return false;
  if (typeof digest.digest_hex !== 'string' || !/^[0-9a-f]{64}$/i.test(digest.digest_hex)) {
    return false;
  }
  return !/^0{64}$/.test(digest.digest_hex);
}

function scopeSpecificityScore(scope: LatticeScopeDescriptor): number {
  let score = 0;
  for (const axis of [scope.brand, scope.region, scope.locale, scope.channel]) {
    if (axis.mode === 'EXACT_SET') {
      score += 1000 - Math.min(axis.values.length, 999);
    }
  }
  return score;
}

function serializeEnvelopeNodePayload(envelope: MemoryEnvelopeRef): Record<string, unknown> {
  return toCanonicalAst({
    schema_urn: 'OC-SCHEMA-MEM-MemoryEnvelopeRef@v1.0',
    envelope,
  }) as Record<string, unknown>;
}

/**
 * Instantiates the S08 Bounded Institutional Memory Ledger implementing
 * OC-CTR-MEM-001 (quotas, fixed-point decay, crypto-erasure) and
 * OC-CTR-MEM-002 (provenance-pinned writes, S03 quarantine, bounded retrieval).
 */
export function createMemoryLedger(options?: MemoryLedgerOptions): MemoryLedger {
  const store: HypergraphStore = options?.hypergraphStore ?? createHypergraphStore();
  const fsmEngine: FsmEngine =
    options?.fsmEngine ??
    createFsmEngine({
      hypergraphStore: store,
      s02CapToken: options?.s02CapToken,
    });
  const neuroSymbolicEngine: NeuroSymbolicEngine =
    options?.neuroSymbolicEngine ??
    createNeuroSymbolicEngine({
      hypergraphStore: store,
      s02CapToken: options?.s02CapToken,
    });

  const slabStore = new CryptoSlabStore();

  const internalS02Token = createInternalBridgeToken('tok-s08-internal-s02', [
    'OC-CAP-GRAPH-READ',
    'OC-CAP-GRAPH-WRITE',
  ]);
  const internalS03Token = createInternalBridgeToken('tok-s08-internal-s03', [
    'OC-CAP-FSM-SPEC-REGISTER',
    'OC-CAP-FSM-SPEC-READ',
    'OC-CAP-FSM-INSTANCE-CREATE',
    'OC-CAP-FSM-INSTANCE-READ',
    'OC-CAP-FSM-TRANSITION-EXECUTE',
  ]);
  const internalS05Token = createInternalBridgeToken('tok-s08-internal-s05', [
    'OC-CAP-DECIDE-GATE',
  ]);

  interface PolicyEntry {
    policy: MemoryQuotaPolicy;
    order: number;
    s02AssertionId: ContentDigest;
  }

  const policiesByKey = new Map<string, PolicyEntry>();
  const recordsById = new Map<MemoryId, StoredMemoryRecord>();
  const erasureAttestations: ErasureAttestation[] = [];
  const events: MemoryLedgerEvent[] = [];

  let policyOrderCounter = 0;
  let nonceCounter = 0;
  let currentTxSeq = 0;
  let lifecycleSpecDigest: ContentDigest | null = null;

  function nextNonce(prefix: string): string {
    nonceCounter += 1;
    return `s08-${prefix}-${nonceCounter}`;
  }

  function emitEvent(event: MemoryLedgerEvent): void {
    const frozen = deepFreeze(deepClone(event));
    events.push(frozen);
    if (options?.onEvent) {
      options.onEvent(frozen);
    }
  }

  function resolveS02WriteToken(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s02CapToken) return options.s02CapToken;
    if (options?.hypergraphStore && callerToken.actions.includes('OC-CAP-GRAPH-WRITE')) {
      return callerToken;
    }
    return internalS02Token;
  }

  function resolveS02ReadToken(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s02CapToken) return options.s02CapToken;
    if (options?.hypergraphStore && callerToken.actions.includes('OC-CAP-GRAPH-READ')) {
      return callerToken;
    }
    return internalS02Token;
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

  function resolveS05Token(callerToken: CapabilityToken): CapabilityToken {
    if (options?.s05CapToken) return options.s05CapToken;
    if (options?.neuroSymbolicEngine && callerToken.actions.includes('OC-CAP-DECIDE-GATE')) {
      return callerToken;
    }
    return internalS05Token;
  }

  function isCoordRefinedBy(narrow: LatticeCoord, wide: LatticeCoord): boolean {
    if (options?.latticeRegistry) {
      return options.latticeRegistry.isCoordLessOrEqual(narrow, wide);
    }
    if (options?.isAxisRefinedBy) {
      return (
        options.isAxisRefinedBy('B', narrow.brand, wide.brand) &&
        options.isAxisRefinedBy('R', narrow.region, wide.region) &&
        options.isAxisRefinedBy('L', narrow.locale, wide.locale) &&
        options.isAxisRefinedBy('C', narrow.channel, wide.channel)
      );
    }
    return (
      (wide.brand === '*' || narrow.brand === wide.brand) &&
      (wide.region === '*' || narrow.region === wide.region) &&
      (wide.locale === '*' || narrow.locale === wide.locale) &&
      (wide.channel === '*' || narrow.channel === wide.channel)
    );
  }

  function isCoordWithinScope(coord: LatticeCoord, scope: LatticeScopeDescriptor): boolean {
    const coordScope = buildExactLatticeScope(coord);
    if (isLatticeScopeRefinedBy(coordScope, scope)) {
      return true;
    }
    if (options?.latticeRegistry) {
      const expanded = options.latticeRegistry.expandRequiredLatticeScope(coord, scope);
      return isLatticeScopeRefinedBy(expanded, scope);
    }
    return false;
  }

  function makeDefaultPolicy(
    tenantId: string,
    memoryClass: MemoryClass,
    latticeScope: LatticeScopeDescriptor
  ): MemoryQuotaPolicy {
    const body = {
      policy_id: `default-${tenantId}-${memoryClass.toLowerCase()}`,
      tenant_id: tenantId,
      memory_class: memoryClass,
      lattice_scope: deepClone(latticeScope),
      max_entries: DEFAULT_MAX_ENTRIES,
      max_bytes: DEFAULT_MAX_BYTES,
      max_ttl_ns: DEFAULT_MAX_TTL_NS,
      decay_half_life_ns: DEFAULT_DECAY_HALF_LIFE_NS,
      target_watermark_bps: DEFAULT_TARGET_WATERMARK_BPS,
    };
    return {
      ...body,
      policy_digest: computePolicyDigest(body),
    };
  }

  function resolvePolicyForScope(
    tenantId: string,
    memoryClass: MemoryClass,
    targetScope: LatticeScopeDescriptor
  ): MemoryQuotaPolicy {
    let best: PolicyEntry | null = null;
    let bestScore = -1;

    for (const entry of policiesByKey.values()) {
      const p = entry.policy;
      if (p.tenant_id !== tenantId || p.memory_class !== memoryClass) continue;
      if (!isLatticeScopeRefinedBy(targetScope, p.lattice_scope)) continue;

      const spec = scopeSpecificityScore(p.lattice_scope);
      if (spec > bestScore || (spec === bestScore && best && entry.order > best.order)) {
        best = entry;
        bestScore = spec;
      }
    }

    return best ? deepClone(best.policy) : makeDefaultPolicy(tenantId, memoryClass, targetScope);
  }

  function resolvePolicyForCoord(
    tenantId: string,
    memoryClass: MemoryClass,
    coord: LatticeCoord
  ): MemoryQuotaPolicy {
    let best: PolicyEntry | null = null;
    let bestScore = -1;

    for (const entry of policiesByKey.values()) {
      const p = entry.policy;
      if (p.tenant_id !== tenantId || p.memory_class !== memoryClass) continue;
      if (!isCoordWithinScope(coord, p.lattice_scope)) continue;

      const spec = scopeSpecificityScore(p.lattice_scope);
      if (spec > bestScore || (spec === bestScore && best && entry.order > best.order)) {
        best = entry;
        bestScore = spec;
      }
    }

    return best
      ? deepClone(best.policy)
      : makeDefaultPolicy(tenantId, memoryClass, buildExactLatticeScope(coord));
  }

  function computeUtilization(
    tenantId: string,
    memoryClass: MemoryClass,
    latticeScope: LatticeScopeDescriptor
  ): {
    activeEntries: number;
    quarantinedEntries: number;
    activeBytes: number;
    quarantinedBytes: number;
    matchingRecords: StoredMemoryRecord[];
  } {
    let activeEntries = 0;
    let quarantinedEntries = 0;
    let activeBytes = 0;
    let quarantinedBytes = 0;
    const matchingRecords: StoredMemoryRecord[] = [];

    for (const rec of recordsById.values()) {
      if (rec.envelope.tenant_id !== tenantId || rec.envelope.memory_class !== memoryClass) {
        continue;
      }
      if (!isCoordWithinScope(rec.envelope.lattice_coord, latticeScope)) {
        continue;
      }
      if (rec.envelope.status === 'ACTIVE') {
        activeEntries += 1;
        activeBytes += rec.envelope.byte_size;
        matchingRecords.push(rec);
      } else if (rec.envelope.status === 'QUARANTINED') {
        quarantinedEntries += 1;
        quarantinedBytes += rec.envelope.byte_size;
        matchingRecords.push(rec);
      }
    }

    return {
      activeEntries,
      quarantinedEntries,
      activeBytes,
      quarantinedBytes,
      matchingRecords,
    };
  }

  function cryptoEraseRecordsBatch(params: {
    targets: StoredMemoryRecord[];
    reason: ErasureReason;
    evalTimeNs: number;
    callerToken: CapabilityToken;
    proofReceipts?: AdjudicateQuarantineRequest['adjudication_proof'][];
    ctx?: ContractExecutionContext;
  }): ErasureAttestation {
    const { targets, reason, evalTimeNs, callerToken, proofReceipts = [], ctx } = params;
    const s02Token = resolveS02WriteToken(callerToken);
    const s03Token = resolveS03Token(callerToken);
    const anchors = resolveTrustAnchors(options);

    const sortedTargets = [...targets].sort((a, b) =>
      compareUtf16(a.envelope.memory_id, b.envelope.memory_id)
    );

    const erasedIds: MemoryId[] = [];
    const keySlotIds: string[] = [];
    let lastTxSeq = currentTxSeq;

    for (const rec of sortedTargets) {
      slabStore.shredAndReclaim(rec.envelope.key_slot_id);

      const fsmState = fsmEngine.GetInstanceState(
        {
          instance_id: rec.envelope.fsm_instance_id,
          tx_time: 'LATEST',
          eval_time_ns: evalTimeNs,
          cap_token: s03Token,
        },
        ctx
      );
      if (!fsmState.active_config.includes('CRYPTO_ERASED')) {
        transitionMemoryLifecycleFsm({
          fsmEngine,
          instanceId: rec.envelope.fsm_instance_id,
          eventType: 'MEM_CRYPTO_ERASE',
          eventPayload: {
            memory_id: rec.envelope.memory_id,
            reason,
          },
          proofReceipts,
          revocationFrontier: anchors.revocationFrontier,
          evalTimeNs,
          capToken: s03Token,
          ctx,
        });
      }

      rec.envelope.status = 'CRYPTO_ERASED';
      if (reason === 'POISON_CONFIRMED') {
        rec.poisonConfirmed = true;
      }

      const supReceipt = store.SupersedeAssertion(
        {
          branch_id: 'trunk',
          target_assertion_id: rec.s02AssertionId,
          replacement_node: {
            node_id: `mem-env:${rec.envelope.memory_id}`,
            node_kind: 'MemoryEnvelopeRef',
            payload: serializeEnvelopeNodePayload(rec.envelope),
            supersedes_assertion: rec.s02AssertionId,
          },
          reason_code: `CRYPTO_ERASE_${reason}`,
          request_nonce: nextNonce(`erase-sup-${rec.envelope.memory_id}`),
          eval_time_ns: evalTimeNs,
          cap_token: s02Token,
        },
        ctx
      );

      rec.s02AssertionId = supReceipt.assertion_ids[0];
      currentTxSeq = supReceipt.tx_seq;
      lastTxSeq = supReceipt.tx_seq;
      rec.history.push({ txSeq: supReceipt.tx_seq, status: 'CRYPTO_ERASED' });

      erasedIds.push(rec.envelope.memory_id);
      keySlotIds.push(rec.envelope.key_slot_id);
    }

    const attestation = createSignedErasureAttestation({
      erasedMemoryIds: erasedIds,
      keySlotIds,
      reason,
      erasedAtTx: lastTxSeq + 1,
      erasedAtNs: evalTimeNs,
      kernelPrincipal:
        options?.kernelPrincipal ??
        createDefaultKernelIdentity(anchors.rootKeySet?.root_set_digest).principal,
      kernelSigningOptions: options?.kernelSigningOptions,
    });

    const attReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `mem-erasure:${attestation.attestation_id}`,
            node_kind: 'ErasureAttestation',
            payload: toCanonicalAst(attestation) as Record<string, unknown>,
            supersedes_assertion: null,
          },
        ],
        edges: [],
        valid_window: { valid_from_ns: evalTimeNs, valid_to_ns: null },
        lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextNonce(`erase-att-${attestation.attestation_id}`),
        eval_time_ns: evalTimeNs,
        cap_token: s02Token,
      },
      ctx
    );
    currentTxSeq = attReceipt.tx_seq;

    for (const rec of sortedTargets) {
      rec.erasureAttestation = attestation;
    }

    erasureAttestations.push(deepClone(attestation));
    emitEvent({
      event_id: 'OC-EVT-MEM-CRYPTO-ERASED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(attestation),
    });

    return attestation;
  }

  function compactQuotaEnvelope(params: {
    tenantId: string;
    memoryClass: MemoryClass;
    latticeScope: LatticeScopeDescriptor;
    policy: MemoryQuotaPolicy;
    evalTimeNs: number;
    callerToken: CapabilityToken;
    targetEntriesOverride?: number;
    targetBytesOverride?: number;
    ctx?: ContractExecutionContext;
  }): CompactionReport {
    const {
      tenantId,
      memoryClass,
      latticeScope,
      policy,
      evalTimeNs,
      callerToken,
      targetEntriesOverride,
      targetBytesOverride,
      ctx,
    } = params;

    const initialUtil = computeUtilization(tenantId, memoryClass, latticeScope);
    const evaluatedCount = initialUtil.matchingRecords.length;

    const poisonConfirmedTargets: StoredMemoryRecord[] = [];
    const ttlExpiredTargets: StoredMemoryRecord[] = [];
    const validWindowExpiredTargets: StoredMemoryRecord[] = [];
    const remainingActiveUnpinned: Array<{ rec: StoredMemoryRecord; scoreMicros: number }> = [];

    let remainingCount = 0;
    let remainingBytes = 0;

    for (const rec of initialUtil.matchingRecords) {
      if (rec.envelope.status === 'QUARANTINED' && rec.poisonConfirmed) {
        poisonConfirmedTargets.push(rec);
        continue;
      }
      if (rec.envelope.ttl_expires_at_ns <= evalTimeNs) {
        ttlExpiredTargets.push(rec);
        continue;
      }
      if (
        rec.envelope.valid_window.valid_to_ns !== null &&
        rec.envelope.valid_window.valid_to_ns <= evalTimeNs
      ) {
        validWindowExpiredTargets.push(rec);
        continue;
      }

      remainingCount += 1;
      remainingBytes += rec.envelope.byte_size;

      if (rec.envelope.status === 'ACTIVE' && !rec.envelope.pinned) {
        const scoreMicros = computeScoreMicros({
          causalUtilityBps: rec.envelope.causal_utility_bps,
          pinned: false,
          validFromNs: rec.envelope.valid_window.valid_from_ns,
          evalTimeNs,
          decayHalfLifeNs: policy.decay_half_life_ns,
        });
        remainingActiveUnpinned.push({ rec, scoreMicros });
      }
    }

    let evictedCount = 0;
    let reclaimedBytes = 0;
    let lastAttestation: ErasureAttestation | null = null;

    const eraseBuckets: Array<{ reason: ErasureReason; targets: StoredMemoryRecord[] }> = [
      { reason: 'POISON_CONFIRMED', targets: poisonConfirmedTargets },
      { reason: 'TTL_EXPIRED', targets: ttlExpiredTargets },
      { reason: 'VALID_WINDOW_EXPIRED', targets: validWindowExpiredTargets },
    ];

    for (const bucket of eraseBuckets) {
      if (bucket.targets.length > 0) {
        lastAttestation = cryptoEraseRecordsBatch({
          targets: bucket.targets,
          reason: bucket.reason,
          evalTimeNs,
          callerToken,
          ctx,
        });
        evictedCount += bucket.targets.length;
        for (const r of bucket.targets) {
          reclaimedBytes += r.envelope.byte_size;
        }
      }
    }

    const watermarkTargetEntries = Math.floor(
      (policy.max_entries * policy.target_watermark_bps) / 10_000
    );
    const watermarkTargetBytes = Math.floor(
      (policy.max_bytes * policy.target_watermark_bps) / 10_000
    );
    const targetEntries =
      targetEntriesOverride !== undefined
        ? Math.min(watermarkTargetEntries, targetEntriesOverride)
        : watermarkTargetEntries;
    const targetBytes =
      targetBytesOverride !== undefined
        ? Math.min(watermarkTargetBytes, targetBytesOverride)
        : watermarkTargetBytes;

    const quotaExhaustedBeforeEviction =
      remainingCount >= policy.max_entries || remainingBytes >= policy.max_bytes;
    const aboveTargetWatermark =
      remainingCount > targetEntries || remainingBytes > targetBytes;

    if (
      (quotaExhaustedBeforeEviction || aboveTargetWatermark) &&
      remainingActiveUnpinned.length > 0
    ) {
      // Deterministic (score_micros ASC, memory_id ASC) eviction order (Spec 08 §2.1)
      remainingActiveUnpinned.sort((a, b) => {
        if (a.scoreMicros !== b.scoreMicros) {
          return a.scoreMicros - b.scoreMicros;
        }
        return compareUtf16(a.rec.envelope.memory_id, b.rec.envelope.memory_id);
      });

      const quotaEvictionTargets: StoredMemoryRecord[] = [];
      for (const candidate of remainingActiveUnpinned) {
        if (remainingCount <= targetEntries && remainingBytes <= targetBytes) {
          break;
        }
        quotaEvictionTargets.push(candidate.rec);
        remainingCount -= 1;
        remainingBytes -= candidate.rec.envelope.byte_size;
      }

      if (quotaEvictionTargets.length > 0) {
        lastAttestation = cryptoEraseRecordsBatch({
          targets: quotaEvictionTargets,
          reason: 'QUOTA_EVICTION',
          evalTimeNs,
          callerToken,
          ctx,
        });
        evictedCount += quotaEvictionTargets.length;
        for (const r of quotaEvictionTargets) {
          reclaimedBytes += r.envelope.byte_size;
        }
      }
    }

    return {
      evaluated_count: evaluatedCount,
      evicted_count: evictedCount,
      reclaimed_bytes: reclaimedBytes,
      erasure_attestation: lastAttestation,
      remaining_entries: remainingCount,
      remaining_bytes: remainingBytes,
    };
  }

  function ConfigureMemoryQuota(
    input: ConfigureMemoryQuotaRequest,
    ctx?: ContractExecutionContext
  ): MemoryQuotaPolicy {
    if (!input || typeof input !== 'object' || !input.policy) {
      throwMemoryError('E_MEM_INVALID_TTL', 'Missing ConfigureMemoryQuotaRequest or policy');
    }
    const { policy } = input;

    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-QUOTA-WRITE',
      requiredLatticeScope: policy.lattice_scope,
      tenantId: policy.tenant_id,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    if (
      !Number.isFinite(policy.max_ttl_ns) ||
      policy.max_ttl_ns <= 0 ||
      !Number.isFinite(policy.decay_half_life_ns) ||
      policy.decay_half_life_ns <= 0 ||
      !Number.isSafeInteger(policy.target_watermark_bps) ||
      policy.target_watermark_bps < 1 ||
      policy.target_watermark_bps > 9500 ||
      !Number.isSafeInteger(policy.max_entries) ||
      policy.max_entries < 0 ||
      !Number.isSafeInteger(policy.max_bytes) ||
      policy.max_bytes < 0
    ) {
      throwMemoryError(
        'E_MEM_INVALID_TTL',
        'Invalid MemoryQuotaPolicy bounds: require max_ttl_ns > 0, decay_half_life_ns > 0, 1 <= target_watermark_bps <= 9500, and non-negative max_entries/max_bytes'
      );
    }

    if (!policy.policy_id || !policy.tenant_id) {
      throwMemoryError('E_MEM_INVALID_TTL', 'policy_id and tenant_id must be non-empty');
    }

    const clonedPolicy = deepClone(policy);
    const canonicalScopeKey = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: {
        tenant_id: clonedPolicy.tenant_id,
        memory_class: clonedPolicy.memory_class,
        lattice_scope: toCanonicalAst(clonedPolicy.lattice_scope),
      },
    }).digest_hex;

    const existing = policiesByKey.get(canonicalScopeKey);
    const s02Token = resolveS02WriteToken(input.cap_token);

    let s02AssertionId: ContentDigest;
    if (existing) {
      const supReceipt = store.SupersedeAssertion(
        {
          branch_id: 'trunk',
          target_assertion_id: existing.s02AssertionId,
          replacement_node: {
            node_id: `mem-quota:${clonedPolicy.tenant_id}:${clonedPolicy.memory_class}:${canonicalScopeKey.slice(0, 16)}`,
            node_kind: 'MemoryQuotaPolicy',
            payload: toCanonicalAst(clonedPolicy) as Record<string, unknown>,
            supersedes_assertion: existing.s02AssertionId,
          },
          reason_code: 'MEM_QUOTA_UPDATED',
          request_nonce: nextNonce(`quota-upd-${clonedPolicy.policy_id}`),
          eval_time_ns: input.eval_time_ns,
          cap_token: s02Token,
        },
        ctx
      );
      currentTxSeq = supReceipt.tx_seq;
      s02AssertionId = supReceipt.assertion_ids[0];
    } else {
      const appReceipt = store.AppendAssertion(
        {
          branch_id: 'trunk',
          nodes: [
            {
              node_id: `mem-quota:${clonedPolicy.tenant_id}:${clonedPolicy.memory_class}:${canonicalScopeKey.slice(0, 16)}`,
              node_kind: 'MemoryQuotaPolicy',
              payload: toCanonicalAst(clonedPolicy) as Record<string, unknown>,
              supersedes_assertion: null,
            },
          ],
          edges: [],
          valid_window: { valid_from_ns: input.eval_time_ns, valid_to_ns: null },
          lattice_coord: { brand: '*', region: '*', locale: '*', channel: '*' },
          overlap_policy: 'STRICT_REJECT',
          request_nonce: nextNonce(`quota-cfg-${clonedPolicy.policy_id}`),
          eval_time_ns: input.eval_time_ns,
          cap_token: s02Token,
        },
        ctx
      );
      currentTxSeq = appReceipt.tx_seq;
      s02AssertionId = appReceipt.assertion_ids[0];
    }

    policyOrderCounter += 1;
    policiesByKey.set(canonicalScopeKey, {
      policy: clonedPolicy,
      order: policyOrderCounter,
      s02AssertionId,
    });

    emitEvent({
      event_id: 'OC-EVT-MEM-QUOTA-CONFIGURED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(clonedPolicy),
    });

    return deepClone(clonedPolicy);
  }

  function ScoreAndCompact(
    input: ScoreAndCompactRequest,
    ctx?: ContractExecutionContext
  ): CompactionReport {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-COMPACT',
      requiredLatticeScope: input.lattice_scope,
      tenantId: input.tenant_id,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    const policy = resolvePolicyForScope(input.tenant_id, input.memory_class, input.lattice_scope);
    const report = compactQuotaEnvelope({
      tenantId: input.tenant_id,
      memoryClass: input.memory_class,
      latticeScope: input.lattice_scope,
      policy,
      evalTimeNs: input.eval_time_ns,
      callerToken: input.cap_token,
      ctx,
    });

    if (
      (policy.max_entries > 0 && report.remaining_entries >= policy.max_entries) ||
      (policy.max_bytes > 0 && report.remaining_bytes >= policy.max_bytes) ||
      (policy.max_entries === 0 && report.remaining_entries > 0) ||
      (policy.max_bytes === 0 && report.remaining_bytes > 0)
    ) {
      throwMemoryError(
        'E_MEM_QUOTA_EXCEEDED',
        `Quota exhausted after compaction: remaining (${report.remaining_entries} entries, ${report.remaining_bytes} bytes) against hard limit (${policy.max_entries}, ${policy.max_bytes})`
      );
    }

    emitEvent({
      event_id: 'OC-EVT-MEM-COMPACTED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(report),
    });

    return deepClone(report);
  }

  function CryptoEraseExpired(
    input: CryptoEraseExpiredRequest,
    ctx?: ContractExecutionContext
  ): ErasureAttestation {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-ERASE',
      requiredLatticeScope: input.lattice_scope,
      tenantId: input.tenant_id,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    if (!Array.isArray(input.memory_ids) || input.memory_ids.length === 0) {
      throwMemoryError('E_MEM_ENTRY_NOT_FOUND', 'No target memory_ids provided for erasure');
    }

    const uniqueIds = [...new Set(input.memory_ids)].sort(compareUtf16);
    const toErase: StoredMemoryRecord[] = [];
    const alreadyErasedAttestations: ErasureAttestation[] = [];

    for (const memoryId of uniqueIds) {
      const rec = recordsById.get(memoryId);
      if (!rec || rec.envelope.tenant_id !== input.tenant_id) {
        throwMemoryError(
          'E_MEM_ENTRY_NOT_FOUND',
          `Memory entry "${memoryId}" not found for tenant "${input.tenant_id}"`
        );
      }
      if (!isCoordWithinScope(rec.envelope.lattice_coord, input.lattice_scope)) {
        throwMemoryError(
          'E_MEM_ENTRY_NOT_FOUND',
          `Memory entry "${memoryId}" is outside requested lattice_scope`
        );
      }
      if (rec.envelope.status === 'CRYPTO_ERASED') {
        if (rec.erasureAttestation) {
          alreadyErasedAttestations.push(rec.erasureAttestation);
        }
        continue;
      }
      toErase.push(rec);
    }

    if (toErase.length === 0 && alreadyErasedAttestations.length > 0) {
      return deepClone(alreadyErasedAttestations[alreadyErasedAttestations.length - 1]);
    }
    if (toErase.length === 0) {
      throwMemoryError('E_MEM_ENTRY_NOT_FOUND', 'No matching active/quarantined memory entries');
    }

    const attestation = cryptoEraseRecordsBatch({
      targets: toErase,
      reason: input.reason,
      evalTimeNs: input.eval_time_ns,
      callerToken: input.cap_token,
      ctx,
    });

    return deepClone(attestation);
  }

  function GetQuotaTelemetry(
    input: GetQuotaTelemetryRequest,
    ctx?: ContractExecutionContext
  ): QuotaUtilizationReport {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-READ',
      requiredLatticeScope: input.lattice_scope,
      tenantId: input.tenant_id,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    const policy = resolvePolicyForScope(input.tenant_id, input.memory_class, input.lattice_scope);
    const util = computeUtilization(input.tenant_id, input.memory_class, input.lattice_scope);

    return {
      tenant_id: input.tenant_id,
      memory_class: input.memory_class,
      active_entries: util.activeEntries,
      quarantined_entries: util.quarantinedEntries,
      active_bytes: util.activeBytes,
      quarantined_bytes: util.quarantinedBytes,
      max_entries: policy.max_entries,
      max_bytes: policy.max_bytes,
    };
  }

  function WriteMemoryEntry(
    input: WriteMemoryEntryRequest,
    ctx?: ContractExecutionContext
  ): WriteMemoryEntryResult {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-WRITE',
      targetCoord: input.lattice_coord,
      tenantId: input.tenant_id,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    // 1. Validate mandatory provenance pinning (INV-MEM-003)
    if (
      !input.memory_id ||
      typeof input.memory_id !== 'string' ||
      !input.tenant_id ||
      typeof input.tenant_id !== 'string' ||
      (input.memory_class !== 'EPISODIC' && input.memory_class !== 'PROCEDURAL')
    ) {
      throwMemoryError(
        'E_MEM_MISSING_PROVENANCE',
        'WriteMemoryEntry requires non-empty memory_id, tenant_id, and valid memory_class'
      );
    }

    if (!isValidNonZeroDigest(input.source_tx_commit)) {
      throwMemoryError(
        'E_MEM_MISSING_PROVENANCE',
        'WriteMemoryEntry requires a valid non-zero S02 source_tx_commit digest'
      );
    }

    if (
      !input.author_principal ||
      typeof input.author_principal.id !== 'string' ||
      input.author_principal.id.length === 0 ||
      typeof input.author_principal.key_id !== 'string' ||
      !isValidNonZeroDigest(input.author_principal.trust_anchor_digest)
    ) {
      throwMemoryError(
        'E_MEM_MISSING_PROVENANCE',
        'WriteMemoryEntry requires a valid author_principal'
      );
    }

    if (
      !input.context_vector ||
      typeof input.context_vector.context_id !== 'string' ||
      input.context_vector.context_id.length === 0 ||
      typeof input.context_vector.bucket_cohort_id !== 'string' ||
      input.context_vector.bucket_cohort_id.length === 0 ||
      !isValidNonZeroDigest(input.context_vector.pii_scrubbed_attestation_digest)
    ) {
      throwMemoryError(
        'E_MEM_MISSING_PROVENANCE',
        'WriteMemoryEntry requires a PII-scrubbed S05 ContextVector with non-zero attestation digest'
      );
    }

    if (!Array.isArray(input.proof_receipts) || input.proof_receipts.length === 0) {
      throwMemoryError(
        'E_MEM_MISSING_PROVENANCE',
        'WriteMemoryEntry requires at least one verified S01 ProofReceipt'
      );
    }

    // 2. Check idempotency / duplicate memory_id
    const requestDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        memory_id: input.memory_id,
        tenant_id: input.tenant_id,
        memory_class: input.memory_class,
        lattice_coord: input.lattice_coord,
        valid_window: input.valid_window,
        ttl_expires_at_ns: input.ttl_expires_at_ns,
        source_tx_commit: input.source_tx_commit,
        payload: input.payload,
        causal_utility_bps: input.causal_utility_bps,
        pinned: input.pinned,
      }),
    });

    const existing = recordsById.get(input.memory_id);
    if (existing) {
      if (
        contentDigestEquals(existing.requestDigest, requestDigest) &&
        existing.envelope.status !== 'CRYPTO_ERASED'
      ) {
        return deepClone({
          envelope: existing.envelope,
          quarantined: existing.envelope.status === 'QUARANTINED',
          quarantine_dossier: existing.quarantineDossier,
        });
      }
      if (existing.envelope.status === 'CRYPTO_ERASED') {
        throwMemoryError(
          'E_MEM_ENTRY_CRYPTO_ERASED',
          `Memory entry "${input.memory_id}" was irreversibly crypto-erased`
        );
      }
      throwMemoryError(
        'E_MEM_POISONING_DETECTED',
        `Conflicting overwrite attempted for existing memory_id "${input.memory_id}"`
      );
    }

    // Verify all attached S01 ProofReceipts
    const entryLatticeScope = buildExactLatticeScope(input.lattice_coord);
    for (const receipt of input.proof_receipts) {
      verifyMemoryProofReceipt({
        receipt,
        expectedLatticeScope: entryLatticeScope,
        evalTimeNs: input.eval_time_ns,
        evalTx: currentTxSeq,
        ctx,
        options,
        failureCode: 'E_MEM_MISSING_PROVENANCE',
      });
    }

    // 3. Enforce positive bounded TTL against governing quota policy (E_MEM_INVALID_TTL)
    if (
      !input.valid_window ||
      !Number.isFinite(input.valid_window.valid_from_ns) ||
      (input.valid_window.valid_to_ns !== null &&
        (!Number.isFinite(input.valid_window.valid_to_ns) ||
          input.valid_window.valid_to_ns <= input.valid_window.valid_from_ns))
    ) {
      throwMemoryError('E_MEM_INVALID_TTL', 'Invalid valid_window on WriteMemoryEntry');
    }

    const policy = resolvePolicyForCoord(input.tenant_id, input.memory_class, input.lattice_coord);
    const ttlDelta = input.ttl_expires_at_ns - input.eval_time_ns;
    if (
      !Number.isFinite(input.ttl_expires_at_ns) ||
      !Number.isFinite(input.eval_time_ns) ||
      ttlDelta <= 0 ||
      ttlDelta > policy.max_ttl_ns
    ) {
      throwMemoryError(
        'E_MEM_INVALID_TTL',
        `Requested TTL (${ttlDelta}ns) violates bounds (0, ${policy.max_ttl_ns}ns]`
      );
    }

    // 4. PII hygiene & S05 Symbolic Invariant Gate (INV-MEM-006)
    try {
      validatePiiFreeContext(input.context_vector);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwMemoryError('E_MEM_SYMBOLIC_POLICY_VIOLATION', msg);
    }

    const payloadPiiViolation = findPiiViolation(input.payload, 'payload');
    if (payloadPiiViolation) {
      throwMemoryError('E_MEM_SYMBOLIC_POLICY_VIOLATION', payloadPiiViolation);
    }

    if (
      !Number.isSafeInteger(input.causal_utility_bps) ||
      input.causal_utility_bps < 0 ||
      input.causal_utility_bps > 65535
    ) {
      throwMemoryError(
        'E_MEM_SYMBOLIC_POLICY_VIOLATION',
        `causal_utility_bps must be an integer in [0, 65535], got ${String(input.causal_utility_bps)}`
      );
    }

    const mergedInvariantsMap = new Map(
      neuroSymbolicEngine
        .getRegisteredInvariants()
        .map((rec) => [rec.invariant.invariant_id, rec.invariant])
    );
    for (const inv of input.symbolic_invariants) {
      mergedInvariantsMap.set(inv.invariant_id, inv);
    }

    const s02ReadToken = resolveS02ReadToken(input.cap_token);
    const s02ProjectionQuery = store.QueryAt(
      {
        branch_id: 'trunk',
        tx_time: 'LATEST',
        valid_time_ns: input.valid_window.valid_from_ns,
        lattice_coord: input.lattice_coord,
        pattern: { include_inherited_lattice: true },
        eval_time_ns: input.eval_time_ns,
        cap_token: s02ReadToken,
      },
      ctx
    );

    const projectionDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst({
        tx_commit_hash: s02ProjectionQuery.tx_commit_hash,
        node_ids: s02ProjectionQuery.nodes.map((n) => n.node_id),
      }),
    });

    const resolvedProjection: ResolvedProjection = {
      tx_commit_hash: s02ProjectionQuery.tx_commit_hash,
      target_coord: deepClone(input.lattice_coord),
      resolved_nodes: s02ProjectionQuery.nodes,
      resolved_edges: s02ProjectionQuery.edges,
      provenance_traces: [],
      projection_digest: projectionDigest,
    };

    const requiredClaimIds = Array.isArray(input.payload?.required_claim_ids)
      ? input.payload.required_claim_ids.filter((x): x is string => typeof x === 'string')
      : [];

    try {
      neuroSymbolicEngine.EvaluateSymbolicGate(
        {
          tx_commit_hash: input.source_tx_commit,
          target_coord: input.lattice_coord,
          invariants: [...mergedInvariantsMap.values()],
          candidates: [
            {
              action_id: `mem-write:${input.memory_id}`,
              action_kind: `MEMORY_WRITE_${input.memory_class}`,
              target_entity_id: input.memory_id,
              target_coord: input.lattice_coord,
              payload: {
                ...input.payload,
                memory_id: input.memory_id,
                tenant_id: input.tenant_id,
                memory_class: input.memory_class,
                causal_utility_bps: input.causal_utility_bps,
                pinned: input.pinned,
                proof_count: input.proof_receipts.length,
              },
              estimated_blast_radius: 'LOW',
              required_claim_ids: requiredClaimIds,
            },
          ],
          projection: resolvedProjection,
          fail_if_all_vetoed: true,
          eval_time_ns: input.eval_time_ns,
          cap_token: resolveS05Token(input.cap_token),
        },
        ctx
      );
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwMemoryError('E_MEM_SYMBOLIC_POLICY_VIOLATION', msg);
    }

    // 5. Encrypt payload under per-entry DEK and check hard quota headroom (INV-MEM-001)
    const encrypted = slabStore.encryptPayload({
      memoryId: input.memory_id,
      tenantId: input.tenant_id,
      payload: input.payload,
      sourceTxCommit: input.source_tx_commit,
      evalTimeNs: input.eval_time_ns,
    });

    if (policy.max_entries < 1 || encrypted.byteSize > policy.max_bytes) {
      slabStore.shredAndReclaim(encrypted.keySlotId);
      throwMemoryError(
        'E_MEM_QUOTA_EXCEEDED',
        `Entry size (${encrypted.byteSize} bytes) cannot fit in quota (max_entries=${policy.max_entries}, max_bytes=${policy.max_bytes})`,
        true
      );
    }

    let util = computeUtilization(input.tenant_id, input.memory_class, policy.lattice_scope);
    if (
      util.activeEntries + util.quarantinedEntries + 1 > policy.max_entries ||
      util.activeBytes + util.quarantinedBytes + encrypted.byteSize > policy.max_bytes
    ) {
      compactQuotaEnvelope({
        tenantId: input.tenant_id,
        memoryClass: input.memory_class,
        latticeScope: policy.lattice_scope,
        policy,
        evalTimeNs: input.eval_time_ns,
        callerToken: input.cap_token,
        targetEntriesOverride: policy.max_entries - 1,
        targetBytesOverride: policy.max_bytes - encrypted.byteSize,
        ctx,
      });

      util = computeUtilization(input.tenant_id, input.memory_class, policy.lattice_scope);
      if (
        util.activeEntries + util.quarantinedEntries + 1 > policy.max_entries ||
        util.activeBytes + util.quarantinedBytes + encrypted.byteSize > policy.max_bytes
      ) {
        slabStore.shredAndReclaim(encrypted.keySlotId);
        throwMemoryError(
          'E_MEM_QUOTA_EXCEEDED',
          `Hard quota exhausted across active + quarantined entries even after compaction (${util.activeEntries + util.quarantinedEntries}/${policy.max_entries} entries, ${util.activeBytes + util.quarantinedBytes}/${policy.max_bytes} bytes)`,
          true
        );
      }
    }

    // 6. Check contradiction / poisoning signals
    const poisoning = detectMemoryPoisoning({
      input,
      existingRecords: recordsById.values(),
      store,
      s02ReadToken,
      ctx,
      options,
    });

    // 7. Instantiate S03 LifecycleFSM and persist MemoryEnvelopeRef in S02
    const s03Token = resolveS03Token(input.cap_token);
    if (!lifecycleSpecDigest) {
      lifecycleSpecDigest = ensureLifecycleSpecRegistered({
        fsmEngine,
        capToken: s03Token,
        evalTimeNs: input.eval_time_ns,
        ctx,
      });
    }

    const causalContextDigest = ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'memory-trace',
      profile: 'OC-CANON-JSON-v1',
      value: toCanonicalAst(input.context_vector),
    });

    const fsmInstanceId = `mem-fsm:${input.memory_id}`;
    const envelope: MemoryEnvelopeRef = {
      memory_id: input.memory_id,
      tenant_id: input.tenant_id,
      memory_class: input.memory_class,
      status: poisoning.poisoned ? 'QUARANTINED' : 'ACTIVE',
      lattice_coord: deepClone(input.lattice_coord),
      valid_window: deepClone(input.valid_window),
      ttl_expires_at_ns: input.ttl_expires_at_ns,
      source_tx_commit: deepClone(input.source_tx_commit),
      author_principal: deepClone(input.author_principal),
      causal_context_digest: causalContextDigest,
      proof_receipt_digests: input.proof_receipts.map((r) => deepClone(r.receipt_digest)),
      ciphertext_digest: encrypted.ciphertextDigest,
      key_slot_id: encrypted.keySlotId,
      byte_size: encrypted.byteSize,
      causal_utility_bps: input.causal_utility_bps,
      pinned: input.pinned,
      fsm_instance_id: fsmInstanceId,
    };

    const envelopeDigest = computeEnvelopeDigest(envelope);
    instantiateMemoryLifecycleFsm({
      fsmEngine,
      specDigest: lifecycleSpecDigest,
      memoryId: input.memory_id,
      envelopeDigest,
      latticeCoord: input.lattice_coord,
      validWindow: input.valid_window,
      evalTimeNs: input.eval_time_ns,
      capToken: s03Token,
      ctx,
    });

    let quarantineDossier: QuarantineDossier | null = null;
    const anchors = resolveTrustAnchors(options);

    if (poisoning.poisoned) {
      const reason = poisoning.reason ?? 'STATISTICAL_POISON_ANOMALY';
      const transitionReceipt = transitionMemoryLifecycleFsm({
        fsmEngine,
        instanceId: fsmInstanceId,
        eventType: 'MEM_QUARANTINE',
        eventPayload: {
          memory_id: input.memory_id,
          reason,
        },
        proofReceipts: input.proof_receipts,
        revocationFrontier: anchors.revocationFrontier,
        evalTimeNs: input.eval_time_ns,
        capToken: s03Token,
        ctx,
      });

      quarantineDossier = {
        dossier_id: `qd-${transitionReceipt.receipt_hash.digest_hex.slice(0, 16)}`,
        memory_id: input.memory_id,
        reason,
        contradicting_assertion_digests: deepClone(poisoning.contradictingDigests ?? []),
        fsm_transition_receipt: transitionReceipt,
        quarantined_at_ns: input.eval_time_ns,
      };
    }

    const s02WriteToken = resolveS02WriteToken(input.cap_token);
    const appendReceipt = store.AppendAssertion(
      {
        branch_id: 'trunk',
        nodes: [
          {
            node_id: `mem-env:${input.memory_id}`,
            node_kind: 'MemoryEnvelopeRef',
            payload: serializeEnvelopeNodePayload(envelope),
            supersedes_assertion: null,
          },
        ],
        edges: [],
        valid_window: input.valid_window,
        lattice_coord: input.lattice_coord,
        overlap_policy: 'STRICT_REJECT',
        request_nonce: nextNonce(`write-${input.memory_id}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: s02WriteToken,
      },
      ctx
    );

    currentTxSeq = appendReceipt.tx_seq;

    const storedRecord: StoredMemoryRecord = {
      envelope,
      s02AssertionId: appendReceipt.assertion_ids[0],
      createdTxSeq: appendReceipt.tx_seq,
      requestDigest,
      quarantineDossier,
      quarantineReason: quarantineDossier?.reason ?? null,
      poisonConfirmed: false,
      topicKeys: extractTopicKeys(input.payload),
      claimId:
        typeof input.payload.claim_id === 'string' && input.payload.claim_id.length > 0
          ? input.payload.claim_id
          : null,
      assertionValue: extractAssertionValue(input.payload),
      contradictsMemoryId:
        typeof input.payload.contradicts_memory_id === 'string'
          ? input.payload.contradicts_memory_id
          : null,
      history: [{ txSeq: appendReceipt.tx_seq, status: envelope.status }],
      erasureAttestation: null,
    };

    recordsById.set(input.memory_id, storedRecord);

    const result: WriteMemoryEntryResult = {
      envelope: deepClone(envelope),
      quarantined: poisoning.poisoned,
      quarantine_dossier: quarantineDossier ? deepClone(quarantineDossier) : null,
    };

    emitEvent({
      event_id: 'OC-EVT-MEM-ENTRY-WRITTEN',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(result),
    });

    if (quarantineDossier) {
      emitEvent({
        event_id: 'OC-EVT-MEM-QUARANTINED',
        emission_guarantee: 'exactly-once-ledger',
        payload: deepClone(quarantineDossier),
      });

      if (options?.throwOnPoisoning) {
        throwMemoryError(
          'E_MEM_POISONING_DETECTED',
          `Memory entry "${input.memory_id}" routed to QUARANTINED (${quarantineDossier.reason})`
        );
      }
    }

    return result;
  }

  function QuarantineMemoryEntry(
    input: QuarantineMemoryRequest,
    ctx?: ContractExecutionContext
  ): QuarantineDossier {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-QUARANTINE',
      requiredLatticeScope: input.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    const rec = recordsById.get(input.memory_id);
    if (!rec) {
      throwMemoryError('E_MEM_ENTRY_NOT_FOUND', `Memory entry "${input.memory_id}" not found`);
    }
    if (!isCoordWithinScope(rec.envelope.lattice_coord, input.lattice_scope)) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        `Quarantine request lattice_scope does not cover entry "${input.memory_id}"`
      );
    }
    if (rec.envelope.status === 'CRYPTO_ERASED') {
      throwMemoryError(
        'E_MEM_ENTRY_CRYPTO_ERASED',
        `Memory entry "${input.memory_id}" was already irreversibly crypto-erased`
      );
    }

    if (rec.envelope.status === 'QUARANTINED' && rec.quarantineDossier) {
      return deepClone(rec.quarantineDossier);
    }

    const s03Token = resolveS03Token(input.cap_token);
    const anchors = resolveTrustAnchors(options);

    const transitionReceipt = transitionMemoryLifecycleFsm({
      fsmEngine,
      instanceId: rec.envelope.fsm_instance_id,
      eventType: 'MEM_QUARANTINE',
      eventPayload: {
        memory_id: input.memory_id,
        reason: input.reason,
      },
      proofReceipts: [],
      revocationFrontier: anchors.revocationFrontier,
      evalTimeNs: input.eval_time_ns,
      capToken: s03Token,
      ctx,
    });

    rec.envelope.status = 'QUARANTINED';
    rec.quarantineReason = input.reason;

    const supReceipt = store.SupersedeAssertion(
      {
        branch_id: 'trunk',
        target_assertion_id: rec.s02AssertionId,
        replacement_node: {
          node_id: `mem-env:${rec.envelope.memory_id}`,
          node_kind: 'MemoryEnvelopeRef',
          payload: serializeEnvelopeNodePayload(rec.envelope),
          supersedes_assertion: rec.s02AssertionId,
        },
        reason_code: `QUARANTINE_${input.reason}`,
        request_nonce: nextNonce(`quarantine-${input.memory_id}`),
        eval_time_ns: input.eval_time_ns,
        cap_token: resolveS02WriteToken(input.cap_token),
      },
      ctx
    );

    rec.s02AssertionId = supReceipt.assertion_ids[0];
    currentTxSeq = supReceipt.tx_seq;
    rec.history.push({ txSeq: supReceipt.tx_seq, status: 'QUARANTINED' });

    const dossier: QuarantineDossier = {
      dossier_id: `qd-${transitionReceipt.receipt_hash.digest_hex.slice(0, 16)}`,
      memory_id: input.memory_id,
      reason: input.reason,
      contradicting_assertion_digests: deepClone(input.contradicting_assertion_digests),
      fsm_transition_receipt: transitionReceipt,
      quarantined_at_ns: input.eval_time_ns,
    };
    rec.quarantineDossier = dossier;

    emitEvent({
      event_id: 'OC-EVT-MEM-QUARANTINED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(dossier),
    });

    return deepClone(dossier);
  }

  function AdjudicateQuarantine(
    input: AdjudicateQuarantineRequest,
    ctx?: ContractExecutionContext
  ): MemoryEnvelopeRef {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-ADJUDICATE',
      requiredLatticeScope: input.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    const rec = recordsById.get(input.memory_id);
    if (!rec) {
      throwMemoryError('E_MEM_ENTRY_NOT_FOUND', `Memory entry "${input.memory_id}" not found`);
    }
    if (!isCoordWithinScope(rec.envelope.lattice_coord, input.lattice_scope)) {
      throwMemoryError(
        'E_MEM_UNAUTHORIZED_CAPABILITY',
        `Adjudicate request lattice_scope does not cover entry "${input.memory_id}"`
      );
    }
    if (rec.envelope.status === 'CRYPTO_ERASED') {
      throwMemoryError(
        'E_MEM_ENTRY_CRYPTO_ERASED',
        `Memory entry "${input.memory_id}" was already irreversibly crypto-erased`
      );
    }
    if (rec.envelope.status !== 'QUARANTINED') {
      throwMemoryError(
        'E_MEM_ENTRY_QUARANTINED',
        `Memory entry "${input.memory_id}" is not in QUARANTINED status`
      );
    }

    // Fail-closed: if S01 ProofReceipt verification fails, entry stays QUARANTINED (C08 / INV-MEM-005)
    verifyMemoryProofReceipt({
      receipt: input.adjudication_proof,
      expectedLatticeScope: input.lattice_scope,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
      failureCode: 'E_MEM_ENTRY_QUARANTINED',
    });

    const s03Token = resolveS03Token(input.cap_token);
    const anchors = resolveTrustAnchors(options);

    if (input.reinstate_active) {
      transitionMemoryLifecycleFsm({
        fsmEngine,
        instanceId: rec.envelope.fsm_instance_id,
        eventType: 'MEM_REINSTATE',
        eventPayload: {
          memory_id: input.memory_id,
          reinstate_active: true,
        },
        proofReceipts: [input.adjudication_proof],
        revocationFrontier: anchors.revocationFrontier,
        evalTimeNs: input.eval_time_ns,
        capToken: s03Token,
        ctx,
      });

      rec.envelope.status = 'ACTIVE';
      rec.quarantineDossier = null;
      rec.quarantineReason = null;
      rec.poisonConfirmed = false;
      rec.envelope.proof_receipt_digests.push(deepClone(input.adjudication_proof.receipt_digest));

      const supReceipt = store.SupersedeAssertion(
        {
          branch_id: 'trunk',
          target_assertion_id: rec.s02AssertionId,
          replacement_node: {
            node_id: `mem-env:${rec.envelope.memory_id}`,
            node_kind: 'MemoryEnvelopeRef',
            payload: serializeEnvelopeNodePayload(rec.envelope),
            supersedes_assertion: rec.s02AssertionId,
          },
          reason_code: 'ADJUDICATE_REINSTATE_ACTIVE',
          request_nonce: nextNonce(`adjudicate-reinstate-${input.memory_id}`),
          eval_time_ns: input.eval_time_ns,
          cap_token: resolveS02WriteToken(input.cap_token),
        },
        ctx
      );

      rec.s02AssertionId = supReceipt.assertion_ids[0];
      currentTxSeq = supReceipt.tx_seq;
      rec.history.push({ txSeq: supReceipt.tx_seq, status: 'ACTIVE' });
    } else {
      cryptoEraseRecordsBatch({
        targets: [rec],
        reason: 'POISON_CONFIRMED',
        evalTimeNs: input.eval_time_ns,
        callerToken: input.cap_token,
        proofReceipts: [input.adjudication_proof],
        ctx,
      });
    }

    emitEvent({
      event_id: 'OC-EVT-MEM-ADJUDICATED',
      emission_guarantee: 'exactly-once-ledger',
      payload: deepClone(rec.envelope),
    });

    return deepClone(rec.envelope);
  }

  function RetrieveMemories(
    input: RetrieveMemoriesRequest,
    ctx?: ContractExecutionContext
  ): MemoryRetrievalResult {
    authorizeMemoryCapability({
      capToken: input.cap_token,
      requiredAction: 'OC-CAP-MEM-READ',
      targetCoord: input.lattice_coord,
      tenantId: input.tenant_id,
      evalTimeNs: input.eval_time_ns,
      evalTx: currentTxSeq,
      ctx,
      options,
    });

    if (
      !Number.isSafeInteger(input.max_results) ||
      input.max_results < 1 ||
      input.max_results > MAX_RETRIEVAL_RESULTS
    ) {
      throwMemoryError(
        'E_MEM_RETRIEVAL_BOUND_EXCEEDED',
        `max_results must be an integer in [1, ${MAX_RETRIEVAL_RESULTS}], got ${String(input.max_results)}`
      );
    }

    let totalCandidatesScanned = 0;
    let excludedQuarantinedCount = 0;
    const scoredCandidates: RetrievedMemoryEntry[] = [];

    for (const rec of recordsById.values()) {
      if (rec.envelope.tenant_id !== input.tenant_id) {
        continue;
      }
      if (input.memory_class !== null && rec.envelope.memory_class !== input.memory_class) {
        continue;
      }

      // Bi-temporal tx_time filtering
      let statusAtTx = rec.envelope.status;
      if (input.tx_time !== 'LATEST') {
        if (rec.createdTxSeq > input.tx_time) {
          continue;
        }
        for (const h of rec.history) {
          if (h.txSeq <= input.tx_time) {
            statusAtTx = h.status;
          }
        }
      }

      totalCandidatesScanned += 1;

      // INV-MEM-005: Fail-closed exclusion of QUARANTINED and CRYPTO_ERASED (both current and at tx_time)
      if (rec.envelope.status === 'QUARANTINED' || statusAtTx === 'QUARANTINED') {
        excludedQuarantinedCount += 1;
        continue;
      }
      if (rec.envelope.status === 'CRYPTO_ERASED' || statusAtTx === 'CRYPTO_ERASED') {
        continue;
      }

      // INV-MEM-007: Lattice scope (query.lattice_coord <= entry.lattice_coord), valid_window, TTL
      if (!isCoordRefinedBy(input.lattice_coord, rec.envelope.lattice_coord)) {
        continue;
      }
      if (
        input.valid_time_ns < rec.envelope.valid_window.valid_from_ns ||
        (rec.envelope.valid_window.valid_to_ns !== null &&
          input.valid_time_ns >= rec.envelope.valid_window.valid_to_ns)
      ) {
        continue;
      }
      if (input.eval_time_ns >= rec.envelope.ttl_expires_at_ns) {
        continue;
      }

      const decryptedPayload = slabStore.decryptPayload({
        memoryId: rec.envelope.memory_id,
        tenantId: rec.envelope.tenant_id,
        keySlotId: rec.envelope.key_slot_id,
      });

      if (input.topic_filter !== null) {
        const matchesTopic =
          rec.topicKeys.includes(input.topic_filter) ||
          rec.claimId === input.topic_filter ||
          rec.envelope.memory_id === input.topic_filter;
        if (!matchesTopic) {
          continue;
        }
      }

      const policy = resolvePolicyForCoord(
        rec.envelope.tenant_id,
        rec.envelope.memory_class,
        rec.envelope.lattice_coord
      );

      const scoreMicros = computeScoreMicros({
        causalUtilityBps: rec.envelope.causal_utility_bps,
        pinned: rec.envelope.pinned,
        validFromNs: rec.envelope.valid_window.valid_from_ns,
        evalTimeNs: input.eval_time_ns,
        decayHalfLifeNs: policy.decay_half_life_ns,
      });

      scoredCandidates.push({
        envelope: deepClone(rec.envelope),
        payload: decryptedPayload,
        score_micros: scoreMicros,
      });
    }

    // Deterministic ordering: score_micros DESC, memory_id ASC (Spec 08 §3.3)
    scoredCandidates.sort((a, b) => {
      if (a.score_micros !== b.score_micros) {
        return b.score_micros - a.score_micros;
      }
      return compareUtf16(a.envelope.memory_id, b.envelope.memory_id);
    });

    const boundedEntries = scoredCandidates.slice(0, input.max_results);
    const resultDigest = computeRetrievalResultDigest(boundedEntries);

    return {
      entries: boundedEntries,
      total_candidates_scanned: totalCandidatesScanned,
      excluded_quarantined_count: excludedQuarantinedCount,
      result_digest: resultDigest,
    };
  }

  return {
    ConfigureMemoryQuota,
    ScoreAndCompact,
    CryptoEraseExpired,
    GetQuotaTelemetry,
    WriteMemoryEntry,
    QuarantineMemoryEntry,
    AdjudicateQuarantine,
    RetrieveMemories,
    getEvents: () => events.slice(),
    getEnvelope: (memoryId: MemoryId) => {
      const rec = recordsById.get(memoryId);
      return rec ? deepClone(rec.envelope) : undefined;
    },
    getQuotaPolicy: (
      tenantId: string,
      memoryClass: MemoryClass,
      latticeScope: LatticeScopeDescriptor
    ) => {
      const key = ComputeCanonicalDigest({
        alg: 'blake3-256',
        domain: 'memory-trace',
        profile: 'OC-CANON-JSON-v1',
        value: {
          tenant_id: tenantId,
          memory_class: memoryClass,
          lattice_scope: toCanonicalAst(latticeScope),
        },
      }).digest_hex;
      const entry = policiesByKey.get(key);
      return entry ? deepClone(entry.policy) : undefined;
    },
    hasActiveDek: (keySlotId: string) => slabStore.hasActiveDek(keySlotId),
    hasCiphertextSlab: (keySlotId: string) => slabStore.hasCiphertextSlab(keySlotId),
    getErasureAttestations: () => erasureAttestations.map((a) => deepClone(a)),
    getHypergraphStore: () => store,
    getFsmEngine: () => fsmEngine,
    getNeuroSymbolicEngine: () => neuroSymbolicEngine,
  };
}
