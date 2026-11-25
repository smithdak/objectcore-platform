import { contentDigestEquals } from '@objectcore/crypto-proofs';
import type { ContractExecutionContext, ValidWindow } from '@objectcore/graph-contracts';
import type { HypergraphStore } from '@objectcore/hypergraph-core';
import type {
  QuarantineReason,
  WriteMemoryEntryRequest,
} from '@objectcore/protocol-contracts';
import type { CapabilityToken, ContentDigest } from '@objectcore/tcb-contracts';
import type { MemoryLedgerOptions, PoisoningDetectionOutcome, StoredMemoryRecord } from './types.js';

const DEFAULT_ANOMALY_UTILITY_THRESHOLD_BPS = 50_000;

function validWindowsOverlap(a: ValidWindow, b: ValidWindow): boolean {
  const aEnd = a.valid_to_ns === null ? Number.POSITIVE_INFINITY : a.valid_to_ns;
  const bEnd = b.valid_to_ns === null ? Number.POSITIVE_INFINITY : b.valid_to_ns;
  return a.valid_from_ns < bEnd && b.valid_from_ns < aEnd;
}

function coordsOverlap(
  a: WriteMemoryEntryRequest['lattice_coord'],
  b: WriteMemoryEntryRequest['lattice_coord']
): boolean {
  const axisOverlaps = (x: string, y: string) => x === '*' || y === '*' || x === y;
  return (
    axisOverlaps(a.brand, b.brand) &&
    axisOverlaps(a.region, b.region) &&
    axisOverlaps(a.locale, b.locale) &&
    axisOverlaps(a.channel, b.channel)
  );
}

export function extractTopicKeys(payload: Record<string, unknown>): string[] {
  const topics = new Set<string>();
  if (typeof payload.topic === 'string' && payload.topic.length > 0) {
    topics.add(payload.topic);
  }
  if (typeof payload.claim_id === 'string' && payload.claim_id.length > 0) {
    topics.add(payload.claim_id);
  }
  if (Array.isArray(payload.topics)) {
    for (const t of payload.topics) {
      if (typeof t === 'string' && t.length > 0) topics.add(t);
    }
  }
  if (Array.isArray(payload.tags)) {
    for (const t of payload.tags) {
      if (typeof t === 'string' && t.length > 0) topics.add(t);
    }
  }
  return [...topics];
}

export function extractAssertionValue(payload: Record<string, unknown>): unknown {
  if ('assertion_value' in payload) return payload.assertion_value;
  if ('stance' in payload) return payload.stance;
  if ('value' in payload) return payload.value;
  if ('negated' in payload) return payload.negated;
  return undefined;
}

/**
 * Automatic poisoning & contradiction detector (Spec 08 §3.2):
 * 1. Active S02 NegatesEdge referencing memory_id, source_tx_commit, or claim_id -> NEGATES_EDGE_ACTIVE
 * 2. Overlapping active memory assertion with contradicting value/stance -> CONTRADICTING_ASSERTION
 * 3. Statistical anomaly signals (extreme utility spike or anomaly_zscore) -> STATISTICAL_POISON_ANOMALY
 * 4. Symbolic drift marker -> SYMBOLIC_DRIFT
 * 5. Custom detectPoisoning hook if provided
 */
export function detectMemoryPoisoning(params: {
  input: WriteMemoryEntryRequest;
  existingRecords: Iterable<StoredMemoryRecord>;
  store: HypergraphStore;
  s02ReadToken: CapabilityToken;
  ctx?: ContractExecutionContext;
  options?: MemoryLedgerOptions;
}): PoisoningDetectionOutcome {
  const { input, existingRecords, store, s02ReadToken, ctx, options } = params;
  const payload = input.payload ?? {};
  const claimId = typeof payload.claim_id === 'string' && payload.claim_id.length > 0
    ? payload.claim_id
    : null;

  // 1. Check active S02 NegatesEdge(s)
  const queryRes = store.QueryAt(
    {
      branch_id: 'trunk',
      tx_time: 'LATEST',
      valid_time_ns: input.valid_window.valid_from_ns,
      lattice_coord: input.lattice_coord,
      pattern: {
        include_inherited_lattice: true,
      },
      eval_time_ns: input.eval_time_ns,
      cap_token: s02ReadToken,
    },
    ctx
  );

  const negatingEdgeDigests: ContentDigest[] = [];
  for (const edge of queryRes.edges) {
    if (!edge.edge_kind.toUpperCase().includes('NEGATE')) {
      continue;
    }
    const participantRefs = Object.values(edge.participants).flat();
    const matchesTarget = participantRefs.some(
      (ref) =>
        ref.node_id === input.memory_id ||
        ref.node_id === `mem-env:${input.memory_id}` ||
        (claimId !== null && ref.node_id === claimId) ||
        (ref.pinned_assertion_id !== null &&
          contentDigestEquals(ref.pinned_assertion_id, input.source_tx_commit))
    );
    const attrTarget =
      edge.attributes.target_memory_id === input.memory_id ||
      (claimId !== null && edge.attributes.target_claim_id === claimId);
    if (matchesTarget || attrTarget) {
      negatingEdgeDigests.push(edge.assertion_id);
    }
  }
  if (negatingEdgeDigests.length > 0) {
    return {
      poisoned: true,
      reason: 'NEGATES_EDGE_ACTIVE',
      contradictingDigests: negatingEdgeDigests,
    };
  }

  // 2. Check contradicting overlapping active assertions
  const activeRecords: StoredMemoryRecord[] = [];
  const incomingValue = extractAssertionValue(payload);
  const explicitContradictsId =
    typeof payload.contradicts_memory_id === 'string' ? payload.contradicts_memory_id : null;
  const contradictingDigests: ContentDigest[] = [];

  for (const rec of existingRecords) {
    if (rec.envelope.status !== 'ACTIVE') continue;
    activeRecords.push(rec);

    if (
      rec.envelope.tenant_id !== input.tenant_id ||
      rec.envelope.memory_class !== input.memory_class
    ) {
      continue;
    }
    if (
      !coordsOverlap(rec.envelope.lattice_coord, input.lattice_coord) ||
      !validWindowsOverlap(rec.envelope.valid_window, input.valid_window)
    ) {
      continue;
    }

    if (explicitContradictsId && rec.envelope.memory_id === explicitContradictsId) {
      contradictingDigests.push(rec.envelope.ciphertext_digest);
      continue;
    }

    if (
      claimId !== null &&
      rec.claimId === claimId &&
      incomingValue !== undefined &&
      rec.assertionValue !== undefined &&
      JSON.stringify(rec.assertionValue) !== JSON.stringify(incomingValue)
    ) {
      contradictingDigests.push(rec.envelope.ciphertext_digest);
    }
  }

  if (contradictingDigests.length > 0) {
    return {
      poisoned: true,
      reason: 'CONTRADICTING_ASSERTION',
      contradictingDigests,
    };
  }

  // 3. Statistical poison anomaly signals
  const thresholdBps =
    options?.poisoningAnomalyThresholdBps ?? DEFAULT_ANOMALY_UTILITY_THRESHOLD_BPS;
  const zscore = input.context_vector?.pii_free_features?.anomaly_zscore;
  if (
    input.causal_utility_bps > thresholdBps ||
    payload.statistical_anomaly === true ||
    payload.poison_signal === true ||
    (typeof zscore === 'number' && Number.isFinite(zscore) && Math.abs(zscore) > 4)
  ) {
    return {
      poisoned: true,
      reason: 'STATISTICAL_POISON_ANOMALY',
      contradictingDigests: [],
    };
  }

  // 4. Symbolic drift signal
  if (payload.symbolic_drift === true) {
    return {
      poisoned: true,
      reason: 'SYMBOLIC_DRIFT',
      contradictingDigests: [],
    };
  }

  // 5. Optional custom detector hook
  if (options?.detectPoisoning) {
    const custom = options.detectPoisoning(
      input,
      activeRecords.map((r) => r.envelope)
    );
    if (custom.poisoned) {
      const reason: QuarantineReason = custom.reason ?? 'STATISTICAL_POISON_ANOMALY';
      return {
        poisoned: true,
        reason,
        contradictingDigests: custom.contradictingDigests ?? [],
      };
    }
  }

  return { poisoned: false };
}
