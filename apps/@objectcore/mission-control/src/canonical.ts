import { createPrivateKey, createPublicKey } from 'node:crypto';
import {
  elideOcCtrCtrl002Defaults,
  type ApprovalDossier,
  type AutonomyDialPolicy,
  type BlastRadiusGraphDiff,
  type HumanDecision,
  type PrincipalRole,
} from '@objectcore/company-contracts';
import type {
  LatticeCoord,
  ProofCarryingGuard,
  StatechartSpec,
} from '@objectcore/graph-contracts';
import type {
  AutonomyTier,
  AxisScope,
  CanonicalValueAST,
  ContentDigest,
  LatticeScopeDescriptor,
  PrincipalId,
  ProofKind,
} from '@objectcore/tcb-contracts';
import { ComputeCanonicalDigest } from '@objectcore/tcb-kernel';

const DEFAULT_S09_VERIFIER_SEED_HEX =
  '4f432d4d495353494f4e2d434f4e54524f4c2d5330392d4b45592d3030303031';
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

function deriveDefaultVerifierPublicKeyHex(): string {
  const privDer = Buffer.concat([
    ED25519_PKCS8_PREFIX,
    Buffer.from(DEFAULT_S09_VERIFIER_SEED_HEX, 'hex'),
  ]);
  const privKey = createPrivateKey({ key: privDer, format: 'der', type: 'pkcs8' });
  const pubKey = createPublicKey(privKey);
  const spki = pubKey.export({ format: 'der', type: 'spki' });
  return spki.subarray(spki.length - 32).toString('hex');
}

const DEFAULT_S09_VERIFIER_PUBLIC_KEY_HEX = deriveDefaultVerifierPublicKeyHex();

const DEFAULT_S09_MEASUREMENT_DIGEST: ContentDigest = ComputeCanonicalDigest({
  alg: 'blake3-256',
  domain: 'root-set',
  profile: 'OC-CANON-JSON-v1',
  value: {
    package: '@objectcore/mission-control',
    layer: 4,
    subsystem: 'S09',
  },
});

export interface DefaultMissionControlVerifierIdentity {
  principal: PrincipalId;
  privateKeyHex: string;
  publicKeyHex: string;
}

/** Creates the deterministic SYSTEM_KERNEL identity used by S09 Mission Control when signing ProofReceipts. */
export function createDefaultMissionControlVerifierIdentity(
  trustAnchorDigest: ContentDigest = DEFAULT_S09_MEASUREMENT_DIGEST
): DefaultMissionControlVerifierIdentity {
  return {
    principal: {
      principal_class: 'SYSTEM_KERNEL',
      id: 'oc:principal:system-kernel:mission-control-s09',
      key_id: 'oc-mission-control-ed25519-k1',
      key_epoch: 1,
      public_key_alg: 'ed25519',
      public_key_hex: DEFAULT_S09_VERIFIER_PUBLIC_KEY_HEX,
      trust_anchor_digest: trustAnchorDigest,
      kernel_measurement_digest: DEFAULT_S09_MEASUREMENT_DIGEST,
    },
    privateKeyHex: DEFAULT_S09_VERIFIER_SEED_HEX,
    publicKeyHex: DEFAULT_S09_VERIFIER_PUBLIC_KEY_HEX,
  };
}

/** Deterministic UTF-16 code-unit lexicographic comparison. */
export function compareUtf16(a: string, b: string): number {
  if (a === b) return 0;
  return a < b ? -1 : 1;
}

/** Recursively converts arbitrary JSON-compatible data to CanonicalValueAST. */
export function toCanonicalAst(value: unknown): CanonicalValueAST {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => toCanonicalAst(item));
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const out: Record<string, CanonicalValueAST> = {};
    for (const key of Object.keys(record).sort(compareUtf16)) {
      const v = record[key];
      if (v !== undefined) {
        out[key] = toCanonicalAst(v);
      }
    }
    return out;
  }
  return String(value);
}

/** Deep-clones plain JSON-compatible structures. */
export function deepClone<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => deepClone(item)) as unknown as T;
  }
  const src = value as Record<string, unknown>;
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(src)) {
    out[key] = deepClone(src[key]);
  }
  return out as T;
}

/** Recursively freezes an object graph. */
export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      deepFreeze(item);
    }
    return Object.freeze(value);
  }
  const obj = value as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    deepFreeze(obj[key]);
  }
  return Object.freeze(value);
}

/** Projects a LatticeScopeDescriptor down to a single LatticeCoord for S02 queries. */
export function scopeToLatticeCoord(scope: LatticeScopeDescriptor): LatticeCoord {
  const axisVal = (axis: AxisScope): string =>
    axis.mode === 'EXACT_SET' && axis.values.length === 1 ? axis.values[0] : '*';
  return {
    brand: axisVal(scope.brand),
    region: axisVal(scope.region),
    locale: axisVal(scope.locale),
    channel: axisVal(scope.channel),
  };
}

/** Converts a LatticeCoord into an exact LatticeScopeDescriptor (with '*' mapped to ALL). */
export function coordToLatticeScope(coord: LatticeCoord): LatticeScopeDescriptor {
  const toAxis = (v: string): AxisScope =>
    v === '*' ? { mode: 'ALL', values: [] } : { mode: 'EXACT_SET', values: [v] };
  return {
    brand: toAxis(coord.brand),
    region: toAxis(coord.region),
    locale: toAxis(coord.locale),
    channel: toAxis(coord.channel),
  };
}

function axisScopesOverlap(a: AxisScope, b: AxisScope): boolean {
  if (a.mode === 'ALL' || b.mode === 'ALL') return true;
  const setB = new Set(b.values);
  return a.values.some((v) => setB.has(v));
}

/** Returns true iff two 4D BRLC LatticeScopeDescriptors have non-empty intersection. */
export function latticeScopesOverlap(
  a: LatticeScopeDescriptor,
  b: LatticeScopeDescriptor
): boolean {
  return (
    axisScopesOverlap(a.brand, b.brand) &&
    axisScopesOverlap(a.region, b.region) &&
    axisScopesOverlap(a.locale, b.locale) &&
    axisScopesOverlap(a.channel, b.channel)
  );
}

/** Computes canonical digest of a BlastRadiusGraphDiff body (excluding diff_digest and blast_radius_proof). */
export function computeBlastRadiusDiffDigest(
  diff: Omit<BlastRadiusGraphDiff, 'diff_digest' | 'blast_radius_proof'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'branch',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(diff),
  });
}

/** Computes canonical digest of an ApprovalDossier body (excluding dossier_digest). */
export function computeApprovalDossierDigest(
  dossier: Omit<ApprovalDossier, 'dossier_digest'>
): ContentDigest {
  const elided = elideOcCtrCtrl002Defaults('ApprovalDossier', { ...dossier });
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(elided),
  });
}

/** Computes canonical digest signed by a HUMAN_ROOT principal on SubmitQuorumDecision. */
export function computeQuorumDecisionDigest(params: {
  dossier_id: string;
  decision: HumanDecision;
  signer_role: PrincipalRole;
  rationale_digest: ContentDigest;
}): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'quorum',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      dossier_id: params.dossier_id,
      decision: params.decision,
      signer_role: params.signer_role,
      rationale_digest: params.rationale_digest,
    }),
  });
}

/** Computes canonical target digest for AutonomyDial calibration QuorumAttestations. */
export function computeAutonomyCalibrationTargetDigest(params: {
  policy_id: string;
  requested_tier: AutonomyTier;
  eval_tx: number;
}): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'quorum',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      policy_id: params.policy_id,
      requested_tier: params.requested_tier,
      eval_tx: params.eval_tx,
    }),
  });
}

/** Computes canonical digest of an AutonomyDialPolicy body (excluding policy_digest). */
export function computeAutonomyDialPolicyDigest(
  policy: Omit<AutonomyDialPolicy, 'policy_digest'>
): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'proposal',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst(policy),
  });
}

/** Computes canonical target digest for EMERGENCY_CIRCUIT_BREAK_RESET QuorumAttestations. */
export function computeCircuitBreakerResetTargetDigest(breakerId: string): ContentDigest {
  return ComputeCanonicalDigest({
    alg: 'blake3-256',
    domain: 'quorum',
    profile: 'OC-CANON-JSON-v1',
    value: toCanonicalAst({
      ceremony: 'EMERGENCY_CIRCUIT_BREAK_RESET',
      breaker_id: breakerId,
    }),
  });
}

function makeGuard(
  guardId: string,
  requiredCapAction: string,
  requiredProofs: Array<{ proof_kind: ProofKind; predicate_id: string }> = [],
  opts?: {
    min_quorum?: number;
    predicate_expr?: ProofCarryingGuard['predicate_expr'];
  }
): ProofCarryingGuard {
  return {
    guard_id: guardId,
    required_cap_action: requiredCapAction,
    required_proofs: requiredProofs.map((pair) => ({
      acceptable_proofs: [{ proof_kind: pair.proof_kind, predicate_id: pair.predicate_id }],
    })),
    min_quorum: opts?.min_quorum ?? 0,
    max_proof_age_secs: null,
    predicate_expr: opts?.predicate_expr ?? {
      kind: 'CMP',
      op: 'EQ',
      left: 1,
      right: 1,
    },
    custom_guard_id: null,
  };
}

/**
 * Builds the canonical S03 SignOffFSM (`OC-FSM-SIGNOFF`) StatechartSpec
 * covering transitions SO-T01 through SO-T14 (Spec 03 §2.3 & Spec 09 §3.2).
 */
export function buildSignOffStatechartSpec(): StatechartSpec {
  const events = [
    'DOSSIER_READY',
    'DOSSIER_INVALID',
    'TTL_EXPIRED',
    'CAST_APPROVAL',
    'CAST_REJECTION',
    'CIRCUIT_BREAK',
  ].map((event_type) => ({
    event_type,
    payload_schema_id: 'OC-SCHEMA-EVT-V1',
    is_internal: false,
  }));

  const guards: ProofCarryingGuard[] = [
    makeGuard('G-SO-T01', 'OC-CAP-FSM-SIGNOFF-SUBMIT', [
      { proof_kind: 'BLAST_RADIUS_DIGEST', predicate_id: 'OC-PROOF-BLAST-RADIUS' },
      { proof_kind: 'STRUCTURAL_SCHEMA', predicate_id: 'OC-PROOF-PROOF-BUNDLE' },
    ]),
    makeGuard('G-SO-T02', 'OC-CAP-FSM-SIGNOFF-REJECT', [
      { proof_kind: 'COUNTEREXAMPLE_WITNESS', predicate_id: 'OC-PROOF-DOSSIER-ERROR' },
    ]),
    makeGuard('G-SO-T03', 'OC-CAP-FSM-SYSTEM-TIMER', [], {
      predicate_expr: {
        kind: 'CMP',
        op: 'LTE',
        left: { kind: 'SNAPSHOT_ATTR', attr: 'dossier.expires_at_ns' },
        right: { kind: 'SNAPSHOT_ATTR', attr: 'eval_time_ns' },
      },
    }),
    makeGuard(
      'G-SO-T04',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'CMP',
          op: 'LT',
          left: { kind: 'SNAPSHOT_ATTR', attr: 'valid_distinct_approvals', add: 1 },
          right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
        },
      }
    ),
    makeGuard(
      'G-SO-T05',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'CMP',
          op: 'GTE',
          left: { kind: 'QUORUM_COUNT' },
          right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
        },
      }
    ),
    makeGuard(
      'G-SO-T06',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'AND',
          operands: [
            { kind: 'SNAPSHOT_ATTR', attr: 'signer_not_yet_recorded' },
            {
              kind: 'CMP',
              op: 'LT',
              left: { kind: 'SNAPSHOT_ATTR', attr: 'valid_distinct_approvals', add: 1 },
              right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
            },
          ],
        },
      }
    ),
    makeGuard(
      'G-SO-T07',
      'OC-CAP-FSM-SIGNOFF-ATTEST',
      [{ proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-APPROVAL' }],
      {
        min_quorum: 1,
        predicate_expr: {
          kind: 'AND',
          operands: [
            { kind: 'SNAPSHOT_ATTR', attr: 'signer_not_yet_recorded' },
            {
              kind: 'CMP',
              op: 'GTE',
              left: { kind: 'QUORUM_COUNT' },
              right: { kind: 'SNAPSHOT_ATTR', attr: 'required_m' },
            },
          ],
        },
      }
    ),
    makeGuard('G-SO-T08', 'OC-CAP-FSM-SIGNOFF-REJECT', [
      { proof_kind: 'SIGNOFF_ATTESTATION', predicate_id: 'OC-PROOF-HUMAN-REJECTION' },
    ]),
    makeGuard('G-SO-T12', 'OC-CAP-FSM-SIGNOFF-CIRCUIT-BREAK', [
      { proof_kind: 'CIRCUIT_BREAKER', predicate_id: 'OC-PROOF-CIRCUIT-BREAKER' },
    ]),
  ];

  return {
    machine_id: 'OC-FSM-SIGNOFF',
    semver: '1.0.0',
    initial_state: 'PendingDossier',
    max_rtc_microsteps: 16,
    states: [
      {
        state_id: 'PendingDossier',
        kind: 'ATOMIC',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'UnderHumanReview',
        kind: 'ATOMIC',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'QuorumPartial',
        kind: 'ATOMIC',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'Approved',
        kind: 'TERMINAL',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'Rejected',
        kind: 'TERMINAL',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'Expired',
        kind: 'TERMINAL',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
      {
        state_id: 'CircuitBroken',
        kind: 'TERMINAL',
        parent_id: null,
        region_id: null,
        initial_child_id: null,
        entry_actions: [],
        exit_actions: [],
      },
    ],
    events,
    guards,
    transitions: [
      {
        transition_id: 'SO-T01',
        from_state: 'PendingDossier',
        event_type: 'DOSSIER_READY',
        guard_id: 'G-SO-T01',
        priority: 10,
        to_state: 'UnderHumanReview',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T02',
        from_state: 'PendingDossier',
        event_type: 'DOSSIER_INVALID',
        guard_id: 'G-SO-T02',
        priority: 10,
        to_state: 'Rejected',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T03',
        from_state: 'PendingDossier',
        event_type: 'TTL_EXPIRED',
        guard_id: 'G-SO-T03',
        priority: 20,
        to_state: 'Expired',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T04',
        from_state: 'UnderHumanReview',
        event_type: 'CAST_APPROVAL',
        guard_id: 'G-SO-T04',
        priority: 10,
        to_state: 'QuorumPartial',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T05',
        from_state: 'UnderHumanReview',
        event_type: 'CAST_APPROVAL',
        guard_id: 'G-SO-T05',
        priority: 20,
        to_state: 'Approved',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T06',
        from_state: 'QuorumPartial',
        event_type: 'CAST_APPROVAL',
        guard_id: 'G-SO-T06',
        priority: 10,
        to_state: 'QuorumPartial',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: 64,
      },
      {
        transition_id: 'SO-T07',
        from_state: 'QuorumPartial',
        event_type: 'CAST_APPROVAL',
        guard_id: 'G-SO-T07',
        priority: 20,
        to_state: 'Approved',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T08',
        from_state: 'UnderHumanReview',
        event_type: 'CAST_REJECTION',
        guard_id: 'G-SO-T08',
        priority: 30,
        to_state: 'Rejected',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T09',
        from_state: 'QuorumPartial',
        event_type: 'CAST_REJECTION',
        guard_id: 'G-SO-T08',
        priority: 30,
        to_state: 'Rejected',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T10',
        from_state: 'UnderHumanReview',
        event_type: 'TTL_EXPIRED',
        guard_id: 'G-SO-T03',
        priority: 50,
        to_state: 'Expired',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T11',
        from_state: 'QuorumPartial',
        event_type: 'TTL_EXPIRED',
        guard_id: 'G-SO-T03',
        priority: 50,
        to_state: 'Expired',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T12',
        from_state: 'PendingDossier',
        event_type: 'CIRCUIT_BREAK',
        guard_id: 'G-SO-T12',
        priority: 100,
        to_state: 'CircuitBroken',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T13',
        from_state: 'UnderHumanReview',
        event_type: 'CIRCUIT_BREAK',
        guard_id: 'G-SO-T12',
        priority: 100,
        to_state: 'CircuitBroken',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
      {
        transition_id: 'SO-T14',
        from_state: 'QuorumPartial',
        event_type: 'CIRCUIT_BREAK',
        guard_id: 'G-SO-T12',
        priority: 100,
        to_state: 'CircuitBroken',
        kind: 'EXTERNAL',
        transition_actions: [],
        max_retry_bound: null,
      },
    ],
  };
}
