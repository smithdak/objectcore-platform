import { isValidHex64 } from '@objectcore/canonical-ir';
import {
  EnvironmentKind_VARIANTS,
  IRDigestDomain_VARIANTS,
  IRHashAlg_VARIANTS,
  type CaptureBaselineInput,
  type Checkpoint,
  type ConnectionSpec,
  type DeltaBatchResult,
  type IRChunk,
  type IRDigest,
  type ScopeFilter,
  type TimestampUTC,
} from '@objectcore/ir-contracts';
import { createSpiError } from './errors.js';

const INLINE_SECRET_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/i,
  /\b(?:bearer|basic)\s+[A-Za-z0-9._~+/-]{8,}/i,
  /\b(?:password|passwd|client_secret|private_key|api_key)\s*[:=]\s*\S+/i,
  /\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b/,
  /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/,
];

function isValidTimestamp(ts: TimestampUTC | null | undefined): ts is TimestampUTC {
  return (
    ts !== null &&
    ts !== undefined &&
    typeof ts === 'object' &&
    typeof ts.iso8601_utc === 'string' &&
    ts.iso8601_utc.length > 0 &&
    typeof ts.epoch_ms === 'number' &&
    Number.isFinite(ts.epoch_ms) &&
    ts.epoch_ms >= 0
  );
}

function isValidDigest(digest: IRDigest | null | undefined): digest is IRDigest {
  return (
    digest !== null &&
    digest !== undefined &&
    typeof digest === 'object' &&
    (IRHashAlg_VARIANTS as readonly string[]).includes(digest.alg) &&
    (IRDigestDomain_VARIANTS as readonly string[]).includes(digest.domain) &&
    isValidHex64(digest.digest_hex)
  );
}

/**
 * Validates zero-privilege read-only ConnectionSpec requirements (INV-SPI-002):
 * - read_only_enforced === true
 * - auth_secret_ref is a non-empty vault reference rather than an inline credential
 * - valid environment_kind, positive concurrency/rate/timeout bounds
 */
export function validateConnectionSpec(conn: ConnectionSpec): void {
  if (!conn || typeof conn !== 'object') {
    throw createSpiError('E_SPI_UNAUTHORIZED_CAPABILITY', 'ConnectionSpec must be a valid object.');
  }
  const adapterId = conn.adapter_id || 'unknown';
  if (typeof conn.connection_id !== 'string' || conn.connection_id.trim().length === 0) {
    throw createSpiError('E_SPI_UNAUTHORIZED_CAPABILITY', 'ConnectionSpec.connection_id must be non-empty.', adapterId);
  }
  if (typeof conn.adapter_id !== 'string' || conn.adapter_id.trim().length === 0) {
    throw createSpiError('E_SPI_UNAUTHORIZED_CAPABILITY', 'ConnectionSpec.adapter_id must be non-empty.');
  }
  if (typeof conn.base_endpoint !== 'string' || conn.base_endpoint.trim().length === 0) {
    throw createSpiError('E_SPI_SOURCE_UNREACHABLE', 'ConnectionSpec.base_endpoint must be non-empty.', adapterId);
  }
  if (conn.read_only_enforced !== true) {
    throw createSpiError(
      'E_SPI_AUTH_INSUFFICIENT_READONLY',
      'ConnectionSpec.read_only_enforced must be true for zero-privilege SPI operations.',
      adapterId,
    );
  }
  if (typeof conn.auth_secret_ref !== 'string' || conn.auth_secret_ref.trim().length === 0) {
    throw createSpiError(
      'E_SPI_AUTH_INSUFFICIENT_READONLY',
      'ConnectionSpec.auth_secret_ref must reference a vault secret handle.',
      adapterId,
    );
  }
  for (const pattern of INLINE_SECRET_PATTERNS) {
    if (pattern.test(conn.auth_secret_ref)) {
      throw createSpiError(
        'E_SPI_AUTH_INSUFFICIENT_READONLY',
        'ConnectionSpec.auth_secret_ref must be a vault handle, never an inline secret or token.',
        adapterId,
      );
    }
  }
  if (!(EnvironmentKind_VARIANTS as readonly string[]).includes(conn.environment_kind)) {
    throw createSpiError(
      'E_SPI_UNAUTHORIZED_CAPABILITY',
      `Unsupported environment_kind "${String(conn.environment_kind)}".`,
      adapterId,
    );
  }
  if (!Number.isInteger(conn.max_concurrency) || conn.max_concurrency < 1) {
    throw createSpiError('E_SPI_UNAUTHORIZED_CAPABILITY', 'ConnectionSpec.max_concurrency must be >= 1.', adapterId);
  }
  if (typeof conn.rate_limit_rps !== 'number' || !Number.isFinite(conn.rate_limit_rps) || conn.rate_limit_rps <= 0) {
    throw createSpiError('E_SPI_RATE_LIMITED', 'ConnectionSpec.rate_limit_rps must be > 0.', adapterId);
  }
  if (typeof conn.timeout_ms !== 'number' || !Number.isFinite(conn.timeout_ms) || conn.timeout_ms <= 0) {
    throw createSpiError('E_SPI_TIMEOUT', 'ConnectionSpec.timeout_ms must be > 0.', adapterId);
  }
}

/** Validates ScopeFilter bounds for deterministic snapshot chunking. */
export function validateScopeFilter(scope: ScopeFilter, adapterId?: string): void {
  if (!scope || typeof scope !== 'object') {
    throw createSpiError('E_SPI_CONFORMANCE_FAILED', 'ScopeFilter must be a valid object.', adapterId);
  }
  if (!Number.isInteger(scope.max_items_per_chunk) || scope.max_items_per_chunk < 1) {
    throw createSpiError('E_SPI_CONFORMANCE_FAILED', 'ScopeFilter.max_items_per_chunk must be >= 1.', adapterId);
  }
  if (scope.modified_after !== null && !isValidTimestamp(scope.modified_after)) {
    throw createSpiError('E_SPI_CONFORMANCE_FAILED', 'ScopeFilter.modified_after must be null or valid TimestampUTC.', adapterId);
  }
}

/**
 * Validates non-mutating probe guards for captureBehavioralBaseline (INV-SPI-002):
 * rejects any SyntheticFormProbe lacking require_non_mutating_marker === true or
 * missing conn.probe_dry_run_headers.
 */
export function validateCaptureBaselineInput(input: CaptureBaselineInput): void {
  validateConnectionSpec(input.conn);
  const adapterId = input.conn.adapter_id;
  if (!input.probes || typeof input.probes !== 'object') {
    throw createSpiError('E_SPI_SOURCE_MUTATION_FORBIDDEN', 'RouteProbeSet is required.', adapterId);
  }
  if (input.probes.require_non_mutating_marker !== true) {
    throw createSpiError(
      'E_SPI_SOURCE_MUTATION_FORBIDDEN',
      'RouteProbeSet.require_non_mutating_marker must be true to guarantee zero source mutations.',
      adapterId,
    );
  }
  const hasDryRunHeaders =
    input.conn.probe_dry_run_headers !== null &&
    input.conn.probe_dry_run_headers !== undefined &&
    Object.keys(input.conn.probe_dry_run_headers).length > 0;

  for (const formProbe of input.probes.synthetic_form_probes) {
    if (formProbe.require_non_mutating_marker !== true) {
      throw createSpiError(
        'E_SPI_SOURCE_MUTATION_FORBIDDEN',
        `SyntheticFormProbe "${formProbe.effect_id}" rejected: require_non_mutating_marker must be true.`,
        adapterId,
      );
    }
    if (!hasDryRunHeaders) {
      throw createSpiError(
        'E_SPI_SOURCE_MUTATION_FORBIDDEN',
        `SyntheticFormProbe "${formProbe.effect_id}" rejected: conn.probe_dry_run_headers must be non-empty.`,
        adapterId,
      );
    }
  }
}

/** Validates structural integrity of an opaque Checkpoint record. */
export function validateCheckpoint(checkpoint: Checkpoint, expectedAdapterId?: string): void {
  if (!checkpoint || typeof checkpoint !== 'object') {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint must be a valid object.', expectedAdapterId);
  }
  const adapterId = checkpoint.adapter_id || expectedAdapterId || 'unknown';
  if (typeof checkpoint.adapter_id !== 'string' || checkpoint.adapter_id.trim().length === 0) {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint.adapter_id must be non-empty.', adapterId);
  }
  if (expectedAdapterId && checkpoint.adapter_id !== expectedAdapterId) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `Checkpoint.adapter_id "${checkpoint.adapter_id}" does not match expected "${expectedAdapterId}".`,
      expectedAdapterId,
    );
  }
  if (typeof checkpoint.cursor_token !== 'string' || checkpoint.cursor_token.trim().length === 0) {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint.cursor_token must be non-empty.', adapterId);
  }
  if (!Number.isInteger(checkpoint.sequence_num) || checkpoint.sequence_num < 0) {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint.sequence_num must be a non-negative integer.', adapterId);
  }
  if (typeof checkpoint.partition_key !== 'string' || checkpoint.partition_key.trim().length === 0) {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint.partition_key must be non-empty.', adapterId);
  }
  if (!isValidTimestamp(checkpoint.source_watermark)) {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint.source_watermark must be a valid TimestampUTC.', adapterId);
  }
  if (!isValidDigest(checkpoint.state_digest)) {
    throw createSpiError('E_SPI_CHECKPOINT_INVALID', 'Checkpoint.state_digest must be a valid IRDigest.', adapterId);
  }
}

export interface CheckpointMonotonicityResult {
  valid: boolean;
  violations: string[];
}

/**
 * Pure monotonicity checker over a sequence of Checkpoints (INV-SPI-003).
 * Verifies valid structure, consistent adapter_id, non-decreasing source_watermark,
 * and strictly increasing (or non-decreasing when strictSequence=false) sequence_num.
 */
export function checkCheckpointMonotonicity(
  checkpoints: readonly Checkpoint[],
  options: { strictSequence?: boolean; expectedAdapterId?: string } = {},
): CheckpointMonotonicityResult {
  const strictSequence = options.strictSequence ?? true;
  const violations: string[] = [];

  for (let i = 0; i < checkpoints.length; i++) {
    const cp = checkpoints[i]!;
    try {
      validateCheckpoint(cp, options.expectedAdapterId);
    } catch (err) {
      violations.push(`checkpoints[${i}]: ${err instanceof Error ? err.message : String(err)}`);
      continue;
    }

    if (i > 0) {
      const prev = checkpoints[i - 1]!;
      if (cp.adapter_id !== prev.adapter_id) {
        violations.push(
          `checkpoints[${i}]: adapter_id changed from "${prev.adapter_id}" to "${cp.adapter_id}".`,
        );
      }
      if (strictSequence ? cp.sequence_num <= prev.sequence_num : cp.sequence_num < prev.sequence_num) {
        violations.push(
          `checkpoints[${i}]: sequence_num ${cp.sequence_num} is not ${strictSequence ? 'strictly greater than' : '>='} previous ${prev.sequence_num}.`,
        );
      }
      if (cp.source_watermark.epoch_ms < prev.source_watermark.epoch_ms) {
        violations.push(
          `checkpoints[${i}]: source_watermark.epoch_ms ${cp.source_watermark.epoch_ms} regressed below ${prev.source_watermark.epoch_ms}.`,
        );
      }
      if (strictSequence && cp.cursor_token === prev.cursor_token) {
        violations.push(
          `checkpoints[${i}]: cursor_token "${cp.cursor_token}" did not advance from previous checkpoint.`,
        );
      }
    }
  }

  return {
    valid: violations.length === 0,
    violations,
  };
}

/**
 * Validates checkpoint progression across snapshot() chunk emission (INV-SPI-003).
 * Throws E_SPI_CHECKPOINT_INVALID if checkpoint monotonicity is violated.
 */
export function validateSnapshotCheckpointTransition(
  previousCheckpoint: Checkpoint | null,
  chunk: IRChunk,
  nextCheckpoint: Checkpoint,
  expectedAdapterId?: string,
): void {
  const adapterId = expectedAdapterId ?? chunk.checkpoint?.adapter_id ?? 'unknown';
  validateCheckpoint(chunk.checkpoint, expectedAdapterId);
  validateCheckpoint(nextCheckpoint, expectedAdapterId);

  if (previousCheckpoint !== null) {
    validateCheckpoint(previousCheckpoint, expectedAdapterId);
    const check = checkCheckpointMonotonicity([previousCheckpoint, chunk.checkpoint], {
      strictSequence: true,
      expectedAdapterId,
    });
    if (!check.valid) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Snapshot checkpoint failed monotonicity check: ${check.violations.join('; ')}`,
        adapterId,
      );
    }
  }

  if (nextCheckpoint.sequence_num < chunk.checkpoint.sequence_num) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `next_checkpoint.sequence_num (${nextCheckpoint.sequence_num}) regressed below chunk.checkpoint.sequence_num (${chunk.checkpoint.sequence_num}).`,
      adapterId,
    );
  }
  if (nextCheckpoint.source_watermark.epoch_ms < chunk.checkpoint.source_watermark.epoch_ms) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `next_checkpoint.source_watermark regressed below chunk.checkpoint.source_watermark.`,
      adapterId,
    );
  }
}

/**
 * Validates strictly monotonic incremental IRDeltaEvent records and latest_checkpoint
 * returned by delta() relative to the input `since` Checkpoint (INV-SPI-003).
 */
export function validateDeltaMonotonicity(
  since: Checkpoint,
  result: DeltaBatchResult,
  expectedAdapterId?: string,
): void {
  const adapterId = expectedAdapterId ?? since.adapter_id;
  validateCheckpoint(since, expectedAdapterId);
  validateCheckpoint(result.latest_checkpoint, since.adapter_id);

  let prevSeq = since.sequence_num;
  for (let i = 0; i < result.events.length; i++) {
    const evt = result.events[i]!;
    if (!Number.isInteger(evt.sequence_num) || evt.sequence_num <= prevSeq) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Delta event[${i}] ("${evt.event_id}") sequence_num ${evt.sequence_num} must be strictly greater than ${prevSeq}.`,
        adapterId,
      );
    }
    if (typeof evt.checkpoint_cursor !== 'string' || evt.checkpoint_cursor.trim().length === 0) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Delta event[${i}] ("${evt.event_id}") missing non-empty checkpoint_cursor.`,
        adapterId,
      );
    }
    if (!isValidDigest(evt.checkpoint_digest)) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Delta event[${i}] ("${evt.event_id}") has invalid checkpoint_digest.`,
        adapterId,
      );
    }
    prevSeq = evt.sequence_num;
  }

  if (result.events.length > 0) {
    if (result.latest_checkpoint.sequence_num < prevSeq) {
      throw createSpiError(
        'E_SPI_CHECKPOINT_INVALID',
        `Delta latest_checkpoint.sequence_num (${result.latest_checkpoint.sequence_num}) must be >= last event sequence_num (${prevSeq}).`,
        adapterId,
      );
    }
  } else if (result.latest_checkpoint.sequence_num < since.sequence_num) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `Delta latest_checkpoint.sequence_num (${result.latest_checkpoint.sequence_num}) regressed below since (${since.sequence_num}).`,
      adapterId,
    );
  }

  if (result.latest_checkpoint.source_watermark.epoch_ms < since.source_watermark.epoch_ms) {
    throw createSpiError(
      'E_SPI_CHECKPOINT_INVALID',
      `Delta latest_checkpoint.source_watermark regressed below since.source_watermark.`,
      adapterId,
    );
  }
}
