import type {
  BackpressureWatermarkPolicy,
  StreamBatchCheckpoint,
  StreamBatchPumpRequest,
} from '@objectcore/protocol-contracts';
import { assertValidNfcString, isValidHex64 } from '@objectcore/tcb-kernel';
import {
  isPlainObject,
  throwNodeRuntimeError,
  type StreamCreditSnapshot,
} from './types.js';

interface RecordedBatch {
  readonly batch_offset: number;
  readonly frame_count: number;
  readonly batch_byte_size: number;
  readonly payload_digest_hex: string;
  readonly checkpoint: StreamBatchCheckpoint;
}

interface StreamOffsetState {
  readonly stream_id: string;
  committed_offset: number;
  last_batch_offset: number | null;
  frames_processed: number;
  readonly batches_by_offset: Map<number, RecordedBatch>;
}

export interface BatchReservation {
  readonly replayCheckpoint?: StreamBatchCheckpoint;
  readonly batchBytes: number;
  readonly batchFrames: number;
  readonly previousPaused: boolean;
}

/**
 * Validates BackpressureWatermarkPolicy bounds on worker host boot.
 */
export function validateBackpressurePolicy(
  policy: unknown
): asserts policy is BackpressureWatermarkPolicy {
  if (!isPlainObject(policy)) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      'NodeWorkerHostConfig.backpressure_policy must be an object'
    );
  }
  const {
    low_watermark_bytes,
    high_watermark_bytes,
    max_in_flight_frames,
    max_frame_bytes,
  } = policy;

  if (
    typeof low_watermark_bytes !== 'number' ||
    !Number.isSafeInteger(low_watermark_bytes) ||
    low_watermark_bytes < 0
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `backpressure_policy.low_watermark_bytes must be a non-negative integer, got ${String(low_watermark_bytes)}`
    );
  }
  if (
    typeof high_watermark_bytes !== 'number' ||
    !Number.isSafeInteger(high_watermark_bytes) ||
    high_watermark_bytes <= 0 ||
    high_watermark_bytes < low_watermark_bytes
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `backpressure_policy.high_watermark_bytes (${String(high_watermark_bytes)}) must be > 0 and >= low_watermark_bytes (${low_watermark_bytes})`
    );
  }
  if (
    typeof max_in_flight_frames !== 'number' ||
    !Number.isSafeInteger(max_in_flight_frames) ||
    max_in_flight_frames <= 0
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `backpressure_policy.max_in_flight_frames must be a positive integer, got ${String(max_in_flight_frames)}`
    );
  }
  if (
    typeof max_frame_bytes !== 'number' ||
    !Number.isSafeInteger(max_frame_bytes) ||
    max_frame_bytes <= 0
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `backpressure_policy.max_frame_bytes must be a positive integer, got ${String(max_frame_bytes)}`
    );
  }
}

/**
 * Bounded byte/frame watermark credit ledger and monotonic stream checkpoint tracker
 * enforcing INV-PLAT-004 backpressure invariants for a single Node worker host epoch.
 */
export class HostBackpressureLedger {
  readonly policy: BackpressureWatermarkPolicy;
  private readonly hostId: string;
  private inFlightBytes = 0;
  private inFlightFrames = 0;
  private bufferedTaskCount = 0;
  private backpressurePaused = false;
  private readonly streams = new Map<string, StreamOffsetState>();

  constructor(hostId: string, policy: BackpressureWatermarkPolicy) {
    this.hostId = hostId;
    this.policy = { ...policy };
  }

  get in_flight_bytes(): number {
    return this.inFlightBytes;
  }

  get in_flight_frames(): number {
    return this.inFlightFrames;
  }

  get buffered_task_count(): number {
    return this.bufferedTaskCount;
  }

  get backpressure_paused(): boolean {
    return this.backpressurePaused;
  }

  get available_byte_credits(): number {
    return Math.max(0, this.policy.high_watermark_bytes - this.inFlightBytes);
  }

  private getOrCreateStream(streamId: string): StreamOffsetState {
    let stream = this.streams.get(streamId);
    if (!stream) {
      stream = {
        stream_id: streamId,
        committed_offset: 0,
        last_batch_offset: null,
        frames_processed: 0,
        batches_by_offset: new Map(),
      };
      this.streams.set(streamId, stream);
    }
    return stream;
  }

  validateRequestAndReserve(request: StreamBatchPumpRequest): BatchReservation {
    if (!isPlainObject(request)) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        'StreamBatchPumpRequest must be an object'
      );
    }
    if (typeof request.stream_id !== 'string' || request.stream_id.trim().length === 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        'StreamBatchPumpRequest.stream_id must be a non-empty string'
      );
    }
    try {
      assertValidNfcString(request.stream_id, 'StreamBatchPumpRequest.stream_id');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwNodeRuntimeError('E_PLAT_NODE_CHECKPOINT_FAILED', msg);
    }

    if (
      typeof request.batch_offset !== 'number' ||
      !Number.isSafeInteger(request.batch_offset) ||
      request.batch_offset < 0
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `Invalid batch_offset: ${String(request.batch_offset)}`
      );
    }
    if (
      typeof request.frame_count !== 'number' ||
      !Number.isSafeInteger(request.frame_count) ||
      request.frame_count < 0
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `Invalid frame_count: ${String(request.frame_count)}`
      );
    }
    if (
      typeof request.batch_byte_size !== 'number' ||
      !Number.isSafeInteger(request.batch_byte_size) ||
      request.batch_byte_size < 0
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `Invalid batch_byte_size: ${String(request.batch_byte_size)}`
      );
    }
    if (request.frame_count === 0 && request.batch_byte_size > 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        'Non-empty batch_byte_size requires frame_count > 0'
      );
    }
    if (!isValidHex64(request.payload_digest_hex)) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        'StreamBatchPumpRequest.payload_digest_hex must be 64 lowercase hex characters'
      );
    }

    const stream = this.streams.get(request.stream_id);
    if (stream) {
      const existing = stream.batches_by_offset.get(request.batch_offset);
      if (existing) {
        if (
          existing.frame_count === request.frame_count &&
          existing.batch_byte_size === request.batch_byte_size &&
          existing.payload_digest_hex === request.payload_digest_hex
        ) {
          return {
            replayCheckpoint: { ...existing.checkpoint },
            batchBytes: 0,
            batchFrames: 0,
            previousPaused: this.backpressurePaused,
          };
        }
        throwNodeRuntimeError(
          'E_PLAT_NODE_CHECKPOINT_FAILED',
          `Conflicting StreamBatchPumpRequest at already-committed offset ${request.batch_offset} on stream "${request.stream_id}"`
        );
      }

      if (
        stream.last_batch_offset !== null &&
        request.batch_offset <= stream.last_batch_offset
      ) {
        throwNodeRuntimeError(
          'E_PLAT_NODE_CHECKPOINT_FAILED',
          `Non-monotonic batch_offset ${request.batch_offset} <= last_batch_offset ${stream.last_batch_offset} on stream "${request.stream_id}"`
        );
      }
    }

    if (request.batch_byte_size > this.policy.max_frame_bytes) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
        `batch_byte_size (${request.batch_byte_size}) exceeds max_frame_bytes (${this.policy.max_frame_bytes})`
      );
    }

    if (this.backpressurePaused) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
        `Stream backpressure paused: in_flight_bytes (${this.inFlightBytes}) must drain to <= low_watermark_bytes (${this.policy.low_watermark_bytes})`
      );
    }

    if (this.inFlightBytes + request.batch_byte_size > this.policy.high_watermark_bytes) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
        `In-flight byte watermark exceeded: ${this.inFlightBytes} + ${request.batch_byte_size} > ${this.policy.high_watermark_bytes}`
      );
    }

    if (this.inFlightFrames + request.frame_count > this.policy.max_in_flight_frames) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
        `In-flight frame limit exceeded: ${this.inFlightFrames} + ${request.frame_count} > ${this.policy.max_in_flight_frames}`
      );
    }

    const previousPaused = this.backpressurePaused;
    this.inFlightBytes += request.batch_byte_size;
    this.inFlightFrames += request.frame_count;
    this.bufferedTaskCount += 1;

    if (
      this.inFlightBytes >= this.policy.high_watermark_bytes ||
      this.inFlightFrames >= this.policy.max_in_flight_frames
    ) {
      this.backpressurePaused = true;
    }

    return {
      batchBytes: request.batch_byte_size,
      batchFrames: request.frame_count,
      previousPaused,
    };
  }

  rollbackReservation(reservation: BatchReservation): void {
    this.inFlightBytes = Math.max(0, this.inFlightBytes - reservation.batchBytes);
    this.inFlightFrames = Math.max(0, this.inFlightFrames - reservation.batchFrames);
    this.bufferedTaskCount = Math.max(0, this.bufferedTaskCount - 1);
    this.backpressurePaused = reservation.previousPaused;
  }

  commitCheckpoint(request: StreamBatchPumpRequest): StreamBatchCheckpoint {
    const stream = this.getOrCreateStream(request.stream_id);
    const nextOffset =
      Math.max(stream.committed_offset, request.batch_offset) +
      Math.max(1, request.frame_count);
    stream.committed_offset = nextOffset;
    stream.last_batch_offset = request.batch_offset;
    stream.frames_processed += request.frame_count;

    const checkpoint: StreamBatchCheckpoint = {
      stream_id: request.stream_id,
      committed_offset: stream.committed_offset,
      frames_processed: stream.frames_processed,
      available_byte_credits: this.available_byte_credits,
    };

    stream.batches_by_offset.set(request.batch_offset, {
      batch_offset: request.batch_offset,
      frame_count: request.frame_count,
      batch_byte_size: request.batch_byte_size,
      payload_digest_hex: request.payload_digest_hex,
      checkpoint,
    });

    return { ...checkpoint };
  }

  releaseCredits(
    streamId: string,
    releasedBytes: number,
    releasedFrames = 0
  ): StreamCreditSnapshot {
    if (!Number.isSafeInteger(releasedBytes) || releasedBytes < 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `releasedBytes must be a non-negative integer, got ${String(releasedBytes)}`
      );
    }
    if (!Number.isSafeInteger(releasedFrames) || releasedFrames < 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `releasedFrames must be a non-negative integer, got ${String(releasedFrames)}`
      );
    }

    this.inFlightBytes = Math.max(0, this.inFlightBytes - releasedBytes);
    this.inFlightFrames = Math.max(0, this.inFlightFrames - releasedFrames);

    if (this.inFlightBytes === 0 && this.inFlightFrames === 0) {
      this.bufferedTaskCount = 0;
    }

    if (
      this.backpressurePaused &&
      this.inFlightBytes <= this.policy.low_watermark_bytes &&
      this.inFlightFrames < this.policy.max_in_flight_frames
    ) {
      this.backpressurePaused = false;
    }

    const existing = this.getStreamSnapshot(streamId);
    if (existing) {
      return existing;
    }

    return {
      host_id: this.hostId,
      stream_id: streamId,
      committed_offset: 0,
      last_batch_offset: null,
      frames_processed: 0,
      in_flight_bytes: this.inFlightBytes,
      in_flight_frames: this.inFlightFrames,
      available_byte_credits: this.available_byte_credits,
      backpressure_paused: this.backpressurePaused,
    };
  }

  drainAllBuffered(): number {
    const drained = this.bufferedTaskCount;
    this.inFlightBytes = 0;
    this.inFlightFrames = 0;
    this.bufferedTaskCount = 0;
    this.backpressurePaused = false;
    return drained;
  }

  getStreamSnapshot(streamId: string): StreamCreditSnapshot | null {
    const stream = this.streams.get(streamId);
    if (!stream) return null;
    return {
      host_id: this.hostId,
      stream_id: stream.stream_id,
      committed_offset: stream.committed_offset,
      last_batch_offset: stream.last_batch_offset,
      frames_processed: stream.frames_processed,
      in_flight_bytes: this.inFlightBytes,
      in_flight_frames: this.inFlightFrames,
      available_byte_credits: this.available_byte_credits,
      backpressure_paused: this.backpressurePaused,
    };
  }
}
