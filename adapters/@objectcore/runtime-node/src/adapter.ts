import { decodeOcapFrame, encodeOcapFrame } from '@objectcore/agent-ocap';
import type { HotSwapState } from '@objectcore/decision-contracts';
import {
  elideOcCtrPlat002Defaults,
  type NodeWorkerHostConfig,
  type NodeWorkerHostHandle,
  type PlatformNodeWorkerDrainedEvent,
  type StreamBatchCheckpoint,
  type StreamBatchPumpRequest,
  type WorkerDrainReceipt,
  type WorkerDrainRequest,
} from '@objectcore/protocol-contracts';
import type {
  CanonicalValueAST,
  ContentDigest,
  PrincipalId,
} from '@objectcore/tcb-contracts';
import {
  assertValidNfcString,
  ComputeCanonicalDigest,
  contentDigestEquals,
} from '@objectcore/tcb-kernel';
import {
  authorizeNodeRuntimeCapability,
  resolveAndVerifyS14Extensions,
} from './auth.js';
import {
  HostBackpressureLedger,
  validateBackpressurePolicy,
  type BatchReservation,
} from './backpressure.js';
import {
  isPlainObject,
  throwNodeRuntimeError,
  type NodeContractExecutionContext,
  type NodeDrainPhase,
  type NodeHostStatus,
  type NodeRuntimeAdapter,
  type NodeRuntimeAdapterOptions,
  type NodeWorkerHostSnapshot,
  type S14HostHotSwapCoordinationInput,
  type S14HostHotSwapCoordinationResult,
  type SigtermHookOptions,
  type StreamCreditSnapshot,
} from './types.js';

interface HostRecord {
  readonly host_id: string;
  readonly epoch_id: number;
  readonly pid: number;
  readonly config: NodeWorkerHostConfig;
  readonly config_digest: ContentDigest;
  readonly ledger: HostBackpressureLedger;
  readonly activeTasks: Set<Promise<unknown>>;
  readonly drainPhases: NodeDrainPhase[];
  status: NodeHostStatus;
  lastAuthorizedPrincipal: PrincipalId | null;
  lastDrainReceipt: WorkerDrainReceipt | null;
  inFlightDrainPromise: Promise<WorkerDrainReceipt> | null;
}

function computeHostConfigDigest(config: NodeWorkerHostConfig): ContentDigest {
  try {
    const elided = elideOcCtrPlat002Defaults(
      'NodeWorkerHostConfig',
      config as unknown as Record<string, unknown>
    );
    return ComputeCanonicalDigest({
      alg: 'blake3-256',
      domain: 'node',
      profile: 'OC-CANON-JSON-v1',
      value: elided as CanonicalValueAST,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `Invalid NodeWorkerHostConfig canonical representation: ${msg}`
    );
  }
}

function validateHostConfig(config: unknown): asserts config is NodeWorkerHostConfig {
  if (!isPlainObject(config)) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      'NodeWorkerHostConfig must be a plain object'
    );
  }
  if (typeof config.host_id !== 'string' || config.host_id.trim().length === 0) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      'NodeWorkerHostConfig.host_id must be a non-empty string'
    );
  }
  try {
    assertValidNfcString(config.host_id, 'NodeWorkerHostConfig.host_id');
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throwNodeRuntimeError('E_PLAT_NODE_WORKER_BOOT_FAILED', msg);
  }

  if (
    typeof config.epoch_id !== 'number' ||
    !Number.isSafeInteger(config.epoch_id) ||
    config.epoch_id < 0
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `NodeWorkerHostConfig.epoch_id must be a non-negative integer, got ${String(config.epoch_id)}`
    );
  }

  if (
    typeof config.max_concurrency !== 'number' ||
    !Number.isSafeInteger(config.max_concurrency) ||
    config.max_concurrency < 1 ||
    config.max_concurrency > 65535
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      `NodeWorkerHostConfig.max_concurrency must be a uint16 >= 1, got ${String(config.max_concurrency)}`
    );
  }

  if (!Array.isArray(config.registered_extension_ids)) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      'NodeWorkerHostConfig.registered_extension_ids must be an array'
    );
  }
  for (const extId of config.registered_extension_ids) {
    if (typeof extId !== 'string' || extId.trim().length === 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        'NodeWorkerHostConfig.registered_extension_ids entries must be non-empty strings'
      );
    }
    try {
      assertValidNfcString(extId, 'registered_extension_ids[]');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwNodeRuntimeError('E_PLAT_NODE_WORKER_BOOT_FAILED', msg);
    }
  }

  validateBackpressurePolicy(config.backpressure_policy);

  if (
    config._preservedExtensions !== undefined &&
    !isPlainObject(config._preservedExtensions)
  ) {
    throwNodeRuntimeError(
      'E_PLAT_NODE_WORKER_BOOT_FAILED',
      'NodeWorkerHostConfig._preservedExtensions must be a plain object when supplied'
    );
  }
}

function buildHostSnapshot(host: HostRecord): NodeWorkerHostSnapshot {
  return {
    host_id: host.host_id,
    epoch_id: host.epoch_id,
    pid: host.pid,
    status: host.status,
    max_concurrency: host.config.max_concurrency,
    active_tasks: host.activeTasks.size,
    registered_extension_ids: [...host.config.registered_extension_ids],
    backpressure_policy: { ...host.ledger.policy },
    in_flight_bytes: host.ledger.in_flight_bytes,
    in_flight_frames: host.ledger.in_flight_frames,
    available_byte_credits: host.ledger.available_byte_credits,
    backpressure_paused: host.ledger.backpressure_paused,
    config_digest: { ...host.config_digest },
    drain_phases: [...host.drainPhases],
    last_drain_receipt: host.lastDrainReceipt ? { ...host.lastDrainReceipt } : null,
  };
}

/**
 * Instantiates the S19 Layer-3 Node Worker Host Micro-Adapter implementing
 * OC-CTR-PLAT-002 (StartNodeWorkerHost, PumpBackpressuredStream, DrainNodeWorkerGracefully)
 * with bounded backpressure watermarks, 4-phase epoch draining, and S14 adapter binding.
 */
export function createNodeRuntimeAdapter(
  options?: NodeRuntimeAdapterOptions
): NodeRuntimeAdapter {
  const hosts = new Map<string, HostRecord>();
  const events: PlatformNodeWorkerDrainedEvent[] = [];
  let globalLastPrincipal: PrincipalId | null = null;

  const nowMs = options?.nowMs ?? (() => Date.now());
  const defaultPid =
    options?.pid !== undefined && Number.isSafeInteger(options.pid) && options.pid > 0
      ? options.pid
      : Math.max(1, process.pid);

  const emitDrainedEvent = (receipt: WorkerDrainReceipt): void => {
    const event: PlatformNodeWorkerDrainedEvent = {
      event_id: 'OC-EVT-PLAT-NODE-DRAINED',
      emission_guarantee: 'at-least-once',
      payload: { ...receipt },
    };
    events.push(event);
    options?.onEvent?.(event);
  };

  async function StartNodeWorkerHost(
    input: NodeWorkerHostConfig,
    ctx?: NodeContractExecutionContext
  ): Promise<NodeWorkerHostHandle> {
    const principal = authorizeNodeRuntimeCapability({
      requiredAction: 'OC-CAP-PLAT-NODE-HOST',
      ctx,
      preservedExtensions: isPlainObject(input) ? input._preservedExtensions : undefined,
      options,
    });
    if (principal) {
      globalLastPrincipal = principal;
    }

    validateHostConfig(input);
    const configDigest = computeHostConfigDigest(input);

    const existing = hosts.get(input.host_id);
    if (existing) {
      if (existing.status === 'DRAINING') {
        throwNodeRuntimeError(
          'E_PLAT_NODE_EPOCH_CONFLICT',
          `Host "${input.host_id}" epoch ${existing.epoch_id} is currently draining`
        );
      }
      if (existing.status === 'ACTIVE') {
        if (existing.epoch_id === input.epoch_id) {
          if (contentDigestEquals(existing.config_digest, configDigest)) {
            return {
              host_id: existing.host_id,
              epoch_id: existing.epoch_id,
              pid: existing.pid,
              status: existing.status,
            };
          }
          throwNodeRuntimeError(
            'E_PLAT_NODE_EPOCH_CONFLICT',
            `Host "${input.host_id}" epoch ${input.epoch_id} is already active with a conflicting configuration`
          );
        }
        throwNodeRuntimeError(
          'E_PLAT_NODE_EPOCH_CONFLICT',
          `Host "${input.host_id}" is active on epoch ${existing.epoch_id}; drain gracefully before booting epoch ${input.epoch_id}`
        );
      }
      if (input.epoch_id <= existing.epoch_id) {
        throwNodeRuntimeError(
          'E_PLAT_NODE_EPOCH_CONFLICT',
          `Requested epoch ${input.epoch_id} conflicts with retired epoch ${existing.epoch_id} on host "${input.host_id}"`
        );
      }
    }

    if (options?.extensionRegistry) {
      resolveAndVerifyS14Extensions({
        extensionRegistry: options.extensionRegistry,
        extensionIds: input.registered_extension_ids,
        epochId: input.epoch_id,
        ctx,
        options,
      });
    }

    const clonedConfig: NodeWorkerHostConfig = {
      host_id: input.host_id,
      epoch_id: input.epoch_id,
      registered_extension_ids: [...input.registered_extension_ids],
      max_concurrency: input.max_concurrency,
      backpressure_policy: { ...input.backpressure_policy },
      ...(input._preservedExtensions !== undefined
        ? { _preservedExtensions: { ...input._preservedExtensions } }
        : {}),
    };

    const record: HostRecord = {
      host_id: clonedConfig.host_id,
      epoch_id: clonedConfig.epoch_id,
      pid: defaultPid,
      config: clonedConfig,
      config_digest: configDigest,
      ledger: new HostBackpressureLedger(
        clonedConfig.host_id,
        clonedConfig.backpressure_policy
      ),
      activeTasks: new Set(),
      drainPhases: [],
      status: 'ACTIVE',
      lastAuthorizedPrincipal: principal,
      lastDrainReceipt: null,
      inFlightDrainPromise: null,
    };

    hosts.set(record.host_id, record);

    return {
      host_id: record.host_id,
      epoch_id: record.epoch_id,
      pid: record.pid,
      status: record.status,
    };
  }

  async function PumpBackpressuredStream(
    input: StreamBatchPumpRequest,
    ctx?: NodeContractExecutionContext
  ): Promise<StreamBatchCheckpoint> {
    const principal = authorizeNodeRuntimeCapability({
      requiredAction: 'OC-CAP-PLAT-NODE-STREAM',
      ctx,
      options,
    });

    if (!isPlainObject(input) || typeof input.host_id !== 'string' || input.host_id.trim().length === 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        'StreamBatchPumpRequest.host_id must be a non-empty string'
      );
    }

    const host = hosts.get(input.host_id);
    if (!host) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `Unknown Node worker host "${input.host_id}"`
      );
    }
    if (principal) {
      host.lastAuthorizedPrincipal = principal;
      globalLastPrincipal = principal;
    }

    if (host.status !== 'ACTIVE') {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `Host "${host.host_id}" epoch ${host.epoch_id} is "${host.status}" and rejects new stream batches`
      );
    }

    const reservation: BatchReservation = host.ledger.validateRequestAndReserve(input);
    if (reservation.replayCheckpoint) {
      return reservation.replayCheckpoint;
    }

    if (options?.onStreamBatch) {
      if (host.activeTasks.size >= host.config.max_concurrency) {
        host.ledger.rollbackReservation(reservation);
        throwNodeRuntimeError(
          'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
          `Host "${host.host_id}" reached max_concurrency (${host.config.max_concurrency})`
        );
      }

      const taskPromise = Promise.resolve().then(() =>
        options.onStreamBatch!(input, buildHostSnapshot(host))
      );
      host.activeTasks.add(taskPromise);
      try {
        await taskPromise;
      } catch (err) {
        host.ledger.rollbackReservation(reservation);
        if (err instanceof Error && err.message.startsWith('[E_PLAT_NODE_')) {
          throw err;
        }
        const msg = err instanceof Error ? err.message : String(err);
        throwNodeRuntimeError(
          'E_PLAT_NODE_CHECKPOINT_FAILED',
          `Stream batch handler failed: ${msg}`
        );
      } finally {
        host.activeTasks.delete(taskPromise);
      }

      if ((host.status as NodeHostStatus) !== 'ACTIVE') {
        throwNodeRuntimeError(
          'E_PLAT_NODE_EPOCH_CONFLICT',
          `Host "${host.host_id}" epoch ${host.epoch_id} transitioned to "${host.status}" while batch was in flight`
        );
      }
    }

    return host.ledger.commitCheckpoint(input);
  }

  async function DrainNodeWorkerGracefully(
    input: WorkerDrainRequest,
    ctx?: NodeContractExecutionContext
  ): Promise<WorkerDrainReceipt> {
    const principal = authorizeNodeRuntimeCapability({
      requiredAction: 'OC-CAP-PLAT-NODE-DRAIN',
      ctx,
      options,
    });

    if (!isPlainObject(input)) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        'WorkerDrainRequest must be a plain object'
      );
    }
    if (typeof input.host_id !== 'string' || input.host_id.trim().length === 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        'WorkerDrainRequest.host_id must be a non-empty string'
      );
    }
    if (
      typeof input.epoch_id !== 'number' ||
      !Number.isSafeInteger(input.epoch_id) ||
      input.epoch_id < 0
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `WorkerDrainRequest.epoch_id must be a non-negative integer, got ${String(input.epoch_id)}`
      );
    }
    if (
      typeof input.drain_timeout_ms !== 'number' ||
      !Number.isFinite(input.drain_timeout_ms) ||
      input.drain_timeout_ms <= 0
    ) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_DRAIN_TIMEOUT',
        `WorkerDrainRequest.drain_timeout_ms must be > 0, got ${String(input.drain_timeout_ms)}`
      );
    }
    if (typeof input.reason !== 'string' || input.reason.trim().length === 0) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        'WorkerDrainRequest.reason must be a non-empty string'
      );
    }
    try {
      assertValidNfcString(input.reason, 'WorkerDrainRequest.reason');
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throwNodeRuntimeError('E_PLAT_NODE_EPOCH_CONFLICT', msg);
    }

    const host = hosts.get(input.host_id);
    if (!host) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `Unknown Node worker host "${input.host_id}"`
      );
    }
    if (principal) {
      host.lastAuthorizedPrincipal = principal;
      globalLastPrincipal = principal;
    }

    if (host.epoch_id !== input.epoch_id) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `Drain epoch_id ${input.epoch_id} conflicts with host "${host.host_id}" epoch ${host.epoch_id}`
      );
    }

    if (host.inFlightDrainPromise) {
      return host.inFlightDrainPromise;
    }
    if (host.lastDrainReceipt !== null) {
      return { ...host.lastDrainReceipt };
    }

    const drainPromise = executeFourPhaseDrain(host, input);
    host.inFlightDrainPromise = drainPromise;
    try {
      return await drainPromise;
    } finally {
      host.inFlightDrainPromise = null;
    }
  }

  async function executeFourPhaseDrain(
    host: HostRecord,
    request: WorkerDrainRequest
  ): Promise<WorkerDrainReceipt> {
    const startMs = nowMs();

    // Phase 1: Prepare shadow & immediately stop accepting new leases
    host.status = 'DRAINING';
    host.drainPhases.push('PHASE_1_PREPARE_SHADOW');

    // Phase 2: Dual-epoch drain — await in-flight tasks up to drain_timeout_ms
    host.drainPhases.push('PHASE_2_DUAL_EPOCH_DRAIN');

    const pendingTasks = [...host.activeTasks];
    const bufferedTasksCount = host.ledger.buffered_task_count;
    const totalTasksCount = pendingTasks.length + bufferedTasksCount;
    let completedActiveCount = 0;

    for (const task of pendingTasks) {
      void task.then(
        () => {
          completedActiveCount += 1;
        },
        () => {
          completedActiveCount += 1;
        }
      );
    }

    let timedOut = false;
    if (pendingTasks.length > 0) {
      let timerId: ReturnType<typeof setTimeout> | undefined;
      try {
        const outcome = await Promise.race([
          Promise.allSettled(pendingTasks).then(() => 'SETTLED' as const),
          new Promise<'TIMEOUT'>((resolve) => {
            timerId = setTimeout(() => resolve('TIMEOUT'), request.drain_timeout_ms);
          }),
        ]);
        timedOut = outcome === 'TIMEOUT';
      } finally {
        if (timerId !== undefined) {
          clearTimeout(timerId);
        }
      }
    }

    if (timedOut) {
      host.drainPhases.push('ROLLED_BACK');
      host.status = 'TIMED_OUT_FAIL_CLOSED';
      const elapsedMs = Math.max(0, Math.round(nowMs() - startMs));
      const receipt: WorkerDrainReceipt = {
        host_id: host.host_id,
        epoch_id: host.epoch_id,
        status: 'TIMED_OUT_FAIL_CLOSED',
        drained_tasks_count: completedActiveCount + bufferedTasksCount,
        elapsed_ms: elapsedMs,
      };
      host.lastDrainReceipt = receipt;
      emitDrainedEvent(receipt);

      if (options?.throwOnDrainTimeout === true) {
        throwNodeRuntimeError(
          'E_PLAT_NODE_DRAIN_TIMEOUT',
          `Host "${host.host_id}" epoch ${host.epoch_id} exceeded drain_timeout_ms (${request.drain_timeout_ms}ms) during "${request.reason}"`
        );
      }
      return { ...receipt };
    }

    host.ledger.drainAllBuffered();

    // Phase 3: Atomic cutover barrier (observed_in_flight_old_epoch === 0)
    host.drainPhases.push('PHASE_3_ATOMIC_CUTOVER');

    // Phase 4: Retire old epoch
    host.drainPhases.push('PHASE_4_RETIRE_OLD');
    host.status = 'QUIESCED';

    const elapsedMs = Math.max(0, Math.round(nowMs() - startMs));
    const receipt: WorkerDrainReceipt = {
      host_id: host.host_id,
      epoch_id: host.epoch_id,
      status: 'QUIESCED',
      drained_tasks_count: totalTasksCount,
      elapsed_ms: elapsedMs,
    };
    host.lastDrainReceipt = receipt;
    emitDrainedEvent(receipt);

    return { ...receipt };
  }

  async function executeWorkerTask<T>(
    hostId: string,
    task: () => Promise<T> | T
  ): Promise<T> {
    const host = hosts.get(hostId);
    if (!host) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        `Unknown Node worker host "${hostId}"`
      );
    }
    if (host.status !== 'ACTIVE') {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `Host "${hostId}" epoch ${host.epoch_id} is "${host.status}" and rejects new worker tasks`
      );
    }
    if (host.activeTasks.size >= host.config.max_concurrency) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
        `Host "${hostId}" concurrency limit (${host.config.max_concurrency}) reached`
      );
    }

    const promise = Promise.resolve().then(() => task());
    host.activeTasks.add(promise);
    try {
      return await promise;
    } finally {
      host.activeTasks.delete(promise);
    }
  }

  function dispatchOcapWireFrame(
    hostId: string,
    frameBytes: Uint8Array,
    maxFrameBytes?: number
  ) {
    const host = hosts.get(hostId);
    if (!host) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        `Unknown Node worker host "${hostId}"`
      );
    }
    if (host.status !== 'ACTIVE') {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `Host "${hostId}" epoch ${host.epoch_id} is "${host.status}" and rejects OCAP wire dispatch`
      );
    }

    const limit = maxFrameBytes ?? host.config.backpressure_policy.max_frame_bytes;
    if (frameBytes.byteLength > limit) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_BACKPRESSURE_OVERFLOW',
        `OCAP frame (${frameBytes.byteLength} bytes) exceeds limit (${limit} bytes)`
      );
    }

    const decoded = decodeOcapFrame(frameBytes, limit);
    const reencoded = encodeOcapFrame(decoded, limit);
    return { decoded, reencoded };
  }

  function releaseStreamCredits(
    hostId: string,
    streamId: string,
    releasedBytes: number,
    releasedFrames = 0
  ): StreamCreditSnapshot {
    const host = hosts.get(hostId);
    if (!host) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_CHECKPOINT_FAILED',
        `Unknown Node worker host "${hostId}"`
      );
    }
    return host.ledger.releaseCredits(streamId, releasedBytes, releasedFrames);
  }

  function installSigtermDrainHook(
    hostId: string,
    hookOptions?: SigtermHookOptions
  ): () => void {
    const host = hosts.get(hostId);
    if (!host) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        `Cannot install SIGTERM hook for unknown host "${hostId}"`
      );
    }

    const target = hookOptions?.signalTarget ?? process;
    const targetEpoch = host.epoch_id;
    const drainTimeoutMs = hookOptions?.drain_timeout_ms ?? 5_000;
    const reason = hookOptions?.reason ?? 'SIGTERM';

    const handler = (): void => {
      void DrainNodeWorkerGracefully(
        {
          host_id: hostId,
          epoch_id: targetEpoch,
          drain_timeout_ms: drainTimeoutMs,
          reason,
        },
        hookOptions?.ctx
      ).then(
        (receipt) => {
          hookOptions?.onDrained?.(receipt);
        },
        (err) => {
          hookOptions?.onError?.(err);
        }
      );
    };

    target.once('SIGTERM', handler);
    return () => {
      target.removeListener('SIGTERM', handler);
    };
  }

  async function coordinateS14EpochHotSwap(
    input: S14HostHotSwapCoordinationInput,
    ctx?: NodeContractExecutionContext
  ): Promise<S14HostHotSwapCoordinationResult> {
    const registry = options?.extensionRegistry;
    if (!registry) {
      throwNodeRuntimeError(
        'E_PLAT_NODE_WORKER_BOOT_FAILED',
        'coordinateS14EpochHotSwap requires options.extensionRegistry'
      );
    }

    let swapState: HotSwapState = registry.GetHotSwapState(
      {
        swap_id: input.swap_id,
        now_tx: input.now_tx,
        now_utc_ms: input.now_utc_ms,
        root_key_set: input.root_key_set,
        revocation_frontier: input.revocation_frontier,
        cap_token_chain: input.cap_token_chain,
      },
      ctx
    );

    if (swapState.phase === 'PHASE_1_PREPARE_SHADOW') {
      swapState = registry.AdvanceHotSwapPhase(
        {
          swap_id: input.swap_id,
          expected_phase: 'PHASE_1_PREPARE_SHADOW',
          observed_in_flight_old_epoch: 0,
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          cap_token_chain: input.cap_token_chain,
        },
        ctx
      );
    }

    if (swapState.phase !== 'PHASE_2_DUAL_EPOCH_DRAIN') {
      throwNodeRuntimeError(
        'E_PLAT_NODE_EPOCH_CONFLICT',
        `S14 hot-swap "${input.swap_id}" is in unexpected phase "${swapState.phase}"`
      );
    }

    const drainReceipt = await DrainNodeWorkerGracefully(
      {
        host_id: input.host_id,
        epoch_id: swapState.old_epoch,
        drain_timeout_ms: input.drain_timeout_ms,
        reason: input.reason,
      },
      ctx
    );

    if (drainReceipt.status === 'TIMED_OUT_FAIL_CLOSED') {
      const rolledBack = registry.RollbackHotSwap(
        {
          swap_id: input.swap_id,
          reason_code: 'E_PLAT_NODE_DRAIN_TIMEOUT',
          now_tx: input.now_tx,
          now_utc_ms: input.now_utc_ms,
          root_key_set: input.root_key_set,
          revocation_frontier: input.revocation_frontier,
          cap_token_chain: input.cap_token_chain,
        },
        ctx
      );
      return {
        drain_receipt: drainReceipt,
        hot_swap_state: rolledBack,
        new_host_handle: null,
      };
    }

    swapState = registry.AdvanceHotSwapPhase(
      {
        swap_id: input.swap_id,
        expected_phase: 'PHASE_2_DUAL_EPOCH_DRAIN',
        observed_in_flight_old_epoch: 0,
        now_tx: input.now_tx,
        now_utc_ms: input.now_utc_ms,
        root_key_set: input.root_key_set,
        revocation_frontier: input.revocation_frontier,
        cap_token_chain: input.cap_token_chain,
      },
      ctx
    );

    swapState = registry.AdvanceHotSwapPhase(
      {
        swap_id: input.swap_id,
        expected_phase: 'PHASE_3_ATOMIC_CUTOVER',
        observed_in_flight_old_epoch: 0,
        now_tx: input.now_tx,
        now_utc_ms: input.now_utc_ms,
        root_key_set: input.root_key_set,
        revocation_frontier: input.revocation_frontier,
        cap_token_chain: input.cap_token_chain,
      },
      ctx
    );

    const newHostHandle = await StartNodeWorkerHost(
      {
        ...input.next_config,
        epoch_id: swapState.new_epoch,
      },
      ctx
    );

    return {
      drain_receipt: drainReceipt,
      hot_swap_state: swapState,
      new_host_handle: newHostHandle,
    };
  }

  return {
    StartNodeWorkerHost,
    PumpBackpressuredStream,
    DrainNodeWorkerGracefully,
    executeWorkerTask,
    dispatchOcapWireFrame,
    releaseStreamCredits,
    installSigtermDrainHook,
    coordinateS14EpochHotSwap,
    getHostSnapshot(hostId: string): NodeWorkerHostSnapshot | null {
      const host = hosts.get(hostId);
      return host ? buildHostSnapshot(host) : null;
    },
    getStreamSnapshot(hostId: string, streamId: string): StreamCreditSnapshot | null {
      const host = hosts.get(hostId);
      return host ? host.ledger.getStreamSnapshot(streamId) : null;
    },
    getDrainPhaseHistory(hostId: string): readonly NodeDrainPhase[] {
      const host = hosts.get(hostId);
      return host ? [...host.drainPhases] : [];
    },
    getEvents(): readonly PlatformNodeWorkerDrainedEvent[] {
      return events.map((e) => ({ ...e, payload: { ...e.payload } }));
    },
    getLastAuthorizedPrincipal(hostId?: string): PrincipalId | null {
      if (hostId !== undefined) {
        return hosts.get(hostId)?.lastAuthorizedPrincipal ?? null;
      }
      return globalLastPrincipal;
    },
  };
}
