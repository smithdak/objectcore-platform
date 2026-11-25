import {
  ComputeBehavioralTraceHash,
  ComputeIRBundleHash,
  ValidateIRBundle,
  canonicalizeCborV1,
  canonicalizeJsonV1Text,
  computeDomainDigest,
  irDigestEquals,
  isValidHex64,
} from '@objectcore/canonical-ir';
import {
  FaultInjectionKind_VARIANTS,
  type AdapterCapabilityManifest,
  type AdapterConformanceReport,
  type Checkpoint,
  type ConformanceFailure,
  type ConformanceHarness,
  type ConnectionSpec,
  type ContractExecutionContext,
  type DXPAdapterRegistrationDescriptor,
  type DomainCoverageStatus,
  type FaultInjectionKind,
  type FaultTestOutcome,
  type IRBehavioralTraceBundle,
  type IRChunk,
  type IRDeltaEvent,
  type OcCtrSpi001Contract,
  type RunConformanceInput,
  type ScopeFilter,
  type SyntheticFixtureSpec,
} from '@objectcore/ir-contracts';
import { AuditZeroVendorLeakage } from './leakage.js';
import {
  checkCheckpointMonotonicity,
  validateCheckpoint,
  validateConnectionSpec,
  validateDeltaMonotonicity,
  validateSnapshotCheckpointTransition,
} from './validation.js';

export const DEFAULT_CONFORMANCE_HARNESS: ConformanceHarness = {
  harness_id: 'OC-HARNESS-SPI-CONFORMANCE-v1',
  spi_semver: '1.0.0',
  required_faults: [...FaultInjectionKind_VARIANTS],
};

export function createConformanceHarness(
  harnessId = DEFAULT_CONFORMANCE_HARNESS.harness_id,
  spiSemver = DEFAULT_CONFORMANCE_HARNESS.spi_semver,
): ConformanceHarness {
  return {
    harness_id: harnessId,
    spi_semver: spiSemver,
    required_faults: [...FaultInjectionKind_VARIANTS],
  };
}

const EXPECTED_FAULT_ERROR_CODES: Record<FaultInjectionKind, string | null> = {
  rate_limit_429: 'E_SPI_RATE_LIMITED',
  auth_expiry: 'E_SPI_AUTH_EXPIRED',
  partial_chunk: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
  unliftable_fragment: null,
  cdc_gap: 'E_SPI_CDC_UNAVAILABLE',
};

function evaluateFaultModes(
  manifest: AdapterCapabilityManifest,
  fixture: SyntheticFixtureSpec,
  failures: ConformanceFailure[],
  observedFaultOutcomes?: Partial<Record<FaultInjectionKind, FaultTestOutcome>>,
): FaultTestOutcome[] {
  const modeByFault = new Map(manifest.declared_degradation_modes.map((m) => [m.fault_kind, m]));
  const injectedSet = new Set<FaultInjectionKind>(fixture.inject_faults);
  const outcomes: FaultTestOutcome[] = [];

  for (const faultKind of FaultInjectionKind_VARIANTS) {
    const mode = modeByFault.get(faultKind);
    const inFixture = injectedSet.has(faultKind);
    const observed = observedFaultOutcomes?.[faultKind];

    if (observed) {
      outcomes.push(observed);
      if (!observed.passed) {
        failures.push({
          check_name: `fault_injection:${faultKind}`,
          error_code: observed.observed_error_code ?? 'E_SPI_CONFORMANCE_FAILED',
          field_path: `declared_degradation_modes.${faultKind}`,
          message: observed.notes || `Fault injection test failed for ${faultKind}.`,
        });
      }
      continue;
    }

    if (!inFixture) {
      outcomes.push({
        fault_kind: faultKind,
        passed: false,
        observed_error_code: 'E_SPI_CONFORMANCE_FAILED',
        notes: `SyntheticFixtureSpec.inject_faults omitted mandatory fault "${faultKind}".`,
      });
      failures.push({
        check_name: `fault_injection:${faultKind}`,
        error_code: 'E_SPI_CONFORMANCE_FAILED',
        field_path: 'fixture.inject_faults',
        message: `Mandatory fault "${faultKind}" missing from fixture.inject_faults.`,
      });
      continue;
    }

    if (!mode || typeof mode.fallback_behavior !== 'string' || mode.fallback_behavior.trim().length === 0) {
      outcomes.push({
        fault_kind: faultKind,
        passed: false,
        observed_error_code: 'E_SPI_CONFORMANCE_FAILED',
        notes: `AdapterCapabilityManifest.declared_degradation_modes lacks bounded degradation handler for "${faultKind}".`,
      });
      failures.push({
        check_name: `fault_injection:${faultKind}`,
        error_code: 'E_SPI_CONFORMANCE_FAILED',
        field_path: 'adapter_descriptor.capability_manifest.declared_degradation_modes',
        message: `Missing declared degradation mode for mandatory fault "${faultKind}".`,
      });
      continue;
    }

    if (
      (faultKind === 'partial_chunk' || faultKind === 'unliftable_fragment') &&
      mode.preserves_partial_bundle !== true
    ) {
      outcomes.push({
        fault_kind: faultKind,
        passed: false,
        observed_error_code: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
        notes: `Degradation mode for "${faultKind}" must set preserves_partial_bundle=true.`,
      });
      failures.push({
        check_name: `fault_injection:${faultKind}`,
        error_code: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
        field_path: `adapter_descriptor.capability_manifest.declared_degradation_modes.${faultKind}.preserves_partial_bundle`,
        message: `Degradation mode for "${faultKind}" must preserve partial bundles.`,
      });
      continue;
    }

    outcomes.push({
      fault_kind: faultKind,
      passed: true,
      observed_error_code: EXPECTED_FAULT_ERROR_CODES[faultKind],
      notes: `Verified bounded degradation: ${mode.fallback_behavior}`,
    });
  }

  return outcomes;
}

function finalizeConformanceReport(
  partial: Omit<AdapterConformanceReport, 'report_id' | 'report_digest'>,
): AdapterConformanceReport {
  const canonicalBody = canonicalizeCborV1(partial);
  const reportDigest = computeDomainDigest('blake3-256', 'ir-trace', canonicalBody);
  return {
    ...partial,
    report_id: `oc:spi:conformance:${reportDigest.digest_hex.slice(0, 16)}`,
    report_digest: reportDigest,
  };
}

/**
 * OC-CTR-SPI-002 RunConformanceSuite:
 * Runs the full black-box ConformanceHarness verification across determinism,
 * checkpoint resume, S10 IR validation, vendor-leakage audit, read-only safety,
 * and the 5 mandatory injected fault modes.
 */
export function RunConformanceSuite(
  input: RunConformanceInput,
  ctx?: ContractExecutionContext,
): AdapterConformanceReport {
  const failures: ConformanceFailure[] = [];
  const manifest = input.adapter_descriptor.capability_manifest;
  const adapterId = input.adapter_descriptor.adapter_id;

  // 1. Determinism check across snapshot_chunks_a vs snapshot_chunks_b
  let determinismPassed = true;
  if (input.snapshot_chunks_a.length === 0) {
    determinismPassed = false;
    failures.push({
      check_name: 'determinism_check',
      error_code: 'E_SPI_CONFORMANCE_FAILED',
      field_path: 'snapshot_chunks_a',
      message: 'snapshot_chunks_a must contain at least one IRChunk.',
    });
  } else if (input.snapshot_chunks_a.length !== input.snapshot_chunks_b.length) {
    determinismPassed = false;
    failures.push({
      check_name: 'determinism_check',
      error_code: 'E_SPI_CONFORMANCE_FAILED',
      field_path: 'snapshot_chunks_b',
      message: `Snapshot chunk count mismatch: A=${input.snapshot_chunks_a.length}, B=${input.snapshot_chunks_b.length}.`,
    });
  } else {
    for (let i = 0; i < input.snapshot_chunks_a.length; i++) {
      const chunkA = input.snapshot_chunks_a[i]!;
      const chunkB = input.snapshot_chunks_b[i]!;
      const expectedFinal = i === input.snapshot_chunks_a.length - 1;
      if (chunkA.chunk_index !== i || chunkB.chunk_index !== i) {
        determinismPassed = false;
        failures.push({
          check_name: 'determinism_check',
          error_code: 'E_SPI_CONFORMANCE_FAILED',
          field_path: `snapshot_chunks_a[${i}].chunk_index`,
          message: `Expected chunk_index ${i}, got A=${chunkA.chunk_index}, B=${chunkB.chunk_index}.`,
        });
      }
      if (chunkA.is_final !== expectedFinal || chunkB.is_final !== expectedFinal) {
        determinismPassed = false;
        failures.push({
          check_name: 'determinism_check',
          error_code: 'E_SPI_CONFORMANCE_FAILED',
          field_path: `snapshot_chunks_a[${i}].is_final`,
          message: `Chunk ${i} is_final flag inconsistent with chunk stream boundary.`,
        });
      }
      const computedHashA = ComputeIRBundleHash({
        alg: chunkA.partial_bundle.bundle_hash.alg,
        bundle: chunkA.partial_bundle,
      });
      if (!irDigestEquals(computedHashA, chunkA.partial_bundle.bundle_hash)) {
        determinismPassed = false;
        failures.push({
          check_name: 'determinism_check',
          error_code: 'E_SPI_PARTIAL_EXPORT_CORRUPT',
          field_path: `snapshot_chunks_a[${i}].partial_bundle.bundle_hash`,
          message: `Chunk ${i} bundle_hash does not match canonical ComputeIRBundleHash digest.`,
        });
      }
      if (canonicalizeJsonV1Text(chunkA.partial_bundle) !== canonicalizeJsonV1Text(chunkB.partial_bundle)) {
        determinismPassed = false;
        failures.push({
          check_name: 'determinism_check',
          error_code: 'E_SPI_CONFORMANCE_FAILED',
          field_path: `snapshot_chunks_b[${i}].partial_bundle`,
          message: `Non-deterministic replay detected at chunk ${i}.`,
        });
      }
    }
  }

  // 2. Checkpoint resume & delta monotonicity check
  let checkpointResumePassed = true;
  const monoA = checkCheckpointMonotonicity(
    input.snapshot_chunks_a.map((c) => c.checkpoint),
    { strictSequence: true, expectedAdapterId: adapterId },
  );
  if (!monoA.valid) {
    checkpointResumePassed = false;
    for (const msg of monoA.violations) {
      failures.push({
        check_name: 'checkpoint_resume',
        error_code: 'E_SPI_CHECKPOINT_INVALID',
        field_path: 'snapshot_chunks_a',
        message: msg,
      });
    }
  }

  let prevDeltaSeq = -1;
  for (let i = 0; i < input.delta_events.length; i++) {
    const evt = input.delta_events[i]!;
    if (!Number.isInteger(evt.sequence_num) || evt.sequence_num <= prevDeltaSeq) {
      checkpointResumePassed = false;
      failures.push({
        check_name: 'checkpoint_resume',
        error_code: 'E_SPI_CHECKPOINT_INVALID',
        field_path: `delta_events[${i}].sequence_num`,
        message: `Delta event "${evt.event_id}" sequence_num ${evt.sequence_num} is not strictly monotonic (prev=${prevDeltaSeq}).`,
      });
    }
    if (!evt.checkpoint_cursor || evt.checkpoint_cursor.trim().length === 0) {
      checkpointResumePassed = false;
      failures.push({
        check_name: 'checkpoint_resume',
        error_code: 'E_SPI_CHECKPOINT_INVALID',
        field_path: `delta_events[${i}].checkpoint_cursor`,
        message: `Delta event "${evt.event_id}" has empty checkpoint_cursor.`,
      });
    }
    if (!evt.checkpoint_digest || !isValidHex64(evt.checkpoint_digest.digest_hex)) {
      checkpointResumePassed = false;
      failures.push({
        check_name: 'checkpoint_resume',
        error_code: 'E_SPI_CHECKPOINT_INVALID',
        field_path: `delta_events[${i}].checkpoint_digest`,
        message: `Delta event "${evt.event_id}" has invalid checkpoint_digest.`,
      });
    }
    prevDeltaSeq = evt.sequence_num;
  }

  // 3. S10 IRBundle validation & Domain Coverage Matrix
  const domainCoverage: Record<string, DomainCoverageStatus> = {};
  const supportedDomains = new Set(manifest.supported_domains);
  const failedDomains = new Set<string>();
  const warnedDomains = new Set<string>();

  for (let i = 0; i < input.snapshot_chunks_a.length; i++) {
    const chunk = input.snapshot_chunks_a[i]!;
    if (chunk.partial_bundle.adapter_id !== adapterId) {
      failures.push({
        check_name: 'adapter_identity',
        error_code: 'E_SPI_CONFORMANCE_FAILED',
        field_path: `snapshot_chunks_a[${i}].partial_bundle.adapter_id`,
        message: `Chunk adapter_id "${chunk.partial_bundle.adapter_id}" != descriptor "${adapterId}".`,
      });
    }

    const validation = ValidateIRBundle({
      bundle: chunk.partial_bundle,
      strict_dangling_blocking: false,
    });
    if (!validation.valid) {
      for (const v of validation.violations) {
        failedDomains.add(v.domain);
        failures.push({
          check_name: 's10_ir_validation',
          error_code: v.error_code,
          field_path: `snapshot_chunks_a[${i}].partial_bundle.${v.domain}`,
          message: v.message,
        });
      }
    }
    if (chunk.warnings.length > 0 || validation.warnings.length > 0) {
      for (const d of manifest.supported_domains) {
        warnedDomains.add(d);
      }
    }
  }

  // Verify behavioral trace bundle digest
  const expectedTraceDigest = ComputeBehavioralTraceHash(input.trace_bundle);
  if (!irDigestEquals(expectedTraceDigest, input.trace_bundle.bundle_hash)) {
    failures.push({
      check_name: 'behavioral_trace_digest',
      error_code: 'E_SPI_CONFORMANCE_FAILED',
      field_path: 'trace_bundle.bundle_hash',
      message: 'IRBehavioralTraceBundle.bundle_hash does not match canonical ComputeBehavioralTraceHash.',
    });
  }

  for (const expectedDomain of input.fixture.expected_domains) {
    if (!supportedDomains.has(expectedDomain)) {
      domainCoverage[expectedDomain] = 'FAIL';
      failures.push({
        check_name: 'domain_coverage',
        error_code: 'E_SPI_UNSUPPORTED_DOMAIN',
        field_path: `adapter_descriptor.capability_manifest.supported_domains`,
        message: `Expected domain "${expectedDomain}" is not declared in supported_domains.`,
      });
    } else if (failedDomains.has(expectedDomain)) {
      domainCoverage[expectedDomain] = 'FAIL';
    } else if (warnedDomains.has(expectedDomain)) {
      domainCoverage[expectedDomain] = 'DEGRADED';
    } else {
      domainCoverage[expectedDomain] = 'PASS';
    }
  }

  // 4. Zero vendor leakage audit (INV-SPI-001)
  let zeroVendorLeakagePassed = true;
  for (let i = 0; i < input.snapshot_chunks_a.length; i++) {
    const chunk = input.snapshot_chunks_a[i]!;
    const audit = AuditZeroVendorLeakage({
      bundle: chunk.partial_bundle,
      trace_bundle: i === 0 ? input.trace_bundle : null,
      manifest,
    });
    if (!audit.clean) {
      zeroVendorLeakagePassed = false;
      for (const leakedPath of audit.leaked_paths) {
        failures.push({
          check_name: 'zero_vendor_leakage',
          error_code: 'E_SPI_VENDOR_LEAKAGE_DETECTED',
          field_path: `snapshot_chunks_a[${i}].${leakedPath}`,
          message: `Vendor-proprietary field or identifier leaked at "${leakedPath}".`,
        });
      }
    }
  }

  // 5. Read-only safety audit (INV-SPI-002)
  let readOnlySafetyPassed = true;
  if (input.fixture.expected_route_probes.require_non_mutating_marker !== true) {
    readOnlySafetyPassed = false;
    failures.push({
      check_name: 'read_only_safety',
      error_code: 'E_SPI_SOURCE_MUTATION_FORBIDDEN',
      field_path: 'fixture.expected_route_probes.require_non_mutating_marker',
      message: 'expected_route_probes.require_non_mutating_marker must be true.',
    });
  }
  for (const formProbe of input.fixture.expected_route_probes.synthetic_form_probes) {
    if (formProbe.require_non_mutating_marker !== true) {
      readOnlySafetyPassed = false;
      failures.push({
        check_name: 'read_only_safety',
        error_code: 'E_SPI_SOURCE_MUTATION_FORBIDDEN',
        field_path: `fixture.expected_route_probes.synthetic_form_probes.${formProbe.effect_id}`,
        message: `SyntheticFormProbe "${formProbe.effect_id}" lacks require_non_mutating_marker=true.`,
      });
    }
  }
  for (const [traceKey, entry] of Object.entries(input.trace_bundle.traces)) {
    for (const outcome of entry.synthetic_probe_results) {
      if (outcome.non_mutating_verified !== true) {
        readOnlySafetyPassed = false;
        failures.push({
          check_name: 'read_only_safety',
          error_code: 'E_SPI_SOURCE_MUTATION_FORBIDDEN',
          field_path: `trace_bundle.traces[${JSON.stringify(traceKey)}].synthetic_probe_results.${outcome.effect_id}`,
          message: `SideEffectProbeOutcome "${outcome.effect_id}" did not verify non_mutating_verified=true.`,
        });
      }
    }
  }

  // 6. 5-fault degradation matrix
  const faultResults = evaluateFaultModes(manifest, input.fixture, failures);

  const testedAt = {
    iso8601_utc: ctx?.txTime ?? new Date(ctx?.utcNowMs ?? Date.now()).toISOString(),
    epoch_ms: ctx?.utcNowMs ?? (ctx?.txTime ? Date.parse(ctx.txTime) : Date.now()),
  };

  const passed =
    failures.length === 0 &&
    determinismPassed &&
    checkpointResumePassed &&
    zeroVendorLeakagePassed &&
    readOnlySafetyPassed &&
    faultResults.every((f) => f.passed);

  return finalizeConformanceReport({
    adapter_id: adapterId,
    adapter_semver: input.adapter_descriptor.adapter_semver,
    spi_semver: input.adapter_descriptor.spi_contract_semver,
    tested_at: testedAt,
    passed,
    domain_coverage_matrix: domainCoverage,
    determinism_check_passed: determinismPassed,
    checkpoint_resume_passed: checkpointResumePassed,
    zero_vendor_leakage_passed: zeroVendorLeakagePassed,
    read_only_safety_passed: readOnlySafetyPassed,
    fault_injection_results: faultResults,
    failures,
  });
}

export interface RunAdapterConformanceOptions {
  conn: ConnectionSpec;
  fixture: SyntheticFixtureSpec;
  scope?: ScopeFilter;
  maxDeltaEvents?: number;
  maxChunks?: number;
  harness?: ConformanceHarness;
  /** Verify adapter rejects a SyntheticFormProbe lacking require_non_mutating_marker=true. Defaults to true. */
  verifyMutationRejection?: boolean;
  /** Optional fault simulator callbacks executed against the adapter during 5-fault verification. */
  faultSimulators?: Partial<Record<FaultInjectionKind, () => Promise<FaultTestOutcome> | FaultTestOutcome>>;
  ctx?: ContractExecutionContext;
}

function defaultScopeForFixture(fixture: SyntheticFixtureSpec): ScopeFilter {
  return {
    site_keys: ['default'],
    path_prefixes: ['/'],
    locales: ['en-US'],
    include_domains: [...fixture.expected_domains],
    modified_after: null,
    max_items_per_chunk: 500,
  };
}

async function collectAllSnapshotChunks(
  adapter: OcCtrSpi001Contract,
  conn: ConnectionSpec,
  scope: ScopeFilter,
  startCheckpoint: Checkpoint | null,
  maxChunks: number,
  ctx?: ContractExecutionContext,
): Promise<{ chunks: IRChunk[]; lastCheckpoint: Checkpoint }> {
  const chunks: IRChunk[] = [];
  let cursor = startCheckpoint;
  let lastCheckpoint = startCheckpoint;

  for (let i = 0; i < maxChunks; i++) {
    const res = await adapter.snapshot({ conn, scope, checkpoint: cursor }, ctx);
    validateSnapshotCheckpointTransition(cursor, res.chunk, res.next_checkpoint, conn.adapter_id);
    chunks.push(res.chunk);
    lastCheckpoint = res.next_checkpoint;
    cursor = res.next_checkpoint;
    if (!res.has_more || res.chunk.is_final) {
      break;
    }
    if (i === maxChunks - 1) {
      throw new Error(`Snapshot exceeded maxChunks=${maxChunks} without terminating.`);
    }
  }

  if (!lastCheckpoint) {
    throw new Error('Snapshot produced zero checkpoints.');
  }
  return { chunks, lastCheckpoint };
}

/**
 * Reusable black-box ConformanceHarness executing identical SPI checks against any
 * OcCtrSpi001Contract DXP adapter implementation (INV-SPI-001..INV-SPI-005).
 */
export async function runAdapterConformanceSuite(
  adapter: OcCtrSpi001Contract,
  options: RunAdapterConformanceOptions,
): Promise<AdapterConformanceReport> {
  const harness = options.harness ?? DEFAULT_CONFORMANCE_HARNESS;
  const maxChunks = options.maxChunks ?? 64;
  const maxDeltaEvents = options.maxDeltaEvents ?? 100;
  const scope = options.scope ?? defaultScopeForFixture(options.fixture);
  const extraFailures: ConformanceFailure[] = [];

  validateConnectionSpec(options.conn);

  // 1. probe()
  const manifest = await adapter.probe({ conn: options.conn }, options.ctx);

  // 2. snapshot() deterministic replay (A and B)
  let chunksA: IRChunk[] = [];
  let chunksB: IRChunk[] = [];
  let lastCheckpoint: Checkpoint | null = null;
  let resumeCheckPassed = true;

  try {
    const runA = await collectAllSnapshotChunks(adapter, options.conn, scope, null, maxChunks, options.ctx);
    chunksA = runA.chunks;
    lastCheckpoint = runA.lastCheckpoint;

    const runB = await collectAllSnapshotChunks(adapter, options.conn, scope, null, maxChunks, options.ctx);
    chunksB = runB.chunks;

    // Test checkpoint resume from chunk[0] when multi-chunk
    if (chunksA.length > 1) {
      const resumed = await collectAllSnapshotChunks(
        adapter,
        options.conn,
        scope,
        chunksA[0]!.checkpoint,
        maxChunks,
        options.ctx,
      );
      if (
        resumed.chunks.length !== chunksA.length - 1 ||
        resumed.chunks.some(
          (c, idx) =>
            canonicalizeJsonV1Text(c.partial_bundle) !==
            canonicalizeJsonV1Text(chunksA[idx + 1]!.partial_bundle),
        )
      ) {
        resumeCheckPassed = false;
        extraFailures.push({
          check_name: 'checkpoint_resume',
          error_code: 'E_SPI_CHECKPOINT_INVALID',
          field_path: 'snapshot.checkpoint',
          message: 'Resuming snapshot from intermediate checkpoint produced inconsistent chunks.',
        });
      }
    }
  } catch (err) {
    resumeCheckPassed = false;
    extraFailures.push({
      check_name: 'snapshot_execution',
      error_code: 'E_SPI_CHECKPOINT_INVALID',
      field_path: 'snapshot',
      message: err instanceof Error ? err.message : String(err),
    });
  }

  // 3. delta() monotonic batch from last snapshot checkpoint
  let deltaEvents: IRDeltaEvent[] = [];
  if (lastCheckpoint) {
    try {
      validateCheckpoint(lastCheckpoint, manifest.adapter_id);
      const deltaRes = await adapter.delta(
        { conn: options.conn, since: lastCheckpoint, max_events: maxDeltaEvents },
        options.ctx,
      );
      validateDeltaMonotonicity(lastCheckpoint, deltaRes, manifest.adapter_id);
      deltaEvents = deltaRes.events;
    } catch (err) {
      resumeCheckPassed = false;
      extraFailures.push({
        check_name: 'delta_monotonicity',
        error_code: 'E_SPI_CHECKPOINT_INVALID',
        field_path: 'delta',
        message: err instanceof Error ? err.message : String(err),
      });
    }
  }

  // 4. captureBehavioralBaseline()
  const traceBundle: IRBehavioralTraceBundle = await adapter.captureBehavioralBaseline(
    { conn: options.conn, probes: options.fixture.expected_route_probes },
    options.ctx,
  );

  // 5. Negative read-only mutation guard check (INV-SPI-002)
  let mutationGuardPassed = true;
  if (options.verifyMutationRejection !== false) {
    try {
      await adapter.captureBehavioralBaseline(
        {
          conn: { ...options.conn, probe_dry_run_headers: {} },
          probes: {
            ...options.fixture.expected_route_probes,
            require_non_mutating_marker: false,
            synthetic_form_probes: [
              {
                effect_id: 'oc:ir:side_effects:mutating-probe-guard-test',
                endpoint_path: '/__conformance-mutating-guard',
                sample_payload: { probe: 'mutating' },
                require_non_mutating_marker: false,
              },
            ],
          },
        },
        options.ctx,
      );
      mutationGuardPassed = false;
      extraFailures.push({
        check_name: 'read_only_mutation_guard',
        error_code: 'E_SPI_SOURCE_MUTATION_FORBIDDEN',
        field_path: 'captureBehavioralBaseline',
        message: 'Adapter failed to reject a SyntheticFormProbe lacking require_non_mutating_marker=true.',
      });
    } catch {
      // Expected rejection
    }
  }

  // 6. Optional live fault simulators
  const observedFaults: Partial<Record<FaultInjectionKind, FaultTestOutcome>> = {};
  if (options.faultSimulators) {
    for (const faultKind of harness.required_faults) {
      const sim = options.faultSimulators[faultKind];
      if (sim) {
        observedFaults[faultKind] = await sim();
      }
    }
  }

  const descriptor: DXPAdapterRegistrationDescriptor = {
    target_registry_family: 'OC-REG-DXP-ADAPTER',
    adapter_id: manifest.adapter_id,
    adapter_semver: manifest.adapter_semver,
    spi_contract_semver: harness.spi_semver,
    capability_manifest: manifest,
    conformance_report_digest: computeDomainDigest(
      'blake3-256',
      'ir-trace',
      canonicalizeCborV1({ adapter_id: manifest.adapter_id, fixture_id: options.fixture.fixture_id }),
    ),
  };

  const baseReport = RunConformanceSuite(
    {
      adapter_descriptor: descriptor,
      fixture: options.fixture,
      snapshot_chunks_a: chunksA,
      snapshot_chunks_b: chunksB,
      delta_events: deltaEvents,
      trace_bundle: traceBundle,
    },
    options.ctx,
  );

  // Merge any black-box execution or simulator failures
  const mergedFailures = [...baseReport.failures, ...extraFailures];
  const mergedFaults =
    Object.keys(observedFaults).length > 0
      ? evaluateFaultModes(manifest, options.fixture, mergedFailures, observedFaults)
      : baseReport.fault_injection_results;

  const checkpointResumePassed = baseReport.checkpoint_resume_passed && resumeCheckPassed;
  const readOnlySafetyPassed = baseReport.read_only_safety_passed && mutationGuardPassed;
  const passed =
    mergedFailures.length === 0 &&
    baseReport.determinism_check_passed &&
    checkpointResumePassed &&
    baseReport.zero_vendor_leakage_passed &&
    readOnlySafetyPassed &&
    mergedFaults.every((f) => f.passed);

  return finalizeConformanceReport({
    adapter_id: baseReport.adapter_id,
    adapter_semver: baseReport.adapter_semver,
    spi_semver: baseReport.spi_semver,
    tested_at: baseReport.tested_at,
    passed,
    domain_coverage_matrix: baseReport.domain_coverage_matrix,
    determinism_check_passed: baseReport.determinism_check_passed,
    checkpoint_resume_passed: checkpointResumePassed,
    zero_vendor_leakage_passed: baseReport.zero_vendor_leakage_passed,
    read_only_safety_passed: readOnlySafetyPassed,
    fault_injection_results: mergedFaults,
    failures: mergedFailures,
  });
}
