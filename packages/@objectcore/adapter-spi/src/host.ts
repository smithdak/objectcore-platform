import { ValidateIRBundle } from '@objectcore/canonical-ir';
import type {
  AdapterCapabilityManifest,
  AdapterConformanceReport,
  CaptureBaselineInput,
  ContractExecutionContext,
  DXPAdapterContract,
  DeltaBatchResult,
  DeltaInput,
  IRBehavioralTraceBundle,
  LeakageAuditInput,
  LeakageAuditReport,
  OcCtrSpi001Contract,
  OcCtrSpi002Contract,
  ProbeInput,
  RunConformanceInput,
  SelfTestInput,
  SnapshotChunkResult,
  SnapshotInput,
} from '@objectcore/ir-contracts';
import { RunConformanceSuite } from './conformance.js';
import { createSpiError } from './errors.js';
import { AuditZeroVendorLeakage, assertZeroVendorLeakage } from './leakage.js';
import { ReferenceSpiAdapter } from './reference-adapter.js';
import {
  validateCaptureBaselineInput,
  validateCheckpoint,
  validateConnectionSpec,
  validateDeltaMonotonicity,
  validateScopeFilter,
  validateSnapshotCheckpointTransition,
} from './validation.js';

export const SPI_CONTRACT_SEMVER = '1.0.0' as const;

export const SPI_CAPABILITIES = {
  probe: 'OC-CAP-SPI-PROBE',
  snapshot: 'OC-CAP-SPI-SNAPSHOT',
  delta: 'OC-CAP-SPI-DELTA',
  captureBehavioralBaseline: 'OC-CAP-SPI-BASELINE',
  selfTestConformance: 'OC-CAP-SPI-SELFTEST',
  RunConformanceSuite: 'OC-CAP-SPI-CONFORMANCE',
  AuditZeroVendorLeakage: 'public-pure',
} as const;

export function createDXPAdapterContract(adapterId: string): DXPAdapterContract {
  return {
    adapter_id: adapterId,
    spi_semver: SPI_CONTRACT_SEMVER,
    probe_op: 'probe',
    snapshot_op: 'snapshot',
    delta_op: 'delta',
    baseline_op: 'captureBehavioralBaseline',
    selftest_op: 'selfTestConformance',
  };
}

/**
 * Wraps any raw OcCtrSpi001Contract adapter with mandatory Layer-1 SPI guards:
 * - Read-only ConnectionSpec & non-mutating probe enforcement (INV-SPI-002)
 * - Checkpoint & delta monotonicity validation (INV-SPI-003)
 * - Zero vendor-leakage AST enforcement (INV-SPI-001)
 * - S10 IRBundle structural validation
 */
export function wrapAdapterWithSpiGuards(adapter: OcCtrSpi001Contract): OcCtrSpi001Contract {
  let cachedManifest: AdapterCapabilityManifest | undefined;

  return {
    async probe(input: ProbeInput, ctx?: ContractExecutionContext): Promise<AdapterCapabilityManifest> {
      validateConnectionSpec(input.conn);
      const manifest = await adapter.probe(input, ctx);
      if (manifest.adapter_id !== input.conn.adapter_id) {
        throw createSpiError(
          'E_SPI_CONFORMANCE_FAILED',
          `probe() returned adapter_id "${manifest.adapter_id}" != ConnectionSpec.adapter_id "${input.conn.adapter_id}".`,
          input.conn.adapter_id,
        );
      }
      cachedManifest = manifest;
      return manifest;
    },

    async snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): Promise<SnapshotChunkResult> {
      validateConnectionSpec(input.conn);
      validateScopeFilter(input.scope, input.conn.adapter_id);
      if (input.checkpoint !== null) {
        validateCheckpoint(input.checkpoint, input.conn.adapter_id);
      }

      const result = await adapter.snapshot(input, ctx);
      validateSnapshotCheckpointTransition(
        input.checkpoint,
        result.chunk,
        result.next_checkpoint,
        input.conn.adapter_id,
      );

      const manifest = cachedManifest ?? (await adapter.probe({ conn: input.conn }, ctx));
      cachedManifest = manifest;
      assertZeroVendorLeakage(
        {
          bundle: result.chunk.partial_bundle,
          trace_bundle: null,
          manifest,
        },
        input.conn.adapter_id,
      );

      const irValidation = ValidateIRBundle({
        bundle: result.chunk.partial_bundle,
        strict_dangling_blocking: false,
      });
      if (!irValidation.valid) {
        throw createSpiError(
          'E_SPI_PARTIAL_EXPORT_CORRUPT',
          `Snapshot chunk ${result.chunk.chunk_index} failed S10 IR validation: ${irValidation.violations.map((v) => v.error_code).join(', ')}`,
          input.conn.adapter_id,
        );
      }

      return result;
    },

    async delta(input: DeltaInput, ctx?: ContractExecutionContext): Promise<DeltaBatchResult> {
      validateConnectionSpec(input.conn);
      validateCheckpoint(input.since, input.conn.adapter_id);
      const result = await adapter.delta(input, ctx);
      validateDeltaMonotonicity(input.since, result, input.conn.adapter_id);
      return result;
    },

    async captureBehavioralBaseline(
      input: CaptureBaselineInput,
      ctx?: ContractExecutionContext,
    ): Promise<IRBehavioralTraceBundle> {
      validateCaptureBaselineInput(input);
      const traceBundle = await adapter.captureBehavioralBaseline(input, ctx);
      const manifest = cachedManifest ?? (await adapter.probe({ conn: input.conn }, ctx));
      cachedManifest = manifest;
      assertZeroVendorLeakage(
        {
          bundle: {
            bundle_hash: traceBundle.bundle_hash,
            ir_version: traceBundle.ir_version,
            adapter_id: input.conn.adapter_id,
            snapshot_epoch: traceBundle.captured_at,
            fidelity_tier: manifest.fidelity_tier,
            schemas: [],
            entities: [],
            compositions: [],
            experience_policies: [],
            workflows: [],
            routes: {
              table_id: 'oc:ir:routes:empty',
              host_bindings: [],
              entries: [],
              unknown_fields: {},
            },
            assets: [],
            identity_policies: [],
            side_effects: [],
            provenance_index: {},
            dangling_refs: [],
            unknown_extensions: {},
          },
          trace_bundle: traceBundle,
          manifest,
        },
        input.conn.adapter_id,
      );
      return traceBundle;
    },

    async selfTestConformance(
      input: SelfTestInput,
      ctx?: ContractExecutionContext,
    ): Promise<AdapterConformanceReport> {
      return adapter.selfTestConformance(input, ctx);
    },
  };
}

export interface AdapterSpiHostOptions {
  adapters?: Record<string, OcCtrSpi001Contract>;
  defaultAdapter?: OcCtrSpi001Contract;
  /** When true, unknown adapter_id throws E_SPI_SOURCE_UNREACHABLE instead of falling back to ReferenceSpiAdapter. */
  strictAdapterLookup?: boolean;
}

export interface AdapterSpiHost extends OcCtrSpi001Contract, OcCtrSpi002Contract {
  registerAdapter(adapterId: string, adapter: OcCtrSpi001Contract): void;
  getAdapter(adapterId: string): OcCtrSpi001Contract | undefined;
  getContractDescriptor(adapterId: string): DXPAdapterContract;
  RunConformanceSuite(input: RunConformanceInput, ctx?: ContractExecutionContext): AdapterConformanceReport;
  AuditZeroVendorLeakage(input: LeakageAuditInput, ctx?: ContractExecutionContext): LeakageAuditReport;
}

/**
 * Create the Layer-1 Adapter SPI Host implementing OC-CTR-SPI-001 and OC-CTR-SPI-002.
 */
export function createAdapterSpiHost(options: AdapterSpiHostOptions = {}): AdapterSpiHost {
  const registry = new Map<string, OcCtrSpi001Contract>();
  const referenceAdapter = wrapAdapterWithSpiGuards(new ReferenceSpiAdapter());

  if (options.adapters) {
    for (const [id, adapter] of Object.entries(options.adapters)) {
      registry.set(id, wrapAdapterWithSpiGuards(adapter));
    }
  }

  const guardedDefault = options.defaultAdapter
    ? wrapAdapterWithSpiGuards(options.defaultAdapter)
    : undefined;

  function resolveAdapter(adapterId: string): OcCtrSpi001Contract {
    const registered = registry.get(adapterId);
    if (registered) return registered;
    if (guardedDefault) return guardedDefault;
    if (options.strictAdapterLookup || (options.adapters && Object.keys(options.adapters).length > 0)) {
      throw createSpiError(
        'E_SPI_SOURCE_UNREACHABLE',
        `No SPI adapter registered for adapter_id "${adapterId}".`,
        adapterId,
      );
    }
    return referenceAdapter;
  }

  return {
    registerAdapter(adapterId: string, adapter: OcCtrSpi001Contract): void {
      registry.set(adapterId, wrapAdapterWithSpiGuards(adapter));
    },

    getAdapter(adapterId: string): OcCtrSpi001Contract | undefined {
      return registry.get(adapterId);
    },

    getContractDescriptor(adapterId: string): DXPAdapterContract {
      return createDXPAdapterContract(adapterId);
    },

    probe(input: ProbeInput, ctx?: ContractExecutionContext): Promise<AdapterCapabilityManifest> | AdapterCapabilityManifest {
      validateConnectionSpec(input.conn);
      return resolveAdapter(input.conn.adapter_id).probe(input, ctx);
    },

    snapshot(input: SnapshotInput, ctx?: ContractExecutionContext): Promise<SnapshotChunkResult> | SnapshotChunkResult {
      validateConnectionSpec(input.conn);
      return resolveAdapter(input.conn.adapter_id).snapshot(input, ctx);
    },

    delta(input: DeltaInput, ctx?: ContractExecutionContext): Promise<DeltaBatchResult> | DeltaBatchResult {
      validateConnectionSpec(input.conn);
      return resolveAdapter(input.conn.adapter_id).delta(input, ctx);
    },

    captureBehavioralBaseline(
      input: CaptureBaselineInput,
      ctx?: ContractExecutionContext,
    ): Promise<IRBehavioralTraceBundle> | IRBehavioralTraceBundle {
      validateCaptureBaselineInput(input);
      return resolveAdapter(input.conn.adapter_id).captureBehavioralBaseline(input, ctx);
    },

    selfTestConformance(
      input: SelfTestInput,
      ctx?: ContractExecutionContext,
    ): Promise<AdapterConformanceReport> | AdapterConformanceReport {
      if (guardedDefault) {
        return guardedDefault.selfTestConformance(input, ctx);
      }
      const firstRegistered = registry.values().next().value;
      if (firstRegistered) {
        return firstRegistered.selfTestConformance(input, ctx);
      }
      return referenceAdapter.selfTestConformance(input, ctx);
    },

    RunConformanceSuite(input: RunConformanceInput, ctx?: ContractExecutionContext): AdapterConformanceReport {
      return RunConformanceSuite(input, ctx);
    },

    AuditZeroVendorLeakage(input: LeakageAuditInput, ctx?: ContractExecutionContext): LeakageAuditReport {
      return AuditZeroVendorLeakage(input, ctx);
    },
  };
}
