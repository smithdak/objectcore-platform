import { deterministicHarnessHash } from '../runtime.js';

export const HARNESS_ID = "OC-HARNESS-PROTOCOL-CONTRACTS" as const;
export const CONFORMANCE_MODE = "replay-snapshot" as const;
export const MOCKED_CONTRACTS = ["OC-CTR-SURF-001","OC-CTR-SURF-002","OC-CTR-SURF-003","OC-CTR-PROTO-001","OC-CTR-PROTO-002","OC-CTR-MEM-001","OC-CTR-MEM-002","OC-CTR-DXP-001","OC-CTR-DXP-002","OC-CTR-DXP-003","OC-CTR-DXP-004","OC-CTR-PLAT-001","OC-CTR-PLAT-002","OC-CTR-PLAT-003","OC-CTR-PLAT-004","OC-CTR-CUTOVER-001"] as const;

export interface HarnessConformanceResult {
  harnessId: string;
  conformanceMode: string;
  passed: boolean;
  checkedContracts: number;
  checkedOperations: number;
  failures: string[];
}

export function createDeterministicStubResponse(
  contractId: string,
  operationName: string,
  input: unknown
): Record<string, unknown> {
  const digest = deterministicHarnessHash({ contractId, operationName, input });
  return {
    ok: true,
    valid: true,
    passed: true,
    verdict: 'PASS',
    decision: 'ADMIT_AUTONOMOUS',
    contract_id: contractId,
    operation: operationName,
    digest,
    hash_hex: digest,
    alg: 'blake3-256',
    domain: 'canonical-json',
    signature_valid: true,
    status: 'ACTIVE',
    results: [],
    findings: [],
    proof_receipt: {
      receipt_id: `rcpt-${digest.slice(0, 12)}`,
      digest
    }
  };
}

export function createContractHarnessRegistry(): Record<
  string,
  Record<string, (input: unknown) => Record<string, unknown>>
> {
  return {
    "OC-CTR-SURF-001": {
      CompileHumanSurface: (input: unknown) => createDeterministicStubResponse("OC-CTR-SURF-001", "CompileHumanSurface", input),
      RegisterSurfaceCompilerPlugin: (input: unknown) => createDeterministicStubResponse("OC-CTR-SURF-001", "RegisterSurfaceCompilerPlugin", input)
    },
    "OC-CTR-SURF-002": {
      CompileAgentSurface: (input: unknown) => createDeterministicStubResponse("OC-CTR-SURF-002", "CompileAgentSurface", input)
    },
    "OC-CTR-SURF-003": {
      CompileAndProveDualSurface: (input: unknown) => createDeterministicStubResponse("OC-CTR-SURF-003", "CompileAndProveDualSurface", input),
      VerifyCrossSurfaceParity: (input: unknown) => createDeterministicStubResponse("OC-CTR-SURF-003", "VerifyCrossSurfaceParity", input)
    },
    "OC-CTR-PROTO-001": {
      NegotiateSession: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-001", "NegotiateSession", input),
      DelegateSessionCapability: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-001", "DelegateSessionCapability", input),
      BindProtocolTransport: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-001", "BindProtocolTransport", input),
      CloseSession: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-001", "CloseSession", input)
    },
    "OC-CTR-PROTO-002": {
      ExecuteQuery: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-002", "ExecuteQuery", input),
      SimulateBranchAction: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-002", "SimulateBranchAction", input),
      ExecuteAct: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROTO-002", "ExecuteAct", input)
    },
    "OC-CTR-MEM-001": {
      ConfigureMemoryQuota: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-001", "ConfigureMemoryQuota", input),
      ScoreAndCompact: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-001", "ScoreAndCompact", input),
      CryptoEraseExpired: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-001", "CryptoEraseExpired", input),
      GetQuotaTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-001", "GetQuotaTelemetry", input)
    },
    "OC-CTR-MEM-002": {
      WriteMemoryEntry: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-002", "WriteMemoryEntry", input),
      QuarantineMemoryEntry: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-002", "QuarantineMemoryEntry", input),
      AdjudicateQuarantine: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-002", "AdjudicateQuarantine", input),
      RetrieveMemories: (input: unknown) => createDeterministicStubResponse("OC-CTR-MEM-002", "RetrieveMemories", input)
    },
    "OC-CTR-DXP-001": {
      GetAdapterRegistrationDescriptor: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "GetAdapterRegistrationDescriptor", input),
      ExecuteProbe: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "ExecuteProbe", input),
      ExecuteSnapshot: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "ExecuteSnapshot", input),
      ExecuteDelta: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "ExecuteDelta", input),
      ExecuteBehavioralBaseline: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "ExecuteBehavioralBaseline", input),
      ExecuteSelfTestConformance: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "ExecuteSelfTestConformance", input),
      RegisterWithExtensionRegistry: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-001", "RegisterWithExtensionRegistry", input)
    },
    "OC-CTR-DXP-002": {
      GetAdapterRegistrationDescriptor: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "GetAdapterRegistrationDescriptor", input),
      ExecuteProbe: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "ExecuteProbe", input),
      ExecuteSnapshot: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "ExecuteSnapshot", input),
      ExecuteDelta: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "ExecuteDelta", input),
      ExecuteBehavioralBaseline: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "ExecuteBehavioralBaseline", input),
      ExecuteSelfTestConformance: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "ExecuteSelfTestConformance", input),
      RegisterWithExtensionRegistry: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-002", "RegisterWithExtensionRegistry", input)
    },
    "OC-CTR-DXP-003": {
      GetAdapterRegistrationDescriptor: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "GetAdapterRegistrationDescriptor", input),
      ExecuteProbe: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "ExecuteProbe", input),
      ExecuteSnapshot: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "ExecuteSnapshot", input),
      ExecuteDelta: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "ExecuteDelta", input),
      ExecuteBehavioralBaseline: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "ExecuteBehavioralBaseline", input),
      ExecuteSelfTestConformance: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "ExecuteSelfTestConformance", input),
      RegisterWithExtensionRegistry: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-003", "RegisterWithExtensionRegistry", input)
    },
    "OC-CTR-DXP-004": {
      GetAdapterRegistrationDescriptor: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "GetAdapterRegistrationDescriptor", input),
      ExecuteProbe: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "ExecuteProbe", input),
      ExecuteSnapshot: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "ExecuteSnapshot", input),
      ExecuteDelta: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "ExecuteDelta", input),
      ExecuteBehavioralBaseline: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "ExecuteBehavioralBaseline", input),
      ExecuteSelfTestConformance: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "ExecuteSelfTestConformance", input),
      RegisterWithExtensionRegistry: (input: unknown) => createDeterministicStubResponse("OC-CTR-DXP-004", "RegisterWithExtensionRegistry", input)
    },
    "OC-CTR-PLAT-001": {
      NormalizeEdgeRequest: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-001", "NormalizeEdgeRequest", input),
      DispatchEdgeEnvelope: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-001", "DispatchEdgeEnvelope", input),
      StreamEdgeSurface: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-001", "StreamEdgeSurface", input)
    },
    "OC-CTR-PLAT-002": {
      StartNodeWorkerHost: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-002", "StartNodeWorkerHost", input),
      PumpBackpressuredStream: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-002", "PumpBackpressuredStream", input),
      DrainNodeWorkerGracefully: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-002", "DrainNodeWorkerGracefully", input)
    },
    "OC-CTR-PLAT-003": {
      BindReactSurfaceRegistry: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-003", "BindReactSurfaceRegistry", input),
      RenderReactServerTree: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-003", "RenderReactServerTree", input),
      HydrateReactClientSlot: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-003", "HydrateReactClientSlot", input)
    },
    "OC-CTR-PLAT-004": {
      DefineCustomElementSlot: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-004", "DefineCustomElementSlot", input),
      RenderDeclarativeShadowSurface: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-004", "RenderDeclarativeShadowSurface", input),
      EmitWebComponentTelemetryHook: (input: unknown) => createDeterministicStubResponse("OC-CTR-PLAT-004", "EmitWebComponentTelemetryHook", input)
    },
    "OC-CTR-CUTOVER-001": {
      initializeCutover: (input: unknown) => createDeterministicStubResponse("OC-CTR-CUTOVER-001", "initializeCutover", input),
      evaluateShadowTraffic: (input: unknown) => createDeterministicStubResponse("OC-CTR-CUTOVER-001", "evaluateShadowTraffic", input),
      syncCdcDelta: (input: unknown) => createDeterministicStubResponse("OC-CTR-CUTOVER-001", "syncCdcDelta", input),
      advanceCohort: (input: unknown) => createDeterministicStubResponse("OC-CTR-CUTOVER-001", "advanceCohort", input),
      triggerRollback: (input: unknown) => createDeterministicStubResponse("OC-CTR-CUTOVER-001", "triggerRollback", input),
      decommissionLegacy: (input: unknown) => createDeterministicStubResponse("OC-CTR-CUTOVER-001", "decommissionLegacy", input)
    }
  };
}

export function verifyContractImplementations(
  implementations: Partial<Record<string, Record<string, (...args: unknown[]) => unknown>>>
): HarnessConformanceResult {
  const expected = [
  {
    "contract_id": "OC-CTR-SURF-001",
    "operations": [
      "CompileHumanSurface",
      "RegisterSurfaceCompilerPlugin"
    ]
  },
  {
    "contract_id": "OC-CTR-SURF-002",
    "operations": [
      "CompileAgentSurface"
    ]
  },
  {
    "contract_id": "OC-CTR-SURF-003",
    "operations": [
      "CompileAndProveDualSurface",
      "VerifyCrossSurfaceParity"
    ]
  },
  {
    "contract_id": "OC-CTR-PROTO-001",
    "operations": [
      "NegotiateSession",
      "DelegateSessionCapability",
      "BindProtocolTransport",
      "CloseSession"
    ]
  },
  {
    "contract_id": "OC-CTR-PROTO-002",
    "operations": [
      "ExecuteQuery",
      "SimulateBranchAction",
      "ExecuteAct"
    ]
  },
  {
    "contract_id": "OC-CTR-MEM-001",
    "operations": [
      "ConfigureMemoryQuota",
      "ScoreAndCompact",
      "CryptoEraseExpired",
      "GetQuotaTelemetry"
    ]
  },
  {
    "contract_id": "OC-CTR-MEM-002",
    "operations": [
      "WriteMemoryEntry",
      "QuarantineMemoryEntry",
      "AdjudicateQuarantine",
      "RetrieveMemories"
    ]
  },
  {
    "contract_id": "OC-CTR-DXP-001",
    "operations": [
      "GetAdapterRegistrationDescriptor",
      "ExecuteProbe",
      "ExecuteSnapshot",
      "ExecuteDelta",
      "ExecuteBehavioralBaseline",
      "ExecuteSelfTestConformance",
      "RegisterWithExtensionRegistry"
    ]
  },
  {
    "contract_id": "OC-CTR-DXP-002",
    "operations": [
      "GetAdapterRegistrationDescriptor",
      "ExecuteProbe",
      "ExecuteSnapshot",
      "ExecuteDelta",
      "ExecuteBehavioralBaseline",
      "ExecuteSelfTestConformance",
      "RegisterWithExtensionRegistry"
    ]
  },
  {
    "contract_id": "OC-CTR-DXP-003",
    "operations": [
      "GetAdapterRegistrationDescriptor",
      "ExecuteProbe",
      "ExecuteSnapshot",
      "ExecuteDelta",
      "ExecuteBehavioralBaseline",
      "ExecuteSelfTestConformance",
      "RegisterWithExtensionRegistry"
    ]
  },
  {
    "contract_id": "OC-CTR-DXP-004",
    "operations": [
      "GetAdapterRegistrationDescriptor",
      "ExecuteProbe",
      "ExecuteSnapshot",
      "ExecuteDelta",
      "ExecuteBehavioralBaseline",
      "ExecuteSelfTestConformance",
      "RegisterWithExtensionRegistry"
    ]
  },
  {
    "contract_id": "OC-CTR-PLAT-001",
    "operations": [
      "NormalizeEdgeRequest",
      "DispatchEdgeEnvelope",
      "StreamEdgeSurface"
    ]
  },
  {
    "contract_id": "OC-CTR-PLAT-002",
    "operations": [
      "StartNodeWorkerHost",
      "PumpBackpressuredStream",
      "DrainNodeWorkerGracefully"
    ]
  },
  {
    "contract_id": "OC-CTR-PLAT-003",
    "operations": [
      "BindReactSurfaceRegistry",
      "RenderReactServerTree",
      "HydrateReactClientSlot"
    ]
  },
  {
    "contract_id": "OC-CTR-PLAT-004",
    "operations": [
      "DefineCustomElementSlot",
      "RenderDeclarativeShadowSurface",
      "EmitWebComponentTelemetryHook"
    ]
  },
  {
    "contract_id": "OC-CTR-CUTOVER-001",
    "operations": [
      "initializeCutover",
      "evaluateShadowTraffic",
      "syncCdcDelta",
      "advanceCohort",
      "triggerRollback",
      "decommissionLegacy"
    ]
  }
];
  const failures: string[] = [];
  let checkedOperations = 0;

  for (const spec of expected) {
    const impl = implementations[spec.contract_id];
    if (!impl) {
      failures.push(`Missing implementation for ${spec.contract_id}`);
      continue;
    }
    for (const opName of spec.operations) {
      checkedOperations++;
      if (typeof impl[opName] !== 'function') {
        failures.push(`Missing operation ${spec.contract_id}.${opName}`);
      }
    }
  }

  return {
    harnessId: HARNESS_ID,
    conformanceMode: CONFORMANCE_MODE,
    passed: failures.length === 0,
    checkedContracts: expected.length,
    checkedOperations,
    failures
  };
}

export function runSelfTest(): HarnessConformanceResult {
  const stubs = createContractHarnessRegistry();
  const result = verifyContractImplementations(stubs);
  // Deterministic replay check across all stub operations
  for (const [cid, ops] of Object.entries(stubs)) {
    for (const [opName, fn] of Object.entries(ops)) {
      const a = fn({ probe: cid, op: opName });
      const b = fn({ probe: cid, op: opName });
      if (a.digest !== b.digest) {
        result.failures.push(`Non-deterministic stub output for ${cid}.${opName}`);
      }
    }
  }
  return {
    ...result,
    passed: result.failures.length === 0
  };
}
