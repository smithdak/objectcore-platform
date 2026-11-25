import { deterministicHarnessHash } from '../runtime.js';

export const HARNESS_ID = "OC-HARNESS-DECISION-CONTRACTS" as const;
export const CONFORMANCE_MODE = "deterministic-stub" as const;
export const MOCKED_CONTRACTS = ["OC-CTR-PROOF-001","OC-CTR-PROOF-002","OC-CTR-PROOF-003","OC-CTR-DECIDE-001","OC-CTR-DECIDE-002","OC-CTR-DECIDE-003","OC-CTR-EXT-001","OC-CTR-EXT-002","OC-CTR-LIFT-001","OC-CTR-PARITY-001"] as const;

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
    "OC-CTR-PROOF-001": {
      CompileDesignA11yProof: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-001", "CompileDesignA11yProof", input),
      ValidateDesignA11yPure: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-001", "ValidateDesignA11yPure", input),
      RegisterProofRulePlugin: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-001", "RegisterProofRulePlugin", input),
      EvaluateProofRulePlugin: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-001", "EvaluateProofRulePlugin", input)
    },
    "OC-CTR-PROOF-002": {
      VerifyClaimClosure: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-002", "VerifyClaimClosure", input),
      AuditClaimDependencyDAG: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-002", "AuditClaimDependencyDAG", input)
    },
    "OC-CTR-PROOF-003": {
      VerifyEdgeRenderProbe: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-003", "VerifyEdgeRenderProbe", input),
      AssembleProofBundle: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-003", "AssembleProofBundle", input),
      VerifyProofBundle: (input: unknown) => createDeterministicStubResponse("OC-CTR-PROOF-003", "VerifyProofBundle", input)
    },
    "OC-CTR-DECIDE-001": {
      EvaluateSymbolicGate: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-001", "EvaluateSymbolicGate", input),
      RegisterSymbolicInvariant: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-001", "RegisterSymbolicInvariant", input)
    },
    "OC-CTR-DECIDE-002": {
      ComputeCausalDecision: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-002", "ComputeCausalDecision", input),
      ValidateCausalModel: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-002", "ValidateCausalModel", input),
      RegisterCausalEvaluator: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-002", "RegisterCausalEvaluator", input)
    },
    "OC-CTR-DECIDE-003": {
      EvaluateAutonomyPolicy: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-003", "EvaluateAutonomyPolicy", input),
      ReportCalibrationTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-003", "ReportCalibrationTelemetry", input),
      RecoverAutonomyThrottle: (input: unknown) => createDeterministicStubResponse("OC-CTR-DECIDE-003", "RecoverAutonomyThrottle", input)
    },
    "OC-CTR-EXT-001": {
      RegisterExtension: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-001", "RegisterExtension", input),
      CheckExtensionCompatibility: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-001", "CheckExtensionCompatibility", input),
      ResolveActiveExtension: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-001", "ResolveActiveExtension", input),
      DeprecateExtension: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-001", "DeprecateExtension", input)
    },
    "OC-CTR-EXT-002": {
      BeginEpochHotSwap: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-002", "BeginEpochHotSwap", input),
      AdvanceHotSwapPhase: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-002", "AdvanceHotSwapPhase", input),
      RollbackHotSwap: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-002", "RollbackHotSwap", input),
      GetHotSwapState: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXT-002", "GetHotSwapState", input)
    },
    "OC-CTR-LIFT-001": {
      liftBundle: (input: unknown) => createDeterministicStubResponse("OC-CTR-LIFT-001", "liftBundle", input),
      applyDelta: (input: unknown) => createDeterministicStubResponse("OC-CTR-LIFT-001", "applyDelta", input),
      resolveConflictTicket: (input: unknown) => createDeterministicStubResponse("OC-CTR-LIFT-001", "resolveConflictTicket", input),
      verifyTraceCompleteness: (input: unknown) => createDeterministicStubResponse("OC-CTR-LIFT-001", "verifyTraceCompleteness", input)
    },
    "OC-CTR-PARITY-001": {
      generateCertificate: (input: unknown) => createDeterministicStubResponse("OC-CTR-PARITY-001", "generateCertificate", input),
      verifyCertificateSignature: (input: unknown) => createDeterministicStubResponse("OC-CTR-PARITY-001", "verifyCertificateSignature", input),
      evaluateParityRulePlugin: (input: unknown) => createDeterministicStubResponse("OC-CTR-PARITY-001", "evaluateParityRulePlugin", input)
    }
  };
}

export function verifyContractImplementations(
  implementations: Partial<Record<string, Record<string, (...args: unknown[]) => unknown>>>
): HarnessConformanceResult {
  const expected = [
  {
    "contract_id": "OC-CTR-PROOF-001",
    "operations": [
      "CompileDesignA11yProof",
      "ValidateDesignA11yPure",
      "RegisterProofRulePlugin",
      "EvaluateProofRulePlugin"
    ]
  },
  {
    "contract_id": "OC-CTR-PROOF-002",
    "operations": [
      "VerifyClaimClosure",
      "AuditClaimDependencyDAG"
    ]
  },
  {
    "contract_id": "OC-CTR-PROOF-003",
    "operations": [
      "VerifyEdgeRenderProbe",
      "AssembleProofBundle",
      "VerifyProofBundle"
    ]
  },
  {
    "contract_id": "OC-CTR-DECIDE-001",
    "operations": [
      "EvaluateSymbolicGate",
      "RegisterSymbolicInvariant"
    ]
  },
  {
    "contract_id": "OC-CTR-DECIDE-002",
    "operations": [
      "ComputeCausalDecision",
      "ValidateCausalModel",
      "RegisterCausalEvaluator"
    ]
  },
  {
    "contract_id": "OC-CTR-DECIDE-003",
    "operations": [
      "EvaluateAutonomyPolicy",
      "ReportCalibrationTelemetry",
      "RecoverAutonomyThrottle"
    ]
  },
  {
    "contract_id": "OC-CTR-EXT-001",
    "operations": [
      "RegisterExtension",
      "CheckExtensionCompatibility",
      "ResolveActiveExtension",
      "DeprecateExtension"
    ]
  },
  {
    "contract_id": "OC-CTR-EXT-002",
    "operations": [
      "BeginEpochHotSwap",
      "AdvanceHotSwapPhase",
      "RollbackHotSwap",
      "GetHotSwapState"
    ]
  },
  {
    "contract_id": "OC-CTR-LIFT-001",
    "operations": [
      "liftBundle",
      "applyDelta",
      "resolveConflictTicket",
      "verifyTraceCompleteness"
    ]
  },
  {
    "contract_id": "OC-CTR-PARITY-001",
    "operations": [
      "generateCertificate",
      "verifyCertificateSignature",
      "evaluateParityRulePlugin"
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
