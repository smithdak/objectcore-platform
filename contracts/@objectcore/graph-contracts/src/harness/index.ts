import { deterministicHarnessHash } from '../runtime.js';

export const HARNESS_ID = "OC-HARNESS-GRAPH-CONTRACTS" as const;
export const CONFORMANCE_MODE = "deterministic-stub" as const;
export const MOCKED_CONTRACTS = ["OC-CTR-GRAPH-001","OC-CTR-GRAPH-002","OC-CTR-GRAPH-003","OC-CTR-FSM-001","OC-CTR-FSM-002"] as const;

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
    "OC-CTR-GRAPH-001": {
      AppendAssertion: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-001", "AppendAssertion", input),
      SupersedeAssertion: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-001", "SupersedeAssertion", input),
      QueryAt: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-001", "QueryAt", input),
      RegisterRoleVocabulary: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-001", "RegisterRoleVocabulary", input)
    },
    "OC-CTR-GRAPH-002": {
      RegisterAxisPoset: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-002", "RegisterAxisPoset", input),
      AddOverrideEdge: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-002", "AddOverrideEdge", input),
      ResolveEffectiveGraph: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-002", "ResolveEffectiveGraph", input)
    },
    "OC-CTR-GRAPH-003": {
      ForkBranch: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-003", "ForkBranch", input),
      DiffBranch: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-003", "DiffBranch", input),
      ResolveAndMerge: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-003", "ResolveAndMerge", input),
      AbandonBranch: (input: unknown) => createDeterministicStubResponse("OC-CTR-GRAPH-003", "AbandonBranch", input)
    },
    "OC-CTR-FSM-001": {
      RegisterStateMachine: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-001", "RegisterStateMachine", input),
      VerifyStatechartModel: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-001", "VerifyStatechartModel", input),
      GetStateMachineSpec: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-001", "GetStateMachineSpec", input)
    },
    "OC-CTR-FSM-002": {
      InstantiateMachine: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-002", "InstantiateMachine", input),
      RequestTransition: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-002", "RequestTransition", input),
      SimulateTransition: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-002", "SimulateTransition", input),
      GetInstanceState: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-002", "GetInstanceState", input),
      VerifyTransitionChain: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-002", "VerifyTransitionChain", input),
      RegisterCustomGuard: (input: unknown) => createDeterministicStubResponse("OC-CTR-FSM-002", "RegisterCustomGuard", input)
    }
  };
}

export function verifyContractImplementations(
  implementations: Partial<Record<string, Record<string, (...args: unknown[]) => unknown>>>
): HarnessConformanceResult {
  const expected = [
  {
    "contract_id": "OC-CTR-GRAPH-001",
    "operations": [
      "AppendAssertion",
      "SupersedeAssertion",
      "QueryAt",
      "RegisterRoleVocabulary"
    ]
  },
  {
    "contract_id": "OC-CTR-GRAPH-002",
    "operations": [
      "RegisterAxisPoset",
      "AddOverrideEdge",
      "ResolveEffectiveGraph"
    ]
  },
  {
    "contract_id": "OC-CTR-GRAPH-003",
    "operations": [
      "ForkBranch",
      "DiffBranch",
      "ResolveAndMerge",
      "AbandonBranch"
    ]
  },
  {
    "contract_id": "OC-CTR-FSM-001",
    "operations": [
      "RegisterStateMachine",
      "VerifyStatechartModel",
      "GetStateMachineSpec"
    ]
  },
  {
    "contract_id": "OC-CTR-FSM-002",
    "operations": [
      "InstantiateMachine",
      "RequestTransition",
      "SimulateTransition",
      "GetInstanceState",
      "VerifyTransitionChain",
      "RegisterCustomGuard"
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
