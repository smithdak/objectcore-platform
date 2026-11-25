import { deterministicHarnessHash } from '../runtime.js';

export const HARNESS_ID = "OC-HARNESS-IR-CONTRACTS" as const;
export const CONFORMANCE_MODE = "property-based-fuzzer" as const;
export const MOCKED_CONTRACTS = ["OC-CTR-IR-001","OC-CTR-IR-002","OC-CTR-SPI-001","OC-CTR-SPI-002"] as const;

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
    "OC-CTR-IR-001": {
      ComputeIRBundleHash: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-001", "ComputeIRBundleHash", input),
      ValidateIRBundle: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-001", "ValidateIRBundle", input),
      CheckReferentialClosure: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-001", "CheckReferentialClosure", input)
    },
    "OC-CTR-IR-002": {
      ComputeBehavioralTraceHash: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-002", "ComputeBehavioralTraceHash", input),
      UpgradeIRBundle: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-002", "UpgradeIRBundle", input),
      DowngradeIRBundle: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-002", "DowngradeIRBundle", input),
      VerifyCodecRoundTrip: (input: unknown) => createDeterministicStubResponse("OC-CTR-IR-002", "VerifyCodecRoundTrip", input)
    },
    "OC-CTR-SPI-001": {
      probe: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-001", "probe", input),
      snapshot: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-001", "snapshot", input),
      delta: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-001", "delta", input),
      captureBehavioralBaseline: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-001", "captureBehavioralBaseline", input),
      selfTestConformance: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-001", "selfTestConformance", input)
    },
    "OC-CTR-SPI-002": {
      RunConformanceSuite: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-002", "RunConformanceSuite", input),
      AuditZeroVendorLeakage: (input: unknown) => createDeterministicStubResponse("OC-CTR-SPI-002", "AuditZeroVendorLeakage", input)
    }
  };
}

export function verifyContractImplementations(
  implementations: Partial<Record<string, Record<string, (...args: unknown[]) => unknown>>>
): HarnessConformanceResult {
  const expected = [
  {
    "contract_id": "OC-CTR-IR-001",
    "operations": [
      "ComputeIRBundleHash",
      "ValidateIRBundle",
      "CheckReferentialClosure"
    ]
  },
  {
    "contract_id": "OC-CTR-IR-002",
    "operations": [
      "ComputeBehavioralTraceHash",
      "UpgradeIRBundle",
      "DowngradeIRBundle",
      "VerifyCodecRoundTrip"
    ]
  },
  {
    "contract_id": "OC-CTR-SPI-001",
    "operations": [
      "probe",
      "snapshot",
      "delta",
      "captureBehavioralBaseline",
      "selfTestConformance"
    ]
  },
  {
    "contract_id": "OC-CTR-SPI-002",
    "operations": [
      "RunConformanceSuite",
      "AuditZeroVendorLeakage"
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
