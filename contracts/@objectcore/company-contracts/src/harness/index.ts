import { deterministicHarnessHash } from '../runtime.js';

export const HARNESS_ID = "OC-HARNESS-COMPANY-CONTRACTS" as const;
export const CONFORMANCE_MODE = "e2e-harness" as const;
export const MOCKED_CONTRACTS = ["OC-CTR-GOV-001","OC-CTR-CTRL-001","OC-CTR-CTRL-002","OC-CTR-CTRL-003","OC-CTR-BOOT-001","OC-CTR-ENG-001","OC-CTR-EXP-001","OC-CTR-DELIV-001","OC-CTR-IMP-001"] as const;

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
    "OC-CTR-GOV-001": {
      VerifyRootCustodyAction: (input: unknown) => createDeterministicStubResponse("OC-CTR-GOV-001", "VerifyRootCustodyAction", input),
      UpdateAutonomyBudget: (input: unknown) => createDeterministicStubResponse("OC-CTR-GOV-001", "UpdateAutonomyBudget", input),
      EvaluateAutonomyBudget: (input: unknown) => createDeterministicStubResponse("OC-CTR-GOV-001", "EvaluateAutonomyBudget", input),
      CreateApprovalRequest: (input: unknown) => createDeterministicStubResponse("OC-CTR-GOV-001", "CreateApprovalRequest", input),
      TriggerEmergencyFreeze: (input: unknown) => createDeterministicStubResponse("OC-CTR-GOV-001", "TriggerEmergencyFreeze", input),
      EmitOutcomeTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-GOV-001", "EmitOutcomeTelemetry", input)
    },
    "OC-CTR-CTRL-001": {
      ComputeBlastRadiusDiff: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-001", "ComputeBlastRadiusDiff", input),
      InspectDualSurfacePreview: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-001", "InspectDualSurfacePreview", input)
    },
    "OC-CTR-CTRL-002": {
      AssembleApprovalDossier: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-002", "AssembleApprovalDossier", input),
      SubmitQuorumDecision: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-002", "SubmitQuorumDecision", input),
      SweepExpiredDossiers: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-002", "SweepExpiredDossiers", input),
      GetDossierStatus: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-002", "GetDossierStatus", input)
    },
    "OC-CTR-CTRL-003": {
      CalibrateAutonomyDial: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-003", "CalibrateAutonomyDial", input),
      TripGlobalCircuitBreaker: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-003", "TripGlobalCircuitBreaker", input),
      ResetGlobalCircuitBreaker: (input: unknown) => createDeterministicStubResponse("OC-CTR-CTRL-003", "ResetGlobalCircuitBreaker", input)
    },
    "OC-CTR-BOOT-001": {
      ExecuteGenesisBoot: (input: unknown) => createDeterministicStubResponse("OC-CTR-BOOT-001", "ExecuteGenesisBoot", input),
      MintScopedRoleCapability: (input: unknown) => createDeterministicStubResponse("OC-CTR-BOOT-001", "MintScopedRoleCapability", input),
      EnforceAgentActionEnvelope: (input: unknown) => createDeterministicStubResponse("OC-CTR-BOOT-001", "EnforceAgentActionEnvelope", input),
      ServeDogfoodSurface: (input: unknown) => createDeterministicStubResponse("OC-CTR-BOOT-001", "ServeDogfoodSurface", input)
    },
    "OC-CTR-ENG-001": {
      ProposeSpecOrADR: (input: unknown) => createDeterministicStubResponse("OC-CTR-ENG-001", "ProposeSpecOrADR", input),
      ScheduleParallelWorkstreams: (input: unknown) => createDeterministicStubResponse("OC-CTR-ENG-001", "ScheduleParallelWorkstreams", input),
      VerifyEngineeringBranch: (input: unknown) => createDeterministicStubResponse("OC-CTR-ENG-001", "VerifyEngineeringBranch", input),
      RunDogfoodShadow: (input: unknown) => createDeterministicStubResponse("OC-CTR-ENG-001", "RunDogfoodShadow", input),
      PromoteEngineeringChange: (input: unknown) => createDeterministicStubResponse("OC-CTR-ENG-001", "PromoteEngineeringChange", input),
      RecordEngineeringMemoryAndTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-ENG-001", "RecordEngineeringMemoryAndTelemetry", input)
    },
    "OC-CTR-EXP-001": {
      LaunchBRLCExperiment: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXP-001", "LaunchBRLCExperiment", input),
      CompileDualSurfaceExperience: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXP-001", "CompileDualSurfaceExperience", input),
      VerifyExperienceClaimGrounding: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXP-001", "VerifyExperienceClaimGrounding", input),
      PublishDualSurfaceExperience: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXP-001", "PublishDualSurfaceExperience", input),
      RollbackExperienceRelease: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXP-001", "RollbackExperienceRelease", input),
      RecordExperienceMemoryAndTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-EXP-001", "RecordExperienceMemoryAndTelemetry", input)
    },
    "OC-CTR-DELIV-001": {
      ProvisionTenantMigrationWorkspace: (input: unknown) => createDeterministicStubResponse("OC-CTR-DELIV-001", "ProvisionTenantMigrationWorkspace", input),
      AdmitSourceAdapterForDelivery: (input: unknown) => createDeterministicStubResponse("OC-CTR-DELIV-001", "AdmitSourceAdapterForDelivery", input),
      ExecuteTenantIngestAndLift: (input: unknown) => createDeterministicStubResponse("OC-CTR-DELIV-001", "ExecuteTenantIngestAndLift", input),
      TriageMigrationConflictsAndQuarantines: (input: unknown) => createDeterministicStubResponse("OC-CTR-DELIV-001", "TriageMigrationConflictsAndQuarantines", input),
      CertifyAndLaunchTenantCutover: (input: unknown) => createDeterministicStubResponse("OC-CTR-DELIV-001", "CertifyAndLaunchTenantCutover", input),
      PublishAnonymizedPatternAndTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-DELIV-001", "PublishAnonymizedPatternAndTelemetry", input)
    },
    "OC-CTR-IMP-001": {
      ObserveOutcomeTelemetry: (input: unknown) => createDeterministicStubResponse("OC-CTR-IMP-001", "ObserveOutcomeTelemetry", input),
      ProposeImprovementBranch: (input: unknown) => createDeterministicStubResponse("OC-CTR-IMP-001", "ProposeImprovementBranch", input),
      ProveAndReplayCandidate: (input: unknown) => createDeterministicStubResponse("OC-CTR-IMP-001", "ProveAndReplayCandidate", input),
      ExecuteBoundedPromotion: (input: unknown) => createDeterministicStubResponse("OC-CTR-IMP-001", "ExecuteBoundedPromotion", input)
    }
  };
}

export function verifyContractImplementations(
  implementations: Partial<Record<string, Record<string, (...args: unknown[]) => unknown>>>
): HarnessConformanceResult {
  const expected = [
  {
    "contract_id": "OC-CTR-GOV-001",
    "operations": [
      "VerifyRootCustodyAction",
      "UpdateAutonomyBudget",
      "EvaluateAutonomyBudget",
      "CreateApprovalRequest",
      "TriggerEmergencyFreeze",
      "EmitOutcomeTelemetry"
    ]
  },
  {
    "contract_id": "OC-CTR-CTRL-001",
    "operations": [
      "ComputeBlastRadiusDiff",
      "InspectDualSurfacePreview"
    ]
  },
  {
    "contract_id": "OC-CTR-CTRL-002",
    "operations": [
      "AssembleApprovalDossier",
      "SubmitQuorumDecision",
      "SweepExpiredDossiers",
      "GetDossierStatus"
    ]
  },
  {
    "contract_id": "OC-CTR-CTRL-003",
    "operations": [
      "CalibrateAutonomyDial",
      "TripGlobalCircuitBreaker",
      "ResetGlobalCircuitBreaker"
    ]
  },
  {
    "contract_id": "OC-CTR-BOOT-001",
    "operations": [
      "ExecuteGenesisBoot",
      "MintScopedRoleCapability",
      "EnforceAgentActionEnvelope",
      "ServeDogfoodSurface"
    ]
  },
  {
    "contract_id": "OC-CTR-ENG-001",
    "operations": [
      "ProposeSpecOrADR",
      "ScheduleParallelWorkstreams",
      "VerifyEngineeringBranch",
      "RunDogfoodShadow",
      "PromoteEngineeringChange",
      "RecordEngineeringMemoryAndTelemetry"
    ]
  },
  {
    "contract_id": "OC-CTR-EXP-001",
    "operations": [
      "LaunchBRLCExperiment",
      "CompileDualSurfaceExperience",
      "VerifyExperienceClaimGrounding",
      "PublishDualSurfaceExperience",
      "RollbackExperienceRelease",
      "RecordExperienceMemoryAndTelemetry"
    ]
  },
  {
    "contract_id": "OC-CTR-DELIV-001",
    "operations": [
      "ProvisionTenantMigrationWorkspace",
      "AdmitSourceAdapterForDelivery",
      "ExecuteTenantIngestAndLift",
      "TriageMigrationConflictsAndQuarantines",
      "CertifyAndLaunchTenantCutover",
      "PublishAnonymizedPatternAndTelemetry"
    ]
  },
  {
    "contract_id": "OC-CTR-IMP-001",
    "operations": [
      "ObserveOutcomeTelemetry",
      "ProposeImprovementBranch",
      "ProveAndReplayCandidate",
      "ExecuteBoundedPromotion"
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
