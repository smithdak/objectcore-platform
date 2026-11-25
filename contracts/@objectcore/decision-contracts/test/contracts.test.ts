import { describe, expect, it } from 'vitest';
import { elideContractDefaults, OC_CTR_PROOF_001_METADATA } from '../src/index.js';
import { HARNESS_ID, runSelfTest } from '../src/harness/index.js';

describe('@objectcore/decision-contracts', () => {
  it('exposes contract metadata and passes OC-HARNESS-DECISION-CONTRACTS self-test', () => {
    expect(OC_CTR_PROOF_001_METADATA.contract_id).toBe("OC-CTR-PROOF-001");
    expect(HARNESS_ID).toBe("OC-HARNESS-DECISION-CONTRACTS");
    const report = runSelfTest();
    expect(report.passed).toBe(true);
    expect(report.checkedContracts).toBe(10);
  });

  it('elides optional fields matching schema defaults per Spec 12 Rule E2', () => {
    const elided = elideContractDefaults(
      { id: 'n1', _preservedExtensions: {}, extra: 'kept' },
      { _preservedExtensions: {} }
    );
    expect(elided).toEqual({ id: 'n1', extra: 'kept' });
  });
});
