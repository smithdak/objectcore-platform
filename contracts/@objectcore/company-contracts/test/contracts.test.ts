import { describe, expect, it } from 'vitest';
import { elideContractDefaults, OC_CTR_GOV_001_METADATA } from '../src/index.js';
import { HARNESS_ID, runSelfTest } from '../src/harness/index.js';

describe('@objectcore/company-contracts', () => {
  it('exposes contract metadata and passes OC-HARNESS-COMPANY-CONTRACTS self-test', () => {
    expect(OC_CTR_GOV_001_METADATA.contract_id).toBe("OC-CTR-GOV-001");
    expect(HARNESS_ID).toBe("OC-HARNESS-COMPANY-CONTRACTS");
    const report = runSelfTest();
    expect(report.passed).toBe(true);
    expect(report.checkedContracts).toBe(9);
  });

  it('elides optional fields matching schema defaults per Spec 12 Rule E2', () => {
    const elided = elideContractDefaults(
      { id: 'n1', _preservedExtensions: {}, extra: 'kept' },
      { _preservedExtensions: {} }
    );
    expect(elided).toEqual({ id: 'n1', extra: 'kept' });
  });
});
