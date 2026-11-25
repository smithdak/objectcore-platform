import { describe, expect, it } from 'vitest';
import { elideContractDefaults, OC_CTR_GRAPH_001_METADATA } from '../src/index.js';
import { HARNESS_ID, runSelfTest } from '../src/harness/index.js';

describe('@objectcore/graph-contracts', () => {
  it('exposes contract metadata and passes OC-HARNESS-GRAPH-CONTRACTS self-test', () => {
    expect(OC_CTR_GRAPH_001_METADATA.contract_id).toBe("OC-CTR-GRAPH-001");
    expect(HARNESS_ID).toBe("OC-HARNESS-GRAPH-CONTRACTS");
    const report = runSelfTest();
    expect(report.passed).toBe(true);
    expect(report.checkedContracts).toBe(5);
  });

  it('elides optional fields matching schema defaults per Spec 12 Rule E2', () => {
    const elided = elideContractDefaults(
      { id: 'n1', _preservedExtensions: {}, extra: 'kept' },
      { _preservedExtensions: {} }
    );
    expect(elided).toEqual({ id: 'n1', extra: 'kept' });
  });
});
