import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { runToolingE2EHarness } from '../src/harness/index.js';

describe('OC-HARNESS-W0-TOOLING', () => {
  it('validates spec DAG, cross-references, naming, and workspace boundaries', () => {
    const repoRoot = resolve(import.meta.dirname, '..', '..', '..', '..');
    const report = runToolingE2EHarness(repoRoot);
    expect(report.dag.passed).toBe(true);
    expect(report.dag.subsystem_count).toBe(26);
    expect(report.dag.workstream_count).toBe(43);
    expect(report.xref.passed).toBe(true);
    expect(report.xref.contracts_checked).toBe(46);
    expect(report.naming.passed).toBe(true);
    expect(report.boundaries?.passed).toBe(true);
  });
});
