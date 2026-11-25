import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { generateAllContractPackages } from '../src/index.js';

describe('@objectcore/contract-codegen', () => {
  it('validates all 46 contracts, 41 extensible structs, and generates 6 contract packages', () => {
    const repoRoot = resolve(import.meta.dirname, '..', '..', '..', '..');
    const result = generateAllContractPackages(repoRoot);
    expect(result.packagesGenerated).toHaveLength(6);
    expect(result.contractsCompiled).toBe(46);
    expect(result.typesCompiled).toBe(621);
    expect(result.operationsCompiled).toBe(181);
    expect(result.extensibleStructsVerified).toBe(41);
  });
});
