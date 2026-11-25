import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { verifyWorkspaceBoundaries } from '../src/index.js';

describe('@objectcore/eslint-boundaries', () => {
  it('verifies all current workspace packages conform to L0-L4 boundary matrix', () => {
    const repoRoot = resolve(import.meta.dirname, '..', '..', '..', '..');
    const report = verifyWorkspaceBoundaries(repoRoot);
    expect(report.passed).toBe(true);
    expect(report.violations).toEqual([]);
  });
});
