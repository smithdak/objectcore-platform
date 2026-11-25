import { runAllSpecChecks } from '../index.js';

export const OC_HARNESS_W0_TOOLING_ID = 'OC-HARNESS-W0-TOOLING' as const;

export function runToolingE2EHarness(repoRoot: string) {
  return runAllSpecChecks(repoRoot, true);
}
