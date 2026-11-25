import { verifyWorkspaceBoundaries, type BoundaryCheckReport } from '@objectcore/eslint-boundaries';
import { verifyDag, type VerifyDagReport } from './verify-dag.js';
import { verifyNaming, type VerifyNamingReport } from './verify-naming.js';
import { verifyXref, type VerifyXrefReport } from './verify-xref.js';

export * from './verify-dag.js';
export * from './verify-xref.js';
export * from './verify-naming.js';

export interface FullVerificationReport {
  passed: boolean;
  dag: VerifyDagReport;
  xref: VerifyXrefReport;
  naming: VerifyNamingReport;
  boundaries?: BoundaryCheckReport;
}

export function runAllSpecChecks(targetDir: string, includeBoundaries = true): FullVerificationReport {
  const dag = verifyDag(targetDir);
  const xref = verifyXref(targetDir);
  const naming = verifyNaming(targetDir);
  const boundaries = includeBoundaries ? verifyWorkspaceBoundaries(targetDir) : undefined;
  return {
    passed: dag.passed && xref.passed && naming.passed && (boundaries ? boundaries.passed : true),
    dag,
    xref,
    naming,
    boundaries
  };
}
