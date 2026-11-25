import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import type { VerifierFinding } from './verify-dag.js';

export interface VerifyNamingReport {
  check: 'verify_naming';
  passed: boolean;
  error_count: number;
  files_scanned: number;
  findings: VerifierFinding[];
}

function walkSpecFiles(dir: string, acc: string[]): void {
  if (!existsSync(dir)) return;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkSpecFiles(full, acc);
    } else if (entry.name.endsWith('.md') || entry.name.endsWith('.json')) {
      acc.push(full);
    }
  }
}

export function verifyNaming(targetDir: string): VerifyNamingReport {
  const root = resolve(targetDir);
  const findings: VerifierFinding[] = [];

  const requiredCanonicalFiles = [
    join(root, 'README.md'),
    join(root, 'spec', '00-system-axioms-and-topology.md')
  ];
  for (const file of requiredCanonicalFiles) {
    const rel = relative(root, file).replace(/\\/g, '/');
    if (!existsSync(file)) {
      findings.push({
        code: 'NAME_MISSING_CANONICAL',
        severity: 'error',
        location: rel,
        message: `Required specification file missing: ${rel}`
      });
      continue;
    }
    const text = readFileSync(file, 'utf8');
    if (!text.includes('objectcore.ai')) {
      findings.push({
        code: 'NAME_MISSING_CANONICAL',
        severity: 'error',
        location: rel,
        message: `Canonical platform name objectcore.ai missing in ${rel}`
      });
    }
  }

  const files: string[] = [];
  if (existsSync(join(root, 'README.md'))) files.push(join(root, 'README.md'));
  walkSpecFiles(join(root, 'spec'), files);
  walkSpecFiles(join(root, 'registry'), files);
  walkSpecFiles(join(root, 'verification'), files);

  const localPathRegex = /(?:[A-Za-z]:\\\\|\/Users\/|\/home\/|file:\/\/\/)/;
  for (const f of files) {
    const rel = relative(root, f).replace(/\\/g, '/');
    const text = readFileSync(f, 'utf8');
    if (localPathRegex.test(text)) {
      findings.push({
        code: 'NAME_LOCAL_PATH',
        severity: 'error',
        location: rel,
        message: `Workstation-local path detected in ${rel}`
      });
    }
  }

  // Verify all subsystem owned_target_packages use @objectcore/ scope
  const subDir = join(root, 'registry', 'subsystems');
  for (const sf of readdirSync(subDir).filter((x) => x.endsWith('.json')).sort()) {
    const doc = JSON.parse(readFileSync(join(subDir, sf), 'utf8')) as {
      id: string;
      owned_target_packages: string[];
    };
    for (const pkg of doc.owned_target_packages) {
      if (!pkg.includes('/@objectcore/')) {
        findings.push({
          code: 'NAME_INVALID_PACKAGE_SCOPE',
          severity: 'error',
          location: `registry/subsystems/${sf}`,
          message: `Package ${pkg} does not use canonical @objectcore/ scope`
        });
      }
    }
  }

  const errorCount = findings.filter((f) => f.severity === 'error').length;
  return {
    check: 'verify_naming',
    passed: errorCount === 0,
    error_count: errorCount,
    files_scanned: files.length,
    findings
  };
}
