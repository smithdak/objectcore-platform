#!/usr/bin/env node
import { runAllSpecChecks, verifyDag, verifyNaming, verifyXref } from './index.js';

const args = process.argv.slice(2);
const cmd = args[0] && !args[0].startsWith('-') ? args[0] : 'all';
let target = process.cwd();
let asJson = false;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--target' && args[i + 1]) {
    target = args[++i];
  } else if (args[i] === '--json') {
    asJson = true;
  }
}

let report: unknown;
let passed = false;

switch (cmd) {
  case 'dag': {
    const r = verifyDag(target);
    report = r;
    passed = r.passed;
    break;
  }
  case 'xref': {
    const r = verifyXref(target);
    report = r;
    passed = r.passed;
    break;
  }
  case 'naming': {
    const r = verifyNaming(target);
    report = r;
    passed = r.passed;
    break;
  }
  case 'all':
  default: {
    const r = runAllSpecChecks(target, true);
    report = r;
    passed = r.passed;
    break;
  }
}

if (asJson) {
  console.log(JSON.stringify(report, null, 2));
} else {
  const r = report as ReturnType<typeof runAllSpecChecks>;
  if ('dag' in r) {
    console.log(
      `[spec-verifier] passed=${r.passed} dag=(${r.dag.subsystem_count}S/${r.dag.workstream_count}WS, err=${r.dag.error_count}) xref=(${r.xref.contracts_checked}CTR/${r.xref.glossary_terms}terms, err=${r.xref.error_count}) naming=(${r.naming.files_scanned}files, err=${r.naming.error_count}) boundaries=(${r.boundaries?.checkedPackages ?? 0}pkgs, err=${r.boundaries?.violations.length ?? 0})`
    );
    for (const f of [...r.dag.findings, ...r.xref.findings, ...r.naming.findings]) {
      console.error(`  [${f.code}] ${f.location}: ${f.message}`);
    }
    for (const b of r.boundaries?.violations ?? []) {
      console.error(`  [${b.code}] ${b.packageName}: ${b.message}`);
    }
  } else {
    console.log(JSON.stringify(report, null, 2));
  }
}

process.exit(passed ? 0 : 1);
