#!/usr/bin/env node
import { verifyWorkspaceBoundaries } from './index.js';

const args = process.argv.slice(2);
let root = process.cwd();
let asJson = false;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--root' && args[i + 1]) {
    root = args[++i];
  } else if (args[i] === '--json') {
    asJson = true;
  }
}

const report = verifyWorkspaceBoundaries(root);
if (asJson) {
  console.log(JSON.stringify(report, null, 2));
} else {
  console.log(
    `[boundaries] checked=${report.checkedPackages} passed=${report.passed} violations=${report.violations.length}`
  );
  for (const v of report.violations) {
    console.error(`  [${v.code}] ${v.packageName}: ${v.message}`);
  }
}

process.exit(report.passed ? 0 : 1);
