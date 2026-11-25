#!/usr/bin/env node
import { generateAllContractPackages } from './index.js';

const args = process.argv.slice(2);
let root = process.cwd();
for (let i = 0; i < args.length; i++) {
  if (args[i] === '--root' && args[i + 1]) {
    root = args[++i];
  }
}

const result = generateAllContractPackages(root);
console.log(
  `[contract-codegen] generated ${result.packagesGenerated.length} packages (${result.contractsCompiled} contracts, ${result.typesCompiled} types, ${result.operationsCompiled} ops, ${result.extensibleStructsVerified} extensible structs verified)`
);
