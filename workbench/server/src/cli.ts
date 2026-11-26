import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { PlatformEngine, createHarnessFromProject } from './platform/index.js';
import { createWorkbenchRuntime } from './runtime.js';

function findRepoRoot(startDir: string): string {
  let current = resolve(startDir);
  for (let i = 0; i < 8; i++) {
    if (existsSync(resolve(current, 'registry', 'subsystems'))) {
      return current;
    }
    const parent = dirname(current);
    if (parent === current) break;
    current = parent;
  }
  return process.cwd();
}

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function printUsage(): void {
  console.log(`
ObjectCore CLI (pnpm oc)

Usage:
  pnpm oc providers                               List detected subscription CLIs & plugins
  pnpm oc harness list                            List harnesses persisted in SQLite
  pnpm oc harness init <path> [--name N] [--provider P]
                                                  Inspect project & generate a governed harness
  pnpm oc harness run <id> [--prompt T] [--provider P] [--deterministic]
                                                  Run a harness live with evaluators & signed proof
  pnpm oc runs                                    List recent harness runs & scores
`.trim());
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('--help') || args.includes('-h')) {
    printUsage();
    return;
  }

  const here = dirname(fileURLToPath(import.meta.url));
  const repoRoot = findRepoRoot(here);
  const runtime = await createWorkbenchRuntime(repoRoot);
  const platform = new PlatformEngine(repoRoot, runtime.getGovernanceBridge());
  await platform.init();

  const [cmd, sub, target] = args;

  if (cmd === 'providers') {
    const providers = await platform.refreshProviders();
    console.log('\nRegistered Providers & Plugins:\n');
    for (const p of providers) {
      console.log(
        `  ${p.id.padEnd(24)} ${p.status.padEnd(12)} ${p.auth_mode.padEnd(13)} ${p.kind.padEnd(17)} ${p.version ?? ''}`,
      );
    }
    console.log('');
    return;
  }

  if (cmd === 'harness' && sub === 'list') {
    const harnesses = platform.store.listHarnesses();
    console.log('\nSaved Harnesses:\n');
    for (const h of harnesses) {
      console.log(
        `  ${h.id.padEnd(32)} provider=${h.provider_id.padEnd(20)} evals=${h.evaluators.length} path=${h.target_path}`,
      );
    }
    console.log('');
    return;
  }

  if (cmd === 'harness' && sub === 'init') {
    const rawPath = target && !target.startsWith('--') ? target : repoRoot;
    const resolvedPath = resolve(repoRoot, rawPath);
    const name = getFlag(args, '--name');
    const providerId = getFlag(args, '--provider') ?? 'claude-cli';
    const harness = await createHarnessFromProject(
      {
        targetPath: resolvedPath,
        name,
        providerId,
      },
      runtime.getGovernanceBridge(),
    );
    platform.saveHarness(harness);
    console.log(`\nCreated harness: ${harness.id}`);
    console.log(`  Name:       ${harness.name}`);
    console.log(`  Target:     ${harness.target_path}`);
    console.log(`  Provider:   ${harness.provider_id}`);
    console.log(`  Digest:     ${harness.manifest_digest_hex}`);
    console.log(`  Evaluators: ${harness.evaluators.map((e) => e.name).join(', ')}\n`);
    return;
  }

  if (cmd === 'harness' && sub === 'run') {
    const id = target;
    if (!id) {
      console.error('Error: missing harness ID. Try `pnpm oc harness list`.');
      process.exitCode = 1;
      return;
    }
    const promptOverride = getFlag(args, '--prompt');
    const providerOverride = getFlag(args, '--provider');
    const deterministicOnly = args.includes('--deterministic');

    const unsubscribe = platform.subscribe((eventType, payload) => {
      if (eventType === 'run_log' && payload.entry) {
        const entry = payload.entry as { chunk?: string };
        if (entry.chunk) process.stdout.write(entry.chunk);
      }
    });

    try {
      const { run, completion } = platform.startRun({
        harnessId: id,
        promptOverride,
        providerOverride,
        deterministicOnly,
      });
      console.log(`\n[START] run=${run.id} harness=${run.harness_id} provider=${run.provider_id}\n`);
      const finished = await completion;
      console.log(`\n[RESULT] status=${finished.status} score=${finished.overall_score ?? 0}/100 passed=${String(finished.overall_passed)}`);
      for (const ev of finished.eval_results) {
        console.log(`  - [${ev.passed ? 'PASS' : 'FAIL'}] ${ev.name}: ${ev.summary}`);
      }
      if (finished.proof_receipt) {
        console.log(`  Proof Receipt: ${finished.proof_receipt.receipt_id}`);
        console.log(`  Run Digest:    ${finished.proof_receipt.run_digest_hex}`);
        console.log(`  Eval Digest:   ${finished.proof_receipt.eval_digest_hex}`);
      }
      console.log('');
      if (finished.status !== 'COMPLETED' || !finished.overall_passed) {
        process.exitCode = 1;
      }
    } finally {
      unsubscribe();
    }
    return;
  }

  if (cmd === 'runs') {
    const runs = platform.store.listRuns(25);
    console.log('\nRecent Runs:\n');
    for (const r of runs) {
      console.log(
        `  ${r.id.padEnd(22)} ${r.status.padEnd(11)} score=${String(r.overall_score ?? '-').padEnd(4)} provider=${r.provider_id.padEnd(20)} harness=${r.harness_name}`,
      );
    }
    console.log('');
    return;
  }

  printUsage();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error('[oc] error:', err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
