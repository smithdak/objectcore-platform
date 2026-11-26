import { execFile } from 'node:child_process';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { promisify } from 'node:util';
import type { AutonomyTier } from '../types.js';
import type {
  EvaluatorSpec,
  GovernanceBridge,
  HarnessRecord,
  RepoInspectionProfile,
} from './types.js';

const execFileAsync = promisify(execFile);

const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'dist-server', '.turbo', '.objectcore', 'coverage']);

function countSampleFiles(dir: string, limit = 350): number {
  let count = 0;
  const stack: string[] = [dir];
  while (stack.length > 0 && count < limit) {
    const curr = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(curr, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      if (entry.isDirectory()) {
        stack.push(join(curr, entry.name));
      } else {
        count++;
        if (count >= limit) break;
      }
    }
  }
  return count;
}

export async function inspectTargetProject(rawPath: string): Promise<RepoInspectionProfile> {
  const targetPath = resolve(rawPath);
  if (!existsSync(targetPath) || !statSync(targetPath).isDirectory()) {
    throw new Error(`Target directory does not exist: ${targetPath}`);
  }

  let name = basename(targetPath);
  let scripts: Record<string, string> = {};
  let packageManager: RepoInspectionProfile['package_manager'] = 'generic';
  const stacks: string[] = [];

  const pkgJsonPath = join(targetPath, 'package.json');
  if (existsSync(pkgJsonPath)) {
    try {
      const pkg = JSON.parse(readFileSync(pkgJsonPath, 'utf8')) as {
        name?: string;
        scripts?: Record<string, string>;
      };
      if (pkg.name) name = pkg.name;
      if (pkg.scripts && typeof pkg.scripts === 'object') {
        scripts = pkg.scripts;
      }
    } catch {
      // Ignore malformed package.json
    }
    if (existsSync(join(targetPath, 'pnpm-lock.yaml')) || existsSync(join(targetPath, 'pnpm-workspace.yaml'))) {
      packageManager = 'pnpm';
    } else if (existsSync(join(targetPath, 'yarn.lock'))) {
      packageManager = 'yarn';
    } else {
      packageManager = 'npm';
    }
    stacks.push('Node/TypeScript');
  }

  if (existsSync(join(targetPath, 'pyproject.toml')) || existsSync(join(targetPath, 'requirements.txt'))) {
    if (packageManager === 'generic') packageManager = 'python';
    stacks.push('Python');
  }
  if (existsSync(join(targetPath, 'Cargo.toml'))) {
    if (packageManager === 'generic') packageManager = 'rust';
    stacks.push('Rust');
  }
  if (existsSync(join(targetPath, 'go.mod'))) {
    if (packageManager === 'generic') packageManager = 'go';
    stacks.push('Go');
  }

  let isGitRepo = false;
  let gitBranch: string | null = null;
  let gitDirtyCount = 0;
  try {
    const branchOut = await execFileAsync('git', ['rev-parse', '--abbrev-ref', 'HEAD'], {
      cwd: targetPath,
      timeout: 3000,
      windowsHide: true,
    });
    isGitRepo = true;
    gitBranch = branchOut.stdout.trim() || null;

    const statusOut = await execFileAsync('git', ['status', '--porcelain'], {
      cwd: targetPath,
      timeout: 3000,
      windowsHide: true,
    });
    gitDirtyCount = statusOut.stdout
      .split(/\r?\n/)
      .filter((line) => line.trim().length > 0).length;
  } catch {
    isGitRepo = false;
  }

  return {
    target_path: targetPath,
    exists: true,
    name,
    package_manager: packageManager,
    scripts,
    detected_stacks: stacks.length > 0 ? stacks : ['General Project'],
    file_count_sample: countSampleFiles(targetPath),
    is_git_repo: isGitRepo,
    git_branch: gitBranch,
    git_dirty_count: gitDirtyCount,
  };
}

export function buildDefaultEvaluators(profile: RepoInspectionProfile): EvaluatorSpec[] {
  const evaluators: EvaluatorSpec[] = [];
  const runner =
    profile.package_manager === 'pnpm'
      ? 'pnpm'
      : profile.package_manager === 'yarn'
        ? 'yarn'
        : 'npm run';

  const preferredScripts = ['verify-spec', 'verify-boundaries', 'typecheck', 'test', 'lint'];
  for (const scriptName of preferredScripts) {
    if (profile.scripts[scriptName] && evaluators.length < 3) {
      evaluators.push({
        id: `eval-cmd-${scriptName}`,
        name: `${profile.package_manager === 'generic' ? 'npm' : profile.package_manager} ${scriptName}`,
        kind: 'command_check',
        command: `${runner} ${scriptName}`,
        timeout_ms: 90_000,
      });
    }
  }

  if (evaluators.length === 0 && profile.package_manager === 'python') {
    evaluators.push({
      id: 'eval-pytest',
      name: 'Python syntax check',
      kind: 'command_check',
      command: 'python -m compileall -q .',
      timeout_ms: 60_000,
    });
  }

  if (profile.is_git_repo) {
    evaluators.push({
      id: 'eval-scope-guard',
      name: 'Protected Paths Scope Guard',
      kind: 'file_scope_guard',
      forbidden_prefixes: ['.git/', '.github/workflows/', 'registry/subsystems/S01-'],
    });
  }

  evaluators.push({
    id: 'eval-output-sanity',
    name: 'Output Presence Assertion',
    kind: 'regex_assert',
    must_match: ['.{10,}'],
    must_not_match: ['FATAL ERROR', 'UNHANDLED EXCEPTION'],
  });

  return evaluators;
}

export async function createHarnessFromProject(
  params: {
    id?: string;
    name?: string;
    description?: string;
    targetPath: string;
    providerId: string;
    mcpPluginIds?: string[];
    autonomyRequired?: AutonomyTier;
    promptTemplate?: string;
    evaluators?: EvaluatorSpec[];
  },
  bridge: GovernanceBridge,
): Promise<HarnessRecord> {
  const profile = await inspectTargetProject(params.targetPath);
  const now = Date.now();
  const id =
    params.id?.trim() ||
    `harness-${profile.name.replace(/[^a-zA-Z0-9_-]+/g, '-').toLowerCase()}-${String(now).slice(-5)}`;
  const evaluators =
    params.evaluators && params.evaluators.length > 0
      ? params.evaluators
      : buildDefaultEvaluators(profile);

  const harnessBase = {
    id,
    name: params.name?.trim() || `${profile.name} Harness`,
    description:
      params.description?.trim() ||
      `Governed evaluation harness for ${profile.name} (${profile.detected_stacks.join(', ')})`,
    target_path: profile.target_path,
    provider_id: params.providerId,
    mcp_plugin_ids: params.mcpPluginIds ?? [],
    autonomy_required: params.autonomyRequired ?? ('A2' as AutonomyTier),
    prompt_template:
      params.promptTemplate?.trim() ||
      'Inspect this repository cleanly, report architectural findings or requested changes concisely, and do not modify locked files.',
    evaluators,
  };

  const manifest_digest_hex = bridge.digestCanonical(harnessBase, 'ir-bundle');

  return {
    ...harnessBase,
    manifest_digest_hex,
    repo_profile: profile,
    created_at: now,
    updated_at: now,
  };
}

export function exportPortableHarness(harness: HarnessRecord) {
  return {
    schema: 'objectcore.harness/v1',
    harness_id: harness.id,
    name: harness.name,
    description: harness.description,
    target_path: harness.target_path,
    provider_id: harness.provider_id,
    mcp_plugin_ids: harness.mcp_plugin_ids,
    autonomy_required: harness.autonomy_required,
    prompt_template: harness.prompt_template,
    evaluators: harness.evaluators,
    manifest_digest_hex: harness.manifest_digest_hex,
    cli_usage: `pnpm oc harness run ${harness.id}`,
  };
}
