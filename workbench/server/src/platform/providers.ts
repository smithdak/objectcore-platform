import { execFile, spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { generateText } from 'ai';
import type { AutonomyTier } from '../types.js';
import type { PlatformSqliteStore } from './sqlite.js';
import type {
  GovernanceBridge,
  McpToolSummary,
  ProviderRecord,
  ProviderStatus,
} from './types.js';

const execFileAsync = promisify(execFile);

function spawnCrossPlatform(
  command: string,
  args: string[],
  options: { cwd?: string; windowsHide?: boolean; stdio?: ['pipe', 'pipe', 'pipe'] },
) {
  if (process.platform === 'win32') {
    const escaped = [command, ...args]
      .map((a) => (/\s|"/.test(a) ? `"${a.replace(/"/g, '\\"')}"` : a))
      .join(' ');
    return spawn('cmd.exe', ['/d', '/s', '/c', escaped], {
      ...options,
      shell: false,
    });
  }
  return spawn(command, args, { ...options, shell: false });
}

async function probeCliVersion(
  command: string,
  versionArgs: string[] = ['--version'],
): Promise<{ status: ProviderStatus; version: string | null }> {
  try {
    const result =
      process.platform === 'win32'
        ? await execFileAsync('cmd.exe', ['/d', '/s', '/c', `${command} ${versionArgs.join(' ')}`], {
            timeout: 4500,
            windowsHide: true,
          })
        : await execFileAsync(command, versionArgs, {
            timeout: 4500,
            windowsHide: true,
          });
    const combined = `${result.stdout}\n${result.stderr}`.trim().split(/\r?\n/)[0]?.trim() ?? '';
    return { status: 'READY', version: combined || 'detected' };
  } catch {
    return { status: 'UNAVAILABLE', version: null };
  }
}

export async function probeMcpStdioServer(
  command: string,
  args: string[] = [],
  timeoutMs = 5000,
): Promise<{ ok: boolean; tools: McpToolSummary[]; error?: string }> {
  return new Promise((resolvePromise) => {
    let settled = false;
    let buffer = '';
    const tools: McpToolSummary[] = [];

    const child = spawnCrossPlatform(command, args, {
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    const finish = (ok: boolean, error?: string) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        child.kill();
      } catch {
        // Ignore teardown race
      }
      resolvePromise({ ok, tools, error });
    };

    const timer = setTimeout(() => {
      finish(tools.length > 0, tools.length > 0 ? undefined : `MCP probe timed out after ${timeoutMs}ms`);
    }, timeoutMs);

    let errText = '';
    child.stderr?.on('data', (d: Buffer) => {
      errText += d.toString('utf8');
    });

    child.on('error', (err) => {
      finish(false, err.message);
    });

    child.on('close', (code) => {
      if (!settled) {
        finish(tools.length > 0, errText.trim() || `Exited with code ${String(code)}`);
      }
    });

    const sendFrame = (obj: Record<string, unknown>) => {
      try {
        child.stdin?.write(`${JSON.stringify(obj)}\n`);
      } catch {
        // Ignore closed pipe
      }
    };

    child.stdout?.on('data', (chunk: Buffer) => {
      buffer += chunk.toString('utf8');
      const lines = buffer.split(/\r?\n/);
      buffer = lines.pop() ?? '';

      for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed.startsWith('{')) continue;
        try {
          const msg = JSON.parse(trimmed) as {
            id?: number;
            result?: { tools?: Array<{ name?: string; description?: string }> };
            error?: { message?: string };
          };
          if (msg.error) {
            finish(false, msg.error.message ?? 'MCP JSON-RPC error');
            return;
          }
          if (msg.id === 1 && msg.result) {
            sendFrame({ jsonrpc: '2.0', method: 'notifications/initialized' });
            sendFrame({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
          } else if (msg.id === 2 && msg.result) {
            for (const t of msg.result.tools ?? []) {
              if (t.name) {
                tools.push({ name: t.name, description: t.description });
              }
            }
            finish(true);
            return;
          }
        } catch {
          // Ignore non-JSON lines on stdout
        }
      }
    });

    sendFrame({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'objectcore-studio', version: '1.0.0' },
      },
    });
  });
}

export async function discoverAndSeedProviders(
  store: PlatformSqliteStore,
  bridge: GovernanceBridge,
): Promise<ProviderRecord[]> {
  const now = Date.now();
  const [claudeProbe, codexProbe, geminiProbe, ollamaProbe] = await Promise.all([
    probeCliVersion('claude'),
    probeCliVersion('codex'),
    probeCliVersion('gemini'),
    probeCliVersion('ollama'),
  ]);

  const hasGatewayAuth = Boolean(
    process.env.AI_GATEWAY_API_KEY || process.env.VERCEL_OIDC_TOKEN,
  );
  const hasVercelAuth = Boolean(
    process.env.VERCEL_OIDC_TOKEN || process.env.VERCEL_TOKEN,
  );

  const builtIns: Array<Omit<ProviderRecord, 's14_digest_hex' | 'updated_at'>> = [
    {
      id: 'claude-cli',
      name: 'Claude Code CLI',
      kind: 'subscription-cli',
      description: 'Runs through your local Claude Code subscription with $0 extra API fees.',
      command: 'claude',
      args: ['-p', '--output-format', 'text'],
      model_id: 'claude-subscription',
      auth_mode: 'subscription',
      status: claudeProbe.status,
      version: claudeProbe.version,
      tools: [],
      builtin: true,
    },
    {
      id: 'codex-cli',
      name: 'OpenAI Codex CLI',
      kind: 'subscription-cli',
      description: 'Runs non-interactive Codex tasks via your local ChatGPT/Codex subscription.',
      command: 'codex',
      args: ['exec', '--skip-git-repo-check'],
      model_id: 'codex-subscription',
      auth_mode: 'subscription',
      status: codexProbe.status,
      version: codexProbe.version,
      tools: [],
      builtin: true,
    },
    {
      id: 'gemini-cli',
      name: 'Gemini CLI',
      kind: 'subscription-cli',
      description: 'Google Gemini CLI adapter using your local CLI session or Workspace subscription.',
      command: 'gemini',
      args: [],
      model_id: 'gemini-subscription',
      auth_mode: 'subscription',
      status: geminiProbe.status,
      version: geminiProbe.version,
      tools: [],
      builtin: true,
    },
    {
      id: 'ollama-local',
      name: 'Ollama Local Models',
      kind: 'subscription-cli',
      description: '100% offline local open-weights inference via installed Ollama runtime.',
      command: 'ollama',
      args: ['run', 'llama3.2'],
      model_id: 'llama3.2',
      auth_mode: 'local',
      status: ollamaProbe.status,
      version: ollamaProbe.version,
      tools: [],
      builtin: true,
    },
    {
      id: 'deterministic-runner',
      name: 'Deterministic Runner (No LLM)',
      kind: 'custom-cli',
      description: 'Executes deterministic command checks, git scope guards, and regex assertions only.',
      command: null,
      args: [],
      model_id: null,
      auth_mode: 'none',
      status: 'READY',
      version: 'builtin-1.0',
      tools: [],
      builtin: true,
    },
    {
      id: 'vercel-ai-gateway',
      name: 'Vercel AI SDK Gateway',
      kind: 'vercel-ai-sdk',
      description: 'Routes "provider/model" strings via Vercel AI SDK 7 Gateway (uses AI_GATEWAY_API_KEY or Vercel OIDC).',
      command: null,
      args: [],
      model_id: 'anthropic/claude-sonnet-4.5',
      auth_mode: 'byok',
      status: hasGatewayAuth ? 'READY' : 'STANDBY',
      version: 'ai@7',
      tools: [],
      builtin: true,
    },
    {
      id: 'vercel-sandbox',
      name: 'Vercel Sandbox',
      kind: 'builtin-plugin',
      description: 'Isolated Firecracker MicroVM execution target via @vercel/sandbox for untrusted project harnesses.',
      command: null,
      args: [],
      model_id: null,
      auth_mode: 'byok',
      status: hasVercelAuth ? 'READY' : 'STANDBY',
      version: '@vercel/sandbox@4',
      tools: [],
      builtin: true,
    },
    {
      id: 'vercel-workflow',
      name: 'Vercel Workflow 5',
      kind: 'builtin-plugin',
      description: 'Durable pause/resume harness steps via Vercel Workflow 5 for long-running approval gates.',
      command: null,
      args: [],
      model_id: null,
      auth_mode: 'byok',
      status: hasVercelAuth ? 'READY' : 'STANDBY',
      version: 'workflow@5',
      tools: [],
      builtin: true,
    },
    {
      id: 'oc-plugin-web-ai',
      name: 'Web + AI Dual-Surface Compiler',
      kind: 'builtin-plugin',
      description: 'Compiles single-source hypergraph routes to verified HTML + MCP/A2A/OCAP feeds.',
      command: null,
      args: [],
      model_id: null,
      auth_mode: 'none',
      status: 'READY',
      version: '1.0.0',
      tools: [],
      builtin: true,
    },
    {
      id: 'oc-plugin-cms-migration',
      name: 'Legacy CMS Migration Adapters',
      kind: 'builtin-plugin',
      description: 'Read-only Sitecore, Umbraco, Optimizely & Generic Web adapters with <1s rollback.',
      command: null,
      args: [],
      model_id: null,
      auth_mode: 'none',
      status: 'READY',
      version: '1.0.0',
      tools: [],
      builtin: true,
    },
    {
      id: 'oc-plugin-ai-teams',
      name: 'Autonomous AI Divisions',
      kind: 'builtin-plugin',
      description: 'Engineering, Growth, Delivery, and bounded Self-Improvement runtime plugins.',
      command: null,
      args: [],
      model_id: null,
      auth_mode: 'none',
      status: 'READY',
      version: '1.0.0',
      tools: [],
      builtin: true,
    },
  ];

  for (const item of builtIns) {
    const digest = bridge.digestCanonical(
      { id: item.id, kind: item.kind, version: item.version, model_id: item.model_id },
      'ir-bundle',
    );
    store.upsertProvider({
      ...item,
      s14_digest_hex: digest,
      updated_at: now,
    });
  }

  return store.listProviders();
}

export interface ExecuteProviderResult {
  outputText: string;
  stderrText: string;
  exitCode: number | null;
  durationMs: number;
}

function spawnStreamingCli(params: {
  command: string;
  args: string[];
  cwd: string;
  stdinText: string;
  abortSignal: AbortSignal;
  timeoutMs: number;
  onLog: (stream: 'stdout' | 'stderr' | 'system', chunk: string) => void;
}): Promise<ExecuteProviderResult> {
  const startedAt = Date.now();
  return new Promise((resolvePromise, rejectPromise) => {
    if (params.abortSignal.aborted) {
      rejectPromise(new Error('Run aborted before process launch'));
      return;
    }

    const child = spawnCrossPlatform(params.command, params.args, {
      cwd: params.cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
    });

    let stdoutText = '';
    let stderrText = '';
    let settled = false;

    const cleanup = () => {
      clearTimeout(timer);
      params.abortSignal.removeEventListener('abort', onAbort);
    };

    const onAbort = () => {
      params.onLog('system', '\n[KILL SWITCH / ABORT] Terminating active subprocess...\n');
      try {
        child.kill();
      } catch {
        // Ignore
      }
      if (!settled) {
        settled = true;
        cleanup();
        resolvePromise({
          outputText: stdoutText,
          stderrText: `${stderrText}\nProcess terminated by operator kill switch / abort.`,
          exitCode: 130,
          durationMs: Date.now() - startedAt,
        });
      }
    };

    params.abortSignal.addEventListener('abort', onAbort, { once: true });

    const timer = setTimeout(() => {
      params.onLog('system', `\n[TIMEOUT] Process exceeded ${params.timeoutMs}ms limit.\n`);
      try {
        child.kill();
      } catch {
        // Ignore
      }
    }, params.timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stdoutText += text;
      params.onLog('stdout', text);
    });

    child.stderr?.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stderrText += text;
      params.onLog('stderr', text);
    });

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      rejectPromise(err);
    });

    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolvePromise({
        outputText: stdoutText.trim(),
        stderrText: stderrText.trim(),
        exitCode: code,
        durationMs: Date.now() - startedAt,
      });
    });

    if (child.stdin) {
      child.stdin.write(params.stdinText);
      child.stdin.end();
    }
  });
}

export async function executeProvider(params: {
  provider: ProviderRecord;
  prompt: string;
  targetPath: string;
  autonomyTier: AutonomyTier;
  abortSignal: AbortSignal;
  timeoutMs?: number;
  onLog: (stream: 'stdout' | 'stderr' | 'system', chunk: string) => void;
}): Promise<ExecuteProviderResult> {
  const { provider, prompt, targetPath, autonomyTier, abortSignal, onLog } = params;
  const timeoutMs = params.timeoutMs ?? 120_000;
  const startedAt = Date.now();

  if (autonomyTier === 'A0') {
    throw new Error('[E_CTRL_AUTONOMY_CLAMPED_A0] Autonomy is clamped to A0 (Kill Switch). Execution blocked.');
  }

  if (provider.id === 'deterministic-runner') {
    const summary = `Deterministic mode: skipped LLM execution at ${targetPath} (autonomy=${autonomyTier}). Running deterministic evaluators.`;
    onLog('system', `${summary}\n`);
    return {
      outputText: summary,
      stderrText: '',
      exitCode: 0,
      durationMs: Date.now() - startedAt,
    };
  }

  if (provider.kind === 'vercel-ai-sdk') {
    const modelId = provider.model_id || 'anthropic/claude-sonnet-4.5';
    onLog('system', `[Vercel AI SDK Gateway] Invoking ${modelId}...\n`);
    const result = await generateText({
      model: modelId,
      prompt: `Working directory context: ${targetPath}\nAutonomy tier: ${autonomyTier}\n\n${prompt}`,
      abortSignal,
    });
    onLog('stdout', `${result.text}\n`);
    return {
      outputText: result.text,
      stderrText: '',
      exitCode: 0,
      durationMs: Date.now() - startedAt,
    };
  }

  if (provider.id === 'claude-cli') {
    const permissionMode = autonomyTier === 'A3' || autonomyTier === 'A4' ? 'acceptEdits' : 'plan';
    onLog('system', `[Claude Code Subscription CLI] permission-mode=${permissionMode} cwd=${targetPath}\n`);
    return spawnStreamingCli({
      command: provider.command || 'claude',
      args: ['-p', '--output-format', 'text', '--permission-mode', permissionMode],
      cwd: targetPath,
      stdinText: prompt,
      abortSignal,
      timeoutMs,
      onLog,
    });
  }

  if (provider.id === 'codex-cli') {
    const sandboxMode = autonomyTier === 'A3' || autonomyTier === 'A4' ? 'workspace-write' : 'read-only';
    const tempDir = mkdtempSync(join(tmpdir(), 'oc-codex-'));
    const outFile = join(tempDir, 'last-message.txt');
    onLog('system', `[Codex Subscription CLI] sandbox=${sandboxMode} cwd=${targetPath}\n`);
    try {
      const res = await spawnStreamingCli({
        command: provider.command || 'codex',
        args: ['exec', '--skip-git-repo-check', '-C', targetPath, '-s', sandboxMode, '-o', outFile, '-'],
        cwd: targetPath,
        stdinText: prompt,
        abortSignal,
        timeoutMs,
        onLog,
      });
      try {
        const finalMsg = readFileSync(outFile, 'utf8').trim();
        if (finalMsg) {
          return { ...res, outputText: finalMsg };
        }
      } catch {
        // Fallback to captured stdout
      }
      return res;
    } finally {
      try {
        rmSync(tempDir, { recursive: true, force: true });
      } catch {
        // Ignore cleanup errors
      }
    }
  }

  if (provider.id === 'gemini-cli') {
    onLog('system', `[Gemini CLI] cwd=${targetPath}\n`);
    return spawnStreamingCli({
      command: provider.command || 'gemini',
      args: provider.args,
      cwd: targetPath,
      stdinText: prompt,
      abortSignal,
      timeoutMs,
      onLog,
    });
  }

  if (provider.id === 'ollama-local') {
    const model = provider.model_id || 'llama3.2';
    onLog('system', `[Ollama Local] model=${model} cwd=${targetPath}\n`);
    return spawnStreamingCli({
      command: provider.command || 'ollama',
      args: ['run', model],
      cwd: targetPath,
      stdinText: prompt,
      abortSignal,
      timeoutMs,
      onLog,
    });
  }

  if (provider.kind === 'custom-cli' && provider.command) {
    onLog('system', `[Custom CLI] ${provider.command} ${provider.args.join(' ')}\n`);
    return spawnStreamingCli({
      command: provider.command,
      args: provider.args,
      cwd: targetPath,
      stdinText: prompt,
      abortSignal,
      timeoutMs,
      onLog,
    });
  }

  throw new Error(`Provider "${provider.id}" (${provider.kind}) cannot execute prompts directly.`);
}
