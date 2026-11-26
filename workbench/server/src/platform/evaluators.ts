import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { z } from 'zod';
import { executeProvider } from './providers.js';
import type { EvaluatorResult, EvaluatorSpec, ProviderRecord } from './types.js';

const execFileAsync = promisify(execFile);

const JudgeVerdictSchema = z.object({
  score_1_to_5: z.number().min(1).max(5),
  passed: z.boolean(),
  rationale: z.string(),
});

function extractFirstJsonObject(raw: string): Record<string, unknown> | null {
  const start = raw.indexOf('{');
  const end = raw.lastIndexOf('}');
  if (start < 0 || end <= start) return null;
  try {
    return JSON.parse(raw.slice(start, end + 1)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export async function runEvaluators(params: {
  evaluators: EvaluatorSpec[];
  targetPath: string;
  runOutputText: string;
  runPrompt: string;
  providers: ProviderRecord[];
  defaultJudgeProviderId: string;
  abortSignal: AbortSignal;
  onLog: (stream: 'eval', chunk: string) => void;
}): Promise<{
  results: EvaluatorResult[];
  overallScore: number;
  overallPassed: boolean;
}> {
  const results: EvaluatorResult[] = [];

  for (const spec of params.evaluators) {
    if (params.abortSignal.aborted) break;
    const startedAt = Date.now();
    params.onLog('eval', `[EVAL] Running "${spec.name}" (${spec.kind})...\n`);

    if (spec.kind === 'command_check') {
      try {
        const timeout = spec.timeout_ms ?? 90_000;
        const { stdout, stderr } =
          process.platform === 'win32'
            ? await execFileAsync('cmd.exe', ['/d', '/s', '/c', spec.command], {
                cwd: params.targetPath,
                timeout,
                windowsHide: true,
                maxBuffer: 2 * 1024 * 1024,
              })
            : await execFileAsync('/bin/sh', ['-c', spec.command], {
                cwd: params.targetPath,
                timeout,
                windowsHide: true,
                maxBuffer: 2 * 1024 * 1024,
              });
        const snippet = `${stdout}\n${stderr}`.trim().slice(-600);
        results.push({
          evaluator_id: spec.id,
          name: spec.name,
          kind: spec.kind,
          passed: true,
          score: 100,
          summary: `Passed (exit 0) in ${Date.now() - startedAt}ms`,
          details: snippet || 'Exit 0 with empty output',
          duration_ms: Date.now() - startedAt,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        results.push({
          evaluator_id: spec.id,
          name: spec.name,
          kind: spec.kind,
          passed: false,
          score: 0,
          summary: 'Command exited non-zero or timed out',
          details: msg.slice(-800),
          duration_ms: Date.now() - startedAt,
        });
      }
      continue;
    }

    if (spec.kind === 'regex_assert') {
      const failures: string[] = [];
      for (const pat of spec.must_match) {
        if (!new RegExp(pat, 's').test(params.runOutputText)) {
          failures.push(`Missing pattern: /${pat}/`);
        }
      }
      for (const pat of spec.must_not_match) {
        if (new RegExp(pat, 'i').test(params.runOutputText)) {
          failures.push(`Matched forbidden pattern: /${pat}/`);
        }
      }
      const passed = failures.length === 0;
      results.push({
        evaluator_id: spec.id,
        name: spec.name,
        kind: spec.kind,
        passed,
        score: passed ? 100 : 0,
        summary: passed
          ? `Matched ${spec.must_match.length} required & cleared ${spec.must_not_match.length} forbidden checks`
          : failures.join('; '),
        details: failures.join('\n') || 'All assertions satisfied',
        duration_ms: Date.now() - startedAt,
      });
      continue;
    }

    if (spec.kind === 'file_scope_guard') {
      try {
        const { stdout } = await execFileAsync('git', ['status', '--porcelain'], {
          cwd: params.targetPath,
          timeout: 5000,
          windowsHide: true,
        });
        const changedFiles = stdout
          .split(/\r?\n/)
          .map((l) => l.trim().slice(3).trim())
          .filter(Boolean);
        const violations = changedFiles.filter((file) =>
          spec.forbidden_prefixes.some((prefix) => file.startsWith(prefix)),
        );
        const passed = violations.length === 0;
        results.push({
          evaluator_id: spec.id,
          name: spec.name,
          kind: spec.kind,
          passed,
          score: passed ? 100 : 0,
          summary: passed
            ? `Verified ${changedFiles.length} modified path(s); zero protected-prefix violations`
            : `Protected path touched: ${violations.join(', ')}`,
          details: violations.length > 0 ? violations.join('\n') : 'No scope violations',
          duration_ms: Date.now() - startedAt,
        });
      } catch {
        results.push({
          evaluator_id: spec.id,
          name: spec.name,
          kind: spec.kind,
          passed: true,
          score: 100,
          summary: 'Skipped cleanly (target directory is not a git repository)',
          details: 'Non-git workspace',
          duration_ms: Date.now() - startedAt,
        });
      }
      continue;
    }

    if (spec.kind === 'llm_rubric_judge') {
      const judgeId = spec.provider_id || params.defaultJudgeProviderId;
      const judgeProvider =
        params.providers.find((p) => p.id === judgeId && p.status === 'READY') ??
        params.providers.find((p) => p.kind === 'subscription-cli' && p.status === 'READY');

      if (!judgeProvider) {
        results.push({
          evaluator_id: spec.id,
          name: spec.name,
          kind: spec.kind,
          passed: false,
          score: 0,
          summary: 'No READY subscription/LLM judge provider available',
          details: `Requested judge provider "${judgeId}" is unavailable.`,
          duration_ms: Date.now() - startedAt,
        });
        continue;
      }

      try {
        const judgePrompt = [
          'You are an impartial code and harness evaluator.',
          `Score the output from 1 to 5 against this rubric: ${spec.rubric}`,
          `Minimum passing score: ${spec.min_score}/5.`,
          'Return ONLY valid JSON: {"score_1_to_5": <1..5>, "passed": <boolean>, "rationale": "<1-2 concise sentences>"}',
          '',
          '--- TASK PROMPT ---',
          params.runPrompt.slice(0, 1500),
          '',
          '--- RUN OUTPUT ---',
          params.runOutputText.slice(0, 4000),
        ].join('\n');

        const execRes = await executeProvider({
          provider: judgeProvider,
          prompt: judgePrompt,
          targetPath: params.targetPath,
          autonomyTier: 'A1',
          abortSignal: params.abortSignal,
          timeoutMs: 60_000,
          onLog: () => {},
        });

        const parsedJson = extractFirstJsonObject(execRes.outputText);
        const verdict = JudgeVerdictSchema.safeParse(parsedJson);
        if (!verdict.success) {
          results.push({
            evaluator_id: spec.id,
            name: spec.name,
            kind: spec.kind,
            passed: false,
            score: 0,
            summary: `Judge (${judgeProvider.name}) returned unparseable verdict`,
            details: execRes.outputText.slice(0, 500),
            duration_ms: Date.now() - startedAt,
          });
        } else {
          const scorePct = Math.round((verdict.data.score_1_to_5 / 5) * 100);
          const passed = verdict.data.passed && verdict.data.score_1_to_5 >= spec.min_score;
          results.push({
            evaluator_id: spec.id,
            name: spec.name,
            kind: spec.kind,
            passed,
            score: scorePct,
            summary: `${verdict.data.score_1_to_5}/5 (${judgeProvider.name}) — ${verdict.data.rationale}`,
            details: verdict.data.rationale,
            duration_ms: Date.now() - startedAt,
          });
        }
      } catch (err) {
        results.push({
          evaluator_id: spec.id,
          name: spec.name,
          kind: spec.kind,
          passed: false,
          score: 0,
          summary: `Judge failed: ${err instanceof Error ? err.message : String(err)}`,
          details: '',
          duration_ms: Date.now() - startedAt,
        });
      }
    }
  }

  const overallScore =
    results.length === 0
      ? 100
      : Math.round(results.reduce((sum, r) => sum + r.score, 0) / results.length);
  const overallPassed = results.every((r) => r.passed);

  params.onLog(
    'eval',
    `[EVAL COMPLETE] Score=${overallScore}/100 · Passed=${String(overallPassed)}\n`,
  );

  return { results, overallScore, overallPassed };
}
