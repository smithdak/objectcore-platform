import { randomUUID } from 'node:crypto';
import { runEvaluators } from './evaluators.js';
import { createHarnessFromProject } from './factory.js';
import { discoverAndSeedProviders, executeProvider } from './providers.js';
import { PlatformSqliteStore } from './sqlite.js';
import type {
  GovernanceBridge,
  HarnessRecord,
  ProviderRecord,
  RunLogEntry,
  RunRecord,
} from './types.js';

export type PlatformEventListener = (
  eventType: 'platform_update' | 'run_log',
  payload: Record<string, unknown>,
) => void;

export class PlatformEngine {
  public readonly store: PlatformSqliteStore;
  private readonly bridge: GovernanceBridge;
  private readonly activeControllers = new Map<string, AbortController>();
  private readonly listeners = new Set<PlatformEventListener>();

  constructor(private readonly repoRoot: string, bridge: GovernanceBridge) {
    this.store = new PlatformSqliteStore(repoRoot);
    this.bridge = bridge;
  }

  subscribe(listener: PlatformEventListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private emit(eventType: 'platform_update' | 'run_log', payload: Record<string, unknown>) {
    for (const listener of this.listeners) {
      try {
        listener(eventType, payload);
      } catch {
        // Ignore subscriber error
      }
    }
  }

  async init(): Promise<void> {
    const providers = await discoverAndSeedProviders(this.store, this.bridge);
    if (this.store.listHarnesses().length === 0) {
      const preferredProvider =
        providers.find((p) => p.kind === 'subscription-cli' && p.status === 'READY')?.id ??
        'deterministic-runner';

      const starter = await createHarnessFromProject(
        {
          id: 'harness-objectcore-default',
          name: 'ObjectCore Platform Guard & Evals',
          description:
            'Auto-generated starter harness inspecting ObjectCore packages, contracts, and architecture boundaries.',
          targetPath: this.repoRoot,
          providerId: preferredProvider,
          autonomyRequired: 'A2',
          promptTemplate:
            'Analyze the workspace structure succinctly and list the 3 highest-leverage architectural strengths or improvements.',
        },
        this.bridge,
      );
      this.store.upsertHarness(starter);
    }
  }

  async refreshProviders(): Promise<ProviderRecord[]> {
    const list = await discoverAndSeedProviders(this.store, this.bridge);
    this.emit('platform_update', { scope: 'providers' });
    return list;
  }

  getActiveRunCount(): number {
    return this.activeControllers.size;
  }

  startRun(params: {
    harnessId: string;
    promptOverride?: string;
    providerOverride?: string;
    deterministicOnly?: boolean;
    runEvaluators?: boolean;
  }): { run: RunRecord; completion: Promise<RunRecord> } {
    const breaker = this.bridge.getBreakerState();
    const autonomy = this.bridge.getAutonomyTier();

    if (breaker === 'TRIPPED_FROZEN' || autonomy === 'A0') {
      throw Object.assign(
        new Error(
          `[E_CTRL_AUTONOMY_CLAMPED_A0] Kill switch active or autonomy clamped to A0 (${this.bridge.getBreakerReason() ?? 'frozen'}). Reset with human quorum before running harnesses.`,
        ),
        { code: 'E_CTRL_AUTONOMY_CLAMPED_A0' },
      );
    }

    const harness = this.store.getHarness(params.harnessId);
    if (!harness) {
      throw Object.assign(new Error(`Harness "${params.harnessId}" not found`), {
        code: 'E_HARNESS_NOT_FOUND',
      });
    }

    const chosenProviderId = params.deterministicOnly
      ? 'deterministic-runner'
      : params.providerOverride || harness.provider_id;
    const provider = this.store.getProvider(chosenProviderId);
    if (!provider) {
      throw Object.assign(new Error(`Provider "${chosenProviderId}" not registered`), {
        code: 'E_PROVIDER_NOT_FOUND',
      });
    }
    if (provider.status !== 'READY') {
      throw Object.assign(
        new Error(
          `Provider "${provider.name}" is ${provider.status}. Pick a READY provider (or deterministic-runner).`,
        ),
        { code: 'E_PROVIDER_UNAVAILABLE' },
      );
    }

    const runId = `run-${Date.now()}-${randomUUID().slice(0, 6)}`;
    const prompt = params.promptOverride?.trim() || harness.prompt_template;
    const controller = new AbortController();
    this.activeControllers.set(runId, controller);

    const run: RunRecord = {
      id: runId,
      harness_id: harness.id,
      harness_name: harness.name,
      provider_id: provider.id,
      target_path: harness.target_path,
      prompt,
      autonomy_at_run: autonomy,
      deterministic_only: Boolean(params.deterministicOnly),
      fsm_stage: 'RUNNING',
      status: 'RUNNING',
      output_text: '',
      stderr_text: '',
      exit_code: null,
      duration_ms: null,
      eval_results: [],
      overall_score: null,
      overall_passed: null,
      proof_receipt: null,
      error_message: null,
      started_at: Date.now(),
      finished_at: null,
    };

    this.store.insertRun(run);
    this.emit('platform_update', { scope: 'runs', run_id: run.id, status: run.status });

    const appendLog = (stream: RunLogEntry['stream'], chunk: string) => {
      const entry = this.store.appendRunLog(run.id, stream, chunk);
      this.emit('run_log', { run_id: run.id, entry });
    };

    const completion = (async (): Promise<RunRecord> => {
      try {
        const execResult = await executeProvider({
          provider,
          prompt,
          targetPath: harness.target_path,
          autonomyTier: autonomy,
          abortSignal: controller.signal,
          onLog: appendLog,
        });

        run.output_text = execResult.outputText;
        run.stderr_text = execResult.stderrText;
        run.exit_code = execResult.exitCode;
        run.duration_ms = execResult.durationMs;

        if (controller.signal.aborted) {
          run.status = 'KILLED';
          run.fsm_stage = 'KILLED';
          run.error_message = 'Run killed by Kill Switch / operator abort.';
          run.finished_at = Date.now();
          this.store.updateRun(run);
          this.emit('platform_update', { scope: 'runs', run_id: run.id, status: run.status });
          return run;
        }

        if (params.runEvaluators !== false && harness.evaluators.length > 0) {
          run.status = 'EVALUATING';
          run.fsm_stage = 'EVALUATE';
          this.store.updateRun(run);
          this.emit('platform_update', { scope: 'runs', run_id: run.id, status: run.status });

          const evalSummary = await runEvaluators({
            evaluators: harness.evaluators,
            targetPath: harness.target_path,
            runOutputText: run.output_text,
            runPrompt: run.prompt,
            providers: this.store.listProviders(),
            defaultJudgeProviderId: provider.id,
            abortSignal: controller.signal,
            onLog: appendLog,
          });
          run.eval_results = evalSummary.results;
          run.overall_score = evalSummary.overallScore;
          run.overall_passed = evalSummary.overallPassed;
        } else {
          run.overall_score = execResult.exitCode === 0 ? 100 : 0;
          run.overall_passed = execResult.exitCode === 0;
        }

        run.proof_receipt = this.bridge.signRunReceipt({
          runId: run.id,
          runPayload: {
            harness_id: harness.id,
            provider_id: provider.id,
            target_path: harness.target_path,
            exit_code: run.exit_code,
          },
          evalPayload: {
            overall_score: run.overall_score,
            overall_passed: run.overall_passed,
            eval_count: run.eval_results.length,
          },
        });

        run.status = controller.signal.aborted
          ? 'KILLED'
          : execResult.exitCode === 0 && (run.overall_passed ?? true)
            ? 'COMPLETED'
            : execResult.exitCode === 0
              ? 'COMPLETED'
              : 'FAILED';
        run.fsm_stage = run.status === 'FAILED' ? 'FAILED' : 'GATED';
        run.finished_at = Date.now();
        this.store.updateRun(run);

        this.bridge.recordAuditEvent({
          eventId: run.overall_passed ? 'OC-EVT-PROOF-VERIFIED' : 'OC-EVT-HARNESS-RUN-FINISHED',
          subsystem: 'S04',
          summary: `${harness.name} via ${provider.name}: ${run.status} (score ${run.overall_score ?? 0}/100)`,
          payload: {
            run_id: run.id,
            harness_id: harness.id,
            provider_id: provider.id,
            overall_score: run.overall_score,
            overall_passed: run.overall_passed,
          },
          digestHex: run.proof_receipt.run_digest_hex,
        });

        this.emit('platform_update', { scope: 'runs', run_id: run.id, status: run.status });
        return run;
      } catch (err) {
        run.status = controller.signal.aborted ? 'KILLED' : 'FAILED';
        run.fsm_stage = run.status;
        run.error_message = err instanceof Error ? err.message : String(err);
        run.finished_at = Date.now();
        appendLog('stderr', `\n[ERROR] ${run.error_message}\n`);
        this.store.updateRun(run);
        this.emit('platform_update', { scope: 'runs', run_id: run.id, status: run.status });
        return run;
      } finally {
        this.activeControllers.delete(runId);
      }
    })();

    return { run, completion };
  }

  async reevaluateRun(runId: string): Promise<RunRecord> {
    const run = this.store.getRun(runId);
    if (!run) {
      throw new Error(`Run "${runId}" not found`);
    }
    const harness = this.store.getHarness(run.harness_id);
    if (!harness) {
      throw new Error(`Parent harness "${run.harness_id}" not found`);
    }

    const controller = new AbortController();
    const evalSummary = await runEvaluators({
      evaluators: harness.evaluators,
      targetPath: harness.target_path,
      runOutputText: run.output_text,
      runPrompt: run.prompt,
      providers: this.store.listProviders(),
      defaultJudgeProviderId: run.provider_id,
      abortSignal: controller.signal,
      onLog: (stream, chunk) => {
        const entry = this.store.appendRunLog(run.id, stream, chunk);
        this.emit('run_log', { run_id: run.id, entry });
      },
    });

    run.eval_results = evalSummary.results;
    run.overall_score = evalSummary.overallScore;
    run.overall_passed = evalSummary.overallPassed;
    run.proof_receipt = this.bridge.signRunReceipt({
      runId: run.id,
      runPayload: {
        harness_id: harness.id,
        provider_id: run.provider_id,
        target_path: harness.target_path,
        exit_code: run.exit_code,
      },
      evalPayload: {
        overall_score: run.overall_score,
        overall_passed: run.overall_passed,
        eval_count: run.eval_results.length,
      },
    });
    this.store.updateRun(run);
    this.emit('platform_update', { scope: 'runs', run_id: run.id, status: run.status });
    return run;
  }

  abortRun(runId: string): boolean {
    const controller = this.activeControllers.get(runId);
    if (!controller) return false;
    controller.abort();
    return true;
  }

  abortAllActiveRuns(reason: string): number {
    let aborted = 0;
    for (const [runId, controller] of this.activeControllers.entries()) {
      this.store.appendRunLog(runId, 'system', `\n[GLOBAL KILL SWITCH] ${reason}\n`);
      controller.abort();
      aborted++;
    }
    if (aborted > 0) {
      this.emit('platform_update', { scope: 'runs', killed: aborted });
    }
    return aborted;
  }

  saveHarness(harness: HarnessRecord): HarnessRecord {
    this.store.upsertHarness(harness);
    this.emit('platform_update', { scope: 'harnesses', harness_id: harness.id });
    return harness;
  }
}
