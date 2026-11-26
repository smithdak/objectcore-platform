import { mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type { AutonomyTier } from '../types.js';
import type {
  EvaluatorResult,
  EvaluatorSpec,
  HarnessRecord,
  McpToolSummary,
  ProviderRecord,
  RepoInspectionProfile,
  RunLogEntry,
  RunProofReceipt,
  RunRecord,
  RunStatus,
} from './types.js';

function safeJsonParse<T>(raw: string | null | undefined, fallback: T): T {
  if (!raw) return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export class PlatformSqliteStore {
  private readonly db: DatabaseSync;
  public readonly dbPath: string;

  constructor(repoRoot: string, dbFileName = '.objectcore/studio.db') {
    this.dbPath = resolve(repoRoot, dbFileName);
    mkdirSync(dirname(this.dbPath), { recursive: true });
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.migrate();
  }

  private migrate(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS providers (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        kind TEXT NOT NULL,
        description TEXT NOT NULL,
        command TEXT,
        args_json TEXT NOT NULL,
        model_id TEXT,
        auth_mode TEXT NOT NULL,
        status TEXT NOT NULL,
        version TEXT,
        tools_json TEXT NOT NULL,
        builtin INTEGER NOT NULL DEFAULT 0,
        s14_digest_hex TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS harnesses (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        target_path TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        mcp_plugin_ids_json TEXT NOT NULL,
        autonomy_required TEXT NOT NULL,
        prompt_template TEXT NOT NULL,
        evaluators_json TEXT NOT NULL,
        manifest_digest_hex TEXT NOT NULL,
        repo_profile_json TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS runs (
        id TEXT PRIMARY KEY,
        harness_id TEXT NOT NULL,
        harness_name TEXT NOT NULL,
        provider_id TEXT NOT NULL,
        target_path TEXT NOT NULL,
        prompt TEXT NOT NULL,
        autonomy_at_run TEXT NOT NULL,
        deterministic_only INTEGER NOT NULL DEFAULT 0,
        fsm_stage TEXT NOT NULL,
        status TEXT NOT NULL,
        output_text TEXT NOT NULL,
        stderr_text TEXT NOT NULL,
        exit_code INTEGER,
        duration_ms INTEGER,
        eval_results_json TEXT NOT NULL,
        overall_score INTEGER,
        overall_passed INTEGER,
        proof_receipt_json TEXT,
        error_message TEXT,
        started_at INTEGER NOT NULL,
        finished_at INTEGER
      );

      CREATE TABLE IF NOT EXISTS run_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        run_id TEXT NOT NULL,
        ts_ms INTEGER NOT NULL,
        stream TEXT NOT NULL,
        chunk TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_runs_started_at ON runs(started_at DESC);
      CREATE INDEX IF NOT EXISTS idx_run_logs_run_id ON run_logs(run_id, id);
    `);
  }

  listProviders(): ProviderRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM providers ORDER BY builtin ASC, kind ASC, name ASC')
      .all() as Array<Record<string, unknown>>;

    return rows.map((r) => ({
      id: String(r.id),
      name: String(r.name),
      kind: r.kind as ProviderRecord['kind'],
      description: String(r.description),
      command: r.command === null ? null : String(r.command),
      args: safeJsonParse<string[]>(String(r.args_json), []),
      model_id: r.model_id === null ? null : String(r.model_id),
      auth_mode: r.auth_mode as ProviderRecord['auth_mode'],
      status: r.status as ProviderRecord['status'],
      version: r.version === null ? null : String(r.version),
      tools: safeJsonParse<McpToolSummary[]>(String(r.tools_json), []),
      builtin: Boolean(r.builtin),
      s14_digest_hex: String(r.s14_digest_hex),
      updated_at: Number(r.updated_at),
    }));
  }

  getProvider(id: string): ProviderRecord | null {
    const row = this.db.prepare('SELECT * FROM providers WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    if (!row) return null;
    return {
      id: String(row.id),
      name: String(row.name),
      kind: row.kind as ProviderRecord['kind'],
      description: String(row.description),
      command: row.command === null ? null : String(row.command),
      args: safeJsonParse<string[]>(String(row.args_json), []),
      model_id: row.model_id === null ? null : String(row.model_id),
      auth_mode: row.auth_mode as ProviderRecord['auth_mode'],
      status: row.status as ProviderRecord['status'],
      version: row.version === null ? null : String(row.version),
      tools: safeJsonParse<McpToolSummary[]>(String(row.tools_json), []),
      builtin: Boolean(row.builtin),
      s14_digest_hex: String(row.s14_digest_hex),
      updated_at: Number(row.updated_at),
    };
  }

  upsertProvider(record: ProviderRecord): void {
    this.db
      .prepare(
        `INSERT INTO providers (
          id, name, kind, description, command, args_json, model_id,
          auth_mode, status, version, tools_json, builtin, s14_digest_hex, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          kind = excluded.kind,
          description = excluded.description,
          command = excluded.command,
          args_json = excluded.args_json,
          model_id = excluded.model_id,
          auth_mode = excluded.auth_mode,
          status = excluded.status,
          version = excluded.version,
          tools_json = excluded.tools_json,
          builtin = excluded.builtin,
          s14_digest_hex = excluded.s14_digest_hex,
          updated_at = excluded.updated_at`,
      )
      .run(
        record.id,
        record.name,
        record.kind,
        record.description,
        record.command,
        JSON.stringify(record.args),
        record.model_id,
        record.auth_mode,
        record.status,
        record.version,
        JSON.stringify(record.tools),
        record.builtin ? 1 : 0,
        record.s14_digest_hex,
        record.updated_at,
      );
  }

  deleteProvider(id: string): boolean {
    const res = this.db.prepare('DELETE FROM providers WHERE id = ? AND builtin = 0').run(id);
    return Number(res.changes) > 0;
  }

  listHarnesses(): HarnessRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM harnesses ORDER BY updated_at DESC')
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapHarnessRow(r));
  }

  getHarness(id: string): HarnessRecord | null {
    const row = this.db.prepare('SELECT * FROM harnesses WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapHarnessRow(row) : null;
  }

  private mapHarnessRow(r: Record<string, unknown>): HarnessRecord {
    return {
      id: String(r.id),
      name: String(r.name),
      description: String(r.description),
      target_path: String(r.target_path),
      provider_id: String(r.provider_id),
      mcp_plugin_ids: safeJsonParse<string[]>(String(r.mcp_plugin_ids_json), []),
      autonomy_required: String(r.autonomy_required) as AutonomyTier,
      prompt_template: String(r.prompt_template),
      evaluators: safeJsonParse<EvaluatorSpec[]>(String(r.evaluators_json), []),
      manifest_digest_hex: String(r.manifest_digest_hex),
      repo_profile: safeJsonParse<RepoInspectionProfile>(String(r.repo_profile_json), {
        target_path: String(r.target_path),
        exists: true,
        name: String(r.name),
        package_manager: 'generic',
        scripts: {},
        detected_stacks: [],
        file_count_sample: 0,
        is_git_repo: false,
        git_branch: null,
        git_dirty_count: 0,
      }),
      created_at: Number(r.created_at),
      updated_at: Number(r.updated_at),
    };
  }

  upsertHarness(record: HarnessRecord): void {
    this.db
      .prepare(
        `INSERT INTO harnesses (
          id, name, description, target_path, provider_id, mcp_plugin_ids_json,
          autonomy_required, prompt_template, evaluators_json, manifest_digest_hex,
          repo_profile_json, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(id) DO UPDATE SET
          name = excluded.name,
          description = excluded.description,
          target_path = excluded.target_path,
          provider_id = excluded.provider_id,
          mcp_plugin_ids_json = excluded.mcp_plugin_ids_json,
          autonomy_required = excluded.autonomy_required,
          prompt_template = excluded.prompt_template,
          evaluators_json = excluded.evaluators_json,
          manifest_digest_hex = excluded.manifest_digest_hex,
          repo_profile_json = excluded.repo_profile_json,
          updated_at = excluded.updated_at`,
      )
      .run(
        record.id,
        record.name,
        record.description,
        record.target_path,
        record.provider_id,
        JSON.stringify(record.mcp_plugin_ids),
        record.autonomy_required,
        record.prompt_template,
        JSON.stringify(record.evaluators),
        record.manifest_digest_hex,
        JSON.stringify(record.repo_profile),
        record.created_at,
        record.updated_at,
      );
  }

  deleteHarness(id: string): boolean {
    const res = this.db.prepare('DELETE FROM harnesses WHERE id = ?').run(id);
    return Number(res.changes) > 0;
  }

  listRuns(limit = 50): RunRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM runs ORDER BY started_at DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapRunRow(r));
  }

  getRun(id: string): RunRecord | null {
    const row = this.db.prepare('SELECT * FROM runs WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined;
    return row ? this.mapRunRow(row) : null;
  }

  private mapRunRow(r: Record<string, unknown>): RunRecord {
    return {
      id: String(r.id),
      harness_id: String(r.harness_id),
      harness_name: String(r.harness_name),
      provider_id: String(r.provider_id),
      target_path: String(r.target_path),
      prompt: String(r.prompt),
      autonomy_at_run: String(r.autonomy_at_run) as AutonomyTier,
      deterministic_only: Boolean(r.deterministic_only),
      fsm_stage: String(r.fsm_stage),
      status: String(r.status) as RunStatus,
      output_text: String(r.output_text),
      stderr_text: String(r.stderr_text),
      exit_code: r.exit_code === null ? null : Number(r.exit_code),
      duration_ms: r.duration_ms === null ? null : Number(r.duration_ms),
      eval_results: safeJsonParse<EvaluatorResult[]>(String(r.eval_results_json), []),
      overall_score: r.overall_score === null ? null : Number(r.overall_score),
      overall_passed: r.overall_passed === null ? null : Boolean(r.overall_passed),
      proof_receipt: safeJsonParse<RunProofReceipt | null>(
        r.proof_receipt_json === null ? null : String(r.proof_receipt_json),
        null,
      ),
      error_message: r.error_message === null ? null : String(r.error_message),
      started_at: Number(r.started_at),
      finished_at: r.finished_at === null ? null : Number(r.finished_at),
    };
  }

  insertRun(run: RunRecord): void {
    this.db
      .prepare(
        `INSERT INTO runs (
          id, harness_id, harness_name, provider_id, target_path, prompt,
          autonomy_at_run, deterministic_only, fsm_stage, status, output_text,
          stderr_text, exit_code, duration_ms, eval_results_json, overall_score,
          overall_passed, proof_receipt_json, error_message, started_at, finished_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        run.id,
        run.harness_id,
        run.harness_name,
        run.provider_id,
        run.target_path,
        run.prompt,
        run.autonomy_at_run,
        run.deterministic_only ? 1 : 0,
        run.fsm_stage,
        run.status,
        run.output_text,
        run.stderr_text,
        run.exit_code,
        run.duration_ms,
        JSON.stringify(run.eval_results),
        run.overall_score,
        run.overall_passed === null ? null : run.overall_passed ? 1 : 0,
        run.proof_receipt ? JSON.stringify(run.proof_receipt) : null,
        run.error_message,
        run.started_at,
        run.finished_at,
      );
  }

  updateRun(run: RunRecord): void {
    this.db
      .prepare(
        `UPDATE runs SET
          fsm_stage = ?,
          status = ?,
          output_text = ?,
          stderr_text = ?,
          exit_code = ?,
          duration_ms = ?,
          eval_results_json = ?,
          overall_score = ?,
          overall_passed = ?,
          proof_receipt_json = ?,
          error_message = ?,
          finished_at = ?
        WHERE id = ?`,
      )
      .run(
        run.fsm_stage,
        run.status,
        run.output_text,
        run.stderr_text,
        run.exit_code,
        run.duration_ms,
        JSON.stringify(run.eval_results),
        run.overall_score,
        run.overall_passed === null ? null : run.overall_passed ? 1 : 0,
        run.proof_receipt ? JSON.stringify(run.proof_receipt) : null,
        run.error_message,
        run.finished_at,
        run.id,
      );
  }

  appendRunLog(runId: string, stream: RunLogEntry['stream'], chunk: string): RunLogEntry {
    const ts = Date.now();
    const res = this.db
      .prepare('INSERT INTO run_logs (run_id, ts_ms, stream, chunk) VALUES (?, ?, ?, ?)')
      .run(runId, ts, stream, chunk);
    return {
      id: Number(res.lastInsertRowid),
      run_id: runId,
      ts_ms: ts,
      stream,
      chunk,
    };
  }

  listRunLogs(runId: string): RunLogEntry[] {
    const rows = this.db
      .prepare('SELECT * FROM run_logs WHERE run_id = ? ORDER BY id ASC')
      .all(runId) as Array<Record<string, unknown>>;
    return rows.map((r) => ({
      id: Number(r.id),
      run_id: String(r.run_id),
      ts_ms: Number(r.ts_ms),
      stream: String(r.stream) as RunLogEntry['stream'],
      chunk: String(r.chunk),
    }));
  }
}
