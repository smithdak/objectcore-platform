import { z } from 'zod';
import type { AutonomyTier, BreakerState } from '../types.js';

export const ProviderKindSchema = z.enum([
  'subscription-cli',
  'mcp-stdio',
  'vercel-ai-sdk',
  'custom-cli',
  'builtin-plugin',
]);
export type ProviderKind = z.infer<typeof ProviderKindSchema>;

export const AuthModeSchema = z.enum(['subscription', 'local', 'byok', 'none']);
export type AuthMode = z.infer<typeof AuthModeSchema>;

export const ProviderStatusSchema = z.enum(['READY', 'STANDBY', 'UNAVAILABLE', 'ERROR']);
export type ProviderStatus = z.infer<typeof ProviderStatusSchema>;

export const McpToolSummarySchema = z.object({
  name: z.string(),
  description: z.string().optional(),
});
export type McpToolSummary = z.infer<typeof McpToolSummarySchema>;

export const ProviderRecordSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: ProviderKindSchema,
  description: z.string(),
  command: z.string().nullable().default(null),
  args: z.array(z.string()).default([]),
  model_id: z.string().nullable().default(null),
  auth_mode: AuthModeSchema,
  status: ProviderStatusSchema,
  version: z.string().nullable().default(null),
  tools: z.array(McpToolSummarySchema).default([]),
  builtin: z.boolean().default(false),
  s14_digest_hex: z.string(),
  updated_at: z.number(),
});
export type ProviderRecord = z.infer<typeof ProviderRecordSchema>;

export const CommandCheckEvaluatorSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: z.literal('command_check'),
  command: z.string().min(1),
  timeout_ms: z.number().int().positive().max(300_000).optional(),
});

export const RegexAssertEvaluatorSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: z.literal('regex_assert'),
  must_match: z.array(z.string()).default([]),
  must_not_match: z.array(z.string()).default([]),
});

export const FileScopeGuardEvaluatorSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: z.literal('file_scope_guard'),
  forbidden_prefixes: z.array(z.string()).default([]),
});

export const LlmRubricJudgeEvaluatorSchema = z.object({
  id: z.string().min(1),
  name: z.string().min(1),
  kind: z.literal('llm_rubric_judge'),
  provider_id: z.string().optional(),
  rubric: z.string().min(1),
  min_score: z.number().int().min(1).max(5).default(3),
});

export const EvaluatorSpecSchema = z.discriminatedUnion('kind', [
  CommandCheckEvaluatorSchema,
  RegexAssertEvaluatorSchema,
  FileScopeGuardEvaluatorSchema,
  LlmRubricJudgeEvaluatorSchema,
]);
export type EvaluatorSpec = z.infer<typeof EvaluatorSpecSchema>;

export interface RepoInspectionProfile {
  target_path: string;
  exists: boolean;
  name: string;
  package_manager: 'pnpm' | 'npm' | 'yarn' | 'python' | 'rust' | 'go' | 'generic';
  scripts: Record<string, string>;
  detected_stacks: string[];
  file_count_sample: number;
  is_git_repo: boolean;
  git_branch: string | null;
  git_dirty_count: number;
}

export interface HarnessRecord {
  id: string;
  name: string;
  description: string;
  target_path: string;
  provider_id: string;
  mcp_plugin_ids: string[];
  autonomy_required: AutonomyTier;
  prompt_template: string;
  evaluators: EvaluatorSpec[];
  manifest_digest_hex: string;
  repo_profile: RepoInspectionProfile;
  created_at: number;
  updated_at: number;
}

export interface EvaluatorResult {
  evaluator_id: string;
  name: string;
  kind: EvaluatorSpec['kind'];
  passed: boolean;
  score: number;
  summary: string;
  details: string;
  duration_ms: number;
}

export interface RunProofReceipt {
  receipt_id: string;
  run_digest_hex: string;
  eval_digest_hex: string;
  signer_id: string;
  signature_hex: string;
  issued_at_ms: number;
}

export type RunStatus = 'QUEUED' | 'RUNNING' | 'EVALUATING' | 'COMPLETED' | 'FAILED' | 'KILLED';

export interface RunRecord {
  id: string;
  harness_id: string;
  harness_name: string;
  provider_id: string;
  target_path: string;
  prompt: string;
  autonomy_at_run: AutonomyTier;
  deterministic_only: boolean;
  fsm_stage: string;
  status: RunStatus;
  output_text: string;
  stderr_text: string;
  exit_code: number | null;
  duration_ms: number | null;
  eval_results: EvaluatorResult[];
  overall_score: number | null;
  overall_passed: boolean | null;
  proof_receipt: RunProofReceipt | null;
  error_message: string | null;
  started_at: number;
  finished_at: number | null;
}

export interface RunLogEntry {
  id: number;
  run_id: string;
  ts_ms: number;
  stream: 'stdout' | 'stderr' | 'system' | 'eval';
  chunk: string;
}

export interface GovernanceBridge {
  getAutonomyTier(): AutonomyTier;
  getBreakerState(): BreakerState;
  getBreakerReason(): string | null;
  signRunReceipt(params: {
    runId: string;
    runPayload: Record<string, unknown>;
    evalPayload: Record<string, unknown>;
  }): RunProofReceipt;
  digestCanonical(payload: unknown, domain?: string): string;
  recordAuditEvent(params: {
    eventId: string;
    subsystem: string;
    summary: string;
    payload: Record<string, unknown>;
    digestHex?: string;
  }): void;
}
