import type { AutonomyTier } from './types.js';

export type ProviderKind =
  | 'subscription-cli'
  | 'mcp-stdio'
  | 'vercel-ai-sdk'
  | 'custom-cli'
  | 'builtin-plugin';

export type AuthMode = 'subscription' | 'local' | 'byok' | 'none';
export type ProviderStatus = 'READY' | 'STANDBY' | 'UNAVAILABLE' | 'ERROR';

export interface McpToolSummary {
  name: string;
  description?: string;
}

export interface ProviderRecord {
  id: string;
  name: string;
  kind: ProviderKind;
  description: string;
  command: string | null;
  args: string[];
  model_id: string | null;
  auth_mode: AuthMode;
  status: ProviderStatus;
  version: string | null;
  tools: McpToolSummary[];
  builtin: boolean;
  s14_digest_hex: string;
  updated_at: number;
}

export type EvaluatorSpec =
  | {
      id: string;
      name: string;
      kind: 'command_check';
      command: string;
      timeout_ms?: number;
    }
  | {
      id: string;
      name: string;
      kind: 'regex_assert';
      must_match: string[];
      must_not_match: string[];
    }
  | {
      id: string;
      name: string;
      kind: 'file_scope_guard';
      forbidden_prefixes: string[];
    }
  | {
      id: string;
      name: string;
      kind: 'llm_rubric_judge';
      provider_id?: string;
      rubric: string;
      min_score: number;
    };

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
