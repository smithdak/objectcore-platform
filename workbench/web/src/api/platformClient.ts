import type { AutonomyTier } from './types.js';
import type {
  EvaluatorSpec,
  HarnessRecord,
  McpToolSummary,
  ProviderRecord,
  RepoInspectionProfile,
  RunLogEntry,
  RunRecord,
} from './platformTypes.js';

async function jsonFetch<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(init?.headers ?? {}) },
    ...init,
  });
  const text = await res.text();
  const parsed = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  if (!res.ok) {
    const msg =
      typeof parsed.message === 'string'
        ? parsed.message
        : `Request failed with HTTP ${res.status}`;
    throw new Error(msg);
  }
  return parsed as T;
}

export function fetchProviders(): Promise<{ providers: ProviderRecord[]; active_runs: number }> {
  return jsonFetch('/api/platform/providers');
}

export function refreshProviders(): Promise<{ providers: ProviderRecord[] }> {
  return jsonFetch('/api/platform/providers/refresh', { method: 'POST', body: '{}' });
}

export function probeMcpServer(input: {
  command: string;
  args?: string[];
}): Promise<{ ok: boolean; tools: McpToolSummary[]; error?: string }> {
  return jsonFetch('/api/platform/providers/probe-mcp', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

export function registerProvider(input: {
  name: string;
  kind: 'mcp-stdio' | 'custom-cli' | 'vercel-ai-sdk';
  description?: string;
  command?: string | null;
  args?: string[];
  model_id?: string | null;
  probe_mcp?: boolean;
}): Promise<{ provider: ProviderRecord; providers: ProviderRecord[] }> {
  return jsonFetch('/api/platform/providers', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

export function removeProvider(id: string): Promise<{ ok: boolean; providers: ProviderRecord[] }> {
  return jsonFetch(`/api/platform/providers/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function inspectProject(targetPath: string): Promise<{
  profile: RepoInspectionProfile;
  suggested_evaluators: EvaluatorSpec[];
}> {
  return jsonFetch('/api/platform/inspect-project', {
    method: 'POST',
    body: JSON.stringify({ targetPath }),
  });
}

export function fetchHarnesses(): Promise<{ harnesses: HarnessRecord[] }> {
  return jsonFetch('/api/platform/harnesses');
}

export function createHarness(input: {
  name: string;
  description?: string;
  targetPath: string;
  providerId: string;
  mcpPluginIds?: string[];
  autonomyRequired?: AutonomyTier;
  promptTemplate?: string;
  evaluators?: EvaluatorSpec[];
}): Promise<{ harness: HarnessRecord; harnesses: HarnessRecord[] }> {
  return jsonFetch('/api/platform/harnesses', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

export function exportHarnessJson(id: string): Promise<Record<string, unknown>> {
  return jsonFetch(`/api/platform/harnesses/${encodeURIComponent(id)}/export`);
}

export function removeHarness(id: string): Promise<{ ok: boolean; harnesses: HarnessRecord[] }> {
  return jsonFetch(`/api/platform/harnesses/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export function fetchRuns(): Promise<{ runs: RunRecord[]; active_runs: number }> {
  return jsonFetch('/api/platform/runs');
}

export function fetchRunDetail(id: string): Promise<{ run: RunRecord; logs: RunLogEntry[] }> {
  return jsonFetch(`/api/platform/runs/${encodeURIComponent(id)}`);
}

export function startHarnessRun(input: {
  harnessId: string;
  promptOverride?: string;
  providerOverride?: string;
  deterministicOnly?: boolean;
  runEvaluators?: boolean;
}): Promise<{ run: RunRecord }> {
  return jsonFetch('/api/platform/runs', {
    method: 'POST',
    body: JSON.stringify(input),
  });
}

export function abortHarnessRun(id: string): Promise<{ ok: boolean; run: RunRecord | null }> {
  return jsonFetch(`/api/platform/runs/${encodeURIComponent(id)}/abort`, {
    method: 'POST',
    body: '{}',
  });
}

export function reevaluateHarnessRun(
  id: string,
): Promise<{ run: RunRecord; logs: RunLogEntry[] }> {
  return jsonFetch(`/api/platform/runs/${encodeURIComponent(id)}/evaluate`, {
    method: 'POST',
    body: '{}',
  });
}
