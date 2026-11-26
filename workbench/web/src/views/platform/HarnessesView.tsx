import { useMemo, useState } from 'react';
import { useForm } from '@tanstack/react-form';
import { useDebouncedValue } from '@tanstack/react-pacer';
import { useMutation } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import {
  legacyCreateColumnHelper,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from '@tanstack/react-table/legacy';
import { flexRender } from '@tanstack/react-table';
import {
  Check,
  Copy,
  Download,
  FolderSearch,
  Play,
  Plus,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import {
  createHarness,
  exportHarnessJson,
  inspectProject,
  removeHarness,
  startHarnessRun,
} from '../../api/platformClient.js';
import type { EvaluatorSpec, HarnessRecord, RepoInspectionProfile } from '../../api/platformTypes.js';
import { queryClient, useHarnessesQuery, useProvidersQuery } from '../../api/queries.js';
import type { AutonomyTier } from '../../api/types.js';
import { Disclosure, PanelCard, StatusPill, ViewHeader } from '../../components/Primitives.js';
import { pushStudioAlert, selectRunId } from '../../store/studioStore.js';

const columnHelper = legacyCreateColumnHelper<HarnessRecord>();
const renderCell = flexRender;

export function HarnessesView() {
  const navigate = useNavigate();
  const harnessesQuery = useHarnessesQuery();
  const providersQuery = useProvidersQuery();

  const [creatorOpen, setCreatorOpen] = useState(false);
  const [search, setSearch] = useState('');
  const [debouncedSearch] = useDebouncedValue(search, { wait: 160 });
  const [inspected, setInspected] = useState<{
    profile: RepoInspectionProfile;
    suggested_evaluators: EvaluatorSpec[];
  } | null>(null);
  const [includeLlmJudge, setIncludeLlmJudge] = useState(false);
  const [judgeRubric, setJudgeRubric] = useState(
    'Response is accurate, concise, grounded in actual repository files, and respects security constraints.',
  );
  const [exportedBundle, setExportedBundle] = useState<Record<string, unknown> | null>(null);
  const [copiedBundle, setCopiedBundle] = useState(false);

  const providers = providersQuery.data?.providers ?? [];
  const runnableProviders = useMemo(
    () => providers.filter((p) => p.kind !== 'mcp-stdio' && p.kind !== 'builtin-plugin'),
    [providers],
  );
  const defaultProviderId =
    runnableProviders.find((p) => p.status === 'READY' && p.kind === 'subscription-cli')?.id ??
    'deterministic-runner';

  const inspectMutation = useMutation({
    mutationFn: (targetPath: string) => inspectProject(targetPath),
    onSuccess: (data) => {
      setInspected(data);
      if (!form.getFieldValue('name').trim()) {
        form.setFieldValue('name', `${data.profile.name} Harness`);
      }
      pushStudioAlert('info', `Inspected ${data.profile.name} (${data.profile.detected_stacks.join(', ')})`);
    },
    onError: (err) => {
      pushStudioAlert('error', err instanceof Error ? err.message : 'Project inspection failed');
    },
  });

  const createMutation = useMutation({
    mutationFn: createHarness,
    onSuccess: (res) => {
      void queryClient.invalidateQueries({ queryKey: ['platform', 'harnesses'] });
      setCreatorOpen(false);
      pushStudioAlert('info', `Created harness "${res.harness.name}" (${res.harness.evaluators.length} evaluators)`);
    },
    onError: (err) => {
      pushStudioAlert('error', err instanceof Error ? err.message : 'Failed to create harness');
    },
  });

  const runMutation = useMutation({
    mutationFn: startHarnessRun,
    onSuccess: (res) => {
      selectRunId(res.run.id);
      void queryClient.invalidateQueries({ queryKey: ['platform', 'runs'] });
      void navigate({ to: '/runs' });
    },
    onError: (err) => {
      pushStudioAlert('error', err instanceof Error ? err.message : 'Failed to start harness run');
    },
  });

  const deleteMutation = useMutation({
    mutationFn: removeHarness,
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['platform', 'harnesses'] });
      pushStudioAlert('info', 'Harness removed');
    },
  });

  const form = useForm({
    defaultValues: {
      targetPath: '.',
      name: '',
      providerId: defaultProviderId,
      autonomyRequired: 'A2' as AutonomyTier,
      promptTemplate:
        'Analyze this repository cleanly, report architectural risks or verify the requested change, and never touch protected paths.',
    },
    onSubmit: async ({ value }) => {
      const baseEvals: EvaluatorSpec[] = inspected?.suggested_evaluators
        ? [...inspected.suggested_evaluators]
        : [];
      if (includeLlmJudge && judgeRubric.trim()) {
        baseEvals.push({
          id: 'eval-llm-judge',
          name: 'Subscription LLM Rubric Judge',
          kind: 'llm_rubric_judge',
          provider_id: value.providerId !== 'deterministic-runner' ? value.providerId : undefined,
          rubric: judgeRubric.trim(),
          min_score: 3,
        });
      }
      await createMutation.mutateAsync({
        name: value.name.trim() || 'Project Harness',
        targetPath: value.targetPath.trim() || '.',
        providerId: value.providerId || defaultProviderId,
        autonomyRequired: value.autonomyRequired,
        promptTemplate: value.promptTemplate.trim(),
        ...(baseEvals.length > 0 ? { evaluators: baseEvals } : {}),
      });
    },
  });

  const handleExport = async (id: string) => {
    try {
      const json = await exportHarnessJson(id);
      setExportedBundle(json);
    } catch (err) {
      pushStudioAlert('error', err instanceof Error ? err.message : 'Export failed');
    }
  };

  const columns = useMemo<LegacyColumnDef<HarnessRecord, any>[]>(
    () => [
      columnHelper.accessor('name', {
        header: 'Harness',
        cell: (info) => {
          const row = info.row.original;
          return (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{row.name}</span>
              <span className="oc-mono" style={{ fontSize: 10.5, color: 'var(--text-muted)' }}>
                {row.repo_profile.detected_stacks.join(' · ')} · {row.repo_profile.package_manager}
              </span>
            </div>
          );
        },
      }),
      columnHelper.accessor('target_path', {
        header: 'Target Directory',
        cell: (info) => (
          <span
            className="oc-mono"
            style={{ fontSize: 11, color: 'var(--text-secondary)', wordBreak: 'break-all' }}
          >
            {info.getValue()}
          </span>
        ),
      }),
      columnHelper.accessor('provider_id', {
        header: 'Provider',
        cell: (info) => {
          const pid = info.getValue();
          const p = providers.find((x) => x.id === pid);
          return (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
              <StatusPill
                status={p?.name ?? pid}
                tone={p?.status === 'READY' ? 'info' : 'caution'}
              />
            </div>
          );
        },
      }),
      columnHelper.accessor((row) => row.evaluators.length, {
        id: 'evaluators',
        header: 'Evaluators',
        cell: (info) => (
          <StatusPill status={`${info.getValue()} checks`} tone="nominal" />
        ),
      }),
      columnHelper.display({
        id: 'actions',
        header: 'Actions',
        cell: (info) => {
          const row = info.row.original;
          return (
            <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
              <button
                type="button"
                className="oc-btn oc-btn--xs oc-btn--cta"
                disabled={runMutation.isPending}
                onClick={() => runMutation.mutate({ harnessId: row.id })}
              >
                <Play size={11} />
                <span>Run</span>
              </button>
              <button
                type="button"
                className="oc-btn oc-btn--xs oc-btn--primary"
                disabled={runMutation.isPending}
                onClick={() => runMutation.mutate({ harnessId: row.id, deterministicOnly: true })}
                title="Run deterministic command, regex & file-scope evaluators without calling an LLM"
              >
                <ShieldCheck size={11} />
                <span>Checks Only</span>
              </button>
              <button
                type="button"
                className="oc-btn oc-btn--xs"
                onClick={() => void handleExport(row.id)}
                title="Export portable objectcore.harness.json"
              >
                <Download size={11} />
              </button>
              <button
                type="button"
                className="oc-btn oc-btn--xs oc-btn--ghost"
                disabled={deleteMutation.isPending}
                onClick={() => deleteMutation.mutate(row.id)}
                aria-label={`Delete ${row.name}`}
              >
                <Trash2 size={11} />
              </button>
            </div>
          );
        },
      }),
    ],
    [deleteMutation, providers, runMutation],
  );

  const harnesses = harnessesQuery.data?.harnesses ?? [];
  const table = useLegacyTable({
    data: harnesses,
    columns,
    state: { globalFilter: debouncedSearch },
    onGlobalFilterChange: setSearch,
    getCoreRowModel: getCoreRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  const readySubCount = providers.filter(
    (p) => p.kind === 'subscription-cli' && p.status === 'READY',
  ).length;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ViewHeader
        title="Meta-Harness Factory"
        description="Point ObjectCore at any local project to auto-generate governed harnesses, run subscription CLIs or Vercel AI SDK, and score outputs with real evaluators."
        right={
          <button
            type="button"
            className="oc-btn oc-btn--cta"
            onClick={() => setCreatorOpen((prev) => !prev)}
          >
            <Plus size={14} />
            <span>{creatorOpen ? 'Close Builder' : 'New Harness'}</span>
          </button>
        }
      />

      {/* Quick Status Bar */}
      <div className="oc-stat-strip">
        <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
          <span>
            <strong style={{ color: 'var(--text-primary)' }}>{harnesses.length}</strong> Saved Harnesses
          </span>
          <span style={{ color: 'var(--border-strong)' }}>·</span>
          <span>
            <strong style={{ color: 'var(--status-nominal)' }}>{readySubCount}</strong> Zero-Fee Subscription CLIs Ready
          </span>
          <span style={{ color: 'var(--border-strong)' }}>·</span>
          <span>Persisted in local SQLite</span>
        </div>
        <span className="oc-mono" style={{ fontSize: 11, color: 'var(--text-muted)' }}>
          CLI: pnpm oc harness run &lt;id&gt;
        </span>
      </div>

      {/* Collapsible TanStack Form Harness Builder */}
      {creatorOpen ? (
        <PanelCard
          title="Generate Harness from Project"
          subtitle="Inspect any repository on disk to auto-detect build/test scripts, security guards, and evaluator defaults"
        >
          <form
            onSubmit={(e) => {
              e.preventDefault();
              e.stopPropagation();
              void form.handleSubmit();
            }}
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
          >
            <div style={{ display: 'grid', gridTemplateColumns: 'minmax(0, 1fr) auto', gap: 8, alignItems: 'end' }}>
              <form.Field name="targetPath">
                {(field) => (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Target Project Path (Absolute or Repo Relative)</span>
                    <input
                      type="text"
                      className="oc-input oc-mono"
                      value={field.state.value}
                      onBlur={field.handleBlur}
                      onChange={(e) => field.handleChange(e.target.value)}
                      placeholder="d:/github/my-project or ."
                    />
                  </label>
                )}
              </form.Field>
              <button
                type="button"
                className="oc-btn oc-btn--primary"
                disabled={inspectMutation.isPending}
                onClick={() => inspectMutation.mutate(form.getFieldValue('targetPath'))}
              >
                <FolderSearch size={13} />
                <span>{inspectMutation.isPending ? 'Inspecting…' : 'Inspect Repo'}</span>
              </button>
            </div>

            {inspected ? (
              <div
                style={{
                  padding: '9px 12px',
                  backgroundColor: 'var(--bg-inset)',
                  border: '1px solid var(--status-nominal-border)',
                  borderRadius: 'var(--radius-xs)',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  flexWrap: 'wrap',
                  gap: 8,
                  fontSize: 11.5,
                }}
              >
                <span>
                  Detected <strong>{inspected.profile.name}</strong> ({inspected.profile.detected_stacks.join(', ')}) ·{' '}
                  {Object.keys(inspected.profile.scripts).length} scripts · {inspected.suggested_evaluators.length} auto-evaluators
                </span>
                <StatusPill status={inspected.profile.is_git_repo ? `git:${inspected.profile.git_branch ?? 'head'}` : 'non-git'} tone="info" />
              </div>
            ) : null}

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', gap: 10 }}>
              <form.Field name="name">
                {(field) => (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Harness Name</span>
                    <input
                      type="text"
                      className="oc-input"
                      value={field.state.value}
                      onChange={(e) => field.handleChange(e.target.value)}
                      placeholder="My Repo Audit Harness"
                    />
                  </label>
                )}
              </form.Field>

              <form.Field name="providerId">
                {(field) => (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Execution Provider</span>
                    <select
                      className="oc-select"
                      value={field.state.value}
                      onChange={(e) => field.handleChange(e.target.value)}
                    >
                      {runnableProviders.map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name} ({p.status})
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </form.Field>

              <form.Field name="autonomyRequired">
                {(field) => (
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                    <span className="oc-section-label">Minimum Safe Autonomy</span>
                    <select
                      className="oc-select"
                      value={field.state.value}
                      onChange={(e) => field.handleChange(e.target.value as AutonomyTier)}
                    >
                      <option value="A1">A1 · Read-Only / Draft</option>
                      <option value="A2">A2 · Plan + Checks</option>
                      <option value="A3">A3 · Edit Workspace</option>
                      <option value="A4">A4 · Full Auto</option>
                    </select>
                  </label>
                )}
              </form.Field>
            </div>

            <form.Field name="promptTemplate">
              {(field) => (
                <label style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                  <span className="oc-section-label">Default Task Prompt</span>
                  <textarea
                    className="oc-input"
                    style={{ height: 64, padding: '8px 10px', resize: 'vertical' }}
                    value={field.state.value}
                    onChange={(e) => field.handleChange(e.target.value)}
                  />
                </label>
              )}
            </form.Field>

            <Disclosure
              label="Optional: Attach LLM Rubric Judge"
              summary="Score outputs 1–5 using your local subscription CLI"
            >
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 12 }}>
                  <input
                    type="checkbox"
                    checked={includeLlmJudge}
                    onChange={(e) => setIncludeLlmJudge(e.target.checked)}
                    style={{ accentColor: 'var(--status-nominal)' }}
                  />
                  <span>Enable LLM-as-Judge Evaluator (runs via selected CLI subscription)</span>
                </label>
                {includeLlmJudge ? (
                  <input
                    type="text"
                    className="oc-input"
                    value={judgeRubric}
                    onChange={(e) => setJudgeRubric(e.target.value)}
                    placeholder="Grading rubric..."
                  />
                ) : null}
              </div>
            </Disclosure>

            <div style={{ display: 'flex', justifyContent: 'flex-end', gap: 8 }}>
              <button
                type="button"
                className="oc-btn oc-btn--ghost"
                onClick={() => setCreatorOpen(false)}
              >
                Cancel
              </button>
              <button
                type="submit"
                className="oc-btn oc-btn--cta"
                disabled={createMutation.isPending}
              >
                {createMutation.isPending ? 'Saving Harness…' : 'Create & Persist Harness'}
              </button>
            </div>
          </form>
        </PanelCard>
      ) : null}

      {/* Portable Export Viewer */}
      {exportedBundle ? (
        <PanelCard
          title="Exported Portable Harness (`objectcore.harness/v1`)"
          subtitle="Share across repos or run directly with pnpm oc"
          actions={
            <div style={{ display: 'flex', gap: 8 }}>
              <button
                type="button"
                className="oc-btn oc-btn--xs"
                onClick={() => {
                  void navigator.clipboard.writeText(JSON.stringify(exportedBundle, null, 2));
                  setCopiedBundle(true);
                  window.setTimeout(() => setCopiedBundle(false), 1500);
                }}
              >
                {copiedBundle ? <Check size={11} /> : <Copy size={11} />}
                <span>{copiedBundle ? 'Copied' : 'Copy JSON'}</span>
              </button>
              <button
                type="button"
                className="oc-btn oc-btn--xs oc-btn--ghost"
                onClick={() => setExportedBundle(null)}
              >
                Close
              </button>
            </div>
          }
        >
          <pre className="oc-code-block" style={{ maxHeight: 240, overflow: 'auto', fontSize: 10.5 }}>
            {JSON.stringify(exportedBundle, null, 2)}
          </pre>
        </PanelCard>
      ) : null}

      {/* Saved Harnesses TanStack Table */}
      <PanelCard
        title="Saved Harnesses"
        subtitle="Click Run for full AI + evaluator execution, or Checks Only for instant deterministic verification"
        noPadding
        actions={
          <input
            type="search"
            className="oc-input"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter harnesses..."
            style={{ height: 26, width: 200, fontSize: 11.5 }}
            aria-label="Filter harnesses"
          />
        }
      >
        <div className="oc-table-wrap" style={{ border: 'none', borderRadius: 0 }}>
          <table className="oc-table">
            <thead>
              {table.getHeaderGroups().map((hg) => (
                <tr key={hg.id}>
                  {hg.headers.map((header) => (
                    <th key={header.id}>
                      {header.isPlaceholder
                        ? null
                        : renderCell(header.column.columnDef.header, header.getContext())}
                    </th>
                  ))}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.length === 0 ? (
                <tr>
                  <td colSpan={5} style={{ textAlign: 'center', padding: 24, color: 'var(--text-muted)' }}>
                    No matching harnesses found. Click &ldquo;New Harness&rdquo; above to generate one.
                  </td>
                </tr>
              ) : (
                table.getRowModel().rows.map((row) => (
                  <tr key={row.id}>
                    {row.getVisibleCells().map((cell) => (
                      <td key={cell.id}>
                        {renderCell(cell.column.columnDef.cell, cell.getContext())}
                      </td>
                    ))}
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </PanelCard>
    </div>
  );
}

export default HarnessesView;
